"""Check Windows source selection, download identity and complete browser layout."""
import base64
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import fetch_arm64_browser as fetch

from _testutil import make_pe
from fetch_arm64_browser import (APPIDS, browser_entry, chrome_source, edge_source,
                                 extract_ublock, fetch_ublock, installed_edge_entry, verify_download)

VERSION = '160.0.1.0'
DIGEST = 'ab' * 32
MACHINES = {'x64': 0x8664, 'x86': 0x14C, 'arm64': 0xAA64}


class FetchTests(unittest.TestCase):
    def test_edge_prefers_application_entrypoint_over_versioned_executable(self):
        with tempfile.TemporaryDirectory() as directory:
            application = Path(directory).resolve()
            versioned = application / VERSION
            versioned.mkdir()
            binary = versioned / 'msedge.dll'
            make_pe(binary, '00', machine=MACHINES['arm64'])
            make_pe(versioned / 'msedge.exe', '00', machine=MACHINES['arm64'])
            make_pe(application / 'msedge.exe', '00', machine=MACHINES['arm64'])
            with patch('fetch_arm64_browser.binary_version', return_value=VERSION):
                entry = browser_entry(application, 'edge', VERSION)
            self.assertEqual(entry['executable'], str(application / 'msedge.exe'))
            self.assertEqual(entry['application'], str(application))
            self.assertEqual(entry['binary'], str(binary))

    def test_edge_uses_versioned_executable_when_package_lacks_application_entrypoint(self):
        # ARM64 Edge Update packages extract only the versioned Chrome-bin/<ver>/
        # directory without a top-level Application/msedge.exe. Keep the matrix
        # honest about that layout; the installed-Edge workflow uses a separate
        # matrix built from the runner's actual Application tree.
        for arch, machine in MACHINES.items():
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                version_dir = root / VERSION
                version_dir.mkdir()
                binary = version_dir / 'msedge.dll'
                versioned_exe = version_dir / 'msedge.exe'
                make_pe(binary, '00', machine=machine)
                make_pe(versioned_exe, '00', machine=machine)
                with patch('fetch_arm64_browser.binary_version', return_value=VERSION):
                    entry = browser_entry(root, 'edge', VERSION, arch)
                    repeat = browser_entry(root, 'edge', VERSION, arch)
                self.assertFalse((root / 'msedge.exe').exists(), 'extraction must not fabricate an install entrypoint')
                self.assertEqual(entry['executable'], str(versioned_exe))
                self.assertEqual(entry['binary'], str(binary))
                self.assertNotIn('application', entry)
                self.assertEqual(repeat, entry)

    def test_installed_edge_entry_uses_real_application_root_and_matching_dll(self):
        with tempfile.TemporaryDirectory() as directory:
            application = Path(directory).resolve() / 'Application'
            version_dir = application / VERSION
            version_dir.mkdir(parents=True)
            executable = application / 'msedge.exe'
            binary = version_dir / 'msedge.dll'
            make_pe(executable, '00', machine=MACHINES['arm64'])
            make_pe(binary, '00', machine=MACHINES['arm64'])

            def version(path):
                return VERSION if Path(path) in (executable, binary) else '159.0.1.0'

            with patch('fetch_arm64_browser.binary_version', side_effect=version):
                entry = installed_edge_entry('arm64', [application])
            self.assertEqual(entry, dict(version=f'edge {VERSION} ARM64', executable=str(executable),
                                         binary=str(binary), application=str(application)))

    def test_installed_edge_entry_rejects_wrong_architecture_and_missing_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            application = Path(directory).resolve() / 'Application'
            version_dir = application / VERSION
            version_dir.mkdir(parents=True)
            make_pe(application / 'msedge.exe', '00', machine=MACHINES['arm64'])
            make_pe(version_dir / 'msedge.dll', '00', machine=MACHINES['arm64'])
            with patch('fetch_arm64_browser.binary_version', return_value=VERSION), \
                 patch('fetch_arm64_browser._pe_machine', return_value=MACHINES['x64']):
                with self.assertRaisesRegex(ValueError, 'wrong PE architecture'):
                    installed_edge_entry('arm64', [application])
            with self.assertRaisesRegex(ValueError, 'no installed Edge ARM64 application found'):
                installed_edge_entry('arm64', [application / 'missing'])

    def test_installed_edge_fetch_records_runner_identity_without_extracting(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            application = root / 'Application'
            executable = application / 'msedge.exe'
            binary = application / VERSION / 'msedge.dll'
            executable.parent.mkdir(parents=True)
            binary.parent.mkdir()
            executable.write_bytes(b'installed Edge executable fixture')
            binary.write_bytes(b'installed Edge DLL fixture')
            (application / 'secur32.dll').write_bytes(b'old app-local proxy')
            (application / 'version.dll').write_bytes(b'old alternate proxy')
            entry = dict(version=f'edge {VERSION} ARM64', executable=str(executable),
                         binary=str(binary), application=str(application))
            output = root / '_scratch' / 'installed-edge'
            argv = ['fetch', '--browser', 'edge', '--channel', 'stable', '--arch', 'arm64',
                    '--installed', '--out', str(output)]
            with patch('sys.argv', argv), patch.object(fetch, 'REPO', root), \
                 patch.object(fetch, 'edge_source', side_effect=AssertionError('installed mode must not query a moving channel')), \
                 patch.object(fetch, 'installed_edge_entry', return_value=entry), \
                 patch.object(fetch, 'find_seven_zip', side_effect=AssertionError('installed mode must not extract')):
                self.assertEqual(fetch.main(), 0)
            saved_source = json.loads((output / 'source.json').read_text())
            staged_application = output / 'Application'
            staged_entry = dict(version=f'edge {VERSION} ARM64', executable=str(staged_application / 'msedge.exe'),
                                binary=str(staged_application / VERSION / 'msedge.dll'),
                                application=str(staged_application))
            self.assertEqual(saved_source, dict(version=VERSION, browser='edge', channel='stable', architecture='arm64',
                installed=True, source_application=str(application), application=str(staged_application),
                executable_sha256=fetch.sha256_file(staged_entry['executable']),
                binary_sha256=fetch.sha256_file(staged_entry['binary'])))
            self.assertEqual(json.loads((output / 'matrix.json').read_text()), [staged_entry])
            self.assertEqual(fetch.sha256_file(staged_entry['executable']), fetch.sha256_file(executable))
            self.assertEqual(fetch.sha256_file(staged_entry['binary']), fetch.sha256_file(binary))
            self.assertFalse((staged_application / 'secur32.dll').exists())
            self.assertFalse((staged_application / 'version.dll').exists())

            replay_output = root / '_scratch' / 'installed-edge-replay'
            replay_argv = ['fetch', '--browser', 'edge', '--channel', 'stable', '--arch', 'arm64',
                           '--installed', '--source', str(output / 'source.json'), '--out', str(replay_output)]
            with patch('sys.argv', replay_argv), patch.object(fetch, 'REPO', root), \
                 patch.object(fetch, 'edge_source', side_effect=AssertionError('recorded source must be reused')), \
                 patch.object(fetch, 'installed_edge_entry', return_value=entry):
                self.assertEqual(fetch.main(), 0)
            replay_source = json.loads((replay_output / 'source.json').read_text())
            self.assertEqual(replay_source['version'], saved_source['version'])
            self.assertEqual(replay_source['source_application'], saved_source['source_application'])
            self.assertEqual(replay_source['executable_sha256'], saved_source['executable_sha256'])
            self.assertEqual(replay_source['binary_sha256'], saved_source['binary_sha256'])
            self.assertNotEqual(replay_source['application'], saved_source['application'])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            payload = b'verified recorded installer'
            source = dict(browser='chrome', channel='canary', architecture='arm64', version=VERSION,
                          url='https://dl.google.com/recorded.exe', size=len(payload),
                          sha256=hashlib.sha256(payload).hexdigest())
            record = root / 'source.json'; record.write_text(json.dumps(source))
            out = root / '_scratch/browser'
            def download(url, path):
                self.assertEqual(url, source['url']); Path(path).write_bytes(payload); return True
            argv = ['fetch', '--browser', 'chrome', '--channel', 'canary', '--source', str(record), '--out', str(out)]
            entry = dict(version=VERSION, executable=str(out/'chrome.exe'), binary=str(out/'chrome.dll'))
            with patch('sys.argv', argv), patch.object(fetch, 'REPO', root), \
                 patch.object(fetch, 'find_seven_zip', return_value='7z'), \
                 patch.object(fetch, 'chrome_source', side_effect=AssertionError('must not query a moving channel')), \
                 patch.object(fetch, 'download', side_effect=download), \
                 patch.object(fetch, 'extract', return_value=str(out/'unpacked')), \
                 patch.object(fetch, 'browser_entry', return_value=entry):
                self.assertEqual(fetch.main(), 0)
            self.assertEqual(json.loads((out/'source.json').read_text()), source)
            self.assertEqual(json.loads((out/'matrix.json').read_text()), [entry])

    def test_recorded_source_cannot_change_browser_channel_or_architecture(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for key, value in [('browser', 'edge'), ('channel', 'beta'), ('architecture', 'x86')]:
                with self.subTest(key=key):
                    source = dict(browser='chrome', channel='canary', architecture='arm64')
                    source[key] = value
                    record=root/'source.json'; record.write_text(json.dumps(source))
                    argv=['fetch','--browser','chrome','--channel','canary','--source',str(record),
                          '--out',str(root/'_scratch'/key)]
                    with patch('sys.argv',argv), patch.object(fetch,'REPO',root), \
                         patch.object(fetch,'find_seven_zip',return_value='7z'), \
                         patch.object(fetch,'download') as download, patch('sys.stderr',new_callable=io.StringIO):
                        with self.assertRaises(SystemExit) as error: fetch.main()
                        self.assertEqual(error.exception.code,2); download.assert_not_called()

    def test_chrome_channels_request_selected_architecture(self):
        response = (f'<response><app><updatecheck status="ok"><urls>'
                    '<url codebase="http://dl.google.com/"/><url codebase="https://dl.google.com/build/"/>'
                    f'</urls><manifest version="{VERSION}"><packages><package name="installer.exe" '
                    f'hash_sha256="{DIGEST}" size="123"/></packages></manifest></updatecheck></app></response>').encode()
        for arch in MACHINES:
            for channel, appid in APPIDS.items():
                with self.subTest(arch=arch, channel=channel), patch('urllib.request.urlopen', return_value=io.BytesIO(response)) as request:
                    source = chrome_source(channel, arch)
                    body = request.call_args.args[0].data.decode()
                    self.assertIn(f'appid="{appid}"', body)
                    self.assertIn(f'arch="{arch}"', body)
                    self.assertIn(f'ap="{arch}"', body)
                    self.assertEqual(source, dict(version=VERSION, url='https://dl.google.com/build/installer.exe',
                                                  sha256=DIGEST, size=123))

    def test_chrome_no_update_fails(self):
        with patch('urllib.request.urlopen', return_value=io.BytesIO(b'<response><app><updatecheck status="noupdate"/></app></response>')):
            with self.assertRaises(ValueError):
                chrome_source('canary')

    def test_edge_uses_full_installer_and_vendor_hash(self):
        url = 'http://msedge.b.tlu.dl.delivery.mp.microsoft.com/filestreamingservice/files/fixture'
        for arch in MACHINES:
            full = dict(FileId=f'MicrosoftEdge_{arch.upper()}_{VERSION}.exe', Url=url,
                        Hashes=dict(Sha256=base64.b64encode(bytes.fromhex(DIGEST)).decode()), SizeInBytes=123)
            for channel in APPIDS:
                replies = [io.BytesIO(json.dumps(dict(ContentId=dict(Version=VERSION))).encode()),
                           io.BytesIO(json.dumps([dict(full, FileId=f'MicrosoftEdge_{arch.upper()}_{VERSION}_159.0.1.0.exe'), full]).encode())]
                with self.subTest(arch=arch, channel=channel), patch('urllib.request.urlopen', side_effect=replies) as request:
                    self.assertEqual(edge_source(channel, arch), dict(version=VERSION, url=url,
                                                                     sha256=DIGEST, size=123))
                    self.assertIn(f'msedge-{channel}-win-{arch}', request.call_args_list[0].args[0].full_url)

    def test_edge_delta_or_wrong_architecture_only_fails(self):
        for arch in MACHINES:
            wrong_arch = next(other for other in MACHINES if other != arch)
            for file_id in (f'MicrosoftEdge_{arch.upper()}_{VERSION}_159.0.1.0.exe',
                            f'MicrosoftEdge_{wrong_arch.upper()}_{VERSION}.exe'):
                replies = [io.BytesIO(json.dumps(dict(ContentId=dict(Version=VERSION))).encode()),
                           io.BytesIO(json.dumps([dict(FileId=file_id)]).encode())]
                with self.subTest(arch=arch, file_id=file_id), patch('urllib.request.urlopen', side_effect=replies), self.assertRaises(ValueError):
                    edge_source('canary', arch)

    def test_download_rejects_wrong_size_or_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'installer.exe'
            path.write_bytes(b'installer fixture')
            source = dict(size=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
            verify_download(path, source)
            for wrong in (dict(source, size=source['size'] + 1), dict(source, sha256=DIGEST)):
                with self.assertRaises(ValueError):
                    verify_download(path, wrong)

    def test_browser_layout_checks_architectures_and_versions(self):
        for arch, machine in MACHINES.items():
            wrong_machine = 0xAA64 if arch == 'x64' else 0x8664
            for browser, name in (('chrome', 'chrome'), ('edge', 'msedge')):
                # Edge can have its installed root entrypoint or only the exe in the version dir.
                for has_root_exe in (False, True) if browser == 'edge' else (True,):
                    with self.subTest(arch=arch, browser=browser, has_root_exe=has_root_exe), tempfile.TemporaryDirectory() as directory:
                        root = Path(directory).resolve()
                        version_dir = root / VERSION; version_dir.mkdir()
                        binary = version_dir / (name + '.dll')
                        versioned_exe = version_dir / (name + '.exe')
                        make_pe(binary, '00', machine=machine)
                        if browser == 'edge':
                            make_pe(versioned_exe, '00', machine=machine)
                        if browser == 'chrome' or has_root_exe:
                            toplevel_exe = root / (name + '.exe')
                            make_pe(toplevel_exe, '00', machine=machine)
                        with patch('fetch_arm64_browser.binary_version', return_value=VERSION):
                            entry = browser_entry(root, browser, VERSION, arch)
                            if browser == 'edge' and not has_root_exe:
                                expected = dict(version=f'{browser} {VERSION} {arch.upper()}',
                                                binary=str(binary), executable=str(versioned_exe))
                            else:
                                executable = root / (name + '.exe')
                                expected = dict(version=f'{browser} {VERSION} {arch.upper()}',
                                                binary=str(binary), executable=str(executable))
                                if browser == 'edge':
                                    expected['application'] = str(root)
                            self.assertEqual(entry, expected)
                            # Wrong machine on all executables should fail (no fallback left)
                            if browser == 'chrome' or has_root_exe:
                                check_exe = root / (name + '.exe')
                                make_pe(check_exe, '00', machine=wrong_machine)
                            if browser == 'edge':
                                make_pe(versioned_exe, '00', machine=wrong_machine)
                            with self.assertRaises(ValueError):
                                browser_entry(root, browser, VERSION, arch)
                            if browser == 'chrome' or has_root_exe:
                                make_pe(check_exe, '00', machine=machine)
                            if browser == 'edge':
                                make_pe(versioned_exe, '00', machine=machine)
                        for versions in ([VERSION, '159.0.1.0'], ['159.0.1.0']):
                            with patch('fetch_arm64_browser.binary_version', side_effect=versions), self.assertRaises(ValueError):
                                browser_entry(root, browser, VERSION, arch)
                        make_pe(binary, '00', machine=wrong_machine)
                        with self.assertRaises(ValueError):
                            browser_entry(root, browser, VERSION, arch)

    def test_ublock_fetch_and_extract_verify_digest_paths_and_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            archive = root / 'ublock.zip'
            manifest = dict(manifest_version=2, name='uBlock Origin', version='1.78.0')
            with zipfile.ZipFile(archive, 'w') as bundle:
                bundle.writestr('uBlock0.chromium/manifest.json', json.dumps(manifest))
                bundle.writestr('uBlock0.chromium/background.html', '<html></html>')
            data = archive.read_bytes()
            source = dict(name='uBlock Origin', version='1.78.0', url='https://example.invalid/ublock.zip',
                          size=len(data), sha256=hashlib.sha256(data).hexdigest())
            # Reuse verified archive without redownloading.
            with patch.object(fetch, 'download', side_effect=AssertionError('existing verified file must not redownload')):
                self.assertEqual(fetch_ublock(archive, source), archive)
            ext_dir, parsed = extract_ublock(archive, root / 'out', source)
            self.assertEqual(ext_dir, root / 'out' / 'uBlock0.chromium')
            self.assertEqual(parsed, manifest)
            # Reject tampered digest or wrong manifest version.
            with self.assertRaises(ValueError):
                extract_ublock(archive, root / 'bad-hash', dict(source, sha256=DIGEST))
            bad_manifest = root / 'bad-manifest.zip'
            with zipfile.ZipFile(bad_manifest, 'w') as bundle:
                bundle.writestr('uBlock0.chromium/manifest.json', json.dumps(dict(manifest, manifest_version=3)))
            bad_bytes = bad_manifest.read_bytes()
            bad_source = dict(source, size=len(bad_bytes), sha256=hashlib.sha256(bad_bytes).hexdigest())
            with self.assertRaisesRegex(ValueError, 'uBlock Origin MV2'):
                extract_ublock(bad_manifest, root / 'bad-mv3', bad_source)
            # Reject path traversal inside archive.
            traversal = root / 'traversal.zip'
            with zipfile.ZipFile(traversal, 'w') as bundle:
                bundle.writestr('../escape.txt', 'nope')
            trav_bytes = traversal.read_bytes()
            trav_source = dict(source, size=len(trav_bytes), sha256=hashlib.sha256(trav_bytes).hexdigest())
            with self.assertRaisesRegex(ValueError, 'unsafe path'):
                extract_ublock(traversal, root / 'bad-trav', trav_source)


if __name__ == '__main__':
    unittest.main()
