"""Fetch complete stock Windows Chrome/Edge copies for browser tests.

Resolve the latest Stable, Beta or Canary from the vendor's update service,
verify the installer SHA-256 and size, and extract without installing it.
Write matrix.json for the existing browser harness. All files stay in _scratch.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from urllib.parse import urlsplit
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

from fetch_chrome_binary import (REPO, PLATFORMS, _pe_machine, binary_version,
                                 download, extract, find_seven_zip, locate_binary)

APPIDS = {
    'stable': '{8a69d345-d564-463c-aff1-a69d9e530f96}',
    'beta': '{8237e44a-0054-442c-b6b6-ea0509993955}',
    'canary': '{4ea16ac7-fd5a-47c3-875b-dbf4a2008c20}',
}

UBLOCK_SOURCE = {
    'name': 'uBlock Origin',
    'version': '1.78.0',
    'url': 'https://github.com/gorhill/uBlock/releases/download/1.78.0/uBlock0_1.78.0.chromium.zip',
    'sha256': '7f2eed1dd9ad6e8d50b7dedfd483c476afa4ae7284cf1dac00472f6460eeb50e',
    'size': 4511118,
}


def chrome_source(channel, arch='arm64'):
    body = (f'<request protocol="3.0"><os platform="win" version="10.0.22000" arch="{arch}"/>'
            f'<app appid="{APPIDS[channel]}" version="" ap="{arch}"><updatecheck/></app></request>').encode()
    request = urllib.request.Request('https://update.googleapis.com/service/update2', data=body,
                                     headers={'Content-Type': 'text/xml'})
    with urllib.request.urlopen(request, timeout=30) as response:
        update = ET.fromstring(response.read()).find('app/updatecheck')
    if update is None or update.get('status') != 'ok':
        raise ValueError(f'Chrome update service did not offer an {arch} installer')
    manifest = update.find('manifest')
    package, = manifest.findall('packages/package')
    base = next((item.get('codebase') for item in update.findall('urls/url')
                 if item.get('codebase', '').startswith('https://dl.google.com/')), None)
    if base is None:
        raise ValueError('Chrome update service did not supply an HTTPS download')
    return dict(version=manifest.get('version'), url=base + package.get('name'),
                sha256=package.get('hash_sha256'), size=int(package.get('size')))


def edge_source(channel, arch='arm64'):
    base = ('https://msedge.api.cdp.microsoft.com/api/v1.1/contents/Browser/namespaces/Default/'
            f'names/msedge-{channel}-win-{arch}/versions/')
    request = urllib.request.Request(base + 'latest?action=select',
        data=b'{"targetingAttributes":{}}', headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(request, timeout=30) as response:
        version = json.load(response)['ContentId']['Version']
    if not re.fullmatch(r'\d+\.\d+\.\d+\.\d+', version):
        raise ValueError('Edge update service supplied an invalid version')
    request = urllib.request.Request(base + version + '/files?action=GenerateDownloadInfo',
                                     data=b'{}', headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(request, timeout=30) as response:
        files = json.load(response)
    # Delta installers require an older installation; only the complete package is usable.
    package = next((item for item in files if item['FileId'] == f'MicrosoftEdge_{arch.upper()}_{version}.exe'), None)
    if package is None:
        raise ValueError(f'Edge update service did not offer a complete {arch} installer')
    # The HTTPS update response authenticates the hash for Microsoft's HTTP delivery URL.
    return dict(version=version, url=package['Url'],
                sha256=base64.b64decode(package['Hashes']['Sha256'], validate=True).hex(),
                size=int(package['SizeInBytes']))


def verify_download(path, source):
    with path.open('rb') as stream:
        actual = hashlib.file_digest(stream, 'sha256').hexdigest()
    if path.stat().st_size != source['size'] or actual != source['sha256']:
        raise ValueError('installer size or SHA-256 differs from the vendor update metadata')


def browser_entry(root, browser, version, arch='arm64'):
    binary_name, executable_name = ('chrome.dll', 'chrome.exe') if browser == 'chrome' else ('msedge.dll', 'msedge.exe')
    platform = {'x64': 'win64', 'x86': 'win', 'arm64': 'win-arm64'}[arch]
    spec = dict(PLATFORMS[platform], binary=binary_name)
    spec.setdefault('machine', 0x14C)
    found = locate_binary(str(root), spec)
    if not found:
        raise ValueError(f'no {arch} {binary_name} in the installer')
    binary = Path(found).resolve()
    application = binary.parent.parent if browser == 'edge' else None
    root_executable = application / executable_name if application else None
    if root_executable and root_executable.is_file() and _pe_machine(root_executable) == spec['machine']:
        executable = root_executable
    else:
        executable = next((parent / executable_name for parent in binary.parents
                           if parent.is_relative_to(root) and (parent / executable_name).is_file()), None)
    if executable is None or _pe_machine(executable) != spec['machine']:
        raise ValueError(f'no matching {arch} {executable_name} beside or above {binary_name}')
    if binary_version(binary) != version or binary_version(executable) != version:
        raise ValueError('extracted browser version differs from the vendor update metadata')
    entry = dict(version=f'{browser} {version} {arch.upper()}', executable=str(executable), binary=str(binary))
    if application and executable == root_executable:
        entry['application'] = str(application)
    return entry


def edge_application_roots():
    roots = []
    for variable in ('ProgramW6432', 'ProgramFiles', 'ProgramFiles(x86)'):
        value = os.environ.get(variable)
        if value:
            root = (Path(value) / 'Microsoft' / 'Edge' / 'Application').resolve()
            if root not in roots:
                roots.append(root)
    return roots


def sha256_file(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def stage_installed_edge(entry, out):
    source_application = Path(entry['application']).resolve()
    staged_application = (Path(out) / 'Application').resolve()
    def ignore(_directory, names):
        return [name for name in names if name.lower() in
                ('secur32.dll', 'secur32.dll.disabled', 'version.dll', 'version.dll.disabled')]
    shutil.copytree(source_application, staged_application, ignore=ignore)
    staged = dict(entry)
    for key in ('executable', 'binary'):
        staged[key] = str(staged_application / Path(entry[key]).resolve().relative_to(source_application))
    staged['application'] = str(staged_application)
    if (sha256_file(staged['executable']) != sha256_file(entry['executable'])
            or sha256_file(staged['binary']) != sha256_file(entry['binary'])):
        raise ValueError('staged Edge application changed during the copy')
    return staged


def installed_edge_entry(arch='arm64', roots=None):
    machines = {'x64': 0x8664, 'x86': 0x14C, 'arm64': 0xAA64}
    if arch not in machines:
        raise ValueError(f'unsupported Edge architecture: {arch}')
    machine = machines[arch]
    errors = []
    search_roots = edge_application_roots() if roots is None else roots
    for application in search_roots:
        application = Path(application).resolve()
        executable = application / 'msedge.exe'
        if not executable.is_file():
            continue
        try:
            if _pe_machine(executable) != machine:
                errors.append(f'{executable} has the wrong PE architecture')
                continue
            version = binary_version(executable)
            binaries = []
            for directory in application.iterdir():
                binary = directory / 'msedge.dll'
                if (directory.is_dir() and binary.is_file() and _pe_machine(binary) == machine
                        and binary_version(binary) == version):
                    binaries.append(binary.resolve())
            if len(binaries) != 1:
                errors.append(f'{application} has {len(binaries)} matching versioned msedge.dll files')
                continue
            return dict(version=f'edge {version} {arch.upper()}', executable=str(executable.resolve()),
                        binary=str(binaries[0]), application=str(application))
        except (OSError, ValueError) as error:
            errors.append(f'{application}: {error}')
    detail = '; '.join(errors) if errors else 'no Edge Application directory was found under Program Files'
    raise ValueError(f'no installed Edge {arch.upper()} application found: {detail}')


def fetch_ublock(dest, source=UBLOCK_SOURCE):
    dest = Path(dest).resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.exists():
        if not download(source['url'], str(dest)):
            raise ValueError('uBlock Origin download failed')
    verify_download(dest, source)
    return dest


def extract_ublock(archive, dest_dir, source=UBLOCK_SOURCE):
    archive = Path(archive).resolve()
    verify_download(archive, source)
    dest_dir = Path(dest_dir).resolve()
    dest_dir.mkdir(parents=True, exist_ok=False)
    with zipfile.ZipFile(archive) as bundle:
        for member in bundle.infolist():
            member_path = Path(member.filename)
            if member_path.is_absolute() or '..' in member_path.parts:
                raise ValueError(f'unsafe path in uBlock Origin archive: {member.filename}')
            target = (dest_dir / member_path).resolve()
            if not target.is_relative_to(dest_dir):
                raise ValueError(f'archive member escapes destination: {member.filename}')
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with bundle.open(member) as src, target.open('wb') as dst:
                    shutil.copyfileobj(src, dst)
    manifests = sorted(dest_dir.rglob('manifest.json'))
    if len(manifests) != 1:
        raise ValueError(f'expected one manifest.json in uBlock Origin archive, found {len(manifests)}')
    extension_dir = manifests[0].parent
    manifest = json.loads(manifests[0].read_text(encoding='utf-8'))
    if (manifest.get('manifest_version') != 2 or manifest.get('name') != source['name']
            or manifest.get('version') != source['version']):
        raise ValueError('extracted extension is not the expected uBlock Origin MV2 release')
    return extension_dir, manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--browser', choices=('chrome', 'edge'))
    parser.add_argument('--channel', choices=tuple(APPIDS))
    parser.add_argument('--arch', choices=('x64', 'x86', 'arm64'), default='arm64')
    parser.add_argument('--source', type=Path, help='replay a recorded vendor source.json instead of querying the current channel')
    parser.add_argument('--installed', action='store_true',
                        help='use the installed Edge Stable Application tree instead of downloading an extracted copy')
    parser.add_argument('--ublock-out', type=Path,
                        help='download and verify the pinned uBlock Origin MV2 Chromium archive into _scratch')
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    try:
        if args.ublock_out:
            ublock_out = args.ublock_out.resolve()
            if not ublock_out.is_relative_to((REPO / '_scratch').resolve()):
                raise ValueError('uBlock Origin downloads must stay beneath _scratch')
            fetched = fetch_ublock(ublock_out)
            print(json.dumps(dict(UBLOCK_SOURCE, path=str(fetched))), flush=True)
            if not args.browser and not args.out:
                return 0
        if not args.browser or not args.channel or not args.out:
            raise ValueError('--browser, --channel and --out are required unless only --ublock-out is used')
        out = args.out.resolve()
        if not out.is_relative_to((REPO / '_scratch').resolve()):
            raise ValueError('browser downloads must stay beneath _scratch')
        out.mkdir(parents=True, exist_ok=False)
        if args.installed:
            if args.browser != 'edge' or args.channel != 'stable':
                raise ValueError('--installed is only valid for Edge Stable')
            source = {}
            if args.source:
                source = json.loads(args.source.read_text(encoding='utf-8-sig'))
                if (source.get('browser'), source.get('channel'), source.get('architecture')) != (
                        args.browser, args.channel, args.arch):
                    raise ValueError(f'recorded source does not match Edge Stable {args.arch}')
                if not source.get('installed'):
                    raise ValueError('recorded source is an extracted package, not an installed Edge matrix')
            entry = installed_edge_entry(args.arch)
            installed_version = entry['version'].split()[1]
            if args.source and installed_version != source['version']:
                raise ValueError(f'runner Edge version {installed_version} differs from recorded Stable {source["version"]}')
            source_application = entry['application']
            entry = stage_installed_edge(entry, out)
            source.update(version=installed_version, browser=args.browser, channel=args.channel,
                          architecture=args.arch, installed=True, source_application=source_application,
                          application=entry['application'], executable_sha256=sha256_file(entry['executable']),
                          binary_sha256=sha256_file(entry['binary']))
            (out / 'source.json').write_text(json.dumps(source, indent=2), encoding='utf-8')
            (out / 'matrix.json').write_text(json.dumps([entry], indent=2), encoding='utf-8')
            print(json.dumps(dict(channel=args.channel, **entry)), flush=True)
            return 0
        seven_zip = find_seven_zip()
        if not seven_zip:
            raise ValueError('7-Zip is required to extract the browser')
        if args.source:
            source = json.loads(args.source.read_text(encoding='utf-8-sig'))
            if (source.get('browser'), source.get('channel'), source.get('architecture')) != (args.browser, args.channel, args.arch):
                raise ValueError('recorded source does not match the requested browser, channel and architecture')
        else:
            source = (chrome_source if args.browser == 'chrome' else edge_source)(args.channel, args.arch)
        url = urlsplit(source['url'])
        edge_delivery = (args.browser == 'edge' and url.scheme == 'http'
                         and (url.hostname or '').endswith('.dl.delivery.mp.microsoft.com'))
        if (not (url.scheme == 'https' or edge_delivery) or source['size'] <= 0
                or not re.fullmatch(r'[0-9a-f]{64}', source['sha256'])
                or not re.fullmatch(r'\d+\.\d+\.\d+\.\d+', source['version'])):
            raise ValueError('vendor update metadata lacks a valid download URL, size, SHA-256 or version')
        source.update(browser=args.browser, channel=args.channel, architecture=args.arch)
        (out / 'source.json').write_text(json.dumps(source, indent=2), encoding='utf-8')
        archive = out / 'installer.exe'
        if not download(source['url'], str(archive)):
            raise ValueError('browser download failed')
        verify_download(archive, source)
        root = Path(extract(str(archive), str(out), seven_zip)).resolve()
        entry = browser_entry(root, args.browser, source['version'], args.arch)
        (out / 'matrix.json').write_text(json.dumps([entry], indent=2), encoding='utf-8')
        print(json.dumps(dict(channel=args.channel, **entry)), flush=True)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, ET.ParseError,
            subprocess.SubprocessError) as error:
        parser.exit(2, f'Windows browser fetch failed: {error}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
