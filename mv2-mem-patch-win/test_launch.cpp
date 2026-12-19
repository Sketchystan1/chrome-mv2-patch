// Test-only tool: start the browser named on the command line with the registry-isolation test DLL.
// Closing this tool stops that test browser and its remaining child processes.
#define NOMINMAX
#include <windows.h>
#include <array>
#include <iostream>
#include <string>
#include "detours.h"

static std::wstring quote(const wchar_t* text) {
  std::wstring result = L"\"";
  size_t slashes = 0;
  for (; *text; ++text) {
    if (*text == L'\\') { ++slashes; continue; }
    result.append(slashes * (*text == L'"' ? 2 : 1), L'\\'); slashes = 0;
    if (*text == L'"') result += L'\\';
    result += *text;
  }
  result.append(slashes * 2, L'\\'); result += L'"';
  return result;
}
int wmain(int argc, wchar_t** argv) {
  if (argc < 3) { std::cerr << "usage: test-launch <registry-test.dll> [--proxy=<secur32.dll>] [--desktop=<name>] <browser.exe> [arguments]\n"; return 2; }
  int executable = 2;
  wchar_t* desktop = nullptr;
  const wchar_t* proxy = nullptr;
  while (executable < argc) {
    if (wcsncmp(argv[executable], L"--desktop=", 10) == 0) {
      desktop = argv[executable] + 10;
    } else if (wcsncmp(argv[executable], L"--proxy=", 8) == 0) {
      proxy = argv[executable] + 8;
    } else {
      break;
    }
    ++executable;
  }
  if (executable >= argc || (desktop && !*desktop) || (proxy && !*proxy)) return 2;
  auto ansiPath = [](const wchar_t* path, std::string& output) {
    int length = WideCharToMultiByte(CP_ACP, WC_NO_BEST_FIT_CHARS, path, -1, nullptr, 0, nullptr, nullptr);
    BOOL substituted = FALSE;
    output.resize(length);
    return length && WideCharToMultiByte(CP_ACP, WC_NO_BEST_FIT_CHARS, path, -1,
        output.data(), length, nullptr, &substituted) && !substituted;
  };
  std::array<std::string, 2> injectedStorage;
  std::array<LPCSTR, 2> injected{};
  DWORD injectedCount = 0;
  if (proxy && !ansiPath(proxy, injectedStorage[injectedCount])) {
    std::cerr << "proxy path cannot be represented in the system code page\n"; return 2;
  }
  if (proxy) {
    injected[injectedCount] = injectedStorage[injectedCount].c_str();
    ++injectedCount;
  }
  if (!ansiPath(argv[1], injectedStorage[injectedCount])) {
    std::cerr << "registry shim path cannot be represented in the system code page\n"; return 2;
  }
  injected[injectedCount] = injectedStorage[injectedCount].c_str();
  ++injectedCount;
  std::wstring command;
  for (int n = executable; n < argc; ++n) { if (n != executable) command += L' '; command += quote(argv[n]); }
  HANDLE job = CreateJobObjectW(nullptr, nullptr);
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{}; limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  if (!job || !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof limits)) return 2;
  STARTUPINFOW start{}; start.cb = sizeof(start); start.lpDesktop = desktop;
  PROCESS_INFORMATION process{};
  if (!DetourCreateProcessWithDllsW(argv[executable], command.data(), nullptr, nullptr, FALSE,
      CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &start, &process,
      injectedCount, injected.data(), nullptr)) {
    std::cerr << "Cannot create test process: " << GetLastError() << '\n'; CloseHandle(job); return 2;
  }
  if (!AssignProcessToJobObject(job, process.hProcess)) {
    TerminateProcess(process.hProcess, 2); CloseHandle(process.hThread); CloseHandle(process.hProcess); CloseHandle(job); return 2;
  }
  std::cout << process.dwProcessId << std::endl;
  ResumeThread(process.hThread); CloseHandle(process.hThread);
  WaitForSingleObject(process.hProcess, INFINITE);
  DWORD code = 1; GetExitCodeProcess(process.hProcess, &code);
  CloseHandle(process.hProcess); CloseHandle(job);
  return static_cast<int>(code);
}
