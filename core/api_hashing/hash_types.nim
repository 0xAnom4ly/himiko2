#═══════════════════════════════════════════════════════════════
# API FUNCTION POINTER TYPES
# Type-safe function pointer definitions for runtime-resolved APIs
#═══════════════════════════════════════════════════════════════

import winim/lean

# Memory Management Function Types
type
  VirtualAllocFunc* = proc(
    lpAddress: LPVOID,
    dwSize: SIZE_T,
    flAllocationType: DWORD,
    flProtect: DWORD
  ): LPVOID {.stdcall.}

  VirtualAllocExFunc* = proc(
    hProcess: HANDLE,
    lpAddress: LPVOID,
    dwSize: SIZE_T,
    flAllocationType: DWORD,
    flProtect: DWORD
  ): LPVOID {.stdcall.}

  VirtualFreeFunc* = proc(
    lpAddress: LPVOID,
    dwSize: SIZE_T,
    dwFreeType: DWORD
  ): WINBOOL {.stdcall.}

  VirtualProtectFunc* = proc(
    lpAddress: LPVOID,
    dwSize: SIZE_T,
    flNewProtect: DWORD,
    lpflOldProtect: PDWORD
  ): WINBOOL {.stdcall.}

  VirtualProtectExFunc* = proc(
    hProcess: HANDLE,
    lpAddress: LPVOID,
    dwSize: SIZE_T,
    flNewProtect: DWORD,
    lpflOldProtect: PDWORD
  ): WINBOOL {.stdcall.}

  VirtualQueryFunc* = proc(
    lpAddress: LPCVOID,
    lpBuffer: PMEMORY_BASIC_INFORMATION,
    dwLength: SIZE_T
  ): SIZE_T {.stdcall.}

  VirtualQueryExFunc* = proc(
    hProcess: HANDLE,
    lpAddress: LPCVOID,
    lpBuffer: PMEMORY_BASIC_INFORMATION,
    dwLength: SIZE_T
  ): SIZE_T {.stdcall.}

# Process/Thread Function Types
type
  CreateThreadFunc* = proc(
    lpThreadAttributes: LPSECURITY_ATTRIBUTES,
    dwStackSize: SIZE_T,
    lpStartAddress: LPTHREAD_START_ROUTINE,
    lpParameter: LPVOID,
    dwCreationFlags: DWORD,
    lpThreadId: LPDWORD
  ): HANDLE {.stdcall.}

  CreateRemoteThreadFunc* = proc(
    hProcess: HANDLE,
    lpThreadAttributes: LPSECURITY_ATTRIBUTES,
    dwStackSize: SIZE_T,
    lpStartAddress: LPTHREAD_START_ROUTINE,
    lpParameter: LPVOID,
    dwCreationFlags: DWORD,
    lpThreadId: LPDWORD
  ): HANDLE {.stdcall.}

  OpenProcessFunc* = proc(
    dwDesiredAccess: DWORD,
    bInheritHandle: WINBOOL,
    dwProcessId: DWORD
  ): HANDLE {.stdcall.}

  OpenThreadFunc* = proc(
    dwDesiredAccess: DWORD,
    bInheritHandle: WINBOOL,
    dwThreadId: DWORD
  ): HANDLE {.stdcall.}

  TerminateProcessFunc* = proc(
    hProcess: HANDLE,
    uExitCode: UINT
  ): WINBOOL {.stdcall.}

  TerminateThreadFunc* = proc(
    hThread: HANDLE,
    dwExitCode: DWORD
  ): WINBOOL {.stdcall.}

  SuspendThreadFunc* = proc(
    hThread: HANDLE
  ): DWORD {.stdcall.}

  ResumeThreadFunc* = proc(
    hThread: HANDLE
  ): DWORD {.stdcall.}

  GetThreadContextFunc* = proc(
    hThread: HANDLE,
    lpContext: LPCONTEXT
  ): WINBOOL {.stdcall.}

  SetThreadContextFunc* = proc(
    hThread: HANDLE,
    lpContext: ptr CONTEXT
  ): WINBOOL {.stdcall.}

  QueueUserAPCFunc* = proc(
    pfnAPC: PAPCFUNC,
    hThread: HANDLE,
    dwData: ULONG_PTR
  ): DWORD {.stdcall.}

  WaitForSingleObjectFunc* = proc(
    hHandle: HANDLE,
    dwMilliseconds: DWORD
  ): DWORD {.stdcall.}

  CreateProcessAFunc* = proc(
    lpApplicationName: LPCSTR,
    lpCommandLine: LPSTR,
    lpProcessAttributes: LPSECURITY_ATTRIBUTES,
    lpThreadAttributes: LPSECURITY_ATTRIBUTES,
    bInheritHandles: WINBOOL,
    dwCreationFlags: DWORD,
    lpEnvironment: LPVOID,
    lpCurrentDirectory: LPCSTR,
    lpStartupInfo: LPSTARTUPINFOA,
    lpProcessInformation: LPPROCESS_INFORMATION
  ): WINBOOL {.stdcall.}

# Dynamic Loading Function Types
type
  LoadLibraryAFunc* = proc(
    lpLibFileName: LPCSTR
  ): HMODULE {.stdcall.}

  LoadLibraryWFunc* = proc(
    lpLibFileName: LPCWSTR
  ): HMODULE {.stdcall.}

  GetProcAddressFunc* = proc(
    hModule: HMODULE,
    lpProcName: LPCSTR
  ): pointer {.stdcall.}

  GetModuleHandleAFunc* = proc(
    lpModuleName: LPCSTR
  ): HMODULE {.stdcall.}

  GetModuleHandleWFunc* = proc(
    lpModuleName: LPCWSTR
  ): HMODULE {.stdcall.}

  FreeLibraryFunc* = proc(
    hLibModule: HMODULE
  ): WINBOOL {.stdcall.}

# Memory Operations Function Types
type
  WriteProcessMemoryFunc* = proc(
    hProcess: HANDLE,
    lpBaseAddress: LPVOID,
    lpBuffer: LPCVOID,
    nSize: SIZE_T,
    lpNumberOfBytesWritten: ptr SIZE_T
  ): WINBOOL {.stdcall.}

  ReadProcessMemoryFunc* = proc(
    hProcess: HANDLE,
    lpBaseAddress: LPCVOID,
    lpBuffer: LPVOID,
    nSize: SIZE_T,
    lpNumberOfBytesRead: ptr SIZE_T
  ): WINBOOL {.stdcall.}

  RtlMoveMemoryFunc* = proc(
    Destination: PVOID,
    Source: pointer,
    Length: SIZE_T
  ) {.stdcall.}

  RtlCopyMemoryFunc* = proc(
    Destination: PVOID,
    Source: pointer,
    Length: SIZE_T
  ) {.stdcall.}

  RtlZeroMemoryFunc* = proc(
    Destination: PVOID,
    Length: SIZE_T
  ) {.stdcall.}

# Fiber Function Types
type
  CreateFiberFunc* = proc(
    dwStackSize: SIZE_T,
    lpStartAddress: pointer,
    lpParameter: LPVOID
  ): LPVOID {.stdcall.}

  ConvertThreadToFiberFunc* = proc(
    lpParameter: LPVOID
  ): LPVOID {.stdcall.}

  SwitchToFiberFunc* = proc(
    lpFiber: LPVOID
  ) {.stdcall.}

  DeleteFiberFunc* = proc(
    lpFiber: LPVOID
  ) {.stdcall.}

# Debugging/Anti-Debug Function Types
type
  IsDebuggerPresentFunc* = proc(): WINBOOL {.stdcall.}

  CheckRemoteDebuggerPresentFunc* = proc(
    hProcess: HANDLE,
    pbDebuggerPresent: ptr WINBOOL
  ): WINBOOL {.stdcall.}

# Handle/Object Function Types
type
  CloseHandleFunc* = proc(
    hObject: HANDLE
  ): WINBOOL {.stdcall.}

  DuplicateHandleFunc* = proc(
    hSourceProcessHandle: HANDLE,
    hSourceHandle: HANDLE,
    hTargetProcessHandle: HANDLE,
    lpTargetHandle: LPHANDLE,
    dwDesiredAccess: DWORD,
    bInheritHandle: WINBOOL,
    dwOptions: DWORD
  ): WINBOOL {.stdcall.}

# Other Utility Function Types
type
  GetLastErrorFunc* = proc(): DWORD {.stdcall.}

  SleepFunc* = proc(
    dwMilliseconds: DWORD
  ) {.stdcall.}

  FlushInstructionCacheFunc* = proc(
    hProcess: HANDLE,
    lpBaseAddress: LPCVOID,
    dwSize: SIZE_T
  ): WINBOOL {.stdcall.}
