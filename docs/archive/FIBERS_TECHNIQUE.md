# Windows Fibers Execution Technique

This document describes the Windows Fibers execution technique and its combination with Caro-Kann memory scan evasion implemented in PurpleShade.

## Overview

**Windows Fibers** is a user-mode cooperative multitasking mechanism that provides:
1. **User-mode threading** - Fibers are scheduled entirely in user-mode (no kernel involvement)
2. **EDR blind spot** - Kernel drivers and EDR hooks **cannot see fiber switches** (SwitchToFiber)
3. **Manual scheduling** - Application controls when fiber switches occur via `SwitchToFiber()`

Unlike threads (which involve kernel-mode scheduling), **fiber switches happen entirely in user-mode** using the Fiber Local Storage (FLS) and manual context switching. This makes them invisible to:
- Kernel-mode EDR drivers
- Thread creation monitoring (no `NtCreateThreadEx` calls)
- Userland hooks on thread APIs

## Technique Combinations

PurpleShade supports **4 Fibers implementations**:

### 1. Plain Fibers Execution
**Command**: `--fibers`

**Description**: Converts the current thread to a fiber, creates a new fiber pointing to shellcode, and switches execution to it. No thread creation APIs are called.

**Execution Flow**:
- Convert current thread to fiber: `ConvertThreadToFiber(nil)`
- Allocate memory for shellcode:
  - **With syscalls**: `NtAllocateVirtualMemory(PAGE_EXECUTE_READWRITE)`
  - **Without syscalls**: `VirtualAlloc(PAGE_EXECUTE_READWRITE)`
- Write shellcode to memory: `copyMem(shellcodeAddr, shellcode)`
- Create fiber with shellcode as entry point: `CreateFiber(0, shellcodeAddr, nil)`
- Switch to fiber (**USER-MODE ONLY**): `SwitchToFiber(shellcodeFiber)`
- Shellcode executes in fiber context
- Cleanup: `DeleteFiber(shellcodeFiber)`, `VirtualFree(shellcodeAddr)`

**Memory Layout**:
- RWX shellcode memory region
- Fiber stack (managed by Windows)
- No additional memory regions needed

**APIs Used**:
- `ConvertThreadToFiber` (WinAPI - kernel32)
- `CreateFiber` (WinAPI - kernel32)
- `SwitchToFiber` (WinAPI - kernel32) **← USER-MODE ONLY, INVISIBLE TO EDR**
- `DeleteFiber` (WinAPI - kernel32)
- `VirtualAlloc` or `NtAllocateVirtualMemory` (syscall if enabled)
- `VirtualFree` (WinAPI)
- `copyMem` (intrinsic)

**Evasion Benefits**:
- ✅ No `CreateThread` or `NtCreateThreadEx` calls
- ✅ Fiber switches invisible to kernel drivers
- ✅ No remote process operations
- ✅ Can use syscalls for memory operations (bypasses userland hooks)

---

### 2. Fibers + Caro-Kann (MAXIMUM STEALTH)
**Command**: `--fibers --caro-kann --indirect-syscalls`

**Description**: Combines Fibers execution with Caro-Kann memory scan evasion. The fiber executes a decryptor stub that sleeps, decrypts the shellcode, and jumps to it. This provides both user-mode execution invisibility AND time-delayed decryption.

**Execution Flow**:
- XOR encrypt shellcode with random 32-bit key
- Convert current thread to fiber: `ConvertThreadToFiber(nil)`
- Allocate RW memory for encrypted shellcode:
  - **With syscalls**: `NtAllocateVirtualMemory(PAGE_READWRITE)`
  - **Without syscalls**: `VirtualAlloc(PAGE_READWRITE)`
- Write encrypted shellcode to memory
- Load Caro-Kann decryptor stub (1536 bytes from `decryptprotect.bin`)
- Patch stub with 4 eggs (dynamic egg hunting):
  - **Egg 1** (`0x88` x 6): Encrypted shellcode address
  - **Egg 2** (`0x49 0xBA 0x00` x 8 `0x41 0xFF 0xE2`): Jump address
  - **Egg 3** (`0xDE 0xAD 0x10 0xAF`): Shellcode size (DWORD)
  - **Egg 4** (`0x14 0xFF 0x13 0xDE`): XOR decryption key (DWORD)
- Allocate RW memory for patched stub:
  - **With syscalls**: `NtAllocateVirtualMemory(PAGE_READWRITE)`
  - **Without syscalls**: `VirtualAlloc(PAGE_READWRITE)`
- Write patched stub to memory
- Change stub protection to RX:
  - **With syscalls**: `NtProtectVirtualMemory(PAGE_EXECUTE_READ)`
  - **Without syscalls**: `VirtualProtect(PAGE_EXECUTE_READ)`
- Create fiber with decryptor stub as entry point: `CreateFiber(0, stubAddr, nil)`
- Switch to fiber (**USER-MODE ONLY**): `SwitchToFiber(caroFiber)`
- **Caro-Kann stub executes in fiber context**:
  1. Sleep for configurable time (default 10s, configurable via `--caro-sleep MS`)
  2. XOR decrypt shellcode in place using embedded key
  3. Change shellcode memory protection to RX: `VirtualProtect(shellcode, PAGE_EXECUTE_READ)`
  4. Jump to decrypted shellcode
- Cleanup: `DeleteFiber(caroFiber)`, `VirtualFree(encryptedAddr)`, `VirtualFree(stubAddr)`

**Memory Layout During Sleep**:
- **RW encrypted shellcode** (appears as random data)
- **RX decryptor stub** (clean, executable code)
- **No RWX regions** (never uses RWX memory)

**APIs/Syscalls Used**:
- `ConvertThreadToFiber` (WinAPI)
- `CreateFiber` (WinAPI)
- `SwitchToFiber` (WinAPI) **← USER-MODE ONLY, INVISIBLE TO EDR**
- `DeleteFiber` (WinAPI)
- `NtAllocateVirtualMemory` (syscall - twice: for encrypted shellcode and stub)
- `NtProtectVirtualMemory` (syscall - to protect stub to RX)
- `VirtualAlloc` (WinAPI fallback - if syscalls disabled)
- `VirtualProtect` (WinAPI fallback or used by stub for shellcode protection)
- `VirtualFree` (WinAPI)
- `Sleep` (WinAPI - in decryptor stub)
- `copyMem` (intrinsic)

**Evasion Benefits** (MAXIMUM STEALTH):
- ✅ No `CreateThread` or thread creation syscalls
- ✅ Fiber switches invisible to kernel drivers
- ✅ Time-delayed decryption evades memory scans
- ✅ Never uses RWX memory regions
- ✅ Shellcode encrypted during sleep period
- ✅ Syscall support for memory operations (bypasses userland hooks)
- ✅ User-mode only execution (no kernel transitions for fiber switching)

---

### 3. Fibers + Module Stomping
**Command**: `--fibers --module-stomping --indirect-syscalls`

**Description**: Combines Fibers execution with Module Stomping for memory attribution. Maps combase.dll, stomps the entry point with shellcode, then executes via fiber (no thread creation).

**Execution Flow**:
- Convert current thread to fiber: `ConvertThreadToFiber(nil)`
- Open DLL file: `CreateFileW("C:\\Windows\\System32\\combase.dll")`
- Create image section: `NtCreateSection(hFile, SEC_IMAGE)`
- Map DLL into current process: `NtMapViewOfSection(hSection, GetCurrentProcess())`
- Parse PE headers to find entry point RVA
- Change entry point protection: `VirtualProtect(entryPoint, PAGE_READWRITE)`
- Write shellcode to entry point: `copyMem(entryPoint, shellcode)`
- Restore protection: `VirtualProtect(entryPoint, originalProtection)`
- Create fiber pointing to stomped entry point: `CreateFiber(0, entryPoint, nil)`
- Switch to fiber (**USER-MODE ONLY**): `SwitchToFiber(shellcodeFiber)`
- Shellcode executes from combase.dll via fiber (memory attribution)
- Cleanup: `DeleteFiber(shellcodeFiber)`, `NtClose(hSection)`

**Memory Attribution**: Shellcode executes from combase.dll address space

**APIs/Syscalls Used**:
- `ConvertThreadToFiber` (WinAPI)
- `CreateFiber` (WinAPI)
- `SwitchToFiber` (WinAPI) **← USER-MODE ONLY, INVISIBLE TO EDR**
- `DeleteFiber` (WinAPI)
- `CreateFileW` (WinAPI)
- `NtCreateSection` (syscall - requires `SEC_IMAGE` flag)
- `NtMapViewOfSection` (syscall)
- `VirtualProtect` (WinAPI)
- `copyMem` (intrinsic)
- `NtClose` (syscall)

**Evasion Benefits**:
- ✅ No `CreateThread` or `NtCreateThreadEx` calls
- ✅ Fiber switches invisible to kernel drivers
- ✅ Memory attribution to legitimate DLL (combase.dll)
- ✅ User-mode only execution (no kernel transitions for fiber switching)
- ✅ Syscall support for section mapping (bypasses userland hooks)

---

### 4. Fibers + Module Stomping + Caro-Kann (ULTIMATE STEALTH)
**Command**: `--fibers --module-stomping --caro-kann --indirect-syscalls`

**Description**: Ultimate stealth combination that merges all three techniques: user-mode Fibers execution, Module Stomping for memory attribution, and Caro-Kann for time-delayed decryption. The fiber executes a Caro-Kann decryptor stub from combase.dll that sleeps, decrypts, and jumps to shellcode.

**Execution Flow**:
- XOR encrypt shellcode with random 32-bit key
- Convert current thread to fiber: `ConvertThreadToFiber(nil)`
- Allocate RW memory for encrypted shellcode: `NtAllocateVirtualMemory(PAGE_READWRITE)`
- Write encrypted shellcode to memory
- Load Caro-Kann decryptor stub (1536 bytes from `decryptprotect.bin`)
- Open DLL file: `CreateFileW("C:\\Windows\\System32\\combase.dll")`
- Create image section: `NtCreateSection(hFile, SEC_IMAGE)`
- Map DLL into current process: `NtMapViewOfSection(hSection, GetCurrentProcess())`
- Parse PE headers to find entry point
- Patch Caro-Kann stub with 4 eggs:
  - **Egg 1**: Encrypted shellcode address
  - **Egg 2**: Jump address after decryption
  - **Egg 3**: Shellcode size
  - **Egg 4**: XOR decryption key
- Change entry point protection: `VirtualProtect(entryPoint, PAGE_READWRITE)`
- Write patched stub to entry point: `copyMem(entryPoint, patchedStub)`
- Restore protection: `VirtualProtect(entryPoint, originalProtection)`
- Create fiber pointing to stomped entry point: `CreateFiber(0, entryPoint, nil)`
- Switch to fiber (**USER-MODE ONLY**): `SwitchToFiber(caroFiber)`
- Caro-Kann stub executes from combase.dll via fiber
- Stub sleeps for configurable time (default 10s): `Sleep(CARO_SLEEP_MS)`
- Stub XOR decrypts shellcode in place
- Stub protects shellcode to RX: `VirtualProtect(shellcode, PAGE_EXECUTE_READ)`
- Stub jumps to decrypted shellcode
- Cleanup: `DeleteFiber(caroFiber)`, `VirtualFree(encryptedAddr)`, `NtClose(hSection)`

**Memory Layout During Sleep**:
- **RW encrypted shellcode** (appears as random data)
- **RX decryptor stub** in combase.dll (clean, executable code)
- **No RWX regions** (never uses RWX memory)

**APIs/Syscalls Used**:
- `ConvertThreadToFiber` (WinAPI)
- `CreateFiber` (WinAPI)
- `SwitchToFiber` (WinAPI) **← USER-MODE ONLY, INVISIBLE TO EDR**
- `DeleteFiber` (WinAPI)
- `CreateFileW` (WinAPI)
- `NtAllocateVirtualMemory` (syscall - for encrypted shellcode)
- `NtCreateSection` (syscall - with `SEC_IMAGE`)
- `NtMapViewOfSection` (syscall)
- `VirtualProtect` (WinAPI - twice: for stub write and shellcode protection)
- `copyMem` (intrinsic)
- `Sleep` (WinAPI - in decryptor stub)
- `VirtualFree` (WinAPI)
- `NtClose` (syscall)

**Evasion Benefits** (ULTIMATE STEALTH):
- ✅ No `CreateThread` - Fiber execution
- ✅ Fiber switches invisible to kernel drivers
- ✅ Memory attribution to legitimate DLL (combase.dll)
- ✅ Time-delayed decryption evades memory scans
- ✅ Never uses RWX memory regions
- ✅ Shellcode encrypted during initial scans
- ✅ User-mode only execution (no kernel transitions for fiber switching)
- ✅ Syscall support for all critical memory operations (bypasses userland hooks)

---

## Implementation Details

### Code Structure

**File**: `purpleshade_single.nim`

**Flag Definition** (Line 104):
```nim
USE_FIBERS = defined(useFibers)                 # Windows Fibers execution (user-mode only)
```

**API Declarations** (Lines 142-163):
```nim
when defined(LOADER):
  when USE_FIBERS:
    type LPFIBER_START_ROUTINE = proc(lpFiberParameter: LPVOID) {.stdcall.}

    proc ConvertThreadToFiber(lpParameter: LPVOID): LPVOID
      {.stdcall, dynlib: "kernel32", importc: "ConvertThreadToFiber".}

    proc CreateFiber(dwStackSize: SIZE_T, lpStartAddress: LPFIBER_START_ROUTINE, lpParameter: LPVOID): LPVOID
      {.stdcall, dynlib: "kernel32", importc: "CreateFiber".}

    proc SwitchToFiber(lpFiber: LPVOID)
      {.stdcall, dynlib: "kernel32", importc: "SwitchToFiber".}

    proc DeleteFiber(lpFiber: LPVOID)
      {.stdcall, dynlib: "kernel32", importc: "DeleteFiber".}
```

**Implementations**:
1. **Plain Fibers** (Lines 3107-3191): `proc fibersExecute(shellcode: seq[byte]): bool`
2. **Fibers + Caro-Kann** (Lines 3193-3457): `proc fibersCaroKann(shellcode: seq[byte], xorKey: uint32): bool`
3. **Fibers + Module Stomping** (Lines 3482-3566): `proc fibersModuleStomp(shellcode: seq[byte], dllPath: string): bool`
4. **Fibers + Module Stomping + Caro-Kann** (Lines 3570-3707): `proc fibersModuleStompCaroKann(shellcode: seq[byte], dllPath: string, xorKey: uint32): bool`

**Main Execution Flow** (Lines 5867-5935):
```nim
when USE_FIBERS:
  # Check for Fibers combinations (prioritize triple combo > dual > plain)
  when USE_MODULE_STOMPING and USE_CARO_KANN:
    # FIBERS + MODULE STOMPING + CARO-KANN: Ultimate stealth combination
    var xorKey: uint32 = cast[uint32](rand(high(int)))

    if not fibersModuleStompCaroKann(shellcode, MODULE_STOMP_DLL, xorKey):
      quit(1)

  elif USE_MODULE_STOMPING:
    # FIBERS + MODULE STOMPING: Memory attribution + user-mode execution
    if not fibersModuleStomp(shellcode, MODULE_STOMP_DLL):
      quit(1)

  elif USE_CARO_KANN:
    # FIBERS + CARO-KANN: Maximum stealth combination
    var xorKey: uint32 = cast[uint32](rand(high(int)))
    if not fibersCaroKann(shellcode, xorKey):
      quit(1)

  else:
    # PLAIN FIBERS: Simple fiber execution
    if not fibersExecute(shellcode):
      quit(1)
```

**Builder CLI Integration** (Line 5983, 6038, 6210, 6473):
- `fibers: bool` added to BuildConfig
- `--fibers` flag in help text
- `-d:useFibers` compile flag added when enabled
- Flag parsing in command line handler

### Syscall Support

**Memory Operations**:
- **VirtualAlloc** → `NtAllocateVirtualMemory` (when syscalls enabled)
- **VirtualProtect** → `NtProtectVirtualMemory` (when syscalls enabled)
- **VirtualFree** → Remains WinAPI (no `NtFreeVirtualMemory` wrapper)

**Syscall Routing** (Lines 689-712 in syscall wrapper):
```nim
when USE_INDIRECT_SYSCALLS:
  # Indirect: Uses doSyscall (Freshy Calls trampoline)
  return doSyscall(info.ssn, info.address, ...)

elif USE_DIRECT_SYSCALLS:
  # Direct: Uses syscall6 (Hell's Gate)
  return syscall6(info.ssn, ...)

else:
  # Fallback to Windows API
  let allocAddr = VirtualAlloc(...)
```

**The Fiber APIs themselves (ConvertThreadToFiber, CreateFiber, SwitchToFiber, DeleteFiber) are user-mode only and have no syscall equivalents** - they manage the fiber scheduler entirely in user-space.

### Testing Results

All combinations tested successfully with `calc.bin` payload:
- ✅ Plain Fibers (WinAPI memory operations)
- ✅ Plain Fibers + indirect syscalls (Halo's Gate/Freshy Calls)
- ✅ Plain Fibers + direct syscalls (Hell's Gate)
- ✅ Fibers + Caro-Kann (WinAPI memory operations, 5s sleep)
- ✅ Fibers + Caro-Kann + indirect syscalls (MAXIMUM STEALTH, 5s sleep)
- ✅ Fibers + Caro-Kann + direct syscalls (5s sleep)
- ✅ Fibers + Module Stomping + indirect syscalls (memory attribution to combase.dll)
- ✅ Fibers + Module Stomping + Caro-Kann + indirect syscalls (ULTIMATE STEALTH, 5s sleep)
- ✅ Caro-Kann sleep configurable (tested 1s, 5s, 10s via `--caro-sleep` flag)

**Note**: Segmentation faults after execution are expected with `calc.bin` since the shellcode doesn't return properly from fibers.

---

## GUI Integration

**Status**: ✅ Fully integrated

**GUI Location**: `purpleshade_gui.html`

**Checkbox** (Lines 252-259):
- Label: "Windows Fibers Execution"
- Description: "User-mode threading - kernel drivers CANNOT see fiber switches!"
- Badge: "Local Only" (blue)
- Tooltip: "User-mode cooperative multitasking - fiber switches invisible to kernel drivers (EDR blind spot)"

**Validation Logic** (Lines 1442-1537):
- Fibers requires local execution mode
- Fibers incompatible with WTH, Process Hollowing, Callbacks (EnumDisplayMonitors, EnumFontFamilies, EnumSystemLocales)
- Fibers **compatible** with Caro-Kann and Module Stomping
- When Fibers enabled, execution mode forced to local

**Flow Visualization** (Lines 858-926):
- Plain Fibers: 10 steps showing ConvertThreadToFiber → CreateFiber → SwitchToFiber flow
- Fibers + Caro-Kann: 18 steps showing encryption → fiber creation → time-delayed decryption flow
- Fibers + Module Stomping: 14 steps showing DLL mapping → entry point stomping → fiber execution from combase.dll
- Fibers + Module Stomping + Caro-Kann: 21 steps showing DLL mapping → stub stomping → time-delayed decryption from combase.dll
- Includes ⚠️ warning: "EDR kernel drivers CANNOT see this fiber switch!"

**Technique Summary Display** (Lines 1591-1597):
- Displays "Fibers + Module Stomping + Caro-Kann" for triple combo
- Displays "Fibers + Module Stomping" for dual combo
- Displays "Fibers + Caro-Kann" for Caro-Kann only combo
- Displays "Fibers Execution" for plain Fibers

---

## Security & Detection Considerations

### Why Fibers?

1. **User-mode execution**: Fiber switches use `SwitchToFiber()` which updates the fiber context (registers, stack pointer) entirely in user-mode
2. **No kernel transitions**: Unlike `CreateThread` which calls `NtCreateThreadEx` (kernel syscall), fibers don't involve the kernel
3. **EDR blind spot**: Kernel-mode EDR drivers monitor syscalls - fiber switches don't make syscalls

### Detection Vectors

**Potential detections**:
- Unusual API sequence: `ConvertThreadToFiber` followed by `CreateFiber` + `SwitchToFiber`
- RWX memory allocation (plain Fibers without Caro-Kann)
- Memory scans detecting shellcode signatures (mitigated by Caro-Kann)
- Behavioral detection of fiber usage by process type

**Evasion Against**:
- ✅ Thread creation monitoring (`CreateThread`, `NtCreateThreadEx`)
- ✅ Kernel-mode EDR hooks (fiber switches are user-mode only)
- ✅ Remote process injection detection (everything happens locally)
- ✅ Memory scans during sleep period (Fibers + Caro-Kann)
- ✅ RWX memory detection (Fibers + Caro-Kann never uses RWX)
- ✅ Userland API hooking (when combined with syscalls)

---

## Build Commands Reference

```bash
# Plain Fibers (WinAPI memory operations)
./purpleshade_builder.exe build -i calc.bin -o payload.exe --fibers

# Fibers + indirect syscalls
./purpleshade_builder.exe build -i calc.bin -o payload.exe --fibers --indirect-syscalls

# Fibers + direct syscalls (Hell's Gate)
./purpleshade_builder.exe build -i calc.bin -o payload.exe --fibers --direct-syscalls

# Fibers + Caro-Kann (default 10s sleep)
./purpleshade_builder.exe build -i calc.bin -o payload.exe --fibers --caro-kann

# Fibers + Caro-Kann + indirect syscalls (custom sleep)
./purpleshade_builder.exe build -i calc.bin -o payload.exe --fibers --caro-kann --indirect-syscalls --caro-sleep 15000

# Fibers + Module Stomping (memory attribution)
./purpleshade_builder.exe build -i calc.bin -o payload.exe --fibers --module-stomping --indirect-syscalls

# ULTIMATE STEALTH - Fibers + Module Stomping + Caro-Kann (all three techniques)
./purpleshade_builder.exe build -i calc.bin -o payload.exe --fibers --module-stomping --caro-kann --indirect-syscalls --caro-sleep 10000

# With debug output
./purpleshade_builder.exe build -i calc.bin -o payload.exe --fibers --caro-kann --indirect-syscalls --debug
```

---

## Limitations

1. **Local execution only**: Fibers cannot be used for remote process injection (fibers are process-local)
2. **Incompatible with some techniques**: Cannot combine with WTH, Process Hollowing, or Callbacks (EnumDisplayMonitors, EnumFontFamilies, EnumSystemLocales)
3. **Compatible techniques**: Can combine with Caro-Kann and Module Stomping for enhanced evasion
4. **Process-specific**: Some security products may flag fiber usage in unexpected process types
5. **User-mode only**: While this is a benefit for evasion, it means fibers don't provide process isolation

---

## References

- **Microsoft Docs**: [Fibers](https://learn.microsoft.com/en-us/windows/win32/procthread/fibers)
- **PurpleShade Version**: Main branch (purpleshade_single.nim)
- **Implementation Date**: 2025-11-11
- **Stealth Rating**:
  - 9.5/10 (Fibers + Caro-Kann + Indirect Syscalls)
  - **10/10 (Fibers + Module Stomping + Caro-Kann + Indirect Syscalls) - ULTIMATE STEALTH**

---

## Related Techniques

- **Caro-Kann Memory Scan Evasion**: Time-delayed XOR decryption (see ROADMAP.md)
- **Module Stomping**: Memory attribution technique (see MODULE_STOMPING_COMBOS.md)
- **Indirect Syscalls**: Halo's Gate/Freshy Calls (see STEALTH_COMPARISON.md)
