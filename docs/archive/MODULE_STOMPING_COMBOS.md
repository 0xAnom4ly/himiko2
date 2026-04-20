# Module Stomping Technique Combinations

This document describes the Module Stomping technique and its combinations with Caro-Kann memory scan evasion and Callback execution methods implemented in PurpleShade.

## Overview

**Module Stomping** is a self-injection technique that provides memory attribution to a legitimate DLL (combase.dll) by:
1. Mapping a legitimate DLL into the current process using `NtCreateSection` with `SEC_IMAGE` flag
2. Overwriting the DLL's entry point with shellcode or a decryptor stub
3. Executing the shellcode, which now appears to originate from the legitimate DLL

This technique cannot be achieved with standard WinAPI functions like `CreateFileMappingW` because they don't support the `SEC_IMAGE` flag, which is required to map a DLL as a proper PE image. Therefore, **Module Stomping requires syscalls** (either direct or indirect).

## Technique Combinations

PurpleShade supports **5 Module Stomping implementations**:

### 1. Plain Module Stomping
**Command**: `--module-stomping --indirect-syscalls`

**Description**: Basic Module Stomping that maps combase.dll and stomps the entry point with raw shellcode, then executes via `NtCreateThreadEx`.

**Execution Flow**:
- Open DLL file: `CreateFileW("C:\\Windows\\System32\\combase.dll")`
- Create image section: `NtCreateSection(hFile, SEC_IMAGE)`
- Map DLL into current process: `NtMapViewOfSection(hSection, GetCurrentProcess())`
- Parse PE headers to find entry point RVA
- Change entry point protection: `VirtualProtect(entryPoint, PAGE_READWRITE)`
- Write shellcode to entry point: `copyMem(entryPoint, shellcode)`
- Restore protection: `VirtualProtect(entryPoint, originalProtection)`
- Execute: `NtCreateThreadEx(entryPoint)`

**Memory Attribution**: Shellcode executes from combase.dll address space

**APIs/Syscalls Used**:
- `CreateFileW` (WinAPI)
- `NtCreateSection` (syscall - requires `SEC_IMAGE` flag)
- `NtMapViewOfSection` (syscall)
- `VirtualProtect` (WinAPI)
- `copyMem` (intrinsic)
- `NtCreateThreadEx` (syscall)
- `NtClose` (syscall)

---

### 2. Module Stomping + Caro-Kann
**Command**: `--module-stomping --caro-kann --indirect-syscalls`

**Description**: Combines Module Stomping with Caro-Kann memory scan evasion. Instead of stomping the entry point with raw shellcode, it writes a **Caro-Kann decryptor stub** (1536 bytes) that sleeps, decrypts, and executes the shellcode.

**Execution Flow**:
- Load Caro-Kann decryptor stub (1536 bytes)
- XOR encrypt shellcode with random 32-bit key
- Allocate RW memory for encrypted shellcode: `NtAllocateVirtualMemory(PAGE_READWRITE)`
- Open DLL file: `CreateFileW("C:\\Windows\\System32\\combase.dll")`
- Create image section: `NtCreateSection(hFile, SEC_IMAGE)`
- Map DLL into current process: `NtMapViewOfSection(hSection, GetCurrentProcess())`
- Parse PE headers to find entry point
- Patch Caro-Kann stub with:
  - Encrypted shellcode address
  - Shellcode size
  - XOR decryption key
  - Jump address
- Change entry point protection: `VirtualProtect(entryPoint, PAGE_READWRITE)`
- Write decryptor stub to entry point: `copyMem(entryPoint, patchedStub)`
- Restore protection: `VirtualProtect(entryPoint, originalProtection)`
- Execute: `NtCreateThreadEx(entryPoint)` → thread starts at Caro-Kann stub
- Stub sleeps for configurable time (default 10s): `Sleep(CARO_SLEEP_MS)`
- Stub decrypts shellcode with XOR key
- Stub protects shellcode to RX: `VirtualProtect(shellcode, PAGE_EXECUTE_READ)`
- Stub jumps to decrypted shellcode

**Memory Attribution**: Decryptor stub executes from combase.dll address space

**Evasion Benefits**:
- During sleep: Memory scanner sees RW encrypted blob + RX legitimate stub in combase.dll
- Never has RWX memory regions
- Shellcode only decrypted after configurable delay
- Time-based evasion against kernel memory scans

**APIs/Syscalls Used**:
- `CreateFileW` (WinAPI)
- `NtAllocateVirtualMemory` (syscall - for encrypted shellcode)
- `NtCreateSection` (syscall - with `SEC_IMAGE`)
- `NtMapViewOfSection` (syscall)
- `VirtualProtect` (WinAPI - twice: for stub write and shellcode protection)
- `copyMem` (intrinsic)
- `NtCreateThreadEx` (syscall)
- `Sleep` (WinAPI - in decryptor stub)
- `NtClose` (syscall)

---

### 3. Module Stomping + Callback (EnumDisplayMonitors / EnumFontFamilies / EnumSystemLocales)
**Commands**:
- `--module-stomping --enum-monitors --indirect-syscalls`
- `--module-stomping --enum-fonts --indirect-syscalls`
- `--module-stomping --enum-locales --indirect-syscalls`

**Description**: Combines Module Stomping with callback execution. Stomps the entry point with raw shellcode, then executes it via Windows callback APIs instead of `CreateThread`.

**Execution Flow (EnumDisplayMonitors)**:
- Open DLL file: `CreateFileW("C:\\Windows\\System32\\combase.dll")`
- Create image section: `NtCreateSection(hFile, SEC_IMAGE)`
- Map DLL into current process: `NtMapViewOfSection(hSection, GetCurrentProcess())`
- Parse PE headers to find entry point
- Change entry point protection: `VirtualProtect(entryPoint, PAGE_READWRITE)`
- Write shellcode to entry point: `copyMem(entryPoint, shellcode)`
- Restore protection: `VirtualProtect(entryPoint, originalProtection)`
- Cast entry point to callback function pointer: `cast[MONITORENUMPROC](entryPoint)`
- Execute: `EnumDisplayMonitors(NULL, NULL, callback, 0)`
- Windows calls the callback (entry point) → shellcode executes

**Execution Flow Differences**:
- **EnumFontFamilies**: Requires `GetDC(NULL)` before calling `EnumFontFamiliesA(hdc, NULL, callback, 0)`, then `ReleaseDC(NULL, hdc)`
- **EnumSystemLocales**: Directly calls `EnumSystemLocalesA(callback, LCID_SUPPORTED)`

**Memory Attribution**: Shellcode executes from combase.dll address space

**Evasion Benefits**:
- No `CreateThread` or thread creation syscalls
- Windows kernel invokes the callback via legitimate Windows API
- Callback execution appears as normal system behavior

**APIs/Syscalls Used**:
- `CreateFileW` (WinAPI)
- `NtCreateSection` (syscall - with `SEC_IMAGE`)
- `NtMapViewOfSection` (syscall)
- `VirtualProtect` (WinAPI)
- `copyMem` (intrinsic)
- `EnumDisplayMonitors` / `EnumFontFamiliesA` / `EnumSystemLocalesA` (WinAPI - callback triggers)
- `GetDC` / `ReleaseDC` (WinAPI - only for EnumFontFamilies)
- `NtClose` (syscall)

---

### 4. Module Stomping + Caro-Kann + Callback (TRIPLE COMBINATION)
**Commands**:
- `--module-stomping --caro-kann --enum-monitors --indirect-syscalls`
- `--module-stomping --caro-kann --enum-fonts --indirect-syscalls`
- `--module-stomping --caro-kann --enum-locales --indirect-syscalls`

**Description**: **Ultimate stealth combination** that combines all three techniques:
- **Module Stomping**: Memory attribution to combase.dll
- **Caro-Kann**: Time-delayed XOR decryption (no RWX memory)
- **Callback Execution**: No thread creation

Instead of stomping with raw shellcode or using `CreateThread`, this stomps the entry point with the **Caro-Kann decryptor stub** and executes it via **callback APIs**.

**Execution Flow (EnumDisplayMonitors)**:
- Load Caro-Kann decryptor stub (1536 bytes)
- XOR encrypt shellcode with random 32-bit key
- Allocate RW memory for encrypted shellcode: `NtAllocateVirtualMemory(PAGE_READWRITE)`
- Open DLL file: `CreateFileW("C:\\Windows\\System32\\combase.dll")`
- Create image section: `NtCreateSection(hFile, SEC_IMAGE)`
- Map DLL into current process: `NtMapViewOfSection(hSection, GetCurrentProcess())`
- Parse PE headers to find entry point
- Patch Caro-Kann stub with encrypted shellcode address, size, XOR key
- Change entry point protection: `VirtualProtect(entryPoint, PAGE_READWRITE)`
- Write decryptor stub to entry point: `copyMem(entryPoint, patchedStub)`
- Restore protection: `VirtualProtect(entryPoint, originalProtection)`
- Cast entry point to callback: `cast[MONITORENUMPROC](entryPoint)`
- Execute: `EnumDisplayMonitors(NULL, NULL, callback, 0)`
- Windows calls callback → Caro-Kann stub executes from combase.dll
- Stub sleeps: `Sleep(CARO_SLEEP_MS)` (default 10s, configurable via `--caro-sleep`)
- Stub decrypts shellcode with XOR key
- Stub protects shellcode to RX: `VirtualProtect(shellcode, PAGE_EXECUTE_READ)`
- Stub jumps to decrypted shellcode

**Memory Attribution**: Decryptor stub executes from combase.dll address space

**Evasion Benefits** (MAXIMUM STEALTH):
- ✅ No `CreateThread` - Callback execution
- ✅ Memory attribution to legitimate DLL (combase.dll)
- ✅ Time-delayed decryption evades memory scans
- ✅ Never uses RWX memory regions
- ✅ Shellcode encrypted during initial scans
- ✅ Windows legitimately invokes the decryptor via callback

**APIs/Syscalls Used**:
- `CreateFileW` (WinAPI)
- `NtAllocateVirtualMemory` (syscall - for encrypted shellcode)
- `NtCreateSection` (syscall - with `SEC_IMAGE`)
- `NtMapViewOfSection` (syscall)
- `VirtualProtect` (WinAPI - twice)
- `copyMem` (intrinsic)
- `EnumDisplayMonitors` / `EnumFontFamiliesA` / `EnumSystemLocalesA` (WinAPI - callback triggers)
- `GetDC` / `ReleaseDC` (WinAPI - only for EnumFontFamilies)
- `Sleep` (WinAPI - in decryptor stub)
- `NtClose` (syscall)

---

## Implementation Details

### Code Structure

**File**: `purpleshade_single.nim`

**Helper Procedure** (Lines 2669-2791):
```nim
proc moduleStompPrepare(dllPath: string, requiredSize: int): tuple[success: bool, info: ModuleStompInfo]
```
- Common logic for mapping DLL and finding entry point
- Returns entry point address, RVA, and .text section size
- Avoids code duplication across all Module Stomping implementations

**Implementations**:
1. **Plain Module Stomping** (Lines 2546-2658): `proc moduleStomp(shellcode: seq[byte], dllPath: string): bool`
2. **Module Stomping + Caro-Kann** (Lines 2795-2894): `proc moduleStompCaroKann(shellcode: seq[byte], dllPath: string, xorKey: uint32): bool`
3. **Module Stomping + Callback** (Lines 2897-2966): `proc moduleStompCallback(shellcode: seq[byte], dllPath: string, callbackType: string): bool`
4. **Module Stomping + Caro-Kann + Callback** (Lines 2970-3075): `proc moduleStompCaroKannCallback(shellcode: seq[byte], dllPath: string, xorKey: uint32, callbackType: string): bool`

**Main Execution Flow** (Lines 3912-3966):
- Checks for combinations in priority order (triple → dual → plain)
- Generates random XOR key for Caro-Kann variants
- Selects appropriate callback type based on enabled flags

### DLL Used

**Default DLL**: `C:\Windows\System32\combase.dll`

**Why combase.dll?**:
- Large `.text` section (>1MB) - sufficient space for Caro-Kann stub (1536 bytes)
- Legitimate Windows system DLL loaded by many processes
- Entry point can be safely overwritten in the mapped copy

### Caro-Kann Stub Details

**Size**: 1536 bytes (pre-compiled assembly)

**Egg Patching** (runtime stub modification):
- **Egg 1** (offset 1232): Encrypted shellcode address (8 bytes)
- **Egg 2** (offset 517): Jump address after decryption (8 bytes)
- **Egg 3** (offset 1248): Shellcode size (4 bytes)
- **Egg 4** (offset 1104): XOR decryption key (4 bytes)

**Stub Operations**:
1. Sleep for configurable time (default 10s, configurable via `--caro-sleep MS`)
2. XOR decrypt shellcode in place using embedded key
3. Change shellcode memory protection to RX
4. Jump to decrypted shellcode

### Testing Results

All combinations tested successfully with `calc.bin` payload:
- ✅ Module Stomping (plain)
- ✅ Module Stomping + Caro-Kann (10s sleep)
- ✅ Module Stomping + EnumDisplayMonitors
- ✅ Module Stomping + EnumFontFamilies
- ✅ Module Stomping + EnumSystemLocales
- ✅ Module Stomping + Caro-Kann + EnumDisplayMonitors
- ✅ Module Stomping + Caro-Kann + EnumFontFamilies
- ✅ Module Stomping + Caro-Kann + EnumSystemLocales
- ✅ All combinations with direct syscalls (Hell's Gate)
- ✅ All combinations with indirect syscalls (Halo's Gate/Freshy Calls)
- ✅ Caro-Kann sleep configurable (tested 1s, 10s, 30s via `--caro-sleep` flag)

**Note**: Segmentation faults after execution are expected with `calc.bin` since the shellcode doesn't return properly from callbacks.

---

## GUI Integration Status

**Current Status**:
- ✅ Dual combinations (Module Stomping + Caro-Kann, Module Stomping + Callbacks) are in GUI
- ❌ Triple combinations need to be added to GUI flow visualization

**Validation Logic** (Lines 1221-1268 in `purpleshade_gui.html`):
- Module Stomping requires syscalls (direct or indirect)
- Module Stomping requires local execution (not compatible with remote injection)
- Module Stomping can be combined with callbacks (validation allows combination)
- Module Stomping incompatible with Thread Hijack and Process Hollowing

---

## Security & Detection Considerations

**Why These Combinations?**

1. **Module Stomping alone**: Provides memory attribution but still uses `CreateThread` (detectable)
2. **Module Stomping + Callback**: Eliminates `CreateThread`, uses legitimate Windows APIs
3. **Module Stomping + Caro-Kann**: Time-delays execution, evades memory scans, but still uses `CreateThread`
4. **Module Stomping + Caro-Kann + Callback** (TRIPLE): Maximum evasion - combines all benefits

**Detection Vectors**:
- Module Stomping creates a mapped section of combase.dll (detectable via memory analysis)
- Modified entry point of mapped DLL (detectable via integrity checks)
- Callback APIs with unusual function pointers (behavioral detection)
- Sleep patterns in Caro-Kann (time-based detection)

**Evasion Against**:
- ✅ Thread creation monitoring (when using callbacks)
- ✅ Memory scans during sleep period (Caro-Kann)
- ✅ RWX memory detection (never uses RWX)
- ✅ Attribution analysis (appears to execute from combase.dll)
- ✅ API hooking of thread creation functions (when using callbacks)

---

## Build Commands Reference

```bash
# Plain Module Stomping
./purpleshade_builder.exe build -i calc.bin -o payload.exe --module-stomping --indirect-syscalls

# Module Stomping + Caro-Kann
./purpleshade_builder.exe build -i calc.bin -o payload.exe --module-stomping --caro-kann --indirect-syscalls

# Module Stomping + Caro-Kann (custom sleep)
./purpleshade_builder.exe build -i calc.bin -o payload.exe --module-stomping --caro-kann --caro-sleep 30000 --indirect-syscalls

# Module Stomping + Callback
./purpleshade_builder.exe build -i calc.bin -o payload.exe --module-stomping --enum-monitors --indirect-syscalls

# Triple Combination (MAXIMUM STEALTH)
./purpleshade_builder.exe build -i calc.bin -o payload.exe --module-stomping --caro-kann --enum-monitors --indirect-syscalls --caro-sleep 15000

# With direct syscalls (Hell's Gate)
./purpleshade_builder.exe build -i calc.bin -o payload.exe --module-stomping --caro-kann --enum-monitors --direct-syscalls
```

---

## Implementation Date

**Implemented**: 2025-11-10
**PurpleShade Version**: Main branch (purpleshade_single.nim)
