# Caro-Inline Technique Combinations Reference

**Status:** ⚠️ EXPERIMENTAL - Not fully tested across all combinations

## Overview

This document provides comprehensive documentation for all 17 Caro-Inline technique combinations, including execution flows, API calls, syscall usage, and compatibility matrices.

### What is Caro-Inline?

Caro-Inline is a **runtime polymorphic** variant of the Caro-Kann two-stage memory scan evasion technique. Instead of using a pre-compiled static decryption stub (1536 bytes from decryptprotect.bin), Caro-Inline generates a unique polymorphic stub at runtime (176-244 bytes, varies per execution).

**Core Function:** `setupCaroKannXor2()` in `crypto/carokann_inline.nim`

**What it does:**
1. XOR32 encrypts shellcode with random DWORD-aligned key
2. Allocates RW memory, writes encrypted shellcode
3. Generates runtime polymorphic stub (size varies per execution)
4. Allocates RX memory, writes polymorphic stub
5. Returns (stubAddr, stubSize) to caller

**Stub components:**
- Random NOP sled (0-32 bytes)
- Random garbage instructions (0-16 bytes)
- Stack frame setup (random size: 0x20-0x80 bytes)
- Sleep call (configurable ms, default 10000)
- XOR32 decryption loop (DWORD-aligned)
- Memory protection change (RW → RX)
- Jump to decrypted shellcode

---

## Caro-Inline vs Caro-Kann Comparison

| Feature | Caro-Kann (Static) | Caro-Inline (Polymorphic) |
|---------|-------------------|---------------------------|
| **Stub Source** | decryptprotect.bin (1536 bytes, pre-compiled) | Runtime generated (176-244 bytes) |
| **Signature** | Fixed (same every execution) | Unique (changes every execution) |
| **Encryption** | Single-byte XOR | DWORD-aligned XOR32 |
| **Module Stomping** | ❌ Not compatible | ✅ Compatible |
| **Technique Coverage** | 9 combinations | 17 combinations |
| **Detection Evasion** | YARA detectable after analysis | Defeats static YARA rules |
| **Binary Size** | Larger (embeds 1536-byte stub) | Smaller (generates at runtime) |
| **Testing Status** | ✅ Stable, proven | ⚠️ Experimental, not fully tested |

---

## Combination Matrix

| Technique | Compatible? | Syscall Modes | File Location | Notes |
|-----------|:-----------:|:-------------:|---------------|-------|
| **Local Execution** |
| Plain Standalone | ✅ | Direct/Indirect/WinAPI | execution.nim:849 | Basic in-process execution |
| Module Stomping | ✅ | Direct/Indirect | execution.nim:363 | combase.dll entry point overwrite |
| Fibers | ✅ | Direct/Indirect/WinAPI | fibers.nim:1183 | User-mode execution, EDR blind |
| Manual Fibers | ✅ | Direct/Indirect | fibers.nim:139 | Pure assembly, no WinAPI fiber calls |
| Fibers + Module Stomping | ✅ | Direct/Indirect | execution.nim:2538 | Ultimate stealth (11.5/10) |
| Manual Fibers + Module Stomping | ✅ | Direct/Indirect | execution.nim | Ultimate stealth (12/10) |
| Callbacks (EnumDisplayMonitors) | ✅ | Direct/Indirect/WinAPI | execution.nim:3337 | Threadless callback execution |
| Callbacks (EnumFontFamilies) | ✅ | Direct/Indirect/WinAPI | execution.nim:3638 | Font enumeration callback |
| Callbacks (EnumSystemLocales) | ✅ | Direct/Indirect/WinAPI | execution.nim:3671 | Locale enumeration callback |
| Module Stomping + Callbacks | ✅ | Direct/Indirect | execution.nim:3337 | Triple combo (DLL + callback + polymorphism) |
| **Remote Execution** |
| Spawn Process | ✅ | Direct/Indirect/WinAPI | execution.nim:854 | Create new suspended process |
| Inject Process | ✅ | Direct/Indirect/WinAPI | execution.nim:885 | Inject into existing PID |
| Process Hollowing | ✅ | Direct/Indirect/WinAPI | execution.nim:436 | Unmap original, inject at entry |
| Thread Hijacking (WTH) | ✅ | Direct/Indirect/WinAPI | carokann_wth.nim:482 | Stack return address overwrite |
| RWX Hunting | ✅ | Direct/Indirect/WinAPI | execution.nim:618 | Reuse existing RWX memory |
| Worker Factory | ✅ | Direct/Indirect | execution.nim:2146 | TP_WORK queue hijacking |
| Pool Party TP_WAIT | ✅ | Direct/Indirect | execution.nim:2308 | Thread pool wait object |
| Threadless | ✅ | Direct/Indirect/WinAPI | threadless.nim:248 | Export hook hijacking |
| Threadless + Module Stomping | ✅ | Direct/Indirect | execution.nim:2590 | Export hook + combase.dll stomp |

**Total: 17 working combinations (19 if counting callback variants separately)**

---

## Continuation of Execution (CoE) Wrapper Compatibility

### Overview

The CoE (Continuation of Execution) wrapper prevents process crashes when shellcode returns by adding a small assembly stub that catches the return and enters an infinite loop. This is crucial for some Cobalt Strike beacons that return after execution when used with thread hijacking techniques.

**Flag:** `--coe-wrapper`

### CoE + Caro-Inline Compatibility Matrix

| Technique | CoE Compatible? | Notes |
|-----------|:---------------:|-------|
| Worker Factory + Caro-Inline | ✅ Yes | Always requires context stub even with CoE |
| Thread Hijacking (WTH) + Caro-Inline | ✅ Yes | Uses 22-byte JMP wrapper (not CALL) |
| Pool Party TP_WAIT | ✅ Built-in | Always uses 14-byte wrapper (no flag needed) |
| TP_TIMER + Caro-Inline | ✅ Yes | Similar to Worker Factory |
| Threadless + Caro-Inline | ❌ No | Export hook doesn't need CoE |
| Process Hollowing + Caro-Inline | ❌ No | Hijacks entry point, no return |
| Module Stomping + Caro-Inline | ❌ No | Local execution, no thread hijacking |
| Fibers + Caro-Inline | ❌ No | User-mode execution, controlled return |
| Callbacks + Caro-Inline | ❌ No | Local callbacks, no thread hijacking |

### Usage Examples

**Worker Factory + Caro-Inline + CoE:**
```bash
./purpleshade_builder.exe build -i beacon26.bin -o payload.exe \
  --worker-factory \
  --inject-process explorer.exe \
  --caro-inline \
  --coe-wrapper \
  --indirect-syscalls \
  --debug
```

**Thread Hijacking + Caro-Inline + CoE:**
```bash
./purpleshade_builder.exe build -i beacon26.bin -o payload.exe \
  --thread-hijack \
  --inject-process explorer.exe \
  --caro-inline \
  --coe-wrapper \
  --indirect-syscalls
```

### Technical Details

**WTH + Caro-Inline + CoE** uses a special 22-byte JMP wrapper instead of CALL:
```asm
; Standard CoE uses CALL (expects return)
0x48 0xB8 [addr]    # mov rax, shellcode_addr
0xFF 0xD0           # call rax
0xEB 0xFE           # jmp $ (infinite loop)

; WTH + Caro-Inline uses JMP (no return expected)
0x48 0xB8 [addr]    # mov rax, shellcode_addr
0xFF 0xE0           # jmp rax (no call, direct jump)
[padding to 22 bytes]
```

**Worker Factory + Caro-Inline + CoE** always requires a context stub for proper thread pool stack frame initialization, even when CoE is enabled. This is different from Worker Factory + Caro-Kann, which skips the context stub when CoE is enabled.

### When to Use CoE with Caro-Inline

**Use CoE when:**
- Using Cobalt Strike beacons that return after execution
- Host process crashes after beacon injection
- Using thread hijacking techniques (WTH, Worker Factory, TP_TIMER)

**Don't use CoE when:**
- Using long-running beacons that never return (loader.bin)
- Using techniques that don't hijack threads
- Pool Party TP_WAIT (already has built-in CoE)

---

## Detailed Flow Documentation

### 1. Plain Caro-Inline (Local, Standalone)

**Location:** `loader/execution.nim:849-1183`

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc.exe --caro-inline --indirect-syscalls --debug
```

**Execution Flow:**
1. `executePayload()` → decode shellcode
2. `setupCaroKannXor2(shellcode, xorKey, CARO_SLEEP_MS)`:
   - XOR32 encrypt shellcode with random key
   - Allocate RW memory for encrypted data
   - Generate polymorphic stub (176-244 bytes, varies)
   - Allocate RX memory for stub
   - Return (stubAddr, stubSize)
3. Create thread pointing to stub
4. Stub executes: Sleep 10s → XOR32 decrypt → RW→RX → Jump to shellcode

**APIs Used (WinAPI mode):**
- `VirtualAlloc()` - Allocate RW and RX memory (2 calls)
- `VirtualProtect()` - Change encrypted memory RW → RX after decryption
- `CreateThread()` - Execute stub
- `WaitForSingleObject()` - Wait for completion
- `Sleep()` - Called by stub (10 second delay)

**Syscalls (Direct/Indirect mode):**
- `NtAllocateVirtualMemory` - Allocate RW memory (encrypted shellcode)
- `NtAllocateVirtualMemory` - Allocate RX memory (stub)
- `NtProtectVirtualMemory` - Change encrypted memory RW → RX
- `NtQueueApcThread` - Local thread execution
- `NtClose` - Cleanup handles

**Syscall Modes:** Direct ✅ | Indirect ✅ | WinAPI ✅

**Memory Layout:**
- RW region: XOR32-encrypted shellcode
- RX region: Polymorphic decryptor stub
- NO RWX regions (more stealthy)

**Why This Technique?**
- Baseline Caro-Inline implementation
- Defeats memory scanners (10s sleep before decrypt)
- Runtime polymorphism defeats YARA signatures
- Clean memory layout (no RWX)

---

### 2. Module Stomping + Caro-Inline

**Location:** `loader/execution.nim:363-397`

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc_stomp.exe \
  --caro-inline --module-stomping --indirect-syscalls --debug
```

**Execution Flow:**
1. `executePayload()` → decode shellcode
2. `setupCaroKannXor2()` → (stubAddr, stubSize)
3. `moduleStompCaroInline(shellcode, MODULE_STOMP_DLL, xorKey)`:
   - Load target DLL (default: combase.dll) with `NtMapViewOfSection`
   - Find DLL entry point
   - Allocate RW memory, write encrypted shellcode
   - Generate polymorphic stub
   - **Stomp DLL entry point** with stub bytes
   - Change entry point protection to RX
4. Call DLL entry point → stub executes → decrypt → execute

**APIs Used (syscalls required):**
- `LoadLibraryA()` - Load target DLL (initial check)
- Module mapping via syscalls (see below)

**Syscalls (required - module stomping needs SEC_IMAGE mapping):**
- `NtCreateSection` - Create section for DLL
- `NtMapViewOfSection` - Map DLL into memory with SEC_IMAGE
- `NtAllocateVirtualMemory` - Allocate encrypted shellcode memory
- `NtProtectVirtualMemory` - Change DLL entry point to RWX, then RX
- `NtUnmapViewOfSection` - Cleanup

**Syscall Modes:** Direct ✅ | Indirect ✅ | WinAPI ❌ (requires syscalls for SEC_IMAGE)

**Memory Layout:**
- RW region: XOR32-encrypted shellcode
- RX region: combase.dll memory space (stomped entry point)
- Memory appears to belong to Microsoft-signed DLL

**Why This Technique?**
- **Memory Attribution:** Code executes from combase.dll address space
- **EDR Trust:** EDRs trust signed Microsoft modules
- **Evades Analysis:** Memory attribution analysis shows legitimate DLL
- **Ultimate Stealth:** Polymorphism + module stomping + delayed decryption

---

### 3. Process Hollowing + Caro-Inline

**Location:** `loader/execution.nim:436-520`

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc_hollow.exe \
  --caro-inline --process-hollowing --hollow-target svchost.exe --indirect-syscalls --debug
```

**Execution Flow:**
1. `executePayload()` → decode shellcode
2. Create target process in suspended state (default: svchost.exe)
3. Unmap original executable from target process
4. `setupCaroKannXor2()` → generate stub + encrypted payload
5. Write encrypted shellcode to target process memory (RW)
6. Write polymorphic stub to target process (RX)
7. Set thread context to point to stub
8. Resume thread → stub decrypts → execute

**APIs Used (WinAPI mode):**
- `CreateProcessA()` - Create suspended process (CREATE_SUSPENDED)
- `GetThreadContext()` - Get entry point address
- `WriteProcessMemory()` - Write shellcode + stub (2 calls)
- `VirtualAllocEx()` - Allocate remote memory (2 calls)
- `VirtualProtectEx()` - Change remote permissions
- `SetThreadContext()` - Update entry point to stub address
- `ResumeThread()` - Start execution

**Syscalls (Direct/Indirect mode):**
- `NtCreateUserProcess` - Create suspended process
- `NtGetContextThread` - Get thread context
- `NtAllocateVirtualMemory` - Remote allocation for encrypted shellcode
- `NtAllocateVirtualMemory` - Remote allocation for stub
- `NtWriteVirtualMemory` - Write encrypted shellcode
- `NtWriteVirtualMemory` - Write polymorphic stub
- `NtProtectVirtualMemory` - Change protections
- `NtSetContextThread` - Update entry point
- `NtResumeThread` - Resume execution

**Syscall Modes:** Direct ✅ | Indirect ✅ | WinAPI ✅

**Memory Layout:**
- Target process (svchost.exe) memory space
- RW region: XOR32-encrypted shellcode
- RX region: Polymorphic stub
- Original executable unmapped (no forensic artifacts)

**Why This Technique?**
- **Process Masquerading:** Shellcode executes in svchost.exe
- **Clean Process:** Original executable unmapped
- **Legitimate Process:** svchost.exe is a common Windows service
- **EDR Blind:** EDRs see normal svchost.exe process

---

### 4. RWX Hunting + Caro-Inline

**Location:** `loader/execution.nim:618-710`

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc_rwx.exe \
  --caro-inline --rwx-hunt --inject-process OneDrive.exe --indirect-syscalls --debug
```

**Execution Flow:**
1. `executePayload()` → decode shellcode
2. Open target process (e.g., OneDrive.exe)
3. `findRWXRegion(hProcess)`:
   - Enumerate process memory regions with `VirtualQueryEx`
   - Find existing RWX memory (PAGE_EXECUTE_READWRITE)
   - Return base address and size
4. `setupCaroKannXor2()` → generate stub + encrypted payload
5. Write encrypted shellcode to RWX region
6. Write polymorphic stub to separate RX region
7. Create remote thread pointing to stub

**APIs Used (WinAPI mode):**
- `OpenProcess()` - Open target process
- `VirtualQueryEx()` - Enumerate memory regions (loop)
- `WriteProcessMemory()` - Write to RWX region + stub (2 calls)
- `VirtualAllocEx()` - Allocate RX for stub
- `CreateRemoteThread()` - Execute stub

**Syscalls (Direct/Indirect mode):**
- `NtOpenProcess` - Open target
- `NtQueryVirtualMemory` - Memory enumeration loop
- `NtAllocateVirtualMemory` - Allocate stub memory
- `NtWriteVirtualMemory` - Write encrypted shellcode to RWX
- `NtWriteVirtualMemory` - Write polymorphic stub
- `NtCreateThreadEx` - Create remote thread

**Syscall Modes:** Direct ✅ | Indirect ✅ | WinAPI ✅

**Memory Layout:**
- Existing RWX region: XOR32-encrypted shellcode (reused memory)
- New RX region: Polymorphic stub
- No new RWX allocation (stealthier)

**Why This Technique?**
- **No New Allocations:** Reuses existing RWX memory
- **Stealth:** Some processes have legitimate RWX regions (GPU memory)
- **Common Targets:** OneDrive.exe, Chrome, Discord have RWX regions
- **EDR Evasion:** No suspicious memory allocation patterns

---

### 5. Fibers + Caro-Inline

**Location:** `injection/fibers.nim:1183-1310`

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc_fibers.exe \
  --caro-inline --fibers --indirect-syscalls --debug
```

**Execution Flow:**
1. `executePayload()` → decode shellcode
2. `setupCaroKannXor2()` → (stubAddr, stubSize)
3. `executeFibersCaroInline(stubAddr)`:
   - Convert current thread to fiber with `ConvertThreadToFiber()`
   - Create new fiber pointing to stub with `CreateFiber()`
   - Switch to new fiber with `SwitchToFiber()`
   - Stub executes → decrypt → execute shellcode
   - Shellcode runs as fiber (user-mode, no kernel visibility)

**APIs Used:**
- `ConvertThreadToFiber()` - Convert main thread
- `CreateFiber()` - Create fiber with stub as entry point
- `SwitchToFiber()` - Execute fiber
- `DeleteFiber()` - Cleanup

**Syscalls:**
- None for fiber operations (user-mode only)
- Memory allocation uses syscalls if enabled:
  - `NtAllocateVirtualMemory` - For stub + shellcode

**Syscall Modes:** N/A (fibers are user-mode) | Memory: Direct ✅ | Indirect ✅ | WinAPI ✅

**Memory Layout:**
- RW region: XOR32-encrypted shellcode
- RX region: Polymorphic stub
- Fiber stack (user-mode)

**Why This Technique?**
- **EDR Blind Spot:** Fibers execute in user-mode without kernel thread creation
- **No CreateThread():** No ETW events for thread creation
- **Thread Pool Scheduling:** Stealthy execution model
- **No New Thread ID:** Harder to detect than traditional threads

---

### 6. Manual Fibers + Caro-Inline

**Location:** `injection/fibers.nim:139-200`

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc_manual_fibers.exe \
  --caro-inline --fibers-manual --indirect-syscalls --debug
```

**Execution Flow:**
1. `executePayload()` → decode shellcode
2. `setupCaroKannXor2()` → (stubAddr, stubSize)
3. `executeManualFibersCaroInline(stubAddr)`:
   - **No WinAPI fiber calls** - pure assembly implementation
   - Allocate fiber stack with syscalls
   - Set up TEB (Thread Environment Block) manually
   - Perform inline stack pivot to fiber stack
   - Jump to stub → decrypt → execute shellcode
   - Return to original stack

**APIs Used:**
- None (manual assembly implementation)

**Syscalls:**
- `NtAllocateVirtualMemory` - Allocate fiber stack
- `NtAllocateVirtualMemory` - Allocate shellcode memory
- `NtProtectVirtualMemory` - Change permissions
- Stack pivot performed via inline assembly

**Syscall Modes:** Direct ✅ | Indirect ✅ | WinAPI ❌ (defeats the purpose)

**Memory Layout:**
- RW region: XOR32-encrypted shellcode
- RX region: Polymorphic stub
- Manual fiber stack (via syscalls)

**Why This Technique?**
- **12/10 Stealth (ULTIMATE):** No WinAPI calls at all
- **Zero API Logging:** No `ConvertThreadToFiber()` or `CreateFiber()` calls
- **Pure Assembly:** Complete invisibility to API monitors
- **Maximum Evasion:** Combines manual fibers + polymorphism + syscalls

**Stability Notes:**
- Requires `--opt:none` compiler flag (disable optimizations)
- Polymorphism can cause instability
- Highly sensitive to stack alignment

---

### 7. Fibers + Module Stomping + Caro-Inline

**Location:** `loader/execution.nim:2538` (combination detection)

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc_fibers_stomp.exe \
  --caro-inline --fibers --module-stomping --indirect-syscalls --debug
```

**Execution Flow:**
1. `executePayload()` → decode shellcode
2. `setupCaroKannXor2()` → (stubAddr, stubSize)
3. Module stomping setup:
   - Map combase.dll with `NtMapViewOfSection`
   - Stomp entry point with polymorphic stub
4. Fiber execution:
   - `ConvertThreadToFiber()` → `CreateFiber(stompedEntryPoint)` → `SwitchToFiber()`
   - Stub executes from DLL memory space → decrypt → shellcode

**APIs Used:**
- `ConvertThreadToFiber()`, `CreateFiber()`, `SwitchToFiber()`
- Module stomping APIs (see combination #2)

**Syscalls:**
- Fiber allocation syscalls (see combination #5)
- Module stomping syscalls (see combination #2)

**Syscall Modes:** Direct ✅ | Indirect ✅ | WinAPI ❌ (module stomping requires syscalls)

**Memory Layout:**
- RW region: XOR32-encrypted shellcode
- RX region: combase.dll memory space (stomped entry point)
- Fiber stack (user-mode)

**Why This Technique?**
- **11.5/10 Stealth:** User-mode fiber execution + memory attribution to Microsoft DLL
- **EDR Trust:** combase.dll entry point executing (trusted module)
- **No New Threads:** Fiber-based execution
- **Triple Evasion:** Fibers + Module stomping + Polymorphism

---

### 8. Callbacks + Caro-Inline (EnumDisplayMonitors)

**Location:** `loader/execution.nim:3337-3637`

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc_callback.exe \
  --caro-inline --enum-monitors --indirect-syscalls --debug
```

**Execution Flow:**
1. `executePayload()` → decode shellcode
2. `setupCaroKannXor2()` → (stubAddr, stubSize)
3. Execute via `EnumDisplayMonitors()`:
   - Cast stub address to `MONITORENUMPROC` callback type
   - Call `EnumDisplayMonitors(NULL, NULL, stubAddr, 0)`
   - Windows calls stub for each monitor
   - Stub executes → decrypt → shellcode runs

**APIs Used:**
- `EnumDisplayMonitors(HDC, RECT*, MONITORENUMPROC, LPARAM)`

**Syscalls:**
- Memory allocation syscalls for stub/shellcode:
  - `NtAllocateVirtualMemory` (2 calls)
  - `NtProtectVirtualMemory`
- No thread creation syscalls

**Syscall Modes:** Direct ✅ | Indirect ✅ | WinAPI ✅

**Memory Layout:**
- RW region: XOR32-encrypted shellcode
- RX region: Polymorphic stub (called as callback)

**Why This Technique?**
- **Threadless Execution:** No `CreateThread()` call
- **Windows Calls Your Code:** Trusted execution path
- **EDR Trust:** Legitimate EnumDisplayMonitors call
- **No Thread ID:** No new thread created

---

### 9. Callbacks + Caro-Inline (EnumFontFamilies)

**Location:** `loader/execution.nim:3638-3669`

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc_fonts.exe \
  --caro-inline --enum-fonts --indirect-syscalls --debug
```

**Execution Flow:**
1. `executePayload()` → decode shellcode
2. `setupCaroKannXor2()` → (stubAddr, stubSize)
3. Execute via `EnumFontFamiliesA()`:
   - Get desktop device context with `GetDC(NULL)`
   - Cast stub to `FONTENUMPROC` callback
   - Call `EnumFontFamiliesA(hdc, NULL, stubAddr, 0)`
   - Windows calls stub for each font family
   - Release DC with `ReleaseDC()`

**APIs Used:**
- `GetDC(HWND)` - Get device context
- `EnumFontFamiliesA(HDC, LPCSTR, FONTENUMPROC, LPARAM)`
- `ReleaseDC(HWND, HDC)` - Cleanup

**Syscalls:**
- Memory allocation syscalls only (same as #8)

**Syscall Modes:** Direct ✅ | Indirect ✅ | WinAPI ✅

**Memory Layout:**
- RW region: XOR32-encrypted shellcode
- RX region: Polymorphic stub (called as callback)

**Why This Technique?**
- **Alternative Callback:** Different signature than EnumDisplayMonitors
- **Less Hooked:** Some EDRs hook EnumDisplayMonitors but not EnumFontFamilies
- **Technique Diversity:** Multiple callback options for evasion

---

### 10. Callbacks + Caro-Inline (EnumSystemLocales)

**Location:** `loader/execution.nim:3671-3691`

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc_locales.exe \
  --caro-inline --enum-locales --indirect-syscalls --debug
```

**Execution Flow:**
1. `executePayload()` → decode shellcode
2. `setupCaroKannXor2()` → (stubAddr, stubSize)
3. Execute via `EnumSystemLocalesA()`:
   - Cast stub to `LOCALE_ENUMPROC` callback
   - Call `EnumSystemLocalesA(stubAddr, LCID_INSTALLED)`
   - Windows calls stub for each installed locale
   - Stub executes → decrypt → shellcode

**APIs Used:**
- `EnumSystemLocalesA(LOCALE_ENUMPROC, DWORD)`

**Syscalls:**
- Memory allocation syscalls only (same as #8)

**Syscall Modes:** Direct ✅ | Indirect ✅ | WinAPI ✅

**Memory Layout:**
- RW region: XOR32-encrypted shellcode
- RX region: Polymorphic stub (called as callback)

**Why This Technique?**
- **Least Commonly Hooked:** Simplest callback API
- **Simple Signature:** Single LPSTR parameter
- **EDR Evasion:** Good for EDRs that monitor monitor/font enumeration

---

### 11. Module Stomping + Callbacks + Caro-Inline (TRIPLE COMBO)

**Location:** `loader/execution.nim:337-397` + `execution.nim:3337`

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc_triple.exe \
  --caro-inline --module-stomping --enum-monitors --indirect-syscalls --debug
```

**Execution Flow:**
1. `executePayload()` → decode shellcode
2. `setupCaroKannXor2()` → (stubAddr, stubSize)
3. Module stomping:
   - Map combase.dll
   - Stomp entry point with polymorphic stub
4. Callback execution:
   - Cast stomped entry point to callback type
   - Call `EnumDisplayMonitors(stompedEntry)`
   - Windows calls DLL entry point → stub executes

**APIs Used:**
- Module stomping APIs (see #2)
- Callback APIs (see #8)

**Syscalls:**
- Module stomping syscalls (NtMapViewOfSection, etc.)
- No thread creation syscalls

**Syscall Modes:** Direct ✅ | Indirect ✅ | WinAPI ❌ (module stomping needs syscalls)

**Memory Layout:**
- RW region: XOR32-encrypted shellcode
- RX region: combase.dll memory space (stomped entry point, called as callback)

**Why This Technique?**
- **Memory Attribution:** combase.dll (Microsoft signed)
- **Threadless Execution:** Callback-based (no CreateThread)
- **Runtime Polymorphism:** Unique stub per execution
- **Ultimate Purple Team Test:** Challenges EDR on 3 fronts simultaneously

---

### 12. Remote Spawn Process + Caro-Inline

**Location:** `loader/execution.nim:854-885`

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc_spawn.exe \
  --caro-inline --spawn-process notepad.exe --indirect-syscalls --debug
```

**Execution Flow:**
1. `executePayload()` → decode shellcode
2. Create target process in suspended state: `CreateProcessA(notepad.exe, CREATE_SUSPENDED)`
3. `setupCaroKannXor2()` → (stubAddr, stubSize)
4. Remote injection:
   - Allocate RW memory in target: `VirtualAllocEx()` (encrypted shellcode)
   - Write encrypted shellcode: `WriteProcessMemory()`
   - Allocate RX memory in target: `VirtualAllocEx()` (stub)
   - Write polymorphic stub: `WriteProcessMemory()`
5. Create remote thread: `CreateRemoteThread(stubAddr)`
6. Resume process: `ResumeThread()`
7. Stub executes in notepad.exe → decrypt → shellcode runs

**APIs Used (WinAPI mode):**
- `CreateProcessA()` - CREATE_SUSPENDED flag
- `VirtualAllocEx()` - Remote memory allocation (2 calls)
- `WriteProcessMemory()` - Write shellcode + stub (2 calls)
- `CreateRemoteThread()` - Execute stub remotely
- `ResumeThread()` - Resume process

**Syscalls (Direct/Indirect mode):**
- `NtCreateUserProcess` - Create suspended
- `NtAllocateVirtualMemory` - Remote allocation (2 calls)
- `NtWriteVirtualMemory` - Write memory (2 calls)
- `NtCreateThreadEx` - Remote thread creation
- `NtResumeThread` - Resume

**Syscall Modes:** Direct ✅ | Indirect ✅ | WinAPI ✅

**Memory Layout (in notepad.exe):**
- RW region: XOR32-encrypted shellcode
- RX region: Polymorphic stub

**Why This Technique?**
- **Process Isolation:** Shellcode executes in separate process
- **Legitimate Target:** notepad.exe is trusted
- **Survivability:** If detected, doesn't kill main loader

---

### 13. Remote Inject Process + Caro-Inline

**Location:** `loader/execution.nim:885-920`

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc_inject.exe \
  --caro-inline --inject-process explorer.exe --indirect-syscalls --debug
```

**Execution Flow:**
1. `executePayload()` → decode shellcode
2. Find target process by name: `CreateToolhelp32Snapshot()` + `Process32First/Next()`
3. Open process: `OpenProcess(PROCESS_ALL_ACCESS, PID)`
4. `setupCaroKannXor2()` → (stubAddr, stubSize)
5. Remote injection (same as spawn process):
   - Allocate RW + RX memory
   - Write encrypted shellcode + stub
   - Create remote thread

**APIs Used (WinAPI mode):**
- `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` - Enumerate processes
- `Process32First()`, `Process32Next()` - Find target PID
- `OpenProcess()` - Open target
- Same remote injection APIs as spawn process (#12)

**Syscalls (Direct/Indirect mode):**
- `NtQuerySystemInformation` - Process enumeration
- `NtOpenProcess` - Open target
- Same remote injection syscalls as spawn process (#12)

**Syscall Modes:** Direct ✅ | Indirect ✅ | WinAPI ✅

**Memory Layout (in explorer.exe):**
- RW region: XOR32-encrypted shellcode
- RX region: Polymorphic stub

**Why This Technique?**
- **No New Process:** Target already running (stealthier)
- **Always Active:** explorer.exe always running
- **Persistence:** Survives target process restarts (if persistent)

**Difference from Spawn:**
- Target already running (not suspended)
- Process enumeration required
- No process creation APIs

---

### 14. Thread Hijacking (WTH) + Caro-Inline

**Location:** `injection/carokann_wth.nim:482` + `loader/execution.nim`

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc_wth.exe \
  --caro-inline --thread-hijack --inject-process explorer.exe --indirect-syscalls --debug
```

**Execution Flow:**
1. `executePayload()` → decode shellcode
2. Open target process (e.g., explorer.exe)
3. Enumerate threads: `CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD)`
4. Find waiting thread (WAIT state) in target process
5. `setupCaroKannXor2()` → (stubAddr, stubSize)
6. Remote injection:
   - Allocate memory, write encrypted shellcode + stub
7. Thread hijacking:
   - Suspend target thread: `SuspendThread()`
   - Get thread context: `GetThreadContext()`
   - Overwrite **return address on stack** with stub address
   - Resume thread: `ResumeThread()`
8. When thread wakes up, it returns to stub → decrypt → shellcode

**APIs Used (WinAPI mode):**
- Process enumeration (same as inject #13)
- `CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD)` - Enumerate threads
- `Thread32First()`, `Thread32Next()` - Find waiting thread
- `OpenThread()` - Open thread handle
- `SuspendThread()` - Pause thread
- `GetThreadContext()` - Read registers + stack
- `SetThreadContext()` - Write return address
- `ResumeThread()` - Resume execution

**Syscalls (Direct/Indirect mode):**
- `NtQuerySystemInformation` - Thread enumeration
- `NtOpenThread` - Open thread
- `NtSuspendThread` - Suspend
- `NtGetContextThread` - Get context
- `NtSetContextThread` - Modify return address
- `NtResumeThread` - Resume
- Remote memory syscalls (same as inject #13)

**Syscall Modes:** Direct ✅ | Indirect ✅ | WinAPI ✅

**Memory Layout (in target process):**
- RW region: XOR32-encrypted shellcode
- RX region: Polymorphic stub
- Thread stack modified (return address overwrite)

**Why This Technique?**
- **No CreateRemoteThread:** Avoids monitored API
- **Reuses Existing Thread:** No new thread ID
- **Return Address Overwrite:** Traditional advanced technique
- **EDR Evasion:** Common in advanced malware

---

### 15. Worker Factory + Caro-Inline

**Location:** `loader/execution.nim:2146-2200` + `injection/workerfactory.nim`

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc_wf.exe \
  --caro-inline --worker-factory --inject-process explorer.exe --indirect-syscalls --debug
```

**Execution Flow:**
1. `executePayload()` → decode shellcode
2. Open target process
3. `setupCaroKannXor2()` → (stubAddr, stubSize)
4. Remote injection (write encrypted shellcode + stub)
5. **Worker Factory hijacking:**
   - Find thread pool worker factory in target process
   - Locate `TP_WORK` object in memory
   - Overwrite work item callback pointer with stub address
   - Queue work item: Thread pool executes stub

**APIs Used:**
- Process enumeration + remote injection (same as inject #13)
- `NtQueryInformationProcess()` - Find thread pool structures

**Syscalls (required):**
- `NtOpenProcess` - Open target
- `NtAllocateVirtualMemory` - Remote allocation
- `NtWriteVirtualMemory` - Write shellcode + stub
- `NtQueryInformationProcess` - Find worker factory
- `NtReadVirtualMemory` - Locate TP_WORK object
- `NtWriteVirtualMemory` - Overwrite callback pointer

**Syscall Modes:** Direct ✅ | Indirect ✅ | WinAPI ❌ (requires syscalls for worker factory access)

**Memory Layout (in target process):**
- RW region: XOR32-encrypted shellcode
- RX region: Polymorphic stub
- Thread pool TP_WORK object modified

**Why This Technique?**
- **No CreateRemoteThread:** Reuses existing thread pool threads
- **Thread Pool Workers:** Common legitimate activity
- **Harder Detection:** More stealthy than direct thread creation
- **Pool Party Family:** Part of advanced thread pool techniques

**Stability:** Requires precise memory layout knowledge, can be unstable

---

### 16. Pool Party TP_WAIT + Caro-Inline

**Location:** `loader/execution.nim:2308-2400` + `injection/poolparty.nim`

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc_poolparty.exe \
  --caro-inline --pool-party-wait --inject-process explorer.exe --indirect-syscalls --debug
```

**Execution Flow:**
1. `executePayload()` → decode shellcode
2. Open target process
3. `setupCaroKannXor2()` → (stubAddr, stubSize)
4. Remote injection (write encrypted shellcode + stub)
5. **Pool Party TP_WAIT hijacking:**
   - Create event object: `CreateEventA()`
   - Find `TP_WAIT` object in thread pool
   - Associate event with TP_WAIT callback (stub address)
   - Signal event: Thread pool executes stub

**APIs Used:**
- Remote injection APIs (same as inject #13)
- `CreateEventA()` - Create event object
- `SetEvent()` - Signal event

**Syscalls:**
- Remote injection syscalls (same as inject #13)
- `NtCreateEvent` - Create event
- `NtSetEvent` - Signal event
- `NtQueryInformationProcess` - Locate thread pool

**Syscall Modes:** Direct ✅ | Indirect ✅ | WinAPI ❌ (requires syscalls for TP_WAIT access)

**Memory Layout (in target process):**
- RW region: XOR32-encrypted shellcode
- RX region: Polymorphic stub
- Thread pool TP_WAIT object modified

**Why This Technique?**
- **Alternative to Worker Factory:** More stable
- **Thread Pool Wait Objects:** Common legitimate pattern
- **No Suspicious APIs:** Just event signaling
- **EDR Evasion:** Thread pool techniques harder to detect

---

### 17. Threadless + Caro-Inline

**Location:** `injection/threadless.nim:248-273` + `loader/execution.nim:2594`

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc_threadless.exe \
  --caro-inline --threadless --inject-process explorer.exe --indirect-syscalls --debug
```

**Execution Flow:**
1. `executePayload()` → decode shellcode
2. Open target process
3. `setupCaroKannXor2()` → (stubAddr, stubSize)
4. **Threadless injection:**
   - Find target DLL export in remote process (e.g., ntdll!NtTestAlert)
   - Write 56-byte threadless loader shellcode to export location
   - Loader shellcode:
     - Allocates RW + RX memory
     - Writes encrypted shellcode + polymorphic stub
     - Calls stub → decrypt → execute
5. Wait for export to be called naturally (or trigger it)

**APIs Used (WinAPI mode):**
- Process enumeration + open (same as inject #13)
- `GetModuleHandleA()`, `GetProcAddress()` - Find export in local process
- `VirtualAllocEx()`, `WriteProcessMemory()` - Remote injection
- `VirtualProtectEx()` - Change export memory to RWX

**Syscalls (Direct/Indirect mode):**
- `NtOpenProcess` - Open target
- `NtAllocateVirtualMemory` - Allocate remote memory
- `NtWriteVirtualMemory` - Write loader + shellcode + stub
- `NtProtectVirtualMemory` - Change export protection

**Syscall Modes:** Direct ✅ | Indirect ✅ | WinAPI ✅

**Memory Layout (in target process):**
- Export function location: 56-byte threadless loader
- RW region: XOR32-encrypted shellcode
- RX region: Polymorphic stub

**Why This Technique?**
- **Zero Thread Creation:** Hijacks existing threads when export is called
- **Export Hook:** Common technique
- **Natural Execution:** Executes when legitimate code calls the export

**Stability:** Recently implemented, needs more testing

---

### 18. Threadless + Module Stomping + Caro-Inline

**Location:** `loader/execution.nim:2590`

**Command:**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc_threadless_stomp.exe \
  --caro-inline --threadless --module-stomping --inject-process explorer.exe --indirect-syscalls --debug
```

**Execution Flow:**
1. Combine Threadless + Module Stomping flows
2. Map combase.dll in target process
3. Stomp DLL entry point with polymorphic stub
4. Threadless loader writes to DLL memory (not separate allocation)
5. Export hook calls DLL entry → stub executes

**APIs/Syscalls:** Combination of #17 + #2

**Syscall Modes:** Direct ✅ | Indirect ✅ | WinAPI ❌ (module stomping requires syscalls)

**Memory Layout (in target process):**
- Export function location: 56-byte threadless loader
- combase.dll memory space: Stomped entry point with polymorphic stub
- RW region: XOR32-encrypted shellcode

**Why This Technique?**
- **Threadless Execution:** No thread creation
- **Memory Attribution:** combase.dll
- **Runtime Polymorphism:** Unique stub
- **Triple Evasion:** Threadless + Module stomping + Polymorphism

---

## Syscall Mode Support Summary

| Combination | Direct Syscalls | Indirect Syscalls | WinAPI | Notes |
|-------------|:---------------:|:-----------------:|:------:|-------|
| Plain Caro-Inline | ✅ | ✅ | ✅ | All modes work |
| Module Stomping + Caro-Inline | ✅ | ✅ | ❌ | Requires syscalls (SEC_IMAGE) |
| Process Hollowing + Caro-Inline | ✅ | ✅ | ✅ | All modes work |
| RWX Hunting + Caro-Inline | ✅ | ✅ | ✅ | All modes work |
| Fibers + Caro-Inline | ✅ | ✅ | ✅ | Fibers are user-mode |
| Manual Fibers + Caro-Inline | ✅ | ✅ | ❌ | Pure syscalls only |
| Fibers + Module Stomping | ✅ | ✅ | ❌ | Module stomping needs syscalls |
| Manual Fibers + Module Stomping | ✅ | ✅ | ❌ | Both require syscalls |
| Callbacks + Caro-Inline (all 3) | ✅ | ✅ | ✅ | All modes work |
| Module Stomping + Callbacks | ✅ | ✅ | ❌ | Module stomping needs syscalls |
| Spawn Process + Caro-Inline | ✅ | ✅ | ✅ | All modes work |
| Inject Process + Caro-Inline | ✅ | ✅ | ✅ | All modes work |
| Thread Hijacking + Caro-Inline | ✅ | ✅ | ✅ | All modes work |
| Worker Factory + Caro-Inline | ✅ | ✅ | ❌ | Requires syscalls |
| Pool Party + Caro-Inline | ✅ | ✅ | ❌ | Requires syscalls |
| Threadless + Caro-Inline | ✅ | ✅ | ✅ | All modes work |
| Threadless + Module Stomping | ✅ | ✅ | ❌ | Module stomping needs syscalls |

---

## Testing Notes

**Stability Status:** ⚠️ EXPERIMENTAL

Not all combinations have been fully tested with large payloads or in production environments. The polymorphic nature of Caro-Inline can cause stability issues in certain scenarios.

**Known Issues:**
- Manual Fibers + Caro-Inline: Requires `--opt:none` flag, sensitive to compiler optimizations
- Worker Factory: Requires precise memory layout knowledge, can be unstable
- Pool Party TP_WAIT: Thread pool timing issues can occur
- Threadless: Recently implemented, needs more testing

**Recommended Testing:**
1. Test with small payload (calc.bin) first
2. Test with large payload (loader.bin - 757KB beacon)
3. Test with `--debug` flag to verify console output
4. Verify memory layout (no RWX regions) with Process Explorer
5. Test sleep window (10-second delay before decryption)

---

## Purple Team Usage

**For Red Teams:**
- Use Caro-Inline for runtime polymorphism to defeat YARA signatures
- Combine with module stomping for memory attribution evasion
- Use callback execution for threadless execution
- Test EDR detection capabilities with various combinations

**For Blue Teams:**
- Monitor for suspicious memory allocation patterns (RW + RX)
- Detect sleep delays before decryption (10s window)
- Monitor thread pool hijacking (Worker Factory, Pool Party)
- Track module stomping via memory attribution analysis
- Build detection rules for each combination's unique characteristics

**For Purple Teams:**
- Document which combinations are detected by your EDR
- Tune detection rules based on API/syscall patterns
- Test polymorphism detection capabilities
- Measure time-to-detect for each combination

---

## References

- **Source Code:** `crypto/carokann_inline.nim` (core implementation)
- **Integration Points:** `loader/execution.nim` (all 17 combinations)
- **Builder:** `builder/all_builder.nim` (CLI flag handling)
- **Documentation:** `STRUCTURE.md`, `MODULE_GUIDE.md`

---

**Last Updated:** 2026-01-07
**Version:** PurpleShade v1.0 (Caro-Inline Experimental)
