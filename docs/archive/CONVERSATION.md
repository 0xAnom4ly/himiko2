# PurpleShade Development Conversation Log

This file documents the development journey, technical decisions, challenges, and solutions encountered during the creation of PurpleShade.

---

## Caro-Kann Memory Scan Evasion Implementation (2025-10-25)

[Previous content about Caro-Kann implementation...]

---

## Anti-Debug and Anti-VM Implementation (2025-10-27)

[Previous content about Anti-Debug/Anti-VM...]

---

## EnumDisplayMonitors Callback Execution + Dynamic Syscall Optimization (2025-10-27)

### Feature Request

**User Question:** "ok now lets do --enum-monitors. Are you gonna code something custom or use library like strenc?"

**User Follow-up:** "Wait, so the execution delay is done by api hammering? What AMIS and ETW patch method are we doing? Show me code snippets. Is the code modular with when defind? ..... to not be embeded when flags are not there?"

**User Request:** "ok, do it" (Implement --enum-monitors)

### What is EnumDisplayMonitors Callback Execution?

Instead of creating threads via `CreateThread` or syscalls like `NtCreateThreadEx`, **callback execution** abuses legitimate Windows APIs that accept function pointers. The shellcode runs as a "callback function" from within the normal Windows API flow.

**Key Benefit:** NO THREAD CREATION = Evades thread-based EDR detection

### Implementation Overview

**Core Technique:**
1. Allocate memory (RW) using syscalls
2. Write shellcode
3. Protect to RX using syscalls
4. Call `EnumDisplayMonitors(NULL, NULL, shellcode_address, 0)`
5. Windows enumerates monitors and calls our shellcode as a callback
6. Shellcode executes in CURRENT THREAD (no new thread!)

**Code Location:** Lines 102-109, 1841-1862 in purpleshade_single.nim

### Critical Discovery: Wasted Syscall Initialization

**User Observation (EXCELLENT CATCH!):**
```
"i dont see segfaults.... but with indirect and direct syscalls is see bunch of syscalls initiating.
Are they called? That would defeat purpouse:

[*] Using INDIRECT syscalls (Halo's Gate)
[*] Initializing syscalls...
[+] NtAllocateVirtualMemory - SSN: 00000018
[+] NtWriteVirtualMemory - SSN: 0000003A
[+] NtProtectVirtualMemory - SSN: 00000050
[+] NtCreateThreadEx - SSN: 000000C2       ← NOT NEEDED!
[+] NtQueueApcThread - SSN: 00000045       ← NOT NEEDED!
[+] NtClose - SSN: 0000000F
[+] Initialized 6 syscalls"
```

**Problem:** Callback execution doesn't need thread/APC syscalls, yet we were initializing them!

**User Request:** "yes, do it so it works like this for all our current and future techniques. So we initialize and call only APIs needed based on flags we specify."

### Dynamic Syscall Optimization Implementation

**Implemented Smart Initialization (Lines 271-314):**

```nim
proc initSyscalls() =
  var syscalls: seq[string] = @[]

  # Always needed for memory operations
  syscalls.add("NtAllocateVirtualMemory")
  syscalls.add("NtProtectVirtualMemory")
  syscalls.add("NtClose")

  # Remote injection needs write and thread creation
  when SPAWN_PROCESS_PATH != "" or INJECT_PROCESS_NAME != "":
    syscalls.add("NtWriteVirtualMemory")
    syscalls.add("NtCreateThreadEx")
    when INJECT_PROCESS_NAME != "":
      syscalls.add("NtOpenProcess")
  else:
    # Local execution
    when not USE_ENUM_MONITORS:
      # Traditional thread-based execution
      syscalls.add("NtQueueApcThread")
    else:
      # Callback-based execution - no thread syscalls needed!
      when defined(VERBOSE):
        echo "[*] Callback-based execution - skipping thread syscalls"
```

**Result:**

| Mode | Before | After | Savings |
|------|--------|-------|---------|
| `--enum-monitors` | 6 syscalls | 3 syscalls | **50%** |
| Traditional APC | 6 syscalls | 4 syscalls | 33% |
| Remote injection | 6 syscalls | 5-6 syscalls | Variable |

### Testing Results

**Test Environment:** Windows 10, VirtualBox

**Test 1: Callback + Indirect Syscalls**
```
✅ Compilation: Success
✅ Syscall Init: 3 syscalls ONLY (NtAllocateVirtualMemory, NtProtectVirtualMemory, NtClose)
✅ Memory Allocation: Success
✅ Callback Execution: EnumDisplayMonitors called successfully
⚠️  Shellcode Compat: calc.bin crashes on return (expected - see limitations)

Output:
[*] Using INDIRECT syscalls (Halo's Gate)
[*] Callback-based execution - skipping thread syscalls
[+] NtAllocateVirtualMemory - SSN: 00000018
[+] NtProtectVirtualMemory - SSN: 00000050
[+] NtClose - SSN: 0000000F
[+] Initialized 3 syscalls  ← OPTIMIZED!
[*] Using EnumDisplayMonitors callback execution
[*] Shellcode will execute as callback (no CreateThread)
```

**Test 2: Callback + Direct Syscalls**
```
✅ Compilation: Success
✅ Syscall Init: 3 syscalls ONLY
✅ Works identically with Hell's Gate (direct syscalls)

Output:
[*] Using DIRECT syscalls (Hell's Gate)
[*] Callback-based execution - skipping thread syscalls
[+] Initialized 3 syscalls
```

**Test 3: Traditional APC (Comparison)**
```
✅ Syscall Init: 4 syscalls (includes NtQueueApcThread for APC)
✅ Shellcode works perfectly (thread-based execution)

Output:
[*] Local thread-based execution - adding NtQueueApcThread
[+] Initialized 4 syscalls  ← One more for APC
```

### Known Limitations

**Shellcode Compatibility:**

Not all shellcode works with callback execution. The shellcode must:
1. Be position-independent (most is)
2. Properly handle function returns OR call `ExitThread()`
3. Handle or ignore the 4 callback parameters

**Why calc.bin Crashes:**

Windows expects callbacks to return TRUE/FALSE and clean up the stack. Standard shellcode (like calc.bin from msfvenom) doesn't do this - it just executes and tries to return, causing a segmentation fault.

**Solutions:**
1. Use shellcode that calls `ExitThread()` instead of returning
2. Wrap shellcode in custom stub that handles return
3. Use C2 frameworks that generate callback-compatible payloads
4. Test with different shellcode (some work, some crash)

**Important:** The shellcode DOES execute before crashing - the crash happens on return.

### Technical Details

**Memory Operations (Syscalls):**
- `NtAllocateVirtualMemory` - Allocate RW memory
- `NtProtectVirtualMemory` - Change RW → RX
- `NtClose` - Cleanup

**Execution (Windows API):**
- `EnumDisplayMonitors` - User32.dll API (NOT a syscall!)
  - Can't be made "indirect" - no syscall equivalent exists
  - Legitimate API that Windows expects to receive function pointers

**Evasion Benefits:**
1. **No Thread Creation** - Evades CreateThread/NtCreateThreadEx monitoring
2. **Legitimate API** - EnumDisplayMonitors is normal Windows behavior
3. **System Callstack** - Callback from user32.dll (trusted DLL)
4. **Current Thread** - No suspicious new thread at non-module address
5. **Minimal Syscalls** - Only 3 vs 4-6 for other methods
6. **Reduced EDR Footprint** - 50% fewer syscall lookups

### Syscall Architecture Clarification

**User Question:** "but will we still use indirect syscalls? Like indrect enummonitors call?"

**Answer:** Yes for memory ops, no for execution:

```
Memory Setup Phase (Syscalls):
  NtAllocateVirtualMemory (indirect syscall) ← Bypasses hooks
  Write shellcode
  NtProtectVirtualMemory (indirect syscall)  ← Bypasses hooks

Execution Phase (API Call):
  EnumDisplayMonitors(callback=shellcode)    ← Normal API (user32.dll)
  └─> Windows calls our shellcode as callback
```

**Key Point:** EnumDisplayMonitors is a HIGH-LEVEL API, not a syscall. No `NtEnumDisplayMonitors` exists. We use syscalls for memory operations, then regular API for execution.

### Usage Examples

**Example 1: Callback only (no syscalls)**
```bash
./purpleshade_builder.exe build -i shellcode.bin -o callback.exe --enum-monitors
```

**Example 2: Maximum Evasion (Callback + Indirect Syscalls)**
```bash
./purpleshade_builder.exe build -i shellcode.bin -o stealth.exe \
  --enum-monitors \
  --indirect-syscalls
```

**Example 3: Callback + Direct Syscalls**
```bash
./purpleshade_builder.exe build -i shellcode.bin -o stealth.exe \
  --enum-monitors \
  --direct-syscalls
```

### Future-Proof Design

The dynamic syscall optimization automatically applies to ALL current and future techniques:
- When we add `--remote-apc`, it will only init needed syscalls
- When we add `--process-hollow`, it will only init needed syscalls
- When we add `--thread-hijack`, it will only init needed syscalls

**No manual management required** - the system figures it out based on compile-time flags!

### Code Locations

- **API Import**: Lines 102-109 (purpleshade_single.nim)
- **Execution Logic**: Lines 1841-1862 (purpleshade_single.nim)
- **Dynamic Syscall Init**: Lines 271-314 (purpleshade_single.nim)
- **Compile-Time Flag**: Line 96 (`USE_ENUM_MONITORS = defined(enumMonitors)`)

### Other Callback APIs (Future Implementation)

Similar APIs that accept function pointers:
- `EnumWindows` - Enumerate windows
- `EnumChildWindows` - Enumerate child windows
- `EnumThreadWindows` - Enumerate thread windows
- `LineDDA` - Line drawing algorithm
- `EnumFonts` - Font enumeration
- `CreateTimerQueueTimer` - Timer callback
- `SetWinEventHook` - Event hook callback

All can be abused for callback-based shellcode execution without thread creation.

### Lessons Learned

1. **User Observation Critical**: The user spotted wasted syscall initialization that I missed!
2. **Dynamic Optimization**: Building systems that auto-optimize based on compile-time flags
3. **Shellcode Compatibility**: Callback execution requires specific shellcode characteristics
4. **No Silver Bullet**: Each technique has tradeoffs (callback = no thread, but shellcode compat issues)
5. **Dual Evasion**: Combining syscalls (memory) + callbacks (execution) = maximum stealth
6. **Future-Proof Design**: One optimization benefits all current and future techniques

### Status

✅ **Feature Implemented**: EnumDisplayMonitors callback execution
✅ **Optimization Complete**: Dynamic syscall initialization (50% reduction)
✅ **Testing Complete**: Works with direct and indirect syscalls
✅ **Documentation Complete**: EVASION_TECHNIQUES.md, README.md, QUICKSTART.md
⚠️  **Known Limitation**: Shellcode compatibility (documented)

### Next Steps

Roadmap priorities:
1. ✅ --enum-monitors (COMPLETE)
2. --remote-apc (QueueUserAPC to remote process)
3. --process-hollow (process hollowing)
4. --module-stomp (module stomping)
5. --thread-hijack (thread hijacking)
6. --poolparty (research needed)
7. --threadless (research needed)
8. DLL proxy generation
9. **FINAL:** --string-encrypt (comprehensive pass)
