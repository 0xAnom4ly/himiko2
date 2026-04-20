# Call Stack Spoofing Implementation Status

## Current Status: Foundation Complete, Integration Pending

### ✅ Completed Modules

1. **syscalls/stack_spoof_types.nim**
   - UNWIND_INFO and UNWIND_CODE structures for parsing Windows exception handling metadata
   - HelperStackFrame type for storing DLL addresses, offsets, and stack sizes
   - CallStackProfile enum (WMI_PROFILE, RPC_PROFILE, SVCHOST_PROFILE)

2. **syscalls/call_stacks.nim**
   - Pre-defined legitimate call stack profiles captured from real Windows processes:
     - **WMI**: Mimics `wmiprvse.exe` (10 stack frames through .NET CorperfmonExt.dll)
     - **RPC**: Mimics `svchost.exe` RPC server (18 frames through RPCRT4.dll)
     - **Svchost**: Mimics `svchost.exe` service host (12 frames through sysmain.dll)

3. **syscalls/stack_spoof.nim**
   - Core logic extracted from NimicStack:
     - `getImageBase()` - Load/resolve DLL base addresses
     - `calculateReturnAddress()` - Calculate frame return addresses
     - `calculateFunctionStackSize()` - Parse UNWIND_INFO to determine stack sizes
     - `initializeFakeThreadStack()` - Build the spoofed call stack
     - `vehCallback()` - Vectored Exception Handler for post-syscall cleanup
     - `executeSpoofedSyscall()` - Main entry point

## Architecture Challenge

### The Performance Problem

The current NimicStack implementation creates a **new suspended thread for EVERY spoofed syscall**:

```nim
proc executeSpoofedSyscall*(syscallAddr: pointer, ...): NTSTATUS =
  hThread = CreateThread(..., CREATE_SUSPENDED, ...)  # 100-200ms overhead!
  # Modify thread context, build fake stack
  ResumeThread(hThread)
  WaitForSingleObject(hThread, INFINITE)
  CloseHandle(hThread)
```

**Performance Impact:**
- Thread creation: ~100-200ms per syscall
- 10-20 syscalls per injection = **2-4 second delay** (unacceptable!)

### Solution Options

#### Option A: Pre-allocated Thread Pool (Better Performance)
**Pros:**
- Amortizes thread creation cost (create 2-3 threads at startup)
- Acceptable latency (~20-50ms per syscall)
- Can spoof ALL syscalls

**Cons:**
- Complex state management (thread reuse, synchronization)
- Requires refactoring PurpleShade's syscall architecture
- More code = larger attack surface

#### Option B: Selective Spoofing (Simpler, Recommended)
**Pros:**
- Simple to implement - just add conditionals to 2-3 critical syscalls
- Minimal code changes
- Sufficient for EDR testing (we only care about sensitive operations)

**Cons:**
- Performance hit for those specific calls
- Not all syscalls are spoofed

**Recommended approach:** Spoof only these 3-4 CRITICAL syscalls:

1. **NtOpenProcess** - Opening LSASS/protected processes (HIGHEST priority)
2. **NtWriteVirtualMemory** - Writing shellcode to remote process
3. **NtCreateThreadEx** - Creating remote threads (APC injection alternative)
4. **NtQueueApcThread** - APC-based injection

All other syscalls (NtAllocateVirtualMemory, NtProtectVirtualMemory, NtClose, etc.) use normal indirect syscalls.

## Integration Requirements

### 1. Modify `syscalls/definitions.nim`

Add conditional spoofing to critical syscall wrappers:

```nim
when defined(STACK_SPOOF):
  import stack_spoof
  import stack_spoof_types
  import call_stacks

proc NtOpenProcess(...): NTSTATUS =
  when defined(STACK_SPOOF):
    # Use spoofed syscall for this critical operation
    let info = syscallTable["NtOpenProcess"]
    return executeSpoofedSyscall(info.address,
                                  cast[uint64](ProcessHandle),
                                  cast[uint64](DesiredAccess),
                                  cast[uint64](ObjectAttributes),
                                  cast[uint64](ClientId))
  elif USE_INDIRECT_SYSCALLS:
    # Normal indirect syscall path
    return doSyscall(info.ssn, info.address, ...)
```

### 2. Add Builder Flag (`builder/all_builder.nim`)

```nim
type BuildConfig = object
  ...
  stackSpoof: bool            # --stack-spoof
  stackSpoofProfile: string   # --stack-profile (wmi|rpc|svchost) default: wmi
```

Parse arguments:

```nim
of "--stack-spoof":
  config.stackSpoof = true
of "--stack-profile":
  i += 1
  config.stackSpoofProfile = paramStr(i)  # wmi, rpc, or svchost
```

Add compile flag:

```nim
if config.stackSpoof:
  compileFlags.add " -d:STACK_SPOOF"
  compileFlags.add " -d:STACK_PROFILE=" & config.stackSpoofProfile
```

### 3. Initialize Profile at Startup

In loader initialization (before first syscall):

```nim
when defined(STACK_SPOOF):
  when defined(STACK_PROFILE_RPC):
    if not setCallStackProfile(RPC_PROFILE):
      echo "[!] Failed to initialize call stack profile"
  elif defined(STACK_PROFILE_SVCHOST):
    if not setCallStackProfile(SVCHOST_PROFILE):
      echo "[!] Failed to initialize call stack profile"
  else:  # Default to WMI
    if not setCallStackProfile(WMI_PROFILE):
      echo "[!] Failed to initialize call stack profile"
```

### 4. Update GUI (`purpleshade_gui.html`)

Add checkbox under syscall evasion section:

```html
<div class="form-group">
  <label>
    <input type="checkbox" id="stackSpoof" data-flag="--stack-spoof">
    Call Stack Spoofing
    <span class="text-xs bg-red-500 text-white px-2 py-1 rounded ml-2">🎭 EDR Stealth</span>
  </label>
  <p class="text-xs text-gray-600 ml-6">
    Fabricate legitimate call stacks (WMI/RPC/Svchost) for critical syscalls.
    Adds ~150ms per spoofed call. Best with indirect syscalls.
  </p>
</div>

<div class="form-group ml-6" id="stackProfileGroup" style="display:none;">
  <label for="stackProfile">Call Stack Profile:</label>
  <select id="stackProfile">
    <option value="wmi" selected>WMI (wmiprvse.exe)</option>
    <option value="rpc">RPC (svchost.exe RPC server)</option>
    <option value="svchost">Svchost (sysmain.dll service)</option>
  </select>
</div>
```

JavaScript to show/hide profile selector:

```javascript
document.getElementById('stackSpoof').addEventListener('change', function(e) {
  document.getElementById('stackProfileGroup').style.display =
    e.target.checked ? 'block' : 'none';
});
```

## Testing Plan

1. **Baseline Test** (no spoofing):
   ```bash
   ./purpleshade_builder.exe build -i calc.bin -o test_baseline.exe --worker-factory --indirect-syscalls --debug
   ```

2. **Stack Spoofing Test** (WMI profile):
   ```bash
   ./purpleshade_builder.exe build -i calc.bin -o test_spoofed.exe --worker-factory --indirect-syscalls --stack-spoof --stack-profile wmi --debug
   ```

3. **Verification**:
   - Run Sysmon with stack trace logging
   - Compare call stacks in Event ID 10 (ProcessAccess)
   - Baseline should show purpleshade.exe → ntdll.dll
   - Spoofed should show purpleshade.exe → CorperfmonExt.dll → KERNELBASE.dll → ntdll.dll

4. **Performance Test**:
   - Measure execution time difference
   - Acceptable: <500ms overhead for Worker Factory (only spoofs NtOpenProcess + NtWriteVirtualMemory)

## EDR Detection Value

### What This Defeats

✅ **Call Stack Analysis** - EDRs that flag unusual call stacks (e.g., shellcode → ntdll.dll)
✅ **Origin Validation** - EDRs that verify syscalls originate from legitimate code paths
✅ **Behavioral Heuristics** - Reduces suspicion score (looks like .NET/RPC/Service activity)

### What This Doesn't Defeat

❌ **Memory Scanning** - Still need Caro-Kann for RW→RX evasion
❌ **Userland Hooking** - Still need indirect syscalls to bypass hooks
❌ **Kernel Callbacks** - PsSetCreateProcessNotifyRoutine still fires
❌ **Signature Matching** - Still need encryption/obfuscation

**Stack spoofing is ONE layer in defense-in-depth**, not a silver bullet.

## Implementation Priority

**Recommended:**
Implement Option B (Selective Spoofing) for purple team testing.

**Reasoning:**
- Simple to add (20-30 lines of code changes)
- Sufficient for EDR behavioral testing
- Performance hit only on 2-3 calls (acceptable for testing)
- Demonstrates technique for blue team BIOC development

**Future Enhancement:**
If latency becomes unacceptable, implement Option A (Thread Pool) later.

## Files Modified Summary

- ✅ `syscalls/stack_spoof_types.nim` - Type definitions (complete)
- ✅ `syscalls/call_stacks.nim` - Call stack profiles (complete)
- ✅ `syscalls/stack_spoof.nim` - Core spoofing logic (complete)
- ⏳ `syscalls/definitions.nim` - Add conditional spoofing to NtOpenProcess, NtWriteVirtualMemory, etc.
- ⏳ `builder/all_builder.nim` - Add --stack-spoof flag and profile selection
- ⏳ `purpleshade_gui.html` - Add UI checkbox and profile dropdown
- ⏳ Loader initialization - Set call stack profile at startup

## Next Steps

1. Add `when defined(STACK_SPOOF)` conditionals to 3-4 critical syscalls in `syscalls/definitions.nim`
2. Add `--stack-spoof` and `--stack-profile` flags to builder argument parser
3. Update GUI with stack spoofing checkbox
4. Test with Worker Factory + Sysmon monitoring
5. Document call stack differences in Sysmon logs (baseline vs spoofed)
6. Create blue team detection rules based on spoofed patterns

---

**Status:** Foundation complete, awaiting selective integration decision
**Estimated remaining work:** 2-3 hours for Option B implementation
**Testing time:** 30 minutes with Sysmon
