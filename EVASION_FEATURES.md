# PurpleShade Evasion Features Guide

This document covers advanced evasion techniques available in PurpleShade for testing EDR detection and blue team tuning.

---

## Table of Contents

1. [Process Spawn Evasion](#process-spawn-evasion)
2. [Callback-Based Execution](#callback-based-execution)
3. [Disk & Memory Evasion](#disk--memory-evasion)

---

## Process Spawn Evasion

### PPID Spoofing (`--ppid-spoof`)

**What it does:** Spawned processes appear as children of a specified parent process (default: `explorer.exe`) instead of your loader.

**How it works:**
- Uses `STARTUPINFOEXA` with `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`
- Enumerates running processes to find the target parent by name
- Opens handle to parent process with `PROCESS_CREATE_PROCESS` access
- Sets parent handle in process creation attributes

**Detection surface:**
- EDRs can detect: Process tree anomalies (e.g., explorer.exe spawning cmd.exe with suspicious parent/child relationship)
- Kernel callbacks: `PsSetCreateProcessNotifyRoutineEx` can see real parent vs spoofed parent
- ETW events: `Microsoft-Windows-Kernel-Process` provider logs parent PID mismatches

**Usage:**
```bash
# Default parent (explorer.exe)
--ppid-spoof

# Specify parent process
--ppid-spoof svchost.exe
```

**Compatibility:**
- ✅ Works with: `--spawn-process`, `--process-hollowing`, `--transacted-hollowing`
- ❌ Requires: A spawn-based execution mode

**Example:**
```bash
./purpleshade_single.exe build -i beacon.bin -o payload.exe \
  --spawn-process "C:\Windows\System32\notepad.exe" \
  --ppid-spoof explorer.exe \
  --indirect-syscalls
```

---

### Block Non-Microsoft DLLs (`--block-non-ms-dlls`)

**What it does:** Prevents ALL non-Microsoft signed DLLs from loading into the spawned child process, including EDR hook DLLs.

**How it works:**
- Uses `STARTUPINFOEXA` with `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`
- Sets `PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON`
- Windows kernel validates DLL signatures at load time
- Non-Microsoft DLLs fail silently (no exceptions thrown)

**Detection surface:**
- EDRs can detect: Process creation with signature-restricted mitigation policies
- Kernel callbacks: `PsSetLoadImageNotifyRoutine` shows blocked DLL loads
- Side effect: **Zero EDR visibility into child process** (no hooks = blind EDR)

**⚠️ CRITICAL LIMITATION:**

**Blocks ALL non-Microsoft DLLs**, including:
- ✅ EDR hook DLLs (intended - prevents AV/EDR from monitoring child process)
- ❌ OpenSSL / libssl / libcrypto (side effect - breaks HTTPS C2 agents)
- ❌ Third-party crypto libraries
- ❌ Any DLL your shellcode depends on that isn't signed by Microsoft

**When to use:**
- ✅ Pure in-memory payloads with no external DLL dependencies
- ✅ Payloads using only Windows native APIs (WinHTTP, Schannel, Kernel32, ntdll)
- ✅ Testing/demonstrating EDR hook prevention
- ❌ **NOT compatible with C2 agents that use OpenSSL** (Cobalt Strike, Sliver, etc.)

**Solutions for C2 agents:**
1. **Use PPID spoofing WITHOUT BNDM** (still effective, just doesn't block DLLs)
2. **Modify C2 agent to use Windows native HTTPS:**
   - WinHTTP API (Microsoft-signed, built into Windows)
   - WinINet API
   - Schannel for TLS
3. **Statically link SSL into shellcode** (increases size significantly)

**Usage:**
```bash
# BNDM alone (blocks EDR hooks)
--block-non-ms-dlls

# Combined with PPID spoofing (maximum evasion, but breaks non-MS DLLs)
--ppid-spoof explorer.exe --block-non-ms-dlls
```

**Compatibility:**
- ✅ Works with: `--spawn-process`, `--process-hollowing`, `--transacted-hollowing`
- ✅ Can be combined with: `--ppid-spoof`
- ❌ Requires: A spawn-based execution mode
- ⚠️ **Breaks: Payloads that load non-Microsoft DLLs**

**Example (pure in-memory payload):**
```bash
./purpleshade_single.exe build -i payload.bin -o loader.exe \
  --spawn-process "C:\Windows\System32\notepad.exe" \
  --ppid-spoof explorer.exe \
  --block-non-ms-dlls \
  --indirect-syscalls
```

**Example (C2 agent - use PPID only):**
```bash
# DON'T use --block-non-ms-dlls with C2 agents!
./purpleshade_single.exe build -i beacon.bin -o loader.exe \
  --spawn-process "C:\Windows\System32\notepad.exe" \
  --ppid-spoof explorer.exe \
  --indirect-syscalls
```

---

## Callback-Based Execution

These techniques execute shellcode as Windows callback functions instead of traditional thread creation. No `CreateThread` or `NtCreateThreadEx` - shellcode runs in existing OS threads.

### Common Properties

**All callback-based execution methods:**
- ✅ Local execution only (self-injection)
- ✅ No `CreateThread` / `NtCreateThreadEx` calls
- ✅ Shellcode runs in Windows-owned threads (e.g., window message pump, timer thread pool)
- ❌ Mutually exclusive (can only use one callback method at a time)

---

### EnumChildWindows Callback (`--enum-child-windows`)

**What it does:** Shellcode executes as a `WNDENUMPROC` callback function for each child window of the desktop.

**How it works:**
1. Allocates RWX (or RW+VirtualProtect to RX) memory for shellcode
2. Casts shellcode buffer to `WNDENUMPROC` function pointer
3. Calls `EnumChildWindows(GetDesktopWindow(), shellcode_callback, 0)`
4. Windows calls shellcode once per child window on the desktop
5. Shellcode executes in the context of the enumeration thread

**Detection surface:**
- Behavioral: Unusual `EnumChildWindows` usage with suspicious callback addresses
- Memory scanning: Callback points to non-module memory region
- Call stack: Shellcode execution originates from `user32!EnumChildWindows`

**Usage:**
```bash
./purpleshade_single.exe build -i beacon.bin -o payload.exe \
  --enum-child-windows \
  --indirect-syscalls
```

**Blue team detection:**
- Monitor `EnumChildWindows` API calls from unusual processes
- Inspect callback function addresses (should be within legitimate module ranges)
- Stack traces showing shellcode execution from enumeration context

---

### EnumUILanguages Callback (`--enum-ui-languages`)

**What it does:** Shellcode executes as a `UILANGUAGE_ENUMPROCW` callback function for each installed UI language.

**How it works:**
1. Allocates RWX (or RW+VirtualProtect to RX) memory for shellcode
2. Casts shellcode buffer to `UILANGUAGE_ENUMPROCW` function pointer
3. Calls `EnumUILanguagesW(shellcode_callback, 0, 0)`
4. Windows calls shellcode once per installed UI language
5. Shellcode executes in the context of the enumeration thread

**Detection surface:**
- Behavioral: Unusual `EnumUILanguagesW` usage with suspicious callback addresses
- Memory scanning: Callback points to non-module memory region
- Call stack: Shellcode execution originates from `kernel32!EnumUILanguagesW`

**Usage:**
```bash
./purpleshade_single.exe build -i beacon.bin -o payload.exe \
  --enum-ui-languages \
  --indirect-syscalls
```

**Blue team detection:**
- Monitor `EnumUILanguagesW` API calls from unusual processes
- Inspect callback function addresses
- Stack traces showing shellcode execution from language enumeration

---

### Timer Callback (`--timer-callback`)

**What it does:** Shellcode fires in the timer thread pool via `CreateTimerQueueTimer` - **no `CreateThread` call at all**.

**How it works:**
1. Allocates RWX (or RW+VirtualProtect to RX) memory for shellcode
2. Casts shellcode buffer to `WAITORTIMERCALLBACK` function pointer
3. Calls `CreateTimerQueueTimer(hTimer, NULL, shellcode_callback, NULL, 100, 0, WT_EXECUTEONLYONCE)`
4. Shellcode fires after 100ms in a Windows thread pool worker thread
5. Executes in the context of the global timer queue thread pool

**Detection surface:**
- Behavioral: Timer queue usage with suspicious callback addresses
- Memory scanning: Timer callback points to non-module memory region
- Call stack: Shellcode execution originates from thread pool worker threads
- Thread analysis: Worker threads with unusual execution patterns

**Usage:**
```bash
./purpleshade_single.exe build -i beacon.bin -o payload.exe \
  --timer-callback \
  --indirect-syscalls
```

**Blue team detection:**
- Monitor `CreateTimerQueueTimer` API calls
- Inspect timer callback function addresses
- Thread pool worker thread stack traces
- Memory regions with RWX permissions pointed to by timer callbacks

---

## Disk & Memory Evasion

### PE Header Wipe (`--wipe-headers`)

**What it does:** Zeros the first 4KB of the loader's own memory (DOS header + PE headers) right before shellcode execution.

**How it works:**
1. Loader completes setup (decryption, anti-debug checks, guardrails, etc.)
2. Just before shellcode execution, calls `RtlZeroMemory(GetModuleHandle(NULL), 4096)`
3. Wipes DOS header (`MZ` signature) and PE header (`PE\0\0` signature)
4. Shellcode executes with wiped headers
5. Memory forensics tools scanning for PE signatures find nothing

**Detection surface:**
- Behavioral: Process with zeroed PE headers (highly suspicious)
- Memory scanning: Executable without valid PE structure
- Process metadata: Process with missing/corrupted headers
- Side effect: Process cannot be analyzed by standard PE parsers

**What gets wiped:**
```
[0x00000000 - 0x00001000] = All zeros
├─ DOS Header (MZ signature)
├─ DOS Stub
├─ PE Signature (PE\0\0)
├─ COFF Header
├─ Optional Header
└─ Section Headers
```

**Usage:**
```bash
./purpleshade_single.exe build -i beacon.bin -o payload.exe \
  --wipe-headers \
  --indirect-syscalls
```

**Blue team detection:**
- Memory scans for processes with zeroed PE headers
- Monitor `RtlZeroMemory` / `memset` calls targeting image base
- Process analysis tools showing missing/corrupted headers
- Heuristic: Running executable without valid PE structure

**Trade-offs:**
- ✅ Blinds memory forensics tools looking for PE signatures
- ✅ Complicates memory dumping and analysis
- ❌ Highly anomalous behavior (easily flagged by heuristics)
- ❌ Process cannot be analyzed by standard tools (suspicious in itself)

---

### Self-Delete (`--self-delete`)

**What it does:** Deletes the executable file from disk while the process is still running using Alternate Data Stream (ADS) rename technique.

**How it works:**
1. Loader starts execution
2. Opens handle to itself: `CreateFileW(argv[0], DELETE, FILE_SHARE_DELETE, ...)`
3. Renames `:$DATA` stream to `:junk` using `SetFileInformationByHandle` with `FileRenameInfo`
4. Marks file for deletion on close using `FILE_FLAG_DELETE_ON_CLOSE`
5. Closes handle - file disappears from disk immediately
6. Process continues running (already loaded in memory)
7. Shellcode executes normally

**Detection surface:**
- Behavioral: Process deletes its own executable
- File system events: ADS rename + deletion while process running
- Process analysis: Running executable with no corresponding file on disk
- Side effect: Cannot re-analyze the original file (it's gone)

**Technical details:**
```c
// Rename :$DATA stream to :junk
FILE_RENAME_INFO rename = {
    .ReplaceIfExists = FALSE,
    .FileName = L":junk"
};
SetFileInformationByHandle(hFile, FileRenameInfo, &rename, ...);

// Mark for deletion
FILE_DISPOSITION_INFO dispose = { .DeleteFile = TRUE };
SetFileInformationByHandle(hFile, FileDispositionInfo, &dispose, ...);
```

**Usage:**
```bash
./purpleshade_single.exe build -i beacon.bin -o payload.exe \
  --self-delete \
  --indirect-syscalls
```

**Blue team detection:**
- Monitor `FILE_RENAME_INFO` calls targeting ADS streams
- File system minifilter: Processes renaming their own `:$DATA` stream
- Process execution events where executable file no longer exists
- Heuristic: Self-deletion behavior (common malware technique)

**Trade-offs:**
- ✅ Removes forensic evidence from disk immediately
- ✅ Complicates incident response (cannot re-analyze executable)
- ❌ Highly suspicious behavior (easily flagged by EDRs)
- ❌ Cannot restart/re-run the payload (file is deleted)

---

### String Encryption (`--string-encrypt`)

**What it does:** XOR-encrypts ALL string literals (API names, DLL names, debug messages) at compile time. No plaintext strings survive in the binary.

**How it works:**
1. Nim term-rewriting macro intercepts every string literal during compilation
2. Each literal is XOR-encrypted with a per-string rotating key (FNV-1 hash)
3. Compile-time seed derived from `CompileDate & CompileTime` — different keys each build
4. At runtime, `thisisStrange()` decrypts each string on use (`{.noinline.}` to prevent bloat)
5. `{.noRewrite.}` pragma prevents infinite recursion (decrypted string won't be re-encrypted)

**Detection surface:**
- No static string signatures — YARA rules matching `"AmsiScanBuffer"` + `"ntdll.dll"` will fail
- Binary entropy analysis: encrypted strings increase entropy of `.rdata`/`.data` sections
- Behavioral: Strings are decrypted at runtime, so memory forensics on a running process can still recover them

**What gets encrypted (automatically):**
- ~50+ API/DLL names: `"ntdll.dll"`, `"AmsiScanBuffer"`, `"NtAllocateVirtualMemory"`, etc.
- ~100+ debug messages: `"[+] AMSI patched"`, `"[*] Using indirect syscalls"`, etc.
- ~10+ paths/process names: `"explorer.exe"`, `"svchost.exe"`, etc.
- Strings ≤2 characters are skipped (not signaturable, avoids `strformat` conflicts)

**Usage:**
```bash
./purpleshade_single.exe build -i beacon.bin -o payload.exe \
  --string-encrypt \
  --indirect-syscalls
```

**Verification:**
```bash
# Strings should NOT appear in the binary
strings payload.exe | grep -i "ntdll"        # Should return nothing
strings payload.exe | grep -i "AmsiScan"     # Should return nothing
```

**Blue team detection:**
- Elevated `.rdata` section entropy (encrypted string blobs)
- Runtime memory scanning after decryption can recover strings
- Behavioral analysis is unaffected (APIs are still called the same way)

**Trade-offs:**
- ✅ Eliminates all static string signatures from the binary
- ✅ Automatic — no manual wrapping of individual strings
- ✅ Per-build unique keys (recompilation changes all encrypted blobs)
- ✅ Negligible runtime overhead (nanosecond XOR per string)
- ❌ Does not protect against runtime memory forensics
- ❌ Increases binary entropy (detectable by entropy scanners)

---

## Combining Techniques

### Recommended Combinations

**Maximum OPSEC (C2 agents with DLL dependencies):**
```bash
./purpleshade_single.exe build -i beacon.bin -o payload.exe \
  --spawn-process "C:\Windows\System32\notepad.exe" \
  --ppid-spoof explorer.exe \
  --indirect-syscalls \
  --unhook \
  --amsi-patch \
  --etw-full-patch
```
- ✅ PPID spoofing for process tree hiding
- ✅ NO --block-non-ms-dlls (allows C2 SSL libraries to load)
- ✅ Unhooking + AMSI/ETW patches for evasion

**Maximum EDR Blindness (pure in-memory payloads):**
```bash
./purpleshade_single.exe build -i pure_payload.bin -o payload.exe \
  --spawn-process "C:\Windows\System32\svchost.exe" \
  --ppid-spoof svchost.exe \
  --block-non-ms-dlls \
  --indirect-syscalls \
  --amsi-patch \
  --etw-full-patch \
  --wipe-headers
```
- ✅ PPID spoofing + BNDM (child process invisible to EDR)
- ✅ Header wiping for memory forensics evasion
- ⚠️ Only for payloads with no non-MS DLL dependencies

**Stealthy Local Execution:**
```bash
./purpleshade_single.exe build -i beacon.bin -o payload.exe \
  --timer-callback \
  --indirect-syscalls \
  --wipe-headers \
  --self-delete \
  --amsi-patch \
  --etw-full-patch
```
- ✅ No CreateThread (timer callback instead)
- ✅ Self-deletes from disk
- ✅ Wipes PE headers from memory
- ✅ Local execution only

---

## Detection Guidance for Blue Teams

### High-Confidence Indicators

These behaviors have low false positive rates:

1. **BNDM Policy Detection:**
   - `PsSetCreateProcessNotifyRoutineEx` callback shows mitigation policies
   - ETW: `Microsoft-Windows-Kernel-Process/WINEVENT_KEYWORD_PROCESS`
   - Check `PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY`

2. **Self-Deletion:**
   - File system minifilter: ADS rename of `:$DATA` stream
   - Process deletes its own executable
   - Running process with non-existent file path

3. **PE Header Wipe:**
   - Memory scan: Process image base without MZ/PE signature
   - `RtlZeroMemory` calls targeting module base address

### Medium-Confidence Indicators

These may have false positives:

1. **PPID Spoofing:**
   - Process tree anomalies (e.g., explorer.exe → calc.exe → cmd.exe)
   - Parent/child relationship mismatches in ETW events
   - Unsigned process with unexpected parent

2. **Callback-Based Execution:**
   - Callback functions pointing to non-module memory
   - RWX regions used as callback addresses
   - Unusual API call patterns (e.g., `EnumChildWindows` from LOLBin)

### Recommended Detection Rules

**Sigma Rule Example (BNDM):**
```yaml
title: Process Created with Block Non-Microsoft DLLs Policy
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    MitigationPolicy|contains: 'BlockNonMicrosoftBinaries'
  condition: selection
level: high
```

**ETW Provider:**
```
Microsoft-Windows-Kernel-Process
└─ WINEVENT_KEYWORD_PROCESS (0x10)
    └─ EventID 1 (ProcessStart)
        └─ Check: ProcessMitigationPolicy field
```

---

## References

- [Microsoft Docs: PROC_THREAD_ATTRIBUTE_LIST](https://docs.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [Microsoft Docs: Process Mitigation Policies](https://docs.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setprocessmitigationpolicy)
- [Elastic Security: Parent PID Spoofing](https://www.elastic.co/blog/detecting-parent-pid-spoofing)
- [Red Canary: Alternate Data Streams](https://redcanary.com/threat-detection-report/techniques/ntfs-file-attributes/)
