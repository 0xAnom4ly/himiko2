# PurpleShade Development Roadmap

> **Status:** Active Development
> **Last Updated:** 2026-03-12
> **Sources:** [Payload Evasion Architecture Map](https://kypvas.github.io/payload-evasion-architecture-map/) · [SysWhispers4](https://github.com/JoasASantos/SysWhispers4)

---

## ✅ Currently Implemented

### Syscall Layer
- ✅ Direct Syscalls (Hell's Gate)
- ✅ Indirect Syscalls (Halo's Gate / Freshy Calls)
- ✅ Exception Dispatcher Bypass (KiUserExceptionDispatcher + hardware breakpoints)
- ✅ Stack Spoofing (SilentMoonwalk ROP desync — syscalls appear from KERNELBASE.DLL)

### Memory Scan Evasion
- ✅ Caro-Kann (RW encrypted → RX decrypted, kernel scan avoidance)
- ✅ Caro-Inline (runtime polymorphic XOR32 stub, 17 technique combos)
- ✅ RWX Hunting (inject into existing RWX memory, no new RWX allocation)

### Injection Techniques
- ✅ Local thread execution (NtQueueApcThread)
- ✅ Spawn process (NtCreateThreadEx in new process)
- ✅ Inject process (NtWriteVirtualMemory + NtCreateThreadEx)
- ✅ Waiting Thread Hijacking (WTH) — hijack thread pool worker
- ✅ Process Hollowing — entry point overwrite
- ✅ Module Stomping — map DLL, stomp entry point
- ✅ Pool Party TP_WAIT — IoCompletion + thread pool
- ✅ Worker Factory — hijack StartRoutine (9.7/10 stealth)
- ✅ TP_TIMER — thread pool timer callbacks
- ✅ Threadless Injection — export hooking, no thread creation
- ✅ CoE Wrapper — prevents shellcode return crashes

### Execution Methods
- ✅ Windows Fibers (plain + manual stack pivot)
- ✅ EnumDisplayMonitors callback
- ✅ EnumFontFamilies callback
- ✅ EnumSystemLocales callback
- ✅ EnumChildWindows callback
- ✅ EnumUILanguagesW callback
- ✅ CreateTimerQueueTimer callback (no CreateThread)
- ✅ Callback Chain (14-level sequential, depth configurable)
- ✅ Tail-Call Chain (FFI → ASM, 3 real API chains)

### Disk Evasion
- ✅ Wipe PE Headers (zero DOS+PE headers at runtime — blinds memory forensics)
- ✅ Self-Delete via ADS Rename (file disappears from disk while process runs)

### Encryption & Encoding
- ✅ AES-256-CTR
- ✅ RC4 stream cipher
- ✅ XOR (random key per build)
- ✅ Word Encoding (English word array, entropy reduction)
- ✅ Compile-time string encryption

### ETW Bypass
- ✅ EtwEventWrite patch
- ✅ EtwEventWriteFull patch
- ✅ NtTraceEvent + EtwNotificationRegister (syscall level)
- ✅ EtwEventWriteEx + EtwEventWriteTransfer (trace blind)

### Defaults (Always On)
- ✅ AMSI patch (opcode modification)
- ✅ NTDLL unhooking (fresh copy from disk)
- ✅ API hammering
- ✅ Anti-debug
- ✅ Anti-VM

### Purple Team
- ✅ Guardrails (domain / username / hostname / kill-date)
- ✅ Watermarking
- ✅ Execution delay
- ✅ Debug mode
- ✅ DLL output with custom export name

---

## 🔴 Tier 1 — High Value, Feasible

### ~~0. AMSI E_INVALIDARG Patch~~ ✅ ALREADY DONE

Current patch bytes `[0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3]` = `MOV EAX, 0x80070057; RET` = E_INVALIDARG. This was already implemented — not just a plain RET.

---

### 1. PPID Spoofing + Block Non-Microsoft DLLs

**Priority:** #1 — biggest missing feature for spawn-process mode

Two attributes, one `UpdateProcThreadAttribute` call:
- **PPID Spoofing:** spawned process appears as child of explorer.exe/svchost.exe instead of malware
- **Block Non-MS DLLs:** EDR hook DLLs cannot inject into the spawned child — they simply fail to load

```bash
--ppid-spoof [explorer.exe]   # Spoof parent PID (default: explorer.exe)
--block-non-ms-dlls           # PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON
```

- Requires `--spawn-process`
- `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` + `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`
- Both can be set in the same `lpAttributeList`
- BNDM is brutal: the hooking DLL load fails silently, EDR has no visibility into the child

**Complexity:** Low (15-30 lines)
**References:** [Block Non-Microsoft Binaries](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)

---

### 2. KnownDlls NTDLL Unhooking

**Priority:** #2 — replaces a currently detectable approach

Current `--no-unhook` reads NTDLL from disk. Problem: EDRs use minifilter drivers to intercept file reads and tamper with the returned NTDLL bytes — defeating the unhook entirely.

`\KnownDlls\ntdll.dll` is a kernel section object, not a file. Minifilter drivers don't intercept section opens — so clean bytes come through unmodified.

```bash
--unhook-knowndlls   # NtOpenSection(\KnownDlls\ntdll.dll) + NtMapViewOfSection
```

- `NtOpenSection` → `NtMapViewOfSection` → copy clean .text section bytes over hooked copy
- Bypasses minifilter driver interception entirely
- Should become the new default unhooking method

**Complexity:** Medium (50-80 lines)
**References:** [KnownDlls technique](https://www.solomonsklash.io/pe-parsing-for-fun-and-profit.html)

---

### 3. HAMSICONTEXT Corruption (Data-Only AMSI Bypass)

**Priority:** #3 — eliminates VirtualProtect/WriteProcessMemory telemetry from AMSI bypass

Current AMSI patch writes opcodes → requires VirtualProtect (PAGE_EXECUTE_READWRITE) → triggers Elastic rule `defense_evasion_amsi_or_wldp_bypass_via_memory_patching`.

HAMSICONTEXT corruption is data-only: corrupt the `HAMSICONTEXT` structure to force early return before scanning. No code patches, no permission changes, no API footprint.

```bash
--amsi-ctx-corrupt   # Corrupt HAMSICONTEXT structure (no VirtualProtect, no WriteProcessMemory)
```

- Read `amsi.dll` exports, locate context structure
- Corrupt specific fields to make `AmsiScanBuffer` return early (AMSI_RESULT_CLEAN)
- Zero API footprint — pure memory write to data section

**Complexity:** Medium (40-60 lines)
**References:** [HAMSICONTEXT bypass](https://rastamouse.me/memory-patching-amsi-bypass/)

---

### 4. EnumChildWindows + EnumUILanguages Callbacks

**Priority:** #4 — free wins on existing callback framework

Two additional callback techniques to add alongside the existing EnumDisplayMonitors, EnumFontFamilies, EnumSystemLocales:

```bash
--enum-child-windows    # EnumChildWindows(GetDesktopWindow(), shellcode, 0)
--enum-ui-languages     # EnumUILanguagesW(shellcode, MUI_LANGUAGE_NAME, 0)
```

- Identical pattern to existing callback modules
- Each is 10-15 lines following the same `when USE_ENUM_*:` pattern
- Adds 2 more execution paths for blue team detection engineering

**Complexity:** Very Low (10-15 lines each)

---

### 5. CreateTimerQueueTimer Callback

**Priority:** #5 — new callback paradigm with no CreateThread

```bash
--timer-callback   # CreateTimerQueueTimer(NULL, NULL, shellcode, NULL, 0, 0, WT_EXECUTEINTIMERTHREAD)
```

- No `CreateThread` API call at all
- Shellcode fires as a timer callback in the thread pool
- `WaitForSingleObject(INFINITE)` keeps process alive
- Bypasses all thread-creation event monitoring
- Different execution path from all existing callback techniques

**Complexity:** Low (20-30 lines)

---

### 6. Tartarus' Gate

**Priority:** #6 — strict upgrade to existing Halo's Gate

Current `--indirect-syscalls` (Halo's Gate) only detects `E9` (JMP) hooks and scans ±1 neighbor stub. Tartarus' Gate detects **4 hook patterns** (`E9`, `FF25`, `EB`, `CC`) and scans **±16 neighbors** — far more thorough in heavily-hooked environments.

```bash
--tartarus-gate   # Multi-pattern hook detection (E9/FF25/EB/CC), ±16 neighbor scan
```

- Extends the existing Halo's Gate resolver with minimal changes
- Could become the new default when `--indirect-syscalls` is specified
- No new syscall infrastructure needed — just a better lookup loop

**Complexity:** Low (extend existing resolver, ~20-30 lines)
**Source:** SysWhispers4

---

### 7. RecycledGate (Hybrid Resolver)

**Priority:** #7 — "most resilient SSN method available"

Combines FreshyCalls (VA sorting) with Hell's Gate (opcode validation):
- Get SSN from sorted VA position (always works, even if hooked)
- Validate against opcode bytes if stub is clean
- If hooked → trust sorted position; if clean → cross-validate with opcodes

Best of both worlds: FreshyCalls resilience + Hell's Gate accuracy.

```bash
--recycled-gate   # Hybrid: VA sort + opcode validation (most resilient)
```

New third resolver option alongside `--direct-syscalls` and `--indirect-syscalls`. Reuses existing FreshyCalls + Hell's Gate logic as components.

**Complexity:** Medium (new resolver combining two existing approaches, ~50-70 lines)
**Source:** SysWhispers4

---

### 8. SSN Table Encryption at Rest

**Priority:** #8 — defeats memory scanner SSN table fingerprinting

Currently resolved SSNs sit in a plaintext hashmap in memory. Memory scanners can find the table and extract SSNs to fingerprint PurpleShade. XOR-encrypting the table at rest with a random compile-time key forces scanners to decrypt before reading.

```bash
--encrypt-ssn-table   # XOR-encrypt resolved SSN table, decrypt JIT before use
```

- Generate random XOR key at compile time
- Store table encrypted, decrypt on each syscall dispatch
- Re-encrypt after use (optional, adds overhead)

**Complexity:** Low-Medium (~40-60 lines)
**Source:** SysWhispers4

---

## 🟡 Tier 2 — Medium Value

### 6. IPv4 / MAC Address Shellcode Fuscation

**Priority:** #6 — IAT camouflage + entropy reduction, no crypto imports

Encode shellcode as arrays of IPv4 addresses or MAC addresses. Decode at runtime using legitimate Windows network APIs — no crypto library in IAT.

```bash
--ipv4-encode   # Shellcode as IPv4 array → RtlIpv4StringToAddressA (ntdll)
--mac-encode    # Shellcode as MAC array → RtlEthernetStringToAddressA (ntdll)
```

- Complements existing `--word-encoding`
- IAT shows `RtlIpv4StringToAddressA` / `RtlEthernetStringToAddressA` — looks like network code
- **Note:** UUID encoding (`UuidFromStringA`) was detected by MDE as of March 2025 — skip UUID, prioritize IPv4/MAC
- Requires padding to multiples of 4 (IPv4) or 6 (MAC) bytes

**Complexity:** Medium (60-80 lines per encoder)

---

### 7. PE Header Wiping

**Priority:** #7 — < 10 lines, big forensics impact

After shellcode executes and the loader has done its work, zero out the PE headers of the current process in memory. Blinds hollows_hunter, Moneta, and similar memory forensics tools that look for PE magic bytes.

```bash
--wipe-headers   # Zero MZ/DOS/NT headers post-execution
```

- Read `PEB->ImageBaseAddress`, overwrite first 0x1000 bytes with zeros
- Happens after all setup is complete, before shellcode runs
- Trivial to implement, hard to detect

**Complexity:** Very Low (5-10 lines)

---

### 8. Allocation Multiplexing + Sub-PAGE_SIZE

**Priority:** #8 — ESET AMS bypass

Two related allocation tricks:

**Sub-PAGE_SIZE:** ESET Advanced Memory Scanner explicitly skips allocations under 4096 bytes. Small payloads (stagers, shellcode stubs) can use this.

```bash
--sub-page-alloc   # Allocate <4096 bytes (ESET AMS sub-PAGE_SIZE exemption)
```

**Allocation Multiplexing:** Instead of one large contiguous allocation, split into multiple 4096-byte pages allocated backwards (high → low address). Fragments telemetry across multiple allocation events.

```bash
--alloc-multiplex   # Split into multiple 4096-byte pages, allocate high→low
```

**Complexity:** Medium (40-60 lines)
**References:** [ESET AMS internals](https://www.welivesecurity.com/research/eset-ams/)

---

### 9. Dirty Vanity (Process Reflection Injection)

**Priority:** #9 — no CreateProcess callback

Fork own process via `RtlCreateProcessReflection` and inject into the fork. No `NtCreateProcess` / `CreateProcess` callbacks fire — EDR process creation telemetry is blind to this.

```bash
--dirty-vanity   # Fork via RtlCreateProcessReflection (no process creation callback)
```

- `RtlCreateProcessReflection(hProcess, RTL_CLONE_PROCESS_FLAGS_INHERIT_HANDLES, ...)`
- Fork inherits parent token and memory map
- `DontCallForThreads` flag suppresses thread creation notifications
- Write shellcode into forked process memory, execute

**Complexity:** Medium-High (80-120 lines)
**References:** [Dirty Vanity](https://github.com/deepinstinct/Dirty-Vanity)

---

### 10. Self-Deletion via ADS

**Priority:** #10 — post-execution OpSec cleanup

Delete the payload from disk while the process continues running. Standard Windows delete fails (`ERROR_ACCESS_DENIED`) on running executables. ADS rename trick works:

```bash
--self-delete   # ADS rename (:$DATA stream) + FileDispositionInfo while running
```

1. Open self with `DELETE | SYNCHRONIZE`
2. Rename `:$DATA` stream → `:junk` via `FileRenameInfo`
3. Mark for deletion via `FileDispositionInfo`
4. File disappears from disk; process continues in memory

**Complexity:** Low (30-40 lines)
**References:** [Process self-deletion](https://github.com/LloydLabs/delete-self-poc)

---

### 11. Hardware Breakpoint SSN Resolution

**Priority:** #11 — novel attack surface, infrastructure already exists

Instead of reading `mov eax, <SSN>` bytes from ntdll stubs in memory:
1. Set DR0 breakpoint on the `syscall` instruction inside ntdll
2. VEH fires when breakpoint is hit; `EAX` at that point contains the SSN
3. Capture it, remove breakpoint, store SSN

Cannot be defeated by standard inline hook placement since it reads from **CPU registers at execution time**, not function bytes. PurpleShade already has VEH infrastructure from the exception dispatcher bypass — reuse it.

```bash
--hwbp-resolve   # Extract SSNs via hardware breakpoints on syscall instructions
```

**Complexity:** Medium — VEH pattern exists in exception dispatcher code (~60-80 lines)
**Source:** SysWhispers4

---

### 12. Randomized Gadget Pool (64-Entry, RDTSC)

**Priority:** #12 — per-call entropy for indirect syscalls

Current indirect mode caches a single gadget address (one `syscall; ret` in ntdll). SW4 maintains a pool of 64 gadgets selected per-call via `RDTSC` — the return address varies every invocation, making call stack fingerprinting much harder.

Also fixes a SW3 regression: `RDTSC` corrupts `RDX` (2nd syscall argument) if not saved first.

```bash
--gadget-pool   # 64-entry gadget pool, RDTSC selection per call (requires --indirect-syscalls)
```

- Scan ntdll for all `syscall; ret` (0F 05 C3) sequences at init
- Store up to 64 addresses
- Per-call: `RDTSC % pool_size` selects gadget; save/restore RDX around RDTSC

**Complexity:** Medium (~50-70 lines)
**Source:** SysWhispers4

---

### 13. Egg Hunt Invocation

**Priority:** #13 — removes `0F 05` from binary static image

Instead of embedding a hardcoded `syscall` gadget address, scan process memory at runtime for `0F 05` (`syscall`) patterns and use whichever is found. No syscall opcodes appear anywhere in the binary's static image.

```bash
--egg-hunt   # Runtime memory scan for syscall gadgets (no 0F 05 in binary)
```

- At init: walk mapped memory regions, collect all `0F 05` occurrences in ntdll/kernel32
- Use first (or random) result as invocation gadget
- Complementary to `--indirect-syscalls`; targets static analysis that looks for `0F 05` in non-ntdll PEs

**Complexity:** Medium (~40-50 lines)
**Source:** SysWhispers4

---

## 🟢 Implementation Order

Based on OpSec impact per implementation effort:

| # | Feature | Effort | Impact | Source |
|---|---|---|---|---|
| 0 | AMSI E_INVALIDARG patch | Very Low | Low-Medium | SW4 |
| 1 | PPID Spoofing + Block Non-MS DLLs | Low | Very High | Evasion Map |
| 2 | KnownDlls NTDLL Unhooking | Medium | High (fixes broken feature) | Evasion Map |
| 3 | HAMSICONTEXT Corruption | Medium | High (removes API footprint) | Evasion Map |
| 4 | EnumChildWindows + EnumUILanguages | Very Low | Medium | Evasion Map |
| 5 | CreateTimerQueueTimer Callback | Low | Medium | Evasion Map |
| 6 | Tartarus' Gate | Low | High (strict upgrade to Halo's Gate) | SW4 |
| 7 | RecycledGate | Medium | High (most resilient resolver) | SW4 |
| 8 | SSN Table Encryption | Low-Medium | Medium | SW4 |
| 9 | IPv4 / MAC Fuscation | Medium | Medium | Evasion Map |
| 10 | PE Header Wiping | Very Low | Medium | Evasion Map |
| 11 | Sub-PAGE_SIZE + Alloc Multiplex | Medium | Medium (ESET-specific) | Evasion Map |
| 12 | Dirty Vanity | Medium-High | High | Evasion Map |
| 13 | Self-Deletion via ADS | Low | Low-Medium | Evasion Map |
| 14 | HW Breakpoint SSN Resolution | Medium | Medium | SW4 |
| 15 | Randomized Gadget Pool | Medium | Medium | SW4 |
| 16 | Egg Hunt Invocation | Medium | Low-Medium | SW4 |

---

## ❌ Intentionally Out of Scope

| Feature | Reason |
|---|---|
| Sleep Obfuscation (KrakenMask) | C2 framework responsibility, not loader |
| BYOVD / Kernel techniques | Out of scope for user-mode loader |
| UEFI/Bootkit | Out of scope |
| EDR process termination | Out of scope |
| COM hijacking / AppDomain | Delivery technique, not loader |
| ARM64 syscalls | Out of scope (x64 Windows target) |

---

## 📝 Notes

- **Stack Spoofing** added 2026-03-12 — both GUI and builder support `--stack-spoof`
- **KnownDlls unhooking** should eventually replace the disk-read method as default
- **HAMSICONTEXT corruption** should eventually replace opcode patching as default AMSI bypass
- **PPID + BNDM** is the single highest-value near-term addition for spawn-process engagements
- **Tartarus' Gate** is the easiest quick win from SysWhispers4 — extend existing Halo's Gate resolver
- **AMSI E_INVALIDARG** is a free improvement — one-line change to existing patch bytes
