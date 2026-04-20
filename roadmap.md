# PurpleShade Enhancement Roadmap

> Last Updated: 2026-03-29

## Purpose
Purple team tooling for detection engineering - implement offensive techniques to help blue teams build and tune EDR detections.

---

## Completed Work

### Phase 1: Extended ETW Bypasses (COMPLETE)

| Flag | Functions Patched | Description |
|------|------------------|-------------|
| `--etw-patch` | EtwEventWrite | Basic ETW bypass |
| `--etw-full-patch` | EtwEventWriteFull | Additional ETW function |
| `--etw-ti-disable` | NtTraceEvent, EtwNotificationRegister | Syscall-level + registration block |
| `--trace-blind` | EtwEventWriteEx, EtwEventWriteTransfer | Extended coverage |

### PPID Spoofing & Block Non-MS DLLs (COMPLETE)

| Flag | Description |
|------|-------------|
| `--ppid-spoof [process]` | Spoof parent PID (default: explorer.exe) |
| `--block-non-ms-dlls` | Block non-Microsoft DLLs in spawned process (BNDM) |

### Tartarus' Gate SSN Resolution (COMPLETE)

Three-tier syscall number resolution — works even when EDR hooks ntdll:
- **Tier 1: Hell's Gate** — read SSN directly from clean stubs
- **Tier 2: Halo's Gate** — walk neighbors when JMP at offset 0
- **Tier 3: Tartarus' Gate** — walk neighbors when JMP at offset +3

Upgrades `--indirect-syscalls` and `--direct-syscalls` silently. No new flags needed.

### Callstack Spoofing (COMPLETE)

| Flag | Description |
|------|-------------|
| `--stack-spoof` | SilentMoonwalk ROP-based call stack spoofing |
| `--tail-call-chain` | x64 ASM tail-call chain through real Windows APIs |

---

## Phase 2: High-Impact Evasion Techniques

**Goal:** Implement techniques that represent the biggest detection engineering gaps for blue teams.

### 2.1 Hardware Breakpoint Syscalls (COMPLETE)
- [x] Use DR0-DR3 registers for syscall dispatch
- [x] VEH handler catches EXCEPTION_SINGLE_STEP, executes syscall
- [x] No `syscall` instruction in loader code at all
- [x] HWBP setup without SetThreadContext (VEH + DebugBreak approach)
- [x] Add flag: `--hwbp-syscalls`
- **Why:** Growing in real-world use, very few detection rules exist. No syscall instruction = extremely hard to signature.
- **Reference:** SysWhispers4 HW Breakpoint method, Evasion Map "HWBP Without SetThreadContext"

### 2.2 Early Cascade Injection (COMPLETE)
- [x] Hijack `g_pfnSE_DllLoaded` (Shim Engine callback) in suspended child process
- [x] Spawn child with CFG disabled (`PROCESS_CREATION_MITIGATION_POLICY_CONTROL_FLOW_GUARD_ALWAYS_OFF`)
- [x] Pattern-scan ntdll to resolve `g_pfnSE_DllLoaded` + `g_ShimsEnabled` offsets
- [x] 66-byte x64 APC stub — queues shellcode via `NtQueueApcThread` before EDR DLLs load
- [x] Encode stub pointer with SharedUserData cookie (XOR + rotate, `uint32` to avoid sign-extension bug)
- [x] `VirtualProtectEx` to write into read-only `.mrdata` section
- [x] Add flag: `--early-cascade`
- **Why:** Shellcode executes before EDR DLLs load — hooks never install. Confirmed working on Windows 10 22H2.
- **Reference:** Evasion Map section 04

### 2.3 String Encryption (COMPLETE)
- [x] Compile-time encryption of all static strings
- [x] XOR per-string with unique keys, decrypt at runtime
- [x] Add flag: `--string-encrypt`
- **Why:** Without it, strings like "ntdll.dll", "NtAllocateVirtualMemory" are trivially signatured. Basic OPSEC gap.

### 2.4 Transacted Hollowing (COMPLETE)
- [x] Create NTFS transaction via dynamically loaded ktmw32.dll (`CreateTransaction`)
- [x] Write shellcode to transacted file (`CreateFileTransactedW` + `WriteFile`)
- [x] Create section from transacted file (`NtCreateSection` with `SEC_COMMIT` + `PAGE_READWRITE`)
- [x] Rollback transaction — file never touches disk (`RollbackTransaction`)
- [x] Map section locally, copy to target via `NtAllocateVirtualMemory` + `NtWriteVirtualMemory`
- [x] Protect shellcode to RX (`NtProtectVirtualMemory`)
- [x] PEB parsing + 12-byte jump stub at entry point (reused from process hollowing)
- [x] Compatible with PPID spoofing, BNDM, all syscall modes (indirect/direct/HWBP)
- [x] WinAPI fallback path (no syscalls) also working
- [x] Add flag: `--transacted-hollowing`
- [x] GUI integration with full flow diagrams, syscall/WinAPI data, mutual exclusion
- **Why:** Process Hollowing broken on Win11 24H2 per evasion map. Transacted Hollowing still viable.
- **Note:** Transacted file sections reject `PAGE_EXECUTE_*` protection. Shellcode is staged via section mapping, then copied to a proper RX allocation in the target process.

---

## Phase 3: Syscall & Unhooking Variants (SKIPPED)

**Skipped:** Existing capabilities already cover these use cases. Three syscall modes (indirect/direct/HWBP) with Tartarus' Gate 3-tier SSN resolution + Freshy Calls trampoline + `--unhook` make these redundant.

### ~~3.1 RecycledGate~~ — Freshy Calls trampoline already jumps to `syscall;ret` in ntdll
### ~~3.2 SyscallsFromDisk~~ — Tartarus' Gate resolves SSNs through hooks; disk reads are a known IOC EDR minifilters watch
### ~~3.3 Egg Hunter~~ — Overlaps with Freshy Calls `syscall;ret` scanning
### ~~3.4 Unhook from KnownDlls~~ — `--unhook` already exists with full ntdll restoration
### ~~3.5 Unhook from Suspended Process~~ — Noisy extra process spawn, Tartarus' Gate handles hooked stubs

---

## Phase 4: Advanced Injection Techniques

**Goal:** Implement injection techniques blue teams need detection rules for.

### 4.1 Dirty Vanity (Process Forking)
- [ ] Use `RtlCreateProcessReflection` to fork process
- [ ] Inject into forked copy
- [ ] Inherits parent token/security context
- [ ] Add flag: `--dirty-vanity`
- **Why:** Unique detection surface — process forking without CreateProcess.
- **Reference:** Evasion Map section 04

### 4.2 Early Bird APC (COMPLETE)
- [x] Create suspended process (reuses spawn_attrs.spawnSuspended for PPID/BNDM)
- [x] Allocate RW in remote process, write shellcode, flip to RX
- [x] NtQueueApcThread on suspended main thread — APC routine = shellcode start
- [x] NtResumeThread — APC fires inside LdrpInitialize → NtTestAlert, before EDR DLLs complete installing hooks
- [x] Compatible with all syscall modes (indirect/direct/HWBP) and WinAPI fallback
- [x] Compatible with PPID spoofing and Block Non-MS DLLs (BNDM)
- [x] No CFG-disable required — uses normal KiUserApcDispatcher path
- [x] Add flag: `--early-bird`
- **Why:** Classic pre-EDR execution — shellcode runs before EDR DllMain callbacks finish.
- **Reference:** Evasion Map section 04, FortyNorth Security "Early Bird APC Injection"

### 4.3 VEH-Based Injection
- [ ] Manipulate VEH linked list in .mrdata section
- [ ] Flip .mrdata from RO to RW and back
- [ ] Add flag: `--veh-inject`
- **Reference:** Evasion Map section 04

### 4.4 Thread Name-Calling (COMPLETE)
- [x] Two-APC approach (hasherezade/Check Point Research technique)
- [x] NtSetInformationThread(ThreadNameInformation) — shellcode stored in kernel non-paged pool
- [x] APC #1: GetThreadDescription via NtQueueApcThreadEx2 — remote process allocates heap + copies from kernel pool
- [x] Poll PEB.SpareUlongs (offset 0x340) via ReadProcessMemory for heap buffer pointer
- [x] NtProtectVirtualMemory RW→RX on remote heap buffer
- [x] APC #2: RtlDispatchAPC (ntdll ordinal 8) via NtQueueApcThreadEx2 — shellcode execution
- [x] No VirtualAllocEx or WriteProcessMemory — stealth 9.5/10
- [x] Compatible with all syscall modes (indirect/direct/HWBP for NtSetInformationThread/NtProtectVirtualMemory/NtResumeThread)
- [x] NtQueueApcThreadEx2 + GetThreadDescription + RtlDispatchAPC resolved dynamically
- [x] Compatible with PPID spoofing, BNDM, Caro-Kann inline
- [x] Add flag: `--thread-name-inject`
- **Why:** Biggest EDR detection gap — almost no EDRs monitor ThreadNameInformation for injection.
- **Requires:** Windows 10 build 19045+ (NtQueueApcThreadEx2 Special User APCs)
- **Reference:** [Check Point Research](https://research.checkpoint.com/2024/thread-name-calling/), [hasherezade/thread_namecalling](https://github.com/hasherezade/thread_namecalling)

---

## Phase 5: Memory Evasion & Anti-Analysis

**Goal:** Advanced memory evasion techniques for memory scanner tuning.

### 5.1 Voidgate (Per-Instruction Decryption)
- [ ] Only one instruction decrypted in memory at any moment
- [ ] VEH + PAGE_GUARD handler for instruction-level decrypt/encrypt
- [ ] Memory scanners never see full shellcode
- [ ] Add flag: `--voidgate`
- **Why:** Defeats all memory scanners. Blue teams need to develop time-based or behavioral alternatives.
- **Reference:** Evasion Map section 04

### 5.2 Sub-Page Allocation
- [ ] Allocations under PAGE_SIZE (4096 bytes) evade ESET AMS
- [ ] Split shellcode across multiple sub-page allocations
- [ ] Add flag: `--sub-page-alloc`
- **Reference:** Evasion Map section 05

### 5.3 Process Ghosting
- [ ] Create file → Write payload → Delete file → Map section → Create process
- [ ] File deleted before section mapping complete
- [ ] Add flag: `--process-ghosting`

### 5.4 Process Herpaderping
- [ ] Create benign file → Map section → Modify file content → Execute
- [ ] On-disk content differs from in-memory mapped content
- [ ] Add flag: `--process-herpaderping`

### 5.5 Drip Allocation
- [ ] Slow memory allocation over time
- [ ] Evade memory scan triggers that fire on large allocations
- [ ] Add flag: `--drip-allocate --drip-delay 1000`

### 5.6 Enhanced Anti-Debug / Anti-VM
- [ ] NtQueryInformationProcess (ProcessDebugPort, ProcessDebugFlags)
- [ ] NtSetInformationThread (ThreadHideFromDebugger)
- [ ] Timing-based checks (RDTSC)
- [ ] Advanced VM detection (hypervisor CPUID, MAC address, disk size)
- [ ] Add flags: `--enhanced-anti-debug`, `--enhanced-anti-vm`

---

## Phase 6: Obfuscation & Delivery

**Goal:** Reduce static detection surface and expand delivery options.

### 6.1 Payload Entropy Reduction
- [ ] Pad encrypted shellcode to reduce entropy below EDR thresholds
- [ ] Global entropy <5.0 to avoid CrowdStrike alerts
- [ ] Add flag: `--reduce-entropy`

### 6.2 DLL Sideloading / Proxying
- [ ] Generate proxy DLL that forwards exports to original
- [ ] Inject payload in DllMain or specific export
- [ ] Add flag: `--dll-proxy original.dll`

### 6.3 Additional Output Formats
- [ ] XLL (Excel add-in)
- [ ] CPL (Control Panel applet — bypasses SentinelOne)
- [ ] Add flag: `--format xll`, `--format cpl`

### 6.4 Executable Metadata Spoofing
- [ ] Custom version info, file descriptions
- [ ] Certificate/manifest cloning from trusted binaries
- [ ] Add flag: `--metadata version.json`

---

## Phase 7: Detection Engineering (Documentation)

**Goal:** Purple team detection capabilities for every implemented technique.

- [ ] YARA Rules — Signature-based detection for each technique
- [ ] Sigma Rules — Behavioral detection for SIEM
- [ ] EDR Telemetry Guide — What each EDR sees per technique
- [ ] Memory Forensics IOCs — Volatility/WinDbg indicators
- [ ] Blue Team Playbook — Detection strategies per technique

---

## Current Status

| Phase | Status | Progress |
|-------|--------|----------|
| Phase 1: ETW Bypasses | ✅ Complete | 4/4 |
| PPID Spoof + BNDM | ✅ Complete | 2/2 |
| Tartarus' Gate | ✅ Complete | 3/3 tiers |
| Callstack Spoofing | ✅ Complete | 2/2 |
| Phase 2: High-Impact Evasion | ✅ Complete | 4/4 |
| Phase 3: Syscall & Unhooking | ⏭️ Skipped | Redundant — covered by existing syscall modes + Freshy Calls + Tartarus' Gate |
| Phase 4: Advanced Injection | ⏳ In Progress | 2/4 |
| Phase 5: Memory Evasion | ⏳ Pending | 0/6 |
| Phase 6: Obfuscation & Delivery | ⏳ Pending | 0/4 |
| Phase 7: Detection Engineering | ⏳ Pending | 0/5 |

---

## Priority Order (Next Up)

1. ~~**HW Breakpoint Syscalls**~~ — ✅ DONE. No syscall instruction in code. Hardest to detect.
2. ~~**String Encryption**~~ — ✅ DONE. Compile-time XOR encryption of all string literals.
3. ~~**Early Cascade Injection**~~ — ✅ DONE. Pre-EDR shim engine hijack, confirmed on Win10 22H2.
4. ~~**Transacted Hollowing**~~ — ✅ DONE. NTFS transaction section mapping, file disappears after rollback.
5. ~~**Thread Name-Calling (Phase 4.4)**~~ — ✅ DONE. Thread naming API as write primitive, no VirtualAllocEx/WriteProcessMemory.
6. ~~**Early Bird APC (Phase 4.2)**~~ — ✅ DONE. Suspended process + APC queue fires in LdrpInitialize before EDR hooks install.

---

## Excluded (Out of Scope)

| Technique | Reason |
|-----------|--------|
| Sleep Obfuscation (Ekko, Foliage, KrakenMask) | C2 agent feature, not loader |
| BYOVD / EDR Silencing | Post-exploitation, not loader |
| COM Hijacking | Persistence mechanism, not loader |
| WDAC Abuse | EDR killing, not loader |
| AppDomain Injection | .NET specific, not shellcode loader |
| Portable VMs (QEMU/WSL) | Infrastructure, not loader |

---

## Sources

- [Payload Evasion Architecture Map](https://kypvas.github.io/payload-evasion-architecture-map/)
- [SysWhispers4](https://github.com/JoasASantos/SysWhispers4)
- EvadeX feature comparison (README.md)
- Internal testing and implementation experience
