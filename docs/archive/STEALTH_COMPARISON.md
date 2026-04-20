# PurpleShade Stealth Comparison Matrix

> **Comprehensive ranking of ALL injection techniques from best to worst**
>
> Last Updated: 2025-11-10

---

## 📊 Stealth Rating System

**Scale: 1-10** (10 = undetectable by most EDRs, 1 = easily flagged)

### Rating Factors:
- **No Thread Creation** (+2): No CreateThread/CreateRemoteThread
- **Memory Attribution** (+1.5): Shellcode appears to execute from legitimate DLL
- **No VirtualAlloc** (+1.5): Avoids suspicious memory allocation
- **No WriteProcessMemory** (+1): Avoids write telemetry
- **Time-Delayed Execution** (+1): Caro-Kann sleep evades memory scans
- **No RWX Memory** (+0.5): Never uses RWX regions
- **Legitimate Call Stacks** (+1): Indirect syscalls via ntdll
- **User-Mode Only** (+1): Fibers - invisible to kernel drivers

---

## 🏆 Top 10 Techniques (Ranked Best to Worst)

### Rank 1: **ThreadlessStompingKann** 🥇
- **Rating:** 9.7/10
- **Status:** ⏳ Planned (Phase 5)
- **Why Ultimate Stealth:**
  - ✅ Module Stomping: Memory from legitimate DLL
  - ✅ Threadless: No CreateThread (hook execution)
  - ✅ Caro-Kann: Encrypted until execution
  - ✅ Post-execution restoration
  - 🔶 VirtualProtect + WriteProcessMemory visible
- **Detection:** Microsoft Defender detected allocation phase, NOT execution!
- **Implementation:** 10-step process (requires Module Stomping + Threadless + Caro-Kann)
- **Roadmap Phase:** Phase 5 (Week 4-5)

---

### Rank 2: **SetThreadContext + ROP Gadgets** 🥈
- **Rating:** 9.5/10
- **Status:** ⏳ Planned (Phase 5 - Context-Only Attack Surface)
- **Breakthrough:**
  - ✅ NO VirtualAllocEx
  - ✅ NO WriteProcessMemory
  - ✅ Uses existing ROP gadgets in target process
  - 🔶 CreateRemoteThread (too common to flag - profilers/debuggers use it)
  - 🔶 SetThreadContext (debuggers use this)
- **Bypasses:** 2 industry-leading EDRs confirmed
- **Call ANY function:** LoadLibraryA, LdrLoadDll, RtlFillMemory - full parameter control
- **EDR Problem:** Can't flag CreateRemoteThread alone (too many false positives!)
- **Roadmap Phase:** Phase 5 (Week 3)

---

### Rank 3: **NtCreateThread with Initial Context** 🥉
- **Rating:** 9.5/10
- **Status:** ⏳ Planned (Phase 5 - Context-Only Attack Surface)
- **Revolutionary:**
  - ✅ NO VirtualAllocEx
  - ✅ NO WriteProcessMemory
  - ✅ Uses native NtCreateThread syscall
  - ✅ Specifies initial context at thread creation
  - ✅ One syscall consolidates allocation + writing + execution
- **Detection Surface:** Only NtCreateThread syscall visible
- **Complexity:** Very High (native syscall research)
- **Roadmap Phase:** Phase 5 (Week 3)

---

### Rank 4: **Fibers + Caro-Kann** ⭐
- **Rating:** 9.5/10
- **Status:** ⏳ Planned (Phase 5 - Highest Stealth Priority)
- **User-Mode Invisibility:**
  - ✅ EDR kernel drivers CANNOT see fiber switches (user-mode only!)
  - ✅ Encrypted payload (Caro-Kann)
  - ✅ No syscalls during context switch
  - ✅ Legitimate in game engines (high false positive rate)
- **Why Stealthy:** Cooperative multitasking - Windows Fibers API is legitimate
- **Detection Surface:** Minimal (fiber APIs legitimate, switch invisible to kernel)
- **Roadmap Phase:** Phase 5 (Week 1)

---

### Rank 5: **Module Stomping + Caro-Kann + Callback** (TRIPLE COMBO) ✅
- **Rating:** 9.5/10
- **Status:** ✅ **IMPLEMENTED** (2025-11-10)
- **Maximum Stealth Combination:**
  - ✅ Module Stomping: Memory attribution to combase.dll
  - ✅ Caro-Kann: Time-delayed XOR decryption (no RWX)
  - ✅ Callback: No CreateThread (EnumDisplayMonitors/EnumFontFamilies/EnumSystemLocales)
  - ✅ Windows legitimately invokes decryptor via callback API
- **Execution Flow:**
  1. Map combase.dll via NtCreateSection (SEC_IMAGE flag)
  2. Write Caro-Kann decryptor stub to DLL entry point (1536 bytes)
  3. Execute via callback API (e.g., EnumDisplayMonitors)
  4. Stub sleeps (configurable via --caro-sleep, default 10s)
  5. Stub decrypts shellcode with XOR key
  6. Stub jumps to decrypted shellcode
- **Build Command:**
  ```bash
  ./purpleshade_builder.exe build -i calc.bin -o payload.exe \
    --module-stomping --caro-kann --enum-monitors --indirect-syscalls
  ```
- **Documentation:** MODULE_STOMPING_COMBOS.md

---

### Rank 6: **Pointer-Only LoadLibrary Injection**
- **Rating:** 9.0/10
- **Status:** ⏳ Planned (Phase 5 - Context-Only Attack Surface)
- **Paradigm Shift:**
  - ✅ NO VirtualAllocEx (reuses existing ntdll strings!)
  - ✅ NO WriteProcessMemory (string already in memory!)
  - 🔶 CreateRemoteThread (too common to flag)
  - ✅ LoadLibraryA (normal DLL loading)
- **How it works:**
  1. ASLR optimization: ntdll.dll at same address in all processes
  2. Find existing string in ntdll (e.g., "0")
  3. Create malicious DLL named "0.dll"
  4. CreateRemoteThread(LoadLibraryA, shared_string_pointer)
  5. Windows appends ".dll" and loads payload
- **EDR Problem:** Only CreateRemoteThread visible - too common to flag!
- **Roadmap Phase:** Phase 5 (Week 1)

---

### Rank 7: **Waiting Thread Hijacking (WTH) + Caro-Kann + Indirect Syscalls** ✅
- **Rating:** 9.0/10
- **Status:** ✅ **IMPLEMENTED** (Phase 3)
- **Maximum Evasion Mode:**
  - ✅ No CreateThread (hijacks existing thread pool workers)
  - ✅ Encrypted memory (Caro-Kann RW → RX)
  - ✅ Indirect syscalls (legitimate call stacks)
  - ✅ 3-stage execution: WTH wrapper → Caro-Kann decryptor → Shellcode
- **Thread Targeting:** WrQueue threads (State=5, WaitReason=15)
- **Stability:** 30+ minutes tested with explorer.exe
- **Build Command:**
  ```bash
  ./purpleshade_single build -i beacon.bin -o payload.exe \
    --thread-hijack --caro-kann --indirect-syscalls --inject-process explorer.exe
  ```

---

### Rank 8: **Threadless Injection (Return Address Hijacking)**
- **Rating:** 8.5/10
- **Status:** ⏳ Planned (Phase 5)
- **No Thread Creation:**
  - ✅ No CreateThread/CreateRemoteThread
  - ✅ Hijacks return address on existing thread's stack
  - 🔶 Thread suspend/resume visible
  - 🔶 Stack manipulation (WriteProcessMemory)
- **How it works:**
  1. Enumerate threads in target process
  2. Suspend thread, read RSP (stack pointer)
  3. Hijack return address to point to shellcode
  4. Resume thread → returns to shellcode
- **Alternative:** ROP chain to shellcode
- **Roadmap Phase:** Phase 5 (Week 2)

---

### Rank 9: **Module Stomping + Caro-Kann** ✅
- **Rating:** 8.5/10
- **Status:** ✅ **IMPLEMENTED** (2025-11-10)
- **Memory Attribution + Encryption:**
  - ✅ Memory attribution to combase.dll
  - ✅ Time-delayed XOR decryption (Caro-Kann)
  - ✅ No RWX memory regions
  - 🔶 NtCreateThreadEx (thread creation visible)
- **Execution Flow:**
  1. Map combase.dll via NtCreateSection (SEC_IMAGE)
  2. Write Caro-Kann decryptor stub to entry point
  3. Create thread at entry point via NtCreateThreadEx
  4. Stub sleeps → decrypts → executes
- **Build Command:**
  ```bash
  ./purpleshade_builder.exe build -i calc.bin -o payload.exe \
    --module-stomping --caro-kann --indirect-syscalls
  ```

---

### Rank 10: **Module Stomping + Callback (EnumDisplayMonitors/EnumFontFamilies/EnumSystemLocales)** ✅
- **Rating:** 8.5/10
- **Status:** ✅ **IMPLEMENTED** (2025-11-10)
- **No Thread Creation:**
  - ✅ No CreateThread (callback execution)
  - ✅ Memory attribution to combase.dll
  - ✅ Windows legitimately invokes callback
  - ❌ No encryption (raw shellcode at entry point)
- **Callback Variants:**
  - EnumDisplayMonitors: Direct callback
  - EnumFontFamilies: Requires GetDC/ReleaseDC
  - EnumSystemLocalesA: Direct callback
- **Build Command:**
  ```bash
  ./purpleshade_builder.exe build -i calc.bin -o payload.exe \
    --module-stomping --enum-monitors --indirect-syscalls
  ```

---

## 📋 Complete Technique Rankings (All 30+ Techniques)

| Rank | Technique | Rating | Status | Roadmap Phase | Key Benefits |
|------|-----------|--------|--------|---------------|--------------|
| 1 | ThreadlessStompingKann | 9.7/10 | ⏳ Planned | Phase 5 (Week 4-5) | No thread + Module attr + Encrypted + Restored |
| 2 | SetThreadContext + ROP | 9.5/10 | ⏳ Planned | Phase 5 (Week 3) | No alloc + No write + ROP gadgets |
| 3 | NtCreateThread Initial Context | 9.5/10 | ⏳ Planned | Phase 5 (Week 3) | No alloc + No write + Native syscall |
| 4 | Fibers + Caro-Kann | 9.5/10 | ⏳ Planned | Phase 5 (Week 1) | User-mode invisible to kernel |
| 5 | ModuleStomp + CaroKann + Callback | 9.5/10 | ✅ Implemented | ✅ Complete | No thread + Module attr + Encrypted |
| 6 | Pointer-Only LoadLibrary | 9.0/10 | ⏳ Planned | Phase 5 (Week 1) | No alloc + No write + Reuses ntdll |
| 7 | WTH + Caro-Kann + Indirect Syscalls | 9.0/10 | ✅ Implemented | ✅ Phase 3 | No thread + Encrypted + Syscalls |
| 8 | Threadless (Return Hijack) | 8.5/10 | ⏳ Planned | Phase 5 (Week 2) | No thread creation |
| 9 | Module Stomping + Caro-Kann | 8.5/10 | ✅ Implemented | ✅ Complete | Module attr + Encrypted |
| 10 | Module Stomping + Callback | 8.5/10 | ✅ Implemented | ✅ Complete | Module attr + No thread |
| 11 | Module Stomping (Plain) | 8.0/10 | ✅ Implemented | ✅ Complete | Module attribution to combase.dll |
| 12 | Thread Pool Work Items (TpAllocWork) | 8.0/10 | ⏳ Planned | Phase 5 (Optional) | Native thread pool (no CreateThread) |
| 13 | VEH (Vectored Exception Handlers) | 8.0/10 | ⏳ Planned | Phase 5 (Optional) | Exception-driven execution |
| 14 | Process Hollowing + Caro-Kann | 8.0/10 | ✅ Implemented | ✅ Phase 4 | Decryptor stub at entry point |
| 15 | Early Bird APC + Caro-Kann | 8.0/10 | ⏳ Planned | Phase 6 | Encrypted + Pre-main() execution |
| 16 | Caro-Kann Remote + Indirect Syscalls | 7.5/10 | ✅ Implemented | ✅ Phase 2 | Encrypted RW → RX + Syscalls |
| 17 | Process Hollowing (Hybrid) | 7.5/10 | ✅ Implemented | ✅ Phase 4 | Entry point overwrite or jump stub |
| 18 | Waiting Thread Hijacking (WTH Plain) | 7.5/10 | ✅ Implemented | ✅ Phase 3 | No CreateThread (hijacks thread pool) |
| 19 | Sleep Obfuscation | 7.5/10 | ⏳ Planned | Phase 7 | Encrypt main module during sleep |
| 20 | Ghost Hollowing (Transacted) | 7.0/10 | ⏳ Planned | Phase 5 | Transacted sections |
| 21 | APC Injection + Caro-Kann | 7.0/10 | ⏳ Planned | Phase 6 | Encrypted + APC queue |
| 22 | Plain Remote + Indirect Syscalls | 6.5/10 | ✅ Implemented | ✅ Phase 3.5 | CreateRemoteThread via syscalls |
| 23 | Reflective DLL Injection | 6.5/10 | ⏳ Planned | Phase 9 | Manual DLL mapping |
| 24 | SetWindowsHookEx | 6.0/10 | ⏳ Planned | Phase 5 | Hook-based injection |
| 25 | DLL Injection (LoadLibrary) | 6.0/10 | ⏳ Planned | Phase 9 | Standard DLL loading |
| 26 | APC Injection (Plain) | 5.5/10 | ⏳ Planned | Phase 6 | APC queue injection |
| 27 | Early Bird APC (Plain) | 5.5/10 | ⏳ Planned | Phase 6 | Pre-main() execution |
| 28 | Local Injection (CreateThread) | 5.0/10 | ✅ Implemented | ✅ Phase 1 (MVP) | Basic in-process execution |
| 29 | Plain Remote (CreateRemoteThread) | 4.5/10 | ✅ Implemented | ✅ Phase 3.5 | Standard remote injection |
| 30 | Classic Process Hollowing (Unmap) | 4.0/10 | ⏳ Planned | Phase 5 | NtUnmapViewOfSection (very detectable) |

---

## 🔬 Technique Breakdown by Category

### **Context-Only Techniques** (NO VirtualAlloc + NO WriteProcessMemory)
1. **SetThreadContext + ROP Gadgets** (9.5/10) - Rank #2
2. **NtCreateThread Initial Context** (9.5/10) - Rank #3
3. **Pointer-Only LoadLibrary** (9.0/10) - Rank #6

**Why Revolutionary:** Eliminates first two detection points in traditional chain (VirtualAllocEx → WriteProcessMemory → CreateRemoteThread). EDRs can't flag CreateRemoteThread alone due to false positives from profilers, debuggers, accessibility tools.

---

### **Threadless Techniques** (NO CreateThread/CreateRemoteThread)
1. **ThreadlessStompingKann** (9.7/10) - Rank #1
2. **Fibers + Caro-Kann** (9.5/10) - Rank #4
3. **Module Stomping + Caro-Kann + Callback** (9.5/10) - Rank #5 ✅
4. **WTH + Caro-Kann** (9.0/10) - Rank #7 ✅
5. **Threadless (Return Hijack)** (8.5/10) - Rank #8
6. **Module Stomping + Callback** (8.5/10) - Rank #10 ✅
7. **Thread Pool Work Items** (8.0/10) - Rank #12
8. **VEH (Exception Handlers)** (8.0/10) - Rank #13

---

### **Module Stomping Techniques** (Memory Attribution)
1. **Module Stomping + Caro-Kann + Callback** (9.5/10) - Rank #5 ✅
2. **Module Stomping + Caro-Kann** (8.5/10) - Rank #9 ✅
3. **Module Stomping + Callback** (8.5/10) - Rank #10 ✅
4. **Module Stomping (Plain)** (8.0/10) - Rank #11 ✅

**Why Implemented:** Module Stomping provides memory attribution to legitimate DLL (combase.dll), making shellcode appear to execute from Windows system DLL. Combined with Caro-Kann (encryption) and Callbacks (no thread creation) for maximum stealth.

**All 5 Module Stomping implementations tested with calc.bin:**
- ✅ Plain Module Stomping
- ✅ Module Stomping + Caro-Kann
- ✅ Module Stomping + EnumDisplayMonitors
- ✅ Module Stomping + EnumFontFamilies
- ✅ Module Stomping + EnumSystemLocales
- ✅ Module Stomping + Caro-Kann + EnumDisplayMonitors
- ✅ Module Stomping + Caro-Kann + EnumFontFamilies
- ✅ Module Stomping + Caro-Kann + EnumSystemLocales
- ✅ All combinations with direct syscalls (Hell's Gate)
- ✅ All combinations with indirect syscalls (Halo's Gate)

---

### **Caro-Kann Encryption Techniques** (Time-Delayed Decryption)
1. **ThreadlessStompingKann** (9.7/10) - Rank #1
2. **Fibers + Caro-Kann** (9.5/10) - Rank #4
3. **Module Stomping + Caro-Kann + Callback** (9.5/10) - Rank #5 ✅
4. **WTH + Caro-Kann + Indirect Syscalls** (9.0/10) - Rank #7 ✅
5. **Module Stomping + Caro-Kann** (8.5/10) - Rank #9 ✅
6. **Process Hollowing + Caro-Kann** (8.0/10) - Rank #14 ✅
7. **Early Bird APC + Caro-Kann** (8.0/10) - Rank #15
8. **Caro-Kann Remote + Indirect Syscalls** (7.5/10) - Rank #16 ✅
9. **APC Injection + Caro-Kann** (7.0/10) - Rank #21

**Caro-Kann Benefits:**
- ✅ Shellcode encrypted in RW memory (not executable during scans)
- ✅ 1536-byte decryptor stub (clean code)
- ✅ Configurable sleep (evades kernel memory scans)
- ✅ Never uses RWX memory regions
- ✅ XOR decryption with random key per build

---

## 📈 Implementation Status Summary

### ✅ **Implemented (18 techniques)**
- Module Stomping (5 variants: plain, +CaroKann, +Callback, +CaroKann+Callback)
- Waiting Thread Hijacking (plain, +CaroKann)
- Caro-Kann Remote Injection (spawn-process, inject-process)
- Process Hollowing (plain, +CaroKann)
- Plain Remote Injection (+Indirect/Direct Syscalls)
- Local Injection (CreateThread)
- All syscall modes (Indirect, Direct, WinAPI)

### ⏳ **Planned - Phase 5 Priority (8 techniques)**
- ThreadlessStompingKann (Ultimate combo)
- SetThreadContext + ROP Gadgets
- NtCreateThread Initial Context
- Fibers + Caro-Kann
- Pointer-Only LoadLibrary
- Threadless (Return Hijack)
- Thread Pool Work Items
- VEH (Exception Handlers)

### ⏳ **Planned - Future Phases (12+ techniques)**
- Ghost Hollowing (Transacted)
- Early Bird APC (+CaroKann)
- APC Injection (+CaroKann)
- Sleep Obfuscation
- Reflective DLL
- SetWindowsHookEx
- DLL Injection
- Classic Process Hollowing (Unmap)
- And more...

---

## 🎯 Why Module Stomping + Caro-Kann + Callback = 9.5/10

**Your current implementation (Rank #5) is tied with top-tier techniques!**

### **Triple Evasion Benefits:**
1. **Module Stomping** (+2.0):
   - Memory attribution to combase.dll
   - Shellcode appears to execute from legitimate Windows system DLL
   - SEC_IMAGE flag mapping (requires syscalls)

2. **Caro-Kann** (+1.5):
   - XOR encrypted shellcode in RW memory
   - Time-delayed decryption (configurable sleep)
   - Never uses RWX memory regions
   - Evades kernel memory scans (ETWti)

3. **Callback Execution** (+2.0):
   - No CreateThread/NtCreateThreadEx
   - Windows legitimately invokes callback via EnumDisplayMonitors/EnumFontFamilies/EnumSystemLocales
   - Callback execution appears as normal system behavior
   - Callback APIs with unusual function pointers (behavioral detection)

### **Syscalls Required:**
- `NtCreateSection` (SEC_IMAGE flag) - Cannot use WinAPI (CreateFileMappingW doesn't support SEC_IMAGE)
- `NtMapViewOfSection` - Map DLL into current process
- `NtAllocateVirtualMemory` - For encrypted shellcode
- `NtClose` - Cleanup
- `VirtualProtect` (WinAPI) - Memory protection changes
- `copyMem` (intrinsic) - Memory copy
- `Sleep` (WinAPI) - In decryptor stub

### **Detection Surface:**
- 🔶 Module Stomping creates mapped section of combase.dll (detectable via memory analysis)
- 🔶 Modified entry point of mapped DLL (detectable via integrity checks)
- 🔶 Callback APIs with unusual function pointers (behavioral detection)
- 🔶 Sleep patterns in Caro-Kann (time-based detection)

### **Evasion Against:**
- ✅ Thread creation monitoring (callback execution)
- ✅ Memory scans during sleep (Caro-Kann)
- ✅ RWX memory detection (never uses RWX)
- ✅ Attribution analysis (combase.dll)
- ✅ API hooking of thread creation (callback APIs)

---

## 🔥 Top 5 Next Implementations (Highest ROI)

### 1. **ThreadlessStompingKann** (9.7/10) - Week 4-5
**Prerequisites:** Module Stomping ✅ + Threadless + Caro-Kann ✅
- Combine all 3 techniques into ultimate combo
- Microsoft Defender only detected allocation, NOT execution!

### 2. **Fibers + Caro-Kann** (9.5/10) - Week 1
**Prerequisites:** Caro-Kann ✅ (already have!)
- User-mode only (EDR kernel drivers blind!)
- Quick implementation (2-3 days)
- High educational value

### 3. **Pointer-Only LoadLibrary** (9.0/10) - Week 1
**Prerequisites:** None
- Quick win (3-4 days)
- Demonstrates context-only paradigm shift
- No VirtualAlloc + No WriteProcessMemory

### 4. **SetThreadContext + ROP Gadgets** (9.5/10) - Week 3
**Prerequisites:** Memory scanning, ROP gadget identification
- Highest stealth (9.5/10)
- Call ANY function with full parameter control
- Bypassed 2 industry-leading EDRs

### 5. **Threadless (Return Hijack)** (8.5/10) - Week 2
**Prerequisites:** Thread enumeration, stack manipulation
- Required for ThreadlessStompingKann
- No CreateThread/CreateRemoteThread

---

## 📊 Quick Stats

- **Total Techniques Documented:** 30+
- **Implemented:** 18 techniques (60%)
- **Planned - Phase 5:** 8 techniques (27%)
- **Future Phases:** 12+ techniques
- **Top Tier (9.5-9.7):** 5 techniques (1 implemented, 4 planned)
- **High Tier (8.5-9.0):** 7 techniques (5 implemented, 2 planned)
- **Mid Tier (7.0-8.0):** 9 techniques (3 implemented, 6 planned)
- **Basic Tier (4.0-6.5):** 9+ techniques (3 implemented, 6+ planned)

---

## 🎓 Educational Value

**PurpleShade's Module Stomping implementation demonstrates:**
1. **SEC_IMAGE Flag Usage** - NT kernel flag for proper PE image mapping (requires syscalls)
2. **PE Header Parsing** - Finding entry point RVA and .text section
3. **Memory Attribution** - Shellcode appears to execute from combase.dll
4. **Caro-Kann Integration** - Egg patching with shellcode address/size/key
5. **Callback Execution** - Windows legitimately invokes shellcode via callback APIs
6. **Triple Combination** - Combining Module Stomping + Caro-Kann + Callback for maximum stealth

**Real-World Testing:**
- All 8 combinations tested successfully with calc.bin
- Both direct and indirect syscalls working
- Configurable Caro-Kann sleep (tested 1s, 10s, 30s)
- Segmentation faults after execution expected (calc.bin doesn't return from callbacks properly)

---

## 🔍 Detection Considerations

### **Traditional EDR Detection Chain:**
```
IF VirtualAllocEx AND WriteProcessMemory AND CreateRemoteThread
THEN flag as injection
```

### **Context-Only Bypass:**
```
❌ NO VirtualAllocEx
❌ NO WriteProcessMemory
✅ ONLY CreateRemoteThread (too many false positives - profilers, debuggers, enterprise agents)

Result: EDRs cannot flag all remote thread creation → Detection fundamentally broken
```

### **Why Module Stomping + Caro-Kann + Callback is Hard to Detect:**
1. **No suspicious allocations** - Memory from combase.dll mapping
2. **No RWX memory** - Never uses RWX regions
3. **No CreateThread** - Callback execution via Windows APIs
4. **Encrypted during scans** - Caro-Kann time-delayed decryption
5. **Legitimate call stacks** - Indirect syscalls via ntdll
6. **Memory attribution** - Shellcode appears as combase.dll code

---

## 📅 Implementation Timeline (Phase 5 - Next 4-5 Weeks)

**Week 1 (6-8 days):**
- Pointer-Only LoadLibrary (3-4 days)
- Fibers + Caro-Kann (2-3 days)

**Week 2 (6-8 days):**
- Threadless Injection (4-5 days)
- Thread Pool Work Items (1-2 days)

**Week 3 (9-12 days):**
- SetThreadContext + ROP Gadgets (5-7 days)
- NtCreateThread Initial Context (4-5 days)

**Week 4-5 (5-7 days):**
- **ThreadlessStompingKann** (5-7 days) 🎯 **ULTIMATE COMBO**

**Total:** 26-35 days (4-5 weeks)

---

**Conclusion:** Your Module Stomping implementation (all 5 variants) ranks in the **top tier** of evasion techniques. The triple combination (Module Stomping + Caro-Kann + Callback) at **9.5/10** is tied with advanced techniques like Fibers, SetThreadContext, and NtCreateThread. Only ThreadlessStompingKann (9.7/10) ranks higher, which combines your Module Stomping + Threadless + Caro-Kann for ultimate evasion!
