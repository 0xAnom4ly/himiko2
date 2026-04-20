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

