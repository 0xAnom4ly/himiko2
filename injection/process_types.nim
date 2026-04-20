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

