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
