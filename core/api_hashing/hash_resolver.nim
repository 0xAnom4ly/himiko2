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
