import winim

const MAX_STACK_SIZE* = 12000
const RBP_OP_INFO* = 0x5

type
  HelperStackFrame* {.bycopy, packed.} = object
    dllName*: string
    offset*: uint64
    totalStackSize*: uint64
    requiresLoadLibrary*: bool
    setsFramePointer*: bool
    returnAddress*: uint64
    pushRbp*: bool
    countOfCodes*: int
    pushRbpIndex*: int

  INNER_UNWIND_CODESTRUCT {.bycopy, packed.} = object
    codeOffset*: uint8
    unwindOp* {.bitsize: 4.}: uint8
    opInfo* {.bitsize: 4.}: uint8

  UNWIND_CODE* {.bycopy, packed, union.} = object
    innerStruct*: INNER_UNWIND_CODESTRUCT
    frameOffset*: cushort

  UNWIND_INFO* {.bycopy, packed.} = object
    version* {.bitsize: 3.}: uint8
    flags* {.bitsize: 5.}: uint8
    sizeOfProlog*: uint8
    countOfCodes*: uint8
    frameRegister* {.bitsize: 4.}: uint8
    frameOffset* {.bitsize: 4.}: uint8
    unwindCode*: array[1, UNWIND_CODE]

  UNWIND_CODE_OPS* = enum
    UWOP_PUSH_NONVOL = 0,
    UWOP_ALLOC_LARGE,
    UWOP_ALLOC_SMALL,
    UWOP_SET_FPREG,
    UWOP_SAVE_NONVOL,
    UWOP_SAVE_NONVOL_FAR,
    UWOP_SAVE_XMM128 = 8,
    UWOP_SAVE_XMM128_FAR,
    UWOP_PUSH_MACHFRAME

  CallStackProfile* = enum
    WMI_PROFILE,
    RPC_PROFILE,
    SVCHOST_PROFILE
