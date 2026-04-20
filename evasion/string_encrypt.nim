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
