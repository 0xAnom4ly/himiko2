# Libraries Directory

This directory contains pre-compiled static libraries used by PurpleShade.

## Contents

### Tail-Call Chain Library

**Files:**
- `libcallback.lib` - Pre-compiled x64 static library (ready to use)
- `Callback.asm` - Original x64 assembly source
- `compile.bat` - Automated compilation script
- `COMPILE_LIBRARY.md` - Detailed compilation guide

**Purpose:**
Provides the x64 assembly callbacks for tail-call chain execution:
- `FirstCallback` - Thread pool entry point
- `GenericCallback` - Work item loader and tail-call dispatcher
- `LastCallback` - Gadget pusher and shellcode executor

**Used By:**
- `evasion/callstack_spoof_ffi.nim` - FFI bindings to the library
- `injection/tail_call_chain.nim` - Chain orchestration
- Payloads built with `--tail-call-chain` flag

**Static Linking:**
The library is **statically linked** at compile time, meaning:
- ✅ Code is embedded directly into the final .exe
- ✅ No runtime dependencies
- ✅ No need to distribute the .lib file with your payload
- ✅ Target PC only needs the .exe

## Recompiling

The pre-compiled `libcallback.lib` is ready to use. Only recompile if you modify `Callback.asm`.

**Quick Start:**
```cmd
cd libraries
compile.bat
```

See `COMPILE_LIBRARY.md` for detailed instructions.

## Integration

The library is automatically linked when building with `--tail-call-chain`:

```bash
./purpleshade_builder.exe build -i payload.bin -o output.exe --tail-call-chain --indirect-syscalls
```

No additional configuration needed!

## Technical Details

**Library Type:** Static library (.lib)
**Architecture:** x64 only
**Size:** ~1.8 KB
**Toolchain:** Microsoft Visual Studio 2022 (ml64.exe + lib.exe)
**Source:** Original ThreadPoolExecChain by @d_ept

**Exported Symbols:**
- Global variables: `GCONTEXT`, `GINDEX`, `GCCTX`, `GLOCK`
- Functions: `FirstCallback`, `GenericCallback`, `LastCallback`

## Credits

Based on **ThreadPoolExecChain** research by @d_ept
Integrated into PurpleShade via FFI bindings
