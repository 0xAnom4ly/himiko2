# Compiling the Tail-Call Chain Static Library

This directory contains the x64 assembly source for the tail-call chain callbacks and the pre-compiled static library.

## Files

- **Callback.asm** - Original x64 assembly source from ThreadPoolExecChain
- **libcallback.lib** - Pre-compiled static library (ready to use)

## When to Recompile

You only need to recompile if you modify `Callback.asm`. The pre-compiled `libcallback.lib` is ready to use.

## Prerequisites

You need the Microsoft x64 Macro Assembler and Library Manager:

1. **Install Visual Studio 2022 Community** (or any version with C++ tools)
2. **Required Components**:
   - "Desktop development with C++"
   - "MSVC v142 - VS 2019 C++ x64/x86 build tools"
   - "Windows 10 SDK" (or Windows 11 SDK)

**Typical Installation Path**:
```
C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.16.27023\bin\HostX64\x64\
```

## Compilation Steps

### Option 1: Using the Batch Script (Easiest)

Run the included batch script:
```cmd
compile.bat
```

### Option 2: Manual Compilation

Open a **Developer Command Prompt for VS 2022** or run these commands:

```cmd
# Step 1: Assemble the .asm file to an object file
"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.16.27023\bin\HostX64\x64\ml64.exe" /c Callback.asm

# Step 2: Create static library from object file
"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.16.27023\bin\HostX64\x64\lib.exe" /OUT:libcallback.lib Callback.obj

# Step 3: Verify the library was created
dir libcallback.lib
```

**Expected Output:**
```
Microsoft (R) Macro Assembler (x64) Version 14.16.27023.1
Copyright (C) Microsoft Corporation.  All rights reserved.

 Assembling: Callback.asm

Microsoft (R) Library Manager Version 14.16.27023.1
Copyright (C) Microsoft Corporation.  All rights reserved.

libcallback.lib  (size: ~1.8KB)
```

### Option 3: Using Any Visual Studio Version

If your Visual Studio is installed in a different location:

1. Open **Start Menu** → Search for **"x64 Native Tools Command Prompt for VS"**
2. Navigate to this directory:
   ```cmd
   cd C:\Users\admin\Desktop\home\claude_loader\libraries
   ```
3. Run:
   ```cmd
   ml64.exe /c Callback.asm
   lib.exe /OUT:libcallback.lib Callback.obj
   ```

## Verification

After compilation, verify the library:

```cmd
# Check file size (should be ~1.8KB)
dir libcallback.lib

# Optional: Inspect exported symbols
dumpbin /SYMBOLS libcallback.lib
```

**Expected Symbols:**
- `GCONTEXT`
- `GINDEX`
- `GCCTX`
- `GLOCK`
- `FirstCallback`
- `GenericCallback`
- `LastCallback`

## Troubleshooting

### Error: "ml64.exe is not recognized"

**Solution**: Use the Developer Command Prompt or add Visual Studio tools to PATH:
```cmd
set PATH=%PATH%;C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.16.27023\bin\HostX64\x64
```

### Error: "Cannot open file 'Callback.asm'"

**Solution**: Ensure you're in the `libraries` directory:
```cmd
cd C:\Users\admin\Desktop\home\claude_loader\libraries
```

### Error: "LINK : fatal error LNK1104: cannot open file"

**Solution**: Delete old files and recompile:
```cmd
del Callback.obj
del libcallback.lib
ml64.exe /c Callback.asm
lib.exe /OUT:libcallback.lib Callback.obj
```

## Technical Details

**Callback.asm** contains:
- **FirstCallback** (52 bytes) - Thread pool entry point, initializes GCONTEXT/GINDEX
- **GenericCallback** (161 bytes) - Loads work items, sets up arguments, tail-calls target
- **LastCallback** (70 bytes) - Pushes gadget, executes shellcode via tail call

**Tail Call Mechanism**: Uses `jmp` instead of `call` to create artificial call stacks that evade EDR callstack analysis.

## Integration

The compiled library is automatically linked by `evasion/callstack_spoof_ffi.nim`:

```nim
{.passL: "C:\\Users\\admin\\Desktop\\home\\claude_loader\\libraries\\libcallback.lib".}
```

When you build a payload with `--tail-call-chain`, the Nim compiler:
1. Links against this static library
2. Embeds the x64 assembly directly into the final .exe
3. Creates a self-contained executable with no runtime dependencies

## Credits

Based on **ThreadPoolExecChain** by @d_ept:
- Original concept: x64 tail-call chains for callstack spoofing
- Gadget-based return value capture
- Thread pool abuse for legitimate execution context

**PurpleShade Integration**: FFI bindings, multi-DLL gadget search, combination support with Caro-Kann/Module Stomping
