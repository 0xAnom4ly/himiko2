# Caro-Kann Memory Scan Evasion

## Overview

Caro-Kann is a two-stage injection technique that evades kernel memory scanners by keeping shellcode encrypted in RW memory, then decrypting and protecting to RX just before execution. This avoids the suspicious RWX memory pattern that EDRs look for.

## How It Works

### Traditional Injection (Detected)
```
[Allocate RWX] → [Write decrypted shellcode] → [Execute]
                      ↑ Scanners detect RWX with shellcode patterns
```

### Caro-Kann (Evasion)
```
[Allocate RW] → [Write encrypted shellcode] → [Sleep] → [Decrypt] → [Protect to RX] → [Execute]
     ↑ Scanners only see encrypted data in RW          ↑ By the time it's decrypted,
                                                         it's already RX (clean)
```

## Implementation Details

### Files
- **decryptprotect.bin** - Pre-compiled position-independent decryptor stub (1536 bytes)
  - Location: Root folder (same directory as builder)
  - Source: NimSyscallPacker project
  - Contains 4 "eggs" (placeholders) that get patched at runtime

### The 4 Eggs

The stub contains 4 placeholder patterns that must be patched with actual values:

| Egg | Pattern | Type | Purpose | Location |
|-----|---------|------|---------|----------|
| 1 | `0x88 0x88 0x88 0x88 0x88 0x88` | 8 bytes | Shellcode address | Index 1232 |
| 2 | `0x49 0xBA 0x00...0x41 0xFF 0xE2` | 8 bytes | Jump target address | Index 517 |
| 3 | `0xDE 0xAD 0x10 0xAF` | 4 bytes (DWORD) | Shellcode size | Index 1248 |
| 4 | `0x14 0xFF 0x13 0xDE` | 4 bytes (DWORD) | XOR decryption key | Index 1104 |

**Critical:** All 4 eggs MUST be patched or the stub will crash!

### Encryption

- **Algorithm:** XOR encryption
- **Key:** `0x1337DE4D` (hardcoded in decryptprotect.bin stub)
- **Applied to:** Shellcode before writing to remote process

### Execution Flow

#### Remote Process Injection (--inject-process)

```
1. Spawn target process suspended (notepad.exe)
2. Allocate RW memory for ENCRYPTED shellcode
3. Write XOR-encrypted shellcode to RW region
4. Load decryptprotect.bin stub (1536 bytes)
5. Patch 4 eggs:
   - Egg 1: Shellcode memory address
   - Egg 2: Jump target (same as Egg 1)
   - Egg 3: Shellcode size in bytes
   - Egg 4: XOR key (0x1337DE4D)
6. Allocate RW memory for stub
7. Write patched stub
8. Protect stub to RX (clean executable)
9. Create thread pointing to STUB (not shellcode!)
10. Resume target process

Thread execution:
  T+0ms:     Thread starts at stub
  T+Nms:     Stub sleeps (configurable with --caro-sleep)
  T+Nms:     Stub decrypts shellcode in-place (XOR)
  T+Nms:     Stub protects shellcode RW → RX
  T+Nms:     Stub jumps to shellcode
```

## Usage

### Build with Caro-Kann

Caro-Kann supports two remote injection modes:

#### Mode 1: Spawn New Process (--spawn-process)
Spawns a new process in suspended state and injects into it.

```bash
# Spawn notepad.exe and inject
./purpleshade_builder.exe build \
  -i payload.bin \
  -o output.exe \
  --caro-kann \
  --spawn-process "C:\Windows\System32\notepad.exe" \
  --caro-sleep 5000

# With indirect syscalls (Halo's Gate) - Maximum Evasion
./purpleshade_builder.exe build \
  -i payload.bin \
  -o output.exe \
  --indirect-syscalls \
  --caro-kann \
  --spawn-process "C:\Windows\System32\notepad.exe" \
  --caro-sleep 10000
```

#### Mode 2: Inject Into Existing Process (--inject-process)
Finds a running process by name and injects into it (same user only).

```bash
# Inject into existing notepad.exe (stealthier - no new process)
./purpleshade_builder.exe build \
  -i payload.bin \
  -o output.exe \
  --caro-kann \
  --inject-process "notepad.exe" \
  --caro-sleep 5000

# With indirect syscalls - Maximum Evasion + Stealth
./purpleshade_builder.exe build \
  -i payload.bin \
  -o output.exe \
  --indirect-syscalls \
  --caro-kann \
  --inject-process "notepad.exe" \
  --caro-sleep 10000
```

**Key Differences:**
- `--spawn-process`: Full path required (e.g., `C:\Windows\System32\notepad.exe`)
- `--inject-process`: Process name only (e.g., `notepad.exe`)
  - Automatically finds PID
  - Only injects into processes owned by same user
  - More stealthy (no new process creation)

### Important Notes

1. **Stub Dependency:** `decryptprotect.bin` MUST be in the same directory as the compiled payload
2. **Sleep Time:** Longer sleep = more time to evade in-memory scans (default: 10000ms)
3. **Memory Pattern:** Scanners see:
   - RW region with random-looking encrypted data (safe)
   - RX region with clean stub code (safe)
   - NO RWX regions (avoids detection)

## Code Locations

### purpleshade_single.nim

- **Lines 664-675:** `loadCaroKannStub()` - Loads stub from disk
- **Lines 677-749:** `patchCaroKannStub()` - Patches all 4 eggs
- **Lines 922-1215:** Remote Caro-Kann implementation
  - Lines 965-994: Allocate RW and write encrypted shellcode
  - Lines 1031-1036: Load and patch stub
  - Lines 1038-1097: Allocate, write, and protect stub
  - Lines 1108-1173: Create thread and display info

## Testing Results

### ✅ --spawn-process Mode
- **Small payload (276 bytes):** calc.bin → notepad.exe spawned, calc launched
- **Large payload (757,020 bytes):** loader.bin → notepad.exe spawned, injected successfully

### ✅ --inject-process Mode
- **Small payload (276 bytes):** calc.bin → Found existing notepad.exe (PID 12624, User: admin), calc launched
- **Large payload (757,020 bytes):** loader.bin → Found existing notepad.exe (PID 14072, User: admin), injected successfully

**All 4 eggs patched correctly:**
- Egg 1: Shellcode address
- Egg 2: Jump target address
- Egg 3: Shellcode size (276 or 757,020 bytes)
- Egg 4: XOR decryption key (random per-build)

## Memory Layout

```
Remote Process (e.g., notepad.exe):

┌─────────────────────────────────────┐
│ Encrypted Shellcode (RW)            │ ← Appears as random data
│ Size: Variable (e.g., 757020 bytes) │
│ XOR key: 0x1337DE4D                 │
├─────────────────────────────────────┤
│ Decryptor Stub (RX)                 │ ← Clean executable code
│ Size: 1536 bytes                    │
│ Contains: Sleep + Decrypt + Protect │
└─────────────────────────────────────┘
```

## Evasion Benefits

1. **No RWX Memory:** Avoids the #1 memory scanner heuristic
2. **Encrypted at Rest:** Shellcode patterns not visible during sleep
3. **Clean RX Stub:** Decryptor stub appears as legitimate code
4. **Timing Evasion:** Sleep delays execution past initial scans
5. **Position Independent:** Stub works at any memory address

## Future Enhancements

- [ ] Randomize XOR key per-payload (requires recompiling stub)
- [ ] Support for drip allocation (allocate in small chunks)
- [ ] Callstack spoofing integration
- [ ] Custom sleep obfuscation (instead of basic Sleep())
