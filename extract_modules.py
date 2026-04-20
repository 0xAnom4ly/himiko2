#!/usr/bin/env python3
"""
Extract modules from purpleshade_single.nim based on line ranges
"""

# Module definitions: (output_file, start_line, end_line, description)
MODULES = [
    # Core
    ("core/types.nim", 33, 64, "Embedded payload data and basic types"),
    ("core/constants.nim", 65, 107, "Compile-time feature flags - ALREADY CREATED"),

    # Callback APIs
    ("injection/callbacks.nim", 108, 166, "Callback-based execution (EnumMonitors/Fonts/Locales)"),

    # Process types
    ("injection/process_types.nim", 167, 256, "Process and thread structures for hollowing/WTH"),

    # Syscalls
    ("syscalls/definitions.nim", 257, 1255, "Hell's Gate/Halo's Gate syscall implementations"),
    ("syscalls/exception_dispatcher.nim", 1256, 1604, "KiUserExceptionDispatcher bypass"),

    # Threadless
    ("injection/threadless.nim", 1605, 1884, "Threadless injection with export hooking"),

    # Evasion
    ("evasion/all_evasion.nim", 1885, 2151, "AMSI, ETW, unhooking, anti-debug, anti-VM, guardrails"),

    # Crypto
    ("crypto/all_crypto.nim", 2152, 2369, "AES, RC4, XOR, word encoding"),

    # Injection techniques
    ("injection/process_hollowing.nim", 2370, 3049, "Process hollowing implementation"),
    ("injection/module_stomping.nim", 3050, 3813, "Module stomping implementation"),
    ("injection/fibers.nim", 3814, 4421, "Windows Fibers execution"),
    ("injection/carokann_wth.nim", 4422, 4938, "Caro-Kann and thread hijacking"),

    # Main loader
    ("loader/execution.nim", 4939, 7372, "Main payload execution logic"),

    # Builder
    ("builder/all_builder.nim", 7373, 7787, "CLI parsing and payload generation"),

    # Entry points
    ("entry/dll_exports.nim", 7788, 7818, "DLL export functions"),
    ("entry/main.nim", 7819, 7984, "Main entry point")
]

def extract_modules():
    with open("purpleshade_single.nim", "r", encoding="utf-8") as source:
        lines = source.readlines()

    for output_file, start, end, description in MODULES:
        if "ALREADY CREATED" in description:
            print(f"Skipping {output_file} - already created")
            continue

        print(f"Extracting {output_file}: lines {start}-{end} ({description})")

        # Extract lines (adjust for 0-based indexing)
        module_lines = lines[start-1:end]

        # Write to file
        with open(output_file, "w", encoding="utf-8") as out:
            out.writelines(module_lines)

        print(f"  [OK] Created {output_file} ({len(module_lines)} lines)")

if __name__ == "__main__":
    extract_modules()
    print("\n[DONE] Module extraction complete!")
