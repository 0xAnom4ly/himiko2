#!/usr/bin/env python3
"""
Generate purpleshade_single.nim from all module files
"""

# Header and imports
HEADER = '''##[
  PurpleShade - Single-File EDR Evasion Framework

  ONE file that acts as:
  1. Builder tool (default) - Creates payloads
  2. Payload loader (when compiled with -d:LOADER)

  Usage as Builder:
    nim c -d:release purpleshade_single.nim
    ./purpleshade build -i shellcode.bin -o payload.exe --domain CORP

  Usage as Loader:
    (Generated automatically by builder)

  Features (all optional via compile-time flags):
  - Indirect syscalls (Hell's Gate + Halo's Gate)
  - AMSI bypass
  - ETW patching
  - NTDLL unhooking
  - API hammering
  - Anti-debug
  - Anti-VM
  - Guardrails (enabled when --domain/--username/--hostname set)
  - Kill dates
]##

import winim/lean
import std/[base64, strformat, strutils, os, times, random, tables, osproc, parseutils]

# Import crypto (needed for both loader and builder)
import nimcrypto

'''

# Module files in correct dependency order
MODULES = [
    "evasion/string_encrypt.nim",   # MUST be first - term-rewriting macro
    "core/types.nim",
    "core/constants.nim",
    "injection/process_types.nim",
    "syscalls/stack_moonwalk.nim",
    "syscalls/hwbp_syscalls.nim",
    "syscalls/definitions.nim",
    "syscalls/exception_dispatcher.nim",
    "injection/callbacks.nim",
    "injection/spawn_attrs.nim",
    "injection/callback_chain.nim",
    "evasion/callstack_spoof_ffi.nim",
    "injection/tail_call_chain.nim",
    "injection/threadless.nim",
    "core/api_hashing/hash_resolver.nim",
    "core/api_hashing/hash_constants.nim",
    "core/api_hashing/hash_types.nim",
    "core/api_hashing/hash_init.nim",
    "evasion/all_evasion.nim",
    "crypto/all_crypto.nim",
    "crypto/carokann_inline.nim",
    "injection/process_hollowing.nim",
    "injection/module_stomping.nim",
    "injection/fibers.nim",
    "injection/carokann_wth.nim",
    "injection/rwx_hunter.nim",
    "injection/poolparty.nim",
    "injection/carokann_poolparty.nim",
    "injection/workerfactory.nim",
    "injection/tptimer.nim",
    "injection/earlycascade.nim",
    "injection/threadnamecalling.nim",
    "injection/transacted_hollowing.nim",
    "injection/earlybird.nim",
    "loader/execution.nim",
    "builder/all_builder.nim",
    "entry/dll_exports.nim",
    "entry/main.nim"
]

def generate():
    print("[*] Generating purpleshade_single.nim from modules...")

    output = HEADER

    for module in MODULES:
        try:
            print(f"  [+] Including {module}")
            with open(module, "r", encoding="utf-8") as f:
                output += f.read()
                output += "\n\n"
        except FileNotFoundError:
            print(f"  [!] WARNING: {module} not found, skipping")

    with open("purpleshade_single.nim", "w", encoding="utf-8") as f:
        f.write(output)

    lines = output.count('\n') + 1
    print(f"[+] Generated purpleshade_single.nim ({len(output)} bytes, {lines} lines)")

if __name__ == "__main__":
    generate()
