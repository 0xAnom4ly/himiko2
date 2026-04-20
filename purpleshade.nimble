# Package

version       = "0.2.0"
author        = "Purple Team"
description   = "Single-File EDR Evasion Toolkit for Purple Team Operations"
license       = "MIT"
srcDir        = "."
bin           = @["purpleshade_single"]

# Dependencies

requires "nim >= 2.0.0"
requires "winim >= 3.9.0"
requires "nimcrypto >= 0.6.0"

# Tasks

task build, "Build the builder tool":
  exec "nim c -d:release -d:strip --opt:size --passL:-s -o:purpleshade_single.exe purpleshade_single.nim"

task buildDebug, "Build debug version of builder":
  exec "nim c -d:debug -o:purpleshade_single_debug.exe purpleshade_single.nim"

task clean, "Clean build artifacts":
  exec "rm -rf payloads/*.exe"
  exec "rm -rf *.exe"
  exec "rm -rf nimcache/"

task help, "Show usage help":
  exec "./purpleshade_single.exe help"

# Example tasks for common workflows
task example_basic, "Example: Build basic payload":
  echo "Example: ./purpleshade_single build -i shellcode.bin -o payload.exe"

task example_purple, "Example: Build purple team payload":
  echo "Example: ./purpleshade_single build -i beacon.bin -o payload.exe --domain CORP --kill-date 2026-12-31"

task example_minimal, "Example: Build minimal payload":
  echo "Example: ./purpleshade_single build -i beacon.bin -o minimal.exe --no-amsi --no-etw --no-guardrails"
