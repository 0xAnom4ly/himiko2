#!/usr/bin/env python3
"""
RWX Memory Hunter - PoC Tool

Scans all processes running under current user and identifies
existing RWX (Read-Write-Execute) memory regions that could
potentially be used for shellcode injection without triggering
EDR alerts for new RWX allocations.

Usage: python rwx_hunter.py
"""

import ctypes
from ctypes import wintypes
import sys
import os

# Windows constants
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_READWRITE = 0x04
PAGE_EXECUTE_READ = 0x20
TH32CS_SNAPPROCESS = 0x00000002

# Memory protection flag names
PROTECTION_FLAGS = {
    0x01: "PAGE_NOACCESS",
    0x02: "PAGE_READONLY",
    0x04: "PAGE_READWRITE",
    0x08: "PAGE_WRITECOPY",
    0x10: "PAGE_EXECUTE",
    0x20: "PAGE_EXECUTE_READ",
    0x40: "PAGE_EXECUTE_READWRITE",
    0x80: "PAGE_EXECUTE_WRITECOPY"
}

# Windows structures
class PROCESSENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", ctypes.c_char * 260)
    ]

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD)
    ]

# Load Windows APIs
kernel32 = ctypes.windll.kernel32
advapi32 = ctypes.windll.advapi32
psapi = ctypes.windll.psapi

def get_current_username():
    """Get current Windows username"""
    size = wintypes.DWORD(256)
    buffer = ctypes.create_unicode_buffer(size.value)
    advapi32.GetUserNameW(buffer, ctypes.byref(size))
    return buffer.value.lower()

def get_process_username(h_process):
    """Get username of process owner"""
    try:
        h_token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(h_process, 0x0008, ctypes.byref(h_token)):  # TOKEN_QUERY
            return None

        token_user = ctypes.create_string_buffer(256)
        return_length = wintypes.DWORD()

        if not advapi32.GetTokenInformation(h_token, 1, token_user, 256, ctypes.byref(return_length)):  # TokenUser
            kernel32.CloseHandle(h_token)
            return None

        # Get SID from token
        sid = ctypes.cast(token_user, ctypes.POINTER(ctypes.c_void_p)).contents

        name = ctypes.create_unicode_buffer(256)
        name_size = wintypes.DWORD(256)
        domain = ctypes.create_unicode_buffer(256)
        domain_size = wintypes.DWORD(256)
        sid_type = wintypes.DWORD()

        # Skip first 8 bytes to get to actual SID
        sid_ptr = ctypes.cast(ctypes.addressof(token_user) + 8, ctypes.POINTER(ctypes.c_void_p)).contents

        if advapi32.LookupAccountSidW(None, sid_ptr, name, ctypes.byref(name_size),
                                       domain, ctypes.byref(domain_size), ctypes.byref(sid_type)):
            kernel32.CloseHandle(h_token)
            return name.value.lower()

        kernel32.CloseHandle(h_token)
        return None
    except:
        return None

def enumerate_user_processes():
    """Enumerate all processes we can access"""
    user_processes = []

    # Create snapshot of processes
    h_snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if h_snapshot == -1:
        print("[!] Failed to create process snapshot")
        return []

    pe32 = PROCESSENTRY32()
    pe32.dwSize = ctypes.sizeof(PROCESSENTRY32)

    # Get first process
    if not kernel32.Process32First(h_snapshot, ctypes.byref(pe32)):
        kernel32.CloseHandle(h_snapshot)
        return []

    # Iterate through processes
    while True:
        pid = pe32.th32ProcessID
        process_name = pe32.szExeFile.decode('utf-8', errors='ignore')

        # Try to open process - if we can open it, we can scan it
        h_process = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        if h_process:
            user_processes.append((pid, process_name, h_process))

        # Get next process
        if not kernel32.Process32Next(h_snapshot, ctypes.byref(pe32)):
            break

    kernel32.CloseHandle(h_snapshot)
    return user_processes

def scan_process_for_rwx(h_process, pid, process_name, verbose=False):
    """Scan a process for RWX memory regions"""
    rwx_regions = []
    memory_stats = {'RW': 0, 'RX': 0, 'RWX': 0, 'RWXC': 0, 'queries': 0, 'committed': 0}
    address = 0
    max_address = 0x7FFFFFFFFFFF  # Max user-mode address on x64

    while address < max_address:
        mbi = MEMORY_BASIC_INFORMATION()
        size = kernel32.VirtualQueryEx(h_process, ctypes.c_void_p(address),
                                       ctypes.byref(mbi), ctypes.sizeof(mbi))

        if size == 0:
            if memory_stats['queries'] == 0 and verbose and 'brave' in process_name.lower():
                print(f"\n[DEBUG] VirtualQueryEx failed immediately for {process_name} (PID: {pid})")
                print(f"        Error: {kernel32.GetLastError()}")
            break

        memory_stats['queries'] += 1
        if mbi.State == MEM_COMMIT:
            memory_stats['committed'] += 1

        # Safety check for RegionSize
        if mbi.RegionSize == 0:
            break

        # Count memory protection types (for statistics)
        if mbi.State == MEM_COMMIT and mbi.RegionSize >= 4096 and mbi.BaseAddress:
            if mbi.Protect == PAGE_READWRITE:
                memory_stats['RW'] += 1
            elif mbi.Protect == PAGE_EXECUTE_READ:
                memory_stats['RX'] += 1
            elif mbi.Protect == PAGE_EXECUTE_READWRITE:
                memory_stats['RWX'] += 1
            elif mbi.Protect == PAGE_EXECUTE_WRITECOPY:
                memory_stats['RWXC'] += 1

        # Check if region is committed and RWX
        if mbi.State == MEM_COMMIT and mbi.Protect == PAGE_EXECUTE_READWRITE and mbi.BaseAddress:
            # Only report regions >= 4KB
            if mbi.RegionSize >= 4096:
                rwx_regions.append({
                    'base': mbi.BaseAddress,
                    'size': mbi.RegionSize,
                    'pid': pid,
                    'name': process_name
                })

        # Move to next region (use BaseAddress if valid, otherwise just increment)
        if mbi.BaseAddress:
            address = mbi.BaseAddress + mbi.RegionSize
        else:
            address += mbi.RegionSize

        # Safety check
        if address == 0:
            break

    # If verbose and this is a browser process, show stats
    if verbose and 'brave' in process_name.lower():
        print(f"\n[DEBUG] {process_name} (PID: {pid}) memory statistics:")
        print(f"  Queries made: {memory_stats['queries']}")
        print(f"  Committed regions: {memory_stats['committed']}")
        print(f"  RW pages (>=4KB): {memory_stats['RW']}")
        print(f"  RX pages (>=4KB): {memory_stats['RX']}")
        print(f"  RWX pages (>=4KB): {memory_stats['RWX']}")
        print(f"  RWX-COW pages (>=4KB): {memory_stats['RWXC']}")

    return rwx_regions

def format_size(size):
    """Format size in human-readable form"""
    if size < 1024:
        return f"{size} bytes"
    elif size < 1024 * 1024:
        return f"{size // 1024} KB"
    else:
        return f"{size // (1024 * 1024)} MB"

def main():
    print("=" * 60)
    print("       RWX Memory Hunter - PoC Research Tool")
    print("=" * 60)
    print()

    current_user = get_current_username()
    print(f"[*] Current user: {current_user}")
    print("[*] Enumerating accessible processes...")

    user_processes = enumerate_user_processes()
    print(f"[+] Found {len(user_processes)} accessible processes")
    print()
    print("[*] Scanning for RWX memory regions (>= 4KB)...")
    print("-" * 60)
    print()

    total_regions = 0
    total_size = 0
    processes_with_rwx = {}

    # Check if we should enable verbose mode for browsers
    verbose = any('brave' in name.lower() or 'chrome' in name.lower() or 'firefox' in name.lower()
                  for _, name, _ in user_processes)

    for pid, process_name, h_process in user_processes:
        try:
            regions = scan_process_for_rwx(h_process, pid, process_name, verbose=verbose)
            if regions:
                total_regions += len(regions)
                for region in regions:
                    total_size += region['size']
                processes_with_rwx[process_name] = (pid, regions)
        finally:
            kernel32.CloseHandle(h_process)

    # Display results
    if total_regions == 0:
        print("[!] No RWX memory regions found in user processes")
        print("[*] This is good from a security perspective!")
    else:
        print(f"[+] Found {total_regions} RWX regions across {len(processes_with_rwx)} processes")
        print(f"[+] Total RWX memory: {format_size(total_size)}")
        print()
        print("=" * 60)
        print()

        # Display detailed findings
        for process_name, (pid, regions) in processes_with_rwx.items():
            print(f"Process: {process_name} (PID: {pid})")
            print(f"  RWX Regions: {len(regions)}")

            process_total = sum(r['size'] for r in regions)
            for region in regions:
                usable = "YES" if region['size'] >= 512 else "Too small"
                print(f"    +- Address: 0x{region['base']:016X}")
                print(f"    |  Size: {format_size(region['size'])} ({region['size']} bytes)")
                print(f"    +- Usable: {usable}")
                print()

            print(f"  Total RWX: {format_size(process_total)}")
            print("-" * 60)
            print()

    # Summary statistics
    print("=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Total processes scanned: {len(user_processes)}")
    print(f"Processes with RWX: {len(processes_with_rwx)}")
    print(f"Total RWX regions: {total_regions}")
    print(f"Total RWX memory: {format_size(total_size)}")
    print()

    if processes_with_rwx:
        print("Processes with RWX memory (potential injection targets):")
        for name in processes_with_rwx.keys():
            print(f"  • {name}")
        print()
        print("[*] These processes have existing RWX memory that could be")
        print("    used for shellcode injection without creating new RWX pages")
        print("    (stealthier - no VirtualAlloc/VirtualProtect with RWX)")

if __name__ == "__main__":
    main()
