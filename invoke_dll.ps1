# Invoke DLL export directly
$dllPath = "C:\Users\admin\Desktop\home\claude_loader\calc_payload_simple.dll"

Write-Host "[*] Loading DLL and calling Run export..."
Write-Host "[*] DLL Path: $dllPath"

# Check if file exists
if (-not (Test-Path $dllPath)) {
    Write-Host "[-] DLL file does not exist at: $dllPath"
    exit 1
}
Write-Host "[+] DLL file exists"

Add-Type @"
using System;
using System.Runtime.InteropServices;

public class DllInvoker {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr LoadLibrary(string lpFileName);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr GetProcAddress(IntPtr hModule, string lpProcName);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern int GetLastError();

    // Match the rundll32 signature: void CALLBACK EntryPoint(HWND hwnd, HINSTANCE hinst, LPSTR lpszCmdLine, int nCmdShow)
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    public delegate void RunDelegate(IntPtr hwnd, IntPtr hinst, IntPtr lpszCmdLine, int nCmdShow);
}
"@

try {
    # Load DLL
    $handle = [DllInvoker]::LoadLibrary($dllPath)
    if ($handle -eq [IntPtr]::Zero) {
        $errorCode = [DllInvoker]::GetLastError()
        Write-Host "[-] Failed to load DLL - Error code: $errorCode (0x$($errorCode.ToString('X')))"
        exit 1
    }
    Write-Host "[+] DLL loaded successfully"

    # Get Run export
    $runAddr = [DllInvoker]::GetProcAddress($handle, "Run")
    if ($runAddr -eq [IntPtr]::Zero) {
        Write-Host "[-] Failed to find Run export"
        exit 1
    }
    Write-Host "[+] Found Run export"

    # Call the function
    Write-Host "[*] Calling Run()..."
    $runFunc = [System.Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($runAddr, [DllInvoker+RunDelegate])
    $runFunc.Invoke([IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, 0)
    Write-Host "[+] Run() called successfully"

} catch {
    Write-Host "[-] Error: $_"
}
