@echo off
echo ========================================
echo Compiling Tail-Call Chain Static Library
echo ========================================
echo.

REM Check if Callback.asm exists
if not exist Callback.asm (
    echo [!] Error: Callback.asm not found in current directory
    echo [*] Make sure you're running this from the libraries folder
    pause
    exit /b 1
)

echo [*] Step 1: Assembling Callback.asm...
"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.16.27023\bin\HostX64\x64\ml64.exe" /c Callback.asm

if %ERRORLEVEL% NEQ 0 (
    echo [!] Assembly failed!
    echo [*] Make sure Visual Studio 2022 is installed with C++ tools
    echo [*] Or adjust the path to ml64.exe in this batch file
    pause
    exit /b 1
)

echo.
echo [*] Step 2: Creating static library...
"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.16.27023\bin\HostX64\x64\lib.exe" /OUT:libcallback.lib Callback.obj

if %ERRORLEVEL% NEQ 0 (
    echo [!] Library creation failed!
    pause
    exit /b 1
)

echo.
echo [+] SUCCESS! Library compiled successfully
echo.
echo [*] Verifying output...
dir libcallback.lib

echo.
echo [+] You can now build PurpleShade payloads with --tail-call-chain
pause
