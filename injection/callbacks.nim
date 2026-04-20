#═══════════════════════════════════════════════════════════════
# CALLBACK-BASED EXECUTION APIs
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_ENUM_MONITORS:
    # EnumDisplayMonitors callback signature
    type MONITORENUMPROC = proc(hMonitor: HANDLE, hdcMonitor: HDC, lprcMonitor: ptr RECT, dwData: LPARAM): WINBOOL {.stdcall.}

    # EnumDisplayMonitors API from user32.dll
    proc EnumDisplayMonitors(hdc: HDC, lprcClip: ptr RECT, lpfnEnum: MONITORENUMPROC, dwData: LPARAM): WINBOOL
      {.stdcall, dynlib: "user32", importc: "EnumDisplayMonitors".}

  when USE_ENUM_FONTS:
    # EnumFontFamilies callback signature
    type FONTENUMPROC = proc(lpelfe: pointer, lpntme: pointer, FontType: DWORD, lParam: LPARAM): int32 {.stdcall.}

    # EnumFontFamiliesA API from gdi32.dll
    proc EnumFontFamiliesA(hdc: HDC, lpszFamily: LPCSTR, lpEnumFontFamProc: FONTENUMPROC, lParam: LPARAM): int32
      {.stdcall, dynlib: "gdi32", importc: "EnumFontFamiliesA".}

    # Need GetDC to get device context
    proc GetDC(hWnd: HWND): HDC
      {.stdcall, dynlib: "user32", importc: "GetDC".}

    proc ReleaseDC(hWnd: HWND, hDC: HDC): int32
      {.stdcall, dynlib: "user32", importc: "ReleaseDC".}

  when USE_ENUM_LOCALES:
    # EnumSystemLocales callback signature
    type LOCALE_ENUMPROC = proc(lpLocaleString: LPSTR): WINBOOL {.stdcall.}

    # EnumSystemLocalesA API from kernel32.dll
    proc EnumSystemLocalesA(lpLocaleEnumProc: LOCALE_ENUMPROC, dwFlags: DWORD): WINBOOL
      {.stdcall, dynlib: "kernel32", importc: "EnumSystemLocalesA".}

  when USE_ENUM_CHILD_WINDOWS:
    # EnumChildWindows callback signature
    type WNDENUMPROC = proc(hwnd: HWND, lParam: LPARAM): WINBOOL {.stdcall.}

    # EnumChildWindows API from user32.dll
    proc EnumChildWindows(hWndParent: HWND, lpEnumFunc: WNDENUMPROC, lParam: LPARAM): WINBOOL
      {.stdcall, dynlib: "user32", importc: "EnumChildWindows".}

    # GetDesktopWindow - returns handle to desktop (always has children)
    proc GetDesktopWindow(): HWND
      {.stdcall, dynlib: "user32", importc: "GetDesktopWindow".}

  when USE_ENUM_UI_LANGUAGES:
    # EnumUILanguagesW callback signature
    type UILANGUAGE_ENUMPROCW = proc(lpUILanguageString: LPWSTR, lParam: LONG_PTR): WINBOOL {.stdcall.}

    # EnumUILanguagesW API from kernel32.dll
    proc EnumUILanguagesW(lpUILanguageEnumProc: UILANGUAGE_ENUMPROCW, dwFlags: DWORD, lParam: LONG_PTR): WINBOOL
      {.stdcall, dynlib: "kernel32", importc: "EnumUILanguagesW".}

  when USE_TIMER_CALLBACK:
    # Timer callback signature (same as used by thread pool timer callbacks)
    type WAITORTIMERCALLBACK = proc(lpParameter: LPVOID, TimerOrWaitFired: WINBOOL) {.stdcall.}

    # CreateTimerQueueTimer - creates a timer-queue timer; callback fires without CreateThread
    proc CreateTimerQueueTimer(phNewTimer: ptr HANDLE, TimerQueue: HANDLE,
      Callback: WAITORTIMERCALLBACK, Parameter: LPVOID,
      DueTime: DWORD, Period: DWORD, Flags: ULONG): WINBOOL
      {.stdcall, dynlib: "kernel32", importc: "CreateTimerQueueTimer".}

  # when USE_SELF_DELETE: no declarations needed — FILE_RENAME_INFO, FILE_DISPOSITION_INFO,
  # SetFileInformationByHandle, and GetModuleFileNameW are all provided by winim/lean

#═══════════════════════════════════════════════════════════════
# FIBERS EXECUTION APIs (for --fibers)
#═══════════════════════════════════════════════════════════════

when defined(LOADER):
  when USE_FIBERS:
    # Fiber callback signature
    type LPFIBER_START_ROUTINE = proc(lpFiberParameter: LPVOID) {.stdcall.}

    # ConvertThreadToFiber - Converts the current thread into a fiber
    proc ConvertThreadToFiber(lpParameter: LPVOID): LPVOID
      {.stdcall, dynlib: "kernel32", importc: "ConvertThreadToFiber".}

    # CreateFiber - Creates a new fiber
    proc CreateFiber(dwStackSize: SIZE_T, lpStartAddress: LPFIBER_START_ROUTINE, lpParameter: LPVOID): LPVOID
      {.stdcall, dynlib: "kernel32", importc: "CreateFiber".}

    # SwitchToFiber - Schedules a fiber for execution
    proc SwitchToFiber(lpFiber: LPVOID) {.stdcall, dynlib: "kernel32", importc: "SwitchToFiber".}

    # DeleteFiber - Deletes an existing fiber
    proc DeleteFiber(lpFiber: LPVOID) {.stdcall, dynlib: "kernel32", importc: "DeleteFiber".}

