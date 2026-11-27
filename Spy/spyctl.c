/* CeTlsSpy.exe - switches the CeTlsSpy secure-sockets logger on and off.
 *
 * Copyright (C) 2026 the CeTls authors. GPLv3 (see LICENSE).
 *
 * On:  checks that the real layer and CeTlsSpy.dll both load and have the
 *      WSPStartup entry point, remembers the current registry value, and
 *      points HKLM\Comm\WS2\LSP\SSL "Dll" at CeTlsSpy.dll (next to this exe).
 * Off: puts the remembered value back.
 *
 * Programs started after switching on use the spy; a soft reset makes the
 * system's own processes use it too. A clean boot always restores the
 * original registry.
 */
#include <windows.h>
#include <wininet.h>
#include <stdio.h>

#define TITLE      L"CeTls Spy"
#define LSP_KEY    L"Comm\\WS2\\LSP\\SSL"
#define SPY_KEY    L"Software\\CeTls\\Spy"
#define ORIGINAL   L"ssllsp.dll"

static WCHAR g_dir[MAX_PATH], g_dll[MAX_PATH], g_log[MAX_PATH];

static int get_str(HKEY root, const WCHAR* key, const WCHAR* name, WCHAR* out, DWORD cap)
{
    HKEY k;
    DWORD type, len = cap * sizeof(WCHAR);
    int ok = 0;
    out[0] = 0;
    if (RegOpenKeyEx(root, key, 0, 0, &k) != ERROR_SUCCESS) return 0;
    if (RegQueryValueEx(k, name, NULL, &type, (BYTE*)out, &len) == ERROR_SUCCESS && type == REG_SZ) ok = 1;
    RegCloseKey(k);
    return ok;
}

static int set_str(HKEY root, const WCHAR* key, const WCHAR* name, const WCHAR* value)
{
    HKEY k;
    DWORD disp;
    LONG r;
    if (RegCreateKeyEx(root, key, 0, NULL, 0, 0, NULL, &k, &disp) != ERROR_SUCCESS) return 0;
    r = RegSetValueEx(k, name, 0, REG_SZ, (const BYTE*)value, (DWORD)((wcslen(value) + 1) * sizeof(WCHAR)));
    RegCloseKey(k);
    RegFlushKey(HKEY_LOCAL_MACHINE);
    return r == ERROR_SUCCESS;
}

static int is_on(WCHAR* current, DWORD cap)
{
    get_str(HKEY_LOCAL_MACHINE, LSP_KEY, L"Dll", current, cap);
    return _wcsicmp(current, g_dll) == 0;
}

/* Both DLLs must load and export WSPStartup, or switching on would break HTTPS. */
static int self_test(const WCHAR* real, WCHAR* why, int cap)
{
    HMODULE m = LoadLibrary(real);
    if (m == NULL) { _snwprintf(why, cap, L"Can't load the real layer %s (error %lu).", real, GetLastError()); return 0; }
    if (GetProcAddress(m, L"WSPStartup") == NULL) {
        _snwprintf(why, cap, L"%s has no WSPStartup entry point, so the spy can't forward to it.", real);
        FreeLibrary(m);
        return 0;
    }
    FreeLibrary(m);
    m = LoadLibrary(g_dll);
    if (m == NULL) { _snwprintf(why, cap, L"Can't load %s (error %lu).", g_dll, GetLastError()); return 0; }
    if (GetProcAddress(m, L"WSPStartup") == NULL || GetProcAddress(m, L"CeTlsSpyVersion") == NULL) {
        _snwprintf(why, cap, L"%s is not a CeTlsSpy layer.", g_dll);
        FreeLibrary(m);
        return 0;
    }
    FreeLibrary(m);
    return 1;
}

static void switch_on(void)
{
    WCHAR current[MAX_PATH], why[300], msg[700];
    is_on(current, MAX_PATH);
    if (current[0] == 0) wcscpy(current, ORIGINAL);
    if (!self_test(current, why, 300)) {
        _snwprintf(msg, 699, L"Not switched on:\r\n%s", why);
        MessageBox(NULL, msg, TITLE, MB_OK | MB_ICONERROR);
        return;
    }
    if (!set_str(HKEY_LOCAL_MACHINE, SPY_KEY, L"RealLsp", current) ||
        !set_str(HKEY_LOCAL_MACHINE, SPY_KEY, L"OriginalDll", current) ||
        !set_str(HKEY_LOCAL_MACHINE, LSP_KEY, L"Dll", g_dll)) {
        MessageBox(NULL, L"Couldn't write the registry.", TITLE, MB_OK | MB_ICONERROR);
        return;
    }
    _snwprintf(msg, 699,
        L"The spy is on.\r\n\r\nPrograms started from now on log their secure connections to:\r\n%s\r\n\r\n"
        L"A soft reset makes the system's own programs use it too.\r\n\r\nRun a test now?", g_log);
    msg[699] = 0;
    if (MessageBox(NULL, msg, TITLE, MB_YESNO | MB_ICONQUESTION) == IDYES) {
        /* Start a fresh copy: Winsock reads the registry when a program first uses it. */
        PROCESS_INFORMATION pi;
        WCHAR self[MAX_PATH];
        GetModuleFileName(NULL, self, MAX_PATH);
        memset(&pi, 0, sizeof(pi));
        if (CreateProcess(self, L"/test", NULL, NULL, FALSE, 0, NULL, NULL, NULL, &pi)) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
}

static void switch_off(void)
{
    WCHAR original[MAX_PATH];
    if (!get_str(HKEY_LOCAL_MACHINE, SPY_KEY, L"OriginalDll", original, MAX_PATH) || original[0] == 0)
        wcscpy(original, ORIGINAL);
    if (!set_str(HKEY_LOCAL_MACHINE, LSP_KEY, L"Dll", original)) {
        MessageBox(NULL, L"Couldn't write the registry.", TITLE, MB_OK | MB_ICONERROR);
        return;
    }
    MessageBox(NULL, L"The spy is off: secure sockets use the original layer again.\r\n\r\n"
               L"Programs that are already running keep the spy until they close; a soft reset clears it everywhere.",
               TITLE, MB_OK | MB_ICONINFORMATION);
}

/* A few WinINet requests in this (fresh) process, so the log has something in it. */
static void run_test(void)
{
    static const WCHAR* urls[] = {
        L"https://www.howsmyssl.com/a/check",
        L"https://tls-v1-0.badssl.com:1010/",
        L"https://api.github.com/zen",
        NULL
    };
    WCHAR msg[900];
    int i, n = 0;
    HINTERNET inet = InternetOpen(L"CeTlsSpy", INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
    n += _snwprintf(msg + n, 899 - n, L"Test finished:\r\n");
    for (i = 0; inet && urls[i]; i++) {
        HINTERNET h = InternetOpenUrl(inet, urls[i], NULL, 0, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
        DWORD err = h ? 0 : GetLastError();
        if (h) {
            char buf[512];
            DWORD got;
            while (InternetReadFile(h, buf, sizeof(buf), &got) && got > 0) { }
            InternetCloseHandle(h);
        }
        if (n < 800) n += _snwprintf(msg + n, 899 - n, L"\r\n%s\r\n  %s", urls[i], err ? L"failed" : L"OK");
        if (err && n < 800) n += _snwprintf(msg + n, 899 - n, L" (error %lu)", err);
    }
    if (inet) InternetCloseHandle(inet);
    if (n < 850) _snwprintf(msg + n, 899 - n, L"\r\n\r\nLog: %s", g_log);
    msg[899] = 0;
    MessageBox(NULL, msg, TITLE, MB_OK | MB_ICONINFORMATION);
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPWSTR cmdLine, int show)
{
    WCHAR current[MAX_PATH], msg[700], *slash;
    (void)inst; (void)prev; (void)show;

    GetModuleFileName(NULL, g_dir, MAX_PATH);
    slash = wcsrchr(g_dir, L'\\');
    if (slash) *slash = 0;
    _snwprintf(g_dll, MAX_PATH - 1, L"%s\\CeTlsSpy.dll", g_dir);
    _snwprintf(g_log, MAX_PATH - 1, L"%s\\CeTlsSpy.log", g_dir);
    g_dll[MAX_PATH - 1] = g_log[MAX_PATH - 1] = 0;

    if (cmdLine && _wcsnicmp(cmdLine, L"/test", 5) == 0) { run_test(); return 0; }
    if (cmdLine && _wcsnicmp(cmdLine, L"/off", 4) == 0) { switch_off(); return 0; }

    if (!is_on(current, MAX_PATH)) {
        _snwprintf(msg, 699,
            L"CeTls Spy logs how programs use secure sockets, to help build a modern TLS layer for this device. "
            L"It passes everything through unchanged and never logs the data itself.\r\n\r\n"
            L"Secure sockets now use: %s\r\n\r\nSwitch the spy on?", current[0] ? current : L"(not set)");
        msg[699] = 0;
        if (MessageBox(NULL, msg, TITLE, MB_YESNO | MB_ICONQUESTION) == IDYES) switch_on();
    } else {
        _snwprintf(msg, 699,
            L"The spy is on.\r\nLog: %s\r\n\r\nYes: run a test\r\nNo: switch the spy off\r\nCancel: leave it as it is", g_log);
        msg[699] = 0;
        switch (MessageBox(NULL, msg, TITLE, MB_YESNOCANCEL | MB_ICONQUESTION)) {
        case IDYES: {
            PROCESS_INFORMATION pi;
            WCHAR self[MAX_PATH];
            GetModuleFileName(NULL, self, MAX_PATH);
            memset(&pi, 0, sizeof(pi));
            if (CreateProcess(self, L"/test", NULL, NULL, FALSE, 0, NULL, NULL, NULL, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            break;
        }
        case IDNO: switch_off(); break;
        default: break;
        }
    }
    return 0;
}
