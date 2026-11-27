/* SchShadow.exe - tests standing in for the ROM schannel.dll, briefly.
 *
 * Copyright (C) 2026 the CeTls authors. GPLv3 (see LICENSE).
 *
 * WinINet (and so Internet Explorer) loads schannel.dll itself for HTTPS.
 * schannel.dll is in ROM; Windows CE lets a file of the same name in \Windows
 * take its place. This tool finds out whether that works and what WinINet
 * asks of SChannel:
 *
 *   1. Records the ROM schannel.dll's exports (which ordinal is which name).
 *   2. Copies schstub.dll (next to this exe) to \Windows\schannel.dll.
 *   3. Runs one HTTPS request in a fresh process. The stub logs every call
 *      and its arguments, then fails the handshake on purpose.
 *   4. Deletes \Windows\schannel.dll again, and checks the ROM copy is back.
 *
 * HTTPS through WinINet fails only while the stub is in place (about a
 * minute). If anything goes wrong, deleting \Windows\schannel.dll (the copy
 * this tool made; the ROM one can't be deleted) or a clean boot restores it.
 *
 * Log: SchShadow.log next to this exe (the stub writes into it too).
 */
#include <windows.h>
#include <wininet.h>
#include <stdio.h>
#include <string.h>

#define TITLE   L"SchShadow"
#define VERSION "1.1"
#define SHADOW  L"\\Windows\\schannel.dll"
#ifndef FILE_ATTRIBUTE_INROM
#define FILE_ATTRIBUTE_INROM 0x00000040
#endif

static WCHAR g_dir[MAX_PATH], g_log[MAX_PATH], g_stub[MAX_PATH];
static HANDLE g_mutex;

static void logline(const char* fmt, ...)
{
    char line[700];
    int n, m;
    va_list ap;
    SYSTEMTIME t;
    HANDLE f;
    DWORD w;
    GetLocalTime(&t);
    n = _snprintf(line, sizeof(line) - 3, "%02d:%02d:%02d.%03d tool ", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
    if (n < 0) n = 0;
    va_start(ap, fmt);
    m = _vsnprintf(line + n, sizeof(line) - 3 - n, fmt, ap);
    va_end(ap);
    n = m < 0 ? (int)sizeof(line) - 3 : n + m;
    line[n++] = '\r';
    line[n++] = '\n';
    if (g_mutex) WaitForSingleObject(g_mutex, 2000);
    f = CreateFile(g_log, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        SetFilePointer(f, 0, NULL, FILE_END);
        WriteFile(f, line, n, &w, NULL);
        CloseHandle(f);
    }
    if (g_mutex) ReleaseMutex(g_mutex);
}

static const char* a8(const WCHAR* w)
{
    static char b[2][300];
    static int k = 0;
    char* o = b[k];
    k ^= 1;
    WideCharToMultiByte(CP_ACP, 0, w, -1, o, 300, NULL, NULL);
    return o;
}

static DWORD attrs(const WCHAR* path)
{
    return GetFileAttributes(path);
}

/* Is \Windows\schannel.dll currently our copy (not the ROM one)? */
static int shadow_present(void)
{
    DWORD a = attrs(SHADOW);
    return a != 0xFFFFFFFF && !(a & FILE_ATTRIBUTE_INROM);
}

static void remove_shadow(const char* why)
{
    if (!shadow_present()) return;
    if (DeleteFile(SHADOW)) logline("removed the stand-in %s (%s)", a8(SHADOW), why);
    else logline("COULDN'T remove %s (error %lu) - delete it in File Explorer, or clean boot", a8(SHADOW), GetLastError());
    logline("  now: attributes 0x%08lx%s", attrs(SHADOW), (attrs(SHADOW) & FILE_ATTRIBUTE_INROM) ? " (ROM copy back)" : "");
}

/* ---- 1. the ROM exports ------------------------------------------------------ */

static const WCHAR* NAMES[] = {
    L"InitSecurityInterfaceW", L"InitSecurityInterfaceA", L"AcquireCredentialsHandleW", L"InitializeSecurityContextW",
    L"AcceptSecurityContext", L"SealMessage", L"UnsealMessage", L"EncryptMessage", L"DecryptMessage",
    L"QueryContextAttributesW", L"DeleteSecurityContext", L"FreeCredentialsHandle", L"FreeContextBuffer",
    L"ApplyControlToken", L"EnumerateSecurityPackagesW", L"QuerySecurityPackageInfoW", L"QueryCredentialsAttributesW",
    L"CompleteAuthToken", L"ImpersonateSecurityContext", L"RevertSecurityContext", L"MakeSignature", L"VerifySignature",
    L"SslCrackCertificate", L"SslFreeCertificate", L"SslGetMaximumKeySize", L"SslGetDefaultIssuers",
    L"SslEmptyCacheW", L"SslEmptyCacheA", L"SslGenerateRandomBits", L"SslLoadCertificate", L"SslFreeCustomBuffer",
    L"SslGetServerIdentity", L"SslGenerateKeyPair", L"SslCrackCertificateEx", L"SpLsaModeInitialize",
    L"SpUserModeInitialize", L"InitSecurityInterface",
    L"AcquireCredentialsHandleA", L"EnumerateSecurityPackagesA", L"InitializeSecurityContextA", L"QueryContextAttributesA",
    L"QueryCredentialsAttributesA", L"QuerySecurityPackageInfoA", L"QuerySecurityContextToken", L"ExportSecurityContext",
    L"ImportSecurityContextA", L"ImportSecurityContextW", L"AddCredentialsA", L"AddCredentialsW",
    L"SetContextAttributesA", L"SetContextAttributesW", L"SetCredentialsAttributesA", L"SetCredentialsAttributesW",
    L"FreeCredentialHandle", L"SslEmptyCache", L"SslGetExtensions", L"SslDeserializeCertificateStore",
    L"SealMessageA", L"UnsealMessageA", L"GetSecurityUserInfo", L"SslCrackCertificateA", L"SchannelInit", L"SslInitialize", L"DllMain", NULL
};

/* Which ROM export sits in each slot of the ROM's own ANSI function table. */
static void dump_rom_table(HMODULE m)
{
    static const char* SLOTS[26] = {
        "EnumerateSecurityPackagesA", "QueryCredentialsAttributesA", "AcquireCredentialsHandleA", "FreeCredentialsHandle",
        "Reserved2", "InitializeSecurityContextA", "AcceptSecurityContext", "CompleteAuthToken", "DeleteSecurityContext",
        "ApplyControlToken", "QueryContextAttributesA", "ImpersonateSecurityContext", "RevertSecurityContext",
        "MakeSignature", "VerifySignature", "FreeContextBuffer", "QuerySecurityPackageInfoA", "Reserved3", "Reserved4",
        "Reserved5", "Reserved6", "Reserved7", "Reserved8", "QuerySecurityContextToken", "EncryptMessage", "DecryptMessage" };
    typedef struct { unsigned long dwVersion; void* fn[26]; } TableA;
    typedef TableA* (WINAPI *InitA)(void);
    InitA init = (InitA)GetProcAddress(m, L"InitSecurityInterfaceA");
    TableA* t;
    int i, ord;
    if (init == NULL) { logline("ROM InitSecurityInterfaceA: not found"); return; }
    t = init();
    if (t == NULL) { logline("ROM InitSecurityInterfaceA: returned NULL"); return; }
    logline("ROM ANSI function table: version %lu", t->dwVersion);
    for (i = 0; i < 26; i++) {
        int found = 0;
        if (t->fn[i] == NULL) { logline("  slot %2d %-27s empty", i, SLOTS[i]); continue; }
        for (ord = 1; ord <= 48; ord++)
            if ((void*)GetProcAddress(m, (LPCWSTR)MAKEINTRESOURCE(ord)) == t->fn[i]) { found = ord; break; }
        if (found) logline("  slot %2d %-27s = ordinal %d", i, SLOTS[i], found);
        else logline("  slot %2d %-27s = an unexported function", i, SLOTS[i]);
    }
}

static void map_rom_exports(void)
{
    HMODULE m = LoadLibrary(L"schannel.dll");
    WCHAR path[MAX_PATH];
    int ord, i;
    if (m == NULL) { logline("ROM schannel.dll: LoadLibrary failed (%lu)", GetLastError()); return; }
    path[0] = 0;
    GetModuleFileName(m, path, MAX_PATH);
    logline("ROM schannel.dll loaded from \"%s\"", a8(path));
    if (GetProcAddress(m, L"SchStubMarker")) logline("  !! that is the stub, not the ROM copy");
    for (ord = 1; ord <= 48; ord++) {
        FARPROC p = GetProcAddress(m, (LPCWSTR)MAKEINTRESOURCE(ord));
        const char* name = NULL;
        if (p == NULL) continue;
        for (i = 0; NAMES[i]; i++)
            if (GetProcAddress(m, NAMES[i]) == p) { name = a8(NAMES[i]); break; }
        logline("  ordinal %2d = %s", ord, name ? name : "(a name not in our list)");
    }
    dump_rom_table(m);
    FreeLibrary(m);
}

/* ---- 3. the fresh-process test ---------------------------------------------- */

static void child_test(void)
{
    static const WCHAR* urls[] = { L"https://www.howsmyssl.com/a/check", L"https://api.github.com/zen", NULL };
    HMODULE m = LoadLibrary(L"schannel.dll");
    HINTERNET inet;
    int i;
    logline("[test process] LoadLibrary(schannel.dll) gives %s", m == NULL ? "nothing" :
            GetProcAddress(m, L"SchStubMarker") ? "THE STUB - standing in works" : "the ROM copy - standing in did NOT work");
    if (m) FreeLibrary(m);
    inet = InternetOpen(L"SchShadow", INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
    for (i = 0; inet && urls[i]; i++) {
        HINTERNET h;
        DWORD t0 = GetTickCount();
        logline("[test process] WinINet %s", a8(urls[i]));
        /* (if no result line follows, WinINet crashed this process) */
        h = InternetOpenUrl(inet, urls[i], NULL, 0, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
        if (h) { logline("[test process]   OK after %lu ms (the ROM SChannel must have handled it)", GetTickCount() - t0); InternetCloseHandle(h); }
        else logline("[test process]   failed: error %lu after %lu ms", GetLastError(), GetTickCount() - t0);
    }
    if (inet) InternetCloseHandle(inet);
}

static void child_check(void)
{
    HMODULE m = LoadLibrary(L"schannel.dll");
    logline("[check process] LoadLibrary(schannel.dll) gives %s", m == NULL ? "nothing" :
            GetProcAddress(m, L"SchStubMarker") ? "THE STUB - still in place!" : "the ROM copy - restored");
    if (m) FreeLibrary(m);
}

static int run_child(const WCHAR* arg, DWORD waitMs)
{
    PROCESS_INFORMATION pi;
    WCHAR self[MAX_PATH];
    DWORD r;
    GetModuleFileName(NULL, self, MAX_PATH);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcess(self, (LPWSTR)arg, NULL, NULL, FALSE, 0, NULL, NULL, NULL, &pi)) {
        logline("couldn't start the %s process (%lu)", a8(arg), GetLastError());
        return 0;
    }
    r = WaitForSingleObject(pi.hProcess, waitMs);
    if (r == WAIT_TIMEOUT) { logline("the %s process didn't finish in %lu s - ending it", a8(arg), waitMs / 1000); TerminateProcess(pi.hProcess, 1); }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return r == WAIT_OBJECT_0;
}

/* ---- main ---------------------------------------------------------------------- */

static void set_log_path_for_stub(void)
{
    HKEY k;
    DWORD disp;
    if (RegCreateKeyEx(HKEY_LOCAL_MACHINE, L"Software\\CeTls\\Shadow", 0, NULL, 0, 0, NULL, &k, &disp) == ERROR_SUCCESS) {
        RegSetValueEx(k, L"Log", 0, REG_SZ, (const BYTE*)g_log, (DWORD)((wcslen(g_log) + 1) * sizeof(WCHAR)));
        RegCloseKey(k);
    }
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPWSTR cmdLine, int show)
{
    WCHAR msg[700], *slash;
    DWORD a;
    (void)inst; (void)prev; (void)show;

    GetModuleFileName(NULL, g_dir, MAX_PATH);
    slash = wcsrchr(g_dir, L'\\');
    if (slash) *slash = 0;
    _snwprintf(g_log, MAX_PATH - 1, L"%s\\SchShadow.log", g_dir);
    _snwprintf(g_stub, MAX_PATH - 1, L"%s\\schstub.dll", g_dir);
    g_log[MAX_PATH - 1] = g_stub[MAX_PATH - 1] = 0;
    g_mutex = CreateMutex(NULL, FALSE, L"CeTlsShadow.Log");

    if (cmdLine && _wcsnicmp(cmdLine, L"/test", 5) == 0) { child_test(); return 0; }
    if (cmdLine && _wcsnicmp(cmdLine, L"/check", 6) == 0) { child_check(); return 0; }

    /* Left over from an interrupted run? Put the ROM copy back first. */
    if (shadow_present()) {
        logline("found a stand-in schannel.dll left from an earlier run");
        remove_shadow("cleaning up an earlier run");
        if (shadow_present()) {
            MessageBox(NULL, L"A stand-in \\Windows\\schannel.dll is still in place and couldn't be removed. "
                       L"Delete it in File Explorer (\\Windows\\schannel.dll), or do a clean boot.", TITLE, MB_OK | MB_ICONERROR);
            return 1;
        }
    }

    if (MessageBox(NULL,
            L"SchShadow tests whether a stand-in for the device's TLS library (schannel.dll) is used, "
            L"and logs what Internet Explorer's HTTPS code asks of it.\r\n\r\n"
            L"For about a minute, HTTPS in Internet Explorer and WinINet apps will fail. "
            L"Then the original is put back automatically.\r\n\r\nConnect to Wi-Fi and close Internet Explorer first.\r\n\r\nStart?",
            TITLE, MB_OKCANCEL | MB_ICONQUESTION | MB_SETFOREGROUND) != IDOK) return 0;

    DeleteFile(g_log);
    set_log_path_for_stub();
    logline("SchShadow %s", VERSION);
    SetCursor(LoadCursor(NULL, IDC_WAIT));

    a = attrs(SHADOW);
    logline("%s attributes 0x%08lx%s", a8(SHADOW), a, (a != 0xFFFFFFFF && (a & FILE_ATTRIBUTE_INROM)) ? " (in ROM)" : "");
    if (attrs(g_stub) == 0xFFFFFFFF) {
        logline("schstub.dll is missing next to SchShadow.exe");
        MessageBox(NULL, L"schstub.dll is missing (it must be next to SchShadow.exe).", TITLE, MB_OK | MB_ICONERROR);
        return 1;
    }

    map_rom_exports();

    if (!CopyFile(g_stub, SHADOW, FALSE)) {
        logline("copying the stub to %s FAILED (error %lu) - this device won't let a file stand in for a ROM file this way",
                a8(SHADOW), GetLastError());
    } else {
        logline("copied the stub to %s; attributes now 0x%08lx", a8(SHADOW), attrs(SHADOW));
        run_child(L"/test", 120000);
        remove_shadow("test finished");
        run_child(L"/check", 30000);
    }
    SetCursor(NULL);
    logline("done");

    _snwprintf(msg, 699, L"Done%s.\r\n\r\nThe log is:\r\n%s",
               shadow_present() ? L", BUT the stand-in is still in place - delete \\Windows\\schannel.dll" : L"; the original schannel.dll is back",
               g_log);
    msg[699] = 0;
    MessageBox(NULL, msg, TITLE, MB_OK | (shadow_present() ? MB_ICONERROR : MB_ICONINFORMATION) | MB_SETFOREGROUND);
    return 0;
}
