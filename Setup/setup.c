/* setup.c - CeTls.exe: installs, tests and removes the CeTls schannel.dll.
 *
 * Copyright (C) 2026 the CeTls authors. GPLv3 (see LICENSE).
 *
 * Install copies cetls.dll (next to this exe) to \Windows\schannel.dll, where a
 * RAM file stands in for the ROM SChannel. Uninstall deletes that copy, which
 * brings the ROM one back; so does a clean boot.
 *
 *   CeTls.exe                  interactive: install, test or uninstall
 *   CeTls.exe /refresh /quiet  after an App Store update: update the installed copy
 *   CeTls.exe /install /quiet  install without asking or testing (Tune-up's switch);
 *                              exit code 0 if installed, 1 if not
 *   CeTls.exe /uninstall /quiet  App Store's uninstall hook
 *   CeTls.exe /test            (internal) the WinINet test, in a fresh process
 *   CeTls.exe /finish          (internal) at startup: finish an uninstall that
 *                              couldn't delete a DLL in use
 *
 * Log: CeTls.log next to the exe (the DLL logs its connections there too).
 */
#include <winsock2.h>
#include <windows.h>
#include <wininet.h>
#define SECURITY_WIN32
#include <wincrypt.h>
#include <sspi.h>
#include <schnlsp.h>
#include <stdio.h>
#include <string.h>

#define VERSION "1.2.2"
#define TITLE L"CeTls"
#define TARGET L"\\Windows\\schannel.dll"
#define CLEANUP_EXE L"\\Windows\\CeTlsCleanup.exe"
#define CLEANUP_LNK L"\\Windows\\StartUp\\CeTlsCleanup.lnk"
#define REGKEY L"Software\\CeTls"

#ifndef FILE_ATTRIBUTE_INROM
#define FILE_ATTRIBUTE_INROM 0x00000040
#endif

static WCHAR g_dir[MAX_PATH], g_log[MAX_PATH], g_dll[MAX_PATH], g_self[MAX_PATH];
static int g_quiet;
int roots_missing(void);      /* roots.c */
int roots_add(void);
int roots_remove(void);

/* ---- log (same file and mutex as the DLL) --------------------------------------- */

void logline(const char* fmt, ...)
{
    char line[600];
    int n, m;
    va_list ap;
    SYSTEMTIME t;
    HANDLE f, mx;
    DWORD w;
    GetLocalTime(&t);
    n = _snprintf(line, sizeof(line) - 3, "%04d-%02d-%02d %02d:%02d:%02d %-12s ", t.wYear, t.wMonth, t.wDay,
                  t.wHour, t.wMinute, t.wSecond, "CeTls.exe");
    if (n < 0) n = 0;
    va_start(ap, fmt);
    m = _vsnprintf(line + n, sizeof(line) - 3 - n, fmt, ap);
    va_end(ap);
    n = m < 0 ? (int)sizeof(line) - 3 : n + m;
    line[n++] = '\r';
    line[n++] = '\n';
    mx = CreateMutex(NULL, FALSE, L"CeTls.Log");
    if (mx) WaitForSingleObject(mx, 2000);
    f = CreateFile(g_log, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        SetFilePointer(f, 0, NULL, FILE_END);
        WriteFile(f, line, n, &w, NULL);
        CloseHandle(f);
    }
    if (mx) { ReleaseMutex(mx); CloseHandle(mx); }
}

static const char* a8(const WCHAR* w)
{
    static char b[4][300];
    static int k = 0;
    char* o = b[k];
    k = (k + 1) & 3;
    if (w == NULL) return "(null)";
    WideCharToMultiByte(CP_ACP, 0, w, -1, o, 300, NULL, NULL);
    return o;
}

static int say(const WCHAR* text, UINT flags)
{
    if (g_quiet) return IDOK;
    return MessageBox(NULL, text, TITLE, flags | MB_SETFOREGROUND);
}

/* ---- registry ------------------------------------------------------------------- */

static void reg_set_str(const WCHAR* name, const WCHAR* v)
{
    HKEY k;
    DWORD disp;
    if (RegCreateKeyEx(HKEY_LOCAL_MACHINE, REGKEY, 0, NULL, 0, 0, NULL, &k, &disp) == ERROR_SUCCESS) {
        RegSetValueEx(k, name, 0, REG_SZ, (const BYTE*)v, (DWORD)((wcslen(v) + 1) * sizeof(WCHAR)));
        RegCloseKey(k);
    }
}

static void reg_set_dword(const WCHAR* name, DWORD v)
{
    HKEY k;
    DWORD disp;
    if (RegCreateKeyEx(HKEY_LOCAL_MACHINE, REGKEY, 0, NULL, 0, 0, NULL, &k, &disp) == ERROR_SUCCESS) {
        RegSetValueEx(k, name, 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
        RegCloseKey(k);
    }
}

static DWORD reg_get_dword(const WCHAR* name)
{
    HKEY k;
    DWORD v = 0, type, len = sizeof(v);
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, REGKEY, 0, 0, &k) == ERROR_SUCCESS) {
        if (RegQueryValueEx(k, name, NULL, &type, (BYTE*)&v, &len) != ERROR_SUCCESS || type != REG_DWORD) v = 0;
        RegCloseKey(k);
    }
    return v;
}

/* ---- files ---------------------------------------------------------------------- */

static DWORD attrs(const WCHAR* p) { return GetFileAttributes(p); }

/* 1 if the two files have the same bytes. */
static int same_file(const WCHAR* a, const WCHAR* b)
{
    HANDLE fa, fb;
    static BYTE ba[4096], bb[4096];
    DWORD ra, rb;
    int same = 0;
    fa = CreateFile(a, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    fb = CreateFile(b, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (fa != INVALID_HANDLE_VALUE && fb != INVALID_HANDLE_VALUE && GetFileSize(fa, NULL) == GetFileSize(fb, NULL)) {
        same = 1;
        for (;;) {
            if (!ReadFile(fa, ba, sizeof(ba), &ra, NULL) || !ReadFile(fb, bb, sizeof(bb), &rb, NULL) || ra != rb) { same = 0; break; }
            if (ra == 0) break;
            if (memcmp(ba, bb, ra) != 0) { same = 0; break; }
        }
    }
    if (fa != INVALID_HANDLE_VALUE) CloseHandle(fa);
    if (fb != INVALID_HANDLE_VALUE) CloseHandle(fb);
    return same;
}

enum { ST_ROM, ST_OURS_CURRENT, ST_OURS_OLDER, ST_OTHER, ST_MISSING };

static int state(void)
{
    DWORD a = attrs(TARGET);
    if (a == 0xFFFFFFFF) return ST_MISSING;
    if (a & FILE_ATTRIBUTE_INROM) return ST_ROM;
    if (same_file(TARGET, g_dll)) return ST_OURS_CURRENT;
    return reg_get_dword(L"Installed") ? ST_OURS_OLDER : ST_OTHER;
}

/* The DLL next to us loads, exports the right things, and gives its version. */
static DWORD dll_version(const WCHAR* path)
{
    typedef DWORD (WINAPI *VerFn)(void);
    HMODULE m = LoadLibrary(path);
    DWORD v = 0;
    if (m == NULL) { logline("%s doesn't load (error %lu)", a8(path), GetLastError()); return 0; }
    if (GetProcAddress(m, L"InitSecurityInterfaceA") && GetProcAddress(m, L"CeTlsVersion"))
        v = ((VerFn)GetProcAddress(m, L"CeTlsVersion"))();
    else
        logline("%s isn't the CeTls DLL", a8(path));
    FreeLibrary(m);
    return v;
}

/* ---- the test (fresh process) ------------------------------------------------------ */

#ifndef INTERNET_OPTION_SECURITY_CERTIFICATE_STRUCT
#define INTERNET_OPTION_SECURITY_CERTIFICATE_STRUCT 32
#endif

/* CE's WinINet fills INTERNET_CERTIFICATE_INFO with ANSI strings. */
static const char* cistr(const void* p)
{
    static char b[4][200];
    static int k = 0;
    const char* c = (const char*)p;
    char* o = b[k];
    int i, n = 0;
    k = (k + 1) & 3;
    if (p == NULL) return "?";
    if (c[0] != 0 && c[1] != 0) {
        for (i = 0; c[i] && n < 196; i++) {
            if (c[i] == '\r') continue;
            if (c[i] == '\n') { o[n++] = ';'; o[n++] = ' '; continue; }
            o[n++] = c[i];
        }
    } else {
        const WCHAR* w = (const WCHAR*)p;
        for (i = 0; w[i] && n < 196; i++) {
            if (w[i] == L'\r') continue;
            if (w[i] == L'\n') { o[n++] = ';'; o[n++] = ' '; continue; }
            o[n++] = w[i] < 128 ? (char)w[i] : '?';
        }
    }
    o[n] = 0;
    return n ? o : "?";
}

static const struct { const WCHAR* host; const WCHAR* path; const char* why; } SITES[] = {
    { L"www.howsmyssl.com", L"/a/check", "reports the TLS version used" },
    { L"api.github.com", L"/zen", "needs TLS 1.2 and a current root (Sectigo R46)" },
    { L"raw.githubusercontent.com", L"/oseart55/MC55A-Apps/HEAD/README.md", "needs TLS 1.2" },
    { L"www.google.com", L"/", "" },
    { L"en.wikipedia.org", L"/wiki/Main_Page", "ECDSA certificate only, which CeTls doesn't support yet" },
    { NULL, NULL, NULL }
};

/* One request; extra = WinINet security flags to add. Returns 0 or the error; *preq keeps the request open. */
static DWORD send_site(HINTERNET inet, int i, DWORD extra, HINTERNET* pcon, HINTERNET* preq)
{
    HINTERNET con, req;
    *pcon = *preq = NULL;
    con = InternetConnect(inet, SITES[i].host, INTERNET_DEFAULT_HTTPS_PORT, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    if (con == NULL) return GetLastError();
    req = HttpOpenRequest(con, L"GET", SITES[i].path, NULL, NULL, NULL,
                          INTERNET_FLAG_SECURE | INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
    *pcon = con;
    if (req == NULL) return GetLastError();
    *preq = req;
    if (extra) {
        DWORD flags = 0, len = sizeof(flags);
        InternetQueryOption(req, INTERNET_OPTION_SECURITY_FLAGS, &flags, &len);
        flags |= extra;
        InternetSetOption(req, INTERNET_OPTION_SECURITY_FLAGS, &flags, sizeof(flags));
    }
    return HttpSendRequest(req, NULL, 0, NULL, 0) ? 0 : GetLastError();
}

static void close_site(HINTERNET con, HINTERNET req)
{
    if (req) InternetCloseHandle(req);
    if (con) InternetCloseHandle(con);
}

static int is_cert_error(DWORD e)
{
    return e == 12055 || e == 12045 || e == 12057 || e == 12037 || e == 12038 || e == 12169 || e == 12179;
}

/* Which of WinINet's certificate checks failed. */
static void diagnose(HINTERNET req)
{
    static const struct { DWORD bit; const char* name; } ERRS[] = {
        { 0x00800000, "revocation check failed" }, { 0x01000000, "unknown CA" },
        { 0x02000000, "name doesn't match" }, { 0x04000000, "date invalid" }, { 0, NULL } };
    DWORD flags = 0, len = sizeof(flags);
    char why[200];
    int k, n = 0;
    why[0] = 0;
    if (InternetQueryOption(req, INTERNET_OPTION_SECURITY_FLAGS, &flags, &len))
        for (k = 0; ERRS[k].name; k++)
            if (flags & ERRS[k].bit) n += _snprintf(why + n, sizeof(why) - n - 1, "%s%s", n ? ", " : "", ERRS[k].name);
    why[sizeof(why) - 1] = 0;
    logline("[test]   WinINet security flags 0x%08lx: %s", flags, n ? why : "no error bits");
}

static int child_test(void)
{
    HINTERNET inet;
    HMODULE m;
    DWORD timeout = 30000;
    int i, ok = 0;
    typedef DWORD (WINAPI *VerFn)(void);

    m = LoadLibrary(L"schannel.dll");
    if (m && GetProcAddress(m, L"CeTlsVersion")) {
        DWORD v = ((VerFn)GetProcAddress(m, L"CeTlsVersion"))();
        logline("[test] schannel.dll in use: CeTls %lu.%lu.%lu", v >> 16, (v >> 8) & 0xff, v & 0xff);
    } else
        logline("[test] schannel.dll in use: the ROM one - another program still has it loaded; soft-reset and test again");
    if (m) FreeLibrary(m);

    inet = InternetOpen(L"CeTls test", INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
    if (inet == NULL) { logline("[test] InternetOpen failed (%lu)", GetLastError()); return 0; }
    InternetSetOption(inet, INTERNET_OPTION_CONNECT_TIMEOUT, &timeout, sizeof(timeout));
    InternetSetOption(inet, INTERNET_OPTION_RECEIVE_TIMEOUT, &timeout, sizeof(timeout));
    for (i = 0; SITES[i].host; i++) {
        DWORD t0 = GetTickCount(), e;
        HINTERNET con, req;
        e = send_site(inet, i, 0, &con, &req);
        if (e == 0) {
            DWORD status = 0, len = sizeof(status), got = 0, r;
            static char body[4096];
            HttpQueryInfo(req, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &status, &len, NULL);
            while (got < sizeof(body) - 1 && InternetReadFile(req, body + got, sizeof(body) - 1 - got, &r) && r) got += r;
            body[got] = 0;
            logline("[test] https://%s%s: OK, HTTP %lu, %lu bytes read (%lu ms)", a8(SITES[i].host), a8(SITES[i].path),
                    status, got, GetTickCount() - t0);
            if (i == 0) {
                char* v = strstr(body, "\"tls_version\":\"");
                char* rt = strstr(body, "\"rating\":\"");
                if (v) { char* end = strchr(v + 15, '"'); if (end) *end = 0; logline("[test]   howsmyssl says: %s", v + 15); if (end) *end = '"'; }
                if (rt) { char* end = strchr(rt + 10, '"'); if (end) *end = 0; logline("[test]   rating: %s", rt + 10); }
            }
            ok++;
        } else
            logline("[test] https://%s%s: FAILED, error %lu (%lu ms)%s%s", a8(SITES[i].host), a8(SITES[i].path), e,
                    GetTickCount() - t0, SITES[i].why[0] ? " - " : "", SITES[i].why);
        if (req) {
            INTERNET_CERTIFICATE_INFO ci;
            DWORD len = sizeof(ci);
            memset(&ci, 0, sizeof(ci));
            if (InternetQueryOption(req, INTERNET_OPTION_SECURITY_CERTIFICATE_STRUCT, &ci, &len) && (ci.lpszSubjectInfo || ci.dwKeySize)) {
                logline("[test]   certificate: %s; issuer %s", cistr(ci.lpszSubjectInfo), cistr(ci.lpszIssuerInfo));
                if (ci.lpszSubjectInfo) LocalFree(ci.lpszSubjectInfo);
                if (ci.lpszIssuerInfo) LocalFree(ci.lpszIssuerInfo);
                if (ci.lpszProtocolName) LocalFree(ci.lpszProtocolName);
                if (ci.lpszSignatureAlgName) LocalFree(ci.lpszSignatureAlgName);
                if (ci.lpszEncryptionAlgName) LocalFree(ci.lpszEncryptionAlgName);
            }
            if (is_cert_error(e)) diagnose(req);
        }
        close_site(con, req);
    }
    InternetCloseHandle(inet);
    logline("[test] %d of %d sites worked", ok, i);
    return ok;
}

/* Root certificates: adds the current ones the device lacks, once the user has
 * agreed to it (HKLM\Software\CeTls "Roots" = 1). Quiet runs never ask. */
static void offer_roots(void)
{
    WCHAR msg[700];
    int n = roots_missing();
    if (n <= 0) return;
    if (reg_get_dword(L"Roots") == 1) { roots_add(); return; }
    if (g_quiet) return;
    _snwprintf(msg, 699,
        L"This device is missing %d of the current root certificates (the authorities that vouch for websites; "
        L"Mozilla's list). Sites that rely on them, such as api.github.com, fail the certificate check.\r\n\r\n"
        L"Add them? Uninstalling CeTls removes exactly these again.", n);
    msg[699] = 0;
    if (say(msg, MB_YESNO | MB_ICONQUESTION) != IDYES) { logline("roots: %d missing; not added (declined)", n); return; }
    reg_set_dword(L"Roots", 1);
    roots_add();
}

/* Runs the test in a fresh process (so it loads the new schannel.dll). Returns sites that worked. */
static int run_test(void)
{
    PROCESS_INFORMATION pi;
    DWORD code = 0;
    offer_roots();
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcess(g_self, L"/test", NULL, NULL, FALSE, 0, NULL, NULL, NULL, &pi)) {
        logline("couldn't start the test (%lu)", GetLastError());
        return -1;
    }
    if (WaitForSingleObject(pi.hProcess, 240000) == WAIT_TIMEOUT) {
        logline("the test didn't finish in 4 minutes - ending it");
        TerminateProcess(pi.hProcess, 0);
    }
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

/* ---- install / uninstall ------------------------------------------------------------ */

static void forget_cleanup(void)
{
    DeleteFile(CLEANUP_LNK);
    DeleteFile(CLEANUP_EXE);          /* fails harmlessly while it runs */
}

static int install(void)
{
    DWORD v = dll_version(g_dll);
    int st = state();
    WCHAR msg[600];
    if (v == 0) {
        say(L"cetls.dll is missing or damaged. Reinstall CeTls in App Store.", MB_OK | MB_ICONERROR);
        return 0;
    }
    if (st == ST_OTHER) {
        if (g_quiet) { logline("install: a schannel.dll CeTls didn't make is in \\Windows; left alone"); return 0; }
        if (say(L"\\Windows\\schannel.dll is a file CeTls didn't put there (perhaps left over from a test). Replace it?",
                MB_YESNO | MB_ICONQUESTION) != IDYES) return 0;
    }
    forget_cleanup();
    reg_set_str(L"Log", g_log);
    if (!CopyFile(g_dll, TARGET, FALSE)) {
        DWORD e = GetLastError();
        logline("install: copying to %s failed (%lu)", a8(TARGET), e);
        _snwprintf(msg, 599, L"Couldn't copy cetls.dll to \\Windows (error %lu).%s", e,
                   st == ST_OURS_OLDER ? L"\r\n\r\nThe old version is in use: soft-reset, then open CeTls again." : L"");
        say(msg, MB_OK | MB_ICONERROR);
        return 0;
    }
    reg_set_dword(L"Installed", 1);
    reg_set_dword(L"InstalledVersion", v);
    logline("installed CeTls %lu.%lu.%lu as %s", v >> 16, (v >> 8) & 0xff, v & 0xff, a8(TARGET));
    return 1;
}

static int make_cleanup_at_startup(void)
{
    char target[MAX_PATH + 20], lnk[MAX_PATH + 40];
    HANDLE f;
    DWORD w;
    int n;
    if (!CopyFile(g_self, CLEANUP_EXE, FALSE)) return 0;
    /* A CE shortcut is "<length of what follows>#<command line>". */
    _snprintf(target, sizeof(target), "\"%s\" /finish", a8(CLEANUP_EXE));
    target[sizeof(target) - 1] = 0;
    n = _snprintf(lnk, sizeof(lnk), "%d#%s", (int)strlen(target), target);
    f = CreateFile(CLEANUP_LNK, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    WriteFile(f, lnk, n, &w, NULL);
    CloseHandle(f);
    return 1;
}

static int uninstall_dll(void);

/* 1 removed, 2 removed at the next soft reset, 0 failed. Takes out the roots CeTls added too. */
static int uninstall(void)
{
    int u = uninstall_dll();
    if (u) { roots_remove(); reg_set_dword(L"Roots", 0); }
    return u;
}

static int uninstall_dll(void)
{
    int st = state();
    if (st == ST_ROM || st == ST_MISSING) {
        reg_set_dword(L"Installed", 0);
        logline("uninstall: nothing to remove (the ROM schannel.dll is in use)");
        return 1;
    }
    if (st == ST_OTHER && !reg_get_dword(L"Installed")) {
        logline("uninstall: \\Windows\\schannel.dll isn't CeTls's; left alone");
        return 1;
    }
    if (DeleteFile(TARGET)) {
        reg_set_dword(L"Installed", 0);
        logline("uninstalled: removed %s; the ROM SChannel is back", a8(TARGET));
        return 1;
    }
    logline("uninstall: %s is in use (%lu)", a8(TARGET), GetLastError());
    if (make_cleanup_at_startup()) {
        reg_set_dword(L"Installed", 0);
        logline("uninstall: it will be removed at the next soft reset");
        return 2;
    }
    return 0;
}

static int finish(void)
{
    int i;
    for (i = 0; i < 12; i++) {               /* up to a minute, in case something loads it early */
        if ((attrs(TARGET) & FILE_ATTRIBUTE_INROM) || DeleteFile(TARGET)) break;
        Sleep(5000);
    }
    DeleteFile(CLEANUP_LNK);
    if (!(attrs(TARGET) & FILE_ATTRIBUTE_INROM))
        MessageBox(NULL, L"CeTls couldn't remove \\Windows\\schannel.dll. Delete it in File Explorer, or do a clean boot.",
                   TITLE, MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
    return 0;
}

static void report_test(int ok, int asked_keep)
{
    WCHAR msg[700];
    if (ok < 0) { say(L"Couldn't run the test.", MB_OK | MB_ICONERROR); return; }
    _snwprintf(msg, 699, L"%d of 5 test sites worked through CeTls.\r\n\r\nDetails are in %s.%s", ok, g_log,
               asked_keep ? L"\r\n\r\nKeep CeTls installed? (No puts the original back, and removes the root certificates it added.)" : L"");
    msg[699] = 0;
    if (!asked_keep) { say(msg, MB_OK | MB_ICONINFORMATION); return; }
    if (say(msg, MB_YESNO | (ok > 0 ? MB_ICONQUESTION : MB_ICONEXCLAMATION) | (ok > 0 ? MB_DEFBUTTON1 : MB_DEFBUTTON2)) == IDNO) {
        int u = uninstall();
        say(u == 1 ? L"Removed. The original schannel.dll is back." :
            u == 2 ? L"It's in use, so it will be removed at the next soft reset." :
                     L"Couldn't remove it. Delete \\Windows\\schannel.dll in File Explorer, or do a clean boot.",
            MB_OK | MB_ICONINFORMATION);
    }
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPWSTR cmd, int show)
{
    WCHAR* slash;
    WCHAR msg[700];
    int st;
    DWORD v;
    (void)inst; (void)prev; (void)show;

    GetModuleFileName(NULL, g_self, MAX_PATH);
    wcscpy(g_dir, g_self);
    slash = wcsrchr(g_dir, L'\\');
    if (slash) *slash = 0;
    _snwprintf(g_log, MAX_PATH - 1, L"%s\\CeTls.log", g_dir);
    _snwprintf(g_dll, MAX_PATH - 1, L"%s\\cetls.dll", g_dir);
    if (cmd == NULL) cmd = L"";
    g_quiet = wcsstr(cmd, L"/quiet") != NULL;

    if (_wcsnicmp(cmd, L"/test", 5) == 0) return child_test();
    if (_wcsnicmp(cmd, L"/finish", 7) == 0) return finish();
    if (_wcsnicmp(cmd, L"/uninstall", 10) == 0) {
        int u = uninstall();
        say(u == 1 ? L"CeTls is removed; the original schannel.dll is back." :
            u == 2 ? L"CeTls will be removed at the next soft reset." :
                     L"Couldn't remove \\Windows\\schannel.dll. Delete it in File Explorer, or do a clean boot.",
            MB_OK | MB_ICONINFORMATION);
        return 0;
    }
    if (_wcsnicmp(cmd, L"/install", 8) == 0) {
        logline("CeTls %s: install requested", VERSION);
        st = state();
        if (st == ST_OURS_CURRENT) return 0;
        return install() ? 0 : 1;
    }
    if (_wcsnicmp(cmd, L"/refresh", 8) == 0) {
        st = state();
        if (st == ST_OURS_OLDER) {
            logline("refresh: updating the installed copy");
            if (!install())
                logline("refresh: the old copy is in use; soft-reset, then open CeTls to install the new one");
        }
        if (st == ST_OURS_OLDER || st == ST_OURS_CURRENT) offer_roots();   /* quiet: only if agreed before */
        return 0;
    }

    /* interactive */
    logline("CeTls %s", VERSION);
    v = dll_version(g_dll);
    st = state();
    if (st == ST_OURS_CURRENT || st == ST_OURS_OLDER) {
        _snwprintf(msg, 699, L"CeTls is installed%s.\r\n\r\nYes: run the test\r\nNo: uninstall (puts the original back)\r\nCancel: close",
                   st == ST_OURS_OLDER ? L" (an older version: Yes updates it first)" : L"");
        switch (say(msg, MB_YESNOCANCEL | MB_ICONQUESTION)) {
        case IDYES:
            if (st == ST_OURS_OLDER && !install()) return 0;
            SetCursor(LoadCursor(NULL, IDC_WAIT));
            report_test(run_test(), 0);
            SetCursor(NULL);
            break;
        case IDNO: {
            int u = uninstall();
            say(u == 1 ? L"Removed. The original schannel.dll is back." :
                u == 2 ? L"It's in use, so it will be removed at the next soft reset." :
                         L"Couldn't remove it. Delete \\Windows\\schannel.dll in File Explorer, or do a clean boot.",
                MB_OK | MB_ICONINFORMATION);
            break;
        }
        }
        return 0;
    }

    _snwprintf(msg, 699,
        L"Install CeTls %lu.%lu.%lu?\r\n\r\nIt replaces the device's TLS library (schannel.dll) so Internet Explorer and "
        L"other programs get TLS 1.2 and SNI. The original stays in ROM: uninstalling, or a clean boot, puts it back.\r\n\r\n"
        L"Soft-reset first if Internet Explorer has been used, and connect to Wi-Fi for the test.",
        v >> 16, (v >> 8) & 0xff, v & 0xff);
    if (say(msg, MB_OKCANCEL | MB_ICONQUESTION) != IDOK) return 0;
    if (!install()) return 0;
    SetCursor(LoadCursor(NULL, IDC_WAIT));
    st = run_test();
    SetCursor(NULL);
    report_test(st, 1);
    return 0;
}
