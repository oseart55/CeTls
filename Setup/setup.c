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
 *   CeTls.exe /uninstall /quiet  App Store's uninstall hook
 *   CeTls.exe /test            (internal) the WinINet test, in a fresh process
 *   CeTls.exe /romdump         (internal) before installing: drive the ROM SChannel
 *                              to one site and log exactly what it hands back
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

#define VERSION "1.0.10"
#define TITLE L"CeTls"
#define TARGET L"\\Windows\\schannel.dll"
#define CLEANUP_EXE L"\\Windows\\CeTlsCleanup.exe"
#define CLEANUP_LNK L"\\Windows\\StartUp\\CeTlsCleanup.lnk"
#define REGKEY L"Software\\CeTls"

#ifndef FILE_ATTRIBUTE_INROM
#define FILE_ATTRIBUTE_INROM 0x00000040
#endif

WCHAR g_dir[MAX_PATH];
static WCHAR g_log[MAX_PATH], g_dll[MAX_PATH], g_self[MAX_PATH];
static int g_quiet;
int moddump(void);   /* moddump.c */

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
    { L"api.github.com", L"/zen", "needs TLS 1.2 (failed with the ROM TLS)" },
    { L"raw.githubusercontent.com", L"/oseart55/MC55A-Apps/HEAD/README.md", "needs TLS 1.2" },
    { L"www.google.com", L"/", "" },
    { L"en.wikipedia.org", L"/wiki/Main_Page", "" },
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

/* Which of WinINet's certificate checks fails: its error bits, then each check ignored in turn. */
static void diagnose(HINTERNET inet, int i, HINTERNET req)
{
    static const struct { DWORD bit; const char* name; } ERRS[] = {
        { 0x00800000, "revocation check failed" }, { 0x01000000, "unknown CA" },
        { 0x02000000, "name doesn't match" }, { 0x04000000, "date invalid" }, { 0, NULL } };
    static const struct { DWORD flag; const char* name; } IGN[] = {
        { SECURITY_FLAG_IGNORE_UNKNOWN_CA, "unknown CA" }, { SECURITY_FLAG_IGNORE_REVOCATION, "revocation" },
        { SECURITY_FLAG_IGNORE_CERT_DATE_INVALID, "dates" }, { SECURITY_FLAG_IGNORE_CERT_CN_INVALID, "name" },
        { SECURITY_FLAG_IGNORE_WRONG_USAGE, "usage" }, { 0, NULL } };
    DWORD flags = 0, len = sizeof(flags);
    char why[200];
    int k, n = 0;
    why[0] = 0;
    if (InternetQueryOption(req, INTERNET_OPTION_SECURITY_FLAGS, &flags, &len))
        for (k = 0; ERRS[k].name; k++)
            if (flags & ERRS[k].bit) n += _snprintf(why + n, sizeof(why) - n - 1, "%s%s", n ? ", " : "", ERRS[k].name);
    why[sizeof(why) - 1] = 0;
    logline("[test]   WinINet security flags 0x%08lx: %s", flags, n ? why : "no error bits");
    for (k = 0; IGN[k].name; k++) {
        HINTERNET c2, r2;
        DWORD e2 = send_site(inet, i, IGN[k].flag, &c2, &r2);
        if (e2 == 0) logline("[test]   ignoring only the %s check: OK  <-- the failing check", IGN[k].name);
        else logline("[test]   ignoring only the %s check: %s %lu", IGN[k].name,
                     is_cert_error(e2) ? "still a certificate error," : "a different error:", e2);
        close_site(c2, r2);
    }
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
            if (is_cert_error(e)) diagnose(inet, i, req);
        }
        close_site(con, req);
    }
    /* Diagnostics: the first site again with CeTls building the certificate it hands
     * WinINet in other ways, and over TLS 1.0 (what the ROM SChannel negotiates), to
     * find what WinINet's own name check depends on. Registry switches, test only. */
    {
        static const struct { const WCHAR* value; DWORD v; const char* what; } VARIANTS[] = {
            { L"CertMode", 1, "a standalone leaf, no store" },
            { L"CertMode", 2, "a store with only the leaf" },
            { L"CertMode", 3, "closest to the ROM (X509 only, ROM order, hashes set)" },
            { L"ForceTls10", 1, "TLS 1.0" },
            { NULL, 0, NULL } };
        int k;
        for (k = 0; VARIANTS[k].value; k++) {
            HINTERNET con, req;
            DWORD e, flags = 0, len = sizeof(flags);
            reg_set_dword(VARIANTS[k].value, VARIANTS[k].v);
            e = send_site(inet, 0, 0, &con, &req);
            reg_set_dword(VARIANTS[k].value, 0);
            if (req) InternetQueryOption(req, INTERNET_OPTION_SECURITY_FLAGS, &flags, &len);
            logline("[test] variant (%s): %s %lu, WinINet security flags 0x%08lx%s", VARIANTS[k].what,
                    e == 0 ? "OK" : "FAILED, error", e, flags,
                    (flags & 0x02000000) ? " - name doesn't match" : e == 0 || is_cert_error(e) ? " - name OK" : "");
            close_site(con, req);
        }
    }
    InternetCloseHandle(inet);
    logline("[test] %d of %d sites worked", ok, i);
    return ok;
}

/* Runs the test in a fresh process (so it loads the new schannel.dll). Returns sites that worked. */
static int run_test(void)
{
    PROCESS_INFORMATION pi;
    DWORD code = 0;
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

/* ---- ROM dump: what the ROM SChannel hands a caller, to compare with CeTls ---------- */

typedef struct { unsigned long dwVersion; void* fn[26]; } SspiTable;
typedef SECURITY_STATUS (SEC_ENTRY *AchFn)(char*, char*, unsigned long, void*, void*, void*, void*, PCredHandle, PTimeStamp);
typedef SECURITY_STATUS (SEC_ENTRY *IscFn)(PCredHandle, PCtxtHandle, char*, unsigned long, unsigned long, unsigned long,
                                            PSecBufferDesc, unsigned long, PCtxtHandle, PSecBufferDesc, unsigned long*, PTimeStamp);
typedef SECURITY_STATUS (SEC_ENTRY *QcaFn)(PCtxtHandle, unsigned long, void*);
typedef SECURITY_STATUS (SEC_ENTRY *FcbFn)(void*);
typedef SECURITY_STATUS (SEC_ENTRY *DscFn)(PCtxtHandle);
typedef SECURITY_STATUS (SEC_ENTRY *FchFn)(PCredHandle);

static void dump_cert(const char* label, PCCERT_CONTEXT c)
{
    WCHAR name[160];
    DWORD id = 0;
    name[0] = 0;
    CertNameToStr(c->dwCertEncodingType, &c->pCertInfo->Subject, CERT_SIMPLE_NAME_STR, name, 160);
    logline("[rom]   %s: encoding 0x%08lx, %lu bytes, \"%s\"", label, c->dwCertEncodingType, c->cbCertEncoded, a8(name));
    while ((id = CertEnumCertificateContextProperties(c, id)) != 0) {
        DWORD sz = 0;
        BYTE v[64];
        char hex[140];
        int i, n = 0;
        hex[0] = 0;
        CertGetCertificateContextProperty(c, id, NULL, &sz);
        if (sz && sz <= sizeof(v) && CertGetCertificateContextProperty(c, id, v, &sz))
            for (i = 0; i < (int)sz && n < 130; i++) n += _snprintf(hex + n, sizeof(hex) - n, "%02x", v[i]);
        hex[sizeof(hex) - 1] = 0;
        logline("[rom]     property %lu: %lu bytes %s", id, sz, hex);
    }
}

static int romdump(void)
{
    static const char HOST[] = "www.howsmyssl.com";
    HMODULE m;
    SspiTable* t;
    WSADATA wd;
    SOCKET s = INVALID_SOCKET;
    struct hostent* he;
    struct sockaddr_in a;
    CredHandle cred;
    CtxtHandle ctx;
    TimeStamp ts;
    SCHANNEL_CRED sc;
    SecBuffer ib[2], ob[1];
    SecBufferDesc in, out;
    unsigned long attrs;
    SECURITY_STATUS r = SEC_E_OK;
    static char io[32768];
    int n = 0, first = 1, rounds = 0;
    DWORD tmo = 15000;
    typedef void* (SEC_ENTRY *InitFn)(void);
    InitFn init;

    m = LoadLibrary(L"schannel.dll");
    init = m ? (InitFn)GetProcAddress(m, L"InitSecurityInterfaceA") : NULL;
    if (init == NULL || GetProcAddress(m, L"CeTlsVersion")) {
        logline("[rom] skipped: the schannel.dll in use isn't the ROM one");
        return 0;
    }
    moddump();
    t = (SspiTable*)init();
    memset(&sc, 0, sizeof(sc));
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.grbitEnabledProtocols = 0xa0;                 /* what WinINet asks for */
    sc.dwFlags = 0x18;
    r = ((AchFn)t->fn[2])(NULL, "Microsoft Unified Security Protocol Provider", SECPKG_CRED_OUTBOUND, NULL, &sc,
                          NULL, NULL, &cred, &ts);
    if (r != SEC_E_OK) { logline("[rom] AcquireCredentialsHandle: 0x%08lx", r); return 0; }

    WSAStartup(MAKEWORD(2, 2), &wd);
    he = gethostbyname(HOST);
    if (he == NULL) { logline("[rom] can't resolve %s (%d)", HOST, WSAGetLastError()); return 0; }
    s = socket(AF_INET, SOCK_STREAM, 0);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(443);
    memcpy(&a.sin_addr, he->h_addr_list[0], 4);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tmo, sizeof(tmo));
    if (connect(s, (struct sockaddr*)&a, sizeof(a)) != 0) { logline("[rom] can't connect (%d)", WSAGetLastError()); closesocket(s); return 0; }

    for (;;) {
        if (!first && (n == 0 || r == SEC_E_INCOMPLETE_MESSAGE)) {
            int k = recv(s, io + n, sizeof(io) - n, 0);
            if (k <= 0) { logline("[rom] the server closed during the handshake (%d)", WSAGetLastError()); goto done; }
            n += k;
        }
        ib[0].BufferType = SECBUFFER_TOKEN; ib[0].pvBuffer = io; ib[0].cbBuffer = n;
        ib[1].BufferType = SECBUFFER_EMPTY; ib[1].pvBuffer = NULL; ib[1].cbBuffer = 0;
        in.ulVersion = SECBUFFER_VERSION; in.cBuffers = 2; in.pBuffers = ib;
        ob[0].BufferType = SECBUFFER_TOKEN; ob[0].pvBuffer = NULL; ob[0].cbBuffer = 0;
        out.ulVersion = SECBUFFER_VERSION; out.cBuffers = 1; out.pBuffers = ob;
        r = ((IscFn)t->fn[5])(&cred, first ? NULL : &ctx, (char*)HOST, 0x11c, 0, SECURITY_NATIVE_DREP,
                              first ? NULL : &in, 0, &ctx, &out, &attrs, &ts);
        first = 0;
        if (++rounds > 30) { logline("[rom] too many handshake rounds"); goto done; }
        if (r == SEC_E_INCOMPLETE_MESSAGE) continue;
        if (r != SEC_E_OK && r != SEC_I_CONTINUE_NEEDED) { logline("[rom] InitializeSecurityContext: 0x%08lx", r); goto done; }
        if (ob[0].cbBuffer && ob[0].pvBuffer) {
            send(s, (const char*)ob[0].pvBuffer, ob[0].cbBuffer, 0);
            ((FcbFn)t->fn[15])(ob[0].pvBuffer);
        }
        if (ib[1].BufferType == SECBUFFER_EXTRA) { memmove(io, io + n - ib[1].cbBuffer, ib[1].cbBuffer); n = ib[1].cbBuffer; }
        else n = 0;
        if (r == SEC_E_OK) break;
    }
    logline("[rom] handshake with %s done; context attributes 0x%08lx", HOST, attrs);
    {
        PCCERT_CONTEXT cert = NULL;
        SecPkgContext_ConnectionInfo ci;
        SecPkgContext_StreamSizes ss;
        unsigned long probe[] = { 0x00, 0x01, 0x02, 0x03, 0x05, 0x50, 0x51, 0x52, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5b, 0x5c, 0x5d, 0x5e };
        static BYTE junk[512];
        int i;
        r = ((QcaFn)t->fn[10])(&ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, (void*)&cert);
        logline("[rom] QueryContextAttributesA(0x53) -> 0x%08lx", r);
        if (r == SEC_E_OK && cert) {
            PCCERT_CONTEXT x = NULL;
            int k = 0;
            dump_cert("returned certificate", cert);
            while ((x = CertEnumCertificatesInStore(cert->hCertStore, x)) != NULL) {
                char lbl[24];
                _snprintf(lbl, sizeof(lbl), "store [%d]", ++k);
                dump_cert(lbl, x);
            }
            logline("[rom]   its store lists %d certificate(s)", k);
            CertFreeCertificateContext(cert);
        }
        memset(&ci, 0, sizeof(ci));
        r = ((QcaFn)t->fn[10])(&ctx, SECPKG_ATTR_CONNECTION_INFO, &ci);
        logline("[rom] QueryContextAttributesA(0x5a) -> 0x%08lx: protocol 0x%lx, cipher 0x%x %lu-bit, hash 0x%x %lu-bit, exchange 0x%x %lu-bit",
                r, ci.dwProtocol, ci.aiCipher, ci.dwCipherStrength, ci.aiHash, ci.dwHashStrength, ci.aiExch, ci.dwExchStrength);
        memset(&ss, 0, sizeof(ss));
        r = ((QcaFn)t->fn[10])(&ctx, SECPKG_ATTR_STREAM_SIZES, &ss);
        logline("[rom] QueryContextAttributesA(0x4) -> 0x%08lx: header %lu, trailer %lu, max %lu, buffers %lu, block %lu",
                r, ss.cbHeader, ss.cbTrailer, ss.cbMaximumMessage, ss.cBuffers, ss.cbBlockSize);
        for (i = 0; i < (int)(sizeof(probe) / sizeof(probe[0])); i++) {
            memset(junk, 0, sizeof(junk));
            r = ((QcaFn)t->fn[10])(&ctx, probe[i], junk);
            logline("[rom] QueryContextAttributesA(0x%lx) -> 0x%08lx", probe[i], r);
        }
    }
    ((DscFn)t->fn[8])(&ctx);
done:
    ((FchFn)t->fn[3])(&cred);
    if (s != INVALID_SOCKET) closesocket(s);
    return 0;
}

static void run_romdump(void)
{
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcess(g_self, L"/romdump", NULL, NULL, FALSE, 0, NULL, NULL, NULL, &pi)) return;
    if (WaitForSingleObject(pi.hProcess, 300000) == WAIT_TIMEOUT) {
        logline("[rom] didn't finish in five minutes - ending it");
        TerminateProcess(pi.hProcess, 0);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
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
    if (st == ST_ROM) run_romdump();             /* diagnostics: the ROM's answers, to compare */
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

/* 1 removed, 2 removed at the next soft reset, 0 failed */
static int uninstall(void)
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
               asked_keep ? L"\r\n\r\nKeep CeTls installed? (No puts the original back.)" : L"");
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
    if (_wcsnicmp(cmd, L"/romdump", 8) == 0) return romdump();
    if (_wcsnicmp(cmd, L"/uninstall", 10) == 0) {
        int u = uninstall();
        say(u == 1 ? L"CeTls is removed; the original schannel.dll is back." :
            u == 2 ? L"CeTls will be removed at the next soft reset." :
                     L"Couldn't remove \\Windows\\schannel.dll. Delete it in File Explorer, or do a clean boot.",
            MB_OK | MB_ICONINFORMATION);
        return 0;
    }
    if (_wcsnicmp(cmd, L"/refresh", 8) == 0) {
        st = state();
        if (st == ST_OURS_OLDER) {
            logline("refresh: updating the installed copy");
            if (!install())
                logline("refresh: the old copy is in use; soft-reset, then open CeTls to install the new one");
        }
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
