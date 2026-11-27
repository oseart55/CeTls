/* roottest.c - RootTest: can the device's own certificate check use a modern root?
 *
 * Copyright (C) 2026 the CeTls authors. GPLv3 (see LICENSE).
 *
 * WinINet asks SChannel for manual certificate validation, so it checks server
 * certificates itself, against the system ROOT store. This tests whether adding
 * a modern root is enough for that check:
 *
 *   1. Can crypt32 verify a SHA-256 RSA signature? (ISRG Root X1's own one.)
 *   2. WinINet to a TLS 1.0 server with a Let's Encrypt certificate, before.
 *   3. Add ISRG Root X1 (Let's Encrypt) to the LOCAL_MACHINE ROOT store.
 *   4. The same request again, in a fresh process.
 *
 * The root is left in place (it's a real, current root; Mozilla, Microsoft and
 * Apple all trust it). "RootTest.exe /remove" takes it out again, if RootTest
 * added it. Log: RootTest.log next to the exe.
 */
#include <windows.h>
#include <wincrypt.h>
#include <wininet.h>
#include <stdio.h>
#include <string.h>
#include "isrgx1.h"

#define VERSION "1.2"
#define TITLE L"RootTest"
#define REGKEY L"Software\\CeTls\\Roots"

#ifndef PROV_RSA_AES
#define PROV_RSA_AES 24
#endif
#ifndef CALG_SHA_256
#define CALG_SHA_256 0x0000800c
#endif

static WCHAR g_log[MAX_PATH];
static HANDLE g_mutex;

static void logline(const char* fmt, ...)
{
    char line[600];
    int n, m;
    va_list ap;
    SYSTEMTIME t;
    HANDLE f;
    DWORD w;
    GetLocalTime(&t);
    n = _snprintf(line, sizeof(line) - 3, "%02d:%02d:%02d ", t.wHour, t.wMinute, t.wSecond);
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
        FlushFileBuffers(f);
        CloseHandle(f);
    }
    if (g_mutex) ReleaseMutex(g_mutex);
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

/* ---- the store --------------------------------------------------------------- */

static HCERTSTORE open_root(void)
{
    return CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, L"ROOT");
}

/* The store's copy of ISRG Root X1, or NULL. */
static PCCERT_CONTEXT find_isrg(HCERTSTORE st)
{
    PCCERT_CONTEXT c = NULL;
    while ((c = CertEnumCertificatesInStore(st, c)) != NULL)
        if (c->cbCertEncoded == sizeof(ISRG_X1) && memcmp(c->pbCertEncoded, ISRG_X1, sizeof(ISRG_X1)) == 0)
            return c;
    return NULL;
}

static void set_added(DWORD v)
{
    HKEY k;
    DWORD disp;
    if (RegCreateKeyEx(HKEY_LOCAL_MACHINE, REGKEY, 0, NULL, 0, 0, NULL, &k, &disp) == ERROR_SUCCESS) {
        RegSetValueEx(k, L"AddedIsrgX1", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
        RegCloseKey(k);
    }
}

static DWORD get_added(void)
{
    HKEY k;
    DWORD v = 0, type, len = sizeof(v);
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, REGKEY, 0, 0, &k) == ERROR_SUCCESS) {
        if (RegQueryValueEx(k, L"AddedIsrgX1", NULL, &type, (BYTE*)&v, &len) != ERROR_SUCCESS || type != REG_DWORD) v = 0;
        RegCloseKey(k);
    }
    return v;
}

/* ---- 1. SHA-256 in crypt32 ------------------------------------------------------ */

typedef BOOL (WINAPI *VerifySigFn)(HCRYPTPROV, DWORD, const BYTE*, DWORD, PCERT_PUBLIC_KEY_INFO);

static void check_sha256(void)
{
    HCRYPTPROV prov = 0;
    HCRYPTHASH h = 0;
    HMODULE crypt32 = LoadLibrary(L"crypt32.dll");
    VerifySigFn verify = crypt32 ? (VerifySigFn)GetProcAddress(crypt32, L"CryptVerifyCertificateSignature") : NULL;
    PCCERT_CONTEXT c;

    if (CryptAcquireContext(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        logline("PROV_RSA_AES provider: yes");
        if (CryptCreateHash(prov, CALG_SHA_256, 0, 0, &h)) { logline("SHA-256 hashing: yes"); CryptDestroyHash(h); }
        else logline("SHA-256 hashing: NO (error 0x%08lx)", GetLastError());
        CryptReleaseContext(prov, 0);
    } else
        logline("PROV_RSA_AES provider: NO (error 0x%08lx) - SHA-256 probably unsupported", GetLastError());

    logline("CertGetCertificateChain exported: %s",
            crypt32 && GetProcAddress(crypt32, L"CertGetCertificateChain") ? "yes" : "no");
    c = CertCreateCertificateContext(X509_ASN_ENCODING, ISRG_X1, sizeof(ISRG_X1));
    if (c == NULL) logline("crypt32 couldn't parse ISRG Root X1 (error 0x%08lx)", GetLastError());
    else {
        logline("crypt32 parsed ISRG Root X1 (sha256WithRSA, 4096-bit key)");
        if (verify == NULL) logline("CryptVerifyCertificateSignature: not exported");
        else if (verify(0, X509_ASN_ENCODING, ISRG_X1, sizeof(ISRG_X1), &c->pCertInfo->SubjectPublicKeyInfo))
            logline("its SHA-256 signature VERIFIES - crypt32 can check modern certificates");
        else logline("its SHA-256 signature does NOT verify (error 0x%08lx) - crypt32 can't check modern certificates",
                     GetLastError());
        CertFreeCertificateContext(c);
    }
    if (crypt32) FreeLibrary(crypt32);
}

/* ---- 2/4. WinINet, in a fresh process ---------------------------------------- */

static const char* inet_error(DWORD e);

/* host, port, path */
static const struct { const WCHAR* host; INTERNET_PORT port; const WCHAR* path; } SITES[] = {
    { L"www.howsmyssl.com", 443, L"/a/check" },  /* worked with the ROM TLS before: what does a trusted one look like? */
    { L"tls-v1-0.badssl.com", 1010, L"/" },     /* TLS 1.0 only; its certificate expired in 2018 */
    { L"tls-v1-1.badssl.com", 1011, L"/" },     /* TLS 1.1 only: expected to fail (no TLS 1.1 in ROM) */
    { NULL, 0, NULL }
};

#ifndef INTERNET_OPTION_SECURITY_CERTIFICATE_STRUCT
#define INTERNET_OPTION_SECURITY_CERTIFICATE_STRUCT 32
#endif
static const struct { DWORD flag; const char* name; } IGNORES[] = {
    { SECURITY_FLAG_IGNORE_UNKNOWN_CA, "unknown CA (the chain doesn't reach a trusted root)" },
    { SECURITY_FLAG_IGNORE_REVOCATION, "revocation check" },
    { SECURITY_FLAG_IGNORE_CERT_DATE_INVALID, "certificate dates" },
    { SECURITY_FLAG_IGNORE_CERT_CN_INVALID, "certificate name" },
    { SECURITY_FLAG_IGNORE_WRONG_USAGE, "certificate usage" },
    { 0, NULL }
};

static void log_ft(const char* what, FILETIME ft)
{
    SYSTEMTIME st;
    if (FileTimeToSystemTime(&ft, &st))
        logline("      %s %04d-%02d-%02d", what, st.wYear, st.wMonth, st.wDay);
}

/* CE's WinINet fills INTERNET_CERTIFICATE_INFO with ANSI strings, although the
 * header says LPTSTR. Accept either; multi-line names become one line. */
static const char* cistr(const void* p)
{
    static char b[4][300];
    static int k = 0;
    const char* c = (const char*)p;
    char* o = b[k];
    int i, n = 0;
    k = (k + 1) & 3;
    if (p == NULL) return "?";
    if (c[0] != 0 && c[1] != 0) {                       /* narrow */
        for (i = 0; c[i] && n < 296; i++) {
            if (c[i] == '\r') continue;
            if (c[i] == '\n') { o[n++] = ';'; o[n++] = ' '; continue; }
            o[n++] = c[i];
        }
    } else {                                            /* wide */
        const WCHAR* w = (const WCHAR*)p;
        for (i = 0; w[i] && n < 296; i++) {
            if (w[i] == L'\r') continue;
            if (w[i] == L'\n') { o[n++] = ';'; o[n++] = ' '; continue; }
            o[n++] = w[i] < 128 ? (char)w[i] : '?';
        }
    }
    while (n > 0 && (o[n - 1] == ' ' || o[n - 1] == ';')) n--;
    o[n] = 0;
    return n ? o : "?";
}

static void log_cert(HINTERNET req)
{
    INTERNET_CERTIFICATE_INFO ci;
    DWORD len = sizeof(ci);
    memset(&ci, 0, sizeof(ci));
    if (!InternetQueryOption(req, INTERNET_OPTION_SECURITY_CERTIFICATE_STRUCT, &ci, &len)) {
        logline("      (no certificate details: %lu)", GetLastError());
        return;
    }
    if (ci.lpszSubjectInfo == NULL && ci.dwKeySize == 0) { logline("      (no certificate: the handshake didn't get that far)"); return; }
    logline("      subject: %s", cistr(ci.lpszSubjectInfo));
    logline("      issuer:  %s", cistr(ci.lpszIssuerInfo));
    log_ft("valid from", ci.ftStart);
    log_ft("valid to  ", ci.ftExpiry);
    logline("      protocol %s, signature %s, encryption %s, %lu-bit",
            cistr(ci.lpszProtocolName), cistr(ci.lpszSignatureAlgName), cistr(ci.lpszEncryptionAlgName), ci.dwKeySize);
    if (ci.lpszSubjectInfo) LocalFree(ci.lpszSubjectInfo);
    if (ci.lpszIssuerInfo) LocalFree(ci.lpszIssuerInfo);
    if (ci.lpszProtocolName) LocalFree(ci.lpszProtocolName);
    if (ci.lpszSignatureAlgName) LocalFree(ci.lpszSignatureAlgName);
    if (ci.lpszEncryptionAlgName) LocalFree(ci.lpszEncryptionAlgName);
}

/* One request; extra = security flags to add. Returns 0 or the WinINet error. */
static DWORD try_site(HINTERNET inet, int i, DWORD extra, int details)
{
    HINTERNET con, req;
    DWORD e = 0, t0 = GetTickCount();
    con = InternetConnect(inet, SITES[i].host, SITES[i].port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    if (con == NULL) return GetLastError();
    req = HttpOpenRequest(con, L"GET", SITES[i].path, NULL, NULL, NULL,
                          INTERNET_FLAG_SECURE | INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE |
                          INTERNET_FLAG_PRAGMA_NOCACHE, 0);
    if (req == NULL) { e = GetLastError(); InternetCloseHandle(con); return e; }
    if (extra) {
        DWORD flags = 0, len = sizeof(flags);
        InternetQueryOption(req, INTERNET_OPTION_SECURITY_FLAGS, &flags, &len);
        flags |= extra;
        InternetSetOption(req, INTERNET_OPTION_SECURITY_FLAGS, &flags, sizeof(flags));
    }
    if (!HttpSendRequest(req, NULL, 0, NULL, 0)) e = GetLastError();
    if (details) {
        DWORD flags = 0, len = sizeof(flags);
        if (e == 0) {
            DWORD status = 0, slen = sizeof(status);
            HttpQueryInfo(req, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &status, &slen, NULL);
            logline("    OK, HTTP %lu (%lu ms)", status, GetTickCount() - t0);
        } else
            logline("    failed: error %lu %s (%lu ms)", e, inet_error(e), GetTickCount() - t0);
        if (InternetQueryOption(req, INTERNET_OPTION_SECURITY_FLAGS, &flags, &len))
            logline("      security flags 0x%08lx", flags);
        log_cert(req);
    }
    InternetCloseHandle(req);
    InternetCloseHandle(con);
    return e;
}

static const char* inet_error(DWORD e)
{
    switch (e) {
    case 12045: return "invalid certificate authority (untrusted root)";
    case 12055: return "certificate errors";
    case 12057: return "revocation check failed";
    case 12037: return "certificate date invalid";
    case 12038: return "certificate name doesn't match";
    case 12157: return "security channel error (handshake failed)";
    case 12029: return "can't connect";
    case 12007: return "name not resolved";
    case 12002: return "timed out";
    default: return "";
    }
}

static int is_cert_error(DWORD e)
{
    return e == 12055 || e == 12045 || e == 12057 || e == 12037 || e == 12038 || e == 12169 || e == 12179;
}

static void child_test(const WCHAR* label)
{
    HINTERNET inet = InternetOpen(L"RootTest", INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
    DWORD timeout = 30000;
    int i, k;
    if (inet == NULL) { logline("[%s] InternetOpen failed (%lu)", a8(label), GetLastError()); return; }
    InternetSetOption(inet, INTERNET_OPTION_CONNECT_TIMEOUT, &timeout, sizeof(timeout));
    InternetSetOption(inet, INTERNET_OPTION_RECEIVE_TIMEOUT, &timeout, sizeof(timeout));
    for (i = 0; SITES[i].host; i++) {
        DWORD e;
        logline("[%s] https://%s:%u%s", a8(label), a8(SITES[i].host), SITES[i].port, a8(SITES[i].path));
        e = try_site(inet, i, 0, 1);
        if (!is_cert_error(e)) continue;
        /* Which check fails? Ignore one at a time. */
        for (k = 0; IGNORES[k].name; k++) {
            DWORD e2 = try_site(inet, i, IGNORES[k].flag, 0);
            logline("    ignoring only the %s: %s", IGNORES[k].name, e2 == 0 ? "OK  <-- this is the failing check" :
                    is_cert_error(e2) ? "still a certificate error" : "other error");
        }
        e = try_site(inet, i, SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_REVOCATION |
                     SECURITY_FLAG_IGNORE_CERT_DATE_INVALID | SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                     SECURITY_FLAG_IGNORE_WRONG_USAGE, 0);
        logline("    ignoring all certificate checks: %s", e == 0 ? "OK" : "still fails");
    }
    InternetCloseHandle(inet);
}

static void run_child(const WCHAR* arg)
{
    PROCESS_INFORMATION pi;
    WCHAR self[MAX_PATH];
    GetModuleFileName(NULL, self, MAX_PATH);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcess(self, (LPWSTR)arg, NULL, NULL, FALSE, 0, NULL, NULL, NULL, &pi)) {
        logline("couldn't start the test process (%lu)", GetLastError());
        return;
    }
    if (WaitForSingleObject(pi.hProcess, 150000) == WAIT_TIMEOUT) {
        logline("the test process didn't finish in 150 s - ending it");
        TerminateProcess(pi.hProcess, 1);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ---- main -------------------------------------------------------------------- */

static int do_remove(void)
{
    HCERTSTORE st = open_root();
    PCCERT_CONTEXT c;
    WCHAR msg[300];
    if (st == NULL) { MessageBox(NULL, L"Couldn't open the root store.", TITLE, MB_OK | MB_ICONERROR); return 1; }
    c = find_isrg(st);
    if (c == NULL) wcscpy(msg, L"ISRG Root X1 isn't in the root store.");
    else if (!get_added()) wcscpy(msg, L"ISRG Root X1 was already there before RootTest, so it was left alone.");
    else if (CertDeleteCertificateFromStore(c)) { c = NULL; set_added(0); wcscpy(msg, L"Removed ISRG Root X1 from the root store."); }
    else _snwprintf(msg, 299, L"Couldn't remove ISRG Root X1 (error 0x%08lx).", GetLastError());
    if (c) CertFreeCertificateContext(c);
    CertCloseStore(st, 0);
    logline("/remove: %s", a8(msg));
    if (wcsstr(GetCommandLine(), L"/quiet") == NULL) MessageBox(NULL, msg, TITLE, MB_OK);
    return 0;
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPWSTR cmdLine, int show)
{
    WCHAR dir[MAX_PATH], msg[600], *slash;
    HCERTSTORE st;
    PCCERT_CONTEXT c;
    int had, added = 0;
    (void)inst; (void)prev; (void)show;

    GetModuleFileName(NULL, dir, MAX_PATH);
    slash = wcsrchr(dir, L'\\');
    if (slash) *slash = 0;
    _snwprintf(g_log, MAX_PATH - 1, L"%s\\RootTest.log", dir);
    g_mutex = CreateMutex(NULL, FALSE, L"CeTlsRootTest.Log");

    if (cmdLine && _wcsnicmp(cmdLine, L"/before", 7) == 0) { child_test(L"before"); return 0; }
    if (cmdLine && _wcsnicmp(cmdLine, L"/after", 6) == 0) { child_test(L"after"); return 0; }
    if (cmdLine && _wcsnicmp(cmdLine, L"/remove", 7) == 0) return do_remove();

    if (MessageBox(NULL,
            L"RootTest checks whether this device can trust modern certificates once it has a modern root.\r\n\r\n"
            L"It adds ISRG Root X1 (Let's Encrypt's root, trusted by all major browsers) to the root store "
            L"and tests a TLS 1.0 site before and after. The root stays; \"RootTest /remove\" (or uninstalling "
            L"in App Store) takes it out.\r\n\r\nConnect to Wi-Fi first. Start?",
            TITLE, MB_OKCANCEL | MB_ICONQUESTION | MB_SETFOREGROUND) != IDOK) return 0;

    DeleteFile(g_log);
    SetCursor(LoadCursor(NULL, IDC_WAIT));
    logline("RootTest %s", VERSION);
    {
        SYSTEMTIME t;
        GetLocalTime(&t);
        logline("device date %04d-%02d-%02d (certificate dates are checked against this)", t.wYear, t.wMonth, t.wDay);
    }
    check_sha256();

    st = open_root();
    if (st == NULL) { logline("CertOpenStore(ROOT) failed (0x%08lx)", GetLastError()); goto done; }
    c = find_isrg(st);
    had = c != NULL;
    if (c) CertFreeCertificateContext(c);
    logline("ISRG Root X1 in the root store already: %s", had ? "yes" : "no");

    if (had) {
        logline("(so 'before' and 'after' are the same test)");
        run_child(L"/after");
    } else {
        run_child(L"/before");
        if (CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, ISRG_X1, sizeof(ISRG_X1),
                                             CERT_STORE_ADD_USE_EXISTING, NULL)) {
            added = 1;
            set_added(1);
            logline("added ISRG Root X1 to the root store");
        } else
            logline("adding ISRG Root X1 FAILED (0x%08lx) - the security policy may not allow it", GetLastError());
        CertCloseStore(st, 0);
        st = NULL;
        if (added) run_child(L"/after");
    }
    if (st) CertCloseStore(st, 0);

done:
    SetCursor(NULL);
    logline("done");
    _snwprintf(msg, 599, L"Done.%s\r\n\r\nThe log is:\r\n%s",
               added ? L" ISRG Root X1 is now in the root store." : L"", g_log);
    msg[599] = 0;
    MessageBox(NULL, msg, TITLE, MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
    return 0;
}
