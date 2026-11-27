/* TlsProbe - read-only survey of how TLS is wired into Windows Mobile / CE.
 *
 * Copyright (C) 2026 the CeHttps authors. GPLv3 (see LICENSE).
 *
 * Phase 1 of replacing the device's TLS 1.0-only SChannel with a modern one.
 * It changes nothing on the device: it only reads, and writes one log file,
 * TlsProbe.txt, next to the exe.
 *
 * What it records:
 *   1. The device: OS version, OEM name, platform.
 *   2. Registry keys that select security providers and secure-socket layers.
 *   3. The TLS-related DLLs in \Windows: present? in ROM? size?
 *   4. SSPI: which security packages secur32 lists, and whether the SChannel
 *      package accepts credentials (with TLS 1.0 and with TLS 1.2 flags).
 *   5. Which exports schannel.dll and secur32.dll have.
 *   6. Which running processes have the TLS DLLs loaded.
 *   7. The certificate store Windows uses (root count, expired roots).
 *   8. WinINet against servers that only speak TLS 1.0 / 1.1 / 1.2.
 */
#include <winsock2.h>
#include <ws2spi.h>
#include <windows.h>
#include <wininet.h>
#include <tlhelp32.h>
#define SECURITY_WIN32
#include <sspi.h>
#include <schnlsp.h>
#include <wincrypt.h>
#include <sslsock.h>
#include <stdio.h>
#include <string.h>

/* PROBE_DESKTOP_TEST: compile-check with a desktop Windows compiler, where
   GetProcAddress takes a narrow name and toolhelp snapshots close with CloseHandle. */
#ifdef PROBE_DESKTOP_TEST
static const char* probe_narrow(LPCWSTR w)
{
    static char b[128];
    int i;
    if ((ULONG_PTR)w < 0x10000) return (const char*)w;   /* ordinal */
    for (i = 0; i < 127 && w[i]; i++) b[i] = (char)w[i];
    b[i] = 0;
    return b;
}
#define GetProcAddress(m, n) GetProcAddress(m, probe_narrow(n))
#define CloseToolhelp32Snapshot CloseHandle
#define WinMain wWinMain
#endif

#define TITLE L"TlsProbe"
#define VERSION "1.3"

#ifndef FILE_ATTRIBUTE_INROM
#define FILE_ATTRIBUTE_INROM      0x00000040
#endif
#ifndef FILE_ATTRIBUTE_ROMMODULE
#define FILE_ATTRIBUTE_ROMMODULE  0x00002000
#endif
#ifndef SPI_GETPLATFORMTYPE
#define SPI_GETPLATFORMTYPE 257
#endif
#ifndef SPI_GETOEMINFO
#define SPI_GETOEMINFO 258
#endif
#ifndef TH32CS_SNAPNOHEAPS
#define TH32CS_SNAPNOHEAPS 0x40000000
#endif
/* Desktop values; CE's headers stop at TLS 1.0. */
#define PROBE_SP_PROT_TLS1_2_CLIENT 0x00000800

static HANDLE g_log = INVALID_HANDLE_VALUE;

/* ---- logging ----------------------------------------------------------- */

static void out(const char* s)
{
    DWORD w;
    if (g_log != INVALID_HANDLE_VALUE) {
        WriteFile(g_log, s, (DWORD)strlen(s), &w, NULL);
        FlushFileBuffers(g_log);    /* a hang or crash still leaves everything so far on disk */
    }
}

static void outf(const char* fmt, ...)
{
    char buf[1200];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = _vsnprintf(buf, sizeof(buf) - 3, fmt, ap);
    va_end(ap);
    if (n < 0) n = sizeof(buf) - 3;
    buf[n] = 0;
    out(buf);
}

/* Wide string to UTF-8 in a rotating set of buffers (several per outf call). */
static const char* u8(const WCHAR* w)
{
    static char bufs[6][600];
    static int next = 0;
    char* b = bufs[next];
    next = (next + 1) % 6;
    if (w == NULL) return "(null)";
    if (WideCharToMultiByte(CP_UTF8, 0, w, -1, b, 600, NULL, NULL) == 0) {
        /* CP_UTF8 missing: fall back to ASCII */
        int i;
        for (i = 0; i < 599 && w[i]; i++) b[i] = w[i] < 128 ? (char)w[i] : '?';
        b[i] = 0;
    }
    return b;
}

static void section(const char* name)
{
    outf("\r\n==== %s ====\r\n", name);
}

/* ---- 1. device ------------------------------------------------------------ */

static void probe_device(void)
{
    OSVERSIONINFO v;
    WCHAR oem[128], plat[128];
    SYSTEMTIME t;

    section("1. Device");
    memset(&v, 0, sizeof(v));
    v.dwOSVersionInfoSize = sizeof(v);
    if (GetVersionEx(&v))
        outf("Windows CE %u.%u build %u, platform id %u, \"%s\"\r\n",
             (unsigned)v.dwMajorVersion, (unsigned)v.dwMinorVersion, (unsigned)v.dwBuildNumber,
             (unsigned)v.dwPlatformId, u8(v.szCSDVersion));
    oem[0] = plat[0] = 0;
    SystemParametersInfo(SPI_GETOEMINFO, sizeof(oem), oem, 0);
    SystemParametersInfo(SPI_GETPLATFORMTYPE, sizeof(plat), plat, 0);
    outf("OEM: %s\r\nPlatform: %s\r\n", u8(oem), u8(plat));
    GetSystemTime(&t);
    outf("Clock (UTC): %04d-%02d-%02d %02d:%02d:%02d\r\n", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
}

/* ---- 2. registry ---------------------------------------------------------- */

static void dump_value(int depth, const WCHAR* name, DWORD type, const BYTE* data, DWORD len)
{
    char pad[24];
    int i;
    for (i = 0; i < depth * 2 && i < 22; i++) pad[i] = ' ';
    pad[i] = 0;
    switch (type) {
    case REG_SZ: case REG_EXPAND_SZ:
        outf("%s  %s = \"%s\"\r\n", pad, u8(name[0] ? name : L"(default)"), u8((const WCHAR*)data));
        break;
    case REG_MULTI_SZ: {
        const WCHAR* p = (const WCHAR*)data;
        outf("%s  %s = multi:", pad, u8(name));
        while (*p && (const BYTE*)p < data + len) { outf(" \"%s\"", u8(p)); p += wcslen(p) + 1; }
        out("\r\n");
        break;
    }
    case REG_DWORD:
        outf("%s  %s = 0x%08lx (%lu)\r\n", pad, u8(name), *(const DWORD*)data, *(const DWORD*)data);
        break;
    default: {
        DWORD k;
        outf("%s  %s = type %lu, %lu bytes:", pad, u8(name), type, len);
        for (k = 0; k < len && k < 48; k++) outf(" %02x", data[k]);
        out(k < len ? " ...\r\n" : "\r\n");
    }
    }
}

static void dump_key(HKEY root, const WCHAR* path, int depth, int maxDepth)
{
    HKEY k;
    DWORD i;
    char pad[24];
    int p;
    for (p = 0; p < depth * 2 && p < 22; p++) pad[p] = ' ';
    pad[p] = 0;

    if (RegOpenKeyEx(root, path, 0, 0, &k) != ERROR_SUCCESS) {
        if (depth == 0) outf("[%s] (not present)\r\n", u8(path));
        return;
    }
    outf("%s[%s]\r\n", pad, u8(path));
    for (i = 0; ; i++) {
        WCHAR name[128];
        BYTE data[1024];
        DWORD nlen = 128, dlen = sizeof(data) - 4, type;
        LONG r = RegEnumValue(k, i, name, &nlen, NULL, &type, data, &dlen);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) { outf("%s  (value %lu: error %ld)\r\n", pad, i, r); continue; }
        data[dlen] = data[dlen + 1] = 0;
        dump_value(depth, name, type, data, dlen);
    }
    for (i = 0; ; i++) {
        WCHAR sub[128], full[400];
        DWORD slen = 128;
        if (RegEnumKeyEx(k, i, sub, &slen, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        if (depth >= maxDepth) { outf("%s  [%s\\%s] ...\r\n", pad, u8(path), u8(sub)); continue; }
        _snwprintf(full, 399, L"%s\\%s", path, sub);
        full[399] = 0;
        dump_key(root, full, depth + 1, maxDepth);
    }
    RegCloseKey(k);
}

static void probe_registry(void)
{
    section("2. Registry (HKEY_LOCAL_MACHINE)");
    dump_key(HKEY_LOCAL_MACHINE, L"Comm\\SecurityProviders", 0, 4);
    /* Comm\\Security itself is skipped: it holds Bluetooth link keys, the
       crypto seed and the lock code word. Only the certificate store layout. */
    dump_key(HKEY_LOCAL_MACHINE, L"Comm\\Security\\SystemCertificates", 0, 0);
    dump_key(HKEY_LOCAL_MACHINE, L"System\\CurrentControlSet\\Control\\SecurityProviders", 0, 4);
    dump_key(HKEY_LOCAL_MACHINE, L"Comm\\WS2", 0, 5);       /* Winsock catalog: where ssllsp is registered */
    dump_key(HKEY_LOCAL_MACHINE, L"Comm\\AFD", 0, 2);
    dump_key(HKEY_LOCAL_MACHINE, L"Comm\\SSL", 0, 3);
    dump_key(HKEY_LOCAL_MACHINE, L"Security\\Policies\\Policies", 0, 1);
    dump_key(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", 0, 1);
    out("\r\nTop-level keys under HKLM\\Comm:\r\n");
    dump_key(HKEY_LOCAL_MACHINE, L"Comm", 0, 0);
}

/* ---- 3. files ------------------------------------------------------------- */

static const WCHAR* TLS_FILES[] = {
    L"schannel.dll", L"secur32.dll", L"sslsock.dll", L"ssllsp.dll", L"wininet.dll",
    L"winhttp.dll", L"urlmon.dll", L"rsaenh.dll", L"crypt32.dll", L"ws2.dll", L"winsock.dll",
    L"ntlmssp.dll", L"kerberos.dll", L"netui.dll", L"mscoree.dll", L"CeTlsSpy.dll", L"ws2instl.dll",
    L"AutoBind_lsp.dll", L"dtpt_lsp.dll", NULL
};

static void probe_files(void)
{
    int i;
    section("3. TLS-related files in \\Windows");
    for (i = 0; TLS_FILES[i]; i++) {
        WCHAR path[MAX_PATH];
        WIN32_FIND_DATA fd;
        HANDLE h;
        _snwprintf(path, MAX_PATH - 1, L"\\Windows\\%s", TLS_FILES[i]);
        path[MAX_PATH - 1] = 0;
        h = FindFirstFile(path, &fd);
        if (h == INVALID_HANDLE_VALUE) { outf("%-14s missing\r\n", u8(TLS_FILES[i])); continue; }
        FindClose(h);
        outf("%-14s %8lu bytes  attr 0x%05lx%s%s\r\n", u8(TLS_FILES[i]), fd.nFileSizeLow,
             fd.dwFileAttributes,
             (fd.dwFileAttributes & FILE_ATTRIBUTE_INROM) ? "  IN-ROM" : "",
             (fd.dwFileAttributes & FILE_ATTRIBUTE_ROMMODULE) ? " ROM-MODULE(XIP)" : "");
    }
}

/* ---- 4. SSPI -------------------------------------------------------------- */

static void probe_sspi(void)
{
    HMODULE lib;
    INIT_SECURITY_INTERFACE_W init;
    PSecurityFunctionTableW t;
    ULONG count = 0, i;
    PSecPkgInfoW pkgs = NULL;
    SECURITY_STATUS s;

    section("4. SSPI (secur32)");
    lib = LoadLibrary(L"secur32.dll");
    if (lib == NULL) { outf("LoadLibrary(secur32.dll) failed: %lu\r\n", GetLastError()); return; }
    init = (INIT_SECURITY_INTERFACE_W)GetProcAddress(lib, L"InitSecurityInterfaceW");
    if (init == NULL) { out("InitSecurityInterfaceW not exported\r\n"); return; }
    t = init();
    if (t == NULL) { out("InitSecurityInterfaceW returned NULL\r\n"); return; }
    outf("Function table version %lu\r\n", t->dwVersion);

    s = t->EnumerateSecurityPackagesW(&count, &pkgs);
    outf("EnumerateSecurityPackagesW: 0x%08lx, %lu packages\r\n", (unsigned long)s, count);
    for (i = 0; s == SEC_E_OK && i < count; i++)
        outf("  \"%s\" - \"%s\"  caps 0x%08lx, version %u, RPC id %u, max token %lu\r\n",
             u8(pkgs[i].Name), u8(pkgs[i].Comment), pkgs[i].fCapabilities,
             pkgs[i].wVersion, pkgs[i].wRPCID, pkgs[i].cbMaxToken);
    if (pkgs) t->FreeContextBuffer(pkgs);

    {
        /* Can we get SChannel client credentials, and does it reject a TLS 1.2 request? */
        static const DWORD protos[] = { 0, SP_PROT_TLS1_CLIENT, PROBE_SP_PROT_TLS1_2_CLIENT };
        static const char* names[] = { "default protocols", "TLS 1.0 only", "TLS 1.2 (desktop flag 0x800)" };
        int p;
        for (p = 0; p < 3; p++) {
            SCHANNEL_CRED cred;
            CredHandle h;
            TimeStamp exp;
            memset(&cred, 0, sizeof(cred));
            cred.dwVersion = SCHANNEL_CRED_VERSION;
            cred.grbitEnabledProtocols = protos[p];
            cred.dwFlags = SCH_CRED_NO_DEFAULT_CREDS;
            s = t->AcquireCredentialsHandleW(NULL, UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cred, NULL, NULL, &h, &exp);
            outf("AcquireCredentialsHandleW(\"%s\", %s): 0x%08lx\r\n", u8(UNISP_NAME_W), names[p], (unsigned long)s);
            if (s == SEC_E_OK) t->FreeCredentialsHandle(&h);
        }
    }
}

/* ---- 5. exports ----------------------------------------------------------- */

static const WCHAR* EXPORT_NAMES[] = {
    L"InitSecurityInterfaceW", L"InitSecurityInterfaceA", L"SpLsaModeInitialize", L"SpUserModeInitialize",
    L"SpInitialize", L"AcquireCredentialsHandleW", L"InitializeSecurityContextW", L"AcceptSecurityContext",
    L"EncryptMessage", L"DecryptMessage", L"SealMessage", L"UnsealMessage", L"QueryContextAttributesW",
    L"DeleteSecurityContext", L"FreeCredentialsHandle", L"FreeContextBuffer", L"ApplyControlToken",
    L"EnumerateSecurityPackagesW", L"QuerySecurityPackageInfoW", L"QueryCredentialsAttributesW",
    L"SslCrackCertificate", L"SslFreeCertificate", L"SslEmptyCacheW", L"SslEmptyCacheA",
    L"SslGenerateRandomBits", L"SslLoadCertificate", L"SslGetMaximumKeySize", L"SslGetDefaultIssuers",
    L"SslFreeCustomBuffer", L"SslGetServerIdentity", L"CeCredRead", L"CeCredWrite", L"CeCredFree",
    L"DllMain", L"SslHandshake", L"SslCrackCertificateEx", NULL
};

static void probe_exports_of(const WCHAR* dll)
{
    HMODULE m = LoadLibrary(dll);
    int i, ord, found = 0;
    if (m == NULL) { outf("%s: LoadLibrary failed (%lu)\r\n", u8(dll), GetLastError()); return; }
    outf("%s loaded at 0x%08lx. Named exports present:\r\n ", u8(dll), (unsigned long)m);
    for (i = 0; EXPORT_NAMES[i]; i++)
        if (GetProcAddress(m, EXPORT_NAMES[i]) != NULL) outf(" %s", u8(EXPORT_NAMES[i]));
    out("\r\n  Ordinals with an export:");
    for (ord = 1; ord <= 120; ord++)
        if (GetProcAddress(m, (LPCWSTR)MAKEINTRESOURCE(ord)) != NULL) { outf(" %d", ord); found++; }
    outf("  (%d total)\r\n", found);
    FreeLibrary(m);
}

static void probe_exports(void)
{
    section("5. Exports");
    probe_exports_of(L"schannel.dll");
    probe_exports_of(L"secur32.dll");
    probe_exports_of(L"sslsock.dll");
    probe_exports_of(L"ssllsp.dll");
}

/* ---- 6. processes --------------------------------------------------------- */

static int is_tls_module(const WCHAR* m)
{
    int i;
    for (i = 0; TLS_FILES[i]; i++) if (_wcsicmp(m, TLS_FILES[i]) == 0) return 1;
    return 0;
}

static void probe_processes(void)
{
    HANDLE snap;
    PROCESSENTRY32 pe;

    section("6. Processes with TLS modules loaded");
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPNOHEAPS, 0);
    if (snap == INVALID_HANDLE_VALUE) { outf("process snapshot failed (%lu)\r\n", GetLastError()); return; }
    memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do {
            HANDLE ms = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPNOHEAPS, pe.th32ProcessID);
            MODULEENTRY32 me;
            int shown = 0;
            outf("%-22s pid 0x%08lx:", u8(pe.szExeFile), pe.th32ProcessID);
            if (ms != INVALID_HANDLE_VALUE) {
                memset(&me, 0, sizeof(me));
                me.dwSize = sizeof(me);
                if (Module32First(ms, &me)) {
                    do {
                        if (is_tls_module(me.szModule)) { outf(" %s", u8(me.szModule)); shown++; }
                    } while (Module32Next(ms, &me));
                }
                CloseToolhelp32Snapshot(ms);
            }
            out(shown ? "\r\n" : " -\r\n");
        } while (Process32Next(snap, &pe));
    }
    CloseToolhelp32Snapshot(snap);
}

/* Lists the TLS modules loaded in this process right now. */
static void own_tls_modules(const char* when)
{
    HANDLE ms = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPNOHEAPS, GetCurrentProcessId());
    MODULEENTRY32 me;
    outf("TLS modules in TlsProbe %s:", when);
    if (ms == INVALID_HANDLE_VALUE) { outf(" (snapshot failed %lu)\r\n", GetLastError()); return; }
    memset(&me, 0, sizeof(me));
    me.dwSize = sizeof(me);
    if (Module32First(ms, &me))
        do { if (is_tls_module(me.szModule)) outf(" %s", u8(me.szModule)); } while (Module32Next(ms, &me));
    CloseToolhelp32Snapshot(ms);
    out("\r\n");
}

/* Full paths of the networking modules in this process. */
static void own_net_paths(void)
{
    HANDLE ms = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPNOHEAPS, GetCurrentProcessId());
    MODULEENTRY32 me;
    if (ms == INVALID_HANDLE_VALUE) return;
    memset(&me, 0, sizeof(me));
    me.dwSize = sizeof(me);
    if (Module32First(ms, &me))
        do {
            if (is_tls_module(me.szModule))
                outf("  %-16s %s  base 0x%08lx\r\n", u8(me.szModule), u8(me.szExePath), (unsigned long)me.modBaseAddr);
        } while (Module32Next(ms, &me));
    CloseToolhelp32Snapshot(ms);
}

/* ---- 9. Winsock catalog ------------------------------------------------- */

typedef int (WSPAPI *GETPATH_FN)(LPGUID, WCHAR*, LPINT, LPINT);

static void probe_catalog(void)
{
    WSADATA wsa;
    BYTE* buf;
    DWORD len = 0;
    int n, i, err = 0;
    HMODULE ws2;
    GETPATH_FN getPath = NULL;

    section("9. Winsock protocol catalog");
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { outf("WSAStartup failed (%d)\r\n", WSAGetLastError()); return; }
    ws2 = GetModuleHandle(L"ws2.dll");
    if (ws2) getPath = (GETPATH_FN)GetProcAddress(ws2, L"WSCGetProviderPath");
    outf("WSCGetProviderPath %s\r\n", getPath ? "available" : "not exported (no DLL paths)");

    n = WSCEnumProtocols(NULL, NULL, &len, &err);
    if (len == 0) { outf("WSCEnumProtocols: no size (%d, error %d)\r\n", n, err); WSACleanup(); return; }
    buf = (BYTE*)LocalAlloc(LPTR, len);
    if (buf == NULL) { WSACleanup(); return; }
    n = WSCEnumProtocols(NULL, (LPWSAPROTOCOL_INFOW)buf, &len, &err);
    if (n == SOCKET_ERROR) { outf("WSCEnumProtocols failed (%d)\r\n", err); LocalFree(buf); WSACleanup(); return; }
    outf("%d catalog entries:\r\n", n);
    for (i = 0; i < n; i++) {
        WSAPROTOCOL_INFOW* p = &((LPWSAPROTOCOL_INFOW)buf)[i];
        WCHAR path[MAX_PATH];
        int plen = MAX_PATH, perr = 0, k;
        GUID* g = &p->ProviderId;
        path[0] = 0;
        if (getPath) getPath(&p->ProviderId, path, &plen, &perr);
        outf("  #%lu \"%s\" af %d type %d proto %d chain %d [", p->dwCatalogEntryId, u8(p->szProtocol),
             p->iAddressFamily, p->iSocketType, p->iProtocol, p->ProtocolChain.ChainLen);
        for (k = 0; k < p->ProtocolChain.ChainLen && k < MAX_PROTOCOL_CHAIN; k++)
            outf("%s%lu", k ? " " : "", p->ProtocolChain.ChainEntries[k]);
        outf("] flags1 0x%08lx provflags 0x%08lx\r\n      provider {%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x} %s\r\n",
             p->dwServiceFlags1, p->dwProviderFlags, g->Data1, g->Data2, g->Data3,
             g->Data4[0], g->Data4[1], g->Data4[2], g->Data4[3], g->Data4[4], g->Data4[5], g->Data4[6], g->Data4[7],
             path[0] ? u8(path) : (getPath ? "(path lookup failed)" : ""));
    }
    LocalFree(buf);
    WSACleanup();
}

/* ---- 10. one secure socket, by hand -------------------------------------- */

static int CALLBACK probe_hook(DWORD type, LPVOID arg, DWORD chainLen, LPBLOB chain, DWORD flags)
{
    DWORD i;
    (void)arg;
    outf("  certificate hook: type %lu, %lu certificate(s), flags 0x%lx\r\n", type, chainLen, flags);
    for (i = 0; chain && i < chainLen && i < 6; i++) {
        PCCERT_CONTEXT c = CertCreateCertificateContext(X509_ASN_ENCODING, chain[i].pBlobData, chain[i].cbSize);
        WCHAR name[128];
        name[0] = 0;
        if (c) { CertGetNameString(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, 128); }
        outf("    %lu: %lu bytes \"%s\" %s\r\n", i, chain[i].cbSize, u8(name),
             c && c->pCertInfo->SignatureAlgorithm.pszObjId ? c->pCertInfo->SignatureAlgorithm.pszObjId : "");
        if (c) CertFreeCertificateContext(c);
    }
    return SSL_ERR_OKAY;   /* diagnostic only: accept, so the handshake can be observed */
}

static volatile SOCKET g_probeSock = INVALID_SOCKET;

static void probe_secure_socket(void)
{
    WSADATA wsa;
    SOCKET s;
    DWORD tmo = 15000;
    struct hostent* he;
    struct sockaddr_in a;
    DWORD on = SO_SEC_SSL, got = 0;
    SSLVALIDATECERTHOOK hook;
    static const char host[] = "www.howsmyssl.com";
    static const char req[] = "GET /a/check HTTP/1.0\r\nHost: www.howsmyssl.com\r\nConnection: close\r\n\r\n";
    char resp[3000];
    int r, total = 0;
    WCHAR reg[MAX_PATH];
    HKEY k;
    DWORD type, rl = sizeof(reg);

    section("10. One secure socket by hand (SO_SECURE)");
    reg[0] = 0;
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, L"Comm\\WS2\\LSP\\SSL", 0, 0, &k) == ERROR_SUCCESS) {
        RegQueryValueEx(k, L"Dll", NULL, &type, (BYTE*)reg, &rl);
        RegCloseKey(k);
    }
    outf("HKLM\\Comm\\WS2\\LSP\\SSL Dll = \"%s\"\r\n", u8(reg));
    out("Networking modules before the socket:\r\n");
    own_net_paths();

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { outf("WSAStartup failed\r\n"); return; }
    out("looking up www.howsmyssl.com...\r\n");
    he = gethostbyname(host);
    if (he == NULL) { outf("DNS for %s failed (%d)\r\n", host, WSAGetLastError()); WSACleanup(); return; }
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) { outf("socket failed (%d)\r\n", WSAGetLastError()); WSACleanup(); return; }
    g_probeSock = s;
    r = setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tmo, sizeof(tmo));
    r |= setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tmo, sizeof(tmo));
    outf("15 s send/receive timeouts %s\r\n", r == 0 ? "set" : "not supported");
    r = setsockopt(s, SOL_SOCKET, SO_SECURE, (const char*)&on, sizeof(on));
    outf("setsockopt(SO_SECURE, SO_SEC_SSL) -> %d (%d)\r\n", r, r ? WSAGetLastError() : 0);
    out("Networking modules after SO_SECURE:\r\n");
    own_net_paths();

    hook.HookFunc = probe_hook;
    hook.pvArg = NULL;
    r = WSAIoctl(s, SO_SSL_SET_VALIDATE_CERT_HOOK, &hook, sizeof(hook), NULL, 0, &got, NULL, NULL);
    outf("SO_SSL_SET_VALIDATE_CERT_HOOK -> %d (%d)\r\n", r, r ? WSAGetLastError() : 0);
    r = WSAIoctl(s, SO_SSL_SET_PEERNAME, (LPVOID)host, sizeof(host), NULL, 0, &got, NULL, NULL);
    outf("SO_SSL_SET_PEERNAME -> %d (%d)\r\n", r, r ? WSAGetLastError() : 0);

    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(443);
    memcpy(&a.sin_addr, he->h_addr_list[0], 4);
    out("connecting to port 443 (the TLS handshake happens here)...\r\n");
    r = connect(s, (struct sockaddr*)&a, sizeof(a));
    outf("connect (handshake) -> %d (%d)\r\n", r, r ? WSAGetLastError() : 0);
    if (r == 0) {
        out("sending the request...\r\n");
        r = send(s, req, (int)strlen(req), 0);
        outf("send -> %d\r\n", r);
        out("reading the reply...\r\n");
        while (total < (int)sizeof(resp) - 1 && (r = recv(s, resp + total, sizeof(resp) - 1 - total, 0)) > 0) total += r;
        resp[total] = 0;
        {
            char* body = strstr(resp, "\r\n\r\n");
            char* tv = strstr(resp, "\"tls_version\"");
            outf("received %d bytes%s\r\n", total, total ? "" : " (nothing)");
            if (tv) { char v[40]; int j; for (j = 0; j < 39 && tv[j] && tv[j] != ','; j++) v[j] = tv[j]; v[j] = 0; outf("  %s\r\n", v); }
            else if (body) outf("  body starts: %.200s\r\n", body + 4);
        }
    }
    g_probeSock = INVALID_SOCKET;
    closesocket(s);
    out("Networking modules after the connection:\r\n");
    own_net_paths();
    WSACleanup();
}

/* ---- 7. certificate store ------------------------------------------------- */

static void probe_certs(void)
{
    HCERTSTORE st;
    PCCERT_CONTEXT c = NULL;
    FILETIME now;
    SYSTEMTIME t;
    int total = 0, expired = 0, sha2 = 0;

    section("7. Windows ROOT certificate store");
    /* Windows Mobile's crypt32 has no CertOpenSystemStore. */
    st = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, L"ROOT");
    if (st == NULL) { outf("CertOpenStore(ROOT) failed (%lu)\r\n", GetLastError()); return; }
    GetSystemTime(&t);
    SystemTimeToFileTime(&t, &now);
    while ((c = CertEnumCertificatesInStore(st, c)) != NULL) {
        WCHAR name[200];
        SYSTEMTIME na;
        int isExpired = CompareFileTime(&c->pCertInfo->NotAfter, &now) < 0;
        const char* alg = c->pCertInfo->SignatureAlgorithm.pszObjId;
        total++;
        if (isExpired) expired++;
        /* sha256/384/512WithRSA, ecdsa-with-SHA2 (CE's headers predate their names) */
        if (alg && (strcmp(alg, "1.2.840.113549.1.1.11") == 0 || strcmp(alg, "1.2.840.113549.1.1.12") == 0 ||
                    strcmp(alg, "1.2.840.113549.1.1.13") == 0 || strncmp(alg, "1.2.840.10045.4.3", 17) == 0)) sha2++;
        name[0] = 0;
        CertGetNameString(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, 200);
        FileTimeToSystemTime(&c->pCertInfo->NotAfter, &na);
        outf("  %-50s until %04d-%02d-%02d  %s%s\r\n", u8(name), na.wYear, na.wMonth, na.wDay,
             alg ? alg : "?", isExpired ? "  EXPIRED" : "");
    }
    CertCloseStore(st, 0);
    outf("%d roots, %d expired, %d signed with SHA-256/ECDSA\r\n", total, expired, sha2);
}

/* ---- 8. WinINet ----------------------------------------------------------- */

static const WCHAR* TEST_URLS[] = {
    L"https://tls-v1-0.badssl.com:1010/",
    L"https://tls-v1-1.badssl.com:1011/",
    L"https://tls-v1-2.badssl.com:1012/",
    L"https://www.howsmyssl.com/a/check",
    L"https://api.github.com/zen",
    NULL
};

/* After a certificate error: does the TLS handshake itself work if the
   certificate isn't checked? Separates "old TLS" from "old root store". */
static void retry_ignoring_certs(HINTERNET inet, const WCHAR* url)
{
    URL_COMPONENTS uc;
    WCHAR host[128], path[256];
    HINTERNET c, r;
    DWORD sec = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID |
                SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_REVOCATION | SECURITY_FLAG_IGNORE_WRONG_USAGE;
    DWORD status = 0, len = sizeof(status);
    memset(&uc, 0, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host; uc.dwHostNameLength = 128;
    uc.lpszUrlPath = path; uc.dwUrlPathLength = 256;
    if (!InternetCrackUrl(url, 0, 0, &uc)) { outf("  (retry: can't parse URL, %lu)\r\n", GetLastError()); return; }
    c = InternetConnect(inet, host, uc.nPort, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    if (c == NULL) { outf("  (retry: connect failed %lu)\r\n", GetLastError()); return; }
    r = HttpOpenRequest(c, L"GET", path, NULL, NULL, NULL,
                        INTERNET_FLAG_SECURE | INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE |
                        INTERNET_FLAG_IGNORE_CERT_CN_INVALID | INTERNET_FLAG_IGNORE_CERT_DATE_INVALID, 0);
    if (r == NULL) { outf("  (retry: open request failed %lu)\r\n", GetLastError()); InternetCloseHandle(c); return; }
    InternetSetOption(r, INTERNET_OPTION_SECURITY_FLAGS, &sec, sizeof(sec));
    if (HttpSendRequest(r, NULL, 0, NULL, 0)) {
        HttpQueryInfo(r, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &status, &len, NULL);
        outf("  ignoring certificate problems: OK, HTTP %lu -> the handshake works; only trust failed\r\n", status);
    } else
        outf("  ignoring certificate problems: still FAILED, error %lu -> the TLS handshake itself fails\r\n", GetLastError());
    InternetCloseHandle(r);
    InternetCloseHandle(c);
}

static void probe_wininet(void)
{
    HINTERNET inet;
    int i;
    DWORD to = 20000;

    section("8. WinINet (the HTTPS stack IE and most apps use)");
    inet = InternetOpen(L"TlsProbe/" TEXT(VERSION), INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
    if (inet == NULL) { outf("InternetOpen failed (%lu)\r\n", GetLastError()); return; }
    InternetSetOption(inet, INTERNET_OPTION_CONNECT_TIMEOUT, &to, sizeof(to));
    InternetSetOption(inet, INTERNET_OPTION_RECEIVE_TIMEOUT, &to, sizeof(to));
    InternetSetOption(inet, INTERNET_OPTION_SEND_TIMEOUT, &to, sizeof(to));

    for (i = 0; TEST_URLS[i]; i++) {
        DWORD t0 = GetTickCount(), status = 0, len = sizeof(status), flags = 0, flen = sizeof(flags);
        HINTERNET h;
        outf("%s\r\n", u8(TEST_URLS[i]));
        h = InternetOpenUrl(inet, TEST_URLS[i], NULL, 0,
                            INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_PRAGMA_NOCACHE, 0);
        if (h == NULL) {
            DWORD err = GetLastError();
            outf("  FAILED: error %lu after %lu ms\r\n", err, GetTickCount() - t0);
            if ((err >= 12037 && err <= 12057) || err == 12169) retry_ignoring_certs(inet, TEST_URLS[i]);
            continue;
        }
        HttpQueryInfo(h, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &status, &len, NULL);
        InternetQueryOption(h, INTERNET_OPTION_SECURITY_FLAGS, &flags, &flen);
        outf("  OK: HTTP %lu after %lu ms, security flags 0x%08lx\r\n", status, GetTickCount() - t0, flags);
        {
            char body[260];
            DWORD got = 0;
            if (InternetReadFile(h, body, sizeof(body) - 1, &got) && got > 0) {
                DWORD k;
                body[got] = 0;
                for (k = 0; k < got; k++) if (body[k] == '\r' || body[k] == '\n') body[k] = ' ';
                outf("  body: %s\r\n", body);
            }
        }
        InternetCloseHandle(h);
    }
    InternetCloseHandle(inet);
}

/* ---- main ------------------------------------------------------------------ */

/* The by-hand secure socket can block (connect, handshake, recv), so it runs
   on its own thread; after 45 s the main thread closes its socket and moves on. */
static DWORD WINAPI secure_socket_thread(LPVOID unused)
{
    (void)unused;
#ifdef _MSC_VER
    __try { probe_secure_socket(); }
    __except (EXCEPTION_EXECUTE_HANDLER) { outf("\r\n!! secure socket test crashed (exception 0x%08lx)\r\n", GetExceptionCode()); }
#else
    probe_secure_socket();
#endif
    return 0;
}

static void run_secure_socket_capped(void)
{
    HANDLE t = CreateThread(NULL, 0, secure_socket_thread, NULL, 0, NULL);
    if (t == NULL) { out("couldn't start the secure socket test thread\r\n"); return; }
    if (WaitForSingleObject(t, 45000) == WAIT_TIMEOUT) {
        SOCKET s = g_probeSock;
        out("\r\n!! the secure socket test was still blocked after 45 s - the line above shows where. Giving up on it.\r\n");
        if (s != INVALID_SOCKET) closesocket(s);
        WaitForSingleObject(t, 5000);
    }
    CloseHandle(t);
}

/* Runs one section; a crash inside it is logged instead of ending the probe. */
typedef void (*probe_fn)(void);
static void run(probe_fn f, const char* name)
{
#ifdef _MSC_VER
    __try { f(); }
    __except (EXCEPTION_EXECUTE_HANDLER) { outf("\r\n!! %s crashed (exception 0x%08lx)\r\n", name, GetExceptionCode()); }
#else
    (void)name;
    f();
#endif
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPWSTR cmdLine, int show)
{
    WCHAR path[MAX_PATH], *slash, msg[400];
    (void)inst; (void)prev; (void)cmdLine; (void)show;

    if (MessageBox(NULL,
            L"TlsProbe records how TLS is set up on this device, so a modern TLS provider can be built for it.\r\n\r\n"
            L"It changes nothing: it only reads, and writes TlsProbe.txt next to this exe.\r\n\r\n"
            L"Connect to Wi-Fi first (it tests a few HTTPS sites). It takes up to 2 minutes.\r\n\r\nStart?",
            TITLE, MB_OKCANCEL | MB_ICONQUESTION | MB_SETFOREGROUND) != IDOK) return 0;

    GetModuleFileName(NULL, path, MAX_PATH);
    slash = wcsrchr(path, L'\\');
    if (slash) wcscpy(slash + 1, L"TlsProbe.txt");
    else wcscpy(path, L"\\TlsProbe.txt");
    g_log = CreateFile(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_log == INVALID_HANDLE_VALUE) {
        MessageBox(NULL, L"Couldn't create TlsProbe.txt next to the exe.", TITLE, MB_OK | MB_ICONERROR);
        return 1;
    }
    outf("TlsProbe %s\r\n", VERSION);

    SetCursor(LoadCursor(NULL, IDC_WAIT));
    run(probe_device, "device");
    /* The by-hand secure socket and the catalog first, while nothing else
       has loaded networking DLLs into this process. */
    run_secure_socket_capped();
    run(probe_catalog, "Winsock catalog");
    /* WinINet first, before this probe loads secur32/schannel itself: the
       modules present afterwards show what WinINet's TLS really uses. */
    section("0. WinINet");
    own_tls_modules("before any HTTPS");
    run(probe_wininet, "WinINet");
    section("0b. After the WinINet tests");
    own_tls_modules("after WinINet");
    run(probe_registry, "registry");
    run(probe_files, "files");
    run(probe_sspi, "SSPI");
    run(probe_exports, "exports");
    run(probe_processes, "processes");
    run(probe_certs, "certificates");
    out("\r\n==== done ====\r\n");
    SetCursor(NULL);
    CloseHandle(g_log);

    _snwprintf(msg, 399, L"Done. The results are in:\r\n%s\r\n\r\nCopy that file to your PC.", path);
    msg[399] = 0;
    MessageBox(NULL, msg, TITLE, MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
    return 0;
}
