/* CeTlsSpy.dll - a pass-through "secure sockets" layer that logs.
 *
 * Copyright (C) 2026 the CeTls authors. GPLv3 (see LICENSE).
 *
 * Phase 2 of CeTls. Windows CE does TLS for WinINet (and so for Internet
 * Explorer and most apps) in a Winsock layered service provider, ssllsp.dll,
 * registered at HKLM\Comm\WS2\LSP\SSL (Dll). CeTlsSpy.exe points that entry
 * at this DLL, which loads the real ssllsp.dll, forwards every call to it,
 * and logs what the applications ask for:
 *
 *   - socket options (SO_SECURE) and the SO_SSL_* control codes, decoded;
 *   - the certificate chain each certificate-check hook receives, and its
 *     verdict;
 *   - connects, closes, and how many bytes go each way (never the data).
 *
 * Nothing is changed on the way through. The log is CeTlsSpy.log next to
 * this DLL.
 */
#ifndef SPY_TEST
#include <winsock2.h>
#include <ws2spi.h>
#include <windows.h>
#include <wincrypt.h>
#endif
#include "sslsock.h"
#include <stdio.h>
#include <string.h>

#define SPY_VERSION    "1.0"
#define SPY_KEY        L"Software\\CeTls\\Spy"
#define MAX_TRACKED    64
#define MAX_LOG_BYTES  (512 * 1024)

/* ---- state ----------------------------------------------------------------- */

static HMODULE        g_self;
static WCHAR          g_logPath[MAX_PATH];
static char           g_proc[48];
static HANDLE         g_logMutex;
static HMODULE        g_real;
static LPWSPSTARTUP   g_realStartup;
static WSPPROC_TABLE  g_next;             /* the real provider's functions */
static int            g_haveNext;
static CRITICAL_SECTION g_lock;

/* Per-socket notes: is it secure, which certificate hook did the app set. */
typedef struct {
    SOCKET s;
    int secure;
    unsigned long sent, received;
    SSLVALIDATECERTFUNC appHook;
    LPVOID appArg;
} Tracked;
static Tracked g_sock[MAX_TRACKED];

/* ---- logging ------------------------------------------------------------- */

static void logline(const char* fmt, ...)
{
    char line[900];
    int n, m;
    va_list ap;
    SYSTEMTIME t;
    HANDLE f;
    DWORD w;

    GetLocalTime(&t);
    n = _snprintf(line, sizeof(line) - 3, "%02d:%02d:%02d.%03d %-14s %08lx  ",
                  t.wHour, t.wMinute, t.wSecond, t.wMilliseconds, g_proc, GetCurrentThreadId());
    if (n < 0) n = 0;
    va_start(ap, fmt);
    m = _vsnprintf(line + n, sizeof(line) - 3 - n, fmt, ap);
    va_end(ap);
    n = m < 0 ? (int)sizeof(line) - 3 : n + m;
    line[n++] = '\r';
    line[n++] = '\n';

    if (g_logMutex) WaitForSingleObject(g_logMutex, 2000);
    f = CreateFile(g_logPath, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        if (GetFileSize(f, NULL) < MAX_LOG_BYTES) {
            SetFilePointer(f, 0, NULL, FILE_END);
            WriteFile(f, line, n, &w, NULL);
        }
        CloseHandle(f);
    }
    if (g_logMutex) ReleaseMutex(g_logMutex);
}

/* ---- socket table ---------------------------------------------------------- */

static Tracked* find(SOCKET s, int create)
{
    int i, freeSlot = -1;
    for (i = 0; i < MAX_TRACKED; i++) {
        if (g_sock[i].s == s && s != 0) return &g_sock[i];
        if (g_sock[i].s == 0 && freeSlot < 0) freeSlot = i;
    }
    if (!create || freeSlot < 0) return NULL;
    memset(&g_sock[freeSlot], 0, sizeof(Tracked));
    g_sock[freeSlot].s = s;
    return &g_sock[freeSlot];
}

/* ---- certificate hook wrapper ---------------------------------------------- */

static void describe_cert(DWORD i, const BLOB* b)
{
    PCCERT_CONTEXT c;
    WCHAR subj[128], iss[128];
    char s8[128], i8[128];
    if (b == NULL || b->pBlobData == NULL) { logline("    cert %lu: (none)", i); return; }
    c = CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, b->pBlobData, b->cbSize);
    if (c == NULL) { logline("    cert %lu: %lu bytes, not parsable by crypt32 (%lu)", i, b->cbSize, GetLastError()); return; }
    subj[0] = iss[0] = 0;
    CertGetNameString(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, subj, 128);
    CertGetNameString(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, NULL, iss, 128);
    WideCharToMultiByte(CP_ACP, 0, subj, -1, s8, sizeof(s8), NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, iss, -1, i8, sizeof(i8), NULL, NULL);
    logline("    cert %lu: %lu bytes, \"%s\" issued by \"%s\", signed %s", i, b->cbSize, s8, i8,
            c->pCertInfo->SignatureAlgorithm.pszObjId ? c->pCertInfo->SignatureAlgorithm.pszObjId : "?");
    CertFreeCertificateContext(c);
}

/* The hook the real layer calls; pvArg is our Tracked entry. */
static int CALLBACK spy_validate(DWORD dwType, LPVOID pvArg, DWORD dwChainLen, LPBLOB pCertChain, DWORD dwFlags)
{
    Tracked* t = (Tracked*)pvArg;
    SSLVALIDATECERTFUNC hook;
    LPVOID arg;
    DWORD i;
    int r;

    EnterCriticalSection(&g_lock);
    hook = t ? t->appHook : NULL;
    arg = t ? t->appArg : NULL;
    LeaveCriticalSection(&g_lock);

    logline("  CERT HOOK called: type %lu, %lu certificate(s), flags 0x%lx%s", dwType, dwChainLen, dwFlags,
            (dwFlags & SSL_CERT_FLAG_ISSUER_UNKNOWN) ? " (ISSUER_UNKNOWN)" : "");
    for (i = 0; i < dwChainLen && i < 8; i++) describe_cert(i, pCertChain ? &pCertChain[i] : NULL);
    if (hook == NULL) { logline("  CERT HOOK: no application hook -> SSL_ERR_OKAY"); return SSL_ERR_OKAY; }
    r = hook(dwType, arg, dwChainLen, pCertChain, dwFlags);
    logline("  CERT HOOK: application answered %d%s", r,
            r == SSL_ERR_OKAY ? " (OKAY)" : r == SSL_ERR_CERT_UNKNOWN ? " (CERT_UNKNOWN)" :
            r == SSL_ERR_CERT_EXPIRED ? " (CERT_EXPIRED)" : r == SSL_ERR_NO_CERT ? " (NO_CERT)" : "");
    return r;
}

/* ---- wrapped provider functions --------------------------------------------- */

static const char* ssl_code_name(DWORD code)
{
    if ((code & SO_SSL_FAMILY_MASK) != SO_SSL_FAMILY) return NULL;
    switch (code) {
    case SO_SSL_GET_CAPABILITIES: return "SO_SSL_GET_CAPABILITIES";
    case SO_SSL_SET_FLAGS: return "SO_SSL_SET_FLAGS";
    case SO_SSL_GET_FLAGS: return "SO_SSL_GET_FLAGS";
    case SO_SSL_SET_PROTOCOLS: return "SO_SSL_SET_PROTOCOLS";
    case SO_SSL_GET_PROTOCOLS: return "SO_SSL_GET_PROTOCOLS";
    case SO_SSL_SET_CIPHERS: return "SO_SSL_SET_CIPHERS";
    case SO_SSL_GET_CIPHERS: return "SO_SSL_GET_CIPHERS";
    case SO_SSL_SET_CLIENT_OPTS: return "SO_SSL_SET_CLIENT_OPTS";
    case SO_SSL_GET_CLIENT_OPTS: return "SO_SSL_GET_CLIENT_OPTS";
    case SO_SSL_SET_VALIDATE_CERT_HOOK: return "SO_SSL_SET_VALIDATE_CERT_HOOK";
    case SO_SSL_GET_VALIDATE_CERT_HOOK: return "SO_SSL_GET_VALIDATE_CERT_HOOK";
    case SO_SSL_SET_AUTH_REQUEST_HOOK: return "SO_SSL_SET_AUTH_REQUEST_HOOK";
    case SO_SSL_SET_KEY_EXCH_HOOK: return "SO_SSL_SET_KEY_EXCH_HOOK";
    case SO_SSL_SET_SIGNATURE_HOOK: return "SO_SSL_SET_SIGNATURE_HOOK";
    case SO_SSL_PERFORM_HANDSHAKE: return "SO_SSL_PERFORM_HANDSHAKE";
    case SO_SSL_GET_CONNECTION_INFO: return "SO_SSL_GET_CONNECTION_INFO";
    case SO_SSL_SET_PEERNAME: return "SO_SSL_SET_PEERNAME";
    default: return "SO_SSL_(unknown)";
    }
}

static void log_dwords(const char* what, const void* buf, DWORD len)
{
    char text[200];
    int n = 0;
    DWORD i;
    const DWORD* d = (const DWORD*)buf;
    if (buf == NULL || len == 0) return;
    for (i = 0; i < len / 4 && i < 12 && n < 180; i++) n += _snprintf(text + n, sizeof(text) - n, " %08lx", d[i]);
    text[n < 0 ? 0 : n] = 0;
    logline("    %s (%lu bytes):%s", what, len, text);
}

static int WSPAPI spy_Ioctl(SOCKET s, DWORD code, LPVOID in, DWORD inLen, LPVOID out, DWORD outLen,
                            LPDWORD got, LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cr,
                            LPWSATHREADID tid, LPINT err)
{
    const char* name = ssl_code_name(code);
    SSLVALIDATECERTHOOK mine;
    LPVOID passIn = in;
    int r;

    if (name == NULL)
        return g_next.lpWSPIoctl(s, code, in, inLen, out, outLen, got, ov, cr, tid, err);

    logline("WSPIoctl socket %lx %s (in %lu, out %lu)", (unsigned long)s, name, inLen, outLen);
    if (code == SO_SSL_SET_PEERNAME && in != NULL && inLen > 0) {
        char peer[160];
        DWORD k, max = inLen < sizeof(peer) - 1 ? inLen : sizeof(peer) - 1;
        for (k = 0; k < max && ((char*)in)[k]; k++) peer[k] = ((char*)in)[k];
        peer[k] = 0;
        logline("    peer name \"%s\"", peer);
    } else if (code == SO_SSL_SET_VALIDATE_CERT_HOOK && in != NULL && inLen >= sizeof(SSLVALIDATECERTHOOK)) {
        /* Put our hook in front of the application's. */
        Tracked* t;
        EnterCriticalSection(&g_lock);
        t = find(s, 1);
        if (t) {
            t->appHook = ((LPSSLVALIDATECERTHOOK)in)->HookFunc;
            t->appArg = ((LPSSLVALIDATECERTHOOK)in)->pvArg;
            mine.HookFunc = spy_validate;
            mine.pvArg = t;
            passIn = &mine;
        }
        LeaveCriticalSection(&g_lock);
        logline("    application hook %p, arg %p%s", ((LPSSLVALIDATECERTHOOK)in)->HookFunc,
                ((LPSSLVALIDATECERTHOOK)in)->pvArg, t ? " (wrapped)" : " (table full, not wrapped)");
    } else if (in != NULL && inLen > 0) {
        log_dwords("in", in, inLen);
    }

    r = g_next.lpWSPIoctl(s, code, passIn, inLen, out, outLen, got, ov, cr, tid, err);
    logline("    -> %d, error %d, returned %lu", r, err ? *err : 0, got ? *got : 0);
    if (r == 0 && out != NULL && got != NULL && *got > 0) log_dwords("out", out, *got);
    return r;
}

static int WSPAPI spy_SetSockOpt(SOCKET s, int level, int opt, const char FAR* val, int len, LPINT err)
{
    int r = g_next.lpWSPSetSockOpt(s, level, opt, val, len, err);
    if (opt == SO_SECURE || (level == SOL_SOCKET && opt >= 0x2000 && opt < 0x2100)) {
        DWORD v = (val && len >= 4) ? *(const DWORD*)val : 0;
        logline("WSPSetSockOpt socket %lx level %d opt 0x%x%s value 0x%lx -> %d, error %d", (unsigned long)s, level, opt,
                opt == SO_SECURE ? " (SO_SECURE)" : "", v, r, err ? *err : 0);
        if (opt == SO_SECURE && r == 0) {
            Tracked* t;
            EnterCriticalSection(&g_lock);
            t = find(s, 1);
            if (t) t->secure = (v == SO_SEC_SSL);
            LeaveCriticalSection(&g_lock);
        }
    }
    return r;
}

static int WSPAPI spy_GetSockOpt(SOCKET s, int level, int opt, char FAR* val, LPINT len, LPINT err)
{
    int r = g_next.lpWSPGetSockOpt(s, level, opt, val, len, err);
    if (opt == SO_SECURE)
        logline("WSPGetSockOpt socket %lx SO_SECURE -> %d, value 0x%lx", (unsigned long)s, r,
                (r == 0 && val && len && *len >= 4) ? *(DWORD*)val : 0);
    return r;
}

static SOCKET WSPAPI spy_Socket(int af, int type, int proto, LPWSAPROTOCOL_INFOW pi, GROUP g, DWORD flags, LPINT err)
{
    SOCKET s = g_next.lpWSPSocket(af, type, proto, pi, g, flags, err);
    logline("WSPSocket af %d type %d proto %d flags 0x%lx -> %lx, error %d", af, type, proto, flags,
            (unsigned long)s, s == INVALID_SOCKET && err ? *err : 0);
    return s;
}

static int WSPAPI spy_Connect(SOCKET s, const struct sockaddr FAR* name, int len, LPWSABUF cin, LPWSABUF cout,
                              LPQOS sq, LPQOS gq, LPINT err)
{
    DWORD t0 = GetTickCount();
    int r = g_next.lpWSPConnect(s, name, len, cin, cout, sq, gq, err);
    if (name && name->sa_family == AF_INET && len >= (int)sizeof(struct sockaddr_in)) {
        const struct sockaddr_in* a = (const struct sockaddr_in*)name;
        const BYTE* ip = (const BYTE*)&a->sin_addr;
        logline("WSPConnect socket %lx %u.%u.%u.%u:%u -> %d, error %d, %lu ms", (unsigned long)s,
                ip[0], ip[1], ip[2], ip[3], ntohs(a->sin_port), r, err ? *err : 0, GetTickCount() - t0);
    } else
        logline("WSPConnect socket %lx family %d -> %d, error %d", (unsigned long)s, name ? name->sa_family : -1, r, err ? *err : 0);
    return r;
}

static int WSPAPI spy_Send(SOCKET s, LPWSABUF bufs, DWORD n, LPDWORD sent, DWORD flags, LPWSAOVERLAPPED ov,
                           LPWSAOVERLAPPED_COMPLETION_ROUTINE cr, LPWSATHREADID tid, LPINT err)
{
    int r = g_next.lpWSPSend(s, bufs, n, sent, flags, ov, cr, tid, err);
    Tracked* t;
    EnterCriticalSection(&g_lock);
    t = find(s, 0);
    if (t && r == 0 && sent) t->sent += *sent;
    LeaveCriticalSection(&g_lock);
    if (t && t->secure)
        logline("WSPSend socket %lx %lu bytes -> %d, error %d", (unsigned long)s, (r == 0 && sent) ? *sent : 0, r, err ? *err : 0);
    return r;
}

static int WSPAPI spy_Recv(SOCKET s, LPWSABUF bufs, DWORD n, LPDWORD got, LPDWORD flags, LPWSAOVERLAPPED ov,
                           LPWSAOVERLAPPED_COMPLETION_ROUTINE cr, LPWSATHREADID tid, LPINT err)
{
    int r = g_next.lpWSPRecv(s, bufs, n, got, flags, ov, cr, tid, err);
    Tracked* t;
    EnterCriticalSection(&g_lock);
    t = find(s, 0);
    if (t && r == 0 && got) t->received += *got;
    LeaveCriticalSection(&g_lock);
    if (t && t->secure)
        logline("WSPRecv socket %lx %lu bytes -> %d, error %d", (unsigned long)s, (r == 0 && got) ? *got : 0, r, err ? *err : 0);
    return r;
}

static int WSPAPI spy_CloseSocket(SOCKET s, LPINT err)
{
    Tracked* t;
    int r;
    EnterCriticalSection(&g_lock);
    t = find(s, 0);
    if (t) {
        logline("WSPCloseSocket socket %lx (secure %d, sent %lu, received %lu)", (unsigned long)s, t->secure, t->sent, t->received);
        t->s = 0;   /* free the slot; the hook context is no longer used after close */
    }
    LeaveCriticalSection(&g_lock);
    r = g_next.lpWSPCloseSocket(s, err);
    return r;
}

/* ---- entry point ----------------------------------------------------------- */

static void real_name(WCHAR* out, int cap)
{
    HKEY k;
    DWORD type, len = cap * sizeof(WCHAR);
    wcscpy(out, L"ssllsp.dll");
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, SPY_KEY, 0, 0, &k) == ERROR_SUCCESS) {
        if (RegQueryValueEx(k, L"RealLsp", NULL, &type, (BYTE*)out, &len) != ERROR_SUCCESS || type != REG_SZ || out[0] == 0)
            wcscpy(out, L"ssllsp.dll");
        RegCloseKey(k);
    }
}

int WSPAPI WSPStartup(WORD ver, LPWSPDATA data, LPWSAPROTOCOL_INFOW pi, WSPUPCALLTABLE up, LPWSPPROC_TABLE table)
{
    int r;
    char proto[80];

    if (g_realStartup == NULL) {
        WCHAR real[MAX_PATH];
        real_name(real, MAX_PATH);
        g_real = LoadLibrary(real);
        if (g_real) g_realStartup = (LPWSPSTARTUP)GetProcAddress(g_real, L"WSPStartup");
        if (g_realStartup == NULL) {
            logline("WSPStartup: can't load the real layer (%lu) - secure sockets unavailable in this process", GetLastError());
            return WSAEPROVIDERFAILEDINIT;
        }
    }

    r = g_realStartup(ver, data, pi, up, table);
    proto[0] = 0;
    if (pi) WideCharToMultiByte(CP_ACP, 0, pi->szProtocol, -1, proto, sizeof(proto), NULL, NULL);
    logline("WSPStartup version 0x%04x -> %d; protocol \"%s\" af %d type %d proto %d, chain length %d",
            ver, r, proto, pi ? pi->iAddressFamily : -1, pi ? pi->iSocketType : -1, pi ? pi->iProtocol : -1,
            pi ? pi->ProtocolChain.ChainLen : -1);
    if (r != 0 || table == NULL) return r;

    EnterCriticalSection(&g_lock);
    if (!g_haveNext) { g_next = *table; g_haveNext = 1; }
    else if (memcmp(&g_next, table, sizeof(g_next)) != 0) logline("  (note: a second, different function table; using the first)");
    LeaveCriticalSection(&g_lock);

    table->lpWSPIoctl = spy_Ioctl;
    table->lpWSPSetSockOpt = spy_SetSockOpt;
    table->lpWSPGetSockOpt = spy_GetSockOpt;
    table->lpWSPSocket = spy_Socket;
    table->lpWSPConnect = spy_Connect;
    table->lpWSPSend = spy_Send;
    table->lpWSPRecv = spy_Recv;
    table->lpWSPCloseSocket = spy_CloseSocket;
    return r;
}

/* For CeTlsSpy.exe's self-test. */
const char* CeTlsSpyVersion(void) { return SPY_VERSION; }

BOOL WINAPI DllMain(HANDLE inst, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        WCHAR exe[MAX_PATH], *slash, *name;
        g_self = (HMODULE)inst;
        InitializeCriticalSection(&g_lock);
        g_logMutex = CreateMutex(NULL, FALSE, L"CeTlsSpy.Log");
        GetModuleFileName(g_self, g_logPath, MAX_PATH);
        slash = wcsrchr(g_logPath, L'\\');
        if (slash) wcscpy(slash + 1, L"CeTlsSpy.log"); else wcscpy(g_logPath, L"\\CeTlsSpy.log");
        GetModuleFileName(NULL, exe, MAX_PATH);
        name = wcsrchr(exe, L'\\');
        WideCharToMultiByte(CP_ACP, 0, name ? name + 1 : exe, -1, g_proc, sizeof(g_proc), NULL, NULL);
        logline("loaded (CeTlsSpy %s)", SPY_VERSION);
    } else if (reason == DLL_PROCESS_DETACH) {
        if (g_logMutex) CloseHandle(g_logMutex);
    }
    return TRUE;
}
