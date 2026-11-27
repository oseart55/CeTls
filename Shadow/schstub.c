/* schstub.c - a stand-in schannel.dll that logs what callers ask for.
 *
 * Copyright (C) 2026 the CeTls authors. GPLv3 (see LICENSE).
 *
 * SchShadow.exe copies this DLL to \Windows\schannel.dll for about a minute,
 * so programs that load schannel.dll get this instead of the ROM copy. It
 * answers like SChannel up to the first handshake step, logging every call
 * and its arguments, then fails that step, so the caller (WinINet) gives up
 * cleanly. It implements no TLS. SchShadow.exe removes it straight after.
 *
 * Log: the path in HKLM\Software\CeTls\Shadow "Log" (set by SchShadow.exe),
 * else \Temp\SchStub.log.
 */
#include <windows.h>
#define SECURITY_WIN32
#include <sspi.h>
#include <schnlsp.h>
#include <stdio.h>
#include <string.h>

static WCHAR g_log[MAX_PATH];
static HANDLE g_mutex;
static char g_proc[48];

static void logline(const char* fmt, ...)
{
    char line[700];
    int n, m;
    va_list ap;
    SYSTEMTIME t;
    HANDLE f;
    DWORD w;
    GetLocalTime(&t);
    n = _snprintf(line, sizeof(line) - 3, "%02d:%02d:%02d.%03d stub %-14s ", t.wHour, t.wMinute, t.wSecond,
                  t.wMilliseconds, g_proc);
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
    static char b[4][200];
    static int k = 0;
    char* o = b[k];
    k = (k + 1) & 3;
    if (w == NULL) return "(null)";
    WideCharToMultiByte(CP_ACP, 0, w, -1, o, 200, NULL, NULL);
    return o;
}

static void log_bufdesc(const char* what, PSecBufferDesc d)
{
    unsigned long i;
    if (d == NULL) { logline("    %s: none", what); return; }
    logline("    %s: version %lu, %lu buffer(s)", what, d->ulVersion, d->cBuffers);
    for (i = 0; i < d->cBuffers && i < 8 && d->pBuffers; i++)
        logline("      [%lu] type %lu%s, %lu bytes, %s", i, d->pBuffers[i].BufferType & 0x0fffffff,
                (d->pBuffers[i].BufferType & SECBUFFER_READONLY) ? " (read-only)" : "",
                d->pBuffers[i].cbBuffer, d->pBuffers[i].pvBuffer ? "has memory" : "no memory");
}

/* ---- the package ----------------------------------------------------------- */

static PSecPkgInfoW make_pkg(void)
{
    static const WCHAR name[] = UNISP_NAME_W;
    static const WCHAR comment[] = L"CeTls stub (logging only)";
    BYTE* p = (BYTE*)LocalAlloc(LPTR, sizeof(SecPkgInfoW) + sizeof(name) + sizeof(comment));
    PSecPkgInfoW info = (PSecPkgInfoW)p;
    if (p == NULL) return NULL;
    info->fCapabilities = 0x000005b3;     /* what the ROM SChannel reports */
    info->wVersion = 1;
    info->wRPCID = 14;
    info->cbMaxToken = 32768;
    info->Name = (SEC_WCHAR*)(p + sizeof(SecPkgInfoW));
    memcpy(info->Name, name, sizeof(name));
    info->Comment = (SEC_WCHAR*)(p + sizeof(SecPkgInfoW) + sizeof(name));
    memcpy(info->Comment, comment, sizeof(comment));
    return info;
}

SECURITY_STATUS SEC_ENTRY EnumerateSecurityPackagesW(unsigned long* count, PSecPkgInfoW* pkgs)
{
    logline("EnumerateSecurityPackagesW");
    if (count) *count = 1;
    if (pkgs) *pkgs = make_pkg();
    return SEC_E_OK;
}

SECURITY_STATUS SEC_ENTRY QuerySecurityPackageInfoW(SEC_WCHAR* name, PSecPkgInfoW* pkg)
{
    logline("QuerySecurityPackageInfoW(\"%s\")", a8(name));
    if (pkg) *pkg = make_pkg();
    return SEC_E_OK;
}

SECURITY_STATUS SEC_ENTRY FreeContextBuffer(void* p)
{
    if (p) LocalFree(p);
    return SEC_E_OK;
}

SECURITY_STATUS SEC_ENTRY AcquireCredentialsHandleW(SEC_WCHAR* principal, SEC_WCHAR* package, unsigned long use,
                                                     void* logonId, void* authData, SEC_GET_KEY_FN getKey,
                                                     void* getKeyArg, PCredHandle cred, PTimeStamp expiry)
{
    (void)logonId; (void)getKey; (void)getKeyArg;
    logline("AcquireCredentialsHandleW(principal \"%s\", package \"%s\", use 0x%lx)", a8(principal), a8(package), use);
    if (authData) {
        SCHANNEL_CRED* c = (SCHANNEL_CRED*)authData;
        unsigned long i;
        logline("    SCHANNEL_CRED: version %lu, %lu cert(s), root store %p, %lu mapper(s), %lu alg(s)",
                c->dwVersion, c->cCreds, c->hRootStore, c->cMappers, c->cSupportedAlgs);
        logline("    protocols 0x%08lx, cipher strength %lu..%lu, session lifespan %lu, flags 0x%08lx",
                c->grbitEnabledProtocols, c->dwMinimumCipherStrength, c->dwMaximumCipherStrength,
                c->dwSessionLifespan, c->dwFlags);
        for (i = 0; i < c->cSupportedAlgs && i < 16 && c->palgSupportedAlgs; i++)
            logline("    alg 0x%04x", c->palgSupportedAlgs[i]);
    } else
        logline("    no SCHANNEL_CRED");
    if (cred) { cred->dwLower = 0x5c5c; cred->dwUpper = 1; }
    if (expiry) { expiry->LowPart = 0xffffffff; expiry->HighPart = 0x7fffffff; }
    return SEC_E_OK;
}

SECURITY_STATUS SEC_ENTRY FreeCredentialsHandle(PCredHandle cred)
{
    logline("FreeCredentialsHandle");
    (void)cred;
    return SEC_E_OK;
}

SECURITY_STATUS SEC_ENTRY QueryCredentialsAttributesW(PCredHandle cred, unsigned long attr, void* buf)
{
    (void)cred; (void)buf;
    logline("QueryCredentialsAttributesW(attribute %lu)", attr);
    return SEC_E_UNSUPPORTED_FUNCTION;
}

SECURITY_STATUS SEC_ENTRY InitializeSecurityContextW(PCredHandle cred, PCtxtHandle ctx, SEC_WCHAR* target,
                                                      unsigned long req, unsigned long r1, unsigned long rep,
                                                      PSecBufferDesc in, unsigned long r2, PCtxtHandle newCtx,
                                                      PSecBufferDesc out, unsigned long* attrs, PTimeStamp expiry)
{
    (void)cred; (void)r1; (void)r2; (void)newCtx; (void)attrs; (void)expiry;
    logline("InitializeSecurityContextW(context %s, target \"%s\", requests 0x%08lx, data rep %lu)",
            ctx ? "existing" : "new", a8(target), req, rep);
    log_bufdesc("input", in);
    log_bufdesc("output", out);
    logline("    -> SEC_E_INTERNAL_ERROR (stub: no TLS here)");
    return SEC_E_INTERNAL_ERROR;
}

SECURITY_STATUS SEC_ENTRY AcceptSecurityContext(PCredHandle a, PCtxtHandle b, PSecBufferDesc c, unsigned long d,
                                                 unsigned long e, PCtxtHandle f, PSecBufferDesc g,
                                                 unsigned long* h, PTimeStamp i)
{
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i;
    logline("AcceptSecurityContext");
    return SEC_E_UNSUPPORTED_FUNCTION;
}

SECURITY_STATUS SEC_ENTRY DeleteSecurityContext(PCtxtHandle ctx)
{
    (void)ctx;
    logline("DeleteSecurityContext");
    return SEC_E_OK;
}

SECURITY_STATUS SEC_ENTRY ApplyControlToken(PCtxtHandle ctx, PSecBufferDesc in)
{
    (void)ctx;
    logline("ApplyControlToken");
    log_bufdesc("token", in);
    return SEC_E_UNSUPPORTED_FUNCTION;
}

SECURITY_STATUS SEC_ENTRY QueryContextAttributesW(PCtxtHandle ctx, unsigned long attr, void* buf)
{
    (void)ctx; (void)buf;
    logline("QueryContextAttributesW(attribute 0x%lx)", attr);
    return SEC_E_UNSUPPORTED_FUNCTION;
}

static SECURITY_STATUS SEC_ENTRY stub_ctx(PCtxtHandle ctx)
{
    (void)ctx;
    logline("Impersonate/RevertSecurityContext");
    return SEC_E_UNSUPPORTED_FUNCTION;
}

static SECURITY_STATUS SEC_ENTRY stub_complete(PCtxtHandle ctx, PSecBufferDesc d)
{
    (void)ctx;
    logline("CompleteAuthToken");
    log_bufdesc("token", d);
    return SEC_E_UNSUPPORTED_FUNCTION;
}

static SECURITY_STATUS SEC_ENTRY stub_sign(PCtxtHandle ctx, unsigned long q, PSecBufferDesc d, unsigned long seq)
{
    (void)ctx; (void)q; (void)seq;
    logline("MakeSignature / EncryptMessage-style call");
    log_bufdesc("message", d);
    return SEC_E_UNSUPPORTED_FUNCTION;
}

static SECURITY_STATUS SEC_ENTRY stub_verify(PCtxtHandle ctx, PSecBufferDesc d, unsigned long seq, unsigned long* q)
{
    (void)ctx; (void)seq; (void)q;
    logline("VerifySignature / DecryptMessage-style call");
    log_bufdesc("message", d);
    return SEC_E_UNSUPPORTED_FUNCTION;
}

SECURITY_STATUS SEC_ENTRY SealMessage(PCtxtHandle ctx, unsigned long q, PSecBufferDesc d, unsigned long seq)
{
    logline("SealMessage (export)");
    return stub_sign(ctx, q, d, seq);
}

SECURITY_STATUS SEC_ENTRY UnsealMessage(PCtxtHandle ctx, PSecBufferDesc d, unsigned long seq, unsigned long* q)
{
    logline("UnsealMessage (export)");
    return stub_verify(ctx, d, seq, q);
}

/* ---- the ANSI side (what WinINet asks for) ---------------------------------- */

static const char* s8(const char* a) { return a ? a : "(null)"; }

/* SecPkgInfoA: same layout as the W one, with char strings. */
typedef struct { unsigned long fCapabilities; unsigned short wVersion, wRPCID; unsigned long cbMaxToken;
                 char* Name; char* Comment; } PkgInfoA;

static PkgInfoA* make_pkg_a(void)
{
    static const char name[] = "Microsoft Unified Security Protocol Provider";
    static const char comment[] = "CeTls stub (logging only)";
    BYTE* p = (BYTE*)LocalAlloc(LPTR, sizeof(PkgInfoA) + sizeof(name) + sizeof(comment));
    PkgInfoA* info = (PkgInfoA*)p;
    if (p == NULL) return NULL;
    info->fCapabilities = 0x000005b3;
    info->wVersion = 1;
    info->wRPCID = 14;
    info->cbMaxToken = 32768;
    info->Name = (char*)(p + sizeof(PkgInfoA));
    memcpy(info->Name, name, sizeof(name));
    info->Comment = (char*)(p + sizeof(PkgInfoA) + sizeof(name));
    memcpy(info->Comment, comment, sizeof(comment));
    return info;
}

SECURITY_STATUS SEC_ENTRY Stub_EnumerateSecurityPackagesA(unsigned long* count, PkgInfoA** pkgs)
{
    logline("EnumerateSecurityPackagesA");
    if (count) *count = 1;
    if (pkgs) *pkgs = make_pkg_a();
    return SEC_E_OK;
}

SECURITY_STATUS SEC_ENTRY Stub_QuerySecurityPackageInfoA(char* name, PkgInfoA** pkg)
{
    logline("QuerySecurityPackageInfoA(\"%s\")", s8(name));
    if (pkg) *pkg = make_pkg_a();
    return SEC_E_OK;
}

static void log_cred(void* authData)
{
    if (authData) {
        SCHANNEL_CRED* c = (SCHANNEL_CRED*)authData;
        unsigned long i;
        logline("    SCHANNEL_CRED: version %lu, %lu cert(s), root store %p, %lu mapper(s), %lu alg(s)",
                c->dwVersion, c->cCreds, c->hRootStore, c->cMappers, c->cSupportedAlgs);
        logline("    protocols 0x%08lx, cipher strength %lu..%lu, session lifespan %lu, flags 0x%08lx",
                c->grbitEnabledProtocols, c->dwMinimumCipherStrength, c->dwMaximumCipherStrength,
                c->dwSessionLifespan, c->dwFlags);
        for (i = 0; i < c->cSupportedAlgs && i < 16 && c->palgSupportedAlgs; i++)
            logline("    alg 0x%04x", c->palgSupportedAlgs[i]);
    } else
        logline("    no SCHANNEL_CRED");
}

SECURITY_STATUS SEC_ENTRY Stub_AcquireCredentialsHandleA(char* principal, char* package, unsigned long use,
                                                          void* logonId, void* authData, SEC_GET_KEY_FN getKey,
                                                          void* getKeyArg, PCredHandle cred, PTimeStamp expiry)
{
    (void)logonId; (void)getKey; (void)getKeyArg;
    logline("AcquireCredentialsHandleA(principal \"%s\", package \"%s\", use 0x%lx)", s8(principal), s8(package), use);
    log_cred(authData);
    if (cred) { cred->dwLower = 0x5c5c; cred->dwUpper = 1; }
    if (expiry) { expiry->LowPart = 0xffffffff; expiry->HighPart = 0x7fffffff; }
    return SEC_E_OK;
}

SECURITY_STATUS SEC_ENTRY Stub_QueryCredentialsAttributesA(PCredHandle cred, unsigned long attr, void* buf)
{
    (void)cred; (void)buf;
    logline("QueryCredentialsAttributesA(attribute %lu)", attr);
    return SEC_E_UNSUPPORTED_FUNCTION;
}

SECURITY_STATUS SEC_ENTRY Stub_InitializeSecurityContextA(PCredHandle cred, PCtxtHandle ctx, char* target,
                                                           unsigned long req, unsigned long r1, unsigned long rep,
                                                           PSecBufferDesc in, unsigned long r2, PCtxtHandle newCtx,
                                                           PSecBufferDesc out, unsigned long* attrs, PTimeStamp expiry)
{
    (void)r1; (void)r2; (void)newCtx; (void)attrs; (void)expiry;
    logline("InitializeSecurityContextA(credential %s, context %s, target \"%s\", requests 0x%08lx, data rep %lu)",
            cred ? "given" : "none", ctx ? "existing" : "new", s8(target), req, rep);
    log_bufdesc("input", in);
    log_bufdesc("output", out);
    logline("    -> SEC_E_INTERNAL_ERROR (stub: no TLS here)");
    return SEC_E_INTERNAL_ERROR;
}

SECURITY_STATUS SEC_ENTRY Stub_QueryContextAttributesA(PCtxtHandle ctx, unsigned long attr, void* buf)
{
    (void)ctx; (void)buf;
    logline("QueryContextAttributesA(attribute 0x%lx)", attr);
    return SEC_E_UNSUPPORTED_FUNCTION;
}

static SECURITY_STATUS SEC_ENTRY stub_token(PCtxtHandle ctx, void** token)
{
    (void)ctx; if (token) *token = NULL;
    logline("QuerySecurityContextToken");
    return SEC_E_UNSUPPORTED_FUNCTION;
}

/* ---- the function table ------------------------------------------------------ */

static SecurityFunctionTableW g_table;

PSecurityFunctionTableW SEC_ENTRY InitSecurityInterfaceW(void)
{
    logline("InitSecurityInterfaceW");
    memset(&g_table, 0, sizeof(g_table));
    g_table.dwVersion = 1;    /* what the ROM SChannel reports; CE's sspi.h has no name for it */
    g_table.EnumerateSecurityPackagesW = EnumerateSecurityPackagesW;
    g_table.QueryCredentialsAttributesW = QueryCredentialsAttributesW;
    g_table.AcquireCredentialsHandleW = AcquireCredentialsHandleW;
    g_table.FreeCredentialsHandle = FreeCredentialsHandle;
    g_table.InitializeSecurityContextW = InitializeSecurityContextW;
    g_table.AcceptSecurityContext = AcceptSecurityContext;
    g_table.CompleteAuthToken = stub_complete;
    g_table.DeleteSecurityContext = DeleteSecurityContext;
    g_table.ApplyControlToken = ApplyControlToken;
    g_table.QueryContextAttributesW = QueryContextAttributesW;
    g_table.ImpersonateSecurityContext = stub_ctx;
    g_table.RevertSecurityContext = stub_ctx;
    g_table.MakeSignature = stub_sign;
    g_table.VerifySignature = stub_verify;
    g_table.FreeContextBuffer = FreeContextBuffer;
    g_table.QuerySecurityPackageInfoW = QuerySecurityPackageInfoW;
    g_table.Reserved3 = (void*)SealMessage;     /* SealMessage / UnsealMessage in older SSPI */
    g_table.Reserved4 = (void*)UnsealMessage;
    g_table.EncryptMessage = stub_sign;
    g_table.DecryptMessage = stub_verify;
    return &g_table;
}

/* The ANSI table, slot by slot in the order of the CE SDK's SecurityFunctionTableA
 * (field names differ between SDKs, so it is filled by position). */
static struct { unsigned long dwVersion; void* fn[26]; } g_table_a;

PSecurityFunctionTableA SEC_ENTRY InitSecurityInterfaceA(void)
{
    void** f = g_table_a.fn;
    logline("InitSecurityInterfaceA");
    memset(&g_table_a, 0, sizeof(g_table_a));
    g_table_a.dwVersion = 1;
    f[0]  = (void*)Stub_EnumerateSecurityPackagesA;
    f[1]  = (void*)Stub_QueryCredentialsAttributesA;
    f[2]  = (void*)Stub_AcquireCredentialsHandleA;
    f[3]  = (void*)FreeCredentialsHandle;
    /* f[4] Reserved2 */
    f[5]  = (void*)Stub_InitializeSecurityContextA;
    f[6]  = (void*)AcceptSecurityContext;
    f[7]  = (void*)stub_complete;
    f[8]  = (void*)DeleteSecurityContext;
    f[9]  = (void*)ApplyControlToken;
    f[10] = (void*)Stub_QueryContextAttributesA;
    f[11] = (void*)stub_ctx;
    f[12] = (void*)stub_ctx;
    f[13] = (void*)stub_sign;
    f[14] = (void*)stub_verify;
    f[15] = (void*)FreeContextBuffer;
    f[16] = (void*)Stub_QuerySecurityPackageInfoA;
    f[17] = (void*)SealMessage;                  /* Reserved3 */
    f[18] = (void*)UnsealMessage;                /* Reserved4 */
    /* f[19..22] Reserved5..8 */
    f[23] = (void*)stub_token;
    f[24] = (void*)stub_sign;                    /* EncryptMessage */
    f[25] = (void*)stub_verify;                  /* DecryptMessage */
    return (PSecurityFunctionTableA)&g_table_a;
}

/* SChannel's own helpers: logged; they report failure. */
BOOL WINAPI Stub_SslCrackCertificate(void* a, DWORD b, DWORD c, void* d)
{
    (void)a; (void)c; (void)d;
    logline("SslCrackCertificate(%lu bytes)", b);
    return FALSE;
}
void WINAPI Stub_SslFreeCertificate(void* a) { (void)a; logline("SslFreeCertificate"); }
DWORD WINAPI Stub_SslGetMaximumKeySize(DWORD a) { (void)a; logline("SslGetMaximumKeySize"); return 128; }
BOOL WINAPI Stub_SslGetDefaultIssuers(void* a, DWORD* b) { (void)a; (void)b; logline("SslGetDefaultIssuers"); return FALSE; }

/* Lets SchShadow.exe tell this stub from the ROM SChannel. */
DWORD WINAPI SchStubMarker(void) { return 0x5C5CC5C5; }

BOOL WINAPI DllMain(HANDLE inst, DWORD reason, LPVOID reserved)
{
    (void)inst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        HKEY k;
        DWORD type, len = sizeof(g_log);
        WCHAR exe[MAX_PATH], *name;
        wcscpy(g_log, L"\\Temp\\SchStub.log");
        if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, L"Software\\CeTls\\Shadow", 0, 0, &k) == ERROR_SUCCESS) {
            if (RegQueryValueEx(k, L"Log", NULL, &type, (BYTE*)g_log, &len) != ERROR_SUCCESS || type != REG_SZ)
                wcscpy(g_log, L"\\Temp\\SchStub.log");
            RegCloseKey(k);
        }
        g_mutex = CreateMutex(NULL, FALSE, L"CeTlsShadow.Log");
        GetModuleFileName(NULL, exe, MAX_PATH);
        name = wcsrchr(exe, L'\\');
        WideCharToMultiByte(CP_ACP, 0, name ? name + 1 : exe, -1, g_proc, sizeof(g_proc), NULL, NULL);
        logline("loaded as schannel.dll");
    }
    return TRUE;
}
