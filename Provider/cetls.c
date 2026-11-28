/* cetls.c - CeTls: a schannel.dll for Windows CE / Windows Mobile backed by wolfSSL.
 *
 * Copyright (C) 2026 the CeTls authors. GPLv3 (see LICENSE). wolfSSL is GPLv3.
 *
 * Installed as \Windows\schannel.dll, where it stands in for the ROM SChannel
 * (a RAM file in \Windows shadows a ROM module of the same name). It answers
 * the SSPI calls WinINet makes (logged by SchShadow 1.1):
 *
 *   InitSecurityInterfaceA/W, EnumerateSecurityPackagesA/W, QuerySecurityPackageInfoA/W,
 *   AcquireCredentialsHandleA/W, InitializeSecurityContextA/W (client handshake),
 *   EncryptMessage/DecryptMessage (= SealMessage/UnsealMessage), QueryContextAttributesA/W,
 *   ApplyControlToken (shutdown), DeleteSecurityContext, FreeCredentialsHandle, FreeContextBuffer.
 *
 * What it changes for callers: TLS 1.2 (AES-GCM, ChaCha20, ECDHE) and SNI, with
 * TLS 1.0 / 1.1 kept as a fallback. What it keeps: WinINet asks for manual
 * certificate validation, so - like the ROM SChannel - this DLL doesn't decide
 * trust. It hands the server's whole chain to the caller (REMOTE_CERT_CONTEXT),
 * and WinINet checks it against the device's ROOT store as before.
 *
 * Data is handed to wolfSSL in whole TLS records only, so the incomplete-message
 * and extra-data answers are exactly SChannel's: nothing is ever consumed twice.
 *
 * Log (connection summaries and errors; never data): the path in
 * HKLM\Software\CeTls "Log", if set.
 */
#ifdef CETLS_HOST_TEST
#include "hosttest.h"           /* desktop test build: see Provider/test */
#else
#define SECURITY_WIN32
#include <windows.h>
#include <wincrypt.h>
#include <sspi.h>
#include <schnlsp.h>
#endif
#include <stdio.h>
#include <string.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/error-ssl.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/internal.h>        /* InitSuitesHashSigAlgo: RSA-only signature algorithms */

#define CETLS_VERSION 0x00010201          /* 1.2.1 */
#define CETLS_VERSION_TEXT "1.2.1"

#define CRED_MAGIC 0x43544c43             /* 'CTLC' */
#define CTX_MAGIC  0x43544c58             /* 'CTLX' */

#ifndef SP_PROT_TLS1_1_CLIENT
#define SP_PROT_TLS1_1_CLIENT 0x00000200
#endif
#ifndef SP_PROT_TLS1_2_CLIENT
#define SP_PROT_TLS1_2_CLIENT 0x00000800
#endif
#ifndef SEC_E_INVALID_PARAMETER
#define SEC_E_INVALID_PARAMETER ((SECURITY_STATUS)0x8009035D)
#endif
#ifndef SEC_E_NO_CREDENTIALS
#define SEC_E_NO_CREDENTIALS ((SECURITY_STATUS)0x8009030E)
#endif
#ifndef SECBUFFER_ATTRMASK
#define SECBUFFER_ATTRMASK 0xF0000000
#endif
#ifndef SECPKG_ATTR_SUPPORTED_PROTOCOLS
#define SECPKG_ATTR_SUPPORTED_PROTOCOLS 0x58
#endif

/* Header and trailer room we ask callers for (STREAM_SIZES). Every record
 * wolfSSL writes is at least data + 21 bytes (TLS 1.2 ChaCha20) and at most
 * data + 57 (TLS 1.2 AES-CBC with SHA-1 MAC and full padding), so a 21-byte
 * header and a 64-byte trailer always hold it. */
#define STREAM_HEADER  21
#define STREAM_TRAILER 64
#define MAX_MESSAGE    16384
#define MAX_PLAIN      (16384 + 2048)

static const char PACKAGE_A[] = "Microsoft Unified Security Protocol Provider";
static const WCHAR PACKAGE_W[] = L"Microsoft Unified Security Protocol Provider";
static const char COMMENT_A[] = "CeTls " CETLS_VERSION_TEXT " (wolfSSL)";
static const WCHAR COMMENT_W[] = L"CeTls " L"1.2.1" L" (wolfSSL)";

/* RSA-authenticated suites only (see user_settings.h), strongest first; static
 * RSA and CBC last, for old servers. */
/* TLS 1.3 first; then TLS 1.2 with forward secrecy (RSA certificates only);
 * then static-RSA suites, which only old servers still pick. */
static const char CIPHERS[] =
    "TLS13-AES128-GCM-SHA256:TLS13-CHACHA20-POLY1305-SHA256:TLS13-AES256-GCM-SHA384:"
    "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-RSA-AES128-SHA256:ECDHE-RSA-AES256-SHA384:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:"
    "AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA256:AES256-SHA256:AES128-SHA:AES256-SHA";

typedef struct {
    DWORD magic;
    DWORD protocols, flags;
} Cred;

typedef struct {
    DWORD magic;
    WOLFSSL* ssl;
    char host[256];
    int open;                 /* handshake done */
    int shutdown;             /* ApplyControlToken(SCHANNEL_SHUTDOWN) seen */
    int sentClose;            /* our close_notify has been handed out */
    int closed;               /* no more data either way */
    /* the current call's input (whole records only) and output */
    const BYTE* in;
    DWORD inLen, inPos;
    BYTE* out;
    DWORD outLen, outCap;
    BYTE* plain;              /* MAX_PLAIN scratch for DecryptMessage */
    int chainLogged;
    HCERTSTORE store;         /* the server's chain, kept open for the connection's life */
    DWORD attrsSeen[4];       /* trace: which QueryContextAttributes calls were logged */
    int encLogged, decLogged; /* trace: first Encrypt/Decrypt layout logged */
    PCCERT_CONTEXT leaf;
    DWORD started;            /* GetTickCount at the first call */
    /* Input held across calls (see decrypt2): bytes already processed that the
     * caller may hand over again, the start of a record the caller dropped, and
     * plaintext that came with the handshake's last flight. */
    BYTE* skip;
    DWORD skipLen;
    BYTE* tail;
    DWORD tailLen;
    BYTE* early;
    DWORD earlyLen;
} Ctx;

static CRITICAL_SECTION g_lock;

/* Resumption: the last session per host, so the next connection to it skips the
 * full handshake (a TLS 1.3 ticket or a TLS 1.2 session). Guarded by g_lock. */
#define SESSIONS 16
static struct { char host[256]; WOLFSSL_SESSION* sess; } g_sess[SESSIONS];
static int g_sessNext;
static WOLFSSL_CTX* g_ctx;
static int g_inited;
static WCHAR g_log[MAX_PATH];
static char g_proc[40];

/* ---- log ------------------------------------------------------------------- */

static void logline(const char* fmt, ...)
{
    char line[600];
    int n, m;
    va_list ap;
    SYSTEMTIME t;
    HANDLE f, mx;
    DWORD w;
#ifdef CETLS_HOST_TEST
    va_start(ap, fmt); fputs("cetls: ", stderr); vfprintf(stderr, fmt, ap); fputs("\n", stderr); va_end(ap);
    (void)line; (void)n; (void)m; (void)t; (void)f; (void)mx; (void)w;
    return;
#endif
    if (g_log[0] == 0) return;
    GetLocalTime(&t);
    n = _snprintf(line, sizeof(line) - 3, "%04d-%02d-%02d %02d:%02d:%02d %-12s ", t.wYear, t.wMonth, t.wDay,
                  t.wHour, t.wMinute, t.wSecond, g_proc);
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
        DWORD size = GetFileSize(f, NULL);
        if (size != 0xFFFFFFFF && size > 256 * 1024) {      /* keep it small: start again */
            SetFilePointer(f, 0, NULL, FILE_BEGIN);
            SetEndOfFile(f);
        }
        SetFilePointer(f, 0, NULL, FILE_END);
        WriteFile(f, line, n, &w, NULL);
        CloseHandle(f);
    }
    if (mx) { ReleaseMutex(mx); CloseHandle(mx); }
}

static void read_settings(void)
{
    HKEY k;
    DWORD type, len = sizeof(g_log);
    g_log[0] = 0;
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, L"Software\\CeTls", 0, 0, &k) == ERROR_SUCCESS) {
        if (RegQueryValueEx(k, L"Log", NULL, &type, (BYTE*)g_log, &len) != ERROR_SUCCESS || type != REG_SZ)
            g_log[0] = 0;
        g_log[MAX_PATH - 1] = 0;
        RegCloseKey(k);
    }
}

static int verbose(void);

/* Trace (Verbose only): 1 the first time entry point `id` is called in this process. */
static char g_seen[64];
static int first(int id)
{
    if (!verbose()) return 0;
    if (id < 0 || id >= (int)sizeof(g_seen) || g_seen[id]) return 0;
    g_seen[id] = 1;
    return 1;
}

static DWORD reg_dword(const WCHAR* name)
{
    HKEY k;
    DWORD v = 0, type, len = sizeof(v);
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, L"Software\\CeTls", 0, 0, &k) == ERROR_SUCCESS) {
        if (RegQueryValueEx(k, name, NULL, &type, (BYTE*)&v, &len) != ERROR_SUCCESS || type != REG_DWORD) v = 0;
        RegCloseKey(k);
    }
    return v;
}

/* HKLM\Software\CeTls "Verbose" = 1: log every call, buffer layout and
 * certificate chain, for diagnosing. Otherwise one line per connection and errors.
 * Read once per process. */
static int g_verbose = -1;
static int verbose(void)
{
    if (g_verbose < 0) g_verbose = reg_dword(L"Verbose") != 0;
    return g_verbose;
}

/* ---- wolfSSL setup ---------------------------------------------------------- */

static int recv_cb(WOLFSSL* ssl, char* buf, int sz, void* arg)
{
    Ctx* c = (Ctx*)arg;
    DWORD n;
    (void)ssl;
    if (c->inPos >= c->inLen) return WOLFSSL_CBIO_ERR_WANT_READ;
    n = c->inLen - c->inPos;
    if (n > (DWORD)sz) n = (DWORD)sz;
    memcpy(buf, c->in + c->inPos, n);
    c->inPos += n;
    return (int)n;
}

static int send_cb(WOLFSSL* ssl, char* buf, int sz, void* arg)
{
    Ctx* c = (Ctx*)arg;
    (void)ssl;
    if (c->outLen + (DWORD)sz > c->outCap) {
        DWORD cap = c->outCap ? c->outCap : 4096;
        BYTE* p;
        while (cap < c->outLen + (DWORD)sz) cap *= 2;
        p = (BYTE*)realloc(c->out, cap);
        if (p == NULL) return WOLFSSL_CBIO_ERR_GENERAL;
        c->out = p;
        c->outCap = cap;
    }
    memcpy(c->out + c->outLen, buf, sz);
    c->outLen += sz;
    return sz;
}

static int init_wolfssl(void)
{
    int ok;
    EnterCriticalSection(&g_lock);
    if (!g_inited) {
        g_inited = 1;
        if (wolfSSL_Init() == WOLFSSL_SUCCESS) {
            g_ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
            if (g_ctx) {
                wolfSSL_CTX_set_verify(g_ctx, WOLFSSL_VERIFY_NONE, NULL);   /* the caller validates (manual validation) */
                if (wolfSSL_CTX_SetMinVersion(g_ctx, WOLFSSL_TLSV1) != WOLFSSL_SUCCESS)
                    logline("allowing TLS 1.0 failed - TLS 1.1 and 1.2 only");
                if (wolfSSL_CTX_set_cipher_list(g_ctx, CIPHERS) != WOLFSSL_SUCCESS)
                    logline("setting the cipher list failed - using wolfSSL's defaults");
                if (reg_dword(L"NoTls13")) {
                    wolfSSL_CTX_set_options(g_ctx, WOLFSSL_OP_NO_TLSv1_3);
                    logline("TLS 1.3 off (NoTls13)");
                }
                /* Only RSA signature algorithms: servers that also have an ECDSA
                 * certificate then send their RSA one, which crypt32 can check. */
                if (g_ctx->suites)
                    InitSuitesHashSigAlgo(g_ctx->suites->hashSigAlgo, SIG_RSA, 1, 1, 0, &g_ctx->suites->hashSigAlgoSz);
                {
                    int groups[] = { WOLFSSL_X25519MLKEM768, WOLFSSL_ECC_X25519, WOLFSSL_ECC_SECP256R1, WOLFSSL_ECC_SECP384R1 };
                    if (wolfSSL_CTX_set_groups(g_ctx, groups, 4) != WOLFSSL_SUCCESS)
                        logline("setting the key exchange groups failed - using wolfSSL's defaults");
                }
                wolfSSL_CTX_SetIORecv(g_ctx, recv_cb);
                wolfSSL_CTX_SetIOSend(g_ctx, send_cb);
            } else
                logline("wolfSSL_CTX_new failed");
        } else
            logline("wolfSSL_Init failed");
    }
    ok = g_ctx != NULL;
    LeaveCriticalSection(&g_lock);
    return ok;
}

/* ---- resumption ---------------------------------------------------------------- */

/* A private copy of the cached session for host (free it), or NULL. */
static WOLFSSL_SESSION* sess_get(const char* host)
{
    WOLFSSL_SESSION* copy = NULL;
    int i;
    EnterCriticalSection(&g_lock);
    for (i = 0; i < SESSIONS; i++)
        if (g_sess[i].sess && strcmp(g_sess[i].host, host) == 0) {
            copy = wolfSSL_SESSION_dup(g_sess[i].sess);    /* wolfSSL_set_session skips expired ones */
            break;
        }
    LeaveCriticalSection(&g_lock);
    return copy;
}

static void sess_put(const char* host, WOLFSSL* ssl)
{
    WOLFSSL_SESSION* live = wolfSSL_get1_session(ssl);
    WOLFSSL_SESSION* sess;
    int i, slot = -1;
    if (live == NULL) return;
    sess = wolfSSL_SESSION_dup(live);
    wolfSSL_SESSION_free(live);
    if (sess == NULL) return;
    EnterCriticalSection(&g_lock);
    for (i = 0; i < SESSIONS; i++)
        if (g_sess[i].sess && strcmp(g_sess[i].host, host) == 0) { slot = i; break; }
    if (slot < 0) { slot = g_sessNext; g_sessNext = (g_sessNext + 1) % SESSIONS; }
    if (g_sess[slot].sess) wolfSSL_SESSION_free(g_sess[slot].sess);
    g_sess[slot].sess = sess;
    strncpy(g_sess[slot].host, host, sizeof(g_sess[slot].host) - 1);
    g_sess[slot].host[sizeof(g_sess[slot].host) - 1] = 0;
    LeaveCriticalSection(&g_lock);
}

/* ---- handles ---------------------------------------------------------------- */

static Cred* get_cred(PCredHandle h)
{
    Cred* c;
    if (h == NULL || h->dwUpper != CRED_MAGIC || h->dwLower == 0) return NULL;
    c = (Cred*)h->dwLower;
    return c->magic == CRED_MAGIC ? c : NULL;
}

static Ctx* get_ctx(PCtxtHandle h)
{
    Ctx* c;
    if (h == NULL || h->dwUpper != CTX_MAGIC || h->dwLower == 0) return NULL;
    c = (Ctx*)h->dwLower;
    return c->magic == CTX_MAGIC ? c : NULL;
}

static void free_ctx(Ctx* c)
{
    if (c == NULL) return;
    if (c->ssl && c->open && c->host[0]) sess_put(c->host, c->ssl);   /* after any TLS 1.3 tickets arrived */
    if (c->leaf) CertFreeCertificateContext(c->leaf);
    if (c->store) CertCloseStore(c->store, 0);
    if (c->ssl) wolfSSL_free(c->ssl);
    free(c->out);
    free(c->plain);
    free(c->skip);
    free(c->tail);
    free(c->early);
    c->magic = 0;
    free(c);
}

/* ---- buffers ---------------------------------------------------------------- */

static PSecBuffer find_buf(PSecBufferDesc d, unsigned long type)
{
    unsigned long i;
    if (d == NULL || d->pBuffers == NULL) return NULL;
    for (i = 0; i < d->cBuffers; i++)
        if ((d->pBuffers[i].BufferType & ~SECBUFFER_ATTRMASK) == type) return &d->pBuffers[i];
    return NULL;
}

/* Length of the whole TLS records at the start of p[0..n). *need gets how many
 * more bytes the next (incomplete) record needs. Returns -1 for data that isn't TLS. */
static long whole_records(const BYTE* p, DWORD n, DWORD* need)
{
    DWORD off = 0;
    *need = 0;
    while (n - off >= 5) {
        DWORD len = ((DWORD)p[off + 3] << 8) | p[off + 4];
        if (p[off] < 20 || p[off] > 24 || p[off + 1] != 3) return -1;
        if (off + 5 + len > n) { *need = off + 5 + len - n; return (long)off; }
        off += 5 + len;
    }
    if (n - off > 0) *need = 5 - (n - off);
    return (long)off;
}

/* SChannel answers: unused input goes back as SECBUFFER_EXTRA in the second buffer. */
static void set_extra(PSecBufferDesc in, DWORD extra)
{
    if (in == NULL || in->cBuffers < 2 || in->pBuffers == NULL) return;
    if (extra) {
        in->pBuffers[1].BufferType = SECBUFFER_EXTRA;
        in->pBuffers[1].cbBuffer = extra;
    } else if ((in->pBuffers[1].BufferType & ~SECBUFFER_ATTRMASK) == SECBUFFER_EXTRA)
        in->pBuffers[1].BufferType = SECBUFFER_EMPTY;
}

static void set_missing(PSecBufferDesc d, int start, DWORD need)
{
    unsigned long i;
    if (d == NULL || d->pBuffers == NULL) return;
    for (i = start; i < d->cBuffers; i++)
        if ((d->pBuffers[i].BufferType & ~SECBUFFER_ATTRMASK) == SECBUFFER_EMPTY) {
            d->pBuffers[i].BufferType = SECBUFFER_MISSING;
            d->pBuffers[i].cbBuffer = need;
            return;
        }
}

/* Hand c->out to the caller's token buffer. */
static SECURITY_STATUS give_token(Ctx* c, PSecBufferDesc out, unsigned long req)
{
    PSecBuffer tok = find_buf(out, SECBUFFER_TOKEN);
    if (tok == NULL) return c->outLen ? SEC_E_INVALID_TOKEN : SEC_E_OK;
    if (req & ISC_REQ_ALLOCATE_MEMORY) {
        tok->pvBuffer = NULL;
        tok->cbBuffer = 0;
        if (c->outLen) {
            tok->pvBuffer = LocalAlloc(LMEM_FIXED, c->outLen);
            if (tok->pvBuffer == NULL) return SEC_E_INSUFFICIENT_MEMORY;
            memcpy(tok->pvBuffer, c->out, c->outLen);
            tok->cbBuffer = c->outLen;
        }
    } else {
        if (c->outLen > tok->cbBuffer) return SEC_E_BUFFER_TOO_SMALL;
        if (c->outLen) memcpy(tok->pvBuffer, c->out, c->outLen);
        tok->cbBuffer = c->outLen;
    }
    c->outLen = 0;
    return SEC_E_OK;
}

static SECURITY_STATUS map_error(int err)
{
    switch (err) {
    case MATCH_SUITE_ERROR: case VERSION_ERROR: return SEC_E_ALGORITHM_MISMATCH;
    case MEMORY_E: return SEC_E_INSUFFICIENT_MEMORY;
    case VERIFY_MAC_ERROR: case DECRYPT_ERROR: return SEC_E_DECRYPT_FAILURE;
    case FATAL_ERROR: return SEC_E_ILLEGAL_MESSAGE;     /* the server sent a fatal alert */
    default: return SEC_E_ILLEGAL_MESSAGE;
    }
}

static const char* a8w(const WCHAR* w)
{
    static char b[2][160];
    static int k = 0;
    char* o = b[k];
    k ^= 1;
    WideCharToMultiByte(CP_ACP, 0, w, -1, o, sizeof(b[0]), NULL, NULL);
    o[sizeof(b[0]) - 1] = 0;
    return o;
}

static const char* err_text(int err)
{
    static char b[96];
    wolfSSL_ERR_error_string_n((unsigned long)err, b, sizeof(b));
    return b;
}

/* ---- packages ----------------------------------------------------------------- */

typedef struct { unsigned long fCapabilities; unsigned short wVersion, wRPCID; unsigned long cbMaxToken;
                 char* Name; char* Comment; } PkgA;

static void* make_pkg(int wide)
{
    BYTE* p;
    size_t nameSz = wide ? sizeof(PACKAGE_W) : sizeof(PACKAGE_A);
    size_t comSz = wide ? sizeof(COMMENT_W) : sizeof(COMMENT_A);
    PkgA* info;
    p = (BYTE*)LocalAlloc(LPTR, sizeof(PkgA) + nameSz + comSz);
    if (p == NULL) return NULL;
    info = (PkgA*)p;                                   /* same layout as SecPkgInfoW */
    info->fCapabilities = 0x000005b3;                  /* what the ROM SChannel reports */
    info->wVersion = 1;
    info->wRPCID = 14;
    info->cbMaxToken = 32768;
    info->Name = (char*)(p + sizeof(PkgA));
    memcpy(info->Name, wide ? (const void*)PACKAGE_W : (const void*)PACKAGE_A, nameSz);
    info->Comment = (char*)(p + sizeof(PkgA) + nameSz);
    memcpy(info->Comment, wide ? (const void*)COMMENT_W : (const void*)COMMENT_A, comSz);
    return info;
}

SECURITY_STATUS SEC_ENTRY P_EnumerateSecurityPackagesA(unsigned long* count, void** pkgs)
{
    if (first(1)) logline("call: EnumerateSecurityPackagesA");
    if (count) *count = 1;
    if (pkgs) *pkgs = make_pkg(0);
    return SEC_E_OK;
}

SECURITY_STATUS SEC_ENTRY P_EnumerateSecurityPackagesW(unsigned long* count, void** pkgs)
{
    if (first(2)) logline("call: EnumerateSecurityPackagesW");
    if (count) *count = 1;
    if (pkgs) *pkgs = make_pkg(1);
    return SEC_E_OK;
}

SECURITY_STATUS SEC_ENTRY P_QuerySecurityPackageInfoA(char* name, void** pkg)
{
    if (first(3)) logline("call: QuerySecurityPackageInfoA(%s)", name ? name : "(null)");
    (void)name;
    if (pkg) *pkg = make_pkg(0);
    return SEC_E_OK;
}

SECURITY_STATUS SEC_ENTRY P_QuerySecurityPackageInfoW(WCHAR* name, void** pkg)
{
    if (first(4)) logline("call: QuerySecurityPackageInfoW");
    (void)name;
    if (pkg) *pkg = make_pkg(1);
    return SEC_E_OK;
}

SECURITY_STATUS SEC_ENTRY P_FreeContextBuffer(void* p)
{
    if (first(5)) logline("call: FreeContextBuffer");
    if (p) LocalFree(p);
    return SEC_E_OK;
}

/* ---- credentials -------------------------------------------------------------- */

static SECURITY_STATUS acquire(unsigned long use, void* authData, PCredHandle cred, PTimeStamp expiry)
{
    Cred* c;
    if (cred == NULL) return SEC_E_INVALID_PARAMETER;
    if (!(use & SECPKG_CRED_OUTBOUND)) {
        logline("AcquireCredentialsHandle: server use (0x%lx) isn't supported", use);
        return SEC_E_UNSUPPORTED_FUNCTION;
    }
    c = (Cred*)calloc(1, sizeof(Cred));
    if (c == NULL) return SEC_E_INSUFFICIENT_MEMORY;
    c->magic = CRED_MAGIC;
    if (authData) {
        SCHANNEL_CRED* sc = (SCHANNEL_CRED*)authData;
        c->protocols = sc->grbitEnabledProtocols;
        c->flags = sc->dwFlags;
        if (sc->cCreds) logline("AcquireCredentialsHandle: %lu client certificate(s) ignored", sc->cCreds);
    }
    cred->dwLower = (ULONG_PTR)c;
    cred->dwUpper = CRED_MAGIC;
    if (expiry) { expiry->LowPart = 0xffffffff; expiry->HighPart = 0x7fffffff; }
    return SEC_E_OK;
}

SECURITY_STATUS SEC_ENTRY P_AcquireCredentialsHandleA(char* principal, char* package, unsigned long use, void* logonId,
                                                       void* authData, void* getKey, void* getKeyArg,
                                                       PCredHandle cred, PTimeStamp expiry)
{
    if (first(6)) logline("call: AcquireCredentialsHandleA(%s, use 0x%lx, protocols 0x%lx, flags 0x%lx)", package ? package : "(null)",
                          use, authData ? ((SCHANNEL_CRED*)authData)->grbitEnabledProtocols : 0,
                          authData ? ((SCHANNEL_CRED*)authData)->dwFlags : 0);
    (void)principal; (void)package; (void)logonId; (void)getKey; (void)getKeyArg;
    return acquire(use, authData, cred, expiry);
}

SECURITY_STATUS SEC_ENTRY P_AcquireCredentialsHandleW(WCHAR* principal, WCHAR* package, unsigned long use, void* logonId,
                                                       void* authData, void* getKey, void* getKeyArg,
                                                       PCredHandle cred, PTimeStamp expiry)
{
    if (first(7)) logline("call: AcquireCredentialsHandleW(use 0x%lx)", use);
    (void)principal; (void)package; (void)logonId; (void)getKey; (void)getKeyArg;
    return acquire(use, authData, cred, expiry);
}

SECURITY_STATUS SEC_ENTRY P_FreeCredentialsHandle(PCredHandle h)
{
    Cred* c = get_cred(h);
    if (first(8)) logline("call: FreeCredentialsHandle");
    if (c == NULL) return SEC_E_INVALID_HANDLE;
    c->magic = 0;
    free(c);
    h->dwLower = h->dwUpper = 0;
    return SEC_E_OK;
}

typedef struct { DWORD dwMinimumCipherStrength, dwMaximumCipherStrength; } CipherStrengths;
typedef struct { DWORD grbitProtocol; } SupportedProtocols;

static SECURITY_STATUS query_cred(PCredHandle h, unsigned long attr, void* buf)
{
    if (get_cred(h) == NULL) return SEC_E_INVALID_HANDLE;
    if (buf == NULL) return SEC_E_INVALID_PARAMETER;
    switch (attr) {
    case SECPKG_ATTR_CIPHER_STRENGTHS:
        ((CipherStrengths*)buf)->dwMinimumCipherStrength = 128;
        ((CipherStrengths*)buf)->dwMaximumCipherStrength = 256;
        return SEC_E_OK;
    case SECPKG_ATTR_SUPPORTED_PROTOCOLS:
        ((SupportedProtocols*)buf)->grbitProtocol = SP_PROT_TLS1_CLIENT | SP_PROT_TLS1_1_CLIENT | SP_PROT_TLS1_2_CLIENT;
        return SEC_E_OK;
    }
    logline("QueryCredentialsAttributes(%lu): not supported", attr);
    return SEC_E_UNSUPPORTED_FUNCTION;
}

SECURITY_STATUS SEC_ENTRY P_QueryCredentialsAttributesA(PCredHandle h, unsigned long attr, void* buf)
{
    if (first(9)) logline("call: QueryCredentialsAttributesA(0x%lx)", attr);
    return query_cred(h, attr, buf);
}

SECURITY_STATUS SEC_ENTRY P_QueryCredentialsAttributesW(PCredHandle h, unsigned long attr, void* buf)
{
    if (first(10)) logline("call: QueryCredentialsAttributesW(0x%lx)", attr);
    return query_cred(h, attr, buf);
}

/* ---- the handshake ------------------------------------------------------------- */

static int is_ip_literal(const char* h)
{
    int digits = 0;
    if (strchr(h, ':')) return 1;                          /* IPv6 */
    for (; *h; h++) {
        if (*h >= '0' && *h <= '9') digits++;
        else if (*h != '.') return 0;
    }
    return digits > 0;
}

static SECURITY_STATUS shutdown_token(Ctx* c, PSecBufferDesc out, unsigned long req, unsigned long* attrs)
{
    SECURITY_STATUS s;
    c->in = NULL;
    c->inLen = c->inPos = 0;
    c->outLen = 0;
    wolfSSL_shutdown(c->ssl);                               /* writes close_notify */
    s = give_token(c, out, req);
    c->sentClose = 1;
    c->closed = 1;
    if (attrs) *attrs = ISC_RET_CONFIDENTIALITY | ISC_RET_REPLAY_DETECT | ISC_RET_SEQUENCE_DETECT |
                        ((req & ISC_REQ_ALLOCATE_MEMORY) ? ISC_RET_ALLOCATED_MEMORY : 0);
    return s;
}

static void absorb(Ctx* c, const BYTE* x, DWORD k);   /* below, with decrypt2 */

static SECURITY_STATUS isc(PCredHandle cred, PCtxtHandle ctx, const char* target, unsigned long req,
                           PSecBufferDesc in, PCtxtHandle newCtx, PSecBufferDesc out, unsigned long* attrs,
                           PTimeStamp expiry)
{
    Ctx* c = NULL;
    PSecBuffer tok = NULL;
    DWORD need = 0, extra = 0;
    long whole = 0;
    int ret, err;
    SECURITY_STATUS s;

    if (attrs) *attrs = 0;
    if (expiry) { expiry->LowPart = 0xffffffff; expiry->HighPart = 0x7fffffff; }

    if (ctx != NULL) {
        c = get_ctx(ctx);
        if (c == NULL) return SEC_E_INVALID_HANDLE;
    } else {
        if (get_cred(cred) == NULL) return SEC_E_INVALID_HANDLE;
        if (!init_wolfssl()) return SEC_E_INTERNAL_ERROR;
        c = (Ctx*)calloc(1, sizeof(Ctx));
        if (c == NULL) return SEC_E_INSUFFICIENT_MEMORY;
        c->magic = CTX_MAGIC;
        c->started = GetTickCount();
        c->ssl = wolfSSL_new(g_ctx);
        if (c->ssl == NULL) { logline("wolfSSL_new failed"); free_ctx(c); return SEC_E_INSUFFICIENT_MEMORY; }
        wolfSSL_SetIOReadCtx(c->ssl, c);
        wolfSSL_SetIOWriteCtx(c->ssl, c);

        if (target && target[0]) {
            strncpy(c->host, target, sizeof(c->host) - 1);
            if (!is_ip_literal(c->host))
                wolfSSL_UseSNI(c->ssl, WOLFSSL_SNI_HOST_NAME, c->host, (unsigned short)strlen(c->host));
        }
        /* Two TLS 1.3 key shares, so most servers need no extra round trip:
         * the post-quantum hybrid and plain X25519. */
        wolfSSL_UseKeyShare(c->ssl, WOLFSSL_X25519MLKEM768);
        wolfSSL_UseKeyShare(c->ssl, WOLFSSL_ECC_X25519);
        wolfSSL_UseSessionTicket(c->ssl);
        if (c->host[0] && !reg_dword(L"NoResume")) {
            WOLFSSL_SESSION* sess = sess_get(c->host);
            if (sess) { wolfSSL_set_session(c->ssl, sess); wolfSSL_SESSION_free(sess); }
        }
        if (newCtx) { newCtx->dwLower = (ULONG_PTR)c; newCtx->dwUpper = CTX_MAGIC; }
    }

    /* After a shutdown request, hand out our close_notify, even when the
     * server has already closed (as SChannel does). */
    if (c->shutdown && !c->sentClose) return shutdown_token(c, out, req, attrs);
    if (c->closed) return SEC_E_CONTEXT_EXPIRED;
    if (c->open) {
        /* A server asking to renegotiate: not supported (wolfSSL has no
         * renegotiation in this build). */
        logline("%s: renegotiation isn't supported", c->host);
        return SEC_E_UNSUPPORTED_FUNCTION;
    }

    c->in = NULL;
    c->inLen = c->inPos = 0;
    c->outLen = 0;
    tok = find_buf(in, SECBUFFER_TOKEN);
    if (ctx != NULL && tok && tok->cbBuffer) {
        whole = whole_records((const BYTE*)tok->pvBuffer, tok->cbBuffer, &need);
        if (whole < 0) {
            logline("%s: the server's reply isn't TLS", c->host);
            return SEC_E_ILLEGAL_MESSAGE;
        }
        if (whole == 0) {
            set_missing(in, 1, need);
            return SEC_E_INCOMPLETE_MESSAGE;
        }
        c->in = (const BYTE*)tok->pvBuffer;
        c->inLen = (DWORD)whole;
    } else if (ctx != NULL) {
        return SEC_E_INCOMPLETE_MESSAGE;
    }

    ret = wolfSSL_connect(c->ssl);
    err = ret == WOLFSSL_SUCCESS ? 0 : wolfSSL_get_error(c->ssl, ret);
    if (tok && ctx != NULL) extra = tok->cbBuffer - c->inPos;

    if (ret == WOLFSSL_SUCCESS || err == WOLFSSL_ERROR_WANT_READ || err == WOLFSSL_ERROR_WANT_WRITE) {
        s = give_token(c, out, req);
        if (s != SEC_E_OK) return s;
        set_extra(in, extra);
        if (attrs) *attrs = ISC_RET_CONFIDENTIALITY | ISC_RET_REPLAY_DETECT | ISC_RET_SEQUENCE_DETECT |
                            ((req & ISC_REQ_ALLOCATE_MEMORY) ? ISC_RET_ALLOCATED_MEMORY : 0);
        if (ret == WOLFSSL_SUCCESS) {
            c->open = 1;
            /* Records after the server's Finished (TLS 1.3 session tickets, from
             * many servers) are handed back as EXTRA, but CE's WinINet drops
             * EXTRA at the end of a handshake. So process them now, and keep a
             * trailing partial record ourselves; decrypt2 copes either way. */
            if (extra) absorb(c, (const BYTE*)tok->pvBuffer + (tok->cbBuffer - extra), extra);
            logline("%s: %s %s%s (%lu ms)", c->host[0] ? c->host : "?", wolfSSL_get_version(c->ssl),
                    wolfSSL_get_cipher_name(c->ssl), wolfSSL_session_reused(c->ssl) ? ", resumed" : "",
                    GetTickCount() - c->started);
            return SEC_E_OK;
        }
        return SEC_I_CONTINUE_NEEDED;
    }

    logline("%s: handshake failed: %d %s", c->host[0] ? c->host : "?", err, err_text(err));
    s = map_error(err);
    /* The alert wolfSSL wrote is dropped; the caller closes the connection. */
    c->outLen = 0;
    return s;
}

SECURITY_STATUS SEC_ENTRY P_InitializeSecurityContextA(PCredHandle cred, PCtxtHandle ctx, char* target, unsigned long req,
                                                        unsigned long r1, unsigned long rep, PSecBufferDesc in,
                                                        unsigned long r2, PCtxtHandle newCtx, PSecBufferDesc out,
                                                        unsigned long* attrs, PTimeStamp expiry)
{
    SECURITY_STATUS s;
    (void)r1; (void)rep; (void)r2;
    s = isc(cred, ctx, target, req, in, newCtx, out, attrs, expiry);
    if (first(11) || (s != SEC_E_OK && s != SEC_I_CONTINUE_NEEDED && s != SEC_E_INCOMPLETE_MESSAGE))
        logline("call: InitializeSecurityContextA(%s, context %s, requests 0x%lx) -> 0x%08lx, attributes 0x%lx",
                target ? target : "(null)", ctx ? "given" : "new", req, (unsigned long)s, attrs ? *attrs : 0);
    if (s == SEC_E_OK && ctx && first(13))
        logline("call: InitializeSecurityContextA finished a handshake -> attributes 0x%lx, extra %s", attrs ? *attrs : 0,
                in && in->cBuffers > 1 && (in->pBuffers[1].BufferType & ~SECBUFFER_ATTRMASK) == SECBUFFER_EXTRA ? "yes" : "no");
    return s;
}

SECURITY_STATUS SEC_ENTRY P_InitializeSecurityContextW(PCredHandle cred, PCtxtHandle ctx, WCHAR* target, unsigned long req,
                                                        unsigned long r1, unsigned long rep, PSecBufferDesc in,
                                                        unsigned long r2, PCtxtHandle newCtx, PSecBufferDesc out,
                                                        unsigned long* attrs, PTimeStamp expiry)
{
    char t[256];
    (void)r1; (void)rep; (void)r2;
    if (first(12)) logline("call: InitializeSecurityContextW");
    t[0] = 0;
    if (target) WideCharToMultiByte(CP_ACP, 0, target, -1, t, sizeof(t), NULL, NULL);
    t[sizeof(t) - 1] = 0;
    return isc(cred, ctx, t, req, in, newCtx, out, attrs, expiry);
}

SECURITY_STATUS SEC_ENTRY P_AcceptSecurityContext(PCredHandle a, PCtxtHandle b, PSecBufferDesc c, unsigned long d,
                                                   unsigned long e, PCtxtHandle f, PSecBufferDesc g, unsigned long* h,
                                                   PTimeStamp i)
{
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i;
    if (first(14)) logline("call: AcceptSecurityContext (server side isn't supported)");
    return SEC_E_UNSUPPORTED_FUNCTION;
}

SECURITY_STATUS SEC_ENTRY P_ApplyControlToken(PCtxtHandle h, PSecBufferDesc in)
{
    Ctx* c = get_ctx(h);
    PSecBuffer tok = find_buf(in, SECBUFFER_TOKEN);
    if (first(15)) logline("call: ApplyControlToken");
    if (c == NULL) return SEC_E_INVALID_HANDLE;
    if (tok && tok->cbBuffer >= sizeof(DWORD) && *(DWORD*)tok->pvBuffer == SCHANNEL_SHUTDOWN) {
        c->shutdown = 1;
        return SEC_E_OK;
    }
    return SEC_E_UNSUPPORTED_FUNCTION;
}

SECURITY_STATUS SEC_ENTRY P_DeleteSecurityContext(PCtxtHandle h)
{
    Ctx* c = get_ctx(h);
    if (first(16)) logline("call: DeleteSecurityContext");
    if (c == NULL) return SEC_E_INVALID_HANDLE;
    free_ctx(c);
    h->dwLower = h->dwUpper = 0;
    return SEC_E_OK;
}

SECURITY_STATUS SEC_ENTRY P_CompleteAuthToken(PCtxtHandle h, PSecBufferDesc d)
{
    if (first(17)) logline("call: CompleteAuthToken");
    (void)h; (void)d;
    return SEC_E_UNSUPPORTED_FUNCTION;
}

SECURITY_STATUS SEC_ENTRY P_NoContextOp(PCtxtHandle h)
{
    if (first(18)) logline("call: Impersonate/RevertSecurityContext");
    (void)h;
    return SEC_E_UNSUPPORTED_FUNCTION;
}

SECURITY_STATUS SEC_ENTRY P_QuerySecurityContextToken(PCtxtHandle h, void** token)
{
    if (first(19)) logline("call: QuerySecurityContextToken");
    (void)h;
    if (token) *token = NULL;
    return SEC_E_UNSUPPORTED_FUNCTION;
}

/* ---- data ----------------------------------------------------------------------- */

static void log_layout(Ctx* c, const char* what, PSecBufferDesc d, SECURITY_STATUS s)
{
    char b[300];
    unsigned long i;
    int n = 0;
    b[0] = 0;
    for (i = 0; d && d->pBuffers && i < d->cBuffers && i < 8; i++)
        n += _snprintf(b + n, sizeof(b) - n - 1, " [%lu] type %lu, %lu bytes%s", i, d->pBuffers[i].BufferType & ~SECBUFFER_ATTRMASK,
                       d->pBuffers[i].cbBuffer, d->pBuffers[i].pvBuffer ? "" : " (no memory)");
    b[sizeof(b) - 1] = 0;
    logline("%s: %s -> 0x%08lx:%s", c->host, what, (unsigned long)s, n ? b : " no buffers");
}

static SECURITY_STATUS encrypt2(Ctx* c, PSecBufferDesc d);
static SECURITY_STATUS decrypt2(Ctx* c, PSecBufferDesc d);

SECURITY_STATUS SEC_ENTRY P_EncryptMessage(PCtxtHandle h, unsigned long qop, PSecBufferDesc d, unsigned long seq)
{
    Ctx* c = get_ctx(h);
    SECURITY_STATUS s;
    char before[300];
    (void)qop; (void)seq;
    if (c == NULL) return SEC_E_INVALID_HANDLE;
    before[0] = 0;
    if (!c->encLogged && d && d->pBuffers) {
        unsigned long i;
        int n = 0;
        for (i = 0; i < d->cBuffers && i < 8; i++)
            n += _snprintf(before + n, sizeof(before) - n - 1, " [%lu] type %lu, %lu bytes", i,
                           d->pBuffers[i].BufferType & ~SECBUFFER_ATTRMASK, d->pBuffers[i].cbBuffer);
        before[sizeof(before) - 1] = 0;
    }
    s = encrypt2(c, d);
    if ((!c->encLogged && verbose()) || s != SEC_E_OK) {
        if (!c->encLogged) logline("%s: first EncryptMessage, given:%s", c->host, before);
        c->encLogged = 1;
        log_layout(c, "EncryptMessage", d, s);
    }
    return s;
}

SECURITY_STATUS SEC_ENTRY P_DecryptMessage(PCtxtHandle h, PSecBufferDesc d, unsigned long seq, unsigned long* qop)
{
    Ctx* c = get_ctx(h);
    SECURITY_STATUS s;
    (void)seq;
    if (qop) *qop = 0;
    if (c == NULL) return SEC_E_INVALID_HANDLE;
    s = decrypt2(c, d);
    if ((c->decLogged < 3 && verbose()) || (s != SEC_E_OK && s != SEC_E_INCOMPLETE_MESSAGE && s != SEC_I_CONTEXT_EXPIRED)) {
        c->decLogged++;
        log_layout(c, "DecryptMessage", d, s);
    }
    return s;
}

static SECURITY_STATUS encrypt2(Ctx* c, PSecBufferDesc d)
{
    PSecBuffer hdr, data, trl;
    DWORD capH, capD, capT, total, hl, tl;
    int ret;
    if (!c->open || c->closed) return SEC_E_CONTEXT_EXPIRED;
    hdr = find_buf(d, SECBUFFER_STREAM_HEADER);
    data = find_buf(d, SECBUFFER_DATA);
    trl = find_buf(d, SECBUFFER_STREAM_TRAILER);
    /* WinINet on CE uses the older convention: SECBUFFER_TOKEN for both the
     * header (before the data) and the trailer (after it). */
    if (data && (hdr == NULL || trl == NULL)) {
        unsigned long i, di = (unsigned long)(data - d->pBuffers);
        for (i = 0; i < d->cBuffers; i++)
            if ((d->pBuffers[i].BufferType & ~SECBUFFER_ATTRMASK) == SECBUFFER_TOKEN) {
                if (i < di && hdr == NULL) hdr = &d->pBuffers[i];
                else if (i > di && trl == NULL) trl = &d->pBuffers[i];
            }
    }
    if (hdr == NULL || data == NULL || trl == NULL) return SEC_E_INVALID_TOKEN;
    capH = hdr->cbBuffer;
    capD = data->cbBuffer;
    capT = trl->cbBuffer;
    if (capD > MAX_MESSAGE) return SEC_E_INVALID_PARAMETER;
    if (capD == 0) { hdr->cbBuffer = 0; trl->cbBuffer = 0; return SEC_E_OK; }

    c->outLen = 0;
    c->in = NULL;
    c->inLen = c->inPos = 0;
    ret = wolfSSL_write(c->ssl, data->pvBuffer, (int)capD);
    if (ret != (int)capD) {
        int err = wolfSSL_get_error(c->ssl, ret);
        logline("%s: encrypting failed: %d %s", c->host, err, err_text(err));
        return SEC_E_INTERNAL_ERROR;
    }
    /* Lay the record out over header | data | trailer, in that order. */
    total = c->outLen;
    hl = capH;
    if (total < capD + hl) hl = total > capD ? total - capD : 0;
    tl = total - hl - capD;
    if (total < capD || tl > capT) {
        logline("%s: record of %lu bytes doesn't fit (%lu+%lu+%lu)", c->host, total, capH, capD, capT);
        return SEC_E_BUFFER_TOO_SMALL;
    }
    memcpy(hdr->pvBuffer, c->out, hl);
    memcpy(data->pvBuffer, c->out + hl, capD);
    memcpy(trl->pvBuffer, c->out + hl + capD, tl);
    hdr->cbBuffer = hl;
    trl->cbBuffer = tl;
    c->outLen = 0;
    return SEC_E_OK;
}

/* Keeps a copy of p[0..n) in *buf (n = 0 frees it). */
static void hold(BYTE** buf, DWORD* len, const BYTE* p, DWORD n)
{
    free(*buf);
    *buf = NULL;
    *len = 0;
    if (n == 0) return;
    *buf = (BYTE*)malloc(n);
    if (*buf) { memcpy(*buf, p, n); *len = n; }
}

/* Gives wolfSSL the whole records p[0..n) and reads; plaintext lands in c->plain. */
static int feed(Ctx* c, const BYTE* p, DWORD n, DWORD* used, int* err)
{
    int ret;
    c->in = p;
    c->inLen = n;
    c->inPos = 0;
    c->outLen = 0;
    ret = wolfSSL_read(c->ssl, c->plain, MAX_PLAIN);
    *err = ret > 0 ? 0 : wolfSSL_get_error(c->ssl, ret);
    *used = c->inPos;
    if (c->outLen) { logline("%s: dropped %lu bytes wolfSSL wanted to send while reading", c->host, c->outLen); c->outLen = 0; }
    return ret;
}

/* After the handshake: processes the whole records in x[0..k) (tickets, mostly),
 * saves any plaintext for the first DecryptMessage, and keeps a partial record. */
static void absorb(Ctx* c, const BYTE* x, DWORD k)
{
    DWORD need, used = 0, u;
    long whole = whole_records(x, k, &need);
    int ret, err;
    if (whole < 0) return;
    if (c->plain == NULL && (c->plain = (BYTE*)malloc(MAX_PLAIN)) == NULL) return;
    while (used < (DWORD)whole) {
        ret = feed(c, x + used, (DWORD)whole - used, &u, &err);
        if (ret > 0) {
            BYTE* e = (BYTE*)realloc(c->early, c->earlyLen + ret);
            if (e) { memcpy(e + c->earlyLen, c->plain, ret); c->early = e; c->earlyLen += ret; }
        } else if (err != WOLFSSL_ERROR_WANT_READ) {
            if (err != WOLFSSL_ERROR_ZERO_RETURN) logline("%s: reading after the handshake failed: %d %s", c->host, err, err_text(err));
            else c->closed = 1;
            used += u;
            break;
        }
        used += u;
        if (u == 0) break;
    }
    hold(&c->skip, &c->skipLen, x, used);
    hold(&c->tail, &c->tailLen, x + used, k - used);
}

static void set_out(PSecBufferDesc d, BYTE* h, DWORD hl, BYTE* data, DWORD dl, BYTE* t, DWORD tl, BYTE* x, DWORD xl)
{
    d->pBuffers[0].BufferType = SECBUFFER_STREAM_HEADER;
    d->pBuffers[0].pvBuffer = h;
    d->pBuffers[0].cbBuffer = hl;
    d->pBuffers[1].BufferType = SECBUFFER_DATA;
    d->pBuffers[1].pvBuffer = data;
    d->pBuffers[1].cbBuffer = dl;
    if (d->cBuffers > 2) {
        d->pBuffers[2].BufferType = SECBUFFER_STREAM_TRAILER;
        d->pBuffers[2].pvBuffer = t;
        d->pBuffers[2].cbBuffer = tl;
    }
    if (d->cBuffers > 3) {
        d->pBuffers[3].BufferType = xl ? SECBUFFER_EXTRA : SECBUFFER_EMPTY;
        d->pBuffers[3].pvBuffer = xl ? x : NULL;
        d->pBuffers[3].cbBuffer = xl;
    }
}

/* One record's worth of plaintext per call, in place (header | data | trailer
 * over the record, the rest as EXTRA), as SChannel does. Records without
 * application data (TLS 1.3 tickets and key updates) never produce an empty
 * result, which WinINet mishandles: the call goes on to the next record, or
 * answers SEC_E_INCOMPLETE_MESSAGE and remembers (c->skip) that the bytes it
 * will be handed again are done. */
static SECURITY_STATUS decrypt2(Ctx* c, PSecBufferDesc d)
{
    PSecBuffer b;
    BYTE *p, *q;
    DWORD n, m, off = 0, need = 0, used;
    long whole;
    int ret, err;
    if (!c->open) return SEC_E_CONTEXT_EXPIRED;
    if (d == NULL || d->cBuffers < 2 || d->pBuffers == NULL) return SEC_E_INVALID_TOKEN;
    b = find_buf(d, SECBUFFER_DATA);
    if (b == NULL) b = find_buf(d, SECBUFFER_TOKEN);         /* older convention */
    if (b == NULL) return SEC_E_INVALID_TOKEN;
    p = (BYTE*)b->pvBuffer;
    n = b->cbBuffer;
    if (c->closed && !c->earlyLen) return SEC_I_CONTEXT_EXPIRED;
    if (c->plain == NULL && (c->plain = (BYTE*)malloc(MAX_PLAIN)) == NULL) return SEC_E_INSUFFICIENT_MEMORY;

    if (c->earlyLen) {                       /* data that came with the handshake: first, input untouched */
        DWORD k = c->earlyLen > MAX_PLAIN ? MAX_PLAIN : c->earlyLen;
        memcpy(c->plain, c->early, k);
        memmove(c->early, c->early + k, c->earlyLen - k);
        c->earlyLen -= k;
        set_out(d, p, 0, c->plain, k, p, 0, p, n);
        return SEC_E_OK;
    }
    if (c->skipLen) {                        /* handed to us again: already done */
        if (n >= c->skipLen && memcmp(p, c->skip, c->skipLen) == 0) off = c->skipLen;
        hold(&c->skip, &c->skipLen, NULL, 0);
    }
    if (c->tailLen && n - off >= c->tailLen && memcmp(p + off, c->tail, c->tailLen) == 0)
        hold(&c->tail, &c->tailLen, NULL, 0);    /* the caller kept the partial record itself */

    if (c->tailLen) {                        /* the caller dropped the start of this record: add it */
        DWORD wl = c->tailLen + (n - off), first, take;
        BYTE* w = (BYTE*)malloc(wl);
        if (w == NULL) return SEC_E_INSUFFICIENT_MEMORY;
        memcpy(w, c->tail, c->tailLen);
        memcpy(w + c->tailLen, p + off, n - off);
        whole = whole_records(w, wl, &need);
        if (whole <= 0) {
            if (whole < 0) { free(w); logline("%s: data from the server isn't TLS", c->host); return SEC_E_DECRYPT_FAILURE; }
            hold(&c->tail, &c->tailLen, w, wl);  /* the record so far is ours now... */
            free(w);
            hold(&c->skip, &c->skipLen, p, n);   /* ...and this input comes back with more */
            set_missing(d, 0, need);
            return SEC_E_INCOMPLETE_MESSAGE;
        }
        first = 5 + (((DWORD)w[3] << 8) | w[4]);
        ret = feed(c, w, first, &used, &err);
        free(w);
        take = first - c->tailLen;
        hold(&c->tail, &c->tailLen, NULL, 0);
        if (ret <= 0 && err != WOLFSSL_ERROR_WANT_READ && err != WOLFSSL_ERROR_ZERO_RETURN) {
            logline("%s: decrypting failed: %d %s", c->host, err, err_text(err));
            return map_error(err);
        }
        if (ret > 0) {                       /* plaintext from our copy, so not in place */
            set_out(d, p, off + take, c->plain, (DWORD)ret, p + off + take, 0, p + off + take, n - off - take);
            return SEC_E_OK;
        }
        if (err == WOLFSSL_ERROR_ZERO_RETURN) {
            c->closed = 1;
            set_out(d, p, off + take, p + off + take, 0, p + off + take, 0, p + off + take, n - off - take);
            return SEC_I_CONTEXT_EXPIRED;
        }
        hold(&c->skip, &c->skipLen, p, off + take);
        return decrypt2(c, d);
    }

    q = p + off;
    m = n - off;
    whole = whole_records(q, m, &need);
    if (whole < 0) {
        logline("%s: data from the server isn't TLS", c->host);
        return SEC_E_DECRYPT_FAILURE;
    }
    if (whole == 0) {
        if (off) hold(&c->skip, &c->skipLen, p, off);
        set_missing(d, 0, need);
        return SEC_E_INCOMPLETE_MESSAGE;
    }
    ret = feed(c, q, (DWORD)whole, &used, &err);
    if (ret <= 0 && err != WOLFSSL_ERROR_WANT_READ && err != WOLFSSL_ERROR_ZERO_RETURN) {
        logline("%s: decrypting failed: %d %s", c->host, err, err_text(err));
        return map_error(err);
    }
    if (ret > 0) {
        DWORD plain = (DWORD)ret;
        if (used < 5 + plain) {
            logline("%s: plaintext larger than the records it came from", c->host);   /* can't happen */
            return SEC_E_INTERNAL_ERROR;
        }
        memmove(q + 5, c->plain, plain);
        set_out(d, p, off + 5, q + 5, plain, q + 5 + plain, used - 5 - plain, q + used, m - used);
        return SEC_E_OK;
    }
    if (err == WOLFSSL_ERROR_ZERO_RETURN) {
        c->closed = 1;
        set_out(d, p, off + used, q + used, 0, q + used, 0, q + used, m - used);
        return SEC_I_CONTEXT_EXPIRED;
    }
    /* Only records without application data: on to the next, or ask for more. */
    hold(&c->skip, &c->skipLen, p, off + used);
    if (used == 0) { set_missing(d, 0, 5); return SEC_E_INCOMPLETE_MESSAGE; }   /* can't happen */
    if (m > used) return decrypt2(c, d);
    set_missing(d, 0, 5);
    return SEC_E_INCOMPLETE_MESSAGE;
}

/* ---- attributes ---------------------------------------------------------------- */

typedef struct { DWORD dwProtocol; ALG_ID aiCipher; DWORD dwCipherStrength; ALG_ID aiHash; DWORD dwHashStrength;
                 ALG_ID aiExch; DWORD dwExchStrength; } ConnInfo;

static void conn_info(Ctx* c, ConnInfo* ci)
{
    const char* v = wolfSSL_get_version(c->ssl);
    const char* name = wolfSSL_get_cipher_name(c->ssl);
    memset(ci, 0, sizeof(*ci));
    /* Old callers only know SSL 3 / TLS 1.0 values; report TLS 1.1+ as TLS 1.0
     * so nothing rejects an "unknown" protocol (the log has the real one). */
    ci->dwProtocol = SP_PROT_TLS1_CLIENT;
    (void)v;
    ci->aiCipher = (name && strstr(name, "AES256")) ? CALG_AES_256 : CALG_AES_128;
    ci->dwCipherStrength = (name && (strstr(name, "AES256") || strstr(name, "CHACHA"))) ? 256 : 128;
    ci->aiHash = CALG_SHA1;
    ci->dwHashStrength = 160;
    ci->aiExch = CALG_RSA_SIGN;                    /* what the ROM SChannel reports */
    ci->dwExchStrength = 2048;
}

#ifndef CETLS_HOST_TEST
static void chain_verdict(Ctx* c, const char* label, PCCERT_CONTEXT leaf)
{
    static const struct { DWORD bit; const char* name; } BITS[] = {
        { 0x00000001, "not time valid" }, { 0x00000004, "revoked" }, { 0x00000008, "signature not valid" },
        { 0x00000010, "not valid for usage" }, { 0x00000020, "untrusted root" },
        { 0x00000040, "revocation unknown" }, { 0x00000080, "cyclic" }, { 0x00010000, "partial chain" },
        { 0x01000000, "offline revocation" }, { 0, NULL } };
    CERT_CHAIN_PARA para;
    PCCERT_CHAIN_CONTEXT chain = NULL;
    char why[200];
    WCHAR top[120];
    DWORD e;
    int i, k = 0;
    memset(&para, 0, sizeof(para));
    para.cbSize = sizeof(para);
    if (!CertGetCertificateChain(NULL, leaf, NULL, leaf->hCertStore, &para, 0, NULL, &chain)) {
        logline("%s:   chain (%s): CertGetCertificateChain failed (0x%08lx)", c->host, label, GetLastError());
        return;
    }
    e = chain->TrustStatus.dwErrorStatus;
    why[0] = 0;
    for (i = 0; BITS[i].name; i++)
        if (e & BITS[i].bit) k += _snprintf(why + k, sizeof(why) - k - 1, "%s%s", k ? ", " : "", BITS[i].name);
    why[sizeof(why) - 1] = 0;
    top[0] = 0;
    if (chain->cChain && chain->rgpChain[0]->cElement) {
        PCERT_SIMPLE_CHAIN sc = chain->rgpChain[0];
        PCCERT_CONTEXT last = sc->rgpElement[sc->cElement - 1]->pCertContext;
        CertNameToStr(X509_ASN_ENCODING, &last->pCertInfo->Subject, CERT_SIMPLE_NAME_STR, top, 120);
    }
    logline("%s:   chain (%s): %lu element(s), top \"%s\", error 0x%08lx (%s)", c->host, label,
            chain->cChain ? chain->rgpChain[0]->cElement : 0, a8w(top), e, k ? why : "trusted");
    CertFreeCertificateChain(chain);
}

/* crypt32's SSL policy check (what a WinINet name check would use), looked up at
 * run time: the CE SDK's crypt32.lib doesn't list it. */
static void ssl_policy(Ctx* c, PCCERT_CONTEXT leaf)
{
    typedef BOOL (WINAPI *PolicyFn)(LPCSTR, PCCERT_CHAIN_CONTEXT, PCERT_CHAIN_POLICY_PARA, PCERT_CHAIN_POLICY_STATUS);
    HMODULE m = LoadLibrary(L"crypt32.dll");
    PolicyFn policy = m ? (PolicyFn)GetProcAddress(m, L"CertVerifyCertificateChainPolicy") : NULL;
    CERT_CHAIN_PARA para;
    PCCERT_CHAIN_CONTEXT chain = NULL;
    WCHAR host[256];
    if (policy == NULL) {
        logline("%s:   SSL policy check: crypt32 doesn't export CertVerifyCertificateChainPolicy", c->host);
        if (m) FreeLibrary(m);
        return;
    }
    MultiByteToWideChar(CP_ACP, 0, c->host, -1, host, 256);
    memset(&para, 0, sizeof(para));
    para.cbSize = sizeof(para);
    if (CertGetCertificateChain(NULL, leaf, NULL, leaf->hCertStore, &para, 0, NULL, &chain)) {
        HTTPSPolicyCallbackData https;
        CERT_CHAIN_POLICY_PARA pp;
        CERT_CHAIN_POLICY_STATUS ps;
        memset(&https, 0, sizeof(https));
        https.cbStruct = sizeof(https);
        https.dwAuthType = 2;                          /* AUTHTYPE_SERVER */
        https.pwszServerName = host;
        memset(&pp, 0, sizeof(pp));
        pp.cbSize = sizeof(pp);
        pp.pvExtraPolicyPara = &https;
        memset(&ps, 0, sizeof(ps));
        ps.cbSize = sizeof(ps);
        if (policy(CERT_CHAIN_POLICY_SSL, chain, &pp, &ps))
            logline("%s:   SSL policy check for \"%s\": error 0x%08lx%s", c->host, c->host, ps.dwError,
                    ps.dwError == 0 ? " (passes)" : ps.dwError == 0x800B010F ? " (CERT_E_CN_NO_MATCH: name)" :
                    ps.dwError == 0x800B0109 ? " (CERT_E_UNTRUSTEDROOT)" : "");
        else
            logline("%s:   SSL policy check failed to run (0x%08lx)", c->host, GetLastError());
        CertFreeCertificateChain(chain);
    }
    FreeLibrary(m);
}

/* Once per connection: what the server sent, how the certificates link up, and
 * what crypt32 makes of the chain - the chain building WinINet's own check does.
 * The second verdict uses a copy whose store was closed straight away (what
 * 1.0.0/1.0.1 did), to show whether that loses the intermediates on CE. */
static void log_chain(Ctx* c, WOLFSSL_X509_CHAIN* sent, int count)
{
    PCCERT_CONTEXT x = NULL, certs[8];
    int i, j, n = 0;
    (void)sent;
    while ((x = CertEnumCertificatesInStore(c->leaf->hCertStore, x)) != NULL && n < 8)
        certs[n++] = CertDuplicateCertificateContext(x);
    if (x) CertFreeCertificateContext(x);
    logline("%s: the server sent %d certificate(s); the store lists %d, in this order:", c->host, count, n);
    for (i = 0; i < n; i++) {
        WCHAR subj[120];
        int issuerSent = 0;
        subj[0] = 0;
        CertNameToStr(X509_ASN_ENCODING, &certs[i]->pCertInfo->Subject, CERT_SIMPLE_NAME_STR, subj, 120);
        for (j = 0; j < n; j++)
            if (j != i && CertCompareCertificateName(X509_ASN_ENCODING, &certs[i]->pCertInfo->Issuer, &certs[j]->pCertInfo->Subject))
                issuerSent = j + 1;
        logline("%s:   [%d] %lu bytes, \"%s\", issuer %s", c->host, i + 1, certs[i]->cbCertEncoded, a8w(subj),
                issuerSent ? "is one of the others" : "not sent (must be in the device's stores)");
    }
    for (i = 0; i < n; i++) CertFreeCertificateContext(certs[i]);
    {   /* crypt32's own reading of the names, as a name check would use it */
        char dns[160], cn[160];
        dns[0] = cn[0] = 0;
        CertGetNameStringA(c->leaf, CERT_NAME_DNS_TYPE, 0, NULL, dns, sizeof(dns));
        CertGetNameStringA(c->leaf, CERT_NAME_ATTR_TYPE, 0, (void*)szOID_COMMON_NAME, cn, sizeof(cn));
        logline("%s:   crypt32 names: DNS \"%s\", CN \"%s\"; encoding 0x%lx", c->host, dns, cn, c->leaf->dwCertEncodingType);
    }
    chain_verdict(c, "as handed to WinINet", c->leaf);
    ssl_policy(c, c->leaf);
}
#endif

/* ---- recent server certificates and their hosts (for SslCrackCertificate) ------ */

#define RECENT 8
static struct { BYTE* der; DWORD len; char host[256]; } g_recent[RECENT];
static int g_recentNext;

static void remember_leaf(const BYTE* der, DWORD len, const char* host)
{
    BYTE* copy = (BYTE*)malloc(len);
    if (copy == NULL || host == NULL || host[0] == 0) { free(copy); return; }
    memcpy(copy, der, len);
    EnterCriticalSection(&g_lock);
    free(g_recent[g_recentNext].der);
    g_recent[g_recentNext].der = copy;
    g_recent[g_recentNext].len = len;
    strncpy(g_recent[g_recentNext].host, host, sizeof(g_recent[0].host) - 1);
    g_recent[g_recentNext].host[sizeof(g_recent[0].host) - 1] = 0;
    g_recentNext = (g_recentNext + 1) % RECENT;
    LeaveCriticalSection(&g_lock);
}

/* The host CeTls fetched this exact certificate from, if it was recent. */
static int host_of(const BYTE* der, DWORD len, char* host, size_t cap)
{
    int i, found = 0;
    EnterCriticalSection(&g_lock);
    for (i = 0; i < RECENT && !found; i++)
        if (g_recent[i].der && g_recent[i].len == len && memcmp(g_recent[i].der, der, len) == 0) {
            strncpy(host, g_recent[i].host, cap - 1);
            host[cap - 1] = 0;
            found = 1;
        }
    LeaveCriticalSection(&g_lock);
    return found;
}

static SECURITY_STATUS remote_cert(Ctx* c, PCCERT_CONTEXT* out)
{
    WOLFSSL_X509_CHAIN* chain = wolfSSL_get_peer_chain(c->ssl);
    HCERTSTORE st;
    int i, count;
    PCCERT_CONTEXT leaf = NULL;
    *out = NULL;
    if (c->leaf) { *out = CertDuplicateCertificateContext(c->leaf); return SEC_E_OK; }
    count = chain ? wolfSSL_get_chain_count(chain) : 0;
    if (count <= 0) return SEC_E_NO_CREDENTIALS;
    /* A memory store with the whole chain, so the caller's chain building finds
     * the intermediates. It stays open until the connection is deleted: on CE,
     * closing it early may lose everything but the leaf. */
    st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    if (st == NULL) return SEC_E_INSUFFICIENT_MEMORY;
    /* Added last-to-first: CE's memory store lists the newest first, so the
     * server's own certificate comes first when the store is enumerated. */
    for (i = count - 1; i >= 0; i--) {
        const BYTE* der = wolfSSL_get_chain_cert(chain, i);
        int len = wolfSSL_get_chain_length(chain, i);
        if (der == NULL || len <= 0) continue;
        if (!CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, der, (DWORD)len,
                                              CERT_STORE_ADD_ALWAYS, i == 0 ? &leaf : NULL))
            logline("%s: crypt32 couldn't read certificate %d of %d (0x%08lx)", c->host, i + 1, count, GetLastError());
    }
    if (leaf == NULL) { CertCloseStore(st, 0); return SEC_E_INTERNAL_ERROR; }
    c->store = st;
    c->leaf = leaf;
    remember_leaf(leaf->pbCertEncoded, leaf->cbCertEncoded, c->host);
#ifndef CETLS_HOST_TEST
    if (!c->chainLogged && verbose()) { c->chainLogged = 1; log_chain(c, chain, count); }
#endif
    *out = CertDuplicateCertificateContext(leaf);
    return SEC_E_OK;
}

static SECURITY_STATUS query_ctx2(Ctx* c, unsigned long attr, void* buf, int wide);

/* Trace: each attribute a caller asks for, once per connection, with the answer. */
static SECURITY_STATUS query_ctx(PCtxtHandle h, unsigned long attr, void* buf, int wide)
{
    Ctx* c = get_ctx(h);
    SECURITY_STATUS s;
    if (c == NULL) return SEC_E_INVALID_HANDLE;
    if (buf == NULL) return SEC_E_INVALID_PARAMETER;
    s = query_ctx2(c, attr, buf, wide);
    if (verbose() && attr < 128 && !(c->attrsSeen[attr / 32] & (1u << (attr % 32)))) {
        c->attrsSeen[attr / 32] |= 1u << (attr % 32);
        logline("%s: QueryContextAttributes%s(0x%lx) -> 0x%08lx", c->host, wide ? "W" : "A", attr, (unsigned long)s);
    }
    return s;
}

static SECURITY_STATUS query_ctx2(Ctx* c, unsigned long attr, void* buf, int wide)
{
    switch (attr) {
    case SECPKG_ATTR_STREAM_SIZES: {
        SecPkgContext_StreamSizes* s = (SecPkgContext_StreamSizes*)buf;
        s->cbHeader = STREAM_HEADER;
        s->cbTrailer = STREAM_TRAILER;
        s->cbMaximumMessage = MAX_MESSAGE;
        s->cBuffers = 4;
        s->cbBlockSize = 16;
        return SEC_E_OK;
    }
    case SECPKG_ATTR_REMOTE_CERT_CONTEXT:
        return remote_cert(c, (PCCERT_CONTEXT*)buf);
    case SECPKG_ATTR_CONNECTION_INFO:
        if (!c->open) return SEC_E_INVALID_HANDLE;
        conn_info(c, (ConnInfo*)buf);
        return SEC_E_OK;
    case SECPKG_ATTR_KEY_INFO: {
        /* Same layout for A and W: two string pointers, then three numbers. */
        struct { void* sig; void* enc; unsigned long size, sigAlg, encAlg; } *k = buf;
        const char* name = wolfSSL_get_cipher_name(c->ssl);
        const char* encName = (name && strstr(name, "CHACHA")) ? "ChaCha20" : (name && strstr(name, "AES256")) ? "AES-256" : "AES-128";
        const char* sigName = "RSA";
        size_t i;
        if (!c->open) return SEC_E_INVALID_HANDLE;
        if (wide) {
            WCHAR* s1 = (WCHAR*)LocalAlloc(LPTR, (strlen(sigName) + 1) * sizeof(WCHAR));
            WCHAR* s2 = (WCHAR*)LocalAlloc(LPTR, (strlen(encName) + 1) * sizeof(WCHAR));
            for (i = 0; s1 && sigName[i]; i++) s1[i] = sigName[i];
            for (i = 0; s2 && encName[i]; i++) s2[i] = encName[i];
            k->sig = s1;
            k->enc = s2;
        } else {
            char* s1 = (char*)LocalAlloc(LPTR, strlen(sigName) + 1);
            char* s2 = (char*)LocalAlloc(LPTR, strlen(encName) + 1);
            if (s1) strcpy(s1, sigName);
            if (s2) strcpy(s2, encName);
            k->sig = s1;
            k->enc = s2;
        }
        k->size = (name && (strstr(name, "AES256") || strstr(name, "CHACHA"))) ? 256 : 128;
        k->sigAlg = CALG_RSA_SIGN;
        k->encAlg = (name && strstr(name, "AES256")) ? CALG_AES_256 : CALG_AES_128;
        return SEC_E_OK;
    }
    }
    logline("%s: QueryContextAttributes(0x%lx) not supported", c->host, attr);
    return SEC_E_UNSUPPORTED_FUNCTION;
}

SECURITY_STATUS SEC_ENTRY P_QueryContextAttributesA(PCtxtHandle h, unsigned long attr, void* buf)
{
    return query_ctx(h, attr, buf, 0);
}

SECURITY_STATUS SEC_ENTRY P_QueryContextAttributesW(PCtxtHandle h, unsigned long attr, void* buf)
{
    return query_ctx(h, attr, buf, 1);
}

SECURITY_STATUS SEC_ENTRY P_MakeSignature(PCtxtHandle h, unsigned long q, PSecBufferDesc d, unsigned long s)
{
    if (first(22)) logline("call: MakeSignature");
    (void)h; (void)q; (void)d; (void)s;
    return SEC_E_UNSUPPORTED_FUNCTION;
}

SECURITY_STATUS SEC_ENTRY P_VerifySignature(PCtxtHandle h, PSecBufferDesc d, unsigned long s, unsigned long* q)
{
    if (first(23)) logline("call: VerifySignature");
    (void)h; (void)d; (void)s; (void)q;
    return SEC_E_UNSUPPORTED_FUNCTION;
}

/* ---- the function tables ------------------------------------------------------- */

/* Both tables have the same shape: a version, then 26 function slots in the
 * order of the CE SDK's SecurityFunctionTableA/W. Filled by position. */
typedef struct { unsigned long dwVersion; void* fn[26]; } Table;
static Table g_tableA, g_tableW;

static void fill(Table* t, int wide)
{
    void** f = t->fn;
    memset(t, 0, sizeof(*t));
    t->dwVersion = 1;
    f[0]  = wide ? (void*)P_EnumerateSecurityPackagesW : (void*)P_EnumerateSecurityPackagesA;
    f[1]  = wide ? (void*)P_QueryCredentialsAttributesW : (void*)P_QueryCredentialsAttributesA;
    f[2]  = wide ? (void*)P_AcquireCredentialsHandleW : (void*)P_AcquireCredentialsHandleA;
    f[3]  = (void*)P_FreeCredentialsHandle;
    f[5]  = wide ? (void*)P_InitializeSecurityContextW : (void*)P_InitializeSecurityContextA;
    f[6]  = (void*)P_AcceptSecurityContext;
    f[7]  = (void*)P_CompleteAuthToken;
    f[8]  = (void*)P_DeleteSecurityContext;
    f[9]  = (void*)P_ApplyControlToken;
    f[10] = wide ? (void*)P_QueryContextAttributesW : (void*)P_QueryContextAttributesA;
    f[11] = (void*)P_NoContextOp;
    f[12] = (void*)P_NoContextOp;
    f[13] = (void*)P_MakeSignature;
    f[14] = (void*)P_VerifySignature;
    f[15] = (void*)P_FreeContextBuffer;
    f[16] = wide ? (void*)P_QuerySecurityPackageInfoW : (void*)P_QuerySecurityPackageInfoA;
    f[17] = (void*)P_EncryptMessage;      /* Reserved3 = SealMessage, as in the ROM table */
    f[18] = (void*)P_DecryptMessage;      /* Reserved4 = UnsealMessage */
    f[23] = (void*)P_QuerySecurityContextToken;
    f[24] = (void*)P_EncryptMessage;
    f[25] = (void*)P_DecryptMessage;
}

void* SEC_ENTRY P_InitSecurityInterfaceA(void) { if (first(24)) logline("call: InitSecurityInterfaceA"); return &g_tableA; }
void* SEC_ENTRY P_InitSecurityInterfaceW(void) { if (first(25)) logline("call: InitSecurityInterfaceW"); return &g_tableW; }

/* ---- SChannel's own certificate helpers ----------------------------------------- */

#ifndef CETLS_HOST_TEST
/* RFC 6125 host matching: case-insensitive, '*' only as the whole leftmost label. */
static int host_matches(const char* host, const char* pattern)
{
    if (pattern[0] == '*' && pattern[1] == '.') {
        const char* dot = strchr(host, '.');
        if (dot == NULL || dot == host) return 0;
        return _stricmp(dot, pattern + 1) == 0 && strchr(pattern + 2, '.') != NULL;
    }
    return _stricmp(host, pattern) == 0;
}

/* Does the certificate's subjectAltName (or, without one, its CN) cover host? */
static int cert_covers(PCCERT_CONTEXT cc, const char* host)
{
    typedef BOOL (WINAPI *DecodeFn)(DWORD, LPCSTR, const BYTE*, DWORD, DWORD, void*, void*, DWORD*);
    PCERT_EXTENSION ext = CertFindExtension(szOID_SUBJECT_ALT_NAME2, cc->pCertInfo->cExtension, cc->pCertInfo->rgExtension);
    HMODULE m;
    DecodeFn decode;
    CERT_ALT_NAME_INFO* alt = NULL;
    DWORD sz = 0, i;
    int ok = 0;
    if (ext == NULL) {
        char cn[256];
        cn[0] = 0;
        CertGetNameStringA(cc, CERT_NAME_ATTR_TYPE, 0, (void*)szOID_COMMON_NAME, cn, sizeof(cn));
        return cn[0] && host_matches(host, cn);
    }
    m = LoadLibrary(L"crypt32.dll");
    decode = m ? (DecodeFn)GetProcAddress(m, L"CryptDecodeObjectEx") : NULL;
    if (decode && decode(X509_ASN_ENCODING, X509_ALTERNATE_NAME, ext->Value.pbData, ext->Value.cbData,
                         CRYPT_DECODE_ALLOC_FLAG, NULL, &alt, &sz) && alt) {
        for (i = 0; i < alt->cAltEntry && !ok; i++)
            if (alt->rgAltEntry[i].dwAltNameChoice == CERT_ALT_NAME_DNS_NAME && alt->rgAltEntry[i].pwszDNSName) {
                char name[256];
                WideCharToMultiByte(CP_ACP, 0, alt->rgAltEntry[i].pwszDNSName, -1, name, sizeof(name), NULL, NULL);
                name[sizeof(name) - 1] = 0;
                ok = host_matches(host, name);
            }
        LocalFree(alt);
    }
    if (m) FreeLibrary(m);
    return ok;
}

static char* name_str(PCERT_NAME_BLOB name)
{
    DWORD n = CertNameToStrA(X509_ASN_ENCODING, name, CERT_X500_NAME_STR | CERT_NAME_STR_NO_PLUS_FLAG, NULL, 0);
    char* s = (char*)LocalAlloc(LPTR, n ? n : 1);
    if (s && n) CertNameToStrA(X509_ASN_ENCODING, name, CERT_X500_NAME_STR | CERT_NAME_STR_NO_PLUS_FLAG, s, n);
    return s;
}
#endif

/* The pre-CryptoAPI way to read a certificate, which WinINet on CE uses for its
 * name check (it imports it by ordinal, 29 in the ROM). Subject and issuer come
 * back as "CN=..., O=..." strings. Old callers compare the host with the CN only,
 * so when the certificate's subjectAltName covers the host CeTls just fetched it
 * from (checked here, wildcards per RFC 6125), the subject is given as that
 * host's CN. */
BOOL WINAPI P_SslCrackCertificate(BYTE* pb, DWORD cb, DWORD flags, X509Certificate** out)
{
#ifdef CETLS_HOST_TEST
    (void)pb; (void)cb; (void)flags;
    if (out) *out = NULL;
    return FALSE;
#else
    PCCERT_CONTEXT cc;
    X509Certificate* x;
    char host[256];
    DWORD i, n;
    (void)flags;
    if (out == NULL || pb == NULL) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *out = NULL;
    cc = CertCreateCertificateContext(X509_ASN_ENCODING, pb, cb);
    if (cc == NULL) { logline("SslCrackCertificate: crypt32 can't read %lu bytes (0x%08lx)", cb, GetLastError()); return FALSE; }
    x = (X509Certificate*)LocalAlloc(LPTR, sizeof(X509Certificate));
    if (x == NULL) { CertFreeCertificateContext(cc); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    x->Version = cc->pCertInfo->dwVersion;
    n = cc->pCertInfo->SerialNumber.cbData;
    if (n > sizeof(x->SerialNumber)) n = sizeof(x->SerialNumber);
    memcpy(x->SerialNumber, cc->pCertInfo->SerialNumber.pbData, n);
    x->SignatureAlgorithm = CertOIDToAlgId(cc->pCertInfo->SignatureAlgorithm.pszObjId);
    x->ValidFrom = cc->pCertInfo->NotBefore;
    x->ValidUntil = cc->pCertInfo->NotAfter;
    x->pszIssuer = name_str(&cc->pCertInfo->Issuer);
    if (host_of(pb, cb, host, sizeof(host)) && cert_covers(cc, host)) {
        x->pszSubject = (char*)LocalAlloc(LPTR, strlen(host) + 4);
        if (x->pszSubject) { strcpy(x->pszSubject, "CN="); strcat(x->pszSubject, host); }
        if (verbose()) logline("SslCrackCertificate: the certificate covers %s (checked by CeTls)", host);
    } else {
        x->pszSubject = name_str(&cc->pCertInfo->Subject);
        if (verbose()) logline("SslCrackCertificate: subject \"%s\"", x->pszSubject ? x->pszSubject : "?");
    }
    n = cc->pCertInfo->SubjectPublicKeyInfo.PublicKey.cbData;
    x->pPublicKey = (PctPublicKey*)LocalAlloc(LPTR, sizeof(PctPublicKey) + n);
    if (x->pPublicKey) {
        x->pPublicKey->Type = 1;
        x->pPublicKey->cbKey = n;
        for (i = 0; i < n; i++) x->pPublicKey->pKey[i] = cc->pCertInfo->SubjectPublicKeyInfo.PublicKey.pbData[i];
    }
    CertFreeCertificateContext(cc);
    *out = x;
    return TRUE;
#endif
}

void WINAPI P_SslFreeCertificate(X509Certificate* x)
{
    if (first(26)) logline("call: SslFreeCertificate");
    if (x == NULL) return;
    if (x->pszIssuer) LocalFree(x->pszIssuer);
    if (x->pszSubject) LocalFree(x->pszSubject);
    if (x->pPublicKey) LocalFree(x->pPublicKey);
    LocalFree(x);
}

/* IsSSLServerName (ROM ordinal 16): does the certificate cover this host name?
 * WinINet asks schannel.dll for it by name and, without it, reports every
 * certificate as "name doesn't match". The ROM checks the subjectAltName DNS
 * names, or the subject CN when there are none; so does this (RFC 6125
 * wildcards: "*.example.com" covers one label). */
BOOL WINAPI P_IsSSLServerName(PCCERT_CONTEXT cc, const WCHAR* name)
{
#ifdef CETLS_HOST_TEST
    (void)cc; (void)name;
    return FALSE;
#else
    char host[256];
    BOOL ok;
    if (cc == NULL || cc->pCertInfo == NULL || name == NULL) return FALSE;
    host[0] = 0;
    WideCharToMultiByte(CP_ACP, 0, name, -1, host, sizeof(host), NULL, NULL);
    host[sizeof(host) - 1] = 0;
    ok = host[0] && cert_covers(cc, host);
    if (!ok || verbose())
        logline("%s: the certificate doesn't cover this name%s", host, ok ? " (wrong: it does)" : "");
    return ok;
#endif
}

/* The other ROM-only exports. Nothing is known to call them: logged if called. */
DWORD WINAPI P_SPReInit(void) { logline("call: SPReInit (returned 0)"); return 0; }
DWORD WINAPI P_SecurityPackageControl(void) { logline("call: SecurityPackageControl (returned 0)"); return 0; }
DWORD WINAPI P_SslGetProtocols(void) { logline("call: SslGetProtocols (returned 0)"); return 0; }
DWORD WINAPI P_SslSetProtocols(void) { logline("call: SslSetProtocols (returned 0)"); return 0; }
DWORD WINAPI P_SslGetMaximumKeySize(DWORD a) { (void)a; if (first(27)) logline("call: SslGetMaximumKeySize"); return 256; }
BOOL WINAPI P_SslGetDefaultIssuers(void* a, DWORD* b) { (void)a; if (first(28)) logline("call: SslGetDefaultIssuers"); if (b) *b = 0; return FALSE; }
BOOL WINAPI P_SslEmptyCache(void) { if (first(29)) logline("call: SslEmptyCache"); return TRUE; }

/* Lets the installer tell this DLL from the ROM SChannel, and which version it is. */
DWORD WINAPI CeTlsVersion(void) { if (first(30)) logline("call: CeTlsVersion"); return CETLS_VERSION; }

BOOL WINAPI DllMain(HANDLE inst, DWORD reason, LPVOID reserved)
{
    (void)inst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        WCHAR exe[MAX_PATH], *name;
        InitializeCriticalSection(&g_lock);
        fill(&g_tableA, 0);
        fill(&g_tableW, 1);
        read_settings();
        exe[0] = 0;
        GetModuleFileName(NULL, exe, MAX_PATH);
        name = wcsrchr(exe, L'\\');
        WideCharToMultiByte(CP_ACP, 0, name ? name + 1 : exe, -1, g_proc, sizeof(g_proc), NULL, NULL);
        g_proc[sizeof(g_proc) - 1] = 0;
    } else if (reason == DLL_PROCESS_DETACH) {
        /* Nothing heavy here: the process is going away. */
    }
    return TRUE;
}
