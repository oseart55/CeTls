/* client.c - drives cetls.c the way WinINet / Microsoft's SChannel client sample
 * does, over a real socket, reading in random-sized pieces so TLS records arrive
 * split every possible way. Host test only (see run.sh). */
#include "hosttest.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
typedef int SOCKET;
#define closesocket close
void* P_InitSecurityInterfaceA(void);
BOOL DllMain(HANDLE, DWORD, LPVOID);
static FILE* sink;

typedef struct { unsigned long dwVersion; void* fn[26]; } Table;
typedef SECURITY_STATUS (SEC_ENTRY *ACH)(char*, char*, unsigned long, void*, void*, void*, void*, PCredHandle, PTimeStamp);
typedef SECURITY_STATUS (SEC_ENTRY *ISC)(PCredHandle, PCtxtHandle, char*, unsigned long, unsigned long, unsigned long,
                                          PSecBufferDesc, unsigned long, PCtxtHandle, PSecBufferDesc, unsigned long*, PTimeStamp);
typedef SECURITY_STATUS (SEC_ENTRY *ENC)(PCtxtHandle, unsigned long, PSecBufferDesc, unsigned long);
typedef SECURITY_STATUS (SEC_ENTRY *DEC)(PCtxtHandle, PSecBufferDesc, unsigned long, unsigned long*);
typedef SECURITY_STATUS (SEC_ENTRY *QCA)(PCtxtHandle, unsigned long, void*);
typedef SECURITY_STATUS (SEC_ENTRY *FCB)(void*);
typedef SECURITY_STATUS (SEC_ENTRY *ACT)(PCtxtHandle, PSecBufferDesc);
typedef SECURITY_STATUS (SEC_ENTRY *DSC)(PCtxtHandle);

static int maxchunk = 1500;
static int rd(SOCKET s, char* b, int n)
{
    int want = 1 + rand() % maxchunk;
    if (want > n) want = n;
    return recv(s, b, want, 0);
}

static void sendall(SOCKET s, const char* b, int n)
{
    while (n > 0) { int k = send(s, b, n, 0); if (k <= 0) { printf("send failed\n"); exit(2); } b += k; n -= k; }
}

int main(int argc, char** argv)
{
    const char* host = argc > 1 ? argv[1] : "localhost";
    int port = argc > 2 ? atoi(argv[2]) : 4433;
    const char* path = argc > 3 ? argv[3] : "/big.txt";
    Table* t;
    CredHandle cred;
    CtxtHandle ctx;
    TimeStamp ts;
    SCHANNEL_CRED sc;
    SecBuffer ib[2], ob[1], db[4];
    SecBufferDesc in, out, dd;
    unsigned long attrs;
    SECURITY_STATUS r;
    static char io[65536];
    int n = 0, first = 1, total = 0, records = 0, zero = 0, incomplete = 0, extra = 0, round = 0;
    SOCKET s;
    struct sockaddr_in a;
    SecPkgContext_StreamSizes sz;
    srand(argc > 4 ? atoi(argv[4]) : 1);
    if (argc > 5) maxchunk = atoi(argv[5]);

    DllMain(NULL, DLL_PROCESS_ATTACH, NULL);
    t = (Table*)P_InitSecurityInterfaceA();

    memset(&sc, 0, sizeof(sc));
    sc.dwVersion = 4; sc.grbitEnabledProtocols = 0xa0; sc.dwFlags = 0x18;
    r = ((ACH)t->fn[2])(NULL, "Microsoft Unified Security Protocol Provider", 2, NULL, &sc, NULL, NULL, &cred, &ts);
    if (r) { printf("ACH %08lx\n", (unsigned long)r); return 1; }

again:   /* RESUME=1: a second connection in the same process, to test resumption */
    n = 0; first = 1; total = records = zero = incomplete = extra = 0;
    remove(argc > 6 ? argv[6] : "got.bin");
    s = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = inet_addr("127.0.0.1");
    if (connect(s, (struct sockaddr*)&a, sizeof(a))) { printf("connect failed\n"); return 1; }

    /* handshake loop (Microsoft's ClientHandshakeLoop shape) */
    for (;;) {
        if (!first && (n == 0 || r == SEC_E_INCOMPLETE_MESSAGE)) {
            int k = rd(s, io + n, sizeof(io) - n);
            if (k <= 0) { printf("server closed during handshake\n"); return 1; }
            n += k;
        }
        ib[0].BufferType = SECBUFFER_TOKEN; ib[0].pvBuffer = io; ib[0].cbBuffer = n;
        ib[1].BufferType = SECBUFFER_EMPTY; ib[1].pvBuffer = NULL; ib[1].cbBuffer = 0;
        in.ulVersion = 0; in.cBuffers = 2; in.pBuffers = ib;
        ob[0].BufferType = SECBUFFER_TOKEN; ob[0].pvBuffer = NULL; ob[0].cbBuffer = 0;
        out.ulVersion = 0; out.cBuffers = 1; out.pBuffers = ob;
        r = ((ISC)t->fn[5])(&cred, first ? NULL : &ctx, (char*)host, 0x11c, 0, 16, first ? NULL : &in, 0,
                            &ctx, &out, &attrs, &ts);
        first = 0;
        if (r == SEC_E_INCOMPLETE_MESSAGE) { incomplete++; continue; }
        if (r != SEC_E_OK && r != SEC_I_CONTINUE_NEEDED) { printf("ISC failed %08lx\n", (unsigned long)r); return 1; }
        if (ob[0].cbBuffer) { sendall(s, ob[0].pvBuffer, ob[0].cbBuffer); ((FCB)t->fn[15])(ob[0].pvBuffer); }
        if (ib[1].BufferType == SECBUFFER_EXTRA) { memmove(io, io + n - ib[1].cbBuffer, ib[1].cbBuffer); n = ib[1].cbBuffer; extra++; }
        else n = 0;
        if (r == SEC_E_OK) break;
    }
    if (getenv("IGNORE_EXTRA") && *getenv("IGNORE_EXTRA") && n) { printf("dropping %d bytes after the handshake, as CE's WinINet does\n", n); n = 0; }
    printf("handshake OK (incomplete %d, extra %d, leftover %d)\n", incomplete, extra, n);

    {
        PCCERT_CONTEXT cc = NULL;
        struct { DWORD p; ALG_ID c; DWORD cs; ALG_ID h; DWORD hs; ALG_ID e; DWORD es; } ci;
        r = ((QCA)t->fn[10])(&ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &cc);
        if (r || !cc) { printf("REMOTE_CERT_CONTEXT %08lx\n", (unsigned long)r); return 1; }
        printf("server cert: %lu bytes, %d in its store\n", (unsigned long)cc->cbCertEncoded, ((int*)cc->hCertStore)[0]);
        { FILE* f = fopen("leaf.der", "wb"); fwrite(cc->pbCertEncoded, 1, cc->cbCertEncoded, f); fclose(f); }
        r = ((QCA)t->fn[10])(&ctx, SECPKG_ATTR_CONNECTION_INFO, &ci);
        printf("connection info %08lx: protocol 0x%lx cipher 0x%x %lu-bit\n", (unsigned long)r, (unsigned long)ci.p, ci.c, (unsigned long)ci.cs);
    }

    r = ((QCA)t->fn[10])(&ctx, SECPKG_ATTR_STREAM_SIZES, &sz);
    {
        static char req[16384 + 1];
        char* buf;
        int len = sprintf(req, "GET %s HTTP/1.0\r\nHost: %s\r\n", path, host);
        if (getenv("PAD")) {          /* make the request exactly the biggest message allowed */
            len += sprintf(req + len, "X-Pad: ");
            while (len < (int)sz.cbMaximumMessage - 4) req[len++] = 'a';
            req[len] = 0;
        }
        len += sprintf(req + len, "\r\n\r\n");
        buf = malloc(sz.cbHeader + len + sz.cbTrailer);
        memcpy(buf + sz.cbHeader, req, len);
        /* TOKENBUF=1: WinINet on CE's convention, SECBUFFER_TOKEN for header and trailer */
        db[0].BufferType = getenv("TOKENBUF") ? SECBUFFER_TOKEN : SECBUFFER_STREAM_HEADER; db[0].pvBuffer = buf; db[0].cbBuffer = sz.cbHeader;
        db[1].BufferType = SECBUFFER_DATA; db[1].pvBuffer = buf + sz.cbHeader; db[1].cbBuffer = len;
        db[2].BufferType = getenv("TOKENBUF") ? SECBUFFER_TOKEN : SECBUFFER_STREAM_TRAILER; db[2].pvBuffer = buf + sz.cbHeader + len; db[2].cbBuffer = sz.cbTrailer;
        db[3].BufferType = SECBUFFER_EMPTY; db[3].pvBuffer = NULL; db[3].cbBuffer = 0;
        dd.ulVersion = 0; dd.cBuffers = 4; dd.pBuffers = db;
        r = ((ENC)t->fn[24])(&ctx, 0, &dd, 0);
        if (r) { printf("Encrypt %08lx\n", (unsigned long)r); return 1; }
        printf("request: %d bytes -> record %lu+%lu+%lu\n", len, db[0].cbBuffer, db[1].cbBuffer, db[2].cbBuffer);
        sendall(s, buf, db[0].cbBuffer + db[1].cbBuffer + db[2].cbBuffer);
        free(buf);
    }

    /* read loop */
    {
        FILE* f = fopen(argc > 6 ? argv[6] : "got.bin", "wb");
        int need_read = n == 0;
        incomplete = 0;
        for (;;) {
            if (need_read) {
                int k = rd(s, io + n, sizeof(io) - n);
                if (k <= 0) { printf("server closed the socket\n"); break; }
                n += k;
            }
            db[0].BufferType = SECBUFFER_DATA; db[0].pvBuffer = io; db[0].cbBuffer = n;
            db[1].BufferType = db[2].BufferType = db[3].BufferType = SECBUFFER_EMPTY;
            dd.ulVersion = 0; dd.cBuffers = 4; dd.pBuffers = db;
            r = ((DEC)t->fn[25])(&ctx, &dd, 0, NULL);
            if (r == SEC_E_INCOMPLETE_MESSAGE) { incomplete++; need_read = 1; continue; }
            if (r != SEC_E_OK && r != SEC_I_CONTEXT_EXPIRED) { printf("Decrypt failed %08lx\n", (unsigned long)r); return 1; }
            {
                int i, got = 0;
                SecBuffer* ex = NULL;
                for (i = 0; i < 4; i++) {
                    if (db[i].BufferType == SECBUFFER_DATA) { fwrite(db[i].pvBuffer, 1, db[i].cbBuffer, f); total += db[i].cbBuffer; got = db[i].cbBuffer; }
                    if (db[i].BufferType == SECBUFFER_EXTRA) ex = &db[i];
                }
                records++;
                if (got == 0) zero++;
                if (got == 0 && r == SEC_E_OK && getenv("STRICT") && *getenv("STRICT")) { printf("empty DecryptMessage result\n"); return 1; }
                if (ex) { memmove(io, ex->pvBuffer, ex->cbBuffer); n = ex->cbBuffer; need_read = 0; }
                else { n = 0; need_read = 1; }
            }
            if (r == SEC_I_CONTEXT_EXPIRED) { printf("close_notify received\n"); break; }
        }
        fclose(f);
    }
    printf("received %d bytes in %d records (%d empty, %d incomplete)\n", total, records, zero, incomplete);

    {   /* shutdown: ApplyControlToken + ISC gives close_notify */
        DWORD tok = 1;
        SecBuffer b; SecBufferDesc bd;
        b.BufferType = SECBUFFER_TOKEN; b.pvBuffer = &tok; b.cbBuffer = 4;
        bd.ulVersion = 0; bd.cBuffers = 1; bd.pBuffers = &b;
        r = ((ACT)t->fn[9])(&ctx, &bd);
        ob[0].BufferType = SECBUFFER_TOKEN; ob[0].pvBuffer = NULL; ob[0].cbBuffer = 0;
        out.cBuffers = 1; out.pBuffers = ob;
        r = ((ISC)t->fn[5])(&cred, &ctx, (char*)host, 0x11c, 0, 16, NULL, 0, &ctx, &out, &attrs, &ts);
        printf("shutdown: %08lx, close_notify %lu bytes\n", (unsigned long)r, ob[0].cbBuffer);
        if (ob[0].pvBuffer) ((FCB)t->fn[15])(ob[0].pvBuffer);
    }
    ((DSC)t->fn[8])(&ctx);
    closesocket(s);
    if (getenv("RESUME") && round++ == 0) goto again;
    return 0;
}
