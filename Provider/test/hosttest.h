/* hosttest.h - just enough of the Windows / SSPI / crypt32 API to build cetls.c on
 * Linux, so its handshake and record handling can be tested against a real TLS
 * server (see run.sh). Not part of the device build. */
#ifndef HOSTTEST_H
#define HOSTTEST_H
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <wchar.h>
#include <pthread.h>
#include <time.h>

typedef uint8_t BYTE;
typedef uint32_t DWORD;
typedef int32_t LONG;
typedef int BOOL;
typedef uintptr_t ULONG_PTR;
typedef wchar_t WCHAR;
typedef void* HANDLE;
typedef void* HKEY;
typedef void* LPVOID;
typedef unsigned int ALG_ID;
typedef long SECURITY_STATUS;
typedef void* HCERTSTORE;
#define TRUE 1
#define FALSE 0
#define WINAPI
#define SEC_ENTRY
#define MAX_PATH 260
#define L_(x) L##x

typedef struct { ULONG_PTR dwLower, dwUpper; } SecHandle, CredHandle, CtxtHandle, *PCredHandle, *PCtxtHandle;
typedef struct { DWORD LowPart; LONG HighPart; } TimeStamp, *PTimeStamp;
typedef struct { unsigned long cbBuffer, BufferType; void* pvBuffer; } SecBuffer, *PSecBuffer;
typedef struct { unsigned long ulVersion, cBuffers; PSecBuffer pBuffers; } SecBufferDesc, *PSecBufferDesc;
typedef struct { unsigned long cbHeader, cbTrailer, cbMaximumMessage, cBuffers, cbBlockSize; } SecPkgContext_StreamSizes;
typedef struct { DWORD dwVersion, cCreds; void* paCred; HCERTSTORE hRootStore; DWORD cMappers; void* aphMappers;
                 DWORD cSupportedAlgs; ALG_ID* palgSupportedAlgs; DWORD grbitEnabledProtocols, dwMinimumCipherStrength,
                 dwMaximumCipherStrength, dwSessionLifespan, dwFlags, reserved; } SCHANNEL_CRED;

typedef struct { DWORD dwLowDateTime, dwHighDateTime; } FILETIME;
typedef struct { DWORD Type; DWORD cbKey; BYTE pKey[1]; } PctPublicKey;
typedef struct { DWORD Version; DWORD SerialNumber[4]; ALG_ID SignatureAlgorithm; FILETIME ValidFrom, ValidUntil;
                 char* pszIssuer; char* pszSubject; PctPublicKey* pPublicKey; } X509Certificate;
#define ERROR_INVALID_PARAMETER 87
#define ERROR_NOT_ENOUGH_MEMORY 8

/* the parts of a certificate context the test looks at */
typedef struct { DWORD dwCertEncodingType; BYTE* pbCertEncoded; DWORD cbCertEncoded; void* pCertInfo; HCERTSTORE hCertStore; } CERT_CONTEXT;
typedef const CERT_CONTEXT* PCCERT_CONTEXT;

#define SEC_E_OK                    ((SECURITY_STATUS)0)
#define SEC_I_CONTINUE_NEEDED       ((SECURITY_STATUS)0x00090312)
#define SEC_I_CONTEXT_EXPIRED       ((SECURITY_STATUS)0x00090317)
#define SEC_E_INSUFFICIENT_MEMORY   ((SECURITY_STATUS)0x80090300)
#define SEC_E_INVALID_HANDLE        ((SECURITY_STATUS)0x80090301)
#define SEC_E_UNSUPPORTED_FUNCTION  ((SECURITY_STATUS)0x80090302)
#define SEC_E_INTERNAL_ERROR        ((SECURITY_STATUS)0x80090304)
#define SEC_E_INVALID_TOKEN         ((SECURITY_STATUS)0x80090308)
#define SEC_E_CONTEXT_EXPIRED       ((SECURITY_STATUS)0x80090317)
#define SEC_E_INCOMPLETE_MESSAGE    ((SECURITY_STATUS)0x80090318)
#define SEC_E_BUFFER_TOO_SMALL      ((SECURITY_STATUS)0x80090321)
#define SEC_E_ILLEGAL_MESSAGE       ((SECURITY_STATUS)0x80090326)
#define SEC_E_DECRYPT_FAILURE       ((SECURITY_STATUS)0x80090330)
#define SEC_E_ALGORITHM_MISMATCH    ((SECURITY_STATUS)0x80090331)

#define SECBUFFER_EMPTY 0
#define SECBUFFER_DATA 1
#define SECBUFFER_TOKEN 2
#define SECBUFFER_MISSING 4
#define SECBUFFER_EXTRA 5
#define SECBUFFER_STREAM_TRAILER 6
#define SECBUFFER_STREAM_HEADER 7
#define SECBUFFER_ATTRMASK 0xF0000000

#define ISC_REQ_ALLOCATE_MEMORY 0x100
#define ISC_RET_REPLAY_DETECT 0x4
#define ISC_RET_SEQUENCE_DETECT 0x8
#define ISC_RET_CONFIDENTIALITY 0x10
#define ISC_RET_ALLOCATED_MEMORY 0x100
#define ISC_RET_STREAM 0x8000
#define SECPKG_CRED_OUTBOUND 2
#define SECPKG_ATTR_STREAM_SIZES 4
#define SECPKG_ATTR_KEY_INFO 5
#define SECPKG_ATTR_REMOTE_CERT_CONTEXT 0x53
#define SECPKG_ATTR_CIPHER_STRENGTHS 0x57
#define SECPKG_ATTR_CONNECTION_INFO 0x5a
#define SP_PROT_TLS1_CLIENT 0x80
#define SCHANNEL_SHUTDOWN 1
#define CALG_AES_128 0x660e
#define CALG_AES_256 0x6610
#define CALG_SHA1 0x8004
#define CALG_RSA_KEYX 0xa400
#define CALG_RSA_SIGN 0x2400
#define X509_ASN_ENCODING 1
#define PKCS_7_ASN_ENCODING 0x10000
#define CERT_STORE_ADD_ALWAYS 4
#define CERT_STORE_PROV_MEMORY ((const char*)2)
#define LMEM_FIXED 0
#define LPTR 0x40
#define CP_ACP 0
#define DLL_PROCESS_ATTACH 1
#define DLL_PROCESS_DETACH 0
#define HKEY_LOCAL_MACHINE ((HKEY)1)
#define ERROR_SUCCESS 0
#define ERROR_NOT_SUPPORTED 50
#define REG_SZ 1
#define REG_DWORD 4

typedef pthread_mutex_t CRITICAL_SECTION;
static inline void InitializeCriticalSection(CRITICAL_SECTION* c) { pthread_mutex_init(c, NULL); }
static inline void EnterCriticalSection(CRITICAL_SECTION* c) { pthread_mutex_lock(c); }
static inline void LeaveCriticalSection(CRITICAL_SECTION* c) { pthread_mutex_unlock(c); }
static inline void* LocalAlloc(int f, size_t n) { return f & LPTR ? calloc(1, n) : malloc(n); }
static inline void* LocalFree(void* p) { free(p); return NULL; }
static inline DWORD GetTickCount(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (DWORD)(t.tv_sec * 1000 + t.tv_nsec / 1000000); }
/* The registry: HKLM\Software\CeTls DWORDs come from CETLS_<name> environment variables. */
static inline long RegOpenKeyEx(HKEY a, const WCHAR* b, int c, int d, HKEY* e) { (void)a; (void)b; (void)c; (void)d; (void)e; return 0; }
static inline long RegQueryValueEx(HKEY a, const WCHAR* b, void* c, DWORD* d, BYTE* e, DWORD* f)
{
    char name[80] = "CETLS_";
    int i;
    const char* v;
    (void)a; (void)c;
    for (i = 0; b[i] && i < 70; i++) name[6 + i] = (char)b[i];
    name[6 + i] = 0;
    v = getenv(name);
    if (v == NULL || e == NULL || f == NULL || *f < 4) return 2;
    if (d) *d = REG_DWORD;
    *(DWORD*)e = (DWORD)atol(v);
    *f = 4;
    return 0;
}
static inline long RegCloseKey(HKEY a) { (void)a; return 0; }
static inline DWORD GetModuleFileName(void* m, WCHAR* b, DWORD n) { (void)m; wcsncpy(b, L"\\test\\harness.exe", n); return 1; }
static inline int WideCharToMultiByte(int cp, int f, const WCHAR* w, int n, char* o, int on, void* a, void* b)
{ int i; (void)cp; (void)f; (void)n; (void)a; (void)b; for (i = 0; i < on - 1 && w[i]; i++) o[i] = (char)w[i]; o[i] = 0; return i + 1; }
static inline void SetLastError(DWORD e) { (void)e; }
static inline DWORD GetLastError(void) { return 0; }
#define _snprintf snprintf
#define _vsnprintf vsnprintf
/* logging is off in the test (no registry), but must compile */
typedef struct { short wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; } SYSTEMTIME;
static inline void GetLocalTime(SYSTEMTIME* t) { memset(t, 0, sizeof(*t)); }
#define INVALID_HANDLE_VALUE ((HANDLE)-1)
static inline HANDLE CreateMutex(void* a, int b, const WCHAR* c) { (void)a; (void)b; (void)c; return NULL; }
static inline DWORD WaitForSingleObject(HANDLE h, DWORD t) { (void)h; (void)t; return 0; }
static inline BOOL ReleaseMutex(HANDLE h) { (void)h; return TRUE; }
static inline BOOL CloseHandle(HANDLE h) { (void)h; return TRUE; }
static inline HANDLE CreateFile(const WCHAR* a, ...) { (void)a; return INVALID_HANDLE_VALUE; }
static inline DWORD GetFileSize(HANDLE h, DWORD* p) { (void)h; (void)p; return 0; }
static inline DWORD SetFilePointer(HANDLE h, long a, long* b, int c) { (void)h; (void)a; (void)b; (void)c; return 0; }
static inline BOOL SetEndOfFile(HANDLE h) { (void)h; return TRUE; }
static inline BOOL WriteFile(HANDLE h, const void* b, DWORD n, DWORD* w, void* o) { (void)h; (void)b; (void)n; (void)w; (void)o; return TRUE; }
#define GENERIC_WRITE 0
#define FILE_SHARE_READ 0
#define OPEN_ALWAYS 0
#define FILE_ATTRIBUTE_NORMAL 0
#define FILE_BEGIN 0
#define FILE_END 2

/* crypt32: a "store" is a counter; contexts copy the DER so the test can check them. */
typedef struct { int count; } TestStore;
static inline HCERTSTORE CertOpenStore(const char* p, DWORD a, void* b, DWORD c, const void* d)
{ (void)p; (void)a; (void)b; (void)c; (void)d; return calloc(1, sizeof(TestStore)); }
static inline BOOL CertAddEncodedCertificateToStore(HCERTSTORE st, DWORD enc, const BYTE* der, DWORD len, DWORD how, PCCERT_CONTEXT* out)
{
    CERT_CONTEXT* c;
    (void)enc; (void)how;
    ((TestStore*)st)->count++;
    if (out) {
        c = (CERT_CONTEXT*)calloc(1, sizeof(*c));
        c->pbCertEncoded = (BYTE*)malloc(len);
        memcpy(c->pbCertEncoded, der, len);
        c->cbCertEncoded = len;
        c->hCertStore = st;
        *out = c;
    }
    return TRUE;
}
#define CERT_SHA1_HASH_PROP_ID 3
static inline PCCERT_CONTEXT CertCreateCertificateContext(DWORD enc, const BYTE* der, DWORD len)
{ PCCERT_CONTEXT c = NULL; HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
  CertAddEncodedCertificateToStore(st, enc, der, len, CERT_STORE_ADD_ALWAYS, &c); return c; }
static inline BOOL CertGetCertificateContextProperty(PCCERT_CONTEXT c, DWORD id, void* v, DWORD* n)
{ (void)c; (void)id; (void)v; (void)n; return FALSE; }
static inline BOOL CertCloseStore(HCERTSTORE st, DWORD f) { (void)f; free(st); return TRUE; }
static inline PCCERT_CONTEXT CertDuplicateCertificateContext(PCCERT_CONTEXT c)
{ CERT_CONTEXT* d = (CERT_CONTEXT*)malloc(sizeof(*d)); *d = *c; d->pbCertEncoded = (BYTE*)malloc(c->cbCertEncoded);
  memcpy(d->pbCertEncoded, c->pbCertEncoded, c->cbCertEncoded); return d; }
static inline BOOL CertFreeCertificateContext(PCCERT_CONTEXT c) { if (c) { free(c->pbCertEncoded); free((void*)c); } return TRUE; }
#endif
