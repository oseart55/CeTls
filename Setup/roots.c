/* roots.c - CeTls.exe: brings the device's root certificates up to date.
 *
 * Copyright (C) 2026 the CeTls authors. GPLv3 (see LICENSE). The certificates in
 * roots.h are Mozilla's (MPL 2.0), from the certifi package.
 *
 * WinINet checks a server's certificate chain against the LOCAL_MACHINE ROOT
 * store, and this device's store predates many current roots (api.github.com's,
 * Sectigo Public Server Authentication Root R46, for one). This adds the roots in
 * roots.h that the store lacks, and remembers which ones it added (as
 * HKLM\Software\CeTls\Roots\<SHA-1>), so that removing them takes out exactly
 * those and nothing the device came with.
 */
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <string.h>
#include "roots.h"

#define ROOTKEY L"Software\\CeTls\\Roots"
#define MAX_STORE 400

void logline(const char* fmt, ...);   /* setup.c */

static HCERTSTORE open_root(void)
{
    return CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, L"ROOT");
}

/* The certificate in the store with exactly these bytes, or NULL (free it). */
static PCCERT_CONTEXT find(HCERTSTORE st, const unsigned char* der, unsigned len)
{
    PCCERT_CONTEXT c = NULL;
    while ((c = CertEnumCertificatesInStore(st, c)) != NULL)
        if (c->cbCertEncoded == len && memcmp(c->pbCertEncoded, der, len) == 0) return c;
    return NULL;
}

static void value_name(const RootCert* r, WCHAR* out, int cap)
{
    int i;
    for (i = 0; r->sha1[i] && i < cap - 1; i++) out[i] = (WCHAR)r->sha1[i];
    out[i] = 0;
}

static int was_added(HKEY k, const RootCert* r)
{
    WCHAR name[48];
    DWORD v = 0, type, len = sizeof(v);
    if (k == NULL) return 0;
    value_name(r, name, 48);
    return RegQueryValueEx(k, name, NULL, &type, (BYTE*)&v, &len) == ERROR_SUCCESS && type == REG_DWORD && v;
}

/* How many of roots.h's certificates the ROOT store lacks (-1: can't open it). */
int roots_missing(void)
{
    HCERTSTORE st = open_root();
    unsigned i;
    int n = 0;
    if (st == NULL) { logline("roots: can't open the ROOT store (0x%08lx)", GetLastError()); return -1; }
    for (i = 0; i < ROOT_COUNT; i++) {
        PCCERT_CONTEXT c = find(st, ROOTS[i].der, ROOTS[i].len);
        if (c) CertFreeCertificateContext(c); else n++;
    }
    CertCloseStore(st, 0);
    return n;
}

/* Adds the missing ones. Returns how many were added. */
int roots_add(void)
{
    typedef BOOL (WINAPI *VerifyFn)(HCRYPTPROV, DWORD, const BYTE*, DWORD, PCERT_PUBLIC_KEY_INFO);
    HMODULE m = LoadLibrary(L"crypt32.dll");
    VerifyFn verify = m ? (VerifyFn)GetProcAddress(m, L"CryptVerifyCertificateSignature") : NULL;
    HCERTSTORE st = open_root();
    HKEY k = NULL;
    DWORD disp;
    unsigned i;
    int added = 0, failed = 0, unchecked = 0;
    if (st == NULL) { logline("roots: can't open the ROOT store (0x%08lx)", GetLastError()); if (m) FreeLibrary(m); return 0; }
    RegCreateKeyEx(HKEY_LOCAL_MACHINE, ROOTKEY, 0, NULL, 0, 0, NULL, &k, &disp);
    for (i = 0; i < ROOT_COUNT; i++) {
        const RootCert* r = &ROOTS[i];
        PCCERT_CONTEXT c = find(st, r->der, r->len), x = NULL;
        if (c) { CertFreeCertificateContext(c); continue; }
        if (!CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, r->der, r->len, CERT_STORE_ADD_NEW, &x)) {
            logline("roots: couldn't add \"%s\" (0x%08lx)", r->name, GetLastError());
            failed++;
            continue;
        }
        if (k) {
            WCHAR name[48];
            DWORD one = 1;
            value_name(r, name, 48);
            RegSetValueEx(k, name, 0, REG_DWORD, (const BYTE*)&one, sizeof(one));
        }
        /* Whether crypt32 can check this root's own signature tells whether it can
         * check the certificates the root signs (the same hash, mostly). */
        if (x && verify && !verify(0, X509_ASN_ENCODING, r->der, r->len, &x->pCertInfo->SubjectPublicKeyInfo)) {
            logline("roots: added \"%s\", but crypt32 can't check its signature (0x%08lx)", r->name, GetLastError());
            unchecked++;
        }
        if (x) CertFreeCertificateContext(x);
        added++;
    }
    if (k) RegCloseKey(k);
    CertCloseStore(st, 0);
    if (m) FreeLibrary(m);
    logline("roots: added %d of %u current root certificate(s)%s%s", added, (unsigned)ROOT_COUNT,
            failed ? "; some couldn't be added" : "", unchecked ? "; crypt32 can't check some (see above)" : "");
    return added;
}

/* Removes the roots this added (none the device came with). Returns how many. */
int roots_remove(void)
{
    HCERTSTORE st;
    HKEY k;
    unsigned i;
    int removed = 0;
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, ROOTKEY, 0, 0, &k) != ERROR_SUCCESS) return 0;
    st = open_root();
    if (st == NULL) { RegCloseKey(k); return 0; }
    for (i = 0; i < ROOT_COUNT; i++) {
        const RootCert* r = &ROOTS[i];
        PCCERT_CONTEXT c;
        WCHAR name[48];
        if (!was_added(k, r)) continue;
        c = find(st, r->der, r->len);
        if (c && CertDeleteCertificateFromStore(c)) removed++;   /* frees c, even on failure */
        value_name(r, name, 48);
        RegDeleteValue(k, name);
    }
    CertCloseStore(st, 0);
    RegCloseKey(k);
    if (removed) logline("roots: removed the %d root certificate(s) CeTls had added", removed);
    return removed;
}
