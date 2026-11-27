/* moddump.c - CeTls.exe: copy the ROM's wininet, schannel and crypt32 code to files.
 *
 * Copyright (C) 2026 the CeTls authors. GPLv3 (see LICENSE).
 *
 * WinINet rejects CeTls's certificates with "name doesn't match" even though they
 * are byte-for-byte the ones the ROM SChannel hands it, and the calls it makes to
 * schannel.dll are all logged and answered like the ROM does. Whatever it checks is
 * inside wininet.dll, so this copies the modules out to read offline:
 *
 *   CeTls-dump.txt          memory map, every export address, and what each .bin holds
 *   CeTls-<module>-<n>.bin  the module's mapped memory, in pieces under 1 MB
 *   CeTls-data-<n>.bin      writable regions that hold import tables (they point at
 *                           crypt32/schannel exports), so calls can be matched to names
 *
 * Runs once, in the /romdump child while the ROM SChannel is active; delete
 * CeTls-dump.txt to run it again. Nothing leaves the device unless you send it.
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define CHUNK (960 * 1024)
#define PAGE 4096
#define MAX_ADDRS 4096

extern WCHAR g_dir[MAX_PATH];
void logline(const char* fmt, ...);

static HANDLE g_txt = INVALID_HANDLE_VALUE;
static DWORD g_addr[MAX_ADDRS];
static int g_naddr;
static int g_files;

static void txt(const char* fmt, ...)
{
    char line[400];
    int n;
    DWORD w;
    va_list ap;
    va_start(ap, fmt);
    n = _vsnprintf(line, sizeof(line) - 3, fmt, ap);
    va_end(ap);
    if (n < 0) n = (int)sizeof(line) - 3;
    line[n++] = '\r';
    line[n++] = '\n';
    if (g_txt != INVALID_HANDLE_VALUE) WriteFile(g_txt, line, n, &w, NULL);
}

static int readable(DWORD p)
{
    return !IsBadReadPtr((const void*)p, PAGE);
}

/* Writes [lo, hi) to CeTls-<tag>-<n>.bin files; unreadable pages become zeros. */
static void dump_range(const char* tag, DWORD lo, DWORD hi)
{
    static BYTE zero[PAGE];
    DWORD p = lo;
    int part = 0;
    while (p < hi) {
        WCHAR name[MAX_PATH];
        HANDLE f;
        DWORD end = p + CHUNK < hi ? p + CHUNK : hi, start = p, w;
        int bad = 0;
        _snwprintf(name, MAX_PATH - 1, L"%s\\CeTls-%hs-%d.bin", g_dir, tag, part);
        name[MAX_PATH - 1] = 0;
        f = CreateFile(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f == INVALID_HANDLE_VALUE) { txt("can't create CeTls-%s-%d.bin (%lu)", tag, part, GetLastError()); return; }
        for (; p < end; p += PAGE) {
            if (readable(p)) WriteFile(f, (const void*)p, PAGE, &w, NULL);
            else { WriteFile(f, zero, PAGE, &w, NULL); bad++; }
        }
        CloseHandle(f);
        txt("file CeTls-%s-%d.bin: 0x%08lx-0x%08lx (%lu KB), %d unreadable page(s) written as zeros",
            tag, part, start, end, (end - start) / 1024, bad);
        part++;
        g_files++;
    }
}

static void region_map(const char* what, DWORD lo, DWORD hi)
{
    MEMORY_BASIC_INFORMATION mi;
    DWORD p = lo;
    int lines = 0;
    txt("memory map around %s, 0x%08lx-0x%08lx:", what, lo, hi);
    while (p < hi && lines < 300) {
        if (VirtualQuery((void*)p, &mi, sizeof(mi)) != sizeof(mi) || mi.RegionSize == 0) { p += 0x10000; continue; }
        txt("  0x%08lx +0x%08lx state 0x%lx protect 0x%lx type 0x%lx alloc 0x%08lx", (DWORD)mi.BaseAddress,
            mi.RegionSize, mi.State, mi.Protect, mi.Type, (DWORD)mi.AllocationBase);
        lines++;
        p = (DWORD)mi.BaseAddress + mi.RegionSize;
    }
}

/* Committed span around p: neighbouring committed regions with the same allocation base. */
static void span(DWORD p, DWORD* lo, DWORD* hi)
{
    MEMORY_BASIC_INFORMATION mi;
    void* base;
    if (VirtualQuery((void*)(p & ~(PAGE - 1)), &mi, sizeof(mi)) != sizeof(mi)) { *lo = p & ~(PAGE - 1); *hi = *lo + PAGE; return; }
    base = mi.AllocationBase;
    *lo = (DWORD)mi.BaseAddress;
    *hi = *lo + mi.RegionSize;
    while (*lo > 0x10000 && p - *lo < 0x400000) {
        if (VirtualQuery((void*)(*lo - 1), &mi, sizeof(mi)) != sizeof(mi)) break;
        if (mi.State != MEM_COMMIT || mi.AllocationBase != base) break;
        *lo = (DWORD)mi.BaseAddress;
    }
    while (*hi - p < 0x400000) {
        if (VirtualQuery((void*)*hi, &mi, sizeof(mi)) != sizeof(mi)) break;
        if (mi.State != MEM_COMMIT || mi.AllocationBase != base || mi.RegionSize == 0) break;
        *hi += mi.RegionSize;
    }
}

static int cmp_addr(const void* a, const void* b)
{
    DWORD x = *(const DWORD*)a, y = *(const DWORD*)b;
    return x < y ? -1 : x > y;
}

static int known(DWORD v)
{
    int lo = 0, hi = g_naddr - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (g_addr[mid] == v) return 1;
        if (g_addr[mid] < v) lo = mid + 1; else hi = mid - 1;
    }
    return 0;
}

/* Logs every export of a module by ordinal and dumps the memory around them. */
static void dump_module(const WCHAR* file, const char* tag, int maxOrd, int keep, const WCHAR** names)
{
    HMODULE m = LoadLibrary(file);
    DWORD mn = 0xffffffff, mx = 0, lo, hi, slo, shi;
    int i, n = 0;
    if (m == NULL) { txt("module %s: LoadLibrary failed (%lu)", tag, GetLastError()); return; }
    txt("module %s: handle 0x%08lx", tag, (DWORD)m);
    for (i = 1; i <= maxOrd; i++) {
        DWORD a = (DWORD)GetProcAddress(m, (LPCWSTR)(DWORD)i);
        if (a == 0) continue;
        txt("export %s @%d 0x%08lx", tag, i, a);
        n++;
        if (a < mn) mn = a;
        if (a > mx) mx = a;
        if (keep && g_naddr < MAX_ADDRS) g_addr[g_naddr++] = a & ~1UL;
    }
    for (i = 0; names && names[i]; i++) {
        DWORD a = (DWORD)GetProcAddress(m, names[i]);
        txt("name %s %S 0x%08lx", tag, names[i], a);
    }
    txt("module %s: %d export(s) by ordinal, 0x%08lx-0x%08lx", tag, n, mn, mx);
    if (n == 0) return;
    span(mn, &lo, &hi);
    span(mx, &slo, &shi);
    if (slo < lo) lo = slo;
    if (shi > hi) hi = shi;
    if (lo + 0x100000 < mn) lo = (mn - 0x100000) & ~(PAGE - 1);
    if (hi > mx + 0x100000) hi = (mx + 0x100000 + PAGE) & ~(PAGE - 1);
    region_map(tag, lo > 0x40000 ? lo - 0x40000 : 0, hi + 0x40000);
    dump_range(tag, lo, hi);
}

/* Writable regions holding import tables: many dwords equal to known export addresses. */
static void dump_import_tables(void)
{
    MEMORY_BASIC_INFORMATION mi;
    DWORD p = 0x10000;
    int found = 0;
    qsort(g_addr, g_naddr, sizeof(DWORD), cmp_addr);
    while (p < 0x04000000 && found < 12) {
        DWORD base, size, q, end;
        int hits = 0;
        if (VirtualQuery((void*)p, &mi, sizeof(mi)) != sizeof(mi) || mi.RegionSize == 0) { p += 0x10000; continue; }
        base = (DWORD)mi.BaseAddress;
        size = mi.RegionSize;
        p = base + size;
        if (mi.State != MEM_COMMIT) continue;
        if (!(mi.Protect & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) continue;
        if (mi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) continue;
        end = base + (size > 0x100000 ? 0x100000 : size);
        for (q = base; q < end; q += PAGE) {
            DWORD k;
            if (!readable(q)) continue;
            for (k = 0; k < PAGE; k += 4)
                if (known(*(const DWORD*)(q + k) & ~1UL)) hits++;
        }
        if (hits >= 4) {
            char tag[16];
            txt("writable region 0x%08lx +0x%08lx (protect 0x%lx, alloc 0x%08lx): %d known export address(es)",
                base, size, mi.Protect, (DWORD)mi.AllocationBase, hits);
            _snprintf(tag, sizeof(tag), "data%d", found);
            dump_range(tag, base, base + (size > 0x40000 ? 0x40000 : size));
            found++;
        }
    }
    txt("%d writable region(s) with import tables", found);
}

int moddump(void)
{
    static const WCHAR* wininetNames[] = { L"InternetOpenW", L"HttpSendRequestW", L"InternetReadFile",
        L"InternetQueryOptionW", L"InternetErrorDlg", NULL };
    static const WCHAR* crypt32Names[] = { L"CertGetCertificateChain", L"CertVerifyCertificateChainPolicy",
        L"CertGetNameStringW", L"CertGetNameStringA", L"CertNameToStrW", L"CertNameToStrA", L"CertFindExtension",
        L"CryptDecodeObject", L"CryptDecodeObjectEx", L"CertCompareCertificateName", L"CertFindRDNAttr",
        L"CertGetCertificateContextProperty", L"CertFreeCertificateChain", L"CertDuplicateCertificateContext",
        L"CertFreeCertificateContext", L"CertGetIntendedKeyUsage", L"CertVerifyTimeValidity", L"CertRDNValueToStrW",
        L"CertRDNValueToStrA", L"CertGetEnhancedKeyUsage", L"CertVerifyRevocation", L"CertOpenStore",
        L"CertAddEncodedCertificateToStore", L"CertCreateCertificateContext", NULL };
    static const WCHAR* schannelNames[] = { L"SslCrackCertificate", L"SslFreeCertificate", L"SslEmptyCache",
        L"SslEmptyCacheW", L"SslEmptyCacheA", L"SslGetServerIdentity", L"SslLoadCertificate", L"SslGenerateRandomBits",
        L"SslGetDefaultIssuers", L"SetContextAttributesA", L"SetContextAttributesW", L"SpLsaModeInitialize",
        L"SpUserModeInitialize", L"SslFreeCustomBuffer", L"SslOidToString", L"AddSecurityPackageA", NULL };
    WCHAR name[MAX_PATH];
    DWORD t0 = GetTickCount();

    _snwprintf(name, MAX_PATH - 1, L"%s\\CeTls-dump.txt", g_dir);
    name[MAX_PATH - 1] = 0;
    if (GetFileAttributes(name) != 0xffffffff) return 0;      /* done before */
    g_txt = CreateFile(name, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_txt == INVALID_HANDLE_VALUE) { logline("[dump] can't create CeTls-dump.txt (%lu)", GetLastError()); return 0; }
    logline("[dump] copying wininet, schannel and crypt32 out of ROM (once; see CeTls-dump.txt)");
    txt("CeTls module dump");

    dump_module(L"crypt32.dll", "crypt32", 400, 1, crypt32Names);
    dump_module(L"schannel.dll", "schannel", 60, 1, schannelNames);
    dump_module(L"secur32.dll", "secur32", 60, 1, NULL);
    dump_module(L"wininet.dll", "wininet", 600, 0, wininetNames);
    dump_import_tables();

    txt("done in %lu ms, %d file(s)", GetTickCount() - t0, g_files);
    CloseHandle(g_txt);
    g_txt = INVALID_HANDLE_VALUE;
    logline("[dump] wrote CeTls-dump.txt and %d .bin file(s) in %lu ms", g_files, GetTickCount() - t0);
    return 1;
}
