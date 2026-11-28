/* user_settings.h - wolfSSL build configuration for the CeTls schannel.dll
 *
 * Based on CeHttps's settings (same device, same wolfSSL), with these changes:
 *   - TLS 1.0 / 1.1 kept as a fallback (the ROM SChannel's only protocols), so
 *     servers that work today keep working; TLS 1.2 is preferred.
 *   - TLS 1.3, preferred, with the hybrid post-quantum key exchange
 *     X25519MLKEM768 (and X25519 / P-256 / P-384). WinINet checks certificates
 *     itself and this device's crypt32 only handles RSA, so CeTls offers only
 *     RSA signature algorithms (cetls.c), which makes servers send an RSA
 *     certificate; the TLS 1.2 suites are limited to RSA authentication too.
 *   - Session tickets and resumption (cetls.c keeps a small per-host cache).
 *   - Static-RSA key exchange for old servers.
 *   - The peer's whole certificate chain is kept, to hand to WinINet.
 *
 * Target: Windows Embedded Handheld 6.5 (CE 5.2), ARMv5 (PXA32x), VS2008
 *         Smart Device project, "Windows Mobile 6 Professional SDK (ARMV4I)".
 *
 * Add WOLFSSL_USER_SETTINGS to the project's preprocessor definitions and put
 * this folder on the include path so wolfSSL picks this file up.
 */
#ifndef CETLS_USER_SETTINGS_H
#define CETLS_USER_SETTINGS_H

#ifndef _WIN32_WCE
    #error "This configuration is meant for Windows Mobile / Windows CE builds"
#endif

/* ---------------------------------------------------------------- platform */
#define WOLFSSL_NO_ASM          /* portable C everywhere (no ARMv5 asm paths) */
#define NO_FILESYSTEM           /* CA bundle is passed in as a memory buffer  */
#define NO_WRITEV
#define NO_MAIN_DRIVER
/* Multi-threaded: wolfSSL guards its shared state with Win32 critical
   sections. Reference counts use those too rather than compiler atomics,
   which VS2008's ARM compiler may not offer.                              */
#define WOLFSSL_NO_ATOMICS
#define WOLFSSL_SMALL_STACK     /* keep big temporaries off the 64 KB stack   */
#define WOLFSSL_IGNORE_FILE_WARN

/* The XScale (ARMv5) faults on unaligned 16/32-bit loads and stores.
 * wolfSSL only enables its byte-wise code paths for ARM when it sees GCC's
 * __arm__; Microsoft's compiler defines _M_ARM instead, so force them on. */
#define WOLFSSL_USE_ALIGN
#define WOLFSSL_GENERAL_ALIGNMENT 4
#define XSTREAM_ALIGN

/* CE's limits.h has no ULLONG_MAX, so wolfSSL can't detect these itself. */
#define SIZEOF_LONG       4
#define SIZEOF_LONG_LONG  8

/* CE's CRT only has the underscore-prefixed version. */
#define XVSNPRINTF _vsnprintf

/* -------------------------------------------------------- windows.h / time
 * Pull in windows.h first (without the old winsock.h) so wolfSSL sees the
 * Windows min()/max() macros before it decides whether to define its own,
 * and so its built-in Windows CE clock code (windows_time) has SYSTEMTIME.
 * wolfSSL then uses its own gmtime and struct tm on CE.                    */
#define _WINSOCKAPI_
#include <windows.h>
#undef _WINSOCKAPI_

/* -------------------------------------------------------------- protocol */
/* TLS 1.0 - 1.3 (no NO_OLD_TLS: see the top of this file) */
#define WOLFSSL_TLS13
#define WOLFSSL_TLS13_MIDDLEBOX_COMPAT  /* look like TLS 1.2 to old middleboxes */
#define HAVE_SESSION_TICKET     /* resumption: TLS 1.3 tickets, TLS 1.2 tickets */
#define WOLFSSL_STATIC_RSA      /* RSA key exchange, for old servers           */
#define WOLFSSL_ALLOW_TLSV10    /* wolfSSL leaves TLS 1.0 out unless asked     */
#define SESSION_CERTS           /* keep the peer's chain for WinINet's check   */
#define KEEP_PEER_CERT
#define NO_WOLFSSL_SERVER       /* client only                                 */
#define HAVE_TLS_EXTENSIONS
#define HAVE_SNI                /* required by almost every modern host       */
#define HAVE_SUPPORTED_CURVES
#define HAVE_EXTENDED_MASTER
#define HAVE_ENCRYPT_THEN_MAC
#define WOLFSSL_ALT_CERT_CHAINS /* tolerate cross-signed chains               */
#define NO_PSK
#define SMALL_SESSION_CACHE

/* ---------------------------------------------------------------- crypto */
#define WOLFSSL_SP_MATH_ALL     /* portable big-integer math                  */
/* Optimised fixed-size math (sp_c32.c) for the common key sizes: much faster
   ECDHE / ECDSA / RSA than the generic code on the 806 MHz XScale.         */
#define WOLFSSL_HAVE_SP_RSA
#define WOLFSSL_HAVE_SP_ECC
#define WOLFSSL_SP_384
#define SP_INT_BITS 4096        /* RSA up to 4096 (some roots use it)         */
#define HAVE_ECC
#define ECC_TIMING_RESISTANT
#define TFM_TIMING_RESISTANT
#define HAVE_CURVE25519
#define WC_RSA_BLINDING
#define WC_RSA_PSS              /* mandatory for TLS 1.3                      */
#define HAVE_HKDF
#define HAVE_AESGCM
#define GCM_TABLE_4BIT
#define HAVE_CHACHA             /* ChaCha20-Poly1305 is fast without AES hw   */
#define HAVE_POLY1305
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512

/* ML-KEM-768 for the hybrid X25519MLKEM768 key exchange (TLS 1.3) */
#define WOLFSSL_HAVE_MLKEM
#define WOLFSSL_WC_MLKEM
#define WOLFSSL_NO_ML_KEM_512
#define WOLFSSL_NO_ML_KEM_1024
#define WOLFSSL_PQC_HYBRIDS
#define WOLFSSL_TLS_NO_MLKEM_STANDALONE
#define WC_MLKEM_NO_ASM
#define WOLFSSL_SHA3
#define WOLFSSL_SHAKE128
#define WOLFSSL_SHAKE256

#define NO_DSA
#define NO_DH
#define NO_RC4
#define NO_MD4
/* MD5 stays: TLS 1.0 / 1.1 need it. */
#define NO_PWDBASED             /* no password-protected keys            */
#define NO_DES3
#define NO_RABBIT
#define NO_HC128

/* Uncomment while getting the first build working on-device */
/* #define DEBUG_WOLFSSL */

#endif /* CETLS_USER_SETTINGS_H */
