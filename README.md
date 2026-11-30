# CeTls

Goal: give every app on a Windows Mobile / Windows CE device modern TLS
(1.2 / 1.3): Internet Explorer, WinINet, .NET `HttpWebRequest`, anything that
uses the system's own TLS. The approach is to replace the TLS 1.0-only
SChannel security provider with one built on wolfSSL, the TLS library CeHttps
already uses.

## Phases

1. **Probe (done).** `TlsProbe.exe` records how TLS is wired on a device: the
   security-provider registry keys, the TLS DLLs (in ROM or not), the SSPI
   packages, what schannel exports, which processes load it, the certificate
   store, and WinINet against TLS 1.0 / 1.1 / 1.2-only servers. Read-only.
2. **Spy (done).** `CeTlsSpy` stood in for the secure-sockets layer
   (`ssllsp.dll`). It showed that WinINet doesn't use that layer at all (see
   below), so it is kept only for apps that use `SO_SECURE` sockets.
3. **Shadow test (done).** `SchShadow` put a logging stand-in for
   `schannel.dll` in `\Windows` for a minute. It showed that a RAM file can
   stand in for the ROM module, and exactly which SSPI calls WinINet makes.
   `RootTest` showed that the device's own certificate check copes with
   modern (SHA-256) certificates.
4. **TLS layer (now).** **CeTls**: a `schannel.dll` built on wolfSSL, installed
   in `\Windows` by `CeTls.exe`. See [CeTls itself](#cetls-itself).
5. **Later.** TLS 1.3 and ECDSA certificates (once it's known whether this
   crypt32 can check ECDSA), and a root store update.

## What we know so far (MC55A, Windows Embedded Handheld 6.5)

- **Providers are chosen by the registry.** `HKLM\Comm\SecurityProviders`
  `Providers = "schannel.dll, ntlmssp.dll, ..."` lists the DLLs `secur32` loads.
  A new provider can be registered there; no ROM files need replacing.
- **WinINet and IE load `schannel.dll` directly**, not through `secur32` or
  the secure-sockets layer. With `HKLM\Comm\WS2\LSP\SSL` pointed away from
  `ssllsp.dll`, HTTPS in WinINet still worked and only `SO_SECURE` sockets
  failed (error 10042). So `schannel.dll` itself is where CeTls has to plug in.
- **All the TLS DLLs are ROM (XIP) modules**, and the device's security
  policy allows unsigned code.
- **The root store is out of date.** 30 roots, 14 expired, none signed with
  SHA-256, so modern certificates can't be verified even over TLS 1.0.
- **The handshake, not trust, is the main problem.** WinINet's own check
  trusts a current 90-day certificate (howsmyssl.com), and crypt32 verifies
  SHA-256 signatures (RootTest). Servers that need TLS 1.2, like
  `api.github.com`, fail in the handshake (12157). (The TLS 1.0 test server
  `tls-v1-0.badssl.com:1010` fails on trust only because its certificate
  expired in 2018; it's no use for testing trust.)
- **The built-in TLS** offers only RSA key exchange with AES-CBC, RC4, DES,
  3DES and export ciphers (no ECDHE). Servers that require TLS 1.1+ fail.

- **A RAM file can stand in for the ROM `schannel.dll`.** Copied to
  `\Windows\schannel.dll`, it is loaded instead of the ROM module, and deleting
  it brings the ROM copy back (SchShadow 1.0).
- **WinINet uses the ANSI SSPI interface** (`InitSecurityInterfaceA`), not the
  Unicode one (SchShadow 1.1). The calls, in order: `EnumerateSecurityPackagesA`;
  `AcquireCredentialsHandleA` for the "Microsoft Unified Security Protocol
  Provider" with an `SCHANNEL_CRED` asking for SSL 3.0 + TLS 1.0 (`0xa0`) and
  flags `0x18` (no default credentials, **manual certificate validation**);
  then `InitializeSecurityContextA` with the host name, `ISC_REQ` flags `0x11c`
  (allocate memory, confidentiality, replay and sequence detection) and one
  empty token buffer. In the ROM's ANSI table, `EncryptMessage` and
  `DecryptMessage` are `SealMessage` and `UnsealMessage`.
- **So WinINet checks certificates itself**, against the system ROOT store.
  A replacement SChannel can offer TLS 1.2 / 1.3 regardless of the `0xa0`
  mask, but trust also depends on what's in that store and whether crypt32
  can check modern signatures. `RootTest` checks that.

- **CeTls 1.0.0 on the MC55A:** TLS 1.2 handshakes worked with
  howsmyssl, `api.github.com`, `raw.githubusercontent.com` and Google
  (ECDHE-RSA-AES128-GCM, about 300 ms), but WinINet then rejected every
  certificate (12055). Wikipedia has only an ECDSA certificate now, so its
  handshake fails as expected. 1.0.1 logs crypt32's view of each chain and
  which WinINet check fails. Its log: every handshake fine, but crypt32 builds a
  *partial chain* of one element (it can't find the intermediates the server
  sent), and WinINet reports unknown CA and name mismatch. 1.0.2 keeps the
  certificate store open for the connection's life instead of closing it
  straight away, and logs how the sent certificates link up. Its log: with the store kept open crypt32 trusts
  the chains of howsmyssl, raw.githubusercontent.com (ISRG Root X1) and Google
  (GlobalSign Root CA); GitHub's chain ends at Sectigo Root R46, which the
  device doesn't have. WinINet now reports only "name doesn't match" (12038),
  even for an exact match. 1.0.3 traces every attribute WinINet asks for, the
  buffers it passes to EncryptMessage / DecryptMessage, and crypt32's own SSL
  policy check with the host name. Its log: this crypt32 has no
  `CertVerifyCertificateChainPolicy`, so WinINet checks the name itself; it
  only asks for the certificate (0x53) and connection info (0x5a); and it
  passes `SECBUFFER_TOKEN` for the header and trailer of `EncryptMessage`
  (the older convention), which 1.0.3 rejected. 1.0.4 accepts both
  conventions and adds the chain to the store so the server's own
  certificate is listed first, which WinINet's name check seems to need. Its log: **data flows** - with only the name check
  ignored, requests and responses went through CeTls for howsmyssl,
  raw.githubusercontent.com and Google (TLS 1.2). The name check still fails
  with the server's certificate listed first. 1.0.5 tags certificates with
  both encodings, as desktop SChannel does, and CeTls.exe now drives the ROM
  SChannel to howsmyssl before installing and logs exactly what it hands
  back, to compare. Its log: the ROM hands back the same certificate
  (encoding 1), the same three in its store, only the SHA-1 hash property -
  so the difference is elsewhere. Likely cause: WinINet calls
  `SslCrackCertificate` by **ordinal** (29 in the ROM), and CeTls's ordinal
  29 was `DecryptMessage`. 1.0.6 exports everything at the ROM's ordinals and
  implements `SslCrackCertificate`; since old WinINet checks only the CN, a
  certificate whose subjectAltName covers the host (checked by CeTls, RFC
  6125 wildcards) is reported with that host as its CN. Its log: nothing called
  `SslCrackCertificate` or any unknown ordinal, so that wasn't it. 1.0.7
  logs the first call to every entry point, returns the ROM's exact context
  attributes (0x11c, no stream bit), and its test repeats howsmyssl with
  CeTls forced to TLS 1.0, to see whether the name check depends on it. Its log: WinINet calls nothing beyond the
  table functions already traced, and asks only for 0x53, 0x5a and 0x4 - so
  its name check works on the certificate context itself. (Forcing TLS 1.0
  on a TLS 1.2-capable connection didn't work.) 1.0.8's test repeats
  howsmyssl with the certificate built three other ways (standalone leaf,
  leaf-only store, ROM-like store) and over a real TLS 1.0 connection, and
  logs crypt32's own reading of the names. Its log: every variant still
  fails the name check, including the TLS 1.0 one and a certificate context
  built to match the ROM's in every way the log can see, and crypt32 reads
  the names correctly (www.google.com fails with both its DNS name and CN
  equal to the host). So the check doesn't depend on the certificate data,
  the store, or the protocol. 1.0.9 stops guessing: on its first run, while
  the ROM SChannel is active, CeTls.exe copies the ROM's wininet, schannel,
  secur32 and crypt32 code and the import tables WinINet uses into
  `CeTls-dump.txt` and `CeTls-*.bin` next to the exe, to read WinINet's own
  check offline. These are Microsoft's code from the device: keep them out
  of public repositories (they are in `.gitignore`).
  The dump answered it: the ROM's five unnamed ordinals are 16
  `IsSSLServerName`, 26 `SPReInit`, 28 `SecurityPackageControl`, 34
  `SslGetProtocols` and 35 `SslSetProtocols`. `IsSSLServerName(cert, host)`
  is the ROM's name match, and WinINet looks it up by name; CeTls exported
  ordinal 16 without a name, so WinINet found nothing and failed every name.
  1.0.10 implements it (subjectAltName DNS names, else the CN; RFC 6125
  wildcards) and exports all five by name.
  Its log: howsmyssl (TLS 1.2), raw.githubusercontent.com and Google work.
  api.github.com fails only because its root (Sectigo R46) isn't on the device;
  Wikipedia has only an ECDSA certificate. 1.1.0 drops the experiments (the
  ROM and module dumps, certificate variants, per-check retries) and logs one
  line per connection unless asked for more (see **Log** below).
  With the root update (73 of Mozilla's 74 RSA roots added; ISRG Root X1 was
  already there from RootTest, and crypt32 verified every one, so SHA-384 and
  SHA-512 signatures work) api.github.com works too: 4 of 5 sites. Only
  Wikipedia fails, for its ECDSA-only certificate.
- **1.2.0**: faster and stronger. TLS 1.3 (preferred; TLS 1.2 to 1.0 still
  work for older servers), with the hybrid post-quantum key exchange
  X25519MLKEM768 offered first and X25519 alongside, so most servers need no
  extra round trip. Only RSA signature algorithms are offered, so servers that
  have both an RSA and an ECDSA certificate send the RSA one, which crypt32 can
  check. Session resumption: CeTls keeps the last session per host (16 hosts,
  per program) and resumes it on the next connection, TLS 1.3 tickets or TLS
  1.2 sessions/tickets, which skips the expensive part of the handshake; the
  log line says "resumed". Switches, under `HKLM\Software\CeTls` (DWORD 1):
  `NoTls13` (TLS 1.2 at most) and `NoResume`. The host test covers TLS 1.3
  with every cipher suite, a server with both RSA and ECDSA certificates,
  P-256-only servers, and resumption for TLS 1.3 and 1.2 (with and without
  tickets).
  On the device 1.2.0 failed with TLS 1.3 servers that send their session
  tickets in the same flight as their Finished (howsmyssl's Go server,
  GitHub): AES-GCM authentication failures. CE's WinINet drops the EXTRA
  bytes the last InitializeSecurityContext call hands back, so those ticket
  records never reached wolfSSL and the record numbers went out of step.
  TLS 1.2 never had anything after the Finished. It also seemed to mishandle
  a DecryptMessage that returns no data (a ticket on its own).
- **1.2.1**: CeTls processes the records after the Finished itself and keeps
  a trailing partial record, so it works whether or not the caller passes
  EXTRA back; and a record with no application data never produces an empty
  result: DecryptMessage goes on to the next record, or answers
  SEC_E_INCOMPLETE_MESSAGE and skips the bytes it already handled when they
  come back. The host test has a Go TLS server (tickets with the Finished)
  and a WinINet-like client mode that drops EXTRA after the handshake and
  fails on empty results; 2,880 runs over read sizes from 1 byte to 16 KB
  passed against Go and OpenSSL.
- **1.2.2**: `CeTls.exe /install /quiet` installs without asking or testing
  (exit code 0 = installed), so Tune-up can switch CeTls on and off.

## CeTls itself

`cetls.dll` (in `Provider/`) is a complete SChannel for the calls WinINet and
other SSPI clients make: the ANSI and Unicode function tables, credentials,
the client handshake, `EncryptMessage` / `DecryptMessage` (also exported as
`SealMessage` / `UnsealMessage`), the stream sizes, connection information,
the server's certificate chain, and shutdown. `CeTls.exe` (in `Setup/`)
installs it as `\Windows\schannel.dll`.

**What changes:** TLS 1.2 with ECDHE and AES-GCM or ChaCha20-Poly1305, and
SNI (the server name; without it many servers send the wrong certificate).
TLS 1.0 and 1.1 stay available, so servers that work with the ROM TLS keep
working.

**What stays the same:** WinINet asks for *manual* certificate validation, so
the ROM SChannel never decided trust, and neither does CeTls. It hands WinINet
the server's whole certificate chain and WinINet checks it against the
device's ROOT store, exactly as before.

**Limits, and why:**

| | |
|---|---|
| **No TLS 1.3 yet** | WinINet checks the certificate itself, and this device's crypt32 is only known to handle RSA. In TLS 1.2, offering only RSA cipher suites makes a server send its RSA certificate; TLS 1.3 has no such lever in this wolfSSL build. |
| **RSA certificates only** | Same reason. A server with only an ECDSA certificate fails the handshake (most big sites also have an RSA one). |
| **Client only** | No server side (`AcceptSecurityContext`) and no client certificates. |
| **No renegotiation** | Rarely used; TLS 1.3 removed it. |

**Installing:** install **CeTls** from App Store, soft-reset, connect to
Wi-Fi, and open CeTls. It checks `cetls.dll`, copies it into `\Windows`, tests
five HTTPS sites in a fresh process, and asks whether to keep it. Programs
started afterwards use it; soft-reset so that every program does.

**Removing:** open CeTls and choose **No (uninstall)**, or uninstall it in App
Store. If the DLL is in use, it is removed at the next soft reset. A clean
boot always brings the ROM SChannel back. App Store has its own TLS
(CeHttps), so it keeps working whatever happens to `schannel.dll`.

**Root certificates:** the device's root store predates many current roots
(api.github.com's chain ends at Sectigo Public Server Authentication Root R46,
which it lacks). `CeTls.exe` carries Mozilla's current RSA server roots (74, in
`Setup/roots.h`, generated by `tools/mkroots.py` from the certifi package; MPL
2.0) and, when you agree, adds the ones the device is missing to the
LOCAL_MACHINE ROOT store. It records each one it added under
`HKLM\Software\CeTls\Roots`, and uninstalling CeTls removes exactly those.
After an App Store update it adds any new ones without asking again. ECDSA
roots are left out: this crypt32 can't use them. To refresh the list, run
`pip install -U certifi cryptography` and `python3 tools/mkroots.py`.

**Log:** `CeTls.log` next to `CeTls.exe`: one line per connection (host,
protocol, cipher, time), and any errors. Never any data. For diagnosing, set
the DWORD `HKLM\Software\CeTls\Verbose` to 1: every call, buffer layout and
certificate chain is logged too (read when a program loads CeTls, so restart
the program or soft-reset after changing it).

**Testing on a PC:** `sh Provider/test/run.sh` builds `cetls.c` on Linux and
runs it against a local OpenSSL server the way WinINet drives SChannel: every
protocol and cipher family, reading the socket in pieces from 1 byte to 16 KB,
with a 437 KB download checked byte for byte.

**Building:** `CeTls.sln` builds everything. The provider needs wolfSSL in
`third_party/wolfssl` (a git submodule: `git submodule update --init`).

## Running the root test

Install **RootTest** from App Store and run it, with Wi-Fi on. It checks whether
crypt32 can verify a SHA-256 signature, tries a TLS 1.0 site with a Let's
Encrypt certificate, adds **ISRG Root X1** (Let's Encrypt's root) to the root
store, and tries again. The root stays; uninstalling RootTest in App Store
(or `RootTest.exe /remove`) takes it out again. Log: `RootTest.log`.

## Running the shadow test

Install **SchShadow** from App Store (or copy `SchShadow.exe` and
`schstub.dll` into one folder). Then:

1. Soft-reset the device, connect to Wi-Fi, and don't open Internet Explorer.
   (Windows CE shares a loaded DLL between programs, so if anything has
   already loaded the ROM `schannel.dll`, the test can't see the stand-in.)
2. Run SchShadow and tap OK. It takes up to two minutes; HTTPS in IE and
   WinINet apps fails while it runs. App Store has its own TLS and is not
   affected.
3. When it says the original is back, send `SchShadow.log` (next to the exe).

If it ever reports that the stand-in is still in place, delete
`\Windows\schannel.dll` in File Explorer (the ROM copy can't be deleted, so
only the stand-in goes), or do a clean boot. Running SchShadow again also
cleans up first.

## Using the spy

Install **CeTls Spy** from App Store (or copy `CeTlsSpy.exe` and
`CeTlsSpy.dll` into one folder) and open it:

- **Switch on:** it checks that the real layer and the spy both load, saves
  the current registry value, and points `HKLM\Comm\WS2\LSP\SSL` at
  `CeTlsSpy.dll`. Programs started afterwards are logged; a soft reset
  includes the system's own programs.
- **Run a test** to log a few WinINet requests straight away.
- **Switch off** (or uninstall it in App Store, which switches it off first)
  to restore the original value. A clean boot also restores it.

The log is `CeTlsSpy.log` next to the DLL. Like the probe log, keep it
private: it contains the host names your device connects to.

## Running the probe

1. Build `CeTls.sln` (Release) in Visual Studio 2008.
2. Copy `Probe\Windows Mobile 6 Professional SDK (ARMV4I)\Release\TlsProbe.exe`
   to the device (SD card is fine), connect to Wi-Fi, and run it.
   Or install **TlsProbe** from App Store.
3. It writes `TlsProbe.txt` next to itself. Bring that file back to the PC.

**Keep `TlsProbe.txt` private.** It describes your device in detail. The
`.gitignore` keeps it out of this repository.

GPLv3.
