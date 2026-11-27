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
3. **Shadow test (now).** `SchShadow` puts a logging stand-in for
   `schannel.dll` in `\Windows` for about a minute, to learn two things:
   whether a RAM file can stand in for the ROM module, and exactly which SSPI
   calls WinINet makes. Then it puts the original back.
4. **TLS layer.** A `schannel.dll` replacement backed by wolfSSL (TLS 1.2 /
   1.3), plus a modern root store, tested with IE and existing apps.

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
