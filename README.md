# CeTls

Goal: give every app on a Windows Mobile / Windows CE device modern TLS
(1.2 / 1.3): Internet Explorer, WinINet, .NET `HttpWebRequest`, anything that
uses the system's own TLS. The approach is to replace the TLS 1.0-only
SChannel security provider with one built on wolfSSL, the TLS library CeHttps
already uses.

## Phases

1. **Probe (now).** `TlsProbe.exe` records how TLS is wired on a device: the
   security-provider registry keys, the TLS DLLs (in ROM or not), the SSPI
   packages, what schannel exports, which processes load it, the certificate
   store, and WinINet against TLS 1.0 / 1.1 / 1.2-only servers. Read-only.
2. **Spy shim.** A pass-through provider that forwards every call to the
   real SChannel and logs it, to learn exactly what WinINet and IE use.
3. **Provider.** The same interface backed by wolfSSL, tested with IE and
   existing apps.

## What we know so far (MC55A, Windows Embedded Handheld 6.5)

- **Providers are chosen by the registry.** `HKLM\Comm\SecurityProviders`
  `Providers = "schannel.dll, ntlmssp.dll, ..."` lists the DLLs `secur32` loads.
  A new provider can be registered there; no ROM files need replacing.
- **WinINet does TLS through Winsock.** WinINet users load `ssllsp.dll` (a
  Winsock layered service provider for "secure sockets"), not `schannel.dll`
  directly. Probe 1.1 checks whether `ssllsp` in turn goes through `secur32`.
- **The root store is out of date.** 30 roots, 14 expired, none signed with
  SHA-256, so modern certificates can't be verified even over TLS 1.0.
- **The built-in TLS** offers only RSA key exchange with AES-CBC, RC4, DES,
  3DES and export ciphers (no ECDHE). Servers that require TLS 1.1+ fail.

## Running the probe

1. Build `CeTls.sln` (Release) in Visual Studio 2008.
2. Copy `Probe\Windows Mobile 6 Professional SDK (ARMV4I)\Release\TlsProbe.exe`
   to the device (SD card is fine), connect to Wi-Fi, and run it.
   Or install **TlsProbe** from App Store.
3. It writes `TlsProbe.txt` next to itself. Bring that file back to the PC.

**Keep `TlsProbe.txt` private.** It describes your device in detail. The
`.gitignore` keeps it out of this repository.

GPLv3.
