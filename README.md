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
2. **Spy (now).** `CeTlsSpy` stands in for the device's secure-sockets layer
   (`ssllsp.dll`), forwards every call to it unchanged, and logs what programs
   ask for: socket options, the `SO_SSL_*` control codes, and every
   certificate chain WinINet's check hook is given, with its verdict. Data
   sizes only, never contents.
3. **TLS layer.** The same secure-sockets interface backed by wolfSSL
   (TLS 1.2 / 1.3), plus a modern root store, tested with IE and existing apps.

## What we know so far (MC55A, Windows Embedded Handheld 6.5)

- **Providers are chosen by the registry.** `HKLM\Comm\SecurityProviders`
  `Providers = "schannel.dll, ntlmssp.dll, ..."` lists the DLLs `secur32` loads.
  A new provider can be registered there; no ROM files need replacing.
- **WinINet does TLS through Winsock, not SSPI.** WinINet loads `ssllsp.dll`, a
  Winsock layered service provider for "secure sockets", and `ssllsp` loads
  `schannel.dll` directly (not through `secur32`). So the `Providers` list
  doesn't affect WinINet. `ssllsp` itself is chosen by the registry:
  `HKLM\Comm\WS2\LSP\SSL`, `Dll = "ssllsp.dll"`. That's where CeTls plugs in.
  The interface is documented in the SDK's `sslsock.h`.
- **The root store is out of date.** 30 roots, 14 expired, none signed with
  SHA-256, so modern certificates can't be verified even over TLS 1.0.
- **Trust, not the handshake, fails on TLS 1.0 servers:** with certificate
  checks off, a TLS 1.0-only server works.
- **The built-in TLS** offers only RSA key exchange with AES-CBC, RC4, DES,
  3DES and export ciphers (no ECDHE). Servers that require TLS 1.1+ fail.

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
