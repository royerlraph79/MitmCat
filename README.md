# MitmCat

A minimal iOS Network Extension app with an embedded Go HTTP/HTTPS MITM proxy.

**No CA certificate installation required** — intercepts and decrypts HTTPS traffic directly on supported iOS versions without installing or trusting any custom root CA certificate.

- The Packet Tunnel extension creates a local loopback tunnel and configures
  `NEProxySettings` so HTTP/HTTPS connections use a proxy running inside the
  extension at `127.0.0.1:11451`.
- The Go proxy forwards requests upstream, captures method/URL/status/headers
  and body previews, and exposes them to the app through the extension message
  channel.
- HTTPS uses the [CVE-2026-114015](https://nvd.nist.gov/vuln/detail/cve-2026-114015) malformed-leaf certificate trick (the same
  idea as [mitmproxy PR #8731](https://github.com/mitmproxy/mitmproxy/pull/8731) / `--boringfail`),
  so **no CA certificate installation or trust setup is required** on vulnerable iOS versions.
- No WireGuard and no external mitmproxy process are required.

## Screenshots

<p align="center">
  <img src="docs/screenshots/main.png" width="260" alt="Capture List" />
  <img src="docs/screenshots/detail.png" width="260" alt="Request & Response Inspector" />
  <img src="docs/screenshots/history.png" width="260" alt="Session History & Favorites" />
</p>

## Applicable versions

MitmCat requires **iOS 16.0+** to run. For certificate-free HTTPS interception via [CVE-2026-114015](https://nvd.nist.gov/vuln/detail/cve-2026-114015), Apple lists the following as fixed releases; earlier versions are affected:

- **iOS/iPadOS**: `18.7.13`, `27.3.1`
- **iPadOS**: `17.7.12`, `26.7.5`
- **macOS**: `14.8.10` (Sonoma), `15.8.5` (Sequoia), `26.7.5` (Tahoe), `27.3.1` (Golden Gate)
- **watchOS**: `26.6.2`, `27.3.1`
- **tvOS / visionOS / Safari / HomePod / HomeView**: `27.3.1`

The vulnerable path appears to date to iOS 12 / macOS 10.14 Mojave (2018), when BoringSSL/Network.framework became the default TLS stack. Apple does not state a minimum affected version; this exposure date is an estimate from public analysis.

> If you want to learn more about the impact of CVE-2026-114015 and how MitmCat works, read: https://moe.is/cve-2026-114015-apple-tls-mitm-and-mitmcat

## Installation

- **TrollStore (`MitmCat-trollstore.tipa`)**: Install directly with TrollStore. No signing certificate is required.
- **Sideload (`MitmCat-sideload.ipa` / `MitmCat-unsigned.ipa`)**:
  - **Your signing certificate and provisioning profile must include the Network Extension (NE) entitlement** (`com.apple.developer.networking.networkextension` containing `packet-tunnel-provider`) for **both** `MitmCat.app` and `PlugIns/PacketTunnel.appex`.
  - Free Apple ID certificates do **not** grant Network Extension entitlements and will fail with `permission denied` when creating or starting the VPN tunnel.

## Scope / limitations

- Intercepts HTTP/HTTPS traffic that respects the system proxy and uses Apple's
  system TLS stack (`NSURLSession`, `WKWebView`, Safari, etc.).
- **Apps with a bundled TLS stack (e.g. TikTok/Cronet, WeChat Mini Programs
  `wx.request`, WeType)**: these ship their own BoringSSL/Cronet instead of
  Apple's `libboringssl` → `Security.framework` bridge. That stack parses the
  certificate itself, rejects the malformed leaf before any trust decision
  (`ERR_SSL_SERVER_CERT_BAD_FORMAT`), and verifies with `SSL_set_custom_verify`,
  which ignores the system trust store — so it is unaffected by
  [CVE-2026-114015](https://nvd.nist.gov/vuln/detail/cve-2026-114015) and the
  handshake ends in alert 46 (`remote error: tls: unknown certificate`). For
  these clients the proxy automatically falls back to a **well-formed leaf
  signed by a per-install local CA**, and the
  [`TrustCompanion`](TrustCompanion/) dylib makes the app trust that CA when
  injected (see below). Requests inside such apps that still use `NSURLSession`
  (e.g. image downloads) are decrypted with the malformed leaf as usual.
- Apps using custom sockets, raw TCP/UDP, QUIC/HTTP3, SSL pinning, or bundled
  non-system TLS stacks cannot be decrypted via [CVE-2026-114015](https://nvd.nist.gov/vuln/detail/cve-2026-114015); hosts that
  reject MITM are automatically switched to passthrough tunnels so those apps
  remain online.
- On iOS versions with the [CVE-2026-114015](https://nvd.nist.gov/vuln/detail/cve-2026-114015) fix, the malformed-leaf TLS
  handshake fails.
- Non-443 CONNECT requests and hosts whose upstream certificate chain cannot be
  fetched are passed through as plain TCP tunnels.

## Bundled-TLS apps (TikTok etc.)

MitmCat presents certificates in three staged modes, chosen per client app
(told apart by the CONNECT `User-Agent`) and per host, so one app's behaviour
never affects another on the same host:

1. **Malformed leaf** ([CVE-2026-114015](https://nvd.nist.gov/vuln/detail/cve-2026-114015)) — accepted by Apple's TLS stack
   with no CA install.
2. **Local-CA leaf** — a well-formed certificate signed by a CA generated on
   first launch and stored per install. Clients that parse certificates
   themselves (Cronet is detected from its `User-Agent`) start here. The CA is
   served, unauthenticated, at `http://127.0.0.1:11451/__mitmcat__/ca.der`.
3. **Passthrough** — if both fail, the host is tunnelled so the app stays
   online. Each switch is recorded as a capture with an explanatory note.

Apps that honour user-trusted roots only need the CA installed and trusted.
Apps with a bundled BoringSSL (TikTok) also need the
[`TrustCompanion`](TrustCompanion/) dylib, which rebinds
`SSL_CTX_set_custom_verify`/`SSL_set_custom_verify` and trusts **only** this
install's MitmCat CA. Build it with `make` in `TrustCompanion/`, inject it into
the target `.ipa` (e.g. with cyan) and re-sign (e.g. with Feather); see
[`TrustCompanion/README.md`](TrustCompanion/README.md).

## HAR export

Individual requests and whole capture sessions export as HAR 1.2:

- **A request** — the detail view's ⋯ menu, or long-press a row → *Export as HAR*.
- **The live session** — the share button on the main screen (respects the
  active filter).
- **A saved session** — long-press it in History, or the share button in the
  session detail view.

Each entry carries request/response headers, cookies, query string, per-phase
timings (`httptrace`), TLS details (SNI, ALPN, versions, ciphers), trailers,
`serverIPAddress`, and WebSocket messages (`_webSocketMessages`). Bodies are
spooled to disk by the proxy and embedded base64 (lossless for binary and
still-compressed payloads) when the tunnel is up; otherwise the 16 KiB preview
is used and the entry is flagged truncated.

## Build

Requirements: Xcode 15+, iOS 16+, Go 1.22+.

```bash
xcodegen generate
open MitmCat.xcodeproj
```

Set your development team and a unique bundle identifier for both `MitmCat`
and `PacketTunnel`, and ensure **Network Extensions (`packet-tunnel-provider`)**
is enabled on both targets. The extension bundle ID should be
`<app-bundle-id>.tunnel` (`TunnelManager` detects the embedded `.appex` bundle
ID automatically).

To build arm64 TrollStore (`.tipa`), Sideload (`.ipa`), and raw unsigned (`.ipa`)
packages locally:

```bash
bash Scripts/build_ipa.sh
```

Run `MitmCat` on your iPhone, allow the VPN configuration, toggle **Capture**
on, then open Safari or an app to inspect HTTP/HTTPS requests.

## Files

```text
MitmCat/        UIKit app: capture toggle, traffic inspector, history & favorites
PacketTunnel/   NEPacketTunnelProvider + bridging header
MitmCatGo/      Embedded Go MITM proxy (built as libmitmcat_go.a):
                proxy/CONNECT handling, staged certificate modes (malformed
                leaf / local CA / passthrough), HAR metadata capture, on-disk
                body spool, WebSocket recording
TrustCompanion/ Injectable dylib that trusts MitmCat's CA inside apps with a
                bundled BoringSSL (TikTok); vendored fishhook
Entitlements/   Network Extension & TrollStore entitlements
Scripts/        Release IPA / TIPA build script
```

## References

- [huami1314/mloc](https://github.com/huami1314/mloc)
- [mitmproxy/mitmproxy#8731](https://github.com/mitmproxy/mitmproxy/pull/8731)

## License

Licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).
