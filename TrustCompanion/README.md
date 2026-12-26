# MitmCat trust companion

A small dylib that lets MitmCat inspect the plaintext traffic of apps that
bundle their own TLS stack — TikTok and other Cronet-based apps in particular.

## Why it is needed

MitmCat intercepts TLS in two ways:

1. **Apple's TLS stack** (Safari, `URLSession`, most apps): MitmCat presents a
   malformed leaf (CVE-2026-114015) that Apple's libboringssl accepts without a
   CA install.
2. **Apps with their own BoringSSL + Cronet** (TikTok): that stack parses the
   certificate itself, rejects the malformed leaf before any trust decision
   (`ERR_SSL_SERVER_CERT_BAD_FORMAT`), and verifies with
   `SSL_set_custom_verify` — which ignores the system trust store. The
   handshake ends in alert 46, surfaced as
   `remote error: tls: unknown certificate (switched host to passthrough)`.

For case 2 MitmCat's proxy falls back to a **well-formed leaf signed by a local
CA** (generated per install, served at
`http://127.0.0.1:11451/__mitmcat__/ca.der`). The app parses that leaf fine but
still will not trust the CA. This dylib closes that last gap: injected into the
app, it makes the app's own BoringSSL trust **only** MitmCat's CA, so the
decrypted request/response flow appears in MitmCat.

This is the same mechanism as SSL Kill Switch / objection's pinning bypass,
scoped to the user's own device and the user's own traffic. It widens trust for
MitmCat's CA alone; every other certificate keeps the app's real verdict, so an
unrelated pinned connection still fails as it should.

## How it works

`mitmcat_trust.c` rebinds `SSL_CTX_set_custom_verify` and
`SSL_set_custom_verify` with `fishhook`. Each app callback is wrapped: the
wrapper calls the original first (Cronet needs its side effects — it parses and
stores the peer certificate there), then, if the server's chain contains this
install's MitmCat CA, returns `ssl_verify_ok`. Otherwise it returns the app's
own result untouched. The CA is fetched over loopback at startup (or read from
`$MITMCAT_CA_DER` if set) and refreshed hourly.

`fishhook` rewrites the indirect-symbol pointer slots, so it works whether the
image binds classically (`boringssl.framework`, `LC_DYLD_INFO_ONLY`) or with
chained fixups (`MusicallyCore`, `LC_DYLD_CHAINED_FIXUPS`).

## Build

    make

Produces `build/mitmcat-trust.dylib` (arm64, ad-hoc signed). No certificate and
no theos needed — only the Xcode command-line tools.

## Use (unjailbroken, sideloaded)

1. Start MitmCat and connect its VPN at least once so the CA is generated.
2. Inject `build/mitmcat-trust.dylib` into the target `.ipa` with your own tool
   (e.g. **cyan**), which adds the load command and embeds the dylib under
   `@rpath`.
3. Re-sign and install the modified app (e.g. **Feather**).
4. With MitmCat's VPN active, use the app. Its HTTPS requests now appear in
   MitmCat as plaintext; export them as HAR from the request or session view.

If the app pins a specific certificate *as well*, the per-install CA leaf plus
this shim still presents a single consistent identity; nothing more is required
for the Cronet custom-verify path analysed in the project notes.

## Files

- `mitmcat_trust.c` — the shim (MitmCat, same license as the app).
- `fishhook.c`, `fishhook.h`, `LICENSE.fishhook` — Facebook's fishhook (BSD).
