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
own result untouched. The CA is fetched over loopback the first time the app
refuses a certificate (or read from `$MITMCAT_CA_DER` if set) and refreshed
hourly, so nothing is fetched while the app is happy with what it sees.

The process holds **two** BoringSSLs: the app's `boringssl.framework` and Apple's
`libboringssl` (loaded by Network/CFNetwork). They export the same names but lay
out `SSL_CTX` differently, so every function is looked up in the app's own
framework. Never use `dlsym(RTLD_DEFAULT, ...)` here: it returns whichever copy
loaded first.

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

## Diagnosing a crash

If the app crashes on launch after injecting, first find out **what** causes
it, because the two causes need different fixes:

- **The act of injecting any dylib + re-signing** (or the app's own
  anti-tamper reacting to a modified binary). No change to this shim's code
  would help; the fix is in how/where the dylib is injected.
- **This shim's runtime behaviour** (symbol rebinding or the CA fetch). The
  fix is in `mitmcat_trust.c`.

To tell them apart, build the **no-op** variant and inject *that* instead:

    make noop        # build/mitmcat-trust-noop.dylib

It loads and runs its constructor but does nothing to BoringSSL — no symbol
rebinding, no CA fetch.

- **No-op build still crashes** → the crash is from injection/re-sign (or
  anti-tamper), not this shim. Try injecting into a framework that uses classic
  binds instead of the chained-fixups main executable — e.g. add the load
  command to `Frameworks/boringssl.framework/boringssl`
  (`LC_DYLD_INFO_ONLY`) rather than the app binary (`LC_DYLD_CHAINED_FIXUPS`),
  or use an injector that rewrites chained-fixups binaries correctly.
- **No-op build launches fine** → the crash is from this shim's runtime code;
  rebuild the normal dylib and report the new crash so the hook can be fixed.

Background: two defects were behind the earlier crashes.

1. **Wrong BoringSSL (`SIGSEGV` at `0x100000001`, and refused certificates).** The
   setters were looked up with `dlsym(RTLD_DEFAULT, ...)`. TikTok's executable
   links JavaScriptCore first, which pulls in Apple's `libboringssl` before
   TikTok's own, so Apple's setter ran on TikTok's `SSL_CTX`. It writes the mode
   (`1`) at offset `0x1d0`, where TikTok keeps the low half of `ctx->param`, and
   the callback at `0x160` instead of `0x158`. Contexts using the X509 method then
   crashed in `X509_VERIFY_PARAM_inherit` during `SSL_new`; all others had no
   verify callback at all and refused every certificate, genuine ones included,
   with MitmCat on or off. Fixed by resolving from the app's own framework.

2. **Read-only downgrade (`SIGBUS`, `KERN_PROTECTION_FAILURE`).** After writing a
   slot, `fishhook.c` set its page to a hard-coded read-only. On iOS (16 KB pages)
   one page can span a small image's entire `__DATA`, so the image's own later
   writes faulted, as in `libvcn`. `fishhook.c` now restores each page's
   *original* protection.

The setters are rebound only inside the `.app` bundle, and not in the bundled
crypto libraries, `libvcn` or this dylib (see `mitmcat_image_filter`). Video over
`libvcn` is therefore passed through, not inspected.

The no-op build above remains the way to re-isolate any future launch crash.

## Files

- `mitmcat_trust.c` — the shim (MitmCat, same license as the app).
  Build with `-DMITMCAT_NOOP` (via `make noop`) for the diagnostic variant.
- `fishhook.c`, `fishhook.h`, `LICENSE.fishhook` — Facebook's fishhook (BSD).
