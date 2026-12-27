// mitmcat_trust — a certificate-trust shim for MitmCat traffic inspection.
//
// TikTok (and other apps built on Cronet) bundle their own BoringSSL and verify
// server certificates with SSL_set_custom_verify / SSL_CTX_set_custom_verify.
// That path ignores both the system trust store and the CVE-2026-114015 leaf
// MitmCat uses elsewhere, so the app refuses MitmCat's certificate and the
// handshake ends in alert 46 (certificate_unknown) — the "remote error: tls:
// unknown certificate" MitmCat reports.
//
// Injected into the app the user is inspecting (unjailbroken, via cyan/Feather),
// this dylib rebinds those two setters. It wraps each app callback so that a
// chain issued by *this install's* MitmCat CA is accepted, while every other
// certificate still goes through the app's own verification unchanged. It only
// widens trust for MitmCat's own CA; it is not a blanket "accept anything".
//
// Scope: the user's own device, the user's own traffic. This is the standard
// mechanism behind tools like SSL Kill Switch and objection's pinning bypass.

#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <CFNetwork/CFNetwork.h>
#include <CoreFoundation/CoreFoundation.h>

#include "fishhook.h"

// ---- Minimal BoringSSL ABI (public, stable) ---------------------------------

typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct stack_st OPENSSL_STACK;
typedef struct crypto_buffer_st CRYPTO_BUFFER;

enum ssl_verify_result_t {
    ssl_verify_ok = 0,
    ssl_verify_invalid = 1,
    ssl_verify_retry = 2,
};

typedef enum ssl_verify_result_t (*verify_cb)(SSL *ssl, uint8_t *out_alert);

// Resolved from the app's own boringssl.framework, never by a global lookup.
//
// Two BoringSSLs live in the process: the app's, and Apple's libboringssl (under
// Network/CFNetwork). They export the same names but lay out SSL_CTX
// differently, and dlsym(RTLD_DEFAULT) returns whichever loaded first. In TikTok
// that is Apple's. Its SSL_CTX_set_custom_verify, given TikTok's SSL_CTX, stores
// the mode over half of ctx->param (the 0x100000001 crash in SSL_new) and leaves
// the real callback slot empty, so every certificate is refused.
static void (*p_SSL_CTX_set_custom_verify)(SSL_CTX *, int, verify_cb);
static void (*p_SSL_set_custom_verify)(SSL *, int, verify_cb);
static SSL_CTX *(*p_SSL_get_SSL_CTX)(const SSL *);
static const OPENSSL_STACK *(*p_SSL_get0_peer_certificates)(const SSL *);
static size_t (*p_sk_num)(const OPENSSL_STACK *);
static void *(*p_sk_value)(const OPENSSL_STACK *, size_t);
static const uint8_t *(*p_CRYPTO_BUFFER_data)(const CRYPTO_BUFFER *);
static size_t (*p_CRYPTO_BUFFER_len)(const CRYPTO_BUFFER *);
static void (*p_ERR_clear_error)(void);

static void *open_app_boringssl(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *path = _dyld_get_image_name(i);
        if (path && strstr(path, ".app/") && strstr(path, "/boringssl.framework/boringssl")) {
            return dlopen(path, RTLD_LAZY | RTLD_NOLOAD);
        }
    }
    return NULL;
}

// app_symbol looks name up in the app's BoringSSL and the libraries it links,
// and refuses a match that lives outside the app bundle.
static void *app_symbol(void *lib, const char *name) {
    void *sym = dlsym(lib, name);
    Dl_info info;
    if (!sym || !dladdr(sym, &info) || !info.dli_fname) return NULL;
    return strstr(info.dli_fname, ".app/") ? sym : NULL;
}

#define BIND(sym) (p_##sym = app_symbol(lib, #sym))

static int resolve_boringssl(void) {
    void *lib = open_app_boringssl();
    return lib && BIND(SSL_CTX_set_custom_verify) && BIND(SSL_set_custom_verify) &&
           BIND(SSL_get_SSL_CTX) && BIND(SSL_get0_peer_certificates) &&
           BIND(sk_num) && BIND(sk_value) && BIND(CRYPTO_BUFFER_data) &&
           BIND(CRYPTO_BUFFER_len) && BIND(ERR_clear_error);
}

// ---- The MitmCat CA ----------------------------------------------------------
//
// The CA is generated on the device and served, unauthenticated, by the proxy
// at http://127.0.0.1:11451/__mitmcat__/ca.der. Loopback is excluded from the
// proxy, so this request does not loop back through MitmCat.

static const char *kCAURL = "http://127.0.0.1:11451/__mitmcat__/ca.der";

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t *g_ca_der;
static size_t g_ca_len;
static time_t g_ca_fetched;

static void set_ca(const uint8_t *der, size_t len) {
    uint8_t *copy = len ? malloc(len) : NULL;
    if (len && !copy) return;
    if (len) memcpy(copy, der, len);
    pthread_mutex_lock(&g_lock);
    free(g_ca_der);
    g_ca_der = copy;
    g_ca_len = copy ? len : 0;
    g_ca_fetched = time(NULL);
    pthread_mutex_unlock(&g_lock);
}

// fetch_ca pulls the CA over loopback with a short, synchronous CFNetwork
// request. A file override lets the user pin the CA without the proxy running.
static int fetch_ca_from_file(void) {
    const char *path = getenv("MITMCAT_CA_DER");
    if (!path) return 0;
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    int ok = 0;
    if (n > 0 && n < (1 << 20)) {
        uint8_t *buf = malloc((size_t)n);
        if (buf && fread(buf, 1, (size_t)n, f) == (size_t)n) {
            set_ca(buf, (size_t)n);
            ok = 1;
        }
        free(buf);
    }
    fclose(f);
    return ok;
}

static void fetch_ca_from_proxy(void) {
    CFURLRef url = CFURLCreateWithBytes(NULL, (const UInt8 *)kCAURL, strlen(kCAURL),
                                        kCFStringEncodingUTF8, NULL);
    if (!url) return;
    CFHTTPMessageRef req =
        CFHTTPMessageCreateRequest(NULL, CFSTR("GET"), url, kCFHTTPVersion1_1);
    CFRelease(url);
    if (!req) return;
    CFReadStreamRef stream = CFReadStreamCreateForHTTPRequest(NULL, req);
    CFRelease(req);
    if (!stream) return;
    if (CFReadStreamOpen(stream)) {
        uint8_t buf[4096];
        uint8_t *acc = NULL;
        size_t total = 0;
        for (;;) {
            CFIndex n = CFReadStreamRead(stream, buf, sizeof(buf));
            if (n <= 0) break;
            uint8_t *grown = realloc(acc, total + (size_t)n);
            if (!grown) break;
            acc = grown;
            memcpy(acc + total, buf, (size_t)n);
            total += (size_t)n;
            if (total > (1 << 20)) break;
        }
        if (acc && total) set_ca(acc, total);
        free(acc);
    }
    CFReadStreamClose(stream);
    CFRelease(stream);
}

static void ensure_ca(void) {
    pthread_mutex_lock(&g_lock);
    int have = g_ca_der != NULL;
    time_t age = time(NULL) - g_ca_fetched;
    pthread_mutex_unlock(&g_lock);
    // Refresh hourly so a CA regenerated after a reinstall is picked up.
    if (have && age < 3600) return;
    if (fetch_ca_from_file()) return;
    fetch_ca_from_proxy();
}

// chain_is_mitmcat reports whether any certificate the server presented is this
// install's MitmCat CA. The proxy appends the CA to every leaf it issues, so a
// byte match on a chain member is exact and specific.
static int chain_is_mitmcat(SSL *ssl) {
    const OPENSSL_STACK *chain = p_SSL_get0_peer_certificates(ssl);
    if (!chain) return 0;
    pthread_mutex_lock(&g_lock);
    int ok = 0;
    if (g_ca_der) {
        size_t n = p_sk_num(chain);
        for (size_t i = 0; i < n && !ok; i++) {
            CRYPTO_BUFFER *cert = p_sk_value(chain, i);
            if (!cert) continue;
            if (p_CRYPTO_BUFFER_len(cert) == g_ca_len &&
                memcmp(p_CRYPTO_BUFFER_data(cert), g_ca_der, g_ca_len) == 0) {
                ok = 1;
            }
        }
    }
    pthread_mutex_unlock(&g_lock);
    return ok;
}

// ---- Callback registry -------------------------------------------------------
//
// BoringSSL invokes the wrapper with the SSL*; the original callback may have
// been registered on the SSL or on its SSL_CTX. A small linear registry is
// enough: a process has at most a handful of distinct contexts.

struct entry {
    const void *key; // SSL* or SSL_CTX*
    verify_cb cb;
};

static struct entry g_ssl[256], g_ctx[256];
static size_t g_ssl_n, g_ctx_n;

// registry_set returns 0 when the table is full; the caller must then install the
// app's callback unwrapped, because the wrapper could not find it again.
static int registry_set(struct entry *tbl, size_t *n, size_t cap, const void *key, verify_cb cb) {
    pthread_mutex_lock(&g_lock);
    for (size_t i = 0; i < *n; i++) {
        if (tbl[i].key == key) { tbl[i].cb = cb; pthread_mutex_unlock(&g_lock); return 1; }
    }
    int stored = *n < cap;
    if (stored) { tbl[*n].key = key; tbl[*n].cb = cb; (*n)++; }
    pthread_mutex_unlock(&g_lock);
    return stored;
}

static verify_cb registry_get(struct entry *tbl, size_t n, const void *key) {
    verify_cb cb = NULL;
    pthread_mutex_lock(&g_lock);
    for (size_t i = 0; i < n; i++) {
        if (tbl[i].key == key) { cb = tbl[i].cb; break; }
    }
    pthread_mutex_unlock(&g_lock);
    return cb;
}

static enum ssl_verify_result_t wrapper(SSL *ssl, uint8_t *out_alert) {
    verify_cb original = registry_get(g_ssl, g_ssl_n, ssl);
    if (!original && p_SSL_get_SSL_CTX) {
        original = registry_get(g_ctx, g_ctx_n, p_SSL_get_SSL_CTX(ssl));
    }

    // Without the app's callback there is no verdict to fall back on, so only
    // MitmCat's own CA can be accepted below.
    enum ssl_verify_result_t result = ssl_verify_invalid;
    if (original) {
        // Call the app's callback first: Cronet parses and stores the peer
        // certificate here, and other code may depend on the same side effects.
        result = original(ssl, out_alert);
        if (result != ssl_verify_invalid) return result; // accepted, or still checking
    }

    ensure_ca();
    if (chain_is_mitmcat(ssl)) {
        p_ERR_clear_error(); // drop the error the app's check may have queued
        if (out_alert) *out_alert = 0;
        return ssl_verify_ok;
    }
    return result; // not ours: leave the app's real verdict intact
}

// ---- Rebound setters ---------------------------------------------------------

static void my_SSL_CTX_set_custom_verify(SSL_CTX *ctx, int mode, verify_cb cb) {
    int wrap = cb && registry_set(g_ctx, &g_ctx_n, 256, ctx, cb);
    p_SSL_CTX_set_custom_verify(ctx, mode, wrap ? wrapper : cb);
}

static void my_SSL_set_custom_verify(SSL *ssl, int mode, verify_cb cb) {
    int wrap = cb && registry_set(g_ssl, &g_ssl_n, 256, ssl, cb);
    p_SSL_set_custom_verify(ssl, mode, wrap ? wrapper : cb);
}

// ---- Which images to rebind --------------------------------------------------
//
// We rebind the two setters only in the app's own networking images (the
// Cronet/API layer, e.g. MusicallyCore). We deliberately skip:
//   * the bundled crypto libraries (boringssl, crypto) — they DEFINE these
//     symbols; rebinding is pointless there and risks their static tables;
//   * libvcn — TikTok's video-CDN library. The traffic of interest is the Cronet
//     API, so video is passed through rather than inspected. (Its earlier
//     crashes came from the wrong-library lookup described above and from a
//     page-protection bug in fishhook.c, not from hooking it as such);
//   * this dylib itself; and
//   * everything outside the .app bundle (dyld shared cache / system libs never
//     use the app's bundled BoringSSL).
static int mitmcat_image_filter(const char *path) {
    if (!path) return 0;
    if (!strstr(path, ".app/")) return 0; // app-bundle images only
    static const char *skip[] = {
        "/boringssl", "/crypto.framework/", "/libvcn", "mitmcat-trust", NULL,
    };
    for (int i = 0; skip[i]; i++) {
        if (strstr(path, skip[i])) return 0;
    }
    return 1;
}

__attribute__((constructor)) static void mitmcat_trust_init(void) {
#ifdef MITMCAT_NOOP
    // Isolation build: load as a normal dylib and run this constructor, but do
    // nothing to BoringSSL — no symbol rebinding, no CA fetch. Used to tell
    // whether a launch crash comes from the act of injecting + re-signing
    // (crash persists) or from this dylib's runtime behaviour (crash goes
    // away). See README "Diagnosing a crash". The volatile write keeps the
    // constructor from being optimised away, so load behaviour matches.
    static volatile int loaded;
    loaded = 1;
    (void)loaded;
    return;
#else
    // Launch-time dependencies are all loaded before any constructor runs. If the
    // app has no BoringSSL of its own, leave it untouched.
    if (!resolve_boringssl()) return;
    // Do NOT fetch the CA here: this runs during dyld image initialisation, and
    // a synchronous CFNetwork request at that point (before the proxy may be up)
    // can stall or deadlock launch. The verify wrapper calls ensure_ca() lazily
    // on the first handshake, on a network thread, which is the safe place.
    // Rebind only the app's own Cronet/API images; never the bundled crypto
    // libraries or libvcn (see mitmcat_image_filter). This filter also applies
    // to frameworks loaded after us, via the add-image callback fishhook installs.
    fishhook_set_image_filter(mitmcat_image_filter);
    struct rebinding binds[] = {
        {"SSL_CTX_set_custom_verify", (void *)my_SSL_CTX_set_custom_verify, NULL},
        {"SSL_set_custom_verify", (void *)my_SSL_set_custom_verify, NULL},
    };
    rebind_symbols(binds, sizeof(binds) / sizeof(binds[0]));
#endif
}
