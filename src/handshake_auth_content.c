// The content of a CertificateVerify (RFC 9846 §4.5.2) for handshake_auth.c and the callers it
// declares in handshake_auth.h: the digest of either direction, and the content whole, which
// ML-DSA-87 signs. Its hashes run where the caller's cpu value puts the session's hash of that
// name (docs/decisions.md 334). It is handshake_auth.c's text, apart, so that file holds the
// flight and the checks.
#include "handshake_auth.h"

#include <string.h>

#include "buf.h"
#include "ch_assert.h"
#include "handshake_message.h"
#include "sha256.h"
#ifdef CH_TRUST_WEBPKI
// A P-384 leaf's signed content runs under SHA-384 (docs/webpki.md, "Algorithms").
#include "sha512.h"
#endif

// The signed content of RFC 9846 §4.5.2: 64 spaces, the context string,
// a NUL byte, and the transcript hash. The signature scheme names the
// hash that covers it, SHA-384 for ecdsa_secp384r1_sha384 and SHA-256
// for the other two, while the transcript hash is hash_len bytes, 48
// under TLS_AES_256_GCM_SHA384 and 32 under the other suites, because
// the cipher suite fixes that one. The two hashes are chosen apart, by
// two negotiated values, here and nowhere else in the client. Every
// trust mode calls this one copy.
//
// ctx is one of the two context strings of RFC 9846 §4.5.2, with the NUL
// byte that follows it in the content. The two have one length,
// CONTEXT_LEN, so the content has one layout in either direction.
#define CONTEXT_LEN sizeof "TLS 1.3, server CertificateVerify"
static const char server_context[] = "TLS 1.3, server CertificateVerify";
#ifdef CH_CLIENT_PRESENTS
static const char client_context[] = "TLS 1.3, client CertificateVerify";
_Static_assert(sizeof client_context == CONTEXT_LEN, "the two context strings have one length");
#endif

// cpu is the session's ch_cfg.cpu, which picks the path of the hash over
// the content in a host object (docs/decisions.md 334).
static void hash_signed_content(uint32_t cpu, const char *ctx, uint16_t scheme, const uint8_t *hash,
                                size_t hash_len, uint8_t *out) {
    (void)cpu; // a device object's hashes take no description of the CPU (sha256.h, sha512.h)
    uint8_t pad[64];
    memset(pad, ' ', sizeof pad);
#ifdef CH_TRUST_WEBPKI
    if (scheme == SIGALG_ECDSA_P384_SHA384) {
        sha512 s384;
        sha384_init(&s384);
        SHA512_UPDATE_CPU(cpu, &s384, pad, sizeof pad);
        // CONTEXT_LEN counts the NUL that ends the context string.
        SHA512_UPDATE_CPU(cpu, &s384, (const uint8_t *)ctx, CONTEXT_LEN);
        SHA512_UPDATE_CPU(cpu, &s384, hash, hash_len);
        SHA384_FINAL_CPU(cpu, &s384, out);
        return;
    }
#else
    // A raw or ca build accepts its one pinned scheme, and that scheme
    // names SHA-256, so only a webpki build reads scheme.
    (void)scheme;
#endif
    sha256 s;
    sha256_init(&s);
    SHA256_UPDATE_CPU(cpu, &s, pad, sizeof pad);
    SHA256_UPDATE_CPU(cpu, &s, (const uint8_t *)ctx, CONTEXT_LEN);
    SHA256_UPDATE_CPU(cpu, &s, hash, hash_len);
    SHA256_FINAL_CPU(cpu, &s, out);
}

void hsa_hash_signed_content(uint32_t cpu, uint16_t scheme, const uint8_t *hash, size_t hash_len,
                             uint8_t *out) {
    hash_signed_content(cpu, server_context, scheme, hash, hash_len, out);
}

#if defined(CH_CLIENT_PRESENTS) && !defined(CH_CLIENT_SLOT_MLDSA87)
// The digest a client signs, and a server checks, in a client's
// CertificateVerify (handshake_auth.h).
void hsa_hash_client_signed_content(uint32_t cpu, uint16_t scheme, const uint8_t *hash,
                                    size_t hash_len, uint8_t *out) {
    hash_signed_content(cpu, client_context, scheme, hash, hash_len, out);
}
#endif

#ifdef CH_PIN_MLDSA
// The signed content under ctx, one of the two context strings, whole.
static size_t signed_content(const char *ctx, const uint8_t *hash, size_t hash_len,
                             uint8_t out[HSA_SIGNED_CONTENT_MAX]) {
    wbuf w;
    wb_init(&w, out, HSA_SIGNED_CONTENT_MAX);
    for (int i = 0; i < 64; i++) {
        wb_u8(&w, ' ');
    }
    wb_bytes(&w, (const uint8_t *)ctx, CONTEXT_LEN); // the length keeps the NUL
    wb_bytes(&w, hash, hash_len);
    CH_ASSERT(!w.err);
    return w.len;
}

size_t hsa_signed_content(const uint8_t *hash, size_t hash_len,
                          uint8_t out[HSA_SIGNED_CONTENT_MAX]) {
    return signed_content(server_context, hash, hash_len, out);
}

#ifdef CH_CLIENT_SLOT_MLDSA87
size_t hsa_client_signed_content(const uint8_t *hash, size_t hash_len,
                                 uint8_t out[HSA_SIGNED_CONTENT_MAX]) {
    return signed_content(client_context, hash, hash_len, out);
}
#endif
#endif
