// The chain a client sends to a server (x509_client.h): the one caller of
// the copies of x509.c, which picks the copy of the CA's algorithm, and
// the two readers of a leaf whose key a pin may name.
#include "x509_client.h"

#if defined(X509_CLIENT_ALGORITHMS) || defined(X509_CLIENT_MLDSA)

#include <string.h>

#include "buf.h"
#include "ch_assert.h"
#include "handshake_message.h"
#include "result.h"
#ifdef X509_CLIENT_ALGORITHMS
#include "sha256.h"
#endif
#include "x509_der.h"
#include "x509_pem.h"

#ifdef X509_CLIENT_MLDSA
#include "mldsa.h"

// x509_read_spki_mldsa returns a key of exactly MLDSA87_PK_LEN bytes, the
// longest key of a client, and the leaf's buffer is that long.
_Static_assert(X509_CLIENT_KEY_MAX == MLDSA87_PK_LEN, "the leaf's buffer holds an ML-DSA-87 key");
#endif
// A P-256 key is 64 bytes, and x509_read_spki_rsa returns a modulus of at
// most 384 bytes, so each key the readers return fits the leaf's buffer.
_Static_assert(X509_CLIENT_KEY_MAX >= 384, "the leaf's buffer holds an RSA-3072 modulus");

// The copy of the CA's algorithm. A clients' CA has one key, so the second
// pin slot of x509.c's text stays empty.
static int chain_of(uint32_t cpu, uint8_t algorithm, const uint8_t *ca_key, size_t ca_key_len,
                    const uint8_t *list, size_t list_len, x509_client_leaf_info *out,
                    uint8_t *alert) {
#ifndef X509_CLIENT_ALGORITHMS
    // The profile's configuration check admits ML-DSA-87 alone.
    CH_ASSERT(algorithm == X509_CLIENT_MLDSA87);
    return x509_client_chain_mldsa(cpu, list, list_len, ca_key, ca_key_len, NULL, 0, out, alert);
#else
#ifdef X509_CLIENT_MLDSA
    // A host server's configuration check admits ML-DSA-87 too
    // (docs/decisions.md 297).
    if (algorithm == X509_CLIENT_MLDSA87) {
        return x509_client_chain_mldsa(cpu, list, list_len, ca_key, ca_key_len, NULL, 0, out,
                                       alert);
    }
#endif
    // The configuration check admits these two values beside it.
    CH_ASSERT(algorithm == X509_CLIENT_ECDSA_P256 || algorithm == X509_CLIENT_RSA_PSS);
    return algorithm == X509_CLIENT_ECDSA_P256
               ? x509_client_chain_ecdsa(cpu, list, list_len, ca_key, ca_key_len, NULL, 0, out,
                                         alert)
               : x509_client_chain_rsa(cpu, list, list_len, ca_key, ca_key_len, NULL, 0, out,
                                       alert);
#endif
}

int x509_verify_client_leaf(uint32_t cpu, uint8_t algorithm, const uint8_t *ca_key,
                            size_t ca_key_len, const uint8_t *list, size_t list_len,
                            x509_client_leaf_info *out, uint8_t *alert) {
    CH_ASSERT(ca_key != NULL && out != NULL && alert != NULL);
    int rc = chain_of(cpu, algorithm, ca_key, ca_key_len, list, list_len, out, alert);
    if (rc != CH_OK) {
        return rc;
    }
    out->algorithm = algorithm;
    return CH_OK;
}

// One CertificateEntry of a client's list (RFC 9846 §4.5.1): a
// certificate of 1 byte or more behind its 3-byte length, then the
// entry's extensions behind a 2-byte length.
static int read_entry(rbuf *r, const uint8_t **cert, size_t *cert_len, uint8_t *alert) {
    *alert = ALERT_BAD_CERTIFICATE;
    size_t len = rb_u24(r);
    if (r->err || len == 0) {
        return CH_EPROTO;
    }
    const uint8_t *bytes = rb_bytes(r, len);
    size_t extensions_len = rb_u16(r);
    if (bytes == NULL || r->err) {
        return CH_EPROTO;
    }
    if (extensions_len != 0) {
        // RFC 9846 §4.5.1: an entry of a client's Certificate holds only
        // extensions that the CertificateRequest offered, and this
        // server's request offers none an entry may hold.
        *alert = ALERT_UNSUPPORTED_EXTENSION;
        return CH_EPROTO;
    }
    *cert = bytes;
    *cert_len = len;
    return CH_OK;
}

int x509_client_read_leaf(uint32_t cpu, const uint8_t *list, size_t list_len,
                          x509_client_leaf_read *out, uint8_t *alert) {
    (void)cpu;
    CH_ASSERT(out != NULL && alert != NULL);
    CH_ASSERT(list != NULL || list_len == 0);
    rbuf r;
    rb_init(&r, list, list_len);
    const uint8_t *leaf = NULL;
    size_t leaf_len = 0;
    int rc = read_entry(&r, &leaf, &leaf_len, alert);
    if (rc != CH_OK) {
        return rc;
    }
    size_t entries = 1;
    // Each entry takes 6 bytes or more, so the loop runs at most
    // list_len / 6 times.
    while (rb_left(&r) > 0) {
        const uint8_t *cert = NULL;
        size_t cert_len = 0;
        rc = read_entry(&r, &cert, &cert_len, alert);
        if (rc != CH_OK) {
            return rc;
        }
        entries++;
    }
    const uint8_t *name = NULL;
    size_t name_len = 0;
    if (!x509_pem_read_subject_key(leaf, leaf_len, &name, &name_len, &out->spki, &out->spki_len)) {
        *alert = ALERT_BAD_CERTIFICATE;
        return CH_EPROTO;
    }
#ifdef X509_CLIENT_ALGORITHMS
    // The value a pin holds outside the profile. A pin of the profile is
    // the key itself (x509_client.h).
    SHA256_OF_CPU(cpu, out->spki, out->spki_len, out->spki_sha256);
#endif
    out->entries = entries;
    return CH_OK;
}

// A key of a client's leaf, and nothing after it. Outside the profile it is
// a P-256 key, then an RSA key, then in a host server an ML-DSA-87 key
// (docs/decisions.md 297). The profile's one key is an ML-DSA-87 key. The
// ML-DSA-87 reader returns MLDSA87_PK_LEN bytes. Returns 1 or 0.
static int read_any_key(const uint8_t *spki, size_t spki_len, const uint8_t **key, size_t *key_len,
                        uint8_t *algorithm) {
    rbuf r;
#ifdef X509_CLIENT_ALGORITHMS
    rb_init(&r, spki, spki_len);
    *algorithm = X509_CLIENT_ECDSA_P256;
    if (x509_read_spki_ecdsa(&r, key, key_len) && !r.err && rb_left(&r) == 0) {
        return 1;
    }
    rb_init(&r, spki, spki_len);
    *algorithm = X509_CLIENT_RSA_PSS;
    if (x509_read_spki_rsa(&r, key, key_len) && !r.err && rb_left(&r) == 0) {
        return 1;
    }
#endif
#ifdef X509_CLIENT_MLDSA
    rb_init(&r, spki, spki_len);
    *algorithm = X509_CLIENT_MLDSA87;
    if (x509_read_spki_mldsa(&r, key, key_len) && !r.err && rb_left(&r) == 0) {
        return 1;
    }
#endif
    return 0;
}

int x509_client_read_key(const uint8_t *spki, size_t spki_len, x509_client_leaf_info *out) {
    CH_ASSERT(spki != NULL && out != NULL);
    const uint8_t *key = NULL;
    size_t key_len = 0;
    uint8_t algorithm = 0;
    // Each reader takes the whole SubjectPublicKeyInfo, and nothing
    // follows the key it returns.
    if (!read_any_key(spki, spki_len, &key, &key_len, &algorithm)) {
        return 0;
    }
    memset(out, 0, sizeof *out);
    memcpy(out->key, key, key_len);
    out->key_len = key_len;
    out->algorithm = algorithm;
    return 1;
}

#endif // X509_CLIENT_ALGORITHMS || X509_CLIENT_MLDSA
