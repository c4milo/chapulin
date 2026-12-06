// The chain a client sends to a server (x509_client.h): the one caller of
// the two copies of x509.c, which picks the copy of the CA's algorithm,
// and the two readers of a leaf whose key a pin may name.
#include "x509_client.h"

#ifdef X509_CLIENT_ALGORITHMS

#include <string.h>

#include "buf.h"
#include "ch_assert.h"
#include "handshake_message.h"
#include "result.h"
#include "sha256.h"
#include "x509_der.h"
#include "x509_pem.h"

// A P-256 key is 64 bytes, and x509_read_spki_rsa returns a modulus of at
// most 384 bytes, so each key the readers return fits the leaf's room.
_Static_assert(X509_CLIENT_KEY_MAX >= 384, "the leaf's room holds an RSA-3072 modulus");

int x509_verify_client_leaf(uint8_t algorithm, const uint8_t *ca_key, size_t ca_key_len,
                            const uint8_t *list, size_t list_len, x509_client_leaf_info *out,
                            uint8_t *alert) {
    // The configuration check admits these two values and no other.
    CH_ASSERT(algorithm == X509_CLIENT_ECDSA_P256 || algorithm == X509_CLIENT_RSA_PSS);
    CH_ASSERT(ca_key != NULL && out != NULL && alert != NULL);
    // A clients' CA has one key, so the second pin slot of x509.c's text
    // stays empty.
    int rc = algorithm == X509_CLIENT_ECDSA_P256
                 ? x509_client_chain_ecdsa(list, list_len, ca_key, ca_key_len, NULL, 0, out, alert)
                 : x509_client_chain_rsa(list, list_len, ca_key, ca_key_len, NULL, 0, out, alert);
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

int x509_client_read_leaf(const uint8_t *list, size_t list_len, x509_client_leaf_read *out,
                          uint8_t *alert) {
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
    sha256_of(out->spki, out->spki_len, out->spki_sha256);
    out->entries = entries;
    return CH_OK;
}

int x509_client_read_key(const uint8_t *spki, size_t spki_len, x509_client_leaf_info *out) {
    CH_ASSERT(spki != NULL && out != NULL);
    const uint8_t *key = NULL;
    size_t key_len = 0;
    uint8_t algorithm = X509_CLIENT_ECDSA_P256;
    // Each reader takes the whole SubjectPublicKeyInfo, and nothing
    // follows the key it returns.
    rbuf r;
    rb_init(&r, spki, spki_len);
    if (!x509_read_spki_ecdsa(&r, &key, &key_len) || r.err || rb_left(&r) != 0) {
        algorithm = X509_CLIENT_RSA_PSS;
        rb_init(&r, spki, spki_len);
        if (!x509_read_spki_rsa(&r, &key, &key_len) || r.err || rb_left(&r) != 0) {
            return 0;
        }
    }
    memset(out, 0, sizeof *out);
    memcpy(out->key, key, key_len);
    out->key_len = key_len;
    out->algorithm = algorithm;
    return 1;
}

#endif // X509_CLIENT_ALGORITHMS
