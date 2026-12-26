// The certificate a raw or ca client presents when a server asks for one
// (cfg.h's client_ecdsa_p256, client_rsa_pss and client_mldsa87,
// docs/decisions.md 257).
// A device object holds no PEM call, so a firmware image keeps its leaf as
// DER and its key as bytes, and so does this program.
//
// DEVICE_CLIENT_CERT names the leaf's DER file. DEVICE_CLIENT_KEY holds the
// key in hex, as two halves with a colon between them: the 32-byte scalar
// and the 64-byte point X||Y in a raw-ecdsa or ca-ecdsa build, or the
// modulus and the private exponent in a raw-rsa or ca-rsa build. In a
// PROFILE=cnsa2 raw-mldsa or ca-mldsa build it names the key's PEM file,
// which ch_mldsa_key_from_pem expands, since that object exports the
// call. With neither set, the client presents none and answers a request
// with an empty Certificate.
//
// Included by test/tls_client.c, whose unhex it uses.
#ifndef CH_TEST_TLS_CLIENT_DEVICE_H
#define CH_TEST_TLS_CLIENT_DEVICE_H

#include <stdlib.h>

#ifdef CH_CLIENT_SLOT_MLDSA87
#include "mldsa_signer.h"
#include "pem_files.h"

// Space for the leaf, an ML-DSA-87 certificate of 7,500 bytes or so, and
// for the key's PEM file, whose both form holds 4,962 bytes of DER in
// about 6,700 bytes of text.
#define DEVICE_LEAF_MAX 8192
#define DEVICE_KEY_TEXT_MAX 8192
#else
#include "rsa_key.h"

// Space for the leaf, and for the key's text: two halves of at most
// CH_RSA_MODULUS_MAX bytes in hex, the colon and the end of the string.
#define DEVICE_LEAF_MAX 4096
#define DEVICE_KEY_TEXT_MAX (2 * 2 * CH_RSA_MODULUS_MAX + 2)
#endif

// One byte past the buffer, so a file that does not fit reads longer.
static uint8_t g_device_leaf[DEVICE_LEAF_MAX + 1];
static ch_cert g_device_chain[1];
static char g_device_key_text[DEVICE_KEY_TEXT_MAX + 1];

// Reads the file at path into buffer, of cap bytes and one more. Returns
// its length, or 0 when the file cannot be read or does not fit.
static size_t read_device_file(const char *path, void *buffer, size_t cap) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return 0;
    }
    size_t n = fread(buffer, 1, cap + 1, f);
    (void)fclose(f);
    return n > cap ? 0 : n;
}

#ifdef CH_CLIENT_SLOT_MLDSA87
static uint8_t g_device_mldsa_sk[MLDSA87_SK_LEN];
static uint8_t g_device_mldsa_pk[MLDSA87_PK_LEN];

// The ML-DSA-87 slot over the keys ch_mldsa_key_from_pem expands from the
// PEM file at key_path, which it holds to the leaf's key. A device object
// takes the cpu value 0.
static int setup_device_identity(ch_cfg *cfg) {
    const char *cert_path = getenv("DEVICE_CLIENT_CERT");
    const char *key_path = getenv("DEVICE_CLIENT_KEY");
    if (cert_path == NULL && key_path == NULL) {
        return 0;
    }
    size_t leaf_len =
        cert_path != NULL ? read_device_file(cert_path, g_device_leaf, DEVICE_LEAF_MAX) : 0;
    size_t key_len =
        key_path != NULL ? read_device_file(key_path, g_device_key_text, DEVICE_KEY_TEXT_MAX) : 0;
    if (leaf_len == 0 || key_len == 0 ||
        ch_mldsa_key_from_pem(0, (const uint8_t *)g_device_key_text, key_len, g_device_leaf,
                              leaf_len, g_device_mldsa_sk, g_device_mldsa_pk) != CH_OK) {
        (void)fprintf(stderr, "device: could not read the client's leaf or key\n");
        return -1;
    }
    memset(g_device_key_text, 0, sizeof g_device_key_text);
    g_device_chain[0] = (ch_cert){g_device_leaf, leaf_len};
    cfg->client_mldsa87 = (ch_identity){g_device_chain,    1,
                                        g_device_mldsa_sk, sizeof g_device_mldsa_sk,
                                        g_device_mldsa_pk, sizeof g_device_mldsa_pk};
    return 0;
}
#else
#ifdef CH_CLIENT_SLOT_ECDSA_P256
static uint8_t g_device_priv[32];
static uint8_t g_device_pub[64];

// The ECDSA slot over the scalar and the point.
static int setup_device_key(ch_cfg *cfg, const char *priv_hex, const char *pub_hex) {
    if (unhex(priv_hex, g_device_priv, sizeof g_device_priv) != sizeof g_device_priv ||
        unhex(pub_hex, g_device_pub, sizeof g_device_pub) != sizeof g_device_pub) {
        return -1;
    }
    cfg->client_ecdsa_p256 = (ch_identity){
        g_device_chain, 1, g_device_priv, sizeof g_device_priv, g_device_pub, sizeof g_device_pub};
    return 0;
}
#else
static ch_rsa_priv g_device_rsa;
static uint8_t g_device_exponent[CH_RSA_MODULUS_MAX];

// The RSA-PSS slot over the modulus and the private exponent, which
// ch_rsa_priv holds at the modulus's length, big-endian (rsa_key.h).
static int setup_device_key(ch_cfg *cfg, const char *n_hex, const char *d_hex) {
    size_t n_len = unhex(n_hex, g_device_rsa.n, sizeof g_device_rsa.n);
    size_t d_len = unhex(d_hex, g_device_exponent, sizeof g_device_exponent);
    if (n_len == 0 || d_len == 0 || d_len > n_len) {
        return -1;
    }
    memset(g_device_rsa.d, 0, sizeof g_device_rsa.d);
    memcpy(g_device_rsa.d + n_len - d_len, g_device_exponent, d_len);
    g_device_rsa.n_len = n_len;
    cfg->client_rsa_pss =
        (ch_identity){g_device_chain, 1, &g_device_rsa, sizeof g_device_rsa, g_device_rsa.n, n_len};
    return 0;
}
#endif

static int setup_device_identity(ch_cfg *cfg) {
    const char *cert_path = getenv("DEVICE_CLIENT_CERT");
    const char *key = getenv("DEVICE_CLIENT_KEY");
    if (cert_path == NULL && key == NULL) {
        return 0;
    }
    size_t leaf_len =
        cert_path != NULL ? read_device_file(cert_path, g_device_leaf, DEVICE_LEAF_MAX) : 0;
    if (leaf_len == 0 || key == NULL ||
        (size_t)snprintf(g_device_key_text, sizeof g_device_key_text, "%s", key) >=
            sizeof g_device_key_text) {
        (void)fprintf(stderr, "device: could not read the client's leaf or key\n");
        return -1;
    }
    char *colon = strchr(g_device_key_text, ':');
    if (colon == NULL) {
        (void)fprintf(stderr, "device: the key is two hex halves with a colon between them\n");
        return -1;
    }
    *colon = '\0';
    g_device_chain[0] = (ch_cert){g_device_leaf, leaf_len};
    if (setup_device_key(cfg, g_device_key_text, colon + 1) != 0) {
        (void)fprintf(stderr, "device: the key's halves are not hex of their lengths\n");
        return -1;
    }
    return 0;
}
#endif

#endif
