// The lists of ML-DSA-87 certificates that test/diff_srv_client_mldsa_test.c
// and test/diff_srv_client_mldsa_host_test.c draw from, the first for the
// server of PROFILE=cnsa2 and the second for a host server
// (docs/decisions.md 257 and 297).
//
// The test-only signer signs each shape once, with fresh keys and fresh
// name lengths: a leaf under the root, a leaf and its intermediate, a
// server's leaf, a leaf whose key is one byte short or long, a leaf of
// ML-DSA-65's identifier, the leaf with a second entry of random bytes,
// and three entries. A row takes one of them, and flips one bit of it in
// one row of four.
//
// Included by those two drivers alone, after diff_driver.h and
// mldsa_cert.h.
#ifndef CH_TEST_DIFF_SRV_CLIENT_MLDSA_SHAPES_H
#define CH_TEST_DIFF_SRV_CLIENT_MLDSA_SHAPES_H

enum { cap = CH_X509_DEFAULT_MAX_MLDSA };

static mldsa_test_key root;
static mldsa_test_key inter;
static mldsa_test_key leaf_key;
static mldsa_test_key stranger;

// The shapes a row draws from, each a whole CertificateEntry list.
enum {
    SHAPE_LEAF,
    SHAPE_CHAIN,
    SHAPE_SERVER_LEAF,
    SHAPE_KEY_SHORT,
    SHAPE_KEY_LONG,
    SHAPE_ALGORITHM,
    SHAPE_SECOND_ENTRY,
    SHAPE_THREE,
    SHAPES
};
static uint8_t shapes[SHAPES][3 * (cap + 5)];
static size_t shape_len[SHAPES];
// The shape of the leaf of each list, which gives the leaf's
// SubjectPublicKeyInfo through mldsa_cert_spki.
static mldsa_cert_shape leaf_shape_of[SHAPES];

static uint8_t list[3 * (cap + 5)];
static size_t list_len;
// The shape that draw_list took.
static size_t list_shape;

// Draws the four keys from the row generator.
static void make_keys(void) {
    uint8_t seed[32];
    mldsa_test_key *keys[] = {&root, &inter, &leaf_key, &stranger};
    for (size_t i = 0; i < 4; i++) {
        rng_fill(seed, sizeof seed);
        mldsa_test_keygen(keys[i], seed);
    }
}

static size_t put_entry(uint8_t *out, size_t at, const uint8_t *cert, size_t n) {
    out[at] = (uint8_t)(n >> 16);
    out[at + 1] = (uint8_t)(n >> 8);
    out[at + 2] = (uint8_t)n;
    memcpy(out + at + 3, cert, n);
    out[at + 3 + n] = 0;
    out[at + 4 + n] = 0;
    return at + 5 + n;
}

static size_t cert_of(uint8_t *out, const uint8_t *pk, const char *subject,
                      const mldsa_test_key *issuer, const char *issuer_name,
                      const mldsa_cert_shape *shape) {
    size_t n = mldsa_cert_build(out, pk, subject, issuer, issuer_name, shape);
    if (n == 0) {
        die("the test signer failed");
    }
    return n;
}

// The leaf of the client's key under the root, in shape, alone.
static void shape_leaf(int index, const mldsa_cert_shape *shape) {
    static uint8_t cert[cap];
    size_t n = cert_of(cert, leaf_key.pk, "device-07", &root, "fleet-root", shape);
    shape_len[index] = put_entry(shapes[index], 0, cert, n);
    leaf_shape_of[index] = *shape;
}

// The leaf under the intermediate, then the intermediate under the root,
// and a third entry when third is set.
static void shape_chain(int index, int third) {
    static uint8_t cert[cap];
    mldsa_cert_shape leaf_shape = {0};
    leaf_shape.client_auth = 1;
    leaf_shape.name_pad = rng_below(40);
    size_t n = cert_of(cert, leaf_key.pk, "device-07", &inter, "fleet-intermediate", &leaf_shape);
    size_t at = put_entry(shapes[index], 0, cert, n);
    mldsa_cert_shape int_shape = {0};
    int_shape.is_ca = 1;
    n = cert_of(cert, inter.pk, "fleet-intermediate", &root, "fleet-root", &int_shape);
    at = put_entry(shapes[index], at, cert, n);
    if (third) {
        static const uint8_t extra[16] = {0x30, 0x0e};
        at = put_entry(shapes[index], at, extra, sizeof extra);
    }
    shape_len[index] = at;
    leaf_shape_of[index] = leaf_shape;
}

static void build_shapes(void) {
    // id-ml-dsa-65, parameters absent (RFC 9881 section 2).
    static const uint8_t mldsa65[] = {0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
                                      0x01, 0x65, 0x03, 0x04, 0x03, 0x12};
    mldsa_cert_shape shape = {0};
    shape.client_auth = 1;
    shape.name_pad = rng_below(40);
    shape_leaf(SHAPE_LEAF, &shape);
    shape_chain(SHAPE_CHAIN, 0);
    shape_chain(SHAPE_THREE, 1);
    mldsa_cert_shape server_shape = {0};
    shape_leaf(SHAPE_SERVER_LEAF, &server_shape);
    shape.key_delta = -1;
    shape_leaf(SHAPE_KEY_SHORT, &shape);
    shape.key_delta = 1;
    shape_leaf(SHAPE_KEY_LONG, &shape);
    shape.key_delta = 0;
    shape.spki_alg = mldsa65;
    shape.spki_alg_len = sizeof mldsa65;
    shape_leaf(SHAPE_ALGORITHM, &shape);
    // The leaf, then an entry of random bytes.
    uint8_t noise[64];
    rng_fill(noise, sizeof noise);
    memcpy(shapes[SHAPE_SECOND_ENTRY], shapes[SHAPE_LEAF], shape_len[SHAPE_LEAF]);
    shape_len[SHAPE_SECOND_ENTRY] = put_entry(shapes[SHAPE_SECOND_ENTRY], shape_len[SHAPE_LEAF],
                                              noise, 1 + rng_below(sizeof noise));
    leaf_shape_of[SHAPE_SECOND_ENTRY] = leaf_shape_of[SHAPE_LEAF];
}

// A list of one shape, with one bit flipped in one row of four.
static void draw_list(void) {
    list_shape = rng_below(SHAPES);
    list_len = shape_len[list_shape];
    memcpy(list, shapes[list_shape], list_len);
    if (rng_below(4) == 0) {
        list[rng_below(list_len)] ^= (uint8_t)(1U << rng_below(8));
    }
}

#endif
