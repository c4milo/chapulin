// The DER readers of the files an operator provisions. Contract in
// x509_pem.h.
//
// Every compare against a constant goes through x509_read_exact, which
// compares through ct_memeq. The key readers branch on a key's tags and
// lengths. Those are the same for every P-256 key of one form. An RSA
// key's INTEGER lengths tell how many leading zero octets each value
// has, which the file shows to anyone who holds it. They copy each
// secret with no branch and no index on its bytes.
#include "x509_pem.h"

#include <string.h>

#include "buf.h"
#include "ch_assert.h"
#include "ct.h"
#include "x509_der.h"

// DER tags this file reads.
#define TAG_INTEGER 0x02
#define TAG_BIT_STRING 0x03
#define TAG_OCTET_STRING 0x04
#define TAG_SEQUENCE 0x30
#define TAG_VERSION 0xa0           // [0] EXPLICIT Version, in a TBSCertificate
#define TAG_ISSUER_UNIQUE_ID 0x81  // [1] IMPLICIT UniqueIdentifier
#define TAG_SUBJECT_UNIQUE_ID 0x82 // [2] IMPLICIT UniqueIdentifier
#define TAG_EXTENSIONS 0xa3        // [3] EXPLICIT Extensions
#define TAG_CURVE 0xa0             // [0] ECParameters, in an ECPrivateKey
#define TAG_PUBLIC_KEY 0xa1        // [1] publicKey, in an ECPrivateKey

// id-ecPublicKey with the namedCurve prime256v1 (RFC 5480 section
// 2.1.1): the AlgorithmIdentifier SEQUENCE whole, as a P-256
// SubjectPublicKeyInfo and a P-256 PrivateKeyInfo both carry it.
static const uint8_t p256_algorithm[] = {0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
                                         0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
                                         0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
// A P-256 SubjectPublicKeyInfo around p256_algorithm. Before the
// algorithm is its SEQUENCE header of 89 bytes. After it is a BIT STRING
// of 66 bytes, the unused-bits octet 0 and the marker 0x04 of an
// uncompressed point.
static const uint8_t p256_spki_header[] = {0x30, 0x59};
static const uint8_t p256_spki_point_header[] = {0x03, 0x42, 0x00, 0x04};
// PrivateKeyInfo's version 0 (RFC 5958 section 2).
static const uint8_t pkcs8_version[] = {0x02, 0x01, 0x00};
// ECPrivateKey's version 1, and its privateKey OCTET STRING header for a
// 32-byte scalar (RFC 5915 section 3).
static const uint8_t ec_version[] = {0x02, 0x01, 0x01};
static const uint8_t ec_scalar_header[] = {0x04, 0x20};
// ECPrivateKey's parameters [0] that name prime256v1, and its publicKey
// [1] header for an uncompressed P-256 point. The header is a BIT STRING
// of 66 bytes, the unused-bits octet 0 and the marker 0x04.
static const uint8_t ec_curve[] = {0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86,
                                   0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
// ECParameters' namedCurve prime256v1 alone, an EC PARAMETERS block's
// whole DER: the OBJECT IDENTIFIER ec_curve holds inside its [0].
static const uint8_t p256_parameters[] = {0x06, 0x08, 0x2a, 0x86, 0x48,
                                          0xce, 0x3d, 0x03, 0x01, 0x07};
static const uint8_t ec_point_header[] = {0xa1, 0x44, 0x03, 0x42, 0x00, 0x04};

#define P256_SCALAR_BYTES 32
#define P256_XY_BYTES 64

// Whether an ECPrivateKey must name its curve. Inside a PKCS #8
// PrivateKeyInfo the AlgorithmIdentifier names it. Outside one, RFC 5915
// section 3 requires the field.
#define CURVE_OPTIONAL 0
#define CURVE_REQUIRED 1

// Whether the next byte is tag. r is not advanced.
static int tag_follows(const rbuf *r, uint8_t tag) {
    rbuf next = *r;
    uint8_t got = rb_u8(&next);
    return !next.err && got == tag;
}

// One TLV of tag, whole. Points *tlv at its bytes, header included,
// through a copy of the reader made before the read. webpki_cert.c's
// read_name does the same.
static int read_tlv(rbuf *r, uint8_t tag, const uint8_t **tlv, size_t *tlv_len) {
    rbuf start = *r;
    if (!x509_skip(r, tag)) {
        return 0;
    }
    *tlv_len = rb_left(&start) - rb_left(r);
    *tlv = rb_bytes(&start, *tlv_len);
    return *tlv != NULL;
}

// A field that may be absent: when the next byte is tag, one TLV of it.
static int skip_optional(rbuf *r, uint8_t tag) {
    return !tag_follows(r, tag) || x509_skip(r, tag);
}

// The TBSCertificate's fields in RFC 5280 section 4.1's order, each read
// for its outer fields alone, with the subject and the key kept whole.
static int read_tbs(const uint8_t *tbs, size_t tbs_len, const uint8_t **name, size_t *name_len,
                    const uint8_t **spki, size_t *spki_len) {
    rbuf t;
    rb_init(&t, tbs, tbs_len);
    if (!skip_optional(&t, TAG_VERSION) || !x509_skip(&t, TAG_INTEGER) ||
        !x509_skip(&t, TAG_SEQUENCE) || !x509_skip(&t, TAG_SEQUENCE) ||
        !x509_skip(&t, TAG_SEQUENCE)) {
        return 0; // version, serialNumber, signature, issuer, validity
    }
    if (!read_tlv(&t, TAG_SEQUENCE, name, name_len) ||
        !read_tlv(&t, TAG_SEQUENCE, spki, spki_len)) {
        return 0;
    }
    if (!skip_optional(&t, TAG_ISSUER_UNIQUE_ID) || !skip_optional(&t, TAG_SUBJECT_UNIQUE_ID) ||
        !skip_optional(&t, TAG_EXTENSIONS)) {
        return 0;
    }
    return !t.err && rb_left(&t) == 0;
}

int x509_pem_read_subject_key(const uint8_t *cert, size_t cert_len, const uint8_t **name,
                              size_t *name_len, const uint8_t **spki, size_t *spki_len) {
    CH_ASSERT(name != NULL && name_len != NULL && spki != NULL && spki_len != NULL);
    CH_ASSERT(cert != NULL || cert_len == 0);
    rbuf r;
    rb_init(&r, cert, cert_len);
    size_t body_len = 0;
    if (!x509_read_header(&r, TAG_SEQUENCE, &body_len) || body_len != rb_left(&r)) {
        return 0;
    }
    size_t tbs_len = 0;
    if (!x509_read_header(&r, TAG_SEQUENCE, &tbs_len)) {
        return 0;
    }
    const uint8_t *tbs = rb_bytes(&r, tbs_len);
    // signatureAlgorithm and signatureValue: their outer fields, and
    // nothing after them.
    if (tbs == NULL || !x509_skip(&r, TAG_SEQUENCE) || !x509_skip(&r, TAG_BIT_STRING) || r.err ||
        rb_left(&r) != 0) {
        return 0;
    }
    return read_tbs(tbs, tbs_len, name, name_len, spki, spki_len);
}

int x509_pem_spki_is_p256(const uint8_t *spki, size_t spki_len, const uint8_t point[64]) {
    CH_ASSERT(point != NULL);
    CH_ASSERT(spki != NULL || spki_len == 0);
    rbuf s;
    rb_init(&s, spki, spki_len);
    return x509_read_exact(&s, p256_spki_header, sizeof p256_spki_header) &&
           x509_read_exact(&s, p256_algorithm, sizeof p256_algorithm) &&
           x509_read_exact(&s, p256_spki_point_header, sizeof p256_spki_point_header) &&
           x509_read_exact(&s, point, P256_XY_BYTES) && rb_left(&s) == 0;
}

// ECPrivateKey's two optional fields, the curve and the point, after the
// scalar. Points *point at X||Y when the publicKey field is there, and
// leaves it as it was, NULL, when it is not.
static int read_ec_optional(rbuf *r, int curve_required, const uint8_t **point) {
    int has_curve = tag_follows(r, TAG_CURVE);
    if (curve_required && !has_curve) {
        return 0;
    }
    if (has_curve && !x509_read_exact(r, ec_curve, sizeof ec_curve)) {
        return 0;
    }
    if (tag_follows(r, TAG_PUBLIC_KEY)) {
        if (!x509_read_exact(r, ec_point_header, sizeof ec_point_header)) {
            return 0;
        }
        *point = rb_bytes(r, P256_XY_BYTES);
        if (*point == NULL) {
            return 0;
        }
    }
    return 1;
}

// ECPrivateKey ::= SEQUENCE { version 1, privateKey OCTET STRING,
// parameters [0] OPTIONAL, publicKey [1] OPTIONAL }, which fills der.
// The call copies the scalar out only once every field has read.
static int read_ec_private_key(const uint8_t *der, size_t der_len, int curve_required,
                               uint8_t scalar[32], const uint8_t **point) {
    rbuf r;
    rb_init(&r, der, der_len);
    size_t len = 0;
    if (!x509_read_header(&r, TAG_SEQUENCE, &len) || len != rb_left(&r)) {
        return 0;
    }
    if (!x509_read_exact(&r, ec_version, sizeof ec_version) ||
        !x509_read_exact(&r, ec_scalar_header, sizeof ec_scalar_header)) {
        return 0;
    }
    const uint8_t *bytes = rb_bytes(&r, P256_SCALAR_BYTES);
    const uint8_t *xy = NULL;
    if (bytes == NULL || !read_ec_optional(&r, curve_required, &xy) || r.err || rb_left(&r) != 0) {
        return 0;
    }
    memcpy(scalar, bytes, P256_SCALAR_BYTES);
    *point = xy;
    return 1;
}

int x509_pem_read_pkcs8(const uint8_t *der, size_t der_len, uint8_t scalar[32],
                        const uint8_t **point) {
    CH_ASSERT(scalar != NULL && point != NULL);
    CH_ASSERT(der != NULL || der_len == 0);
    rbuf r;
    rb_init(&r, der, der_len);
    size_t len = 0;
    if (!x509_read_header(&r, TAG_SEQUENCE, &len) || len != rb_left(&r)) {
        return 0;
    }
    if (!x509_read_exact(&r, pkcs8_version, sizeof pkcs8_version) ||
        !x509_read_exact(&r, p256_algorithm, sizeof p256_algorithm)) {
        return 0;
    }
    // privateKey fills the rest: no attributes [0], no publicKey [1].
    size_t key_len = 0;
    if (!x509_read_header(&r, TAG_OCTET_STRING, &key_len) || key_len != rb_left(&r)) {
        return 0;
    }
    const uint8_t *key = rb_bytes(&r, key_len);
    return key != NULL && read_ec_private_key(key, key_len, CURVE_OPTIONAL, scalar, point);
}

int x509_pem_read_sec1(const uint8_t *der, size_t der_len, uint8_t scalar[32],
                       const uint8_t **point) {
    CH_ASSERT(scalar != NULL && point != NULL);
    CH_ASSERT(der != NULL || der_len == 0);
    return read_ec_private_key(der, der_len, CURVE_REQUIRED, scalar, point);
}

int x509_pem_parameters_are_p256(const uint8_t *der, size_t der_len) {
    CH_ASSERT(der != NULL || der_len == 0);
    rbuf r;
    rb_init(&r, der, der_len);
    return x509_read_exact(&r, p256_parameters, sizeof p256_parameters) && rb_left(&r) == 0;
}

#if (defined(CH_ROLE_SERVER) || defined(CH_TRUST_WEBPKI)) && !defined(CH_PROFILE_CNSA2)
// rsaEncryption with NULL parameters (RFC 8017 appendix A.1), the
// AlgorithmIdentifier SEQUENCE whole, as an RSA SubjectPublicKeyInfo and
// an RSA PrivateKeyInfo both carry it.
static const uint8_t rsa_algorithm[] = {0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
                                        0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00};
// The public exponent 65537, its INTEGER whole. rsa.h verifies under this
// exponent alone.
static const uint8_t rsa_exponent[] = {0x02, 0x03, 0x01, 0x00, 0x01};
// RSAPrivateKey's version two-prime(0) (RFC 8017 appendix A.1.2).
static const uint8_t rsa_two_prime_version[] = {0x02, 0x01, 0x00};
// The unused-bits octet of a key's BIT STRING, and the zero octet before
// a modulus whose top bit is set.
static const uint8_t zero_octet[] = {0x00};

// A SEQUENCE header whose body fills the rest of r.
static int read_filling_sequence(rbuf *r) {
    size_t len = 0;
    return x509_read_header(r, TAG_SEQUENCE, &len) && len == rb_left(r);
}

int x509_pem_spki_is_rsa(const uint8_t *spki, size_t spki_len, const uint8_t *n, size_t n_len) {
    CH_ASSERT(n != NULL && n_len > 0);
    CH_ASSERT(spki != NULL || spki_len == 0);
    rbuf s;
    rb_init(&s, spki, spki_len);
    size_t len = 0;
    if (!read_filling_sequence(&s) || !x509_read_exact(&s, rsa_algorithm, sizeof rsa_algorithm) ||
        !x509_read_header(&s, TAG_BIT_STRING, &len) || len != rb_left(&s) ||
        !x509_read_exact(&s, zero_octet, sizeof zero_octet) || !read_filling_sequence(&s)) {
        return 0;
    }
    return x509_read_header(&s, TAG_INTEGER, &len) && len == n_len + 1 &&
           x509_read_exact(&s, zero_octet, sizeof zero_octet) && x509_read_exact(&s, n, n_len) &&
           x509_read_exact(&s, rsa_exponent, sizeof rsa_exponent) && !s.err && rb_left(&s) == 0;
}

// One INTEGER's header, and *v at its content octets, which are not read.
static int read_integer(rbuf *r, x509_pem_integer *v) {
    if (!x509_read_header(r, TAG_INTEGER, &v->len) || v->len == 0) {
        return 0;
    }
    v->bytes = rb_bytes(r, v->len);
    return v->bytes != NULL;
}

// RSAPrivateKey ::= SEQUENCE { version two-prime, modulus,
// publicExponent 65537, privateExponent, prime1, prime2, exponent1,
// exponent2, coefficient }, which fills der.
static int read_rsa_private_key(const uint8_t *der, size_t der_len, x509_pem_rsa_key *key) {
    rbuf r;
    rb_init(&r, der, der_len);
    if (!read_filling_sequence(&r) ||
        !x509_read_exact(&r, rsa_two_prime_version, sizeof rsa_two_prime_version) ||
        !read_integer(&r, &key->n) || !x509_read_exact(&r, rsa_exponent, sizeof rsa_exponent)) {
        return 0;
    }
    if (!read_integer(&r, &key->d) || !read_integer(&r, &key->p) || !read_integer(&r, &key->q) ||
        !read_integer(&r, &key->dp) || !read_integer(&r, &key->dq) ||
        !read_integer(&r, &key->qinv)) {
        return 0;
    }
    return !r.err && rb_left(&r) == 0;
}

int x509_pem_read_rsa_pkcs8(const uint8_t *der, size_t der_len, x509_pem_rsa_key *key) {
    CH_ASSERT(key != NULL);
    CH_ASSERT(der != NULL || der_len == 0);
    rbuf r;
    rb_init(&r, der, der_len);
    if (!read_filling_sequence(&r) || !x509_read_exact(&r, pkcs8_version, sizeof pkcs8_version) ||
        !x509_read_exact(&r, rsa_algorithm, sizeof rsa_algorithm)) {
        return 0;
    }
    // privateKey fills the rest: no attributes [0], no publicKey [1].
    size_t key_len = 0;
    if (!x509_read_header(&r, TAG_OCTET_STRING, &key_len) || key_len != rb_left(&r)) {
        return 0;
    }
    const uint8_t *inner = rb_bytes(&r, key_len);
    return inner != NULL && read_rsa_private_key(inner, key_len, key);
}

int x509_pem_integer_to_bytes(x509_pem_integer v, uint8_t *out, size_t out_len) {
    CH_ASSERT(out != NULL && out_len > 0);
    CH_ASSERT(v.bytes != NULL || v.len == 0);
    if (v.len == 0 || v.len > out_len + 1) {
        return 0;
    }
    // first and second are octets, so first - 1 wraps to the top bit only
    // at zero. A lone octet takes 0x80 as its second, so that a lone zero
    // octet, the value 0, reads as canonical.
    uint32_t first = v.bytes[0];
    uint32_t second = v.len > 1 ? v.bytes[1] : 0x80;
    uint32_t first_zero = (first - 1) >> 31;
    // A first octet with its top bit set makes the value negative. A
    // leading zero octet is canonical only before an octet with its top
    // bit set.
    uint32_t bad = first >> 7;
    bad |= first_zero & ((second >> 7) ^ 1);
    size_t skip = 0;
    if (v.len == out_len + 1) {
        // out_len + 1 octets fit only as a zero octet and out_len more.
        bad |= first_zero ^ 1;
        skip = 1;
    }
    size_t pad = out_len + skip - v.len;
    for (size_t i = 0; i < pad; i++) {
        out[i] = 0;
    }
    for (size_t i = pad; i < out_len; i++) {
        out[i] = v.bytes[i - pad + skip];
    }
    CT_DECLASSIFY(&bad, sizeof bad);
    return bad == 0;
}
#endif

#ifdef CH_SIGN_MLDSA
// id-ml-dsa-87 (draft-ietf-lamps-dilithium-certificates), the
// AlgorithmIdentifier SEQUENCE whole, with no parameters.
static const uint8_t mldsa87_algorithm[] = {0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
                                            0x01, 0x65, 0x03, 0x04, 0x03, 0x13};
// An ML-DSA-87 SubjectPublicKeyInfo around mldsa87_algorithm: its SEQUENCE
// header of 2,610 bytes, then a BIT STRING of 2,593 bytes, the unused-bits
// octet 0 and the 2,592-byte key.
static const uint8_t mldsa87_spki_header[] = {0x30, 0x82, 0x0a, 0x32};
static const uint8_t mldsa87_spki_key_header[] = {0x03, 0x82, 0x0a, 0x21, 0x00};
// The two forms of ML-DSA-87-PrivateKey this file reads: the seed [0]
// IMPLICIT OCTET STRING of 32 bytes, and the both SEQUENCE's seed and
// expandedKey OCTET STRINGs.
static const uint8_t mldsa_seed_form[] = {0x80, 0x20};
static const uint8_t mldsa_both_seed[] = {0x04, 0x20};
static const uint8_t mldsa_both_expanded[] = {0x04, 0x82, 0x13, 0x20};
#define MLDSA87_SEED_BYTES 32
#define MLDSA87_EXPANDED_BYTES 4896
#define MLDSA87_KEY_BYTES 2592

int x509_pem_spki_is_mldsa87(const uint8_t *spki, size_t spki_len,
                             const uint8_t key[MLDSA87_KEY_BYTES]) {
    CH_ASSERT(key != NULL);
    CH_ASSERT(spki != NULL || spki_len == 0);
    rbuf s;
    rb_init(&s, spki, spki_len);
    return x509_read_exact(&s, mldsa87_spki_header, sizeof mldsa87_spki_header) &&
           x509_read_exact(&s, mldsa87_algorithm, sizeof mldsa87_algorithm) &&
           x509_read_exact(&s, mldsa87_spki_key_header, sizeof mldsa87_spki_key_header) &&
           x509_read_exact(&s, key, MLDSA87_KEY_BYTES) && rb_left(&s) == 0;
}

// ML-DSA-87-PrivateKey, which fills key: the seed form, or the both form
// with the expanded key after the seed. Points *seed_at at the seed, and
// *expanded at the expanded key or NULL.
static int read_mldsa_private_key(const uint8_t *key, size_t key_len, const uint8_t **seed_at,
                                  const uint8_t **expanded) {
    rbuf r;
    rb_init(&r, key, key_len);
    if (tag_follows(&r, TAG_SEQUENCE)) {
        size_t len = 0;
        if (!x509_read_header(&r, TAG_SEQUENCE, &len) || len != rb_left(&r) ||
            !x509_read_exact(&r, mldsa_both_seed, sizeof mldsa_both_seed)) {
            return 0;
        }
        *seed_at = rb_bytes(&r, MLDSA87_SEED_BYTES);
        if (!x509_read_exact(&r, mldsa_both_expanded, sizeof mldsa_both_expanded)) {
            return 0;
        }
        *expanded = rb_bytes(&r, MLDSA87_EXPANDED_BYTES);
    } else if (!x509_read_exact(&r, mldsa_seed_form, sizeof mldsa_seed_form)) {
        return 0;
    } else {
        *seed_at = rb_bytes(&r, MLDSA87_SEED_BYTES);
    }
    return *seed_at != NULL && !r.err && rb_left(&r) == 0;
}

int x509_pem_read_mldsa87_pkcs8(const uint8_t *der, size_t der_len,
                                uint8_t seed[MLDSA87_SEED_BYTES], const uint8_t **expanded) {
    CH_ASSERT(seed != NULL && expanded != NULL);
    CH_ASSERT(der != NULL || der_len == 0);
    *expanded = NULL;
    rbuf r;
    rb_init(&r, der, der_len);
    size_t len = 0;
    if (!x509_read_header(&r, TAG_SEQUENCE, &len) || len != rb_left(&r) ||
        !x509_read_exact(&r, pkcs8_version, sizeof pkcs8_version) ||
        !x509_read_exact(&r, mldsa87_algorithm, sizeof mldsa87_algorithm)) {
        return 0;
    }
    // privateKey fills the rest: no attributes [0], no publicKey [1].
    size_t key_len = 0;
    if (!x509_read_header(&r, TAG_OCTET_STRING, &key_len) || key_len != rb_left(&r)) {
        return 0;
    }
    const uint8_t *key = rb_bytes(&r, key_len);
    const uint8_t *seed_at = NULL;
    const uint8_t *expanded_at = NULL;
    if (key == NULL || !read_mldsa_private_key(key, key_len, &seed_at, &expanded_at)) {
        return 0;
    }
    memcpy(seed, seed_at, MLDSA87_SEED_BYTES);
    *expanded = expanded_at;
    return 1;
}
#endif
