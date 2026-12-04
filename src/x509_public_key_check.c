// ch_x509_public_key_check (docs/decisions.md 266): whether the key of a
// SubjectPublicKeyInfo is a key of its algorithm. Beside it,
// ch_x509_rsa_public_key_read (docs/decisions.md 276) gives the modulus
// and the exponent of an rsaEncryption key that the check takes. Contract
// in x509_fields.h. This is a certificate file (INV-5), as x509_fields.c is:
// it reads the ranges that ch_x509_public_key_read gave, and no session
// calls it. It hands each curve point to the code that computes on that
// curve: p256_ecdh.c's check of a peer's share, p384_wide_point.c's
// decoder of a verifier's key, and in a host server object p521_ecdh.c's
// check of a peer's share. Outside an X509_FIELDS build it holds nothing.
#include "x509_fields.h"

#ifdef CH_X509_FIELDS

// x509_fields.h refuses CH_X509_FIELDS outside a host object, so
// p384_wide_point.c's decoder is in the object. cfg.h defines
// CH_SRV_P521 in a host server object, which holds p521_ecdh.c.
#include "buf.h"
#include "cfg.h"
#include "ct.h"
#include "p256_ecdh.h"
#include "p384_wide_point.h"
#include "x509_der.h"
#include "x509_fields_content.h"
#ifdef CH_SRV_P521
#include "p521_ecdh.h"
#endif

#define TAG_INTEGER 0x02
#define TAG_SEQUENCE 0x30
// The top bit of an INTEGER's first byte, its sign (X.690 section 8.3.3).
#define INTEGER_SIGN_BIT 0x80
// The first byte of an uncompressed point (SEC 1 section 2.3.3), which
// RFC 5480 section 2.2 names.
#define POINT_UNCOMPRESSED 0x04
// A P-384 key: the byte above, then X and Y.
#define P384_KEY_LEN (1 + P384_PUB_LEN)
// An Ed25519 public key is 32 bytes (RFC 8032 section 5.1.5), and an
// ML-DSA-87 public key 2592 (RFC 9881 section 4).
#define ED25519_KEY_LEN 32
#define ML_DSA_87_KEY_LEN 2592

// The content of each algorithm's OBJECT IDENTIFIER: rsaEncryption
// 1.2.840.113549.1.1.1 (RFC 3279 section 2.3.1), id-ecPublicKey
// 1.2.840.10045.2.1 (RFC 5480 section 2.1.1), id-Ed25519 1.3.101.112 (RFC
// 8410 section 3) and id-ml-dsa-87 2.16.840.1.101.3.4.3.19 (RFC 9881
// section 2).
static const uint8_t id_rsa_encryption[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};
static const uint8_t id_ec_public_key[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01};
static const uint8_t id_ed25519[] = {0x2b, 0x65, 0x70};
static const uint8_t id_ml_dsa_87[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13};

// The whole TLV of each parameters field the call takes: rsaEncryption's
// NULL, and the namedCurve of each curve (RFC 5480 section 2.1.1.1):
// secp256r1 1.2.840.10045.3.1.7, secp384r1 1.3.132.0.34 and secp521r1
// 1.3.132.0.35.
static const uint8_t parameters_null[] = {0x05, 0x00};
static const uint8_t named_curve_p256[] = {0x06, 0x08, 0x2a, 0x86, 0x48,
                                           0xce, 0x3d, 0x03, 0x01, 0x07};
static const uint8_t named_curve_p384[] = {0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22};
#ifdef CH_SRV_P521
static const uint8_t named_curve_p521[] = {0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23};
#endif

// Whether range holds the want_len bytes at want and nothing else.
static int range_is(const ch_x509_range *range, const uint8_t *want, size_t want_len) {
    return range->len == want_len && ct_memeq_public(range->bytes, want, want_len);
}

// One INTEGER of RSAPublicKey, at r: its content in DER and above 0.
// *integer becomes its content.
static int rsa_integer_ok(rbuf *r, ch_x509_range *integer) {
    size_t len = 0;
    if (!x509_read_header(r, TAG_INTEGER, &len)) {
        return 0;
    }
    const uint8_t *content = rb_bytes(r, len);
    if (content == NULL || len == 0 || !x509_value_ok(TAG_INTEGER, content, len)) {
        return 0; // X.690 section 8.3.2: one byte or more, in the fewest
    }
    integer->bytes = content;
    integer->len = len;
    // RFC 8017 section 3.1: n and e are positive integers. DER writes 0 as
    // the one byte 0x00.
    return (content[0] & INTEGER_SIGN_BIT) == 0 && !(len == 1 && content[0] == 0);
}

// rsaEncryption's parameters and key (RFC 3279 section 2.3.1). *modulus
// and *exponent become the content of each INTEGER.
static int rsa_key_ok(const ch_x509_public_key *key, ch_x509_range *modulus,
                      ch_x509_range *exponent) {
    if (!range_is(&key->parameters, parameters_null, sizeof parameters_null)) {
        return 0; // RFC 3279 section 2.3.1: the parameters MUST have type NULL
    }
    // RFC 3279 section 2.3.1: RSAPublicKey ::= SEQUENCE { modulus INTEGER,
    // publicExponent INTEGER }, in DER, as the BIT STRING's value.
    rbuf r;
    rb_init(&r, key->key.bytes, key->key.len);
    size_t len = 0;
    if (!x509_read_header(&r, TAG_SEQUENCE, &len) || len != rb_left(&r)) {
        return 0;
    }
    return rsa_integer_ok(&r, modulus) && rsa_integer_ok(&r, exponent) && rb_left(&r) == 0 &&
           !r.err;
}

// A P-384 point: the uncompressed form, then a point on the curve with
// each coordinate below p.
static int p384_key_ok(const ch_x509_range *point) {
    if (point->len != P384_KEY_LEN || point->bytes[0] != POINT_UNCOMPRESSED) {
        return 0; // RFC 5480 section 2.2: the uncompressed form; see ec_key_ok
    }
    p384_wide_point decoded;
    return p384_wide_point_decode(&decoded, point->bytes + 1);
}

// id-ecPublicKey's parameters and key (RFC 5480 sections 2.1.1 and 2.2).
// An implementation MUST support the uncompressed form and MAY support
// the compressed one (RFC 5480 section 2.2). The call takes the
// uncompressed form alone, as each curve's code reads it.
static int ec_key_ok(const ch_x509_public_key *key) {
    const ch_x509_range *point = &key->key;
    // RFC 5480 section 2.1.1: the parameters are a namedCurve; implicitCurve
    // and specifiedCurve MUST NOT be used. Each curve below is a named one.
    if (range_is(&key->parameters, named_curve_p256, sizeof named_curve_p256)) {
        // p256_ecdh_point_valid holds the first byte to 0x04 and the point
        // to the curve, under the portable arithmetic (widemul 0).
        return point->len == P256_POINT_LEN && p256_ecdh_point_valid(0, point->bytes);
    }
    if (range_is(&key->parameters, named_curve_p384, sizeof named_curve_p384)) {
        return p384_key_ok(point);
    }
#ifdef CH_SRV_P521
    if (range_is(&key->parameters, named_curve_p521, sizeof named_curve_p521)) {
        // p521_ecdh_point_valid holds the first byte to 0x04 and the point
        // to the curve.
        return point->len == P521_POINT_LEN && p521_ecdh_point_valid(point->bytes);
    }
#endif
    return 0;
}

// Whether the key is one of its algorithm. An algorithm the call does
// not name is refused.
static int public_key_ok(const ch_x509_public_key *key) {
    if (range_is(&key->algorithm, id_rsa_encryption, sizeof id_rsa_encryption)) {
        ch_x509_range modulus;
        ch_x509_range exponent;
        return rsa_key_ok(key, &modulus, &exponent);
    }
    if (range_is(&key->algorithm, id_ec_public_key, sizeof id_ec_public_key)) {
        return ec_key_ok(key);
    }
    if (range_is(&key->algorithm, id_ed25519, sizeof id_ed25519)) {
        // RFC 8410 section 3: the parameters MUST be absent.
        return key->parameters.len == 0 && key->key.len == ED25519_KEY_LEN;
    }
    if (range_is(&key->algorithm, id_ml_dsa_87, sizeof id_ml_dsa_87)) {
        // RFC 9881 section 2: the parameters MUST be absent.
        return key->parameters.len == 0 && key->key.len == ML_DSA_87_KEY_LEN;
    }
    return 0;
}

// Whether range names no bytes while it gives a length.
static int range_unset(const ch_x509_range *range) {
    return range->bytes == NULL && range->len != 0;
}

// Whether key is NULL or holds a range of a NULL pointer under a length
// that is not 0.
static int key_unset(const ch_x509_public_key *key) {
    return key == NULL || range_unset(&key->algorithm) || range_unset(&key->parameters) ||
           range_unset(&key->key);
}

int ch_x509_public_key_check(const ch_x509_public_key *key) {
    if (key_unset(key)) {
        return CH_EINVAL;
    }
    return public_key_ok(key) ? CH_OK : CH_EPROTO;
}

int ch_x509_rsa_public_key_read(const ch_x509_public_key *key, ch_x509_range *modulus,
                                ch_x509_range *exponent) {
    if (key_unset(key) || modulus == NULL || exponent == NULL) {
        return CH_EINVAL;
    }
    // The call writes *modulus and *exponent only for a key that the check
    // takes.
    ch_x509_range read_modulus = {NULL, 0};
    ch_x509_range read_exponent = {NULL, 0};
    if (!range_is(&key->algorithm, id_rsa_encryption, sizeof id_rsa_encryption) ||
        !rsa_key_ok(key, &read_modulus, &read_exponent)) {
        return CH_EPROTO;
    }
    *modulus = read_modulus;
    *exponent = read_exponent;
    return CH_OK;
}

#endif // CH_X509_FIELDS
