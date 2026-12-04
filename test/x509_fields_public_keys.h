// ch_x509_public_key_check (docs/decisions.md 266) and
// ch_x509_rsa_public_key_read (docs/decisions.md 276). Each minted
// certificate's key must pass. The reader must answer as the check does
// for each rsaEncryption key, refuse every other key, and write nothing
// where it refuses. Keys built by hand must get the verdict of
// their algorithm's RFC: each curve's generator from SEC 2 passes, and a
// point off its curve, a coordinate at p, a compressed point and each
// other parameter or length are refused. Included by
// test/x509_fields_test.c, which a host server build compiles as
// bin/x509_fields_test and a host client build as
// bin/x509_fields_test_client: only the first holds secp521r1.
#ifndef CH_TEST_X509_FIELDS_PUBLIC_KEYS_H
#define CH_TEST_X509_FIELDS_PUBLIC_KEYS_H

// The content of each algorithm's OBJECT IDENTIFIER, and of two the call
// does not name: id-Ed448 1.3.101.113 and id-ml-dsa-65
// 2.16.840.1.101.3.4.3.18.
static const uint8_t key_id_rsa[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};
static const uint8_t key_id_ec[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01};
static const uint8_t key_id_ed25519[] = {0x2b, 0x65, 0x70};
static const uint8_t key_id_ed448[] = {0x2b, 0x65, 0x71};
static const uint8_t key_id_ml_dsa_87[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13};
static const uint8_t key_id_ml_dsa_65[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12};

// Parameters: NULL, each named curve, secp256k1 1.3.132.0.10, which the
// call does not name, and a SEQUENCE where specifiedCurve would be.
static const uint8_t key_null[] = {0x05, 0x00};
static const uint8_t key_curve_p256[] = {0x06, 0x08, 0x2a, 0x86, 0x48,
                                         0xce, 0x3d, 0x03, 0x01, 0x07};
static const uint8_t key_curve_p384[] = {0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22};
static const uint8_t key_curve_p521[] = {0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23};
static const uint8_t key_curve_k256[] = {0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a};
static const uint8_t key_curve_specified[] = {0x30, 0x03, 0x02, 0x01, 0x01};

// Each curve's generator G (SEC 2 sections 2.4.2, 2.5.1 and 2.6.1) as an
// uncompressed point, which `cryptography` printed as the public key of
// the private value 1.
static const char key_g_p256[] =
    "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
static const char key_g_p384[] =
    "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38"
    "5502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8"
    "f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f";
static const char key_g_p521[] =
    "0400c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d"
    "3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd"
    "66011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e"
    "662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650";
// Each curve's p, big-endian, as wide as one coordinate.
static const char key_p_p256[] = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
static const char key_p_p384[] = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe"
                                 "ffffffff0000000000000000ffffffff";
static const char key_p_p521[] =
    "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

// What the build does with a secp521r1 key, for the binary's report.
#ifdef CH_SRV_P521
#define PUBLIC_KEYS_P521 "taken"
#else
#define PUBLIC_KEYS_P521 "refused"
#endif

// The largest key a case builds: an ML-DSA-87 key and one byte.
#define KEY_ROOM 2600
#define HEX_RADIX 16

static uint8_t key_nibble(char c) {
    return (uint8_t)(c <= '9' ? c - '0' : c - 'a' + 10);
}

// Writes the bytes the hex text spells to out and returns their count.
static size_t key_from_hex(const char *hex, uint8_t *out) {
    size_t n = strlen(hex) / 2;
    for (size_t i = 0; i < n; i++) {
        out[i] = (uint8_t)(key_nibble(hex[2 * i]) * HEX_RADIX + key_nibble(hex[2 * i + 1]));
    }
    return n;
}

// A range that no call writes, which a refused read must leave as it is.
static const uint8_t key_untouched_byte = 0;
static const ch_x509_range key_untouched = {&key_untouched_byte, 1};

static int key_range_is(const ch_x509_range *range, const uint8_t *bytes, size_t len) {
    return range->bytes == bytes && range->len == len;
}

// The reader's answer for k. A refusal must write nothing.
static int rsa_read(const ch_x509_public_key *k, ch_x509_range *modulus, ch_x509_range *exponent) {
    *modulus = key_untouched;
    *exponent = key_untouched;
    int got = ch_x509_rsa_public_key_read(k, modulus, exponent);
    if (got != CH_OK) {
        CHECK(key_range_is(modulus, key_untouched.bytes, key_untouched.len));
        CHECK(key_range_is(exponent, key_untouched.bytes, key_untouched.len));
    }
    return got;
}

// The check's answer for the algorithm, the parameters and the key given.
// The reader must give the same answer for rsaEncryption, and CH_EPROTO
// for any other algorithm that the check does not answer CH_EINVAL.
static int key_check(const uint8_t *algorithm, size_t algorithm_len, const uint8_t *parameters,
                     size_t parameters_len, const uint8_t *key, size_t key_len) {
    ch_x509_public_key k = {
        {algorithm,  algorithm_len },
        {parameters, parameters_len},
        {key,        key_len       },
    };
    int checked = ch_x509_public_key_check(&k);
    int rsa = algorithm != NULL && algorithm_len == sizeof key_id_rsa &&
              memcmp(algorithm, key_id_rsa, sizeof key_id_rsa) == 0;
    ch_x509_range modulus;
    ch_x509_range exponent;
    CHECK(rsa_read(&k, &modulus, &exponent) == (rsa || checked == CH_EINVAL ? checked : CH_EPROTO));
    return checked;
}
#define EC_CHECK(curve, key, len)                                                                  \
    key_check(key_id_ec, sizeof key_id_ec, curve, sizeof curve, key, len)

// Each minted certificate's key, P-256, RSA-2048 or Ed25519, passes, and
// the same key one byte short does not.
static void public_key_vectors_hold(void) {
    for (size_t i = 0; i < COUNT(fields_vectors); i++) {
        ch_x509_fields f;
        ch_x509_public_key key;
        CHECK(ch_x509_fields_read(fields_vectors[i].der.bytes, fields_vectors[i].der.len, &f) ==
              CH_OK);
        CHECK(ch_x509_public_key_read(&f.public_key_info, &key) == CH_OK);
        CHECK(ch_x509_public_key_check(&key) == CH_OK);
        key.key.len--;
        CHECK(ch_x509_public_key_check(&key) == CH_EPROTO);
    }
}

// An RSAPublicKey: SEQUENCE { INTEGER 0x00c5, INTEGER 0x010001 }.
static const uint8_t rsa_small[] = {0x30, 0x09, 0x02, 0x02, 0x00, 0xc5,
                                    0x02, 0x03, 0x01, 0x00, 0x01};

// The RSAPublicKey above with one byte changed, and the verdict.
typedef struct {
    size_t offset;
    uint8_t value;
} rsa_change;

static int rsa_check(const uint8_t *key, size_t key_len) {
    return key_check(key_id_rsa, sizeof key_id_rsa, key_null, sizeof key_null, key, key_len);
}

static void rsa_keys_hold(void) {
    CHECK(rsa_check(rsa_small, sizeof rsa_small) == CH_OK);
    // Each change makes the key no RSAPublicKey in DER, or a number that
    // is not positive: a SET, two lengths that disagree, an OCTET STRING,
    // a padding byte that is not needed, a negative modulus, an OCTET
    // STRING, an exponent's padding byte that is not needed, and a
    // negative exponent.
    static const rsa_change changes[] = {
        {0, 0x31},
        {1, 0x0a},
        {1, 0x08},
        {2, 0x04},
        {5, 0x45},
        {4, 0x80},
        {6, 0x04},
        {8, 0x00},
        {8, 0x81},
    };
    uint8_t key[sizeof rsa_small + 1];
    for (size_t i = 0; i < COUNT(changes); i++) {
        memcpy(key, rsa_small, sizeof rsa_small);
        key[changes[i].offset] = changes[i].value;
        CHECK(rsa_check(key, sizeof rsa_small) == CH_EPROTO);
    }
    // A modulus or an exponent of 0, a third INTEGER, a byte after the
    // SEQUENCE, and a cut.
    static const uint8_t zero_modulus[] = {0x30, 0x08, 0x02, 0x01, 0x00,
                                           0x02, 0x03, 0x01, 0x00, 0x01};
    static const uint8_t zero_exponent[] = {0x30, 0x07, 0x02, 0x02, 0x00, 0xc5, 0x02, 0x01, 0x00};
    static const uint8_t three[] = {0x30, 0x09, 0x02, 0x01, 0x05, 0x02,
                                    0x01, 0x03, 0x02, 0x01, 0x03};
    CHECK(rsa_check(zero_modulus, sizeof zero_modulus) == CH_EPROTO);
    CHECK(rsa_check(zero_exponent, sizeof zero_exponent) == CH_EPROTO);
    CHECK(rsa_check(three, sizeof three) == CH_EPROTO);
    memcpy(key, rsa_small, sizeof rsa_small);
    key[sizeof rsa_small] = 0;
    CHECK(rsa_check(key, sizeof key) == CH_EPROTO);
    for (size_t cut = 0; cut < sizeof rsa_small; cut++) {
        CHECK(rsa_check(rsa_small, cut) == CH_EPROTO);
    }
    // RFC 3279 section 2.3.1: the parameters are NULL, never absent.
    CHECK(key_check(key_id_rsa, sizeof key_id_rsa, NULL, 0, rsa_small, sizeof rsa_small) ==
          CH_EPROTO);
    CHECK(key_check(key_id_rsa, sizeof key_id_rsa, key_curve_p256, sizeof key_curve_p256, rsa_small,
                    sizeof rsa_small) == CH_EPROTO);
    // The same parameters and key under id-ecPublicKey, which neither call
    // reads as RSA.
    CHECK(key_check(key_id_ec, sizeof key_id_ec, key_null, sizeof key_null, rsa_small,
                    sizeof rsa_small) == CH_EPROTO);
}

// One curve's generator passes, and each change of it is refused.
static void curve_holds(const uint8_t *curve, size_t curve_len, const char *g_hex,
                        const char *p_hex, int expected) {
    static uint8_t key[KEY_ROOM];
    size_t len = key_from_hex(g_hex, key);
    size_t coordinate_len = (len - 1) / 2;
    ch_x509_public_key k = {
        {key_id_ec, sizeof key_id_ec},
        {curve,     curve_len       },
        {key,       len             },
    };
    CHECK(ch_x509_public_key_check(&k) == expected);
    key[len - 1] ^= 1; // y + 1 or y - 1: off the curve
    CHECK(ch_x509_public_key_check(&k) == CH_EPROTO);
    key[len - 1] ^= 1;
    key[0] = 0x02 | (key[len - 1] & 1); // the compressed form, whole length
    CHECK(ch_x509_public_key_check(&k) == CH_EPROTO);
    k.key.len = 1 + coordinate_len; // the compressed form, its own length
    CHECK(ch_x509_public_key_check(&k) == CH_EPROTO);
    key[0] = 0x04;
    k.key.len = len - 1;
    CHECK(ch_x509_public_key_check(&k) == CH_EPROTO);
    k.key.len = len + 1;
    CHECK(ch_x509_public_key_check(&k) == CH_EPROTO);
    k.key.len = len;
    (void)key_from_hex(p_hex, key + 1); // x = p
    CHECK(ch_x509_public_key_check(&k) == CH_EPROTO);
    (void)key_from_hex(g_hex, key);
    (void)key_from_hex(p_hex, key + 1 + coordinate_len); // y = p
    CHECK(ch_x509_public_key_check(&k) == CH_EPROTO);
}

static void ec_keys_hold(void) {
#ifdef CH_SRV_P521
    const int p521_expected = CH_OK;
#else
    const int p521_expected = CH_EPROTO;
#endif
    curve_holds(key_curve_p256, sizeof key_curve_p256, key_g_p256, key_p_p256, CH_OK);
    curve_holds(key_curve_p384, sizeof key_curve_p384, key_g_p384, key_p_p384, CH_OK);
    curve_holds(key_curve_p521, sizeof key_curve_p521, key_g_p521, key_p_p521, p521_expected);
    // A curve's point under another curve's name, a curve the call does
    // not name, and parameters that are no namedCurve.
    static uint8_t key[KEY_ROOM];
    size_t len = key_from_hex(key_g_p256, key);
    CHECK(EC_CHECK(key_curve_p384, key, len) == CH_EPROTO);
    CHECK(EC_CHECK(key_curve_k256, key, len) == CH_EPROTO);
    CHECK(EC_CHECK(key_curve_specified, key, len) == CH_EPROTO);
    CHECK(EC_CHECK(key_null, key, len) == CH_EPROTO);
    CHECK(key_check(key_id_ec, sizeof key_id_ec, NULL, 0, key, len) == CH_EPROTO);
    len = key_from_hex(key_g_p384, key);
    CHECK(EC_CHECK(key_curve_p256, key, len) == CH_EPROTO);
}

// A key of exact_len bytes of the algorithm passes with no parameters,
// and is refused one byte shorter or longer, or with NULL parameters.
static void length_holds(const uint8_t *algorithm, size_t algorithm_len, size_t exact_len) {
    static uint8_t key[KEY_ROOM];
    memset(key, 0x5c, sizeof key);
    CHECK(key_check(algorithm, algorithm_len, NULL, 0, key, exact_len) == CH_OK);
    CHECK(key_check(algorithm, algorithm_len, NULL, 0, key, exact_len - 1) == CH_EPROTO);
    CHECK(key_check(algorithm, algorithm_len, NULL, 0, key, exact_len + 1) == CH_EPROTO);
    CHECK(key_check(algorithm, algorithm_len, key_null, sizeof key_null, key, exact_len) ==
          CH_EPROTO);
}

static void lengths_hold(void) {
    length_holds(key_id_ed25519, sizeof key_id_ed25519, 32);
    length_holds(key_id_ml_dsa_87, sizeof key_id_ml_dsa_87, 2592);
    // Ed448's 57 bytes and ML-DSA-65's 1952: algorithms the call does not
    // name.
    static uint8_t key[KEY_ROOM];
    CHECK(key_check(key_id_ed448, sizeof key_id_ed448, NULL, 0, key, 57) == CH_EPROTO);
    CHECK(key_check(key_id_ml_dsa_65, sizeof key_id_ml_dsa_65, NULL, 0, key, 1952) == CH_EPROTO);
    CHECK(key_check(NULL, 0, NULL, 0, key, 32) == CH_EPROTO);
    // An identifier that holds a known one with a byte after it.
    static const uint8_t ed25519_longer[] = {0x2b, 0x65, 0x70, 0x01};
    CHECK(key_check(ed25519_longer, sizeof ed25519_longer, NULL, 0, key, 32) == CH_EPROTO);
}

// A modulus of 2048 bits is 256 bytes whose first byte has its top bit
// set.
#define RSA_2048_MODULUS_LEN 256
#define TOP_BIT 0x80

// The reader gives the two INTEGERs of rsa_small, and of each minted RSA
// certificate a modulus of 2048 bits and the exponent 65537. It refuses
// the key of each other minted certificate, and each NULL pointer.
static void rsa_reads_hold(void) {
    ch_x509_public_key k = {
        {key_id_rsa, sizeof key_id_rsa},
        {key_null,   sizeof key_null  },
        {rsa_small,  sizeof rsa_small },
    };
    ch_x509_range modulus;
    ch_x509_range exponent;
    CHECK(rsa_read(&k, &modulus, &exponent) == CH_OK);
    CHECK(key_range_is(&modulus, rsa_small + 4, 2) && key_range_is(&exponent, rsa_small + 8, 3));
    CHECK(rsa_read(NULL, &modulus, &exponent) == CH_EINVAL);
    CHECK(ch_x509_rsa_public_key_read(&k, NULL, &exponent) == CH_EINVAL);
    CHECK(ch_x509_rsa_public_key_read(&k, &modulus, NULL) == CH_EINVAL);
    size_t rsa_count = 0;
    for (size_t i = 0; i < COUNT(fields_vectors); i++) {
        ch_x509_fields f;
        CHECK(ch_x509_fields_read(fields_vectors[i].der.bytes, fields_vectors[i].der.len, &f) ==
              CH_OK);
        CHECK(ch_x509_public_key_read(&f.public_key_info, &k) == CH_OK);
        if (k.algorithm.len != sizeof key_id_rsa ||
            memcmp(k.algorithm.bytes, key_id_rsa, sizeof key_id_rsa) != 0) {
            CHECK(rsa_read(&k, &modulus, &exponent) == CH_EPROTO);
            continue;
        }
        CHECK(rsa_read(&k, &modulus, &exponent) == CH_OK);
        uint8_t value[KEY_ROOM];
        size_t value_len = 0;
        uint8_t negative = 1;
        CHECK(ch_x509_integer_read(&modulus, value, sizeof value, &value_len, &negative) == CH_OK);
        CHECK(value_len == RSA_2048_MODULUS_LEN && (value[0] & TOP_BIT) != 0 && negative == 0);
        CHECK(ch_x509_integer_read(&exponent, value, sizeof value, &value_len, &negative) == CH_OK);
        CHECK(value_len == 3 && value[0] == 1 && value[1] == 0 && value[2] == 1);
        rsa_count++;
    }
    CHECK(rsa_count != 0);
}

static void public_key_refusals_hold(void) {
    static uint8_t key[KEY_ROOM];
    CHECK(ch_x509_public_key_check(NULL) == CH_EINVAL);
    CHECK(key_check(NULL, 3, NULL, 0, key, 32) == CH_EINVAL);
    CHECK(key_check(key_id_ed25519, sizeof key_id_ed25519, NULL, 2, key, 32) == CH_EINVAL);
    CHECK(key_check(key_id_ed25519, sizeof key_id_ed25519, NULL, 0, NULL, 32) == CH_EINVAL);
}

static void public_keys_hold(void) {
    public_key_vectors_hold();
    rsa_keys_hold();
    rsa_reads_hold();
    ec_keys_hold();
    lengths_hold();
    public_key_refusals_hold();
}

#endif
