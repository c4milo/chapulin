// The tls-server-end-point tests of bin/scram_test: ch_tls_server_end_point
// (scram.h, x509_end_point.c) against one certificate for each signature
// algorithm, and against the least bytes the call reads as a certificate.
// test/scram_test.c includes this file after the names its tests read:
// expect, COUNT, scram_cpu, scram_hash and scram_vectors.h's tables.
#ifndef CH_TEST_SCRAM_END_POINT_H
#define CH_TEST_SCRAM_END_POINT_H

static int end_point(const uint8_t *cert, size_t cert_len, uint8_t out[64], size_t *out_len) {
    memset(out, 0x5a, CH_TLS_SERVER_END_POINT_LEN_MAX);
    *out_len = 99;
    int rc = ch_tls_server_end_point(scram_cpu, cert, cert_len, out, out_len);
    if (rc != CH_OK) {
        expect(*out_len == 99 && out[0] == 0x5a && out[63] == 0x5a, 1, "a refusal writes nothing");
    }
    return rc;
}

// One certificate for each signature algorithm, and each way the bytes
// can fail to be one certificate.
static void end_point_vectors_hold(void) {
    uint8_t out[CH_TLS_SERVER_END_POINT_LEN_MAX];
    size_t out_len = 0;
    for (size_t i = 0; i < COUNT(end_point_vectors); i++) {
        const uint8_t *cert = end_point_vectors[i].cert;
        size_t cert_len = end_point_vectors[i].cert_len;
        if (end_point_vectors[i].end_point == NULL) {
            expect(end_point(cert, cert_len, out, &out_len), CH_EINVAL, end_point_vectors[i].name);
            continue;
        }
        expect(end_point(cert, cert_len, out, &out_len), CH_OK, end_point_vectors[i].name);
        expect(out_len == end_point_vectors[i].end_point_len &&
                   memcmp(out, end_point_vectors[i].end_point, out_len) == 0,
               1, end_point_vectors[i].name);
        expect(out_len == 64 || out[out_len] == 0x5a, 1, "no byte past the value is written");
        expect(end_point(cert, cert_len - 1, out, &out_len), CH_EINVAL, "a certificate cut short");
        uint8_t copy[2048];
        memcpy(copy, cert, cert_len);
        copy[cert_len] = 0;
        expect(end_point(copy, cert_len + 1, out, &out_len), CH_EINVAL, "a byte after it");
        copy[0] = 0x31;
        expect(end_point(copy, cert_len, out, &out_len), CH_EINVAL,
               "a SET in the SEQUENCE's place");
    }
    expect(end_point(NULL, 0, out, &out_len), CH_EINVAL, "no bytes");
}

// The least bytes the call reads as a certificate: an empty
// TBSCertificate, a signatureAlgorithm whose content is the n bytes at
// algorithm, and an empty signature. The call judges no field, so these
// bytes test its rules for the algorithm's parameters one at a time.
static size_t bare_certificate(uint8_t *out, const uint8_t *algorithm, size_t n) {
    size_t at = 0;
    out[at++] = 0x30;
    out[at++] = (uint8_t)(2 + 2 + n + 3);
    out[at++] = 0x30; // tbsCertificate
    out[at++] = 0x00;
    out[at++] = 0x30; // signatureAlgorithm
    out[at++] = (uint8_t)n;
    memcpy(out + at, algorithm, n);
    at += n;
    out[at++] = 0x03; // signatureValue: a BIT STRING of no bits
    out[at++] = 0x01;
    out[at++] = 0x00;
    return at;
}

#define RSA_OID(n) 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, (n)
#define ECDSA_SHA256_OID 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02
#define SHA2_OID(n) 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, (n)

// What the call answers for a bare certificate with this algorithm: its
// digest length, or 0 for a refusal. An accepted one must be the plain
// hash of the bytes.
static size_t answer(const uint8_t *algorithm, size_t n) {
    uint8_t cert[128];
    uint8_t out[CH_TLS_SERVER_END_POINT_LEN_MAX];
    size_t out_len = 0;
    size_t cert_len = bare_certificate(cert, algorithm, n);
    if (end_point(cert, cert_len, out, &out_len) != CH_OK) {
        return 0;
    }
    if (out_len == CH_SHA256_LEN) {
        uint8_t digest[CH_SHA256_LEN];
        scram_hash(cert, cert_len, digest);
        expect(memcmp(out, digest, sizeof digest), 0,
               "a 32-byte value is the SHA-256 of the bytes");
    }
    return out_len;
}

#define ANSWER(...) answer((const uint8_t[]){__VA_ARGS__}, sizeof((const uint8_t[]){__VA_ARGS__}))

static void end_point_parameters_hold(void) {
    // RSA: NULL parameters, and nothing else.
    expect((int)ANSWER(RSA_OID(0x0b), 0x05, 0x00), 32, "sha256WithRSAEncryption with NULL");
    expect((int)ANSWER(RSA_OID(0x0c), 0x05, 0x00), 48, "sha384WithRSAEncryption with NULL");
    expect((int)ANSWER(RSA_OID(0x0d), 0x05, 0x00), 64, "sha512WithRSAEncryption with NULL");
    expect((int)ANSWER(RSA_OID(0x0b)), 0, "sha256WithRSAEncryption with no parameters");
    expect((int)ANSWER(RSA_OID(0x0b), 0x05, 0x00, 0x05, 0x00), 0, "two NULLs");
    expect((int)ANSWER(RSA_OID(0x0e), 0x05, 0x00), 0, "sha224WithRSAEncryption");
    expect((int)ANSWER(RSA_OID(0x01), 0x05, 0x00), 0, "rsaEncryption, which names no hash");
    // ECDSA: no parameters.
    expect((int)ANSWER(ECDSA_SHA256_OID), 32, "ecdsa-with-SHA256");
    expect((int)ANSWER(ECDSA_SHA256_OID, 0x05, 0x00), 0, "ecdsa-with-SHA256 with NULL");
    // RSASSA-PSS: absent parameters and an empty SEQUENCE are every
    // default, so SHA-1, which takes SHA-256.
    expect((int)ANSWER(RSA_OID(0x0a)), 32, "RSASSA-PSS with no parameters");
    expect((int)ANSWER(RSA_OID(0x0a), 0x30, 0x00), 32, "RSASSA-PSS with empty parameters");
    // The hash field, with NULL parameters and with none.
    expect((int)ANSWER(RSA_OID(0x0a), 0x30, 0x0f, 0xa0, 0x0d, 0x30, 0x0b, SHA2_OID(0x02)), 48,
           "RSASSA-PSS with SHA-384 and no hash parameters");
    expect(
        (int)ANSWER(RSA_OID(0x0a), 0x30, 0x11, 0xa0, 0x0f, 0x30, 0x0d, SHA2_OID(0x03), 0x05, 0x00),
        64, "RSASSA-PSS with SHA-512 and NULL hash parameters");
    expect((int)ANSWER(RSA_OID(0x0a), 0x30, 0x0f, 0xa0, 0x0d, 0x30, 0x0b, SHA2_OID(0x04)), 0,
           "RSASSA-PSS with SHA-224");
    // A salt length with no hash field keeps the default hash.
    expect((int)ANSWER(RSA_OID(0x0a), 0x30, 0x05, 0xa2, 0x03, 0x02, 0x01, 0x20), 32,
           "RSASSA-PSS with a salt length alone");
    expect((int)ANSWER(RSA_OID(0x0a), 0x30, 0x05, 0xa2, 0x03, 0x02, 0x01, 0x20, 0x00), 0,
           "a byte after the parameters");
    expect((int)ANSWER(RSA_OID(0x0a), 0x30, 0x06, 0xa2, 0x03, 0x02, 0x01, 0x20, 0x00), 0,
           "a byte after the last field");
    expect((int)ANSWER(RSA_OID(0x0a), 0x30, 0x10, 0xa0, 0x0e, 0x30, 0x0b, SHA2_OID(0x02), 0x00), 0,
           "a byte after the hash's AlgorithmIdentifier");
    // Two fields out of order: the salt length, then the hash.
    expect((int)ANSWER(RSA_OID(0x0a), 0x30, 0x14, 0xa2, 0x03, 0x02, 0x01, 0x20, 0xa0, 0x0d, 0x30,
                       0x0b, SHA2_OID(0x01)),
           0, "RSASSA-PSS fields out of order");
    // Other algorithms: Ed25519, 1.3.101.112, and an empty content.
    expect((int)ANSWER(0x06, 0x03, 0x2b, 0x65, 0x70), 0, "Ed25519");
    expect((int)answer(NULL, 0), 0, "an AlgorithmIdentifier with no OID");
}

#endif // CH_TEST_SCRAM_END_POINT_H
