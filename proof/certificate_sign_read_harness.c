// Proves: the two readers of ch_certificate_sign (certificate_sign_read.c)
// are memory safe and free of UB, over any bytes of a request of up to
// REQUEST_MAX_HERE bytes and any answers of the readers below the second
// one. And that:
// - certificate_read_request gives a point only when the verifier took a
//   signature under it, the point starts with 0x04 and lies inside the
//   request, and what the verifier's digest covers starts right behind the
//   outer header;
// - certificate_read_authority takes a certificate only when the walk's
//   parse took it as an issuer of certificates for the caller's purpose and
//   its values hold, with the caller's P-256 key, a subject that is not
//   empty and a subjectKeyIdentifier of one byte or more.
//
// REQUEST_MAX_HERE lets the outer header take each of its three lengths, 2,
// 3 and 4 bytes, on the path that takes a request. SHA-256, the verifier,
// the walk's parse and the readers of a certificate's fields are stubs in
// this file with their contracts. x509_der.c and buf.c are the real files.
#include "harness.h"

#include "certificate_sign_read.c"

#define REQUEST_MAX_HERE 264
#define KEY_LEN 64
#define EXTENSIONS_HERE 2

const uint8_t certificate_algorithm[CERTIFICATE_ALGORITHM_LEN] = {
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02};
const uint8_t certificate_public_key_start[CERTIFICATE_PUBLIC_KEY_START_LEN] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00};

static const uint8_t *hashed;
static size_t hashed_len;
static const uint8_t *verified_key;
static int verifier_verdict;

// SHA-256 on either path of the CPU value: it keeps what the call read.
void sha256_of(const uint8_t *in, size_t n, uint8_t out[SHA256_LEN]) {
    __CPROVER_assert(__CPROVER_r_ok(in, n), "the hashed bytes are readable");
    __CPROVER_assert(hashed == NULL, "one hash a request");
    hashed = in;
    hashed_len = n;
    fill_nondet(out, SHA256_LEN);
}

void sha256_of_hw(const uint8_t *in, size_t n, uint8_t out[SHA256_LEN]) {
    sha256_of(in, n, out);
}

int p256_ecdsa_verify_cpu(uint32_t cpu, const uint8_t pub[64], const uint8_t msg_hash[32],
                          const uint8_t *sig_der, size_t sig_len) {
    (void)cpu;
    __CPROVER_assert(__CPROVER_r_ok(pub, 64) && __CPROVER_r_ok(msg_hash, 32),
                     "the key and the digest are readable");
    __CPROVER_assert(sig_len == 0 || __CPROVER_r_ok(sig_der, sig_len), "the signature is readable");
    verified_key = pub;
    verifier_verdict = nondet_u8() & 1;
    return verifier_verdict;
}

static uint8_t authority_key[KEY_LEN];
static uint8_t identifier_bytes[2][3];
static uint8_t value_bytes[1];
static uint8_t asked_purpose;
static int parse_ok;
static int values_ok;
static uint8_t parsed_alg;
static size_t parsed_subject_len;
static uint64_t parsed_end;
static int parsed_path_len;
static int extensions_left;
static size_t given_identifier_len;

int webpki_parse_anchor_certificate(const uint8_t *cert, size_t cert_len, int arm, webpki_cert *out,
                                    uint8_t *alert) {
    __CPROVER_assert(cert_len == 0 || __CPROVER_r_ok(cert, cert_len),
                     "the certificate is readable");
    __CPROVER_assert(arm == (asked_purpose == CH_CERTIFICATE_PURPOSE_CLIENT
                                 ? WEBPKI_ARM_CLIENT_ISSUER
                                 : WEBPKI_ARM_ISSUER),
                     "it reads an issuer of the purpose's chain");
    *alert = nondet_u8();
    parse_ok = nondet_u8() & 1;
    if (!parse_ok) {
        return CH_EPROTO;
    }
    parsed_alg = nondet_u8();
    parsed_subject_len = nondet_size_t();
    out->spki.alg = parsed_alg;
    out->spki.key = authority_key;
    out->spki.key_len = KEY_LEN;
    out->subject = cert;
    out->subject_len = parsed_subject_len;
    parsed_end = nondet_u32();
    out->not_after = parsed_end;
    parsed_path_len = nondet_int();
    out->path_len = parsed_path_len;
    return CH_OK;
}

int webpki_values_ok(const uint8_t *cert, size_t cert_len) {
    __CPROVER_assert(cert_len == 0 || __CPROVER_r_ok(cert, cert_len),
                     "the certificate is readable");
    values_ok = nondet_u8() & 1;
    return values_ok;
}

int x509_fields_read_uncompared(const uint8_t *der, size_t der_len, ch_x509_fields *fields) {
    __CPROVER_assert(der_len == 0 || __CPROVER_r_ok(der, der_len), "the certificate is readable");
    if (nondet_u8() & 1) {
        return CH_EPROTO;
    }
    fields->extensions = (ch_x509_range){.bytes = der, .len = der_len};
    extensions_left = EXTENSIONS_HERE;
    return CH_OK;
}

int x509_extension_next(ch_x509_range *rest, ch_x509_extension *extension) {
    __CPROVER_assert(__CPROVER_rw_ok(rest, sizeof *rest), "the list is there");
    int rc = extensions_left == 0 ? 0 : (nondet_u8() & 1 ? 1 : CH_EPROTO);
    if (rc == 1) {
        extensions_left--;
        extension->id.bytes = identifier_bytes[extensions_left];
        extension->id.len = nondet_size_t();
        __CPROVER_assume(extension->id.len >= 1 && extension->id.len <= 3);
        extension->value = (ch_x509_range){.bytes = value_bytes, .len = sizeof value_bytes};
    }
    return rc;
}

int x509_subject_key_identifier_read(const ch_x509_range *value, ch_x509_range *key_identifier) {
    __CPROVER_assert(value->bytes == value_bytes, "the extension's value");
    if (nondet_u8() & 1) {
        return CH_EPROTO;
    }
    given_identifier_len = nondet_u8() & 1;
    *key_identifier = (ch_x509_range){.bytes = value_bytes, .len = given_identifier_len};
    return CH_OK;
}

static void read_a_request(void) {
    uint8_t request[REQUEST_MAX_HERE];
    fill_nondet(request, sizeof request);
    size_t len = nondet_size_t();
    __CPROVER_assume(len <= sizeof request);
    const uint8_t *point = NULL;
    int ok = certificate_read_request(nondet_u32(), request, len, &point);
    if (ok) {
        __CPROVER_assert(verifier_verdict && verified_key == point + 1,
                         "the signature is checked under the point it gives");
        __CPROVER_assert(point[0] == 0x04, "the point is uncompressed");
        __CPROVER_assert(point >= request && point + P256_POINT_LEN <= request + len,
                         "the point is inside the request");
        __CPROVER_assert(hashed == request + 2 || hashed == request + 3 || hashed == request + 4,
                         "the signed bytes start behind the outer header");
        __CPROVER_assert(hashed[0] == 0x30 && point > hashed &&
                             point + P256_POINT_LEN <= hashed + hashed_len,
                         "the signature covers the point");
    }
}

static void read_an_authority(void) {
    uint8_t authority[1];
    uint8_t point[P256_POINT_LEN];
    fill_nondet(authority_key, sizeof authority_key);
    fill_nondet(point, sizeof point);
    fill_nondet(identifier_bytes[0], 3);
    fill_nondet(identifier_bytes[1], 3);
    size_t at = nondet_size_t();
    __CPROVER_assume(at < KEY_LEN);
    certificate_issuer issuer;
    asked_purpose = nondet_u8();
    if (certificate_read_authority(authority, sizeof authority, asked_purpose, point, &issuer)) {
        __CPROVER_assert(parse_ok && values_ok && parsed_alg == WEBPKI_KEY_P256,
                         "an issuer with a P-256 key");
        __CPROVER_assert(authority_key[at] == point[1 + at], "the caller's key");
        __CPROVER_assert(parsed_subject_len > 2 && issuer.subject.len == parsed_subject_len,
                         "a subject that is not empty");
        __CPROVER_assert(given_identifier_len != 0 &&
                             issuer.key_identifier.len == given_identifier_len,
                         "a key identifier that is not empty");
        __CPROVER_assert(issuer.not_after == parsed_end && issuer.path_len == parsed_path_len,
                         "the certificate's end and its pathLenConstraint");
    }
}

int main(void) {
    read_a_request();
    read_an_authority();
    return 0;
}
