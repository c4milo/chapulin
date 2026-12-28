// What certificate_request.c and the writers of a certificate share. Contract in
// certificate_write.h. The private key and the noise pass through to
// p256_ecdh.c and p256_sign.c, and every other byte here is public. Outside
// a CH_CERTIFICATE_REQUEST build the file holds nothing.
#include "certificate_write.h"

#ifdef CH_CERTIFICATE_REQUEST

#include "ch_assert.h"
#include "ct.h"
#include "sha256.h"
#include "webpki_name.h"
#include "widemul.h"

_Static_assert(CH_CERTIFICATE_REQUEST_NOISE_LEN == P256_NOISE_LEN,
               "certificate_request.h states the signer's noise length");

const uint8_t certificate_subject_alt_name[CERTIFICATE_SUBJECT_ALT_NAME_LEN] = {0x06, 0x03, 0x55,
                                                                                0x1d, 0x11};
const uint8_t certificate_algorithm[CERTIFICATE_ALGORITHM_LEN] = {
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02};
// id-ecPublicKey with prime256v1, and a BIT STRING with no unused bit (RFC
// 5480 section 2).
const uint8_t certificate_public_key_start[CERTIFICATE_PUBLIC_KEY_START_LEN] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00};

int certificate_name_ok(const ch_dns_name *name) {
    if (name->name == NULL || name->len > CH_DNS_NAME_LEN_MAX) {
        return 0;
    }
    int wildcard = name->len > 2 && name->name[0] == '*' && name->name[1] == '.';
    const uint8_t *host = name->name + (wildcard ? 2 : 0);
    size_t host_len = name->len - (wildcard ? 2 : 0);
    int dots = 0;
    for (size_t i = 0; i < host_len; i++) {
        dots += host[i] == '.';
    }
    return dots >= 1 && webpki_hostname_ok(host, host_len);
}

int certificate_random_ok(const uint8_t *random, size_t n) {
    static const uint8_t zeros[CH_CERTIFICATE_REQUEST_NOISE_LEN];
    CH_ASSERT(n <= sizeof zeros);
    return !ct_memeq_public(random, zeros, n);
}

int certificate_public_point(uint32_t cpu, const uint8_t *priv, uint8_t point[P256_POINT_LEN]) {
    uint8_t scalar[P256_SCALAR_LEN];
    int ok = p256_ecdh_keygen_cpu(cpu, widemul_of_cpu(cpu), priv, scalar, point);
    ct_wipe(scalar, sizeof scalar);
    // Public: the return code says whether the key is usable.
    CT_DECLASSIFY(&ok, sizeof ok);
    return ok;
}

static size_t header_len(size_t n) {
    if (n < 0x80) {
        return 2;
    }
    return n < 0x100 ? 3 : 4;
}

size_t certificate_element_len(size_t n) {
    return header_len(n) + n;
}

void certificate_write_header(wbuf *w, uint8_t tag, size_t n) {
    wb_u8(w, tag);
    if (n < 0x80) {
        wb_u8(w, (uint8_t)n);
    } else if (n < 0x100) {
        wb_u8(w, 0x81);
        wb_u8(w, (uint8_t)n);
    } else {
        wb_u8(w, 0x82);
        wb_u16(w, (uint16_t)n);
    }
}

void certificate_write_public_key(wbuf *w, const uint8_t point[P256_POINT_LEN]) {
    wb_bytes(w, certificate_public_key_start, sizeof certificate_public_key_start);
    wb_bytes(w, point, P256_POINT_LEN);
}

size_t certificate_body_len(size_t info_len, size_t sig_len) {
    return certificate_element_len(info_len) + sizeof certificate_algorithm +
           certificate_element_len(1 + sig_len);
}

void certificate_write_signature(wbuf *w, const uint8_t *sig, size_t sig_len) {
    wb_bytes(w, certificate_algorithm, sizeof certificate_algorithm);
    certificate_write_header(w, CERTIFICATE_TAG_BIT_STRING, 1 + sig_len);
    wb_u8(w, 0x00);
    wb_bytes(w, sig, sig_len);
}

int certificate_sign_info(uint32_t cpu, const uint8_t *priv, const uint8_t *noise,
                          const uint8_t *info, size_t info_len, uint8_t sig[P256_SIG_MAX],
                          size_t *sig_len) {
    uint8_t digest[SHA256_LEN];
    sha256_of_cpu(cpu, info, info_len, digest);
    return p256_sign_hedged_cpu(cpu, priv, digest, noise, sig, P256_SIG_MAX, sig_len);
}

#endif
