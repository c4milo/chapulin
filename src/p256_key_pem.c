// certificate_request.h's two calls for a private key (docs/decisions.md
// 363): a new key pair, and the PEM file of its private half. The file's
// bytes are secret, so no branch and no memory index here reads the key or
// a character of its file. Outside a CH_CERTIFICATE_REQUEST build the file
// holds nothing, and the header's includes keep the unit from being empty.
#include "certificate_request.h"

#ifdef CH_CERTIFICATE_REQUEST

#include "base64.h"
#include "buf.h"
#include "cpu.h"
#include "ct.h"
#include "p256_ecdh.h"
#include "widemul.h"

_Static_assert(CH_P256_KEY_RANDOM_LEN == P256_ECDH_DRAWS * P256_SCALAR_LEN,
               "the random bytes hold p256_ecdh.h's draws");

int ch_p256_key_generate(uint32_t cpu, const uint8_t random[CH_P256_KEY_RANDOM_LEN],
                         uint8_t priv[32], uint8_t pub[64]) {
    uint8_t point[P256_POINT_LEN] = {0};
    int made = 0;
    ct_wipe(priv, P256_SCALAR_LEN);
    for (size_t i = 0; cpu_value_ok(cpu) && !made && i < P256_ECDH_DRAWS; i++) {
        made = p256_ecdh_keygen_cpu(cpu, widemul_of_cpu(cpu), random + i * P256_SCALAR_LEN, priv,
                                    point);
        // Public: a refusal is of a candidate that no key uses.
        CT_DECLASSIFY(&made, sizeof made);
    }
    for (size_t i = 0; i < 64; i++) {
        pub[i] = point[1 + i];
    }
    return made ? CH_OK : CH_EINVAL;
}

// PrivateKeyInfo (RFC 5208 section 5) up to the scalar: version 0,
// id-ecPublicKey with prime256v1 (RFC 5480 section 2.1.1), and the OCTET
// STRING of an ECPrivateKey (RFC 5915 section 3) of version 1.
static const uint8_t PRIVATE_KEY_START[] = {0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06,
                                            0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
                                            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
                                            0x04, 0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20};
// The ECPrivateKey's publicKey field up to the point: [1] and a BIT STRING
// with no unused bit.
static const uint8_t PUBLIC_KEY_START[] = {0xa1, 0x44, 0x03, 0x42, 0x00};

#define KEY_DER_LEN                                                                                \
    (sizeof PRIVATE_KEY_START + P256_SCALAR_LEN + sizeof PUBLIC_KEY_START + P256_POINT_LEN)

static const uint8_t BEGIN_LINE[] = "-----BEGIN PRIVATE KEY-----\n";
static const uint8_t END_LINE[] = "-----END PRIVATE KEY-----\n";

// The bytes one line of 64 characters encodes (RFC 7468 section 2).
#define LINE_BYTES 48

_Static_assert(KEY_DER_LEN % 3 == 0, "the body needs no padding");
_Static_assert(sizeof BEGIN_LINE - 1 + KEY_DER_LEN / 3 * 4 +
                       (KEY_DER_LEN + LINE_BYTES - 1) / LINE_BYTES + sizeof END_LINE - 1 ==
                   CH_P256_KEY_PEM_LEN,
               "certificate_request.h states the file's length");

// The four characters of three bytes (RFC 4648 section 4).
static void write_group(wbuf *w, const uint8_t in[3]) {
    wb_u8(w, base64_char((uint8_t)(in[0] >> 2)));
    wb_u8(w, base64_char((uint8_t)((in[0] & 0x03) << 4 | in[1] >> 4)));
    wb_u8(w, base64_char((uint8_t)((in[1] & 0x0f) << 2 | in[2] >> 6)));
    wb_u8(w, base64_char(in[2] & 0x3f));
}

static void write_body(wbuf *w, const uint8_t der[KEY_DER_LEN]) {
    for (size_t i = 0; i < KEY_DER_LEN; i += 3) {
        write_group(w, der + i);
        if ((i + 3) % LINE_BYTES == 0 || i + 3 == KEY_DER_LEN) {
            wb_u8(w, '\n');
        }
    }
}

int ch_p256_key_to_pem(uint32_t cpu, const uint8_t priv[32], uint8_t pem[CH_P256_KEY_PEM_LEN]) {
    uint8_t scalar[P256_SCALAR_LEN];
    uint8_t point[P256_POINT_LEN];
    ct_wipe(pem, CH_P256_KEY_PEM_LEN);
    int made = 0;
    // The point call takes any 32 bytes and refuses what is not a scalar.
    if (cpu_value_ok(cpu)) {
        made = p256_ecdh_keygen_cpu(cpu, widemul_of_cpu(cpu), priv, scalar, point);
    }
    // Public: the answer says whether the key is usable, as the return code does.
    CT_DECLASSIFY(&made, sizeof made);
    if (!made) {
        return CH_EINVAL;
    }
    uint8_t der[KEY_DER_LEN];
    wbuf inner;
    wb_init(&inner, der, sizeof der);
    wb_bytes(&inner, PRIVATE_KEY_START, sizeof PRIVATE_KEY_START);
    wb_bytes(&inner, scalar, sizeof scalar);
    wb_bytes(&inner, PUBLIC_KEY_START, sizeof PUBLIC_KEY_START);
    wb_bytes(&inner, point, sizeof point);
    wbuf w;
    wb_init(&w, pem, CH_P256_KEY_PEM_LEN);
    wb_bytes(&w, BEGIN_LINE, sizeof BEGIN_LINE - 1);
    write_body(&w, der);
    wb_bytes(&w, END_LINE, sizeof END_LINE - 1);
    ct_wipe(scalar, sizeof scalar);
    ct_wipe(der, sizeof der);
    return CH_OK;
}

#endif
