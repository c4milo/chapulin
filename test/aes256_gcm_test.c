// aes256_gcm.h's calls (docs/decisions.md 371) against vectors with a
// nonce of 32 bytes: the one case of that length in Wycheproof's
// aes_gcm_test.json, and one that OpenSSL sealed, whose counter wraps
// inside the message. Each length to 65 bytes seals and opens, in place
// too, each changed byte is refused with the plaintext wiped, and each
// refusal aes256_gcm.h states writes nothing. bin/diff_stored_data
// holds the calls to the Lean model on random input. The binary builds as a host
// object with CH_AES256_GCM.
#include <stdio.h>
#include <stdlib.h>
#include <stdnoreturn.h>
#include <string.h>

#include "aes256_gcm.h"
#include "ch_assert.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

#define HOST_CPU (CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_AES)
#define FILL 0xa5
#define MESSAGE_MAX 70
#define AAD_LEN 20

static int failures;

static void expect(int got, int want, const char *what, size_t at) {
    if (got != want) {
        printf("FAIL AES-256-GCM: %s at %zu: got %d, want %d\n", what, at, got, want);
        failures++;
    }
}

// Wycheproof's tcId 273, "long IV size".
static const uint8_t wycheproof_key[CH_AES256_GCM_KEY_LEN] = {
    0xee, 0x41, 0x71, 0x91, 0x7d, 0x23, 0x37, 0x49, 0x68, 0x12, 0xa2, 0x78, 0x4d, 0x6a, 0x71, 0x30,
    0x0e, 0x6b, 0x8c, 0x1a, 0xc3, 0xb1, 0xef, 0x58, 0xce, 0xe7, 0x7c, 0x22, 0x9a, 0xea, 0xf2, 0xc5,
};
static const uint8_t wycheproof_nonce[CH_AES256_GCM_NONCE_LEN] = {
    0xe8, 0x26, 0xa7, 0x93, 0x61, 0xf9, 0xd5, 0x82, 0xb6, 0x44, 0x50, 0xe3, 0xed, 0xc8, 0x25, 0x89,
    0x48, 0x78, 0x53, 0xd5, 0xb2, 0x2f, 0xea, 0xa0, 0xc8, 0x89, 0x87, 0x5b, 0xd0, 0xd8, 0x7c, 0xd4,
};
static const uint8_t wycheproof_message[12] = {
    0x94, 0xd2, 0xf8, 0x69, 0x7f, 0xac, 0xaa, 0xa1, 0x91, 0xba, 0x61, 0x7a,
};
static const uint8_t wycheproof_ciphertext[12] = {
    0xa2, 0x95, 0xc2, 0xcb, 0x27, 0xce, 0x23, 0xd2, 0x68, 0x74, 0xad, 0xe1,
};
static const uint8_t wycheproof_tag[CH_AES256_GCM_TAG_LEN] = {
    0x04, 0x65, 0x0a, 0x78, 0xbb, 0xb6, 0x1d, 0xb3, 0x37, 0xc9, 0xc3, 0x2a, 0xa3, 0xe7, 0xb6, 0xfa,
};

// A nonce whose first counter block is
// 00112233445566778899aabbffffffff, so inc32 wraps before the first block
// of the message. The key is the bytes from 0x40, the aad the bytes from
// 0xa0, and byte i of the message is 7i + 3. OpenSSL gave the ciphertext
// and the tag, through the AESGCM class of Python's cryptography.
static const uint8_t wrap_nonce[CH_AES256_GCM_NONCE_LEN] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0xc5, 0x82, 0x11, 0x97, 0x40, 0x67, 0xf2, 0x3d, 0x53, 0x39, 0xa9, 0x75, 0x1d, 0x65, 0xf4, 0xe7,
};
static const uint8_t wrap_ciphertext[MESSAGE_MAX] = {
    0x05, 0x70, 0x9a, 0x42, 0x14, 0x95, 0xfa, 0x0a, 0xf8, 0x61, 0x2a, 0x49, 0x85, 0x2d,
    0x68, 0xf4, 0xe7, 0x23, 0xcc, 0xd5, 0x11, 0x00, 0xa0, 0x30, 0x65, 0x0e, 0x55, 0xe4,
    0x30, 0x3d, 0xa0, 0x7a, 0xcb, 0xc4, 0xb6, 0x5d, 0xa6, 0x12, 0xfb, 0x5e, 0xce, 0xd5,
    0xea, 0xed, 0x0b, 0xfb, 0x08, 0x59, 0xa9, 0x63, 0x16, 0x5a, 0x78, 0x4e, 0x17, 0x66,
    0xad, 0x65, 0x6a, 0xca, 0x05, 0x0e, 0xc8, 0x2a, 0x5f, 0x52, 0x72, 0x1f, 0x08, 0x1e,
};
static const uint8_t wrap_tag[CH_AES256_GCM_TAG_LEN] = {
    0xd3, 0x93, 0x41, 0x39, 0xcf, 0x2e, 0xca, 0x99, 0x42, 0xac, 0x5d, 0x7a, 0xf1, 0x90, 0x60, 0x31,
};

// The input of every row but Wycheproof's.
static uint8_t key[CH_AES256_GCM_KEY_LEN];
static uint8_t nonce[CH_AES256_GCM_NONCE_LEN];
static uint8_t aad[AAD_LEN];
static uint8_t message[MESSAGE_MAX];
static uint8_t sealed[MESSAGE_MAX];
static uint8_t opened[MESSAGE_MAX];
static uint8_t tag[CH_AES256_GCM_TAG_LEN];

static int all_are(const uint8_t *p, size_t n, uint8_t value) {
    uint8_t any = 0;
    for (size_t i = 0; i < n; i++) {
        any |= (uint8_t)(p[i] ^ value);
    }
    return any == 0;
}

static void inputs_fill(void) {
    for (size_t i = 0; i < sizeof key; i++) {
        key[i] = (uint8_t)(0x40 + i);
    }
    for (size_t i = 0; i < sizeof aad; i++) {
        aad[i] = (uint8_t)(0xa0 + i);
    }
    for (size_t i = 0; i < sizeof message; i++) {
        message[i] = (uint8_t)(7 * i + 3);
    }
    memcpy(nonce, wrap_nonce, sizeof nonce);
}

static void vectors_hold(void) {
    expect(ch_aes256_gcm_seal(HOST_CPU, wycheproof_key, wycheproof_nonce, NULL, 0,
                              wycheproof_message, sizeof wycheproof_message, sealed, tag),
           CH_OK, "Wycheproof's case seals", 273);
    expect(memcmp(sealed, wycheproof_ciphertext, sizeof wycheproof_ciphertext), 0,
           "Wycheproof's ciphertext", 273);
    expect(memcmp(tag, wycheproof_tag, sizeof tag), 0, "Wycheproof's tag", 273);
    expect(ch_aes256_gcm_seal(HOST_CPU, key, nonce, aad, sizeof aad, message, sizeof message,
                              sealed, tag),
           CH_OK, "the wrap seals", 0);
    expect(memcmp(sealed, wrap_ciphertext, sizeof sealed), 0, "the wrap's ciphertext", 0);
    expect(memcmp(tag, wrap_tag, sizeof tag), 0, "the wrap's tag", 0);
}

static void length_holds(size_t n) {
    size_t aad_len = n % (sizeof aad + 1);
    memcpy(sealed, message, n);
    expect(ch_aes256_gcm_seal(HOST_CPU, key, nonce, aad, aad_len, sealed, n, sealed, tag), CH_OK,
           "the seal in place", n);
    expect(memcmp(sealed, wrap_ciphertext, n), 0, "a shorter message has the same first bytes", n);
    expect(ch_aes256_gcm_open(HOST_CPU, key, nonce, aad, aad_len, sealed, n, tag, opened), CH_OK,
           "the open", n);
    expect(memcmp(opened, message, n), 0, "the open gives the message", n);
    expect(ch_aes256_gcm_open(HOST_CPU, key, nonce, aad, aad_len, sealed, n, tag, sealed), CH_OK,
           "the open in place", n);
    expect(memcmp(sealed, message, n), 0, "the open in place gives the message", n);
}

// Each byte of p, changed, makes the open refuse and leave zeros.
static void changes_are_refused(uint8_t *p, size_t n, const char *what) {
    for (size_t i = 0; i < n; i++) {
        p[i] ^= 1;
        memset(opened, FILL, sizeof opened);
        expect(ch_aes256_gcm_open(HOST_CPU, key, nonce, aad, sizeof aad, sealed, sizeof sealed, tag,
                                  opened),
               CH_EAUTH, what, i);
        expect(all_are(opened, sizeof opened, 0), 1, "a refused open leaves zeros", i);
        p[i] ^= 1;
    }
}

static void changed_bytes_are_refused(void) {
    expect(ch_aes256_gcm_seal(HOST_CPU, key, nonce, aad, sizeof aad, message, sizeof message,
                              sealed, tag),
           CH_OK, "the seal", sizeof message);
    changes_are_refused(key, sizeof key, "a changed key");
    changes_are_refused(nonce, sizeof nonce, "a changed nonce");
    changes_are_refused(aad, sizeof aad, "a changed aad");
    changes_are_refused(sealed, sizeof sealed, "a changed ciphertext");
    changes_are_refused(tag, sizeof tag, "a changed tag");
}

static void request_is_refused(uint32_t cpu, size_t aad_len, size_t n) {
    memset(sealed, FILL, sizeof sealed);
    memset(opened, FILL, sizeof opened);
    memset(tag, FILL, sizeof tag);
    expect(ch_aes256_gcm_seal(cpu, key, nonce, aad, aad_len, message, n, sealed, tag), CH_EINVAL,
           "a refused seal", cpu);
    expect(ch_aes256_gcm_open(cpu, key, nonce, aad, aad_len, message, n, tag, opened), CH_EINVAL,
           "a refused open", cpu);
    expect(all_are(sealed, sizeof sealed, FILL) && all_are(tag, sizeof tag, FILL) &&
               all_are(opened, sizeof opened, FILL),
           1, "a refusal writes nothing", cpu);
}

int main(void) {
    inputs_fill();
    vectors_hold();
    for (size_t n = 0; n <= 65; n++) {
        length_holds(n);
    }
    changed_bytes_are_refused();
    request_is_refused(0, 0, 1);
    request_is_refused(CH_CPU_PROBED, 0, 1);
    request_is_refused(CH_CPU_CONSTANT_TIME_AES, 0, 1);
    request_is_refused(HOST_CPU | 0x80000000U, 0, 1);
    request_is_refused(HOST_CPU, 0, (size_t)CH_AES256_GCM_LEN_MAX + 1);
    request_is_refused(HOST_CPU, (size_t)CH_AES256_GCM_LEN_MAX + 1, 1);
    if (failures != 0) {
        return 1;
    }
    printf("aes256_gcm: two vectors with a 32-byte nonce, 66 lengths, every changed byte of a key, "
           "a nonce, an aad, a ciphertext and a tag, and every refusal aes256_gcm.h states\n");
    return 0;
}
