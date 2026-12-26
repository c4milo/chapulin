// xchacha20.h's calls (docs/decisions.md 362) against the vectors of
// draft-irtf-cfrg-xchacha-03 Appendix A.3.1 and RFC 8439 section 2.8.2, under
// CH_CPU_PROBED and under
// the bits this CPU has of what the AEAD runs on. The bytes under the two
// values are compared at each length to 130 and on each side of the
// lengths where aead.c changes its path, every seal opens again, in place
// too, and each changed byte is refused with the plaintext wiped. The
// binary builds as a host object with CH_XCHACHA20. The Wycheproof test
// (test/wycheproof_xchacha20_test.c) holds the same calls to vectors of
// another implementation.
#include <stdio.h>
#include <stdlib.h>
#include <stdnoreturn.h>
#include <string.h>

#include "ch_assert.h"
#include "test_cpu.h"
#include "xchacha20.h"
#include "xchacha20_host_cpu.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

static int failures;

static const char *running(void);

static void expect(int got, int want, const char *what, size_t n) {
    if (got != want) {
        printf("FAIL %s: %s at %zu bytes: got %d, want %d\n", running(), what, n, got, want);
        failures++;
    }
}

// The draft's AEAD vector (Appendix A.3.1). RFC 8439's (section 2.8.2) has
// the same key, aad and text.
static const uint8_t vector_key[CH_XCHACHA20_KEY_LEN] = {
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
};
static const uint8_t vector_nonce[CH_XCHACHA20_NONCE_LEN] = {
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
    0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
};
static const uint8_t vector_aad[] = {0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1,
                                     0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7};
static const char vector_text[] =
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
    "sunscreen would be it.";
#define VECTOR_LEN (sizeof vector_text - 1)
static const uint8_t vector_ciphertext[VECTOR_LEN] = {
    0xbd, 0x6d, 0x17, 0x9d, 0x3e, 0x83, 0xd4, 0x3b, 0x95, 0x76, 0x57, 0x94, 0x93, 0xc0, 0xe9,
    0x39, 0x57, 0x2a, 0x17, 0x00, 0x25, 0x2b, 0xfa, 0xcc, 0xbe, 0xd2, 0x90, 0x2c, 0x21, 0x39,
    0x6c, 0xbb, 0x73, 0x1c, 0x7f, 0x1b, 0x0b, 0x4a, 0xa6, 0x44, 0x0b, 0xf3, 0xa8, 0x2f, 0x4e,
    0xda, 0x7e, 0x39, 0xae, 0x64, 0xc6, 0x70, 0x8c, 0x54, 0xc2, 0x16, 0xcb, 0x96, 0xb7, 0x2e,
    0x12, 0x13, 0xb4, 0x52, 0x2f, 0x8c, 0x9b, 0xa4, 0x0d, 0xb5, 0xd9, 0x45, 0xb1, 0x1b, 0x69,
    0xb9, 0x82, 0xc1, 0xbb, 0x9e, 0x3f, 0x3f, 0xac, 0x2b, 0xc3, 0x69, 0x48, 0x8f, 0x76, 0xb2,
    0x38, 0x35, 0x65, 0xd3, 0xff, 0xf9, 0x21, 0xf9, 0x66, 0x4c, 0x97, 0x63, 0x7d, 0xa9, 0x76,
    0x88, 0x12, 0xf6, 0x15, 0xc6, 0x8b, 0x13, 0xb5, 0x2e,
};
static const uint8_t vector_tag[CH_XCHACHA20_TAG_LEN] = {
    0xc0, 0x87, 0x59, 0x24, 0xc1, 0xc7, 0x98, 0x79, 0x47, 0xde, 0xaf, 0xd8, 0x78, 0x0a, 0xcf, 0x49,
};

// RFC 8439's nonce, ciphertext and tag.
static const uint8_t short_nonce[CH_CHACHA20_NONCE_LEN] = {
    0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
};
static const uint8_t short_ciphertext[VECTOR_LEN] = {
    0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e,
    0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee,
    0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda,
    0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6,
    0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae,
    0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85,
    0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5,
    0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b, 0x61, 0x16,
};
static const uint8_t short_tag[CH_CHACHA20_TAG_LEN] = {
    0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91,
};

_Static_assert(CH_CHACHA20_KEY_LEN == CH_XCHACHA20_KEY_LEN, "one key serves both AEADs' rows");
_Static_assert(CH_CHACHA20_TAG_LEN == CH_XCHACHA20_TAG_LEN, "one tag serves both AEADs' rows");

// One AEAD: its two calls and its vector.
typedef struct {
    const char *name;
    int (*seal)(uint32_t cpu, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad,
                size_t aad_len, const uint8_t *plaintext, size_t n, uint8_t *ciphertext,
                uint8_t *tag);
    int (*open)(uint32_t cpu, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad,
                size_t aad_len, const uint8_t *ciphertext, size_t n, const uint8_t *tag,
                uint8_t *plaintext);
    const uint8_t *nonce;
    size_t nonce_len;
    const uint8_t *ciphertext;
    const uint8_t *tag;
} aead_calls;

static const aead_calls aeads[] = {
    {"XChaCha20-Poly1305", ch_xchacha20_poly1305_seal, ch_xchacha20_poly1305_open, vector_nonce,
     sizeof vector_nonce, vector_ciphertext, vector_tag},
    {"ChaCha20-Poly1305",  ch_chacha20_poly1305_seal,  ch_chacha20_poly1305_open,  short_nonce,
     sizeof short_nonce,  short_ciphertext,  short_tag },
};

// The AEAD the rows run.
static const aead_calls *aead = aeads;

static const char *running(void) {
    return aead->name;
}

// The longest message the rows seal: past the length where the AVX-512
// one pass starts, and one byte past a whole block.
#define MESSAGE_MAX 4161
static uint8_t message[MESSAGE_MAX];
static uint8_t portable[MESSAGE_MAX];
static uint8_t sealed[MESSAGE_MAX];
static uint8_t opened[MESSAGE_MAX];

static int all_zero(const uint8_t *p, size_t n) {
    uint8_t any = 0;
    for (size_t i = 0; i < n; i++) {
        any |= p[i];
    }
    return any == 0;
}

static void vector_holds(uint32_t cpu) {
    uint8_t tag[CH_XCHACHA20_TAG_LEN];
    expect(aead->seal(cpu, vector_key, aead->nonce, vector_aad, sizeof vector_aad,
                      (const uint8_t *)vector_text, VECTOR_LEN, sealed, tag),
           CH_OK, "the vector seals", VECTOR_LEN);
    expect(memcmp(sealed, aead->ciphertext, VECTOR_LEN), 0, "the vector's ciphertext", VECTOR_LEN);
    expect(memcmp(tag, aead->tag, sizeof tag), 0, "the vector's tag", VECTOR_LEN);
}

// One length: the seal under cpu gives the bytes the portable seal gives,
// and the open returns the message, into a buffer of its own and in place.
static void length_holds(uint32_t cpu, size_t n) {
    uint8_t portable_tag[CH_XCHACHA20_TAG_LEN];
    uint8_t tag[CH_XCHACHA20_TAG_LEN];
    size_t aad_len = n % sizeof vector_aad;
    expect(aead->seal(CH_CPU_PROBED, vector_key, aead->nonce, vector_aad, aad_len, message, n,
                      portable, portable_tag),
           CH_OK, "the portable seal", n);
    memcpy(sealed, message, n);
    expect(aead->seal(cpu, vector_key, aead->nonce, vector_aad, aad_len, sealed, n, sealed, tag),
           CH_OK, "the seal in place", n);
    expect(memcmp(sealed, portable, n), 0, "the ciphertext is the portable one", n);
    expect(memcmp(tag, portable_tag, sizeof tag), 0, "the tag is the portable one", n);
    expect(aead->open(cpu, vector_key, aead->nonce, vector_aad, aad_len, sealed, n, tag, opened),
           CH_OK, "the open", n);
    expect(memcmp(opened, message, n), 0, "the open gives the message", n);
    expect(aead->open(cpu, vector_key, aead->nonce, vector_aad, aad_len, sealed, n, tag, sealed),
           CH_OK, "the open in place", n);
    expect(memcmp(sealed, message, n), 0, "the open in place gives the message", n);
}

// The parts of one sealed message a row changes a byte of.
typedef struct {
    uint8_t key[CH_XCHACHA20_KEY_LEN];
    uint8_t nonce[CH_XCHACHA20_NONCE_LEN];
    uint8_t aad[sizeof vector_aad];
    uint8_t tag[CH_XCHACHA20_TAG_LEN];
} sealed_parts;

// The open refuses what the caller changed in parts or in sealed, and
// leaves n zero bytes.
static void refused(uint32_t cpu, const sealed_parts *parts, size_t n, const char *what) {
    memset(opened, 0xa5, sizeof opened);
    expect(aead->open(cpu, parts->key, parts->nonce, parts->aad, sizeof parts->aad, sealed, n,
                      parts->tag, opened),
           CH_EAUTH, what, n);
    expect(all_zero(opened, n), 1, "a refused open leaves zeros", n);
    expect(opened[n], 0xa5, "a refused open writes no byte past the message", n);
}

static void each_byte_refused(uint32_t cpu, sealed_parts *parts, uint8_t *part, size_t part_len,
                              size_t n, const char *what) {
    for (size_t i = 0; i < part_len; i++) {
        part[i] ^= 0x80;
        refused(cpu, parts, n, what);
        part[i] ^= 0x80;
    }
}

static void changes_refused(uint32_t cpu, size_t n) {
    sealed_parts parts;
    memcpy(parts.key, vector_key, sizeof parts.key);
    memcpy(parts.nonce, aead->nonce, aead->nonce_len);
    memcpy(parts.aad, vector_aad, sizeof parts.aad);
    expect(aead->seal(cpu, parts.key, parts.nonce, parts.aad, sizeof parts.aad, message, n, sealed,
                      parts.tag),
           CH_OK, "the seal before a change", n);
    each_byte_refused(cpu, &parts, parts.key, sizeof parts.key, n, "a changed key");
    each_byte_refused(cpu, &parts, parts.nonce, aead->nonce_len, n, "a changed nonce");
    each_byte_refused(cpu, &parts, parts.aad, sizeof parts.aad, n, "a changed aad");
    each_byte_refused(cpu, &parts, parts.tag, sizeof parts.tag, n, "a changed tag");
    each_byte_refused(cpu, &parts, sealed, 1, n, "a changed first byte");
    each_byte_refused(cpu, &parts, sealed + n - 1, 1, n, "a changed last byte");
}

// An empty message under no aad, with NULL for each empty range.
static void empty_ranges_hold(uint32_t cpu) {
    uint8_t tag[CH_XCHACHA20_TAG_LEN];
    expect(aead->seal(cpu, vector_key, aead->nonce, NULL, 0, NULL, 0, NULL, tag), CH_OK,
           "the seal of nothing", 0);
    expect(aead->open(cpu, vector_key, aead->nonce, NULL, 0, NULL, 0, tag, NULL), CH_OK,
           "the open of nothing", 0);
    tag[0] ^= 1;
    expect(aead->open(cpu, vector_key, aead->nonce, NULL, 0, NULL, 0, tag, NULL), CH_EAUTH,
           "the open of nothing under a changed tag", 0);
}

// Both calls refuse cpu and n with nothing written.
static void request_refused(uint32_t cpu, size_t n, const char *what) {
    uint8_t tag[CH_XCHACHA20_TAG_LEN];
    memset(tag, 0xa5, sizeof tag);
    memset(opened, 0xa5, sizeof opened);
    expect(aead->seal(cpu, vector_key, aead->nonce, NULL, 0, message, n, opened, tag), CH_EINVAL,
           what, n);
    expect(aead->open(cpu, vector_key, aead->nonce, NULL, 0, message, n, tag, opened), CH_EINVAL,
           what, n);
    expect(tag[0] == 0xa5 && opened[0] == 0xa5, 1, "a refused request writes nothing", n);
}

static void run_under(uint32_t cpu) {
    static const size_t lengths[] = {1023, 1024, 1025, 2047, 2048, 2049, 4096, MESSAGE_MAX};
    vector_holds(cpu);
    empty_ranges_hold(cpu);
    for (size_t n = 0; n <= 130; n++) {
        length_holds(cpu, n);
    }
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        length_holds(cpu, lengths[i]);
    }
    changes_refused(cpu, 65);
    changes_refused(cpu, 2049);
}

static void refusals_hold(void) {
    for (size_t i = 0; i < TEST_CPU_VALUES; i++) {
        if (!test_cpu_taken(i)) {
            request_refused(test_cpu_values[i], 16, "a cpu value the object refuses");
        }
    }
    request_refused(CH_CPU_PROBED, (size_t)CH_XCHACHA20_LEN_MAX + 1, "a message past the most");
    request_refused(CH_CPU_PROBED, SIZE_MAX, "a message of SIZE_MAX bytes");
}

int main(void) {
    uint32_t host = xchacha20_host_cpu();
    for (size_t i = 0; i < sizeof message; i++) {
        message[i] = (uint8_t)(i * 7 + 3);
    }
    for (size_t i = 0; i < sizeof aeads / sizeof aeads[0]; i++) {
        aead = &aeads[i];
        run_under(CH_CPU_PROBED);
        run_under(host);
        refusals_hold();
    }
    if (failures != 0) {
        printf("xchacha20: %d failures\n", failures);
        return 1;
    }
    printf("xchacha20: for both AEADs, the published vector, 139 lengths and every changed byte of "
           "a key, a nonce, "
           "an aad and a tag under CH_CPU_PROBED and under 0x%x, and every refusal xchacha20.h "
           "states\n",
           (unsigned)host);
    return 0;
}
