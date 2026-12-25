// Proves: p256_key_pem.c's two calls are memory safe and free of UB over
// any CPU value, random bytes and scalar, and that they keep what
// certificate_request.h states:
// - ch_p256_key_generate hands its candidates to p256_ecdh.c in order,
//   under the caller's CPU value, stops at the first in range, and leaves
//   zeros in both outputs when it refuses;
// - ch_p256_key_to_pem fills the whole file on CH_OK, from the first BEGIN
//   character to the last line feed, each body character one of base64's,
//   and leaves zeros when it refuses.
//
// p256_ecdh_keygen_cpu is a stub in this file with p256_ecdh.h's contract:
// it answers either verdict, and zeroes its outputs when it refuses. The
// p256_ecdh harness proves the real call. bin/certificate_request_test
// holds the file to OpenSSL's bytes.
#include "harness.h"

#include "p256_key_pem.c"

static uint32_t caller_cpu;
static int calls;
static int accepted;
// The least draw the calls may take next, and the outputs of the last.
static const uint8_t *first_draw;
static uint8_t made_priv[P256_SCALAR_LEN];
static uint8_t made_pub[P256_POINT_LEN];

int p256_ecdh_keygen_cpu(uint32_t cpu, uint8_t widemul, const uint8_t draw[P256_SCALAR_LEN],
                         uint8_t priv[P256_SCALAR_LEN], uint8_t pub[P256_POINT_LEN]) {
    __CPROVER_assert(cpu == caller_cpu && widemul == widemul_of_cpu(cpu), "the caller's value");
    __CPROVER_assert(!accepted, "no candidate follows one in range");
    __CPROVER_assert(draw == first_draw + calls * P256_SCALAR_LEN, "the candidates in order");
    __CPROVER_assert(__CPROVER_r_ok(draw, P256_SCALAR_LEN), "the candidate is readable");
    calls++;
    accepted = nondet_u8() & 1;
    for (int i = 0; i < P256_POINT_LEN; i++) {
        made_pub[i] = accepted ? nondet_u8() : 0;
        pub[i] = made_pub[i];
    }
    for (int i = 0; i < P256_SCALAR_LEN; i++) {
        made_priv[i] = accepted ? draw[i] : 0;
        priv[i] = made_priv[i];
    }
    return accepted;
}

static int is_base64(uint8_t c) {
    return (uint8_t)((c | 0x20) - 'a') < 26 || (uint8_t)(c - '0') < 10 || c == '+' || c == '/';
}

static void prove_generate(void) {
    uint8_t random[CH_P256_KEY_RANDOM_LEN];
    uint8_t priv[32];
    uint8_t pub[64];
    fill_nondet(random, sizeof random);
    first_draw = random;
    int rc = ch_p256_key_generate(caller_cpu, random, priv, pub);
    int taken = cpu_value_ok(caller_cpu);
    __CPROVER_assert(rc == (accepted ? CH_OK : CH_EINVAL), "CH_OK exactly for a candidate");
    __CPROVER_assert(taken ? accepted || calls == P256_ECDH_DRAWS : calls == 0,
                     "every candidate is tried, and none for a refused value");
    size_t i = nondet_size_t();
    __CPROVER_assume(i < sizeof pub);
    __CPROVER_assert(pub[i] == made_pub[1 + i], "the point, or zeros");
    __CPROVER_assert(i >= sizeof priv || priv[i] == made_priv[i], "the scalar, or zeros");
}

static void prove_file(void) {
    uint8_t priv[32];
    uint8_t pem[CH_P256_KEY_PEM_LEN];
    fill_nondet(priv, sizeof priv);
    first_draw = priv;
    int rc = ch_p256_key_to_pem(caller_cpu, priv, pem);
    __CPROVER_assert(rc == (accepted ? CH_OK : CH_EINVAL), "CH_OK exactly for a scalar");
    __CPROVER_assert(calls == cpu_value_ok(caller_cpu), "a refused value runs nothing");
    const size_t body = sizeof BEGIN_LINE - 1;
    const size_t end = sizeof pem - (sizeof END_LINE - 1);
    size_t i = nondet_size_t();
    __CPROVER_assume(i < sizeof pem);
    if (rc != CH_OK) {
        __CPROVER_assert(pem[i] == 0, "a refusal leaves zeros");
    } else if (i < body) {
        __CPROVER_assert(pem[i] == BEGIN_LINE[i], "the BEGIN line");
    } else if (i >= end) {
        __CPROVER_assert(pem[i] == END_LINE[i - end], "the END line");
    } else if ((i - body) % 65 == 64 || i + 1 == end) {
        __CPROVER_assert(pem[i] == '\n', "a line of 64 characters, and the last one");
    } else {
        __CPROVER_assert(is_base64(pem[i]), "a character of the alphabet");
    }
}

int main(void) {
    caller_cpu = nondet_u32();
    if (nondet_u8() & 1) {
        prove_generate();
    } else {
        prove_file();
    }
    return 0;
}
