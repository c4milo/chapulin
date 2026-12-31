// Proves: xwing.c's three calls are memory safe and free of UB over any
// key, ciphertext and random bytes, and any CPU value. And that they
// compute what draft-connolly-cfrg-xwing-kem-10 section 5 states, over the
// SHAKE256, the SHA3-256, the ML-KEM-768 and the X25519 that the stubs
// answer:
// - each answers CH_EINVAL for a value cpu_value_ok refuses, and then runs
//   nothing;
// - ML-KEM's d and z and X25519's scalar are the first, the second and the
//   third 32 bytes of SHAKE256 over the decapsulation key;
// - an encapsulation takes ML-KEM's message and X25519's scalar from the
//   first and the last 32 random bytes;
// - the shared secret is SHA3-256 over ML-KEM's secret, X25519's secret,
//   X25519's ciphertext, X25519's public key and the label;
// - an X25519 secret of zeros, or an encapsulation key that ML-KEM refuses,
//   gives CH_EINVAL and zeros in every output, and nothing else does.
//
// Every hash, ML-KEM and X25519 call below xwing.c is a stub in this file.
// Each asserts the inputs that the draft gives it and answers any bytes.
// The mlkem, x25519 and sha3 harnesses prove the real ones, and
// bin/xwing_test holds the whole to the draft's vectors. ct.c is real, and
// ct_wipe is proof/ct_wipe_stub.c's loop.
//
// A byte at a nondeterministic index stands for each byte of a buffer, so
// no loop here counts the bytes of a key or a ciphertext.
#include "harness.h"

#include "cpu.h"
#include "mlkem.h"
#include "sha3.h"
#include "widemul.h"
#include "x25519.h"
#include "xwing.h"

#define DK_EK_AT ((size_t)384 * MLKEM_RANK_768)

typedef struct {
    uint8_t b[32];
} block;
typedef struct {
    uint8_t b[MLKEM_DK_LEN_768];
} mlkem_key;
typedef struct {
    uint8_t b[MLKEM_CT_LEN_768];
} mlkem_ciphertext;

// The inputs of the call under proof, which the stubs compare theirs to.
static uint32_t cpu;
static int encapsulates;
static uint8_t decapsulation_key[CH_XWING_DECAPSULATION_KEY_LEN];
static uint8_t encapsulation_key[CH_XWING_ENCAPSULATION_KEY_LEN];
static uint8_t ciphertext[CH_XWING_CIPHERTEXT_LEN];
static uint8_t random_bytes[CH_XWING_RANDOM_LEN];
static uint8_t shared_secret[CH_XWING_SHARED_SECRET_LEN];

// What the stubs answered.
static uint8_t expanded[96];
static mlkem_key mlkem_dk;
static mlkem_ciphertext mlkem_ct;
static block mlkem_secret;
static block x25519_base_out;
static block x25519_secret;
static block digest;
static int mlkem_refuses;
static int x25519_refuses;
static int absorbs;
static int squeezes;
static int keygens;
static int encapsulations;
static int decapsulations;
static int bases;
static int ladders;
static int combines;

// An index below n that stands for all of them.
static size_t any_below(size_t n) {
    size_t i = nondet_size_t();
    __CPROVER_assume(i < n);
    return i;
}

static void assert_same(const uint8_t *a, const uint8_t *b, size_t n) {
    size_t i = any_below(n);
    __CPROVER_assert(a[i] == b[i], "the call takes the bytes the draft gives it");
}

void shake256_init(shake *s) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "the state is writable");
}

static void absorb(const uint8_t *in, size_t n) {
    __CPROVER_assert(n == sizeof decapsulation_key, "SHAKE256 absorbs the decapsulation key");
    assert_same(in, decapsulation_key, sizeof decapsulation_key);
    absorbs++;
}

static void squeeze(uint8_t *out, size_t n) {
    __CPROVER_assert(absorbs == 1 && n == sizeof expanded, "SHAKE256 gives 96 bytes");
    for (size_t i = 0; i < sizeof expanded; i++) {
        out[i] = expanded[i];
    }
    squeezes++;
}

void shake_absorb(shake *s, const uint8_t *in, size_t n) {
    (void)s;
    absorb(in, n);
}

void shake_squeeze(shake *s, uint8_t *out, size_t n) {
    (void)s;
    squeeze(out, n);
}

void mlkem_keygen_dk_rank(uint32_t value, unsigned rank, uint8_t *dk, const uint8_t d[32],
                          const uint8_t z[32]) {
    __CPROVER_assert(value == cpu && rank == MLKEM_RANK_768, "ML-KEM-768 runs under the value");
    __CPROVER_assert(squeezes == 1, "the seed was expanded");
    assert_same(d, expanded, 32);
    assert_same(z, expanded + 32, 32);
    *(mlkem_key *)dk = mlkem_dk;
    keygens++;
}

int mlkem_encaps_derand_rank(uint32_t value, uint8_t widemul, unsigned rank, uint8_t *ct,
                             uint8_t ss[MLKEM_SS_LEN], const uint8_t *ek, const uint8_t m[32]) {
    __CPROVER_assert(value == cpu && rank == MLKEM_RANK_768, "ML-KEM-768 runs under the value");
    __CPROVER_assert(widemul == widemul_of_cpu(cpu), "the multiply is the value's");
    assert_same(ek, encapsulation_key, MLKEM_EK_LEN_768);
    assert_same(m, random_bytes, 32);
    // A refusal may leave any bytes here, so the zeros main asserts are
    // xwing.c's.
    *(mlkem_ciphertext *)ct = mlkem_ct;
    *(block *)ss = mlkem_secret;
    encapsulations++;
    return mlkem_refuses ? -1 : 0;
}

void mlkem_decaps_rank(uint32_t value, uint8_t widemul, unsigned rank, uint8_t ss[MLKEM_SS_LEN],
                       const uint8_t *ct, const uint8_t *dk) {
    __CPROVER_assert(value == cpu && rank == MLKEM_RANK_768, "ML-KEM-768 runs under the value");
    __CPROVER_assert(widemul == widemul_of_cpu(cpu), "the multiply is the value's");
    assert_same(ct, ciphertext, MLKEM_CT_LEN_768);
    assert_same(dk, mlkem_dk.b, MLKEM_DK_LEN_768);
    *(block *)ss = mlkem_secret;
    decapsulations++;
}

// X25519's scalar: the last 32 random bytes of an encapsulation, or the
// last 32 bytes of the expanded seed.
static void assert_scalar(const uint8_t *scalar) {
    assert_same(scalar, encapsulates ? random_bytes + 32 : expanded + 64, 32);
}

void x25519_base(uint8_t out[X25519_LEN], const uint8_t scalar[X25519_LEN]) {
    assert_scalar(scalar);
    *(block *)out = x25519_base_out;
    bases++;
}

void x25519_wide_base(uint8_t out[X25519_LEN], const uint8_t scalar[X25519_LEN]) {
    x25519_base(out, scalar);
}

int x25519(uint8_t out[X25519_LEN], const uint8_t scalar[X25519_LEN],
           const uint8_t point[X25519_LEN]) {
    assert_scalar(scalar);
    assert_same(point,
                encapsulates ? encapsulation_key + MLKEM_EK_LEN_768 : ciphertext + MLKEM_CT_LEN_768,
                32);
    *(block *)out = x25519_secret;
    ladders++;
    return !x25519_refuses;
}

int x25519_wide(uint8_t out[X25519_LEN], const uint8_t scalar[X25519_LEN],
                const uint8_t point[X25519_LEN]) {
    return x25519(out, scalar, point);
}

void sha3_256(const uint8_t *in, size_t n, uint8_t out[SHA3_256_LEN]) {
    static const uint8_t label[6] = {'\\', '.', '/', '/', '^', '\\'};
    __CPROVER_assert(n == 134, "the combiner hashes 134 bytes");
    assert_same(in, mlkem_secret.b, 32);
    assert_same(in + 32, x25519_secret.b, 32);
    // X25519's ciphertext, then its public key. An encapsulation makes the
    // first, and a decapsulation the second.
    assert_same(in + 64, encapsulates ? x25519_base_out.b : ciphertext + MLKEM_CT_LEN_768, 32);
    assert_same(in + 96, encapsulates ? encapsulation_key + MLKEM_EK_LEN_768 : x25519_base_out.b,
                32);
    assert_same(in + 128, label, sizeof label);
    *(block *)out = digest;
    combines++;
}

// The host's other paths: the entries of sha3_hw.c and of x25519_adx.c.
#ifdef CH_KECCAK_INSTRUCTIONS
#define HASH_COPIES
#endif
#ifdef __x86_64__
#define HASH_COPIES
int x25519_adx(uint8_t out[X25519_LEN], const uint8_t scalar[X25519_LEN],
               const uint8_t point[X25519_LEN]) {
    return x25519(out, scalar, point);
}
#endif
#ifdef HASH_COPIES
void shake_absorb_hw(shake *s, const uint8_t *in, size_t n) {
    shake_absorb(s, in, n);
}

void shake_squeeze_hw(shake *s, uint8_t *out, size_t n) {
    shake_squeeze(s, out, n);
}

void sha3_256_hw(const uint8_t *in, size_t n, uint8_t out[SHA3_256_LEN]) {
    sha3_256(in, n, out);
}
#endif

static void nothing_ran(void) {
    __CPROVER_assert(absorbs + squeezes + keygens + encapsulations + decapsulations + bases +
                             ladders + combines ==
                         0,
                     "a refused value runs nothing");
}

static void prove_encapsulation_key(int taken) {
    uint8_t out[CH_XWING_ENCAPSULATION_KEY_LEN];
    int rc = ch_xwing_encapsulation_key(cpu, out, decapsulation_key);
    __CPROVER_assert(rc == (taken ? CH_OK : CH_EINVAL), "the value alone decides the answer");
    if (taken) {
        assert_same(out, mlkem_dk.b + DK_EK_AT, MLKEM_EK_LEN_768);
        assert_same(out + MLKEM_EK_LEN_768, x25519_base_out.b, 32);
    }
}

static void assert_secret(int rc, int want_ok) {
    __CPROVER_assert(rc == (want_ok ? CH_OK : CH_EINVAL), "the answer is the draft's");
    __CPROVER_assert(combines == want_ok, "a refusal combines nothing");
    size_t i = any_below(sizeof shared_secret);
    __CPROVER_assert(shared_secret[i] == (want_ok ? digest.b[i] : 0), "the secret, or zeros");
}

static void prove_encapsulate(int taken) {
    int rc = ch_xwing_encapsulate(cpu, ciphertext, shared_secret, encapsulation_key, random_bytes);
    if (!taken) {
        __CPROVER_assert(rc == CH_EINVAL, "the value is refused");
        return;
    }
    int want_ok = !x25519_refuses && !mlkem_refuses;
    assert_secret(rc, want_ok);
    size_t i = any_below(sizeof ciphertext);
    uint8_t want = i < MLKEM_CT_LEN_768 ? mlkem_ct.b[i] : x25519_base_out.b[i - MLKEM_CT_LEN_768];
    __CPROVER_assert(ciphertext[i] == (want_ok ? want : 0), "the two ciphertexts, or zeros");
}

static void prove_decapsulate(int taken) {
    int rc = ch_xwing_decapsulate(cpu, shared_secret, ciphertext, decapsulation_key);
    if (!taken) {
        __CPROVER_assert(rc == CH_EINVAL, "the value is refused");
        return;
    }
    assert_secret(rc, !x25519_refuses);
}

int main(void) {
    // A static starts as zeros, so each takes any bytes here.
    __CPROVER_havoc_object(decapsulation_key);
    __CPROVER_havoc_object(encapsulation_key);
    __CPROVER_havoc_object(ciphertext);
    __CPROVER_havoc_object(random_bytes);
    __CPROVER_havoc_object(shared_secret);
    __CPROVER_havoc_object(expanded);
    __CPROVER_havoc_object(&mlkem_dk);
    __CPROVER_havoc_object(&mlkem_ct);
    __CPROVER_havoc_object(&mlkem_secret);
    __CPROVER_havoc_object(&x25519_base_out);
    __CPROVER_havoc_object(&x25519_secret);
    __CPROVER_havoc_object(&digest);
    cpu = nondet_u32();
    mlkem_refuses = nondet_u8() & 1;
    x25519_refuses = nondet_u8() & 1;
    int taken = cpu_value_ok(cpu);
    uint8_t call = nondet_u8();
    __CPROVER_assume(call < 3);
    encapsulates = call == 1;
    if (call == 0) {
        prove_encapsulation_key(taken);
    } else if (call == 1) {
        prove_encapsulate(taken);
    } else {
        prove_decapsulate(taken);
    }
    if (!taken) {
        nothing_ran();
    }
    return 0;
}
