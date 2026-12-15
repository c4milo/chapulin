// Proves: ch_dnssec_hash_init, ch_dnssec_digest_init, ch_dnssec_hash_update
// and ch_dnssec_hash_final (dnssec.c) are memory safe and free of UB over
// any cpu value, any algorithm byte or digest type, any earlier contents of
// the caller's storage, and any key, signature and input of up to the
// harness's bounds. And that they keep what dnssec.h states:
// - ch_dnssec_hash_init answers CH_OK exactly for a cpu value cpu_value_ok
//   takes with algorithm 8, 10, 13 or 14, or with algorithm 15, a 32-byte
//   key and a 64-byte signature, and CH_EINVAL for anything else;
// - ch_dnssec_digest_init answers CH_OK exactly for such a cpu value with
//   digest type 1, 2 or 4, and CH_EINVAL for anything else;
// - a refused init runs no update and no final, and leaves a state that
//   holds no cpu value cpu_value_ok takes, so the assertion of the update
//   and of the final refuses it;
// - a hash runs each update and its final on the path that the cpu value
//   its init took names, through the entries of sha256.h and sha512.h,
//   algorithm 15's two updates at init among them, and calls no function
//   of another hash. SHA-1 has one path;
// - the final writes the digest of the hash, returns its length, and
//   leaves the caller's whole state zero.
//
// Every hash call below dnssec.c is a stub in this file. Each asserts its
// contract, records its hash and the path the caller took, and answers an
// unconstrained state and output. The sha1, sha256 and sha512 harnesses
// prove the portable calls, and bin/sha2_equiv_test holds the copies on
// the instructions to them. The four verifiers are stubs that fail: no
// hash call runs one, and the dnssec harness proves ch_dnssec_verify. ct.c
// and buf.c are real, and ct_wipe is proof/ct_wipe_stub.c's loop.
//
// Bounds. KEY_MAX is 33 bytes and SIG_MAX 65, one more than algorithm 15
// takes. An input holds INPUT_MAX bytes. The state is CH_DNSSEC_HASH_SIZE
// bytes, which the fill and the wipe loops count to.
#include "harness.h"

#include "cpu.h"
#include "dnssec.h"
#include "dnssec_hash.h"
#include "sha1.h"
#include "sha256.h"
#include "sha512.h"

#define KEY_MAX 33
#define SIG_MAX 65
#define INPUT_MAX 4

// The hashes of dnssec.c, as indices of the counts below.
enum { RUNS_SHA1, RUNS_SHA256, RUNS_SHA512, RUNS_COUNT };

// The inits, the updates and the finals of each hash.
static int inits[RUNS_COUNT];
static int updates[RUNS_COUNT];
static int finals[RUNS_COUNT];

// The length of the digest the one final wrote.
static size_t final_len;

// The path every update and final took: 1 when all took the instructions,
// 0 when all took the portable code, 2 when the calls differed, and -1
// before any call. SHA-1's calls record nothing, because SHA-1 has one
// path.
static int stream_path = -1;

static void took(int on_instructions) {
    if (stream_path == -1) {
        stream_path = on_instructions;
    } else if (stream_path != on_instructions) {
        stream_path = 2;
    }
}

static void readable(const uint8_t *in, size_t n) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(in, n), "a hash reads a readable input");
}

static void written(void *out, size_t n) {
    __CPROVER_assert(__CPROVER_w_ok(out, n), "a hash writes a writable output");
    fill_nondet((uint8_t *)out, n);
}

static void updated(int hash, void *s, size_t s_len, const uint8_t *in, size_t n) {
    readable(in, n);
    written(s, s_len);
    updates[hash]++;
}

static void ended(int hash, void *s, size_t s_len, uint8_t *out, size_t n) {
    written(s, s_len);
    written(out, n);
    finals[hash]++;
    final_len = n;
}

void sha1_init(sha1 *s) {
    written(s, sizeof *s);
    inits[RUNS_SHA1]++;
}
void sha1_update(sha1 *s, const uint8_t *in, size_t n) {
    updated(RUNS_SHA1, s, sizeof *s, in, n);
}
void sha1_final(sha1 *s, uint8_t out[SHA1_LEN]) {
    ended(RUNS_SHA1, s, sizeof *s, out, SHA1_LEN);
}

void sha256_init(sha256 *s) {
    written(s, sizeof *s);
    inits[RUNS_SHA256]++;
}
void sha256_update(sha256 *s, const uint8_t *in, size_t n) {
    updated(RUNS_SHA256, s, sizeof *s, in, n);
    took(0);
}
void sha256_update_hw(sha256 *s, const uint8_t *in, size_t n) {
    updated(RUNS_SHA256, s, sizeof *s, in, n);
    took(1);
}
void sha256_final(sha256 *s, uint8_t out[SHA256_LEN]) {
    ended(RUNS_SHA256, s, sizeof *s, out, SHA256_LEN);
    took(0);
}
void sha256_final_hw(sha256 *s, uint8_t out[SHA256_LEN]) {
    ended(RUNS_SHA256, s, sizeof *s, out, SHA256_LEN);
    took(1);
}

void sha384_init(sha512 *s) {
    written(s, sizeof *s);
    inits[RUNS_SHA512]++;
}
void sha512_init(sha512 *s) {
    written(s, sizeof *s);
    inits[RUNS_SHA512]++;
}
void sha512_update(sha512 *s, const uint8_t *in, size_t n) {
    updated(RUNS_SHA512, s, sizeof *s, in, n);
    took(0);
}
void sha512_update_hw(sha512 *s, const uint8_t *in, size_t n) {
    updated(RUNS_SHA512, s, sizeof *s, in, n);
    took(1);
}
void sha384_final(sha512 *s, uint8_t out[SHA384_LEN]) {
    ended(RUNS_SHA512, s, sizeof *s, out, SHA384_LEN);
    took(0);
}
void sha384_final_hw(sha512 *s, uint8_t out[SHA384_LEN]) {
    ended(RUNS_SHA512, s, sizeof *s, out, SHA384_LEN);
    took(1);
}
void sha512_final(sha512 *s, uint8_t out[SHA512_LEN]) {
    ended(RUNS_SHA512, s, sizeof *s, out, SHA512_LEN);
    took(0);
}
void sha512_final_hw(sha512 *s, uint8_t out[SHA512_LEN]) {
    ended(RUNS_SHA512, s, sizeof *s, out, SHA512_LEN);
    took(1);
}

// The four verifiers dnssec.c names. No hash call runs one.
int rsa_pkcs1_verify_exponent(uint32_t cpu, const uint8_t *n, size_t n_len, uint64_t e,
                              const uint8_t *digest, size_t digest_len, const uint8_t *sig,
                              size_t sig_len) {
    (void)cpu;
    (void)n;
    (void)n_len;
    (void)e;
    (void)digest;
    (void)digest_len;
    (void)sig;
    (void)sig_len;
    __CPROVER_assert(0, "a hash call runs no verifier");
    return 0;
}
int p256_ecdsa_verify_raw(uint32_t cpu, const uint8_t pub[64], const uint8_t msg_hash[32],
                          const uint8_t sig[64]) {
    (void)cpu;
    (void)pub;
    (void)msg_hash;
    (void)sig;
    __CPROVER_assert(0, "a hash call runs no verifier");
    return 0;
}
int p384_ecdsa_verify_raw(const uint8_t pub[96], const uint8_t msg_hash[48],
                          const uint8_t sig[96]) {
    (void)pub;
    (void)msg_hash;
    (void)sig;
    __CPROVER_assert(0, "a hash call runs no verifier");
    return 0;
}
int ed25519_verify_hram(const uint8_t key[32], const uint8_t hram[64], const uint8_t sig[64]) {
    (void)key;
    (void)hram;
    (void)sig;
    __CPROVER_assert(0, "a hash call runs no verifier");
    return 0;
}

// The digest length dnssec.h states for an algorithm, and 0 for one the
// hash calls do not take.
static size_t algorithm_digest_len(uint8_t algorithm) {
    switch (algorithm) {
    case CH_DNSSEC_ALG_RSASHA256:
    case CH_DNSSEC_ALG_ECDSAP256SHA256:
        return 32;
    case CH_DNSSEC_ALG_ECDSAP384SHA384:
        return 48;
    case CH_DNSSEC_ALG_RSASHA512:
    case CH_DNSSEC_ALG_ED25519:
        return 64;
    default:
        return 0;
    }
}

// The same for a digest type.
static size_t digest_type_len(uint8_t digest_type) {
    switch (digest_type) {
    case CH_DNSSEC_DIGEST_SHA1:
        return 20;
    case CH_DNSSEC_DIGEST_SHA256:
        return 32;
    case CH_DNSSEC_DIGEST_SHA384:
        return 48;
    default:
        return 0;
    }
}

// The hash that writes a digest of len bytes.
static int hash_of_len(size_t len) {
    return len == 20 ? RUNS_SHA1 : len == 32 ? RUNS_SHA256 : RUNS_SHA512;
}

static int all_zero(const void *p, size_t n) {
    const uint8_t *bytes = p;
    int zero = 1;
    for (size_t i = 0; i < n; i++) {
        if (bytes[i] != 0) {
            zero = 0;
        }
    }
    return zero;
}

static int total(const int counts[RUNS_COUNT]) {
    return counts[RUNS_SHA1] + counts[RUNS_SHA256] + counts[RUNS_SHA512];
}

int main(void) {
    ch_dnssec_hash h;
    uint8_t key[KEY_MAX];
    uint8_t sig[SIG_MAX];
    uint8_t input[INPUT_MAX];
    uint8_t digest[CH_DNSSEC_DIGEST_MAX];
    fill_nondet(h.opaque, sizeof h.opaque);
    fill_nondet(key, sizeof key);
    fill_nondet(sig, sizeof sig);
    fill_nondet(input, sizeof input);
    size_t key_len = nondet_size_t();
    size_t sig_len = nondet_size_t();
    size_t input_len = nondet_size_t();
    __CPROVER_assume(key_len <= KEY_MAX && sig_len <= SIG_MAX && input_len <= INPUT_MAX);
    uint32_t cpu = nondet_u32();
    uint8_t selector = nondet_u8();
    int plain = nondet_u8() & 1;

    int rc = 0;
    size_t want_len = 0;
    int prefix_updates = 0;
    if (plain) {
        rc = ch_dnssec_digest_init(&h, cpu, selector);
        want_len = digest_type_len(selector);
    } else {
        rc = ch_dnssec_hash_init(&h, cpu, selector, key, key_len, sig, sig_len);
        want_len = algorithm_digest_len(selector);
        if (selector == CH_DNSSEC_ALG_ED25519) {
            prefix_updates = 2;
            if (key_len != 32 || sig_len != 64) {
                want_len = 0;
            }
        }
    }
    int taken = cpu_value_ok(cpu) && want_len != 0;
    __CPROVER_assert(rc == (taken ? CH_OK : CH_EINVAL),
                     "CH_OK exactly for a cpu value, a hash and lengths dnssec.h takes");
    if (rc != CH_OK) {
        __CPROVER_assert(total(updates) == 0 && total(finals) == 0,
                         "a refused init hashes nothing");
        __CPROVER_assert(!cpu_value_ok(dnssec_hash_priv(&h)->cpu),
                         "a refused init leaves no cpu value the calls take");
        return 0;
    }
    int hash = hash_of_len(want_len);
    __CPROVER_assert(total(inits) == 1 && inits[hash] == 1, "the init starts its hash alone");
    __CPROVER_assert(total(updates) == prefix_updates && updates[hash] == prefix_updates,
                     "algorithm 15 alone hashes at init: R, then the key");

    ch_dnssec_hash_update(&h, input, input_len);
    size_t n = ch_dnssec_hash_final(&h, digest);

    __CPROVER_assert(n == want_len && final_len == want_len,
                     "the final writes the digest of the hash and returns its length");
    __CPROVER_assert(total(updates) == prefix_updates + 1 && updates[hash] == prefix_updates + 1 &&
                         total(finals) == 1 && finals[hash] == 1,
                     "each call runs the hash its init started");
    if (hash == RUNS_SHA1) {
        __CPROVER_assert(stream_path == -1, "SHA-1 has one path");
    } else if (hash == RUNS_SHA256) {
        __CPROVER_assert(stream_path == sha256_on_instructions(cpu),
                         "SHA-256 runs on the path its init's cpu value names");
    } else {
        __CPROVER_assert(stream_path == sha512_on_instructions(cpu),
                         "SHA-384 and SHA-512 run on the path their init's cpu value names");
    }
    __CPROVER_assert(all_zero(h.opaque, sizeof h.opaque), "the final wipes the whole state");
    return 0;
}
