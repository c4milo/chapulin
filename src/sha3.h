// SHA-3 and SHAKE (FIPS 202). The fixed-length digests are one-shot;
// the SHAKE XOFs absorb then squeeze through a context, because ML-KEM
// squeezes an open-ended stream from one absorbed seed (matrix
// expansion never knows its output length up front).
//
// The KEX=pq build packages this with mlkem.c, which squeezes both its
// matrix expansion and its noise from here. Every other build compiles
// it into test binaries only, the way the unselected PIN algorithm
// stays tested without shipping.
#ifndef CH_SHA3_H
#define CH_SHA3_H

#include <stddef.h>
#include <stdint.h>

#define SHA3_256_LEN 32
#define SHA3_512_LEN 64

// Sponge rates in bytes: 200-byte state minus twice the capacity.
#define SHA3_256_RATE 136
#define SHA3_512_RATE 72
#define SHAKE128_RATE 168
#define SHAKE256_RATE 136

typedef struct {
    uint64_t lane[25];
    size_t rate;     // bytes absorbed or squeezed per permutation
    size_t pos;      // bytes into the current rate block
    int squeezing;   // 0 while absorbing; 1 once the first squeeze ran
    int wipes_below; // 1: a call that ran the permutation wipes the stack below it; 0: none does
} shake;

// The one-shots wipe their internal sponge state before returning, so
// they are safe on secret input as-is. In an object that runs sha3.c's
// keccak_f1600_plain, the one-shots, shake_absorb and shake_squeeze also
// wipe the stack below their bodies before they return (sha3.c,
// docs/decisions.md 219), except on a context that shake128_init_public
// started (docs/decisions.md 236).
void sha3_256(const uint8_t *in, size_t n, uint8_t out[SHA3_256_LEN]);
void sha3_512(const uint8_t *in, size_t n, uint8_t out[SHA3_512_LEN]);

void shake128_init(shake *s);
void shake256_init(shake *s);
// shake128_init for a stream whose input is public: the stream of a matrix entry from the seed
// rho, which ML-KEM's encapsulation key and ML-DSA-87's public key carry in the clear. The stream
// is shake128_init's. It writes 0 to wipes_below, which the other inits set to 1. So in an object
// that wipes the stack below shake_absorb and shake_squeeze, no wipe follows a call on this context
// (docs/decisions.md 236, INV-71). Only mlk_sample_ntt and mld_sample_ntt_cpu call it, which a
// Semgrep rule holds.
void shake128_init_public(shake *s);
// Absorb more message bytes. Never call after shake_squeeze on the same
// context: the sponge has been padded, and later input would land in
// squeezed state. Re-init to start a new message.
void shake_absorb(shake *s, const uint8_t *in, size_t n);
// Squeeze the next n output bytes. The first call pads and closes the
// message; later calls continue the same output stream, so squeezing
// n then m bytes equals the first n+m bytes of one squeeze. Does not
// wipe — callers absorbing secrets wipe the context themselves.
void shake_squeeze(shake *s, uint8_t *out, size_t n);

#if defined(CH_CPU_RUNTIME) && !defined(__cplusplus)
#include "cpu_cfg.h"

#if defined(CH_KECCAK_INSTRUCTIONS) || defined(__x86_64__)
// The seven calls above with the architecture's faster Keccak-f[1600] (sha3_hw.c): on arm64's SHA-3
// instructions (docs/decisions.md 99), and on x86-64 FIPS 202's chi on BMI1's ANDN, with BMI2's
// RORX (docs/decisions.md 217). An arm64 host object that clang compiled (cpu_cfg.h) and every
// x86-64 host object hold them beside sha3.c's, which stay the reference: CBMC proves the portable
// code, and bin/sha3_hw_equiv_test holds these to it. Each has the contract of the call it is named
// for, on the same context type, and the two paths keep the same state in it, so a context may take
// a call from one path and the next from the other.
//
// Requires: what the portable call requires, and a CPU with the instructions the bits name:
// CH_CPU_CONSTANT_TIME_SHA3 on arm64, and CH_CPU_BMI1 and CH_CPU_BMI2_ADX on x86-64, which the
// session's caller states. On a CPU without them the first permutation faults.
void sha3_256_hw(const uint8_t *in, size_t n, uint8_t out[SHA3_256_LEN]);
void sha3_512_hw(const uint8_t *in, size_t n, uint8_t out[SHA3_512_LEN]);
void shake128_init_hw(shake *s);
void shake256_init_hw(shake *s);
void shake128_init_public_hw(shake *s);
void shake_absorb_hw(shake *s, const uint8_t *in, size_t n);
void shake_squeeze_hw(shake *s, uint8_t *out, size_t n);
#endif

// A copy on the instructions (keccak_hw.h) reads the declarations above and none of the
// entries below, as sha512.h's copies do.
#ifndef CH_KECCAK_HW_H
#ifdef CH_KECCAK_INSTRUCTIONS
// Whether a session's Keccak runs on the instructions: where cpu, the session's ch_cfg.cpu,
// holds CH_CPU_CONSTANT_TIME_SHA3, which the caller sets from its own probe and its own
// statement of the instructions' timing.
static inline int sha3_on_instructions(uint32_t cpu) {
    return (cpu & CH_CPU_CONSTANT_TIME_SHA3) != 0;
}

// The four calls above that run the permutation, for one session of a host object: each
// takes the session's ch_cfg.cpu first, under the same contract, and branches once on
// sha3_on_instructions. shake128_init and shake256_init write zeros and take no description
// of the CPU.
static inline void sha3_256_cpu(uint32_t cpu, const uint8_t *in, size_t n,
                                uint8_t out[SHA3_256_LEN]) {
    if (sha3_on_instructions(cpu)) {
        sha3_256_hw(in, n, out);
        return;
    }
    sha3_256(in, n, out);
}

static inline void sha3_512_cpu(uint32_t cpu, const uint8_t *in, size_t n,
                                uint8_t out[SHA3_512_LEN]) {
    if (sha3_on_instructions(cpu)) {
        sha3_512_hw(in, n, out);
        return;
    }
    sha3_512(in, n, out);
}

static inline void shake_absorb_cpu(uint32_t cpu, shake *s, const uint8_t *in, size_t n) {
    if (sha3_on_instructions(cpu)) {
        shake_absorb_hw(s, in, n);
        return;
    }
    shake_absorb(s, in, n);
}

static inline void shake_squeeze_cpu(uint32_t cpu, shake *s, uint8_t *out, size_t n) {
    if (sha3_on_instructions(cpu)) {
        shake_squeeze_hw(s, out, n);
        return;
    }
    shake_squeeze(s, out, n);
}
#elif defined(__x86_64__)
// Whether a session's Keccak runs on sha3_hw.c's x86-64 copy: where cpu, the session's
// ch_cfg.cpu, holds both CH_CPU_BMI1 and CH_CPU_BMI2_ADX, which the caller sets from its own
// probe. The copy's chi is ANDN, a BMI1 instruction, and its rotations RORX, a BMI2 one, so
// either bit alone picks nothing (docs/decisions.md 217).
static inline int sha3_on_instructions(uint32_t cpu) {
    uint32_t both = CH_CPU_BMI1 | CH_CPU_BMI2_ADX;
    return (cpu & both) == both;
}
static inline void sha3_256_cpu(uint32_t cpu, const uint8_t *in, size_t n,
                                uint8_t out[SHA3_256_LEN]) {
    if (sha3_on_instructions(cpu)) {
        sha3_256_hw(in, n, out);
        return;
    }
    sha3_256(in, n, out);
}
static inline void sha3_512_cpu(uint32_t cpu, const uint8_t *in, size_t n,
                                uint8_t out[SHA3_512_LEN]) {
    if (sha3_on_instructions(cpu)) {
        sha3_512_hw(in, n, out);
        return;
    }
    sha3_512(in, n, out);
}
static inline void shake_absorb_cpu(uint32_t cpu, shake *s, const uint8_t *in, size_t n) {
    if (sha3_on_instructions(cpu)) {
        shake_absorb_hw(s, in, n);
        return;
    }
    shake_absorb(s, in, n);
}
static inline void shake_squeeze_cpu(uint32_t cpu, shake *s, uint8_t *out, size_t n) {
    if (sha3_on_instructions(cpu)) {
        shake_squeeze_hw(s, out, n);
        return;
    }
    shake_squeeze(s, out, n);
}
#else
// An object that holds sha3.c alone: one for arm64 that a compiler other than clang built
// (cpu_cfg.h, docs/decisions.md 99). The answer is no for every value, and each entry runs the
// portable call.
static inline int sha3_on_instructions(uint32_t cpu) {
    (void)cpu;
    return 0;
}

static inline void sha3_256_cpu(uint32_t cpu, const uint8_t *in, size_t n,
                                uint8_t out[SHA3_256_LEN]) {
    (void)cpu;
    sha3_256(in, n, out);
}

static inline void sha3_512_cpu(uint32_t cpu, const uint8_t *in, size_t n,
                                uint8_t out[SHA3_512_LEN]) {
    (void)cpu;
    sha3_512(in, n, out);
}

static inline void shake_absorb_cpu(uint32_t cpu, shake *s, const uint8_t *in, size_t n) {
    (void)cpu;
    shake_absorb(s, in, n);
}

static inline void shake_squeeze_cpu(uint32_t cpu, shake *s, uint8_t *out, size_t n) {
    (void)cpu;
    shake_squeeze(s, out, n);
}
#endif
#endif
#endif

// The four calls as a source compiled into both objects makes them for a session, with its
// ch_cfg.cpu first, in sha256.h's form. A host object passes the value to the entry above. A
// device object holds one Keccak, so it calls the portable call and never evaluates cpu, and the
// object's compiled code is the call it made before these names existed (docs/decisions.md 339).
#if defined(CH_CPU_RUNTIME) && !defined(__cplusplus)
#define SHA3_256_CPU(cpu, ...) sha3_256_cpu((cpu), __VA_ARGS__)
#define SHA3_512_CPU(cpu, ...) sha3_512_cpu((cpu), __VA_ARGS__)
#define SHAKE_ABSORB_CPU(cpu, ...) shake_absorb_cpu((cpu), __VA_ARGS__)
#define SHAKE_SQUEEZE_CPU(cpu, ...) shake_squeeze_cpu((cpu), __VA_ARGS__)
#else
#define SHA3_256_CPU(cpu, ...) sha3_256(__VA_ARGS__)
#define SHA3_512_CPU(cpu, ...) sha3_512(__VA_ARGS__)
#define SHAKE_ABSORB_CPU(cpu, ...) shake_absorb(__VA_ARGS__)
#define SHAKE_SQUEEZE_CPU(cpu, ...) shake_squeeze(__VA_ARGS__)
#endif

#endif
