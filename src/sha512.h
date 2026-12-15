// SHA-512, SHA-384 and SHA-512/256 (FIPS 180-4). Streaming, the shape
// sha256.h has: a certificate's TBSCertificate is hashed as the reader
// walks it, never buffered whole. One context type serves the three
// hashes, because SHA-384 and SHA-512/256 are SHA-512 run from their own
// initial values with the first 48 or 32 bytes of the result kept (FIPS
// 180-4 §5.3.4, §5.3.6, §6.5 and §6.7). sha512_update absorbs for any of
// them; only init and final know which hash is running.
//
// Two builds package this file. A TRUST=webpki object hashes public
// bytes with it: a certificate's TBS bytes for the ecdsa-with-SHA384
// and sha384WithRSAEncryption signatures a public chain carries, and
// the CertificateVerify signed content. A SUITE=aesgcm object runs
// TLS_AES_256_GCM_SHA384's key schedule on it, through hkdf.c's
// hmac_sha384 and the handshake transcript, so there it hashes secrets:
// HMAC keys and the PSK. That is why sha512.c and sha512_compress.c sit
// in the Makefile's WIDEMUL_CEILING and BRANCH_SRCS, where a compiler
// that puts a branch on a word shows as a count that grew. Every other
// build compiles SHA-256 alone.
//
// The six calls below that hash have two bodies in sha512.c. A device
// object compiles the one that moves a byte at a time over
// sha512_compress.c, the reference CBMC proves. A host object
// (-DCH_CPU_RUNTIME, cpu_cfg.h) compiles the other, over
// sha512_compress_blocks.c, in every session and for the calls that take
// no ch_cfg.cpu (docs/decisions.md 127). Both wipe the stack the
// compression function used: a host object after each compression, and a
// device object below each of the six calls before it returns
// (docs/decisions.md 270). In both, sha512_of and sha384_of wipe the
// context they hash in.
#ifndef CH_SHA512_H
#define CH_SHA512_H

#include <stddef.h>
#include <stdint.h>

#include "public_sizes.h"

#define SHA512_LEN 64
#define SHA512_256_LEN 32
#define SHA512_BLOCK 128

typedef struct {
    uint64_t h[8];
    uint64_t total_bytes; // total message bytes absorbed
    uint8_t block[SHA512_BLOCK];
    size_t fill; // bytes pending in block
} sha512;

void sha512_init(sha512 *s);
void sha384_init(sha512 *s);
// SHA-512/256 (FIPS 180-4 §5.3.6 and §6.7): SHA-512 run from its own
// initial value. Only hash.h's calls take it (docs/decisions.md 278).
void sha512_256_init(sha512 *s);
// Absorbs the n bytes at in, for either hash. With n == 0 it reads
// nothing at in, which may then be NULL, and leaves s as it was.
void sha512_update(sha512 *s, const uint8_t *in, size_t n);
// Finalizes into out. s is spent; re-init to reuse. Does not wipe, the
// way sha256_final does not: a caller that hashed a secret wipes the
// context itself, as hmac_sha384 does.
void sha512_final(sha512 *s, uint8_t out[SHA512_LEN]);
// The SHA-384 digest: the same finalization, keeping the first 48 of
// the 64 result bytes (FIPS 180-4 §6.5 step 3). Only meaningful after
// sha384_init.
void sha384_final(sha512 *s, uint8_t out[SHA384_LEN]);
// The SHA-512/256 digest: the same finalization, keeping the first 32 of
// the 64 result bytes (FIPS 180-4 §6.7). Only meaningful after
// sha512_256_init.
void sha512_256_final(sha512 *s, uint8_t out[SHA512_256_LEN]);

void sha512_of(const uint8_t *in, size_t n, uint8_t out[SHA512_LEN]);
void sha384_of(const uint8_t *in, size_t n, uint8_t out[SHA384_LEN]);

#if defined(CH_CPU_RUNTIME) && !defined(__cplusplus)
#include "cpu_cfg.h"

// The six calls above that hash, on the compression function a session's ch_cfg.cpu names
// (sha512_hw.c). A host object that holds sha512.c holds them beside its calls, which there run
// sha512_compress_blocks.c (docs/decisions.md 334). On arm64 they run the SHA-512 instructions
// (docs/decisions.md 93). On x86-64, which has no such instructions, they run sha512_avx2.c's
// kernel, the message schedule in AVX2 registers (docs/decisions.md 128): there _hw names that
// kernel and no hash instruction. A device object's sha512.c and sha512_compress.c stay the
// reference: CBMC proves that code, and bin/sha2_equiv_test holds these and a host object's
// sha512.c to it. Each has the contract of the call it is named for, on the same context type.
// sha512_init, sha384_init and sha512_256_init start a context for either path, and the two paths
// keep the same state in it, so a context may take an update from one and its final from the other.
// sha512_of_hw and sha384_of_hw also wipe the context they hash in.
//
// Requires: what the portable call requires, and a CPU with what the bit names that
// sha512_on_instructions reads: on arm64 the instructions of CH_CPU_CONSTANT_TIME_SHA512, and
// on x86-64 AVX2, CH_CPU_AVX2. The session's caller states either. On a CPU without them the
// first such instruction faults.
void sha512_update_hw(sha512 *s, const uint8_t *in, size_t n);
void sha512_final_hw(sha512 *s, uint8_t out[SHA512_LEN]);
void sha384_final_hw(sha512 *s, uint8_t out[SHA384_LEN]);
void sha512_256_final_hw(sha512 *s, uint8_t out[SHA512_256_LEN]);
void sha512_of_hw(const uint8_t *in, size_t n, uint8_t out[SHA512_LEN]);
void sha384_of_hw(const uint8_t *in, size_t n, uint8_t out[SHA384_LEN]);

// A copy on the instructions (hash_hw.h) reads the declarations above and none of the entries
// below, as in sha256.h.
#ifndef CH_HASH_HW_H
// Whether a session's SHA-512 and SHA-384 run sha512_hw.c's calls, for cpu, the session's
// ch_cfg.cpu. On arm64 they do where it holds CH_CPU_CONSTANT_TIME_SHA512, which the caller
// sets from its own probe and its own statement of the instructions' timing. On x86-64 they do
// where it holds CH_CPU_AVX2, which states that the CPU has AVX2 and no timing: the kernel's
// instructions are adds, rotates, shifts, logic and byte shuffles by constant masks.
static inline int sha512_on_instructions(uint32_t cpu) {
#ifdef __aarch64__
    return (cpu & CH_CPU_CONSTANT_TIME_SHA512) != 0;
#else
    return (cpu & CH_CPU_AVX2) != 0;
#endif
}

// The six calls above that hash, for one session of a host object: each takes the session's
// ch_cfg.cpu first, under the same contract, and branches once on sha512_on_instructions, as
// sha256.h's entries do. A session without the bit runs sha512.c's calls, which in a host
// object compress on sha512_compress_blocks.c. sha512_init, sha384_init and sha512_256_init
// take no description of the CPU.
static inline void sha512_update_cpu(uint32_t cpu, sha512 *s, const uint8_t *in, size_t n) {
    if (sha512_on_instructions(cpu)) {
        sha512_update_hw(s, in, n);
        return;
    }
    sha512_update(s, in, n);
}

static inline void sha512_final_cpu(uint32_t cpu, sha512 *s, uint8_t out[SHA512_LEN]) {
    if (sha512_on_instructions(cpu)) {
        sha512_final_hw(s, out);
        return;
    }
    sha512_final(s, out);
}

static inline void sha384_final_cpu(uint32_t cpu, sha512 *s, uint8_t out[SHA384_LEN]) {
    if (sha512_on_instructions(cpu)) {
        sha384_final_hw(s, out);
        return;
    }
    sha384_final(s, out);
}

static inline void sha512_256_final_cpu(uint32_t cpu, sha512 *s, uint8_t out[SHA512_256_LEN]) {
    if (sha512_on_instructions(cpu)) {
        sha512_256_final_hw(s, out);
        return;
    }
    sha512_256_final(s, out);
}

static inline void sha512_of_cpu(uint32_t cpu, const uint8_t *in, size_t n,
                                 uint8_t out[SHA512_LEN]) {
    if (sha512_on_instructions(cpu)) {
        sha512_of_hw(in, n, out);
        return;
    }
    sha512_of(in, n, out);
}

static inline void sha384_of_cpu(uint32_t cpu, const uint8_t *in, size_t n,
                                 uint8_t out[SHA384_LEN]) {
    if (sha512_on_instructions(cpu)) {
        sha384_of_hw(in, n, out);
        return;
    }
    sha384_of(in, n, out);
}
#endif
#endif

// The six calls as a source compiled into both objects makes them for a session, with its
// ch_cfg.cpu first, as sha256.h's three are made. A host object passes the value to the entry
// above. A device object holds one SHA-512, so it calls the portable call and never evaluates
// cpu (docs/decisions.md 334).
#ifdef CH_CPU_RUNTIME
#define SHA512_UPDATE_CPU(cpu, ...) sha512_update_cpu((cpu), __VA_ARGS__)
#define SHA512_FINAL_CPU(cpu, ...) sha512_final_cpu((cpu), __VA_ARGS__)
#define SHA384_FINAL_CPU(cpu, ...) sha384_final_cpu((cpu), __VA_ARGS__)
#define SHA512_256_FINAL_CPU(cpu, ...) sha512_256_final_cpu((cpu), __VA_ARGS__)
#define SHA512_OF_CPU(cpu, ...) sha512_of_cpu((cpu), __VA_ARGS__)
#define SHA384_OF_CPU(cpu, ...) sha384_of_cpu((cpu), __VA_ARGS__)
#else
#define SHA512_UPDATE_CPU(cpu, ...) sha512_update(__VA_ARGS__)
#define SHA512_FINAL_CPU(cpu, ...) sha512_final(__VA_ARGS__)
#define SHA384_FINAL_CPU(cpu, ...) sha384_final(__VA_ARGS__)
#define SHA512_256_FINAL_CPU(cpu, ...) sha512_256_final(__VA_ARGS__)
#define SHA512_OF_CPU(cpu, ...) sha512_of(__VA_ARGS__)
#define SHA384_OF_CPU(cpu, ...) sha384_of(__VA_ARGS__)
#endif

#endif
