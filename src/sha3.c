#include "sha3.h"

#include <string.h>

#include "ct.h"
#include "keccak_round_constants.h"

// Keccak is constant time by construction: fixed rotations, XORs, and AND-NOT, with no
// secret-dependent branches or memory indices. Keep it that way. Lengths and positions are public;
// only the lane contents carry secrets.

// sha3_hw.c compiles this file once more for an arm64 host object that clang compiles, under
// second names and with Keccak-f[1600] on the SHA-3 instructions (docs/decisions.md 99). That
// copy defines CH_SHA3_HW_COPY and supplies the two functions the sponge calls for the
// permutation, keccak_f1600 and absorb_whole_blocks, so the text between each #ifndef below and
// its #endif is this file's alone. For an x86-64 host object sha3_hw.c compiles this file once
// more under the same second names and under target("bmi,bmi2"). That copy defines
// CH_SHA3_BMI_COPY, and the whole text below is its own, with SHA3_FORM's choice.
#ifndef CH_SHA3_HW_COPY

// r is 1 to 63 at every call below.
static uint64_t rotate_left(uint64_t x, unsigned r) {
    return (x << r) | (x >> (64 - r));
}

// One round of Keccak-f[1600] (FIPS 202 §3.2), written out lane by lane. The standard's five steps
// are loops over a lane's column x and row y, with lane (x, y) at index x + 5y. Written out:
//
//   theta (§3.2.1): c0..c4 are the five column parities, and d0..d4 what theta XORs into every
//     lane of a column: d[x] = c[x - 1] ^ rotate_left(c[x + 1], 1), the indices modulo 5. The 25
//     lines after them XOR each lane's d into it, in place.
//   rho and pi (§3.2.2, §3.2.3): rho rotates lane (x, y) by a fixed offset and pi moves it to
//     (y, 2x + 3y). The 25 lines that set b0..b24 are that rule solved for the source: b[X + 5Y]
//     is lane (x, X), for x = (X + 3Y) mod 5, rotated by that lane's offset. Lane (0, 0) has
//     offset 0, so b0 has no rotation.
//   chi (§3.2.4): a[x + 5y] = b[x + 5y] ^ (~b[x + 1 + 5y] & b[x + 2 + 5y]),
//     with x + 1 and x + 2 modulo 5. It is the one nonlinear step.
//   iota (§3.2.5): the round constant into lane 0.
//
// Every lane is read into a b before chi writes any lane, so the round works in place on one
// array.
//
// Why written out. The loops need a table of offsets, a rotation by a variable count and five
// `% 5`, and a compiler that does not unroll them, which gcc at -O2 does not, runs them at several
// times the cost (docs/decisions.md 98). proof/sha3_reference.h holds the standard's loops, and
// proof/sha3_round_harness.c proves this round equal to them for every state and round constant.
//
// Why theta is its own 25 lines. Each rotation below takes a lane, never an expression such as
// a[6] ^ d1. CBMC kept a value computed in a call's argument in every formula, so with the XOR
// inside the call the sha3 harness carried every bit of every permutation: 21 million clauses
// where it now carries 11 (docs/proofs.md). A compiler removes the 25 stores: chi overwrites each
// lane before anything else reads it.
static void keccak_round(uint64_t a[25], uint64_t round_constant) {
    uint64_t c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
    uint64_t c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
    uint64_t c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
    uint64_t c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
    uint64_t c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
    uint64_t d0 = c4 ^ rotate_left(c1, 1);
    uint64_t d1 = c0 ^ rotate_left(c2, 1);
    uint64_t d2 = c1 ^ rotate_left(c3, 1);
    uint64_t d3 = c2 ^ rotate_left(c4, 1);
    uint64_t d4 = c3 ^ rotate_left(c0, 1);

    a[0] ^= d0;
    a[5] ^= d0;
    a[10] ^= d0;
    a[15] ^= d0;
    a[20] ^= d0;
    a[1] ^= d1;
    a[6] ^= d1;
    a[11] ^= d1;
    a[16] ^= d1;
    a[21] ^= d1;
    a[2] ^= d2;
    a[7] ^= d2;
    a[12] ^= d2;
    a[17] ^= d2;
    a[22] ^= d2;
    a[3] ^= d3;
    a[8] ^= d3;
    a[13] ^= d3;
    a[18] ^= d3;
    a[23] ^= d3;
    a[4] ^= d4;
    a[9] ^= d4;
    a[14] ^= d4;
    a[19] ^= d4;
    a[24] ^= d4;

    uint64_t b0 = a[0];
    uint64_t b1 = rotate_left(a[6], 44);
    uint64_t b2 = rotate_left(a[12], 43);
    uint64_t b3 = rotate_left(a[18], 21);
    uint64_t b4 = rotate_left(a[24], 14);

    uint64_t b5 = rotate_left(a[3], 28);
    uint64_t b6 = rotate_left(a[9], 20);
    uint64_t b7 = rotate_left(a[10], 3);
    uint64_t b8 = rotate_left(a[16], 45);
    uint64_t b9 = rotate_left(a[22], 61);

    uint64_t b10 = rotate_left(a[1], 1);
    uint64_t b11 = rotate_left(a[7], 6);
    uint64_t b12 = rotate_left(a[13], 25);
    uint64_t b13 = rotate_left(a[19], 8);
    uint64_t b14 = rotate_left(a[20], 18);

    uint64_t b15 = rotate_left(a[4], 27);
    uint64_t b16 = rotate_left(a[5], 36);
    uint64_t b17 = rotate_left(a[11], 10);
    uint64_t b18 = rotate_left(a[17], 15);
    uint64_t b19 = rotate_left(a[23], 56);

    uint64_t b20 = rotate_left(a[2], 62);
    uint64_t b21 = rotate_left(a[8], 55);
    uint64_t b22 = rotate_left(a[14], 39);
    uint64_t b23 = rotate_left(a[15], 41);
    uint64_t b24 = rotate_left(a[21], 2);

    a[0] = b0 ^ (~b1 & b2);
    a[1] = b1 ^ (~b2 & b3);
    a[2] = b2 ^ (~b3 & b4);
    a[3] = b3 ^ (~b4 & b0);
    a[4] = b4 ^ (~b0 & b1);
    a[5] = b5 ^ (~b6 & b7);
    a[6] = b6 ^ (~b7 & b8);
    a[7] = b7 ^ (~b8 & b9);
    a[8] = b8 ^ (~b9 & b5);
    a[9] = b9 ^ (~b5 & b6);
    a[10] = b10 ^ (~b11 & b12);
    a[11] = b11 ^ (~b12 & b13);
    a[12] = b12 ^ (~b13 & b14);
    a[13] = b13 ^ (~b14 & b10);
    a[14] = b14 ^ (~b10 & b11);
    a[15] = b15 ^ (~b16 & b17);
    a[16] = b16 ^ (~b17 & b18);
    a[17] = b17 ^ (~b18 & b19);
    a[18] = b18 ^ (~b19 & b15);
    a[19] = b19 ^ (~b15 & b16);
    a[20] = b20 ^ (~b21 & b22);
    a[21] = b21 ^ (~b22 & b23);
    a[22] = b22 ^ (~b23 & b24);
    a[23] = b23 ^ (~b24 & b20);
    a[24] = b24 ^ (~b20 & b21);

    a[0] ^= round_constant;
}

static void keccak_f1600_plain(uint64_t a[25]) {
    for (int round = 0; round < 24; round++) {
        keccak_round(a, RC[round]);
    }
}

#include "sha3_andn.h"
#include "sha3_deferred.h"
#include "sha3_inverted_lanes.h"

// Four forms of one permutation (docs/decisions.md 195, 216, 217, 241 and 323). sha3_hw.c's
// x86-64 copy defines CH_SHA3_BMI_COPY and runs sha3_andn.h's form, whose chi is FIPS 202's on
// ANDN. An x86-64 host object runs sha3_inverted_lanes.h's form: an x86-64 CPU without BMI1 has
// no AND-NOT. An arm64 host object that gcc compiled runs sha3_deferred.h's form. Every other
// object runs keccak_f1600_plain, the reference. All four compile in every object, so
// bin/sha3_equiv_test and the sha3_round harness hold them on every machine.
#define SHA3_FORM_PLAIN 0
#define SHA3_FORM_INVERTED_LANES 1
#define SHA3_FORM_ANDN 2
#define SHA3_FORM_DEFERRED 3
#ifdef CH_SHA3_BMI_COPY
#define SHA3_FORM SHA3_FORM_ANDN
#elif defined(CH_CPU_RUNTIME) && defined(__x86_64__)
#define SHA3_FORM SHA3_FORM_INVERTED_LANES
#elif defined(CH_CPU_RUNTIME) && defined(__aarch64__) && !defined(__clang__)
#define SHA3_FORM SHA3_FORM_DEFERRED
#else
#define SHA3_FORM SHA3_FORM_PLAIN
#endif

static void keccak_f1600(uint64_t a[25]) {
    if (SHA3_FORM == SHA3_FORM_ANDN) {
        keccak_f1600_andn(a);
    } else if (SHA3_FORM == SHA3_FORM_INVERTED_LANES) {
        keccak_f1600_inverted(a);
    } else if (SHA3_FORM == SHA3_FORM_DEFERRED) {
        keccak_f1600_deferred(a);
    } else {
        keccak_f1600_plain(a);
    }
}

#endif // CH_SHA3_HW_COPY

// The wipe of the stack below the four entries that run the permutation (docs/decisions.md
// 219). keccak_f1600_plain computes the round in place, and the round holds more values than a
// core has registers. So each compiler writes lanes and theta's values to stack slots of its
// own, which no ct_wipe can name. bin/sha3_equiv_test found up to 40 such words after one call,
// under gcc and clang, for arm64, x86-64, mips32r2, rv32 and Cortex-M3, and sha3_deferred.h's
// form keeps its lanes in the same way (docs/decisions.md 241 and 323). The state comes from the
// input, which is a secret seed under ML-KEM and ML-DSA-87.
//
// So in an object that runs either, each entry calls a body that is never inlined. When the body
// ran the permutation, the entry then calls wipe_frame through wipe_frame_call, in sha512.c's
// form. The frames of the body and of every call it made lay right under the entry's frame.
// wipe_frame's array lies in the same place, and the call writes zero over it. SHA3_BELOW_LEN has
// to cover the deepest of those frames under every compiler: bin/sha3_equiv_test measures it and
// requires it inside the length, and lint-stack holds every frame of this file under the length
// and 512 bytes more.
//
// A body that ran no permutation only moved bytes between the caller's buffer and the context,
// and the search finds nothing it left (test/sha3_residue.h). So no wipe follows it. ML-KEM's
// sampler squeezes 24 bytes a call, and a permutation runs in one call of seven.
//
// No wipe follows a call on a context that shake128_init_public started either (docs/decisions.md
// 236, INV-71). Its input is the seed rho of a matrix entry and two indices, which the public key
// carries in the clear, so what the body left in the stack is public. On the Cortex-M3, ML-KEM-768
// key generation runs 2% fewer instructions for it.
//
// The x86-64 forms and the SHA-3 instructions keep their values in registers and in the states
// they name (docs/decisions.md 99, 216, 217 and 218), so their objects run no wipe below. What no
// wipe clears: a register, which holds what the last instruction left in it until another writes
// it.
#ifdef CH_SHA3_HW_COPY
#define SHA3_WIPES_BELOW 0
#elif SHA3_FORM == SHA3_FORM_PLAIN || SHA3_FORM == SHA3_FORM_DEFERRED
#define SHA3_WIPES_BELOW 1
#else
#define SHA3_WIPES_BELOW 0
#endif

#if SHA3_WIPES_BELOW

// The bytes of stack wipe_frame writes zero over. The deepest body, keccak under sha3_256 or
// sha3_512, wrote 764 bytes below its caller under gcc 13.3 for mips32r2 at -O2, and 788 with
// UBSan, as the nightly's cross-check builds it.
#define SHA3_BELOW_LEN 1024

// The attribute of a body of an entry: never inlined, so that its frame lies under the entry's
// frame. sha3_256 and sha3_512 then hold the word of their own frame (ct.h).
#define SHA3_BODY_ATTRIBUTE noinline
#define SHA3_ENTRY_FRAME_WORD() ENTRY_FRAME_WORD()

// The frame of this function is the array. ct_wipe is compiled apart from it and takes the
// array's address, so the compiler keeps the array in memory and cannot delete the call.
static void wipe_frame(void) {
    uint8_t below[SHA3_BELOW_LEN];
    ct_wipe(below, sizeof below);
}

// The entries call wipe_frame through this pointer, which is a volatile object (docs/decisions.md
// 91). So the compiler cannot tell which function the call runs and cannot compile it into the
// entry, where the array would join the entry's frame and lie above the frames it must wipe.
static void (*const volatile wipe_frame_call)(void) = wipe_frame;

// The wipe after a body, where permuted says the body ran the permutation. It is always inlined,
// so the call through wipe_frame_call is the entry's own and wipe_frame's frame lies right under
// the entry's frame. permuted comes from the lengths and the position alone, which are public.
static inline __attribute__((always_inline)) void wipe_below_after(int permuted) {
    if (permuted) {
        wipe_frame_call();
    }
}

#else

// Where no wipe follows, a body takes no attribute: __attribute__(()) holds an empty list.
#define SHA3_BODY_ATTRIBUTE
#define SHA3_ENTRY_FRAME_WORD() ((void)0)

static inline void wipe_below_after(int permuted) {
    (void)permuted;
}

#endif // SHA3_WIPES_BELOW

// Bytes map to lanes little-endian (FIPS 202 §3.1.2): byte i of a block is byte i % 8 of lane
// i / 8, counted from the lane's low end. Each function below names a lane's bytes one by one, so
// the host's endianness never enters.
static void xor_byte(uint64_t lane[25], size_t at, uint8_t byte) {
    lane[at / 8] ^= (uint64_t)byte << (8 * (at % 8));
}

static uint8_t byte_at(const uint64_t lane[25], size_t at) {
    return (uint8_t)(lane[at / 8] >> (8 * (at % 8)));
}

// Eight bytes as one lane and back, each byte named, so a compiler makes one load or one store. A
// host object's lane_to_bytes copies a local array to b, for gcc 16 (docs/decisions.md 326).
static uint64_t lane_from_bytes(const uint8_t b[8]) {
    return (uint64_t)b[0] | ((uint64_t)b[1] << 8) | ((uint64_t)b[2] << 16) |
           ((uint64_t)b[3] << 24) | ((uint64_t)b[4] << 32) | ((uint64_t)b[5] << 40) |
           ((uint64_t)b[6] << 48) | ((uint64_t)b[7] << 56);
}

static void lane_to_bytes(uint8_t b[8], uint64_t lane) {
#ifdef CH_CPU_RUNTIME
    uint8_t bytes[8] = {(uint8_t)lane,         (uint8_t)(lane >> 8),  (uint8_t)(lane >> 16),
                        (uint8_t)(lane >> 24), (uint8_t)(lane >> 32), (uint8_t)(lane >> 40),
                        (uint8_t)(lane >> 48), (uint8_t)(lane >> 56)};
    memcpy(b, bytes, sizeof bytes);
#else
    b[0] = (uint8_t)lane;
    b[1] = (uint8_t)(lane >> 8);
    b[2] = (uint8_t)(lane >> 16);
    b[3] = (uint8_t)(lane >> 24);
    b[4] = (uint8_t)(lane >> 32);
    b[5] = (uint8_t)(lane >> 40);
    b[6] = (uint8_t)(lane >> 48);
    b[7] = (uint8_t)(lane >> 56);
#endif
}

// XORs the n bytes at in into the block from byte position pos on, for pos + n at most the rate:
// one byte at a time up to a lane's first byte, then eight bytes at a time, then the bytes that do
// not fill a lane. The first and the last step move at most seven bytes each.
static void block_xor(uint64_t lane[25], size_t pos, const uint8_t *in, size_t n) {
    size_t i = 0;
    for (; i < n && (pos + i) % 8 != 0; i++) {
        xor_byte(lane, pos + i, in[i]);
    }
    for (; n - i >= 8; i += 8) {
        lane[(pos + i) / 8] ^= lane_from_bytes(in + i);
    }
    for (; i < n; i++) {
        xor_byte(lane, pos + i, in[i]);
    }
}

// Writes n bytes of the block at out, from byte position pos on, in the same three steps. The
// eight-byte step names the lane before the call that writes it out, for the reason keccak_round
// gives for theta. A host object inlines it into squeeze (docs/decisions.md 326).
#ifdef CH_CPU_RUNTIME
static inline void block_bytes(uint8_t *out, const uint64_t lane[25], size_t pos, size_t n);
#endif
static void block_bytes(uint8_t *out, const uint64_t lane[25], size_t pos, size_t n) {
    size_t i = 0;
    for (; i < n && (pos + i) % 8 != 0; i++) {
        out[i] = byte_at(lane, pos + i);
    }
    for (; n - i >= 8; i += 8) {
        uint64_t value = lane[(pos + i) / 8];
        lane_to_bytes(out + i, value);
    }
    for (; i < n; i++) {
        out[i] = byte_at(lane, pos + i);
    }
}

#ifndef CH_SHA3_HW_COPY

// XORs each whole block of the *n bytes at *in into the lanes and runs the permutation after it,
// and moves *in and *n past the blocks it took, which leaves fewer than one block.
static void absorb_whole_blocks(uint64_t lane[25], size_t rate, const uint8_t **in, size_t *n) {
    while (*n >= rate) {
        block_xor(lane, 0, *in, rate);
        keccak_f1600(lane);
        *in += rate;
        *n -= rate;
    }
}

#endif // CH_SHA3_HW_COPY

// Both sponge directions finish the partly used block first and then work from a block's first
// byte, the shape sha256_update has, so the permutation runs once per whole block and never once
// per byte. The CBMC harnesses depend on that count: a permutation guarded per byte unrolls into
// one symbolic copy per byte.
static __attribute__((SHA3_BODY_ATTRIBUTE)) void absorb(uint64_t lane[25], size_t rate, size_t *pos,
                                                        const uint8_t *in, size_t n) {
    size_t fill = *pos;
    if (fill > 0) {
        size_t take = rate - fill;
        if (take > n) {
            take = n;
        }
        block_xor(lane, fill, in, take);
        fill += take;
        in += take;
        n -= take;
        if (fill == rate) {
            keccak_f1600(lane);
            fill = 0;
        }
    }
    absorb_whole_blocks(lane, rate, &in, &n);
    // Bytes are left only when the block is empty: a block the first step did not fill took
    // every byte there was.
    block_xor(lane, 0, in, n);
    *pos = fill + n;
}

static __attribute__((SHA3_BODY_ATTRIBUTE)) void squeeze(uint64_t lane[25], size_t rate,
                                                         size_t *pos, uint8_t *out, size_t n) {
    size_t drained = *pos;
    if (drained < rate) {
        size_t take = rate - drained;
        if (take > n) {
            take = n;
        }
        block_bytes(out, lane, drained, take);
        drained += take;
        out += take;
        n -= take;
    }
    while (n > 0) {
        keccak_f1600(lane);
        size_t take = rate;
        if (take > n) {
            take = n;
        }
        block_bytes(out, lane, 0, take);
        drained = take;
        out += take;
        n -= take;
    }
    *pos = drained;
}

// FIPS 202 §B.2: the domain-separation bits, packed with the first pad bit into one byte. SHA-3
// appends 01, SHAKE appends 1111.
#define SHA3_DOMAIN 0x06
#define SHAKE_DOMAIN 0x1f

// Close the message: XOR the domain byte at the write position and the final pad bit into the
// block's last byte (FIPS 202 §B.2). When one byte remains the two XOR into the same byte, which is
// the standard's single-byte case.
static __attribute__((SHA3_BODY_ATTRIBUTE)) void pad_finish(uint64_t lane[25], size_t rate,
                                                            size_t *pos, uint8_t domain) {
    xor_byte(lane, *pos, domain);
    xor_byte(lane, rate - 1, 0x80);
    keccak_f1600(lane);
    *pos = 0;
}

static __attribute__((SHA3_BODY_ATTRIBUTE)) void
keccak(size_t rate, uint8_t domain, const uint8_t *in, size_t n, uint8_t *out, size_t out_len) {
    uint64_t lane[25] = {0};
    size_t pos = 0;
    absorb(lane, rate, &pos, in, n);
    pad_finish(lane, rate, &pos, domain);
    squeeze(lane, rate, &pos, out, out_len);
    // The state absorbed the whole message, and the caller cannot reach this frame; hkdf.c wipes
    // its internal sha256 context for the same reason.
    ct_wipe(lane, sizeof lane);
}

void sha3_256(const uint8_t *in, size_t n, uint8_t out[SHA3_256_LEN]) {
    SHA3_ENTRY_FRAME_WORD();
    keccak(SHA3_256_RATE, SHA3_DOMAIN, in, n, out, SHA3_256_LEN);
    wipe_below_after(1);
}

void sha3_512(const uint8_t *in, size_t n, uint8_t out[SHA3_512_LEN]) {
    SHA3_ENTRY_FRAME_WORD();
    keccak(SHA3_512_RATE, SHA3_DOMAIN, in, n, out, SHA3_512_LEN);
    wipe_below_after(1);
}

static void shake_init(shake *s, size_t rate) {
    for (int i = 0; i < 25; i++) {
        s->lane[i] = 0;
    }
    s->rate = rate;
    s->pos = 0;
    s->squeezing = 0;
    s->wipes_below = 1;
}

void shake128_init(shake *s) {
    shake_init(s, SHAKE128_RATE);
}

void shake256_init(shake *s) {
    shake_init(s, SHAKE256_RATE);
}

void shake128_init_public(shake *s) {
    shake_init(s, SHAKE128_RATE);
    s->wipes_below = 0;
}

void shake_absorb(shake *s, const uint8_t *in, size_t n) {
    // The body runs the permutation when the bytes fill the block. The position is below the
    // rate while the context absorbs.
    int permutes = n >= s->rate - s->pos;
    absorb(s->lane, s->rate, &s->pos, in, n);
    wipe_below_after(permutes & s->wipes_below);
}

void shake_squeeze(shake *s, uint8_t *out, size_t n) {
    // The bodies run the permutation when the first squeeze pads, and when the bytes read past
    // the block. The position is at most the rate while the context squeezes.
    int permutes = !s->squeezing || n > s->rate - s->pos;
    if (!s->squeezing) {
        pad_finish(s->lane, s->rate, &s->pos, SHAKE_DOMAIN);
        s->squeezing = 1;
    }
    squeeze(s->lane, s->rate, &s->pos, out, n);
    wipe_below_after(permutes & s->wipes_below);
}
