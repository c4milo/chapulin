#include "x25519.h"

#include "ct.h"

// A device object compiles this file once, with the 16-word field below. A
// host object compiles it a second time inside x25519_wide.c, which defines
// CH_X25519_WIDE and renames the two entries: that copy holds no field of
// its own and calls x25519_wide.c's radix-2^51 ladder (docs/decisions.md
// 89), and for x25519_base that file's table of multiples of the base point
// (docs/decisions.md 148). The clamp and the all-zero check sit after both
// fields, in clamp_and_ladder() and x25519(), so one line decides each
// whichever field runs (INV-3). An x86-64 host object compiles it a third
// time inside x25519_adx.c, which defines CH_X25519_ADX and renames x25519:
// that copy calls the radix-2^64 ladder, and holds no x25519_base
// (docs/decisions.md 165).
#ifdef CH_X25519_WIDE
#include "x25519_wide.h"
#elif defined(CH_X25519_ADX)
#include "x25519_adx.h"
#else

// Field element: 16 words of 16 bits, little-endian, radix 2^16, values
// mod 2^255-19. Words live in int64 so products and transient negatives
// from subtraction stay exact; carries re-normalize.
typedef int64_t fe[16];

static const fe F121665 = {0xdb41, 1};

// One carry pass. The 2^16 bias before the shift makes the floor shift
// round negative words correctly; the top word's carry folds back to word
// 0 times 38 (= 2*19, since 2^256 = 38 mod p).
static void carry(fe o) {
    for (int i = 0; i < 16; i++) {
        o[i] += (int64_t)1 << 16;
        int64_t c = o[i] >> 16;
        // Select with a mask rather than a multiply by a boolean, and take
        // the 37x through ct_mulsmall: both are wide multiplies otherwise.
        uint64_t fold = (uint64_t)(c - 1) & ((uint64_t)0 - (uint64_t)(i == 15));
        o[(size_t)((i + 1) * (i < 15))] += c - 1 + (int64_t)ct_mulsmall(fold, 37);
        // c * 2^16 on the unsigned form: c goes negative for negative
        // words, so shifting it signed would be UB, and writing it as a
        // multiply would be umull on the M3.
        o[i] -= (int64_t)((uint64_t)c << 16);
    }
}

// Constant-time conditional swap: b is 1 or 0. The mask is b's bit moved to
// the top and spread down by an arithmetic shift. Written as `~(b - 1)`, gcc
// saw a negated 0-or-1 value and rewrote `x & -b` as `x * b` (match.pd), a
// umull of a secret word by the secret bit on the M3, and it also selected
// the stored word with a branch on b; the shift form does neither
// (https://github.com/c4milo/chapulin/issues/106).
static void cswap(fe p, fe q, int64_t b) {
    int64_t mask = (int64_t)((uint64_t)b << 63) >> 63;
    for (int i = 0; i < 16; i++) {
        int64_t t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void add(fe o, const fe a, const fe b) {
    for (int i = 0; i < 16; i++) {
        o[i] = a[i] + b[i];
    }
}

static void sub(fe o, const fe a, const fe b) {
    for (int i = 0; i < 16; i++) {
        o[i] = a[i] - b[i];
    }
}

static void mul(fe o, const fe a, const fe b) {
    int64_t t[31] = {0};
    for (int i = 0; i < 16; i++) {
        for (int j = 0; j < 16; j++) {
            // The narrowing is exact: proof/x25519_step_harness.c proves
            // every word the ladder hands mul lies in (-2^18, 2^18). Two
            // carry passes leave words 1..15 in [0, 2^16) and word 0 in
            // [-38, 2^16 + 38), and add/sub at most double that. That is
            // well under the 2^24 x25519_mul_harness assumes, and
            // instrumenting mul() over the RFC 7748 vectors, 6000 random
            // scalar multiplies and the low-order points put the largest
            // word seen at 131070 -- 14 bits below where an int32 would
            // overflow.
            t[i + j] += ct_widemul_s((int32_t)a[i], (int32_t)b[j]);
        }
    }
    // 2^256 = 38 mod p folds the high half down.
    for (int i = 0; i < 15; i++) {
        t[i] += (int64_t)ct_mulsmall((uint64_t)t[i + 16], 38);
    }
    for (int i = 0; i < 16; i++) {
        o[i] = t[i];
    }
    carry(o);
    carry(o);
}

static void sqr(fe o, const fe a) {
    mul(o, a, a);
}

// a^(p-2) by square-and-multiply over the fixed exponent 2^255-21; the
// loop shape never depends on the value being inverted.
static void invert(fe o, const fe a) {
    fe c;
    for (int i = 0; i < 16; i++) {
        c[i] = a[i];
    }
    for (int i = 253; i >= 0; i--) {
        sqr(c, c);
        if (i != 2 && i != 4) {
            mul(c, c, a);
        }
    }
    for (int i = 0; i < 16; i++) {
        o[i] = c[i];
    }
}

static void unpack(fe o, const uint8_t n[X25519_LEN]) {
    for (size_t i = 0; i < 16; i++) {
        o[i] = (int64_t)n[2 * i] | ((int64_t)n[2 * i + 1] << 8);
    }
    // RFC 7748: the top bit of the u-coordinate is masked off.
    o[15] &= 0x7fff;
}

// Freeze to the canonical representative and serialize. Two conditional
// subtractions of p cover the maximum residue after three carry passes.
static void pack(uint8_t o[X25519_LEN], const fe n) {
    fe t;
    fe m;
    for (int i = 0; i < 16; i++) {
        t[i] = n[i];
    }
    carry(t);
    carry(t);
    carry(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int64_t borrow = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        cswap(t, m, 1 - borrow);
    }
    for (size_t i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)((t[i] >> 8) & 0xff);
    }
}

// One ladder step (RFC 7748 section 5): (a, c) and (b, d) are the two
// projective points, r the scalar bit, x the base point, e and f
// scratch that ladder() owns so it can wipe them with the rest. A
// function of its own so proof/x25519_step_harness.c can run one step
// over symbolic words and prove it keeps every word inside the range
// the field-op proofs assume; the loop in ladder() is the induction
// over it.
static void step(fe a, fe b, fe c, fe d, fe e, fe f, const fe x, int64_t r) {
    cswap(a, b, r);
    cswap(c, d, r);
    add(e, a, c);
    sub(a, a, c);
    add(c, b, d);
    sub(b, b, d);
    sqr(d, e);
    sqr(f, a);
    mul(a, c, a);
    mul(c, b, e);
    add(e, a, c);
    sub(a, a, c);
    sqr(b, a);
    sub(c, d, f);
    mul(a, c, F121665);
    add(a, a, d);
    mul(c, c, a);
    mul(a, d, f);
    mul(d, b, x);
    sqr(b, e);
    cswap(a, b, r);
    cswap(c, d, r);
}

// The ladder over a scalar clamp_and_ladder() has already clamped.
static void ladder(uint8_t out[X25519_LEN], const uint8_t z[X25519_LEN],
                   const uint8_t point[X25519_LEN]) {
    fe x;
    fe a;
    fe b;
    fe c;
    fe d;
    fe e;
    fe f;
    unpack(x, point);
    for (int i = 0; i < 16; i++) {
        b[i] = x[i];
        a[i] = c[i] = d[i] = 0;
    }
    a[0] = d[0] = 1;

    for (int i = 254; i >= 0; i--) {
        int64_t r = (z[i >> 3] >> (i & 7)) & 1;
        step(a, b, c, d, e, f, x, r);
    }
    invert(c, c);
    mul(a, a, c);
    pack(out, a);

    ct_wipe(a, sizeof(fe));
    ct_wipe(b, sizeof(fe));
    ct_wipe(c, sizeof(fe));
    ct_wipe(d, sizeof(fe));
    ct_wipe(e, sizeof(fe));
    ct_wipe(f, sizeof(fe));
}
#endif // CH_X25519_WIDE or CH_X25519_ADX

// The wipe of the stack below the entries (docs/decisions.md 289). The
// ladder wipes its own field elements, but its field calls keep words of
// them in stack slots of their compiler's choosing, in the frames of mul,
// carry, cswap and pack. So each entry calls clamp_and_ladder, which is
// never inlined, and then wipes the stack below its own frame once, where
// the ladder's frames lay, in chacha20.c's form. The frame of wipe_frame is
// its array. ct_wipe is compiled apart from it and takes the array's
// address, so the compiler keeps the array in memory. The entries call it
// through a volatile pointer, so the compiler cannot compile the wipe into
// the entry, where the array would lie above the frames it is there to
// wipe. The 16-word field has one length in both objects, so a host
// object's copy under its own names compiles to a device object's code, as
// test/widemul-builds.sh requires. x25519_adx.c's field leaves no word of
// a secret on the stack, and its copy wipes nothing.
#ifdef CH_X25519_WIDE
#define LADDER_BELOW_LEN X25519_WIDE_BELOW_LEN
#elif !defined(CH_X25519_ADX)
#define LADDER_BELOW_LEN X25519_BELOW_LEN
#endif

#ifdef LADDER_BELOW_LEN
static void wipe_frame(void) {
    uint8_t below[LADDER_BELOW_LEN];
    ct_wipe(below, sizeof below);
}

static void (*const volatile wipe_frame_call)(void) = wipe_frame;
#endif

// RFC 7748 section 5: clamp a copy of the scalar, then run the ladder of the
// field this build compiled. The clamp is here rather than in either ladder,
// so the two fields cannot clamp differently. In the wide field a null point
// names the base point, whose multiple x25519_wide.c computes from its table
// of multiples (docs/decisions.md 148); the 16-word field runs the ladder on
// the point 9. It is never inlined, so its frames lie right under the
// entry's frame.
static __attribute__((noinline)) void clamp_and_ladder(uint8_t out[X25519_LEN],
                                                       const uint8_t scalar[X25519_LEN],
                                                       const uint8_t point[X25519_LEN]) {
    uint8_t z[X25519_LEN];
    for (int i = 0; i < X25519_LEN; i++) {
        z[i] = scalar[i];
    }
    // RFC 7748 clamp.
    z[0] &= 248;
    z[31] = (z[31] & 127) | 64;
#ifdef CH_X25519_WIDE
    if (point == NULL) {
        x25519_wide_base_mul(out, z);
    } else {
        x25519_wide_ladder(out, z, point);
    }
#elif defined(CH_X25519_ADX)
    x25519_adx_ladder(out, z, point);
#else
    ladder(out, z, point);
#endif
    ct_wipe(z, sizeof z);
}

int x25519(uint8_t out[X25519_LEN], const uint8_t scalar[X25519_LEN],
           const uint8_t point[X25519_LEN]) {
    static const uint8_t zeros[X25519_LEN] = {0};
    clamp_and_ladder(out, scalar, point);
#ifdef LADDER_BELOW_LEN
    wipe_frame_call();
#endif
    return !ct_memeq(out, zeros, X25519_LEN);
}

#ifndef CH_X25519_ADX
void x25519_base(uint8_t out[X25519_LEN], const uint8_t scalar[X25519_LEN]) {
    ENTRY_FRAME_WORD();
#ifdef CH_X25519_WIDE
    clamp_and_ladder(out, scalar, NULL);
#else
    static const uint8_t nine[X25519_LEN] = {9};
    clamp_and_ladder(out, scalar, nine);
#endif
    wipe_frame_call();
}
#endif
