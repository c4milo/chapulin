// The encodings, the roundings and the samplers of ML-DSA-87 signing.
// Contract in mldsa_sign_pack.h.
#include "mldsa_sign_pack.h"

#include "ct.h"
#include "mldsa_vector.h"
#include "sha3.h"

// MLDS_PACK_WIDTHS is defined in a host object, which has a 128-bit integer
// (ct.h). The mldsa_sign_pack_widths proof defines it, as
// mldsa_sign_samplers_padded sets MLDS_ETA_PADDED.
#if defined(CH_CPU_RUNTIME) && !defined(MLDS_PACK_WIDTHS)
#define MLDS_PACK_WIDTHS 1
#endif

#ifdef MLDS_PACK_WIDTHS
// A host object's mlds_pack: one copy for each width the signer packs, with the width a
// constant, so that the compilers write each group of coefficients as straight-line code. A group
// is 8 coefficients, or 4 at 20 bits, whose values fill whole bytes of one 128-bit word, the
// first value low. The bytes are the ones the loop below writes (docs/decisions.md 317).
__extension__ typedef unsigned __int128 mlds_u128;

static inline void pack_width(uint8_t *out, const mld_poly *p, unsigned bits, int32_t offset) {
    unsigned group = bits == 20 ? 4 : 8;
    uint32_t value_mask = (1U << bits) - 1U;
    for (unsigned i = 0; i < MLD_N; i += group) {
        mlds_u128 acc = 0;
        for (unsigned k = 0; k < group; k++) {
            uint32_t value = (uint32_t)p->coeffs[i + k];
            if (offset != 0) {
                value = (uint32_t)offset - value;
            }
            acc |= (mlds_u128)(value & value_mask) << (bits * k);
        }
        for (unsigned b = 0; b < group * bits / 8; b++) {
            out[i * bits / 8 + b] = (uint8_t)(acc >> (8 * b));
        }
    }
}

void mlds_pack(uint8_t *out, const mld_poly *p, unsigned bits, int32_t offset) {
    switch (bits) {
    case 3:
        pack_width(out, p, 3, offset);
        break;
    case 4:
        pack_width(out, p, 4, offset);
        break;
    case 10:
        pack_width(out, p, 10, offset);
        break;
    case 13:
        pack_width(out, p, 13, offset);
        break;
    default:
        pack_width(out, p, 20, offset);
        break;
    }
}
#else
void mlds_pack(uint8_t *out, const mld_poly *p, unsigned bits, int32_t offset) {
    uint32_t value_mask = (1U << bits) - 1U;
    uint32_t acc = 0;
    unsigned have = 0;
    size_t at = 0;
    for (unsigned i = 0; i < MLD_N; i++) {
        uint32_t value = (uint32_t)p->coeffs[i];
        if (offset != 0) {
            value = (uint32_t)offset - value;
        }
        acc |= (value & value_mask) << have;
        have += bits;
        while (have >= 8) {
            out[at++] = (uint8_t)acc;
            acc >>= 8;
            have -= 8;
        }
    }
}
#endif

void mlds_unpack(mld_poly *p, const uint8_t *in, unsigned bits, int32_t offset) {
    uint32_t value_mask = (1U << bits) - 1U;
    uint32_t acc = 0;
    unsigned have = 0;
    size_t at = 0;
    for (unsigned i = 0; i < MLD_N; i++) {
        while (have < bits) {
            acc |= (uint32_t)in[at++] << have;
            have += 8;
        }
        p->coeffs[i] = offset - (int32_t)(acc & value_mask);
        acc >>= bits;
        have -= bits;
    }
}

// A 3-bit value v gives eta - v, and a v over 2 * eta sets the high bit of
// 2 * eta - v.
uint32_t mlds_unpack_eta(mld_poly *p, const uint8_t in[MLDS_ETA_BYTES]) {
    mlds_unpack(p, in, 3, MLDS_ETA);
    uint32_t over = 0;
    for (unsigned i = 0; i < MLD_N; i++) {
        over |= (uint32_t)(MLDS_ETA + p->coeffs[i]) >> 31;
    }
    return over ^ 1U;
}

// The half-bytes RejBoundedPoly reads, and the passes that move each kept one
// to its position: a kept half-byte moves down by the count of rejected ones
// before it, under 2^MLDS_ETA_PASSES. The first MLDS_ETA_WIDE_PASSES passes
// run on 16-bit entries, and the rest on 8-bit entries, which hold the bits
// of the move that those passes read.
#define MLDS_ETA_HALVES (2U * MLDS_ETA_STREAM_BYTES)
#define MLDS_ETA_PASSES 10U
#define MLDS_ETA_WIDE_PASSES 5U
_Static_assert(MLDS_ETA_HALVES <= (1U << MLDS_ETA_PASSES), "every move fits the passes");

// The form of the passes. MLDS_ETA_PADDED is 1 in a host object and 0 in a
// device object; a harness may set it. In the padded form a pass writes
// MLDS_ETA_SPAN positions, MLDS_ETA_HALVES rounded up to a multiple of 16,
// and its first loop ends at a multiple of 16, so the counts of both loops
// are multiples of 16. The arrays then hold MLDS_ETA_ROOM entries, and those
// from MLDS_ETA_HALVES up stay 0, so a read past the entries reads 0 and
// stays in the array. gcc 13 at -O2 makes vector code only of a loop of such
// a count, with a step it knows: it left the loops of decision 176's form in
// scalar code, and they took 65% of a key generation on an x86-64 host
// (docs/decisions.md 200). The device form is decision 176's: its arrays
// hold the entries alone, and no pass reads past them.
#ifndef MLDS_ETA_PADDED
#ifdef CH_CPU_RUNTIME
#define MLDS_ETA_PADDED 1
#else
#define MLDS_ETA_PADDED 0
#endif
#endif
#if MLDS_ETA_PADDED
#define MLDS_ETA_SPAN 976U
#define MLDS_ETA_ROOM (MLDS_ETA_SPAN + 16U)
// The entries that the conversion to 8-bit entries reads before it writes.
#define MLDS_ETA_BLOCK 16U
// The end of the positions the first loop of the pass of step s writes, plus
// s: the first multiple of 16 at or above MLDS_ETA_HALVES - s, plus s.
#define MLDS_ETA_READ_END(s) ((((MLDS_ETA_HALVES - (s)) + 15U) & ~15U) + (s))
_Static_assert(MLDS_ETA_SPAN % 16U == 0 && MLDS_ETA_SPAN >= MLDS_ETA_HALVES &&
                   MLDS_ETA_SPAN - MLDS_ETA_HALVES < 16U,
               "the span is the halves rounded up to a multiple of 16");
_Static_assert(MLDS_ETA_HALVES + 15U <= MLDS_ETA_ROOM, "every read stays in the array");
#else
#define MLDS_ETA_SPAN MLDS_ETA_HALVES
#define MLDS_ETA_ROOM MLDS_ETA_HALVES
#define MLDS_ETA_READ_END(s) MLDS_ETA_HALVES
#endif

// An entry: bits 0 to 2 hold the code of a kept half-byte z, 5 - (z mod 5),
// so 1 to 5, and bits 3 up hold its move. An entry of 0 holds nothing. The
// coefficient is the code minus 3, 2 - (z mod 5).
#define MLDS_ETA_MOVE_AT 3U
#define MLDS_ETA_CODE 7U

// FIPS 204 Algorithm 15, CoeffFromHalfByte, at eta = 2: a half-byte z under
// 15 gives 2 - (z mod 5). For z in 0..15, (z * 13) >> 6 is z / 5 rounded
// down. Returns z's entry, and adds 1 to *rejected when z is 15.
static uint16_t eta_entry(uint32_t z, uint32_t *rejected) {
    uint32_t keep = (uint32_t)((int32_t)(z - 15U) >> 31);
    uint32_t code = 5U - (z - 5U * ((z * 13U) >> 6));
    uint32_t entry = (code | (*rejected << MLDS_ETA_MOVE_AT)) & keep;
    *rejected += keep + 1U;
    return (uint16_t)entry;
}

// The entry at a position after the pass, from the entry there and the one
// 2^bit above it, whose move holds that bit at `at`. one is 1, read from a
// volatile object, so the compiler cannot know that a masked bit is 0 or 1.
// clang for Cortex-M3 wrote 0 minus a bit it could see as a predicated
// instruction on that bit (docs/decisions.md 125). An entry of 0 adds 0,
// whatever its mask.
static uint16_t eta_choose(uint16_t one, uint16_t here, uint16_t above, unsigned at) {
    uint16_t moves = (uint16_t)(0U - ((above >> at) & one));
    uint16_t stays = (uint16_t)(0U - (((here >> at) & one) ^ one));
    return (uint16_t)((above & moves) | (here & stays));
}

static uint8_t eta_choose_narrow(uint8_t one, uint8_t here, uint8_t above, unsigned at) {
    uint8_t moves = (uint8_t)(0U - ((above >> at) & one));
    uint8_t stays = (uint8_t)(0U - (((here >> at) & one) ^ one));
    return (uint8_t)((above & moves) | (here & stays));
}

// The pass of a 16-bit entry for bit `bit`: every kept entry whose move holds
// that bit goes down by 2^bit, and every other kept entry stays. Each move is
// the count of rejected entries before its entry, so no two kept entries meet
// at one position (docs/decisions.md 176). Each position is written from a
// mask, and the loops run in increasing order, so a read at p + step sees the
// entry before this pass. Once p + step reaches MLDS_ETA_READ_END(step), it
// is MLDS_ETA_HALVES or more, where no entry is kept, so the entry above is 0.
static inline void eta_pass_wide(uint16_t entries[MLDS_ETA_ROOM], unsigned bit) {
    volatile uint16_t opaque = 1;
    uint16_t one = opaque;
    uint32_t step = 1U << bit;
    uint32_t p = 0;
    for (; p + step < MLDS_ETA_READ_END(step); p++) {
        entries[p] = eta_choose(one, entries[p], entries[p + step], MLDS_ETA_MOVE_AT + bit);
    }
    for (; p < MLDS_ETA_SPAN; p++) {
        entries[p] = eta_choose(one, entries[p], 0U, MLDS_ETA_MOVE_AT + bit);
    }
}

// The same pass on 8-bit entries, whose bits 3 up hold the move's bits from
// MLDS_ETA_WIDE_PASSES up, for the positions from `from` to `to`. The step
// is a multiple of 16, so MLDS_ETA_READ_END(step) is MLDS_ETA_SPAN, and
// every read stays under it. The device form defines MLDS_ETA_READ_END as
// MLDS_ETA_SPAN for every step.
#if MLDS_ETA_PADDED
_Static_assert(MLDS_ETA_READ_END(1U << MLDS_ETA_WIDE_PASSES) == MLDS_ETA_SPAN &&
                   MLDS_ETA_READ_END(1U << (MLDS_ETA_PASSES - 1U)) == MLDS_ETA_SPAN,
               "the passes on 8-bit entries read below the span");
#endif
static inline void eta_pass_narrow(uint8_t entries[MLDS_ETA_SPAN], unsigned bit, uint32_t from,
                                   uint32_t to) {
    volatile uint8_t opaque = 1;
    uint8_t one = opaque;
    uint32_t step = 1U << bit;
    unsigned at = MLDS_ETA_MOVE_AT + bit - MLDS_ETA_WIDE_PASSES;
    uint32_t read_to = MLDS_ETA_READ_END(step) - step;
    if (read_to > to) {
        read_to = to;
    }
    uint32_t p = from;
    for (; p < read_to; p++) {
        entries[p] = eta_choose_narrow(one, entries[p], entries[p + step], at);
    }
    for (; p < to; p++) {
        entries[p] = eta_choose_narrow(one, entries[p], 0U, at);
    }
}

// An 8-bit entry from a 16-bit one: the code, and the bits of the move from
// MLDS_ETA_WIDE_PASSES up, in bits 3 up. A move is under MLDS_ETA_HALVES,
// 2^10, so those five bits fit.
static uint8_t eta_narrow(uint16_t wide) {
    return (uint8_t)((wide & MLDS_ETA_CODE) |
                     ((uint32_t)(wide >> MLDS_ETA_WIDE_PASSES) & ~MLDS_ETA_CODE));
}

// The passes for bits 0 to 4, on the 16-bit entries.
static void eta_passes_wide(uint16_t entries[MLDS_ETA_ROOM]) {
    // The padded form writes the passes out, so each pass's step is a
    // constant. gcc 13 makes no vector code of a pass whose step it does
    // not know. A device object keeps the loop.
#if MLDS_ETA_PADDED
#pragma GCC unroll 5
#endif
    for (unsigned bit = 0; bit < MLDS_ETA_WIDE_PASSES; bit++) {
        eta_pass_wide(entries, bit);
    }
}

// Each 16-bit entry becomes an 8-bit entry in the same bytes, so the frame
// holds one array. uint8_t is unsigned char, a character type, so its
// stores and loads may alias the 16-bit entries (C11 6.5), and the library
// compiles with -fno-strict-aliasing as well. 8-bit entry at lies in byte
// at, inside 16-bit entry at / 2, which an earlier step read, or this one
// at 0. So no write lands on an entry still to be read.
_Static_assert(2U * MLDS_ETA_ROOM >= MLDS_ETA_SPAN, "the 16-bit entries hold the 8-bit entries");
static uint8_t *eta_entries_narrow(uint16_t entries[MLDS_ETA_ROOM]) {
    uint8_t *narrow = (uint8_t *)entries;
#if MLDS_ETA_PADDED
    // gcc writes the loop of the device form as scalar code, because its
    // stores and its loads lie in one object. Here each block of 16 reads
    // all its entries before it writes. A block at `at` writes bytes at to
    // at + 15, and every later block reads from byte 2 * at + 32 up.
    _Static_assert(MLDS_ETA_SPAN % MLDS_ETA_BLOCK == 0, "the blocks cover the span");
    uint16_t block[MLDS_ETA_BLOCK];
    for (uint32_t at = 0; at < MLDS_ETA_SPAN; at += MLDS_ETA_BLOCK) {
        for (uint32_t i = 0; i < MLDS_ETA_BLOCK; i++) {
            block[i] = entries[at + i];
        }
        for (uint32_t i = 0; i < MLDS_ETA_BLOCK; i++) {
            narrow[at + i] = eta_narrow(block[i]);
        }
    }
    ct_wipe(block, sizeof block);
#else
    for (uint32_t at = 0; at < MLDS_ETA_SPAN; at++) {
        narrow[at] = eta_narrow(entries[at]);
    }
#endif
    return narrow;
}

// The passes for bits 5 to 9, on the 8-bit entries. The passes for bits 5
// to 7 write every position. The pass for bit 9 writes the first 256, from
// those positions and the ones 512 above them, so the pass for bit 8 writes
// those two ranges alone (docs/decisions.md 308).
static void eta_passes_narrow(uint8_t entries[MLDS_ETA_SPAN]) {
    eta_pass_narrow(entries, 5, 0, MLDS_ETA_SPAN);
    eta_pass_narrow(entries, 6, 0, MLDS_ETA_SPAN);
    eta_pass_narrow(entries, 7, 0, MLDS_ETA_SPAN);
    eta_pass_narrow(entries, 8, 0, MLD_N);
    eta_pass_narrow(entries, 8, 2 * MLD_N, 3 * MLD_N);
    eta_pass_narrow(entries, 9, 0, MLD_N);
}

// The ten passes, which leave the first 256 8-bit entries in the bytes of
// the 16-bit entries.
static const uint8_t *eta_compact(uint16_t entries[MLDS_ETA_ROOM]) {
    eta_passes_wide(entries);
    uint8_t *narrow = eta_entries_narrow(entries);
    eta_passes_narrow(narrow);
    return narrow;
}

uint32_t mlds_eta_entries(uint16_t *entries, const uint8_t *stream, size_t from, size_t to,
                          uint32_t rejected) {
    for (size_t at = from; at < to; at++) {
        entries[2 * at] = eta_entry(stream[at] & 15U, &rejected);
        entries[2 * at + 1] = eta_entry((uint32_t)stream[at] >> 4, &rejected);
    }
    return rejected;
}

// The bytes an arm64 host object gives mld_vector_eta_entries: the
// multiples of 8 below MLDS_ETA_STREAM_BYTES. The loop takes the rest.
#if MLD_VECTOR_ETA
#define MLDS_ETA_VECTOR_BYTES (MLDS_ETA_STREAM_BYTES & ~(size_t)7)
#endif

uint32_t mlds_eta_from_stream(mld_poly *p, const uint8_t stream[MLDS_ETA_STREAM_BYTES]) {
    uint16_t entries[MLDS_ETA_ROOM];
#if MLD_VECTOR_ETA
    uint32_t rejected = mld_vector_eta_entries(entries, stream, MLDS_ETA_VECTOR_BYTES);
    rejected =
        mlds_eta_entries(entries, stream, MLDS_ETA_VECTOR_BYTES, MLDS_ETA_STREAM_BYTES, rejected);
#else
    uint32_t rejected = mlds_eta_entries(entries, stream, 0, MLDS_ETA_STREAM_BYTES, 0);
#endif
    for (uint32_t at = MLDS_ETA_HALVES; at < MLDS_ETA_ROOM; at++) {
        entries[at] = 0;
    }
    const uint8_t *narrow = eta_compact(entries);
    // An empty position, which a stream that keeps fewer than 256 values
    // leaves, gives -2, so every coefficient stays in [-2, 2].
    for (unsigned n = 0; n < MLD_N; n++) {
        uint32_t code = narrow[n] & MLDS_ETA_CODE;
        p->coeffs[n] = (int32_t)code - (MLDS_ETA + 1) + (int32_t)((code - 1U) >> 31);
    }
    ct_wipe(entries, sizeof entries);
    uint32_t kept = MLDS_ETA_HALVES - rejected;
    return ((MLD_N - 1U - kept) >> 31) & 1U;
}

uint32_t mlds_sample_eta(uint32_t cpu, mld_poly *p, const uint8_t rho_prime[64], uint16_t nonce) {
    const uint8_t index[2] = {(uint8_t)nonce, (uint8_t)(nonce >> 8)};
    uint8_t stream[MLDS_ETA_STREAM_BYTES];
    shake h;
    shake256_init(&h);
    mld_absorb(cpu, &h, rho_prime, 64);
    mld_absorb(cpu, &h, index, sizeof index);
    mld_squeeze(cpu, &h, stream, sizeof stream);
    ct_wipe(&h, sizeof h);
    uint32_t ok = mlds_eta_from_stream(p, stream);
    ct_wipe(stream, sizeof stream);
    return ok;
}

void mlds_expand_mask(uint32_t cpu, mld_poly *p, const uint8_t rho2[64], uint16_t nonce) {
    const uint8_t index[2] = {(uint8_t)nonce, (uint8_t)(nonce >> 8)};
    uint8_t stream[MLDS_MASK_BYTES];
    shake h;
    shake256_init(&h);
    mld_absorb(cpu, &h, rho2, 64);
    mld_absorb(cpu, &h, index, sizeof index);
    mld_squeeze(cpu, &h, stream, sizeof stream);
    ct_wipe(&h, sizeof h);
    mlds_unpack(p, stream, 20, MLD_GAMMA1);
    ct_wipe(stream, sizeof stream);
}

// SampleInBall places one sign at each step that keeps a position: at step
// i, c[i] takes c[j], and c[j] takes sign i + tau - 256. So the signs move
// and never change. The C keeps the position of each sign in place of c:
// entry e is the position of the sign that step 256 - tau + e placed. A
// step then compares j with MLDS_BALL_ENTRIES bytes, where it read and
// wrote 256 coefficients three times (docs/decisions.md 307).
// MLDS_BALL_ENTRIES is tau rounded up to a multiple of 16, so that a
// compiler writes each loop over the entries as whole 16-byte vectors.
#define MLDS_BALL_ENTRIES 64U
_Static_assert(MLDS_BALL_ENTRIES >= MLD_TAU && MLDS_BALL_ENTRIES % 16U == 0,
               "the entries hold every sign and fill whole vectors");

#if !MLD_VECTOR
// A mask of 0xff when a == b, and 0 otherwise.
static inline uint8_t ball_mask_eq(uint8_t a, uint8_t b) {
    return (uint8_t)mlds_mask_eq(a, b);
}
#endif

// The state of SampleInBall's loop. entries[e] is the position of sign e,
// and waits[e] is e - k, where k is the count of signs placed: the count
// of steps that keep a position before step k places sign e. waits[e] is
// 0 at that step alone, and a byte that wraps below 0 stays at 196 or more
// for the rest of the loop. A compiler compares waits with 0 in byte lanes,
// where it compared e with k in 64-bit lanes once it knew each e.
typedef struct {
    uint8_t entries[MLDS_BALL_ENTRIES];
    uint8_t waits[MLDS_BALL_ENTRIES];
} ball_state;

#if !MLD_VECTOR
// One step of SampleInBall's loop: position j from the stream, taken when
// active, which is j <= i while i is under 256. Then the sign at position
// j moves to position i, and sign k = i - (256 - tau) takes position j.
// Sign k's write comes after the move, so j = i leaves sign k at i, as in
// FIPS 204. The signs below k hold positions under i, so at most one of
// them is j. The entries from k up hold no sign yet: a step may change
// them, and step k writes entry k over its value.
static void ball_step(ball_state *s, uint32_t *i, uint32_t j) {
    uint32_t active = 0U - (((*i - MLD_N) >> 31) & (((*i - j) >> 31) ^ 1U));
    uint8_t taken = (uint8_t)active;
    uint8_t from = (uint8_t)j;
    uint8_t to = (uint8_t)*i;
    for (uint32_t e = 0; e < MLDS_BALL_ENTRIES; e++) {
        uint8_t at = s->entries[e];
        uint8_t moves = ball_mask_eq(at, from) & taken;
        uint8_t placed = ball_mask_eq(s->waits[e], 0) & taken;
        at = (uint8_t)(at ^ (moves & (at ^ to)));
        at = (uint8_t)(at ^ (placed & (at ^ from)));
        s->entries[e] = at;
        s->waits[e] = (uint8_t)(s->waits[e] - (taken & 1U));
    }
    *i += active & 1U;
}
#endif

// A host object runs ball_step's loop and ball_readout's loop over the
// coefficients on the lanes of mldsa_ball_lanes.h (docs/decisions.md 315).
#if MLD_VECTOR
#include "mldsa_ball_lanes.h"
#endif

// c from the placed signs: coefficient n is the sign whose entry is n, +1
// for a 0 bit and -1 for a 1 bit, or 0 when no sign is at n. No two placed
// signs share a position, so the OR of the masked signs is the one sign at
// n. signs[e] is 0 for a sign the loop did not place, and for e >= tau.
static void ball_readout(mld_poly *c, const ball_state *s, uint32_t placed,
                         const uint8_t stream[MLD_BALL_BYTES]) {
    uint8_t signs[MLDS_BALL_ENTRIES];
    for (uint32_t e = 0; e < MLDS_BALL_ENTRIES; e++) {
        uint32_t bit = ((uint32_t)stream[e / 8] >> (e % 8)) & 1U;
        uint32_t kept = 0U - ((e - placed) >> 31);
        signs[e] = (uint8_t)((1U - 2U * bit) & kept);
    }
#if MLD_VECTOR
    ball_lanes_coefficients(c, s, signs);
#else
    for (uint32_t n = 0; n < MLD_N; n++) {
        uint8_t sign = 0;
        for (uint32_t e = 0; e < MLDS_BALL_ENTRIES; e++) {
            sign |= ball_mask_eq(s->entries[e], (uint8_t)n) & signs[e];
        }
        // A byte b of 0, 1 or 0xff is the coefficient (b ^ 0x80) - 0x80.
        c->coeffs[n] = (int32_t)(sign ^ 0x80U) - 0x80;
    }
#endif
    ct_wipe(signs, sizeof signs);
}

uint32_t mlds_ball_from_stream(mld_poly *c, const uint8_t stream[MLD_BALL_BYTES]) {
    ball_state s;
    for (uint32_t e = 0; e < MLDS_BALL_ENTRIES; e++) {
        s.entries[e] = 0;
        s.waits[e] = (uint8_t)e;
    }
#if MLD_VECTOR
    uint32_t i = ball_lanes_steps(&s, stream);
#else
    uint32_t i = MLD_N - MLD_TAU;
    for (size_t at = 8; at < MLD_BALL_BYTES; at++) {
        ball_step(&s, &i, stream[at]);
    }
#endif
    // placed is at most tau, so a sign e of tau or more holds 0.
    ball_readout(c, &s, i - (MLD_N - MLD_TAU), stream);
    ct_wipe(&s, sizeof s);
    return mlds_mask_eq(i, MLD_N) & 1U;
}

uint32_t mlds_sample_in_ball(uint32_t cpu, mld_poly *c, const uint8_t c_tilde[64]) {
    uint8_t stream[MLD_BALL_BYTES];
    shake h;
    shake256_init(&h);
    mld_absorb(cpu, &h, c_tilde, 64);
    mld_squeeze(cpu, &h, stream, sizeof stream);
    ct_wipe(&h, sizeof h);
    uint32_t placed = mlds_ball_from_stream(c, stream);
    ct_wipe(stream, sizeof stream);
    return placed;
}
