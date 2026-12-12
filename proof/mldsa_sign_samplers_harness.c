// Proves: the steps of RejBoundedPoly's masked loop in mldsa_sign_pack.c
// are memory-safe and UB-free with the signed-overflow check on, and each
// matches its model:
//  - eta_entry, RejBoundedPoly's entry, for every half-byte z and every
//    count of 15s from 0 to 961: a z under 15 gives an entry that holds
//    the code 5 - (z mod 5) and the count, and leaves the count; a 15
//    gives 0 and adds 1 to the count. That is Spec.MlDsaEta.start
//    (spec/lean/Spec/MlDsaEta.lean), whose value is the code minus 3.
//  - eta_choose, for every two 16-bit entries eta_entry can write or 0,
//    and every bit from 0 to 4, and eta_choose_narrow, for every two 8-bit
//    entries and every bit from 5 to 9: the entry above when its move has
//    the bit, else the entry here when its move does not, else 0, whenever
//    the two are not both chosen. That is Spec.MlDsaEta.choose, and
//    pass_never_both proves the two are never both chosen in a run, where
//    the C's OR of two masked entries would differ from the model.
//  - eta_narrow, for every 16-bit entry: the code, and the bits of the
//    move from 5 up, which the passes for bits 5 to 9 read.
//  - eta_compact's three parts, the passes on 16-bit entries, the
//    conversion to 8-bit entries in the same bytes and the passes on 8-bit
//    entries, over every array of 962 entries, and in
//    mldsa_sign_samplers_padded over the padded form's 962 entries and 30
//    zero entries (docs/decisions.md 200): every read and write stays in
//    its array, and the passes on 8-bit entries stay under MLDS_ETA_SPAN. A pass whose bit is
//    nondeterministic makes every index symbolic, and cbmc passed 14.5 GB
//    after 46 minutes on that formula (docs/decisions.md 176).
// Spec.MlDsaEta.lastPasses_eq proves that the passes for bits 8 and 9 over
// their ranges give the first 256 positions of two whole passes
// (docs/decisions.md 308), Spec.MlDsaEta.etaFromStream_eq that the passes
// over the entries give RejBoundedPoly's loop, and bin/diff_mldsa holds
// mlds_eta_from_stream to Spec.MlDsa.rejBoundedStream (docs/decisions.md
// 176). mldsa_sign_ball proves SampleInBall's masked loop.

#include "harness.h"

#include "mldsa_sign_pack.c"

uint16_t nondet_u16(void);

static void eta_entry_step(void) {
    uint32_t z = nondet_u32() & 15U;
    uint32_t rejected = nondet_u32();
    __CPROVER_assume(rejected < MLDS_ETA_HALVES);
    uint32_t start = rejected;
    uint32_t entry = eta_entry(z, &rejected);
    if (z < 15) {
        __CPROVER_assert(rejected == start, "eta_entry: a kept half-byte leaves the count");
        __CPROVER_assert((entry & MLDS_ETA_CODE) == 5U - z % 5U,
                         "eta_entry: the code, the value plus 3");
        __CPROVER_assert(entry >> MLDS_ETA_MOVE_AT == start, "eta_entry: the move is the count");
    } else {
        __CPROVER_assert(rejected == start + 1, "eta_entry: a 15 adds 1 to the count");
        __CPROVER_assert(entry == 0, "eta_entry: a 15 writes no entry");
    }
}

// An entry eta_entry can write: 0, or a code from 1 to 5 and a move under
// 962.
static uint16_t nondet_entry(void) {
    uint16_t entry = nondet_u16();
    uint32_t code = entry & MLDS_ETA_CODE;
    __CPROVER_assume(entry == 0 || (code >= 1U && code <= 5U &&
                                    (uint32_t)entry >> MLDS_ETA_MOVE_AT < MLDS_ETA_HALVES));
    return entry;
}

// An 8-bit entry eta_narrow can write: 0, or a code from 1 to 5 and the
// move's bits from 5 up.
static uint8_t nondet_narrow(void) {
    uint8_t entry = nondet_u8();
    uint32_t code = entry & MLDS_ETA_CODE;
    __CPROVER_assume(entry == 0 || (code >= 1U && code <= 5U));
    return entry;
}

static void eta_choose_step(void) {
    uint16_t here = nondet_entry();
    uint16_t above = nondet_entry();
    unsigned at = MLDS_ETA_MOVE_AT + nondet_u32() % MLDS_ETA_WIDE_PASSES;
    int moves = above != 0 && ((above >> at) & 1U) != 0;
    int stays = here != 0 && ((here >> at) & 1U) == 0;
    __CPROVER_assume(!(moves && stays));
    uint32_t got = eta_choose(1U, here, above, at);
    uint32_t want = moves ? above : stays ? here : 0U;
    __CPROVER_assert(got == want, "eta_choose: Spec.MlDsaEta.choose");
}

static void eta_choose_narrow_step(void) {
    uint8_t here = nondet_narrow();
    uint8_t above = nondet_narrow();
    unsigned at = MLDS_ETA_MOVE_AT + nondet_u32() % (MLDS_ETA_PASSES - MLDS_ETA_WIDE_PASSES);
    int moves = above != 0 && ((above >> at) & 1U) != 0;
    int stays = here != 0 && ((here >> at) & 1U) == 0;
    __CPROVER_assume(!(moves && stays));
    uint32_t got = eta_choose_narrow(1U, here, above, at);
    uint32_t want = moves ? above : stays ? here : 0U;
    __CPROVER_assert(got == want, "eta_choose_narrow: Spec.MlDsaEta.choose");
}

static void eta_narrow_step(void) {
    uint16_t wide = nondet_entry();
    uint8_t narrow = eta_narrow(wide);
    __CPROVER_assert((narrow & MLDS_ETA_CODE) == (wide & MLDS_ETA_CODE), "eta_narrow: the code");
    __CPROVER_assert((uint32_t)narrow >> MLDS_ETA_MOVE_AT ==
                         ((uint32_t)wide >> MLDS_ETA_MOVE_AT) >> MLDS_ETA_WIDE_PASSES,
                     "eta_narrow: the move's bits from 5 up");
}

// eta_compact runs these three parts on one array of MLDS_ETA_ROOM 16-bit
// entries, whose bytes are at least MLDS_ETA_SPAN. Each part is proved here
// over an object of the size its parameter names. So the passes on 8-bit
// entries are held below MLDS_ETA_SPAN, which the bytes of the 16-bit
// entries alone would not show.
static void eta_passes_wide_step(void) {
    uint16_t entries[MLDS_ETA_ROOM] = {0};
    for (unsigned i = 0; i < MLDS_ETA_HALVES; i++) {
        entries[i] = nondet_u16();
    }
    eta_passes_wide(entries);
}

static void eta_entries_narrow_step(void) {
    uint16_t entries[MLDS_ETA_ROOM] = {0};
    for (unsigned i = 0; i < MLDS_ETA_HALVES; i++) {
        entries[i] = nondet_u16();
    }
    const uint8_t *narrow = eta_entries_narrow(entries);
    __CPROVER_assert(narrow == (const uint8_t *)entries,
                     "eta_entries_narrow: the 8-bit entries are in the same bytes");
}

static void eta_passes_narrow_step(void) {
    uint8_t entries[MLDS_ETA_SPAN];
    for (unsigned i = 0; i < MLDS_ETA_SPAN; i++) {
        entries[i] = nondet_u8();
    }
    eta_passes_narrow(entries);
}

int main(void) {
    eta_entry_step();
    eta_choose_step();
    eta_choose_narrow_step();
    eta_narrow_step();
    eta_passes_wide_step();
    eta_entries_narrow_step();
    eta_passes_narrow_step();
    return 0;
}
