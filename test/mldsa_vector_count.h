// The calls bin/mldsa_runtime_test counts into mldsa_vector.c, the lanes
// of an arm64 host object's ML-DSA-87 NTT (docs/decisions.md 172).
// test/mldsa_vector_count.c defines the five entries of mldsa_vector.h,
// each as a count and a call to mldsa_poly.c's or mldsa_sign_poly.h's loop
// that computes the same value, and the binary links that file in place of
// mldsa_vector.c. So the library's other sources run unchanged, no lane
// instruction runs, and the test reads which calls of the signer and the
// verifier took the lanes.
//
// The names are this test's alone, as test/hash_runtime_count.h's are.
#ifndef CH_TEST_MLDSA_VECTOR_COUNT_H
#define CH_TEST_MLDSA_VECTOR_COUNT_H

#include <stdint.h>

#include "cpu_cfg.h"

// How many times the library called each entry of mldsa_vector.h.
typedef struct {
    unsigned long ntt;
    unsigned long invntt;
    unsigned long pointwise;
    // mld_vector_row: a call for each group of a row of A's products (docs/decisions.md 349).
    unsigned long row;
    // mld_vector_product_plus: the signer's z, one call for each polynomial of s1.
    unsigned long product_plus;
    // The calls among them that went to mldsa_avx512.h's sixteen lanes, which an x86-64 host
    // object runs where the value holds CH_CPU_AVX512 (docs/decisions.md 318).
    unsigned long avx512;
} mldsa_vector_calls;

// The calls of want that go to the sixteen lanes under cpu: on x86-64 every one of them for a
// value with CH_CPU_AVX512, and none for any other value (docs/decisions.md 318).
static inline unsigned long mldsa_vector_avx512_calls(uint32_t cpu, mldsa_vector_calls want) {
#ifdef __x86_64__
    if ((cpu & CH_CPU_AVX512) != 0) {
        return want.ntt + want.invntt + want.pointwise + want.row + want.product_plus;
    }
#endif
    (void)cpu;
    (void)want;
    return 0;
}

extern mldsa_vector_calls mldsa_vector_counted;

// How many times the library called mld_vector_eta_entries, which a host
// object holds (MLD_VECTOR_ETA, docs/decisions.md 313 and 317). The file
// defines it as a count and a call to mlds_eta_entries's loop.
extern unsigned long mldsa_eta_counted;

// How many times the library called mld_vector_eta_entries_avx2, which an x86-64 host object
// holds (docs/decisions.md 336). The file defines it as mld_vector_eta_entries is defined.
extern unsigned long mldsa_eta_avx2_counted;

// How many times the library called mld_vector_eta_coefficients, which a host object holds
// (MLD_VECTOR_ETA_PASSES, docs/decisions.md 319 and 321). The file defines it as a count and a
// loop that moves each kept entry down by its move.
extern unsigned long mldsa_eta_passes_counted;

// Whether the library made `entries` calls into RejBoundedPoly's entries under cpu, and as many
// into mld_vector_eta_coefficients for a value under which mld_vector_eta_passes_run holds, and
// none otherwise. On x86-64 the calls under such a value go to mld_vector_eta_entries_avx2, and
// the others to mld_vector_eta_entries.
int mldsa_eta_as_expected(uint32_t cpu, unsigned long entries);

// How many times the library called the round's lanes, which a host
// object holds (MLD_VECTOR_ROUND, docs/decisions.md 317 and 322). The file
// defines each as a count and the signer's scalar loop.
extern unsigned long mldsa_round_counted;

// How many times the library called mldsa_avx512.h's center, low check and hints, and its
// UseHint (docs/decisions.md 329). The file defines each as a count and the call of eight
// lanes or mldsa_poly.c's loop.
extern unsigned long mldsa_round_avx512_counted;
// A bit for each kind of those calls that ran: center 1, low check 2 and hints 4.
extern unsigned mldsa_round_avx512_kinds;
extern unsigned long mldsa_use_hint_avx512_counted;

// How many times the library called mld_vector_use_hint, NEON's UseHint (docs/decisions.md 355).
// The file defines it as a count and mldsa_poly.c's loop in an arm64 host object.
extern unsigned long mldsa_use_hint_neon_counted;

// How many times the library called mld_vector_invntt_center or mld_vector_invntt_freeze, and
// how many times mld_vector_center or mld_vector_freeze (docs/decisions.md 352).
extern unsigned long mldsa_invntt_finish_counted;
extern unsigned long mldsa_center_freeze_counted;

// Whether the round's lanes and those calls ran as a call with `signer` calls into the signer's
// lanes expects under cpu. The round's lanes run some calls in a host object when signer is not
// 0, and none otherwise. On x86-64 with CH_CPU_AVX512 the sixteen lanes run some round calls of
// each kind when signer is not 0, and hint_rows calls of UseHint. Under any other value or
// object they run none. On arm64 the signer's inverse NTTs end in mld_vector_invntt_center or
// mld_vector_invntt_freeze when signer is not 0, and it calls mld_vector_center and
// mld_vector_freeze never. On x86-64 it calls neither of the first two. On arm64 NEON's UseHint
// runs hint_rows times under every value, and in no other object.
int mldsa_round_as_expected(uint32_t cpu, unsigned long signer, unsigned long hint_rows);

#endif
