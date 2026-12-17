// The one rule for the stand-ins of mlkem_avx2.c's three calls, which bin/x86_kernels_test
// (test/x86_kernels_count.c) and bin/hash_runtime_test (test/hash_runtime_mlkem.h) link in that
// file's place (docs/decisions.md 339).
//
// Each stand-in runs mlkem.c's own call with CH_CPU_AVX2 cleared. That call dispatches on the
// value again (mlkem_matrix_on_avx2, mlkem.h). Where the dispatch reads a bit other than
// CH_CPU_AVX2, the call comes back to the stand-in, and the two calls then call each other
// without end. test/violations/inv48-mlkem-entries-read-vaes-bit makes that edit, and the
// nightly shard that ran it stopped at its time limit. So each stand-in calls
// mlkem_stand_in_enter first and mlkem_stand_in_leave last, and a second entry stops the binary.
//
// The stop is __builtin_trap, which gcc and clang give with no header: a clang-tidy pass reads
// test/x86_kernels_count.c freestanding, with no <stdio.h> or <stdlib.h>.
#ifndef CH_TEST_MLKEM_STAND_IN_H
#define CH_TEST_MLKEM_STAND_IN_H

static int mlkem_stand_in_entered;

static inline void mlkem_stand_in_enter(void) {
    if (mlkem_stand_in_entered) {
        __builtin_trap();
    }
    mlkem_stand_in_entered = 1;
}

static inline void mlkem_stand_in_leave(void) {
    mlkem_stand_in_entered = 0;
}

#endif
