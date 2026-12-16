// The SHA-3 and SHAKE calls bin/mlkem_hw_equiv_test counts on each path, while each path runs its
// own code (docs/decisions.md 339). test/sha3_route_count.c compiles sha3.c with its four calls
// that run the permutation under second names, and defines the four as a count and a call.
// test/sha3_hw_route_count.c does the same for sha3_hw.c's four. The binary links the two files
// in place of sha3.c and sha3_hw.c. So it runs sha3_hw.c's instructions, and it reads which path
// each of ML-KEM's calls took.
//
// The names are this test's alone, as test/hash_runtime_count.h's are.
#ifndef CH_TEST_SHA3_ROUTE_COUNT_H
#define CH_TEST_SHA3_ROUTE_COUNT_H

// How many calls of sha3_256, sha3_512, shake_absorb and shake_squeeze ran on each path.
typedef struct {
    unsigned long portable;
    unsigned long hw;
} sha3_route_calls;

extern sha3_route_calls sha3_route_counted;

#endif
