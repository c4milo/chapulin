// The header of mlkem.c's copy for an x86-64 host object's sessions with
// CH_CPU_AVX2 (mlkem_avx2.c, docs/decisions.md 107). mlkem_avx2.c includes
// this header and then mlkem.c, so the copy is mlkem.c's own text compiled
// once more, as keccak_hw.h's copies are for the SHA-3 instructions.
//
// The copy leaves out mlkem.c's eight calls and defines its own three, the
// _avx2 calls mlkem.h declares, which take the session's ch_cfg.cpu first
// (docs/decisions.md 311). So the two copies define no name twice. Every
// other call keeps its name: the copy runs mlkem_poly.c, sha3.c and
// mlkem_vector.c as mlkem.c does. mlkem.h reads CH_MLKEM_AVX2_H: the copy
// takes its declarations of the _avx2 names and none of its entries.
#ifndef CH_MLKEM_AVX2_H
#define CH_MLKEM_AVX2_H

#ifndef CH_CPU_RUNTIME
#error "a copy for the AVX2 Keccak belongs to a host object (docs/decisions.md 107)"
#endif

#endif
