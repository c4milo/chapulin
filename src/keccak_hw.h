// The names of sha3.c's copy for a host object's sessions on a faster Keccak-f[1600]
// (-DCH_CPU_RUNTIME): on arm64 the CPU's SHA-3 instructions (docs/decisions.md 99), and on x86-64
// FIPS 202's chi on BMI1's ANDN, with BMI2's RORX (docs/decisions.md 217). sha3_hw.c includes
// this header and then sha3.c, so the copy is the same source text as sha3.c under its own names,
// compiled once more, as hash_hw.h's copies are for SHA-2.
//
// The renames give every function sha3.c defines outside its translation unit a second name, the
// first with _hw after it, so the two copies define no name twice. They rename the declarations
// sha3.h gives as well as the definitions. sha3.h's _cpu calls run the _hw names for a session
// whose ch_cfg.cpu puts its SHA-3 there, and sha3.c under its own names for any other. ML-KEM
// holds no copy of its own: mlkem.c and mlkem_sample.c hand the session's value to those _cpu
// calls (docs/decisions.md 339).
//
// Every name sha3.c defines outside its unit is here. A name left out is defined by both copies,
// and the link of the object refuses it. sha3.h reads CH_KECCAK_HW_H: the copy takes its
// declarations of the _hw names and none of its _cpu calls, whose two arms the renames would send
// to one path.
#ifndef CH_KECCAK_HW_H
#define CH_KECCAK_HW_H

#ifndef CH_CPU_RUNTIME
#error "a copy on a faster Keccak belongs to a host object (docs/decisions.md 99)"
#endif

#define sha3_256 sha3_256_hw
#define sha3_512 sha3_512_hw
#define shake128_init shake128_init_hw
#define shake256_init shake256_init_hw
#define shake128_init_public shake128_init_public_hw
#define shake_absorb shake_absorb_hw
#define shake_squeeze shake_squeeze_hw

#endif
