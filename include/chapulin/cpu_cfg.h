// What a caller states about the CPU a session runs on: the bits of ch_cfg.cpu in a host object.
// cfg.h includes this header.
//
// It sits beside cfg.h for the reason srv_cfg.h does: cfg.h stood at 499 lines
// against the 500-line cap CLAUDE.md sets and make lint-size holds.
#ifndef CH_CPU_CFG_H
#define CH_CPU_CFG_H

// A host object compiles each fast path beside the portable code, and each session picks among
// them at init from ch_cfg.cpu, the caller's description of its CPU (docs/decisions.md 89). A
// build says it is one with -DCH_CPU_RUNTIME. The Makefile and build.zig pass it for a
// TRUST=webpki client, ROLE=server and ROLE=both when the compiler targets a host: arm64 or
// x86-64, NEON or SSE2 on a little-endian core, and unsigned __int128. A raw or ca client builds
// the portable object on every target, and so does every product on any other target. A source
// chooses between a host path and the portable code on CH_CPU_RUNTIME alone, never on an
// architecture macro, so CBMC and a firmware tree's own build get the portable code. Inside a
// host path an architecture macro picks the instruction set, as aes_hw.c picks the Arm or the x86
// AES instructions. This header reads them for two things: to stop a host object for a target
// that fails the test, and to name the bits its architecture defines.
#ifdef CH_CPU_RUNTIME
#if !defined(__aarch64__) && !defined(__x86_64__)
#error "CH_CPU_RUNTIME builds a host object, which targets arm64 or x86-64 (docs/decisions.md 89)"
#endif
#if (!defined(__ARM_NEON) && !defined(__SSE2__)) || !defined(__BYTE_ORDER__) ||                    \
    __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "CH_CPU_RUNTIME builds a host object, which needs NEON or SSE2 on a little-endian core"
#endif
#ifndef __SIZEOF_INT128__
#error "CH_CPU_RUNTIME builds a host object, which needs unsigned __int128"
#endif

// The bits of ch_cfg.cpu. The caller probes the CPU and sets the bits that describe it. chapulin
// probes nothing and writes no CPU state.
//
// CH_CPU_PROBED says the caller wrote the field on purpose. Every init call and ch_srv_check
// return CH_EINVAL, before they send anything, for a value without it, so a configuration that
// never set the field, 0, is refused.
//
// CH_CPU_CONSTANT_TIME_AES says the CPU has the AES and carry-less multiply instructions, and
// states that they run in constant time on it, at every width, in the mode the session's thread
// runs in. Arm's A64 reference lists AESE, AESD, AESMC, AESIMC, PMULL and PMULL2 as
// data-independent-time instructions while PSTATE.DIT is 1. Intel's DOIT list names AESENC,
// AESDEC, AESIMC, AESKEYGENASSIST, PCLMULQDQ, VAESENC and VPCLMULQDQ, which hold on Ice Lake,
// Gracemont and later parts while the operating system has set DOITM. The bit is the caller's
// statement, because the caller probes the CPU and sets the mode, and nothing here can check it.
// A session with the bit runs QUIC's Initial packets and their header protection on the
// instructions, and in a SUITE=aesgcm object it offers and prefers the AES-GCM suites in
// docs/decisions.md 80's order. A session without it runs neither instruction: Initial packets
// take the software AES, whose keys are public (INV-26), the session holds ChaCha20 alone, and
// init refuses a cipher_suites list that names an AES-GCM suite. A Retry tag takes the software
// AES whatever the bit says, and a traffic key never does (docs/decisions.md 81).
//
// CH_CPU_CONSTANT_TIME_MULTIPLY states that the widening multiply runs in constant time on the
// CPU, in that mode: MADD, UMULH, MUL and MULX are on the same two lists. On arm64 that needs a
// core with FEAT_DIT and a thread that has set PSTATE.DIT, and on x86-64 a part on the DOIT list
// and the DOITM policy of its operating system. On x86-64 the statement also covers AVX-512
// IFMA's 52-bit products, VPMADD52LUQ and VPMADD52HUQ. A session whose value holds
// CH_CPU_AVX512_IFMA beside this bit runs them on the key's primes and on a candidate signature
// in rsa_ifma_sign.c and rsa_ifma.c (docs/decisions.md 120), and on Poly1305's key in
// poly1305_ifma.c (docs/decisions.md 121). A session with the bit runs every
// operation built on ct.h's widening multiply on the native multiply, the _native copies
// widemul.h dispatches to, and X25519 on x25519_wide.c's field, whose 64x64->128 multiply the
// bit states as well. A session without it runs them on ct.h's 16x16 decomposition, the files
// under their own names, and X25519 on the 16-word field (docs/decisions.md 52, 87 and 89).
//
// CH_CPU_AVX2 says the CPU has AVX2 and its operating system saves the 256-bit registers, which a
// probe reads from CPUID and XGETBV, and CH_CPU_VAES that the CPU also has VAES and VPCLMULQDQ on
// those registers. Both are x86-64 bits, and each picks a kernel beside a path every x86-64 CPU
// runs. Neither states a timing. A session whose bit names instructions its CPU lacks faults on
// the first one.
// A session with CH_CPU_AVX2 computes a record's or a packet's ChaCha20 keystream eight blocks a
// pass in 256-bit vectors, and one without it on SSE2 (chacha20.c's use_avx2). With the bit beside
// CH_CPU_CONSTANT_TIME_MULTIPLY, whose statement covers the kernel's VPMULUDQ, a record's or a
// packet's Poly1305 runs a ciphertext of 512 bytes or more of whole blocks eight blocks at a time
// in four lanes, on poly1305_avx2.c's kernel, and without one of the two bits it takes the path
// that bit leaves (widemul.h's widemul_poly1305_avx2, docs/decisions.md 110), and
// CH_CPU_AVX512_IFMA, below, picks a 512-bit kernel ahead of each AVX2 one. CH_CPU_AVX2 also
// picks RSA verification's AVX2 kernel, which the RSA entry under CH_CPU_AVX512_IFMA below
// states beside the IFMA one. And in an object with the AES-GCM suites a session with
// CH_CPU_AVX2 hashes its transcript with SHA-384, and runs HMAC, HKDF and the key schedule over
// SHA-384, on sha512_avx2.c's kernel, which computes the message schedule four words to a
// 256-bit register, where one without the bit runs sha512_compress_blocks.c (sha512.h's
// sha512_on_instructions, docs/decisions.md 128). An object without the suites holds no such
// kernel, and a session's two certificate hashes take no ch_cfg.cpu and run
// sha512_compress_blocks.c in every host object. The
// kernel's instructions are adds, rotates, shifts, logic and byte shuffles by constant masks,
// so the bit states no timing for them, and it writes zero to ymm0 to ymm15 before it returns.
// The bit also runs keccak_avx2.c's Keccak on four states at once: ML-KEM's matrix and noise, and
// ML-DSA-87's matrix A and its signer's streams of y, s1 and s2. Its instructions are of the
// same kinds, and its entry for secret input wipes what it leaves (keccak_avx2.h,
// docs/decisions.md 107, 178, 309 and 312).
// A session with
// CH_CPU_VAES and CH_CPU_CONSTANT_TIME_AES runs AES-GCM's whole blocks two to a 256-bit register,
// unless CH_CPU_AVX512 below runs the whole AEAD, and one with the AES bit alone on the 128-bit
// instructions (gcm_vaes.h's gcm_use_vaes): the AES bit's statement covers the 256-bit forms, and
// CH_CPU_VAES without it runs nothing. No bit turns
// the 128-bit vector ChaCha20 off: every arm64 CPU has NEON and every x86-64 CPU SSE2
// (docs/decisions.md 82, 89 and 90).
//
// CH_CPU_AVX512_IFMA says the CPU has AVX-512F and AVX-512 IFMA, which CPUID leaf 7 reports in
// bits 16 and 21 of EBX, and that its operating system saves the opmask registers and the 512-bit
// registers, which XGETBV reports in bits 5 to 7 of XCR0. A probe reads the IFMA bit itself: a
// CPU can have AVX-512F without IFMA. It is an x86-64 bit, and like CH_CPU_AVX2 it states
// presence alone and no timing. Four kernels read it:
//   - RSA verification, whose inputs are all public. rsa_mont.c's rsa_vp1_cpu sends the
//     verifiers' public operation to rsa_ifma.c for an odd modulus of 2,048 bits or more whose
//     bit length is a multiple of 64. A session with CH_CPU_AVX2 and without this bit sends the
//     same moduli to rsa_avx2.c, and every session sends any other modulus to rsa_mont64.c.
//     x509.c verifies the chain links of TRUST=ca-rsa with rsa_pss_verify, which takes no cpu,
//     so they run rsa_mont64.c whatever the two bits say. rsa_ifma.c runs the public operation
//     in digits of 52 bits, eight to a 512-bit register, on VPMADD52LUQ and VPMADD52HUQ, and
//     rsa_avx2.c in digits of 28 bits, or 27 above 3,072 bits, four to a 256-bit register, on
//     VPMULUDQ, whose operands are public, so it needs no CH_CPU_CONSTANT_TIME_MULTIPLY. Each
//     writes the bytes rsa_mont64.c writes: a session with either bit computes what a session
//     with neither computes (docs/decisions.md 119 and 122).
//   - RSA signing, with CH_CPU_CONSTANT_TIME_MULTIPLY beside it, whose statement covers those
//     52-bit products: rsa_sign64.c computes a server's two exponentiations on rsa_ifma_sign.c
//     and checks each signature on rsa_ifma.c through rsa_vp1_cpu, and after each call wipes
//     the stack below it and the 512-bit and mask registers (docs/decisions.md 120). Without
//     the multiply bit a session signs on rsa_sign64.c's window, whatever this bit says.
//   - ChaCha20: a record's or a packet's keystream runs sixteen blocks a pass in 512-bit vectors
//     on chacha20_avx512.c, whose adds, exclusive-ors and rotations need no statement, in place
//     of the AVX2 kernel (chacha20.c's use_avx512).
//   - Poly1305, with CH_CPU_CONSTANT_TIME_MULTIPLY beside it: a ciphertext of 512 bytes or more
//     of whole blocks runs sixteen blocks at a time in eight lanes on poly1305_ifma.c, on IFMA's
//     52-bit products, whose timing the multiply bit states, in place of the AVX2 kernel
//     (widemul.h's widemul_poly1305_ifma).
// The ChaCha20 and Poly1305 kernels hold the key's values in 512-bit registers and zero every
// vector register and k1 to k7 before they return (avx512_wipe.h, docs/decisions.md 121).
//
// CH_CPU_AVX512 says the CPU has AVX-512F, AVX-512BW and AVX-512VL, which CPUID leaf 7 reports in
// bits 16, 30 and 31 of EBX, and VAES and VPCLMULQDQ, which it reports in bits 9 and 10 of ECX
// and which AVX-512F extends to the 512-bit registers, and that its operating system saves the
// opmask registers and the 512-bit registers. It is an x86-64 bit, and like CH_CPU_AVX2 it
// states presence alone and no timing. Two kernels read it:
//   - AES-GCM, beside CH_CPU_VAES and CH_CPU_CONSTANT_TIME_AES: a schedule's whole seal and open
//     run four blocks to a 512-bit register on gcm_avx512_kernel.c, in one call each
//     (gcm_avx512.h's gcm_use_avx512, docs/decisions.md 130). The AES bit's statement covers the
//     512-bit VAESENC and VPCLMULQDQ, as it covers the 256-bit forms. Where the AES bit puts
//     QUIC's Initial keys on the instructions, their packets run on the kernel too.
//   - The four-way Keccak, beside CH_CPU_AVX2: its permutation runs on keccak_avx512.c, whose
//     exclusive ORs, rotations and chi on VPTERNLOGQ and VPROLQ need no statement, in place of
//     keccak_avx2.c's form. It serves ML-DSA-87's matrix A and its signer's secret streams y, s1
//     and s2, and ML-KEM's matrix and noise (keccak_avx2.h, docs/decisions.md 311 and 312).
// Without CH_CPU_AVX2 it picks no Keccak, and without the other two bits no AES-GCM kernel. The bit
// stands apart from CH_CPU_AVX512_IFMA, so a caller can leave it clear and keep the IFMA kernels:
// on an Ice Lake server the AES-GCM kernel's seal measured only level with OpenSSL's, and on a
// Xeon Platinum 8573C the first record after a quiet period took up to 3.6 times as long as later
// ones. A caller who leaves it clear for that cost also runs the four-way Keccak on its slower
// AVX2 form (docs/performance.md). Each of gcm_avx512.c's entries, and keccak_avx2_shake256 after
// the AVX-512VL form, zeros every vector register and k1 to k7, and wipes the stack below it
// (gcm_avx512.h, keccak_avx2.h).
//
// CH_CPU_CONSTANT_TIME_SHA256, CH_CPU_CONSTANT_TIME_SHA512 and CH_CPU_CONSTANT_TIME_SHA3 each say
// the CPU has the instructions of one hash, and state that they run in constant time on it, in
// the mode the session's thread runs in, as CH_CPU_CONSTANT_TIME_AES states for AES: a hash reads
// HMAC keys and traffic secrets (docs/decisions.md 93).
//   - The SHA-256 bit names FEAT_SHA256 on arm64: SHA256H, SHA256H2, SHA256SU0 and SHA256SU1. On
//     x86-64 it names the SHA extensions with SSSE3 and SSE4.1: SHA256RNDS2, SHA256MSG1 and
//     SHA256MSG2, and the PSHUFB, PALIGNR and PBLENDW that order the bytes and the state beside
//     them, so a probe reads all three from CPUID.
//   - The SHA-512 bit names FEAT_SHA512: SHA512H, SHA512H2, SHA512SU0 and SHA512SU1.
//   - The SHA-3 bit names FEAT_SHA3: EOR3, RAX1, XAR and BCAX.
// The last two are arm64 bits: no x86-64 CPU this tree targets has SHA-512 instructions, and
// x86-64 has no Keccak instruction. Arm's list of data-independent-time instructions under
// PSTATE.DIT names all twelve arm64 instructions, and Intel's DOIT list names the six x86-64
// ones. As with the AES bit, the statement is the caller's.
// A session passes its ch_cfg.cpu to every hash call it makes for its transcript, its key schedule
// and its record and packet keys. Under TRUST=webpki it also passes the value to the hash and the
// binding of its tickets (webpki_ticket.h). Each call goes through the entries that end sha256.h,
// sha512.h, hkdf.h, keysched.h and transcript.h. With CH_CPU_CONSTANT_TIME_SHA256 those entries run
// SHA-256, and HMAC, HKDF and the key schedule over it, on the instructions (sha256_hw.c,
// hash_hw.h), and without it on sha256.c. With CH_CPU_CONSTANT_TIME_SHA512 an arm64 session runs
// SHA-384, the hash of TLS_AES_256_GCM_SHA384, and HMAC, HKDF and the key schedule over it on the
// SHA-512 instructions (sha512_hw.c), and without it on sha512.c. Each hash follows its own bit
// alone. A session whose bit names instructions its CPU lacks faults on the first one. With
// CH_CPU_CONSTANT_TIME_SHA3 an arm64 session runs SHA-3, SHAKE and ML-KEM's hashes on the SHA-3
// instructions (sha3_hw.c, keccak_hw.h) where the object holds them, which is where clang compiled
// it (CH_KECCAK_INSTRUCTIONS below), and on sha3.c everywhere else but where CH_CPU_BMI1 below
// picks sha3_hw.c's x86-64 copy. Beside CH_CPU_CONSTANT_TIME_AES
// it also runs AES-GCM on gcm_arm64_eor3.c, whose GHASH sums three values with EOR3, in place of
// gcm_arm64.c (docs/decisions.md 158). A hash call that takes no value
// runs no hash instruction in any object: a certificate's, a signature's and the DRBG's are such
// calls, and they run sha256.c, sha512.c and sha3.c.
// No bit picks what sha512.c runs. In a host object its calls compress on
// sha512_compress_blocks.c, plain C whose operations are 64-bit adds, rotates, shifts and logic,
// for the calls that take no value and for a session whose value does not send its SHA-384 to
// sha512_hw.c: the SHA-512 bit on arm64, and CH_CPU_AVX2 on x86-64, above. They wipe the stack
// that function used (docs/decisions.md 127). sha512_compress.c is a device object's.
//
// CH_CPU_BMI2_ADX says the CPU has BMI2 and ADX, which CPUID leaf 7 reports in bits 8 and 19 of
// EBX: MULX, a 64x64->128 multiply that writes no flag, and ADCX and ADOX, two adds with carry
// that each read and write one flag. It is an x86-64 bit, and like CH_CPU_AVX2 it states presence
// alone and no timing. With CH_CPU_CONSTANT_TIME_MULTIPLY beside it, whose statement covers
// MULX's products, an X25519 shared secret runs on x25519_adx.c's field of four 64-bit words, in
// place of x25519_wide.c's five 51-bit words (widemul.h's widemul_x25519_cpu). A public key
// still runs on x25519_wide.c's table (docs/decisions.md 165). With the multiply bit beside it,
// P-256's scalar multiplications, point decode, affine conversion and curve check run on
// p256_adx.h's copy of the wide files, whose products and squares are MULX's (widemul_p256.h's
// widemul_p256_adx). An ECDSA P-256 verification reads public inputs alone, so the bit by itself
// runs it on that copy (p256.h's p256_ecdsa_verify_cpu, docs/decisions.md 171).
//
// CH_CPU_BMI1 says the CPU has BMI1, which CPUID leaf 7 reports in bit 3 of EBX: ANDN, which
// writes the AND of one operand's complement and a second operand to a third register. It is an
// x86-64 bit, and like CH_CPU_AVX2 it states presence alone and no timing. With CH_CPU_BMI2_ADX
// beside it, whose BMI2 gives RORX, a rotation to a third register, a session's SHA-3 and SHAKE
// calls run on sha3_hw.c's x86-64 copy of sha3.c (sha3.h's sha3_on_instructions). That copy's
// Keccak-f[1600] computes FIPS 202's chi on ANDN, and the rest of the object runs on any x86-64
// CPU (docs/decisions.md 217). ML-DSA-87 passes the session's value to its hashes, so its SHAKE
// calls run there. ML-KEM's hashes take no value, and run sha3.c whatever the two bits say.
//
// CH_CPU_CONSTANT_TIME_EOR3 says an arm64 CPU has FEAT_SHA3 and states that EOR3, one of its
// four instructions, runs in constant time in the thread's mode, as the SHA-3 bit states for all
// four. Beside CH_CPU_CONSTANT_TIME_AES it runs AES-GCM on gcm_arm64_eor3.c, as the SHA-3 bit does.
// It and the SHA-3 bit also run ML-KEM's matrix and ML-DSA-87's A on keccak_neon.c's three
// states, in every arm64 host object: two in NEON on all four instructions and one in general
// registers. Each matrix comes from a public seed, so that path needs the instructions and no
// timing statement (docs/decisions.md 343). Without the SHA-3 bit, this bit also runs the secret
// streams of ML-DSA-87's signer and of K-PKE's noise on the three states, in the form whose one
// SHA-3 instruction is EOR3 (docs/decisions.md 347 and 357), or with CH_CPU_SVE2 in the form of
// CH_CPU_SVE2's paragraph below. The bit picks nothing else. So a caller on an Arm Neoverse N2,
// whose SHA-3 instructions run one Keccak state 1.8 times slower than its general registers, sets
// this bit and leaves the SHA-3 bit clear: every other Keccak runs in general registers, and
// AES-GCM keeps EOR3 (docs/decisions.md 240 and 244).
//
// CH_CPU_SVE2 says an arm64 CPU has SVE2, which Linux reports in AT_HWCAP2 as HWCAP2_SVE2. Like
// CH_CPU_AVX2 it states presence alone and no timing. A session with it runs ChaCha20 on
// chacha20_sve2.c, the NEON path with each XOR and rotation as one XAR, where clang or gcc 14 and
// later built the object (CH_CHACHA20_SVE2, chacha20_sve2.h, docs/decisions.md 242). Beside
// CH_CPU_CONSTANT_TIME_EOR3 and without the SHA-3 bit, it runs the secret streams of the three
// Keccak states on keccak_neon_permute_x3_sve2: rho on SVE2's XAR and half of chi on its BCAX,
// where the same compilers built the object (CH_KECCAK_SVE2, keccak_neon.h, docs/decisions.md
// 359). The bit picks nothing else.
//
// CH_CPU_DEFINED holds the bits this object defines for its architecture. Every init call and
// ch_srv_check refuse a value with any other bit: CH_CPU_AVX2, CH_CPU_VAES, CH_CPU_AVX512_IFMA,
// CH_CPU_AVX512, CH_CPU_BMI2_ADX or CH_CPU_BMI1 on arm64, CH_CPU_CONSTANT_TIME_SHA512,
// CH_CPU_CONSTANT_TIME_SHA3, CH_CPU_SVE2 or CH_CPU_CONSTANT_TIME_EOR3 on x86-64, or a bit a later
// release adds. A caller written before such
// a release leaves the new bit clear and runs the slower path. A defined bit for instructions the
// object never runs, such as CH_CPU_CONSTANT_TIME_AES in an object that carries no AES, still
// describes the CPU, and init accepts it. An AES key schedule keeps the low two bytes of the value,
// which hold CH_CPU_VAES, CH_CPU_CONSTANT_TIME_AES and CH_CPU_AVX512, the bits gcm_use_vaes and
// gcm_use_avx512 read on x86-64, and CH_CPU_CONSTANT_TIME_SHA3 and CH_CPU_CONSTANT_TIME_EOR3, the
// bits gcm_use_eor3 reads beside the AES bit on arm64 (aes_schedule.h).
#define CH_CPU_PROBED 0x01U
#define CH_CPU_CONSTANT_TIME_AES 0x02U
#define CH_CPU_CONSTANT_TIME_MULTIPLY 0x04U
#define CH_CPU_AVX2 0x08U
#define CH_CPU_VAES 0x10U
#define CH_CPU_CONSTANT_TIME_SHA256 0x20U
#define CH_CPU_CONSTANT_TIME_SHA512 0x40U
#define CH_CPU_CONSTANT_TIME_SHA3 0x80U
#define CH_CPU_AVX512_IFMA 0x100U
#define CH_CPU_AVX512 0x200U
#define CH_CPU_BMI2_ADX 0x400U
#define CH_CPU_BMI1 0x800U
#define CH_CPU_SVE2 0x1000U
#define CH_CPU_CONSTANT_TIME_EOR3 0x2000U
#ifdef __x86_64__
#define CH_CPU_DEFINED                                                                             \
    (CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_AES | CH_CPU_CONSTANT_TIME_MULTIPLY | CH_CPU_AVX2 |      \
     CH_CPU_VAES | CH_CPU_CONSTANT_TIME_SHA256 | CH_CPU_AVX512_IFMA | CH_CPU_AVX512 |              \
     CH_CPU_BMI2_ADX | CH_CPU_BMI1)
#else
#define CH_CPU_DEFINED                                                                             \
    (CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_AES | CH_CPU_CONSTANT_TIME_MULTIPLY |                    \
     CH_CPU_CONSTANT_TIME_SHA256 | CH_CPU_CONSTANT_TIME_SHA512 | CH_CPU_CONSTANT_TIME_SHA3 |       \
     CH_CPU_SVE2 | CH_CPU_CONSTANT_TIME_EOR3)
#endif

// Whether the object holds Keccak on the SHA-3 instructions, which CH_CPU_CONSTANT_TIME_SHA3
// then picks: an arm64 host object that clang compiled. A round of Keccak-f[1600] keeps 32
// values in arm64's 32 vector registers, and a compiler that needs a 33rd writes a lane of the
// state to a stack slot of its choosing, which no wipe written in C clears. Apple clang 21,
// clang 18 and clang 23 keep all 32 in registers, and gcc 13 does not (sha3_hw.c,
// docs/decisions.md 99). In an object another compiler built, the bit describes the CPU and
// picks nothing.
#if defined(__aarch64__) && defined(__clang__)
#define CH_KECCAK_INSTRUCTIONS
#endif
#endif // CH_CPU_RUNTIME

#endif
