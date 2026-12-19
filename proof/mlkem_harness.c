// Proves: the ML-KEM layer in mlkem.c — K-PKE assembly, the FIPS 203
// section 7.2 modulus check, and the Fujisaki-Okamoto wrapper with its
// branchless implicit-reject select — is memory-safe and UB-free over
// its whole fixed-size input domains: every seed pair, every hostile
// encapsulation key and message, every hostile decapsulation key and
// ciphertext, and every rank value. ML-KEM's inputs are fixed-size arrays
// at each rank, so the bound IS the domain and nothing sits outside it.
// Under -DCH_MLKEM_TWO_RANKS one run covers both ranks.
//
// The polynomial layer is stubbed to its pointer contracts with every
// output havocked to full-range int16 coefficients — a superset of
// anything the real functions produce. mlkem_poly_harness.c and the
// chained-product harnesses beside it prove the real layer over that
// same full range. The row sums and the two transforms are the exception
// (docs/decisions.md 344 and 345): the stub of the cache bounds its entries,
// as mlkem_mulcache_harness.c proves, the stub of the sums asserts the bounds
// of their operands and of the sums before each term, and bounds the sums
// after it, as mlkem_basemul_harness.c proves, and each transform's stub asserts
// the domain over which mlkem_ntt_layers_harness.c and
// mlkem_invntt_layers_harness.c prove it. So the sources of those inputs,
// the NTT, ByteDecode_12, SampleNTT, the noise, Decompress_du and the
// reduction of the sums, write within the bounds that
// mlkem_sums_reduce_harness.c and mlkem_poly_harness.c prove. Those bounds hold
// at one free coefficient index, watched, which main draws once: a stub
// bounds its output there and leaves every other coefficient free, a
// superset of what the real function writes, and an assertion at watched
// holds for each value watched takes, so for every coefficient. One read
// a call costs less than a bound on each of 256 coefficients, which took
// the formula past the memory of a 16 GB machine at ML-KEM-1024.
// The SHA-3 sponge is stubbed the same way (sha3_harness.c proves the
// real one), which widens every hash and XOF to an arbitrary function.
// All three calls in one main also proves keygen, encapsulation and
// decapsulation do not interfere through the module (it holds no
// state). The signed-overflow check stays on.
#include "harness.h"

#include "mlkem.c"

int16_t nondet_i16(void);
int32_t nondet_i32(void);
unsigned nondet_unsigned(void);

// Typed, fixed-index stores: filling through a byte pointer would make
// every store a whole-object update in the SSA (see mlkem_poly_harness.c).
static void havoc_poly(mlk_poly *p) {
    __CPROVER_assert(__CPROVER_w_ok(p, sizeof *p), "poly output writable");
    for (unsigned i = 0; i < 256; i++) {
        p->coeffs[i] = nondet_i16();
    }
}

// The coefficient index the bounds of the row sums are stated at.
static unsigned watched;

static void havoc_poly_watched(mlk_poly *p, int16_t low, int16_t high) {
    havoc_poly(p);
    __CPROVER_assume(p->coeffs[watched] >= low && p->coeffs[watched] <= high);
}

static void assert_poly_readable(const mlk_poly *p) {
    __CPROVER_assert(__CPROVER_r_ok(p, sizeof *p), "poly input readable");
}

// The transform takes coefficients within MLK_NTT_INPUT_MAX, the domain over which
// mlkem_ntt_layers_harness.c proves it keeps each inside int16, and ends with mlk_poly_reduce,
// which mlkem_sums_reduce_harness.c proves within MLK_SUMS_B_MAX from every input.
void mlk_poly_ntt(mlk_poly *p) {
    assert_poly_readable(p);
    __CPROVER_assert(p->coeffs[watched] >= -MLK_NTT_INPUT_MAX &&
                         p->coeffs[watched] <= MLK_NTT_INPUT_MAX,
                     "NTT input within MLK_NTT_INPUT_MAX");
    havoc_poly_watched(p, -MLK_SUMS_B_MAX, MLK_SUMS_B_MAX);
}

// The inverse takes coefficients within MLK_SUMS_R_MAX, the domain over which
// mlkem_invntt_layers_harness.c proves it keeps each inside int16.
void mlk_poly_invntt(mlk_poly *p) {
    assert_poly_readable(p);
    __CPROVER_assert(p->coeffs[watched] >= -MLK_SUMS_R_MAX && p->coeffs[watched] <= MLK_SUMS_R_MAX,
                     "inverse NTT input within MLK_SUMS_R_MAX");
    havoc_poly(p);
}

// The contract of mlk_poly_mulcache_compute, which mlkem_mulcache_harness.c proves: b within
// MLK_SUMS_B_MAX, and each entry of its cache within MLK_SUMS_B_ZETA_MAX. The bound is stated at
// entry watched >> 1, which names each entry as watched takes each value.
void mlk_poly_mulcache_compute(mlk_poly_mulcache *cache, const mlk_poly *b) {
    assert_poly_readable(b);
    __CPROVER_assert(__CPROVER_w_ok(cache, sizeof *cache), "cache writable");
    __CPROVER_assert(b->coeffs[watched] >= -MLK_SUMS_B_MAX && b->coeffs[watched] <= MLK_SUMS_B_MAX,
                     "each coefficient of b within MLK_SUMS_B_MAX");
    for (unsigned i = 0; i < 128; i++) {
        cache->coeffs[i] = nondet_i16();
    }
    __CPROVER_assume(cache->coeffs[watched >> 1] >= -MLK_SUMS_B_ZETA_MAX &&
                     cache->coeffs[watched >> 1] <= MLK_SUMS_B_ZETA_MAX);
}

// The contract of mlk_poly_basemul_sums, which mlkem_basemul_harness.c
// proves: the bounds of its operands, of b's cache and of the sums before
// term j, and the sums within j + 1 terms after it.
void mlk_poly_basemul_sums(mlk_poly_sums *sums, const mlk_poly *a, const mlk_poly *b,
                           const mlk_poly_mulcache *cache, unsigned j) {
    assert_poly_readable(a);
    assert_poly_readable(b);
    __CPROVER_assert(__CPROVER_r_ok(cache, sizeof *cache), "cache readable");
    __CPROVER_assert(cache->coeffs[watched >> 1] >= -MLK_SUMS_B_ZETA_MAX &&
                         cache->coeffs[watched >> 1] <= MLK_SUMS_B_ZETA_MAX,
                     "each entry of b's cache within MLK_SUMS_B_ZETA_MAX");
    __CPROVER_assert(__CPROVER_w_ok(sums, sizeof *sums), "sums writable");
    __CPROVER_assert(j < MLKEM_K_MAX, "a row holds at most MLKEM_K_MAX terms");
    __CPROVER_assert(a->coeffs[watched] >= 0 && a->coeffs[watched] <= MLK_SUMS_A_MAX,
                     "each coefficient of a within MLK_SUMS_A_MAX");
    __CPROVER_assert(b->coeffs[watched] >= -MLK_SUMS_B_MAX && b->coeffs[watched] <= MLK_SUMS_B_MAX,
                     "each coefficient of b within MLK_SUMS_B_MAX");
    int32_t before = (int32_t)j * MLK_SUMS_TERM_MAX;
    __CPROVER_assert(j == 0 ||
                         (sums->coeffs[watched] >= -before && sums->coeffs[watched] <= before),
                     "each sum within j terms before term j");
    for (unsigned i = 0; i < 256; i++) {
        sums->coeffs[i] = nondet_i32();
    }
    int32_t after = before + MLK_SUMS_TERM_MAX;
    __CPROVER_assume(sums->coeffs[watched] >= -after && sums->coeffs[watched] <= after);
}

// The contract of mlk_poly_sums_reduce, which mlkem_sums_reduce_harness.c
// proves: sums within MLKEM_K_MAX terms.
void mlk_poly_sums_reduce(mlk_poly *r, const mlk_poly_sums *sums) {
    __CPROVER_assert(__CPROVER_r_ok(sums, sizeof *sums), "sums readable");
    int32_t bound = MLKEM_K_MAX * MLK_SUMS_TERM_MAX;
    __CPROVER_assert(sums->coeffs[watched] >= -bound && sums->coeffs[watched] <= bound,
                     "each sum within MLKEM_K_MAX terms");
    havoc_poly_watched(r, -MLK_SUMS_R_MAX, MLK_SUMS_R_MAX);
}

void mlk_poly_add(mlk_poly *r, const mlk_poly *a, const mlk_poly *b) {
    assert_poly_readable(a);
    assert_poly_readable(b);
    havoc_poly(r);
}

void mlk_poly_sub(mlk_poly *r, const mlk_poly *a, const mlk_poly *b) {
    assert_poly_readable(a);
    assert_poly_readable(b);
    havoc_poly(r);
}

void mlk_poly_reduce(mlk_poly *p) {
    havoc_poly(p);
}

void mlk_poly_tomont(mlk_poly *p) {
    havoc_poly(p);
}

void mlk_poly_tobytes(uint8_t out[MLK_POLY_BYTES], const mlk_poly *p) {
    assert_poly_readable(p);
    __CPROVER_assert(__CPROVER_w_ok(out, MLK_POLY_BYTES), "tobytes output writable");
    fill_nondet(out, MLK_POLY_BYTES);
}

void mlk_poly_frombytes(mlk_poly *p, const uint8_t in[MLK_POLY_BYTES]) {
    __CPROVER_assert(__CPROVER_r_ok(in, MLK_POLY_BYTES), "frombytes input readable");
    havoc_poly_watched(p, 0, MLK_SUMS_A_MAX);
}

// The four stubs below also check that every rank mlkem.c passes is one
// the object holds, so mlk_rank is what reaches them.
void mlk_poly_compress_du(uint8_t *out, const mlk_poly *p, unsigned rank) {
    __CPROVER_assert(mlkem_rank_held(rank), "compress rank held");
    assert_poly_readable(p);
    __CPROVER_assert(__CPROVER_w_ok(out, mlk_poly_comp_du_bytes(rank)), "compress output writable");
    fill_nondet(out, mlk_poly_comp_du_bytes(rank));
}

void mlk_poly_decompress_du(mlk_poly *p, const uint8_t *in, unsigned rank) {
    __CPROVER_assert(mlkem_rank_held(rank), "decompress rank held");
    __CPROVER_assert(__CPROVER_r_ok(in, mlk_poly_comp_du_bytes(rank)), "decompress input readable");
    havoc_poly_watched(p, 0, MLK_NTT_INPUT_MAX);
}

void mlk_poly_compress(uint8_t *out, const mlk_poly *p, unsigned rank) {
    __CPROVER_assert(mlkem_rank_held(rank), "compress rank held");
    assert_poly_readable(p);
    __CPROVER_assert(__CPROVER_w_ok(out, mlk_poly_comp_bytes(rank)), "compress output writable");
    fill_nondet(out, mlk_poly_comp_bytes(rank));
}

void mlk_poly_decompress(mlk_poly *p, const uint8_t *in, unsigned rank) {
    __CPROVER_assert(mlkem_rank_held(rank), "decompress rank held");
    __CPROVER_assert(__CPROVER_r_ok(in, mlk_poly_comp_bytes(rank)), "decompress input readable");
    havoc_poly(p);
}

void mlk_poly_frommsg(mlk_poly *p, const uint8_t msg[32]) {
    __CPROVER_assert(__CPROVER_r_ok(msg, 32), "frommsg input readable");
    havoc_poly(p);
}

void mlk_poly_tomsg(uint8_t msg[32], const mlk_poly *p) {
    assert_poly_readable(p);
    __CPROVER_assert(__CPROVER_w_ok(msg, 32), "tomsg output writable");
    fill_nondet(msg, 32);
}

void mlk_sample_ntt(uint32_t cpu, mlk_poly *p, const uint8_t seed[32], uint8_t x0, uint8_t x1) {
    (void)cpu;
    (void)x0;
    (void)x1;
    __CPROVER_assert(__CPROVER_r_ok(seed, 32), "sample seed readable");
    havoc_poly_watched(p, 0, MLKEM_Q - 1);
}

void mlk_sample_cbd(uint32_t cpu, mlk_poly *p, const uint8_t seed[32], uint8_t nonce) {
    (void)cpu;
    (void)nonce;
    __CPROVER_assert(__CPROVER_r_ok(seed, 32), "sample seed readable");
    havoc_poly_watched(p, -MLK_ETA, MLK_ETA);
}

void sha3_256(const uint8_t *in, size_t n, uint8_t out[SHA3_256_LEN]) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(in, n), "sha3_256: input readable");
    __CPROVER_assert(__CPROVER_w_ok(out, SHA3_256_LEN), "sha3_256: output writable");
    fill_nondet(out, SHA3_256_LEN);
}

void sha3_512(const uint8_t *in, size_t n, uint8_t out[SHA3_512_LEN]) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(in, n), "sha3_512: input readable");
    __CPROVER_assert(__CPROVER_w_ok(out, SHA3_512_LEN), "sha3_512: output writable");
    fill_nondet(out, SHA3_512_LEN);
}

void shake256_init(shake *s) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "shake256_init: ctx writable");
    fill_nondet((uint8_t *)s, sizeof *s);
}

void shake_absorb(shake *s, const uint8_t *in, size_t n) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "shake_absorb: ctx writable");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(in, n), "shake_absorb: input readable");
}

void shake_squeeze(shake *s, uint8_t *out, size_t n) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "shake_squeeze: ctx writable");
    __CPROVER_assert(n == 0 || __CPROVER_w_ok(out, n), "shake_squeeze: output writable");
    fill_nondet(out, n);
}

#ifdef MLKEM_HARNESS_RANK
#define HARNESS_RANK() ((unsigned)MLKEM_HARNESS_RANK)
#else
#define HARNESS_RANK() nondet_unsigned()
#endif

int main(void) {
    watched = nondet_unsigned();
    __CPROVER_assume(watched < 256);
    uint8_t d[32];
    uint8_t z[32];
    uint8_t m[32];
    uint8_t ek[MLKEM_EK_LEN_MAX];
    uint8_t dk[MLKEM_DK_LEN_MAX];
    uint8_t ct[MLKEM_CT_LEN_MAX];
    uint8_t ss[MLKEM_SS_LEN];

    // Every rank value: mlk_rank maps each to one the object holds. A
    // harness that defines MLKEM_HARNESS_RANK runs that rank alone.
    fill_nondet(d, sizeof d);
    fill_nondet(z, sizeof z);
    mlkem_keygen_derand_rank(nondet_unsigned(), HARNESS_RANK(), ek, dk, d, z);

    fill_nondet(ek, sizeof ek);
    fill_nondet(m, sizeof m);
    (void)mlkem_encaps_derand_rank(nondet_unsigned(), nondet_u8(), HARNESS_RANK(), ct, ss, ek, m);

    fill_nondet(dk, sizeof dk);
    fill_nondet(ct, sizeof ct);
    mlkem_decaps_rank(nondet_unsigned(), nondet_u8(), HARNESS_RANK(), ss, ct, dk);
    return 0;
}
