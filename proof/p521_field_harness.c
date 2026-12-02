// Proves, for p521_field.c, CONCRETE (real bodies, no stub):
//
//   memory safety and absence of UB in every public routine, over fully
//   nondet words, a superset of the "below p" contract, in the distinct
//   and aliased shapes a point routine calls them in;
//
//   functional equivalence of every masked choice to a reference that
//   writes the same choice as a branch: add_words and sub_words against a
//   reference that carries and borrows through comparisons, reduce_once
//   against `if (value >= p) subtract`, select_words and p521_fe_cswap
//   against `if (mask)`, and the three predicates against `==`;
//
//   the field contract on the linear routines: given elements below p,
//   p521_fe_add and p521_fe_sub leave an element below p;
//
//   the fold of a product: for every 34 words at or below (p - 1)^2,
//   reduce_product writes the element below p that is the sum of the
//   bits below bit 521 and the bits above it, less p when that sum is at
//   or above p. 2^521 is 1 modulo p, so that element is the product modulo
//   p. Nothing here multiplies, so the solver reads it as additions;
//
//   the byte marshalling round trip, over any 66 bytes whose bits 528 to
//   543 the words leave zero.
//
// Not proven here. mul_words' value: equality of two multipliers is the
// hard SAT instance (docs/proofs.md), so the schoolbook product is proven
// memory-safe and UB-free over full-range words, and its value rests on
// test/p521_test.c's vectors and on the differential against
// spec/lean/Spec/P521.lean. Its uint64 carry chain, that no accumulation
// wraps and that each row's carry fits one word, is
// proof/p521_mul_harness.c's lemma.
//
// Not unrolled: p521_fe_inv's 524 squarings and 13 products, which never
// leave symex. Its body is p521_fe_mul and sqr_times, both proven above,
// and it reads no memory at an index a value decides.
#include "harness.h"

#include "p521_field.c"

uint32_t nondet_u32(void);

#define PRODUCT_WORDS (2 * P521_FE_WORDS)

// (p - 1)^2 = 2^1042 - 2^523 + 4, least significant word first: the
// largest product of two elements below p.
static const uint32_t PRODUCT_MAX[PRODUCT_WORDS] = {
    0x00000004, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0xfffff800, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
    0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
    0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0x0003ffff, 0x00000000};

// Fully nondet words, stored through the object's own type
// (docs/proofs.md). No index in p521_field.c depends on a word value, so
// safety must hold for every one of them.
static void fe_nondet(p521_fe *f) {
    for (size_t i = 0; i < P521_FE_WORDS; i++) {
        f->word[i] = nondet_u32();
    }
}

static void words_nondet(uint32_t v[P521_FE_WORDS]) {
    for (size_t i = 0; i < P521_FE_WORDS; i++) {
        v[i] = nondet_u32();
    }
}

static int words_same(const uint32_t a[P521_FE_WORDS], const uint32_t b[P521_FE_WORDS]) {
    for (size_t i = 0; i < P521_FE_WORDS; i++) {
        if (a[i] != b[i]) {
            return 0;
        }
    }
    return 1;
}

// The reference arithmetic: the same operations written with comparisons
// and branches instead of high words and masks.
static uint32_t ref_add(uint32_t o[P521_FE_WORDS], const uint32_t a[P521_FE_WORDS],
                        const uint32_t b[P521_FE_WORDS]) {
    uint32_t carry = 0;
    for (size_t i = 0; i < P521_FE_WORDS; i++) {
        uint32_t sum = a[i] + b[i];
        uint32_t out = (sum < a[i]) ? 1U : 0U;
        sum += carry;
        if (sum < carry) {
            out = 1U;
        }
        o[i] = sum;
        carry = out;
    }
    return carry;
}

static uint32_t ref_sub(uint32_t o[P521_FE_WORDS], const uint32_t a[P521_FE_WORDS],
                        const uint32_t b[P521_FE_WORDS]) {
    uint32_t borrow = 0;
    for (size_t i = 0; i < P521_FE_WORDS; i++) {
        uint32_t diff = a[i] - b[i];
        uint32_t out = (a[i] < b[i]) ? 1U : 0U;
        if (diff < borrow) {
            out = 1U;
        }
        o[i] = diff - borrow;
        borrow = out;
    }
    return borrow;
}

// 2p = 2^522 - 2, least significant word first.
static const uint32_t TWO_P[P521_FE_WORDS] = {
    0xfffffffe, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
    0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
    0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0x000003ff};

// 1 when the words are below p, which is ref_sub's borrow.
static uint32_t ref_below_p(const uint32_t a[P521_FE_WORDS]) {
    uint32_t discard[P521_FE_WORDS];
    return ref_sub(discard, a, P);
}

// 1 when t is at or below (p - 1)^2, compared from the top word down.
static int ref_product_in_range(const uint32_t t[PRODUCT_WORDS]) {
    for (size_t i = PRODUCT_WORDS; i-- > 0;) {
        if (t[i] != PRODUCT_MAX[i]) {
            return t[i] < PRODUCT_MAX[i];
        }
    }
    return 1;
}

static void prove_word_arithmetic(void) {
    uint32_t a[P521_FE_WORDS];
    uint32_t b[P521_FE_WORDS];
    uint32_t got[P521_FE_WORDS];
    uint32_t want[P521_FE_WORDS];

    words_nondet(a);
    words_nondet(b);
    add_words(got, a, b);
    (void)ref_add(want, a, b);
    __CPROVER_assert(words_same(got, want), "add_words: words match the reference");

    words_nondet(a);
    words_nondet(b);
    uint32_t borrow_mask = sub_words(got, a, b);
    uint32_t ref_borrow = ref_sub(want, a, b);
    __CPROVER_assert(words_same(got, want), "sub_words: words match the reference");
    __CPROVER_assert(borrow_mask == (ref_borrow ? UINT32_MAX : 0),
                     "sub_words: the borrow comes back as a whole mask");

    words_nondet(a);
    words_nondet(b);
    uint32_t mask = nondet_u32();
    __CPROVER_assume(mask == 0 || mask == UINT32_MAX);
    select_words(got, a, b, mask);
    __CPROVER_assert(words_same(got, mask ? a : b), "select_words: takes the masked side");

    p521_fe x;
    p521_fe y;
    p521_fe before_x;
    p521_fe before_y;
    fe_nondet(&x);
    fe_nondet(&y);
    before_x = x;
    before_y = y;
    p521_fe_cswap(&x, &y, mask);
    __CPROVER_assert(words_same(x.word, mask ? before_y.word : before_x.word),
                     "p521_fe_cswap: first operand");
    __CPROVER_assert(words_same(y.word, mask ? before_x.word : before_y.word),
                     "p521_fe_cswap: second operand");
}

static void prove_reduce_once(void) {
    uint32_t t[P521_FE_WORDS];
    uint32_t got[P521_FE_WORDS];
    uint32_t want[P521_FE_WORDS];
    words_nondet(t);

    uint32_t below = ref_sub(want, t, P);
    reduce_once(got, t);
    __CPROVER_assert(words_same(got, below ? t : want),
                     "reduce_once: subtracts p exactly when the value is at or above it");
    uint32_t discard[P521_FE_WORDS];
    __CPROVER_assert(!ref_sub(discard, t, TWO_P) || ref_below_p(got),
                     "reduce_once: a value below 2p lands below p");
}

// reduce_product over any 34 words at or below (p - 1)^2: the answer is
// below p, and it is low + high, or low + high - p.
static void prove_reduce_product(void) {
    uint32_t t[PRODUCT_WORDS];
    uint32_t got[P521_FE_WORDS];
    for (size_t i = 0; i < PRODUCT_WORDS; i++) {
        t[i] = nondet_u32();
    }
    __CPROVER_assume(ref_product_in_range(t));

    uint32_t low[P521_FE_WORDS];
    uint32_t high[P521_FE_WORDS];
    uint32_t sum[P521_FE_WORDS];
    uint32_t less_p[P521_FE_WORDS];
    for (size_t i = 0; i < P521_FE_WORDS; i++) {
        low[i] = t[i];
        high[i] = (t[P521_FE_WORDS - 1 + i] >> 9) | (t[P521_FE_WORDS + i] << 23);
    }
    low[P521_FE_WORDS - 1] &= 0x1ffU;
    __CPROVER_assert(ref_add(sum, low, high) == 0, "the fold carries out of no word");
    (void)ref_sub(less_p, sum, P);

    reduce_product(got, t);
    __CPROVER_assert(ref_below_p(got), "reduce_product: the answer is an element");
    __CPROVER_assert(words_same(got, sum) || words_same(got, less_p),
                     "reduce_product: the answer is the fold, less p at most once");
}

static void prove_predicates(void) {
    p521_fe a;
    p521_fe b;
    fe_nondet(&a);
    fe_nondet(&b);

    int zero = 1;
    int same = 1;
    for (size_t i = 0; i < P521_FE_WORDS; i++) {
        if (a.word[i] != 0) {
            zero = 0;
        }
        if (a.word[i] != b.word[i]) {
            same = 0;
        }
    }
    __CPROVER_assert(p521_fe_zero_mask(&a) == (zero ? UINT32_MAX : 0),
                     "p521_fe_zero_mask: all ones for zero and nothing else");
    __CPROVER_assert(p521_fe_equal_mask(&a, &b) == (same ? UINT32_MAX : 0),
                     "p521_fe_equal_mask: all ones for equal words and nothing else");
    __CPROVER_assert(p521_fe_reduced_mask(&a) == (ref_below_p(a.word) ? UINT32_MAX : 0),
                     "p521_fe_reduced_mask: all ones below p and nothing else");
}

// The linear routines keep the field's contract: elements in, an element
// out.
static void prove_field_contract(void) {
    p521_fe a;
    p521_fe b;
    p521_fe o;
    fe_nondet(&a);
    fe_nondet(&b);
    __CPROVER_assume(ref_below_p(a.word));
    __CPROVER_assume(ref_below_p(b.word));

    p521_fe_add(&o, &a, &b);
    __CPROVER_assert(ref_below_p(o.word), "p521_fe_add: the sum is an element");
    p521_fe_sub(&o, &a, &b);
    __CPROVER_assert(ref_below_p(o.word), "p521_fe_sub: the difference is an element");
}

// Every routine again over unconstrained words, in the aliasing shapes a
// point routine uses. No assertion on the values: this is the memory
// safety and UB proof, and it must hold for words no contract allows.
static void prove_safety(void) {
    p521_fe a;
    p521_fe b;
    p521_fe o;

    fe_nondet(&a);
    fe_nondet(&b);
    p521_fe_add(&o, &a, &b);
    p521_fe_add(&a, &a, &b); // o == a
    fe_nondet(&a);
    p521_fe_add(&a, &a, &a); // o == a == b, a doubling
    fe_nondet(&a);
    fe_nondet(&b);
    p521_fe_sub(&o, &a, &b);
    p521_fe_sub(&b, &a, &b); // o == b

    fe_nondet(&a);
    fe_nondet(&b);
    p521_fe_mul(&o, &a, &b);
    fe_nondet(&a);
    fe_nondet(&b);
    p521_fe_mul(&a, &a, &b); // o == a
    fe_nondet(&a);
    fe_nondet(&b);
    p521_fe_mul(&b, &a, &b); // o == b
    fe_nondet(&a);
    p521_fe_sqr(&a, &a); // o == a == b, the shape p521_fe_inv squares in
}

int main(void) {
    prove_word_arithmetic();
    prove_reduce_once();
    prove_reduce_product();
    prove_predicates();
    prove_field_contract();
    prove_safety();

    // Marshalling over any 66 bytes, and the round trip back out.
    uint8_t in[P521_FE_LEN];
    uint8_t out[P521_FE_LEN];
    p521_fe a;
    fill_nondet(in, sizeof in);
    p521_fe_from_bytes(&a, in);
    __CPROVER_assert((a.word[P521_FE_WORDS - 1] >> 16) == 0,
                     "p521_fe_from_bytes: bits 528 to 543 stay zero");
    p521_fe_to_bytes(out, &a);
    for (size_t i = 0; i < sizeof in; i++) {
        __CPROVER_assert(out[i] == in[i], "the byte marshalling round trips");
    }
    return 0;
}
