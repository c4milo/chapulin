// Constant-time arithmetic modulo the P-521 field prime (see p521_field.h
// for the contracts). Elements are seventeen little-endian uint32 words;
// products and carries live in uint64. A product is the schoolbook sum of
// 289 word products, folded at bit 521, and every conditional subtraction
// is a mask and a select rather than an `if`.
#include "p521_field.h"

#include <stddef.h>

#include "ct.h"

#define WORDS P521_FE_WORDS
// The bits of an element's top word: 521 = 16 * 32 + 9.
#define TOP_BITS 9
#define TOP_MASK 0x1ffU

// SEC 2 secp521r1's field prime, 2^521 - 1, least significant word first.
static const uint32_t P[WORDS] = {0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
                                  0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
                                  0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
                                  0xffffffff, 0x000001ff};

const p521_fe p521_fe_zero = {
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
};
const p521_fe p521_fe_one = {
    {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
};

// o = a + b over the words, with no carry out: every caller adds two
// values whose sum stays below 2^544.
static void add_words(uint32_t o[WORDS], const uint32_t a[WORDS], const uint32_t b[WORDS]) {
    uint64_t carry = 0;
    for (int i = 0; i < WORDS; i++) {
        carry += (uint64_t)a[i] + b[i];
        o[i] = (uint32_t)carry;
        carry >>= 32;
    }
}

// o = a - b over the words; the return value is the borrow out as a mask,
// all ones when a < b and zero otherwise, as p256_field.c's sub_words
// makes it.
static uint32_t sub_words(uint32_t o[WORDS], const uint32_t a[WORDS], const uint32_t b[WORDS]) {
    uint64_t borrow = 0;
    uint64_t diff = 0;
    for (int i = 0; i < WORDS; i++) {
        diff = (uint64_t)a[i] - b[i] - borrow;
        o[i] = (uint32_t)diff;
        borrow = (diff >> 32) & 1;
    }
    return (uint32_t)(diff >> 32);
}

// o = a when mask is all ones, o = b when mask is zero.
static void select_words(uint32_t o[WORDS], const uint32_t a[WORDS], const uint32_t b[WORDS],
                         uint32_t mask) {
    for (int i = 0; i < WORDS; i++) {
        o[i] = (a[i] & mask) | (b[i] & ~mask);
    }
}

// o = t - p when t is at or above p, o = t otherwise. t is below 2p, so
// one subtraction is enough.
static void reduce_once(uint32_t o[WORDS], const uint32_t t[WORDS]) {
    uint32_t reduced[WORDS];
    uint32_t below = sub_words(reduced, t, P);
    select_words(o, t, reduced, below);
}

// All ones when v is zero, zero otherwise.
static uint32_t zero_mask_word(uint32_t v) {
    uint32_t nonzero = v | (~v + 1U); // bit 31 is set exactly when v is nonzero
    return (nonzero >> 31) - 1U;
}

// t = a*b, all 1,088 bits. Each round adds one word of a times b into t.
// Every product goes through ct_widemul, so no widening multiply
// instruction reads a word. A sum of one product and two words is at most
// (2^32 - 1)^2 + 2 (2^32 - 1) = 2^64 - 1, so no carry is lost
// (proof/p521_mul_harness.c).
static void mul_words(uint32_t t[2 * WORDS], const uint32_t a[WORDS], const uint32_t b[WORDS]) {
    for (int i = 0; i < 2 * WORDS; i++) {
        t[i] = 0;
    }
    for (int i = 0; i < WORDS; i++) {
        uint64_t carry = 0;
        for (int j = 0; j < WORDS; j++) {
            uint64_t v = ct_widemul(a[i], b[j]) + t[i + j] + carry;
            t[i + j] = (uint32_t)v;
            carry = v >> 32;
        }
        t[i + WORDS] = (uint32_t)carry;
    }
}

// o = t mod p, for t at most (p - 1)^2. 2^521 is 1 modulo p, so the bits
// of t at and above bit 521, high, add onto the bits below it, low. high
// is at most 2^521 - 2 and low at most p, so their sum is below 2p and
// below 2^544, and one conditional subtraction finishes it. Word i of high
// is bits 521 + 32i to 552 + 32i of t: the top 23 bits of t's word 16 + i
// and the low 9 of its word 17 + i.
static void reduce_product(uint32_t o[WORDS], const uint32_t t[2 * WORDS]) {
    uint32_t low[WORDS];
    uint32_t high[WORDS];
    for (int i = 0; i < WORDS; i++) {
        low[i] = t[i];
        high[i] = (t[WORDS - 1 + i] >> TOP_BITS) | (t[WORDS + i] << (32 - TOP_BITS));
    }
    low[WORDS - 1] &= TOP_MASK;
    add_words(low, low, high);
    reduce_once(o, low);
}

void p521_fe_from_bytes(p521_fe *o, const uint8_t in[P521_FE_LEN]) {
    for (int i = 0; i < WORDS; i++) {
        o->word[i] = 0;
    }
    // Byte k counts from the least significant end, and lands in word k/4
    // at bit 8 (k mod 4). Shifts stand in for / and % (INV-23).
    for (int k = 0; k < P521_FE_LEN; k++) {
        o->word[k >> 2] |= (uint32_t)in[P521_FE_LEN - 1 - k] << ((k & 3) << 3);
    }
}

void p521_fe_to_bytes(uint8_t out[P521_FE_LEN], const p521_fe *a) {
    for (int k = 0; k < P521_FE_LEN; k++) {
        out[P521_FE_LEN - 1 - k] = (uint8_t)(a->word[k >> 2] >> ((k & 3) << 3));
    }
}

uint32_t p521_fe_reduced_mask(const p521_fe *a) {
    uint32_t discard[WORDS];
    return sub_words(discard, a->word, P);
}

uint32_t p521_fe_zero_mask(const p521_fe *a) {
    uint32_t bits = 0;
    for (int i = 0; i < WORDS; i++) {
        bits |= a->word[i];
    }
    return zero_mask_word(bits);
}

uint32_t p521_fe_equal_mask(const p521_fe *a, const p521_fe *b) {
    uint32_t bits = 0;
    for (int i = 0; i < WORDS; i++) {
        bits |= a->word[i] ^ b->word[i];
    }
    return zero_mask_word(bits);
}

void p521_fe_cswap(p521_fe *a, p521_fe *b, uint32_t mask) {
    for (int i = 0; i < WORDS; i++) {
        uint32_t exchange = (a->word[i] ^ b->word[i]) & mask;
        a->word[i] ^= exchange;
        b->word[i] ^= exchange;
    }
}

void p521_fe_add(p521_fe *o, const p521_fe *a, const p521_fe *b) {
    uint32_t sum[WORDS];
    // Two elements below p sum to below 2p, which is below 2^522.
    add_words(sum, a->word, b->word);
    reduce_once(o->word, sum);
}

void p521_fe_sub(p521_fe *o, const p521_fe *a, const p521_fe *b) {
    uint32_t diff[WORDS];
    uint32_t wrapped[WORDS];
    uint32_t borrowed = sub_words(diff, a->word, b->word);
    // a < b wrapped the difference by 2^544; adding p once, with the carry
    // out of word 16 dropped, lands it back in [0, p), because both inputs
    // are below p.
    add_words(wrapped, diff, P);
    select_words(o->word, wrapped, diff, borrowed);
}

void p521_fe_mul(p521_fe *o, const p521_fe *a, const p521_fe *b) {
    uint32_t t[2 * WORDS];
    mul_words(t, a->word, b->word);
    // o may alias a or b: nothing writes o before this line.
    reduce_product(o->word, t);
}

void p521_fe_sqr(p521_fe *o, const p521_fe *a) {
    p521_fe_mul(o, a, a);
}

// o = a^(2^count): count squarings.
static void sqr_times(p521_fe *o, const p521_fe *a, int count) {
    *o = *a;
    for (int i = 0; i < count; i++) {
        p521_fe_sqr(o, o);
    }
}

// e(k) below names a^(2^k - 1). Squaring e(k) j times and multiplying by
// e(j) gives e(k + j). The chain reaches e(8), doubles it six times to
// e(512), and adds e(7) to reach e(519). p - 2 = 2^521 - 3 = 4 (2^519 - 1)
// + 1, so two more squarings and a product by a finish it: 524 squarings
// and 13 products for every a.
void p521_fe_inv(p521_fe *o, const p521_fe *a) {
    p521_fe e2;
    p521_fe e3;
    p521_fe e4;
    p521_fe e7;
    p521_fe acc;
    p521_fe step;

    p521_fe_sqr(&e2, a);
    p521_fe_mul(&e2, &e2, a); // e(2)
    p521_fe_sqr(&e3, &e2);
    p521_fe_mul(&e3, &e3, a); // e(3)
    p521_fe_sqr(&e4, &e3);
    p521_fe_mul(&e4, &e4, a); // e(4)
    sqr_times(&e7, &e4, 3);
    p521_fe_mul(&e7, &e7, &e3); // e(7)
    sqr_times(&acc, &e4, 4);
    p521_fe_mul(&acc, &acc, &e4); // e(8)
    // e(16), e(32), e(64), e(128), e(256) and e(512): six rounds.
    for (int k = 8; k < 512; k <<= 1) {
        sqr_times(&step, &acc, k);
        p521_fe_mul(&acc, &step, &acc);
    }
    sqr_times(&acc, &acc, 7);
    p521_fe_mul(&acc, &acc, &e7); // e(519)
    sqr_times(&acc, &acc, 2);
    p521_fe_mul(o, &acc, a); // a^(2^521 - 3)
}
