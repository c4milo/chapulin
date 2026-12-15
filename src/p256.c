// NIST P-256 ECDSA verification. Variable time on purpose — every input
// is public (see p256.h). Field elements and scalars are 8 little-endian
// uint32 words; products and carries live in uint64. Multiplication
// reduces word-by-word Montgomery-style (CIOS), with one constant set
// per modulus so the field prime p and the group order n share every
// routine; inverses are Fermat powers. Points are Jacobian (Z == 0 is
// infinity). Clarity over speed: this runs once per connection.
//
// That is a device object's arithmetic, and the reference. A host object
// (-DCH_CPU_RUNTIME, cpu_cfg.h) compiles none of it: its entry reads the
// signature with the same DER reader and hands r and s to
// p256_wide_verify.c, which checks the same equation on the wide P-256
// files' four 64-bit words, or to a copy of it on x86-64 or arm64, in every
// session, because nothing here is secret and so no caller has to state the
// multiply's timing (docs/decisions.md 96, 171 and 215). bin/p256_verify_equiv_test compiles both
// arms into one binary and requires one verdict from them.
#include "p256.h"

#include <string.h>

#include "buf.h"

#ifdef CH_CPU_RUNTIME

#include "cpu_cfg.h"
#include "p256_adx.h"
#include "p256_arm64.h"
#include "p256_wide_verify.h"

// The host arm's check of r and s: p256_wide_verify.c's, on x86-64
// p256_adx.h's copy of it where cpu, a session's ch_cfg.cpu, holds
// CH_CPU_BMI2_ADX, and on arm64 p256_arm64.h's copy of it in every
// session. Every input is public, so the bit alone picks the x86-64 copy
// and no caller states the multiply's timing for either copy, as for
// rsa_ifma.c's public operation (docs/decisions.md 119, 171 and 215). This
// is the one place the file picks an arm, so an object compiles one check
// and the entries below call it under one name.
static int verify_rs(uint32_t cpu, const uint8_t pub[64], const uint8_t msg_hash[32],
                     const uint8_t r_be[32], const uint8_t s_be[32]) {
#if defined(__x86_64__) || defined(CH_P256_ADX_MODEL)
    if ((cpu & CH_CPU_BMI2_ADX) != 0) {
        return p256_adx_verify_rs(pub, msg_hash, r_be, s_be);
    }
#else
    // arm64 has no MULX, so no bit picks here.
    (void)cpu;
#endif
#if defined(__aarch64__) || defined(CH_P256_ARM64_MODEL)
    return p256_arm64_verify_rs(pub, msg_hash, r_be, s_be);
#else
    return p256_wide_verify_rs(pub, msg_hash, r_be, s_be);
#endif
}

#else // !CH_CPU_RUNTIME

#define WORDS 8 // a big number's 32-bit words; P-256 holds 8

typedef struct {
    uint32_t m[WORDS];  // the modulus
    uint32_t r2[WORDS]; // 2^512 mod m, entry ticket to the Montgomery domain
    uint32_t m0inv;     // -m^-1 mod 2^32
} modulus;

// SEC 2 curve constants; r2/m0inv derived from them (2^512 mod m and
// -m^-1 mod 2^32).
static const modulus MODP = {
    {0xffffffff, 0xffffffff, 0xffffffff, 0x00000000, 0x00000000, 0x00000000, 0x00000001,
     0xffffffff},
    {0x00000003, 0x00000000, 0xffffffff, 0xfffffffb, 0xfffffffe, 0xffffffff, 0xfffffffd,
     0x00000004},
    1,
};

static const modulus MODN = {
    {0xfc632551, 0xf3b9cac2, 0xa7179e84, 0xbce6faad, 0xffffffff, 0xffffffff, 0x00000000,
     0xffffffff},
    {0xbe79eea2, 0x83244c95, 0x49bd6fa6, 0x4699799c, 0x2b6bec59, 0x2845b239, 0xf3d95620,
     0x66e12d94},
    0xee00bc4f,
};

static const uint32_t B[WORDS] = {0x27d2604b, 0x3bce3c3e, 0xcc53b0f6, 0x651d06b0,
                                  0x769886bc, 0xb3ebbd55, 0xaa3a93e7, 0x5ac635d8};

static const uint32_t GX[WORDS] = {0xd898c296, 0xf4a13945, 0x2deb33a0, 0x77037d81,
                                   0x63a440f2, 0xf8bce6e5, 0xe12c4247, 0x6b17d1f2};

static const uint32_t GY[WORDS] = {0x37bf51f5, 0xcbb64068, 0x6b315ece, 0x2bce3357,
                                   0x7c0f9e16, 0x8ee7eb4a, 0xfe1a7f9b, 0x4fe342e2};

static int fe_is_zero(const uint32_t a[WORDS]) {
    uint32_t v = 0;
    for (int i = 0; i < WORDS; i++) {
        v |= a[i];
    }
    return v == 0;
}

static int fe_cmp(const uint32_t a[WORDS], const uint32_t b[WORDS]) {
    for (int i = WORDS - 1; i >= 0; i--) {
        if (a[i] != b[i]) {
            return a[i] < b[i] ? -1 : 1;
        }
    }
    return 0;
}

// 32 big-endian bytes -> 8 little-endian words, byte by byte.
static void fe_from_bytes(uint32_t o[WORDS], const uint8_t b[32]) {
    for (int i = 0; i < WORDS; i++) {
        o[i] = (uint32_t)b[31 - 4 * i] | ((uint32_t)b[30 - 4 * i] << 8) |
               ((uint32_t)b[29 - 4 * i] << 16) | ((uint32_t)b[28 - 4 * i] << 24);
    }
}

static uint32_t fe_add_raw(uint32_t o[WORDS], const uint32_t a[WORDS], const uint32_t b[WORDS]) {
    uint64_t c = 0;
    for (int i = 0; i < WORDS; i++) {
        c += (uint64_t)a[i] + b[i];
        o[i] = (uint32_t)c;
        c >>= 32;
    }
    return (uint32_t)c;
}

static uint32_t fe_sub_raw(uint32_t o[WORDS], const uint32_t a[WORDS], const uint32_t b[WORDS]) {
    uint64_t borrow = 0;
    for (int i = 0; i < WORDS; i++) {
        uint64_t v = (uint64_t)a[i] - b[i] - borrow;
        o[i] = (uint32_t)v;
        borrow = (v >> 32) & 1;
    }
    return (uint32_t)borrow;
}

// Inputs below m; one conditional subtract covers the sum (< 2m).
static void mod_add(uint32_t o[WORDS], const uint32_t a[WORDS], const uint32_t b[WORDS],
                    const modulus *mod) {
    uint32_t c = fe_add_raw(o, a, b);
    if (c || fe_cmp(o, mod->m) >= 0) {
        (void)fe_sub_raw(o, o, mod->m);
    }
}

static void mod_sub(uint32_t o[WORDS], const uint32_t a[WORDS], const uint32_t b[WORDS],
                    const modulus *mod) {
    if (fe_sub_raw(o, a, b)) {
        (void)fe_add_raw(o, o, mod->m);
    }
}

// Montgomery product o = a*b / 2^256 mod m (CIOS, Koç et al.). Inputs
// below m, result below m; o may alias a or b. Each round adds one word
// of a into t, then folds a multiple of m in to zero t's low word and
// shifts down one word.
static void mont_mul(uint32_t o[WORDS], const uint32_t a[WORDS], const uint32_t b[WORDS],
                     const modulus *mod) {
    uint32_t t[WORDS + 2] = {0};
    for (int i = 0; i < WORDS; i++) {
        uint64_t c = 0;
        for (int j = 0; j < WORDS; j++) {
            uint64_t v = (uint64_t)a[i] * b[j] + t[j] + c;
            t[j] = (uint32_t)v;
            c = v >> 32;
        }
        uint64_t v = (uint64_t)t[WORDS] + c;
        t[WORDS] = (uint32_t)v;
        t[WORDS + 1] = (uint32_t)(v >> 32);

        uint32_t u = t[0] * mod->m0inv;
        c = ((uint64_t)u * mod->m[0] + t[0]) >> 32;
        for (int j = 1; j < WORDS; j++) {
            v = (uint64_t)u * mod->m[j] + t[j] + c;
            t[j - 1] = (uint32_t)v;
            c = v >> 32;
        }
        v = (uint64_t)t[WORDS] + c;
        t[WORDS - 1] = (uint32_t)v;
        t[WORDS] = t[WORDS + 1] + (uint32_t)(v >> 32);
        t[WORDS + 1] = 0;
    }
    // t < 2m with at most one bit in t[WORDS]; the subtraction's borrow
    // cancels that bit exactly, so the low words are the answer.
    if (t[WORDS] || fe_cmp(t, mod->m) >= 0) {
        (void)fe_sub_raw(o, t, mod->m);
    } else {
        memcpy(o, t, WORDS * sizeof(uint32_t));
    }
}

// Plain product mod m: into the Montgomery domain and back in one extra
// multiply (a*b/R, then *R^2/R).
static void mod_mul(uint32_t o[WORDS], const uint32_t a[WORDS], const uint32_t b[WORDS],
                    const modulus *mod) {
    uint32_t t[WORDS];
    mont_mul(t, a, b, mod);
    mont_mul(o, t, mod->r2, mod);
}

// o = a^(m-2) mod m: Fermat inverse, square-and-multiply in the
// Montgomery domain. The exponent is a public constant, so the
// bit-dependent multiply leaks nothing.
static void mod_inv(uint32_t o[WORDS], const uint32_t a[WORDS], const modulus *mod) {
    static const uint32_t one[WORDS] = {1};
    uint32_t e[WORDS];
    uint32_t a_mont[WORDS];
    uint32_t acc[WORDS];
    memcpy(e, mod->m, sizeof e);
    e[0] -= 2;                         // both moduli end well above 2: no borrow
    mont_mul(a_mont, a, mod->r2, mod); // a*R
    mont_mul(acc, one, mod->r2, mod);  // 1*R
    for (int i = 255; i >= 0; i--) {
        mont_mul(acc, acc, acc, mod);
        if ((e[i / 32] >> (i % 32)) & 1) {
            mont_mul(acc, acc, a_mont, mod);
        }
    }
    mont_mul(o, acc, one, mod); // strip the R factor
}

typedef struct {
    uint32_t x[WORDS];
    uint32_t y[WORDS];
    uint32_t z[WORDS]; // Jacobian: affine (x/z^2, y/z^3); z == 0 is infinity
} point;

// Doubling, a = -3 (EFD dbl-2001-b). Maps infinity to infinity: z == 0
// forces z3 == 0.
static void point_double(point *o, const point *a) {
    uint32_t delta[WORDS];
    uint32_t gamma[WORDS];
    uint32_t beta[WORDS];
    uint32_t alpha[WORDS];
    uint32_t t[WORDS];
    uint32_t t2[WORDS];
    point r;
    mod_mul(delta, a->z, a->z, &MODP); // delta = Z^2
    mod_mul(gamma, a->y, a->y, &MODP); // gamma = Y^2
    mod_mul(beta, a->x, gamma, &MODP); // beta = X*gamma
    mod_sub(t, a->x, delta, &MODP);
    mod_add(t2, a->x, delta, &MODP);
    mod_mul(alpha, t, t2, &MODP); // alpha = 3*(X-delta)*(X+delta)
    mod_add(t, alpha, alpha, &MODP);
    mod_add(alpha, t, alpha, &MODP);
    mod_mul(r.x, alpha, alpha, &MODP); // X3 = alpha^2 - 8*beta
    mod_add(t, beta, beta, &MODP);
    mod_add(t, t, t, &MODP); // t = 4*beta
    mod_add(t2, t, t, &MODP);
    mod_sub(r.x, r.x, t2, &MODP);
    mod_add(r.z, a->y, a->z, &MODP); // Z3 = (Y+Z)^2 - gamma - delta
    mod_mul(r.z, r.z, r.z, &MODP);
    mod_sub(r.z, r.z, gamma, &MODP);
    mod_sub(r.z, r.z, delta, &MODP);
    mod_sub(t, t, r.x, &MODP); // Y3 = alpha*(4*beta - X3) - 8*gamma^2
    mod_mul(r.y, alpha, t, &MODP);
    mod_mul(t, gamma, gamma, &MODP);
    mod_add(t, t, t, &MODP);
    mod_add(t, t, t, &MODP);
    mod_add(t, t, t, &MODP);
    mod_sub(r.y, r.y, t, &MODP);
    *o = r;
}

// General Jacobian addition (EFD add-2007-bl shape) with the exceptional
// cases spelled out: either operand at infinity, P == Q (double), and
// P == -Q (infinity). o may alias a.
static void point_add(point *o, const point *a, const point *b) {
    if (fe_is_zero(a->z)) {
        *o = *b;
        return;
    }
    if (fe_is_zero(b->z)) {
        *o = *a;
        return;
    }
    uint32_t z1z1[WORDS];
    uint32_t z2z2[WORDS];
    uint32_t u1[WORDS];
    uint32_t u2[WORDS];
    uint32_t s1[WORDS];
    uint32_t s2[WORDS];
    uint32_t h[WORDS];
    uint32_t rr[WORDS];
    mod_mul(z1z1, a->z, a->z, &MODP);
    mod_mul(z2z2, b->z, b->z, &MODP);
    mod_mul(u1, a->x, z2z2, &MODP);
    mod_mul(u2, b->x, z1z1, &MODP);
    mod_mul(s1, a->y, b->z, &MODP);
    mod_mul(s1, s1, z2z2, &MODP);
    mod_mul(s2, b->y, a->z, &MODP);
    mod_mul(s2, s2, z1z1, &MODP);
    mod_sub(h, u2, u1, &MODP);
    mod_sub(rr, s2, s1, &MODP);
    if (fe_is_zero(h)) {
        if (fe_is_zero(rr)) {
            point_double(o, a);
        } else {
            memset(o, 0, sizeof *o);
        }
        return;
    }
    uint32_t hh[WORDS];
    uint32_t hhh[WORDS];
    uint32_t v[WORDS];
    uint32_t t[WORDS];
    point r;
    mod_mul(hh, h, h, &MODP);
    mod_mul(hhh, hh, h, &MODP);
    mod_mul(v, u1, hh, &MODP);
    mod_mul(r.x, rr, rr, &MODP); // X3 = r^2 - h^3 - 2*u1*h^2
    mod_sub(r.x, r.x, hhh, &MODP);
    mod_sub(r.x, r.x, v, &MODP);
    mod_sub(r.x, r.x, v, &MODP);
    mod_sub(t, v, r.x, &MODP); // Y3 = r*(u1*h^2 - X3) - s1*h^3
    mod_mul(r.y, rr, t, &MODP);
    mod_mul(t, s1, hhh, &MODP);
    mod_sub(r.y, r.y, t, &MODP);
    mod_mul(r.z, a->z, b->z, &MODP); // Z3 = Z1*Z2*h
    mod_mul(r.z, r.z, h, &MODP);
    *o = r;
}

// o = k*p, plain left-to-right double-and-add; k and p are public.
static void point_mul(point *o, const uint32_t k[WORDS], const point *p) {
    point acc;
    memset(&acc, 0, sizeof acc); // infinity
    for (int i = 255; i >= 0; i--) {
        point_double(&acc, &acc);
        if ((k[(size_t)i / 32] >> ((size_t)i % 32)) & 1) {
            point_add(&acc, &acc, p);
        }
    }
    *o = acc;
}

// y^2 == x^3 - 3x + b mod p; inputs already below p.
static int on_curve(const uint32_t x[WORDS], const uint32_t y[WORDS]) {
    uint32_t lhs[WORDS];
    uint32_t rhs[WORDS];
    uint32_t t[WORDS];
    mod_mul(lhs, y, y, &MODP);
    mod_mul(t, x, x, &MODP);
    mod_mul(rhs, t, x, &MODP);
    mod_sub(rhs, rhs, x, &MODP);
    mod_sub(rhs, rhs, x, &MODP);
    mod_sub(rhs, rhs, x, &MODP);
    mod_add(rhs, rhs, B, &MODP);
    return fe_cmp(lhs, rhs) == 0;
}

// Whether (r, s) is a signature of msg_hash under pub, for r and s as 32
// big-endian bytes each: FIPS 186-4's verification on the words above. A
// device object holds one field, so cpu, always 0 here, picks nothing.
static int verify_rs(uint32_t cpu, const uint8_t pub[64], const uint8_t msg_hash[32],
                     const uint8_t r_be[32], const uint8_t s_be[32]) {
    (void)cpu;
    uint32_t r[WORDS];
    uint32_t s[WORDS];
    fe_from_bytes(r, r_be);
    fe_from_bytes(s, s_be);
    if (fe_is_zero(r) || fe_is_zero(s) || fe_cmp(r, MODN.m) >= 0 || fe_cmp(s, MODN.m) >= 0) {
        return 0;
    }

    point q;
    fe_from_bytes(q.x, pub);
    fe_from_bytes(q.y, pub + 32);
    memset(q.z, 0, sizeof q.z);
    q.z[0] = 1;
    if (fe_cmp(q.x, MODP.m) >= 0 || fe_cmp(q.y, MODP.m) >= 0 || !on_curve(q.x, q.y)) {
        return 0; // infinity has no X||Y encoding, so on-curve suffices
    }

    // e = the hash as a big-endian integer mod n; one subtract is enough
    // because 2n > 2^256.
    uint32_t e[WORDS];
    fe_from_bytes(e, msg_hash);
    if (fe_cmp(e, MODN.m) >= 0) {
        (void)fe_sub_raw(e, e, MODN.m);
    }

    uint32_t w[WORDS];
    uint32_t u1[WORDS];
    uint32_t u2[WORDS];
    mod_inv(w, s, &MODN); // w = s^-1
    mod_mul(u1, e, w, &MODN);
    mod_mul(u2, r, w, &MODN);

    // R = u1*G + u2*Q; two plain scalar multiplies beat Shamir on clarity.
    point g;
    memcpy(g.x, GX, sizeof g.x);
    memcpy(g.y, GY, sizeof g.y);
    memset(g.z, 0, sizeof g.z);
    g.z[0] = 1;
    point p1;
    point p2;
    point_mul(&p1, u1, &g);
    point_mul(&p2, u2, &q);
    point_add(&p1, &p1, &p2);
    if (fe_is_zero(p1.z)) {
        return 0;
    }

    // v = (R.X / R.Z^2 mod p) mod n; p < 2n so one subtract reduces.
    uint32_t z_inv[WORDS];
    uint32_t x1[WORDS];
    mod_inv(z_inv, p1.z, &MODP);
    mod_mul(z_inv, z_inv, z_inv, &MODP);
    mod_mul(x1, p1.x, z_inv, &MODP);
    if (fe_cmp(x1, MODN.m) >= 0) {
        (void)fe_sub_raw(x1, x1, MODN.m);
    }
    return fe_cmp(x1, r) == 0;
}

#endif // CH_CPU_RUNTIME

// One strict-DER INTEGER carrying an ECDSA scalar: minimal length, no
// negatives, at most one leading zero and only when the next byte's high
// bit needs it. Writes the value big-endian into v[32].
static int der_scalar(rbuf *r, uint8_t v[32]) {
    if (rb_u8(r) != 0x02) {
        return 0;
    }
    size_t len = rb_u8(r);
    if (r->err || len < 1 || len > 33) {
        return 0;
    }
    const uint8_t *c = rb_bytes(r, len);
    if (c == NULL || (c[0] & 0x80)) {
        return 0; // short input, or a negative value
    }
    if (len > 1 && c[0] == 0 && !(c[1] & 0x80)) {
        return 0; // non-minimal leading zero
    }
    if (len == 33 && c[0] != 0) {
        return 0; // 33 content bytes only ever pad a high bit
    }
    size_t skip = c[0] == 0 ? 1 : 0; // covers INTEGER 0 too: range check kills it
    memset(v, 0, 32);
    memcpy(v + (32 - (len - skip)), c + skip, len - skip);
    return 1;
}

// ECDSA-Sig-Value: SEQUENCE of exactly two INTEGERs filling sig_len.
// Everything here is under 128 bytes, so any long-form length is
// non-minimal and rejected by the < 0x80 checks (der_scalar's len cap
// covers the inner ones).
static int der_parse(const uint8_t *sig, size_t sig_len, uint8_t r_be[32], uint8_t s_be[32]) {
    rbuf rb;
    rb_init(&rb, sig, sig_len);
    if (rb_u8(&rb) != 0x30) {
        return 0;
    }
    size_t len = rb_u8(&rb);
    if (rb.err || len >= 0x80 || len != rb_left(&rb)) {
        return 0;
    }
    if (!der_scalar(&rb, r_be) || !der_scalar(&rb, s_be)) {
        return 0;
    }
    return rb_left(&rb) == 0 && !rb.err;
}

// The check of both arms: one DER reader, then the arm's check of r and
// s, which reads cpu in a host object.
static int verify_der(uint32_t cpu, const uint8_t pub[64], const uint8_t msg_hash[32],
                      const uint8_t *sig_der, size_t sig_len) {
    uint8_t r_be[32];
    uint8_t s_be[32];
    if (!der_parse(sig_der, sig_len, r_be, s_be)) {
        return 0;
    }
    return verify_rs(cpu, pub, msg_hash, r_be, s_be);
}

int p256_ecdsa_verify(const uint8_t pub[64], const uint8_t msg_hash[32], const uint8_t *sig_der,
                      size_t sig_len) {
    return verify_der(0, pub, msg_hash, sig_der, sig_len);
}

#ifdef CH_CPU_RUNTIME
int p256_ecdsa_verify_cpu(uint32_t cpu, const uint8_t pub[64], const uint8_t msg_hash[32],
                          const uint8_t *sig_der, size_t sig_len) {
    return verify_der(cpu, pub, msg_hash, sig_der, sig_len);
}
#endif

#if defined(CH_DNSSEC) || defined(CH_JWS)
// The arm's check of r and s, with no reader in front: RFC 6605 puts the
// two numbers side by side, and so does RFC 7518 section 3.4 for ES256.
int p256_ecdsa_verify_raw(uint32_t cpu, const uint8_t pub[64], const uint8_t msg_hash[32],
                          const uint8_t sig[64]) {
    return verify_rs(cpu, pub, msg_hash, sig, sig + 32);
}
#endif
