#include "poly1305.h"

#include "ch_assert.h"
#include "ct.h"
#include "poly1305_avx2.h"
#include "poly1305_ifma.h"
#include "poly1305_vector.h"

static uint32_t load32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

void poly1305_init(poly1305 *p, const uint8_t key[POLY1305_KEY]) {
    // r is clamped per RFC 8439 §2.5.1; the masks below fold the clamp into
    // the 26-bit word split.
    p->r[0] = load32(key + 0) & 0x3ffffff;
    p->r[1] = (load32(key + 3) >> 2) & 0x3ffff03;
    p->r[2] = (load32(key + 6) >> 4) & 0x3ffc0ff;
    p->r[3] = (load32(key + 9) >> 6) & 0x3f03fff;
    p->r[4] = (load32(key + 12) >> 8) & 0x00fffff;
    for (int i = 0; i < 5; i++) {
        p->h[i] = 0;
    }
    for (size_t i = 0; i < 4; i++) {
        p->pad[i] = load32(key + 16 + 4 * i);
    }
    p->fill = 0;
}

// Absorbs one 16-byte block. high_bit is 1<<24 for full blocks, 0 for the
// padded final partial block (whose 0x01 terminator is already in place).
static void blocks(poly1305 *p, const uint8_t *m, size_t n, uint32_t high_bit) {
    uint32_t r0 = p->r[0];
    uint32_t r1 = p->r[1];
    uint32_t r2 = p->r[2];
    uint32_t r3 = p->r[3];
    uint32_t r4 = p->r[4];
    uint32_t s1 = r1 * 5;
    uint32_t s2 = r2 * 5;
    uint32_t s3 = r3 * 5;
    uint32_t s4 = r4 * 5;
    uint32_t h0 = p->h[0];
    uint32_t h1 = p->h[1];
    uint32_t h2 = p->h[2];
    uint32_t h3 = p->h[3];
    uint32_t h4 = p->h[4];
    while (n >= 16) {
        h0 += load32(m + 0) & 0x3ffffff;
        h1 += (load32(m + 3) >> 2) & 0x3ffffff;
        h2 += (load32(m + 6) >> 4) & 0x3ffffff;
        h3 += (load32(m + 9) >> 6) & 0x3ffffff;
        h4 += (load32(m + 12) >> 8) | high_bit;

        uint64_t d0 = ct_widemul(h0, r0) + ct_widemul(h1, s4) + ct_widemul(h2, s3) +
                      ct_widemul(h3, s2) + ct_widemul(h4, s1);
        uint64_t d1 = ct_widemul(h0, r1) + ct_widemul(h1, r0) + ct_widemul(h2, s4) +
                      ct_widemul(h3, s3) + ct_widemul(h4, s2);
        uint64_t d2 = ct_widemul(h0, r2) + ct_widemul(h1, r1) + ct_widemul(h2, r0) +
                      ct_widemul(h3, s4) + ct_widemul(h4, s3);
        uint64_t d3 = ct_widemul(h0, r3) + ct_widemul(h1, r2) + ct_widemul(h2, r1) +
                      ct_widemul(h3, r0) + ct_widemul(h4, s4);
        uint64_t d4 = ct_widemul(h0, r4) + ct_widemul(h1, r3) + ct_widemul(h2, r2) +
                      ct_widemul(h3, r1) + ct_widemul(h4, r0);

        uint64_t c = d0 >> 26;
        h0 = (uint32_t)d0 & 0x3ffffff;
        d1 += c;
        c = d1 >> 26;
        h1 = (uint32_t)d1 & 0x3ffffff;
        d2 += c;
        c = d2 >> 26;
        h2 = (uint32_t)d2 & 0x3ffffff;
        d3 += c;
        c = d3 >> 26;
        h3 = (uint32_t)d3 & 0x3ffffff;
        d4 += c;
        c = d4 >> 26;
        h4 = (uint32_t)d4 & 0x3ffffff;
        h0 += (uint32_t)c * 5;
        h1 += h0 >> 26;
        h0 &= 0x3ffffff;

        m += 16;
        n -= 16;
    }
    p->h[0] = h0;
    p->h[1] = h1;
    p->h[2] = h2;
    p->h[3] = h3;
    p->h[4] = h4;
}

// The kernel an update may hand its whole groups to: none,
// poly1305_avx2.c's, or poly1305_ifma.c's.
#define KERNEL_NONE 0
#define KERNEL_AVX2 1
#define KERNEL_IFMA 2

// The deepest path an update or a final ran: none when it ran no block,
// then poly1305.c's loop alone, poly1305_vector.c, poly1305_avx2.c and
// poly1305_ifma.c. A host object's entries wipe the stack below their own
// frame by the path's length (wipe_below).
#define PATH_NONE 0
#define PATH_LOOP 1
#define PATH_VECTOR 2
#define PATH_AVX2 3
#define PATH_IFMA 4

// Absorbs the n bytes at m, whole blocks, and returns the deepest path it
// ran. This is the one place that chooses between the loop above and the
// vector paths. Under CH_POLY1305_IFMA (poly1305_ifma.h), for an update
// poly1305_update_ifma started, n of POLY1305_IFMA_MIN or more hands its
// whole groups of sixteen blocks to poly1305_ifma_blocks. Under
// CH_POLY1305_AVX2 (poly1305_avx2.h), for an update poly1305_update_avx2
// started, n of POLY1305_AVX2_MIN or more hands its whole groups of eight
// blocks to poly1305_avx2_blocks. Under CH_POLY1305_VECTOR
// (poly1305_vector.h), n of POLY1305_VECTOR_MIN or more that remains hands
// its whole groups of four blocks to poly1305_vector_blocks. The loop
// above takes the blocks after the last group. It is the reference that
// bin/poly1305_equiv_test holds every path to.
static int whole_blocks(poly1305 *p, const uint8_t *m, size_t n, int kernel) {
    int path = PATH_LOOP;
#ifdef CH_POLY1305_IFMA
    if (kernel == KERNEL_IFMA && n >= POLY1305_IFMA_MIN) {
        size_t grouped = n - n % POLY1305_IFMA_GROUP;
        poly1305_ifma_blocks(p, m, grouped);
        m += grouped;
        n -= grouped;
        path = PATH_IFMA;
    }
#endif
#ifdef CH_POLY1305_AVX2
    if (kernel == KERNEL_AVX2 && n >= POLY1305_AVX2_MIN) {
        size_t grouped = n - n % POLY1305_AVX2_GROUP;
        poly1305_avx2_blocks(p, m, grouped);
        m += grouped;
        n -= grouped;
        path = PATH_AVX2;
    }
#else
    (void)kernel;
#endif
#ifdef CH_POLY1305_VECTOR
    if (n >= POLY1305_VECTOR_MIN) {
        size_t grouped = n - n % POLY1305_VECTOR_GROUP;
        poly1305_vector_blocks(p, m, grouped);
        m += grouped;
        n -= grouped;
        path = path > PATH_VECTOR ? path : PATH_VECTOR;
    }
#endif
    blocks(p, m, n, (uint32_t)1 << 24);
    return path;
}

// poly1305_update's work, with kernel passed to whole_blocks. Returns the
// deepest path it ran, PATH_NONE when no block was whole. update and final
// are never inlined, so their frames lie right under the entry's frame, as
// chacha20.c's bodies do (docs/decisions.md 229, 274 and 288).
static __attribute__((noinline)) int update(poly1305 *p, const uint8_t *in, size_t n, int kernel) {
    int path = PATH_NONE;
    if (p->fill > 0) {
        while (n > 0 && p->fill < 16) {
            p->block[p->fill++] = *in++;
            n--;
        }
        if (p->fill == 16) {
            blocks(p, p->block, 16, (uint32_t)1 << 24);
            p->fill = 0;
            path = PATH_LOOP;
        }
    }
    size_t whole = n & ~(size_t)15;
    if (whole > 0) {
        int ran = whole_blocks(p, in, whole, kernel);
        path = ran > path ? ran : path;
        in += whole;
        n -= whole;
    }
    // Here either the buffer drained above (fill 0) or n ran out first; the
    // remainder is under a block. The assert makes the invariant checkable.
    CH_ASSERT(p->fill + n < 16);
    while (n > 0 && p->fill < sizeof p->block) {
        p->block[p->fill++] = *in++;
        n--;
    }
    return path;
}

// The wipe of the stack below the update and final entries
// (docs/decisions.md 288). Each path keeps the accumulator, r and their
// products in stack slots of its compiler's choosing, in the frames of
// update, final and the kernels. In a host object under Apple clang for
// arm64, an update of 2,100 bytes left 98 bytes that depend on the key. In
// a device object under gcc 15 for the Cortex-M3, it left 36. So each entry
// calls its body and then wipes the stack below its own frame, where the
// body's frames lay, in chacha20.c's form. The frame of each wipe function
// is its array. ct_wipe is compiled apart from it and takes the array's
// address, so the compiler keeps the array in memory. The entries call each
// through a volatile pointer, so the compiler cannot compile the wipe into
// the entry, where the array would lie above the frames it is there to
// wipe. A path has the length its own frames need: a short record runs the
// loop alone, and a wipe as long as a kernel's would cost it several times
// its own. The loop on the decomposition has one length in both objects, so
// a host object's copy under its own names compiles to a device object's
// code, as test/widemul-builds.sh requires.
#ifdef CH_WIDEMUL_NATIVE_COPY
#define LOOP_BELOW_LEN POLY1305_NATIVE_BELOW_LEN
#else
#define LOOP_BELOW_LEN POLY1305_BELOW_LEN
#endif

static void wipe_frame_loop(void) {
    uint8_t below[LOOP_BELOW_LEN];
    ct_wipe(below, sizeof below);
}

static void (*const volatile wipe_frame_loop_call)(void) = wipe_frame_loop;

#ifdef CH_POLY1305_VECTOR
static void wipe_frame_vector(void) {
    uint8_t below[POLY1305_VECTOR_BELOW_LEN];
    ct_wipe(below, sizeof below);
}

static void (*const volatile wipe_frame_vector_call)(void) = wipe_frame_vector;
#endif

#ifdef CH_POLY1305_AVX2
static void wipe_frame_avx2(void) {
    uint8_t below[POLY1305_AVX2_BELOW_LEN];
    ct_wipe(below, sizeof below);
}

static void (*const volatile wipe_frame_avx2_call)(void) = wipe_frame_avx2;
#endif

#ifdef CH_POLY1305_IFMA
static void wipe_frame_ifma(void) {
    uint8_t below[POLY1305_IFMA_BELOW_LEN];
    ct_wipe(below, sizeof below);
}

static void (*const volatile wipe_frame_ifma_call)(void) = wipe_frame_ifma;
#endif

// The wipe for path, which the length of the message chose: public.
static void wipe_below(int path) {
#ifdef CH_POLY1305_IFMA
    if (path == PATH_IFMA) {
        wipe_frame_ifma_call();
        return;
    }
#endif
#ifdef CH_POLY1305_AVX2
    if (path == PATH_AVX2) {
        wipe_frame_avx2_call();
        return;
    }
#endif
#ifdef CH_POLY1305_VECTOR
    if (path == PATH_VECTOR) {
        wipe_frame_vector_call();
        return;
    }
#endif
    if (path == PATH_LOOP) {
        wipe_frame_loop_call();
    }
}

// The word of an entry's own frame (docs/decisions.md 292). An entry's
// frame is live while its wipe runs, so no wipe covers it. On x86-64 a
// call pushes the return address, so an entry that calls its body moves
// the stack by one word more to align it. clang makes that move with a
// push of rax, which the entry did not set. rax holds what the call before
// left there, and poly1305_init leaves the last word of the key. So on
// x86-64 each entry holds one word, which takes that place in its frame,
// and writes zero to it. The store goes through a volatile lvalue, so the
// compiler cannot delete it. No code reads the word, and the attribute
// says so to the compiler. No other target of this tree pays for the word:
// there the entries' frames hold the return address and registers that
// the entry saves for its caller.
#ifdef __x86_64__
#define ENTRY_FRAME_WORD() __attribute__((unused)) volatile uintptr_t frame_word = 0
#else
#define ENTRY_FRAME_WORD() ((void)0)
#endif

void poly1305_update(poly1305 *p, const uint8_t *in, size_t n) {
    ENTRY_FRAME_WORD();
    wipe_below(update(p, in, n, KERNEL_NONE));
}

#if defined(CH_CPU_RUNTIME) && defined(CH_POLY1305_VECTOR)
void poly1305_update_unwiped(poly1305 *p, const uint8_t *in, size_t n) {
    (void)update(p, in, n, KERNEL_NONE);
}
#endif

#ifdef CH_POLY1305_AVX2
void poly1305_update_avx2(poly1305 *p, const uint8_t *in, size_t n) {
    ENTRY_FRAME_WORD();
    wipe_below(update(p, in, n, KERNEL_AVX2));
}

void poly1305_update_avx2_unwiped(poly1305 *p, const uint8_t *in, size_t n) {
    (void)update(p, in, n, KERNEL_AVX2);
}
#endif

#ifdef CH_POLY1305_IFMA
void poly1305_update_ifma(poly1305 *p, const uint8_t *in, size_t n) {
    ENTRY_FRAME_WORD();
    wipe_below(update(p, in, n, KERNEL_IFMA));
}
#endif

// poly1305_final's work. It writes the accumulator, its carries and the
// tag's words whether a block runs or not, so the entry wipes after it
// whatever the fill was.
static __attribute__((noinline)) void final(poly1305 *p, uint8_t tag[POLY1305_TAG]) {
    CH_ASSERT(p->fill < 16);
    if (p->fill > 0) {
        p->block[p->fill++] = 1;
        while (p->fill < 16) {
            p->block[p->fill++] = 0;
        }
        blocks(p, p->block, 16, 0);
    }
    uint32_t h0 = p->h[0];
    uint32_t h1 = p->h[1];
    uint32_t h2 = p->h[2];
    uint32_t h3 = p->h[3];
    uint32_t h4 = p->h[4];
    // Full carry, then h mod 2^130-5 via constant-time select of h or h-p.
    uint32_t c = h1 >> 26;
    h1 &= 0x3ffffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x3ffffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x3ffffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x3ffffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ffffff;
    h1 += c;

    uint32_t g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= 0x3ffffff;
    uint32_t g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x3ffffff;
    uint32_t g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x3ffffff;
    uint32_t g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x3ffffff;
    uint32_t g4 = h4 + c - ((uint32_t)1 << 26);

    // mask = all-ones when h >= p (g4 didn't borrow), else zero.
    uint32_t mask = (g4 >> 31) - 1;
    h0 = (h0 & ~mask) | (g0 & mask);
    h1 = (h1 & ~mask) | (g1 & mask);
    h2 = (h2 & ~mask) | (g2 & mask);
    h3 = (h3 & ~mask) | (g3 & mask);
    h4 = (h4 & ~mask) | (g4 & mask);

    // Repack 26-bit words into 128 bits and add the pad with carries.
    h0 = (h0 | (h1 << 26)) & 0xffffffff;
    h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffff;
    h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffff;
    h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffff;

    uint64_t f = (uint64_t)h0 + p->pad[0];
    h0 = (uint32_t)f;
    f = (uint64_t)h1 + p->pad[1] + (f >> 32);
    h1 = (uint32_t)f;
    f = (uint64_t)h2 + p->pad[2] + (f >> 32);
    h2 = (uint32_t)f;
    f = (uint64_t)h3 + p->pad[3] + (f >> 32);
    h3 = (uint32_t)f;

    const uint32_t out_words[4] = {h0, h1, h2, h3};
    for (size_t i = 0; i < 4; i++) {
        tag[4 * i] = (uint8_t)out_words[i];
        tag[4 * i + 1] = (uint8_t)(out_words[i] >> 8);
        tag[4 * i + 2] = (uint8_t)(out_words[i] >> 16);
        tag[4 * i + 3] = (uint8_t)(out_words[i] >> 24);
    }
    ct_wipe(p, sizeof *p);
}

void poly1305_final(poly1305 *p, uint8_t tag[POLY1305_TAG]) {
    ENTRY_FRAME_WORD();
    final(p, tag);
    wipe_below(PATH_LOOP);
}
