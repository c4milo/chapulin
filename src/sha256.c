#include "sha256.h"

#include "ct.h"

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

static uint32_t rotate_right(uint32_t x, unsigned r) {
    return (x >> r) | (x << (32 - r));
}

static void compress(uint32_t h[8], const uint8_t p[SHA256_BLOCK]) {
    uint32_t w[64];
    for (size_t i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) |
               ((uint32_t)p[4 * i + 2] << 8) | (uint32_t)p[4 * i + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotate_right(w[i - 15], 7) ^ rotate_right(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotate_right(w[i - 2], 17) ^ rotate_right(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0];
    uint32_t b = h[1];
    uint32_t c = h[2];
    uint32_t d = h[3];
    uint32_t e = h[4];
    uint32_t f = h[5];
    uint32_t g = h[6];
    uint32_t hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
}

void sha256_init(sha256 *s) {
    s->h[0] = 0x6a09e667;
    s->h[1] = 0xbb67ae85;
    s->h[2] = 0x3c6ef372;
    s->h[3] = 0xa54ff53a;
    s->h[4] = 0x510e527f;
    s->h[5] = 0x9b05688c;
    s->h[6] = 0x1f83d9ab;
    s->h[7] = 0x5be0cd19;
    s->total_bytes = 0;
    s->fill = 0;
}

// The wipe of the stack below the three entries (docs/decisions.md 268). The compression function
// keeps the message schedule in an array of its frame, and its first 16 words are the block. Each
// compiler also keeps the working variables in stack slots of its own, which no ct_wipe can name.
// Under HMAC (RFC 2104 section 2) the blocks are the key XOR the pads, or a long key itself, and
// the working variables start from the state they give. hkdf.c hashes every TLS secret that way.
//
// So each entry calls a body that is never inlined, and then calls sha256_wipe_frame through
// sha256_wipe_frame_call, in chacha20.c's form (docs/decisions.md 229). The frames of the body
// and of every call it made lay right under the entry's frame. sha256_wipe_frame's array lies in
// the same place, and the call writes zero over it. SHA256_BELOW_LEN has to cover the deepest of
// those frames under every compiler and for every instruction set a program builds for: gcc 15
// for x86-64-v4 writes up to 640 bytes deep (docs/decisions.md 272). bin/sha256_wipe_test measures
// it and requires it inside the length, check-march builds that test again for each instruction
// set level, and lint-stack holds every frame of this file under the length and 512 bytes more. The
// names carry the file's prefix, because test/hash_runtime_count.c compiles this file and
// sha512.c into one unit. What no wipe clears: a register, which holds what the last instruction
// left in it until another writes it.
#define SHA256_BELOW_LEN 768

// The frame of this function is the array. ct_wipe is compiled apart from it and takes the
// array's address, so the compiler keeps the array in memory and cannot delete the call.
static void sha256_wipe_frame(void) {
    uint8_t below[SHA256_BELOW_LEN];
    ct_wipe(below, sizeof below);
}

// The entries call sha256_wipe_frame through this pointer, which is a volatile object
// (docs/decisions.md 91). So the compiler cannot tell which function the call runs and cannot
// compile it into the entry, where the array would join the entry's frame and lie above the
// frames it is there to wipe.
static void (*const volatile sha256_wipe_frame_call)(void) = sha256_wipe_frame;

// The body of sha256_update, never inlined, so that its frame and the compression function's lie
// under the entry's frame.
static __attribute__((noinline)) void sha256_update_body(sha256 *s, const uint8_t *in, size_t n) {
    s->total_bytes += n;
    if (s->fill > 0) {
        while (n > 0 && s->fill < SHA256_BLOCK) {
            s->block[s->fill++] = *in++;
            n--;
        }
        if (s->fill == SHA256_BLOCK) {
            compress(s->h, s->block);
            s->fill = 0;
        }
    }
    while (n >= SHA256_BLOCK) {
        compress(s->h, in);
        in += SHA256_BLOCK;
        n -= SHA256_BLOCK;
    }
    while (n > 0) {
        s->block[s->fill++] = *in++;
        n--;
    }
}

// The body of sha256_final, never inlined for the reason sha256_update_body is. It pads through
// sha256_update_body, so the padding wipes nothing until the entry does, once.
static __attribute__((noinline)) void sha256_final_body(sha256 *s, uint8_t out[SHA256_LEN]) {
    uint64_t bits = s->total_bytes * 8;
    uint8_t pad = 0x80;
    sha256_update_body(s, &pad, 1);
    uint8_t zero = 0;
    while (s->fill != SHA256_BLOCK - 8) {
        sha256_update_body(s, &zero, 1);
    }
    uint8_t len[8];
    for (int i = 0; i < 8; i++) {
        len[i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    // bits was captured before padding, so routing pad and length through
    // update reuses its block machinery without corrupting the count.
    sha256_update_body(s, len, 8);
    for (size_t i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(s->h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(s->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(s->h[i] >> 8);
        out[4 * i + 3] = (uint8_t)s->h[i];
    }
}

void sha256_update(sha256 *s, const uint8_t *in, size_t n) {
    ENTRY_FRAME_WORD();
    sha256_update_body(s, in, n);
    sha256_wipe_frame_call();
}

void sha256_final(sha256 *s, uint8_t out[SHA256_LEN]) {
    ENTRY_FRAME_WORD();
    sha256_final_body(s, out);
    sha256_wipe_frame_call();
}

void sha256_of(const uint8_t *in, size_t n, uint8_t out[SHA256_LEN]) {
    sha256 s;
    sha256_init(&s);
    // Both bodies' frames lie under this one's, so one wipe covers them.
    // The wipe runs before the context's wipe, so that this frame is still
    // live and the wipe's array starts under it. As the last call it would
    // be a tail call, whose array starts where this frame starts and so
    // reaches less deep by this frame's size. At 768 bytes that array still
    // covers the context. A build with no tail call leaves the context
    // above the array, and bin/sha256_wipe_test_no_tail checks that build
    // (docs/decisions.md 272 as amended).
    sha256_update_body(&s, in, n);
    sha256_final_body(&s, out);
    sha256_wipe_frame_call();
    // The input may be a secret, such as an HMAC key longer than a block
    // (RFC 2104 section 2): the state then holds its digest, which is the
    // key HMAC runs under, and the block holds its last bytes.
    ct_wipe(&s, sizeof s);
}
