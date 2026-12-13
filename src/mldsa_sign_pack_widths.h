// A host object's mlds_pack: one copy for each width the signer packs, with the width a
// constant, so that the compilers write each group of coefficients as straight-line code. A group
// is 8 coefficients, or 4 at 20 bits, whose values fill whole bytes of two 64-bit words, low and
// high, the first value at bit 0 of low. The bytes are the ones mldsa_sign_pack.c's loop writes
// (docs/decisions.md 317). gcc 13 and 15 kept the loops over a group, and moved a 128-bit
// word through the stack, until the words were two and pragmas unrolled the loops
// (docs/decisions.md 318). clang unrolls them unasked. mldsa_sign_pack.c alone includes this
// header.
#ifndef CH_MLDSA_SIGN_PACK_WIDTHS_H
#define CH_MLDSA_SIGN_PACK_WIDTHS_H

#include <stdint.h>

#include "mldsa_poly.h"

// The bits of field that fall in the low 64 of 128 bits, with field at bit at.
static inline uint64_t field_low(uint64_t field, unsigned at) {
    return at < 64 ? field << at : 0;
}

// The bits of field, bits bits wide, that fall in the high 64 of 128 bits, with field at bit at.
// A field that starts below bit 64 and ends above it has its low bits in the low 64 and the rest
// here.
static inline uint64_t field_high(uint64_t field, unsigned at, unsigned bits) {
    if (at >= 64) {
        return field << (at - 64);
    }
    return at + bits > 64 ? field >> (64 - at) : 0;
}

// Writes the first bytes bytes of low and then of high to out, the low byte first.
static inline void write_group(uint8_t *out, uint64_t low, uint64_t high, unsigned bytes) {
#pragma GCC unroll 8
    for (unsigned b = 0; b < bytes && b < 8; b++) {
        out[b] = (uint8_t)(low >> (8 * b));
    }
#pragma GCC unroll 8
    for (unsigned b = 8; b < bytes; b++) {
        out[b] = (uint8_t)(high >> (8 * (b - 8)));
    }
}

static inline void pack_width(uint8_t *out, const mld_poly *p, unsigned bits, int32_t offset) {
    unsigned group = bits == 20 ? 4 : 8;
    uint32_t value_mask = (1U << bits) - 1U;
    for (unsigned i = 0; i < MLD_N; i += group) {
        uint64_t low = 0;
        uint64_t high = 0;
#pragma GCC unroll 8
        for (unsigned k = 0; k < group; k++) {
            uint32_t value = (uint32_t)p->coeffs[i + k];
            if (offset != 0) {
                value = (uint32_t)offset - value;
            }
            uint64_t field = value & value_mask;
            low |= field_low(field, bits * k);
            high |= field_high(field, bits * k, bits);
        }
        write_group(out + i * bits / 8, low, high, group * bits / 8);
    }
}

// The widths are the ones mlds_pack takes: 3 (s1 and s2), 4 (w1), 10 (t1), 13 (t0) and 20 (z).
static inline void pack_widths(uint8_t *out, const mld_poly *p, unsigned bits, int32_t offset) {
    switch (bits) {
    case 3:
        pack_width(out, p, 3, offset);
        break;
    case 4:
        pack_width(out, p, 4, offset);
        break;
    case 10:
        pack_width(out, p, 10, offset);
        break;
    case 13:
        pack_width(out, p, 13, offset);
        break;
    default:
        pack_width(out, p, 20, offset);
        break;
    }
}

#endif
