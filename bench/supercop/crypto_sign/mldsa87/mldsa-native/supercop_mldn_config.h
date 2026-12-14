/*
 * The configuration of mldsa-native under SUPERCOP: ML-DSA-87, symbols
 * under the prefix supercop_mldn87, and randomness from SUPERCOP's
 * randombytes. bench/supercop.sh writes supercop_mldn_backend.h beside
 * this file. That header turns on mldsa-native's native backends in the
 * implementation mldsa-native and leaves them off in mldsa-native-c.
 * Under TIMECOP it turns on MLD_CONFIG_CT_TESTING_ENABLED in both, so
 * the library marks its public values for Valgrind (docs/decisions.md
 * 325). mldsa_native_config.h, mldsa-native's own file, sets every other
 * option to its default.
 */
#ifndef SUPERCOP_MLDN_CONFIG_H
#define SUPERCOP_MLDN_CONFIG_H

#include "supercop_mldn_backend.h"

#define MLD_CONFIG_PARAMETER_SET 87
#define MLD_CONFIG_NAMESPACE_PREFIX supercop_mldn87
#define MLD_CONFIG_CUSTOM_RANDOMBYTES

#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>

#include "randombytes.h"

static inline int mld_randombytes(uint8_t *out, size_t outlen) {
    randombytes(out, outlen);
    return 0;
}
#endif

#include "mldsa/mldsa_native_config.h"

#endif
