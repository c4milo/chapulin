/*
 * The configuration of mlkem-native under SUPERCOP: ML-KEM-768, symbols
 * under the prefix supercop_mlkn768, and the derandomized calls alone, so
 * the library needs no randombytes. bench/supercop.sh writes
 * supercop_mlkn_backend.h beside this file. That header turns on
 * mlkem-native's native backends in the implementation mlkem-native and
 * leaves them off in mlkem-native-c. Under TIMECOP it turns on
 * MLK_CONFIG_CT_TESTING_ENABLED in both, so the library marks its public
 * values for Valgrind (docs/decisions.md 310 and 325).
 * mlkem_native_config.h, mlkem-native's own file, sets every other option
 * to its default.
 */
#ifndef SUPERCOP_MLKN_CONFIG_H
#define SUPERCOP_MLKN_CONFIG_H

#include "supercop_mlkn_backend.h"

#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX supercop_mlkn768
#define MLK_CONFIG_NO_RANDOMIZED_API

#include "mlkem/mlkem_native_config.h"

#endif
