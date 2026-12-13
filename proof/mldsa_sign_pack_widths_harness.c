// The form of mlds_pack a host object compiles, one copy for each width on
// two 64-bit words (docs/decisions.md 317 and 318). See mldsa_sign_pack_harness.c for
// what it proves.
#define MLDS_PACK_WIDTHS 1
#include "mldsa_sign_pack_harness.c"
