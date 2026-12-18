// Proves mlkem_basemul_harness.c's claims for the first term of a row,
// j = 0, which writes each sum without reading it. mlkem_basemul proves
// every later term. The function writes the two cases as two loops, so a
// free j puts both in one formula, twice the multiplies of either.
#define MLKEM_BASEMUL_FIRST
#include "mlkem_basemul_harness.c"
