// mlkem_avx2.c with a fixed rho, for the rows of its key generation
// (test/residue_mlkem_keygen.h). mlkem_avx2.c holds nothing but in an x86-64 host object, and
// neither does this file.
#include "residue_mlkem_keygen_names.h"

#include "mlkem_avx2.c"

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)
void residue_mlkem_pke_keygen_avx2(uint32_t cpu, unsigned rank, uint8_t *dk, const uint8_t d[32]) {
    rank = mlk_rank(rank);
    mlk_pke_keygen(cpu, rank, dk + mlk_dk_ek_at(rank), dk, d);
}
#endif
