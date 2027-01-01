// mlkem.c with a fixed rho, for the rows of its key generation (test/residue_mlkem_keygen.h).
#include "residue_mlkem_keygen_names.h"

#include "mlkem.c"

int residue_mlkem_kept;

void residue_mlkem_pke_keygen(uint32_t cpu, unsigned rank, uint8_t *dk, const uint8_t d[32]) {
    rank = mlk_rank(rank);
    mlk_pke_keygen(cpu, rank, dk + mlk_dk_ek_at(rank), dk, d);
}
