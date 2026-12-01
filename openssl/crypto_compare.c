// CRYPTO_memcmp: a compare whose time does not show where two byte
// strings differ. Contract in openssl/crypto.h.
//
// The compare is chapulin's ch_ct_compare (scram.h), which reads every
// byte of both strings and branches on none.
#include <openssl/crypto.h>

#include <stdint.h>

#include "chapulin_object.h"
#include "cpu_statement.h"

int CRYPTO_memcmp(const void *in_a, const void *in_b, size_t len) {
    uint64_t entered = cpu_timing_enter();
    int differ = ch_ct_compare(in_a, in_b, len) != CH_OK;
    cpu_timing_leave(entered);
    return differ;
}
