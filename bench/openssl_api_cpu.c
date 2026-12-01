// Prints the ch_cfg.cpu value the OpenSSL API states on this CPU
// (openssl/cpu_statement.h), so that bench/openssl_api.sh runs
// bench/openssl_api_native.c under the value the layer's sessions run
// under.
#include <stdio.h>

#include "cpu_statement.h"

int main(void) {
    (void)printf("0x%x\n", (unsigned)cpu_statement_value());
    return 0;
}
