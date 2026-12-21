// The tests of the OpenSSL API (docs/openssl.md): a program's view of
// the layer, with no handshake, with a client and a server in one
// process, and with every setting the layer refuses.
//
//   openssl_api_test [fixture directory]
//
// `make openssl-api-check` builds it at both API lines and runs each.
#include <stdlib.h>

#include "openssl_api_alpn_tests.h"
#include "openssl_api_alt_names_tests.h"
#include "openssl_api_basics_tests.h"
#include "openssl_api_ca_list_tests.h"
#include "openssl_api_cert_and_key_tests.h"
#include "openssl_api_client_auth_tests.h"
#include "openssl_api_client_certificate_tests.h"
#include "openssl_api_connect_tests.h"
#include "openssl_api_crl_tests.h"
#include "openssl_api_dh_tests.h"
#include "openssl_api_digest_tests.h"
#include "openssl_api_error_text_tests.h"
#include "openssl_api_ex_data_tests.h"
#include "openssl_api_extension_tests.h"
#include "openssl_api_fetch_tests.h"
#include "openssl_api_groups_tests.h"
#include "openssl_api_info_tests.h"
#include "openssl_api_issued_tests.h"
#include "openssl_api_key_chain_tests.h"
#include "openssl_api_key_info_tests.h"
#include "openssl_api_key_numbers_tests.h"
#include "openssl_api_key_tests.h"
#include "openssl_api_key_type_tests.h"
#include "openssl_api_memory_tests.h"
#include "openssl_api_names_tests.h"
#include "openssl_api_object_text_tests.h"
#include "openssl_api_parts_tests.h"
#include "openssl_api_parts_text_tests.h"
#include "openssl_api_peer_signature_tests.h"
#include "openssl_api_peer_tests.h"
#include "openssl_api_pem_tests.h"
#include "openssl_api_program_tests.h"
#include "openssl_api_refusal_tests.h"
#include "openssl_api_serial_tests.h"
#include "openssl_api_session_tests.h"
#include "openssl_api_settings_tests.h"
#include "openssl_api_stack_tests.h"
#include "openssl_api_store_objects_tests.h"
#include "openssl_api_store_tests.h"
#include "openssl_api_text_forms_tests.h"
#include "openssl_api_text_tests.h"
#include "openssl_api_time_tests.h"
#include "openssl_api_verify_tests.h"

// Every allocation of the layer goes through the calls a program names,
// and openssl_api_test.h's blocks_live counts the blocks that it holds.
// openssl_api_memory_tests.h notes each block of the call that it
// measures.

// The byte that the test's allocator writes after each block. A string of
// the layer that ends its block with no byte of 0 then reads as one byte
// longer, on every machine.
#define BLOCK_GUARD 0xa5

static void *counting_malloc(size_t num, const char *file, int line) {
    (void)file;
    (void)line;
    if (allocations_before_failure == 0) {
        allocations_before_failure = -1;
        return NULL;
    }
    if (allocations_before_failure > 0) {
        allocations_before_failure--;
    }
    blocks_live++;
    allocation_largest = num > allocation_largest ? num : allocation_largest;
    unsigned char *block = malloc(num + 1);
    if (block != NULL) {
        block[num] = BLOCK_GUARD;
    }
    step_note_malloc((uintptr_t)block, num);
    return block;
}

// A block that grows stays one block.
static void *counting_realloc(void *addr, size_t num, const char *file, int line) {
    (void)file;
    (void)line;
    allocation_largest = num > allocation_largest ? num : allocation_largest;
    uintptr_t old = (uintptr_t)addr;
    unsigned char *grown = realloc(addr, num + 1);
    if (grown != NULL) {
        grown[num] = BLOCK_GUARD;
    }
    step_note_realloc(old, (uintptr_t)grown, num);
    return grown;
}

static void counting_free(void *addr, const char *file, int line) {
    (void)file;
    (void)line;
    blocks_live--;
    blocks_freed++;
    step_note_free((uintptr_t)addr);
    free(addr);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        fixture_directory = argv[1];
    }
    CHECK(CRYPTO_set_mem_functions(counting_malloc, counting_realloc, counting_free) == 1);
    run_memory_tests();
    run_basics_tests();
    run_error_text_tests();
    run_connect_tests();
    run_alpn_tests();
    run_digest_tests();
    run_fetch_tests();
    run_peer_tests();
    run_names_tests();
    run_alt_names_tests();
    run_refusal_tests();
    run_verify_tests();
    run_client_auth_tests();
    run_client_certificate_tests();
    run_peer_signature_tests();
    run_ca_list_tests();
    run_stack_tests();
    run_crl_tests();
    run_store_tests();
    run_store_objects_tests();
    run_issued_tests();
    run_serial_tests();
    run_program_tests();
    run_text_tests();
    run_text_forms_tests();
    run_object_text_tests();
    run_parts_tests();
    run_parts_text_tests();
    run_dh_tests();
    run_pem_tests();
    run_info_tests();
    run_key_tests();
    run_key_chain_tests();
    run_cert_and_key_tests();
    run_key_type_tests();
    run_key_info_tests();
    run_key_numbers_tests();
    run_time_tests();
    run_session_tests();
    run_groups_tests();
    run_settings_tests();
    run_extension_tests();
    run_ex_data_tests(); // last: it takes every index of a class
    // The calls stay once the layer has allocated, and every block came back.
    CHECK(CRYPTO_set_mem_functions(NULL, NULL, NULL) == 0);
    CHECK(blocks_live == 0);
    (void)printf("openssl_api_test (API %d): %d checks, %d failed\n", CH_OPENSSL_API, checks,
                 failures);
    return failures != 0;
}
