// Differential oracle: drives the Lean executable spec (built as
// spec/lean/.lake/build/bin/diffspec) over a blocking pipe line protocol and
// compares every C crypto module against it on deterministic
// pseudo-random inputs. Any divergence prints the request and both
// answers, then fails the build.
//
// test/diff_x509_ca.h calls ch_pubkey_from_pem in every build of this
// driver, and x509_ca.h declares it outside a CA build only under this
// define.
#define CH_X509_CA_TEST 1
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ch_assert.h"
#include "rand.h"
#include "test_random.h"

// Driver plumbing (PRNG, hex, spec pipe) and every primitive's section
// live in sibling headers of this, the only translation unit.
#include "diff_driver.h"
#include "diff_encrypted_exts.h"
#include "diff_handshake_certificate.h"
#include "diff_handshake_parser.h"
#include "diff_hash.h"
#include "diff_hash384.h"
#include "diff_hash512.h"
#include "diff_mlkem.h"
#include "diff_p256.h"
#include "diff_p384.h"
#include "diff_pem.h"
#include "diff_record.h"
#include "diff_rsa.h"
#include "diff_rsa_pkcs1.h"
#include "diff_sha3.h"
#include "diff_sha512.h"
#include "diff_webpki.h"
#include "diff_webpki_cert.h"
#include "diff_webpki_cert_anchor.h"
#include "diff_webpki_chain.h"
#include "diff_webpki_common_name.h"
#include "diff_webpki_pin.h"
#include "diff_webpki_sigalg.h"
#include "diff_writable_len.h"
#include "diff_x25519.h"
#include "diff_x509.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "spec/lean/.lake/build/bin/diffspec";
    (void)printf("diff: seed 0x%016llx\n", (unsigned long long)rng_seed_from_env());
    spawn_spec(path);
    expect("selftest", "ok");
    diff_sha256();
    diff_sha512();
    diff_sha384();
    diff_sha512_256();
    diff_sha3_256();
    diff_sha3_512();
    diff_shake128();
    diff_shake256();
    diff_mlkem_keygen(MLKEM_K);
    diff_mlkem_encaps(MLKEM_K);
    diff_mlkem_decaps(MLKEM_K);
    diff_hmac();
    diff_hkdf_extract();
    diff_hkdf_expand();
    diff_expand_label();
    diff_schedule();
#ifdef CH_HASH_SHA384
    diff_hmac384();
    diff_hkdf384();
    diff_expand_label384();
    diff_schedule384();
#endif
#ifdef CH_HASH
    diff_hmac512();
    diff_hkdf512();
#endif
    diff_chacha20();
    diff_poly1305();
    diff_aead_seal();
    diff_aead_open();
    diff_rec_seal();
    diff_rec_open();
    diff_traffic_update();
    diff_x25519();
    diff_x25519_base();
    diff_p256();
    diff_p384();
    diff_pem();
    diff_rsa();
    diff_rsa_pkcs1();
    diff_webpki_sigalg();
    diff_x509();
    diff_webpki_time();
    diff_webpki_pack();
    diff_webpki_hostname();
    diff_webpki_san();
    diff_webpki_common_name();
    diff_webpki_cert();
    diff_webpki_anchor_cert();
    diff_webpki_chain();
    diff_webpki_pin();
    diff_hs_server_hello();
    diff_hs_encrypted_exts();
    diff_hs_certificate();
    diff_hs_certificate_verify();
    diff_hs_verify_content();
    diff_writable_len();
    diff_x509_client();
    if (fclose(to_spec) != 0 || fclose(from_spec) != 0) {
        die("closing spec pipes failed");
    }
    int status = 0;
    (void)waitpid(spec_pid, &status, 0);
    (void)printf("diff: %ld comparisons, C == spec\n", comparisons);
    return 0;
}
