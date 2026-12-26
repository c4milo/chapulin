// The raw-mldsa variant of proof/hca_harness.c: PROFILE=cnsa2's
// TRUST=raw-mldsa client, which holds the ML-DSA-87 slot alone
// (srv_cfg_types.h, docs/decisions.md 257). A proof name is one launch
// line, so the variant gets its own file, the x509der_ecdsa precedent.
//
// It also proves the writer's wipes: rand_draw writes zero to rnd before
// it draws, the signer wipes rnd and then the content it signed, and a
// refusal wipes the buffer, after them or alone when the buffer is short.
#define CH_PIN_MLDSA 1

#include <stddef.h>

// The most wipes check_wipes reads, one more than the writer makes.
#define HCA_WIPES_MAX 5
// The lengths ct_wipe was called with, in order, and their count.
static size_t hca_wipe_lens[HCA_WIPES_MAX];
static size_t hca_wipe_count;

static void check_wipes(int rc, size_t cap);
#define HCA_CHECK_WIPES(rc, cap) check_wipes(rc, cap)

#include "hca_harness.c"

// ct_wipe's contract, in place of proof/ct_wipe_stub.c's loop: the bytes
// are writable, and the call leaves them unknown. A refused
// CertificateVerify wipes any buffer up to HCA_CERTIFICATE_VERIFY_MAX, 4,635
// bytes, and the loop over a buffer of unknown length did not fit 12 GB.
// proof/ct_wipe_harness.c proves the loop's contract. What this gives up:
// the zeros of a refused buffer, which bin/cnsa2_test_mldsa checks.
void ct_wipe(void *p, size_t n) {
    __CPROVER_assert(n == 0 || __CPROVER_w_ok(p, n), "ct_wipe: the bytes are writable");
    if (hca_wipe_count < HCA_WIPES_MAX) {
        hca_wipe_lens[hca_wipe_count] = n;
    }
    hca_wipe_count++;
    if (n != 0) {
        __CPROVER_havoc_slice(p, n);
    }
}

// The wipes of one hca_write_certificate_verify call, the first wipes of
// the run. When the signer ran: rnd's 32 bytes before the draw and after
// the signature, then the content's buffer. When the call refused: the cap
// bytes of the buffer.
static void check_wipes(int rc, size_t cap) {
    size_t signer = rc == CH_ECAP ? 0 : 3;
    __CPROVER_assert(hca_wipe_count == signer + (rc != CH_OK),
                     "the writer wipes rnd and the content, and a refused buffer");
    if (signer != 0) {
        __CPROVER_assert(hca_wipe_lens[0] == MLDSA87_RND_LEN &&
                             hca_wipe_lens[1] == MLDSA87_RND_LEN &&
                             hca_wipe_lens[2] == HSA_SIGNED_CONTENT_MAX,
                         "the signer's wipes cover rnd and the content's buffer");
    }
    if (rc != CH_OK) {
        __CPROVER_assert(hca_wipe_lens[signer] == cap, "a refusal wipes the whole buffer");
    }
}
