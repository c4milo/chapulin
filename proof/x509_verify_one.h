// The harness of x509_verify_one_ecdsa, x509_verify_one_rsa and
// x509_verify_one_mldsa: verify_one, the signature check of a copy of
// x509.c, which the harness file includes before this file. The launch
// line passes a host server's defines, so the copy calls the _cpu entry
// of its verifier (docs/decisions.md 334). The stub of that entry asserts
// the caller's cpu value, key and signature, and the digest or the TBS of
// the signed part, then gives any verdict. The harness asserts that
// verify_one calls the verifier at most once, for the key lengths the
// copy admits, and returns its verdict, or 0 with no call.
#ifndef CH_PROOF_X509_VERIFY_ONE_H
#define CH_PROOF_X509_VERIFY_ONE_H

#ifndef CH_CPU_RUNTIME
#error "an x509_verify_one harness needs a host server's defines on its launch line"
#endif

int nondet_int(void);

// What the harness gave verify_one, and what the stub did.
static uint32_t want_cpu;
static const uint8_t *want_key;
static size_t want_key_len;
static const uint8_t *want_sig;
static size_t want_sig_len;
static const signed_part *want_msg;
static int verifier_calls;
static int verifier_result;

static int verifier_stub(uint32_t cpu, const uint8_t *key, size_t key_len, const uint8_t *sig,
                         size_t sig_len) {
    __CPROVER_assert(cpu == want_cpu, "verifier: the caller's cpu value");
    __CPROVER_assert(key == want_key && key_len == want_key_len, "verifier: the caller's key");
    __CPROVER_assert(sig == want_sig && sig_len == want_sig_len,
                     "verifier: the caller's signature");
    verifier_calls++;
    verifier_result = nondet_int() ? 1 : 0;
    return verifier_result;
}

#ifdef X509_ALGORITHM_ECDSA
int p256_ecdsa_verify_cpu(uint32_t cpu, const uint8_t pub[64], const uint8_t msg_hash[32],
                          const uint8_t *sig_der, size_t sig_len) {
    __CPROVER_assert(msg_hash == want_msg->hash, "ecdsa: the digest of the signed part");
    return verifier_stub(cpu, pub, 64, sig_der, sig_len);
}
#elif defined(X509_ALGORITHM_MLDSA)
int mldsa87_verify_cpu(uint32_t cpu, const uint8_t *pk, size_t pk_len, const uint8_t *msg,
                       size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *sig,
                       size_t sig_len) {
    __CPROVER_assert(msg == want_msg->tbs && msg_len == want_msg->tbs_len,
                     "mldsa: the TBS of the signed part");
    __CPROVER_assert(ctx == NULL && ctx_len == 0, "mldsa: an empty context");
    return verifier_stub(cpu, pk, pk_len, sig, sig_len);
}
#else
int rsa_pss_verify_cpu(uint32_t cpu, const uint8_t *n, size_t n_len, const uint8_t msg_hash[32],
                       const uint8_t *sig, size_t sig_len) {
    __CPROVER_assert(msg_hash == want_msg->hash, "rsa: the digest of the signed part");
    return verifier_stub(cpu, n, n_len, sig, sig_len);
}
#endif

int main(void) {
    // No stub reads a byte of the key, the signature or the TBS, so one
    // byte of each stands for any length.
    static uint8_t key[1];
    static uint8_t sig[1];
    signed_part msg;
#ifdef X509_ALGORITHM_MLDSA
    static uint8_t tbs[1];
    msg.tbs = tbs;
    msg.tbs_len = nondet_size_t();
#endif
    want_cpu = nondet_u32();
    want_key = key;
    want_key_len = nondet_size_t();
    want_sig = sig;
    want_sig_len = nondet_size_t();
    want_msg = &msg;
    int rc = verify_one(want_cpu, want_key, want_key_len, &msg, want_sig, want_sig_len);
#ifdef X509_ALGORITHM_ECDSA
    int admitted = want_key_len == 64;
#elif defined(X509_ALGORITHM_MLDSA)
    int admitted = 1;
#else
    int admitted = want_key_len == want_sig_len;
#endif
    __CPROVER_assert(verifier_calls == (admitted ? 1 : 0),
                     "one verifier call exactly for a key length the copy admits");
    __CPROVER_assert(rc == (admitted ? verifier_result : 0),
                     "the verifier's verdict, or 0 with no call");
    return 0;
}

#endif
