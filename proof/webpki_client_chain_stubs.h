// The SHA-256 stubs of the webpki_client_chain harnesses, which
// proof/webpki_chain_harness.c includes under CH_PROOF_CLIENT_CHAIN, ahead
// of webpki.c. The client walk hashes its leaf's SubjectPublicKeyInfo once
// on CH_OK, and the counts and the pointers below record that call for the
// asserts in the harness's main.
#ifndef CH_PROOF_WEBPKI_CLIENT_CHAIN_STUBS_H
#define CH_PROOF_WEBPKI_CLIENT_CHAIN_STUBS_H

// SHA-256's three calls, as the sha256 harness proves them: the update
// reads n bytes at p, and the final writes SHA256_LEN bytes. The stubs
// record what was hashed and where the digest went.
static size_t hash_updates;
static size_t hash_finals;
static const uint8_t *hashed;
static size_t hashed_len;
static const uint8_t *digest_at;

void sha256_init(sha256 *s) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "sha256 stub: the state is writable");
}

#ifdef CH_CPU_RUNTIME
// In a host object the update and the final take the session's value,
// which the walk's caller puts in trust->cpu (docs/decisions.md 334).
// No stub stands for sha256_update or sha256_final here, so a call of
// either hashes nothing that the count asserts in main see.
static uint32_t trust_cpu;

void sha256_update_cpu(uint32_t cpu, sha256 *s, const uint8_t *p, size_t n) {
    __CPROVER_assert(cpu == trust_cpu, "sha256 stub: the update takes trust->cpu");
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "sha256 stub: the state is writable");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(p, n), "sha256 stub: the input is readable");
    hash_updates++;
    hashed = p;
    hashed_len = n;
}

void sha256_final_cpu(uint32_t cpu, sha256 *s, uint8_t out[SHA256_LEN]) {
    __CPROVER_assert(cpu == trust_cpu, "sha256 stub: the final takes trust->cpu");
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "sha256 stub: the state is writable");
    __CPROVER_assert(__CPROVER_w_ok(out, SHA256_LEN), "sha256 stub: the digest is writable");
    hash_finals++;
    digest_at = out;
    for (size_t i = 0; i < SHA256_LEN; i++) {
        out[i] = nondet_u8();
    }
}
#else
void sha256_update(sha256 *s, const uint8_t *p, size_t n) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "sha256 stub: the state is writable");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(p, n), "sha256 stub: the input is readable");
    hash_updates++;
    hashed = p;
    hashed_len = n;
}

void sha256_final(sha256 *s, uint8_t out[SHA256_LEN]) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "sha256 stub: the state is writable");
    __CPROVER_assert(__CPROVER_w_ok(out, SHA256_LEN), "sha256 stub: the digest is writable");
    hash_finals++;
    digest_at = out;
    for (size_t i = 0; i < SHA256_LEN; i++) {
        out[i] = nondet_u8();
    }
}
#endif

#endif
