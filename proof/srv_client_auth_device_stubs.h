// The stubs of proof/srv_client_auth_device_harness.c: the calls that
// srv_client_auth_device.c makes, each of which asserts what the file
// passes it and havocs its outputs within what its own harness proves. A
// host server object (CH_SIGN_MLDSA) adds a third algorithm, ML-DSA-87,
// whose verifier takes the signed content whole (docs/decisions.md 297).
//
// Included by that harness alone, after its statics and before
// srv_client_auth_device.c.
#ifndef CH_PROOF_SRV_CLIENT_AUTH_DEVICE_STUBS_H
#define CH_PROOF_SRV_CLIENT_AUTH_DEVICE_STUBS_H

// The last value of a leaf's algorithm: X509_CLIENT_ECDSA_P256 is 1,
// X509_CLIENT_RSA_PSS 2 and X509_CLIENT_MLDSA87 3, which a CA key's
// algorithm shares.
#ifdef CH_SIGN_MLDSA
#define LEAF_ALGORITHM_MAX X509_CLIENT_MLDSA87
#else
#define LEAF_ALGORITHM_MAX X509_CLIENT_RSA_PSS
#endif

// The scheme a key of this algorithm signs with. Written apart from the
// code.
static uint16_t scheme_of(uint8_t algorithm) {
#ifdef CH_SIGN_MLDSA
    if (algorithm == X509_CLIENT_MLDSA87) {
        return SIGALG_MLDSA87;
    }
#endif
    return algorithm == X509_CLIENT_ECDSA_P256 ? SIGALG_ECDSA_P256_SHA256
                                               : SIGALG_RSA_PSS_RSAE_SHA256;
}

// What each stub saw and answered.
static size_t read_calls;
static int read_rc;
static uint8_t read_alert;
static const uint8_t *read_spki;
static size_t read_spki_len;
static size_t read_entries;
static uint8_t read_digest[SHA256_LEN];
static size_t key_calls;
static int key_answer;
static size_t chain_calls;
static int chain_rc;
static uint8_t chain_alert;
static size_t hash_calls;
static size_t ecdsa_calls;
static size_t rsa_calls;
static size_t mldsa_calls;
static int verifier_answer;
static const uint8_t *verified_sig;
static size_t verified_sig_len;

// A key of one of the algorithms, as both of x509_client.h's calls that
// write a leaf leave it.
static void write_leaf(x509_client_leaf_info *out, uint8_t algorithm) {
    size_t key_len = 64;
    if (algorithm == X509_CLIENT_RSA_PSS) {
        key_len = nondet_size_t();
        __CPROVER_assume(key_len >= 256 && key_len <= 384 && key_len % 8 == 0);
    }
#ifdef CH_SIGN_MLDSA
    if (algorithm == X509_CLIENT_MLDSA87) {
        key_len = MLDSA87_PK_LEN;
    }
#endif
    fill_nondet(out->key, sizeof out->key);
    out->key_len = key_len;
    out->algorithm = algorithm;
}

int x509_client_read_leaf(uint32_t cpu, const uint8_t *in, size_t in_len,
                          x509_client_leaf_read *out, uint8_t *alert) {
#ifdef CH_CPU_RUNTIME
    __CPROVER_assert(cpu == session.cfg.cpu, "read leaf: the session's ch_cfg.cpu");
#else
    __CPROVER_assert(cpu == 0, "read leaf: a device object passes 0");
#endif
    __CPROVER_assert(in == list && in_len == list_len, "read leaf: the caller's list");
    __CPROVER_assert(__CPROVER_w_ok(out, sizeof *out), "read leaf: out writable");
    __CPROVER_assert(*alert == ALERT_BAD_CERTIFICATE,
                     "read leaf: the caller seeds bad_certificate");
    read_calls++;
    read_rc = (nondet_u8() & 1) ? CH_OK : CH_EPROTO;
    if (read_rc != CH_OK || in_len < 2) {
        read_rc = CH_EPROTO;
        read_alert = (nondet_u8() & 1) ? ALERT_BAD_CERTIFICATE : ALERT_UNSUPPORTED_EXTENSION;
        *alert = read_alert;
        return read_rc;
    }
    size_t at = nondet_size_t();
    size_t len = nondet_size_t();
    __CPROVER_assume(len >= 2 && len <= in_len && at <= in_len - len);
    read_spki = in + at;
    read_spki_len = len;
    read_entries = nondet_size_t();
    __CPROVER_assume(read_entries >= 1);
    fill_nondet(read_digest, sizeof read_digest);
    out->spki = read_spki;
    out->spki_len = len;
    out->entries = read_entries;
    memcpy(out->spki_sha256, read_digest, sizeof read_digest);
    return CH_OK;
}

int x509_client_read_key(const uint8_t *spki, size_t spki_len, x509_client_leaf_info *out) {
    __CPROVER_assert(read_calls == 1 && read_rc == CH_OK,
                     "read key: after the reader took the list");
    __CPROVER_assert(spki == read_spki && spki_len == read_spki_len,
                     "read key: the SubjectPublicKeyInfo the reader gave");
    __CPROVER_assert(out == &leaf_buffer, "read key: the caller's buffer");
    key_calls++;
    key_answer = (int)(nondet_u8() & 1);
    if (key_answer) {
        uint8_t algorithm = nondet_u8();
        __CPROVER_assume(algorithm >= X509_CLIENT_ECDSA_P256 && algorithm <= LEAF_ALGORITHM_MAX);
        write_leaf(out, algorithm);
    }
    return key_answer;
}

int x509_verify_client_leaf(uint32_t cpu, uint8_t algorithm, const uint8_t *key, size_t key_len,
                            const uint8_t *in, size_t in_len, x509_client_leaf_info *out,
                            uint8_t *alert) {
    const ch_srv_cfg *srv = &session.cfg.srv;
#ifdef CH_CPU_RUNTIME
    __CPROVER_assert(cpu == session.cfg.cpu, "chain: the session's ch_cfg.cpu");
#else
    __CPROVER_assert(cpu == 0, "chain: a device object passes 0");
#endif
    __CPROVER_assert(read_calls == 1 && read_rc == CH_OK, "chain: after the reader took the list");
    __CPROVER_assert(algorithm == srv->client_ca_algorithm && algorithm >= X509_CLIENT_ECDSA_P256 &&
                         algorithm <= LEAF_ALGORITHM_MAX,
                     "chain: the algorithm of the configuration's CA key");
    __CPROVER_assert(key == srv->client_ca_key && key != NULL && key_len == srv->client_ca_key_len,
                     "chain: the configuration's CA key");
    __CPROVER_assert(in == list && in_len == list_len, "chain: the caller's list");
    __CPROVER_assert(out == &leaf_buffer, "chain: the caller's buffer");
    __CPROVER_assert(*alert == ALERT_BAD_CERTIFICATE, "chain: the caller seeds bad_certificate");
    chain_calls++;
    uint8_t pick = nondet_u8();
    chain_rc = pick % 3 == 0 ? CH_OK : pick % 3 == 1 ? CH_EPROTO : CH_EAUTH;
    if (chain_rc != CH_OK) {
        chain_alert = nondet_u8();
        *alert = chain_alert;
        return chain_rc;
    }
    write_leaf(out, algorithm);
    return CH_OK;
}

void srv_hash_client_signed_content(uint32_t cpu, const uint8_t *transcript_hash, size_t hash_len,
                                    uint8_t out[SHA256_LEN]) {
    (void)cpu;
    __CPROVER_assert(hash_len <= HKDF_HASH_MAX && __CPROVER_r_ok(transcript_hash, hash_len),
                     "content: the transcript hash is readable");
    __CPROVER_assert(__CPROVER_w_ok(out, SHA256_LEN), "content: the digest is writable");
    hash_calls++;
    fill_nondet(out, SHA256_LEN);
}

// Each verifier: the leaf's key and a signature that is readable.
static int verifier_stub(const uint8_t *key, const uint8_t *sig, size_t sig_len) {
    __CPROVER_assert(key == leaf_buffer.key, "verifier: the leaf's key");
    __CPROVER_assert(sig_len == 0 || __CPROVER_r_ok(sig, sig_len), "verifier: signature readable");
    verified_sig = sig;
    verified_sig_len = sig_len;
    verifier_answer = (int)(nondet_u8() & 1);
    return verifier_answer;
}

// ECDSA and RSA-PSS take a digest of the signed content that the content
// call wrote.
static void assert_digest(const uint8_t *msg_hash) {
    __CPROVER_assert(hash_calls == 1 && __CPROVER_r_ok(msg_hash, SHA256_LEN),
                     "verifier: the digest of the signed content");
}

int p256_ecdsa_verify(const uint8_t pub[64], const uint8_t msg_hash[32], const uint8_t *sig_der,
                      size_t sig_len) {
    __CPROVER_assert(leaf_buffer.algorithm == X509_CLIENT_ECDSA_P256 && leaf_buffer.key_len == 64,
                     "ecdsa: a P-256 leaf of 64 bytes");
    assert_digest(msg_hash);
    ecdsa_calls++;
    return verifier_stub(pub, sig_der, sig_len);
}

int rsa_pss_verify(const uint8_t *n, size_t n_len, const uint8_t msg_hash[32], const uint8_t *sig,
                   size_t sig_len) {
    __CPROVER_assert(leaf_buffer.algorithm == X509_CLIENT_RSA_PSS && n_len == leaf_buffer.key_len,
                     "rsa: an RSA leaf and its modulus length");
    assert_digest(msg_hash);
    rsa_calls++;
    return verifier_stub(n, sig, sig_len);
}

#ifdef CH_CPU_RUNTIME
// A host object calls the two verifiers with the session's ch_cfg.cpu
// first (p256.h, rsa.h).
int p256_ecdsa_verify_cpu(uint32_t cpu, const uint8_t pub[64], const uint8_t msg_hash[32],
                          const uint8_t *sig_der, size_t sig_len) {
    __CPROVER_assert(cpu == session.cfg.cpu, "ecdsa: the session's ch_cfg.cpu");
    return p256_ecdsa_verify(pub, msg_hash, sig_der, sig_len);
}

int rsa_pss_verify_cpu(uint32_t cpu, const uint8_t *n, size_t n_len, const uint8_t msg_hash[32],
                       const uint8_t *sig, size_t sig_len) {
    __CPROVER_assert(cpu == session.cfg.cpu, "rsa: the session's ch_cfg.cpu");
    return rsa_pss_verify(n, n_len, msg_hash, sig, sig_len);
}
#endif

#ifdef CH_SIGN_MLDSA
// ML-DSA-87 takes the transcript hash, and srv_mldsa.c writes the signed
// content whole: no digest precedes it.
int srv_mldsa_verify_client(const ch_cfg *cfg, const uint8_t key[MLDSA87_PK_LEN],
                            const uint8_t *transcript_hash, size_t hash_len, const uint8_t *sig,
                            size_t sig_len) {
    __CPROVER_assert(cfg == &session.cfg, "mldsa: the session's configuration");
    __CPROVER_assert(leaf_buffer.algorithm == X509_CLIENT_MLDSA87 &&
                         leaf_buffer.key_len == MLDSA87_PK_LEN,
                     "mldsa: an ML-DSA-87 leaf of 2,592 bytes");
    __CPROVER_assert(hash_calls == 0, "mldsa: no digest of the signed content");
    __CPROVER_assert(hash_len <= HKDF_HASH_MAX && __CPROVER_r_ok(transcript_hash, hash_len),
                     "mldsa: the transcript hash is readable");
    mldsa_calls++;
    return verifier_stub(key, sig, sig_len);
}
#endif

#endif
