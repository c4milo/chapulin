// Proves: the calls of handshake_client_auth.c read and write only inside
// their own buffers and commit no undefined behavior, over the
// unconstrained identity slots the object holds, either value of the sink, every offer,
// every transcript hash length a client derives, and every buffer for the
// CertificateVerify. It also proves four facts:
//   - hca_certificate_head answers 0 or 1, and a head it writes states a
//     length that its 3-byte field holds;
//   - hca_select names a scheme only when the request offered it and its
//     slot is provisioned, and the ECDSA slot first;
//   - a CertificateVerify that is written fits the buffer and states the
//     scheme and the length of the signature;
//   - a refused CertificateVerify leaves *out_len 0 and internal_error.
//
// The domain. Each slot is written field by field, so every pointer in it
// is a real object or NULL. A chain pointer names an array of 255
// certificates, the most chain_count counts. Each certificate's der is a
// real object or NULL, and its len is unconstrained: chain_total reads no
// byte of a certificate, so a length near SIZE_MAX is in the domain, and
// the proof shows that the sums cannot wrap. Each key pointer names one
// of four objects, as in srv_auth_harness.c: the object its scheme
// wants, the object the other scheme wants, a short object, or NULL. The
// caller's contract is that priv_len and pub_len do not exceed the
// objects they measure. The RSA modulus's length is any value up to its
// object, so that key_lengths_match sees every length.
//
// The proof is three formulas. proof/hca_chain_harness.c defines
// HCA_CHAIN and proves hca_config_ok, whose sums over 255 certificates
// are the costly part. proof/hca_head_harness.c defines HCA_HEAD too and
// proves hca_certificate_head, which sums the chain again. This file
// alone proves the choice of scheme and the CertificateVerify, which read
// no certificate.
//
// The build is TRANSPORT=tcp-nonblocking, so the sink is on_record_out,
// which is NULL or a function. The QUIC arm reads on_crypto_out the same
// way, and the blocking arm reads no field. The launches without a
// wrapper build a TRUST=webpki client, which holds both slots. The
// wrappers hca_rsa and hca_ecdsa build a raw client, which holds the slot
// of its TRUST value's algorithm alone (srv_cfg_types.h), and
// hca_chain_rsa and hca_chain_ecdsa prove hca_config_ok there. hca_mldsa
// and hca_chain_mldsa build PROFILE=cnsa2's raw-mldsa client, which holds
// the ML-DSA-87 slot alone. There a key pointer names the secret key's
// object, the public key's, a short one or NULL, and the public key's
// length is any value up to the secret key's object, so that
// key_lengths_match sees every length.
//
// The signers, the ECDSA key test, the hash of the signed content and the
// random source are contract stubs, for the reason srv_auth_harness.c
// gives: each has its own harness, and each stub asserts what the real
// call reads and writes. The RSA key test, rsa_pss_sign_key_ok, is inline
// in rsa_sign.h, so it runs here as written. Under ML-DSA-87 the signer
// and the signed content are stubs too: mldsa_signer_harness.c proves the
// signer, and bin/cnsa2_test_mldsa holds the content to its bytes. That
// stub writes no signature, because nothing here reads one. What this
// does not reach: any claim that a signature is correct.
#define CH_PROOF_STUB_SHA256
#include "harness.h"

#include "handshake_client_auth.c"

#ifdef CH_CLIENT_SLOT_MLDSA87
int mldsa87_sign(uint8_t sig[MLDSA87_SIG_LEN], const uint8_t *sk, size_t sk_len, const uint8_t *pk,
                 size_t pk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                 size_t ctx_len, const uint8_t rnd[MLDSA87_RND_LEN]) {
    __CPROVER_assert(sk_len == MLDSA87_SK_LEN && __CPROVER_r_ok(sk, sk_len),
                     "mldsa87_sign: secret key readable at its length");
    __CPROVER_assert(pk_len == MLDSA87_PK_LEN && __CPROVER_r_ok(pk, pk_len),
                     "mldsa87_sign: public key readable at its length");
    __CPROVER_assert(__CPROVER_r_ok(msg, msg_len), "mldsa87_sign: content readable");
    __CPROVER_assert(ctx == NULL && ctx_len == 0, "mldsa87_sign: the context is empty");
    __CPROVER_assert(__CPROVER_r_ok(rnd, MLDSA87_RND_LEN), "mldsa87_sign: rnd readable");
    __CPROVER_assert(__CPROVER_w_ok(sig, MLDSA87_SIG_LEN), "mldsa87_sign: signature writable");
    return nondet_u8() ? 1 : 0;
}

// handshake_auth.c's content of RFC 9846 §4.5.2, whole: at most
// HSA_SIGNED_CONTENT_MAX bytes, and at least the 64 spaces, the context
// string and a hash.
size_t hsa_client_signed_content(const uint8_t *hash, size_t hash_len,
                                 uint8_t out[HSA_SIGNED_CONTENT_MAX]) {
    __CPROVER_assert(hash_len <= HKDF_HASH_MAX && __CPROVER_r_ok(hash, hash_len),
                     "hsa_client_signed_content: hash readable");
    __CPROVER_assert(__CPROVER_w_ok(out, HSA_SIGNED_CONTENT_MAX),
                     "hsa_client_signed_content: writable");
    size_t n = nondet_size_t();
    __CPROVER_assume(n > 64 && n <= HSA_SIGNED_CONTENT_MAX);
    return n;
}
#else

int p256_sign_hedged(uint8_t widemul, const uint8_t priv[P256_PRIV_LEN], const uint8_t msg_hash[32],
                     const uint8_t noise[P256_NOISE_LEN], uint8_t *sig, size_t cap,
                     size_t *sig_len) {
    (void)widemul;
    __CPROVER_assert(__CPROVER_r_ok(priv, P256_PRIV_LEN), "p256_sign_hedged: key readable");
    __CPROVER_assert(__CPROVER_r_ok(msg_hash, SHA256_LEN), "p256_sign_hedged: digest readable");
    __CPROVER_assert(__CPROVER_r_ok(noise, P256_NOISE_LEN), "p256_sign_hedged: noise readable");
    __CPROVER_assert(__CPROVER_w_ok(sig, cap), "p256_sign_hedged: output writable");
    __CPROVER_assert(__CPROVER_w_ok(sig_len, sizeof *sig_len), "p256_sign_hedged: length writable");
    if (!nondet_u8()) {
        return 0;
    }
    size_t n = nondet_size_t();
    __CPROVER_assume(n > 0 && n <= P256_SIG_MAX && n <= cap);
    fill_nondet(sig, n);
    *sig_len = n;
    return 1;
}

int rsa_pss_sign(uint32_t cpu, const ch_rsa_priv *k, const uint8_t msg_hash[32],
                 const uint8_t salt[RSA_PSS_SALT_LEN], const uint8_t blind[RSA_BLIND_LEN],
                 uint8_t *sig, size_t cap, size_t *sig_len) {
    (void)cpu;
    __CPROVER_assert(__CPROVER_r_ok(k, sizeof *k), "rsa_pss_sign: key readable");
    __CPROVER_assert(__CPROVER_r_ok(msg_hash, SHA256_LEN), "rsa_pss_sign: digest readable");
    __CPROVER_assert(__CPROVER_r_ok(salt, RSA_PSS_SALT_LEN), "rsa_pss_sign: salt readable");
    __CPROVER_assert(__CPROVER_r_ok(blind, RSA_BLIND_LEN), "rsa_pss_sign: blind readable");
    __CPROVER_assert(__CPROVER_w_ok(sig, cap), "rsa_pss_sign: output writable");
    __CPROVER_assert(__CPROVER_w_ok(sig_len, sizeof *sig_len), "rsa_pss_sign: length writable");
    // The real signer writes k->n_len bytes, and refuses a cap under it.
    if (!nondet_u8() || cap < k->n_len) {
        return 0;
    }
    fill_nondet(sig, k->n_len);
    *sig_len = k->n_len;
    return 1;
}

int p256_sign_key_ok(const uint8_t priv[P256_PRIV_LEN]) {
    __CPROVER_assert(__CPROVER_r_ok(priv, P256_PRIV_LEN), "p256_sign_key_ok: key readable");
    return nondet_u8() ? 1 : 0;
}

// handshake_auth.c's digest of RFC 9846 §4.5.2's content, which
// handshake_auth_harness.c proves.
void hsa_hash_client_signed_content(uint32_t cpu, uint16_t scheme, const uint8_t *hash,
                                    size_t hash_len, uint8_t *out) {
    __CPROVER_assert(cpu == 0, "hsa_hash_client_signed_content: a device object passes 0");
    __CPROVER_assert(scheme == SIGALG_ECDSA_P256_SHA256 || scheme == SIGALG_RSA_PSS_RSAE_SHA256,
                     "hsa_hash_client_signed_content: a scheme of this client");
    __CPROVER_assert(__CPROVER_r_ok(hash, hash_len), "hsa_hash_client_signed_content: readable");
    __CPROVER_assert(__CPROVER_w_ok(out, SHA256_LEN), "hsa_hash_client_signed_content: writable");
    fill_nondet(out, SHA256_LEN);
}

#endif

// rand.h's hook, which every signer's draws reach through rand_draw.
void ch_rand_bytes(uint8_t *p, size_t n) {
    __CPROVER_assert(__CPROVER_w_ok(p, n), "ch_rand_bytes: output writable");
    fill_nondet(p, n);
}

// A sink a caller names: this file never calls it.
static int sink(void *io, const uint8_t *p, size_t n) {
    (void)io;
    (void)p;
    (void)n;
    return 0;
}

static ch_cert certs[255];
static uint8_t cert_bytes[1];
static uint8_t short_key[8];
#ifdef CH_CLIENT_SLOT_MLDSA87
static uint8_t mldsa_sk[MLDSA87_SK_LEN];
static uint8_t mldsa_pk[MLDSA87_PK_LEN];
#else
static uint8_t ecdsa_priv[P256_PRIV_LEN];
static uint8_t ecdsa_pub[HCA_P256_PUB_LEN];
static ch_rsa_priv rsa_priv;
static uint8_t rsa_modulus[CH_RSA_MODULUS_MAX];
#endif

// Fresh key bytes, and under HCA_CHAIN fresh certificates, each stored
// through its own type. Outside HCA_CHAIN no call reads a certificate.
// No call reads an ML-DSA-87 key's bytes, since its signer is a stub, so
// those objects keep their zeros.
static void havoc_objects(void) {
#ifdef HCA_CHAIN
    for (size_t i = 0; i < sizeof certs / sizeof certs[0]; i++) {
        certs[i].der = nondet_u8() ? cert_bytes : NULL;
        certs[i].len = nondet_size_t();
    }
#endif
#ifndef CH_CLIENT_SLOT_MLDSA87
    fill_nondet(ecdsa_priv, sizeof ecdsa_priv);
    fill_nondet(ecdsa_pub, sizeof ecdsa_pub);
    fill_nondet(rsa_priv.n, sizeof rsa_priv.n);
    rsa_priv.n_len = nondet_size_t();
    fill_nondet(rsa_modulus, sizeof rsa_modulus);
#endif
}

// The private key a slot names, with a length the object holds.
static const void *nondet_priv(size_t *len) {
    switch (nondet_u8() & 3) {
#ifdef CH_CLIENT_SLOT_MLDSA87
    case 0:
        *len = sizeof mldsa_sk;
        return mldsa_sk;
    case 1:
        *len = sizeof mldsa_pk;
        return mldsa_pk;
#else
    case 0:
        *len = sizeof ecdsa_priv;
        return ecdsa_priv;
    case 1:
        *len = sizeof rsa_priv;
        return &rsa_priv;
#endif
    case 2:
        *len = sizeof short_key;
        return short_key;
    default:
        *len = nondet_u8() & 1;
        return NULL;
    }
}

// The public key a slot names, the same four ways. The modulus's length is
// any value up to its object.
static const uint8_t *nondet_pub(size_t *len) {
    switch (nondet_u8() & 3) {
#ifdef CH_CLIENT_SLOT_MLDSA87
    case 0:
        *len = sizeof mldsa_pk;
        return mldsa_pk;
    case 1:
        *len = nondet_size_t();
        __CPROVER_assume(*len <= sizeof mldsa_sk);
        return mldsa_sk;
#else
    case 0:
        *len = sizeof ecdsa_pub;
        return ecdsa_pub;
    case 1:
        *len = nondet_size_t();
        __CPROVER_assume(*len <= sizeof rsa_modulus);
        return rsa_modulus;
#endif
    case 2:
        *len = sizeof short_key;
        return short_key;
    default:
        *len = nondet_u8() & 1;
        return NULL;
    }
}

static void make_identity(ch_identity *id) {
    id->chain = nondet_u8() ? certs : NULL;
    id->chain_count = nondet_u8();
    id->priv = nondet_priv(&id->priv_len);
    id->pub = nondet_pub(&id->pub_len);
}

static void make_cfg(ch_cfg *cfg) {
    havoc_objects();
#ifdef CH_CLIENT_SLOT_ECDSA_P256
    make_identity(&cfg->client_ecdsa_p256);
#endif
#ifdef CH_CLIENT_SLOT_RSA_PSS
    make_identity(&cfg->client_rsa_pss);
#endif
#ifdef CH_CLIENT_SLOT_MLDSA87
    make_identity(&cfg->client_mldsa87);
#endif
    cfg->on_record_out = nondet_u8() ? sink : NULL;
}

// The head of any slot: 0 or 1, and a head that states a length its
// 3-byte field holds, at least the 4 bytes of an empty list. After a head
// is written, as put_certificate does, any entry's prefix: its CH_ASSERT
// holds only if the head's sum refused every length outside 1 to 2^24-1.
static void check_frame(const ch_identity *id) {
    if (id->chain_count == 0) {
        return;
    }
    uint8_t head[HCA_CERTIFICATE_HEAD_LEN];
    int written = hca_certificate_head(id, head);
    __CPROVER_assert(written == 0 || written == 1, "hca_certificate_head answers 0 or 1");
    if (!written) {
        return;
    }
    size_t stated = (size_t)head[1] << 16 | (size_t)head[2] << 8 | head[3];
    __CPROVER_assert(head[0] == HS_CERTIFICATE && stated >= HCA_CERTIFICATE_HEAD_LEN - 4,
                     "the head states the message");
    uint8_t i = nondet_u8();
    __CPROVER_assume(i < id->chain_count);
    uint8_t prefix[HCA_ENTRY_PREFIX_LEN];
    hca_entry_prefix(id->chain[i].len, prefix);
}

// The scheme for every offer, against its rule.
static void check_select(const ch_cfg *cfg) {
    uint8_t offered = nondet_u8();
    uint16_t chosen = hca_select(cfg, offered);
    int ecdsa = 0;
    int rsa = 0;
    int mldsa = 0;
#ifdef CH_CLIENT_SLOT_ECDSA_P256
    ecdsa = (offered & HSP_OFFERED_ECDSA_P256) != 0 && slot_provisioned(&cfg->client_ecdsa_p256);
#endif
#ifdef CH_CLIENT_SLOT_RSA_PSS
    rsa = (offered & HSP_OFFERED_RSA_PSS) != 0 && slot_provisioned(&cfg->client_rsa_pss);
#endif
#ifdef CH_CLIENT_SLOT_MLDSA87
    mldsa = (offered & HSP_OFFERED_MLDSA87) != 0 && slot_provisioned(&cfg->client_mldsa87);
#endif
    uint16_t want = mldsa ? SIGALG_MLDSA87 : 0;
    want = rsa ? SIGALG_RSA_PSS_RSAE_SHA256 : want;
    want = ecdsa ? SIGALG_ECDSA_P256_SHA256 : want;
    __CPROVER_assert(chosen == want,
                     "hca_select names an offered, provisioned slot the object holds, ECDSA first");
}

// The CertificateVerify of the slot of sigalg, in any buffer.
static void check_verify(const ch_cfg *cfg, uint16_t sigalg) {
    uint8_t hash[HKDF_HASH_MAX];
    fill_nondet(hash, sizeof hash);
    size_t hash_len = nondet_u8() ? SHA256_LEN : HKDF_HASH_MAX;
    uint8_t out[HCA_CERTIFICATE_VERIFY_MAX];
    size_t cap = nondet_size_t();
    __CPROVER_assume(cap <= sizeof out);
    size_t out_len = nondet_size_t();
    uint8_t alert = nondet_u8();
    int rc = hca_write_certificate_verify(cfg, sigalg, hash, hash_len, out, cap, &out_len, &alert);
#ifdef HCA_CHECK_WIPES
    // proof/hca_mldsa_harness.c holds the writer's wipes to their lengths.
    HCA_CHECK_WIPES(rc, cap);
#endif
    if (rc != CH_OK) {
        __CPROVER_assert(out_len == 0 && alert == ALERT_INTERNAL_ERROR,
                         "a refusal leaves no length and internal_error");
        return;
    }
    size_t sig_len = (size_t)out[6] << 8 | out[7];
    __CPROVER_assert(out_len <= cap && out_len == 8 + sig_len && out[0] == HS_CERTIFICATE_VERIFY &&
                         out[4] == (uint8_t)(sigalg >> 8) && out[5] == (uint8_t)sigalg,
                     "a written CertificateVerify fits and states its scheme and length");
}

#ifdef HCA_HEAD
// The head of the ECDSA slot. hca_certificate_head requires a chain that
// names chain_count certificates, which an init call checked, so this
// assumes a chain that is not NULL: certs holds 255, the most chain_count
// counts. chain_total reads no field the scheme sets, so the RSA-PSS
// slot's head is the same code.
int main(void) {
    ch_cfg cfg;
    make_cfg(&cfg);
    __CPROVER_assume(cfg.client_ecdsa_p256.chain != NULL);
    check_frame(&cfg.client_ecdsa_p256);
    return 0;
}
#elif defined(HCA_CHAIN)
// hca_config_ok over the slots the object holds. Its sums read the chain, so this formula
// holds them apart from the signing path and from the head: a formula
// that sums one chain twice did not converge at 32 certificates, even
// with no claim that relates the two sums.
int main(void) {
    ch_cfg cfg;
    make_cfg(&cfg);
    int ok = hca_config_ok(&cfg);
    __CPROVER_assert(ok == 0 || ok == 1, "hca_config_ok answers 0 or 1");
    return 0;
}
#else
// The scheme for every offer, then the CertificateVerify of the slot
// selected. hca_write_certificate_verify requires a slot hca_config_ok
// accepted, and of that rule the signers rely on the key lengths alone,
// which this assumes. HCA_CHAIN proves the rest of the rule.
int main(void) {
    ch_cfg cfg;
    make_cfg(&cfg);
    check_select(&cfg);
    uint16_t sigalg = hca_select(&cfg, nondet_u8());
    if (sigalg != 0) {
        __CPROVER_assume(key_lengths_match(hca_identity(&cfg, sigalg), sigalg));
        check_verify(&cfg, sigalg);
    }
    return 0;
}
#endif
