// The server's own authentication flight: which provisioned identity
// signs a CertificateVerify, what that signature covers, and the
// boot-time check that a provisioned key pair works. srv_auth.h states
// the contract each function below meets and the reasons behind it.
//
// Two signers do the arithmetic and this file calls one of them per
// scheme: p256_sign_hedged for SIGALG_ECDSA_P256_SHA256 and rsa_pss_sign
// for SIGALG_RSA_PSS_RSAE_SHA256. Each signer takes one random input, the
// ECDSA nonce's noise and the RSA-PSS salt, and this file draws each from
// the source the configuration names (sign_ecdsa and sign_rsa_pss,
// INV-4). The boot-time check calls the matching verifier,
// p256_ecdsa_verify or rsa_pss_verify, which a ROLE=server object already
// carries, and in a host object rsa_pss_verify_cpu under the
// configuration's ch_cfg.cpu.
//
// No line here reads a byte behind ch_identity.priv. This file tests
// priv_len against the size of the type the scheme's signer declares
// and hands the pointer on, to the signer or to the signer's own key
// test, so the private key is read inside p256_sign.c, rsa_sign.[ch]
// and, in a host object, rsa_sign64.[ch], and nowhere else.
//
// An object that signs ML-DSA-87 (CH_SIGN_MLDSA), every host server,
// holds a third slot, mldsa87. srv_mldsa.c signs and checks it, and this
// file asks srv_mldsa.h's calls about it (docs/decisions.md 180).
#include "srv_auth.h"

// A PROFILE=cnsa2 server signs ML-DSA-87 alone, and srv_mldsa.c defines
// srv_auth.h's calls for it (docs/decisions.md 162).
#if defined(CH_ROLE_SERVER) && !defined(CH_PROFILE_CNSA2)

#include <string.h>

#include "ch_assert.h"
#include "cpu.h"
#include "ct.h"
#include "handshake_message.h"
#include "p256.h"
#include "p256_sign.h"
#include "rand_draw.h"
#include "rsa.h"
#include "rsa_sign.h"
#include "srv_mldsa.h"
#include "widemul.h"

// The 64 bytes of 0x20 that RFC 9846 section 4.5.2 puts in front of the
// signed content.
#define SRV_SIGNED_PAD_LEN 64

// The context string of a server's CertificateVerify. Every copy below
// writes sizeof this array, which carries the terminating NUL, and that
// NUL is the single separator byte section 4.5.2 puts after the string.
static const char srv_cv_context[] = "TLS 1.3, server CertificateVerify";

// The context string of a client's CertificateVerify, the other direction
// of section 4.5.2, which a server reads where it asked its client for a
// certificate (docs/decisions.md 257). The two strings have one length.
static const char client_cv_context[] = "TLS 1.3, client CertificateVerify";
_Static_assert(sizeof client_cv_context == sizeof srv_cv_context,
               "the two context strings size one staging array");

// The largest signed content this build assembles, in bytes: the
// padding, the context string with its separator, and the longest
// transcript hash any cipher suite names (SRV_COOKIE_HASH_MAX).
#define SRV_SIGNED_CONTENT_MAX (SRV_SIGNED_PAD_LEN + sizeof srv_cv_context + SRV_COOKIE_HASH_MAX)

// The bytes each scheme's key pointers name. The ECDSA private scalar
// is P256_PRIV_LEN (p256_sign.h) and its public point is the 64-byte
// X||Y p256_ecdsa_verify reads (p256.h). The RSA private key is one
// ch_rsa_priv (rsa_key.h) and its public modulus is pub_len bytes,
// whose range rsa_pss_verify checks itself.
#define SRV_P256_PUB_LEN 64

// True when the caller provisioned this slot: a chain holding at least
// one entry and both key pointers set. It reads no byte of either key
// and no byte of the chain.
static int identity_provisioned(const ch_identity *id) {
    return id->chain != NULL && id->chain_count > 0 && id->priv != NULL && id->pub != NULL;
}

uint8_t srv_identity_live(const ch_cfg *cfg) {
    uint8_t live = 0;
    if (identity_provisioned(&cfg->srv.ecdsa_p256)) {
        live |= SRV_IDENTITY_ECDSA_P256;
    }
    if (identity_provisioned(&cfg->srv.rsa_pss)) {
        live |= SRV_IDENTITY_RSA_PSS;
    }
#ifdef CH_SIGN_MLDSA
    if (srv_mldsa_live(cfg)) {
        live |= SRV_IDENTITY_MLDSA87;
    }
#endif
    return live;
}

uint16_t srv_select_sigalg(const ch_cfg *cfg, uint8_t offered) {
    uint8_t live = srv_identity_live(cfg);
#ifdef CH_SIGN_MLDSA
    // CNSA 2.0's one signature scheme, ahead of the other two
    // (docs/decisions.md 180).
    if ((offered & SRV_SIGALG_MLDSA87) != 0 && (live & SRV_IDENTITY_MLDSA87) != 0) {
        return SIGALG_MLDSA87;
    }
#endif
    if ((offered & SRV_SIGALG_ECDSA_P256) != 0 && (live & SRV_IDENTITY_ECDSA_P256) != 0) {
        return SIGALG_ECDSA_P256_SHA256;
    }
    if ((offered & SRV_SIGALG_RSA_PSS) != 0 && (live & SRV_IDENTITY_RSA_PSS) != 0) {
        return SIGALG_RSA_PSS_RSAE_SHA256;
    }
    return 0;
}

const ch_identity *srv_identity_for(const ch_cfg *cfg, uint16_t sigalg) {
    const ch_identity *id;
    if (sigalg == SIGALG_ECDSA_P256_SHA256) {
        id = &cfg->srv.ecdsa_p256;
    } else if (sigalg == SIGALG_RSA_PSS_RSAE_SHA256) {
        id = &cfg->srv.rsa_pss;
#ifdef CH_SIGN_MLDSA
    } else if (sigalg == SIGALG_MLDSA87) {
        id = &cfg->srv.mldsa87;
#endif
    } else {
        // Every other code point, including the RSASSA-PKCS1-v1_5 ones
        // RFC 9846 section 4.3.3 leaves undefined for signed handshake
        // messages.
        return NULL;
    }
    if (!identity_provisioned(id)) {
        return NULL;
    }
    return id;
}

// The SHA-256 of the signed content of RFC 9846 section 4.5.2 under one of
// the two context strings above: 64 bytes of 0x20, the string, its
// separator, and the transcript hash.
static void hash_signed_content(uint32_t cpu, const char *context, const uint8_t *transcript_hash,
                                size_t hash_len, uint8_t out[SHA256_LEN]) {
    CH_ASSERT(hash_len >= SHA256_LEN && hash_len <= SRV_COOKIE_HASH_MAX);

    uint8_t content[SRV_SIGNED_CONTENT_MAX];
    memset(content, 0x20, SRV_SIGNED_PAD_LEN);
    // sizeof keeps the NUL, which is the separator byte.
    memcpy(content + SRV_SIGNED_PAD_LEN, context, sizeof srv_cv_context);
    memcpy(content + SRV_SIGNED_PAD_LEN + sizeof srv_cv_context, transcript_hash, hash_len);

    // The hash runs on the path cpu picks: sha256.h's entries in a host
    // object, and sha256.c's calls in a device object, which holds one
    // SHA-256 and reads no value.
    sha256 s;
    sha256_init(&s);
#ifdef CH_CPU_RUNTIME
    sha256_update_cpu(cpu, &s, content, SRV_SIGNED_PAD_LEN + sizeof srv_cv_context + hash_len);
    sha256_final_cpu(cpu, &s, out);
#else
    (void)cpu;
    sha256_update(&s, content, SRV_SIGNED_PAD_LEN + sizeof srv_cv_context + hash_len);
    sha256_final(&s, out);
#endif

    // Both the staging array and the hash context hold the transcript
    // hash, which is derived from secrets.
    ct_wipe(content, sizeof content);
    ct_wipe(&s, sizeof s);
}

void srv_hash_signed_content(uint32_t cpu, uint16_t sigalg, const uint8_t *transcript_hash,
                             size_t hash_len, uint8_t out[SHA256_LEN]) {
    // The SignatureScheme names the hash run over the content, and the
    // cipher suite names the transcript hash that goes inside it. Both
    // schemes this build signs with name SHA-256, so one arm covers
    // both; a scheme naming another hash needs its own arm here and a
    // wider out. This assert catches a caller that reached here with a
    // scheme srv_identity_for never returns an identity for, which is a
    // selection bug and not peer input.
    CH_ASSERT(sigalg == SIGALG_ECDSA_P256_SHA256 || sigalg == SIGALG_RSA_PSS_RSAE_SHA256);
    hash_signed_content(cpu, srv_cv_context, transcript_hash, hash_len, out);
}

void srv_hash_client_signed_content(uint32_t cpu, const uint8_t *transcript_hash, size_t hash_len,
                                    uint8_t out[SHA256_LEN]) {
    hash_signed_content(cpu, client_cv_context, transcript_hash, hash_len, out);
}

// Whether this file's signers sign the scheme: ECDSA P-256 and RSA-PSS,
// and not mldsa87, which srv_mldsa.c signs.
static int signed_here(uint16_t sigalg) {
    return sigalg == SIGALG_ECDSA_P256_SHA256 || sigalg == SIGALG_RSA_PSS_RSAE_SHA256;
}

// True when the slot's two lengths are the lengths this scheme's key
// types have. It is what makes the pointers safe to pass on: p256_sign
// reads P256_PRIV_LEN bytes and p256_ecdsa_verify reads SRV_P256_PUB_LEN
// bytes whatever the slot claims, and rsa_pss_sign reads a whole
// ch_rsa_priv. The RSA modulus is held to an upper bound alone: its
// signature is pub_len bytes, which signature_bound below tests against
// the buffer, and the flight's buffer holds SRV_SIG_MAX. rsa_pss_verify
// takes pub_len as a parameter and checks the rest of its range.
static int key_lengths_match(const ch_identity *id, uint16_t sigalg) {
    if (sigalg == SIGALG_ECDSA_P256_SHA256) {
        return id->priv_len == P256_PRIV_LEN && id->pub_len == SRV_P256_PUB_LEN;
    }
    return id->priv_len == sizeof(ch_rsa_priv) && id->pub_len <= SRV_SIG_MAX;
}

// Whether one provisioned slot is one the flight can present and sign
// with: its key lengths match, the scheme's signer takes its private
// key, and a Certificate message can carry its chain. Each is a fact
// about the configuration, so srv_identities_usable asks all three
// before a session starts rather than when the flight signs.
static int identity_usable(const ch_cfg *cfg, const ch_identity *id, uint16_t sigalg) {
    if (!key_lengths_match(id, sigalg) || !srv_certificate_fits(id)) {
        return 0;
    }
    if (sigalg == SIGALG_ECDSA_P256_SHA256) {
        return p256_sign_key_ok(id->priv);
    }
    // The key test of the signer this configuration's sessions run
    // (widemul.h): in a host object that states its multiply, the test
    // that the key's primes multiply to its modulus as well.
    return widemul_rsa_pss_sign_key_ok(widemul_answer(cfg), id->priv);
}

int srv_identities_usable(const ch_cfg *cfg) {
    uint8_t live = srv_identity_live(cfg);
    if ((live & SRV_IDENTITY_ECDSA_P256) != 0 &&
        !identity_usable(cfg, &cfg->srv.ecdsa_p256, SIGALG_ECDSA_P256_SHA256)) {
        return 0;
    }
    if ((live & SRV_IDENTITY_RSA_PSS) != 0 &&
        !identity_usable(cfg, &cfg->srv.rsa_pss, SIGALG_RSA_PSS_RSAE_SHA256)) {
        return 0;
    }
#ifdef CH_SIGN_MLDSA
    if (!srv_mldsa_usable(cfg)) {
        return 0;
    }
#endif
    return 1;
}

// The bytes this identity's signature takes, which is what cap must
// hold. An RSA-PSS signature is exactly as long as the modulus, and
// pub_len is that length, so the RSA answer is exact. A DER
// ECDSA-Sig-Value is 70, 71 or 72 bytes depending on the leading zero
// each INTEGER needs, a choice the signature values make, so the ECDSA
// answer is the longest of the three and p256_sign refuses a cap below
// what it actually writes.
static size_t signature_bound(const ch_identity *id, uint16_t sigalg) {
    if (sigalg == SIGALG_ECDSA_P256_SHA256) {
        return P256_SIG_MAX;
    }
    return id->pub_len;
}

// Signs one digest with the RSA-PSS identity under a salt and a blind
// drawn for this signature alone, in one draw from the source cfg names:
// the salt's 32 bytes, then the blind's 16. rsa_pss_sign holds the salt to
// rand.h's contract: CH_ASSERT fires on an all-zero salt, which a source
// that returned without writing leaves. The salt goes out inside the
// signature, so it is not secret. The blind is a secret: the ladder reads
// its first 8 bytes as the r of its exponent, and the 64-bit signer reads
// all 16 as the r_p and r_q of dp and dq (rsa_sign.h). The call draws all
// 16 in every session, so each signature draws the same bytes in every
// build. Both are wiped, because the caller's stack outlives the
// signature.
static int sign_rsa_pss(const ch_cfg *cfg, const ch_identity *id, const uint8_t digest[SHA256_LEN],
                        uint8_t *sig, size_t cap, size_t *sig_len) {
    uint8_t drawn[RSA_PSS_SALT_LEN + RSA_BLIND_LEN];
    rand_draw(cfg, drawn, sizeof drawn);
    const uint8_t *salt = drawn;
    const uint8_t *blind = drawn + RSA_PSS_SALT_LEN;
    // The session's ch_cfg.cpu picks the multiply and, on x86-64, whether
    // the 64-bit signer's exponentiations run on AVX-512 IFMA
    // (rsa_sign64.h).
    int signed_ok = widemul_rsa_pss_sign_cpu(CH_CFG_CPU(*cfg), widemul_answer(cfg), id->priv,
                                             digest, salt, blind, sig, cap, sig_len);
    ct_wipe(drawn, sizeof drawn);
    return signed_ok;
}

// Signs one digest with the ECDSA identity under noise drawn for this
// signature alone, from the source cfg names. p256_sign_hedged checks
// k*G and s before it writes a byte of the signature (docs/decisions.md
// 153), and it holds the noise to rand.h's
// contract: CH_ASSERT fires on an all-zero draw. The noise goes into the
// nonce, so it is as secret as the nonce, and it is wiped.
static int sign_ecdsa(const ch_cfg *cfg, const ch_identity *id, const uint8_t digest[SHA256_LEN],
                      uint8_t *sig, size_t cap, size_t *sig_len) {
    uint8_t noise[P256_NOISE_LEN];
    rand_draw(cfg, noise, sizeof noise);
#ifdef CH_CPU_RUNTIME
    // The session's ch_cfg.cpu picks the multiply and the path of the
    // nonce's HMAC-SHA-256 (p256_sign.h).
    int signed_ok = p256_sign_hedged_cpu(cfg->cpu, id->priv, digest, noise, sig, cap, sig_len);
#else
    int signed_ok =
        p256_sign_hedged(widemul_answer(cfg), id->priv, digest, noise, sig, cap, sig_len);
#endif
    ct_wipe(noise, sizeof noise);
    return signed_ok;
}

// Signs one digest with the identity the scheme names. Returns 1 on
// success and 0 on refusal, the convention both signers use. It passes
// the private key as a pointer: the signer reads the bytes behind it
// and this file does not.
static int sign_digest(const ch_cfg *cfg, const ch_identity *id, uint16_t sigalg,
                       const uint8_t digest[SHA256_LEN], uint8_t *sig, size_t cap,
                       size_t *sig_len) {
    if (sigalg == SIGALG_ECDSA_P256_SHA256) {
        return sign_ecdsa(cfg, id, digest, sig, cap, sig_len);
    }
    return sign_rsa_pss(cfg, id, digest, sig, cap, sig_len);
}

int srv_sign_certificate_verify(const ch_cfg *cfg, uint16_t sigalg, const uint8_t *transcript_hash,
                                size_t hash_len, uint8_t *sig, size_t cap, size_t *sig_len,
                                uint8_t *alert) {
    // srv_identities_usable accepted this slot before the session
    // started, so the flight never meets this refusal; it keeps the
    // signer's reads in bounds for any caller. mldsa87 signs in
    // srv_mldsa.c, so this call refuses it as it refuses a slot it holds
    // no signer for.
    const ch_identity *id = srv_identity_for(cfg, sigalg);
    if (id == NULL || !signed_here(sigalg) || !key_lengths_match(id, sigalg)) {
        *alert = ALERT_INTERNAL_ERROR;
        return CH_EAUTH;
    }
    if (cap < signature_bound(id, sigalg)) {
        *alert = ALERT_INTERNAL_ERROR;
        return CH_ECAP;
    }

    uint8_t digest[SHA256_LEN];
    srv_hash_signed_content(CH_CFG_CPU(*cfg), sigalg, transcript_hash, hash_len, digest);
    int signed_ok = sign_digest(cfg, id, sigalg, digest, sig, cap, sig_len);
    // The digest is the SHA-256 of a content that holds the transcript
    // hash, which is derived from secrets.
    ct_wipe(digest, sizeof digest);
    if (!signed_ok) {
        // A signer that refused may have written part of a signature
        // first, so the wipe clears whatever it left and the zero
        // length reports nothing usable. A caller that ignored the
        // return value would write zeros into a CertificateVerify
        // rather than those bytes. The alert is the one srv_auth.h
        // names: a server that cannot sign with a key it selected has a
        // local fault.
        ct_wipe(sig, cap);
        *sig_len = 0;
        *alert = ALERT_INTERNAL_ERROR;
        return CH_EAUTH;
    }
    return CH_OK;
}

// Verifies one signature under the public key in the slot, with the
// verifier the scheme names. Returns 1 when it verified and 0
// otherwise, the convention both verifiers use. cpu is the
// configuration's ch_cfg.cpu, which each arm hands to its verifier's cpu
// entry in a host object, rsa.h's rsa_pss_verify_cpu and p256.h's
// p256_ecdsa_verify_cpu, so a value that names instructions the CPU lacks
// faults here, before any session starts.
static int verify_digest(uint32_t cpu, const ch_identity *id, uint16_t sigalg,
                         const uint8_t digest[SHA256_LEN], const uint8_t *sig, size_t sig_len) {
    (void)cpu; // a device object's verifiers take no description of the CPU (rsa.h, p256.h)
    if (sigalg == SIGALG_ECDSA_P256_SHA256) {
        return P256_ECDSA_VERIFY_CPU(cpu, id->pub, digest, sig, sig_len);
    }
    return RSA_PSS_VERIFY_CPU(cpu, id->pub, id->pub_len, digest, sig, sig_len);
}

int srv_identity_check(const ch_cfg *cfg, uint16_t sigalg) {
#ifdef CH_SIGN_MLDSA
    if (sigalg == SIGALG_MLDSA87) {
        return srv_mldsa_check(cfg);
    }
#endif
    const ch_identity *id = srv_identity_for(cfg, sigalg);
    if (id == NULL || !signed_here(sigalg) || !key_lengths_match(id, sigalg)) {
        return CH_EINVAL;
    }

    // The fixed message srv_auth.h names is a transcript hash of
    // SHA256_LEN zero bytes, run through the same assembly a handshake
    // signs: 64 bytes of 0x20, the context string, the separator, and
    // then those zeros. The check signs the content a handshake signs,
    // so a pass here is evidence about the handshake.
    uint8_t transcript[SHA256_LEN];
    memset(transcript, 0, sizeof transcript);
    uint8_t digest[SHA256_LEN];
    srv_hash_signed_content(CH_CFG_CPU(*cfg), sigalg, transcript, sizeof transcript, digest);

    // Every byte in this frame is public: a constant message, its
    // digest, and a signature over it. The private key was never copied
    // here, so nothing below is wiped.
    uint8_t sig[SRV_SIG_MAX];
    size_t sig_len = 0;
    if (!sign_digest(cfg, id, sigalg, digest, sig, sizeof sig, &sig_len)) {
        return CH_EINVAL;
    }
    if (!verify_digest(CH_CFG_CPU(*cfg), id, sigalg, digest, sig, sig_len)) {
        return CH_EINVAL;
    }
    return CH_OK;
}

#endif // CH_ROLE_SERVER && !CH_PROFILE_CNSA2
