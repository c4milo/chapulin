// Contract stubs of the handshake_client_auth.c calls that
// handshake_flight_last.c makes (docs/decisions.md 257): the scheme a
// request selects, the slot of that scheme, the frame of the Certificate
// message and the CertificateVerify. The harnesses of handshake_client_auth
// prove the real calls. The stubs hold a slot of their own, a chain of one
// certificate of 1 to CH_PROOF_CLIENT_LEAF bytes, and keep the lengths
// they gave, so proof/hsf_present_harness.c can count the flight's bytes.
// proof/handshake_harness.c defines CH_PROOF_HCA_SELECT_NONE: there a
// request selects no slot, and hsf_present proves the flight.
#ifndef CH_PROOF_HANDSHAKE_HCA_STUBS_H
#define CH_PROOF_HANDSHAKE_HCA_STUBS_H

#ifdef CH_CLIENT_PRESENTS
#include "handshake_client_auth.h"

// The longest certificate of the stubs' chain, and the longest
// CertificateVerify the stub writes. Each is a length the driver copies
// and never reads, so a short one keeps the formula small. A harness that
// cuts the flight into records sets a longer leaf before it includes this
// header, so the flight spans several records.
#ifndef CH_PROOF_CLIENT_LEAF
#define CH_PROOF_CLIENT_LEAF 8
#endif
#define CH_PROOF_VERIFY_LEN 16

#ifdef CH_CLIENT_SLOT_ECDSA_P256
#define CH_PROOF_CLIENT_SCHEME SIGALG_ECDSA_P256_SHA256
#else
#define CH_PROOF_CLIENT_SCHEME SIGALG_RSA_PSS_RSAE_SHA256
#endif

static uint8_t client_leaf[CH_PROOF_CLIENT_LEAF];
static ch_cert client_chain[1];
static ch_identity client_slot;
// The length of the CertificateVerify the stub last wrote.
static size_t verify_len;

// The real call is a function of the configuration and the offer, which
// stay the same for a handshake, and hsf_present asks it again. So the
// stub draws its answer once: 0, or the scheme of the one slot this object
// holds.
static int select_drawn;
static uint16_t select_answer;
uint16_t hca_select(const ch_cfg *cfg, uint8_t offered) {
    (void)offered;
    __CPROVER_assert(__CPROVER_r_ok(cfg, sizeof *cfg), "select: configuration readable");
#ifdef CH_PROOF_HCA_SELECT_NONE
    return 0;
#else
    if (!select_drawn) {
        select_answer = (nondet_u8() & 1) ? CH_PROOF_CLIENT_SCHEME : 0;
        select_drawn = 1;
    }
    return select_answer;
#endif
}

const ch_identity *hca_identity(const ch_cfg *cfg, uint16_t sigalg) {
    __CPROVER_assert(__CPROVER_r_ok(cfg, sizeof *cfg), "identity: configuration readable");
    __CPROVER_assert(sigalg == CH_PROOF_CLIENT_SCHEME, "identity: the scheme hca_select gave");
    fill_nondet(client_leaf, sizeof client_leaf);
    size_t leaf_len = nondet_size_t();
    __CPROVER_assume(leaf_len >= 1 && leaf_len <= sizeof client_leaf);
    client_chain[0].der = client_leaf;
    client_chain[0].len = leaf_len;
    client_slot.chain = client_chain;
    client_slot.chain_count = 1;
    return &client_slot;
}

// 1 with the head written, or 0 with out untouched, for a slot that
// changed after the init call that accepted it.
int hca_certificate_head(const ch_identity *id, uint8_t out[HCA_CERTIFICATE_HEAD_LEN]) {
    __CPROVER_assert(id == &client_slot && id->chain_count >= 1, "head: the slot of the scheme");
    __CPROVER_assert(__CPROVER_w_ok(out, HCA_CERTIFICATE_HEAD_LEN), "head: out writable");
    if (nondet_u8() & 1) {
        return 0;
    }
    fill_nondet(out, HCA_CERTIFICATE_HEAD_LEN);
    return 1;
}

void hca_entry_prefix(size_t cert_len, uint8_t out[HCA_ENTRY_PREFIX_LEN]) {
    __CPROVER_assert(cert_len >= 1 && cert_len <= CH_PROOF_CLIENT_LEAF,
                     "prefix: a certificate of the slot");
    __CPROVER_assert(__CPROVER_w_ok(out, HCA_ENTRY_PREFIX_LEN), "prefix: out writable");
    fill_nondet(out, HCA_ENTRY_PREFIX_LEN);
}

// CH_OK with the message at out, or CH_ECAP or CH_EAUTH with *alert
// internal_error and *out_len 0.
int hca_write_certificate_verify(const ch_cfg *cfg, uint16_t sigalg, const uint8_t *transcript_hash,
                                 size_t hash_len, uint8_t *out, size_t cap, size_t *out_len,
                                 uint8_t *alert) {
    __CPROVER_assert(__CPROVER_r_ok(cfg, sizeof *cfg), "verify: configuration readable");
    __CPROVER_assert(sigalg == CH_PROOF_CLIENT_SCHEME, "verify: the scheme hca_select gave");
    __CPROVER_assert(hash_len == SHA256_LEN && __CPROVER_r_ok(transcript_hash, hash_len),
                     "verify: the transcript hash readable");
    __CPROVER_assert(__CPROVER_w_ok(out, cap), "verify: out writable");
    __CPROVER_assert(__CPROVER_w_ok(out_len, sizeof *out_len) &&
                         __CPROVER_w_ok(alert, sizeof *alert),
                     "verify: outputs writable");
    *out_len = 0;
    if (cap < CH_PROOF_VERIFY_LEN || (nondet_u8() & 1)) {
        *alert = ALERT_INTERNAL_ERROR;
        return (nondet_u8() & 1) ? CH_ECAP : CH_EAUTH;
    }
    size_t n = nondet_size_t();
    __CPROVER_assume(n >= 1 && n <= CH_PROOF_VERIFY_LEN);
    fill_nondet(out, CH_PROOF_VERIFY_LEN);
    *out_len = n;
    verify_len = n;
    return CH_OK;
}
#endif

#endif
