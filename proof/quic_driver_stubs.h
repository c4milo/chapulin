// Contract stubs for the calls quic.c makes below itself, so
// quic_driver_harness proves the driver's own framing -- the input
// loop, the level rules, the counters and the wipes -- rather than
// re-deriving the flight handlers and the packet protection inside one
// formula. Same shape and same reason as proof/quic_initial_stubs.h.
//
// WHAT THESE MODEL, and therefore what the harness still proves:
//
//   hsf_begin                 a writable handshake_state whose back
//                             pointer is written.
//   hsf_build_client_hello    a message length up to the caller's cap,
//                             or 0 with ALERT_INTERNAL_ERROR, which is
//                             what handshake_flight.h states.
//   quic_initial_seal,        CH_EINVAL for a version quic_version_derived
//   quic_initial_open         refuses and past CH_QUIC_DCID_MAX, without
//                             reading the connection ID, which is what
//                             quic_initial.h states; otherwise as the
//                             two quic_packet calls below.
//   quic_packet_seal          CH_EINVAL, CH_ECAP below the whole packet,
//                             or that many written bytes and CH_OK.
//   quic_packet_open_*        CH_QUIC_DISCARD, or CH_OK with a
//                             plaintext inside the packet and, at 1-RTT,
//                             a key set that is a named index.
//   quic_retry_ok             0 for a version quic_version_derived
//                             refuses, and otherwise 1 or 0, over a
//                             readable pseudo-packet.
//   quic_keys_update          the secret and the set rewritten.
//   quic_receive_keys_update  the same, for a 1-RTT receive set.
//   hspost_trust_holds        1 or 0, over a readable configuration and
//                             ticket, read before the ticket's PSK is
//                             written into the configuration, which is
//                             what handshake_post.h states. It writes
//                             its answer to trust_answer, so the harness
//                             can assert that a refusal holds.
//   hca_config_ok             1 or 0, over a readable configuration,
//                             which is what handshake_client_auth.h
//                             states. It writes its answer to
//                             slots_answer, as the trust check does.
//   the two §6.6 questions    quic_packet.c's own arithmetic, repeated
//                             so the limit paths are inside the formula.
//
// Each one asserts the contract its own header states for a caller:
// every buffer readable or writable at the length passed, the level one
// quic_packet.c runs, and the outputs valid. quic.c is their only
// caller, so these stubs are where its argument discipline is checked.
//
// WHAT THIS NO LONGER PROVES: that those calls meet their contracts.
// handshake_psk and handshake_pin prove the two flight handlers,
// quic_initial, quic_packet and quic_retry prove the packet calls,
// quic_keys proves the key update, handshake_post proves the trust
// check, and hca_chain and its raw copies prove the slots' rule.
#ifndef CH_PROOF_QUIC_DRIVER_STUBS_H
#define CH_PROOF_QUIC_DRIVER_STUBS_H

#include "quic_version.h"

#ifndef CH_TRUST_WEBPKI
// The last answer of the stub below, and TRUST_UNASKED before the first
// call. It is the harness's own record and models nothing in the code.
#define TRUST_UNASKED 2
static int trust_answer = TRUST_UNASKED;

// The trust check ch_quic_init runs on a presented ticket
// (hspost_present_ticket). handshake_post.h says it reads the PSK fields
// as the caller wrote them, so they do not yet name the ticket's PSK.
int hspost_trust_holds(const ch_cfg *cfg, const ch_ticket *ticket) {
    __CPROVER_assert(__CPROVER_r_ok(cfg, sizeof *cfg), "trust: configuration readable");
    __CPROVER_assert(__CPROVER_r_ok(ticket, sizeof *ticket), "trust: ticket readable");
    __CPROVER_assert(cfg->psk != ticket->psk, "trust: the PSK fields are the caller's");
    trust_answer = nondet_u8() & 1;
    return trust_answer;
}
#endif

#if defined(CH_CLIENT_PRESENTS) && !defined(CH_TRUST_WEBPKI)
// The last answer of the stub below, and SLOTS_UNASKED before the first
// call: the harness's own record, as trust_answer is.
#define SLOTS_UNASKED 2
static int slots_answer = SLOTS_UNASKED;

// The rule of a raw or ca client's identity slots and the sink of its last
// flight, which ch_quic_init applies (quic_config.c). handshake_client_auth.h
// says it reads the configuration alone and answers 1 or 0; hca_chain and
// its raw copies prove the rule itself.
int hca_config_ok(const ch_cfg *cfg) {
    __CPROVER_assert(__CPROVER_r_ok(cfg, sizeof *cfg), "slots: configuration readable");
    slots_answer = nondet_u8() & 1;
    return slots_answer;
}
#endif

// The two flight handlers ch_quic_init calls.
void hsf_begin(handshake_state *h) {
    __CPROVER_assert(__CPROVER_w_ok(h, sizeof *h), "begin: state writable");
    __CPROVER_assert(h->t != NULL, "begin: back pointer written");
}

size_t hsf_build_client_hello(handshake_state *h, uint8_t *out, size_t cap) {
    __CPROVER_assert(__CPROVER_w_ok(h, sizeof *h), "hello: state writable");
    size_t n = nondet_size_t();
    // CH_PROOF_TX for the reason the file header gives: the staged
    // message is copied by length and never read by content.
    __CPROVER_assume(n <= cap && n <= CH_PROOF_TX);
    if (n == 0) {
        h->alert = ALERT_INTERNAL_ERROR;
        return 0;
    }
    __CPROVER_assert(__CPROVER_w_ok(out, n), "hello: staging writable");
    fill_nondet(out, n);
    return n;
}

// The two Initial calls take the stored Destination Connection ID
// rather than a key (quic_initial.h), and refuse a version this build
// derives no keys for and a length past CH_QUIC_DCID_MAX before they read
// a byte.
static int initial_inputs_ok(uint32_t version, const uint8_t *dcid, size_t dcid_len) {
    if (!quic_version_derived(version) || dcid_len > CH_QUIC_DCID_MAX) {
        return 0;
    }
    __CPROVER_assert(dcid_len == 0 || __CPROVER_r_ok(dcid, dcid_len), "initial: dcid readable");
    return 1;
}

static int seal_result(const uint8_t *hdr, size_t hdr_len, const uint8_t *pt, size_t pt_len,
                       uint8_t *out, size_t cap, size_t *out_len) {
    __CPROVER_assert(hdr_len == 0 || __CPROVER_r_ok(hdr, hdr_len), "seal: header readable");
    __CPROVER_assert(pt_len == 0 || __CPROVER_r_ok(pt, pt_len), "seal: plaintext readable");
    __CPROVER_assert(out_len != NULL, "seal: length output valid");
    uint8_t choice = nondet_u8();
    if (choice == 0) {
        return CH_EINVAL;
    }
    if (choice == 1 || cap < hdr_len + pt_len + GCM_TAG) {
        return CH_ECAP;
    }
    size_t n = hdr_len + pt_len + GCM_TAG;
    __CPROVER_assert(__CPROVER_w_ok(out, n), "seal: output writable");
    fill_nondet(out, n);
    *out_len = n;
    return CH_OK;
}

int quic_initial_seal(uint8_t endpoint, uint32_t version, const uint8_t *dcid, size_t dcid_len,
                      uint64_t pn, size_t pn_len, const uint8_t *hdr, size_t hdr_len,
                      const uint8_t *pt, size_t pt_len, uint8_t *out, size_t cap, size_t *out_len) {
    if (!initial_inputs_ok(version, dcid, dcid_len)) {
        return CH_EINVAL;
    }
    (void)pn;
    (void)pn_len;
    return seal_result(hdr, hdr_len, pt, pt_len, out, cap, out_len);
}

int quic_packet_seal(uint32_t cpu, const quic_keys *k, const quic_hp_key *h, uint8_t level,
                     uint8_t key_phase, uint64_t pn, size_t pn_len, const uint8_t *hdr,
                     size_t hdr_len, const uint8_t *pt, size_t pt_len, uint8_t *out, size_t cap,
                     size_t *out_len) {
    (void)cpu;
    (void)key_phase;
    __CPROVER_assert(__CPROVER_r_ok(k, sizeof *k), "seal: key readable");
    __CPROVER_assert(__CPROVER_r_ok(h, sizeof *h), "seal: header key readable");
    __CPROVER_assert(level == CH_LEVEL_HANDSHAKE || level == CH_LEVEL_APPLICATION,
                     "seal: quic_packet.c runs neither Initial nor a level above 1-RTT");
    (void)pn;
    (void)pn_len;
    return seal_result(hdr, hdr_len, pt, pt_len, out, cap, out_len);
}

// The open calls answer CH_OK or CH_QUIC_DISCARD and nothing else.
// quic.c refuses the §5.4.2 length itself, so a discard from here is
// always the tag mismatch it counts.
static int open_result(uint8_t *pkt, size_t pkt_len, size_t pn_off, uint64_t *pn, size_t *pt_len) {
    __CPROVER_assert(pkt_len == 0 || __CPROVER_w_ok(pkt, pkt_len), "open: packet writable");
    __CPROVER_assert(pn_off <= pkt_len, "open: packet number offset inside the packet");
    __CPROVER_assert(pn != NULL && pt_len != NULL, "open: outputs valid");
    if (nondet_u8() & 1) {
        return CH_QUIC_DISCARD;
    }
    size_t n = nondet_size_t();
    __CPROVER_assume(n <= pkt_len);
    *pn = nondet_u64();
    *pt_len = n;
    return CH_OK;
}

int quic_initial_open(uint8_t endpoint, uint32_t version, const uint8_t *dcid, size_t dcid_len,
                      uint8_t *pkt, size_t pkt_len, size_t pn_off, uint64_t largest_pn,
                      uint64_t *pn, size_t *pt_len) {
    if (!initial_inputs_ok(version, dcid, dcid_len)) {
        return CH_EINVAL;
    }
    (void)largest_pn;
    return open_result(pkt, pkt_len, pn_off, pn, pt_len);
}

int quic_packet_open_handshake(uint32_t cpu, const quic_keys *k, const quic_hp_key *h, uint8_t *pkt,
                               size_t pkt_len, size_t pn_off, uint64_t largest_pn, uint64_t *pn,
                               size_t *pt_len) {
    (void)cpu;
    __CPROVER_assert(__CPROVER_r_ok(k, sizeof *k), "open: key readable");
    __CPROVER_assert(__CPROVER_r_ok(h, sizeof *h), "open: header key readable");
    (void)largest_pn;
    return open_result(pkt, pkt_len, pn_off, pn, pt_len);
}

int quic_packet_open_application(uint32_t cpu, const quic_receive_keys sets[CH_QUIC_KEY_SETS],
                                 uint8_t installed, const quic_hp_key *h, uint8_t key_phase,
                                 uint8_t *pkt, size_t pkt_len, size_t pn_off, uint64_t largest_pn,
                                 uint64_t current_phase_lowest_pn, uint8_t *key_set, uint64_t *pn,
                                 size_t *pt_len) {
    (void)cpu;
    __CPROVER_assert(installed < QUIC_KEY_SET_BIT(CH_QUIC_KEY_SETS),
                     "open: installed names no slot past the three");
    __CPROVER_assert(__CPROVER_r_ok(sets, CH_QUIC_KEY_SETS * sizeof *sets), "open: sets readable");
    __CPROVER_assert(__CPROVER_r_ok(h, sizeof *h), "open: header key readable");
    __CPROVER_assert(key_phase <= 1, "open: the key phase is one bit");
    (void)largest_pn;
    (void)current_phase_lowest_pn;
    int rc = open_result(pkt, pkt_len, pn_off, pn, pt_len);
    if (rc == CH_OK) {
        uint8_t set = nondet_u8();
        __CPROVER_assume(set < CH_QUIC_KEY_SETS);
        __CPROVER_assume((installed & QUIC_KEY_SET_BIT(set)) != 0);
        *key_set = set;
    }
    return rc;
}

int quic_integrity_limit_exceeded(uint64_t open_failures) {
    return open_failures > QUIC_INTEGRITY_LIMIT;
}

int quic_confidentiality_limit_reached(uint64_t sealed) {
    return sealed + 1 >= QUIC_CONFIDENTIALITY_LIMIT;
}

uint8_t quic_retry_ok(uint32_t version, const uint8_t *pseudo, size_t n,
                      const uint8_t tag[GCM_TAG]) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(pseudo, n), "retry: pseudo-packet readable");
    __CPROVER_assert(__CPROVER_r_ok(tag, GCM_TAG), "retry: tag readable");
    if (!quic_version_derived(version)) {
        return 0;
    }
    return nondet_u8() & 1;
}

void quic_keys_update(uint32_t cpu, uint8_t secret[SHA256_LEN], quic_keys *k, uint32_t version) {
    (void)cpu;
    (void)version;
    __CPROVER_assert(__CPROVER_w_ok(secret, SHA256_LEN), "update: secret writable");
    __CPROVER_assert(__CPROVER_w_ok(k, sizeof *k), "update: set writable");
    fill_nondet(secret, SHA256_LEN);
    fill_nondet(k->key, sizeof k->key);
    fill_nondet(k->iv, sizeof k->iv);
}

void quic_receive_keys_update(uint32_t cpu, uint8_t secret[SHA256_LEN], quic_receive_keys *r,
                              uint32_t version) {
    (void)cpu;
    (void)version;
    __CPROVER_assert(__CPROVER_w_ok(secret, SHA256_LEN), "receive update: secret writable");
    __CPROVER_assert(__CPROVER_w_ok(r, sizeof *r), "receive update: set writable");
    fill_nondet(secret, SHA256_LEN);
    fill_nondet(r->key, sizeof r->key);
    fill_nondet(r->iv, sizeof r->iv);
}

#endif
