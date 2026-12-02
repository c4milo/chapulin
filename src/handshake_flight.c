// The client's flight handlers, one function per handshake message.
// Both transports compile this file: handshake.c calls these in one
// straight line and quic_step.c calls them one per step, so no protocol
// rule exists twice. Contract in handshake_flight.h.
#include "handshake_flight.h"

#include <string.h>

#include "ch_assert.h"
#include "cpu.h"
#include "ct.h"
#include "handshake_auth.h"
#include "handshake_groups.h" // empty outside CH_KEX_TWO_GROUPS
#include "handshake_message.h"
#include "keylog.h"
#include "keysched.h"
#include "rand_draw.h"
#include "widemul.h" // and x25519.h, whose calls go through its dispatchers
#ifdef CH_TRUST_WEBPKI
#include "webpki_pin.h"
#endif

// The early secret with no PSK, into h->early: HKDF-Extract over hash_len zero bytes (RFC 9846
// §7.1, rfc9846.txt:4172-4175). The binder key ks_early also derives is never used and dies here.
static void early_secret_without_psk(handshake_state *h) {
    static const uint8_t no_psk[HKDF_HASH_MAX] = {0};
    uint8_t unused_binder_key[HKDF_HASH_MAX];
    size_t hash_len = hsr_suite_hash_len(h);
    KS_EARLY_CPU(h->t->cfg.cpu, hash_len, no_psk, hash_len, 0, h->early, unused_binder_key);
    ct_wipe(unused_binder_key, sizeof unused_binder_key);
}

void hsf_begin(handshake_state *h) {
    ch_tls_priv *t = h->t;
    // The caller zeroed h, so a source that returned without writing leaves each draw below zero,
    // and nothing downstream would notice: the handshake completes and the peer can predict the
    // key. A real draw is all-zero with probability 2^-256, so each check tests the integrator's
    // source against rand.h's contract rather than checking peer input, which is what CH_ASSERT is
    // for. It cannot tell a weak generator from a strong one; nothing here can.
    static const uint8_t unwritten[X25519_LEN] = {0};
#ifndef CH_PROFILE_CNSA2 // PROFILE=cnsa2 runs no x25519, so it draws no x25519 key
    rand_draw(&t->cfg, h->priv, sizeof h->priv);
    CH_ASSERT(!ct_memeq(h->priv, unwritten, sizeof h->priv));
    widemul_x25519_base(widemul_answer(&t->cfg), h->pub, h->priv);
#endif
    rand_draw(&t->cfg, h->random, sizeof h->random);
    CH_ASSERT(!ct_memeq(h->random, unwritten, sizeof h->random));
#ifdef CH_KEX_MLKEM
    rand_draw(&t->cfg, h->dz, sizeof h->dz);
    CH_ASSERT(!ct_memeq(h->dz, unwritten, 32));
    CH_ASSERT(!ct_memeq(h->dz + 32, unwritten, 32));
#endif
    if (t->cfg.psk != NULL) {
        KS_EARLY_CPU(t->cfg.cpu, hs_psk_hash_len(&t->cfg), t->cfg.psk, t->cfg.psk_len,
                     t->cfg.ticket != NULL, h->early, h->binder_key);
    }
    // No PSK: h->early stays zero until hsf_accept_server_hello computes it at the hash of the
    // suite the ServerHello names.
    transcript_init(&t->transcript);
}

// Builds the ClientHello (echoing an HRR cookie on the retry), computes the binder over the
// transcript-so-far plus the truncated message, and adds the message to the transcript. ek is the
// MLKEM_EK_LEN-byte slice hsf_build_client_hello below expands from the stored seed, or NULL in a
// classic build and in the retry hello that carries the P-256 share.
static size_t build_client_hello_ek(handshake_state *h, uint8_t *out, size_t cap,
                                    const uint8_t *ek) {
    ch_tls_priv *t = h->t;
#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
    // RFC 9001 §4.1.3 removes the record layer this extension sizes
    // (rfc9001.txt:462-464), so a QUIC hello sends none and this passes 0.
    const uint16_t record_size_limit = 0;
#else
    const uint16_t record_size_limit = h->record_size_limit;
#endif
    const uint8_t *cookie = h->cookie_len > 0 ? h->cookie : NULL;
#ifdef CH_KEX_TWO_GROUPS
    size_t n =
        hs_build_client_hello(out, cap, &t->cfg, ek, h->retry_group != 0 ? h->p256_pub : NULL,
                              h->pub, h->random, record_size_limit, cookie, h->cookie_len);
#elif defined(CH_KEX_MLKEM)
    size_t n = hs_build_client_hello(out, cap, &t->cfg, ek, h->pub, h->random, record_size_limit,
                                     cookie, h->cookie_len);
#else
    (void)ek;
    size_t n = hs_build_client_hello(out, cap, &t->cfg, h->pub, h->random, record_size_limit,
                                     cookie, h->cookie_len);
#endif
    if (n == 0) {
        h->alert = ALERT_INTERNAL_ERROR;
        return 0;
    }
    if (t->cfg.psk != NULL) {
        // PSK binder over the transcript-so-far plus the truncated hello,
        // at the PSK's hash, which also sets the binder's length.
        size_t hash_len = hs_psk_hash_len(&t->cfg);
        uint8_t hash[HKDF_HASH_MAX];
        TRANSCRIPT_HASH_AFTER_CPU(t->cfg.cpu, &t->transcript, hash_len, out,
                                  n - CH_BINDERS_TAIL(hash_len), hash);
        KS_VERIFY_DATA_CPU(t->cfg.cpu, hash_len, h->binder_key, hash, out + n - hash_len);
    }
    TRANSCRIPT_UPDATE_CPU(t->cfg.cpu, &t->transcript, out, n);
    return n;
}

#ifdef CH_KEX_MLKEM
// Expands the stored (d, z) seed into the FIPS 203 dk layout and hands its ek slice to the builder.
// The expansion is deterministic, so a cookie retry resends the identical share, and a retry to
// secp256r1 expands nothing, because that hello carries the P-256 share alone. The dk is scratch,
// re-expanded at decapsulation, in a frame of its own so it is gone before the handshake reads a
// record; that frame is over the classic build's budget, so a build with the hybrid carries its own
// (docs/invariants.md INV-19).
size_t hsf_build_client_hello(handshake_state *h, uint8_t *out, size_t cap) {
#ifdef CH_KEX_TWO_GROUPS
    if (h->retry_group != 0) {
        return build_client_hello_ek(h, out, cap, NULL);
    }
#endif
    uint8_t dk[MLKEM_DK_LEN];
    mlkem_keygen_dk_cpu(CH_CFG_CPU(h->t->cfg), dk, h->dz, h->dz + 32);
    size_t n = build_client_hello_ek(h, out, cap, dk + MLKEM_DK_EK_AT);
    ct_wipe(dk, sizeof dk);
    return n;
}

// Decapsulates into ikm[0..31] and runs x25519 into ikm[32..63] — ML-KEM first, RFC 10024's
// order despite the group's name. PROFILE=cnsa2 stops after ikm[0..31], ML-KEM-1024's secret
// alone. The ct pointer reads out of the live ServerHello bytes; no read of a further message
// sits between the parse and this. The seed h->dz is wiped as soon as the dk is expanded from
// it, its last use. Decapsulation cannot fail (a tampered ciphertext yields the implicit-reject
// secret); the x25519 all-zero refusal stays, and on it the half-built secret is wiped.
static int kem_secret(handshake_state *h, const server_hello_info *info, uint8_t *ikm) {
    uint8_t widemul = widemul_answer(&h->t->cfg);
    uint8_t dk[MLKEM_DK_LEN];
    mlkem_keygen_dk_cpu(CH_CFG_CPU(h->t->cfg), dk, h->dz, h->dz + 32);
    ct_wipe(h->dz, sizeof h->dz);
    mlkem_decaps_cpu(CH_CFG_CPU(h->t->cfg), widemul, ikm, info->server_ct, dk);
    ct_wipe(dk, sizeof dk);
#ifndef CH_PROFILE_CNSA2
    if (!widemul_x25519_cpu(CH_CFG_CPU(h->t->cfg), widemul, ikm + MLKEM_SS_LEN, h->priv,
                            info->server_pub)) {
        ct_wipe(ikm, MLKEM_SS_LEN + X25519_LEN);
        return CH_EPROTO;
    }
#endif
    return CH_OK;
}
#else
size_t hsf_build_client_hello(handshake_state *h, uint8_t *out, size_t cap) {
    return build_client_hello_ek(h, out, cap, NULL);
}
#endif

#ifdef CH_SUITE_AES_GCM
// Stores the suite a HelloRetryRequest or ServerHello named, once it is
// one the hello listed (hs_suite_offered) and, in a ServerHello, the
// retry's suite, which §4.2.4 requires (rfc9846.txt:1489-1491). Returns
// CH_EPROTO when it is not, an illegal_parameter the caller writes.
static int take_suite(handshake_state *h, const server_hello_info *info) {
    if (!hs_suite_offered(&h->t->cfg, info->suite) ||
        (!info->hrr && h->suite != 0 && info->suite != h->suite)) {
        return CH_EPROTO;
    }
    h->suite = info->suite;
    return CH_OK;
}
#endif

// Stores what a HelloRetryRequest asks for: a cookie and, under CH_KEX_TWO_GROUPS, the
// secp256r1 share hsg_take_retry draws. Neither is illegal_parameter (rfc9846.txt:1467-1469).
static int take_retry(handshake_state *h, const server_hello_info *info) {
#ifdef CH_KEX_TWO_GROUPS
    if (hsg_take_retry(h, info) != CH_OK) {
        return CH_EPROTO;
    }
#else
    if (info->cookie_len == 0) {
        return CH_EPROTO;
    }
#endif
    if (info->cookie != NULL) {
        memcpy(h->cookie, info->cookie, info->cookie_len);
    }
    h->cookie_len = info->cookie_len;
    return CH_OK;
}

int hsf_read_server_hello(handshake_state *h, server_hello_info *info) {
    uint8_t type = 0;
    const uint8_t *raw = NULL;
    size_t raw_len = 0;
    int rc = hsr_next_msg(h, &type, &raw, &raw_len);
    if (rc != CH_OK) {
        return rc;
    }
    if (type != HS_SERVER_HELLO) {
        h->alert = ALERT_UNEXPECTED_MESSAGE;
        return CH_EPROTO;
    }
    memset(info, 0, sizeof *info);
    rc = hsp_parse_server_hello(raw + 4, raw_len - 4, info, h->t->cfg.psk != NULL);
#ifdef CH_SUITE_AES_GCM
    if (rc == CH_OK) {
        rc = take_suite(h, info);
    }
#endif
    if (rc != CH_OK) {
        h->alert = ALERT_ILLEGAL_PARAMETER;
        return rc;
    }
    if (info->hrr) {
        // take_suite wrote the retry's suite, which names the hash the
        // synthetic message takes.
        hsr_restart_transcript(h, hsr_suite_hash_len(h), raw, raw_len);
        if (take_retry(h, info) != CH_OK) {
            h->alert = ALERT_ILLEGAL_PARAMETER;
            return CH_EPROTO;
        }
    } else {
        TRANSCRIPT_UPDATE_CPU(h->t->cfg.cpu, &h->t->transcript, raw, raw_len);
    }
    return CH_OK;
}

#ifdef CH_TRUST_WEBPKI
// A ServerHello with no pre_shared_key declined the ticket, and a webpki hello offers the
// certificate path beside it, so the handshake goes on as a full one (docs/decisions.md 55): the
// PSK's early secret and binder key die here, and the early secret of no PSK replaces them, at
// the hash the ServerHello's suite names (rfc9846.txt:4182-4185). A pre_shared_key naming any
// identity but 0 is no decline but an illegal_parameter abort (rfc9846.txt:2551-2557).
static int decline_psk(handshake_state *h, const server_hello_info *info) {
    if ((info->seen & HSP_SEEN_PRE_SHARED_KEY) != 0) {
        h->alert = ALERT_ILLEGAL_PARAMETER;
        return CH_EPROTO;
    }
    ct_wipe(h->early, sizeof h->early);
    ct_wipe(h->binder_key, sizeof h->binder_key);
    early_secret_without_psk(h);
    return CH_OK;
}
#else
// A raw or ca hello offers the ticket alone, with no signature scheme beside it, so a server that
// did not select the ticket has no way to authenticate that this build can check, and the handshake
// fails closed.
static int decline_psk(handshake_state *h, const server_hello_info *info) {
    (void)info;
    h->alert = ALERT_HANDSHAKE_FAILURE;
    return CH_EAUTH;
}
#endif

int hsf_accept_server_hello(handshake_state *h, const server_hello_info *info) {
    // The group of the one key_share the parser accepted, or 0 when the
    // ServerHello carried none: the session reports it either way.
    h->t->group = info->group;
#ifdef CH_SUITE_AES_GCM
    h->t->suite = info->suite;
#endif
    if (!info->have_share) {
        // No ECDHE share: psk_dhe_ke is the one mode this client offers,
        // so there are no keys to continue under.
        h->alert = ALERT_HANDSHAKE_FAILURE;
        return CH_EAUTH;
    }
#ifdef CH_KEX_TWO_GROUPS
    if (!hsg_selected_group_ok(h, info->group)) { // rfc9846.txt:2224-2238
        h->alert = ALERT_ILLEGAL_PARAMETER;
        return CH_EPROTO;
    }
#endif
    int psk_offered = h->t->cfg.psk != NULL;
    if (!psk_offered) {
        early_secret_without_psk(h);
    }
    if (psk_offered && !info->psk_ok) {
        int rc = decline_psk(h, info);
        if (rc != CH_OK) {
            return rc;
        }
    }
#ifdef CH_CLIENT_AES_SUITES
    // A selected PSK binds the suite's hash, or illegal_parameter
    // (rfc9846.txt:2551-2556); only this build holds PSKs of two hashes.
    if (psk_offered && info->psk_ok && hs_psk_hash_len(&h->t->cfg) != hsr_suite_hash_len(h)) {
        h->alert = ALERT_ILLEGAL_PARAMETER;
        return CH_EPROTO;
    }
#endif
    h->t->psk_selected = (uint8_t)(psk_offered && info->psk_ok);
#ifdef CH_KEX_HYBRID
    // require_pq checks at run time what the hello promised: the hybrid
    // alone, though a CH_KEX_TWO_GROUPS parser accepts x25519 and secp256r1
    // too. It reads the field the parser wrote, never a build constant,
    // with the parser's alert for a group never offered (RFC 9846 §4.3.8).
    // ch_connect refuses the flag in a classic build before it sends.
    if (h->t->cfg.require_pq && h->t->group != CH_GROUP_X25519MLKEM768) {
        h->alert = ALERT_ILLEGAL_PARAMETER;
        return CH_EPROTO;
    }
#endif
    return CH_OK;
}

int hsf_derive_handshake_secrets(handshake_state *h, const server_hello_info *info) {
#ifdef CH_KEX_MLKEM
    uint8_t ecdhe[CH_KEX_IKM_LEN];
    size_t ecdhe_len = sizeof ecdhe;
#ifdef CH_KEX_TWO_GROUPS
    // x25519 and secp256r1 run in handshake_groups.c, and either one's
    // 32-byte secret is the whole input keying material.
    int shared_ok = info->group == CH_GROUP_X25519MLKEM768
                        ? kem_secret(h, info, ecdhe) == CH_OK
                        : hsg_classic_secret(h, info, ecdhe, &ecdhe_len) == CH_OK;
#else
    int shared_ok = kem_secret(h, info, ecdhe) == CH_OK;
#endif
#else
    uint8_t ecdhe[X25519_LEN];
    size_t ecdhe_len = sizeof ecdhe;
    int shared_ok = widemul_x25519_cpu(CH_CFG_CPU(h->t->cfg), widemul_answer(&h->t->cfg), ecdhe,
                                       h->priv, info->server_pub) != 0;
#endif
    // The six values the exchange consumed. The tcp-blocking driver would wipe them with its frame;
    // the tcp-nonblocking and QUIC drivers return to their caller between messages, so that wipe is
    // a round trip away and they die here instead. After this call the retry hello can no longer be
    // built, which is correct: the exchange is over.
#ifdef CH_KEYLOG
    // Kept before the wipe below, which is what the first key log build missed: it logged h->random
    // after this point and filed every line under 32 zero bytes. bin/tcp_nonblocking_loop_test
    // compares the random both ends log, so that shape now fails a test.
    memcpy(h->client_random, h->random, sizeof h->client_random);
#endif
    ct_wipe(h->priv, sizeof h->priv);
    ct_wipe(h->pub, sizeof h->pub);
    ct_wipe(h->random, sizeof h->random);
    if (!shared_ok) {
        ct_wipe(h->early, sizeof h->early);
        ct_wipe(h->binder_key, sizeof h->binder_key);
        h->alert = ALERT_ILLEGAL_PARAMETER;
        return CH_EPROTO;
    }
    size_t hash_len = hsr_suite_hash_len(h);
    uint8_t hash[HKDF_HASH_MAX];
    (void)hsr_transcript_hash(h, hash_len, hash);
    KS_HANDSHAKE_CPU(h->t->cfg.cpu, hash_len, h->early, ecdhe, ecdhe_len, hash, h->handshake_secret,
                     h->c_hs, h->s_hs);
    ct_wipe(ecdhe, sizeof ecdhe);
    ct_wipe(h->early, sizeof h->early);
    ct_wipe(h->binder_key, sizeof h->binder_key);
#ifdef CH_KEYLOG
    ch_keylog(h->t->cfg.io, CH_KEYLOG_CLIENT_HANDSHAKE, h->client_random, h->c_hs, hash_len);
    ch_keylog(h->t->cfg.io, CH_KEYLOG_SERVER_HANDSHAKE, h->client_random, h->s_hs, hash_len);
#endif
    return CH_OK;
}

int hsf_read_encrypted_extensions(handshake_state *h) {
    ch_tls_priv *t = h->t;
    uint8_t type = 0;
    const uint8_t *raw = NULL;
    size_t raw_len = 0;
    int rc = hsr_next_msg(h, &type, &raw, &raw_len);
    if (rc != CH_OK) {
        return rc;
    }
    if (type != HS_ENCRYPTED_EXTENSIONS) {
        h->alert = ALERT_UNEXPECTED_MESSAGE;
        return CH_EPROTO;
    }
#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
    // A QUIC build declares no ch_tls.peer_limit, so the parser writes
    // a local this call drops: RFC 9001 §4.1.3 removes the record layer
    // record_size_limit sizes (rfc9001.txt:462-464).
    uint16_t peer_limit = 0xffff;
    const uint8_t *transport_params = NULL;
    size_t transport_params_len = 0;
#endif
#ifdef CH_TRUST_WEBPKI
    // A server that sends no server_certificate_type sends X.509 certificates (RFC 9846 §4.5.1), so
    // that is the type the session reports unless the parser writes the one the server selected.
    // handshake_auth.c reads it to tell a raw key from a chain.
    t->server_cert_type = CH_CERT_TYPE_X509;
#endif
    // Seed the default first: the parser overrides it only when it has a more specific alert
    // (unsupported_extension, RFC 9846 §4.3, and in a TRUST=webpki build decode_error for a
    // server_name or a server_certificate_type of the wrong length), and that override must survive
    // to the wire.
    h->alert = ALERT_ILLEGAL_PARAMETER;
#if defined(CH_TRANSPORT_QUIC_NONBLOCKING) && defined(CH_TRUST_WEBPKI)
    rc = hsp_parse_encrypted_exts(raw + 4, raw_len - 4, &peer_limit, t->cfg.alpn_protocols,
                                  t->cfg.alpn_count, &t->alpn_selected, t->cfg.hostname_len > 0,
                                  webpki_cert_types_offered(&t->cfg), &t->server_cert_type,
                                  &transport_params, &transport_params_len, &h->alert);
#elif defined(CH_TRANSPORT_QUIC_NONBLOCKING)
    rc = hsp_parse_encrypted_exts(raw + 4, raw_len - 4, &peer_limit, t->cfg.alpn_protocols,
                                  t->cfg.alpn_count, &t->alpn_selected, &transport_params,
                                  &transport_params_len, &h->alert);
#elif defined(CH_TRUST_WEBPKI)
    rc = hsp_parse_encrypted_exts(raw + 4, raw_len - 4, &t->peer_limit, t->cfg.alpn_protocols,
                                  t->cfg.alpn_count, &t->alpn_selected, t->cfg.hostname_len > 0,
                                  webpki_cert_types_offered(&t->cfg), &t->server_cert_type,
                                  &h->alert);
#else
    rc = hsp_parse_encrypted_exts(raw + 4, raw_len - 4, &t->peer_limit, &h->alert);
#endif
    if (rc != CH_OK) {
        return rc;
    }
#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
    // RFC 9001 §8.1 requires ALPN of every QUIC client and makes a
    // handshake that negotiated no protocol a failure
    // (rfc9001.txt:1897-1902). The parser accepts a message with no ALPN
    // extension, so the refusal is here.
    if (t->alpn_selected == CH_ALPN_NONE) {
        h->alert = ALERT_NO_APPLICATION_PROTOCOL;
        return CH_EPROTO;
    }
    // The body belongs to the QUIC version in use and is opaque to TLS
    // (RFC 9001 §8.2, rfc9001.txt:1926-1928), so it goes out unread. The pointer
    // is into cfg.buf and the call happens before anything overwrites it.
    if (t->cfg.on_transport_params != NULL) {
        t->cfg.on_transport_params(t->cfg.io, transport_params, transport_params_len);
    }
#endif
    TRANSCRIPT_UPDATE_CPU(t->cfg.cpu, &t->transcript, raw, raw_len);
    return CH_OK;
}

int hsf_read_finished(handshake_state *h) {
    size_t hash_len = hsr_suite_hash_len(h);
    uint8_t hash[HKDF_HASH_MAX];
    (void)hsr_transcript_hash(h, hash_len, hash);
    uint8_t type = 0;
    const uint8_t *raw = NULL;
    size_t raw_len = 0;
    int rc = hsr_next_msg(h, &type, &raw, &raw_len);
    if (rc != CH_OK) {
        return rc;
    }
    if (type == HS_CERTIFICATE || type == HS_CERTIFICATE_REQUEST) {
        // A server that selected the PSK sends neither (RFC 9846 §2.2 and §4.4.2), and a request
        // after the server's CertificateVerify comes too late.
        h->alert = ALERT_HANDSHAKE_FAILURE;
        return CH_EAUTH;
    }
    if (type != HS_FINISHED || raw_len != 4 + hash_len) {
        h->alert = ALERT_UNEXPECTED_MESSAGE;
        return CH_EPROTO;
    }
    uint8_t want[HKDF_HASH_MAX];
    KS_VERIFY_DATA_CPU(h->t->cfg.cpu, hash_len, h->s_hs, hash, want);
    if (!ct_memeq(want, raw + 4, hash_len)) {
        h->alert = ALERT_DECRYPT_ERROR;
        return CH_EAUTH;
    }
    TRANSCRIPT_UPDATE_CPU(h->t->cfg.cpu, &h->t->transcript, raw, raw_len);
    h->server_finished_ok = 1;
    return CH_OK;
}

size_t hsf_complete(handshake_state *h, uint8_t out[HSF_LAST_FLIGHT_MAX]) {
    ch_tls_priv *t = h->t;
    // Running the client Finished before the server proved it holds the keys would answer an
    // unauthenticated peer, which is programmer error rather than peer input.
    CH_ASSERT(h->server_finished_ok);
    size_t hash_len = hsr_suite_hash_len(h);
    uint8_t hash[HKDF_HASH_MAX];
    (void)hsr_transcript_hash(h, hash_len, hash);
    KS_MASTER_CPU(t->cfg.cpu, hash_len, h->handshake_secret, hash, h->master, t->wr_secret,
                  t->rd_secret);
#ifdef CH_EXPORTER
    // RFC 9846 §7.5 derives the exporter secret from this transcript, the same one the application
    // traffic secrets take, so it is derived here rather than at a point of its own.
    KS_EXP_MASTER_CPU(t->cfg.cpu, hash_len, h->master, hash, t->exp_master);
#endif
    // The secrets above take the transcript through the server Finished, and the client Finished
    // takes it through this client's Certificate (RFC 9846 §4.5, rfc9846.txt:2756-2757).
    size_t n = 0;
    if (h->certificate_requested) {
        n = hsa_write_empty_certificate(h, out);
        (void)hsr_transcript_hash(h, hash_len, hash);
    }
    uint8_t *finished = out + n;
    finished[0] = HS_FINISHED;
    finished[1] = 0;
    finished[2] = 0;
    finished[3] = (uint8_t)hash_len;
    KS_VERIFY_DATA_CPU(t->cfg.cpu, hash_len, h->c_hs, hash, finished + 4);
    TRANSCRIPT_UPDATE_CPU(t->cfg.cpu, &t->transcript, finished, 4 + hash_len);
    n += 4 + hash_len;
    (void)hsr_transcript_hash(h, hash_len, hash);
    KS_RES_MASTER_CPU(t->cfg.cpu, hash_len, h->master, hash, t->res_master);
#ifdef CH_KEYLOG
    // After ks_master, which wrote this client's write secret into
    // wr_secret and the server's into rd_secret.
    ch_keylog(t->cfg.io, CH_KEYLOG_CLIENT_TRAFFIC, h->client_random, t->wr_secret, hash_len);
    ch_keylog(t->cfg.io, CH_KEYLOG_SERVER_TRAFFIC, h->client_random, t->rd_secret, hash_len);
#endif
    return n;
}
