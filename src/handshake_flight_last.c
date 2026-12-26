// The client's last flight, after the server Finished: the application
// secrets, the client Finished, and under TRUST=webpki the Certificate and
// CertificateVerify of a client that presents a chain. Contract in
// handshake_flight.h.
#include "handshake_flight.h"

#include "ch_assert.h"
#include "cpu.h"
#include "ct.h"
#include "handshake_client_auth.h"
#include "handshake_message.h"
#include "keylog.h"
#include "keysched.h"
#if defined(CH_CLIENT_PRESENTS) && !defined(CH_TRANSPORT_QUIC_NONBLOCKING)
#include <string.h>

#include "record.h"
#endif

void hsf_derive_application(handshake_state *h) {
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
}

size_t hsf_write_finished(handshake_state *h, uint8_t out[HSF_FINISHED_MAX]) {
    ch_tls_priv *t = h->t;
    size_t hash_len = hsr_suite_hash_len(h);
    uint8_t hash[HKDF_HASH_MAX];
    (void)hsr_transcript_hash(h, hash_len, hash);
    out[0] = HS_FINISHED;
    out[1] = 0;
    out[2] = 0;
    out[3] = (uint8_t)hash_len;
    KS_VERIFY_DATA_CPU(t->cfg.cpu, hash_len, h->c_hs, hash, out + 4);
    TRANSCRIPT_UPDATE_CPU(t->cfg.cpu, &t->transcript, out, 4 + hash_len);
    (void)hsr_transcript_hash(h, hash_len, hash);
    KS_RES_MASTER_CPU(t->cfg.cpu, hash_len, h->master, hash, t->res_master);
#ifdef CH_KEYLOG
    // After ks_master, which wrote this client's write secret into
    // wr_secret and the server's into rd_secret.
    ch_keylog(t->cfg.io, CH_KEYLOG_CLIENT_TRAFFIC, h->client_random, t->wr_secret, hash_len);
    ch_keylog(t->cfg.io, CH_KEYLOG_SERVER_TRAFFIC, h->client_random, t->rd_secret, hash_len);
#endif
    return 4 + hash_len;
}

#ifdef CH_CLIENT_PRESENTS
uint16_t hsf_presented_scheme(const handshake_state *h) {
    if (!h->certificate_requested) {
        return 0;
    }
    return hca_select(&h->t->cfg, h->requested_schemes);
}

// Hands n bytes of the flight to the driver's writer, and adds them to the
// transcript, which covers each message of the flight in order (RFC 9846
// §4.1).
static int put(handshake_state *h, const hsf_writer *w, const uint8_t *p, size_t n) {
    TRANSCRIPT_UPDATE_CPU(h->t->cfg.cpu, &h->t->transcript, p, n);
    return w->put(w->ctx, p, n);
}

// The Certificate message of the slot, the head and then each entry in
// order, the leaf first (RFC 9846 §4.5.1). The certificates go to the
// writer from the caller's memory, unread and uncopied.
static int put_certificate(handshake_state *h, const ch_identity *id, const hsf_writer *w) {
    static const uint8_t no_extensions[HCA_ENTRY_SUFFIX_LEN] = {0, 0};
    uint8_t head[HCA_CERTIFICATE_HEAD_LEN];
    if (!hca_certificate_head(id, head)) {
        // The slot changed after the init call that accepted it: a local
        // fault, which RFC 9846 §6.2 names internal_error.
        h->alert = ALERT_INTERNAL_ERROR;
        return CH_EINVAL;
    }
    int rc = put(h, w, head, sizeof head);
    for (uint8_t i = 0; rc == CH_OK && i < id->chain_count; i++) {
        uint8_t prefix[HCA_ENTRY_PREFIX_LEN];
        hca_entry_prefix(id->chain[i].len, prefix);
        rc = put(h, w, prefix, sizeof prefix);
        if (rc == CH_OK) {
            rc = put(h, w, id->chain[i].der, id->chain[i].len);
        }
        if (rc == CH_OK) {
            rc = put(h, w, no_extensions, sizeof no_extensions);
        }
    }
    return rc;
}

int hsf_present(handshake_state *h, uint16_t sigalg, const hsf_writer *w,
                uint8_t finished[HSF_FINISHED_MAX], size_t *finished_len) {
    ch_tls_priv *t = h->t;
    CH_ASSERT(sigalg != 0 && sigalg == hsf_presented_scheme(h));
    *finished_len = 0;
    hsf_derive_application(h);
    int rc = put_certificate(h, hca_identity(&t->cfg, sigalg), w);
    if (rc != CH_OK) {
        return rc;
    }
    // RFC 9846 §4.5.2: the signature covers the transcript through the
    // Certificate (rfc9846.txt:3030-3034).
    size_t hash_len = hsr_suite_hash_len(h);
    uint8_t hash[HKDF_HASH_MAX];
    (void)hsr_transcript_hash(h, hash_len, hash);
    uint8_t verify[HCA_CERTIFICATE_VERIFY_MAX];
    size_t verify_len = 0;
    rc = hca_write_certificate_verify(&t->cfg, sigalg, hash, hash_len, verify, sizeof verify,
                                      &verify_len, &h->alert);
    if (rc == CH_OK) {
        rc = put(h, w, verify, verify_len);
    }
    if (rc == CH_OK) {
        *finished_len = hsf_write_finished(h, finished);
    }
    return rc;
}

#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
// The most plaintext one record of a presenting flight carries. It stays
// 512 whatever CH_TX_PT is, so a TX_RECORD=16384 build keeps hsf_records
// off a 16 KiB stack frame, as the server's srv_frag does.
#define HSF_RECORD_PT 512

// What hsf_present_records cuts the flight with: records of buffer bytes of
// plaintext, of which used are written.
typedef struct {
    handshake_state *h;
    hsf_send_sealed send;
    void *ctx;
    size_t record_max;
    size_t used;
    uint8_t pt[HSF_RECORD_PT];
} hsf_records;

// Seals the plaintext o holds into one record at t->tx and hands it to the
// driver. A seal that refuses is this side's failure, so it names
// internal_error, as the driver's own seal of a Finished does.
static int records_seal(hsf_records *o, int last) {
    ch_tls_priv *t = o->h->t;
    size_t sealed_len = 0;
    int refused = rec_seal(&t->wr, REC_HANDSHAKE, o->pt, o->used, t->tx, sizeof t->tx, &sealed_len);
    ct_wipe(o->pt, o->used);
    o->used = 0;
    if (refused != 0) {
        o->h->alert = ALERT_INTERNAL_ERROR;
        return CH_ECAP;
    }
    return o->send(o->ctx, sealed_len, last);
}

// Copies n bytes into records of o->record_max bytes. A full record is sealed
// when the next byte arrives, so the record that ends the flight is never
// empty.
static int records_put(void *ctx, const uint8_t *p, size_t n) {
    hsf_records *o = ctx;
    while (n > 0) {
        if (o->used == o->record_max) {
            int rc = records_seal(o, 0);
            if (rc != CH_OK) {
                return rc;
            }
        }
        size_t take = o->record_max - o->used < n ? o->record_max - o->used : n;
        memcpy(o->pt + o->used, p, take);
        o->used += take;
        p += take;
        n -= take;
    }
    return CH_OK;
}

int hsf_present_records(handshake_state *h, uint16_t sigalg, hsf_send_sealed send, void *ctx) {
    CH_ASSERT(send != NULL && h->t->peer_limit > 0);
    hsf_records o = {.h = h, .send = send, .ctx = ctx, .used = 0};
    o.record_max = h->t->peer_limit < HSF_RECORD_PT ? h->t->peer_limit : HSF_RECORD_PT;
    const hsf_writer w = {records_put, &o};
    uint8_t finished[HSF_FINISHED_MAX];
    size_t finished_len = 0;
    int rc = hsf_present(h, sigalg, &w, finished, &finished_len);
    if (rc == CH_OK) {
        rc = records_put(&o, finished, finished_len);
    }
    if (rc == CH_OK) {
        // The Finished was put last, so o holds the end of it.
        rc = records_seal(&o, 1);
    }
    ct_wipe(finished, sizeof finished);
    ct_wipe(&o, sizeof o);
    return rc;
}
#endif
#endif
