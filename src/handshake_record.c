// The handshake reads records here, tolerates compat-mode
// CCS noise within its cap, decrypts once keys are up, and
// reassembles complete handshake messages across records in cfg.buf.
// Split from handshake.c so the driver file stays one readable
// concern; external linkage keeps the reader provable and fuzzable on
// its own. Contract in handshake_record.h.
#include "handshake_record.h"

#include <string.h>

#include "buf.h"
#include "cfg.h"
#include "handshake_message.h"
#ifdef CH_TRANSPORT_TCP_NONBLOCKING
#include "ch_assert.h"
#endif
#if !defined(CH_TRANSPORT_QUIC_NONBLOCKING) && !defined(CH_TRANSPORT_TCP_NONBLOCKING)
#include "io.h"
#include "record.h"
#endif

#if !defined(CH_TRANSPORT_QUIC_NONBLOCKING) && !defined(CH_TRANSPORT_TCP_NONBLOCKING)
// Appends one record's handshake bytes at buf[part..]. Plaintext records
// shed their header in place; protected ones decrypt in place.
static int accept_record(handshake_state *h, size_t part, uint8_t outer, size_t record_len) {
    ch_tls_priv *t = h->t;
    uint8_t *buf = t->cfg.buf;
    if (!h->encrypted) {
        if (outer != REC_HANDSHAKE) {
            return CH_EPROTO;
        }
        memmove(buf + part, buf + part + REC_HDR, record_len - REC_HDR);
        t->pt_len = part + record_len - REC_HDR;
        return CH_OK;
    }
    if (outer != REC_APPDATA) {
        return CH_EPROTO;
    }
    size_t n = 0;
    uint8_t inner_type = 0;
    if (rec_open(&t->rd, buf + part, record_len, buf + part, t->cfg.buf_len - part, &n,
                 &inner_type) != 0) {
        h->alert = ALERT_BAD_RECORD_MAC;
        return CH_EAUTH;
    }
    if (inner_type == REC_ALERT) {
        return hsr_refuse_alert(t, buf + part, n, &h->alert);
    }
    if (inner_type != REC_HANDSHAKE) {
        return CH_EPROTO;
    }
    t->pt_len = part + n;
    return CH_OK;
}

// Reads records until one carrying handshake bytes lands, decrypting once
// keys are up, and appends its plaintext to the unconsumed bytes already
// in cfg.buf so messages may span records.
int hsr_fetch_record(handshake_state *h) {
    ch_tls_priv *t = h->t;
    if (t->pt_off > 0) {
        memmove(t->cfg.buf, t->cfg.buf + t->pt_off, t->pt_len - t->pt_off);
        t->pt_len -= t->pt_off;
        t->pt_off = 0;
    }
    for (;;) {
        size_t part = t->pt_len;
        uint8_t outer = 0;
        size_t record_len = 0;
        int rc = io_read_record(t, t->cfg.buf + part, t->cfg.buf_len - part, &outer, &record_len,
                                &h->alert);
        if (rc != CH_OK) {
            return rc;
        }
        if (outer == REC_CCS) {
            if (!hsr_ccs_tolerable(h, t->cfg.buf + part + REC_HDR, record_len - REC_HDR)) {
                h->alert = ALERT_UNEXPECTED_MESSAGE;
                return CH_EPROTO;
            }
            continue;
        }
        // An alert in the clear, read whether or not this side has
        // installed its read key. A peer protects an alert under its own
        // connection state (RFC 9846 §6, rfc9846.txt:3759-3760), and a
        // peer that failed before it installed its write key has none: a
        // client that could not use the ServerHello answers in the clear
        // while the server already reads protected records.
        if (outer == REC_ALERT) {
            return hsr_refuse_alert(t, t->cfg.buf + part + REC_HDR, record_len - REC_HDR,
                                    &h->alert);
        }
        rc = accept_record(h, part, outer, record_len);
        if (rc != CH_OK) {
            return rc;
        }
        if (hsr_no_data_limit_passed(h, t->pt_len - part)) {
            h->alert = ALERT_UNEXPECTED_MESSAGE;
            return CH_EPROTO;
        }
        return CH_OK;
    }
}

// Yields the next complete handshake message, raw (header included) for
// the transcript. Pointers land in cfg.buf and die at the next call.
int hsr_next_msg(handshake_state *h, uint8_t *type, const uint8_t **raw, size_t *raw_len) {
    ch_tls_priv *t = h->t;
    for (;;) {
        const uint8_t *p = t->cfg.buf + t->pt_off;
        size_t avail = t->pt_len - t->pt_off;
        if (avail >= 4) {
            size_t msg_len = ((size_t)p[1] << 16) | ((size_t)p[2] << 8) | p[3];
            if (msg_len > 0x4000) {
                return CH_EPROTO; // nothing we accept is this large
            }
            if (avail >= 4 + msg_len) {
                *type = p[0];
                *raw = p;
                *raw_len = 4 + msg_len;
                t->pt_off += 4 + msg_len;
                return CH_OK;
            }
        }
        int rc = hsr_fetch_record(h);
        if (rc != CH_OK) {
            return rc;
        }
    }
}

#endif // CH_TRANSPORT_QUIC_NONBLOCKING || CH_TRANSPORT_TCP_NONBLOCKING

#if defined(CH_TRANSPORT_QUIC_NONBLOCKING) || defined(CH_TRANSPORT_TCP_NONBLOCKING)
size_t hsr_feed(handshake_state *h, const uint8_t *p, size_t n) {
    ch_tls_priv *t = h->t;
    // Compact first, the way the TLS reader compacts before it reads a
    // record, so the unread bytes start at cfg.buf and the buffer is one
    // subtraction.
    if (t->pt_off > 0) {
        memmove(t->cfg.buf, t->cfg.buf + t->pt_off, t->pt_len - t->pt_off);
        t->pt_len -= t->pt_off;
        t->pt_off = 0;
    }
    size_t space = t->cfg.buf_len - t->pt_len;
    size_t take = n < space ? n : space;
    memcpy(t->cfg.buf + t->pt_len, p, take);
    t->pt_len += take;
#ifdef CH_TRANSPORT_TCP_NONBLOCKING
    // tlsi_give_back_buf wipes the bytes below the mark alone, so each
    // write raises it past the last byte it wrote (docs/decisions.md 249).
    if (t->buf_written_len < t->pt_len) {
        t->buf_written_len = t->pt_len;
    }
    CH_ASSERT(t->pt_len <= t->buf_written_len && t->buf_written_len <= t->cfg.buf_len);
#endif
    return take;
}

int hsr_peek_message(const handshake_state *h, size_t *raw_len, uint8_t *alert) {
    const ch_tls_priv *t = h->t;
    size_t avail = t->pt_len - t->pt_off;
    if (avail < 4) {
        return HSR_INCOMPLETE;
    }
    const uint8_t *p = t->cfg.buf + t->pt_off;
    size_t msg_len = ((size_t)p[1] << 16) | ((size_t)p[2] << 8) | p[3];
    if (msg_len > 0x4000) {
        *alert = ALERT_DECODE_ERROR; // nothing we accept is this large
        return CH_EPROTO;
    }
    if (4 + msg_len > t->cfg.buf_len) {
        // A QUIC client sends no record_size_limit, so cfg.buf_len is
        // the only bound a peer meets and a message that could never
        // fit is refused at the header rather than waited for.
        *alert = ALERT_INTERNAL_ERROR;
        return CH_ECAP;
    }
    if (avail < 4 + msg_len) {
        return HSR_INCOMPLETE;
    }
    *raw_len = 4 + msg_len;
    return CH_OK;
}

// Yields the message hsr_peek_message has already found whole. It waits
// for nothing: the caller owns the transport and feeds CRYPTO bytes in
// through hsr_feed. The driver peeks before every step, so the CH_ECAP
// hsr_peek_message can answer is never returned to a caller here; this call
// passes it on rather than hiding it.
int hsr_next_msg(handshake_state *h, uint8_t *type, const uint8_t **raw, size_t *raw_len) {
    ch_tls_priv *t = h->t;
    size_t whole = 0;
    uint8_t alert = 0;
    int rc = hsr_peek_message(h, &whole, &alert);
    if (rc == HSR_INCOMPLETE) {
        return CH_EINVAL; // the driver called without a whole message
    }
    if (rc != CH_OK) {
        h->alert = alert;
        return rc;
    }
    const uint8_t *p = t->cfg.buf + t->pt_off;
    *type = p[0];
    *raw = p;
    *raw_len = whole;
    t->pt_off += whole;
    return CH_OK;
}
#endif // CH_TRANSPORT_QUIC_NONBLOCKING || CH_TRANSPORT_TCP_NONBLOCKING

#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
// Middlebox-compat noise, never hashed. Each call that passes spends one
// of the HSR_CCS_MAX tolerated records, so a hostile stream stays finite.
int hsr_ccs_tolerable(handshake_state *h, const uint8_t *body, size_t body_len) {
#ifdef CH_ROLE_SERVER
    if (h->ccs_refused) {
        return 0; // RFC 9846 §5: before the first ClientHello, an unexpected record type
    }
#endif
    if (body_len != 1 || body[0] != 1) {
        return 0; // RFC 9846 §5: any other change_cipher_spec value is unexpected_message
    }
    h->ccs_seen++;
    return h->ccs_seen <= HSR_CCS_MAX;
}

// An empty fragment is legal once in a while; a stream of them must
// not pin the handshake. A fragment that made progress is free; an
// empty one counts against the limit.
int hsr_no_data_limit_passed(handshake_state *h, size_t added_len) {
    if (added_len != 0) {
        return 0;
    }
    h->no_data_records++;
    return h->no_data_records > CH_NO_DATA_RECORDS_MAX;
}

int hsr_check_record_end(handshake_state *h) {
    const ch_tls_priv *t = h->t;
    if (t->pt_off != t->pt_len) {
        h->alert = ALERT_UNEXPECTED_MESSAGE;
        return CH_EPROTO;
    }
    return CH_OK;
}

// handshake_record.h states the rules. The level byte, pt[0], is read by
// nothing: §6 lets a receiver ignore it.
int hsr_refuse_alert(ch_tls_priv *t, const uint8_t *pt, size_t n, uint8_t *alert) {
    if (n != 2) {
        *alert = ALERT_DECODE_ERROR;
        return CH_EPROTO;
    }
    if (pt[1] != ALERT_CLOSE_NOTIFY && pt[1] != ALERT_USER_CANCELED) {
        t->alert_received = pt[1];
    }
    return CH_EPROTO;
}
#endif

#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
int hsr_peek_type(const handshake_state *h, uint8_t *type) {
    const ch_tls_priv *t = h->t;
    if (t->pt_off == t->pt_len) {
        return HSR_INCOMPLETE;
    }
    *type = t->cfg.buf[t->pt_off];
    return CH_OK;
}
#endif

int hsr_transcript_hash(handshake_state *h, size_t hash_len, uint8_t *out) {
    TRANSCRIPT_HASH_AFTER_CPU(h->t->cfg.cpu, &h->t->transcript, hash_len, NULL, 0, out);
    return CH_OK;
}

void hsr_restart_transcript(handshake_state *h, size_t hash_len, const uint8_t *retry, size_t n) {
    uint8_t ch1[HKDF_HASH_MAX];
    TRANSCRIPT_HASH_AFTER_CPU(h->t->cfg.cpu, &h->t->transcript, hash_len, NULL, 0, ch1);
    const uint8_t synth[4] = {HS_MESSAGE_HASH, 0, 0, (uint8_t)hash_len};
    transcript_init(&h->t->transcript);
    TRANSCRIPT_UPDATE_CPU(h->t->cfg.cpu, &h->t->transcript, synth, sizeof synth);
    TRANSCRIPT_UPDATE_CPU(h->t->cfg.cpu, &h->t->transcript, ch1, hash_len);
    TRANSCRIPT_UPDATE_CPU(h->t->cfg.cpu, &h->t->transcript, retry, n);
}
