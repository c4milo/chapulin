// Proves: ch_handshake — record reading, cross-record reassembly, HRR restart, and the run() state
// machine — is memory-safe and UB-free against ANY record stream a peer can send, at a 96-byte
// receive buffer (every reassembly and compaction state is reachable at that size; larger buffers
// only repeat the middle).
//
// Layered proof: io, record protection, the key schedule, hashing, x25519, and the two message
// parsers are stubs asserting their proven contracts and havocing results — the parsers are proven
// concrete in handshake_parser_harness and eeparse_harness, so dragging their real bodies into this
// formula only grows it (measured: past CI's whole budget). The object under proof is the driver's
// own arithmetic and state. buf.c and ct.c are real.
#define CH_PROOF_STUB_SHA256
#include "harness.h"

#include <string.h>

#include "handshake_message.h"
#include "handshake_parser.h"
#include "handshake_record.h"
#include "io.h"
#include "keysched.h"
#include "p256.h"
#include "rand.h"
#include "record.h"
#include "session.h"
#include "x25519.h"

// The record reader's fills get a loop of their own, bounded by the receive buffer, for the reason
// handshake_record_harness.c gives its stubs one: harness.h's fill_nondet is one static function
// whose single --unwindset bound every call site shares, and the ClientHello stub below needs that
// bound at 618. Both lengths the reader's stubs fill reach them as symbolic values -- len by
// construction, and t->cfg.buf_len too, as measured: on the shared loop these fills unrolled to 618
// guarded stores each, and symbolic execution took six times as long and 3.5 times the memory as on
// this loop (https://github.com/c4milo/chapulin/issues/140).
static void fill_buf_nondet(uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        p[i] = nondet_u8();
    }
}

// Every draw arrives here through rand_draw (rand_draw.h), which calls
// ch_rand_bytes under the RAND=extern pattern every harness declares.
void ch_rand_bytes(uint8_t *p, size_t n) {
    fill_nondet(p, n);
    // rand.h requires strong random bytes and forbids failure, and the driver asserts the buffer is
    // not left as it found it. A hook that returns without writing is one rand.h rules out.
    uint32_t any = 0;
    for (size_t i = 0; i < n; i++) {
        any |= p[i];
    }
    __CPROVER_assume(any != 0);
}

int io_send_all(const ch_cfg *cfg, const uint8_t *p, size_t n) {
    __CPROVER_assert(cfg != NULL, "send: cfg valid");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(p, n), "send: bytes readable");
    return (nondet_u8() & 1) ? CH_OK : CH_EIO;
}

// The hostile input source: any outer type, any body bytes, any length
// the io contract admits (1..2^14+256 body, within cap), or any error.
int io_read_record(const ch_tls_priv *t, uint8_t *buf, size_t cap, uint8_t *outer,
                   size_t *record_len, uint8_t *alert) {
    __CPROVER_assert(t != NULL, "read: session valid");
    uint8_t choice = nondet_u8();
    if (choice == 0) {
        return CH_EIO;
    }
    if (choice == 1) {
        return CH_EPROTO;
    }
    if (choice == 3 || choice == 4) { // io.h's two alerts: a long body, a record over cfg.buf
        *alert = choice == 3 || t->limit_sent ? ALERT_RECORD_OVERFLOW : ALERT_INTERNAL_ERROR;
        return choice == 3 ? CH_EPROTO : CH_ECAP;
    }
    if (choice == 2 || cap < REC_HDR + 1) {
        return CH_ECAP;
    }
    size_t body = nondet_size_t();
    __CPROVER_assume(body >= 1 && body <= 0x4000 + 256 && REC_HDR + body <= cap);
    __CPROVER_assert(__CPROVER_w_ok(buf, REC_HDR + body), "read: buffer writable");
    fill_nondet(buf, REC_HDR + body);
    *outer = nondet_u8();
    *record_len = REC_HDR + body;
    return CH_OK;
}

uint64_t nondet_u64(void);
int nondet_int(void);

// Typed stores: a byte-pointer fill through a member pointer makes
// every store a whole-object update of the enclosing struct in the
// SSA (docs/proofs.md).
static void fill_rec_dir_nondet(rec_dir *d) {
    fill_nondet(d->key, sizeof d->key);
    fill_nondet(d->iv, sizeof d->iv);
    d->seq = nondet_u64();
}

void rec_dir_init(rec_dir *d, const uint8_t secret[SHA256_LEN]) {
    __CPROVER_assert(__CPROVER_r_ok(secret, SHA256_LEN), "dir: secret readable");
    fill_rec_dir_nondet(d);
}

void rec_dir_update(uint8_t secret[SHA256_LEN], rec_dir *d) {
    __CPROVER_assert(__CPROVER_w_ok(secret, SHA256_LEN), "upd: secret writable");
    fill_nondet(secret, SHA256_LEN);
    fill_rec_dir_nondet(d);
}

int rec_seal(rec_dir *d, uint8_t type, const uint8_t *pt, size_t n, uint8_t *out, size_t cap,
             size_t *out_len) {
    (void)type;
    __CPROVER_assert(__CPROVER_w_ok(d, sizeof *d), "seal: dir writable");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(pt, n), "seal: pt readable");
    size_t total = REC_HDR + n + 1 + AEAD_TAG;
    if (n + 1 + AEAD_TAG > 0x4000 + 256 || total > cap) {
        return -1;
    }
    if (nondet_u8() & 1) {
        return -1; // the real function also refuses at seq == UINT64_MAX,
                   // which this stub does not track: any call may fail
    }
    __CPROVER_assert(__CPROVER_w_ok(out, total), "seal: out writable");
    fill_nondet(out, total);
    *out_len = total;
    return 0;
}

// All-or-nothing, like the proven aead contract: plaintext bytes appear
// only on success, and never more than the buffer or 2^14+1.
int rec_open(rec_dir *d, const uint8_t *rec, size_t n, uint8_t *pt, size_t cap, size_t *pt_len,
             uint8_t *type) {
    __CPROVER_assert(__CPROVER_w_ok(d, sizeof *d), "open: dir writable");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(rec, n), "open: record readable");
    if (nondet_u8() & 1) {
        return -1;
    }
    size_t out = nondet_size_t();
    __CPROVER_assume(out <= cap && out <= 0x4001);
    __CPROVER_assert(out == 0 || __CPROVER_w_ok(pt, out), "open: pt writable");
    fill_nondet(pt, out);
    *pt_len = out;
    *type = nondet_u8();
    return 0;
}

size_t hs_build_client_hello(uint8_t *out, size_t cap, const ch_cfg *cfg, const uint8_t pub[32],
                             const uint8_t random32[32], uint16_t record_size_limit,
                             const uint8_t *cookie, size_t cookie_len) {
    (void)record_size_limit;
    __CPROVER_assert(cfg->psk_id_len == 0 || __CPROVER_r_ok(cfg->psk_id, cfg->psk_id_len),
                     "ch: identity readable");
    __CPROVER_assert(__CPROVER_r_ok(pub, 32), "ch: share readable");
    __CPROVER_assert(__CPROVER_r_ok(random32, 32), "ch: random readable");
    __CPROVER_assert(cookie_len == 0 || __CPROVER_r_ok(cookie, cookie_len), "ch: cookie readable");
    if (nondet_u8() & 1) {
        return 0; // does not fit
    }
    size_t n = nondet_size_t();
    // ASSUMED, not proven: a successful build returns at least the
    // binders tail plus the handshake header. hello_build proves the builder
    // writes inside cap and returns zero or a length that fits, not this
    // shortest length, so this contract rests on the unit tests; the binder
    // patching below is what depends on it.
    __CPROVER_assume(n >= CH_BINDERS_TAIL(SHA256_LEN) + 4 && n <= cap);
    // All cap bytes havoc, not n of them. The builder may write anywhere
    // inside the caller's cap -- hello_build proves it writes nothing
    // outside that and says nothing about the bytes past n -- so this is
    // the contract, and a constant length is what keeps the fill cheap: a
    // fill bounded by the symbolic n unrolls to 618 guarded array updates
    // that the formula keeps, measured at 12.4 M of a 28.0 M-clause
    // formula (https://github.com/c4milo/chapulin/issues/140).
    __CPROVER_assert(__CPROVER_w_ok(out, cap), "ch: out writable");
    fill_nondet(out, cap);
    return n;
}

#include "keysched_stubs.h"

int x25519(uint8_t out[X25519_LEN], const uint8_t scalar[X25519_LEN],
           const uint8_t point[X25519_LEN]) {
    __CPROVER_assert(__CPROVER_r_ok(scalar, X25519_LEN), "x: scalar readable");
    __CPROVER_assert(__CPROVER_r_ok(point, X25519_LEN), "x: point readable");
    fill_nondet(out, X25519_LEN);
    return nondet_u8() & 1;
}

void x25519_base(uint8_t out[X25519_LEN], const uint8_t scalar[X25519_LEN]) {
    __CPROVER_assert(__CPROVER_r_ok(scalar, X25519_LEN), "x: scalar readable");
    fill_nondet(out, X25519_LEN);
}

int p256_ecdsa_verify(const uint8_t pub[64], const uint8_t msg_hash[32], const uint8_t *sig_der,
                      size_t sig_len) {
    __CPROVER_assert(__CPROVER_r_ok(pub, 64), "p256: pub readable");
    __CPROVER_assert(__CPROVER_r_ok(msg_hash, 32), "p256: hash readable");
    __CPROVER_assert(sig_len == 0 || __CPROVER_r_ok(sig_der, sig_len), "p256: sig readable");
    return nondet_u8() & 1;
}

// The default build's pinned verifier; the driver under proof only routes
// pointers into it, so the contract mirrors p256's. rsa_harness proves
// the real body against hostile signatures.
int rsa_pss_verify(const uint8_t *n, size_t n_len, const uint8_t msg_hash[32], const uint8_t *sig,
                   size_t sig_len) {
    __CPROVER_assert(n_len == 0 || __CPROVER_r_ok(n, n_len), "rsa: modulus readable");
    __CPROVER_assert(__CPROVER_r_ok(msg_hash, 32), "rsa: hash readable");
    __CPROVER_assert(sig_len == 0 || __CPROVER_r_ok(sig, sig_len), "rsa: sig readable");
    return nondet_u8() & 1;
}

// Parser contracts (proven in their own harnesses): on success the
// cookie is NULL or points into the caller's message with a bounded
// length — the guarantee read_server_hello's copy relies on. Everything
// else havocs.
int hsp_parse_server_hello(const uint8_t *body, size_t n, server_hello_info *info, int psk_mode) {
    (void)psk_mode;
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(body, n), "sh: body readable");
    __CPROVER_assert(__CPROVER_w_ok(info, sizeof *info), "sh: info writable");
    info->hrr = nondet_int();
    info->version_ok = nondet_int();
    info->have_share = nondet_int();
    info->psk_ok = nondet_int();
    info->seen = nondet_u8();
    fill_nondet(info->server_pub, sizeof info->server_pub);
    if (nondet_u8() & 1) {
        info->cookie = NULL;
        info->cookie_len = 0;
    } else {
        size_t off = nondet_size_t();
        size_t cookie_len = nondet_size_t();
        __CPROVER_assume(off <= n && cookie_len <= n - off && cookie_len <= HSP_COOKIE_MAX);
        info->cookie = body + off;
        info->cookie_len = cookie_len;
    }
    return (nondet_u8() & 1) ? CH_OK : CH_EPROTO;
}

int hsp_parse_encrypted_exts(const uint8_t *body, size_t n, uint16_t *peer_limit, uint8_t *alert) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(body, n), "ee: body readable");
    __CPROVER_assert(__CPROVER_w_ok(peer_limit, sizeof *peer_limit), "ee: limit writable");
    __CPROVER_assert(__CPROVER_w_ok(alert, sizeof *alert), "ee: alert writable");
    *peer_limit = (uint16_t)nondet_size_t();
    fill_nondet(alert, sizeof *alert);
    return (nondet_u8() & 1) ? CH_OK : CH_EPROTO;
}

// The body it reads, the scheme bits it writes on CH_OK alone, and the alert (certrequest_harness).
int hsp_parse_certificate_request(const uint8_t *body, size_t n, uint8_t *offered, uint8_t *alert) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(body, n), "cr: body readable");
    __CPROVER_assert(__CPROVER_w_ok(offered, 1) && __CPROVER_w_ok(alert, 1), "cr: out writable");
    fill_nondet(alert, sizeof *alert);
    uint8_t schemes = nondet_u8() & (HSP_OFFERED_ECDSA_P256 | HSP_OFFERED_RSA_PSS);
    int ok = nondet_u8() & 1;
    *offered = ok ? schemes : *offered;
    return ok ? CH_OK : CH_EPROTO;
}

// On success the list points into the caller's message with a length
// that fits it — the pointer contract the transcript update and the
// coming CA build rest on. certparse_harness.c proves the real parser
// keeps it, on hostile bytes.
int hsp_parse_certificate(const uint8_t *body, size_t n, const uint8_t **list, size_t *list_len,
                          uint8_t *alert) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(body, n), "cert: body readable");
    __CPROVER_assert(__CPROVER_w_ok(list, sizeof *list), "cert: list out writable");
    __CPROVER_assert(__CPROVER_w_ok(list_len, sizeof *list_len), "cert: len out writable");
    __CPROVER_assert(__CPROVER_w_ok(alert, sizeof *alert), "cert: alert writable");
    fill_nondet(alert, sizeof *alert);
    if (nondet_u8() & 1) {
        return CH_EPROTO;
    }
    size_t off = nondet_size_t();
    size_t len = nondet_size_t();
    __CPROVER_assume(off <= n && len <= n - off);
    *list = body + off;
    *list_len = len;
    return CH_OK;
}

// On success the signature points into the caller's message with a
// length that fits it — what check_certificate_verify hands the
// verifier. certparse_harness.c proves the real parser keeps it, on
// hostile bytes.
int hsp_parse_certificate_verify(const uint8_t *body, size_t n, const uint8_t **sig,
                                 size_t *sig_len, uint8_t *alert) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(body, n), "cv: body readable");
    __CPROVER_assert(__CPROVER_w_ok(sig, sizeof *sig), "cv: sig out writable");
    __CPROVER_assert(__CPROVER_w_ok(sig_len, sizeof *sig_len), "cv: len out writable");
    __CPROVER_assert(__CPROVER_w_ok(alert, sizeof *alert), "cv: alert writable");
    fill_nondet(alert, sizeof *alert);
    if (nondet_u8() & 1) {
        return (nondet_u8() & 1) ? CH_EPROTO : CH_EAUTH;
    }
    size_t off = nondet_size_t();
    size_t len = nondet_size_t();
    __CPROVER_assume(off <= n && len <= n - off);
    *sig = body + off;
    *sig_len = len;
    return CH_OK;
}

int tlsi_fail(ch_tls_priv *t, uint8_t description) {
    (void)description;
    __CPROVER_assert(__CPROVER_w_ok(t, sizeof *t), "fail: session writable");
    t->state = CH_ST_FAILED;
    return CH_OK;
}

int tlsi_send_alert(ch_tls_priv *t, uint8_t level, uint8_t description) {
    (void)level;
    (void)description;
    __CPROVER_assert(__CPROVER_w_ok(t, sizeof *t), "alert: session writable");
    return CH_OK;
}

// The record reader, stubbed to the contract handshake_record_harness.c
// proves on hostile streams. Compiling it here instead multiplies this
// formula by the product of its two loop bounds and fill_nondet's: at the
// shipped 45 x 140 x 618 that is about 1.2e10 steps, tens of terabytes, and
// no verdict has ever come back (https://github.com/c4milo/chapulin/issues/37).
// With these stubs the step count is the same at 2/2 as at 45/140, which is
// what says the multiplicative term is gone rather than merely smaller.
//
// The contracts modelled here are exactly what that harness establishes.
// hsr_fetch_record compacts, so pt_off is 0 on return; it yields any of the
// four error codes the real one can, and sets h->alert on the paths that do.
// hsr_next_msg returns a message lying wholly inside cfg.buf with at least the
// 4-byte header, which is what lets handshake.c hand raw + 4 and raw_len - 4
// to a parser without underflowing.
int hsr_fetch_record(handshake_state *h) {
    __CPROVER_assert(__CPROVER_w_ok(h, sizeof *h), "fetch: state writable");
    ch_tls_priv *t = h->t;
    __CPROVER_assert(t->pt_off <= t->pt_len && t->pt_len <= t->cfg.buf_len,
                     "fetch: caller keeps the unread window inside the buffer");
    uint8_t pick = nondet_u8();
    if (pick == 0) {
        return CH_EIO;
    }
    if (pick == 1) {
        h->alert = nondet_u8();
        return CH_EPROTO;
    }
    if (pick == 2) {
        return CH_ECAP;
    }
    if (pick == 3) {
        h->alert = nondet_u8();
        return CH_EAUTH;
    }
    size_t len = nondet_size_t();
    __CPROVER_assume(len <= t->cfg.buf_len);
    fill_buf_nondet(t->cfg.buf, len);
    t->pt_off = 0;
    t->pt_len = len;
    h->ccs_seen = nondet_u8();
    h->quiet = nondet_u8();
    return CH_OK;
}

int hsr_next_msg(handshake_state *h, uint8_t *type, const uint8_t **raw, size_t *raw_len) {
    __CPROVER_assert(__CPROVER_w_ok(h, sizeof *h), "next: state writable");
    __CPROVER_assert(__CPROVER_w_ok(type, 1), "next: type writable");
    __CPROVER_assert(__CPROVER_w_ok(raw, sizeof *raw), "next: raw writable");
    __CPROVER_assert(__CPROVER_w_ok(raw_len, sizeof *raw_len), "next: raw_len writable");
    ch_tls_priv *t = h->t;
    int rc = hsr_fetch_record(h);
    if (rc != CH_OK) {
        return rc;
    }
    size_t off = nondet_size_t();
    size_t n = nondet_size_t();
    __CPROVER_assume(n >= 4 && n <= 4 + 0x4000);
    __CPROVER_assume(off <= t->cfg.buf_len && n <= t->cfg.buf_len - off);
    fill_buf_nondet(t->cfg.buf, t->cfg.buf_len);
    *type = nondet_u8();
    *raw = t->cfg.buf + off;
    *raw_len = n;
    t->pt_off = nondet_size_t();
    __CPROVER_assume(t->pt_off <= t->pt_len);
    return CH_OK;
}

// The check before a key change, to the contract handshake_record.h
// states. hsr_next_msg above leaves pt_off anywhere up to pt_len, so the
// driver meets both answers.
int hsr_check_record_end(handshake_state *h) {
    __CPROVER_assert(__CPROVER_w_ok(h, sizeof *h), "record end: state writable");
    if (h->t->pt_off != h->t->pt_len) {
        h->alert = ALERT_UNEXPECTED_MESSAGE;
        return CH_EPROTO;
    }
    return CH_OK;
}

int hsr_transcript_hash(handshake_state *h, size_t hash_len, uint8_t *out) {
    __CPROVER_assert(__CPROVER_w_ok(h, sizeof *h), "hash: state writable");
    __CPROVER_assert(hash_len == SHA256_LEN, "hash: the one hash this build holds");
    __CPROVER_assert(__CPROVER_w_ok(out, hash_len), "hash: out writable");
    fill_nondet(out, SHA256_LEN);
    return CH_OK;
}

// handshake_record.c's restart after a HelloRetryRequest, to its
// contract: the retry is readable at its length, the hash is the one
// this build holds, and the running transcript becomes some state the
// SHA-256 stub havocs. transcript384 proves the real function.
void hsr_restart_transcript(handshake_state *h, size_t hash_len, const uint8_t *retry, size_t n) {
    __CPROVER_assert(__CPROVER_w_ok(h, sizeof *h), "restart: state writable");
    __CPROVER_assert(hash_len == SHA256_LEN, "restart: the one hash this build holds");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(retry, n), "restart: retry readable");
    transcript_init(&h->t->transcript);
}

#include "handshake.c"

// One auth mode per formula. Driving both under a nondet branch put the
// two flights in one formula and CBMC ran out of memory on it after
// 399 s. The modes share no state — the config picks one before
// ch_handshake runs — so proving them apart proves the same disjunction
// in two pieces. handshake_psk and handshake_pin define the selector and
// include this file; it has no launch line of its own.
#if !defined(CH_PROOF_PSK) && !defined(CH_PROOF_PIN)
#error "define CH_PROOF_PSK or CH_PROOF_PIN"
#endif

int main(void) {
    static ch_tls_priv t;
    memset(&t, 0, sizeof t);
    uint8_t buf[96];
    uint8_t psk[32];
    uint8_t id[8];
    // Sized for the largest pin either build accepts (an RSA-3072
    // modulus); the ECDSA build reads only its first 64 bytes.
    uint8_t pin[384];
    uint8_t pin2[384];
    fill_nondet(psk, sizeof psk);
    fill_nondet(id, sizeof id);
    fill_nondet(pin, sizeof pin);
    fill_nondet(pin2, sizeof pin2);
    t.cfg.buf = buf;
    t.cfg.buf_len = sizeof buf;
#ifdef CH_PROOF_PSK
    {
        t.cfg.psk = psk;
        t.cfg.psk_id = id;
        size_t psk_len = nondet_size_t();
        size_t idlen = nondet_size_t();
        __CPROVER_assume(psk_len >= 1 && psk_len <= sizeof psk);
        __CPROVER_assume(idlen >= 1 && idlen <= sizeof id);
        t.cfg.psk_len = psk_len;
        t.cfg.psk_id_len = idlen;
        // A presented ticket or an external PSK: the session copy points
        // at the ticket, whose age_add the hello reads.
        static ch_saved_ticket ticket;
        ticket.ticket.age_add = nondet_u32();
        t.cfg.ticket = (nondet_u8() & 1) ? &ticket : NULL;
        t.cfg.ticket_age_ms = nondet_u64();
    }
#else
    {
        // Pinned-key mode: server_auth path. The length domain is what
        // ch_connect admits before ch_handshake ever runs.
        t.cfg.server_pubkey = pin;
        size_t pinlen = nondet_size_t();
#ifdef CH_PIN_ECDSA
        __CPROVER_assume(pinlen == 64);
#else
        __CPROVER_assume(pinlen >= 256 && pinlen <= sizeof pin && pinlen % 8 == 0);
        // ch_connect rejects an even pin before the handshake ever runs.
        __CPROVER_assume((pin[pinlen - 1] & 1) == 1);
#endif
        t.cfg.server_pubkey_len = pinlen;
        // Optional slot B (key rotation), in the same validated domain.
        if (nondet_u8() & 1) {
            t.cfg.server_pubkey2 = pin2;
            size_t pin2len = nondet_size_t();
#ifdef CH_PIN_ECDSA
            __CPROVER_assume(pin2len == 64);
#else
            __CPROVER_assume(pin2len >= 256 && pin2len <= sizeof pin2 && pin2len % 8 == 0);
            __CPROVER_assume((pin2[pin2len - 1] & 1) == 1);
#endif
            t.cfg.server_pubkey2_len = pin2len;
        }
    }
#endif

    int rc = ch_handshake(&t);
#ifdef CH_PROOF_PSK
    // This is the raw-rsa build, whose hello offers the ticket alone, so a
    // ServerHello that declines the PSK fails the handshake closed: a
    // session that connected is one the server resumed.
    __CPROVER_assert(rc != CH_OK || t.psk_selected == 1, "a connected PSK session resumed");
#else
    (void)rc;
    __CPROVER_assert(t.psk_selected == 0, "a pinned session reports no resumption");
#endif
    return 0;
}
