// Proves: under TRUST=webpki and TRANSPORT=quic-nonblocking,
// quic_config_ok is memory-safe and UB-free over any configuration, and
// its CH_OK keeps the contract quic.h and webpki_cfg.h state. quic_config.c
// and webpki_cfg.c are real, as separate translation units on the launch
// line, because each holds its own static alpn_ok. So one formula covers
// the rules ch_quic_init applies and the webpki_cfg_ok rules ch_connect
// applies over TCP, which the QUIC object now calls for SPKI pins
// (docs/decisions.md 64).
//
// The properties, over unconstrained inputs: every pointer field NULL or
// set, and every count and length any size_t. A set pointer holds its
// length, which cfg.h makes the caller's requirement, except where a
// count is capped. spki_pin_count and alpn_count are unconstrained beside
// arrays that hold CH_SPKI_PIN_MAX and CH_ALPN_MAX entries. So the
// formula shows the rules read no entry past the cap before they refuse
// the count. No cap bounds anchor_count (docs/decisions.md 131). So a set
// anchors pointer holds its count, up to PROOF_ANCHORS entries, the
// array this formula gives it. Memory safety and absence of
// UB, which the automatic checks discharge. And the verdict: CH_OK or
// CH_EINVAL, and CH_OK only for a configuration that holds 0 to
// CH_SPKI_PIN_MAX pins with a list exactly when it holds a count; either
// pins alone, with no anchor, no clock needed and a hostname unset or of
// the checked shape, or 1 anchor or more with a hostname and a clock
// whose answer, the session's instant, is not 0;
// no pin slot; PSK fields webpki_resumption_ok
// took; with resumption set, a ticket age no older than the ticket's
// lifetime, and no older than CH_TICKET_LIFETIME_MAX seconds whatever the
// lifetime, where a lifetime of 0 is none given (handshake_post.h), and a
// ticket version that is the original version (RFC 9369 section 5); 1 to
// CH_ALPN_MAX protocols; transport parameters of 1 to
// CH_TRANSPORT_PARAMS_MAX bytes; on_level_ready; the buffer floor; and
// no epoch callback. The age, the lifetime and the ticket's version take
// any value their types hold. Under SUITE=aesgcm, quic_config_webpki_suite adds the client's
// suite list: no list and no count, or 1 to SUITE_HELD_COUNT suites the
// build holds, none repeated, with no entry read past that cap. That
// build is a host object (-DCH_CPU_RUNTIME), which adds ch_cfg.cpu, any
// 32-bit value: CH_OK only for a value with CH_CPU_PROBED and no bit
// cpu_cfg.h leaves undefined, and without CH_CPU_CONSTANT_TIME_AES only
// for a list that names no AES-GCM suite (docs/decisions.md 81 and 89).
//
// Four callees are contract stubs, each proven by its own harness.
// webpki_hostname_ok asserts it may read the name and answers 1 only for
// 1 to CH_HOSTNAME_MAX bytes (webpki_name). webpki_resumption_ok asserts
// the rules webpki_ticket.h requires before it runs, the hostname, anchor
// and pin rules, which is what makes webpki_cfg_ok's order a property
// here, and answers 1 only for the PSK shapes webpki_ticket.h states
// (webpki_ticket). In the host object the stub also asserts the cpu
// rule. webpki_resumption_ok hashes on the path ch_cfg.cpu names
// (docs/decisions.md 132), so quic_config_ok must check the value first,
// and that order is a property too. ct_memeq asserts it may read both
// names and answers 0 or 1 (ct). The real ct_memeq, compared byte by
// byte across every pair of eight 32-byte names, took the formula from
// 2 s and 72 MB to 141 s and 2.7 GB and reached no further code.
// hca_config_ok, the rule of the client's own certificate slots
// (docs/decisions.md 257), asserts it may read the configuration and
// answers 0 or 1 (hca).
#include "harness.h"

#include <string.h>

#include "handshake_message.h"
#include "quic_config.h"
#include "quic_version.h"
#include "webpki.h"
#include "webpki_ticket.h"
#ifdef CH_CPU_RUNTIME
#include "cpu.h"
#endif

// The bytes behind each anchor's name, spki and certificate. Only their
// pointers and lengths are read here, so four bytes are enough.
#define ANCHOR_FIELD_MAX 4
// The entries the formula's anchors array holds. The rule reads each
// entry up to the count, the same read for every entry, so twelve stand
// for any count a caller's array holds.
#define PROOF_ANCHORS 12

static ch_tls_priv t;
static ch_cfg cfg;
static uint8_t hostname[CH_HOSTNAME_MAX + 1];
static uint8_t names[PROOF_ANCHORS][ANCHOR_FIELD_MAX];
static uint8_t spkis[PROOF_ANCHORS][ANCHOR_FIELD_MAX];
static uint8_t certificates[PROOF_ANCHORS][ANCHOR_FIELD_MAX];
static ch_trust_anchor anchors[PROOF_ANCHORS];
static uint8_t pins[CH_SPKI_PIN_MAX][SHA256_LEN];
static uint8_t alpn_names[CH_ALPN_MAX][CH_ALPN_NAME_MAX];
static ch_alpn_protocol alpn[CH_ALPN_MAX];
static uint8_t params[CH_TRANSPORT_PARAMS_MAX];
static uint8_t rxbuf[4];
static uint8_t pin_slot[4];
static uint8_t psk[4];
// The kept ticket a configuration may present, every field nondet.
static ch_saved_ticket ticket;

// Whether webpki_resumption_ok answered, and what.
static int resumption_called;
static int resumption_verdict;

uint64_t nondet_u64(void);
uint16_t nondet_u16(void);

int webpki_hostname_ok(const uint8_t *host, size_t host_len) {
    __CPROVER_assert(__CPROVER_r_ok(host, host_len), "hostname_ok: the name is readable");
    int ok = nondet_u8() & 1;
    __CPROVER_assume(!ok || (host_len >= 1 && host_len <= CH_HOSTNAME_MAX));
    return ok;
}

int hca_config_ok(const ch_cfg *c) {
    __CPROVER_assert(__CPROVER_r_ok(c, sizeof *c), "hca_config_ok: the configuration is readable");
    return nondet_u8() & 1;
}

int webpki_resumption_ok(const ch_cfg *c) {
#ifdef CH_CPU_RUNTIME
    __CPROVER_assert(cpu_value_ok(c->cpu), "resumption_ok: the cpu rule holds");
#endif
    __CPROVER_assert((c->spki_pins == NULL) == (c->spki_pin_count == 0) &&
                         c->spki_pin_count <= CH_SPKI_PIN_MAX,
                     "resumption_ok: the pin rule holds");
    __CPROVER_assert(c->spki_pin_count == 0 ||
                         __CPROVER_r_ok(c->spki_pins, c->spki_pin_count * SHA256_LEN),
                     "resumption_ok: the pins are readable");
    __CPROVER_assert(c->hostname_len <= CH_HOSTNAME_MAX &&
                         (c->hostname_len == 0 || __CPROVER_r_ok(c->hostname, c->hostname_len)),
                     "resumption_ok: the hostname rule holds");
    int counted = c->anchor_count == 0 ||
                  (c->anchor_count <= PROOF_ANCHORS &&
                   __CPROVER_r_ok(c->anchors, c->anchor_count * sizeof c->anchors[0]));
    __CPROVER_assert(counted, "resumption_ok: the anchor count holds");
    __CPROVER_assume(counted);
    for (size_t i = 0; i < c->anchor_count; i++) {
        const ch_trust_anchor *a = &c->anchors[i];
        __CPROVER_assert(a->name != NULL && a->name_len > 0 && a->spki != NULL && a->spki_len > 0,
                         "resumption_ok: every anchor has a name and a key");
        __CPROVER_assert((a->certificate == NULL) == (a->certificate_len == 0),
                         "resumption_ok: every anchor's certificate is NULL with a length of 0, "
                         "or set with one");
    }
    resumption_called = 1;
    resumption_verdict = nondet_u8() & 1;
    int unset = c->psk == NULL && c->psk_len == 0 && c->psk_id == NULL && c->psk_id_len == 0 &&
                c->ticket == NULL;
    int presented = c->ticket != NULL && c->psk != NULL && c->psk_id != NULL;
    __CPROVER_assume(!resumption_verdict || unset || presented);
    return resumption_verdict;
}

// ct_memeq's contract (ct.h): it reads n bytes of each operand and
// answers whether they are equal. The ct harness proves the body.
uint32_t ct_memeq(const uint8_t *a, const uint8_t *b, size_t n) {
    __CPROVER_assert(__CPROVER_r_ok(a, n) && __CPROVER_r_ok(b, n), "ct_memeq: operands readable");
    return nondet_u8() & 1;
}

static void level_ready(void *io, uint8_t level, uint8_t direction) {
    (void)io;
    (void)level;
    (void)direction;
}

static int epoch_load(void *io, uint32_t *value) {
    (void)io;
    (void)value;
    return 0;
}

static int epoch_store(void *io, uint32_t value) {
    (void)io;
    (void)value;
    return 0;
}

// A pointer that is NULL or p, chosen freshly.
static const uint8_t *maybe(const uint8_t *p) {
    return (nondet_u8() & 1) ? p : NULL;
}

// A length for a field whose pointer is set: at most cap bytes. With the
// pointer NULL, any length at all.
static size_t field_len(const uint8_t *p, size_t cap) {
    size_t n = nondet_size_t();
    __CPROVER_assume(p == NULL || n <= cap);
    return n;
}

static void havoc_anchors(void) {
    for (size_t i = 0; i < PROOF_ANCHORS; i++) {
        const uint8_t *name = maybe(names[i]);
        const uint8_t *spki = maybe(spkis[i]);
        const uint8_t *certificate = maybe(certificates[i]);
        anchors[i] = (ch_trust_anchor){name,
                                       field_len(name, ANCHOR_FIELD_MAX),
                                       spki,
                                       field_len(spki, ANCHOR_FIELD_MAX),
                                       certificate,
                                       field_len(certificate, ANCHOR_FIELD_MAX),
                                       0};
    }
    cfg.anchors = (nondet_u8() & 1) ? anchors : NULL;
    cfg.anchor_count = nondet_size_t();
    // A set pointer holds its count, as a caller's array does.
    __CPROVER_assume(cfg.anchors == NULL || cfg.anchor_count <= PROOF_ANCHORS);
}

static void havoc_alpn(void) {
    for (size_t i = 0; i < CH_ALPN_MAX; i++) {
        fill_nondet(alpn_names[i], CH_ALPN_NAME_MAX);
        const uint8_t *name = maybe(alpn_names[i]);
        alpn[i] = (ch_alpn_protocol){name, field_len(name, CH_ALPN_NAME_MAX)};
    }
    cfg.alpn_protocols = (nondet_u8() & 1) ? alpn : NULL;
    cfg.alpn_count = nondet_size_t();
}

// The caller's clock, which answers any instant.
static uint64_t harness_clock(void *clock_io) {
    (void)clock_io;
    return nondet_u64();
}

static void havoc_trust(void) {
    cfg.hostname = maybe(hostname);
    cfg.hostname_len = field_len(cfg.hostname, sizeof hostname);
    cfg.now_seconds = (nondet_u8() & 1) ? harness_clock : NULL;
    havoc_anchors();
    cfg.spki_pins = maybe((const uint8_t *)pins);
    cfg.spki_pin_count = nondet_size_t();
    cfg.server_pubkey = maybe(pin_slot);
    cfg.server_pubkey_len = field_len(cfg.server_pubkey, sizeof pin_slot);
    cfg.server_pubkey2 = maybe(pin_slot);
    cfg.server_pubkey2_len = field_len(cfg.server_pubkey2, sizeof pin_slot);
    cfg.psk = maybe(psk);
    cfg.psk_len = field_len(cfg.psk, sizeof psk);
    cfg.psk_id = maybe(psk);
    cfg.psk_id_len = field_len(cfg.psk_id, sizeof psk);
    ticket.ticket.psk_len = nondet_size_t();
    ticket.ticket.identity_len = nondet_size_t();
    ticket.ticket.lifetime_s = nondet_u32();
    ticket.ticket.quic_version = nondet_u32();
    cfg.ticket = (nondet_u8() & 1) ? &ticket : NULL;
    cfg.ticket_age_ms = nondet_u64();
    cfg.epoch_load = (nondet_u8() & 1) ? epoch_load : NULL;
    cfg.epoch_store = (nondet_u8() & 1) ? epoch_store : NULL;
    cfg.require_pq = (int)nondet_u32();
}

static void havoc_transport(void) {
    havoc_alpn();
    cfg.transport_params = maybe(params);
    cfg.transport_params_len = field_len(cfg.transport_params, sizeof params);
    cfg.on_level_ready = (nondet_u8() & 1) ? level_ready : NULL;
    cfg.buf = (nondet_u8() & 1) ? rxbuf : NULL;
    cfg.buf_len = nondet_size_t();
    cfg.quic_original_version = nondet_u32();
}

// The trust half of the contract, as webpki_cfg.h states it.
static int trust_holds(void) {
    int pins_ok = (cfg.spki_pins == NULL) == (cfg.spki_pin_count == 0) &&
                  cfg.spki_pin_count <= CH_SPKI_PIN_MAX;
    int hostname_set =
        cfg.hostname != NULL && cfg.hostname_len >= 1 && cfg.hostname_len <= CH_HOSTNAME_MAX;
    int pins_alone = cfg.spki_pin_count > 0 && cfg.anchors == NULL && cfg.anchor_count == 0 &&
                     ((cfg.hostname == NULL && cfg.hostname_len == 0) || hostname_set);
    int anchored = cfg.anchors != NULL && cfg.anchor_count >= 1 && hostname_set &&
                   cfg.now_seconds != NULL && t.now_seconds != 0;
    int slots_unset = cfg.server_pubkey == NULL && cfg.server_pubkey_len == 0 &&
                      cfg.server_pubkey2 == NULL && cfg.server_pubkey2_len == 0;
    return pins_ok && (pins_alone || anchored) && slots_unset && resumption_called &&
           resumption_verdict == 1;
}

// The ticket age half, as handshake_post.h states it, written out here in
// seconds and milliseconds rather than read from the predicate. A
// lifetime of 0 is refused at every age.
static int ticket_age_holds(void) {
    if (cfg.ticket == NULL) {
        return 1;
    }
    uint64_t cap_ms = (uint64_t)CH_TICKET_LIFETIME_MAX * 1000U;
    uint64_t lifetime_ms = (uint64_t)ticket.ticket.lifetime_s * 1000U;
    return ticket.ticket.lifetime_s != 0 && cfg.ticket_age_ms <= cap_ms &&
           cfg.ticket_age_ms <= lifetime_ms;
}

// The ticket version half, as cfg.h states it: a presented ticket's QUIC
// version is the original version.
static int ticket_version_holds(void) {
    return cfg.ticket == NULL || ticket.ticket.quic_version == cfg.quic_original_version;
}

// The kept ticket's shape, as handshake_post.h's hspost_present_ticket
// states it: a PSK of a hash length this build holds, and no external PSK
// beside it in the caller's configuration. The session copy then holds
// the ticket's PSK and identity.
static int ticket_shape_holds(void) {
    if (cfg.ticket == NULL) {
        return 1;
    }
    size_t psk_len = ticket.ticket.psk_len;
    return (psk_len == SHA256_LEN || psk_len == HKDF_HASH_MAX) && cfg.psk == NULL &&
           cfg.psk_len == 0 && cfg.psk_id == NULL && cfg.psk_id_len == 0 &&
           t.cfg.psk == ticket.ticket.psk && t.cfg.psk_len == psk_len &&
           t.cfg.psk_id == ticket.identity && t.cfg.psk_id_len == ticket.ticket.identity_len;
}

// The transport half, as quic.h states it. The original version is held
// to quic_version_derived, the one rule that says which versions this
// build derives keys for.
static int transport_holds(void) {
    return cfg.alpn_protocols != NULL && cfg.alpn_count >= 1 && cfg.alpn_count <= CH_ALPN_MAX &&
           cfg.transport_params != NULL && cfg.transport_params_len >= 1 &&
           cfg.transport_params_len <= CH_TRANSPORT_PARAMS_MAX && cfg.on_level_ready != NULL &&
           cfg.buf != NULL && cfg.buf_len >= CH_MIN_RXBUF && cfg.epoch_load == NULL &&
           cfg.epoch_store == NULL && quic_version_derived(cfg.quic_original_version);
}

#ifdef CH_CLIENT_AES_SUITES
// quic_config_webpki_suite: the client's suite list, any code points in an
// array that holds SUITE_HELD_COUNT of them, beside a count of any size, so
// the formula shows the rule reads no entry past the cap before it refuses
// the count.
static uint16_t suites[SUITE_HELD_COUNT];

static void havoc_suites(void) {
    for (size_t i = 0; i < SUITE_HELD_COUNT; i++) {
        suites[i] = nondet_u16();
    }
    cfg.cipher_suites = (nondet_u8() & 1) ? suites : NULL;
    cfg.cipher_suite_count = nondet_size_t();
}

// The suite half, as webpki_cfg.h states it, with the three code points
// written out here: no list and no count, or 1 to SUITE_HELD_COUNT suites
// the build holds, none repeating another.
static int suites_hold(void) {
    if (cfg.cipher_suites == NULL) {
        return cfg.cipher_suite_count == 0;
    }
    if (cfg.cipher_suite_count < 1 || cfg.cipher_suite_count > SUITE_HELD_COUNT) {
        return 0;
    }
    for (size_t i = 0; i < cfg.cipher_suite_count; i++) {
        uint16_t s = cfg.cipher_suites[i];
        if (s != SUITE_CHACHA20_POLY1305_SHA256 && s != SUITE_AES_128_GCM_SHA256 &&
            s != SUITE_AES_256_GCM_SHA384) {
            return 0;
        }
        for (size_t j = 0; j < i; j++) {
            if (cfg.cipher_suites[j] == s) {
                return 0;
            }
        }
    }
    return 1;
}
#endif

#ifdef CH_CPU_RUNTIME
// The host object's half, as cpu.h and suite.h state it: CH_CPU_PROBED,
// no bit outside the architecture's defined set, and without the AES bit
// no AES-GCM suite in the caller's list. The loop stops at the list's own
// size whatever the count says.
static int cpu_holds(void) {
    if ((cfg.cpu & CH_CPU_PROBED) == 0 || (cfg.cpu & ~(uint32_t)CH_CPU_DEFINED) != 0) {
        return 0;
    }
    if ((cfg.cpu & CH_CPU_CONSTANT_TIME_AES) != 0) {
        return 1;
    }
    for (size_t i = 0;
         cfg.cipher_suites != NULL && i < cfg.cipher_suite_count && i < SUITE_HELD_COUNT; i++) {
        if (cfg.cipher_suites[i] != SUITE_CHACHA20_POLY1305_SHA256) {
            return 0;
        }
    }
    return 1;
}
#endif

int main(void) {
    memset(&t, 0, sizeof t);
    memset(&cfg, 0, sizeof cfg);
    fill_nondet(hostname, sizeof hostname);
    havoc_trust();
    havoc_transport();
#ifdef CH_CLIENT_AES_SUITES
    havoc_suites();
#endif
#ifdef CH_CPU_RUNTIME
    cfg.cpu = nondet_u32();
#endif
    t.cfg = cfg;
    int rc = quic_config_ok(&t);
    __CPROVER_assert(rc == CH_OK || rc == CH_EINVAL, "the verdict is CH_OK or CH_EINVAL");
    if (rc == CH_OK) {
        __CPROVER_assert(trust_holds(), "CH_OK keeps the webpki trust rules");
        __CPROVER_assert(transport_holds(), "CH_OK keeps the QUIC transport rules");
        __CPROVER_assert(ticket_age_holds(), "CH_OK keeps the ticket age rule");
        __CPROVER_assert(ticket_version_holds(), "CH_OK keeps the ticket version rule");
        __CPROVER_assert(ticket_shape_holds(), "CH_OK keeps the kept ticket rule");
#ifdef CH_CLIENT_AES_SUITES
        __CPROVER_assert(suites_hold(), "CH_OK keeps the client suite rule");
#endif
#ifdef CH_CPU_RUNTIME
        __CPROVER_assert(cpu_holds(), "CH_OK keeps the ch_cfg.cpu rule");
#endif
    }
    return 0;
}
