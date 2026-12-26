// Proves: the trust of a raw or ca ticket (ticket.h) in a host object of
// both roles, the one host object whose client holds that code. The two
// callers of hspost_trust_hash (handshake_post.c) run: hspost_trust_holds,
// which checks a ticket's trust, and ticket_trust, which writes the trust
// of a ticket that the session receives. Over any configuration whose two
// pin slots and external PSK are each unset or any bytes, any ch_cfg.cpu
// value, any ticket and any pin_slot:
//
// - each hash reads the label "chapulin ticket trust", the kind and the
//   slot's bytes, in that order, and writes 32 writable bytes;
// - each update and each final runs on the path that the configuration's
//   ch_cfg.cpu names, through sha256.h's entries (docs/decisions.md 334);
// - hspost_trust_holds runs one hash for each slot that is set, in order,
//   with the kind of the slot, and none for an unset one;
// - its answer is 1 exactly when the digest of a set slot equals the
//   ticket's trust_hash, and 0 otherwise;
// - ticket_trust copies a resumed ticket's trust_hash with no hash, else
//   writes the digest of the external PSK, else of the pin that pin_slot
//   names.
//
// What is real and what is a stub. handshake_post.c is real, and this file
// includes it to call ticket_trust. ct.c's ct_memeq, the wipe stub's
// contract and sha256.h's entries are real too. The calls under the
// entries, on each path, are stubs that record each call and its path and
// answer any digest, as in sha256_path_stubs.h. The other calls of
// handshake_post.c have no body here, and neither caller reaches one.
//
// Bounds. Each slot holds up to SLOT_MAX bytes. The calls loop over 32
// bytes in ct_memeq and the stubs, and over 112 in the wipe of a state.
#include "harness.h"

#include <string.h>

#include "handshake_post.c"
#include "session.h"
#include "sha256.h"

#ifndef CH_CPU_RUNTIME
#error "hspost_trust_host proves a host object; its launch line must pass -DCH_CPU_RUNTIME"
#endif
#ifndef HSPOST_TICKET_TRUST
#error "hspost_trust_host needs a client of a raw or ca build: -DCH_ROLE_SERVER -DCH_ROLE_BOTH"
#endif

#define SLOT_MAX 4
#define SLOTS 3

static uint32_t want_cpu;
static size_t updates;
static size_t finals;
// What each hash read: the kind, and the third update's bytes and length.
static uint8_t hashed_kind[SLOTS];
static const uint8_t *hashed[SLOTS];
static size_t hashed_len[SLOTS];
static uint8_t digests[SLOTS][SHA256_LEN];

void sha256_init(sha256 *s) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "sha256: state writable");
}

// One update or final on one path: on_instructions is 1 for sha256_hw.c's
// call and 0 for sha256.c's. The path must be the one that sha256.h's entry
// picks for the configuration's ch_cfg.cpu.
static void took_path(int on_instructions) {
    __CPROVER_assert(on_instructions == sha256_on_instructions(want_cpu),
                     "sha256: the path the configuration's ch_cfg.cpu names");
}

static void updated(sha256 *s, const uint8_t *in, size_t n, int on_instructions) {
    took_path(on_instructions);
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "sha256: state writable");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(in, n), "sha256: input readable");
    size_t step = updates % 3;
    __CPROVER_assert(updates / 3 == finals, "sha256: three updates before each final");
    if (step == 0) {
        __CPROVER_assert(n == 21 && memcmp(in, "chapulin ticket trust", 21) == 0,
                         "sha256: the label first");
    } else if (step == 1) {
        __CPROVER_assert(n == 1 && (in[0] == HSPOST_TRUST_PIN || in[0] == HSPOST_TRUST_PSK),
                         "sha256: the kind second");
        if (finals < SLOTS) {
            hashed_kind[finals] = in[0];
        }
    } else if (finals < SLOTS) {
        hashed[finals] = in;
        hashed_len[finals] = n;
    }
    updates++;
}

static void ended(sha256 *s, uint8_t out[SHA256_LEN], int on_instructions) {
    took_path(on_instructions);
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "sha256: state writable");
    __CPROVER_assert(__CPROVER_w_ok(out, SHA256_LEN), "sha256: digest writable");
    __CPROVER_assert(updates == 3 * (finals + 1), "sha256: the final after three updates");
    __CPROVER_assert(finals < SLOTS, "sha256: one hash for each slot at most");
    fill_nondet(digests[finals], SHA256_LEN);
    memcpy(out, digests[finals], SHA256_LEN);
    finals++;
}

void sha256_update(sha256 *s, const uint8_t *in, size_t n) {
    updated(s, in, n, 0);
}

void sha256_update_hw(sha256 *s, const uint8_t *in, size_t n) {
    updated(s, in, n, 1);
}

void sha256_final(sha256 *s, uint8_t out[SHA256_LEN]) {
    ended(s, out, 0);
}

void sha256_final_hw(sha256 *s, uint8_t out[SHA256_LEN]) {
    ended(s, out, 1);
}

// One slot of the configuration: unset, or up to SLOT_MAX bytes of space.
static const uint8_t *any_slot(uint8_t buffer[SLOT_MAX], size_t *len) {
    fill_nondet(buffer, SLOT_MAX);
    *len = nondet_size_t();
    __CPROVER_assume(*len <= SLOT_MAX);
    return (nondet_u8() & 1) ? buffer : NULL;
}

// hspost_trust_holds over cfg and any ticket.
static void check_holds(const ch_cfg *cfg) {
    ch_ticket ticket;
    __CPROVER_havoc_object(&ticket);

    int held = hspost_trust_holds(cfg, &ticket);

    const uint8_t *slot[SLOTS] = {cfg->server_pubkey, cfg->server_pubkey2, cfg->psk};
    const size_t slot_len[SLOTS] = {cfg->server_pubkey_len, cfg->server_pubkey2_len, cfg->psk_len};
    const uint8_t kind[SLOTS] = {HSPOST_TRUST_PIN, HSPOST_TRUST_PIN, HSPOST_TRUST_PSK};
    size_t set = 0;
    int match = 0;
    for (size_t i = 0; i < SLOTS; i++) {
        if (slot[i] == NULL) {
            continue;
        }
        __CPROVER_assert(set < finals && hashed[set] == slot[i] && hashed_len[set] == slot_len[i] &&
                             hashed_kind[set] == kind[i],
                         "holds: each set slot hashed in order, its own bytes and kind");
        match |= memcmp(digests[set], ticket.trust_hash, SHA256_LEN) == 0;
        set++;
    }
    __CPROVER_assert(finals == set && updates == 3 * set, "holds: one hash for each set slot");
    __CPROVER_assert(held == match, "holds: 1 exactly when a set slot's digest is the ticket's");
}

// ticket_trust over a session of cfg. A session that did not resume and
// holds no external PSK authenticated with the pin that pin_slot names, so
// that slot is set.
static void check_ticket_trust(const ch_cfg *cfg) {
    static ch_tls_priv t;
    static ch_saved_ticket saved;
    __CPROVER_havoc_object(&saved);
    t.cfg = *cfg;
    t.cfg.ticket = (nondet_u8() & 1) ? &saved : NULL;
    t.pin_slot = nondet_u8();
    __CPROVER_assume(t.pin_slot == 1 || t.pin_slot == 2);
    const uint8_t *pin = t.pin_slot == 2 ? cfg->server_pubkey2 : cfg->server_pubkey;
    size_t pin_len = t.pin_slot == 2 ? cfg->server_pubkey2_len : cfg->server_pubkey_len;
    __CPROVER_assume(t.cfg.ticket != NULL || cfg->psk != NULL || pin != NULL);
    uint8_t out[SHA256_LEN];

    ticket_trust(&t, out);

    if (t.cfg.ticket != NULL) {
        __CPROVER_assert(finals == 0 && updates == 0, "trust: a resumed ticket runs no hash");
        __CPROVER_assert(memcmp(out, saved.ticket.trust_hash, SHA256_LEN) == 0,
                         "trust: a resumed ticket's trust_hash passes on");
        return;
    }
    const uint8_t *bytes = cfg->psk != NULL ? cfg->psk : pin;
    size_t len = cfg->psk != NULL ? cfg->psk_len : pin_len;
    uint8_t kind = cfg->psk != NULL ? HSPOST_TRUST_PSK : HSPOST_TRUST_PIN;
    __CPROVER_assert(finals == 1 && updates == 3, "trust: one hash");
    __CPROVER_assert(hashed[0] == bytes && hashed_len[0] == len && hashed_kind[0] == kind,
                     "trust: the external PSK, else the pin that pin_slot names");
    __CPROVER_assert(memcmp(out, digests[0], SHA256_LEN) == 0, "trust: the digest");
}

int main(void) {
    static uint8_t buffers[SLOTS][SLOT_MAX];
    ch_cfg cfg;
    __CPROVER_havoc_object(&cfg);
    cfg.server_pubkey = any_slot(buffers[0], &cfg.server_pubkey_len);
    cfg.server_pubkey2 = any_slot(buffers[1], &cfg.server_pubkey2_len);
    cfg.psk = any_slot(buffers[2], &cfg.psk_len);
    want_cpu = cfg.cpu;
    if (nondet_u8() & 1) {
        check_holds(&cfg);
    } else {
        check_ticket_trust(&cfg);
    }
    return 0;
}
