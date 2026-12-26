// ch_writable_len differential section: tls_write.c's ch_writable_len
// against spec/lean/Spec/TlsWrite.lean's writableLen. Lean proves that
// every sum and product in that model is below 2^w for a cap below 2^w, at
// every width w of 15 bits or more, and these rows compare the model with
// the C, so that the proof is about the code that ships.
//
// Each row sets one ch_tls's peer_limit and key_update_pending, and in a
// -DCH_SUITE_AES_GCM build its write key's suite and sequence number, which
// is all ch_writable_len reads (tls.h). It sends the spec the limit, the
// before and the records per key those fields give:
//
//   - the limit is peer_limit, or CH_TX_PT for a peer_limit above it
//     (record_plaintext_max);
//   - before is 0 while key_update_pending is set. Otherwise it is
//     SIZE_MAX for a ChaCha20-Poly1305 key and in a build without
//     -DCH_SUITE_AES_GCM (Spec.TlsWrite.writableLen_of_cap_le_before).
//     Under AES-GCM a row picks before and sets the sequence number to
//     REC_AES_GCM_RECORDS_MAX - 1 less before, or to that number and past
//     it when before is 0 (records_before_key_update);
//   - the records per key are REC_AES_GCM_RECORDS_MAX - 1 under AES-GCM and
//     SIZE_MAX otherwise (records_per_key).
//
// The limits are 0, 1, 63, a limit between, CH_TX_PT and the limits beside
// it, and DIFF_WRITABLE_RANDOM_LIMITS drawn at random. Each is compared at
// the caps where the first three records end and where a last record
// carries its first byte, the same caps below SIZE_MAX and after the last
// whole record SIZE_MAX holds, and DIFF_WRITABLE_RANDOM_CAPS drawn at
// random. Under AES-GCM `before` is one of 0, 1, 2, 2^24 - 2, 2^24 - 1 and
// DIFF_WRITABLE_RANDOM_COUNTS drawn at random, each compared at the caps
// where the records pass `before`, where the KeyUpdate record after them
// ends, and where the records after it pass REC_AES_GCM_RECORDS_MAX - 1.
//
// bin/diff runs at the default CH_TX_PT of 512. The Makefile's diff-webpki
// builds bin/diff_webpki_aes at CH_TX_PT=16384 under -DCH_SUITE_AES_GCM, so
// there the limits run up to 2^14. Each build compares its limits again
// with key_update_pending set, so fill_across_key_update runs in both.
//
// The in-place answer of a TRANSPORT=tcp-nonblocking build,
// writable_len_in_place (tls_write_rules.h), runs in every build against
// writableLenInPlace, at the limits and records per key
// diff_writable_in_place names (docs/decisions.md 248). ch_seal_len_max's
// rule, seal_len_max_in_place, runs against sealLenMaxInPlace the same way, at
// the records before a KeyUpdate diff_seal_len_max names (docs/decisions.md 253).
//
// Included by test/diff_test.c after diff_driver.h (single translation
// unit). spec/lean/Main.lean serves the ops:
//   writable_len <cap> <limit> <before> <per_key>
//   writable_len_in_place <cap> <limit> <per_key>
//   seal_len_max_in_place <cap> <limit> <per_key> <before>
// with every number in decimal, and answers in decimal.
#ifndef CH_DIFF_WRITABLE_LEN_H
#define CH_DIFF_WRITABLE_LEN_H

#include "record.h"
#include "session_convert.h"
#include "suite.h"
#include "tls.h"
#include "tls_write_rules.h"

// Limits drawn at random from 1 to CH_TX_PT, counts drawn at random below
// REC_AES_GCM_RECORDS_MAX, and caps drawn at random for each limit and before.
#define DIFF_WRITABLE_RANDOM_LIMITS 8
#define DIFF_WRITABLE_RANDOM_COUNTS 4
#define DIFF_WRITABLE_RANDOM_CAPS 16

static long diff_writable_rows;

// The session every row asks about.
static ch_tls_priv diff_writable_session;

// The records per key the session's write key seals (records_per_key).
static size_t diff_writable_per_key(void) {
#ifdef CH_SUITE_AES_GCM
    if (suite_runs_aes_gcm(diff_writable_session.wr.suite)) {
        return REC_AES_GCM_RECORDS_MAX - 1;
    }
#endif
    return SIZE_MAX;
}

// Compares ch_writable_len's answer for cap with the spec's, at the limit,
// before and records per key the session's fields give. Returns the answer.
static size_t diff_writable_row(size_t cap, size_t limit, size_t before) {
    size_t answer = ch_writable_len(tls_public(&diff_writable_session), cap);
    char cmd[128];
    (void)snprintf(cmd, sizeof cmd, "writable_len %zu %zu %zu %zu", cap, limit, before,
                   diff_writable_per_key());
    char want[32];
    (void)snprintf(want, sizeof want, "%zu", answer);
    diff_writable_rows++;
    expect(cmd, want);
    return answer;
}

// A cap cut to a random number of its low bits, so every magnitude up to
// SIZE_MAX comes up.
static size_t diff_writable_random_cap(void) {
    return (size_t)(rng_next() >> rng_below(64));
}

// The caps one limit is compared at, where a record is limit +
// REC_OVERHEAD bytes: after 0 to 3 whole records, SIZE_MAX, and the last
// whole record SIZE_MAX holds, each plus 0, 1, REC_OVERHEAD - 1,
// REC_OVERHEAD, REC_OVERHEAD + 1 and a record less one byte (from SIZE_MAX,
// minus those); and DIFF_WRITABLE_RANDOM_CAPS drawn at random.
static void diff_writable_caps(size_t limit, size_t before) {
    size_t record = limit + REC_OVERHEAD;
    const size_t offsets[] = {0, 1, REC_OVERHEAD - 1, REC_OVERHEAD, REC_OVERHEAD + 1, record - 1};
    size_t last_whole = SIZE_MAX / record * record;
    for (size_t i = 0; i < sizeof offsets / sizeof offsets[0]; i++) {
        for (size_t whole = 0; whole <= 3; whole++) {
            (void)diff_writable_row(whole * record + offsets[i], limit, before);
        }
        (void)diff_writable_row(SIZE_MAX - offsets[i], limit, before);
        if (offsets[i] <= SIZE_MAX - last_whole) {
            (void)diff_writable_row(last_whole + offsets[i], limit, before);
        }
    }
    for (int i = 0; i < DIFF_WRITABLE_RANDOM_CAPS; i++) {
        (void)diff_writable_row(diff_writable_random_cap(), limit, before);
    }
}

// Sets peer_limit and compares its caps, at the limit record_plaintext_max
// answers for it.
static void diff_writable_peer_limit(uint16_t peer_limit, size_t before) {
    diff_writable_session.peer_limit = peer_limit;
    diff_writable_caps(peer_limit < CH_TX_PT ? peer_limit : CH_TX_PT, before);
}

// The limits where before is SIZE_MAX, and where before is 0 with
// key_update_pending set: 0, which no connected session holds; 1; 63, what
// RFC 8449's least record_size_limit leaves; 200; CH_TX_PT and one below
// it; one above it and UINT16_MAX, which leave CH_TX_PT; and
// DIFF_WRITABLE_RANDOM_LIMITS drawn from 1 to CH_TX_PT.
static void diff_writable_limits(void) {
    const uint16_t peer_limits[] = {
        0, 1, 63, 200, CH_TX_PT - 1, CH_TX_PT, CH_TX_PT + 1, UINT16_MAX,
    };
    for (uint8_t pending = 0; pending <= 1; pending++) {
        size_t before = pending ? 0 : SIZE_MAX;
        diff_writable_session.key_update_pending = pending;
        for (size_t i = 0; i < sizeof peer_limits / sizeof peer_limits[0]; i++) {
            diff_writable_peer_limit(peer_limits[i], before);
        }
        for (int i = 0; i < DIFF_WRITABLE_RANDOM_LIMITS; i++) {
            diff_writable_peer_limit((uint16_t)(1 + rng_below(CH_TX_PT)), before);
        }
    }
    diff_writable_session.key_update_pending = 0;
}

// The in-place answer, writable_len_in_place (tls_write_rules.h), which a
// TRANSPORT=tcp-nonblocking build's ch_writable_len returns, against the
// spec's writableLenInPlace. It is a function of the cap, the limit and the
// records per key alone, so this build compares it as it ships.
static long diff_in_place_rows;

static void diff_in_place_row(size_t cap, size_t limit, size_t per_key) {
    size_t answer = writable_len_in_place(cap, limit, per_key);
    char cmd[128];
    (void)snprintf(cmd, sizeof cmd, "writable_len_in_place %zu %zu %zu", cap, limit, per_key);
    char want[32];
    (void)snprintf(want, sizeof want, "%zu", answer);
    diff_in_place_rows++;
    expect(cmd, want);
}

// The caps for one limit and one count of records per key: after 0 to 3
// whole records, after per_key whole records where those fit a size_t,
// SIZE_MAX, each plus 0, 1, REC_OVERHEAD, REC_OVERHEAD + 1 and a record
// less one byte, and DIFF_WRITABLE_RANDOM_CAPS drawn at random.
static void diff_in_place_caps(size_t limit, size_t per_key) {
    size_t record = limit + REC_OVERHEAD;
    const size_t offsets[] = {0, 1, REC_OVERHEAD, REC_OVERHEAD + 1, record - 1};
    int key_fits = per_key <= (SIZE_MAX - record) / record;
    for (size_t i = 0; i < sizeof offsets / sizeof offsets[0]; i++) {
        for (size_t whole = 0; whole <= 3; whole++) {
            diff_in_place_row(whole * record + offsets[i], limit, per_key);
        }
        if (key_fits) {
            diff_in_place_row(per_key * record + offsets[i], limit, per_key);
        }
        diff_in_place_row(SIZE_MAX - offsets[i], limit, per_key);
    }
    for (int i = 0; i < DIFF_WRITABLE_RANDOM_CAPS; i++) {
        diff_in_place_row(diff_writable_random_cap(), limit, per_key);
    }
}

// The limits 0, 1, 63, 200, CH_TX_PT and one drawn at random, each at the
// records per key a ChaCha20-Poly1305 key and an AES-GCM key give, and at
// 1, 2 and one drawn at random, where the cut runs at small caps.
static void diff_writable_in_place(void) {
    const size_t limits[] = {0, 1, 63, 200, CH_TX_PT, 1 + rng_below(CH_TX_PT)};
    const size_t per_keys[] = {SIZE_MAX, REC_AES_GCM_RECORDS_MAX - 1, 1, 2, 1 + rng_below(64)};
    for (size_t i = 0; i < sizeof limits / sizeof limits[0]; i++) {
        for (size_t k = 0; k < sizeof per_keys / sizeof per_keys[0]; k++) {
            diff_in_place_caps(limits[i], per_keys[k]);
        }
    }
    (void)printf("diff: writable_len_in_place: %ld rows, C == spec\n", diff_in_place_rows);
}

// ch_seal_len_max's rule, seal_len_max_in_place (tls_write_rules.h), against the
// spec's sealLenMaxInPlace. It is a function of the cap, the limit, the
// records per key and the records before a KeyUpdate alone, so this build
// compares it as it ships (docs/decisions.md 253).
static long diff_seal_len_max_rows;

static void diff_seal_len_max_row(size_t cap, size_t limit, size_t per_key, size_t before) {
    size_t answer = seal_len_max_in_place(cap, limit, per_key, before);
    char cmd[160];
    (void)snprintf(cmd, sizeof cmd, "seal_len_max_in_place %zu %zu %zu %zu", cap, limit, per_key,
                   before);
    char want[32];
    (void)snprintf(want, sizeof want, "%zu", answer);
    diff_seal_len_max_rows++;
    expect(cmd, want);
}

// The caps for one limit, count of records per key and records before a
// KeyUpdate: after 0 to 3 whole records, after `before` records and after
// one more, where those fit a size_t, each alone and with the KeyUpdate
// record after them, each plus 0, 1, REC_OVERHEAD, REC_OVERHEAD + 1 and a
// record less one byte; SIZE_MAX less those; and DIFF_WRITABLE_RANDOM_CAPS
// drawn at random.
static void diff_seal_len_max_caps(size_t limit, size_t per_key, size_t before) {
    size_t record = limit + REC_OVERHEAD;
    const size_t offsets[] = {0, 1, REC_OVERHEAD, REC_OVERHEAD + 1, record - 1};
    size_t counts[] = {0, 1, 2, 3, before, before + 1};
    size_t count_max = (SIZE_MAX - CH_KEY_UPDATE_RECORD_LEN - record) / record;
    for (size_t c = 0; c < sizeof counts / sizeof counts[0]; c++) {
        // before + 1 wraps to 0 when before is SIZE_MAX, which the first count covers.
        if (counts[c] > count_max) {
            continue;
        }
        for (size_t i = 0; i < sizeof offsets / sizeof offsets[0]; i++) {
            size_t records = counts[c] * record + offsets[i];
            diff_seal_len_max_row(records, limit, per_key, before);
            diff_seal_len_max_row(records + CH_KEY_UPDATE_RECORD_LEN, limit, per_key, before);
        }
    }
    for (size_t i = 0; i < sizeof offsets / sizeof offsets[0]; i++) {
        diff_seal_len_max_row(SIZE_MAX - offsets[i], limit, per_key, before);
    }
    for (int i = 0; i < DIFF_WRITABLE_RANDOM_CAPS; i++) {
        diff_seal_len_max_row(diff_writable_random_cap(), limit, per_key, before);
    }
}

// The limits and records per key of diff_writable_in_place, each at the
// counts a session gives: 0, while an answer is pending; 1 and 2, the last data
// records of an AES-GCM key; per_key less one and per_key, a key's first;
// and one drawn at random below per_key. records_before_key_update answers
// none above per_key.
static void diff_seal_len_max(void) {
    const size_t limits[] = {0, 1, 63, 200, CH_TX_PT, 1 + rng_below(CH_TX_PT)};
    const size_t per_keys[] = {SIZE_MAX, REC_AES_GCM_RECORDS_MAX - 1, 1, 2, 1 + rng_below(64)};
    for (size_t i = 0; i < sizeof limits / sizeof limits[0]; i++) {
        for (size_t k = 0; k < sizeof per_keys / sizeof per_keys[0]; k++) {
            size_t per_key = per_keys[k];
            const size_t befores[] = {0, 1, 2, per_key - 1, per_key, rng_below(per_key)};
            for (size_t b = 0; b < sizeof befores / sizeof befores[0]; b++) {
                if (befores[b] <= per_key) {
                    diff_seal_len_max_caps(limits[i], per_key, befores[b]);
                }
            }
        }
    }
    (void)printf("diff: seal_len_max_in_place: %ld rows, C == spec\n", diff_seal_len_max_rows);
}

#ifdef CH_SUITE_AES_GCM

static long diff_writable_aes_rows;
static long diff_writable_key_update_rows;

// Compares cap under the session's AES-GCM key, and counts the row when
// the KeyUpdate record changed the answer: the answer for the same cap
// under a ChaCha20-Poly1305 key, which counts no KeyUpdate, is another.
static void diff_writable_aes_row(size_t cap, size_t limit, size_t before) {
    size_t answer = diff_writable_row(cap, limit, before);
    uint16_t suite = diff_writable_session.wr.suite;
    diff_writable_session.wr.suite = SUITE_CHACHA20_POLY1305_SHA256;
    size_t chacha_answer = ch_writable_len(tls_public(&diff_writable_session), cap);
    diff_writable_session.wr.suite = suite;
    diff_writable_aes_rows++;
    diff_writable_key_update_rows += answer != chacha_answer;
}

// The caps one limit and before are compared at, where a record is limit +
// REC_OVERHEAD bytes: after `before` whole records, after those and the
// KeyUpdate record, and after those and REC_AES_GCM_RECORDS_MAX - 1 whole
// records under the next key, each plus 0, 1, REC_OVERHEAD,
// REC_OVERHEAD + 1, a record, and a record and REC_OVERHEAD + 1; SIZE_MAX;
// and DIFF_WRITABLE_RANDOM_CAPS drawn at random.
static void diff_writable_aes_caps(size_t limit, size_t before) {
    size_t record = limit + REC_OVERHEAD;
    size_t before_len = before * record;
    size_t key_update = before_len + CH_KEY_UPDATE_RECORD_LEN;
    size_t next_key_records = key_update + (size_t)(REC_AES_GCM_RECORDS_MAX - 1) * record;
    const size_t offsets[] = {
        0, 1, REC_OVERHEAD, REC_OVERHEAD + 1, record, record + REC_OVERHEAD + 1,
    };
    for (size_t i = 0; i < sizeof offsets / sizeof offsets[0]; i++) {
        diff_writable_aes_row(before_len + offsets[i], limit, before);
        diff_writable_aes_row(key_update + offsets[i], limit, before);
        diff_writable_aes_row(next_key_records + offsets[i], limit, before);
    }
    diff_writable_aes_row(SIZE_MAX, limit, before);
    for (int i = 0; i < DIFF_WRITABLE_RANDOM_CAPS; i++) {
        diff_writable_aes_row(diff_writable_random_cap(), limit, before);
    }
}

// Sets the write key's sequence number and compares, under AES-128-GCM and
// AES-256-GCM in turn, the limits 1, 63, 512 and CH_TX_PT and one drawn at
// random, at the count that sequence number leaves.
static void diff_writable_aes_seq(uint64_t seq, size_t before) {
    const uint16_t peer_limits[] = {1, 63, 512, CH_TX_PT, (uint16_t)(1 + rng_below(CH_TX_PT))};
    diff_writable_session.wr.seq = seq;
    for (size_t i = 0; i < sizeof peer_limits / sizeof peer_limits[0]; i++) {
        diff_writable_session.wr.suite =
            i % 2 == 0 ? SUITE_AES_128_GCM_SHA256 : SUITE_AES_256_GCM_SHA384;
        diff_writable_session.peer_limit = peer_limits[i];
        diff_writable_aes_caps(peer_limits[i], before);
    }
}

// The counts: 0, at the sequence number of the key's KeyUpdate record, one
// past it and at UINT64_MAX, and with key_update_pending set at the key's
// first sequence number and two before its last; 1 and 2, the last data
// records; 2^24 - 2 and 2^24 - 1, the key's first; and
// DIFF_WRITABLE_RANDOM_COUNTS drawn at random.
static void diff_writable_aes(void) {
    const uint64_t last = REC_AES_GCM_RECORDS_MAX - 1;
    diff_writable_aes_seq(last, 0);
    diff_writable_aes_seq(last + 1, 0);
    diff_writable_aes_seq(UINT64_MAX, 0);
    diff_writable_session.key_update_pending = 1;
    diff_writable_aes_seq(0, 0);
    diff_writable_aes_seq(last - 2, 0);
    diff_writable_session.key_update_pending = 0;
    const size_t befores[] = {1, 2, REC_AES_GCM_RECORDS_MAX - 2, REC_AES_GCM_RECORDS_MAX - 1};
    for (size_t i = 0; i < sizeof befores / sizeof befores[0]; i++) {
        diff_writable_aes_seq(last - befores[i], befores[i]);
    }
    for (int i = 0; i < DIFF_WRITABLE_RANDOM_COUNTS; i++) {
        size_t before = rng_below(REC_AES_GCM_RECORDS_MAX);
        diff_writable_aes_seq(last - before, before);
    }
}

static void diff_writable_len(void) {
    // A ChaCha20-Poly1305 key at the sequence number where an AES-GCM key
    // sends its KeyUpdate: it counts none.
    diff_writable_session.wr.suite = SUITE_CHACHA20_POLY1305_SHA256;
    diff_writable_session.wr.seq = REC_AES_GCM_RECORDS_MAX - 1;
    diff_writable_limits();
    diff_writable_aes();
    diff_writable_in_place();
    diff_seal_len_max();
    (void)printf("diff: writable_len: %ld rows, %ld under an AES-GCM key, where the KeyUpdate "
                 "record changed %ld answers, C == spec\n",
                 diff_writable_rows, diff_writable_aes_rows, diff_writable_key_update_rows);
}

#else

static void diff_writable_len(void) {
    diff_writable_limits();
    diff_writable_in_place();
    diff_seal_len_max();
    (void)printf("diff: writable_len: %ld rows, C == spec; the AES-GCM rows run under "
                 "-DCH_SUITE_AES_GCM only\n",
                 diff_writable_rows);
}

#endif

#endif
