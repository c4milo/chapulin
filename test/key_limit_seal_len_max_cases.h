// ch_seal_len_max at an AES-GCM write key's ceiling, in a
// TRANSPORT=tcp-nonblocking SUITE=aesgcm object (tcp_nonblocking.h,
// docs/decisions.md 253, INV-80). test/webpki_loop_suites.h includes it
// after test/key_limit_cases.h, whose pair, pipes and data it reads.
//
// Under TLS_AES_128_GCM_SHA256 and TLS_AES_256_GCM_SHA384, at the least
// limit a peer's record_size_limit leaves, 63 bytes: at the ceiling and one
// and two records before it, with no answer pending and with one pending, for
// every cap up to three records, a KeyUpdate record and one byte, the
// records and the KeyUpdate record of a seal of what ch_seal_len_max returns
// fit cap together, and a seal of one byte more does not. The rows after it
// are the boundary one data record before the ceiling: one record fits
// alone, and a second costs the KeyUpdate record as well, which
// ch_writable_len does not count.
#ifndef CH_TEST_KEY_LIMIT_SEAL_LEN_MAX_CASES_H
#define CH_TEST_KEY_LIMIT_SEAL_LEN_MAX_CASES_H

#ifdef CH_TRANSPORT_TCP_NONBLOCKING

// The bytes one ch_seal_in_place of n bytes writes from the writer as it
// stands: its records and the KeyUpdate record it writes into side. The
// writer is put back afterwards, so each call starts from the same
// sequence number.
static size_t key_limit_len_taken(const key_limit_pair *pair, size_t n) {
    static ch_tls_priv saved;
    static uint8_t records[sizeof key_limit_data + (size_t)8 * REC_OVERHEAD];
    uint8_t side[CH_KEY_UPDATE_RECORD_LEN];
    saved = *pair->writer;
    memcpy(records + REC_HDR, key_limit_data, n);
    ch_seal_result result = {0};
    CHECK(ch_seal_in_place(tls_public(pair->writer), records, sizeof records, n, side, sizeof side,
                           &result) == CH_OK);
    *pair->writer = saved;
    return result.records_len + result.side_len;
}

// Every cap at each sequence number near the ceiling, with no answer pending
// and with one pending.
static void key_limit_seal_len_max_caps(const key_limit_pair *pair) {
    const ch_tls *t = tls_public(pair->writer);
    const size_t cap_max = (size_t)3 * (63 + REC_OVERHEAD) + CH_KEY_UPDATE_RECORD_LEN + 1;
    for (uint8_t pending = 0; pending <= 1; pending++) {
        pair->writer->key_update_pending = pending;
        for (uint64_t back = 1; back <= 3; back++) {
            key_limit_seed(pair, REC_AES_GCM_RECORDS_MAX - back);
            for (size_t cap = 0; cap <= cap_max; cap++) {
                size_t n = ch_seal_len_max(t, cap);
                CHECK(n <= ch_writable_len(t, cap));
                CHECK(n == 0 || key_limit_len_taken(pair, n) <= cap);
                CHECK(key_limit_len_taken(pair, n + 1) > cap);
            }
        }
    }
    pair->writer->key_update_pending = 0;
}

static void check_key_limit_seal_len_max(void) {
    static const uint16_t suites[2] = {SUITE_AES_128_GCM_SHA256, SUITE_AES_256_GCM_SHA384};
    for (size_t i = 0; i < 2; i++) {
        key_limit_pair pair;
        CHECK(key_limit_open_pair(suites[i], 0, &pair));
        pair.writer->peer_limit = 63;
        key_limit_seal_len_max_caps(&pair);
        // One data record before the ceiling: a second record goes out under
        // the next key, after a KeyUpdate record.
        const ch_tls *t = tls_public(pair.writer);
        const size_t record = 63 + REC_OVERHEAD;
        const size_t second = CH_KEY_UPDATE_RECORD_LEN + REC_OVERHEAD + 1;
        key_limit_seed(&pair, REC_AES_GCM_RECORDS_MAX - 2);
        CHECK(ch_seal_len_max(t, record) == 63);
        CHECK(ch_seal_len_max(t, record + second - 1) == 63);
        CHECK(ch_seal_len_max(t, record + second) == 64);
        CHECK(ch_writable_len(t, record + REC_OVERHEAD + 1) == 64);
        CHECK(ch_seal_len_max(t, record + REC_OVERHEAD + 1) == 63);
    }
}

#endif // CH_TRANSPORT_TCP_NONBLOCKING
#endif
