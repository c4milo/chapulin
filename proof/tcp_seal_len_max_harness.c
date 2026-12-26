// Proves ch_seal_len_max (tcp_seal.c, tls_seal_len_max) memory safe and free of
// UB over an unconstrained session and any cap, and its answer the most
// plaintext whose records, and the KeyUpdate record ch_seal_in_place writes
// into side first when one is due, fit cap together, at any record limit
// and any cap of 11 bits (docs/decisions.md 253). It also proves the
// answer at most ch_writable_len's, so a seal of it passes that check.
// proof/tcp_seal_harness.c holds the session, the stubs and the statement
// of the KeyUpdate rule, records_left, which the check reads. Its main runs
// check_seal_len_max under CH_PROOF_SEAL_LEN_MAX, which this file sets, and this
// file defines the check after it.
// proof/tcp_seal_len_max_suite_harness.c proves the same under
// -DCH_SUITE_AES_GCM.
#define CH_PROOF_SEAL_LEN_MAX
#include "tcp_seal_harness.c"

// The data records one write key seals: REC_AES_GCM_RECORDS_MAX - 1 under
// an AES-GCM key, whose last sequence number the KeyUpdate takes (RFC 9846
// §5.5), and no limit under ChaCha20-Poly1305.
static size_t records_per_key_of(const ch_tls_priv *s) {
#ifdef CH_SUITE_AES_GCM
    if (suite_runs_aes_gcm(s->wr.suite)) {
        return REC_AES_GCM_RECORDS_MAX - 1;
    }
#endif
    (void)s;
    return SIZE_MAX;
}

// Whether a seal of m bytes at limit bytes a record writes no more records
// than one key seals, and whether those records and the KeyUpdate it writes
// first, when the key has fewer than their count left, fit cap_in together:
// tcp_nonblocking.h's n + ceil(n / limit) * REC_OVERHEAD, and
// CH_KEY_UPDATE_RECORD_LEN more for the KeyUpdate.
static int fits_with_key_update(size_t m, size_t limit, size_t cap_in, size_t left,
                                size_t per_key) {
    if (m == 0) {
        return 1;
    }
    size_t records = (m - 1) / limit + 1;
    size_t key_update = records > left ? CH_KEY_UPDATE_RECORD_LEN : 0;
    return records <= per_key && m + records * REC_OVERHEAD + key_update <= cap_in;
}

// ch_seal_len_max's answer is the most plaintext whose records and KeyUpdate
// fit cap together, at any record limit and any cap of
// CH_PROOF_WRITABLE_CAP_BITS bits, and it passes ch_writable_len's check,
// so a seal of it is never refused for its length.
static void check_seal_len_max(void) {
    size_t limit = t.peer_limit < CH_TX_PT ? t.peer_limit : CH_TX_PT;
    size_t any_cap = nondet_size_t() & (((size_t)1 << CH_PROOF_WRITABLE_CAP_BITS) - 1);
    size_t len_max = tls_seal_len_max(&t, any_cap);
    if (limit == 0) {
        __CPROVER_assert(len_max == 0, "seal_len_max: 0 at a limit of 0");
        return;
    }
    size_t left = records_left(&t);
    size_t per_key = records_per_key_of(&t);
    __CPROVER_assert(fits_with_key_update(len_max, limit, any_cap, left, per_key),
                     "seal_len_max: the answer's records and KeyUpdate fit cap");
    __CPROVER_assert(!fits_with_key_update(len_max + 1, limit, any_cap, left, per_key),
                     "seal_len_max: one byte more does not");
    __CPROVER_assert(len_max <= tls_writable_len(&t, any_cap),
                     "seal_len_max: a seal of the answer passes ch_writable_len's check");
}
