// Proves: peer_chain_keep, peer_chain_certificate and ch_peer_certificate
// (peer_chain.c), the copy of a verified path to the caller's buffer, its
// reader and the session's report (docs/decisions.md 259), are memory
// safe and free of UB over any list of up to LIST_MAX bytes, any
// path_entries, any buffer of up to BUFFER_MAX bytes, any index and any
// session. And that they hold peer_chain.h's and session_report.h's
// contracts:
//
//   - peer_chain_keep returns CH_OK, CH_ECAP or CH_EPROTO. A refusal
//     leaves the buffer's count at 0 where the buffer has a byte, and CH_OK
//     leaves it at path_entries, which is then 1 or more.
//   - After CH_OK the reader gives each of the first two certificates as
//     the list's entry holds it, byte for byte, and refuses the index
//     path_entries.
//   - Over a buffer of any bytes, the reader returns CH_OK or CH_EINVAL. A
//     refusal writes nothing, and on CH_OK the certificate is 1 byte or
//     more and lies inside the buffer behind the count.
//   - ch_peer_certificate answers CH_OK only for a session that is
//     connected, gave a buffer, selected no PSK and read an X.509 chain, and
//     then gives what the reader gives. Every other session, and a NULL
//     out pointer, gets CH_EINVAL with nothing written.
//
// peer_chain.c, buf.c and ct.c are real. The list is short so the framing
// loops stay small: 30 bytes hold five entries of one certificate byte
// each. bin/webpki_chain_test holds the copy on whole chains and the pair
// at a buffer's exact length, and bin/webpki_loop_tcp_nonblocking holds the
// report after whole handshakes.
#define CH_TRUST_WEBPKI 1

#include "harness.h"

#include <string.h>

#include "peer_chain.c"

#define LIST_MAX 30
#define BUFFER_MAX 34

// The list's entry at index, read apart from peer_chain.c: the
// certificate behind its 3-byte length, then the extensions behind their
// 2-byte length (RFC 9846 §4.5.1). 0 where the list holds no such entry.
static int list_entry(const uint8_t *list, size_t list_len, size_t index, const uint8_t **der,
                      size_t *der_len) {
    size_t off = 0;
    for (size_t i = 0;; i++) {
        if (list_len - off < 3) {
            return 0;
        }
        size_t len = ((size_t)list[off] << 16) | ((size_t)list[off + 1] << 8) | list[off + 2];
        off += 3;
        if (len > list_len - off || list_len - off - len < 2) {
            return 0;
        }
        const uint8_t *bytes = list + off;
        off += len;
        size_t extensions_len = ((size_t)list[off] << 8) | list[off + 1];
        off += 2;
        if (extensions_len > list_len - off) {
            return 0;
        }
        off += extensions_len;
        if (i == index) {
            *der = bytes;
            *der_len = len;
            return 1;
        }
    }
}

// The reader gives the list's entry at index, byte for byte.
static void kept_is_listed(const uint8_t *list, size_t list_len, const uint8_t *buffer,
                           size_t buffer_cap, size_t index) {
    const uint8_t *der = NULL;
    size_t der_len = 0;
    const uint8_t *want = NULL;
    size_t want_len = 0;
    int listed = list_entry(list, list_len, index, &want, &want_len);
    __CPROVER_assert(listed, "keep: a kept certificate has its entry in the list");
    int got = peer_chain_certificate(buffer, buffer_cap, index, &der, &der_len);
    __CPROVER_assert(got == CH_OK && der_len == want_len, "keep: the certificate is reported");
    if (listed && got == CH_OK && der_len == want_len) {
        __CPROVER_assert(memcmp(der, want, want_len) == 0, "keep: its bytes are the list's");
    }
}

static void prove_keep(void) {
    static uint8_t list[LIST_MAX];
    static uint8_t buffer[BUFFER_MAX];
    fill_nondet(list, sizeof list);
    fill_nondet(buffer, sizeof buffer);
    size_t list_len = nondet_size_t();
    size_t buffer_cap = nondet_size_t();
    __CPROVER_assume(list_len <= sizeof list && buffer_cap <= sizeof buffer);
    uint8_t path_entries = nondet_u8();

    int rc = peer_chain_keep(list, list_len, path_entries, buffer, buffer_cap);
    __CPROVER_assert(rc == CH_OK || rc == CH_ECAP || rc == CH_EPROTO, "keep: the three results");
    if (rc != CH_OK) {
        __CPROVER_assert(buffer_cap == 0 || buffer[0] == 0,
                         "keep: a refusal leaves no certificate");
        return;
    }
    __CPROVER_assert(path_entries >= 1 && buffer[0] == path_entries,
                     "keep: the count is the path's");
    const uint8_t *der = NULL;
    size_t der_len = 0;
    __CPROVER_assert(peer_chain_certificate(buffer, buffer_cap, path_entries, &der, &der_len) ==
                         CH_EINVAL,
                     "keep: no certificate past the path");
    kept_is_listed(list, list_len, buffer, buffer_cap, 0);
    if (path_entries >= 2) {
        kept_is_listed(list, list_len, buffer, buffer_cap, 1);
    }
}

static void prove_reader(void) {
    static uint8_t buffer[BUFFER_MAX];
    fill_nondet(buffer, sizeof buffer);
    size_t buffer_cap = nondet_size_t();
    __CPROVER_assume(buffer_cap <= sizeof buffer);
    size_t index = nondet_size_t();
    const uint8_t *der = NULL;
    size_t der_len = 0;
    int rc = peer_chain_certificate(buffer, buffer_cap, index, &der, &der_len);
    __CPROVER_assert(rc == CH_OK || rc == CH_EINVAL, "reader: the two results");
    if (rc != CH_OK) {
        __CPROVER_assert(der == NULL && der_len == 0, "reader: a refusal writes nothing");
        return;
    }
    __CPROVER_assert(index < buffer[0], "reader: an index under the buffer's count");
    __CPROVER_assert(der_len >= 1 && der > buffer && der + der_len <= buffer + buffer_cap,
                     "reader: the certificate lies in the buffer");
}

static void prove_report(void) {
    static uint8_t buffer[BUFFER_MAX];
    static ch_tls_priv t;
    fill_nondet(buffer, sizeof buffer);
    size_t buffer_cap = nondet_size_t();
    __CPROVER_assume(buffer_cap <= sizeof buffer);
    int with_buffer = nondet_u8() != 0;
    t.cfg.peer_chain = with_buffer ? buffer : NULL;
    t.cfg.peer_chain_cap = with_buffer ? buffer_cap : 0;
    t.state = nondet_u8();
    t.psk_selected = nondet_u8();
    t.server_cert_type = nondet_u8();
    size_t index = nondet_size_t();
    const uint8_t *der = NULL;
    size_t der_len = 0;
    int with_der = nondet_u8() != 0;
    int with_len = nondet_u8() != 0;

    int rc = ch_peer_certificate(tls_public(&t), index, with_der ? &der : NULL,
                                 with_len ? &der_len : NULL);
    __CPROVER_assert(rc == CH_OK || rc == CH_EINVAL, "report: the two results");
    if (rc != CH_OK) {
        __CPROVER_assert(der == NULL && der_len == 0, "report: a refusal writes nothing");
        return;
    }
    __CPROVER_assert(with_der && with_len, "report: both out pointers");
    __CPROVER_assert(with_buffer && t.state == CH_ST_CONNECTED,
                     "report: a connected session's buffer");
    __CPROVER_assert(t.psk_selected == 0 && t.server_cert_type == CH_CERT_TYPE_X509,
                     "report: a session that read a chain");
    __CPROVER_assert(der_len >= 1 && der > buffer && der + der_len <= buffer + buffer_cap,
                     "report: the certificate lies in the buffer");
}

#ifdef CH_PROOF_KEEP_NONE
// peer_chain_keep_none, the call of a server whose client sent no
// certificate (docs/decisions.md 257), over any buffer. The launch line
// peer_chain_keep_none runs this part alone, in a build with a server
// role, which is where the call exists.
static void prove_keep_none(void) {
    static uint8_t buffer[BUFFER_MAX];
    fill_nondet(buffer, sizeof buffer);
    size_t buffer_cap = nondet_size_t();
    __CPROVER_assume(buffer_cap <= sizeof buffer);
    size_t other = nondet_size_t();
    __CPROVER_assume(other >= 1 && other < sizeof buffer);
    uint8_t was = buffer[other];

    peer_chain_keep_none(buffer, buffer_cap);

    __CPROVER_assert(buffer[other] == was, "keep none: it writes the count and no other byte");
    size_t index = nondet_size_t();
    const uint8_t *der = NULL;
    size_t der_len = 0;
    __CPROVER_assert(peer_chain_certificate(buffer, buffer_cap, index, &der, &der_len) == CH_EINVAL,
                     "keep none: the buffer then reports no certificate");
}

int main(void) {
    prove_keep_none();
    return 0;
}
#else
int main(void) {
    uint8_t which = nondet_u8();
    if (which == 0) {
        prove_keep();
    } else if (which == 1) {
        prove_reader();
    } else {
        prove_report();
    }
    return 0;
}
#endif // CH_PROOF_KEEP_NONE
