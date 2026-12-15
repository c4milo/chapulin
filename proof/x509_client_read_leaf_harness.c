// Proves: x509_client_read_leaf (x509_client.c), which a server calls for
// a client whose key a pin may name (docs/decisions.md 257), is
// memory-safe and UB-free over any list of up to CH_PROOF_LIST_LEN bytes
// and any answer of x509_pem_read_subject_key, and holds x509_client.h's
// contract:
//   - it returns CH_OK exactly for a list that RFC 9846 §4.5.1 frames
//     whole and whose first certificate the reader of outer fields took;
//   - the count of entries is the count that reference_entries gives, a
//     walk on indices that this file writes apart from the code;
//   - it hands the reader of outer fields the first entry's certificate,
//     once, and no certificate of a list it could not frame;
//   - the SubjectPublicKeyInfo is the one the reader of outer fields
//     gave, which is inside the leaf. Outside PROFILE=cnsa2 the hash it
//     returns is sha256_of's, over that SubjectPublicKeyInfo. Under the
//     profile it hashes nothing, since a pin there is the whole key;
//   - every refusal is CH_EPROTO: with the framing rule's alert for a
//     list that the rule refuses, and with ALERT_BAD_CERTIFICATE for a
//     leaf that does not read.
//
// The callees are stubs with the contracts their own harnesses prove:
// x509_pem_read_subject_key (x509_pem) and sha256_of. buf.c is real.
// x509_client_read_key proves the second reader.
//
// Not proved here: that a leaf's key is the key of its certificate's
// subject. The reader verifies nothing, and a server takes a key only
// when a pin holds its hash (srv_client_auth_device.h).
#include "harness.h"

#include <string.h>

#include "buf.h"
#include "handshake_message.h"
#include "result.h"
#include "sha256.h"
#include "x509_client.h"
#include "x509_der.h"
#include "x509_pem.h"

int nondet_int(void);

// Twenty bytes hold three entries of the least length, 6 bytes each, so
// the walk reads a list of one, two and three entries.
#ifndef CH_PROOF_LIST_LEN
#define CH_PROOF_LIST_LEN 20
#endif
// What the reader of outer fields saw and answered.
static size_t subject_key_calls;
static const uint8_t *subject_key_cert;
static size_t subject_key_cert_len;
static int subject_key_answer;
static const uint8_t *subject_key_spki;
static size_t subject_key_spki_len;

// x509_pem.h, as proof/x509_pem_harness.c proves it: 1 with a Name and a
// key of two bytes or more each inside the certificate, or 0 with outputs
// the caller may not read.
int x509_pem_read_subject_key(const uint8_t *cert, size_t cert_len, const uint8_t **name,
                              size_t *name_len, const uint8_t **spki, size_t *spki_len) {
    __CPROVER_assert(cert_len != 0 && __CPROVER_r_ok(cert, cert_len),
                     "subject_key: a certificate of 1 byte or more, readable");
    subject_key_calls++;
    subject_key_cert = cert;
    subject_key_cert_len = cert_len;
    subject_key_answer = 0;
    if (!nondet_int() || cert_len < 4) {
        *spki = NULL;
        *spki_len = nondet_size_t();
        return 0;
    }
    size_t name_at = nondet_size_t();
    size_t name_size = nondet_size_t();
    size_t spki_at = nondet_size_t();
    size_t spki_size = nondet_size_t();
    __CPROVER_assume(name_size >= 2 && spki_size >= 2 && name_at <= cert_len &&
                     name_size <= cert_len - name_at && spki_at >= name_at + name_size &&
                     spki_at <= cert_len && spki_size <= cert_len - spki_at);
    *name = cert + name_at;
    *name_len = name_size;
    *spki = cert + spki_at;
    *spki_len = spki_size;
    subject_key_spki = *spki;
    subject_key_spki_len = spki_size;
    subject_key_answer = 1;
    return 1;
}

// What sha256_of saw, and the digest it gave.
static size_t hash_calls;
static const uint8_t *hashed;
static size_t hashed_len;
static uint8_t digest[SHA256_LEN];

void sha256_of(const uint8_t *in, size_t n, uint8_t out[SHA256_LEN]) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(in, n), "sha256_of: input readable");
    __CPROVER_assert(__CPROVER_w_ok(out, SHA256_LEN), "sha256_of: output writable");
    hash_calls++;
    hashed = in;
    hashed_len = n;
    fill_nondet(digest, sizeof digest);
    memcpy(out, digest, sizeof digest);
}

#include "x509_client.c"

// RFC 9846 §4.5.1's framing of a client's list, on indices and apart from
// the code: a list is 1 entry or more, each a certificate of 1 byte or
// more behind a 3-byte length, then a 2-byte length of extensions, which
// is 0. Returns the count of entries, or 0 with the alert of the first
// entry that breaks the rule.
static size_t reference_entries(const uint8_t *list, size_t n, uint8_t *alert) {
    size_t at = 0;
    size_t entries = 0;
    while (at < n || entries == 0) {
        *alert = ALERT_BAD_CERTIFICATE;
        if (n - at < 3) {
            return 0;
        }
        size_t len = ((size_t)list[at] << 16) | ((size_t)list[at + 1] << 8) | list[at + 2];
        size_t rest = n - at - 3;
        if (len == 0 || len > rest || rest - len < 2) {
            return 0;
        }
        if (list[at + 3 + len] != 0 || list[at + 3 + len + 1] != 0) {
            *alert = ALERT_UNSUPPORTED_EXTENSION;
            return 0;
        }
        at += 3 + len + 2;
        entries++;
    }
    return entries;
}

static void prove_read_leaf(void) {
    static uint8_t list[CH_PROOF_LIST_LEN];
    fill_nondet(list, sizeof list);
    size_t n = nondet_size_t();
    __CPROVER_assume(n <= sizeof list);
    x509_client_leaf_read out;
    uint8_t alert = nondet_u8();

    int rc = x509_client_read_leaf(nondet_u32(), list, n, &out, &alert);

    uint8_t want_alert = 0;
    size_t want_entries = reference_entries(list, n, &want_alert);
    __CPROVER_assert(rc == CH_OK || rc == CH_EPROTO, "leaf: CH_OK or CH_EPROTO");
    if (want_entries == 0) {
        __CPROVER_assert(rc == CH_EPROTO && alert == want_alert,
                         "leaf: a list the framing rule refuses, with the rule's alert");
        __CPROVER_assert(subject_key_calls == 0, "leaf: no certificate of such a list is read");
        return;
    }
    size_t leaf_len = ((size_t)list[0] << 16) | ((size_t)list[1] << 8) | list[2];
    __CPROVER_assert(subject_key_calls == 1 && subject_key_cert == list + 3 &&
                         subject_key_cert_len == leaf_len,
                     "leaf: the first entry's certificate is read once");
    if (!subject_key_answer) {
        __CPROVER_assert(rc == CH_EPROTO && alert == ALERT_BAD_CERTIFICATE,
                         "leaf: a leaf that does not read as far as its key");
        return;
    }
    __CPROVER_assert(rc == CH_OK, "leaf: a framed list whose leaf reads");
    __CPROVER_assert(out.entries == want_entries, "leaf: the count of entries the list frames");
    __CPROVER_assert(out.spki == subject_key_spki && out.spki_len == subject_key_spki_len,
                     "leaf: the SubjectPublicKeyInfo the reader gave");
    __CPROVER_assert(out.spki >= list + 3 && out.spki_len <= leaf_len &&
                         out.spki + out.spki_len <= list + 3 + leaf_len,
                     "leaf: the SubjectPublicKeyInfo is inside the leaf");
#ifdef CH_PROFILE_CNSA2
    __CPROVER_assert(hash_calls == 0, "leaf: the profile hashes nothing");
#else
    __CPROVER_assert(hash_calls == 1 && hashed == out.spki && hashed_len == out.spki_len,
                     "leaf: one hash, over the SubjectPublicKeyInfo");
    for (size_t i = 0; i < SHA256_LEN; i++) {
        __CPROVER_assert(out.spki_sha256[i] == digest[i], "leaf: the hash is sha256_of's");
    }
#endif
}

int main(void) {
    prove_read_leaf();
    return 0;
}
