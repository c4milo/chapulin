// Proves: x509_client_read_key (x509_client.c), which gives a server the
// key of a client's leaf that a pin names (docs/decisions.md 257), is
// memory-safe and UB-free over any SubjectPublicKeyInfo of up to
// CH_PROOF_SPKI_LEN bytes and any answer of x509_der.h's two key readers,
// and holds x509_client.h's contract:
//   - it returns 1 exactly when a reader took the whole input, the P-256
//     reader first, and calls the RSA reader only when the P-256 one did
//     not;
//   - the key, its length and its algorithm are that reader's, and every
//     other byte of the leaf is 0.
//
// The two readers are stubs with the contract x509der and x509der_ecdsa
// prove: a key of one of the algorithm's lengths inside the bytes it
// read. buf.c is real. x509_client_read_leaf proves the first reader.
#include "harness.h"

#include <stdlib.h>
#include <string.h>

#include "buf.h"
#include "handshake_message.h"
#include "result.h"
#include "sha256.h"
#include "x509_client.h"
#include "x509_der.h"
#include "x509_pem.h"

int nondet_int(void);

// x509der's bound for a SubjectPublicKeyInfo: a 3,072-bit RSA one is 422
// bytes.
#define CH_PROOF_SPKI_LEN 448

// What one of x509_der.h's two key readers did: whether it took the whole
// input, and the key it gave.
typedef struct {
    size_t calls;
    int whole;
    const uint8_t *key;
    size_t key_len;
} spki_record;
static spki_record ecdsa_record;
static spki_record rsa_record;

// A key reader's contract as x509der proves it: 1 with a key of one of
// the algorithm's lengths, or 0 with outputs the caller may not read. It
// reads any count of the reader's bytes. The key it gives is an object of
// exactly its length, apart from the input: x509_client_read_key reads
// the key and no byte of the input, and a read of one byte past the key
// then fails a bounds check (docs/proofs.md).
static int spki_stub(rbuf *r, const uint8_t **key, size_t *key_len, size_t want_len,
                     spki_record *record) {
    __CPROVER_assert(__CPROVER_w_ok(key, sizeof *key) && __CPROVER_w_ok(key_len, sizeof *key_len),
                     "spki: outputs writable");
    record->calls++;
    record->whole = 0;
    size_t take = nondet_size_t();
    __CPROVER_assume(take <= rb_left(r));
    rb_skip(r, take);
    if (!nondet_int() || take < want_len) {
        *key = NULL;
        *key_len = nondet_size_t();
        if (nondet_int()) {
            r->err = 1;
        }
        return 0;
    }
    uint8_t *bytes = malloc(want_len);
    __CPROVER_assume(bytes != NULL);
    *key = bytes;
    *key_len = want_len;
    record->whole = rb_left(r) == 0;
    record->key = bytes;
    record->key_len = want_len;
    return 1;
}

int x509_read_spki_ecdsa(rbuf *r, const uint8_t **key, size_t *key_len) {
    return spki_stub(r, key, key_len, 64, &ecdsa_record);
}

int x509_read_spki_rsa(rbuf *r, const uint8_t **key, size_t *key_len) {
    size_t want_len = nondet_size_t();
    __CPROVER_assume(want_len >= 256 && want_len <= 384 && want_len % 8 == 0);
    return spki_stub(r, key, key_len, want_len, &rsa_record);
}

#include "x509_client.c"

static void prove_read_key(void) {
    // No byte of the input is read here: the two readers are stubs.
    static uint8_t spki[CH_PROOF_SPKI_LEN];
    size_t n = nondet_size_t();
    __CPROVER_assume(n <= sizeof spki);
    x509_client_leaf_info out;

    int rc = x509_client_read_key(spki, n, &out);

    __CPROVER_assert(rc == 0 || rc == 1, "key: 0 or 1");
    __CPROVER_assert(ecdsa_record.calls == 1, "key: the P-256 reader runs once");
    __CPROVER_assert(rsa_record.calls == (ecdsa_record.whole ? 0U : 1U),
                     "key: the RSA reader runs only when the P-256 one did not take the input");
    int took = ecdsa_record.whole || rsa_record.whole;
    __CPROVER_assert(rc == took, "key: 1 exactly when a reader took the whole input");
    if (!rc) {
        return;
    }
    const uint8_t *key = ecdsa_record.whole ? ecdsa_record.key : rsa_record.key;
    size_t key_len = ecdsa_record.whole ? ecdsa_record.key_len : rsa_record.key_len;
    __CPROVER_assert(out.algorithm ==
                         (ecdsa_record.whole ? X509_CLIENT_ECDSA_P256 : X509_CLIENT_RSA_PSS),
                     "key: the algorithm of the reader that took it");
    __CPROVER_assert(out.key_len == key_len, "key: that reader's length");
    __CPROVER_assert(out.ca_slot == 0 && out.epoch == 0 && out.epoch_ok == 0,
                     "key: the fields no client's chain has are 0");
    // One unconstrained index stands for every byte of the leaf's room.
    size_t i = nondet_size_t();
    __CPROVER_assume(i < sizeof out.key);
    __CPROVER_assert(out.key[i] == (i < key_len ? key[i] : 0),
                     "key: that reader's key, then zeros");
}

int main(void) {
    prove_read_key();
    return 0;
}
