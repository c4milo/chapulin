// The two readers of a client's leaf whose key a pin may name
// (src/x509_client.h): x509_client_read_leaf, which frames a client's
// list and gives the SubjectPublicKeyInfo of its leaf with its SHA-256,
// and x509_client_read_key, which reads that key. They verify nothing, so
// each takes certificates that the verifier refuses.
//
// The pins come from OpenSSL (test/gen_x509_client_vectors.py), so the
// hash each case expects is not the reader's own.
//
// Included by test/x509_client_test.c alone, after its vectors, its list
// and its CHECK macro.
#ifndef CH_TEST_X509_CLIENT_READ_TESTS_H
#define CH_TEST_X509_CLIENT_READ_TESTS_H

static x509_client_leaf_read leaf_read;
static x509_client_leaf_info leaf_key;

// Reads the list with the alert at a value the reader never writes.
static int read_list(void) {
    alert = ALERT_DECODE_ERROR;
    memset(&leaf_read, 0xa5, sizeof leaf_read);
    return x509_client_read_leaf(0, list, list_len, &leaf_read, &alert);
}

static int read_one(const uint8_t *cert, size_t n) {
    list_len = 0;
    list_add(cert, n);
    return read_list();
}

static int pin_is(const uint8_t *pin) {
    return memcmp(leaf_read.spki_sha256, pin, SHA256_LEN) == 0;
}

// The key of the SubjectPublicKeyInfo that the last read gave.
static int read_key(void) {
    memset(&leaf_key, 0xa5, sizeof leaf_key);
    return x509_client_read_key(leaf_read.spki, leaf_read.spki_len, &leaf_key);
}

// A leaf alone, a leaf with its issuer, and three entries: the reader
// counts each entry and hashes the leaf's key.
static void test_read_leaf(const vectors *v, const uint8_t *pin) {
    CHECK(read_one(v->leaf, v->leaf_len) == CH_OK);
    CHECK(leaf_read.entries == 1 && pin_is(pin));
    CHECK(alert == ALERT_BAD_CERTIFICATE); // read_entry's seed for the entry it took
    CHECK(leaf_read.spki >= list && leaf_read.spki + leaf_read.spki_len <= list + list_len);
    CHECK(read_key() == 1);
    CHECK(leaf_key.algorithm == v->algorithm);
    CHECK(leaf_key.key_len == v->leaf_key_len &&
          memcmp(leaf_key.key, v->leaf_key, v->leaf_key_len) == 0);
    CHECK(leaf_key.ca_slot == 0 && leaf_key.epoch == 0 && leaf_key.epoch_ok == 0);

    list_len = 0;
    list_add(v->leaf_via_int, v->leaf_via_int_len);
    list_add(v->intermediate, v->intermediate_len);
    CHECK(read_list() == CH_OK);
    CHECK(leaf_read.entries == 2 && pin_is(pin));
    list_add(v->leaf, v->leaf_len);
    CHECK(read_list() == CH_OK);
    CHECK(leaf_read.entries == 3 && pin_is(pin));
}

// Certificates that the verifier refuses and the reader takes: a leaf
// with a server's purpose, and one past the verifier's entry cap.
static void test_read_verifies_nothing(const vectors *v, const uint8_t *pin) {
    CHECK(run_leaf(v, v->leaf_server, v->leaf_server_len) == CH_EPROTO);
    CHECK(read_list() == CH_OK && pin_is(pin));
    CHECK(run_leaf(v, v->leaf_over, v->leaf_over_len) == CH_EPROTO);
    CHECK(read_list() == CH_OK && pin_is(pin));
}

// The framing of a list (RFC 9846 §4.5.1).
static void test_read_framing(const vectors *v) {
    // No entry.
    list_len = 0;
    CHECK(read_list() == CH_EPROTO && alert == ALERT_BAD_CERTIFICATE);
    // An entry that names one byte more than the list holds, and the same
    // list one byte short.
    CHECK(read_one(v->leaf, v->leaf_len) == CH_OK);
    list_len--;
    CHECK(read_list() == CH_EPROTO && alert == ALERT_BAD_CERTIFICATE);
    list_len -= 2;
    CHECK(read_list() == CH_EPROTO && alert == ALERT_BAD_CERTIFICATE);
    // One byte after the last entry begins an entry the list does not hold.
    CHECK(read_one(v->leaf, v->leaf_len) == CH_OK);
    list[list_len++] = 0;
    CHECK(read_list() == CH_EPROTO && alert == ALERT_BAD_CERTIFICATE);
    // A certificate of no byte, in the first entry and in the second.
    static const uint8_t empty_entry[5] = {0, 0, 0, 0, 0};
    memcpy(list, empty_entry, sizeof empty_entry);
    list_len = sizeof empty_entry;
    CHECK(read_list() == CH_EPROTO && alert == ALERT_BAD_CERTIFICATE);
    CHECK(read_one(v->leaf, v->leaf_len) == CH_OK);
    memcpy(list + list_len, empty_entry, sizeof empty_entry);
    list_len += sizeof empty_entry;
    CHECK(read_list() == CH_EPROTO && alert == ALERT_BAD_CERTIFICATE);
}

// An entry with extensions, in the first entry and in the second.
static void test_read_entry_extensions(const vectors *v) {
    CHECK(read_one(v->leaf, v->leaf_len) == CH_OK);
    list[list_len - 1] = 1; // an extensions vector of one byte
    list[list_len++] = 0;
    CHECK(read_list() == CH_EPROTO && alert == ALERT_UNSUPPORTED_EXTENSION);

    list_len = 0;
    list_add(v->leaf_via_int, v->leaf_via_int_len);
    list_add(v->intermediate, v->intermediate_len);
    list[list_len - 1] = 1;
    list[list_len++] = 0;
    CHECK(read_list() == CH_EPROTO && alert == ALERT_UNSUPPORTED_EXTENSION);
}

// A first entry that is no certificate, and a certificate cut short of
// its last byte, which its outer SEQUENCE no longer fills.
static void test_read_not_a_certificate(const vectors *v) {
    static const uint8_t not_a_certificate[4] = {0x30, 0x02, 0x05, 0x00};
    CHECK(read_one(not_a_certificate, sizeof not_a_certificate) == CH_EPROTO);
    CHECK(alert == ALERT_BAD_CERTIFICATE);
    CHECK(read_one(v->leaf, v->leaf_len - 1) == CH_EPROTO);
    CHECK(alert == ALERT_BAD_CERTIFICATE);
    // The reader frames every entry, so one that is no certificate after
    // the leaf does not stop it: only the leaf is read.
    list_len = 0;
    list_add(v->leaf, v->leaf_len);
    list_add(not_a_certificate, sizeof not_a_certificate);
    CHECK(read_list() == CH_OK && leaf_read.entries == 2);
}

// A SubjectPublicKeyInfo that is not one of the two keys a client signs
// with: bytes after it, its last byte missing, and another algorithm.
static void test_read_key_refusals(const vectors *v) {
    static uint8_t spki[X509_CLIENT_KEY_MAX + 64];
    CHECK(read_one(v->leaf, v->leaf_len) == CH_OK);
    size_t n = leaf_read.spki_len;
    CHECK(n + 1 <= sizeof spki);
    if (n + 1 > sizeof spki) {
        return;
    }
    memcpy(spki, leaf_read.spki, n);
    spki[n] = 0;
    memset(&leaf_key, 0xa5, sizeof leaf_key);
    CHECK(x509_client_read_key(spki, n, &leaf_key) == 1);
    CHECK(x509_client_read_key(spki, n + 1, &leaf_key) == 0);
    CHECK(x509_client_read_key(spki, n - 1, &leaf_key) == 0);
    // The last byte of the first OBJECT IDENTIFIER: the algorithm becomes
    // one that neither reader takes. It sits 4 bytes or more into the
    // AlgorithmIdentifier, and a search finds it.
    static const uint8_t ec_public_key[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01};
    static const uint8_t rsa_encryption[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};
    const uint8_t *oid = v->algorithm == X509_CLIENT_ECDSA_P256 ? ec_public_key : rsa_encryption;
    size_t oid_len =
        v->algorithm == X509_CLIENT_ECDSA_P256 ? sizeof ec_public_key : sizeof rsa_encryption;
    int changed = 0;
    for (size_t i = 0; i + oid_len <= n && !changed; i++) {
        if (memcmp(spki + i, oid, oid_len) == 0) {
            spki[i + oid_len - 1] ^= 0x02;
            changed = 1;
        }
    }
    CHECK(changed);
    CHECK(x509_client_read_key(spki, n, &leaf_key) == 0);
}

static void test_readers(const vectors *v, const uint8_t *pin) {
    test_read_leaf(v, pin);
    test_read_verifies_nothing(v, pin);
    test_read_framing(v);
    test_read_entry_extensions(v);
    test_read_not_a_certificate(v);
    test_read_key_refusals(v);
}

#endif
