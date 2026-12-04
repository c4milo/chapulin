// Tests of a session read back from bytes (docs/openssl.md, "Session
// export"): the slot d2i_SSL_SESSION writes, the bytes it refuses, the
// lengths of each field, and the checks chapulin runs on what it read.
// The bytes are the layer's own format, so no row here is OpenSSL's
// (docs/decisions.md 273). Included by test/openssl_api_session_tests.h.
#ifndef OPENSSL_API_SESSION_IMPORT_TESTS_H
#define OPENSSL_API_SESSION_IMPORT_TESTS_H

#include <string.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#include "openssl_api_session_support.h"
#include "openssl_api_test.h"

// d2i_SSL_SESSION gives up the program's reference to *a and writes the
// session there, and reads no byte past the session's own.
static void test_session_import_into(void) {
    unsigned char bytes[SESSION_BYTES_LEN_MAX + 3];
    int len = 0;
    SSL_SESSION *held = exported_session(bytes, &len);
    memcpy(bytes + len, "xyz", 3);
    SSL_SESSION *slot = held;
    CHECK(SSL_SESSION_up_ref(held) == 1);
    const unsigned char *at = bytes;
    SSL_SESSION *imported = d2i_SSL_SESSION(&slot, &at, len + 3);
    CHECK(imported != NULL && slot == imported && imported != held);
    CHECK(at == bytes + len);
    // held still has the reference it had before the call.
    CHECK(SSL_SESSION_get_timeout(held) > 0);
    SSL_SESSION_free(held);
    SSL_SESSION_free(imported);
}

// One change to exported bytes, and what the import must queue.
typedef struct {
    size_t offset; // where the change goes: past the PSK and the identity where from_ticket is 1
    int from_ticket;
    unsigned char value; // written to span bytes from offset
    size_t span;
    int length_change; // added to the length the import is given
    int reason;
} import_case;

// Past the PSK and the identity: lifetime_s is at 0 there, and the
// certificate count at 4 + 4 + 4 + 32 + 8 + 8.
#define AFTER_IDENTITY_LIFETIME 0
#define AFTER_IDENTITY_COUNT 60

static const import_case import_cases[] = {
    {1,                        0, 2,    1, 0,  SSL_R_UNKNOWN_SSL_VERSION}, // version 2
    {0,                        0, 0x30, 1, 0,  SSL_R_UNKNOWN_SSL_VERSION}, // OpenSSL's ASN.1
    {0,                        0, 0,    0, -1, SSL_R_BAD_LENGTH         }, // the last byte missing
    {AFTER_IDENTITY_LIFETIME,  1, 0,    4, 0,  ERR_R_ASN1_LIB           }, // a lifetime of 0
    {AFTER_IDENTITY_COUNT,     1, 9,    1, 0,  ERR_R_ASN1_LIB           }, // more certificates than it holds
    {AFTER_IDENTITY_COUNT + 5, 1, 0x31, 1, 0,  ERR_R_ASN1_LIB           }, // a certificate that is not DER
};

// Where a case's change goes in bytes.
static size_t import_offset(const unsigned char *bytes, const import_case *one) {
    if (!one->from_ticket) {
        return one->offset;
    }
    size_t psk_len = bytes[SESSION_HEAD_LEN];
    size_t at = SESSION_HEAD_LEN + 1 + psk_len;
    size_t identity_len = ((size_t)bytes[at] << 8) | bytes[at + 1];
    return at + 2 + identity_len + one->offset;
}

// Writes into out the len bytes of bytes with cut bytes at offset
// replaced by insert, and sets the length after the head to fit. Returns
// the new length.
static long splice(const unsigned char *bytes, int len, size_t offset, size_t cut,
                   const unsigned char *insert, size_t insert_len, unsigned char *out) {
    size_t new_len = (size_t)len - cut + insert_len;
    size_t body_len = new_len - SESSION_HEAD_LEN;
    memcpy(out, bytes, offset);
    memcpy(out + offset, insert, insert_len);
    memcpy(out + offset + insert_len, bytes + offset + cut, (size_t)len - offset - cut);
    for (size_t i = 0; i < 4; i++) {
        out[2 + i] = (unsigned char)(body_len >> (8 * (3 - i)));
    }
    return (long)new_len;
}

// Bytes whose PSK has psk_len bytes, or whose identity has identity_len
// bytes, each field otherwise as the export wrote it.
static long with_psk_len(const unsigned char *bytes, int len, size_t psk_len, unsigned char *out) {
    unsigned char field[1 + 64] = {(unsigned char)psk_len};
    memcpy(field + 1, bytes + SESSION_HEAD_LEN + 1, psk_len);
    return splice(bytes, len, SESSION_HEAD_LEN, 1 + bytes[SESSION_HEAD_LEN], field, 1 + psk_len,
                  out);
}

static long with_identity_len(const unsigned char *bytes, int len, size_t identity_len,
                              unsigned char *out) {
    unsigned char field[2 + SESSION_IDENTITY_LEN_MAX + 1] = {(unsigned char)(identity_len >> 8),
                                                             (unsigned char)identity_len};
    size_t at = SESSION_HEAD_LEN + 1 + bytes[SESSION_HEAD_LEN];
    size_t held = ((size_t)bytes[at] << 8) | bytes[at + 1];
    memset(field + 2, 0x41, identity_len);
    return splice(bytes, len, at, 2 + held, field, 2 + identity_len, out);
}

static void expect_import_refused(const unsigned char *bytes, long len, int reason) {
    const unsigned char *at = bytes;
    ERR_clear_error();
    CHECK(d2i_SSL_SESSION(NULL, &at, len) == NULL && at == bytes);
    CHECK(ERR_GET_REASON(ERR_peek_last_error()) == reason);
    ERR_clear_error();
}

// The import refuses bytes this layer did not write and a field that no
// ticket of chapulin holds.
static void test_session_import_refusals(void) {
    unsigned char bytes[SESSION_BYTES_LEN_MAX];
    unsigned char changed[SESSION_BYTES_LEN_MAX];
    int len = 0;
    SSL_SESSION *session = exported_session(bytes, &len);
    for (size_t i = 0; i < sizeof import_cases / sizeof import_cases[0]; i++) {
        const import_case *one = &import_cases[i];
        memcpy(changed, bytes, (size_t)len);
        memset(changed + import_offset(bytes, one), one->value, one->span);
        expect_import_refused(changed, len + one->length_change, one->reason);
    }
    expect_import_refused(bytes, 0, ERR_R_PASSED_NULL_PARAMETER);
    // A byte past the fields inside the declared length.
    memcpy(changed, bytes, (size_t)len);
    changed[len] = 0;
    changed[SESSION_HEAD_LEN - 1]++;
    expect_import_refused(changed, len + 1, SSL_R_BAD_LENGTH);
    SSL_SESSION_free(session);
}

// The import takes a PSK of 32 or 48 bytes and an identity of 1 to 320,
// the lengths chapulin's tickets have (ticket.h), and refuses each length
// past them. Each field is otherwise as the export wrote it.
static void test_session_import_lengths(void) {
    unsigned char bytes[SESSION_BYTES_LEN_MAX];
    static unsigned char changed[SESSION_BYTES_LEN_MAX + SESSION_IDENTITY_LEN_MAX];
    static const size_t psk_lens[] = {32, 48, 31, 33, 47, 49};
    static const size_t identity_lens[] = {1, SESSION_IDENTITY_LEN_MAX, 0,
                                           SESSION_IDENTITY_LEN_MAX + 1};
    int len = 0;
    SSL_SESSION *session = exported_session(bytes, &len);
    for (size_t i = 0; i < sizeof psk_lens / sizeof psk_lens[0]; i++) {
        long changed_len = with_psk_len(bytes, len, psk_lens[i], changed);
        const unsigned char *at = changed;
        SSL_SESSION *imported = d2i_SSL_SESSION(NULL, &at, changed_len);
        CHECK((imported != NULL) == (i < 2));
        SSL_SESSION_free(imported);
        ERR_clear_error();
    }
    for (size_t i = 0; i < sizeof identity_lens / sizeof identity_lens[0]; i++) {
        long changed_len = with_identity_len(bytes, len, identity_lens[i], changed);
        const unsigned char *at = changed;
        SSL_SESSION *imported = d2i_SSL_SESSION(NULL, &at, changed_len);
        CHECK((imported != NULL) == (i < 2) && (imported == NULL || at == changed + changed_len));
        SSL_SESSION_free(imported);
        ERR_clear_error();
    }
    SSL_SESSION_free(session);
}

// An imported session meets chapulin's checks as an exported one does.
// The binding is an HMAC under the PSK (src/webpki_ticket.c), so a
// changed binding and a changed PSK each name another configuration.
// The client then refuses the ticket before it sends a byte, and runs a
// full handshake.
static void test_session_import_checked(void) {
    unsigned char bytes[SESSION_BYTES_LEN_MAX];
    int len = 0;
    SSL_SESSION *session = exported_session(bytes, &len);
    import_case binding = {4 + 4 + 4, 1, 0, 1, 0, 0};
    for (int psk = 0; psk < 2; psk++) {
        unsigned char changed[SESSION_BYTES_LEN_MAX];
        memcpy(changed, bytes, (size_t)len);
        changed[psk ? SESSION_HEAD_LEN + 1 : import_offset(bytes, &binding)] ^= 1;
        const unsigned char *at = changed;
        SSL_SESSION *imported = d2i_SSL_SESSION(NULL, &at, len);
        REQUIRE(imported != NULL);
        test_pair pair = {0};
        int reused = 0;
        CHECK(resume_with(imported, &reused, &pair) && !reused);
        // OpenSSL's client made a new session, which the layer does not.
        CHECK(SSL_get_session(pair.client) == NULL);
        ERR_clear_error();
        free_pair(&pair);
        SSL_SESSION_free(imported);
    }
    SSL_SESSION_free(session);
}

static void run_session_import_tests(void) {
    test_session_import_into();
    test_session_import_refusals();
    test_session_import_lengths();
    test_session_import_checked();
}

#endif
