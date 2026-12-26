// The export of a client's session, and its import. Contract in
// openssl/ssl.h.
//
// The bytes are the layer's own format, and not OpenSSL's ASN.1: a
// session holds a chapulin ticket, which no OpenSSL session holds
// (docs/decisions.md 273). Each number is written most significant byte
// first:
//  - the format's version, 2 bytes, SESSION_FORMAT_VERSION;
//  - the length of the bytes that follow, 4 bytes;
//  - the PSK's length, 1 byte, 32 or 48, and the PSK;
//  - the identity's length, 2 bytes, 1 to CH_TICKET_ID_MAX, and the
//    identity;
//  - the ticket's lifetime_s, age_add and epoch, 4 bytes each;
//  - the ticket's binding, 32 bytes (ticket.h);
//  - when the ticket arrived, in milliseconds since 1970, 8 bytes;
//  - the session's timeout in seconds, 8 bytes, two's complement;
//  - how many certificates the peer presented, 1 byte, and for each its
//    length, 4 bytes, and its DER.
#include <limits.h>
#include <string.h>

#include "error_queue.h"
#include "ssl_calls.h"

// The version of the format above. A change of the format changes it,
// and the import refuses every other version.
#define SESSION_FORMAT_VERSION 1
// The bytes before the PSK: the version and the length.
#define SESSION_HEAD_LEN 6
// The bytes of the fixed fields after the identity: lifetime_s, age_add,
// epoch, the binding, the instant, the timeout and the count.
#define SESSION_FIXED_LEN (4 + 4 + 4 + SHA256_LEN + 8 + 8 + 1)
// The most certificates a session holds: a path holds 255 at most
// (x509_object.c).
#define SESSION_CERTIFICATES_MAX UINT8_MAX

_Static_assert(sizeof(((ch_ticket *)0)->binding) == SHA256_LEN, "the binding is 32 bytes");

// The bytes of the encoding of session, or 0 where they pass INT_MAX.
static size_t encoded_len(const SSL_SESSION *session) {
    const ch_ticket *ticket = &session->ticket.ticket;
    size_t len =
        SESSION_HEAD_LEN + 1 + ticket->psk_len + 2 + ticket->identity_len + SESSION_FIXED_LEN;
    size_t count = session->peer != NULL ? session->peer->count : 0;
    for (size_t i = 0; i < count; i++) {
        size_t der_len = session->peer->certificates[i]->der_len;
        if (der_len > (size_t)INT_MAX - len - 4) {
            return 0;
        }
        len += 4 + der_len;
    }
    return len;
}

// A writer of the encoding: where the next byte goes.
typedef struct {
    uint8_t *at;
} writer;

static void put_number(writer *w, uint64_t value, size_t len) {
    for (size_t i = 0; i < len; i++) {
        w->at[i] = (uint8_t)(value >> (8 * (len - 1 - i)));
    }
    w->at += len;
}

static void put_bytes(writer *w, const uint8_t *bytes, size_t len) {
    memcpy(w->at, bytes, len);
    w->at += len;
}

static void encode(const SSL_SESSION *session, size_t len, uint8_t *out) {
    const ch_ticket *ticket = &session->ticket.ticket;
    writer w = {.at = out};
    put_number(&w, SESSION_FORMAT_VERSION, 2);
    put_number(&w, len - SESSION_HEAD_LEN, 4);
    put_number(&w, ticket->psk_len, 1);
    put_bytes(&w, ticket->psk, ticket->psk_len);
    put_number(&w, ticket->identity_len, 2);
    put_bytes(&w, session->ticket.identity, ticket->identity_len);
    put_number(&w, ticket->lifetime_s, 4);
    put_number(&w, ticket->age_add, 4);
    put_number(&w, ticket->epoch, 4);
    put_bytes(&w, ticket->binding, sizeof ticket->binding);
    put_number(&w, session->received_ms, 8);
    put_number(&w, (uint64_t)(int64_t)session->timeout, 8);
    size_t count = session->peer != NULL ? session->peer->count : 0;
    put_number(&w, count, 1);
    for (size_t i = 0; i < count; i++) {
        const X509 *certificate = session->peer->certificates[i];
        put_number(&w, certificate->der_len, 4);
        put_bytes(&w, certificate->der, certificate->der_len);
    }
}

int i2d_SSL_SESSION(const SSL_SESSION *in, unsigned char **pp) {
    if (in == NULL) {
        return 0;
    }
    size_t len = encoded_len(in);
    if (len == 0) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_BAD_LENGTH, "the session passes INT_MAX bytes");
        return 0;
    }
    if (pp == NULL) {
        return (int)len;
    }
    uint8_t *out = *pp;
    if (out == NULL) {
        // As an i2d call of OpenSSL, the call allocates the buffer, which
        // the program frees with OPENSSL_free.
        out = OPENSSL_malloc(len);
        if (out == NULL) {
            ERRQ_PUT(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE, NULL);
            return 0;
        }
        *pp = out;
        encode(in, len, out);
        return (int)len;
    }
    encode(in, len, out);
    *pp = out + len;
    return (int)len;
}

// A reader of the encoding: the bytes left, and 1 in failed once a read
// passed them.
typedef struct {
    const uint8_t *at;
    size_t left;
    int failed;
} reader;

static const uint8_t *take_bytes(reader *r, size_t len) {
    if (r->failed || len > r->left) {
        r->failed = 1;
        return NULL;
    }
    const uint8_t *bytes = r->at;
    r->at += len;
    r->left -= len;
    return bytes;
}

static uint64_t take_number(reader *r, size_t len) {
    const uint8_t *bytes = take_bytes(r, len);
    uint64_t value = 0;
    for (size_t i = 0; bytes != NULL && i < len; i++) {
        value = (value << 8) | bytes[i];
    }
    return value;
}

// Reads the ticket's fields into session. Returns 1, or 0 where a field
// holds a value no ticket of chapulin holds.
static int take_ticket(reader *r, SSL_SESSION *session) {
    ch_ticket *ticket = &session->ticket.ticket;
    ticket->psk_len = (size_t)take_number(r, 1);
    // The PSK is as long as the hash of the suite the session ran (ticket.h).
    if (ticket->psk_len != SHA256_LEN && ticket->psk_len != SHA384_LEN) {
        return 0;
    }
    const uint8_t *psk = take_bytes(r, ticket->psk_len);
    ticket->identity_len = (size_t)take_number(r, 2);
    // chapulin keeps no ticket with no identity or a longer one (ticket.h).
    if (ticket->identity_len == 0 || ticket->identity_len > CH_TICKET_ID_MAX) {
        return 0;
    }
    const uint8_t *identity = take_bytes(r, ticket->identity_len);
    ticket->lifetime_s = (uint32_t)take_number(r, 4);
    ticket->age_add = (uint32_t)take_number(r, 4);
    ticket->epoch = (uint32_t)take_number(r, 4);
    const uint8_t *binding = take_bytes(r, sizeof ticket->binding);
    session->received_ms = take_number(r, 8);
    session->timeout = (long)(int64_t)take_number(r, 8);
    // chapulin hands over no ticket of lifetime 0 (RFC 9846 §4.7.1).
    if (r->failed || ticket->lifetime_s == 0) {
        return 0;
    }
    memcpy(ticket->psk, psk, ticket->psk_len);
    memcpy(session->ticket.identity, identity, ticket->identity_len);
    memcpy(ticket->binding, binding, sizeof ticket->binding);
    return 1;
}

// Reads the peer's certificates into session, through chapulin's
// readers (x509_from_der). Returns 1, or 0 with an error queued.
static int take_certificates(reader *r, SSL_SESSION *session) {
    size_t count = (size_t)take_number(r, 1);
    if (r->failed || count == 0) {
        return !r->failed;
    }
    const uint8_t *ders[SESSION_CERTIFICATES_MAX];
    size_t der_lens[SESSION_CERTIFICATES_MAX];
    for (size_t i = 0; i < count; i++) {
        der_lens[i] = (size_t)take_number(r, 4);
        ders[i] = take_bytes(r, der_lens[i]);
        if (ders[i] == NULL) {
            return 0;
        }
    }
    session->peer = peer_chain_from_der(ders, der_lens, count);
    return session->peer != NULL;
}

// Frees session and queues why the import refused it. Returns NULL.
static SSL_SESSION *refuse(SSL_SESSION *session, int reason, const char *detail) {
    ERRQ_PUT_TEXT(ERR_LIB_SSL, reason, detail);
    SSL_SESSION_free(session);
    return NULL;
}

// Reads one session of the format above from the length bytes at bytes.
// Returns it with *consumed set, or NULL with an error queued.
static SSL_SESSION *take_session(const uint8_t *bytes, size_t length, size_t *consumed) {
    reader r = {.at = bytes, .left = length};
    uint64_t version = take_number(&r, 2);
    size_t body_len = (size_t)take_number(&r, 4);
    if (r.failed || version != SESSION_FORMAT_VERSION) {
        return refuse(NULL, SSL_R_UNKNOWN_SSL_VERSION,
                      "the bytes are no session that this layer's i2d_SSL_SESSION wrote");
    }
    if (body_len > r.left) {
        return refuse(NULL, SSL_R_BAD_LENGTH, "the session is longer than the bytes given");
    }
    r.left = body_len;
    SSL_SESSION *session = session_new();
    if (session == NULL) {
        return NULL;
    }
    if (!take_ticket(&r, session)) {
        return refuse(session, ERR_R_ASN1_LIB, "the session's ticket does not decode");
    }
    if (!take_certificates(&r, session)) {
        // x509_from_der queued why it refused a certificate.
        return refuse(session, ERR_R_ASN1_LIB, "the session's certificates do not decode");
    }
    if (r.left != 0) {
        return refuse(session, SSL_R_BAD_LENGTH, "the session's fields do not fill it");
    }
    *consumed = SESSION_HEAD_LEN + body_len;
    return session;
}

SSL_SESSION *d2i_SSL_SESSION(SSL_SESSION **a, const unsigned char **pp, long length) {
    if (pp == NULL || *pp == NULL || length <= 0) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER, "no bytes");
        return NULL;
    }
    size_t consumed = 0;
    SSL_SESSION *session = take_session(*pp, (size_t)length, &consumed);
    if (session == NULL) {
        return NULL;
    }
    *pp += consumed;
    if (a != NULL) {
        // OpenSSL writes the session into *a. The layer gives up the
        // program's reference to *a instead, since a connection may read
        // the ticket *a holds.
        SSL_SESSION_free(*a);
        *a = session;
    }
    return session;
}
