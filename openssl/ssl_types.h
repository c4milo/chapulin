// What an SSL_METHOD, an SSL_CTX, an SSL and an SSL_SESSION hold
// (openssl/ssl.h). The ssl_ files of the layer include this header, and
// a program sees none of it.
#ifndef CHAPULIN_OPENSSL_SSL_TYPES_H
#define CHAPULIN_OPENSSL_SSL_TYPES_H

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#include <openssl/ssl.h>

#include "alpn_list.h"
#include "chapulin_object.h"
#include "cipher_suites.h"
#include "group_list.h"
#include "own_identity.h"
#include "trust_roots.h"
#include "x509_object.h"

// Which side of the handshake an SSL runs.
#define SSL_ROLE_UNSET 0
#define SSL_ROLE_CLIENT 1
#define SSL_ROLE_SERVER 2

// How far an SSL is. NEW: no handshake call yet. HANDSHAKE: chapulin's
// session is started and the handshake runs. CONNECTED: the handshake is
// complete. FAILED: a call failed the session, and every later call
// fails too.
#define SSL_PHASE_NEW 0
#define SSL_PHASE_HANDSHAKE 1
#define SSL_PHASE_CONNECTED 2
#define SSL_PHASE_FAILED 3

// The longest DNS name chapulin's client takes (webpki_cfg.h).
#define SSL_NAME_LEN_MAX 253

// The lifetime of the tickets chapulin's server issues, in seconds
// (srv_ticket.h's SRV_TICKET_LIFETIME), which a new context's timeout
// holds.
#define SSL_TICKET_LIFETIME 604800L

// The timeout OpenSSL gives a session whose context's timeout is 0: its
// methods' default, in seconds.
#define SSL_SESSION_TIMEOUT_DEFAULT 7200L

// The longest TLS record on the wire: the header, 2^14 bytes and the 256
// bytes RFC 9846 §5.2 lets protection add.
#define SSL_RECORD_LEN_MAX (REC_HDR + 16384 + 256)

// The buffers of an SSL, in bytes.
//  - SSL_INPUT_CAP: the bytes read from the BIO and not yet opened. 17
//    KiB holds one whole record of any length and the start of the next.
//  - SSL_SIDE_CAP: space before the sealed records for the one record
//    chapulin writes beside them, a KeyUpdate or an alert.
//  - SSL_OUTPUT_CAP: the sealed records of one piece of a write, 2^14
//    bytes of plaintext in one record, behind the side buffer.
//  - SSL_HANDSHAKE_CAP: ch_cfg.buf, which serves the handshake alone. It
//    is one record long, so the record_size_limit the session sends is
//    the full 2^14 + 1.
#define SSL_INPUT_CAP (17 * 1024)
#define SSL_SIDE_CAP 32
#define SSL_OUTPUT_CAP (SSL_SIDE_CAP + 16384 + REC_OVERHEAD)
#define SSL_HANDSHAKE_CAP SSL_RECORD_LEN_MAX

struct ssl_method_st {
    int role; // SSL_ROLE_UNSET for TLS_method
};

// The file lookup of a store (openssl/x509_vfy.h): the store that
// X509_load_crl_file adds lists to.
struct x509_lookup_st {
    X509_STORE *store;
};

// A store (openssl/x509_vfy.h): roots and certificate revocation lists,
// which contexts and sessions hold by reference.
struct x509_store_st {
    atomic_int references;
    // 1 once a session read the roots and the lists. From then on the
    // calls that change either refuse, because sessions point into them.
    atomic_int in_use;
    trust_roots roots;
    // The flags X509_STORE_set_flags set. refused is 1 once it refused a
    // flag, or X509_STORE_set1_param refused parameters: no connection
    // that reads the store then starts.
    unsigned long flags;
    int refused;
    X509_LOOKUP file_lookup; // what X509_STORE_add_lookup gives for X509_LOOKUP_file
    CRYPTO_EX_DATA ex_data;  // a program's own pointers (openssl/crypto.h)
    // The callback a connection calls where its SSL has none, or NULL.
    X509_STORE_CTX_verify_cb verify_cb;
    // What X509_STORE_get0_objects gives, or NULL before its first call,
    // and how many of roots.anchors and of roots.crls, from the first, it
    // holds an object of (x509_store_objects.c).
    STACK_OF(X509_OBJECT) * objects;
    size_t object_root_count;
    size_t object_crl_count;
};

struct ssl_ctx_st {
    atomic_int references;
    CRYPTO_EX_DATA ex_data; // a program's own pointers (openssl/crypto.h)
    // 1 once SSL_new read the identities. From then on the calls that
    // change them refuse, because sessions point into them.
    atomic_int in_use;
    int role;
    uint64_t options;
    long mode;
    int verify_mode;
    SSL_verify_cb verify_callback;
    int min_version; // 0: no floor
    int max_version; // 0: no ceiling
    long session_cache_mode;
    long session_cache_size;
    long timeout;
    size_t num_tickets;
    alpn_list alpn;
    // A server's choice from the client's ALPN list, or NULL for the
    // rule of alpn above (openssl/ssl_ctx.h).
    SSL_CTX_alpn_select_cb_func alpn_select_cb;
    void *alpn_select_arg;
    suite_list suites;
    group_list groups;
    // The roots and lists a session of the context starts with, which
    // SSL_CTX_get_cert_store gives, or NULL after SSL_CTX_set_cert_store
    // took NULL. The context holds a reference.
    X509_STORE *store;
    // SSL_CTX_set_info_callback's callback, or NULL.
    void (*info_callback)(const SSL *ssl, int type, int val);
    // The message callback and its argument, and the key log callback,
    // which the context keeps and no call makes (openssl/ssl_ctx_events.h).
    void (*msg_callback)(int write_p, int version, int content_type, const void *buf, size_t len,
                         SSL *ssl, void *arg);
    void *msg_callback_arg;
    SSL_CTX_keylog_cb_func keylog_callback;
    // SSL_CTX_sess_set_new_cb's callback, or NULL (ssl_session.c).
    int (*new_session_callback)(SSL *ssl, SSL_SESSION *session);
    // SSL_CTX_set_read_ahead's value, which SSL_new copies to each SSL
    // (openssl/ssl_ctx.h).
    long read_ahead;
    // SSL_CTX_set_default_passwd_cb's callback and its argument, which
    // the context keeps and no call reads (openssl/ssl_ctx.h).
    pem_password_cb *password_callback;
    void *password_userdata;
    // The names SSL_CTX_set_client_CA_list gave, which the context frees
    // and no call reads (openssl/ssl_ctx.h), or NULL.
    STACK_OF(X509_NAME) * client_ca_names;
    own_identity identity;
    // SSL_CTX_set_security_level's level, KEY_SECURITY_LEVEL in a new
    // context (key_security.h), which SSL_new copies to each SSL.
    int security_level;
    // A server's two keys (srv_cfg.h), drawn when the context is made.
    // Each lives as long as the context, so a ticket resumes on any
    // connection of the context and on none of another.
    uint8_t cookie_key[CH_SRV_COOKIE_KEY_LEN];
    uint8_t ticket_key[CH_SRV_TICKET_KEY_LEN];
};

struct ssl_session_st {
    atomic_int references;
    ch_saved_ticket ticket;
    uint64_t received_ms; // host_milliseconds when the ticket arrived
    long timeout;         // seconds: the client context's timeout when the ticket arrived
    // 1 once the client offers the session no more, where OpenSSL marks
    // it not resumable (ssl_session.c). OpenSSL's export writes no such
    // mark, and neither does the layer's.
    int not_resumable;
    // The certificates the server presented in the handshake that gave
    // the ticket, which a connection the ticket resumes reports, or NULL.
    peer_chain *peer;
};

struct ssl_st {
    atomic_int references;
    SSL_CTX *ctx;
    BIO *rbio;
    BIO *wbio;
    int role;
    int phase;
    uint64_t options;
    long mode;
    int verify_mode;
    SSL_verify_cb verify_callback;
    int min_version;
    int max_version;
    alpn_list alpn;
    ch_alpn_protocol alpn_names[CH_ALPN_MAX]; // what cfg.alpn_protocols points at
    suite_list suites;
    group_list groups;

    // The names a client holds, each with its terminator. verify_name is
    // SSL_set1_host's, and server_name SSL_set_tlsext_host_name's. A
    // server's server_name is the name its client sent.
    char verify_name[SSL_NAME_LEN_MAX + 1];
    char server_name[TLSEXT_MAXLEN_host_name + 1];

    long verify_result;
    // The store whose roots and lists the session points into, from its
    // start, with a reference, or NULL. A client with no root under the
    // store's flags waits one call for them, and roots_waited is then 1
    // (ssl_config.c).
    X509_STORE *store;
    // The identity SSL_use_PrivateKey_file made for this connection, or
    // NULL: the connection presents its context's (ssl_identity.c).
    own_identity *identity;
    CRYPTO_EX_DATA ex_data; // a program's own pointers (openssl/crypto.h)
    int shutdown;           // SSL_SENT_SHUTDOWN and SSL_RECEIVED_SHUTDOWN
    int want;               // SSL_NOTHING, SSL_READING or SSL_WRITING
    int last_error;         // the SSL_ERROR_ value of the last call that returned 0 or less
    int roots_waited;       // 1 once a client waited one call for roots (store, above)
    long read_ahead;        // the context's at SSL_new: 0 reads one record at a time
    int security_level;     // the context's at SSL_new (key_security.h)

    // Resumption (ssl_session.c). offered is the session the program set
    // for this connection. ticket is the newest one this connection
    // received, which chapulin's callback writes. ticket_unannounced is 1
    // from then until session_announce makes its session, which the SSL
    // then holds a reference to in ticket_session.
    SSL_SESSION *offered;
    ch_saved_ticket ticket;
    uint64_t ticket_received_ms;
    int ticket_unannounced;
    SSL_SESSION *ticket_session;

    // Input: the bytes input[input_off .. input_len) came from the BIO
    // and no call has consumed them. plain_len bytes at plain_off are the
    // plaintext of the record chapulin opened last, which SSL_read hands
    // out, and record_end is where that record ends.
    size_t input_off;
    size_t input_len;
    size_t plain_off;
    size_t plain_len;
    size_t record_end;
    int needs_input; // 1: the handshake can take no step until the BIO gives bytes

    // Output: the bytes output[output_off .. output_len) are sealed and
    // pending to the BIO.
    size_t output_off;
    size_t output_len;
    size_t output_cap;
    // The write in progress: how many of its bytes are sealed, and how
    // many of those the BIO has taken whole records of.
    size_t write_sealed;

    const ch_tls *report; // the session's report (session_report.h), once it is connected
    uint8_t *handshake;   // ch_cfg.buf, from the first handshake call until it ends
    // ch_cfg.peer_chain, for the same time: where chapulin copies the
    // certificates it verified. A client has one, and a server that asks
    // its client for a certificate. peer is the layer's copy of them,
    // once the session is connected, or NULL.
    uint8_t *peer_buffer;
    peer_chain *peer;
    uint8_t *output; // output_cap bytes, behind this struct

    ch_cfg cfg;
    ch_tcp session;
    // The last member: SSL_new writes zero to every member before it, and
    // leaves these bytes and the output as the allocation gave them,
    // since the SSL reads no byte of either that it did not write.
    uint8_t input[SSL_INPUT_CAP];
};

#endif
