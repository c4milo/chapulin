// The handshake: SSL_connect, SSL_accept and SSL_do_handshake. Contract
// in openssl/ssl.h.
//
// chapulin runs the handshake, and this file moves its bytes: what the
// session stages or pushes goes to the write BIO, and what the read BIO
// gives goes to the session, whole records at a time (tcp_nonblocking.h).
// A BIO that would block ends the call with a WANT value, and the next
// call goes on where this one stopped.
#include "ssl_calls.h"

#include <string.h>

#include "cpu_statement.h"
#include "error_queue.h"

// Moves what a client's session staged into the output: the
// ClientHello, the client Finished or the alert of a failure. A server's
// session pushes its records there itself. Returns the bytes moved.
static size_t collect_staged(SSL *s) {
    size_t moved = 0;
    if (s->role != SSL_ROLE_CLIENT) {
        return 0;
    }
    for (;;) {
        size_t space = s->output_cap - s->output_len;
        size_t n = 0;
        if (space == 0 || ch_tcp_out(&s->session, s->output + s->output_len, space, &n) != CH_OK ||
            n == 0) {
            return moved;
        }
        s->output_len += n;
        moved += n;
    }
}

// Gives the session the input the SSL holds. Returns CH_OK or the result
// that failed the session. A step that consumed nothing and staged
// nothing can go no further without more bytes.
static int feed(SSL *s) {
    size_t consumed = 0;
    uint8_t *bytes = s->input + s->input_off;
    size_t len = s->input_len - s->input_off;
    int rc = s->role == SSL_ROLE_SERVER ? ch_srv_tcp_in(&s->session, bytes, len, &consumed)
                                        : ch_tcp_in(&s->session, bytes, len, &consumed);
    s->input_off += consumed;
    if (s->input_off == s->input_len) {
        s->input_off = 0;
        s->input_len = 0;
    }
    s->needs_input = consumed == 0 && s->output_len == 0;
    return rc;
}

// 1 when the connected session verified a certificate of its peer. A
// client's did, in every handshake. A server's did where it asked and
// its client presented one: chapulin then reports the client
// (session_report.h, ch_client_auth). A server that asked for none has
// no buffer, and a client that presented none leaves the buffer unread.
static int peer_was_verified(SSL *s) {
    ch_client_auth_info client;
    if (s->role == SSL_ROLE_CLIENT) {
        return 1;
    }
    if (s->peer_buffer != NULL && ch_client_auth(s->report, &client) == CH_OK) {
        return 1;
    }
    OPENSSL_free(s->peer_buffer);
    s->peer_buffer = NULL;
    return 0;
}

// The handshake is complete: chapulin gave the handshake buffer back
// wiped. A client's session verified the server's chain and name, and a
// server's that asked verified the chain its client presented. The
// verify callback gets that verdict here, and may refuse the peer.
// Returns 1, or -1 after such a refusal.
static int complete(SSL *s) {
    OPENSSL_free(s->handshake);
    s->handshake = NULL;
    s->phase = SSL_PHASE_CONNECTED;
    s->report = ch_tcp_tls(&s->session);
    s->want = SSL_NOTHING;
    session_mark_resumed(s);
    if (!peer_was_verified(s)) {
        return 1;
    }
    if (!peer_take(s)) {
        return -1;
    }
    s->verify_result = X509_V_OK;
    return verify_accepts(s) ? 1 : -1;
}

// The session failed with rc. Its alert is in the output or staged, and
// goes out as far as the BIO takes it now: the session is dead, and no
// later call sends for it.
static int failed(SSL *s, int rc) {
    (void)collect_staged(s);
    (void)transport_flush(s);
    return failure_record(s, rc);
}

// A BIO moved no byte: a WANT value for one that would block, and a
// failure for any other.
static int stopped(SSL *s, int moved) {
    return moved == TRANSPORT_AGAIN ? -1 : failure_transport(s, moved);
}

// 0 when a server's session copied a server_name that holds a byte of 0.
// chapulin gives the name as bytes with a length, and SSL_get_servername
// gives it as a C string, which would end at that byte: a client that
// sent "a.example\0b.example" would read as "a.example". OpenSSL refuses
// such a ClientHello. chapulin wrote the length when it read the hello
// (session_report.h), so the check holds before the handshake completes.
static int server_name_is_text(SSL *s) {
    if (s->role != SSL_ROLE_SERVER) {
        return 1;
    }
    size_t len = ch_sni_len(ch_tcp_tls(&s->session));
    return memchr(s->server_name, '\0', len) == NULL;
}

// Ends the session of a client whose server_name server_name_is_text
// refuses. The flight that the session pushed stays unsent, so the
// connection sends no byte (INV-82). Returns -1.
static int server_name_refused(SSL *s) {
    s->output_off = 0;
    s->output_len = 0;
    ch_tcp_close(&s->session);
    memset(s->server_name, 0, sizeof s->server_name);
    (void)failure_refuse(s, SSL_R_BAD_EXTENSION,
                         "the client's server_name holds a byte of 0, which OpenSSL refuses");
    return -1;
}

// Takes one step with the input: reads more when the last step could not
// go on without it, and gives the session what the SSL holds. Returns 1
// to go on, and 0 or less to end the call.
static int advance(SSL *s) {
    if (s->needs_input) {
        int moved = transport_fill(s);
        if (moved != TRANSPORT_DONE) {
            return stopped(s, moved);
        }
    }
    int rc = feed(s);
    if (rc != CH_OK) {
        return failed(s, rc);
    }
    return server_name_is_text(s) ? 1 : server_name_refused(s);
}

static int pump(SSL *s) {
    for (;;) {
        int moved = transport_flush(s);
        if (moved != TRANSPORT_DONE) {
            return stopped(s, moved);
        }
        if (ch_tcp_state(&s->session) == CH_ST_CONNECTED) {
            int completed = complete(s);
            if (completed == 1) {
                info_report(s, SSL_CB_HANDSHAKE_DONE, 1);
            }
            return completed;
        }
        if (collect_staged(s) != 0) {
            continue;
        }
        int advanced = advance(s);
        if (advanced != 1) {
            return advanced;
        }
    }
}

int handshake_run(SSL *s) {
    if (s->phase == SSL_PHASE_CONNECTED) {
        return 1;
    }
    if (s->phase == SSL_PHASE_FAILED) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_SSL_HANDSHAKE_FAILURE, "the session failed before this call");
        s->last_error = SSL_ERROR_SSL;
        return -1;
    }
    if (s->role == SSL_ROLE_UNSET) {
        (void)failure_refuse(s, SSL_R_CONNECTION_TYPE_NOT_SET,
                             "call SSL_set_connect_state or SSL_set_accept_state first");
        return -1;
    }
    if (s->phase == SSL_PHASE_NEW && config_start(s) != CONFIG_STARTED) {
        return -1;
    }
    return pump(s);
}

// Each public call runs chapulin's code under the timing the layer
// states for it (cpu_statement.h).
static int run_as(SSL *s, int role) {
    if (s->phase == SSL_PHASE_NEW) {
        s->role = role;
        if (role == SSL_ROLE_SERVER) {
            s->verify_result = X509_V_OK;
        }
    }
    uint64_t entered = cpu_timing_enter();
    int done = handshake_run(s);
    cpu_timing_leave(entered);
    return done;
}

int SSL_connect(SSL *ssl) {
    return run_as(ssl, SSL_ROLE_CLIENT);
}

int SSL_accept(SSL *ssl) {
    return run_as(ssl, SSL_ROLE_SERVER);
}

int SSL_do_handshake(SSL *s) {
    return run_as(s, s->role);
}

int SSL_in_init(const SSL *s) {
    return s->phase != SSL_PHASE_CONNECTED;
}

int SSL_is_init_finished(const SSL *s) {
    return s->phase == SSL_PHASE_CONNECTED;
}
