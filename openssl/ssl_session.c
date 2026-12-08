// Resumption over chapulin's tickets. Contract in openssl/ssl.h and
// openssl/ssl_ctx_events.h.
//
// chapulin hands a client each ticket its server sends (ticket.h). The
// SSL keeps the newest in its own storage, so chapulin's callback
// allocates nothing. Once chapulin's read returned, session_announce
// makes the ticket's SSL_SESSION and gives it to the program's
// callback. A ticket holds a PSK, so every copy is wiped when it is
// freed.
#include "ssl_calls.h"

#include "error_queue.h"
#include "host_system.h"

// RFC 9846 §6.2's internal_error: the alert of a failure that is this
// side's own.
#define ALERT_INTERNAL_ERROR 80

void session_on_ticket(void *io, const ch_ticket *ticket) {
    SSL *s = io;
    if (ch_ticket_save(&s->ticket, ticket) == CH_OK) {
        s->ticket_received_ms = host_milliseconds();
        s->ticket_unannounced = 1;
    }
}

SSL_SESSION *session_new(void) {
    SSL_SESSION *session = OPENSSL_zalloc(sizeof *session);
    if (session == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    atomic_init(&session->references, 1);
    return session;
}

int session_announce(SSL *s) {
    if (!s->ticket_unannounced) {
        return 1;
    }
    s->ticket_unannounced = 0;
    SSL_SESSION *session = session_new();
    if (session == NULL) {
        // OpenSSL fails the connection with internal_error where it
        // cannot make the ticket's session.
        failure_alert(s, ALERT_INTERNAL_ERROR);
        return failure_refuse(s, ERR_R_MALLOC_FAILURE, "the ticket's session");
    }
    session->ticket = s->ticket;
    session->received_ms = s->ticket_received_ms;
    // OpenSSL's session takes its context's timeout, or its methods'
    // default for a timeout of 0. Its client reads the timeout nowhere:
    // a program's cache does.
    session->timeout = s->ctx->timeout != 0 ? s->ctx->timeout : SSL_SESSION_TIMEOUT_DEFAULT;
    session->peer = peer_chain_keep(s->peer);
    SSL_SESSION_free(s->ticket_session);
    s->ticket_session = session;
    int (*callback)(SSL *, SSL_SESSION *) = s->ctx->new_session_callback;
    if (callback != NULL && SSL_SESSION_up_ref(session) && callback(s, session) == 0) {
        // The callback kept no reference.
        SSL_SESSION_free(session);
    }
    return 1;
}

SSL_SESSION *SSL_get1_session(SSL *ssl) {
    if (ssl->ticket_session == NULL || !SSL_SESSION_up_ref(ssl->ticket_session)) {
        return NULL;
    }
    return ssl->ticket_session;
}

SSL_SESSION *session_current(const SSL *s) {
    if (s->ticket_session != NULL) {
        return s->ticket_session;
    }
    // OpenSSL's client makes a new session, which the layer does not,
    // when its server declines the ticket.
    if (s->report != NULL && ch_psk_selected(s->report) == 0) {
        return NULL;
    }
    return s->offered;
}

void session_mark_not_resumable(SSL *s) {
    SSL_SESSION *session = session_current(s);
    if (session != NULL) {
        session->not_resumable = 1;
    }
}

void session_mark_resumed(SSL *s) {
    if (s->role == SSL_ROLE_CLIENT && s->offered != NULL && ch_psk_selected(s->report) != 0 &&
        (s->ctx->session_cache_mode & SSL_SESS_CACHE_CLIENT) != 0) {
        s->offered->not_resumable = 1;
    }
}

SSL_SESSION *SSL_get_session(const SSL *ssl) {
    return session_current(ssl);
}

int SSL_set_session(SSL *to, SSL_SESSION *session) {
    if (to->phase != SSL_PHASE_NEW) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED,
                 "SSL_set_session takes an SSL whose handshake has not started");
        return 0;
    }
    if (session != NULL) {
        (void)SSL_SESSION_up_ref(session);
    }
    SSL_SESSION_free(to->offered);
    to->offered = session;
    return 1;
}

int SSL_SESSION_up_ref(SSL_SESSION *ses) {
    return atomic_fetch_add(&ses->references, 1) > 0;
}

void SSL_SESSION_free(SSL_SESSION *ses) {
    if (ses == NULL || atomic_fetch_sub(&ses->references, 1) > 1) {
        return;
    }
    peer_chain_free(ses->peer);
    OPENSSL_clear_free(ses, sizeof *ses);
}

void SSL_CTX_sess_set_new_cb(SSL_CTX *ctx, int (*new_session_cb)(SSL *ssl, SSL_SESSION *sess)) {
    ctx->new_session_callback = new_session_cb;
}

long SSL_SESSION_get_timeout(const SSL_SESSION *s) {
    return s->timeout;
}

int SSL_SESSION_is_resumable(const SSL_SESSION *s) {
    // Each session of the layer holds a ticket: a connection gives none
    // before one arrives, and d2i_SSL_SESSION refuses bytes without one.
    return s != NULL && !s->not_resumable;
}
