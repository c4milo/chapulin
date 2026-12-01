// Resumption over chapulin's tickets. Contract in openssl/ssl.h.
//
// chapulin hands a client each ticket its server sends (ticket.h). The
// SSL keeps the newest in its own storage, so a read that receives a
// ticket allocates nothing, and SSL_get1_session copies it into an
// SSL_SESSION. A ticket holds a PSK, so every copy is wiped when it is
// freed.
#include "ssl_calls.h"

#include "error_queue.h"
#include "host_system.h"

void session_on_ticket(void *io, const ch_ticket *ticket) {
    SSL *s = io;
    if (ch_ticket_save(&s->ticket, ticket) == CH_OK) {
        s->ticket_received_ms = host_milliseconds();
        s->has_ticket = 1;
    }
}

SSL_SESSION *SSL_get1_session(SSL *ssl) {
    if (!ssl->has_ticket) {
        return NULL;
    }
    SSL_SESSION *session = OPENSSL_malloc(sizeof *session);
    if (session == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    atomic_init(&session->references, 1);
    session->ticket = ssl->ticket;
    session->received_ms = ssl->ticket_received_ms;
    session->peer = peer_chain_keep(ssl->peer);
    return session;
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
