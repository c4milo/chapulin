// The certificates of the peer: SSL_get0_peer_certificate and
// SSL_get1_peer_certificate. Contracts in openssl/ssl.h and ssl_calls.h.
//
// chapulin's session verified the certificates and copied them to the
// room the layer gave it (webpki_cfg.h, peer_chain): a server's for a
// client, and a client's for a server that asked for them. The layer
// copies them once, when the handshake is complete, and reads the room
// no more.
#include "ssl_calls.h"

#include "error_queue.h"

// RFC 9846 §6.2's internal_error: the alert of a failure that is this
// side's own.
#define ALERT_INTERNAL_ERROR 80

int peer_take(SSL *s) {
    int failed = 0;
    peer_chain *chain = peer_chain_read(s->report, &failed);
    // No call reads the room after this one: the session's copy of the
    // pointer stays, and ch_peer_certificate is called nowhere else.
    OPENSSL_free(s->peer_room);
    s->peer_room = NULL;
    if (failed) {
        failure_alert(s, ALERT_INTERNAL_ERROR);
        return failure_refuse(s, ERR_R_INTERNAL_ERROR,
                              "the layer could not keep the peer's certificates");
    }
    if (chain == NULL && s->offered != NULL && ch_psk_selected(s->report) != 0) {
        // A ticket resumed the session, so the server sent no
        // certificate. The connection reports the ones of the handshake
        // that gave the ticket, as OpenSSL does.
        chain = peer_chain_keep(s->offered->peer);
    }
    s->peer = chain;
    return 1;
}

X509 *SSL_get0_peer_certificate(const SSL *s) {
    return s->peer != NULL ? s->peer->certificates[0] : NULL;
}

STACK_OF(X509) * SSL_get_peer_cert_chain(const SSL *s) {
    return s->peer != NULL ? (STACK_OF(X509) *)s->peer->stack : NULL;
}

STACK_OF(X509) * SSL_get0_verified_chain(const SSL *s) {
    return SSL_get_peer_cert_chain(s);
}

X509 *SSL_get1_peer_certificate(const SSL *s) {
    X509 *leaf = SSL_get0_peer_certificate(s);
    if (leaf != NULL) {
        (void)X509_up_ref(leaf);
    }
    return leaf;
}
