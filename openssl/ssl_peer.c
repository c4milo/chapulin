// The certificates of the peer: SSL_get0_peer_certificate and
// SSL_get1_peer_certificate. Contracts in openssl/ssl.h and ssl_calls.h.
//
// chapulin's session verified the certificates and copied them to the
// buffer the layer gave it (webpki_cfg.h, peer_chain): a server's for a
// client, and a client's for a server that asked for them. The layer
// copies them once, when the handshake is complete, and reads the buffer
// no more.
#include "ssl_calls.h"

#include "error_queue.h"

// RFC 9846 §6.2's internal_error: the alert of a failure that is this
// side's own. The alerts OpenSSL sends for a peer's certificate that
// d2i_X509 refuses: bad_certificate from a client, and decode_error from
// a server.
#define ALERT_INTERNAL_ERROR 80
#define ALERT_BAD_CERTIFICATE 42
#define ALERT_DECODE_ERROR 50

// The alert for a failure of peer_chain_read, which queued its reason.
static int failure_alert_of(const SSL *s) {
    if (ERR_GET_REASON(ERR_peek_last_error()) != ERR_R_UNSUPPORTED) {
        return ALERT_INTERNAL_ERROR;
    }
    return s->role == SSL_ROLE_SERVER ? ALERT_DECODE_ERROR : ALERT_BAD_CERTIFICATE;
}

int peer_take(SSL *s) {
    int failed = 0;
    peer_chain *chain = peer_chain_read(s->report, &failed);
    // No call reads the buffer after this one: the session's copy of the
    // pointer stays, and ch_peer_certificate is called nowhere else.
    OPENSSL_free(s->peer_buffer);
    s->peer_buffer = NULL;
    if (failed) {
        // chapulin's walk takes a few certificates that OpenSSL's decoder
        // refuses (x509_from_der), and the connection ends where
        // OpenSSL's would.
        int alert = failure_alert_of(s);
        failure_alert(s, alert);
        return failure_refuse(
            s, alert == ALERT_INTERNAL_ERROR ? ERR_R_INTERNAL_ERROR : ERR_R_UNSUPPORTED,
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
