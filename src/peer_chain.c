// The hand-over of the certificates a session verified. Contract in
// peer_chain.h, and ch_peer_certificate's in session_report.h.
#include "peer_chain.h"

// The builds whose ch_cfg holds peer_chain (cfg.h).
#ifdef CH_TRUST_WEBPKI

#include "buf.h"
#include "session.h"
#include "session_convert.h"
#include "session_report.h"

// One CertificateEntry of a certificate_list (RFC 9846 §4.5.1): its
// certificate, and its extensions passed over. Returns 0 where the
// reader holds no whole entry, or one of no certificate byte.
static int list_entry_next(rbuf *list, const uint8_t **der, size_t *der_len) {
    size_t len = rb_u24(list);
    const uint8_t *bytes = rb_bytes(list, len);
    size_t extensions_len = rb_u16(list);
    rb_skip(list, extensions_len);
    if (list->err || bytes == NULL || len == 0) {
        return 0;
    }
    *der = bytes;
    *der_len = len;
    return 1;
}

int peer_chain_keep(const uint8_t *list, size_t list_len, uint8_t path_entries, uint8_t *buffer,
                    size_t buffer_cap) {
    if (buffer_cap == 0) {
        return CH_ECAP;
    }
    buffer[0] = 0; // no certificate, until every byte of the path is in the buffer
    if (path_entries == 0) {
        return CH_EPROTO;
    }
    rbuf r;
    rb_init(&r, list, list_len);
    wbuf w;
    wb_init(&w, buffer, buffer_cap);
    wb_u8(&w, 0);
    for (uint8_t i = 0; i < path_entries; i++) {
        const uint8_t *der = NULL;
        size_t der_len = 0;
        if (!list_entry_next(&r, &der, &der_len)) {
            return CH_EPROTO;
        }
        wb_u24(&w, (uint32_t)der_len);
        wb_bytes(&w, der, der_len);
    }
    if (w.err) {
        return CH_ECAP;
    }
    buffer[0] = path_entries;
    return CH_OK;
}

#ifdef CH_ROLE_SERVER
void peer_chain_keep_none(uint8_t *buffer, size_t buffer_cap) {
    if (buffer_cap != 0) {
        buffer[0] = 0;
    }
}
#endif

int peer_chain_certificate(const uint8_t *buffer, size_t buffer_cap, size_t index,
                           const uint8_t **der, size_t *der_len) {
    rbuf r;
    rb_init(&r, buffer, buffer_cap);
    size_t count = rb_u8(&r);
    if (r.err || index >= count) {
        return CH_EINVAL;
    }
    const uint8_t *bytes = NULL;
    size_t len = 0;
    for (size_t i = 0; i <= index; i++) {
        len = rb_u24(&r);
        bytes = rb_bytes(&r, len);
        if (r.err || bytes == NULL || len == 0) {
            return CH_EINVAL;
        }
    }
    *der = bytes;
    *der_len = len;
    return CH_OK;
}

// 1 when the session wrote the path it verified to cfg.peer_chain: a
// connected session whose server sent a chain and no raw public key, and
// which no PSK authenticated. handshake_auth.c's keep_server_path writes
// the buffer in exactly that handshake, before the server's
// CertificateVerify and Finished verify, and a session connects only
// after both did.
//
// A server's session holds a buffer only where it asks its client for a
// certificate (srv_client_auth.h). It asks in each handshake that no PSK
// authenticated, and srv_read_client_certificate then writes the buffer:
// the client's path, or no certificate for a client that sent none. So
// the same test serves a server's session, whose server_cert_type stays
// CH_CERT_TYPE_X509.
static int path_was_kept(const ch_tls_priv *p) {
    return p->cfg.peer_chain != NULL && p->state == CH_ST_CONNECTED && p->psk_selected == 0 &&
           p->server_cert_type == CH_CERT_TYPE_X509;
}

int ch_peer_certificate(const ch_tls *t, size_t index, const uint8_t **der, size_t *der_len) {
    const ch_tls_priv *p = tls_priv_const(t);
    if (der == NULL || der_len == NULL || !path_was_kept(p)) {
        return CH_EINVAL;
    }
    return peer_chain_certificate(p->cfg.peer_chain, p->cfg.peer_chain_cap, index, der, der_len);
}

#endif // CH_TRUST_WEBPKI
