// A server's ALPN callback, and SSL_select_next_proto. Contracts in
// openssl/ssl_ctx.h, openssl/ssl.h and ssl_calls.h.
//
// chapulin's server asks its caller to choose from the client's list
// (srv_cfg.h, choose_alpn), and holds the choice to that list itself.
// This file carries the program's callback to that call and back. It
// decides nothing about the choice.
#include "ssl_calls.h"

#include <string.h>

// The most bytes one ProtocolName is long (RFC 7301 §3.1), and so the
// most its wire form is: the name behind its length byte.
#define NAME_LEN_MAX 255
#define NAME_WIRE_LEN_MAX (1 + NAME_LEN_MAX)

void SSL_CTX_set_alpn_select_cb(SSL_CTX *ctx, SSL_CTX_alpn_select_cb_func cb, void *arg) {
    ctx->alpn_select_cb = cb;
    ctx->alpn_select_arg = arg;
}

// Keeps a copy of the name the callback selected, as the list of this
// SSL, and points *choice at it. The callback's bytes may be the
// client's own, which live for the call alone, and chapulin's session
// reads the choice until it ends.
//
// A name that the SSL's list does not take, of no byte or of more than
// CH_ALPN_NAME_MAX, is given to chapulin as it came. chapulin refuses
// such a choice before it reads a byte of it, and fails the handshake
// (srv_cfg.h).
static void keep_choice(SSL *s, const unsigned char *name, unsigned char name_len,
                        const ch_alpn_protocol **choice) {
    uint8_t wire[NAME_WIRE_LEN_MAX];
    wire[0] = name_len;
    if (name != NULL && name_len != 0) {
        memcpy(wire + 1, name, name_len);
    }
    if (name != NULL && name_len != 0 && alpn_list_set(&s->alpn, wire, (size_t)name_len + 1)) {
        (void)alpn_list_names(&s->alpn, s->alpn_names);
    } else {
        s->alpn_names[0].name = name;
        s->alpn_names[0].name_len = name_len;
    }
    *choice = &s->alpn_names[0];
}

int alpn_choose(void *io, const uint8_t *offered, size_t offered_len,
                const ch_alpn_protocol **choice) {
    SSL *s = io;
    const unsigned char *name = NULL;
    unsigned char name_len = 0;
    int answer = s->ctx->alpn_select_cb(s, &name, &name_len, offered, (unsigned int)offered_len,
                                        s->ctx->alpn_select_arg);
    if (answer == SSL_TLSEXT_ERR_NOACK) {
        return 0; // no protocol, as with no callback
    }
    if (answer != SSL_TLSEXT_ERR_OK) {
        return 1; // chapulin ends the handshake with no_application_protocol
    }
    keep_choice(s, name, name_len, choice);
    return 0;
}

// One whole entry of a list in wire form: its name, and its length
// through the return value. Returns -1 where the list holds no whole
// entry at *off. Advances *off past the entry it gave.
static int entry_next(const unsigned char *list, unsigned int list_len, unsigned int *off,
                      const unsigned char **name) {
    if (list == NULL || *off >= list_len) {
        return -1;
    }
    unsigned int name_len = list[*off];
    if (name_len > list_len - *off - 1) {
        return -1;
    }
    *name = list + *off + 1;
    *off += 1 + name_len;
    return (int)name_len;
}

// 1 when the list holds the name as a whole entry.
static int list_holds(const unsigned char *list, unsigned int list_len, const unsigned char *name,
                      int name_len) {
    unsigned int off = 0;
    const unsigned char *entry = NULL;
    for (int entry_len = entry_next(list, list_len, &off, &entry); entry_len >= 0;
         entry_len = entry_next(list, list_len, &off, &entry)) {
        if (entry_len == name_len && memcmp(entry, name, (size_t)name_len) == 0) {
            return 1;
        }
    }
    return 0;
}

int SSL_select_next_proto(unsigned char **out, unsigned char *outlen, const unsigned char *server,
                          unsigned int server_len, const unsigned char *client,
                          unsigned int client_len) {
    unsigned int off = 0;
    const unsigned char *name = NULL;
    int name_len = entry_next(client, client_len, &off, &name);
    if (name_len <= 0) {
        *out = NULL;
        *outlen = 0;
        return OPENSSL_NPN_NO_OVERLAP;
    }
    // The answer where no name is on both lists: the client's first.
    *out = (unsigned char *)name;
    *outlen = (unsigned char)name_len;
    off = 0;
    for (name_len = entry_next(server, server_len, &off, &name); name_len >= 0;
         name_len = entry_next(server, server_len, &off, &name)) {
        if (name_len != 0 && list_holds(client, client_len, name, name_len)) {
            *out = (unsigned char *)name;
            *outlen = (unsigned char)name_len;
            return OPENSSL_NPN_NEGOTIATED;
        }
    }
    return OPENSSL_NPN_NO_OVERLAP;
}
