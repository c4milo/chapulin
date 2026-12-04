// The server's side of ALPN. Contract in srv_alpn.h.
#include "srv_alpn.h"

#ifdef CH_ROLE_SERVER

#include "buf.h"
#include "ct.h"
#include "handshake_message.h"

int srv_alpn_mismatch(const ch_cfg *cfg, const client_hello *ch) {
    return cfg->alpn_count != 0 && (ch->seen & SRV_EXT_ALPN) != 0 &&
           ch->alpn_selected == CH_ALPN_NONE;
}

// Whether the client's list holds this name. The parser held the list to
// RFC 7301 §3.1's syntax, so each entry is one length byte and its name,
// and the reader's bound is the second hold on that. Names are public on
// both sides; ct_memeq is the compare INV-16 admits in a library source.
static int client_listed(const client_hello *ch, const uint8_t *name, size_t name_len) {
    rbuf list;
    rb_init(&list, ch->alpn_list, ch->alpn_list_len);
    while (rb_left(&list) != 0) {
        size_t entry_len = rb_u8(&list);
        const uint8_t *entry = rb_bytes(&list, entry_len);
        if (entry == NULL) {
            return 0;
        }
        if (entry_len == name_len && ct_memeq(entry, name, name_len)) {
            return 1;
        }
    }
    return 0;
}

// Whether the caller's choice is one the session can hold: a name of a
// length a ticket seals, which the client listed.
static int choice_ok(const client_hello *ch, const ch_alpn_protocol *choice) {
    return choice->name != NULL && choice->name_len > 0 && choice->name_len <= CH_ALPN_NAME_MAX &&
           client_listed(ch, choice->name, choice->name_len);
}

int srv_alpn_ask(handshake_state *h, client_hello *ch) {
    ch_tls_priv *t = h->t;
    if (t->cfg.srv.choose_alpn == NULL || (ch->seen & SRV_EXT_ALPN) == 0) {
        return CH_OK;
    }
    const ch_alpn_protocol *choice = NULL;
    int refused = t->cfg.srv.choose_alpn(t->cfg.io, ch->alpn_list, ch->alpn_list_len, &choice);
    // The session asks once. This is its own copy of the pointer.
    t->cfg.srv.choose_alpn = NULL;
    if (refused != 0) {
        h->alert = ALERT_NO_APPLICATION_PROTOCOL;
        return CH_EPROTO;
    }
    if (choice == NULL) {
        return CH_OK;
    }
    if (!choice_ok(ch, choice)) {
        h->alert = ALERT_INTERNAL_ERROR;
        return CH_EIO;
    }
    t->cfg.alpn_protocols = choice;
    t->cfg.alpn_count = 1;
    ch->alpn_selected = 0;
    return CH_OK;
}

#endif // CH_ROLE_SERVER
