// The chain differential's refused list (test/diff_webpki_chain.h): the
// certificates of a case whose values webpki_values_ok refuses, which the
// spec takes as its values check (docs/decisions.md 262). They sit in a
// header of their own so that file stays under the 500 lines lint-size
// holds. Included by that file alone, before diff_webpki_client_chain.h.
#ifndef CH_DIFF_WEBPKI_CHAIN_REFUSED_H
#define CH_DIFF_WEBPKI_CHAIN_REFUSED_H

// Adds cert to the refused list at out when webpki_values_ok refuses it.
// Returns the characters the list holds.
static size_t diff_chain_refused_add(char *out, size_t at, const uint8_t *cert, size_t cert_len) {
    if (cert_len == 0 || webpki_values_ok(cert, cert_len)) {
        return at;
    }
    if (at > 0) {
        out[at++] = ',';
    }
    return at + hex_encode(out + at, cert, cert_len);
}

// The certificates whose values webpki_values_ok refuses, as the ops spell
// them: "-" for none, else certificates in hex joined by commas. It reads
// each entry the list frames, up to the first framing that fails, and each
// anchor's certificate. The model takes the values check as this list
// (docs/decisions.md 262). Returns the characters written.
static size_t diff_chain_refused_hex(char *out, const diff_chain_case *c) {
    size_t at = 0;
    rbuf r;
    rb_init(&r, c->list, c->list_len);
    for (size_t i = 0; i < DIFF_CHAIN_ENTRIES && rb_left(&r) > 0; i++) {
        size_t cert_len = rb_u24(&r);
        const uint8_t *cert = rb_bytes(&r, cert_len);
        size_t extensions_len = rb_u16(&r);
        (void)rb_bytes(&r, extensions_len);
        if (cert == NULL || r.err) {
            break;
        }
        at = diff_chain_refused_add(out, at, cert, cert_len);
    }
    for (size_t i = 0; i < c->anchor_count; i++) {
        at = diff_chain_refused_add(out, at, c->anchors[i].certificate,
                                    c->anchors[i].certificate_len);
    }
    if (at == 0) {
        out[at++] = '-';
    }
    out[at] = '\0';
    return at;
}

#endif
