// The message parsers' contract stubs, for proof/handshake_harness.c: each
// asserts what its own harness proves the parser needs and havocs what the
// parser writes. A header of its own because that harness reached the
// 500-line cap.
#ifndef CH_PROOF_HANDSHAKE_PARSER_STUBS_H
#define CH_PROOF_HANDSHAKE_PARSER_STUBS_H

// Parser contracts (proven in their own harnesses): on success the
// cookie is NULL or points into the caller's message with a bounded
// length — the guarantee read_server_hello's copy relies on. Everything
// else havocs.
int hsp_parse_server_hello(const uint8_t *body, size_t n, server_hello_info *info, int psk_mode) {
    (void)psk_mode;
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(body, n), "sh: body readable");
    __CPROVER_assert(__CPROVER_w_ok(info, sizeof *info), "sh: info writable");
    info->hrr = nondet_int();
    info->version_ok = nondet_int();
    info->have_share = nondet_int();
    info->psk_ok = nondet_int();
    info->seen = nondet_u8();
    fill_nondet(info->server_pub, sizeof info->server_pub);
    if (nondet_u8() & 1) {
        info->cookie = NULL;
        info->cookie_len = 0;
    } else {
        size_t off = nondet_size_t();
        size_t cookie_len = nondet_size_t();
        __CPROVER_assume(off <= n && cookie_len <= n - off && cookie_len <= HSP_COOKIE_MAX);
        info->cookie = body + off;
        info->cookie_len = cookie_len;
    }
    return (nondet_u8() & 1) ? CH_OK : CH_EPROTO;
}

int hsp_parse_encrypted_exts(const uint8_t *body, size_t n, uint16_t *peer_limit, uint8_t *alert) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(body, n), "ee: body readable");
    __CPROVER_assert(__CPROVER_w_ok(peer_limit, sizeof *peer_limit), "ee: limit writable");
    __CPROVER_assert(__CPROVER_w_ok(alert, sizeof *alert), "ee: alert writable");
    *peer_limit = (uint16_t)nondet_size_t();
    fill_nondet(alert, sizeof *alert);
    return (nondet_u8() & 1) ? CH_OK : CH_EPROTO;
}

// The body it reads, the scheme bits it writes on CH_OK alone, and the alert (certrequest_harness).
int hsp_parse_certificate_request(const uint8_t *body, size_t n, uint8_t *offered, uint8_t *alert) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(body, n), "cr: body readable");
    __CPROVER_assert(__CPROVER_w_ok(offered, 1) && __CPROVER_w_ok(alert, 1), "cr: out writable");
    fill_nondet(alert, sizeof *alert);
    uint8_t schemes = nondet_u8() & (HSP_OFFERED_ECDSA_P256 | HSP_OFFERED_RSA_PSS);
    int ok = nondet_u8() & 1;
    *offered = ok ? schemes : *offered;
    return ok ? CH_OK : CH_EPROTO;
}

// On success the list points into the caller's message with a length
// that fits it — the pointer contract the transcript update and the
// coming CA build rest on. certparse_harness.c proves the real parser
// keeps it, on hostile bytes.
int hsp_parse_certificate(const uint8_t *body, size_t n, const uint8_t **list, size_t *list_len,
                          uint8_t *alert) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(body, n), "cert: body readable");
    __CPROVER_assert(__CPROVER_w_ok(list, sizeof *list), "cert: list out writable");
    __CPROVER_assert(__CPROVER_w_ok(list_len, sizeof *list_len), "cert: len out writable");
    __CPROVER_assert(__CPROVER_w_ok(alert, sizeof *alert), "cert: alert writable");
    fill_nondet(alert, sizeof *alert);
    if (nondet_u8() & 1) {
        return CH_EPROTO;
    }
    size_t off = nondet_size_t();
    size_t len = nondet_size_t();
    __CPROVER_assume(off <= n && len <= n - off);
    *list = body + off;
    *list_len = len;
    return CH_OK;
}

// On success the signature points into the caller's message with a
// length that fits it — what check_certificate_verify hands the
// verifier. certparse_harness.c proves the real parser keeps it, on
// hostile bytes.
int hsp_parse_certificate_verify(const uint8_t *body, size_t n, const uint8_t **sig,
                                 size_t *sig_len, uint8_t *alert) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(body, n), "cv: body readable");
    __CPROVER_assert(__CPROVER_w_ok(sig, sizeof *sig), "cv: sig out writable");
    __CPROVER_assert(__CPROVER_w_ok(sig_len, sizeof *sig_len), "cv: len out writable");
    __CPROVER_assert(__CPROVER_w_ok(alert, sizeof *alert), "cv: alert writable");
    fill_nondet(alert, sizeof *alert);
    if (nondet_u8() & 1) {
        return (nondet_u8() & 1) ? CH_EPROTO : CH_EAUTH;
    }
    size_t off = nondet_size_t();
    size_t len = nondet_size_t();
    __CPROVER_assume(off <= n && len <= n - off);
    *sig = body + off;
    *sig_len = len;
    return CH_OK;
}

#endif
