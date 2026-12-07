// The differential of the walk a server runs over a client's chain
// (webpki.c's webpki_verify_client_chain against
// spec/lean/Spec/Webpki.lean's verifyClientChain, docs/decisions.md 257).
//
// Every case test/diff_webpki_chain.h compares for a server's chain is
// compared here too, under the same anchors, clock and list: each corpus
// and capture row as it stands, and each mutation of its clock, its
// anchors, its entries and its bytes. The walk reads no hostname and no
// pin, so the op carries neither.
//
// The reply carries the verdict's name and, when the chain verified, the
// leaf key the walk copied out and the path it reports:
// "ok <rsa|p256|p384> <key> <path_entries> <anchor_index>", or one of
// "rejected", "expired", "unauthenticated" and "unknown_ca". The C side
// also requires the hash the walk wrote to be the SHA-256 of the leaf's
// SubjectPublicKeyInfo, which it reads again under the client arm.
//
// Included by test/diff_webpki_chain.h above diff_chain_compare, whose
// case type and helpers it uses. spec/lean/Main.lean serves the op:
//   webpki_client_chain <packed clock> <anchors> <list> <refused>
// with <refused> as diff_webpki_chain.h's op spells it.
#ifndef CH_DIFF_WEBPKI_CLIENT_CHAIN_H
#define CH_DIFF_WEBPKI_CLIENT_CHAIN_H

static long diff_client_chain_rows;
static long diff_client_chain_accepted;

// Whether hash is the SHA-256 of the SubjectPublicKeyInfo of the list's
// first certificate.
static int diff_client_chain_hash_ok(const diff_chain_case *c, const uint8_t *hash) {
    rbuf r;
    rb_init(&r, c->list, c->list_len);
    size_t cert_len = rb_u24(&r);
    const uint8_t *cert = rb_bytes(&r, cert_len);
    webpki_cert parsed;
    uint8_t alert = ALERT_BAD_CERTIFICATE;
    uint8_t want[SHA256_LEN];
    if (cert == NULL || webpki_parse_certificate(cert, cert_len, WEBPKI_ARM_CLIENT_LEAF, &parsed,
                                                 &alert) != CH_OK) {
        return 0;
    }
    sha256 s;
    sha256_init(&s);
    sha256_update(&s, parsed.spki_tlv, parsed.spki_tlv_len);
    sha256_final(&s, want);
    return memcmp(want, hash, SHA256_LEN) == 0;
}

// The name of a refusal, from the return code and the alert.
static const char *diff_client_chain_refusal(int rc, uint8_t alert) {
    if (rc == CH_EPROTO) {
        return "rejected";
    }
    if (alert == ALERT_CERTIFICATE_EXPIRED) {
        return "expired";
    }
    return alert == ALERT_UNKNOWN_CA ? "unknown_ca" : "unauthenticated";
}

// The C side: the verdict name, and when the chain verified the leaf key
// and the path.
static void diff_client_chain_c_reply(const diff_chain_case *c, char *reply, size_t cap) {
    ch_trust_anchor anchors[DIFF_CHAIN_ANCHORS];
    webpki_leaf_info leaf;
    uint8_t hash[CH_SPKI_PIN_LEN] = {0};
    uint8_t alert = ALERT_BAD_CERTIFICATE;
    if (c->anchor_count > DIFF_CHAIN_ANCHORS) {
        die("webpki_client_chain: a case over DIFF_CHAIN_ANCHORS anchors");
    }
    for (size_t i = 0; i < c->anchor_count; i++) {
        anchors[i].name = c->anchors[i].name;
        anchors[i].name_len = c->anchors[i].name_len;
        anchors[i].spki = c->anchors[i].spki;
        anchors[i].spki_len = c->anchors[i].spki_len;
        anchors[i].certificate = c->anchors[i].certificate;
        anchors[i].certificate_len = c->anchors[i].certificate_len;
        // Both sides read a client's chain under its own arms whatever the
        // flag says (docs/decisions.md 296), and the rows compare that.
        anchors[i].flags = c->anchors[i].flags;
    }
    const webpki_client_trust trust = {anchors, c->anchor_count, 0};
    memset(&leaf, 0, sizeof leaf);
    int rc = webpki_verify_client_chain(c->list, c->list_len, &trust, c->now_seconds, &leaf, hash,
                                        &alert);
    if (rc != CH_OK) {
        (void)snprintf(reply, cap, "%s", diff_client_chain_refusal(rc, alert));
        return;
    }
    if (leaf.alg > WEBPKI_KEY_P384 || leaf.key_len > CH_WEBPKI_KEY_MAX) {
        die("webpki_client_chain: an accepted chain outside webpki.h's ranges");
    }
    if (!diff_client_chain_hash_ok(c, hash)) {
        die("webpki_client_chain: the hash is not the leaf key's");
    }
    static char key_hex[2 * CH_WEBPKI_KEY_MAX + 1];
    (void)hex_encode(key_hex, leaf.key, leaf.key_len);
    (void)snprintf(reply, cap, "ok %s %s %u %zu", diff_chain_key_names[leaf.alg], key_hex,
                   (unsigned)leaf.path_entries, leaf.anchor_index);
}

static void diff_client_chain_compare(const diff_chain_case *c) {
    static char cmd[DIFF_CHAIN_LINE_MAX];
    static char want[DIFF_CHAIN_REPLY_MAX];
    int at = snprintf(cmd, sizeof cmd, "webpki_client_chain %llu ",
                      (unsigned long long)webpki_pack_seconds(c->now_seconds));
    at += (int)diff_chain_anchors_hex(cmd + at, c);
    cmd[at++] = ' ';
    at += (int)hex_encode(cmd + at, c->list, c->list_len);
    cmd[at++] = ' ';
    (void)diff_chain_refused_hex(cmd + at, c);
    diff_client_chain_c_reply(c, want, sizeof want);
    diff_client_chain_rows++;
    diff_client_chain_accepted += want[0] == 'o';
    expect(cmd, want);
}

#endif
