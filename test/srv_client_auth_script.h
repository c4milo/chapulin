// The scripted client of test/srv_client_auth_test.c, and the server it
// talks to: the two wires, both configurations, and run_case, which runs
// ch_srv_accept against a client that sends what one script names.
//
// The client is this tree's own client handlers through the server's
// Finished: its ClientHello, its key schedule, and its verification of
// the server's r2 chain under root_p384. What follows the server's
// Finished is built here: the Certificate, the CertificateVerify and the
// Finished of RFC 9846 §4.5.1, §4.5.2 and §4.5.3.
//
// Included by test/srv_client_auth_test.c alone, after its CHECK macro and
// test/webpki_r2_chain.h.
#ifndef CH_TEST_SRV_CLIENT_AUTH_SCRIPT_H
#define CH_TEST_SRV_CLIENT_AUTH_SCRIPT_H

// One direction of the connection: the bytes one end sent and how many
// of them the other end has read.
#define WIRE_MAX 32768
typedef struct {
    uint8_t bytes[WIRE_MAX];
    size_t len;
    size_t off;
} wire;

static wire to_server;
static wire to_client;

static int put(wire *w, const uint8_t *p, size_t n) {
    if (w->len + n > sizeof w->bytes) {
        return -1;
    }
    memcpy(w->bytes + w->len, p, n);
    w->len += n;
    return 0;
}

// Hands over what was sent and not yet read, and -1 once nothing is
// left, which a blocking driver takes as the end of the connection.
static int take(wire *w, uint8_t *p, size_t n) {
    size_t left = w->len - w->off;
    if (left == 0) {
        return -1;
    }
    size_t count = n < left ? n : left;
    memcpy(p, w->bytes + w->off, count);
    w->off += count;
    return (int)count;
}

static int send_to_server(void *io, const uint8_t *p, size_t n) {
    (void)io;
    return put(&to_server, p, n) == 0 ? (int)n : -1;
}

static int send_to_client(void *io, const uint8_t *p, size_t n) {
    (void)io;
    return put(&to_client, p, n) == 0 ? (int)n : -1;
}

static int read_to_server(void *io, uint8_t *p, size_t n) {
    (void)io;
    return take(&to_server, p, n);
}

static int read_to_client(void *io, uint8_t *p, size_t n) {
    (void)io;
    return take(&to_client, p, n);
}

// What the client sends after the server's Finished. presenting() is the
// client that authenticates, and each case changes one field of it.
typedef struct {
    int send_certificate;    // 0 sends no Certificate message
    size_t list_len;         // 0 sends an empty certificate_list
    uint8_t context_len;     // bytes of certificate_request_context
    int list_extra;          // one byte after the list, outside its length
    int drop_client_purpose; // the leaf's id-kp-clientAuth becomes another purpose
    int send_verify;         // 0 sends no CertificateVerify
    uint16_t scheme;         // the scheme the CertificateVerify names
    int flip_signature;      // one bit of the signature changed
    int server_context;      // signed over the server's context string
    int flip_finished;       // one bit of the Finished changed
    int other_anchors;       // the server trusts another root alone
    uint64_t clock_add;      // seconds the server's clock runs ahead
    int keep_buffer;         // the server's buffer keeps what the last case left
    const ch_crl *crls;      // the server's CRLs, crl_count of them, under crl_scope
    size_t crl_count;
    uint8_t crl_scope;
} script;

// Each end's handshake buffer, at the floor a TRUST=webpki object sets,
// and the longest message the client builds: its Certificate over the r2
// list.
#define SCRIPT_BUF CH_MIN_RXBUF
#define SCRIPT_MESSAGE_MAX 2048

static const uint8_t cookie_key[CH_SRV_COOKIE_KEY_LEN] = {7};
static const uint8_t ticket_key[CH_SRV_TICKET_KEY_LEN] = {9};
static uint8_t srv_buf[SCRIPT_BUF];
static uint8_t cli_buf[SCRIPT_BUF];
static uint8_t buffer[SCRIPT_BUF];
static ch_identity server_identity;
// The server's anchors for its clients: another root first, then the
// root of the r2 chain, so an accepted client reports index 1.
static ch_trust_anchor client_anchor_set[2];
// The r2 corpus list, which the client presents: the leaf and its issuer.
static const uint8_t *r2_list;
static size_t r2_list_len;

static ch_tls_priv server;
static ch_tls_priv cli_t;
static handshake_state cli_h;
static const script *current;
static int answered;
// The CertificateRequest the client read, or no byte when none came.
static uint8_t request[64];
static size_t request_len;
// How many bytes the server had written when its Finished had been read.
static size_t flight_end;

static int r2_identity_ready(void) {
    // webpki_r2_chain.h's helpers for its large leaf, which no case presents.
    (void)r2_large_identity;
    (void)r2_large_pin;
    if (!r2_identity(&server_identity)) {
        return 0;
    }
    // The list follows the handshake header, the empty context and the
    // list's own length: 8 bytes.
    r2_list = webpki_corpus_message_r2 + 8;
    r2_list_len = sizeof webpki_corpus_message_r2 - 8;
    return 1;
}

static script presenting(void) {
    script s;
    memset(&s, 0, sizeof s);
    s.send_certificate = 1;
    s.list_len = r2_list_len;
    s.send_verify = 1;
    s.scheme = SIGALG_ECDSA_P256_SHA256;
    return s;
}

static ch_trust_anchor anchor_of(const webpki_corpus_anchor *a) {
    return (ch_trust_anchor){a->name,        a->name_len,        a->spki, a->spki_len,
                             a->certificate, a->certificate_len, 0};
}

// The server: the r2 identity, tickets on, and the client-certificate
// fields of mode. clock_add moves its clock ahead of the corpus instant.
static void server_config(ch_cfg *cfg, uint8_t mode, uint64_t clock_add) {
    memset(cfg, 0, sizeof *cfg);
    cfg->buf = srv_buf;
    cfg->buf_len = sizeof srv_buf;
    cfg->send = send_to_client;
    cfg->srv.cookie_key = cookie_key;
    cfg->srv.ticket_key = ticket_key;
    cfg->srv.ecdsa_p256 = server_identity;
    test_clock_set(cfg, test_server_seconds(), r2_row()->now_seconds + clock_add);
    cfg->srv.client_auth = mode;
    if (mode == CH_CLIENT_AUTH_NONE) {
        return;
    }
    client_anchor_set[0] = anchor_of(&webpki_corpus_anchors_root_aws_rsa2048[0]);
    client_anchor_set[1] = anchor_of(&webpki_corpus_anchors_root_p384[0]);
    cfg->srv.client_anchors = client_anchor_set;
    cfg->srv.client_anchor_count = 2;
    cfg->peer_chain = buffer;
    cfg->peer_chain_cap = sizeof buffer;
}

static void client_config(ch_cfg *cfg) {
    memset(cfg, 0, sizeof *cfg);
    cfg->buf = cli_buf;
    cfg->buf_len = sizeof cli_buf;
    cfg->send = send_to_server;
    cfg->recv = read_to_client;
    r2_trust(cfg, webpki_corpus_anchors_root_p384, "s3.example.test");
}

// Seals one handshake message under the client's handshake key and puts
// its record on the wire.
static int send_message(const uint8_t *msg, size_t n) {
    static uint8_t record[SCRIPT_MESSAGE_MAX + REC_OVERHEAD];
    size_t out_len = 0;
    if (rec_seal(&cli_t.wr, REC_HANDSHAKE, msg, n, record, sizeof record, &out_len) != 0) {
        return CH_ECAP;
    }
    return put(&to_server, record, out_len) == 0 ? CH_OK : CH_EIO;
}

// Adds a message the client sent to the client's transcript, and sends it.
static int hash_and_send(const uint8_t *msg, size_t n) {
    TRANSCRIPT_UPDATE_CPU(cli_t.cfg.cpu, &cli_t.transcript, msg, n);
    return send_message(msg, n);
}

// The client's Certificate (RFC 9846 §4.5.1) as the script shapes it.
static size_t build_certificate(uint8_t *out, size_t cap, const script *s) {
    wbuf w;
    wb_init(&w, out, cap);
    wb_u8(&w, HS_CERTIFICATE);
    size_t msg = wb_mark(&w, 3);
    wb_u8(&w, s->context_len);
    for (uint8_t i = 0; i < s->context_len; i++) {
        wb_u8(&w, 0x5a);
    }
    size_t list = wb_mark(&w, 3);
    size_t list_at = w.len;
    wb_bytes(&w, r2_list, s->list_len);
    wb_patch24(&w, list);
    if (s->list_extra) {
        wb_u8(&w, 0);
    }
    wb_patch24(&w, msg);
    if (w.err) {
        return 0;
    }
    if (s->drop_client_purpose && s->list_len != 0) {
        // id-kp-clientAuth, 1.3.6.1.5.5.7.3.2, becomes id-kp-codeSigning.
        static const uint8_t oid[] = {0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02};
        for (size_t i = list_at; i + sizeof oid <= w.len; i++) {
            if (memcmp(out + i, oid, sizeof oid) == 0) {
                out[i + sizeof oid - 1] = 0x03;
                break;
            }
        }
    }
    return w.len;
}

// The client's CertificateVerify (RFC 9846 §4.5.2): the r2 leaf key's
// signature over the transcript through the client's Certificate.
static size_t build_certificate_verify(uint8_t *out, size_t cap, const script *s) {
    size_t hash_len = hsr_suite_hash_len(&cli_h);
    uint8_t hash[HKDF_HASH_MAX];
    uint8_t digest[SHA384_LEN];
    uint8_t sig[P256_SIG_MAX];
    size_t sig_len = 0;
    (void)hsr_transcript_hash(&cli_h, hash_len, hash);
    if (s->server_context) {
        hsa_hash_signed_content(0, SIGALG_ECDSA_P256_SHA256, hash, hash_len, digest);
    } else {
        hsa_hash_client_signed_content(0, SIGALG_ECDSA_P256_SHA256, hash, hash_len, digest);
    }
    if (p256_sign(TEST_WIDEMUL, webpki_corpus_server_priv, digest, sig, sizeof sig, &sig_len) !=
        1) {
        return 0;
    }
    if (s->flip_signature) {
        sig[sig_len - 1] ^= 1;
    }
    wbuf w;
    wb_init(&w, out, cap);
    wb_u8(&w, HS_CERTIFICATE_VERIFY);
    size_t msg = wb_mark(&w, 3);
    wb_u16(&w, s->scheme);
    wb_u16(&w, (uint16_t)sig_len);
    wb_bytes(&w, sig, sig_len);
    wb_patch24(&w, msg);
    return w.err ? 0 : w.len;
}

// Reads the server's CertificateRequest where the script's server sends
// one, keeps its bytes and adds it to the client's transcript.
static int read_request(void) {
    uint8_t type = 0;
    const uint8_t *raw = NULL;
    size_t raw_len = 0;
    int rc = hsr_next_msg(&cli_h, &type, &raw, &raw_len);
    if (rc != CH_OK) {
        return rc;
    }
    if (type != HS_CERTIFICATE_REQUEST || raw_len > sizeof request) {
        return CH_EPROTO;
    }
    memcpy(request, raw, raw_len);
    request_len = raw_len;
    TRANSCRIPT_UPDATE_CPU(cli_t.cfg.cpu, &cli_t.transcript, raw, raw_len);
    return CH_OK;
}

// The client's own handlers through the server's Finished.
static int read_server_flight(void) {
    server_hello_info info;
    int rc = hsf_read_server_hello(&cli_h, &info);
    if (rc == CH_OK) {
        rc = hsf_accept_server_hello(&cli_h, &info);
    }
    if (rc == CH_OK) {
        rc = hsf_derive_handshake_secrets(&cli_h, &info);
    }
    if (rc != CH_OK) {
        return rc;
    }
    rec_dir_init(&cli_t.rd, cli_h.s_hs);
    rec_dir_init(&cli_t.wr, cli_h.c_hs);
    cli_h.encrypted = 1;
    cli_t.keys = 1;
    rc = hsf_read_encrypted_extensions(&cli_h);
    if (rc == CH_OK && server.cfg.srv.client_auth != CH_CLIENT_AUTH_NONE) {
        rc = read_request();
    }
    if (rc == CH_OK) {
        rc = hsa_server_auth(&cli_h);
    }
    if (rc == CH_OK) {
        rc = hsf_read_finished(&cli_h);
    }
    flight_end = to_client.len;
    return rc;
}

// The client's answer: the messages the script names, then its Finished.
static int answer_flight(void) {
    static uint8_t msg[SCRIPT_MESSAGE_MAX];
    const script *s = current;
    int rc = read_server_flight();
    // The script writes its own answer to the request, so hsf_complete
    // writes no empty Certificate of its own.
    cli_h.certificate_requested = 0;
    if (rc == CH_OK && s->send_certificate) {
        size_t n = build_certificate(msg, sizeof msg, s);
        rc = n != 0 ? hash_and_send(msg, n) : CH_ECAP;
    }
    if (rc == CH_OK && s->send_verify) {
        size_t n = build_certificate_verify(msg, sizeof msg, s);
        rc = n != 0 ? hash_and_send(msg, n) : CH_ECAP;
    }
    if (rc != CH_OK) {
        return rc;
    }
    uint8_t finished[HSF_LAST_FLIGHT_MAX] = {0};
    size_t n = hsf_complete(&cli_h, finished);
    if (s->flip_finished) {
        finished[n - 1] ^= 1;
    }
    return send_message(finished, n);
}

// The server's recv. The first time it finds nothing to read, which is
// when it waits for the client's answer to its flight, the client answers.
static int server_recv(void *io, uint8_t *p, size_t n) {
    if (to_server.off == to_server.len && !answered) {
        answered = 1;
        if (answer_flight() != CH_OK) {
            return -1;
        }
    }
    return read_to_server(io, p, n);
}

// Runs ch_srv_accept under mode against the client of s. Returns what the
// call returned, with the session in server.
static int run_case(const script *s, uint8_t mode) {
    ch_cfg ccfg;
    ch_cfg scfg;
    memset(&to_server, 0, sizeof to_server);
    memset(&to_client, 0, sizeof to_client);
    if (!s->keep_buffer) {
        memset(buffer, 0xa5, sizeof buffer);
    }
    answered = 0;
    request_len = 0;
    flight_end = 0;
    current = s;
    client_config(&ccfg);
    memset(&cli_t, 0, sizeof cli_t);
    memset(&cli_h, 0, sizeof cli_h);
    cli_t.cfg = ccfg;
    cli_t.now_seconds = cfg_clock_read(&ccfg);
    cli_t.peer_limit = CH_TX_PT;
    cli_t.alpn_selected = CH_ALPN_NONE;
    cli_h.t = &cli_t;
    cli_h.alert = ALERT_DECODE_ERROR;
    cli_h.record_size_limit = 0x4001; // the most a record_size_limit names (RFC 8449 §4)
    hsf_begin(&cli_h);
    static uint8_t hello[SCRIPT_MESSAGE_MAX + REC_HDR];
    size_t n = hsf_build_client_hello(&cli_h, hello + REC_HDR, sizeof hello - REC_HDR);
    CHECK(n > 0);
    hello[0] = REC_HANDSHAKE;
    hello[1] = 0x03;
    hello[2] = 0x01;
    hello[3] = (uint8_t)(n >> 8);
    hello[4] = (uint8_t)n;
    CHECK(put(&to_server, hello, REC_HDR + n) == 0);

    server_config(&scfg, mode, s->clock_add);
    scfg.recv = server_recv;
    if (s->other_anchors) {
        scfg.srv.client_anchor_count = 1;
    }
    scfg.srv.client_crls = s->crls;
    scfg.srv.client_crl_count = s->crl_count;
    scfg.srv.client_crl_scope = s->crl_scope;
    return ch_srv_accept(tls_public(&server), &scfg);
}

// Whether the server wrote a record after its Finished: the one
// NewSessionTicket a session with tickets on sends once it is connected.
static int server_wrote_after_flight(void) {
    return to_client.len > flight_end;
}

// The SHA-256 of the r2 leaf's SubjectPublicKeyInfo.
static void r2_leaf_key_hash(uint8_t out[SHA256_LEN]) {
    webpki_cert leaf;
    uint8_t alert = ALERT_BAD_CERTIFICATE;
    memset(out, 0, SHA256_LEN);
    if (webpki_parse_certificate(r2_chain[0].der, r2_chain[0].len, WEBPKI_ARM_CLIENT_LEAF, &leaf,
                                 &alert) != CH_OK) {
        failures++;
        (void)fprintf(stderr, "FAIL the r2 leaf does not parse under the client arm\n");
        return;
    }
    sha256 s;
    sha256_init(&s);
    sha256_update(&s, leaf.spki_tlv, leaf.spki_tlv_len);
    sha256_final(&s, out);
}

#endif
