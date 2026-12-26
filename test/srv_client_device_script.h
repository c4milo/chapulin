// The scripted client of test/srv_client_device_test.c, and the server it
// talks to: the two wires, both configurations, and run_case, which runs
// ch_srv_accept against a client that sends what one script names.
//
// The client is this tree's own client handlers through the server's
// Finished: its ClientHello, its key schedule, and its check of the
// server's CertificateVerify under the pinned RSA modulus. What follows
// the server's Finished is built here: the Certificate, the
// CertificateVerify and the Finished of RFC 9846 §4.5.1, §4.5.2 and
// §4.5.3. The certificates are test/x509_client_vectors.h's, which OpenSSL
// issued, and the client signs with the key of their leaves.
//
// Included by test/srv_client_device_test.c alone, after its CHECK macro
// and test/x509_client_vectors.h.
#ifndef CH_TEST_SRV_CLIENT_DEVICE_SCRIPT_H
#define CH_TEST_SRV_CLIENT_DEVICE_SCRIPT_H

// One direction of the connection: the bytes one end sent and how many
// of them the other end has read.
#define WIRE_MAX 16384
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

// One certificate of the list a client presents.
typedef struct {
    const uint8_t *der;
    size_t len;
} script_cert;

// The key that signs a client's CertificateVerify: the key of the P-256
// leaves, the key of the RSA leaves, or a P-256 key that no certificate
// holds.
#define KEY_P256 1
#define KEY_RSA 2
#define KEY_OTHER_P256 3

#define SCRIPT_CERTS_MAX 3

// The server's device arm, and what the client sends after the server's
// Finished. under_ca_key() and under_pins() are clients that authenticate,
// and each case changes one field of one.
typedef struct {
    const uint8_t *ca_key; // the key of the clients' CA, its length and its algorithm
    size_t ca_key_len;
    uint8_t ca_algorithm;
    const uint8_t *pins; // pin_count pins of CH_SPKI_PIN_LEN bytes each
    size_t pin_count;
    int own_answer;       // the client's own handlers answer the request, with no certificate
    int send_certificate; // 0 sends no Certificate message
    script_cert certs[SCRIPT_CERTS_MAX];
    size_t cert_count;     // 0 sends an empty certificate_list
    int entry_extension;   // the first entry carries an extensions vector of one byte
    int context_byte;      // the certificate_request_context holds one byte
    int send_verify;       // 0 sends no CertificateVerify
    uint8_t key;           // the key that signs, a KEY_ value
    uint16_t scheme;       // the scheme the CertificateVerify names
    int signature_len_add; // added to the length the signature's 2-byte length names
    int flip_signature;    // one bit of the signature changed
    int server_context;    // signed over the server's context string
    int flip_finished;     // one bit of the Finished changed
} script;

// The server's handshake buffer: it holds the longest Certificate message
// either CA key admits, 3,112 bytes for an RSA key (srv_cfg.h). The
// longest message the client builds is its Certificate over two RSA
// certificates.
#define SCRIPT_SERVER_BUF 4096
#define SCRIPT_MESSAGE_MAX 4096
// An RSA-3072 signature is 384 bytes.
#define SCRIPT_SIG_MAX 512
// The server's clock, which its tickets read: an instant in 2027.
#define SCRIPT_NOW 1800000000ULL

// One certificate the server's chain names: valid DER that nothing here
// parses, because the client pins the server's RSA modulus.
static const uint8_t server_cert_der[4] = {0x30, 0x02, 0x05, 0x00};
static const ch_cert server_chain[1] = {
    {server_cert_der, sizeof server_cert_der}
};
static const uint8_t cookie_key[CH_SRV_COOKIE_KEY_LEN] = {7};
static const uint8_t ticket_key[CH_SRV_TICKET_KEY_LEN] = {9};
static ch_rsa_priv server_rsa_key;
static uint8_t srv_buf[SCRIPT_SERVER_BUF];
static uint8_t cli_buf[CH_MIN_RXBUF];

// The keys of the vectors' leaves, which the client signs with, and a
// P-256 scalar that is the key of no certificate.
static uint8_t leaf_p256_priv[P256_PRIV_LEN];
static ch_rsa_priv leaf_rsa_priv;
static const uint8_t other_p256_priv[P256_PRIV_LEN] = {0x11, 0x22, 0x33, 0x44};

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

// Reads the leaves' private keys from the PEM files the generator wrote,
// through the calls an operator reads a key file with.
static int client_keys_ready(void) {
    uint8_t pub[64];
    if (ch_p256_key_from_pem(TEST_SESSION_CPU, clientv_leaf_p256_key_pem,
                             sizeof clientv_leaf_p256_key_pem, NULL, 0, leaf_p256_priv,
                             pub) != CH_OK ||
        memcmp(pub, clientv_leaf_p256_key, sizeof pub) != 0) {
        return 0;
    }
    if (ch_rsa_key_from_pem(TEST_SESSION_CPU, clientv_leaf_rsa_key_pem,
                            sizeof clientv_leaf_rsa_key_pem, NULL, 0, &leaf_rsa_priv) != CH_OK) {
        return 0;
    }
    return leaf_rsa_priv.n_len == sizeof clientv_leaf_rsa_key &&
           memcmp(leaf_rsa_priv.n, clientv_leaf_rsa_key, sizeof clientv_leaf_rsa_key) == 0;
}

// A client that presents the leaf of algorithm and signs with its key.
static script presenting(uint8_t algorithm) {
    script s;
    memset(&s, 0, sizeof s);
    s.send_certificate = 1;
    s.send_verify = 1;
    s.cert_count = 1;
    if (algorithm == CH_CLIENT_CA_ECDSA_P256) {
        s.certs[0] = (script_cert){clientv_leaf_p256, sizeof clientv_leaf_p256};
        s.key = KEY_P256;
        s.scheme = SIGALG_ECDSA_P256_SHA256;
    } else {
        s.certs[0] = (script_cert){clientv_leaf_rsa, sizeof clientv_leaf_rsa};
        s.key = KEY_RSA;
        s.scheme = SIGALG_RSA_PSS_RSAE_SHA256;
    }
    return s;
}

// That client, before a server that names the key of the clients' CA of
// the same algorithm and no pin.
static script under_ca_key(uint8_t algorithm) {
    script s = presenting(algorithm);
    s.ca_algorithm = algorithm;
    if (algorithm == CH_CLIENT_CA_ECDSA_P256) {
        s.ca_key = clientv_ca_p256;
        s.ca_key_len = sizeof clientv_ca_p256;
    } else {
        s.ca_key = clientv_ca_rsa;
        s.ca_key_len = sizeof clientv_ca_rsa;
    }
    return s;
}

// That client, before a server that names pins and no CA key.
static script under_pins(uint8_t algorithm, const uint8_t *pins, size_t pin_count) {
    script s = presenting(algorithm);
    s.pins = pins;
    s.pin_count = pin_count;
    return s;
}

// The server: the RSA identity whose modulus the client pins, tickets on,
// and the device arm of s under mode.
// The buffer where the server keeps the key of its client's leaf (srv_cfg.h).
static ch_client_leaf script_client_leaf;

static void server_config(ch_cfg *cfg, const script *s, uint8_t mode) {
    test_cfg_clear(cfg);
    cfg->buf = srv_buf;
    cfg->buf_len = sizeof srv_buf;
    cfg->send = send_to_client;
    cfg->srv.cookie_key = cookie_key;
    cfg->srv.ticket_key = ticket_key;
    test_clock_set(cfg, test_server_seconds(), SCRIPT_NOW);
    test_rsa_sign_key_2048(&server_rsa_key);
    cfg->srv.rsa_pss.chain = server_chain;
    cfg->srv.rsa_pss.chain_count = 1;
    cfg->srv.rsa_pss.priv = &server_rsa_key;
    cfg->srv.rsa_pss.priv_len = sizeof server_rsa_key;
    cfg->srv.rsa_pss.pub = rsa_sign_2048_n;
    cfg->srv.rsa_pss.pub_len = sizeof rsa_sign_2048_n;
    cfg->srv.client_auth = mode;
    cfg->srv.client_ca_key = s->ca_key;
    cfg->srv.client_ca_key_len = s->ca_key_len;
    cfg->srv.client_ca_algorithm = s->ca_algorithm;
    cfg->srv.client_pins = s->pins;
    cfg->srv.client_pin_count = s->pin_count;
    if (s->ca_key != NULL || s->pins != NULL) {
        cfg->srv.client_leaf = &script_client_leaf;
    }
}

static void client_config(ch_cfg *cfg) {
    test_cfg_clear(cfg);
    cfg->buf = cli_buf;
    cfg->buf_len = sizeof cli_buf;
    cfg->send = send_to_server;
    cfg->recv = read_to_client;
    cfg->server_pubkey = rsa_sign_2048_n;
    cfg->server_pubkey_len = sizeof rsa_sign_2048_n;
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

// The client's Certificate (RFC 9846 §4.5.1) as the script shapes it: its
// context, then one CertificateEntry for each certificate.
static size_t build_certificate(uint8_t *out, size_t cap, const script *s) {
    wbuf w;
    wb_init(&w, out, cap);
    wb_u8(&w, HS_CERTIFICATE);
    size_t msg = wb_mark(&w, 3);
    wb_u8(&w, s->context_byte ? 1 : 0);
    if (s->context_byte) {
        wb_u8(&w, 0x5a);
    }
    size_t list = wb_mark(&w, 3);
    for (size_t i = 0; i < s->cert_count; i++) {
        size_t entry = wb_mark(&w, 3);
        wb_bytes(&w, s->certs[i].der, s->certs[i].len);
        wb_patch24(&w, entry);
        if (i == 0 && s->entry_extension) {
            wb_u16(&w, 1);
            wb_u8(&w, 0);
        } else {
            wb_u16(&w, 0);
        }
    }
    wb_patch24(&w, list);
    wb_patch24(&w, msg);
    return w.err ? 0 : w.len;
}

// The SHA-256 of the content a CertificateVerify signs (RFC 9846 §4.4.3):
// 64 bytes of 0x20, the context string of the signer, a zero byte, and
// the transcript hash. The test writes the content itself, so the digest
// is not the library's.
static void signed_digest(const script *s, const uint8_t *hash, size_t hash_len,
                          uint8_t digest[SHA256_LEN]) {
    static const char client_context[] = "TLS 1.3, client CertificateVerify";
    static const char server_context[] = "TLS 1.3, server CertificateVerify";
    uint8_t pad[64];
    memset(pad, 0x20, sizeof pad);
    const char *context = s->server_context ? server_context : client_context;
    sha256 ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, pad, sizeof pad);
    // Each string's terminator is the zero byte that follows the context.
    sha256_update(&ctx, (const uint8_t *)context, sizeof client_context);
    sha256_update(&ctx, hash, hash_len);
    sha256_final(&ctx, digest);
}

// The signature over digest under the script's key. Returns 1 or 0.
static int sign_digest(const script *s, const uint8_t digest[SHA256_LEN], uint8_t *sig, size_t cap,
                       size_t *sig_len) {
    if (s->key == KEY_RSA) {
        // Fixed bytes in the place of drawn ones: a test signature repeats.
        static const uint8_t salt[RSA_PSS_SALT_LEN] = {0x5a};
        static const uint8_t blind[RSA_BLIND_LEN] = {0x3c};
        return rsa_pss_sign(0, &leaf_rsa_priv, digest, salt, blind, sig, cap, sig_len);
    }
    const uint8_t *priv = s->key == KEY_OTHER_P256 ? other_p256_priv : leaf_p256_priv;
    return TEST_P256_SIGN(priv, digest, sig, cap, sig_len);
}

// The client's CertificateVerify (RFC 9846 §4.5.2): the signature of the
// script's key over the transcript through the client's Certificate.
static size_t build_certificate_verify(uint8_t *out, size_t cap, const script *s) {
    size_t hash_len = hsr_suite_hash_len(&cli_h);
    uint8_t hash[HKDF_HASH_MAX];
    uint8_t digest[SHA256_LEN];
    uint8_t sig[SCRIPT_SIG_MAX];
    size_t sig_len = 0;
    (void)hsr_transcript_hash(&cli_h, hash_len, hash);
    signed_digest(s, hash, hash_len, digest);
    if (sign_digest(s, digest, sig, sizeof sig, &sig_len) != 1) {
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
    wb_u16(&w, (uint16_t)((int)sig_len + s->signature_len_add));
    wb_bytes(&w, sig, sig_len);
    wb_patch24(&w, msg);
    return w.err ? 0 : w.len;
}

// Reads the server's CertificateRequest, keeps its bytes and adds it to
// the client's transcript.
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

// The client's own handlers through the server's Finished. A script with
// own_answer leaves the request to hsa_server_auth, which then records
// that the server asked.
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
    if (rc == CH_OK && server.cfg.srv.client_auth != CH_CLIENT_AUTH_NONE && !current->own_answer) {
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
// hsf_complete writes the Finished, and before it the empty Certificate
// of a client whose own handlers read the request.
static int answer_flight(void) {
    static uint8_t msg[SCRIPT_MESSAGE_MAX];
    const script *s = current;
    int rc = read_server_flight();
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

// The client's session and handshake state, set up as ch_connect sets up
// its own before the first handler runs, and its ClientHello on the wire.
static void queue_client_hello(void) {
    static uint8_t hello[SCRIPT_MESSAGE_MAX + REC_HDR];
    ch_cfg ccfg;
    client_config(&ccfg);
    memset(&cli_t, 0, sizeof cli_t);
    memset(&cli_h, 0, sizeof cli_h);
    cli_t.cfg = ccfg;
#ifdef CH_CPU_RUNTIME
    tlsi_record_cpu(&cli_t);
#endif
    cli_t.peer_limit = CH_TX_PT;
    cli_t.alpn_selected = CH_ALPN_NONE;
    cli_h.t = &cli_t;
    cli_h.alert = ALERT_DECODE_ERROR;
    cli_h.record_size_limit = (uint16_t)(sizeof cli_buf - REC_HDR - AEAD_TAG);
    hsf_begin(&cli_h);
    size_t n = hsf_build_client_hello(&cli_h, hello + REC_HDR, sizeof hello - REC_HDR);
    CHECK(n > 0);
    hello[0] = REC_HANDSHAKE;
    hello[1] = 0x03;
    hello[2] = 0x01;
    hello[3] = (uint8_t)(n >> 8);
    hello[4] = (uint8_t)n;
    CHECK(put(&to_server, hello, REC_HDR + n) == 0);
}

// Runs ch_srv_accept under mode against the client of s. Returns what the
// call returned, with the session in server.
static int run_case(const script *s, uint8_t mode) {
    ch_cfg scfg;
    memset(&to_server, 0, sizeof to_server);
    memset(&to_client, 0, sizeof to_client);
    answered = 0;
    request_len = 0;
    flight_end = 0;
    current = s;
    queue_client_hello();
    server_config(&scfg, s, mode);
    scfg.recv = server_recv;
    return ch_srv_accept(tls_public(&server), &scfg);
}

// Whether the server wrote a record after its Finished: the one
// NewSessionTicket a session with tickets on sends once it is connected.
static int server_wrote_after_flight(void) {
    return to_client.len > flight_end;
}

#endif
