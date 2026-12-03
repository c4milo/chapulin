// The TRUST=webpki arm of test/tls_client.c: the anchor, the SPKI pins,
// the hostname, the clock, the ALPN offer and under SUITE=aesgcm the suite
// order it reads from its arguments and the environment, and the lines
// e2e.sh asserts on once connected.
// Included by that file under CH_TRUST_WEBPKI, after unhex.
#ifndef CH_TEST_TLS_CLIENT_WEBPKI_H
#define CH_TEST_TLS_CLIENT_WEBPKI_H

// A TRUST=webpki anchor is two whole DER fields of a root certificate:
// its subject Name TLV and its SubjectPublicKeyInfo. e2e.sh writes each
// to its own file, so this client reads bytes and parses no certificate.
static uint8_t g_anchor_name[512];
static uint8_t g_anchor_spki[CH_WEBPKI_KEY_MAX + 64];
static ch_trust_anchor g_anchors[1];

// The whole file, or 0 when it does not open or does not fit.
static size_t read_der_file(const char *path, uint8_t *out, size_t cap) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return 0;
    }
    size_t n = fread(out, 1, cap, f);
    int overflowed = fgetc(f) != EOF;
    (void)fclose(f);
    return overflowed ? 0 : n;
}

// WEBPKI_PINS carries SPKI pins, the SHA-256 of a DER
// SubjectPublicKeyInfo in hex, comma separated. Unset or empty sets none.
static uint8_t g_pins[CH_SPKI_PIN_MAX * SHA256_LEN];

static int setup_pins(ch_cfg *cfg) {
    const char *list = getenv("WEBPKI_PINS");
    if (list == NULL || list[0] == '\0') {
        return 0;
    }
    char text[CH_SPKI_PIN_MAX * (2 * SHA256_LEN + 1)];
    (void)snprintf(text, sizeof text, "%s", list);
    size_t count = 0;
    for (char *pin = text; pin != NULL; count++) {
        char *comma = strchr(pin, ',');
        if (comma != NULL) {
            *comma = '\0';
        }
        if (count == CH_SPKI_PIN_MAX ||
            unhex(pin, g_pins + count * SHA256_LEN, SHA256_LEN) != SHA256_LEN) {
            (void)fprintf(stderr, "webpki: WEBPKI_PINS holds up to %d 64-digit hex pins\n",
                          CH_SPKI_PIN_MAX);
            return -1;
        }
        pin = comma != NULL ? comma + 1 : NULL;
    }
    cfg->spki_pins = g_pins;
    cfg->spki_pin_count = count;
    return 0;
}

// Owns the "webpki:name-file,spki-file" form, and "webpki:-", which sets
// no anchor, for SPKI pins alone. The hostname, the clock and the pins
// come from WEBPKI_HOST, WEBPKI_NOW and WEBPKI_PINS, the way REQUIRE_PQ
// passes the post-quantum flag, so the positional arguments stay as they
// are. ch_connect judges the whole; this reads what is set.
static int setup_webpki(char *spec, ch_cfg *cfg) {
    const char *host = getenv("WEBPKI_HOST");
    const char *now = getenv("WEBPKI_NOW");
    if (host != NULL) {
        cfg->hostname = (const uint8_t *)host;
        cfg->hostname_len = strlen(host);
    }
    cfg->now_seconds = NULL;
    if (now != NULL) {
        test_clock_set(cfg, test_client_seconds(), strtoull(now, NULL, 10));
    }
    if (setup_pins(cfg) != 0) {
        return -1;
    }
    if (strcmp(spec, "-") == 0) {
        return 0;
    }
    char *comma = strchr(spec, ',');
    if (comma == NULL) {
        (void)fprintf(stderr, "webpki: need name-file,spki-file, or - for pins alone\n");
        return -1;
    }
    *comma = '\0';
    g_anchors[0].name = g_anchor_name;
    g_anchors[0].name_len = read_der_file(spec, g_anchor_name, sizeof g_anchor_name);
    g_anchors[0].spki = g_anchor_spki;
    g_anchors[0].spki_len = read_der_file(comma + 1, g_anchor_spki, sizeof g_anchor_spki);
    if (g_anchors[0].name_len == 0 || g_anchors[0].spki_len == 0) {
        (void)fprintf(stderr, "webpki: could not read the anchor files\n");
        return -1;
    }
    cfg->anchors = g_anchors;
    cfg->anchor_count = 1;
    return 0;
}

// WEBPKI_CLIENT_CHAIN and WEBPKI_CLIENT_KEY name the PEM files of the
// identity this client presents when a server asks for a certificate
// (docs/decisions.md 254): a chain, the leaf first, and its P-256 or RSA
// key, which the PEM calls decode as a program would. Unset, the client
// presents none, and answers a request with an empty Certificate.
static uint8_t g_client_pem[16384];
static uint8_t g_client_chain_der[8192];
static ch_cert g_client_chain[8];
static uint8_t g_client_p256_priv[32];
static uint8_t g_client_p256_pub[64];
static ch_rsa_priv g_client_rsa;

static int setup_client_identity(ch_cfg *cfg) {
    const char *chain_path = getenv("WEBPKI_CLIENT_CHAIN");
    const char *key_path = getenv("WEBPKI_CLIENT_KEY");
    if (chain_path == NULL && key_path == NULL) {
        return 0;
    }
    uint8_t count = 0;
    size_t n =
        chain_path != NULL ? read_der_file(chain_path, g_client_pem, sizeof g_client_pem) : 0;
    if (n == 0 || key_path == NULL ||
        ch_chain_from_pem(g_client_pem, n, g_client_chain_der, sizeof g_client_chain_der,
                          g_client_chain, 8, &count) != CH_OK) {
        (void)fprintf(stderr, "webpki: could not read the client's chain\n");
        return -1;
    }
    const ch_cert *leaf = &g_client_chain[0];
    n = read_der_file(key_path, g_client_pem, sizeof g_client_pem);
    if (ch_p256_key_from_pem(CH_CFG_CPU(*cfg), g_client_pem, n, leaf->der, leaf->len,
                             g_client_p256_priv, g_client_p256_pub) == CH_OK) {
        cfg->client_ecdsa_p256 = (ch_identity){g_client_chain,     count,
                                               g_client_p256_priv, sizeof g_client_p256_priv,
                                               g_client_p256_pub,  sizeof g_client_p256_pub};
        return 0;
    }
    if (ch_rsa_key_from_pem(CH_CFG_CPU(*cfg), g_client_pem, n, leaf->der, leaf->len,
                            &g_client_rsa) == CH_OK) {
        cfg->client_rsa_pss =
            (ch_identity){g_client_chain,      count,          &g_client_rsa,
                          sizeof g_client_rsa, g_client_rsa.n, g_client_rsa.n_len};
        return 0;
    }
    (void)fprintf(stderr, "webpki: could not read the client's key\n");
    return -1;
}

// WEBPKI_ALPN carries the protocols to offer, comma separated, the way
// WEBPKI_HOST carries the hostname: "h2,http/1.1". Unset or empty
// offers none, which sends no extension. Splits the text in place, so
// each name points into g_alpn_text and outlives the call.
static char g_alpn_text[256];
static ch_alpn_protocol g_alpn[CH_ALPN_MAX];

static void setup_alpn(ch_cfg *cfg) {
    const char *list = getenv("WEBPKI_ALPN");
    if (list == NULL || list[0] == '\0') {
        return;
    }
    (void)snprintf(g_alpn_text, sizeof g_alpn_text, "%s", list);
    size_t count = 0;
    char *name = g_alpn_text;
    while (name != NULL && count < CH_ALPN_MAX) {
        char *comma = strchr(name, ',');
        if (comma != NULL) {
            *comma = '\0';
        }
        g_alpn[count].name = (const uint8_t *)name;
        g_alpn[count].name_len = strlen(name);
        count++;
        name = comma != NULL ? comma + 1 : NULL;
    }
    cfg->alpn_protocols = g_alpn;
    cfg->alpn_count = count;
}

#ifdef CH_CLIENT_AES_SUITES
// WEBPKI_SUITES carries the client's own suite order, ch_cfg.cipher_suites,
// as four-digit hex code points, comma separated: "1301,1303". Unset or
// empty leaves the build's order. One entry more than a list may hold is
// read, so ch_connect is what refuses a list that long.
static uint16_t g_suites[SUITE_HELD_COUNT + 1];

static int setup_suites(ch_cfg *cfg) {
    const char *list = getenv("WEBPKI_SUITES");
    if (list == NULL || list[0] == '\0') {
        return 0;
    }
    char text[64];
    (void)snprintf(text, sizeof text, "%s", list);
    size_t count = 0;
    for (char *code = text; code != NULL; count++) {
        char *comma = strchr(code, ',');
        if (comma != NULL) {
            *comma = '\0';
        }
        uint8_t wire[2];
        if (count == SUITE_HELD_COUNT + 1 || unhex(code, wire, sizeof wire) != sizeof wire) {
            (void)fprintf(stderr, "webpki: WEBPKI_SUITES holds up to %d four-digit hex suites\n",
                          SUITE_HELD_COUNT + 1);
            return -1;
        }
        g_suites[count] = (uint16_t)((wire[0] << 8) | wire[1]);
        code = comma != NULL ? comma + 1 : NULL;
    }
    cfg->cipher_suites = g_suites;
    cfg->cipher_suite_count = count;
    return 0;
}
#endif

// The lines e2e asserts against: the certificate type the server chose,
// and the protocol it selected, by name, or "none" when it sent no ALPN
// extension to an offer.
static void report_webpki(const ch_cfg *cfg, const ch_tls_priv *tls) {
    (void)fprintf(stderr, "cert type %u\n", (unsigned)tls->server_cert_type);
    if (cfg->alpn_count == 0) {
        return;
    }
    if (tls->alpn_selected == CH_ALPN_NONE) {
        (void)fprintf(stderr, "alpn none\n");
        return;
    }
    const ch_alpn_protocol *picked = &cfg->alpn_protocols[tls->alpn_selected];
    (void)fprintf(stderr, "alpn %.*s\n", (int)picked->name_len, (const char *)picked->name);
}

#endif
