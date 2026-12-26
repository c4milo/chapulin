// The device arm of a server that asks its clients for a certificate
// (docs/decisions.md 257), for test/tls_server.c, which includes this
// header after its hex reader. Every server object holds the arm. Two
// environment variables name how the server trusts a client, beside
// CHSRV_CLIENT_AUTH, which is "optional" or "required":
//
//   CHSRV_CLIENT_PINS    the pins of client keys as hex, back to back:
//                        each the SHA-256 of a DER SubjectPublicKeyInfo,
//                        or under PROFILE=cnsa2 a whole ML-DSA-87 key
//   CHSRV_CLIENT_CA_KEY  the key of the clients' CA as hex: the 64 bytes X
//                        then Y of a P-256 point or an RSA modulus, or
//                        an ML-DSA-87 key in a host server and under
//                        PROFILE=cnsa2
//
// Outside the profile the CA key's algorithm is the one its length names:
// 2,592 bytes name ML-DSA-87 (docs/decisions.md 297).
// The file also prints the line test/e2e.sh reads a client from, on
// either arm.
#ifndef TLS_SERVER_CLIENT_DEVICE_H
#define TLS_SERVER_CLIENT_DEVICE_H

#include "session_report.h"

// The buffer where the server keeps the key of its client's leaf (srv_cfg.h).
static ch_client_leaf device_client_leaf;

// The most pins this server holds, the length of a pin, the longest CA key
// it takes, and the length of a P-256 point. Under the profile a pin and
// the CA key are each a whole ML-DSA-87 key (srv_cfg.h). A host server
// takes an ML-DSA-87 CA key too.
#define DEVICE_PINS_MAX 4
#define DEVICE_MLDSA_KEY_LEN 2592
#ifdef CH_PROFILE_CNSA2
#define DEVICE_PIN_LEN DEVICE_MLDSA_KEY_LEN
#define DEVICE_CA_KEY_MAX DEVICE_MLDSA_KEY_LEN
#else
#define DEVICE_PIN_LEN CH_SPKI_PIN_LEN
#ifdef CH_SIGN_MLDSA
#define DEVICE_CA_KEY_MAX DEVICE_MLDSA_KEY_LEN
#else
#define DEVICE_CA_KEY_MAX 384
#endif
#define DEVICE_P256_KEY_LEN 64
#endif

static uint8_t device_pins[DEVICE_PINS_MAX * DEVICE_PIN_LEN];
static size_t device_pin_count;
static uint8_t device_ca_key[DEVICE_CA_KEY_MAX];
static size_t device_ca_key_len;
static uint8_t device_auth_mode;

// The bytes of a hex string of 1 to cap bytes, with their count in *len,
// or -1.
static int unhex_at_most(const char *hex, uint8_t *out, size_t cap, size_t *len) {
    size_t n = strlen(hex) / 2;
    if (n == 0 || n > cap || unhex_exact(hex, out, n) != 0) {
        return -1;
    }
    *len = n;
    return 0;
}

// Reads the variables. Returns 0 when they name the arm or name no field
// of it, and -1 for a value this server cannot read. device_auth_mode
// stays CH_CLIENT_AUTH_NONE when the mode, or both fields, are unset.
static int load_device_client_auth(void) {
    const char *pins = getenv("CHSRV_CLIENT_PINS");
    const char *ca_key = getenv("CHSRV_CLIENT_CA_KEY");
    const char *mode = getenv("CHSRV_CLIENT_AUTH");
    if (mode == NULL || (pins == NULL && ca_key == NULL)) {
        return 0;
    }
    size_t pins_len = 0;
    if (pins != NULL && (unhex_at_most(pins, device_pins, sizeof device_pins, &pins_len) != 0 ||
                         pins_len % DEVICE_PIN_LEN != 0)) {
        return -1;
    }
    device_pin_count = pins_len / DEVICE_PIN_LEN;
    if (ca_key != NULL &&
        unhex_at_most(ca_key, device_ca_key, sizeof device_ca_key, &device_ca_key_len) != 0) {
        return -1;
    }
    device_auth_mode =
        strcmp(mode, "required") == 0 ? CH_CLIENT_AUTH_REQUIRED : CH_CLIENT_AUTH_OPTIONAL;
    return 0;
}

static void set_device_client_auth(ch_cfg *cfg) {
    if (device_auth_mode == CH_CLIENT_AUTH_NONE) {
        return;
    }
    cfg->srv.client_auth = device_auth_mode;
    if (device_pin_count != 0) {
        cfg->srv.client_pins = device_pins;
        cfg->srv.client_pin_count = device_pin_count;
        cfg->srv.client_leaf = &device_client_leaf;
    }
    if (device_ca_key_len != 0) {
        cfg->srv.client_ca_key = device_ca_key;
        cfg->srv.client_ca_key_len = device_ca_key_len;
        cfg->srv.client_leaf = &device_client_leaf;
#ifndef CH_PROFILE_CNSA2
        cfg->srv.client_ca_algorithm = device_ca_key_len == DEVICE_P256_KEY_LEN
                                           ? CH_CLIENT_CA_ECDSA_P256
                                           : CH_CLIENT_CA_RSA_PSS;
#ifdef CH_SIGN_MLDSA
        if (device_ca_key_len == DEVICE_MLDSA_KEY_LEN) {
            cfg->srv.client_ca_algorithm = CH_CLIENT_CA_MLDSA87;
        }
#endif
#endif
    }
}

// The line test/e2e.sh reads the client from: what matched, then outside
// the profile the SHA-256 of the client's SubjectPublicKeyInfo. A server
// of the profile reports no hash, since its pin is the whole key.
static void print_client(const ch_tls_priv *t) {
    ch_client_auth_info who;
    if (ch_client_auth(tls_public_const(t), &who) != CH_OK) {
        (void)printf("client: none\n");
        return;
    }
    if (who.matched == CH_CLIENT_MATCHED_PIN) {
        (void)printf("client: pin %zu", who.pin_index);
    } else if (who.matched == CH_CLIENT_MATCHED_CA_KEY) {
        (void)printf("client: CA");
    } else {
        (void)printf("client: anchor %zu", who.anchor_index);
    }
#ifndef CH_PROFILE_CNSA2
    (void)printf(" key ");
    for (size_t i = 0; i < sizeof who.spki_sha256; i++) {
        (void)printf("%02x", who.spki_sha256[i]);
    }
#endif
    (void)printf("\n");
}

#endif
