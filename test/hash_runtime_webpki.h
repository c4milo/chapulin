// The rows of bin/hash_runtime_test that a TRUST=webpki object alone
// holds: webpki_ticket.h's three calls, which a client makes with its
// session's value (docs/decisions.md 132). They are the configuration
// hash, a ticket's binding, and the check of a presented ticket, which
// runs both. Two more rows hash a certificate's signed bytes in
// webpki_verify_signed, with SHA-256 and with SHA-384, and three hash a
// CertificateVerify's content (docs/decisions.md 334).
// test/hash_runtime_test.c includes this file after the names its rows
// read: input, key, transcript_hash, row_hash_len, output, fill and CHECK.
//
// The configuration names a hostname in capitals, three anchors whose
// keys run past one SHA-256 block, and two SPKI pins. It presents a
// ticket whose binding setup_webpki_rows computes once on sha256.c,
// before any row counts. Outside TRUST=webpki setup_webpki_rows does
// nothing.
#ifndef CH_TEST_HASH_RUNTIME_WEBPKI_H
#define CH_TEST_HASH_RUNTIME_WEBPKI_H
#ifdef CH_TRUST_WEBPKI

#include "handshake_auth.h"
#include "handshake_message.h"
#include "webpki.h"
#include "webpki_ticket.h"

#define WEBPKI_ANCHORS 3
static const uint8_t webpki_host[] = {'S', '3', '.', 'E', 'x', 'a', 'm', 'p',
                                      'l', 'e', '.', 'T', 'E', 'S', 'T'};
static uint8_t webpki_names[WEBPKI_ANCHORS][20];
static uint8_t webpki_spkis[WEBPKI_ANCHORS][100];
static ch_trust_anchor webpki_anchors[WEBPKI_ANCHORS];
static uint8_t webpki_pins[2][SHA256_LEN];
static ch_saved_ticket webpki_ticket;
static ch_cfg webpki_cfg;

static void setup_webpki_rows(void) {
    for (size_t i = 0; i < WEBPKI_ANCHORS; i++) {
        fill(webpki_names[i], sizeof webpki_names[i], (uint8_t)(0x20 + i));
        fill(webpki_spkis[i], sizeof webpki_spkis[i], (uint8_t)(0x60 + i));
        webpki_anchors[i] = (ch_trust_anchor){webpki_names[i],
                                              sizeof webpki_names[i],
                                              webpki_spkis[i],
                                              sizeof webpki_spkis[i],
                                              NULL,
                                              0,
                                              0};
    }
    fill((uint8_t *)webpki_pins, sizeof webpki_pins, 0x33);
    memset(&webpki_cfg, 0, sizeof webpki_cfg);
    webpki_cfg.hostname = webpki_host;
    webpki_cfg.hostname_len = sizeof webpki_host;
    webpki_cfg.anchors = webpki_anchors;
    webpki_cfg.anchor_count = WEBPKI_ANCHORS;
    webpki_cfg.spki_pins = (const uint8_t *)webpki_pins;
    webpki_cfg.spki_pin_count = 2;
    // The session copy of a presented ticket, which webpki_resumption_ok
    // reads: the ticket's PSK and identity in the PSK fields, and the
    // ticket with its binding.
    webpki_cfg.psk = key;
    webpki_cfg.psk_len = SHA256_LEN;
    webpki_cfg.psk_id = input;
    webpki_cfg.psk_id_len = 8;
    webpki_cfg.ticket = &webpki_ticket;
    uint8_t config_hash[SHA256_LEN];
    webpki_ticket_config_hash(0, &webpki_cfg, config_hash);
    webpki_ticket_binding(0, key, SHA256_LEN, config_hash, webpki_ticket.ticket.binding);
}

static void row_webpki_ticket_config_hash(uint32_t cpu) {
    webpki_ticket_config_hash(cpu, &webpki_cfg, output);
}

static void row_webpki_ticket_binding(uint32_t cpu) {
    webpki_ticket_binding(cpu, key, SHA256_LEN, transcript_hash, output);
}

// The check reads the session's value from the configuration, as every
// init call hands it over. It takes the ticket on either path.
static void row_webpki_resumption_ok(uint32_t cpu) {
    ch_cfg cfg = webpki_cfg;
    cfg.cpu = cpu;
    output[0] = (uint8_t)webpki_resumption_ok(&cfg);
    CHECK(output[0] == 1);
}

// webpki_verify_signed over the 300 bytes of input as a TBS, under a P-256
// key of 64 bytes of key and a signature that is no DER. The call hashes
// the TBS header and the TBS with the hash sigalg names, and then the
// verifier refuses the signature before any arithmetic. On x86-64 the row
// clears the bit that picks the verifier's MULX copy, so it runs no
// instruction that a CPU can lack.
static void webpki_row_signed(uint32_t cpu_value, uint8_t sigalg) {
    uint32_t cpu = cpu_value;
#ifndef __aarch64__
    cpu &= ~(uint32_t)CH_CPU_BMI2_ADX;
#endif
    static const uint8_t not_der[8] = {0x31};
    const webpki_spki signer = {WEBPKI_KEY_P256, key, 64};
    int valid = webpki_verify_signed(cpu, input, INPUT, sigalg, not_der, sizeof not_der, &signer);
    CHECK(valid == 0);
    output[0] = (uint8_t)valid;
}

static void row_webpki_signed_sha256(uint32_t cpu) {
    webpki_row_signed(cpu, WEBPKI_SIG_ECDSA_SHA256);
}

static void row_webpki_signed_sha384(uint32_t cpu) {
    webpki_row_signed(cpu, WEBPKI_SIG_ECDSA_SHA384);
}

// handshake_auth_content.c's digests of a CertificateVerify's content
// over a transcript hash of row_hash_len bytes: a server's content under
// ecdsa_secp256r1_sha256's SHA-256 and under ecdsa_secp384r1_sha384's
// SHA-384, and a client's under SHA-256. The digest is SHA-256 or SHA-384
// at either transcript hash length.
static void row_signed_content_sha256(uint32_t cpu) {
    hsa_hash_signed_content(cpu, SIGALG_ECDSA_P256_SHA256, transcript_hash, row_hash_len, output);
}

static void row_signed_content_sha384(uint32_t cpu) {
    hsa_hash_signed_content(cpu, SIGALG_ECDSA_P384_SHA384, transcript_hash, row_hash_len, output);
}

static void row_client_signed_content(uint32_t cpu) {
    hsa_hash_client_signed_content(cpu, SIGALG_ECDSA_P256_SHA256, transcript_hash, row_hash_len,
                                   output);
}

#else

static void setup_webpki_rows(void) {
}

#endif // CH_TRUST_WEBPKI
#endif
