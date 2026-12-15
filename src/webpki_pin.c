// SPKI pins and RFC 7250 raw public keys for a TRUST=webpki client.
// Contract in webpki_pin.h. A pin is the SHA-256 of a whole DER
// SubjectPublicKeyInfo (RFC 7858 §4.2), and this file compares the pins
// against three kinds of server key: the one entry of a RawPublicKey
// Certificate message, the leaf of a chain under pins alone, and each key
// on the path webpki_verify_chain validated.
//
// Every byte here is public: a server's public key, the hash of a public
// key, and the caller's anchors. The pin compare still goes through
// ct_memeq and still reads every pin, because webpki_pin.h promises it.
#include "webpki_pin.h"

#include <string.h>

#include "buf.h"
#include "cpu.h"
#include "ct.h"
#include "handshake_message.h"
#include "rsa.h" // CH_RSA_MODULUS_MAX, the widest key webpki_read_spki returns
#include "sha256.h"

_Static_assert(CH_SPKI_PIN_LEN == SHA256_LEN, "an SPKI pin is one SHA-256 digest");

// The raw entry's bound is the largest SubjectPublicKeyInfo
// webpki_read_spki accepts, an RSA key at CH_RSA_MODULUS_MAX: 38 bytes
// of headers, AlgorithmIdentifier, pad octet and exponent around the
// modulus (webpki.h). A larger entry cannot hold a key this client
// accepts, so the framing refuses it before the reader runs.
_Static_assert(CH_WEBPKI_SPKI_MAX == CH_RSA_MODULUS_MAX + 38,
               "CH_WEBPKI_SPKI_MAX is the RSA SubjectPublicKeyInfo at CH_RSA_MODULUS_MAX");
// The copied key fits webpki_leaf_info.key, as in the walk (webpki.c).
_Static_assert(CH_WEBPKI_KEY_MAX >= CH_RSA_MODULUS_MAX,
               "webpki_leaf_info.key must hold the widest modulus webpki_read_spki returns");

uint8_t webpki_cert_types_offered(const ch_cfg *cfg) {
    // RFC 8310 section 6.4 (rfc8310.txt:806-814): a client with a name
    // and pins succeeds only when both pass. A raw key has no name and
    // no dates, so a configuration with anchors does not offer it
    // (docs/decisions.md 305).
    if (cfg->spki_pin_count == 0 || cfg->anchor_count > 0) {
        return 0;
    }
    return (uint8_t)((1U << CH_CERT_TYPE_RAW_PUBLIC_KEY) | (1U << CH_CERT_TYPE_X509));
}

int webpki_spki_pinned(const ch_cfg *cfg, const uint8_t *spki, size_t spki_len) {
    uint8_t digest[SHA256_LEN];
    SHA256_OF_CPU(CH_CFG_CPU(*cfg), spki, spki_len, digest);
    uint32_t pinned = 0;
    const uint8_t *pin = cfg->spki_pins;
    for (size_t i = 0; i < cfg->spki_pin_count; i++) {
        pinned |= ct_memeq(digest, pin, SHA256_LEN);
        pin += SHA256_LEN;
    }
    return pinned != 0;
}

// The key the pins accepted, copied out of the message buffer, which the
// session reuses before CertificateVerify arrives. path_entries is 0 for
// a raw public key, which has no path, and 1 for a leaf pinned alone; no
// anchor verified either, so anchor_index is 0.
static void copy_key(const webpki_spki *key, uint8_t path_entries, webpki_leaf_info *out) {
    out->alg = key->alg;
    out->key_len = key->key_len;
    memcpy(out->key, key->key, key->key_len);
    out->path_entries = path_entries;
    out->anchor_index = 0;
}

// A whole DER SubjectPublicKeyInfo: webpki_read_spki, then nothing after
// it, so the bytes the pin hashes are exactly the key the reader decoded.
static int read_whole_spki(const uint8_t *spki, size_t spki_len, webpki_spki *key) {
    rbuf r;
    rb_init(&r, spki, spki_len);
    return webpki_read_spki(&r, key) && !r.err && rb_left(&r) == 0;
}

int webpki_verify_raw_key(const uint8_t *list, size_t list_len, const ch_cfg *cfg,
                          webpki_leaf_info *out, uint8_t *alert) {
    rbuf r;
    rb_init(&r, list, list_len);
    const uint8_t *spki = NULL;
    size_t spki_len = 0;
    int rc = webpki_read_entry(&r, CH_WEBPKI_SPKI_MAX, &spki, &spki_len, alert);
    if (rc != CH_OK) {
        return rc;
    }
    if (rb_left(&r) != 0) {
        // A second entry, or bytes that frame none (RFC 7250 §3: the
        // list holds exactly one entry under this type).
        *alert = ALERT_BAD_CERTIFICATE;
        return CH_EPROTO;
    }
    webpki_spki key;
    if (!read_whole_spki(spki, spki_len, &key)) {
        *alert = ALERT_UNSUPPORTED_CERTIFICATE;
        return CH_EPROTO;
    }
    if (!webpki_spki_pinned(cfg, spki, spki_len)) {
        *alert = ALERT_BAD_CERTIFICATE;
        return CH_EAUTH;
    }
    copy_key(&key, 0, out);
    return CH_OK;
}

int webpki_verify_leaf_pin(const uint8_t *list, size_t list_len, const ch_cfg *cfg,
                           webpki_leaf_info *out, uint8_t *alert) {
    const uint8_t *cert = NULL;
    size_t cert_len = 0;
    int rc = webpki_read_leaf_entry(list, list_len, &cert, &cert_len, alert);
    if (rc != CH_OK) {
        return rc;
    }
    webpki_cert leaf;
    *alert = ALERT_BAD_CERTIFICATE;
    rc = webpki_read_certificate_key(cert, cert_len, &leaf, alert);
    if (rc != CH_OK) {
        return rc;
    }
    if (!webpki_spki_pinned(cfg, leaf.spki_tlv, leaf.spki_tlv_len)) {
        *alert = ALERT_BAD_CERTIFICATE;
        return CH_EAUTH;
    }
    copy_key(&leaf.spki, 1, out);
    return CH_OK;
}

// Whether a pin names the key of a certificate on the path, parsed under
// arm, the arm the walk read it under. A certificate the walk accepted
// parses again the same way; one that does not counts as no match, so the
// caller fails closed.
static int certificate_pinned(const uint8_t *cert, size_t cert_len, int arm, const ch_cfg *cfg) {
    webpki_cert parsed;
    uint8_t alert = ALERT_BAD_CERTIFICATE;
    if (webpki_parse_certificate(cert, cert_len, arm, &parsed, &alert) != CH_OK) {
        return 0;
    }
    return webpki_spki_pinned(cfg, parsed.spki_tlv, parsed.spki_tlv_len);
}

int webpki_path_pinned(const uint8_t *list, size_t list_len, const ch_cfg *cfg,
                       const webpki_leaf_info *leaf) {
    // Values webpki_verify_chain cannot write fail closed, so no leaf
    // makes this read past the list or the anchors.
    if (leaf->path_entries > CH_WEBPKI_CHAIN_MAX || leaf->anchor_index >= cfg->anchor_count) {
        return 0;
    }
    // The walk's arms: the leaf's for entry 0 and the issuer's after it,
    // the RFC5280 pair when an anchor holds the flag (docs/decisions.md
    // 296).
    int rfc5280 = webpki_anchors_rfc5280(cfg->anchors, cfg->anchor_count);
    int leaf_arm = rfc5280 ? WEBPKI_ARM_SERVER_LEAF_RFC5280 : WEBPKI_ARM_SERVER_LEAF;
    int issuer_arm = rfc5280 ? WEBPKI_ARM_ISSUER_RFC5280 : WEBPKI_ARM_ISSUER;
    rbuf r;
    rb_init(&r, list, list_len);
    int pinned = 0;
    for (size_t i = 0; i < leaf->path_entries; i++) {
        // The walk framed these entries already, so a framing failure
        // here means list is not the list it walked: fail closed rather
        // than read the bytes after it as another entry.
        const uint8_t *cert = NULL;
        size_t cert_len = 0;
        uint8_t alert = ALERT_BAD_CERTIFICATE;
        if (webpki_read_entry(&r, CH_WEBPKI_CERT_MAX, &cert, &cert_len, &alert) != CH_OK) {
            return 0;
        }
        pinned |= certificate_pinned(cert, cert_len, i == 0 ? leaf_arm : issuer_arm, cfg);
    }
    const ch_trust_anchor *anchor = &cfg->anchors[leaf->anchor_index];
    pinned |= webpki_spki_pinned(cfg, anchor->spki, anchor->spki_len);
    return pinned;
}
