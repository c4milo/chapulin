// The check of a client's path against the server's certificate
// revocation lists (docs/decisions.md 262). webpki_crl.h states the
// contract. It reads each CRL through webpki_crl.c and walks the path
// that webpki.c verified.
#include "webpki_crl.h"

#if defined(CH_TRUST_WEBPKI) && defined(CH_ROLE_SERVER)

#include "buf.h"
#include "ch_assert.h"
#include "ct.h"
#include "handshake_message.h"
#include "x509_der.h"

#define TAG_INTEGER 0x02
#define TAG_SEQUENCE 0x30
#define TAG_CERT_VERSION 0xa0 // a certificate's [0] EXPLICIT Version

// The serialNumber's content of a certificate the walk took: the INTEGER
// after the version (RFC 5280 §4.1.2.2), which the walk read as positive
// and minimal (x509_read_serial). A CRL entry's serial is minimal too, so
// equal bytes are equal numbers.
static int certificate_serial(const uint8_t *cert, size_t cert_len, const uint8_t **serial,
                              size_t *serial_len) {
    rbuf r;
    rb_init(&r, cert, cert_len);
    size_t certificate_len = 0;
    size_t tbs_len = 0;
    size_t len = 0;
    if (!x509_read_header(&r, TAG_SEQUENCE, &certificate_len) ||
        !x509_read_header(&r, TAG_SEQUENCE, &tbs_len) || !x509_skip(&r, TAG_CERT_VERSION) ||
        !x509_read_header(&r, TAG_INTEGER, &len) || len == 0) {
        return 0;
    }
    *serial = rb_bytes(&r, len);
    *serial_len = len;
    return *serial != NULL;
}

// Whether crl applies to a certificate whose issuer Name is issuer and
// whose issuer's key is issuer_key, at the packed instant now (RFC 5280
// §6.3.3 (b)(1), (f) and (a)): the same issuer, a signature that
// verifies, and now between thisUpdate and nextUpdate.
static int crl_applies(const webpki_crl *crl, const webpki_cert *cert,
                       const webpki_spki *issuer_key, uint64_t now, uint32_t cpu) {
    return crl->issuer_len == cert->issuer_len &&
           ct_memeq(crl->issuer, cert->issuer, cert->issuer_len) != 0 && crl->this_update <= now &&
           now <= crl->next_update &&
           webpki_verify_signed(cpu, crl->tbs, crl->tbs_len, crl->sigalg, crl->sig, crl->sig_len,
                                issuer_key);
}

// The verdict on one certificate of the path: CH_OK when a CRL applies to
// it and none that applies lists it.
static int check_certificate(const webpki_crl_trust *trust, const uint8_t *der, size_t der_len,
                             const webpki_cert *cert, const webpki_spki *issuer_key, uint64_t now,
                             uint8_t *alert) {
    const uint8_t *serial = NULL;
    size_t serial_len = 0;
    if (!certificate_serial(der, der_len, &serial, &serial_len)) {
        *alert = ALERT_BAD_CERTIFICATE; // the walk took this certificate
        return CH_EAUTH;
    }
    int covered = 0;
    for (size_t i = 0; i < trust->crl_count; i++) {
        webpki_crl crl;
        if (!webpki_crl_read(trust->crls[i].der, trust->crls[i].len, &crl) ||
            !crl_applies(&crl, cert, issuer_key, now, trust->cpu)) {
            continue;
        }
        if (webpki_crl_lists(&crl, serial, serial_len)) {
            *alert = ALERT_CERTIFICATE_REVOKED; // RFC 9846 §6.2
            return CH_EAUTH;
        }
        covered = 1;
    }
    if (!covered) {
        // No CRL tells this certificate's status (RFC 9846 §6.2).
        *alert = ALERT_CERTIFICATE_UNKNOWN;
        return CH_EAUTH;
    }
    return CH_OK;
}

// The key of the issuer of the certificate at index of the path: the next
// certificate's, or the anchor's above the last one.
static int issuer_key_of(const webpki_crl_trust *trust, const webpki_leaf_info *path,
                         const webpki_cert *certs, size_t index, webpki_spki *key) {
    if (index + 1 < path->path_entries && index + 1 < CH_WEBPKI_CHAIN_MAX) {
        *key = certs[index + 1].spki;
        return 1;
    }
    // The anchor's key, read as the walk reads it (read_anchor_key).
    const ch_trust_anchor *anchor = &trust->anchors[path->anchor_index];
    rbuf r;
    rb_init(&r, anchor->spki, anchor->spki_len);
    return webpki_read_spki(&r, key) && !r.err && rb_left(&r) == 0;
}

int webpki_check_client_crls(const uint8_t *list, size_t list_len, const webpki_leaf_info *path,
                             const webpki_crl_trust *trust, uint64_t now_seconds, uint8_t *alert) {
    CH_ASSERT(path->path_entries >= 1 && path->path_entries <= CH_WEBPKI_CHAIN_MAX);
    CH_ASSERT(trust->scope == CH_CRL_SCOPE_LEAF || trust->scope == CH_CRL_SCOPE_CHAIN);
    const uint8_t *der[CH_WEBPKI_CHAIN_MAX];
    size_t der_len[CH_WEBPKI_CHAIN_MAX];
    webpki_cert certs[CH_WEBPKI_CHAIN_MAX];
    rbuf r;
    rb_init(&r, list, list_len);
    for (size_t i = 0; i < path->path_entries && i < CH_WEBPKI_CHAIN_MAX; i++) {
        // The walk took this path, so neither call refuses an entry of it.
        // Each writes its alert on entry, so they write a local byte and
        // *alert changes on a refusal alone.
        int arm = i == 0 ? WEBPKI_ARM_CLIENT_LEAF : WEBPKI_ARM_CLIENT_ISSUER;
        uint8_t entry_alert = 0;
        if (webpki_read_entry(&r, CH_WEBPKI_CERT_MAX, &der[i], &der_len[i], &entry_alert) !=
                CH_OK ||
            webpki_parse_certificate(der[i], der_len[i], arm, &certs[i], &entry_alert) != CH_OK) {
            *alert = entry_alert;
            return CH_EAUTH;
        }
    }
    uint64_t now = webpki_pack_seconds(now_seconds);
    size_t checked = trust->scope == CH_CRL_SCOPE_LEAF ? 1 : path->path_entries;
    for (size_t i = 0; i < checked && i < CH_WEBPKI_CHAIN_MAX; i++) {
        webpki_spki key;
        if (!issuer_key_of(trust, path, certs, i, &key)) {
            *alert = ALERT_BAD_CERTIFICATE; // the walk verified under this key
            return CH_EAUTH;
        }
        int rc = check_certificate(trust, der[i], der_len[i], &certs[i], &key, now, alert);
        if (rc != CH_OK) {
            return rc;
        }
    }
    return CH_OK;
}

#endif
