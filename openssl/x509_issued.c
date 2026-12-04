// X509_check_issued (openssl/x509v3.h), in the order of OpenSSL's
// X509_check_issued and ossl_x509_likely_issued in crypto/x509/v3_purp.c
// of OpenSSL 3.6.5 and 4.0.3, over the rules of issuer_rules.h
// (docs/decisions.md 267).
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include "issuer_rules.h"
#include "x509_object.h"

// ossl_x509_likely_issued after its compare of the names and its read of
// both certificates' extensions.
static int likely_issued(const X509 *issuer, const X509 *subject,
                         const issuer_extensions *issuer_found,
                         const issuer_extensions *subject_found) {
#if CH_OPENSSL_API != 3
    // OpenSSL 4 takes two certificates of one issuer and one serial number
    // as one certificate, and answers from its EXFLAG_SS. One certificate
    // passed twice is such a pair.
    if (issuer_same_serial(&issuer->fields, &subject->fields)) {
        return issuer_self_signed(&issuer->fields, issuer_found)
                   ? X509_V_OK
                   : X509_V_ERR_CERT_SIGNATURE_FAILURE;
    }
#endif
    int rc = issuer_authority_check(&issuer->fields, issuer_found, subject_found);
    return rc == X509_V_OK ? issuer_signature_check(&issuer->fields, &subject->fields) : rc;
}

int X509_check_issued(CH_OPENSSL_API_CONST X509 *issuer, CH_OPENSSL_API_CONST X509 *subject) {
    issuer_extensions issuer_found;
    issuer_extensions subject_found;
    if (!issuer_names_match(&issuer->fields, &subject->fields)) {
        return X509_V_ERR_SUBJECT_ISSUER_MISMATCH;
    }
    // ossl_x509v3_cache_extensions fails for a certificate it marks
    // invalid.
    if (!issuer_extensions_read(&issuer->fields, &issuer_found) ||
        !issuer_extensions_read(&subject->fields, &subject_found)) {
        return X509_V_ERR_UNSPECIFIED;
    }
    int rc = likely_issued(issuer, subject, &issuer_found, &subject_found);
    return rc == X509_V_OK ? issuer_signing_check(&issuer_found, &subject_found) : rc;
}
