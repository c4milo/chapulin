// Contract in issuer_rules.h. Each function names the OpenSSL function
// whose rule it applies, in crypto/x509/v3_purp.c of OpenSSL 3.6.5 and
// 4.0.3.
#include "issuer_rules.h"

#include <string.h>

#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/x509_vfy.h>

#include "x509_object.h"

// The content of the OBJECT IDENTIFIER of each extension the rules read:
// subjectKeyIdentifier, keyUsage, subjectAltName, issuerAltName,
// basicConstraints and authorityKeyIdentifier (RFC 5280 sections 4.2.1.2,
// 4.2.1.3, 4.2.1.6, 4.2.1.7, 4.2.1.9 and 4.2.1.1), and proxyCertInfo,
// 1.3.6.1.5.5.7.1.14 (RFC 3820 section 3.8).
static const uint8_t subject_key_identifier_oid[] = {0x55, 0x1d, 0x0e};
static const uint8_t key_usage_oid[] = {0x55, 0x1d, 0x0f};
static const uint8_t subject_alt_name_oid[] = {0x55, 0x1d, 0x11};
static const uint8_t issuer_alt_name_oid[] = {0x55, 0x1d, 0x12};
static const uint8_t basic_constraints_oid[] = {0x55, 0x1d, 0x13};
static const uint8_t authority_key_identifier_oid[] = {0x55, 0x1d, 0x23};
static const uint8_t proxy_cert_info_oid[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0e};

// What the read of the extensions finds beside issuer_extensions, for
// OpenSSL's rule on a proxy certificate.
typedef struct {
    int ca;       // a basicConstraints of cA TRUE: OpenSSL's EXFLAG_CA
    int alt_name; // a subjectAltName or an issuerAltName
} proxy_conflicts;

// 1 when two ranges hold the same bytes. A certificate's fields are
// public, so the compare may stop at the first byte that differs.
static int range_equal(const ch_x509_range *a, const ch_x509_range *b) {
    return a->len == b->len && (a->len == 0 || memcmp(a->bytes, b->bytes, a->len) == 0);
}

// 1 when an extension's identifier is the n bytes at oid.
static int extension_is(const ch_x509_extension *extension, const uint8_t *oid, size_t n) {
    return extension->id.len == n && memcmp(extension->id.bytes, oid, n) == 0;
}

// 1 when an extension of the list before the byte at stop carries id.
// Each extension there was read once already, so the walk ends at stop.
static int seen_before(const ch_x509_range *extensions, const uint8_t *stop,
                       const ch_x509_range *id) {
    ch_x509_range rest = *extensions;
    ch_x509_extension earlier;
    while (rest.bytes != stop && ch_x509_extension_next(&rest, &earlier) == 1) {
        if (range_equal(&earlier.id, id)) {
            return 1;
        }
    }
    return 0;
}

// Decodes keyUsage or basicConstraints into found and conflicts. Returns
// 0 when the value does not decode.
static int read_usage_extension(const ch_x509_extension *extension, issuer_extensions *found,
                                proxy_conflicts *conflicts) {
    if (extension_is(extension, key_usage_oid, sizeof key_usage_oid)) {
        found->has_key_usage = 1;
        return ch_x509_key_usage_read(&extension->value, &found->key_usage) == CH_OK;
    }
    if (extension_is(extension, basic_constraints_oid, sizeof basic_constraints_oid)) {
        ch_x509_basic_constraints constraints;
        if (ch_x509_basic_constraints_read(&extension->value, &constraints) != CH_OK) {
            return 0;
        }
        conflicts->ca = constraints.ca;
    }
    return 1;
}

// Decodes one extension that the rules read into found and conflicts.
// Returns 0 when its value does not decode.
static int read_extension(const ch_x509_extension *extension, issuer_extensions *found,
                          proxy_conflicts *conflicts) {
    if (extension_is(extension, subject_key_identifier_oid, sizeof subject_key_identifier_oid)) {
        found->has_subject_key = 1;
        return ch_x509_subject_key_identifier_read(&extension->value, &found->subject_key) == CH_OK;
    }
    if (extension_is(extension, authority_key_identifier_oid,
                     sizeof authority_key_identifier_oid)) {
        found->has_authority = 1;
        return ch_x509_authority_key_identifier_read(&extension->value, &found->authority) == CH_OK;
    }
    if (extension_is(extension, proxy_cert_info_oid, sizeof proxy_cert_info_oid)) {
        found->proxy = 1;
    }
    if (extension_is(extension, subject_alt_name_oid, sizeof subject_alt_name_oid) ||
        extension_is(extension, issuer_alt_name_oid, sizeof issuer_alt_name_oid)) {
        conflicts->alt_name = 1;
    }
    return read_usage_extension(extension, found, conflicts);
}

int issuer_extensions_read(const ch_x509_fields *fields, issuer_extensions *found) {
    ch_x509_range rest = fields->extensions;
    ch_x509_extension extension;
    proxy_conflicts conflicts = {0, 0};
    const uint8_t *start = rest.bytes;
    int rc = 0;
    memset(found, 0, sizeof *found);
    while ((rc = ch_x509_extension_next(&rest, &extension)) == 1) {
        // RFC 5280 section 4.2: one instance of an extension.
        if (seen_before(&fields->extensions, start, &extension.id) ||
            ch_x509_extension_value_check(&extension) != CH_OK ||
            !read_extension(&extension, found, &conflicts)) {
            return 0;
        }
        start = rest.bytes;
    }
    // ossl_x509v3_cache_extensions marks a proxy certificate invalid when
    // it is a CA or names an alternative name.
    return rc == 0 && !(found->proxy && (conflicts.ca || conflicts.alt_name));
}

// 1 when the first directoryName of an authorityCertIssuer's
// GeneralNames is the issuer's issuer, or the list holds none, as
// X509_check_akid reads it. A directoryName's content is a Name's whole
// TLV, since RFC 5280's module tags it EXPLICIT.
static int authority_issuer_ok(const ch_x509_range *general_names, const ch_x509_range *issuer) {
    ch_x509_range rest = *general_names;
    ch_x509_general_name name;
    int rc = 0;
    while ((rc = ch_x509_general_name_next(&rest, &name)) == 1) {
        if (name.tag == CH_X509_GENERAL_NAME_DIRECTORY) {
            return range_equal(&name.value, issuer);
        }
    }
    return rc == 0;
}

int issuer_names_match(const ch_x509_fields *issuer, const ch_x509_fields *subject) {
    return range_equal(&issuer->subject, &subject->issuer);
}

int issuer_same_serial(const ch_x509_fields *issuer, const ch_x509_fields *subject) {
    return range_equal(&issuer->issuer, &subject->issuer) &&
           range_equal(&issuer->serial, &subject->serial);
}

int issuer_authority_check(const ch_x509_fields *issuer, const issuer_extensions *issuer_found,
                           const issuer_extensions *subject_found) {
    const ch_x509_authority_key_identifier *authority = &subject_found->authority;
    if (!subject_found->has_authority) {
        return X509_V_OK;
    }
    if (issuer_found->has_subject_key && authority->has_key_identifier &&
        !range_equal(&authority->key_identifier, &issuer_found->subject_key)) {
        return X509_V_ERR_AKID_SKID_MISMATCH;
    }
    // The readers hold both serial numbers to DER, so equal bytes are
    // equal values, as ASN1_INTEGER_cmp compares them.
    if (authority->serial.len != 0 && !range_equal(&authority->serial, &issuer->serial)) {
        return X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH;
    }
    if (authority->issuer.len != 0 && !authority_issuer_ok(&authority->issuer, &issuer->issuer)) {
        return X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH;
    }
    return X509_V_OK;
}

int issuer_signature_check(const ch_x509_fields *issuer, const ch_x509_fields *subject) {
    ch_x509_public_key key;
    if (ch_x509_public_key_read(&issuer->public_key_info, &key) != CH_OK ||
        ch_x509_public_key_check(&key) != CH_OK) {
        return X509_V_ERR_NO_ISSUER_PUBLIC_KEY;
    }
    // The object table holds a row for each algorithm the check takes.
    int key_nid = object_nid(key.algorithm.bytes, key.algorithm.len);
    int signature_key_nid = NID_undef;
    int signature_nid =
        object_nid(subject->signature_algorithm.bytes, subject->signature_algorithm.len);
    if (!OBJ_find_sigid_algs(signature_nid, NULL, &signature_key_nid)) {
        return X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM;
    }
    if (key_nid == signature_key_nid ||
        (key_nid == NID_rsaEncryption && signature_nid == NID_rsassaPss)) {
        return X509_V_OK;
    }
    return X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH;
}

// ku_reject: the issuer carries a keyUsage without the bit.
static int usage_refused(const issuer_extensions *found, uint16_t bit) {
    return found->has_key_usage && (found->key_usage & bit) == 0;
}

int issuer_signing_check(const issuer_extensions *issuer_found,
                         const issuer_extensions *subject_found) {
    if (subject_found->proxy) {
        return usage_refused(issuer_found, CH_X509_KEY_USAGE_DIGITAL_SIGNATURE)
                   ? X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE
                   : X509_V_OK;
    }
    return usage_refused(issuer_found, CH_X509_KEY_USAGE_KEY_CERT_SIGN)
               ? X509_V_ERR_KEYUSAGE_NO_CERTSIGN
               : X509_V_OK;
}

int issuer_self_signed(const ch_x509_fields *fields, const issuer_extensions *found) {
    return issuer_names_match(fields, fields) &&
           issuer_authority_check(fields, found, found) == X509_V_OK &&
           issuer_signature_check(fields, fields) == X509_V_OK;
}
