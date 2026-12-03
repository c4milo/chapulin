// Contract in self_signed.h. The rules are OpenSSL 3's in
// ossl_x509v3_cache_extensions: it marks a certificate invalid where an
// extension it decodes repeats or does not decode, and sets EXFLAG_SS
// where the names are equal, X509_check_akid passes against the
// certificate itself, and check_sig_alg_match passes against its own key.
#include "self_signed.h"

#include <string.h>

#include <openssl/obj_mac.h>
#include <openssl/objects.h>

#include "chapulin_object.h"
#include "x509_object.h"

// The two extensions OpenSSL reads for the test (RFC 5280 sections
// 4.2.1.1 and 4.2.1.2): the content of each one's OBJECT IDENTIFIER.
static const uint8_t subject_key_identifier_oid[] = {0x55, 0x1d, 0x0e};
static const uint8_t authority_key_identifier_oid[] = {0x55, 0x1d, 0x23};

// The two extensions of a certificate, decoded, with a flag for each that
// the certificate carries.
typedef struct {
    ch_x509_range subject_key;
    ch_x509_authority_key_identifier authority;
    int has_subject_key;
    int has_authority;
} key_extensions;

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

// 1 when the reader takes the list and no two of its extensions carry
// one identifier, which RFC 5280 section 4.2 forbids.
static int extensions_unique(const ch_x509_range *extensions) {
    ch_x509_range rest = *extensions;
    ch_x509_extension extension;
    const uint8_t *start = rest.bytes;
    int rc = 0;
    while ((rc = ch_x509_extension_next(&rest, &extension)) == 1) {
        if (seen_before(extensions, start, &extension.id)) {
            return 0;
        }
        start = rest.bytes;
    }
    return rc == 0;
}

// Decodes one extension into found when it is one of the two. Returns 0
// when its value does not decode.
static int decode_key_extension(const ch_x509_extension *extension, key_extensions *found) {
    if (extension_is(extension, subject_key_identifier_oid, sizeof subject_key_identifier_oid)) {
        found->has_subject_key = 1;
        return ch_x509_subject_key_identifier_read(&extension->value, &found->subject_key) == CH_OK;
    }
    if (extension_is(extension, authority_key_identifier_oid,
                     sizeof authority_key_identifier_oid)) {
        found->has_authority = 1;
        return ch_x509_authority_key_identifier_read(&extension->value, &found->authority) == CH_OK;
    }
    return 1;
}

// Decodes the two extensions of a list whose identifiers are unique.
// Returns 0 when the value of either one does not decode.
static int find_key_extensions(const ch_x509_range *extensions, key_extensions *found) {
    ch_x509_range rest = *extensions;
    ch_x509_extension extension;
    memset(found, 0, sizeof *found);
    while (ch_x509_extension_next(&rest, &extension) == 1) {
        if (!decode_key_extension(&extension, found)) {
            return 0;
        }
    }
    return 1;
}

// 1 when the first directoryName of an authorityCertIssuer's
// GeneralNames is the certificate's issuer, or the list holds none, as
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

// 1 when the authorityKeyIdentifier names the certificate itself, as
// X509_check_akid asks of an issuer: its keyIdentifier against the
// subjectKeyIdentifier where both are present, its serial number against
// the certificate's, and its first directoryName against the
// certificate's issuer.
static int authority_names_itself(const ch_x509_fields *fields, const key_extensions *found) {
    const ch_x509_authority_key_identifier *authority = &found->authority;
    if (!found->has_authority) {
        return 1;
    }
    if (found->has_subject_key && authority->has_key_identifier &&
        !range_equal(&authority->key_identifier, &found->subject_key)) {
        return 0;
    }
    if (authority->serial.len != 0 && !range_equal(&authority->serial, &fields->serial)) {
        return 0;
    }
    return authority->issuer.len == 0 || authority_issuer_ok(&authority->issuer, &fields->issuer);
}

// 1 when the signature algorithm names the type of the certificate's own
// key, as check_sig_alg_match asks: OBJ_find_sigid_algs gives the key
// type of the algorithm, and an rsaEncryption key also takes RSASSA-PSS.
static int signature_fits_key(const ch_x509_fields *fields) {
    ch_x509_public_key key;
    int signature_key_nid = NID_undef;
    int signature_nid =
        object_nid(fields->signature_algorithm.bytes, fields->signature_algorithm.len);
    if (!OBJ_find_sigid_algs(signature_nid, NULL, &signature_key_nid) ||
        ch_x509_public_key_read(&fields->public_key_info, &key) != CH_OK) {
        return 0;
    }
    int key_nid = object_nid(key.algorithm.bytes, key.algorithm.len);
    if (key_nid == NID_undef) {
        return 0;
    }
    return key_nid == signature_key_nid ||
           (key_nid == NID_rsaEncryption && signature_nid == NID_rsassaPss);
}

int self_signed(const uint8_t *der, size_t der_len) {
    ch_x509_fields fields;
    key_extensions found;
    if (ch_x509_fields_read(der, der_len, &fields) != CH_OK ||
        !extensions_unique(&fields.extensions) ||
        !find_key_extensions(&fields.extensions, &found)) {
        return 0;
    }
    return range_equal(&fields.issuer, &fields.subject) &&
           authority_names_itself(&fields, &found) && signature_fits_key(&fields);
}
