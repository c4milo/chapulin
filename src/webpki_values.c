// The values of one certificate that a TRUST=webpki walk takes, held to
// X.690's content rules and to RFC 5280's rules on each extension's value
// (docs/decisions.md 265). Contract in webpki.h. The walk calls it on each
// certificate of a path it accepts and on an anchor's certificate.
//
// Every byte here is public: a certificate the peer sent, or an anchor's
// certificate the caller configured.
#include "webpki.h"

#include "x509_extension_check.h"
#include "x509_fields_read.h"

// Each Extension of a certificate's extensions, held to the rules of its
// extnID. An extnID that x509_extension_check.c does not name passes.
static int extensions_ok(const ch_x509_range *extensions) {
    ch_x509_range rest = *extensions;
    ch_x509_extension extension;
    int got = 1;
    // Each extension takes bytes off rest, so the loop ends within its
    // length.
    while (got == 1) {
        got = x509_extension_next(&rest, &extension);
        if (got == 1 && !x509_extension_value_ok(extension.id.bytes, extension.id.len,
                                                 extension.value.bytes, extension.value.len)) {
            return 0;
        }
    }
    return got == 0;
}

int webpki_values_ok(const uint8_t *cert, size_t cert_len) {
    ch_x509_fields fields;
    ch_x509_public_key key;
    // The two signature fields are not compared here: the parse of a
    // chain entry compares them, and the parse of an anchor's certificate
    // does not (docs/decisions.md 263).
    if (x509_fields_read_uncompared(cert, cert_len, &fields) != CH_OK) {
        return 0;
    }
    // The issuer and the subject: each Name's RelativeDistinguishedNames
    // and their values (RFC 5280 section 4.1.2.4).
    if (!x509_extension_name(&fields.issuer) || !x509_extension_name(&fields.subject)) {
        return 0;
    }
    if (x509_public_key_read(&fields.public_key_info, &key) != CH_OK) {
        return 0;
    }
    return extensions_ok(&fields.extensions);
}
