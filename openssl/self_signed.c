// Contract in self_signed.h. The rules are OpenSSL 3's in
// ossl_x509v3_cache_extensions, which issuer_rules.c applies: it marks a
// certificate invalid where an extension it decodes repeats or does not
// decode, and sets EXFLAG_SS where the names are equal, X509_check_akid
// passes against the certificate itself, and check_sig_alg_match passes
// against its own key.
#include "self_signed.h"

#include "issuer_rules.h"

int self_signed(const uint8_t *der, size_t der_len) {
    ch_x509_fields fields;
    issuer_extensions found;
    return ch_x509_fields_read(der, der_len, &fields) == CH_OK &&
           issuer_extensions_read(&fields, &found) && issuer_self_signed(&fields, &found);
}
