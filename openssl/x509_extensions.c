// A certificate's extensions as a list: X509_get_ext_count, X509_get_ext
// and the X509_EXTENSION getters. Contracts in openssl/x509.h and
// x509_object.h.
//
// chapulin's reader gives each extension's identifier, its critical flag
// and its value as ranges of the certificate's bytes (x509_fields.h,
// ch_x509_extension_next). An X509 holds the list in its own block,
// which x509_from_der sizes, so the calls here allocate nothing.
#include "x509_object.h"

#include <openssl/err.h>
#include <openssl/objects.h>

#include "error_queue.h"

int x509_extensions_count(const uint8_t *der, size_t der_len) {
    ch_x509_fields fields;
    if (ch_x509_fields_read(der, der_len, &fields) != CH_OK) {
        return -1;
    }
    ch_x509_range rest = fields.extensions;
    ch_x509_extension extension;
    int count = 0;
    int got = 0;
    // Each extension takes bytes off the list, so the loop ends within
    // the list's length.
    while ((got = ch_x509_extension_next(&rest, &extension)) == 1) {
        count++;
    }
    return got == 0 ? count : -1;
}

void x509_extensions_fill(X509 *x) {
    ch_x509_range rest = x->fields.extensions;
    ch_x509_extension extension;
    for (int i = 0; i < x->extension_count; i++) {
        // x509_extensions_count read the same list whole.
        if (ch_x509_extension_next(&rest, &extension) != 1) {
            break;
        }
        X509_EXTENSION *e = &x->extensions[i];
        e->object.oid = extension.id.bytes;
        e->object.oid_len = extension.id.len;
        e->object.nid = object_nid(extension.id.bytes, extension.id.len);
        e->critical = extension.critical;
        e->value = extension.value;
    }
}

int X509_get_ext_count(const X509 *x) {
    return x != NULL ? x->extension_count : 0;
}

CH_OPENSSL_API_CONST X509_EXTENSION *X509_get_ext(const X509 *x, int loc) {
    if (x == NULL || loc < 0 || loc >= x->extension_count) {
        return NULL;
    }
    return &x->extensions[loc];
}

CH_OPENSSL_API_CONST ASN1_OBJECT *
X509_EXTENSION_get_object(CH_OPENSSL_API_CONST X509_EXTENSION *ex) {
    return ex != NULL ? &ex->object : NULL;
}

int X509_EXTENSION_get_critical(const X509_EXTENSION *ex) {
    return ex != NULL && ex->critical != 0;
}
