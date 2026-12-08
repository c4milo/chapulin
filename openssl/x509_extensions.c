// A certificate's extensions as a list: X509_get_ext_count, X509_get_ext
// and the X509_EXTENSION getters. Contracts in openssl/x509.h and
// x509_object.h.
//
// chapulin's reader gives each extension's identifier, its critical flag
// and its value as ranges of the certificate's bytes (x509_fields.h,
// ch_x509_extension_next). An X509 holds the list in its own block,
// which x509_from_der sizes, and the same extensions as a stack, which
// x509_extensions_fill makes, so the calls here allocate nothing.
#include "x509_object.h"

#include <openssl/asn1.h>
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

// Makes x->extension_stack of x's extensions, one or more. Returns 1,
// or 0 with an error queued when an allocation fails.
static int extension_stack_fill(X509 *x) {
    x->extension_stack = OPENSSL_sk_new_null();
    if (x->extension_stack == NULL) {
        return 0;
    }
    for (int i = 0; i < x->extension_count; i++) {
        if (OPENSSL_sk_push(x->extension_stack, &x->extensions[i]) == 0) {
            return 0;
        }
    }
    return 1;
}

int x509_extensions_fill(X509 *x) {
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
        // A value that chapulin's reader gives holds 65,535 bytes at
        // most.
        e->data.length = (int)extension.value.len;
        e->data.type = V_ASN1_OCTET_STRING;
        e->data.data = (unsigned char *)extension.value.bytes;
        e->data.flags = 0;
    }
    // OpenSSL holds no stack for a certificate with no extension.
    return x->extension_count == 0 || extension_stack_fill(x);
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

CH_OPENSSL_API_CONST ASN1_OCTET_STRING *
X509_EXTENSION_get_data(CH_OPENSSL_API_CONST X509_EXTENSION *ne) {
    return ne != NULL ? &ne->data : NULL;
}

int X509_get_ext_by_NID(const X509 *x, int nid, int lastpos) {
    // OpenSSL finds the object of the number first. The layer has no row
    // for a number its table lacks, and OBJ_nid2sn queues why. An
    // extension whose identifier has no row has NID_undef, which no
    // number but NID_undef names, and OpenSSL's NID_undef object matches
    // no extension.
    if (nid != NID_undef && OBJ_nid2sn(nid) == NULL) {
        return -2;
    }
    if (x == NULL || nid == NID_undef || lastpos >= x->extension_count) {
        return -1;
    }
    for (int i = lastpos < 0 ? 0 : lastpos + 1; i < x->extension_count; i++) {
        if (x->extensions[i].object.nid == nid) {
            return i;
        }
    }
    return -1;
}

const STACK_OF(X509_EXTENSION) * X509_get0_extensions(const X509 *x) {
    return x != NULL ? (const STACK_OF(X509_EXTENSION) *)x->extension_stack : NULL;
}
