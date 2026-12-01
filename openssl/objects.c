// The object identifiers the layer knows. Contracts in openssl/objects.h,
// openssl/asn1.h and x509_object.h.
//
// tools/openssl_api_objects.py writes the rows from a release of OpenSSL:
// each number, its two names and the content of its OBJECT IDENTIFIER,
// and each signature algorithm's digest and key type. This file finds a
// row. It compares whole identifiers with the rows' bytes, and reads
// inside none.
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/objects.h>

#include "error_queue.h"
#include "x509_object.h"

typedef struct {
    int nid;
    const char *short_name;
    const char *long_name;
    const uint8_t *oid;
    size_t oid_len;
} object_row;

typedef struct {
    int signature;
    int digest;
    int key;
} signature_row;

#include "objects_table.h"

#define ROWS(array) (sizeof(array) / sizeof(array)[0])

static const object_row *row_of(int nid) {
    for (size_t i = 0; i < ROWS(object_rows); i++) {
        if (object_rows[i].nid == nid) {
            return &object_rows[i];
        }
    }
    return NULL;
}

int object_nid(const uint8_t *oid, size_t oid_len) {
    for (size_t i = 0; i < ROWS(object_rows); i++) {
        // An identifier of a certificate is public, as each row is.
        if (object_rows[i].oid_len == oid_len && memcmp(object_rows[i].oid, oid, oid_len) == 0) {
            return object_rows[i].nid;
        }
    }
    return NID_undef;
}

// The name of nid that pick chooses, or NULL with an error queued.
static const char *name_of(int nid, int want_long) {
    if (nid == NID_undef) {
        return want_long ? LN_undef : SN_undef;
    }
    const object_row *row = row_of(nid);
    if (row == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED, "the layer has no object with this number");
        return NULL;
    }
    return want_long ? row->long_name : row->short_name;
}

const char *OBJ_nid2sn(int n) {
    return name_of(n, 0);
}

const char *OBJ_nid2ln(int n) {
    return name_of(n, 1);
}

int OBJ_obj2nid(const ASN1_OBJECT *o) {
    return o != NULL ? o->nid : NID_undef;
}

int OBJ_find_sigid_algs(int signid, int *pdig_nid, int *ppkey_nid) {
    for (size_t i = 0; i < ROWS(signature_rows); i++) {
        if (signature_rows[i].signature != signid) {
            continue;
        }
        if (pdig_nid != NULL) {
            *pdig_nid = signature_rows[i].digest;
        }
        if (ppkey_nid != NULL) {
            *ppkey_nid = signature_rows[i].key;
        }
        return 1;
    }
    return 0;
}
