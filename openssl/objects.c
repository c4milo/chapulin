// The object identifiers the layer knows. Contracts in openssl/objects.h,
// openssl/asn1.h and x509_object.h.
//
// tools/openssl_api_objects.py writes the rows from a release of OpenSSL:
// each number, its two names and the content of its OBJECT IDENTIFIER,
// and each signature algorithm's digest and key type. This file finds a
// row. It compares whole identifiers with the rows' bytes, and reads
// inside none. OBJ_txt2nid encodes the numbers of a program's text, which
// no peer sent, to compare them with the rows' bytes.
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

// The longest content of an identifier that OBJ_txt2nid encodes: longer
// than any row's, so a longer text names no row.
#define OID_TEXT_CONTENT_MAX 32
// The base-128 digits of one 64-bit arc, at most (X.690 section 8.19.2).
#define ARC_DIGITS_MAX 10

// Reads one arc of text at *at: decimal digits, any of them 0. Returns 1
// with the arc's value and *at past it, or 0 for no digit or a value past
// UINT64_MAX.
static int arc_read(const char **at, uint64_t *arc) {
    const char *p = *at;
    uint64_t value = 0;
    if (*p < '0' || *p > '9') {
        return 0;
    }
    for (; *p >= '0' && *p <= '9'; p++) {
        unsigned digit = (unsigned)(*p - '0');
        if (value > (UINT64_MAX - digit) / 10) {
            return 0;
        }
        value = value * 10 + digit;
    }
    *at = p;
    *arc = value;
    return 1;
}

// Appends arc in base 128, most significant digit first, with the top
// bit set on each digit but the last (X.690 section 8.19.2). Returns 0
// when it does not fit.
static int arc_write(uint64_t arc, uint8_t *oid, size_t cap, size_t *len) {
    uint8_t digits[ARC_DIGITS_MAX];
    size_t count = 0;
    do {
        digits[count++] = (uint8_t)(arc & 0x7f);
        arc >>= 7;
    } while (arc != 0 && count < ARC_DIGITS_MAX);
    if (*len + count > cap) {
        return 0;
    }
    for (size_t i = count; i > 0; i--) {
        oid[(*len)++] = (uint8_t)(digits[i - 1] | (i > 1 ? 0x80 : 0x00));
    }
    return 1;
}

// Whether c separates two arcs: a dot or a space, as OpenSSL reads them.
static int is_separator(char c) {
    return c == '.' || c == ' ';
}

// The content of the identifier that text names in numbers: two arcs or
// more, each two separated by one separator, the text ending after an arc
// or after one separator, as OpenSSL reads it. The first two arcs share one value
// (X.690 section 8.19.4): the first is 0, 1 or 2, and under 0 and 1 the
// second is under 40.
static int oid_from_text(const char *text, uint8_t *oid, size_t cap, size_t *len) {
    uint64_t first = 0;
    uint64_t second = 0;
    const char *at = text;
    if (!arc_read(&at, &first) || !is_separator(*at)) {
        return 0;
    }
    at++;
    if (!arc_read(&at, &second) || first > 2 || (first < 2 && second >= 40) ||
        second > UINT64_MAX - 80) {
        return 0;
    }
    *len = 0;
    if (!arc_write(first * 40 + second, oid, cap, len)) {
        return 0;
    }
    // Each arc takes a digit of the text or more, so the loop ends within
    // the text.
    while (is_separator(*at) && at[1] != '\0') {
        uint64_t arc = 0;
        at++;
        if (!arc_read(&at, &arc) || !arc_write(arc, oid, cap, len)) {
            return 0;
        }
    }
    return *at == '\0' || (is_separator(*at) && at[1] == '\0');
}

int OBJ_txt2nid(const char *s) {
    if (s == NULL) {
        return NID_undef;
    }
    for (size_t i = 0; i < ROWS(object_rows); i++) {
        if (strcmp(object_rows[i].short_name, s) == 0 || strcmp(object_rows[i].long_name, s) == 0) {
            return object_rows[i].nid;
        }
    }
    uint8_t oid[OID_TEXT_CONTENT_MAX];
    size_t len = 0;
    return oid_from_text(s, oid, sizeof oid, &len) ? object_nid(oid, len) : NID_undef;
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
