// An object identifier as text: OBJ_obj2txt, i2t_ASN1_OBJECT and
// i2a_ASN1_OBJECT. Contracts in openssl/objects.h, openssl/asn1.h and
// x509_object.h.
//
// chapulin's reader gives an identifier's arcs (x509_fields.h,
// ch_x509_object_arcs_read). This file writes each arc in decimal, or
// the long name of an identifier the layer has a number for. It reads no
// byte of an identifier.
#include "x509_object.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/objects.h>

#include "error_queue.h"

// The longest content of an identifier that OpenSSL's OBJ_obj2txt
// writes as text, in bytes. Content of n bytes holds n + 1 arcs at most.
#define OBJECT_OID_LEN_MAX 586
#define OBJECT_ARCS_MAX (OBJECT_OID_LEN_MAX + 1)
// One arc as text: a '.', the 20 digits of 2^64 - 1 and a terminator.
#define ARC_TEXT_LEN_MAX 22

// Where an identifier's text goes. len counts every character.
typedef struct {
    char *buffer;   // not NULL: takes the first buffer_len - 1 characters
    int buffer_len; // the bytes at buffer
    BIO *out;       // not NULL: takes every character
    int len;        // the characters so far
    int failed;     // 1 once the BIO took fewer bytes than it was given
} object_text;

static void object_text_put(object_text *text, const char *piece, int piece_len) {
    for (int i = 0; text->buffer != NULL && i < piece_len; i++) {
        if (text->len + i < text->buffer_len - 1) {
            text->buffer[text->len + i] = piece[i];
        }
    }
    if (text->out != NULL && BIO_write(text->out, piece, piece_len) != piece_len) {
        text->failed = 1;
    }
    text->len += piece_len;
}

// Ends the text in buffer with a terminator, after the last character
// that buffer took.
static void object_text_end(object_text *text) {
    if (text->buffer != NULL) {
        text->buffer[text->len < text->buffer_len ? text->len : text->buffer_len - 1] = '\0';
    }
}

// Writes the arcs of object: each in decimal, with a '.' between two.
// Returns 0, with nothing written, for an identifier longer than OpenSSL
// writes and for one whose arcs chapulin's reader does not give.
static int object_text_put_arcs(object_text *text, const ASN1_OBJECT *object) {
    uint64_t arcs[OBJECT_ARCS_MAX];
    size_t count = 0;
    const ch_x509_range oid = {object->oid, object->oid_len};
    if (object->oid_len > OBJECT_OID_LEN_MAX ||
        ch_x509_object_arcs_read(&oid, arcs, OBJECT_ARCS_MAX, &count) != CH_OK) {
        return 0;
    }
    for (size_t i = 0; i < count; i++) {
        char arc[ARC_TEXT_LEN_MAX];
        int arc_len = snprintf(arc, sizeof arc, "%s%" PRIu64, i == 0 ? "" : ".", arcs[i]);
        object_text_put(text, arc, arc_len);
    }
    return 1;
}

// Writes the text of object: its long name, where no_name is 0 and the
// layer has a number for it, or its arcs. Returns 0 where
// object_text_put_arcs does.
static int object_text_put_object(object_text *text, const ASN1_OBJECT *object, int no_name) {
    const char *name = !no_name && object->nid != NID_undef ? OBJ_nid2ln(object->nid) : NULL;
    if (name == NULL) {
        return object_text_put_arcs(text, object);
    }
    object_text_put(text, name, (int)strlen(name));
    return 1;
}

static int refused(void) {
    ERRQ_PUT(ERR_LIB_ASN1, ERR_R_UNSUPPORTED,
             "the identifier has more than 586 bytes, or an arc that chapulin's reader does "
             "not give");
    return -1;
}

int object_arcs_text(const ASN1_OBJECT *object, char *buffer, size_t buffer_len) {
    object_text text = {buffer, (int)buffer_len, NULL, 0, 0};
    if (!object_text_put_arcs(&text, object) || (size_t)text.len >= buffer_len) {
        return 0;
    }
    object_text_end(&text);
    return text.len;
}

int OBJ_obj2txt(char *buf, int buf_len, const ASN1_OBJECT *a, int no_name) {
    object_text text = {buf_len > 0 ? buf : NULL, buf_len, NULL, 0, 0};
    object_text_end(&text); // the text is empty until an identifier has one
    if (a == NULL || a->oid == NULL) {
        return 0;
    }
    if (!object_text_put_object(&text, a, no_name)) {
        return refused();
    }
    object_text_end(&text);
    return text.len;
}

int i2t_ASN1_OBJECT(char *buf, int buf_len, const ASN1_OBJECT *a) {
    return OBJ_obj2txt(buf, buf_len, a, 0);
}

int i2a_ASN1_OBJECT(BIO *bp, const ASN1_OBJECT *a) {
    object_text count = {NULL, 0, NULL, 0, 0};
    object_text text = {NULL, 0, bp, 0, 0};
    if (a == NULL || a->oid == NULL) {
        return BIO_write(bp, "NULL", 4);
    }
    // The first pass writes nothing, so an identifier that has no text
    // leaves the BIO as it was.
    if (!object_text_put_object(&count, a, 0)) {
        return refused();
    }
    (void)object_text_put_object(&text, a, 0);
    return text.failed ? -1 : text.len;
}
