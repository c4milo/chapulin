// A certificate's extensions through X509_get_ext_d2i, and the
// GENERAL_NAME it gives for a subjectAltName. Contracts in
// openssl/x509.h and openssl/x509v3.h.
//
// chapulin's readers walk the extensions and the names (x509_fields.h).
// This file finds the extension a program asks for by the number of its
// identifier, and copies each name the readers give into a block of its
// own, so the stack lives past the X509. It reads no byte of a name.
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>

#include "error_queue.h"
#include "stack_free_thunk.h"
#include "x509_object.h"

// The low five bits of a GeneralName's tag hold its number, which is
// OpenSSL's GEN_ value (RFC 5280 section 4.2.1.6).
#define TAG_NUMBER 0x1f
// The type OpenSSL gives the string of an x400Address: a SEQUENCE.
#define V_ASN1_SEQUENCE 16

// One name the layer made: the GENERAL_NAME first, so the block's
// address is the name's, then what its member points at, and a copy of
// the name's content, which the string, the object and the directory
// name point into.
typedef struct {
    GENERAL_NAME name;
    ASN1_STRING string;
    ASN1_OBJECT object;
    X509_NAME *directory;
    size_t bytes_len;
    uint8_t bytes[]; // bytes_len bytes, and then a byte of 0
} name_block;

static void block_string(name_block *block, int type) {
    block->string.length = (int)block->bytes_len;
    block->string.type = type;
    block->string.data = block->bytes;
    block->string.flags = 0;
}

// Points the name's member at what its kind holds. Returns 0 where a
// directory name cannot be read.
static int block_fill(name_block *block) {
    switch (block->name.type) {
    case GEN_EMAIL:
    case GEN_DNS:
    case GEN_URI:
        block_string(block, V_ASN1_IA5STRING);
        block->name.d.ia5 = &block->string;
        return 1;
    case GEN_IPADD:
        block_string(block, V_ASN1_OCTET_STRING);
        block->name.d.iPAddress = &block->string;
        return 1;
    case GEN_X400:
        block_string(block, V_ASN1_SEQUENCE);
        block->name.d.x400Address = &block->string;
        return 1;
    case GEN_RID:
        block->object.oid = block->bytes;
        block->object.oid_len = block->bytes_len;
        block->object.nid = object_nid(block->bytes, block->bytes_len);
        block->name.d.registeredID = &block->object;
        return 1;
    case GEN_DIRNAME: {
        // The content of a directoryName is one Name, whole.
        const ch_x509_range tlv = {block->bytes, block->bytes_len};
        block->directory = x509_name_read(&tlv);
        block->name.d.directoryName = block->directory;
        return block->directory != NULL;
    }
    default:
        // GEN_OTHERNAME and GEN_EDIPARTY: no reader, so no value.
        block->name.d.ptr = NULL;
        return 1;
    }
}

static GENERAL_NAME *name_new(const ch_x509_general_name *read) {
    // One byte of 0 follows the content, as OpenSSL ends each string: a
    // program such as curl calls strlen on a name's data.
    name_block *block = OPENSSL_zalloc(sizeof *block + read->value.len + 1);
    if (block == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    block->name.type = read->tag & TAG_NUMBER;
    block->bytes_len = read->value.len;
    if (read->value.len != 0) {
        memcpy(block->bytes, read->value.bytes, read->value.len);
    }
    if (!block_fill(block)) {
        OPENSSL_free(block);
        return NULL;
    }
    return &block->name;
}

void GENERAL_NAME_free(GENERAL_NAME *a) {
    if (a == NULL) {
        return;
    }
    name_block *block = (name_block *)a;
    OPENSSL_free(block->directory);
    OPENSSL_free(block);
}

// Frees one item of a stack of names through GENERAL_NAME_free's own
// type, whatever line's macro made the call.
static void name_free_thunk(OPENSSL_sk_freefunc func, void *item) {
    (void)func;
    GENERAL_NAME_free(item);
}

void GENERAL_NAMES_free(GENERAL_NAMES *a) {
    OPENSSL_sk_pop_free((OPENSSL_STACK *)a, NULL);
}

// The names of a subjectAltName's value as a new stack, or NULL with an
// error queued.
static GENERAL_NAMES *names_read(const ch_x509_range *value) {
    ch_x509_range rest;
    ch_x509_general_name read;
    OPENSSL_STACK *stack = stack_set_free_thunk(OPENSSL_sk_new_null(), name_free_thunk);
    int got = stack != NULL && ch_x509_sequence_open(value, &rest) == CH_OK ? 1 : -1;
    while (got == 1 && (got = ch_x509_general_name_next(&rest, &read)) == 1) {
        GENERAL_NAME *name = name_new(&read);
        if (name == NULL || OPENSSL_sk_push(stack, name) == 0) {
            GENERAL_NAME_free(name);
            got = -1;
        }
    }
    if (got != 0) {
        if (ERR_peek_error() == 0) {
            ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED,
                     "chapulin's readers do not take this subjectAltName");
        }
        OPENSSL_sk_pop_free(stack, NULL);
        return NULL;
    }
    return (GENERAL_NAMES *)stack;
}

// Finds the extensions of x whose identifier has the number nid, from
// the place first on. Returns how many it found, with the first of them
// in *found and its place in *found_at.
static int extensions_find(const X509 *x, int nid, int first, ch_x509_extension *found,
                           int *found_at) {
    ch_x509_range rest = x->fields.extensions;
    ch_x509_extension extension;
    int count = 0;
    int at = 0;
    while (ch_x509_extension_next(&rest, &extension) == 1) {
        if (at >= first && object_nid(extension.id.bytes, extension.id.len) == nid) {
            if (count == 0) {
                *found = extension;
                *found_at = at;
            }
            count++;
        }
        at++;
    }
    return count;
}

// The decoded value of one extension the certificate has, or NULL with
// an error queued.
static void *extension_decode(int nid, const ch_x509_extension *extension) {
    if (nid != NID_subject_alt_name) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED,
                 "the layer decodes the subjectAltName alone of a certificate's extensions");
        return NULL;
    }
    return names_read(&extension->value);
}

void *X509V3_EXT_d2i(CH_OPENSSL_API_CONST X509_EXTENSION *ext) {
    if (ext == NULL || ext->object.nid == NID_undef) {
        return NULL;
    }
    ch_x509_extension extension = {
        {ext->object.oid, ext->object.oid_len},
        (uint8_t)ext->critical, ext->value
    };
    return extension_decode(ext->object.nid, &extension);
}

void *X509_get_ext_d2i(const X509 *x, int nid, int *crit, int *idx) {
    ch_x509_extension extension = {
        {NULL, 0},
        0, {NULL, 0}
    };
    int found_at = -1;
    int first = idx != NULL && *idx >= 0 ? *idx + 1 : 0;
    int count = nid != NID_undef ? extensions_find(x, nid, first, &extension, &found_at) : 0;
    if (idx != NULL) {
        // A walk takes each extension of the number in turn.
        *idx = found_at;
        count = count > 1 ? 1 : count;
    }
    if (count != 1) {
        if (crit != NULL) {
            *crit = count == 0 ? -1 : -2;
        }
        return NULL;
    }
    if (crit != NULL) {
        *crit = extension.critical;
    }
    return extension_decode(nid, &extension);
}
