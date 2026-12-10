// A certificate's names: the X509_NAME calls. Contracts in openssl/x509.h
// and x509_object.h.
//
// chapulin's readers walk a Name (x509_fields.h): one call opens it, one
// takes each RelativeDistinguishedName off it, and one each attribute.
// This file counts the attributes, allocates an entry for each, and
// copies the ranges the readers gave. It copies each value into the
// name's own block and ends it with a byte of 0, as OpenSSL ends each
// string: a program such as curl calls strlen on a value's data. It reads
// no byte of the name: it compares each value's tag with the types
// OpenSSL takes.
#include "x509_object.h"

#include <limits.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>

#include "error_queue.h"

// One walk over a name's attributes. The pass that counts holds no
// entries. count is the attributes walked, and text_len the bytes that
// their values take, each with the byte of 0 after it. The pass that
// writes copies each value to text, which is zeroed and holds the
// text_len bytes of the pass that counted.
typedef struct {
    X509_NAME_ENTRY *entries;
    uint8_t *text;
    size_t text_len;
    int count;
} name_walk;

// Called for each attribute of a name, in the certificate's order, with
// the count of the sets before the attribute's.
static void attribute_take(const ch_x509_attribute *attribute, name_walk *walk, int set) {
    const size_t at = walk->text_len;
    // A length the readers give is 65,535 at most (x509_fields.h), and a
    // name's attributes lie in one TLV of that length at most.
    walk->text_len += attribute->value.len + 1;
    if (walk->entries == NULL) {
        return;
    }
    X509_NAME_ENTRY *entry = &walk->entries[walk->count];
    entry->set = set;
    entry->object.oid = attribute->type.bytes;
    entry->object.oid_len = attribute->type.len;
    entry->object.nid = object_nid(attribute->type.bytes, attribute->type.len);
    uint8_t *copy = walk->text + at;
    if (attribute->value.len != 0) {
        memcpy(copy, attribute->value.bytes, attribute->value.len);
    }
    entry->value.length = (int)attribute->value.len;
    entry->value.type = attribute->value_tag;
    entry->value.data = copy;
    entry->value.flags = 0;
}

// The types of an attribute's value that OpenSSL's decoder of a Name
// takes and that ch_x509_character_next reads. OpenSSL reads a value as
// ASN1_PRINTABLE, whose types refuse a VisibleString, a time and
// several more (crypto/asn1/tasn_dec.c). It converts each string of
// these seven types but NumericString to UTF-8, and refuses a name
// whose characters do not convert (crypto/x509/x_name.c). chapulin's
// readers hold those characters (x509_fields.h). OpenSSL also takes a
// BIT STRING, a SEQUENCE and the types it does not know, which the layer
// refuses: it holds no reader of their bytes.
static int value_tag_ok(uint8_t tag) {
    switch (tag) {
    case CH_X509_STRING_UTF8:
    case CH_X509_STRING_NUMERIC:
    case CH_X509_STRING_PRINTABLE:
    case CH_X509_STRING_T61:
    case CH_X509_STRING_IA5:
    case CH_X509_STRING_UNIVERSAL:
    case CH_X509_STRING_BMP:
        return 1;
    default:
        return 0;
    }
}

// Walks the attributes of the names at names, and counts them and their
// values' bytes in walk. It writes each to the next of walk's entries
// where they are not NULL. Returns 1, or 0 for bytes the readers refuse
// and for a value of a type value_tag_ok refuses.
static int attributes_walk(ch_x509_range names, name_walk *walk) {
    ch_x509_range set;
    ch_x509_attribute attribute;
    int sets = 0;
    int got = 0;
    while ((got = ch_x509_name_next(&names, &set)) == 1) {
        int inner = 0;
        while (walk->count < INT_MAX && (inner = ch_x509_attribute_next(&set, &attribute)) == 1) {
            if (!value_tag_ok(attribute.value_tag)) {
                return 0;
            }
            attribute_take(&attribute, walk, sets);
            walk->count++;
        }
        if (inner != 0) {
            return 0;
        }
        // A set holds one attribute or more, so sets stays at or under count.
        sets++;
    }
    return got == 0;
}

X509_NAME *x509_name_read(const ch_x509_range *tlv) {
    ch_x509_range names;
    name_walk counted = {0};
    if (ch_x509_sequence_open(tlv, &names) != CH_OK || !attributes_walk(names, &counted)) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED,
                 "chapulin's readers, or the string types OpenSSL takes, refuse a name of this "
                 "certificate");
        return NULL;
    }
    // The values lie after the entries, in the name's one block.
    const size_t entries_len = (size_t)counted.count * sizeof(X509_NAME_ENTRY);
    X509_NAME *name = OPENSSL_zalloc(sizeof *name + entries_len + counted.text_len);
    if (name == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    name->count = counted.count;
    name_walk written = {.entries = name->entries, .text = (uint8_t *)name->entries + entries_len};
    (void)attributes_walk(names, &written);
    return name;
}

X509_NAME *x509_name_copy(const uint8_t *tlv, size_t tlv_len) {
    uint8_t *owned = OPENSSL_memdup(tlv, tlv_len);
    if (owned == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    const ch_x509_range range = {owned, tlv_len};
    X509_NAME *name = x509_name_read(&range);
    if (name == NULL) {
        OPENSSL_free(owned);
        return NULL;
    }
    name->owned = owned;
    name->owned_len = tlv_len;
    return name;
}

void X509_NAME_free(X509_NAME *a) {
    if (a == NULL) {
        return;
    }
    OPENSSL_free(a->owned);
    OPENSSL_free(a);
}

int X509_NAME_entry_count(const X509_NAME *name) {
    return name != NULL ? name->count : 0;
}

int X509_NAME_get_index_by_NID(const X509_NAME *name, int nid, int lastpos) {
    if (nid == NID_undef || OBJ_nid2sn(nid) == NULL) {
        ERR_clear_error(); // -2 is the answer for a number the layer lacks
        return -2;
    }
    if (name == NULL) {
        return -1;
    }
    for (int i = lastpos < 0 ? 0 : lastpos + 1; i < name->count; i++) {
        if (name->entries[i].object.nid == nid) {
            return i;
        }
    }
    return -1;
}

// OpenSSL 3 gives an entry, its object and its string from a const name
// without const. Each belongs to the X509, which nothing changes, so the
// casts below add nothing a program may write through.
CH_OPENSSL_API_CONST X509_NAME_ENTRY *X509_NAME_get_entry(const X509_NAME *name, int loc) {
    if (name == NULL || loc < 0 || loc >= name->count) {
        return NULL;
    }
    return (CH_OPENSSL_API_CONST X509_NAME_ENTRY *)&name->entries[loc];
}

int X509_NAME_get_text_by_NID(const X509_NAME *name, int nid, char *buf, int len) {
    int at = X509_NAME_get_index_by_NID(name, nid, -1);
    if (at < 0) {
        return -1;
    }
    const ASN1_STRING *value = &name->entries[at].value;
    if (buf == NULL) {
        return value->length;
    }
    if (len <= 0) {
        return 0;
    }
    int copied = value->length < len - 1 ? value->length : len - 1;
    memcpy(buf, value->data, (size_t)copied);
    buf[copied] = '\0';
    return copied;
}

CH_OPENSSL_API_CONST ASN1_OBJECT *X509_NAME_ENTRY_get_object(const X509_NAME_ENTRY *ne) {
    return ne != NULL ? (CH_OPENSSL_API_CONST ASN1_OBJECT *)&ne->object : NULL;
}

CH_OPENSSL_API_CONST ASN1_STRING *X509_NAME_ENTRY_get_data(const X509_NAME_ENTRY *ne) {
    return ne != NULL ? (CH_OPENSSL_API_CONST ASN1_STRING *)&ne->value : NULL;
}
