// What an X509 holds, and the certificates a client's session verified.
// The x509_ and ssl_ files of the layer include this header, and a
// program sees none of it.
//
// The layer reads no byte of a certificate itself (docs/openssl.md). An
// X509 is a copy of the DER that chapulin's session verified and handed
// over (session_report.h, ch_peer_certificate), with a reference count.
#ifndef CHAPULIN_OPENSSL_X509_OBJECT_H
#define CHAPULIN_OPENSSL_X509_OBJECT_H

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#include <openssl/x509.h>

#include "chapulin_object.h"
#include "evp_pkey.h"

#if CH_OPENSSL_API != 3
// What an ASN1_STRING holds, and the flag of a BIT STRING's, which
// openssl/asn1.h shows a program at line 3 alone.
#define ASN1_STRING_FLAG_BITS_LEFT 0x08
struct asn1_string_st {
    int length;
    int type;
    unsigned char *data;
    long flags;
};
#endif

// An object identifier of a certificate: the content of its OBJECT
// IDENTIFIER inside the X509's bytes, and its number, or NID_undef.
struct asn1_object_st {
    const uint8_t *oid;
    size_t oid_len;
    int nid;
};

// One attribute of a name: its type, whose bytes lie in the X509's, and
// its value, a copy in the name's block that a byte of 0 follows. set
// counts the RelativeDistinguishedNames before the one that holds the
// attribute, so two attributes of one set have one value.
struct X509_name_entry_st {
    ASN1_OBJECT object;
    ASN1_STRING value;
    int set;
};

// A name: its attributes in the certificate's order, and after them, in
// the same block, a copy of each value with a byte of 0 after it. The
// bytes of each type lie in an X509's, or in owned for a name that belongs
// to no certificate, which X509_NAME_free then frees. owned is NULL for a
// name of an X509.
struct X509_name_st {
    int count;
    uint8_t *owned;
    size_t owned_len;
    X509_NAME_ENTRY entries[];
};

// One extension of a certificate: its identifier, its critical flag, and
// the content of its value's OCTET STRING, as a range and as the string
// X509_EXTENSION_get_data gives. The bytes lie in its X509's.
struct X509_extension_st {
    ASN1_OBJECT object;
    int critical;
    ch_x509_range value;
    ASN1_OCTET_STRING data;
};

// An AlgorithmIdentifier of a certificate, as X509_ALGOR_get0 gives it
// (openssl/x509.h): its identifier, and the type of its parameters with
// their value. The bytes lie in its X509's.
struct X509_algor_st {
    ASN1_OBJECT algorithm;
    // V_ASN1_UNDEF, V_ASN1_NULL, V_ASN1_OBJECT, V_ASN1_SEQUENCE or
    // V_ASN1_OTHER.
    int parameters_type;
    // The parameters of type V_ASN1_OBJECT: the identifier they hold.
    ASN1_OBJECT parameters_object;
    // The parameters of type V_ASN1_SEQUENCE or V_ASN1_OTHER: their
    // whole TLV.
    ASN1_STRING parameters_tlv;
};

// A certificate's SubjectPublicKeyInfo: its algorithm, the bytes of its
// BIT STRING after the count of unused bits, and its whole TLV, which
// i2d_X509_PUBKEY gives. The bytes lie in its X509's.
struct X509_pubkey_st {
    X509_ALGOR algorithm;
    ch_x509_range key;
    ch_x509_range info;
};

// A certificate's two dates, and the characters of the longer form of a
// Time, a GeneralizedTime (RFC 5280 section 4.1.2.5.2).
#define X509_TIMES 2
#define X509_TIME_LEN_MAX 15

struct x509_st {
    atomic_int references;
    // The ranges of the certificate's fields inside der, which
    // chapulin's reader found (x509_fields.h).
    ch_x509_fields fields;
    X509_NAME *subject;
    X509_NAME *issuer;
    // serialNumber as OpenSSL holds an INTEGER (openssl/asn1.h). Its
    // bytes are the X509's own, which X509_free frees.
    ASN1_INTEGER serial;
    // The certificate's extensions in their order: extension_count of
    // them, in the X509's own block, after der.
    int extension_count;
    X509_EXTENSION *extensions;
    // The same extensions as a stack, for X509_get0_extensions: NULL for
    // a certificate that has none. X509_free frees it.
    OPENSSL_STACK *extension_stack;
    // signatureAlgorithm and signatureValue, for X509_get0_signature,
    // and subjectPublicKeyInfo, for X509_get_X509_PUBKEY.
    X509_ALGOR signature_algorithm;
    ASN1_BIT_STRING signature;
    X509_PUBKEY public_key;
    // The same key as an EVP_PKEY, for X509_get0_pubkey and
    // X509_get_pubkey: its kind, which is EVP_PKEY_KIND_NONE for a key
    // that chapulin's key check refuses, and this X509.
    EVP_PKEY key;
    // notBefore and notAfter as OpenSSL holds a Time (openssl/asn1.h),
    // each over its copy in time_text, which a byte of 0 follows.
    ASN1_TIME not_before;
    ASN1_TIME not_after;
    uint8_t time_text[X509_TIMES][X509_TIME_LEN_MAX + 1];
    size_t der_len;
    uint8_t der[]; // der_len bytes: one certificate, as the peer sent it
};

// A copy of the der_len bytes at der as an X509 with one reference, with
// its fields found and its two names read. It takes no certificate that
// OpenSSL's d2i_X509 refuses: chapulin's readers hold every field that
// d2i_X509 decodes, its key and its names among them, to DER
// (x509_fields.h), and x509_name_read holds a name to the string types
// OpenSSL takes. Returns NULL with an error queued: ERR_R_MALLOC_FAILURE
// when an allocation fails, and ERR_R_UNSUPPORTED for bytes that it does
// not take as one certificate.
X509 *x509_from_der(const uint8_t *der, size_t der_len);

// The extensions of the certificate whose der_len bytes are at der: how
// many it has, or -1 for bytes that chapulin's readers do not take as one
// certificate whose extensions read whole (x509_extensions.c).
int x509_extensions_count(const uint8_t *der, size_t der_len);

// Writes x's extensions to x->extensions, x->extension_count of them,
// which x509_extensions_count counted from x's bytes, and makes
// x->extension_stack of them where x has one or more. Returns 1, or 0
// with an error queued when an allocation fails.
int x509_extensions_fill(X509 *x);

// Writes the AlgorithmIdentifier whose identifier's content is oid and
// whose parameters' whole TLV is parameters, with a len of 0 for none:
// ranges of an X509's bytes (x509_algorithm.c).
void x509_algorithm_fill(X509_ALGOR *algorithm, const ch_x509_range *oid,
                         const ch_x509_range *parameters);

// Writes x->signature_algorithm and x->signature from x's fields
// (x509_signature.c), and x->public_key and x->key from the three parts
// of x's key, which chapulin's reader gave (x509_public_key.c).
void x509_signature_fill(X509 *x);
void x509_public_key_fill(X509 *x, const ch_x509_public_key *key);

// The modulus of x's RSA key, or its public exponent where exponent is
// not 0, through chapulin's readers (x509_fields.h): *value its absolute
// value, most significant byte first, in *value_len bytes of
// OPENSSL_malloc that the caller frees. Returns 1, or 0 with an error
// queued when an allocation fails and for a key that chapulin does not
// read as an RSA key (x509_public_key.c).
int x509_rsa_number_read(const X509 *x, int exponent, uint8_t **value, size_t *value_len);

// Writes x's two Times, from the fields that chapulin's reader found
// (x509_time.c).
void x509_times_fill(X509 *x);

// Reads x's serial number from x's fields into x->serial, whose bytes it
// allocates (x509_serial.c). Returns 1, or 0 with an error queued, as
// x509_from_der does.
int x509_serial_read(X509 *x);

// Reads the Name whose whole TLV is tlv, bytes of an X509, as an
// X509_NAME (x509_name.c). Returns NULL with an error queued, as
// x509_from_der does.
X509_NAME *x509_name_read(const ch_x509_range *tlv);

// A copy of the Name whose whole TLV is the tlv_len bytes at tlv, as an
// X509_NAME that owns its bytes: one name of the list
// SSL_load_client_CA_file gives. Returns NULL with an error queued, as
// x509_from_der does.
X509_NAME *x509_name_copy(const uint8_t *tlv, size_t tlv_len);

// The number of the object identifier whose content is the oid_len bytes
// at oid, or NID_undef for one the layer has no row for (objects.c).
int object_nid(const uint8_t *oid, size_t oid_len);

// Writes the arcs of object as text to buffer, with a terminator: each arc
// in decimal and a '.' between two (object_text.c). Returns the
// characters without the terminator. Returns 0, with no error queued,
// where the text and its terminator pass buffer_len bytes, and where
// OBJ_obj2txt returns -1.
int object_arcs_text(const ASN1_OBJECT *object, char *buffer, size_t buffer_len);

// The certificates of one verified path, the leaf first. A connection
// and each session made from it hold a reference.
typedef struct {
    atomic_int references;
    size_t count; // 1 or more
    // The same certificates as a stack, for SSL_get_peer_cert_chain. It
    // holds a reference of its own to each, so a program may take one
    // off it and free it (openssl/x509.h, sk_X509_pop).
    OPENSSL_STACK *stack;
    X509 *certificates[];
} peer_chain;

// The certificates that a connected session reports
// (ch_peer_certificate), as a chain with one reference. Returns NULL
// with *failed 0 when the session reports none: a PSK authenticated it.
// Returns NULL with *failed 1, and an error queued, where x509_from_der
// does for one of them.
peer_chain *peer_chain_read(const ch_tls *report, int *failed);
// The count certificates whose DER the der_lens bytes at ders hold, each
// read as x509_from_der reads it, as a chain with one reference. Returns
// NULL with an error queued where x509_from_der does for one of them.
peer_chain *peer_chain_from_der(const uint8_t *const *ders, const size_t *der_lens, size_t count);
// One more reference to chain, which may be NULL. Returns chain.
peer_chain *peer_chain_keep(peer_chain *chain);
// Gives up one reference to chain, which may be NULL.
void peer_chain_free(peer_chain *chain);

#endif
