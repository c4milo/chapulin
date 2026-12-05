// The object identifiers the layer knows, by OpenSSL's numbers and names
// (docs/openssl.md, "A certificate's names"). openssl/obj_mac.h holds
// the NID_, SN_ and LN_ macros of each: the attributes of a name, the
// extensions, the signature algorithms and their digests and key types.
#ifndef OPENSSL_OBJECTS_H
#define OPENSSL_OBJECTS_H

#include <openssl/asn1.h>
#include <openssl/obj_mac.h>

#ifdef __cplusplus
extern "C" {
#endif

// The short name and the long name of the object identifier with number
// n, such as "CN" and "commonName". Each returns NULL, with an error
// queued, for a number that is none of the layer's.
const char *OBJ_nid2sn(int n);
const char *OBJ_nid2ln(int n);

// The number of an object identifier of a certificate, or NID_undef for
// one the layer has no number for, and for NULL.
int OBJ_obj2nid(const ASN1_OBJECT *o);

// The number of the object that s names: one of the layer's short or long
// names, compared with their case, or an identifier's numbers, such as
// "2.5.29.17". Gives NID_undef for any other text and for NULL.
int OBJ_txt2nid(const char *s);

// An object identifier as text, in buf: at most buf_len - 1 characters
// and a terminator. With no_name 0 the text is the long name of an
// identifier the layer has a number for, such as "commonName". For any
// other identifier, and with no_name 1, it is the arcs in decimal with
// a '.' between two, such as "2.5.4.3", which chapulin's reader gives
// (x509_fields.h, ch_x509_object_arcs_read). Returns the bytes of the
// whole text, which may be more than buf holds, and writes nothing to a
// NULL buf or under a buf_len of 0 or less. Returns 0, with buf empty,
// for a NULL a. Returns -1 with an error queued and buf empty: for an
// identifier of more than 586 bytes, as OpenSSL does, for content that
// is no identifier's, and for an arc above 2^64 - 1, which OpenSSL
// writes.
int OBJ_obj2txt(char *buf, int buf_len, const ASN1_OBJECT *a, int no_name);

// The digest and the key type of the signature algorithm with number
// signid, in *pdig_nid and *ppkey_nid where each is not NULL. The digest
// is NID_undef for an algorithm that names none by its number alone:
// RSASSA-PSS, Ed25519 and ML-DSA-87. Returns 1, or 0 for a number that
// is no signature algorithm of the layer's.
int OBJ_find_sigid_algs(int signid, int *pdig_nid, int *ppkey_nid);

#ifdef __cplusplus
}
#endif
#endif
