// The content rules that the readers of x509_fields.h hold a value to:
// X.690's rules for the content of an OBJECT IDENTIFIER, of a BIT STRING
// and of each universal type a value may carry. A certificate file
// (INV-5): x509_fields.c and x509_fields_values.c call it, and a session
// reaches it only through webpki_values.c (docs/decisions.md 265). Bodies
// in x509_fields_content.c.
#ifndef CH_X509_FIELDS_CONTENT_H
#define CH_X509_FIELDS_CONTENT_H

#include <stddef.h>
#include <stdint.h>

// Whether the len bytes at content are the content of one OBJECT
// IDENTIFIER in DER: one byte or more, each subidentifier in its fewest
// bytes, and a last byte that ends a subidentifier (X.690 section
// 8.19.2).
int x509_object_identifier_ok(const uint8_t *content, size_t len);

// Whether the len bytes at content are the content of one BIT STRING in
// DER: a count of unused bits from 0 to 7, which is 0 where the string
// holds no bit (X.690 section 8.6.2), and unused bits of 0 (X.690
// section 11.2.1).
int x509_bit_string_ok(const uint8_t *content, size_t len);

// Whether one TLV whose tag byte is tag, with the len bytes at content,
// is a value that DER writes. A tag that is not universal names a type
// that the caller reads, so the call takes it. A universal tag holds its
// value to X.690: the form, primitive or constructed, that its type
// takes, and the content rules of BOOLEAN, INTEGER, ENUMERATED, BIT
// STRING, NULL, OBJECT IDENTIFIER, RELATIVE-OID, UTCTime and
// GeneralizedTime, and of the three string types whose characters take
// more than one byte. The call refuses tag number 0, which DER never
// writes.
int x509_value_ok(uint8_t tag, const uint8_t *content, size_t len);

#endif
