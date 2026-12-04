// The bodies of thirteen calls of x509_fields.h, under the names that the
// library's own files call (docs/decisions.md 256). Each takes and
// answers what the ch_x509_ call of the same name does, and that call's
// contract in x509_fields.h is its contract. x509_fields_calls.c
// defines the ch_x509_ calls over them in an X509_FIELDS=on object, and
// the library's own files never call a ch_x509_ name. A certificate
// file (INV-5). Bodies in x509_fields.c, x509_fields_values.c and
// x509_fields_text.c. x509_fields_read_uncompared, the fourteenth, has no
// ch_x509_ call.
#ifndef CH_X509_FIELDS_READ_H
#define CH_X509_FIELDS_READ_H

#include <stddef.h>
#include <stdint.h>

#include "x509_fields.h"

int x509_fields_read(const uint8_t *der, size_t der_len, ch_x509_fields *fields);
// As x509_fields_read, except that it does not compare the outer
// signatureAlgorithm with the TBSCertificate's signature field (RFC 5280
// section 4.1.1.2). webpki_values.c reads with it: the parse of a chain
// entry compares the two, and the parse of an anchor's certificate does
// not (docs/decisions.md 260 and 262).
int x509_fields_read_uncompared(const uint8_t *der, size_t der_len, ch_x509_fields *fields);
int x509_sequence_open(const ch_x509_range *tlv, ch_x509_range *content);
int x509_public_key_read(const ch_x509_range *public_key_info, ch_x509_public_key *key);
int x509_name_next(ch_x509_range *rest, ch_x509_range *attributes);
int x509_attribute_next(ch_x509_range *rest, ch_x509_attribute *attribute);
int x509_extension_next(ch_x509_range *rest, ch_x509_extension *extension);
int x509_general_name_next(ch_x509_range *rest, ch_x509_general_name *name);
int x509_object_next(ch_x509_range *rest, ch_x509_range *oid);
int x509_basic_constraints_read(const ch_x509_range *value, ch_x509_basic_constraints *constraints);
int x509_key_usage_read(const ch_x509_range *value, uint16_t *bits);
int x509_subject_key_identifier_read(const ch_x509_range *value, ch_x509_range *key_identifier);
int x509_authority_key_identifier_read(const ch_x509_range *value,
                                       ch_x509_authority_key_identifier *identifier);
int x509_character_next(uint8_t tag, ch_x509_range *rest, uint32_t *character);

#endif
