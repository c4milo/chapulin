// Thirteen calls of x509_fields.h (docs/decisions.md 256), each over its
// body in x509_fields.c, x509_fields_values.c or x509_fields_text.c,
// which x509_fields_read.h names. A certificate file (INV-5), as those
// three are: no session calls a ch_x509_ call. Outside an X509_FIELDS
// build it holds nothing.
#include "x509_fields.h"

#ifdef CH_X509_FIELDS

#include "x509_fields_read.h"

int ch_x509_fields_read(const uint8_t *der, size_t der_len, ch_x509_fields *fields) {
    return x509_fields_read(der, der_len, fields);
}

int ch_x509_sequence_open(const ch_x509_range *tlv, ch_x509_range *content) {
    return x509_sequence_open(tlv, content);
}

int ch_x509_public_key_read(const ch_x509_range *public_key_info, ch_x509_public_key *key) {
    return x509_public_key_read(public_key_info, key);
}

int ch_x509_name_next(ch_x509_range *rest, ch_x509_range *attributes) {
    return x509_name_next(rest, attributes);
}

int ch_x509_attribute_next(ch_x509_range *rest, ch_x509_attribute *attribute) {
    return x509_attribute_next(rest, attribute);
}

int ch_x509_extension_next(ch_x509_range *rest, ch_x509_extension *extension) {
    return x509_extension_next(rest, extension);
}

int ch_x509_general_name_next(ch_x509_range *rest, ch_x509_general_name *name) {
    return x509_general_name_next(rest, name);
}

int ch_x509_object_next(ch_x509_range *rest, ch_x509_range *oid) {
    return x509_object_next(rest, oid);
}

int ch_x509_basic_constraints_read(const ch_x509_range *value,
                                   ch_x509_basic_constraints *constraints) {
    return x509_basic_constraints_read(value, constraints);
}

int ch_x509_key_usage_read(const ch_x509_range *value, uint16_t *bits) {
    return x509_key_usage_read(value, bits);
}

int ch_x509_subject_key_identifier_read(const ch_x509_range *value, ch_x509_range *key_identifier) {
    return x509_subject_key_identifier_read(value, key_identifier);
}

int ch_x509_authority_key_identifier_read(const ch_x509_range *value,
                                          ch_x509_authority_key_identifier *identifier) {
    return x509_authority_key_identifier_read(value, identifier);
}

int ch_x509_character_next(uint8_t tag, ch_x509_range *rest, uint32_t *character) {
    return x509_character_next(tag, rest, character);
}

#endif // CH_X509_FIELDS
