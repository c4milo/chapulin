// The rules that ch_x509_extension_value_check holds an extension's value
// to (docs/decisions.md 264). Each value is held to its type's ASN.1
// notation in DER, and to each rule that RFC 5280 section 4.2 states on
// that value alone. A certificate file (INV-5): it reads bytes that a
// reader of x509_fields.h gave, through those readers, and a session
// calls it only through webpki_values.c, webpki_cert.c and webpki_ext.c
// (docs/decisions.md 265). Bodies
// in x509_extension_check.c, x509_extension_names.c,
// x509_extension_or_address.c, x509_extension_policies.c and
// x509_extension_resources.c.
#ifndef CH_X509_EXTENSION_CHECK_H
#define CH_X509_EXTENSION_CHECK_H

#include <stddef.h>
#include <stdint.h>

#include "buf.h"
#include "x509_fields.h"

// Whether the value_len bytes at value are a value that the extension
// whose extnID content is the id_len bytes at id may hold. Returns 1 for
// such a value, and for an extnID that the file does not name. Returns 0
// for any other value.
int x509_extension_value_ok(const uint8_t *id, size_t id_len, const uint8_t *value,
                            size_t value_len);

// The rule that an iPAddress GeneralName's length follows, where RFC 5280
// states one. Each extension's check names the rule of its own names.
typedef enum {
    X509_IP_ANY = 0,     // no length rule
    X509_IP_ADDRESS = 1, // 4 or 16 bytes (RFC 5280 section 4.2.1.6)
    X509_IP_RANGE = 2,   // 8 or 32 bytes (RFC 5280 section 4.2.1.10)
} x509_ip_rule;

// The checks of each extension the file names. Each takes the
// extension's whole value and returns 1 or 0, as x509_extension_value_ok
// does.
int x509_extension_alternative_names_ok(const ch_x509_range *value);
int x509_extension_access_ok(const ch_x509_range *value);
int x509_extension_name_constraints_ok(const ch_x509_range *value);
int x509_extension_distribution_points_ok(const ch_x509_range *value);
int x509_extension_policies_ok(const ch_x509_range *value);
int x509_extension_policy_mappings_ok(const ch_x509_range *value);
int x509_extension_address_blocks_ok(const ch_x509_range *value);
int x509_extension_as_identifiers_ok(const ch_x509_range *value);
int x509_extension_proxy_ok(const ch_x509_range *value);

// The readers the five files share, each over x509_der.c's canonical DER.
// Each returns 1 and moves r past what it read, or returns 0.

// One TLV of tag. *content becomes its content, which may hold no byte.
int x509_extension_open(rbuf *r, uint8_t tag, ch_x509_range *content);
// One TLV of any tag whose number is under 31, which x509_value_ok
// takes. *tag becomes its tag byte where tag is not NULL.
int x509_extension_any(rbuf *r, uint8_t *tag);
// One OBJECT IDENTIFIER in DER. *oid becomes its content.
int x509_extension_oid(rbuf *r, ch_x509_range *oid);
// One INTEGER of the tag byte tag, in DER and not below zero: the
// notation's INTEGER (0..MAX). *zero becomes 1 for the value 0 and 0 for
// any other, where zero is not NULL.
int x509_extension_unsigned(rbuf *r, uint8_t tag, uint8_t *zero);
// Whether the next byte of r is tag. r does not move.
int x509_extension_tag_follows(const rbuf *r, uint8_t tag);
// Whether r read without error to its end.
int x509_extension_end(const rbuf *r);
// Whether the len bytes at a equal the want_len bytes at want.
int x509_extension_bytes_are(const uint8_t *a, size_t len, const uint8_t *want, size_t want_len);

// The content of a GeneralNames: one GeneralName or more (RFC 5280
// section 4.2.1.6), each held to its type, and an iPAddress to ip_rule.
// *directory_names becomes the count of directoryNames, where
// directory_names is not NULL.
int x509_extension_general_names(const ch_x509_range *content, x509_ip_rule ip_rule,
                                 size_t *directory_names);
// One GeneralName that x509_general_name_next gave, held to its type.
int x509_extension_general_name(const ch_x509_general_name *name, x509_ip_rule ip_rule);
// The content of a RelativeDistinguishedName: one AttributeTypeAndValue
// or more (RFC 5280 section 4.1.2.4).
int x509_extension_attributes(const ch_x509_range *content);
// The whole TLV of one Name: a SEQUENCE of RelativeDistinguishedNames,
// which may hold none, each held to x509_extension_attributes (RFC 5280
// section 4.1.2.4).
int x509_extension_name(const ch_x509_range *name);
// The content of an x400Address: one ORAddress (RFC 5280 Appendix A.1).
int x509_extension_or_address(const ch_x509_range *content);

#endif
