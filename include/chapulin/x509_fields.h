// Readers of a certificate's fields (docs/decisions.md 259): the calls a
// program makes on a certificate that ch_peer_certificate gave it
// (session_report.h). A host TRUST=webpki object built with
// X509_FIELDS=on, which defines CH_X509_FIELDS, exports the calls below.
//
// No call returns a verdict about a certificate. None checks a
// signature, a date against a clock, a name or a profile: the session did
// that before ch_peer_certificate gave the certificate. These calls find fields, and
// no session calls them.
//
// Each call reads DER that the caller holds, and gives ranges inside
// those bytes. It copies nothing, allocates nothing and keeps no pointer
// once it returns. ch_x509_integer_read alone writes bytes: an INTEGER's
// absolute value, to a buffer of the caller's. Each holds what it reads to
// canonical DER (x509_der.h): a definite length in its shortest form, at
// most 65,535 bytes. Each OBJECT IDENTIFIER a call gives holds one byte
// or more, each subidentifier in its fewest bytes (X.690 section
// 8.19.2). A value whose tag a call gives, an attribute's value or an
// algorithm's parameters, takes the form and the content that X.690
// gives its universal type: a BOOLEAN of 0x00 or 0xff, an INTEGER or an
// ENUMERATED in its shortest form, a BIT STRING with no unused bit set,
// a NULL of no byte, an OBJECT IDENTIFIER as above, a UTCTime or a
// GeneralizedTime that ends in 'Z', and the characters of a UTF8String,
// a BMPString or a UniversalString as ch_x509_character_next reads
// them. A tag of another class names a type the caller reads. A session
// under pins alone read its leaf's key and no other field, so these
// calls may refuse a certificate that such a session took.
//
// One image may link one object of each transport, so each call carries
// the object's transport in its symbol name, as ch_srv_check does
// (docs/decisions.md 61).
#ifndef CH_X509_FIELDS_H
#define CH_X509_FIELDS_H

#include <stddef.h>
#include <stdint.h>

#include "result.h"

#if defined(CH_X509_FIELDS) && !defined(CH_CPU_RUNTIME)
#error "CH_X509_FIELDS needs a host object: no device object has a measured budget for these calls"
#endif
#if defined(CH_X509_FIELDS) && !defined(CH_TRUST_WEBPKI)
#error                                                                                             \
    "CH_X509_FIELDS needs TRUST=webpki, whose object packages the DER reader and gives the certificates"
#endif

// len bytes at bytes, inside the DER the caller passed.
typedef struct {
    const uint8_t *bytes;
    size_t len;
} ch_x509_range;

// The fields of one certificate (RFC 5280 section 4.1). A whole TLV is a
// field with its tag and its length. A content is the bytes after them.
typedef struct {
    // TBSCertificate, the whole TLV: the bytes the signature covers.
    ch_x509_range tbs;
    // 1, 2 or 3.
    uint8_t version;
    // serialNumber: the INTEGER's content, most significant byte first.
    ch_x509_range serial;
    // issuer and subject: each Name's whole TLV.
    ch_x509_range issuer;
    ch_x509_range subject;
    // notBefore and notAfter: each Time's content, the 13 characters
    // "YYMMDDHHMMSSZ" of a UTCTime or the 15 characters
    // "YYYYMMDDHHMMSSZ" of a GeneralizedTime. The call checks the length
    // and the last character alone, and ch_x509_time_read reads the
    // fields.
    ch_x509_range not_before;
    ch_x509_range not_after;
    // subjectPublicKeyInfo, the whole TLV: the bytes an SPKI pin hashes.
    ch_x509_range public_key_info;
    // extensions: the content of the SEQUENCE OF Extension, for
    // ch_x509_extension_next. A len of 0 where the certificate has none.
    ch_x509_range extensions;
    // signatureAlgorithm: the content of its OBJECT IDENTIFIER, and the
    // whole TLV of its parameters, with a len of 0 where it has none. The
    // call requires the TBSCertificate's signature field to hold the same
    // bytes (RFC 5280 section 4.1.1.2).
    ch_x509_range signature_algorithm;
    ch_x509_range signature_parameters;
    // signatureValue: the BIT STRING's bytes after its count of unused
    // bits, which the call requires to be 0.
    ch_x509_range signature;
} ch_x509_fields;

// One AttributeTypeAndValue of a Name (RFC 5280 section 4.1.2.4).
typedef struct {
    ch_x509_range type;  // the content of its OBJECT IDENTIFIER
    uint8_t value_tag;   // the tag of its value, such as 0x0c for a UTF8String
    ch_x509_range value; // the content of its value
} ch_x509_attribute;

// One Extension (RFC 5280 section 4.1).
typedef struct {
    ch_x509_range id;    // extnID: the content of its OBJECT IDENTIFIER
    uint8_t critical;    // 1 or 0
    ch_x509_range value; // extnValue: the content of its OCTET STRING
} ch_x509_extension;

// The tag of each GeneralName (RFC 5280 section 4.2.1.6).
#define CH_X509_GENERAL_NAME_OTHER 0xa0
#define CH_X509_GENERAL_NAME_EMAIL 0x81
#define CH_X509_GENERAL_NAME_DNS 0x82
#define CH_X509_GENERAL_NAME_X400 0xa3
#define CH_X509_GENERAL_NAME_DIRECTORY 0xa4
#define CH_X509_GENERAL_NAME_EDI_PARTY 0xa5
#define CH_X509_GENERAL_NAME_URI 0x86
#define CH_X509_GENERAL_NAME_IP 0x87
#define CH_X509_GENERAL_NAME_REGISTERED_ID 0x88

// One GeneralName: its tag, one of the nine above, and its content.
typedef struct {
    uint8_t tag;
    ch_x509_range value;
} ch_x509_general_name;

// The tag byte of each string type whose characters
// ch_x509_character_next reads (X.680 section 41).
#define CH_X509_STRING_UTF8 0x0c
#define CH_X509_STRING_NUMERIC 0x12
#define CH_X509_STRING_PRINTABLE 0x13
#define CH_X509_STRING_T61 0x14
#define CH_X509_STRING_IA5 0x16
#define CH_X509_STRING_VISIBLE 0x1a
#define CH_X509_STRING_UNIVERSAL 0x1c
#define CH_X509_STRING_BMP 0x1e

// basicConstraints, as ch_x509_basic_constraints_read reads it.
typedef struct {
    // 1 for cA TRUE, and 0 where cA is absent.
    uint8_t ca;
    // pathLenConstraint: the content of its INTEGER, or no byte where it
    // is absent.
    ch_x509_range path_len;
} ch_x509_basic_constraints;

// The bits of KeyUsage (RFC 5280 section 4.2.1.3), as
// ch_x509_key_usage_read writes them: bit i of the mask is bit i of the
// BIT STRING.
#define CH_X509_KEY_USAGE_DIGITAL_SIGNATURE 0x001
#define CH_X509_KEY_USAGE_NON_REPUDIATION 0x002
#define CH_X509_KEY_USAGE_KEY_ENCIPHERMENT 0x004
#define CH_X509_KEY_USAGE_DATA_ENCIPHERMENT 0x008
#define CH_X509_KEY_USAGE_KEY_AGREEMENT 0x010
#define CH_X509_KEY_USAGE_KEY_CERT_SIGN 0x020
#define CH_X509_KEY_USAGE_CRL_SIGN 0x040
#define CH_X509_KEY_USAGE_ENCIPHER_ONLY 0x080
#define CH_X509_KEY_USAGE_DECIPHER_ONLY 0x100

// authorityKeyIdentifier, as ch_x509_authority_key_identifier_read
// reads it (RFC 5280 section 4.2.1.1). Each of its three fields is
// optional.
typedef struct {
    // keyIdentifier: the content of its OCTET STRING, which may hold no
    // byte. has_key_identifier tells whether the field is present.
    ch_x509_range key_identifier;
    // authorityCertIssuer: the content of its GeneralNames, one
    // GeneralName or more, for ch_x509_general_name_next. No byte where
    // the field is absent.
    ch_x509_range issuer;
    // authorityCertSerialNumber: the content of its INTEGER, for
    // ch_x509_integer_read. No byte where the field is absent.
    ch_x509_range serial;
    // 1 where keyIdentifier is present, and 0 where it is absent.
    uint8_t has_key_identifier;
} ch_x509_authority_key_identifier;

// subjectPublicKeyInfo, as ch_x509_public_key_read reads it (RFC 5280
// section 4.1.2.7).
typedef struct {
    // algorithm: the content of its OBJECT IDENTIFIER, and the whole TLV
    // of its parameters, with a len of 0 where it has none.
    ch_x509_range algorithm;
    ch_x509_range parameters;
    // subjectPublicKey: the BIT STRING's bytes after its count of unused
    // bits, which the call requires to be 0.
    ch_x509_range key;
} ch_x509_public_key;

// The six fields of one Time (RFC 5280 section 4.1.2.5), as
// ch_x509_time_read writes them.
typedef struct {
    uint16_t year;  // 0 to 9999
    uint8_t month;  // 1 to 12
    uint8_t day;    // 1 to the month's length in its year
    uint8_t hour;   // 0 to 23
    uint8_t minute; // 0 to 59
    uint8_t second; // 0 to 59
} ch_x509_time;

#ifdef CH_X509_FIELDS

#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
#define ch_x509_fields_read ch_x509_fields_read_quic_nonblocking
#define ch_x509_sequence_open ch_x509_sequence_open_quic_nonblocking
#define ch_x509_name_next ch_x509_name_next_quic_nonblocking
#define ch_x509_attribute_next ch_x509_attribute_next_quic_nonblocking
#define ch_x509_extension_next ch_x509_extension_next_quic_nonblocking
#define ch_x509_general_name_next ch_x509_general_name_next_quic_nonblocking
#define ch_x509_object_next ch_x509_object_next_quic_nonblocking
#define ch_x509_basic_constraints_read ch_x509_basic_constraints_read_quic_nonblocking
#define ch_x509_key_usage_read ch_x509_key_usage_read_quic_nonblocking
#define ch_x509_public_key_read ch_x509_public_key_read_quic_nonblocking
#define ch_x509_subject_key_identifier_read ch_x509_subject_key_identifier_read_quic_nonblocking
#define ch_x509_authority_key_identifier_read ch_x509_authority_key_identifier_read_quic_nonblocking
#define ch_x509_integer_read ch_x509_integer_read_quic_nonblocking
#define ch_x509_character_next ch_x509_character_next_quic_nonblocking
#define ch_x509_extension_value_check ch_x509_extension_value_check_quic_nonblocking
#define ch_x509_public_key_check ch_x509_public_key_check_quic_nonblocking
#define ch_x509_rsa_public_key_read ch_x509_rsa_public_key_read_quic_nonblocking
#define ch_x509_time_read ch_x509_time_read_quic_nonblocking
#define ch_x509_object_arcs_read ch_x509_object_arcs_read_quic_nonblocking
#elif defined(CH_TRANSPORT_TCP_NONBLOCKING)
#define ch_x509_fields_read ch_x509_fields_read_tcp_nonblocking
#define ch_x509_sequence_open ch_x509_sequence_open_tcp_nonblocking
#define ch_x509_name_next ch_x509_name_next_tcp_nonblocking
#define ch_x509_attribute_next ch_x509_attribute_next_tcp_nonblocking
#define ch_x509_extension_next ch_x509_extension_next_tcp_nonblocking
#define ch_x509_general_name_next ch_x509_general_name_next_tcp_nonblocking
#define ch_x509_object_next ch_x509_object_next_tcp_nonblocking
#define ch_x509_basic_constraints_read ch_x509_basic_constraints_read_tcp_nonblocking
#define ch_x509_key_usage_read ch_x509_key_usage_read_tcp_nonblocking
#define ch_x509_public_key_read ch_x509_public_key_read_tcp_nonblocking
#define ch_x509_subject_key_identifier_read ch_x509_subject_key_identifier_read_tcp_nonblocking
#define ch_x509_authority_key_identifier_read ch_x509_authority_key_identifier_read_tcp_nonblocking
#define ch_x509_integer_read ch_x509_integer_read_tcp_nonblocking
#define ch_x509_character_next ch_x509_character_next_tcp_nonblocking
#define ch_x509_extension_value_check ch_x509_extension_value_check_tcp_nonblocking
#define ch_x509_public_key_check ch_x509_public_key_check_tcp_nonblocking
#define ch_x509_rsa_public_key_read ch_x509_rsa_public_key_read_tcp_nonblocking
#define ch_x509_time_read ch_x509_time_read_tcp_nonblocking
#define ch_x509_object_arcs_read ch_x509_object_arcs_read_tcp_nonblocking
#else
#define ch_x509_fields_read ch_x509_fields_read_tcp_blocking
#define ch_x509_sequence_open ch_x509_sequence_open_tcp_blocking
#define ch_x509_name_next ch_x509_name_next_tcp_blocking
#define ch_x509_attribute_next ch_x509_attribute_next_tcp_blocking
#define ch_x509_extension_next ch_x509_extension_next_tcp_blocking
#define ch_x509_general_name_next ch_x509_general_name_next_tcp_blocking
#define ch_x509_object_next ch_x509_object_next_tcp_blocking
#define ch_x509_basic_constraints_read ch_x509_basic_constraints_read_tcp_blocking
#define ch_x509_key_usage_read ch_x509_key_usage_read_tcp_blocking
#define ch_x509_public_key_read ch_x509_public_key_read_tcp_blocking
#define ch_x509_subject_key_identifier_read ch_x509_subject_key_identifier_read_tcp_blocking
#define ch_x509_authority_key_identifier_read ch_x509_authority_key_identifier_read_tcp_blocking
#define ch_x509_integer_read ch_x509_integer_read_tcp_blocking
#define ch_x509_character_next ch_x509_character_next_tcp_blocking
#define ch_x509_extension_value_check ch_x509_extension_value_check_tcp_blocking
#define ch_x509_public_key_check ch_x509_public_key_check_tcp_blocking
#define ch_x509_rsa_public_key_read ch_x509_rsa_public_key_read_tcp_blocking
#define ch_x509_time_read ch_x509_time_read_tcp_blocking
#define ch_x509_object_arcs_read ch_x509_object_arcs_read_tcp_blocking
#endif

// Reads the der_len bytes at der as one Certificate and writes its
// fields to *fields. The call reads the two algorithm fields and the two
// unique identifiers, each a BIT STRING, to the rules above, and gives
// the Names and subjectPublicKeyInfo whole: ch_x509_name_next,
// ch_x509_attribute_next and ch_x509_public_key_read read them. Returns
// CH_OK. Returns CH_EINVAL for a NULL pointer. Returns CH_EPROTO, with
// *fields not written, for bytes that are not one certificate in
// canonical DER, with nothing after it.
int CH_MUST_USE ch_x509_fields_read(const uint8_t *der, size_t der_len, ch_x509_fields *fields);

// Opens one SEQUENCE: tlv is its whole TLV, and *content becomes its
// content. A Name is a SEQUENCE of RelativeDistinguishedName, for
// ch_x509_name_next. The value of a subjectAltName extension is a
// SEQUENCE of GeneralName, for ch_x509_general_name_next, and that of an
// extendedKeyUsage extension a SEQUENCE of KeyPurposeId, for
// ch_x509_object_next (RFC 5280 section 4.2.1.12). Returns CH_OK.
// Returns CH_EINVAL for a NULL pointer. Returns CH_EPROTO, with *content
// not written, for bytes that are not one SEQUENCE with nothing after
// it.
int CH_MUST_USE ch_x509_sequence_open(const ch_x509_range *tlv, ch_x509_range *content);

// Reads one SubjectPublicKeyInfo: public_key_info is its whole TLV, as
// ch_x509_fields.public_key_info gives it, and *key becomes its three
// parts. SubjectPublicKeyInfo ::= SEQUENCE { algorithm
// AlgorithmIdentifier, subjectPublicKey BIT STRING } (RFC 5280 section
// 4.1). The call reads the algorithm as ch_x509_fields_read reads
// signatureAlgorithm, and does not judge the algorithm, its parameters
// or the key. Returns CH_OK. Returns CH_EINVAL for a NULL pointer.
// Returns CH_EPROTO, with *key not written, for bytes that are not one
// SubjectPublicKeyInfo with nothing after it, and for a BIT STRING whose
// count of unused bits is not 0.
int CH_MUST_USE ch_x509_public_key_read(const ch_x509_range *public_key_info,
                                        ch_x509_public_key *key);

// The five calls below each take the first item off *rest. Each returns
// 1 with the item written and *rest moved past it, and 0 with nothing
// written when *rest holds no byte. Each returns CH_EINVAL for a NULL
// pointer, and CH_EPROTO, with nothing written and *rest as it was, when
// the first bytes of *rest are not such an item. So a caller reads every
// item with one loop that runs while the call returns 1, and has read a
// whole list when the call returned 0.

// One RelativeDistinguishedName of a Name's content: *attributes becomes
// the content of its SET, which holds one AttributeTypeAndValue or more,
// for ch_x509_attribute_next.
int CH_MUST_USE ch_x509_name_next(ch_x509_range *rest, ch_x509_range *attributes);

// One AttributeTypeAndValue of a RelativeDistinguishedName's content.
int CH_MUST_USE ch_x509_attribute_next(ch_x509_range *rest, ch_x509_attribute *attribute);

// One Extension of ch_x509_fields.extensions.
int CH_MUST_USE ch_x509_extension_next(ch_x509_range *rest, ch_x509_extension *extension);

// One GeneralName of a GeneralNames' content. A registeredID's content
// is an OBJECT IDENTIFIER's, held to the rule above.
int CH_MUST_USE ch_x509_general_name_next(ch_x509_range *rest, ch_x509_general_name *name);

// One OBJECT IDENTIFIER of a SEQUENCE OF OBJECT IDENTIFIER's content:
// *oid becomes the identifier's content, one byte or more.
int CH_MUST_USE ch_x509_object_next(ch_x509_range *rest, ch_x509_range *oid);

// The four calls below read the value of one extension,
// ch_x509_extension.value, as its type in RFC 5280 section 4.2.1. Neither
// judges a value against a profile: a caller that reads a leaf's
// basicConstraints learns what it says, and not whether a verifier takes
// it. Each returns CH_OK. Each returns CH_EINVAL for a NULL pointer, and
// CH_EPROTO, with nothing written, for bytes that are not one value of
// the type in DER with nothing after it.

// BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE,
// pathLenConstraint INTEGER (0..MAX) OPTIONAL } (RFC 5280 section
// 4.2.1.9). DER writes cA as TRUE alone (X.690 section 11.5). The
// pathLenConstraint is not negative and in its shortest form, and
// ch_x509_integer_read reads its value.
int CH_MUST_USE ch_x509_basic_constraints_read(const ch_x509_range *value,
                                               ch_x509_basic_constraints *constraints);

// KeyUsage ::= BIT STRING (RFC 5280 section 4.2.1.3). *bits becomes the
// mask of the bits the string sets. DER removes a named bit list's
// trailing 0 bits and sets its unused bits to 0 (X.690 section 11.2), so
// the string's last bit is 1, or the string holds no bit and *bits
// becomes 0. A bit past decipherOnly is refused, because the type names
// none.
int CH_MUST_USE ch_x509_key_usage_read(const ch_x509_range *value, uint16_t *bits);

// SubjectKeyIdentifier ::= KeyIdentifier ::= OCTET STRING (RFC 5280
// section 4.2.1.2). *key_identifier becomes the string's content, which
// may hold no byte.
int CH_MUST_USE ch_x509_subject_key_identifier_read(const ch_x509_range *value,
                                                    ch_x509_range *key_identifier);

// AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] KeyIdentifier
// OPTIONAL, authorityCertIssuer [1] GeneralNames OPTIONAL,
// authorityCertSerialNumber [2] CertificateSerialNumber OPTIONAL } (RFC
// 5280 section 4.2.1.1), whose module tags each field IMPLICIT. The
// call holds authorityCertIssuer to one byte or more, since GeneralNames
// holds one GeneralName or more, and ch_x509_general_name_next reads
// each one. It holds authorityCertSerialNumber to an INTEGER of one byte
// or more in its shortest form (X.690 section 8.3.2), and does not judge
// its sign. RFC 5280 requires the issuer and the serial to be both
// present or both absent: a profile's rule, which the call does not
// judge either.
int CH_MUST_USE ch_x509_authority_key_identifier_read(const ch_x509_range *value,
                                                      ch_x509_authority_key_identifier *identifier);

// Reads one INTEGER, such as ch_x509_fields.serial, as a sign and an
// absolute value. content is the INTEGER's content, which holds the
// value in two's complement (X.690 section 8.3). The call writes the
// absolute value to the out_cap bytes at out, most significant byte
// first, and its length to *out_len. The absolute value has no leading
// byte of 0, and the value zero is one byte of 0. *negative becomes 1
// for a value below zero and 0 for any other. The absolute value is
// content->len bytes at most, so out_cap must be content->len or more.
//
// Returns CH_OK. Returns CH_EINVAL for a NULL pointer. Returns CH_EPROTO
// for content of no byte, for content of more than 65,535 bytes, and for
// content that is not in its shortest form (X.690 section 8.3.2).
// Returns CH_ECAP for an out_cap below content->len. A call that does
// not return CH_OK writes nothing.
int CH_MUST_USE ch_x509_integer_read(const ch_x509_range *content, uint8_t *out, size_t out_cap,
                                     size_t *out_len, uint8_t *negative);

// Takes the first character off *rest, the content of a string whose
// tag byte is tag: ch_x509_attribute.value with its value_tag.
// *character becomes its code point in Unicode. The call returns 1 with
// *rest moved past the character, and 0 with nothing written when *rest
// holds no byte, as the four list readers do. It reads eight string
// types:
//  - a UTF8String holds each character in UTF-8, in the shortest of its
//    forms of 1 to 4 bytes (RFC 3629 section 3);
//  - a BMPString holds each in 2 bytes and a UniversalString in 4, most
//    significant byte first;
//  - a NumericString, a PrintableString, an IA5String, a VisibleString
//    and a T61String hold each in 1 byte, whose value is the code point.
//    The call checks no alphabet, and reads a T61String as ISO 8859-1.
// Returns CH_EINVAL for a NULL pointer. Returns CH_EPROTO, with nothing
// written and *rest as it was, for a tag of no such type and for first
// bytes that are no character of the type: bytes cut short, UTF-8 that
// is not the shortest form, a surrogate, and a value above 0x10ffff.
int CH_MUST_USE ch_x509_character_next(uint8_t tag, ch_x509_range *rest, uint32_t *character);

// Whether extension->value is a value that the extension may hold
// (docs/decisions.md 264). The call holds the value to its type's ASN.1
// notation in DER: each field's tag, each CHOICE and OPTIONAL field, each
// SEQUENCE SIZE (1..MAX) OF that holds one item or more, and each INTEGER
// (0..MAX) that is not negative. It also holds the value to each rule that
// RFC 5280 section 4.2 states on that value alone:
//  - a keyUsage sets one bit or more;
//  - an authorityKeyIdentifier holds both or neither of
//    authorityCertIssuer and authorityCertSerialNumber;
//  - a certificatePolicies names each policy once, and anyPolicy takes
//    the CPS and user notice qualifiers alone;
//  - a policyMappings maps no policy to or from anyPolicy;
//  - an iPAddress of a subjectAltName or an issuerAltName holds 4 or 16
//    bytes, and one of a nameConstraints 8 or 32;
//  - a DistributionPoint holds a distributionPoint or a cRLIssuer, and
//    holds no nameRelativeToCRLIssuer beside a cRLIssuer of two
//    directoryNames or more.
// The call knows the extensions of RFC 5280 sections 4.2.1 and 4.2.2,
// RFC 3779's two and RFC 3820's proxyCertInfo, each to its RFC's notation,
// and nsCertType, 2.16.840.1.113730.1.1, as a BIT STRING. It reads no
// string's characters and measures no string's length. A value of the
// type ANY, such as an otherName's, takes the form and the content that
// X.690 gives its universal type, as each value that the calls above give.
//
// Returns CH_OK for such a value, and for an extnID that the call does not
// know. Returns CH_EINVAL for a NULL pointer. Returns CH_EPROTO for any
// other value.
int CH_MUST_USE ch_x509_extension_value_check(const ch_x509_extension *extension);

// Whether key, as ch_x509_public_key_read gives it, is a key of its
// algorithm (docs/decisions.md 266). The call takes five algorithms and
// refuses every other:
//  - rsaEncryption, with NULL parameters and a key that is one
//    RSAPublicKey in DER (RFC 3279 section 2.3.1), whose modulus and
//    exponent are positive (RFC 8017 section 3.1);
//  - id-ecPublicKey, with the namedCurve secp256r1 or secp384r1, or in a
//    host server object outside PROFILE=cnsa2 secp521r1 (RFC 5480 section
//    2.1.1.1), and a key that is a point of that curve in the
//    uncompressed form (RFC 5480 section 2.2), each coordinate below p;
//  - id-Ed25519, with no parameters (RFC 8410 section 3) and a key of 32
//    bytes;
//  - id-ml-dsa-87, with no parameters (RFC 9881 section 2) and a key of
//    2592 bytes (RFC 9881 section 4).
// The call checks no Ed25519 or ML-DSA-87 key beyond its length, no RSA
// key's size, and no RSA exponent beyond its sign. It takes no compressed
// point, which RFC 5480 section 2.2 lets an implementation refuse.
//
// Returns CH_OK for such a key. Returns CH_EINVAL for a NULL key, and for
// a range of a NULL pointer under a length that is not 0. Returns
// CH_EPROTO for any other key.
int CH_MUST_USE ch_x509_public_key_check(const ch_x509_public_key *key);

// Reads the modulus and the public exponent of key, as
// ch_x509_public_key_read gives it, where its algorithm is rsaEncryption
// (docs/decisions.md 276). *modulus and *exponent become the content of
// the two INTEGERs of the RSAPublicKey (RFC 3279 section 2.3.1), inside
// key->key, and ch_x509_integer_read reads each value. The call holds the
// key to the rules that ch_x509_public_key_check holds an rsaEncryption
// key to: NULL parameters, one RSAPublicKey in DER, and a modulus and an
// exponent that are positive. It judges no modulus's size and no
// exponent's value.
//
// Returns CH_OK for such a key. Returns CH_EINVAL for a NULL pointer, and
// for a range of a NULL pointer under a length that is not 0. Returns
// CH_EPROTO for a key of another algorithm, and for an rsaEncryption key
// that ch_x509_public_key_check refuses. A call that does not return
// CH_OK writes nothing.
int CH_MUST_USE ch_x509_rsa_public_key_read(const ch_x509_public_key *key, ch_x509_range *modulus,
                                            ch_x509_range *exponent);

// Reads one Time: value is its content, as ch_x509_fields.not_before and
// not_after give it, and *date becomes its six fields
// (docs/decisions.md 279). A content of 13 characters is a UTCTime,
// "YYMMDDHHMMSSZ", and RFC 5280 section 4.1.2.5 reads its year as 1950 to
// 1999 for 50 to 99 and as 2000 to 2049 for 00 to 49. A content of 15
// characters is a GeneralizedTime, "YYYYMMDDHHMMSSZ", of any year from
// 0000 to 9999. The call holds each field to its range, the day to its
// month's length in its year, and takes 'Z' alone as the zone. It reads a
// Time as the TRUST=webpki walk reads the dates of an anchor's own
// certificate (docs/decisions.md 263): it judges no rule of section
// 4.1.2.5 that binds a CA's choice of encoding, such as a GeneralizedTime
// before 2050.
//
// Returns CH_OK. Returns CH_EINVAL for a NULL pointer, and for a range of
// a NULL pointer under a length that is not 0. Returns CH_EPROTO, with
// *date not written, for any other content.
int CH_MUST_USE ch_x509_time_read(const ch_x509_range *value, ch_x509_time *date);

// Reads the arcs of one OBJECT IDENTIFIER: oid is its content, as the calls above give it, and
// arcs[0] to arcs[*arc_count - 1] become its arcs (docs/decisions.md 281). The first
// subidentifier holds two arcs, X * 40 + Y, with X of 0, 1 or 2 and Y below 40 where X is below 2
// (X.690 section 8.19.4). So content of n bytes holds n + 1 arcs at most, and arc_max must be
// oid->len + 1 or more. Returns CH_OK. Returns CH_EINVAL for a NULL pointer, and for a range of a
// NULL pointer under a length that is not 0. Returns CH_EPROTO for content that is no OBJECT
// IDENTIFIER's content as the rule at the top of this file states. Returns CH_ECAP for a shorter
// arc_max, and for a subidentifier above 2^64 - 1. A refusal writes nothing.
int CH_MUST_USE ch_x509_object_arcs_read(const ch_x509_range *oid, uint64_t *arcs, size_t arc_max,
                                         size_t *arc_count);

#endif // CH_X509_FIELDS

#endif
