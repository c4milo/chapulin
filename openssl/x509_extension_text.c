// An extension's value as text: X509V3_EXT_print. Contract in
// openssl/x509v3.h.
//
// The layer writes the text OpenSSL writes for six extensions:
// subjectAltName, basicConstraints, keyUsage, extendedKeyUsage,
// subjectKeyIdentifier and authorityKeyIdentifier (docs/decisions.md
// 256). chapulin's readers give each value
// (x509_fields.h), so this file reads no byte of a certificate. Each
// printer runs twice: once to check that the value prints, with no BIO,
// and once to write. So a value that does not print leaves the BIO as it
// was, as OpenSSL leaves it.
#include "x509_object.h"

#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/x509v3.h>

#include "error_queue.h"

// What a printer found:
//  - PRINTED: the value prints, and the text is OpenSSL's;
//  - NO_VALUE: OpenSSL prints nothing either and returns 0 under every
//    flag, as for a keyUsage with no bit or a DNS name with a byte of 0;
//  - NOT_HERE: OpenSSL prints a text that the layer does not write, as
//    for a directoryName or for an identifier the layer has no name for;
//  - UNKNOWN: OpenSSL knows no such extension, and the flag decides.
#define PRINTED 1
#define NO_VALUE 0
#define NOT_HERE (-1)
#define UNKNOWN (-2)

// KeyUsage's nine bits, by OpenSSL's names, in the order of the bits.
#define KEY_USAGE_BIT_COUNT 9
static const char *const key_usage_names[KEY_USAGE_BIT_COUNT] = {
    "Digital Signature", "Non Repudiation", "Key Encipherment",
    "Data Encipherment", "Key Agreement",   "Certificate Sign",
    "CRL Sign",          "Encipher Only",   "Decipher Only"};

// The bytes of an IPv4 and of an IPv6 address.
#define IPV4_LEN 4
#define IPV6_LEN 16
// The longest text of one number this file writes: 20 digits of a
// 64-bit number, or the text of an address's length.
#define NUMBER_TEXT_MAX 24
// The longest pathLenConstraint that prints: one of 8 bytes. A longer one
// is 2^64 or more, which no certificate needs.
#define PATH_LEN_BYTES_MAX 8
// The longest content of an authorityCertSerialNumber that prints: RFC
// 5280 section 4.1.2.2 holds a serial number to 20 bytes, and its content
// takes one more where the first bit of the value is set. OpenSSL writes
// a longer one too.
#define AKI_SERIAL_CONTENT_LEN_MAX 21

// Where text goes: a BIO, or nowhere for the pass that checks.
typedef struct {
    BIO *out;   // NULL: check alone
    int failed; // 1 once the BIO took fewer bytes than it was given
    int indent; // the call's indent, which begins each line
} ext_writer;

static void put(ext_writer *w, const char *bytes, size_t len) {
    if (w->out != NULL && len > 0 && BIO_write(w->out, bytes, (int)len) != (int)len) {
        w->failed = 1;
    }
}

static void put_text(ext_writer *w, const char *text) {
    put(w, text, strlen(text));
}

// Writes ", " before every item but the first.
static void put_separator(ext_writer *w, int *first) {
    if (!*first) {
        put_text(w, ", ");
    }
    *first = 0;
}

// Writes indent spaces, in pieces, for an indent of any size. OpenSSL
// writes as many for a negative indent as for its absolute value.
static void put_indent(ext_writer *w, int indent) {
    static const char spaces[] = "                ";
    int left = indent;
    if (indent < 0) {
        left = indent == INT_MIN ? INT_MAX : -indent;
    }
    while (left > 0) {
        size_t piece = (size_t)left < sizeof spaces - 1 ? (size_t)left : sizeof spaces - 1;
        put(w, spaces, piece);
        left -= (int)piece;
    }
}

// Writes a line break and the indent before every item but the first, as
// OpenSSL writes the items of an extension it writes on several lines.
static void put_line(ext_writer *w, int *first) {
    if (!*first) {
        put_text(w, "\n");
        put_indent(w, w->indent);
    }
    *first = 0;
}

// The len bytes at bytes in hexadecimal, with a colon between two bytes,
// as OpenSSL writes an OCTET STRING (i2s_ASN1_OCTET_STRING).
static void put_hex(ext_writer *w, const uint8_t *bytes, size_t len) {
    char text[NUMBER_TEXT_MAX];
    for (size_t i = 0; i < len; i++) {
        int n = snprintf(text, sizeof text, i == 0 ? "%02X" : ":%02X", bytes[i]);
        put(w, text, (size_t)n);
    }
}

static int print_key_usage(ext_writer *w, const ch_x509_range *value) {
    uint16_t bits = 0;
    if (ch_x509_key_usage_read(value, &bits) != CH_OK) {
        return NOT_HERE;
    }
    if (bits == 0) {
        return NO_VALUE;
    }
    int first = 1;
    for (unsigned i = 0; i < KEY_USAGE_BIT_COUNT; i++) {
        if (((bits >> i) & 1U) != 0) {
            put_separator(w, &first);
            put_text(w, key_usage_names[i]);
        }
    }
    return PRINTED;
}

// The value of a pathLenConstraint's content in decimal, for a value of
// up to PATH_LEN_BYTES_MAX bytes.
static int put_path_len(ext_writer *w, const ch_x509_range *content) {
    uint8_t abs[PATH_LEN_BYTES_MAX + 1];
    size_t len = 0;
    uint8_t negative = 0;
    if (content->len > sizeof abs ||
        ch_x509_integer_read(content, abs, sizeof abs, &len, &negative) != CH_OK || negative != 0 ||
        len > PATH_LEN_BYTES_MAX) {
        return 0;
    }
    uint64_t number = 0;
    for (size_t i = 0; i < len; i++) {
        number = (number << 8) | abs[i];
    }
    char text[NUMBER_TEXT_MAX];
    int n = snprintf(text, sizeof text, "%" PRIu64, number);
    put(w, text, (size_t)n);
    return 1;
}

static int print_basic_constraints(ext_writer *w, const ch_x509_range *value) {
    ch_x509_basic_constraints constraints;
    if (ch_x509_basic_constraints_read(value, &constraints) != CH_OK) {
        return NOT_HERE;
    }
    put_text(w, constraints.ca != 0 ? "CA:TRUE" : "CA:FALSE");
    if (constraints.path_len.len != 0) {
        put_text(w, ", pathlen:");
        if (!put_path_len(w, &constraints.path_len)) {
            return NOT_HERE;
        }
    }
    return PRINTED;
}

static int print_purposes(ext_writer *w, const ch_x509_range *value) {
    ch_x509_range list;
    ch_x509_range oid;
    if (ch_x509_sequence_open(value, &list) != CH_OK) {
        return NOT_HERE;
    }
    if (list.len == 0) {
        return NO_VALUE;
    }
    int first = 1;
    int got = 0;
    // Each identifier takes bytes off the list, so the loop ends within
    // the list's length.
    while ((got = ch_x509_object_next(&list, &oid)) == 1) {
        int nid = object_nid(oid.bytes, oid.len);
        if (nid == NID_undef) {
            return NOT_HERE; // OpenSSL writes its numbers, or a name the layer lacks
        }
        put_separator(w, &first);
        put_text(w, OBJ_nid2ln(nid));
    }
    return got == 0 ? PRINTED : NOT_HERE;
}

// An address as OpenSSL writes it: four decimal numbers, eight groups of
// hexadecimal digits with no zero dropped, or the length of any other.
static void put_address(ext_writer *w, const ch_x509_range *address) {
    char text[NUMBER_TEXT_MAX];
    const uint8_t *b = address->bytes;
    if (address->len == IPV4_LEN) {
        int n = snprintf(text, sizeof text, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
        put(w, text, (size_t)n);
        return;
    }
    if (address->len != IPV6_LEN) {
        int n = snprintf(text, sizeof text, "<invalid length=%zu>", address->len);
        put(w, text, (size_t)n);
        return;
    }
    for (size_t i = 0; i < IPV6_LEN; i += 2) {
        int n =
            snprintf(text, sizeof text, i == 0 ? "%X" : ":%X", (unsigned)(b[i] << 8 | b[i + 1]));
        put(w, text, (size_t)n);
    }
}

// The prefix OpenSSL writes before a name of each kind it writes as its
// bytes, or NULL for a kind the layer does not write.
static const char *name_prefix(uint8_t tag) {
    switch (tag) {
    case CH_X509_GENERAL_NAME_DNS:
        return "DNS:";
    case CH_X509_GENERAL_NAME_EMAIL:
        return "email:";
    case CH_X509_GENERAL_NAME_URI:
        return "URI:";
    default:
        return NULL;
    }
}

// One name of a subjectAltName.
static int print_name(ext_writer *w, const ch_x509_general_name *name) {
    if (name->tag == CH_X509_GENERAL_NAME_IP) {
        put_text(w, "IP Address:");
        put_address(w, &name->value);
        return PRINTED;
    }
    const char *prefix = name_prefix(name->tag);
    if (prefix == NULL) {
        return NOT_HERE; // otherName, x400Address, directoryName, ediPartyName, registeredID
    }
    if (name->value.len != 0 && memchr(name->value.bytes, 0, name->value.len) != NULL) {
        return NO_VALUE;
    }
    put_text(w, prefix);
    put(w, (const char *)name->value.bytes, name->value.len);
    return PRINTED;
}

static int print_alt_names(ext_writer *w, const ch_x509_range *value) {
    ch_x509_range list;
    ch_x509_general_name name;
    if (ch_x509_sequence_open(value, &list) != CH_OK) {
        return NOT_HERE;
    }
    if (list.len == 0) {
        put_text(w, "<EMPTY>\n");
        return PRINTED;
    }
    int first = 1;
    int got = 0;
    // Each name takes bytes off the list, so the loop ends within the
    // list's length.
    while ((got = ch_x509_general_name_next(&list, &name)) == 1) {
        put_separator(w, &first);
        int printed = print_name(w, &name);
        if (printed != PRINTED) {
            return printed;
        }
    }
    return got == 0 ? PRINTED : NOT_HERE;
}

static int print_subject_key_id(ext_writer *w, const ch_x509_range *value) {
    ch_x509_range key_identifier;
    if (ch_x509_subject_key_identifier_read(value, &key_identifier) != CH_OK) {
        return NOT_HERE;
    }
    put_hex(w, key_identifier.bytes, key_identifier.len);
    return PRINTED;
}

// Each name of an authorityCertIssuer, on a line of its own.
static int print_issuer(ext_writer *w, ch_x509_range list, int *first) {
    ch_x509_general_name name;
    int got = 0;
    // Each name takes bytes off the list, so the loop ends within the
    // list's length.
    while ((got = ch_x509_general_name_next(&list, &name)) == 1) {
        put_line(w, first);
        int printed = print_name(w, &name);
        if (printed != PRINTED) {
            return printed;
        }
    }
    return got == 0 ? PRINTED : NOT_HERE;
}

// The absolute value of an authorityCertSerialNumber, which OpenSSL
// writes with no sign. The reader refuses a content longer than the buffer.
static int put_serial(ext_writer *w, const ch_x509_range *content) {
    uint8_t abs[AKI_SERIAL_CONTENT_LEN_MAX];
    size_t len = 0;
    uint8_t negative = 0;
    if (ch_x509_integer_read(content, abs, sizeof abs, &len, &negative) != CH_OK) {
        return 0;
    }
    put_hex(w, abs, len);
    return 1;
}

// The fields of an authorityKeyIdentifier, each on a line of its own, as
// OpenSSL writes them (i2v_AUTHORITY_KEYID): the keyIdentifier, named only
// beside another field, the names of the authorityCertIssuer and the
// authorityCertSerialNumber. OpenSSL writes nothing for one with no
// field.
static int print_authority_key_id(ext_writer *w, const ch_x509_range *value) {
    ch_x509_authority_key_identifier identifier;
    if (ch_x509_authority_key_identifier_read(value, &identifier) != CH_OK) {
        return NOT_HERE;
    }
    int first = 1;
    if (identifier.has_key_identifier != 0) {
        put_line(w, &first);
        if (identifier.issuer.len != 0 || identifier.serial.len != 0) {
            put_text(w, "keyid:");
        }
        put_hex(w, identifier.key_identifier.bytes, identifier.key_identifier.len);
    }
    int printed = print_issuer(w, identifier.issuer, &first);
    if (printed != PRINTED) {
        return printed;
    }
    if (identifier.serial.len != 0) {
        put_line(w, &first);
        put_text(w, "serial:");
        if (!put_serial(w, &identifier.serial)) {
            return NOT_HERE;
        }
    }
    return first ? NO_VALUE : PRINTED;
}

// The extensions OpenSSL prints whose identifiers the layer has a row for.
// OpenSSL prints each, and the layer writes six of them.
static int print_value(ext_writer *w, const X509_EXTENSION *ext) {
    // The value of an extension: the content of its OCTET STRING.
    ch_x509_range value = ext->value;
    switch (ext->object.nid) {
    case NID_subject_alt_name:
        return print_alt_names(w, &value);
    case NID_basic_constraints:
        return print_basic_constraints(w, &value);
    case NID_key_usage:
        return print_key_usage(w, &value);
    case NID_ext_key_usage:
        return print_purposes(w, &value);
    case NID_subject_key_identifier:
        return print_subject_key_id(w, &value);
    case NID_authority_key_identifier:
        return print_authority_key_id(w, &value);
    case NID_issuer_alt_name:
    case NID_crl_distribution_points:
    case NID_certificate_policies:
    case NID_info_access:
    case NID_name_constraints:
    case NID_policy_constraints:
    case NID_ct_precert_scts:
    case NID_tlsfeature:
        return NOT_HERE;
    default:
        return UNKNOWN;
    }
}

// An extension OpenSSL knows no printer for, by the flag's rule for one.
static int print_unknown(BIO *out, unsigned long flag, int indent) {
    unsigned long rule = flag & X509V3_EXT_UNKNOWN_MASK;
    if (rule == X509V3_EXT_DEFAULT) {
        return 0;
    }
    if (rule != X509V3_EXT_ERROR_UNKNOWN) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED,
                 "the layer writes no dump of an extension's bytes");
        return 0;
    }
    ext_writer text = {out, 0, indent};
    put_indent(&text, indent);
    put_text(&text, "<Not Supported>");
    return text.failed ? 0 : 1;
}

int X509V3_EXT_print(BIO *out, CH_OPENSSL_API_CONST X509_EXTENSION *ext, unsigned long flag,
                     int indent) {
    if (out == NULL || ext == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return 0;
    }
    ext_writer check = {NULL, 0, indent};
    int found = print_value(&check, ext);
    if (found == UNKNOWN) {
        return print_unknown(out, flag, indent);
    }
    if (found == NOT_HERE) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED,
                 "OpenSSL prints this extension, and the layer writes no text of it");
        return 0;
    }
    if (found == NO_VALUE) {
        return 0;
    }
    ext_writer text = {out, 0, indent};
    put_indent(&text, indent);
    (void)print_value(&text, ext);
    return text.failed ? 0 : 1;
}
