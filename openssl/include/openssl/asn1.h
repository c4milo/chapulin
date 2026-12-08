// The strings and the object identifiers of a certificate, through
// OpenSSL's ASN1_ calls (docs/openssl.md, "A certificate's names").
//
// The layer has the calls that read one. It makes none from a program's
// bytes and changes none: each ASN1_STRING and each ASN1_OBJECT belongs
// to the certificate it came from, and lives as long as that X509.
#ifndef OPENSSL_ASN1_H
#define OPENSSL_ASN1_H

#include <time.h>

#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

// The type of an ASN1_STRING: the number of its ASN.1 tag. An INTEGER
// below zero has V_ASN1_NEG_INTEGER, the tag's number with V_ASN1_NEG.
// V_ASN1_UNDEF and V_ASN1_OTHER are types of an algorithm's parameters
// alone, with V_ASN1_NULL, V_ASN1_OBJECT and V_ASN1_SEQUENCE
// (X509_ALGOR_get0, openssl/x509.h).
#define V_ASN1_OTHER -3
#define V_ASN1_UNDEF -1
#define V_ASN1_NEG 0x100
#define V_ASN1_NEG_INTEGER (2 | V_ASN1_NEG)
#define V_ASN1_INTEGER 2
#define V_ASN1_BIT_STRING 3
#define V_ASN1_OCTET_STRING 4
#define V_ASN1_NULL 5
#define V_ASN1_OBJECT 6
#define V_ASN1_SEQUENCE 16
#define V_ASN1_UTF8STRING 12
#define V_ASN1_PRINTABLESTRING 19
#define V_ASN1_T61STRING 20
#define V_ASN1_IA5STRING 22
#define V_ASN1_UTCTIME 23
#define V_ASN1_GENERALIZEDTIME 24
#define V_ASN1_UNIVERSALSTRING 28
#define V_ASN1_BMPSTRING 30

// One string of a certificate: its length in bytes, its type, one of
// the values above, and its bytes. The bytes are the string as the
// certificate holds it, with no terminator, and a name may hold a byte
// of 0. A program reads them through the three calls below.
//
// OpenSSL 3 shows the struct, and OpenSSL 4 hides it. So the layer shows
// it at line 3 alone. There flags is 0, but in a BIT STRING, where it is
// ASN1_STRING_FLAG_BITS_LEFT: the low three bits of flags count the
// unused bits of the last byte, and chapulin's readers take a count of 0
// alone (x509_fields.h). OpenSSL also sets a flag of its own, 0x80, in a
// string that lies inside its object, and the layer sets it in none.
#if CH_OPENSSL_API == 3
#define ASN1_STRING_FLAG_BITS_LEFT 0x08
struct asn1_string_st {
    int length;
    int type;
    unsigned char *data;
    long flags;
};
#endif

int ASN1_STRING_length(const ASN1_STRING *x);
int ASN1_STRING_type(const ASN1_STRING *x);
const unsigned char *ASN1_STRING_get0_data(const ASN1_STRING *x);

// A string as text, written to a BIO in the form RFC 2253 gives a
// value. chapulin's reader gives each character of the string
// (x509_fields.h), and the layer writes it in UTF-8:
//  - a backslash before each of , + " \ < > ; and before a first space,
//    a first # and a last space;
//  - a control character as a backslash and two hexadecimal digits;
//  - each byte above 0x7f the same way under ASN1_STRFLGS_ESC_MSB, and
//    as it is without that flag.
// The layer takes two values of flags: ASN1_STRFLGS_RFC2253, and the
// same without ASN1_STRFLGS_ESC_MSB. Returns the bytes of text. Returns
// -1 with an error queued and nothing written: for other flags, for a
// string of a type the reader does not read, and for bytes that are no
// characters of the string's type, such as UTF-8 in a form too long.
// OpenSSL writes a string of an unknown type as its bytes in
// hexadecimal, and the layer refuses it. A value of one character is
// its last character and not its first, as in OpenSSL: a lone '#' takes
// no backslash. ASN1_STRFLGS_ESC_QUOTE is a flag of X509_NAME_print_ex
// alone (openssl/x509.h).
#define ASN1_STRFLGS_ESC_2253 1
#define ASN1_STRFLGS_ESC_CTRL 2
#define ASN1_STRFLGS_ESC_MSB 4
#define ASN1_STRFLGS_ESC_QUOTE 8
#define ASN1_STRFLGS_UTF8_CONVERT 0x10
#define ASN1_STRFLGS_DUMP_UNKNOWN 0x100
#define ASN1_STRFLGS_DUMP_DER 0x200
#define ASN1_STRFLGS_RFC2253                                                                       \
    (ASN1_STRFLGS_ESC_2253 | ASN1_STRFLGS_ESC_CTRL | ASN1_STRFLGS_ESC_MSB |                        \
     ASN1_STRFLGS_UTF8_CONVERT | ASN1_STRFLGS_DUMP_UNKNOWN | ASN1_STRFLGS_DUMP_DER)
int ASN1_STRING_print_ex(BIO *out, const ASN1_STRING *str, unsigned long flags);

// A string's bytes, written to a BIO as they are, with a '.' in place of
// each byte below a space, but a line feed and a carriage return, and of
// each byte above '~'. The call converts no character, so a UTF8String
// reads as a '.' for each byte of a character above '~'. Returns 1.
// Returns 0 for a NULL v, and where the BIO does not take the text,
// which may then hold a part of it, as with OpenSSL.
int ASN1_STRING_print(BIO *bp, const ASN1_STRING *v);

// A string's characters in UTF-8, in memory the call allocates: *out
// becomes the text and a terminator, which the caller frees with
// OPENSSL_free. chapulin's reader gives each character (x509_fields.h),
// so the strings are the eight types it reads: UTF8String, BMPString,
// UniversalString, NumericString, PrintableString, IA5String,
// VisibleString and T61String, whose bytes are ISO 8859-1's. Returns
// the bytes of text without the terminator, 0 for an empty string.
// Returns -1 with an error queued and *out as it was: for a NULL in or
// out, for a string of another type, for bytes that are no characters
// of the string's type, and when the allocation fails. Neither OpenSSL
// nor the reader checks a type's alphabet. OpenSSL also converts a
// UTCTime and a GeneralizedTime, and the layer refuses a time.
int ASN1_STRING_to_UTF8(unsigned char **out, const ASN1_STRING *in);

// An object identifier as text (OBJ_obj2txt, openssl/objects.h).
//  - i2t_ASN1_OBJECT is OBJ_obj2txt with no_name 0: the long name of an
//    identifier the layer has a number for, and the arcs of another.
//  - i2a_ASN1_OBJECT writes that text to a BIO, whole, and returns its
//    bytes. For a NULL a it writes "NULL" and returns 4. Returns -1 with
//    an error queued and nothing written where OBJ_obj2txt returns -1,
//    where OpenSSL writes "<INVALID>" and the identifier's bytes.
int i2a_ASN1_OBJECT(BIO *bp, const ASN1_OBJECT *a);
int i2t_ASN1_OBJECT(char *buf, int buf_len, const ASN1_OBJECT *a);

// A certificate's Time as text, written to a BIO in OpenSSL's form, such
// as "Jan  1 00:00:00 2026 GMT" (docs/openssl.md, "A certificate's
// dates"). chapulin's reader gives the six fields (x509_fields.h). tm is
// a UTCTime of 13 characters or a GeneralizedTime of 15, each ending in
// 'Z', the forms of a certificate (RFC 5280 section 4.1.2.5). Returns 1.
// Returns 0, with "Bad time value" written and no error queued, as
// OpenSSL does: for a NULL tm, for a string of another type or length,
// and for a date that does not exist, such as February 29 of 2100.
// OpenSSL also reads a Time with a fraction of a second or an offset from
// UTC, which DER forbids, and the layer refuses each.
int ASN1_TIME_print(BIO *bp, const ASN1_TIME *tm);

// Writes the date of s to *tm, as UTC: the six fields, the day of the
// week and the day of the year, with every other member 0. A NULL s
// writes the time now. Returns 1. Returns 0, with no error queued and
// *tm as it was, for the Times that ASN1_TIME_print does not write.
int ASN1_TIME_to_tm(const ASN1_TIME *s, struct tm *tm);

// An ASN1_INTEGER holds a whole number as OpenSSL holds one: its bytes
// are the absolute value, most significant byte first and with no
// leading byte of 0, and its type is V_ASN1_INTEGER, or
// V_ASN1_NEG_INTEGER for a value below zero. The value zero is one byte
// of 0. The layer's one ASN1_INTEGER is a certificate's serial number
// (X509_get_serialNumber, openssl/x509.h).
//
// ASN1_INTEGER_to_BN gives the number as a BIGNUM (openssl/bn.h). With
// bn NULL it makes a new one, which the caller frees with BN_free. With
// a BIGNUM in bn it writes the number there and returns bn. Returns NULL
// with an error queued, and bn as it was: for a NULL ai, for a string
// that is no INTEGER, and when an allocation fails.
BIGNUM *ASN1_INTEGER_to_BN(const ASN1_INTEGER *ai, BIGNUM *bn);

#ifdef __cplusplus
}
#endif
#endif
