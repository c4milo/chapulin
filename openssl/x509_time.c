// A certificate's dates: X509_get0_notBefore, X509_get0_notAfter and
// ASN1_TIME_print. Contracts in openssl/x509.h and openssl/asn1.h.
//
// Each Time of an X509 is an ASN1_STRING over the X509's own bytes, which
// x509_from_der writes (x509_object.h). ASN1_TIME_print writes the six
// fields that chapulin's ch_x509_time_read gives (x509_fields.h,
// docs/decisions.md 279): the layer reads no character of a Time itself.
#include <string.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/x509.h>

#include "chapulin_object.h"
#include "x509_object.h"

// The characters of a UTCTime and of a GeneralizedTime that end in 'Z',
// the two forms a certificate's Time takes (RFC 5280 section 4.1.2.5).
#define UTC_TIME_LEN 13
#define GENERALIZED_TIME_LEN 15

// The months of the year, as OpenSSL's ASN1_TIME_print names them.
#define MONTHS 12

// What OpenSSL writes for a Time that it does not read.
#define BAD_TIME_TEXT "Bad time value"

const ASN1_TIME *X509_get0_notBefore(const X509 *x) {
    return x != NULL ? &x->not_before : NULL;
}

const ASN1_TIME *X509_get0_notAfter(const X509 *x) {
    return x != NULL ? &x->not_after : NULL;
}

void x509_times_fill(X509 *x) {
    const ch_x509_range *times[] = {&x->fields.not_before, &x->fields.not_after};
    ASN1_TIME *strings[] = {&x->not_before, &x->not_after};
    for (size_t i = 0; i < sizeof times / sizeof times[0]; i++) {
        // ch_x509_fields_read takes a UTCTime of 13 characters and a
        // GeneralizedTime of 15, so the length names the type.
        strings[i]->length = (int)times[i]->len;
        strings[i]->type = times[i]->len == UTC_TIME_LEN ? V_ASN1_UTCTIME : V_ASN1_GENERALIZEDTIME;
        strings[i]->data = (unsigned char *)times[i]->bytes;
        strings[i]->flags = 0;
    }
}

// The length of a Time of type, or 0 for a type that is no Time.
static int time_len(int type) {
    if (type == V_ASN1_UTCTIME) {
        return UTC_TIME_LEN;
    }
    if (type == V_ASN1_GENERALIZEDTIME) {
        return GENERALIZED_TIME_LEN;
    }
    return 0;
}

// Reads the six fields of tm through chapulin's reader. Returns 1, or 0
// for a tm that is no Time of its type.
static int time_fields(const ASN1_TIME *tm, ch_x509_time *date) {
    if (tm == NULL) {
        return 0;
    }
    int len = time_len(tm->type);
    if (len == 0 || tm->length != len) {
        return 0;
    }
    // chapulin's reader refuses a NULL data with CH_EINVAL.
    ch_x509_range value = {tm->data, (size_t)len};
    return ch_x509_time_read(&value, date) == CH_OK;
}

int ASN1_TIME_print(BIO *bp, const ASN1_TIME *tm) {
    static const char *const months[MONTHS] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                               "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    ch_x509_time date;
    if (!time_fields(tm, &date)) {
        // OpenSSL writes the text and queues no error.
        (void)BIO_write(bp, BAD_TIME_TEXT, (int)strlen(BAD_TIME_TEXT));
        return 0;
    }
    // ch_x509_time_read gives a month from 1 to 12.
    return BIO_printf(bp, "%s %2d %02d:%02d:%02d %d GMT", months[date.month - 1], date.day,
                      date.hour, date.minute, date.second, date.year) > 0;
}
