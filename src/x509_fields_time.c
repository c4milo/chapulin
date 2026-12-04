// ch_x509_time_read (docs/decisions.md 279): the six fields of a Time.
// Contract in x509_fields.h. This is a certificate file (INV-5), as
// x509_fields.c is: it reads a range that ch_x509_fields_read gave, and
// no session calls it. It reads each Time with
// webpki_read_anchor_time_fields, the reader that the TRUST=webpki walk
// runs on an anchor's own dates before it packs them, so the date rules
// stay in webpki_time.c alone. Outside an X509_FIELDS build it holds
// nothing.
#include "x509_fields.h"

#ifdef CH_X509_FIELDS

#include <string.h>

#include "buf.h"
#include "webpki_time.h"

// RFC 5280 section 4.1.2.5's two Time types: the tag of each (X.680
// section 8.6, UTCTime 23 and GeneralizedTime 24), and the length of its
// content, "YYMMDDHHMMSSZ" and "YYYYMMDDHHMMSSZ".
#define TAG_UTC_TIME 0x17
#define TAG_GENERALIZED_TIME 0x18
#define UTC_TIME_LEN 13
#define GENERALIZED_TIME_LEN 15
// A tag, a length of one byte and the longer content.
#define TIME_TLV_MAX (2 + GENERALIZED_TIME_LEN)

// The tag of a Time whose content has len bytes, or 0 for no Time.
static uint8_t tag_of_length(size_t len) {
    if (len == UTC_TIME_LEN) {
        return TAG_UTC_TIME;
    }
    if (len == GENERALIZED_TIME_LEN) {
        return TAG_GENERALIZED_TIME;
    }
    return 0;
}

int ch_x509_time_read(const ch_x509_range *value, ch_x509_time *date) {
    if (value == NULL || date == NULL || (value->bytes == NULL && value->len != 0)) {
        return CH_EINVAL;
    }
    uint8_t tag = tag_of_length(value->len);
    if (tag == 0) {
        return CH_EPROTO;
    }
    // The Time's TLV again, so that the walk's reader reads the whole Time.
    uint8_t tlv[TIME_TLV_MAX];
    tlv[0] = tag;
    tlv[1] = (uint8_t)value->len;
    memcpy(tlv + 2, value->bytes, value->len);
    rbuf r;
    rb_init(&r, tlv, 2 + value->len);
    webpki_civil_time fields;
    if (!webpki_read_anchor_time_fields(&r, &fields) || rb_left(&r) != 0) {
        return CH_EPROTO;
    }
    date->year = (uint16_t)fields.year;
    date->month = (uint8_t)fields.month;
    date->day = (uint8_t)fields.day;
    date->hour = (uint8_t)fields.hour;
    date->minute = (uint8_t)fields.minute;
    date->second = (uint8_t)fields.second;
    return CH_OK;
}

#endif // CH_X509_FIELDS
