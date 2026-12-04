// The fields of a Time, which webpki_time.c reads before it packs them
// (webpki.h states the packed form). ch_x509_time_read gives them to a
// caller (docs/decisions.md 279).
#ifndef CH_WEBPKI_TIME_H
#define CH_WEBPKI_TIME_H

#include <stdint.h>

#include "buf.h"

// The six fields of one Time, each in the range webpki_read_time holds
// it to, with the year in four digits.
typedef struct {
    uint32_t year;
    uint32_t month;
    uint32_t day;
    uint32_t hour;
    uint32_t minute;
    uint32_t second;
} webpki_civil_time;

// webpki_read_anchor_time, which writes the Time's six fields where that
// call writes their packed form: ch_x509_time_read reads a Time with it.
// Returns 1, or 0 with *fields in an unspecified state. Defined in
// webpki_time.c, in an X509_FIELDS build alone.
#ifdef CH_X509_FIELDS
int webpki_read_anchor_time_fields(rbuf *r, webpki_civil_time *fields);
#endif

#endif
