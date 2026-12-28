// TBSCertificate (RFC 5280 section 4.1), the signed part of a certificate,
// from its parts, and the certificate around it. ch_certificate_sign
// (docs/decisions.md 364) and ch_ca_certificate_sign (docs/decisions.md
// 369) both write through it, so both write the serial number, the dates
// and the signature the same way. Bodies in tbs_certificate.c, in a
// CH_CERTIFICATE_REQUEST build alone.
#ifndef CH_TBS_CERTIFICATE_H
#define CH_TBS_CERTIFICATE_H

#include "certificate_request.h"

#ifdef CH_CERTIFICATE_REQUEST

#include "x509_fields.h"

// The parts of a TBSCertificate that vary. Every byte is public. The ranges
// and the pointers stay the caller's.
typedef struct {
    const uint8_t *serial; // CH_CERTIFICATE_SERIAL_LEN bytes, as the caller drew them
    ch_x509_range issuer;  // the Name's whole TLV
    uint64_t not_before;   // both packed, see webpki_read_time
    uint64_t not_after;    //
    ch_x509_range subject; // the Name's whole TLV
    const uint8_t *point;  // the certified key, P256_POINT_LEN bytes
    ch_x509_range authority_key_identifier; // its content, or no byte for no such extension
    ch_x509_range extensions;               // every other Extension, in DER, one after the other
} tbs_certificate;

// Whether an order's dates and random bytes hold: not_before is before
// not_after, not_after is no later than the year 9999, and neither the noise
// nor the serial is zeros alone. Both dates are seconds since 1970.
int tbs_certificate_order_ok(uint64_t not_before, uint64_t not_after, const uint8_t *noise,
                             const uint8_t *serial);

// Writes to der the certificate of *tbs, signed with priv and noise. The
// serial number's first two bits are set to 01. Returns CH_OK with *der_len
// the length, CH_ECAP when der_cap does not hold the longest signature, and
// CH_EINVAL when the signer refuses.
int tbs_certificate_sign(uint32_t cpu, const tbs_certificate *tbs, const uint8_t *priv,
                         const uint8_t *noise, uint8_t *der, size_t der_cap, size_t *der_len);

#endif

#endif
