// Hostnames for the web PKI trust mode (TRUST=webpki): the shape check on
// the caller's reference name, and the two matches of that name against a
// leaf. webpki.h includes this header, so each file of the mode reads it
// through that one. The rules are in docs/webpki.md ("Hostnames").
#ifndef CH_WEBPKI_NAME_H
#define CH_WEBPKI_NAME_H

#include <stddef.h>
#include <stdint.h>

// Hostnames. The reference name is checked for shape before anything
// is matched against it: 1..CH_HOSTNAME_MAX bytes, only [A-Za-z0-9.-],
// no empty label, no leading or trailing dot, no label over 63 bytes,
// no label that starts or ends with '-', and a last label that is not
// all digits (RFC 6066 forbids an IP literal in server_name). The
// hyphen rule is the label rule of RFC 952 as RFC 1123 §2.1 amends it:
// a label holds letters, digits and hyphens, and starts and ends with
// a letter or digit, where RFC 952 required a letter first. This check
// is the whole defence against a presented name carrying NUL or '*':
// the reference name holds neither, so a match compares equal-length
// byte ranges and a NUL in a presented name can only fail. Returns 1
// or 0. Defined in webpki_name.c.
int webpki_hostname_ok(const uint8_t *host, size_t host_len);

// Matches host against the dNSName entries of a GeneralNames TLV
// (the subjectAltName extnValue), ASCII case-insensitively. The
// content of the other eight GeneralName types is skipped unread, and
// this call reads no subject common name. A wildcard is the
// entire leftmost label of the presented name and matches exactly one
// label of host; a pattern with fewer than two labels after the
// wildcard matches nothing, so "*.com" matches nothing without a
// public suffix list. A partial-label wildcard matches nothing. A
// dNSName byte outside ASCII equals no byte of host, so that entry
// does not match, and the GeneralNames is not refused for it.
// The caller has checked host with webpki_hostname_ok. Returns 1 on a
// match, 0 on none or on malformed GeneralNames. Each entry's tag
// must be one of GeneralName's nine DER identifier bytes — 0xa0,
// 0x81, 0x82, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88 — which refuses
// every universal tag and the high-tag-number form, and its length
// must be minimal and inside the SEQUENCE. One entry that breaks
// either rule refuses the whole GeneralNames, even after a match.
// Defined in webpki_name.c.
int webpki_match_san(const uint8_t *san, size_t san_len, const uint8_t *host, size_t host_len);

// Matches host against the commonName of a subject Name TLV, the whole
// Name with its header. The walk calls it for a leaf that carries no
// subjectAltName, under an anchor that holds CH_ANCHOR_RFC5280
// (docs/decisions.md 296). The Name holds exactly one
// AttributeTypeAndValue of type id-at-commonName, over all its
// RelativeDistinguishedNames, and its value is a PrintableString, an
// IA5String or a UTF8String. That value is matched as one dNSName is,
// with the same wildcard rule. A value byte outside ASCII equals no
// byte of host. The caller has checked host with webpki_hostname_ok.
// Returns 1 on a match, and 0 on none, on two commonNames or none, on
// another string type and on a Name this reader cannot frame. Defined
// in webpki_name.c.
int webpki_match_common_name(const uint8_t *subject, size_t subject_len, const uint8_t *host,
                             size_t host_len);

#endif
