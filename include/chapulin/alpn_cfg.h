// The ALPN declarations of ch_cfg and ch_srv_cfg: one protocol name, the
// two caps on a list, and the answer for no protocol. cfg.h includes this
// header ahead of srv_cfg.h, whose choose_alpn takes a ch_alpn_protocol.
#ifndef CH_ALPN_CFG_H
#define CH_ALPN_CFG_H

#include <stddef.h>
#include <stdint.h>

// The ALPN declarations serve three builds: a TRUST=webpki build offers a protocol
// list over TCP (docs/decisions.md 37), a TRANSPORT=quic-nonblocking build offers one in every
// trust mode because RFC 9001 §8.1 requires ALPN of every QUIC client (rfc9001.txt:1891-1895) and
// closes with no_application_protocol when none is negotiated (rfc9001.txt:1896-1902) where a TCP
// client keeps CH_ALPN_NONE, and a ROLE=server build selects from the list.
#if defined(CH_TRUST_WEBPKI) || defined(CH_TRANSPORT_QUIC_NONBLOCKING) || defined(CH_ROLE_SERVER)

// One application protocol name the caller offers through ALPN (RFC 7301 §3.1), shaped
// like ch_trust_anchor: the caller owns the bytes and they must outlive the session. "h2"
// is 2 bytes and "http/1.1" is 8.
typedef struct {
    const uint8_t *name;
    size_t name_len;
} ch_alpn_protocol;

// The two caps on that list. Both are ClientHello budget: the extension costs 4 type and
// length bytes, 2 ProtocolNameList length bytes, and one length byte per name, so
// CH_ALPN_MAX names of CH_ALPN_NAME_MAX bytes cost 4 + 2 + 8 * (1 + 32) = 270 bytes, which
// is what the largest ClientHello and CH_TX_STAGE grow by in this mode
// (test/webpki_session_cases.h measures the built hello). RFC 7301 allows a ProtocolName
// of 1 to 255 bytes, and four of those would cost the hello a kilobyte, so 32 caps one
// name: every protocol ID this tree offers or tests is under 11 bytes. Eight names is four
// times the two-name offer an HTTP caller sends. ch_connect returns CH_EINVAL for a longer
// name or a longer list.
#define CH_ALPN_MAX 8
#define CH_ALPN_NAME_MAX 32

// ch_alpn_selected's answer when no protocol was selected: the caller offered none, or the
// server sent no ALPN extension (RFC 7301 §3.2 lets a server that does not support ALPN
// leave it out). Every other value is an index into ch_cfg.alpn_protocols.
#define CH_ALPN_NONE 255
#endif

#endif // CH_ALPN_CFG_H
