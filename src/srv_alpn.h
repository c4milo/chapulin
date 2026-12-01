// The server's side of ALPN (RFC 7301 §3.2): the verdict on a hello whose
// list holds no name of the server's, and the caller's own choice from the
// client's list (srv_cfg.h, choose_alpn; docs/decisions.md 255).
#ifndef CH_SRV_ALPN_H
#define CH_SRV_ALPN_H
#ifdef CH_ROLE_SERVER

#include "handshake_record.h"
#include "srv_parser.h"

// Whether RFC 7301 §3.2's fatal case holds, term by term in srv_flight.h:
// the session holds a list, the client sent one, and no name is on both.
// Pure: it reads cfg and ch and writes nothing.
int srv_alpn_mismatch(const ch_cfg *cfg, const client_hello *ch);

// Asks cfg.srv.choose_alpn for the session's protocol, once in a
// handshake. srv_read_client_hello calls it after it parsed a hello.
//
// It asks nothing, and returns CH_OK with nothing written, when the
// caller set no choose_alpn, when the hello carries no ALPN extension, or
// when an earlier hello of this handshake already asked: the session
// clears its own copy of the pointer at the first ask, so the second
// ClientHello after a HelloRetryRequest does not ask again. RFC 9846
// §4.2.2 forbids that hello to change the extension
// (rfc9846.txt:1191-1213), and ch->frozen holds it to that.
//
// Otherwise the caller answers one of three ways (srv_cfg.h):
//
//   - A choice. The session's list becomes that one protocol:
//     t->cfg.alpn_protocols is the choice, t->cfg.alpn_count is 1 and
//     ch->alpn_selected is 0. So every later reader of the selection
//     reads it as it reads a name of the caller's own list, and a second
//     ClientHello is parsed against the choice. Returns CH_OK.
//   - No protocol. The session's list stays empty, ch->alpn_selected
//     stays CH_ALPN_NONE, and the EncryptedExtensions carries no ALPN
//     extension. Returns CH_OK.
//   - A refusal. Returns CH_EPROTO with ALERT_NO_APPLICATION_PROTOCOL in
//     h->alert, RFC 7301 §3.2's alert for a server that supports none of
//     the client's protocols.
//
// A choice must be a name the client listed, of 1 to CH_ALPN_NAME_MAX
// bytes: RFC 7301 §3.2 has the server select from the client's list, and
// a ticket seals at most that many bytes. Any other choice returns CH_EIO
// with ALERT_INTERNAL_ERROR, the pair a refused sink returns, because the
// failure is this caller's and not the peer's. Nothing has gone out.
//
// Requires: ch is a hello srv_parse_client_hello accepted, whose bytes are
// still in cfg.buf, so ch->alpn_list is live.
int srv_alpn_ask(handshake_state *h, client_hello *ch);

#endif // CH_ROLE_SERVER
#endif
