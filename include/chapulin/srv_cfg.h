// What a ROLE=server build adds to the caller's configuration: the
// certificate chains and private keys this endpoint proves itself with,
// the key its HelloRetryRequest cookie is minted under, the key its
// resumption tickets need, and where to put the server_name a client
// sent. The clock the tickets are dated by is ch_cfg.now_seconds. cfg.h
// includes this header and ch_cfg carries one ch_srv_cfg member, so a
// ROLE=client build declares none of it and keeps the ch_cfg layout it
// had.
//
// It sits beside cfg.h rather than inside it for one measured reason:
// cfg.h stands near the 500-line cap CLAUDE.md sets and make lint-size
// holds, so the declarations below would break that gate. docs/server.md
// sketches these fields flat inside ch_cfg;
// they are one member deep instead, and a caller writes
// cfg.srv.cookie_key where that sketch writes cfg.cookie_key.
//
// Nothing here answers "do I trust this peer". A server that requests
// no client certificate never asks, so ch_cfg's pin fields, its PSK
// offer fields and its epoch callbacks are the client's alone, and
// every server init call returns CH_EINVAL for a configuration that sets
// one.
//
// Every pointer here is the caller's and must outlive the session.
// chapulin copies none of them: a private key stays a pointer and is
// never copied into ch_tls, because a second copy of a
// deployment-lifetime secret in SRAM buys nothing when the original
// outlives every wipe.
#ifndef CH_SRV_CFG_H
#define CH_SRV_CFG_H

// The two build combinations a server has no meaning in. They stop here
// as well as in the Makefile's ROLE axis, so a firmware tree compiling
// these sources with its own build system meets the same refusal.
//
// A trust mode says how this endpoint judges a peer's key, of which a
// server that requests no client certificate has none, so CH_TRUST_CA
// and CH_TRUST_WEBPKI would compile a certificate parser no session
// reaches.
//
// A QUIC server builds, and docs/server.md's open question ten, which
// asked whether it was in scope, is answered. RFC 9001 §4.1.3 removes the
// record layer (rfc9001.txt:462-464), and the dummy change_cipher_spec,
// record_size_limit and the early-data discard disappear with it, which
// srv_flight.c's QUIC arms state.
#if defined(CH_ROLE_SERVER) && !defined(CH_ROLE_BOTH)
#if defined(CH_TRUST_CA) || defined(CH_TRUST_WEBPKI)
#error "a server-only object has no trust mode: drop CH_TRUST_*, or build ROLE=both"
#endif
#endif
// A QUIC server compiles this header, srv_flight.c's QUIC arm and
// srv_quic.c's driver (docs/quic_server.md).

// The types and the constants of the members below.
#include "srv_cfg_types.h"

#ifdef CH_ROLE_SERVER

#include "alpn_cfg.h"
#ifdef CH_TRUST_WEBPKI
#include "webpki_cfg.h" // ch_trust_anchor, which judges a client's chain
#endif

// mldsa87 is the ML-DSA-87 identity of an object that signs ML-DSA-87
// (CH_SIGN_MLDSA): the one identity of a PROFILE=cnsa2 server
// (docs/decisions.md 162), and a third beside the other two in every
// host server (docs/decisions.md 180). priv points at the 4,896-byte ML-DSA-87
// secret key and pub at the 2,592-byte public key, the two buffers
// ch_mldsa_key_from_pem writes (pem_files.h). So priv_len is 4896 and
// pub_len is 2592. mldsa87_sign reads priv. ch_srv_check's self-test
// reads pub through mldsa87_verify.

// The server's own configuration, which ch_cfg carries as one member.
typedef struct {
#ifndef CH_PROFILE_CNSA2
    // The signing identities this server may offer, one per signature
    // scheme. The scheme the client and this build agree on picks which
    // one signs the CertificateVerify. CNSA 2.0 admits no ECDSA or RSA
    // key, so the profile holds neither of these two slots.
    ch_identity ecdsa_p256; // signs ecdsa_secp256r1_sha256
    ch_identity rsa_pss;    // signs rsa_pss_rsae_sha256
#endif
#ifdef CH_SIGN_MLDSA
    ch_identity mldsa87; // signs mldsa87
#endif

    // The HMAC key that protects the HelloRetryRequest cookie,
    // HMAC-SHA-256, or HMAC-SHA-384 under PROFILE=cnsa2 (srv_cookie.h)
    // (RFC 9846 §4.3.2, rfc9846.txt:1779-1783): CH_SRV_COOKIE_KEY_LEN
    // bytes, which this header defines above. One key per deployment,
    // so a second ClientHello that lands on a different session, or on
    // a different device behind a load balancer, still verifies.
    // Every init call returns CH_EINVAL when it is NULL, because RFC 9846
    // §9.2 makes the cookie extension mandatory to implement and a
    // stateless retry cannot be minted without it. It returns CH_EINVAL
    // for a key of all zero bytes too, which is what a static array
    // holds until something fills it, and so does ch_srv_check. Draw the
    // key from a strong random source.
    const uint8_t *cookie_key;

    // Where to put the server_name a ClientHello carried (RFC 6066 §3),
    // and how many bytes fit. The handshake continues whether or not a
    // name arrived, and the server binds nothing to it: it holds no
    // certificate index and selects no identity by name. A name longer
    // than 253 bytes, the longest DNS name, ends the handshake with
    // unrecognized_name, whatever sni_cap is (docs/decisions.md 306). A
    // shorter name longer than sni_cap is not copied, and the caller
    // sees the result it sees for a hello that carried none. Leave
    // sni_buf NULL and sni_cap 0 to drop every name; ch_sni_len reports
    // how many bytes arrived (session_report.h).
    uint8_t *sni_buf;
    size_t sni_cap;

    // Refuse a ClientHello that carried no server_name, which RFC 9846
    // §9.2 permits a server to do (rfc9846.txt:4609-4612). It needs
    // sni_buf, because a server that required a name it cannot report
    // would refuse clients silently, and every init call returns
    // CH_EINVAL for that pair.
    uint8_t require_server_name;

    // Chooses this session's application protocol from the list the
    // client offered (RFC 7301 §3.2), for a caller that cannot name its
    // protocols before it sees the client's (docs/decisions.md 258).
    // Optional: NULL keeps the rule of ch_cfg.alpn_protocols, where the
    // server takes the first of its own names that the client lists. A
    // caller sets one or the other: every init call returns CH_EINVAL
    // for a choose_alpn beside a list. ch_srv_check reads neither field.
    // A QUIC server holds one of the two: ch_srv_quic_init returns
    // CH_EINVAL for neither, because RFC 9001 §8.1 makes ALPN mandatory
    // over QUIC. There a choice of no protocol fails the handshake with
    // no_application_protocol and CH_EPROTO, as a hello that shares no
    // name with the list does.
    //
    // The session asks at most once in a handshake, when the first
    // ClientHello carries an ALPN extension. A hello with none asks
    // nothing and the session runs with no protocol, and the second
    // ClientHello after a HelloRetryRequest does not ask again.
    //
    // offered holds the client's ProtocolName entries in the client's
    // order, each one length byte and then its name, offered_len bytes
    // in all. The session held them to RFC 7301 §3.1's syntax. They are
    // valid during the call alone. The caller answers one of three ways:
    //
    //   - Returns 0 with *choice a protocol. Its name is one of the
    //     client's, of 1 to CH_ALPN_NAME_MAX bytes. The caller owns the
    //     ch_alpn_protocol and its bytes, and both must outlive the
    //     session. The server sends that name, and ch_alpn_selected then
    //     answers 0, the index in a list of that one protocol.
    //   - Returns 0 and leaves *choice NULL, as the session set it. The
    //     session runs with no protocol and ch_alpn_selected answers
    //     CH_ALPN_NONE.
    //   - Returns any other value. The handshake fails with
    //     no_application_protocol and CH_EPROTO.
    //
    // A choice that the client did not list, or of another length, fails
    // the handshake with CH_EIO and internal_error, because the failure
    // is this caller's and not the peer's. Nothing has gone out. The call
    // must not call a function of this session.
    int (*choose_alpn)(void *io, const uint8_t *offered, size_t offered_len,
                       const ch_alpn_protocol **choice);

    // The key this server seals its resumption tickets under and opens
    // them with, ChaCha20-Poly1305's, or AES-256-GCM's under
    // PROFILE=cnsa2 (srv_ticket.h): CH_SRV_TICKET_KEY_LEN bytes,
    // which this header defines above, a key of its own and not
    // cookie_key. One key per
    // deployment, so a ticket one server issued resumes on another that
    // holds the same key. NULL issues no ticket and accepts none, and
    // every handshake then authenticates with a certificate. Every init
    // call and ch_srv_check return CH_EINVAL for a key of all zero bytes
    // and for one with cookie_key's bytes.
    //
    // It is as valuable as the private keys above: whoever holds it can
    // resume as this server with any client that kept a ticket, until
    // the tickets expire. srv_ticket.h states that, and when the key must
    // rotate.
    const uint8_t *ticket_key;

    // The key ticket_key replaced, so that a server can change its ticket
    // key and keep the tickets it issued: CH_SRV_TICKET_KEY_LEN bytes, the
    // same kind of key as ticket_key. A ticket the client offers opens
    // under ticket_key first, and then under this key. A new ticket is
    // sealed under ticket_key alone. NULL opens tickets under ticket_key
    // alone. Every init call and ch_srv_check return CH_EINVAL for a key
    // of all zero bytes, for one with the bytes of cookie_key or of
    // ticket_key, and for this key while ticket_key is NULL
    // (docs/decisions.md 220).
    //
    // To change the key, copy ticket_key's bytes into this key's storage,
    // and then write the new key into ticket_key's storage. Do both
    // between two calls, and keep both pointers. A session copies the two
    // pointers at init, and reads the bytes through them for each ticket
    // it opens or seals. It opens tickets in the call that reads a
    // ClientHello, and seals one in the call that reads the client
    // Finished. So new bytes take effect at the next call. The checks
    // above run at init alone, and ch_srv_check checks new bytes.
    //
    // A ticket stays openable through one key change. A program that
    // changes the key no more often than the ticket lifetime, 604800
    // seconds by default (srv_ticket.h), keeps every live ticket
    // openable. To end every live ticket, change the key twice. This key
    // is as valuable as ticket_key until the tickets it sealed expire.
    const uint8_t *ticket_key_previous;

    // Whether this server asks its client for a certificate, and what it
    // does with a client that has none: one of the CH_CLIENT_AUTH_ values
    // above (docs/decisions.md 257, docs/server.md, "Client certificates").
    // CH_CLIENT_AUTH_NONE, which is 0, keeps the server that asks nothing.
    //
    // A server that asks names how it trusts a client. The fields below are the
    // device arm, which every server object holds: the key of the clients' CA,
    // pins of client keys, or both. The check reads no clock and no name. A
    // TRUST=webpki object also holds the host arm, client_anchors further down,
    // and a server names one arm. Under PROFILE=cnsa2 the CA key and each pin
    // are ML-DSA-87 keys, the one signature of the profile.
    //
    // ch_client_auth reports the client a connected session authenticated
    // (session_report.h). A session that authenticated a client issues no
    // resumption ticket, and a server that requires a certificate selects
    // none, so each such connection runs the whole check.
    //
    // Every init call returns CH_EINVAL for a value that is none of the three,
    // for a field of either arm beside CH_CLIENT_AUTH_NONE, and for a server
    // that asks and names no arm. ch_srv_check reads none of these fields.
    uint8_t client_auth;

#ifndef CH_PROFILE_CNSA2
    // The key of the clients' CA, and its algorithm, one of the CH_CLIENT_CA_
    // values above. The key has the form ch_cfg.server_pubkey has under a CA
    // trust mode of that algorithm (docs/ca.md): the 64 bytes X then Y of a
    // P-256 point, an RSA modulus of 256 to 384 bytes, a multiple of 8 and odd,
    // or in a host server the 2,592 bytes of an ML-DSA-87 key
    // (docs/decisions.md 297).
    //
    // The client's chain is its leaf alone, or its leaf and the one
    // intermediate that signed it. Each certificate keeps the profile of a CA
    // trust mode (docs/ca.md), with one difference: the leaf's extendedKeyUsage
    // is id-kp-clientAuth alone. An entry holds at most
    // CH_X509_DEFAULT_MAX_ECDSA, CH_X509_DEFAULT_MAX_RSA or
    // CH_X509_DEFAULT_MAX_MLDSA bytes (cfg.h, profile_cfg.h). The check reads
    // no clock, so it takes an expired certificate.
    //
    // Every init call returns CH_EINVAL for a key whose length or
    // algorithm is none of the above, for a length or an algorithm beside
    // no key, and for a ch_cfg.buf_len that cannot hold the longest
    // Certificate message the key admits: two entries at the algorithm's
    // cap (docs/server.md, "Client certificates", states the number).
    const uint8_t *client_ca_key;
    size_t client_ca_key_len;
    uint8_t client_ca_algorithm;

    // Pins of client keys: client_pin_count values of CH_SPKI_PIN_LEN bytes
    // each, back to back, each the SHA-256 of the DER SubjectPublicKeyInfo of
    // one client's key, as ch_cfg.spki_pins are (webpki_cfg.h). The client
    // sends an X.509 certificate that holds the key. The server reads that
    // certificate as far as its key and checks nothing else of it: no
    // signature, date, name or extension. The key is ECDSA P-256, RSA of 2,048
    // to 3,072 bits, or in a host server ML-DSA-87. The count has no cap of
    // this tree: each handshake that presents a certificate compares every pin.
    // ch_cfg.buf_len bounds the client's Certificate message, whose length no
    // rule of a pin bounds.
    //
    // A server that names a CA key and pins takes a client that passes
    // either one: a pin names its leaf's key, or its chain verifies under
    // the CA key. The pins are compared first.
    //
    // Every init call returns CH_EINVAL for pins with a count of 0 and
    // for a count with no pins.
    const uint8_t *client_pins;
    size_t client_pin_count;
#else
    // The ML-DSA-87 key of the clients' CA: the 2,592 bytes of its public
    // key, the form ch_cfg.server_pubkey has under TRUST=ca-mldsa
    // (docs/ca.md). The profile has one algorithm, so it names none.
    //
    // The client's chain is its leaf alone, or its leaf and the one
    // intermediate that signed it. Each certificate keeps the profile of
    // TRUST=ca-mldsa (docs/ca.md), with one difference: the leaf's
    // extendedKeyUsage is id-kp-clientAuth alone. An entry holds at most
    // CH_X509_DEFAULT_MAX_MLDSA bytes (profile_cfg.h). The check reads no
    // clock, so it takes an expired certificate.
    //
    // Every init call returns CH_EINVAL for a key of another length, for a
    // length beside no key, and for a ch_cfg.buf_len that cannot hold the
    // longest Certificate message the key admits: two entries at the cap
    // (docs/server.md, "Client certificates", states the number).
    const uint8_t *client_ca_key;
    size_t client_ca_key_len;

    // Pins of client keys: client_pin_count ML-DSA-87 public keys of 2,592
    // bytes each, back to back. A pin is the whole key, and not a hash of
    // it (docs/decisions.md 257, the ruling of 2026-12-06). The client
    // sends an X.509 certificate that holds the key. The server reads that
    // certificate as far as its key, compares the key with each pin byte
    // for byte, and checks nothing else of it: no signature, date, name or
    // extension. The count has no cap of this tree: each handshake that
    // presents a certificate compares every pin. ch_cfg.buf_len bounds the
    // client's Certificate message, whose length no rule of a pin bounds.
    //
    // A server that names a CA key and pins takes a client that passes
    // either one: a pin is its leaf's key, or its chain verifies under the
    // CA key. The pins are compared first.
    //
    // Every init call returns CH_EINVAL for pins with a count of 0 and for
    // a count with no pins.
    const uint8_t *client_pins;
    size_t client_pin_count;
#endif

    // The buffer where the device arm keeps the key of the client's leaf
    // (srv_cfg_types.h). Each session takes a buffer of its own, which outlives
    // it. Every init call returns CH_EINVAL for no buffer beside a CA key or
    // pins, and for a buffer beside neither (docs/decisions.md 324).
    ch_client_leaf *client_leaf;

#ifdef CH_TRUST_WEBPKI
    // The host arm of a server that asks (client_auth, above): the
    // anchors of this server's clients. A server that names them verifies
    // the client's chain against client_anchors, client_anchor_count of
    // them, at the session's clock, ch_cfg.now_seconds. The rules are the
    // ones a TRUST=webpki client holds a server's chain to, with two
    // differences: the leaf needs the extendedKeyUsage purpose
    // id-kp-clientAuth, and no hostname is matched (docs/webpki.md, "The
    // chain a client sends to a server"). These anchors judge clients
    // alone. ch_cfg.anchors judge the server that a client session
    // connects to, and a server session reads none of them.
    //
    // ch_cfg.peer_chain, where the caller gives one, receives the
    // certificates of the client's path under either arm, and
    // ch_peer_certificate reads them.
    //
    // Every init call returns CH_EINVAL for anchors, an anchor count or a
    // peer_chain buffer beside CH_CLIENT_AUTH_NONE; for anchors beside a CA
    // key or pins; and, for a server that names anchors, for an anchor
    // with an empty name or key, an anchor whose flags are not 0, or a
    // clock that is absent or answers 0. CH_ANCHOR_RFC5280 is for a
    // server's chain, and a client's chain keeps its rules
    // (docs/decisions.md 296).
    const ch_trust_anchor *client_anchors;
    size_t client_anchor_count;

    // The certificate revocation lists a server that asks checks its
    // client's path against: client_crl_count of them, and the scope,
    // one of the CH_CRL_SCOPE_ values above (docs/decisions.md 262). A
    // CRL applies to a certificate when its issuer is the certificate's
    // issuer, its signature verifies under that issuer's key, and the
    // session's clock lies between its thisUpdate and its nextUpdate. Each
    // certificate the scope names needs one CRL that applies, and the
    // handshake ends with certificate_unknown for one that has none and
    // with certificate_revoked for one a CRL that applies lists. chapulin
    // reads no file and fetches no CRL: replace the array when a new CRL
    // arrives.
    //
    // Every init call returns CH_EINVAL for CRLs or a scope beside
    // CH_CLIENT_AUTH_NONE or beside no anchor, CRLs with no scope, a scope with no CRL, a
    // scope that is none of the three, and a CRL that is NULL or that the
    // reader refuses: one that is not RFC 5280's DER, carries a critical
    // extension or no nextUpdate, or passes 65,535 bytes after its outer
    // header (webpki_crl.h).
    const ch_crl *client_crls;
    size_t client_crl_count;
    uint8_t client_crl_scope;
#endif

    // The clock the tickets are dated by is ch_cfg.now_seconds (cfg.h),
    // which each init call reads once. A server with no clock issues no
    // ticket and accepts none, because it could not tell a fresh ticket
    // from an expired one.

#ifdef CH_SUITE_AES_GCM
    // The cipher suites this server selects from, in its order of
    // preference: cipher_suite_count code points, each one of the three
    // a -DCH_SUITE_AES_GCM build holds (suite.h). The server selects the
    // first of them the ClientHello lists and ignores the client's own
    // order. NULL with a count of 0 takes suite.h's suite_default_order:
    // TLS_AES_256_GCM_SHA384 first in a host object whose caller set
    // CH_CPU_CONSTANT_TIME_AES, TLS_CHACHA20_POLY1305_SHA256 alone in one
    // whose caller did not, and TLS_CHACHA20_POLY1305_SHA256 first on
    // AES=extern (docs/decisions.md 80 and 89). A list of 1 to 3 entries
    // can put another suite first or leave one out. Any other shape, a
    // code point this build does not hold or a count without its list,
    // makes every init call return CH_EINVAL (docs/decisions.md 58). So
    // does a list that names an AES-GCM suite in a host session without
    // CH_CPU_CONSTANT_TIME_AES: the list is refused, and not cut down to
    // the suites that run (docs/decisions.md 81 and 89).
    const uint16_t *cipher_suites;
    size_t cipher_suite_count;
#endif

    // The groups this server may select: group_count NamedGroup code
    // points (cfg.h and profile_cfg.h), each a group the build holds. A
    // server holds CH_GROUP_MLKEM1024, CH_GROUP_X25519MLKEM768,
    // CH_GROUP_X25519 and CH_GROUP_SECP256R1, and under PROFILE=cnsa2
    // CH_GROUP_MLKEM1024 alone. The list makes the set smaller and orders
    // nothing: the server keeps its own order among the groups it names
    // (docs/decisions.md 260). A client that lists none of them gets
    // handshake_failure. NULL with a count of 0 takes every group the
    // build holds. A count without its list, a list of no entry, a list
    // longer than the build's groups and a code point the build does not
    // hold make every init call return CH_EINVAL; ch_srv_check reads
    // neither field. The init call reads the list once, so the caller may
    // free it after the call returns.
    const uint16_t *groups;
    size_t group_count;

#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
    // Takes the server's handshake bytes as they are produced: level is a
    // CH_LEVEL_ value and the n bytes at p are CRYPTO frame content for it
    // (RFC 9001 section 4.1.3, rfc9001.txt:462-464). Returns 0 to accept
    // them and any other value to fail the handshake with CH_EIO and
    // internal_error, this side's failure and not the peer's (srv_out.h).
    //
    // A push, where the client's ch_quic_crypto_out is a pull, and the
    // certificate chain is what forces the difference: one Certificate
    // message is larger than ch_tls_priv.tx, so there is no staging buffer to
    // pull from. One message can arrive as several calls and one call
    // never spans two messages. Both levels fire inside one
    // ch_quic_crypto_in, because one ClientHello produces the ServerHello
    // at CH_LEVEL_INITIAL and the rest of the flight at
    // CH_LEVEL_HANDSHAKE, so a caller needs a buffer per level rather than
    // one shared. docs/quic_server.md item 4 states the whole decision.
    // With ticket_key and a clock set, the call that delivers the
    // client Finished also produces one NewSessionTicket at
    // CH_LEVEL_APPLICATION, which the caller sends in 1-RTT CRYPTO frames
    // (RFC 9001 section 4.5).
    //
    // Required for a QUIC server: a server whose flight reaches nobody
    // completes no handshake. Re-entrancy: cfg.h's rule for
    // on_level_ready, for the same reason.
    int (*on_crypto_out)(void *io, uint8_t level, const uint8_t *p, size_t n);

    // Chooses the negotiated version, a CH_QUIC_VERSION_ value
    // (quic_cfg.h). The server derives every Handshake and 1-RTT key
    // under it, and ch_quic_negotiated_version reports it (quic.h). It
    // fires once per connection, inside the
    // ch_srv_quic_crypto_in that delivers the first ClientHello, right
    // after on_transport_params has handed over the client's transport
    // parameters. RFC 9369 section 4.1 lets a server send no CRYPTO frame
    // before it has processed those parameters and has it send every
    // CRYPTO frame in the negotiated version (rfc9369.txt:236-238), so the
    // ticket selection, a HelloRetryRequest and the ServerHello all come
    // after the choice. The caller answers from RFC 9368's
    // version_information parameter, which chapulin does not parse. The
    // second ClientHello after a HelloRetryRequest does not ask again, and
    // a Retry precedes every session and keeps the original version
    // (srv_quic.h).
    //
    // Optional: NULL keeps the original version, cfg.quic_original_version.
    // An answer this build derives no keys for (quic_version.h) fails the
    // handshake with CH_EIO, the code a refused on_crypto_out returns, and
    // internal_error, because the failure is this caller's and not the
    // peer's; nothing has gone out. Re-entrancy: cfg.h's rule for
    // on_level_ready, for the same reason.
    uint32_t (*choose_version)(void *io);
#endif

#ifdef CH_TRANSPORT_TCP_NONBLOCKING
    // Takes the server's handshake records as they are produced: the n
    // bytes at p are one whole TLS record, header and all, ready for the
    // caller to write to its socket. Returns 0 to accept them and any
    // other value to fail the handshake with CH_EIO and internal_error,
    // this side's failure and not the peer's (srv_out.h).
    //
    // A push, where the client's ch_tcp_out is a pull, and the same
    // certificate chain forces the difference here that forces it over
    // QUIC. srv_flight.c stages a protected message on the handler's own
    // frame and streams the Certificate straight from the identity slot,
    // so there is no buffer for a caller to collect from and no point in
    // the flight where a stack frame may be abandoned. A pull would need
    // a resume point inside srv_out_sealed's record loop, which is the
    // one thing tcp_nonblocking_step.h's "nothing inside it waits" rules out.
    //
    // Several calls arrive inside one ch_srv_tcp_in, because one
    // ClientHello produces the whole flight; the caller writes them in
    // the order they come. Each call carries one record, so a caller that
    // writes them separately still sends a legal stream. With ticket_key
    // and a clock set, the call that delivers the client Finished
    // also produces one NewSessionTicket record, sealed under the
    // application write key.
    //
    // The sink takes one whole record or fails the handshake, and cannot
    // report a short write. A caller whose socket accepts part of a
    // record buffers the remainder itself: reporting the short write back
    // would need the resume point the paragraph above rules out
    // (https://github.com/c4milo/chapulin/issues/170).
    //
    // Required for a tcp-nonblocking server: a server whose flight reaches
    // nobody completes no handshake. Re-entrancy: cfg.h's rule for
    // on_level_ready, for the same reason.
    int (*on_record_out)(void *io, const uint8_t *p, size_t n);
#endif
} ch_srv_cfg;

#endif // CH_ROLE_SERVER
#endif
