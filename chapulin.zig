//! chapulin's Zig API: the values a session is configured from, the error each result code maps to,
//! and the build record check. The tcp-nonblocking sessions are in chapulin_tcp.zig and the QUIC
//! sessions in chapulin_quic.zig. docs/zig.md is the reference.
//!
//! Each call forwards to the C call of the same name and adds nothing the C core lacks: it builds
//! ch_cfg from values, maps result codes to errors, and copies bytes between the caller's slices
//! and the C callbacks. Every TLS rule stays in C.
//!
//! The module is compiled once per object, against that object's translated headers, `c`. A
//! declaration whose C name the object lacks is a @compileError that names the build option that
//! adds it.
const std = @import("std");

/// The object's public headers, translated by translate-c under the defines the object compiled
/// with (docs/decisions.md 70). What the API leaves out is used through it under its C name.
pub const c = @import("chapulin_c");
/// Sessions over TRANSPORT=tcp-nonblocking.
pub const tcp = @import("chapulin_tcp.zig");
/// QUIC sessions (TRANSPORT=quic-nonblocking).
pub const quic = @import("chapulin_quic.zig");
/// The ch_cfg builder, which no program names (chapulin_cfg.zig).
const cfg_of = @import("chapulin_cfg.zig");
/// The ch_cfg builder, for the API's unit tests, in a test build alone.
pub const testing = if (@import("builtin").is_test) cfg_of else @compileError("chapulin.testing exists in a test build alone");

// A client role: the object's client entry point, whichever its transport.
// Each header declares a call only in the objects that define it.
const has_client = @hasDecl(c, "ch_connect") or @hasDecl(c, "ch_tcp_init") or @hasDecl(c, "ch_quic_init");
const has_server = @hasField(c.ch_cfg, "srv");
// A PROFILE=cnsa2 server holds one ML-DSA-87 identity in place of the ECDSA
// and RSA slots (docs/decisions.md 162).
const has_mldsa_server = has_server and @hasField(c.ch_srv_cfg, "mldsa87");
const has_classic_server = has_server and @hasField(c.ch_srv_cfg, "ecdsa_p256");
const has_webpki = @hasField(c.ch_cfg, "anchors");
const has_alpn = @hasField(c.ch_cfg, "alpn_protocols");
const has_suite_order = has_server and @hasField(c.ch_srv_cfg, "cipher_suites");
// TRANSPORT=quic-nonblocking: every session names its original version in
// ch_cfg (cfg.h), and quic.Version is the type that names one.
const has_quic = @hasField(c.ch_cfg, "quic_original_version");
const has_choose_version = has_server and @hasField(c.ch_srv_cfg, "choose_version");
// A client that offers more than one suite (SUITE=aesgcm TRUST=webpki)
// takes an order of its own in ch_cfg.cipher_suites (webpki_cfg.h).
const has_client_suite_order = @hasField(c.ch_cfg, "cipher_suites");
// RAND=session: each session names its own source of random bytes in ch_cfg (cfg.h), where every
// other build draws from the image's ch_rand_bytes.
const has_rand_session = @hasField(c.ch_cfg, "rand_bytes");
// A host object: each session states what the caller found about its CPU in ch_cfg (cpu_cfg.h).
const has_cpu = @hasField(c.ch_cfg, "cpu");
// TRUST=webpki or a server role: the session reads the caller's clock (cfg.h).
const has_clock = @hasField(c.ch_cfg, "clock_io");
// A client presents a chain of its own when a server asks, from the slots srv_cfg_types.h
// names. A TRUST=webpki server names anchors for its clients (docs/decisions.md 257 and 262),
// and a session copies the certificates it verified (docs/decisions.md 259). Every server asks
// under a CA key or pins.
const has_client_ecdsa = @hasField(c.ch_cfg, "client_ecdsa_p256");
const has_client_rsa = @hasField(c.ch_cfg, "client_rsa_pss");
const has_client_mldsa87 = @hasField(c.ch_cfg, "client_mldsa87");
const has_client_auth = has_server and @hasField(c.ch_srv_cfg, "client_auth");
const has_client_anchors = has_server and @hasField(c.ch_srv_cfg, "client_anchors");
const has_peer_chain = @hasField(c.ch_cfg, "peer_chain");

/// One error per ch_err code a call returns, named as chapulin.hpp's Status names it. Each call's
/// error set is the part of this one its C call returns. CH_TCP_AGAIN and CH_ECLOSED are no error
/// here: a record session's read reports the first as consumed 0 and the second as peer_closed.
/// An object's set holds the codes its headers declare: Discard and AeadLimit in a QUIC object's
/// alone, and KeyUpdateLimit in a TCP object's alone.
pub const Error = error{ Io, Proto, Auth, Cap, Invalid } || (if (@hasDecl(c, "CH_QUIC_DISCARD")) error{ Discard, AeadLimit } else error{KeyUpdateLimit});
const AnyError = error{
    /// CH_EIO: an output slice could not take what C sent. The session is dead.
    Io,
    /// CH_EPROTO: a protocol failure, and the session is dead; or bytes for a session that failed
    /// or closed, or read and write before the handshake completed, and the session is as it was.
    Proto,
    /// CH_EAUTH: authentication failed. The session is dead.
    Auth,
    /// CH_ECAP: a buffer was short. From record_out, crypto_out, seal,
    /// seal_close and token_mint, and from write's own check, the session is
    /// live; from record_in, crypto_in and read, and from ch_write, it is dead.
    Cap,
    /// CH_EINVAL: a configuration or an argument was refused, or a call
    /// came out of order, and nothing was sent. From init the session is
    /// failed until the next init; from any other call it is as it was.
    Invalid,
    /// CH_QUIC_DISCARD: the caller drops the packet. The session is live.
    Discard,
    /// CH_QUIC_AEAD_LIMIT: RFC 9001 §6.6's integrity limit. The session is dead.
    AeadLimit,
    /// CH_KEY_UPDATE_LIMIT: the peer sent one KeyUpdate past CH_KEY_UPDATE_RUN_MAX in a row. The
    /// session is dead.
    KeyUpdateLimit,
};

/// The C code each error stands for.
fn code_of(comptime err: AnyError) c_int {
    return switch (err) {
        error.Io => c.CH_EIO,
        error.Proto => c.CH_EPROTO,
        error.Auth => c.CH_EAUTH,
        error.Cap => c.CH_ECAP,
        error.Invalid => c.CH_EINVAL,
        error.Discard => c.CH_QUIC_DISCARD,
        error.AeadLimit => c.CH_QUIC_AEAD_LIMIT,
        error.KeyUpdateLimit => c.CH_KEY_UPDATE_LIMIT,
    };
}

/// Nothing for CH_OK, and otherwise the error of E that code stands for. E is the error set of one
/// C call, a part of Error. A code E does not name is one that call's header says it never returns,
/// and it panics, as a broken contract is a programmer error. A program that calls a C function the
/// API leaves out maps its result with from_code(Error, code).
pub fn from_code(comptime E: type, code: c_int) E!void {
    if (code == c.CH_OK) return;
    inline for (@typeInfo(E).error_set.?) |member| {
        if (code == comptime code_of(@field(Error, member.name))) return @field(E, member.name);
    }
    @panic("chapulin: a C call returned a code its header does not name");
}

/// A root's subject Name and SubjectPublicKeyInfo, each the whole DER TLV, and its whole DER
/// certificate or null (webpki_cfg.h). The walk reads a certificate as an issuer's, with its
/// serial and its signature on itself not judged, and ends a path at the anchor only when the
/// certificate passes (docs/decisions.md 263).
pub const TrustAnchor = if (has_webpki) struct {
    name: []const u8,
    spki: []const u8,
    certificate: ?[]const u8 = null,
    /// CH_ANCHOR_RFC5280: RFC 5280's rules for the chains the anchor ends (docs/decisions.md 296).
    rfc5280: bool = false,
} else @compileError("TrustAnchor needs TRUST=webpki");

/// The caps on the lists a session's values hold. A session type takes them at compile time, as
/// it takes its receive length, and holds storage for that many entries. init answers
/// error.Invalid for a longer list. An ALPN list holds CH_ALPN_MAX names at most in every session,
/// and needs no field here (docs/decisions.md 168).
pub const Limits = struct {
    /// Certificates in each identity's chain, a server's or a client's: 1 to 255, chain_count's.
    chain_max: usize = 8,
    /// Certificate revocation lists a TRUST=webpki server checks its clients against, and the
    /// most Crls.from_pem decodes.
    crls_max: usize = 16,
    /// Whether a server session holds srv.client_leaf, the room of its client's leaf: 2,616
    /// bytes in a host object. Without it init answers error.Invalid for a ServerOptions that
    /// names client_ca_key or client_pins (docs/decisions.md 324).
    client_auth: bool = false,
};

/// The SHA-256 of a DER SubjectPublicKeyInfo. A slice of them is ch_cfg.spki_pins as it is.
pub const SpkiPin = [c.CH_SPKI_PIN_LEN]u8;

/// How a client judges the server. The variants are the object's trust
/// mode's. Every slice is borrowed and must outlive the session.
pub const Trust = if (has_webpki) union(enum) {
    web_pki: struct {
        /// Roots the chain may end at, which the session borrows: anchors, anchor_count
        /// (docs/decisions.md 324).
        anchors: *const Anchors,
        /// The name the leaf must carry, also sent as server_name: hostname, hostname_len.
        server_name: []const u8,
        /// The caller's clock, which each init calls once: now_seconds, clock_io.
        clock: Clock,
        /// Pins the verified path must also match: spki_pins, spki_pin_count.
        pins: []const SpkiPin = &.{},
    },
    pins: struct {
        /// The keys the server may prove it holds: spki_pins, spki_pin_count.
        pins: []const SpkiPin,
        /// Sent as server_name and judged against nothing: hostname, hostname_len.
        server_name: ?[]const u8 = null,
    },
} else union(enum) {
    pinned: struct {
        /// The server's key (TRUST=raw-*) or its CA's (TRUST=ca-*): server_pubkey, server_pubkey_len.
        server_pubkey: []const u8,
        /// The staged next key during rotation: server_pubkey2, server_pubkey2_len.
        server_pubkey2: ?[]const u8 = null,
    },
};

/// What a client sets. Every slice and pointer is borrowed and must outlive
/// the session, as ch_cfg's must (cfg.h). A session's init copies what it keeps and keeps no
/// pointer to the options.
pub const ClientOptions = if (has_client) ClientValues else @compileError("ClientOptions needs ROLE=client or ROLE=both");
const ClientValues = struct {
    /// How the server is judged: the fields Trust names.
    trust: Trust,
    /// Protocol names to offer, most preferred first, CH_ALPN_MAX at most: alpn_protocols,
    /// alpn_count.
    alpn: if (has_alpn) []const []const u8 else void = if (has_alpn) &.{} else {},
    /// A ticket to resume with: ticket. The session's init offers it in place of the
    /// pinned keys under a raw or ca mode, and beside the certificate path under TRUST=webpki.
    ticket: ?*const Ticket = null,
    /// The ticket's age in milliseconds: ticket_age_ms. init answers error.Invalid for an
    /// age above the ticket's lifetime or above seven days (ticket.h).
    ticket_age_ms: u64 = 0,
    /// A session's init sets on_ticket, which keeps tickets for take_ticket. false leaves it NULL. Then a
    /// TRUST=webpki init hashes once with a `ticket`, to check its binding, and not at all without one (docs/decisions.md 132).
    takes_tickets: bool = true,
    /// Refuse a key exchange other than X25519MLKEM768: require_pq.
    require_pq: bool = false,
    /// The QUIC version of the first Initial packet, under TRANSPORT=quic-nonblocking alone:
    /// quic_original_version. null leaves it 0, which init refuses with error.Invalid, so a
    /// configuration that names no version fails where C refuses it. void in every other build.
    quic_version: if (has_quic) ?quic.Version else void = if (has_quic) null else {},
    /// Suites to offer, most preferred first, empty for the build's order:
    /// cipher_suites, cipher_suite_count.
    cipher_suites: if (has_client_suite_order) []const Suite else void = if (has_client_suite_order) &.{} else {},
    /// The session's source of random bytes, under RAND=session alone: rand_bytes and rand_io,
    /// through the copy the session's init stores. null leaves rand_bytes NULL,
    /// which init refuses with error.Invalid. void in every other build.
    random: if (has_rand_session) ?std.Random else void = if (has_rand_session) null else {},
    /// What the caller states about its CPU, in a host object alone: cpu. null leaves it 0, which
    /// init refuses with error.Invalid. void in every other build.
    cpu: if (has_cpu) ?Cpu else void = if (has_cpu) null else {},
    /// This client's identities, for a server that asks for a certificate: client_ecdsa_p256 under
    /// TRUST=webpki, TRUST=raw-ecdsa and TRUST=ca-ecdsa, client_rsa_pss under TRUST=webpki,
    /// TRUST=raw-rsa and TRUST=ca-rsa, and client_mldsa87 under TRUST=raw-mldsa and
    /// TRUST=ca-mldsa. null leaves a slot unprovisioned. A session whose values carry a slot writes
    /// its last flight through record_in_flight or crypto_in_flight (docs/decisions.md 257).
    ecdsa_p256: if (has_client_ecdsa) ?EcdsaP256Identity else void = if (has_client_ecdsa) null else {},
    rsa_pss: if (has_client_rsa) ?RsaPssIdentity else void = if (has_client_rsa) null else {},
    mldsa87: if (has_client_mldsa87) ?MlDsa87Identity else void = if (has_client_mldsa87) null else {},
    /// Where the session copies the certificates of the path it verified, under TRUST=webpki
    /// alone: peer_chain, peer_chain_cap. Empty copies nothing. peer_certificate reads them.
    peer_chain: if (has_peer_chain) []u8 else void = if (has_peer_chain) &.{} else {},
    /// The caller's context, which a session's init stores in its hook: what hook_context answers
    /// in ch_keylog.
    context: ?*anyopaque = null,
};

/// ch_cfg.now_seconds and clock_io (cfg.h): a function that answers the seconds since
/// 1970-01-01T00:00:00Z, and its context. Each init calls it once for the whole connection.
pub const Clock = if (has_clock) struct {
    now_seconds: *const fn (clock_io: ?*anyopaque) callconv(.c) u64,
    clock_io: ?*anyopaque = null,
} else @compileError("Clock needs TRUST=webpki or a server role");

/// A NewSessionTicket that outlives the session, by value (chapulin_ticket.zig).
pub const Ticket = @import("chapulin_ticket.zig").Ticket;

/// The decoders of PEM files: a chain, anchors, CRLs and private keys (chapulin_pem.zig).
pub const Chain = @import("chapulin_pem.zig").Chain;
pub const EcdsaP256Key = @import("chapulin_pem.zig").EcdsaP256Key;
pub const RsaKey = @import("chapulin_pem.zig").RsaKey;
pub const MlDsa87Key = @import("chapulin_pem.zig").MlDsa87Key;
pub const Anchors = @import("chapulin_pem.zig").Anchors;
pub const Crls = @import("chapulin_pem.zig").Crls;
/// The DNSSEC calls of an object built with DNSSEC=on (chapulin_dnssec.zig).
pub const dnssec = @import("chapulin_dnssec.zig");
/// The JWS calls of an object built with JWS=on (chapulin_jws.zig).
pub const jws = @import("chapulin_jws.zig");
/// The parts of SCRAM-SHA-256 of an object built with SCRAM=on (chapulin_scram.zig).
pub const scram = @import("chapulin_scram.zig");
/// The hashes, HMAC and HKDF of an object built with HASH=on (chapulin_hash.zig).
pub const hash = @import("chapulin_hash.zig");
/// The readers of a certificate's fields, with X509_FIELDS=on (chapulin_x509.zig).
pub const x509 = @import("chapulin_x509.zig");
/// XChaCha20-Poly1305 for stored data, with XCHACHA20=on (chapulin_xchacha20.zig).
pub const xchacha20 = @import("chapulin_xchacha20.zig");
/// ChaCha20-Poly1305 for a key that seals one message, with XCHACHA20=on too.
pub const chacha20_poly1305 = @import("chapulin_chacha20_poly1305.zig");
/// P-256 key pairs and certificate requests, with CERTIFICATE_REQUEST=on.
pub const certificate_request = @import("chapulin_certificate_request.zig");

/// The identities a server and a client present, and what a server does about its client's
/// certificate (chapulin_identity.zig).
pub const EcdsaP256Identity = identity.EcdsaP256Identity;
pub const RsaPssIdentity = identity.RsaPssIdentity;
pub const MlDsa87Identity = identity.MlDsa87Identity;
pub const ClientAuth = identity.ClientAuth;
pub const ClientCaKey = identity.ClientCaKey;
pub const ClientPin = identity.ClientPin;
pub const CrlScope = identity.CrlScope;
pub const ClientMatch = identity.ClientMatch;
pub const ClientAuthInfo = identity.ClientAuthInfo;
const identity = @import("chapulin_identity.zig");

/// What a server sets. Every slice and pointer is borrowed and must outlive the session. A
/// session's init copies what it keeps and keeps no pointer to the options.
pub const ServerOptions = if (has_server) ServerValues else @compileError("ServerOptions needs ROLE=server or ROLE=both");
const ServerValues = struct {
    /// srv.ecdsa_p256; null leaves the slot unprovisioned. void under PROFILE=cnsa2.
    ecdsa_p256: if (has_classic_server) ?EcdsaP256Identity else void = if (has_classic_server) null else {},
    /// srv.rsa_pss; null leaves the slot unprovisioned. void under PROFILE=cnsa2.
    rsa_pss: if (has_classic_server) ?RsaPssIdentity else void = if (has_classic_server) null else {},
    /// srv.mldsa87, in a host server or under PROFILE=cnsa2; null leaves the slot unprovisioned.
    mldsa87: if (has_mldsa_server) ?MlDsa87Identity else void = if (has_mldsa_server) null else {},
    /// The HelloRetryRequest cookie key: srv.cookie_key.
    cookie_key: *const [c.CH_SRV_COOKIE_KEY_LEN]u8,
    /// The key tickets are sealed under, null for no tickets: srv.ticket_key.
    ticket_key: ?*const [c.CH_SRV_TICKET_KEY_LEN]u8 = null,
    /// The key ticket_key replaced, which opens tickets and seals none, null for none:
    /// srv.ticket_key_previous. srv_cfg.h states how to change the key while a session runs.
    ticket_key_previous: ?*const [c.CH_SRV_TICKET_KEY_LEN]u8 = null,
    /// The caller's clock, which each init calls once, null for no tickets: now_seconds.
    clock: ?Clock = null,
    /// Protocol names to select from, in this server's order, CH_ALPN_MAX at most:
    /// alpn_protocols, alpn_count.
    alpn: []const []const u8 = &.{},
    /// The chooser of the protocol from the client's list, in place of alpn: srv.choose_alpn,
    /// through the session's own adapter (ChooseAlpn). null keeps alpn's rule, and init refuses
    /// both together with error.Invalid (docs/decisions.md 258).
    choose_alpn: ?ChooseAlpn = null,
    /// Refuse a ClientHello with no server_name: srv.require_server_name.
    require_server_name: bool = false,
    /// Suites in this server's order, empty for the default: srv.cipher_suites, cipher_suite_count.
    cipher_suites: if (has_suite_order) []const Suite else void = if (has_suite_order) &.{} else {},
    /// The groups this server may select, empty for every group the build holds: srv.groups,
    /// group_count. The list orders nothing, and the init call reads it once (srv_cfg.h).
    groups: []const Group = &.{},
    /// The Version field of the client's first Initial packet, under TRANSPORT=quic-nonblocking
    /// alone, as ClientOptions.quic_version is: quic_original_version. void in every other build.
    quic_version: if (has_quic) ?quic.Version else void = if (has_quic) null else {},
    /// The negotiated version's chooser, under TRANSPORT=quic-nonblocking
    /// alone: srv.choose_version, through the session's own adapter
    /// (quic.ChooseVersion). null keeps the original version.
    choose_version: if (has_choose_version) ?quic.ChooseVersion else void = if (has_choose_version) null else {},
    /// The session's source of random bytes, under RAND=session alone, as
    /// ClientOptions.random is. check draws from it too, for the RSA-PSS salt.
    random: if (has_rand_session) ?std.Random else void = if (has_rand_session) null else {},
    /// What the caller states about its CPU, in a host object alone, as ClientOptions.cpu is.
    cpu: if (has_cpu) ?Cpu else void = if (has_cpu) null else {},
    /// Whether this server asks its client for a certificate: srv.client_auth. A server that asks
    /// names a CA key, pins or both, or under TRUST=webpki anchors in their place (srv_cfg.h). A CA
    /// key or pins need a session type whose Limits.client_auth is true.
    client_auth: if (has_client_auth) ClientAuth else void = if (has_client_auth) .none else {},
    /// The key of the clients' CA: srv.client_ca_key, client_ca_key_len, client_ca_algorithm.
    client_ca_key: if (has_client_auth) ?ClientCaKey else void = if (has_client_auth) null else {},
    /// Pins of client keys, back to back, as ClientPin says: srv.client_pins, client_pin_count.
    client_pins: if (has_client_auth) []const ClientPin else void = if (has_client_auth) &.{} else {},
    /// The roots a client's chain may end at, under TRUST=webpki alone, which the session
    /// borrows: srv.client_anchors, client_anchor_count.
    client_anchors: if (has_client_anchors) ?*const Anchors else void = if (has_client_anchors) null else {},
    /// The DER CRLs a client's path is checked against, at most Limits.crls_max:
    /// srv.client_crls, client_crl_count. Crls.from_pem decodes a PEM file of them.
    client_crls: if (has_client_anchors) []const []const u8 else void = if (has_client_anchors) &.{} else {},
    /// Which certificates of the client's path the CRLs judge: srv.client_crl_scope.
    client_crl_scope: if (has_client_anchors) CrlScope else void = if (has_client_anchors) .none else {},
    /// Where the session copies the certificates of the client's path, under TRUST=webpki
    /// alone, as ClientOptions.peer_chain is.
    peer_chain: if (has_peer_chain) []u8 else void = if (has_peer_chain) &.{} else {},
    /// The caller's context, which a session's init stores in its hook: what choose_version and
    /// choose_alpn receive, and what hook_context answers in ch_keylog.
    context: ?*anyopaque = null,

    /// ch_srv_check: each provisioned key signs, the signature verifies, and the two keys meet the
    /// rules a server init call applies (srv_cfg.h). It takes no session
    /// and runs no I/O. Under RAND=session the RSA-PSS signature draws its salt from random, which
    /// C holds for the call alone.
    pub fn check(options: *const ServerValues) error{Invalid}!void {
        // Its lists live for this call alone, on its stack, at the C cap of 255 certificates.
        // ch_srv_check reads no field of a request for the client's certificate (srv_cfg.h), so
        // the request is left out.
        const limits: Limits = .{ .chain_max = 255, .crls_max = 0 };
        var lists: cfg_of.Lists(limits) = undefined;
        var checked = options.*;
        cfg_of.clear_client_request(&checked);
        var cfg = try cfg_of.server_cfg(&checked, limits, &lists);
        var source: RandomSource = undefined;
        cfg_of.attach_random(&cfg, &source, options.random);
        return from_code(error{Invalid}, c.ch_srv_check(&cfg));
    }
};

/// A server's choice of protocol, srv.choose_alpn (srv_cfg.h), called with the options' context
/// once in a handshake, when the first ClientHello carries an ALPN extension. It returns a name
/// of the offer, null for no protocol, or error.NoApplicationProtocol to end the handshake with
/// no_application_protocol. The session copies the name, so a name of the offer itself serves.
/// It must not call a function of the session.
pub const ChooseAlpn = if (has_server) *const fn (context: ?*anyopaque, offer: AlpnOffer) error{NoApplicationProtocol}!?[]const u8 else @compileError("ChooseAlpn needs ROLE=server or ROLE=both");

/// The client's ALPN list, as choose_alpn receives it: each name one length byte and then its
/// bytes, in the client's order, which C held to RFC 7301 §3.1's syntax. The bytes are valid
/// during the call alone.
pub const AlpnOffer = if (has_server) struct {
    list: []const u8,

    /// The next name of the offer, null after the last.
    pub fn next(offer: *@This()) ?[]const u8 {
        if (offer.list.len == 0) return null;
        const len = offer.list[0];
        // C held the list to its syntax, so each length byte names bytes the list holds.
        std.debug.assert(len > 0 and len < offer.list.len);
        const name = offer.list[1..][0..len];
        offer.list = offer.list[1 + len ..];
        return name;
    }
} else @compileError("AlpnOffer needs ROLE=server or ROLE=both");

/// ch_cfg.cpu in a host object, and its C value (chapulin_cpu.zig).
pub const Cpu = @import("chapulin_cpu.zig").Cpu;
pub const cpu_bits = @import("chapulin_cpu.zig").cpu_bits;

/// ch_tls.group's code points (cfg.h).
pub const Group = enum(u16) {
    x25519 = c.CH_GROUP_X25519,
    x25519mlkem768 = c.CH_GROUP_X25519MLKEM768,
    secp256r1 = c.CH_GROUP_SECP256R1,
    /// A host server object's fifth group (docs/decisions.md 261).
    secp521r1 = c.CH_GROUP_SECP521R1,
    mlkem1024 = c.CH_GROUP_MLKEM1024,
    _,
};

/// ch_tls.suite's, cipher_suites' and srv.cipher_suites' code points (suite.h).
pub const Suite = enum(u16) {
    chacha20_poly1305_sha256 = c.CH_TLS_CHACHA20_POLY1305_SHA256,
    aes_128_gcm_sha256 = c.CH_TLS_AES_128_GCM_SHA256,
    aes_256_gcm_sha384 = c.CH_TLS_AES_256_GCM_SHA384,
    _,
};

/// ch_tls.state (session.h).
pub const State = enum(u8) {
    start = c.CH_ST_START,
    connected = c.CH_ST_CONNECTED,
    closed = c.CH_ST_CLOSED,
    failed = c.CH_ST_FAILED,
};

/// ch_tls.server_cert_type (webpki_cfg.h).
pub const CertType = if (has_webpki) enum(u8) {
    x509 = c.CH_CERT_TYPE_X509,
    raw_public_key = c.CH_CERT_TYPE_RAW_PUBLIC_KEY,
    _,
} else @compileError("CertType needs TRUST=webpki");

/// ch_tls.peer_scheme: the SignatureScheme of the peer's CertificateVerify (webpki_cfg.h,
/// docs/decisions.md 282).
pub const Scheme = if (has_webpki) enum(u16) {
    ecdsa_secp256r1_sha256 = c.CH_SCHEME_ECDSA_SECP256R1_SHA256,
    ecdsa_secp384r1_sha384 = c.CH_SCHEME_ECDSA_SECP384R1_SHA384,
    rsa_pss_rsae_sha256 = c.CH_SCHEME_RSA_PSS_RSAE_SHA256,
    _,
} else @compileError("Scheme needs TRUST=webpki");

/// An alert description (RFC 9846 §6), as ch_alert_sent, ch_alert_received, ch_quic_alert and
/// ch_fail carry it. The names are the RFC's, which std.crypto.tls.Alert.Description uses too.
/// Any other byte converts, and C decides whether it takes one.
pub const AlertDescription = enum(u8) {
    close_notify = 0,
    unexpected_message = 10,
    bad_record_mac = 20,
    record_overflow = 22,
    handshake_failure = 40,
    bad_certificate = 42,
    unsupported_certificate = 43,
    certificate_revoked = 44,
    certificate_expired = 45,
    certificate_unknown = 46,
    illegal_parameter = 47,
    unknown_ca = 48,
    access_denied = 49,
    decode_error = 50,
    decrypt_error = 51,
    protocol_version = 70,
    insufficient_security = 71,
    internal_error = 80,
    inappropriate_fallback = 86,
    user_canceled = 90,
    missing_extension = 109,
    unsupported_extension = 110,
    unrecognized_name = 112,
    bad_certificate_status_response = 113,
    unknown_psk_identity = 115,
    certificate_required = 116,
    general_error = 117,
    no_application_protocol = 120,
    _,
};

/// The description a C alert byte names, null for 0, which no failure sends as a fatal alert.
pub fn alert_of(code: u8) ?AlertDescription {
    return if (code == 0) null else @enumFromInt(code);
}

/// ch_build_matches over this object's build record,
/// ch_build_info_<transport> (build.h). Call it once at start. A test that
/// checks a changed record calls chapulin.c.ch_build_matches with its own.
pub fn build_matches() bool {
    const info = if (@hasDecl(c, "ch_build_info_quic_nonblocking"))
        &c.ch_build_info_quic_nonblocking
    else if (@hasDecl(c, "ch_build_info_tcp_nonblocking"))
        &c.ch_build_info_tcp_nonblocking
    else
        &c.ch_build_info_tcp_blocking;
    return c.ch_build_matches(info) == 1;
}

/// What ch_cfg.io points at in every session. context is the options' context, which a session's
/// init stores, for ch_keylog and choose_version.
pub const Hook = extern struct { context: ?*anyopaque = null };

/// What a session stores under RAND=session: the std.Random its values carried, which
/// ch_cfg.rand_io points at, so the session must not move after init. void in every other build.
pub const RandomSource = if (has_rand_session) std.Random else void;

/// The caller's context, from the io argument ch_keylog receives (KEYLOG=on).
pub const hook_context = if (@hasDecl(c, "ch_keylog")) hook_context_of else @compileError("hook_context needs KEYLOG=on");
fn hook_context_of(io: ?*anyopaque) ?*anyopaque {
    const hook: *const Hook = @ptrCast(@alignCast(io orelse return null));
    return hook.context;
}
