//! The API's unit tests, built against one object as bin/unit: the ch_cfg
//! each value's toCfg builds, field by field, the Ticket constructors, the
//! error each ch_err code maps to, and every declaration this object has,
//! compiled. Each test skips what its object lacks, so every configuration
//! runs the part of the API it has.
const std = @import("std");
const chapulin = @import("chapulin");
const c = chapulin.c;
/// Whether a session reports a suite of its own: ch_tls_priv holds suite under SUITE=aesgcm, whose
/// ch_cfg takes cipher_suites, and in a server role, whose ch_cfg takes srv (session.h).
const has_suite = @hasField(c.ch_cfg, "cipher_suites") or @hasField(c.ch_cfg, "srv");
const hooks = @import("hooks.zig");
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectError = std.testing.expectError;

/// The C arrays the ch_cfg builder fills at the default Limits, which every cfg below points
/// into. chapulin.testing is that builder, which a test build alone reaches.
var lists: chapulin.testing.Lists(.{}) = undefined;

/// The ch_cfg values build, into the shared lists.
fn cfgOf(values: anytype) error{Invalid}!c.ch_cfg {
    if (comptime has_server and @TypeOf(values) == chapulin.ServerOptions) return chapulin.testing.server_cfg(&values, .{}, &lists);
    return chapulin.testing.client_cfg(&values, .{}, &lists);
}

comptime {
    hooks.define(&.{c});
}

test {
    _ = @import("unit_mutual.zig");
    _ = @import("unit_authority.zig");
}

// A client role: the client entry point of the object's transport, which a
// header declares only where the object defines it.
const has_client = @hasDecl(c, "ch_connect") or @hasDecl(c, "ch_tcp_init") or @hasDecl(c, "ch_quic_init");
const has_server = @hasField(c.ch_cfg, "srv");
// A PROFILE=cnsa2 server holds the ML-DSA-87 slot alone, and every other
// host server holds it beside the ECDSA and RSA slots (docs/decisions.md
// 180), as chapulin.zig reads them.
const has_mldsa_server = has_server and @hasField(c.ch_srv_cfg, "mldsa87");
const has_classic_server = has_server and @hasField(c.ch_srv_cfg, "ecdsa_p256");
const has_webpki = @hasField(c.ch_cfg, "anchors");
const has_alpn = @hasField(c.ch_cfg, "alpn_protocols");
const has_quic = @hasDecl(c, "CH_QUIC_DISCARD");
const has_rand_session = @hasField(c.ch_cfg, "rand_bytes");
const has_cpu = @hasField(c.ch_cfg, "cpu");

/// Fails naming the first ch_cfg field whose value differs, nested ones
/// included.
/// A clock that answers the u64 its clock_io points at (fixture.zig's clockAt).
fn readSeconds(clock_io: ?*anyopaque) callconv(.c) u64 {
    const seconds: *const u64 = @ptrCast(@alignCast(clock_io.?));
    return seconds.*;
}

fn clockAt(seconds: *const u64) chapulin.Clock {
    return .{ .now_seconds = readSeconds, .clock_io = @constCast(seconds) };
}

fn expectFields(comptime T: type, want: T, got: T) !void {
    inline for (@typeInfo(T).@"struct".fields) |field| {
        const w = @field(want, field.name);
        const g = @field(got, field.name);
        if (@typeInfo(field.type) == .@"struct") {
            try expectFields(field.type, w, g);
        } else if (!std.meta.eql(w, g)) {
            std.debug.print("ch_cfg.{s} differs\n", .{field.name});
            return error.TestExpectedEqual;
        }
    }
}

// The error each code maps to, written out apart from chapulin.zig's table.
test "each ch_err code maps to its error, and CH_OK to none" {
    const E = chapulin.Error;
    try chapulin.from_code(E, c.CH_OK);
    try expectError(error.Io, chapulin.from_code(E, c.CH_EIO));
    try expectError(error.Proto, chapulin.from_code(E, c.CH_EPROTO));
    try expectError(error.Auth, chapulin.from_code(E, c.CH_EAUTH));
    try expectError(error.Cap, chapulin.from_code(E, c.CH_ECAP));
    try expectError(error.Invalid, chapulin.from_code(E, c.CH_EINVAL));
    if (has_quic) {
        try expectError(error.Discard, chapulin.from_code(E, c.CH_QUIC_DISCARD));
        try expectError(error.AeadLimit, chapulin.from_code(E, c.CH_QUIC_AEAD_LIMIT));
    } else {
        try expectError(error.KeyUpdateLimit, chapulin.from_code(E, c.CH_KEY_UPDATE_LIMIT));
    }
    // A call's own set keeps the codes it names.
    try expectError(error.Cap, chapulin.from_code(error{ Invalid, Cap }, c.CH_ECAP));
    try expectError(error.Invalid, chapulin.from_code(error{ Invalid, Cap }, c.CH_EINVAL));
}

const anchor_name = [_]u8{ 0x30, 0x01, 0x00 };
const anchor_spki = [_]u8{ 0x30, 0x01, 0x01 };
const pins = [_]chapulin.SpkiPin{ @splat(0xa1), @splat(0xa2) };
const alpn_names = [_][]const u8{ "h2", "http/1.1" };

/// A ticket whose every field holds a value no default gives it, version 2
/// among them in a QUIC object.
fn sampleTicket() !chapulin.Ticket {
    const psk = [_]u8{0x5a} ** c.SHA256_LEN;
    const binding = [_]u8{0x6b} ** c.SHA256_LEN;
    var fields: chapulin.Ticket.Fields = if (has_webpki)
        .{ .identity = "identity", .psk = &psk, .age_add = 0xfedc_ba98, .lifetime_seconds = 7200, .epoch = 9, .binding = &binding }
    else
        .{ .identity = "identity", .psk = &psk, .age_add = 0xfedc_ba98, .lifetime_seconds = 7200, .epoch = 9, .trust_hash = &binding };
    if (has_quic) fields.quic_version = .v2;
    return chapulin.Ticket.from_fields(&fields);
}

/// The fields toCfg sets for a ticket, on top of want: the ticket's own bytes and its age.
fn wantTicket(want: *c.ch_cfg, ticket: *const chapulin.Ticket, age_ms: u64) void {
    want.ticket = ticket.saved();
    want.ticket_age_ms = age_ms;
}

test "the Client values\' ch_cfg under TRUST=webpki: anchors, hostname, clock, pins, ALPN, a ticket and require_pq" {
    if (!has_client or !has_webpki) return error.SkipZigTest;
    // The second anchor carries a certificate and holds RFC 5280's rules: toCfg passes the caller's bytes and its flag, and judges none.
    const anchors = [_]chapulin.TrustAnchor{ .{ .name = &anchor_name, .spki = &anchor_spki }, .{ .name = &anchor_name, .spki = &anchor_spki, .certificate = &anchor_name, .rfc5280 = true } };
    var buffer: [2]chapulin.Anchors.Entry = undefined;
    const bundle = try chapulin.Anchors.init(&anchors, &buffer);
    const alpn = [_][]const u8{ alpn_names[0], alpn_names[1] };
    const ticket = try sampleTicket();
    const age_ms: u64 = (1 << 32) + 1234;
    const seconds: u64 = 1782864000;
    const clock = clockAt(&seconds);
    const got = (try cfgOf(chapulin.ClientOptions{
        .trust = .{ .web_pki = .{ .anchors = &bundle, .server_name = "s3.example.test", .clock = clock, .pins = &pins } },
        .alpn = &alpn,
        .ticket = &ticket,
        .ticket_age_ms = age_ms,
        .require_pq = true,
    }));
    var want = std.mem.zeroes(c.ch_cfg);
    // The session borrows the caller's array, and copies no anchor (docs/decisions.md 324).
    want.anchors = &buffer[0].anchor;
    want.anchor_count = 2;
    want.hostname = "s3.example.test";
    want.hostname_len = "s3.example.test".len;
    want.now_seconds = clock.now_seconds;
    want.clock_io = clock.clock_io;
    want.spki_pins = @ptrCast(&pins);
    want.spki_pin_count = 2;
    want.alpn_protocols = &lists.alpn;
    want.alpn_count = 2;
    want.require_pq = 1;
    wantTicket(&want, &ticket, age_ms);
    try expectFields(c.ch_cfg, want, got);
    // toCfg passes the whole 64-bit age, and the ticket's own fields, which the C entries read.
    try expectEqual(age_ms, got.ticket_age_ms);
    try expectEqual(@as(u32, 7200), got.ticket.*.ticket.lifetime_s);
    try expectEqual(@as(u32, 9), got.ticket.*.ticket.epoch);
    // The array holds each anchor's C form, pointing at the caller's bytes.
    try expectEqual(@as([*c]const u8, &anchor_name), buffer[0].anchor.name);
    try expectEqual(anchor_name.len, buffer[0].anchor.name_len);
    try expectEqual(@as([*c]const u8, &anchor_spki), buffer[0].anchor.spki);
    try expectEqual(anchor_spki.len, buffer[0].anchor.spki_len);
    try expectEqual(@as([*c]const u8, null), buffer[0].anchor.certificate);
    try expectEqual(@as(usize, 0), buffer[0].anchor.certificate_len);
    try expectEqual(@as([*c]const u8, &anchor_name), buffer[1].anchor.certificate);
    try expectEqual(anchor_name.len, buffer[1].anchor.certificate_len);
    try expectEqual(@as(u32, 0), buffer[0].anchor.flags);
    try expectEqual(@as(u32, c.CH_ANCHOR_RFC5280), buffer[1].anchor.flags);
    // get gives each anchor back as the caller gave it.
    try expectEqual(anchors[1].certificate.?.ptr, bundle.get(1).certificate.?.ptr);
    try expect(bundle.get(1).rfc5280 and !bundle.get(0).rfc5280);
    for (alpn_names, lists.alpn[0..2]) |name, entry| {
        try expectEqual(@as([*c]const u8, name.ptr), entry.name);
        try expectEqual(name.len, entry.name_len);
    }
}

test "the Client values\' ch_cfg under TRUST=webpki: a list over its cap is refused" {
    if (!has_client or !has_webpki) return error.SkipZigTest;
    const one: chapulin.TrustAnchor = .{ .name = &anchor_name, .spki = &anchor_spki };
    const two = [_]chapulin.TrustAnchor{ one, one };
    var buffer: [1]chapulin.Anchors.Entry = undefined;
    // The buffer caps the anchors: the last list it takes, and the first it refuses.
    try expectError(error.Invalid, chapulin.Anchors.init(&two, &buffer));
    const bundle = try chapulin.Anchors.init(two[0..1], &buffer);
    const web = struct {
        fn values(anchors: *const chapulin.Anchors, alpn: []const []const u8) chapulin.ClientOptions {
            return .{ .trust = .{ .web_pki = .{ .anchors = anchors, .server_name = "s3.example.test", .clock = clockAt(&no_seconds) } }, .alpn = alpn };
        }
        const no_seconds: u64 = 0;
    };
    const names = [_][]const u8{"h2"} ** (c.CH_ALPN_MAX + 1);
    _ = try cfgOf(web.values(&bundle, names[1..]));
    try expectError(error.Invalid, cfgOf(web.values(&bundle, &names)));
}

test "the Client values\' ch_cfg under TRUST=webpki: pins alone, with and without a server name" {
    if (!has_client or !has_webpki) return error.SkipZigTest;
    var want = std.mem.zeroes(c.ch_cfg);
    want.spki_pins = @ptrCast(&pins);
    want.spki_pin_count = 2;
    try expectFields(c.ch_cfg, want, (try cfgOf(chapulin.ClientOptions{ .trust = .{ .pins = .{ .pins = &pins } } })));
    want.hostname = "dns.example";
    want.hostname_len = "dns.example".len;
    try expectFields(c.ch_cfg, want, (try cfgOf(chapulin.ClientOptions{ .trust = .{ .pins = .{ .pins = &pins, .server_name = "dns.example" } } })));
}

test "the Client values\' ch_cfg under SUITE=aesgcm TRUST=webpki: the suite order, empty for the build's own" {
    if (!has_client or !@hasField(c.ch_cfg, "cipher_suites")) return error.SkipZigTest;
    const suites = [_]chapulin.Suite{ .aes_128_gcm_sha256, .chacha20_poly1305_sha256 };
    var values: chapulin.ClientOptions = .{ .trust = .{ .pins = .{ .pins = &pins } } };
    var want = std.mem.zeroes(c.ch_cfg);
    want.spki_pins = @ptrCast(&pins);
    want.spki_pin_count = 2;
    try expectFields(c.ch_cfg, want, (try cfgOf(values)));
    values.cipher_suites = &suites;
    want.cipher_suites = @ptrCast(&suites);
    want.cipher_suite_count = 2;
    try expectFields(c.ch_cfg, want, (try cfgOf(values)));
}

test "the Client values\' ch_cfg and Server.toCfg in a host object: CH_CPU_PROBED and each bit the values state, and 0 for none" {
    if (!has_cpu) return error.SkipZigTest;
    const descriptions = [_]?chapulin.Cpu{
        null,
        .{},
        .{ .constant_time_aes = true },
        .{ .constant_time_multiply = true },
        .{ .avx2 = true },
        .{ .vaes = true },
        .{ .constant_time_sha256 = true },
        .{ .constant_time_sha512 = true },
        .{ .constant_time_sha3 = true },
        .{ .avx512_ifma = true },
        .{ .avx512 = true },
        .{ .bmi1 = true },
        .{ .sve2 = true },
        .{ .constant_time_eor3 = true },
        .{ .constant_time_aes = true, .constant_time_multiply = true, .avx2 = true, .vaes = true, .constant_time_sha256 = true, .constant_time_sha512 = true, .constant_time_sha3 = true, .avx512_ifma = true, .avx512 = true },
    };
    const probed = c.CH_CPU_PROBED;
    const codes = [_]u32{
        0,
        probed,
        probed | c.CH_CPU_CONSTANT_TIME_AES,
        probed | c.CH_CPU_CONSTANT_TIME_MULTIPLY,
        probed | c.CH_CPU_AVX2,
        probed | c.CH_CPU_VAES,
        probed | c.CH_CPU_CONSTANT_TIME_SHA256,
        probed | c.CH_CPU_CONSTANT_TIME_SHA512,
        probed | c.CH_CPU_CONSTANT_TIME_SHA3,
        probed | c.CH_CPU_AVX512_IFMA,
        probed | c.CH_CPU_AVX512,
        probed | c.CH_CPU_BMI1,
        probed | c.CH_CPU_SVE2,
        probed | c.CH_CPU_CONSTANT_TIME_EOR3,
        probed | c.CH_CPU_CONSTANT_TIME_AES | c.CH_CPU_CONSTANT_TIME_MULTIPLY | c.CH_CPU_AVX2 | c.CH_CPU_VAES | c.CH_CPU_CONSTANT_TIME_SHA256 | c.CH_CPU_CONSTANT_TIME_SHA512 | c.CH_CPU_CONSTANT_TIME_SHA3 | c.CH_CPU_AVX512_IFMA | c.CH_CPU_AVX512,
    };
    for (descriptions, codes) |description, code| {
        if (has_client) {
            const key = [_]u8{0x11} ** 64;
            const trust: chapulin.Trust = if (has_webpki) .{ .pins = .{ .pins = &pins } } else .{ .pinned = .{ .server_pubkey = &key } };
            const values: chapulin.ClientOptions = .{ .trust = trust, .cpu = description };
            try expectEqual(code, (try cfgOf(values)).cpu);
        }
        if (has_server) {
            const key = [_]u8{7} ** c.CH_SRV_COOKIE_KEY_LEN;
            const values: chapulin.ServerOptions = .{ .cookie_key = &key, .cpu = description };
            try expectEqual(code, (try cfgOf(values)).cpu);
        }
    }
}

test "the Client values\' ch_cfg under a raw or ca mode: both pins, and a ticket beside them" {
    if (!has_client or has_webpki) return error.SkipZigTest;
    const key = [_]u8{0x11} ** 64;
    const next = [_]u8{0x22} ** 64;
    var want = std.mem.zeroes(c.ch_cfg);
    want.server_pubkey = &key;
    want.server_pubkey_len = key.len;
    want.server_pubkey2 = &next;
    want.server_pubkey2_len = next.len;
    try expectFields(c.ch_cfg, want, (try cfgOf(chapulin.ClientOptions{ .trust = .{ .pinned = .{ .server_pubkey = &key, .server_pubkey2 = &next } } })));
    // The pin stays set: the C entries offer the ticket in its place.
    const ticket = try sampleTicket();
    want = std.mem.zeroes(c.ch_cfg);
    want.server_pubkey = &key;
    want.server_pubkey_len = key.len;
    wantTicket(&want, &ticket, 250);
    const values: chapulin.ClientOptions = .{ .trust = .{ .pinned = .{ .server_pubkey = &key } }, .ticket = &ticket, .ticket_age_ms = 250 };
    try expectFields(c.ch_cfg, want, (try cfgOf(values)));
}

test "the Server values\' ch_cfg: the ML-DSA-87 identity and its chain's u8" {
    if (!has_mldsa_server) return error.SkipZigTest;
    const chain = [_][]const u8{"leaf"};
    const public_key = [_]u8{0x31} ** 2592;
    const private_key = [_]u8{0x32} ** 4896;
    const cookie_key = [_]u8{0x34} ** c.CH_SRV_COOKIE_KEY_LEN;
    var values: chapulin.ServerOptions = .{
        .mldsa87 = .{ .chain = &chain, .public_key = &public_key, .private_key = &private_key },
        .cookie_key = &cookie_key,
    };
    var want = std.mem.zeroes(c.ch_cfg);
    want.srv.mldsa87 = .{ .chain = &lists.mldsa_chain, .chain_count = 1, .priv = &private_key, .priv_len = 4896, .@"pub" = &public_key, .pub_len = 2592 };
    want.srv.cookie_key = &cookie_key;
    try expectFields(c.ch_cfg, want, try cfgOf(values));
    try expectEqual(@as([*c]const u8, chain[0].ptr), lists.mldsa_chain[0].der);
    // Limits.chain_max certificates fit, and one more does not.
    const long = [_][]const u8{"x"} ** ((chapulin.Limits{}).chain_max + 1);
    values.mldsa87.?.chain = long[1..];
    _ = try cfgOf(values);
    values.mldsa87.?.chain = &long;
    try expectError(error.Invalid, cfgOf(values));
}

test "the Server values\' ch_cfg: both identities, the keys, the clock, ALPN, the SNI rule and the suite order" {
    if (!has_classic_server) return error.SkipZigTest;
    const chain = [_][]const u8{ "leaf", "intermediate" };
    const point = [_]u8{0x31} ** 64;
    const scalar = [_]u8{0x32} ** 32;
    const modulus = [_]u8{0x33} ** 256;
    const rsa_key = std.mem.zeroes(chapulin.RsaKey);
    const cookie_key = [_]u8{0x34} ** c.CH_SRV_COOKIE_KEY_LEN;
    const ticket_key = [_]u8{0x35} ** c.CH_SRV_TICKET_KEY_LEN;
    const ticket_key_previous = [_]u8{0x36} ** c.CH_SRV_TICKET_KEY_LEN;
    const alpn = [_][]const u8{alpn_names[1]};
    const seconds: u64 = 1700000000;
    const clock = clockAt(&seconds);
    var values: chapulin.ServerOptions = .{
        .ecdsa_p256 = .{ .chain = &chain, .public_key = &point, .private_key = &scalar },
        .rsa_pss = .{ .chain = chain[1..], .public_key = &modulus, .private_key = &rsa_key },
        .cookie_key = &cookie_key,
        .ticket_key = &ticket_key,
        .ticket_key_previous = &ticket_key_previous,
        .clock = clock,
        .alpn = &alpn,
        .require_server_name = true,
    };
    const suites = [_]chapulin.Suite{ .aes_128_gcm_sha256, .chacha20_poly1305_sha256 };
    if (@hasField(c.ch_srv_cfg, "cipher_suites")) values.cipher_suites = &suites;
    const groups = [_]chapulin.Group{ .secp256r1, .x25519 };
    values.groups = &groups;
    var want = std.mem.zeroes(c.ch_cfg);
    want.srv.groups = @ptrCast(&groups);
    want.srv.group_count = 2;
    want.srv.ecdsa_p256 = .{ .chain = &lists.ecdsa_chain, .chain_count = 2, .priv = &scalar, .priv_len = 32, .@"pub" = &point, .pub_len = 64 };
    want.srv.rsa_pss = .{ .chain = &lists.rsa_chain, .chain_count = 1, .priv = rsa_key.c_key(), .priv_len = @sizeOf(c.ch_rsa_priv), .@"pub" = &modulus, .pub_len = 256 };
    want.srv.cookie_key = &cookie_key;
    want.srv.ticket_key = &ticket_key;
    want.srv.ticket_key_previous = &ticket_key_previous;
    want.now_seconds = clock.now_seconds;
    want.clock_io = clock.clock_io;
    want.alpn_protocols = &lists.alpn;
    want.alpn_count = 1;
    want.srv.require_server_name = 1;
    if (@hasField(c.ch_srv_cfg, "cipher_suites")) {
        want.srv.cipher_suites = @ptrCast(&suites);
        want.srv.cipher_suite_count = 2;
    }
    try expectFields(c.ch_cfg, want, try cfgOf(values));
    for (chain, lists.ecdsa_chain[0..2]) |der, entry| {
        try expectEqual(@as([*c]const u8, der.ptr), entry.der);
        try expectEqual(der.len, entry.len);
    }
    try expectEqual(@as([*c]const u8, chain[1].ptr), lists.rsa_chain[0].der);

    // Limits.chain_max certificates fit the default lists, and one more does not.
    const long = [_][]const u8{"x"} ** 256;
    const chain_max = (chapulin.Limits{}).chain_max;
    values.ecdsa_p256.?.chain = long[0..chain_max];
    try expectEqual(@as(u8, chain_max), (try cfgOf(values)).srv.ecdsa_p256.chain_count);
    values.ecdsa_p256.?.chain = long[0 .. chain_max + 1];
    try expectError(error.Invalid, cfgOf(values));
    // check holds its lists at the C cap: chain_count is a u8, so 256 do not fit.
    values.ecdsa_p256.?.chain = &long;
    try expectError(error.Invalid, values.check());
}

test "the Client values\' ch_cfg and Server.toCfg under TRANSPORT=quic-nonblocking: the original version, and 0 for none" {
    if (!has_quic) return error.SkipZigTest;
    const key = [_]u8{0x11} ** 64;
    if (has_client) {
        var values: chapulin.ClientOptions = .{ .trust = if (has_webpki) .{ .pins = .{ .pins = &pins } } else .{ .pinned = .{ .server_pubkey = &key } } };
        try expectEqual(@as(u32, 0), (try cfgOf(values)).quic_original_version);
        values.quic_version = .v1;
        try expectEqual(@as(u32, c.CH_QUIC_VERSION_1), (try cfgOf(values)).quic_original_version);
        values.quic_version = .v2;
        try expectEqual(@as(u32, c.CH_QUIC_VERSION_2), (try cfgOf(values)).quic_original_version);
    }
    if (has_server) {
        const cookie_key = [_]u8{0x34} ** c.CH_SRV_COOKIE_KEY_LEN;
        var values: chapulin.ServerOptions = .{ .cookie_key = &cookie_key };
        try expectEqual(@as(u32, 0), (try cfgOf(values)).quic_original_version);
        values.quic_version = .v1;
        try expectEqual(@as(u32, c.CH_QUIC_VERSION_1), (try cfgOf(values)).quic_original_version);
    }
}

test "Ticket.from_fields: the identity cap and the hash lengths" {
    const id_max = [_]u8{0x41} ** (c.CH_TICKET_ID_MAX + 1);
    const psk = [_]u8{0x42} ** 48;
    const binding = [_]u8{0} ** c.SHA256_LEN;
    const Fields = chapulin.Ticket.Fields;
    var fields: Fields = if (has_webpki)
        .{ .identity = id_max[0..c.CH_TICKET_ID_MAX], .psk = psk[0..32], .age_add = 1, .lifetime_seconds = 2, .binding = &binding }
    else
        .{ .identity = id_max[0..c.CH_TICKET_ID_MAX], .psk = psk[0..32], .age_add = 1, .lifetime_seconds = 2, .trust_hash = &binding };
    const ticket = try chapulin.Ticket.from_fields(&fields);
    try expectEqual(@as(usize, c.CH_TICKET_ID_MAX), ticket.ticket.identity_len);
    try expect(ticket.ticket.identity == null);
    try expectEqual(@as(u32, 1), ticket.ticket.age_add);
    try expectEqual(@as(u32, 2), ticket.ticket.lifetime_s);
    fields.identity = &id_max;
    try expectError(error.Invalid, chapulin.Ticket.from_fields(&fields));
    fields.identity = "id";
    fields.psk = psk[0..31];
    try expectError(error.Invalid, chapulin.Ticket.from_fields(&fields));
    fields.psk = &psk;
    if (c.HKDF_HASH_MAX == 48) {
        try expectEqual(@as(usize, 48), (try chapulin.Ticket.from_fields(&fields)).ticket.psk_len);
    } else {
        try expectError(error.Invalid, chapulin.Ticket.from_fields(&fields));
    }
}

test "Ticket.from_fields and from_on_ticket under TRANSPORT=quic-nonblocking: the ticket's version, and 0 for none" {
    if (!has_quic) return error.SkipZigTest;
    const psk = [_]u8{0x42} ** c.SHA256_LEN;
    const binding = [_]u8{0} ** c.SHA256_LEN;
    var fields: chapulin.Ticket.Fields = if (has_webpki)
        .{ .identity = "id", .psk = &psk, .age_add = 1, .lifetime_seconds = 2, .binding = &binding }
    else
        .{ .identity = "id", .psk = &psk, .age_add = 1, .lifetime_seconds = 2, .trust_hash = &binding };
    try expectEqual(@as(u32, 0), (try chapulin.Ticket.from_fields(&fields)).ticket.quic_version);
    fields.quic_version = .v1;
    try expectEqual(@as(u32, c.CH_QUIC_VERSION_1), (try chapulin.Ticket.from_fields(&fields)).ticket.quic_version);
    var handed = std.mem.zeroes(c.ch_ticket);
    handed.identity = "id";
    handed.identity_len = 2;
    handed.quic_version = c.CH_QUIC_VERSION_2;
    try expectEqual(@as(u32, c.CH_QUIC_VERSION_2), chapulin.Ticket.from_on_ticket(&handed).?.ticket.quic_version);
}

test "Ticket.from_on_ticket copies the identity and drops the pointer to it" {
    var handed = std.mem.zeroes(c.ch_ticket);
    const identity = "handed over";
    handed.identity = identity;
    handed.identity_len = identity.len;
    handed.psk_len = c.SHA256_LEN;
    handed.age_add = 77;
    const kept = chapulin.Ticket.from_on_ticket(&handed).?;
    try expect(kept.ticket.identity == null);
    try expect(std.mem.eql(u8, identity, kept.identity[0..kept.ticket.identity_len]));
    try expectEqual(@as(u32, 77), kept.ticket.age_add);
    handed.identity_len = c.CH_TICKET_ID_MAX + 1;
    try expect(chapulin.Ticket.from_on_ticket(&handed) == null);
}

/// A std.Random that writes a byte counter and counts its fills, so a
/// test can tell which bytes a session drew and from where.
const CountingRandom = struct {
    fills: usize = 0,
    next: u8 = 1,

    fn fill(ptr: *anyopaque, buf: []u8) void {
        const self: *CountingRandom = @ptrCast(@alignCast(ptr));
        self.fills += 1;
        for (buf) |*byte| {
            byte.* = self.next;
            self.next +%= 1;
        }
    }

    fn random(self: *CountingRandom) std.Random {
        return .{ .ptr = self, .fillFn = fill };
    }
};

test "RAND=session: init refuses a value with no random, and a session draws from the one it stores" {
    if (!has_rand_session or !@hasDecl(c, "ch_tcp_init") or !has_webpki) return error.SkipZigTest;
    // Placeholders: init checks that each field is set, and no
    // certificate arrives here.
    const placeholder = [_]u8{ 0x30, 0x00 };
    const anchors = [_]chapulin.TrustAnchor{.{ .name = &placeholder, .spki = &placeholder }};
    var buffer: [1]chapulin.Anchors.Entry = undefined;
    const bundle = try chapulin.Anchors.init(&anchors, &buffer);
    const seconds: u64 = 1789000000;
    var values: chapulin.ClientOptions = .{ .trust = .{ .web_pki = .{ .anchors = &bundle, .server_name = "dns.example", .clock = clockAt(&seconds) } } };
    // A host object's init refuses a value without CH_CPU_PROBED, so the
    // value states the probe's bit, and the first refusal is the random's.
    if (comptime has_cpu) values.cpu = .{};
    var session: chapulin.tcp.Client(.{}) = undefined;
    var handshake_buf: [c.CH_MIN_RXBUF]u8 = undefined;
    try expectError(error.Invalid, session.init(&values, &handshake_buf));
    try expect(session.state() == .failed);

    var counting: CountingRandom = .{};
    values.random = counting.random();
    var marker: u8 = 0;
    values.context = &marker;
    try session.init(&values, &handshake_buf);
    // init stores the options' context in the hook, which cfg.io names.
    try expect(session.hook.context == @as(?*anyopaque, &marker));
    try expect(@as(*c.ch_tcp_priv, @ptrCast(@alignCast(&session.tcp))).t.cfg.io == @as(?*anyopaque, @ptrCast(&session.hook)));
    // The session holds its own copy, which rand_io names, and every
    // draw was a fill of it: the x25519 scalar first, then the random.
    try expect(@as(*c.ch_tcp_priv, @ptrCast(@alignCast(&session.tcp))).t.cfg.rand_io == @as(?*anyopaque, @ptrCast(&session.random)));
    try expect(counting.fills >= 2);
    var hello: [c.CH_TX_STAGE]u8 = undefined;
    // colibri sizes a hello's buffer from CH_TX_HELLO, which public_sizes.h
    // states, and the staging array holds the largest hello.
    try expect(c.CH_TX_HELLO <= c.CH_TX_STAGE);
    const n = try session.record_out(&hello);
    try expect(n >= 11 + 32);
    for (hello[11..][0..32], 33..) |byte, want| try expectEqual(@as(u8, @intCast(want)), byte);
    session.close();
}

test "the PEM files: a refusal is error.Invalid, a buffer is the caller's, and a refused key is zero" {
    if (!has_server and !has_webpki) return error.SkipZigTest;
    const not_pem = "-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----\n";
    // One certificate's outer fields, a one-byte UTF8String subject and a
    // NULL key: 27 bytes of DER, which both buffers below hold exactly.
    const one = "-----BEGIN CERTIFICATE-----\nMBkwEgIBATAAMAAwADADDAFhMAIFADAAAwEA\n-----END CERTIFICATE-----\n";
    var der: [27]u8 = undefined;
    if (has_server) {
        var entries: [1][]const u8 = undefined;
        try expectError(error.Invalid, chapulin.Chain.from_pem(not_pem, &der, &entries));
        const chain = try chapulin.Chain.from_pem(one, &der, &entries);
        try expectEqual(@as([*]const u8, &der), chain.certs[0].ptr);
        try expectEqual(@as(usize, 1), chain.certs.len);
        try expectEqual(@as(usize, 27), chain.leaf().len);
        try expectError(error.Invalid, chapulin.Chain.from_pem(one, der[0..26], &entries));
        try expectError(error.Invalid, chapulin.Chain.from_pem(one, &der, entries[0..0]));
        try expectEqual(@as(usize, 0), (chapulin.Chain{}).leaf().len);
        if (has_classic_server) {
            var key: chapulin.EcdsaP256Key = .{};
            @memset(&key.private_key, 0x5a);
            try expectError(error.Invalid, key.init_from_pem(if (has_cpu) .{} else {}, not_pem, chain.leaf()));
            try expect(std.mem.allEqual(u8, &key.private_key, 0) and std.mem.allEqual(u8, &key.public_key, 0));
            @memset(&key.private_key, 0x5a);
            key.wipe();
            try expect(std.mem.allEqual(u8, &key.private_key, 0));
            var rsa: chapulin.RsaKey = .{};
            @memset(&rsa.bytes, 0x5a);
            try expectError(error.Invalid, rsa.init_from_pem(if (has_cpu) .{} else {}, not_pem, chain.leaf()));
            try expect(std.mem.allEqual(u8, &rsa.bytes, 0));
            const raw: *c.ch_rsa_priv = @ptrCast(&rsa.bytes);
            raw.n_len = 3;
            try expectEqual(@as(usize, 3), rsa.public_key().len);
            try expectEqual(@as([*]const u8, &raw.n), rsa.public_key().ptr);
            try expectEqual(@as(*const c.ch_rsa_priv, raw), rsa.c_key());
            @memset(&rsa.bytes, 0x5a);
            rsa.wipe();
            try expect(std.mem.allEqual(u8, &rsa.bytes, 0));
        }
        if (has_mldsa_server) {
            var key: chapulin.MlDsa87Key = .{};
            @memset(&key.private_key, 0x5a);
            try expectError(error.Invalid, key.init_from_pem(.{}, not_pem, chain.leaf()));
            try expect(std.mem.allEqual(u8, &key.private_key, 0) and std.mem.allEqual(u8, &key.public_key, 0));
            @memset(&key.private_key, 0x5a);
            key.wipe();
            try expect(std.mem.allEqual(u8, &key.private_key, 0));
        }
    }
    if (has_webpki) {
        var entries: [1]chapulin.Anchors.Entry = undefined;
        try expectError(error.Invalid, chapulin.Anchors.from_pem("# a comment, and no block\n", &der, &entries));
        const anchors = try chapulin.Anchors.from_pem(one, &der, &entries);
        try expectEqual(@as(usize, 1), anchors.entries.len);
        // A bundle's root holds the web profile until the caller sets the flag.
        try expect(!anchors.get(0).rfc5280);
        try expectError(error.Invalid, chapulin.Anchors.from_pem(one, der[0..26], &entries));
        // A bundle over the buffer is refused.
        try expectError(error.Invalid, chapulin.Anchors.from_pem(one, &der, entries[0..0]));
    }
}

test "DNSSEC=on: the hashes match std.crypto, and P-256, P-384 and Ed25519 signatures std.crypto makes verify" {
    if (!@hasDecl(c, "ch_dnssec_verify")) return error.SkipZigTest;
    const dnssec = chapulin.dnssec;
    const msg = "chapulin dnssec through the Zig API";
    var out: [c.CH_DNSSEC_DIGEST_MAX]u8 = undefined;

    var h256 = try dnssec.Hash.init(.{}, .ecdsap256sha256, &.{}, &.{});
    h256.update(msg[0..5]);
    h256.update(msg[5..]);
    var want256: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(msg, &want256, .{});
    const digest = h256.final(&out);
    try std.testing.expectEqualSlices(u8, &want256, digest);

    var h512 = try dnssec.Hash.init(.{}, .rsasha512, &.{}, &.{});
    h512.update(msg);
    var want512: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash(msg, &want512, .{});
    var out512: [c.CH_DNSSEC_DIGEST_MAX]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &want512, h512.final(&out512));

    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
    const kp = try Ecdsa.KeyPair.generateDeterministic([_]u8{0x42} ** Ecdsa.KeyPair.seed_length);
    const sig = (try kp.sign(msg, null)).toBytes();
    const key = kp.public_key.toUncompressedSec1();
    try dnssec.verify(.{}, .ecdsap256sha256, key[1..], &want256, &sig);
    var bad = sig;
    bad[63] ^= 1;
    try expectError(error.Auth, dnssec.verify(.{}, .ecdsap256sha256, key[1..], &want256, &bad));
    try expectError(error.Invalid, dnssec.verify(.{}, .ecdsap256sha256, key[1..], &want512, &sig));

    // The digest types, for DS records and NSEC3 owner names.
    var h1 = try dnssec.Hash.init_digest(.{}, .sha1);
    h1.update(msg);
    var want1: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(msg, &want1, .{});
    var out1: [c.CH_DNSSEC_DIGEST_MAX]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &want1, h1.final(&out1));

    // P-384: std.crypto signs over SHA-384.
    const Ecdsa384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
    const kp384 = try Ecdsa384.KeyPair.generateDeterministic([_]u8{0x33} ** Ecdsa384.KeyPair.seed_length);
    const sig384 = (try kp384.sign(msg, null)).toBytes();
    const key384 = kp384.public_key.toUncompressedSec1();
    var h384 = try dnssec.Hash.init(.{}, .ecdsap384sha384, &.{}, &.{});
    h384.update(msg);
    var out384: [c.CH_DNSSEC_DIGEST_MAX]u8 = undefined;
    try dnssec.verify(.{}, .ecdsap384sha384, key384[1..], h384.final(&out384), &sig384);

    // Ed25519: std.crypto signs, and the hash takes R and the key at init.
    const Ed25519 = std.crypto.sign.Ed25519;
    const ed = try Ed25519.KeyPair.generateDeterministic([_]u8{0x24} ** Ed25519.KeyPair.seed_length);
    const ed_sig = (try ed.sign(msg, null)).toBytes();
    const ed_key = ed.public_key.toBytes();
    var hed = try dnssec.Hash.init(.{}, .ed25519, &ed_key, &ed_sig);
    hed.update(msg);
    var outed: [c.CH_DNSSEC_DIGEST_MAX]u8 = undefined;
    const hram = hed.final(&outed);
    try dnssec.verify(.{}, .ed25519, &ed_key, hram, &ed_sig);
    var ed_bad = ed_sig;
    ed_bad[0] ^= 1;
    try expectError(error.Auth, dnssec.verify(.{}, .ed25519, &ed_key, hram, &ed_bad));
    try expectError(error.Invalid, dnssec.Hash.init(.{}, .ed25519, ed_key[0..31], &ed_sig));
}

test "JWS=on: tokens std.crypto signs verify, and base64url matches std.base64" {
    if (!@hasDecl(c, "ch_jws_verify")) return error.SkipZigTest;
    const jws = chapulin.jws;
    const url = std.base64.url_safe_no_pad;

    // The JWS Signing Input of a token: the base64url header, '.', and the base64url claims.
    const header = "{\"alg\":\"ES256\",\"typ\":\"JWT\"}";
    const claims = "{\"iss\":\"chapulin\",\"sub\":\"the Zig API\"}";
    var input_buffer: [128]u8 = undefined;
    const header_text = try jws.base64url_encode(&input_buffer, header);
    try std.testing.expectEqual(jws.base64url_len(header.len), header_text.len);
    input_buffer[header_text.len] = '.';
    const claims_text = try jws.base64url_encode(input_buffer[header_text.len + 1 ..], claims);
    const input = input_buffer[0 .. header_text.len + 1 + claims_text.len];
    var want_buffer: [128]u8 = undefined;
    try std.testing.expectEqualSlices(u8, url.Encoder.encode(&want_buffer, header), header_text);
    try std.testing.expectEqualSlices(u8, url.Encoder.encode(&want_buffer, claims), claims_text);

    // ES256: std.crypto signs over SHA-256, and the signature is R then S.
    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
    const kp = try Ecdsa.KeyPair.generateDeterministic([_]u8{0x51} ** Ecdsa.KeyPair.seed_length);
    const sig = (try kp.sign(input, null)).toBytes();
    const key = kp.public_key.toUncompressedSec1();
    try jws.verify(&.{ .cpu = .{}, .algorithm = .es256, .key = key[1..], .input = input, .signature = &sig });

    // The signature as a token carries it: base64url text, which decodes to the same bytes.
    var sig_text_buffer: [jws_sig_text_len]u8 = undefined;
    const sig_text = try jws.base64url_encode(&sig_text_buffer, &sig);
    var sig_buffer: [64]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 64), jws.base64url_decoded_len_max(sig_text.len));
    const decoded = try jws.base64url_decode(&sig_buffer, sig_text);
    try std.testing.expectEqualSlices(u8, &sig, decoded);
    try jws.verify(&.{ .cpu = .{}, .algorithm = .es256, .key = key[1..], .input = input, .signature = decoded });

    var bad = sig;
    bad[63] ^= 1;
    try expectError(error.Auth, jws.verify(&.{ .cpu = .{}, .algorithm = .es256, .key = key[1..], .input = input, .signature = &bad }));
    try expectError(error.Auth, jws.verify(&.{ .cpu = .{}, .algorithm = .es256, .key = key[1..], .input = input, .signature = sig[0..63] }));
    try expectError(error.Auth, jws.verify(&.{ .cpu = .{}, .algorithm = .es256, .key = key[1..], .input = input[1..], .signature = &sig }));
    try expectError(error.Invalid, jws.verify(&.{ .cpu = .{}, .algorithm = .es256, .key = key[2..], .input = input, .signature = &sig }));
    // A key of one algorithm is no key of another.
    try expectError(error.Invalid, jws.verify(&.{ .cpu = .{}, .algorithm = .eddsa, .key = key[1..], .input = input, .signature = &sig }));
    try expectError(error.Invalid, jws.verify(&.{ .cpu = .{}, .algorithm = .rs256, .key = key[1..], .input = input, .signature = &sig }));

    // EdDSA: std.crypto signs the input itself.
    const Ed25519 = std.crypto.sign.Ed25519;
    const ed = try Ed25519.KeyPair.generateDeterministic([_]u8{0x52} ** Ed25519.KeyPair.seed_length);
    const ed_sig = (try ed.sign(input, null)).toBytes();
    const ed_key = ed.public_key.toBytes();
    try jws.verify(&.{ .cpu = .{}, .algorithm = .eddsa, .key = &ed_key, .input = input, .signature = &ed_sig });
    var ed_bad = ed_sig;
    ed_bad[0] ^= 1;
    try expectError(error.Auth, jws.verify(&.{ .cpu = .{}, .algorithm = .eddsa, .key = &ed_key, .input = input, .signature = &ed_bad }));

    // The buffers: one byte short is refused, and text outside the alphabet is refused.
    try expectError(error.Cap, jws.base64url_encode(sig_text_buffer[0 .. jws_sig_text_len - 1], &sig));
    try expectError(error.Cap, jws.base64url_decode(sig_buffer[0..63], sig_text));
    try expectError(error.Invalid, jws.base64url_decode(&sig_buffer, "Zg=="));
    try expectError(error.Invalid, jws.base64url_decode(&sig_buffer, "+_8"));
    try expectError(error.Invalid, jws.base64url_decode(&sig_buffer, "Zh"));
}

/// The base64url text of a 64-byte signature: 21 groups of 3 bytes, and 2 characters for the last
/// byte.
const jws_sig_text_len = 86;

test "JWS=on ROLE=both: tokens jws.sign writes verify under std.crypto's keys" {
    if (!@hasDecl(c, "ch_jws_sign")) return error.SkipZigTest;
    const jws = chapulin.jws;
    const input = "eyJhbGciOiJFZERTQSJ9.c2lnbmVkIGJ5IHRoZSBaaWcgQVBJ";
    const noise = [_]u8{0x5c} ** c.CH_JWS_NOISE_LEN;
    const cpu: chapulin.Cpu = .{ .constant_time_multiply = true };
    var buffer: [c.CH_JWS_SIG_LEN_MAX]u8 = undefined;

    // EdDSA: Ed25519 is deterministic, so the signature is std.crypto's own bytes.
    const Ed25519 = std.crypto.sign.Ed25519;
    const seed = [_]u8{0x61} ** Ed25519.KeyPair.seed_length;
    const ed = try Ed25519.KeyPair.generateDeterministic(seed);
    const ed_sig = try jws.sign(&buffer, &.{ .cpu = cpu, .key = .{ .eddsa = &seed }, .noise = &noise, .input = input });
    try std.testing.expectEqualSlices(u8, &(try ed.sign(input, null)).toBytes(), ed_sig);
    const ed_key = ed.public_key.toBytes();
    try jws.verify(&.{ .cpu = .{}, .algorithm = .eddsa, .key = &ed_key, .input = input, .signature = ed_sig });

    // ES256: the noise makes it another signature each time, and each one verifies under the key
    // std.crypto computes from the same scalar.
    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
    const kp = try Ecdsa.KeyPair.generateDeterministic([_]u8{0x62} ** Ecdsa.KeyPair.seed_length);
    const scalar = kp.secret_key.toBytes();
    const es_sig = try jws.sign(&buffer, &.{ .cpu = cpu, .key = .{ .es256 = &scalar }, .noise = &noise, .input = input });
    try std.testing.expectEqual(@as(usize, 64), es_sig.len);
    const point = kp.public_key.toUncompressedSec1();
    try jws.verify(&.{ .cpu = .{}, .algorithm = .es256, .key = point[1..], .input = input, .signature = es_sig });

    // The refusals: EdDSA without the multiply bit, and a buffer one byte short.
    try expectError(error.Invalid, jws.sign(&buffer, &.{ .cpu = .{}, .key = .{ .eddsa = &seed }, .noise = &noise, .input = input }));
    try expectError(error.Cap, jws.sign(buffer[0..63], &.{ .cpu = cpu, .key = .{ .es256 = &scalar }, .noise = &noise, .input = input }));
}

test "SCRAM=on: the parts match std.crypto under the portable and the host's Cpu, and a SCRAM-SHA-256 proof checks" {
    if (!@hasDecl(c, "ch_pbkdf2_hmac_sha256")) return error.SkipZigTest;
    const scram = chapulin.scram;
    for ([_]chapulin.Cpu{ .{}, hashCpu() }) |cpu| try expectScram(cpu);

    // A bit of the other architecture is one the object does not define.
    const other: chapulin.Cpu = if (@import("builtin").cpu.arch == .x86_64) .{ .constant_time_sha512 = true } else .{ .avx2 = true };
    var salted: [32]u8 = undefined;
    try expectError(error.Invalid, scram.pbkdf2_hmac_sha256(other, &salted, &.{ .password = "pencil", .salt = "a salt", .iteration_count = 1 }));
    const bare = [_]u8{ 0x30, 0x11, 0x30, 0x00, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03, 0x03, 0x01, 0x00 };
    var binding_buffer: [scram.tls_server_end_point_len_max]u8 = undefined;
    try expectError(error.Invalid, scram.tls_server_end_point(other, &binding_buffer, &bare));
}

/// The parts of SCRAM-SHA-256 under cpu. SCRAM's H() and HMAC() are chapulin.hash's sha256 and
/// hmac, which an object built with SCRAM=on holds too.
fn expectScram(cpu: chapulin.Cpu) !void {
    const scram = chapulin.scram;
    const hash = chapulin.hash;
    const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
    const message = "chapulin scram through the Zig API";

    // Hi() of RFC 5802: std.crypto's PBKDF2 over the same HMAC.
    var salted: [32]u8 = undefined;
    var salted_want: [32]u8 = undefined;
    try scram.pbkdf2_hmac_sha256(cpu, &salted, &.{ .password = "pencil", .salt = "a salt", .iteration_count = 4096 });
    try std.crypto.pwhash.pbkdf2(&salted_want, "pencil", "a salt", 4096, Hmac);
    try std.testing.expectEqualSlices(u8, &salted_want, &salted);
    try expectError(error.Invalid, scram.pbkdf2_hmac_sha256(cpu, &salted, &.{ .password = "pencil", .salt = "a salt", .iteration_count = 0 }));
    try expectError(error.Invalid, scram.pbkdf2_hmac_sha256(cpu, salted[0..0], &.{ .password = "pencil", .salt = "a salt", .iteration_count = 1 }));

    // A SCRAM server's check of a proof (RFC 5802 section 3): the ClientKey the proof gives hashes
    // to the StoredKey, and a proof with one bit changed does not.
    var client_key: [32]u8 = undefined;
    var stored_key: [32]u8 = undefined;
    var signature: [32]u8 = undefined;
    try hash.hmac(cpu, &client_key, &.{ .algorithm = .sha256, .key = &salted, .message = "Client Key" });
    try hash.sha256(cpu, &stored_key, &client_key);
    try hash.hmac(cpu, &signature, &.{ .algorithm = .sha256, .key = &stored_key, .message = message });
    var proof: [32]u8 = undefined;
    for (&proof, client_key, signature) |*p, k, s| p.* = k ^ s;
    var proof_text_buffer: [44]u8 = undefined;
    const proof_text = try scram.base64_encode(&proof_text_buffer, &proof);
    try std.testing.expectEqual(scram.base64_len(proof.len), proof_text.len);
    var std_text_buffer: [44]u8 = undefined;
    try std.testing.expectEqualSlices(u8, std.base64.standard.Encoder.encode(&std_text_buffer, &proof), proof_text);
    var received_buffer: [33]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 33), scram.base64_decoded_len_max(proof_text.len));
    const received = try scram.base64_decode(&received_buffer, proof_text);
    var recovered: [32]u8 = undefined;
    for (&recovered, received, signature) |*r, p, s| r.* = p ^ s;
    var recovered_hash: [32]u8 = undefined;
    try hash.sha256(cpu, &recovered_hash, &recovered);
    try std.testing.expect(scram.timing_safe_eql(&recovered_hash, &stored_key));
    recovered[5] ^= 1;
    try hash.sha256(cpu, &recovered_hash, &recovered);
    try std.testing.expect(!scram.timing_safe_eql(&recovered_hash, &stored_key));
    try std.testing.expect(!scram.timing_safe_eql(recovered_hash[0..31], &stored_key));
    try std.testing.expect(scram.timing_safe_eql("", ""));

    // The buffers and the text the decoder refuses.
    try expectError(error.Cap, scram.base64_encode(proof_text_buffer[0..43], &proof));
    try expectError(error.Cap, scram.base64_decode(received_buffer[0..31], proof_text));
    try expectError(error.Invalid, scram.base64_decode(&received_buffer, "Zg"));
    try expectError(error.Invalid, scram.base64_decode(&received_buffer, "Zh=="));
    try expectError(error.Invalid, scram.base64_decode(&received_buffer, "-_8="));

    // tls-server-end-point: the least bytes the call reads as a certificate, an empty
    // TBSCertificate, ecdsa-with-SHA384 and an empty signature. The value is their SHA-384.
    const bare = [_]u8{ 0x30, 0x11, 0x30, 0x00, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03, 0x03, 0x01, 0x00 };
    var binding_buffer: [scram.tls_server_end_point_len_max]u8 = undefined;
    const binding = try scram.tls_server_end_point(cpu, &binding_buffer, &bare);
    var binding_want: [48]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash(&bare, &binding_want, .{});
    try std.testing.expectEqualSlices(u8, &binding_want, binding);
    try expectError(error.Invalid, scram.tls_server_end_point(cpu, &binding_buffer, bare[0..18]));
}

/// What the CPU that builds this test has of the hash instructions and kernels, as a Cpu value: the
/// target's features, which name the CPU under -Dtarget=native. The test states their timing, as
/// fixture.zig's cpuAnswer does for AES. A baseline target names none, and the value then runs the
/// portable code, as Cpu{} does.
fn hashCpu() chapulin.Cpu {
    const builtin = @import("builtin");
    const features = builtin.cpu.features;
    if (builtin.cpu.arch == .x86_64) {
        const x86 = std.Target.x86;
        return .{
            .constant_time_sha256 = x86.featureSetHas(features, .sha),
            .avx2 = x86.featureSetHas(features, .avx2),
            .bmi1 = x86.featureSetHas(features, .bmi),
            .bmi2_adx = x86.featureSetHas(features, .bmi2) and x86.featureSetHas(features, .adx),
        };
    }
    const arm = std.Target.aarch64;
    return .{
        .constant_time_sha256 = arm.featureSetHas(features, .sha2),
        .constant_time_sha512 = arm.featureSetHas(features, .sha3),
        .constant_time_sha3 = arm.featureSetHas(features, .sha3),
    };
}

/// A SHA-2 stream of chapulin.hash against std.crypto's hash: one-shot, then the stream over
/// uneven splits.
fn expectSha2(comptime Ours: type, comptime Theirs: type, oneshot: anytype, cpu: chapulin.Cpu, message: []const u8) !void {
    var want: [Ours.digest_len]u8 = undefined;
    Theirs.hash(message, &want, .{});
    var got: [Ours.digest_len]u8 = undefined;
    try oneshot(cpu, &got, message);
    try std.testing.expectEqualSlices(u8, &want, &got);
    for ([_]usize{ 0, 1, 63, 64, 65, 127, 128, 129, message.len }) |split| {
        var stream = try Ours.init(cpu);
        stream.update(message[0..split]);
        stream.update(message[split..]);
        stream.final(&got);
        try std.testing.expectEqualSlices(u8, &want, &got);
    }
}

/// The three HMACs and HKDFs of chapulin.hash against std.crypto's, under one Cpu.
fn expectMacs(cpu: chapulin.Cpu, message: []const u8) !void {
    const hash = chapulin.hash;
    const key = "a key of the Zig API's hash test, longer than none of the blocks";
    var tag: [64]u8 = undefined;
    var want: [64]u8 = undefined;
    try hash.hmac(cpu, tag[0..32], &.{ .algorithm = .sha256, .key = key, .message = message });
    std.crypto.auth.hmac.sha2.HmacSha256.create(want[0..32], message, key);
    try std.testing.expectEqualSlices(u8, want[0..32], tag[0..32]);
    try hash.hmac(cpu, tag[0..48], &.{ .algorithm = .sha384, .key = key, .message = message });
    std.crypto.auth.hmac.sha2.HmacSha384.create(want[0..48], message, key);
    try std.testing.expectEqualSlices(u8, want[0..48], tag[0..48]);
    try hash.hmac(cpu, &tag, &.{ .algorithm = .sha512, .key = message, .message = key });
    std.crypto.auth.hmac.sha2.HmacSha512.create(&want, key, message);
    try std.testing.expectEqualSlices(u8, &want, &tag);
    try expectError(error.Invalid, hash.hmac(cpu, tag[0..48], &.{ .algorithm = .sha512, .key = key, .message = message }));

    const Hkdf = std.crypto.kdf.hkdf;
    var prk: [64]u8 = undefined;
    try hash.hkdf_extract(cpu, prk[0..32], &.{ .algorithm = .sha256, .salt = "salt", .ikm = message });
    try std.testing.expectEqualSlices(u8, &Hkdf.HkdfSha256.extract("salt", message), prk[0..32]);
    var okm: [300]u8 = undefined;
    var okm_want: [300]u8 = undefined;
    try hash.hkdf_expand(cpu, &okm, &.{ .algorithm = .sha256, .prk = prk[0..32], .info = "info" });
    Hkdf.HkdfSha256.expand(&okm_want, "info", prk[0..32].*);
    try std.testing.expectEqualSlices(u8, &okm_want, &okm);
    try hash.hkdf_extract(cpu, &prk, &.{ .algorithm = .sha512, .salt = "", .ikm = message });
    try std.testing.expectEqualSlices(u8, &Hkdf.HkdfSha512.extract("", message), &prk);
    try hash.hkdf_expand(cpu, &okm, &.{ .algorithm = .sha512, .prk = &prk, .info = message[0..80] });
    Hkdf.HkdfSha512.expand(&okm_want, message[0..80], prk);
    try std.testing.expectEqualSlices(u8, &okm_want, &okm);
    const Hkdf384 = Hkdf.Hkdf(std.crypto.auth.hmac.sha2.HmacSha384);
    try hash.hkdf_extract(cpu, prk[0..48], &.{ .algorithm = .sha384, .salt = key, .ikm = message });
    try std.testing.expectEqualSlices(u8, &Hkdf384.extract(key, message), prk[0..48]);
    try hash.hkdf_expand(cpu, okm[0..48], &.{ .algorithm = .sha384, .prk = prk[0..48], .info = "" });
    Hkdf384.expand(okm_want[0..48], "", prk[0..48].*);
    try std.testing.expectEqualSlices(u8, okm_want[0..48], okm[0..48]);
    try expectError(error.Invalid, hash.hkdf_expand(cpu, okm[0..0], &.{ .algorithm = .sha256, .prk = prk[0..32], .info = "" }));
    try expectError(error.Invalid, hash.hkdf_expand(cpu, &okm, &.{ .algorithm = .sha256, .prk = prk[0..31], .info = "" }));
    try std.testing.expectEqual(@as(usize, 255 * 48), hash.Algorithm.sha384.hkdf_expand_len_max());
}

/// SHA-3 and SHAKE of chapulin.hash against std.crypto's, under one Cpu.
fn expectSha3(cpu: chapulin.Cpu, message: []const u8) !void {
    const hash = chapulin.hash;
    const sha3 = std.crypto.hash.sha3;
    var digest: [64]u8 = undefined;
    var want: [64]u8 = undefined;
    try hash.sha3_256(cpu, digest[0..32], message);
    sha3.Sha3_256.hash(message, want[0..32], .{});
    try std.testing.expectEqualSlices(u8, want[0..32], digest[0..32]);
    try hash.sha3_512(cpu, &digest, message);
    sha3.Sha3_512.hash(message, &want, .{});
    try std.testing.expectEqualSlices(u8, &want, &digest);

    var out: [400]u8 = undefined;
    var out_want: [400]u8 = undefined;
    try hash.shake128(cpu, &out, message);
    sha3.Shake128.hash(message, &out_want, .{});
    try std.testing.expectEqualSlices(u8, &out_want, &out);
    var stream = try hash.Shake256.init(cpu);
    stream.absorb(message[0..7]);
    stream.absorb(message[7..]);
    stream.squeeze(out[0..1]);
    stream.squeeze(out[1..200]);
    stream.squeeze(out[200..]);
    stream.wipe();
    sha3.Shake256.hash(message, &out_want, .{});
    try std.testing.expectEqualSlices(u8, &out_want, &out);
}

test "HASH=on: each call matches std.crypto under the portable and the host's Cpu, and refuses what hash.h refuses" {
    if (!@hasDecl(c, "ch_hkdf_expand")) return error.SkipZigTest;
    const hash = chapulin.hash;
    var message: [300]u8 = undefined;
    for (&message, 0..) |*byte, i| byte.* = @truncate(i *% 7 +% 3);
    const sha2 = std.crypto.hash.sha2;
    for ([_]chapulin.Cpu{ .{}, hashCpu() }) |cpu| {
        try expectSha2(hash.Sha256, sha2.Sha256, hash.sha256, cpu, &message);
        try expectSha2(hash.Sha384, sha2.Sha384, hash.sha384, cpu, &message);
        try expectSha2(hash.Sha512, sha2.Sha512, hash.sha512, cpu, &message);
        try expectSha2(hash.Sha512_256, sha2.Sha512_256, hash.sha512_256, cpu, &message);
        try expectMacs(cpu, &message);
        try expectSha3(cpu, &message);
    }
    // A bit of the other architecture is one the object does not define.
    const other: chapulin.Cpu = if (@import("builtin").cpu.arch == .x86_64) .{ .constant_time_sha512 = true } else .{ .avx2 = true };
    try expectError(error.Invalid, hash.Sha256.init(other));
    var digest: [32]u8 = undefined;
    try expectError(error.Invalid, hash.sha256(other, &digest, "x"));
    try expectError(error.Invalid, hash.Shake128.init(other));
    try expectError(error.Invalid, hash.hmac(other, &digest, &.{ .algorithm = .sha256, .key = "", .message = "" }));
}

test "CERTIFICATE_REQUEST=on: a new key's file reads back, and its request holds a signature of it" {
    if (!@hasDecl(c, "ch_certificate_request_write")) return error.SkipZigTest;
    const certificate_request = chapulin.certificate_request;
    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
    const random = [_]u8{0x4b} ** certificate_request.key_random_len;
    const noise = [_]u8{0x6e} ** certificate_request.noise_len;
    const names = [_][]const u8{ "example.com", "*.example.com" };
    for ([_]chapulin.Cpu{ .{}, .{ .constant_time_multiply = true } }) |cpu| {
        var key: chapulin.EcdsaP256Key = .{};
        defer key.wipe();
        try certificate_request.generate_key(cpu, &random, &key);
        const reference = try Ecdsa.KeyPair.fromSecretKey(try .fromBytes(key.private_key));
        try std.testing.expectEqualSlices(u8, reference.public_key.toUncompressedSec1()[1..], &key.public_key);
        var pem: [certificate_request.key_pem_len]u8 = undefined;
        try certificate_request.key_to_pem(cpu, &key.private_key, &pem);
        var read: chapulin.EcdsaP256Key = .{};
        defer read.wipe();
        try read.init_from_pem(cpu, &pem, null);
        try std.testing.expectEqualSlices(u8, &key.private_key, &read.private_key);

        var der: [256 + 24 + 8]u8 = undefined;
        try expectEqual(der.len, certificate_request.request_len_max(24, 2));
        const request = try certificate_request.write(cpu, &der, &.{ .private_key = &key.private_key, .noise = &noise, .names = &names });
        // SEQUENCE { info, the algorithm of 12 bytes, BIT STRING { 0, signature } }, whose lengths
        // take one byte after 0x81 for the first two.
        const info = request[3..][0 .. 3 + @as(usize, request[5])];
        const signature = request[3 + info.len + 12 + 3 ..];
        try (try Ecdsa.Signature.fromDer(signature)).verify(info, reference.public_key);
        for (names) |name| try expect(std.mem.indexOf(u8, info, name) != null);

        try expectError(error.Cap, certificate_request.write(cpu, der[0..100], &.{ .private_key = &key.private_key, .noise = &noise, .names = &names }));
        try expectError(error.Invalid, certificate_request.write(cpu, &der, &.{ .private_key = &key.private_key, .noise = &noise, .names = &.{"localhost"} }));
        const many = [_][]const u8{"a.example"} ** (certificate_request.names_max + 1);
        try expectError(error.Invalid, certificate_request.write(cpu, &der, &.{ .private_key = &key.private_key, .noise = &noise, .names = &many }));
        try expectError(error.Invalid, certificate_request.generate_key(cpu, &([_]u8{0} ** certificate_request.key_random_len), &read));
        try expect(std.mem.allEqual(u8, &read.private_key, 0));
    }
}

test "XCHACHA20=on: both AEADs match std.crypto, and a changed byte is refused" {
    if (!@hasDecl(c, "ch_xchacha20_poly1305_seal")) return error.SkipZigTest;
    const cpus = [_]chapulin.Cpu{ .{}, .{ .constant_time_multiply = true } };
    try expect_stored_aead(chapulin.xchacha20, std.crypto.aead.chacha_poly.XChaCha20Poly1305, &cpus);
    try expect_stored_aead(chapulin.chacha20_poly1305, std.crypto.aead.chacha_poly.ChaCha20Poly1305, &cpus);
}

test "AES256_GCM=on: seal and open match std.crypto's AES and GHASH, and a changed byte is refused" {
    if (!@hasDecl(c, "ch_aes256_gcm_seal")) return error.SkipZigTest;
    try expect_stored_aead(chapulin.aes256_gcm, Aes256Gcm32, &.{.{ .constant_time_aes = true }});
    // The object has no AES for a secret key but the instructions.
    var tag: [chapulin.aes256_gcm.tag_len]u8 = undefined;
    const key: [chapulin.aes256_gcm.key_len]u8 = @splat(1);
    const nonce: [chapulin.aes256_gcm.nonce_len]u8 = @splat(2);
    try expectError(error.Invalid, chapulin.aes256_gcm.seal(.{}, &.{}, &tag, &.{ .key = &key, .nonce = &nonce, .plaintext = "" }));
}

/// GCM of SP 800-38D under a nonce of 32 bytes, over std.crypto's AES and GHASH: std.crypto's own GCM
/// takes 12 bytes alone.
const Aes256Gcm32 = struct {
    const tag_length = 16;

    fn hash(hash_key: *const [16]u8, aad: []const u8, text: []const u8) [16]u8 {
        var state: std.crypto.onetimeauth.Ghash = .init(hash_key);
        state.update(aad);
        state.pad();
        state.update(text);
        state.pad();
        var lengths: [16]u8 = undefined;
        std.mem.writeInt(u64, lengths[0..8], aad.len * 8, .big);
        std.mem.writeInt(u64, lengths[8..], text.len * 8, .big);
        state.update(&lengths);
        var digest: [16]u8 = undefined;
        state.final(&digest);
        return digest;
    }

    fn encrypt(ciphertext: []u8, tag: *[tag_length]u8, message: []const u8, aad: []const u8, nonce: [32]u8, key: [32]u8) void {
        const aes = std.crypto.core.aes.Aes256.initEnc(key);
        var hash_key: [16]u8 = undefined;
        aes.encrypt(&hash_key, &@splat(0));
        const first = hash(&hash_key, "", &nonce);
        var counter = first;
        for (ciphertext, message, 0..) |*out, in, i| {
            var stream: [16]u8 = undefined;
            const count = std.mem.readInt(u32, first[12..], .big) +% @as(u32, @intCast(i / 16 + 1));
            std.mem.writeInt(u32, counter[12..], count, .big);
            aes.encrypt(&stream, &counter);
            out.* = in ^ stream[i % 16];
        }
        aes.encrypt(tag, &first);
        for (tag, hash(&hash_key, aad, ciphertext)) |*byte, digest| byte.* ^= digest;
    }
};

test "XWING=on: the keys, the ciphertext and the secret match std.crypto, and a key of low order is refused" {
    if (!@hasDecl(c, "ch_xwing_encapsulate")) return error.SkipZigTest;
    const xwing = chapulin.xwing;
    const Reference = std.crypto.kem.hybrid.MlKem768X25519;
    const expectBytes = std.testing.expectEqualSlices;
    const decapsulation_key: [xwing.decapsulation_key_len]u8 = @splat(0x5a);
    var random: [xwing.random_len]u8 = undefined;
    for (&random, 0..) |*byte, i| byte.* = @truncate(i *% 11 +% 7);
    const reference = try Reference.KeyPair.generateDeterministic(decapsulation_key);
    const expected = try reference.public_key.encapsDeterministic(&random);
    for ([_]chapulin.Cpu{ .{}, .{ .constant_time_multiply = true } }) |cpu| {
        var public: [xwing.encapsulation_key_len]u8 = undefined;
        try xwing.encapsulation_key(cpu, &public, &decapsulation_key);
        try expectBytes(u8, &reference.public_key.toBytes(), &public);
        var ciphertext: [xwing.ciphertext_len]u8 = undefined;
        var secret: [xwing.shared_secret_len]u8 = undefined;
        try xwing.encapsulate(cpu, &ciphertext, &secret, &public, &random);
        try expectBytes(u8, &expected.ciphertext, &ciphertext);
        try expectBytes(u8, &expected.shared_secret, &secret);
        @memset(&secret, 0);
        try xwing.decapsulate(cpu, &secret, &ciphertext, &decapsulation_key);
        try expectBytes(u8, &expected.shared_secret, &secret);
        ciphertext[0] ^= 1;
        try xwing.decapsulate(cpu, &secret, &ciphertext, &decapsulation_key);
        try std.testing.expect(!std.mem.eql(u8, &expected.shared_secret, &secret));
        @memset(ciphertext[xwing.ciphertext_len - 32 ..], 0);
        try expectError(error.Invalid, xwing.decapsulate(cpu, &secret, &ciphertext, &decapsulation_key));
        try std.testing.expect(std.mem.allEqual(u8, &secret, 0));
        @memset(public[xwing.encapsulation_key_len - 32 ..], 0);
        try expectError(error.Invalid, xwing.encapsulate(cpu, &ciphertext, &secret, &public, &random));
    }
}

fn expect_stored_aead(comptime aead: type, comptime Reference: type, cpus: []const chapulin.Cpu) !void {
    const key = [_]u8{0x4b} ** aead.key_len;
    const nonce = [_]u8{0x6e} ** aead.nonce_len;
    const aad = "a name";
    var message: [2100]u8 = undefined;
    for (&message, 0..) |*byte, i| byte.* = @truncate(i *% 5 +% 1);
    for (cpus) |cpu| {
        for ([_]usize{ 0, 1, 64, 2100 }) |n| {
            var sealed: [message.len]u8 = undefined;
            var tag: [aead.tag_len]u8 = undefined;
            try aead.seal(cpu, sealed[0..n], &tag, &.{ .key = &key, .nonce = &nonce, .aad = aad, .plaintext = message[0..n] });
            var expected: [message.len]u8 = undefined;
            var expected_tag: [Reference.tag_length]u8 = undefined;
            Reference.encrypt(expected[0..n], &expected_tag, message[0..n], aad, nonce, key);
            try std.testing.expectEqualSlices(u8, expected[0..n], sealed[0..n]);
            try std.testing.expectEqualSlices(u8, &expected_tag, &tag);
            var opened: [message.len]u8 = undefined;
            try aead.open(cpu, opened[0..n], &.{ .key = &key, .nonce = &nonce, .aad = aad, .ciphertext = sealed[0..n], .tag = &tag });
            try std.testing.expectEqualSlices(u8, message[0..n], opened[0..n]);
            tag[0] ^= 1;
            try expectError(error.Auth, aead.open(cpu, opened[0..n], &.{ .key = &key, .nonce = &nonce, .aad = aad, .ciphertext = sealed[0..n], .tag = &tag }));
            try std.testing.expect(std.mem.allEqual(u8, opened[0..n], 0));
        }
    }
    // A bit of the other architecture is one the object does not define.
    var other = cpus[0];
    if (@import("builtin").cpu.arch == .x86_64) other.constant_time_sha512 = true else other.avx2 = true;
    var tag: [aead.tag_len]u8 = undefined;
    try expectError(error.Invalid, aead.seal(other, &.{}, &tag, &.{ .key = &key, .nonce = &nonce, .plaintext = "" }));
    // The C calls take one length, so a slice of another length is refused before them.
    var short: [3]u8 = undefined;
    try expectError(error.Invalid, aead.seal(cpus[0], &short, &tag, &.{ .key = &key, .nonce = &nonce, .plaintext = "four" }));
    try expectError(error.Invalid, aead.open(cpus[0], &short, &.{ .key = &key, .nonce = &nonce, .ciphertext = "four", .tag = &tag }));
}

test "X509_FIELDS=on: a certificate's fields, its subject, its extension and its name are read, and broken bytes are refused" {
    if (!@hasDecl(c, "ch_x509_fields_read")) return error.SkipZigTest;
    const x509 = chapulin.x509;
    const expectBytes = std.testing.expectEqualSlices;
    // A version 3 certificate with a subject of one attribute, CN=a, and one extension, a
    // subjectAltName of the dNSName a. Its Names, its key and its signature are empty.
    const algorithm = [_]u8{ 0x30, 0x03, 0x06, 0x01, 0x2a };
    const validity = [_]u8{ 0x30, 0x1e, 0x17, 0x0d } ++ "260101000000Z".* ++ [_]u8{ 0x17, 0x0d } ++ "270101000000Z".*;
    const subject = [_]u8{ 0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, 'a' };
    const extensions = [_]u8{ 0xa3, 0x10, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x05, 0x30, 0x03, 0x82, 0x01, 'a' };
    const tbs_content = [_]u8{ 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x07 } ++ algorithm ++ [_]u8{ 0x30, 0x00 } ++ validity ++ subject ++ [_]u8{ 0x30, 0x00 } ++ extensions;
    const tbs = [_]u8{ 0x30, tbs_content.len } ++ tbs_content;
    const body = tbs ++ algorithm ++ [_]u8{ 0x03, 0x01, 0x00 };
    const der = [_]u8{ 0x30, body.len } ++ body;

    const fields = try x509.Fields.read(&der);
    try expectEqual(@as(u8, 3), fields.version);
    try expectBytes(u8, &.{0x07}, fields.serial);
    var buffer: [4]u8 = undefined;
    const serial = try x509.Integer.read(fields.serial, &buffer);
    try expect(!serial.negative);
    try expectBytes(u8, &.{0x07}, serial.abs);
    // 255 behind its byte of 0, and -129, whose negation has a leading byte of 0.
    try expectBytes(u8, &.{0xff}, (try x509.Integer.read(&.{ 0x00, 0xff }, &buffer)).abs);
    const below_zero = try x509.Integer.read(&.{ 0xff, 0x7f }, &buffer);
    try expect(below_zero.negative);
    try expectBytes(u8, &.{0x81}, below_zero.abs);
    try expectError(error.Proto, x509.Integer.read(&.{ 0x00, 0x7f }, &buffer));
    try expectError(error.Cap, x509.Integer.read(&.{ 0x01, 0x00 }, buffer[0..1]));
    try expectBytes(u8, &tbs, fields.tbs);
    try expectBytes(u8, &subject, fields.subject);
    try expectBytes(u8, "260101000000Z", fields.not_before);
    try expectBytes(u8, "270101000000Z", fields.not_after);
    // A date's six fields; February 29 of a leap year as a GeneralizedTime before 2050, which a
    // CA must not write and which the reader takes; and a day past its month.
    const not_after = try x509.Time.read(fields.not_after);
    try expectEqual(@as(u16, 2027), not_after.year);
    try expectEqual(@as(u8, 1), not_after.month);
    try expectEqual(@as(u8, 1), not_after.day);
    const generalized = try x509.Time.read("20280229123456Z");
    try expectEqual(@as(u16, 2028), generalized.year);
    try expectEqual(@as(u8, 2), generalized.month);
    try expectEqual(@as(u8, 29), generalized.day);
    try expectEqual(@as(u8, 56), generalized.second);
    try expectError(error.Proto, x509.Time.read("260230000000Z"));
    try expectBytes(u8, &.{0x2a}, fields.signature_algorithm);
    // The algorithm's arcs, 1.2; the attribute type's, 2.5.4.3; a buffer one arc short; and a
    // subidentifier cut at the content's end.
    var arcs: [4]u64 = undefined;
    try expectBytes(u64, &.{ 1, 2 }, try x509.Arcs.read(fields.signature_algorithm, &arcs));
    try expectBytes(u64, &.{ 2, 5, 4, 3 }, try x509.Arcs.read(&.{ 0x55, 0x04, 0x03 }, &arcs));
    try expectError(error.Cap, x509.Arcs.read(&.{ 0x55, 0x04, 0x03 }, arcs[0..3]));
    try expectError(error.Proto, x509.Arcs.read(&.{ 0x55, 0x84 }, &arcs));
    try expectEqual(@as(usize, 2), fields.issuer.len + fields.signature.len + fields.signature_parameters.len);

    var name = try x509.Name.open(fields.subject);
    var attributes = (try name.next()).?;
    const attribute = (try attributes.next()).?;
    try expectBytes(u8, &.{ 0x55, 0x04, 0x03 }, attribute.type);
    try expectEqual(@as(u8, 0x0c), attribute.value_tag);
    try expectBytes(u8, "a", attribute.value);
    var characters = x509.Characters.init(attribute.value_tag, attribute.value);
    try expectEqual(@as(?u21, 'a'), try characters.next());
    try expect((try characters.next()) == null);
    // U+00F1 in two bytes, the same character in a BMPString, and UTF-8 in a form too long.
    var two_bytes = x509.Characters.init(0x0c, &.{ 0xc3, 0xb1 });
    try expectEqual(@as(?u21, 0xf1), try two_bytes.next());
    var bmp = x509.Characters.init(0x1e, &.{ 0x00, 0xf1 });
    try expectEqual(@as(?u21, 0xf1), try bmp.next());
    var too_long = x509.Characters.init(0x0c, &.{ 0xc0, 0x80 });
    try expectError(error.Proto, too_long.next());
    try expect((try attributes.next()) == null);
    try expect((try name.next()) == null);

    var list = fields.extensions;
    const extension = (try list.next()).?;
    try expectBytes(u8, &.{ 0x55, 0x1d, 0x11 }, extension.id);
    try expect(!extension.critical);
    try extension.check();
    try expect((try list.next()) == null);
    var names = try x509.GeneralNames.open(extension.value);
    const dns = (try names.next()).?;
    try expectEqual(x509.GeneralNameTag.dns, dns.tag);
    try expectBytes(u8, "a", dns.value);
    try expect((try names.next()) == null);

    // A certificate cut by one byte, a Name that is no SEQUENCE, and a list whose first bytes
    // are no item.
    try expectError(error.Proto, x509.Fields.read(der[0 .. der.len - 1]));
    try expectError(error.Proto, x509.Name.open(subject[2..]));
    var no_set = try x509.Name.open(&[_]u8{ 0x30, 0x02, 0x30, 0x00 });
    try expectError(error.Proto, no_set.next());
    var no_name = try x509.GeneralNames.open(&[_]u8{ 0x30, 0x02, 0x0c, 0x00 });
    try expectError(error.Proto, no_name.next());

    // basicConstraints with cA and a pathLenConstraint of 3, digitalSignature and decipherOnly,
    // and an extendedKeyUsage of two identifiers, then one value of each that is refused.
    const constraints = try x509.BasicConstraints.read(&.{ 0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x03 });
    try expect(constraints.ca);
    try expectBytes(u8, &.{0x03}, constraints.path_len.?);
    try expect((try x509.BasicConstraints.read(&.{ 0x30, 0x00 })).path_len == null);
    try expectError(error.Proto, x509.BasicConstraints.read(&.{ 0x30, 0x03, 0x01, 0x01, 0x00 }));
    try expectEqual(@as(u16, c.CH_X509_KEY_USAGE_DIGITAL_SIGNATURE | c.CH_X509_KEY_USAGE_DECIPHER_ONLY), try x509.KeyUsage.read(&.{ 0x03, 0x03, 0x07, 0x80, 0x80 }));
    try expectError(error.Proto, x509.KeyUsage.read(&.{ 0x03, 0x02, 0x00, 0x80 }));
    var purposes = try x509.Objects.open(&.{ 0x30, 0x06, 0x06, 0x01, 0x2a, 0x06, 0x01, 0x2b });
    try expectBytes(u8, &.{0x2a}, (try purposes.next()).?);
    try expectBytes(u8, &.{0x2b}, (try purposes.next()).?);
    try expect((try purposes.next()) == null);
    var no_purpose = try x509.Objects.open(&.{ 0x30, 0x02, 0x06, 0x00 });
    try expectError(error.Proto, no_purpose.next());

    // The extension check: a keyUsage that sets a bit, one that sets none, an empty
    // extendedKeyUsage, and an extnID that the call does not know.
    const key_usage_id = [_]u8{ 0x55, 0x1d, 0x0f };
    try (x509.Extension{ .id = &key_usage_id, .critical = true, .value = &.{ 0x03, 0x02, 0x07, 0x80 } }).check();
    try expectError(error.Proto, (x509.Extension{ .id = &key_usage_id, .critical = true, .value = &.{ 0x03, 0x01, 0x00 } }).check());
    try expectError(error.Proto, (x509.Extension{ .id = &.{ 0x55, 0x1d, 0x25 }, .critical = false, .value = &.{ 0x30, 0x00 } }).check());
    try (x509.Extension{ .id = &.{ 0x55, 0x1d, 0x63 }, .critical = false, .value = &.{0xff} }).check();
}

test "X509_FIELDS=on: a key's parts and the two key identifiers are read, and broken bytes are refused" {
    if (!@hasDecl(c, "ch_x509_fields_read")) return error.SkipZigTest;
    const x509 = chapulin.x509;
    const expectBytes = std.testing.expectEqualSlices;
    // A SubjectPublicKeyInfo of the identifier 1.2 with NULL parameters and a key of two bytes,
    // then one whose BIT STRING has an unused bit.
    const key = try x509.PublicKey.read(&.{ 0x30, 0x0c, 0x30, 0x05, 0x06, 0x01, 0x2a, 0x05, 0x00, 0x03, 0x03, 0x00, 0xab, 0xcd });
    try expectBytes(u8, &.{0x2a}, key.algorithm);
    try expectBytes(u8, &.{ 0x05, 0x00 }, key.parameters);
    try expectBytes(u8, &.{ 0xab, 0xcd }, key.key);
    try expectError(error.Proto, x509.PublicKey.read(&.{ 0x30, 0x08, 0x30, 0x03, 0x06, 0x01, 0x2a, 0x03, 0x01, 0x01 }));
    // The key check: 1.2 is no algorithm the call names, an Ed25519 key of 32 bytes passes, and
    // one of 31 does not.
    try expectError(error.Proto, key.check());
    const ed25519_id = [_]u8{ 0x2b, 0x65, 0x70 };
    const ed25519_key = [_]u8{0x5c} ** 32;
    try (x509.PublicKey{ .algorithm = &ed25519_id, .parameters = &.{}, .key = &ed25519_key }).check();
    try expectError(error.Proto, (x509.PublicKey{ .algorithm = &ed25519_id, .parameters = &.{}, .key = ed25519_key[1..] }).check());
    // The RSA reader: SEQUENCE { INTEGER 0x00c5, INTEGER 0x010001 } gives each INTEGER's content,
    // and the Ed25519 key gives none.
    const rsa_id = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };
    const rsa_key = [_]u8{ 0x30, 0x09, 0x02, 0x02, 0x00, 0xc5, 0x02, 0x03, 0x01, 0x00, 0x01 };
    const rsa = try (x509.PublicKey{ .algorithm = &rsa_id, .parameters = &.{ 0x05, 0x00 }, .key = &rsa_key }).rsa();
    try expectBytes(u8, &.{ 0x00, 0xc5 }, rsa.modulus);
    try expectBytes(u8, &.{ 0x01, 0x00, 0x01 }, rsa.exponent);
    try expectError(error.Proto, (x509.PublicKey{ .algorithm = &ed25519_id, .parameters = &.{}, .key = &ed25519_key }).rsa());

    try expectBytes(u8, &.{ 0x01, 0x02 }, try x509.SubjectKeyIdentifier.read(&.{ 0x04, 0x02, 0x01, 0x02 }));
    try expectEqual(@as(usize, 0), (try x509.SubjectKeyIdentifier.read(&.{ 0x04, 0x00 })).len);
    try expectError(error.Proto, x509.SubjectKeyIdentifier.read(&.{ 0x04, 0x01, 0x01, 0x00 }));

    // keyIdentifier 0x01, authorityCertIssuer of the dNSName a, and authorityCertSerialNumber 7.
    const all = try x509.AuthorityKeyIdentifier.read(&.{ 0x30, 0x0b, 0x80, 0x01, 0x01, 0xa1, 0x03, 0x82, 0x01, 'a', 0x82, 0x01, 0x07 });
    try expectBytes(u8, &.{0x01}, all.key_identifier.?);
    var issuer = all.issuer.?;
    try expectBytes(u8, "a", (try issuer.next()).?.value);
    try expect((try issuer.next()) == null);
    try expectBytes(u8, &.{0x07}, all.serial.?);
    // An empty keyIdentifier is present, and a SEQUENCE of no field leaves out all three.
    const empty_key = try x509.AuthorityKeyIdentifier.read(&.{ 0x30, 0x02, 0x80, 0x00 });
    try expectEqual(@as(usize, 0), empty_key.key_identifier.?.len);
    const none = try x509.AuthorityKeyIdentifier.read(&.{ 0x30, 0x00 });
    try expect(none.key_identifier == null and none.issuer == null and none.serial == null);
    // The serial before the key identifier, and an issuer of no GeneralName.
    try expectError(error.Proto, x509.AuthorityKeyIdentifier.read(&.{ 0x30, 0x06, 0x82, 0x01, 0x07, 0x80, 0x01, 0x01 }));
    try expectError(error.Proto, x509.AuthorityKeyIdentifier.read(&.{ 0x30, 0x02, 0xa1, 0x00 }));
}

/// Refers to each named declaration of T, so it compiles.
fn compile(comptime T: type, comptime names: []const []const u8) void {
    inline for (names) |name| _ = &@field(T, name);
}

test "every declaration this object has compiles" {
    compile(chapulin, &.{ "from_code", "build_matches", "Limits", "Group", "Suite", "State", "AlertDescription", "alert_of", "Hook", "RandomSource" });
    try expect(chapulin.build_matches());
    if (has_client) compile(chapulin, &.{ "ClientOptions", "Ticket", "Trust" });
    if (has_classic_server) compile(chapulin, &.{ "ServerOptions", "EcdsaP256Identity", "RsaPssIdentity", "Chain", "EcdsaP256Key", "RsaKey" });
    if (has_mldsa_server) compile(chapulin, &.{ "ServerOptions", "MlDsa87Identity", "Chain", "MlDsa87Key" });
    if (has_webpki) compile(chapulin, &.{ "TrustAnchor", "CertType", "Scheme", "Anchors", "Chain", "EcdsaP256Key" });
    // A client's slots: both under TRUST=webpki, and that of its TRUST value's algorithm in a raw
    // or ca client, whose RsaKey a device object's init writes (srv_cfg_types.h).
    if (@hasField(c.ch_cfg, "client_ecdsa_p256")) compile(chapulin, &.{"EcdsaP256Identity"});
    if (@hasField(c.ch_cfg, "client_rsa_pss")) compile(chapulin, &.{ "RsaPssIdentity", "RsaKey" });
    if (has_server) compile(chapulin, &.{ "ChooseAlpn", "AlpnOffer" });
    if (has_server and @hasField(c.ch_srv_cfg, "client_auth")) compile(chapulin, &.{ "ClientAuth", "ClientCaKey", "ClientPin", "ClientMatch", "ClientAuthInfo" });
    if (has_server and @hasField(c.ch_srv_cfg, "client_anchors")) compile(chapulin, &.{ "CrlScope", "Crls" });
    if (@hasDecl(c, "ch_keylog")) compile(chapulin, &.{"hook_context"});
    if (@hasDecl(c, "ch_dnssec_verify")) compile(chapulin.dnssec, &.{ "Algorithm", "DigestType", "Hash", "verify" });
    if (@hasDecl(c, "ch_x509_fields_read")) compile(chapulin.x509, &.{ "Fields", "PublicKey", "Name", "Attributes", "Attribute", "Extensions", "Extension", "GeneralNames", "GeneralName", "GeneralNameTag", "Objects", "BasicConstraints", "KeyUsage", "SubjectKeyIdentifier", "AuthorityKeyIdentifier", "Integer", "Characters", "Time", "Arcs" });
    if (@hasDecl(c, "ch_certificate_request_write")) compile(chapulin.certificate_request, &.{ "key_random_len", "key_pem_len", "noise_len", "names_max", "name_len_max", "serial_len", "authority_len_max", "generate_key", "key_to_pem", "request_len_max", "WriteOptions", "write", "certificate_len_max", "CertificateOrder", "Purpose", "sign_certificate", "ca_name_len_max", "ca_certificate_len_max", "CaCertificateOrder", "sign_ca_certificate" });
    if (@hasDecl(c, "ch_xchacha20_poly1305_seal")) {
        compile(chapulin.xchacha20, &.{ "key_len", "nonce_len", "tag_len", "SealOptions", "seal", "OpenOptions", "open" });
        compile(chapulin.chacha20_poly1305, &.{ "key_len", "nonce_len", "tag_len", "SealOptions", "seal", "OpenOptions", "open" });
    }
    if (@hasDecl(c, "ch_xwing_encapsulate")) compile(chapulin.xwing, &.{ "decapsulation_key_len", "encapsulation_key_len", "ciphertext_len", "shared_secret_len", "random_len", "encapsulation_key", "encapsulate", "decapsulate" });
    if (@hasDecl(c, "ch_aes256_gcm_seal")) compile(chapulin.aes256_gcm, &.{ "key_len", "nonce_len", "tag_len", "SealOptions", "seal", "OpenOptions", "open" });
    if (@hasDecl(c, "ch_hkdf_expand")) compile(chapulin.hash, &.{ "Sha256", "Sha384", "Sha512", "Sha512_256", "sha256", "sha384", "sha512", "sha512_256", "sha3_256", "sha3_512", "Shake128", "Shake256", "shake128", "shake256", "Algorithm", "HmacOptions", "hmac", "HkdfExtractOptions", "hkdf_extract", "HkdfExpandOptions", "hkdf_expand", "hkdf_info_len_max" });
    const record = [_][]const u8{ "init", "record_in", "state", "alert_sent", "alert_received", "read", "seal", "writable_len", "side_len", "end", "close", "fail", "group", "psk_selected", "peer_limit", "read_closed", "reply_len" };
    const quic = [_][]const u8{ "init", "crypto_in", "initial_keys", "keys_ready", "peer_transport_params", "seal", "seal_close", "open", "retry_ok", "negotiated_version", "key_update", "key_phase", "drop_previous_keys", "discard", "state", "alert", "error_code", "close", "alpn_selected", "group", "psk_selected" };
    compile(chapulin.tcp, &.{ "Sealed", "InitError", "RecordInError", "RecordInFlightError", "ServerRecordInError", "RecordOutError", "ReadError", "SealError", "EndError", "FailError", "ExportError" });
    if (@hasDecl(c, "ch_tcp_whole_len")) compile(chapulin.tcp, &.{ "plaintext_offset", "alert_record_len", "key_update_record_len" });
    if (@hasDecl(c, "ch_tcp_init")) compileSession(chapulin.tcp.Client(.{}), &(record ++ .{ "record_out", "take_ticket" }));
    if (@hasDecl(c, "ch_srv_tcp_init")) compileSession(chapulin.tcp.Server(.{}), &(record ++ .{ "sni", "output_len" }));
    if (has_quic) compile(chapulin.quic, &.{ "Version", "InitError", "CryptoInError", "ServerCryptoInError", "CryptoInFlightError", "CryptoOutError", "SealError", "OpenError", "TokenMintError" });
    if (@hasDecl(c, "ch_quic_init")) compileSession(chapulin.quic.Client(c.CH_MIN_RXBUF, .{}), &(quic ++ .{ "crypto_out", "take_ticket", "switch_version" }));
    if (@hasDecl(c, "ch_srv_quic_init")) {
        compileSession(chapulin.quic.Server(c.CH_MIN_RXBUF, .{}), &(quic ++ .{"sni"}));
        compile(chapulin.quic, &.{ "retry_tag", "token_mint", "token_check", "ChooseVersion", "RetryConnectionIds" });
    }
    // A TRUST=webpki client's flight calls, and a server's report of its client.
    const presents = @hasField(c.ch_cfg, "client_ecdsa_p256");
    if (presents and @hasDecl(c, "ch_tcp_init")) compile(chapulin.tcp.Client(.{}), &.{ "record_in_flight", "output_len" });
    if (presents and @hasDecl(c, "ch_quic_init")) compile(chapulin.quic.Client(c.CH_MIN_RXBUF, .{}), &.{"crypto_in_flight"});
    if (@hasDecl(c, "ch_client_auth") and @hasDecl(c, "ch_srv_tcp_init")) compile(chapulin.tcp.Server(.{}), &.{"client_auth"});
    if (@hasDecl(c, "ch_client_auth") and @hasDecl(c, "ch_srv_quic_init")) compile(chapulin.quic.Server(c.CH_MIN_RXBUF, .{}), &.{"client_auth"});
}

/// compile, and the calls a session declares only where its ch_tls or the
/// object has what they read.
fn compileSession(comptime T: type, comptime names: []const []const u8) void {
    compile(T, names);
    if (@hasDecl(c, "ch_alpn_selected")) compile(T, &.{"alpn_selected"});
    if (has_suite) compile(T, &.{"suite"});
    if (@hasDecl(c, "ch_server_cert_type")) compile(T, &.{"server_cert_type"});
    if (@hasDecl(c, "ch_peer_scheme")) compile(T, &.{"peer_scheme"});
    if (@hasDecl(c, "ch_export") and @hasDecl(T, "export_keying_material")) compile(T, &.{"export_keying_material"});
    if (@hasDecl(c, "ch_peer_certificate")) compile(T, &.{"peer_certificate"});
}
