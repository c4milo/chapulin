//! The API's unit tests of mutual TLS and of a server's choice of protocol
//! (docs/decisions.md 257, 258, 259 and 262): each value's ch_cfg field, the
//! client's offer as choose_alpn reads it, and Crls.from_pem. unit.zig
//! names this file, so its tests run in the unit binary.
const std = @import("std");
const chapulin = @import("chapulin");
const c = chapulin.c;
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectError = std.testing.expectError;

const has_client = @hasDecl(c, "ch_connect") or @hasDecl(c, "ch_tcp_init") or @hasDecl(c, "ch_quic_init");
const has_server = @hasField(c.ch_cfg, "srv");
const has_client_ecdsa = @hasField(c.ch_cfg, "client_ecdsa_p256");
const has_client_rsa = @hasField(c.ch_cfg, "client_rsa_pss");
/// A TRUST=webpki client holds both slots, and a raw or ca client the one of its TRUST value's
/// algorithm (srv_cfg_types.h).
const has_both_slots = has_client_ecdsa and has_client_rsa;
const has_one_slot = has_client_ecdsa != has_client_rsa;
const has_device_rsa_key = has_client_rsa and !@hasField(c.ch_rsa_priv, "p");
/// The raw-mldsa and ca-mldsa clients, in and outside PROFILE=cnsa2, hold the ML-DSA-87 slot alone.
const has_client_mldsa87 = @hasField(c.ch_cfg, "client_mldsa87");
const has_client_auth = has_server and @hasField(c.ch_srv_cfg, "client_auth");
const has_client_anchors = has_server and @hasField(c.ch_srv_cfg, "client_anchors");
// A PROFILE=cnsa2 server names whole ML-DSA-87 keys and no algorithm (srv_cfg.h).
const has_client_mldsa = has_client_auth and !@hasField(c.ch_srv_cfg, "client_ca_algorithm");

/// The C arrays the ch_cfg builder fills at the default Limits.
var lists: chapulin.testing.Lists(.{}) = undefined;
/// The same arrays with the room of the client's leaf, which a CA key or pins take.
const auth_limits: chapulin.Limits = .{ .client_auth = true };
var auth_lists: if (has_client_auth) chapulin.testing.Lists(auth_limits) else void = undefined;

/// Fails naming the first ch_cfg field whose value differs, nested ones included, as unit.zig's
/// expectFields does.
fn expectFields(comptime T: type, want: T, got: T) !void {
    const info = @typeInfo(T).@"struct";
    inline for (info.field_names, info.field_types) |field_name, field_type| {
        const w = @field(want, field_name);
        const g = @field(got, field_name);
        if (@typeInfo(field_type) == .@"struct") {
            try expectFields(field_type, w, g);
        } else if (!std.meta.eql(w, g)) {
            std.debug.print("ch_cfg.{s} differs\n", .{field_name});
            return error.TestExpectedEqual;
        }
    }
}

const chain = [_][]const u8{ "leaf", "intermediate" };
const point: [64]u8 = @splat(0x41);
const scalar: [32]u8 = @splat(0x42);
const modulus: [256]u8 = @splat(0x43);
const pins = [_]chapulin.SpkiPin{@splat(0xa1)};

test "the Client values' ch_cfg under TRUST=webpki: both of the client's identities and the peer chain's room" {
    if (!has_client or !has_both_slots) return error.SkipZigTest;
    const rsa_key = std.mem.zeroes(chapulin.RsaKey);
    var room: [64]u8 = undefined;
    var values: chapulin.ClientOptions = .{ .trust = .{ .pins = .{ .pins = &pins } } };
    try expect(!chapulin.testing.client_presents(&values));
    values.ecdsa_p256 = .{ .chain = &chain, .public_key = &point, .private_key = &scalar };
    try expect(chapulin.testing.client_presents(&values));
    values.rsa_pss = .{ .chain = chain[1..], .public_key = &modulus, .private_key = &rsa_key };
    values.peer_chain = &room;
    const got = try chapulin.testing.client_cfg(&values, .{}, &lists);
    var want = std.mem.zeroes(c.ch_cfg);
    want.spki_pins = @ptrCast(&pins);
    want.spki_pin_count = 1;
    want.client_ecdsa_p256 = .{ .chain = &lists.ecdsa_chain, .chain_count = 2, .priv = &scalar, .priv_len = 32, .@"pub" = &point, .pub_len = 64 };
    want.client_rsa_pss = .{ .chain = &lists.rsa_chain, .chain_count = 1, .priv = rsa_key.c_key(), .priv_len = @sizeOf(c.ch_rsa_priv), .@"pub" = &modulus, .pub_len = 256 };
    want.peer_chain = &room;
    want.peer_chain_cap = room.len;
    if (@hasField(c.ch_cfg, "cpu")) want.cpu = got.cpu;
    try expectFields(c.ch_cfg, want, got);
    for (chain, lists.ecdsa_chain[0..2]) |der, entry| {
        try expectEqual(@as([*c]const u8, der.ptr), entry.der);
        try expectEqual(der.len, entry.len);
    }
    try expectEqual(@as([*c]const u8, chain[1].ptr), lists.rsa_chain[0].der);
    // A chain past Limits.chain_max is refused, as a server's is.
    const long: [9][]const u8 = @splat("x");
    values.rsa_pss = null;
    values.ecdsa_p256.?.chain = &long;
    try expectError(error.Invalid, chapulin.testing.client_cfg(&values, .{}, &lists));
}

test "the Client values' ch_cfg in a raw or ca client: the one identity of its TRUST value's algorithm" {
    if (!has_client or !has_one_slot) return error.SkipZigTest;
    // A raw-ecdsa or ca-ecdsa object holds no RsaKey (chapulin_pem.zig).
    const rsa_key = if (has_client_rsa) std.mem.zeroes(chapulin.RsaKey) else {};
    var values: chapulin.ClientOptions = .{ .trust = .{ .pinned = .{ .server_pubkey = &point } } };
    try expect(!chapulin.testing.client_presents(&values));
    var want = std.mem.zeroes(c.ch_cfg);
    want.server_pubkey = &point;
    want.server_pubkey_len = point.len;
    if (has_client_ecdsa) {
        values.ecdsa_p256 = .{ .chain = &chain, .public_key = &point, .private_key = &scalar };
        want.client_ecdsa_p256 = .{ .chain = &lists.ecdsa_chain, .chain_count = 2, .priv = &scalar, .priv_len = 32, .@"pub" = &point, .pub_len = 64 };
    } else {
        values.rsa_pss = .{ .chain = &chain, .public_key = &modulus, .private_key = &rsa_key };
        want.client_rsa_pss = .{ .chain = &lists.rsa_chain, .chain_count = 2, .priv = rsa_key.c_key(), .priv_len = @sizeOf(c.ch_rsa_priv), .@"pub" = &modulus, .pub_len = 256 };
    }
    try expect(chapulin.testing.client_presents(&values));
    const got = try chapulin.testing.client_cfg(&values, .{}, &lists);
    if (@hasField(c.ch_cfg, "cpu")) want.cpu = got.cpu;
    try expectFields(c.ch_cfg, want, got);
    // A chain past Limits.chain_max is refused, as under TRUST=webpki.
    const long: [9][]const u8 = @splat("x");
    if (has_client_ecdsa) values.ecdsa_p256.?.chain = &long else values.rsa_pss.?.chain = &long;
    try expectError(error.Invalid, chapulin.testing.client_cfg(&values, .{}, &lists));
}

test "the Client values' ch_cfg in a raw-mldsa or ca-mldsa client: the ML-DSA-87 identity" {
    if (!has_client or !has_client_mldsa87) return error.SkipZigTest;
    const secret_key: [4896]u8 = @splat(0x46);
    const public_key: [2592]u8 = @splat(0x47);
    var values: chapulin.ClientOptions = .{ .trust = .{ .pinned = .{ .server_pubkey = &public_key } } };
    try expect(!chapulin.testing.client_presents(&values));
    values.mldsa87 = .{ .chain = &chain, .public_key = &public_key, .private_key = &secret_key };
    try expect(chapulin.testing.client_presents(&values));
    const got = try chapulin.testing.client_cfg(&values, .{}, &lists);
    var want = std.mem.zeroes(c.ch_cfg);
    want.server_pubkey = &public_key;
    want.server_pubkey_len = public_key.len;
    want.client_mldsa87 = .{ .chain = &lists.mldsa_chain, .chain_count = 2, .priv = &secret_key, .priv_len = 4896, .@"pub" = &public_key, .pub_len = 2592 };
    try expectFields(c.ch_cfg, want, got);
    for (chain, lists.mldsa_chain[0..2]) |der, entry| {
        try expectEqual(@as([*c]const u8, der.ptr), entry.der);
        try expectEqual(der.len, entry.len);
    }
    // A chain past Limits.chain_max is refused, as in the other clients.
    const long: [9][]const u8 = @splat("x");
    values.mldsa87.?.chain = &long;
    try expectError(error.Invalid, chapulin.testing.client_cfg(&values, .{}, &lists));
}

test "RsaKey.init in a device object: the modulus and the private exponent, d right-aligned to n" {
    if (!has_device_rsa_key) return error.SkipZigTest;
    const d: [255]u8 = @splat(0x44);
    var key: chapulin.RsaKey = .{};
    try key.init(&modulus, &d);
    try expect(std.mem.eql(u8, key.public_key(), &modulus));
    try expectEqual(@as(u8, 0), key.c_key().d[0]);
    try expect(std.mem.eql(u8, key.c_key().d[1..256], &d));
    try expect(std.mem.allEqual(u8, key.c_key().d[256..], 0));
    // The room's whole length is taken, one byte past it is not, and a d longer than n is not.
    const room: [c.CH_RSA_MODULUS_MAX]u8 = @splat(0x45);
    try key.init(&room, &d);
    try expectEqual(room.len, key.public_key().len);
    try expectError(error.Invalid, key.init(&(room ++ [_]u8{0x45}), &d));
    try expect(std.mem.allEqual(u8, &key.bytes, 0));
    try expectError(error.Invalid, key.init(modulus[0..254], &d));
    try expect(std.mem.allEqual(u8, &key.bytes, 0));
    key.wipe();
}

test "the Server values' ch_cfg outside PROFILE=cnsa2: the key of the clients' CA and the pins of client keys" {
    if (!has_client_auth or has_client_mldsa) return error.SkipZigTest;
    const cookie_key: [c.CH_SRV_COOKIE_KEY_LEN]u8 = @splat(0x44);
    const two_pins = [_]chapulin.SpkiPin{ @splat(0xa1), @splat(0xa2) };
    var values: chapulin.ServerOptions = .{
        .cookie_key = &cookie_key,
        .client_auth = .required,
        .client_ca_key = .{ .ecdsa_p256 = &point },
        .client_pins = &two_pins,
    };
    // A session type without the room of the client's leaf refuses a CA key or pins.
    try expectError(error.Invalid, chapulin.testing.server_cfg(&values, .{}, &lists));
    var got = try chapulin.testing.server_cfg(&values, auth_limits, &auth_lists);
    var want = std.mem.zeroes(c.ch_cfg);
    want.srv.cookie_key = &cookie_key;
    want.srv.client_auth = c.CH_CLIENT_AUTH_REQUIRED;
    want.srv.client_ca_key = &point;
    want.srv.client_ca_key_len = 64;
    want.srv.client_ca_algorithm = c.CH_CLIENT_CA_ECDSA_P256;
    want.srv.client_pins = @ptrCast(&two_pins);
    want.srv.client_pin_count = 2;
    want.srv.client_leaf = &auth_lists.client_leaf;
    if (@hasField(c.ch_cfg, "cpu")) want.cpu = got.cpu;
    try expectFields(c.ch_cfg, want, got);
    // The pins sit back to back, as srv.client_pins reads them.
    try expectEqual(@as(u8, 0xa2), got.srv.client_pins[c.CH_SPKI_PIN_LEN]);
    // An RSA modulus names the other algorithm and its own length, and no pin is no pointer.
    values.client_ca_key = .{ .rsa_pss = &modulus };
    values.client_pins = &.{};
    got = try chapulin.testing.server_cfg(&values, auth_limits, &auth_lists);
    want.srv.client_ca_key = &modulus;
    want.srv.client_ca_key_len = modulus.len;
    want.srv.client_ca_algorithm = c.CH_CLIENT_CA_RSA_PSS;
    want.srv.client_pins = null;
    want.srv.client_pin_count = 0;
    try expectFields(c.ch_cfg, want, got);
    // A host server's ML-DSA-87 key names the third algorithm and its 2,592 bytes
    // (docs/decisions.md 297).
    if (@hasDecl(c, "CH_CLIENT_CA_MLDSA87")) {
        const mldsa_key: [2592]u8 = @splat(0x47);
        values.client_ca_key = .{ .mldsa87 = &mldsa_key };
        got = try chapulin.testing.server_cfg(&values, auth_limits, &auth_lists);
        want.srv.client_ca_key = &mldsa_key;
        want.srv.client_ca_key_len = 2592;
        want.srv.client_ca_algorithm = c.CH_CLIENT_CA_MLDSA87;
        try expectFields(c.ch_cfg, want, got);
    }
    // No key leaves the three fields of the key clear, and no room beside no pin either.
    values.client_ca_key = null;
    got = try chapulin.testing.server_cfg(&values, .{}, &lists);
    try expectEqual(@as(?*c.ch_client_leaf, null), got.srv.client_leaf);
    try expectEqual(@as([*c]const u8, null), got.srv.client_ca_key);
    try expectEqual(@as(usize, 0), got.srv.client_ca_key_len);
    try expectEqual(@as(u8, c.CH_CLIENT_CA_NONE), got.srv.client_ca_algorithm);
    try expectEqual(@as(u8, c.CH_CLIENT_MATCHED_ANCHOR), @backingInt(chapulin.ClientMatch.anchor));
    try expectEqual(@as(u8, c.CH_CLIENT_MATCHED_CA_KEY), @backingInt(chapulin.ClientMatch.ca_key));
    try expectEqual(@as(u8, c.CH_CLIENT_MATCHED_PIN), @backingInt(chapulin.ClientMatch.pin));
}

test "the Server values' ch_cfg under PROFILE=cnsa2: the clients' CA and each pin are whole ML-DSA-87 keys" {
    if (!has_client_mldsa) return error.SkipZigTest;
    const cookie_key: [c.CH_SRV_COOKIE_KEY_LEN]u8 = @splat(0x44);
    const ca_key: [2592]u8 = @splat(0x46);
    const two_pins = [_]chapulin.ClientPin{ @splat(0xa1), @splat(0xa2) };
    var values: chapulin.ServerOptions = .{
        .cookie_key = &cookie_key,
        .client_auth = .optional,
        .client_ca_key = .{ .mldsa87 = &ca_key },
        .client_pins = &two_pins,
    };
    try expectError(error.Invalid, chapulin.testing.server_cfg(&values, .{}, &lists));
    var got = try chapulin.testing.server_cfg(&values, auth_limits, &auth_lists);
    var want = std.mem.zeroes(c.ch_cfg);
    want.srv.cookie_key = &cookie_key;
    want.srv.client_auth = c.CH_CLIENT_AUTH_OPTIONAL;
    want.srv.client_ca_key = &ca_key;
    want.srv.client_ca_key_len = 2592;
    want.srv.client_pins = @ptrCast(&two_pins);
    want.srv.client_pin_count = 2;
    want.srv.client_leaf = &auth_lists.client_leaf;
    if (@hasField(c.ch_cfg, "cpu")) want.cpu = got.cpu;
    try expectFields(c.ch_cfg, want, got);
    // A pin is the whole key, and the pins sit back to back, as srv.client_pins reads them.
    try expectEqual(@as(u8, 0xa2), got.srv.client_pins[2592]);
    // No key and no pin leave the four fields clear.
    values.client_ca_key = null;
    values.client_pins = &.{};
    got = try chapulin.testing.server_cfg(&values, .{}, &lists);
    try expectEqual(@as([*c]const u8, null), got.srv.client_ca_key);
    try expectEqual(@as(usize, 0), got.srv.client_ca_key_len);
    try expectEqual(@as([*c]const u8, null), got.srv.client_pins);
    try expectEqual(@as(usize, 0), got.srv.client_pin_count);
    try expectEqual(@as(?*c.ch_client_leaf, null), got.srv.client_leaf);
    // The report holds no hash: the profile's pin is the key itself.
    try expectEqual(void, @FieldType(chapulin.ClientAuthInfo, "spki_sha256"));
    try expectEqual(@as(u8, c.CH_CLIENT_MATCHED_PIN), @backingInt(chapulin.ClientMatch.pin));
}

test "the Server values' ch_cfg under TRUST=webpki: the request for a client's certificate, its CRLs and the peer chain's room" {
    if (!has_client_anchors) return error.SkipZigTest;
    const cookie_key: [c.CH_SRV_COOKIE_KEY_LEN]u8 = @splat(0x44);
    const anchors = [_]chapulin.TrustAnchor{ .{ .name = "name one", .spki = "key one" }, .{ .name = "name two", .spki = "key two" } };
    var anchor_room: [2]chapulin.Anchors.Entry = undefined;
    const bundle = try chapulin.Anchors.init(&anchors, &anchor_room);
    const crls = [_][]const u8{ "first crl", "second crl" };
    var room: [64]u8 = undefined;
    var values: chapulin.ServerOptions = .{
        .cookie_key = &cookie_key,
        .client_auth = .optional,
        .client_anchors = &bundle,
        .client_crls = &crls,
        .client_crl_scope = .chain,
        .peer_chain = &room,
    };
    const got = try chapulin.testing.server_cfg(&values, .{}, &lists);
    var want = std.mem.zeroes(c.ch_cfg);
    want.srv.cookie_key = &cookie_key;
    want.srv.client_auth = c.CH_CLIENT_AUTH_OPTIONAL;
    // The session borrows the caller's array of anchors (docs/decisions.md 324).
    want.srv.client_anchors = &anchor_room[0].anchor;
    want.srv.client_anchor_count = 2;
    want.srv.client_crls = &lists.crls;
    want.srv.client_crl_count = 2;
    want.srv.client_crl_scope = c.CH_CRL_SCOPE_CHAIN;
    want.peer_chain = &room;
    want.peer_chain_cap = room.len;
    if (@hasField(c.ch_cfg, "cpu")) want.cpu = got.cpu;
    try expectFields(c.ch_cfg, want, got);
    for (anchors, anchor_room) |anchor, entry| {
        try expectEqual(@as([*c]const u8, anchor.name.ptr), entry.anchor.name);
        try expectEqual(anchor.spki.len, entry.anchor.spki_len);
    }
    for (crls, lists.crls[0..2]) |der, entry| {
        try expectEqual(@as([*c]const u8, der.ptr), entry.der);
        try expectEqual(der.len, entry.len);
    }
    try expectEqual(@as(u8, c.CH_CLIENT_AUTH_REQUIRED), @backingInt(chapulin.ClientAuth.required));
    try expectEqual(@as(u8, c.CH_CRL_SCOPE_LEAF), @backingInt(chapulin.CrlScope.leaf));
    // Limits.crls_max CRLs fit the default lists, and one more does not.
    const long: [17][]const u8 = @splat("crl");
    const crls_max = (chapulin.Limits{}).crls_max;
    values.client_crls = long[0..crls_max];
    try expectEqual(crls_max, (try chapulin.testing.server_cfg(&values, .{}, &lists)).srv.client_crl_count);
    values.client_crls = long[0 .. crls_max + 1];
    try expectError(error.Invalid, chapulin.testing.server_cfg(&values, .{}, &lists));
    // A chooser leaves srv.choose_alpn to the session's init, which points it at its adapter.
    values.client_crls = &crls;
    values.choose_alpn = chooseNone;
    try expectEqual(@as(@TypeOf(want.srv.choose_alpn), null), (try chapulin.testing.server_cfg(&values, .{}, &lists)).srv.choose_alpn);
}

fn chooseNone(_: ?*anyopaque, _: chapulin.AlpnOffer) error{NoApplicationProtocol}!?[]const u8 {
    return null;
}

test "AlpnOffer: the client's names, in its order" {
    if (!has_server) return error.SkipZigTest;
    var offer: chapulin.AlpnOffer = .{ .list = "\x02h2\x08http/1.1" };
    try expect(std.mem.eql(u8, offer.next().?, "h2"));
    try expect(std.mem.eql(u8, offer.next().?, "http/1.1"));
    try expectEqual(@as(?[]const u8, null), offer.next());
    try expectEqual(@as(?[]const u8, null), offer.next());
}

/// test/webpki_crl_vectors.h's webpki_crl_int_none, 216 bytes of DER, as an X509 CRL block.
const crl_pem =
    \\-----BEGIN X509 CRL-----
    \\MIHVMH4CAQEwCgYIKoZIzj0EAwIwPzELMAkGA1UEBhMCVVMxDzANBgNVBAoMBkNv
    \\cnB1czEfMB0GA1UEAwwWQ29ycHVzIFIyIEludGVybWVkaWF0ZRcNMjYwNjMwMDAw
    \\MDAwWhcNMjYwNzMxMDAwMDAwWqAOMAwwCgYDVR0UBAMCAQEwCgYIKoZIzj0EAwID
    \\RwAwRAIgUsglC/TPjTFArSNNNZKtUlsPqwzWv5eZujapPWM5fxICIGTbVnZPm83r
    \\RCNCjNaja6OAPiqQiMuav2nLwjqW0IFk
    \\-----END X509 CRL-----
    \\
;
/// The SHA-256 of that DER.
const crl_sha256 = [_]u8{ 0xd3, 0x0e, 0xf3, 0x92, 0xde, 0xfa, 0x72, 0x1b, 0xfa, 0x3e, 0x48, 0x6e, 0x4d, 0xed, 0x4c, 0xba, 0x1e, 0x2b, 0xa2, 0x76, 0xd1, 0x21, 0x93, 0xbd, 0x10, 0x77, 0x56, 0xd3, 0xc1, 0xac, 0x07, 0x08 };

test "Crls.from_pem: CRL blocks decode into the caller's rooms, and a refusal is error.Invalid" {
    if (!@hasDecl(c, "ch_crls_from_pem")) return error.SkipZigTest;
    var der: [2 * 216]u8 = undefined;
    var slices: [2][]const u8 = undefined;
    const one = try chapulin.Crls.from_pem(.{}, crl_pem, &der, &slices);
    try expectEqual(@as(usize, 1), one.crls.len);
    try expectEqual(@as([*]const u8, &der), one.crls[0].ptr);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(one.crls[0], &digest, .{});
    try expect(std.mem.eql(u8, &digest, &crl_sha256));
    const two = try chapulin.Crls.from_pem(.{}, crl_pem ++ crl_pem, &der, &slices);
    try expectEqual(@as(usize, 2), two.crls.len);
    // Past the DER room, the slices, or the session type's crls_max.
    try expectError(error.Invalid, chapulin.Crls.from_pem(.{}, crl_pem, der[0..215], &slices));
    try expectError(error.Invalid, chapulin.Crls.from_pem(.{}, crl_pem ++ crl_pem, &der, slices[0..1]));
    try expectError(error.Invalid, chapulin.Crls.from_pem(.{ .crls_max = 1 }, crl_pem ++ crl_pem, &der, &slices));
    // A block of another label, and no block.
    const other = "-----BEGIN CERTIFICATE-----\nMBkwEgIBATAAMAAwADADDAFhMAIFADAAAwEA\n-----END CERTIFICATE-----\n";
    try expectError(error.Invalid, chapulin.Crls.from_pem(.{}, other, &der, &slices));
    try expectError(error.Invalid, chapulin.Crls.from_pem(.{}, "# no block\n", &der, &slices));
}
