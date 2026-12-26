//! A QUIC server that asks its client for a certificate and chooses its
//! protocol from the client's offer, and a client that presents the r2
//! chain, of one TRUST=webpki ROLE=both QUIC object, through the API alone
//! (docs/decisions.md 257, 258 and 259): the client's last flight through
//! crypto_in_flight at the Handshake level, crypto_in refused to a client
//! that presents, the server's report of the client, each side's copy of
//! the other's path, and the chooser's name on both ends.
const std = @import("std");
const chapulin = @import("chapulin");
const fixture = @import("fixture.zig");
const c = chapulin.c;
const check = fixture.check;
const quic = chapulin.quic;
const eql = std.mem.eql;

/// Whether the object's server asks for a client's certificate: a
/// TRUST=webpki ROLE=both object.
pub const runs = @hasField(c.ch_srv_cfg, "client_anchors");

const receive_len = 20_480;
var client: quic.Client(receive_len, .{}) = undefined;
var server: quic.Server(receive_len, .{}) = undefined;
var sni_buf: [255]u8 = undefined;
var client_peer: [1024]u8 = undefined;
var server_peer: [1024]u8 = undefined;
var client_buffer: [receive_len]u8 = undefined;
var server_buffer: [receive_len]u8 = undefined;

const transport_params = [_]u8{ 0x01, 0x02 };
const client_alpn = [_][]const u8{ "hq-interop", "h3" };
/// RFC 9001 appendix A's Destination Connection ID.
const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };

var server_buffers: [quic.level_count][8192]u8 = undefined;
var client_buffers: [quic.level_count][8192]u8 = undefined;
var server_out: quic.Outgoing = undefined;
var client_out: quic.Outgoing = undefined;

fn sent(out: *const quic.Outgoing, level: quic.Level) []u8 {
    const i = @intFromEnum(level);
    return out.buffers[i][0..out.written[i]];
}

/// Returns h3 where the client offers it.
fn chooseH3(_: ?*anyopaque, offer: chapulin.AlpnOffer) error{NoApplicationProtocol}!?[]const u8 {
    var names = offer;
    while (names.next()) |name| {
        if (eql(u8, name, "h3")) return name;
    }
    return null;
}

fn start() !void {
    server_out = .{ .buffers = .{ &server_buffers[0], &server_buffers[1], &server_buffers[2] } };
    client_out = .{ .buffers = .{ &client_buffers[0], &client_buffers[1], &client_buffers[2] } };
    // The server judges the client's chain at its clock, the r2 row's instant.
    var server_values = fixture.server(&.{}, fixture.r2Row().now_seconds);
    server_values.quic_version = .v1;
    server_values.choose_alpn = chooseH3;
    server_values.client_auth = .required;
    server_values.client_anchors = fixture.clientAnchors();
    server_values.peer_chain = &server_buffer;
    try server.init(&server_values, &transport_params, &server_peer, &sni_buf);
    const values: chapulin.ClientOptions = .{
        .trust = fixture.trust(.root, null),
        .alpn = &client_alpn,
        .quic_version = .v1,
        .random = fixture.clientRandom(),
        .cpu = fixture.cpuAnswer(),
        .ecdsa_p256 = fixture.r2Identity(),
        .peer_chain = &client_buffer,
    };
    try client.init(&values, &transport_params, &client_peer);
    try client.initial_keys(&dcid);
    try server.initial_keys(&dcid);
}

/// The client's flight goes into client_out at the Handshake level, and
/// crypto_out's Finished goes after it, in the order the server reads them.
fn presented() !void {
    try start();
    var message: [4096]u8 = undefined;
    const hello = try client.crypto_out(.initial, &message);
    try server.crypto_in(.initial, message[0..hello], &server_out);
    try check(client.crypto_in(.initial, sent(&server_out, .initial)) == error.Invalid and client.state() == .start, "crypto_in took bytes for a client that presents");
    try client.crypto_in_flight(.initial, sent(&server_out, .initial), &client_out);
    try client.crypto_in_flight(.handshake, sent(&server_out, .handshake), &client_out);
    try check(client_out.written[@intFromEnum(quic.Level.handshake)] > 0, "the client's flight did not go through its Outgoing");
    const level = @intFromEnum(quic.Level.handshake);
    const finished = try client.crypto_out(.handshake, client_buffers[level][client_out.written[level]..]);
    client_out.written[level] += finished;
    try check(client.state() == .connected, "a client that presents did not connect");
    try server.crypto_in(.handshake, sent(&client_out, .handshake), &server_out);
    try check(server.state() == .connected, "the server did not take the client's certificate");
    const who = server.client_auth() orelse return check(false, "the server reports no client");
    try check(who.matched == .anchor and who.anchor_index == 0 and who.pin_index == 0 and eql(u8, &who.spki_sha256, &fixture.leafSpkiSha256()), "the server reports another anchor or key");
    const chain = fixture.r2Identity().chain;
    for (chain, 0..) |der, index| {
        try check(eql(u8, server.peer_certificate(index) orelse "", der) and eql(u8, client.peer_certificate(index) orelse "", der), "a side's copy of the other's path differs");
    }
    try check(eql(u8, client.alpn_selected() orelse "", "h3") and eql(u8, server.alpn_selected() orelse "", "h3"), "the chooser's name was not selected on both ends");
    client.close();
    server.close();
}

pub fn run() !void {
    if (!runs) return;
    try presented();
}
