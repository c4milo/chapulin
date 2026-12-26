//! A tcp-nonblocking server that asks its client for a certificate, and a
//! client that presents the r2 chain, of one TRUST=webpki ROLE=both object,
//! through the API alone (docs/decisions.md 257 and 259): the client's last
//! flight through record_in_flight, each side's copy of the other's path
//! through peer_certificate, the server's report of the client, a client
//! with no identity that a server that requires one refuses, record_in
//! refused to a client that presents, and an output too short for the
//! flight. Then a server's choose_alpn (docs/decisions.md 258): the name it
//! takes from the client's offer, a chooser beside a list that init refuses, a
//! chooser that refuses every offer, and a name the client did not offer.
const std = @import("std");
const chapulin = @import("chapulin");
const fixture = @import("fixture.zig");
const record = @import("loop_record.zig");
const c = chapulin.c;
const check = fixture.check;
const eql = std.mem.eql;

/// Whether the object's client presents a certificate to its server: a
/// TRUST=webpki ROLE=both object.
pub const runs = @hasField(c.ch_srv_cfg, "client_anchors");

const receive_len = 20_480;
var client_handshake: [receive_len]u8 = undefined;
var bufferless_server: chapulin.tcp.Server(.{}) = undefined;
var server_handshake: [receive_len]u8 = undefined;
var sni_buf: [255]u8 = undefined;
/// Each side's peer_chain, at least its handshake buffer's length
/// (webpki_cfg.h).
var client_buffer: [receive_len]u8 = undefined;
var server_buffer: [receive_len]u8 = undefined;

const server_alpn = [_][]const u8{"http/1.1"};

/// A server that asks under mode. It judges the client's chain at its
/// clock, so the clock answers the r2 row's instant, as the client's does.
fn askingServer(mode: chapulin.ClientAuth) chapulin.ServerOptions {
    var values = fixture.server(&server_alpn, fixture.r2Row().now_seconds);
    values.client_auth = mode;
    values.client_anchors = fixture.clientAnchors();
    values.peer_chain = &server_buffer;
    return values;
}

fn presentingClient() chapulin.ClientOptions {
    var values = record.clientValues();
    values.ecdsa_p256 = fixture.r2Identity();
    values.peer_chain = &client_buffer;
    return values;
}

/// Moves the client's bytes to the server, then the server's flight to the
/// client. A client that presents reads through record_in_flight, whose
/// output is the server's pipe: the records of its last flight go there
/// first, and the bytes the next record_out returns after them.
fn exchange(presents: bool) !void {
    const client = &record.client;
    record.to_server.push(try client.record_out(record.to_server.free()));
    if (record.to_server.pending().len > 0) {
        const progress = try record.server.record_in(record.to_server.pending(), record.to_client.free());
        record.to_server.pop(progress.consumed);
        record.to_client.push(progress.written);
    }
    if (client.state() == .connected or record.to_client.pending().len == 0) return;
    if (!presents) return record.to_client.pop(try client.record_in(record.to_client.pending()));
    const progress = try client.record_in_flight(record.to_client.pending(), record.to_server.free());
    record.to_client.pop(progress.consumed);
    record.to_server.push(progress.written);
}

/// One handshake between fresh sessions. It returns the first error a
/// call answered, which a refusal below expects.
fn handshake(server_values: chapulin.ServerOptions, values: chapulin.ClientOptions) !void {
    record.to_server = .{};
    record.to_client = .{};
    try record.server.init(&server_values, &sni_buf, &server_handshake);
    try record.client.init(&values, &client_handshake);
    const presents = values.ecdsa_p256 != null;
    for (0..4) |_| {
        try exchange(presents);
        if (record.client.state() == .connected) return;
    }
}

fn closeBoth() void {
    record.client.close();
    record.server.close();
}

/// The server verified the client's r2 chain under root_p384, the
/// client's flight went through record_in_flight's output, and each side
/// holds the other's path in its buffer.
fn presented() !void {
    const server_values = askingServer(.required);
    // check reads no field of the request.
    try server_values.check();
    try handshake(server_values, presentingClient());
    try check(record.client.state() == .connected and record.server.state() == .connected, "a client that presents did not connect");
    try check(record.client.output_len() > 0, "the client's flight did not go through record_in_flight's output");
    const who = record.server.client_auth() orelse return check(false, "the server reports no client");
    try check(who.matched == .anchor and who.anchor_index == 0 and who.pin_index == 0, "the server reports another anchor");
    try check(eql(u8, &who.spki_sha256, &fixture.leafSpkiSha256()), "the server reports another key");
    const chain = fixture.r2Identity().chain;
    for (chain, 0..) |der, index| {
        try check(eql(u8, record.server.peer_certificate(index) orelse "", der), "the server's copy of the client's path differs");
        try check(eql(u8, record.client.peer_certificate(index) orelse "", der), "the client's copy of the server's path differs");
    }
    try check(record.server.peer_certificate(chain.len) == null and record.client.peer_certificate(chain.len) == null, "an index past the path answered a certificate");
    closeBoth();
}

/// A server that names pins of client keys and no anchor: the second pin
/// names the key of the client's r2 leaf, which the server reports with
/// the pin's index, and its buffer holds the leaf alone (srv_cfg.h).
fn presentedUnderPin() !void {
    const pins = [_]chapulin.SpkiPin{ @splat(0x77), fixture.leafSpkiSha256() };
    var server_values = askingServer(.required);
    server_values.client_anchors = null;
    server_values.client_pins = &pins;
    // check reads no pin, and its own lists hold no buffer for the client's leaf.
    try server_values.check();
    // A server type without the buffer of the client's leaf refuses the pins (docs/decisions.md 324).
    try check(bufferless_server.init(&server_values, &sni_buf, &server_handshake) == error.Invalid, "a server with no space for the client's leaf took pins");
    try handshake(server_values, presentingClient());
    try check(record.client.state() == .connected and record.server.state() == .connected, "a client that a pin names did not connect");
    const who = record.server.client_auth() orelse return check(false, "the server reports no client");
    try check(who.matched == .pin and who.pin_index == 1 and who.anchor_index == 0, "the server reports another pin");
    try check(eql(u8, &who.spki_sha256, &pins[1]), "the server reports another key");
    try check(eql(u8, record.server.peer_certificate(0) orelse "", fixture.r2Identity().chain[0]), "the server's copy of the client's leaf differs");
    try check(record.server.peer_certificate(1) == null, "a pin vouched for more than the leaf");
    closeBoth();
    // No pin names the client's key.
    server_values.client_pins = pins[0..1];
    handshake(server_values, presentingClient()) catch {};
    try check(record.server.state() == .failed and record.server.alert_sent() == .bad_certificate and record.server.client_auth() == null, "a server took a client that no pin names");
    closeBoth();
}

/// A server that requires a certificate refuses a client with none, which
/// answers its request with an empty Certificate, and reports no client.
fn refusedWithout() !void {
    var values = record.clientValues();
    values.peer_chain = &client_buffer;
    handshake(askingServer(.required), values) catch {};
    try check(record.client.state() == .connected and record.server.state() == .failed, "a server that requires a certificate took a client with none");
    try check(record.server.alert_sent() == .certificate_required and record.server.client_auth() == null, "the server did not refuse with certificate_required");
    closeBoth();
}

/// A client that presents reads no byte through record_in, whose sink
/// would have no output, and its session stays as it was. An output too
/// short for a record of the flight fails the client with internal_error,
/// which record_out then returns.
fn flightRules() !void {
    try record.server.init(&askingServer(.required), &sni_buf, &server_handshake);
    try record.client.init(&presentingClient(), &client_handshake);
    record.to_server = .{};
    record.to_client = .{};
    record.to_server.push(try record.client.record_out(record.to_server.free()));
    const progress = try record.server.record_in(record.to_server.pending(), record.to_client.free());
    record.to_client.push(progress.written);
    try check(record.client.record_in(record.to_client.pending()) == error.Invalid and record.client.state() == .start, "record_in took bytes for a client that presents");
    var short: [16]u8 = undefined;
    try check(record.client.record_in_flight(record.to_client.pending(), &short) == error.Io, "a flight past the output was taken");
    try check(record.client.state() == .failed and record.client.alert_sent() == .internal_error and record.client.output_len() == 0, "a flight past the output did not fail the client");
    var alert: [chapulin.tcp.alert_record_len]u8 = undefined;
    try check(try record.client.record_out(&alert) == alert.len, "the client did not stage its alert");
    closeBoth();
}

/// What chooseH2 must be handed, and how many times it ran.
var chooser_context: u8 = 0;
var chooser_calls: usize = 0;

/// Returns h2 where the client offers it: a slice of the offer itself,
/// which the session copies before the offer's bytes go.
fn chooseH2(context: ?*anyopaque, offer: chapulin.AlpnOffer) error{NoApplicationProtocol}!?[]const u8 {
    if (context == @as(?*anyopaque, &chooser_context)) chooser_calls += 1;
    var names = offer;
    while (names.next()) |name| {
        if (eql(u8, name, "h2")) return name;
    }
    return null;
}

fn refuseEvery(_: ?*anyopaque, _: chapulin.AlpnOffer) error{NoApplicationProtocol}!?[]const u8 {
    return error.NoApplicationProtocol;
}

fn chooseUnoffered(_: ?*anyopaque, _: chapulin.AlpnOffer) error{NoApplicationProtocol}!?[]const u8 {
    return "h3";
}

/// A server whose chooser takes h2 from the client's h2 and http/1.1,
/// which its own list would not select.
fn chosenProtocol() !void {
    var values = record.serverValues();
    const listed = values.alpn;
    values.alpn = &.{};
    values.choose_alpn = chooseH2;
    values.context = &chooser_context;
    try values.check();
    try handshake(values, record.clientValues());
    try check(record.client.state() == .connected and record.server.state() == .connected, "a server with a chooser did not connect");
    try check(chooser_calls == 1, "the chooser did not run once with the options' context");
    try check(eql(u8, record.client.alpn_selected() orelse "", "h2") and eql(u8, record.server.alpn_selected() orelse "", "h2"), "the chooser's name was not selected on both ends");
    closeBoth();

    // A chooser beside a list: init refuses it, and check, which reads
    // neither, does not (srv_cfg.h).
    values.alpn = listed;
    try values.check();
    try check(record.server.init(&values, &sni_buf, &server_handshake) == error.Invalid, "init took a chooser beside a list");

    values.alpn = &.{};
    values.choose_alpn = refuseEvery;
    handshake(values, record.clientValues()) catch {};
    try check(record.server.state() == .failed and record.server.alert_sent() == .no_application_protocol, "a chooser's refusal did not end with no_application_protocol");
    closeBoth();
    // A name the client did not offer is the caller's failure, not the peer's.
    values.choose_alpn = chooseUnoffered;
    handshake(values, record.clientValues()) catch {};
    try check(record.server.state() == .failed and record.server.alert_sent() == .internal_error, "a name the client did not offer was taken");
    closeBoth();
}

pub fn run() !void {
    if (!runs) return;
    try presented();
    try presentedUnderPin();
    try refusedWithout();
    try flightRules();
    try chosenProtocol();
}
