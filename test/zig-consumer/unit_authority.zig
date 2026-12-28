//! The unit tests of chapulin.certificate_request's sign_certificate and sign_ca_certificate, apart
//! from unit.zig for their authority: a certificate and a key that OpenSSL made. unit.zig imports this file.
const std = @import("std");
const chapulin = @import("chapulin");
const c = chapulin.c;
const expectEqual = std.testing.expectEqual;
const expectError = std.testing.expectError;

fn hex(comptime text: []const u8) [text.len / 2]u8 {
    @setEvalBranchQuota(20_000);
    var bytes: [text.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, text) catch unreachable;
    return bytes;
}

/// The P-256 authority of test/certificate_sign_vectors.h, whose certificate ends in 2060, and its
/// private key.
const authority = hex("" ++
    "3082019c30820142a003020102021041434343434343434343434343434343300a06082a8648ce3d040302302d31173015060355040a0c0e5465737420417574" ++
    "686f726974793112301006035504030c095465737420526f6f743020170d3236303130313030303030305a180f32303630303130313030303030305a302d3117" ++
    "3015060355040a0c0e5465737420417574686f726974793112301006035504030c095465737420526f6f743059301306072a8648ce3d020106082a8648ce3d03" ++
    "0107034200045dfd2243b6696e74e9229328f6cab211a53a637e7dba35636d0dd025e50c681413bdc606e6186a095729cba0330e0d9ec06f7ac19a6ba2958590" ++
    "72965892d04da3423040301d0603551d0e04160414aff037d89219fcca387c48271884985b68ffc0a7300f0603551d130101ff040530030101ff300e0603551d" ++
    "0f0101ff040403020204300a06082a8648ce3d0403020348003045022100abd14d53dfff568f8beb64c3ca9dd1f381e9ecfe5862ae95fc0402856fcabfac0220" ++
    "421d1fc2edc1821f4b19adcab1c688375291abac4498ee4815472be0004d1b26");
const authority_private_key = hex("" ++
    "c9edddc80ec895a04557ab2a1e1b8db3d1085b142538e9cbba63c996731c6819");

test "CERTIFICATE_REQUEST=on: a private authority answers a request, and std.crypto takes the certificate" {
    if (!@hasDecl(c, "ch_certificate_sign")) return error.SkipZigTest;
    const certificate_request = chapulin.certificate_request;
    const Certificate = std.crypto.Certificate;
    const random = [_]u8{0x4b} ** certificate_request.key_random_len;
    const noise = [_]u8{0x6e} ** certificate_request.noise_len;
    const serial = [_]u8{0x43} ** certificate_request.serial_len;
    const name = "db-1.compute.internal";
    const start = 1798275600; // 2026-12-26T09:00:00Z
    const issuer = try Certificate.parse(.{ .buffer = &authority, .index = 0 });
    for ([_]chapulin.Cpu{ .{}, .{ .constant_time_multiply = true } }) |cpu| {
        var key: chapulin.EcdsaP256Key = .{};
        defer key.wipe();
        try certificate_request.generate_key(cpu, &random, &key);
        var request_der: [256 + name.len + 4]u8 = undefined;
        const request = try certificate_request.write(cpu, &request_der, &.{ .private_key = &key.private_key, .noise = &noise, .names = &.{name} });
        var order: certificate_request.CertificateOrder = .{
            .request = request,
            .authority = &authority,
            .authority_private_key = &authority_private_key,
            .noise = &noise,
            .serial = &serial,
            .name = name,
            .not_before = start,
            .not_after = start + 60,
        };
        var der: [384 + authority.len + name.len]u8 = undefined;
        try expectEqual(der.len, certificate_request.certificate_len_max(authority.len, name.len));
        const certificate = try certificate_request.sign_certificate(cpu, &der, &order);
        const subject = try Certificate.parse(.{ .buffer = certificate, .index = 0 });
        try subject.verify(issuer, start);
        try subject.verifyHostName(name);
        try expectError(error.CertificateHostMismatch, subject.verifyHostName("db-2.compute.internal"));
        try expectError(error.CertificateExpired, subject.verify(issuer, start + 61));
        try std.testing.expectEqualSlices(u8, &key.public_key, subject.pubKey()[1..]);

        // extendedKeyUsage's value: id-kp-serverAuth, or id-kp-clientAuth for a client.
        const server_auth = hex("0603551d25040c300a06082b06010505070301");
        const client_auth = hex("0603551d25040c300a06082b06010505070302");
        try std.testing.expect(std.mem.find(u8, certificate, &server_auth) != null);
        order.purpose = .client;
        const for_client = try certificate_request.sign_certificate(cpu, &der, &order);
        try std.testing.expect(std.mem.find(u8, for_client, &client_auth) != null);
        try std.testing.expect(std.mem.find(u8, for_client, &server_auth) == null);

        try expectError(error.Cap, certificate_request.sign_certificate(cpu, der[0..100], &order));
        order.authority_private_key = &key.private_key;
        try expectError(error.Invalid, certificate_request.sign_certificate(cpu, &der, &order));
        order.authority_private_key = &authority_private_key;
        order.name = "internal";
        try expectError(error.Invalid, certificate_request.sign_certificate(cpu, &der, &order));
    }
}

test "CERTIFICATE_REQUEST=on: a root, an intermediate and a server's certificate, each taken by std.crypto" {
    if (!@hasDecl(c, "ch_ca_certificate_sign")) return error.SkipZigTest;
    const certificate_request = chapulin.certificate_request;
    const Certificate = std.crypto.Certificate;
    const cpu: chapulin.Cpu = .{ .constant_time_multiply = true };
    const noise = [_]u8{0x6e} ** certificate_request.noise_len;
    const serial = [_]u8{0x43} ** certificate_request.serial_len;
    const name = "db-1.compute.internal";
    const start = 1798275600; // 2026-12-26T09:00:00Z

    var order: certificate_request.CaCertificateOrder = .{
        .authority_private_key = &authority_private_key,
        .noise = &noise,
        .serial = &serial,
        .common_name = "Test Root",
        .not_before = start,
        .not_after = start + 3600,
    };
    var root_der: [512]u8 = undefined;
    try expectEqual(root_der.len, certificate_request.ca_certificate_len_max(0));
    const root = try certificate_request.sign_ca_certificate(cpu, &root_der, &order);
    const root_parsed = try Certificate.parse(.{ .buffer = root, .index = 0 });
    try root_parsed.verify(root_parsed, start);

    const random = [_]u8{0x4b} ** certificate_request.key_random_len;
    var key: chapulin.EcdsaP256Key = .{};
    defer key.wipe();
    try certificate_request.generate_key(cpu, &random, &key);
    var request_der: [256 + name.len + 4]u8 = undefined;
    const request = try certificate_request.write(cpu, &request_der, &.{ .private_key = &key.private_key, .noise = &noise, .names = &.{name} });

    order.authority = root;
    var der: [1024]u8 = undefined;
    try expectError(error.Invalid, certificate_request.sign_ca_certificate(cpu, &der, &order));
    order.request = request;
    try expectError(error.Invalid, certificate_request.sign_ca_certificate(cpu, &der, &order));
    order.common_name = "Test Intermediate";
    try expectError(error.Cap, certificate_request.sign_ca_certificate(cpu, der[0..100], &order));
    const intermediate = try certificate_request.sign_ca_certificate(cpu, &der, &order);
    const intermediate_parsed = try Certificate.parse(.{ .buffer = intermediate, .index = 0 });
    try intermediate_parsed.verify(root_parsed, start);
    try std.testing.expectEqualStrings("Test Intermediate", intermediate_parsed.commonName());

    var leaf_der: [1024]u8 = undefined;
    const leaf = try certificate_request.sign_certificate(cpu, &leaf_der, &.{
        .request = request,
        .authority = intermediate,
        .authority_private_key = &key.private_key,
        .noise = &noise,
        .serial = &serial,
        .name = name,
        .not_before = start,
        .not_after = start + 3600,
    });
    const leaf_parsed = try Certificate.parse(.{ .buffer = leaf, .index = 0 });
    try leaf_parsed.verify(intermediate_parsed, start);
    try expectError(error.CertificateIssuerMismatch, leaf_parsed.verify(root_parsed, start));
}
