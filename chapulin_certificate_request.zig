//! What a program needs to ask an authority for a P-256 certificate (docs/decisions.md 363): a new
//! key pair, the PEM file of its private key, and a certificate request. And what a program needs to
//! be a private authority itself (docs/decisions.md 364 and 369): the authority's own certificates,
//! and the certificate that answers a request. The five C calls certificate_request.h declares do
//! the work, in an object built with CERTIFICATE_REQUEST=on, and chapulin.zig declares this file as
//! chapulin.certificate_request. No output of a call may overlap an input of it. docs/zig.md is the
//! reference.
const chapulin = @import("chapulin.zig");
const c = chapulin.c;

const has_requests = @hasDecl(c, "ch_certificate_request_write");

/// CH_P256_KEY_RANDOM_LEN, CH_P256_KEY_PEM_LEN, CH_CERTIFICATE_REQUEST_NOISE_LEN,
/// CH_CERTIFICATE_REQUEST_NAMES_MAX, CH_DNS_NAME_LEN_MAX, CH_CERTIFICATE_SERIAL_LEN,
/// CH_CERTIFICATE_AUTHORITY_LEN_MAX and CH_CA_NAME_LEN_MAX.
pub const key_random_len = if (has_requests) c.CH_P256_KEY_RANDOM_LEN else @compileError("chapulin.certificate_request.key_random_len needs CERTIFICATE_REQUEST=on");
pub const key_pem_len = if (has_requests) c.CH_P256_KEY_PEM_LEN else @compileError("chapulin.certificate_request.key_pem_len needs CERTIFICATE_REQUEST=on");
pub const noise_len = if (has_requests) c.CH_CERTIFICATE_REQUEST_NOISE_LEN else @compileError("chapulin.certificate_request.noise_len needs CERTIFICATE_REQUEST=on");
pub const names_max = if (has_requests) c.CH_CERTIFICATE_REQUEST_NAMES_MAX else @compileError("chapulin.certificate_request.names_max needs CERTIFICATE_REQUEST=on");
pub const name_len_max = if (has_requests) c.CH_DNS_NAME_LEN_MAX else @compileError("chapulin.certificate_request.name_len_max needs CERTIFICATE_REQUEST=on");
pub const serial_len = if (has_requests) c.CH_CERTIFICATE_SERIAL_LEN else @compileError("chapulin.certificate_request.serial_len needs CERTIFICATE_REQUEST=on");
pub const authority_len_max = if (has_requests) c.CH_CERTIFICATE_AUTHORITY_LEN_MAX else @compileError("chapulin.certificate_request.authority_len_max needs CERTIFICATE_REQUEST=on");
pub const ca_name_len_max = if (has_requests) c.CH_CA_NAME_LEN_MAX else @compileError("chapulin.certificate_request.ca_name_len_max needs CERTIFICATE_REQUEST=on");

/// ch_p256_key_generate: a new key pair, in key, from random bytes that the caller drew from a strong
/// source for this key alone and wipes after the call. error.Invalid for a Cpu the object refuses,
/// or random bytes that hold no key, as a source that wrote nothing gives. key then holds zeros.
pub const generate_key = if (has_requests) generate_key_of else @compileError("chapulin.certificate_request.generate_key needs CERTIFICATE_REQUEST=on");
fn generate_key_of(cpu: chapulin.Cpu, random: *const [key_random_len]u8, key: *chapulin.EcdsaP256Key) error{Invalid}!void {
    return chapulin.from_code(error{Invalid}, c.ch_p256_key_generate(chapulin.cpu_bits(cpu), random, &key.private_key, &key.public_key));
}

/// ch_p256_key_to_pem: the PEM file of a private key, in pem, which is as secret as the key.
/// EcdsaP256Key.init_from_pem reads it back. error.Invalid for a Cpu the object refuses or a scalar out of range,
/// and pem then holds zeros.
pub const key_to_pem = if (has_requests) key_to_pem_of else @compileError("chapulin.certificate_request.key_to_pem needs CERTIFICATE_REQUEST=on");
fn key_to_pem_of(cpu: chapulin.Cpu, private_key: *const [32]u8, pem: *[key_pem_len]u8) error{Invalid}!void {
    return chapulin.from_code(error{Invalid}, c.ch_p256_key_to_pem(chapulin.cpu_bits(cpu), private_key, pem));
}

/// CH_CERTIFICATE_REQUEST_LEN_MAX: the bytes that hold a request of names_count names, names_len bytes
/// together.
pub const request_len_max = if (has_requests) request_len_max_of else @compileError("chapulin.certificate_request.request_len_max needs CERTIFICATE_REQUEST=on");
fn request_len_max_of(names_len: usize, names_count: usize) usize {
    return c.CH_CERTIFICATE_REQUEST_LEN_MAX(names_len, names_count);
}

/// What write takes: the private key, noise_len random bytes that the caller drew for this call
/// alone and keeps secret, and the names, as "example.com" or "*.example.com".
pub const WriteOptions = if (has_requests) struct {
    private_key: *const [32]u8,
    noise: *const [noise_len]u8,
    names: []const []const u8,
} else @compileError("chapulin.certificate_request.WriteOptions needs CERTIFICATE_REQUEST=on");

/// ch_certificate_request_write: the DER of a request for a certificate of the key and the names,
/// signed with the key. It is the start of der that the call filled, and request_len_max
/// gives a length that fits. error.Cap for a der that is too short. error.Invalid for a Cpu the object refuses, a key
/// out of range, a noise of zeros alone, no name, more than names_max, or a name
/// certificate_request.h refuses.
pub const write = if (has_requests) write_of else @compileError("chapulin.certificate_request.write needs CERTIFICATE_REQUEST=on");
fn write_of(cpu: chapulin.Cpu, der: []u8, options: *const WriteOptions) error{ Cap, Invalid }![]const u8 {
    if (options.names.len > names_max) return error.Invalid;
    var names: [names_max]c.ch_dns_name = undefined;
    for (options.names, names[0..options.names.len]) |name, *entry| entry.* = .{ .name = name.ptr, .len = name.len };
    var der_len: usize = 0;
    try chapulin.from_code(error{ Cap, Invalid }, c.ch_certificate_request_write(
        chapulin.cpu_bits(cpu),
        options.private_key,
        options.noise,
        &names,
        options.names.len,
        der.ptr,
        der.len,
        &der_len,
    ));
    return der[0..der_len];
}

/// CH_CERTIFICATE_LEN_MAX: the longest certificate for a name of name_len bytes under an authority
/// certificate of authority_len bytes.
pub const certificate_len_max = if (has_requests) certificate_len_max_of else @compileError("chapulin.certificate_request.certificate_len_max needs CERTIFICATE_REQUEST=on");
fn certificate_len_max_of(authority_len: usize, name_len: usize) usize {
    return c.CH_CERTIFICATE_LEN_MAX(authority_len, name_len);
}

/// What a certificate authenticates (RFC 5280 section 4.2.1.12): a TLS server, or a TLS client
/// that presents it to a server.
pub const Purpose = enum { server, client };

/// ch_certificate_order: the DER of the request and of the authority's certificate, the authority's
/// private key, noise_len random bytes and serial_len more that the caller drew for this call
/// alone, the noise secret, the one name of the certificate, and the first and the last second of
/// its validity, since 1970-01-01T00:00:00Z, and the purpose, a server's unless the caller sets it.
pub const CertificateOrder = if (has_requests) struct {
    request: []const u8,
    authority: []const u8,
    authority_private_key: *const [32]u8,
    noise: *const [noise_len]u8,
    serial: *const [serial_len]u8,
    name: []const u8,
    not_before: u64,
    not_after: u64,
    purpose: Purpose = .server,
} else @compileError("chapulin.certificate_request.CertificateOrder needs CERTIFICATE_REQUEST=on");

/// ch_certificate_sign: the DER of the certificate that answers the request, signed by the
/// authority. It is the start of der that the call filled, and certificate_len_max gives a length
/// that fits. The call takes the public key alone from the request, so the caller decides which
/// requester gets which name. error.Cap for a der that is too short. error.Invalid for what
/// certificate_request.h refuses: a request whose signature does not verify and an authority
/// certificate that is not the private key's, among others.
pub const sign_certificate = if (has_requests) sign_certificate_of else @compileError("chapulin.certificate_request.sign_certificate needs CERTIFICATE_REQUEST=on");
fn sign_certificate_of(cpu: chapulin.Cpu, der: []u8, order: *const CertificateOrder) error{ Cap, Invalid }![]const u8 {
    const passed: c.ch_certificate_order = .{
        .request = order.request.ptr,
        .request_len = order.request.len,
        .authority = order.authority.ptr,
        .authority_len = order.authority.len,
        .authority_priv = order.authority_private_key,
        .noise = order.noise,
        .serial = order.serial,
        .name = .{ .name = order.name.ptr, .len = order.name.len },
        .not_before = order.not_before,
        .not_after = order.not_after,
        .purpose = switch (order.purpose) {
            .server => c.CH_CERTIFICATE_PURPOSE_SERVER,
            .client => c.CH_CERTIFICATE_PURPOSE_CLIENT,
        },
    };
    var der_len: usize = 0;
    try chapulin.from_code(error{ Cap, Invalid }, c.ch_certificate_sign(chapulin.cpu_bits(cpu), &passed, der.ptr, der.len, &der_len));
    return der[0..der_len];
}

/// CH_CA_CERTIFICATE_LEN_MAX: the longest certificate of a CA under an authority certificate of
/// authority_len bytes, 0 for a root.
pub const ca_certificate_len_max = if (has_requests) ca_certificate_len_max_of else @compileError("chapulin.certificate_request.ca_certificate_len_max needs CERTIFICATE_REQUEST=on");
fn ca_certificate_len_max_of(authority_len: usize) usize {
    return c.CH_CA_CERTIFICATE_LEN_MAX(authority_len);
}

/// ch_ca_certificate_order: the DER of the request and of the root's certificate, both null for a
/// root, the root's private key, noise_len random bytes and serial_len more that the caller drew for
/// this call alone, the noise secret, the CA's name in printable ASCII, and the first and the last
/// second of its validity, since 1970-01-01T00:00:00Z.
pub const CaCertificateOrder = if (has_requests) struct {
    request: ?[]const u8 = null,
    authority: ?[]const u8 = null,
    authority_private_key: *const [32]u8,
    noise: *const [noise_len]u8,
    serial: *const [serial_len]u8,
    common_name: []const u8,
    not_before: u64,
    not_after: u64,
} else @compileError("chapulin.certificate_request.CaCertificateOrder needs CERTIFICATE_REQUEST=on");

/// ch_ca_certificate_sign: the DER of a CA's certificate, a root that signs itself or an intermediate
/// for the key of the request. It is the start of der that the call filled, and
/// ca_certificate_len_max gives a length that fits. sign_certificate takes either one as its
/// authority. The caller decides which requester becomes a CA. error.Cap for a der that is too
/// short. error.Invalid for what certificate_request.h refuses: a request or an authority without
/// the other, and an authority that admits no intermediate, among others.
pub const sign_ca_certificate = if (has_requests) sign_ca_certificate_of else @compileError("chapulin.certificate_request.sign_ca_certificate needs CERTIFICATE_REQUEST=on");
fn sign_ca_certificate_of(cpu: chapulin.Cpu, der: []u8, order: *const CaCertificateOrder) error{ Cap, Invalid }![]const u8 {
    const passed: c.ch_ca_certificate_order = .{
        .request = if (order.request) |request| request.ptr else null,
        .request_len = if (order.request) |request| request.len else 0,
        .authority = if (order.authority) |authority| authority.ptr else null,
        .authority_len = if (order.authority) |authority| authority.len else 0,
        .authority_priv = order.authority_private_key,
        .noise = order.noise,
        .serial = order.serial,
        .common_name = order.common_name.ptr,
        .common_name_len = order.common_name.len,
        .not_before = order.not_before,
        .not_after = order.not_after,
    };
    var der_len: usize = 0;
    try chapulin.from_code(error{ Cap, Invalid }, c.ch_ca_certificate_sign(chapulin.cpu_bits(cpu), &passed, der.ptr, der.len, &der_len));
    return der[0..der_len];
}
