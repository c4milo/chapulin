//! What a program needs to ask an authority for a P-256 certificate (docs/decisions.md 363): a new
//! key pair, the PEM file of its private key, and a certificate request. The three C calls
//! certificate_request.h declares do the work, in an object built with CERTIFICATE_REQUEST=on, and
//! chapulin.zig declares this file as chapulin.certificate_request. No output of a call may overlap
//! an input of it. docs/zig.md is the reference.
const chapulin = @import("chapulin.zig");
const c = chapulin.c;

const has_requests = @hasDecl(c, "ch_certificate_request_write");

/// CH_P256_KEY_RANDOM_LEN, CH_P256_KEY_PEM_LEN, CH_CERTIFICATE_REQUEST_NOISE_LEN,
/// CH_CERTIFICATE_REQUEST_NAMES_MAX and CH_DNS_NAME_LEN_MAX.
pub const key_random_len = if (has_requests) c.CH_P256_KEY_RANDOM_LEN else @compileError("chapulin.certificate_request.key_random_len needs CERTIFICATE_REQUEST=on");
pub const key_pem_len = if (has_requests) c.CH_P256_KEY_PEM_LEN else @compileError("chapulin.certificate_request.key_pem_len needs CERTIFICATE_REQUEST=on");
pub const noise_len = if (has_requests) c.CH_CERTIFICATE_REQUEST_NOISE_LEN else @compileError("chapulin.certificate_request.noise_len needs CERTIFICATE_REQUEST=on");
pub const names_max = if (has_requests) c.CH_CERTIFICATE_REQUEST_NAMES_MAX else @compileError("chapulin.certificate_request.names_max needs CERTIFICATE_REQUEST=on");
pub const name_len_max = if (has_requests) c.CH_DNS_NAME_LEN_MAX else @compileError("chapulin.certificate_request.name_len_max needs CERTIFICATE_REQUEST=on");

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

/// CH_CERTIFICATE_REQUEST_ROOM: the bytes that hold a request of names_count names, names_len bytes
/// together.
pub const room = if (has_requests) room_of else @compileError("chapulin.certificate_request.room needs CERTIFICATE_REQUEST=on");
fn room_of(names_len: usize, names_count: usize) usize {
    return c.CH_CERTIFICATE_REQUEST_ROOM(names_len, names_count);
}

/// What write takes: the private key, noise_len random bytes that the caller drew for this call
/// alone and keeps secret, and the names, as "example.com" or "*.example.com".
pub const WriteOptions = if (has_requests) struct {
    private_key: *const [32]u8,
    noise: *const [noise_len]u8,
    names: []const []const u8,
} else @compileError("chapulin.certificate_request.WriteOptions needs CERTIFICATE_REQUEST=on");

/// ch_certificate_request_write: the DER of a request for a certificate of the key and the names,
/// signed with the key. It is the start of der that the call filled, and room gives a length that
/// fits. error.Cap for a der that is too short. error.Invalid for a Cpu the object refuses, a key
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
