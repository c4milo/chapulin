//! XChaCha20-Poly1305 for data a program stores (docs/decisions.md 362): a seal and an open under a
//! 24-byte nonce the caller draws at random for each message. xchacha20.h's two ch_xchacha20_
//! calls do the work, in an object built with XCHACHA20=on, and chapulin.zig declares this file as
//! chapulin.xchacha20. It sits in a file of its own for the reason chapulin_dnssec.zig does.
//! docs/zig.md is the reference.
const chapulin = @import("chapulin.zig");
const c = chapulin.c;

const has_xchacha20 = @hasDecl(c, "ch_xchacha20_poly1305_seal");

/// CH_XCHACHA20_KEY_LEN, CH_XCHACHA20_NONCE_LEN and CH_XCHACHA20_TAG_LEN.
pub const key_len = if (has_xchacha20) c.CH_XCHACHA20_KEY_LEN else @compileError("chapulin.xchacha20.key_len needs XCHACHA20=on");
pub const nonce_len = if (has_xchacha20) c.CH_XCHACHA20_NONCE_LEN else @compileError("chapulin.xchacha20.nonce_len needs XCHACHA20=on");
pub const tag_len = if (has_xchacha20) c.CH_XCHACHA20_TAG_LEN else @compileError("chapulin.xchacha20.tag_len needs XCHACHA20=on");

/// What seal takes: the key, a nonce that no other message under the key has, the bytes the tag
/// covers and that stay in clear, and the message.
pub const SealOptions = if (has_xchacha20) struct {
    key: *const [key_len]u8,
    nonce: *const [nonce_len]u8,
    aad: []const u8 = "",
    plaintext: []const u8,
} else @compileError("chapulin.xchacha20.SealOptions needs XCHACHA20=on");

/// ch_xchacha20_poly1305_seal: the ciphertext of the message, in ciphertext, and its tag, in tag.
/// ciphertext is as long as the message, and may be the message itself. error.Invalid for a Cpu the
/// object refuses, a message longer than the cipher allows, or a ciphertext of another length.
pub const seal = if (has_xchacha20) seal_of else @compileError("chapulin.xchacha20.seal needs XCHACHA20=on");
fn seal_of(cpu: chapulin.Cpu, ciphertext: []u8, tag: *[tag_len]u8, options: *const SealOptions) error{Invalid}!void {
    if (ciphertext.len != options.plaintext.len) return error.Invalid;
    return chapulin.from_code(error{Invalid}, c.ch_xchacha20_poly1305_seal(
        chapulin.cpu_bits(cpu),
        options.key,
        options.nonce,
        options.aad.ptr,
        options.aad.len,
        options.plaintext.ptr,
        options.plaintext.len,
        ciphertext.ptr,
        tag,
    ));
}

/// What open takes: the key, the nonce and the aad the seal took, the ciphertext and its tag.
pub const OpenOptions = if (has_xchacha20) struct {
    key: *const [key_len]u8,
    nonce: *const [nonce_len]u8,
    aad: []const u8 = "",
    ciphertext: []const u8,
    tag: *const [tag_len]u8,
} else @compileError("chapulin.xchacha20.OpenOptions needs XCHACHA20=on");

/// ch_xchacha20_poly1305_open: the message, in plaintext, which is as long as the ciphertext and may
/// be the ciphertext itself. error.Auth when a byte of any input is not the seal's, and then
/// plaintext holds zeros. error.Invalid for what seal refuses; a plaintext of another length is then
/// as it was.
pub const open = if (has_xchacha20) open_of else @compileError("chapulin.xchacha20.open needs XCHACHA20=on");
fn open_of(cpu: chapulin.Cpu, plaintext: []u8, options: *const OpenOptions) error{ Auth, Invalid }!void {
    if (plaintext.len != options.ciphertext.len) return error.Invalid;
    return chapulin.from_code(error{ Auth, Invalid }, c.ch_xchacha20_poly1305_open(
        chapulin.cpu_bits(cpu),
        options.key,
        options.nonce,
        options.aad.ptr,
        options.aad.len,
        options.ciphertext.ptr,
        options.ciphertext.len,
        options.tag,
        plaintext.ptr,
    ));
}
