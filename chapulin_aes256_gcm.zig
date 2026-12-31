//! AES-256-GCM under a 32-byte nonce, for a file format that names this AEAD (NIST SP 800-38D,
//! docs/decisions.md 371). Draw the nonce at random for each message. A program that chooses its own
//! format takes chapulin.xchacha20, which needs no AES instructions. aes256_gcm.h's calls do the
//! work, in an object built with SUITE=aesgcm AES256_GCM=on. docs/zig.md is the reference.
const chapulin = @import("chapulin.zig");
const c = chapulin.c;

const has_calls = @hasDecl(c, "ch_aes256_gcm_seal");

/// CH_AES256_GCM_KEY_LEN, CH_AES256_GCM_NONCE_LEN and CH_AES256_GCM_TAG_LEN.
pub const key_len = if (has_calls) c.CH_AES256_GCM_KEY_LEN else @compileError("chapulin.aes256_gcm.key_len needs AES256_GCM=on");
pub const nonce_len = if (has_calls) c.CH_AES256_GCM_NONCE_LEN else @compileError("chapulin.aes256_gcm.nonce_len needs AES256_GCM=on");
pub const tag_len = if (has_calls) c.CH_AES256_GCM_TAG_LEN else @compileError("chapulin.aes256_gcm.tag_len needs AES256_GCM=on");

/// What seal takes: a key, a nonce that no other message under this key takes, the bytes the tag covers
/// and that stay in clear, and the message.
pub const SealOptions = if (has_calls) struct {
    key: *const [key_len]u8,
    nonce: *const [nonce_len]u8,
    aad: []const u8 = "",
    plaintext: []const u8,
} else @compileError("chapulin.aes256_gcm.SealOptions needs AES256_GCM=on");

/// ch_aes256_gcm_seal: the ciphertext of the message, in ciphertext, and its tag, in tag.
/// ciphertext is as long as the message, and may be the message itself. error.Invalid for a Cpu the
/// object refuses or without constant_time_aes, a message or an aad longer than
/// CH_AES256_GCM_LEN_MAX, or a ciphertext of another length.
pub const seal = if (has_calls) seal_of else @compileError("chapulin.aes256_gcm.seal needs AES256_GCM=on");
fn seal_of(cpu: chapulin.Cpu, ciphertext: []u8, tag: *[tag_len]u8, options: *const SealOptions) error{Invalid}!void {
    if (ciphertext.len != options.plaintext.len) return error.Invalid;
    return chapulin.from_code(error{Invalid}, c.ch_aes256_gcm_seal(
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
pub const OpenOptions = if (has_calls) struct {
    key: *const [key_len]u8,
    nonce: *const [nonce_len]u8,
    aad: []const u8 = "",
    ciphertext: []const u8,
    tag: *const [tag_len]u8,
} else @compileError("chapulin.aes256_gcm.OpenOptions needs AES256_GCM=on");

/// ch_aes256_gcm_open: the message, in plaintext, which is as long as the ciphertext and may
/// be the ciphertext itself. error.Auth when a byte of any input is not the seal's, and then
/// plaintext holds zeros. error.Invalid for what seal refuses; a plaintext of another length is then
/// as it was.
pub const open = if (has_calls) open_of else @compileError("chapulin.aes256_gcm.open needs AES256_GCM=on");
fn open_of(cpu: chapulin.Cpu, plaintext: []u8, options: *const OpenOptions) error{ Auth, Invalid }!void {
    if (plaintext.len != options.ciphertext.len) return error.Invalid;
    return chapulin.from_code(error{ Auth, Invalid }, c.ch_aes256_gcm_open(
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
