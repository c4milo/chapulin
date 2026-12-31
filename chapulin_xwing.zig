//! X-Wing, the key encapsulation mechanism that combines ML-KEM-768 and X25519
//! (draft-connolly-cfrg-xwing-kem-10, docs/decisions.md 370). draft-ietf-hpke-pq names it MLKEM768-X25519. The
//! holder of an encapsulation key sends a shared secret that stays unknown unless both mechanisms are
//! broken. xwing.h's calls do the work, in an object built with XWING=on. docs/zig.md is the
//! reference.
const chapulin = @import("chapulin.zig");
const c = chapulin.c;

const has_calls = @hasDecl(c, "ch_xwing_encapsulate");

/// CH_XWING_DECAPSULATION_KEY_LEN and the other lengths of xwing.h.
pub const decapsulation_key_len = if (has_calls) c.CH_XWING_DECAPSULATION_KEY_LEN else @compileError("chapulin.xwing.decapsulation_key_len needs XWING=on");
pub const encapsulation_key_len = if (has_calls) c.CH_XWING_ENCAPSULATION_KEY_LEN else @compileError("chapulin.xwing.encapsulation_key_len needs XWING=on");
pub const ciphertext_len = if (has_calls) c.CH_XWING_CIPHERTEXT_LEN else @compileError("chapulin.xwing.ciphertext_len needs XWING=on");
pub const shared_secret_len = if (has_calls) c.CH_XWING_SHARED_SECRET_LEN else @compileError("chapulin.xwing.shared_secret_len needs XWING=on");
pub const random_len = if (has_calls) c.CH_XWING_RANDOM_LEN else @compileError("chapulin.xwing.random_len needs XWING=on");

/// ch_xwing_encapsulation_key: the public key of decapsulation_key, which is 32 bytes from a strong
/// random source. error.Invalid for a Cpu the object refuses.
pub const encapsulation_key = if (has_calls) encapsulation_key_of else @compileError("chapulin.xwing.encapsulation_key needs XWING=on");
fn encapsulation_key_of(cpu: chapulin.Cpu, public: *[encapsulation_key_len]u8, decapsulation_key: *const [decapsulation_key_len]u8) error{Invalid}!void {
    return chapulin.from_code(error{Invalid}, c.ch_xwing_encapsulation_key(chapulin.cpu_bits(cpu), public, decapsulation_key));
}

/// ch_xwing_encapsulate: a new shared secret, and the ciphertext that gives it to the holder of the
/// decapsulation key. random is new bytes from a strong random source: wipe them after the call, and
/// never use them twice. error.Invalid for a key that no key pair has, and then both outputs hold
/// zeros, or for a Cpu the object refuses.
pub const encapsulate = if (has_calls) encapsulate_of else @compileError("chapulin.xwing.encapsulate needs XWING=on");
fn encapsulate_of(cpu: chapulin.Cpu, ciphertext: *[ciphertext_len]u8, shared_secret: *[shared_secret_len]u8, public: *const [encapsulation_key_len]u8, random: *const [random_len]u8) error{Invalid}!void {
    return chapulin.from_code(error{Invalid}, c.ch_xwing_encapsulate(chapulin.cpu_bits(cpu), ciphertext, shared_secret, public, random));
}

/// ch_xwing_decapsulate: the shared secret of ciphertext. A ciphertext for another key gives another
/// secret and no error, so the AEAD that takes the secret refuses the message. error.Invalid for a
/// ciphertext that no encapsulation makes, and then shared_secret holds zeros, or for a Cpu the object
/// refuses.
pub const decapsulate = if (has_calls) decapsulate_of else @compileError("chapulin.xwing.decapsulate needs XWING=on");
fn decapsulate_of(cpu: chapulin.Cpu, shared_secret: *[shared_secret_len]u8, ciphertext: *const [ciphertext_len]u8, decapsulation_key: *const [decapsulation_key_len]u8) error{Invalid}!void {
    return chapulin.from_code(error{Invalid}, c.ch_xwing_decapsulate(chapulin.cpu_bits(cpu), shared_secret, ciphertext, decapsulation_key));
}
