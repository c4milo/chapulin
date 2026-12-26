//! The PEM files of the Zig API: a certificate chain and its P-256, RSA and ML-DSA-87 private
//! keys, a client's CA bundle, and a server's CRLs. The C calls that pem_files.h declares decode
//! them, and chapulin.zig declares the values as chapulin.Chain, chapulin.EcdsaP256Key,
//! chapulin.RsaKey, chapulin.MlDsa87Key, chapulin.Anchors and chapulin.Crls. A chain, a bundle
//! and a file of CRLs decode into buffers the caller places and sizes, and each value names the
//! entries the C call filled. A key decodes into the value's own storage. It sits in a file of its own
//! because chapulin.zig stands near the 500-line cap CLAUDE.md sets and make lint-size holds.
//! docs/zig.md is the reference.
const std = @import("std");
const chapulin = @import("chapulin.zig");
const c = chapulin.c;

const has_server = @hasField(c.ch_cfg, "srv");
const has_webpki = @hasField(c.ch_cfg, "anchors");
const has_cpu = @hasField(c.ch_cfg, "cpu");
// The identity calls each server role's object and each TRUST=webpki object
// exports: the chain call, the P-256 and RSA key calls outside
// PROFILE=cnsa2, and the ML-DSA-87 one in a host server object, a
// PROFILE=cnsa2 server and every raw-mldsa and ca-mldsa client
// (docs/decisions.md 162, 180, 184, 257 and 295).
const has_chain = @hasDecl(c, "ch_chain_from_pem");
const has_p256_key = @hasDecl(c, "ch_p256_key_from_pem");
const has_rsa_key = @hasDecl(c, "ch_rsa_key_from_pem");
const has_mldsa_key = @hasDecl(c, "ch_mldsa_key_from_pem");
// A TRUST=webpki server's CRL call (docs/decisions.md 262).
const has_crls = @hasDecl(c, "ch_crls_from_pem");
// A raw-rsa or ca-rsa client signs with an RSA key that no PEM call of its
// object decodes. A device object's key is n and d alone (rsa_key.h), which
// RsaKey.init writes.
const has_client_rsa = @hasField(c.ch_cfg, "client_rsa_pss");
const has_device_rsa_key = has_client_rsa and !@hasField(c.ch_rsa_priv, "p");

/// A server's or a TRUST=webpki client's certificate chain, decoded from a PEM file by
/// ch_chain_from_pem into the caller's buffers. certs is the start of the caller's slices that the call filled. Each slice points into
/// the caller's DER buffer. So both buffers stay where from_pem filled them for as long as a session
/// uses certs.
pub const Chain = if (has_chain) struct {
    /// The certificates' DER, end-entity first, as the identities' chain fields take them.
    certs: []const []const u8 = &.{},

    /// ch_chain_from_pem: one or more CERTIFICATE blocks, end-entity first, into der and slices.
    /// error.Invalid for a file pem_files.h refuses, for DER over der.len bytes, and for more
    /// blocks than slices.len or 255. The C call writes its entries into an array on this call's
    /// stack, 255 of them at the C cap, and from_pem copies each entry's DER slice into slices.
    pub fn from_pem(pem: []const u8, der: []u8, slices: [][]const u8) error{Invalid}!@This() {
        var entries: [255]c.ch_cert = undefined;
        var count: u8 = 0;
        try chapulin.from_code(error{Invalid}, c.ch_chain_from_pem(pem.ptr, pem.len, der.ptr, der.len, &entries, @min(slices.len, entries.len), &count));
        for (entries[0..count], slices[0..count]) |entry, *slice| slice.* = entry.der[0..entry.len];
        return .{ .certs = slices[0..count] };
    }

    /// The end-entity certificate's DER, which EcdsaP256Key.init_from_pem holds the key to.
    pub fn leaf(self: @This()) []const u8 {
        if (self.certs.len == 0) return &.{};
        return self.certs[0];
    }
} else @compileError("Chain needs TRUST=webpki, or ROLE=server or ROLE=both");

/// A P-256 private key, decoded from a PEM file by ch_p256_key_from_pem: the scalar and its point,
/// which EcdsaP256Identity.private_key and public_key point at. The scalar is a secret: wipe zeroes
/// it once no session uses it. The program wipes the key file's text after init_from_pem returns, on
/// success and on error.
pub const EcdsaP256Key = if (has_p256_key) struct {
    private_key: [32]u8 = undefined,
    public_key: [64]u8 = undefined,

    /// ch_p256_key_from_pem: one PRIVATE KEY (PKCS #8) or EC PRIVATE KEY (SEC 1) block that holds
    /// a P-256 key. leaf, the end-entity certificate's DER, carries the key's point, and null reads
    /// the key alone, for a key that has no certificate yet. An EC PARAMETERS block that names
    /// prime256v1 may come before an EC PRIVATE KEY block. cpu is the value a session's cpu option
    /// takes, in a host object alone, where null is refused. error.Invalid for a cpu, a file or a
    /// leaf that pem_files.h refuses, and both fields are then zero.
    pub fn init_from_pem(self: *@This(), cpu: if (has_cpu) ?chapulin.Cpu else void, pem: []const u8, leaf: ?[]const u8) error{Invalid}!void {
        const bits: u32 = if (has_cpu) chapulin.cpu_bits(cpu) else 0;
        const leaf_ptr: ?[*]const u8 = if (leaf) |der| der.ptr else null;
        return chapulin.from_code(error{Invalid}, c.ch_p256_key_from_pem(bits, pem.ptr, pem.len, leaf_ptr, if (leaf) |der| der.len else 0, &self.private_key, &self.public_key));
    }

    /// Writes zero over the scalar, through a write the compiler keeps.
    pub fn wipe(self: *@This()) void {
        std.crypto.secureZero(u8, &self.private_key);
    }
} else @compileError("EcdsaP256Key needs TRUST=webpki, or ROLE=server or ROLE=both outside PROFILE=cnsa2");

/// An RSA private key, decoded from a PEM file by ch_rsa_key_from_pem, or in a device object
/// written from its two integers by init, which RsaPssIdentity.private_key points at. public_key
/// returns its modulus, which RsaPssIdentity.public_key takes. The key's integers are secrets:
/// wipe zeroes them once no session uses the key. The program wipes the key file's text after
/// init_from_pem returns, on success and on error.
pub const RsaKey = if (has_rsa_key or has_client_rsa) struct {
    /// The bytes of the C key, a ch_rsa_priv (rsa_sign.h). The API promises nothing about them.
    bytes: [@sizeOf(c.ch_rsa_priv)]u8 align(@alignOf(c.ch_rsa_priv)) = undefined,

    /// ch_rsa_key_from_pem: one PRIVATE KEY block, a PKCS #8 PrivateKeyInfo of rsaEncryption that
    /// holds a two-prime key with the public exponent 65537. leaf, the end-entity certificate's
    /// DER, carries the modulus. cpu is the value a session's cpu option takes, in a host object
    /// alone, where null is refused. The call signs once with the key and verifies the signature
    /// under the leaf's key. error.Invalid for a cpu, a file, a leaf or a key that pem_files.h
    /// refuses, and every byte of the key is then zero.
    pub const init_from_pem = if (has_rsa_key) init_from_pem_of else @compileError("RsaKey.init_from_pem needs TRUST=webpki, or ROLE=server or ROLE=both outside PROFILE=cnsa2");

    fn init_from_pem_of(self: *@This(), cpu: if (has_cpu) ?chapulin.Cpu else void, pem: []const u8, leaf: []const u8) error{Invalid}!void {
        const bits: u32 = if (has_cpu) chapulin.cpu_bits(cpu) else 0;
        return chapulin.from_code(error{Invalid}, c.ch_rsa_key_from_pem(bits, pem.ptr, pem.len, leaf.ptr, leaf.len, self.c_key_mut()));
    }

    /// A device object's key, the two integers rsa_key.h names: the modulus n and the private
    /// exponent d, each big-endian. It copies n to the key's n, and d to the key's d with zero
    /// bytes before it to n.len bytes, and sets n_len. error.Invalid, with every byte of the key
    /// zero, for an n longer than the key's buffer or a d longer than n. A session's init holds the
    /// key to rsa_key.h's other rules (cfg.h).
    pub const init = if (has_device_rsa_key) init_of else @compileError("RsaKey.init needs TRUST=raw-rsa or TRUST=ca-rsa");

    fn init_of(self: *@This(), n: []const u8, d: []const u8) error{Invalid}!void {
        self.bytes = std.mem.zeroes(@TypeOf(self.bytes));
        const key = self.c_key_mut();
        if (n.len > key.n.len or d.len > n.len) return error.Invalid;
        @memcpy(key.n[0..n.len], n);
        @memcpy(key.d[n.len - d.len .. n.len], d);
        key.n_len = n.len;
    }

    /// The modulus, big-endian, n_len bytes of the key's n: what RsaPssIdentity.public_key
    /// takes. It points into self, so self stays where init_from_pem filled it.
    pub fn public_key(self: *const @This()) []const u8 {
        const key = self.c_key();
        return key.n[0..key.n_len];
    }

    /// Writes zero over the whole key, through a write the compiler keeps.
    pub fn wipe(self: *@This()) void {
        std.crypto.secureZero(u8, &self.bytes);
    }

    /// The C key the bytes are, which ch_cfg's srv.rsa_pss.priv or client_rsa_pss.priv points at.
    pub fn c_key(self: *const @This()) *const c.ch_rsa_priv {
        return @ptrCast(&self.bytes);
    }

    fn c_key_mut(self: *@This()) *c.ch_rsa_priv {
        return @ptrCast(&self.bytes);
    }
} else @compileError("RsaKey needs TRUST=webpki, TRUST=raw-rsa or TRUST=ca-rsa, or ROLE=server or ROLE=both outside PROFILE=cnsa2");

/// An ML-DSA-87 key pair, expanded from a PEM file's 32-byte seed by ch_mldsa_key_from_pem:
/// the secret and public keys MlDsa87Identity.private_key and public_key point at. The secret
/// key is a secret: wipe zeroes it once no session uses it.
pub const MlDsa87Key = if (has_mldsa_key) struct {
    private_key: [4896]u8 = undefined,
    public_key: [2592]u8 = undefined,

    /// ch_mldsa_key_from_pem: one PRIVATE KEY block, a PKCS #8 OneAsymmetricKey of
    /// id-ml-dsa-87 in the seed form or the both form. leaf, the end-entity certificate's DER,
    /// carries the public key. cpu is the value a session's cpu option takes, in a host object
    /// alone, where null is refused. error.Invalid for a cpu, a file or a leaf that pem_files.h
    /// refuses, and both fields are then zero.
    pub fn init_from_pem(self: *@This(), cpu: if (has_cpu) ?chapulin.Cpu else void, pem: []const u8, leaf: []const u8) error{Invalid}!void {
        const bits: u32 = if (has_cpu) chapulin.cpu_bits(cpu) else 0;
        return chapulin.from_code(error{Invalid}, c.ch_mldsa_key_from_pem(bits, pem.ptr, pem.len, leaf.ptr, leaf.len, &self.private_key, &self.public_key));
    }

    /// Writes zero over the secret key, through a write the compiler keeps.
    pub fn wipe(self: *@This()) void {
        std.crypto.secureZero(u8, &self.private_key);
    }
} else @compileError("MlDsa87Key needs a host server object, PROFILE=cnsa2 with ROLE=server, or TRUST=raw-mldsa or TRUST=ca-mldsa");

/// Trust anchors, as the C array each session borrows: ch_cfg.anchors or srv.client_anchors
/// (docs/decisions.md 324). A program builds one value for a configuration, and every session of
/// that configuration points at it, so a pool of sessions holds one array. The entries live in
/// the caller's buffer, and each anchor points into the caller's bytes: the DER buffer of from_pem,
/// or the slices init took. So the buffer and those bytes stay where they are for as long as a
/// session uses the value.
pub const Anchors = if (has_webpki) struct {
    /// The entries the value holds, the start of the caller's buffer.
    entries: []const Entry = &.{},

    /// The storage of one anchor. The caller sizes its buffer by it and reads no field.
    pub const Entry = extern struct { anchor: c.ch_trust_anchor = std.mem.zeroes(c.ch_trust_anchor) };

    /// Each anchor of the list into buffer, in the list's order. error.Invalid for more anchors
    /// than buffer.len.
    pub fn init(anchors: []const chapulin.TrustAnchor, buffer: []Entry) error{Invalid}!@This() {
        if (anchors.len > buffer.len) return error.Invalid;
        for (anchors, buffer[0..anchors.len]) |anchor, *entry| entry.anchor = entry_of(anchor);
        return .{ .entries = buffer[0..anchors.len] };
    }

    /// ch_anchors_from_pem: one or more CERTIFICATE blocks, with the text lines around them
    /// skipped, each read for its subject Name and SubjectPublicKeyInfo, into der and buffer.
    /// Each anchor's certificate is the block's whole DER certificate, which the walk reads as
    /// an issuer's (docs/decisions.md 263).
    /// A BEGIN line of any other label refuses the file (pem_files.h).
    /// error.Invalid for a file pem_files.h refuses, for DER over der.len bytes, and for more
    /// blocks than buffer.len. The C call writes its entries into buffer itself.
    pub fn from_pem(pem: []const u8, der: []u8, buffer: []Entry) error{Invalid}!@This() {
        var count: usize = 0;
        const array: [*c]c.ch_trust_anchor = if (buffer.len == 0) null else &buffer[0].anchor;
        try chapulin.from_code(error{Invalid}, c.ch_anchors_from_pem(pem.ptr, pem.len, der.ptr, der.len, array, buffer.len, &count));
        return .{ .entries = buffer[0..count] };
    }

    /// The anchor at index, which is below entries.len.
    pub fn get(self: *const @This(), index: usize) chapulin.TrustAnchor {
        const entry = &self.entries[index].anchor;
        return .{
            .name = entry.name[0..entry.name_len],
            .spki = entry.spki[0..entry.spki_len],
            .certificate = if (entry.certificate_len == 0) null else entry.certificate[0..entry.certificate_len],
            .rfc5280 = (entry.flags & c.CH_ANCHOR_RFC5280) != 0,
        };
    }

    fn entry_of(anchor: chapulin.TrustAnchor) c.ch_trust_anchor {
        const certificate: ?[*]const u8 = if (anchor.certificate) |cert| cert.ptr else null;
        const certificate_len: usize = if (anchor.certificate) |cert| cert.len else 0;
        const flags: u32 = if (anchor.rfc5280) c.CH_ANCHOR_RFC5280 else 0;
        return .{ .name = anchor.name.ptr, .name_len = anchor.name.len, .spki = anchor.spki.ptr, .spki_len = anchor.spki.len, .certificate = certificate, .certificate_len = certificate_len, .flags = flags };
    }
} else @compileError("Anchors needs TRUST=webpki");

/// A server's certificate revocation lists, decoded from a PEM file by ch_crls_from_pem into the
/// caller's buffers. crls is the start of the caller's slices that the call filled. Each slice
/// points into the caller's DER buffer. So both buffers stay where from_pem filled them for as long as
/// a session uses crls.
pub const Crls = if (has_crls) struct {
    /// Each CRL's DER, in the file's order, as ServerOptions.client_crls takes them.
    crls: []const []const u8 = &.{},

    /// ch_crls_from_pem: one or more X509 CRL blocks, with the text lines around them skipped,
    /// each one a CRL the server applies (webpki_crl.h). A BEGIN line of any other label refuses
    /// the file (pem_files.h). error.Invalid for a file pem_files.h refuses, for DER over der.len
    /// bytes, and for more blocks than slices.len or limits.crls_max. limits is the session
    /// type's, and the C call writes its entries into an array of
    /// limits.crls_max on this call's stack.
    pub fn from_pem(comptime limits: chapulin.Limits, pem: []const u8, der: []u8, slices: [][]const u8) error{Invalid}!@This() {
        var entries: [limits.crls_max]c.ch_crl = undefined;
        var count: usize = 0;
        try chapulin.from_code(error{Invalid}, c.ch_crls_from_pem(pem.ptr, pem.len, der.ptr, der.len, &entries, @min(slices.len, entries.len), &count));
        for (entries[0..count], slices[0..count]) |entry, *slice| slice.* = entry.der[0..entry.len];
        return .{ .crls = slices[0..count] };
    }
} else @compileError("Crls needs TRUST=webpki with ROLE=server or ROLE=both");
