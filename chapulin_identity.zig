//! The identities of the Zig API: a server's ECDSA P-256, RSA-PSS and ML-DSA-87 slots, which a
//! TRUST=webpki client takes for its own ECDSA and RSA slots too, and what a TRUST=webpki server
//! does about its client's certificate (srv_cfg.h, docs/decisions.md 254 and 259). chapulin.zig
//! declares each under its own name. It sits in a file of its own because chapulin.zig stands
//! near the 500-line cap CLAUDE.md sets and make lint-size holds. docs/zig.md is the reference.
const chapulin = @import("chapulin.zig");
const c = chapulin.c;

const has_server = @hasField(c.ch_cfg, "srv");
const has_mldsa_server = has_server and @hasField(c.ch_srv_cfg, "mldsa87");
const has_classic_server = has_server and @hasField(c.ch_srv_cfg, "ecdsa_p256");
const has_client_identity = @hasField(c.ch_cfg, "client_ecdsa_p256");
const has_client_auth = has_server and @hasField(c.ch_srv_cfg, "client_auth");
const has_classic_identity = has_classic_server or has_client_identity;
const RsaKey = chapulin.RsaKey;
const SpkiPin = chapulin.SpkiPin;

/// An ecdsa_secp256r1_sha256 identity: srv.ecdsa_p256, or a TRUST=webpki client's
/// client_ecdsa_p256.
pub const EcdsaP256Identity = if (has_classic_identity) struct {
    /// DER certificates, leaf first, at most Limits.chain_max: chain, chain_count.
    chain: []const []const u8,
    /// The leaf's point X||Y: pub, pub_len.
    public_key: *const [64]u8,
    /// The private scalar, big-endian: priv, priv_len.
    private_key: *const [32]u8,
} else @compileError("EcdsaP256Identity needs TRUST=webpki, or ROLE=server or ROLE=both outside PROFILE=cnsa2");

/// An rsa_pss_rsae_sha256 identity: srv.rsa_pss, or a TRUST=webpki client's client_rsa_pss.
pub const RsaPssIdentity = if (has_classic_identity) struct {
    /// DER certificates, leaf first, at most Limits.chain_max: chain, chain_count.
    chain: []const []const u8,
    /// The modulus, big-endian: pub, pub_len.
    public_key: []const u8,
    /// The key RsaKey.init_from_pem decoded: priv, priv_len = @sizeOf(c.ch_rsa_priv).
    private_key: *const RsaKey,
} else @compileError("RsaPssIdentity needs TRUST=webpki, or ROLE=server or ROLE=both outside PROFILE=cnsa2");

/// An mldsa87 identity: srv.mldsa87, a PROFILE=cnsa2 server's one and a third beside the other
/// two in every host server (docs/decisions.md 180). MlDsa87Key.init_from_pem writes both keys.
pub const MlDsa87Identity = if (has_mldsa_server) struct {
    /// DER certificates, leaf first, at most Limits.chain_max: chain, chain_count.
    chain: []const []const u8,
    /// The ML-DSA-87 public key: pub, pub_len.
    public_key: *const [2592]u8,
    /// The expanded ML-DSA-87 secret key: priv, priv_len.
    private_key: *const [4896]u8,
} else @compileError("MlDsa87Identity needs a host server object, or PROFILE=cnsa2 ROLE=server");

/// What a TRUST=webpki server does about its client's certificate (srv_cfg.h).
pub const ClientAuth = if (has_client_auth) enum(u8) {
    /// Sends no CertificateRequest.
    none = c.CH_CLIENT_AUTH_NONE,
    /// Asks, and takes a client that answers with no certificate.
    optional = c.CH_CLIENT_AUTH_OPTIONAL,
    /// Asks, and ends the handshake with certificate_required for a client with none.
    required = c.CH_CLIENT_AUTH_REQUIRED,
} else @compileError("ClientAuth needs TRUST=webpki with ROLE=server or ROLE=both");

/// Which certificates of a client's path a server checks against its CRLs (srv_cfg.h).
pub const CrlScope = if (has_client_auth) enum(u8) {
    none = c.CH_CRL_SCOPE_NONE,
    /// The leaf alone.
    leaf = c.CH_CRL_SCOPE_LEAF,
    /// Each certificate below the anchor.
    chain = c.CH_CRL_SCOPE_CHAIN,
} else @compileError("CrlScope needs TRUST=webpki with ROLE=server or ROLE=both");

/// What ch_client_auth reports of a client that authenticated with a certificate: the index in
/// client_anchors of the anchor its chain reached, and the SHA-256 of its certificate's
/// SubjectPublicKeyInfo (session_report.h).
pub const ClientAuthInfo = if (has_client_auth) struct {
    anchor_index: usize,
    spki_sha256: SpkiPin,
} else @compileError("ClientAuthInfo needs TRUST=webpki with ROLE=server or ROLE=both");
