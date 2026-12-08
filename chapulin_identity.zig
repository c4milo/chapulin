//! The identities of the Zig API: a server's ECDSA P-256, RSA-PSS and ML-DSA-87 slots, which a
//! client takes for its own ECDSA and RSA slots too, and what a server does about
//! its client's certificate (srv_cfg.h, docs/decisions.md 257 and 262). chapulin.zig
//! declares each under its own name. It sits in a file of its own because chapulin.zig stands
//! near the 500-line cap CLAUDE.md sets and make lint-size holds. docs/zig.md is the reference.
const chapulin = @import("chapulin.zig");
const c = chapulin.c;

const has_server = @hasField(c.ch_cfg, "srv");
const has_mldsa_server = has_server and @hasField(c.ch_srv_cfg, "mldsa87");
const has_classic_server = has_server and @hasField(c.ch_srv_cfg, "ecdsa_p256");
// A raw or ca client holds the slot of its TRUST value's algorithm alone (srv_cfg_types.h).
const has_client_ecdsa = @hasField(c.ch_cfg, "client_ecdsa_p256");
const has_client_rsa = @hasField(c.ch_cfg, "client_rsa_pss");
const has_client_mldsa87 = @hasField(c.ch_cfg, "client_mldsa87");
const has_client_auth = has_server and @hasField(c.ch_srv_cfg, "client_auth");
const has_client_anchors = has_server and @hasField(c.ch_srv_cfg, "client_anchors");
// A PROFILE=cnsa2 server names the key of its clients' CA and each pin as a whole ML-DSA-87 key,
// and names no algorithm (srv_cfg.h, the ruling of 2026-12-06).
const has_client_mldsa = has_client_auth and !@hasField(c.ch_srv_cfg, "client_ca_algorithm");
// A host server outside the profile takes an ML-DSA-87 CA key beside the two others
// (srv_cfg_types.h, docs/decisions.md 297).
const has_client_ca_mldsa87 = has_client_auth and @hasDecl(c, "CH_CLIENT_CA_MLDSA87");
const has_ecdsa_identity = has_classic_server or has_client_ecdsa;
const has_rsa_identity = has_classic_server or has_client_rsa;
const RsaKey = chapulin.RsaKey;
const SpkiPin = chapulin.SpkiPin;

/// An ecdsa_secp256r1_sha256 identity: srv.ecdsa_p256, or a client's client_ecdsa_p256.
pub const EcdsaP256Identity = if (has_ecdsa_identity) struct {
    /// DER certificates, leaf first, at most Limits.chain_max: chain, chain_count.
    chain: []const []const u8,
    /// The leaf's point X||Y: pub, pub_len.
    public_key: *const [64]u8,
    /// The private scalar, big-endian: priv, priv_len.
    private_key: *const [32]u8,
} else @compileError("EcdsaP256Identity needs TRUST=webpki, TRUST=raw-ecdsa or TRUST=ca-ecdsa, or ROLE=server or ROLE=both outside PROFILE=cnsa2");

/// An rsa_pss_rsae_sha256 identity: srv.rsa_pss, or a client's client_rsa_pss.
pub const RsaPssIdentity = if (has_rsa_identity) struct {
    /// DER certificates, leaf first, at most Limits.chain_max: chain, chain_count.
    chain: []const []const u8,
    /// The modulus, big-endian: pub, pub_len.
    public_key: []const u8,
    /// The key RsaKey.init_from_pem decoded, or RsaKey.init wrote in a device object: priv,
    /// priv_len = @sizeOf(c.ch_rsa_priv).
    private_key: *const RsaKey,
} else @compileError("RsaPssIdentity needs TRUST=webpki, TRUST=raw-rsa or TRUST=ca-rsa, or ROLE=server or ROLE=both outside PROFILE=cnsa2");

/// An mldsa87 identity: srv.mldsa87, a PROFILE=cnsa2 server's one and a third beside the other
/// two in every host server (docs/decisions.md 180), or a raw-mldsa or ca-mldsa client's
/// client_mldsa87 (docs/decisions.md 295). MlDsa87Key.init_from_pem writes both keys.
pub const MlDsa87Identity = if (has_mldsa_server or has_client_mldsa87) struct {
    /// DER certificates, leaf first, at most Limits.chain_max: chain, chain_count.
    chain: []const []const u8,
    /// The ML-DSA-87 public key: pub, pub_len.
    public_key: *const [2592]u8,
    /// The expanded ML-DSA-87 secret key: priv, priv_len.
    private_key: *const [4896]u8,
} else @compileError("MlDsa87Identity needs a host server object, PROFILE=cnsa2 with ROLE=server, or TRUST=raw-mldsa or TRUST=ca-mldsa");

/// What a server does about its client's certificate (srv_cfg.h).
pub const ClientAuth = if (has_client_auth) enum(u8) {
    /// Sends no CertificateRequest.
    none = c.CH_CLIENT_AUTH_NONE,
    /// Asks, and takes a client that answers with no certificate.
    optional = c.CH_CLIENT_AUTH_OPTIONAL,
    /// Asks, and ends the handshake with certificate_required for a client with none.
    required = c.CH_CLIENT_AUTH_REQUIRED,
} else @compileError("ClientAuth needs ROLE=server or ROLE=both");

/// The key of the clients' CA, by its algorithm: srv.client_ca_key, client_ca_key_len and,
/// outside PROFILE=cnsa2, client_ca_algorithm (srv_cfg.h).
pub const ClientCaKey = if (has_client_mldsa) union(enum) {
    /// The CA's ML-DSA-87 public key, the one algorithm of PROFILE=cnsa2.
    mldsa87: *const [2592]u8,
} else if (has_client_ca_mldsa87) union(enum) {
    /// The CA's P-256 point X||Y: CH_CLIENT_CA_ECDSA_P256.
    ecdsa_p256: *const [64]u8,
    /// The CA's RSA modulus, big-endian, 256 to 384 bytes: CH_CLIENT_CA_RSA_PSS.
    rsa_pss: []const u8,
    /// The CA's ML-DSA-87 public key, in a host server: CH_CLIENT_CA_MLDSA87.
    mldsa87: *const [2592]u8,
} else if (has_client_auth) union(enum) {
    /// The CA's P-256 point X||Y: CH_CLIENT_CA_ECDSA_P256.
    ecdsa_p256: *const [64]u8,
    /// The CA's RSA modulus, big-endian, 256 to 384 bytes: CH_CLIENT_CA_RSA_PSS.
    rsa_pss: []const u8,
} else @compileError("ClientCaKey needs ROLE=server or ROLE=both");

/// A pin of a client's key: the SHA-256 of its SubjectPublicKeyInfo, or under PROFILE=cnsa2 the
/// whole ML-DSA-87 key (srv_cfg.h). A slice of them is srv.client_pins as it is.
pub const ClientPin = if (has_client_mldsa) [2592]u8 else if (has_client_auth) SpkiPin else @compileError("ClientPin needs ROLE=server or ROLE=both");

/// Which certificates of a client's path a server checks against its CRLs (srv_cfg.h).
pub const CrlScope = if (has_client_anchors) enum(u8) {
    none = c.CH_CRL_SCOPE_NONE,
    /// The leaf alone.
    leaf = c.CH_CRL_SCOPE_LEAF,
    /// Each certificate below the anchor.
    chain = c.CH_CRL_SCOPE_CHAIN,
} else @compileError("CrlScope needs TRUST=webpki with ROLE=server or ROLE=both");

/// What a client's certificate matched in the server's options: ch_client_auth_info.matched
/// (session_report.h).
pub const ClientMatch = if (has_client_auth) enum(u8) {
    /// An anchor of client_anchors, which a TRUST=webpki object alone holds.
    anchor = c.CH_CLIENT_MATCHED_ANCHOR,
    /// The key of the clients' CA, client_ca_key.
    ca_key = c.CH_CLIENT_MATCHED_CA_KEY,
    /// A pin of client_pins.
    pin = c.CH_CLIENT_MATCHED_PIN,
} else @compileError("ClientMatch needs ROLE=server or ROLE=both");

/// What ch_client_auth reports of a client that authenticated with a certificate: what it
/// matched, the index in client_anchors of the anchor its chain reached or in client_pins of the
/// pin that names its key, each 0 where matched names another kind, and the SHA-256 of its
/// certificate's SubjectPublicKeyInfo, void under PROFILE=cnsa2, whose pin is the whole key
/// (session_report.h).
pub const ClientAuthInfo = if (has_client_auth) struct {
    matched: ClientMatch,
    anchor_index: usize,
    pin_index: usize,
    spki_sha256: if (has_client_mldsa) void else SpkiPin,
} else @compileError("ClientAuthInfo needs ROLE=server or ROLE=both");
