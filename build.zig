//! The Zig build of the object `make lib` packages, for a Zig project that
//! depends on chapulin as a package (docs/decisions.md 69).
//!
//! The Makefile is the source of truth. Each option is a Makefile variable
//! with its name and values, and computePlan builds LIB_SRCS, LIB_DEF and
//! PUBLIC as the Makefile does, one function per axis block. `make
//! lint-zig-build` builds configurations both ways and requires the same
//! sources, defines and exports.
//!
//! The sources compile into one relocatable object, as `ld -r` links them
//! for `make lib`, and tools/localize_symbols.zig then makes every defined
//! symbol local except PUBLIC, as `objcopy -G` and `nmedit -s` do.
//!
//! A dependent gets the module "chapulin", the Zig API (docs/zig.md), which
//! carries the object and declares the public headers as chapulin.c,
//! translated by translate-c under the defines the object compiled with
//! (docs/decisions.md 70 and 73); the named lazy path "chapulin.o", the
//! localized object, for a program that compiles the headers as C; and
//! "include", the directory that holds chapulin/ and its API headers, for
//! #include <chapulin/tls.h> (docs/decisions.md 185). It calls
//! chapulin.build_matches once (build.h). With OPENSSL_API=3 or 4 it also
//! gets the OpenSSL API over the object, which openssl/library.zig builds:
//! the named lazy paths "libssl.a", "libcrypto.a" and "openssl-include"
//! (docs/decisions.md 365).
const std = @import("std");
const openssl_library = @import("openssl/library.zig");

const Transport = enum { @"tcp-blocking", @"tcp-nonblocking", @"quic-nonblocking" };
/// What TRANSPORT takes: one transport, or `nonblocking`, both nonblocking transports in one
/// request. The Makefile builds one object a transport; `nonblocking` is the Zig build's alone, and
/// gives one module that carries both objects (docs/decisions.md 245).
const TransportRequest = enum { @"tcp-blocking", @"tcp-nonblocking", @"quic-nonblocking", nonblocking };
const Role = enum { client, server, both };
const Trust = enum { @"raw-rsa", @"raw-ecdsa", @"ca-rsa", @"ca-ecdsa", @"raw-mldsa", @"ca-mldsa", webpki, none };
const Suite = enum { chacha, aesgcm };
const Aes = enum { soft, @"extern" };
const Rand = enum { @"extern", drbg, session };
const Kex = enum { x25519, pq };
const Profile = enum { general, cnsa2 };
const Widemul = enum { decomposed, native };
const Setting = enum { on, off };

/// The build variables, with the Makefile's defaults. rand and kex have no
/// default here: the Makefile gives RAND none, and it tells a KEX value the
/// command line set from its default, which is pq (`kexPq`).
const Config = struct {
    profile: Profile,
    transport: Transport,
    role: Role,
    trust: Trust,
    suite: Suite,
    aes: ?Aes,
    rand: ?Rand,
    kex: ?Kex,
    widemul: ?Widemul,
    exporter: Setting,
    keylog: Setting,
    dnssec: Setting,
    jws: Setting,
    scram: Setting,
    hash: Setting,
    x509_fields: Setting,
    xchacha20: Setting,
    xwing: Setting,
    aes256_gcm: Setting,
    certificate_request: Setting,
    /// TX_RECORD as the Makefile takes it, the text of a decimal integer,
    /// and null for the default, cfg.h's 512.
    tx_record: ?[]const u8,
    /// HOST_TARGET as the Makefile takes it: the host test's result, which a
    /// check sets on its own command line to package a device object on a
    /// development machine. Empty says the target failed the test, any
    /// other text that it passed, and null runs the test on the target.
    host_target: ?[]const u8,
    /// The hardware statement ct.h reads beside WIDEMUL=native's. The
    /// Makefile never writes it into a library build, and a builder adds
    /// it to CFLAGS. It defaults off here for the same reason: it is a
    /// claim about the part that only the firmware author can make.
    aes_extern_constant_time: bool,
    /// OPENSSL_API: the line of the OpenSSL API to build over the object, as `make openssl-api`
    /// does, and null for the object alone. The Makefile's default is 3, and its target asks for
    /// the layer; here the option does (docs/decisions.md 365).
    openssl_api: ?openssl_library.Line,
};

const Names = []const []const u8;

/// LIB_SRCS, LIB_DEF with the hardware statements after it, PUBLIC, and
/// the headers that declare PUBLIC's names and the hooks the object
/// imports, which chapulin.c is translated from.
const Plan = struct { srcs: Names, defs: Names, public: Names, headers: Names };

/// What one axis block of the Makefile sets: its defines, the sources it
/// filters out of SRCS, the sources it adds, and its public calls.
const Axis = struct { defs: Names = &.{}, filter: Names = &.{}, add: Names = &.{}, public: Names = &.{} };

// SRCS in the Makefile, in its order.
const srcs = [_][]const u8{
    "ct.c",                "ct_wipe.c",               "sha256.c",                 "hkdf.c",
    "chacha20.c",          "poly1305.c",              "aead.c",                   "x25519.c",
    "p256.c",              "rsa.c",                   "rsa_mont.c",               "pem.c",
    "base64.c",            "x509.c",                  "x509_der.c",               "x509_ca.c",
    "webpki_time.c",       "webpki_name.c",           "webpki_spki.c",            "webpki_ext.c",
    "buf.c",               "record.c",                "keysched.c",               "io.c",
    "handshake_message.c", "handshake_parser.c",      "handshake_parser_ee.c",    "handshake_record.c",
    "session.c",           "handshake_auth.c",        "handshake_auth_content.c", "handshake_client_auth.c",
    "handshake_flight.c",  "handshake_flight_last.c", "handshake.c",              "handshake_post.c",
    "tls.c",               "tls_entry.c",             "session_report.c",         "tls_write.c",
    "softmul.c",           "build.c",
};

// The Makefile's named lists, each under its Makefile name.
const aes_hw_srcs = [_][]const u8{
    "aes_hw.c", "ghash_hw.c", "gcm_hw.c", "gcm_arm64.c", "gcm_arm64_eor3.c", "gcm_vaes.c", "gcm_avx512.c", "gcm_avx512_kernel.c",
};
const quic_srcs_after_aes = [_][]const u8{
    "gcm.c",         "quic_keys.c", "quic_packet.c", "quic_initial.c", "quic_retry.c",
    "quic_config.c", "quic_fail.c", "quic_step.c",   "quic.c",         "quic_entry.c",
};
// The four x509_client files are the verifier of the chain a client sends
// (x509_client.h), which srv_client_auth_device.c calls, and
// srv_client_auth_mldsa.c under PROFILE=cnsa2.
const srv_srcs = [_][]const u8{
    "srv_ticket.c",            "srv_parser.c",      "srv_parser_ext.c",    "srv_message.c",
    "srv_cookie.c",            "srv_auth.c",        "srv_mldsa.c",         "srv_out.c",
    "srv_resume.c",            "srv_kex.c",         "srv_alpn.c",          "srv_client_auth.c",
    "srv_flight.c",            "srv_handshake.c",   "srv.c",               "x509_client.c",
    "x509_client_ecdsa.c",     "x509_client_rsa.c", "x509_client_mldsa.c", "srv_client_auth_device.c",
    "srv_client_auth_mldsa.c",
};
const client_replaced = [_][]const u8{
    "handshake.c",             "handshake_auth.c",      "handshake_auth_content.c", "handshake_client_auth.c",
    "handshake_parser.c",      "handshake_parser_ee.c", "handshake_message.c",      "handshake_flight.c",
    "handshake_flight_last.c",
};
const webpki_srcs = [_][]const u8{
    "webpki_time.c", "webpki_name.c", "webpki_spki.c",   "webpki_sigalg.c",    "webpki_ext.c",
    "webpki_cert.c", "webpki.c",      "webpki_values.c", "webpki_ticket.c",    "webpki_pin.c",
    "webpki_cfg.c",  "peer_chain.c",  "webpki_crl.c",    "webpki_crl_check.c",
};
/// WEBPKI_SIGN_SRCS: the two signers a TRUST=webpki client signs its
/// CertificateVerify with (docs/decisions.md 257).
const webpki_sign_srcs = [_][]const u8{ "p256_sign.c", "rsa_sign.c", "rsa_pss_encode.c" };
const webpki_chain_srcs = [_][]const u8{ "sha512.c", "sha512_compress.c", "p384.c", "p384_field.c", "rsa_pkcs1.c", "dnssec.c", "sha1.c", "jws.c", "jws_sign.c", "base64_codec.c", "scram.c", "pbkdf2.c", "x509_end_point.c", "hash.c", "xchacha20.c", "xwing.c", "aes256_gcm.c", "certificate_request.c", "certificate_sign.c", "ca_certificate_sign.c", "tbs_certificate.c", "certificate_sign_read.c", "certificate_write.c", "p256_key_pem.c", "x509_fields.c", "x509_fields_text.c", "x509_fields_values.c", "x509_fields_content.c", "x509_fields_calls.c", "x509_extension_check.c", "x509_extension_names.c", "x509_extension_or_address.c", "x509_extension_policies.c", "x509_extension_resources.c", "x509_public_key_check.c", "x509_fields_time.c", "x509_fields_arcs.c" };
const p256_ecdh_srcs = [_][]const u8{ "p256_ecdh.c", "p256_point.c", "p256_scalar.c", "p256_field.c" };
/// CLIENT_SIGN_RSA_SRCS and CLIENT_SIGN_ECDSA_SRCS: what a raw or ca client
/// signs its CertificateVerify with, the signer of its TRUST value's
/// algorithm alone (docs/decisions.md 257).
const client_sign_rsa_srcs = [_][]const u8{ "rsa_sign.c", "rsa_pss_encode.c" };
const client_sign_ecdsa_srcs = [_][]const u8{"p256_sign.c"} ++ p256_ecdh_srcs;
/// P521_ECDH_SRCS: secp521r1's key exchange, which a host server object
/// outside PROFILE=cnsa2 holds (docs/decisions.md 261).
const p521_ecdh_srcs = [_][]const u8{ "p521_ecdh.c", "p521_point.c", "p521_field.c" };
const webpki_kex_srcs = [_][]const u8{"handshake_groups.c"} ++ p256_ecdh_srcs;
const quic_replaced = [_][]const u8{ "io.c", "record.c", "session.c", "handshake.c", "tls.c", "tls_entry.c", "tls_write.c" };
const kex_hybrid_srcs = [_][]const u8{ "sha3.c", "mlkem.c", "mlkem_poly.c", "mlkem_sample.c" };
/// MLDSA_SRCS: ML-DSA-87's verifier, which TRUST=raw-mldsa and
/// TRUST=ca-mldsa add (docs/decisions.md 157), with the signer below and
/// the PEM files, for the certificate the client presents
/// (docs/decisions.md 257).
const mldsa_srcs = [_][]const u8{ "mldsa.c", "mldsa_poly.c" };
/// MLDSA_SIGN_SRCS: ML-DSA-87's signer, which the PROFILE=cnsa2 server adds
/// (docs/decisions.md 159 and 162).
const mldsa_sign_srcs = [_][]const u8{
    "mldsa_signer.c", "mldsa_sign_round.c", "mldsa_sign_steps.c", "mldsa_sign_poly.c", "mldsa_sign_pack.c",
};
/// WIDEMUL_COPIED: the files built on ct.h's widening multiply that a
/// host object compiles a second time, as <file>_native.c. x25519.c,
/// p256_field.c, p256_scalar.c and rsa_sign.c are not among them: their
/// second copies are x25519_wide.c's field, the wide P-256 files and
/// rsa_sign64.c's words.
const widemul_copied = [_][]const u8{ "poly1305.c", "mlkem_poly.c" } ++ p521_ecdh_srcs;
/// P256_WIDE_SRCS: the wide P-256 files a host object holds beside
/// p256_point.c (docs/decisions.md 94, 96, 104 and 115), their x86-64
/// copy on MULX and ADX, which compiles to nothing on arm64
/// (docs/decisions.md 171), and their arm64 copy, which compiles to nothing
/// on x86-64 (docs/decisions.md 215).
const p256_wide_srcs = [_][]const u8{
    "p256_wide_field.c",        "p256_wide_scalar.c",        "p256_wide_inverse.c", "p256_wide_point.c",
    "p256_wide_mul.c",          "p256_wide_table.c",         "p256_wide_wipe.c",    "p256_wide_verify.c",
    "p256_wide_verify_point.c", "p256_adx_field.c",          "p256_adx_point.c",    "p256_adx_mul.c",
    "p256_adx_verify_point.c",  "p256_adx_verify.c",         "p256_arm64_field.c",  "p256_arm64_point.c",
    "p256_arm64_mul.c",         "p256_arm64_verify_point.c", "p256_arm64_verify.c",
};
/// P384_WIDE_SRCS: P-384's field, points and verifier on six 64-bit
/// words, which a host object holds beside p384.c (docs/decisions.md 97).
const p384_wide_srcs = [_][]const u8{ "p384_wide_field.c", "p384_wide_point.c", "p384_wide_verify.c" };
/// PEM_FILES_SRCS: the files that decode an operator's PEM files
/// (pem_files.h, docs/decisions.md 131). A TRUST=webpki object and every
/// server role hold them.
const pem_files_srcs = [_][]const u8{ "pem_blocks.c", "x509_pem.c", "pem_files.c" };
/// PEM_READER_SRCS: the one-block reader and the DER primitives under
/// those files. SRCS lists them, and a server role adds them back where
/// its trust value filters them out.
const pem_reader_srcs = [_][]const u8{ "pem.c", "base64.c", "x509_der.c" };
/// TRUST_FILTER's certificate names, which every mode but webpki and the
/// ca modes filters out.
const certificate_srcs = pem_reader_srcs ++ [_][]const u8{ "x509.c", "x509_ca.c" };
/// ROLE_ADD before a transport swaps the server's driver.
const server_add = srv_srcs ++ [_][]const u8{ "rsa_sign.c", "rsa_pss_encode.c", "p256_sign.c" } ++ p256_ecdh_srcs ++
    pem_reader_srcs ++ pem_files_srcs;

// PUBLIC_TRANSPORT and PUBLIC_ROLE's lists.
const public_quic = [_][]const u8{
    "ch_quic_init",               "ch_quic_initial_keys",       "ch_quic_crypto_in",  "ch_quic_crypto_out",
    "ch_quic_switch_version",     "ch_quic_negotiated_version", "ch_quic_seal",       "ch_quic_seal_close",
    "ch_quic_open",               "ch_quic_retry_ok",           "ch_quic_key_update", "ch_quic_key_phase",
    "ch_quic_drop_previous_keys", "ch_quic_discard",            "ch_quic_state",      "ch_quic_tls",
    "ch_quic_levels_ready",       "ch_quic_alert",              "ch_quic_error_code", "ch_quic_close",
};
/// The client's ticket age call, which every client object exports over
/// every transport.
const public_ticket = [_][]const u8{"ch_ticket_obfuscated_age"};
/// The read calls session_report.h declares in every object, and every one it can declare
/// (docs/decisions.md 185).
const public_report_always = [_][]const u8{
    "ch_state", "ch_group",      "ch_suite",        "ch_psk_selected",       "ch_pin_slot",
    "ch_epoch", "ch_epoch_seen", "ch_epoch_status", "ch_epoch_store_failed",
};
const public_report = public_report_always ++ [_][]const u8{ "ch_alpn_selected", "ch_server_cert_type", "ch_peer_certificate", "ch_peer_scheme", "ch_client_auth", "ch_sni_len", "ch_read_closed", "ch_peer_limit" };
/// The two calls alert.h declares, which every object exports, whatever
/// its transport and role.
const public_alert = [_][]const u8{ "ch_alert_sent", "ch_alert_received" };
// PUBLIC_DNSSEC: DNSSEC=on's four calls, each named for the transport.
const public_dnssec = [_][]const u8{ "ch_dnssec_hash_init", "ch_dnssec_digest_init", "ch_dnssec_hash_update", "ch_dnssec_hash_final", "ch_dnssec_verify" };
// PUBLIC_JWS: JWS=on's three calls, each named for the transport.
const public_jws = [_][]const u8{ "ch_base64url_encode", "ch_base64url_decode", "ch_jws_verify" };
const public_jws_signer = [_][]const u8{ "ch_base64url_encode", "ch_base64url_decode", "ch_jws_verify", "ch_jws_sign" };
// PUBLIC_SCRAM: SCRAM=on's five calls, each named for the transport.
const public_scram = [_][]const u8{ "ch_pbkdf2_hmac_sha256", "ch_ct_compare", "ch_base64_encode", "ch_base64_decode", "ch_tls_server_end_point" };
// PUBLIC_X509_FIELDS: X509_FIELDS=on's nineteen calls, each named for the transport.
const public_x509_fields = [_][]const u8{ "ch_x509_fields_read", "ch_x509_sequence_open", "ch_x509_name_next", "ch_x509_attribute_next", "ch_x509_extension_next", "ch_x509_general_name_next", "ch_x509_integer_read", "ch_x509_character_next", "ch_x509_object_next", "ch_x509_basic_constraints_read", "ch_x509_key_usage_read", "ch_x509_public_key_read", "ch_x509_subject_key_identifier_read", "ch_x509_authority_key_identifier_read", "ch_x509_extension_value_check", "ch_x509_public_key_check", "ch_x509_rsa_public_key_read", "ch_x509_time_read", "ch_x509_object_arcs_read" };
// PUBLIC_HASH: HASH=on's 28 calls, each named for the transport.
const public_hash = [_][]const u8{
    "ch_sha256_init",     "ch_sha256_update",     "ch_sha256_final",     "ch_sha256_hash",
    "ch_sha384_init",     "ch_sha384_update",     "ch_sha384_final",     "ch_sha384_hash",
    "ch_sha512_init",     "ch_sha512_update",     "ch_sha512_final",     "ch_sha512_hash",
    "ch_sha512_256_init", "ch_sha512_256_update", "ch_sha512_256_final", "ch_sha512_256_hash",
    "ch_sha3_256_hash",   "ch_sha3_512_hash",     "ch_shake128_init",    "ch_shake256_init",
    "ch_shake_absorb",    "ch_shake_squeeze",     "ch_shake_wipe",       "ch_shake128_hash",
    "ch_shake256_hash",   "ch_hmac",              "ch_hkdf_extract",     "ch_hkdf_expand",
};
// PUBLIC_XCHACHA20: XCHACHA20=on's four calls, each named for the transport.
const public_xchacha20 = [_][]const u8{
    "ch_xchacha20_poly1305_seal", "ch_xchacha20_poly1305_open",
    "ch_chacha20_poly1305_seal",  "ch_chacha20_poly1305_open",
};
// PUBLIC_XWING: XWING=on's three calls, each named for the transport.
const public_xwing = [_][]const u8{ "ch_xwing_encapsulation_key", "ch_xwing_encapsulate", "ch_xwing_decapsulate" };
// PUBLIC_AES256_GCM: AES256_GCM=on's two calls, each named for the transport.
const public_aes256_gcm = [_][]const u8{ "ch_aes256_gcm_seal", "ch_aes256_gcm_open" };
// PUBLIC_CERTIFICATE_REQUEST: CERTIFICATE_REQUEST=on's five calls, each named for the transport.
const public_certificate_request = [_][]const u8{ "ch_p256_key_generate", "ch_p256_key_to_pem", "ch_certificate_request_write", "ch_certificate_sign", "ch_ca_certificate_sign" };
const public_tcp_nonblocking = [_][]const u8{
    "ch_tcp_init",     "ch_tcp_in",        "ch_tcp_out",        "ch_tcp_state",     "ch_tcp_tls",
    "ch_tcp_close",    "ch_tcp_whole_len", "ch_tcp_record_len", "ch_read_in_place", "ch_seal_in_place",
    "ch_writable_len", "ch_close_out",     "ch_fail_out",       "ch_close_in",      "ch_seal_len_max",
} ++ public_ticket ++ public_alert;
const public_tcp_blocking = [_][]const u8{ "ch_connect", "ch_read", "ch_write", "ch_write_parts", "ch_writable_len", "ch_close", "ch_fail" } ++ public_ticket ++ public_alert;
const public_srv_quic = [_][]const u8{
    "ch_srv_quic_init",       "ch_srv_quic_crypto_in",   "ch_srv_quic_retry_tag",
    "ch_srv_quic_token_mint", "ch_srv_quic_token_check", "ch_srv_check",
};
const public_srv_tcp_nonblocking = [_][]const u8{ "ch_srv_tcp_init", "ch_srv_tcp_in", "ch_srv_check" };
const public_srv_tcp_blocking = [_][]const u8{ "ch_srv_accept", "ch_srv_check" };
/// The packet calls quic.h declares for either role, which a ROLE=server
/// QUIC object exports without the client's driver.
const public_quic_either_role = [_][]const u8{
    "ch_quic_initial_keys",       "ch_quic_negotiated_version", "ch_quic_seal",       "ch_quic_seal_close",
    "ch_quic_open",               "ch_quic_retry_ok",           "ch_quic_key_update", "ch_quic_key_phase",
    "ch_quic_drop_previous_keys", "ch_quic_discard",            "ch_quic_state",      "ch_quic_tls",
    "ch_quic_levels_ready",       "ch_quic_alert",              "ch_quic_error_code", "ch_quic_close",
} ++ public_alert;
/// The calls a connected tcp-nonblocking session makes, which a ROLE=server
/// object exports without the client's driver.
const public_record_either_role = [_][]const u8{
    "ch_tcp_state",     "ch_tcp_tls",      "ch_tcp_close", "ch_tcp_whole_len", "ch_tcp_record_len", "ch_read_in_place",
    "ch_seal_in_place", "ch_writable_len", "ch_close_out", "ch_fail_out",      "ch_close_in",       "ch_seal_len_max",
} ++ public_alert;
/// The calls a connected tcp-blocking session makes.
const public_session = [_][]const u8{ "ch_read", "ch_write", "ch_write_parts", "ch_writable_len", "ch_close", "ch_fail" } ++ public_alert;
/// The PEM calls that a server role exports, and the one that a
/// TRUST=webpki object exports (pem_files.h).
const public_pem_server = [_][]const u8{ "ch_chain_from_pem", "ch_p256_key_from_pem", "ch_rsa_key_from_pem" };
/// A PROFILE=cnsa2 server exports the ML-DSA-87 key call in place of the
/// P-256 and RSA ones (docs/decisions.md 162 and 184).
const public_pem_server_cnsa2 = [_][]const u8{ "ch_chain_from_pem", "ch_mldsa_key_from_pem" };
const public_pem_webpki = [_][]const u8{"ch_anchors_from_pem"};
/// An object with a server role and TRUST=webpki exports the CRL call too
/// (docs/decisions.md 262).
const public_pem_webpki_server = [_][]const u8{"ch_crls_from_pem"};

/// One header and the names it declares.
const Declaration = struct { header: []const u8, names: Names };

/// The header that declares each name an object can export, under the name
/// the header declares, and each hook an object can import from the image
/// (docs/porting.md). chapulin.c is translated from the headers of the
/// names one object exports and imports, in this order, and a name missing
/// here stops the build (headersDeclaring).
const declarations = [_]Declaration{
    .{ .header = "tls.h", .names = &.{ "ch_connect", "ch_read", "ch_write", "ch_write_parts", "ch_writable_len", "ch_close", "ch_fail", "ch_export" } },
    .{ .header = "tcp_nonblocking.h", .names = &.{
        "ch_tcp_init",      "ch_tcp_in",         "ch_tcp_out",
        "ch_tcp_state",     "ch_tcp_tls",        "ch_tcp_close",
        "ch_tcp_whole_len", "ch_tcp_record_len", "ch_read_in_place",
        "ch_seal_in_place", "ch_close_out",      "ch_fail_out",
        "ch_close_in",      "ch_seal_len_max",
    } },
    .{ .header = "quic.h", .names = &public_quic },
    .{ .header = "srv.h", .names = &.{ "ch_srv_accept", "ch_srv_check" } },
    .{ .header = "srv_tcp_nonblocking.h", .names = &.{ "ch_srv_tcp_init", "ch_srv_tcp_in" } },
    .{ .header = "srv_quic.h", .names = &.{ "ch_srv_quic_init", "ch_srv_quic_crypto_in", "ch_srv_quic_retry_tag" } },
    .{ .header = "quic_token.h", .names = &.{ "ch_srv_quic_token_mint", "ch_srv_quic_token_check" } },
    .{ .header = "x509_ca.h", .names = &.{"ch_pubkey_from_pem"} },
    .{ .header = "pem_files.h", .names = &(public_pem_server ++ [_][]const u8{"ch_mldsa_key_from_pem"} ++ public_pem_webpki ++ public_pem_webpki_server) },
    .{ .header = "ticket.h", .names = &public_ticket },
    .{ .header = "alert.h", .names = &public_alert },
    .{ .header = "session_report.h", .names = &public_report },
    .{ .header = "dnssec.h", .names = &public_dnssec },
    .{ .header = "jws.h", .names = &public_jws_signer },
    .{ .header = "scram.h", .names = &public_scram },
    .{ .header = "hash.h", .names = &public_hash },
    .{ .header = "x509_fields.h", .names = &public_x509_fields },
    .{ .header = "xchacha20.h", .names = &public_xchacha20 },
    .{ .header = "xwing.h", .names = &public_xwing },
    .{ .header = "aes256_gcm.h", .names = &public_aes256_gcm },
    .{ .header = "certificate_request.h", .names = &public_certificate_request },
    .{ .header = "drbg.h", .names = &.{"ch_drbg_seed"} },
    .{ .header = "rand.h", .names = &.{"ch_rand_bytes"} },
    .{ .header = "keylog.h", .names = &.{"ch_keylog"} },
    .{ .header = "aes_extern.h", .names = &.{"ch_aes_block"} },
    .{ .header = "ch_assert.h", .names = &.{"ch_assert_fail"} },
    .{ .header = "build.h", .names = &.{"ch_build"} },
};

/// The flags every source compiles with besides the defines: LIB_CFLAGS,
/// with the host test declarations filtered out as the Makefile filters
/// them. -O2 is not among them because the module's optimize mode passes
/// it (ReleaseFast below).
///
/// Zig passes flags of its own that make's cc does not, and cc applies
/// defaults Zig does not. None of them changes what the object computes or
/// exports, and none of them is a -D chapulin reads:
///
/// - -DNDEBUG. No source or header here reads it; CH_ASSERT is ch_assert.h's
///   and stays on in every build.
/// - -fPIC and a kept frame pointer. They change code generation, not
///   behavior, and an object compiled -fPIC links into a position
///   independent executable, a shared library or a static image alike.
/// - no stack protector, which Apple's clang and Ubuntu's gcc turn on by
///   default, and on Linux no _FORTIFY_SOURCE, which Ubuntu's gcc defines
///   by default and Zig's glibc headers leave off. The Makefile asks for
///   neither, and each adds checks a program without a memory error never
///   fails.
/// - the target's CPU features. Zig compiles for the target the dependent
///   passes, which is the machine it builds on unless it says otherwise,
///   with evex512 added for an x86-64 host object (withEvex512), and make
///   compiles for its cc's default CPU.
const cflags = [_][]const u8{
    "-std=c11", "-D_DEFAULT_SOURCE", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-Wvla", "-fno-strict-aliasing",
};

pub fn build(b: *std.Build) void {
    const profile = b.option(Profile, "PROFILE", "general, or cnsa2 for CNSA 2.0's algorithms alone in a raw or ca client") orelse .general;
    const suite_option = b.option(Suite, "SUITE", "chacha, or aesgcm for the AES-GCM suites beside it");
    const kex_option = b.option(Kex, "KEX", "The key exchange group of a raw or ca client");
    refuseProfileAxes(profile, suite_option, kex_option);
    const request = b.option(TransportRequest, "TRANSPORT", "What TLS runs over and who does the I/O; nonblocking for both nonblocking transports in one module") orelse .@"tcp-blocking";
    const config = Config{
        .profile = profile,
        .transport = switch (request) {
            .nonblocking => .@"tcp-nonblocking",
            inline else => |one| @field(Transport, @tagName(one)),
        },
        .role = b.option(Role, "ROLE", "client, server, or both for a host") orelse .client,
        .trust = b.option(Trust, "TRUST", "How the server key is trusted; none for ROLE=server") orelse .@"raw-rsa",
        .suite = if (profile == .cnsa2) .aesgcm else suite_option orelse .chacha,
        .aes = b.option(Aes, "AES", "A device object's AES: soft, or extern for the image's ch_aes_block"),
        .rand = b.option(Rand, "RAND", "The entropy pattern, which has no default (cfg.h)"),
        .kex = kex_option,
        .widemul = b.option(Widemul, "WIDEMUL", "A device object's widening multiply (ct.h): decomposed, or native"),
        .exporter = b.option(Setting, "EXPORTER", "ch_export, RFC 9846 section 7.5") orelse .off,
        .keylog = b.option(Setting, "KEYLOG", "The ch_keylog hook (keylog.h)") orelse .off,
        .dnssec = b.option(Setting, "DNSSEC", "The DNSSEC signature checks (dnssec.h)") orelse .off,
        .jws = b.option(Setting, "JWS", "The JSON Web Signature check and base64url (jws.h)") orelse .off,
        .scram = b.option(Setting, "SCRAM", "The parts of SCRAM-SHA-256 (scram.h)") orelse .off,
        .hash = b.option(Setting, "HASH", "The hashes, HMAC and HKDF as calls that take a CPU value (hash.h)") orelse .off,
        .x509_fields = b.option(Setting, "X509_FIELDS", "The readers of a certificate's fields (x509_fields.h)") orelse .off,
        .xchacha20 = b.option(Setting, "XCHACHA20", "XChaCha20-Poly1305 for stored data (xchacha20.h)") orelse .off,
        .xwing = b.option(Setting, "XWING", "The X-Wing key encapsulation mechanism (xwing.h)") orelse .off,
        .aes256_gcm = b.option(Setting, "AES256_GCM", "AES-256-GCM under a 32-byte nonce (aes256_gcm.h)") orelse .off,
        .certificate_request = b.option(Setting, "CERTIFICATE_REQUEST", "P-256 key pairs and certificate requests (certificate_request.h)") orelse .off,
        .tx_record = nonEmpty(b.option([]const u8, "TX_RECORD", "The most plaintext one outgoing TLS record carries, 512 to 16384 (cfg.h's CH_TX_PT)")),
        .host_target = b.option([]const u8, "HOST_TARGET", "The host test's result, for a check: empty builds the device object on a host target"),
        .aes_extern_constant_time = b.option(bool, "CH_AES_EXTERN_CONSTANT_TIME", "State that ch_aes_block runs in constant time (ct.h)") orelse false,
        .openssl_api = b.option(openssl_library.Line, "OPENSSL_API", "Build the OpenSSL API at this line too: libssl.a, libcrypto.a and their headers (docs/openssl.md)"),
    };
    const target_option = b.standardTargetOptions(.{});
    const localizer = addLocalizer(b);
    if (config.openssl_api != null) refuseOpensslAxes(request, config);
    if (request == .nonblocking) return addPair(b, config, target_option, localizer);
    const built = addObject(b, config, target_option, localizer);
    b.addNamedLazyPath("chapulin.o", built.object);
    b.getInstallStep().dependOn(&b.addInstallFile(built.object, "lib/chapulin.o").step);

    // The API headers sit in include/chapulin, and a program writes
    // #include <chapulin/tls.h> with this path on its include path.
    b.addNamedLazyPath("include", b.path("include"));
    b.modules.put(b.graph.arena, "chapulin", built.api) catch @panic("OOM");
    if (config.openssl_api) |line| openssl_library.add(b, line, built.library_object, localizer);

    // What make lint-zig-build compares with make print-lib-srcs and make
    // print-lib-def, one name per line, and the headers chapulin.c is
    // translated from, which tools/public-constants.py reads.
    const plan = built.plan;
    const lists = b.addWriteFiles();
    const lists_step = b.step("lib-lists", "Install lib-srcs.txt, lib-def.txt and lib-headers.txt, the object's sources, defines and public headers");
    lists_step.dependOn(&b.addInstallFile(lists.add("lib-srcs.txt", sourceLines(b, plan.srcs)), "lib-srcs.txt").step);
    lists_step.dependOn(&b.addInstallFile(lists.add("lib-def.txt", lines(b, plan.defs)), "lib-def.txt").step);
    lists_step.dependOn(&b.addInstallFile(lists.add("lib-headers.txt", headerLines(b, plan.headers)), "lib-headers.txt").step);
    if (config.openssl_api != null) {
        lists_step.dependOn(&b.addInstallFile(lists.add("openssl-api-srcs.txt", lines(b, &openssl_library.srcs)), "openssl-api-srcs.txt").step);
    }
}

/// The localizer, which hides every name of a partial object but its public ones. It runs on the
/// host; test/localize-check.sh installs it.
fn addLocalizer(b: *std.Build) *std.Build.Step.Compile {
    const localizer = b.addExecutable(.{
        .name = "localize_symbols",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/localize_symbols.zig"),
            .target = b.graph.host,
            .optimize = .ReleaseSafe,
        }),
    });
    b.step("localize-symbols", "Install the localizer to bin/").dependOn(&b.addInstallArtifact(localizer, .{}).step);
    const unit_tests = b.addTest(.{ .root_module = localizer.root_module });
    b.step("test", "Run the localizer's unit tests").dependOn(&b.addRunArtifact(unit_tests).step);
    return localizer;
}

/// One object, and the Zig API module over it.
const Built = struct {
    plan: Plan,
    object: std.Build.LazyPath,
    api: *std.Build.Module,
    /// The object as the OpenSSL API's build takes it.
    library_object: openssl_library.Object,
};

/// TRANSPORT=nonblocking (docs/decisions.md 245): the tcp-nonblocking object and the
/// quic-nonblocking object of one configuration, and one module "chapulin" that carries both, as
/// chapulin.tcp and chapulin.quic, and defines ch_assert_fail once for the program. The axes of
/// the record layer go to the TCP object alone: EXPORTER, TX_RECORD, DNSSEC, JWS and SCRAM, and so
/// do HASH, X509_FIELDS, XCHACHA20, XWING, AES256_GCM and CERTIFICATE_REQUEST. A QUIC object refuses
/// the first two, and one copy of the last nine serves the program.
fn addPair(b: *std.Build, config: Config, target_option: std.Build.ResolvedTarget, localizer: *std.Build.Step.Compile) void {
    var quic_config = config;
    quic_config.transport = .@"quic-nonblocking";
    quic_config.exporter = .off;
    quic_config.tx_record = null;
    quic_config.dnssec = .off;
    quic_config.jws = .off;
    quic_config.scram = .off;
    quic_config.hash = .off;
    quic_config.x509_fields = .off;
    quic_config.xchacha20 = .off;
    quic_config.xwing = .off;
    quic_config.aes256_gcm = .off;
    quic_config.certificate_request = .off;
    const tcp = addObject(b, config, target_option, localizer);
    const quic = addObject(b, quic_config, target_option, localizer);
    b.addNamedLazyPath("include", b.path("include"));
    _ = b.addModule("chapulin", .{
        .root_source_file = b.path("chapulin_pair.zig"),
        .imports = &.{
            .{ .name = "chapulin_tcp_object", .module = tcp.api },
            .{ .name = "chapulin_quic_object", .module = quic.api },
        },
    });
}

/// The object of one configuration, compiled and localized, and the API module over it. The
/// configuration is refused as the Makefile refuses it, the object of a pair as one of its own.
fn addObject(b: *std.Build, config: Config, target_option: std.Build.ResolvedTarget, localizer: *std.Build.Step.Compile) Built {
    refuseUnbuildable(config);
    const target = withEvex512(b, config, target_option);
    refuseSpeedOnHost(config, target.result);
    const plan = computePlan(b, config, target.result);
    // The flags the sources compile with. The module below is translated
    // under every -D among them, so the object and the module take their
    // defines from this one list.
    const flags = concat(b, &.{ &cflags, plan.defs });

    // The sources, compiled and partially linked into one object. make lib
    // compiles at -O2, and ReleaseFast passes -O2 to clang. The C sources
    // see none of Zig's safety modes: sanitize_c, stack_protector and
    // stack_check are off. strip leaves out the debugging information make
    // lib does not ask for either.
    const options = std.Build.Module.CreateOptions{
        .target = target,
        .optimize = .ReleaseFast,
        .link_libc = true,
        .strip = true,
        .sanitize_c = .off,
        .stack_protector = false,
        .stack_check = false,
        // A shared library links libssl.a, as PostgreSQL's libpq.so does. Null leaves the choice
        // to Zig.
        .pic = if (config.openssl_api != null) true else null,
    };
    const module = b.createModule(options);
    module.addIncludePath(b.path("src"));
    module.addIncludePath(b.path("include/chapulin"));
    module.addCSourceFiles(.{ .root = b.path("src"), .files = plan.srcs, .flags = flags });
    const partial = b.addObject(.{ .name = "chapulin-partial", .root_module = module });

    const localize = b.addRunArtifact(localizer);
    localize.addFileArg(partial.getEmittedBin());
    const object = localize.addOutputFileArg("chapulin.o");
    localize.addArgs(plan.public);

    // The headers of the plan, translated by translate-c for the object's
    // target and optimize mode under the defines in flags, so a dependent's
    // types have the object's layout (docs/decisions.md 70). chapulin.h is
    // written here and includes each header. Nothing runs the translation
    // until a dependent imports the module below. Neither module sets a
    // target or an optimize mode, so each takes both from the module that
    // imports it.
    const header = b.addWriteFiles().add("chapulin.h", includes(b, plan.headers));
    const translate = b.addTranslateC(.{
        .root_source_file = header,
        .target = target,
        .optimize = .ReleaseFast,
    });
    translate.addIncludePath(b.path("include"));
    translate.addIncludePath(b.path("include/chapulin"));
    translate.addIncludePath(b.path("src"));
    for (flags) |flag| {
        if (std.mem.startsWith(u8, flag, "-D")) translate.defineCMacroRaw(flag["-D".len..]);
    }
    const translated = b.createModule(.{ .root_source_file = translate.getOutput(), .link_libc = true });

    // The module "chapulin": the Zig API (chapulin.zig, docs/zig.md), which
    // imports the translated headers as "chapulin_c" and declares them as
    // chapulin.c. Zig refuses one file in two modules of one program, and
    // a program that links objects of two transports imports two of these
    // modules, so the API's files are copied into a directory of this
    // configuration's own. defines.txt, the object's define list, is what
    // makes two configurations' directories differ (docs/decisions.md 73).
    const api_files = b.addWriteFiles();
    const root = api_files.addCopyFile(b.path("chapulin.zig"), "chapulin.zig");
    _ = api_files.addCopyFile(b.path("chapulin_tcp.zig"), "chapulin_tcp.zig");
    _ = api_files.addCopyFile(b.path("chapulin_quic.zig"), "chapulin_quic.zig");
    _ = api_files.addCopyFile(b.path("chapulin_quic_token.zig"), "chapulin_quic_token.zig");
    _ = api_files.addCopyFile(b.path("chapulin_ticket.zig"), "chapulin_ticket.zig");
    _ = api_files.addCopyFile(b.path("chapulin_pem.zig"), "chapulin_pem.zig");
    _ = api_files.addCopyFile(b.path("chapulin_dnssec.zig"), "chapulin_dnssec.zig");
    _ = api_files.addCopyFile(b.path("chapulin_jws.zig"), "chapulin_jws.zig");
    _ = api_files.addCopyFile(b.path("chapulin_scram.zig"), "chapulin_scram.zig");
    _ = api_files.addCopyFile(b.path("chapulin_hash.zig"), "chapulin_hash.zig");
    _ = api_files.addCopyFile(b.path("chapulin_x509.zig"), "chapulin_x509.zig");
    _ = api_files.addCopyFile(b.path("chapulin_xchacha20.zig"), "chapulin_xchacha20.zig");
    _ = api_files.addCopyFile(b.path("chapulin_xwing.zig"), "chapulin_xwing.zig");
    _ = api_files.addCopyFile(b.path("chapulin_aes256_gcm.zig"), "chapulin_aes256_gcm.zig");
    _ = api_files.addCopyFile(b.path("chapulin_chacha20_poly1305.zig"), "chapulin_chacha20_poly1305.zig");
    _ = api_files.addCopyFile(b.path("chapulin_certificate_request.zig"), "chapulin_certificate_request.zig");
    _ = api_files.addCopyFile(b.path("chapulin_cpu.zig"), "chapulin_cpu.zig");
    _ = api_files.addCopyFile(b.path("chapulin_cfg.zig"), "chapulin_cfg.zig");
    _ = api_files.addCopyFile(b.path("chapulin_identity.zig"), "chapulin_identity.zig");
    _ = api_files.addCopyFile(b.path("chapulin_session.zig"), "chapulin_session.zig");
    _ = api_files.addCopyFile(b.path("chapulin_tcp_io.zig"), "chapulin_tcp_io.zig");
    _ = api_files.add("defines.txt", lines(b, plan.defs));
    const api = b.createModule(.{
        .root_source_file = root,
        .imports = &.{.{ .name = "chapulin_c", .module = translated }},
    });
    // The module carries the object, so a program links it by importing
    // the module, once however many of its modules import it, and adds no
    // object of its own: a second addObjectFile of the same object defines
    // every public name twice.
    api.addObjectFile(object);
    return .{
        .plan = plan,
        .object = object,
        .api = api,
        .library_object = .{ .path = object, .header = header, .options = options, .flags = flags },
    };
}

/// The Makefile's refusals of a SUITE or KEX value beside PROFILE=cnsa2,
/// which fixes both (docs/decisions.md 151). It raises them before any
/// other axis block, so this runs before refuseUnbuildable.
fn refuseProfileAxes(profile: Profile, suite: ?Suite, kex: ?Kex) void {
    if (profile != .cnsa2) return;
    if (suite) |value| std.process.fatal("PROFILE=cnsa2 fixes the cipher suite at TLS_AES_256_GCM_SHA384: drop SUITE={t}", .{value});
    if (kex) |value| std.process.fatal("PROFILE=cnsa2 fixes the key exchange at ML-KEM-1024: drop KEX={t}", .{value});
}

/// OPENSSL_API_AXES: the one configuration the OpenSSL API sits on. openssl/chapulin_object.h stops
/// the compile of an object that lacks what the layer needs or imports a hook. This refusal comes
/// before any compile, and takes no axis whose calls the archives would hide.
fn refuseOpensslAxes(request: TransportRequest, config: Config) void {
    const matches = request == .@"tcp-nonblocking" and config.role == .both and config.trust == .webpki and
        config.rand == .session and config.suite == .aesgcm and config.exporter == .on and
        config.hash == .on and config.scram == .on and config.x509_fields == .on and
        config.keylog == .off and config.dnssec == .off and config.jws == .off and
        config.xchacha20 == .off and config.xwing == .off and config.aes256_gcm == .off and config.certificate_request == .off and
        std.mem.eql(u8, config.tx_record orelse "", "16384");
    if (matches) return;
    std.process.fatal("OPENSSL_API={t} sits on one configuration: RAND=session TRUST=webpki TRANSPORT=tcp-nonblocking " ++
        "ROLE=both SUITE=aesgcm EXPORTER=on TX_RECORD=16384 HASH=on SCRAM=on X509_FIELDS=on", .{config.openssl_api.?});
}

/// Every $(error) the Makefile's axis blocks raise for a combination of
/// values, in the Makefile's order and with its words.
fn refuseUnbuildable(config: Config) void {
    const fatal = std.process.fatal;
    const client_trusts = "use TRUST=raw-rsa, TRUST=raw-ecdsa, TRUST=ca-rsa, TRUST=ca-ecdsa or TRUST=webpki";
    switch (config.role) {
        .server => if (config.trust != .none)
            fatal("ROLE=server judges no peer certificate, so it has no trust mode to choose; use TRUST=none", .{}),
        .both => if (config.trust == .none) {
            fatal("ROLE=both carries a client, which judges a peer certificate; TRUST=none is ROLE=server only, so " ++ client_trusts, .{});
        } else if (pinsMldsa(config.trust) and config.profile != .cnsa2) {
            fatal("ROLE=both TRUST={t}: an ML-DSA-87 pin builds a raw or ca client alone, so drop ROLE=both (docs/decisions.md 295)", .{config.trust});
        },
        .client => if (config.trust == .none)
            fatal("TRUST=none is the ROLE=server value; a client judges a peer certificate, so " ++ client_trusts, .{}),
    }
    if (config.kex != null and !deviceClient(config)) {
        fatal("KEX={t} chooses the group of a raw or ca client, and TRUST={t} ROLE={t} is not one: a TRUST=webpki " ++
            "client offers X25519MLKEM768 and x25519 in every build, and a server role holds both in every build " ++
            "(docs/decisions.md 53 and 54). Drop KEX, and set ch_cfg.require_pq for the hybrid alone", .{ config.kex.?, config.trust, config.role });
    }
    if (config.kex == .x25519 and pinsMldsa(config.trust)) {
        fatal("KEX=x25519 TRUST={t}: an ML-DSA-87 pin runs the X25519MLKEM768 hybrid alone, so drop KEX=x25519 (docs/decisions.md 295)", .{config.trust});
    }
    if (config.exporter == .on and config.transport == .@"quic-nonblocking") {
        fatal("EXPORTER=on has no QUIC entry point: ch_export is a record-layer call, so use TRANSPORT=tcp-blocking or TRANSPORT=tcp-nonblocking", .{});
    }
    if (config.jws == .on and config.trust != .webpki) {
        fatal("JWS=on needs TRUST=webpki, whose object packages the PKCS#1 v1.5 verifier the RS256 check shares", .{});
    }
    if (config.scram == .on and config.trust != .webpki) {
        fatal("SCRAM=on needs TRUST=webpki, whose object packages SHA-384, SHA-512 and the DER reader the channel binding reads a certificate with", .{});
    }
    if (config.hash == .on and config.trust != .webpki) {
        fatal("HASH=on needs TRUST=webpki, whose object packages SHA-384, SHA-512 and SHA-3", .{});
    }
    if (config.scram == .on and config.hash != .on) {
        fatal("SCRAM=on needs HASH=on: SCRAM's H() and HMAC() are hash.h's ch_sha256_hash and ch_hmac", .{});
    }
    if (config.x509_fields == .on and config.trust != .webpki) {
        fatal("X509_FIELDS=on needs TRUST=webpki, whose object packages the DER reader and gives the certificates", .{});
    }
    if (config.xchacha20 == .on and config.trust != .webpki) {
        fatal("XCHACHA20=on needs TRUST=webpki, the object every other axis of calls builds on", .{});
    }
    if (config.xwing == .on and config.trust != .webpki) {
        fatal("XWING=on needs TRUST=webpki, the object every other axis of calls builds on", .{});
    }
    if (config.aes256_gcm == .on and config.trust != .webpki) {
        fatal("AES256_GCM=on needs TRUST=webpki, the object every other axis of calls builds on", .{});
    }
    if (config.aes256_gcm == .on and config.suite != .aesgcm) {
        fatal("AES256_GCM=on needs SUITE=aesgcm, whose object runs a secret key on the AES instructions", .{});
    }
    if (config.certificate_request == .on and config.trust != .webpki) {
        fatal("CERTIFICATE_REQUEST=on needs TRUST=webpki, whose object packages the P-256 signer", .{});
    }
    if (config.dnssec == .on and config.trust != .webpki) {
        fatal("DNSSEC=on needs TRUST=webpki, whose object packages the PKCS#1 v1.5 verifier the RSA check shares", .{});
    }
    if (config.keylog == .on and config.role == .client and config.trust != .webpki) {
        fatal("KEYLOG=on is refused for a device client: use TRUST=webpki, ROLE=server or ROLE=both", .{});
    }
    if (config.suite == .aesgcm and config.role == .client and config.profile == .general and config.trust != .webpki) {
        fatal("SUITE=aesgcm is refused for a device client: use TRUST=webpki, ROLE=server, ROLE=both or PROFILE=cnsa2", .{});
    }
    if (config.profile == .cnsa2 and !deviceClient(config) and !cnsa2Server(config)) {
        fatal("PROFILE=cnsa2 is a raw or ca client's profile or a server's: TRUST={t} ROLE={t} is neither (docs/decisions.md 151 and 162)", .{ config.trust, config.role });
    }
    if (config.profile == .cnsa2 and deviceClient(config) and config.aes != .@"extern") {
        fatal("PROFILE=cnsa2 runs AES-256 on a device object: use AES=extern, with -DCH_AES_EXTERN_CONSTANT_TIME in CFLAGS", .{});
    }
    if (config.tx_record) |text| {
        if (config.transport == .@"quic-nonblocking") {
            fatal("TX_RECORD={s} sizes a TLS record, and TRANSPORT=quic-nonblocking seals none: drop TX_RECORD, or use TRANSPORT=tcp-blocking or TRANSPORT=tcp-nonblocking", .{text});
        }
        if (!recordSize(text)) {
            fatal("TX_RECORD={s} is not a record size; use a decimal integer from 512 to 16384, or leave TX_RECORD empty for 512", .{text});
        }
    }
}

/// An option the Makefile reads as unset when it is empty.
fn nonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
}

/// Whether text is a value the Makefile's TX_RECORD takes: a decimal
/// integer with no leading zero, from 512 to 16384. The define repeats the
/// text, and C reads a leading zero as octal, so the rule is the text's
/// and not only the number's.
fn recordSize(text: []const u8) bool {
    if (text.len == 0 or text[0] == '0') return false;
    for (text) |c| {
        if (!std.ascii.isDigit(c)) return false;
    }
    const n = std.fmt.parseInt(u32, text, 10) catch return false;
    return n >= 512 and n <= 16384;
}

/// The Makefile's refusals of a speed value for a host object, which holds
/// each fast path beside the portable code and lets each session pick from
/// ch_cfg.cpu (docs/decisions.md 89). AES and WIDEMUL choose a device
/// object's AES and multiply. A host object holds the AES instructions, and
/// in a QUIC object the table beside them, and both multiplies. The values
/// that chose a fast path when the object was built are gone, so Aes and
/// Widemul do not name them, and zig build refuses them as it refuses any
/// other value. The X25519 and CHACHA options are gone whole, so zig build
/// refuses each as it refuses any option this file does not declare: a host
/// object holds the wide field, which each session's multiply bit picks,
/// and runs the vector ChaCha20 in every session.
fn refuseSpeedOnHost(config: Config, target: std.Target) void {
    if (!hostObject(config, target)) return;
    const builds = "on this target builds a host object, which ";
    const device = ", or build the device object: a device target, or HOST_TARGET set empty";
    if (config.aes) |aes| {
        std.process.fatal("AES={t} chooses a device object's AES, and TRUST={t} ROLE={t} " ++ builds ++
            "holds the AES instructions and picks them per session from ch_cfg.cpu " ++
            "(docs/decisions.md 89): drop AES" ++ device, .{ aes, config.trust, config.role });
    }
    if (config.widemul) |widemul| {
        std.process.fatal("WIDEMUL={t} chooses a device object's multiply, and TRUST={t} ROLE={t} " ++ builds ++
            "holds both multiplies and picks one per session from ch_cfg.cpu " ++
            "(docs/decisions.md 89): drop WIDEMUL" ++ device, .{ widemul, config.trust, config.role });
    }
}

/// The host test, as the Makefile's HOST_TARGET runs it on cc
/// (docs/decisions.md 89): the target is arm64 or x86-64, and it has NEON or
/// SSE2 on a little-endian core. Zig names a big-endian arm64 target
/// aarch64_be, which is neither architecture here. The Makefile's third
/// probe, unsigned __int128, asks nothing more of either architecture:
/// clang, which compiles every source here, defines __SIZEOF_INT128__ for
/// both under every ABI, x32 and ILP32 included.
fn hostTarget(target: std.Target) bool {
    return switch (target.cpu.arch) {
        .aarch64 => target.cpu.has(.aarch64, .neon),
        .x86_64 => target.cpu.has(.x86, .sse2),
        else => false,
    };
}

/// Whether config builds a host object for target (docs/decisions.md 89):
/// TRUST=webpki, ROLE=server and ROLE=both where the host test passed. The
/// test's result is HOST_TARGET's where a check set it, as the Makefile
/// takes its own, and hostTarget's answer for the target everywhere else.
fn hostObject(config: Config, target: std.Target) bool {
    const passed = if (config.host_target) |text| text.len != 0 else hostTarget(target);
    return passed and !deviceClient(config);
}

/// The target the object compiles for: target, with the CPU feature
/// evex512 added where config builds an x86-64 host object. rsa_ifma.c's
/// functions take and return 512-bit
/// vectors under a target attribute that turns on AVX-512F and AVX-512
/// IFMA (docs/decisions.md 119). Zig passes clang every feature of the
/// target CPU, on or off, and for a CPU without AVX-512, such as baseline
/// or znver3, that list turns evex512 off. The attribute does not turn it
/// back on, so clang refuses every 512-bit argument and return value.
/// evex512 alone turns on no instruction: it lets the AVX-512 instructions
/// some other feature turns on use the 512-bit registers. So, as in make's
/// object, only the functions under the attribute hold AVX-512
/// instructions. A -mevex512 flag fails every file under -Werror, because
/// clang calls it deprecated, and neither clang nor gcc takes evex512 in a
/// target attribute.
fn withEvex512(b: *std.Build, config: Config, target: std.Build.ResolvedTarget) std.Build.ResolvedTarget {
    if (target.result.cpu.arch != .x86_64 or !hostObject(config, target.result)) return target;
    if (target.result.cpu.has(.x86, .evex512)) return target;
    var query = target.query;
    query.cpu_features_add.addFeature(@intFromEnum(std.Target.x86.Feature.evex512));
    return b.resolveTargetQuery(query);
}

/// The PROFILE=cnsa2 server (docs/decisions.md 162), a host object alone.
fn cnsa2Server(config: Config) bool {
    return config.profile == .cnsa2 and config.role == .server;
}

/// TRUST=raw-mldsa and TRUST=ca-mldsa, which pin an ML-DSA-87 key
/// (docs/decisions.md 157 and 295).
fn pinsMldsa(trust: Trust) bool {
    return trust == .@"raw-mldsa" or trust == .@"ca-mldsa";
}

/// The TRUST=raw-mldsa and TRUST=ca-mldsa clients, which present an
/// ML-DSA-87 certificate and decode its key with ch_mldsa_key_from_pem
/// (docs/decisions.md 257 and 295).
fn clientSignsMldsa(config: Config) bool {
    return config.role == .client and pinsMldsa(config.trust);
}

/// A host server outside the profile, which signs ML-DSA-87 beside ECDSA
/// P-256 and RSA-PSS (docs/decisions.md 180).
fn signsMldsaBeside(config: Config, host: bool) bool {
    return host and config.role != .client and config.profile != .cnsa2;
}

/// A raw or ca client of the general profile that runs the
/// X25519MLKEM768 hybrid: KEX=pq, the Makefile's default, or no KEX value
/// at all (docs/decisions.md 291). The profile fixes its own group.
fn kexPq(config: Config) bool {
    return config.profile != .cnsa2 and deviceClient(config) and (config.kex orelse .pq) == .pq;
}

/// A raw or ca client: the one build whose key exchange KEX chooses, and
/// the one product that builds the portable object on a host target.
fn deviceClient(config: Config) bool {
    return config.role == .client and switch (config.trust) {
        .@"raw-rsa", .@"raw-ecdsa", .@"ca-rsa", .@"ca-ecdsa", .@"raw-mldsa", .@"ca-mldsa" => true,
        .webpki, .none => false,
    };
}

/// LIB_DEF, LIB_SRCS and PUBLIC, assembled from the axis blocks as the
/// Makefile assembles them, for an object compiled for target.
fn computePlan(b: *std.Build, config: Config, target: std.Target) Plan {
    // A host object (docs/decisions.md 89): TRUST=webpki, ROLE=server and
    // ROLE=both on a target that passes the host test. A raw or ca client
    // builds the portable object on every target.
    const host = hostObject(config, target);
    if (cnsa2Server(config) and !host) {
        std.process.fatal("PROFILE=cnsa2 ROLE=server is a host object: build it where the compiler targets arm64 or x86-64 with HOST_TARGET set (docs/decisions.md 162)", .{});
    }
    const aes = config.aes orelse .soft;
    // AES_ADD: a host object holds the AES instructions, and a QUIC one the
    // table beside them for the public keys of a session whose caller did
    // not set CH_CPU_CONSTANT_TIME_AES (aes.h); a device object holds the
    // one implementation AES names.
    const aes_impl: Names = if (host) &aes_hw_srcs else switch (aes) {
        .soft => &.{"quic_aes_soft.c"},
        .@"extern" => &.{"aes_extern.c"},
    };
    const aes_quic_impl: Names = if (host) concat(b, &.{ aes_impl, &.{"quic_aes_soft.c"} }) else aes_impl;
    const suite_add: Names = if (config.suite == .aesgcm)
        concat(b, &.{ &.{"aes.c"}, aes_impl, &.{ "gcm.c", "sha512.c", "sha512_compress.c" } })
    else
        &.{};
    const trust = trustAxis(b, config.trust);
    var transport = transportAxis(b, config.transport, aes_quic_impl);
    const role = roleAxis(b, config, &transport);
    // ROLE=both keeps both verifiers, whatever the client half pins.
    // A PROFILE=cnsa2 server holds neither the RSA nor the P-256 verifier.
    const pin_filter: Names = if (cnsa2Server(config)) &.{ "rsa.c", "rsa_mont.c", "p256.c" } else if (config.role == .both) &.{} else pinFilter(config.trust);

    var defs = concat(b, &.{ pinDefs(config.trust), trust.defs, transport.defs, if (host) &.{} else aesDefs(aes), if (config.suite == .aesgcm) &.{"-DCH_SUITE_AES_GCM"} else &.{}, role.defs });
    // LIB_KEPT: SRCS after every axis's filter.
    const kept = without(b, &srcs, concat(b, &.{ pin_filter, trust.filter, transport.filter, role.filter }));
    var lib_srcs = concat(b, &.{
        kept,
        trust.add,
        transport.add,
        without(b, role.add, concat(b, &.{ kept, trust.add })),
        without(b, suite_add, concat(b, &.{ trust.add, transport.add, role.add })),
    });

    if (kexPq(config)) defs = concat(b, &.{ defs, &.{"-DCH_KEX_PQ"} });
    // The profile's one group, ML-KEM-1024. Its object holds no X25519
    // field, which it never runs (docs/decisions.md 151).
    if (config.profile == .cnsa2) {
        defs = concat(b, &.{ defs, &.{ "-DCH_PROFILE_CNSA2", "-DCH_MLKEM_1024" } });
        lib_srcs = concat(b, &.{ without(b, lib_srcs, &.{"x25519.c"}), &kex_hybrid_srcs });
    }
    if (config.profile != .cnsa2 and (kexPq(config) or config.trust == .webpki or config.role != .client)) lib_srcs = concat(b, &.{ lib_srcs, &kex_hybrid_srcs });
    // CPU_RUNTIME_DEF: the host object, which each session's ch_cfg.cpu
    // describes the CPU to.
    if (host) defs = concat(b, &.{ defs, &.{"-DCH_CPU_RUNTIME"} });
    // ML-DSA-87's signer and verifier in every host server object, beside
    // its ECDSA and RSA identities (docs/decisions.md 180). The profile's
    // server added them with its role.
    if (signsMldsaBeside(config, host)) {
        defs = concat(b, &.{ defs, &.{"-DCH_SIGN_MLDSA"} });
        lib_srcs = concat(b, &.{ lib_srcs, without(b, concat(b, &.{ &mldsa_srcs, &mldsa_sign_srcs }), lib_srcs) });
    }
    // The wide X25519 field, which a session's
    // CH_CPU_CONSTANT_TIME_MULTIPLY bit picks (docs/decisions.md 52 and 89),
    // and the field on MULX and ADX, which CH_CPU_BMI2_ADX beside it picks
    // for a shared secret, whose body compiles on x86-64 alone
    // (docs/decisions.md 165).
    if (host and config.profile != .cnsa2) lib_srcs = concat(b, &.{ lib_srcs, &.{ "x25519_wide.c", "x25519_adx.c" } });
    // The wide P-256 files, which the same bit picks, in an object that
    // carries the curve (docs/decisions.md 94).
    if (host and contains(lib_srcs, "p256_point.c")) lib_srcs = concat(b, &.{ lib_srcs, &p256_wide_srcs });
    // secp521r1's key exchange, in a host object whose role holds the
    // server's key exchange, outside PROFILE=cnsa2 (docs/decisions.md 261).
    if (host and config.profile != .cnsa2 and contains(lib_srcs, "srv_kex.c")) lib_srcs = concat(b, &.{ lib_srcs, &p521_ecdh_srcs });
    // P-384's 64-bit field, points and verifier, which p384.c calls in a
    // host object, in every session (docs/decisions.md 97).
    if (host and contains(lib_srcs, "p384.c")) lib_srcs = concat(b, &.{ lib_srcs, &p384_wide_srcs });
    // sha512_host_of: the SHA-512 compression function over whole blocks in
    // plain C, which sha512.c's first arm calls in a host object, in every
    // session, in sha512_compress.c's place (docs/decisions.md 127).
    if (host and contains(lib_srcs, "sha512.c")) lib_srcs = concat(b, &.{ without(b, lib_srcs, &.{"sha512_compress.c"}), &.{"sha512_compress_blocks.c"} });
    // RSA_MONT64_SRCS: the 64-bit Montgomery arithmetic rsa_mont.c calls
    // in a host object, for the public operation of both RSA verifiers in
    // every session (docs/decisions.md 95), its blocks of four words
    // (docs/decisions.md 118), its rows on _addcarry_u64, which a gcc build
    // alone runs and Zig's clang compiles to nothing (docs/decisions.md
    // 122), and the public operation on AVX-512 IFMA and on AVX2, which a
    // session's CH_CPU_AVX512_IFMA and CH_CPU_AVX2 bits pick on x86-64 and
    // which hold nothing on arm64 (docs/decisions.md 119 and 122).
    if (host and contains(lib_srcs, "rsa_mont.c")) lib_srcs = concat(b, &.{ lib_srcs, &.{ "rsa_mont64.c", "rsa_mont64_blocks.c", "rsa_mont64_addcarry.c", "rsa_ifma.c", "rsa_avx2.c", "rsa_mont64_exp.c" } });
    // RSA_SIGN64_SRCS: the signer on those words, which a session's
    // CH_CPU_CONSTANT_TIME_MULTIPLY bit picks over rsa_sign.c's ladder
    // (docs/decisions.md 95), and its exponentiations on AVX-512 IFMA,
    // which a session's CH_CPU_AVX512_IFMA bit picks beside it on x86-64
    // and which hold nothing on arm64 (docs/decisions.md 120), and the
    // window's multiplication and square on MULX and ADX, which a session's
    // CH_CPU_BMI2_ADX bit picks beside the multiply bit on x86-64 and which
    // hold nothing on arm64 (docs/decisions.md 183).
    if (host and contains(lib_srcs, "rsa_sign.c")) lib_srcs = concat(b, &.{ lib_srcs, &.{ "rsa_sign64.c", "rsa_sign64_wipe.c", "rsa_ifma_sign.c", "rsa_mont64_adx.c" } });
    // The vector NTT every session of a host object runs in place of
    // mlkem_poly.c's loops, in an object that carries ML-KEM
    // (docs/decisions.md 101).
    if (host and contains(lib_srcs, "mlkem.c")) lib_srcs = concat(b, &.{ lib_srcs, &.{"mlkem_vector.c"} });
    // ML-DSA-87's NTT on four 32-bit lanes, which mldsa.c runs in every
    // session and the signer under a session's CH_CPU_CONSTANT_TIME_MULTIPLY
    // bit, in an object that carries ML-DSA-87. On x86-64 it holds nothing
    // (docs/decisions.md 172).
    if (host and contains(lib_srcs, "mldsa.c")) lib_srcs = concat(b, &.{ lib_srcs, &.{"mldsa_vector.c"} });
    // The four-way Keccak and ML-KEM's copy over it, which a session's
    // CH_CPU_AVX2 bit picks on x86-64, in an object that carries ML-KEM. On
    // arm64 both hold nothing (docs/decisions.md 107).
    if (host and contains(lib_srcs, "mlkem.c")) lib_srcs = concat(b, &.{ lib_srcs, &.{ "keccak_avx2.c", "keccak_avx512.c", "mlkem_avx2.c" } });
    // ML-DSA-87's matrix four entries at a time on the four-way Keccak,
    // which a session's CH_CPU_AVX2 bit picks on x86-64, in an object that
    // carries ML-DSA-87. On arm64 both hold nothing (docs/decisions.md 178).
    if (host and contains(lib_srcs, "mldsa.c") and !contains(lib_srcs, "keccak_avx2.c")) lib_srcs = concat(b, &.{ lib_srcs, &.{ "keccak_avx2.c", "keccak_avx512.c" } });
    if (host and contains(lib_srcs, "mldsa.c")) lib_srcs = concat(b, &.{ lib_srcs, &.{"mldsa_avx2.c"} });
    // The two-way Keccak and its samplers of ML-KEM's matrix and ML-DSA-87's
    // A, which every session runs on arm64. On x86-64 they hold nothing
    // (docs/decisions.md 198).
    if (host and (contains(lib_srcs, "mlkem.c") or contains(lib_srcs, "mldsa.c"))) lib_srcs = concat(b, &.{ lib_srcs, &.{"keccak_neon.c"} });
    if (host and contains(lib_srcs, "mlkem.c")) lib_srcs = concat(b, &.{ lib_srcs, &.{"mlkem_neon.c"} });
    if (host and contains(lib_srcs, "mldsa.c")) lib_srcs = concat(b, &.{ lib_srcs, &.{"mldsa_neon.c"} });
    // CHACHA_VECTOR_SRCS: the vector ChaCha20 every session of a host
    // object runs, the AVX2 kernel a session's CH_CPU_AVX2 bit picks on
    // x86-64 (docs/decisions.md 82, 89 and 90), and the AVX-512 kernel its
    // CH_CPU_AVX512_IFMA bit picks there.
    if (host) lib_srcs = concat(b, &.{ lib_srcs, &.{ "chacha20_vector.c", "chacha20_sve2.c", "chacha20_avx2.c", "chacha20_avx512.c" } });
    // AVX512_WIPE_SRCS: the wipe of every vector register and the mask
    // registers k1 to k7, which an x86-64 kernel that ran secrets through
    // 512-bit registers calls before it returns. An x86-64 host object
    // alone lists it: on arm64 the file has no body, and -Wpedantic
    // refuses a translation unit with no declaration.
    if (host and target.cpu.arch == .x86_64) lib_srcs = concat(b, &.{ lib_srcs, &.{"avx512_wipe.c"} });
    if (config.exporter == .on) defs = concat(b, &.{ defs, &.{ "-DCH_EXPORTER", "-DHKDF_LABEL_MAX=32" } });
    if (config.keylog == .on) defs = concat(b, &.{ defs, &.{"-DCH_KEYLOG"} });
    if (config.dnssec == .on) {
        if (!host) std.process.fatal("DNSSEC=on needs a host object: the RSA check runs on rsa_mont64.c, so build for arm64 or x86-64 with HOST_TARGET=yes", .{});
        defs = concat(b, &.{ defs, &.{"-DCH_DNSSEC"} });
    }
    if (config.jws == .on) {
        if (!host) std.process.fatal("JWS=on needs a host object: the RS256 check runs on rsa_mont64.c, so build for arm64 or x86-64 with HOST_TARGET=yes", .{});
        defs = concat(b, &.{ defs, &.{"-DCH_JWS"} });
    }
    if (config.scram == .on) {
        if (!host) std.process.fatal("SCRAM=on needs a host object: no device object has a measured budget for its calls, so build for arm64 or x86-64 with HOST_TARGET=yes", .{});
        defs = concat(b, &.{ defs, &.{"-DCH_SCRAM"} });
    }
    if (config.hash == .on) {
        if (!host) std.process.fatal("HASH=on needs a host object: no device object has a measured budget for its calls, so build for arm64 or x86-64 with HOST_TARGET=yes", .{});
        defs = concat(b, &.{ defs, &.{"-DCH_HASH"} });
    }
    if (config.x509_fields == .on) {
        if (!host) std.process.fatal("X509_FIELDS=on needs a host object: no device object has a measured budget for its calls, so build for arm64 or x86-64 with HOST_TARGET=yes", .{});
        defs = concat(b, &.{ defs, &.{"-DCH_X509_FIELDS"} });
    }
    if (config.xchacha20 == .on) {
        if (!host) std.process.fatal("XCHACHA20=on needs a host object: no device object has a measured budget for its calls, so build for arm64 or x86-64 with HOST_TARGET=yes", .{});
        defs = concat(b, &.{ defs, &.{"-DCH_XCHACHA20"} });
    }
    if (config.xwing == .on) {
        if (!host) std.process.fatal("XWING=on needs a host object: no device object has a measured budget for its calls, so build for arm64 or x86-64 with HOST_TARGET=yes", .{});
        defs = concat(b, &.{ defs, &.{"-DCH_XWING"} });
    }
    if (config.aes256_gcm == .on) {
        if (!host) std.process.fatal("AES256_GCM=on needs a host object: no device object has a measured budget for its calls, so build for arm64 or x86-64 with HOST_TARGET=yes", .{});
        defs = concat(b, &.{ defs, &.{"-DCH_AES256_GCM"} });
    }
    if (config.certificate_request == .on) {
        if (!host) std.process.fatal("CERTIFICATE_REQUEST=on needs a host object: no device object has a measured budget for its calls, so build for arm64 or x86-64 with HOST_TARGET=yes", .{});
        defs = concat(b, &.{ defs, &.{"-DCH_CERTIFICATE_REQUEST"} });
    }
    const widemul = config.widemul orelse .decomposed;
    if (widemul == .native) defs = concat(b, &.{ defs, &.{"-DCH_NATIVE_WIDEMUL"} });
    // A host object holds both multiplies, and each session's
    // CH_CPU_CONSTANT_TIME_MULTIPLY bit picks one: the native copy of every
    // copied file the object carries (docs/decisions.md 87 and 89).
    if (host) lib_srcs = concat(b, &.{ lib_srcs, nativeCopies(b, lib_srcs) });
    // The vector Poly1305 multiplies, so a host object holds it as the
    // native copy the multiply bit picks, and a device object holds none
    // (docs/decisions.md 83 and 89). The AVX2 Poly1305 and the AVX-512
    // IFMA Poly1305 join it the same way, and have a body on x86-64 alone
    // (docs/decisions.md 110).
    if (host) lib_srcs = concat(b, &.{ lib_srcs, &.{ "poly1305_vector_native.c", "poly1305_avx2_native.c", "poly1305_ifma_native.c" } });
    // The one-pass ChaCha20-Poly1305 seal and open run on the AVX2
    // Poly1305's multiply, so a host object holds them beside it, with a
    // body on x86-64 alone (docs/decisions.md 199). The AVX-512 one pass
    // runs on the IFMA Poly1305's multiply, and joins them the same way
    // (docs/decisions.md 226).
    if (host) lib_srcs = concat(b, &.{ lib_srcs, &.{ "aead_avx2.c", "aead_avx512.c" } });
    // hash_hw_of: SHA-256 on the CPU's SHA-256 instructions beside
    // sha256.c, and hkdf.c and keysched.c compiled once more over it, which
    // a session's CH_CPU_CONSTANT_TIME_SHA256 bit picks. With SUITE=aesgcm,
    // whose key schedule and transcript run SHA-384 under a session's
    // value, SHA-512 on arm64's SHA-512 instructions stands beside
    // sha512.c too (docs/decisions.md 93), and so it does with HASH=on,
    // whose SHA-384 and SHA-512 calls take a value (docs/decisions.md 246),
    // and with JWS=on or DNSSEC=on, whose calls hash with SHA-384 and
    // SHA-512 under the caller's value (docs/decisions.md 330).
    if (host) lib_srcs = concat(b, &.{ lib_srcs, hashHwSources(b, lib_srcs) });
    if (config.tx_record) |text| defs = concat(b, &.{ defs, &.{b.fmt("-DCH_TX_PT={s}", .{text})} });
    if (config.rand == .drbg) {
        defs = concat(b, &.{ defs, &.{"-DCH_RAND_DRBG"} });
        lib_srcs = concat(b, &.{ lib_srcs, &.{"drbg.c"} });
    }
    if (config.rand == .@"extern") defs = concat(b, &.{ defs, &.{"-DCH_RAND_EXTERN"} });
    // Each session names its own source in ch_cfg, so the object packages
    // no generator, exports nothing more and imports no ch_rand_bytes.
    if (config.rand == .session) defs = concat(b, &.{ defs, &.{"-DCH_RAND_SESSION"} });

    // The hardware statement, which the Makefile takes in CFLAGS.
    if (config.aes_extern_constant_time) defs = concat(b, &.{ defs, &.{"-DCH_AES_EXTERN_CONSTANT_TIME"} });

    const public_rand: Names = if (config.rand == .drbg) &.{ "ch_drbg_seed", "ch_rand_bytes" } else &.{};
    const public_export: Names = if (config.exporter == .on) &.{"ch_export"} else &.{};
    const public_ca: Names = if (trustsCa(config.trust)) &.{"ch_pubkey_from_pem"} else &.{};
    // PUBLIC_PEM: the chain and the key in every server role, the CA
    // bundle in every TRUST=webpki object, and the CRLs in an object with
    // both.
    const public_pem = concat(b, &.{
        // A TRUST=webpki client decodes the identity it presents with the server's three calls
        // (docs/decisions.md 257).
        if (cnsa2Server(config)) &public_pem_server_cnsa2 else if (config.role != .client or config.trust == .webpki) &public_pem_server else &.{},
        if (signsMldsaBeside(config, host) or clientSignsMldsa(config)) &.{"ch_mldsa_key_from_pem"} else &.{},
        if (config.trust == .webpki) &public_pem_webpki else &.{},
        if (config.trust == .webpki and config.role != .client) &public_pem_webpki_server else &.{},
    });
    const public_dnssec_names: Names = if (config.dnssec == .on) &public_dnssec else &.{};
    // ch_jws_sign is an object's with a server role alone (docs/decisions.md 223).
    const public_jws_names: Names = if (config.jws != .on) &.{} else if (config.role == .both) &public_jws_signer else &public_jws;
    const public_scram_names: Names = if (config.scram == .on) &public_scram else &.{};
    const public_hash_names: Names = if (config.hash == .on) &public_hash else &.{};
    const public_x509_fields_names: Names = if (config.x509_fields == .on) &public_x509_fields else &.{};
    const public_xchacha20_names: Names = if (config.xchacha20 == .on) &public_xchacha20 else &.{};
    const public_xwing_names: Names = if (config.xwing == .on) &public_xwing else &.{};
    const public_aes256_gcm_names: Names = if (config.aes256_gcm == .on) &public_aes256_gcm else &.{};
    const public_certificate_request_names: Names = if (config.certificate_request == .on) &public_certificate_request else &.{};
    // PUBLIC_REPORT: session_report.h's read calls, each under the defines of the field it reads.
    const quic = config.transport == .@"quic-nonblocking";
    const public_report_names = concat(b, &.{
        &public_report_always,
        if (config.trust == .webpki or quic or config.role != .client) &.{"ch_alpn_selected"} else &.{},
        if (config.trust == .webpki) &.{ "ch_server_cert_type", "ch_peer_certificate", "ch_peer_scheme" } else &.{},
        if (config.role != .client) &.{ "ch_client_auth", "ch_sni_len" } else &.{},
        if (quic) &.{} else &.{ "ch_read_closed", "ch_peer_limit" },
    });
    const names = concat(b, &.{ role.public, public_rand, public_ca, public_pem, public_export, &.{"ch_build"}, public_dnssec_names, public_jws_names, public_scram_names, public_hash_names, public_x509_fields_names, public_xchacha20_names, public_xwing_names, public_aes256_gcm_names, public_certificate_request_names, public_report_names });

    // The hooks the object imports, which the image defines
    // (docs/porting.md) and lib-check admits as undefined. An AES=extern
    // device object imports ch_aes_block where it compiles AES: under QUIC,
    // and under SUITE=aesgcm.
    const compiles_aes = config.transport == .@"quic-nonblocking" or config.suite == .aesgcm;
    const hooks = concat(b, &.{
        &.{"ch_assert_fail"},
        if (config.rand == .@"extern") &.{"ch_rand_bytes"} else &.{},
        if (config.keylog == .on) &.{"ch_keylog"} else &.{},
        if (!host and aes == .@"extern" and compiles_aes) &.{"ch_aes_block"} else &.{},
    });
    return .{
        .srcs = lib_srcs,
        .defs = defs,
        .public = symbolNames(b, config.transport, names),
        .headers = headersDeclaring(b, concat(b, &.{ names, hooks })),
    };
}

/// The header of each declaration that declares one of names, in the
/// order of declarations. A name no header there declares stops the
/// build, so a new export cannot leave the module without its header.
fn headersDeclaring(b: *std.Build, names: Names) Names {
    for (names) |name| {
        for (declarations) |declaration| {
            if (contains(declaration.names, name)) break;
        } else std.process.fatal("build.zig's declarations name no header that declares {s}", .{name});
    }
    var out = std.ArrayList([]const u8).initCapacity(b.allocator, declarations.len) catch @panic("OOM");
    for (declarations) |declaration| {
        for (declaration.names) |declared| {
            if (contains(names, declared)) {
                out.appendAssumeCapacity(declaration.header);
                break;
            }
        }
    }
    return out.items;
}

fn trustsCa(trust: Trust) bool {
    return trust == .@"ca-rsa" or trust == .@"ca-ecdsa" or trust == .@"ca-mldsa";
}

/// PIN_DEF: the ecdsa or mldsa half of a pinned trust value.
fn pinDefs(trust: Trust) Names {
    return switch (trust) {
        .@"raw-ecdsa", .@"ca-ecdsa" => &.{"-DCH_PIN_ECDSA"},
        .@"raw-mldsa", .@"ca-mldsa" => &.{"-DCH_PIN_MLDSA"},
        else => &.{},
    };
}

/// PIN_FILTER: the verifier a pinned trust value does not name.
fn pinFilter(trust: Trust) Names {
    return switch (trust) {
        .@"raw-rsa", .@"ca-rsa" => &.{"p256.c"},
        .@"raw-ecdsa", .@"ca-ecdsa" => &.{ "rsa.c", "rsa_mont.c" },
        .@"raw-mldsa", .@"ca-mldsa" => &.{ "rsa.c", "rsa_mont.c", "p256.c" },
        .webpki, .none => &.{},
    };
}

fn aesDefs(aes: Aes) Names {
    return switch (aes) {
        .soft => &.{},
        .@"extern" => &.{"-DCH_AES_EXTERN"},
    };
}

/// TRUST_DEF, TRUST_FILTER and TRUST_ADD.
fn trustAxis(b: *std.Build, trust: Trust) Axis {
    return switch (trust) {
        .@"raw-rsa" => .{ .filter = &(certificate_srcs ++ webpki_srcs), .add = &client_sign_rsa_srcs },
        .@"raw-ecdsa" => .{ .filter = &(certificate_srcs ++ webpki_srcs), .add = &client_sign_ecdsa_srcs },
        .none => .{ .filter = &(certificate_srcs ++ webpki_srcs) },
        .@"ca-rsa" => .{ .defs = &.{"-DCH_TRUST_CA"}, .filter = &webpki_srcs, .add = &client_sign_rsa_srcs },
        .@"ca-ecdsa" => .{ .defs = &.{"-DCH_TRUST_CA"}, .filter = &webpki_srcs, .add = &client_sign_ecdsa_srcs },
        .@"raw-mldsa" => .{
            .defs = &.{"-DCH_SIGN_MLDSA"},
            .filter = &([_][]const u8{ "x509.c", "x509_ca.c" } ++ webpki_srcs),
            .add = &(mldsa_srcs ++ mldsa_sign_srcs ++ pem_files_srcs),
        },
        .@"ca-mldsa" => .{
            .defs = &.{ "-DCH_TRUST_CA", "-DCH_SIGN_MLDSA" },
            .filter = &webpki_srcs,
            .add = &(mldsa_srcs ++ mldsa_sign_srcs ++ pem_files_srcs),
        },
        .webpki => .{
            .defs = &.{"-DCH_TRUST_WEBPKI"},
            .filter = &.{ "x509.c", "x509_ca.c" },
            .add = concat(b, &.{ &webpki_chain_srcs, without(b, &webpki_srcs, &srcs), &webpki_kex_srcs, &pem_files_srcs, &webpki_sign_srcs }),
        },
    };
}

/// TRANSPORT_DEF, TRANSPORT_FILTER, TRANSPORT_ADD and PUBLIC_TRANSPORT.
fn transportAxis(b: *std.Build, transport: Transport, aes_impl: Names) Axis {
    return switch (transport) {
        .@"quic-nonblocking" => .{
            .defs = &.{"-DCH_TRANSPORT_QUIC_NONBLOCKING"},
            .filter = &quic_replaced,
            .add = concat(b, &.{ &.{"aes.c"}, aes_impl, &quic_srcs_after_aes }),
            .public = &(public_quic ++ public_ticket ++ public_alert),
        },
        .@"tcp-nonblocking" => .{
            .defs = &.{"-DCH_TRANSPORT_TCP_NONBLOCKING"},
            .filter = &.{"handshake.c"},
            .add = &.{ "tcp_nonblocking.c", "tcp_entry.c", "tcp_nonblocking_frame.c", "tcp_nonblocking_step.c", "tcp_read.c", "tcp_seal.c" },
            .public = &public_tcp_nonblocking,
        },
        .@"tcp-blocking" => .{ .public = &public_tcp_blocking },
    };
}

/// ROLE_DEF, ROLE_FILTER, ROLE_ADD and PUBLIC_ROLE. A server role swaps
/// the server's driver for the transport's, and ROLE=server also drops the
/// client's step table from the transport's add, as the Makefile rewrites
/// TRANSPORT_ADD in that arm.
fn roleAxis(b: *std.Build, config: Config, transport: *Axis) Axis {
    if (config.role == .client) return .{ .public = transport.public };
    const server_only = config.role == .server;
    var role = Axis{
        // The profile's server takes CH_SIGN_MLDSA, the define of the object
        // that signs ML-DSA-87 (pem_files.h), beside its role.
        .defs = if (cnsa2Server(config)) &.{ "-DCH_ROLE_SERVER", "-DCH_SIGN_MLDSA" } else if (server_only) &.{"-DCH_ROLE_SERVER"} else &.{ "-DCH_ROLE_SERVER", "-DCH_ROLE_BOTH" },
        .filter = if (server_only) &client_replaced else &.{},
    };
    // PROFILE=cnsa2's server signs ML-DSA-87 alone and selects ML-KEM-1024
    // alone, so it holds neither signer nor the P-256 key exchange, and it
    // holds ML-DSA-87's signer and verifier (docs/decisions.md 162).
    const base_add: Names = if (cnsa2Server(config))
        concat(b, &.{ without(b, &server_add, concat(b, &.{ &.{ "rsa_sign.c", "rsa_pss_encode.c", "p256_sign.c" }, &p256_ecdh_srcs })), &mldsa_srcs, &mldsa_sign_srcs })
    else
        &server_add;
    const driver_swapped = without(b, base_add, &.{"srv_handshake.c"});
    switch (config.transport) {
        .@"quic-nonblocking" => {
            role.add = concat(b, &.{ driver_swapped, &.{ "srv_quic.c", "quic_token.c" } });
            if (server_only) transport.add = without(b, transport.add, &.{"quic_step.c"});
            role.public = if (server_only)
                concat(b, &.{ &public_srv_quic, &public_quic_either_role })
            else
                concat(b, &.{ transport.public, &public_srv_quic });
        },
        .@"tcp-nonblocking" => {
            role.add = concat(b, &.{ driver_swapped, &.{"srv_tcp_nonblocking.c"} });
            if (server_only) transport.add = without(b, transport.add, &.{"tcp_nonblocking_step.c"});
            role.public = if (server_only)
                concat(b, &.{ &public_srv_tcp_nonblocking, &public_record_either_role })
            else
                concat(b, &.{ transport.public, &public_srv_tcp_nonblocking });
        },
        .@"tcp-blocking" => {
            role.add = base_add;
            role.public = if (server_only)
                concat(b, &.{ &public_srv_tcp_blocking, &public_session })
            else
                concat(b, &.{ transport.public, &public_srv_tcp_blocking });
        },
    }
    return role;
}

/// PUBLIC in the Makefile: each of the nine exports that objects of more
/// than one transport carry, and each report call, takes the transport into its symbol name, and
/// the build record's symbol is named for its type (docs/decisions.md 61,
/// 72, 75 and 131).
fn symbolNames(b: *std.Build, transport: Transport, names: Names) Names {
    const suffix = b.dupe(@tagName(transport));
    std.mem.replaceScalar(u8, suffix, '-', '_');
    const out = b.allocator.alloc([]const u8, names.len) catch @panic("OOM");
    for (names, out) |name, *symbol| {
        if (std.mem.eql(u8, name, "ch_build")) {
            symbol.* = b.fmt("ch_build_info_{s}", .{suffix});
        } else if (std.mem.eql(u8, name, "ch_srv_check") or std.mem.eql(u8, name, "ch_pubkey_from_pem") or
            std.mem.eql(u8, name, "ch_ticket_obfuscated_age") or contains(&public_alert, name) or
            contains(&public_pem_server, name) or contains(&public_pem_server_cnsa2, name) or contains(&public_pem_webpki, name) or contains(&public_pem_webpki_server, name) or
            contains(&public_dnssec, name) or contains(&public_jws_signer, name) or contains(&public_scram, name) or contains(&public_hash, name) or contains(&public_x509_fields, name) or contains(&public_xchacha20, name) or contains(&public_xwing, name) or contains(&public_aes256_gcm, name) or contains(&public_certificate_request, name) or contains(&public_report, name))
        {
            symbol.* = b.fmt("{s}_{s}", .{ name, suffix });
        } else {
            symbol.* = name;
        }
    }
    return out;
}

/// The lists joined in order.
fn concat(b: *std.Build, lists: []const Names) Names {
    var total: usize = 0;
    for (lists) |list| total += list.len;
    const out = b.allocator.alloc([]const u8, total) catch @panic("OOM");
    var i: usize = 0;
    for (lists) |list| {
        @memcpy(out[i..][0..list.len], list);
        i += list.len;
    }
    return out;
}

/// $(filter-out removed,list): list without every name removed holds.
fn without(b: *std.Build, list: Names, removed: Names) Names {
    var out = std.ArrayList([]const u8).initCapacity(b.allocator, list.len) catch @panic("OOM");
    for (list) |name| {
        if (!contains(removed, name)) out.appendAssumeCapacity(name);
    }
    return out.items;
}

/// $(patsubst %.c,%_native.c,$(filter $(WIDEMUL_COPIED),list)): the
/// native copy of each file of list that widemul_copied names, in list's
/// order.
fn nativeCopies(b: *std.Build, list: Names) Names {
    var out = std.ArrayList([]const u8).initCapacity(b.allocator, list.len) catch @panic("OOM");
    for (list) |name| {
        if (contains(&widemul_copied, name)) {
            out.appendAssumeCapacity(b.fmt("{s}_native.c", .{name[0 .. name.len - 2]}));
        }
    }
    return out.items;
}

/// The Makefile's hash_hw_of as it packages an object: what a host object
/// holds beside the hash files of list, in the Makefile's order. Beside
/// sha512.c it holds sha512_hw.c, and after it sha512_avx2.c, the kernel
/// that file's x86-64 arm compresses on (docs/decisions.md 128 and 334).
/// Keccak on a faster permutation, sha3_hw.c, stands beside sha3.c the
/// same way. ML-KEM has no copy over it (docs/decisions.md 339).
fn hashHwSources(b: *std.Build, list: Names) Names {
    const pairs = [_][2][]const u8{
        .{ "sha256.c", "sha256_hw.c" },
        .{ "sha512.c", "sha512_hw.c" },
        .{ "hkdf.c", "hkdf_hw.c" },
        .{ "keysched.c", "keysched_hw.c" },
        .{ "sha3.c", "sha3_hw.c" },
    };
    var out = std.ArrayList([]const u8).initCapacity(b.allocator, pairs.len + 1) catch @panic("OOM");
    for (pairs) |pair| {
        const is_sha512 = std.mem.eql(u8, pair[0], "sha512.c");
        if (contains(list, pair[0])) out.appendAssumeCapacity(pair[1]);
        if (is_sha512 and contains(list, pair[0])) out.appendAssumeCapacity("sha512_avx2.c");
    }
    return out.items;
}

/// Whether list holds name.
fn contains(list: Names, name: []const u8) bool {
    for (list) |held| {
        if (std.mem.eql(u8, held, name)) return true;
    }
    return false;
}

/// A C header that includes each of headers, one line each.
fn includes(b: *std.Build, headers: Names) []const u8 {
    var text: std.ArrayList(u8) = .empty;
    text.appendSlice(b.allocator, "// Written by build.zig: the public headers of one packaged object.\n") catch @panic("OOM");
    for (headers) |header| text.print(b.allocator, "#include \"chapulin/{s}\"\n", .{header}) catch @panic("OOM");
    return text.items;
}

/// One path per line under src/, each line ended, as make prints the names.
fn sourceLines(b: *std.Build, names: Names) []const u8 {
    var text: std.ArrayList(u8) = .empty;
    for (names) |name| text.print(b.allocator, "src/{s}\n", .{name}) catch @panic("OOM");
    return text.items;
}

/// One path per line under include/chapulin/, each line ended, as make
/// prints the API headers' names.
fn headerLines(b: *std.Build, names: Names) []const u8 {
    var text: std.ArrayList(u8) = .empty;
    for (names) |name| text.print(b.allocator, "include/chapulin/{s}\n", .{name}) catch @panic("OOM");
    return text.items;
}

/// One name per line, each line ended.
fn lines(b: *std.Build, names: Names) []const u8 {
    return b.fmt("{s}\n", .{std.mem.join(b.allocator, "\n", names) catch @panic("OOM")});
}
