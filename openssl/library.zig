//! The Zig build of the OpenSSL API (docs/openssl.md): what `make openssl-api` builds, for a
//! project that links chapulin through a program written against OpenSSL (docs/decisions.md 365).
//!
//! The Makefile stays the source of truth. `make lint-zig-build` requires the sources below to be
//! its OPENSSL_API_SRCS and the exports to be the list of the API line, and it runs the layer's
//! tests over the archives this file builds, linked by `zig cc`.
const std = @import("std");

/// The line of OpenSSL's API that the headers declare and the archives hold.
pub const Line = enum { @"3", @"4" };

/// What the layer takes from the build of the chapulin object it sits on.
pub const Object = struct {
    /// The localized object, compiled position independent.
    path: std.Build.LazyPath,
    /// chapulin.h, which includes the object's public headers.
    header: std.Build.LazyPath,
    /// What its sources compiled with, which the layer's sources compile with too.
    options: std.Build.Module.CreateOptions,
    /// The flags the object compiled with, its defines among them.
    flags: []const []const u8,
};

/// OPENSSL_API_SRCS in the Makefile, in its order, without the directory.
pub const srcs = [_][]const u8{
    "alpn_list.c",
    "bio.c",
    "bio_accept.c",
    "bio_address.c",
    "bio_file.c",
    "bio_memory.c",
    "bio_method.c",
    "bio_pair.c",
    "bio_print.c",
    "bio_rest.c",
    "bio_socket.c",
    "cipher_suites.c",
    "cpu_statement.c",
    "crypto_compare.c",
    "dh_params.c",
    "error_queue.c",
    "group_list.c",
    "error_text.c",
    "evp_digest.c",
    "evp_encode.c",
    "bignum.c",
    "evp_pkey.c",
    "evp_pkey_info.c",
    "evp_pkey_numbers.c",
    "evp_pkey_type.c",
    "ex_data.c",
    "hmac.c",
    "host_system.c",
    "issuer_rules.c",
    "key_security.c",
    "library.c",
    "memory.c",
    "object_text.c",
    "objects.c",
    "pem_text.c",
    "pem_write.c",
    "pem_x509.c",
    "pem_x509_info.c",
    "pkcs12.c",
    "stack.c",
    "x509_crl.c",
    "x509_d2i.c",
    "x509_algorithm.c",
    "x509_alt_names.c",
    "x509_extensions.c",
    "x509_extension_text.c",
    "x509_name.c",
    "x509_issued.c",
    "x509_key_pair.c",
    "x509_public_key.c",
    "x509_serial.c",
    "x509_signature.c",
    "x509_text.c",
    "x509_time.c",
    "own_identity.c",
    "ssl_alpn.c",
    "ssl_client_ca.c",
    "ssl_config.c",
    "ssl_ctx.c",
    "ssl_early_data.c",
    "ssl_failure.c",
    "ssl_handshake.c",
    "ssl_identity.c",
    "ssl_info.c",
    "ssl_object.c",
    "ssl_peer.c",
    "x509_store.c",
    "x509_store_objects.c",
    "x509_verify_param.c",
    "self_signed.c",
    "ssl_read.c",
    "ssl_report.c",
    "ssl_session.c",
    "ssl_session_bytes.c",
    "ssl_settings.c",
    "ssl_shutdown.c",
    "ssl_transport.c",
    "ssl_verify.c",
    "ssl_write.c",
    "trust_roots.c",
    "x509_object.c",
};

/// The names a program may link at each line, one a line of text.
fn callsText(line: Line) []const u8 {
    return switch (line) {
        .@"3" => @embedFile("calls_api3.txt"),
        .@"4" => @embedFile("calls_api4.txt"),
    };
}

/// Adds libssl.a, libcrypto.a and the directory of the layer's headers as named lazy paths, and
/// installs the archives to lib/. Both archives hold one object, as make's do: a link takes it from
/// the first archive that defines a call it needs, and the other then defines nothing it lacks.
pub fn add(b: *std.Build, line: Line, object: Object, localizer: *std.Build.Step.Compile) void {
    const flags = std.mem.concat(b.allocator, []const u8, &.{
        object.flags,
        &.{b.fmt("-DCH_OPENSSL_API={t}", .{line})},
    }) catch @panic("OOM");
    const module = b.createModule(object.options);
    module.addIncludePath(b.path("openssl/include"));
    module.addIncludePath(object.header.dirname());
    module.addIncludePath(b.path("include"));
    module.addIncludePath(b.path("openssl"));
    // session_storage.h measures the session structs here. make writes their sizes into chapulin.h
    // instead, so its build of the layer stops when a source of the layer includes a file of src/.
    module.addAfterIncludePath(b.path("src"));
    module.addAfterIncludePath(b.path("include/chapulin"));
    module.addCSourceFiles(.{ .root = b.path("openssl"), .files = &srcs, .flags = flags });
    module.addObjectFile(object.path);
    const partial = b.addObject(.{ .name = "openssl-api-partial", .root_module = module });

    const localize = b.addRunArtifact(localizer);
    localize.addFileArg(partial.getEmittedBin());
    const linkable = localize.addOutputFileArg("libssl.o");
    var names = std.mem.tokenizeScalar(u8, callsText(line), '\n');
    while (names.next()) |name| localize.addArg(name);

    const archive_module = b.createModule(.{ .target = object.options.target, .optimize = object.options.optimize });
    archive_module.addObjectFile(linkable);
    const archive = b.addLibrary(.{ .name = "ssl", .linkage = .static, .root_module = archive_module });
    // The archive holds the object alone. A program brings its own compiler runtime.
    archive.bundle_compiler_rt = false;
    const libssl = archive.getEmittedBin();
    const libcrypto = b.addWriteFiles().addCopyFile(libssl, "libcrypto.a");

    b.addNamedLazyPath("openssl-include", b.path("openssl/include"));
    b.addNamedLazyPath("libssl.a", libssl);
    b.addNamedLazyPath("libcrypto.a", libcrypto);
    b.getInstallStep().dependOn(&b.addInstallFile(libssl, "lib/libssl.a").step);
    b.getInstallStep().dependOn(&b.addInstallFile(libcrypto, "lib/libcrypto.a").step);
}
