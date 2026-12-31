//! A Zig project that depends on chapulin as colibri does, which
//! test/zig-build-check.sh builds against the staged package
//! (docs/decisions.md 70 and 73). Each object is a dependency whose
//! options come from one row of the script's configurations, and each
//! program imports that dependency's module "chapulin", which carries the
//! object. No program adds the object itself.
//!
//! - `zig build -Dobject=ROW -Dexport=NAME... -Dimport=NAME...
//!   -Dconstant=NAME...` installs bin/matches, matches.zig built against
//!   one object, which requires chapulin.c to declare each export, to
//!   declare no ch_ function the object neither exports nor imports, and
//!   to declare and evaluate each constant, and bin/unit, the tests in
//!   unit.zig built against the same object.
//! - Adding `-Dloop` also installs bin/loop, loop.zig built against that
//!   object, which must be ROLE=both: a client and a server of it run
//!   against each other through the API. It decodes the r2 chain, its
//!   anchor and the leaf key from the PEM files of pem_fixtures.h through
//!   the API, and holds each to webpki_corpus.h's; the script copies both
//!   headers from test/.
//! - `zig build -Dh2=ROW -Dquic=ROW` installs bin/pair, pair.zig built
//!   against colibri's tcp-nonblocking object and its QUIC object in one
//!   image.
//! - `zig build -Dboth=ROW`, a row with TRANSPORT=nonblocking, installs
//!   bin/both and bin/both_hook against the one module of both objects
//!   (docs/decisions.md 245). Neither defines a hook. both.zig calls the
//!   module's ch_assert_fail, which must stop it; both_hook.zig declares
//!   chapulinAssertFail, which the hook must call.
//!
//! A row is the options chapulin's build.zig takes, as NAME=VALUE words:
//! "RAND=extern TRANSPORT=quic-nonblocking AES=extern CH_AES_EXTERN_CONSTANT_TIME=true".
const std = @import("std");

/// The options chapulin's build.zig takes. A field no row word names stays
/// null, and the dependency then applies its own default. Every value is
/// the text of the row, which the dependency parses as it parses -D.
const Options = struct {
    target: std.Build.ResolvedTarget,
    PROFILE: ?[]const u8 = null,
    TRANSPORT: ?[]const u8 = null,
    ROLE: ?[]const u8 = null,
    TRUST: ?[]const u8 = null,
    SUITE: ?[]const u8 = null,
    AES: ?[]const u8 = null,
    RAND: ?[]const u8 = null,
    KEX: ?[]const u8 = null,
    WIDEMUL: ?[]const u8 = null,
    EXPORTER: ?[]const u8 = null,
    KEYLOG: ?[]const u8 = null,
    DNSSEC: ?[]const u8 = null,
    JWS: ?[]const u8 = null,
    SCRAM: ?[]const u8 = null,
    HASH: ?[]const u8 = null,
    X509_FIELDS: ?[]const u8 = null,
    XCHACHA20: ?[]const u8 = null,
    XWING: ?[]const u8 = null,
    AES256_GCM: ?[]const u8 = null,
    CERTIFICATE_REQUEST: ?[]const u8 = null,
    TX_RECORD: ?[]const u8 = null,
    HOST_TARGET: ?[]const u8 = null,
    CH_AES_EXTERN_CONSTANT_TIME: ?[]const u8 = null,
};

/// One dependency a program imports, under the name the program imports
/// it by.
const Import = struct { name: []const u8, dependency: *std.Build.Dependency };

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const object = b.option([]const u8, "object", "The options of the object matches.zig, unit.zig and loop.zig link");
    const loop = b.option(bool, "loop", "Also install bin/loop; the object must be ROLE=both") orelse false;
    const h2 = b.option([]const u8, "h2", "The options of the tcp-nonblocking object pair.zig links");
    const quic = b.option([]const u8, "quic", "The options of the QUIC object pair.zig links");
    const both = b.option([]const u8, "both", "The options, with TRANSPORT=nonblocking, of the module both.zig and both_hook.zig import");
    if (object == null and both == null and (h2 == null or quic == null)) {
        std.process.fatal("name -Dobject, -Dboth, or -Dh2 and -Dquic", .{});
    }
    if (both) |row| {
        const imports = [_]Import{.{ .name = "chapulin", .dependency = b.dependency("chapulin", options(target, row)) }};
        _ = program(b, "both", target, optimize, &imports);
        _ = program(b, "both_hook", target, optimize, &imports);
    }
    if (object) |row| {
        const chapulin = b.dependency("chapulin", options(target, row));
        const imports = [_]Import{.{ .name = "chapulin", .dependency = chapulin }};
        const exports = b.addOptions();
        exports.addOption([]const []const u8, "names", b.option([]const []const u8, "export", "A name the object exports") orelse &.{});
        exports.addOption([]const []const u8, "imports", b.option([]const []const u8, "import", "A ch_ name the object imports, a hook the image defines") orelse &.{});
        exports.addOption([]const []const u8, "constants", b.option([]const []const u8, "constant", "A length or cap a public header names") orelse &.{});
        const matches = program(b, "matches", target, optimize, &imports);
        matches.addOptions("exports", exports);
        const unit = b.addTest(.{ .name = "unit", .root_module = module(b, "unit", target, optimize, &imports) });
        b.installArtifact(unit);
        if (loop) {
            const corpus = b.addTranslateC(.{ .root_source_file = b.path("webpki_corpus.h"), .target = target, .optimize = optimize });
            const pem = b.addTranslateC(.{ .root_source_file = b.path("pem_fixtures.h"), .target = target, .optimize = optimize });
            const loop_module = program(b, "loop", target, optimize, &imports);
            loop_module.addImport("corpus", corpus.createModule());
            loop_module.addImport("pem", pem.createModule());
        }
    }
    if (h2 != null and quic != null) {
        _ = program(b, "pair", target, optimize, &.{
            .{ .name = "chapulin_h2", .dependency = b.dependency("chapulin", options(target, h2.?)) },
            .{ .name = "chapulin_quic", .dependency = b.dependency("chapulin", options(target, quic.?)) },
        });
    }
}

/// The module of NAME.zig, with each dependency's module "chapulin"
/// imported under its name. That module carries the dependency's object,
/// so the program links it with no addObjectFile of its own.
fn module(b: *std.Build, name: []const u8, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, imports: []const Import) *std.Build.Module {
    const out = b.createModule(.{
        .root_source_file = b.path(b.fmt("{s}.zig", .{name})),
        .target = target,
        .optimize = optimize,
    });
    for (imports) |import| out.addImport(import.name, import.dependency.module("chapulin"));
    return out;
}

/// Installs NAME.zig as bin/NAME and returns the program's root module.
fn program(b: *std.Build, name: []const u8, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, imports: []const Import) *std.Build.Module {
    const root = module(b, name, target, optimize, imports);
    b.installArtifact(b.addExecutable(.{ .name = name, .root_module = root }));
    return root;
}

/// The options one row names.
fn options(target: std.Build.ResolvedTarget, row: []const u8) Options {
    var out = Options{ .target = target };
    var words = std.mem.tokenizeScalar(u8, row, ' ');
    while (words.next()) |word| {
        const equals = std.mem.indexOfScalar(u8, word, '=') orelse std.process.fatal("{s} is not NAME=VALUE", .{word});
        const name = word[0..equals];
        var known = false;
        inline for (@typeInfo(Options).@"struct".fields) |field| {
            if (field.type == ?[]const u8 and std.mem.eql(u8, field.name, name)) {
                @field(out, field.name) = word[equals + 1 ..];
                known = true;
            }
        }
        if (!known) std.process.fatal("{s} is not an option chapulin's build.zig takes", .{name});
    }
    return out;
}
