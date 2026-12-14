//! The calls the record and the QUIC sessions share: the reports each reads from the ch_tls inside
//! the session (session_report.h), and the adapter of a server's choose_alpn (srv_cfg.h).
//! chapulin_tcp.zig and chapulin_quic.zig declare each one as a call of their session types. It
//! sits in a file of its own because both session files stand near the 500-line cap CLAUDE.md sets
//! and make lint-size holds. docs/zig.md is the reference.
const chapulin = @import("chapulin.zig");
const c = chapulin.c;

/// The calls of Self, a session type: tls_of answers the ch_tls inside it, and from_hook finds it
/// from the io C passes. Self holds lists, hook and, on a server, sni_buf, choose_alpn and
/// alpn_name. Each call is analyzed where a session declares it, so a call whose C function or
/// field the object lacks costs nothing where the session leaves it out.
pub fn Shared(comptime Self: type, comptime tls_of: fn (*const Self) *c.ch_tls, comptime from_hook: fn (?*anyopaque) *Self) type {
    return struct {
        /// The protocol ALPN selected, null for CH_ALPN_NONE.
        pub fn alpn_selected(self: *const Self) ?[]const u8 {
            const index = c.ch_alpn_selected(tls_of(self));
            if (index == c.CH_ALPN_NONE) return null;
            // The list init copied into lists, which cfg.alpn_protocols points at, or the one
            // name on_choose_alpn wrote at index 0, where C points cfg.alpn_protocols then.
            const entry = self.lists.alpn[index];
            return entry.name[0..entry.name_len];
        }

        /// ch_tls.group, null while 0.
        pub fn group(self: *const Self) ?chapulin.Group {
            const code = c.ch_group(tls_of(self));
            return if (code == 0) null else @fromBackingInt(@intCast(code));
        }

        /// ch_tls.suite, null while 0.
        pub fn suite(self: *const Self) ?chapulin.Suite {
            const code = c.ch_suite(tls_of(self));
            return if (code == 0) null else @fromBackingInt(@intCast(code));
        }

        /// ch_tls.psk_selected: a PSK authenticated the handshake.
        pub fn psk_selected(self: *const Self) bool {
            return c.ch_psk_selected(tls_of(self)) != 0;
        }

        /// ch_tls.server_cert_type.
        pub fn server_cert_type(self: *const Self) chapulin.CertType {
            return @fromBackingInt(@intCast(c.ch_server_cert_type(tls_of(self))));
        }

        /// ch_tls.peer_scheme, null while 0: before the peer's CertificateVerify verified,
        /// and in a session that a PSK authenticated.
        pub fn peer_scheme(self: *const Self) ?chapulin.Scheme {
            const code = c.ch_peer_scheme(tls_of(self));
            return if (code == 0) null else @fromBackingInt(@intCast(code));
        }

        /// The server_name the client sent: sni_buf[0..ch_tls.sni_len], null when 0.
        pub fn sni(self: *const Self) ?[]const u8 {
            const len = c.ch_sni_len(tls_of(self));
            if (len == 0) return null;
            return self.sni_buf[0..len];
        }

        /// ch_peer_certificate: the DER of the certificate at index of the path the session
        /// verified, which init's peer_chain holds, the peer's leaf at index 0. null where C
        /// answers CH_EINVAL: no peer_chain, a session not connected, a PSK or a raw public key
        /// that authenticated the peer, a client that presented no certificate, or an index past
        /// the path's last certificate (session_report.h).
        pub fn peer_certificate(self: *const Self, index: usize) ?[]const u8 {
            var der: [*c]const u8 = null;
            var der_len: usize = 0;
            chapulin.from_code(error{Invalid}, c.ch_peer_certificate(tls_of(self), index, &der, &der_len)) catch return null;
            return der[0..der_len];
        }

        /// ch_client_auth: what the certificate matched and the key of the client a connected
        /// server session authenticated with one. null where C answers CH_EINVAL: a session not
        /// connected, or a client that presented no certificate because the server asked for
        /// none, the client had none, or a ticket resumed the session (session_report.h).
        pub fn client_auth(self: *const Self) ?chapulin.ClientAuthInfo {
            var info: c.ch_client_auth_info = undefined;
            chapulin.from_code(error{Invalid}, c.ch_client_auth(tls_of(self), &info)) catch return null;
            const spki_sha256 = if (@hasField(c.ch_client_auth_info, "spki_sha256")) info.spki_sha256 else {};
            return .{ .matched = @fromBackingInt(@intCast(info.matched)), .anchor_index = info.anchor_index, .pin_index = info.pin_index, .spki_sha256 = spki_sha256 };
        }

        /// srv.choose_alpn, installed only when the options carry a chooser. It calls the
        /// chooser with the options' context, and copies the name it returns into alpn_name,
        /// because the offer's bytes are valid during the call alone. It writes the copy at
        /// lists.alpn[0], which choice names: ch_alpn_selected then answers 0. A name longer than
        /// alpn_name goes to C as it is, and C refuses it with CH_EIO, as it refuses every name
        /// that is not one of the client's (srv_cfg.h). error.NoApplicationProtocol is any other
        /// value than 0.
        pub fn on_choose_alpn(io: ?*anyopaque, offered: [*c]const u8, offered_len: usize, choice: [*c][*c]const c.ch_alpn_protocol) callconv(.c) c_int {
            const self = from_hook(io);
            const choose = self.choose_alpn.?;
            const chosen = choose(self.hook.context, .{ .list = offered[0..offered_len] }) catch return 1;
            const name = chosen orelse return 0;
            const kept = if (name.len <= self.alpn_name.len) copy: {
                @memcpy(self.alpn_name[0..name.len], name);
                break :copy self.alpn_name[0..name.len];
            } else name;
            self.lists.alpn[0] = .{ .name = kept.ptr, .name_len = kept.len };
            choice.* = &self.lists.alpn[0];
            return 0;
        }
    };
}
