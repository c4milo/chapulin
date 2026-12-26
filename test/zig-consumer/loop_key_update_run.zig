//! The run limit of a tcp-nonblocking pair (docs/decisions.md 138): the server
//! reads CH_KEY_UPDATE_RUN_MAX KeyUpdates in a row, one a call, and its read
//! of one more returns error.KeyUpdateLimit. test/session_update_run_tests.h
//! and test/tcp_nonblocking_record_end_tests.h check the C calls; this
//! checks read's error set. from_code panics on a code that set does not
//! name (chapulin.zig), so a set without KeyUpdateLimit would let one
//! peer stop the process.
//!
//! No call sends a KeyUpdate alone: seal writes one into side before its
//! data when an answer is pending. So the test sets the client's
//! key_update_pending before each seal of one byte, hands the server the
//! KeyUpdate record, and drops the data record, which would end the run. That record took sequence
//! number 0 of the client's next key, so the test also moves the server's
//! read sequence number past it. The API promises nothing about a
//! session's fields (docs/zig.md, "What stays out"). Before each seal,
//! seal_len_max keeps the space for the KeyUpdate record in one buffer, where
//! writable_len counts the data record alone (docs/decisions.md 253).
const chapulin = @import("chapulin");
const fixture = @import("fixture.zig");
const loop = @import("loop_record.zig");
const c = chapulin.c;
const check = fixture.check;
const tcp = chapulin.tcp;

/// CH_KEY_UPDATE_RUN_MAX (public_sizes.h).
const run_max: usize = c.CH_KEY_UPDATE_RUN_MAX;
/// The bytes rec_seal adds to each record (record.h).
const overhead: usize = c.REC_OVERHEAD;
/// One seal of one byte while an answer is pending writes the KeyUpdate
/// record into side and a record of one byte into buf.
var buf: [overhead + 1]u8 = undefined;
var side: [tcp.key_update_record_len]u8 = undefined;
/// Space for everything one read may send: the alert of a read that fails.
var reply: [tcp.alert_record_len]u8 = undefined;

/// A fresh pair. The client sends run_max + 1 KeyUpdates and no data, and
/// the server reads each one in a call of its own.
pub fn run() !void {
    try loop.handshake(loop.serverValues(), loop.clientValues());
    // The server's ticket, read before the run starts.
    _ = try loop.drain(&loop.client, &loop.to_client);
    for (0..run_max + 1) |i| {
        fixture.tcpPriv(&loop.client.tcp).t.key_update_pending = 1;
        const both = side.len + buf.len;
        try check(loop.client.writable_len(buf.len) == 1 and loop.client.seal_len_max(both) == 1 and loop.client.seal_len_max(both - 1) == 0, "seal_len_max did not keep space for the KeyUpdate record that is pending");
        buf[tcp.plaintext_offset] = 'k';
        const sealed = try loop.client.seal(&buf, 1, &side);
        try check(sealed.side.len == tcp.key_update_record_len and sealed.records.len == buf.len, "a seal that has to send an answer did not write a KeyUpdate record into side and a record of one byte");
        if (i > 0) fixture.tcpPriv(&loop.server.tcp).t.rd.seq = 1;
        const update = sealed.side;
        if (i < run_max) {
            const r = try loop.server.read(update, &reply);
            try check(r.consumed == update.len and r.plaintext.len == 0 and r.reply_len == 0, "the server did not read a KeyUpdate of the run as one record of no plaintext, or it sent a record");
        } else {
            try check(loop.server.read(update, &reply) == error.KeyUpdateLimit, "the KeyUpdate past a full run did not fail read with error.KeyUpdateLimit");
        }
    }
    try check(loop.server.state() == .failed and loop.server.alert_sent() == .unexpected_message, "the run limit did not fail the server with unexpected_message");
    try check(loop.server.reply_len() == tcp.alert_record_len, "the server's failed read did not send its alert record");
    loop.client.close();
    loop.server.close();
}
