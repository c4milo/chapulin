//! What a record session holds beside the C session for its callbacks: the slice
//! on_record_out copies into during one call, and the lengths the last calls wrote beside their
//! main output. chapulin_tcp.zig's sessions hold one. It sits in a file of its own because
//! chapulin_tcp.zig stands near the 500-line cap CLAUDE.md sets and make lint-size holds.

/// The slice the API's on_record_out copies into during one call.
pub const Io = struct {
    /// Where on_record_out copies what C pushes, and how many
    /// bytes it holds.
    output: []u8 = &.{},
    written: usize = 0,
    /// Set when on_record_out could not take all of what C pushed.
    refused: bool = false,
    /// Bytes the last read wrote into reply.
    reply_len: usize = 0,
    /// Bytes the last seal wrote into side.
    side_len: usize = 0,
    /// Bytes a server's last record_in, or a client's last
    /// record_in_flight, wrote into output.
    output_len: usize = 0,

    pub fn begin(io: *Io, output: []u8) void {
        io.output = output;
        io.written = 0;
        io.refused = false;
    }

    /// Drops the borrowed slice, so no callback outside a call writes it.
    pub fn end(io: *Io) void {
        io.output = &.{};
    }

    /// Copies all of bytes into output, or refuses them whole.
    pub fn put(io: *Io, bytes: []const u8) bool {
        if (bytes.len > io.output.len - io.written) {
            io.refused = true;
            return false;
        }
        @memcpy(io.output[io.written..][0..bytes.len], bytes);
        io.written += bytes.len;
        return true;
    }
};
