# Memory: how the measured peaks changed

This note holds the history of the figures that docs/performance.md,
"Memory", shows from bench/results-sram.csv, which bench/sram.sh writes.
It moved from that page on 2026-11-27.

## Peak stack

Two rows of docs/performance.md's peak stack table grew in October 2026, and `bench/stack.py` names the
frame each time:

- `ch_read`, 1,872 to 1,888 bytes. `io_read_record` names the alert its
  caller sends through a pointer (docs/decisions.md 166). `ch_read`
  inlines the call, so the alert is a byte in `ch_read`'s own frame, and
  arm64 rounds the frame from 96 to 112 bytes. Every frame below it is
  the same.
- `ch_write`, 1,520 to 1,616 bytes. `ch_write` is `ch_write_parts` over
  one part (docs/decisions.md 167), so the KeyUpdate path runs under one
  more frame, 96 bytes.

One more grew in November 2026:

- `ch_close`, 880 to 1,072 bytes. The close_notify record's seal keys
  Poly1305 through `chacha20_block`, which then wipes 512 bytes of the
  stack below it, `wipe_frame`'s array (docs/decisions.md 229). Before
  it, the deepest chain ran through Poly1305's blocks.

One more grew in December 2026:

- `ch_close`, 1,072 to 1,200 bytes. The close_notify record's seal ends
  with `poly1305_final`, which then wipes 640 bytes of the stack below
  it, `wipe_frame_loop`'s array (docs/decisions.md 285). Before it, the
  deepest chain ran through `chacha20_block`'s wipe.

Three more grew in December 2026, and `bench/stack.py` names one frame
for all three:

- `ch_connect` under PSK, 2,784 to 3,248 bytes.
- `ch_connect` under `TRUST=raw-ecdsa`, 3,120 to 3,248 bytes.
- `ch_connect` under `TRUST=ca-ecdsa`, 3,264 to 3,360 bytes.

Each handshake's shared secret ends with `x25519`, which then wipes
2,432 bytes of the stack below it, `wipe_frame`'s array
(docs/decisions.md 286). Before it, the deepest chain of the PSK build
ran through the ladder's `mul`. The deepest chain of the two ECDSA
builds ran through the P-256 verification's `mont_mul`. The RSA builds
did not move: their verification writes deeper than the wipe.

A run on the tree before that change gave 2,736, 3,072 and 3,248 bytes
for the three rows, as a run on main's tree did. Each was below the
figure that bench/results-sram.csv held, by 48, 48 and 16 bytes.
