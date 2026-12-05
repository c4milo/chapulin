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
  it, `wipe_frame_loop`'s array (docs/decisions.md 288). Before it, the
  deepest chain ran through `chacha20_block`'s wipe.

Three more grew in December 2026, and `bench/stack.py` names one frame
for all three:

- `ch_connect` under PSK, 2,784 to 3,248 bytes.
- `ch_connect` under `TRUST=raw-ecdsa`, 3,120 to 3,248 bytes.
- `ch_connect` under `TRUST=ca-ecdsa`, 3,264 to 3,360 bytes.

Each handshake's shared secret ends with `x25519`, which then wipes
2,432 bytes of the stack below it, `wipe_frame`'s array
(docs/decisions.md 289). Before it, the deepest chain of the PSK build
ran through the ladder's `mul`. The deepest chain of the two ECDSA
builds ran through the P-256 verification's `mont_mul`. The RSA builds
did not move: their verification writes deeper than the wipe.

A run on the tree before that change gave 2,736, 3,072 and 3,248 bytes
for the three rows, as a run on main's tree did. Each was below the
figure that bench/results-sram.csv held, by 48, 48 and 16 bytes.

## The run on 35cfb03c

A full run on 35cfb03c, on 2026-12-05, moved 40 figures. The run before
it was on 91fac0eb. That tree gives its own file again under the
compilers of 2026-12-05, so the toolchain moved no figure. Commits moved
them, and no run followed each one. `bench/stack.py` names the frames.

Two session structs grew:

- `ch_tls` under `TRUST=webpki`, 3,072 to 3,184 bytes, and 2,952 to
  3,008 on rv32. The certificates that a session verified take 16 bytes
  (docs/decisions.md 259), and the client's identity takes 96 (257).
- `ch_tls` under `ROLE=server`, 24 bytes more in each of its four rows,
  and 16 more on rv32. The caller's ALPN choice takes 8 bytes (258), and
  the caller's set of groups takes 16 (260).

Two peaks grew through a new deepest chain:

- `ch_read`, 1,888 to 2,240 bytes, and `ch_write`, 1,616 to 1,968. The
  KeyUpdate path ends with `sha256_of`, which then wipes 768 bytes of the
  stack below it, `sha256_wipe_frame`'s array (268). Before it, the
  deepest chain ran through SHA-256's `compress`.
- `ch_connect` under `TRUST=webpki`, 14,288 to 27,200 bytes, and 14,416
  to 27,360 with `SUITE=aesgcm`. A client that presents a chain signs its
  CertificateVerify (257). In a host object the signer is
  `rsa_sign64_pss`, and the wipe below each private call is its deepest
  frame. Before it, the deepest chain ran through ML-KEM's decapsulation.

The two rows that pruned ML-KEM from the `TRUST=webpki` walk then gave
the signer's chain, not the chain walk. So `bench/sram.sh` now prunes
`hca_write_certificate_verify` too, and holds five rows for that build:

- The host object with the CertificateVerify pruned peaks through
  ML-KEM's decapsulation, at 14,256 bytes.
- With ML-KEM pruned as well, it peaks through the chain walk, at 9,968
  bytes. The row that this one replaces held 9,792.
- The device object with ML-KEM pruned peaks through `rsa_sign.c`'s
  ladder, at 8,368 bytes. That row held the chain walk, at 7,344.
- With the CertificateVerify pruned too, it peaks through the chain
  walk, at 7,504 bytes.

The chain walk grew because `webpki_verify_chain`'s frame grew from 560
to 736 bytes. It took the client-leaf arm in 1d8e1dfa and an anchor's
certificate in b54e4dbd.

The other rows moved with the frame of a handshake function:

- `ch_handshake` fell by 32 to 64 bytes in each client build. The array
  of the last flight moved from it to `send_last_flight` (257).
  `hsa_server_auth` grew by 16 bytes in the CA builds with the answer to
  a CertificateRequest (257). So `ch_connect` fell by 16 to 64 bytes in
  seven rows. The three rows of decision 289 fell by 48, 48 and 16 bytes
  for the same cause.
- `srv_handshake` grew by 16 bytes with the ALPN choice (258), and by 32
  in the `PROFILE=cnsa2` server. In a host server it grew with secp521r1
  too (261): by 80 bytes, and by 96 with `SUITE=aesgcm`. So
  `ch_srv_accept` grew by 16 bytes in the two device rows, by 32 in the
  two `PROFILE=cnsa2` rows and by 96 or 112 in the five host rows.
- `srv_kex_share` grew by 16 bytes (260 and 261). The host row whose
  chain runs through the encapsulation counts it.
