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

## The run on c7845721

A full run on c7845721, on 2026-12-06, moved 38 figures of
bench/results-sram.csv. The run before it was on 35cfb03c. Commits moved
them, and no run followed each one. `bench/stack.py` names the frames.
bench/device-ram.sh ran too. Its last run was on cc077869, and 8 rows of
bench/results-device.csv moved.

The session structs grew:

- A client's `ch_tls` grew by 48 bytes in each client row, and by 24 on
  rv32. `ch_cfg` holds a `ch_identity`, the slot of the client's own
  certificate (docs/decisions.md 257, 42a58b73 and 60a11051).
- A server's `ch_tls` grew by 88 bytes in its three rows, and by 56 on
  rv32. The `PROFILE=cnsa2` server's grew by 48. The device arm of 257
  added the clients' CA key and pins to `ch_srv_cfg`, and the session
  records which one matched (560c1cee and 3d17c37d).

Each client's peak grew through the signer of its own certificate (257):

- `ch_connect` under `KEX=x25519`, 4,960 to 6,400 bytes, and under
  `TRUST=ca-rsa`, 5,456 to 6,832. The chain runs through
  `hca_write_certificate_verify` into `rsa_sign.c`'s ladder. Before it,
  the deepest chain ran through the RSA verify.
- `ch_connect` under `TRUST=raw-ecdsa`, 3,248 to 4,336 bytes, and under
  `TRUST=ca-ecdsa`, 3,360 to 4,448. The chain runs through
  `p256_sign_hedged` into the wipe below SHA-256. Before it, the deepest
  chain ran through the wipe below `x25519`.
- `ch_connect` under `PROFILE=cnsa2 TRUST=raw-mldsa`, 14,528 to 28,912
  bytes, and under `TRUST=ca-mldsa`, 17,152 to 31,536. The chain runs
  through `mldsa87_sign` (60a11051). Before it, the deepest chain ran
  through ML-KEM-1024's decapsulation.

A server that selected the PSK sends no CertificateRequest, and the
client refuses one (RFC 9846 §4.4.2). So the PSK row now prunes
`hca_write_certificate_verify` beside `hsa_server_auth`. Its peak grew
from 3,248 to 3,808 bytes through the last flight: `hsf_present_records`
and `hsf_present` take 720 and 592 bytes, and `hsf_present` runs the key
schedule into the wipe below SHA-256 (42a58b73). Before it, the deepest
chain ran through the wipe below `x25519`.

The two `PROFILE=cnsa2` client rows that pruned ML-KEM then gave the
signer's chain too. So `bench/sram.sh` now prunes the CertificateVerify
first, as it does for `TRUST=webpki`, and holds three rows for each
mode:

- The whole walk, through the signer.
- With `hca_write_certificate_verify` pruned, through ML-KEM-1024's
  decapsulation, at 14,528 and 17,152 bytes.
- With ML-KEM pruned as well, through the ML-DSA-87 verify, at 14,096
  and 16,784 bytes. The two rows that these replace held the same
  figures.

Each server's peak grew with `srv_handshake`'s frame. Its
`handshake_state` holds `client_leaf`, the key of the client's leaf,
from the client's Certificate to its CertificateVerify (560c1cee):

- `srv_handshake` grew from 880 to 1,280 bytes in the device object.
  So `ch_srv_accept` grew by 400 bytes in the two device rows, and by
  400 or 416 in four host rows.
- The host row that prunes the server's two signers and its
  encapsulation, 6,336 to 7,312 bytes, now runs through the verify of a
  client's chain under a pinned RSA CA key (`x509_client_chain_rsa`,
  1e5d8170). Before it, the deepest chain ran through `rsa_sign.c`'s
  ladder.
- Under `PROFILE=cnsa2`, `client_leaf` holds a 2,592-byte ML-DSA-87 key,
  so `ch_srv_accept` grew from 112,192 to 114,816 bytes (112d8da7). With
  the signer pruned it grew from 10,720 to 18,832, through the ML-DSA-87
  verify of the client's chain. Before it, the deepest chain ran through
  ML-KEM-1024's encapsulation.

The flash of the `KEX=x25519` build grew from 35,120 to 41,847 bytes,
and that of the default build from 48,385 to 55,104. The client half of
257 added `rsa_sign` (3,166 bytes) and `handshake_client_auth` (1,731),
and `handshake_flight_last` grew from 362 to 1,914 bytes.

The model of the `TRUST=raw-ecdsa` build swapped `p256.c` alone for
`rsa.c` and `rsa_mont.c`. That build now packages the P-256 signer and
its field, point and scalar modules, and drops `rsa_sign.c` too. So
bench/device-ram.sh now compiles the build's own list from the Makefile
with `-DCH_PIN_ECDSA`, and writes its total, 52,266 bytes. The old
model gave 45,407 bytes for this tree.

## A client's ML-DSA-87 key in a host server

A host server takes a client's ML-DSA-87 chain or pinned key since
decision 297. So `handshake_state.client_leaf` holds a 2,592-byte key
in every host server object, where it held 384 bytes before. A run on
41ff50f1 with that change moved four host rows of
bench/results-sram.csv by 2,208 bytes each:

- `ch_srv_accept`, 113,376 to 115,584 bytes, and under `SUITE=aesgcm`
  113,536 to 115,744.
- With the ML-DSA-87 CertificateVerify pruned, 20,832 to 23,040 bytes,
  through `rsa_sign64.c`'s signer.

With the RSA signer pruned too, the deepest chain is now the verify of
a client's ML-DSA-87 chain, at 18,752 bytes. Before the change it was
the encapsulation, at 11,200 bytes. So bench/sram.sh prunes
`mldsa87_verify` and `mldsa87_verify_cpu` next. That row runs through the
encapsulation, at 13,408 bytes, and the row after it prunes
`srv_kex_share` too and runs through the verify of a client's RSA chain,
at 9,520 bytes. The row that pruned `srv_kex_share` without the
verifier, 7,312 bytes, is gone. The device rows did not move: a device
object signs no ML-DSA-87 and takes no ML-DSA-87 client key.

## The buffer of a client's leaf leaves the handshake state

Since decision 324 the caller gives the buffer of a client's leaf in
`ch_srv_cfg.client_leaf`, and `handshake_state` holds no leaf. A
blocking server holds the handshake state on the frame of
`srv_handshake`, so each server stack row fell. The session struct of
each server row grew by 8 bytes, the pointer.

The CSV on eada7236 was stale in seven rows. A run of bench/sram.sh on
that tree, before the change, gave 115,008 bytes for `ch_srv_accept`,
115,168 under `SUITE=aesgcm`, 114,240 under `PROFILE=cnsa2`, 18,768 and
12,880 for the two rows after the RSA signer's, 18,848 for the profile
without its signer, and 13,728 for the webpki client without its
CertificateVerify. Against that run, on arm64:

- each host server row fell by 2,624 bytes: `ch_srv_accept` to
  112,384, under `SUITE=aesgcm` to 112,560, and under `PROFILE=cnsa2`
  to 111,616;
- with the ML-DSA-87 CertificateVerify pruned, 23,040 to 20,416 bytes;
- the verify of a client's ML-DSA-87 chain, 18,768 to 16,144 bytes,
  and 18,848 to 16,224 under `PROFILE=cnsa2`;
- the encapsulation, 12,880 to 10,256 bytes, and the verify of a
  client's RSA chain, 9,520 to 6,896;
- the device object fell by 400 bytes, 10,128 to 9,728, and its RSA
  signer's chain 6,624 to 6,224.

The client rows did not move. Each chain runs through the same calls
as before.

## ML-KEM's SHA-3 calls take the session's value

Since decision 339 each SHA-3 and SHAKE call of ML-KEM takes the
session's `ch_cfg.cpu`, and `mlkem_hw.c` and `mlkem_poly_hw.c` are gone.
A run on 60944e7f with that change moved six rows of
bench/results-sram.csv, on arm64:

- `ch_connect` under `KEX=pq`, 12,688 to 12,720 bytes, and under
  `PROFILE=cnsa2` without the client's CertificateVerify, 14,528 to
  14,560 in the raw mode and 17,152 to 17,184 in the CA mode. In each
  device object `mlk_pke_encrypt` and `mlk_matvec_row` grew by 16 bytes,
  because each keeps the value in a register across its calls.
- the device server, 9,728 to 9,776 bytes.
- the webpki client without its CertificateVerify, 13,728 to 13,936
  bytes, and the host server's encapsulation, 10,256 to 10,432. In the
  host object `mlk_matvec_row` grew from 1,104 to 1,648 bytes. It now
  holds the two-way sampler's entries beside the one-entry path, and
  clang gives both one frame. `mlk_noise_draw` left `mlk_pke_encrypt`,
  which fell by 352 bytes in the client and by 368 in the server.

The frame is the same for each path, so a session without the SHA-3
bit runs that path: the one-entry sampler, then `sha3.c`'s wipe below.
