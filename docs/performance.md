# Memory, speed and flash

What each build costs in RAM, instructions and flash, measured by the scripts in
[`bench/`](../bench/). `make lint-bench-numbers` fails when a table, a chart or a checked sentence
here or in [`docs/performance-openssl.md`](performance-openssl.md) disagrees with the CSV the
scripts write.

Where to look:

- To size a device: [Memory](#memory), the working set, the stack peaks and the receive buffer of
  each build.
- To compare with OpenSSL, or to choose the `ch_cfg.cpu` bits of a host: [chapulin beside
  OpenSSL](#chapulin-beside-openssl), a chart of each primitive under the bits a CPU states, with
  the times in [`docs/performance-openssl.md`](performance-openssl.md), and [Where a server
  handshake's instructions go](#where-a-server-handshakes-instructions-go), what the bits do to one
  handshake.
- To read one TLS record's cost: [Where a record's time goes](#where-a-records-time-goes) and
  [Reads and writes in place](#reads-and-writes-in-place).
- To change a hot path: [The method behind these numbers](#the-method-behind-these-numbers),
  [Patterns of a fast primitive](#patterns-of-a-fast-primitive) and
  [docs/performance-pitfalls.md](performance-pitfalls.md).

How each figure moved from run to run is in the notes beside the scripts that measure it:
[`bench/notes-primitives.md`](../bench/notes-primitives.md),
[`bench/notes-record.md`](../bench/notes-record.md),
[`bench/notes-handshake.md`](../bench/notes-handshake.md) and
[`bench/notes-sram.md`](../bench/notes-sram.md).

## Memory

[`bench/sram.sh`](../bench/sram.sh) measures every number in this
section and writes them to
[`bench/results-sram.csv`](../bench/results-sram.csv).

The numbers are an arm64 Mac's, and only a run there writes the CSV. On
Linux the script runs to the end with the host's cc and its ELF objects.
Its report gives that host's figures, not this section's. A run on the
tree before a change and one after it, on the same host, measure what
the change adds there.

### Static working set

The session struct is measured twice, once native on arm64 and once for
rv32ic. The byte-count constants do not move, only the pointer fields,
so a 32-bit device needs 104 bytes less than the host figure in either device
build. `TRUST=webpki` adds pointer-sized fields to `ch_cfg`, pointers
and `size_t` lengths, so that build needs 176 bytes less than the host figure on rv32.

| what | arm64 | rv32 |
|---|---|---|
| `ch_tls` under `KEX=x25519` (includes 622 B TX staging) | 1200 | 1096 |
| receive buffer you provide (2048 shown; floor `CH_MIN_RXBUF`) | 2048 | 2048 |
| **total static working set, `KEX=x25519`** | **3248** | **3144** |
| `ch_tls` under `KEX=pq`, the default (includes 1806 B TX staging) | 2384 | 2280 |
| **total static working set, `KEX=pq`, the default** (2048 buffer) | **4432** | **4328** |
| `ch_tls` under `TRUST=webpki` (includes 2401 B TX staging) | 3184 | 3008 |
| **total static working set, `TRUST=webpki`** (12338 buffer, its floor) | **15522** | **15346** |
| `ch_tls` under `ROLE=server` (includes 1669 B TX staging) | 2568 | 2344 |
| **total static working set, `ROLE=server`** (2048 buffer) | **4616** | **4392** |
| `ch_tls` under `ROLE=server SUITE=aesgcm` | 3896 | — |
| **total static working set, `ROLE=server SUITE=aesgcm`** (2048 buffer) | **5944** | — |
| `ch_tls` under `TRUST=webpki SUITE=aesgcm` | 4480 | — |
| **total static working set, `TRUST=webpki SUITE=aesgcm`** (12338 buffer, its floor) | **16818** | — |
| `ch_tls` under `TRUST=webpki`, host object | 3184 | — |
| **total static working set, `TRUST=webpki`, host object** (12338 buffer, its floor) | **15522** | — |
| `ch_tls` under `ROLE=server`, host object | 2616 | — |
| **total static working set, `ROLE=server`, host object** (2048 buffer) | **4664** | — |
| `ch_tls` under `PROFILE=cnsa2 TRUST=raw-mldsa` | 3040 | — |
| **total static working set, `PROFILE=cnsa2 TRUST=raw-mldsa`** (7843 buffer, its floor) | **10883** | — |
| `ch_tls` under `PROFILE=cnsa2 TRUST=ca-mldsa` | 3040 | — |
| **total static working set, `PROFILE=cnsa2 TRUST=ca-mldsa`** (15656 buffer, its floor) | **18696** | — |
| `ch_tls` under `TRUST=raw-mldsa` | 2384 | 2280 |
| **total static working set, `TRUST=raw-mldsa`** (7843 buffer, its floor) | **10227** | **10123** |
| `ch_tls` under `TRUST=ca-mldsa` | 2384 | 2280 |
| **total static working set, `TRUST=ca-mldsa`** (15656 buffer, its floor) | **18040** | **17936** |
| `ch_tls` under `PROFILE=cnsa2 ROLE=server` (host object) | 3760 | — |
| **total static working set, `PROFILE=cnsa2 ROLE=server`** (2179 buffer, its floor) | **5939** | — |

### Peak stack

The stack peaks are arm64 only. `bench/stack.py` reads the call graph
from the relocations in an arm64 or x86-64 object, Mach-O or ELF, and
`bench/sram.sh` runs it on an arm64 Mac for this table, so an rv32 peak
needs tooling that does not exist yet. On Linux it reads the ELF objects
of the host's cc. gcc's figure for an x86-64 function counts the return
address that the call into it pushed, and clang's leaves it out, so the
script adds that address to a call in a clang object alone.

The script computes each entry point's worst case from the object code's
call graph. It does not rely on a hand-picked call chain. It compiles
the sources the Makefile packages for the build it measures, with that
build's defines, and no other source. It treats static functions of one
name in two objects as two functions: `p256.c` and `p384.c` each define
a static `point_add`, with different frames. It counts a tail call like
a call, adding the callee's depth to the caller's whole frame, which can
only overstate a peak. A call through a volatile function pointer has no
relocation that names its callee. The script reads the callee from the
pointer's initializer in the preprocessed source, and it stops on such a
pointer that it cannot read. The stack wipes call their frames this way
(`p256_wide_wipe.c`, `sha512.c`), so each peak above a wipe counts the
array the wipe writes. `make lint-stack-walk` checks that the script
follows a tail call at a function's first instruction and a call through
a volatile function pointer, keeps two static functions of one name
apart, names the calls below that no object defines, and compiles what
make packages. It checks each for arm64 and x86-64 Mach-O and for ELF on
the host's architecture, and on Linux under the host's cc too. A client signs its CertificateVerify with the key of its
own certificate when a server asks for one. The RSA-PSS signer holds the
deepest frames, so it sets the `ch_connect` peak in the `KEX=x25519`
build. The peak counts whether or not a deployment sets the client's
slot, and every byte unwinds before `ch_connect` returns.

A peak leaves out the frames of the calls below, and the script's report
names them for each build:

- C library calls, such as `memcpy` and `strlen`;
- `__stack_chk_fail`, `__memcpy_chk` and `__memset_chk`, the stack
  protector and the checked `memcpy` and `memset` that the host compiler
  adds by default;
- the hooks the image defines, such as `ch_assert_fail` and
  `ch_rand_bytes` ([`docs/porting.md`](porting.md));
- the caller's `send`, `recv` and `on_ticket`, which the objects call
  through pointers.

The image's C library and the caller's own functions set those frames.

The `ch_connect` rows of the RSA, ECDSA, PSK and ca builds measure
`KEX=x25519`. The `KEX=pq` row measures the default build. Each client
row but PSK counts the signer of the client's own certificate
([`docs/decisions.md`](decisions.md) 257). A PSK handshake has no
CertificateRequest, so that row leaves the signer out with the server's
authentication.

| call | arm64 |
|---|---|
| peak stack, `ch_connect` (`KEX=x25519`, `TRUST=raw-rsa`) | 5680 |
| peak stack, `ch_connect` (`TRUST=raw-ecdsa`) | 4336 |
| peak stack, `ch_connect` (PSK) | 3808 |
| peak stack, `ch_connect` (`TRUST=ca-rsa` / `TRUST=ca-ecdsa`) | 6112 / 4448 |
| peak stack, `ch_connect` (`TRUST=webpki`) | 26400 |
| peak stack, `ch_connect` (`TRUST=webpki SUITE=aesgcm`) | 26560 |
| peak stack, `ch_connect` (`KEX=pq`) | 12720 |
| peak stack, `ch_read` (worst case: KeyUpdate rekey) | 2240 |
| peak stack, `ch_write` / `ch_close` | 1968 / 1200 |
| peak stack, `ch_srv_accept` (`ROLE=server`) | 112384 |
| peak stack, `ch_srv_accept` (`ROLE=server SUITE=aesgcm`) | 112560 |
| peak stack, `ch_connect` (`PROFILE=cnsa2 TRUST=raw-mldsa`) | 28912 |
| peak stack, `ch_connect` (`PROFILE=cnsa2 TRUST=ca-mldsa`) | 31536 |
| peak stack, `ch_connect` (`TRUST=raw-mldsa`) | 28768 |
| peak stack, `ch_connect` (`TRUST=ca-mldsa`) | 31392 |
| peak stack, `ch_srv_accept` (`PROFILE=cnsa2 ROLE=server`) | 111616 |

How these peaks grew, row by row, with the frame `bench/stack.py` named each time, is in
[`bench/notes-sram.md`](../bench/notes-sram.md).

### What the larger builds pay for

**`KEX=pq`.** The hybrid build costs more of both:

- The session struct grows because the ClientHello carries a 1,216-byte
  key share and is built whole into one staging array.
- The stack grows because ML-KEM's K-PKE encrypt holds the vector r and
  four polynomials: 3,664 bytes in that one frame, against a 2,560-byte
  budget for every other build (INV-19 carries the per-build numbers,
  and [`docs/decisions.md`](decisions.md) 177 the code that holds one
  polynomial of each other vector). The whole chain peaks at 12,720
  bytes, through `mlkem_decaps_rank` into K-PKE encrypt, the matrix
  sampler and SHAKE128, whose entry then wipes 1,024 bytes of the stack
  below it ([`docs/decisions.md`](decisions.md) 219). So the hybrid
  build needs more than twice the stack of the classic one rather than
  the single frame's 3,664.

A device that cannot spare it builds `KEX=x25519`, which was the default
until [`docs/decisions.md`](decisions.md) 291.

**`TRUST=webpki`.** A `TRUST=webpki` build carries the hybrid in every
build, so it pays both costs too, and its handshake state also holds the
P-256 scalar and point a retry to secp256r1 draws
([`docs/decisions.md`](decisions.md) 63). Its session struct carries a
larger TX staging array for the `server_name` and ALPN extensions and
for both key shares, the 1,216-byte hybrid one and a 32-byte x25519 one
([`docs/decisions.md`](decisions.md) 51), and for the third group it
lists, secp256r1 (63). Its `ch_connect` peaks at 26,400 bytes in the
host object this host builds, through `rsa_sign64.c`'s RSA-PSS signer. A
client that presents a chain signs its CertificateVerify with that signer
([`docs/decisions.md`](decisions.md) 257). The peak counts whether or not
a deployment sets the RSA slot. With the client's CertificateVerify
pruned from the call graph (`STACK_PRUNE=hca_write_certificate_verify`)
the deepest chain is ML-KEM's decapsulation, at 13,936 bytes. This host's
`mlk_matvec_row` holds the two-way sampler's entries beside the one-entry
path, in one frame of 1,648 bytes ([`docs/decisions.md`](decisions.md)
339). With ML-KEM pruned as well
(`STACK_PRUNE=hca_write_certificate_verify,mlkem_decaps_rank,mlkem_keygen_dk_rank`)
it is the chain walk into an RSA verify on 64-bit words, at 9,968 bytes:
this host builds the host object, whose RSA verifier squares on
`rsa_mont64_blocks.c`'s rows of four words ([`docs/decisions.md`](decisions.md)
209). On the tree of 90415b30 the deepest was the walk into a P-384
verify, at 8,304 bytes.

A device object holds neither the 64-bit signer nor `sha3_hw.c`. With
ML-KEM pruned
(`STACK_MAKE='TRUST=webpki HOST_TARGET='
STACK_PRUNE=mlkem_decaps_rank,mlkem_keygen_dk_rank`) its deepest chain is
`rsa_sign.c`'s ladder, at 7,520 bytes. With the CertificateVerify pruned
too
(`STACK_PRUNE=mlkem_decaps_rank,mlkem_keygen_dk_rank,hca_write_certificate_verify`)
it is the chain walk into an RSA-4096 verify on 32-bit words, at 7,504
bytes. RSA-4096 is the widest modulus a public root carries.

**`ROLE=server`.** A server build pays them as well, because every
server holds the hybrid ([`docs/decisions.md`](decisions.md) 54) and
ML-KEM-1024 (179). Its ServerHello is built in the clear in the same
staging array, and the ML-KEM-1024 one carries a 1,568-byte share, so
the array holds 1,664 bytes of message behind the record header.
`ch_srv_accept` peaks at 112,384 bytes in the host object this host
builds, through the ML-DSA-87 signer, which every host server holds
beside its ECDSA and RSA identities (180) and which the
`PROFILE=cnsa2` server also runs. The signer's frame holds A and the
NTTs of the key for the whole signature, 100,048 bytes (191). The peak
counts whether or not a deployment sets the `mldsa87` slot. With the ML-DSA-87 CertificateVerify,
whose own frame stages the 4,627-byte signature, pruned from the call
graph (`STACK_PRUNE=srv_mldsa_send_certificate_verify`) the deepest chain is
`rsa_sign64.c`'s RSA-PSS signer, at 19,744 bytes, which holds a modulus
record for each prime, the signature it checks and a table of sixteen
powers ([`docs/decisions.md`](decisions.md) 95) and the two blinded
exponents (187). The deepest frame on that
chain is `rsa_sign64_wipe.c`'s, which writes zero over the
`RSA_SIGN64_BELOW_LEN` bytes under each private call (181). Its square holds a copy
of 2a (106) and calls `rsa_mont64_blocks.c`'s square, which multiplies in
blocks of four words under clang for arm64 (118). With the RSA signer
pruned too (`STACK_PRUNE=srv_mldsa_send_certificate_verify,rsa_sign64_pss`) it is the
verify of a client's ML-DSA-87 chain, at 16,128 bytes (297):
`x509_client_chain_mldsa` checks the chain with `mldsa87_verify_cpu`. With
both entries of that verifier pruned
(`STACK_PRUNE=srv_mldsa_send_certificate_verify,rsa_sign64_pss,mldsa87_verify,mldsa87_verify_cpu`)
it is the encapsulation to the client's key into K-PKE encrypt and
Keccak, at 10,432 bytes. With the encapsulation pruned as well
(`STACK_PRUNE=srv_mldsa_send_certificate_verify,rsa_sign64_pss,mldsa87_verify,mldsa87_verify_cpu,srv_kex_share`)
it is the verify of a client's chain under a pinned RSA CA key, at 6,944
bytes (257): `x509_client_chain_rsa` checks an RSA-PSS signature on
64-bit words. The buffer for a client's key is no part of these chains: the
caller gives it in `ch_srv_cfg.client_leaf` (324). `rsa_sign.c`'s ladder lies under it, which a session without the
multiply bit runs and whose blinded exponent takes two arrays of 99 words
(186). The ECDSA signer on the wide P-256 field lies under both: after each
wide operation, `p256_wide_wipe_below` writes zero over the stack below
it, in a frame of 3,120 bytes. A device object holds neither the 64-bit signer nor the
wide field: its `ch_srv_accept` peaks at 9,776 bytes, through the
encapsulation (`STACK_MAKE='ROLE=server TRUST=none HOST_TARGET='`).
There the signer's deepest chain is `rsa_sign.c`'s ladder, at 5,504
bytes (`STACK_PRUNE=srv_kex_share`).

**`SUITE=aesgcm`.** `bench/sram.sh` measures a `SUITE=aesgcm` build as the
host object this host builds for it ([`docs/decisions.md`](decisions.md)
89), so its rows are host figures and have no rv32 column. A suite build
with `AES=extern` can run on a device with an AES peripheral
([`docs/decisions.md`](decisions.md) 68), and no script here measures one
on a device target yet. Its session struct is 1280 bytes larger than the
same `ROLE=server` host object without the suite, and 1296 larger for
`TRUST=webpki`:

- each of the two record directions holds its AES key's expanded
  schedule, 243 bytes, so no record expands the key again
  ([`docs/decisions.md`](decisions.md) 160);
- each direction holds the powers H to H^8 of its key's hash subkey,
  256 bytes, so no record computes them again
  ([`docs/decisions.md`](decisions.md) 234). The `PROFILE=cnsa2
  ROLE=server` row holds them too;

- the transcript runs a SHA-512 context beside SHA-256's;
- the traffic secrets take SHA-384's 48 bytes;
- a webpki hello lists two more suites
  ([`docs/decisions.md`](decisions.md) 58);
- a webpki client's configuration holds the caller's suite order, a
  pointer and a count ([`docs/decisions.md`](decisions.md) 80).

**`TRUST=raw-mldsa` and `TRUST=ca-mldsa`.** Under `PROFILE=cnsa2` the
two ML-DSA-87 trust modes run on `AES=extern`
([`docs/decisions.md`](decisions.md) 157). `bench/sram.sh` measures
their portable object on this host, so their profile rows have no rv32
column.
The session struct is the same in both, because the blocking driver
holds the handshake state on its stack. The receive floor holds one
certificate of `CH_X509_MAX`, 7,808 bytes, in the raw mode and two in
the CA mode, and the static working set adds that floor. Each
`ch_connect` peaks through the ML-DSA-87 signer of the client's
certificate, at 28,912 bytes in the raw mode and 31,536 in the CA mode
([`docs/decisions.md`](decisions.md) 257). The peak counts whether or
not a deployment sets the `client_mldsa87` slot. The CA mode's handshake
state holds the leaf's 2,592-byte key, which is most of the difference.
With the client's CertificateVerify pruned
(`STACK_PRUNE=hca_write_certificate_verify`) the deepest chain is
ML-KEM-1024's decapsulation, at 14,560 bytes in the raw mode and 17,184 in the
CA mode. With ML-KEM's two calls pruned as well
(`STACK_PRUNE=hca_write_certificate_verify,mlkem_decaps_rank,mlkem_keygen_dk_rank`)
it is the ML-DSA-87 verify, at 14,064 bytes in the raw mode and 16,784 in the
CA mode. The profile's 133-byte retry cookie
(`HSP_COOKIE_MAX`, [`docs/decisions.md`](decisions.md) 162) adds 8
bytes to each struct with the alignment after it.

Outside the profile the two modes run the X25519MLKEM768 hybrid and
`TLS_CHACHA20_POLY1305_SHA256` ([`docs/decisions.md`](decisions.md)
295), so their rows have an rv32 column. The session struct is 2,384 bytes
in both modes, the size of the default build's. The receive floors are
the profile's. `ch_connect` peaks through the same signer, at 28,768 bytes
in the raw mode and 31,392 in the CA mode. With the client's
CertificateVerify pruned (`STACK_PRUNE=hca_write_certificate_verify`)
the deepest chain is the verify of the server's signature, at 13,904 bytes
in the raw mode and 16,656 in the CA mode. ML-KEM-768's decapsulation lies
under it.

**`PROFILE=cnsa2 ROLE=server`.** The profile's server is a host object
alone ([`docs/decisions.md`](decisions.md) 162), so its rows have no rv32
column. `bench/sram.sh` measures:
- a session struct of 3,760 bytes, whose TX array holds the 1,664-byte
  ServerHello with the ML-KEM-1024 ciphertext;
- a receive floor of 2,179 bytes, the 2,174-byte largest ClientHello of
  the profile's client behind its record header, and 2,698 bytes over
  QUIC;
- a `ch_srv_accept` peak of 111,616 bytes, through the ML-DSA-87 signer's
  rejection loop under the CertificateVerify, whose frame holds A and the
  NTTs of the key (decision 191). With the signer pruned
  (`STACK_PRUNE=mldsa87_sign_cpu`) the peak is the ML-DSA-87 verify of the
  client's chain (decision 257), at 16,208 bytes.

The send side needs no floor of its own. The 7.5 kB Certificate and the
4,627-byte CertificateVerify each stream through `srv_frag`, 512 bytes a
record, and only the CertificateVerify's frame holds its whole
signature, 5,280 bytes in `srv_mldsa_send_certificate_verify`.

**A host object.** On arm64 and x86-64 the Makefile and `build.zig`
build a `TRUST=webpki` client, `ROLE=server` and `ROLE=both` as a host
object, whose `ch_cfg` holds `cpu`, the caller's description of its CPU
([`docs/decisions.md`](decisions.md) 89). The field is 4 bytes, and with
the alignment of the pointer after it each session struct is 8 bytes
larger than the same build's portable object, which the rows without
"host object" measure, and the `SUITE=aesgcm` rows above are host objects
too. Each record direction also holds a copy of `cpu`, from which a
record reads its paths ([`docs/decisions.md`](decisions.md) 87 and 89),
in the 4 bytes the alignment of its sequence number left unused, so the
directions do not grow. A host object runs on those two architectures alone, so
these rows are host figures. The stack peaks of `TRUST=webpki` and
`ROLE=server` are a host object's too: `bench/stack.py` compiles what make
packages for those builds on this host, which holds both multiplies.

### The receive buffer

You size the receive buffer. The client advertises a `record_size_limit`
([RFC 8449](https://www.rfc-editor.org/rfc/rfc8449)) of the buffer less
21 bytes: the 5-byte record header and the 16-byte tag. A peer that
honors the extension sends no record that the buffer cannot hold.
OpenSSL and Go ignore it, so a server on those stacks must cap its own
records ([`examples/server/README.md`](../examples/server/README.md),
"Record size"). A record longer than the buffer fails the session with
`CH_ECAP`. Each trust mode adds one rule:

- **Pinned mode.** The server's Certificate message must also fit. A
  self-signed P-256 certificate needs about 600 bytes and an RSA-3072
  one about 1.2 kB, so the 2 kB buffer above covers both.
- **The ca modes.** A ca-mode build knows its own worst case and derives
  the floor for you: `CH_MIN_RXBUF` becomes 3,112 bytes (RSA) or 1,576
  (ECDSA), the largest Certificate message plus the record that
  completes it. A buffer too small for the largest chain fails at setup
  rather than mid-handshake.
- **`TRUST=webpki`.** The build derives 12,338 bytes the same way, four
  certificates at its 3,072-byte cap.
- **The ML-DSA-87 modes.** An ML-DSA-87 certificate holds a 2,592-byte
  key and a 4,627-byte signature, and OpenSSL 3.5 issues one of about
  7,500 bytes, so `CH_X509_MAX` is 7,808 there. `TRUST=raw-mldsa` derives
  a floor of 7,843 bytes, one certificate at the cap plus the record that
  completes it, and `TRUST=ca-mldsa` 15,656, two certificates, in the
  profile and outside it ([`docs/decisions.md`](decisions.md) 157 and
  295).

### Provisioning buffers

Provisioning with `ch_pubkey_from_pem` needs three more caller-side
buffers. None of them is part of the static working set above, and none
is live between calls:

| buffer | RSA | ECDSA |
|---|---|---|
| the staged PEM text (`CH_PEM_MAX`) | 3,136 | 1,600 |
| a scratch array for the decoded certificate (`CH_X509_MAX`) | 1,536 | 768 |
| the key slot the device already needed (`CH_X509_KEY_MAX`) | 384 | 64 |

The scratch must not be `cfg.buf` while a session is live: `ch_read`
serves unread plaintext out of that buffer across calls. The call
itself measures 640 bytes of stack under both `TRUST=ca-rsa` and
`TRUST=ca-ecdsa`, reported by `bench/stack.py` beside the other public
calls. Its deepest chain is the read of the PEM block's lines.

The three calls of `pem_files.h` (decision 131) take their buffers from the
caller the same way. A host program reads each file into a buffer of its
own. The call writes the DER into a second buffer, and the values point
into that buffer. So the DER buffer lives as long as the sessions that use
it, and the text does not. The caller sizes the buffers, and a call refuses a
file that does not fit them. A DER buffer of `pem_len / 4 * 3` bytes holds
the DER of any file.

| file | text, at most | DER buffer | entries |
|---|---|---|---|
| chain, `ch_chain_from_pem` | the caller's | the caller's | 16 bytes a `ch_cert`, 255 at most |
| P-256 key, `ch_p256_key_from_pem` | the caller's | none: 32 for the scalar and 64 for the point | none |
| RSA key, `ch_rsa_key_from_pem` | the caller's | none: one `ch_rsa_priv` | none |
| CA bundle, `ch_anchors_from_pem` | the caller's | the caller's | 32 bytes a `ch_trust_anchor` |

The sizes of an entry are the arm64 compiler's. Homebrew's
`ca-certificates` bundle is 289,562 bytes of text. It decodes to 205,893
bytes of DER and 192 anchors, 6,144 bytes of entries. The QUIC Interop
Runner's chain of nine certificates is 9,661 bytes of DER.

On arm64 `bench/stack.py` measures 592 bytes of stack for the chain
call, 3,808 for the key call and 560 for the bundle call. It reports
them for `ROLE=server TRUST=none`, `TRUST=webpki` and `ROLE=both
TRUST=webpki`, the host objects this host builds. The chain call's peak
is the read of each certificate's outer fields.

The key call's deepest chain ends in a stack wipe. Under
`CH_CPU_CONSTANT_TIME_MULTIPLY` the call computes the point on the wide
P-256 field. After each wide operation, `p256_wide_wipe_below` writes
zero over an array of 3,072 bytes (`P256_WIDE_BELOW_LEN`) in a frame of
3,120. A device object holds no wide field, and its key call peaks at
2,080 bytes (`STACK_MAKE='ROLE=server TRUST=none HOST_TARGET='`). So a
host program gives the key call 3,808 bytes of stack. Both grew 16 bytes
on 2026-10-31: the key call reads its blocks through `pem_blocks`, and
the EC PARAMETERS buffer now sits in the call's own frame
(docs/decisions.md 170).

Both grew again on 2026-12-04 (docs/decisions.md 289). The host figure
grew 32 bytes: `p256_ecdh_keygen_cpu` now calls `keygen_body`, one more
frame above the wide field's wipe. The device figure grew 688 bytes. Its
deepest chain now ends in the wipe below `p256_ecdh_keygen_cpu`, which
writes zero over an array of 1,536 bytes (`P256_ECDH_BELOW_LEN`).

The RSA key call (decision 184) decodes into a buffer of
`CH_PEM_RSA_KEY_DER_MAX` bytes in its own frame, and then signs once.
On arm64 it peaks at 20,048 bytes in `ROLE=server TRUST=none`. Its
deepest chain is the 64-bit signer's wipe below each private call, an
array of 16,384 bytes (decision 181). The call signs on that signer
under `CH_CPU_CONSTANT_TIME_MULTIPLY` alone. A device object holds the
ladder alone, and there the call peaks at 7,360 bytes, through the
verification of its signature
(`STACK_MAKE='ROLE=server TRUST=none HOST_TARGET='`).

### Compared with other libraries

wolfSSL needs about 6.2 kB of heap plus buffers, and mbedTLS needs 9 to
15 kB and cannot run without an allocator. Both need a 16 kB record
buffer unless the peer supports `record_size_limit`.
[`docs/landscape.md`](landscape.md) holds the survey with sources.

## Speed and flash

Cost is published as instruction counts, not guessed milliseconds.
Every count is a property of what one compiler emits, so each column
names its compiler:

- **mips32r2.** [`bench/insn-mips.sh`](../bench/insn-mips.sh) and
  [`bench/device-ram.sh`](../bench/device-ram.sh) cross-compile for
  mips32r2, the reference target's ISA (32-bit, big-endian, in-order),
  and measure on that ISA. The column is Alpine's clang 22 at `-Os`
  (`CLANG_MAJOR` in [`bench/toolchain.env`](../bench/toolchain.env)).
  The millisecond column assumes 500 MHz and one instruction per cycle
  on that core, which is optimistic for an in-order design, so read it
  as a lower bound.
- **Cortex-M3.** [`bench/insn-m3.sh`](../bench/insn-m3.sh) measures the
  same operations as thumbv7m instruction counts on QEMU's Cortex-M3,
  the core the m3 and freertos CI lanes execute, built with the pinned
  Arm GNU Toolchain 16.2.rel1 gcc (`ARM_GNU_VERSION`) at `-O2`.
- **rv32imac.** [`bench/insn-rv32.sh`](../bench/insn-rv32.sh) measures
  them a third time as rv32imac instruction counts: the 32-bit
  little-endian build the riscv32 CI lane ships, compiled by the pinned
  Bootlin gcc 16.2.0 (`RV32_TC_VERSION`) at `-Os` and run under
  qemu-riscv32 user mode.

The flash figures below come from clang 23 at `-Os` (`LLVM_MAJOR` in
[`tools/toolchain.env`](../tools/toolchain.env)), the clang the codegen
lints run.

All three instruction columns run the multiply decomposition firmware
ships. Each script also builds the same driver with
`-DCH_NATIVE_WIDEMUL` and records that count beside the shipped one, as
the CSV's `native_insns` column. The decomposition figures under the
table are rendered from the two, and `make lint-bench-numbers` fails
when the prose and the CSVs disagree, as it does for every cell of the
table.

CI counts every row again and holds it to its CSV (docs/decisions.md
235). check.yml's `insn-device` job runs `make insn-gate-m3`,
`insn-gate-rv32` and `insn-gate-mips`, and the `x86-64-kernels` and
`arm64` jobs run `make insn-gate-host`, which counts each primitive row
and each whole handshake of a host object under valgrind's callgrind
against `bench/results-insn-host-x86_64.csv` and
`bench/results-insn-host-arm64.csv`, and each row of the record bench
against `bench/results-insn-record-x86_64.csv` and
`bench/results-insn-record-arm64.csv`. The nightly's `insn-sde` job
runs `make insn-gate-sde`, which counts the AVX-512, VAES, IFMA and SHA
extension kernels under Intel SDE against
`bench/results-insn-sde-x86_64.csv` and
`bench/results-insn-sde-record-x86_64.csv`. A count above its recorded value
fails. A change that raises one records the fresh CSV and says why in
its commit, and a change that lowers one records it too.

| work | mips32r2 insns | ms (500 MHz, 1 IPC) | Cortex-M3 insns | rv32imac insns |
|---|---|---|---|---|
| AEAD seal, per 1 KB record | 85 k | 0.17 | 71 k | 112 k |
| SHA-256, per 1 KB | 68 k | 0.14 | 58 k | 89 k |
| x25519 scalar multiply | 35.0 M | 70 | 24.4 M | 38.8 M |
| RSA-3072 PSS verify (default) | 11.7 M | 23 | 8.4 M | 13.3 M |
| P-256 verify (`TRUST=raw-ecdsa`) | 46.0 M | 92 | 26.3 M | 42.6 M |
| full pinned handshake crypto (`KEX=x25519`) | 82.4 M | 165 | 57.8 M | 92.0 M |
| ML-KEM-768 keygen (`KEX=pq`) | 1.2 M | 2 | 967 k | 1.0 M |
| ML-KEM-768 decapsulate (`KEX=pq`) | 1.5 M | 3 | 1.2 M | 1.3 M |
| full hybrid handshake crypto (`KEX=pq`) | 86.3 M | 173 | 61.0 M | 95.5 M |

### The multiply decomposition

The multiply decomposition that keeps secrets off a variable-time
`umull` sets the first and third rows in every instruction column.
Measured against the same benchmark with the native multiply instead:

- on mips32r2, AEAD seal costs 68% more, x25519 22% more, and the
  pinned handshake 18% more, or 25 ms at 500 MHz;
- on the Cortex-M3, AEAD seal costs 85% more, x25519 89% more, and the
  pinned handshake 66% more;
- on rv32imac, AEAD seal costs 63% more, x25519 72% more, and the
  pinned handshake 54% more.

SHA-256 and both signature verifies are unchanged, because SHA-256 does
not multiply and the verifies read only public bytes.

### Flash

Flash is 53.8 kB for the default build, `KEX=pq`, and 40.9 kB under
`KEX=x25519` (`.text` + `.rodata`, `-Os`). The second figure is the
`total` row of [`bench/results-device.csv`](../bench/results-device.csv),
of which the multiply decomposition is 2.4 kB, nearly all of it
poly1305's unrolled block: the `total (CH_NATIVE_WIDEMUL)` row sizes the
same modules over the native multiply.

The `TRUST=raw-ecdsa KEX=x25519` build trades 5.4 kB of RSA for 15.7 kB
of P-256 and totals 51.0 kB. A client signs its own certificate
([`docs/decisions.md`](decisions.md) 257), so each side holds a signer
beside its verifier, and P-256's signer needs the field, point and scalar
modules that the verifier alone did not. Its verify costs 3.9 times the default's on
mips32r2, so the 64-byte pin costs both flash and handshake time.

### The hybrid key exchange

The hybrid key exchange costs less than its wire size suggests.
`KEX=pq` adds two ML-KEM key expansions and one decapsulation for 4.2 M
instructions, 5% over the classic handshake. The key pair lives as a
64-byte seed and is re-expanded rather than stored, which
[`docs/decisions.md`](decisions.md) 24 explains.

One ML-KEM-768 keygen is an order of magnitude cheaper than one x25519
on this core, because chapulin keeps the 16-bit-word ladder for its
machine-checked overflow proof.

### Where the time goes

Public-key work dominates. Every handshake runs two x25519 for forward
secrecy, whichever mode it is in, so about 140 ms is the recurring
floor and 85% of the pinned handshake's crypto. The signature verify is
paid only on the first pinned connection; resumptions skip it. Record
crypto is about 0.15 ms per kilobyte, which is negligible beside the
handshake.

Because a device typically opens one long-lived connection, chapulin
keeps the 16-bit-word x25519 as the default and the device path. It
does so for its machine-checked overflow proof, and because a 32-bit
core has no wider multiply to run a faster field on.

A host object holds a second field for a session whose caller sets `CH_CPU_CONSTANT_TIME_MULTIPLY`
(decisions 52 and 89): five 51-bit words whose products run on the 64x64->128 multiply. On an Apple
M1 Pro a scalar multiplication takes 27.7 µs on that field against 880 µs on the 16-word one over
the decomposition, and the client side of a pinned RSA-3072 handshake takes 81.5 µs under the value
that [`docs/performance-openssl.md`](performance-openssl.md) names for that machine against 1.86 ms
under `CH_CPU_PROBED` alone
([`bench/results-primitives-darwin-arm64-clang.csv`](../bench/results-primitives-darwin-arm64-clang.csv),
[`bench/notes-primitives.md`](../bench/notes-primitives.md)).

### chapulin beside OpenSSL

Each bar is chapulin's speed on one primitive in multiples of OpenSSL's, on the same machine in the
same run. A bar past the dashed line at 1 is a row where chapulin is faster. Each release draws
the charts from its own run, against the previous release (decision 254).
[`docs/performance-openssl.md`](performance-openssl.md) holds the times of each recorded run, the
machines, how each figure is taken, and each row's speed at every run.

![Bars of chapulin's speed in multiples of OpenSSL's on the Apple M1 Pro, under Apple clang](https://raw.githubusercontent.com/c4milo/chapulin/charts/speed-vs-openssl-m1-pro.svg)

![Bars of chapulin's speed in multiples of OpenSSL's on the x86-64 CPU without AVX-512 that the last run drew, under gcc and clang](https://raw.githubusercontent.com/c4milo/chapulin/charts/speed-vs-openssl-x86-64.svg)

![Bars of chapulin's speed in multiples of OpenSSL's on an x86-64 CPU with AVX-512 IFMA, under gcc and clang](https://raw.githubusercontent.com/c4milo/chapulin/charts/speed-vs-openssl-x86-64-avx512.svg)

![Bars of chapulin's speed in multiples of OpenSSL's on an Arm Neoverse N2, under gcc and clang](https://raw.githubusercontent.com/c4milo/chapulin/charts/speed-vs-openssl-arm64.svg)

### The four-way Keccak on AVX-512VL

ML-DSA-87 samples its matrix A and squeezes its signer's streams of y, s1 and s2 on the four-way
Keccak, and ML-KEM-768 samples its matrix there. Where the session's value holds `CH_CPU_AVX512`
beside `CH_CPU_AVX2`, the permutation runs on `keccak_avx512.c` in place of the AVX2 form
(decision 311). The table gives the times in µs on a Xeon 6975P-C under the value 0xf3f, before
and after, from lab run 49036364214, with OpenSSL 4.1.1 on the same runner:

| operation | gcc before | gcc after | clang before | clang after | OpenSSL 4.1.1 |
|---|---|---|---|---|---|
| ML-DSA-87 keygen | 107.2 | 83.7 | 103.2 | 80.8 | 69.9 |
| ML-DSA-87 sign | 410.3 | 344.8 | 363.3 | 307.2 | 197.6 |
| ML-DSA-87 verify | 73.0 | 55.2 | 67.3 | 50.4 | 56.9 |
| ML-KEM-768 keygen | 13.2 | 10.2 | 11.5 | 9.6 | 28.8 |
| ML-KEM-768 encaps | 12.7 | 10.5 | 12.0 | 9.9 | 16.3 |
| ML-KEM-768 decaps | 15.0 | 12.8 | 13.6 | 11.6 | 26.0 |

On an AMD EPYC 9V45 each operation took 11 to 22% less time, and decision 311 gives its rows. A
caller who leaves `CH_CPU_AVX512` clear, for the cost of the AES-GCM kernel (decision 130) or
because the CPU has no VAES, keeps the times of the "before" columns. On an AMD EPYC 7763, which
has AVX2 and no AVX-512, the times did not change. ML-DSA-87's key generation and signature stay
slower than OpenSSL's.

On x86-64 ML-KEM-768 also squeezes its noise streams on the four-way Keccak, up to four at a time
(decision 312). That took another 6 to 11% off each operation on the Xeon 6975P-C, the EPYC 9V45
and the EPYC 7763, under both compilers.

### The eight-way Keccak and the sixteen lanes on AVX-512

Under `CH_CPU_AVX512` beside `CH_CPU_AVX2`, ML-DSA-87 samples each row of A on an eight-way Keccak
in 512-bit registers, and runs its NTT, inverse NTT and two products on sixteen 32-bit lanes
(decision 318). The same change writes gcc's blocks of the eight-way Keccak and its `mlds_pack` as
whole-word stores. The table gives medians in µs, before and after, from lab runs 49064367588
(the EPYC 9V45) and 49065676721 (the others):

| runner, `ch_cfg.cpu` | build | keygen | sign | verify |
|---|---|---|---|---|
| AMD EPYC 9V45, 0xf3f | clang 23 | 56.3 → 45.5 | 168.6 → 123.3 | 43.4 → 31.7 |
| AMD EPYC 9V74, 0xf3f | clang 23 | 65.3 → 63.2 | 196.9 → 190.9 | 51.7 → 50.3 |
| AMD EPYC 9V74, 0xf3f | gcc 13 | 84.4 → 67.8 | 232.2 → 213.8 | 59.9 → 55.8 |
| AMD EPYC 9V74, 0xc3f | gcc 13 | 101.3 → 88.9 | 266.7 → 263.0 | 74.2 → 74.4 |
| AMD EPYC 7763, 0xc3f | gcc 13 | 120.5 → 106.0 | 325.1 → 317.2 | 88.4 → 88.7 |
| Neoverse N2, 0x3067 | gcc 13 | 182.9 → 169.8 | 549.1 → 533.3 | 139.4 → 139.4 |

The EPYC 9V45 is a Zen 5 core, which executes a 512-bit instruction in one pass. The EPYC 9V74 is
a Zen 4 core, which splits it into two 256-bit halves, so the sixteen lanes gain little there. The
clang rows under 0xc3f and on the N2 moved by 1% or less. ML-KEM was not timed: it runs the
four-way permutation, and clang 23 writes the same instructions for it as before, with the
operands of one VPXORQ exchanged.

### RejBoundedPoly's passes on AVX2

Under `CH_CPU_AVX2` an x86-64 host object runs RejBoundedPoly's passes and read-out on AVX2 lanes,
16 entries a step on 16-bit entries and 32 on 8-bit entries (decision 319). Only a key generation
runs RejBoundedPoly, because the signer reads s1 and s2 from the secret key. Decision 319 gives the
figures. On the Xeon Platinum 8573C a key generation took 8 to 13% less time under clang 23 and 4 to
6% less under gcc 15.2. After the change, a profile by function name on that runner put the passes
at 8.7% of a key generation under gcc 15.2 and 0xf3f, and the entries, which run on SSE2, at 7.7%.

### The AVX2 Keccak by rows

`keccak_avx2.c` writes each round of the four-way Keccak one row of the output at a time, from the
state to a second array and back, so a round keeps ten values in AVX2's 16 registers (decision
320). gcc 15.2 wrote 375 instructions for a round of the old form, 150 of them moves between
registers and the stack. It writes 222 for the new one, whose memory operands are the lanes of the
two arrays alone. Under the value 0xc3f an ML-DSA-87 signature took 2 to 7% less time under gcc 15.2
on the four runner kinds, and up to 6% less under clang 23, and an ML-KEM-768 key generation took
up to 9% less. Decision 320 gives the figures beside OpenSSL 4.1.1.

### The round's loops on AVX-512

Under `CH_CPU_AVX512` beside the bits of the AVX2 round, the signer runs the round's centered
reduction, the check of the low bits and the hints on sixteen 32-bit lanes. A verification runs
UseHint on the same lanes (decision 329). The table gives medians in µs at 0xf3f, before and after,
from the draws of lab run 49459553553 on each runner kind:

| runner | build | sign | verify |
|---|---|---|---|
| Xeon 6975P-C | gcc 16.2 | 190.6 → 183.8 | 46.4 → 43.9 |
| Xeon 6975P-C | clang 23 | 175.3 → 167.6 | 43.7 → 40.3 |
| Xeon Platinum 8573C | gcc 16.2 | 250.5 → 242.9 | 60.4 → 56.9 |
| AMD EPYC 9V45 | gcc 16.2 | 145.2 → 137.7 | 37.4 → 34.3 |
| Xeon Platinum 8370C | gcc 16.2 | 277.9 → 266.2 | 69.7 → 65.5 |

OpenSSL 4.1.1 signed in 198.3 µs on the 6975P-C, 272.3 on the 8573C, 184.7 on the 9V45 and 252.1
on the 8370C. So the 8370C was the one AVX-512 runner where a signature stayed slower than
OpenSSL's, until decision 332. At 0xc3f, and on the EPYC 7763, no ML-DSA row was more than 1%
slower in most rounds of two draws. The unchanged ML-KEM code moved by up to 1.9% under clang on
the 8573C in every draw, which gives the size of the noise that code layout makes.

### gcc 16.2's code for the signer on AVX-512

Under gcc 16.2 the sixteen lanes and the Keccak forms of the AVX-512 signer now take the
instructions that clang 23 writes (decision 332). The table gives medians in µs of an ML-DSA-87
signature at 0xf3f, before and after, from lab run 49605470577, with OpenSSL 4.1.1 on the same
runner. A range spans the draws of one runner kind.

| runner | draws | gcc 16.2 | clang 23 | OpenSSL 4.1.1 |
|---|---|---|---|---|
| Xeon Platinum 8370C | 2 | 258.9-259.1 → 241.0-241.1 | 236.6-239.3 → 234.1-236.9 | 252.5-256.3 |
| Xeon Platinum 8573C | 1 | 246.5 → 227.5 | 223.8 → 223.0 | 277.1 |
| Xeon 6975P-C | 1 | 184.8 → 167.4 | 168.7 → 165.5 | 200.1 |
| AMD EPYC 9V45 | 6 | 125.0-137.2 → 110.6-120.6 | 110.4-120.7 → 110.1-119.4 | 166.9-181.7 |
| AMD EPYC 9V74 | 9 | 214.4-216.4 → 188.4-189.7 | 189.1-189.8 → 187.8-188.7 | 215.5-221.2 |

So under gcc 16.2 a signature is now ahead of OpenSSL's on every AVX-512 runner kind, the 8370C
too. Under Intel SDE a signature at 0xf3f ran 2,263,123 instructions under gcc 16.2 before and
1,999,312 after, and 1,872,260 and 1,853,543 under clang 23.

On the Xeon Platinum 8370C the core clock drops while chapulin signs at 0xf3f. A chain of
dependent adds after each signature ran at 2.79 to 2.99 GHz under both compilers, before and after
the change, and at 3.49 GHz before the first signature. A dense load of VPMULDQ gave the same
clock on 512-bit registers, and 3.48 GHz on 256-bit registers. After each OpenSSL signature the
chain ran at 3.48 GHz. So on that runner the 512-bit multiplies take a sixth to a fifth of the
clock for the whole signature, and OpenSSL pays no such cost. On the EPYC 9V45 and the EPYC 9V74 the clock
did not drop. The chain gives no clock on the 8573C and the 6975P-C, whose cores run more than one
of its adds in a cycle.

### RejBoundedPoly's entries on AVX2

Under `CH_CPU_AVX2` an x86-64 host object writes RejBoundedPoly's entries on AVX2, 16 bytes of
the stream a step, where the SSE2 entries take 8 (decision 336). Only a key generation runs
them. The table gives medians in µs of an ML-DSA-87 key generation at 0xf3f, before and after,
from lab run 49708205792, with OpenSSL 4.1.1 on the same runner. A range spans the draws of one
runner kind.

| runner | draws | gcc 16.2 | clang 23 | OpenSSL 4.1.1 |
|---|---|---|---|---|
| Xeon Platinum 8370C | 1 | 74.0 → 70.2 | 73.3 → 70.1 | 91.0 |
| Xeon Platinum 8573C | 3 | 54.0-61.2 → 52.3-59.0 | 54.7-61.9 → 52.4-60.2 | 78.5-89.1 |
| Xeon 6975P-C | 7 | 49.0-51.0 → 47.2-49.6 | 49.4-51.6 → 47.7-50.1 | 69.8-70.4 |
| Xeon 6973P-C | 2 | 49.4-53.7 → 47.9-52.8 | 50.2-54.2 → 48.9-52.4 | 65.0-71.1 |
| AMD EPYC 9V74 | 2 | 56.3-56.4 → 55.0-55.1 | 55.1-55.3 → 53.9-54.0 | 73.6-74.1 |
| AMD EPYC 9V45 | 2 | 35.0-37.0 → 33.7-36.0 | 34.8-37.0 → 33.6-35.5 | 57.5-61.0 |

On the EPYC 7763, which has AVX2 and no AVX-512, a key generation at 0xc3f went from 89.6-89.7 to
88.4-88.8 µs under gcc 16.2 and from 82.7 to 81.5 under clang 23. OpenSSL took 162.4-162.5. A
signature and a verification moved by -1.1% to +0.9% on every runner kind. The unchanged ML-KEM
code moved by up to 1.3% under gcc on the 8573C, which gives the size of the noise that code
layout makes there.

### The signer's secret streams on the eight-way Keccak

Under `CH_CPU_AVX512` the signer squeezes the streams of y, s1 and s2 eight at a time on
`keccak_avx512_shake256_x8`, where it squeezed them four at a time (decision 337). The table gives
the median over draws, in µs, of an ML-DSA-87 signature at 0xf3f, with decision 336's change alone
and with both changes, from lab run 49732522541. OpenSSL 4.1.1 ran on the same runners, and the
figure in parentheses is chapulin's time over OpenSSL's.

| runner | draws | gcc 16.2 | clang 23 | OpenSSL 4.1.1 |
|---|---|---|---|---|
| Xeon Platinum 8370C | 2 | 247.8 → 243.3 (0.96) | 243.3 → 240.0 (0.95) | 252.7 |
| Xeon Platinum 8573C | 9 | 225.4 → 219.8 (0.81) | 220.6 → 217.1 (0.80) | 272.3 |
| Xeon 6975P-C | 11 | 168.4 → 166.1 (0.83) | 167.3 → 164.8 (0.82) | 200.3 |
| Xeon 6973P-C | 3 | 186.7 → 185.0 (0.87) | 183.1 → 182.6 (0.85) | 213.7 |
| AMD EPYC 9V74 | 14 | 190.7 → 188.9 (0.86) | 189.7 → 189.4 (0.86) | 219.7 |
| AMD EPYC 9V45 | 11 | 119.5 → 115.3 (0.65) | 118.4 → 114.3 (0.64) | 177.8 |

By the median ratio of each runner kind, a signature took 0.9% to 3.8% less time under gcc 16.2
and 0.2% to 3.4% less under clang 23. A key generation took 0.8% to 4.4% and 0.2% to 4.6% less.
The EPYC 9V74 gained least: its Zen 4 cores split each 512-bit instruction into two 256-bit
halves. A verification ran the same instructions, and its pooled median ratio was 1.000 under
gcc and 1.001 under clang. No ML-DSA or ML-KEM row was more than 1% slower in more than 7 of
the 50 draws. At 0xc3f no row moved by more than 1% in its median.

The first form of the change took a verification 0.3% to 1.5% longer under gcc 16.2. gcc kept
`x8_lane_from_bytes` out of line once two functions called it, and `always_inline` restored the
code of the public matrix's start (decision 337).

Before decisions 336 and 337, a signature at 0xf3f under gcc 16.2 took 248.6 µs on the 8370C,
where OpenSSL took 252.7, and 191.2 µs on the 9V74, where OpenSSL took 219.7. After them it takes
243.3 and 188.9.

### RejBoundedPoly's passes and the round's loops on NEON

An arm64 host object runs RejBoundedPoly's passes and read-out on NEON in every session (decision
321), and the signer's six round loops on NEON under the multiply bit (decision 322). Neither
multiplies more than the loops did: the passes multiply nothing, and the round's lanes run
`reduce32`'s product, as the C does. On the M1 under 0xe7 a key generation took 69.6 µs where it
took 72.5, and a signature 221 µs where it took 248. Under 0x67 they took 123.5 and 344 µs, where
they took 126.4 and 359. On the N2 under 0x3067 the passes alone took a key generation from 168.0 to
159.5 µs under gcc 15.2, and from 160.2 to 155.0 under clang 23. OpenSSL 4.1.1 took 155. Decisions
321 and 322 give the rest.

### Keccak with deferred rotations under gcc for arm64

An arm64 host object that gcc compiled runs Keccak-f[1600] in the form of `sha3_deferred.h`, which
holds each lane rotated right by a constant, so that A64's EOR and BIC take the rotations of rho and
theta as operands (decision 323). Under clang the object keeps the plain form, because the M1 runs a
rotated operand at 0.6 times the rate of a plain one. On the N2 a permutation took 222 ns under gcc
15.2, where decision 241's ANDN form took 259 and the plain form 244. A clang object and an x86-64
object compile the same Keccak as before.

With decisions 321 to 323 together, ML-DSA-87 took these times on the N2 under 0x3067, in µs,
medians of the rounds. The first figure of each pair is from lab run 49136454027, before the
change, and the second from lab run 49153394298, after it. The two runs ran on different N2 runners.

| compiler | key generation | signature | verification |
|---|---|---|---|
| gcc 15.2 | 168.0 → 144.4 | 532.6 → 488.6 | 134.1 → 121.9 |
| clang 23 | 160.2 → 151.5 | 493.6 → 482.5 | 125.9 → 126.1 |
| OpenSSL 4.1.1 | 155 | 494 to 507 | 150 |

After the change, Keccak took 55 to 59% of a key generation and 35 to 40% of a signature under
both compilers. The inverse NTT took 13 to 15% of a signature, and the products of A 11 to 12%.

### gcc's NEON transforms on the N2

Under gcc 16.2 the NEON NTT and inverse NTT keep their 16 vectors in registers, because each loop
over the vectors names its count in a pragma (decision 338). Before, gcc kept the vectors in its
stack frame. The table gives ML-DSA-87's times on the N2 under 0x3067, in µs, before and after,
from lab run 49795904419. A loop signed 1,000 times, each signature with a fresh rnd from a DRBG
of fixed seed, so each build signed the same messages and rounds. Each figure is the median of 15
rounds in turn, and OpenSSL 4.1.1 ran in the same rounds.

| compiler | key generation | signature | verification |
|---|---|---|---|
| gcc 16.2 | 143.9 → 143.0 | 474.8 → 462.8 | 120.8 → 119.4 |
| clang 23 | 151.5 → 150.9 | 471.8 → 464.6 | 126.1 → 125.3 |
| OpenSSL 4.1.1 | 155.4 | 503.3 | 150.3 |

In a profile of 3,000 signatures under gcc, the inverse NTT took 14.6% of the samples before and
13.3% after, and the NTT 7.2% and 6.5%. Under clang they took 13.2% and 12.8%, and 6.6% and 5.9%.
Under callgrind gcc's inverse NTT ran 36% fewer instructions, and on the N2 it took 11% fewer
samples. Each ML-KEM-768 row moved by 0.05% or less. The same loop timed the old signature at
474.8 µs, where bench run 49680046247 read 493.4 µs, and OpenSSL at 503.3, where that run read
491.6. So the bench job's next run gives the ratio to OpenSSL in its own terms.

### chapulin inside SUPERCOP

SUPERCOP is the benchmark suite behind eBACS, at bench.cr.yp.to. [`bench/supercop.sh`](../bench/supercop.sh)
runs chapulin's ML-KEM-768 and ML-DSA-87 inside it, as one more implementation of each primitive
beside the others. `.github/workflows/supercop.yml` runs the script by hand on an x86-64 runner and
on the Neoverse N2 runner (decision 310). SUPERCOP compiles, checks and times each implementation
with its own programs, so its figures rest on no tool of this tree. SUPERCOP 20261018 holds no
ML-DSA-87, so the script adds that primitive, with mldsa-native beside chapulin. Its copy of
mlkem-native is older than mlkem-native 2.1, so the script also adds mlkem-native at the commit
that `tools/toolchain.env` pins, with its native backends and without them.

Its figures differ from those of the [table beside OpenSSL](performance-openssl.md#the-table) in
five ways:

- **Unit.** SUPERCOP counts cycles with libcpucycles, which picks a counter on each machine. The
  script prints the counter and the rate that libcpucycles reports above the rows. The x86-64 TSC
  counts at a fixed rate and not at the rate of the core. On the M1 and on the N2, libcpucycles
  read the arm64 virtual counter and reported 2.4 GHz, so a figure there is the time in nanoseconds
  times 2.4. `bench/primitives.sh` reads the CPU time of its thread in nanoseconds.
- **Statistic.** SUPERCOP times one call at a time. It takes the median of 32 calls for each KEM
  operation and of 16 calls for each signature operation, and it does that three times. The script
  prints the median of the three medians. `bench/primitives.sh` times samples of many calls, and
  takes the median of the samples and then the median of its runs. A signature takes one round or
  more, so the median of single signatures is below the mean that a sample of many signatures
  gives: on the M1 and on the N2, SUPERCOP's sign figure was about half of the table's.
- **Compiler.** SUPERCOP compiles each implementation under each compiler and flag set of its
  okcompilers list, with -march=native, and times the fastest. Each row names the compiler that
  SUPERCOP kept. `bench/primitives.sh` builds one host object at -O2 under one compiler.
- **Checksums.** Before it times an implementation, SUPERCOP's try program hashes its outputs over
  a fixed randombytes stream and compares the hash with the checksums of the primitive. An
  implementation whose hash differs gets no row. The checksums of mlkem768 come with SUPERCOP, so
  chapulin's row there shows that chapulin gives the outputs of the other implementations. The
  checksums of mldsa87 are the outputs that chapulin and mldsa-native agree on.
- **Input.** A signature row signs a 29-byte message, the length of SUPERCOP's sequence nearest to
  the 32 bytes of `bench/primitives.sh`. The sign figure includes the adapter's search for the
  public key, under a thousandth of a signature (decision 310).

The script prints one row for each implementation, with the checksum verdict, the median cycles of
each operation and the compiler that SUPERCOP kept. It names each implementation that got no row,
such as mlkem768's compact, which needs a Keccak library that SUPERCOP does not hold. It also prints
the load average before and after the run. The workflow prints that table on the run page and keeps SUPERCOP's data files as an
artifact. This page records no SUPERCOP figure: the table beside OpenSSL is the record, and a run of
the script is a check of it from outside. On macOS the script needs GNU coreutils, because
SUPERCOP's cpuid step reads the columns of GNU od.

With `TIMECOP` set, the script runs SUPERCOP's TIMECOP check in place of a timing run (decision
325). SUPERCOP then runs its try program under Valgrind's Memcheck. It marks each byte from
randombytes, each secret key and each signed message secret, and reports each branch and each
address that a secret decides. Valgrind runs no AVX-512 and no SVE, so that run compiles each
implementation for -march=x86-64-v3 or -march=armv8.2-a+crypto. Its cycles do not compare with
those of a timing run. Its table has a timecop column: how many compiler lines passed, failed or
ended in an error. The workflow runs the timing pass first and the TIMECOP pass second, and prints
both tables.

[`bench/mlkem-profile.sh`](../bench/mlkem-profile.sh) profiles ML-KEM-768 outside SUPERCOP,
through the same two adapters of chapulin and mlkem-native. For each compiler, it times key
generation, encapsulation and decapsulation. Under `PROFILE_PRIMITIVE=mldsa87` it times ML-DSA-87's
key generation, signature and verification through the adapters of chapulin and mldsa-native,
each signature and verification over 16 keys in turn. It counts their cycles and instructions with perf
stat, and it shows the functions that take the cycles with perf record. The encapsulations and
the decapsulations take 64 keys in turn, because under one key the branch predictor learns the
branches of chapulin's rejection sampler. The workflow's `profile` input runs it on the Neoverse
N2 runner, under the pinned gcc and clang, in place of the SUPERCOP jobs. The `base` input names
a second commit, whose rows follow each of the commit under test, so that one runner times both.
Each build of chapulin takes the flags of its tree's library object, as `make print-lib-cflags`
prints them, so a row times what `make lib` ships. mlkem-native and mldsa-native take the flags
that SUPERCOP kept for them, -O3 among them. The `flags` input set to `supercop` builds chapulin
with those flags too. At -O3 gcc spilled about three times as many values in a pass of a
four-state Keccak as at -O2 (decision 347), so a change is judged at the library's flags.
The `annotate` input sets `PROFILE_ANNOTATE` to the forward and inverse NTTs of both libraries,
or to the functions that the `functions` input names, and `PROFILE_STALLS` to 1. perf annotate then prints each instruction of those functions with its
share of the samples, in a signature or a decapsulation, into the job's log and its artifact. The
report gains a table of the core's stall events for each operation, each where the kernel counts
it.
One N2 can run several percent faster than another. This page records none of its figures
either.

### Where a record's time goes

[`bench/record.sh`](../bench/record.sh) (`make bench-record`) times the protection of one TLS
record and splits it into its stages, for [#184](https://github.com/c4milo/chapulin/issues/184)
(AES-GCM) and [#181](https://github.com/c4milo/chapulin/issues/181) (ChaCha20-Poly1305). It
compiles the library sources with the flags `make lib` uses and the defines of a
`SUITE=aesgcm` host object, once for each `ch_cfg.cpu` value it times, and every row hands that
value to the calls a session hands its own to (decision 89). The values are 0x3, the probe's bit
and the AES bit; 0x7, which adds the multiply bit and so the vector Poly1305 (decision 83); on an
x86-64 CPU with the instructions, 0x1f, which adds the kernels of decisions 90 and 110; and, on
one with AVX-512 IFMA, 0x11f, which adds `CH_CPU_AVX512_IFMA` and so the ChaCha20-Poly1305
kernels of decision 121; on an arm64 CPU with SVE2, 0x1007, which adds `CH_CPU_SVE2` to 0x7 and
so the SVE2 copy of the NEON ChaCha20 of decision 242, for the ChaCha20-Poly1305 rows alone; and,
on an x86-64 CPU with AVX-512F, AVX-512BW and AVX-512VL, 0x31f, which adds `CH_CPU_AVX512` and so
the 512-bit AES-GCM kernel of decision 130, for the AES-GCM rows alone.
Under that value the kernel runs each whole AEAD, and the stage rows still time the VAES loops,
which it does not call. It times these on the same buffers:

- `rec_seal`, which copies the caller's plaintext into the record and seals it in place, as
  `ch_write` calls it, and `rec_open`, which opens a record in place, as `ch_read` calls it;
- the AEAD calls `record.c` makes, with the same buffers;
- each stage of the AEAD: a library function where the stage has one, and an entry
  [`bench/record_stages.h`](../bench/record_stages.h) adds where the stage is static; for
  AES-GCM that includes counter mode and GHASH alone, which the seal and the open no longer run
  apart over whole passes, beside the loops that run them together;
- `rec_seal` and `rec_open` compiled with stubs in place of the AEAD, which is the record
  layer's own work.

One stage has no function of its own, so its row is a difference of two timed rows:
`chacha20_xor_cpu` less the keystream's passes gives the ChaCha20 exclusive-or. The passes' row is
`chacha20_vector.c`'s, nine blocks a pass on NEON and four on SSE2, the AVX2 kernel's, or under
0x11f the AVX-512 kernel's, with each pass's keystream stored to a buffer. AES-GCM's exclusive-or
has no row: `gcm_hw.c` runs it in the same pass as the AES rounds (below), so its time is inside
counter mode's and the loops'.

Each figure is the median of five runs, and each run's figure is the median of 15 batches of at
least 1 ms, with every row's batches interleaved. The CSVs hold every row at 1 KiB, 16 KiB and
64 KiB, each with its spread and its batches at the 10th and 90th percentile, and a check line
that compares each whole with the sum of its parts.

The machine is an Apple M1 Pro that ran other work: its one-minute load average was 3.14 before and
3.55 after the macOS column's run of 2026-11-20, and 6.3 and 7.1 before the VM's runs of 2026-10-04.
A Linux CSV's own load average line is the VM's, and its first line holds the host's. So these
figures are the filter's, in the terms of the method below. The three columns are three CSVs:

- macOS 26 with Apple clang 21:
  [`bench/results-record-darwin-arm64-clang.csv`](../bench/results-record-darwin-arm64-clang.csv);
- Linux 7.0 in an OrbStack VM on the same machine, which is where stompy runs, with clang 18:
  [`bench/results-record-linux-arm64-clang.csv`](../bench/results-record-linux-arm64-clang.csv);
- the same VM with gcc 13, the compiler CI runs:
  [`bench/results-record-linux-arm64-gcc.csv`](../bench/results-record-linux-arm64-gcc.csv).

Each row's build column names the `ch_cfg.cpu` value it ran under:

- `ch_cfg.cpu 0x3` is a host session whose caller set `CH_CPU_CONSTANT_TIME_AES`: the AES-GCM
  rows, and ChaCha20-Poly1305 with Poly1305 on the 16x16 decomposition;
- `ch_cfg.cpu 0x7` adds `CH_CPU_CONSTANT_TIME_MULTIPLY`, and its ChaCha20-Poly1305 rows run the
  vector Poly1305. The bit changes no AES-GCM path, so the 0x3 AES-GCM rows are that session's too.
- `ch_cfg.cpu 0x83`, on an arm64 CPU with FEAT_SHA3, adds `CH_CPU_CONSTANT_TIME_SHA3`, and its
  AES-GCM rows run the passes with EOR3 (decision 158). The tables read the 0x3 rows.

Since decision 158 an arm64 host object runs each AES-GCM seal and open whole in `gcm_arm64.c`,
and calls none of `gcm_hw.c`'s loops. So the macOS column has no figure for the two rows of those
loops. Its rows of counter mode alone and GHASH alone still time `gcm_hw.c`'s and
`ghash_hw.c`'s loops, which the AEAD does not call there. The VM's columns are runs of 2026-10-04,
before decision 158.

A host session never runs `chacha20.c`'s portable loop, so no row here times it;
[`bench/aead.sh`](../bench/aead.sh) times it in a device object's sources. The tables this section
held before decision 89, when build variables chose the paths, had rows for that loop, and the text
below names their figures where it compares against them, with the commit that measured them.

stompy's chapulin compiles with Zig's clang, so the clang columns are the nearest to it. A share
in parentheses is the stage's part of `rec_seal`. The last rows of each table are two other
libraries on the same machine: `openssl speed -aead`, the median of five one-second runs, and
Zig 0.16.0's `std.crypto`, timed as the other rows are, which the VM does not have.

What one operation of `openssl speed -aead` holds depends on the OpenSSL release, and the macOS
column's is 3.6.5 where the VM's is 3.0.13. So each table has a row for each operation, and a column
fills the rows its release times ([`bench/record.sh`](../bench/record.sh) states where each reading
comes from):

- OpenSSL 3.0 sets the IV, hashes 13 bytes of associated data, encrypts the record and computes
  the tag, under a key set before the loop. chapulin's row for that operation is the AEAD's seal
  or open.
- OpenSSL 3.6 does the same for AES-GCM and sets the key as well, for every operation. chapulin's
  row for that operation is the AEAD under a key expanded for the record. A device object's
  `seal_aes_gcm` and `open_aes_gcm` in `record.c` run that: its `rec_dir` keeps the key's bytes
  and no expanded key. A host object's records load the schedule and the GHASH powers that
  `rec_dir` stores beside the key (decisions 160 and 234), so they pay neither, and the row
  keeps the expansion to time the operation OpenSSL times.
- For ChaCha20-Poly1305, OpenSSL 3.6 runs one update over the record's bytes, with no nonce,
  associated data or tag. chapulin's row for that operation is the seal or the open less its
  tag's fixed work.

| AES-128-GCM, one 16 KiB record, µs | macOS, Apple clang 21 | Linux VM, clang 18 | Linux VM, gcc 13 |
| --- | --- | --- | --- |
| `rec_seal` | 2.4 | 3.1 | 3.2 |
| `rec_seal` without its AEAD | 0.3 (11%) | 0.6 (19%) | 0.7 (21%) |
| the AEAD under a key expanded for the record, as `seal_aes_gcm` runs it | 2.2 | 2.8 | 2.8 |
| the AEAD's seal, `gcm_traffic_seal` | 2.1 (91%) | 2.6 (83%) | 2.5 (79%) |
| counter mode and GHASH in one loop, the seal's whole passes | — | 2.5 (80%) | 2.5 (77%) |
| counter mode alone, in place | 1.6 | 1.7 | 1.7 |
| GHASH alone, over the ciphertext | 1.0 | 1.1 | 1.4 |
| `rec_open` | 2.1 | 2.8 | 2.8 |
| the AEAD under a key expanded for the record, as `open_aes_gcm` runs it | 2.2 | 2.8 | 2.8 |
| the AEAD's open, `gcm_traffic_open` | 2.1 | 2.6 | 2.5 |
| GHASH and counter mode in one loop, the open's whole passes | — | 2.5 | 2.4 |
| OpenSSL, the key set and one record sealed | 2.1 | — | — |
| OpenSSL, the key set and one record opened | 2.1 | — | — |
| OpenSSL, one record sealed under a key set before | — | 2.8 | 2.8 |
| OpenSSL, one record opened under a key set before | — | 2.9 | 2.9 |
| Zig `std.crypto`, one record sealed | 4.3 | — | — |

| AES-256-GCM, one 16 KiB record, µs | macOS, Apple clang 21 | Linux VM, clang 18 | Linux VM, gcc 13 |
| --- | --- | --- | --- |
| `rec_seal` | 2.7 | 3.6 | 3.7 |
| the AEAD under a key expanded for the record, as `seal_aes_gcm` runs it | 2.5 | 3.2 | 3.3 |
| the AEAD's seal, `gcm_traffic_seal` | 2.5 (92%) | 3.0 (82%) | 3.0 (80%) |
| counter mode and GHASH in one loop, the seal's whole passes | — | 2.9 (80%) | 3.0 (80%) |
| `rec_open` | 2.5 | 3.3 | 3.3 |
| the AEAD under a key expanded for the record, as `open_aes_gcm` runs it | 2.5 | 3.3 | 3.3 |
| the AEAD's open, `gcm_traffic_open` | 2.5 | 3.0 | 3.0 |
| OpenSSL, the key set and one record sealed | 2.5 | — | — |
| OpenSSL, the key set and one record opened | 2.5 | — | — |
| OpenSSL, one record sealed under a key set before | — | 3.1 | 3.1 |
| OpenSSL, one record opened under a key set before | — | 3.2 | 3.1 |
| Zig `std.crypto`, one record sealed | 5.3 | — | — |

| ChaCha20-Poly1305, one 16 KiB record, µs | macOS, Apple clang 21 | Linux VM, clang 18 | Linux VM, gcc 13 |
| --- | --- | --- | --- |
| `rec_seal`, `ch_cfg.cpu 0x3` | 39.5 | 37.1 | 54.9 |
| `rec_seal` without its AEAD | 0.2 (1%) | 0.4 (1%) | 0.4 (1%) |
| ChaCha20 in place | 6.9 (17%) | 8.1 (22%) | 9.0 (16%) |
| Poly1305 over the ciphertext, on the 16x16 decomposition | 32.0 (81%) | 28.1 (76%) | 45.6 (83%) |
| `rec_open`, `ch_cfg.cpu 0x3` | 39.3 | 36.7 | 54.6 |
| `rec_seal`, `ch_cfg.cpu 0x7` | 9.4 | 11.6 | 12.3 |
| the AEAD's seal, `aead_seal_cpu`, `ch_cfg.cpu 0x7` | 9.1 (97%) | 11.3 (97%) | 11.8 (97%) |
| the seal less its tag's fixed work, `ch_cfg.cpu 0x7` | 9.0 | 11.1 | 11.7 |
| ChaCha20 in place, `ch_cfg.cpu 0x7` | 6.9 (74%) | 8.2 (70%) | 8.9 (73%) |
| Poly1305 over the ciphertext, the vector path | 2.0 (22%) | 2.9 (25%) | 2.8 (22%) |
| `rec_open`, `ch_cfg.cpu 0x7` | 9.1 | 11.2 | 11.9 |
| the AEAD's open, `aead_open_cpu`, `ch_cfg.cpu 0x7` | 9.1 | 11.2 | 11.9 |
| the open less its tag's fixed work, `ch_cfg.cpu 0x7` | 8.9 | 11.0 | 11.7 |
| OpenSSL, one record sealed | — | 10.0 | 10.0 |
| OpenSSL, one record opened | — | 10.0 | 10.0 |
| OpenSSL, ChaCha20 and Poly1305 over the record's bytes, sealing | 9.2 | — | — |
| OpenSSL, ChaCha20 and Poly1305 over the record's bytes, opening | 9.2 | — | — |
| Zig `std.crypto`, one record sealed | 36.9 | — | — |

| Work a record pays whatever its size, and a 1 KiB record, ns | macOS, Apple clang 21 | Linux VM, clang 18 | Linux VM, gcc 13 |
| --- | --- | --- | --- |
| AES-128 key expansion, `aes_traffic_key_init` | 10 | 205 | 283 |
| AES-256 key expansion | 11 | 273 | 330 |
| the wipe of the expanded key | 14 | 4 | 5 |
| the GCM tag's fixed work | 42 | 56 | 55 |
| the Poly1305 tag's fixed work, on the 16x16 decomposition | 203 | 176 | 252 |
| the Poly1305 tag's fixed work, `ch_cfg.cpu 0x7` | 169 | 146 | 148 |
| AES-128-GCM `rec_seal`, 1 KiB | 217 | 491 | 584 |
| `rec_seal` without its AEAD, 1 KiB | 32 (15%) | 224 (46%) | 314 (54%) |

The stages add up: every whole is within 15% of the sum of its parts. Every gap of 5% or more is
at 16 bytes or 1 KiB. On the M1 the parts of a tag differ from the tag by as much as 14%: GCM's
sum to more or less than its tag, and Poly1305's to less. The parts of a 16-byte ChaCha20-Poly1305 AEAD sum to as
much as 8% less. On the Linux
VM the parts of an AES-GCM AEAD sum to as much as 8% less than the AEAD, and the parts of the GCM
tag to as much as 8% more than the tag.

What the tables show, stage by stage, and how each stage reached its time, is in
[`bench/notes-record.md`](../bench/notes-record.md). In short:

- An AES-GCM record's time is its AEAD's. The seal and the open each run counter mode and GHASH
  in one loop over the record (`gcm_seal_passes_hw`, `gcm_open_passes_hw`), and the record layer
  adds one `memmove` of the caller's plaintext.
- A ChaCha20-Poly1305 record's time is its keystream's and its Poly1305's. Without the multiply
  bit Poly1305 runs on the 16x16 decomposition and is the largest stage. With the bit the vector
  Poly1305 runs, and ChaCha20 is the larger stage.

No x86-64 machine that runs nothing else has timed the vector paths' SSE2 arms or the AES-NI arm of
`gcm_hw.c`. bench.yml's `record-x86_64` job times them on a shared GitHub runner, once with gcc and
once with clang, and on a runner whose CPU has AVX2, VAES and VPCLMULQDQ it adds the
`ch_cfg.cpu 0x1f` rows for the x86-64 kernels of decision 90, which records the figures they had
when their rows were marked `AVX2+VAES`. On a runner whose CPU has AVX-512 IFMA it also adds the
`0x11f` ChaCha20-Poly1305 rows for the kernels of decision 121, and on one with AVX-512F,
AVX-512BW and AVX-512VL the `0x31f` AES-GCM rows for the kernel of decision 130. The table beside
OpenSSL above takes its x86-64 AEAD rows from that job's CSVs, such as
`bench/results-record-linux-x86_64-gcc.csv`. A column in this section's tables needs
`make bench-record` on an x86-64 host that runs nothing else, once with gcc and once with clang,
and `tools/bench_record.py` then takes the two files as columns. An emulated x86-64, such as an
OrbStack amd64 container, runs translated code, so its times say nothing about those arms.

### Reads and writes in place

A `TRANSPORT=tcp-nonblocking` session reads each record where the caller holds it, with
`ch_read_in_place`. It seals each write where the caller wrote it, with `ch_seal_in_place`
(decisions 247 and 248). The `TRANSPORT=tcp-blocking` calls copy. `ch_read` copies each record
from `cfg.recv` into `cfg.buf`, and then its plaintext out. `ch_write` copies each record into
`ch_tls.tx`, and then out through `cfg.send`.

`bench/inplace.sh`, which `make bench-inplace` runs, times both pairs of calls from one tree. Its
two programs link objects that differ in `TRANSPORT` alone, and it writes
`bench/results-inplace-<os>-<arch>-<compiler>.csv`. `tools/inplace_chart.py` draws each CSV, and
`make lint-bench-numbers` fails when a chart is not what its CSV draws (INV-76).

![Bars of the copying calls' times and of the in-place read's and write's times on a virtual Intel Xeon, under gcc 14](img/inplace-linux-x86_64-gcc.svg)

A row draws two times on one scale. The pale bar is the copying call's time, and it ends at the
dashed line, at 100%. The solid bar is the in-place call's time. So a solid bar that ends before
the line is a row where the in-place call is faster. Beside its bars a row gives each call's median
time in ns, and the in-place call's speed in multiples of the copying call's. The bench connects
each session by hand, so the chart times no handshake. A read row is the time per record and a
write row the time per call, and a write of 64 KiB is four records.

On the virtual Intel Xeon of this chart, one row's figure moved by up to 2.1 times from one run of
a program to another, in streaks of consecutive runs. So the bench runs the two programs back to
back 256 times, once at each 16-byte stack position of a page. A row's speed is the median of the
256 ratios. The solid bar is 1 over that speed long, and its whisker spans the ratios' 25th to
75th percentile.

A sample times 64 records or 16 calls, and more for a small row, so that it times 256 KiB of
plaintext or more: 2,622 records or calls at 100 bytes. Before 4f2a0bc every sample timed 64
records or 16 calls, which is 1.8 µs for a write of 100 bytes. The first calls of a sample run
slower when other rows ran since the row's last sample, and in about half of the processes they
cost 0.7 µs more. The in-place AES-256-GCM write of 100 bytes then read 1.4 times the AES-128-GCM
one in 14 of 30 processes and about 1.1 times in the others, and its pairs' quartiles were 0.83 to
1.13. With 64 calls a sample or more the two groups were one. That row's quartiles are now 1.00
to 1.06, and no row's quartiles are more than 0.07 apart.

In place, AES-128-GCM reads run 1.07 to 1.35 times as fast as `ch_read`, and writes 1.02 to 1.30
times as fast as `ch_write`. AES-256-GCM reads run 1.07 to 1.31 times as fast, and writes 1.03 to
1.23 times. ChaCha20-Poly1305 reads and writes run 1.01 to 1.09 times as fast. At 16 KiB the
in-place read saves about the same time with each AEAD, 424 to 449 ns a record, and the in-place
write 348 to 354 ns a call. The ChaCha20-Poly1305 AEAD takes longer, so that time is a smaller
share of its record. At 100 bytes a call copies little, and the in-place calls run 1.01 to 1.07
times as fast.

### arm64 AES-GCM beside OpenSSL

Decision 158 set the goal on 2026-10-25: on arm64, AES-GCM takes no more time than OpenSSL, for both
key sizes, seal and open. The arm64 columns of the [table beside
OpenSSL](performance-openssl.md#the-table) show where it stands.
[`bench/notes-record.md`](../bench/notes-record.md), "arm64 AES-GCM beside OpenSSL", holds the runs
of decisions 158 and 161 on a Neoverse N2 and on the M1 Pro, and what each change of the passes
moved.

### Where a server handshake's instructions go

[#188](https://github.com/c4milo/chapulin/issues/188) measured colibri's server at 55.4 M user
instructions per TLS connection on a Neoverse-N2, where h2o and nginx over OpenSSL 3.0.13 took 2.1
and 2.4 M. This section counts the server's side of that connection, splits it into stages and
sets OpenSSL beside it. The connection is the one h2load makes in colibri's bench: TLS 1.3 with
TLS_AES_256_GCM_SHA384 over X25519, a P-256 ECDSA leaf and the P-256 root that signed it, ALPN h2
and no ticket key. After the handshake the client sends one 100-byte request record, the server
answers with one 256-byte record, and each side sends close_notify.

The section holds the count of 2026-10-30, which [`bench/handshake-n2.sh`](../bench/handshake-n2.sh)
made over the tree of c6ceecc3. `make lint-bench-numbers` holds its three tables to
`bench/results-handshake-n2.csv` (`tools/bench_handshake.py`). The script counted earlier trees too,
and [`bench/notes-handshake.md`](../bench/notes-handshake.md) gives those counts: "What changed
since 2026-10-25" the count of f96c5192 on 2026-10-25, "What changed since 2026-10-21" the count of
d0731465, and "What decision 148 changed" and "What decision 152 changed" the counts before those
entries. The note also keeps the count of 2026-10-01, at c798fb8, which no script made, as the
record of that date.

#### The count of 2026-10-30

The script counts this way:

- The machine is GitHub's `ubuntu-24.04-arm` runner, a Neoverse-N2 (CPU part 0xd49 in
  `/proc/cpuinfo`) with 4 cores, under Linux 7.0. A workflow on a scratch branch built the chapulin
  servers on an x86-64 runner with the pinned Zig, and ran the script on the arm64 runner.
- The object is the TCP object colibri builds: `RAND=session TRANSPORT=tcp-nonblocking
  ROLE=both TRUST=webpki EXPORTER=on SUITE=aesgcm TX_RECORD=16384 KEYLOG=off`, from colibri's
  `build/modules.zig`. `build.zig` builds it with Zig 0.16.0 for aarch64-linux-gnu, once for
  `-Dcpu=neoverse_n2` and once for the base armv8-a. colibri pins chapulin at bbfd316a, 20
  commits before c6ceecc3.
- `bench/handshake_server.c` calls the object as colibri's server does. It reads the chain and
  the key from PEM files, offers ALPN h2 and http/1.1, and holds a cookie key and no ticket key.
  Each session states one `ch_cfg.cpu` value. `0xe7` is what a caller on a Neoverse-N2 states:
  the AES, multiply, SHA-256, SHA-512 and SHA-3 bits. `0x07` holds the AES and multiply bits
  alone, the value colibri stated until its `cpu_of` (`src/tls/config.zig`) took the three SHA
  bits as well. `0x03` is the AES bit alone.
- `bench/handshake_openssl_server.c` serves the same connection over OpenSSL 3.6.4, the release
  `tools/toolchain.env` pins, linked statically, and over the runner's OpenSSL 3.0.13 (the libssl3
  package), shared and static. It holds the same chain and key, and no session tickets and no
  session cache. `bench/handshake_client.c`, over OpenSSL 3.0.13, offers what h2load 1.59.0 offers:
  the one suite, the groups X25519, P-256, P-384 and P-521 with an X25519 share, and ALPN h2.
- Each figure counts the server's user-mode instructions in the second connection of a run. The
  server reads the perf_events counter of its own process when the connection starts, when the
  handshake is complete and when the socket is closed. Each such figure is the median of five
  runs, and the five runs of a figure spread by 0.02% at most. `perf stat -e instructions:u` over
  the whole process, a run of two connections less a run of one, gives the third column.
- QEMU 8.2.2 in user mode, with `-cpu neoverse-n2`, runs each server one instruction per
  translation block. `bench/handshake_stages.py` rebuilds the call stack from that trace and the
  binary's `bl` and `blr` addresses, and charges each instruction to the outermost root function
  it runs under. A tail call gives its frame to the function it calls. Each handshake of the
  trace is within 0.09% of the perf_events count of the same server.
- The nonce row holds chapulin's RFC 6979 generator: its SHA-256 calls, and the functions of
  `p256_sign.c` whose names start with `generator_`. On 2026-10-21 the generator's own functions
  fell in the row of the rest.
- The row of hashes holds three uses of SHA-2 in chapulin: the transcript hashes, the SHA-256 of the
  CertificateVerify signed content, and the ClientHello digest. That digest is
  `client_hello.frozen`, the SHA-256 that `srv_parse_client_hello` computes over the fields of each
  ClientHello a HelloRetryRequest must not change. For OpenSSL the row holds its `EVP_Digest`
  calls.
- Valgrind 3.22's callgrind decodes neither SVE nor the SHA-512 instructions. So it cannot run the
  Neoverse-N2 build, whose code holds SVE instructions, or a session that states
  `CH_CPU_CONSTANT_TIME_SHA512`. It runs the base build under `0x07` and `0x03`, OpenSSL 3.6.4
  and the shared OpenSSL 3.0.13. It gives the inclusive cost of the functions under X25519, the
  signature and the two parts of the connection.

| server side of the second connection on the Neoverse-N2, M instructions | handshake, perf_events | request, response and close_notify, perf_events | whole connection, perf stat | handshake, callgrind | handshake against OpenSSL 3.6.4 |
| --- | --- | --- | --- | --- | --- |
| chapulin, Neoverse-N2 build, `0xe7` | 0.795 | 0.009 | 0.804 | — | 0.59 |
| chapulin, Neoverse-N2 build, `0x07` | 1.219 | 0.009 | 1.228 | — | 0.91 |
| chapulin, Neoverse-N2 build, `0x03` | 43.628 | 0.009 | 43.637 | — | 32.43 |
| chapulin, base armv8-a build, `0xe7` | 0.966 | 0.009 | 0.976 | — | 0.72 |
| chapulin, base armv8-a build, `0x07` | 1.398 | 0.010 | 1.408 | 1.408 | 1.04 |
| chapulin, base armv8-a build, `0x03` | 37.809 | 0.010 | 37.819 | 37.819 | 28.11 |
| OpenSSL 3.6.4, static | 1.345 | 0.038 | 1.385 | 1.606 | 1.00 |
| OpenSSL 3.0.13, shared | 1.877 | 0.047 | 1.926 | 2.142 | 1.40 |
| OpenSSL 3.0.13, static | 1.873 | 0.046 | 1.921 | — | 1.39 |

| server side of the second connection, M instructions (QEMU's trace) | Neoverse-N2 build, `0xe7` | Neoverse-N2 build, `0x07` | Neoverse-N2 build, `0x03` | base armv8-a build, `0xe7` | OpenSSL 3.6.4, static | OpenSSL 3.0.13, static |
| --- | --- | --- | --- | --- | --- | --- |
| X25519 key generation | 0.119 | 0.119 | 13.404 | 0.133 | 0.227 | 0.423 |
| X25519 shared secret | 0.320 | 0.320 | 13.404 | 0.448 | 0.380 | 0.469 |
| CertificateVerify: the P-256 ECDSA signature | 0.170 | 0.342 | 16.381 | 0.177 | 0.197 | 0.249 |
| of which k·G | 0.103 | 0.103 | 14.447 | 0.104 | 0.069 | 0.070 |
| of which the nonce | 0.023 | 0.194 | 0.194 | 0.028 | 0.011 | 0.021 |
| of which the rest | 0.044 | 0.044 | 1.740 | 0.046 | 0.117 | 0.159 |
| HKDF and HMAC of the key schedule | 0.094 | 0.284 | 0.284 | 0.093 | 0.309 | 0.459 |
| hashes of the transcript, the signed content and the ClientHello | 0.015 | 0.077 | 0.077 | 0.015 | 0.018 | 0.016 |
| certificate, other messages and their records | 0.077 | 0.077 | 0.077 | 0.101 | 0.215 | 0.257 |
| the handshake | 0.795 | 1.219 | 43.628 | 0.966 | 1.347 | 1.874 |
| one request's records and the two close_notify | 0.009 | 0.009 | 0.009 | 0.010 | 0.038 | 0.046 |
| of the handshake, the image's own memset | 0.043 | 0.041 | 0.041 | 0.071 | 0.000 | 0.000 |
| of the handshake, the C library | 0.000 | 0.000 | 0.000 | 0.000 | 0.162 | 0.233 |

| base armv8-a build, M instructions | `0x07`, callgrind | `0x07`, QEMU's trace | `0x03`, callgrind | `0x03`, QEMU's trace |
| --- | --- | --- | --- | --- |
| X25519 key generation | — | 0.133 | — | 10.581 |
| X25519 shared secret | 0.448 | 0.448 | 10.581 | 10.581 |
| CertificateVerify: the P-256 ECDSA signature | 0.353 | 0.353 | 16.183 | 16.183 |
| of which k·G | 0.104 | 0.104 | 14.261 | 14.261 |
| the handshake | 1.408 | 1.398 | 37.819 | 37.809 |
| one request's records and the two close_notify | 0.010 | 0.010 | 0.010 | 0.010 |
| of the handshake, the image's own memset | 0.069 | 0.069 | 0.069 | 0.069 |

What the count of 2026-10-30 shows:

- chapulin runs fewer instructions than OpenSSL 3.6.4 on this connection when the session states
  every bit the Neoverse-N2 has. Under `0xe7` the Neoverse-N2 build's handshake takes 795,008
  instructions, 0.59 of OpenSSL 3.6.4's 1,345,252 and 0.42 of OpenSSL 3.0.13's 1,876,936. The
  whole connection takes 0.804 M against 1.385 M and 1.926 M.
- Under `0x07` chapulin runs 0.91 of OpenSSL 3.6.4's handshake and 0.65 of OpenSSL 3.0.13's. The
  three SHA bits remove 424,060 instructions. The key schedule, the transcript hashes, the
  signed content's digest, the ClientHello digest and the nonce's SHA-256 calls then run on the
  SHA instructions. Only the caller can state those bits, and colibri's `cpu_of` now states them
  on arm64.
- Under `0xe7` every stage costs fewer instructions than OpenSSL 3.6.4's. The X25519 shared
  secret costs 0.320 M against 0.380 M, and key generation 0.119 M against 0.227 M. The
  signature costs 0.170 M against 0.197 M, and the messages 0.077 M against 0.215 M.
- 42,713 of the 795,024 instructions of the trace, 5%, run in the image's own `memset`. Zig
  0.16 links `memset` from its compiler_rt into each image it links, and that `memset` writes one
  byte at a time. `ct_wipe` calls it no longer (decision 144), so these are the calls that clear
  a structure before its first use. The OpenSSL servers, which gcc links, call the C library's
  `memset`, and their row of the C library holds it.
- The Neoverse-N2 build costs fewer instructions than the base build on the paths of a host
  session: 0.795 M against 0.966 M under `0xe7`. Under `0x03` it costs more, 43.63 M against
  37.81 M, because `x25519.c`'s `mul` holds SVE instructions, as on 2026-10-01.
- callgrind agrees with the trace on the base build. Under `0x07` k·G is the same to the
  instruction, the shared secret differs by 139 instructions and the signature by 36.
  callgrind's handshake under `0x07` is 0.7% larger than the trace's. Under valgrind OpenSSL
  finds no SHA-512 instructions and runs SHA-384 in scalar code, so callgrind counts its
  handshakes 19% and 14% above perf_events.
- callgrind has no row for X25519 key generation. `srv_kex_begin` now enters it with a tail
  jump, and callgrind charges the instructions after such a jump to the function that jumped.

How the count reached these figures, entry by entry, and the first count, of 2026-10-01, with
the order of the work it set, are in [`bench/notes-handshake.md`](../bench/notes-handshake.md).

## The method behind these numbers

Every performance change follows pepegrillo's
[docs/performance.md](https://github.com/c4milo/pepegrillo/blob/main/docs/performance.md): measure
the gap, attribute the cost, choose the lever, build for the hardware, prove it, land it. This
document is chapulin's appendix to it, and two things set this tree apart from the others that share
the method: what binds is SRAM and flash before instructions, and constant time is a correctness
property, never a cost to trade (`ct.[ch]`).

- The judge is the device builds, through the scripts in [`bench/`](../bench/) that write the
  figures above; a laptop's speed is a filter that orders candidates and lands in no document. A
  figure here is measured, never estimated, and a change to the code re-measures it in the same
  commit (`make lint-bench-numbers`).
- `make check` builds every program those scripts build and runs none of them
  (`test/script-builds.sh`), so a source list that misses a source the code calls fails check
  rather than the next measurement. The instruction-count scripts take their sources and defines from the
  Makefile's `INSN_SRCS` and `INSN_DEF`, and the host builds take `AES_HW_SRCS` (decision 88).
- The record split above prints a filter's figures, as an exception to the rule above: a
  `SUITE=aesgcm` host object runs on hosts alone, so no device build can judge it, and
  [#184](https://github.com/c4milo/chapulin/issues/184) and
  [#181](https://github.com/c4milo/chapulin/issues/181) asked for the order the split gives. It
  orders candidates. A change it points to still needs a judge's runs on a host that runs nothing
  else, and this document names no such host yet.
- The [table beside OpenSSL](performance-openssl.md#the-table) prints a filter's figures too, for
  the same reason: every row of it runs in a host object. It states each machine's load beside its
  figures and takes both sides of a ratio in one run, on CPU time for every row above the AEADs, and
  its CSV holds each chapulin row's instruction count where macOS gives one. It ranks the work by
  ratio. A change that claims a row records the row again with both scripts, and reports the
  instructions of the rows it moved.
- The units of work are a handshake, a record, a byte of SRAM and a byte of flash.
- A change stays when it lowers SRAM, flash or instructions past the noise on the device builds and
  raises none of them past it; a change that trades constant time for any of the three is refused,
  whatever it saves.
- The pitfalls it has paid for, each as symptom, cause and rule, are in
  [docs/performance-pitfalls.md](performance-pitfalls.md).


### Patterns of a fast primitive

pepegrillo's [performance_hardware.md](https://github.com/c4milo/pepegrillo/blob/main/docs/performance/performance_hardware.md)
gives the patterns of any fast loop. A new primitive or kernel here follows them, and the ten
patterns below, before its first measurement.

1. Count every operation of a formula: its additions, subtractions and halvings as well as its
   products and squares. 8·Y^4 takes three additions from Y^4, or
   one halving by a mask from (2Y)^4. On the EPYC 7763 an addition of four words takes 14.1 cycles
   under gcc and 7.6 under clang. P-256's doubling in `p256_wide_point.c` ran 14 additions and
   subtractions. It now computes the same point scaled by 1/2, in 7 and one halving (decision 196).
2. Reduce inside the products. Start each round of a Montgomery reduction as soon as its word of
   the product is ready, so the reduction and the next products overlap. Carry only where the
   proved bound requires it, and give each carry that a change removes a CBMC bound and a Lean
   theorem.
3. Read a value from a volatile object once for each step, for all of its uses in that step, not
   once for each use. Mark a small function of inline assembly `always_inline`, and read gcc's
   output for a call to it. `x25519_adx.c` reads the ladder bit from a volatile object in each of
   its two swaps of a step. Both were measured and did not win on the EPYC 7763: gcc's calls run
   beside the products (decision 197).

4. Order a formula's products in pairs that read nothing of each other, and put the products of
   the value the formula before wrote last after the products of older values. A product reads
   its operands from memory and writes its result there, and on an EPYC 7763 about two products
   fit in the core's window. A form of `p256_wide_fe_reduce_once` with 21% fewer instructions in
   gcc's doubling made the doubling slower, 334 cycles where it took 330, and the order of its
   products took it to 314 (decision 224).
5. Time a kernel of several states on each core that runs it, a state at a time, against one
   state in general registers. A core with two 128-bit vector pipes can lose: on the Arm
   Neoverse N2 one Keccak permutation took 339 ns a state on plain two-way NEON and 254 ns on one
   state. The same kernel took 139 ns a state on the M1 Pro, against 246 ns. So the two-way Keccak
   runs on the SHA-3 instructions alone, where it took 228 ns a state on the N2 (decision 309).
6. Count the vector registers each pass of a kernel holds, beside its constants, and read each
   compiler's assembly for a register that it writes to the stack. A wipe written in C names no
   such slot. A pass of ML-DSA-87's AVX2 inverse transform with eight registers of secret
   coefficients made clang 23 write one to the stack. Each pass now holds four (decision 314).
7. Keep a transform's layers in registers. A pass of one layer loads and stores every
   coefficient, so eight layers cost eight loads and eight stores of each. ML-DSA-87's NEON NTT
   now runs two passes of four layers, with 16 vectors in registers, and transposes each block
   of 16 coefficients for the last four layers. It multiplies by each twiddle factor times q^-1,
   computed once a pass, so each product takes three multiplies and keeps the loop's value.
   With y squeezed once a round, a signature on the N2 took 444 µs, where it took 487 µs
   (decision 313).
8. Profile by function name after the transforms are fast, and move the loops that remain. On a
   Xeon Platinum 8573C the scalar loops of an ML-DSA-87 signature, the reductions, the low-bits
   check, the hints, w1Encode and y's unpack, took a third of it once its NTTs ran on AVX2.
   On the lanes a signature on a Xeon 6975P-C took 215 µs under clang, where it took 267 µs
   (decision 317).
9. Read each compiler's stores of a value that leaves as bytes. A store that names each byte at
   its address in a loop is one 64-bit store only where the compiler joins the bytes. gcc 15
   joined them in `sha3.c`'s squeeze and gcc 16 did not, so a lane took eight byte stores. Name
   the bytes in a local array and copy the array, which every host compiler measured writes as
   one store. Count a device object before you take the array there: on rv32 it made an ML-KEM
   key generation 3% longer, so a device object keeps the eight stores (decision 326).
10. Name the count of each loop over an array of vector registers in `#pragma GCC unroll`. gcc
    keeps the array that a rolled loop indexes in memory, and clang unrolled most such loops
    without the pragma. gcc 16.2 kept the 25 lanes of the AVX-512 Keccak (decision 332) and the 16
    vectors of the NEON NTT (decision 338) on its stack until each loop named its count.

This tree refuses these patterns, whatever they save:

- A load at an address that a secret selects (`ct.[ch]`).
- A table larger than the first-level cache of the smallest core that runs it. On the M1 Pro, a
  scan of a 148 KiB table took a time that followed the secret scalar, and a scan of 86 KiB did not
  (decision 109).
- State that a call keeps for the next call where the API holds none, such as an RSA key's R^2 mod
  n.
- A branch on a secret byte, such as a sampler that squeezes more bytes only when it needs them.
