# Using chapulin

The public calls, the configuration each trust mode takes, and what the server role and the QUIC mode provide.

```c
static uint8_t rxbuf[2048];
// PSK mode (provisioned shared key)…
ch_cfg cfg = {
    .psk = psk, .psk_len = 32, // at least CH_PSK_LEN_MIN, 16 bytes, from a strong random source
    .psk_id = (const uint8_t *)"device-42", .psk_id_len = 9, // 1 to CH_TICKET_ID_MAX
    .buf = rxbuf, .buf_len = sizeof rxbuf,
    .send = my_send, .recv = my_recv, .io = &sock,
    .on_ticket = store_ticket, // optional resumption
};
// …or pinned-key mode: no shared secret, just the server's public key.
// Default build: the RSA modulus (openssl rsa -noout -modulus).
// TRUST=raw-ecdsa build: 64 P-256 bytes (X||Y).
// ch_cfg cfg = { .server_pubkey = modulus, .server_pubkey_len = 384,
//                .buf = rxbuf, ... };
static ch_tls tls;
if (ch_connect(&tls, &cfg) != CH_OK) { /* reconnect later */ }
ch_write(&tls, data, n);
int got = ch_read(&tls, out, sizeof out); // 0: the peer sent close_notify
ch_close(&tls); // sends this side's close_notify and wipes the keys
```

Compile this code under the object's own defines. `make lib` writes
`bin/chapulin.h` beside `bin/chapulin.o`, and that header defines them
and includes the object's public headers. Include it before any other
chapulin header, or compile with `-include bin/chapulin.h`. Then call
`ch_build_matches(&ch_build)` once at startup, and stop when it returns
0 ([`docs/building.md`](building.md)).

Start each `ch_cfg` from zero, as `ch_cfg cfg = {0};` does. An init
call reads every field, and a field left 0 or NULL is unset. Keep each
pointer in the configuration valid for the life of the session: the
session copies the pointer, not the bytes. Set a send timeout and a
receive timeout on the socket, because each call waits as long as your
callbacks do, and chapulin has no clock to stop them.

A `TRUST=webpki` build takes no pin, and a PSK only as a ticket it
bound itself. It takes the roots it trusts, the server's hostname and
a clock, a function that answers Unix time in seconds:

```c
// Each anchor is the DER subject Name and the DER SubjectPublicKeyInfo
// cut from a root certificate you embed: one anchor or more.
// ch_anchors_from_pem fills such an array from a CA bundle file.
static const ch_trust_anchor roots[] = {
    {amazon_root_ca_1_name, sizeof amazon_root_ca_1_name,
     amazon_root_ca_1_spki, sizeof amazon_root_ca_1_spki},
};
static uint8_t rxbuf[CH_MIN_RXBUF]; // 12,338 bytes in this mode
static uint64_t wall_clock(void *clock_io) {
    (void)clock_io;
    return (uint64_t)time(NULL);
}
ch_cfg cfg = {
    .anchors = roots, .anchor_count = 1,
    .hostname = (const uint8_t *)"s3.amazonaws.com", .hostname_len = 16,
    .now_seconds = wall_clock, // each init call calls it once
    .buf = rxbuf, .buf_len = sizeof rxbuf,
    .send = my_send, .recv = my_recv, .io = &sock,
#ifdef CH_CPU_RUNTIME
    .cpu = CH_CPU_PROBED, // a host object: what you found about the CPU
#endif
};
```

Each init call calls `now_seconds` once, with `clock_io`, and checks
every certificate at that answer. So one configuration that you fill at
startup serves every connection.

The hostname is an ASCII hostname of at most 253 bytes; convert a
U-label to its A-label first. `ch_connect` returns `CH_EINVAL` before it
sends a byte when the anchor count is 0, when an anchor
has an empty name or key, when the hostname has any other shape, when
`now_seconds` is NULL or answers 0, when the buffer is under the
12,338-byte floor, when the config also sets a pin or an epoch
callback, and when it sets a PSK
that is not a ticket bound to this hostname and these anchors. To resume,
present a kept ticket in `ch_cfg.ticket`, as every mode does (below). Keep
the anchors, the hostname and the clock set: a server that declines the
ticket sends its chain, which the client checks as it checks any chain.
`ch_psk_selected(&tls)` is 1 when the server resumed the ticket and 0
when the handshake was a full one.
`ch_cfg.spki_pins` takes up to four SPKI pins, each the SHA-256 of a DER
SubjectPublicKeyInfo. With pins set the client offers raw public keys,
and pins with no anchors need no hostname and no clock.
The anchor, hostname, clock and pin fields exist only in a `TRUST=webpki`
build, so a raw or ca build that sets one fails to compile. On an arm64
or x86-64 host, a `TRUST=webpki`, `ROLE=server` or `ROLE=both` object is a
host object (`-DCH_CPU_RUNTIME`, [`docs/building.md`](building.md)), and
`cpu` takes what you know about the CPU, in `cpu_cfg.h`'s bits.
`CH_CPU_PROBED` says you wrote the field, and every init call refuses a
value without it, or with a bit the object does not define for its
architecture. chapulin probes nothing.

Set `CH_CPU_PROBED` alone unless you know the timing mode of the thread.
That value runs the portable code, which is constant time on every CPU.
Each `CH_CPU_CONSTANT_TIME_*` bit states more than a probe of the CPU
finds:

- the instructions exist on the CPU;
- this thread runs them in constant time: PSTATE.DIT is set on arm64, or
  the operating system set DOITM on x86-64.

A bit set without that mode can leak keys through timing.

On Apple silicon, set PSTATE.DIT for every thread that runs a session,
whatever bits you set. The data memory-dependent prefetcher (DMP) of
these cores reads values in memory as addresses. GoFetch (Chen et al.,
USENIX Security 2024, [gofetch.fail](https://gofetch.fail/)) used it to
recover keys from constant-time code on the M1, and the portable code
is no exception. On the M3 and later, PSTATE.DIT turns the DMP off. On
the M1 and M2, no switch that a program can set turns it off, so this
library cannot make a promise about the DMP there.

The constant-time rules here cover time alone. They do not cover power
or the frequency changes that follow power (Hertzbleed,
[hertzbleed.com](https://hertzbleed.com/)), and Intel's DOIT
guidance excludes those effects too. Each key exchange uses a new key,
so an attacker gets few measurements of one secret. A server's signing
key lives longer, so keep it on a machine where nobody untrusted can
measure power.

The other
bits, `CH_CPU_AVX2`, `CH_CPU_VAES`, `CH_CPU_AVX512`,
`CH_CPU_AVX512_IFMA`, `CH_CPU_BMI2_ADX` and `CH_CPU_BMI1` on x86-64 and
`CH_CPU_SVE2` on arm64, state no timing. Set one only when your probe
found it, because an instruction the CPU lacks stops the program. Linux
on arm64 reports SVE2 in `AT_HWCAP2` as `HWCAP2_SVE2`; a session with the
bit runs ChaCha20 on SVE2 (decision 242).

On an Arm Neoverse N2 (implementer 0x41, part 0xd49 in `MIDR_EL1`),
leave `CH_CPU_CONSTANT_TIME_SHA3` clear even with DIT set, and set
`CH_CPU_CONSTANT_TIME_EOR3`. That core runs Keccak on its SHA-3
instructions 1.8 times slower than in its general registers, so SHA-3,
SHAKE, ML-KEM and ML-DSA-87 run faster on the portable code. The EOR3 bit
states EOR3 alone, and beside the AES bit it keeps AES-GCM's passes with
EOR3, which gain 2% there (decisions 240 and 244). On any other CPU with
FEAT_SHA3, the SHA-3 bit picks those passes too.

[`examples/cpu_probe.c`](../examples/cpu_probe.c) is a probe to copy.
On Linux and macOS, on arm64 and x86-64, it builds the value a session
on the calling thread can state. It sets DIT on arm64, applies the N2
rule, and states a constant-time bit on x86-64 only in a build that
says the system sets DOITM.

The hostname
goes out as the ClientHello's `server_name`, and the hello offers five
signature schemes, because a public chain's links may be signed by any
of them.

The same build negotiates the application protocol
([RFC 7301](https://www.rfc-editor.org/rfc/rfc7301), ALPN). Offer the
protocols you speak, in the order you prefer them, and read back which
one the server picked:

```c
static const ch_alpn_protocol protocols[] = {
    {(const uint8_t *)"h2", 2}, {(const uint8_t *)"http/1.1", 8},
};
cfg.alpn_protocols = protocols;
cfg.alpn_count = 2;           // 1 to CH_ALPN_MAX (8); names to 32 bytes
// ... ch_connect ...
uint8_t index = ch_alpn_selected(&tls);
if (index == CH_ALPN_NONE) {
    // The server selected none: it sent no ALPN extension at all,
    // which RFC 7301 §3.2 allows. Speak your default or close.
} else {
    const ch_alpn_protocol *picked = &protocols[index];
}
```

Offering nothing is legal and sends no extension. `ch_connect` returns
`CH_EINVAL` for a count outside 1 to 8, a count without a list or a list
without a count, a name that is NULL, empty or over 32 bytes, and two
names that are equal. A server that selects a protocol you did not offer
fails the handshake with `illegal_parameter`, and an ALPN reply to a
config that offered none fails it with `unsupported_extension`.
[`docs/webpki.md`](webpki.md) has the whole refusal table, and
[`docs/decisions.md`](decisions.md) entry 37 says why this mode
negotiates here and nowhere else.

Built with `SUITE=aesgcm`, the same client offers three cipher suites,
and `ch_suite(&tls)` reports the one the server selected. It offers them
in its build's order: `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256`,
then `TLS_CHACHA20_POLY1305_SHA256` in a host object whose `ch_cfg.cpu`
holds `CH_CPU_CONSTANT_TIME_AES`, ChaCha20 alone in a host object without
that bit, and ChaCha20 first on `AES=extern`. Name another order, or leave
a suite out, with `ch_cfg.cipher_suites`:

```c
static const uint16_t suites[] = {CH_TLS_AES_128_GCM_SHA256, CH_TLS_CHACHA20_POLY1305_SHA256};
cfg.cipher_suites = suites;
cfg.cipher_suite_count = 2;   // 1 to 3 suites the build holds, none twice
```

`ch_connect` returns `CH_EINVAL` for a code point the build does not
hold, a repeat, a fourth entry, a count without a list or a list without
a count. A server that selects a suite the list left out fails the
handshake with `illegal_parameter`. Nothing in chapulin asks the CPU what
it has; a program that does passes the order it chose.
[`docs/decisions.md`](decisions.md) entry 80 says why the default order
depends on the build.

`ch_group(&tls)` reports the key-exchange group the ServerHello selected:
`CH_GROUP_X25519` or `CH_GROUP_X25519MLKEM768` (`cfg.h`), or
`CH_GROUP_MLKEM1024` under `PROFILE=cnsa2` (`profile_cfg.h`), and 0 until
the handshake accepts the ServerHello's key_share. Set
`ch_cfg.require_pq` and the handshake fails closed when that group is
not `CH_GROUP_X25519MLKEM768`. Under `KEX=pq` in a raw or ca build the
flag checks at run time what the build promises, because that build
offers the hybrid alone. A `TRUST=webpki` build lists x25519 too, with a
key share, and the flag drops both from its hello, so that hello is the
one-group hello and a server without the hybrid cannot move it. A
`KEX=x25519` build cannot satisfy the flag, so `ch_connect` returns
`CH_EINVAL` before it sends a byte. A `PROFILE=cnsa2` build offers
ML-KEM-1024 alone, so every handshake it runs satisfies the flag.

Under `PROFILE=cnsa2` with `TRUST=raw-mldsa` or `TRUST=ca-mldsa`, set
`cfg.server_pubkey` to the whole 2592-byte ML-DSA-87 public key, with
`cfg.server_pubkey_len` 2592: the server's key in the raw mode, or a
CA's key in the ca mode, which `ch_pubkey_from_pem` reads from the CA's
certificate. A key of any other length is refused with `CH_EINVAL`.
Give `cfg.buf` `CH_MIN_RXBUF` bytes or more, 7843 in the raw mode and
15656 in the ca mode, because an ML-DSA-87 certificate is about 7.5 kB
([`docs/decisions.md`](decisions.md) entry 157).
[`docs/decisions.md`](decisions.md) entry 12 says why a device
build offers one group, entry 39 why the webpki mode offers two, and
entry 53 why it sends a key share for each.

[`docs/porting.md`](porting.md) is the checklist for a new platform: what
you decide, what has a safe default, and how to check on your own target that
the constant-time multiply survived your compiler. It carries a measured case
where it does not.

You provide two blocking socket callbacks with your own timeouts, and
`ch_rand_bytes` (`rand.h`), or under `RAND=session` a source per session
(below). Use the hardware generator if the part has
one, or the seeded generator in `drbg.[ch]` if it does not. The
reference target has no random-number peripheral, and mips32r2 has no
randomness instruction, so it uses the seeded one. That generator
refuses to run unseeded; [`docs/entropy.md`](entropy.md) covers
seed provisioning.

Say which of the three the image uses. `RAND=extern` leaves
`ch_rand_bytes` for you to define, so an image that never wired a
generator fails to link. `RAND=drbg` packages the reference generator
and exports two more calls: `ch_drbg_seed`, for the image to call once
at boot, and `ch_rand_bytes`, for the generator output that
[`docs/entropy.md`](entropy.md)'s seed file and reseed need.
`RAND=session`, for a host, gives each session a source of its own:
`cfg.rand_bytes`, which the library calls as
`rand_bytes(rand_io, p, n)`, beside `cfg.rand_io`. The object then names
no `ch_rand_bytes`, every init call refuses a NULL `rand_bytes` with
`CH_EINVAL`, and sessions on different threads share no entropy state.
Its source is a CSPRNG in production; a seeded stream that replays a
connection is for tests. There is no default: a build naming none
stops at an `#error`.
No build can judge a generator — a weak one completes the handshake,
sends a key share that looks uniform, and returns `CH_OK` — so writing
the choice down is the only part a compiler can hold you to.

Any error kills the session. The stack wipes its keys and you
reconnect. `ch_result_text(rc)` (`result.h`) gives a short English text
for each result code, for your log. Devices recover by reconnecting anyway, and the rule removes
the whole resumable-error state space from the code and the proofs. One
limit has a code of its own: a TCP session's `ch_read` returns
`CH_KEY_UPDATE_LIMIT` when the peer sends too many KeyUpdates in a row
(below).

Check every result code. Each call that returns one carries `CH_MUST_USE`
(`result.h`), so gcc and clang warn where your code drops it. gcc warns
through a `(void)` cast too. Where a result changes nothing, keep it in a
variable and cast the variable to `void`. The C++ wrapper's `Status` and
result types are `[[nodiscard]]` for the same reason.

Read what a session reports through the calls of `session_report.h`,
which `tls.h`, `tcp_nonblocking.h` and `quic.h` include:

- `ch_state`, `ch_group`, `ch_suite`, `ch_psk_selected` and `ch_pin_slot`;
- `ch_epoch`, `ch_epoch_seen`, `ch_epoch_status` and
  `ch_epoch_store_failed`, the revocation epoch of a CA build;
- `ch_alpn_selected`, `ch_server_cert_type`, `ch_peer_scheme`, `ch_sni_len`,
  `ch_read_closed` and `ch_peer_limit`, in the builds that have them.

Read no field of `ch_tls` itself. The struct is public only because you
allocate it, and its other fields hold the keys and the state of the
handshake. Each call is `static inline`, so it costs no more than the
field.

Two calls report what ended a session, for your log (`alert.h`), and
every object exports both, on every transport:

```c
if (ch_connect(&tls, &cfg) != CH_OK) {
    uint8_t ours = ch_alert_sent(&tls);       // the alert this side chose
    uint8_t theirs = ch_alert_received(&tls); // the alert the peer sent
}
```

Each returns 0 when there is none. A session that reads the peer's
fatal alert, in the handshake or after it, fails with `CH_EPROTO` and
sends nothing in answer, because RFC 9846 §6.2 has both sides close the
connection at once; `ch_alert_received` names that alert and
`ch_alert_sent` reads 0. A session whose send your transport refused,
through `cfg.send` or a server's sink, names internal_error: the failure
is on this side, not the peer's. A tcp-nonblocking session passes
`ch_tcp_tls(r)` and a QUIC session `ch_quic_tls(q)`. Over QUIC `ch_alert_sent` answers
what `ch_quic_alert` answers, and `ch_alert_received` reads 0, because
QUIC carries no alert record.

A tcp-nonblocking session that fails in its handshake gives you its alert
as one record to send before you close the connection. After a failed
`ch_tcp_in`, `ch_tcp_out` returns that record once and then answers
`CH_EINVAL`. A failed `ch_srv_tcp_in` has pushed it through
`cfg.srv.on_record_out` before it returns. The record is in the clear
before that side's write key is installed and sealed under the key after,
so send it as it is (`tcp_nonblocking.h`).

## Presenting the device's own certificate

A server can ask its client for a certificate (docs/server.md, "Client
certificates"). A raw or ca client holds one slot for its own
certificate, of its `TRUST` value's algorithm (docs/decisions.md 257):

- `cfg.client_ecdsa_p256`, under raw-ecdsa and ca-ecdsa: the 32-byte
  private scalar and the 64-byte point X||Y.
- `cfg.client_rsa_pss`, under raw-rsa and ca-rsa: one `ch_rsa_priv`,
  which holds the modulus and the private exponent, each big-endian at
  the modulus's length, and the modulus again as `pub`, 256 to 384
  bytes.
- `cfg.client_mldsa87`, under `PROFILE=cnsa2` raw-mldsa and ca-mldsa:
  the 4,896-byte secret key and the 2,592-byte public key of ML-DSA-87
  (FIPS 204).

A device object outside `PROFILE=cnsa2` holds no PEM call. So keep the
leaf as DER and the key as bytes:

```c
static const ch_cert chain[1] = {{leaf_der, sizeof leaf_der}};
cfg.client_ecdsa_p256 = (ch_identity){
    .chain = chain, .chain_count = 1,
    .priv = scalar, .priv_len = 32, // the private scalar, big-endian
    .pub = point, .pub_len = 64,    // X||Y
};
```

The client presents the slot when the request names its scheme, and an
empty Certificate when it does not (RFC 9846 §4.5.1). So a server whose
clients' CA key has the other algorithm ends the handshake with
certificate_required. A tcp-nonblocking client hands its flight to
`cfg.on_record_out`, and a QUIC client to `cfg.on_crypto_out`. The slot
requires that call (`srv_cfg_types.h`).

A raw-mldsa or ca-mldsa client of `PROFILE=cnsa2` exports
`ch_mldsa_key_from_pem`, which reads the key's PKCS #8 file and holds it
to the leaf's key. A secret key that the signer refuses passes init: the
signer judges the key at the flight, and the handshake then fails with
`CH_EAUTH` and internal_error. Each signature costs the device one
ML-DSA-87 signing, with `rnd` drawn for it, and one verification under
`pub` before it is sent.

## Resuming a ticket

`on_ticket` hands over each ticket once (`ticket.h`). Its `identity`
points into the message and is valid only during the call, so keep the
ticket with `ch_ticket_save`, which copies the `ch_ticket` and the
identity bytes into one `ch_saved_ticket`, and note when it arrived:

```c
static ch_saved_ticket kept;
static uint64_t kept_at_ms;

static void on_ticket(void *io, const ch_ticket *ticket) {
    if (ch_ticket_save(&kept, ticket) == CH_OK) {
        kept_at_ms = now_ms();
    }
}
```

To resume, keep the rest of the configuration as it is, and set two
fields: the kept ticket and its age in milliseconds.

```c
cfg.ticket = &kept;
cfg.ticket_age_ms = now_ms() - kept_at_ms;
```

The hello offers the ticket in place of an external PSK, and in a raw or
ca build in place of the pins too, so one configuration serves a full
connection and a resumed one. chapulin reads no clock, so the age is the
one value you measure. `ch_connect`, `ch_tcp_init` and `ch_quic_init`
return `CH_EINVAL`, before a byte is sent, when the age is above the
ticket's lifetime or above `CH_TICKET_LIFETIME_MAX`, 604,800 seconds,
which RFC 9846 §4.7.1 makes the most any ticket lives. They also refuse a
kept ticket of lifetime 0, whose PSK has no hash length the build holds,
or whose identity is empty or longer than `CH_TICKET_ID_MAX`. No ticket
with a lifetime of 0 is handed to `on_ticket`, because §4.7.1 says to
discard one at once.

The kept ticket also holds the rest of what each mode checks. In a CA
build it holds the stored epoch when it arrived, and the same three calls
return `CH_EINVAL`, before a byte is sent, when that is below the stored
epoch, because an epoch bump since then retired the ticket
([`docs/ca.md`](ca.md)). Each leaves `CH_EPOCH_REVOKED` in the session,
where `ch_epoch_status` reads it and tells this refusal from the others.
In a raw or ca build it holds `trust_hash`: the hash of the pin, the CA
key or the external PSK that authenticated the full handshake. So keep
that pin, CA key or PSK set beside the ticket. The three calls refuse
the ticket when neither pin slot nor the PSK of the configuration has
that hash, so removing a key from both slots retires every ticket it
issued ([`docs/rotation.md`](rotation.md)). Under `TRUST=webpki` it holds
the binding to the hostname, anchors and pins that received it, and over
QUIC the version of that connection.
Every such refusal means the ticket cannot be used again: drop it, zero
it, and connect in full. The ticket holds a PSK, so store it as you store
a key.

Under `TRUST=webpki`, set `on_ticket` in the `ch_cfg` that you pass to
the init call. The init call hashes the configuration that each ticket
is bound to only when `on_ticket` is set. A session whose init call saw
no `on_ticket` gives no ticket to anyone, also when you set
`on_ticket` in the session later ([`docs/webpki.md`](webpki.md)).

## Sizing buffers in a tcp-nonblocking session

A `TRANSPORT=tcp-nonblocking` caller owns the socket and holds the bytes
it received in a buffer of its own. Its session reads them in place,
seals the caller's plaintext in place, and calls no callback, and
`cfg.buf` serves the handshake alone (`tcp_nonblocking.h`,
docs/decisions.md 247 and 248):

- `ch_read_in_place(&tls, p, n, reply, reply_cap, &result)` opens the next
  record of the `n` bytes at `p` where it lies, and `result` says where
  its plaintext is: `p + result.pt_off`, `result.pt_len` bytes. Drop the
  first `result.consumed` bytes, and call again while the call answers
  `CH_OK`. `CH_TCP_AGAIN` says `p` holds less than the next whole record:
  keep the bytes, unchanged, and call again with more bytes after them.
  Each call takes one record. A record with no application data answers
  `CH_OK` with a `result.pt_len` of 0: drop it like any other. The
  session keeps the bytes of a post-handshake message that comes in parts,
  so no call reads a byte that you dropped (docs/decisions.md 250).
  `CH_ECLOSED` says the peer closed its direction. A record that fails is
  wiped in `p`, and its alert goes into `reply`, which must hold
  `CH_ALERT_RECORD_LEN` bytes. Send that alert after every record you
  sealed before the call.
- `cfg.buf` comes back wiped when the session connects, fails or closes,
  and the session never reads it again. So you can lend one buffer to
  many handshakes, one after another. Two handshakes in flight need two
  buffers: keep a pool of them, and give each handshake a deadline, so a
  peer that stops halfway gives its buffer back. Leave `cfg.send` and
  `cfg.recv` NULL: the init calls refuse either.
- `ch_tcp_whole_len(p, n)` is the length of the record at the front of
  `p`, header included, or 0 while `p` holds less than that record. The
  handshake calls take whole records, so cut what you pass `ch_tcp_in` or
  `ch_srv_tcp_in` with it. A header whose length field is above
  2^14 + 256, which no peer may send, answers 5, the header alone, and
  the call that reads it refuses it.
- `ch_tcp_record_len(p, n)` is the length of that record from its header
  alone, or 0 while `p` holds fewer than 5 bytes. Read 5 bytes, ask it,
  and then read the rest of the record, so the next record stays in the
  socket. A program that polls its socket while it holds no plaintext
  then sees each record that it has not read (docs/decisions.md 294).
- `ch_seal_in_place(&tls, buf, cap, n, side, side_cap, &result)` seals
  `n` bytes of plaintext that you wrote at `buf + REC_HDR`, 5 bytes in, a
  buffer of `cap` bytes. It cuts them into records of the smaller of the
  peer's `record_size_limit` and `CH_TX_PT` bytes, and seals each one in
  `buf`: send the first `result.records_len` bytes of `buf`. A frame header
  and its payload go in one run, one after the other, so they need no
  second buffer. A KeyUpdate goes into `side`, which must hold
  `CH_KEY_UPDATE_RECORD_LEN` bytes: send `result.side_len` bytes of `side`
  first, then the records. The call seals every record or none.
- `ch_writable_len(&tls, cap)` is the most plaintext one
  `ch_seal_in_place` seals in a buffer of `cap` bytes. Pass at most that
  much: a larger `n` answers `CH_ECAP` and changes nothing. It counts no
  KeyUpdate record, because that goes into `side`. A
  `TRANSPORT=tcp-blocking` build exports it too, as the most plaintext
  one `ch_write` sends in `cap` bytes of records, the KeyUpdate record
  included.
- `ch_seal_len_max(&tls, cap)` is the most plaintext whose records and the
  KeyUpdate record one `ch_seal_in_place` writes into `side` fit `cap`
  bytes together. Ask it in place of `ch_writable_len` when you send
  `side`'s record and the records from one buffer. Ask after your reads
  and right before the seal: a record you read can require an
  answer. With no KeyUpdate due for that write, it answers what
  `ch_writable_len` answers.
- `ch_close_out(&tls, out, cap, &out_len)` writes your close_notify into
  `out` and closes the session, and `ch_fail_out(&tls, description, out,
  cap, &out_len)` writes a fatal alert there and fails it. Send that
  record after every record you sealed before the call.
- `ch_close_in(&tls, out, cap, &out_len)` tells the session that your
  socket's input ended. Call it once, when your read answers 0 bytes.
  `CH_OK` says the peer sent its close_notify first, or you closed.
  `CH_EIO` says the input ended with no close_notify, which may be a
  connection that somebody cut (RFC 9846 §6.1): the session failed, and
  `out` holds its alert. Report that end as an error, and not as the end
  of the peer's data (docs/decisions.md 252).
- Do not copy or move a session after its init call. A session holds its
  write key and the sequence number of its next record, so a seal from a
  copy would use a nonce a second time. The session records its address
  at init, and a connected session at another address answers `CH_EINVAL`
  from each of these calls (docs/decisions.md 251).
- `CH_ALERT_RECORD_LEN`, 24, is what `ch_close_out` and `ch_fail_out`
  write, and what a failing `ch_read_in_place` writes into its `reply`,
  unless the peer's fatal alert failed it: that read writes nothing. A
  handshake that fails once its side's write key is installed gives one
  too, through `ch_tcp_out` or `on_record_out`; one that fails before it
  gives the alert in the clear, 7 bytes. `CH_KEY_UPDATE_RECORD_LEN`, 27,
  is one KeyUpdate record, which only `ch_seal_in_place` writes. A read
  writes no record but that alert.
- A peer's KeyUpdate that asks for an answer gets it from your next
  `ch_seal_in_place` of one byte or more: one KeyUpdate record in `side`,
  under the old key, and the data under the next key (RFC 9846 §4.7.3).
  One answer serves every request read since your side's last KeyUpdate.
  A session that never writes again never answers, which §4.7.3 allows:
  it has to send the answer before its next data record, and `ch_close_out`
  writes its close_notify alone. A record carries at most one KeyUpdate, as its
  last message (RFC 9846 §5.1), and a record with bytes after a KeyUpdate
  fails the read.
- A read reads at most `CH_KEY_UPDATE_RUN_MAX`, 16, KeyUpdates in a row
  (`session.h`). A record of application data with one byte or more ends
  a run, and an empty one does not. The next KeyUpdate fails the read
  with `CH_KEY_UPDATE_LIMIT` and an unexpected_message alert, so your log
  can name the run limit as the reason the session ended
  ([`docs/decisions.md`](decisions.md) 138). The build record holds the
  number (`build.h`). One `ch_read` also fails with `CH_EPROTO` and the
  same alert once it has read 32 records that give no data,
  `CH_NO_DATA_RECORDS_MAX`. A `TRANSPORT=tcp-blocking` call reads a whole run, so a
  run that carries 16 or more empty records, tickets or user_canceled
  alerts fails there with `CH_EPROTO` first. The limit does not bound how
  fast a peer sends KeyUpdates: for a rate bound, count in your own
  protocol, which sees each byte of data.
- Under `SUITE=aesgcm`, an AES-GCM write key seals at most
  `REC_AES_GCM_RECORDS_MAX` records, 2^24, which RFC 9846 §5.5 requires of
  a sender. When the key cannot seal every record of a write,
  `ch_seal_in_place` writes one KeyUpdate record into `side` first and
  seals the whole write under the next key, and the peer reads across the
  change. When an answer is pending then, the one KeyUpdate is both. RFC
  9846 §4.7.3 lets a sender send 2^48 - 1 KeyUpdates, and a session that
  has sent that many cannot replace a key at its ceiling: that call
  returns `CH_ECAP`, fails the session and writes internal_error into
  `side`.
  QUIC has no TLS KeyUpdate and counts its own AES-GCM packets instead
  ([`docs/quic.md`](quic.md)).

## The server role and QUIC

The `TRANSPORT=quic-nonblocking` client is implemented and checked against RFC 9001's
and RFC 9369's Appendix A vectors; [`docs/quic.md`](quic.md) records its design. A
QUIC *server* now builds too: `ROLE=server` with `TRANSPORT=quic-nonblocking` runs the
TLS 1.3 server handshake over CRYPTO frames and exports twenty-two calls,
two of which mint and check the address validation token a server puts in
a Retry, and two of which are `alert.h`'s. Every QUIC configuration, in
either role, names the version of the client's first Initial packet in
`ch_cfg.quic_original_version`, and every packet call takes the version of
the packet beside its level. A build derives the keys of QUIC version 1 and
version 2. A client switches from its original version to the other once,
before the server's first CRYPTO byte, and a server's caller chooses the
negotiated version once, through `ch_srv_cfg.choose_version`, when the
first ClientHello arrives ([`docs/decisions.md`](decisions.md) 79). A
ticket belongs to the negotiated version of the connection that issued
it: a server passes over a ticket of another version, and a client
presents one only in a connection that starts in its version
(`ch_ticket.quic_version`). The Retry token
binds the original version through its tag. QUIC version 2 is complete in
both roles.
[`docs/quic_server.md`](quic_server.md) states what chapulin gives one,
which is the keys, the packet protection and that token, and nothing above
them. Both
roles have completed handshakes with another implementation, in a test
that lives outside this tree: on 2026-09-23 colibri's `hq-interop` endpoint,
built over a `ROLE=both` object at 9c903d8, fetched three files from aioquic
1.3.0 and served the same three to it, over UDP on one host. That run
negotiated ChaCha20-Poly1305, the one suite that build offered, and
`make check-slow` does not repeat it: this tree's e2e suite still has no
QUIC test.

The `ROLE=server` build is implemented and completes a handshake;
[`docs/server.md`](server.md) records its design. Given a ticket key
and the caller's clock (`ch_cfg.srv.ticket_key`, `ch_cfg.now_seconds`),
it issues one resumption ticket per connection and resumes its own tickets
under `psk_dhe_ke`, with no Certificate, over all three transports;
`test/e2e.sh` has OpenSSL's `s_client` and this tree's client each resume
against it. Built with
`SUITE=aesgcm` it also selects `TLS_AES_128_GCM_SHA256`, which RFC 9846
section 9.1 makes mandatory to implement, and `TLS_AES_256_GCM_SHA384`, over
all three transports, QUIC included, and `ch_srv_cfg.cipher_suites` sets the
order ([`docs/decisions.md`](decisions.md) entry 58). With no order set it
prefers the order its build's client offers in, AES-256-GCM first in a
host object whose caller sets `CH_CPU_CONSTANT_TIME_AES` and ChaCha20 first
otherwise (entries 80 and 89). The
default build selects ChaCha20 alone and does not meet that section.
[`docs/aes_suite.md`](aes_suite.md) states what the suite rests on and
what it still has to send.

Every server build holds X25519MLKEM768, x25519 and secp256r1 and prefers
the hybrid: a client that lists it gets it, in one round trip when its
hello carries the hybrid share, and after a HelloRetryRequest that asks for
it when the hello shares x25519 alone. A client that lists x25519 and not
the hybrid gets x25519. A client that lists secp256r1 and neither of the
others gets secp256r1, the key exchange RFC 9846 section 9.1 makes a MUST,
over the constant-time `p256_ecdh.[ch]`. `ch_group` reports which group
ran, as it does for a client, and [`docs/decisions.md`](decisions.md)
entries 54 and 63 state the trade. `test/e2e.sh` checks each case against
OpenSSL's `s_client`, and a resumed handshake runs the hybrid again.
