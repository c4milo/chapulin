# Security invariants

[docs/decisions.md](decisions.md) answers "why is it built this way".
This document answers "what must a change never break", and
[.semgrep/invariants.yml](../.semgrep/invariants.yml) makes part of
the answer executable: `make lint-invariants` fails CI when a change
breaks a machine-checkable entry.

A rule checks only what Semgrep parsed. Semgrep reports a file it
cannot parse as a warning and exits 0, so `lint-invariants` reads the
scan's JSON with `tools/semgrep-parse.py` and fails when a file did not
parse. Seven files parse only in part: an `#ifdef` inside a parameter
list, or a function's closing brace inside one `#if` arm, makes Semgrep
skip a few lines. The script's `PARTIAL` list names each file and its
construct. A call on a skipped line passes every rule, and a partial
parse of any file the list does not name fails.

Each entry has four fields. **Claim** is the invariant. **Mechanism**
is what enforces it. **Check** is what guards it, graded honestly on
this scale, strongest first:

1. *type system* — a violation does not compile.
2. *structural arithmetic* — the property holds by construction; there
   is no code path that could break it without rewriting the
   construction.
3. *CBMC* — proved over all inputs at the harness's documented bound.
4. *Lean theorem* — proved over every input, unbounded, but of the
   `spec/lean/` model rather than the C. It reaches the C only through the
   differential's agreement, so it ranks here: stronger than a
   syntactic rule about what the code says, weaker than CBMC about
   what the code does.
5. *semgrep-structural* — a call-graph or state rule; catches any
   syntactic violation, honest or not.
6. *semgrep-tripwire* — an identifier ban; catches honest drift, not a
   determined reintroduction under another name.
7. *convention + t-test* — code review holds the line; `make timing`
   gives statistical evidence after the fact.

**Violation** is what a breaking PR looks like, so review knows the
smell. Machine-enforced entries name their rule id; the rest say
which convention holds them.

An entry that names a temporary state goes when that state does, and its
number is never reused. INV-28, "a stub never reports success", was the
one such entry. It held the `TRANSPORT=quic-nonblocking` and then the `ROLE=server`
stubs to refusals, and it retired with the commit that implemented the
last `ROLE=server` stub, as the entry said it would.

## Unrepresentable by API shape

### INV-1 — one sealing path

- **Claim.** Record protection is the only path that seals or opens
  bytes, and nonce and tag sizes cannot be wrong. Two named callers sit
  beside it, each with a nonce rule of its own: `quic_packet.c`, which
  protects a QUIC packet where there is no record layer, and
  `srv_ticket.c`, which seals a server's resumption ticket under the
  ticket key with a random 96-bit nonce drawn for that ticket alone
  (`srv_ticket.h` states when the key must rotate).
- **Mechanism.** `aead_seal`/`aead_open` take `nonce[12]` and a fixed
  16-byte tag by type; only `record.c`, `quic_packet.c` and
  `srv_ticket.c` call them.
- **Check.** Type system for the sizes; semgrep-structural (`inv-1-seal-only-in-record`)
  for the named-caller rule.
- **Violation.** A PR calls the AEAD directly from a new module "just
  for one message", bypassing sequence-number and length discipline.
- See [decisions: Cryptography](decisions.md#cryptography).

### INV-2 — zero heap, caller-owned memory

- **Claim.** The library never allocates. All state lives in the
  caller's session struct, which INV-18 names per transport with its
  one exception, and in `cfg.buf`; no OS facilities are assumed.
- **Mechanism.** Absence of any allocator call; the freestanding
  include set (no stdio.h, stdlib.h, time.h in library sources).
- **Check.** Semgrep-structural (`inv-2-no-allocator`, and
  `inv-2-freestanding` for the include set); lib-check catches an unexpected import.
- **Violation.** A PR includes stdlib.h for a "temporary" buffer or
  qsort, and the SRAM bound silently stops being true.
- See [decisions: Memory and runtime](decisions.md#memory-and-runtime).

### INV-3 — the x25519 zero-check is the return value

- **Claim.** A key exchange landing on a small-order point (an
  all-zero shared secret) cannot be missed, and neither can a P-256
  point that is not on the curve.
- **Mechanism.** `x25519()` returns 0 on an all-zero shared secret
  and 1 otherwise. One call site compiles per raw or ca build, in
  `handshake_flight.c`: the hybrid secret under `KEX=pq`, the classic
  key exchange otherwise. A `TRUST=webpki` build compiles two, the
  hybrid secret in `handshake_flight.c` and the x25519 one in
  `handshake_groups.c`, one per x25519-bearing group its ServerHello may
  select. A server role compiles one, in `srv_kex.c`'s `srv_kex_secret`,
  which runs for either group it selects: against the client's x25519
  share, or against the x25519 value that ends the client's hybrid share.
  Each fails the handshake unless it returns 1, and the server's refusal
  wipes all 64 bytes of the input keying material, which the `srv_kex`
  harness proves.
  Wycheproof's small-order battery exercises the rejection. The clamp
  and the check sit in `x25519.c` for both X25519 fields:
  `x25519_wide.c` computes the ladder over a scalar `x25519.c` has
  clamped and reports nothing, and `bin/x25519_equiv_test` requires both
  fields to return 0 on every low-order point.
  secp256r1 has the same shape (docs/decisions.md 63). `p256_ecdh()`
  returns 0, with its 32 output bytes zero, for a peer point whose form
  byte is not 0x04, whose coordinates are not below p, or which is not
  on the curve, the checks RFC 9846 §4.3.8.2 requires
  (rfc9846.txt:2277-2286); the point at infinity has no 65-byte encoding.
  Two call sites compile, one per role: `handshake_groups.c`'s
  `p256_secret` on a webpki client and `srv_kex_secret` on a server, and
  each fails the handshake with illegal_parameter unless it returns 1. A
  server also checks the client's point with `p256_ecdh_point_valid` in
  `srv_kex_share`, before its ServerHello and before it draws a key.
  Wycheproof's `ecdh_secp256r1` suite exercises the arithmetic's
  refusals.
- **Check.** Structural arithmetic (the check is the return value,
  not a side channel of it); convention holds the call site to
  checking it. The `handshake_groups` and `srv_kex` harnesses prove a
  refused P-256 exchange leaves no byte of the secret.
  `inv03-client-p256-point-unchecked` drops the client's verdict and
  `bin/webpki_session_test` fails; `inv03-srv-p256-point-unchecked`
  drops the server's early check and `bin/srv_flight_test` fails.
- **Violation.** A PR adds a second x25519 call site that drops the
  return code, or a P-256 call site that computes over a point it did not
  check.
- See [decisions: Cryptography](decisions.md#cryptography).

### INV-4 — randomness only through one draw path

- **Claim.** The library takes every random byte through `rand_draw`
  (`rand_draw.h`), which calls the one source the build's entropy
  pattern names: `ch_rand_bytes` under `RAND=extern` and `RAND=drbg`,
  and under `RAND=session` the `rand_bytes` of the session's own
  `ch_cfg`, handed that session's `rand_io`. It draws at exactly sixteen
  sites in eight files. A client draws at seven of them:
  - `hsf_begin` in `handshake_flight.c` draws the x25519 key-share
    scalar and the ClientHello random, and in the `KEX=pq` and
    `TRUST=webpki` builds the ML-KEM (d, z) seed: three calls.
    `ch_connect`, `ch_tcp_init` and `ch_quic_init` call it.
  - `draw_p256_key` in `handshake_groups.c` draws the `TRUST=webpki`
    client's P-256 scalar, only when a HelloRetryRequest names
    secp256r1 (decisions.md 63).
  - `sign_rsa_pss` and `sign_ecdsa` in `handshake_client_auth.c` draw
    what the server's two signers of the same names draw, below, for the
    same reasons: 48 bytes of salt and blind, or 32 bytes of noise. A
    `TRUST=webpki` client signs only when a CertificateRequest names
    the scheme of a provisioned slot, once per such handshake, from
    `hsf_present` through `hca_write_certificate_verify` (decisions.md
    257). Each hands its bytes to the signer that the server's calls,
    and wipes them.
  - `sign_content` in `handshake_client_auth.c` draws the 32-byte `rnd`
    hedge of the ML-DSA-87 signature of a `PROFILE=cnsa2` raw-mldsa or
    ca-mldsa client, for the same reasons the server's `sign_content`
    draws it, below. The client signs only when a CertificateRequest
    names mldsa87 and its slot is provisioned, once per such handshake,
    from `hsf_present` through `hca_write_certificate_verify`
    (decisions.md 257). It hands the bytes to `mldsa87_sign` and wipes
    them.

  A server draws at the other nine:
  - `srv_kex_begin` in `srv_kex.c` draws the x25519 key-share scalar,
    in every server build but `PROFILE=cnsa2`, which runs no x25519.
    `srv_begin` in `srv_flight.c` calls it, and `ch_srv_accept`,
    `ch_srv_tcp_init` and `ch_srv_quic_init` call `srv_begin`.
  - `srv_send_server_hello` in `srv_flight.c` draws the ServerHello
    random. These two sites draw the values `hsf_begin` draws for a
    client, for the same reasons, so they take the same audit.
  - `encapsulate` in `srv_kex.c` draws the 32 bytes of ML-KEM
    encapsulation randomness, only when the server selects
    X25519MLKEM768, and wipes them once the encapsulation has run
    (decisions.md 54). A client never draws these bytes, because a
    client decapsulates.
  - `p256_share` in `srv_kex.c` draws the P-256 scalar, only when the
    server selects secp256r1 (decisions.md 63).
  - `p521_share` in `srv_kex.c` draws the P-521 scalar's 66 bytes, only
    when a host server object selects secp521r1 (decisions.md 261).
  - `srv_send_new_session_ticket` in `srv_resume.c` draws 24 bytes in
    one call per ticket: the ticket's AEAD nonce, its `ticket_age_add`
    and its `ticket_nonce`. It draws only when the caller set
    `cfg.srv.ticket_key` and a clock, `cfg.now_seconds`, that answered
    a nonzero instant.
  - `sign_rsa_pss` in `srv_auth.c` draws 48 bytes in one call each time
    the server signs with its RSA identity: the 32-byte RSA-PSS salt, then
    the 16-byte blind. The ladder reads its first 8 bytes as the r of its
    exponent (decisions.md 186), and the 64-bit CRT signer reads all 16 as
    the r_p and r_q of dp and dq (decisions.md 187). It hands
    both to `rsa_pss_sign`, which draws nothing itself (decisions.md 77).
    `ch_srv_check` signs once at boot when that identity is
    provisioned, and `srv_sign_certificate_verify` signs once per
    handshake whose CertificateVerify uses rsa_pss_rsae_sha256.
  - `sign_ecdsa` in `srv_auth.c` draws the 32 bytes of noise of the
    hedged ECDSA nonce each time the server signs with its ECDSA
    identity, hands them to `p256_sign_hedged`, which draws nothing
    itself, and wipes them (decisions.md 153). `ch_srv_check` signs once
    at boot when that identity is provisioned, and
    `srv_sign_certificate_verify` signs once per handshake whose
    CertificateVerify uses ecdsa_secp256r1_sha256. A weak draw here
    costs no more than RFC 6979: with the same noise twice, the nonce is
    a function of the key, the message and that noise.
  - `sign_content` in `srv_mldsa.c` draws the 32-byte `rnd` hedge of
    each ML-DSA-87 signature of the `PROFILE=cnsa2` server, hands it to
    `mldsa87_sign`, which draws nothing itself, and wipes it
    (decisions.md 159 and 162).

  Every site checks for a source that returns without writing:
  CH_ASSERT fires when the drawn bytes are all zero, and for the salt,
  the noise and the hedge `rsa_pss_sign`, `p256_sign_hedged` and
  `mldsa87_sign` check the bytes they are handed. `rand_draw` writes zero
  to the bytes before the source runs, so such a source leaves zeros at
  every site, a stack buffer's included, and not the bytes the buffer
  held before (docs/decisions.md 141). The two P-256 sites
  check a range instead. They draw again when a candidate falls outside
  [1, n-1], zero included, up to `P256_ECDH_DRAWS` times, and CH_ASSERT
  fires after the last one. A working generator fails that many draws
  with probability below 2^-128.

  Under `RAND=session` a session draws from its own source alone, and
  nothing falls back to `ch_rand_bytes`: the object neither defines nor
  imports it, and every init call and `ch_srv_check` refuse a NULL
  `rand_bytes` with `CH_EINVAL` before they draw or send anything.
- **Mechanism.** Which source `rand_draw` calls is a declared build
  choice with no default. `RAND=extern` leaves `ch_rand_bytes` an
  undefined import, so an image that defines no generator fails to
  link. `RAND=drbg` defines it with the reference generator in
  `drbg.c`, which faults on an unseeded draw. Its `ch_drbg_seed` takes
  the SHA-256 of the whole seed as the generator key, so every source
  the image concatenates into the seed counts, and faults on a seed
  shorter than `CH_DRBG_SEED_MIN`, 32 bytes (decisions.md 66).
  `RAND=session` puts the source in each session's `ch_cfg`, and
  `rand.h` then declares no `ch_rand_bytes`, so a library call to it
  does not compile. No build carries a fallback that quietly produces
  bytes. The `ROLE` and `TRUST` axes choose which of the eight files a
  packaged object compiles:
  - `ROLE=client` compiles `handshake_flight.c`, and `TRUST=webpki`
    adds `handshake_groups.c` and `handshake_client_auth.c`.
  - `ROLE=server` compiles `srv_flight.c`, `srv_kex.c`, `srv_resume.c`,
    `srv_auth.c` and `srv_mldsa.c` on every transport. `srv_mldsa.c`
    holds code under `PROFILE=cnsa2` alone.
  - `ROLE=both` compiles both sets.
- **Check.** Semgrep-structural, in three rules.
  `inv-4-one-draw-path` refuses a `ch_rand_bytes` call anywhere but
  `rand_draw`'s body in `rand_draw.h`; it excludes `drbg.c`, which
  defines the hook. `inv-4-randomness-files` refuses a `rand_draw` call
  in any file other than `handshake_flight.c`, `handshake_groups.c`,
  `handshake_client_auth.c`, `srv_flight.c`, `srv_kex.c`,
  `srv_resume.c`, `srv_auth.c` and `srv_mldsa.c`.
  `inv-4-randomness-calls` reads only those eight files and refuses a
  call outside the functions of the eleven names the claim gives, a
  fourth call in `hsf_begin`, and a second call in any of the other
  twelve. It counts a
  call in a branch, a loop or a block the same as one at the top of the
  function. `test/lint-invariants.sh` fails on each of five violations:
  - `inv04-draw-in-handshake-post` adds a call to `handshake_post.c`.
  - `inv04-draw-in-srv` adds a call to `srv.c`.
  - `inv04-second-draw-in-srv-flight` adds a second call to
    `srv_send_server_hello`.
  - `inv04-fourth-draw-in-hsf-begin` adds a fourth call to `hsf_begin`.
  - `inv04-hook-outside-rand-draw` has `encapsulate` call
    `ch_rand_bytes` itself.

  `lib-check` requires a `RAND=extern` object to import `ch_rand_bytes`,
  a `RAND=drbg` object to define and export it, and a `RAND=session`
  object to name neither it nor `ch_drbg_seed`, defined or imported. It
  links `test/entropy_recipe.c`, docs/entropy.md's boot-seed recipe,
  against the `RAND=drbg` object, and `test/build_test.c`, which defines
  no hook under `CH_RAND_SESSION`, against the `RAND=session` one.
  `test/lib-check-rand-session.sh` fails on
  `inv04-session-object-imports-hook`, where `srv_kex_begin` calls
  `ch_rand_bytes` itself. The `RAND=session` builds of the three loop
  tests, `bin/tcp_blocking_loop_session`,
  `bin/tcp_nonblocking_loop_session` and `bin/quic_loop_session`, hand
  each session a seeded stream of its own (`test/rand_session.h`) and
  count every draw against the source its `rand_io` names. They require
  each side's draws at its own source, the hello randoms on the wire to
  be those sources' draws, none at the hook and none at no source; two
  handshakes from the same seeds to send the same bytes both ways, and a
  different seed on either side to change both; each init call and
  `ch_srv_check` to refuse a NULL `rand_bytes` and to take a NULL
  `rand_io`; and the RSA-PSS signature to be the one `rsa_pss_sign`
  computes over the server source's draw. They fail on each of four
  violations:
  - `inv04-session-draw-from-hook` has `hsf_begin` draw the ClientHello
    random from `ch_rand_bytes`.
  - `inv04-session-init-accepts-no-source` drops the check from
    `tlsi_config_ok`.
  - `inv04-session-pss-salt-from-hook` has `sign_rsa_pss` draw the salt
    from `ch_rand_bytes`.
  - `inv04-session-draw-ignores-context` has `rand_draw` pass NULL for
    the session's `rand_io`.

  `bin/drbg_test` checks the reference generator's output for two seeds
  against known answers computed outside this tree, and the floor at
  exactly 32 bytes and 31. It fails on each of three violations:
  - `inv04-drbg-seed-copied` copies the first 32 seed bytes into the
    key instead of hashing the seed.
  - `inv04-drbg-seed-floor-lowered` takes a 31-byte seed.
  - `inv04-drbg-seed-floor-raised` refuses a 32-byte seed.
- **Violation.** A PR conjures a nonce or padding bytes from a new
  call site nobody audits for seeding requirements, draws from the
  image's hook in a build where each session names its own source,
  accepts a session with no source, or keys the generator from part of
  the seed.
- See [docs/entropy.md](entropy.md).

## Deleted by absence

### INV-5 — one certificate verifier, one provisioning reader

- **Claim.** Exactly one certificate *verifier* exists, and it accepts
  exactly the own-CA profile: X.509 v3, one or two CertificateEntry
  items with empty per-entry extensions — the leaf alone, or the
  leaf plus the one intermediate that signed it — anchored at the CA with
  the build's one algorithm, canonical DER on every decoded field,
  keyUsage and extendedKeyUsage required, no name matching, no
  clock. Any widening of that grammar is the violation, whether it
  lands inside the verifier or beside it. An object with a server role
  outside `PROFILE=cnsa2` compiles the verifier's text twice more, as
  `x509_client_ecdsa.c` and `x509_client_rsa.c`, for the chain a client
  sends to a server that trusts its clients through one CA key
  (docs/decisions.md 257). The server of `PROFILE=cnsa2` compiles it once
  more, as `x509_client_mldsa.c`. A copy adds no text. It takes one
  algorithm of its own, ECDSA P-256, RSA-PSS or ML-DSA-87, from the CA
  key to the leaf. It
  changes two constants: the leaf's one purpose is id-kp-clientAuth, and
  an entry holds at most the default cap of the copy's algorithm.
  `x509_client.c` holds `x509_verify_client_leaf`, the one caller of each,
  which calls the copy of the CA's algorithm with the second pin slot
  empty. It also holds two readers for a server that pins its clients'
  keys. `x509_client_read_leaf` frames each entry of a client's list and
  reads the leaf as far as its key. `x509_client_read_key` reads that key
  as a P-256 point or an RSA modulus through `x509_der.c`'s two key
  readers, or under the profile as an ML-DSA-87 key through its third.
  Neither returns a verdict on a certificate: the pin that
  `srv_client_auth_device.c` compares decides, or under the profile the
  pin that `srv_client_auth_mldsa.c` compares (INV-86). Four other
  modules read
  certificate DER, and none returns a verdict. One is the reader in
  `x509_ca.c`. The second is `x509_pem.c`, which reads for `pem_files.c`'s
  three calls (docs/decisions.md 131). It reads a provisioned
  certificate's outer fields as far as its subject and key. It reads a
  P-256 private key's DER and the DER of an EC PARAMETERS block too. Each
  returns bytes, never a decision, and leaves the certificate's
  signature, dates and names unread. No path that peer input takes
  reaches `x509_ca.c`. One reader of `x509_pem.c` is on such a path:
  `x509_client_read_leaf` calls `x509_pem_read_subject_key` on the leaf
  that a client sent. The `x509_pem` harness proves that reader over any
  bytes. The third is `x509_end_point.c`, in a `CH_SCRAM` build
  alone (docs/decisions.md 222). It reads a certificate's
  signatureAlgorithm, finds the hash it names, and returns the hash of
  the certificate's bytes, the tls-server-end-point value of RFC 5929.
  It leaves the signature, the dates and the names unread, and no
  session calls it. The fourth is `x509_fields.c`, in a `TRUST=webpki`
  build, whose public calls an `X509_FIELDS=on` build alone gives
  (docs/decisions.md 259 and 265). It gives a caller the ranges of a
  certificate's fields inside the bytes the caller passed. Four files go
  with it. `x509_fields_text.c` gives the characters of one of its
  strings, and `x509_fields_values.c`
  the values of its extensions. `x509_fields_calls.c` defines the
  `ch_x509_` calls over the three files' bodies, which
  `x509_fields_read.h` names. `x509_fields_content.c` holds each
  value they give to X.690's content rules, and the five
  `x509_extension_*.c` files hold an extension's value to its RFC's
  notation (docs/decisions.md 264, INV-90). These files compare no
  name, read no date's digits and check no signature. A session calls
  them only through `webpki_values.c`, `webpki_cert.c` and `webpki_ext.c`,
  which hold each certificate of a path that the `TRUST=webpki` walk
  accepts to their rules and give a yes or a no (docs/decisions.md 265,
  INV-91). `x509_public_key_check.c`, in an
  `X509_FIELDS=on` object alone, holds a certificate's key to its
  algorithm and gives a yes or a no to its caller. It also gives the two
  INTEGERs of an RSA key that it takes. No session calls it
  (docs/decisions.md 266 and 276, INV-92). `x509_fields_time.c`, in an
  `X509_FIELDS=on` object alone, gives the six fields of a certificate's
  Time through `webpki_time.c`'s reader, and `x509_fields_arcs.c` the
  arcs of an OBJECT IDENTIFIER. No session calls either
  (docs/decisions.md 279 and 281, INV-85). `certificate_sign_read.c`, in a
  `CERTIFICATE_REQUEST=on` object alone, reads a certificate request, and
  the certificate of the authority that answers it. It finds the issuer's
  key and names through `webpki.c`'s parser and `x509_fields.c`'s readers,
  and no session calls it (docs/decisions.md 364 and 369, INV-100 and
  INV-101). A raw-pin client compiles
  none of them: it hashes
  the certificate into the transcript and never reads it. The `TRUST=webpki` chain verifier ([webpki.md](webpki.md))
  is a second verifier with its own public profile: `webpki_time.c`
  reads validity dates, `webpki_name.c` matches hostnames against
  subjectAltName, or against the subject's one commonName for a leaf with
  no subjectAltName under an anchor that holds `CH_ANCHOR_RFC5280`
  (docs/decisions.md 296), `webpki_spki.c` reads a public key and
  `webpki_sigalg.c` a signature algorithm, the last two by byte compare
  against the canonical encodings the mode admits. `webpki_crl.c` reads
  the certificate revocation lists that a server of that object checks
  its client's chain against, and `webpki_crl_check.c` reads each
  certificate of the client's path as far as its serial number
  (docs/decisions.md 262). `webpki_cert.c` reads
  one certificate's fields and hands each to its reader, and
  `webpki_ext.c` reads its extensions: it decodes keyUsage,
  extendedKeyUsage and basicConstraints, records subjectAltName, and
  refuses every other critical extension. It reads extendedKeyUsage on
  the leaf and on every issuer, and requires id-kp-serverAuth in each
  list an issuer carries, so a CA limited to other purposes issues no
  server certificate this verifier accepts. It refuses nameConstraints
  critical or not, since the walk does not apply it and a sub-CA whose
  constraint it skipped would issue for every name. `webpki.c` is the
  walk over them: it frames the CertificateEntry list, checks the leaf's
  clock and hostname, and walks issuers until an anchor both names the
  issuer and verifies the signature. It then refuses the path when the
  parse of one of its certificates answered that a value fails
  `webpki_values_ok`'s rules (INV-91). It is the mode's one entry point
  for a chain the anchors judge, the way `x509_verify_leaf` is the ca
  mode's. An object with a server role holds a second entry over the
  same walk, `webpki_verify_client_chain`, for the chain a client sent
  (docs/decisions.md 257). It reads the leaf under the arm of the leaf a
  client presents, which requires id-kp-clientAuth in place of
  id-kp-serverAuth and no subjectAltName, and it matches no hostname.
  Each walk reads its issuers under the issuer arm of its own chain,
  which refuses an extendedKeyUsage that leaves out the chain's purpose
  (docs/decisions.md 263). When an anchor holds `CH_ANCHOR_RFC5280`, the
  walk reads a server's chain under two arms of RFC 5280's rules, which
  leave out the web profile's keyUsage, extendedKeyUsage, subjectAltName
  and critical basicConstraints, and an anchor without the bit refuses a
  path that a web rule refuses (docs/decisions.md 296). An anchor that
  carries its certificate ends a path only when `webpki_parse_anchor_certificate` reads that
  certificate and the walk's issuer checks pass on it. Its subject and
  its key must equal the anchor's. That parse frames the serial, both
  signature algorithm fields and the date encoding, and judges none of
  them, because the walk verifies no signature of a root on itself. A
  configuration of SPKI pins alone judges a chain by its leaf's key
  (docs/decisions.md 65): `webpki_pin.c` frames the list through
  `webpki_read_leaf_entry` and reads the leaf through
  `webpki_read_certificate_key`, which is `webpki_cert.c`'s own field
  readers stopped after subjectPublicKeyInfo. It reads the same grammar,
  no further, and adds no reader. The raw and ca
  objects filter these files out, and `lint-trust-separation` checks
  that.
- **Mechanism.** The length-first canonical-DER decoder in
  `x509_der.c` (definite lengths, minimal encodings, exact-fill of
  every container; rejection precedes interpretation) plus pinned
  profile constants, byte-compared, never matched loosely: the
  verifier's in `x509.c`, the reader's in `x509_ca.c` (version,
  basicConstraints and keyUsage object identifiers, `cA` TRUE), and
  `x509_pem.c`'s P-256 constants (the AlgorithmIdentifier, the
  SubjectPublicKeyInfo and ECPrivateKey headers, the two versions, and
  prime256v1's OBJECT IDENTIFIER as an EC PARAMETERS block holds it). The
  readers' containment is a fact about includes. No library source
  includes `x509_ca.h` or `pem_files.h` but the file that defines their
  calls. Only `x509_pem.c`, `pem_files.c` and `x509_client.c` include
  `x509_pem.h`, and `x509_client.c` calls its certificate reader alone.
  Only the PEM files and `x509_ca.c` include `pem.h`. So no session
  reaches the provisioning readers. The `TRUST=webpki` chain
  verifier reads the same DER through the same primitives in its
  `webpki_*.c` files ([webpki.md](webpki.md)), and only that mode's
  object will package them. The only other DER readers (the `der_parse`
  in `p256.c` and the one in `p384.c`) each read exactly one
  ECDSA-Sig-Value and parse nothing else.
- **Check.** Semgrep-tripwire (`inv-5-profiled-cert-parser`): calls
  to identifiers that begin with `x509_`, `asn1_` or `der_`, or carry
  one of the three right after an underscore, outside
  p256.c, p384.c, x509.c, x509_client.c, x509_client_ecdsa.c,
  x509_client_rsa.c, x509_client_mldsa.c, x509_der.c, x509_ca.c, x509_pem.c,
  x509_end_point.c, x509_fields.c, x509_fields_values.c, x509_fields_arcs.c,
  x509_fields_content.c, the five x509_extension_*.c files, pem_files.c, webpki.h, webpki_time.c, webpki_name.c, webpki_spki.c,
  webpki_sigalg.c, webpki_ext.c, webpki_cert.c, webpki_values.c and
  certificate_sign_read.c. The rule reads a name component
  rather than a substring, because `quic_header_protect` ends "header"
  in the letters the DER prefix spells and is no parser;
  .semgrep/invariants.c holds that case as an `ok:` line. The rule
  passes over a call of `x509_client_read_leaf` or `x509_client_read_key`
  by name, and `inv-20-client-leaf-readers` holds the one file that calls
  them (INV-20).
  Semgrep-structural
  (`inv-20-provisioning-entry`, `inv-20-pem-files-entry`) holds the
  containment half. Grammar
  widening inside those files is held by the boundary-pair tests in
  test/x509_ca_tests.h, test/pem_files_test.c,
  test/pem_files_key_tests.h, test/webpki_spki_test.c,
  test/webpki_cert_mutants.h and test/webpki_ext_mutants.h, by the off-curve
  keys in test/webpki_sigalg_test.c, and by review, as x509.c's always
  has been; the tripwire catches a reader growing outside them. Which
  object packages which reader is held by `make lint-trust-separation`.
  The raw and ca objects carry no `webpki_*.c` file, and the webpki
  object carries no `x509.c` or `x509_ca.c`. A raw client carries no
  `pem.c`, `x509_pem.c` or `pem_files.c`. The lint reads the webpki file
  list from git rather than from the Makefile's own filter
  (`inv05-webpki-source-in-raw`), and every root `webpki*.c` file git
  tracks must appear in `WEBPKI_SRCS` (`inv05-webpki-source-unlisted`).
  inv05-webpki-leaf-key-reads-extensions makes the pins-alone key reader
  parse the whole TBSCertificate, and the webpki_cert_key harness, which
  asserts the extensions reader never runs there, objects.
  Two of the rows where the webpki profile is stricter than openssl
  ([webpki.md](webpki.md)) have their own guards over the corpus:
  `inv05-webpki-sha1-signature` admits sha1WithRSAEncryption and
  `inv05-webpki-rsa-1024-modulus` lowers the modulus floor, and
  bin/webpki_chain_test's `sha1_signature` and `rsa_1024_leaf` rows
  object to each.
  Seven mutants hold what a copy of `x509.c` changes
  (docs/decisions.md 257). Two give a copy the server's purpose: both
  copies, and bin/x509_client_test objects, or the RSA copy alone, and
  the client rows of bin/diff object. One gives a copy the object's
  entry cap. One makes the P-256 copy read the leaf's key with the RSA
  reader. One calls the copy of the other algorithm. One leaves the
  leaf's algorithm unwritten on `CH_OK`. bin/x509_client_test objects to
  each of the four. One fills the second pin slot, and the `x509_client`
  harness objects. Two more hold the ML-DSA-87 copy, which the server of
  `PROFILE=cnsa2` holds. One gives it the server's purpose, and one raises
  its entry cap by a byte. bin/x509_client_test_mldsa objects to each. A
  third fills its second pin slot, and the `x509_client_mldsa` harness
  objects.
  Twenty-six mutants hold the two readers of a pinned client's leaf
  (docs/decisions.md 257). Nine change how `x509_client_read_leaf` frames
  a list: it takes an empty certificate, an entry with extensions or a
  cut extensions length, it leaves the entries after the leaf unframed
  or uncounted, it ignores a refusal of the first entry or of a later
  one, or it changes the alert of a refusal. Seven change what it reads
  of the leaf: it ignores the certificate reader's verdict, it changes
  that refusal's code or alert, it hashes the certificate, the subject or
  a cut SubjectPublicKeyInfo, or it reports one entry for every list.
  Ten change `x509_client_read_key`: it takes bytes after a key of
  either algorithm, it never reads an RSA key, it takes a key that
  neither reader took, it writes a fixed or a swapped algorithm, a fixed
  length or half a key, or it leaves the caller's buffer uncleared.
  bin/x509_client_test objects to each, on certificates that OpenSSL
  issued. `inv05-client-leaf-entry-extensions-taken`,
  `inv05-client-leaf-later-entries-unframed`,
  `inv05-client-leaf-hash-of-the-certificate` and
  `inv05-client-key-trailing-bytes` are four of them.
  bin/diff_x509_client holds both readers to
  `Spec/X509Client.lean`'s `readLeaf` and `readKey`, and
  `inv05-client-key-rsa-read-as-p256` fails it. In a host server the key
  reader reads an ML-DSA-87 key after the other two (docs/decisions.md
  297). `inv05-client-key-mldsa-named-rsa` names that key an RSA key and
  fails bin/srv_client_mldsa_host_test, and
  `inv05-client-key-mldsa-unread-in-host` drops the reader there and
  fails bin/diff_srv_client_mldsa_host.
  Seven mutants hold the arm of the leaf a client presents and the walk
  over a client's chain. Four change what the arm requires: the server's
  purpose in place of the client's, no extendedKeyUsage, no keyUsage,
  and the least requirements for a value that names no arm.
  test/webpki_ext_client_mutants.h objects to each. One skips the
  hostname match for a server's leaf, and bin/webpki_chain_test's
  hostname rows object. Two change the client walk: it reads its leaf
  under the server's arm, or hashes the certificate in place of the
  key. test/webpki_client_chain_tests.h objects to both.
  Five mutants hold an issuer's purpose (docs/decisions.md 263). Three
  change the extensions reader: it reads no purpose on an issuer, the
  issuer arm of a client's chain wants id-kp-serverAuth, or
  anyExtendedKeyUsage counts as the purpose.
  test/webpki_ext_mutants.h's issuer rows object to each. Two change the
  issuer arm a walk reads: the server's walk reads the client's, and
  bin/webpki_chain_test's issuer_eku_client_only row objects, and the
  client's walk reads the server's, and
  test/webpki_client_chain_tests.h's issuer_eku_server_only row objects.
  Fourteen mutants hold an anchor's certificate (docs/decisions.md 263).
  Eight change the walk: it reads no certificate of an anchor, no date,
  no pathLenConstraint, no subject or no key of it, it ends at the first
  anchor that refuses, it keeps the last refusal, or it writes a refusal's
  alert on success. bin/webpki_chain_test's anchor rows,
  test_anchor_certificate_names and test_anchor_order object. Four
  change the anchor parse: it judges the serial, the TBS signature field
  or the outer one, or keeps the floor of 2050 on a GeneralizedTime.
  test_anchor_fields_not_judged and bin/webpki_time_test object. One
  takes a non-critical nameConstraints, and test/webpki_ext_mutants.h
  objects. One leaves each certificate of `ch_anchors_from_pem` unset,
  and bin/pem_files_test objects.
  Six mutants hold the rules of RFC 5280 §4.2 that every certificate of
  the walk keeps (docs/decisions.md 263). One takes an extension twice.
  One takes a key identifier that does not decode. Four widen the
  grammar of a key identifier: a subjectKeyIdentifier with a byte after
  it, an authorityKeyIdentifier with bytes after its last field, an
  empty authorityCertIssuer, and an authorityCertSerialNumber that is
  not in its shortest form. test/webpki_ext_mutants.h objects to each,
  and bin/webpki_chain_test's leaf_repeated_extension row objects to
  the first.
- **Violation.** A PR accepts a second CertificateEntry, an
  absent-params AlgorithmIdentifier, or an unknown critical
  extension "for compatibility" — or a library source calls
  `ch_pubkey_from_pem` or a `pem_files.h` call. That call puts a reader
  of provisioned files on a path that peer input can reach. Or a reader
  grows a verdict and no longer returns bytes alone. Or the walk stops
  reading an issuer's extendedKeyUsage, `inv05-webpki-issuer-eku-unread`,
  or passes one without id-kp-serverAuth, `inv05-webpki-issuer-eku-chain`:
  `bin/webpki_cert_test` and `bin/webpki_chain_test`'s
  `issuer_no_server_auth_eku` row catch them. Or the walk refuses
  nameConstraints only when critical,
  `inv05-webpki-noncritical-name-constraints` and its `-chain` twin:
  `bin/webpki_cert_test` and the `noncritical_name_constraints` row
  catch them.
- See [decisions: Trust model](decisions.md#trust-model).

### INV-6 — PKCS#1 v1.5 signatures in rsa_pkcs1.c alone, signed for JWS alone

- **Claim.** The device modes see RSA as PSS verify only: no v1.5
  signature or encryption padding, the certificate profile included.
  PKCS#1 v1.5 signature verify exists in one file, `rsa_pkcs1.c`,
  because the captured AWS and GCS chains are signed with it
  ([webpki.md](webpki.md)). Its three callers are `webpki_sigalg.c`,
  which calls it for a certificate signed with `sha256WithRSAEncryption`
  or `sha384WithRSAEncryption`, `dnssec.c`, which calls
  `rsa_pkcs1_verify_exponent` for a DNSSEC signature of algorithm 8 or
  10 (RFC 5702), in a `CH_DNSSEC` build alone
  ([issue 189](https://github.com/c4milo/chapulin/issues/189)), and
  `jws.c`, which calls the same function for a JWS signature under
  RS256 (RFC 7518 section 3.3), in a `CH_JWS` build alone
  ([decision 221](decisions.md)). A fourth caller signs:
  `jws_sign.c` calls `rsa_pkcs1_sign` for a JWS under RS256, in a
  `CH_JWS` object with a server role alone, for the tests and the tools
  that make tokens ([decision 223](decisions.md)). It runs the private
  operation a server's RSA-PSS signature runs, and verifies each
  signature before it leaves. No TLS path signs with this padding. Neither
  the raw nor the ca object packages these files; the `TRUST=webpki`
  object is the one that does. No
  v1.5 encryption padding exists anywhere.
- **Mechanism.** `rsa.c` implements EMSA-PSS decode only, and
  `x509.c`'s pinned signature AlgorithmIdentifier names RSASSA-PSS,
  so a v1.5-signed leaf fails the byte compare in the ca mode.
  `rsa_pkcs1.c` verifies by building the expected encoded message
  and comparing every one of its `n_len` bytes with `ct_memeq`; it
  never parses the padding it receives, which is the step a lax
  verifier gets wrong.
- **Check.** Semgrep-tripwire (`inv-6-no-pkcs1`): the identifier
  `pkcs1` outside `rsa_pkcs1.c`, `webpki_sigalg.c`, `dnssec.c`, `jws.c` and `jws_sign.c`, with no
  exemption for the device modes' cert files. The webpki ClientHello
  offers `rsa_pkcs1_sha256` and `rsa_pkcs1_sha384` for certificate
  signatures, and `hsp_parse_certificate_verify` refuses both in
  CertificateVerify, as RFC 9846 §4.3.3 requires;
  bin/handshake_strict_webpki's rows hold that refusal
  (`inv06-certificate-verify-pkcs1`).
- **Violation.** A PR adds v1.5 verify to `rsa.c` or to the ca-mode
  profile "for compatibility" with an old server, or adds v1.5
  decryption anywhere, importing Bleichenbacher-shaped risk.
- See [decisions: Cryptography](decisions.md#cryptography).

### INV-20 — the certificate parser stays contained

- **Claim.** `x509_verify_leaf` is the one entry the handshake
  reaches, called only from `handshake_auth.c`. An object with a server
  role holds a second entry over the same text,
  `x509_verify_client_leaf`, for the chain a client sends
  (docs/decisions.md 257). In the server of `PROFILE=cnsa2` it calls the
  ML-DSA-87 copy alone. `srv_client_auth_device.c`, the handler of the
  device arm, is its one caller, and `srv_client_auth_mldsa.c` under the
  profile. Those files are also the one caller of
  `x509_client_read_leaf` and `x509_client_read_key`, the readers of a
  leaf whose key a pin may name. Only `x509_client.c` calls the two
  copies under the verifier. A CA-mode build
  exports a second entry, `ch_pubkey_from_pem`, which firmware calls
  while provisioning and no library source calls at all. A server
  role and a TRUST=webpki build export the entries `pem_files.h`
  declares, `ch_chain_from_pem`, `ch_p256_key_from_pem`,
  `ch_rsa_key_from_pem`, `ch_mldsa_key_from_pem` and
  `ch_anchors_from_pem`, under the same rule (docs/decisions.md 131 and
  184). Either way
  the library never reads a clock: certificate validity is CA
  reissuance policy, not a device-side time check.
- **Mechanism.** Two entries, each contained by a different fact.
  The DER primitives sit behind the profile walker and the walker
  sits behind one function, which only `handshake_auth.c` calls. The
  TRUST=webpki leaf rule under SPKI pins alone is contained the same
  way: `webpki_read_certificate_key` has one caller,
  `webpki_verify_leaf_pin`, which has one caller, `handshake_auth.c`,
  and neither reads a clock (docs/decisions.md 65). The
  provisioning reader sits above them in `x509_ca.c` as a side
  branch: nothing in the library includes its header, so a session
  cannot reach it however the firmware uses it. `pem_files.c` sits
  beside it the same way, over `x509_pem.c`. One reader of `x509_pem.c`
  has a second caller: `x509_client_read_leaf` calls
  `x509_pem_read_subject_key` on a client's leaf (INV-5).
  `x509_read_time` checks the Time shape and ignores the
  digits. `x509_read_time_epoch` does read them, but only as a
  counter to compare against stored state (INV-21); nothing
  compares a certificate to now, so no code path wants a clock.
- **Check.** Semgrep-structural (`inv-20-cert-entry-point`): no
  `x509_verify_leaf` call outside handshake_auth.c, with x509.c
  excluded as the definition site. Semgrep-structural
  (`inv-20-client-chain-entry`, `inv-20-client-chain-copies`,
  `inv-20-client-leaf-readers`): no `x509_verify_client_leaf` call
  outside srv_client_auth_device.c and srv_client_auth_mldsa.c, no
  `x509_client_chain_ecdsa`, `x509_client_chain_rsa` or
  `x509_client_chain_mldsa` call outside x509_client.c, and no
  `x509_client_read_leaf` or `x509_client_read_key` call outside those
  two files, each with its definition site excluded;
  `inv20-client-chain-called-by-srv`,
  `inv20-client-chain-copy-called-by-srv` and
  `inv20-client-leaf-reader-called-by-srv` add one of each to `srv.c`, and
  `test/lint-invariants.sh` objects. Semgrep-structural
  (`inv-20-webpki-leaf-pin-entry`, `inv-20-webpki-leaf-key-reader`): no
  `webpki_verify_leaf_pin` call outside handshake_auth.c and no
  `webpki_read_certificate_key` call outside webpki_pin.c, each with its
  definition site excluded. Semgrep-structural
  (`inv-20-provisioning-entry`): no `ch_pubkey_from_pem` call in any
  library source, with x509_ca.c excluded as the definition site.
  Semgrep-structural (`inv-20-pem-files-entry`): no call to any of the
  three `pem_files.h` calls in any library source, with pem_files.c
  excluded as the definition site; `inv20-pem-files-called-by-srv`
  adds one to `srv.c` and `test/lint-invariants.sh` objects. Semgrep-tripwire
  (`inv-20-no-time-calls`): calls to `time`, `clock_gettime`,
  `gettimeofday`, `localtime`, or `gmtime` in library sources,
  complementing `inv-2-freestanding`'s time.h include ban at the
  call level; test/timing_test.c calls `clock_gettime` legitimately and
  sits in the standard excludes.
- **Violation.** A PR compares an epoch date against a device clock
  the firmware cannot trust — the epoch is an ordering, not a time —
  or calls the verifier from a new site that skips the handshake's
  alert and wipe discipline.
- See [decisions: Trust model](decisions.md#trust-model).

### INV-21 — the stored epoch only moves forward, and only for an authenticated server

- **Claim.** Under the epoch callbacks, `ch_tls.epoch` never
  decreases within or across sessions, and it changes only after a
  handshake authenticates the peer.
- **Mechanism.** Two functions, deliberately split. `epoch_check`
  runs on the chain verdict and only rejects — below the stored epoch is
  `ALERT_CERTIFICATE_REVOKED`, not an allowed date or past
  `CH_EPOCH_BOUND` is `ALERT_BAD_CERTIFICATE` —
  because a CA-signed certificate is public and proves nothing
  about who presented it. Both live in `handshake_auth.c`.
  `hsa_epoch_commit` performs the one
  assignment and the one store, and `run` calls it after
  `expect_finished`, so CertificateVerify and Finished have already
  proved a real server is there. `ch_connect` refuses an epoch that
  storage cannot supply or that is not an allowed epoch.
- **Check.** `CH_ASSERT` — `hsa_epoch_commit` faults unless
  `expect_finished` already set `server_finished_ok`, so a commit
  moved earlier aborts before it can write, on every CA handshake,
  whether or not the epoch callbacks are configured. It is a runtime
  abort, not a compile error: the misplaced call still builds.
  `test_epoch_cfg` covers the config gates and asserts nothing
  persists at connect time; the e2e `ca-epoch-*` tests move a real
  device forward, then replay the pre-bump leaf and the pre-bump
  ticket against it and require both to fail — they cover the replay
  direction, not the commit point; the x509der harness proves the
  reader's value stays in range, which is what keeps the stored epoch
  plus the bound inside uint32.
  Not covered: an author who moves the commit and moves or duplicates
  the `server_finished_ok = 1` alongside it defeats the assert, and
  nothing checks the monotonicity comparison itself — inverting
  `h->leaf.epoch <= t->epoch` leaves the assert silent, and only the
  e2e `ca-epoch-equal` test objects.
- **Violation.** A PR moves the update back into `hsa_server_auth` for
  symmetry with the rejects, letting a replayed certificate advance
  a device's persistent state (`make test-invariants` runs this one,
  as `inv21-epoch-commit-in-server-auth`); or a build sets
  `CH_EPOCH_BOUND` outside the range the `_Static_assert` in cfg.h
  admits.
- See [decisions: Trust model](decisions.md#trust-model).

### INV-27 — the QUIC mode stays in files named quic*

- **Claim.** Every library source and header that only a `TRANSPORT=quic-nonblocking`
  build compiles is named `quic*`, and no other file in src/ is one. So
  `git ls-files 'quic*'` names every file the mode owns, and a reader
  sees where the QUIC code is without reading the build. Two lists in
  the Makefile hold the mode's text under other names, and a reader who
  wants all of it reads them too: `QUIC_SHARED`, the files both
  transports compile, and `QUIC_CONDITIONAL`, the shared files that
  carry a `#ifdef CH_TRANSPORT_QUIC_NONBLOCKING` arm. `handshake_flight.[ch]` is
  `QUIC_SHARED`: the QUIC mode adds it, both transports compile it, and
  it carries no prefix for that reason. `aes.[ch]` is
  `QUIC_CONDITIONAL`: a suite build compiles its cipher over every
  transport, and only a QUIC build compiles the entries that build the
  Initial and Retry keys and run header protection. The other AES and
  GCM sources a suite build compiles carry no prefix for the same
  reason, `aes_extern.c` among them: a `SUITE=aesgcm AES=extern` build
  compiles it over every transport. `quic_aes_soft.c` keeps the prefix:
  a `SUITE=aesgcm` build refuses it (INV-26), so only a QUIC build
  compiles it.
- **Mechanism.** The preprocessor decides, not a list. A file is
  QUIC-only when it declares nothing without `-DCH_TRANSPORT_QUIC_NONBLOCKING` and
  gains something with it. The mode's own files put their whole body
  inside one `#ifdef CH_TRANSPORT_QUIC_NONBLOCKING`, so a TCP build compiles them
  to nothing, includes included. The files both transports share fence
  their QUIC arms instead and still declare their TLS text.
  `handshake_flight.[ch]` holds the flight handlers both drivers call,
  so no protocol rule exists twice; giving it the prefix would claim a
  TCP build does not compile it, which is false. The AES and GCM sources
  guard their body on the transport or on `-DCH_SUITE_AES_GCM`, so the
  lint reads each one with the defines a suite build passes
  (`QUIC_EXTRA_DEFINES`), and a file a suite build compiles reads as
  shared.
- **Check.** Semgrep-tripwire grade (`make lint-quic-partition`,
  `tools/quic-partition.py`), and the mutants below measure it rather
  than claim it. The lint preprocesses every root `.c` and `.h` file
  twice, once without the transport define and once with it, and
  compares the two outputs against each other. Comparing each against
  empty instead would pass a QUIC-only declaration added to a file that
  already declares something, which is the likeliest way the partition
  breaks. `-fdirectives-only` keeps a macro the QUIC build does not
  define from reading as changed text, and the line markers keep a
  file's includes from answering for the file. It reports a `quic*`
  file that declares something without the define, a file outside the
  prefix that declares something only with it, a file that gains a
  transport arm and is in neither list, a `QUIC_CONDITIONAL` entry
  whose file has stopped carrying one, and a `quic*` file that `HDRS`
  does not name, which is how the formatter would stop reading it. It
  prints the counts it found, so no count is written down here. Three
  mutants in `test/violations/` require `test/lint-quic-partition.sh`
  to fail, and the fast tier runs all three: `inv27-quic-type-above-guard`
  writes a typedef above `quic_initial.h`'s transport guard,
  `inv27-quic-declaration-in-tls-header` adds a `ch_quic_` declaration
  to `tls.h` inside a transport arm, and `inv27-quic-include-above-guard`
  moves `quic_retry.h`'s `#include` lines above its guard.

  What it does not catch. It reads whole files, so a QUIC-only function
  inside a file both transports compile is invisible: a QUIC arm added
  to `session.c` passes, and review is what catches that. A file that
  gates its body on a `CH_QUIC_`-prefixed macro it does not define is
  reported as one the lint cannot judge rather than judged, because the
  lint defines `CH_TRANSPORT_QUIC_NONBLOCKING` and nothing else. And the rule is a
  naming rule: a determined author who writes the mode under other
  names defeats it, which is what the tripwire grade means
  (grade 6 of the scale at the top of this file).
- **Violation.** A PR adds `transport_keys.h`, a header only a QUIC
  build compiles, under a name without the prefix, and
  `git ls-files 'quic*'` stops naming every file the mode owns.
- See [decisions: Engineering](decisions.md#engineering).

### INV-28 — the tcp-nonblocking transport calls no I/O callback

- **Claim.** A `TRANSPORT=tcp-nonblocking` build calls neither
  `ch_cfg.send` nor `ch_cfg.recv`, in the handshake or after it, and each
  init call refuses a configuration that sets either. The caller feeds
  bytes in and takes bytes out: a client through `ch_tcp_in` and
  `ch_tcp_out`, a server through `ch_srv_tcp_in` and
  `ch_srv_cfg.on_record_out`. The alert of a handshake failure leaves the
  same way (INV-13). Once connected, `ch_read_in_place` opens the records
  the caller holds and writes the alert of its failure into the caller's
  `reply` (INV-73, docs/decisions.md 247), and `ch_seal_in_place`,
  `ch_close_out` and `ch_fail_out` seal into storage the caller passes
  (INV-74, docs/decisions.md 248). A KeyUpdate whose sender asked for an
  answer gets it from the next `ch_seal_in_place`, in its `side` (RFC 9846
  §4.7.3, INV-55). The peer's close_notify is no failure, and the peer's
  fatal alert fails the session with no alert written (INV-22). The
  `ch_read_in_place` that reads either writes nothing, and
  `ch_close_out` writes this side's close_notify, whenever the caller
  makes it. So a caller sees no record it did not ask for when the peer
  closes, aborts or asks for a KeyUpdate.
- **Mechanism.** The blocking driver is not in the object. `handshake.c`
  is filtered out by `TRANSPORT_FILTER`, `srv_handshake.c` by the server
  arm, and `tls.c` and `srv.c` guard their accept and connect calls out.
  What remains reaches the socket only through `srv_out.c`'s `emit`,
  whose tcp-nonblocking arm calls the caller's sink. The compatibility
  change_cipher_spec a server has to send a client that sent a
  legacy_session_id goes the same way, through `srv_out_record`; it
  went through `cfg.send` until colibri found it against Go's
  crypto/tls client. This is the invariant the
  mode exists for: a callback that blocks inside a completion-based
  event loop stalls every connection that loop holds, and there is no
  thread to park it on.
- **Check.** Each init call of both roles refuses a `cfg.send` and a
  `cfg.recv` (`test/tcp_nonblocking_loop_send.h` and
  `bin/srv_tcp_nonblocking_test`). After init the tests set a `send` on
  the session's own copy of `cfg` that fails the run if any call reaches
  it, so the claim is measured rather than argued.
  `test/violations/srv-tcp-nonblocking-out-blocks-the-caller.violation`
  makes `emit` send instead of pushing and requires that binary to fail.
  `test/violations/inv28-srv-ccs-through-cfg-send.violation` sends the
  change_cipher_spec through `cfg.send`, and the binary's hello with a
  32-byte legacy_session_id catches it. `bin/tcp_nonblocking_loop_test`
  measures both drivers at once: it runs this tree's client driver
  against this tree's server driver in one process, over the pinned auth
  mode, and counts the socket calls of both. A whole handshake completes
  in two rounds with none. That is also the only place the two drivers
  meet -- `bin/srv_tcp_nonblocking_test` reads the server's records and
  never hands them to a client -- so a server flight the client refuses
  fails in `check` rather than in an interop run.
  `test/violations/record-in-waits-for-the-rest.violation` is the client's
  mirror of the server mutant above: it makes `ch_tcp_in` call
  `cfg.recv` to wait for the rest of a message, which still completes
  the handshake, and requires that binary to fail.
  `bin/tlsclient_tcp_nonblocking` still covers the client against a real
  server in `check-slow`.
  `bin/tcp_nonblocking_loop_test` also counts each end's sends after the
  handshake, which are the caller's own sends of the records the calls
  wrote (`test/tcp_nonblocking_close_tests.h`): none while the peer's
  close_notify is read, whose `ch_read_in_place` writes nothing into
  `reply`, one for each record a seal wrote, and one for `ch_close_out`.
  `test/violations/inv22-read-answers-close-notify.violation` makes
  that read seal a close_notify into `reply` and requires the binary to
  fail. `inv28-tcp-init-takes-a-send` and `inv28-srv-tcp-init-takes-a-send`
  let each init take a `cfg.send`, and the binary fails on each.
  `test/tcp_nonblocking_record_end_tests.h` has the connected server read
  KeyUpdates that ask for an answer, one record a call, and requires each
  read to write nothing; `inv28-read-answers-key-update` answers inside
  the read again, and the binary fails.

  That is the behavioral half, that neither driver calls a callback. The
  mechanism half, that a tcp-nonblocking object holds no blocking driver to
  call one with, carries its own mutant:
  `inv28-webpki-connect-unguarded` deletes the `#ifndef
  CH_TRANSPORT_TCP_NONBLOCKING` around the webpki `ch_connect` and requires
  `test/lib-check-webpki-tcp-nonblocking.sh` to fail, because the compiled call
  imports the `ch_handshake` this variant does not compile
  ([171](https://github.com/c4milo/chapulin/issues/171)). That build is
  the only client object with `ch_tcp_init` and no `ch_connect`, so
  no other build reports it. The transport also declares no
  `io_send_all`, `tlsi_send_alert`, `tlsi_fail`, `ch_write`,
  `ch_write_parts`, `ch_close` or `ch_fail` (`io.h`, `session.h`,
  `tls.h`), so a call that would send through `cfg.send` fails to
  compile.
- **Violation.** A PR adds a `recv` call to a tcp-nonblocking step so the
  driver can wait for the rest of a message, routes one message of the
  server's flight through `cfg.send` because it is small, or brings back a
  connected write that sends.
- See [decisions: Engineering](decisions.md#engineering).

### INV-29 — the key log is the only way a secret leaves, and it names the right connection

- **Claim.** A `KEYLOG=on` build hands each of the four traffic secrets
  to `ch_keylog` once per handshake, at its suite's hash length, filed
  under the ClientHello's random, and both ends of one connection log the same random and the
  same secret under each label. No other path gives a secret to the
  caller. A device client cannot be built with it.
- **Mechanism.** Four calls, one per secret, at the two places
  `ks_handshake` and `ks_master` run in `handshake_flight.c` and
  `srv_flight.c`, which every driver reaches, tcp-blocking, tcp-nonblocking and QUIC
  alike. Each role copies the random into `handshake_state.client_random`
  before it loses the original: the client before the key exchange
  wipes `h->random`, the server from the parsed hello. `keylog.h` and
  the Makefile refuse `CH_KEYLOG` without a server role or
  `TRUST=webpki`.
- **Check.** `bin/tcp_nonblocking_loop_test` runs both ends in one process and
  requires eight rows, one per label per end, with one random and one
  secret per label across the two, and no zero secret. It also requires
  a client that refused CertificateVerify to have logged its handshake
  secrets and no application secret.
  `test/violations/keylog-random-after-the-wipe.violation` restores the
  first build's bug, logging the random after the wipe, and requires
  that binary to fail.
- **Violation.** A PR logs a secret the format has no label for, logs
  from a driver rather than from the handler that derived the secret, or
  reads the random at a point where one role has already wiped it.
- This is not an exception to INV-17. The wipes still run; the key log
  hands a secret out before its wipe, and only in a build that asked.
- See [decisions: Engineering](decisions.md#engineering), entry 44.

### INV-7 — no negotiation

- **Claim.** One cipher suite and one TLS version, 1.3, per build, and in
  the raw and ca modes one group and one signature algorithm. A
  `TRANSPORT=quic-nonblocking` build's QUIC version is the caller's value,
  like the encryption level: every packet call takes the version of the
  packet beside its level, and chapulin chooses neither (decisions.md 79).
  It derives the keys of the versions `quic_version_derived` admits,
  version 1 and version 2; it refuses an original version it does not
  derive, a packet in a version its level does not admit, and a Retry in
  any version but the original, and a client switches to the other version
  once, before the server's first CRYPTO byte. A server's caller chooses
  the negotiated version once, through `ch_srv_cfg.choose_version`, after
  the first ClientHello's transport parameters and before anything is
  selected or sent, and an answer the build does not derive fails the
  session. The client offers
  exactly one of everything; the server takes it or the handshake fails
  closed. The host-side `TRUST=webpki` mode offers several signature
  schemes (decisions.md 36), several application protocols (37), two
  groups with a key share for each and secp256r1 listed after them with
  none (39, 53, 63), under `SUITE=aesgcm`
  three cipher suites (45, 58, 80), and in a resuming hello the ticket and the
  certificate path beside it (55), so the server may resume or
  authenticate with its chain in the same connection. The three suites
  go in the build's order, AES-256-GCM, AES-128-GCM, then ChaCha20 in a
  host object whose caller sets `CH_CPU_CONSTANT_TIME_AES`, ChaCha20 alone
  in a host object without that bit, and ChaCha20, AES-128-GCM, then
  AES-256-GCM on `AES=extern`, or in the caller's
  `ch_cfg.cipher_suites`, which names 1 to 3 suites the build holds,
  none twice. There a ServerHello selects either shared
  group, or the hybrid alone under `ch_cfg.require_pq`, and a
  HelloRetryRequest may ask for a cookie, for secp256r1, or for both; after
  a retry that names secp256r1 the ServerHello must select it. It carries
  a suite the hello listed, and the same one as a retry before it. A
  server role selects rather than offers, and its group order is fixed
  (decisions.md 54, 63, 179): ML-KEM-1024 whenever the client lists it,
  X25519MLKEM768 when the client lists the hybrid and not ML-KEM-1024,
  x25519 when the client lists x25519 and neither ML-KEM group, secp256r1
  only when the client lists none of the others, and a HelloRetryRequest
  that names the group when the hello carried no share for it, so a hello
  that lists the hybrid and shares x25519 alone is asked for the hybrid
  rather than answered over x25519. A server's caller may name a set of
  the groups it holds, `ch_srv_cfg.groups` (decisions.md 260): the server
  then selects among those alone, in the same order, and a group the set
  leaves out counts as one the client did not list. Every init call
  refuses a list of no entry, one longer than the build's groups, one that
  names a group the build does not hold, and a count without its list. A
  retried hello whose cookie names a group the set leaves out is refused.
  A `PROFILE=cnsa2` server holds ML-KEM-1024 alone. A server's signature scheme order is fixed too: in
  a host object mldsa87 whenever the client lists it and the mldsa87 slot
  is provisioned, then ecdsa_secp256r1_sha256, then rsa_pss_rsae_sha256,
  each only for a provisioned slot (decisions.md 180). Its suite order is the one its build's client
  offers in, and it selects the first of them the client listed, or the
  first of `ch_srv_cfg.cipher_suites` when the caller names an order
  (decisions.md 58, 80). It never selects a suite the client did not
  list. A host session without `CH_CPU_CONSTANT_TIME_AES` holds ChaCha20
  alone: its client offers no AES-GCM suite, and its server selects none,
  from a default order or from a retry cookie (decisions.md 81 and 89).
- **Mechanism.** Absence of selection code; the TRUST build flag picks
  the sigalg of a raw or ca build at compile time, never at runtime.
  The QUIC version rules sit in two places: `quic_version.h`'s
  `quic_version_derived`, which `ch_quic_init`, `ch_srv_quic_init`,
  `ch_quic_switch_version`, `ch_srv_quic_retry_tag` and the Initial and
  Retry derivations ask, and `quic.c`'s `version_ok`, which the three
  packet calls ask before they read a byte: the negotiated version at every
  level, and the original one at the Initial level too. The server's
  choice is `srv_quic.c`'s `choose_version`, which asks
  `quic_version_derived` of the caller's answer, and `step_client_hello`
  is its one call site, between `take_transport_params` and `srv_select`.
  The two-group offer is the `CH_KEX_TWO_GROUPS` arms of
  `handshake_message.c`, `handshake_parser.c` and `handshake_flight.c`,
  with `handshake_groups.c`. A raw or ca parser refuses a
  HelloRetryRequest that names a group, and the webpki parser refuses one
  that names any group but secp256r1; `hsg_selected_group_ok` holds the
  ServerHello to the group of a share the hello it answers carried. The
  three-suite offer is the `CH_CLIENT_AES_SUITES`
  arms of `handshake_message.c` and `handshake_parser.c`: the hello
  writes the suites `hs_offered_suites` names, the caller's list or
  `suite.h`'s `suite_default_order`, `webpki_cfg.c` holds the caller's
  list to the build's suites, and `hsf_read_server_hello` holds a retry
  or a ServerHello to the listed ones (`hs_suite_offered`).
  `handshake_state.suite` records the suite a retry or ServerHello
  named. The server's choice is `srv_first_offered_suite` in `suite.h`,
  which walks the server's order, `suite_default_order` unless the
  caller names one, and takes the first suite the parsed
  offer holds, and `srv_parse_client_hello` reads `cipher_suites` once.
  `SUITE_AES_FIRST` in `suite.h` marks the build whose default order puts
  AES-256-GCM first; the build's defines decide it, and nothing probes
  the CPU at run time. The resuming offer is the `CH_TRUST_WEBPKI` arm of
  `handshake_message.c`, which writes `signature_algorithms` and
  `server_certificate_type` in every hello and `pre_shared_key` last,
  and a raw or ca hello offers a ticket alone.
- **Check.** The differential (`inv07-second-cipher-suite.violation`)
  and handshake_sequence assert the reject on any ServerHello that picks
  another suite or group. The QUIC version rules are tested through the
  public calls: `bin/quic_driver_test` (`test/quic_version_tests.h`)
  refuses 0, the values beside version 1 and version 2 and a version RFC
  9000 reserves at init, at the switch, at each packet call at the Initial
  and the Handshake level and at `ch_quic_retry_ok`, and opens an Initial
  packet in the original version. It switches a version 1 client to
  version 2 and opens the server Initial packet RFC 9369 Appendix A.3
  prints, holds each Handshake key to the one version 2's labels derive,
  and refuses the switch after one server byte, after the ServerHello
  step with the receive buffer empty, on a failed session and a second
  time; `bin/srv_quic_test` and `bin/srv_quic_both_test`
  (`test/srv_quic_version_tests.h`) refuse the underived versions at
  `ch_srv_quic_init` and `ch_srv_quic_retry_tag`, start a session in
  either derived version, and refuse a server session's switch. They hold
  `choose_version` to one call after the transport parameters and before
  any byte goes out, in each direction and for the original version; a
  NULL callback to the original version; each underived answer to
  `CH_EIO` with internal_error and nothing sent; a hello the selection
  then refuses to a choice all the same; and ngtcp2's recorded retry
  round to one call, a retry only a client switched to version 2 opens,
  and a Handshake level that admits version 2 alone.
  `bin/quic_loop_test` refuses a 1-RTT packet in the other version at both
  ends, and runs whole handshakes in version 2 with a key update at each
  end: one that starts there, and one packet by packet between a version 1
  client and a server that chooses version 2, which switches the client on
  the Version field of the server's first Initial packet; a client that
  does not switch opens none of that server's packets
  (`test/quic_loop_version.h`);
  and `bin/quic_test` refuses the underived versions at the two Initial
  derivations and the Retry tag, and holds version 2's salt, labels,
  Retry key and nonce to RFC 9369 Appendix A. The `quic_driver` harness
  proves the refusals over any saved version and any version a caller
  passes, the switch's six conditions and its one success included, and
  the `quic_initial`, `quic_retry`, `quic_step` and `quic_config_webpki`
  harnesses prove their files' share. Twenty-eight `inv07-quic-` and
  `inv07-srv-quic-` violations each drop one rule or swap one version 2
  value for version 1's, and a test fails on each: the switch's server,
  failed-session, second-switch, server-byte and ServerHello conditions,
  the Initial level's original version, the Handshake keys, the 1-RTT
  keys and the key update under the negotiated version, version 2's
  salt, labels, key update label, Retry key and Retry nonce, and the
  server's choice made after `srv_select`, made again for the retried
  hello and taken unchecked among them.
  `bin/webpki_session_test` drives the
  two-group offer against a mock server, and four mutants require it to
  fail: a hello that lists x25519 without its share, a parser that takes
  a retry naming a shared group, and `require_pq` keeping x25519 in the
  hello or taking a ServerHello that selects it. Three more guard the
  third group: `inv07-first-hello-shares-p256` sends a secp256r1 share in
  the first hello, `inv07-require-pq-lists-secp256r1` keeps secp256r1 in a
  `require_pq` hello, and `inv07-retry-names-shared-group` now takes a
  retry naming x25519 as one naming secp256r1; `bin/webpki_session_test`
  fails on each. `key_share_webpki` proves the parser's x25519 and
  secp256r1 shapes beside the hybrid one, and its retry shape, and the
  `handshake_groups` harness proves which group a ServerHello may select
  before and after a retry.
  `bin/webpki_session_aes` drives the three-suite offer, and two mutants
  require it to fail: a parser that takes `TLS_AES_128_CCM_SHA256`, and
  a ServerHello whose suite differs from the retry's. `srv_select_suite`
  proves the server's walk over every offer and every order of up to
  three code points: the suite it names is offered, held, in the order,
  and the first such. `inv07-srv-selects-unoffered-suite` takes the
  first suite of the order whether or not the client listed it, and
  `bin/srv_flight_test_aes` fails on it; `bin/webpki_loop_aes` feeds the
  server h3spec's offer, `TLS_AES_256_GCM_SHA384`,
  `TLS_AES_128_GCM_SHA256` and `TLS_AES_128_CCM_SHA256`, and requires
  AES-256-GCM, and `bin/webpki_loop_aes_extern` requires AES-128-GCM.
  The two orders (decisions.md 80): `bin/webpki_session_test`,
  `bin/webpki_session_aes` and `bin/webpki_session_aes_extern` hold the
  hello's cipher_suites bytes to each build's default, and
  `test/webpki_loop_order.h` feeds the server a hello that lists the
  three suites in each of their six orders, in the three webpki loop
  builds, and requires the first suite of the server's default order.
  The caller's list meets each rule at its edge in
  `bin/webpki_session_aes`, `bin/webpki_loop_aes` and
  `bin/quic_loop_aes`: one, two and three suites are offered as listed,
  and a fourth entry, an unheld code point, a repeat and a count without
  its list are `CH_EINVAL`; a ServerHello or a retry that names a suite
  the list left out is illegal_parameter. `hello_build_suite` proves the
  builder over every list shape, and `quic_config_webpki_suite` proves
  that `ch_quic_init` takes a list only in the shape webpki_cfg.h states.
  Eight mutants require a test to fail:
  `inv07-client-default-order-chacha-first`,
  `inv07-srv-default-order-chacha-first`,
  `inv07-extern-default-order-aes-first`,
  `inv07-default-order-aes128-first`,
  `inv07-client-list-admits-unheld-suite`,
  `inv07-client-list-admits-repeat`, `inv07-client-offer-ignores-list`
  and `inv07-client-takes-unlisted-suite`. `test/e2e.sh` has OpenSSL's
  `s_server` select AES-256-GCM from the host client, ChaCha20 from
  the `AES=extern` one and AES-128-GCM from either under
  `WEBPKI_SUITES=1301,1303`, and has this tree's server select its own
  first suite from an `s_client` that lists AES-128-GCM first.
  `handshake_parser_suite` proves an accepted message carries an
  offered suite. `bin/webpki_resume_test`'s mock server refuses a hello
  with no `signature_algorithms` with handshake_failure, as dns.google
  did when cocuyo measured it on 2026-09-24, and
  `inv07-webpki-resume-hello-drops-schemes` requires the test to fail
  when the resuming hello drops the schemes; `test/session_cfg_tests.h`
  holds the raw and ca resuming hello to the bytes it had before entry
  55, by digest, in `bin/unit`, `bin/unit_ca` and `bin/unit_pq`. The server's order is `srv_kex_group`'s, which the
  `srv_kex` harness proves over every groups and shares pair a parsed
  hello can report, and `bin/srv_flight_test` drives each row of it.
  `inv07-srv-x25519-despite-hybrid-share` takes x25519 whenever the
  client shared it, `inv07-srv-skips-hybrid-retry` answers over the
  x25519 share instead of asking for the hybrid, and
  `inv07-srv-p256-before-x25519` prefers secp256r1 to x25519; the test
  fails on each. In a host server object, which holds secp521r1 after
  them (docs/decisions.md 261), `inv07-srv-p521-before-p256` prefers
  secp521r1 to secp256r1, and `bin/srv_flight_test_aes` fails on it. The caller's set is `srv.c`'s `groups_ok`, which every
  init call runs, `srv_kex_begin`, which writes `groups_excluded` from
  the list once, `srv_kex_group`, which reads those bits beside the
  hello, and `srv_check_retry_hello`, which holds a cookie's group to
  them. The `srv_kex` harness proves the choice over every set and the
  bits from every list `srv_config_ok` admits, and the `srv_accept`
  harnesses prove that a flight runs only under a list that meets the
  rules. `bin/srv_flight_test`, `bin/srv_tcp_nonblocking_test`,
  `bin/cnsa2_server_test` and `test/e2e.sh` drive the set, and the test
  fails on each of `inv07-srv-group-set-ignored`,
  `inv07-srv-cookie-group-outside-the-set`, `inv07-srv-group-list-unread`,
  `inv07-srv-group-not-held-taken`, `inv07-srv-group-list-too-long-taken`,
  `inv07-srv-group-count-without-list` and
  `inv07-srv-empty-group-list-taken`. `bin/tcp_nonblocking_loop_test` feeds this tree's
  tcp-nonblocking server hand-written hellos that list secp256r1 alone
  and beside x25519. `test/e2e.sh` runs the same rows against OpenSSL's
  `s_client`, and the webpki client against an OpenSSL server that holds
  P-256 alone. The server's scheme order is `srv_select_sigalg`'s, which
  `bin/srv_mldsa_identity_test` and `test/e2e.sh` drive row by row;
  `inv07-srv-ecdsa-before-mldsa87` asks about ECDSA first, and the test
  fails. The one group of a raw or ca client is X25519MLKEM768 when the
  command line names no `KEX` (docs/decisions.md 291).
  `lint-trust-separation`'s first `TRUST=raw-rsa` row requires the ML-KEM
  sources and `-DCH_KEX_PQ`, and fails on `inv07-kex-default-x25519`.
- **Violation.** A PR accepts a second cipher suite value in
  ServerHello and downgrade surface exists again, takes back a suite
  the caller's `ch_cfg.cipher_suites` left out of the hello, lets a
  QUIC packet call admit a packet in a version its level does not admit,
  or lets a server's version choice come after the selection or go
  unchecked.
- See [decisions: Protocol surface](decisions.md#protocol-surface).

### INV-8 — no legacy protocol

- **Claim.** No TLS 1.2, no renegotiation, no compression, no 0-RTT.
  SHA-1 serves no TLS path: a `DNSSEC=on` object holds it for NSEC3
  owner-name hashes and DS digests of type 1 alone, and `dnssec.c` is its
  one caller (docs/decisions.md 169).
- **Mechanism.** Absence; the supported_versions extension pins 1.3
  and the parser rejects everything else.
- **Check.** Convention plus handshake_strict negative cases.
  Semgrep-structural for SHA-1 (`inv-8-sha1-dnssec-only`): a `sha1_`
  call outside `sha1.c` and `dnssec.c` fails `make lint-invariants`.
- **Violation.** A PR handles a 1.2 alert "gracefully" instead of
  failing closed.
- See [decisions: Protocol surface](decisions.md#protocol-surface).

### INV-9 — no padding sent

- **Claim.** chapulin never emits record padding; the padding strip
  on receive is the only padding code.
- **Mechanism.** Absence of a padding writer; `rec_seal` appends
  content type and tag only.
- **Check.** Convention; the RFC 8448 byte-identical replays would
  move on any added byte. `rec_seal` copies the plaintext with one
  `memmove`, and `rec-seal-copy-short` copies a byte less and requires
  `bin/aes_suite_test`, which seals the published records through it, to
  fail. `ch_write_parts` copies a data record's plaintext into place
  itself, and `rec_seal` then moves nothing. `inv09-write-parts-offset-kept`
  skips the start of a part, and `bin/unit`, which compares the wire
  bytes with `ch_write`'s, fails.
- **Violation.** A PR pads for traffic-analysis resistance and the
  SRAM and replay-vector numbers quietly change.
- See [decisions: Protocol surface](decisions.md#protocol-surface).

## Structural arithmetic

### INV-10 — nonce discipline

- **Claim.** Nonce = static IV xor sequence number; the counter is
  monotonic, wrap-guarded, reset only by rekey; KeyUpdate epochs are
  capped at 2^48−1. An AES-GCM write key seals at most
  `REC_AES_GCM_RECORDS_MAX` records, 2^24, counted whatever their size,
  and the last of them is the KeyUpdate that retires it (RFC 9846 §5.5,
  `rfc9846.txt:3743-3753`; docs/decisions.md 78). A key at that ceiling
  after 2^48−1 KeyUpdates fails its session. ChaCha20-Poly1305 has no
  ceiling but the wrap.
- **Mechanism.** Structural arithmetic in `record.c`;
  `rec_dir_update` is the only reset; the epoch cap is
  `HSPOST_SEND_EPOCHS_MAX`, which `handle_key_update` and `ch_write`
  both read: a request read at the cap gets no answer. `rec_seal`
  refuses an AES-GCM record at or past the ceiling, beside the wrap.
  `ch_write` (`tls_write.c`) reads `records_before_key_update` before
  each record it seals, and when an AES-GCM key has no data record left,
  or an answer to the peer's request is pending (INV-55),
  `key_update_before_record` sends one KeyUpdate through
  `hspost_send_key_update`, which seals, sends and rekeys, or fails the
  session with internal_error and `CH_ECAP` when the cap is spent. At
  the ceiling that KeyUpdate takes the key's last sequence number, and
  a pending answer sent earlier leaves the next key at sequence number 0.
  Every other record sealed under an application write key is a single
  one that takes at most that last sequence number.
- **Check.** CBMC (record and handshake_post harnesses cover the guards);
  Lean theorem (`Spec.Record.nonce_inj`): distinct sequence numbers
  below 2^64 give distinct nonces, so a repeat needs a repeated
  counter, not a colliding construction — the counter half stays with
  the mechanisms below; semgrep-structural
  (`inv-10-seq-reset-only-in-record`): no `.seq = 0` assignment
  outside record.c. The ceiling:
  - CBMC: `record_suite` proves that `rec_seal` refuses the wrap and an
    AES-GCM record at or past the ceiling and nothing else, at any
    sequence number; `writable_len_suite` proves, at its bound, that
    `ch_write` seals no data record at an AES-GCM key's last sequence
    number and leaves the key with that last sequence number free. It
    sends a KeyUpdate at that last sequence number or for a pending answer
    (INV-55), and at no other time, so under ChaCha20-Poly1305 for an
    pending answer alone. It seals no data record while an answer is pending.
  - Tests: `test/key_limit_cases.h` runs in `bin/tcp_blocking_key_limit`,
    `bin/webpki_loop_aes` and `bin/webpki_loop_aes_extern`. Under both
    AES-GCM suites each end of a connection writes across the ceiling
    while the peer reads on, one write of three records sends one
    KeyUpdate, and at the cap the write fails; ChaCha20 sends none at the
    same sequence numbers. An answer pending at the ceiling goes out as the
    one KeyUpdate there, and one pending three records before it goes out
    first, with no second KeyUpdate in that write. `bin/aes_suite_test` holds `rec_seal`'s
    refusal to its exact boundary. `test/zig-consumer/loop_key_limit.zig`
    has each end write across the ceiling through the Zig API (INV-36).
  - Violations: `inv10-aes-gcm-ceiling-no-key-update`,
    `inv10-aes-gcm-ceiling-rekey-unsent`, `inv10-seal-rekey-unsent`,
    `inv10-aes-gcm-ceiling-one-record-late`,
    `inv10-aes-gcm-ceiling-past-epoch-cap`,
    `inv10-chacha-under-aes-gcm-ceiling` and
    `inv10-aes-gcm-seal-past-ceiling`.
  - The count of records a key has left, up to 2^24 - 1, sits in a
    `size_t`, so `ct.h` refuses any build whose `size_t` has fewer than
    32 bits. `test/size-floor.sh`, run by `make lint-size-floor`, requires
    `ct.h` to stop compiling for msp430, whose `size_t` is 16 bits, and to
    compile for armv7m. `inv10-size-t-floor-dropped` removes the refusal,
    and the script objects.
- **Violation.** A PR resets a sequence counter from the handshake
  layer to "fix" a desync, and a nonce repeats under one key. Or it
  moves an AES-GCM write key to its next key at the ceiling without the
  KeyUpdate, and the peer cannot open the next record.
- See [decisions: Cryptography](decisions.md#cryptography).

### INV-11 — transcript and secret schedule

- **Claim.** A message joins the transcript only after acceptance,
  and secrets snapshot at exactly the RFC-defined points.
- **Mechanism.** Structural: the hash update sits after the parse
  returns success; the key-schedule calls sit at fixed places in
  `run()`.
- **Check.** Structural arithmetic; the RFC 8448 replays pin the
  resulting secrets byte-for-byte. In a `-DCH_SUITE_AES_GCM` build every
  handshake site that keys a direction passes the suite the ServerHello
  named, through `REC_DIR_INIT_SUITE`, and `rec_dir_update` keeps the
  direction's suite. `inv11-srv-keys-chacha-after-aes.violation` keys the
  server's handshake directions with ChaCha20 after it chose AES-GCM,
  and `inv11-key-update-drops-suite.violation` rekeys through
  `rec_dir_init`; `bin/srv_flight_test_aes` and `bin/aes_suite_test`
  each open the result under a reader keyed on its own. The schedule runs
  at the hash of the suite the ServerHello named, SHA-384 for
  `TLS_AES_256_GCM_SHA384` (decisions.md 58), and five mutants hold that:
  `inv11-hkdf-sha384-arm-runs-sha256` runs HKDF's SHA-384 arm on
  SHA-256 (`bin/hkdf384_test`), `inv11-record-key-update-sha256` runs
  "traffic upd" at `SHA256_LEN` (`bin/aes_suite_test`),
  `inv11-client-retry-transcript-sha256` writes the retry's synthetic
  message at `SHA256_LEN` and `inv11-client-psk-hash-unchecked` takes a
  PSK under a suite of another hash (`bin/webpki_session_aes`), and
  `inv11-srv-ticket-any-hash` resumes a ticket under a suite of another
  hash (`bin/webpki_loop_aes`). After its ServerHello a server updates
  the selected hash alone (decisions.md 146).
  `inv11-transcript-selected-updates-sha256` feeds SHA-256 too
  (`bin/hkdf384_test`), and `inv11-srv-transcript-selected-wrong-hash`
  feeds a SHA-384 session's CertificateVerify to SHA-256
  (`bin/webpki_loop_aes`). `transcript384` proves the transcript's
  two hashes, the update after a selection and the retry's restart. The schedule
  rests on HMAC-SHA-256 and HMAC-SHA-384, which the Wycheproof suite checks directly, and
  `bin/unit` pins its key-length boundary: a 64-byte key used as it is
  and a 65-byte key hashed first (RFC 2104 §2).
  `hmac-key-block-boundary.violation` and
  `hmac-key-over-block-unhashed.violation` move that boundary one byte
  each way. A server that ran X25519MLKEM768 extracts the handshake
  secret from the ML-KEM shared secret and then the x25519 one, RFC
  10024's order; the `srv_kex` harness proves where each half lands, and
  `inv11-srv-hybrid-halves-swapped.violation` swaps them, which
  `bin/srv_flight_test` catches by deriving the client's keys from the
  ServerHello's own bytes. A PSK binder covers every byte of the hello
  before its binders list, so `pre_shared_key` is the last extension
  (RFC 9846 §4.3.11). That is tested and not proved: `bin/unit` and
  `bin/webpki_session_test` read the extension order of a built hello,
  and `inv11-webpki-psk-not-last` requires `bin/webpki_resume_test`,
  whose mock checks every binder it reads, to fail when the webpki
  certificate path is written after the ticket.
- **Violation.** A PR hashes a message before validating it, and a
  rejected message influences derived keys.
- See [decisions: Assurance](decisions.md#assurance).

### INV-12 — TX and RX share no memory

- **Claim.** Send and receive directions share no buffers or key
  state.
- **Mechanism.** Structural: `rec_dir` is per-direction; `t->tx` and
  the receive buffer are distinct objects.
- **Check.** Structural arithmetic; CBMC's pointer checks would flag
  an aliased write in the harnessed paths.
- **Violation.** A PR reuses the receive buffer to build an outgoing
  message mid-handshake and a compaction step corrupts it.
- See [decisions: Memory and runtime](decisions.md#memory-and-runtime).

### INV-38 — a record is never larger than either end allows

- **Claim.** A record this endpoint sends carries at most the smaller
  of `CH_TX_PT` and the plaintext the peer's `record_size_limit`
  allows. A record it receives fits the buffer its own
  `record_size_limit` advertised, or it is refused, never truncated. A
  server's EncryptedExtensions carries its own `record_size_limit` only
  when the ClientHello carried one, because RFC 9846 §4.3 forbids an
  extension response the client did not ask for (rfc9846.txt:1582-1587).
  `CH_TX_PT` is 512 unless the build raises it with `TX_RECORD`. Every
  build refuses a value below 512 or above 2^14, the most plaintext RFC
  9846 §5.1 lets one record carry, and a `TRANSPORT=quic-nonblocking`
  build, which seals no TLS record, refuses any value but 512
  (docs/decisions.md 71). A caller that sizes its own buffers asks C
  rather than restating the rule (docs/decisions.md 72):
  `ch_writable_len` returns the most plaintext one `ch_write` sends in
  `cap` bytes of records, the KeyUpdate record `ch_write` sends at an
  AES-GCM write key's ceiling or for a pending answer included (INV-10,
  INV-55); `ch_tcp_whole_len`
  answers where the record at the front of the caller's bytes ends, and
  `REC_HDR` for a length field above 2^14 + 256, which no peer may send;
  `ch_tcp_record_len` answers that record's length from its header alone,
  with the same `REC_HDR` (docs/decisions.md 294); and
  `CH_ALERT_RECORD_LEN` and `CH_KEY_UPDATE_RECORD_LEN` are the wire
  lengths of one sealed alert record and one sealed KeyUpdate record, 24
  and 27 bytes.
- **Mechanism.**
  - The range: `cfg.h` asserts 512 to 16384, `session.h` asserts 512
    in a QUIC build, and the Makefile's and `build.zig`'s `TX_RECORD`
    refuse the same values.
  - The staging array: `session.h` sizes `ch_tls.tx` (`CH_TX_STAGE`) to
    the larger of the build's largest hello and one sealed record of
    `CH_TX_PT` bytes, and asserts that it holds `CH_TX_PT + 1 +
    AEAD_TAG`. A tcp-nonblocking build stages its handshake alone, so its
    array holds the hello, and its protected handshake records carry at
    most `CH_TX_HANDSHAKE_PT` bytes, `CH_TX_PT` or what the array holds of
    one record where that is less, which `session.h` asserts is 512 or
    more (docs/decisions.md 248).
  - The send limit: `peer_limit` starts at `CH_TX_PT` in `handshake.c`,
    `srv_handshake.c` and both tcp-nonblocking drivers. The client's
    `parse_record_size_limit` (`handshake_parser_ee.c`) and the server's
    `read_record_size_limit` (`srv_parser_ext.c`) lower it to the
    peer's value less the content-type byte, never raise it, and refuse
    a value under 64 (RFC 8449 §4).
  - The writers: `ch_write_parts` (`tls_write.c`), which `ch_write`
    calls over one part, `ch_seal_in_place` (`tcp_seal.c`) and the
    server's `srv_out_limit` (`srv_out.c`) cut every write at the smaller
    of `peer_limit` and `CH_TX_PT`, and a tcp-nonblocking server's
    handshake records at the smaller of `peer_limit` and
    `CH_TX_HANDSHAKE_PT`.
    `ch_write_parts` fills each record to that limit across the parts it
    crosses (docs/decisions.md 167). The server's Certificate writer,
    `srv_frag`, holds `SRV_FRAG_MAX` (512) bytes whatever `CH_TX_PT` is,
    so a raised `CH_TX_PT` adds nothing to the handshake's stack (INV-19).
  - The framing calls: `ch_write`, `ch_seal_in_place` and
    `ch_writable_len` read the send limit through one helper,
    `record_plaintext_max` (`tls_write_rules.h`), and
    the KeyUpdate that falls due, at the AES-GCM ceiling or for a pending
    answer, through another, `records_before_key_update`.
    `ch_writable_len` counts `REC_OVERHEAD` per record, the length
    `rec_seal` adds, and `CH_KEY_UPDATE_RECORD_LEN` once when the write
    it sizes sends a KeyUpdate; it counts no second KeyUpdate, so under
    AES-GCM the value it returns stops at the records the key has left and
    `REC_AES_GCM_RECORDS_MAX - 1` more (`records_per_key`, tls.h). In a
    tcp-nonblocking build `ch_writable_len` is `writable_len_in_place`,
    which counts no KeyUpdate record, because `ch_seal_in_place` writes it
    into `side`, and stops at `REC_AES_GCM_RECORDS_MAX - 1` records under
    AES-GCM.
    `ch_tcp_record_len` (`tcp_nonblocking_frame.c`) reads the length
    field through the `rbuf` reader, and `ch_tcp_whole_len` answers from
    it. `tls_write.c` asserts the two record
    lengths are 24 and 27.
  - The receive limit: each role advertises its buffer's space after the
    record header and the tag, capped at 2^14 + 1, in `handshake.c`,
    `srv_handshake.c` and both tcp-nonblocking drivers; a QUIC build
    sends none. A record the buffer cannot hold is refused:
    `io_read_record` returns `CH_ECAP`, and the tcp-nonblocking
    handshake drivers send record_overflow. `io_read_record` sends
    record_overflow for a record longer than all of `cfg.buf` once
    `ch_tls.limit_sent` is set, because that record is over this side's
    limit (RFC 8449 §4). Before then it sends internal_error: a server
    whose client offered no `record_size_limit` sent none, so the record
    is legal and this side cannot hold it. A record that fits `cfg.buf`
    but not the buffer behind a message in part keeps its caller's alert.
    Both client drivers set `limit_sent` with the ClientHello, and
    `srv_send_encrypted_extensions` sets it when the
    EncryptedExtensions carries the limit
    ([209](https://github.com/c4milo/chapulin/issues/209),
    docs/decisions.md 166).
  - The body limits: `rec_body_max` (`record.h`) allows a protected
    record 2^14 + 1 bytes of TLSInnerPlaintext and the 16-byte tag
    (RFC 9846 §5.4), and a record in the clear 2^14 bytes (§5.1). A
    longer body is refused with record_overflow before the AEAD runs.
    That also covers §5.2's 2^14 + 256. `io_read_record` returns
    `CH_EPROTO` and writes the alert, and its three callers send it:
    `hsr_fetch_record`, `drain_run` and `ch_read`'s
    `dispatch_one_record`
    ([207](https://github.com/c4milo/chapulin/issues/207)). The two
    tcp-nonblocking handshake framers refuse the same lengths.
- **Check.** Type system for the range and the staging array: a value
  outside it does not compile. Tests and mutants for the rest:
  - `test/tx-record-builds.sh` compiles the headers at 511, 512, 16384
    and 16385 and under QUIC, and runs the same values through make and
    `build.zig`. `inv38-tx-record-past-2-14`,
    `inv38-tx-record-quic-accepted`,
    `inv38-tx-record-makefile-quic-accepted` and
    `inv36-zig-build-tx-record-past-2-14` require it to fail.
  - `bin/webpki_loop_tx_record` sends `CH_TX_PT` bytes as one record
    and `CH_TX_PT + 1` as two, and a server writing to a client whose
    `record_size_limit` allows 12,316 bytes of plaintext sends 12,316
    in one record and 12,317 in two. `inv19-srv-frag-sized-by-tx-record` requires it to
    fail.
  - `bin/unit` (`test/io_read_tests.h`) holds each limit to a boundary
    pair: a protected body of 2^14 + 17 bytes is read and one of
    2^14 + 18 refused, a body in the clear of 2^14 bytes is read and one
    of 2^14 + 1 refused, each with record_overflow, and a record of all
    of `cfg.buf` is read and one byte more refused, with record_overflow
    under `limit_sent` and internal_error without it. The sequence
    test's `MUT_REC_OVER` and `MUT_REC_HUGE` cases read record_overflow
    on the wire, and `bin/srv_flight_test` reads `limit_sent` after the
    EncryptedExtensions with the limit and without it.
    `inv38-record-overflow-decode-error`,
    `inv38-record-overflow-ch-read-decode-error`,
    `inv38-protected-body-max-ciphertext`,
    `inv38-buffer-overflow-ignores-limit-sent`,
    `inv38-client-limit-unsent` and `inv38-server-limit-always-sent`
    require them to fail.
  - `bin/srv_test` holds the server's parser to the wire value less
    one and to the floor of 64. `srv-parser-record-size-limit-units`
    and `srv-parser-record-size-limit-floor` require it to fail.
  - CBMC: `srv_accept` proves that the server's `peer_limit` never
    exceeds `CH_TX_PT` after the client's limit is stored.
  - CBMC: `record_whole_len` proves the whole contracts of
    `ch_tcp_record_len` and `ch_tcp_whole_len` for every `n` up to 2^20, and `writable_len` runs the value
    `ch_writable_len` returns through the real `ch_write` for every
    `cap` up to 1,630 bytes and every `peer_limit` from 63, with an
    answer pending and with none. `writable_len_suite` does the same in the
    `SUITE=aesgcm` build for every `cap` up to three records of the
    session's own limit, a KeyUpdate record and one byte, over each
    suite, every write sequence number below the ceiling and an answer
    pending and none, the KeyUpdate record included.
    `inv38-whole-len-one-byte-short`, `inv38-record-len-reads-past-n`
    and `inv38-writable-len-overhead-short` require each to fail.
  - Lean theorem: `spec/lean/Spec/TlsWrite.lean` models
    `ch_writable_len`, `records_fill` and `fill_across_key_update` with
    one `let` per C local, and proves that no sum or product they
    compute wraps a `size_t` of 15 bits or more (`recordsFill_fits`,
    `fillAcrossKeyUpdate_fits`) and that the value it returns is at most
    `cap` (`writableLen_le_cap`), at every `cap`, every limit from 1 to
    16384, every buffer and every count of records per key.
    `test/diff_writable_len.h` holds the model to the C
    in `bin/diff` and, under `SUITE=aesgcm` at `CH_TX_PT=16384`, in
    `bin/diff_webpki_aes`. `inv38-writable-len-last-record-no-overhead`
    requires `bin/diff` to fail.
  - `bin/unit` sweeps every `cap` up to three records, a KeyUpdate
    record and one byte at limits of 63, 200 and `CH_TX_PT`, with an
    answer pending and with none, checks the value at `SIZE_MAX`, and
    checks that `ch_close` and a KeyUpdate answer send 24 and 27 bytes.
    `inv38-writable-len-skips-pending-answer` counts no KeyUpdate record
    while an answer is pending, and `bin/unit` fails;
    `bin/tcp_nonblocking_loop_test` holds `ch_tcp_whole_len` to
    a record one byte short, a whole one, the largest the RFC allows and
    the first length past it, and `ch_tcp_record_len` to the same records
    from the header alone. `inv38-writable-len-ignores-peer-limit`,
    `inv38-whole-len-oversize-waits` and `inv38-record-len-waits-for-body`
    require them to fail.
  - `bin/unit` sends six splits of one message through `ch_write_parts`
    at a limit of 63 and requires the wire bytes of `ch_write` over the
    whole message. `inv38-write-parts-record-over-limit` fills a record
    to the limit from each part it crosses, and `bin/unit` fails. The
    CBMC `write_parts` harness proves that every record but the last
    holds the limit, at its bound.
  - `test/key_limit_cases.h` sweeps every `cap` up to three records, a
    KeyUpdate record and one byte at the ceiling and one and two records
    before it, and checks the exact rows: at the ceiling a record of one
    byte costs a KeyUpdate record too, and one record before it the
    first record does not. `inv38-writable-len-skips-key-update`
    requires `bin/tcp_blocking_key_limit` to fail.
  - `test/zig-consumer/loop_key_limit.zig` holds the Zig API's
    `writable_len` to each seal's own records two records before the
    ceiling, with no KeyUpdate record counted, and `seal` to refusing
    whole a buffer one byte short of its records.
    `inv38-zig-writable-len-in-place-counts-key-update` makes the in-place
    answer keep space for a KeyUpdate and requires `test/zig-build-check.sh`
    to fail.
- **Violation.** A PR raises `CH_TX_PT` past 2^14, sizes a stack
  buffer by `CH_TX_PT`, lets a peer's `record_size_limit` raise the
  send size rather than lower it, or truncates a record the receive
  buffer cannot hold. Or it sends the server's `record_size_limit` to a
  hello that offered none: `inv38-srv-record-size-limit-unsolicited`
  drops the rule from `srv_store_selection`, and
  `bin/srv_flight_test`'s `test_flight_record_size_limit_reply` fails it.
  That case reads the EncryptedExtensions for a hello without the
  extension and for one at the parser's smallest value, 63
  (https://github.com/c4milo/chapulin/issues/206).
- See [decisions: Memory and runtime](decisions.md#memory-and-runtime),
  entries 22, 71, 72 and 78.

### INV-24 — the x25519 ladder stays inside its proven word range

- **Claim.** Between the ladder's operations every word of `a`, `b`,
  `c`, `d` and `x` lies in (-2^17, 2^17), and mul receives no operand
  outside (-2^18, 2^18). Every x25519 field-op proof holds only inside
  a stated word range (its entry in docs/verification.md), so a
  word that leaves it turns those verdicts into statements about
  inputs the code no longer produces.
- **Mechanism.** mul ends in two carry passes, which leave words 1..15
  in [0, 2^16) and word 0 in [-38, 2^16 + 38); one add or sub of two
  such values stays under 2^18; and `step()` applies at most one add
  or sub to a value before the next mul takes it.
- **Check.** CBMC: `x25519_step` proves one loop step from any state
  inside the range lands inside it again, and `x25519_tail` proves
  mul's output form, one `invert` round and the final multiply and
  pack do the same
  ([#50](https://github.com/c4milo/chapulin/issues/50)). The unit
  vectors notice a word only once it passes 2^31 and mul's narrowing
  to int32 truncates it; the fourteen bits between the proven bound
  and that point are watched by the proofs alone.
- **Violation.** A PR drops one of mul's two carry passes to save
  cycles, or replaces the step's last square with an add, and the
  ladder hands the field ops words their proofs never covered. `make
  test-invariants-proof-backed` runs both, as `inv24-x25519-mul-one-carry`
  and `inv24-x25519-step-sqr-as-add`, through `proof/prove-one.sh`, which
  runs one harness and fails unless it verifies; the nightly gives that
  class its own job.
- This entry is the 16-word field's, which every object holds. INV-34 is
  the same claim for the wide field a host object holds beside it.

### INV-34 — the wide X25519 ladder stays inside its proven word range

- **Claim.** In a host object's wide X25519 field (`x25519_wide.c`),
  between the ladder's operations
  words 0, 2, 3 and 4 of `a`, `b`, `c` and `d` lie in [0, 2^51), word 1
  lies in [0, 2^51 + 2^20), and every word of `x` lies in [0, 2^51).
  Every product the field computes takes a first operand a under 2^55
  and a second b under 2^60, so every product is under
  2^(width_of(a) + width_of(b)), where width_of(x) is the least k of 53,
  54, 55, 59 and 60 with x < 2^k (`proof/x25519_wide_bound.h`), and so under
  2^115. Columns 1 to 4 of `mul` and `sqr` on operands whose words are
  under 2^54 are under 2^115, and no unsigned value wraps. On the real
  multiply the bounds are tighter: the same `mul` and `sqr` make every
  product under 38 * 2^108, every column sum under 77 * 2^108 (under
  2^115), column 4 under 5 * 2^108 and every carry between columns under
  2^64, and leave word 1 under 2^51 + 2^13. The field computes in `uint64_t` and `unsigned __int128`,
  where C defines every wrap, so a word that leaves these ranges does
  not fault: it computes a wrong value.
- **Mechanism.** `carry_columns` keeps each column's low 51 bits and
  carries the rest to the next column. Column 0's carry is 128 bits
  wide. The other carries are words that `column_carry` computes with a
  multiply of the high half by 2^13, which wraps for a column of 2^115 or
  more, so a proof reports a dropped bit as a wrap (decision 152). The top
  carry comes in at the bottom times 19, in a word, and the last carry
  stops at word 1. `add` of two such results stays under 2^53.
  `sub` computes a + 2p - b, and a result of `mul` never has a word above
  2p's. `step()` applies at most one `add` or `sub` to a value before the
  next product takes it, so every operand the ladder hands a product is
  under 2^53.
- **Check.** CBMC, with `--unsigned-overflow-check` on every launch line,
  which is what turns a wrap into a property. `x25519_wide_step` proves
  one loop step on the shipped `step()`, from any state inside the
  bounds back into them, and `x25519_wide_invert` the whole inversion
  chain in place. `x25519_wide_tail` proves the output form of `mul`,
  `sqr` and `mul_a24` from any operands under 2^54, in the aliasing
  shapes the ladder uses, and the final multiply and `pack`. Those three
  replace the multiply with the contract in
  `proof/x25519_wide_stubs.h`, and `x25519_wide_mul128` proves the real
  `ct_mul128` meets it. `x25519_wide_mul` and `x25519_wide_sqr` prove the
  tighter bounds on the real multiply, and `x25519_wide_ops` the linear
  ops, `unpack`, and that `pack` writes a value below p. The base case,
  `a = d = 1`, `c = 0` and `b = x`, is read from
  `x25519_wide_ladder()`'s prologue. The key generation
  (`x25519_wide_edwards.h`, decision 148) keeps the same bounds on the
  four coordinates of its point: `x25519_wide_edwards` proves one
  addition of a table entry and one doubling from any point inside them
  back into them over the same contract, with every operand of a
  product under 2^54, and the sums of its tail in the forms `invert()`
  and `mul` take. Its base case is the identity, (0, 1, 1, 0). The values are held by
  `bin/x25519_equiv_test` against the 16-word field, and by the RFC
  7748, Wycheproof and Lean differential runs over this field.
- **Violation.** A PR drops `carry_columns`' last carry, so word 0 keeps
  all of r0 and the value stays right while the word passes 2^51; or it
  folds the top carry in times 38, the 16-word field's constant for
  2^256. `make test-invariants` runs both: `inv34-x25519-wide-carry-dropped`
  through `proof/prove-one.sh x25519_wide_step`, in the nightly's
  proof-backed job, and `inv34-x25519-wide-fold-not-19` through
  `bin/x25519_equiv_test`. `inv34-x25519-wide-doubling-subtracts-from-2p`
  subtracts a sum of two squares over 2p in the key generation's
  doubling, where a word of the sum can pass 2p's, and runs through
  `proof/prove-one.sh x25519_wide_edwards`.
  `inv34-x25519-wide-column-0-carry-narrowed` narrows column 0's carry to
  a word, which the multiply contract cannot show is exact, and runs
  through `proof/prove-one.sh x25519_wide_tail`.
- See [decisions: Engineering](decisions.md#engineering), entries 52 and
  152.

### INV-65 — the x86-64 X25519 field gives the 16-word field's bytes, and runs only under its two bits

- **Claim.** On x86-64, `x25519_adx` writes the 32 bytes and returns the
  verdict that `x25519` writes and returns on the 16-word field, for every
  scalar and u-coordinate. `widemul_x25519_cpu` runs it for a session whose
  `ch_cfg.cpu` holds `CH_CPU_BMI2_ADX` beside `CH_CPU_CONSTANT_TIME_MULTIPLY`,
  and for no other session: under the multiply bit alone a shared secret
  runs on `x25519_wide.c`, and without it on the 16-word field, whatever
  `CH_CPU_BMI2_ADX` says.
- **Mechanism.** `x25519_adx.c` keeps each element as four words under
  2^256 and folds what passes 2^256 back in at word 0 times 38. Its five
  operations are assembly in `x25519_adx_asm.h`, and
  `test/x25519_adx_model.h` writes the same four words in portable C. The
  ladder, the inversion and the final reduction are C over them, and the
  clamp and the all-zero check are `x25519.c`'s, which `x25519_adx.c`
  compiles once more. `widemul_x25519_cpu` reads both bits before it calls
  the field (decision 165).
- **Check.** `bin/x25519_adx_model_test` runs the field's C over the model
  against the 16-word field on every host: RFC 7748's vectors and its
  iterated vector, the u-coordinates of small order, every u in [p, 2^255)
  with and without bit 255, and random pairs. On a CPU with BMI2 and ADX,
  `bin/x25519_adx_equiv_test` holds each assembly operation and the final
  reduction to the model word for word, on edge words and random ones, and
  then the whole field to the 16-word one on the same cases. On x86-64
  `bin/widemul_runtime_test` counts which field `widemul_x25519_cpu` runs
  under the multiply bit alone, under `CH_CPU_BMI2_ADX` alone and under
  both. The qemu lane's `x25519-adx` part runs both binaries under
  `qemu-x86_64`'s `max` model, which has the instructions, so a machine of
  either architecture runs every row. CBMC reads no assembly, so the
  `x25519_adx` harnesses compile the field over the model: no word of
  an operation or of the final reduction wraps on any words, and the
  entry stays inside its arrays. `spec/lean/Spec/X25519Adx.lean` proves
  the bounds of the fold by 38 and each operation's value modulo p on a
  model of the C, and `bin/diff_x25519_adx` holds the model to it.
- **Violation.** A PR runs the field without one of its bits.
  `inv65-x25519-adx-ignores-adx-bit` drops `CH_CPU_BMI2_ADX` from the test
  in `widemul_x25519_cpu`, and `inv65-x25519-adx-ignores-multiply-bit` drops
  the multiply bit; `bin/widemul_runtime_test` catches both through the
  qemu lane's `widemul-dispatch` part. Every byte stays right in both, so no
  vector notices; only the count does. A PR breaks the model the
  assembly is held to: `inv65-x25519-adx-reduce-skips-the-fold` adds the
  carry of a product's sum to word 0 with no fold, which the
  `x25519_adx_ops` proof catches as a wrap, and
  `inv65-x25519-adx-mul-a24-constant` multiplies by 121665, which
  `bin/diff_x25519_adx` catches.
- See [decisions: Engineering](decisions.md#engineering), entry 165.

### INV-66 — the x86-64 P-256 field gives the wide files' bytes, and runs only under the bits its use names

- **Claim.** On x86-64, `p256_adx_fe_mul` and `p256_adx_fe_sqr` write the
  four words that `p256_wide_fe_mul` and `p256_wide_fe_sqr` write, for
  every pair of elements below p: the one element below p that is
  a b / 2^256 mod p. So the copy of the wide files over them
  (`p256_adx.h`) writes the wide files' bytes and verdicts. widemul.h runs
  the copy's scalar multiplications, point decode, affine conversion and
  curve check for a session whose `ch_cfg.cpu` holds `CH_CPU_BMI2_ADX`
  beside `CH_CPU_CONSTANT_TIME_MULTIPLY`, and for no other session.
  `p256.c` runs the copy's verifier where the value holds
  `CH_CPU_BMI2_ADX`, and the wide verifier where it does not. No library
  object defines `CH_P256_ADX_MODEL`.
- **Mechanism.** `p256_adx_asm.h`'s two statements compute the eight
  words of a product and reduce them in the same registers, with the
  rounds and the final subtraction of `p256_wide_field.c`'s `reduce()`.
  `test/p256_adx_model.h` writes the same words in portable C. The copy
  is the wide files' own text under `p256_adx_names.h`'s renames.
  `widemul_p256_adx` reads both bits before a dispatcher calls the copy,
  and `verify_rs` reads `CH_CPU_BMI2_ADX` (decision 171).
- **Check.** `bin/p256_adx_model_test` and `bin/p256_adx_verify_model_test`
  run the cases of `bin/p256_equiv_test` and `bin/p256_verify_equiv_test`
  on the copy over the model, on every host, the dispatch and the stack
  checks included. On a CPU with BMI2 and ADX, `bin/p256_adx_equiv_test`
  holds each statement to the model word for word, on edge elements and
  random ones, with the output apart from the inputs and over the first,
  and then runs the same cases on the assembly.
  `bin/p256_adx_verify_equiv_test` holds the copy's verifier to the
  32-bit one on the assembly. On x86-64 `bin/widemul_runtime_test` counts
  which field each value runs: the wide files under the multiply bit
  alone, the 32-bit files under `CH_CPU_BMI2_ADX` alone, the copy under
  both, and the copy's verifier under `CH_CPU_BMI2_ADX` alone. The qemu
  lane's `p256-adx` part runs the three on `qemu-x86_64`'s `max` model,
  which has the instructions, so a machine of either architecture runs
  every row. `test/widemul-builds.sh` refuses a host object's defines
  that name `CH_P256_ADX_MODEL`. CBMC reads no assembly, so the
  `p256_adx` harnesses compile the field over the model: no word wraps on
  any words, each round's carry is 0 or 1, and the final subtraction is
  `p256_wide_fe_reduce_once`'s. `spec/lean/Spec/P256Adx.lean` proves that
  the reduction lands below p and is the Montgomery reduction, and
  `bin/diff_p256_adx` holds the model to it.
- **Violation.** A PR runs the copy without one of its bits.
  `inv66-p256-adx-ignores-adx-bit` drops `CH_CPU_BMI2_ADX` from
  `widemul_p256_adx`, `inv66-p256-adx-ignores-multiply-bit` drops the
  multiply bit, and `inv66-p256-adx-verify-ignores-adx-bit` runs the
  copy's verifier for any value but 0. `bin/widemul_runtime_test`
  catches all three through the qemu lane's `widemul-dispatch` part. Every byte
  stays right in each, so no vector notices; only the count does. A PR
  breaks the assembly: `inv66-p256-adx-round-drops-its-carry` drops the
  carry a product's first round leaves, and
  `inv66-p256-adx-square-keeps-the-larger` inverts the square's final
  choice. `bin/p256_adx_equiv_test` catches both through the same part.
  `inv66-p256-adx-model-in-library` has make write `CH_P256_ADX_MODEL`
  for a host object, which `test/widemul-builds.sh` catches. A PR breaks
  the model the assembly is held to: `inv66-p256-adx-model-round-drops-its-carry`
  drops a round's carry, which `bin/diff_p256_adx` catches, and
  `inv66-p256-adx-model-keeps-the-larger` inverts the final choice, which
  the `p256_adx_reduce` proof catches.
- See [decisions: Engineering](decisions.md#engineering), entry 171.

### INV-67 — a host object's ML-DSA-87 NTT arithmetic gives the loops' coefficients, and each call runs it only under its bits

- **Claim.** `mldsa_vector.c`, which a host object holds, writes for
  every input of int32 coefficients the coefficients `mldsa_poly.c`'s
  and `mldsa_sign_poly.c`'s loops write for its functions: the forward
  and inverse transforms and the product in the NTT domain. For every row
  within the bounds of decision 349, its row sums write the sums and the
  coefficients the loops write, and the signer's fused product writes
  `mlds_poly_product_plus`'s coefficients for every input.
  An arm64 object runs it on NEON and an x86-64 object on AVX2. On arm64
  the verifier runs it in every session. On x86-64 the verifier runs it
  for a session whose `ch_cfg.cpu` holds `CH_CPU_AVX2`. The signer runs
  it for a session whose value holds `CH_CPU_CONSTANT_TIME_MULTIPLY`, and
  on x86-64 `CH_CPU_AVX2` beside it, and for no other session.
- **Mechanism.** `mldsa_vector.h` sets `MLD_VECTOR` for a host object
  with NEON or for x86-64, and its `mld_vector_runs` is the one test of
  the bits. `mldsa.c` calls the four through static functions that take
  the session's value and call `mld_vector_runs` for public operands.
  The signer's steps call `mldsa_sign_poly.h`'s dispatchers with the
  session's value, which `mlds_round` and `mlds_keygen_state` hold, and
  `mlds_lanes_run` calls `mld_vector_runs` for secret operands. Each lane
  computes the scalar Montgomery product and reduction exactly, by the
  identities decisions 172 and 174 state. Each lane computes the loops'
  Barrett product by a twiddle factor exactly too: on NEON by MUL,
  SQRDMULH and MLS, and on AVX2 and AVX-512 as a Montgomery product for
  the modulus -q. `Spec.MlDsaBarrett`'s `neon_lane_eq` and
  `vpmuldq_lane_eq` prove both (decision 360). The NEON lanes read the
  factors from `mldsa_zetas.h` and the halves of their twisted values from
  `mldsa_zetas_halved.h`. The x86-64 lanes read the remainders from
  `mldsa_zetas_remainder.h` and the twisted values from `mldsa_zetas.h`.
  A row's sums are 64 bits wide in the lanes, and one reduction gives
  `mld_row_reduce`'s value: on NEON by SMLAL, UZP1, MUL, MLSL and UZP2,
  and on AVX2 and AVX-512 by the steps `Spec.MlDsaLanes.reduce_lane_eq`
  proves (`mldsa_row_neon.h`, `mldsa_row_avx2.h`, `mldsa_row_avx512.h`).
  The path runs no branch and computes no address from a coefficient.
  Each AVX2 entry ends with VZEROALL (INV-17). On arm64 a verification's
  UseHint runs on NEON in every session, `mld_vector_use_hint` in
  `mldsa_round_neon.h`, and writes `mld_poly_use_hint`'s bytes of w1 for
  every w and every list in increasing order (decision 355). On NEON the
  high bits of a coefficient take SQDMULH by `ROUND_HIGH_MULTIPLIER` and a
  rounding shift, which give `mlds_decompose`'s r1 and r0 for every value
  in [0, q) (decision 356).
- **Check.** `bin/mldsa_vector_equiv_test` compares each function on the
  lanes with both loops over edge, single-coefficient and random inputs
  from all of int32, and the row sums over each count from 1 to 8 under
  each flag, at the bounds of their operands (`test/mldsa_row_cases.h`).
  It runs every value in [0, q) through w1, through UseHint with a hint at
  each position, and through the low check's verdict (decision 356). It
  computes each entry of the halved and the remainder tables again from
  the tables of `mldsa_zetas.h`, on every architecture (decision 360).
  On x86-64 it reads ymm0 to ymm15 back as zero after each entry. `bin/mldsa_runtime_test` counts the calls into the
  lanes under every value the defined bits make, against bits it states
  itself. `make check` runs both on the host's instruction set and `make
  san-check` under the sanitizers. `test/aes-runtime-qemu.sh
  mldsa-vector` runs both for arm64 and for x86-64 under qemu. `make
  lint-trust-separation` holds `mldsa_vector.c` to the PROFILE=cnsa2
  server object.
- **Violation.** A PR drops the halving of the NEON lanes' Montgomery
  product (`inv67-mldsa-vector-montgomery-not-halved`) or the rounding
  bit of a reduction (`inv67-mldsa-vector-reduce-drops-rounding-bit`,
  `inv67-mldsa-avx2-reduce-drops-rounding-bit`), or gives the AVX2
  inverse's layer of span 2 its twiddles in the wrong order
  (`inv67-mldsa-avx2-inverse-twiddle-order`). `bin/mldsa_vector_equiv_test`
  catches each. A PR runs the signer's lanes without the multiply bit
  (`inv67-mldsa-signer-lanes-without-multiply-bit`), runs the lanes on
  x86-64 without `CH_CPU_AVX2` (`inv67-mldsa-lanes-without-avx2-bit`), or
  sends the verifier's forward transform to the loop
  (`inv67-mldsa-verifier-ntt-falls-back-to-loops`). Every byte stays
  right in these, so no vector notices, and `bin/mldsa_runtime_test`
  catches each by its counts. A PR may also add the NEON sums of
  coefficients 2 and 3 from the products of 0 and 1
  (`inv67-mldsa-row-neon-high-sums-take-low-products`), add t q in the
  NEON reduction (`inv67-mldsa-row-neon-reduce-adds-tq`), exchange the
  halves of a kept AVX2 sum (`inv67-mldsa-row-avx2-store-halves-exchanged`)
  or give an odd AVX2 lane the even lane's addend
  (`inv67-mldsa-row-avx2-addend-sign-of-odd-lane`).
  `bin/mldsa_vector_equiv_test` catches each. These eleven run through the
  qemu lane's `mldsa-vector` part, because a machine's own compiler reads
  one arm. `inv67-mldsa-row-avx512-odd-sums-load-even-ones` loads the even
  sums into the odd register, and `test/avx512-run.sh
  bin/mldsa_vector_equiv_test` catches it. Six `inv67-mldsa-round-neon-use-hint-*`
  files break a step of the NEON UseHint, which `bin/mldsa_vector_equiv_test`
  catches, and `inv67-mldsa-use-hint-neon-under-multiply-bit` runs it under
  the multiply bit alone, which `bin/mldsa_runtime_test` catches by its counts.
  Six `inv67-mldsa-round-neon-high-bits-*` files break a step of the NEON
  high bits: a multiplier one outside its range on either side, the
  rounding, either half of the case r - r0 = q - 1, and its bound. The
  sweep over [0, q) in `bin/mldsa_vector_equiv_test` catches each, and it
  alone catches the r0 half, which changes one value. The
  qemu lane's `mldsa-vector` part runs the thirteen. A PR may round the
  NEON lanes' Barrett quotient down
  (`inv67-mldsa-neon-ntt-quotient-floor`), or take the x86-64 lanes'
  product for the modulus q, which differs where the loops' quotient is a
  tie (`inv67-mldsa-avx2-barrett-tie-rounds-down`). It may read a twisted
  value beside the wrong factor
  (`inv67-mldsa-avx2-twiddle-reads-next-twisted`,
  `inv67-mldsa-neon-ntt-product-next-entry`,
  `inv67-mldsa-neon-ntt-product-from-factor-table`), or write a wrong entry
  in a table (`inv67-mldsa-zetas-halved-entry-wrong`,
  `inv67-mldsa-zetas-remainder-entry-wrong`,
  `inv67-mldsa-zeta-last-scaled-remainder-wrong`).
  `bin/mldsa_vector_equiv_test` catches each, the last three on every host
  and the others through the qemu lane.
- See [decisions: Engineering](decisions.md#engineering), entries 172,
  174, 355, 356 and 360.

### INV-68 — the x86-64 RSA signer's multiplication gives rsa_mont64.c's words, and runs only under its two bits

- **Claim.** On x86-64, `rsa_mont64_adx_mul` and `rsa_mont64_adx_square`
  write the words `rsa_mont64_mont_mul` and `rsa_mont64_mont_square` write,
  for every operand below the modulus and every odd modulus of 2 words or
  more. `rsa_sign64.c` runs them for a signature's two exponentiations in a
  session whose `ch_cfg.cpu` holds `CH_CPU_BMI2_ADX` beside
  `CH_CPU_CONSTANT_TIME_MULTIPLY` and not the IFMA path's bits, and for no
  other session. No branch and no address in them depends on a word of an
  operand or of the product.
- **Mechanism.** `rsa_mont64_adx.c` scans operands separately: the
  product, or the square from its cross products, into 2k words, then k
  reduction rows, then one subtraction of m that CMOVC chooses. Its five
  operations are assembly in `rsa_mont64_adx_asm.h`, whose loops count
  words with LEA and JRCXZ, and `test/rsa_mont64_adx_model.h` writes the
  same words in portable C. `rsa_sign64.c`'s `use_adx` reads both bits,
  and `power_window` runs the pair through `rsa_mont64_adx.h`'s
  `rsa_mont64_window_mul` and `rsa_mont64_window_square` (decision 183).
- **Check.** `bin/rsa_mont64_adx_test` holds the model to `rsa_mont64.c`
  word for word on every host, at every word count from 2 to 64, and on a
  CPU with BMI2 and ADX the assembly to the model too.
  `bin/rsa_sign_equiv_test` runs every signature, its stack search and its
  differential under the two bits on such a CPU, and holds
  `rsa_sign64_power_adx` to the ladder. `bin/x86_kernels_test` counts the
  calls into the pair under 129 `ch_cfg.cpu` values. The qemu lane's
  `rsa-adx` and `x86-kernels` parts run them under `qemu-x86_64`'s `max`
  model, so a machine of either architecture runs every row. CBMC reads no
  assembly, so the `rsa_mont64_adx` harnesses compile the file over the
  model: no sum wraps on any words, and both entries stay inside their
  arrays at the build's bound. `make lint-wide-multiply` holds its
  conditional branches at 32 on x86-64, each a loop over a word count.
- **Violation.** A PR runs the pair without one of its bits.
  `inv68-rsa-adx-ignores-adx-bit` drops `CH_CPU_BMI2_ADX` from `use_adx`,
  and `inv68-rsa-adx-ignores-multiply-bit` drops the multiply bit;
  `bin/x86_kernels_test` catches both through the qemu lane. Every byte
  stays right in both, so no vector notices; only the count does. A PR
  breaks the assembly or its model: `inv68-rsa-adx-final-sub-keeps-the-larger`
  inverts the CMOVC, which `bin/rsa_mont64_adx_test` catches through the
  qemu lane's `rsa-adx` part, and `inv68-rsa-adx-model-row-drops-its-top`
  stores no top word in a product row, which the same binary catches on
  every host.
- See [decisions: Engineering](decisions.md#engineering), entry 183.

### INV-69 — the two-way and three-way Keccak give sha3.c's streams, and wipe what a secret leaves

- **Claim.** `keccak_neon.c`, which an arm64 host object runs for
  ML-KEM's matrix, ML-DSA-87's A and ML-DSA-87's secret streams
  (decisions 309, 343 and 347), computes for every
  seed and pair of indices the SHAKE128 stream `sha3.c` computes, in both
  of its forms: plain NEON, and FEAT_SHA3's instructions where clang
  compiled the object. A session runs the second form exactly where its
  `ch_cfg.cpu` holds `CH_CPU_CONSTANT_TIME_SHA3`. Its two callers,
  `mlkem_neon.c` and `mldsa_neon.c`, hand it the seed rho, which the
  encapsulation key and the ML-DSA-87 public key carry in the clear, and
  two indices, and each entry they sample is the one `mlk_sample_ntt` or
  `mld_sample_ntt` samples. Its three-way loop, `keccak_neon_permute_x3`,
  computes for every seed and three pairs of indices the three SHAKE128
  streams `sha3.c` computes. `mlkem_neon.c` samples ML-KEM's matrix on
  it, and `mldsa_neon.c` ML-DSA-87's A three entries at a time in row
  order, where a group may run on from one row into the next (decision
  354), in
  every arm64 host object, under gcc or clang, exactly where the
  session's value holds `CH_CPU_CONSTANT_TIME_SHA3` or
  `CH_CPU_CONSTANT_TIME_EOR3`, and the two-way Keccak no longer runs for
  either matrix (decision 343). So `mlkem.c`, `mldsa.c` and
  `mldsa_sign_steps.c` write the keys, ciphertexts, secrets, signatures
  and verdicts they write without it (decision 198). Its one entry on
  secret input, `keccak_neon_shake256`, squeezes the SHAKE256 streams of
  y, s1 and s2 three at a time for `mldsa_sign_steps.c`, and K-PKE's PRF
  streams of the noise up to three at a time for `mlkem.c`'s noise source
  (decision 357), on the three states, in the same sessions, under gcc or
  clang, and each stream is the one `sha3.c` squeezes. It runs the pair on `keccak_neon_permute_x3`,
  whose EOR3, RAX1, XAR and BCAX the SHA-3 bit states the timing of,
  exactly where the session's value holds `CH_CPU_CONSTANT_TIME_SHA3`.
  That form runs chi's 13 even lanes as BIC and EOR, and its 12 odd lanes
  as BCAX, which is the same value (decision 358).
  Under `CH_CPU_CONSTANT_TIME_EOR3` alone it runs the pair on
  `keccak_neon_permute_x3_eor3`, which runs EOR3 and no other SHA-3
  instruction, since that bit states the timing of EOR3 alone (decisions
  244 and 347). Under that bit and `CH_CPU_SVE2`, in an object that clang
  or gcc 14 and later built, it runs the pair on
  `keccak_neon_permute_x3_sve2`. That form runs rho as SVE2's XAR and
  chi's 12 odd lanes as its BCAX, and EOR3 is the one SHA-3 instruction it
  runs. `CH_CPU_SVE2` states SVE2's presence alone (decisions 242 and
  359). When it returns,
  its three states, `KECCAK_NEON_BELOW_LEN` bytes of the stack below its
  body, and v0 to v31 hold no value it computed, but the lower halves of
  v8 to v15, which hold the caller's own values (decision 309). The third
  state's lanes also pass through general registers, which no wipe
  clears, as `sha3.c`'s own permutation leaves them. In every
  session of an arm64 host object, `mlk_sample_ntt` and `mlkem_neon.c`
  run each block of ML-KEM's streams through `mlk_sample_groups_neon`,
  which keeps the candidates `mlk_sample_groups` keeps, in the same order,
  and returns the same count (decision 361). In the same sessions
  `mld_sample_ntt_cpu` and `mldsa_neon.c` run each block of ML-DSA-87's
  streams through `mld_sample_groups_neon`, which keeps the candidates
  `mld_sample_groups` keeps, in the same order, and returns the same
  count (decision 346).
- **Mechanism.** `keccak_neon_round_steps.h` holds one round text,
  `sha3_hw.c`'s round, in macros for the lane's type and its operations.
  `keccak_neon_round.h` gives it two lanes in one NEON register, and
  `keccak_neon.c` compiles it twice under the four operations of each
  form. `keccak_neon_x3.h`, the three-way loop, includes the text twice
  in each pass: once on the pair and once on 64-bit lanes in general
  registers. `keccak_neon.c` includes it three times: under the SHA-3
  form's four operations inside the pragma that turns FEAT_SHA3 on, under
  EOR3 and the plain form's operations outside it, and under EOR3 with
  SVE2's XAR and BCAX outside it where `CH_KECCAK_SVE2` holds. There EOR3
  is a statement of assembly, so the compiler writes no BCAX, XAR or RAX1
  of its own: inside the pragma clang and gcc both join a BIC and an EOR
  into BCAX. XAR and BCAX are statements of assembly too, on NEON values,
  so the compiler keeps no SVE register in memory. A write of a NEON
  register sets the bits above 128 of its SVE register to zero, and XAR
  and BCAX of zero lanes write zero, so those bits hold zero after each
  step at every vector length (decision 359). `keccak_neon.h`'s
  `keccak_neon_permute_cpu` branches once on `keccak_neon_runs_sha3`, and
  `keccak_neon_permute_x3_cpu`, which the secret streams call, on
  `keccak_neon_x3_on_sha3` and then on `keccak_neon_x3_on_sve2`. The
  samplers run each block of each stream through `mlk_sample_groups_neon`
  or `mld_sample_groups_neon`, the NEON step of the rejection rule each
  proven sampler runs, until
  every entry holds 256 coefficients or the streams reach the proven
  samplers' caps. `mlkem.c` calls `mlk_sample_x3_neon` only where
  `mlk_neon_runs` holds for its session's value (decisions 339 and 343).
  A compiler may keep the two states' lanes in stack slots no wipe
  written in C names, and that is why no secret may go to an entry but
  `keccak_neon_shake256` (decisions 99 and 107). That entry runs its body,
  which is never inlined, then `ct_wipe` of the states, then a wipe of
  the stack below through a volatile pointer to a function, then a block
  of assembly that writes zero to v0 to v31 and names them as changed, so
  the compiler restores v8 to v15 from the frame (decision 309).
  `mldsa_neon.h`'s `mlds_wide_streams_run` runs the secret streams on the
  three states only where `keccak_neon_runs_x3` holds, and
  `mlkem_neon.h`'s `mlk_noise_streams_run` runs the noise there only where
  it holds. The noise reaches the entry through `mlk_shake256_neon` alone,
  and `mlk_noise_end` wipes the source's streams and inputs. `mlkem_neon.h`'s `mlk_neon_runs`,
  which `mlk_matvec_row` tests, and `mldsa_neon.h`'s `mld_wide_runs` run
  the three-way loop only where `keccak_neon_runs_x3` holds. The matrices
  are public, so the lanes that either compiler writes to the stack in
  that loop hold no secret.
- **Check.** `bin/keccak_neon_equiv_test` runs on every arm64 host, on
  the plain form and, where the object and the CPU have them, on the
  SHA-3 instructions. It compares ten blocks of each of the two streams
  with `sha3.c`'s SHAKE128 for 200 random seeds, the two forms with each
  other on random states, and every entry and result of the two samplers
  with the proven samplers' for 40 random seeds. Where the CPU has
  FEAT_SHA3 it compares ten blocks of each of the three-way loop's
  streams with `sha3.c`'s, the loop's pair with the plain two-state
  permutation, and its third state with a pair that holds that state
  twice. `bin/mlkem_hw_equiv_test`, its ML-KEM-1024 copy,
  `bin/hash_runtime_test` and `bin/mldsa_runtime_test` link a count in
  `keccak_neon.c`'s place and require the streams each call starts, the
  calls of `keccak_neon_shake256`, and the form of every permutation:
  for the secret streams none on EOR3 and plain NEON or on SVE2 under the
  SHA-3 bit, and one for each call at least on the SVE2 form under the
  EOR3 bit and `CH_CPU_SVE2` where the object holds that form, and on the
  form of EOR3 and plain NEON under the EOR3 bit otherwise, and for the
  matrices none on either form. For ML-KEM's noise the first two require
  one call for each three nonces of a call and one for a last two, and
  `bin/hash_runtime_test` six for ML-KEM-768's three calls.
  `bin/mlkem_hw_equiv_test` also searches the stack below ML-KEM's three
  calls for each word of every noise stream and of its seed under both
  bits (`test/mlkem_noise_residue.h`). The
  equivalence test also compares the three streams of
  `keccak_neon_shake256` with `sha3.c`'s SHAKE256 under each bit for 100
  random inputs of 0 to 135 bytes and 1 to 6 blocks, holds both forms of
  the three states to the plain pair, reads v0 to v31 back after a call
  (`test/neon_registers.h`), and runs the entry and its body three times
  each with two secret inputs: no byte of the dead stack below the entry
  may depend on the input, and the body must write within
  `KECCAK_NEON_BELOW_LEN` (`test/keccak_secret_residue.h`). Where the CPU
  has SVE2 it runs the same cases of the three states and of the entry
  under the EOR3 bit and `CH_CPU_SVE2`, and the qemu lane runs them as
  clang builds them at SVE vector lengths of 16, 32, 64 and 256 bytes
  under `CH_REQUIRE_SVE2=1` (decision 359). The clang of
  the qemu lane keeps every lane of the SHA-3 form in registers, and Apple
  clang leaves 32 bytes below the entry where the wipe below is dropped.
  So the test also requires a run of zero bytes below the entry at least
  three quarters of `KECCAK_NEON_BELOW_LEN` long, which only the wipe
  below writes: 1,464 bytes with it and 512 to 528 without it under Apple
  clang and clang 23 (decision 309).
  The same binary holds `mlk_sample_groups_neon` to `mlk_sample_groups`
  for each of the 256 patterns of kept candidates in each half of a step,
  from 13 counts and on 11 counts of groups, and on 4,000 random blocks
  (`test/mlkem_rejection_cases.h`), and each entry `mlk_sample_ntt`
  samples to the entry `mlk_sample_groups` gives from `sha3.c`'s stream.
  It holds `mld_sample_groups_neon` to `mld_sample_groups` on the same
  kinds of cases (`test/mldsa_rejection_cases.h`), and each entry
  `mld_sample_ntt` samples to the entry `mld_sample_groups` gives.
  `bin/residue_diff_host` holds a row of the entry, under each bit's form.
  `test/mlkem-builds.sh`
  requires `mlkem_neon.c` to call `mlk_sample_groups_neon` and
  `mlk_sample_ntt` to call it or hold its TBL, the same of `mldsa_neon.c`,
  `mld_sample_groups_neon` and `mld_sample_ntt_cpu`, and
  requires the callers to call the samplers and the entry, the samplers
  to call the Keccak, the three files to hold nothing on x86-64, and no
  other source in src/ but `mldsa_neon.h` to include `keccak_neon.h` or
  call its entries. It requires the entry's body to call both forms of
  the three states, and the form of EOR3 and plain NEON to hold EOR3 and
  no RAX1, XAR or BCAX in clang's assembly. It requires the SHA-3 form to
  hold 12 BCAX and 13 BIC of vectors there (decision 358). It requires the
  SVE2 form to hold 24 XAR and 12 BCAX on SVE registers, 13 BIC of
  vectors, EOR3 on NEON, no RAX1, XAR or BCAX on NEON, no other SVE
  instruction and no SVE register in memory (decision 359). The Semgrep rule
  `inv-17-secret-keccak-body-in-entry` admits the body inside its entry
  alone, and `inv-69-keccak-neon-sha3-form-public` admits a call of
  `keccak_neon_permute_x3` in the choice of the form and in the three
  functions that hand it the streams of rho alone.
- **Violation.** A PR reads a block from the wrong state, absorbs one
  state alone, rotates theta's parities by the wrong count, exchanges
  chi's neighbours, hands the ML-KEM sampler A's indices for A^T or the
  ML-DSA-87 sampler A[j][i] for A[i][j], stops ML-DSA-87's streams after
  four blocks, leaves either matrix on one Keccak state at a time where
  a wide form runs, samples ML-KEM's rows on the three-way loop where the
  value lacks both bits, samples either matrix one state at a time where
  the value holds the EOR3 bit alone, samples a row's fourth ML-KEM entry
  under 0, leaves the second of two ML-DSA-87 entries unsampled, gives
  ML-DSA-87's third entry the second's index, gives the third state a
  wrong theta, a first state's indices or a pair's block, keeps a
  candidate at q or above, leaves either sampler on the scalar step,
  runs the secret streams where the value holds neither bit, runs them
  on all four SHA-3 instructions under the EOR3 bit alone, compiles
  their EOR3 form under the target that turns FEAT_SHA3 on, leaves their
  third stream unsqueezed, calls the SHA-3 form from their body, or
  includes `keccak_neon.h` in a source that reads secrets. For ML-KEM's
  noise, it never runs the three states, runs them for a value with
  neither bit or for a last nonce alone, gives the states their nonces in
  the reverse order, reads the first stream for each nonce, runs the
  SHA-3 form under the EOR3 bit alone, or calls the entry past
  `mlk_shake256_neon`. For ML-DSA-87's groups of A in row order, it
  keeps a group's entry in its row past the row's last column, or starts
  each row's groups at its first column in a key generation or a
  verification. In the SHA-3 form's even lanes of chi, it exchanges the
  operands of the held BIC, lets the compiler join the BIC and the EOR
  into BCAX, or names BCAX in their place, and it gives the third state
  or the two-state forms a wrong step for those lanes (decision 358). In
  the SVE2 form, it rotates rho one bit short, exchanges BCAX's operands,
  runs the EOR3 form in its place, takes it ahead of the SHA-3 form, reads
  the EOR3 bit for `CH_CPU_SVE2`, or names SVE2's BCAX for chi's even
  lanes (decision 359). The fifty `inv69-*` violations are these.
  Twenty-five fail `test/docker-aes-runtime-qemu.sh keccak-neon`, which
  builds `bin/keccak_neon_equiv_test` and `bin/mldsa_runtime_test` for
  arm64 with gcc and with clang and runs them under qemu, so an x86-64
  runner checks them too. Ten fail
  its `keccak` part, which builds `bin/mldsa_runtime_test`,
  `bin/mlkem_hw_equiv_test` and its ML-KEM-1024 copy with clang
  (decision 339), one fails its `arm64-hash-count` part, which builds
  `bin/hash_runtime_test` with gcc, three fail its `mldsa-vector` part,
  which builds `bin/mldsa_runtime_test` for arm64 (decision 354), ten
  fail `test/mlkem-builds.sh`, and one fails the Semgrep rules. The four
  `inv17-keccak-neon-*` violations drop the wipe of the states, the wipe
  below or the wipe of the registers, or shorten the wipe below, and fail
  the `keccak-neon` part. The lane's clang leaves nothing below the
  entry, so the run of zero bytes is what fails where the wipe below is
  dropped. The two `inv17-mlkem-noise-neon-*` violations drop the wipe of
  the noise source or wipe its streams alone, and fail the `keccak` part.
- See [decisions: Engineering](decisions.md#engineering), entries 198,
  242, 339, 343, 346, 347, 357, 358 and 359.

### INV-70 — the arm64 P-256 field gives the wide files' bytes, and runs a secret only under the multiply bit

- **Claim.** On arm64, `p256_arm64_fe_mul` and `p256_arm64_fe_sqr` write the
  four words that `p256_wide_fe_mul` and `p256_wide_fe_sqr` write, for
  every pair of elements below p: the one element below p that is
  a b / 2^256 mod p. So the copy of the wide files over them
  (`p256_arm64.h`) writes the wide files' bytes and verdicts. widemul.h
  runs the copy's scalar multiplications, point decode, affine conversion
  and curve check, in place of the wide files', for a session whose
  `ch_cfg.cpu` holds `CH_CPU_CONSTANT_TIME_MULTIPLY`, and for no other
  session. `p256.c` runs the copy's verifier in every session. No library
  object defines `CH_P256_ARM64_MODEL`.
- **Mechanism.** `p256_arm64_asm.h`'s two statements compute the eight
  words of a product with the rows of `p256_wide_mul_row`, or of a square
  with the products of `p256_wide_sqr_product`, and reduce them in the same
  registers with the rounds and the final subtraction of
  `p256_adx_asm.h`. No instruction branches, and the final choice is CSEL
  on the borrow. `test/p256_arm64_model.h` calls the two wide steps and
  `model_reduce` itself. The copy is the wide files' own text under
  `p256_arm64_names.h`'s renames. widemul.h calls the copy inside the
  dispatchers' `widemul_native` test, and `verify_rs` calls it on arm64
  with no test (decision 215).
- **Check.** `bin/p256_arm64_model_test` and
  `bin/p256_arm64_verify_model_test` run the cases of `bin/p256_equiv_test`
  and `bin/p256_verify_equiv_test` on the copy over the model, on every
  host, the dispatch and the stack checks included. On arm64,
  `bin/p256_arm64_equiv_test` holds each statement to the model word for
  word, on edge elements and random ones, with the output apart from the
  inputs and over each, and then runs the same cases on the assembly.
  `bin/p256_arm64_verify_equiv_test` holds the copy's verifier to the
  32-bit one on the assembly. On arm64 `bin/widemul_runtime_test` counts
  which field each value runs: the copy under the multiply bit, the
  32-bit files without it, and the copy's verifier under every value. The
  qemu lane's `p256-arm64` part builds the three with gcc and runs them
  on `qemu-aarch64`, so CI's x86-64 machines run every row.
  `test/widemul-builds.sh` refuses a host object's defines that name
  `CH_P256_ARM64_MODEL`. CBMC reads no assembly, so the `p256_arm64`
  harnesses compile the field over the model: no word wraps on any words.
  `spec/lean/Spec/P256Adx.lean` proves that `model_reduce` lands below p
  and is the Montgomery reduction, and `bin/diff_p256_arm64` holds the
  model to its `mulMont`.
- **Violation.** A PR runs the copy without the multiply bit:
  `inv70-p256-arm64-ignores-multiply-bit` runs a base multiplication on the
  copy under every answer. Every byte stays right, so no vector notices;
  `bin/widemul_runtime_test` counts the calls through the qemu lane's
  `widemul-dispatch` part. A PR breaks the assembly:
  `inv70-p256-arm64-round-drops-its-carry` drops the carry a product's
  first round leaves, and `inv70-p256-arm64-square-keeps-the-larger`
  inverts the square's final choice. `bin/p256_arm64_equiv_test` catches
  both through the same part. `inv70-p256-arm64-model-in-library` has make
  write `CH_P256_ARM64_MODEL` for a host object, which
  `test/widemul-builds.sh` catches. A PR breaks the model the assembly is
  held to: `inv70-p256-arm64-model-row-reads-a-wrong-word` multiplies the
  last row by the wrong word of a, which `bin/diff_p256_arm64` catches.
- See [decisions: Engineering](decisions.md#engineering), entry 215.

### INV-71 — a public SHAKE128 context takes the matrix stream alone

- **Claim.** `shake128_init_public` starts the SHAKE128 stream that
  `shake128_init` starts, and it is the only init that writes 0 to the
  context's `wipes_below`. In an object that wipes the stack below each
  SHA-3 call that ran the permutation (INV-17, decision 219), no wipe
  follows a call on such a context. Its two callers, `mlk_sample_ntt` and
  `mld_sample_ntt_cpu`, absorb the seed rho and two indices. ML-KEM's
  encapsulation key and ML-DSA-87's public key carry rho in the clear. So
  what a call on that context leaves in the stack comes from public bytes
  alone (decision 236).
- **Mechanism.** `shake_init` writes 1 to `wipes_below`, and
  `shake128_init_public` writes 0 after it. `shake_absorb` and
  `shake_squeeze` give `wipe_below_after` the value
  `permutes & s->wipes_below`, an AND of two words that are 0 or 1, so
  no branch reads the flag. The flag, the lengths and the position are
  public, so the choice of a wipe reads no secret. `keccak_hw.h`
  renames the call to `shake128_init_public_hw` in `sha3_hw.c`, whose
  object runs no wipe below.
- **Check.** *Semgrep tripwire*: `inv-71-public-shake-matrix-only`
  refuses a call of `shake128_init_public` or `shake128_init_public_hw`
  in a library source outside the two samplers. `bin/sha3_test` requires
  the public context's stream to equal `shake128_init`'s at splits on and
  around the rate, and `wipes_below` to be 1 after the two other inits.
  `bin/sha3_equiv_test` and `bin/sha3_equiv_test_host` start the ten
  kinds of call of INV-17 with `shake128_init` and `shake256_init`, and
  search the stack below each one. The `sha3_stream` proof runs each
  entry with both values of the flag. `test/hash-builds.sh` requires
  `mlkem_poly.c` and its `_hw` copy to call the public init.
- **Violation.** A PR skips the wipe in every context:
  `inv71-sha3-every-context-public` makes `shake_init` write 0, and
  `bin/sha3_equiv_test` catches it. A PR starts a secret stream on the
  public context: `inv71-noise-on-public-context` makes `mlk_sample_cbd`
  call the public init and then set SHAKE256's rate, which gives the same
  noise, and `test/lint-invariants.sh` catches it.
- See [decisions: Engineering](decisions.md#engineering), entry 236.

### INV-72 — a hash.h call runs where a session's hash would run, and refuses what an init refuses

- **Claim.** In a `HASH=on` object each of `hash.h`'s calls that takes
  a CPU value refuses with `CH_EINVAL` a value without `CH_CPU_PROBED` or
  with a bit the object does not define, and writes nothing. Each one it
  takes runs every hash on the path that value gives a session's hash: on
  the instructions or the kernel its bit names, and on the portable code
  without the bit. A stream runs its update and its final on the value
  its init took, and its final, or `ch_shake_wipe`, leaves the caller's
  whole state zero. A final writes no byte past its digest. The digests
  are FIPS 180-4's, SHA-512/256 among them, and FIPS 202's, HMAC is RFC
  2104's over SHA-256, SHA-384 and SHA-512, and HKDF is RFC 5869's
  (docs/decisions.md 246 and 278).
- **Mechanism.** `hash.c` asks `cpu.h`'s `cpu_value_ok`, the rule every
  init call asks, before it writes. A stream's struct keeps the hash's
  context and the value, and its update and final pass that value to
  the entries that end `sha256.h`, `sha512.h` and `sha3.h`, as a
  session's hashes do. HMAC and HKDF pass it to `hkdf.h`'s entries, whose
  `hash_on_instructions` reads the SHA-512 bit for SHA-384 and SHA-512.
  `hkdf.c`'s `hmac` takes SHA-512 under `CH_HASH` alone, so the key
  schedule's sizes do not move.
- **Check.** `bin/hash_test` runs RFC 6234's, RFC 4231's and RFC 5869's
  vectors, hashlib's SHA-512/256 over RFC 6234's SHA-512 messages, its
  SHA-3 and SHAKE, uneven splits and every refusal of `test/test_cpu.h`,
  under `CH_CPU_PROBED` and under this CPU's bits. It requires each final
  to leave zeros and to write no byte past its digest. `bin/sha512_test`
  and `bin/sha512_test_host` hold `sha512.c`'s two arms to OpenSSL's
  SHA-512/256 digests the same way, and `Spec.Sha512` generates the
  initial value by FIPS 180-4 §5.3.6 and compares it with the constant. `bin/hash_dispatch_test` counts the
  calls into each path, with stand-ins that run the portable code, so its
  verdict is the same on every CPU. The Wycheproof hash test runs the
  HMAC and HKDF suites. The `hash` proof holds each refusal, the path of
  each stream and each wipe over stubs of every hash, and the `hkdf512`
  proof holds `hmac_sha512`. `bin/diff` holds HMAC-SHA-512 and
  HKDF-SHA-512 to `Spec.Hkdf`.
- **Violation.** A PR admits a bit the object does not define:
  `inv72-hash-init-admits-undefined-bit` makes `ch_sha256_init` test
  `CH_CPU_PROBED` alone, and `bin/hash_test` catches it. A PR drops the
  caller's value from a stream: `inv72-hash-stream-keeps-probed-alone`
  makes `ch_sha512_init` keep `CH_CPU_PROBED`, every digest stays right,
  and `bin/hash_dispatch_test` catches it. A PR hashes a long HMAC-SHA-512
  key with SHA-384: `inv72-hmac-sha512-long-key-hashed-sha384`, which
  `bin/hash_test` catches through RFC 4231's 131-byte keys. Six more
  break SHA-512/256 (docs/decisions.md 278).
  `inv72-sha512-256-initial-value-word` changes a word of its initial
  value, `inv72-sha512-256-init-takes-sha384-value` starts the stream from
  SHA-384's, `inv72-sha512-256-final-writes-five-words` writes 40 bytes
  and `inv72-sha512-256-final-leaves-state` drops the final's wipe, which
  `bin/hash_test` catches. `inv72-sha512-256-device-final-writes-five-words`
  writes 40 bytes in a device object, which `bin/sha512_test` catches.
  `inv72-sha512-256-stream-keeps-probed-alone` keeps `CH_CPU_PROBED`, and
  `bin/hash_dispatch_test` catches it.
- See [decisions: Engineering](decisions.md#engineering), entry 246.

### INV-73 — a tcp-nonblocking session reads in place, and its handshake buffer serves the handshake alone

- **Claim.** A connected `TRANSPORT=tcp-nonblocking` session reads each
  record with `ch_read_in_place`, which opens it where it lies in the
  caller's input, with the plaintext over the ciphertext, `REC_HDR` bytes
  after the record's start. A record that fails has every byte wiped
  there, and a failure of another kind wipes the bytes the call opened,
  so no unverified plaintext stays in the caller's input. A
  post-handshake message in parts waits in the session and not in
  `cfg.buf` (INV-77). `cfg.buf` serves the
  handshake alone: the session wipes the bytes at its front that it
  wrote, `buf_written_len` of them, and sets its copy of the pointer to
  NULL when it connects, when it fails and when `ch_tcp_close` ends it,
  and a connected session never reads or writes it. Every AEAD path opens
  in place: ChaCha20-Poly1305 and AES-GCM, on the portable code and on
  each kernel a `ch_cfg.cpu` value picks (docs/decisions.md 247).
- **Mechanism.** `tcp_read.c` holds the read. It opens each record with
  `rec_open` at `pt == rec + REC_HDR`, which `aead.h` and `gcm.h` allow,
  and its `fail_into` wipes what the call opened before it seals the
  alert into the caller's reply. `hsr_feed`, the one call that writes the
  buffer, raises `buf_written_len` past each byte it writes, and
  `session.c`'s `tlsi_give_back_buf` wipes the bytes below it and forgets
  the pointer and the mark. The client calls it in `ch_tcp_out` when the
  session connects, the server in `ch_srv_tcp_in` after the record that
  completes the handshake, and `tlsi_wipe` and `tcp_nonblocking_wipe`
  call it on every failure and close. `ch_tcp_in` and `ch_srv_tcp_in`
  fail a connected session before they read a byte. `tls.h` declares no
  `ch_read` in this transport.
- **Check.** `bin/tcp_nonblocking_loop_test` and its two other builds
  read a ticket, a wait, a partial record, a ticket in two records, a
  record whose tag fails and a header no peer may send, each in place, and
  require each handshake buffer to be all zero and named by no session
  once the session connects, fails or closes. It also fills a pair of
  page-backed buffers with a sentinel before a handshake, and requires
  each to hold a run of zero bytes, then the sentinel alone, and a mark
  of 0 once both ends connect. Then it maps both buffers with `mmap`,
  takes away every access once both ends connect, and runs data each way,
  a KeyUpdate, a ticket, a ticket in two records, both closes and
  `ch_tcp_close`: a path that touched a buffer would stop the binary with
  SIGSEGV. `bin/record_in_place_test` opens records of each suite in
  place under each `ch_cfg.cpu` value that picks another kernel, at
  lengths on both sides of each kernel's threshold, and requires each
  open with a wrong tag to leave zeros or the ciphertext. The Zig API's
  `loop.zig` runs a client and a server through `read` (docs/zig.md).
  `make san-check` runs the loops under AddressSanitizer and
  UndefinedBehaviorSanitizer. There
  `test/tcp_nonblocking_exact_fit_tests.h` reads each record, each prefix
  of a record and a failed record from heap of their exact length, so a
  read or a wipe one byte past the caller's bytes stops the binary.
- **Violation.** A PR keeps the buffer at connect:
  `inv73-tcp-nonblocking-connect-keeps-handshake-buffer` on the client and
  `inv73-tcp-nonblocking-server-connect-keeps-handshake-buffer` on the
  server. A PR gives it back unwiped,
  `inv73-tcp-nonblocking-give-back-skips-wipe`, or with the pointer kept,
  `inv73-tcp-nonblocking-give-back-keeps-pointer`. A PR writes the buffer
  without the mark, `inv73-tcp-nonblocking-feed-skips-the-mark`, wipes the
  whole buffer again,
  `inv73-tcp-nonblocking-give-back-wipes-the-whole-buffer`, or keeps the mark
  after the give-back, `inv73-tcp-nonblocking-give-back-keeps-the-mark`. A PR
  keeps it on a failure or a close,
  `inv73-tcp-nonblocking-failure-keeps-handshake-buffer`. A PR keeps a split
  message in the buffer after connect,
  `inv73-tcp-nonblocking-split-message-waits-in-buffer`. A PR leaves a failed
  record in the caller's input, `inv73-tcp-nonblocking-failed-record-kept`.
  `bin/tcp_nonblocking_loop_test` catches each. A PR makes the AES-GCM open
  of a host object decrypt a pass before it hashes it, which only an open in
  place meets: `inv73-aes-gcm-open-writes-before-it-hashes`, which
  `bin/record_in_place_test` catches.
- See [decisions: Engineering](decisions.md#engineering), entries 247,
  249 and 250.

### INV-74 — a tcp-nonblocking session seals in place, every record of a write or none

- **Claim.** A connected `TRANSPORT=tcp-nonblocking` session seals each
  write with `ch_seal_in_place`, where the caller wrote the plaintext, in
  one run at `buf + REC_HDR`. It cuts the run into records of at most the
  smaller of `CH_TX_PT` and the peer's limit (INV-38), moves record i's
  plaintext forward by i × `REC_OVERHEAD` bytes and seals each record in
  its place, at the sequence number it takes in the order the records go
  out. The call seals every record of a write or none: a refusal on entry
  and an n above `ch_writable_len` write no byte of `buf` or `side` and
  change nothing, and a write that no key can seal fails the session with
  internal_error in `side` and writes no byte of `buf`. A KeyUpdate that a
  write needs goes into `side` before the records, and every record of
  the write goes out under one key. `ch_close_out` and `ch_fail_out` write
  their alert into the caller's `out`, and end the session even when the
  seal of the alert is refused at the last sequence number: they then
  answer `CH_ECAP` with a length of 0. Every seal call of the transport
  writes a length of 0 when `rec_seal` refuses its record, because
  `record.h` states none. No call of the transport sends through
  `cfg.send` (INV-28, docs/decisions.md 248).
- **Mechanism.** `tcp_seal.c` holds the calls. `seal_refusal` and the
  check of n against `ch_writable_len` run before any byte is written,
  and `key_for_write` decides the key before any record is sealed: the
  KeyUpdate into `side` when `records_before_key_update` answers fewer
  records than the write holds, and `fail_write` at the cap of KeyUpdates
  or where the sequence number would wrap. `seal_records` then moves and
  seals each record from the last to the first, sets the write key's
  sequence number to first + i before each seal, and leaves it at first
  + the record count. Every seal after the checks succeeds, and a
  `CH_ASSERT` halts if one does not. `tls_write_rules.h` holds the record
  limit, the KeyUpdate rule and the fill, which `tls_write.c` reads too.
- **Check.** CBMC: `tcp_seal`, `tcp_seal_suite` and `tcp_seal_rest` prove
  the calls' memory safety and the claims above over a havocked session,
  with the content of each record checked at a symbolic byte, at a buffer
  of 72 bytes (docs/verification.md). `key_update_seal` proves the
  KeyUpdate's seal, and `tcp_read` the fatal alert's, each over a
  `rec_seal` stub that writes any length when it refuses. `bin/tcp_nonblocking_loop_test`
  (`test/tcp_nonblocking_seal_tests.h`) seals writes of one record, a
  record less and a record more one byte, and three records and 100
  bytes, and has the server read each one back in place, with
  `ch_writable_len` held to each write to the byte and no byte past the
  records changed. It requires every refusal to write nothing and move no
  sequence number, a pending KeyUpdate in `side` before the records, a
  write that takes the last two sequence numbers before the wrap, the
  same write of one record more refused with internal_error, and a
  KeyUpdate due at the cap of KeyUpdates refused the same way. It closes
  and fails a session at the last sequence number, and requires
  `CH_ECAP`, a length of 0, the keys wiped and the session ended. The Zig
  API's loops seal through `seal` at both record sizes, and under
  `SUITE=aesgcm` across an AES-GCM key's ceiling (docs/zig.md).
  `bin/webpki_loop_tx_record` seals a handshake message of two records and
  a byte on the connected server and counts three records of
  `CH_TX_HANDSHAKE_PT` bytes at most. `make san-check` runs both loops
  under AddressSanitizer and UndefinedBehaviorSanitizer. There
  `test/tcp_nonblocking_exact_fit_tests.h` seals writes of one to three
  records into heap of the exact length of the records, with a side of
  one KeyUpdate record.
- **Violation.** A PR seals the records where the run left them,
  `inv74-seal-skips-the-move`, or without each record's sequence
  number, `inv74-seal-sequence-back-to-front`. A PR seals under the
  current key whatever is pending, `inv74-seal-skips-pending-key-update`, takes a
  write past the wrap, `inv74-seal-wraps-the-sequence-number`, keeps the
  session after a write no key can seal,
  `inv74-seal-failure-keeps-session`, seals past `cap`,
  `inv74-seal-past-cap`, or takes a short `side`,
  `inv74-seal-takes-a-short-side`. A PR closes with a fatal alert,
  `inv74-close-out-sends-a-fatal-alert`, or keeps the session when the
  close_notify's seal is refused, `inv74-close-out-keeps-session-at-wrap`.
  `bin/tcp_nonblocking_loop_test` catches each. A PR keeps the length
  that `rec_seal` wrote when it refused the KeyUpdate,
  `inv74-key-update-seal-keeps-a-refused-length`, which `key_update_seal`
  catches, or the alert, `inv74-seal-alert-keeps-a-refused-length`, which
  `tcp_read` catches. A PR cuts a nonblocking server's handshake records at
  `CH_TX_PT`, `inv38-nonblocking-handshake-record-past-stage`, which
  `bin/webpki_loop_tx_record` catches.
- See [decisions: Engineering](decisions.md#engineering), entry 248.

### INV-77 — a connected tcp-nonblocking session keeps a message in parts, and reads no byte of the caller's a second time

- **Claim.** `ch_read_in_place` takes one record each call. The bytes of a
  post-handshake message that a record leaves in parts wait in the
  session's own `tx`, at most `CH_HELD_MAX` of them, which is
  `CH_TX_HELLO`. So no call reads a byte of the caller's input that an
  earlier call consumed, and a caller that changes those bytes changes
  nothing the session reads. A client reads past a NewSessionTicket in
  parts that `tx` cannot hold, and gives the application no ticket for
  it. Any other message in parts of that length fails the session. A
  KeyUpdate that the session finishes from the bytes it holds must end
  its record, and no record of another type comes between the parts of a
  message (RFC 9846 §5.1). A message that leaves `tx` leaves the whole
  array wiped, and so does a session that fails or closes with a message
  in parts (docs/decisions.md 250).
- **Mechanism.** In `tcp_read.c`, `take_handshake` gives the front of a
  record's handshake bytes to the message in parts: `skip_ticket` reads
  past what a long ticket still has to send, and `join_held` copies into `tx`
  what the header lacks and then what the body lacks, and hands a whole
  message to `hspost_handle` with `ends_record` set only when it took
  every byte of the record. The whole messages after it are handled where
  they lie, and `hold_rest` holds what they leave. `hspost_part` in
  `handshake_post.c` reads a header and answers hold, read past or
  refuse. `wipe_held` and `session.c`'s `tlsi_wipe` wipe `tx`. `session.h`
  states `held_fill` and `skip_left`, and `CH_HELD_MAX`.
- **Check.** `bin/tcp_nonblocking_loop_test` and its two other builds run
  `test/tcp_nonblocking_parts_tests.h` on pairs whose handshake buffers
  hold a message longer than `tx`. They read a KeyUpdate in two records
  and open the next record under the next key. They read a ticket whose
  header comes in parts, several messages in two records, and a ticket
  longer than `tx` with its header whole and in parts, which gives no
  ticket and leaves the ticket after it whole. The caller writes over
  each record once it dropped it, and each ticket must reach
  `cfg.on_ticket` field for field. They require each refusal with its
  alert and with `tx` wiped: a record of application data inside a
  message, a KeyUpdate with bytes after it, a long KeyUpdate, a long
  message of another type, a long ticket on a server's session, a length
  past 2^14, and a header in parts that names no body.
  `proof/tcp_read_harness.c` proves the read for a session between
  messages, and `proof/tcp_read_parts_harness.c` for a session that holds
  a message, over every `held_fill`. `proof/tcp_read_joined_harness.c`
  proves that a joined message holds the bytes `tx` held and then the
  front of the record's plaintext. `proof/hspost_part_harness.c` proves
  `hspost_part` in a client's object and in one of both roles.
  `proof/handshake_post_harness.c` proves what `hspost_handle` leaves of a
  run, which the read's harness states in its stub.
- **Violation.** A PR drops the bytes of a message in parts,
  `inv13-tcp-nonblocking-read-drops-a-split-message`, or keeps them in
  `cfg.buf`, `inv73-tcp-nonblocking-split-message-waits-in-buffer`. A PR
  joins a message from the wrong bytes of its record,
  `inv77-joined-message-takes-the-wrong-bytes`. A PR lets a KeyUpdate from
  held bytes pass with bytes after it,
  `inv77-key-update-from-held-bytes-with-bytes-after`, or reads a record
  of application data inside a ticket it reads past,
  `inv77-data-record-inside-a-skipped-ticket`. A PR counts a long
  ticket's first bytes twice,
  `inv77-skipped-ticket-counts-its-held-bytes-twice`. A PR leaves a
  message's bytes in `tx` once it is handled,
  `inv77-held-message-leaves-tx-unwiped`, or when the session fails or
  closes, `inv77-failure-keeps-the-held-bytes`. A PR lets a server read
  past a long ticket, `inv77-server-reads-past-a-long-ticket`, or answers
  a long KeyUpdate with another alert,
  `inv77-long-key-update-keeps-unexpected-message`.
  `bin/tcp_nonblocking_loop_test` catches each.
- See [decisions: Engineering](decisions.md#engineering), entries 247
  and 250.

### INV-78 — a connected tcp-nonblocking session opens and seals at its own address alone

- **Claim.** A session of `TRANSPORT=tcp-nonblocking` holds the address
  its init call wrote, and `ch_read_in_place`, `ch_seal_in_place`,
  `ch_close_out`, `ch_fail_out` and `ch_close_in` refuse a connected
  session at any other address with `CH_EINVAL`, with no byte written and
  no field changed. So a copy of a session seals no record: the copy holds
  the write key and its sequence number, and a seal from it would use a
  nonce that the first session uses too. The claim does not cover a caller
  that writes saved bytes back to the session's own address
  (docs/decisions.md 251).
- **Mechanism.** `session.h` states `self`. `tcp_init` in
  `tcp_nonblocking.c` and `srv_tcp_init` in `srv_tcp_nonblocking.c` write
  it after they copy the configuration. `tls_read_in_place` and
  `tls_close_in` in `tcp_read.c`, and `seal_refusal`, `tls_close_out` and
  `tls_fail_out` in `tcp_seal.c`, compare it with the session's address
  before they read a key.
- **Check.** `bin/tcp_nonblocking_loop_test` and its two other builds run
  `test/tcp_nonblocking_address_tests.h`: a copy of a connected client and
  one of a connected server refuse each call with every output as it was,
  the sessions they were copied from still read and seal, and a session's
  bytes copied back to its own address read the next record.
  `proof/tcp_read_harness.c` and `proof/tcp_seal_harness.c` give `self`
  the session's address or another one, and prove that a call on a
  connected session at another address answers `CH_EINVAL` and changes
  nothing.
- **Violation.** A PR drops the check from the read,
  `inv78-read-answers-at-another-address`, from the seal,
  `inv78-seal-answers-at-another-address`, from the close,
  `inv78-close-answers-at-another-address`, or from the failure,
  `inv78-fail-answers-at-another-address`. A PR leaves `self` unwritten in
  a client's init, `inv78-client-init-writes-no-address`, or in a
  server's, `inv78-server-init-writes-no-address`, and then no session
  reads. A PR drops the check from the end of the input,
  `inv78-input-end-answers-at-another-address`.
  `bin/tcp_nonblocking_loop_test` catches each.
- See [decisions: Engineering](decisions.md#engineering), entry 251.

### INV-79 — a tcp-nonblocking session whose input ends with no close_notify fails

- **Claim.** `ch_close_in` is the caller's word that its transport ended.
  On a connected session that read no close_notify it fails the session:
  `CH_EIO`, decode_error sealed into the caller's `out`, every key wiped,
  and the bytes of a message in parts with them. After the peer's
  close_notify, or after this side's `ch_close_out`, it returns `CH_OK`
  and writes nothing, and the session stays as it was. So an end of input
  that the peer did not announce never reads as the end of the peer's data
  (RFC 9846 §6.1, docs/decisions.md 252). The claim holds for a caller
  that makes the call: chapulin reads no socket.
- **Mechanism.** `tls_close_in` in `tcp_read.c` reads `state` and
  `read_closed`, and fails through `tlsi_fail_into`, the funnel of every
  failure (INV-13, INV-17).
- **Check.** `bin/tcp_nonblocking_loop_test` and its two other builds run
  `test/tcp_nonblocking_input_end_tests.h`: an end with no close_notify on
  a client and on a server, after a data record and inside a message in
  parts, each with the peer reading the decode_error; an end after the
  peer's close_notify and one after this side's close; and each refusal.
  `proof/tcp_close_in_harness.c` proves the call over any session.
- **Violation.** A PR takes an end with no close_notify for a whole
  stream, `inv79-input-end-with-no-close-notify-passes`. A PR fails a
  session whose peer closed first,
  `inv79-input-end-after-close-notify-fails`. A PR leaves the session
  alive after the failure's code, `inv79-input-end-keeps-the-keys`.
  `bin/tcp_nonblocking_loop_test` catches each.
- See [decisions: Engineering](decisions.md#engineering), entry 252.

### INV-80 — `ch_seal_len_max`'s answer and the KeyUpdate its seal writes fit cap together

- **Claim.** On a connected `TRANSPORT=tcp-nonblocking` session, for every
  `cap` and every n from 1 to `ch_seal_len_max(t, cap)`, a `ch_seal_in_place`
  of n bytes made next passes `ch_writable_len`'s check, and its
  `records_len` and `side_len` add up to at most `cap`. A seal of one byte
  more takes more than `cap`. When that write needs no KeyUpdate, the
  answer is `ch_writable_len(t, cap)`. So a caller that sends `side`'s
  record and the records from one buffer keeps no rule of its own for
  when a KeyUpdate goes first (docs/decisions.md 253).
- **Mechanism.** `tls_seal_len_max` in `tcp_seal.c` passes
  `records_before_key_update` to `seal_len_max_in_place` in
  `tls_write_rules.h`. `key_for_write` compares the same value with a
  write's record count when it chooses the KeyUpdate, so the buffer and the
  record read one rule.
- **Check.** `Spec.TlsWrite.sealLenMaxInPlace_spec` proves the claim for
  `seal_len_max_in_place` at every size, and `bin/diff` holds the C to it.
  `proof/tcp_seal_len_max_harness.c` and `proof/tcp_seal_len_max_suite_harness.c`
  prove `tls_seal_len_max` over any session. `bin/tcp_nonblocking_loop_test`
  and its two other builds run `test/tcp_nonblocking_seal_len_max_tests.h`:
  with an answer pending, each `cap` up to two records, a KeyUpdate record and
  one byte, each answer sealed and one byte more. `bin/webpki_loop_aes` runs
  `test/key_limit_seal_len_max_cases.h`, the same at an AES-GCM key's ceiling
  under both suites.
- **Violation.** A PR answers `ch_writable_len`'s value and counts no
  KeyUpdate, `inv80-seal-len-max-counts-no-key-update`. A PR reads the records
  one key seals where the records before the KeyUpdate belong,
  `inv80-seal-len-max-reads-records-per-key`. A PR keeps the KeyUpdate's space
  on every write, `inv80-seal-len-max-keeps-space-always`. A PR keeps one byte
  too few for the KeyUpdate record, `inv80-seal-len-max-key-update-short`.
  `bin/tcp_nonblocking_loop_test` catches each. A PR counts a whole key's
  records before the KeyUpdate at an AES-GCM key's ceiling,
  `inv80-seal-len-max-ceiling-ignored`, and `bin/webpki_loop_aes` catches it.
- See [decisions: Engineering](decisions.md#engineering), entry 253.

### INV-81 — a 1-RTT packet opens under no key set the session does not hold

- **Claim.** On a `TRANSPORT=quic-nonblocking` session, `ch_quic_open`
  opens no 1-RTT packet under a slot of `app_rx` unless a set derived from
  a traffic secret is there. The previous slot is empty before the first
  key update and after `ch_quic_drop_previous_keys`. All three are empty
  before the 1-RTT keys exist, and after a discard of the level, a failure
  or a close. An empty slot holds zero bytes. The AEAD takes zero bytes as
  a key, so anyone can seal a packet under it. A packet that selects an
  empty slot is a discard, counted in `open_failures`, and its body is
  wiped, whatever its tag says. No handshake step sets a 1-RTT bit of
  `levels_ready` over empty slots. A server whose caller discards the level
  between the flight and the client's Finished completes its handshake with
  both bits clear, so `ch_quic_open`, `ch_quic_seal` and
  `ch_quic_key_update` return `CH_EINVAL`.
- **Mechanism.** `ch_quic_priv.app_rx_installed` holds one bit for each
  slot, `QUIC_KEY_SET_BIT`. `install_application_keys` writes the bits of
  the current and the next set in the step that derives them.
  `quic_key_update` sets the previous set's bit when it moves the current
  set there. `quic_drop_previous_keys` clears that bit after its wipe, and
  `quic_discard` and `quic_fail.c`'s wipe write 0 after theirs. The server
  derives the 1-RTT keys with its flight and reports the read direction
  when the client's Finished verifies. That step derives nothing, so it
  reports the direction only where `application_read_keys_held` reads the
  current set's bit. `quic_packet_open_application` takes the bits and
  builds a mask from them and from the selected set. It runs the AEAD
  either way, so the time a packet takes shows nothing of which set it
  selected (RFC 9001 §9.5), and the one branch reads the combined verdict.
  No step compares key bytes.
- **Check.** *semgrep-structural*: `inv-81-receive-set-wipe-clears-bits`,
  `inv-81-previous-set-move-sets-bit`,
  `inv-81-server-read-announce-guarded` and
  `inv-81-open-reads-session-bits`. `proof/quic_packet_harness.c` proves
  that no open reports a set whose bit is clear.
  `proof/srv_quic_harness.c` proves that the client's Finished sets the
  read bit only where the current set was held before it.
  `bin/quic_loop_test` runs `test/quic_loop_previous.h`: a packet under 32
  zero key bytes and a zero IV is a discard before any key update, and
  after an update and a drop, and opens when the slot's bit is set. A
  packet the peer sealed before an update opens under the kept set and is a
  discard once the set is dropped. It also runs `test/quic_loop_discard.h`,
  which discards the level before the flight, between the flight and the
  client's Finished, and after the handshake. A packet under zero bytes is
  a discard for each of the three slots, with the read bit set over the
  wiped sets as well. A packet that selects a slot opens under each value of
  the three bits that holds the slot's bit, and under no other.
  `bin/quic_loop_webpki` runs that file under a public chain, and
  `bin/quic_loop_aes` under each cipher suite.
- **Violation.** A PR opens a packet under an empty slot,
  `inv81-quic-previous-absent-opens`, `inv81-quic-current-absent-opens` and
  `inv81-quic-next-absent-opens`, or judges one slot by another's bit,
  `inv81-quic-next-reads-current-bit`. A PR reports 1-RTT read at the client's
  Finished whether or not the session holds the set,
  `inv81-srv-quic-finished-restores-read`. A PR leaves the bits set after a
  discard, `inv81-quic-discard-keeps-installed-bits`, or the previous set's
  after a drop, `inv81-quic-previous-bit-never-cleared`. A PR never sets
  that bit, so a delayed packet is a discard,
  `inv81-quic-previous-bit-never-set`. `bin/quic_loop_test` catches each. A
  PR wipes the sets on a failure and keeps the bits,
  `inv81-quic-fail-keeps-installed-bits`, and `test/lint-invariants.sh`
  catches it.

### INV-41 — a host object's RSA arithmetic wraps no sum and gives the portable code's answers

- **Claim.** `rsa_mont64.c`, the Montgomery arithmetic on 64-bit words
  that a host object runs for `rsa_vp1`, computes for every odd modulus
  the bytes `rsa_mont.c`'s 32-bit arithmetic computes, which stays the
  reference. `rsa_sign64.c`, the signer on those words that a host
  session runs when it states its multiply, computes a signature from
  the key's primes by the Chinese remainder theorem, and writes for
  every key and every encoded message the bytes `rsa_sign.c`'s ladder
  writes from n and d, which stays the reference too. No sum in
  `rsa_mont64.c` wraps: a product of two words is at most
  (2^64 - 1)^2, and with a word of the running sum and a carry added it
  is at most 2^128 - 1. The file computes in `uint64_t` and `unsigned
  __int128`, where C defines every wrap, so a sum that left that range
  would not fault: it would compute a wrong value. The one exception is
  the step `rsa_mont64.h` defines for the inner loops,
  `rsa_mont64_mul_add_add`, in the compare form clang reads: its two
  64-bit adds wrap on purpose, each carrying by the compare after it.
  gcc reads the step's sum form, one 128-bit sum, because it keeps the
  compare form's product in a stack slot of its own (decision 117).
  Under clang for arm64 a multiplication or a square whose word count
  is a multiple of 4 runs on `rsa_mont64_blocks.c`'s blocks of four
  words instead (decision 118), which write the words the loops write
  and wrap no sum either. Under gcc for x86-64 every multiplication and
  square runs on `rsa_mont64_addcarry.c`'s rows (decision 122), whose
  carries go down `_addcarry_u64` chains, which write those words too and
  wrap no sum. On x86-64 a session whose `ch_cfg.cpu` holds
  `CH_CPU_AVX512_IFMA` runs the public operation on `rsa_ifma.c`, in
  digits of 52 bits on AVX-512 IFMA, for an odd modulus whose bit
  length is a multiple of 64, at least 2,048 (decision 119). That kernel
  writes `rsa_mont64.c`'s bytes for every base of the modulus's length,
  and wraps no sum either: a lane stays below 2^61, and a scalar sum
  below 2^106. It wipes nothing, so only `rsa_mont.c`'s `rsa_vp1_cpu`
  calls it. On x86-64 a session whose `ch_cfg.cpu` holds
  `CH_CPU_AVX512_IFMA` and `CH_CPU_CONSTANT_TIME_MULTIPLY` signs on
  `rsa_ifma_sign.c`, whose two exponentiations run on the same product
  and write the words of `rsa_sign64.c`'s window, and checks each
  signature on that kernel through `rsa_vp1_cpu`; `rsa_sign64.c` wipes
  the stack below each of the two calls and the vector registers after
  it (decision 120). Every other session signs on the window.
  A session whose value holds `CH_CPU_AVX2` and not
  `CH_CPU_AVX512_IFMA` runs the public operation for the same moduli on
  `rsa_avx2.c`, in digits of 28 bits, or 27 above RSA-3072, on AVX2
  (decision 122). That kernel writes `rsa_mont64.c`'s bytes for every base
  too, and no lane of its sums wraps: a lane holds at most 2n products of
  two digits and two carries below 2^(64 - D). It takes public input
  alone, wipes nothing, and runs for `rsa_vp1_cpu` alone, which the
  signer's check never sends to it: that check runs on the IFMA kernel or
  on `rsa_mont64.c`.
- **Mechanism.** Every product is one `ct_mul128`. A round of
  `rsa_mont64_mont_mul` adds one product, one word and one carry in each
  of its two steps, and its top step adds two carries to a word that is 0,
  1 or 2. `rsa_mont64_mont_square` keeps that pass and adds a_i V_i in
  a round, with V_i = a_i B^i + 2 (a_{i+1} B^{i+1} + ... + a_{k-1}
  B^{k-1}), each sum still a product, a word and a carry, and a top word
  that reaches 2. A subtraction adds the complement of the subtrahend and one,
  so its words carry where a borrow would wrap. `rsa_mont.c` compiles to
  a call into this file under `-DCH_CPU_RUNTIME` and to the 32-bit
  arithmetic without it, so an object holds one of the two. For a
  modulus whose top bit is set, its host arm computes no R^2: a long
  division of its own multiplies the base by R modulo n, and its
  estimate of each quotient word is at most 2 above the word
  (docs/decisions.md 208). It takes `rsa_mont64_modulus_init` for any
  other modulus.
  A block adds a word times four words and a carry word to four words
  of the running sum: the low halves of the four products go down one
  chain of 128-bit sums and the high halves down another, each sum two
  words and a carry, and the five words hold the result, which is at
  most 2^320 - 1. The blocks' square adds the cross products once,
  doubles them and adds the squares before a pass that adds the
  multiples of m, and up to 32 words a square runs as the blocks'
  multiplication of a by itself. A row of the rows adds a word times a
  number to the running sum four words a block: each product takes its
  own word of the sum in one 128-bit sum, and one chain of four adds with
  carry adds the block's carry word, the low words and the high words one
  word up, so a block's five words hold its sum, which is below 2^320.
  The multiplication adds a[i] * b and then u * m at word i of a sum of
  2k + 1 words that never moves down, and the square has the blocks'
  shape.
  `rsa_sign64.c` multiplies only through that file. It reduces the
  encoded message modulo each prime with three multiplications and a
  sum, raises each to dp or dq, reading the exponent one hexadecimal
  digit a step, squaring four times and multiplying by the table entry
  the digit names, and joins the halves by Garner's formula, which
  `rsa_mont64.c`'s sum, difference and plain product compute. It
  compiles `rsa_sign.c`'s entry around that, and both entries call
  `rsa_pss_encode.c`'s PSS encoder, so the two signers encode alike. A host object holds both signers, and `widemul.h` picks
  one for a session from its multiply bit (INV-16).
  The kernel takes n = ceil((64k + 2) / 52) digits for k words, so that
  4m < R' = 2^(52n). Each round of its almost-Montgomery product adds
  a * b[i] and quotient * m to eight-digit registers with VPMADD52LUQ
  and VPMADD52HUQ, four pieces below 2^52 to each lane, and moves every
  lane down one, so after the most rounds, 79, a lane is below 2^61.
  Digit 0 runs in a scalar word on `ct_mul128`, whose sum of two
  products and the word is below 2^106, and the quotient keeps its low
  52 bits. `normalize_digits` carries each lane's bits above 52 once,
  then carries single bits through a mask register, and drops the carry
  out of the top lane, which a product's sum below 2^(52n) leaves zero.
  A product of a and b is below a * b / R' + m, so below 2m for the
  operands `rsa_ifma_public` gives it, and one subtraction of m ends the
  operation. `rsa_mont.c`'s `power_of_two_mod` computes the 2^(104n)
  mod m the first product takes, with the division's step above.
  The signer's kernel runs that product on a prime of k words, 16 to 24
  or to 32 under `TRUST=webpki`, in 3 to 5 registers, and runs a round
  under p beside the same round under q. It holds a number x as
  x R' mod m, where `rsa_mont64.c` holds x R mod m, R = 2^(64k), and
  R' = R 2^spare. So `state_setup` doubles R mod m and the base spare
  times modulo m into the table's first two entries, the window runs on
  the product, and the last product, by R mod m, leaves the power in
  `rsa_mont64.c`'s domain below 2m, which `state_finish` reduces with the
  word above the k words.
  The AVX2 kernel takes n = ceil((64k + 2) / D) digits, D = 28 up to 48
  words and 27 above, so that 4m < R' = 2^(Dn). Its almost-Montgomery
  product adds rows of four digits at a time: each row's digit of b times
  a, and the row's y times m, to four-lane registers of a running sum
  with VPMULUDQ, whose products are below 2^(2D). A scalar triangle per
  register computes the four y's, each the digit that makes its lane a
  multiple of 2^D, and carries each lane's bits above D into the lane
  above; a last pass carries the result's lanes. A lane then holds at
  most 2n products and two carries below 2^(64 - D), below 2^64 for 110
  digits of 28 bits and 152 of 27, the most each width takes. A square
  adds each cross product once, from a multiplier of twice the row's
  digit, and so puts in each lane what the multiplication of a by itself
  puts there. A product of a and b is below a * b / R' + m, so below 2m,
  and one subtraction of m ends the operation. The chain starts from the
  signature times 2^(Dn) mod m, which `rsa_mont.c`'s
  `base_times_power_of_two_mod` computes on the same long division and
  one division by a power of two, so it computes no product by 2^(2Dn)
  mod m (decision 233).
- **Check.** CBMC, with `--unsigned-overflow-check` on the lines whose
  claim is a sum: `rsa_mont64_sums` runs the shipped multiplication at
  four words over any operands, `rsa_mont64_ops` the comparison, the
  subtraction, the doubling and the byte marshalling at the build's
  bound, and `rsa_mont64_mul128` proves the real `ct_mul128` meets the
  bound the others take as a contract (`proof/rsa_mont64_stubs.h`). The
  same file puts the 128-bit sum of a product and two words in the
  step's place, and `rsa_mont64_step` and `rsa_mont64_step_sum` prove
  that each form of the step returns that sum's two words for every
  input and every product the contract admits. `rsa_mont64_blocks_sums`
  runs the blocks at four and eight words with the check on, and
  `rsa_mont64_blocks` proves their memory accesses at the bound.
  `rsa_mont64_addcarry_sums` and `rsa_mont64_addcarry` do the same for
  the rows, on the 128-bit sum form of their add with carry, which CBMC
  reads.
  `rsa_mont64_mul`, `rsa_mont64_init` and `rsa_mont64_public` prove the
  memory accesses of the multiplication and the square, the modulus
  setup and the public operation at that bound, and `rsa_mont_host`
  those of the host arm's `rsa_vp1` with its division, and
  `rsa_mont_host_blocks` and `rsa_mont_division_sums` those of the
  division's step in blocks and its sums.
  `spec/lean/Spec/RsaDivision.lean` proves that the division writes the
  base times R mod n and that the public operation writes the 65537th
  power, on a model of the C that `bin/diff_rsa_division` holds the C
  to (docs/decisions.md 208). The values are
  held by `bin/rsa_equiv_test`, which compiles both arms of `rsa_mont.c`
  into one binary and requires the same bytes from each over random
  moduli at every length, moduli at the word edges, a modulus whose
  division takes the largest estimate, moduli of every bit length near a
  word boundary, and the signatures 0, 1 and n - 1, whose powers are
  known, and holds the square to the multiplication of a number by
  itself at every word count. It runs the step's form its compiler
  picks, and `bin/rsa_equiv_test_compare` and `bin/rsa_equiv_test_sum`
  run each form under any compiler, with the blocks off.
  `bin/rsa_blocks_equiv_test` builds the blocks under any compiler and
  holds their words to the loops' at every word count from 1 to 64, and
  their square to their multiplication of a by itself at every multiple
  of 4. It also holds the blocks' last subtraction to the loops', and
  `rsa_mont64_blocks_reduce` proves the two equal for every input at
  four and eight words (docs/decisions.md 209). `bin/rsa_equiv_test`
  holds the byte moves to a loop of one byte at a time at every length,
  and `rsa_mont64_bytes` proves that up to 24 bytes.
  `bin/rsa_addcarry_equiv_test` does the same for the rows at every
  word count, on `_addcarry_u64` on x86-64 and on the sum form elsewhere,
  and `test/docker-aes-runtime-qemu.sh rsa-addcarry` runs it and
  `bin/rsa_sign_equiv_test` as gcc builds them for x86-64 on any machine.
  The values are held too by
  `bin/rsa_test_host` and
  `bin/rsa_pkcs1_test_host`, the
  two verifiers' openssl vectors on the 64-bit arm; and by the host
  Wycheproof test. `test/widemul-builds.sh` holds each arm to its object.
  For the signer, `rsa_sign64_window` proves, with the wrap check on,
  that a digit is the half of the byte its index names and that the read
  of the table writes the entry at its index, `rsa_sign64_power` proves
  the exponentiation's memory accesses at the longest exponent and at
  the largest word count, and `rsa_sign64_crt` those of the reduction,
  the recombination, the key test and the signature's check, each over
  contracts of `rsa_mont64.c`'s entries (`proof/rsa_sign64_stubs.h`).
  `rsa_mont64_ops`, `rsa_mont64_sums` and `rsa_mont64_mul` hold the sum,
  the difference and the plain product as they hold the multiplication.
  `bin/rsa_sign_equiv_test` requires the ladder's bytes from the 64-bit
  signer under four keys openssl minted, RSA-2048, RSA-2112, whose
  primes are half a word past a whole number, RSA-3072 and RSA-4096,
  over the messages 0, 1 and n - 1 and random ones. It holds the window
  to the ladder under random moduli of 256 bytes over exponents whose
  digits sit at an edge, and at smaller sizes to a square-and-multiply
  that keeps no table. `bin/rsa_sign_test_host` requires OpenSSL's
  signatures from both signers, the host Wycheproof test runs the private
  operation on each from Wycheproof's keys, and `bin/diff_rsa_sign64`,
  in `make diff`, requires the Lean spec's signatures from each.
  For the AVX-512 IFMA kernel, CBMC and Lean prove parts of the
  arithmetic over `test/rsa_ifma_model_lanes.h`, each lane operation in
  portable C, and nothing proves the instructions equal to that model.
  The `rsa_ifma` harnesses compile the kernel's own text over the model.
  They prove that `rsa_ifma_public` and each copy of the product read and
  write inside their arrays at every register count, that no sum in a
  product wraps at one and two registers, and that `power_of_two_mod`
  reads and writes inside its arrays at the exponents `rsa_vp1_cpu`
  passes. `spec/lean/Spec/RsaIfma.lean` models the product round by
  round and `normalize_digits` with the C's masks. It proves that a
  product of operands below 2m is below 2m and congruent to
  a b / 2^(52n) mod m, that no lane passes 2^61 in up to 128 rounds,
  that `normalize_digits` keeps the number it was given, that the steps
  of `power_of_two_mod` from its start bit give 2^e mod m, and that the
  chain `rsa_ifma_public` runs writes base^65537 mod m.
  `bin/diff_rsa_ifma`, in `make diff`, holds the C over the model to the
  spec's operations. No proof drives `rsa_vp1_cpu`, and the spec takes
  each step of `power_of_two_mod` as rem 2^64 mod m rather than
  modeling its division. Tests hold the rest. `bin/rsa_ifma_model_test`
  compiles the kernel and `rsa_mont.c`'s dispatch over the model, and
  on every machine requires `rsa_vp1`'s bytes from `rsa_vp1_cpu` under
  `CH_CPU_AVX512_IFMA` at
  every word count from 32 to 64, one call into the kernel under the bit
  and none without it, each product's digits below 2^52 and its number
  below 2m, and on lanes chosen for its carries a `normalize_digits`
  that keeps the number it was given. `bin/rsa_ifma_model_test_384`
  requires the same at the 384-byte bound, from 32 to 48 words, the
  layout every host object but a `TRUST=webpki` one compiles.
  `bin/rsa_ifma_equiv_test` holds the instructions to that model on an
  x86-64 CPU with AVX-512 IFMA, and the nightly's `rsa-ifma-sde` job
  runs it under Intel SDE's model of such a CPU.
  `test/widemul-builds.sh` requires the 512-bit instructions in
  `rsa_ifma.c`'s x86-64 object and in no other RSA source, a call to the
  kernel from `rsa_vp1_cpu` and not from `rsa_vp1`, no other library source
  that includes `rsa_ifma.h` or calls into it, no device object that
  lists the file, and no library build that names `CH_RSA_IFMA_MODEL`.
  docs/verification.md, "The AVX-512 IFMA public operation", lists each
  test. For the signer's kernel the `rsa_ifma_sign` harnesses prove the
  memory accesses of each copy of the pair, of the setup and the finish
  at every prime word count and of the whole exponentiation, that
  `table_select` writes the digit's entry and that the conversions are
  inverse, and `rsa_sign64_ifma` proves that `rsa_sign64.c`'s arm hands
  the kernels the key's integers and wipes after each. The Lean spec's
  `signPower_eq` proves that the window over its model of the product
  writes b^e R mod m for the base b R mod m, and `bin/diff_rsa_ifma`
  holds the C to that model at every prime word count.
  `bin/rsa_ifma_sign_model_test` holds the pair to `rsa_sign64_power`
  and the signer under the two bits to the window over the lane model
  on every machine, and `bin/rsa_ifma_sign_equiv_test` does the same on
  the instructions; docs/verification.md, "The AVX-512 IFMA signer",
  lists each test.
  For the AVX2 kernel, CBMC and Lean prove parts of the arithmetic
  over `test/rsa_avx2_model_lanes.h` in the same way, and nothing proves
  the instructions equal to that model. The `rsa_avx2` harnesses prove
  that each step of `rsa_avx2_public`, made once, reads and writes inside
  its arrays at the smallest and the largest word count of each copy of
  the product, the conversions between words and digits at every word
  count, that no sum of a product wraps at 2 and 3 groups, and that
  `base_times_power_of_two_mod` reads and writes inside its arrays at the
  exponents `rsa_vp1_cpu` passes. `spec/lean/Spec/RsaAvx2.lean`
  models the product lane by lane and proves that a square's rows put in
  each lane what the multiplication of a by itself puts there, that no
  lane passes 2^64 at the C's digit widths and counts, that a product of
  operands below 2m is below 2m and congruent to a b / 2^(Dn) mod m, that
  `base_times_power_of_two_mod` writes base 2^(Dn) mod m, and that the
  chain `rsa_avx2_public` runs from it writes base^65537 mod m.
  `bin/diff_rsa_avx2`, in `make diff`, holds the C over the model to the
  spec's operations. `bin/rsa_avx2_model_test` and
  `bin/rsa_avx2_model_test_384` compile it and `rsa_mont.c`'s dispatch over
  `test/rsa_avx2_model_lanes.h` and require, on every machine,
  `rsa_vp1`'s bytes from `rsa_vp1_cpu` under `CH_CPU_AVX2` at every word
  count from 32 to the bound, one call into the kernel under the bit and
  none without it, each product's digits below 2^D and its number below
  2m, and each square equal to the multiplication of its operand by
  itself, lane for lane. `bin/rsa_avx2_equiv_test` holds the instructions
  to that model on an x86-64 CPU with AVX2, and
  `test/docker-aes-runtime-qemu.sh rsa-avx2` runs it under QEMU's model
  of one. `test/widemul-builds.sh` requires the 256-bit instructions in
  `rsa_avx2.c`'s x86-64 object, one VPMULUDQ to a product, a call from
  `rsa_vp1_cpu` and not from `rsa_vp1`, and the same separations it
  requires of `rsa_ifma.c`. docs/verification.md, "The AVX2 public
  operation", lists each test.
- **Violation.** A PR adds both carries into one sum, which can then
  wrap; makes the running sum one word short; subtracts with a borrow
  that wraps; copies a product out without its last subtraction; drops
  the running sum's top word; squares R^2's seed four times where five
  are needed; stops the low word's inverse one step short; lets the
  host arm's division divide past 2^64 where it caps the estimate; drops the
  top bit of 2a from a square's round, or reads it at the word above the
  square; or drops the carry from the word below in either form of the
  step. `make test-invariants` runs the seven before the last as
  `inv41-rsa-mont64-final-subtract-dropped`,
  `inv41-rsa-mont64-top-word-dropped`, `inv41-rsa-mont64-r2-four-squarings`,
  `inv41-rsa-mont64-inverse-five-steps`,
  `inv41-rsa-mont-r2-estimate-not-capped`,
  `inv41-rsa-mont64-square-top-bit-dropped` and
  `inv41-rsa-mont64-square-next-word-from-double`, through
  `bin/rsa_equiv_test`, the last as `inv41-rsa-mont64-step-drops-a-carry`
  and `inv41-rsa-mont64-step-sum-drops-the-carry`, through
  `bin/rsa_equiv_test_compare` and `bin/rsa_equiv_test_sum`,
  and the first three as `inv41-rsa-mont64-carries-in-one-sum`,
  `inv41-rsa-mont64-sum-one-word-short` and
  `inv41-rsa-mont64-borrow-wraps`, through `proof/prove-one.sh`, in the
  nightly's proof-backed job. Or, in the blocks, it drops a block's low
  carry, the bit the square's doubling moves up a word, the doubling of
  a row's cross products or the top word of a row, or runs the blocks at
  every even word count: `inv41-rsa-mont64-blocks-low-carry-dropped`,
  `inv41-rsa-mont64-blocks-square-bit-not-moved`,
  `inv41-rsa-mont64-blocks-square-not-doubled`,
  `inv41-rsa-mont64-blocks-square-top-word-dropped` and
  `inv41-rsa-mont64-blocks-even-word-counts`, which
  `bin/rsa_blocks_equiv_test` catches; or adds a round's top word and
  both carry words in one 64-bit sum,
  `inv41-rsa-mont64-blocks-top-in-one-word`, which
  `rsa_mont64_blocks_sums` catches in the proof-backed job. Or, in the
  blocks' last subtraction, it drops the carry of a block's second chain
  or keeps the wrong one of its two values under the mask:
  `inv41-rsa-mont64-blocks-reduce-second-carry-dropped` and
  `inv41-rsa-mont64-blocks-reduce-keeps-the-sum`, which
  `bin/rsa_blocks_equiv_test` catches. Or, in the byte moves, it drops
  the word of the bytes at the front of a number, or writes those bytes
  in the other order: `inv41-rsa-mont64-bytes-top-word-dropped` and
  `inv41-rsa-mont64-bytes-front-bytes-reversed`, which
  `bin/rsa_equiv_test` catches. Or, in the
  host arm's division, it starts from a base it did not bring below the
  modulus, or runs one step short:
  `inv41-rsa-mont-division-base-not-reduced` and
  `inv41-rsa-mont-division-one-step-short`, which `bin/rsa_equiv_test`
  and `bin/rsa_equiv_test_compare` catch. Or, in the division's step in
  blocks, it keeps the estimate in the word above the remainder, drops
  the carry of a block's second chain where it adds the modulus back, or
  runs the blocks at every even word count:
  `inv41-rsa-mont-division-blocks-estimate-kept`,
  `inv41-rsa-mont-division-blocks-second-carry-dropped` and
  `inv41-rsa-mont-division-blocks-even-word-counts`, which
  `bin/rsa_equiv_test_blocks` catches on every machine. Or, in the
  rows, it drops a block's carry out or the carry word it starts from, a
  row's tail carry or the bit the square's doubling moves up a word:
  `inv41-rsa-mont64-addcarry-chain-carry-dropped`,
  `inv41-rsa-mont64-addcarry-chain-skips-w`,
  `inv41-rsa-mont64-addcarry-tail-carry-dropped` and
  `inv41-rsa-mont64-addcarry-square-bit-not-moved`, which
  `bin/rsa_addcarry_equiv_test` catches on every machine; hands
  `_addcarry_u64` a carry in of zero, or turns the rows off under gcc
  for x86-64: `inv41-rsa-mont64-addcarry-intrinsic-carry-in-dropped` and
  `inv41-rsa-mont64-addcarry-off-under-gcc`, which
  `test/docker-aes-runtime-qemu.sh rsa-addcarry` catches; turns them on
  under clang, `inv41-rsa-mont64-addcarry-under-clang`, which
  `test/widemul-builds.sh` catches; or adds a round's top word and its
  carry word in one 64-bit sum, `inv41-rsa-mont64-addcarry-top-in-one-word`,
  which `rsa_mont64_addcarry_sums` catches. Or a PR
  starts the read of the table at its second entry, or reads the low
  half of each exponent byte first:
  `inv41-rsa-sign64-table-read-skips-entry-zero` and
  `inv41-rsa-sign64-digits-low-half-first`, which
  `bin/rsa_sign_equiv_test` catches. Or it reduces the message's high
  words with R^2 where R^3 is needed, `inv41-rsa-crt-half-reduced-with-r2`:
  the signature's check then refuses every signature (INV-42), and the
  same binary reports it. Or, in the AVX-512 IFMA kernel, a PR leaves
  lane 0 of a product as the rounds wrote it in place of `digit_zero`,
  multiplies the quotient by a's digits in the second pass of high
  halves, keeps all 64 bits of the quotient, starts the power from the
  base in place of `digit_r2`, or never takes a third digit into a word;
  or it breaks a carry of `normalize_digits`: the one a register's top
  lane generates, the one between registers, one that passes through a
  lane at 2^52 - 1, or the one out of the top lane, which it must drop.
  Or `rsa_mont.c` hands the kernel 2^(52n) mod m in place of
  2^(104n) mod m, runs `power_of_two_mod` one step short, starts it at
  bit 0 of the top word whatever the exponent, or hands the kernel an
  even modulus. `inv41-rsa-ifma-digit-zero-dropped`,
  `inv41-rsa-ifma-high-pass-reads-a-for-m`,
  `inv41-rsa-ifma-quotient-unmasked`, `inv41-rsa-ifma-power-skips-r2`,
  `inv41-rsa-ifma-words-drop-third-digit`,
  `inv41-rsa-ifma-normalize-drops-generate-from-below`,
  `inv41-rsa-ifma-normalize-drops-carry-between-registers`,
  `inv41-rsa-ifma-normalize-carries-skip-propagate`,
  `inv41-rsa-ifma-normalize-keeps-top-carry`,
  `inv41-rsa-mont-ifma-power-52n`,
  `inv41-rsa-mont-ifma-power-one-step-short`,
  `inv41-rsa-mont-ifma-power-starts-at-bit-zero` and
  `inv41-rsa-mont-ifma-takes-even-modulus` make each, and
  `bin/rsa_ifma_model_test`, which runs the kernel's own text and the
  dispatch over the lane model, catches each on every machine. Bit 0 is
  the right start at RSA-2048, where 104n is a multiple of 64, and the
  wrong one at RSA-3072, where the binary sees it. Or `rsa_mont.c`'s
  `use_ifma` answers 1 or 0 whatever the session's value says:
  `inv41-rsa-ifma-runs-without-cpu-bit` and
  `inv41-rsa-ifma-ignores-cpu-bit`, which the same binary catches through
  its count of the calls `rsa_vp1_cpu` makes into the kernel. Or the
  product's switch hands the copy for eight registers a in place of b:
  `inv41-rsa-ifma-eight-register-copy-takes-a-for-b`, which
  `bin/rsa_ifma_model_test_384` catches at the bound a server object
  compiles. Or the Makefile writes
  `CH_RSA_IFMA_MODEL` for a host object, so the library runs the model in
  place of the instructions: `inv41-rsa-ifma-model-in-library`. Or the
  file drops its target attribute, or the signer includes `rsa_ifma.h`
  or checks its signatures on the kernel through a declaration of its
  own: `inv41-rsa-ifma-without-target`,
  `inv41-rsa-sign64-includes-rsa-ifma` and
  `inv41-rsa-sign64-checks-on-rsa-ifma`. `test/widemul-builds.sh`
  catches those four. Or a caller that
  holds a session hands an RSA verifier 0 in place of its `ch_cfg.cpu`:
  the pinned CertificateVerify, `ch_srv_check`'s check of the RSA
  identity, the webpki CertificateVerify, or the chain walk's issuer or
  anchor link. `inv41-rsa-ifma-pinned-certificate-verify-drops-cpu`,
  `inv41-rsa-ifma-srv-check-drops-cpu`,
  `inv41-rsa-ifma-webpki-certificate-verify-drops-cpu`,
  `inv41-rsa-ifma-webpki-issuer-drops-cpu` and
  `inv41-rsa-ifma-webpki-anchor-drops-cpu` make each, and
  `bin/tcp_blocking_loop_host` and `bin/webpki_auth_host`, which count the
  calls into `rsa_ifma_public` per caller, catch them under
  `test/docker-aes-runtime-qemu.sh rsa-ifma-callers`. Or a round keeps
  the low bits of its scalar sum in `digit_zero`, `words_to_digits`
  reads one word past the count, the model's VPMADD52HUQ adds the bits
  from 51 up, or `power_of_two_mod` writes its start bit one word above
  the top: `inv41-rsa-ifma-digit-zero-keeps-low-bits`,
  `inv41-rsa-ifma-reads-word-past-count`,
  `inv41-rsa-ifma-model-high-half-from-bit-51` and
  `inv41-rsa-mont-power-start-past-top-word`, which the `rsa_ifma_sums`,
  `rsa_ifma_public_5`, `rsa_ifma_lanes` and `rsa_mont_power` proofs
  catch. Or `normalize_digits` hands the register above bit 6 of its
  generate mask in place of bit 7:
  `inv41-rsa-ifma-normalize-generate-from-bit-six`, which
  `bin/diff_rsa_ifma` catches. Or, in the signer's kernel, a PR runs the
  second prime's rounds under the first prime's digits, doubles R mod m
  one time fewer than spare, leaves out the last product by R mod m,
  keeps no entry in `table_select`, or drops the word above the k words
  in `state_finish`: `inv41-rsa-ifma-sign-second-prime-on-first`,
  `inv41-rsa-ifma-sign-setup-short-of-spare`,
  `inv41-rsa-ifma-sign-stays-in-kernel-domain`,
  `inv41-rsa-ifma-sign-table-select-keeps-none` and
  `inv41-rsa-ifma-sign-finish-drops-top-word`, which
  `bin/rsa_ifma_sign_model_test` catches. Or `rsa_sign64.c`'s
  `use_ifma` reads one of its two bits alone, or `both_powers` returns
  without the wipe of the stack below:
  `inv41-rsa-sign64-ifma-ignores-ifma-bit`,
  `inv41-rsa-sign64-ifma-ignores-multiply-bit` and
  `inv41-rsa-sign64-ifma-skips-stack-wipe`, which the same binary
  catches through its counts of the calls. Or it returns without the
  wipe of the registers, or the server signs under 0 in place of its
  `ch_cfg.cpu`: `inv41-rsa-sign64-ifma-skips-register-wipe` and
  `inv41-rsa-ifma-srv-signs-without-cpu`, which `bin/x86_kernels_test`
  and `bin/tcp_blocking_loop_host` catch under
  `test/docker-aes-runtime-qemu.sh`. Or `rsa_ifma_sign.c` drops its
  target attribute: `inv41-rsa-ifma-sign-without-target`, which
  `test/widemul-builds.sh` catches. Or `table_select` stops one register
  short, `state_finish`'s array holds no word above the k words, the
  exponentiation runs one step past the exponent, or `both_powers` raises
  the second half to dp: `inv41-rsa-ifma-sign-select-skips-last-register`,
  `inv41-rsa-ifma-sign-finish-words-short`,
  `inv41-rsa-ifma-sign-steps-past-exponent` and
  `inv41-rsa-sign64-ifma-q-raised-to-dp`, which the
  `rsa_ifma_sign_select`, `rsa_ifma_sign_setup`, `rsa_ifma_sign_power` and
  `rsa_sign64_ifma` proofs catch. Or `table_select` reads each byte's low
  half first: `inv41-rsa-ifma-sign-digit-low-half-first`, which
  `bin/diff_rsa_ifma` catches. Or, in the AVX2 kernel, a PR drops the
  carry out of a lane in the triangle, gives a row past the digit count a
  y, doubles a square's row at its own digit, moves the window down in
  the last group, leaves the window's top register unzeroed, drops the
  last triangle's lanes, drops the bits of a
  digit that run into the next word when it writes words, or, in
  `rsa_mont.c`, runs `base_times_power_of_two_mod` one step short,
  drops the top word of its division by a power of two, leaves out its
  subtraction of m, or hands the kernel an even modulus:
  `inv41-rsa-avx2-triangle-drops-carry`,
  `inv41-rsa-avx2-row-past-n-takes-y`,
  `inv41-rsa-avx2-square-doubles-own-digit`,
  `inv41-rsa-avx2-last-group-moves-down`,
  `inv41-rsa-avx2-window-top-not-zeroed`,
  `inv41-rsa-avx2-last-triangle-lanes-dropped`,
  `inv41-rsa-avx2-digits-to-words-drops-spill`,
  `inv41-rsa-mont-avx2-power-one-step-short`,
  `inv41-rsa-mont-avx2-divide-drops-top-word`,
  `inv41-rsa-mont-avx2-base-not-below-m` and
  `inv41-rsa-mont-avx2-takes-even-modulus`, which `bin/rsa_avx2_model_test`
  catches, as it catches `inv41-rsa-avx2-runs-without-cpu-bit` and
  `inv41-rsa-avx2-ignores-cpu-bit` through its count of the calls. Or the
  Makefile writes `CH_RSA_AVX2_MODEL` for a host object, the file drops
  its target attribute, the signer includes `rsa_avx2.h`, a device object
  lists the file, or `broadcast_four` drops its AND or reads its digits
  through a plain pointer, so clang multiplies on more than one VPMULUDQ:
  `inv41-rsa-avx2-model-in-library`, `inv41-rsa-avx2-without-target`,
  `inv41-rsa-sign64-includes-rsa-avx2`,
  `inv16-device-object-holds-rsa-avx2`,
  `inv41-rsa-avx2-broadcast-without-and` and
  `inv41-rsa-avx2-broadcast-read-not-volatile`, which
  `test/widemul-builds.sh` catches. Or a blend takes two lanes where it
  takes one, the model of VPMULUDQ multiplies whole lanes, or
  `rsa_vp1_cpu` asks for AVX2 before AVX-512 IFMA:
  `inv41-rsa-avx2-first-from-takes-two-lanes`,
  `inv41-rsa-avx2-model-multiply-whole-lanes` and
  `inv41-rsa-avx2-before-ifma`, which `test/docker-aes-runtime-qemu.sh`
  catches under `rsa-avx2` and `x86-kernels`. Or `words_to_digits` reads
  one word past the count, or the triangle multiplies the whole lane by
  k0, which wraps and leaves every byte right:
  `inv41-rsa-avx2-reads-word-past-count` and
  `inv41-rsa-avx2-quotient-product-wraps`, which the `rsa_avx2_number`
  and `rsa_avx2_sums_multiply_2` proofs catch.
- See [decisions: Engineering](decisions.md#engineering), entries 95, 103, 106, 117, 118, 119, 120 and 122.

### INV-42 — a host object returns no RSA signature it has not verified

- **Claim.** `rsa_sign64_sp1`, the private operation a host session runs
  by the Chinese remainder theorem when it states its multiply, writes a
  signature only after it raised it to the public exponent modulo n and
  found the encoded message. A signature that fails that check is an
  error: the call returns 0 and writes no byte of it, `rsa_sign64_pss`
  returns 0, and the session fails closed with internal_error (INV-13).
  The key it signs with has primes whose product is its modulus, which
  `rsa_sign64_key_ok` tests before every signature and at every init
  and `ch_srv_check`.
- **Mechanism.** A CRT signature computed with one wrong half differs
  from the right one modulo one prime alone, so the difference between
  its 65537th power and the message shares that prime with n, and one
  such value factors the modulus (Boneh, DeMillo and Lipton). A fault in
  the arithmetic makes one, and so does a key whose dp, dq or qinv does
  not belong to its modulus. The check's power is the verifier's public
  operation, constant time in its base: `rsa_mont64_public`, or, for a
  session whose `ch_cfg.cpu` holds `CH_CPU_AVX512_IFMA` and the multiply
  bit, `rsa_ifma.c` through `rsa_vp1_cpu`, after which `rsa_sign64.c`
  wipes the stack below and the vector registers (decision 120). The
  comparison is `ct_memeq`, and the power is wiped. The candidate
  stays in a buffer of the call's own until the check passes.
  `srv_sign_certificate_verify` wipes its output and answers `CH_EAUTH`
  when a signer returns 0, and `ch_srv_check` signs once with each
  provisioned key, so a key with a wrong integer is refused before a
  session starts. A device object's signer has no CRT and no check, and
  `rsa_sign.h` says why.
- **Check.** `bin/rsa_sign_test_host` changes one bit of each of the five
  CRT integers of an RSA-2048 and an RSA-2112 key, at its first byte,
  its last and one between. From the 64-bit signer it requires an error,
  every byte of the output buffer as it was and the length as it was,
  and from the key test a refusal of a changed prime. Under the answer
  that runs the ladder the same calls must sign, because the ladder
  reads none of the five. `bin/rsa_sign_equiv_test` and the host
  Wycheproof test require the check to pass on every signature a good key
  makes. No test can show that a comparison leaves out a byte or a
  word: a faulted candidate's power differs from the message in nearly
  every byte, and a changed bit of a prime moves the low words of the
  product. So CBMC's `rsa_sign64_crt` states three things over what the
  contracts of `rsa_mont64.c` may write, at both shapes of the word
  counts: the check raises the whole candidate modulo the key's modulus
  and passes exactly when every byte of the power is the message's;
  `write_if_verified`, the one function that writes a signature, leaves
  every byte of the caller's buffer as it was unless the check passed,
  and then the buffer holds the candidate; and the key test admits a key
  exactly when every word of the product is the modulus's. The check
  answers a fault that changes the signature. It does not answer one
  that skips the check, and no test here injects a fault into a running
  signature: a changed key integer stands in for one.
- **Violation.** A PR compares the encoded message with itself, writes
  the candidate to the caller's buffer before the check, or admits a key
  without comparing the product of its primes:
  `inv42-rsa-crt-check-compares-nothing`,
  `inv42-rsa-crt-signature-written-before-check` and
  `inv42-rsa-crt-key-test-skips-product`, each of which
  `bin/rsa_sign_test_host` catches. Or it compares all but the last
  byte of the power, or all but the top word of the product, which every
  test passes: `inv42-rsa-crt-check-skips-last-byte` and
  `inv42-rsa-crt-key-test-skips-top-word`, each of which the
  `rsa_sign64_crt` proof refutes. Or, under the AVX-512 IFMA bits, the
  check runs its power on `rsa_mont64.c`'s loops through `rsa_vp1`, or
  returns without the wipe of the stack below:
  `inv42-rsa-sign64-ifma-check-on-loops`, which `bin/x86_kernels_test`
  catches under `test/docker-aes-runtime-qemu.sh`, and
  `inv42-rsa-sign64-ifma-check-skips-stack-wipe`, which
  `bin/rsa_ifma_sign_model_test` catches.
- See [decisions: Engineering](decisions.md#engineering), entries 95 and 120.

### INV-58 — a server's ECDSA signature takes fresh noise and leaves only after two checks

- **Claim.** Every ECDSA P-256 signature a server makes, in
  `srv_sign_certificate_verify` and in `ch_srv_check`, goes through
  `p256_sign_hedged` or, in a host object, `p256_sign_hedged_cpu`. Its
  nonce is the hedged form of RFC 6979 in
  draft-irtf-cfrg-det-sigs-with-noise-05 section 4, over 32 bytes of
  noise that `sign_ecdsa` draws for that signature alone (INV-4). Every
  entry of `p256_sign.c` runs two checks before it writes a byte of a
  signature: the affine k·G satisfies y² = x³ − 3x + b, and
  s·k ≡ z + r·d (mod n). A signature that fails either is an error: the
  call returns 0, the caller's buffer and length keep what they held, and
  the session fails closed with internal_error and `CH_EAUTH` (INV-13).
- **Mechanism.** A deterministic nonce signs one message the same way
  every time. One correct signature and one that a fault changed, over
  the same message, then recover the key. With fresh noise, two
  signatures of one message take two nonces, and a weak source is no
  worse than RFC 6979. The checks stop a faulted signature at the
  signer. `p256_point_on_curve` or `p256_wide_point_on_curve` tests k·G
  on the field the signer multiplied on, and `scalar_check` multiplies
  s by k and r by d again and compares the two sides' bytes with
  `ct_memeq`.
  Both are constant time in k, d and k·G: no branch and no index reads
  them, and their verdicts are masks that `compute_signature` combines.
  `write_if_checked` is the one function that writes a signature. It
  encodes r and s and copies the DER only on the combined verdict, so a
  pair that a check refused is never encoded (decision 155). r and s are
  wiped on either verdict. CH_ASSERT refuses all-zero noise, which a
  source that wrote nothing leaves after `rand_draw`.
- **What it misses.** A fault that moves k·G to another point of the
  curve gives a consistent r and s for a nonce nobody chose. A fault in
  d, or in k after k·G, gives an s that the scalar check computes from
  the same wrong value. A fault that skips a check passes. Decision 153
  states why a full verification under the public key, which catches the
  first two, is not run.
- **Check.** `bin/p256_sign_fault_test` and its host twin build
  `p256_sign.c` with `CH_P256_SIGN_FAULT_TEST`, whose two hooks change
  one word of a coordinate of k·G, or one word of s. For each
  coordinate, three words of each, and both entries, they require a
  refusal with the buffer and the length kept, and they run under both
  multiplies. `bin/p256_sign_test` and its host twin sign ten hedged
  vectors byte for byte, from `test/gen_p256_sign_vectors.py`, under a
  fixed noise each, require two values of noise to give two signatures
  that verify, and CH_ASSERT on zero noise. `bin/srv_auth_test`
  requires the server's signature to be `p256_sign_hedged`'s over the
  noise the hook wrote, and two signatures of one transcript to differ.
  `bin/diff_p256_wide` holds r and s of both entries to
  `spec/lean/Spec/P256Nonce.lean`. CBMC's `p256_sign` harness proves the
  hedged tail byte for byte, and that each entry writes its outputs only
  after both checks passed, over every verdict the on-curve stub can give
  and every value the scalar stubs can give the comparison. The `p256_point` and `p256_wide_point` harnesses prove the two
  on-curve tests.
- **Violation.** A PR takes every k·G as on the curve, takes every s as
  consistent, copies the candidate before the verdict, signs the hedged
  entry without its noise, shortens the zeros after the noise, drops the
  CH_ASSERT on zero noise, or has the server fill the noise with a
  constant: `inv58-p256-sign-skips-on-curve-check`,
  `inv58-p256-sign-skips-scalar-check` and
  `inv58-p256-sign-written-before-checks`, each of which
  `bin/p256_sign_fault_test` catches;
  `inv58-p256-sign-hedged-drops-noise`,
  `inv58-p256-sign-hedged-noise-pad-short` and
  `inv58-p256-sign-hedged-zero-noise-unchecked`, each of which
  `bin/p256_sign_test` catches; and `inv58-srv-ecdsa-noise-not-drawn`,
  which `bin/srv_auth_test` catches. Or it runs the on-curve check on the
  other field: `inv16-widemul-dispatch-p256-point-on-curve-inverted`,
  which `bin/widemul_runtime_test` catches.
- See [decisions: Engineering](decisions.md#engineering), entry 153.

### INV-43 — a host object's ECDSA P-256 verifier gives the portable code's verdict

- **Claim.** `p256_wide_verify.c`, which a host object runs for
  `p256_ecdsa_verify` in every session, answers for every key, hash and
  signature what `p256.c`'s 32-bit arithmetic answers, which stays the
  reference. It refuses what FIPS 186-4 6.4.2 refuses before any
  arithmetic, an r or an s outside 1..n-1, a coordinate at or above p
  and a key off the curve, and it refuses an R at infinity.
- **Mechanism.** `p256.c` reads the DER signature with one reader for
  both arms and hands r and s to the arm its build compiled: a call into
  `p256_wide_verify.c` under `-DCH_CPU_RUNTIME`, and its own 32-bit
  arithmetic without it, so an object holds one of the two. The host arm
  computes on the wide P-256 field: `p256_wide_scalar.c` for s's inverse,
  which stops at the first round whose a is zero (decision 116), and the
  two products, `p256_wide_point.c` for the key's decoding,
  `p256_wide_verify_point.c` for the sum u1·G + u2·Q and the test that
  its x is r modulo n, and `p256_scalar.c` for the range predicates and
  the reductions modulo n. The sum is one pass over both scalars' signed
  digits on Jacobian points, variable time on purpose: every input is
  public, so no bit of `ch_cfg.cpu` picks the arm and no caller states
  the multiply's timing for it. Each addition tests for a point at
  infinity, two equal points and two negatives, which its formula leaves
  out, and takes them by a branch (decisions 96 and 104).
- **Check.** `bin/p256_verify_equiv_test` compiles both arms into one
  binary and requires one verdict from them, and the verdict each case
  names, over signatures `p256_sign.c` wrote, signatures the test
  computed on a third arithmetic with the scalars at their edges, the
  two cases where u1·G and u2·Q are equal or negatives, five cases over
  four keys whose multiples meet the sum inside the pass, so that an
  addition there has two equal operands or two negatives, r and s at the
  ends of their range, keys no point encodes and DER no reader takes.
  The host Wycheproof test runs Wycheproof's ECDSA P-256 vectors on the
  host arm, among them the signatures whose k·G has an X of n or more.
  CBMC's `p256_wide_verify` proves, over contracts of the wide entries,
  the refusals no test can hold: 0 for an r or an s outside 1..n-1 with
  no arithmetic run, 0 for a key the decoder refused and for a sum at
  infinity, no x asked of a sum at infinity, and only scalars below n
  handed to the wide scalar routines and the sum.
  `spec/lean/Spec/P256WideInverse.lean` proves that s's inverse gives the
  answer of all 17 rounds, and `bin/p256_equiv_test` holds it to
  `p256_scalar.c`'s inverse over edge and random scalars, 2^255 among
  them. `p256_wide_verify_point` and `p256_wide_verify_digits` prove the
  points' formulas, their table reads and the digits memory-safe, and
  each digit zero or odd in [-15, 15]. `test/widemul-builds.sh` compiles
  `p256.c` either side of the define and holds each arm to its object.
- **Violation.** A PR multiplies G by u2 and the key by u1; checks r's
  range and not s's, which gives one signature a second encoding;
  compares R's x with r and never with r + n; multiplies a hash it did
  not reduce; compares the x of a sum at infinity; admits zero for r and
  s; computes on a key the decoder refused; leaves u1·G out of the sum;
  compares R's x with s; exchanges r and s at the entry; chooses
  `p256.c`'s arm on a define no build passes; or, in an addition of the
  pass, gives the point at infinity for two equal points, doubles two
  negatives, or runs the formula on a sum at infinity; or stops s's
  inverse at the first round whose a has a zero low word. The seventeen
  `inv43-*` violations are these. Ten fail `bin/p256_verify_equiv_test`,
  one the host Wycheproof test, one `bin/p256_equiv_test`, one
  `test/widemul-builds.sh`, and four the `p256_wide_verify` proof, which
  holds what a random signature does not show: a hash of n or more is one
  hash in 2^32, and with a check of r, s or the key gone the arithmetic
  after it gives an x that matches r one time in 2^256.

### INV-44 — a host object's ECDSA P-384 verifier gives the portable code's verdict

- **Claim.** `p384_wide_verify.c`, which a host object runs for
  `p384_ecdsa_verify` in every session, answers for every key, hash and
  signature what `p384.c`'s 32-bit arithmetic answers, which stays the
  reference. It refuses what FIPS 186-4 6.4.2 refuses before any
  arithmetic, an r or an s outside 1..n-1, a coordinate at or above p
  and a key off the curve, and it refuses a sum at infinity. Each
  routine of `p384_wide_field.c` leaves the number the routine of the
  same name in `p384_field.c` leaves.
- **Mechanism.** `p384.c` reads the DER signature with one reader for
  both arms and hands r and s to the arm its build compiled: a call into
  `p384_wide_verify.c` under `-DCH_CPU_RUNTIME`, and its own 32-bit
  arithmetic without it. `p384_field.c` has a body in a device object
  alone and the three 64-bit files in a host object alone, so an object
  holds one arithmetic. The host arm computes on six 64-bit words:
  `p384_wide_field.c` for both moduli, and `p384_wide_point.c` for the
  key, for u1·G + u2·Q in one pass over both scalars' signed digits,
  and for the comparison of the sum's x with r, which tests X against
  r·Z² and against (r + n)·Z² when r + n is below p. All of it is
  variable time, as `p384.c` is: every input is public, so no bit of
  `ch_cfg.cpu` picks the arm and no caller states the multiply's timing
  for it (decision 97).
- **Check.** `bin/p384_equiv_test` compiles both arms and both fields
  into one binary. It requires each routine of the field to leave
  `p384_field.c`'s number, for both moduli, on every pair of thirteen
  operands at the moduli's edges and on random pairs, in each shape of
  its arguments, and each constant to be one number at both widths. It
  then requires one verdict from the two verifiers, and the verdict
  each case names, over signatures of random scalars with one bit
  changed, scalars chosen either side of a digit's window and just
  under n, keys for which an addition inside the pass meets its own
  operand or its negative, hashes at and above n, a point whose x is
  above n, the values of r that are one modulus away from a point's x,
  r and s at the ends of their range, keys no point encodes, a key off
  the curve under the signature its multiple makes, and DER no reader
  takes. `bin/p384_test_host` runs the RFC 6979 vectors on the host
  arm, and the host Wycheproof test runs Wycheproof's ECDSA P-384
  vectors on it. CBMC's `p384_wide_field` proves that no sum in the
  field wraps; `p384_wide_point` and `p384_wide_digits` that the points
  hand the field operands below p and read their table and their
  digits in bounds; and `p384_wide_verify`, over contracts of the
  points, the refusals no test can hold: 0 for an r or an s outside
  1..n-1 with no arithmetic run, and only scalars below n handed to the
  field. `test/widemul-builds.sh` compiles `p384.c` and each field
  either side of the define and holds each to its object.
- **Violation.** In the field, a PR changes the high half of the
  constant that clears a round's low word; drops a round's last carry;
  returns the plain subtraction's carry for its borrow; or leaves the
  carry out of the sum's, or the top word out of the product's, last
  subtraction. In the points, it adds a negative digit's multiple;
  drops the digit a carry out of bit 383 makes; answers infinity for
  two equal points, or a double for a point and its negative; takes
  r + n modulo 2^384, or at p and above, or never, for x's second
  value; or takes a key off the curve or with a coordinate at p. In the
  verifier, it exchanges the two scalars; compares x with s; compares x
  for a sum at infinity; computes on a key the decoder refused; admits
  zero, or n, for r and s; or multiplies a hash it did not reduce. At
  the entry, it exchanges r and s, chooses `p384.c`'s arm on a define
  no build passes, or keeps `p384_field.c`'s body in a host object. The
  twenty-four `inv44-*` violations are these. Nineteen fail
  `bin/p384_equiv_test`, two `test/widemul-builds.sh`, and three the
  `p384_wide_verify` proof: with one of those three applied every test
  passes, because zero and n give the verdict a refusal gives, and the
  Montgomery product reduces a hash that was not.

### INV-45 — sha3.c computes FIPS 202

- **Claim.** In every object, `sha3.c`'s permutation is Keccak-f[1600]
  and its sponge moves the bytes FIPS 202 moves. The round, written out
  lane by lane, is the standard's round for every state and every round
  constant. The table holds the standard's 24 constants in their order.
  Absorbing and squeezing eight bytes at a time leave the lanes and the
  output that one byte at a time leaves.
- **Mechanism.** One round is straight-line code: the five column
  parities, theta XORed into each lane in place, each lane rotated by
  its offset and read into the `b` that pi names, chi back into the
  array, and the round constant. `block_xor` and `block_bytes` move
  bytes between a message and the lanes in three steps: one byte at a
  time up to a lane's first byte, eight bytes at a time, and the bytes
  that do not fill a lane. Both name each byte of a lane by its place,
  so no object reads a lane in its host's byte order. Every object
  compiles one sponge and one round (decision 98). An x86-64 host object
  runs that round in the form of `sha3_inverted_lanes.h`, which keeps
  six lanes inverted, each bit flipped, between rounds and so needs five
  NOTs a round in chi in place of 25 (decision 195). That form's round
  reads one state and writes a second one, and its 24 rounds go from the
  caller's state to a scratch state and back, 12 times (decision 216).
  `sha3_hw.c`'s x86-64 copy of `sha3.c` runs `sha3_andn.h`'s form, the
  same two states with FIPS 202's chi, which the compiler writes as ANDN
  under the copy's target attribute (decision 217). An arm64 host object
  that gcc compiled runs `sha3_deferred.h`'s form, which holds each lane
  rotated right by a constant shift, so that A64's logic instructions
  take the rotations of rho and theta as operands (decision 323).
- **Check.** CBMC's `sha3_round` proves the round equal to
  `proof/sha3_reference.h`'s for every state and every constant, and the
  inverted lanes round, from one array to a second one, equal to it with
  the six lanes inverted before and after, the ANDN form's round,
  from one array to a second one, equal to it, and the deferred form's
  round equal to it with each lane rotated by its shift before and
  after. That
  reference is the standard's five step algorithms as loops, with the
  rho offsets and the round constants computed by the standard's rules
  and read from no table. The same harness compares the table with the
  reference's constants and evaluates each form's 24 rounds from the
  state of zeros against the reference's. `bin/sha3_equiv_test` holds
  the four forms of the permutation on every machine, and
  both digests and both XOFs to the reference's sponge, which moves one
  byte at a time, over 34,875 outputs: 3,602 states, each run through
  `keccak_f1600`, through the four forms and through the inverted lanes
  form and the ANDN form with a scratch state the binary reads after the
  call, a message
  of every
  length from 0 to 420 bytes and 200 random longer ones, and 600 SHAKE
  streams absorbed and squeezed in pieces of random lengths. The
  sanitizer build runs it, and the mips lane runs it on a big-endian
  core. `bin/sha3_test` runs the FIPS 202 vectors, and the spec
  differential runs every mode against the Lean model. `sha3` and
  `sha3_stream` prove every path memory-safe.
- **Violation.** A PR changes one rho offset; clears a bit of one round
  constant; stops a round short; XORs another column's theta value into
  a lane; exchanges chi's two neighbours; puts two bytes of a lane in
  each other's place; counts lanes from the block's first byte in a
  partly filled block, absorbing or squeezing; squeezes a second block
  without the permutation; moves the last pad bit; takes eight bytes
  where fewer remain; leaves one of the six lanes out of
  `invert_lanes`; hands the inverted lanes round one array as the
  state it reads and the state it writes; exchanges two neighbours in the
  ANDN form's chi; makes `sha3_hw.c`'s x86-64 copy run the inverted
  lanes form; rotates a value of the deferred form's theta by another
  count; or rotates a lane into the deferred form at another shift. The
  seventeen `inv45-*` violations are these. Eleven fail
  `bin/sha3_equiv_test`, one `bin/sha3_test`, three the `sha3_round`
  proof, one the `sha3_stream` proof, and one `test/hash-builds.sh`,
  which requires ANDN and RORX and no NOT in the copy.

### INV-64 — a PROFILE=cnsa2 server runs CNSA 2.0's algorithms alone, its retry cookie and its tickets included

- **Claim.** A `PROFILE=cnsa2 ROLE=server` object (docs/decisions.md
  162) selects ML-KEM-1024, TLS_AES_256_GCM_SHA384 and mldsa87 alone,
  and fails closed on a hello that lists none of one of the three. It
  signs each CertificateVerify with its one ML-DSA-87 identity over the
  whole 146-byte content with an empty context, and verifies the
  signature before it sends it. It keys the HelloRetryRequest cookie
  with HMAC-SHA-384, 133 bytes a cookie, and seals its tickets under
  AES-256-GCM, 124 bytes a ticket whose version byte is 3, so it refuses
  a version-2 ChaCha20-Poly1305 ticket on its first byte. It runs no session whose
  `ch_cfg.cpu` lacks `CH_CPU_CONSTANT_TIME_AES`, and it takes no key of
  another length than 4,896 and 2,592 bytes. Its receive floor holds the
  profile client's largest ClientHello.
- **Mechanism.** `srv_parser.h`, `srv_kex.h`, `suite.h` and `srv_auth.h`
  give the profile one bit each for its group, its suite, its scheme and
  its identity, so no other code point selects anything. `srv_kex.c`'s
  profile arm encapsulates alone. `srv_mldsa.c` holds the identity's
  calls, `srv_cookie.c`'s `cookie_mac` and `srv_ticket.c`'s
  `ticket_seal_body` and `ticket_open_body` pick their primitive under
  the define, and `srv.c`'s `profile_cpu_ok` refuses the CPU value.
- **Check.** `bin/cnsa2_server_test` holds each rule at its boundary,
  `make check-lib-cnsa2-server` and its siblings package the three
  objects, and e2e runs OpenSSL and this tree's `TRUST=raw-mldsa` client
  against `bin/tlsserver_cnsa2`. The `srv_mldsa` harness and the five
  `*_cnsa2` harnesses of the server's other files prove
  `srv_mldsa.c` and the profile's arms of those files memory safe.
- **Violation.** A PR lets the profile's server run outside CNSA 2.0:
  `inv64-cnsa2-server-without-aes-bit`, `inv64-cnsa2-cookie-mac-sha256`,
  `inv64-cnsa2-ticket-under-chacha`, `inv64-cnsa2-group-without-mlkem1024`,
  `inv64-cnsa2-secret-key-one-byte-short`, `inv64-cnsa2-signs-with-a-context`
  `inv64-cnsa2-floor-without-hello` and
  `inv64-cnsa2-ticket-version-shared` each fail `bin/cnsa2_server_test`.

### INV-63 — a server sends no extension response to an extension the ClientHello did not carry

- **Claim.** Every extension in a server's ServerHello,
  HelloRetryRequest, EncryptedExtensions and Certificate answers an
  extension of the same type in the ClientHello. The one exception is
  the cookie in a HelloRetryRequest. RFC 9846 §4.3 states this rule
  (rfc9846.txt:1582-1587), and a strict client such as rustls aborts the
  handshake on a reply it did not ask for
  (https://github.com/c4milo/chapulin/issues/206).
- **Mechanism.** Each reply has a condition on the hello:
  - supported_versions: `check_required` in `srv_parser.c` refuses a
    hello without it, with protocol_version.
  - key_share, in a ServerHello and in a HelloRetryRequest:
    `srv_kex_group` picks a group the hello listed, and `srv_select`
    refuses a hello that listed none. `check_required` refuses
    supported_groups without key_share and key_share without
    supported_groups.
  - pre_shared_key: `ticket_offered` in `srv_resume.c` requires the
    hello's pre_shared_key and psk_dhe_ke, and `select_ticket` selects
    only an identity the parser read from that extension.
  - record_size_limit: `srv_store_selection` writes 0 to the server's
    own limit when the hello carried none, and
    `srv_build_encrypted_extensions` sends no extension for 0 (INV-38).
  - application_layer_protocol_negotiation: the parser writes
    `CH_ALPN_NONE` before it reads an extension, and only the ALPN reader
    writes another value.
  - quic_transport_parameters: `take_transport_params` in `srv_quic.c`
    refuses a QUIC hello without it, with missing_extension.
  - Certificate: `srv_build_certificate_entry_suffix` writes an empty
    extension list for each entry.
- **Check.** `bin/tcp_blocking_loop_test`'s `test_reply_extensions`
  sends a hand-written hello with the fewest extensions RFC 9846 §9.2
  allows through the real parser and `ch_srv_accept`, to a server with
  "h2" on its ALPN list. The ServerHello carries supported_versions and
  an x25519 key_share alone, and the EncryptedExtensions record has the
  length of an empty list. Without the share the reply is a
  HelloRetryRequest with supported_versions, an x25519 key_share and the
  cookie. Without supported_versions the reply is the protocol_version
  alert alone. No client this tree builds sends such a hello, because
  each one sends record_size_limit.
- **Violation.** A PR sends a reply extension on the server's own
  configuration and not on the hello's: a record_size_limit to every
  hello, an ALPN name to a hello that offered none, a group the hello did
  not list, or a supported_versions to a hello without it.
  `inv63-srv-record-size-limit-unsolicited`,
  `inv63-srv-alpn-unsolicited`, `inv63-srv-group-not-listed` and
  `inv63-srv-versions-unchecked` fail `bin/tcp_blocking_loop_test`. The
  pre_shared_key and Certificate rows have no mutant. A hello without
  pre_shared_key holds no identity, so a `ticket_offered` without its
  first term selects none and changes no reply, and the Certificate row
  is a constant.

### INV-62 — an ML-DSA-87 signature is FIPS 204's, hedged, constant time over the key, and checked before it leaves

- **Claim.** `mldsa87_keygen` writes FIPS 204 Algorithm 6's sk and pk
  for a seed. `mldsa87_sign` writes Algorithm 2's hedged signature, pure
  ML-DSA with a context, at ML-DSA-87, for a nonzero rnd the caller drew,
  and it returns the signature only after `mldsa87_verify` accepted it
  under the caller's pk. Any other outcome returns 0 with sig zeroed: a
  key or a context of the wrong size, an s1 or s2 value outside
  [-2, 2], a failed check, or 814 rounds with no signature. Zero rnd stops
  the call with CH_ASSERT. No branch and no address in the five files
  depends on s1, s2, t0, K, rnd, y or c, but the verdicts decision 159
  lists, the round's among them, which FIPS 204 treats as public.
  `ch_mldsa_key_from_pem` reads the seed form and the both form of
  PKCS #8, refuses a both form whose expanded key is not the seed's, and
  wipes every copy of the seed. A server's ML-DSA-87 CertificateVerify,
  in the profile and in every host server, signs RFC 9846 §4.5.2's
  content over the selected suite's transcript hash, 32 or 48 bytes, with
  an empty context (`srv_mldsa.c`, decisions.md 162 and 180).
- **Mechanism.** `sign_checked` runs the loop, then the verifier, and
  wipes sig on either refusal. `rnd_drawn` ORs the 32 bytes before the
  CH_ASSERT reads them. `mlds_key_in_range` checks the 15 polynomials of
  s1 and s2 before the first round, and in a host object `mlds_expand`
  checks them as it computes A and the NTTs of s1, s2 and t0 once for
  the signature (decision 191). Every product goes through
  `ct_widemul_s`, and every test is a mask: `mlds_at_least`,
  `mlds_mask_eq` and `mlds_select`. SampleInBall compares each
  position with the 64 entries of its signs by mask (`ball_step`), and
  reads each coefficient out of the entries by mask (`ball_readout`).
  RejBoundedPoly moves each kept value down by ten masked passes over
  fixed ranges of its 962 entries (`eta_pass_wide`, `eta_pass_narrow`).
  `mlds_sign_round` ORs every check and the hint count's
  test into one word, the one value the loop branches on. Each row of
  w = A NTT(y) and of A NTT(s1) sums its products in 64 bits and reduces
  once, and the response computes z = NTT^-1(c s1 + NTT(y)) with one
  reduction of the product and the sum, `mlds_mul_plus` (decision 349). Key generation
  and the loop wipe their state on every path, and a host object's frame
  wipes the key's NTTs too.
- **Check.** Known answers, a model and proofs.
  `bin/wycheproof_mldsa_library_test` holds the signer to all 165 cases
  of Wycheproof's two signing suites. `bin/mldsa_signer_test` holds it to
  the test-only signer on 48 signatures, the roundings at every input
  and each refusal at its boundary. Its host build holds the host frame
  to the device frame on 128 signatures. Every build searches the stack
  below a signature for the key's NTTs, and the stack below its rounds for
  c t0[7] as well, which a round leaves in its state (decision 349).
  `bin/ct_taint_test` signs with a secret key under Memcheck (INV-60).
  `bin/pem_files_mldsa_test` holds the key call to OpenSSL 3.5's files and
  searches the stack below it.
  `bin/diff_mldsa` holds keys and signatures to `Spec/MlDsa.lean`. The
  `mldsa_signer` harness proves that a signature leaves only after the
  verifier's verdict of 1 and that a refusal leaves sig zero, and the
  `mldsa_sign_round` harness that a round writes sig only when it
  passes, with at most omega hints. `lint-wide-multiply` holds the four
  files at no widening multiply and at their read branch counts.
- **Violation.** A PR returns a signature without the check, keeps sig
  after a refused check, admits zero rnd, leaves key generation's state
  on the stack, admits an s1 or s2 value out of range, writes a sampled
  value behind a branch, moves a sign of SampleInBall behind a branch, reads a sign that no step
  placed, drops a pass of RejBoundedPoly's compaction or a bit of its 8-bit entries, reads
  the both form without its
  comparison, lets a round pass with more than omega hints, or admits a
  low-bits coefficient at gamma2 - beta. A PR may also keep y
  untransformed for w, subtract NTT(y) in the response, end a row's sums
  one entry early, write a middle entry's product over a row's kept sum,
  or drop the reduction of the fused product's operand.
  `inv62-mldsa-commit-keeps-y-untransformed`,
  `inv62-mldsa-response-subtracts-y`, `inv62-mldsa-row-flags-end-one-early`
  and `inv62-mldsa-row-entry-drops-the-kept-sum` fail
  `bin/mldsa_signer_test`, and `inv62-mldsa-mul-plus-unreduced` fails the
  `mldsa_sign_coefficient` proof. `inv62-mldsa-sign-skips-verify`,
  `inv62-mldsa-sign-refusal-keeps-sig`,
  `inv62-mldsa-sign-zero-rnd-admitted`,
  `inv62-mldsa-eta-range-unchecked`,
  `inv62-mldsa-eta-last-pass-dropped`,
  `inv62-mldsa-eta-narrow-drops-a-bit` and
  `inv62-mldsa-ball-unplaced-signs-read` fail `bin/mldsa_signer_test`.
  `inv62-mldsa-keygen-state-not-wiped`,
  `inv62-mldsa-pem-both-form-unchecked`,
  `inv62-mldsa-pem-alone-both-form-unchecked`,
  `inv62-mldsa-pem-key-alone-refused` and
  `inv62-mldsa-pem-key-empty-leaf-taken` fail `bin/pem_files_mldsa_test`.
  The last three hold a key read with no leaf (docs/decisions.md 275).
  `inv62-mldsa-eta-sampler-branches` and `inv62-mldsa-ball-step-branches`
  fail `lint-wide-multiply`.
  `inv62-mldsa-host-key-not-wiped`, `inv62-mldsa-host-round-state-not-wiped`,
  `inv62-mldsa-host-s2-range-unchecked`,
  `inv62-mldsa-host-t0-row-zero` and
  `inv62-mldsa-host-matrix-indices-exchanged` fail
  `bin/mldsa_signer_test_host`.
  `inv62-mldsa-hint-count-unchecked` fails the `mldsa_sign_round` proof,
  and `inv62-mldsa-low-bits-bound-admits-edge` fails Wycheproof's cases
  (`test/wycheproof.sh`). `inv62-srv-mldsa-content-at-sha384` signs 48
  bytes of transcript hash under a SHA-256 suite, and `test/e2e.sh`, whose
  OpenSSL client verifies the signature, fails. No mutant of the ct0 check fails a test: at
  ML-DSA-87 a coefficient of c t0 is at most tau * 2^12 = 245,760, below
  gamma2, so the check never rejects (decision 159).

### INV-61 — an ML-DSA-87 client checks the server by ML-DSA-87 alone, over the whole pinned key

- **Claim.** A `TRUST=raw-mldsa` or `TRUST=ca-mldsa` client runs
  ML-KEM-1024 under `PROFILE=cnsa2` and the X25519MLKEM768 hybrid alone
  outside it, and builds no `ROLE=both` object outside it (decision 295).
  It offers the one signature scheme `mldsa87`,
  takes a pin of exactly 2592 bytes in either slot, and accepts a
  CertificateVerify only when `mldsa87_verify` accepts RFC 9846 §4.5.2's
  signed content under an empty context: against a pin in the raw mode,
  and against the leaf key of a chain that verifies up to a pin in the ca
  mode. A ca chain's signatures cover each TBSCertificate with its own
  header. Its receive floor holds one certificate of `CH_X509_MAX`, 7808
  bytes, in the raw mode and two in the ca mode (decision 157).
- **Mechanism.** Outside the profile the Makefile and `build.zig`
  refuse `KEX=x25519` and `ROLE=both` beside the two values, and
  `profile_cfg.h` refuses `CH_PIN_MLDSA` with neither `CH_PROFILE_CNSA2`
  nor `CH_KEX_PQ`, and beside `CH_PIN_ECDSA`. `CH_PIN_SIGALG`
  is 0x0906, and `hsp_parse_certificate_verify` refuses every other
  scheme. `CH_PIN_FIXED_LEN` is 2592, which `tls.c` and `quic_config.c`
  hold both slots to. `hsa_signed_content` writes the content through a
  `wbuf`, and `check_certificate_verify` hands it to `mldsa87_verify`
  with no context. `x509_read_spki` takes `id-ml-dsa-87` with its
  parameters absent and a key of exactly 2592 bytes, and `x509.c`'s
  `parse_certificate` reads the signed span again from a copy of the
  reader taken at the TBS header. `CH_RAW_TRUST_MIN_RXBUF` sizes the raw
  floor.
- **Check.** `bin/cnsa2_test_mldsa`, `bin/cnsa2_test_ca_mldsa` and
  `bin/cnsa2_tcp_nonblocking_mldsa` run pinned handshakes against a mock
  that signs with the test-only signer, which
  `bin/wycheproof_mldsa_sign_test` holds to Wycheproof's 92 signatures.
  They refuse a pin one byte short or long, a bad CertificateVerify of
  each kind, a third certificate and an unknown root, and complete a
  handshake at the floor with the largest Certificate it admits.
  `bin/cnsa2_quic_test_ca_mldsa` runs the pin rule and the chains over
  QUIC. The six `bin/mldsa_client_*` binaries run the same cases outside
  the profile, on each transport, and check that the hello offers the
  hybrid alone. `test/mldsa-builds.sh` holds `profile_cfg.h`'s refusal. `bin/x509strict_mldsa` holds the profile's boundaries under
  ML-DSA-87. `Spec.X509`'s `parse_mldsa_signed` proves that `parse
  .mldsa` reports a 2592-byte key only after `Spec.MlDsa.verify` accepted
  the TBS DER, header included, and `bin/diff_x509_mldsa` holds `x509.c`
  to `parse .mldsa` and `hsa_signed_content` to `verifyContent`. e2e runs
  both modes against OpenSSL 3.5, under the profile and outside it, and
  the raw mode outside it against this tree's host server. The
  `x509der_mldsa`, `x509parse_mldsa` and `x509ca_mldsa` harnesses prove
  the certificate readers memory-safe under `CH_PIN_MLDSA`.
- **Violation.** A PR drops the NUL from the signed content; verifies a
  certificate over the TBS content without its header; lets the SPKI
  reader take a key of any length; takes a pin longer than 2592 bytes
  over TCP or QUIC; checks a CA build's CertificateVerify under the
  pinned CA key; keeps the 512-byte raw floor; hands ML-DSA-87 a TBS one
  byte short; builds the values on `KEX=x25519` or as `ROLE=both`; or
  drops the header's refusal of x25519. `inv61-mldsa-content-drops-nul`,
  `inv61-mldsa-pin-length-at-least` and `inv61-mldsa-raw-floor-512`
  fail `bin/cnsa2_test_mldsa`, `inv61-mldsa-ca-cv-under-pin` fails
  `bin/cnsa2_test_ca_mldsa`, `inv61-mldsa-quic-pin-length-at-least`
  fails `bin/cnsa2_quic_test_ca_mldsa`, `inv61-mldsa-tbs-without-header`
  and `inv61-mldsa-spki-any-length` fail `bin/x509strict_mldsa`,
  `inv61-mldsa-signed-span-short` fails `bin/diff_x509_mldsa`,
  `inv61-mldsa-kex-x25519-make` and `inv61-mldsa-role-both-make` fail
  `lint-trust-separation`, and `inv61-mldsa-pin-on-x25519` fails
  `test/mldsa-builds.sh`.

### INV-59 — mldsa87_verify accepts exactly FIPS 204's valid ML-DSA-87 signatures

- **Claim.** `mldsa87_verify` returns 1 for a key, a message, a context
  and a signature exactly when FIPS 204 Algorithm 3, ML-DSA.Verify, at
  ML-DSA-87 accepts them, and 0 for every other input: a key or a
  signature of another length, a context over 255 bytes, a hint encoding
  HintBitUnpack refuses, a z coefficient at gamma1 - beta or past it, or
  a challenge that does not match. The two sampling bounds are the one
  difference, and each fails verification with a probability below
  2^-347 (decision 154).
- **Mechanism.** `mldsa87_verify` checks the three lengths before it
  reads a byte, then hashes tr and mu with the domain byte 0.
  `mld_hints_well_formed` makes HintBitUnpack's checks before any
  polynomial step, `mld_poly_unpack_z` refuses a coefficient outside the
  norm bound, and `mld_row_w1` samples entry `A[i][j]` from
  `rho || j || i`. Every function in `mldsa_poly.c` but a row's sums
  reduces its inputs before it adds or multiplies them, so no int32_t
  input makes it overflow. A row's sums take an entry of A in [0, q),
  which the sampler writes, and a coefficient of NTT(z) within
  `MLD_NTT_MAX`, which the forward transform writes for every input. A
  row of w adds A's seven products and the product of -NTT(c), under q,
  and NTT(t1[i] * 2^d). A host object adds the eight in 64 bits and
  reduces each sum once. A device object reduces each product and adds
  the eight in 32 bits, under 8q, then reduces each sum (decision 349 as
  amended). The challenge compares through
  `ct_memeq`.
- **Check.** CBMC, and known answers. The `mldsa` harness proves the
  layer memory-safe for every length of each input, with the polynomial
  layer stubbed, and that a wrong length or a long context gives 0. The
  `mldsa_poly`, `mldsa_ntt` and `mldsa_coefficient` harnesses prove the
  polynomial layer free of overflow over all of int32_t, the inverse
  NTT over its bound, [-2^23, 2^23), and the subtraction's outputs in
  it (decision 353), the
  transform's outputs within `MLD_NTT_MAX`, and that each step of the
  sampler keeps its coefficients in [0, q). The `mldsa_row` harness
  proves a row's 64-bit sums for each count and each flag under those
  bounds, and the `mldsa` harness that each row's 32-bit sum takes those
  bounds and at most eight products, the product of -NTT(c) and
  NTT(t1[i] * 2^d) among them (decision 349 as amended). `bin/wycheproof_test` runs Wycheproof's 241 verify cases and the 156
  valid signatures of its two signing suites. `bin/mldsa_test` holds
  Decompose and UseHint at every input, the NTT to the ring product, and
  whole signatures under a key whose t1 is 0, with each HintBitUnpack
  refusal. `bin/diff_mldsa` holds the C to `Spec/MlDsa.lean`.
- **Violation.** A PR lets a row's hint positions repeat or go down;
  admits a z coefficient at gamma1 - beta; rounds Decompose's high bits
  at the wrong point; drops the context's length check; samples
  `A[j][i]` in place of `A[i][j]`; drops the forward NTT's first
  reduction, the negation's reduction or a device row's last reduction,
  which the bounds of a row and of the inverse NTT need; adds NTT(c) o
  NTT(t1[i] * 2^d) where FIPS 204 subtracts it; lets a row's end pass
  omega; keeps a row's last product alone; subtracts a device row's
  products; starts a host row's sum from the sums of the row before; or
  rounds the quotient of `mld_barrett_mul` down, or writes a twisted value
  2 off, which leave each value congruent and break its bound (decision
  360).
  `inv59-mldsa-hint-order-unchecked`, `inv59-mldsa-norm-bound-admits-edge`
  and `inv59-mldsa-decompose-rounding` fail `bin/mldsa_test`.
  `inv59-mldsa-context-length-unchecked` and
  `inv59-mldsa-matrix-index-order` fail Wycheproof's cases
  (`test/wycheproof.sh`). `inv59-mldsa-ntt-unreduced` fails the
  `mldsa_ntt` proof. `inv59-mldsa-negate-unreduced` fails
  `bin/mldsa_test`, `inv59-mldsa-negate-unreduced-proof` the
  `mldsa_poly` proof, `inv59-mldsa-device-row-unreduced` the `mldsa`
  proof, and `inv59-mldsa-verifier-adds-c-t1` Wycheproof's cases.
  `inv59-mldsa-hint-end-past-omega` fails the `mldsa` proof.
  `inv59-mldsa-row-sum-keeps-last-product` fails
  `bin/mldsa_vector_equiv_test`, `inv59-mldsa-lazy-sum-subtracts` fails
  Wycheproof's cases, and `inv59-mldsa-verifier-row-starts-from-kept-sum`
  fails `bin/mldsa_runtime_test`. `bin/mldsa_test` signs with z = 0, so
  A z is 0, and no case of its own sees a row's sum.
  `inv59-mldsa-barrett-quotient-floor` and
  `inv59-mldsa-twisted-entry-wrong` fail `bin/mldsa_test`, which holds the
  product to the model of `spec/lean/Spec/MlDsaBarrett.lean` and each
  twisted value to its rule. `inv62-mldsa-sign-barrett-quotient-floor` does
  the same to the signer's product, and `bin/mldsa_vector_equiv_test`
  catches it.

### INV-57 — a PROFILE=cnsa2 client offers one suite, one group and one authentication

- **Claim.** A `PROFILE=cnsa2` client lists TLS_AES_256_GCM_SHA384 alone
  and ML-KEM-1024 alone, sends one key share, and authenticates by an
  external PSK under SHA-384, or under `TRUST=raw-mldsa` and
  `TRUST=ca-mldsa` by an ML-DSA-87 key as well (INV-61). Its ServerHello
  parser takes that suite and that group alone (decision 151).
- **Mechanism.** `hs_build_client_hello` writes one suite and the
  ML-KEM-1024 key alone under `CH_PROFILE_CNSA2`, and `hs_psk_hash_len`
  answers `SHA384_LEN`, so the binder and a ticket's PSK are 48 bytes.
  `handshake_parser.c`'s `suite_offered` takes 0x1302 alone, and the key
  share must name `CH_KEX_GROUP`, 0x0202, with a 1568-byte ciphertext.
  `profile_cfg.h` sets `CH_TAKES_PINS` to 0 outside `CH_PIN_MLDSA`, and
  `tls.c` and `quic_config.c` refuse a pinned configuration on it.
- **Check.** `bin/cnsa2_test`, `bin/cnsa2_test_ca` and
  `bin/cnsa2_tcp_nonblocking` read the hello's suites, groups, shares and
  binder, refuse a pin, and run a full and a resumed handshake against a
  mock server that checks the binder and the Finished. Each ServerHello
  with another suite, another group or a short ciphertext must fail with
  illegal_parameter before any key. `bin/cnsa2_quic_test` runs the pin
  refusal and both handshakes over QUIC. e2e runs the profile against
  OpenSSL.
- **Violation.** A PR lets the profile take a pin; or drops the QUIC
  refusal; or lists a second suite; or runs the binder at SHA-256.
  `inv57-cnsa2-takes-a-pin`, `inv57-cnsa2-offers-a-second-suite` and
  `inv57-cnsa2-binder-at-sha256` fail `bin/cnsa2_test`.
  `inv57-cnsa2-quic-takes-a-pin` fails `bin/cnsa2_quic_test`. Two
  checks hold the ServerHello's suite, the parser's list and the
  flight's `hs_suite_offered`, so no edit to one of them alone can take
  a second suite.

### INV-56 — mlkem.c computes FIPS 203 at each rank its object holds

- **Claim.** An object built with `-DCH_MLKEM_1024` computes ML-KEM-1024,
  every other object ML-KEM-768, and an object built with
  `-DCH_MLKEM_TWO_RANKS` both, at the rank each `_rank` call names, each
  as FIPS 203 states it: K, du and dv from Table 2, the lengths from
  Table 3, the dk layout, the noise nonces and the compression of each
  set (decisions 150 and 177).
- **Mechanism.** `mlkem.h` sets `MLKEM_K`, the object's rank, from
  `CH_MLKEM_1024`, and `MLKEM_K_MAX` from it and `CH_MLKEM_TWO_RANKS`.
  Each `_rank` call takes its rank through `mlk_rank`, which returns
  `MLKEM_K` in an object of one rank, so no call runs a rank the object
  does not hold. `mlkem.c` derives each length, each offset inside dk and
  each noise nonce from that rank, and `mlkem_poly.c` packs u in 10 or 11
  bits and v in 4 or 5 by `mlk_du` and `mlk_dv`, with each width compiled
  where `MLK_HOLDS_768` or `MLK_HOLDS_1024` names it. The two transforms
  compute in int16 with no reduction in most layers, so each keeps its
  coefficients inside int16 only over its input domain: within
  `MLK_NTT_INPUT_MAX` for the NTT, the most Decompress_d writes, and
  within `MLK_SUMS_R_MAX` for the inverse (decision 345). A Barrett
  product is congruent to its value whatever twisted value it takes, so
  a wrong twisted value moves only the range.
- **Check.** At ML-KEM-1024, `bin/mlkem_test_1024` checks the round trip,
  the implicit-reject secret SHAKE256(z || c) and the modulus check, and
  `bin/wycheproof_mlkem1024_test` runs Wycheproof's 511 known answers.
  At ML-KEM-768, `bin/mlkem_test` and the Wycheproof binary do the same
  with the kyber-py, CCTV and Wycheproof vectors. `bin/mlkem_test_two_ranks`
  and `bin/mlkem_test_two_ranks_1024` run those tests on a two-rank
  object and add the ML-KEM-768 known answers at rank 3 and round trips
  that alternate the ranks, and `wycheproof-mlkem1024-two-ranks` runs the
  511 there. `bin/diff`, `bin/diff_mlkem1024` and `bin/diff_mlkem_two_ranks`
  hold each set to `Spec/MlKem.lean`. The `mlkem_ntt_layers` harness
  with its three parts, and `mlkem_invntt_layers`, prove each layer's
  butterflies within the next layer's bound over the input domain, with
  CBMC's `--conversion-check`, and the `mlkem` harnesses assert each domain at
  each call. `bin/mlkem_test` checks each twisted value against its
  twiddle factor.
- **Violation.** A PR drops a bit from the 11-bit packing; keeps
  ML-KEM-768's e2 nonce, 6, at K = 4; or packs u at a rank's width in a
  two-rank object by the other rank's test. `inv56-mlkem1024-u-pack-drops-a-bit`
  fails `bin/mlkem_test_1024`, because the decapsulation then rejects
  every honest ciphertext. `inv56-mlkem1024-e2-nonce-of-768` keeps the
  round trip whole, because both sides draw the same wrong noise, and
  Wycheproof's known answers fail it (`test/wycheproof.sh`).
  `inv56-mlkem-two-ranks-u-width-inverted` fails
  `bin/mlkem_test_two_ranks`, whose known answers at rank 3 then get a
  ciphertext of the wrong width. A PR may also drop a reduction of the
  inverse transform, raise the NTT's input bound, or write a twisted
  value 1 or 2 off. No known answer sees these, since the values stay
  congruent and wrap only near the bounds:
  `inv56-mlkem-invntt-reduce-at-32-dropped` and
  `inv56-mlkem-ntt-input-bound-raised` fail their harnesses, and
  `inv56-mlkem-twisted-entry-off` and
  `inv56-mlkem-invntt-factor-twisted-off` fail `bin/mlkem_test`. A PR
  may also take each odd pair's cache entry under the even pair's
  factor, or have K-PKE decryption read the first entry's cache for each
  term. `inv56-mlkem-cache-odd-pair-unnegated` and
  `inv56-mlkem-decrypt-cache-of-first-entry` fail the known answers of
  `bin/mlkem_test`.

### INV-46 — a host object's ML-KEM NTT arithmetic gives the portable code's coefficients

- **Claim.** `mlkem_vector.c`, which a host object runs for ML-KEM's
  forward and inverse transforms in every session, writes for every
  input of int16 coefficients the coefficients `mlkem_poly.c`'s loops
  write, which stay the reference and a device object's path. Its cache
  of each b1·ζ, its row sums of base products and their reduction write
  the entries, the sums and the coefficients `mlkem_poly.c`'s loops
  write, for every row within the bounds of decision 344. Its noise step, which a host object runs on the PRF
  stream of each call of `mlkem.c`'s noise, writes for every stream the
  coefficients `mlk_sample_cbd` writes (decision 225).
- **Mechanism.** `mlkem.c` calls the five through names that a block of
  `#define`s maps to `mlk_vector_ntt`, `mlk_vector_invntt`,
  `mlk_vector_mulcache_compute`, `mlk_vector_basemul_sums` and
  `mlk_vector_sums_reduce` under `-DCH_CPU_RUNTIME` and to
  `mlkem_poly.c`'s five without it, so an object runs one of the two. A lane's products and sums are exact integers,
  as the loops' are, in the order of `mlk_poly_sums`
  (`mlkem_lanes_sums.h`): SMULL and SMLAL on NEON, and PMADDWD on SSE2,
  which sums the two products of each pair in place. `mlk_noise` calls
  `mlk_vector_noise` on the PRF stream `mlk_sample_cbd` squeezes under
  `-DCH_CPU_RUNTIME`, and `mlk_sample_cbd` without it. Each lane computes
  the scalar Barrett products and reductions and the Montgomery
  reduction of the sums exactly, by the identities decisions 101 and 345
  state. Each step reads the twiddle factors and their twisted values
  that the loops read, from the two tables in `mlkem_zetas.h`, and the
  inverse reduces the sums of the layers that `MLK_INVNTT_REDUCED` names
  in both. The forward transform reads the same values from
  `mlkem_zetas_lanes.h`, each in the lanes its butterfly pairs and each
  twisted value in the form `MLK_LANES_TWISTED` names (decision 348).
  `tools/mlkem_zetas_lanes.py` writes that header from FIPS 203's rule,
  and reads no table of this tree. The path runs no branch and
  computes no address from a coefficient (INV-16).
- **Check.** `bin/mlkem_vector_equiv_test` runs both transforms both
  ways on 7,029 polynomials each and compares every coefficient: every
  coefficient at one of five values, one coefficient at one of four edge
  values at each of the 256 positions, and 2,000 random polynomials
  from each of all of int16, [0, q) and [-2, 2]. It runs the row sums
  both ways on 5,044 rows of MLKEM_K_MAX terms, each with b's cache from
  its own path, and compares every entry of each cache, every sum after
  each term and every coefficient of the reduction: every pair of the
  edge values of a and b, one coefficient of a at an edge value at
  each position against b at another, and 4,000 random rows, with a
  drawn from [0, 4095] and from [0, q) and b from [-1664, 1664]. It
  runs the reduction alone on 512 polynomials of sums whose low 16 bits
  take every value, at the bound of the sums, of either sign. It runs the noise both ways on the PRF streams of
  100 random seeds under each of the 256 nonces, and requires that the
  streams held every byte value at every position. `make check` runs it on
  the host's instruction set, `make san-check` under the sanitizers, and
  `test/aes-runtime-qemu.sh mlkem-vector` on SSE2 and NEON under qemu.
  `bin/mlkem_test_host` and the host Wycheproof test run the published
  ML-KEM-768 vectors on the path. `test/mlkem-builds.sh` compiles
  `mlkem.c` both ways, and `make lint-trust-separation` holds
  `mlkem_vector.c` to the host object. `make lint-mlkem-zetas-lanes`
  requires `mlkem_zetas_lanes.h` to be what its script prints.
- **Violation.** A PR has `mlkem.c` call a loop in a host object, for
  either transform, the cache, the row sums, their reduction, the sum of two
  polynomials, the Barrett reduction, the message or the noise; stops
  a sum or a reduction short; reads the twiddle factor one entry off in
  the layer of span 8, or four entries off in the row sums; reads the
  entry of the layer of span 8 in the layer of span 4; puts one factor
  in all eight lanes of an entry of `mlkem_zetas_lanes.h` that holds two;
  gives the
  two blocks of the layer of span 16 each other's factor; drops the
  forward transform's last reduction; ends the inverse with another
  factor than 512; writes each term of a row over the sums; or, in one
  instruction set, drops the rounding of a reduction, rounds the
  quotient of a Barrett product, takes the twisted values without their
  double, writes the lane table's twisted values in the other instruction
  set's form, splits coefficients into the wrong lanes, adds the even sum's
  term to the odd sum, leaves b's pairs unswapped in the odd sum, takes
  the even sum's lanes from the wrong vector, subtracts the wrong half of
  t·q in a reduction of the sums, takes b0 or the low half of a lane for
  b1·ζ in the cache, reads another pair's cache entry,
  drops the accumulation of a sum, adds t·q where the reduction
  subtracts it, reverses a message's bits, widens the noise without its
  sign, or trades the places of a noise coefficient pair. The
  thirty-nine `inv46-*` violations are these. Eight fail
  `test/mlkem-builds.sh`, eight `bin/mlkem_vector_equiv_test` on either
  instruction set, and twenty-three
  `test/docker-aes-runtime-qemu.sh mlkem-vector`, which runs the arm a
  machine's own compiler does not read. The two `mlkem-zetas-lanes-*`
  violations, a hand edit of `mlkem_zetas_lanes.h` and a script that lays
  out an entry of span 2 in the order of span 4, fail
  `make lint-mlkem-zetas-lanes`.

### INV-48 — the four-way Keccak gives sha3.c's streams, and wipes what a secret leaves

- **Claim.** `keccak_avx2.c`, which an x86-64 host object runs for
  ML-KEM's and ML-DSA-87's matrices in a session whose `ch_cfg.cpu` holds
  `CH_CPU_AVX2`,
  computes for every seed and pair of indices the SHAKE128 stream
  `sha3.c` computes, in each of its two forms: AVX2, and AVX-512VL where
  the value also holds `CH_CPU_AVX512` (decision 311). It takes nothing
  but public input: its first caller,
  `mlkem_avx2.c`'s row sampler, hands it the seed rho, which the
  encapsulation key carries in the clear, and two indices.
  `mlkem_avx2.c`, `mlkem.c` compiled once more with that sampler, writes
  the keys, ciphertexts and secrets `mlkem.c` writes. Its one other
  caller, `mldsa_avx2.c`, samples up to four entries of a row of
  ML-DSA-87's matrix A from the seed rho, which pk carries in the clear,
  and two indices, and each entry is the one `mld_sample_ntt` samples. So
  `mldsa.c` and `mldsa_sign_steps.c`, which call it for a session whose
  `ch_cfg.cpu` holds `CH_CPU_AVX2`, write the keys, signatures and
  verdicts they write without it (decision 178). Its one entry on secret
  input, `keccak_avx2_shake256`, squeezes the SHAKE256 streams of y, s1
  and s2 four at a time for `mldsa_sign_steps.c` under the same bit, and
  the PRF streams of ML-KEM's noise up to four at a time for
  `mlkem_avx2.c` (decision 312). Each stream is the one `sha3.c`
  squeezes. When it returns, its four
  states, `KECCAK_AVX2_BELOW_LEN` bytes of the stack below its body, and
  ymm0 to ymm15 hold no value it computed, and after the AVX-512VL form
  every vector register and k1 to k7 hold none (decisions 309 and 311).
  Where the value also holds `CH_CPU_AVX512`, `mldsa_avx2.c` squeezes the
  signer's streams eight at a time on `keccak_avx512_shake256_x8`. Each
  stream is `sha3.c`'s, and when the entry returns its eight states,
  `KECCAK_AVX512_BELOW_LEN` bytes of the stack below its body, every
  vector register and k1 to k7 hold no value it computed (decision 337).
- **Mechanism.** The round in `keccak_avx2.c` is `sha3.c`'s, line for
  line, on four lanes at once, and reads the round constants `sha3.c`
  reads, from `keccak_round_constants.h`. The row sampler runs each block
  of each stream through `mlk_sample_groups_avx2` until every entry holds
  256 coefficients or its stream has given `MLK_SAMPLE_GROUPS` groups.
  That step keeps, eight groups at a time on AVX2, the candidates
  `mlk_sample_groups` keeps, the rejection step `mlk_sample_ntt` runs,
  and runs `mlk_sample_groups` on the groups it leaves
  (decision 225). `mlkem.c` leaves
  `mlk_matvec_row` and the noise source to the copy
  (`CH_MLKEM_AVX2_COPY`), so the copy's hashes and arithmetic are
  `mlkem.c`'s text on `sha3.c`, and `mlkem.h`'s entries run the copy
  exactly where the value holds `CH_CPU_AVX2`. The copy's noise source
  squeezes the streams of up to four nonces in one call of
  `keccak_avx2_shake256`, keeps them and the inputs in the frame of the
  K-PKE call, and `mlk_noise_end` wipes them there (decision 312). The four-way Keccak keeps lanes in stack slots its
  compiler picks, which no wipe written in C names, and that is why no
  secret may go to an entry but `keccak_avx2_shake256` (decision 107).
  That entry runs its body, which is never inlined, then `ct_wipe` of the
  states, then a wipe of the stack below through a volatile pointer to a
  function, then VZEROALL (decision 309). `keccak_avx2_permute_cpu` is the
  one choice between the two forms, on the session's value, and
  `keccak_avx512.c`'s round is the AVX2 round on VPTERNLOGQ and VPROLQ.
  After that form the entry runs `avx512_wipe_registers` in place of
  VZEROALL, because the form writes ymm16 to ymm31 (decision 311).
  `keccak_avx512_shake256_x8` runs its body, which is never inlined, then
  `ct_wipe` of the eight states, then the wipe below through a volatile
  pointer to a function, then `avx512_wipe_registers` (decision 337).
  `mldsa_avx2.c` runs each block of each stream
  through `mld_sample_groups`, the step `mld_sample_ntt` runs, until every
  entry holds 256 coefficients or its stream has given
  `MLD_SAMPLE_BLOCKS` blocks. The secrets of a signature, y and s1, meet
  each entry only in the products after it.
- **Check.** `bin/mlkem_avx2_equiv_test` compares ten blocks of each of
  the four streams with `sha3.c`'s SHAKE128 for 200 random seeds, each
  state with an index pair of its own; the copy's key generation,
  encapsulation and decapsulation with `mlkem.c`'s for 200 random seeds
  under each answer a compression runs under, the implicit-reject secret
  included; and the three session calls under a value with
  `CH_CPU_AVX2` and one without. It counts the sampled entries whose
  stream needs a fourth block and fails if there are none. It compares
  `mlk_sample_groups_avx2` with `mlk_sample_groups` for every pattern of
  kept and dropped candidates in each half of a step, from counts on
  both sides of 240, the last count at which a step runs, and on random
  blocks, and each entry of `mlkem_rejection_table.h` with the rule its
  comment states. `make check`
  runs it on an x86-64 host with AVX2, `make san-check` under the
  sanitizers, and `test/aes-runtime-qemu.sh mlkem-avx2` under qemu on
  any machine. `bin/x86_kernels_test` counts the copy's calls under
  thirty-three values. `test/mlkem-builds.sh` requires the copy's rows to
  call the four-way Keccak and `mlk_sample_groups_avx2` and not
  `mlk_sample_ntt`, both files to hold
  nothing on arm64, and no other source in src/ to include
  `keccak_avx2.h` or call its entries, and `make lint-trust-separation`
  holds both files to the host object. For ML-DSA-87,
  `bin/mldsa_avx2_equiv_test` compares each entry the sampler writes with
  `mld_sample_ntt`'s for 40 random seeds, every row, every first entry
  and every count. It also compares the keys, signatures and verdicts
  under four values of the two bits with those of the calls that take no
  value. `test/docker-aes-runtime-qemu.sh mldsa-avx2` runs it under qemu.
  `bin/mldsa_runtime_test` counts the calls into the sampler, and the
  calls of the secret entry with the streams they squeeze, under each
  value. `bin/mldsa_avx2_equiv_test` also compares the streams of
  `keccak_avx2_shake256` with `sha3.c`'s SHAKE256 for 100 random inputs of
  0 to 135 bytes and 1 to 6 blocks, reads ymm0 to ymm15 back as zero after
  a call (`test/avx2_registers.h`), and runs the entry and its body three
  times each with two secret inputs: no byte of the dead stack below the
  entry may depend on the input, the body on a state in its caller's frame
  must leave such bytes, and the body on a state in static storage must
  write within `KECCAK_AVX2_BELOW_LEN` (`test/keccak_secret_residue.h`).
  `bin/residue_diff_host` holds a row of the entry. `test/mlkem-builds.sh`
  requires `mldsa_avx2.c` to call the four-way Keccak and the entry, both
  callers to call it, and `mldsa_sign_steps.c` to call
  `mlds_shake256_avx2`, and admits it as the four-way Keccak's one other
  caller. The Semgrep rule `inv-17-secret-keccak-body-in-entry` admits
  each body inside its entry alone. On a CPU with what `CH_CPU_AVX512`
  names, `bin/mldsa_avx2_equiv_test` holds the eight streams of
  `keccak_avx512_shake256_x8` to `sha3.c`'s for every input length from 0
  to 135 bytes, reads every vector register and k1 to k7 back as zero
  after a call, and runs the three residue runs with
  `KECCAK_AVX512_BELOW_LEN` (`test/mldsa_avx2_secret_avx512.h`), and
  `test/mlkem-builds.sh` requires `mldsa_avx2.c` to call the entry. Both
  equivalence tests run each comparison under each form the CPU runs.
  After the AVX-512VL form
  `bin/mldsa_avx2_equiv_test` reads zmm0 to zmm31 and k1 to k7 back as
  zero (`test/avx512_registers.h`). `bin/x86_kernels_test` counts the
  permutations of each form under each value, and `test/mlkem-builds.sh`
  requires `keccak_avx2.c`, `mlkem_avx2.c` and `mldsa_avx2.c` to call
  `keccak_avx512_permute`. `bin/mlkem_avx2_equiv_test` also searches the
  stack below the copy's three calls for each word of every noise stream
  and of its seed, under each form (`test/mlkem_noise_residue.h`), and
  `test/mlkem-builds.sh` requires the copy to call `keccak_avx2_shake256`
  and a host object's `mlkem.c` for x86-64 not to. The nightly runs both
  tests under Intel SDE,
  and `test/avx512-run.sh` runs one on a CPU with what `CH_CPU_AVX512`
  names (`test/platforms.mk`).
- **Violation.** A PR rotates a lane by the wrong count or shuffles the
  wrong bytes for the rotation by 8; drops chi's complement or iota;
  writes the wrong domain bits or pad bit at the start; hands a state the
  wrong index; reads a block's bytes from the wrong state; parses one
  group too few of a block; reads each candidate of a group from the
  other's bits, runs a step of the rejection on AVX2 where fewer than 16
  coefficients fit, or keeps the candidates one group at a time; swaps
  the indices of A and A^T in the copy;
  has `mlkem.h`'s entries run the copy without the bit or the portable
  calls with it; samples the copy's rows on `sha3.c`; or includes
  `keccak_avx2.h` in a source that reads secrets. For ML-DSA-87, it
  exchanges A's two indices, reads every entry from state 0, stops each
  stream after four blocks, picks the sampler on another bit in the
  verifier, leaves the signer's rows on `sha3.c`, leaves the signer's
  secret streams on one state under the bit, squeezes four streams of a
  group of eight and leaves the rest, leaves them on the four-way Keccak
  under `CH_CPU_AVX512`, or writes the eight-way entry's pad bit in the
  wrong lane. For the AVX-512VL form, it
  drops chi's complement, rotates a lane by the wrong count, runs the
  form without `CH_CPU_AVX512`, or runs the AVX2 form with it. For
  ML-KEM's noise, it draws the copy's noise on one state, or draws it on
  `sha3.c` under the SHA-3 path's bits. The forty-three `inv48-*`
  violations are these and the eight-way sampler's. Fifteen fail
  `test/docker-aes-runtime-qemu.sh mlkem-avx2`, six
  `test/docker-aes-runtime-qemu.sh mldsa-avx2`, three
  `test/docker-aes-runtime-qemu.sh mldsa-vector`, three
  `test/docker-aes-runtime-qemu.sh x86-kernels`, one
  `test/docker-aes-runtime-qemu.sh sha3-bmi`, ten
  `test/mlkem-builds.sh`, and five `test/avx512-run.sh`, four with
  `bin/mldsa_avx2_equiv_test` and one with `bin/mlkem_avx2_equiv_test`.
  The five `inv17-keccak-avx2-*` violations drop each
  wipe of `keccak_avx2_shake256` or shorten the wipe below. Four fail the
  `mldsa-avx2` part, and the one that keeps ymm16 to ymm31 after the
  AVX-512VL form fails `test/avx512-run.sh bin/mldsa_avx2_equiv_test`.
  The four `inv17-keccak-avx512-shake256-x8-*` violations drop each wipe
  of `keccak_avx512_shake256_x8` or shorten the wipe below, and fail
  `test/avx512-run.sh bin/mldsa_avx2_equiv_test`.
  `inv17-mlkem-noise-source-keeps-streams` drops the wipe of the copy's
  noise source and fails the `mlkem-avx2` part.

### INV-50 — a host object's SHA-512 gives the portable code's digests

- **Claim.** `sha512.c`'s first arm over `sha512_compress_blocks.c`,
  which a host object runs for SHA-512 and SHA-384 in every session and
  for every call that takes no `ch_cfg.cpu`, writes for every message,
  in any split, the context and the digest that the file's second arm
  writes over `sha512_compress.c`. Those two stay the reference and a
  device object's path, and no object holds both arms. On x86-64
  `sha512_hw.c`'s five calls over `sha512_avx2.c`, which a session whose
  `ch_cfg.cpu` holds `CH_CPU_AVX2` runs, write the same.
- **Mechanism.** `sha512.c` picks its arm on `CH_CPU_RUNTIME` alone, in
  one place, so an object compiles one set of the five calls that hash
  under one set of names, and every caller calls it with no change:
  `hkdf.c` and `keysched.c` under their own names, the transcript, the
  two certificate hashes and `sha512.h`'s entries for a session without
  the SHA-512 bit. The Makefile and `build.zig` put
  `sha512_compress_blocks.c` in `sha512_compress.c`'s place in a host
  object. The compression function is FIPS 180-4 §6.4.2 with its steps
  written otherwise: a ring of sixteen schedule words, rounds that
  rename the working variables, nested rotates, and Ch and Maj in three
  operations each (decision 127). The path runs no branch and computes
  no address from a word (INV-16), and it wipes the stack each
  compression call used (INV-17). For x86-64 `sha512_hw.c` is that
  first arm compiled once more, under the `_hw` names `hash_hw.h` gives
  and over `sha512_avx2.c`'s kernel in the plain C's place. The
  Makefile and `build.zig` put both files only in a host object with
  `SUITE=aesgcm`, `HASH=on`, `JWS=on` or `DNSSEC=on` (decisions 246 and
  330). The
  kernel is the same §6.4.2 with its schedule
  in 256-bit registers, four words a step, and its rounds in general
  registers (decision 128).
- **Check.** CBMC proves the framing and the compression function free
  of out-of-bounds access and undefined behavior, and five of the
  function's steps equal to FIPS 180-4's own form over every input: the
  four sigma functions, Ch and Maj, the ring's next word, eight renamed
  rounds, and eight rounds that each replace a ring word first
  (`sha512_host`, `sha512_compress_blocks`,
  `sha512_compress_blocks_steps` and `sha512_compress_blocks_advancing`).
  No harness proves a value of the load of a block's words or of the
  sum that ends a block. Those two and the composition of the steps are
  a test's: `bin/sha2_equiv_test` runs
  124,481 cases of the first arm against the second on every machine,
  over every length to 529 bytes at every cut below 258, both extremes
  at each block boundary, 20,000 random cases, and up to 512 blocks in
  one call. It runs 84 more on each arm from a context that starts at a
  byte count of 2^61 - 1 or more, against a padding the test writes
  from a 128-bit product, because the upper word of the length is zero
  for every message a test can hash
  (`test/sha2_equiv_length512.h`). `bin/sha512_test_host` and
  `bin/hkdf384_test_host` run FIPS
  180-4's vectors, RFC 6234's million-byte message, RFC 4231's
  HMAC-SHA-384 cases and a TLS_AES_256_GCM_SHA384 key schedule on the
  path, and the host Wycheproof test its HMAC-SHA-384 and HKDF-SHA-384
  suites. `bin/hash_runtime_test` counts the calls into each compression
  function and requires that the reference took none, and
  `make lint-trust-separation` and `make lint-zig-build` hold each file
  to its object (docs/verification.md, "SHA-512 in a host object").
  CBMC cannot read the kernel's intrinsics, so no harness compiles
  `sha512_avx2.c`. On a CPU with AVX2 `bin/sha2_equiv_test` runs
  148,484 cases of `sha512_hw.c` against the second arm: the same
  lengths, cuts and random cases, and 2,000 random inputs to each call
  of the two copies at SHA-384's hash length. The two SHA-512 vector
  binaries run under `ch_cfg.cpu` 0xd,
  and the host Wycheproof test under its three values with
  `CH_CPU_AVX2`. `bin/x86_kernels_test` counts every compression call a
  row sends to the kernel under 65 values, and `test/hash-builds.sh`
  requires `sha512_hw.c` for x86-64 to call the kernel and not the plain
  C (docs/verification.md, "SHA-512 on AVX2").
- **Violation.** A PR changes a round constant in the table the host
  object's two compression functions read; reads the ring one place off
  for `W[t - 7]`; loads one of a block's words twice; gives the two
  halves of a pass each other's constants; leaves b ^ c stale between
  two blocks of one call; takes the padding's second block one byte
  early; joins Maj's two terms with OR; copies the bytes after an
  update's whole blocks from its start; writes the length in the wrong
  unit; writes zero as the upper word of the length, in the first arm
  or in the reference; turns a sigma function by the wrong count; names
  two working
  variables in each other's roles; reads a byte past a block; hands the
  compression function a block more than the input holds; picks the
  first arm on a macro no build defines, so a host object runs the
  reference; or packages `sha512_compress_blocks.c` in a device object.
  The first seventeen `inv50-*` violations are these. Eight fail
  `bin/sha2_equiv_test`, one each `bin/sha512_test_host`,
  `bin/hkdf384_test_host` and the Wycheproof host test, four a proof,
  one `bin/hash_runtime_test` and one `make lint-trust-separation`.
  `inv36-zig-host-object-keeps-sha512-compress` leaves `build.zig`
  without the file, and `make lint-zig-build` fails. Four more are the
  kernel's. `inv50-sha512-avx2-upper-pair-sigma1-of-last` computes a
  step's upper two schedule words from the two words before the step,
  and `inv50-sha512-avx2-sigma0-shift-off` shifts by 6 where the
  standard shifts by 7; `bin/sha2_equiv_test` catches both built for
  x86-64, under `qemu-x86_64`. `inv50-sha512-avx2-copy-compresses-on-plain-c`
  makes `sha512_hw.c`'s copy compress on `sha512_compress_blocks.c`, and
  `test/hash-builds.sh` catches it on every machine.
  `inv50-suite-host-object-lacks-sha512-avx2` drops the kernel from the
  Makefile's list, and `make lint-trust-separation` fails;
  `inv36-zig-suite-host-object-lacks-sha512-avx2` drops it from
  `build.zig`'s, and `make lint-zig-build` fails.

### INV-35 — the build record holds what the object was compiled with

- **Claim.** Every packaged object exports its build record under a
  symbol name that carries its transport, `ch_build_info_tcp_blocking`,
  `ch_build_info_tcp_nonblocking` or `ch_build_info_quic_nonblocking`, and each of its fields holds what
  `build.h` computes under that object's defines: the record format, one
  bit per build define that changes a public layout or bound, the sizes
  of `ch_cfg`, `ch_tls`, `ch_ticket`, `ch_tcp`, `ch_quic` and
  `ch_rsa_priv`, and five bounds, the last of them
  `CH_KEY_UPDATE_RUN_MAX` in a TCP object (INV-55). A consumer that
  computes the same values under its own defines, through
  `ch_build_matches(&ch_build)` or field by field, reads equal values
  exactly when its defines give the
  object's layouts, bounds and axes, and a consumer compiled for another
  transport names another record and does not link. No library source
  reads the record or calls the comparison. Beside each object, the
  build writes the object's header, `chapulin.h`. It defines what the
  object was compiled with and includes the object's public headers. A
  consumer that compiles under it alone reads a record equal to its
  headers, and one whose own flags define an axis the object lacks
  stops at the header's `#error`.
- **Mechanism.** Each value has one definition. `build.h` writes it as a
  `CH_BUILD_` macro, `build.c` sets the field of the same name from that
  macro, and a consumer's compile computes the same macro under its own
  defines. `CH_BUILD_AXES` is the one place a define is mapped to its
  bit, and `build.h`'s `ch_build` macro is the one place a transport is
  mapped to its record's name. `PUBLIC_BUILD` puts the record in every
  variant's export list and `TRANSPORT_NAMED` gives it the transport's
  name there, the link stamp holds that list so an edit to it relinks
  the object, and every `lint-trust-separation` row requires `build.c`.
- **Check.** `lib-check` links `test/build_test.c` against every object
  it checks, and every library build in `make check` builds it three times:
  compiled under the object's own defines, where it must read a record
  equal to its headers; compiled with `CH_PIN_ECDSA` moved, where it must
  read a difference; and compiled with the transport moved, where it
  must fail to link and the link must name the other transport's record.
  The test also restates the axes from its own defines, one line per
  define, because a `CH_BUILD_AXES` that forgets a define leaves the
  object and every consumer in agreement. `test/lib-pair-check.sh` links
  a tcp-nonblocking and a QUIC object into one image and requires each half
  to read its own object's record. Four mutants in `test/violations/` are
  each caught by `test/lib-check-webpki-tcp-nonblocking.sh`:
  `inv35-build-record-omits-axis` drops the tcp-nonblocking bit from
  the record, `inv35-build-record-stale-size` writes `sizeof(ch_tls)` as
  a number, `inv35-build-record-not-exported` drops the record from
  `PUBLIC`, and `inv35-build-axes-forget-define` drops the
  tcp-nonblocking term from `CH_BUILD_AXES`. A fifth,
  `inv35-build-record-shared-name`, gives the QUIC transport's build record
  the tcp-nonblocking transport's name, and `test/lib-pair-check.sh` catches it.
  `TRANSPORT_NAMED` gives `ch_ticket_obfuscated_age` its transport's name
  the way it gives the record, and `inv35-ticket-age-not-transport-named`,
  which drops it from the list, is caught by
  `test/lib-check-webpki-tcp-nonblocking.sh`.
  `test/hpp_test.cpp` calls the C++ forwarder in each `cxx-check` build.
  `lib-check` compiles `test/build_test.c` twice more under the object's
  header: with no define of its own, where it must read a record equal
  to its headers, and with a transport define the object lacks, where it
  must stop at the header's `#error`. `test/lib-check-webpki-tcp-nonblocking.sh`
  catches `inv35-object-header-drops-define`, whose header leaves out the
  object's transport define, and `inv35-object-header-admits-missing-axis`,
  whose header writes a comment in place of each `#error`.
- **Violation.** A PR writes a field of `build.c` as a number, adds a
  define that moves a public layout without a bit in `CH_BUILD_AXES`,
  adds a public struct or bound that the record does not hold, or gives
  two transports' records one name. The checks above catch the first and
  the last. They catch the second only once the test's own list names
  the define, and nothing catches the third: review holds `build.h`'s
  list.
- The record compares layouts and bounds, not behavior, and defines, not
  revisions: headers from another commit are caught only where a size, a
  bound or a bit moved.
- See [decisions: Engineering](decisions.md#engineering), entries 56,
  61 and 133.

### INV-36 — build.zig packages the object `make lib` packages

- **Claim.** For a configuration both builds accept, the object
  `build.zig` produces compiles the same sources under the same defines as
  `make lib`, exports the same names, and holds the same build record.
  Every other symbol it defines is local, so one image links a Zig-built
  object of each of two transports, as it links make's. The module
  `chapulin` that the package exports is the Zig API, and it carries the
  object, so a program that imports it links the object once and adds none
  of its own. Its `chapulin.c` declares every name the object exports, and
  every function it declares under a `ch_` name is one the object exports
  or imports, so a program that calls a function the object lacks fails to
  compile rather than to link. Each public call that returns `int`, a
  result code or a verdict, carries `CH_MUST_USE`, so gcc and clang warn
  where a caller drops the result. Its types have the layout the object's
  build record describes. `chapulin.c` is translated from `x509_ca.h`,
  `pem_files.h` and `drbg.h` only where the object exports a call of
  theirs. For any other object, each declares no `ch_` function the
  object lacks. So a C program of that object that calls one fails to
  compile too. The API declares a
  Zig call for each C call it covers, forwards to that call, maps each
  code the call returns to one error, builds `ch_cfg` only from the
  fields each value names, and keeps no TLS rule of its own: a record's
  length, a write's size and a ticket's age come from the C calls that
  compute them. Both builds give a `TRUST=webpki` client, `ROLE=server`
  and `ROLE=both` the host object, `-DCH_CPU_RUNTIME`, on a target that
  passes the host test, arm64 or x86-64 with NEON or SSE2 on a
  little-endian core and `unsigned __int128`, and give every other product
  and every other target the portable object; `cpu_cfg.h` stops the
  define for a target that fails the test (decisions.md 89). With
  `OPENSSL_API` set, `build.zig` also gives the OpenSSL API's archives:
  they compile make's sources of the layer, export the line's list of
  calls and no other name, and link under `zig cc` (decisions.md 365).
- **Mechanism.** `build.zig` repeats the Makefile's axis blocks, one
  function per block, and writes the lists it compiles to `lib-srcs.txt`
  and `lib-def.txt`. `tools/localize_symbols.zig` makes every defined
  global but the public names local, as `objcopy -G` and `nmedit -s` do
  for make, and refuses an object it cannot rewrite in full. translate-c
  makes `chapulin.c` from the headers that declare the object's exports
  and imports, under every `-D` of the one flag list the sources compile
  with. Each public header declares a call only under the defines of the
  objects that define it: by role and by transport, as `tls.h`,
  `tcp_nonblocking.h`, `quic.h` and `srv.h` guard their calls, by trust
  mode, as `x509_ca.h` declares `ch_pubkey_from_pem` under `CH_TRUST_CA`,
  and by entropy pattern, as `drbg.h` declares `ch_drbg_seed` under
  `CH_RAND_DRBG` and `rand.h` declares no `ch_rand_bytes` under
  `CH_RAND_SESSION`. `pem_files.h` declares its chain and key calls under
  `CH_ROLE_SERVER` and its bundle call under `CH_TRUST_WEBPKI`. A test
  binary that runs the provisioning walk outside a
  CA build defines `CH_X509_CA_TEST`, which no object's defines include.
  `build.zig` copies `chapulin.zig`, `chapulin_tcp.zig`,
  `chapulin_quic.zig`, `chapulin_ticket.zig`, `chapulin_pem.zig` and
  `chapulin_cpu.zig` into a directory of the configuration's own, roots
  the module there, and adds the object to it with `addObjectFile`. The
  Makefile runs the host test on `$(CC)`'s predefined macros
  (`HOST_TARGET`) and `build.zig` on the resolved target's architecture
  and features (`hostTarget`), and each tells a device client apart by
  its role and trust mode (`DEVICE_CLIENT`, `deviceClient`). A command
  line that sets `HOST_TARGET` empty gets the portable object of a host
  product on a host.
- **Check.** `make lint-zig-build` runs `test/zig-build-check.sh`, which
  builds the default object, the four colibri links, stompy's
  `TX_RECORD=16384` object and a `SUITE=aesgcm` tcp-nonblocking object both
  ways and compares their sources, defines
  and exports, links `test/build_test.c` against each Zig object under
  make's defines, and links two Zig objects of different transports into
  one image and runs it. It builds `test/zig-consumer`, a Zig project
  that depends on the package and adds no object, against each object:
  `matches.zig` compiles only when `chapulin.c` declares every export
  and declares no `ch_` function the object neither exports nor imports,
  the imports those `nm -u` lists, and runs `ch_build_matches` over its
  types; `unit.zig` checks each value's `ch_cfg` against the `ch_cfg`
  written out field by field, the Ticket constructors' bounds, the
  error of every code, and compiles every declaration the object has;
  `loop.zig` runs a client and a server
  of each `ROLE=both` object against each other through the API alone,
  over tcp-nonblocking and over QUIC (`docs/zig.md`, "How it is checked"), and
  under `SUITE=aesgcm` has each side write across its AES-GCM write key's
  ceiling, where `writable_len` must count the KeyUpdate record to the
  byte and `write` must refuse whole an output one byte short of the
  records it seals; and
  `pair.zig` imports the modules of two transports and starts a client on
  each through its API. Where `chapulin.c` leaves out `x509_ca.h`,
  `pem_files.h` or `drbg.h`, the script translates that header with `zig
  translate-c` under the same defines. It refuses a `ch_` function the
  result declares that the object neither exports nor imports.
  `inv36-header-pem-files-outside-server` declares the chain and key
  calls in every object, and the script refuses it. Before
  `matches.zig`, `tools/public-constants.py` lists every length and cap
  the public headers' comments name in the regions the object compiles,
  and fails when the consumer cannot see one; `matches.zig` then
  declares and evaluates each. `tools/must-use.py` then requires each
  public call that returns `int` to carry `CH_MUST_USE` once the
  preprocessor expands it to `warn_unused_result` (result.h,
  docs/decisions.md 143). `inv36-header-connect-unmarked` drops the mark
  from `ch_connect`, and `inv36-must-use-expands-to-nothing` defines it
  empty, and the script refuses both. check-slow runs the script over every
  `lib-check` build's configuration too.
  The same target runs `test/localize-check.sh`, which compares the
  localizer with `llvm-objcopy -G` on nine ELF targets and with
  `llvm-objcopy -G` and `nmedit -s` on two Mach-O ones, and links every
  result. Eight mutants in `test/violations/` are each caught by one of
  the two scripts: `inv36-zig-build-drops-source`,
  `inv36-zig-build-adds-define`, `inv36-zig-build-keeps-internal-global`,
  `inv36-zig-module-drops-define` and `inv36-zig-module-misses-header`
  edit `build.zig`, `inv36-public-header-names-hidden-length` names a
  length in `srv_cfg_types.h` that no public header defines, and
  `inv36-localize-elf-keeps-weak-global` and
  `inv36-localize-macho-keeps-external-bit` edit the localizer. The
  comparison builds only values both builds accept, so
  `test/tx-record-builds.sh` holds `build.zig`'s `TX_RECORD` refusals to
  the Makefile's, and `inv36-zig-build-tx-record-past-2-14` requires it
  to fail. Thirty more break the API, the module, the public headers or
  the reverse check in `matches.zig`, and `test/zig-build-check.sh`
  catches each:
  `inv36-zig-module-drops-object` takes the object off the module, so
  every consumer program fails to link; `inv36-zig-api-drops-ticket-age`
  leaves `ch_cfg.ticket_age_ms` at 0 in `client_cfg` (`chapulin_cfg.zig`), so a stale ticket
  resumes; `inv36-zig-api-seal-seals-part` seals the part of `pt_len`
  that fits where `seal` must refuse it whole;
  `inv36-zig-api-seal-drops-key-update` returns an empty `side` where C
  wrote a KeyUpdate record into it, which the run limit's loop and the
  `SUITE=aesgcm` loop's seal across the ceiling notice;
  `inv36-zig-api-auth-proto-swapped` swaps two codes in the error table;
  `inv36-zig-api-read-drops-key-update-limit` leaves `KeyUpdateLimit` out
  of `read`'s error set, so `from_code` panics when the server in
  `loop_key_update_run.zig` reads one KeyUpdate past a full run;
  `inv36-zig-api-close-without-notify` closes without a close_notify;
  `inv36-zig-api-ticket-drops-binding` zeroes a copied ticket's binding,
  so it no longer resumes; `inv36-zig-api-ticket-drops-quic-version`
  zeroes a copied ticket's QUIC version, so `ch_quic_init` refuses it;
  `inv36-zig-api-ticket-slot-kept` leaves
  the resumption PSK in the slot after `take_ticket` and `close`;
  `inv36-zig-api-record-ignores-takes-tickets` and
  `inv36-zig-api-quic-ignores-takes-tickets` set `on_ticket` in a client
  whose `takes_tickets` is false;
  `inv36-zig-api-takes-no-tickets-by-default` makes false the default
  (decisions.md 132);
  `inv36-zig-api-ticket-dropped-without-tickets` drops the ticket of a
  client whose `takes_tickets` is false, so the ticket does not resume;
  `inv36-zig-api-client-identity-dropped` drops a client's ECDSA slot from
  its `ch_cfg`, and `inv36-zig-api-record-flight-sink-unset` and
  `inv36-zig-api-quic-flight-sink-unset` leave its flight's sink NULL, so
  C refuses each client at init;
  `inv36-zig-api-record-presenting-client-takes-record-in` and
  `inv36-zig-api-quic-presenting-client-takes-crypto-in` let a client
  with an identity read through the call that holds no output for its
  flight; `inv36-zig-api-server-asks-nothing` leaves `srv.client_auth`
  at none; `inv36-zig-api-server-drops-client-crls` leaves
  `srv.client_crls` NULL beside its count;
  `inv36-zig-api-peer-chain-dropped` names no `peer_chain`, so
  `peer_certificate` answers null; `inv36-zig-api-check-keeps-client-pins`
  makes `ServerOptions.check` refuse every server that pins its clients'
  keys;
  `inv36-zig-api-record-chooser-not-installed` and
  `inv36-zig-api-quic-chooser-not-installed` leave `srv.choose_alpn`
  NULL beside a chooser; `inv36-zig-api-chosen-name-not-copied` hands C
  the chooser's name inside the client's offer, which the handshake
  then overwrites;
  `inv36-header-client-driver-in-server` declares the client's driver in
  `tcp_nonblocking.h` for a `ROLE=server` object, and
  `inv36-header-connect-in-tcp-nonblocking` declares `ch_connect` in a
  `TRANSPORT=tcp-nonblocking` one, which matches.zig refuses in each;
  `inv36-zig-reverse-check-inverted` turns that refusal around, so the
  default object's `ch_connect` fails it, which shows the walk over
  `chapulin.c` runs the comparison; and
  `inv36-header-pubkey-from-pem-outside-ca` declares `ch_pubkey_from_pem`
  outside a CA build, which the script's translation of `x509_ca.h`
  refuses for the default object. On a host compiler the script builds
  the OpenSSL API at both lines too, and runs its tests linked by `zig
  cc`: `inv36-zig-openssl-api-drops-source` drops one source of the
  layer, and `inv36-zig-openssl-api-needs-libgcc` names a symbol that
  Zig's runtime library lacks. The script also catches
  `inv38-zig-writable-len-in-place-counts-key-update` (INV-38).
  The host test has rows of its own. `lint-trust-separation` sets
  `HOST_TARGET` to `yes` and to empty on each row's command line, and
  requires `-DCH_CPU_RUNTIME` of a `TRUST=webpki` client, `ROLE=server`,
  `ROLE=both` with a raw client half and `ROLE=both` with a webpki one on
  a host target alone, and of no device client on either.
  `test/host-builds.sh` compiles `cpu_cfg.h` under the define on this
  host's compiler and for six targets the pinned clang builds, each of
  the first five failing one probe, and requires the header to refuse
  each of the six, the Makefile to pass no define under a compiler for
  any of them, and `build.zig` to pass it for this host and for arm64 and
  x86-64 Linux and not for a Cortex-M3 or a big-endian arm64 core.
  `lint-zig-build` compares the two builds' defines on this host, where
  both run the test. Six mutants break the host test, and each is
  caught: `inv36-host-define-on-device-client` and
  `inv36-host-define-dropped` by `test/lint-trust-separation.sh`,
  `inv36-cpu-cfg-admits-another-architecture`,
  `inv36-host-test-skips-the-vector-probe` and
  `inv36-zig-host-test-takes-big-endian` by `test/host-builds.sh`, and
  `inv36-zig-host-define-on-device-client` by `test/zig-build-check.sh`.
  `build.zig` also adds the CPU feature evex512 to an x86-64 host
  object's target, without which `rsa_ifma.c` does not compile for a CPU
  that lacks AVX-512 (decision 119). `test/zig-build-check.sh` builds
  colibri's HTTP/2 object for x86-64's baseline CPU on every machine,
  and catches `inv36-zig-x86-64-host-drops-evex512`, which takes the
  feature off.
  Both builds refuse `SCRAM=on` without `HASH=on`, whose `ch_sha256_hash`
  and `ch_hmac` are SCRAM's H() and HMAC() (decision 330). The script
  requires each refusal and its reason.
  `inv36-scram-without-hash-make` and `inv36-zig-scram-without-hash` each
  take one refusal away.
  The slot's `std.crypto.secureZero` has no mutant of its own. Storing
  null leaves an optional's payload undefined, and what Zig 0.16.0
  writes there depends on the backend: LLVM wrote zeros in every mode
  measured, and Zig's own x86_64 backend, the default for a Debug build
  on Linux x86_64, wrote 0xAA. So dropping the call fails the loop only
  on that backend, and a mutant that drops it would go uncaught on any
  other host. The call keeps the rule for a backend that writes the
  flag alone. It runs after the null store, because on the x86_64
  backend the store overwrites zeros written before it.
  `test/zig-build-check.sh` runs each zig build in a cache directory
  that holds the builds of one content of the files an `#include` can
  name: each header, and each source that another source includes. Zig
  0.16.0 can install an object it built before a header edit where one
  directory holds two contents (`use_cache` in the script).
  `test/zig-cache-check.sh` holds the rule on a tree of its own, and
  runs no zig. It catches `inv36-zig-cache-key-leaves-out-the-bytes`,
  `inv36-zig-cache-key-leaves-out-an-included-source`,
  `inv36-zig-cache-takes-a-macro-include`,
  `inv36-zig-cache-keeps-one-directory` and
  `inv36-zig-build-check-builds-in-another-cache`.
  `inv36-zig-api-drops-anchor-certificate` gives `ch_cfg` no anchor
  certificate from a Zig `TrustAnchor`, and the Client values test of
  `test/zig-consumer/unit.zig` objects (docs/decisions.md 263).
- **Violation.** A PR changes an axis in the Makefile and not in
  `build.zig`, or the reverse, or teaches the localizer a symbol it leaves
  global, or translates the module under other defines or headers than
  the object's, or a public header names a length its consumer cannot
  see. For the API, a PR adds a rule C does not hold, such as a record
  length or a ticket age computed in Zig, maps a code to another error,
  sets a `ch_cfg` field no value names, or tells a program to add the
  object the module already carries. For the headers, a PR declares a
  call in an object that does not define it. The checks catch the change
  in each configuration they build. A combination of values that
  neither list builds is caught by nothing until a dependent builds it.
- See [decisions: Engineering](decisions.md#engineering), entries 69, 70
  and 73.

### INV-37 — a stamp skips a check only on inputs the check passed on

- **Claim.** `make check` skips a lint, a Wycheproof test or a
  library build only when every input it reads is byte for byte
  what it was when that check last passed. A skip never stands in for a
  run over an input the check did not see.
- **Mechanism.** `tools/stamp.py` keys a check on a SHA-256 over the
  inputs its Makefile line names: the bytes of the files git lists for a
  pathspec, the output of a command such as a tool's `--version` or a
  compile run with `-E`, the command itself, the variables make was given
  and the environment's compilers, flags and `PATH`. A stamp holds
  content, never a time, so a same-second edit that make 3.81 cannot see
  still changes the key. `tools/tidy-each.py` keys each translation unit
  on every file `clang -M` lists for it, system headers included.
  `lint-cppcheck-run` gives cppcheck a build directory per command line
  and absolute paths, so each file keeps its own saved analysis and the
  whole-program pass reads all of them. `lint-wide-multiply` keeps each
  compile's assembly under a key over the preprocessed source and
  computes its counts on every run. A stamp is written only after the
  check passes and only when its key reads the same before and after the
  run. No stamp is written under make's `-n`, `-q` or `-t`. make still
  runs a recipe line that holds `$(MAKE)` under them, but the make it
  starts runs no command. CI starts each job with no `bin/`, so CI runs
  every check in full.
- **Check.** Three mutants in `test/violations/` each change an input
  that a narrower key would miss: `inv37-tidy-header-finding` edits a
  header and not the sources that include it, caught by
  `test/lint-tidy.sh`; `inv37-cppcheck-cross-file-null` edits a caller
  whose null argument cppcheck reports only by joining it to a callee
  read from the build directory, caught by `test/lint-cppcheck.sh`; and
  `inv37-wycheproof-vector-flipped` edits the vector generator and no C
  source, caught by `test/wycheproof.sh`. Those catch scripts run one
  lint alone, without `lint-toolchain`, so `lint-tidy` and `lint-cppcheck`
  each fail on a checker whose `--version` is not the pin, before they
  read a stamp (`REQUIRE_PINNED`). `test/pinned-checkers.sh`, run by
  `make lint-pinned-checkers`, hands each lint an older and a newer
  stand-in and requires each run to fail and name the pin;
  `inv37-tidy-takes-unpinned-checker` and
  `inv37-cppcheck-takes-unpinned-checker` remove the check, and the
  script objects. Every other lint violation in that directory runs
  through its lint's stamp too, since each catch script calls the stamped
  make target, so each of those mutants shows its lint's key sees the
  edit. `test/stamp_test.py`, run by `make lint-stamp`, holds the reader
  of `MAKEFLAGS` to the forms GNU Make 3.81 and 4 write. Through the make
  on `PATH`, it requires that `-n`, `-q` and `-t` write no stamp. It also
  requires that a run under another value of a variable of make's command
  line writes a stamp of its own.
- **Violation.** A PR adds a stamp whose inputs leave out a file the
  check reads, for one a script the check sources or a header outside
  the pathspec, or a tool whose version string does not change. The
  mutants catch a key that leaves out headers, the build directory's
  saved analysis or generated vectors; a new stamp is held by review to
  the rule in `tools/stamp.py`: name more inputs, never fewer.
- See `tools/stamp.py` and the Makefile's comment above `check`.

### INV-95 — the README names the compilers CI tests, at the versions the pins select

- **Claim.** The "Tested compilers" box in `README.md` names each
  compiler CI builds and tests the library with, at the version that
  `tools/toolchain.env` selects. It names no compiler version that no
  pin selects. Another compiler, or another version of one, can turn a
  masked select into a branch on a secret (docs/decisions.md 125), so a
  user who reads the box builds with what the branch ceilings and
  `make ct-taint` measured.
- **Mechanism.** `COMPILER_TEXT` in `tools/toolchain-pins.py` gives
  each pin the box depends on, the value it was written for, and the
  text the box holds for that value. A compiler that a pin selects
  without naming it, as `XCODE_VERSION` selects Apple clang 21 and
  `RV32_TC_VERSION` selects gcc 16.2, stands beside its pin. CI tests no
  build of Apple clang since 2026-12-23, when its macos job went: a person
  tests it on a Mac, and the box says so.
  `UNPINNED_COMPILER_TEXT` holds a compiler that no pin holds. It is
  empty since `GCC_DEB_VERSION` and `MIPS_TC_VERSION` pin the host gcc
  and the mips gcc
  ([issue 240](https://github.com/c4milo/chapulin/issues/240)).
- **Check.** *lint.* `make lint-pins` fails when a pin differs from the
  value in `COMPILER_TEXT`, when the box leaves out a text the table
  gives, and when the box names a compiler version the table does not
  give.
- **Violation.** A PR moves a pin and leaves the box, or writes a
  version into the box by hand. `inv95-pin-moves-without-readme` moves
  `LLVM_MAJOR` to 24, `inv95-readme-compiler-not-pinned` writes Zig
  0.15.2 into the box, and `test/lint-pins.sh` fails on both.
- See `tools/toolchain-pins.py`.

### INV-40 — a build outside check links what its sources call

- **Claim.** A program that a recipe or a script builds outside
  `make check` takes its sources from a list a rule that check builds
  links, or `make check` builds the program itself. So a call that one
  source gains into another fails `make check` before it breaks such a
  build. The three differential arms and `test/spec_coverage.py` are
  the exception: they share `bin/diff`'s list, which `make check-slow`
  builds.
- **Mechanism.** The lanes that rebuild a test check builds take that
  test's sources from the variable the test's own rule reads:
  `san-check`, `cross-check`, `m3-check`, `coverage`, the
  `CH_CT_WIDEMUL` builds, the host object's binaries and the Wycheproof tests
  read `DRBG_TEST_SRCS`, `RSA_TEST_SRCS`, `WYCHEPROOF_SRCS` and the
  rest, and the three differential arms read `DIFF_SRCS`, which
  `bin/diff` reads. The
  scripts ask make: `bench/aead.sh` and `bench/record.sh` read
  `AES_HW_SRCS`, `test/aes-runtime-qemu.sh` reads the lists its six
  binaries' rules link, `bench/insn-m3.sh`, `bench/insn-mips.sh` and
  `bench/insn-rv32.sh` read `INSN_SRCS` and `INSN_DEF`, and
  `test/spec_coverage.py` links `DIFF_SRCS`. What a script still lists
  itself, `make check` builds without running it: `check-script-builds`
  runs `test/script-builds.sh`, which runs `bench/aead.sh --build`,
  `bench/record.sh --build`, `bench/primitives.sh --build` and
  `test/qemu-m3.sh --build`, and builds `bench/insn_driver.c` from
  `INSN_SRCS` and `INSN_DEF`.
- **Check.** `inv40-aead-calls-hkdf` gives `aead.c` a call into
  `hkdf.c`, which the list `test/qemu-m3.sh` keeps leaves out, and
  `test/script-builds.sh` catches it: the script's host build stops
  linking.
- **Violation.** A PR writes a recipe that names a test's sources
  itself rather than through the test's variable, or adds a script that
  compiles a list of its own and that `test/script-builds.sh` does not
  build. Review holds both: no lint reads a recipe or a script for a
  literal source list.
- The host builds check the lists, not each target's flags: a call a
  source makes only on a device core, such as one `softmul.c` would make
  where the core has no multiplier, links on the host whatever the list
  says. `proof/run.sh` names each harness's sources itself, because a
  harness chooses which callees are stubs, and it rejects a result whose
  log names a callee with no body.
- The host builds do not check a target's headers either. The
  Cortex-M3 build of `test/qemu-m3.sh` compiles with `-nostdlibinc`, so
  a source that gains a libc header compiles on the host and not there:
  `ct_wipe.c` gained `<string.h>`, and `test/qemu/libc/string.h` now
  declares what `test/qemu/m3_runtime.c` defines. Only the script's run
  builds for the Cortex-M3, so on CI the script fails where a tool it
  needs is missing, and skips only on a development machine. CI's check
  job once skipped it, for a linker the script looked for under another
  name, and the broken build went unseen. `inv40-qemu-m3-skips-on-ci`
  turns the failure back into a skip, and `test/script-builds.sh`
  catches it: it runs the script with `CI` set and no linker, and
  requires it to fail.
- See [decisions: Engineering](decisions.md#engineering), entry 88.

### INV-47 — a full harness or an audit covers every shipped source

- **Claim.** Every source a packaged object compiles is compiled by a
  CBMC harness that `proof/run.sh` launches with the `full` check set.
  That set checks for out-of-bounds access, invalid pointers, bad
  shifts, division by zero and signed overflow. The harness proves them
  absent only in the calls it drives, in the build it compiles, at its
  bound, so part of a source can stay unproved: a call no harness
  drives, or an arm that only another build compiles. Each harness's
  entry (docs/verification.md, "Harnesses") states what it proves and
  at what bound. A source no such harness compiles is a copy of one
  that passes, its text compiled once more under a header of renames,
  or it carries an `AUDITED` entry in `tools/proof-cover.py`: what
  holds its signed arithmetic, written by someone who read the file,
  and which test holds the file to the proven code. `.clang-tidy` turns
  `bugprone-signed-bitwise` off on the strength of this claim.
- **Mechanism.** `make lint-proof-cover` runs `tools/proof-cover.py`.
  It asks the Makefile's `print-lib-srcs` for the sources of each build
  in `BUILDS` (`tools/shipped_sources.py`), a list of builds that between
  them take every value of every axis that picks a source, and adds each
  source whose text one of those includes. `make impact` reads the same
  set, so the plan for a change to one of those sources runs this lint. It
  fails when a root `.c` file is in none of them, so a source that a
  `LIB_SRCS +=` line adds under a build the list lacks fails too. It
  reads the `full` launch lines and the sources each harness includes,
  and on every run it reads each file `COPIES` names and fails one that
  holds a line of its own or includes a source other than the one named.
- **Check.** `inv47-sha3-hw-audit-dropped` deletes `sha3_hw.c`'s
  `AUDITED` entry, and `test/lint-proof-cover.sh` catches it. A host
  object packages `sha3_hw.c` through `hash_hw_of` on a `LIB_SRCS +=`
  line, the kind of line the lint did not read while it parsed the
  Makefile's assignments itself.
- **Violation.** A PR adds a source, or a build value that packages
  one, with neither a harness nor an `AUDITED` entry, or it moves a
  source's last `full` launch line to a narrower check set. An `AUDITED`
  entry is checked for presence only, so review holds what it says: a
  file that changes shape needs a fresh reading.

### INV-75 — `proof/run.sh` reports each harness's own verdict

- **Claim.** `proof/run.sh` reports a harness verified only when its own
  cbmc run exited 0 and its log holds `VERIFICATION SUCCESSFUL`, and it
  counts a harness as running only until that run ends. It holds both
  when the kernel gives a job's process id to a new process. bash 5.2
  forgets the status of a job that ended once a new child of the shell
  takes the job's process id. `wait` then answers 127, "is not a child of
  this shell", or the new child's status, and `kill -0` answers for the
  new process. Where `pid_max` is 32768, as in a container, one run of
  the fast tier forks enough children for that: a run on 2026-11-27
  reported 45 proved harnesses as FAILED.
- **Mechanism.** Each job writes its exit status to
  `proof/results/<name>.rc` after its log and its cache mark, and
  `launch` deletes the file an earlier run left before it starts the
  job. The report loop takes the status from that file, and `wait` only
  blocks until the job ends. A job that wrote no status, because a
  signal ended it first, is FAILED. `inflight` counts a job as running
  only while its status file is absent and `kill -0` finds its process.
- **Check.** `make lint-prove-status` runs `test/prove-status-check.sh`.
  It runs `run.sh`'s own code, its setup and its report loop, with four
  launch lines of its own over a stand-in for cbmc, and with shell
  functions in place of `wait` and `kill`. `wait` answers 127 and then 0
  once a job ends, and `kill -0` finds every process alive. The run must
  report the harness that verified as verified, and FAILED for a cbmc
  that died after its verdict, a refuted property and a job that a
  signal ended after a stale status of 0. It must end in 30 s, one job at
  a time. The check does not make bash forget a status, which needs a
  reused process id.
- **Violation.** A PR takes `wait`'s answer in the report loop,
  `inv75-prove-report-takes-wait-status`, counts a job as alive while
  `kill -0` finds its process id, `inv75-prove-inflight-takes-kill-answer`,
  keeps a status file from an earlier run,
  `inv75-prove-keeps-a-stale-status`, or passes a job that wrote no
  status, `inv75-prove-passes-a-job-without-status`.
  `test/prove-status-check.sh` catches each.

### INV-76 — what the performance pages show of a bench run is what its CSVs give

- **Claim.** Each chart of the in-place read and write, `docs/img/inplace-*.svg`, is the SVG
  `tools/inplace_chart.py` draws from its CSV, `bench/results-inplace-*.csv`, and
  `docs/performance.md` shows each one. Each row of the table beside OpenSSL, in
  `docs/performance-openssl.md`, is the row `tools/bench_scoreboard.py` renders from the CSVs, and
  each machine's bullet there is, whole, the line it writes from that machine's two CSVs. The
  sentence of `docs/performance.md` on the wide X25519 field states the M1 Pro's CSV. A run that
  moves a CSV changes its chart, its row, its bullet or that sentence in the same commit.
- **Mechanism.** `make lint-bench-numbers` runs `tools/bench-numbers.py`. It calls
  `tools/inplace_chart.py`'s `check_charts`, which draws each CSV's chart and compares the bytes
  with the committed SVG. The drawing reads no clock, so one CSV always draws the same bytes. The
  check fails on an SVG with no CSV, and on a chart that `docs/performance.md` does not show. It
  calls `tools/bench_scoreboard.py`'s `check_scoreboard` with the text of both pages. It compares
  each row of the table with its rendered row, and joins each machine's bullet with its
  continuation lines and requires one bullet for each machine, equal to the line its CSVs give.
  Until 2026-11-27 it found each line as a substring of the page, and lines of older runs sat
  inside five bullets. Its `check_field` reads the X25519 sentence from `docs/performance.md`.
- **Check.** `inv76-inplace-chart-inverts-the-speed` draws the in-place time over the copying
  time, `inv76-inplace-csv-moves-without-its-chart` moves one row of the CSV, and
  `inv76-performance-drops-the-inplace-chart` names another image in `docs/performance.md`.
  `inv76-machine-bullet-keeps-an-older-line` leaves a line of an older run in a bullet, and
  `inv76-machine-line-names-one-aead-value` states one value for AEAD rows that ran under two.
  `inv76-openssl-table-keeps-an-older-cell` keeps an older time in a cell of the table, and
  `inv76-wide-field-sentence-keeps-an-older-time` an older time in the X25519 sentence.
  `test/lint-bench-numbers.sh` catches each.
- **Violation.** A PR commits a CSV from a new run and not the chart or the bullet it gives,
  edits either by hand, or drops a chart from `docs/performance.md`.

### INV-53 — a sharded CI job checks each member of its set in one part

- **Claim.** A CI job that runs as N parts checks each member of its
  set in exactly one part. The set is a selection of
  `test/violations.py`, or the harnesses that `proof/coverage.py
  --reach` measures. When a part of the nightly's `proof-reach` does not
  report, the merged reach table gives each of its harnesses a row that
  says so, and the merge fails.
- **Mechanism.** `make lint-matrix` runs `tools/shard-matrix.py` over
  each workflow. For each job with a `shard` matrix, it requires the
  list 1 to N and a step that passes `"$SHARD/N"`. The make target of
  that step must pass the variable on as the tool's `--shard`, in its
  own recipe or in the recipe of a phony prerequisite. The lint calls
  each tool's shard function over the sets of today, and over lists of
  every length from N to 3N. So a function that drops the last names of
  a set fails even when N divides the size of each set of today. The
  lint also writes a part of the reach table for each shard, and calls
  the merge of `proof/coverage.py` with each part absent in turn. Each
  merge without a part must return 1 and give each harness of that part
  its row. Last, a job that needs a sharded job must call `always()` in
  its own `if:`, so it runs when a part fails or runs out of time.
- **Check.** Five mutants in `test/violations/` each remove one part of
  the mechanism, and `test/lint-matrix.sh` catches each one:
  - `inv53-violation-shard-drops-remainder` makes `shard_of` in
    `test/violations.py` drop the last names of a set.
  - `inv53-reach-merge-skips-missing-part` makes the merge skip a part
    that did not report.
  - `inv53-reach-merge-job-skips-on-failure` removes `if: always()` from
    the `merge-reach-table` job.
  - `inv53-invariants-recipe-drops-shard` and
    `inv53-reach-recipe-drops-shard` remove the `--shard` argument from
    the recipes of `test-invariants-not-proof-backed` and `proof-reach`.
- **Violation.** A PR splits a job with a matrix key other than
  `shard`, or passes the part to a tool in a form other than
  `"$SHARD/N"`. The lint reads neither form, so review holds it. A
  third sharded tool needs an entry in the lint's `TOOLS`, or the lint
  refuses the job.
- See [issue 178](https://github.com/c4milo/chapulin/issues/178).

### INV-54 — the reach table names why a cover run gave no number

- **Claim.** When a cover run of `proof/coverage.py --reach` gives no
  number, its row in the reach table and its log line name the cause.
  The causes are memory, cbmc's object limit, a signal and the budget
  of the run. The row says "not measured" only for a run that shows
  none of them. A harness with a floor fails the check on each cause.
- **Mechanism.** `reach_failure` reads the stderr and the exit status
  of cbmc. A line that holds a text of `REACH_MEMORY_TEXTS` gives
  memory, and a line that holds `REACH_OBJECT_LIMIT_TEXT` gives the
  object limit. Either one voids a summary line that cbmc writes after
  it. `failure_cell` writes the row. For the object limit, the row
  names the `--object-bits` of the run and the place that sets a
  larger value. Under the address-space cap, cbmc can cut a memory line
  short. In run 39056264441 it wrote "Solver ran out " and then "Out of
  memory" whole, so each text is enough alone.
- **Check.** `make lint-matrix` runs `tools/shard-matrix.py`, which
  calls `reach_table` with a stand-in for cbmc. The stand-in returns
  the stderr lines that cbmc 6.11.0 wrote on the nightly runner, and a
  case for each other cause. The lint requires each row, a log line
  that starts with it, and a failed floor for each case with a floor.
  A proof-reach job reads the exit status of `main`, not the table. So
  the lint also runs `main` with `--reach --only epoch` over the same
  stand-in. It requires exit 1 for a floored harness that gives no
  number or reaches one location fewer than its floor. It requires
  exit 0 for a count at or over the floor and for a harness with no
  floor. A floor is a count of reached locations, not a share of the
  goto model (https://github.com/c4milo/chapulin/issues/197). So the
  case at the floor reaches 50 of 200 locations, a share of 25%.
  Six mutants in `test/violations/` each remove one part of the
  mechanism, and `test/lint-matrix.sh` catches each one:
  - `inv54-reach-cut-memory-line-not-measured` removes "Out of memory"
    from the memory texts.
  - `inv54-reach-object-limit-not-measured` stops the read of the
    object limit.
  - `inv54-reach-floored-failure-passes` lets a harness with a floor
    and no number pass.
  - `inv54-reach-floor-exit-passes` removes the failed floors from the
    exit status of `main`.
  - `inv54-reach-floor-at-count-fails` fails a harness that reaches
    exactly its floor.
  - `inv54-reach-floor-reads-share` compares the share with the floor
    again, as the check did before the issue.
- **Violation.** A PR bumps cbmc, and the new cbmc writes another
  message. The stand-in holds the lines of cbmc 6.11.0, so the lint
  stays green while the nightly says "not measured" again. Review holds
  a bump: copy the stderr of a cover run that fails into `LABEL_CASES`.

### INV-49 — an AVX2 kernel whose loop uses 256-bit stack slots aligns its frame

- **Claim.** In `chacha20_avx2.c`, `keccak_avx2.c` and `sha512_avx2.c`,
  a function that stores a 256-bit value to a stack slot, or loads one
  from it, inside a loop aligns its frame to 32 bytes under clang as it
  does under gcc, and each such slot lies at a multiple of 32 bytes. So
  no such slot lies across a cache line or a page boundary, and the loop
  takes the same time wherever the caller's stack is. This entry is about
  speed and no secret: the bytes a kernel writes are the same either way.
- **Mechanism.** `chacha20_avx2.c`'s `pass` holds 16 state words and
  `keccak_avx2.c`'s `keccak_avx2_permute` 25 lanes, and AVX2 has 16
  registers, so each compiler keeps some of them in 32-byte stack slots
  it picks. gcc aligns such a frame on its own. clang gives a slot it
  picks the alignment of the frame, and aligns a frame to 32 bytes only
  for an object declared with that alignment, so both functions carry
  `__attribute__((force_align_arg_pointer))`, under which clang aligns
  the frame and each slot. Without it the slots sit wherever the caller's
  stack pointer leaves them, in steps of 16 bytes, and Linux places each
  process's stack at a random address (decision 124).
  `sha512_avx2.c`'s `sha512_avx2_compress_blocks` keeps its sixteen
  schedule words in four registers and spills none, but it stores four
  sums at a time to `sums`, an array in its frame, and a round reads
  each sum back. The array is declared with an alignment of 32 bytes
  and stored to with the aligned store, so both compilers align the
  frame for it. The attribute changes no instruction of that function
  under gcc 13.3, clang 18 or clang 23, so it does not carry it: clang
  splits the array into the four 256-bit values its stores write, each
  with a register's alignment, with the declaration or without, and gcc
  aligns the frame either way and, without the declaration, places the
  array 16 bytes past a multiple of 32 (decision 128).
- **Check.** `make lint-frame-align` runs `tools/frame-align.py`, which
  compiles the three files for x86-64 with the pinned clang at `-O2`,
  hosted as the object is, and requires `andq $-32, %rsp` of every
  function that names a 256-bit register and a stack slot inside a loop.
  It also requires `pass`, `keccak_avx2_permute` and
  `sha512_avx2_compress_blocks` to be such functions, so a compile that
  read nothing fails. The compile must be hosted:
  `-ffreestanding` implies `-fno-builtin`, under which clang keeps the 25
  lanes in an array and aligns the frame for it, attribute or none, and
  the lint passed a mutant that way before it compiled hosted.
  `inv49-chacha20-avx2-pass-frame-unaligned` and
  `inv49-keccak-avx2-permute-frame-unaligned` each remove one attribute,
  and `test/lint-frame-align.sh` catches both. No test times the loops:
  CI compiles with gcc, whose frames are aligned with or without the
  attribute, and a timing on a shared runner is a measurement to read
  and no check. The lint requires the aligned frame of
  `sha512_avx2_compress_blocks` too, and no edit of that file alone
  makes clang leave it unaligned, so no mutant fails the lint there.
  What a gcc build shows is checked where gcc builds:
  `bin/sha2_equiv_test` calls the kernel with the stack pointer at a
  multiple of 32 bytes and 16 bytes past one, finds the sixteen sums in
  the stack the call leaves, and requires each four at a multiple of 32
  bytes. `inv49-sha512-avx2-sums-alignment-dropped` removes the
  declared alignment, and that check fails in the qemu lane, which
  builds with gcc for x86-64.
  `aead_avx512.c`'s three passes keep 512-bit values in stack slots under
  clang, the row pass inside its loop, and carry the attribute; clang
  aligns their frames to 64 bytes (decision 226). The lint reads the file
  and requires the aligned frame of `pass_hashing_rows`. Clang 23 aligns
  that frame for its declared arrays of vectors with the attribute or
  without it, so no mutant of the attribute fails the lint there.
- **Violation.** A PR removes an attribute as redundant because gcc's
  code does not change, or moves a loop that holds more than 16 vectors
  into a new function without it, or drops the alignment `sums` is
  declared with because clang's code does not change. The lint reads the
  three files alone: a new AVX2 kernel with such a loop is held by
  review, and by reading its prologue under clang for `and rsp`
  (docs/performance-pitfalls.md).
- See [decisions: Engineering](decisions.md#engineering), entries 124
  and 128.

### INV-51 — the AVX2 SHA-512 kernel's schedule lies among its rounds in the code each compiler writes

- **Claim.** In `sha512_avx2_compress_blocks` as clang and as gcc
  compile it for an x86-64 host object, a quarter of a schedule step
  follows each round of the loop: at most 40 instructions on general
  registers lie between two vector instructions there, where a round is
  29 to 31. This entry is about speed and no secret: the kernel writes
  the same digest whatever order its instructions have.
- **Mechanism.** `eight_rounds_advancing` writes a step in four
  quarters, one after each of the four rounds that read the sums the
  step replaces. clang 18 and 23 write the instructions in that order.
  gcc 13.3's second scheduling pass, which runs after gcc has picked
  registers, does not: it moves each step's vector instructions in among
  those of one or two rounds and leaves up to 99 instructions on general
  registers with none. So the Makefile compiles the file with
  `-fno-schedule-insns2`, which turns that pass off, wherever gcc
  compiles it for x86-64 (`SHA512_AVX2_GCC_CFLAGS`), and gives the flag
  to no other file. A command that names several sources gives a flag to
  all of them, so `sha512_avx2.c` compiles apart on every compiler, by
  one of two rules: the packaged object's, which adds `unit_cflags` of
  the source it compiles, and the rule of `SHA512_AVX2_UNIT`, the object
  every test binary of a host object links in the source's place.
  `lint-stack-run` and `bench/stack.py` compile each source alone and
  add the flag to this one. `bench/record.sh`, `bench/primitives.sh` and
  `test/aes-runtime-qemu.sh`, which link the kernel in programs of their
  own, ask make for that object under their compiler (`make
  sha512-avx2-unit`). `test/hash-builds.sh` compiles the file under the
  host's compiler only without `-DCH_CPU_RUNTIME`, where it holds no
  function. `build.zig` compiles the object with clang, which keeps the
  order and refuses the flag (decision 128).
- **Check.** `make lint-schedule-order` runs `tools/schedule-order.py`,
  which reads the function's assembly, finds the innermost loop that
  holds a vector shift, and requires at least 100 vector instructions in
  it and at most 40 instructions on general registers between two of
  them. The run after the loop's last vector instruction and the run
  before its first are one run, from one pass to the next, and it counts
  too. It reads the file three ways. On every machine it compiles it
  for x86-64 with the pinned clang at `-O2`, as `make lint-frame-align`
  does. On every machine it asks make for the two commands that compile
  the file, as a gcc build for x86-64 runs them and as any other build
  does, and requires the flag in both of the first and in neither of
  the second, and never in the command that compiles `sha512.c`. Where
  `$(CC)` is gcc for x86-64, as CI's is, it runs those two commands with
  `-S` in place of `-c` and reads what gcc wrote
  (`make lint-schedule-order-gcc`). The qemu lane's `sha512-avx2` part
  runs that target under its gcc for x86-64, so every machine with
  docker reads gcc's order too.
  `inv51-sha512-avx2-step-after-four-rounds` writes one step whole after
  its four rounds, and the clang reading fails.
  `inv51-sha512-avx2-schedule-at-loop-end` adds a round's T1 and Maj
  first and Sigma0 last. clang 23 then writes all 145 vector instructions
  after the loop's last round, so only the run from one pass to the next
  is long, and the clang reading fails (decision 230).
  `inv51-sha512-avx2-gcc-flag-dropped` empties the flag and
  `inv51-sha512-avx2-flag-to-every-source` gives it to every source, and
  the reading of the commands fails for each.
  `inv51-sha512-avx2-gcc-rules-take-no-flag` leaves the flag out of both
  rules, and the lane's reading of gcc's assembly fails. No test times
  the kernel: a timing on a shared runner is a measurement to read and
  no check, and decision 128 holds the measurements.
- **Violation.** A PR drops the flag because every test passes without
  it, or moves it to `CFLAGS` to shorten the Makefile; writes the step
  whole again because three calls in a row read better; adds a binary
  that names `sha512_avx2.c` among the sources of one compile command,
  where gcc then compiles the kernel with the pass on; or updates gcc or
  clang to a release that orders the instructions otherwise. The lint
  reads the two rules' commands and no other: a new command that
  compiles the file is held by review, and by `hash_hw_of`, which hands
  every list of the Makefile the object and never the source.
- See [decisions: Engineering](decisions.md#engineering), entry 128.

### INV-52 — a host object's 512-bit AES-GCM kernel gives gcm.c's bytes and touches no byte outside its buffers

- **Claim.** On x86-64, for a schedule whose description of the CPU
  holds `CH_CPU_AVX512`, `CH_CPU_VAES` and `CH_CPU_CONSTANT_TIME_AES`,
  `gcm_avx512.c`'s seal writes the ciphertext and the tag, and its open
  the plaintext and the tag the ciphertext should carry, that `gcm.c`
  writes on `gcm_hw.c`'s 128-bit loops, at both key sizes, for every
  length, in place, out of place and with the plaintext below the
  ciphertext. It reads no byte outside its key, nonce, associated data and
  input, writes none outside its output and tag, and computes no address
  outside those buffers.
- **Mechanism.** `gcm_avx512_kernel.c` runs whole steps of 32 blocks
  through whole-register loads and stores, at addresses below the last
  whole step's end. The bytes past it load and store through byte masks,
  in `load_rest_register` and `store_rest_register`, which compute a
  register's address only where the register holds a byte of the run,
  and `register_mask` sets the bits of the bytes the register holds and
  no others. The associated data loads the same way, a block at a time.
  The open loads every register past the last whole step before it
  writes any plaintext there, and hashes each whole step's ciphertext
  between the rounds of the step that decrypts it, before it writes the
  step's plaintext (decision 130).
- **Check.** CBMC cannot read the kernel's intrinsics, and no harness
  compiles it. On a CPU with what `CH_CPU_AVX512` names
  `bin/gcm_avx512_equiv_test` holds every seal and open, at both key
  sizes, to `gcm.c` on the 128-bit loops: every length to 1,100 bytes,
  each side of the first steps' ends and of 16,384 and 16,385 bytes, 300
  random lengths to 17,000 and one of 69,000, each in place, out of place,
  below its ciphertext and in `record.c`'s layout over the record header,
  and requires the 64 bytes past each output to keep their value and
  wrong tags and flipped bits refused. It then puts each text, output and
  associated data so that it ends on the last byte of a page whose next
  page has no access, for every length to 600 bytes and for 16,385 and
  16,884, so a byte read or written past any of them faults.
  `bin/quic_test_hw` runs SP 800-38D's and RFC 9001's and RFC 9369's
  vectors on the kernel, and the host Wycheproof binary its AES-GCM
  suites under `ch_cfg.cpu` 0x31f. A machine without the instructions
  runs none of these: CI's x86-64 kernels job runs them where its runner
  has AVX-512, and the nightly's `rsa-ifma-sde` job runs them under Intel
  SDE. No check covers an address the kernel computes and then masks off
  entirely, which no access shows: review holds that, and the two
  helpers are where it reads.
- **Violation.** A PR loads a whole register where the run ends inside
  it, and masks the bytes off after the load; forms the address of a
  register the run does not reach; or writes a step's plaintext before
  the step's ciphertext is hashed. `inv52-gcm-avx512-rest-reads-whole-register`
  makes `register_mask` answer every byte of a register that holds any
  byte of the run, and `bin/gcm_avx512_equiv_test` catches it through
  `test/avx512-run.sh`, which runs the binary on this CPU where it has
  the instructions and under Intel SDE where `SDE64` names it; the
  nightly's `test-invariants` job installs SDE for it. Without either it
  reports unguarded.
- See [decisions: Engineering](decisions.md#engineering), entry 130.

## Fail-closed

### INV-13 — no resumable errors

- **Claim.** Every error kills the session: alert, wipe, dead. There
  is no error a caller can retry past. The failure records the alert it
  chose, which `ch_alert_sent` reports (alert.h), and the call that
  failed sends that alert as one record: sealed under this side's write
  key once there is one, in the clear before it, and with no key left
  after the wipe (docs/decisions.md 76). A send the caller's transport
  refused is this side's failure, and every driver records
  internal_error for it, the NewSessionTicket a server pushes after the
  client Finished included. The peer's fatal alert
  kills the session with no alert of this side's, sent or recorded, and
  `ch_alert_received` reports the peer's (INV-22). Three kinds of result are not
  errors in that sense, and each public header says which of its codes
  are which, call by call; cfg.h states the rule beside the codes:
  - A refusal on entry, `CH_EINVAL`, which sent nothing. An init call,
    `ch_connect`, `ch_tcp_init`, `ch_quic_init`, `ch_srv_accept`,
    `ch_srv_tcp_init` or `ch_srv_quic_init`, leaves its session failed
    until the next init; every other call leaves the session as it was.
    No call returns `CH_EINVAL` after it has sent a byte: a server
    checks at init every identity fact its flight would otherwise meet
    (INV-14), and its flight answers its own refusals with `CH_EAUTH`
    (docs/decisions.md 74). A CA build's presented ticket whose
    `epoch` is below the stored epoch is a refusal on entry too
    (docs/ca.md): `ch_connect`, `ch_tcp_init` and `ch_quic_init` each
    return `CH_EINVAL` for it and leave `CH_EPOCH_REVOKED` in the
    session, where `ch_epoch_status` reads it. A first ClientHello too long for `ch_tls.tx`
    would be one too, because each client entry builds that hello before
    it sends or stages a byte, but no accepted configuration makes one:
    the configuration check holds a PSK identity to `CH_TICKET_ID_MAX`
    bytes (INV-14, docs/decisions.md 84). The two
    non-blocking entries zero their session on a refusal but for
    `ch_tls.epoch`, `epoch_seen` and `epoch_status`
    (`tcp_nonblocking_refuse_init`, `quic_refuse_init`).
  - A call on a session that cannot take it, which changes nothing:
    `CH_EPROTO` for bytes delivered to a session that failed or closed,
    and from `ch_read`, `ch_read_in_place` and `ch_write` before the
    handshake completes, which in a `TRANSPORT=tcp-nonblocking` build
    leaves the handshake running, and from `ch_fail` on a session that
    is not connected; `CH_EINVAL` where the call's header says so.
  - The non-blocking transports' results that leave the session live:
    `CH_ECAP` from a call whose own output buffer was short, a packet
    dropped (`CH_QUIC_DISCARD`, RFC 9001 §5.5), no whole record yet
    (`CH_TCP_AGAIN`), and the peer's direction closed (`CH_ECLOSED` from
    `ch_read_in_place`).

  A failed QUIC session stays dead: it keeps only the write keys INV-17
  names, for one CONNECTION_CLOSE per level, and no call revives it.
- `CH_TCP_AGAIN` has exact terms. `ch_read_in_place` returns it only
  when the caller's input holds less than one whole record, and the call
  then opened nothing and changed nothing. Every record an earlier call
  took has been handled: a NewSessionTicket went to `on_ticket`, a
  KeyUpdate changed the keys, and the first part of a message split
  across records waits in the session's `tx`, with `ch_tls.held_fill`
  counting its bytes (INV-77).
- **Mechanism.** Fail-closed policy with one funnel per driver family:
  `tlsi_fail` for the record layer and the blocking drivers,
  `tcp_nonblocking_fail` for the tcp-nonblocking handshake drivers and
  `quic_fail` for the QUIC ones. Each funnel writes `ch_tls.alert_sent`,
  the one field `ch_alert_sent` reads, and `quic_fail` writes the same
  description to `ch_quic.alert`. `tlsi_fail` sends the alert through
  `cfg.send`. `tcp_nonblocking_fail` writes it as one record before its
  wipe, sealed under `ch_tls.wr` when `ch_tls.keys` is set and in the
  clear otherwise, and the driver that called it emits the record the
  way it emits its others: the client stages it in `ch_tls.tx` for
  `ch_tcp_out`, and the server pushes it through
  `cfg.srv.on_record_out`. `tlsi_fail` and `tcp_nonblocking_fail` write
  and send nothing once `ch_tls.alert_received` is set. `ch_fail` runs
  `tlsi_fail` for an alert the caller names and returns what its send
  returned (docs/decisions.md 164). Each send writes
  internal_error where the transport refused it: `srv_out.c` for every
  server record and CRYPTO push, `send_staged` in `handshake.c` for the
  blocking client, `key_update_before_record` for the KeyUpdate
  `ch_write` sends, and `ch_write` itself. The two non-blocking servers return a failed
  ticket before they wipe `hs`, so `tcp_nonblocking_fail` and
  `quic_fail` read its alert. Each entry
  checks its configuration or its arguments before it sends a byte, and
  returns early, changing nothing, when the session cannot take the
  call. `io_read_record` is the only source of `CH_TCP_AGAIN`, and
  `dispatch_one_record` in `tls.c` and `hspost_read` in
  `handshake_post.c` are the only places that return it without calling
  `tlsi_fail`.
- **Check.** Convention; handshake_sequence's 466k-sequence run asserts no
  sequence revives a failed session. `bin/tcp_nonblocking_loop_test`
  (`test/tcp_nonblocking_read_tests.h`) reads a ticket-only record and
  then nothing, a record of which it holds three bytes, a ticket split
  across two records and a header no peer may send, each with
  `ch_read_in_place`. Three violations each break one term:
  `inv13-tcp-nonblocking-read-dies-between-records`,
  `inv13-tcp-nonblocking-read-drops-a-split-message` and
  `inv13-tcp-nonblocking-read-waits-on-oversize-header`. `inv13-ch-write-soft-io-error`
  returns a failed send from `ch_write` without the funnel, and
  `bin/unit` fails. The server's flight returns no `CH_EINVAL`:
  `bin/srv_auth_test` and `bin/srv_flight_test` require `CH_EAUTH` from
  each refusal inside it, and `inv13-srv-signer-refusal-einval`, which
  returns `CH_EINVAL` from a signer's refusal again, requires
  `bin/srv_auth_test` to fail. `bin/handshake_sequence_test`
  (`test/handshake_sequence_fail_tests.h`) and
  `bin/tcp_nonblocking_loop_test` (`test/tcp_nonblocking_alert_tests.h`)
  hold `ch_fail` to its terms: a closure alert gets `CH_EINVAL` and no
  send, record_overflow goes out once and the peer reads it, and a second
  call gets `CH_EPROTO` and no send. `inv13-ch-fail-takes-close-notify`
  and `inv13-ch-fail-sends-twice` each break one term, and one of the
  two binaries catches each. The entry refusals are INV-14's, each
  with its tests. The retired ticket has a boundary pair at each client
  entry: a ticket at the stored epoch is taken, and one a step below it
  gets `CH_EINVAL` with no byte sent or staged, no alert recorded and
  `CH_EPOCH_REVOKED` in `epoch_status`.
  `bin/unit_ca` (`test/session_cfg_tests.h`) holds `ch_connect` to it,
  and `bin/ticket_epoch_tcp_nonblocking` and `bin/ticket_epoch_quic`
  (`test/ticket_epoch_test.c`) hold `ch_tcp_init` and `ch_quic_init`.
  `inv13-ticket-epoch-refusal-eauth` returns `CH_EAUTH` from
  `ch_connect` for that ticket again, and `bin/unit_ca` fails.
  `inv13-tcp-nonblocking-refusal-zeroes-epoch` and
  `inv13-quic-refusal-zeroes-epoch` zero the epoch fields in a refusal
  again, and the two ticket epoch binaries fail. No test reaches the
  drivers' branches for a hello too long for `ch_tls.tx`, first or
  retried, because no accepted configuration does; INV-14's identity
  bound, with its own boundary rows and violations, is what keeps them
  unreachable. Each
  funnel's recorded alert is tested:
  `bin/unit` (`test/session_alert_tests.h`) reads `ch_alert_sent` after
  `tlsi_fail` sent decode_error, unexpected_message and internal_error,
  `bin/tcp_blocking_loop_test` after each blocking driver's
  unexpected_message, `bin/tcp_nonblocking_loop_test` after each
  handshake failure below, and `bin/quic_driver_test` and
  `bin/quic_loop_test` after each QUIC role's failure, where it equals
  `ch_quic_alert`. `inv13-fail-records-no-alert`,
  `inv13-tcp-nonblocking-fail-records-no-alert` and
  `inv13-quic-fail-records-no-alert` each drop one funnel's write, and
  `bin/unit`, `bin/tcp_nonblocking_loop_test` and `bin/quic_driver_test`
  catch them. A refused send is tested in each driver, and each test
  requires internal_error:
  - `bin/unit` (`test/session_hello_tests.h`,
    `test/session_alert_tests.h`) fails `ch_connect`'s hello and the
    KeyUpdate answer `ch_write` sends for a peer's request;
  - `bin/srv_flight_test` fails the blocking server's ServerHello and
    ticket;
  - `bin/srv_tcp_nonblocking_test` fails the tcp-nonblocking
    ServerHello, and `bin/tcp_nonblocking_loop_test` its
    EncryptedExtensions and ticket;
  - `bin/quic_loop_test` (`test/quic_loop_close.h`) fails the QUIC
    server's ticket, which must report 0x0150.

  `inv13-client-refused-send-keeps-default-alert`,
  `inv13-key-update-answer-refused-keeps-default-alert`,
  `inv13-srv-refused-record-keeps-default-alert` and
  `inv13-srv-quic-refused-push-keeps-default-alert` each drop one send's
  internal_error, and `inv13-tcp-nonblocking-ticket-failure-wipes-its-alert`
  and `inv13-srv-quic-ticket-failure-wipes-its-alert` wipe the ticket's
  alert before `tcp_nonblocking_fail` or `quic_fail` reads it; each is
  caught. The tcp-nonblocking
  alert record is tested between the two drivers:
  `bin/tcp_nonblocking_loop_test` and `bin/tcp_nonblocking_loop_pq`
  (`test/tcp_nonblocking_failure_alert_tests.h`) fail each side at the
  last check before its write key and the first after it, and at a
  wrong pin, a client Finished and a refused ticket push after it. Each
  failure emits one record: `REC_HDR + 2` bytes in the clear before the
  key, and `CH_ALERT_RECORD_LEN` bytes after it that open to 2 bytes of
  plaintext under a copy of the peer's read key. `ch_tcp_out` hands the client's
  record over once and then answers `CH_EINVAL`, and the other side reads
  each record through `ch_alert_received`. `test/zig-consumer/loop_record.zig`
  runs failures on both sides of each key through the Zig API and
  collects the server's record through `output_len()`. Four violations
  each break one term, and `bin/tcp_nonblocking_loop_test` catches each:
  `inv13-tcp-nonblocking-alert-clear-after-key`,
  `inv13-tcp-nonblocking-seals-after-wipe`,
  `inv13-tcp-nonblocking-client-stages-no-alert` and
  `inv13-tcp-nonblocking-server-pushes-no-alert`.
- **Violation.** A PR returns a "soft" error that leaves keys live so
  the caller can retry a read, or adds a failure path that records no
  alert, or one that sends an alert after the peer's fatal alert, or
  leaves a tcp-nonblocking alert for the caller to send, who holds no
  key to protect it with, or answers a retired ticket on one client
  entry with a code or an epoch report the other two do not leave, or
  records a peer's fault for a send its own transport refused.
- See [decisions: Engineering](decisions.md#engineering).

### INV-14 — the refusal set

- **Claim.** The client refuses: a Certificate after a ServerHello
  that selected the PSK, a CertificateRequest under the PSK, a second
  one, or one after the server's Certificate, psk_ke without DHE, a
  cookieless HRR, a second HRR, dual auth configs, and an even RSA pin.
  An HRR whose cookie is empty is a decode error, since RFC 9846 §4.2.2
  bounds the cookie as `cookie<1..2^16-1>`.
  `hsp_parse_certificate_request` refuses a request whose framing does
  not fill its body, or whose signature_algorithms is not one list of
  two-byte entries filling it, with decode_error; a non-empty
  certificate_request_context, an extension this tree implements for
  another message and a second signature_algorithms, with
  illegal_parameter; and a request with no signature_algorithms, with
  missing_extension (RFC 9846 §4.3 and §4.4.2).
  A raw or ca client also refuses, with handshake_failure, a ServerHello
  that does not select the PSK its hello offered. A TRUST=webpki client
  continues that ServerHello as a full handshake, and checks the chain,
  the clock, the hostname, the anchors and any SPKI pins exactly as for
  a hello with no ticket (docs/decisions.md 55); it refuses a
  pre_shared_key naming an identity other than 0 with
  illegal_parameter. A TRUST=webpki build
  also refuses a config that sets a pin or an epoch callback, or a
  length field of one of them, a PSK that is not a ticket bound to the
  config's hostname, anchors and SPKI pins (`webpki_resumption_ok`,
  webpki_ticket.h), a config that sets anchors and no clock
  (`now_seconds`) or a clock that answers 0, and a
  server_name acknowledgement that carries data. Its EncryptedExtensions
  parser also refuses a server_name acknowledgement when the ClientHello
  sent no server_name, which a configuration without a hostname does,
  and a server_certificate_type (RFC 7250) when the ClientHello offered
  no certificate type, both with unsupported_extension; a
  server_certificate_type whose body is not one byte, with decode_error;
  and one naming a type the ClientHello did not offer, with
  illegal_parameter. The type an accepted one names is what
  `ch_tls.server_cert_type` reports, and X.509 when the server sent
  none. The web PKI fields exist only in that build, so a raw or ca
  build that sets one fails to compile rather than returning
  CH_EINVAL. `check_certificate_verify` (handshake_auth.c) refuses a
  CertificateVerify whose signature scheme is not the one the leaf key's
  family can produce, and it checks the signature that passes under that
  family's own verifier over the digest the scheme names, so a signature
  over any other digest is refused too. `webpki_verify_chain` fails
  closed with unknown_ca when the entries run out or CH_WEBPKI_CHAIN_MAX
  is reached before an anchor verifies a signature, with
  certificate_expired when `now_seconds` lies outside an issuer's
  validity and not only the leaf's, and with unsupported_extension when
  any CertificateEntry, a trailing one included, carries a non-empty
  extensions vector. A QUIC server's Retry token check
  (`ch_srv_quic_token_check`, `quic_token.c`) refuses a token that is
  empty or whose first byte is not the Retry type with `CH_EPROTO`, and
  a Retry token whose length does not match its length bytes, whose
  connection ID is longer than `CH_QUIC_DCID_MAX`, whose tag does not
  verify for the key, the QUIC version and the client's address, which
  is what a token minted under the other version gives, or whose issue
  instant is after now or more than the lifetime before it with
  `CH_EAUTH`. Neither refusal writes the connection IDs the caller would
  read, and both token calls refuse a version the build derives no keys
  for with `CH_EINVAL`. A server
  (`srv_select_auth`, `srv_resume.c`) considers a PSK only under
  `psk_dhe_ke`, and only with a ticket key and a clock; it passes over,
  without failing the handshake, a ticket of any length but
  `SRV_TICKET_LEN`, one that does not open under the ticket key, one
  issued after its clock or more than `SRV_TICKET_LIFETIME` seconds
  before it, one whose suite it does not hold, one whose ALPN
  protocol is not the one this connection selected, and one whose QUIC
  version is not the one this connection negotiated, 0 over TCP, which
  RFC 9369 §5 asks of a server (`rfc9369.txt:276-281`); and it refuses the
  binder of the ticket it selected with decrypt_error when that binder
  is absent, is not 32 bytes, or does not compare equal under
  `ct_memeq`. A hello left with no ticket and no scheme a provisioned
  identity signs is missing_extension when it carried no
  signature_algorithms and handshake_failure when it did. A server's
  ClientHello parser refuses a key share of any length but its group's,
  32 bytes for x25519 and 1,216 for X25519MLKEM768, with
  illegal_parameter, and `srv_kex_share` refuses an encapsulation key
  that fails FIPS 203 §7.2's modulus check with illegal_parameter, as
  RFC 10024 asks. `bin/srv_test` holds both lengths at the boundary
  pair, and `bin/srv_flight_test` holds the modulus at 3,328 taken and
  3,329 refused; `srv-parser-share-length-floor` and
  `srv-kex-ek-check-dropped` require each to fail. The same parser
  refuses a ClientHello of more than `SRV_CLIENT_HELLO_EXT_MAX` (128)
  extensions with illegal_parameter, on a first hello and a retried one
  and on every server path, before the duplicate check runs
  (docs/decisions.md 59). Every client entry, `ch_connect`,
  `ch_tcp_init` and `ch_quic_init`, refuses with `CH_EINVAL` and
  sends nothing a configuration whose presented `ticket` has a lifetime
  of 0 or a PSK of no hash length the build holds, or, in a raw or ca
  build, a `trust_hash` that neither pin slot nor the external PSK of the
  configuration hashes to (`hspost_present_ticket`,
  `hspost_trust_holds`, docs/decisions.md 142), or whose `ticket_age_ms` is above the
  ticket's `lifetime_s` seconds or above `CH_TICKET_LIFETIME_MAX`
  seconds, seven days (`hspost_ticket_age_ok`, handshake_post.h). Each also
  refuses, the same way, a PSK whose identity is not 1 to
  `CH_TICKET_ID_MAX` bytes: `psk_id_len_ok` in `tls.c` and
  `quic_config.c` in the raw and ca modes, and `ticket_shape_ok` under
  `TRUST=webpki`. RFC 9846 §4.3.11 gives an identity at least one byte
  (rfc9846.txt:2468-2471), and `hello_build` proves that `CH_HELLO_MAX`
  holds every hello whose identity is in that range, so the bound keeps
  every ClientHello a client builds inside `ch_tls.tx` (docs/decisions.md
  84). `ch_quic_init`
  also refuses, with `CH_EINVAL` and nothing sent, a configuration whose
  presented ticket's `quic_version` is not its
  `quic_original_version`, 0 included, because RFC 9369 §5 forbids a
  client to start a connection in one QUIC version with a ticket from
  another (`rfc9369.txt:268-271`); `handle_ticket` writes the connection's
  negotiated version into each `ch_ticket` it hands over. The
  post-handshake parser hands `on_ticket` no NewSessionTicket whose
  `ticket_lifetime` is 0, which RFC 9846 §4.7.1 says to discard at once,
  and the resuming hello adds the ticket's `age_add` to its age modulo
  2^32, as `ch_ticket_obfuscated_age` does (docs/decisions.md 72 and 134). In either role the same parser
  refuses a KeyUpdate whose request_update is neither 0 nor 1 with
  illegal_parameter, before it rekeys (§4.7.3, rfc9846.txt:3362-3365):
  `bin/unit` reads 0 and 1 as requests and requires illegal_parameter for
  2 and 255, and `inv14-key-update-illegal-value-unexpected` requires
  `bin/unit` to fail when it answers unexpected_message. The same parser
  refuses a KeyUpdate whose body is not one byte and a NewSessionTicket
  whose fields do not fill it with decode_error, which §6 requires for a
  message that does not parse (rfc9846.txt:3785-3788): `bin/unit`
  requires it for KeyUpdate bodies of 0 and 2 bytes and for three
  malformed tickets, and `inv14-key-update-length-unexpected` and
  `inv14-ticket-framing-unexpected` require `bin/unit` to fail when
  either answers unexpected_message. The `handshake_post` harness proves
  those two are the only alerts the parser writes, each on a refusal. A
  server's `ch_read` refuses a
  NewSessionTicket with unexpected_message, because RFC 9846 §4.7.1
  gives the message to the server to send (rfc9846.txt:3194-3196) and §4
  refuses one out of order (rfc9846.txt:1054-1058); each server entry
  sets `ch_tls.server`, so a `ROLE=both` object tells its sessions apart.
  `bin/tcp_blocking_loop_test` and `bin/tcp_nonblocking_loop_test` send
  one to `ch_srv_accept`'s and `ch_srv_tcp_init`'s sessions and require
  unexpected_message and no `on_ticket` call, and
  `inv14-server-takes-client-ticket`,
  `inv14-srv-accept-leaves-session-unmarked` and
  `inv14-srv-record-init-leaves-session-unmarked` each require one of
  them to fail. Every server entry,
  `ch_srv_accept`, `ch_srv_tcp_init` and `ch_srv_quic_init`, and the
  boot check `ch_srv_check`, refuses with `CH_EINVAL` and sends nothing a
  configuration with a provisioned identity its flight could not sign
  with or send (`srv_identities_usable`, srv_auth.h): key lengths other
  than srv_cfg_types.h's or an RSA `pub_len` above `SRV_SIG_MAX`, a private
  key its signer refuses (`p256_sign_key_ok`, `rsa_pss_sign_key_ok`),
  or a chain a Certificate message cannot carry (`srv_certificate_fits`,
  srv_message.h): an empty certificate, one with no bytes pointer, or
  entries whose frames and bytes pass the buffer the handshake header's
  3-byte length leaves. The flight's own refusal of such an identity
  returns `CH_EAUTH` with internal_error, never `CH_EINVAL`
  (docs/decisions.md 74). The same four calls refuse a `cookie_key` that
  is NULL or of all zero bytes, a `ticket_key` of all zero bytes or
  with `cookie_key`'s bytes (srv.c's `keys_ok`, docs/decisions.md 139),
  and a `ticket_key_previous` of all zero bytes, with the bytes of
  `cookie_key` or of `ticket_key`, or beside no `ticket_key`
  (docs/decisions.md 220). `inv14-srv-cookie-key-zero-accepted`,
  `inv14-srv-ticket-key-zero-accepted`, `inv14-srv-ticket-key-is-cookie-key`,
  `inv14-srv-check-takes-unfilled-key`,
  `inv14-srv-ticket-key-previous-zero-accepted`,
  `inv14-srv-ticket-key-previous-is-cookie-key`,
  `inv14-srv-ticket-key-previous-is-ticket-key` and
  `inv14-srv-ticket-key-previous-without-ticket-key` each require one of
  them to fail. `ch_quic_init` and `ch_srv_quic_init` refuse
  with `CH_EINVAL`, and send nothing, an original QUIC version this build
  derives no keys for, 0 among them; INV-7 states the version rules. INV-38
  states the refusals of a `CH_TX_PT` or a `record_size_limit` out of
  range, and INV-39 the refusal of a message before a key change that
  does not end its record. In a host
  object every init call and `ch_srv_check` refuse with `CH_EINVAL`, and
  send nothing, a `ch_cfg.cpu` without `CH_CPU_PROBED`, 0 among them, and
  one with a bit outside `CH_CPU_DEFINED`, the bits the object defines
  for its architecture: `CH_CPU_AVX2`, `CH_CPU_VAES`,
  `CH_CPU_AVX512_IFMA`, `CH_CPU_AVX512`, `CH_CPU_BMI2_ADX` or
  `CH_CPU_BMI1` on arm64,
  `CH_CPU_CONSTANT_TIME_SHA512` or `CH_CPU_CONSTANT_TIME_SHA3` on x86-64,
  or a bit a later release adds, and in a `SUITE=aesgcm` host object a caller's
  suite list that names an AES-GCM suite under a `ch_cfg.cpu` without
  `CH_CPU_CONSTANT_TIME_AES` (decisions.md 81 and 89).
  `ch_p256_key_from_pem` takes a `cpu` value and refuses one by the same
  rule, `cpu.h`'s `cpu_value_ok`. A device object defines no bit, so it
  takes 0 alone (docs/decisions.md 131). `ch_srv_quic_token_mint` and
  `ch_srv_quic_token_check` take a `cpu` value under the same rule, and
  a refusal writes nothing (docs/decisions.md 330).
  Both TCP roles, on both TCP transports, refuse with unexpected_message
  a change_cipher_spec record whose body is not the single byte 0x01,
  the fifth valid one in one handshake (`HSR_CCS_MAX`), and the
  handshake record past `CH_NO_DATA_RECORDS_MAX` that adds no byte. A server also
  refuses a change_cipher_spec before the first ClientHello (RFC 9846
  §5). `hsr_ccs_tolerable` and `hsr_no_data_limit_passed` hold each rule once,
  for `hsr_fetch_record` and `tcp_nonblocking_take_record` alike.
- **Mechanism.** Fail-closed policy, each refusal an explicit branch
  with its alert.
- **Check.** handshake_strict table cases per refusal; CBMC proves the
  branches memory-safe. `inv14-retry-cookie-empty` requires
  bin/handshake_strict_test to refuse an empty cookie, beside a
  one-byte cookie that parses. The ticket age rule has boundary rows at each
  client entry: `bin/unit` for `ch_connect`,
  `bin/tcp_nonblocking_loop_test` for `ch_tcp_init`,
  `bin/webpki_resume_test` and `bin/webpki_resume_tcp_nonblocking` for
  the webpki definition over both TCP drivers, and `bin/quic_loop_test`
  and `bin/quic_loop_webpki` for `ch_quic_init`. `bin/unit` also holds
  the lifetime of 0 and of 1 second on the parser, and the obfuscated
  age's sum modulo 2^32. The quic_config_webpki CBMC harness proves the
  verdict over any age and lifetime, and the handshake_post harness that
  no ticket with a lifetime of 0 is handed over. Eight violations guard
  them: inv14-ticket-age-tcp-unchecked, inv14-ticket-age-webpki-unchecked,
  inv14-ticket-age-quic-unchecked, inv14-ticket-age-seven-days-dropped,
  inv14-ticket-age-lifetime-ignored, inv14-ticket-age-low-bits,
  inv14-ticket-lifetime-zero-handed-over and
  inv14-ticket-obfuscated-age-drops-add. The PSK identity bound has
  boundary rows at each client entry, where an identity of
  `CH_TICKET_ID_MAX` bytes is taken and one of `CH_TICKET_ID_MAX + 1` or
  0 bytes is refused: `bin/unit`, `bin/unit_ca` and `bin/unit_pq`
  (`test/session_hello_tests.h`) for `ch_connect`,
  `bin/tcp_nonblocking_loop_test` for `ch_tcp_init` and
  `bin/quic_driver_test` for `ch_quic_init`. Four violations move one
  bound each: inv14-psk-identity-over-cap-tcp,
  inv14-psk-identity-empty-tcp, inv14-psk-identity-over-cap-quic and
  inv14-psk-identity-empty-quic. The TRUST=webpki config and server_name
  refusals have boundary rows in test/webpki_session_cases.h and
  bin/handshake_strict_webpki, each guarded by an `inv14-` violation.
  The CertificateRequest refusals have rows in
  `test/handshake_strict_certificate_request.h`, which
  inv14-client-request-context-unchecked,
  inv14-client-request-signature-algorithms-optional,
  inv14-client-request-forbidden-extension-taken and
  inv14-client-request-signature-algorithms-twice fail, and the
  certrequest harness proves the parser over any body of up to 64 bytes.
  The ticket rule is bin/webpki_resume_test and
  bin/webpki_resume_tcp_nonblocking, one test over both TCP drivers: a binding checked against a known
  answer, the shape rows at each boundary, a ticket refused under
  another hostname, other anchors or another ticket's binding, and a
  resumed handshake whose own ticket resumes the next one. Nineteen
  violations named `inv14-webpki-ticket-`, `inv14-webpki-connect-` or
  `inv14-webpki-record-init-` guard it, and the list below names six of
  them. The webpki_ticket CBMC harness proves the rule memory-safe and
  its verdict limited to an unset config or a ticket of the stated
  shape. Its webpki_ticket_host variant proves the same in a host
  object.
  Every init call hashes the configuration only for a session that
  takes tickets, with `on_ticket` set (docs/decisions.md 132). The call
  writes that answer in `ch_tls.takes_tickets`. handshake_post.c gives a
  ticket to `on_ticket` only when that field is 1.
  test/webpki_ticket_rows.h counts every hash of each init call, the
  check of a presented ticket too. It runs in bin/webpki_session_test,
  bin/webpki_session_host, bin/webpki_loop_aes and bin/quic_loop_aes.
  test/webpki_loop_tickets.h requires that a caller who sets `on_ticket`
  after the init call gets no ticket. The webpki loops over both
  transports resume the ticket that a resumed session received, and the
  ticket that a declined session received. These violations require
  those tests to fail:
  inv14-webpki-ticket-hash-without-tickets,
  inv14-webpki-connect-ticket-hash-without-tickets,
  inv14-webpki-record-init-ticket-hash-without-tickets,
  inv14-quic-ticket-hash-without-tickets,
  inv14-webpki-resumption-hash-without-ticket,
  inv14-webpki-ticket-hash-skipped-when-presented,
  inv14-webpki-late-on-ticket-handed-over,
  inv14-webpki-connect-takes-tickets-unrecorded,
  inv14-webpki-record-init-takes-tickets-unrecorded and
  inv14-quic-takes-tickets-unrecorded.
  `inv14-webpki-ticket-anchor-certificate-unbound` leaves each anchor's
  certificate out of the binding, and the known answer objects
  (docs/decisions.md 263). `inv14-webpki-cfg-anchor-certificate-half`
  takes an anchor whose certificate pointer and length disagree, and
  bin/webpki_session_test objects.
  `ch_quic_init` applies the same configuration rules through
  `webpki_cfg_ok` (docs/decisions.md 64). bin/quic_loop_webpki holds
  them over QUIC at each boundary: `CH_SPKI_PIN_MAX` pins with anchors
  and alone, and `CH_HOSTNAME_MAX` bytes of hostname under pins alone,
  each accepted and one more refused. It takes 300 anchors, since no cap
  bounds the count (docs/decisions.md 131). It holds a
  pinned session's ticket resumed under its pins and refused under another
  pin set or none, and an ALPN offer of no protocol refused, which RFC
  9001 §8.1 forbids a QUIC client. inv14-quic-spki-pin-cap,
  inv14-quic-ticket-pins-unbound, inv14-quic-session-hash-unpinned and
  inv14-quic-webpki-empty-alpn require it to fail. The quic_config_webpki CBMC harness proves
  `quic_config_ok` memory-safe over any configuration, its `CH_OK`
  limited to one that keeps these rules, and `webpki_resumption_ok` run
  only after the pin, hostname and anchor rules hold;
  inv14-webpki-cfg-resumption-first requires it to fail.
  The declined-PSK rule is test/psk_decline_tests.h, which drives
  hsf_accept_server_hello directly in bin/unit, bin/unit_ca, bin/unit_pq
  and bin/webpki_resume_test and expects the mode's answer;
  inv14-raw-accepts-declined-psk requires bin/unit to fail when a raw
  client accepts a decline, and the handshake_psk harness proves that
  every raw PSK session that connects reports `psk_selected`, so a
  declined ticket never yields a session. A decline under
  another hostname and under an anchor that carries the root's Name over
  another key fails in bin/webpki_resume_test,
  bin/webpki_resume_tcp_nonblocking, bin/webpki_loop_tcp_nonblocking and
  bin/quic_loop_webpki, and
  inv14-webpki-decline-skips-hostname and
  inv14-webpki-decline-skips-anchor require the first to fail when the
  fallback skips either check.
  The CertificateVerify rules are bin/webpki_auth_test, which drives
  hsa_server_auth over one corpus chain per leaf key family with the
  signatures in test/webpki_auth_vectors.h: an accepted row per family,
  each of them again under every scheme the family cannot produce, and a
  signature over the content hashed the other way. The
  certverify_webpki CBMC harness proves the same two rules over every
  scheme value and every leaf key byte. Three violations guard them,
  and each fails both that test and that harness:
  inv14-webpki-certificate-verify-scheme,
  inv14-webpki-certificate-verify-sha384 and
  inv14-webpki-certificate-verify-p384-key. Every client trust mode builds
  the signed content in `hsa_hash_signed_content`, and bin/diff compares
  its digest with the spec's `hs_verify_content` hashed under the same
  scheme; inv14-certificate-verify-content-separator drops the zero
  byte after the context string, and bin/diff fails. The walk's own
  fail-closed answer is bin/webpki_chain_test's anchor_key_mismatch
  row, guarded by inv14-webpki-chain-unverified; its issuer validity rows,
  issuer_expired and issuer_not_yet_valid, are guarded by
  inv14-webpki-issuer-validity, and its list framing test by
  inv14-webpki-entry-extensions. The ALPN rules have boundary rows in
  the same two binaries — test/handshake_strict_alpn.h for the reply and
  test/webpki_session_cases.h for the config and the reported selection
  — and nine violations guard them: inv14-alpn-unoffered-protocol,
  inv14-alpn-empty-name, inv14-alpn-list-length,
  inv14-alpn-extension-trailing, inv14-alpn-without-offer,
  inv14-alpn-duplicate-name, inv14-alpn-name-length,
  inv14-alpn-count-cap and inv14-alpn-selection-unseeded. A QUIC
  server refuses a configuration with neither an ALPN offer nor a
  choose_alpn at init, and answers no_application_protocol to a hello
  with no ALPN extension and to one for which its choose_alpn chose no
  protocol (RFC 9001 §8.1). test/srv_quic_alpn_tests.h holds them in
  bin/srv_quic_test, and inv14-srv-quic-alpn-optional,
  inv14-srv-quic-chooser-refused and
  inv14-srv-quic-alpn-extension-optional require it to fail. The
  server_name and server_certificate_type rules have boundary rows in
  test/handshake_strict_cert_type.h, which bin/handshake_strict_webpki
  runs: the acknowledgement with and without server_name sent, each
  offered type accepted, the type an offer lacks and the values 1, 3,
  7, 8 and 255 refused with 47, bodies of 0 and 2 bytes refused with 50,
  and a selection with no offer refused with 110.
  bin/webpki_encrypted_exts_test drives hsf_read_encrypted_extensions
  over each configuration shape and reads the type the session reports.
  The eeparse_webpki CBMC harness proves, over every offer and every
  message up to 256 bytes, that an accepted message leaves the caller's
  type or names one the offer holds. Seven violations guard them:
  inv14-server-cert-type-without-offer, inv14-server-cert-type-length,
  inv14-server-cert-type-unoffered, inv14-server-name-ack-unsent,
  inv14-server-cert-type-not-reported, inv14-server-cert-type-unseeded
  and inv14-server-name-sent-constant.
  A `ROLE=server` build's ClientHello parser (`srv_parser.c` and
  `srv_parser_ext.c`) has the same shape with the sides swapped. It
  refuses only what RFC 9846 makes a server abort on — malformed
  framing, a second extension of one type, a missing required
  extension, `pre_shared_key` out of last position or without
  `psk_key_exchange_modes`, a share of the wrong length or for a group
  `supported_groups` did not list, a `legacy_compression_methods` that
  is not one zero byte, and a `supported_versions` without 0x0304 — and
  it ignores every suite, group, scheme, version, mode and extension it
  does not know (`rfc9846.txt:1299`, `rfc9846.txt:4636-4637`), so a
  hello carrying GREASE code points still negotiates. One extension is
  the exception, and it comes from another document: RFC 9001 §8.2
  requires a fatal `unsupported_extension` from an implementation that
  understands `quic_transport_parameters` when the transport is not QUIC
  (`rfc9001.txt:1945-1949`), and every build here runs over TLS records,
  because `srv_cfg.h` refuses `CH_ROLE_SERVER` together with
  `CH_TRANSPORT_QUIC_NONBLOCKING`. So the parser recognizes that one type in order
  to refuse it, rather than ignoring it. RFC 6066 §3 gives a second: a
  HostName longer than `CH_HOSTNAME_MAX` (253) bytes, the longest DNS
  name, is unrecognized_name (`rfc6066.txt:317-320`, docs/decisions.md
  306). srv-parser-server-name-length-bound and
  srv-parser-server-name-length-alert require bin/srv_test to object when
  the bound or the alert moves. One refusal comes from no RFC:
  a ClientHello of more than `SRV_CLIENT_HELLO_EXT_MAX` (128)
  extensions, unknown ones included, is illegal_parameter, checked
  before every rule on the extensions themselves, because the duplicate
  check and the frozen digest each cost the square of the count
  (docs/decisions.md 59). After a HelloRetryRequest,
  `srv_check_retry_hello` refuses with illegal_parameter a second
  ClientHello whose head or covered extensions differ from the first's,
  compared as a set through the frozen digest, and accepts one that
  carries the same extensions in another order (docs/decisions.md 59).
  It also refuses with illegal_parameter a second ClientHello whose cookie
  is not byte for byte the cookie of this connection's HelloRetryRequest
  (RFC 9846 §4.2.2, `rfc9846.txt:1787-1789`). So a cookie that the key
  minted for another connection does not pass. test/srv_flight_cookie_tests.h
  refuses such a cookie and an echo one byte short. It refuses with
  illegal_parameter a second ClientHello that adds a `pre_shared_key` the
  first one did not carry, because §4.2.2 lets the client update that
  extension and add none (`rfc9846.txt:1204-1206`). The session's
  `hrr_psk_offered` records whether the first hello carried it.
  `inv14-srv-retry-adds-psk` requires bin/srv_flight_test to fail. The
  parser refuses with illegal_parameter a `pre_shared_key` whose binders
  list holds another count than its identities list, because §4.3.11
  sends one binder for each identity (`rfc9846.txt:2502-2503`).
  `inv14-srv-binder-count-unchecked` requires bin/srv_test to fail.
  `rsa_pss_verify` refuses an even modulus, as `rsa_pkcs1_verify` does,
  because `rsa_vp1`'s Montgomery inverse exists only for an odd one. Every
  key reader refuses such a modulus first, so no test sees the check, and
  `inv14-rsa-pss-even-modulus-admitted` requires the `rsa` proof to fail.
  `inv14-srv-retry-cookie-unbound` requires bin/srv_flight_test to fail.
  `inv14-srv-retry-cookie-length-unchecked` requires the srv_flight CBMC
  harness to object to a comparison that reads past a shorter echo.
  test/srv_parser_tests.h holds one case per refusal, the boundary pair
  of every length rule, and the ignore rule. Twenty `srv-parser-`
  violations require bin/srv_test to object when one of those rules is
  relaxed, the ignore rule included: sixteen carry this invariant, three
  carry INV-25 because they are the exact-fill rules, and one carries
  INV-8 because it is the 1.3-only rule.
  The retry rule is test/srv_quic_retry_tests.h, which bin/srv_quic_test
  runs over the two ClientHellos ngtcp2's interop client sent colibri's
  server: the reordered second hello completes the handshake, the first
  hello's order is accepted, and one covered byte changed, one covered
  extension dropped, one added, one head byte changed and one extension
  sent twice are refused. test/srv_parser_reader_tests.h holds the digest
  to a vector over the covered extensions in ascending type order. The
  srv_parser_frozen CBMC harness proves, over every extension block up to
  24 bytes, that `srv_ext_duplicate` answers 1 on a whole block exactly
  when two types match, and that the walk hashes each covered extension
  of a block without a duplicate once, whole, in strictly ascending type
  order. srv-parser-frozen-wire-order and srv-parser-duplicate-accepted
  require bin/srv_quic_test to fail, srv-parser-frozen-skips-lowest-type
  requires bin/srv_test to fail, and srv-retry-frozen-memcmp carries
  INV-16 for the reason srv-cookie-memcmp does.
  The count bound has a boundary pair on every server path: 128
  extensions accepted and 129 refused in test/srv_parser_reader_tests.h
  (bin/srv_test), in bin/srv_tcp_nonblocking_test, and in
  test/srv_quic_retry_count_tests.h (bin/srv_quic_test), where ngtcp2's
  retried hello at 129 carries the first hello's covered set, so only
  the count refuses it. The srv_parser_count CBMC harness proves the
  count exact and bounded, and srv_parser_walk proves that neither walk
  whose cost is the square of the count runs over more extensions than
  the bound. srv-parser-ext-max-off-by-one,
  srv-parser-ext-max-refuses-bound and srv-parser-ext-max-after-walk
  require bin/srv_test to fail, srv-parser-ext-max-removed requires
  bin/srv_quic_test to fail, and srv-parser-ext-max-after-duplicate
  requires the srv_parser_walk proof to fail.
  The Retry token's refusals are test/quic_token_tests.h, which
  bin/srv_quic_test runs: a one-bit flip at every byte, every truncation,
  another address and another key, a valid-tagged token of the reserved
  NEW_TOKEN type, a connection ID one byte past its cap under a valid
  tag, and the window at both edges. The quic_token CBMC harness proves,
  over every token and every instant, that CH_EPROTO answers only a
  token that is not a Retry token and CH_EAUTH only one that is, that a
  CH_OK token lies inside the window and its connection IDs inside their
  arrays, and that no refusal writes the connection IDs. Seven
  violations guard the rules:
  quic-token-tag-compared-with-itself, quic-token-address-unbound,
  quic-token-lifetime-off-by-one, quic-token-future-accepted,
  quic-token-type-unchecked and quic-token-cids-written-on-failure fail
  bin/srv_quic_test, and quic-token-cid-length-unbounded fails the
  harness. An eighth, quic-token-memcmp, carries INV-16, because it
  keeps every answer and changes only the compare's timing. The version
  binding is test/quic_token_tests.h's version case: the same inputs
  under version 1 and version 2 mint the same bytes up to the tag, each
  token checks under its own version and is CH_EAUTH under the other,
  and 0, the values beside version 1 and version 2 and a reserved
  version are CH_EINVAL at both calls with nothing written.
  quic-token-version-unbound, a check that computes the tag under
  version 1 whatever it is given, fails bin/srv_quic_test, and the
  quic_token harness proves CH_EINVAL exact over every version.
  bin/quic_loop_test sends a version 1 Retry with its token, checks the
  token under version 1 and refuses it under version 2, and then
  negotiates version 2.
  The server's ticket rules are test/srv_resume_tests.h, which
  bin/srv_flight_test runs over real tickets: each passed-over shape,
  the lifetime at its last valid second and its first invalid one, a
  ticket one second in the future, psk_ke alone, no clock and no key,
  the ALPN binding both ways, the order rule over three identities, and
  a binder one bit off, 33 bytes long, over another transcript or
  absent. bin/tcp_nonblocking_loop_test, bin/quic_loop_test and
  bin/quic_loop_webpki run the same rules between this tree's client
  and server, and test/e2e.sh has OpenSSL's s_client resume against
  bin/tlsserver. The QUIC version a ticket binds has rows on both
  transports: bin/srv_flight_test passes over a ticket that records
  version 1 at a TCP server and resumes the same ticket at 0, and
  bin/srv_test and bin/srv_flight_test hold the body's version field and
  a TCP ticket's 0. test/quic_loop_ticket_versions.h, which
  bin/quic_loop_test and bin/quic_loop_webpki run, takes a ticket from a
  connection the server moved to version 2, requires version 2 in the
  client's copy and in the server's sealed body, refuses it at
  `ch_quic_init` in a version 1 connection and with a version of 0, and
  resumes it in a version 2 connection; and a version 1 ticket offered to
  a server that chooses version 2 is passed over, which a raw client
  answers by failing closed and a webpki client by completing over its
  chain in version 2. The srv_ticket and srv_resume CBMC harnesses prove
  both files memory-safe over any ticket bytes and any offer, and prove
  that a ticket is selected only under psk_dhe_ke with a key and a
  clock, that a selected ticket leaves no signature scheme selected,
  that a binder refusal is decrypt_error, and, in the TCP build the
  harness compiles, that a selected ticket and an issued one record
  version 0. The quic_config_webpki harness proves `ch_quic_init`'s
  ticket version rule over every version. The `srv-resume-` and
  `srv-ticket-` violations guard the rules, srv-resume-quic-version-unbound
  and srv-resume-ticket-records-original-version among them, and
  inv14-quic-ticket-version-unchecked and inv14-ticket-quic-version-unset
  guard the client's half; srv-resume-binder-memcmp carries INV-16 for
  the reason quic-token-memcmp does.
  The server's identity rules are test/srv_identity_tests.h, which
  bin/srv_auth_test runs: each rule's last admitted configuration and
  its first refused one, the ECDSA scalar at 1 and n - 1 admitted and at
  0 and n refused, one certificate of 2^24 - 10 bytes admitted and one
  byte more refused, and every refused one refused by `ch_srv_check`
  and by `ch_srv_accept` before either callback runs.
  bin/srv_tcp_nonblocking_test signs its flight at an RSA `pub_len` of
  `SRV_SIG_MAX` and refuses one byte more at `ch_srv_tcp_init`, and
  bin/srv_quic_test sends a one-byte certificate and refuses an empty
  one at `ch_srv_quic_init`, each with nothing sent. bin/p256_sign_test
  and bin/rsa_sign_test hold each key test to its signer's answer at
  every boundary key. The srv_message CBMC harness proves
  `srv_certificate_fits` exact over entries of any length, and srv_auth
  proves `srv_identities_usable` memory-safe, where an assert against
  either of its two answers fails.
  inv14-srv-identity-check-dropped and inv14-srv-rsa-modulus-unbounded
  require bin/srv_tcp_nonblocking_test to fail, inv14-srv-empty-certificate
  bin/srv_quic_test, and inv14-srv-chain-bound-one-past and
  inv14-srv-p256-key-unchecked bin/srv_auth_test;
  inv13-srv-signer-refusal-einval carries the flight's code.
  The host object's `ch_cfg.cpu` has rows at every init call and
  `ch_srv_check` in the host binaries: test/tcp_blocking_loop_cpu.h for
  `ch_connect`, `ch_srv_accept` and `ch_srv_check`,
  test/tcp_nonblocking_loop_cpu.h for `ch_tcp_init` and
  `ch_srv_tcp_init`, test/quic_loop_cpu.h for `ch_quic_init`,
  `ch_srv_quic_init` and `ch_srv_check`, and test/webpki_session_cpu.h for
  the webpki `ch_connect`. Each refuses 0, every defined bit but
  `CH_CPU_PROBED`, the first bit past `CH_CPU_AVX512_IFMA`, the top
  bit and each bit of the other architecture, the six x86-64 bits on
  arm64 and the SHA-512 and SHA-3 bits on x86-64, and takes
  `CH_CPU_PROBED` alone and every bit the architecture defines, which
  test/test_cpu.h writes out apart from `cpu_cfg.h`. Eight `inv14-cpu-` violations drop the rule at each of the
  five places it is written, admit 0, admit an undefined bit, or give each
  architecture the other's bits, and a row catches each. More move
  one bit in one architecture's set, among them a hash bit,
  `CH_CPU_AVX512_IFMA`, `CH_CPU_BMI2_ADX` and `CH_CPU_BMI1` (decision
  217), which the rows of the other architecture
  cannot see, so test/host-builds.sh reads `CH_CPU_DEFINED` for both under
  the pinned clang and compares each set with the bits it writes out.
  test/pem_files_parameters_tests.h holds the key call to the same
  values in the host binary, and to 0 alone in the device binary.
  `inv14-pem-key-cpu-unchecked` drops the check, and bin/pem_files_test
  catches it.
  test/quic_token_cpu_tests.h holds the Retry token calls to the same
  values in bin/quic_loop_host, and to 0 alone in bin/srv_quic_test.
  `inv14-quic-token-cpu-unchecked` drops the check, and bin/srv_quic_test
  catches it. The quic_token and quic_token_host harnesses prove
  CH_EINVAL exact over every 32-bit value.
  test/srv_tcp_nonblocking_ccs_tests.h and
  test/tcp_nonblocking_ccs_tests.h feed each record kind to the
  tcp-nonblocking server and client. `inv14-tcp-nonblocking-ccs-unjudged`
  drops the change_cipher_spec rules from that reader, and
  `inv14-tcp-nonblocking-no-data-uncapped` its no-data limit.
  `inv14-ccs-body-unchecked` and `inv14-ccs-uncounted` each drop one
  rule from `hsr_ccs_tolerable`. bin/srv_tcp_nonblocking_test or
  bin/tcp_nonblocking_loop_test catches each. Each TCP server driver sets
  `ccs_refused` before its first read and clears it once the first
  ClientHello is read. `inv14-srv-ccs-before-hello` and
  `inv14-srv-ccs-after-hello-refused` break that in srv_tcp_nonblocking.c,
  and bin/srv_tcp_nonblocking_test catches each.
  `inv14-srv-blocking-ccs-before-hello` and
  `inv14-srv-blocking-ccs-after-hello-refused` break it in
  srv_handshake.c, and test/tcp_blocking_ccs_tests.h in
  bin/tcp_blocking_loop_test catches each.
- **Violation.** A PR relaxes one refusal for interop with a broken
  server, or makes the server refuse a ClientHello for carrying
  something it does not know, or lets a client entry take a PSK
  identity the ClientHello it stages cannot hold.
- See [decisions: Protocol surface](decisions.md#protocol-surface).

### INV-33 — an SPKI pin names the server key, on the path the walk read or on the leaf

- **Claim.** A TRUST=webpki client with SPKI pins (`ch_cfg.spki_pins`)
  accepts a server key only when one pin is the SHA-256 of that key's
  whole DER SubjectPublicKeyInfo (RFC 7858 §4.2). Under the RFC 7250
  RawPublicKey type, which a client offers under pins alone
  (docs/decisions.md 305), the pins are the whole check, and the Certificate
  message's list is exactly one CertificateEntry of 1 to
  `CH_WEBPKI_SPKI_MAX` bytes with an empty extensions vector, which
  `webpki_read_spki` fills exactly. The client refuses a second entry, a
  trailing byte or an oversized entry with bad_certificate, an extensions
  vector with unsupported_extension, a malformed or refused key with
  unsupported_certificate, and a key no pin names with bad_certificate.
  Under the X.509 type a chain must first pass the walk (INV-14), and
  then a pin must name the key of one of the `path_entries` certificates
  the walk read, the leaf first, or of the anchor at `anchor_index` that
  verified the last of them. A certificate the server sent after that
  path does not count. RFC 8310 §6.4 asks a client with a name and pins
  to require both, and this is how. With pins and no anchors, an X.509
  chain passes only when a pin names its leaf's key, entry 0, read only
  as far as its SubjectPublicKeyInfo, and CertificateVerify then verifies
  under that key (docs/decisions.md 65). A pin on any other entry or on a
  root names nothing there and is refused with bad_certificate, the list
  framing refuses what the walk's refuses but for the entry size, where it
  takes every entry up to `CH_WEBPKI_LEAF_PIN_CERT_MAX` bytes, and a leaf
  key or signature algorithm the reader refuses is unsupported_certificate. The walk
  keeps `CH_WEBPKI_CERT_MAX`. It takes any count of entries too, and
  stores the first `CH_WEBPKI_FLIGHT_ENTRIES` (docs/decisions.md 367). A
  `TRANSPORT=quic-nonblocking` client applies the same rules, because
  `ch_quic_init` checks the configuration with `webpki_cfg_ok` and the
  QUIC step table calls the same `hsa_server_auth` (docs/decisions.md
  64).
- **Mechanism.** `webpki_server_key` (`handshake_auth.c`) chooses the
  rule by `ch_tls.server_cert_type`. `webpki_verify_raw_key` frames its
  one entry with `webpki_read_entry`, the reader the walk frames every
  entry with. `webpki_verify_chain` writes `path_entries` and
  `anchor_index` in the one branch that returns CH_OK, and
  `webpki_path_pinned` reads back only the first `path_entries` entries,
  each under the arm the walk parsed it under, then that anchor's key.
  With no anchors `webpki_server_key` calls `webpki_verify_leaf_pin`,
  which frames every entry with `webpki_read_leaf_entry`, the walk's own
  framing with
  `CH_WEBPKI_LEAF_PIN_CERT_MAX`, the largest entry a Certificate message
  holds, in place of `CH_WEBPKI_CERT_MAX`, because it keeps only the
  leaf; reads entry 0 with `webpki_read_certificate_key`, which stops
  after the SubjectPublicKeyInfo and passes the same cap to
  `read_certificate_head`, where `webpki_parse_certificate` passes
  `CH_WEBPKI_CERT_MAX`; and hashes that TLV alone.
  `webpki_spki_pinned` compares every pin through `ct_memeq` and does not
  stop at the first match. The key every rule accepts is the one
  `check_certificate_verify` verifies the signature under.
- **Check.** bin/webpki_auth_test drives hsa_server_auth through
  test/webpki_auth_pins.h: each key family's raw key accepted with its
  pin first or second of two and refused with none; each framing and
  reader refusal with its alert; the `CH_WEBPKI_SPKI_MAX` boundary pair;
  each accepted chain accepted with a pin on its leaf, its intermediate or
  its anchor; and a pin only on a certificate appended past the path, on
  an anchor that named the issuer and verified nothing, or on nothing,
  refused. bin/webpki_chain_test's test/webpki_chain_path.h pins
  `path_entries` and `anchor_index` on the corpus, on the captures, whose
  chains end at anchors 0, 2, 3 and 4, and on a root re-keyed under one
  Name. `anchor_index` is a `size_t`, since no cap bounds the anchor count
  (docs/decisions.md 131). test/quic_loop_pins.h pins the root at index
  299 of 300 anchors, and test/pem_files_bundle_tests.h verifies the r2
  chain under the last of 300 decoded roots. `inv33-webpki-anchor-index-one-byte`
  narrows the field to a byte, and bin/pem_files_test catches it. The webpki_pin CBMC harness proves both calls memory-safe at their
  real bounds and their verdict and alert pairs, that an accepted raw list
  is one entry whose bytes a pin hashes to, and that path pinning parses
  nothing past `path_entries` and hashes the anchor at `anchor_index`.
  The webpki_chain harness proves `path_entries` is the count of
  certificates the walk parsed and that the anchor at `anchor_index`
  verified the last one. spec/lean/Spec/WebpkiPin.lean models both rules and
  proves the raw one sound, and the differential compares the C and the
  model on the `webpki_raw` op and on `webpki_chain`'s path and pin
  verdict. The leaf rule under pins alone: test/webpki_leaf_pins.h runs
  every CertificateVerify row under a pin on its leaf to the row's own
  verdict, a signature the leaf key did not make included, and refuses a
  pin on the intermediate, the anchor's key or nothing with
  bad_certificate; it accepts leaves the walk refuses for a name, an
  extension, a date or their size, refuses a refused key, counts entry 0
  alone, accepts five and nine entries, past what the walk stores, and refuses
  the walk's framing faults on every entry, the ninth included. The
  corpus leaf over `CH_WEBPKI_CERT_MAX`, 5,558 bytes, passes as the
  leaf, under eight intermediates and after the r2 leaf; the r2 leaf
  rebuilt at `CH_WEBPKI_LEAF_PIN_CERT_MAX` bytes passes as entry 0 and
  after the leaf, and one byte longer is refused in both places.
  bin/webpki_chain_test refuses that corpus leaf under the walk, as the
  leaf and as a trailing entry, and bin/webpki_cert_test holds the key
  reader to both sides of `CH_WEBPKI_LEAF_PIN_CERT_MAX` and the full
  parser to both sides of `CH_WEBPKI_CERT_MAX`.
  bin/webpki_loop_tcp_nonblocking runs a leaf
  pin and an intermediate pin against this tree's tcp-nonblocking
  server, and test/e2e.sh against `openssl s_server`. That server also
  presents the corpus leaf over `CH_WEBPKI_CERT_MAX`: a pin on its key
  completes the handshake with the 6,106-byte Certificate reassembled in
  the client's `CH_MIN_RXBUF` buffer, and the same chain from a server
  that signs with another key is refused with decrypt_error.
  fuzz/fuzz_webpki_leaf_pin.c, which the nightly runs, drives
  `webpki_verify_leaf_pin` over generated lists and up to
  `CH_SPKI_PIN_MAX` pins. Its seeds are every corpus and captured list,
  that large leaf's included, and the r2 leaf rebuilt at
  `CH_WEBPKI_LEAF_PIN_CERT_MAX`, each after the pin of its leaf's key
  where the key reader reads the leaf. fuzz/fuzz_webpki_raw_key.c, which
  the nightly also runs, drives `webpki_verify_raw_key` the same way. Its
  seeds are the 27 distinct keys of the raw rows and the corpus, each the
  one entry of a list after its own pin, and one entry a byte past
  `CH_WEBPKI_SPKI_MAX` after `CH_SPKI_PIN_MAX` pins. The webpki_leaf_pin
  harness proves the call memory-safe and its verdict and alert pairs,
  that the key reader runs once and on entry 0, and that an accepted list
  hashed the leaf's SubjectPublicKeyInfo and returns its key; the
  webpki_cert_key harness proves that reader never calls the
  extensions reader, over any certificate up to one byte past
  `CH_WEBPKI_LEAF_PIN_CERT_MAX`. spec/lean/Spec/WebpkiPin.lean models the
  rule as `verifyLeafPin` with `leafPinCertificateMax` and proves it
  sound, and the differential compares it with the C on the
  `webpki_leaf` op, the corpus leaf over `CH_WEBPKI_CERT_MAX` and the r2
  leaf rebuilt on both sides of the pins-alone cap included. Over QUIC, bin/quic_loop_webpki
  runs the chain rules against this tree's QUIC server
  (test/quic_loop_pins.h): a pin on the leaf, the intermediate or the
  anchor accepted, the last of `CH_SPKI_PIN_MAX` pins accepted, and a pin
  on nothing, on an anchor that verified nothing or on a CA certificate
  appended past the path refused with bad_certificate; under pins alone
  a pin on the leaf accepted and its ticket resumed under that pin alone,
  a pin on the corpus leaf over `CH_WEBPKI_CERT_MAX` accepted, the same
  chain from a server that signs with another key refused with
  decrypt_error, and a pin on the intermediate, the root or nothing
  refused. That server sends no raw public key, so the raw rule runs end
  to end over TCP alone. Twenty-nine `inv33-` violations guard the rules.
  inv33-quic-pins-ignored-on-chain, inv33-quic-pins-alone-leaf-refused,
  inv33-quic-pins-alone-leaf-walk-cap and
  inv33-quic-pins-alone-skips-certificate-verify change a QUIC build
  alone, which no TCP test sees, and require bin/quic_loop_webpki to
  fail. inv33-tcp-nonblocking-pins-alone-leaf-walk-cap and
  inv33-tcp-nonblocking-pins-alone-skips-certificate-verify change a
  tcp-nonblocking build alone, which no tcp-blocking test sees, and
  require bin/webpki_loop_tcp_nonblocking to fail.
- **Violation.** A PR accepts a raw key or a chain on the name alone,
  counts a certificate the walk never read, compares a pin with a key
  other than the one the walk or the reader returned, lets a pin on a CA
  key pass under pins alone, skips CertificateVerify under the pinned
  leaf key, holds pins alone to the walk's `CH_WEBPKI_CERT_MAX`, or lets
  the walk take `CH_WEBPKI_LEAF_PIN_CERT_MAX`.
- docs/server.md names INV-30 to INV-32 for server rules it plans, so
  this entry takes the next number after them.

### INV-15 — CH_ASSERT survives release

- **Claim.** Programmer-error invariants stay armed in production;
  there is no NDEBUG build that strips them.
- **Mechanism.** `CH_ASSERT` never compiles away
  ([ch_assert.h](../ch_assert.h)); a device maps `ch_assert_fail` to
  its fault handler.
- **Check.** Convention. The HKDF Wycheproof cases outside the
  asserted domain are excluded from the run precisely because the
  asserts would fault on them; the exclusion documents the boundary,
  it does not exercise the assert.
- **Violation.** A PR wraps CH_ASSERT in `#ifdef DEBUG` to save
  bytes.
- See [decisions: Engineering](decisions.md#engineering).

### INV-25 — every reader fills its container

- **Claim.** A reader that decodes a container's fields requires those
  fields to fill it. A byte left inside a DER TLV, a TLS extension's
  `extension_data`, a length-prefixed vector or a handshake message
  body is a refusal, not something to ignore. Without the rule two
  encodings name one value: a certificate carrying a third Time inside
  its Validity SEQUENCE parses as the two dates beside it, and a
  NewSessionTicket with a byte after its extensions vector is handed to
  the application as a whole message. A field the profile skips unread
  is not an exception — `x509_skip` reads a whole TLV and
  `hsp_parse_encrypted_exts` reads `supported_groups` by its own
  length, so the container still ends where the field ends. The refusal
  is a `ch_err` return like any other bad peer input, so it kills the
  session: `handle_ticket` returns `CH_EPROTO` for a message its own
  fields do not fill, the same answer the KeyUpdate arm beside it gives
  a body that is not one byte long. It returns `CH_OK` and delivers
  nothing only for a message that does fill itself and that this client
  still cannot use, such as one whose nonce is longer than
  `SHA256_LEN`.
- **Mechanism.** Every container is read through an `rbuf` built over
  its own slice, and the reader that built it compares `rb_left` before
  it returns: `rb_left(&r) == 0` at the end, or a `len != rb_left(&r)`
  equality at the header. `pem.c` is the one reader whose check runs in
  a function it calls, `read_tail`. `webpki.c`'s `read_entries` is the
  one whose loop is the statement: it runs until the reader is empty and
  returns on every framing failure, so a success means the entries
  filled the list, and the list carries no length of its own to compare.
- **Check.** `make lint-exact-fill` (`tools/exact-fill.py`) reports a
  library function that builds an `rbuf` over a slice and never compares
  `rb_left` on it for equality, with that file's `ALLOWED` table holding
  the one reader that checks in a callee, `pem.c`'s, and its `WALKED`
  table the one that walks to the end, `webpki.c`'s. A `WALKED` entry
  holds only while the `while (rb_left(&r) > 0)` loop is still there, so
  a reader that stops walking is reported again. Semgrep-tripwire
  grade, and the exit codes below measure it rather than claim it. It
  catches a reader landed with no check at all; a reader whose only
  `rb_left` is a `while (rb_left(&r) > 0)` walk or a `> 0` guard on an
  optional field, which describes every list reader in the tree; and a
  check written against a different reader than the one it opened. It
  misses the deletion of one of several equality checks on one `rbuf`.
  Applying the four recorded webpki mutants to the sources and running
  the lint,
  `inv05-webpki-spki-trailing-byte` and
  `inv05-webpki-validity-trailing-byte` exit 1 and
  `inv05-webpki-rsa-key-trailing-byte` and
  `inv05-webpki-basic-constraints-past-sequence` exit 0, because in each
  of those two the reader's other equality survives the edit. The lint
  also cannot tell whether a check is right — `!= 0` where `== 0` was
  meant, a check on a path the parser can skip, or one that runs before
  the last field is read — and it merges a function's `#ifdef` arms,
  so a check in one arm answers for both.

  Boundary pairs hold what the lint cannot, one per container, in both
  directions: a container one byte longer than its fields fill, and a
  container whose length stops before its own fields do, which the
  closing `rb_left` never sees. `test/x509_exact_fill.h` covers the ca
  mode's reader and `test/x509_ca_tests.h` the provisioning reader,
  `test/webpki_cert_mutants.h`, `test/webpki_ext_mutants.h`,
  `test/webpki_spki_test.c` and `test/webpki_time_test.c` the webpki
  readers, `test/webpki_cert_key_mutants.h` the reader a leaf pinned
  with no anchor goes through, which skips the fields after the key as
  whole TLVs that must still fill their containers, `test/handshake_strict_test.c` the ServerHello and
  EncryptedExtensions vectors and the Certificate list,
  `test/p384_test.c` the P-384 signature, and
  `test/session_post_tests.h` the NewSessionTicket. `make diff` reads
  four of those containers a second time, against the Lean spec:
  `test/diff_handshake_certificate.h` puts a trailing octet past the
  certificate list and past the CertificateVerify signature, and
  `test/diff_handshake_parser.h` puts bytes inside the ServerHello and
  EncryptedExtensions messages and outside their extension vectors.

  The `inv25-` and `inv05-webpki-*` mutants in `test/violations/` require
  a named test to object, and each names one: `handshake_strict_test`
  for the Certificate list and the EncryptedExtensions vector,
  `x509strict` for the ca mode's Validity, `webpki_cert_test`,
  `webpki_spki_test` and `webpki_time_test` for the webpki readers,
  `p384_test` for the signature, `unit` for the NewSessionTicket, and
  `test/lint-exact-fill.sh` for the two shapes the lint itself is meant
  to report. Two readers in the list above carry no mutant yet: the
  ServerHello extension vector and the provisioning reader in
  `x509_ca.c`.
- **Violation.** A PR adds a reader that decodes what it needs and
  returns, leaving the rest of the container unread because "the
  length already bounds it".
- See [decisions: Trust model](decisions.md#trust-model).

### INV-39 — the message before a key change ends its record

- **Claim.** RFC 9846 §5.1 says handshake messages MUST NOT span key
  changes: an implementation MUST check that each message immediately
  before a key change ends its record, and MUST end the connection with
  unexpected_message when one does not (`rfc9846.txt:3464-3470`). Every
  TCP read path keeps it, in both roles and on both TCP transports:
  - a client refuses bytes after the ServerHello, before it derives the
    handshake keys, and bytes after the server Finished, before it
    commits a CA build's epoch or sends its own Finished;
  - a server refuses bytes after a ClientHello it answers with a
    ServerHello, before any ServerHello goes out, and bytes after the
    client Finished, before `srv_complete` installs the application
    read key;
  - `ch_read`, in either role, refuses a KeyUpdate with bytes after it
    in its record, before it rekeys or requires an answer, so no message that
    starts after a KeyUpdate finishes under the next key.

  A ClientHello answered with a HelloRetryRequest precedes no key
  change, because the read key does not change before the second
  ClientHello, so nothing checks it; the second ClientHello is checked
  like any hello a ServerHello answers. A KeyUpdate split across two
  records under one key ends the second record, which is legal. QUIC
  carries no records, and RFC 9001 §4.1.3 puts the rule on encryption
  levels instead (`rfc9001.txt:488-493`): `quic.c`'s and `srv_quic.c`'s
  `drive`, and `srv_quic.c`'s `step_client_finished`, refuse CRYPTO
  bytes left unread at a level the session leaves with
  PROTOCOL_VIOLATION, or 0x010a when they open a KeyUpdate.
- **Mechanism.** `hsr_check_record_end` (`handshake_record.c`) answers
  `CH_OK` when no handshake byte is unread, and otherwise writes
  unexpected_message and returns `CH_EPROTO`. The four TCP drivers call
  it at those points: `run` in `handshake.c`, `step_server_hello` and
  `step_finished` in `tcp_nonblocking_step.c`, `hello_exchange`,
  `retry_round` and `auth_flight` in `srv_handshake.c`, and
  `server_flight` and `step_client_finished` in `srv_tcp_nonblocking.c`.
  `srv_handshake.c` sends the ServerHello from two call sites, one per
  hello path (`srv_flight.h` says why), and checks the hello just before
  each. No byte unread means the message ended its record because both
  TCP readers take a record whole and take the next one only while the
  bytes they hold end in a partial message: `hsr_next_msg` fetches a
  record only then, and a tcp-nonblocking driver runs every whole
  message one record completes before it takes the next.
  `handshake_record.h` states the one exception, the client's
  HelloRetryRequest step, and why it refuses nothing legal.
  `handle_post_handshake` (`handshake_post.c`) makes the same check on
  its own input, `off + 4 + msg_len == n`, because `hspost_read` appends
  a record only while its bytes end in a partial message, so `n` is
  where the newest record ends.
- **Check.** CBMC for the KeyUpdate: the `handshake_post` harness proves
  that a KeyUpdate rekeys only as the last message of any input up to
  128 bytes. The drivers' harnesses, `handshake_psk`, `handshake_pin`
  and `srv_accept`, prove the drivers memory-safe over both answers of
  the check, stubbed to its contract; the reassembly argument above
  rests on reading, not on a proof. Boundary tests hold each check at
  the record's end and one byte past it:
  - `bin/unit` (`test/session_record_end_tests.h`) for the KeyUpdate:
    one that ends its record is read, and the next write answers it, and
    one with a byte after it, two in one record, and one followed by the
    first byte of a ticket whose rest comes under the next key are
    refused before any rekey;
    a KeyUpdate split across two records, and a ticket then a KeyUpdate
    in one record, are read;
  - `bin/tcp_nonblocking_loop_test`
    (`test/tcp_nonblocking_record_end_tests.h`) for both tcp-nonblocking
    drivers, and for the record colibri sent a connected server, two
    KeyUpdates that each ask for an answer;
  - `bin/tcp_blocking_loop_test` for both tcp-blocking drivers, each
    run against the other role's flight handlers, and for the blocking
    server's second ClientHello after a HelloRetryRequest, over hellos
    `test/tcp_blocking_retry_tests.h` writes;
  - `bin/quic_driver_test` and `bin/srv_quic_test` for the QUIC drivers'
    level checks: a ServerHello and a ClientHello whose Initial delivery
    carries one byte more get 0x0a, and the same deliveries without it
    go on. `test/quic_loop_close.h` holds the server's check after the
    client Finished.

  Twelve violations, one per check, require those tests to fail:
  `inv39-key-update-with-bytes-after-it`,
  `inv39-tcp-blocking-server-hello-with-bytes-after-it`,
  `inv39-tcp-blocking-finished-with-bytes-after-it`,
  `inv39-tcp-nonblocking-server-hello-with-bytes-after-it`,
  `inv39-tcp-nonblocking-finished-with-bytes-after-it`,
  `inv39-srv-tcp-blocking-client-hello-with-bytes-after-it`,
  `inv39-srv-tcp-blocking-retry-hello-with-bytes-after-it`,
  `inv39-srv-tcp-blocking-client-finished-with-bytes-after-it`,
  `inv39-srv-tcp-nonblocking-client-hello-with-bytes-after-it`,
  `inv39-srv-tcp-nonblocking-client-finished-with-bytes-after-it`,
  `inv39-quic-server-hello-with-bytes-after-it` and
  `inv39-srv-quic-client-hello-with-bytes-after-it`;
  `inv22-srv-quic-drops-bytes-after-finished` holds the QUIC server's
  check after the client Finished.
- **Violation.** A PR resets `cfg.buf` after a Finished because nothing
  legal follows one, or handles every message in a record before it
  looks at what the last one did to the keys, and a message that starts
  under one key finishes under the next.
- See [decisions: Protocol surface](decisions.md#protocol-surface).

### INV-55 — a run of the peer's KeyUpdates gets one answer and has a limit

- **Claim.** On both TCP transports and in both roles, a peer's
  KeyUpdates cost this side bounded work (docs/decisions.md 138):
  - `ch_read` sends no record for a KeyUpdate. One whose request_update
    is 1 makes an answer pending, `ch_tls.key_update_pending`, unless this
    side has sent 2^48 − 1 KeyUpdates (INV-10).
  - The next `ch_write` of a byte or more sends one KeyUpdate,
    request_update 0, before its first data record. RFC 9846 §4.7.3
    requires the answer before the next record of application data, and one
    answer serves every request read while this side is silent
    (`rfc9846.txt:3367-3373`). So a run of requests costs one write-side
    rekey. The KeyUpdate an AES-GCM write key sends at its ceiling is
    that answer when both fall due at one record (INV-10). `ch_close`
    sends no KeyUpdate, because §4.7.3 requires the answer before
    application data alone. A tcp-nonblocking build keeps the same
    rules with its own calls: `ch_read_in_place` writes no record for a
    KeyUpdate, the next `ch_seal_in_place` of a byte or more writes the
    one KeyUpdate into its `side`, before the records it seals, and
    `ch_close_out` writes none (docs/decisions.md 248).
  - `ch_read` reads at most `CH_KEY_UPDATE_RUN_MAX`, 16, KeyUpdates in a
    row. A record of application data with one byte or more ends a run,
    and nothing else does: not an empty data record, not a
    NewSessionTicket, not a user_canceled alert and not a KeyUpdate this
    side sends. The next KeyUpdate fails the session with
    unexpected_message and `CH_KEY_UPDATE_LIMIT` (`result.h`). It meets
    every refusal INV-14 and INV-39 make first, and it is refused before
    the rekey. Every KeyUpdate the limit admits moves the read key, as
    §4.7.3 requires (`rfc9846.txt:3351-3352`), and no rule of the reader
    reads the peer's epoch count (`rfc9846.txt:3404-3405`).
  - One `ch_read` call fails with `CH_EPROTO` and unexpected_message once
    it has read `CH_NO_DATA_RECORDS_MAX`, 32, records that give no data. A full run
    and the KeyUpdate after it leave space for 15 other such records in
    one call. With more, the no-data limit ends the call first. Each record a
    split post-handshake message pulls in counts too: `drain_run`
    (`handshake_post.c`) adds it to the count `tls_read` keeps, so a run
    of records that each finish one NewSessionTicket and start the next
    ends at the cap as well.
- **Mechanism.** `take_key_update` (`handshake_post.c`) checks
  `ch_tls.key_update_run` against the limit after its other refusals,
  and `handle_key_update` adds one to it, rekeys `rd` and sets
  `key_update_pending`. `dispatch_one_record` (`tls.c`) clears
  `key_update_run` for a data record of a byte or more.
  `records_before_key_update` (`tls_write_rules.h`) returns 0 while an
  answer is pending, so `key_update_before_record` sends the KeyUpdate
  before the next data record, and `hspost_send_key_update` clears
  `key_update_pending`. In a tcp-nonblocking build `key_for_write`
  (`tcp_seal.c`) reads the same function and `hspost_seal_key_update`
  clears it. `ch_writable_len` reads the same
  `records_before_key_update`, so it counts that record (INV-38). The
  limit is one constant in `session.h` that no define changes, and the
  build record holds it (INV-35). `tls.c` asserts at compile time that
  it is below `CH_NO_DATA_RECORDS_MAX`.
- **Check.**
  - CBMC: `handshake_post` starts from any `key_update_run`, any
    `key_update_pending` and any epoch count, and proves that the parser
    seals and sends nothing, that a rekey moves the read direction alone
    and adds one to a run below the limit, that the KeyUpdate after a
    full run returns `CH_KEY_UPDATE_LIMIT` with unexpected_message and
    rekeys nothing, that the limit refuses only a KeyUpdate that the
    refusals of INV-14 and INV-39 admit, and that an answer comes to be
    pending only after a rekey below the epoch cap. `writable_len` and
    `writable_len_suite`
    prove that `ch_write` seals no data record while an answer is pending
    and leaves none pending after a write of a byte or more.
  - Tests: `bin/unit` (`test/session_update_run_tests.h`) reads a full
    run of requests and sends nothing, gets one KeyUpdate before the data
    of the next write and none from the write after it, and reads two
    full runs that each end at one byte of data. It refuses one KeyUpdate
    past a full run, past a full run and an empty data record, past a
    full run and a user_canceled alert, and past a full run and a
    ticket, each with `CH_KEY_UPDATE_LIMIT` and one unexpected_message
    alert, and it closes a session that has to send an answer with one alert
    record. After a full run it refuses a body of two bytes with
    decode_error, a request_update of 2 with illegal_parameter and a byte
    after the KeyUpdate with unexpected_message, each with `CH_EPROTO`.
    It holds the no-data limit's space to the record: with 15 empty data
    records among a full run the limit refuses the next KeyUpdate, and
    with 16 the no-data limit ends the read first.
    `bin/tcp_nonblocking_loop_test`
    (`test/tcp_nonblocking_record_end_tests.h`) runs the same limit on a
    connected server that reads one record a call, as colibri's server
    does, and a KeyUpdate past a full run fails there after the server's
    own answer too. `test/key_limit_cases.h` sends an answer pending at an
    AES-GCM ceiling as the one KeyUpdate there.
    `test/zig-consumer/loop_key_update_run.zig` has the Zig API's `read`
    return `error.KeyUpdateLimit` for one KeyUpdate past a full run
    (INV-36).
  - Violations caught by `bin/unit`:
    `inv55-key-update-answer-per-request`,
    `inv55-key-update-answer-pending-after-send`,
    `inv55-key-update-answer-one-record-late`,
    `inv55-key-update-answer-never-sent`,
    `inv55-key-update-run-unbounded`, `inv55-key-update-run-one-late`,
    `inv55-key-update-run-one-early`,
    `inv55-key-update-run-limit-eproto`,
    `inv55-key-update-run-limit-first`,
    `inv55-key-update-run-never-reset`,
    `inv55-key-update-run-reset-by-empty-record`,
    `inv55-key-update-run-reset-by-user-canceled` and
    `inv55-close-sends-pending-answer`. A tcp-blocking `ch_read` returns
    only data, a close or an error, so no write falls inside a run there.
    `inv55-key-update-run-reset-by-answer` lets this side's KeyUpdate
    end a run, and `bin/tcp_nonblocking_loop_test` catches it.
    `inv55-post-handshake-run-uncounted` lets `drain_run` read records
    of a split run without counting them, and
    test/session_split_ticket_tests.h in `bin/unit` catches it.
- **Violation.** A PR answers each request inside `ch_read`, lets an
  empty record, a ticket, a user_canceled alert or this side's own
  KeyUpdate end a run, checks the limit before the other refusals, makes
  the limit a define, or sends the pending KeyUpdate from `ch_close`.
- See [decisions: Protocol surface](decisions.md#protocol-surface),
  entry 138.

### INV-82 — no call of the OpenSSL API succeeds while it checks less than OpenSSL would

- **Claim.** The layer in `openssl/` gives a program OpenSSL's calls over
  chapulin's (docs/decisions.md 256, docs/openssl.md). A setting that
  chapulin cannot honor is refused: its setter returns failure, or the
  handshake fails before the connection sends a byte, and the queued
  error names the setting. No call returns success for a connection that
  checks less than the program asked for. The refusals are these:
  - a client with no root, and a client with no host name or with two
    that differ;
  - a server with `SSL_VERIFY_PEER` and no root, and
    `SSL_VERIFY_POST_HANDSHAKE` on a server;
  - a ceiling under TLS 1.3 and `SSL_OP_NO_TLSv1_3`;
  - a handshake call in the role the context's method refused, and a
    second handshake on an `SSL` that failed;
  - an identity loaded into a context that already made an `SSL`, a root
    or a list loaded into a store that a session started on, and a key
    that is not the certificate's;
  - an ML-DSA-87 identity on a client, which chapulin's client cannot
    present, and a key for one connection with no chain in the context
    that waits for it, or after the handshake started;
  - a host name, an ALPN list, a suite list or a group list given to an
    `SSL` whose handshake already started, and a group list on a client;
  - a digest or an HMAC under MD5, SHA-1 or SHA-224, which chapulin
    lacks, and an engine;
  - a PEM block with header lines, which the layer cannot decrypt, a
    `TRUSTED CERTIFICATE` block in `PEM_read_bio_X509_AUX`, whose trust
    settings the layer cannot keep, and a file BIO in a mode that
    writes;
  - a bundle read from memory that holds a `PRIVATE KEY` block, a
    `TRUSTED CERTIFICATE` block, or a revocation list that chapulin's
    server does not apply (docs/decisions.md 271);
  - bytes of a session that the layer's `i2d_SSL_SESSION` did not write,
    and a session whose PSK, identity or lifetime no ticket of chapulin's
    holds (docs/decisions.md 273);
  - a verification flag beside `X509_V_FLAG_CRL_CHECK`,
    `X509_V_FLAG_CRL_CHECK_ALL`, `X509_V_FLAG_PARTIAL_CHAIN` and
    `X509_V_FLAG_TRUSTED_FIRST`, `X509_V_FLAG_CRL_CHECK` on a client,
    which reads no revocation list, and on a server that asks with no
    list (docs/decisions.md 262);
  - a connection whose context set a security level above 2, which asks
    for keys that chapulin does not check, a key in
    `SSL_CTX_use_cert_and_key` that holds no private key, and a key that
    `X509_check_private_key` cannot compare (docs/decisions.md 299).

  Without `X509_V_FLAG_PARTIAL_CHAIN`, a session gives chapulin the roots
  of its store that OpenSSL calls self-signed alone (docs/decisions.md
  263). A client with no such root waits one call, so that a program can
  load roots, and then refuses before it sends a byte. Under the flag,
  chapulin's walk refuses a root that OpenSSL takes as no issuer: one
  that repeats an extension, or whose key identifiers do not decode
  (docs/decisions.md 263).

  The layer takes a certificate only where OpenSSL's `d2i_X509` takes
  it: one that `PEM_read_bio_X509` reads, the leaf of an identity a
  program loads, each root of a file a store loads, and each certificate
  of the peer's chain. chapulin's readers read it whole first. A name
  whose value is of no string type that OpenSSL takes is refused, and so
  is a key whose BIT STRING does not decode. A store takes none of a
  file that holds such a root, as OpenSSL's loader takes none. A
  handshake whose peer presents such a certificate ends with the alert
  OpenSSL sends: bad_certificate from a client, decode_error from a
  server.

  Three rules keep what a program reads equal to what OpenSSL gives it
  (docs/decisions.md 304). The string of an alternative name, the value
  of an attribute of a name and each of a certificate's two dates end
  with a byte of 0 that the length does not count, so `strlen` stops
  inside the string. A server refuses a ClientHello whose host name
  holds a byte of 0, with `SSL_R_BAD_EXTENSION`, because
  `SSL_get_servername` would give the bytes before it as the name. A
  store reads a file of a directory only when the file's name has the
  form that `openssl rehash` writes, so a file beside the roots adds no
  root. A server refuses a host name longer than 253 bytes with
  `SSL_R_BAD_EXTENSION` and unrecognized_name, as chapulin's server does
  (docs/decisions.md 306). OpenSSL refuses one longer than 255.

  A client's verify mode and verify callback are not refused, and
  neither lets a connection check less. chapulin verifies the chain and
  the name under every mode, `SSL_VERIFY_NONE` too. A client's callback
  gets chapulin's one verdict in one call. It can refuse a server that
  chapulin verified, and that connection then fails with a fatal alert.
  It cannot accept a server that chapulin refused.

  A server's verify mode is honored by chapulin's own server (INV-86),
  which checks more than OpenSSL's. `SSL_VERIFY_PEER` asks the client
  for a certificate in every handshake that no ticket resumed, and
  `SSL_VERIFY_FAIL_IF_NO_PEER_CERT` refuses a client that presents none.
  A certificate that a client presents is verified under both modes,
  and a server's callback can only refuse, as a client's. A client of
  the layer presents the ECDSA P-256 or the RSA identity of its
  connection, or else of its context, to a server that asks.

  A connection reports its own state the same way. A client's
  `SSL_get_verify_result` is a failure until its handshake has verified
  the server. An input that ends with no close_notify is `SSL_ERROR_SSL`
  and never `SSL_ERROR_ZERO_RETURN` (RFC 9846 §6.1). A read or a write
  after this side's close_notify fails, because chapulin wiped the keys.
  `SSL_shutdown` reports this side's close_notify as sent only once it
  is sealed, after every record that still waits for the BIO. A server
  issues no ticket where the program turned tickets off or asked for a
  shorter life than chapulin's tickets have. A client offers no session
  that OpenSSL would offer no more: one that a resumed handshake used
  under `SSL_SESS_CACHE_CLIENT`, or whose connection failed, or was freed
  after its handshake with no close_notify sent (docs/decisions.md 273). `DH_check` calls no DH
  parameters good, because no connection uses them, and the PEM reads
  of DH parameters refuse a block that is not one DER SEQUENCE under
  the label `DH PARAMETERS`. A server's group list reaches chapulin's
  server whole or not at all: a list with a name the layer does not
  know, or with OpenSSL 3.5's marks, is refused. `CRYPTO_get_ex_new_index`
  refuses a class of objects the layer never makes, whose callbacks would
  never run, and a class's 32nd index. An object keeps a program's
  pointers at indexes 0 to 31 and refuses any other, and runs its class's
  callbacks when it is made and when it is freed. `X509V3_EXT_print`
  writes the text OpenSSL writes for an extension, or nothing: where the
  layer does not write OpenSSL's text, it returns 0 with an error
  queued, and it writes nothing of a value that does not print. A call that OpenSSL marks deprecated
  carries the mark at the levels OpenSSL gives it. The library
  exports the calls of `openssl/calls_api3.txt` or
  `openssl/calls_api4.txt` and no other name.
- **Mechanism.** `common_settings_ok`, `client_settings_ok`,
  `client_name`, `server_asks_ok` and `start_server` in
  `openssl/ssl_config.c` run before the session's init call, and
  `store_anchors` there gives chapulin the roots that
  `openssl/self_signed.c` finds self-signed, by the rules of
  `openssl/issuer_rules.c` that `X509_check_issued` in
  `openssl/x509_issued.c` applies too (docs/decisions.md 267), and each
  refusal goes through `failure_refuse`, which queues the error and marks
  the `SSL` failed. `fill_client_auth` there gives chapulin's server the
  mode and the context's roots, and `fill_own_certificate` gives
  chapulin's client the identity that `ssl_identity` in
  `openssl/ssl_identity.c` names. `verify_accepts` in
  `openssl/ssl_verify.c` runs when a handshake that verified a peer
  completes: where the callback answers 0, it fails chapulin's
  session with `ch_fail_out` and marks the `SSL` failed.
  `x509_from_der` in `openssl/x509_object.c` calls
  `ch_x509_fields_read` and `ch_x509_public_key_read`, and
  `value_tag_ok` in `openssl/x509_name.c` holds each attribute's tag to
  the string types. `each_decodes` in `openssl/trust_roots.c` makes an
  `X509` of each root of a file before the store takes the file.
  `failure_alert_of` in `openssl/ssl_peer.c` picks the alert by the
  connection's role. `ssl_read.c`, `ssl_write.c` and
  `ssl_shutdown.c` read the phase and the shutdown bits before they
  call chapulin. `openssl/pem_text.c` reads PEM text by OpenSSL 3's
  line rules and hands each block's base64 to chapulin's
  `ch_base64_decode`. `openssl/pem_x509_info.c` sorts a bundle's blocks
  by label, and `x509_crl_from_der` in `openssl/x509_crl.c` makes a list
  only after `ch_crls_from_pem` takes it. `trust_roots_add_certificate`
  and `trust_roots_add_crl` in `openssl/trust_roots.c` write the object
  as a PEM block and give it to the path a file's block takes.
  `key_security_level_met` in `openssl/key_security.c` holds the key of
  each certificate that a context loads as its own to OpenSSL's level 2,
  through chapulin's `ch_x509_rsa_public_key_read` (docs/decisions.md
  277). `own_identity_take_key` in `openssl/own_identity.c` gives
  chapulin a key from memory with the certificate that waits for it, so
  chapulin checks that the key is the certificate's.
  `take_session` in `openssl/ssl_session_bytes.c` holds each field of an
  imported session to what chapulin keeps. `session_mark_resumed` and
  `session_mark_not_resumable` in `openssl/ssl_session.c` mark a session
  as OpenSSL does: from `complete` in `openssl/ssl_handshake.c`, from
  `mark_failed` and `failure_transport` in `openssl/ssl_failure.c`, and
  from `SSL_free`. `start_client` offers no session so marked.
  `openssl/dh_params.c` hands a block's DER to
  chapulin's `ch_x509_sequence_open`, and
  `openssl/include/openssl/macros.h` derives the level from
  `OPENSSL_API_COMPAT`. `openssl/group_list.c` reads a group list,
  and `start_server` gives it to chapulin's `ch_srv_cfg.groups`.
  `openssl/ex_data.c` keeps the registry of indexes and each object's
  pointers, and `SSL_new`, `SSL_free`, `SSL_CTX_new`, `SSL_CTX_free` and
  `run_callback` in `openssl/ssl_verify.c` run the callbacks.
  `openssl/x509_extension_text.c` runs each printer once with no BIO to
  check that the value prints, then once to write. The Makefile's library rule keeps the listed names
  global and makes every other symbol local, and writes the same object
  to `libcrypto.a`.
- **Check.** *convention + test.* `make check` runs
  `check-openssl-api`, which builds the library at both lines of the API
  and runs `test/openssl_api_test.c` over it. The test makes only the
  calls a program makes. `test/openssl_api_refusal_tests.h` holds a case
  for each refusal, with the reason code each must queue, and
  `test/openssl_api_verify_tests.h` the cases of the verify mode and the
  verify callback, `test/openssl_api_client_auth_tests.h` those of a
  server that asks its client for a certificate,
  `test/openssl_api_client_certificate_tests.h` those of a client that
  presents one, `test/openssl_api_peer_signature_tests.h` those of the
  type of the peer's signature, `test/openssl_api_ca_list_tests.h` those
  of a context's list of CA names and of an extra chain certificate,
  `test/openssl_api_stack_tests.h` those of a certificate taken off a
  stack, `test/openssl_api_serial_tests.h` those of a serial number and of a
  connection's own certificate,
  `test/openssl_api_program_tests.h` those of the context's store, the
  info callback and the other calls PostgreSQL makes beside a handshake,
  `test/openssl_api_text_tests.h` those of a name as text, against the
  texts OpenSSL prints, `test/openssl_api_text_forms_tests.h` those of a
  name on one line and of a string in UTF-8,
  `test/openssl_api_object_text_tests.h` those of an identifier as text,
  `test/openssl_api_dh_tests.h` those of DH
  parameters, over blocks that OpenSSL wrote,
  `test/openssl_api_pem_tests.h` those of PEM text, the file BIO and a
  certificate read from PEM text, `test/openssl_api_info_tests.h` those
  of roots and lists read from memory,
  `test/openssl_api_key_tests.h` and `test/openssl_api_key_chain_tests.h`
  those of keys and certificates read from memory and of a context's
  identity from memory, `test/openssl_api_cert_and_key_tests.h` those of
  an identity in one call, of whether a key is a certificate's and of a
  security level, `test/openssl_api_key_type_tests.h` those of a
  key's type, `test/openssl_api_key_info_tests.h` those of a key's
  names, `test/openssl_api_key_numbers_tests.h` those of a key's length,
  its strength and an RSA key's numbers, on certificates the test
  writes, `test/openssl_api_time_tests.h` those of a certificate's
  dates, against the texts OpenSSL 3.6.5 and 4.0.3 print,
  `test/openssl_api_session_tests.h` those of session export and the
  new-session callback,
  `test/openssl_api_groups_tests.h` those of a group list and of a
  group's name,
  `test/openssl_api_ex_data_tests.h` those of a program's own pointers,
  `test/openssl_api_extension_tests.h` those of a certificate's
  extensions, against the texts OpenSSL 3.6.5 writes,
  `test/openssl_api_parts_tests.h` and
  `test/openssl_api_parts_text_tests.h` those of a certificate's
  signature, its key info and its PEM text, and
  `test/openssl_api_alpn_tests.h` those of a
  server's ALPN callback and of `SSL_select_next_proto`, and
  `test/openssl_api_store_tests.h` those of a store that contexts share,
  its flags, its self-signed roots and a client's one wait for roots, and
  `test/openssl_api_issued_tests.h` the verdicts of `X509_check_issued`
  at each line. `test/openssl_api_digest_tests.h` holds the digests
  and HMAC to FIPS 180-4's and RFC 4231's vectors. The target
  then compares the archive's linkable names with the line's list,
  requires a header of the layer to declare each listed name, and
  compiles `test/openssl_api_deprecated.c` five ways for the
  deprecation marks. Last, it requires `libcrypto.a` to hold the object
  that `libssl.a` holds, and links three probes as a configure script
  links them: `CRYPTO_new_ex_data` from `-lcrypto`, and `SSL_new` from
  both libraries in either order. On Linux it links `libssl.a` whole
  into a shared library.
  `make check-slow` runs `test/openssl-api.sh`, which holds the layer's
  headers to OpenSSL's and its demo programs to OpenSSL's and Go's
  peers, a server of the layer that asks for a certificate to
  `openssl s_client` with one and without one, a client of the layer
  that presents one to `openssl s_server`, and the serial numbers and
  names that server prints to what the `openssl` binary prints, each
  name in RFC 2253's form and in two forms of one line, and the length,
  the curve and the RSA numbers of three keys, and the type of an ECDSA
  P-384 and an RSA client's signature. It also
  holds `openssl verify` to the table of roots of
  `test/openssl_api_store_tests.h`.
  `make san-check` runs
  `san-openssl-api`, the same test under
  the address and undefined-behavior sanitizers. No Semgrep rule reads
  `openssl/`: the directory is outside the library, and the rules that
  exclude `test` and `examples` exclude it too. No CBMC harness covers
  the layer.
- **Violation.** A PR lets a refused setting run, reports a state that
  the connection does not have, or breaks what a call does with a
  program's bytes. Each of the 503 files
  `test/violations/inv82-openssl-api-*` is one such change:
  `inv82-openssl-api-verify-callback-not-called`,
  `inv82-openssl-api-verify-callback-refusal-read-as-yes`,
  `inv82-openssl-api-verify-refusal-leaves-the-session-connected`,
  `inv82-openssl-api-server-verify-peer-asks-nothing`,
  `inv82-openssl-api-fail-if-no-peer-cert-not-required`,
  `inv82-openssl-api-client-identity-not-given`,
  `inv82-openssl-api-client-mldsa-identity-taken`,
  `inv82-openssl-api-connection-identity-ignored`,
  `inv82-openssl-api-serial-number-sign-lost`,
  `inv82-openssl-api-own-certificate-of-two-identities`,
  `inv82-openssl-api-store-flag-refusal-not-remembered`,
  `inv82-openssl-api-name-comma-written-bare`,
  `inv82-openssl-api-dh-any-der-taken`,
  `inv82-openssl-api-dh-check-calls-parameters-good`,
  `inv82-openssl-api-dh-api-compat-ignored`,
  `inv82-openssl-api-groups-not-given-to-chapulin`,
  `inv82-openssl-api-client-group-list-taken`,
  `inv82-openssl-api-ex-data-freed-index-runs`,
  `inv82-openssl-api-verify-context-ssl-missing`,
  `inv82-openssl-api-text-written-before-it-is-checked`,
  `inv82-openssl-api-unwritten-text-read-as-unknown`,
  `inv82-openssl-api-two-host-names-accepted`,
  `inv82-openssl-api-ceiling-under-tls13-accepted`,
  `inv82-openssl-api-cut-input-reads-as-close`,
  `inv82-openssl-api-sigalgs-list-taken`,
  `inv82-openssl-api-early-data-write-taken`,
  `inv82-openssl-api-error-mark-outlives-its-code`,
  `inv82-openssl-api-renewed-root-dropped`,
  `inv82-openssl-api-self-signed-key-identifier-ignored`,
  `inv82-openssl-api-issued-proxy-ca-taken`,
  `inv82-openssl-api-issuer-undecoded-extension-taken`,
  `inv82-openssl-api-client-waits-for-roots-again`,
  `inv82-openssl-api-store-lookup-null-taken`,
  `inv82-openssl-api-pem-header-block-taken`,
  `inv82-openssl-api-store-takes-a-root-that-does-not-decode`,
  `inv82-openssl-api-x509-info-key-block-read`,
  `inv82-openssl-api-crl-unapplied-list-taken`,
  `inv82-openssl-api-store-add-cert-after-session`,
  `inv82-openssl-api-session-spent-offered-again`,
  `inv82-openssl-api-session-import-long-identity-taken`,
  `inv82-openssl-api-rsa-key-2047-bits-taken`,
  `inv82-openssl-api-chain-certificate-key-unchecked`,
  `inv82-openssl-api-rsa-key-of-another-certificate`,
  `inv82-openssl-api-chain-stack-ignored`,
  `inv82-openssl-api-one-line-other-flags-taken`,
  `inv82-openssl-api-type-arcs-of-80-characters-written`,
  `inv82-openssl-api-object-of-587-bytes-written`,
  `inv82-openssl-api-algorithm-other-read-as-sequence`,
  `inv82-openssl-api-key-info-bytes-are-the-keys`,
  `inv82-openssl-api-extension-stack-for-no-extension`,
  `inv82-openssl-api-pem-write-on-one-line`,
  `inv82-openssl-api-certificate-key-holds-no-certificate`,
  `inv82-openssl-api-key-names-prefix-answers`,
  `inv82-openssl-api-key-numbers-strength-row-moved`,
  `inv82-openssl-api-signature-type-of-no-signature-answered`,
  `inv82-openssl-api-peer-chain-stack-holds-no-reference`,
  `inv82-openssl-api-ca-list-add-skips-a-name-it-holds`,
  `inv82-openssl-api-extra-chain-certificate-taken`,
  `inv82-openssl-api-group-name-p256-named-prime256v1`,
  `inv82-openssl-api-store-callback-before-the-ssls`,
  `inv82-openssl-api-verify-param-refusal-not-remembered`,
  `inv82-openssl-api-store-objects-new-stack-each-call`,
  `inv82-openssl-api-crl-der-not-checked`,
  `inv82-openssl-api-security-level-above-taken`,
  `inv82-openssl-api-check-private-key-any-key` and
  `inv82-openssl-api-chapulin-call-listed` among them.
  `test/openssl-api-check.sh` catches 496.
  `test/openssl-api-san-check.sh` catches
  `inv82-openssl-api-ext-by-nid-last-position-overflow`, whose fault is a
  signed overflow: clang can widen the sum to 64 bits, so only the
  sanitizer build stops on it with every compiler.
  `inv82-openssl-api-seal-side-record-not-moved` drops the KeyUpdate
  answer that chapulin seals beside a write. The layer starts no
  KeyUpdate, so no test in one process reaches it, and
  `test/openssl-api.sh` catches it with `openssl s_client`.
  `inv82-openssl-api-refused-server-certificate-decode-error` and
  `inv82-openssl-api-refused-client-certificate-bad-certificate` change
  the alert for a peer certificate that OpenSSL's decoder refuses.
  `test/openssl-api.sh` catches each: Go's client and Go's server
  report the alert that they receive.
  `inv82-openssl-api-signature-type-p384-has-no-type` drops the type of
  an ECDSA P-384 signature. chapulin's server signs with no P-384 key,
  so no test in one process reads that type, and `test/openssl-api.sh`
  catches it with a P-384 client of `openssl s_client`.
  `inv82-openssl-api-group-name-mlkem1024-has-no-name` and
  `inv82-openssl-api-group-name-secp521r1-has-no-name` each drop the
  name of a group that the layer's client does not list.
  `test/openssl-api.sh` catches each with an `openssl s_client` that
  offers the group, the first with an `openssl` of 3.5 or later alone.
- See [decisions: Engineering](decisions.md#engineering), entry 256.

### INV-83 — a server's caller chooses its protocol from the client's ALPN list alone, once in a handshake

- **Claim.** A server whose caller sets `ch_srv_cfg.choose_alpn` sends
  the client no protocol name that the client did not list
  (docs/decisions.md 258). RFC 7301 §3.2 has the server select from the
  client's list. The session asks its caller at most once in a
  handshake, so a HelloRetryRequest gives the caller no second answer.
  The caller's refusal ends the handshake with no_application_protocol.
  A choice is 1 to `CH_ALPN_NAME_MAX` bytes, the most a ticket seals, so
  a ticket holds the name its session ran. And a configuration names its
  protocols one way: a `choose_alpn` beside a list of the caller's own is
  refused before a byte is read.
- **Mechanism.** `read_alpn` in `srv_parser_ext.c` records the client's
  entries in `client_hello.alpn_list`, after it held them to RFC 7301
  §3.1's syntax. `srv_alpn_ask` in `srv_alpn.c` runs at the end of
  `srv_read_client_hello`. It clears the session's copy of the pointer
  when it asks. `choice_ok` walks the list through the bounds-checked
  reader and compares each whole entry with the choice. A choice it takes
  becomes the session's list of one protocol, so the EncryptedExtensions,
  the ticket and `ch_alpn_selected` read it as they read a name of the
  caller's own list. `alpn_ok` in `srv.c` refuses the pair at init.
- **Check.** *test + proof.* `bin/srv_flight_test` runs
  `test/srv_alpn_tests.h`: each answer of one call, a name that is the
  first bytes of a listed name, one that is a listed name and one byte
  more, the pair at `CH_ALPN_NAME_MAX`, a second ask, and the hellos that
  ask nothing. `bin/srv_test` holds what the parser records.
  `bin/webpki_loop_tcp_nonblocking` runs `test/webpki_loop_alpn.h`: whole
  handshakes against this tree's client, which reads the name it was
  told, a ticket that resumes under the same choice and is declined
  under another, both alerts as the client reads them, and the init
  refusal. The `srv_alpn` harness proves the walk over any list bytes
  (docs/verification.md).
- **Violation.** A PR takes a choice without the compare, compares a
  part of an entry, asks twice, ignores a refusal, or lets a
  configuration name its protocols two ways.
  `inv83-alpn-choice-not-in-the-clients-list`,
  `inv83-alpn-choice-matches-a-longer-name`,
  `inv83-alpn-choice-longer-than-a-ticket-seals`,
  `inv83-alpn-asked-again-after-a-retry` and
  `inv83-alpn-refusal-ignored` fail `bin/srv_flight_test`.
  `inv83-alpn-choice-beside-a-list` fails
  `bin/webpki_loop_tcp_nonblocking`, and `inv83-alpn-list-not-reported`
  fails `bin/srv_test`. `inv83-alpn-walk-reads-past-a-broken-list`
  removes the walk's check of an entry that runs past the list. The
  parser gives the walk no such list, so no test fails, and the
  `srv_alpn` harness does.
- See [decisions: Engineering](decisions.md#engineering), entry 258.

### INV-84 — a session reports a peer's certificates only once it is connected, and only those of the path it verified

- **Claim.** `ch_peer_certificate` gives a caller no certificate that
  its session did not verify (docs/decisions.md 259). It answers for a
  connected session alone, so the server's CertificateVerify and
  Finished verified before a caller reads a certificate. The buffer holds
  the certificates of the path the verifier read, and no entry that the
  server sent after them. A session that a PSK authenticated, or whose
  server sent a raw public key, read no certificate and reports none. A
  session writes its buffer only after the path verified. A buffer is at
  least `cfg.buf_len` bytes, so no handshake fails for its size. A
  server's configuration takes a buffer only where it asks its client for
  a certificate (INV-86).
- **Mechanism.** `keep_server_path` in `handshake_auth.c` runs after
  `webpki_server_key` passed, for an X.509 path alone, and hands
  `peer_chain_keep` the count `webpki_leaf_info.path_entries`.
  `peer_chain_keep` in `peer_chain.c` writes the buffer's count last, so a
  copy that fails leaves a count of 0. `path_was_kept` reads the
  session's state, its `psk_selected` and its `server_cert_type` before
  `ch_peer_certificate` reads the buffer, and `peer_chain_certificate`
  bounds the index by the buffer's count. `peer_chain_ok` in
  `webpki_cfg.c` holds the buffer's size at init, and
  `srv_client_auth_config_ok` in `srv_client_auth.c` refuses the buffer of
  a server that asks for no certificate.
- **Check.** *test + proof.* `bin/webpki_chain_test` runs
  `test_kept_path`: each accepted corpus path copied and read back, a
  buffer of the exact length and one byte less, and the buffers that no copy
  wrote. `bin/webpki_auth_test` gives each pinned flight a buffer: a
  refused path and a raw public key leave it unwritten, and an accepted
  chain leaves the walk's count. `bin/webpki_session_test` runs
  `test_peer_certificate_report`: each session field that refuses the
  report. `bin/webpki_loop_tcp_nonblocking` runs
  `test/webpki_loop_peer_chain.h`: whole handshakes against this tree's
  server, and the init refusals. The `peer_chain` harness proves the
  three calls over any list, buffer and session (docs/verification.md).
- **Violation.** A PR reports before the session is connected, reports
  for a session that read no certificate, copies before the path
  verified or past it, or lets a buffer be too short.
  `inv84-peer-chain-reported-before-connected`,
  `inv84-peer-chain-reported-for-a-resumed-session` and
  `inv84-peer-chain-reported-for-a-raw-public-key` fail
  `bin/webpki_session_test`.
  `inv84-peer-chain-copied-before-the-path-verified`,
  `inv84-peer-chain-copies-an-entry-past-the-path` and
  `inv84-peer-chain-kept-for-a-raw-public-key` fail
  `bin/webpki_auth_test`. `inv84-peer-chain-index-at-the-count`,
  `inv84-peer-chain-count-left-after-a-refusal` and
  `inv84-peer-chain-certificate-of-no-byte` fail
  `bin/webpki_chain_test`.
  `inv84-peer-chain-buffer-shorter-than-a-message` and
  `inv84-peer-chain-length-without-a-buffer` fail
  `bin/webpki_loop_tcp_nonblocking`, and
  `inv84-peer-chain-server-takes-a-buffer` fails
  `bin/srv_client_auth_test`.
  `inv84-peer-chain-entry-extensions-not-passed-over` reads an entry's
  extensions as the next entry. The verifier refuses an entry with
  extensions, so no test fails, and the `peer_chain` harness does.
- See [decisions: Engineering](decisions.md#engineering), entry 259.

### INV-85 — a reader of a certificate's fields gives one reading of canonical DER, inside the caller's bytes, and a refusal changes nothing

- **Claim.** In an `X509_FIELDS=on` object six of the calls of
  `x509_fields.h` give a caller only ranges inside the bytes it passed
  (docs/decisions.md 259). `ch_x509_fields_read` takes one certificate
  that fills its input, in canonical DER: each length in its shortest
  form, a version that DER can write, a serial in its shortest form, the
  fields its version has and no other, and a signatureAlgorithm with the
  bytes of the TBSCertificate's signature field. So no two inputs give
  one reading, and a certificate has no second reading here. A call
  that refuses writes nothing to the caller's fields and leaves the
  caller's list as it was. A call that takes an item leaves a shorter
  list. The seventh call, `ch_x509_integer_read`, writes the sign and
  the absolute value of one INTEGER to the caller's buffer. It takes
  content in its shortest form alone, of 65,535 bytes at most, writes no
  leading byte of 0 and no byte past the content's length, and writes
  nothing when it refuses. The eighth call, `ch_x509_character_next`,
  takes one character off a string of eight types. It gives a code
  point of Unicode and no surrogate, takes UTF-8 in its shortest form
  alone, refuses a tag of no string type, and writes nothing when it
  takes no character. Five calls read an extension's value:
  `ch_x509_basic_constraints_read` takes cA written as TRUE alone and a
  pathLenConstraint that is not negative and is in its shortest form,
  `ch_x509_key_usage_read` takes a BIT STRING with no trailing 0 bit, no
  unused bit set and no bit past decipherOnly, and `ch_x509_object_next`
  takes one identifier off a list as the other list readers take an
  item. `ch_x509_subject_key_identifier_read` takes one OCTET STRING,
  and `ch_x509_authority_key_identifier_read` takes its three fields
  each at most once, in the order of their tags, with an issuer of one
  byte or more and a serial in its shortest form.
  `ch_x509_public_key_read` takes one SubjectPublicKeyInfo that fills
  its range, with a key whose count of unused bits is 0.
  `ch_x509_time_read` takes a UTCTime or a GeneralizedTime whose digits
  spell a date and a time in range, with 'Z' as the zone, and gives the
  six fields that the digits spell (docs/decisions.md 279).
  `ch_x509_object_arcs_read` takes an OBJECT IDENTIFIER's content as the
  other readers give it, and gives each arc, the first subidentifier
  split into two arcs as X.690 section 8.19.4 splits it. It writes one
  arc more than the content has subidentifiers and no more, takes a buffer
  of `oid->len + 1` arcs or more alone, and refuses a subidentifier past
  64 bits (docs/decisions.md 281). Each writes nothing when it
  refuses. Each call that gives an OBJECT IDENTIFIER,
  an attribute's value, an algorithm's parameters, a unique identifier
  or a registeredID holds that content to X.690. An OBJECT IDENTIFIER
  has one byte or more, and no subidentifier is cut or starts with the
  byte 0x80. A BIT STRING counts at most 7 unused bits, and none is
  set. A value of a universal type takes the form DER gives its type.
  A BOOLEAN, an INTEGER, an ENUMERATED, a NULL, a UTCTime, a
  GeneralizedTime, a UTF8String, a BMPString and a UniversalString each
  take their content rule too. No call returns a verdict
  about a certificate. A session calls the readers only through
  `webpki_values.c`, and through the checks of
  `x509_extension_check.h` that `webpki_cert.c` and `webpki_ext.c` call
  (INV-5, INV-91).
- **Mechanism.** Each call reads through `x509_der.c`'s readers and the
  bounds-checked `rbuf`. `ch_x509_fields_read` reads into a struct of
  its own and copies it to the caller's on success. `read_certificate`
  requires the outer SEQUENCE to fill the input, `read_tbs_tail` reads
  the unique identifiers and the extensions only under their versions
  and requires the TBSCertificate to end there, and `same_bytes`
  compares the two algorithm fields. Each list reader reads into
  storage of its own, and writes the item and the list's rest last.
  `ch_x509_integer_read` checks the content and the buffer before it
  writes. `integer_abs` then writes the complement of each byte plus 1
  for a value below zero, and the call moves the bytes past one leading
  byte of 0. `ch_x509_character_next`, in `x509_fields_text.c`, reads
  through `rbuf`. `utf8_forms` gives each UTF-8 form its least code
  point, so `read_utf8` refuses a character in a longer form, and
  `is_character` refuses a surrogate and a value above U+10FFFF.
  `x509_fields_values.c` reads each value into storage of its own and
  writes it to the caller's last, and `last_byte_ok` holds a KeyUsage's
  last byte to X.690 section 11.2. `read_authority_fields` reads each
  field of an authorityKeyIdentifier only where its tag comes next, and
  requires the value to end after the third. `x509_fields_content.c`
  holds the content rules in three calls: `x509_object_identifier_ok`,
  `x509_bit_string_ok` and `x509_value_ok`. `x509_value_ok` reads a
  string's characters through `ch_x509_character_next`.
  `x509_fields_time.c` gives the content back its tag and length and
  reads it with `webpki_read_anchor_time_fields`, so the date rules stay
  in `webpki_time.c`. It writes the caller's fields only after that
  reader took the Time. `x509_fields_arcs.c` holds the content to
  `x509_object_identifier_ok`, counts the arcs with a check of each
  subidentifier's width before each shift, and writes the arcs only
  after that count took every subidentifier.
- **Check.** *test + proof.* `bin/x509_fields_test` reads 10
  certificates that OpenSSL minted and compares each field, attribute,
  extension, GeneralName, key and key identifier with what the Python
  package `cryptography` read (`test/gen_x509_fields_vectors.py`). It cuts each certificate at
  every byte and adds a byte after it. `test/x509_fields_shapes.h`
  builds the least certificate of each version and one wrong field at a
  time, and `test/x509_fields_lists.h` holds each answer of the list
  readers. `test/x509_fields_integers.h` holds `ch_x509_integer_read`
  to C's own arithmetic on every content of one byte and of two, and at
  both sides of each bound. `test/x509_fields_characters.h` runs
  `ch_x509_character_next` over the UTF-8 of every character and over
  every string of three bytes, against an encoder of its own. The
  `x509_fields` harness proves six calls over any 80 bytes, the
  `x509_integer` harness the seventh over any 24 bytes, and the
  `x509_character` harness the eighth over any 6 bytes, with the one
  encoding of each character. `test/x509_fields_values.h` holds the
  three readers of extensions' values to each refusal, and every
  KeyUsage of up to two bytes of bits to an encoder of its own, and the
  `x509_values` harness proves them over any 10 bytes.
  `test/x509_fields_keys.h` holds the readers of a key and of the two
  key identifiers to each refusal, and the `x509_keys` harness proves
  them over any 12 bytes. `test/x509_fields_content.h` holds each
  content rule on both sides of its edge, through the readers that
  call it. The `x509_content` harness proves the three calls over any
  16 bytes, and the `x509_content_strings` harness proves the three
  string types over any 8 bytes, each against rules of its own. The
  four harnesses of the readers link a stub of the three calls
  (docs/verification.md). `test/x509_fields_times.h` holds
  `ch_x509_time_read` to the minted dates, to every month and day of 113
  years, to each clock field at its bound and to every byte in each
  place. The `x509_time_read` harness proves that the fields it gives
  are in range and are the content's digits, over any 16 bytes.
  `test/x509_fields_arcs.h` holds `ch_x509_object_arcs_read` to the arcs
  that six standards print, to every content of one byte and of two, to
  each edge of a subidentifier's bytes up to 64 bits and past them, and
  to the identifiers of the minted certificates. The
  `x509_object_arcs_read` harness proves its answers over any 11 bytes,
  and the `x509_object_arcs_values` harness its arcs over any 8.
- **Violation.** A PR takes bytes after a certificate or after a field,
  a field its version does not have, or an encoding that is not the
  shortest; gives an algorithm the signed bytes do not name; changes
  the caller's fields or list on a refusal; gives an INTEGER another
  sign or another absolute value than its content holds; gives a
  character that the string's bytes do not hold in their one form;
  takes an extension's value in a form that is not DER's one form;
  takes a value whose content X.690 forbids; gives a Time other
  fields than its digits spell; or gives an identifier other arcs than
  its subidentifiers. The 24 files
  `inv85-x509-fields-content-*` hold the last, such as
  `inv85-x509-fields-content-oid-padding-first-byte-alone`. The 16
  files `inv85-x509-fields-values-*` hold an extension's value, such as
  `inv85-x509-fields-values-key-usage-trailing-zero-taken`, and the 10
  files `inv85-x509-fields-keys-*` hold it for the key and the key
  identifiers, such as
  `inv85-x509-fields-keys-authority-serial-not-shortest-taken`.
  `inv85-x509-fields-bytes-after-the-certificate`,
  `inv85-x509-fields-algorithms-not-compared`,
  `inv85-x509-fields-extensions-in-any-version`,
  `inv85-x509-fields-unique-id-in-version-1`,
  `inv85-x509-fields-serial-not-shortest`,
  `inv85-x509-fields-refusal-writes-the-fields`,
  `inv85-x509-fields-sequence-with-bytes-after`,
  `inv85-x509-fields-list-without-a-pointer`,
  `inv85-x509-fields-empty-set-taken`,
  `inv85-x509-fields-attribute-with-bytes-after-the-value`,
  `inv85-x509-fields-general-name-of-any-tag`,
  `inv85-x509-fields-list-moved-by-a-refusal`,
  `inv85-x509-fields-integer-negated-without-the-one`,
  `inv85-x509-fields-integer-leading-zero-kept`,
  `inv85-x509-fields-integer-not-shortest-taken`,
  `inv85-x509-fields-integer-past-the-bound-taken`,
  `inv85-x509-fields-integer-buffer-one-byte-short-taken`,
  `inv85-x509-fields-integer-sign-not-reported`,
  `inv85-x509-fields-integer-refusal-writes-the-length`,
  `inv85-x509-fields-character-longer-form-taken`,
  `inv85-x509-fields-character-surrogate-taken`,
  `inv85-x509-fields-character-past-the-last-code-point`,
  `inv85-x509-fields-character-continuation-byte-not-checked`,
  `inv85-x509-fields-character-unknown-type-read-as-bytes`,
  `inv85-x509-fields-character-refusal-writes-the-character` and
  `inv85-x509-fields-character-cut-string-taken` and
  `inv85-x509-fields-read-without-the-comparison`,
  `inv85-x509-fields-time-refusal-writes`,
  `inv85-x509-fields-time-lengths-swapped`,
  `inv85-x509-fields-time-second-as-minute`,
  `inv85-x509-fields-time-walk-year-rule` and the six files
  `inv85-x509-fields-arcs-*`, such as
  `inv85-x509-fields-arcs-first-split`, each fail
  `bin/x509_fields_test`. The last makes `ch_x509_fields_read` read as
  `x509_fields_read_uncompared` does, which compares neither signature
  algorithm field (docs/decisions.md 265). The test checks the list
  readers first and stops when one fails. Each later check runs the
  library's loops over those readers, and
  `inv85-x509-fields-values-object-list-not-moved` held one of those
  loops for good. From 2026-12-05 to 2026-12-08 it kept one part of the
  nightly's test-invariants at its time limit.
- See [decisions: Engineering](decisions.md#engineering), entry 259.

### INV-86 — a server that asks for a client certificate connects no client it did not check, and reports one only after it proved its key

- **Claim.** A server asks its client for a certificate only where its
  configuration says so (docs/decisions.md 257). A server that asks
  names one arm. On the host arm, which a `TRUST=webpki` object alone
  holds, a server that requires a certificate reaches connected only
  after the client's chain verified against
  `ch_srv_cfg.client_anchors` at the session's instant. On the device
  arm, which every server object holds, it reaches connected only after
  a pin of `ch_srv_cfg.client_pins` named the key of the client's leaf,
  or the client's chain verified under `ch_srv_cfg.client_ca_key`.
  Outside `PROFILE=cnsa2` a pin is the SHA-256 of the leaf's
  SubjectPublicKeyInfo, and under it the leaf's whole ML-DSA-87 key.
  On both arms the client's
  CertificateVerify verified under the leaf's key. A server
  that asks and does not require also connects a client that answered
  with an empty list. `ch_client_auth` reports a client only for a
  connected session whose client passed both checks, and says what
  matched: an anchor, the CA key or a pin. A resumed
  handshake carries no certificate. So a server that requires one opens
  no ticket, a session that certified its client issues none, and a
  handshake that a ticket's PSK authenticates sends no request. A
  server on the host arm has an anchor and a clock. A server on the
  device arm has a CA key of its algorithm's length, pins, or both, and
  beside a CA key a buffer that holds the longest Certificate message
  the key admits. A server that asks for nothing sets no field of
  either arm and no buffer.
- **Mechanism.** `srv_client_auth.c` holds the handlers and the order
  of the flight, and the host arm. `srv_client_auth_device.c` holds the
  device arm, and `srv_client_auth_mldsa.c` holds it in the server of
  `PROFILE=cnsa2`. `srv_client_auth_asks` is the one test of whether a
  handshake asks, and `on_host_arm` the one test of the arm: the
  anchors name it. `srv_read_client_certificate` requires an empty
  certificate_request_context, hands a list to `verify_client_chain`,
  and answers `*presented` 1 only after that call returned `CH_OK`. On
  the host arm the call is `webpki_verify_client_chain`. On the device
  arm it is `srv_client_device_verify_chain`. That call frames the list
  through `x509_client_read_leaf` and returns a refusal of the reader
  before it compares a pin. It compares every pin with the hash of the
  leaf's SubjectPublicKeyInfo, and reads a pinned key through
  `x509_client_read_key`. Under the profile it reads the leaf's key
  through `x509_client_read_key` first, and compares every pin with that
  whole key. Where no pin names the key and a CA key is
  set, it calls `x509_verify_client_leaf`. With pins alone it refuses
  the leaf. `no_client_certificate` ends the
  handshake with certificate_required under `CH_CLIENT_AUTH_REQUIRED`,
  and otherwise empties the caller's buffer.
  `srv_read_client_certificate_verify` calls `verify_host_signature` or
  `srv_client_device_verify_signature`. Each holds the scheme to the
  leaf's key and verifies over the client's context string, and the
  device arm also refuses a scheme that its request did not list. Only
  then does the handler set `client_certified`.
  `ch_client_auth` reads the session's state before that field. Each
  driver reads the Certificate first, then the CertificateVerify when a
  certificate came, then the Finished: `client_authentication` in
  `srv_handshake.c` by call position, and `srv_tcp_nonblocking.c` and
  `srv_quic.c` through two steps of their tables. `tickets_on` in
  `srv_resume.c` answers 0 under `CH_CLIENT_AUTH_REQUIRED`, and
  `srv_send_new_session_ticket` sends none when `client_certified` is
  set. `srv_client_auth_config_ok` holds the configuration at every
  init call. It calls `srv_client_device_config_ok` for a server that
  sets a field of the device arm, and refuses anchors beside one.
  `srv_client_auth_clock_ok` requires a clock on the host arm alone.
- **Check.** *test + proof.* `bin/srv_client_auth_test` runs
  `ch_srv_accept` against a scripted client that presents the r2 corpus
  chain: the accepted handshake and its report under both modes, each
  refusal with its alert, the ticket rules and each configuration that
  init refuses. `bin/quic_loop_webpki` runs the QUIC driver against a
  scripted client the same way (`test/quic_loop_client_auth.h`), and
  `bin/webpki_loop_tcp_nonblocking` runs this tree's client against a
  server that asks (`test/webpki_loop_client_auth.h`). `test/e2e.sh`
  runs OpenSSL's `s_client` with P-256 and RSA client certificates
  against `bin/tlsserver_client_auth`. It runs the same client against
  `bin/tlsserver` on the device arm: under pins, under a CA key of each
  algorithm and under both, with the server's report of each client and
  the alert of each refusal. `bin/srv_client_device_test` runs
  `ch_srv_accept` on the device arm, in an object with no
  `TRUST=webpki`, against a scripted client with the chains of
  `test/x509_client_vectors.h`, which OpenSSL issued: a client under a
  CA key of each algorithm, under pins and under both, the report of
  each, each refusal with its alert, the ticket rules, and each
  configuration that init refuses, with the buffer at its bound and one
  byte under it. `bin/srv_quic_test` runs the QUIC driver of a
  server-only object the same way
  (`test/srv_quic_client_device_tests.h`). `bin/webpki_loop_tcp_nonblocking`
  and `bin/quic_loop_webpki` run this tree's client against a server on
  the device arm in a `TRUST=webpki` object
  (`test/webpki_loop_client_device.h`, `test/quic_loop_client_device.h`),
  and hold the rule that a server names one arm. The `srv_client_auth`
  harness proves the handlers over any message and any verdict of the
  calls they make, and `srv_client_auth_device` the device arm's calls
  the same way. Under the profile, `bin/srv_client_mldsa_test` holds each
  call of the arm on chains and signatures that the test-only signer
  makes, `bin/diff_srv_client_mldsa` holds its verdict on a list to
  `Spec/X509Client.lean`'s `verifyMldsa`, and `test/e2e.sh` runs
  `s_client` with ML-DSA-87 certificates against `bin/tlsserver_cnsa2`.
  The `srv_client_auth_mldsa` harness proves that arm's calls over stubs.
  In a host server, which takes an ML-DSA-87 key beside the other two
  (docs/decisions.md 297), `bin/srv_client_mldsa_host_test` holds each
  rule of that key at its boundary, `bin/diff_srv_client_mldsa_host`
  holds the verdict on a list to `verifyHost`, and the
  `srv_client_auth_device_host` harness proves the arm's calls under that
  object's defines. `test/e2e.sh` runs `s_client` and this tree's
  raw-mldsa client with ML-DSA-87 certificates against
  `bin/tlsserver_aes`.
  `bin/diff_x509_client` holds the device arm's verdict on
  a list, and what it reports, to `Spec/X509Client.lean`'s `verify`. The
  `srv_accept_client_auth`,
  `srv_tcp_nonblocking_client_auth` and `srv_quic_client_auth`
  harnesses prove each driver's order over stubs that count whose turn
  it is. The `srv_resume_client_auth` harness proves the two ticket
  rules, and `certverify_client`, `srv_message_certificate_request` and
  `peer_chain_keep_none` prove the calls the handlers make into other
  files (docs/verification.md). INV-5 holds the walk's own rules, the
  verifier's and the two readers'.
- **Violation.** A PR takes a client that a requiring server did not
  check, takes a chain or a signature that did not verify, reports a
  client early, resumes past the check, or lets a driver read a
  Finished where a Certificate or a CertificateVerify is pending.
  `inv86-client-auth-required-takes-no-certificate`,
  `inv86-client-auth-chain-refusal-ignored`,
  `inv86-client-auth-signature-unchecked`,
  `inv86-client-auth-scheme-unmatched`,
  `inv86-client-auth-verify-not-read`,
  `inv86-client-auth-context-unchecked`,
  `inv86-client-auth-reported-before-connected`,
  `inv86-client-auth-none-takes-anchors`,
  `inv86-client-auth-asks-with-no-clock`,
  `inv86-client-auth-buffer-left-stale`,
  `inv86-ticket-after-client-certificate`,
  `inv86-client-signs-the-server-context`,
  `inv86-certificate-request-carries-a-context` and
  `inv86-blocking-skips-the-certificate-verify` and
  `inv86-client-anchor-certificate-half` fail
  `bin/srv_client_auth_test`.
  `inv86-client-auth-asks-a-resumed-client`,
  `inv86-required-server-takes-a-ticket` and
  `inv86-tcp-nonblocking-skips-the-client-certificate` fail
  `bin/webpki_loop_tcp_nonblocking`.
  `inv86-quic-skips-the-client-certificate` and
  `inv86-quic-skips-the-certificate-verify` fail `bin/quic_loop_webpki`.
  `inv86-tcp-nonblocking-skips-the-certificate-verify` names a proof: the
  `srv_tcp_nonblocking_client_auth` harness fails on it.
  On the device arm, `inv86-device-unpinned-key-taken`,
  `inv86-device-chain-refusal-ignored`,
  `inv86-device-list-refusal-ignored`,
  `inv86-device-signature-unchecked`, `inv86-device-scheme-unmatched`,
  `inv86-device-scheme-unlisted`, `inv86-device-short-buffer-taken`,
  `inv86-device-reports-a-pin-for-a-chain` and
  `inv86-device-context-unchecked` fail `bin/srv_client_device_test`.
  `inv86-device-pin-keeps-the-chain` and `inv86-server-names-both-arms`
  fail `bin/webpki_loop_tcp_nonblocking`.
  `inv86-device-ca-key-asked-before-pins` fails `bin/diff_x509_client`.
  Under the profile, `inv86-mldsa-pin-compared-short`,
  `inv86-mldsa-unpinned-key-taken` and `inv86-mldsa-short-buffer-taken`
  fail `bin/srv_client_mldsa_test`, and
  `inv86-mldsa-ca-key-asked-before-pins` fails
  `bin/diff_srv_client_mldsa`. In a host server,
  `inv86-host-mldsa-ca-key-length-unchecked`,
  `inv86-host-mldsa-entry-cap-of-ecdsa`,
  `inv86-host-mldsa-scheme-unlisted-beside-pins`,
  `inv86-host-mldsa-leaf-scheme-ecdsa` and
  `inv86-host-mldsa-signature-unchecked` fail
  `bin/srv_client_mldsa_host_test`.
- See [decisions: Engineering](decisions.md#engineering), entries 257
  and 297.

### INV-87 — a client that a server asks for a certificate answers with one Certificate, which its Finished covers

- **Claim.** A client that took a server's CertificateRequest sends a
  Certificate before its Finished, in the same record or the same
  CRYPTO bytes (RFC 9846 §4.5.1). Where no slot of the client matches the
  request, the Certificate's context and certificate_list are empty, and
  INV-89 states the client that presents a chain. The Certificate
  enters the transcript, so the client Finished covers it (§4.5), while
  the application traffic secrets and the exporter secret take the
  transcript through the server Finished (§7.1). A client takes one
  request, after the EncryptedExtensions and before the server's
  Certificate, in a handshake that the server authenticates with a
  certificate.
- **Mechanism.** `hsa_server_auth` reads a request through
  `take_certificate_request`, which refuses a second one with
  unexpected_message, adds it to the transcript and sets
  `handshake_state.certificate_requested`. The blocking driver then
  reads the Certificate in the same call. The two non-blocking drivers
  read one message a call, so their `step_certificate` stays at the
  Certificate step after a call that took a request.
  `hsf_complete` derives the application secrets first through
  `hsf_derive_application`, then writes the Certificate through
  `hsa_write_empty_certificate`, which adds it to the transcript, and
  `hsf_write_finished` takes the hash again before the Finished.
  `hsf_read_finished` refuses a request in a PSK handshake and after the
  server's CertificateVerify.
- **Check.** *test + proof + model.* `bin/webpki_loop_tcp_nonblocking`
  and `bin/quic_loop_webpki` run this tree's client against this tree's
  server that asks: one that requires a certificate ends the handshake
  with certificate_required, and one that does not completes and issues
  its ticket. `bin/quic_loop_webpki` also hands the client a flight whose
  second request stands where the Certificate belongs, which it refuses
  with unexpected_message. The blocking driver reads a Certificate after a
  request, so it refuses a second one by its type. `test/e2e.sh` runs the pinned client against OpenSSL's
  `s_server` with `-verify` and with `-Verify`. `bin/handshake_sequence_test`
  holds the order to `Spec.Handshake`, whose
  `certificateRequest_at_most_one`, `psk_no_certificateRequest` and
  `pinned_certificateRequest_before_certificate` state it, and its
  alert table holds the refusals. The handshake_psk and handshake_pin
  harnesses prove the blocking driver over a request, and the
  quic_step and tcp_nonblocking harnesses each driver's step.
- **Violation.** A PR sends the Finished without the Certificate, leaves
  the Certificate out of the transcript or out of the Finished's hash,
  takes a second request, or moves a non-blocking driver past the
  Certificate step after a request. `inv87-client-certificate-not-sent`,
  `inv87-client-certificate-not-hashed` and
  `inv87-tcp-nonblocking-request-skips-the-certificate` fail
  `bin/webpki_loop_tcp_nonblocking`.
  `inv87-client-finished-over-stale-hash`,
  `inv87-quic-request-skips-the-certificate` and
  `inv87-client-takes-a-second-request` fail `bin/quic_loop_webpki`.
- See [decisions: Engineering](decisions.md#engineering), entry 257.

### INV-88 — a server that checks revocation lists connects no client whose path a list names, or that no list covers

- **Claim.** A server whose `ch_srv_cfg.client_crl_scope` is
  `CH_CRL_SCOPE_LEAF` or `CH_CRL_SCOPE_CHAIN` checks the path that the
  walk verified: the client's leaf, or each certificate of the path below
  the anchor. A CRL applies to a certificate when its issuer equals the
  certificate's issuer, its signature verifies under that issuer's key,
  and the session's instant lies between its thisUpdate and its
  nextUpdate (RFC 5280 §6.3.3). The server takes the client only when
  each checked certificate has a CRL that applies and no CRL that applies
  lists it. A listed certificate ends the handshake with
  certificate_revoked, and one that no CRL covers with
  certificate_unknown (RFC 9846 §6.2). The reader uses no CRL with a
  critical extension or a critical entry extension (RFC 5280 §5.2 and
  §5.3), no CRL without a nextUpdate, and no CRL whose two signature
  fields differ (§5.1.2.2). A configuration with CRLs and no scope, a
  scope with no CRL, or a CRL that the reader refuses, fails every init
  call. A client reads no CRL.
- **Mechanism.** `webpki_crl_read` in `src/webpki_crl.c` reads a CRL and
  refuses one this mode cannot apply. `webpki_check_client_crls` in
  `src/webpki_crl_check.c` reads back the path's certificates, and for
  each checked one reads each CRL, keeps those that `crl_applies`
  accepts, and looks the serial number up with `webpki_crl_lists`.
  `verify_client_chain` in `src/srv_client_auth.c` runs it after
  `webpki_verify_client_chain` accepted the chain, and
  `srv_client_auth_config_ok` holds the configuration's rule through
  `client_crls_ok` and `webpki_crls_ok`.
- **Check.** *test + proof.* `bin/webpki_crl_test` runs the reader over
  the CRLs of `test/webpki_crl_vectors.h`, which OpenSSL signed over the
  r2 chain: each row that breaks one rule is refused, and the check of
  the path answers each scope, a listed leaf and a listed intermediate,
  dates at both ends, a CRL of another signer and one of another issuer.
  `bin/srv_client_auth_test` runs whole handshakes against a server with
  CRLs, and refuses each configuration the rule names.
  `test/openssl-api.sh` runs `openssl s_client` with a listed and an
  unlisted certificate against a server of the OpenSSL API. The
  webpki_crl harness proves the reader's bounds and pointers, and the
  webpki_crl_check harness proves that CH_OK comes only after a CRL that
  verified covered each checked certificate and listed none.
- **Violation.** A PR takes a listed certificate, takes one that no CRL
  covers, applies a CRL without its signature, its dates or its issuer,
  uses a CRL with a critical extension, checks the leaf where the scope
  names the path, or skips the check. The `inv88-*` violations fail
  `bin/webpki_crl_test` or `bin/srv_client_auth_test`, and one that reads
  the path's issuers under the arm of a server's chain fails the
  webpki_crl_check harness.
- See [decisions: Engineering](decisions.md#engineering), entry 262.

### INV-89 — a client presents only a slot that the request names, and signs over the transcript through its own Certificate

- **Claim.** A client presents a chain only in answer to a
  CertificateRequest whose `signature_algorithms` names the scheme of a
  provisioned slot that its object holds, ecdsa_secp256r1_sha256 before
  rsa_pss_rsae_sha256 (RFC 9846 §4.4.2). A `TRUST=webpki` client holds
  both slots, and a raw or ca client the one of its `TRUST` value's
  algorithm (`srv_cfg_types.h`): under `PROFILE=cnsa2` that is the
  mldsa87 slot, which signs the content whole with an empty context. It
  sends that slot's chain as
  given, the leaf first, then a CertificateVerify signed with the slot's
  key over the transcript through that Certificate, with the client's
  context string (§4.5.2), then a Finished over both (§4.5.3). Where no
  slot matches, it sends the empty Certificate of INV-87. Every init
  call refuses a slot that holds part of its fields, a chain that a
  Certificate message cannot frame, key lengths of another scheme, a
  private key the scheme's signer refuses, and a non-blocking client
  whose sink and slots disagree. A TCP record of the flight carries at
  most 512 bytes of plaintext, or the peer's `record_size_limit` where
  that is less. A non-blocking driver stages the part of the flight
  that ends the Finished for its output call, so the session is
  connected only once the caller took the whole flight.
- **Mechanism.** `hca_config_ok` holds the slot and sink rules, and
  `webpki_cfg_ok`, a raw or ca client's `tlsi_config_ok` and
  `quic_config_ok`, and the server's `client_fields_unset` call it.
  `take_certificate_request` keeps the schemes the parser reports in
  `handshake_state.requested_schemes`, and `hsf_presented_scheme` asks
  `hca_select`. `hsf_present` writes the Certificate through the
  driver's writer, hashes the transcript, signs through
  `hca_write_certificate_verify`, and writes the Finished after it.
  `hsf_present_records` cuts the TCP flight into records under the
  handshake write key and marks the last one. The QUIC driver hands
  the first two messages to `on_crypto_out` and stages the Finished.
  `hca_certificate_head` sums the chain again before it writes the
  head, and a slot that changed after the init call fails the flight
  with internal_error before a byte of it is written.
- **Check.** *test + proof.* `bin/handshake_client_auth_test` holds the
  slot rule row by row, the scheme for each offer, the r2 Certificate
  rebuilt byte for byte, and each slot's CertificateVerify under the
  verifier a server runs. `bin/webpki_loop_tcp_nonblocking` and
  `bin/quic_loop_webpki` run this tree's client against this tree's
  server that requires a certificate, and require the server to report
  the client's anchor and key, a refusing sink to fail the client with
  internal_error, and each init to refuse a sink and a slot that
  disagree. `bin/handshake_client_auth_test` also cuts the flight under
  a peer limit of 64 bytes, and a head that does not fit refused with
  internal_error and no record. The hca, hca_chain and hca_head
  harnesses prove the slot rule's sums, the head's length field, the
  choice of scheme,
  and the CertificateVerify in every buffer, and hca_rsa, hca_ecdsa,
  hca_chain_rsa, hca_chain_ecdsa, hca_mldsa and hca_chain_mldsa prove the
  same in a raw client. `bin/cnsa2_test_mldsa`, `bin/cnsa2_test_ca_mldsa`
  and `bin/cnsa2_tcp_nonblocking_mldsa` hold the mldsa87 slot to a mock
  server that asks for it: the slot rule at each length's bound, the
  leaf and an ML-DSA-87 signature that verifies under the client's key,
  an empty Certificate for a request of other schemes and for an empty
  slot, a key the signer refuses, and the buffer of 4,635 bytes, with a
  buffer one byte shorter refused and each of its bytes zero. hca_mldsa
  also proves the wipes of rnd, of the content and of a refused buffer.
  `test/zig-consumer/unit_mutual.zig` holds the Zig API's mldsa87 slot
  in both clients.
  `bin/tcp_nonblocking_loop_test`, a raw-rsa client, and
  `bin/quic_loop_test`, a raw-ecdsa one, present their leaf to this
  tree's server under a pin and under the CA key, answer a request for
  the other algorithm with an empty Certificate, and refuse each slot
  that breaks the rule. `test/e2e.sh` runs the
  blocking client with a P-256 and an RSA client certificate against
  OpenSSL's `s_server -Verify`, and one under a root `s_server` lacks,
  which it refuses with unknown_ca. It runs the raw-ecdsa and raw-rsa
  clients the same way, `device-client-p256` and `device-client-rsa`,
  and the raw-mldsa and ca-mldsa clients against this tree's
  `PROFILE=cnsa2` server, under a pin and under the CA key, and against
  OpenSSL 3.5's.
- **Violation.** A PR signs with a slot the request did not offer, leaves a
  message of the flight out of the transcript, signs with the server's
  context string, takes a chain whose length passes its field or wraps
  its sum, sends a head it did not write, takes a key the signer
  refuses, drops the sink rule, drops a raw or ca client's slot check,
  answers every request with an empty Certificate, cuts
  records past the peer's limit, ignores a sink that refuses, pushes the
  last record instead of staging it, or hands QUIC's flight to another
  level. `inv89-client-select-ignores-offer`,
  `inv89-client-verify-server-context`,
  `inv89-client-certificate-length-unchecked`,
  `inv89-client-message-length-unchecked`,
  `inv89-client-head-refusal-ignored`, `inv89-client-key-test-skipped`
  and `inv89-client-records-ignore-peer-limit` fail
  `bin/handshake_client_auth_test`.
  `inv89-client-certificate-outside-transcript`,
  `inv89-client-sink-rule-dropped`, `inv89-client-sink-refusal-ignored`
  and `inv89-client-last-record-pushed` fail
  `bin/webpki_loop_tcp_nonblocking`, and `inv89-quic-client-wrong-level`
  fails `bin/quic_loop_webpki`. `inv89-device-client-slot-rule-dropped`
  and `inv89-device-client-select-ignores-rsa-offer` fail
  `bin/tcp_nonblocking_loop_test`, and
  `inv89-quic-device-client-slot-rule-dropped` and
  `inv89-quic-device-client-presents-nothing` fail `bin/quic_loop_test`.
- See [decisions: Engineering](decisions.md#engineering), entry 257.

### INV-90 — the extension check takes a value only in the notation of its RFC, under RFC 5280's rules on that value

- **Claim.** In an `X509_FIELDS=on` object,
  `ch_x509_extension_value_check` answers CH_OK for the value of a known
  extnID only when the value is its type's notation in DER, as RFC 5280,
  RFC 3779 or RFC 3820 writes it. Each SIZE (1..MAX) holds one item or
  more, each INTEGER (0..MAX) is not negative, each field comes in the
  order of its SEQUENCE, and the value fills its bytes. Six rules of RFC
  5280 §4.2 on one value hold too (docs/decisions.md 264): a keyUsage sets
  a bit, an authorityKeyIdentifier holds its issuer and its serial or
  neither, a policy appears once, anyPolicy takes only the two qualifiers
  of §4.2.1.4 and is never mapped, an iPAddress has the lengths of its
  extension, and a DistributionPoint holds a name or a cRLIssuer and no
  relative name beside two directoryNames. An extnID that the call does
  not know answers CH_OK. A NULL extension, and a NULL pointer under a
  length that is not 0, answer CH_EINVAL. The call writes nothing. A
  session calls its body, `x509_extension_value_ok`, only through
  `webpki_values.c` (INV-5, INV-91).
- **Mechanism.** `x509_extension_value_ok` finds the extnID in a table of
  21 and calls its check. The checks read through `rbuf` and through the
  readers of `x509_fields.h`, whose rules INV-85 states, and each loop
  ends at its list's end. `x509_extension_check.c` holds the table, the
  simplest values and the readers the other files share.
  `x509_extension_names.c` holds each GeneralName, the alternative names,
  the two access extensions, nameConstraints and the distribution points,
  and `x509_extension_or_address.c` an ORAddress.
  `x509_extension_policies.c` holds the policies and the mappings, and
  `x509_extension_resources.c` RFC 3779's two and proxyCertInfo.
- **Check.** *test + proof.* `bin/x509_fields_test` holds 160 values
  built by hand, in `test/x509_fields_extension_names.h` and
  `test/x509_fields_extension_values.h`, to the verdict of their RFC. It
  cuts each value that the call takes at every byte and adds a byte after
  it, and requires CH_OK for each extension of its 10 certificates.
  Nineteen harnesses prove the call's memory accesses and its results,
  each file over stubs of the readers below it: `x509_extension_table`
  for each of the 21 extnIDs, `x509_extension_unknown` for any other
  extnID of up to 9 bytes, and one or more harnesses for each other file
  (`docs/verification.md`, x509_extension_check). Each value is up to 12
  bytes, and an ORAddress up to 16.
- **Violation.** A PR takes a value of another type, a list of no item,
  a negative INTEGER where the notation says (0..MAX), fields out of
  order or bytes after a value, or drops one of the six rules. The 51
  files `inv90-extension-*` hold each check, such as
  `inv90-extension-key-usage-no-bit-taken`,
  `inv90-extension-point-neither-name-nor-issuer` and
  `inv90-extension-or-address-type-past-bound`. Each fails
  `bin/x509_fields_test`. Two more remove a length check that a read
  needs, which the content rules make true: `x509_extension_readers` and
  `x509_extension_reasons` each fail one of them.
- See [decisions: Engineering](decisions.md#engineering), entry 264.

### INV-91 — the walk accepts no path whose certificate holds a value that X.690 or RFC 5280's value rules refuse

- **Claim.** In a `TRUST=webpki` object, `webpki_verify_chain` and
  `webpki_verify_client_chain` return CH_OK only when each certificate of
  the path they report, the leaf first, passes `webpki_values_ok`: the
  answer that the parse of the certificate recorded is that check's. An
  anchor that carries its certificate ends a path only when that
  certificate passes it too. A refusal ends the walk with CH_EPROTO and
  bad_certificate, after every other rule of the walk admitted the path.
  The entries after the path stay unread (docs/decisions.md 265).
- **Mechanism.** `webpki_values_ok` reads one certificate through the
  readers of `x509_fields_read.h`: the fields, the attribute values of
  both Names, the subjectPublicKeyInfo and each Extension, whose value
  `x509_extension_value_ok` checks. INV-85 and INV-90 state their rules.
  It reads the fields with `x509_fields_read_uncompared`, which does not
  compare the two signature algorithm fields: the parse of a chain entry
  compares them, and decision 263 leaves the comparison out of the parse
  of an anchor's certificate. `anchor_certificate_admits` calls it last
  among an anchor's checks. For an entry of the list the parse gives the
  same answer in `webpki_cert.values`: `webpki_cert.c` holds both Names to
  `x509_extension_name`, and `webpki_ext.c` holds each extension's value
  to `x509_extension_value_ok`. The parse holds the fields, the key and
  the list to rules as strict as the check's. `webpki.c`'s walk sets
  `values_refused` when an entry it read answers
  `WEBPKI_VALUES_REFUSED`, and `accept_path` refuses the path for it.
- **Check.** *test + differential + proof.* `bin/webpki_chain_test` holds
  five corpus chains to their verdicts. Four carry one bad value: a
  leaf's certificatePolicies, a leaf's subject, an intermediate's
  cRLDistributionPoints and an anchor's inhibitAnyPolicy. The fifth puts
  the bad intermediate as an entry after the path, and the walk accepts
  it. `bin/webpki_cert_test` holds the parse's answer to
  `webpki_values_ok`'s on each corpus and capture entry, each mutant it
  accepts and each one-byte change of a corpus certificate that it
  accepts. `bin/x509_fields_test` changes one byte of each of its
  certificates for each refusal of `webpki_values_ok`. `Spec.Webpki`'s
  `verifyChain_ok` and `verifyClientChain_ok` prove that each certificate
  of an accepted path passes the check, which the model takes as
  `Config.valuesOk`. The differential passes the C's answer for each
  certificate of each case. The `webpki_values` harness proves the call's
  memory accesses and its contract over stubs of its five readers. The
  `webpki_chain` and `webpki_client_chain` harnesses prove that a walk
  that returns CH_OK parsed no entry whose answer was
  `WEBPKI_VALUES_REFUSED`. The `webpki_cert` harness proves that the
  parse answers `WEBPKI_VALUES_HOLD` only after it checked both Names,
  and the `webpki_ext` lines that the extensions move the answer only
  from HOLD to REFUSED.
- **Violation.** A PR skips the answer of a certificate of the path or
  the check of an anchor's certificate, drops a Name or the extensions
  from the parse's answer, drops one of the check's readers, or compares
  the signature fields in it. The 14 files `inv91-webpki-*` hold each,
  such as `inv91-webpki-path-values-leaf-alone`,
  `inv91-webpki-parse-values-known-alone` and
  `inv91-webpki-values-compared`. Each fails `bin/webpki_chain_test`,
  `bin/webpki_cert_test` or `bin/x509_fields_test`.
- See [decisions: Engineering](decisions.md#engineering), entry 265.

### INV-92 — the key check takes only a key of an algorithm that chapulin computes with, in its RFC's form

- **Claim.** In an `X509_FIELDS=on` object, `ch_x509_public_key_check`
  answers CH_OK only for a key of five algorithms, each in the form of
  its RFC (docs/decisions.md 266). An rsaEncryption key has NULL
  parameters and is one RSAPublicKey in DER, with a positive modulus and
  a positive exponent. An id-ecPublicKey key names secp256r1 or
  secp384r1, or secp521r1 in a host server object, and is a point of that
  curve in the uncompressed form, each coordinate below p. An id-Ed25519
  key has no parameters and 32 bytes, and an id-ml-dsa-87 key no
  parameters and 2592 bytes. A NULL key, and a NULL pointer under a
  length that is not 0, answer CH_EINVAL. The call writes nothing, and
  no session calls it. `ch_x509_rsa_public_key_read` answers CH_OK
  exactly where the check answers CH_OK for an rsaEncryption key, and
  then gives the content of the modulus and of the exponent inside the
  key (docs/decisions.md 276). A NULL pointer answers CH_EINVAL, and
  every answer but CH_OK writes nothing.
- **Mechanism.** `x509_public_key_check.c` compares the algorithm and
  the parameters with their encodings through `ct_memeq_public`. It reads
  an RSAPublicKey through `rbuf` and `x509_der.c`'s readers, and holds
  each INTEGER to `x509_value_ok` (INV-85). It hands each point to the
  code that computes on its curve: `p256_ecdh_point_valid`,
  `p384_wide_point_decode` and `p521_ecdh_point_valid`. Only a host
  server object compiles the P-521 arm. The RSA reader runs the check's
  own `rsa_key_ok` into ranges on its frame, and copies them to the
  caller's only after the key passed.
- **Check.** *test + proof.* `bin/x509_fields_test`, a `ROLE=both`
  object, holds the key of each minted certificate to CH_OK, and the
  same key one byte short to CH_EPROTO. It takes each curve's generator,
  and refuses it off the curve, with a coordinate at p, in the
  compressed form, one byte longer or shorter and under another curve's
  name. It refuses each change of an RSAPublicKey that the RFCs forbid,
  and holds Ed25519 and ML-DSA-87 keys to their lengths.
  `bin/x509_fields_test_client`, a client's object, refuses the P-521
  generator. The binary holds the RSA reader to the check's answer for
  each key that it builds, and reads each minted RSA key's modulus and
  exponent. The harness `x509_public_key_check` proves the call's
  memory accesses and its answers over stubs of the three curves' checks,
  and the harness `x509_rsa_public_key_read` proves the reader's answers
  and ranges over the real content rules (`docs/verification.md`,
  x509_public_key_check).
- **Violation.** A PR takes a key of another algorithm or curve, a key
  of the wrong length, a compressed point, a point off its curve, an
  rsaEncryption key without NULL parameters, or an RSA INTEGER that is
  not DER or not positive. The 16 files `inv92-public-key-*` hold each
  check, such as `inv92-public-key-p384-off-curve-taken`,
  `inv92-public-key-rsa-negative-taken` and
  `inv92-public-key-unknown-algorithm-taken`. Each fails
  `bin/x509_fields_test`. A PR that makes the RSA reader write on a
  refusal, take another algorithm, take a NULL buffer or give the exponent
  as the modulus fails it too: the four files `inv92-rsa-key-read-*`.
- See [decisions: Engineering](decisions.md#engineering), entry 266.

### INV-93 — a session reports the scheme of its peer's CertificateVerify only after the signature verified

- **Claim.** In a `TRUST=webpki` object, `ch_peer_scheme` answers the
  SignatureScheme of the peer's CertificateVerify, a `CH_SCHEME_` value,
  only once that signature verified under the leaf's key
  (docs/decisions.md 282). A client's session reports the server's
  scheme, and a server's session that asked for a certificate reports its
  client's. The call answers 0 before that, after a CertificateVerify
  that the session refused, and in a session that a PSK authenticated.
- **Mechanism.** `check_certificate_verify` in `handshake_auth.c` and
  `srv_read_client_certificate_verify` in `srv_client_auth.c` write
  `peer_scheme` after the scheme matched the leaf's key and the signature
  verified, and before the transcript takes the message. Each init call
  writes zero to the whole session, so a session that resumes writes no
  scheme. `handshake_message.h` holds each `CH_SCHEME_` value equal to
  the `SIGALG_` value that the handshake compares, at compile time.
- **Check.** *test.* `bin/webpki_auth_test` runs each vector through
  `hsa_server_auth`. The session of an accepted row holds its scheme, one
  row for each of the three, and the session of a refused row holds 0,
  each row whose scheme its leaf cannot produce among them.
  `bin/srv_client_auth_test` reads the client's P-256 scheme after a
  presented chain. It reads 0 for a signature that failed, for a scheme
  that the leaf cannot produce and for a client that presented none.
  `bin/webpki_loop_tcp_nonblocking` reads the server's scheme after a
  full handshake and 0 after one that resumed, and `bin/quic_loop_webpki`
  reads each end's scheme of the other. `bin/webpki_session_test` holds
  the call to its field.
- **Violation.** A PR writes the scheme before the session checked it,
  never writes it, or reads another field.
  `inv93-peer-scheme-before-signature`,
  `inv93-peer-scheme-before-leaf-check` and
  `inv93-peer-scheme-not-written` fail `bin/webpki_auth_test`.
  `inv93-client-scheme-before-signature` and
  `inv93-client-scheme-not-written` fail `bin/srv_client_auth_test`.
  `inv93-peer-scheme-reads-the-group` fails `bin/webpki_session_test`.
- See [decisions: Engineering](decisions.md#engineering), entry 282.

### INV-94 — a QUIC seal never takes a packet number its space already sealed

- **Claim.** `ch_quic_seal` and `ch_quic_seal_close` refuse a packet
  number below the next number of its packet number space, and a number
  of 2^62 or more. A refusal returns `CH_EINVAL` and writes nothing. So
  no two packets of one space go out under the same number, and no key
  seals two packets under one nonce, the IV XOR the number (RFC 9000
  §12.3, RFC 9001 §5.3, docs/decisions.md 316).
- **Mechanism.** `ch_quic.next_pn` holds the next number of each space,
  indexed by the `CH_LEVEL_` value. `seal_at_level` in `quic.c` checks
  the number with `pn_unused` before it seals, and writes `pn + 1` after
  a seal that returned `CH_OK`. Init writes zero to the whole session.
  `ch_quic_initial_keys`, `ch_quic_switch_version` and
  `ch_quic_key_update` do not write the field, because none of them
  starts a new space.
- **Check.** *test.* `test/quic_pn_tests.h` in `bin/quic_driver_test`
  seals a number twice, a smaller number, 2^62 - 1, 2^62 and
  `UINT64_MAX`, and requires that a refusal writes nothing and counts no
  packet. It holds the Initial space across a second
  `ch_quic_initial_keys`, the Handshake space apart from the Initial
  one, and `ch_quic_seal_close` to the same rule.
  `test/quic_loop_version.h` refuses a 1-RTT number again after a key
  update.
- **Violation.** A PR drops the check, keeps the next number where it
  was, or admits 2^62. `inv94-quic-seal-reuses-packet-number`,
  `inv94-quic-seal-keeps-next-packet-number` and
  `inv94-quic-seal-takes-packet-number-limit` fail
  `bin/quic_driver_test`.
- See [decisions: Engineering](decisions.md#engineering), entry 316.

## Timing

### INV-16 — constant time where secrets flow

- **Claim.** No branch and no memory index depends on a secret, and no
  instruction the compiler emits for one does either. Comparisons on
  secret data go through `ct_memeq`, selects through branchless masks.
  Variable time is allowed only where every input is public, stated at
  the call site — P-256 and RSA verify, the HRR-magic compare in
  handshake_parser.c and the ALPN name compare in
  handshake_parser_ee.c.
  That second half is why `ct.h` builds widening products out of 16x16
  pieces on every architecture, unless the build asserts
  `CH_NATIVE_WIDEMUL` for a part whose own widening multiply is
  constant-time. No architecture macro carries that claim, so the header
  names no architecture: the header records why, and the Makefile passes
  the flag for host test binaries only, filtering it out of the packaged
  object. A Cortex-M3 ran 35 variable-time products before and runs none
  in poly1305, mlkem_poly or x25519 now, under clang and under the Arm
  GNU gcc alike: gcc fused eight of them back until the rework in ct.h
  and x25519.c removed the two forms it rewrote
  ([#106](https://github.com/c4milo/chapulin/issues/106)). sha3 holds
  none either: its round is written out lane by lane, which left no
  `% 5` over Keccak's lane counters in it (decision 98).
  The decomposition is also what makes every other proof describe the
  target: those formulas verify the single-multiply form, and
  `proof/ctwidemul_harness.c` proves the two forms compute the same
  product at 8-bit operands, the widest bound whose formula converges.
  The x25519 ladder proofs rest on a product bound instead, and
  `proof/x25519_mul_ct_harness.c` proves it on the decomposition at the
  ladder's full operand range.
  The wide X25519 field multiplies on a different instruction, the
  64x64->128 multiply. `ct.h` defines that multiply for a host object
  alone, where the session's `CH_CPU_CONSTANT_TIME_MULTIPLY` bit states
  it with the 32x32 one, and `widemul.h` runs the field for a session
  with the bit alone. `test/widemul-builds.sh` checks in `make check`
  that a unit outside a host object cannot call it (decisions 52 and 89).
  A host object computes ChaCha20 on NEON or SSE2 in every session, with
  the operations the portable loop uses, adds, exclusive-ors and fixed
  rotations on every lane, so the path asks for no statement and no bit
  picks it. `chacha20_vector.h` refuses a build for a target with neither
  instruction set or a big-endian one, and `test/chacha-builds.sh`
  checks both refusals, that a host object's `chacha20_xor` calls the
  path, and that a device object's calls none (decisions 82 and 89). On
  x86-64 a session whose caller set `CH_CPU_AVX2` computes the keystream
  on `chacha20_avx2.c`'s kernel, the same operations in 256-bit vectors,
  which states no timing either (decision 90), and one whose caller set
  `CH_CPU_AVX512_IFMA` on `chacha20_avx512.c`'s, the same operations in
  512-bit vectors with VPROLD's fixed rotations, which states none
  either (decision 121). On arm64 a session whose caller set
  `CH_CPU_SVE2` computes it on `chacha20_sve2.c`'s copy of the 128-bit
  path, whose XAR is an exclusive-or and a fixed rotation on every lane,
  which states no timing either (decision 242). Beside the EOR3 bit and
  without the SHA-3 bit, that bit also runs the secret streams of the
  three Keccak states on SVE2's XAR and BCAX, an exclusive-or with a fixed
  rotation and an AND with a complement and an exclusive-or, on every lane
  (INV-69, decision 359).
  A host object's vector Poly1305 multiplies on NEON's UMULL and UMLAL or
  SSE2's PMULUDQ, so it runs only for a session whose caller set
  `CH_CPU_CONSTANT_TIME_MULTIPLY`, which states that every widening
  multiply the session runs, scalar or vector, takes a time that does not
  depend on its operands. `poly1305_vector.h` turns the path on only
  where `CH_CPU_RUNTIME` and ct.h's `CH_WIDEMUL_NATIVE` meet, which is a
  host object's native copy, so `CH_CT_WIDEMUL` turns it off with the
  scalar multiply, and a device object on `WIDEMUL=native` never holds
  it. `test/widemul-builds.sh` checks that `poly1305_native.c` calls the
  path and that `poly1305.c` under its own names does not, and
  `test/chacha-builds.sh` that a device object's `poly1305.c` calls none
  (decisions 83 and 89). On x86-64 a session whose caller set
  `CH_CPU_AVX2` beside the multiply bit absorbs a record's or a packet's
  ciphertext of 512 bytes or more on `poly1305_avx2.c`'s kernel, the same
  operations on VPMULUDQ in four lanes, which the multiply bit's statement
  covers. `widemul.h`'s `widemul_poly1305_avx2` asks for both bits, the
  kernel sits in the native copy alone, and `test/chacha-builds.sh`
  checks that only that copy calls it, on x86-64 alone (decision 110).
  A session whose caller set `CH_CPU_AVX512_IFMA` beside the multiply bit
  absorbs it on `poly1305_ifma.c`'s kernel instead, on AVX-512 IFMA's
  VPMADD52LUQ and VPMADD52HUQ in eight lanes: the multiply bit's
  statement covers their 52-bit products, and `CH_CPU_AVX512_IFMA` states
  presence alone. `widemul_poly1305_ifma` asks for both bits, the kernel
  sits in the native copy alone, and `test/chacha-builds.sh` checks that
  only that copy calls it, on x86-64 alone (decision 121).
  Under `CH_CT_WIDEMUL` the native copy holds neither kernel, so
  `poly1305.h` declares neither update and `widemul.h` calls neither.
  `test/chacha-builds.sh` checks that `aead.c` then compiles and calls
  neither.
  A host object holds both multiplies, and the caller's
  `CH_CPU_CONSTANT_TIME_MULTIPLY` bit in `ch_cfg.cpu` picks one for each
  operation of a session (decisions 87 and 89). `poly1305.c`,
  `mlkem_poly.c` and `rsa_sign.c` each compile under their own names on
  the decomposition, as a `WIDEMUL=decomposed` device object compiles
  them, and again as a native copy, `<file>_native.c`, on the native
  multiply, scalar and vector.
  `widemul_of_cpu` gives `WIDEMUL_CONSTANT_TIME` for a `ch_cfg.cpu` that
  holds the bit and `WIDEMUL_NOT_STATED` for any other value, the 0 a
  wiped record direction holds included. `widemul_answer` gives a session
  the answer of its own `ch_cfg.cpu`, and a record direction and a QUIC
  packet call carry the session's value and ask the same function.
  `widemul.h` runs the native copy for `WIDEMUL_CONSTANT_TIME` alone,
  with one branch per operation on that answer, so every other byte runs
  the decomposition. `ct.h` refuses
  `CH_NATIVE_WIDEMUL` in a host object and a native copy outside one.
  `x25519.c` has no native copy: X25519's second copy in a host object is
  `x25519_wide.c`'s field, which the same answer picks, so a session with
  the bit runs X25519 on the 64x64->128 multiply and one without it on
  the 16-word field over the decomposition. P-256 has no native copy
  either: `p256_field.c`, `p256_scalar.c` and `p256_point.c` compile
  under their own names alone, and the second copy is the wide files,
  `p256_wide_field.c`, `p256_wide_scalar.c`, `p256_wide_point.c` and
  `p256_wide_mul.c`, four words of 64 bits on the same 64x64->128
  multiply (decision 94). The same answer picks them, at the point's five
  entries and the scalar's two that multiply. A device object holds one
  multiply, the one its `WIDEMUL` value names, the 16-word field and
  `chacha20.c`'s loop; no host object takes that variable, and no object
  takes `X25519` or `CHACHA`.
- **Mechanism.** Constant-time construction; ChaCha20/Poly1305/x25519
  have no table lookups by design. The one table a secret picks from, a
  host object's multiples of the P-256 generator, is read whole: every
  entry of a row, in a fixed order, with the entry kept by mask
  (decision 94).
- **Check.** Semgrep-structural (`inv-16-no-variable-time-compare`) bans
  memcmp/strcmp in library sources, with handshake_parser.c and
  handshake_parser_ee.c allowlisted for their public-data compares — the
  allowlist is file-wide, so review holds the line on any new compare
  added to either file; `make timing` (Welch's
  t-test) gives statistical evidence.
  `inv-16-p256-wide-no-subscript-by-digit` refuses a subscript by a
  digit's index in `p256_wide_mul.c`, the one file that reads the table
  of multiples of G and the eight multiples of a peer's point. A read by
  index gives the right value in the same time and with one branch
  fewer, so no vector, proof, branch count or t-test sees it, and the
  address it loads names bits of a nonce to the cache.
  `inv16-p256-wide-table-read-by-index` and
  `inv16-p256-wide-multiple-read-by-index` make that edit, and the rule
  catches both. `make timing` runs the same t-test over a key generation,
  a key exchange and a signature on the wide P-256 files
  (`bin/timing_p256_wide`), which a scan that passes over the entries a
  digit does not name fails.
  `make lint-p256-wide` holds the form of the wide P-256 files' two
  carry steps that each compiler reads (`tools/p256-wide-carry.py`): the
  overflow builtins under clang, and under gcc two intrinsics for x86-64
  and a 128-bit sum for any other machine. gcc expands a builtin to an
  add and a jump on the add's carry, a word's, and removes the jump only
  where its if-conversion passes run, so at `-Og` the wide files held 73
  such jumps on the builtins, and no check here counts those files'
  branches under a 64-bit gcc (decision 94). Every value is the same on
  each form, so no test binary sees which one gcc read.
  `inv16-p256-wide-gcc-reads-the-builtins` and
  `inv16-p256-wide-gcc-x86-64-reads-the-builtins` hand gcc the builtins,
  and the lint catches both. What each form computes is held apart from
  which one a compiler reads: `bin/p256_equiv_test` runs the form its
  compiler picks, `bin/p256_equiv_test_sum` the sums,
  `bin/p256_equiv_test_builtin` the builtins, and
  `test/docker-aes-runtime-qemu.sh p256-equiv` the intrinsics as gcc
  compiles them for x86-64 and the sums as it compiles them for arm64,
  each under qemu. Five `p256-wide-carry-*` violations break one form
  each.
  `inv-16-p256-wide-no-borrow-from-zero` refuses the borrow of a
  subtraction from a constant zero in the wide P-256 files: on the
  builtins, gcc 13.3 and 15.2 for x86-64 compiled that borrow to a jump
  on the value subtracted, a word of a coordinate, at `-O2`, where the
  passes run. gcc reads the builtins no more, and the rule stays for a
  build that names them (decision 94).
  `inv16-p256-wide-zero-mask-borrows-from-zero` and
  `inv16-p256-wide-neg-borrows-from-zero` write the two routines that
  did, and the rule catches both.
  Semgrep cannot know a buffer is secret — the real guards remain
  construction and the t-test.
  Those two see source text and one host's timing, and neither can see
  what the compiler emits, which is the gap this invariant was missing:
  KyberSlash and the Cortex-M3 multiply are both instruction selection,
  not source. Two build-time checks close it, each over every source a
  secret passes through (`CODEGEN_SRCS` in the Makefile;
  `lint-codegen-partition` holds every library source in that list or
  in `WIDEMUL_PUBLIC`, the public-key and certificate sources that
  multiply over bytes the peer sent in the clear, and never in both).
  `lint-wide-multiply` compiles for Cortex-M3, mips32r2 and rv32imac
  under the pinned clang, and `lint-wide-multiply-gcc` under the gcc
  each CI lane ships, and counts per file the widening multiplies, and
  apart from them the divisions and the division runtime calls, each
  opcode matched as a prefix so `umullne` counts as `umull`. Every file
  holds a recorded ceiling of each count. The multiply ceilings are zero
  except, under the mips gcc at `-O2`, the two `madd` poly1305's block
  gets on 16-bit
  operands ([#122](https://github.com/c4milo/chapulin/issues/122)). The
  division ceilings (`DIVIDE_CEILING`) are zero except tls_write.c's two
  divisions of public lengths (decisions 72, 138 and 156). A division by
  a secret is the KyberSlash class of leak: the divider's time depends
  on its operands. `inv16-mlkem-compress-modulo-divides` divides each
  coefficient of ML-KEM's compression by q, read from a volatile object,
  and the division count of every spec rises.
  `inv16-mlkem-compress-kyberslash-quotient` divides by the constant q,
  which clang writes as a multiply by the reciprocal, so the multiply
  count rises; the Arm gcc at `-Os` writes `udiv`, which the m3 job's
  division count holds.
  The same pass counts the conditional branches — `b<cond>`, `cbz`,
  `cbnz`, the table branches and the IT instruction on arm; `beq`,
  `bne` and the compare-with-zero forms on mips; the six base branches
  and the compressed pair on rv32 — in the arithmetic files
  under the record layer (`BRANCH_SRCS`) and holds each at a ceiling
  measured per compiler (`BRANCH_CEILING`). Those ceilings are not
  zero: ct_memeq's loop and ct_wipe's three loops, the block loops,
  x25519's ladder, Keccak's round and lane counters and softmul's fixed
  32 and 64 iterations all branch on public counts, and the count cannot
  tell those from a
  branch on a word. What it holds is that no count grows. What the
  ceilings record is a choice each compiler made: the compare-carries
  in `ct_widemul_opaque` and the sign masks in `cswap` and
  `poly1305_final` are branch-free in C, and every compiler in the
  table lowers them to a predicated instruction, `sltu` or a shift —
  until this count, nothing held it to that
  ([#141](https://github.com/c4milo/chapulin/issues/141)).
  `inv16-poly1305-final-sign-branch` writes the final select as an
  `if` on the last word's sign and the count rises by one under all
  eight specs; `inv16-widemul-s-sign-branch` writes `ct_widemul_s` as
  the unsigned product with two corrections, each an `if` on an
  operand's sign, which clang for the 32-bit targets lowers to a mask
  and every gcc lowers to two branches in x25519, so the gcc lint sees
  it. `base64.c` holds a count of zero on every spec, because
  `base64_class` reads each character of a key file (docs/decisions.md
  131). `inv16-base64-class-branches` writes two of its range masks as
  an `if` chain, and the count rises. `pem.c`'s body loop branches on the
  class that `base64_class` gives, never on the byte. Every class outside
  the alphabet is above 63, so each of its tests answers the same for all
  64 alphabet characters. Its first loop compared the byte with `-`, CR,
  LF and `=`. clang wrote those four tests as one compare at 44, which
  sent `+` apart from the other 63 characters. gcc kept a chain of
  equalities. A count cannot tell that branch from the loop's others, so
  `pem.c` is not in `BRANCH_SRCS`. Semgrep-structural
  (`inv-16-pem-body-class`) holds the source instead. `body_loop` takes a
  byte from `rb_u8` only as `base64_class`'s argument. Neither
  `body_loop` nor `base64_step` compares a value with a character
  constant. `inv16-pem-body-compares-character` writes the byte's tests
  back, and `make lint-invariants` catches it. In a host object,
  `ch_p256_key_from_pem` computes the key's point under the multiply
  answer that its `cpu` value gives (docs/decisions.md 131). It runs the
  wide P-256 files under `CH_CPU_CONSTANT_TIME_MULTIPLY`, and the files
  under their own names without it. bin/pem_files_host counts the calls
  into each copy, and `inv16-pem-key-multiply-ignores-cpu` fails it.
  The same pass counts each file's calls to the compiler runtime's 64-bit
  shift routines, `__ashldi3`, `__lshrdi3` and `__ashrdi3`, and holds each
  count at `SHIFT_CALL_CEILING`, which is zero for a file it does not
  name. gcc at `-Os` for mips32 and riscv32 emits those calls, and
  libgcc's routines branch on the distance, in code neither other count
  compiles. Thirteen calls stay under those compilers, each on a loop
  counter or on a byte's position in its lane
  ([porting](porting.md#the-shift-routines-gcc-calls-at--os)).
  `quic_pn_decode` called `__ashldi3` with `8 * pn_len`, and RFC 9001
  §9.5 makes `pn_len` a secret; it builds its window from byte masks
  now. `inv16-quic-pn-window-64bit-shift` writes the 64-bit shift back,
  and quic_packet.c goes one over its ceiling in the mips lane.
  quic_packet.c is in the branch count too, for the masks it builds from
  the secrets §9.5 names. clang for rv32imac wrote `quic_pn_read`'s choice
  by `byte_in_use`'s mask as a branch on the sign of `i - pn_len`, so
  `byte_in_use` reads its borrow back from a volatile object first, and
  `inv16-quic-byte-in-use-bit-known` drops that read: the three 32-bit
  clang counts rise.
  A mask is no protection by itself. `ct_widemul_s` was the unsigned
  product with two masks of the operands' sign bits, and clang for
  x86-64 wrote the mask of a row's word in x25519's `mul` as a jump on
  that word's sign. `mlk_poly_frommsg` built each coefficient as a mask
  of a message bit and 1665, and the same compiler wrote that as a jump
  on the bit. A host object runs both, and no spec compiled either file
  for a 64-bit target (decision 125). `ct_widemul_s` now reads no sign
  bit by itself: it is the signed ladder of Hacker's Delight, with each
  high half sign-extended. `mlk_poly_frommsg` reads the bit back from a
  volatile object before it builds the mask. The two 64-bit specs below
  compile `x25519.c` and `mlkem_poly.c` as a host object does
  (`x25519.c@host`, `mlkem_poly.c@host`), and hold their branches at 8
  and 56 on arm64 and 12 and 59 on x86-64, each a loop over a public
  count or a test of two addresses. `inv16-widemul-s-sign-mask` puts the
  two masks back and `inv16-mlkem-frommsg-bit-known` drops the volatile
  read, and the x86-64 spec's count rises by one for the first and by
  ten for the second.
  No spec above can compile `x25519_wide.c`, because none of their
  targets has `unsigned __int128`, so two 64-bit specs compile it and
  the rest of `WIDE64_CEILING` and `WIDE64_REBUILT`: arm64 and x86-64
  under the pinned clang, with the host object's define. They compile
  as a host object is compiled, hosted and at `-O2`, where every other
  spec compiles freestanding at `-Os` as a firmware tree does: until
  decision 126 these two did too, and their counts were of code no host
  object held. The same decision gave them a host object's copies of
  the files the 32-bit specs compile (`WIDE64_HOST_COPIES`), from `ct.c`
  to `sha512.c`, which no spec had compiled for a 64-bit
  target. A host object compiles `sha512_compress_blocks.c` where a
  device object compiles `sha512_compress.c` (decision 127), so the
  first is in `WIDE64_CEILING` and the second has no copy. The
  Makefile's comment above `WIDE64_SPECS` says how each
  branch was read, by the instruction that sets its flags and where the
  values that instruction reads come from, and what each entry's
  branches read. They hold `x25519_wide.c`'s
  divisions and 128-bit runtime calls at zero and its conditional
  branches at 8 on arm64 and 9 on x86-64: the ladder's steps, a count of
  squarings, the test of whether a caller passed a point, which reads an
  address, and the loops of the key generation in
  `x25519_wide_edwards.h` over its 64 digits, its 32 rows, the eight
  entries of a row and, on x86-64, its four doublings (decision 148).
  `inv16-x25519-wide-cswap-branch` writes that field's `cswap` as an
  `if` on the scalar bit and both counts rise by two.
  `inv16-x25519-wide-table-scan-skips-unselected` makes the scan of a
  row pass over the entries a digit does not name,
  `inv16-x25519-wide-negation-branch` negates an entry under an `if` on
  the digit's sign, and `inv16-x25519-wide-equal-mask-not-volatile`
  builds the scan's mask without the volatile read, after which clang
  for x86-64 jumps on each comparison of the digit with an entry's
  number. Each count rises past its ceiling. The Semgrep rule
  `inv-16-x25519-wide-no-subscript-by-digit` refuses a read of the table
  at an index the digit gives, which `inv16-x25519-wide-table-read-by-index`
  writes. No gcc spec
  measures the file: no CI lane runs a 64-bit gcc through
  `lint-wide-multiply-gcc`. The same two specs compile
  `chacha20_vector.c`, whose intrinsics no 32-bit spec targets, and hold
  its conditional branches at 40 on arm64 and 26 on x86-64, all loop
  control over public counts or tests of the byte count. CBMC cannot
  read an intrinsic, so `bin/chacha20_equiv_test` holds that path's
  output to `chacha20.c`'s; four `chacha-vector-*` violations break its
  last partial row, its counter, one lane's XOR and its order of writes,
  and the test catches each. They compile `chacha20_avx2.c` as well,
  and hold it at 31 on x86-64 and at 0 on arm64, where it has no body.
  They compile `poly1305_vector.c`'s native copy too, and hold its
  conditional branches at 4 on each, the contract check at its entry and
  its group loop, all on the byte count; its multiplies are the ones the
  caller's multiply bit states, so the count leaves them out. Under its
  own names the file has no body, and the count holds that at 0.
  `bin/poly1305_equiv_test` holds its
  accumulator to `poly1305.c`'s, and six `poly1305-vector-*` violations
  break its powers, its carries, its lanes, its contract and its word
  bounds, and the test catches each.
  The same two specs compile the wide P-256 files, and hold their
  divisions and 128-bit runtime calls at zero and their conditional
  branches at 0 in `p256_wide_field.c` and `p256_wide_scalar.c`, 3 in
  `p256_wide_inverse.c`, 3 in `p256_wide_point.c`, 14 in
  `p256_wide_mul.c` and 0 in
  `p256_wide_table.c` and `p256_wide_wipe.c`: loop control over a public
  count, the two public tests of a peer's point, whether a caller asked
  for Y, the test for a scalar's top window, which reads the window's
  number, the test of a bit's position against 255, which reads the
  window's number and a loop counter, and the test that ends
  `p256_wide_inverse_public`'s rounds, which reads a value computed from
  a verifier's s (decision 116).
  `inv16-p256-wide-table-scan-skips-unselected` and
  `inv16-p256-wide-multiple-scan-skips-unselected` each make one of the
  two scans pass over the entries a digit does not name, and the
  x86-64 spec's count of `p256_wide_mul.c` rises past its 13 for each.
  The arm64 spec's rises for the second and falls for the first,
  where clang writes the skip as a comparison of the scan's index with
  the digit and drops a vector loop's branches: a count that falls is
  no sign that a file got safer.
  `inv16-p256-wide-double-branches-on-infinity` writes the doubling's
  masked move for the point at infinity as an `if` on Z1's zero mask,
  and the count of `p256_wide_point.c` rises past its 3. CBMC reads these files, so they have
  harnesses of their own
  (docs/verification.md, "p256_wide"), and `bin/p256_equiv_test` holds
  every routine to the 32-bit files on the same inputs.
  They compile `rsa_mont64.c` as well, RSA's Montgomery arithmetic on
  64-bit words, and hold its conditional branches at 97 on arm64 and
  132 on x86-64: loop control over word counts, byte counts, the
  doublings `rsa_mont64_modulus_init` counts from its bits argument and
  the squarings, the tests of a count's low bits that clang adds to a
  loop it runs two words a pass, the tests of a byte length's low three
  bits that the byte moves make (decision 209), and the `CH_ASSERT`s on
  public lengths.
  `inv16-rsa-mont64-subtract-branch` writes the subtraction that ends a
  multiplication as an `if`, and `inv16-rsa-crt-difference-branch` the
  step that adds the modulus back to a difference; both counts rise
  under each.
  They compile `rsa_mont64_blocks.c` on arm64, the one spec whose object
  holds it, and hold its conditional branches at 21. Seven are in
  `rsa_mont64_blocks_reduce`, the last subtraction of a multiplication
  in blocks, which RSA signing runs on values the private key decides
  (decision 209). It keeps a - m or a under a mask that it reads back
  through a volatile pointer.
  `inv16-rsa-mont64-blocks-reduce-select-branch` writes that select as
  an `if` on the mask, the pinned clang writes a `cbnz` on the mask, and
  the count rises to 22. The count does not hold the read-back.
  `inv16-rsa-mont64-blocks-reduce-mask-not-read-back` uses the mask as
  it computed it, and the pinned clang and Apple clang 21 then keep
  their counts: they compare the mask with zero, pick the address of
  one of the two arrays with a `csel`, and load each word from it, an
  address the borrow decides. So a Semgrep rule,
  `inv-16-rsa-blocks-last-subtraction`, refuses five things in that
  function: an `if`, a conditional expression, a statement that leaves
  a loop, a mask taken straight from `blocks_mask_of_bit`, and an end
  that does not write zero through the pointer. `lint-invariants`
  catches the mutant. The function's code was read at `-O2` under the
  pinned clang 23 and Apple clang 21 for arm64, and under gcc 13.3 for
  arm64 in a build that names `RSA_MONT64_BLOCKS=1`. Each loads the
  mask from its stack slot and writes each word with `and`, `bic` and
  `orr`, or under gcc with `eor`, `and` and `eor`. Each branch reads the
  word count, a loop's counter or the addresses of the two arrays.
  They compile `rsa_sign64.c` too, the signer on those words, and hold
  its conditional branches at 41 on arm64 and 39 on x86-64: loop control
  over the table's entries, the exponents' digits, the four squarings
  and the words, the `CH_ASSERT`s on public lengths, the key test's on
  the modulus's length and two of its bits, those of `rsa_sign.c`'s
  encoder, which it compiles, and one on whether the signature passed
  its check, which the caller sees as the return value.
  The count does not hold the read of the table by itself. A read that
  stops at the entry it wants compiles to the same counts. And the
  first form of `table_select`, which used each mask as it computed it,
  compiled under clang for x86-64 to a comparison of the entry's
  position with the digit and a branch on it, and the ceiling for that
  spec then, 29, was recorded from that build (decision 95). So a Semgrep
  rule, `inv-16-rsa-table-read`, refuses five things: a subscript of the
  table that is no constant and no loop counter; an `if`, a conditional
  expression or a statement that leaves a loop inside `table_select`; a
  mask there that is taken straight from `mask_of_bit` and not read back
  through the volatile pointer; a `table_select` that does not end by
  writing zero through that pointer; and a write to its output that is
  not the select of an entry under its mask, or a call there to anything
  but `mask_of_bit`, which INV-17 gives the reason for.
  `inv16-rsa-sign64-table-read-by-index` copies the one entry the digit
  names, `inv16-rsa-sign64-table-read-stops-early` leaves the scan at
  it, `inv16-rsa-sign64-table-mask-not-hidden` uses each mask as it
  computed it, with no pointer, and
  `inv16-rsa-sign64-table-mask-not-read-back` writes the mask through
  the pointer and uses the value it computed, and `lint-invariants`
  catches each. `bin/timing_rsa_sign64`, which `make
  timing` runs, times the read under an exponent of zero bytes against
  random ones. The conditional branches of both files were read in the
  assembly of nine builds, and each depends on a length, a counter, a
  `CH_ASSERT` or a verdict the caller sees: the pinned clang 23 at `-Os`
  and at `-O2` for arm64 and x86-64, Apple clang 21 at `-O2` for both,
  gcc 13.3 at `-O2` for both and clang 18 at `-O2` for arm64. A build
  outside that list is held by the rule and by the counts of the two
  specs. Two older violations invert
  the dispatch that picks a signer for a session,
  `inv16-widemul-dispatch-rsa-pss-sign-inverted` and
  `inv16-widemul-dispatch-rsa-sp1-inverted`, and a third the dispatch of
  the key test, `inv16-widemul-dispatch-rsa-key-ok-inverted`, which would
  multiply a key's primes on the native multiply in a session that did
  not state it. `bin/widemul_runtime_test`, which counts the calls into
  each signer, catches all three.
  `lint-runtime-symbols` builds for rv32ic, where
  there is no multiplier at all, and holds per file the runtime-library
  calls it may make — `softmul.c` supplies constant-time `__mulsi3` and
  `__muldi3` so the library's branching ones are never linked, and the
  gate asserts it still defines them; the rv32ic gcc spec holds
  `softmul.c` at zero calls to `__muldi3`, because gcc at `-Os` once
  emitted one from inside `__muldi3` itself. Both clang lints stop on a
  clang or llvm-nm at another version than the pin before they count
  anything (`REQUIRE_PINNED`), because a catch script runs each one alone,
  without `lint-toolchain`; `test/pinned-checkers.sh` hands them older and
  newer stand-ins. Twenty-five of the `inv16-*` violations
  in `test/violations/` prove each detection catches its mutant, among
  them `inv16-mul128-outside-host-object`, which defines `ct.h`'s
  64x64->128 multiply outside a host object and which
  `test/widemul-builds.sh` catches, and
  `inv16-wide-multiply-takes-unpinned-clang`,
  `inv16-runtime-symbols-takes-unpinned-clang` and
  `inv16-runtime-symbols-takes-unpinned-llvm-nm`, which drop those version
  checks. Five
  of them catch only under a gcc gate: `inv16-widemul-mid-widened` and
  `inv16-widemul-s-sign-branch` under `lint-wide-multiply-gcc`'s Arm
  gcc, `inv16-widemul-compare-carries` and
  `inv16-quic-pn-window-64bit-shift` in the mips lane, and
  `inv16-softmul-mask-as-negate` in the riscv32 lane. Both count
  instructions; neither checks an answer. `make
  ct-widemul-check` (in `check-slow`) runs the unit, ML-KEM and
  Wycheproof vectors over the decomposition itself, which every other
  host binary compiles out, and `make test-invariants` requires it to
  fail on a dropped carry in either recombination and on a narrowed
  `ct_widemul_opaque` operand.
  A host object's native copies hold branch ceilings of their own under
  the two 64-bit specs, read against the file under its own names, which
  keeps the ceilings above. No 32-bit spec compiles a copy, because a
  host object targets arm64 or x86-64.
  `test/widemul-builds.sh`, in `make check`, requires that file to
  compile to the same assembly with the host object's define as without
  it, `ct.h`'s two refusals, the vector Poly1305 in `poly1305_native.c`
  alone, and the Makefile's and `build.zig`'s lists and refusals: the
  copies, the wide X25519 field and the vector ChaCha20's two files for a
  host object alone, no `WIDEMUL` value for one, and no `X25519` or
  `CHACHA` value for any object.
  `bin/widemul_runtime_test` counts the calls into
  each copy: the native copies alone under the constant-time answer, the
  decomposition alone under every other byte, and it holds
  `widemul_answer`, and the two AEAD entries that take a `ch_cfg.cpu`, to
  the multiply bit alone, at the bit by itself and beside every other
  bit. The host loop binaries count
  each end's calls over whole handshakes, so a record direction, a
  packet or a signature that does not carry the answer its session's
  `ch_cfg.cpu` gives shows as a call into the other copy.
  `lint-trust-separation` admits the native copies, the wide field, the
  wide P-256 files and the vector ChaCha20's files in the host rows
  alone. Fifty-eight `INV-16`
  violations break those rules: each dispatcher inverted, the answer read
  from another bit or from none, the answer dropped at each init call and
  at each layer that passes it, each `ct.h` refusal, the copies, the wide
  field and the vector ChaCha20 the Makefile lists, the `WIDEMUL` value a
  host object refuses and the `X25519` and `CHACHA` values every object
  refuses, and each is caught. Two more, `inv16-aead-seal-cpu-drops-avx2`
  and `inv16-aead-open-cpu-drops-avx2`, make an AEAD entry hand its
  ChaCha20 no `ch_cfg.cpu`; only an x86-64 binary can tell, and
  `bin/x86_kernels_test` catches both (docs/verification.md, "The x86-64
  kernels").
  A host object holds SHA-256 on the CPU's SHA-256 instructions,
  `sha256_hw.c`, beside `sha256.c`: FEAT_SHA256 on arm64, and the SHA
  extensions with SSSE3 and SSE4.1 on x86-64. An arm64 host object with
  `SUITE=aesgcm` holds SHA-384 and SHA-512 on FEAT_SHA512's
  instructions, `sha512_hw.c`, beside `sha512.c` (decision 93). A hash
  reads HMAC keys and traffic secrets, so each hash's instructions run
  only for a session whose caller set that hash's bit,
  `CH_CPU_CONSTANT_TIME_SHA256` or `CH_CPU_CONSTANT_TIME_SHA512`, which
  states that they take a time that does not depend on their operands in
  the mode the session's thread runs in. `sha256.h`'s
  `sha256_on_instructions` and `sha512.h`'s `sha512_on_instructions`
  each read one bit, and `hkdf.h`'s `hash_on_instructions` reads the bit
  of the hash a call's `hash_len` names. The entries that end
  `sha256.h`, `sha512.h`, `hkdf.h` and `keysched.h` each take the
  session's `ch_cfg.cpu` first and branch once on one of the three, and
  `hkdf_hw.c` and `keysched_hw.c` are those files compiled once more
  with their hash calls on the instructions (`hash_hw.h`). A session
  that states one hash's instructions runs the other hash on the
  portable code. `sha512_hw.c`'s target attribute turns on FEAT_SHA3's
  four instructions beside FEAT_SHA512's, a compiler writes them for an
  exclusive OR in plain C, and the SHA-512 bit does not name them, so
  the file computes no exclusive OR and its object holds none of the
  four. A call that takes no value runs no hash instruction in any
  object: its SHA-256 runs `sha256.c` and its SHA-384 `sha512.c`. In a
  host object `sha512.c` compresses on `sha512_compress_blocks.c`, plain
  C that every session runs with no bit, because its operations are
  64-bit adds, rotates, shifts and logic, it reads no table, and its
  three conditional branches under each 64-bit spec, and the nine of
  `sha512.c`'s first arm, test a length or a count (decision 127,
  INV-50). `inv16-sha512-compress-blocks-store-branches-on-word` writes a
  schedule word only where it differs from the word it replaces, and the
  branch count catches it under both specs. Neither file on the
  instructions reads a table with a secret index, and both
  branch on lengths alone: the two 64-bit specs hold `sha256_hw.c`'s
  conditional branches at 6 on arm64 and 10 on x86-64, `sha512_hw.c`'s
  at 17 on arm64 and 13 on x86-64, where it is `sha512.c`'s first arm
  compiled once more, the HKDF copy's at 19 and the key schedule copy's
  at 0, and each branch was read by the instruction that sets its
  flags.
  `bin/hash_runtime_test` and `bin/hash_runtime_exporter_test` count the
  calls into each path of each hash under 257 `ch_cfg.cpu` values, and
  `test/hash-builds.sh` holds each hash's instructions to its file and
  each copy's calls to the `_hw` names, for x86-64 and arm64 under the
  pinned clang (docs/verification.md, "The hash instructions").
  `p256_sign_hedged_cpu`, which a host object's server signs through,
  and `p256_sign_cpu` hand the session's value to each HMAC of the
  nonce (decisions 102 and 153). A server hands its value to the SHA-256 of its
  CertificateVerify signed content (decision 145), and to the SHA-256
  of each ClientHello's frozen digest (decision 149). It hands its value
  to the HMAC of each HelloRetryRequest cookie that it mints or opens,
  which the `srv_cookie_host` and `srv_cookie_cnsa2` proofs hold
  (decision 334). `rsa_pss_verify_cpu` and both RSA-PSS signers hand
  their caller's value to MGF1's hashes and to H' or H, which the
  `rsa_host` and `rsa_pss_encode_host` proofs hold. `rsa_pss_verify`, which
  takes no value, runs them on `sha256.c` (decision 334). A `TRUST=webpki`
  client hands its value to the hash
  of its configuration and to the binding of each ticket it receives or
  presents (decision 132). The binding's key is the ticket's PSK.
  `ed25519_sign`, the signer of `ch_jws_sign`'s EdDSA, hands its
  caller's value to its three SHA-512 hashes, which read the seed
  (decision 330).
  A `dnssec.h` hash keeps the value of its init call. Each update and
  its final run on the path that the value names, which the
  `dnssec_hash` proof holds (docs/verification.md, "dnssec_hash").
  `ch_pbkdf2_hmac_sha256` and `ch_tls_server_end_point` hand their
  caller's value to each hash they run, which the `pbkdf2` and
  `x509_end_point` proofs hold (decision 330).
  A session hands its value to the hash of each certificate's signed
  bytes: in a `TRUST=webpki` walk through `webpki_verify_signed`, and in
  a server's check of a client's chain through `x509.c`'s copies. The
  `webpki_sigalg_host`, `x509_client` and `srv_client_auth_device_host`
  proofs hold the value at each call. Each copy of `x509.c` hands the
  value to the verifier of each signature, which the three
  `x509_verify_one` proofs hold (decision 334). A session hands its
  value to the digest of each CertificateVerify's content, in either
  direction, to the SHA-256 of each key that a pin compares, and to the
  SHA-256 of a raw or ca ticket's trust (decision 334).
  `bin/hash_runtime_handshake_test` holds every SHA-2 and SHA-3 call of
  five whole handshakes to the path that the value names, the callers
  included (decisions 334 and 339).
  Sixty-one violations break those rules.
  `inv16-sha256-instructions-without-bit` inverts the SHA-256 predicate
  and `inv16-sha256-reads-sha512-bit` reads another hash's bit;
  `inv16-hkdf-extract-entry-inverted` and
  `inv16-ks-exporter-entry-inverted` each invert one entry,
  `inv16-record-keys-direction-under-every-bit` keys a record direction
  under a value with every bit, `inv16-p256-sign-nonce-on-portable`
  and `inv16-p256-sign-hedged-nonce-on-portable` each hand a nonce's
  HMACs 0 in place of the session's value,
  `inv16-srv-signed-content-on-portable` hashes the signed content on
  `sha256.c`, `inv16-srv-client-hello-digest-on-portable` computes
  the frozen digest on `sha256.c`,
  `inv16-srv-cookie-mac-on-portable` runs a cookie's HMAC on `sha256.c`,
  and `inv16-ed25519-sign-final-on-portable` ends each hash of
  `ed25519_sign` on `sha512.c`. The counting tests catch those eleven.
  `inv16-srv-cookie-cnsa2-mac-on-portable` runs the HMAC of a
  `PROFILE=cnsa2` server's cookie on `sha512.c`, and the
  srv_cookie_cnsa2 harness catches it (decision 334).
  Six break the RSA-PSS calls (decision 334).
  `inv16-rsa-pss-verify-hashes-ignore-cpu` hands the decode 0 in place
  of the caller's value, `inv16-rsa-pss-sign-encode-ignores-cpu` does
  the same to the encoding of both signers, and
  `inv16-rsa-pss-sign-ladder-ignores-cpu` to the ladder alone.
  `inv16-rsa-pss-verify-plain-on-instructions` runs the hashes of
  `rsa_pss_verify`, which takes no value, on the instructions.
  `bin/hash_runtime_test` catches those four.
  `inv16-rsa-pss-verify-mgf1-ignores-cpu` and
  `inv16-rsa-pss-sign-mgf1-ignores-cpu` each leave MGF1 alone on
  `sha256.c`, and the rsa_host and rsa_pss_encode_host harnesses catch
  them.
  Five break the hashes of a certificate's signed bytes (decision 334).
  `inv16-webpki-signed-bytes-on-portable` and
  `inv16-x509-signed-bytes-on-portable` each run one on `sha256.c`, and
  the counting tests catch them.
  `inv16-webpki-signed-bytes-sha384-ignores-cpu` hands a SHA-384 update
  0, `inv16-x509-client-chain-drops-cpu` hands the P-256 copy 0, and
  `inv16-srv-client-chain-drops-cpu` hands the chain call 0. The
  webpki_sigalg_host, x509_client and srv_client_auth_device_host
  harnesses catch those three.
  `inv16-x509-verify-one-ecdsa-ignores-cpu`,
  `inv16-x509-verify-one-rsa-ignores-cpu` and
  `inv16-x509-verify-one-mldsa-ignores-cpu` each hand a copy's verifier
  0, and the x509_verify_one harness of the copy catches it.
  Four break the digest of a CertificateVerify's content (decision 334).
  `inv16-certificate-verify-content-on-portable` and
  `inv16-certificate-verify-content-sha384-on-portable` each run one
  hash on the portable code, and
  `inv16-certificate-verify-content-drops-cpu` and
  `inv16-client-certificate-verify-content-drops-cpu` each hand one
  direction's content 0. `bin/hash_runtime_test` catches the four.
  Seven break the hash of a key that a pin compares (decision 334).
  `inv16-x509-client-read-leaf-on-portable` and
  `inv16-x509-client-read-leaf-drops-cpu` each leave the hash of a
  client's leaf key on `sha256.c`, and
  `bin/hash_runtime_exporter_test` catches them.
  `inv16-srv-device-read-leaf-drops-cpu` hands that reader 0, and the
  srv_client_auth_device_host harness catches it.
  `inv16-webpki-spki-pin-on-portable` and
  `inv16-webpki-spki-pin-drops-cpu` do the same to the hash of a pin
  compare, and the webpki_pin_host harness catches them.
  `inv16-webpki-client-spki-hash-on-portable` and
  `inv16-webpki-client-spki-hash-drops-cpu` do the same to the walk's
  hash of a client's leaf key, and the webpki_client_chain_host harness
  catches them.
  Four break the hash of a raw or ca ticket's trust (decision 334).
  `inv16-ticket-trust-final-on-portable` ends that hash on `sha256.c`,
  `inv16-ticket-trust-holds-drops-cpu` hands the check 0, and
  `inv16-ticket-trust-psk-drops-cpu` and
  `inv16-ticket-trust-pin-drops-cpu` each hand one hash of
  `ticket_trust` 0. The hspost_trust_host harness catches the four.
  Five hand a hash 0 at its caller, and
  `bin/hash_runtime_handshake_test` catches them.
  `inv16-srv-retry-cookie-mint-drops-cpu` and
  `inv16-srv-retry-cookie-open-drops-cpu` do it to the cookie of a
  HelloRetryRequest, `inv16-webpki-certificate-verify-caller-drops-cpu`
  to a webpki client's check of its server's signature,
  `inv16-client-certificate-verify-signer-drops-cpu` to a client's own
  signature, and `inv16-srv-client-certificate-verify-drops-cpu` to a
  server's check of its client's signature.
  `inv16-p256-sign-nonce-midstates-stale` keeps the HMAC midstates of an
  old K in the nonce generator, and the RFC 6979 vectors of
  `bin/p256_sign_test` catch it (decision 147).
  `inv16-sha512-instructions-without-bit`,
  `inv16-sha512-reads-sha256-bit` and
  `inv16-sha512-update-entry-inverted` do the same to `sha512.h`, and
  `inv16-sha384-call-follows-sha256-bit` answers for a SHA-384 call with
  the SHA-256 bit. The counting tests catch those four built for arm64,
  under `qemu-aarch64`, so each has one verdict on every machine.
  `inv16-hash-copy-final-on-portable` and
  `inv16-hash-copy-sha384-final-on-portable` each leave one of a copy's
  hash calls on the portable code, and
  `inv16-sha256-hw-without-target` and `inv16-sha512-hw-without-target`
  each drop a file's target attribute, and
  `inv16-sha512-hw-runs-sha3-instruction` computes a round's sum through
  FEAT_SHA3's EOR3; `test/hash-builds.sh` catches the five.
  `inv16-webpki-object-without-sha512-hw` leaves `sha512_hw.c` out of
  a host `TRUST=webpki` object whose walk calls it, and
  `lint-trust-separation` catches it.
  `inv16-transcript-hashed-under-every-bit` hashes a client's first
  message under a value with every bit, which no count sees, and the
  qemu lane's `x86-loops` part catches it on a CPU model without the SHA
  extensions.
  `sha256-hw-round-constant-off-by-one` and
  `sha512-hw-round-constant-off-by-one` each change one constant, and
  `bin/sha2_equiv_test` catches them under `qemu-x86_64` and
  `qemu-aarch64`, whose `max` models have the instructions on every
  host. `sha512-hw-length-high-word-zero` writes zero as the upper word
  of the length in `sha512_hw.c`'s arm64 arm, which no message under
  2^61 bytes reads, and the binary catches it under `qemu-aarch64` from
  a context that starts at such a byte count.
  Ten more break the ticket's calls.
  `inv16-webpki-ticket-hash-on-portable`,
  `inv16-webpki-ticket-binding-on-portable` and
  `inv16-webpki-resumption-hash-on-portable` each leave a call of
  `webpki_ticket.c` on `sha256.c`, and `bin/hash_runtime_test` catches
  them. `inv16-webpki-ticket-final-on-portable` ends a host object's
  hash on `sha256.c`, and the webpki_ticket_host harness catches it.
  `inv16-quic-token-tag-on-portable` leaves the HMAC of a Retry token's
  tag on `sha256.c` in a host object, and the quic_token_host harness
  catches it (decision 330).
  `inv16-webpki-connect-ticket-hash-without-session-cpu`,
  `inv16-webpki-record-init-ticket-hash-without-session-cpu`,
  `inv16-quic-ticket-hash-without-session-cpu` and
  `inv16-webpki-received-ticket-binding-on-portable` each hand a call 0
  in place of the session's value. The values that
  `test/webpki_ticket_count.c` records catch them.
  `inv16-quic-webpki-cpu-after-resumption` checks the value after the
  web PKI rules in `quic_config_ok`, and the `quic_config_webpki_suite`
  harness catches it. `inv16-webpki-cpu-after-resumption` does the same
  in `tlsi_config_ok`. The row of test/webpki_ticket_rows.h that
  presents a ticket under a refused value catches it in
  bin/webpki_session_host.
  No x86-64 CPU this tree targets has SHA-512 instructions. There a
  host object with `SUITE=aesgcm` holds `sha512_avx2.c`, SHA-512's
  compression function with its message schedule in 256-bit registers,
  and `sha512_hw.c` as `sha512.c`'s first arm over it, and
  `sha512_on_instructions` reads `CH_CPU_AVX2` (decision 128). That bit
  says the CPU has AVX2 and states no timing, as for
  `chacha20_avx2.c`: the kernel's instructions are adds, rotates,
  shifts, bitwise logic and byte shuffles by constant masks, it reads
  the round constants at indices the round number fixes, and its three
  conditional branches under the x86-64 spec test the block count and
  two loop counts. Its target attribute names AVX2 alone, so no BMI1
  or BMI2 instruction, which the bit does not state, is in its object.
  `bin/hash_runtime_test` counts the calls into each path under 257
  values and `bin/x86_kernels_test` every compression call a row sends
  to the kernel under 65. Two violations break those rules.
  `inv16-sha512-avx2-entry-reads-sha512-bit` reads arm64's bit on
  x86-64, which no x86-64 session's value holds, so no call runs the
  kernel, and `bin/x86_kernels_test` catches it under `qemu-x86_64`.
  `inv16-sha512-avx2-runs-bmi2` turns BMI1 and BMI2 on for the kernel's
  functions, and `test/hash-builds.sh` finds RORX in its object.
  An arm64 host object that clang compiled holds Keccak-f[1600] on
  FEAT_SHA3's four instructions, `sha3_hw.c`, beside `sha3.c`
  (`keccak_hw.h`, decision 99). ML-KEM hashes its secret seeds, so those
  instructions run only for a session whose caller set
  `CH_CPU_CONSTANT_TIME_SHA3`. `sha3.h`'s `sha3_on_instructions` reads
  that bit, and the entries that end `sha3.h` take the session's
  `ch_cfg.cpu` first and branch once on it. `mlkem.c`, its AVX2 copy and
  `mlkem_sample.c` hand the value to those entries at each SHA-3 and
  SHAKE call, and `mlkem.h`'s calls take it first (decision 339). ML-DSA-87's
  hashes take it through `mldsa_poly.h`'s `mld_absorb` and
  `mld_squeeze`, and `bin/mldsa_runtime_test`, built with clang for
  arm64 in the qemu lane's `keccak` part, counts each SHAKE call on each
  path under every value (decision 173). `sha3_hw.c` reads
  no table with a secret index and branches on lengths, positions in a
  block and the rate alone: the arm64 spec holds its conditional branches
  at 72, and each branch was read by the instruction that sets its flags.
  In an arm64 object another compiler built, the file defines nothing and
  the bit picks nothing. For x86-64 `sha3_hw.c` is `sha3.c` compiled once
  more under
  `target("bmi,bmi2")`, with `sha3_andn.h`'s form of the permutation,
  whose chi is ANDN, a BMI1 instruction, and whose rotations are RORX, a
  BMI2 one. `sha3_on_instructions` picks it where the value holds both
  `CH_CPU_BMI1` and `CH_CPU_BMI2_ADX`, so ML-DSA-87's hashes, ML-KEM's
  and a caller's own SHA-3 run there (decisions 217 and 339).
  `bin/hash_runtime_test` and `bin/x86_kernels_test` count the SHA-3
  calls on each path under each value, the second also that ML-KEM's
  three session calls send calls to the copy exactly where the value
  holds both bits, and `bin/mldsa_runtime_test` counts each SHAKE
  call.
  `test/hash-builds.sh` requires ANDN and RORX and no NOT in the x86-64
  copy, and no BMI1 or BMI2 instruction in `sha3.c`. The qemu lane's
  `sha3-bmi` part runs ML-DSA-87's vectors on the copy under both bits,
  and under one of them on a model without the other's instructions,
  where they must pass. `inv16-sha3-bmi-copy-without-bmi1` and
  `inv16-sha3-bmi-copy-without-bmi2-adx` each drop one bit from the
  predicate, and that part catches both. `test/hash-builds.sh` holds FEAT_SHA3's
  instructions to `sha3_hw.c`, and requires `mlkem.c`, `mlkem_sample.c`
  and, on x86-64, `mlkem_avx2.c` to call both each SHA-3 entry and its
  `_hw` name, for arm64 and x86-64 under the pinned clang. The qemu lane builds the two loops
  with clang for arm64 and runs them on cortex-a72, which has no
  FEAT_SHA3: the rows without the bit pass, and the rows with it die of
  SIGILL. Two violations break those rules.
  `inv16-sha3-hw-absorb-not-renamed` drops one of `keccak_hw.h`'s
  renames, and `test/hash-builds.sh` catches it.
  `inv16-sha3-instructions-without-bit` inverts the predicate, and the
  qemu lane's `arm64-loops` part catches it on cortex-a72.
  `bin/hash_runtime_test` runs ML-KEM-768's three calls under every value
  and requires each SHA-3 call on the path the value names
  (`test/hash_runtime_mlkem.h`), and `bin/mlkem_hw_equiv_test` counts
  the same calls at both ranks. Six violations hand one of ML-KEM's
  SHA-3 calls 0: `inv16-mlkem-g-on-portable`, `inv16-mlkem-h-on-portable`,
  `inv16-mlkem-j-squeeze-on-portable`,
  `inv16-mlkem-noise-draw-on-portable` and
  `inv16-mlkem-sampler-squeeze-on-portable` fail `bin/hash_runtime_test`,
  and `inv16-mlkem-matrix-entry-on-portable` fails it in the qemu lane's
  `sha3-bmi` part, because an arm64 session with the bit samples on the
  three Keccak states (decisions 339 and 343). Three hand an ML-KEM call 0 at its
  caller: `inv16-mlkem-client-keygen-drops-cpu`,
  `inv16-mlkem-client-decaps-drops-cpu` and
  `inv16-mlkem-server-encaps-drops-cpu`. `bin/hash_runtime_handshake_test`
  catches the three.
- **Violation.** A PR compares a binder or tag with memcmp because
  the linker size looked better.
- See [decisions: Cryptography](decisions.md#cryptography).

### INV-60 — no secret decides a branch or an address in the code a host object runs under the taint lane

- **Claim.** In a host object, compiled at `-O2` as `make lib` compiles
  it, no conditional jump and no memory address depends on a secret in
  the operations `bin/ct_taint_test` runs, under each `ch_cfg.cpu` value
  that picks another path on the machine. The secrets are each private
  key and its CRT integers, each key-exchange scalar and seed, each
  nonce input, salt and noise, each traffic key and HMAC key, each
  plaintext, each byte of a key file, and an ML-DSA-87 key's seed, K,
  s1, s2 and t0 with the rnd and the message of its signature. The
  operations are X25519 on
  both fields, P-256 key generation and ECDH, both P-256 signers, both
  RSA-PSS signers, ML-KEM-768 key generation, encapsulation and
  decapsulation, ML-DSA-87 key generation and signing (decisions 191
  and 325), ChaCha20-Poly1305
  and AES-GCM under a traffic key, HMAC,
  HKDF and the key schedule over SHA-256 and SHA-384, SHA-256, SHA-384,
  SHA-512, SHA3-256, SHA3-512 and SHAKE256 on secret input, `ct_memeq`,
  and `base64_class` over a key file. A value stops being secret only at
  a `CT_DECLASSIFY` call in the library, directly or through
  `ct_memeq_public`, or at a `CT_PUBLIC` call in the test. Each call
  states why the value is public: a verdict the caller sees, or a value
  the protocol publishes.
- **Mechanism.** The method of ctgrind and TIMECOP, which BoringSSL's
  `constant_time_test` and libsodium use. The test marks each secret
  undefined with Valgrind's `VALGRIND_MAKE_MEM_UNDEFINED`, and Memcheck
  follows the undefined bits through every instruction the compiler
  wrote. It reports each conditional jump whose condition, and each load
  or store whose address, holds an undefined bit. A select by mask or by
  a conditional move is no report: Memcheck carries the bits through it.
  `ct.h`'s `CT_DECLASSIFY` and `test/ct_taint.h`'s marks expand to
  nothing without `-DCH_CT_TAINT`, and the Makefile refuses that define
  for every build but the test binary, so no library object holds a
  client request. No Valgrind suppression file exists.
- **What it misses.** One execution of each case, on the inputs the case
  gives: a branch that only another input takes is not seen. One
  compiler's code per run, at the machine's instruction set: the arm64
  job runs gcc and the pinned clang, and the x86-64 job runs gcc. The
  timing of an instruction whose operands are all defined to Memcheck's
  eye: a division or a multiply whose time depends on a secret operand
  is no report, which is why `lint-wide-multiply` counts those
  (INV-16). Cache lines, ports and speculation: Memcheck models none of
  them. A path whose instructions Valgrind's virtual CPU lacks: it has no
  AVX-512, no VAES and no x86-64 SHA extensions, and Valgrind 3.27.1
  decodes no arm64 EOR3, so the values that name those print SKIP or
  stay off the list. `xwing.c` and `aes256_gcm.c` (INV-102, INV-103): no
  case of the test runs their five calls. Every device object, and the
  code of any target Valgrind does not run: the Cortex-M3, mips32r2 and
  riscv32 builds.
- **Check.** Dynamic. `make ct-taint` in CI's arm64 and x86-64 kernels
  jobs (docs/decisions.md 155), and `make ct-taint-docker` in the
  docker-check image on a development machine.
  `inv60-ct-memeq-returns-early` makes `ct_memeq` return at the first
  byte that differs, and `inv60-x25519-wide-table-read-by-digit` makes
  the wide field's key generation read the one table entry its secret
  digit names. `inv60-p256-sign-encodes-before-verdict` writes an ECDSA
  signature's DER before the checks' verdict again.
  `inv60-mldsa-expand-range-branches` makes a host object's
  `mlds_expand` return at the first polynomial of s1 out of range.
  `inv60-mldsa-keygen-row-verdict-branches` makes ML-DSA-87 key
  generation return at the first row whose samplers fell short.
  `inv60-mldsa-check-compare-returns-early` makes the verifier that the
  signer's check runs return at the first byte of c-tilde that differs.
  `test/ct-taint.sh` fails on each.
- **Violation.** A PR replaces a mask with an `if` on a secret bit, and
  the compiler writes a jump for it. Or a PR looks up a secret byte in a
  table for speed.
- See [decisions: Engineering](decisions.md#engineering), entry 155.

### INV-97 — no secret decides a branch or an address in the binaries that BINSEC reads

- **Claim.** In the binaries `test/ct-binsec.sh` builds, no conditional
  jump and no memory address depends on a secret, for every value of the
  secrets and the public inputs each driver fixes. The binaries are
  X25519's ladder, with the scalar secret, on rv32im and the Cortex-M3,
  and ML-KEM-768 decapsulation, with s and z secret, on rv32im, the
  Cortex-M3, and an x86-64 and an arm64 host object under 0x1. Each
  decapsulation runs once with a ciphertext that matches and once with
  one that the implicit rejection refuses.
- **Mechanism.** BINSEC's checkct (docs/decisions.md 350) runs each
  binary by symbolic execution and holds two copies of each secret
  apart. It reports each jump and each address whose value differs
  between the two. A row passes only when its exploration is whole: no
  path cut at an instruction BINSEC does not lift, and no warning or
  error. On arm64, `tools/binsec_arm64.py` replaces each TBL and sets
  the bits above each partial write of a SIMD&FP register to zero, two
  rules that BINSEC dfe4739 does not model.
- **What it misses.** Each public input but the one the driver fixes,
  each `ch_cfg.cpu` value but 0x1, every compiler but the pinned clang,
  and every operation but the two. The time of an instruction: checkct's
  multiplication and division checks are off, and `lint-wide-multiply`
  counts those instructions (INV-16). Cache lines, speculation and
  power. A fault of BINSEC's reading of an instruction: each verdict
  holds for that reading.
- **Check.** Symbolic, over the binary. `make ct-binsec` in `ci-slow`.
  The rows `leak-*` must be insecure, so a run whose secrets reach no
  check fails. The rows `arm64-*` hold the arm64 lines to the values of
  `test/binsec/arm64_check.S`, and must fail without them.
  `inv97-mlkem-tomsg-stores-under-a-bit-*` makes `mlk_poly_tomsg` store
  under a branch on each bit, on each of the four targets.
  `inv97-x25519-cswap-returns-on-a-clear-bit-*` makes `cswap` return
  when its bit is 0, on rv32im and the Cortex-M3.
  `inv97-mlkem-reject-select-branches-rv32im` makes the implicit
  rejection pick its key with a branch. `test/ct-binsec.sh` fails on
  each.
- **Violation.** As for INV-60: a mask becomes an `if` on a secret bit,
  and the compiler writes a jump. Here a device object's compiler is
  the one that writes it, which no run under Valgrind sees.
- See [decisions: Engineering](decisions.md#engineering), entry 350.

### INV-26 — AES sees three public keys, and traffic keys and the profile's ticket key only under a suite build

- **Claim.** Under `TRANSPORT=quic-nonblocking` this tree carries an AES-128, and
  every key it is given is public. `aes.c` derives the keys and
  `gcm.c` builds the AEAD on them; the key expansion and the block
  cipher sit in `quic_aes_soft.c` or `aes_extern.c`, whichever a device
  object's Makefile `AES` variable picked, or in a host object's
  `aes_hw.c`, behind the contract `aes_block.h` states. In a host object,
  for a schedule on the AES instructions, GHASH's multiply by the hash
  subkey also moves out of `gcm.c`, into `ghash_hw.c`
  on the carry-less multiply, behind `ghash_hw.h`, and counter mode's
  whole blocks and the seal's and the open's whole passes into `gcm_hw.c`, behind
  `gcm_hw.h`, which take the round keys `gcm.c` passes; the hash subkey
  is the forward cipher of a zero block under the same key, so it is
  public exactly when that key is. Only the table, `quic_aes_soft.c`, is
  table-driven, and the claim below is what lets that one exist; outside
  a suite build it binds every implementation the same way, because
  `AES=extern` cannot state its timing either. There are three, and each has a QUIC version 1 form and a
  version 2 form: the packet protection key and the header protection
  key, both expanded from `HKDF-Extract` over the version's printed salt,
  RFC 9001 §5.2's or RFC 9369 §3.3.1's, and the Destination Connection ID
  the caller supplied, under the version's printed labels, and the
  16-byte constant the version prints for the Retry integrity tag, RFC
  9001 §5.8's or RFC 9369 §3.3.3's (`rfc9369.txt:158-188`). RFC 9001 §5
  draws the conclusion for the first two itself: anyone can compute them,
  so Initial packets have no confidentiality or integrity protection.
  RFC 9369 changes only printed inputs, the salt, the labels and the
  Retry key and nonce, and the connection ID still travels in the clear,
  so the conclusion holds for version 2's as it does for version 1's; its
  §8 says version 2 changes no security property of version 1
  (`rfc9369.txt:320-321`). A version picks its constants by a table read
  in `aes.c` and `quic_retry.c`, and the version is itself a value the
  caller read off the wire. Outside a
  `-DCH_SUITE_AES_GCM` build no traffic secret `keysched.c` derives is
  passed to AES, and AES is never a cipher suite. No field of `ch_quic`
  holds an AES key, and no AES key outlives the call that built it.

  A QUIC host object is the one that holds two of the implementations:
  `aes_hw.c` with `ghash_hw.c`, `gcm_hw.c`, `gcm_vaes.c`, `gcm_avx512.c`
  and `gcm_avx512_kernel.c`, compiled so
  that only their own functions carry the AES instructions, and
  `quic_aes_soft.c` beside them (docs/decisions.md 81 and 89). The
  `CH_CPU_CONSTANT_TIME_AES` bit of the session's `ch_cfg.cpu` puts each
  Initial key on one of them: the instructions with the bit, and the
  table without it. The Retry key runs on the table whatever the bits
  say. Every key those two run is public, so the claim above holds for
  both, and a session without the bit runs no AES instruction and no
  carry-less multiply.

  On x86-64 a host object's AES-GCM has a second path over whole blocks:
  `gcm_vaes.c`'s kernels, two blocks to a 256-bit register on VAES and
  VPCLMULQDQ (docs/decisions.md 90). A key's schedule records the low
  byte of its session's `ch_cfg.cpu`, which holds every bit an object
  defines. `aes_public_key_initial` writes it for an Initial key, and
  `record.c` and `quic_packet.c` write it into each traffic key through
  `aes_traffic_key_init_cpu`. `gcm_vaes.h`'s `gcm_use_vaes` reads that
  byte and answers for the kernels only where it holds `CH_CPU_VAES` and
  `CH_CPU_CONSTANT_TIME_AES` both, and `gcm.c` asks it only for a
  schedule the instructions run. The AES bit's statement covers the
  256-bit forms, so the kernels add no statement, and `CH_CPU_VAES`
  without the AES bit runs nothing. The kernels take the keys the 128-bit
  loops take, so the two claims bound them the same way.

  On x86-64 a third path takes a key's whole seal or open:
  `gcm_avx512_kernel.c`, four blocks to a 512-bit register on VAES and
  VPCLMULQDQ, through `gcm_avx512.c`'s two entries (docs/decisions.md 130).
  The schedule records the byte above the low one too, `cpu_high`, which
  holds `CH_CPU_AVX512`, at the same places. `gcm_avx512.h`'s
  `gcm_use_avx512` answers for the kernel only where the two bytes hold
  `CH_CPU_AVX512`, `CH_CPU_VAES` and `CH_CPU_CONSTANT_TIME_AES`, and
  `gcm.c` asks it only for a schedule the instructions run, so an Initial
  key on the instructions runs on it, and the Retry key never does. The
  AES bit's statement covers the 512-bit forms, so the kernel adds no
  statement, and it takes the keys the other two paths take.

  A `-DCH_SUITE_AES_GCM` build adds the second claim, and the traffic
  keys of two suites. That build holds `TLS_AES_128_GCM_SHA256` and
  `TLS_AES_256_GCM_SHA384` (decisions.md 45 and 58), so AES runs under
  keys the TLS key schedule derives, 16 or 32 bytes by the suite, and
  every one is secret: `record.c`'s record key, and under
  `TRANSPORT=quic-nonblocking` `quic_packet.c`'s packet protection key and header
  protection key for the Handshake and 1-RTT levels (RFC 9001 §5.3,
  §5.4.3). The Initial level keeps AES-128-GCM under its public keys in
  every build. A `PROFILE=cnsa2` server adds one more secret key, its
  `ch_srv_cfg.ticket_key`: `srv_ticket.c` seals and opens each ticket
  under AES-256-GCM with it (docs/decisions.md 162). Its
  `ticket_key_previous` is the same kind of key, and opens tickets alone
  (docs/decisions.md 220). That object is a
  host object alone, and every init call refuses a session without
  `CH_CPU_CONSTANT_TIME_AES`, so the key runs on the instructions under
  the caller's statement, as the traffic keys do. `srv_ticket.c` expands
  it on its own frame for one call and wipes it there. An
  `AES256_GCM=on` object, a host object too, takes the key of a program's
  stored data (docs/decisions.md 371). `aes256_gcm.c` refuses a call
  without the bit, and expands the key on its own frame as
  `srv_ticket.c` does. Three things bound the traffic keys. `ct.h` refuses the
  define unless the build is a host object, whose sessions run AES-GCM
  only under their caller's `CH_CPU_CONSTANT_TIME_AES`, the caller
  stating that this CPU's AES instructions and its carry-less multiply
  run in constant time in the mode its thread runs in, or takes
  `AES=extern` and defines `CH_AES_EXTERN_CONSTANT_TIME`, which is the
  build asserting that the peripheral behind the image's `ch_aes_block`
  runs in constant time. So the table-driven `AES=soft` S-box never sees
  a secret key, a host object's table never does either, and the image's
  hook sees one only in a build whose author has stated the peripheral's
  timing; no mechanism in this tree can observe that timing
  (docs/decisions.md entries 68 and 89). The
  key has its own type, `aes_traffic_key`,
  whose body lives in `aes_traffic_key.h` alone, so it cannot be passed
  where an `aes_public_key` is expected or the reverse. In a device
  object `record.c` and `quic_packet.c` expand it on their own frame at
  each use and wipe it there, so no schedule outlives the record, the
  packet or the mask it protected. A host object keeps each key's
  schedule beside the key instead, as `SUITE_AES_SCHEDULE_LEN` bytes in
  `rec_dir`, `quic_keys` and `quic_hp_key` (`suite.h`). `record.c` and
  `quic_keys.c` write it through `aes_traffic_key_store` when they derive
  the key, which stores only under the session's
  `CH_CPU_CONSTANT_TIME_AES`, so keying runs no AES instruction without
  the bit, a KeyUpdate and a QUIC key update rewrite it, and every wipe
  of the struct wipes it with the key. Each record, packet or mask copies
  it onto the frame through `aes_traffic_key_load`, which writes the
  round count, the cipher and the session's `cpu` itself, and wipes the
  copy there. A 1-RTT open expands the set it chose instead, because
  masking three schedules costs more than one expansion
  (docs/decisions.md 160).

  Beside each schedule that runs AES-GCM, a host object keeps the powers
  H^1 to H^8 of the key's hash subkey, `SUITE_GHASH_POWERS_LEN` bytes in
  `rec_dir` and `quic_keys` (docs/decisions.md 234). The hash subkey is
  the forward cipher of a zero block under the traffic key, so the powers
  are as secret as the key. `gcm.c`'s `gcm_traffic_key_store` writes them
  after `aes_traffic_key_store` wrote the schedule, and writes neither
  without the session's `CH_CPU_CONSTANT_TIME_AES`, because it runs the
  AES instructions for H and the carry-less multiply for the powers.
  `record.c` and `quic_keys.c` call it when they derive the key, so a
  KeyUpdate and a QUIC key update write the powers again, and every wipe
  of the struct wipes them. No record copies them to its frame.
  `aes_traffic_key_load` writes a pointer to the owner's powers into the
  frame's key, and each kernel reads the powers through it. `ghash_hw.c`
  reads them where the owner keeps them. A kernel's whole passes read a
  copy in the kernel's own frame, in the layout its loop takes, and the
  kernel's entry wipes that frame as before. So the record's frame holds
  no power, and the wipe of the frame's key is the wipe it was.
  `quic_hp_key` holds none: a mask runs no GHASH. The set a 1-RTT open
  chose points at none, and its AEAD computes them.

  The mechanism grew with the claim, and the growth is the cost. Two
  headers give a key a body: `aes_public_key.h` for `aes_public_key`, which
  `aes.c`, `quic_initial.c`, `quic_retry.c` and `gcm.c`
  include, and `aes_traffic_key.h` for `aes_traffic_key`, which
  `aes.c`, `gcm.c`, `record.c`, `quic_packet.c`, `srv_ticket.c` and
  `aes256_gcm.c` include.
  `tools/quic-footprint.py` holds each list, and `make
  lint-quic-surface` fails on any other reader. `gcm.c` reads the
  round keys out of either key type to run the AEAD. What holds is the
  part that matters: no file outside those lists can build a key of
  either kind, `inv-26-aes-public-keys-only` still matches every call
  into the `aes_` and `gcm_` families but the two traffic families,
  outside the public-key callers and `aes256_gcm.c`, and
  `inv-26-aes-traffic-keys-only` matches every call into the
  `aes_traffic_` and `gcm_traffic_` families outside `record.c`,
  `quic_keys.c`, `quic_packet.c`, `srv_ticket.c` and `aes256_gcm.c`.
  `inv26-ticket-key-in-resume` names a traffic entry in `srv_resume.c`
  and requires `test/lint-invariants.sh` to fail, and
  `inv26-ticket-key-header-in-resume` includes `aes_traffic_key.h` there
  and requires `test/lint-quic-surface.sh` to fail.
  The stored powers add no file to either list. `gcm_traffic_key_store`
  and `aes_traffic_gcm_key_of` are in the two traffic families, and
  `gcm_powers_hw` begins `gcm_`, so the two rules match a call to any of
  them outside the files above. Four violations hold the stored powers.
  `inv26-record-update-keeps-ghash-powers` and
  `inv26-quic-update-keeps-ghash-powers` leave the powers of the key
  before in place at a KeyUpdate and at a QUIC key update. Both ends then
  hold the same stale powers and every record still opens, so
  `bin/aes_suite_test` and `bin/quic_suite_test` read the owner's bytes
  and require the powers of the new key, which
  `test/ghash_powers_soft.h` computes with bit arithmetic.
  `inv26-stored-powers-ignore-aes-bit` computes the powers without the
  AES bit, and `bin/aes_runtime_test` counts the instruction calls.
  `inv26-load-drops-ghash-powers` hands the AEAD no pointer, so each call
  computes its powers again with the same bytes. `bin/aes_suite_test`
  changes one bit of a stored power and requires another tag, under each
  `ch_cfg.cpu` value that names a kernel.

  A TLS cipher suite whose AEAD is AES-GCM encrypts application data
  under `hkdf_expand_label(hash_len, secret, "key", ...)` over a traffic
  secret, the key the first claim keeps from AES. `-DCH_SUITE_AES_GCM` is
  how a build declares such a suite, and `ct.h` refuses it unless the
  build is a host object, whose caller states the timing in `ch_cfg.cpu`,
  or takes `AES=extern` and asserts `CH_AES_EXTERN_CONSTANT_TIME`. The rest of this
  entry says what that build needs and what holds it. `docs/server.md`,
  "AES-GCM becomes a cipher suite carrying user data, in two key sizes",
  is the design record.
- **Mechanism.** No stored key is the first part, and the compiler is
  the second.

  `ch_quic` stores the Destination Connection ID, in `initial_dcid` and
  `initial_dcid_len`, and no Initial key. `quic_initial.c` and
  `quic_retry.c` build the one key each call needs on their own stack
  and let it die with the frame. So there is no long-lived key object to
  overwrite, which is what the earlier design left open: `ch_quic` held
  `initial_rx` and `initial_tx`, any file that saw the session struct
  could write `q->initial_tx.key.round_keys`, and `quic_initial.c` then
  passed that struct to `aes_encrypt_block` as a permitted caller.
  `test/violations/inv26-secret-into-stored-key.violation` is that
  exact edit and requires `test/quic-builds.sh` to fail.

  The type is now opaque outside three sources. `aes.h` declares
  `typedef struct aes_public_key aes_public_key;` and stops;
  `aes_public_key.h` holds the body, and `aes.c`, `quic_initial.c`
  and `quic_retry.c` are the only sources that include it. Every other
  file sees an incomplete type, so `aes_public_key k;`,
  `aes_public_key k[1];`, `*dst = *src;` and any write to a field are
  each a compiler error rather than a pattern someone has to match.
  Zero heap does not forbid this, because nothing stores a key by value
  any more: the three sources that need the body are the three that
  build a key on a stack frame, and they include the header that has
  it.

  The memory cost is measured and the time cost is not.
  `sizeof(ch_quic)` falls from 2,688 to 1,976 bytes, because two
  364-byte `aes_public_key` values become 21 bytes of connection ID.
  Deriving per use costs one HKDF-Extract, three HKDF-Expand-Label calls
  and two key expansions per packet per direction, and no bench in this
  tree times them. One `aes_public_key` is 364 bytes against a
  2,560-byte budget, and `make lint-stack TRANSPORT=quic-nonblocking` measures every
  frame that builds one in each `make check`.

  **What the change does not do.** A covered file can write a traffic
  secret into `q->initial_dcid` instead, and the constructor will derive
  an AES key from it. That is safer than the shape it replaces, and the
  reason is what sits between the two. In the old shape the bytes
  written landed in `round_keys`, `add_round_key` exclusive-ored round
  key 0 into a counter block the attacker knows, and `sub_bytes` indexed
  the 256-byte S-box with `counter ^ key`; cache-line timing on that
  index returns the high bits of the key bytes, which are the secret's
  own bytes. In the new shape the bytes written are the input to
  `hkdf_extract`, then to three `hkdf_expand_label` calls, before
  `aes_expand_round_keys` runs. `hkdf.c` is HMAC-SHA-256 throughout: the one branch in
  `hmac_sha256` reads `key_len`, the loops run counts the caller chose,
  and the only table `sha256.c` holds, `K[64]`, is indexed by the round
  number. Two checks hold that rather than leaving it argued.
  `WIDEMUL_CEILING` gives `src/hkdf.c` and `src/sha256.c` a ceiling of
  0, so neither file may emit a wide multiply at all, and `lint-wide-multiply` records each
  file's conditional-branch count per compiler and target — 19 and 17 on
  m3 with the pinned clang — and fails when one grows, which is how a
  branch a compiler puts on secret bytes shows. So the value the S-box is
  indexed with is
  an HKDF output, and an attacker who recovers it holds the Initial
  packet protection key — which RFC 9001 §5 says anyone can compute
  anyway — and would have to invert HMAC-SHA-256 to get back to what
  was written. The write is still wrong and still breaks the
  connection; it no longer leaks the secret through the table.

  Three more checks hold the rule from other directions.
  `lint-quic-surface` reads the premise the Semgrep rule rests on.
  `lint-codegen-partition` keeps `aes.c`, `gcm.c`, the
  three AES implementations and `ghash_hw.c` in `WIDEMUL_PUBLIC`,
  the list whose own comment says a secret arriving in any of these is a
  design change, so moving one of them to `WIDEMUL_CEILING` is a diff a
  reviewer looks for. That also says what these six files do not get: no codegen gate
  compiles them, so `lint-wide-multiply` counts no branch of theirs. A
  change that gave AES a secret key would need those entries. `lib-check` diffs
  the packaged object's exports against `PUBLIC`, which holds no `aes_`
  or `gcm_` symbol, so no caller outside this tree reuses the cipher on
  something else.
  `lint-trust-separation` holds a device object to one implementation.
  The table and `aes_extern.c` define the same two entries, so a second
  one would not link, but a linker says nothing about which implementation
  an object ended up with; the lint reads the packaged source list per
  build instead. Its host rows require `ghash_hw.c`, `gcm_hw.c`,
  `gcm_vaes.c`, `gcm_avx512.c` and `gcm_avx512_kernel.c` beside
  `aes_hw.c`, and every device row bans them. Those
  rows admit the one pair of implementations an object may hold: the QUIC
  host rows require the instructions' six sources and `quic_aes_soft.c`
  together, the TCP suite host row requires the first six and bans the
  table, and a build that names an `AES` value for a host object must be
  refused. `aes-runtime-table-in-tcp-object.violation` puts the table in
  that TCP suite object, `aes-host-quic-object-loses-table.violation`
  drops it from the QUIC one, and `aes-host-object-takes-aes-value.violation`
  lets a host object take an `AES` value; `test/lint-trust-separation.sh`
  fails each.
  `test/violations/aes-two-implementations-in-one-object.violation` is
  the mutant that proves it fires, and
  `aes-hw-diverges-from-soft.violation` breaks the host object's arm64
  key expansion helpers,
  `aes-hw-registers-shuffle-takes-word-2.violation` its x86-64 ones and
  `aes-hw-registers-round-constant-one-round-late.violation` the shared
  expansion, and
  each requires `test/docker-aes-runtime-qemu.sh aes-equiv`, which runs
  `bin/aes_equiv_test` for both architectures, to fail. That binary is
  what holds the path no proof reaches (docs/quic.md, "What the AES axis
  proves"). `ghash-hw-reduction-constant.violation` and
  `ghash-hw-cross-product-halves-swapped.violation` break the host
  object's GHASH multiply, and `ghash-hw-powers-reversed.violation` and
  `ghash-hw-partial-block-dropped.violation` break its loop over data, the
  first by running a pass's blocks against the powers of H in the wrong
  order and the second by dropping a last partial block; all four require
  `bin/ghash_equiv_test` to fail.
  `ghash-hw-falls-back-to-portable.violation` lets a host object's
  `gcm.c` run the portable multiply on a schedule the instructions run
  and requires `test/quic-builds.sh` to fail, and
  `ghash-hw-source-unpackaged.violation` drops `ghash_hw.c` from the host
  object's sources and requires `test/lint-trust-separation.sh` to
  fail. `aes-hw-counter-short-pass-dropped.violation` and
  `aes-hw-counter-wrap-carries-into-iv.violation` break `aes_hw.c`'s
  counter mode over whole blocks, which runs eight blocks a pass, and
  require `bin/aes_equiv_test` to fail, and
  `aes-hw-counter-falls-back-to-one-block.violation` lets a host
  object's `gcm.c` run every block through the one-block cipher and
  requires `test/quic-builds.sh` to fail.

  **What a secret AES key needs, and what holds it.** The entry above
  used to say only that moving these files out of `WIDEMUL_PUBLIC` was a
  diff a reviewer looks for. Four of the five have moved, and the rest of
  the list is here so the suite build's bill is written down rather than
  rediscovered.

  *The instructions and the peripheral, not the table.* `AES=soft` reads a 256-byte S-box at an
  index computed from the key. `aes_expand_round_keys` substitutes the
  key's own bytes before a block runs, so the leak is there before any
  plaintext exists, and `sub_bytes` substitutes `counter ^ round_key` once
  per round. `gcm_ghash` inherits it: the hash subkey H is
  `aes_encrypt_block` of a zero block, so an `AES=soft` build leaks H
  through the same table even though `multiply_by_subkey` is branchless
  and index-free. The AES instructions run no table. `AES=extern` runs no
  cipher in this tree at all: what `ch_aes_block` costs belongs to the
  peripheral, and this tree cannot state it. So a host object's
  instructions and `AES=extern` are where a secret key may go, each under
  its own statement below, and `ct.h` is where that is written:
  `-DCH_SUITE_AES_GCM` with neither `CH_CPU_RUNTIME` nor `CH_AES_EXTERN`
  is a compile error, not a silent fall back to the default. A host
  object runs every traffic key on the instructions:
  `aes_traffic_key_init` records them in the key's schedule whatever the
  bits say, so the table beside them in a QUIC object never sees one. It
  records no description of the CPU, so a key runs the 128-bit loops
  until `aes_traffic_key_cpu` writes the session's.

  *The instruction's timing is asserted, not detected.* `__ARM_FEATURE_AES`
  and `__AES__` say the AES instructions exist, and `__ARM_FEATURE_AES`
  and `__PCLMUL__` say the carry-less multiply exists. None says the
  latency is independent of the operands, and the architectures do not
  promise it either -- Arm publishes FEAT_DIT and Intel publishes DOITM because
  the base architectures leave it to the implementation. `ct.h` already
  refuses that inference for the widening multiply and asks the build for
  `CH_NATIVE_WIDEMUL` instead
  ([#53](https://github.com/c4milo/chapulin/issues/53)). The AES path
  follows it: `CH_CPU_CONSTANT_TIME_AES` is the caller's statement, for
  the AES instructions and for the carry-less multiply GHASH runs on
  (`docs/decisions.md` entries 50 and 89), made for the CPU it probed and
  the mode its thread runs in, and a host session without it holds
  ChaCha20 alone and runs no AES-GCM suite. This is a statement and not a
  check, and it is the weakest link in the list; what it buys is that the
  claim is written in the caller's code by someone who can answer for the
  CPU, rather than inferred from a macro that does not carry it. The
  build's own statement, `CH_NATIVE_AES`, is gone, and `ct.h` stops a
  build that still writes it.

  *The peripheral's timing is asserted too, and nothing here can observe
  it.* Under `AES=extern` every AES block, public key or traffic key,
  runs in the image's `ch_aes_block`, and this tree holds no line of it.
  `CH_AES_EXTERN_CONSTANT_TIME` is the build's statement that the
  peripheral behind that hook runs in constant time for AES-128 and
  AES-256 keys, and `ct.h` refuses `-DCH_SUITE_AES_GCM` on `AES=extern`
  without it. It names the peripheral, not the AES instructions and the
  carry-less multiply, which an `AES=extern` object runs neither of
  (docs/decisions.md entry 68). It claims
  nothing about GHASH: under `AES=extern`, GHASH runs on `gcm.c`'s
  portable multiply, 128 masked steps per block with no table and no
  multiply instruction, which the branch count below holds. It claims
  nothing about what the hook or the peripheral keeps after a call either,
  such as a key register or a cached expansion; `aes_block.h` leaves that
  to the image. No test, proof or gate in this tree times a peripheral,
  so this statement is the whole of the claim, and it is as weak as
  `CH_CPU_CONSTANT_TIME_AES` is.

  *The codegen gates now measure these files.* `aes.c`,
  `quic_aes_soft.c`, `aes_extern.c` (then `quic_aes_extern.c`) and `gcm.c` moved from
  `WIDEMUL_PUBLIC` into `WIDEMUL_CEILING` at 0, and into `BRANCH_SRCS`
  with a measured branch count per spec in `BRANCH_CEILING`. Before that
  no gate compiled them, so nothing held `multiply_by_subkey`'s two masks
  to a branchless lowering -- the same select `lint-wide-multiply` holds
  for `poly1305_final` and `cswap`. `aes_hw.c`, `ghash_hw.c` and
  `gcm_hw.c` stay in `WIDEMUL_PUBLIC` because they cannot join: every spec
  targets a
  core without the AES or carry-less multiply instructions, where each
  file is its own `#error`. `test/aes_equiv_test.c`,
  `test/ghash_equiv_test.c`, the published vectors in `bin/quic_test_hw`,
  the Wycheproof AES-GCM suite on the host object and `bin/diff_quic_hw`
  are what hold them, and none of them is a timing measurement. `aes_extern.c`
  joined the codegen gates under the suite build's defines, so the count
  reads its AES-256 pair too; it holds no select and no branch, only two
  copies and a call. What it calls is the part no gate here reads.

  *Key material is wiped where a secret could sit.* `gcm.c` wipes the
  hash subkey, the running multiple in the GF(2^128) multiply, the
  keystream block, the tag mask and the tag it computed for comparison;
  `aes_hw.c` wipes its cipher state, and on arm64 the two words its key
  expansion builds each word in; its x86-64 expansion holds no array, and
  `bin/aes_equiv_test` searches the stack each expansion leaves for a
  word it computed (docs/decisions.md 123);
  `ghash_hw.c` wipes the object that holds the hash subkey, its powers,
  the accumulator and the sums of products before each reduction once at
  the end of each entry, not once per block. Under `AES=extern` a schedule holds the traffic key
  itself, not an expansion of it, and the same `ct_wipe` of the whole
  `aes_traffic_key` in `record.c` and `quic_packet.c` wipes it, as it
  is a device object;
  `aes_extern.c` keeps no copy of its own. What the hook or the
  peripheral keeps is the image's to clear (`aes_block.h`). Two
  places deliberately hold no wipe. `quic_aes_soft.c` holds none because
  `ct.h` keeps every secret key away from it, so the stores would cost a
  device something for nothing. `aes_public_key_initial` holds none
  because it derives the Initial keys and nothing else, and those are
  public under every build. Nothing in this tree checks that a wipe is
  present; review does.

  *The round keys themselves are still the caller's.* The round keys live
  in an `aes_public_key` on a `quic_initial.c` or `quic_retry.c` stack
  frame, and both files are stubs today, so there is no frame to wipe and
  no entry that wipes one. The commit that implements them needs that call.
- **Check.** The compiler, `make lint-quic-surface`,
  `make lint-trust-separation`, `make lint-wide-multiply`, and a
  Semgrep tripwire (`inv-26-aes-public-keys-only`) over every library
  source but `quic_initial.c` and `quic_retry.c`, the two permitted
  callers, with `aes.c`, `gcm.c` with `gcm_ghash.h`, the three AES
  implementations, `ghash_hw.c`, `gcm_hw.c`, `gcm_vaes.c`, `gcm_vaes.h`,
  `gcm_avx512.c`, `gcm_avx512.h`, `gcm_avx512_kernel.c`,
  `gcm_avx512_kernel.h`, `gcm_arm64.c`, `gcm_arm64_eor3.c`, `gcm_arm64.h`
  and `gcm_arm64_passes.h` excluded as the definition sites. `gcm_vaes.h`
  is there for its three inline entries, which call `gcm_hw.c`'s loops or
  `gcm_vaes.c`'s kernels for `gcm.c`, `gcm_arm64.h` for its two, which
  call one of the two arm64 copies (decision 158), and `gcm_avx512.c` for
  its calls of the kernel's four functions; a call to one of them from any other
  library source still matches the rule in that source. `aes256_gcm.c` is
  excluded as a caller, and a second rule,
  `inv-26-stored-data-aes-entries`, admits `aes_encrypt_schedule` and
  `gcm_hash_data_hw` there and nothing else of the two families.
  `inv26-stored-data-key-into-public-entry` names a public-key entry in
  it and requires `test/lint-invariants.sh` to fail.

  What `ct.h` refuses, and `test/quic-builds.sh` is the catch target for
  every line: `-DCH_SUITE_AES_GCM` with neither `CH_CPU_RUNTIME` nor
  `CH_AES_EXTERN`, `-DCH_SUITE_AES_GCM` on `AES=extern` without
  `CH_AES_EXTERN_CONSTANT_TIME`, and `CH_NATIVE_AES` in any build. The
  script compiles one translation unit that reads `ct.h` and nothing
  else: the host object and `AES=extern` with its statement must
  compile, each refusal is checked on its own so a build that dropped one
  cannot hide behind the other, and the peripheral's statement is offered
  to `AES=soft`, where it must not count.
  `inv26-aes-suite-without-hardware.violation` deletes the `AES=soft`
  `#error` and `inv26-aes-extern-suite-without-vendor-statement.violation`
  the `AES=extern` one. `inv26-soft-suite-takes-extern-statement.violation`
  lets the peripheral's statement stand in on `AES=soft`, and
  `inv26-native-aes-admitted.violation` lets `CH_NATIVE_AES` compile
  again. `aes_block.h` refuses `CH_AES_HW` and `CH_AES_RUNTIME`, which
  chose the instructions when the object was built, and a host object
  beside `AES=extern`; `aes-gone-defines-admitted.violation` and
  `aes-host-beside-extern-admitted.violation` remove each refusal. Each
  requires that script to fail. `aes-extern-suite-statement-in-makefile.violation`
  writes `CH_AES_EXTERN_CONSTANT_TIME` into every `AES=extern` object's
  defines, and `test/lint-trust-separation.sh` fails it: every suite row
  bans the statement, because only the firmware author may make it.
  `inv16-ghash-subkey-select-branch.violation` writes
  `multiply_by_subkey`'s mask as an `if` on the accumulator bit and
  requires `test/lint-wide-multiply.sh` to fail, which is what the new
  `BRANCH_SRCS` entries buy.

  The same two refusals hold over QUIC, where `quic_packet.c` hands AES
  the Handshake and 1-RTT keys: `test/quic-builds.sh` compiles
  `quic_packet.c` under the suite in a host object and requires it to
  compile, and on `AES=soft` and requires ct.h to refuse it, and the same
  pair on `AES=extern` with and without `CH_AES_EXTERN_CONSTANT_TIME`.
  `inv26-quic-suite-on-table.violation` lets a QUIC build past the
  `AES=soft` refusal and
  `inv26-quic-extern-suite-without-vendor-statement.violation` past the
  `AES=extern` one. `quic_aes_soft.c` refuses
  the suite on its own, for a tree that compiles it without reading
  ct.h, and `inv26-soft-aes-under-suite.violation` removes that refusal;
  the script fails on both.

  What holds the traffic keys. `inv26-traffic-key-into-public-entry`
  seals a record through `gcm_seal`, the public-key entry, and requires
  `test/lint-invariants.sh` to fail.
  `inv26-traffic-key-header-extra-reader` includes `aes_traffic_key.h`
  in `handshake_post.c` and requires `test/lint-quic-surface.sh` to
  fail. `inv26-aes256-test-define-in-object` packages the software
  AES-256 and requires `test/lint-trust-separation.sh` to fail.
  `aes256-traffic-key-wrong-round-count` records AES-128's round count
  beside an AES-256 schedule and requires the `aes_traffic` proof
  to fail. `aes-hw-registers-256-arm64-sub-word-takes-word-2` takes
  SubWord of the wrong word in the host object's arm64 AES-256 step,
  `aes-hw-registers-256-last-round-key-unstored` leaves the last round
  key unstored, and
  `aes-hw-registers-256-second-step-takes-rot-word` rotates the temporary
  of the step AES-128 lacks; each requires
  `test/docker-aes-runtime-qemu.sh aes-equiv` to fail.
  `inv26-quic-hp-key-cut-to-aes128` keys QUIC header protection with 16
  bytes under every AES suite and requires `bin/quic_suite_test`, which
  checks an AES-256 packet byte for
  byte against an independent computation, to fail; the
  `quic_packet_suite` proof asserts the key length too.

  What holds the host object's two ciphers. `bin/aes_runtime_test`
  compiles `quic_aes_soft.c`, `aes_hw.c`, `ghash_hw.c` and `gcm_hw.c`
  under counting entries and runs RFC 9001 and RFC 9369 Appendix A with
  the `CH_CPU_CONSTANT_TIME_AES` bit and without it, and the SP 800-38D
  and FIPS 197 vectors under traffic keys: without the bit no call goes
  to the instructions or the carry-less multiply, with it the table runs
  no Initial key, and the table runs no traffic key.
  `test/aes-runtime-qemu.sh` runs that binary and both suite loop
  binaries, built for x86-64, under `qemu-x86_64` on a CPU model without
  AES-NI, PCLMULQDQ and AVX2, where the rows without the bit pass and the
  rows with it die of SIGILL; CI's mips job runs it on every push. On arm64,
  where no QEMU model drops the AES extension, `test/aes-runtime-disasm.sh`
  in CI's arm64 job, and by hand on a Mac, finds the AES and PMULL
  instructions in `aes_hw.c`'s, `ghash_hw.c`'s and `gcm_hw.c`'s functions alone. The
  `aes_runtime` proof holds the same three rules over every 32-bit
  `ch_cfg.cpu`, and `srv_select_runtime` and `quic_config_webpki_suite`
  hold the default order and the `ch_cfg.cpu` rule. `inv26-runtime-absent-runs-aes-instructions`,
  `inv26-runtime-absent-runs-carryless-multiply`,
  `inv26-runtime-absent-runs-counter-blocks` and
  `inv26-runtime-traffic-key-on-table` require `bin/aes_runtime_test` to
  fail, `inv26-runtime-absent-expands-on-instructions` requires
  `proof/prove-one.sh aes_runtime` to fail, and
  `inv26-runtime-initial-seal-ignores-answer`, which seals every QUIC
  Initial packet in `quic.c` as though the caller had set the bit,
  requires `test/docker-aes-runtime-qemu.sh x86-loops` to fail.

  What holds the x86-64 kernels to their bits. `test/quic-builds.sh`
  compiles `gcm.c` for x86-64 and requires calls to all six entries, the
  three kernels and `gcm_hw.c`'s three, and none from `gcm_hw.c` to a
  kernel; `inv26-vaes-runs-without-cpu-bits` and
  `inv26-vaes-ignores-cpu-bits`, a `gcm_use_vaes` that answers 1 or 0 for
  every byte, leave three of the six out, and `inv26-vaes-without-target`
  drops the kernels' target attribute. `bin/aes_runtime_test` reads the
  byte each schedule records: `inv26-initial-key-drops-cpu` leaves an
  Initial key's unwritten, `inv26-traffic-key-init-keeps-cpu` leaves a
  traffic key's as the frame held it, and
  `inv26-traffic-key-cpu-unwritten` makes `aes_traffic_key_cpu` write
  nothing. `bin/x86_kernels_test` counts the calls into each kernel under
  every `ch_cfg.cpu` value, on any x86-64 CPU, because its counting
  entries run the 128-bit loops. It catches `inv26-vaes-without-aes-bit`
  and `inv26-vaes-without-vaes-bit`, a predicate that reads one bit of
  the two, and `inv26-record-seal-key-drops-cpu`,
  `inv26-record-open-key-drops-cpu`, `inv26-packet-seal-key-drops-cpu`
  and `inv26-packet-open-key-drops-cpu`, a traffic key built with no
  byte. Only an x86-64 binary compiles those branches, so each names
  `test/docker-aes-runtime-qemu.sh x86-kernels` as its catch, which
  builds and runs that binary in a container on any host.
  `test/aes-runtime-qemu.sh` also runs both suite loops on a CPU model
  without AVX2, where the rows with the AES bit pass on the 128-bit
  loops and the rows that add `CH_CPU_VAES` die of SIGILL.

  What holds `aes_extern.c`. `test/aes_extern_hook.c` is the hook every
  `AES=extern` test binary links: `quic_aes_soft.c`'s cipher under other
  names, for both key lengths, which aborts the binary on any other
  length. Over it run FIPS 197, SP 800-38D and RFC 9001 Appendix A in
  `bin/quic_test_extern`, which also checks what each expansion writes at
  the exact bound `aes_block.h` states; RFC 8448's record in
  `bin/aes_suite_test_extern`; the QUIC suite computation in
  `bin/quic_suite_test_extern`; both loop tests; the Wycheproof AES-GCM
  suite; the AES rows of the Lean differential in `bin/diff_quic_extern`;
  and e2e's client and server tests against OpenSSL under each suite.
  `aes-extern-256-cipher-passes-128-key.violation` tells the hook an
  AES-256 key is 16 bytes, `aes-extern-256-expansion-stores-16.violation`
  stores half of an AES-256 key; each requires `bin/quic_test_extern` to
  fail. A store one byte past the AES-128 schedule has no violation file,
  because gcc refuses it at compile time under `-Werror=array-bounds`;
  under clang the marker byte in `bin/quic_test_extern` catches it. The
  `aes_extern` proof holds the four entries to the hook's contract over a
  stub of it. None of this is a timing measurement, and the hook these
  tests link is a stand-in: what the image's peripheral computes is the
  image's to test.

  What the compiler refuses, in any source that does not include
  `aes_public_key.h`: declaring an `aes_public_key`, declaring an array of
  them, assigning one, and writing a field of one. `quic_session.h`, which
  declares `ch_quic`, declares no member of that type, so
  `q->initial_tx.key.round_keys` names nothing.

  What the Semgrep rule reads, in two branches. The family is `aes_`,
  `gcm_` and `ch_aes_`; the third is there because an `AES=extern`
  build leaves `ch_aes_block` to the image, and a library source calling
  it would run AES on a key of its choosing exactly as a call to `aes_`
  would. The three implementation sources join `aes.c` and
  `gcm.c` on the exclude list, as definition sites.
  - *A call* to a name beginning `aes_`, `gcm_` or `ch_aes_`.
    `test/violations/inv26-aes-on-traffic-key.violation` seals a 1-RTT
    packet with `aes_encrypt_block` over a `quic_keys` set,
    `inv26-gcm-on-traffic-key.violation` opens one with `gcm_open`, and
    `inv26-aes-mask-on-1rtt-path.violation` writes `quic_hp_mask` with
    the §5.4.3 AES form over a key `quic_hp_key_init` derived from a
    traffic secret. Each requires `test/lint-invariants.sh` to fail.
  - *The same name as a value*: `&aes_encrypt_block`, a function pointer
    initialized or assigned from the name, the name passed as an
    argument. The call branch reads none of these, because the later
    call through the pointer names no `aes_` symbol at all, so taking
    the address alone used to defeat the rule.
    `inv26-aes-entry-taken-as-value.violation` is that edit and requires
    `test/lint-invariants.sh` to fail.

  The rule carried two initializer patterns, `aes_public_key $K = ...;`
  and `aes_key_schedule $K = ...;`, and they are gone. An initializer
  needs the type's body, and outside the three sources there is no body,
  so the branch had nothing left to catch that the compiler does not
  catch first.

  What `make lint-quic-surface` reads, so the rule's own premise is
  checked rather than assumed. It fails when `aes.h`,
  `aes_block.h`, `gcm.h`, `ghash_hw.h` or `gcm_hw.h` declares a
  function or a function-like macro outside the `aes_`, `gcm_` and
  `ch_aes_` family, because the rule matches names;
  `inv26-cipher-entry-off-prefix.violation` adds a `quic_encrypt_block`
  entry and requires `test/lint-quic-surface.sh` to fail. It fails when
  either header gives a type a body, because that would put a key back
  within reach of every file that includes them. And it fails when any
  library source outside `aes.c`, `quic_initial.c` and `quic_retry.c`
  includes `aes_public_key.h`, which is the one line that undoes the
  opacity; `inv26-key-header-fourth-reader.violation` adds that include
  to `quic_packet.c` and requires `test/lint-quic-surface.sh` to fail.
  `tools/quic-footprint.py` holds all three comparisons and prints their
  counts.

  One check holds the admitted code rather than its callers:
  `proof/aes_harness.c` proves the key expansion memory-safe at its
  real bound, and `inv26-aes-schedule-past-round-keys.violation` runs
  the schedule one word past `round_keys` and requires
  `proof/prove-one.sh aes` to fail.

  **What review still has to check.** Three shapes, and no check in this tree
  reads any of them.
  - *A function-like macro whose body holds the call.* A source that is
    not one of the two permitted callers writes
    `#define MASK(k, s, o) aes_encrypt_block_hp(k, s, o)` and calls
    `MASK`. Semgrep parses C expressions, not macro bodies, so neither
    branch fires. `lint-quic-surface` reads the macros `aes.h` and
    `gcm.h` declare, not the macros other files define.
  - *Token pasting.* `#define CIPHER(stem) aes_##stem`, called as
    `CIPHER(encrypt_block)(...)`, puts no `aes_` identifier in the file
    at all, so there is no name for the rule to read.
  - *A traffic secret written into `initial_dcid`.* The field is public
    by design and the derivation is constant time, so the leak the
    invariant exists to prevent does not follow, but the write is still
    a key the TLS key schedule derived being fed to this path. A diff
    that writes `initial_dcid` from anything but a connection ID the
    caller passed is the shape to stop.

  Tripwire grade, for the reason INV-5 states: the Semgrep rule matches
  names, so it catches honest drift, not a reintroduction under another
  name. The compiler's half of this invariant is not a tripwire — an
  incomplete type refuses every spelling of the same edit — but the
  allowlist that keeps it incomplete is one, and a fourth name added to
  `KEY_HOLDERS` in `tools/quic-footprint.py` is a diff a reviewer looks
  for.
- **Violation.** A PR reuses `aes_encrypt_block` for the 1-RTT header
  protection mask, or seals a Handshake packet with `gcm_seal`, so a key
  `keysched.c` derived indexes a lookup table and the gain
  `docs/decisions.md` entry 6 states is gone.
- See [decisions: Cryptography](decisions.md#cryptography) and
  [quic](quic.md).

### INV-23 — no division in the ML-KEM module

- **Claim.** The ML-KEM sources contain no `/` and no `%` operator.
  Every modular reduction is a Barrett or Montgomery multiply-shift
  against a named constant, and every loop bound is a written-out
  literal.
- **Mechanism.** KyberSlash (2024) was a family of timing leaks from
  compilers emitting a division instruction on secret-derived values
  in Kyber's compression step; libraries that reduced by
  multiply-shift were unaffected. A rule on the operator is coarser
  than a rule on secrecy, and that is the point: semgrep cannot know
  which values are secret, so the module gives up the operators
  entirely and the question never comes up.
- **Check.** Semgrep-structural (`inv-23-no-division-in-mlkem`): any
  `/`, `%`, `/=`, or `%=` in an `mlkem*` source fails the lint.
- **Violation.** A PR compresses a coefficient with `x % MLKEM_Q`
  because it reads better than the Barrett sequence, and a target's
  divider leaks the coefficient through its cycle count.

### INV-22 — the server's flight arrives in one order

- **Claim.** The client accepts exactly the server message orders
  RFC 9846 §4 allows and no others: one ServerHello, one
  EncryptedExtensions, no certificate flight after a ServerHello that
  selected the PSK, Certificate then CertificateVerify then Finished
  when the server authenticates with a certificate, which under
  TRUST=webpki includes a server that declined the ticket the hello
  offered, at most one HelloRetryRequest and only as the
  opening message, no ticket, key update, or application data before
  the Finished, and no record read after a close_notify. The order is
  the same whether the certificate is checked against a pinned server
  key (a raw mode) or a pinned CA (a CA mode).
- A close_notify closes its sender's direction and no other (RFC 9846
  §6, rfc9846.txt:3767-3768, and §6.1, rfc9846.txt:3857-3864), and this
  holds for either role, because the client and the server read through
  the one `ch_read`. The `ch_read` that reads the peer's close_notify
  returns 0, sends nothing and leaves `ch_tls.state` at
  `CH_ST_CONNECTED` with `ch_tls.read_closed` set. Every later
  `ch_read` returns 0 without calling `cfg.recv`, so a record the peer
  sends after its close_notify is never read, which is how §6.1's rule
  that such data MUST be ignored is kept (rfc9846.txt:3837-3839).
  `ch_write` keeps sending, and `ch_close` sends this side's
  close_notify and sets `CH_ST_CLOSED`.
- An error alert closes the connection on both sides at once (RFC 9846
  §6.2, rfc9846.txt:3890-3893), and this holds for either role and
  every TCP driver. An error alert is any 2-byte alert record whose
  description is neither close_notify nor user_canceled, whatever its
  level byte (§6, rfc9846.txt:3779-3782). The call that reads one, in
  the handshake or after it, returns `CH_EPROTO`, wipes, marks the
  session failed, sends nothing (a tcp-nonblocking session stages and
  pushes no alert record), and records the description in
  `ch_tls.alert_received` for `ch_alert_received` (alert.h). The
  handshake reads an alert in the clear even once its read key is
  installed, because a peer that failed before it installed its own
  write key has none to protect it with. A record of the alert type that
  is not one 2-byte alert is not an alert (§5.1,
  rfc9846.txt:3475-3478), and the reader answers it with decode_error
  (rfc9846.txt:3785-3788).
- **Mechanism.** The server writes its own flight in the order the
  client reads it, by call position in `srv_handshake.c`,
  `srv_tcp_nonblocking.c` and `srv_quic.c`, and sends its one
  NewSessionTicket after the client Finished verifies and never with the
  flight. `handshake.c` reads the flight as a straight line —
  `hello_exchange`, then `hsa_server_auth`, then `expect_finished` — and
  each step compares the message type against the one it expects,
  answering `ALERT_UNEXPECTED_MESSAGE` otherwise. There is no state
  variable to desynchronize; the order is the call order. Every one of
  those type checks sits outside the `CH_TRUST_CA` conditionals, which
  only add chain verification between Certificate and
  CertificateVerify, so both trust builds compile the same order from
  the same lines. All three client drivers take the one fork in the
  order from `ch_tls.psk_selected`, which `hsf_accept_server_hello`
  writes from the ServerHello, and not from `cfg.psk`, which says only
  what the hello offered. After the handshake, `tls.c`'s
  `dispatch_one_record` answers a close_notify with `close_read_side`,
  which wipes the read secrets and sets `read_closed`, and `ch_read` tests
  `read_closed` before it reads a record. Nothing on that path calls
  `ch_close` or `tlsi_send_alert`, and `ch_write` does not test
  `read_closed`. Every other alert record goes to `hsr_refuse_alert`
  (handshake_record.c), which all four TCP readers call: the two
  handshake readers, `tls.c`'s `read_alert` and `handshake_post.c`'s
  reader of a split message. It checks the length and writes
  `alert_received`, and the two funnels that could answer, `tlsi_fail`
  and `tcp_nonblocking_fail`, send and write nothing once that field is
  set.
- **Check.** Lean theorem (17 in `Spec/Handshake.lean`, over every
  trace the model admits; `accepts_decompose` bounds the flight at 4
  messages in the spec's `psk` Mode and 6 in its `pinned` Mode);
  `handshake_sequence_test`, exhaustive over 466,286 sequences — all eleven letters
  to depth 5, and the six handshake letters to depth 6 so the longest
  flight the model admits is reached — in both auth modes, comparing
  the real client's verdict against that model. It links a raw-mode
  only, so the CA build's order rests on the shared lines named above
  plus the e2e run, not on the oracle; CBMC (`handshake` harness) for
  memory safety only, not for order. The server's side is tested, not
  proved: a resumed flight of EncryptedExtensions and Finished alone is
  counted by bin/tcp_nonblocking_loop_test and bin/quic_loop_test and resumed by
  s_client in test/e2e.sh, and three `srv-certificate-on-resumed-`
  violations, one per driver, require each to object to a Certificate in
  it. The TRUST=webpki fork is tested per driver: the declined-ticket
  rows of bin/webpki_resume_test, bin/webpki_resume_tcp_nonblocking,
  bin/webpki_loop_tcp_nonblocking and bin/quic_loop_webpki, and test/e2e.sh's
  webpki-resume-declined test against a second s_server.
  `inv22-webpki-decline-fails-closed`, `inv22-webpki-fallback-reports-psk`
  and one `inv22-*-driver-forks-on-cfg-psk` violation per driver require
  them to fail, and the quic_step harness proves the QUIC table takes
  the fork from `psk_selected`.
  The server reads the client's side the same way: a tcp-nonblocking server
  stops at the record that completes the handshake, so application data
  the client sends in the same delivery as its Finished is left for
  `ch_read` rather than read by the finished handshake.
  `test/tcp_nonblocking_coalesced_tests.h` delivers the Finished and one
  application record in one `ch_srv_tcp_in` call, and
  `test/violations/inv22-srv-record-in-reads-past-finished.violation`
  keeps the loop going past the Finished and requires
  `bin/tcp_nonblocking_loop_test` to fail. A QUIC server refuses what the
  same delivery carries after the Finished instead, because RFC 9001
  §4.1.3 makes those bytes data at a level it is leaving, and it refuses
  them before `srv_complete` empties `cfg.buf`. `test/quic_loop_close.h`
  delivers a Finished and a KeyUpdate in one `ch_srv_quic_crypto_in` call
  and requires 0x010a (RFC 9001 §6) and no ticket, and
  `test/violations/inv22-srv-quic-drops-bytes-after-finished.violation`
  removes the refusal and requires `bin/quic_loop_test` to fail.
  The close_notify rule is tested three ways, not proved: `tls.c` has
  no harness (docs/verification.md, "What rests on tests, not proofs").
  `bin/unit`'s `test_peer_close_notify` (`test/session_post_tests.h`)
  queues a record behind the close_notify and requires every later
  `ch_read` to return 0 with the record unread, no send call, and
  `ch_write` and `ch_close` to send under the write key.
  `bin/tcp_nonblocking_loop_test` (`test/tcp_nonblocking_close_tests.h`)
  closes one direction at a time between the two tcp-nonblocking drivers
  and counts each end's send calls, so the `ch_read` that reads a
  close_notify is measured to send nothing, on the client and on the
  server. `test/e2e.sh`'s go-half-close test runs it against Go's
  `CloseWrite`, which sends a close_notify and keeps reading: the server
  logs the lines the client sent after that close_notify, then the
  client's own. Three violations each break one term:
  `inv22-read-answers-close-notify`, which
  `bin/tcp_nonblocking_loop_test` catches, and
  `inv22-read-past-close-notify` and
  `inv22-write-refused-after-close-notify`, which `bin/unit` catches.
  The error alert rule is tested, not proved, over the same three
  binaries and the blocking loop. `bin/unit` (`test/session_alert_tests.h`)
  reads a connected session's error alert at level 2, at level 1 and
  with an unknown description, and one between two records of a split
  message: no send call, the keys wiped, and the description in
  `ch_alert_received`. It reads alert records of one byte and of three,
  either side of the 2 bytes that are one alert, and requires one
  decode_error. `bin/tcp_blocking_loop_test`
  (`test/tcp_blocking_alert_tests.h`) and `bin/tcp_nonblocking_loop_test`
  (`test/tcp_nonblocking_alert_tests.h`) run the same two lengths in each
  handshake: the client reads the alert in place of the server's flight
  and under the server's handshake key, and the server reads it in place
  of the ClientHello, in the clear after its flight and under the
  client's handshake key. The tcp-nonblocking one also reads it after
  the handshake on both ends, and requires each end to stage and push
  nothing after a fatal alert and to emit decode_error after a 3-byte
  one. Six violations each break one term:
  `inv22-fail-answers-peer-alert` and `inv22-peer-alert-not-recorded`,
  which `bin/unit` catches; `inv22-alert-length-unchecked`, which
  `bin/unit` catches; `inv22-tcp-nonblocking-needs-answer-to-peer-alert`
  and `inv22-tcp-nonblocking-drops-clear-alert-once-keyed`, which
  `bin/tcp_nonblocking_loop_test` catches; and
  `inv22-blocking-drops-clear-alert-once-keyed`, which
  `bin/tcp_blocking_loop_test` catches.
- **Violation.** A PR relaxes one type check to tolerate a message a
  peer "usually" sends early, and a flight with a skipped
  CertificateVerify authenticates. This is the SMACK and FREAK class:
  invisible to memory-safety proofs and to a golden-path e2e run. Or a
  PR answers the peer's close_notify with an immediate close_notify of
  its own, as TLS 1.2 required, which drops what this side still had
  to send and sends from inside a read. Or a PR answers the peer's
  fatal alert with one of its own, or drops an alert in the clear
  because the read key is already installed.
- See [decisions: Cryptography](decisions.md#cryptography), and entry 75
  for the alert rule.

## Lifetime and state

### INV-17 — secrets die at phase boundaries

- **Claim.** Handshake secrets are wiped at CONNECTED; every failure
  path wipes through `tlsi_wipe`, or through `quic_fail` under
  `TRANSPORT=quic-nonblocking`; the DRBG erases its key forward after each output.
  A tcp-nonblocking handshake failure wipes through `tcp_nonblocking_wipe`
  right after it has sealed the alert record it sends, so the driver
  emits that record and keeps no key (INV-13).
  A failure on the peer's fatal alert is one of those paths: it sends
  nothing (INV-22) and wipes as every other failure does, which
  `bin/unit`'s `test/session_alert_tests.h` checks key byte by key byte.
  The peer's close_notify is a phase boundary for the read direction
  alone. Nothing is read after it (INV-22), so the `ch_read` that reads
  it wipes every secret only a read uses: `ch_tls.rd`, `rd_secret` and
  `res_master`, which only taking a NewSessionTicket uses. It keeps `wr` and
  `wr_secret`, because the write direction stays open, and `exp_master`,
  because `ch_export` is not a read; `ch_close` wipes all of them, and
  so does a failure.
  The one exception is the QUIC failure path's write keys. `quic_fail`
  keeps, at each level whose write bit in `ch_quic.levels_ready` is set,
  the bytes that level seals with: `initial_dcid` and `initial_dcid_len`
  at the Initial level, `handshake_tx` and `handshake_hp_tx`, and `app_tx`
  and `app_hp_tx`. It wipes the write keys of a level whose bit is clear,
  every read key, `hs` and the traffic secrets, and clears every read bit.
  The kept keys serve one CONNECTION_CLOSE packet per level, which
  `ch_quic_seal_close` seals and then wipes that level's keys and clears
  its bit; `ch_quic_close` wipes any left (docs/decisions.md 57).
- **Mechanism.** Fail-closed policy plus fast-key-erasure
  construction in drbg.c. Under `TRANSPORT=quic-nonblocking`, both drivers fail
  through `quic_fail`, and the write bit is what admits the one close.
- **Check.** Convention; the wipe sits in the single `tlsi_fail`
  funnel, so review of that one function covers every error path. The
  QUIC exception is checked three ways. The `quic_driver` proof shows
  that every failure path in `quic.c` leaves no read key, no read bit,
  no traffic secret and no write key at a level without its bit, and that
  `ch_quic_seal_close` seals only for a failed session, once per level,
  wiping that level's keys. `bin/quic_driver_test` and
  `bin/quic_loop_test` (`test/quic_loop_close.h`) read the session's bytes
  after the failure and after each seal, for the client and for the
  server. Five violations each break one rule:
  `inv17-quic-fail-keeps-read-key`, `inv17-quic-close-sealed-twice`,
  `inv17-quic-close-keeps-write-key` and `inv17-quic-open-after-failure`,
  which `bin/quic_driver_test` catches, and
  `inv17-srv-quic-fails-without-close-keys`, which `bin/quic_loop_test`
  catches. One
  wipe inside a phase has a test: a `TRUST=webpki` client wipes the
  ML-KEM seed once the ServerHello selects x25519, and
  `inv17-x25519-keeps-mlkem-seed` requires `bin/webpki_session_test` to
  fail when it does not. A server that ran X25519MLKEM768 keeps the ML-KEM
  shared secret in `handshake_state.mlkem_ss` from the ServerHello to the
  key schedule, and `srv_kex_secret` wipes it on both exits with the
  x25519 key pair; the `srv_kex` harness proves it, and
  `inv17-srv-keeps-mlkem-secret` requires `bin/srv_flight_test` to fail
  when the wipe goes. The 32 bytes of encapsulation randomness die inside
  the call that drew them. The P-256 scalar of a secp256r1 exchange
  (decisions.md 63) lives in `handshake_state.p256_priv` from the draw to
  the key schedule on both sides: a webpki client draws it when a retry
  names secp256r1, wipes the first hello's x25519 and ML-KEM key pairs
  then, and wipes the scalar in `handshake_groups.c`'s `p256_secret`; a
  server draws it in `srv_kex_share` and wipes it in `srv_kex_secret`,
  each on both exits. The `handshake_groups` and `srv_kex` harnesses prove
  both wipes, and `inv17-client-keeps-p256-scalar` and
  `inv17-srv-keeps-p256-scalar` require `bin/webpki_session_test` and
  `bin/srv_flight_test` to fail when either goes. A `TRUST=webpki` client whose ticket a server
  declines wipes the PSK's early secret and binder key in
  `hsf_accept_server_hello`, the moment the ServerHello declines, and
  derives the early secret of no PSK in their place;
  `inv17-webpki-decline-keeps-psk-early-secret` requires
  `bin/webpki_resume_test` to fail when they survive. The read-direction
  wipe at the peer's close_notify sits in `tls.c`'s `close_read_side`,
  and `bin/unit`'s `test_peer_close_notify` reads the session's bytes
  after it: `rd`, `rd_secret` and `res_master` all zero, `wr` and
  `wr_secret` byte for byte what they were. Two violations each break
  one half: `inv17-close-notify-keeps-read-key` and
  `inv17-close-notify-wipes-write-key`, which `bin/unit` catches.
  Wipes inside a call have tests too. The vector Poly1305
  wipes the powers of the one-time key's r that it computes, r^2, r^3
  and r^4, when each call ends (decision 83). `bin/poly1305_equiv_test`
  copies the stack below a call and requires none of them there, and
  `poly1305-vector-keeps-powers` drops the wipe and the test catches it.
  `ch_p256_key_from_pem` wipes the base64 accumulator, the decoded key
  DER and its copy of the scalar on every path before it returns
  (docs/decisions.md 131). `bin/pem_files_test` copies the stack below a
  success and a refusal. It requires no 8 bytes of the scalar there, in
  either byte order. `inv17-pem-key-der-not-wiped` and
  `inv17-pem-key-scalar-not-wiped` each drop one wipe, and the test
  catches each. The accumulator's wipe rests on review. The accumulator
  holds 4 bytes at most, and clang for arm64 keeps it in registers, where
  no search of the stack finds it.
  A host object's stored powers of an AES-GCM key's hash subkey are wiped
  with the key (docs/decisions.md 234). `rec_dir_init_suite` and
  `quic_keys_init_suite` wipe them before they key, so a direction keyed
  under ChaCha20, or without the AES bit, after an AES-GCM key holds none.
  `inv17-record-rekey-keeps-ghash-powers` and
  `inv17-quic-rekey-keeps-ghash-powers` drop those wipes, and
  `bin/aes_suite_test` and `bin/quic_suite_test` catch each.
  A failure and a close wipe the powers with the direction or the key set
  that holds them. `bin/webpki_loop_aes` and `bin/quic_loop_aes` read a
  session's bytes after each: 256 zero bytes in each direction, in the
  three receive sets at a failure, and in the send set after its one
  CONNECTION_CLOSE. `inv17-session-wipe-keeps-ghash-powers` and
  `inv17-quic-close-keeps-ghash-powers` each stop a wipe at the powers,
  and each binary catches its own.
  `gcm_traffic_key_store` wipes the schedule and the hash subkey it
  computed on its frame, and `gcm_powers_hw` the state it computed the
  powers in. `test/ghash_powers_tests.h` copies the stack below a store
  and requires no round key, no hash subkey and no power there, and
  `inv17-ghash-powers-store-keeps-state` and
  `inv17-ghash-powers-store-keeps-subkey` each drop one wipe. A seal and
  an open on stored powers leave no copy of a power: the stack searches of
  `bin/ghash_equiv_test`, `bin/aes_equiv_test` and
  `bin/gcm_avx512_equiv_test` run a second time with stored powers.
  The AVX2 Poly1305 computes r^2 to r^8 and wipes them the same way
  (decision 110). The same binary searches the stack below its calls, and
  `poly1305-avx2-keeps-powers` drops that wipe and the binary's x86-64
  build under qemu catches it. The one-pass ChaCha20-Poly1305 of
  `aead_avx2.c` computes the same powers through the same steps and wipes
  them, wipes its input words, which hold the key, and ends each entry
  with VZEROALL (decision 199). `bin/aead_avx2_equiv_test` searches the
  stack below a seal and an open for the key and the powers and reads
  ymm0 to ymm15 back, and `inv17-aead-avx2-seal-keeps-key` and
  `inv17-aead-avx2-open-registers-not-cleared` are caught by its x86-64
  build under qemu. Its Poly1305 steps keep r in two 64-bit limbs in
  general registers (decision 206), which the seal and the open wipe; the
  binary searches for the two limbs side by side, and
  `inv17-aead-avx2-keeps-r-limbs` drops that wipe and is caught the same
  way. The AVX-512 one pass of `aead_avx512.c` computes the AVX-512 IFMA
  Poly1305's powers through the same steps, in `poly1305_ifma_group.h`,
  and wipes them, wipes its input words, which hold the key, and ends its
  seal with `avx512_wipe_registers` and its open with
  `chacha20_avx512_xor`, which now wipes its own input words and ends the
  same way (decision 226). `bin/aead_avx512_equiv_test` searches the
  stack below a seal and an open for the key and r^2 to r^16 and reads
  zmm0 to zmm31 and k1 to k7 back as zero after each, on a CPU with
  AVX-512 IFMA or under SDE: `inv17-aead-avx512-seal-keeps-key` and
  `inv17-aead-avx512-keeps-powers` drop a wipe and are caught there, and
  `inv17-aead-avx512-seal-keeps-registers` drops the register wipe, which
  `test/chacha-builds.sh` catches on every machine. A row pass holds the
  key's words 0 to 3 in every quarter of one vector and words 4 to 7 in
  every quarter of the next, so two such vectors side by side in a frame
  spell the key. `rows_keystream` gives each input row to its own sum and
  holds no array of the four (decision 228). `chacha20_avx512_xor` loads
  the key once to write the input words, and each function that reads
  the words is out of line, so the loaded key is dead once it is stored;
  inlined readers let gcc 13 and clang 23 keep it in a register and save
  it in the entry's frame. The binary also searches the stack below one
  row pass of `chacha20_avx512_xor`.
  `inv17-chacha-avx512-rows-keep-key` restores the array and is caught
  there under gcc. `test/chacha-builds.sh` requires the entry to call
  `row_pass` and `pass_with_rows`, and catches
  `inv17-chacha-avx512-row-pass-inline` and
  `inv17-chacha-avx512-pass-with-rows-inline` on every machine.
  `chacha20_avx2_xor` wipes its own input words too, at every length,
  since they hold the key side by side. `bin/chacha20_equiv_test` searches
  the stack below five calls of it, from one byte to a pass and a part of
  a second, on a CPU with AVX2, and catches
  `inv17-chacha20-avx2-words-kept`.
  `chacha20_block`, which keys Poly1305 for `aead.c` in every build, and a
  device object's `chacha20_xor` each call a body that is never inlined
  and then wipe `CHACHA20_BELOW_LEN` bytes of the stack below, in
  `sha3.c`'s form (decision 229). `bin/chacha20_wipe_test` measures each
  body's depth against the length and searches the stack below each
  entry for the key and for any block's rounds, and catches
  `inv17-chacha20-block-skips-wipe-below`,
  `inv17-chacha20-xor-skips-wipe-below` and
  `inv17-chacha20-wipe-below-too-short`. A host object's `chacha20_xor`
  and `chacha20_xor_cpu` call a path and then wipe the stack below their
  own frame: `CHACHA20_XOR_BELOW_LEN` bytes, 1,280, after the 128-bit,
  SVE2 and AVX2 paths, and `CHACHA20_AVX512_BELOW_LEN` bytes, 2,816,
  after the AVX-512 kernel (decision 274). Each path keeps the state's
  rows and keystream in spill slots that its own wipes cannot name.
  `bin/chacha20_equiv_test` measures each path's depth against its
  length, and lint-stack holds each frame of a path's file under its
  length less 512 bytes. `bin/residue_diff_host` runs each entry twice
  with two keys and catches `inv17-chacha20-xor-host-skips-wipe-below`,
  `inv17-chacha20-xor-cpu-skips-wipe-below`,
  `inv17-chacha20-avx2-skips-wipe-below` and, on a CPU with AVX-512 IFMA
  or under SDE, `inv17-chacha20-avx512-skips-wipe-below`.
  `test/lint-stack-webpki.sh` catches
  `inv17-chacha20-avx512-wipe-below-too-short` and
  `inv17-chacha20-path-wipe-below-too-short` on every machine.
  At `-Os` gcc compiles functions out of line that `-O2` inlines, so
  `bin/chacha20_equiv_test_os`, `bin/poly1305_equiv_test_os`,
  `bin/aead_avx2_equiv_test_os` and `bin/aead_avx512_equiv_test_os`
  measure the same depths there (decision 377).
  `inv17-chacha20-avx512-pass-input-apart` names the first as its check,
  which needs a CPU with AVX-512 or SDE.
  `poly1305_update` and `poly1305_final` call a body and then wipe the
  stack below their own frame by the length of the path the body ran
  (decision 288). Both objects wipe `POLY1305_BELOW_LEN` bytes, 640,
  after the block loop on the decomposition, so a host object's copy
  under its own names compiles to a device object's code. The native
  copy wipes `POLY1305_NATIVE_BELOW_LEN`, 512, after the loop on the
  native multiply. It wipes `POLY1305_VECTOR_BELOW_LEN`, 1,536, after the
  128-bit path, and `POLY1305_AVX2_BELOW_LEN`, 2,688, and
  `POLY1305_IFMA_BELOW_LEN`, 2,816, after the two x86-64 kernels. The
  one-pass AEAD calls the Poly1305 update that wipes nothing, and
  `aead.c` wipes `AEAD_AVX2_BELOW_LEN` bytes, 2,880, or
  `AEAD_AVX512_BELOW_LEN`, 5,632, below the pass, so each path is wiped
  once. `rec_seal` and `rec_open` wipe their copy of the nonce, which
  gives back the IV through the public sequence number.
  `bin/poly1305_equiv_test`, `bin/aead_avx2_equiv_test` and
  `bin/aead_avx512_equiv_test` measure each path of the native copy and
  the one pass against its length. `bin/poly1305_wipe_test` measures the
  bodies on the decomposition in each lane that runs
  `bin/residue_diff_test`. lint-stack
  holds each frame of a path's file under its length less 512 bytes.
  `bin/residue_diff_host` catches `inv17-poly1305-update-skips-wipe-below`,
  `inv17-poly1305-final-skips-wipe-below`,
  `inv17-poly1305-avx2-skips-wipe-below`,
  `inv17-aead-avx2-seal-skips-wipe-below` and
  `inv17-aead-avx2-open-skips-wipe-below`, and under gcc
  `inv17-poly1305-vector-skips-wipe-below`. On a CPU with AVX-512 IFMA or
  under SDE it catches `inv17-poly1305-ifma-skips-wipe-below`,
  `inv17-aead-avx512-seal-skips-wipe-below` and
  `inv17-aead-avx512-open-skips-wipe-below`. `bin/residue_diff_test`
  catches `inv17-record-seal-keeps-nonce`, `inv17-record-open-keeps-nonce`
  and, under gcc, `inv17-poly1305-loop-skips-wipe-below`.
  `bin/poly1305_wipe_test` catches `inv17-poly1305-wipe-below-too-short`,
  and `bin/poly1305_equiv_test` catches
  `inv17-poly1305-native-wipe-below-too-short`.
  `test/lint-stack-webpki.sh` catches
  `inv17-poly1305-vector-wipe-below-too-short` on every machine. Where gcc
  builds for x86-64 it catches `inv17-poly1305-avx2-wipe-below-too-short`,
  `inv17-poly1305-ifma-wipe-below-too-short`,
  `inv17-aead-avx2-wipe-below-too-short` and
  `inv17-aead-avx512-wipe-below-too-short`. An entry's own frame is live
  while its wipe runs, so no wipe covers it. On x86-64 each Poly1305
  entry that wipes below writes zero to one word of that frame, so the
  frame keeps no register that the compiler pushes to align it. `nonce_of`
  runs out of line, so `rec_seal` and `rec_open` hold the nonce in their
  array alone (decision 292). `test/chacha-builds.sh` compiles both files
  with the pinned clang and catches, on every machine,
  `inv17-poly1305-update-drops-frame-word`,
  `inv17-poly1305-avx2-drops-frame-word`,
  `inv17-poly1305-ifma-drops-frame-word`,
  `inv17-poly1305-final-drops-frame-word`,
  `inv17-entry-frame-word-not-volatile`,
  `inv17-entry-frame-word-on-another-target` and
  `inv17-record-nonce-of-inline`. Each other entry that calls its body and
  then the wipe below holds the same word (decision 293): the entries of
  `chacha20.c`, `sha256.c`, `sha512.c`, `sha3.c`, `x25519.c`, `gcm_hw.c` and
  `gcm_vaes.c`. The script requires the store of each one by name, and
  catches
  `inv17-chacha20-block-drops-frame-word`,
  `inv17-chacha20-xor-drops-frame-word`,
  `inv17-chacha20-xor-cpu-drops-frame-word`,
  `inv17-sha256-update-drops-frame-word`,
  `inv17-sha256-final-drops-frame-word`,
  `inv17-sha512-update-drops-frame-word`,
  `inv17-sha512-final-drops-frame-word`,
  `inv17-sha384-final-drops-frame-word`,
  `inv17-sha512-256-final-drops-frame-word`,
  `inv17-sha3-256-drops-frame-word`,
  `inv17-sha3-512-drops-frame-word`,
  `inv17-x25519-base-drops-frame-word`,
  `inv17-gcm-hw-seal-drops-frame-word`,
  `inv17-gcm-hw-open-drops-frame-word`,
  `inv17-gcm-vaes-seal-drops-frame-word` and
  `inv17-gcm-vaes-open-drops-frame-word`. The AVX-512 IFMA Poly1305 computes r^2 to
  r^16 into one struct of 1,984 bytes and wipes it the same way, and the
  binary's search reads its digits as well, on the instructions and over
  the lane model. That kernel and the AVX-512 ChaCha20 also hold the key's
  values in 512-bit registers, which no C statement names, so each calls
  `avx512_wipe_registers` before it returns: one block of assembly in
  `avx512_wipe.c` that zeros zmm0 to zmm31 and k1 to k7, because
  VZEROUPPER and VZEROALL leave zmm16 to zmm31 (decisions 120 and 121).
  `bin/avx512_wipe_test` sets every bit of those registers and reads each
  back as zero after the call, and `test/chacha-builds.sh` requires a
  zeroing instruction for each and the call in both kernels:
  `inv17-avx512-wipe-skips-zmm31`, `inv17-chacha-avx512-keeps-registers`
  and `inv17-poly1305-ifma-keeps-registers` make each edit, and the script
  catches them. The 512-bit AES-GCM kernel holds round keys, keystream,
  the hash subkey, E(K, J0) and GHASH sums in 512-bit registers, and each
  of `gcm_avx512.c`'s two entries calls `avx512_wipe_registers` after the
  kernel returns (decision 130). On a CPU with what `CH_CPU_AVX512` names
  `bin/gcm_avx512_equiv_test` reads zmm0 to zmm31 and k1 to k7 back as
  zero after each entry, `bin/x86_kernels_test` counts one call of the
  wipe after each kernel call on every x86-64 CPU, and
  `test/quic-builds.sh` requires the call in both entries:
  `inv17-gcm-avx512-keeps-registers` drops it from the seal, and the
  script catches it, and `inv17-gcm-avx512-open-keeps-registers` drops it
  from the open, and the binary catches it on such a CPU or under SDE.
  The AVX2 ChaCha20 and the AVX2 Poly1305 hold the key's
  values in 256-bit registers, and each ends with VZEROALL, which writes
  zero to ymm0 to ymm15 (decision 129). `bin/chacha20_equiv_test` and
  `bin/poly1305_equiv_test` set every bit of the sixteen registers, call
  the kernel and read each back as zero (`test/avx2_registers.h`).
  `inv17-chacha20-avx2-registers-not-cleared` and
  `inv17-poly1305-avx2-registers-not-cleared` put VZEROUPPER in
  VZEROALL's place, and `test/docker-aes-runtime-qemu.sh chacha20-avx2`
  and `poly1305-avx2` catch them. The AVX2 arm of `mldsa_vector.c` holds
  the signer's s1, s2, t0, y and c in 256-bit registers, and each of its
  entries ends with VZEROALL (decision 174), and so do the two row sums
  of `mldsa_row_avx2.h` (decision 349).
  `bin/mldsa_vector_equiv_test` reads the sixteen registers back as zero
  after each entry, and `inv17-mldsa-avx2-registers-not-cleared`, which
  puts VZEROUPPER in one entry's VZEROALL's place, is caught by the
  script's `mldsa-vector` part. By the same decision the 128-bit paths
  of both primitives, `mlkem_vector.c`, `aes_hw.c`, `ghash_hw.c`,
  `gcm_hw.c`, `gcm_vaes.c`, `sha256_hw.c`, `sha512_hw.c`'s arm64 arm,
  `sha3_hw.c` and plain C clear no vector register. The wipe clears no
  stack slot the compiler picked
  for a register: under gcc 13.3 the ChaCha20 kernel leaves bytes that
  depend on the key below its call, and so do the AVX2 and 128-bit paths
  of both primitives, whose Poly1305 running sums give r (decision 121).
  No test looks for those bytes.
  `rsa_mont64.c` and `rsa_sign64.c` wipe every array they hold a value
  computed from an RSA key in, twenty-three wipes: the multiplication's
  running sum, with the round's multiple above it; the square's running
  sum and its copy of twice the operand (decision 106); the public
  operation's base and power, which in the signer's check are a
  candidate and what it was raised to; the exponentiation's table and
  the entry its last step read; the reduction's two products and R^3;
  the recombination's qinv and factor; the key test's two primes and
  their product; the check's power; and in `rsa_sign64_sp1` the two
  primes' modulus records, the message's words, the two halves, and the
  candidate as words and as bytes. Any one of those with the message
  factors the modulus, the candidate when its check failed.
  `bin/rsa_sign_equiv_test` copies the stack below a call and requires
  no two words side by side of a value the call held, in seven runs
  under each of an RSA-2048, an RSA-2112 and an RSA-4096 key: a
  signature; a signature under a key with one bit of dp changed, which
  the check refuses; the key test; the key test with one bit of q
  changed, which it refuses; and the reduction, the exponentiation and
  the recombination each called on its own, because inside a signature a
  later call's frame is written over theirs
  (`test/rsa_sign_equiv_pieces.c`). The exponentiation, the reduction,
  the recombination and the signature are wrappers that wipe the stack
  below their bodies, which wipe no array by name (decision 181), so one
  violation file drops each wrapper's wipe: `inv17-rsa-sign64-` with
  `power`, `reduction`, `recombination` and `sp1`, each ending in
  `-wipe-below-dropped`. One more drops each named wipe that remains,
  under `inv17-rsa-crt-`: the key test's `key-test-p`, `key-test-q` and
  `key-test-product`, each ending in `-wipe-dropped`. The test catches each
  under Apple clang 21 for arm64 and x86-64 and under gcc 13.3 for both.
  The rows of `rsa_mont64.c` and `rsa_mont64_addcarry.c` wipe nothing by
  name: every caller that hands them a secret runs under one of those
  wrappers, so no test could see such a wipe go. `table_select` ends
  by writing zero through the pointer its masks went through, so the
  word behind it does not end on the last one; no test can look for a
  word of all ones or of zeros, so the Semgrep rule of INV-16 holds that
  write, and `inv17-rsa-sign64-table-mask-left-in-word` drops it. One
  word alone is no finding in those runs, because no wipe written in C
  names a register a callee saved or a slot the compiler picked; run
  with `CH_RSA_RESIDUE_WORDS=1` they look for one, which is how the
  slots that `rsa_mont64_mont_mul`'s volatile reads removed were found
  (decision 95).
  A value shorter than a word is one those runs cannot look for, and
  the first form of `table_select` left one: clang for arm64 kept the
  digit a step read in a register a callee saves, across a call it made
  from the loop that wrote zeros to the output, and the next
  multiplication saved that register in its frame. So the binary makes
  nine more runs for each key, each one call under two inputs that
  differ in a secret and in nothing a caller sees, and requires the two
  stacks equal in every byte (`test/rsa_sign_equiv_differential.h`):
  the exponentiation under dp and under dq and of two bases, a
  signature under a key and under it with its primes exchanged, a
  signature of two messages, a refused signature under two wrong keys,
  the key test under exchanged primes and under two wrong keys, the
  reduction modulo each prime and the recombination under exchanged
  primes. `table_select` now writes its output in one statement and
  calls nothing. A digit kept in a local of the exponentiation now lies in
  the frame the wrapper's wipe clears, so it needs no violation file of
  its own (decision 181); `inv17-rsa-sign64-table-read-zeroes-first`
  restores the loop of zeros,
  and the Semgrep rule of INV-16 catches it, because only clang for
  arm64 makes that loop a byte that differs.
  Two things no run holds. A register no callee saves keeps what the
  last arithmetic left in it, and code that runs later may store it:
  Darwin's stack probe stores two, so the comparison leaves out the 16
  bytes the probe of its own copy writes. And a compiler that was not
  asked to optimize keeps every local in its frame, where no wipe names
  it: built at `-O0` the nine runs differ in 8 to 249 bytes each. The
  binary makes no run over the stack in such a build or under
  AddressSanitizer, by the answer `test/stack_residue.c` gives every
  such search, and this claim is for an optimized object.
  That binary compiles `ct_wipe.c` into the same unit as the vector
  Poly1305, so the compiler can inline `ct_wipe` at the end of the call,
  as link-time optimization would. `ct-wipe-plain-memset` makes
  `ct_wipe` call `memset` by name instead of storing through volatile
  lvalues; the compiler then deletes the call as a store nothing reads,
  and the test catches it (decisions 91 and 144).
  `ct-wipe-word-store-not-volatile` drops the volatile qualifier from the
  word stores, and `make lint-runtime-symbols` catches the call to
  `memset` that a hosted compile writes in the loop's place.
  `ct-wipe-skips-last-byte` leaves the last byte of a tail, and `bin/unit`
  catches it.
  The wide P-256 files wipe every object they name that held a secret,
  and a compiler also keeps words in stack slots no `ct_wipe` can name.
  So `widemul.h` calls `p256_wide_wipe_below` after each wide call whose
  operands are secret, which wipes the `P256_WIDE_BELOW_LEN` bytes of
  stack under the dispatcher's caller, where the frames of that call lay
  (decision 94). `bin/p256_equiv_test` requires each wide entry to write
  inside that length, requires zero below each of the six dispatchers,
  and looks below a signature and a key exchange for any 64-bit word of
  the private scalar, the nonce, its inverse, z + r d and the shared X
  coordinate. Six `inv17-p256-wide-*-leaves-its-stack` violations each
  drop one dispatcher's wipe, and the binary catches each.
  A session with the multiply bit still runs `p256_scalar_add` and
  `p256_scalar_reduced_mask` on the 32-bit words, which multiply nothing.
  Each names a temporary that gives its operand to whoever reads it: the
  sum z + r d, that sum less n, and the private scalar or the nonce less
  n. So those two routines and the conditional subtraction they share
  with `p256_scalar_reduce` wipe the three arrays (`p256_scalar.h`,
  decision 94). The same binary looks for a word of each difference too.
  A temporary's lifetime ends with its call, and whether a word of it
  stays depends on the compiler, so `proof/p256_scalar_harness.c` counts
  the bytes `ct_wipe` is handed after each routine. Three
  `inv17-p256-scalar-*` violations each drop one wipe, and the proof
  catches each.
  Inside the host object's GHASH, `ghash_hw.c`'s data loop computes the powers
  of H it needs, adds up each pass's products in the same state, and wipes
  both with H when each call ends. It reads each power from that state
  through a volatile lvalue, because both compilers, holding the eight in
  registers across a pass, copied some to stack slots of their own.
  `bin/ghash_equiv_test` copies the stack below one call and requires no
  power of H, no power's two halves added and none of the last pass's sums
  in it. `ghash-hw-powers-wipe-skipped` stops that wipe before the powers,
  `ghash-hw-sums-past-wipe` moves the sums past its end, and
  `ghash-hw-powers-held-in-registers` reads the powers through an ordinary
  pointer; each requires the binary to fail. The loop pads a partial last
  block before the accumulator is live, so no call to `memcpy` makes the
  compiler write the accumulator to a stack slot (decision 373). The same
  binary hashes data that ends in five bytes, requires the accumulator
  before them nowhere in its copy, and catches
  `inv17-ghash-hw-pads-after-passes`. `gcm_hw.c`'s one-pass seal
  and open keep their powers, sums and each pass's keystream in one state
  they wipe when the call ends, and write each pass's output over its
  keystream, so no keystream stays live to that wipe; the same binary
  copies the stack below one seal and one open and requires none of them
  there, the last pass's keystream included.
  `aes_hw.c`'s key expansion keeps every value in a variable of vector
  type and stores the round keys to the caller's schedule alone, on both
  architectures (decision 158). Under a
  `SUITE=aesgcm` build the key is a traffic key, and any one round key of
  AES-128 gives back the key. `bin/aes_equiv_test` clears the stack below
  one expansion of each size, makes the call, and requires no word of the
  schedule, nor any value a step computes, in the bytes the call wrote
  (`test/aes_equiv_residue.h`, decision 123).
  `aes-hw-registers-round-key-on-stack` keeps the round key in a
  volatile variable, and `aes-hw-registers-arm64-round-key-on-stack`
  keeps arm64's in one; `test/docker-aes-runtime-qemu.sh aes-equiv` catches
  each, built for the architecture its edit shows on.
  An AES-GCM open decrypts while it hashes, so a tag that does not match
  finds the plaintext written, and that plaintext exclusive-ored with the
  ciphertext is the keystream of the nonce. `gcm.c` wipes those n bytes
  before it returns 0 (gcm.h, docs/decisions.md 85). `bin/quic_test`'s
  SP 800-38D vectors forge one tag bit and require zeros after the call,
  and `gcm-open-keeps-plaintext` drops the wipe and requires that binary
  to fail. `bin/quic_suite_test` forges the tag of a packet with a second
  packet after it in one datagram, and requires the failed open to leave
  the header unprotected, as it does before the AEAD runs, zeros in the
  payload, and the tag and the packet after it as they arrived.
  `sha256_hw.c` and `sha512_hw.c` each keep every value their
  compression function computes from a block in one `block_state`, and
  wipe it when the call ends: the message schedule, the working
  variables and the state the block began with. Under HMAC the first
  block is the key, and the state after it stands for the key (decision
  93). Each reads the state a block began with through a volatile
  lvalue, because gcc 13 on x86-64, holding that state in a register
  across SHA-256's sixty-four rounds, put one half in a stack slot of
  its own. `sha256_of_hw`, `sha384_of_hw` and `sha512_of_hw` also wipe
  the context they hash in. `bin/sha2_equiv_test` copies the stack below
  five kinds of SHA-256 call and six kinds of SHA-512 call, and requires
  no four 32-bit words in a row, or two 64-bit ones, that the call
  computed from its input (`test/sha2_equiv_residue.h`,
  `test/sha2_equiv_residue512.h`). Eight violations each undo one of
  those. `inv17-sha256-hw-block-state-kept` and
  `inv17-sha512-hw-block-state-kept` drop the wipe of a `block_state`;
  `inv17-sha256-hw-whole-message-context-kept`,
  `inv17-sha384-hw-whole-message-context-kept` and
  `inv17-sha512-hw-whole-message-context-kept` the wipe of a context;
  `inv17-sha256-hw-start-state-in-spill-slot` the volatile read; and
  `inv17-sha256-hw-round-input-outside-block-state` and
  `inv17-sha512-hw-round-sum-outside-block-state` each move one value of
  a round out of the `block_state`. The binary catches each under
  `qemu-x86_64` or `qemu-aarch64`, the target its edit shows on. No
  violation drops `sha512_hw.c`'s volatile read: on arm64 neither
  compiler measured puts the state in a slot of its own without it.
  A host object's `sha512.c` wipes more than a file of instructions can
  name. `sha512_compress_blocks` keeps the sixteen words of its schedule
  in its frame, beside whichever working variables its compiler wrote
  to slots of its own, so `sha512.c`'s first arm wipes
  `SHA512_COMPRESS_BLOCKS_BELOW_LEN` bytes of the stack below each call
  of it, in `p256_wide_wipe.c`'s form, and its `sha384_of` and
  `sha512_of` wipe the context they hash in (decision 127).
  `bin/sha2_equiv_test` paints the stack below each of six kinds of
  call, requires the function's frame inside the wiped length, and
  requires no one 64-bit word that the call computed from its input in
  the bytes it wrote (`test/sha2_equiv_residue512_first_arm.h`). Four
  violations each undo one of those, and the binary catches each on
  every machine: `inv17-sha512-host-stack-wipe-before-call` wipes before
  the compression call, `inv17-sha512-compress-blocks-below-len-short`
  wipes 64 bytes, and `inv17-sha384-host-whole-message-context-kept` and
  `inv17-sha512-host-whole-message-context-kept` keep a context.
  The wiped length has to cover the frame under every compiler that
  builds the object, and clang for x86-64 writes the deepest: 264 bytes
  below the caller where gcc writes 200 and no arm64 build over 224.
  Every run of the binary in `make check` is the machine's own compiler
  and every other run in the qemu lane is gcc, so the lane's
  `sha512-stack` part builds it with clang for x86-64.
  `inv17-sha512-compress-blocks-below-len-under-clang-frame` wipes 240
  bytes, which every gcc build passes, and that part catches it. The
  length is for an optimized object, as the signer's claim above is: at
  `-O0` gcc 13.3 and clang 18 report a frame of 4,112 to 7,632 bytes
  for the function, and the binary makes no search of the stack in such
  a build.
  The portable `sha256.c`'s `sha256_of` wipes the context it hashes in
  too, which HMAC-SHA-256 calls for a key longer than a block (RFC 2104
  section 2). `bin/hmac_wipe_test` paints the stack, calls it and then
  `hmac_sha256` with a 100-byte key, and finds neither four of
  SHA-256(key)'s state words side by side nor 16 bytes of the key's
  tail. `inv17-sha256-of-context-kept` drops the wipe. gcc and clang
  at `-O2` then make the wipe below, which decision 268 adds, a tail
  call whose 768-byte array covers the context too (decision 272 as
  amended). `bin/sha256_wipe_test_no_tail` builds the test with no tail
  call, as gcc at `-O0`, `-O1` and `-Og` and clang at `-O0` build, and
  catches the mutant there.
  `sha256_update`,
  `sha256_final` and `sha256_of` each call a body that is never inlined
  and then wipe `SHA256_BELOW_LEN` bytes of the stack below, in
  `chacha20.c`'s form (decision 268): the
  compression function's frame holds the message schedule of each block
  it hashed. `bin/sha256_wipe_test` measures each body's depth against
  the length and searches the stack below each entry, and below
  `hmac_sha256` with a key shorter and a key longer than a block, for
  four schedule words or four state words side by side. It catches
  `inv17-sha256-update-skips-wipe-below`,
  `inv17-sha256-final-skips-wipe-below`,
  `inv17-sha256-of-skips-wipe-below` and
  `inv17-sha256-wipe-below-too-short`. A frame lies deeper when the
  compiler may use more instructions, so check-march builds that binary,
  `bin/chacha20_wipe_test`, `bin/sha3_equiv_test`,
  `bin/residue_diff_test`, `bin/residue_diff_host`,
  `bin/sha2_equiv_test`, `bin/chacha20_equiv_test`,
  `bin/poly1305_wipe_test`, `bin/poly1305_equiv_test`,
  `bin/aead_avx2_equiv_test`, `bin/aead_avx512_equiv_test`,
  `bin/x25519_wipe_test`, `bin/x25519_wipe_test_host`,
  `bin/p256_ecdh_wipe_test` and `bin/p256_ecdh_wipe_test_host` again for
  x86-64-v3 and x86-64-v4, and for arm64 with SHA-3 and with SVE2, and
  runs each where the CPU has the level (decisions 272, 274, 288 and 289).
  A device object's `sha512.c` does the same for its five calls that
  hash, with `SHA512_BELOW_LEN` bytes, 1,024, and its `sha512_of` and
  `sha384_of` wipe their context (decision 270). `bin/residue_diff_test`
  runs each of the five calls, and HMAC-SHA-384, HKDF and the key
  schedule over them, twice with two secrets, and fails on a byte of the
  stack below that differs (decision 269). It catches
  `inv17-sha512-update-skips-wipe-below`,
  `inv17-sha512-final-skips-wipe-below`,
  `inv17-sha384-final-skips-wipe-below`,
  `inv17-sha512-of-skips-wipe-below`,
  `inv17-sha384-of-skips-wipe-below`,
  `inv17-sha512-wipe-below-too-short` and
  `inv17-sha384-of-context-kept`. lint-stack holds `sha512_compress.c`'s
  frame under the length less 128 bytes.
  On x86-64 `sha512_hw.c`, that arm compiled once more, wipes
  `SHA512_AVX2_BELOW_LEN` bytes of the stack below each call of
  `sha512_avx2.c`'s kernel, which leaves the last sixteen schedule
  words of the last block, each plus its constant, in its frame. The
  kernel's vector registers hold schedule words too, which no wipe
  written in C names, so it ends with VZEROALL, which writes zero to
  ymm0 to ymm15 (decision 128). On a CPU with AVX2
  `bin/sha2_equiv_test` requires the kernel's frame, and 16 bytes more
  for a caller at another stack address, inside the wiped length,
  requires no one 64-bit word of the same six kinds of call in the
  bytes they wrote, and reads every word of the sixteen registers back
  as zero after a call of the kernel
  (`test/sha2_equiv_residue512_avx2.h`). Three violations each undo one
  of those, and the binary catches each built for x86-64, under
  `qemu-x86_64`: `inv17-sha512-avx2-copy-never-wipes-stack` drops the
  wipe after the kernel's call, `inv17-sha512-avx2-below-len-short`
  wipes 192 bytes, and `inv17-sha512-avx2-registers-not-cleared` ends
  the kernel with VZEROUPPER. Those runs are gcc builds, under which
  the kernel writes 208 or 224 bytes, and under clang it writes 256 or
  272. `inv17-sha512-avx2-below-len-under-clang-frame` wipes 240 bytes,
  which the gcc build passes, and the lane's `sha512-stack` part
  catches it in the binary clang builds for x86-64. At `-O0` gcc 13.3
  reports a frame of 16,672 bytes for the kernel and clang 18 one of
  27,960, so this length too is for an optimized object. VZEROALL
  clears the vector registers alone: the general registers the ABI lets
  a call change hold words of the state when the kernel returns.
  `sha256.c`'s `compress` and `sha512_compress.c` wipe neither their
  schedule arrays nor their working variables. The entries of
  `sha256.c` and of a device object's `sha512.c` wipe the stack below
  their bodies instead (decisions 268 and 270), and `sha256_of`,
  `sha384_of` and `sha512_of` wipe their contexts. The same binary
  makes the six kinds of call on the device arm too, and requires no
  word of the set below them.
  `sha3_hw.c` keeps the 25 lanes of a state in registers from a
  message's first whole block to its last and writes them to the
  caller's state alone, and `sha3.c`'s `sha3_256` and `sha3_512`, which
  the file compiles once more, wipe the state they hash in. Keccak-f[1600]
  is a permutation, so one whole state gives back each state before it,
  as far back as the input, which under ML-KEM is a secret seed.
  `bin/sha3_hw_equiv_test` copies the stack below ten kinds of call and
  requires no 64-bit word there that the call computed: a lane of any
  state, a column's parity, a value theta adds, or a lane after theta,
  rho or chi of any round, or the complement of one
  (`test/sha3_residue.h`). gcc 13 keeps lanes in stack slots of its own
  choosing in every form of the file tried, so only clang compiles it
  (decision 99). Two violations undo the rule.
  `inv17-sha3-digest-state-kept` drops `sha3.c`'s wipe, and
  `inv17-sha3-hw-lane-in-stack-slot` writes one lane to a slot of its own
  each round. The binary catches both, built with clang for arm64 and run
  under `qemu-aarch64`.
  An x86-64 host object's `sha3.c` runs `sha3_inverted_lanes.h`'s form,
  whose second state is an array on `keccak_f1600_inverted`'s frame
  (decision 216). After the 24 rounds that array holds the state before
  the last round, and `keccak_f1600_inverted_with` writes zeros over it
  with `ct_wipe`. `bin/sha3_equiv_test` hands that function a scratch
  state of its own and requires zeros in it after each of 3,602
  permutations, and `sha3_round` proves the zeros after the 24 rounds
  from the state of zeros. `inv17-sha3-scratch-state-kept` drops the
  wipe, and the test catches it. `sha3_hw.c`'s x86-64 copy runs
  `sha3_andn.h`'s form, whose scratch state `keccak_f1600_andn_with`
  wipes the same way (decision 217). `bin/sha3_equiv_test` reads that
  form's scratch state too, and `inv17-sha3-andn-scratch-state-kept`
  drops its wipe.
  The function of 24 rounds of each form keeps its values in registers
  and in the two states (decision 218). Its loop holds one address of
  the round constants, so a round needs 14 general registers. A build
  that keeps rbp as the frame pointer, as macOS does, has 14 for it.
  Before decision 218 each loop held a count and the table's address.
  clang there wrote a value of theta to a slot below the stack pointer.
  Built as an x86-64 host object, `bin/sha3_equiv_test` searches the
  stack below the same ten kinds of call for the same words. It looks for
  their complements too, since decision 216's form keeps six lanes
  inverted. `bin/sha3_equiv_test_host` is that build on an x86-64
  machine, gcc's in CI. The qemu lane's `sha3-bmi` part runs
  `bin/sha3_hw_equiv_test` for x86-64, built with gcc 13.3, so its
  search covers the copy's ten kinds of call. `make check` builds both
  tests for x86-64 on an Apple silicon Mac and runs them under Rosetta,
  which is the one macOS x86-64 build (`check-rosetta`). The qemu lane's
  `sha3-stack` part builds both with `-fno-omit-frame-pointer` under gcc
  and clang. `inv17-keccak-rounds-loop-counts-rounds` and
  `inv17-keccak-andn-rounds-loop-counts-rounds` give each loop its count
  again. That part catches both, and so does `check-rosetta`.
  A device object and an arm64 host object that clang compiled run
  `keccak_f1600_plain`, whose round computes the state in place, and an
  arm64 host object that gcc compiled runs `sha3_deferred.h`'s form,
  which holds each lane rotated by a constant (decisions 241 and 323).
  Their compilers keep lanes
  and values of theta in stack slots of their own. So in those objects
  each of `sha3.c`'s four entries that can run the permutation calls a
  body that is never inlined. When the body ran the permutation, the
  entry then wipes `SHA3_BELOW_LEN`, 1,024 bytes, of the stack below it,
  where the body's frames lay, through `wipe_frame` and a volatile
  pointer, in `sha512.c`'s form (decision 219). A call that ran no permutation moves bytes between
  the caller's buffer and the context, and gets no wipe.
  `bin/sha3_equiv_test` is a device object's build. There, and in
  `bin/sha3_equiv_test_host` for arm64, the test first calls each body by
  its own name, with no wipe after it. It requires the depth the body
  writes within `SHA3_BELOW_LEN` of its caller, and at least one word of
  the set in the stack below it. Then it searches the stack below the
  same ten kinds of call for the same words. Four of them hold the two
  lengths where an absorb and a squeeze start to run the permutation.
  The deepest body measured wrote 788 bytes, under gcc 13.3 with UBSan
  for mips32r2. `make check` runs the test on every machine. The
  `cross-check` lanes run it for mips32r2 and rv32 under gcc, and
  `m3-check` on Cortex-M3 under the pinned Arm gcc. The qemu lane's
  `sha3-device` part builds it as a device object for x86-64 and arm64
  under gcc and clang, at `-O2` and `-Os`, and for mips32r2 under gcc.
  `lint-stack` holds every frame of `sha3.c` under the length and 512
  bytes more. The `sha3` and `sha3_stream` proofs run each wipe and show
  it covers its array and no byte outside it. Three violations undo the
  rule. `inv17-sha3-absorb-wipe-below-dropped` drops one entry's wipe,
  and `inv17-sha3-absorb-exact-fill-not-wiped` skips the wipe after an
  absorb that fills its block to the last byte. `bin/sha3_equiv_test`
  catches both. `inv17-sha3-below-len-under-mips-frame` makes the length
  704 bytes, which covers every 64-bit build's frames and not
  mips32r2's, and the `sha3-device` part catches it. No test holds the
  attribute that keeps a body out of its entry. The compilers measured
  keep `keccak_f1600` out of line without it, so review holds it.
  Each of `gcm_avx512.c`'s two entries wipes `GCM_AVX512_BELOW_LEN`,
  2,560 bytes, of the stack below its own frame after the kernel returns,
  through `wipe_frame` and a volatile pointer, in `p256_wide_wipe.c`'s
  form (decision 130). The kernel keeps the powers of the hash subkey in
  its frame, and both compilers keep values of their own there: without
  the wipe the prototype's search found H, E(K, J0) and GHASH sums under
  both, and nine round keys under clang. A kernel calls no function:
  every other function of `gcm_avx512_kernel.c` and `gcm_avx512_ghash.h`
  carries `always_inline`, so a kernel's frame is all the stack it
  writes. `lint-stack` holds each kernel's frame under the wiped length
  less 512 bytes, which the Makefile reads from the header, and fails
  where the kernel's object defines another function. For a kernel,
  `-fstack-usage` reported at most 1,152 bytes under gcc 13.3 at `-O2`
  and 2,112 at any level from `-Og` to `-O3` and `-Os`, and at most 952
  under clang 23, for the baseline x86-64 target and for x86-64-v4. The
  proofs `gcm_avx512_wipe` and `gcm_avx512_wipe_quic` show each entry
  wiping exactly that length once, after the kernel and before the
  register wipe, over stubs of the kernel. On a CPU with what
  `CH_CPU_AVX512` names `bin/gcm_avx512_equiv_test` requires each kernel
  function's depth, and 64 bytes more for a caller at another alignment,
  inside the length. After each entry it requires that the stack below
  hold none of the round keys, H, the powers of H, E(K, J0), the GHASH
  sums, and the keystream of the first whole step, the last two and the
  32 blocks past them, and that zmm0 to zmm31 and k1 to k7 read zero.
  `test/quic-builds.sh` requires each entry to call both wipes, and
  compiles the kernel under the ceiling and requires that it make no
  call, on every machine. `inv17-gcm-avx512-stack-wipe-dropped` drops the
  open's wipe, `inv17-gcm-avx512-below-len-short` wipes 1,024 bytes and
  `inv17-gcm-avx512-kernel-calls-a-function` takes `always_inline` off
  `compute_powers`, and the script catches all three;
  `inv17-gcm-avx512-wipe-array-short` halves `wipe_frame`'s array, and
  the proof catches it; and `inv17-gcm-avx512-open-keeps-registers` drops
  the open's register wipe, and the binary catches it on such a CPU or
  under SDE. The length is for an optimized object, as the others above
  are.
  `x25519` and `x25519_base` call `clamp_and_ladder`, which is never
  inlined, and then wipe the stack below their own frame once (decision
  289). The field calls of the ladder keep words of its field elements in
  stack slots that their compiler picks, which no `ct_wipe` can name. Both
  objects wipe `X25519_BELOW_LEN` bytes, 2,432, after the 16-word field's
  ladder, so a host object's copy under its own names compiles to a device
  object's code. A host object's wide copy wipes `X25519_WIDE_BELOW_LEN`,
  3,072, after the wide field's ladder and its table's scan.
  `x25519_adx.c`'s field leaves no word on the stack, and its copy wipes
  nothing. `p256_ecdh_keygen_cpu` and `p256_ecdh_cpu` call a body that is
  never inlined, and then wipe `P256_ECDH_BELOW_LEN` bytes, 1,536, below
  their own frame, after the 32-bit field's point arithmetic or the wide
  files, which wipe below their own calls. `bin/x25519_wipe_test`,
  `bin/x25519_wipe_test_host`, `bin/p256_ecdh_wipe_test` and
  `bin/p256_ecdh_wipe_test_host` paint the stack, call each body with no
  wipe after it, and require the deepest byte it wrote inside the length.
  The device builds run in each lane that runs `bin/residue_diff_test`.
  lint-stack holds `x25519.c`, `x25519_wide.c` and `p256_ecdh.c` under
  their array and 512 bytes, and each frame of `p256_point.c`,
  `p256_field.c` and `p256_scalar.c` under P-256's length less 512 bytes.
  `bin/residue_diff_test` catches `inv17-x25519-skips-wipe-below`,
  `inv17-x25519-base-skips-wipe-below`,
  `inv17-p256-ecdh-keygen-skips-wipe-below` and
  `inv17-p256-ecdh-skips-wipe-below`, and `bin/residue_diff_host` catches
  `inv17-x25519-wide-base-skips-wipe-below`. `bin/x25519_wipe_test`
  catches `inv17-x25519-wipe-below-too-short`,
  `bin/x25519_wipe_test_host` catches
  `inv17-x25519-wide-wipe-below-too-short`, and
  `bin/p256_ecdh_wipe_test` catches `inv17-p256-ecdh-wipe-below-too-short`.
  `test/lint-stack-webpki.sh` catches
  `inv17-p256-ecdh-path-wipe-below-too-short` on every machine.
  `mlk_pke_encrypt`, which an encapsulation and a decapsulation both run,
  wipes `MLKEM_BELOW_LEN` bytes below its own frame after the compression
  (decision 372): 2,048, and 3,072 in `mlkem_avx2.c`'s copy. The frames of
  the compression and of the noise source keep coefficients there, and a
  decapsulation makes them from the message it decrypted. No row of ML-KEM
  holds a mark, and `bin/residue_diff_host` catches
  `inv17-mlkem-encrypt-skips-wipe-below` and
  `inv17-mlkem-wipe-below-too-short`. `mlk_pke_keygen` wipes the same
  length after its last draw, because the noise source and the transforms
  keep coefficients of e (decision 374). Its rows run with one rho for both
  secrets, so the matrix A is the same in both runs. Two of them run it over
  an encoder that keeps a copy of s, so they fail without the wipe under
  each compiler. `bin/residue_diff_test` catches
  `inv17-mlkem-keygen-skips-wipe-below`.
  `bin/residue_diff_test_os` and `bin/residue_diff_host_os` are the same
  two binaries at `-Os`, where gcc keeps small functions apart that `-O2`
  inlines (decision 375). The first catches
  `inv17-mlkem-compress-keeps-coefficients`, and the second catches
  `inv17-ghash-products-in-a-frame` and, on a CPU with AVX2,
  `inv17-chacha20-avx2-quarter-round-apart`.
  `bin/residue_diff_test`, a device object's build, and
  `bin/residue_diff_host`, a host object's, run each call of a row twice,
  with two secrets and the same public inputs, and fail on a byte of the
  dead stack below the caller that differs between the two runs (decision
  269). The host build runs each row under each `ch_cfg.cpu` value that
  picks a path on the CPU it runs on. A row whose call leaves residue
  today names it in a mark and passes, so a mark records a gap in this
  invariant and not a part of it. Four canary rows hold the check: one
  must find a kept copy of its secret, and three must find nothing. The
  check counts the stack below its caller's frame alone, and that frame
  holds 8 bytes of the secret: `bin/residue_diff_test` catches
  `inv17-residue-check-counts-its-caller-frame`.
  `tools/residue-cover.py`, which `make lint-residue-cover` runs, requires
  each function of the headers it reads to have a row, or a line of
  `test/residue_exempt.txt` with a kind and a reason.
- **Violation.** A PR adds an early return between fail and wipe, or
  lets a failed QUIC session keep a read key, or a write key past its
  one close, or keeps the read key once the peer's close_notify has
  arrived, or wipes the write key there, or returns from a failed AES-GCM
  open without wiping the plaintext it wrote.
- See [decisions: Memory and runtime](decisions.md#memory-and-runtime).

### INV-18 — no library-global mutable state

- **Claim.** All state lives in the session struct the caller passes:
  `ch_tls` under `TRANSPORT=tcp-blocking`, `ch_tcp` under
  `TRANSPORT=tcp-nonblocking` and `ch_quic` under
  `TRANSPORT=quic-nonblocking`, in either role. `ch_tcp` and
  `ch_quic` each hold a `ch_tls` beside the driver state that survives
  a return (`tcp_nonblocking.h`, `quic_session.h`), and a call that
  takes no session, such as `ch_srv_check` or the Retry token calls,
  keeps nothing between calls. The library object carries no
  top-level mutable variable outside `drbg.c`, so sessions cannot
  interfere and the whole stack is reentrant per session.
- **Mechanism.** Structural; the reference DRBG (`drbg.c`) is the
  sole documented exception: its key and its seeded flag are
  file-scope variables that every session in the image shares, and
  only a `RAND=drbg` object packages it. A `RAND=session` object
  carries no generator at all: every draw goes to the source the
  session's own `ch_cfg` names (INV-4), so sessions on different
  threads share no entropy state.
- **Check.** Semgrep (`inv-18-no-global-mutable-state`): top-level non-const `static` in
  library sources, drbg.c allowlisted. It is exactly the check that
  would have flagged the DRBG's globals automatically. Graded
  between structural and tripwire: it is a column-anchored regex
  (clang-format puts file-scope declarations at column 0), because
  the C grammar parses const-qualified custom typedefs
  inconsistently. Function-scope statics are not caught; review
  holds that line.
- **Violation.** A PR caches "just one" precomputed table in a
  static and two sessions share fate.
- See [decisions: Memory and runtime](decisions.md#memory-and-runtime).

### INV-19 — bounded stack

- **Claim.** No VLAs, no recursion, and no function frame over the
  build's budget. The budget is 2,560 bytes by default (measured worst:
  `rsa_vp1` at 2,400); 3,072 under `KEX=pq`, where
  `hsf_build_client_hello` holds ML-KEM's 2,400-byte decapsulation key
  (measured 2,640 with clang 23 on arm64); 4,096 under
  `PROFILE=cnsa2`, whose `hsf_build_client_hello` holds ML-KEM-1024's
  3,168-byte key (measured 3,520 with Apple clang 21 on arm64,
  decision 151); and 4,096 under
  `TRUST=webpki`, whose `rsa_vp1` verifies RSA-4096 over 128 words
  (measured 3,168 with clang 23 on arm64 and 3,128 with Arm GNU gcc 16.2
  on the Cortex-M3). The two `rsa_vp1` frames are the 32-bit arithmetic's, which a
  device object compiles. A host object's `rsa_vp1` calls `rsa_mont64.c`,
  whose largest frame is `rsa_mont64_public`'s: 848 bytes at the device
  bound and 1,104 at the `TRUST=webpki` one (Apple clang 21, arm64).
  `rsa_sign64.c`, which a host object alone holds, gets 6,656: a CRT
  signature holds a modulus record for each prime, the message, both
  halves and the candidate at once (measured worst: `rsa_sign64_sp1` at
  4,368 at the 384-byte bound and 5,776 at the 512-byte one with Apple
  clang 21 on arm64, and 4,544 and 6,016 with gcc 13.3 on x86-64), and
  its exponentiation a table of sixteen powers, each as long as a prime
  (3,408 and 4,496, and 3,328 and 4,416).
  `sha512_compress_blocks.c`, which a host object alone holds, gets 384,
  below every other budget: `sha512.c` wipes 512 bytes of the stack below
  each call of its one function, so that frame has to lie inside them
  (measured 224 with Apple clang 21 and clang 23 and 160 with gcc 13.3
  on arm64, and 152 with clang 23 and 176 with gcc 13.3 on x86-64;
  decision 127). `sha512_avx2.c`, which only an x86-64 host object with
  `SUITE=aesgcm`, `HASH=on`, `JWS=on` or `DNSSEC=on` holds, gets the same
  384 for the same reason
  (measured 192 with gcc 13.3 and 248 with clang 18 and clang 23;
  decision 128).
  ML-KEM's own sources, `KEX_HYBRID_SRCS`, get 4,608
  in every build that carries them, `KEX=pq`, every `TRUST=webpki`
  object (decisions.md 53), every server role (decisions.md 54) and
  `PROFILE=cnsa2`: K-PKE encrypt holds the vector r and four
  polynomials (measured worst with clang 23 on arm64: `mlk_pke_encrypt`
  at 3,664 at ML-KEM-768, 4,176 at ML-KEM-1024 and 4,192 in an object
  that runs both ranks, decisions.md 177; 3,712, 4,224 and 4,256 with
  gcc 13.3 on x86-64). `mlkem_avx2.c`, which compiles `mlkem.c`'s text
  once more for x86-64, gets 5,120, `STACK_BUDGET_KEX_HYBRID_AVX2`: its
  noise source holds four PRF streams and their inputs in the K-PKE
  frames (measured with gcc 15.2: K-PKE encrypt at 4,880 in an object
  that runs both ranks and 4,864 at ML-KEM-1024; decisions.md 312).
  That ceiling is
  per file, so a new buffer in any other file of those objects still
  fails at its build's budget. A server's own sources keep the 2,560-byte
  device budget: the largest, `srv_send_server_hello`, holds the
  1,120-byte hybrid share it answers with (measured 1,232 with clang 23
  on arm64). A device client that cannot spare the budget builds the
  classic key exchange; a server has no classic-only build.
- **Mechanism.** Compiler-enforced: `-Wvla` in global CFLAGS bans
  variable frames everywhere, and `make lint-stack` compiles the
  sources this build packages, under the defines it packages them
  with, at `-Wframe-larger-than=$(STACK_BUDGET)`, or
  `$(STACK_BUDGET_KEX_HYBRID)` for the ML-KEM sources and
  `$(STACK_BUDGET_RSA_SIGN64)` for the 64-bit RSA signer, so
  docs/performance.md's stack numbers are a compile-time contract, not a bench
  observation. Until the hybrid build landed the recipe iterated
  `$(SRCS)` without `$(LIB_DEF)`, so it measured the default build
  whatever PIN, TRUST or KEX asked for and no variant was ever
  checked; the pq frames are what exposed it. Host test mains are
  exempt from the frame budget; they keep vector tables in their
  frames.
- **Check.** Type-system grade (the compiler refuses); bench/sram.sh
  measures the whole-call-chain peaks docs/performance.md reports, and
  `make lint-stack-walk` checks that bench/stack.py, which walks each
  chain, follows a call and a tail call on a fixture, keeps two static
  functions of one name in two objects apart, names the calls it counts
  no frame for, and compiles the sources and the defines make packages
  for the build it walks. It also checks that the script follows a call
  and a tail call through a volatile function pointer to the function
  the pointer's initializer names, as the stack wipes call their frames.
  It reads the fixture as arm64 and x86-64 Mach-O and as ELF for the
  host's architecture under the pinned clang, and on Linux again under
  the host's cc, nm, and objdump, as bench/sram.sh runs the walk there.
  `make lint-bench-numbers` holds each peak that docs/performance.md
  states, in its table or in its prose, to the bench/results-sram.csv
  that bench/sram.sh writes.
  `make check`
  runs lint-stack for the build it was given through `lint`, and runs
  `make lint-stack TRUST=webpki` as a target of its own, so plain `make
  check`, the target CI's `check` job runs, holds the 4,096-byte budget
  too. `make lint-stack ROLE=server TRUST=none` is
  another target, the one that compiles the server's sources.
  `make lint-stack TRUST=webpki SUITE=aesgcm` is a third,
  `check-stack-suite`, the one that compiles a host object's AES-GCM
  sources, `sha512_hw.c` and, where the compiler targets x86-64,
  `sha512_avx2.c`'s kernel, whose own budget lies below the stack
  `sha512_hw.c` wipes under each call of it. The qemu lane's
  `sha512-stack` part runs that lint under gcc for x86-64 on every
  machine with docker.
  `check-lib-tx-record` runs it on the `TRUST=webpki ROLE=both` object at
  `TX_RECORD=16384`, the one axis that exists to make a buffer larger.
  `srv_frag`, the one stack buffer `CH_TX_PT` used to size, keeps
  `SRV_FRAG_MAX`, 512 bytes, whatever `CH_TX_PT` is (decisions.md 71).
  `inv19-srv-frag-sized-by-tx-record` sizes it by `CH_TX_PT` again, and
  `bin/webpki_loop_tx_record`, whose handshakes count the Certificate's
  three records, fails.
- **Violation.** A PR sizes a scratch buffer from a length field, or
  adds a frame that silently outgrows the smallest supported SRAM.
  `test/violations/inv19-webpki-object-frame.violation` is that mutant:
  a 5,000-byte buffer in `p256_ecdsa_verify`, which an rsa mode filters
  out of every other object, so only the `TRUST=webpki` build compiles the
  file and objects. `inv19-sha512-compress-blocks-frame-past-wipe` puts
  an array of eighty words in `sha512_compress_blocks`, whose frame then
  passes the bytes `sha512.c` wipes below it, and the same check fails
  at that file's own budget. `inv19-sha512-avx2-frame-past-wipe` puts
  the same array in `sha512_avx2_compress_blocks`, which has a body on
  x86-64 alone, and the lane's `sha512-stack` part fails at that
  file's budget on every machine with docker. A published peak can also
  read low when the
  walk misses an edge. `inv19-stack-walk-first-instruction-jump` makes
  bench/stack.py read the placeholder target objdump prints on a branch
  at a function's first instruction, as it once did,
  `inv19-stack-walk-static-callee-global` drops every call to a static
  function, `inv19-stack-walk-no-build-defines` compiles a
  `TRUST=raw-ecdsa` walk without `-DCH_PIN_ECDSA`, and
  `inv19-stack-walk-volatile-pointer` drops every call through a volatile
  function pointer, as the walk once did. That left each stack wipe's
  frame out, and put `ch_p256_key_from_pem`'s peak at 1,472 bytes where
  it is 3,760. A peak can read high
  as well. `inv19-stack-walk-static-by-symbol` merges the static
  functions of one name in several objects, and
  `inv19-stack-walk-extra-source` compiles a source the build does not
  package; the walk once did both, and put the `TRUST=raw-ecdsa` peak at
  3,824 bytes where it is 3,104. On x86-64 Linux the walk reads the
  host's ELF objects, and four more mutants break how it reads them.
  `inv19-stack-walk-elf-addend` keeps the addend objdump prints after a
  relocation's symbol, and `inv19-stack-walk-elf-section-offset` takes a
  relocation's section for the static object it loads, so each stops the
  default build's walk. `inv19-stack-walk-gnu-branch-target` reads a
  branch's own target only after 0x, as LLVM's objdump prints it, and
  puts the default build's `ch_connect` peak at 5,968 bytes where it is
  13,168. `inv19-stack-walk-gcc-return-address` adds a return address
  that gcc's figures count already, and puts it at 13,240.
  `make lint-stack-walk` fails on each.
  A peak in the prose can also disagree with the measurement.
  `inv19-performance-prose-stale-stack-figure` puts back 576 bytes as
  `ch_pubkey_from_pem`'s peak in the prose, where the CSV holds 640, and
  `make lint-bench-numbers` fails.
- See [decisions: Memory and runtime](decisions.md#memory-and-runtime).

### INV-96 — the OpenSSL API's error queue holds no address of a program's

- **Claim.** The text that `ERR_print_errors_fp`, `ERR_print_errors` and
  `ERR_print_errors_cb` write after a code lies in the queue itself
  (docs/decisions.md 342). A program may write over a file's path, or
  free it, as soon as the load that failed returns. No print then reads
  those bytes. Each code prints the text it was put with, or none.
- **Mechanism.** `detail_copy` in `openssl/error_queue.c` copies each
  text into the entry's own buffer of `ERRQ_DETAIL_CAP` bytes, 256 with
  the terminator, and cuts a longer one. The buffer is part of the
  thread's ring, so the layer frees nothing. The next code of a slot
  writes over the text there. An entry keeps one address, `__FILE__` of
  the call that put the code, because `ERR_get_error_line` gives it to
  the program. `ERRQ_PUT` and `ERRQ_PUT_SYSTEM` in
  `openssl/error_queue.h` take a string literal that the buffer holds, or
  NULL, and any other text there is a compile error. A call that passes
  another text names `ERRQ_PUT_TEXT` or `ERRQ_PUT_SYSTEM_TEXT`, so a
  search for those two names finds every such call.
- **Check.** *type system + test.* `openssl-api-check` compiles
  `test/openssl_api_error_constant.c` five ways: once as it stands, and
  once for each of four texts that the macros must refuse.
  `test/openssl_api_error_text_tests.h` gives a missing path to each
  public call that opens a file or a directory. It writes over the path
  or frees it, and then prints the queue through each of the three
  calls. It also holds a full queue, a queue cut back to a mark, a code
  with no text, and paths of 255 and 256 bytes. `make san-check` runs
  the same tests under the address sanitizer, which stops at a read of a
  path that was freed.
- **Violation.** A PR stores a text by its address again, or takes the
  literal check out of a macro. Seven mutants do so, and
  `test/openssl-api-check.sh` fails on each:
  `inv96-error-text-kept-by-address`,
  `inv96-error-text-one-buffer-for-every-code`,
  `inv96-error-text-of-a-dropped-code-stays`,
  `inv96-error-text-cut-a-byte-late`,
  `inv96-error-macro-takes-any-text`,
  `inv96-error-system-macro-unchecked` and
  `inv96-error-macro-text-longer-than-the-buffer`.
- See [decisions: Memory and runtime](decisions.md#memory-and-runtime).

### INV-98 — xchacha20.h's calls are the two AEADs it names, and a refused open gives no plaintext

- **Claim.** In a `XCHACHA20=on` object `ch_xchacha20_poly1305_seal` and
  `ch_xchacha20_poly1305_open` compute the AEAD of
  draft-irtf-cfrg-xchacha-03 section 2, and `ch_chacha20_poly1305_seal`
  and `ch_chacha20_poly1305_open` RFC 8439's (docs/decisions.md 362). All
  four refuse with `CH_EINVAL` a CPU value an init call refuses, or a message
  above `CH_XCHACHA20_LEN_MAX`, and write nothing. An open whose tag does
  not match returns `CH_EAUTH`, and the whole plaintext is zero. The
  subkey stays in no dead stack.
- **Mechanism.** `xchacha20.c` asks `cpu.h`'s `cpu_value_ok` first. It
  takes the subkey from `chacha20_block`, subtracts the public words of
  the starting state, and hands the subkey and the short nonce to
  `aead_seal_cpu` or `aead_open_cpu`. It wipes the block and the subkey,
  and after a mismatch the plaintext, through `ct_wipe`. The calls with
  a short nonce take no subkey, and hand over the caller's key and nonce.
- **Check.** `bin/xchacha20_test` runs, for each AEAD, the published
  vector, 139 lengths under two CPU values, each changed byte and each
  refusal. The Wycheproof XChaCha20-Poly1305 test runs 306 cases. The `xchacha20`
  proof holds the subkey, the short nonce, the CPU value and each refusal
  over stubs. `bin/residue_diff_host` runs the four calls with two keys and
  compares the dead stack.
- **Violation.** A PR derives another subkey or nonce, or leaves out a
  refusal, an input or a wipe. Seven mutants do so.
  `inv98-xchacha20-subkey-keeps-nonce` leaves the nonce in the subkey's
  second half, `inv98-xchacha20-short-nonce-from-the-start` takes the
  nonce's first bytes twice, `inv98-xchacha20-admits-undefined-bit`
  tests `CH_CPU_PROBED` alone,
  `inv98-chacha20-skips-the-refusal` tests nothing in one call,
  `inv98-chacha20-open-halves-aad` drops half of the aad, and
  `inv98-xchacha20-refused-open-keeps-buffer` drops the last wipe.
  `bin/xchacha20_test` catches each. `inv98-xchacha20-block-unwiped`
  keeps the block, and `bin/residue_diff_host` catches it.
- See [decisions: Cryptography](decisions.md#cryptography).

### INV-99 — certificate_request.h's calls give a key its own file and its own request, and refuse the rest

- **Claim.** In a `CERTIFICATE_REQUEST=on` object `ch_p256_key_generate`
  gives the first candidate in range and its public point,
  `ch_p256_key_to_pem` the PKCS #8 PEM file of the scalar, and
  `ch_certificate_request_write` a PKCS #10 request for the names it was
  given, signed with the key (docs/decisions.md 363). Each refuses with
  `CH_EINVAL` a CPU value an init call refuses and a key out of range, and
  the request also a noise of zeros and a name outside the header's rule.
  A refused key call leaves zeros. No branch and no index reads the key or
  a character of its file, and the two key calls leave no byte of it in
  dead stack.
- **Mechanism.** The calls run `p256_ecdh_keygen_cpu` for each range check
  and each point, `base64_char` for each character, and
  `p256_sign_hedged_cpu` for the signature. `certificate_name_ok` checks each name
  with `webpki_hostname_ok` before the signer runs. `measure` computes each DER length from the
  names' lengths, and the call holds the buffer to the longest signature.
- **Check.** `bin/certificate_request_test` compares the file and the
  signed part with OpenSSL's bytes, verifies every signature, and runs
  each refusal. The `p256_key_pem` and `certificate_request` proofs cover
  any input within their bounds. `make ct-taint` marks the secrets, and
  `bin/residue_diff_host` compares the dead stack.
- **Violation.** A PR lets a refused input through, or changes the bytes,
  or leaves out a wipe. Five mutants do so.
  `inv99-key-pair-hides-a-refusal` answers `CH_OK` with no key,
  `inv99-key-file-last-line-open` drops a line feed,
  `inv99-request-takes-an-address` takes `1.2.3.4`, and
  `inv99-request-admits-undefined-bit` tests `CH_CPU_PROBED` alone.
  `bin/certificate_request_test` catches each.
  `inv99-key-file-der-unwiped` keeps the DER, and `bin/residue_diff_host`
  catches it.
- See [decisions: Cryptography](decisions.md#cryptography).

### INV-100 — ch_certificate_sign answers a request only for its key's holder, under its own authority

- **Claim.** In a `CERTIFICATE_REQUEST=on` object `ch_certificate_sign`
  signs a certificate only when all of these hold (docs/decisions.md 364):
  the request's signature verifies under the public key it carries, the
  authority's certificate is a CA's and holds the public key of
  `authority_priv`, and the certificate ends no later than the
  authority's. The certificate names `order->name` and no name of the
  request, is no CA's, and has the one purpose of `order->purpose`, a
  server's or a client's. An authority whose extendedKeyUsage leaves that
  purpose out signs nothing (docs/decisions.md 368). Its serial number is
  positive. Every other input is `CH_EINVAL` with `*der_len` 0.
- **Mechanism.** `certificate_read_request` frames the whole request with
  `x509_der.c`'s canonical readers and runs `p256_ecdsa_verify_cpu` over
  the bytes it framed. `certificate_read_authority` calls
  `webpki_parse_anchor_certificate` under `WEBPKI_ARM_ISSUER`, or
  `WEBPKI_ARM_CLIENT_ISSUER` for a client's certificate, the rules a
  session's walk keeps for an issuer, and `webpki_values_ok`, and compares
  the key. `order_ok` refuses a purpose that is neither of the two.
  `gather` compares the two ends, and takes only the point from the
  request. `tbs_certificate.c` writes the certificate. Every other field is fixed, or comes from the order or the
  authority's certificate.
- **Check.** `bin/certificate_sign_test` compares the signed part with
  OpenSSL's bytes, runs a session's walk over each certificate, and changes
  each byte of a request and each rule of an authority. The walk a server
  runs over its client's chain takes the certificate for a client and
  refuses the one for a server, and a client's walk does the opposite. The
  `certificate_sign` and `certificate_sign_read` proofs cover any input
  within their bounds. `make ct-taint` marks the key and the noise.
- **Violation.** A PR drops one of the checks, or writes the serial as it
  was drawn. `inv100-request-signature-unchecked`,
  `inv100-authority-key-unmatched`, `inv100-authority-values-unread`,
  `inv100-certificate-outlives-the-authority`, `inv100-serial-as-drawn`,
  `inv100-purpose-ignored`, `inv100-purpose-unchecked`,
  `inv100-authority-purpose-unread` and
  `inv100-certificate-admits-undefined-bit` each do so, and
  `bin/certificate_sign_test` catches each.
- See [decisions: Cryptography](decisions.md#cryptography).

### INV-101 — ch_ca_certificate_sign writes a root, or an intermediate that admits no other CA

- **Claim.** In a `CERTIFICATE_REQUEST=on` object `ch_ca_certificate_sign`
  signs two kinds of certificate (docs/decisions.md 369). An order with no
  request and no authority gives a root, for the public key of
  `authority_priv`, with a pathLenConstraint of 1. An order with both gives
  an intermediate with a pathLenConstraint of 0, and only when all of these
  hold: the request's signature verifies under the public key it carries,
  the authority's certificate is a CA's for servers and for clients and
  holds the public key of `authority_priv`, its pathLenConstraint is not 0,
  its subject is not the intermediate's, byte for byte, the request's
  public key is not the root's, and the intermediate ends no later. An
  order with one of the two alone, or that breaks a rule above, is
  `CH_EINVAL`. A short buffer is `CH_ECAP`. Both leave `*der_len` 0.
- **Mechanism.** `pointers_ok` refuses one of the two alone.
  `gather_intermediate` runs the two readers of INV-100, the authority's
  once for each purpose, and compares the pathLenConstraint, the subjects,
  the public keys and the ends. The two path lengths are constants, and no field of the
  order changes them.
- **Check.** `bin/ca_certificate_sign_test` compares the signed part of a
  root and of an intermediate with OpenSSL's bytes. It signs a server's and
  a client's certificate under the intermediate, and both walks of
  `webpki.c` take each path. They refuse it without the intermediate, after
  its end, after the root's end, and under a root with another key. It
  changes each byte of a
  request. The `ca_certificate_sign` proof covers any input within its
  bounds. `make ct-taint` marks the key and the noise.
- **Violation.** A PR drops one of the checks, or changes a path length.
  `inv101-intermediate-admits-another`,
  `inv101-intermediate-under-an-intermediate`,
  `inv101-intermediate-with-the-root-name`,
  `inv101-intermediate-with-the-root-key`,
  `inv101-root-admits-two-intermediates`,
  `inv101-intermediate-outlives-the-root`,
  `inv101-intermediate-client-purpose-unread`,
  `inv101-common-name-of-any-bytes` and `inv101-request-with-no-authority`
  each do so, and `bin/ca_certificate_sign_test` catches each.
- See [decisions: Cryptography](decisions.md#cryptography).

### INV-102 — xwing.h's calls are X-Wing, and a refused key or ciphertext gives no secret

- **Claim.** In an `XWING=on` object `ch_xwing_encapsulation_key`,
  `ch_xwing_encapsulate` and `ch_xwing_decapsulate` compute the KEM of
  draft-connolly-cfrg-xwing-kem-10 (docs/decisions.md 370). All three
  refuse with `CH_EINVAL` a CPU value an init call refuses, and write
  nothing. An encapsulation key that fails the check of FIPS 203 section
  7.2, and an X25519 key or ciphertext of low order, are `CH_EINVAL` too,
  and each output is zero. The 96 bytes a decapsulation key expands to,
  ML-KEM's secret vector and the two shared secrets stay in no dead stack.
- **Mechanism.** `xwing.c` asks `cpu.h`'s `cpu_value_ok` first. It hands
  SHAKE256's bytes to `mlkem_keygen_dk_rank` and `widemul_x25519_base`,
  and reads the answer of `widemul_x25519_cpu`, which is 0 for the
  all-zero secret. `combine` hashes the two secrets, X25519's ciphertext
  and public key, and the label. Each buffer that holds a secret goes
  through `ct_wipe`.
- **Check.** `bin/xwing_test` runs the draft's vectors under two CPU
  values, each refusal and ciphertexts with a changed byte, and searches
  the dead stack for those four secrets. `bin/diff_stored_data`
  compares the three calls with `Spec/XWing.lean`. The `xwing` proof holds
  the split of the bytes, the combiner's input and each refusal over
  stubs. `bin/residue_diff_host` runs the encapsulation with two inputs
  and fails on a byte of the dead stack that differs (decision 372).
- **Violation.** A PR changes an input of the combiner, or leaves out a
  refusal or a wipe. Five mutants do so, and `bin/xwing_test` catches
  each. `inv102-xwing-swaps-the-secrets` hashes X25519's secret first,
  `inv102-xwing-takes-a-low-order-ciphertext` drops the check of RFC 7748
  section 6.1, `inv102-xwing-refused-key-keeps-output` drops the wipe of
  a refused encapsulation, `inv102-xwing-admits-undefined-bit` takes any
  CPU value, and `inv102-xwing-seed-unwiped` keeps the 96 bytes.
- See [decisions: Cryptography](decisions.md#cryptography).

### INV-103 — aes256_gcm.h's calls are GCM under a 256-bit IV, and a refused open gives no plaintext

- **Claim.** In an `AES256_GCM=on` object `ch_aes256_gcm_seal` and
  `ch_aes256_gcm_open` compute AES-256-GCM of NIST SP 800-38D with an IV
  of 32 bytes (docs/decisions.md 371). Both refuse with `CH_EINVAL` a CPU
  value an init call refuses, one without `CH_CPU_CONSTANT_TIME_AES`, and
  a message or an aad above `CH_AES256_GCM_LEN_MAX`, and write nothing.
  An open whose tag does not match returns `CH_EAUTH`, and the whole
  plaintext is zero. The round keys, the hash subkey and the first
  counter block stay in no dead stack.
- **Mechanism.** `aes256_gcm.c` hashes the IV and its length into the
  first counter block with `gcm_hash_data_hw`, and its `increment` adds
  one to the last 32 bits alone. An open compares the tag before it
  decrypts. Each call wipes its state through `ct_wipe`. `hash_padded`
  pads a partial block itself, for the reason decision 371 gives.
- **Check.** `bin/aes256_gcm_test` runs the one Wycheproof case with an
  IV of 32 bytes, a vector whose counter wraps, each length to 65 bytes,
  each changed byte and each refusal. `bin/diff_stored_data` compares
  both calls with `Spec/Gcm.lean`. The `aes256_gcm` proof holds the
  counter from any first block, the tag and each refusal over stubs.
  `bin/residue_diff_host` runs both calls with two keys and compares the
  dead stack.
- **Violation.** A PR changes the first counter block or the counter, or
  leaves out a refusal, a byte of the tag or a wipe. Six mutants do so.
  `inv103-aes256-gcm-carries-past-32-bits` increments the whole block,
  `inv103-aes256-gcm-hashes-no-nonce-length` leaves the IV's length out,
  `inv103-aes256-gcm-checks-15-tag-bytes` compares one byte less,
  `inv103-aes256-gcm-needs-no-aes-statement` takes a CPU value without
  the bit, and `inv103-aes256-gcm-refused-open-keeps-buffer` drops the
  wipe of the plaintext. `bin/aes256_gcm_test` catches each.
  `inv103-aes256-gcm-state-unwiped` keeps the state, and
  `bin/residue_diff_host` catches it.
- See [decisions: Cryptography](decisions.md#cryptography).
