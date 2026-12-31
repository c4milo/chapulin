# chapulin rules

chapulin is a TLS 1.3-only library for devices with a few kB of SRAM to
spare: a client, a server (ROLE=server), and the TLS layer under a QUIC
stack. It is named after El Chapulín Colorado: small, unassuming,
protective.
Home: github.com/c4milo.

- C11, libc only. No third-party code, no OS assumptions beyond the
  caller-supplied I/O callbacks. The target is a bare-metal MCU or an
  lwIP-class socket stack.
- Zero heap. No malloc anywhere, ever — one static session struct,
  `ch_tls`, `ch_tcp` or `ch_quic` by `TRANSPORT`, plus one
  caller-provided buffer is the entire working set; `RAND=drbg` adds
  `drbg.c`'s generator state.
  bench/sram.sh measures the memory numbers in docs/performance.md;
  never estimate them, and re-measure when the code changes. The one
  code outside the tests, the benchmarks and the examples that
  allocates is the OpenSSL API in `openssl/`, which is no part of the
  library object (below, docs/decisions.md 256).
- One profile, no negotiation surface: TLS 1.3, TLS_CHACHA20_POLY1305_SHA256,
  one key-exchange group, and one of two auth modes — ECDHE-PSK
  (psk_dhe_ke) or a server key checked against CertificateVerify. The
  Makefile TRUST variable chooses how that server key is trusted, and
  where a key is pinned the same value names the algorithm that verifies
  it: TRUST=raw-rsa (default) and TRUST=raw-ecdsa pin the key itself,
  TRUST=ca-rsa and TRUST=ca-ecdsa pin a CA key the chain must reach, and
  TRUST=webpki verifies a public chain against caller-supplied anchors.
  The raw and ca modes are the device modes and read no clock and no
  names; webpki is the host-side mode, and it needs a clock, a hostname
  and a receive buffer far larger than a device carries. docs/webpki.md
  states its profile and what it does not check.
  The rsa half is RSA-PSS up to 3072 bits (`rsa.[ch]`) and the ecdsa half
  is ECDSA P-256 (-DCH_PIN_ECDSA, `p256.[ch]`) — never both in one raw or
  ca library object, though test binaries compile both so both stay
  tested. TRUST=webpki names no algorithm, and a public chain is why: the
  links of one chain are signed by different algorithm families, so that
  object carries `rsa.[ch]`, `rsa_pkcs1.[ch]`, `p256.[ch]` and
  `p384.[ch]` at once. A server object names none either, because
  ch_srv_check verifies every provisioned identity at boot. The
  algorithm is half of a TRUST value rather than an axis of its own
  precisely because it selects nothing in those two builds, and a
  separate axis let a build ask for a verifier it would not get. The key exchange of a
  raw or ca client is one group per build, chosen by the Makefile KEX
  variable: the X25519MLKEM768 hybrid (KEX=pq, the default, -DCH_KEX_PQ,
  `mlkem.[ch]`, docs/decisions.md 291) or x25519 (KEX=x25519), which an
  ML-DSA-87 pin refuses (docs/decisions.md 295) — never
  both in one raw or ca ClientHello,
  so a pq device and a classic-only server fail closed against each
  other. KEX chooses nothing else: TRUST=webpki offers three groups in
  every build (below), a server role outside PROFILE=cnsa2 holds those
  three and ML-KEM-1024 in every build,
  and the Makefile refuses a KEX value for either. A server selects
  ML-KEM-1024 whenever the client lists it, then X25519MLKEM768, then
  x25519, and secp256r1 only when the client lists none of the others; a
  host server object holds secp521r1 after them, over the constant-time
  `p521_ecdh.[ch]` (docs/decisions.md 261), and a device object does not; a
  hello that lists a preferred group and does not share it gets a
  HelloRetryRequest that asks for it (`srv_kex.[ch]`, docs/decisions.md
  54, 63 and 179). `ch_srv_cfg.groups` narrows that set and keeps that
  order among the groups it names (docs/decisions.md 260). mlkem.h sets
  CH_MLKEM_TWO_RANKS in those servers, so
  one mlkem.c runs ML-KEM-1024 at rank 4 and the hybrid at rank 3
  (docs/decisions.md 177). secp256r1 runs over the
  constant-time `p256_ecdh.[ch]`, never over `p256.[ch]`, which verifies
  public inputs and branches on them. ch_tls.group reports the group on
  both sides. PROFILE=cnsa2 (`profile_cfg.h`, docs/decisions.md 151)
  is a raw or ca client on CNSA 2.0's algorithms alone:
  TLS_AES_256_GCM_SHA384, ML-KEM-1024 (0x0202, -DCH_MLKEM_1024) and an
  external PSK with a SHA-384 binder, on AES=extern with
  CH_AES_EXTERN_CONSTANT_TIME. It holds no x25519.c, and TRUST=webpki
  and ROLE=both refuse it. Under ROLE=server TRUST=none it builds a host
  object alone (docs/decisions.md 162, INV-64). That object holds one
  ML-DSA-87 identity, `ch_srv_cfg.mldsa87`, whose 4,896-byte secret key
  and 2,592-byte public key `ch_mldsa_key_from_pem` writes. It selects
  ML-KEM-1024, TLS_AES_256_GCM_SHA384 and mldsa87 alone. A hello that
  lists ML-KEM-1024 with no share gets a HelloRetryRequest, and one that
  does not list it gets handshake_failure. It signs the CertificateVerify
  content whole, with an empty context and `rnd` from `rand_draw`, and
  verifies each signature before it is sent. Its retry cookie runs under
  HMAC-SHA-384 and is 133 bytes, which raises `HSP_COOKIE_MAX` to 133 in
  both roles of the profile. Its tickets run under AES-256-GCM with
  `ticket_key`, and open under `ticket_key_previous` too
  (docs/decisions.md 220). Their version byte is 3. Every init call and
  `ch_srv_check` refuse a `ch_cfg.cpu` without
  `CH_CPU_CONSTANT_TIME_AES`. The object exports `ch_mldsa_key_from_pem`
  and not `ch_p256_key_from_pem`, and holds no RSA, P-256 or x25519
  code. Under the RSA and ECDSA trust values it
  refuses a pin or a CA key. TRUST=raw-mldsa and
  TRUST=ca-mldsa (-DCH_PIN_MLDSA) pin an ML-DSA-87 key, the whole 2592
  bytes, under the profile and outside it. Outside it they run the
  X25519MLKEM768 hybrid alone and TLS_CHACHA20_POLY1305_SHA256, and the
  Makefile and build.zig refuse KEX=x25519 and ROLE=both beside them
  (docs/decisions.md 295). They pin the server's own key in the raw
  mode, and a CA's in the ca mode, which `x509.c` verifies over a chain of one or two id-ml-dsa-87
  certificates whose signatures cover each TBS with its header. The
  hello offers `mldsa87` (0x0906) alone, and `mldsa87_verify` checks the
  CertificateVerify content whole, with an empty context. Those objects
  carry neither `rsa.[ch]` nor `p256.[ch]`, and the external PSK stays.
  They hold `ch_cfg.client_mldsa87`, an ML-DSA-87 certificate of their
  own, which they sign as the profile's server signs its own, and export
  `ch_mldsa_key_from_pem` (docs/decisions.md 257).
  Spec.X509 models the ML-DSA-87 arm, verifying the TBS DER itself with
  Spec.MlDsa.verify, and `bin/diff_x509_mldsa` holds `x509.c` and
  `hsa_signed_content` to it on certificates the test-only signer makes
  (docs/decisions.md 157). No X.509 parsing outside the certificate
  files. These are
  the canonical DER reader in x509_der.[ch], and the profile verifier in
  x509.[ch] and the provisioning reader in x509_ca.[ch] under the ca
  modes. They are also x509_client_ecdsa.c and x509_client_rsa.c under a
  server role outside PROFILE=cnsa2, and x509_client_mldsa.c in a server
  that signs ML-DSA-87: x509.c compiled once more for each
  algorithm of a clients' CA, which x509_client.[ch] calls for the chain
  a client sends, and x509_client.c's two readers of a client's leaf,
  which read its key for a pin (docs/decisions.md 257). They are also the chain verifier in webpki.[ch] with its pieces
  under TRUST=webpki, and x509_pem.[ch] and the CRL reader in
  webpki_crl.[ch] under a server role and TRUST=webpki. They are also
  x509_end_point.c under SCRAM=on, which
  reads a certificate's signatureAlgorithm alone, and x509_fields.c under
  TRUST=webpki, which gives the ranges of a certificate's fields, with
  x509_fields_text.c, which gives the characters of one of its strings,
  and x509_fields_values.c, which reads the values of five extensions.
  x509_public_key_check.c under X509_FIELDS=on holds a certificate's key
  to its algorithm and answers yes or no (docs/decisions.md 266), and
  gives an RSA key's modulus and exponent (docs/decisions.md 276).
  x509_fields_time.c under X509_FIELDS=on gives the six fields of a
  certificate's Time through webpki_time.c's reader (docs/decisions.md
  279), and x509_fields_arcs.c the arcs of an OBJECT IDENTIFIER
  (docs/decisions.md 281). certificate_sign_read.c under
  CERTIFICATE_REQUEST=on reads a certificate request and the certificate
  of the authority that answers it (docs/decisions.md 364 and 369).
  x509_pem.[ch] reads the
  DER of the PEM files that an operator holds. x509_ca.[ch],
  x509_pem.[ch], x509_end_point.c and x509_fields.c return no verdict,
  and no session calls them, except that `webpki_values.c` holds each
  certificate of a webpki path to x509_fields.c's readers
  (docs/decisions.md 265), and that a server with pins of client keys
  reads a client's leaf as far as its key with
  `x509_pem_read_subject_key` (docs/decisions.md 257). Pinned mode hashes the certificate into the
  transcript and never reads it. No RFC 7250
  raw-public-key certificate types outside TRUST=webpki (below), no
  0-RTT, no compression, no renegotiation-era anything. Within a mode the client offers exactly one
  of everything; the server takes it or the handshake fails closed.
  A QUIC client breaks that rule in every trust mode: RFC 9001 §8.1
  requires ALPN, so it offers the caller's list and closes with
  no_application_protocol when the server selects none.
  TRUST=webpki breaks that rule six times. It offers several signature
  schemes, because it cannot know
  which family signed the chain the server will send, and it offers the
  list of ALPN protocols the caller configured, because it cannot know
  which one the endpoint speaks; the server picks one and
  ch_tls.alpn_selected reports it. docs/decisions.md 37 states what that
  negotiation surface costs. In every build it lists x25519 after the
  hybrid (CH_KEX_TWO_GROUPS) and sends a key share for each, the x25519
  one over the x25519 half of the hybrid one, so a server picks either
  in one round trip. It lists secp256r1 last with no share: a
  HelloRetryRequest naming secp256r1 gets a retry hello carrying one
  P-256 share, drawn only then, and a retry naming a shared group is
  refused (`handshake_groups.[ch]`, docs/decisions.md 53 and 63).
  ch_cfg.require_pq drops x25519 and secp256r1 from both lists and
  restores the fail-closed pairing (docs/decisions.md 39). Under SUITE=aesgcm it lists
  TLS_AES_256_GCM_SHA384, then TLS_AES_128_GCM_SHA256, then ChaCha20 in a
  host object whose caller sets CH_CPU_CONSTANT_TIME_AES, ChaCha20 alone
  in a host object whose caller does not, ChaCha20 first on AES=extern, or the
  order ch_cfg.cipher_suites names (CH_CLIENT_AES_SUITES), runs the key
  schedule at the hash of the suite the ServerHello selected, keys every
  record direction and every QUIC Handshake and 1-RTT packet with that
  suite, and ch_tls.suite reports it (docs/decisions.md 45, 58 and 80); a
  server of the same build prefers the same default order, and a raw or
  ca client refuses SUITE=aesgcm. With SPKI pins (ch_cfg.spki_pins, the SHA-256 of
  a DER SubjectPublicKeyInfo) and no anchors it offers RFC 7250 raw
  public keys in server_certificate_type, then X.509, and with anchors
  it offers none (docs/decisions.md 305), and ch_tls.server_cert_type
  reports the server's choice: a raw key needs a pin that names it, a
  chain beside anchors needs a pin on the path it verified as well as the
  walk, and a chain under pins alone needs a pin on its leaf's key, which
  then verifies CertificateVerify. Pins alone are a whole configuration,
  with no anchor, clock or hostname, and pins mean the same over QUIC as
  over TCP (docs/decisions.md 49, 64 and 65). And a resuming hello
  offers the certificate path beside the ticket: signature_algorithms,
  and server_certificate_type with pins alone, ahead of pre_shared_key. A server
  that declines the ticket then authenticates with its chain in the same
  connection, checked as in a handshake with no ticket, and
  ch_tls.psk_selected reports which one happened (docs/decisions.md 55); a
  raw or ca resuming hello offers the ticket alone and fails a decline
  closed.
- The library's C sources and internal headers sit in `src/`, and its API
  headers in `include/chapulin/`, which holds the Makefile's `API_HEADERS`
  and nothing else (docs/decisions.md 185, 188 and 189). The library
  compiles with `-Isrc -Iinclude/chapulin -Iinclude`, and a program passes
  `-Iinclude` and includes `<chapulin/tls.h>`. The root holds the build
  files, the C++ and Zig wrappers, and the directories.
- One concern per file pair, dependencies pointing down only:
  `ct.[ch]` with `ct_wipe.c` (constant-time bytes, and the wipe the
  compiler cannot remove) and `avx512_wipe.[ch]` (a block of assembly,
  32 VPXORD and 7 KXORW, which zeros zmm0 to zmm31 and k1 to k7 for a
  kernel that held secrets in them, an x86-64 host object alone);
  `gcm_arm64_passes.h`, `x25519_adx_asm.h`, `p256_adx_asm.h`,
  `p256_arm64_asm.h` and `rsa_mont64_adx_asm.h` hold the tree's other
  assembly, the arm64 AES-GCM passes, the x86-64 X25519 field's five
  operations, the x86-64 and the arm64 P-256 fields' products and squares,
  and the x86-64 RSA signer's five row operations (docs/decisions.md 158,
  165, 171, 183 and 215), and
  `poly1305_wide.h` holds one statement of three instructions under gcc
  for x86-64 (docs/decisions.md 211)
  ← `sha256.[ch]` with `sha256_hw.c` (SHA-256 on
  FEAT_SHA256 or the x86-64 SHA extensions, a host session whose caller
  sets CH_CPU_CONSTANT_TIME_SHA256) + `sha3.[ch]` with
  `keccak_round_constants.h` (the round constants every Keccak here
  reads) and with `sha3_inverted_lanes.h` (Keccak-f[1600] with six lanes
  kept inverted between rounds, each round read from one state and written
  to a second one, which `sha3.c` alone includes and an x86-64 host object
  runs, docs/decisions.md 195 and 216) and with `sha3_deferred.h`
  (Keccak-f[1600] with each lane held rotated right by a fixed count, so
  an A64 EOR, AND or BIC rotates its second operand in place of a ROR,
  which `sha3.c` alone includes and an arm64 host object that gcc compiled
  runs, docs/decisions.md 323) and with
  `sha3_hw.c` (Keccak-f[1600] on FEAT_SHA3, an arm64 host object that
  clang compiles, a session whose caller sets CH_CPU_CONSTANT_TIME_SHA3;
  on x86-64 `sha3.c` compiled once more over `sha3_andn.h`, FIPS 202's chi
  on ANDN from one state to a second one, a session whose caller sets
  CH_CPU_BMI1 and CH_CPU_BMI2_ADX, docs/decisions.md 217) +
  `sha512.[ch]`/`sha512_compress.[ch]` (SHA-384 and SHA-512, and
  SHA-512/256, which HASH=on's calls alone run, docs/decisions.md 278; the
  TRUST=webpki and SUITE=aesgcm builds package them, other builds keep
  them test-only; `sha512_compress.c` is the reference, and of the
  packaged objects a device object alone holds it) with
  `sha512_compress_blocks.[ch]` and `sha512_round_constants.h` (the
  compression function over whole blocks in plain C, which a host object
  holds in `sha512_compress.c`'s place and runs with no bit, and the
  round constants a host object's compression functions read), with
  `sha512_hw.c` (both hashes under a bit, every host object that holds
  `sha512.c`: on FEAT_SHA512 in an arm64 session whose
  caller sets
  CH_CPU_CONSTANT_TIME_SHA512, and on x86-64 `sha512.c` compiled once
  more over `sha512_avx2.c`, in a session whose caller sets CH_CPU_AVX2)
  and with `sha512_avx2.[ch]` (the compression function with its message
  schedule four words to a 256-bit register, a quarter of a schedule
  step after each round, x86-64) ←
  `mlkem.[ch]`/`mlkem_poly.[ch]` (ML-KEM-768; the KEX=pq and TRUST=webpki
  builds and every server role package them with `sha3.[ch]`, other
  builds keep them test-only) with `mlkem_sample.c` (the two samplers.
  Each SHA-3 and SHAKE call of `mlkem.c`, its AVX2 copy and this file
  takes the session's value, and runs on `sha3_hw.c` where
  `sha3_on_instructions` holds, on arm64 and x86-64 alike,
  docs/decisions.md 339. In an arm64 host object `mlk_sample_ntt`
  squeezes a block a call and keeps the matrix's candidates eight groups
  a step on NEON in `mlk_sample_groups_neon`, through
  `mlkem_rejection_table.h`, and `mlkem_neon.c` runs the same step,
  docs/decisions.md 361), with `mlkem_zetas.h` (the NTT's twiddle factors), with `mlkem_noise.h` (`mlk_noise`, the noise of one nonce on
  one SHAKE256 state, and `mlkem.c`'s noise source, through which a K-PKE
  call draws each noise polynomial, docs/decisions.md 312; an arm64 host
  object's source holds three streams and their inputs, and squeezes them
  on the three Keccak states, docs/decisions.md 357), with
  `mlkem_vector.[ch]`, `mlkem_lanes.h` and `mlkem_lanes_sums.h` (the
  NTT, the sum of two polynomials and the centered binomial step of the
  noise on eight 16-bit lanes, and the row sums of the base
  multiplication on 32-bit sums with their one reduction a row, NEON or
  SSE2, every session of a host object, docs/decisions.md 344), with
  `mlkem_zetas_lanes.h` (the forward NTT's twiddle factors in the lanes
  its butterflies pair, which `tools/mlkem_zetas_lanes.py` writes and
  `make lint-mlkem-zetas-lanes` holds to the script, docs/decisions.md
  348), with
  `keccak_avx2.[ch]`, `keccak_avx512.c` and `mlkem_avx2.[ch]`
  (Keccak on four states at once in AVX2, whose round writes one row of
  the output at a time, from one array to a second one, docs/decisions.md
  320, or on AVX-512VL's VPTERNLOGQ
  and VPROLQ in `keccak_avx512.c` where the session's value also holds
  CH_CPU_AVX512, which also runs eight states at once, both forms on one
  round in `keccak_avx512_round.h`, docs/decisions.md 311 and 318, and
  `mlkem.c` compiled once
  more to sample the matrix on it and to keep its candidates eight
  groups at a time in AVX2 through `mlkem_rejection_table.h`, which
  `tools/mlkem_rejection_table.py` writes, to read ByteDecode12's
  fields and an ek's modulus check 16 fields a step on the same
  shuffle, and under CH_CPU_CONSTANT_TIME_MULTIPLY to compress u and v
  at rank 3 on VPMULUDQ, an x86-64 session whose caller sets
  CH_CPU_AVX2, docs/decisions.md 225 and 232. `keccak_avx2_shake256`
  squeezes ML-DSA-87's secret streams of y, s1 and s2. Then it wipes the
  four states, `KECCAK_AVX2_BELOW_LEN` bytes of the stack below its body,
  and the vector registers, docs/decisions.md 309. After the AVX-512VL
  form the register wipe is `avx512_wipe_registers`, not VZEROALL,
  docs/decisions.md 311. Where the value also holds CH_CPU_AVX512,
  `keccak_avx512_shake256_x8` squeezes those streams eight at a time. It
  wipes the eight states, `KECCAK_AVX512_BELOW_LEN` bytes of the stack
  below its body, and the registers with `avx512_wipe_registers`,
  docs/decisions.md 337. `mlkem_avx2.c`'s noise source squeezes the PRF
  streams up to four at a time on that entry, keeps them in the K-PKE
  frame and wipes them in `mlk_noise_end`. Its frames take
  `STACK_BUDGET_KEX_HYBRID_AVX2`, 5,120 bytes, docs/decisions.md 312)
  + `mldsa.[ch]`/`mldsa_poly.[ch]` with `mldsa_zetas.h`
  (ML-DSA-87 verification, FIPS 204, over public inputs alone and so
  with no constant-time burden: the matrix A sampled one entry at a
  time, every polynomial function total over int32_t but the row sums
  and the inverse NTT, whose bounds every output of a product or a
  row's sums meets (docs/decisions.md 349 and 353), and `mldsa.c`
  under its own measured stack ceiling `STACK_BUDGET_MLDSA`, packaged by
  TRUST=raw-mldsa and TRUST=ca-mldsa, docs/decisions.md 154 and 157;
  in an arm64 host object `mldsa_poly.c`'s `mld_sample_groups_neon`
  keeps A's candidates eight groups a step on NEON, for
  `mld_sample_ntt_cpu` and `mldsa_neon.c` alike, docs/decisions.md 346;
  `test/mldsa_sign.c` is an ML-DSA-87 signer for tests alone, which
  `bin/wycheproof_mldsa_sign_test` holds to Wycheproof's 92 seeded
  signatures, and no library source calls it) + `mldsa_signer.[ch]`
  with `mldsa_sign_round.[ch]`, `mldsa_sign_steps.[ch]`,
  `mldsa_sign_poly.[ch]` and `mldsa_sign_pack.[ch]` (ML-DSA-87 key
  generation from the 32-byte seed and hedged signing, FIPS 204
  Algorithms 2, 6 and 7, constant time over s1, s2, t0, K, rnd, y and c,
  and over the bytes of the message, docs/decisions.md 325:
  every product on ct.h's `ct_widemul_s`, both rejection samplers masked
  over a fixed byte count, and the round's verdict the one branch on a
  secret-derived value; a host object runs RejBoundedPoly's passes in
  `MLDS_ETA_PADDED` form, over 992 entries in loops of multiples of 16
  (docs/decisions.md 200), and a device object keeps decision 176's
  form; a host object runs SampleInBall's steps and read-out on the
  16-byte lanes of `mldsa_ball_lanes.h`, NEON or SSE2, in every session,
  and `mldsa_sign_pack.c` alone includes that header (docs/decisions.md
  315); a host object's `mlds_pack` has one copy for each width it packs,
  with the width a constant, and packs each group into two 64-bit words
  in `mldsa_sign_pack_widths.h` (docs/decisions.md 317 and 318); a round
  squeezes the
  streams of y once, in `mlds_commit`, and `mlds_response` reads y from
  the round state (docs/decisions.md 313); each signature is verified with
  `mldsa87_verify` before it leaves; `mldsa_signer.c` stays under
  `STACK_BUDGET_MLDSA_SIGN` in a device object, and a host object
  computes A and the NTTs of s1, s2 and t0 once for each signature in a
  frame under `STACK_BUDGET_MLDSA_SIGN_HOST`, wiping the key's NTTs on
  every path, docs/decisions.md 191; every host server object, the
  PROFILE=cnsa2 server role and every raw-mldsa and ca-mldsa client
  package them, and `CH_MLDSA_SIGN_TEST` declares their two test
  entries, docs/decisions.md 159 and 257;
  `srv_mldsa.[ch]` is the ML-DSA-87 identity of both servers, which a host
  server signs with first when the client offers mldsa87
  (docs/decisions.md 180), its CertificateVerify, which it writes through `srv_frag`
  from a frame under `STACK_BUDGET_SRV_MLDSA`, and its boot check, and
  `srv_auth.c` compiles to nothing under the profile, docs/decisions.md
  162) + `mldsa_vector.[ch]` (ML-DSA-87's NTT, inverse NTT and two
  NTT-domain products on 32-bit lanes, four on NEON in an arm64 host
  object and eight on AVX2 in an x86-64 one (`target("avx2")` on its own
  functions alone), with `mldsa_avx2_lanes.h`, the AVX2 lanes'
  arithmetic, whose Barrett product by a twiddle factor is a Montgomery
  product for the modulus -q over the remainders of
  `mldsa_zetas_remainder.h` (docs/decisions.md 314 and 360), with
  `mldsa_avx512_lanes.h`, the same four operations on sixteen lanes in
  512-bit registers where the value also holds CH_CPU_AVX512, each entry
  ending with `avx512_wipe_registers` (docs/decisions.md 318), and with
  `mldsa_neon_ntt.h`, the NEON arm's NTT and inverse NTT in two
  passes of four layers, which load each twiddle factor and the half of
  its twisted value, from `mldsa_zetas_halved.h`; `mldsa_vector.c` alone
  includes the three headers (docs/decisions.md 313 and 360); `mld_vector_runs(cpu, secret)` in `mldsa_vector.h`
  is the one test: on arm64 the verifier in every session and the signer
  under `CH_CPU_CONSTANT_TIME_MULTIPLY`, on x86-64 the verifier under
  `CH_CPU_AVX2` and the signer under both bits; each AVX2 entry ends
  with VZEROALL (docs/decisions.md 172 and 174);
  `MLD_VECTOR_ROUND` is 1 in every host object, and the signer also runs
  six loops of a round on the lanes, under both bits on AVX2 in an x86-64
  host object and under the multiply bit on NEON through
  `mldsa_round_neon.h` in an arm64 one: the
  centered reduction, the freeze, the check of the low bits of w - cs2,
  the hints, w1Encode and the unpack of y (docs/decisions.md 317 and 322);
  on NEON the center and the freeze after an inverse NTT run in its last
  pass (docs/decisions.md 352);
  where the value also holds CH_CPU_AVX512, the signer runs the centered
  reduction, the check of the low bits and the hints on the sixteen lanes
  of `mldsa_avx512_lanes.h`, whose entries `mldsa_avx512.h` declares, and a
  verification under CH_CPU_AVX2 and CH_CPU_AVX512 runs UseHint there; each
  entry ends with `avx512_wipe_registers` (docs/decisions.md 329); an
  arm64 host object runs a verification's UseHint on NEON in every
  session, through `mldsa_round_neon.h` (docs/decisions.md 355), and
  there a round's high bits take SQDMULH (docs/decisions.md 356);
  `mld_vector_eta_entries` gives RejBoundedPoly's entries on NEON in every
  session of an arm64 host object, and on SSE2 through `mldsa_eta_sse2.h`
  in an x86-64 session without CH_CPU_AVX2; `mld_vector_eta_entries_avx2`
  gives them on AVX2 through `mldsa_eta_avx2.h` in one with the bit
  (docs/decisions.md 313, 317 and 336); `mld_vector_eta_coefficients` runs
  RejBoundedPoly's passes and read-out where `mld_vector_eta_passes_run`
  holds: on AVX2 through `mldsa_eta_avx2.h` under CH_CPU_AVX2 in an x86-64
  host object, where it ends with VZEROALL, and on NEON through
  `mldsa_eta_neon.h` in every session of an arm64 one (docs/decisions.md
  319 and 321)) + `mldsa_avx2.[ch]`
  (the entries of a row of ML-DSA-87's matrix A, an x86-64 session whose
  caller sets CH_CPU_AVX2: up to four on `keccak_avx2.c`'s four states,
  or all seven on `keccak_avx512.c`'s eight states where the value also
  holds CH_CPU_AVX512, docs/decisions.md 318; A comes from the public
  rho, so a Keccak on several states may take it, docs/decisions.md 178; the sampler keeps their candidates
  eight groups a step on AVX2 through `mldsa_rejection_table.h`, which
  `tools/mldsa_rejection_table.py` writes, docs/decisions.md 314) +
  `keccak_neon.[ch]` with
  `keccak_neon_round.h`, `keccak_neon_round_steps.h` and
  `keccak_neon_x3.h` (Keccak-f[1600] on two states in NEON, plain and on
  FEAT_SHA3, which no library call runs, and `bin/keccak_neon_equiv_test`
  holds the second form to the first; and three states in one loop, two
  in NEON and one in general registers, from the one round text of
  `keccak_neon_round_steps.h`, in three forms: `keccak_neon_permute_x3`
  with the pair on EOR3, RAX1, XAR and BCAX, but chi's 13 even lanes on
  BIC and EOR, which an N2 runs on either vector pipe, docs/decisions.md
  358,
  `keccak_neon_permute_x3_eor3` with the pair on EOR3 and plain NEON,
  whose EOR3 is assembly in a function whose target has no FEAT_SHA3, so
  the compiler writes no BCAX of its own, docs/decisions.md 347, and
  `keccak_neon_permute_x3_sve2`, the same form with rho on SVE2's XAR and
  chi's 12 odd lanes on its BCAX, each as assembly on NEON values, so no
  SVE register goes to the stack, where clang or gcc 14 and later builds
  the object, docs/decisions.md 359),
  with `mlkem_neon.[ch]` and `mldsa_neon.[ch]` (the three entries of a row
  of ML-KEM's matrix, three entries of a row of ML-DSA-87's A,
  ML-DSA-87's secret streams of y, s1 and s2 three at a time through
  `keccak_neon_shake256`, and K-PKE's noise streams three at a time
  through `mlk_shake256_neon`, which calls it, docs/decisions.md 357,
  all on the three states, where
  `keccak_neon_runs_x3` holds: in every arm64 host object, under gcc or
  clang, for a session whose value holds CH_CPU_CONSTANT_TIME_SHA3 or
  CH_CPU_CONSTANT_TIME_EOR3. The matrices are public and take
  `keccak_neon_permute_x3` under either bit, which says the CPU has
  FEAT_SHA3 (docs/decisions.md 343). The secret streams take
  `keccak_neon_permute_x3` under the SHA-3 bit and
  `keccak_neon_permute_x3_eor3` under the EOR3 bit alone, which states the
  timing of EOR3 and of no other SHA-3 instruction (docs/decisions.md 244
  and 347), or `keccak_neon_permute_x3_sve2` under the EOR3 bit and
  CH_CPU_SVE2 (docs/decisions.md 359). `keccak_neon_shake256` wipes the three states,
  `KECCAK_NEON_BELOW_LEN` bytes of the stack below its body, and v0 to
  v31, but for the low 64 bits of v8 to v15, which hold the caller's
  values, docs/decisions.md 198 and 309)
  ← `hkdf.[ch]`
  (HMAC + HKDF + TLS labels, over SHA-256 or, under SUITE=aesgcm,
  SHA-384) with `hash_hw.h`, `hkdf_hw.c` and `keysched_hw.c` (`hkdf.c`
  and `keysched.c` compiled once more over the hash instructions, a host
  object) ← `chacha20.[ch]` with `chacha20_vector.[ch]` (eight blocks a
  pass on NEON, two groups of four side by side, and four on SSE2, every
  session of a host object), `chacha20_sve2.[ch]` (`chacha20_vector.c`
  compiled once more with each XOR-and-rotate step on SVE2's XAR, an arm64
  session whose caller sets CH_CPU_SVE2, in an object that clang or gcc 14
  and later builds, docs/decisions.md 242), `chacha20_avx2.[ch]` (eight blocks a pass in
  256-bit vectors, an x86-64 session whose caller sets CH_CPU_AVX2;
  `chacha20_avx2_lanes.h` holds each lane as a GNU C vector of eight
  `uint32_t`, whose sums, exclusive-ors and rotations by 12 and 7 are C
  operators, docs/decisions.md 210),
  `aead_avx2.[ch]` (the ChaCha20-Poly1305 seal and open in one pass over
  `chacha20_avx2_lanes.h` and `poly1305_avx2_lanes.h`, an x86-64 session
  whose caller sets CH_CPU_AVX2 and CH_CPU_CONSTANT_TIME_MULTIPLY and not
  CH_CPU_AVX512_IFMA, for 1,024 bytes or more; its open wipes the
  plaintext on a bad tag, docs/decisions.md 199), and `poly1305_wide.h`
  (Poly1305's block step on three 64-bit limbs on `ct_mul128`, which the
  one pass runs between the AVX2 rounds under the multiply bit, three
  blocks a double round; under gcc for x86-64 its sum of three words is
  one assembly statement, ADD, ADC and ADC, and the C form of the sum
  stays the reference, docs/decisions.md 206 and 211) and
  `chacha20_avx512.[ch]` (sixteen blocks a pass in 512-bit vectors, an
  x86-64 session whose caller sets CH_CPU_AVX512_IFMA) +
  `aead_avx512.[ch]` (the ChaCha20-Poly1305 seal and open in one pass on
  AVX-512: `chacha20_avx512_lanes.h`'s pass with four of
  `poly1305_ifma_group.h`'s IFMA groups among its double rounds, under
  clang each group's four chunks after its half rounds (docs/decisions.md
  238), for an x86-64 session whose caller sets CH_CPU_AVX512_IFMA and
  CH_CPU_CONSTANT_TIME_MULTIPLY, from 2,048 bytes; the open wipes the
  plaintext on a bad tag; docs/decisions.md 226) +
  `poly1305.[ch]` with `poly1305_vector.[ch]` (four blocks a pass in
  two NEON or SSE2 lanes, eight on NEON from 2,048 bytes,
  docs/decisions.md 194, a host session whose caller sets
  CH_CPU_CONSTANT_TIME_MULTIPLY), `poly1305_avx2.[ch]` (eight blocks at a
  time in four AVX2 lanes, an x86-64 session whose caller sets that bit
  and CH_CPU_AVX2), `poly1305_ifma.[ch]` with `poly1305_ifma_lanes.h`
  (sixteen blocks at a time in eight AVX-512 IFMA lanes of three 44-, 44-
  and 42-bit digits, an x86-64 session whose caller sets that bit and
  CH_CPU_AVX512_IFMA) and `poly1305_scalar.h` (the scalar steps all three
  share) +
  `aes.[ch]` with `aes_public_key.h` (the `aes_public_key` type, whose
  body sits in the second header alone, and the two constructors that
  write one, TRANSPORT=quic-nonblocking; INV-26 names the three keys it may see)
  and `aes_traffic_key.h` (the `aes_traffic_key` type a SUITE=aesgcm
  build's traffic keys take, whose body sits in that header alone) +
  `aes_block.h` with `aes_hw.c` in a host object, beside
  `quic_aes_soft.c` in a QUIC one, and with one of `quic_aes_soft.c` or
  `aes_extern.c` in a device object (the AES-128 key expansion and
  forward cipher of FIPS 197, over plain bytes, and AES-256's on
  `aes_hw.c` and `aes_extern.c`; a device object's AES variable picks
  one, `quic_aes_soft.c` compiles only in a QUIC build, and a SUITE=aesgcm
  build refuses it except in a host object, which runs QUIC's public
  keys alone on it)
  ← `aead.[ch]` (RFC 8439 seal/open) + `gcm.[ch]`
  (AEAD_AES_128_GCM and GHASH, TRANSPORT=quic-nonblocking, and AEAD_AES_256_GCM
  under a traffic key, SUITE=aesgcm) with `gcm_ghash.h` (GHASH's bodies
  and the choice between them, which `gcm.c` alone includes) and with
  `ghash_hw.[ch]`
  (GHASH's multiply and data loop on the carry-less multiply, and
  `gcm_powers_hw`, which writes the powers of H that a key's owner stores),
  `gcm_hw.[ch]` (counter mode over whole blocks, and on x86-64 the seal's
  and the open's counter mode and GHASH in one loop) and `gcm_vaes.[ch]` (the
  same three loops two blocks to a 256-bit register on VAES and
  VPCLMULQDQ, x86-64, and the entries that pick between the two for
  `gcm.c`), all over `ghash_vector.h` (the GHASH steps they share), and
  `gcm_avx512.[ch]` with `gcm_avx512_kernel.[ch]` and
  `gcm_avx512_ghash.h` (the whole seal and the whole open four blocks to
  a 512-bit register on VAES and VPCLMULQDQ, x86-64, a session whose
  caller sets CH_CPU_AVX512 beside CH_CPU_VAES and
  CH_CPU_CONSTANT_TIME_AES; the entries sit apart from the kernel, so
  that each wipes the stack below the kernel's frames), and
  `gcm_arm64.[ch]` with `gcm_arm64_eor3.c` and `gcm_arm64_passes.h` (the
  whole seal and the whole open on arm64, eight blocks a pass in inline
  assembly, and a copy with FEAT_SHA3's EOR3 that
  `CH_CPU_CONSTANT_TIME_SHA3` beside the AES bit picks, docs/decisions.md
  158), in a host object alone ← `x25519.[ch]` with `x25519_wide.[ch]` (the
  radix-2^51 field, a host session whose caller sets
  CH_CPU_CONSTANT_TIME_MULTIPLY) with `x25519_wide_edwards.h` and
  `x25519_wide_table.h` (that field's key generation: the public key from
  a 30 KiB table of multiples of edwards25519's base point, which each
  scan reads whole, included by `x25519_wide.c` alone; tools/x25519_wide.py
  writes the table) and `x25519_adx.[ch]` with `x25519_adx_asm.h` (the
  field on four 64-bit words, whose product, square, sum, difference and
  product by 121666 are MULX, ADCX and ADOX in inline assembly, for the
  shared secret of an x86-64 session whose caller sets CH_CPU_BMI2_ADX
  beside that bit; `test/x25519_adx_model.h` writes the same words in
  portable C, docs/decisions.md 165) + `p256.[ch]` + `p256_ecdh.[ch]` (constant-time P-256
  key exchange over `p256_point`, `p256_scalar` and `p256_field`, every
  server role and TRUST=webpki) with the `p256_wide_*` files (the same
  arithmetic on four 64-bit words, an inverse by the binary GCD of
  `p256_wide_inverse.c`, and k·G from a table of multiples of
  G that is read whole and kept by mask, a host session whose caller
  sets CH_CPU_CONSTANT_TIME_MULTIPLY; `p256_wide_verify.c` and
  `p256_wide_verify_point.c` run `p256.[ch]`'s verification on the wide
  field, with variable-time Jacobian additions of their own and the key
  exchange's doubling (docs/decisions.md 196), and an inverse
  of s that stops at the first zero a, in every session of a host object) +
  `p256_adx.h` with `p256_adx_names.h`, `p256_adx_asm.h` and the
  `p256_adx_*` files (the wide files compiled once more under renames,
  whose product and square are MULX, ADCX and ADOX in inline assembly that
  reduces in the same statement, x86-64; a session whose caller sets
  CH_CPU_BMI2_ADX beside that bit runs its point arithmetic there, and its
  ECDSA verification under CH_CPU_BMI2_ADX alone; `widemul_p256.h` holds
  the P-256 dispatchers and `widemul_answer.h` the answers both widemul
  headers read; `test/p256_adx_model.h` writes the same words in portable
  C, docs/decisions.md 171) + `p256_arm64.h` with `p256_arm64_names.h`,
  `p256_arm64_asm.h` and the `p256_arm64_*` files (the same copy whose
  product and square are arm64 inline assembly on MUL, UMULH, ADDS and
  ADCS, which takes and gives every word in a register, arm64; a session
  whose caller sets the multiply bit runs its point arithmetic there in
  place of the wide files, and every session its ECDSA verification;
  `test/p256_arm64_model.h` writes the same words in portable C over
  `p256_wide_mul_row`, `p256_wide_sqr_product` and
  `test/p256_adx_model.h`'s `model_reduce`, docs/decisions.md 215) +
  `p521_field.[ch]`, `p521_point.[ch]` and `p521_ecdh.[ch]` (constant-time
  secp521r1 key exchange, 17 words of 32 bits folded at bit 521, a host
  server object outside PROFILE=cnsa2 alone, compiled once more as their
  `_native.c` copies, docs/decisions.md 261) +
  `rsa.[ch]`/`rsa_mont.c` (pinned-mode verify; for a modulus whose top
  bit is set, a host object's arm computes no R^2: `rsa_mont_division.h`'s
  long division, which branches on the public modulus and signature,
  multiplies the signature by R, docs/decisions.md 208)
  with `rsa_mont64.[ch]` (the same public operation on 64-bit words,
  every session of a host object, and the square both it and the signer
  run), `rsa_mont64_blocks.[ch]` (its multiplication, square and last
  subtraction in blocks of four words, which a clang build for arm64 runs
  at a word count that is a multiple of 4; `inv-16-rsa-blocks-last-subtraction`
  holds the mask read-back of the subtraction's select, docs/decisions.md
  209), `rsa_mont64_adx.[ch]` with
  `rsa_mont64_adx_asm.h` (the signer's multiplication and square on
  MULX, ADCX and ADOX, x86-64; `test/rsa_mont64_adx_model.h` writes the
  same words in portable C, docs/decisions.md 183), `rsa_mont64_addcarry.[ch]` (its
  multiplication and square in rows of four words whose carries go down
  `_addcarry_u64` chains, which a gcc build for x86-64 runs at every word
  count, with a 128-bit sum in the intrinsic's place everywhere else),
  `rsa_ifma.[ch]` with `rsa_ifma_lanes.h` and `rsa_ifma_product.h` (the
  public operation in 52-bit digits on AVX-512 IFMA, in an x86-64 session
  whose caller sets CH_CPU_AVX512_IFMA, for an odd modulus of 2,048 bits
  or more whose bit length is a multiple of 64; `rsa_ifma_product.h`
  holds the round, the conversions and `normalize_digits` both IFMA
  kernels run), `rsa_ifma_sign.[ch]` (RSA signing's two CRT
  exponentiations on the same product, side by side, in an x86-64 session
  whose caller sets CH_CPU_AVX512_IFMA and CH_CPU_CONSTANT_TIME_MULTIPLY)
  and `rsa_avx2.[ch]` with `rsa_avx2_lanes.h` and `rsa_avx2_number.h`
  (the public operation in 28-bit digits, 27 above RSA-3072, four to a
  256-bit register on AVX2's VPMULUDQ, for verification alone, in an
  x86-64 session whose caller sets CH_CPU_AVX2 and not
  CH_CPU_AVX512_IFMA, for the moduli `rsa_ifma.c` takes) + `p384.[ch]`/
  `p384_field.[ch]` with the `p384_wide_*` files (the same verification
  on six 64-bit words, every session of a host object) +
  `rsa_pkcs1.[ch]` (the chain signatures a public
  CA writes, TRUST=webpki, and under DNSSEC=on the RSA signatures of a
  DNSSEC key, raised to the key's own exponent by `rsa_mont64_exp.c`,
  and under JWS=on a JWS's RS256 signature, which `jws_sign.c` also
  signs) ←
  `pem.[ch]` with `base64.[ch]` (RFC 7468 armour of five labels,
  CERTIFICATE, PRIVATE KEY, EC PRIVATE KEY, EC PARAMETERS and X509 CRL,
  decode only. The base64 text of a key file spells its scalar. So base64.c
  gives each byte its RFC 4648 class in constant time: its value, or a
  class above 63. The body loop branches on the class, never on the
  byte) +
  `pem_blocks.[ch]` (a run of blocks, one block a call, each of a label
  the caller names, in a chain, a key file or a CA bundle. Every file skips
  text lines around its blocks, as RFC 7468 §2 permits, and refuses a
  BEGIN line of any other label) +
  `x509_der.[ch]` (canonical DER, read by both certificate verifiers) +
  `x509_pem.[ch]` (the DER of the PEM files: a certificate's outer fields
  as far as its subject and key, a P-256 private key in PKCS #8 or SEC 1
  form, an EC PARAMETERS block that names prime256v1, and an RSA private
  key in PKCS #8 form; a server role and TRUST=webpki) +
  `x509.[ch]` (profiled certificate verify, the ca modes) +
  `x509_client.[ch]` with `x509_client_ecdsa.c`, `x509_client_rsa.c` and
  `x509_client_mldsa.c` (the same text compiled once more for the chain a
  client sends to a server, under ECDSA P-256 and under RSA-PSS outside
  PROFILE=cnsa2, and under ML-DSA-87 in a server that signs it, with id-kp-clientAuth as
  the leaf's one purpose and the entry cap of the copy's algorithm,
  `x509_verify_client_leaf`, which calls the copy of the clients' CA's
  algorithm, and `x509_client_read_leaf` and `x509_client_read_key`,
  which frame a client's list and read its leaf's key for a pin and
  verify nothing; every server role, docs/decisions.md 257) +
  `webpki.[ch]` with `webpki_cert.c`, `webpki_ext.c`, `webpki_name.c`,
  `webpki_sigalg.c`, `webpki_spki.c`, `webpki_time.c` and
  `webpki_values.c` (chain verify against caller-supplied anchors, which
  holds each certificate of a path to X.690 and RFC 5280's value rules
  through `x509_fields.[ch]`'s readers, docs/decisions.md 265,
  TRUST=webpki) + `webpki_ticket.[ch]`
  (the binding that holds a resumption ticket to the configuration that
  received it, TRUST=webpki) + `webpki_pin.[ch]` (SPKI pins and RFC 7250
  raw public keys, TRUST=webpki) + `webpki_cfg.[ch]` (the mode's ch_cfg
  declarations and the rules ch_connect and ch_quic_init check, TRUST=webpki) +
  `peer_chain.[ch]` (the copy of the certificates a session verified to the
  caller's `ch_cfg.peer_chain`, its reader, and `ch_peer_certificate`, which
  answers for a connected session alone; it reads no DER, TRUST=webpki,
  docs/decisions.md 259) + `webpki_crl.[ch]` with `webpki_crl_check.c`
  (the certificate revocation lists a server checks its client's chain
  against: RFC 5280 §5's complete CRLs of one CA, read from the caller's
  `ch_srv_cfg.client_crls`, a server role and TRUST=webpki,
  docs/decisions.md 262) ←
  `record.[ch]`
  (record layer) ← `handshake_parser.[ch]` (message parsers) ←
  `handshake_record.[ch]` (record reading and message reassembly) ←
  `handshake_groups.[ch]` (the TRUST=webpki client's three groups: the
  HelloRetryRequest that names secp256r1, and the x25519 and P-256
  secrets) +
  `handshake_auth.[ch]` (server authentication: the Certificate and
  CertificateVerify flight, the CA build's revocation epoch, and the
  webpki build's chain walk and hostname check) with
  `handshake_auth_content.c` (the content of a CertificateVerify in
  either direction, and its digest) +
  `handshake_client_auth.[ch]` (a client's own certificate: the rule
  of its slots, two under TRUST=webpki and the one of its TRUST value's
  algorithm in a raw or ca client, the scheme a
  request selects, and the CertificateVerify it signs;
  `handshake_flight_last.c` writes the client's last flight with it,
  docs/decisions.md 257) ←
  `handshake.[ch]` (client state machine) ←
  `handshake_post.[ch]` (NewSessionTicket and KeyUpdate, the messages
  that arrive after the handshake) with `ticket.h` (the resumption
  ticket `on_ticket` hands over, the `ch_saved_ticket` a client keeps
  through `ch_ticket_save` and presents in `ch_cfg.ticket`,
  `ch_ticket_obfuscated_age` and the seven-day cap; `cfg.h` includes it
  and `handshake_post.c` defines its one exported call) ← `tls.[ch]`
  (public API) with `alert.h` (`ch_alert_sent` and `ch_alert_received`:
  the alert a failure chose and the peer's fatal alert; `tls.h` and
  `quic.h` include it, and `tls.c` and `quic.c` define its calls) ←
  demo/test mains. Firmware takes everything below
  `tls.[ch]` as-is and supplies I/O callbacks and `ch_rand_bytes`. A QUIC
  object compiles `quic.[ch]` and the other `quic_*` sources in place of
  `io`, `record`, `session`, `handshake`, `tls` and `tls_write`, and its
  firmware supplies `ch_rand_bytes` and no I/O callbacks. A host
  may build `RAND=session` instead: each session then names its own
  source in `ch_cfg.rand_bytes` and `ch_cfg.rand_io`, the object neither
  defines nor imports `ch_rand_bytes`, and every draw goes through
  `rand_draw` in `rand_draw.h` (docs/decisions.md 77). A Zig
  project takes the same object through `build.zig`, whose options are
  the Makefile's variables, as the module `chapulin`: the Zig API below,
  which carries the object, with the public headers that translate-c
  makes under the object's defines as its `chapulin.c`. The Makefile
  stays the source of truth, and `make lint-zig-build` fails when the
  two builds disagree or the module does not describe the object
  (docs/decisions.md 69, 70 and 73). `build.zig` adds the CPU feature
  evex512 to an x86-64 host object's target, which turns on no
  instruction and lets `rsa_ifma.c` compile for a CPU without AVX-512
  (docs/decisions.md 119).
  One pair sits off that chain rather than in it: `x509_ca.[ch]`
  (provisioning — one PEM certificate to the key bytes
  `ch_cfg.server_pubkey` takes) reads `pem.[ch]` and `x509.[ch]`, and
  no library source reads it. A CA-mode build exports its
  `ch_pubkey_from_pem` as a fifth public call, which firmware calls
  while provisioning and no session calls. `pem_files.[ch]` sits off
  the chain the same way. It decodes the files an operator holds. A PEM
  certificate chain, a P-256 key file and an RSA key file decode to what
  `ch_identity` takes. A CA bundle decodes to what `ch_cfg.anchors` takes. It reads
  `pem.[ch]`, `pem_blocks.[ch]`, `x509_pem.[ch]` and `p256_ecdh.[ch]`,
  and, for an RSA key's check signature, `rsa_sign.[ch]` and `rsa.[ch]`,
  and no library source reads it. Every object with a server role
  exports `ch_chain_from_pem`, and every one outside PROFILE=cnsa2
  exports `ch_p256_key_from_pem` and `ch_rsa_key_from_pem`. The RSA call
  reads a two-prime PKCS #8 key with the exponent 65537. It signs once and
  verifies the signature under the leaf's key before it returns
  (docs/decisions.md 184). Every TRUST=webpki object exports
  `ch_anchors_from_pem`, and one with a server role `ch_crls_from_pem`
  too, which decodes a file of X509 CRL blocks to what
  `ch_srv_cfg.client_crls` takes (docs/decisions.md 262). Under `CH_SIGN_MLDSA`, which every host server
  object, the PROFILE=cnsa2 server object and every raw-mldsa and ca-mldsa client set,
  `ch_mldsa_key_from_pem` reads a PKCS #8 seed or
  both form and expands the seed once. Its frame holds the 4,962-byte DER
  under `STACK_BUDGET_PEM_FILES_MLDSA`. A program calls
  them while it reads its files, and no session calls them. None does
  I/O. Each reads bytes the caller read, and writes into buffers that the
  caller gives and sizes: a DER buffer's length and an array's entries. A
  call refuses a file that does not fit. No cap of this tree bounds a
  bundle, and a chain holds at most the 255 certificates that
  `chain_count` holds. The key call takes the session's `cpu` value and
  wipes every
  copy of the scalar it makes (docs/decisions.md 131). A third pair sits
  off the
  chain the same way: `build.[ch]` (the build record — the axes, struct
  sizes and bounds the object was compiled with) reads the public
  headers, and no library source reads it. Every packaged object
  exports its build record as one data symbol beside its calls, named
  for its transport (`ch_build_info_tcp_blocking`,
  `ch_build_info_tcp_nonblocking`, `ch_build_info_quic_nonblocking`;
  build.h maps `ch_build` to the one the consumer's defines select),
  which a consumer compares with its own headers through
  `ch_build_matches` and no library call reads. `ch_srv_check`,
  `ch_pubkey_from_pem` and the three PEM calls carry the transport in
  their symbol names the same way. So one image links one object of
  each transport
  (docs/decisions.md 56 and 61). A fourth pair sits off the chain the
  same way: `dnssec.[ch]` (DNSSEC=on, a host TRUST=webpki object of
  either transport, docs/decisions.md 169). `ch_dnssec_verify` checks an
  RRSIG signature of algorithm 8, 10, 13, 14 or 15 against a DNSKEY's key
  field, three `ch_dnssec_hash_` calls hash the signed data, and
  `ch_dnssec_digest_init` starts a plain SHA-1, SHA-256 or SHA-384 for
  NSEC3 and DS digests. The two init calls and `ch_dnssec_verify` take the
  caller's cpu value, which picks the paths of SHA-256, SHA-384 and
  SHA-512, of algorithm 13's field and of the RSA operation at the
  exponent 65537, as a session's does (docs/decisions.md 330).
  `sha1.[ch]` holds SHA-1 for those hashes alone,
  with `dnssec.c` its one caller, and the RSA/SHA-1 algorithms 5 and 7
  stay refused. The
  Ed25519 check of algorithm 15 runs on the wide field's Edwards points,
  in `x25519_wide_ed25519.h`, which `x25519_wide.c` includes. That check
  follows RFC 8032's equation without the cofactor. It refuses a key of
  small order and a key outside the subgroup of prime order L, for DNSSEC
  and for JWS alike (docs/decisions.md 169 and 227). No session
  calls them, and each carries the transport in its symbol name. A fifth
  pair sits off the chain the same way: `jws.[ch]` (JWS=on, a host
  TRUST=webpki object of either transport, docs/decisions.md 221).
  `ch_jws_verify` checks a JSON Web Signature under RS256, ES256 or EdDSA
  against a public key, and runs the verifiers `dnssec.c` runs. It reads
  no token header and no JWK. An RS256 key has RFC 3110's form, which
  `rsa_key_field.h` reads for both files, and a modulus of 256 to 512
  bytes. It takes the caller's cpu value first, which picks the paths
  of SHA-256, of EdDSA's SHA-512, of ES256's field and of RS256's public
  operation at the exponent 65537, as a session's does
  (docs/decisions.md 327 and 330).
  `jws_sign.c` holds `ch_jws_sign` in an object with a server role
  (docs/decisions.md 223): ES256 and RS256 on a server's signers, and
  Ed25519 on the wide field in `x25519_wide_ed25519_sign.h`, whose
  arithmetic modulo L selects by mask. Each hash of the signer runs
  under the caller's cpu value, as the check's does. A sixth pair is `scram.[ch]`
  (SCRAM=on, docs/decisions.md 222): `ch_pbkdf2_hmac_sha256` over
  `pbkdf2.[ch]`, `ch_ct_compare` and base64.
  `x509_end_point.c` defines `ch_tls_server_end_point`, RFC 5929's hash of
  a certificate. PBKDF2 and that hash take the caller's cpu value first,
  as `hash.h`'s calls do. SCRAM's H() and HMAC() are `hash.h`'s
  `ch_sha256_hash` and `ch_hmac`, so SCRAM=on needs HASH=on
  (docs/decisions.md 330). `base64_codec.[ch]` holds both axes' base64
  loops. No session calls them, and each carries the transport in its
  symbol name.
  A seventh pair is `hash.[ch]` (HASH=on, docs/decisions.md 246): SHA-2
  as a stream and over a whole input, SHA-3, SHAKE, `ch_hmac` and HKDF,
  each under the caller's `ch_cfg.cpu` bits through the `_cpu` entries a
  session's hashes run. No session calls them, and each carries the
  transport in its symbol name.
  Another pair is `xchacha20.[ch]` (XCHACHA20=on, docs/decisions.md 362):
  an XChaCha20-Poly1305 seal and open for data a program stores, and a
  ChaCha20-Poly1305 seal and open for a key that seals one message, over
  `chacha20_block` and the `aead.c` entries a session runs. No session
  calls them, and each carries the transport in its symbol name.
  Another pair is `xwing.[ch]` (XWING=on, docs/decisions.md 370): the
  X-Wing KEM over a session's ML-KEM-768, X25519 and SHA-3. Another is
  `aes256_gcm.[ch]` (AES256_GCM=on, docs/decisions.md 371): an AES-256-GCM
  seal and open under a 32-byte nonce, one block at a time over
  `aes_encrypt_schedule` and `gcm_hash_data_hw`. No session calls either,
  and each call carries the transport in its symbol name.
  `certificate_request.h` (CERTIFICATE_REQUEST=on, docs/decisions.md 363,
  364 and 369) has seven sources. `p256_key_pem.c` makes a P-256 key pair and writes its
  PEM file, over `p256_ecdh.c` and `base64.c`'s constant-time characters.
  `certificate_request.c` writes a PKCS #10 request, and
  `certificate_sign.c` the certificate, for a server or a client, with
  which a private authority answers one. `ca_certificate_sign.c` writes the
  authority's own certificate, a root's or an intermediate's. Both write
  through `tbs_certificate.[ch]`, the one writer of a TBSCertificate and its
  signature. It and the request's writer write through
  `certificate_write.[ch]` over `p256_sign.c`. `certificate_sign_read.[ch]` reads the request, whose
  signature it checks, and the authority's certificate through `webpki.c`'s
  parser and `x509_fields.c`'s readers.
  No session calls them, and each carries the transport in its symbol
  name.
  An eighth pair is `x509_fields.[ch]` (X509_FIELDS=on, docs/decisions.md
  259): fourteen readers of a certificate that `ch_peer_certificate` gave.
  `ch_x509_fields_read` gives each field as a range inside the caller's
  bytes, `ch_x509_sequence_open` opens a Name or a GeneralNames, and four
  calls each take one item off a list. `ch_x509_integer_read` writes an
  INTEGER's sign and absolute value to the caller's buffer, and
  `ch_x509_public_key_read` gives the three parts of its key. They read
  through `x509_der.c`. `x509_fields_text.c` holds the eighth,
  `ch_x509_character_next`, which takes one character off a string, and
  `x509_fields_values.c` five more: `ch_x509_basic_constraints_read`,
  `ch_x509_key_usage_read`, `ch_x509_object_next`,
  `ch_x509_subject_key_identifier_read` and
  `ch_x509_authority_key_identifier_read`, which read the values of
  basicConstraints, keyUsage, extendedKeyUsage, subjectKeyIdentifier and
  authorityKeyIdentifier. They
  judge nothing. The five `x509_extension_*.c` files hold one more,
  `ch_x509_extension_value_check`, which answers whether an extension's
  value is in its RFC's notation and keeps RFC 5280's rules on that value
  (docs/decisions.md 264), and `x509_public_key_check.c` one more,
  `ch_x509_public_key_check`, which answers whether a key is a key of its
  algorithm (docs/decisions.md 266), and `ch_x509_rsa_public_key_read`,
  which gives the modulus and the exponent of an RSA key that the check
  takes (docs/decisions.md 276), `x509_fields_time.c` one more,
  `ch_x509_time_read`, which gives the six fields of a Time
  (docs/decisions.md 279), and `x509_fields_arcs.c` one more,
  `ch_x509_object_arcs_read`, which gives the arcs of an OBJECT
  IDENTIFIER (docs/decisions.md 281). No session calls them, and each
  carries the transport in its symbol name. Thirteen of the readers have their bodies
  under the names of `x509_fields_read.h`, which the library's own files
  call, and `x509_fields_calls.c` defines the `ch_x509_` calls over them.
  Every TRUST=webpki object holds those bodies and the extension checks,
  and the walk calls them through `webpki_values.c` (docs/decisions.md
  265); an X509_FIELDS=on object adds the `ch_x509_` calls.
  The Makefile TRANSPORT variable names
  what TLS runs over and who does the I/O: `tcp-blocking` (default),
  `tcp-nonblocking` or `quic-nonblocking` (docs/decisions.md 62). Each
  public header declares a call only under the defines of the objects
  that define it, by role and by transport, so a program that calls one
  its object lacks fails to compile rather than to link;
  `test/zig-consumer/matches.zig` refuses a `ch_` declaration the object
  neither exports nor imports (INV-36).
- Everything that touches secret bytes is constant time: no secret-
  dependent branches, no secret-dependent memory indices. A shift by a
  secret amount, which clang makes of some masked selects, is allowed in
  a host object alone: every arm64 and x86-64 core shifts by a register
  in the same time for every amount (docs/decisions.md 115). Comparisons go
  through `ct_memeq`, or `ct_memeq_public` for a verdict the caller sees,
  and wipes through `ct_wipe`, which stores the bytes
  itself, a word at a time, through volatile lvalues of a `may_alias`
  type, so the compiler can neither remove a store nor replace the loop
  with `memset`, while the proofs read a byte-loop stub in `proof/` with
  the same contract (docs/decisions.md 91 and 144); a kernel that held secrets in 512-bit
  registers, or the entry that calls it, calls `avx512_wipe_registers`
  before it returns, because C
  names no register and VZEROUPPER and VZEROALL leave zmm16 to zmm31
  (docs/decisions.md 120 and 121), and `chacha20_avx2.c`,
  `poly1305_avx2.c` and `sha512_avx2.c`, and `mldsa_vector.c`'s AVX2
  arm, which hold them in 256-bit
  registers, end with VZEROALL, which writes zero to ymm0 to ymm15
  (docs/decisions.md 128 and 129); constant-time selects,
  where needed, are branchless mask arithmetic inline (x25519's `cswap`,
  poly1305's final reduction, `base64.c`'s nine character ranges), never
  an `if`. `make ct-taint` runs a host object's secret-key operations
  under Valgrind's Memcheck with each secret marked undefined, under each
  `ch_cfg.cpu` value Valgrind can run, and fails on a branch or an
  address a secret decides. Valgrind runs with `--vex-guest-max-insns=24`,
  because a longer block of clang's NEON inverse NTT took more spill slots
  than VEX has (docs/decisions.md 313). `make ct-binsec` runs BINSEC's
  checkct over the binaries that the pinned clang writes for X25519 and
  ML-KEM-768 decapsulation, on rv32im, the Cortex-M3 and both host
  architectures, and fails on a branch or an address that differs between
  two values of a secret (docs/decisions.md 350, INV-97). `ct.h`'s `CT_DECLASSIFY` marks a verdict the
  caller sees or a value the protocol publishes, and expands to nothing
  outside that test binary (docs/decisions.md 155, INV-60). A mask does not bind the
  compiler: where it can prove a mask is all ones or zero it may write
  the mask as a choice and the choice as a jump, as clang for x86-64 did
  for a sign mask in x25519's `mul` and for a message bit in
  `mlk_poly_frommsg` (docs/decisions.md 125). Prefer arithmetic that
  reads no single bit, as `ct_widemul_s`'s signed ladder does, and where
  a mask of a secret bit stays, read the bit back from a volatile object
  before the mask is built. A core with no hardware
  multiplier turns `*` into a runtime-library call that branches on its
  operands, so `softmul.c` supplies constant-time `__mulsi3`/`__muldi3`
  under the compiler's own names; it compiles to nothing where the
  instruction exists. A multiplier that exists and is variable-time is
  the other half: `ct.h` builds widening products from 16x16 pieces
  unless the build asserts `CH_NATIVE_WIDEMUL`, which the portable code's
  test binaries do and firmware does only with a vendor statement (`make
  lib WIDEMUL=native` puts it in a device object), and
  `lint-wide-multiply` holds the count at its recorded ceiling per
  file and compiler, and a native copy's count at that copy's own
  ceiling, and beside it the conditional-branch count of
  every arithmetic file, so a branch a compiler emits for a select
  shows as a count that grows. Apart from the multiplies it counts the
  divisions and the division runtime calls of every file a secret passes
  through, the KyberSlash class, and holds each at `DIVIDE_CEILING`, zero
  but tls_write.c's two divisions of public lengths (docs/decisions.md
  156). The device specs compile freestanding at
  `-Os`, as a firmware tree does, and the two 64-bit specs compile a
  host object's files hosted at `-O2`, as `make lib` and `build.zig` do
  (docs/decisions.md 126). A count cannot tell a jump on a secret from
  a loop's, so a count that rises is read by instruction before it is
  recorded. The statement covers every widening
  multiply the object runs.
  A host object is what the Makefile and `build.zig` build where the
  compiler targets arm64 or x86-64, little-endian with NEON or SSE2 and
  `unsigned __int128`, and the product is a TRUST=webpki client or a
  server role: they pass `-DCH_CPU_RUNTIME`. A raw or ca client is a
  device object on every target, and so is every product on any other
  target. A source chooses between host code and portable code on that
  define alone, never on an architecture macro, so CBMC and a firmware
  tree's own build get the portable code; inside host code an
  architecture macro picks the instruction set. A host object holds its
  fast paths beside the portable code, and each session picks among them
  from `ch_cfg.cpu`, the caller's description of its CPU in `cpu_cfg.h`'s
  bits. The caller probes the CPU and owns PSTATE.DIT and DOITM, and
  chapulin probes nothing and sets no mode. Every init, `ch_srv_check`,
  `ch_p256_key_from_pem` and `ch_rsa_key_from_pem` refuse a value without
  `CH_CPU_PROBED` or with a bit the object does not define for its
  architecture (`cpu.h`). The P-256 and RSA key calls take 0 alone in a
  device object. `ch_srv_quic_token_mint` and `ch_srv_quic_token_check`
  take the value first under the same rule, and the HMAC of a Retry
  token's tag runs where the value puts a session's SHA-256
  (docs/decisions.md 330). A device object has no
  `ch_cfg.cpu`, and the build record's `CH_BUILD_CPU_RUNTIME` tells the
  two layouts apart. No host object takes an `AES` or `WIDEMUL` value,
  and no object takes `X25519` or `CHACHA` (docs/decisions.md 89).
  A host object holds both multiplies. `poly1305.c` and `mlkem_poly.c`
  compile once under their own names on the decomposition and again as
  `<file>_native.c` under `widemul_native.h`'s renames, and
  `poly1305_vector.c`, `poly1305_avx2.c` and `poly1305_ifma.c` compile as
  their native copies alone. Three more take
  their second copy from other files on the 64x64->128 multiply:
  X25519's is `x25519_wide.c`, P-256's is the `p256_wide_*` files, and
  RSA signing's is `rsa_sign64.c`, which signs by the Chinese remainder
  theorem, checks each signature with the public exponent before it
  returns it, after each private call runs `rsa_sign64_wipe.[ch]`'s wipe
  of the stack below it, and walks dp + r_p (p - 1) and dq + r_q (q - 1)
  for two fresh 64-bit r, which `rsa_sign64_blind.h`, a header it alone
  includes, writes (docs/decisions.md 94, 95, 181 and 187).
  `rsa_sign.c`'s ladder, the copy on the decomposition, walks d + r
  (65537 d - 1) for a fresh 64-bit r (docs/decisions.md 186).
  `widemul.h` runs the native copy for a session whose `ch_cfg.cpu` holds
  `CH_CPU_CONSTANT_TIME_MULTIPLY`: one branch per operation and no
  function pointer. The bit is the caller's statement about every
  widening multiply the session runs, 32x32 and 64x64, scalar and vector,
  and AVX-512 IFMA's 52-bit products, VPMADD52LUQ and VPMADD52HUQ: under
  it Poly1305 runs `poly1305_vector.c`, whose lanes multiply with NEON's
  UMULL and UMLAL or SSE2's PMULUDQ, or on x86-64 with CH_CPU_AVX512_IFMA
  `poly1305_ifma.c` on IFMA's products, or with CH_CPU_AVX2
  `poly1305_avx2.c` on VPMULUDQ, X25519 runs the wide field's five 51-bit
  words, or for a shared secret on x86-64 with CH_CPU_BMI2_ADX
  `x25519_adx.c`'s four 64-bit words, P-256 runs the wide files' four
  64-bit words, or on x86-64 with CH_CPU_BMI2_ADX `p256_adx.h`'s copy of
  them, or on arm64 `p256_arm64.h`'s copy of them, and RSA signs with
  `rsa_sign64.c`, which on x86-64 with CH_CPU_AVX512_IFMA runs both CRT
  exponentiations on `rsa_ifma_sign.c` and its check on `rsa_ifma.c`
  through `rsa_vp1_cpu`, and wipes the stack below each call and the
  vector registers after it, or with CH_CPU_BMI2_ADX runs both
  exponentiations on `rsa_mont64_adx.c`. `ct.h` refuses
  `CH_NATIVE_WIDEMUL` in a host object and a native copy outside one
  (docs/decisions.md 52, 83, 87, 94, 95, 120 and 121, INV-34).
  ChaCha20/Poly1305/x25519 are constant time by construction — keep them
  that way. No variable picks the X25519 field or the ChaCha20 keystream.
  Every object holds the 16-word field and `chacha20.c`'s loop, which stay
  the references and are all a device object runs. An x86-64 host
  object's `chacha20.c` writes each word of a block through a local array
  and one `memcpy`, and every other object keeps the four byte stores,
  because the array made gcc's code slower on the N2 (docs/decisions.md
  328). A host object runs
  ChaCha20 on `chacha20_vector.c`'s passes of nine blocks on NEON, two
  groups of four in vectors and one block in general registers, and four
  on SSE2 (docs/decisions.md 193), in every session: every arm64 and x86-64 CPU has those, so
  no bit picks them, and a host build whose compiler defines neither
  `__ARM_NEON` nor `__SSE2__` stops at an `#error` (docs/decisions.md 82
  and 86). On arm64 `CH_CPU_SVE2` runs those passes on `chacha20_sve2.c`,
  the same text with each XOR and rotation as one XAR. The bit states
  presence alone, as CH_CPU_AVX2 does (docs/decisions.md 242). Beside the
  EOR3 bit and without the SHA-3 bit it also runs the secret streams of
  the three Keccak states on SVE2's XAR and BCAX (docs/decisions.md 359). ML-KEM's NTT and base multiplication run on `mlkem_vector.c`'s
  eight 16-bit lanes in every session of a host object the same way:
  their multiplies are 16x16, the size of `ct.h`'s pieces, so no bit
  picks them, and `mlkem_poly.c`'s loops stay the reference and a device
  object's path (docs/decisions.md 101). The base multiplication's
  products sum in 32-bit lanes, a row at a time, with one reduction a row
  (docs/decisions.md 344). The sum of two polynomials runs
  on the same lanes in every session of a host object, through
  `mlk_vector_add`, because it multiplies nothing (docs/decisions.md 214).
  So does the centered binomial step of ML-KEM's noise, through
  `mlk_vector_noise`, on the PRF stream `mlkem.c` squeezes as
  `mlk_sample_cbd` does (docs/decisions.md 225). So do the Barrett
  reduction, through `mlk_vector_reduce`, whose multiplies are 16x16 as
  the NTT's are, and Decompress_1 of the message, through
  `mlk_vector_frommsg`, a compare of each lane with its own bit
  (docs/decisions.md 232).
  ML-DSA-87's transforms and products run on `mldsa_vector.c`'s four
  32-bit lanes in an arm64 host object: a verification in every session,
  because its inputs are public, and a signature or a key generation
  only under CH_CPU_CONSTANT_TIME_MULTIPLY, because the lanes multiply 32
  bits by 32 on s1, s2, t0, y and c. `mldsa87_sign_cpu` and
  `mldsa87_keygen_cpu` take the session's value, and the calls without
  the suffix pass 0. An x86-64 host object runs eight AVX2 lanes: a
  verification under CH_CPU_AVX2, and a signature or a key generation
  under that bit and the multiply bit (docs/decisions.md 172 and 174).
  Under CH_CPU_AVX2 an x86-64 host object also samples A four entries at
  a time on `mldsa_avx2.c`, or seven under CH_CPU_AVX512 too
  (docs/decisions.md 318), for the verifier, the signer and key
  generation alike, and its two frames take ceilings of their own,
  `STACK_BUDGET_MLDSA_AVX2` and `STACK_BUDGET_MLDSA_ROW_AVX2`
  (docs/decisions.md 178). Its SHAKE calls take the same value through
  `mldsa_poly.h`'s `mld_absorb` and `mld_squeeze`, so
  CH_CPU_CONSTANT_TIME_SHA3 runs them on `sha3_hw.c`, and
  `mldsa87_verify_cpu` and `mldsa87_challenge_cpu` take the value in a
  host object; `bin/mldsa_runtime_test` counts each SHAKE call on each
  path (docs/decisions.md 173). Under CH_CPU_AVX2 the signer and key
  generation squeeze the secret streams of y, s1 and s2 four at a time on
  `keccak_avx2_shake256` (docs/decisions.md 309).
  On x86-64 six more bits each pick a kernel beside a path every
  CPU runs, and none states a timing: `CH_CPU_AVX2` runs the keystream
  on `chacha20_avx2.c`, and ML-KEM's matrix and noise and ML-DSA-87's A
  and secret streams on `keccak_avx2.c` (docs/decisions.md 107, 178, 309
  and 312), `CH_CPU_VAES` beside
  `CH_CPU_CONSTANT_TIME_AES` runs AES-GCM's whole blocks on `gcm_vaes.c`
  (docs/decisions.md 90), and `CH_CPU_AVX512` beside those two runs each
  AES-GCM seal and open whole on `gcm_avx512_kernel.c` (docs/decisions.md
  130). Beside `CH_CPU_AVX2`, `CH_CPU_AVX512` also runs the four-way and
  the eight-way Keccak on `keccak_avx512.c`, and ML-DSA-87's transforms
  and products on `mldsa_avx512_lanes.h` (docs/decisions.md 311 and 318).
  It picks nothing
  else, so a caller can leave it clear and keep the IFMA kernels. `CH_CPU_BMI2_ADX` beside the multiply bit runs
  a shared secret's X25519 on `x25519_adx.c` and P-256's point arithmetic
  on `p256_adx.h`'s copy, whose products are MULX's widening multiplies,
  and by itself an ECDSA P-256 verification on that copy, whose inputs are
  public (docs/decisions.md 165 and 171). Beside the multiply bit and
  without the IFMA path it also runs RSA signing's two exponentiations on
  `rsa_mont64_adx.c` (docs/decisions.md 183). `CH_CPU_BMI1` beside
  `CH_CPU_BMI2_ADX` runs a session's SHA-3 and SHAKE on `sha3_hw.c`'s
  x86-64 arm, `sha3.c` compiled once more under `target("bmi,bmi2")` over
  `sha3_andn.h`'s round, whose chi is ANDN and whose rotations are RORX,
  so ML-DSA-87's and ML-KEM's hashes run there (docs/decisions.md 217
  and 339).
  Each entry of `gcm_avx512.c` wipes
  `GCM_AVX512_BELOW_LEN` bytes of the stack below its frame after the
  kernel. The kernel calls no function, since every other function in
  its two files carries always_inline, so its frame is all the stack it
  writes; `lint-stack` holds that frame under the length less 512 bytes,
  which the Makefile reads from the header, and `lint-stack` and
  `test/quic-builds.sh` fail where the kernel's object defines another
  function. In an
  object with SUITE=aesgcm `CH_CPU_AVX2`
  also runs a session's SHA-384, its transcript hash and HMAC, HKDF and
  the key schedule over it, on `sha512_hw.c` over `sha512_avx2.c`'s
  kernel, whose input is secret under HMAC. The kernel's instructions
  are adds, rotates, shifts, bitwise logic and byte shuffles by constant
  masks, the kinds `chacha20_avx2.c` runs on a key under the same bit.
  It writes zero to ymm0 to ymm15 before it returns and clears no
  general register, and its caller wipes the stack below it
  (docs/decisions.md 128). A TRUST=webpki object holds both files in
  every build, because it hashes each certificate's signed bytes, and a
  P-384 leaf's CertificateVerify content, under the session's value
  (docs/decisions.md 334).
  Beside the multiply bit, `CH_CPU_AVX2` also
  runs a Poly1305 update of 512 bytes or more on `poly1305_avx2.c`
  (docs/decisions.md 110). `CH_CPU_AVX512_IFMA` runs RSA verification's
  public operation on `rsa_ifma.c`, whose input is public
  (docs/decisions.md 119), and the ChaCha20 keystream on
  `chacha20_avx512.c` ahead of the AVX2 kernel. Beside the multiply bit
  it also runs RSA signing on `rsa_ifma_sign.c` (docs/decisions.md 120)
  and a Poly1305 update of 512 bytes or more on `poly1305_ifma.c` ahead
  of `poly1305_avx2.c` (docs/decisions.md 121). `CH_CPU_AVX2` without
  `CH_CPU_AVX512_IFMA` runs RSA verification's public operation on
  `rsa_avx2.c`, which no signature calls, and states no timing, because
  the input is public (docs/decisions.md 122). Three bits
  each state a hash's instructions
  and their timing, as the AES bit does. `CH_CPU_CONSTANT_TIME_SHA256`
  runs a session's SHA-256, and HMAC, HKDF and the key schedule over it,
  on `sha256_hw.c`. `CH_CPU_CONSTANT_TIME_SHA512`, an arm64 bit, runs its
  SHA-384 on `sha512_hw.c`'s instructions. x86-64 has no such bit:
  `CH_CPU_AVX2` picks `sha512_hw.c` there and states no timing.
  `CH_CPU_CONSTANT_TIME_SHA3`, an arm64 bit,
  runs its SHA-3, SHAKE and ML-KEM's hashes on `sha3_hw.c`, in an object
  that clang compiled; in an object gcc compiled it picks nothing
  (docs/decisions.md 99 and 339). Beside the AES bit it also
  runs AES-GCM on `gcm_arm64_eor3.c`, whose passes sum three values with
  EOR3 (docs/decisions.md 158). `CH_CPU_CONSTANT_TIME_EOR3`, an arm64 bit,
  states EOR3's timing alone and runs those passes beside the AES bit as
  well. It and the SHA-3 bit also run ML-KEM's public matrix and
  ML-DSA-87's A on `keccak_neon.c`'s three states, in an object that gcc
  or clang compiled (docs/decisions.md 343), and ML-DSA-87's secret
  streams on the three states' form of EOR3 and plain NEON
  (docs/decisions.md 347). A caller on an Arm Neoverse N2 sets it and
  leaves the SHA-3 bit clear, so every other Keccak runs in general
  registers and AES-GCM keeps EOR3 (docs/decisions.md 244). A hash call takes the
  session's `ch_cfg.cpu` first, through the `_cpu` entries that end
  `sha256.h`, `sha512.h`, `sha3.h`, `hkdf.h`, `keysched.h` and
  `transcript.h`, and through `mlkem.h`'s calls, which all take it
  first. A call that takes no value runs no
  hash instruction and no kernel. Its SHA-256 and SHA-3 run the portable
  code. Its SHA-384 and SHA-512 run `sha512.c`, which in a host object
  compresses whole blocks on `sha512_compress_blocks.c` and wipes the
  stack below each compression call, as it does for every session whose
  value does not pick `sha512_hw.c` (docs/decisions.md 93 and 127).
  A hash that a session computes follows the session's value, and a
  function below a session takes the value first. `srv_cookie_mint` and
  `srv_cookie_open` take it for the HMAC of a HelloRetryRequest cookie.
  `rsa_pss_verify_cpu` hands it to the hashes of a PSS decode, and
  `rsa_pss_sign`, which takes it first in every object, and
  `rsa_sign64_pss` to those of an encoding (docs/decisions.md 334).
  `webpki_verify_signed`, `x509_verify_leaf` and its three copies take
  it for the hash of each certificate's signed bytes and the verifier of
  its signature, and a ca client passes 0. `hsa_hash_signed_content` and
  `hsa_hash_client_signed_content` take it for a CertificateVerify's
  content, and `x509_client_read_leaf` for the hash of a client's leaf
  key. `webpki_spki_pinned` reads it from its configuration, and
  `webpki_verify_client_chain` from `trust->cpu`. `hspost_trust_hash`
  takes it for the hash of a raw or ca ticket's trust.
  The encoding of both signers is `rsa_pss_encode.[ch]`, so `rsa_sign.c`
  compiles to one object in a host object and in a device object.
  `p256_sign_hedged_cpu`, the entry a host object's server signs through,
  hands the session's value to each HMAC of its nonce, which RFC 6979
  derives with 32 drawn bytes of noise (draft-irtf-cfrg-det-sigs-with-noise),
  and before it writes a signature it checks in constant time that k·G is
  on the curve and that s·k ≡ z + r·d (mod n) (docs/decisions.md 102 and
  153). `p256_sign.c` alone includes `p256_sign_der.h`, which writes r and
  s as DER, and it calls the writer only after both checks passed, so a
  refused pair is never encoded (docs/decisions.md 155).
  `ch_p256_key_from_pem` computes a key's point on the wide P-256 field
  under `CH_CPU_CONSTANT_TIME_MULTIPLY`, as `p256_sign_cpu` signs
  (docs/decisions.md 131). A host object's key exchange converts its
  eight multiples to affine coordinates with one inverse, Montgomery's
  trick, and adds windows 62 to 1 through
  `p256_wide_point_add_jacobian_affine_incomplete` (docs/decisions.md
  224). With `P256_WIDE_HOLD`, gcc for x86-64 computes each mask and
  shift before the carry chain that reads it, and saves no carry inside
  the chain. CBMC cannot read an
  intrinsic, so the vector
  paths are held to the portable one by `bin/chacha20_equiv_test`, the RFC
  8439 vectors and the Wycheproof suite, on a CPU with their instructions
  for `chacha20_avx2.c` and `chacha20_avx512.c`. `bin/poly1305_equiv_test`
  holds `poly1305_vector.c`, on a CPU with AVX2 `poly1305_avx2.c` and on
  one with AVX-512 IFMA `poly1305_ifma.c`, to `poly1305.c`'s loop the
  same way, runs `poly1305_ifma.c`'s own text over
  `test/poly1305_ifma_model_lanes.h` on every machine, and searches the
  stack below a call for the powers of r: the three paths read their
  multipliers through volatile pointers, on NEON as on x86-64, so the powers stay in the
  one struct the call wipes and in no spill slot the compiler picks
  (docs/decisions.md 83, 110 and 121). `bin/diff_poly1305_vector` holds
  its entry to `spec/lean/Spec/Poly1305Vector.lean`. After a call of either AVX2
  kernel, each binary reads ymm0 to ymm15 back as zero
  (docs/decisions.md 129). `bin/gcm_avx512_equiv_test` holds the
  512-bit AES-GCM kernel to `gcm.c` on `gcm_hw.c`'s loops, and in a
  second pass with each buffer ending at a page whose next page has no
  access, measures its frames' depth against the wipe, and searches the
  stack and reads zmm0 to zmm31 and k1 to k7 back as zero after its
  entries, on a CPU with what CH_CPU_AVX512 names and in the nightly
  under SDE (docs/decisions.md 130, INV-52). `bin/aes_suite_test` and
  `bin/quic_suite_test` hold the stored powers to
  `test/ghash_powers_soft.h`'s bit arithmetic, and `bin/aes_equiv_test`,
  `bin/ghash_equiv_test` and `bin/gcm_avx512_equiv_test` run each case
  and each stack search a second time on stored powers
  (docs/decisions.md 234). The `gcm_avx512_wipe`
  harnesses prove the entries over stubs of the kernel: the kernel's
  function for the round count, then the stack wipe of that length, then
  the register wipe. `bin/x86_kernels_test` counts
  which calls run a
  kernel under each `ch_cfg.cpu` value, and `bin/tcp_blocking_loop_host`
  and `bin/webpki_auth_host` count the RSA public operations each caller
  of the two verifiers sends to `rsa_ifma.c`, through a stand-in,
  `test/rsa_ifma_count.c`. `bin/sha2_equiv_test` holds
  `sha256_hw.c` and `sha512_hw.c` to the portable hashes the same way and
  searches the stack below each call. On every machine it holds
  `sha512.c`'s first arm over `sha512_compress_blocks.c`, which a host
  object runs, to its second arm over `sha512_compress.c`, the
  reference, and searches the stack the first arm's calls leave
  (docs/decisions.md 127). No message a test hashes is 2^61 bytes long,
  so on each path it also starts a context at such a byte count and
  holds the upper word of the length to a padding it writes itself. On
  an x86-64 CPU with AVX2 the `sha512_hw.c` it holds runs
  `sha512_avx2.c`'s kernel: it requires the kernel's sums at a multiple
  of 32 bytes for a caller at each stack alignment and reads ymm0 to
  ymm15 back as zero after a call, and
  `test/docker-aes-runtime-qemu.sh sha512-avx2` runs it under QEMU
  (docs/decisions.md 128). The stack each path wipes below a compression
  call has to cover the frame of every compiler that builds the object,
  and clang for x86-64 writes the deepest. So that script's
  `sha512-stack` part builds the binary with clang for x86-64 and runs
  `make lint-stack` under gcc for the x86-64 object that holds the
  kernel, as `check-stack-suite` does in `make check` where the compiler
  targets x86-64. `bin/hash_runtime_test` counts which calls run a
  hash's instructions, or on x86-64 `sha512_hw.c`, under each value, and
  requires that a host object's `sha512.c` never calls
  `sha512_compress.c`'s function. `bin/hash_runtime_handshake_test`
  counts the same calls, SHA-3's among them, in five whole handshakes,
  the callers included (docs/decisions.md 334 and 339). `bin/x86_kernels_test` counts the
  compression calls each `ch_cfg.cpu` value sends to the AVX2 kernel. No
  digest shows the order of the kernel's instructions, so
  `make lint-schedule-order` reads it from assembly: a quarter of a
  schedule step after each round in the pinned clang's code on every
  machine, and in gcc's where gcc builds for x86-64 and in the qemu
  lane's `sha512-avx2` part (INV-51).
  `bin/sha3_hw_equiv_test` holds `sha3_hw.c` to `sha3.c` and searches the
  stack below each call, and `bin/mlkem_hw_equiv_test` holds ML-KEM's
  calls under each value to its calls under 0, counts each SHA-3 call on
  each path, and searches the stack below them for the noise streams
  (docs/decisions.md 339). `bin/sha3_equiv_test` and
  `bin/sha3_equiv_test_host` search the stack below each call of `sha3.c`,
  in a device object and in a host object. Where `sha3.c` runs
  `keccak_f1600_plain`, in a device object and an arm64 host object that
  clang compiled, or `sha3_deferred.h`'s form, in an arm64 host object that
  gcc compiled (docs/decisions.md 241 and 323), each
  entry calls a body that is never inlined and, when the body ran the
  permutation, wipes `SHA3_BELOW_LEN` bytes, 1,024, of the stack below it,
  in `sha512.c`'s form. The test measures each body's depth against that
  length. `m3-check`, the `cross-check` lanes and the qemu lane's
  `sha3-device` part run it on the device targets (docs/decisions.md 219).
  In a host object `sha3.c` writes each squeezed lane to its bytes through
  a local array and one `memcpy`, and `keccak_avx2.c` and `keccak_avx512.c`
  write each lane the same way. A device object keeps the eight byte
  stores, because the array cost ML-KEM-768 about 3% more instructions on
  rv32 and mips (docs/decisions.md 326).
  No wipe follows a call on a context that `shake128_init_public` started:
  only the two matrix samplers start one, for the stream of the public seed
  rho, and a Semgrep rule holds that (docs/decisions.md 236, INV-71).
  The loops of 24 rounds in `sha3_inverted_lanes.h` and `sha3_andn.h` hold
  one address of the round constants, so a round fits the 14 general
  registers of a build that keeps rbp as the frame pointer, as macOS does.
  `make check`'s `check-rosetta` builds both tests for x86-64 on an Apple
  silicon Mac and runs them under Rosetta, and the qemu lane's
  `sha3-stack` part builds them with `-fno-omit-frame-pointer`
  (docs/decisions.md 218).
  `bin/mlkem_vector_equiv_test` holds `mlkem_vector.c` to
  `mlkem_poly.c`'s loops, coefficient for coefficient.
  `bin/mldsa_vector_equiv_test` holds `mldsa_vector.c` to
  `mldsa_poly.c`'s and `mldsa_sign_poly.c`'s loops, and
  `bin/mldsa_runtime_test` counts the calls into it under each
  `ch_cfg.cpu` value. `bin/mldsa_avx2_equiv_test` holds `mldsa_avx2.c`
  to `mld_sample_ntt` and its rejection step to `mld_sample_groups`, and
  `bin/mldsa_runtime_test` counts its calls.
  `bin/mlkem_avx2_equiv_test` holds `keccak_avx2.c` to `sha3.c` and
  `mlkem_avx2.c` to `mlkem.c`.
  `bin/p256_equiv_test` and `bin/rsa_sign_equiv_test` hold the wide P-256
  files and `rsa_sign64.c` to the files under their own names, and search
  the stack each call leaves. `bin/p256_verify_equiv_test` and
  `bin/p384_equiv_test` hold a host object's two ECDSA verifiers to the
  32-bit arms of `p256.c` and `p384.c`, which stay the references
  (docs/decisions.md 96, 97 and 104). `bin/rsa_ifma_model_test` and
  `bin/rsa_ifma_model_test_384` run `rsa_ifma.c`'s own text over
  `test/rsa_ifma_model_lanes.h`, a model of each instruction in portable
  C, against `rsa_mont64.c` on every machine. The `rsa_ifma` harnesses
  prove its memory accesses and its sums over that model,
  `spec/lean/Spec/RsaIfma.lean` proves its arithmetic on a model of the
  C, and `bin/rsa_ifma_equiv_test` holds the instructions to the model on
  a CPU with AVX-512 IFMA, and in the nightly under Intel SDE, an
  emulator, which shows nothing of their timing (docs/decisions.md 119).
  `bin/rsa_ifma_sign_model_test` and its `_384` twin run
  `rsa_ifma_sign.c`'s own text over the same model against
  `rsa_sign64.c`'s window on every machine; `bin/rsa_ifma_sign_equiv_test`
  holds the instructions to it, and `bin/rsa_ifma_sign_residue_test`
  searches the stack below each call and zmm0 to zmm31 after it, on a CPU
  with AVX-512 IFMA and in the nightly under SDE. The `rsa_ifma_sign`
  harnesses prove its memory accesses over the model, and
  `spec/lean/Spec/RsaIfma.lean`'s `signPower_eq` proves that its window
  writes b^e R mod m on a model of the C, which `bin/diff_rsa_ifma`
  compares with the C (docs/decisions.md 120). The `poly1305_ifma`
  harnesses prove `poly1305_ifma.c`'s memory accesses and its sums over
  its own lane model, `spec/lean/Spec/Poly1305Ifma.lean` proves a group
  step's value and bounds and the power of r each lane holds, and
  `bin/diff_poly1305_ifma` compares the two. `bin/avx512_wipe_test`
  reads every vector register and k1 to k7 back as zero after the wipe
  (docs/decisions.md 121). `bin/rsa_avx2_model_test` and
  `bin/rsa_avx2_model_test_384` run `rsa_avx2.c`'s own text over
  `test/rsa_avx2_model_lanes.h` against `rsa_mont64.c` on every machine.
  The `rsa_avx2` harnesses prove its sums at 2 and 3 groups, its
  conversions at every word count and each step of `rsa_avx2_public` at
  the edge word counts over that model, `spec/lean/Spec/RsaAvx2.lean`
  proves its arithmetic on a model of the C, which `bin/diff_rsa_avx2`
  holds the C to, and `bin/rsa_avx2_equiv_test` holds the instructions to
  the model on a CPU with AVX2, or under QEMU through
  `test/docker-aes-runtime-qemu.sh rsa-avx2`. `bin/rsa_addcarry_equiv_test`
  holds `rsa_mont64_addcarry.c` to the loops, and the `rsa-addcarry` part
  of that script runs it under gcc for x86-64 (docs/decisions.md 122).
  AES is admitted for three purposes. The first is the keys RFC
  9001 fixes for QUIC Initial packets (§5.2), their header protection
  (§5.4.3) and the Retry integrity tag (§5.8). Every key those three use
  is public — it comes from a salt the RFC prints and a connection ID
  that travels in the clear, or the RFC prints the key itself — so a
  table lookup indexed by one leaks nothing an observer does not already
  hold. That is the whole reason the table is allowed at all: the
  public-key argument is what carries it, never a claim that the lookup
  is constant time. The AES instructions use no table and make no such
  trade, and this tree cannot state an AES=extern build's timing, so
  outside a suite build the public-key argument is what carries every AES
  implementation and INV-26 bounds all three the same way. The second is
  a SUITE=aesgcm build's traffic keys: no key from the TLS key schedule
  is passed to AES outside that build, and that build is a host object or
  takes AES=extern, and a statement covers its timing (below). The third
  is a PROFILE=cnsa2 server's `ticket_key` and `ticket_key_previous`:
  `srv_ticket.c` seals each ticket under AES-256-GCM with the first, and
  opens it with either. It builds an `aes_traffic_key` on
  its own frame and wipes it there, in a host object whose sessions all
  state `CH_CPU_CONSTANT_TIME_AES` (docs/decisions.md 162).
  What holds that: `aes.[ch]` and `gcm.[ch]` take a key type,
  `aes_public_key`, whose body lives in `aes_public_key.h` alone, so only
  `aes.c`, `quic_initial.c` and `quic_retry.c` can build one. A file
  that names the incomplete type gets a compiler error; a file that
  spells the body itself gets none, because C diagnoses no mismatched
  struct definition across translation units, so `make lint-quic-surface`
  is what refuses that shape and the include that reaches the body
  however it is spelled. `ch_quic` stores no key: it keeps the
  Destination Connection ID and each packet call derives what it needs on
  its own stack. A SUITE=aesgcm build's traffic keys take a second type,
  `aes_traffic_key`, whose body lives in `aes_traffic_key.h`, which only
  `aes.c`, `gcm.c`, `record.c`, `quic_packet.c`, `srv_ticket.c` and
  `aes256_gcm.c` include, so
  a traffic key and a public key never pass for each other and only the
  traffic path builds one. A host object keeps the schedule of each AES
  traffic key in `rec_dir`, `quic_keys` and `quic_hp_key` beside the key,
  and beside the schedule of a key that runs AES-GCM the powers H to H^8
  of its hash subkey, 256 bytes in `rec_dir` and `quic_keys`.
  `gcm_traffic_key_store` writes both when the key is derived or updated,
  only under `CH_CPU_CONSTANT_TIME_AES`, and every wipe of the key wipes
  both. A record or a packet copies the schedule to its frame and hands
  the AEAD the pointer to the powers that `aes_traffic_key_load` writes,
  so its frame holds no power. `ghash_hw.c` reads the powers there. A
  kernel's whole passes copy them into the kernel's own frame, which its
  entry wipes: `gcm_hw.c`'s loops read that copy through the member, so
  gcc 15 keeps a pass's keystream in registers. A 1-RTT receive set is a
  `quic_receive_keys`, which holds the key and the IV alone. So the set
  `quic_keys_select` chose holds neither, and a header protection key
  holds no powers. A device object stores neither (docs/decisions.md 160
  and 234). INV-26 states the rule and what review still has to check, the
  Semgrep rule holds the calls, and `.violation` mutants prove each check
  fires. `aes.c`, `quic_aes_soft.c`, `aes_extern.c` and
  `gcm.c` sit in `WIDEMUL_CEILING` and `BRANCH_SRCS`, so a compiler
  that lowers one of their masked selects to a branch shows as a count
  that grows; `aes_hw.c`, `ghash_hw.c`, `gcm_hw.c`, `gcm_vaes.c`,
  `gcm_avx512.c`, `gcm_avx512_kernel.c`, `gcm_arm64.c` and
  `gcm_arm64_eor3.c` sit in `WIDE64_CEILING` for
  their division count alone, at zero, and have not joined `BRANCH_SRCS`:
  the 32-bit specs' cores have no such instructions, and the two 64-bit
  specs, under which `sha256_hw.c`, `sha512_hw.c`'s arm64 arm and
  `sha512_avx2.c` hold a branch ceiling through their own target
  attribute, hold no branch count of theirs (docs/decisions.md 156).
  A host object holds the AES instructions: `aes_hw.c`, `ghash_hw.c`,
  `gcm_hw.c`, `gcm_vaes.c`, `gcm_avx512_kernel.c`, `gcm_arm64.c` and
  `gcm_arm64_eor3.c` turn them on for
  their own functions alone,
  so the rest of the object runs on any CPU of its architecture, and GHASH
  runs on the carry-less multiply, PMULL or PCLMULQDQ, wherever they run.
  A QUIC host object holds `quic_aes_soft.c`'s table beside them, under
  `aes_soft_` names, for QUIC's public keys alone, and
  `lint-trust-separation` admits no other pair. The session's
  `CH_CPU_CONSTANT_TIME_AES` picks: an Initial key runs on the
  instructions under the bit and on the table without it, the Retry key
  runs on the table, and a traffic key runs on the instructions alone.
  `aes_schedule.h` records which cipher expanded each schedule, and the
  low two bytes of the session's `ch_cfg.cpu`, from which `gcm_vaes.h`'s
  `gcm_use_vaes` picks the 256-bit kernels and `gcm_avx512.h`'s
  `gcm_use_avx512` the 512-bit one, which an Initial key on the
  instructions runs too (docs/decisions.md 81, 89, 90 and 130). A
  device object keeps the Makefile AES
  variable, the way TRUST chooses the pinned algorithm: `soft` is this
  S-box, and `extern` takes a caller-supplied `ch_aes_block`, the way
  `ch_rand_bytes` takes entropy, so a vendor AES peripheral needs no code
  here. Each puts one implementation in the object, and a host object
  refuses both. Nothing here probes a CPU and nothing asks an operating
  system. An arm64 core cannot answer the question itself — reading
  ID_AA64ISAR0_EL1 from EL0 takes SIGILL — so runtime detection means
  per-OS code this tree cannot carry, and the caller states what it found
  in `ch_cfg.cpu`. CBMC cannot read an intrinsic, so the proofs stay on
  the software path and the instructions are held to it by
  `test/aes_equiv_test.c` and `test/ghash_equiv_test.c`, by the published
  vectors in `bin/quic_test_hw`, by the host Wycheproof binary under both
  values of the bit and by the differential, `bin/diff_quic_hw`.
  `aes_hw.c` expands a key a round key at a time in vector registers on
  both architectures, each with helpers of its own (docs/decisions.md 123
  and 158). The x86-64 expansion keeps no
  array to wipe and calls nothing out of line (docs/decisions.md 123).
  `bin/aes_equiv_test` holds both expansions to the table and searches
  the stack each one leaves for a word it computed. The qemu lane's
  `aes-equiv` part runs the arm that a machine's own compiler does not
  read.
  AES=extern is proved over a contract stub of `ch_aes_block`, and its
  test binaries link `test/aes_extern_hook.c`, a hook over the software
  cipher, for the same vectors, Wycheproof suite, differential and e2e.
  docs/quic.md, "What the AES axis proves", states what each path rests
  on and what none of it proves.
  A secret-key AES suite needs an AES with no table and needs somebody to
  say it is constant time — TLS_AES_128_GCM_SHA256, which strict RFC
  9846 §9.1 server conformance asks for, and TLS_AES_256_GCM_SHA384,
  which it recommends. Holding an AES implementation does not enable
  them: only a SUITE=aesgcm build carries them, and INV-26 admits their traffic keys
  there, AES-128 and AES-256, beside the three public keys. `ct.h` is where the
  terms are written, beside the same rule for the widening multiply.
  A build says it carries such a suite with `-DCH_SUITE_AES_GCM`, and
  that build is a compile error unless it is a host object, or takes
  AES=extern and defines `CH_AES_EXTERN_CONSTANT_TIME`. In a host object
  the statement is the caller's: `CH_CPU_CONSTANT_TIME_AES` says the CPU
  has the AES and carry-less multiply instructions and that they run in
  constant time on it, in the mode the session's thread runs in
  (PSTATE.DIT, DOITM). `__ARM_FEATURE_AES`, `__AES__` and `__PCLMUL__` say
  the instructions exist and say nothing about their latency, and a host
  object runs on CPUs its builder never sees, so the caller who probes
  the CPU makes the statement. One bit carries both because AES-GCM needs
  both under one key (docs/decisions.md 50 and 89). A session without the
  bit offers and selects ChaCha20 alone, and init refuses a
  `cipher_suites` list that names an AES-GCM suite. `ct.h` refuses
  `CH_NATIVE_AES`, the build statement the bit replaced.
  `CH_AES_EXTERN_CONSTANT_TIME` is the build's assertion that the
  peripheral behind the image's `ch_aes_block(key, key_len, in, out)`
  runs in constant time for 16-byte and 32-byte keys. Under AES=extern
  GHASH runs on gcm.c's portable multiply, so the flag claims nothing
  about GHASH, and no mechanism in this tree can observe a peripheral's
  timing (docs/decisions.md 68). The Makefile never writes it.
  The record layer, QUIC's Handshake and 1-RTT packet and header protection,
  the server's selection and the webpki client's offer run it under
  those terms; QUIC's Initial packets keep AES-128-GCM under their
  public keys (docs/decisions.md 58).
- Proofs are mandatory, not optional, but they run in `check-slow`
  rather than `check`: `check` holds a one-minute budget so it stays
  usable as the inner loop, and the fast proof tier alone costs
  thirty minutes. A change is not finished until `check-slow` passes,
  and the nightly runs it. Every module of portable C carries a
  CBMC harness in `proof/` proving memory safety and absence of UB
  (bounds, pointer validity, arithmetic overflow, division) over
  unconstrained inputs at the module's real bound. Crypto primitives
  additionally prove functional equivalence to a tiny reference spec at
  bounded sizes, plus RFC test vectors in `test/unit_test.c`. A file of
  intrinsics carries no harness, because CBMC cannot read an intrinsic,
  unless the harness compiles it over a model of each instruction in
  portable C, as `rsa_ifma.c`'s, `rsa_ifma_sign.c`'s, `poly1305_ifma.c`'s,
  `rsa_avx2.c`'s, `chacha20_avx512.c`'s and `aead_avx512.c`'s do: an
  equivalence test holds it to the proven
  portable code, and
  docs/verification.md lists each source no harness compiles and what
  holds it. `avx512_wipe.c`'s block of assembly carries none either, nor
  do `gcm_arm64.c` and `gcm_arm64_eor3.c`, whose passes are inline
  assembly; `bin/aes_equiv_test` and `bin/ghash_equiv_test` hold them to
  the proven code, and
  `tools/proof-cover.py` records what the block does. `x25519_adx.c`'s
  harnesses compile it over `test/x25519_adx_model.h`, portable C that
  writes the words its assembly writes, and `bin/x25519_adx_equiv_test`
  holds the assembly to the model (docs/decisions.md 165).
  `p256_adx_field.c`'s harnesses compile it over `test/p256_adx_model.h`
  and prove no word wraps; `spec/lean/Spec/P256Adx.lean` proves the
  reduction's value, which `bin/diff_p256_adx` holds the C to, and
  `bin/p256_adx_equiv_test` holds the assembly to the model
  (docs/decisions.md 171). `p256_arm64_field.c`'s harnesses compile it
  over `test/p256_arm64_model.h` and prove no word wraps; that model's
  rounds are `model_reduce` itself, so `Spec.P256Adx`'s theorems hold of
  it, `bin/diff_p256_arm64` holds the C to its `mulMont`, and
  `bin/p256_arm64_equiv_test` holds the assembly to the model
  (docs/decisions.md 215). `rsa_mont64_adx.c`'s harnesses compile it over
  `test/rsa_mont64_adx_model.h` and prove no word wraps;
  `spec/lean/Spec/RsaMont64Adx.lean` proves that the multiplication and
  the square write a b R^-1 mod m below m, which `bin/diff_rsa_mont64_adx`
  holds the C to, and `bin/rsa_mont64_adx_test` holds the assembly to the
  model (docs/decisions.md 183). The `poly1305_wide` harnesses and
  `bin/diff_poly1305_wide` compile `poly1305_wide.h` with
  `POLY1305_WIDE_ADC` 0, the C form of its sum, and under gcc for x86-64
  `bin/aead_avx2_equiv_test` holds the assembly statement to a 128-bit sum
  of the same words (docs/decisions.md 211). Portable C that
  a host object alone compiles carries harnesses as every module does:
  `sha512_compress_blocks`, `sha512_compress_blocks_steps` and
  `sha512_compress_blocks_advancing` prove `sha512_compress_blocks.c`'s
  memory accesses and five of its steps against FIPS 180-4's forms, and
  `sha512_host` proves `sha512.c`'s first arm over it. The load of a
  block's words, the sum that ends a block and the order of the calls
  rest on `bin/sha2_equiv_test` and the published vectors
  (docs/decisions.md 127). `sha512_avx2.c` carries no harness and no
  lane model: `bin/sha2_equiv_test` holds it to that proven code
  (docs/decisions.md 128).
  docs/verification.md states exactly what is proved, at what bounds,
  and what is only tested — never overclaim.
- Write harnesses by docs/proofs.md. The rules that keep formulas
  solvable: SAT cost tracks the multiply count per formula, so split
  along it; store nondet values through the object's own type, never a
  byte-pointer fill of a typed object; havoc every operand freshly
  before every call; cover the aliasing shapes real callers use; and
  measure each launch line with `/usr/bin/time -v` under run.sh's exact
  flags before committing it — a launch line whose formula has not been
  seen to converge proves nothing.
- A crypto or protocol change touches three surfaces, not one. When you
  change behavior in a C module, update in the same commit: (1) the code,
  (2) its Lean spec in `spec/lean/` if the change alters what the spec models
  or its stated domain, and (3) the tests — unit vectors, the differential
  driver in `test/diff_test.c` (keep its input domain inside what both C and
  spec agree on), and the CBMC harness if the contract moved. A fix that
  the spec and oracle do not know about is a divergence the differential
  run cannot catch. Boundary changes get an exact boundary test (the last
  valid value works, the first invalid one fails). When a mutation
  experiment shows a rule no test guards, land the mutant as a
  `.violation` file in `test/violations/` — the framework for this
  exists; never propose a new one. `test/violations.py` applies the
  edit, rebuilds, and requires the named target to fail, and an edit
  whose old text no longer matches fails as stale instead of passing
  silently.
- All parsing goes through the bounds-checked `rbuf` reader and all output
  bytes through the `wbuf` writer; no raw buffer arithmetic outside them.
  Never assume host endianness; emit and read multi-byte values
  byte-by-byte.
- Operational errors (bad peer input, short buffers, I/O failure) return
  `ch_err` codes and fail closed — alert, wipe keys, dead session. A
  session that reads the peer's fatal alert sends none (RFC 9846 §6.2).
  `CH_ASSERT` is for programmer-error invariants only, seeded at contract
  points, never in per-byte paths. INV-13 lists the results that are not
  errors in this sense: refusals on entry, calls the session cannot take,
  and the non-blocking transports' `CH_ECAP`, `CH_QUIC_DISCARD` and
  `CH_TCP_AGAIN`.
- Record size discipline: a TCP client always sends `record_size_limit`
  (RFC 8449) sized to the caller's buffer. A QUIC build sends none (RFC
  9001 §4.1.3): `cfg.buf_len` bounds one handshake message, and a longer
  one fails the session. A peer record over the limit is
  a protocol error, not a resize. Each outgoing record carries at most
  `CH_TX_PT` bytes of plaintext, 512 by default; a TCP host build raises
  it with `TX_RECORD` up to 2^14 (docs/decisions.md 71), the peer's
  `record_size_limit` still lowers it, and a QUIC build refuses it.
- RFC MUSTs we keep even though this is minimal, per role. A client:
  an empty Certificate before its Finished in answer to a
  CertificateRequest that names no scheme of a slot it holds (RFC 9846
  §4.5.1, docs/decisions.md 257),
  HelloRetryRequest handling, KeyUpdate receipt, NewSessionTicket
  parse-and-expose (resumption is just another PSK here), a ticket older
  than its lifetime or seven days refused before a byte is sent, RFC
  9257 binder discipline. A server: HelloRetryRequest generation under an
  integrity-protected cookie, the dummy change_cipher_spec a client's
  non-empty session id obliges, KeyUpdate receipt, and a binder checked
  in constant time over the truncated ClientHello before it accepts one
  of its own tickets (docs/server.md, "Resumption"), and no reply
  extension that the ClientHello did not carry, the HelloRetryRequest's
  cookie aside (RFC 9846 §4.3, INV-63). A server asks its client for a
  certificate when `ch_srv_cfg.client_auth` says so, by one of two arms
  (docs/server.md, "Client certificates"). `srv_client_auth.[ch]` send
  the CertificateRequest and read the client's Certificate and its
  CertificateVerify. On the device arm, in every server object,
  `srv_client_auth_device.[ch]` take a client whose chain
  `x509_client.[ch]` verifies under the key of the clients' CA, or whose
  leaf key a pin names. A host server takes an ML-DSA-87 key there too
  (docs/decisions.md 297). The server of PROFILE=cnsa2 holds that arm in
  `srv_client_auth_mldsa.c`, under ML-DSA-87 alone, where a pin is the
  client's whole key. On the host arm, in a TRUST=webpki object
  alone, `webpki.c`'s client walk verifies the chain against anchors. A
  server names one arm. It sends no request in a resumed handshake,
  issues no ticket to a client it certified, and opens no ticket where
  it requires a certificate (docs/decisions.md 257, INV-86). Both roles: the message before
  each key change ends its record, or the connection ends
  with unexpected_message (RFC 9846 §5.1, INV-39). A KeyUpdate that asks
  for an answer gets one KeyUpdate before this side's next data record,
  from ch_write, and one answer serves a run of requests (§4.7.3). ch_read
  reads at most CH_KEY_UPDATE_RUN_MAX KeyUpdates with no record of
  application data of one byte or more between them, and the next one
  ends the connection with unexpected_message and CH_KEY_UPDATE_LIMIT
  (docs/decisions.md 138, INV-55). Over QUIC both roles refuse a TLS
  KeyUpdate as a connection error and update packet keys instead (RFC
  9001 §6), and a server sends no change_cipher_spec (§8.4).
- Write all prose — README, docs, comments, commit messages — in active
  voice with plain words, following Google's Technical Writing One and
  Two: short sentences with one idea each, terms defined before use,
  lists for list-like content, strong verbs, no rhetorical flourishes or
  metaphors. Write it in ASD-STE100 Simplified Technical English too:
  descriptive sentences of 25 words or fewer and procedural ones of 20
  or fewer, one topic in each sentence, simple tenses, one word for one
  meaning, no -ing form used as a noun or a modifier, and no noun
  cluster of more than three words.
- Name what literally happens. The failure mode is a vague spatial
  metaphor standing in for a plain verb: a value "reaches" storage
  instead of being written, a change is "folded in" instead of added, a
  boundary becomes a "seam" instead of the constant it is. Before an
  abstract word, ask what literally happens and write that. Literal uses
  stay — a device really cannot reach a server. This matters most in
  comments, where an auditor cannot check the metaphor against anything.
- One name per thing, and it is the name in the code. Never invent prose
  shorthand for something a field or constant already names: write "the
  stored epoch" for `ch_tls.epoch`, never "the mark". A second name
  makes the reader hold a glossary the compiler cannot check, and it
  rots as soon as the field is renamed. When two related values need
  telling apart, take both names from the code (`epoch` and
  `epoch_seen`), not from a metaphor.
- Every GitHub issue reference carries its full URL
  (`https://github.com/c4milo/chapulin/issues/53`), never the bare
  hash-and-number form. A reader holding only the source tree cannot
  resolve a bare number. Markdown may keep the short form as the link
  label; C, shell and Makefile comments spell the URL out. `make
  lint-issue-links` enforces this, and it reads this file too, so the
  rule is stated without an example of what it forbids.
- A Markdown file cites code by its path from the root. Text about the
  current code cites a name from the file, as `src/hkdf.c:hmac_sha256`,
  because a name stays true when lines move. A line number names fixed
  text only at one commit. So a line citation in a code span is followed
  by "at" and the commit it was read at, or the document gives one
  default commit in the sentence `tools/doc-citations.py` states. `make
  lint-doc-citations` enforces this and reads this file too
  (docs/decisions.md 341).
- Dev tooling lives in `tools/`, never at the repo root: the lint helper
  scripts, the node packages commitlint needs, and the symbol localizer
  `build.zig` runs (`tools/localize_symbols.zig`). `build.zig` and
  `build.zig.zon` are the one exception, because Zig reads a package's
  build from its root. `tools/` is not built into the library. Shell scripts stay with the thing they operate on
  (`bench/`, `proof/`, `test/`), because that is where a reader looks for
  them. `make lint-shellcheck` runs shellcheck over every one of them,
  including the git hooks.
- Linters follow fix-or-drop: fix the finding, or disable the check in
  `.clang-tidy` with its reason. Never `NOLINT` in code.
- CI pins the same tool versions the development machine runs. Every
  version lives in `tools/toolchain.env`, which the Makefile includes and
  the workflows load through `.github/actions/load-pins`, so one line
  moves both. `make lint-pins` fails if a
  workflow hardcodes a version that file already carries, if a job reads
  a pin without loading it, or if a script or step downloads a pinned
  file and no hash check follows, and `make lint-toolchain` fails if the resolved
  checker is not the pinned one. Never adapt code or suppressions to an
  older checker: a bump is work to do, which is why
  .github/workflows/toolchain-pins.yml opens a pull request and never
  merges it.
- CI compiles with gcc on purpose, even though development machines run
  clang: chapulin's consumers are firmware trees whose vendor SDKs ship
  gcc cross-compilers, so gcc-only diagnostics belong in CI, not in a
  consumer's build. Between local clang and CI gcc, both major compiler
  families stay covered without a second CI job. Do not switch CI to
  clang for convenience. One source takes a compiler flag of its own.
  Where gcc compiles `sha512_avx2.c` for x86-64 the Makefile gives it
  `-fno-schedule-insns2`: gcc's second scheduling pass otherwise moves
  the kernel's schedule instructions out of the order the source writes,
  and clang keeps the order and refuses the flag. A command that names
  several sources gives a flag to all of them, so that file compiles
  apart on every compiler: `hash_hw_of` hands a test binary's list the
  object `SHA512_AVX2_UNIT` and never the source, and a script that
  links the kernel asks for the object with `make sha512-avx2-unit`. No
  other file takes the flag, and no pragma in a source sets it
  (docs/decisions.md 128, INV-51).
- Commits are Conventional Commits (feat/fix/docs/test/refactor/perf/
  build/ci/chore), enforced by commitlint via `.githooks/commit-msg`
  (`make hooks` once after clone) and `make lint-commits` in check.
  Bodies stay short: at most three short paragraphs and about 80 words,
  wrapped at 100 columns. The diff shows the what, so never restate it.
  Use plain English and the voice of one engineer telling another why
  the change exists. Reasoning that outlives the commit belongs in
  `docs/`, not the body: state the why in a sentence and name the
  document. Write the body from the diff; never trim a long draft down,
  because editing anchors on the draft and lands long every time.
- A commit message and a pull request description name no AI tool. They
  carry no `Co-Authored-By` trailer for one, no `Claude-Session` trailer
  and no "Generated with" line. The owner ruled it on 2026-11-21, and the
  rule overrides a tool or a harness that asks for one.
  `tools/commitlint.config.mjs` still reads both keys as trailers,
  because commits on main carry them.
- A comment, a review, a reply or an issue that a session posts on
  GitHub names no AI tool either. The one exception is a cloud session
  whose harness ends each comment with such a line: that session posts
  its comment with the line.
- Every change passes `make check` (lint, unit, strict-parser and
  Wycheproof vectors, the packaged-object export list, and the Zig
  build's agreement with make) before it is
  committed, and `make check-slow` (proofs, e2e against a real TLS 1.3
  server, the spec differential, the sequence enumerations, the invariant
  violation builds) before it is called done. Neither is optional; they
  are split by duration, so `make -j8 check` answers in about 15
  seconds on an unchanged tree and in about a minute after a source or
  header edit, and `check-slow` runs in the nightly. `check` skips a
  lint that already passed on the same inputs (tools/stamp.py, INV-37);
  CI keeps no stamps, so it runs every check.
- The code optimizes for third-party audit: when compact and
  auditable conflict, auditable wins. A predicate-named function is
  pure; state changes get their own line. Prefer a byte-compare
  against a named constant over decode-and-judge. The naming,
  complexity, and prose rules below all serve this.
- Functions stay at cognitive complexity 15 or less; hand-written files
  under 500 lines. `spec/` is exempt from the line count: both limits
  serve third-party audit of the C, and in a proof file the audited
  unit is the theorem statement, not the tactic script under it — Lean's
  kernel checks that. Judge a spec module by whether each statement
  reads in a few lines and carries no hypothesis it does not need; a
  long proof of a short statement costs an auditor nothing.
  spec/lean/CONTRACT.md is the styleguide for writing in spec/ — follow its
  "Writing proofs here" section, including the second pass that
  shrinks a green proof's script with the statement frozen.
- Names spell words out. Module prefixes stay short — they are C's
  namespaces (`ch_`, `ks_`, `rec_`, `rb_`/`wb_`, `hsp_`, `ct_`) — but
  the stem after the prefix is real words: `parse_server_hello`, not
  `parse_sh`; `record_len`, not `recn`. No vowel-dropping, no ad-hoc
  abbreviation. Domain vocabulary the RFCs themselves use stays as the
  RFCs spell it (`pt`, `aad`, `iv`, `psk`, `hrr`, `verify_data`,
  `obfuscated_age`). One-letter names only for loop indices; `rc` for
  return codes is C idiom and stays. `_len` always counts
  bytes — the API's one length unit, never elements or bits. No
  quantity crosses the API in two units. When counts coexist,
  each names what it counts (`ext_count`); an operation's sole byte
  count may stay the idiomatic `n`.
- Use the standard term. Before you name a thing, look up its term in
  the RFC, OpenSSL or the kernel: `idle_timeout_ns`, not `silence_ns`;
  a buffer or free space, not "room"; a pending answer, not one that is
  "owed"; "receives" or "logs", not "hears". Make up a word only when
  no term exists. `make lint-standard-terms` refuses the words it
  knows, and a review asks about each new name.
- `chapulin.hpp` is an optional, header-only C++ wrapper: freestanding
  (only <cstddef>/<cstdint>), -fno-exceptions -fno-rtti, zero heap, no
  runtime cost over the C calls. It never gains logic the C core lacks —
  it forwards to the C API and adds only RAII cleanup, byte views, and
  typed results. `make cxx-check` compiles it against the packaged
  library object as part of check.
- `chapulin.zig`, `chapulin_tcp.zig` and `chapulin_quic.zig` are the
  Zig API, the module `chapulin` that `build.zig` exports, under the same
  rule as `chapulin.hpp`: it forwards to the C calls and adds only typed
  values, the `ch_cfg` each value builds, one Zig error per result code,
  the callbacks that copy bytes between the caller's slices and the
  session, and storage. It computes no TLS rule itself: a record's
  length, a write's size and a ticket's age come from the C calls that
  compute them (docs/decisions.md 72 and 73). A change to a public C
  call changes its Zig call in the same commit, and `make
  lint-zig-build` builds and runs the API against every configuration it
  checks (docs/zig.md, INV-36).
- `openssl/` is the OpenSSL API: libssl's calls, and libcrypto's digests
  and HMAC, for a program written against OpenSSL 3 or 4
  (docs/openssl.md, docs/decisions.md 256). It is
  no part of the library object. It makes chapulin's public calls alone
  and holds no TLS rule, as `chapulin.hpp` does, and it parses no byte
  that a peer sent, but the client's ALPN list in `SSL_select_next_proto`,
  after chapulin held that list to its syntax. It differs from the library in three ways, each
  ruled in that decision. It allocates, through the calls that
  `CRYPTO_set_mem_functions` names, and never inside `SSL_read` or
  `SSL_write`. It opens files and sockets and reads the clock. And it
  states the CPU for each session (`openssl/cpu_statement.c`). A setting
  that chapulin cannot honor is refused, and no call succeeds while it
  checks less than OpenSSL would (INV-82). Its headers sit in
  `openssl/include/openssl/` and carry OpenSSL's names with OpenSSL's
  text: `test/openssl-api.sh` compiles them beside OpenSSL's own, at the
  3.x and the 4.x release that `tools/toolchain.env` pins. A new call is
  a line of `openssl/calls_api3.txt` or `openssl/calls_api4.txt`, a
  declaration in a header, and a test that makes the call. `make check`
  runs `check-openssl-api` where the compiler builds a host object.
- Performance work follows pepegrillo's `docs/performance.md`, the method
  every project that adopts it shares; `docs/performance.md` is
  chapulin's appendix to it: its instruments, its admission rule and the
  pitfalls it has paid for. Read both before a change that moves SRAM,
  code size or instructions. A new primitive or kernel follows the
  patterns in pepegrillo's `docs/performance/performance_hardware.md` and
  docs/performance.md's patterns of a fast primitive, which also list the
  patterns chapulin refuses.
  `bench/supercop.sh` runs ML-KEM-768 and ML-DSA-87 inside SUPERCOP,
  beside other implementations, as a check from outside
  (docs/decisions.md 310). With `TIMECOP` set it runs SUPERCOP's TIMECOP
  check, which marks each seed, each secret key and each signed message
  secret under Valgrind (docs/decisions.md 325).
