# Building

The Makefile targets and the build variables that choose what a packaged object carries.

`make check` builds with warnings as errors and runs the linters, the
unit tests, the strict-parser and Wycheproof vectors, and the library
builds. `make check-slow` runs `make check` first. It then runs the
end-to-end tests against OpenSSL and Go, the differential oracle, the
fast tier of `test/violations/` and the fast proof tier (below).

Other targets:

- `make lib RAND=extern` packages the library as one relocatable object
  (`bin/chapulin.o`) exporting exactly the eight public calls and one data
  symbol, the build record `ch_build_info_tcp_blocking`. The eight are
  `ch_connect`, `ch_read`, `ch_write`, `ch_writable_len`, `ch_close`,
  `ch_ticket_obfuscated_age`, `ch_alert_sent` and `ch_alert_received`.
  Every internal symbol is
  localized, and `lib-check` fails if the export list ever changes. The
  calls are per build on three axes: `RAND=drbg` packages the reference
  generator and exports `ch_drbg_seed` and `ch_rand_bytes`, and a ca mode
  exports `ch_pubkey_from_pem` for provisioning, so a `TRUST=ca-rsa
  RAND=drbg` object exports eleven calls. `RAND=session` exports nothing
  more and imports no `ch_rand_bytes`: each session names its own source
  in `ch_cfg.rand_bytes` and `ch_cfg.rand_io`, which grow `ch_cfg`, and
  with it `ch_tls`, by two pointers, and every init call refuses a NULL
  `rand_bytes` (decision 77, [`docs/entropy.md`](entropy.md)). The build record, `ch_pubkey_from_pem`,
  a server's `ch_srv_check`, a client's `ch_ticket_obfuscated_age`, the
  three PEM calls below and the two alert calls carry
  the transport in their symbol names (`ch_build_info_tcp_nonblocking`,
  `ch_srv_check_quic_nonblocking`), and the headers map the
  names you call to them, so one image links an object of each of two
  transports (decisions 61, 72 and 75, [`docs/porting.md`](porting.md)).
  `TRUST=webpki` exports the eight calls and `ch_anchors_from_pem`. That
  call decodes a CA bundle file into the anchors that `ch_cfg` takes. An
  object with a server role, `ROLE=server` or `ROLE=both`, exports
  `ch_chain_from_pem`, `ch_p256_key_from_pem` and `ch_rsa_key_from_pem`.
  They decode a certificate chain file, a P-256 key file and an RSA key
  file into what a server identity takes. So a `ROLE=both TRUST=webpki`
  object exports all four (`pem_files.h`, decisions 131 and 184), and
  `ch_crls_from_pem` too, which decodes a file of certificate revocation
  lists into what `ch_srv_cfg.client_crls` takes (decision 262). A host object with a server role also
  exports `ch_mldsa_key_from_pem`, which decodes an ML-DSA-87 key file
  for the `mldsa87` identity it holds beside the other two (decision
  180).
  `EXPORTER=on` adds `ch_export`, the exporter of RFC 9846 §7.5, and 32
  bytes to `ch_tls`; it is off
  by default, so the figures in [`performance.md`](performance.md) are a build that exports nothing,
  and it refuses `TRANSPORT=quic-nonblocking`, whose object compiles no `tls.c`
  (decision 43). `KEYLOG=on` hands each traffic secret to a
  `ch_keylog` hook the image defines, for an NSS key log; it adds no
  export, it imports the hook, and it is refused for a client in a raw
  or ca trust mode (decision 44, INV-29). `DNSSEC=on` adds five calls
  that check DNSSEC signatures of algorithms 8, 10, 13, 14 and 15
  (`dnssec.h`, decision 169): a hash of the signed data, or a plain
  SHA-1, SHA-256 or SHA-384 for NSEC3 and DS digests, and
  `ch_dnssec_verify`. The two calls that start a hash and
  `ch_dnssec_verify` take the caller's cpu value (decision 330). It
  takes a host `TRUST=webpki` object alone,
  on either transport, and each call carries the transport in its
  symbol name. `JWS=on` adds three calls for a JWT login token
  (`jws.h`, decision 221): `ch_jws_verify`, which checks a JSON Web
  Signature under RS256, ES256 or EdDSA, and base64url's encoder and
  decoder. It takes the objects `DNSSEC=on` takes, and names its
  symbols the same way. `SCRAM=on` adds the five parts of
  SCRAM-SHA-256 that `hash.h` does not hold (`scram.h`, decisions 222
  and 330): PBKDF2-HMAC-SHA-256, `ch_ct_compare`, base64's encoder and
  decoder, and the tls-server-end-point channel binding. It takes the
  same objects, and it needs `HASH=on`, whose `ch_sha256_hash` and
  `ch_hmac` are SCRAM's H() and HMAC(). `HASH=on` adds 28 calls (`hash.h`, decisions 246 and 278):
  SHA-256, SHA-384, SHA-512 and SHA-512/256 as a stream and over a whole
  input, SHA3-256 and SHA3-512, SHAKE128 and SHAKE256, HMAC, and HKDF's
  Extract and Expand.
  Each takes the bits of `ch_cfg.cpu` and runs where a session's hash
  runs, so the object holds `sha512_hw.c` without `SUITE=aesgcm` too. It
  takes the same objects, and a `SCRAM=on` object holds it too.
  `XCHACHA20=on` adds four calls (`xchacha20.h`, decision 362), an
  XChaCha20-Poly1305 seal and open for data a program stores, under a
  24-byte nonce it draws at random, and a ChaCha20-Poly1305 seal and open
  for a key that seals one message. It takes the same objects.
  `XWING=on` adds three calls (`xwing.h`, decision 370), the X-Wing KEM of
  ML-KEM-768 and X25519, for a program that encrypts data to the holder
  of a key. It takes the same objects. `AES256_GCM=on` adds two calls
  (`aes256_gcm.h`, decision 371), an AES-256-GCM seal and open under a
  32-byte nonce, for a file format that names it. It takes the same
  objects, with `SUITE=aesgcm`.
  `CERTIFICATE_REQUEST=on` adds five calls (`certificate_request.h`,
  decisions 363, 364 and 369). Three are for a program that asks an authority
  for a P-256 certificate: a new key pair, the PEM file of its private
  key, and a PKCS #10 request signed with it. Two are for a program
  that is a private authority: one signs the certificate that answers a
  request, and the other the authority's own root or intermediate
  certificate. The axis takes the same objects.
  `X509_FIELDS=on` adds nineteen calls (`x509_fields.h`, decision 259), for
  a caller that reads a certificate `ch_peer_certificate` gave it:
  `ch_x509_fields_read` gives each field as a range of the certificate's
  bytes, `ch_x509_sequence_open` opens a Name or a GeneralNames, four
  calls each take one item off a list, `ch_x509_integer_read` gives an
  INTEGER's sign and absolute value, `ch_x509_character_next` takes
  one character off a string, and `ch_x509_public_key_read` gives the
  three parts of a key. `ch_x509_basic_constraints_read`,
  `ch_x509_key_usage_read`, `ch_x509_object_next`,
  `ch_x509_subject_key_identifier_read` and
  `ch_x509_authority_key_identifier_read` read the values of
  basicConstraints, keyUsage, extendedKeyUsage, subjectKeyIdentifier and
  authorityKeyIdentifier. They return no verdict
  about a certificate. `ch_x509_extension_value_check` answers whether
  an extension's value is in its RFC's notation and keeps RFC 5280's
  rules on that value (docs/decisions.md 264), and
  `ch_x509_public_key_check` whether a key is a key of its algorithm
  (docs/decisions.md 266). `ch_x509_rsa_public_key_read` gives an RSA
  key's modulus and exponent (docs/decisions.md 276), and
  `ch_x509_time_read` the six fields of a Time (docs/decisions.md 279),
  and `ch_x509_object_arcs_read` the arcs of an OBJECT IDENTIFIER
  (docs/decisions.md 281).
  It takes the same objects.
  `WIDEMUL` is a device object's
  variable alone. `WIDEMUL=native` defines `CH_NATIVE_WIDEMUL` in the
  object: the builder states that this part's widening multiply runs in
  constant time, and every widening product then uses the CPU's multiply
  instead of 16x16 pieces (`ct.h`). The default, `WIDEMUL=decomposed`,
  makes no claim about the part. A host object, below, holds both
  multiplies and takes no `WIDEMUL` value, and the value
  `WIDEMUL=runtime`, which put both in an object when it was built, is
  gone (decisions 87 and 89).
  `TX_RECORD=N` sets `CH_TX_PT`, the most plaintext one outgoing record
  carries, to N bytes, a decimal integer from 512 to 16384; the peer's
  `record_size_limit` can still lower it. Empty, the default, leaves 512.
  A host that sends bulk data raises it to send fewer, larger records.
  `ch_tls` then grows to hold one sealed record. A `sizeof` probe
  measured it under Apple clang 21 on arm64, with the defines that
  `make print-lib-def` prints for
  `TRUST=webpki TRANSPORT=tcp-nonblocking ROLE=both RAND=extern`. It
  gave 17,272 bytes at `TX_RECORD=16384` and 3,272 at the default.
  Decision 71 gives 8 bytes less for each, because `ch_tls` grew after
  that decision. `TX_RECORD` changes only what the object sends;
  `cfg.buf_len` still sets the records it receives. A QUIC object seals no TLS record, so
  `TRANSPORT=quic-nonblocking` refuses it (decision 71).
  `RAND` is the one build variable with no default: `extern`, `drbg` or
  `session`. `KEX` defaults to `pq`, the X25519MLKEM768 hybrid, in a raw
  or ca client, and `KEX=x25519` builds the classic group for a device
  that cannot spare the hybrid's RAM (decision 291). Compose with
  `TRUST=raw-ecdsa`, `TRUST=ca-rsa` or `TRUST=webpki`, and `KEX=x25519`;
  the `TRUST=webpki` object carries every verifier, which is why that
  value names no algorithm. No variable chooses the X25519 field: every
  object holds the 16-word one, a host object, below, also holds
  `x25519_wide.c`'s five 51-bit words, and the `X25519` variable, which
  chose the second for a whole object, is gone, so the Makefile and
  `build.zig` stop on any value of it (decisions 52 and 89, INV-34).
  No variable chooses the ChaCha20 keystream either: a device object
  runs `chacha20.c`'s one-block loop, a host object runs
  `chacha20_vector.c`'s eight blocks at a time on NEON or four on SSE2
  in every session, and the `CHACHA` variable, which chose the second for
  a whole object, is gone the same way (decisions 82 and 89). The
  `TRUST=webpki` object also carries every key
  exchange group it offers, X25519MLKEM768 and x25519 with a share each
  and secp256r1 listed after them for a HelloRetryRequest to ask for, so
  `make TRUST=webpki` refuses a `KEX` value, which would select nothing
  there (decisions 53 and 63); set `ch_cfg.require_pq` for the hybrid
  alone. `KEX` chooses the group of a raw or ca client only, and
  `ROLE=server` and `ROLE=both` refuse it too, because a server role
  holds all four of its groups in every build (decisions 54, 63 and
  179).
  `SUITE=aesgcm` adds `TLS_AES_128_GCM_SHA256` and
  `TLS_AES_256_GCM_SHA384` to a `TRUST=webpki` client or a server role.
  On an arm64 or x86-64 host that object is a host object, below, whose
  sessions run AES-GCM on the AES instructions and the carry-less
  multiply where your program sets `CH_CPU_CONSTANT_TIME_AES` (decisions
  50 and 89). A device object takes `AES=extern`: every AES block runs in
  a `ch_aes_block(key, key_len, in, out)` the image defines, 16-byte and
  32-byte keys both, and the build needs `-DCH_AES_EXTERN_CONSTANT_TIME`,
  the statement that the peripheral behind it runs in constant time
  (decision 68). The Makefile never writes that statement, `ct.h` refuses
  the suite on the `AES=soft` table, and nothing in this tree can check a
  peripheral. A host session with the AES bit offers and prefers
  `TLS_AES_256_GCM_SHA384`, then `TLS_AES_128_GCM_SHA256`, then ChaCha20,
  a host session without it offers ChaCha20 alone, and the `AES=extern`
  build keeps ChaCha20 first (decision 80). `AES` is a device object's
  variable alone: `soft`, the default, or `extern`. The Makefile and
  `build.zig` refuse an `AES` value for a host object, and the values
  `AES=hw` and `AES=runtime`, which chose the instructions when the object
  was built, are gone (decision 89).
  `PROFILE=cnsa2` builds a raw or ca client with CNSA 2.0's algorithms
  alone (decision 151). It offers `TLS_AES_256_GCM_SHA384` alone and
  ML-KEM-1024 alone, group 0x0202, and it authenticates by an external
  PSK alone, with a SHA-384 binder. The Makefile then sets `SUITE=aesgcm`
  itself and refuses a `SUITE` or `KEX` value beside the profile. The
  profile takes `AES=extern`, and the build's `CFLAGS` carry
  `-DCH_AES_EXTERN_CONSTANT_TIME`, the statement `ct.h` asks for. For
  example: `make lib PROFILE=cnsa2 AES=extern RAND=extern
  CFLAGS='-std=c11 -Os -DCH_AES_EXTERN_CONSTANT_TIME'`. `ch_connect`,
  `ch_tcp_init` and `ch_quic_init` refuse a pin or a CA key there with
  `CH_EINVAL`. `TRUST=webpki`, `ROLE=server` and `ROLE=both` refuse the
  profile. Size `cfg.buf_len` at `CH_MIN_RXBUF` or more: 1637 bytes over
  TCP and 1632 over QUIC. `PROFILE=general`, the default, is every other
  build.
- `TRUST=raw-mldsa` and `TRUST=ca-mldsa` give the profile an ML-DSA-87
  server key (decision 157), and they build under `PROFILE=cnsa2` alone:
  the Makefile and `build.zig` refuse them elsewhere. They set
  `-DCH_PIN_MLDSA`, package `mldsa.c` and `mldsa_poly.c`, and drop
  `rsa.c`, `rsa_mont.c` and `p256.c`. The hello offers one signature
  scheme, `mldsa87` (0x0906). The pin, in either slot, is the whole
  2592-byte key: the server's own key in the raw mode, and a CA's key in
  the ca mode, which verifies a chain of one or two ML-DSA-87
  certificates. The external PSK stays a second way in, as in every raw
  or ca build. `CH_X509_MAX` is 7808 bytes, so `CH_MIN_RXBUF` is 7843
  bytes in the raw mode and 15656 in the ca mode. For example: `make lib
  PROFILE=cnsa2 TRUST=ca-mldsa AES=extern RAND=extern CFLAGS='-std=c11 -Os
  -DCH_AES_EXTERN_CONSTANT_TIME'`. `ch_connect` peaks at about 22 kB of
  stack in the ca mode (docs/performance.md).
- On an arm64 or x86-64 host, `TRUST=webpki`, `ROLE=server` and
  `ROLE=both` build a host object (decision 89). The Makefile and
  `build.zig` run the host test on the compiler: it targets arm64 or
  x86-64, NEON or SSE2 on a little-endian core, and has
  `unsigned __int128`. Where it passes, the object compiles with
  `-DCH_CPU_RUNTIME`, which `make print-lib-def` prints with the rest of
  its defines, and `ch_cfg` holds `cpu`, your description of the CPU
  (`cpu_cfg.h`). Your program probes the CPU and sets the bits it found in
  every session's configuration: `CH_CPU_PROBED` always, which says you
  wrote the field, `CH_CPU_CONSTANT_TIME_AES`,
  `CH_CPU_CONSTANT_TIME_MULTIPLY` and `CH_CPU_CONSTANT_TIME_SHA256` where
  you state those instructions run in constant time on that CPU in the
  mode your thread runs in, on x86-64 `CH_CPU_AVX2`, `CH_CPU_VAES`,
  `CH_CPU_AVX512_IFMA`, `CH_CPU_AVX512`, `CH_CPU_BMI2_ADX` and `CH_CPU_BMI1`, and on arm64
  `CH_CPU_CONSTANT_TIME_SHA512`, `CH_CPU_CONSTANT_TIME_SHA3`,
  `CH_CPU_SVE2` and `CH_CPU_CONSTANT_TIME_EOR3`. Every
  init call, `ch_srv_check` and `ch_p256_key_from_pem` refuse a value
  without `CH_CPU_PROBED`, and one with a bit this object does not
  define for its architecture, such as `CH_CPU_AVX2` on arm64 or
  `CH_CPU_CONSTANT_TIME_SHA512` on x86-64. chapulin probes nothing and
  sets no CPU mode.
  The host object holds the AES instructions, and in a QUIC object the
  software AES beside them, and `CH_CPU_CONSTANT_TIME_AES` picks: with it
  the session runs the AES-GCM suites and QUIC's Initial packets on the
  instructions, and without it the session holds ChaCha20 alone, runs
  its Initial packets on the software AES, and init refuses a suite list
  that names an AES-GCM suite. The host object also holds each file built
  on the widening multiply twice, once on `ct.h`'s 16x16 decomposition and
  once on the CPU's multiply, so it is larger, and
  `CH_CPU_CONSTANT_TIME_MULTIPLY` picks for every operation of the
  session: Poly1305, ML-KEM and RSA signing (decision 87). X25519
  takes its second copy from another file: with the bit a session runs
  `x25519_wide.c`'s five 51-bit words on the 64x64->128 multiply, and
  computes a public key from `x25519_wide_table.h`'s 30 KiB of multiples
  of the base point, and without it the 16-word field's ladder on the
  decomposition, so the bit states the multiply at both widths
  (decisions 52, 89 and 148). P-256 takes its
  second copy the same way: with the bit a session signs and exchanges
  keys on the four 64-bit words of `p256_wide_field.c` and
  `p256_wide_scalar.c`, and computes k·G from `p256_wide_table.c`'s
  86 KiB of multiples of the generator, and without it on
  `p256_field.c`'s and `p256_scalar.c`'s eight 32-bit words on the
  decomposition, with no table (decisions 94 and 109).
  RSA signing takes its second copy from another file too: with the bit
  a session signs with `rsa_sign64.c`, by the Chinese remainder theorem
  on 64-bit words from the five CRT integers a host object's
  `ch_rsa_priv` holds, and checks each signature before it returns it;
  without it, with `rsa_sign.c`'s ladder over n and d on the
  decomposition. Both RSA verifiers run on 64-bit words in every session
  of a host object, because they read no secret (decision 95).
  Set the bit when the multiply runs in constant time on the CPU and in
  the mode the session's thread runs in, which on arm64 means a core with
  FEAT_DIT and PSTATE.DIT set, and on x86-64 the DOITM policy of your
  operating system. Every host session runs ChaCha20 on
  `chacha20_vector.c`'s NEON or SSE2 passes, which every core of the two
  architectures has, so no bit picks them and the path states nothing
  about timing (decision 82). It runs ML-KEM's NTT and base
  multiplication on `mlkem_vector.c`'s eight 16-bit lanes the same way
  (decision 101).
  With the multiply bit the session's
  Poly1305 runs `poly1305_vector.c`'s four blocks at a time on the vector
  widening multiply, which the bit states beside the scalar one (decision
  83). In a PROFILE=cnsa2 server on arm64, the bit also runs the ML-DSA-87
  signer's NTT and its products on `mldsa_vector.c`'s four 32-bit lanes,
  and every session verifies on those lanes, because a verification reads
  no secret (decision 172). On x86-64, `CH_CPU_AVX2` says the CPU has AVX2 and its operating
  system saves the 256-bit registers, and the session's ChaCha20 then
  runs `chacha20_avx2.c`'s kernel. In a `SUITE=aesgcm` object its
  SHA-384, the hash of TLS_AES_256_GCM_SHA384, then compresses on
  `sha512_avx2.c`'s kernel, which computes the message schedule in
  256-bit registers, and so do HMAC, HKDF and the key schedule over it
  (decision 128). Where gcc compiles that file for x86-64 the Makefile
  gives it `-fno-schedule-insns2`, and gives the flag to no other file:
  under it gcc keeps a quarter of a schedule step after each round, as
  the source has it and as clang writes it with no flag. A gcc build of
  the file by any other means computes the same digests and takes 1 to
  4 percent longer over 16 KiB unless it passes the flag.
  `CH_CPU_VAES` says the CPU also has
  VAES and VPCLMULQDQ on those registers, and beside
  `CH_CPU_CONSTANT_TIME_AES`, whose statement covers the AES
  instructions at every width, AES-GCM's whole blocks then run
  `gcm_vaes.c`'s kernels (decision 90). `CH_CPU_AVX512_IFMA` says the CPU
  has AVX-512F and AVX-512 IFMA and its operating system saves the opmask
  and 512-bit registers. It states no timing. With it the session runs
  RSA verification's public operation on `rsa_ifma.c`, in digits of 52
  bits, eight to a 512-bit register, for an odd modulus of 2,048 bits or
  more whose bit length is a multiple of 64. It writes the bytes
  `rsa_mont64.c` writes. A session with `CH_CPU_AVX2` and without the
  IFMA bit runs the same moduli on `rsa_avx2.c`, in digits of 28 bits,
  or 27 above 3,072 bits, four to a 256-bit register, and writes the
  same bytes (decision 122). `x509.c` verifies the chain links of
  `TRUST=ca-rsa` with `rsa_pss_verify`, which takes no `cpu`, so they run
  `rsa_mont64.c` whatever the two bits say. With `CH_CPU_AVX512_IFMA` the
  session's ChaCha20 keystream also runs sixteen blocks a pass on
  `chacha20_avx512.c` in place of the AVX2 kernel, and beside
  `CH_CPU_CONSTANT_TIME_MULTIPLY`, whose statement covers IFMA's 52-bit
  products, the session signs with RSA on `rsa_ifma_sign.c` and runs a
  Poly1305 update of 512 bytes or more on `poly1305_ifma.c` (decisions
  120 and 121). `CH_CPU_AVX512` says the CPU has AVX-512F, AVX-512BW and
  AVX-512VL, and VAES and VPCLMULQDQ on the 512-bit registers. It states
  no timing, and beside `CH_CPU_VAES` and `CH_CPU_CONSTANT_TIME_AES` it
  runs each AES-GCM seal and open whole, four blocks to a 512-bit
  register, on `gcm_avx512_kernel.c` (decision 130). It picks nothing
  else, so you can leave it clear, on an Ice Lake server for instance,
  and keep the IFMA kernels. `CH_CPU_BMI2_ADX` says the CPU has BMI2 and
  ADX: MULX, ADCX and ADOX. It states no timing, and beside
  `CH_CPU_CONSTANT_TIME_MULTIPLY`, whose statement covers MULX's products,
  the session computes an X25519 shared secret on `x25519_adx.c`'s four
  64-bit words (decision 165), and its P-256 point arithmetic on
  `p256_adx.h`'s copy of the wide files, whose products and squares are
  MULX's. By itself it runs an ECDSA P-256 verification on that copy,
  because a verification reads public inputs alone (decision 171).
  `CH_CPU_BMI1` says the CPU has BMI1: ANDN. It states no timing, and
  beside `CH_CPU_BMI2_ADX`, whose BMI2 gives RORX, the session runs SHA-3
  and SHAKE on `sha3_hw.c`'s copy of `sha3.c`, whose chi is ANDN, so its
  ML-DSA-87 hashes run there (decision 217).
  `CH_CPU_SVE2` says an arm64 CPU has SVE2. It states no timing, and the
  session runs ChaCha20 on `chacha20_sve2.c`'s copy of the NEON path,
  whose quarter rounds run on XAR, where the object holds the copy: gcc 14
  and later and clang build it, and gcc 13 does not (decision 242).
  Set each bit from your probe alone: a session whose bit names
  instructions its CPU lacks faults on the first one. The three hash
  bits say the CPU has the SHA-256, the SHA-512 or the SHA-3
  instructions, and state that they run in constant
  time in your thread's mode, as the AES bit does: on arm64 FEAT_SHA256,
  FEAT_SHA512 and FEAT_SHA3, and on x86-64 the SHA extensions with SSSE3
  and SSE4.1 for the SHA-256 bit alone (`cpu_cfg.h`). A session hands its
  `cpu` to every hash call of its transcript, its key schedule and its
  record and packet keys. With `CH_CPU_CONSTANT_TIME_SHA256` those calls
  run SHA-256, and HMAC, HKDF and the key schedule over it, on the
  instructions, in `sha256_hw.c` and the copies `hkdf_hw.c` and
  `keysched_hw.c`, which every host object holds beside the portable
  files. Without the bit they run `sha256.c`. With
  `CH_CPU_CONSTANT_TIME_SHA512` an arm64 session runs SHA-384, the hash
  of TLS_AES_256_GCM_SHA384, on the SHA-512 instructions, in
  `sha512_hw.c`, which a `SUITE=aesgcm` host object holds beside
  `sha512.c`, and without it on `sha512.c`. Each hash follows its own
  bit alone. A certificate's hash, a signature's and the DRBG's take no
  `cpu` and run no hash instruction in any object. No bit picks what
  `sha512.c` runs: in a host object it compresses on
  `sha512_compress_blocks.c`, plain C, where a device object runs
  `sha512_compress.c` (decision 127). Those calls, an arm64 session
  without the SHA-512 bit and an x86-64 session without `CH_CPU_AVX2`
  run it. Under
  `CH_CPU_CONSTANT_TIME_SHA3` an arm64 session runs SHA-3, SHAKE and
  ML-KEM on the SHA-3 instructions, in `sha3_hw.c` and ML-KEM's two
  copies over it, where clang compiled the object. In an object another
  compiler built, that bit picks nothing (decision 99). Beside the AES
  bit it also runs AES-GCM's passes with EOR3, as
  `CH_CPU_CONSTANT_TIME_EOR3` does by itself: that bit states EOR3 alone,
  for a caller on an Arm Neoverse N2, which leaves the SHA-3 bit clear
  (decisions 158, 240 and 244). A raw or
  ca client builds the portable object on every target, and so does every
  product for any other target, so the default `make lib` has no `cpu`
  field. To package a server's portable object on a host, set the host
  test's result empty on the command line: `HOST_TARGET=` for make, and
  `-DHOST_TARGET=` for `zig build`.
- `make lib` also writes `bin/chapulin.h`, the object's header, beside
  the object. It defines what `make print-lib-def` prints for the object,
  as `-D` defines it. Then it defines the object's layout, which
  `tools/layout_probe.c` measures under the object's compiler: the size
  and alignment of each session's storage, and `CH_TX_STAGE`. Then it
  includes the object's public headers, the ones `zig build` translates.
  Include it before any other chapulin header, or pass it to the
  compiler with `-include`. The program then compiles under the object's
  own defines and passes none itself:

  ```sh
  make lib TRUST=webpki RAND=extern
  cc -Iinclude -include bin/chapulin.h -o app app.c bin/chapulin.o
  ```

  The header holds one `#error` for each layout define the object lacks,
  so a program whose own flags define one stops at compile time.
  `lib-check` compiles `test/build_test.c` under the header alone and
  requires the object's build record, below, and the program compiled
  with a transport define the object lacks must stop at that `#error`.
  The PSK and pinned examples compile this way, with `-Iinclude` alone
  (decision 133). The public headers sit in `include/chapulin/`, which
  holds the Makefile's `API_HEADERS` and nothing else, and a program
  includes them as `<chapulin/tls.h>`. Under the header they need no
  internal one: `lib-check` compiles that program with `-Iinclude` and
  no `-Isrc`, and requires its record to match (decision 185). A program
  that skips the header compiles with `-Isrc -Iinclude/chapulin`, and the
  storage sizes then come from the internal structs.
- `ch_build` is the object's build record (`build.h`): the axes it was
  compiled with, the sizes of `ch_cfg`, `ch_tls`, `ch_ticket`,
  `ch_tcp`, `ch_quic` and `ch_rsa_priv`, and the bounds a program
  sizes its buffers from. A program that does not include the object's
  header compiles the headers under defines it writes itself, and a
  define it forgets changes those sizes while the program still links.
  So call `ch_build_matches(&ch_build)` once at startup and stop when it
  returns 0, as every example does; a program in another language
  compares the same fields with the `CH_BUILD_` macros. `ch_build` is a macro for the transport's record,
  `ch_build_info_tcp_blocking`, `ch_build_info_tcp_nonblocking` or `ch_build_info_quic_nonblocking`, and a Zig
  program names that record itself. No library call reads the record,
  and decisions 56 and 61 say what it holds, what it leaves out and why
  its name carries the transport.
- A Zig project (Zig 0.16.0) depends on chapulin as a package and gets
  the object `make lib` builds and a Zig API over it. The options are
  the Makefile's variables, with the same names and values, and the
  hardware statement the Makefile takes in `CFLAGS`,
  `CH_AES_EXTERN_CONSTANT_TIME`, is an option that defaults off.
  `TX_RECORD` takes its number, `.TX_RECORD = 16384`:

  ```zig
  const chapulin = b.dependency("chapulin", .{
      .target = target,
      .RAND = .@"extern",
      .TRANSPORT = .@"quic-nonblocking",
      .ROLE = .both,
      .TRUST = .webpki,
      .SUITE = .aesgcm,
  });
  module.addImport("chapulin", chapulin.module("chapulin"));
  ```

  The module `chapulin` is the Zig API, and it carries the object, so
  the program adds no `addObjectFile` of its own; a second one defines
  every public name twice. The program writes
  `const chapulin = @import("chapulin");`, calls
  `chapulin.build_matches()` once, and runs sessions through
  `chapulin.tcp` or `chapulin.quic` ([`zig.md`](zig.md)). Under
  `.RAND = .session` each session's options carry a `std.Random`, and the
  program defines no `ch_rand_bytes`.
  `chapulin.c` is the public headers, translated by translate-c under the
  defines the object compiled with, so its types have the object's
  layout and the program names no define. An image that links objects
  of two transports takes two dependencies and imports each one's module
  under a name of its own. The named lazy path `chapulin.o` is the object
  and `include` the header directory, for a program that compiles the
  headers as C. `build.zig` compiles every source into one relocatable
  object, and `tools/localize_symbols.zig` makes every symbol but the
  public API local, as `objcopy -G` and `nmedit -s` do for make, so one
  image links objects of two transports. `make lint-zig-build` builds seven
  configurations both ways and requires the same sources, defines,
  exports and build record, and builds and runs Zig programs against
  each module (decisions 69, 70 and 73, INV-36).
- `make check` skips a lint, a Wycheproof test or a library build that
  passed before on the same inputs, and `make -j check` runs its lints,
  builds and test runs side by side. `tools/stamp.py` states what a
  skip keys on: the bytes of the files the check reads, the tools'
  versions, and the make and environment variables it runs under, never
  a time (INV-37). `CHECK_NO_STAMPS=1` runs every check, and `make -n`,
  `-q` and `-t` write no stamp. CI starts each job without `bin/`, so CI
  runs every check in full.
- `make check` builds, and does not run, each program a bench or
  platform script compiles from a source list of its own:
  `test/script-builds.sh` runs `bench/aead.sh --build`,
  `bench/record.sh --build`, `bench/primitives.sh --build` and
  `test/qemu-m3.sh --build`, and builds `bench/insn_driver.c` from the
  Makefile's `INSN_SRCS`. The lanes check does not run, such as
  `san-check`, `cross-check`, `m3-check` and `coverage`, compile each
  test from the variable its own rule reads (decision 88, INV-40).
- `make check-slow` runs `make check` and then four targets, which CI
  runs as four jobs beside its `check` job on every push to main and
  each night. `make ci-slow` runs the vectors over the decomposed
  multiply, the Zig build over every `lib-check` build, the crypto on an
  emulated Cortex-M3, `test/e2e.sh` against real servers and
  `test/openssl-api.sh`, and builds the binaries those steps run.
  `make ci-spec` runs the spec differential and the sequence
  enumeration. `make ci-mutants` runs the fast tier of
  `test/violations/`, which CI runs as twelve jobs, `VIOLATION_SHARD=1/12`
  to `12/12`. `make ci-prove` runs the fast-tier proofs. A CI job starts
  with no `bin/`, so none of the four needs `make check` to have run
  first. `make ci` runs `make check-slow`.
- `make prove-slow` runs the slow-tier proofs, one per nightly job. The runner caches by
  content, so an incremental run re-proves only what changed
  (`PROVE_NO_CACHE=1` forces a full run). It uses [kissat](https://github.com/arminbiere/kissat) when
  installed, which reaches the same verdicts faster;
  `PROVE_SOLVER=builtin` and `PROVE_SOLVER=smt2` pick the other back
  ends.
- `make test-invariants-not-proof-backed` runs every violation in
  `test/violations/` but the proof-backed ones. The nightly runs it as
  four jobs, with `VIOLATION_SHARD=1/4` to `4/4`.
- `make proof-reach` measures, for each harness, the share of its
  program locations that `cbmc --cover location` reaches at its bound.
  The nightly runs it as three jobs, with `REACH_SHARD=1/3` to `3/3`,
  and its `merge-reach-table` job joins their parts into one table
  (`python3 proof/coverage.py --merge`).
- `make timing` runs the constant-time check. Run it on an idle
  machine.
- `make fuzz` smoke-runs the libFuzzer harnesses.
- `make cxx-check` builds `chapulin.hpp`, an optional header-only C++
  wrapper. It forwards to the same C calls with no runtime cost, is
  freestanding, and compiles under `-fno-exceptions -fno-rtti`. It
  gives you a session that wipes its keys when it leaves scope.
- `make openssl-api` builds the OpenSSL API, `libssl.a`, and prints its
  path ([openssl.md](openssl.md)). It takes the axes of the object the
  layer sits on, and `OPENSSL_API=3` or `OPENSSL_API=4` for the line of
  the API:

  ```sh
  make openssl-api RAND=session TRUST=webpki TRANSPORT=tcp-nonblocking \
      ROLE=both SUITE=aesgcm EXPORTER=on TX_RECORD=16384 HASH=on SCRAM=on X509_FIELDS=on \
      OPENSSL_API=3
  ```

  `make openssl-api-check`, with the same variables, builds the library
  and runs its tests. `make check-openssl-api` runs that target at both
  lines, with the axes set, and `make check` runs it where the compiler
  builds a host object. `test/openssl-api.sh` holds the layer to
  OpenSSL's own headers, demo programs and peers, and `make check-slow`
  runs it. `test/openssl-api-curl.sh` builds curl against the layer at
  both lines and runs curl's own test suite, and the nightly runs it. It
  needs cmake, ninja, perl and stunnel. `test/openssl-api-postgres.sh`
  builds PostgreSQL against the layer at both lines, runs its server and
  psql over it, and runs its SSL suite, and the nightly runs it too. It
  needs flex, bison, perl with IPC::Run and openssl, and a user other
  than root, since initdb refuses root.
- `make hooks`, once after clone, enables the commit-msg hook.

## One binary for many CPUs

A host object runs well on every CPU of its architecture, when your
program describes the CPU at run time. Build it once for each
architecture.

- **No CPU flag at build time.** A host object needs no `-march` flag.
  Each fast path turns its instructions on for its own functions alone,
  beside the portable code. So one arm64 build runs on any arm64 CPU,
  and one x86-64 build on any x86-64 CPU.
- **The choice is made at run time.** Each session picks its paths from
  `ch_cfg.cpu`. Probe the CPU in your program, and pass what you found to
  every session. [`examples/cpu_probe.c`](../examples/cpu_probe.c) is a
  probe to copy, for Linux and macOS on arm64 and x86-64. It reads the
  core's ID at run time, so one binary applies a rule for one core, such
  as the Neoverse N2's (decision 240).
- **The value matters more than the build.** With `CH_CPU_PROBED` alone,
  every session runs the portable code: correct and constant time, but
  slow. On a Neoverse N2 under gcc, SHA-256 of 16 KiB took 98.5 µs that
  way and 8.2 µs under every bit the CPU has. P-256 key generation took
  1.9 ms and 12.8 µs (`bench/results-primitives-linux-arm64-n2-gcc.csv`,
  2026-11-18).
- **The compiler still matters.** Some fast paths exist under one
  compiler alone. In an arm64 object, Keccak on the SHA-3 instructions
  and RSA's loops in blocks of four words are clang's alone (decisions 99
  and 209). Zig's build and Apple's toolchain compile with clang.
- **One build for each architecture.** arm64 and x86-64 are separate
  objects. chapulin builds and tests each one alone, and it does not
  build or test a macOS universal binary that holds both.
- **x86-64 asks for DOITM.** Each `CH_CPU_CONSTANT_TIME_*` bit states that
  the thread runs the instructions in constant time. On x86-64 that takes
  DOITM, which only the operating system sets
  ([`docs/usage.md`](usage.md)). Without the multiply bit, X25519 and
  P-256 run on the portable multiply. Without the AES bit, a session
  offers ChaCha20-Poly1305 alone. So on x86-64 a binary is fast only
  where you can state that its system sets DOITM.
- **A rule for one core lives in your probe.** chapulin probes nothing. A
  later rule for a core model, as the N2's was, reaches a binary only
  when you update your copy of the probe. Without it the binary stays
  correct, and that core runs a slower path.
- **A device object has no choice at run time.** A raw or ca client, and
  every build for a target that fails the host test, runs the portable
  code alone. Build it for each target.

See [`CLAUDE.md`](../CLAUDE.md) for the house rules.
