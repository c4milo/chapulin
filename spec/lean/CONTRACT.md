# Spec module contract

The Lean spec is a differential oracle for the C stack. Rules:

1. **Independence**: write every function from the RFC text (cite the
   section in a doc comment). Never look at the C sources; if you need a
   detail, it is in the RFC. Definitional style: arithmetic over `Nat`
   with explicit `mod`, no performance tricks unless a vector demands it.
2. **Signatures are fixed** (namespaces and types exactly as below).
3. Every module ends with a `selftest (_ : Unit) : Bool`, `true` iff
   all checks pass, under `set_option compiler.extract_closed false in`.
   Lean computes an argument-free definition, and every closed term the
   compiler lifts out of a body, when the program starts. A
   `selftest : Bool` made every start of `diffspec` run P-384's
   signatures, 11 seconds before the first request. Most check the
   RFC's published vectors; Record, Drbg, X509 and TlsWrite have no
   third-party vectors and their selftests are structural (framing,
   nonce construction, rekeying, mint/parse round trips, the rows the
   C's own tests state) — the differential and, for Record, the planned
   RFC 8448 trace replay carry the known-answer weight there.

```
Spec.Sha256.sha256    : ByteArray → ByteArray                          -- FIPS 180-4, 32 bytes out
Spec.Sha512.sha512    : ByteArray → ByteArray                          -- FIPS 180-4 §6.4, 64 bytes out
Spec.Sha512.sha384    : ByteArray → ByteArray                          -- FIPS 180-4 §6.5, 48 bytes out
Spec.P384.ecdsaVerify : (pub hash : ByteArray) → (r s : Nat) → Bool    -- FIPS 186-4 §6.4 over P-384,
                        -- X‖Y 96 bytes, a 48-byte hash; the caller truncates or pads any other length
Spec.RsaPkcs1.pkcs1Verify : (n e : Nat) → (digest sig : ByteArray) → Bool
                        -- RFC 8017 §8.2.2, the DigestInfo chosen by the digest length: 32 SHA-256, 48 SHA-384.
                        -- Domain: any n; the C admits 256..CH_RSA_MODULUS_MAX bytes in 8-byte
                        -- steps (512 under CH_TRUST_WEBPKI, the build this verifier ships in),
                        -- and the differential samples 2048, 3072 and 4096 bits at both digests.
Spec.Sha3.sha3_256    : ByteArray → ByteArray                          -- FIPS 202, 32 bytes out
Spec.Sha3.sha3_512    : ByteArray → ByteArray                          -- FIPS 202, 64 bytes out
Spec.Sha3.shake128    : ByteArray → (outLen : Nat) → ByteArray         -- FIPS 202 XOF
Spec.Sha3.shake256    : ByteArray → (outLen : Nat) → ByteArray         -- FIPS 202 XOF
Spec.MlKem.keygen     : (d z : ByteArray) → (P : Params := ml768) → ByteArray × ByteArray
                        -- FIPS 203 §7.1 at the parameter set P, ml768 or
                        -- ml1024: (ek, dk) = (1184, 2400) or (1568, 3168)
                        -- bytes from the two 32-byte seeds, via §6.1's
                        -- derandomized ML-KEM.KeyGen_internal. Line ops:
                        -- `mlkem_keygen <d> <z>` and `mlkem1024_keygen <d> <z>`
                        -- → `<ek> <dk>`.
Spec.MlKem.encaps     : (ek m : ByteArray) → (P : Params := ml768) → Option (ByteArray × ByteArray)
                        -- FIPS 203 §7.2 with §6.2's derandomized
                        -- ML-KEM.Encaps_internal: some (ct, ss) =
                        -- (1088, 32) or (1568, 32) bytes; none when ek
                        -- fails §7.2's checks: not 384 k + 32 bytes, or a
                        -- coefficient not reduced mod q.
                        -- Line ops: `mlkem_encaps <ek> <m>` and
                        -- `mlkem1024_encaps <ek> <m>` → `<ct> <ss>` / `FAIL`.
Spec.MlKem.decaps     : (dk ct : ByteArray) → (P : Params := ml768) → ByteArray  -- FIPS 203 §7.3
                        -- via §6.3's ML-KEM.Decaps_internal: the 32-byte
                        -- shared secret; a tampered ciphertext yields the
                        -- implicit-reject secret J(z ‖ ct), never an error.
                        -- Line ops: `mlkem_decaps <dk> <ct>` and
                        -- `mlkem1024_decaps <dk> <ct>` → `<ss>`.
Spec.XWing.encapsulationKey : (sk : ByteArray) → ByteArray
                        -- draft-connolly-cfrg-xwing-kem-10 §5.2.1: the
                        -- 1216-byte encapsulation key of a 32-byte
                        -- decapsulation key. Line op:
                        -- `xwing_encapsulation_key <sk>` → `<pk>`.
Spec.XWing.encaps     : (pk eseed : ByteArray) → Option (ByteArray × ByteArray)
                        -- §5.4.1 with the 64 bytes eseed: some (ct, ss) =
                        -- (1120, 32) bytes; none when pk fails FIPS 203
                        -- §7.2's checks or gives an all-zero X25519
                        -- secret. Line op: `xwing_encaps <pk> <eseed>` →
                        -- `<ct> <ss>` / `FAIL`.
Spec.XWing.decaps     : (sk ct : ByteArray) → Option ByteArray
                        -- §5.5: the 32-byte shared secret; none when ct
                        -- gives an all-zero X25519 secret. Line op:
                        -- `xwing_decaps <sk> <ct>` → `<ss>` / `FAIL`.
Spec.MlDsa.verify     : (pk msg ctx sig : ByteArray) → Bool
                        -- FIPS 204 Algorithm 3 at ML-DSA-87: false for a
                        -- key other than 2592 bytes, a signature other than
                        -- 4627 bytes or a context over 255 bytes, else
                        -- whether the challenge Algorithm 8 recomputes is
                        -- the signature's c-tilde. Line op:
                        -- `mldsa87_verify <pk> <msg> <ctx> <sig>` → `1` / `0`.
Spec.MlDsa.challenge  : (pk mu sig : ByteArray) → Option ByteArray
                        -- FIPS 204 Algorithm 8 up to c-tilde' =
                        -- H(mu ‖ w1Encode(w1'), 64); none for a hint
                        -- encoding HintBitUnpack refuses, a z coefficient
                        -- at gamma1 - beta or past it, or a sampler that
                        -- reaches its bound (6 SHAKE128 blocks for an entry
                        -- of A, 272 SHAKE256 bytes for c; docs/decisions.md
                        -- 154). Line op: `mldsa87_challenge <pk> <mu> <sig>`
                        -- → `<c-tilde'>` / `FAIL`.
Spec.MlDsa.keyGen     : (xi : ByteArray) → Option (ByteArray × ByteArray)
                        -- FIPS 204 Algorithm 6 at ML-DSA-87: (sk, pk) from
                        -- the seed; none when RejBoundedPoly's 481 bytes or
                        -- an entry of A's 6 blocks run out (docs/decisions.md
                        -- 159). Line op: `mldsa87_keygen <xi>` → `<sk ‖ pk>`
                        -- / `FAIL`.
Spec.MlDsa.sign       : (sk msg ctx rnd : ByteArray) → Option ByteArray
                        -- FIPS 204 Algorithm 2, pure ML-DSA, over Algorithm 7
                        -- for at most 814 rounds; none for a context over 255
                        -- bytes, a key other than 4896 bytes, an s1 or s2
                        -- value outside [-2, 2], or a bound reached. Line op:
                        -- `mldsa87_sign <sk> <msg> <ctx> <rnd>` → `<sig>` /
                        -- `FAIL`.
Spec.MlDsa.signMu     : (sk mu rnd : ByteArray) → Option ByteArray
                        -- Algorithm 7, ML-DSA.Sign_internal, from mu. Line op:
                        -- `mldsa87_sign_mu <sk> <mu> <rnd>` → `<sig>` / `FAIL`.
Spec.Hkdf.hmac        : (key msg : ByteArray) → ByteArray              -- RFC 2104 w/ SHA-256
Spec.Hkdf.extract     : (salt ikm : ByteArray) → ByteArray             -- RFC 5869
Spec.Hkdf.expand      : (prk info : ByteArray) → (len : Nat) → ByteArray
Spec.Hkdf.expandLabel : (secret : ByteArray) → (label : String) →
                        (ctx : ByteArray) → (len : Nat) → ByteArray    -- RFC 9846 §7.1
Spec.Hkdf.schedule    : (psk ecdhe helloHash finHash : ByteArray) →
                        (ByteArray × ByteArray × ByteArray × ByteArray)
                        -- (cHs, sHs, cAp, sAp) per RFC 9846 §7.1 with a PSK and
                        -- no early data: early = extract 0 psk;
                        -- hs = extract (deriveSecret early "derived" empty) ecdhe;
                        -- cHs/sHs from helloHash; master from hs;
                        -- cAp/sAp from finHash. ecdhe is the key-exchange
                        -- IKM at any length — HKDF sets no size — and the
                        -- builds feed two: 32 octets (x25519) or 64 (the
                        -- hybrid's mlkem_ss then x25519_ss, RFC 10024's order).
Spec.ChaCha.xor       : (key nonce : ByteArray) → (counter : UInt32) →
                        (data : ByteArray) → ByteArray                 -- RFC 8439 §2.4
Spec.Poly.mac         : (key msg : ByteArray) → ByteArray              -- RFC 8439 §2.5, Nat mod 2^130-5
Spec.Aead.seal        : (key nonce aad pt : ByteArray) → ByteArray     -- RFC 8439 §2.8, ct ++ tag
Spec.Aead.open?       : (key nonce aad ct tag : ByteArray) → Option ByteArray
Spec.Quic.initialKeys : (version : Version) → (dcid : ByteArray) → (client : Bool) →
                        (ByteArray × ByteArray × ByteArray)
                        -- RFC 9001 §5.2 under the version's salt and labels
                        -- (RFC 9369 §3.3.1-3.3.2): (key 16, iv 12, hp 16).
                        -- Version is v1 or v2. Every quic_ line op names it
                        -- by its Version field in decimal, 1 or 1798521807
                        -- (0x6b3343cf), and a field neither RFC defines is
                        -- ERR. Line op: `quic_initial_keys <field> <dcid>
                        -- <client|server>` → `<key> <iv> <hp>`, dcid at most
                        -- 20 bytes.
Spec.Quic.packetKeys  : (version : Version) → (secret : ByteArray) → (keyLen : Nat) →
                        (ByteArray × ByteArray × ByteArray)
                        -- RFC 9001 §5.1: (key keyLen, iv 12, hp keyLen) under
                        -- the version's labels. Line op: `quic_packet_keys
                        -- <field> <secret> <16|32>` → `<key> <iv> <hp>`, a
                        -- 32-byte secret.
Spec.Quic.nextSecret  : (version : Version) → (secret : ByteArray) → ByteArray
                        -- RFC 9001 §6.1 under the version's key update label,
                        -- 32 bytes. Line op: `quic_key_update <field> <secret>`
                        -- → `<next> <key> <iv>`, the key and IV packetKeys
                        -- derives from next at 32 bytes.
Spec.Quic.retryTag    : (version : Version) → (pseudo : ByteArray) → ByteArray
                        -- RFC 9001 §5.8 under the version's printed key and
                        -- nonce (RFC 9369 §3.3.3): the 16-byte tag. Line op:
                        -- `quic_retry_tag <field> <pseudo>` → `<tag>`.
Spec.Record.seal      : (trafficSecret : ByteArray) → (seq : Nat) →
                        (ctype : UInt8) → (pt : ByteArray) → ByteArray
                        -- RFC 9846 §7.3: key/iv = expandLabel secret "key"/"iv",
                        -- nonce = iv XOR seq (BE, low 8 bytes), inner = pt ++ [ctype],
                        -- header 17 03 03 len, out = header ++ seal(...)
Spec.Drbg.next        : (key : ByteArray) → (n : Nat) →
                        (ByteArray × ByteArray)                        -- fast key erasure over ChaCha20:
                        -- (next key, n output bytes) from one request
Spec.Drbg.seedKey     : (seed : ByteArray) → ByteArray                 -- the key a seed installs: the
                        -- SHA-256 of the whole seed. Domain: any seed; the C asserts on a seed
                        -- shorter than seedMin (32 bytes), so the differential sends 32 or more
Spec.Record.open?     : (trafficSecret : ByteArray) → (seq : Nat) →
                        (rec : ByteArray) → Option (ByteArray × UInt8)
                        -- RFC 9846 §5.2-5.4 deprotection, the inverse of seal:
                        -- outer type 17, the length field against the record,
                        -- the §5.2 record_overflow and §5.4 inner ceilings, the
                        -- AEAD tag under the §5.3 nonce, then §5.4's scan from
                        -- the end for the content type. The type is handed back
                        -- as found — which types are legal where belongs to the
                        -- reader above this layer, as it does in the C, so the
                        -- two model the same function. Line op:
                        -- `rec_open <secret> <seq> <record>` →
                        -- `ok <ctype> <content>` / `ERR rec_open reject`.
Spec.Record.nextSecret : (secret : ByteArray) → ByteArray             -- RFC 9846 §7.2 "traffic upd"
Spec.TlsWrite.recordsFill : (cap limit : Nat) → RecordsFill
                        -- tls_write.c's records_fill, written from the C
                        -- (below), with one `let` per C local: whole,
                        -- in_whole, overhead and with_one_more, then the
                        -- count and the plaintext it returns.
Spec.TlsWrite.fillAcrossKeyUpdate : (cap limit before : Nat) → FillAcross
                        -- fill_across_key_update: left, rest, the count and
                        -- plaintext records_fill returns for rest, cut to
                        -- REC_AES_GCM_RECORDS_MAX - 1 records, and
                        -- before * limit + after.
Spec.TlsWrite.writableLen : (cap limit before : Nat) → Nat
                        -- ch_writable_len at the limit record_plaintext_max
                        -- answers and the count records_before_key_update
                        -- answers: 0 at a limit of 0, else records_fill's
                        -- answer, or fill_across_key_update's when the count
                        -- passes before. SIZE_MAX stands for the count of a build
                        -- with no AES-GCM suite. Line op:
                        -- `writable_len <cap> <limit> <before>` → `<plaintext>`,
                        -- every number in decimal.
Spec.TlsWrite.writableLenInPlace : (cap limit perKey : Nat) → Nat
                        -- ch_writable_len in a TRANSPORT=tcp-nonblocking
                        -- build: records_fill's answer, cut at perKey
                        -- records, with no KeyUpdate record (docs/decisions.md
                        -- 248). Line op: `writable_len_in_place <cap> <limit>
                        -- <perKey>` → `<plaintext>`.
Spec.TlsWrite.sealLenMaxInPlace : (cap limit perKey before : Nat) → Nat
                        -- ch_seal_len_max: the larger of writableLenInPlace at
                        -- cap cut at before records, and at cap less the
                        -- KeyUpdate record cut at perKey (docs/decisions.md
                        -- 253). Line op: `seal_len_max_in_place <cap> <limit>
                        -- <perKey> <before>` → `<plaintext>`.
Spec.TlsWrite.recordCount : (n limit : Nat) → Nat
                        -- the records ch_seal_in_place cuts n bytes into, as
                        -- tcp_seal.c's layout_of counts them.
Spec.TlsWrite.sealedLen : (n limit before : Nat) → Nat
                        -- the bytes one ch_seal_in_place of n writes: its
                        -- records and, past before records, the KeyUpdate
                        -- record key_for_write writes into side.
Spec.X25519.scalarMult : (scalar point : ByteArray) → ByteArray        -- RFC 7748 §5, Nat mod 2^255-19
Spec.X25519.base       : (scalar : ByteArray) → ByteArray              -- point = 9
Spec.P256.pubKey?     : (d : Nat) → Option ByteArray                   -- FIPS 186-4 §D.1.2.3, X‖Y 64 bytes
Spec.P256.ecdsaSign   : (d k z : Nat) → Option (Nat × Nat)             -- FIPS 186-4 §6.4, (r, s);
                        -- none for d/k outside [1, n-1] or r/s = 0. The spec
                        -- signs so the oracle can mint valid signatures; the C
                        -- side only ever verifies.
Spec.P256.ecdsaVerify : (pub hash : ByteArray) → (r s : Nat) → Bool    -- SEC 1 v2 §4.1.4
Spec.P256WidePoint.toJacobian : Projective R → Jacobian R             -- p256_wide_point_to_jacobian,
                        -- written from the C (below), over any commutative ring. Line op:
                        -- `p256_to_jacobian <x> <y> <z>` → `<X> <Y> <Z>`, each 32 bytes of
                        -- hex below P-256's p, out of the Montgomery domain on both sides.
Spec.P256WidePoint.fromJacobian : Jacobian R → Projective R           -- p256_wide_point_from_jacobian,
                        -- over any commutative ring with decidable equality. Line op:
                        -- `p256_from_jacobian <x> <y> <z>` → `<X> <Y> <Z>`, the same way.
Spec.P256WidePoint.doubleJacobian : Jacobian R → Jacobian R           -- p256_wide_point_double_jacobian,
                        -- over any commutative ring. Line op:
                        -- `p256_double_jacobian <x> <y> <z>` → `<X3> <Y3> <Z3>`, the same way.
Spec.P256WidePoint.addJacobianIncomplete : Jacobian R → Jacobian R → Jacobian R
                        -- p256_wide_point_add_jacobian_incomplete, over any commutative
                        -- ring. Line op:
                        -- `p256_add_jacobian_incomplete <x1> <y1> <z1> <x2> <y2> <z2>` →
                        -- `<X3> <Y3> <Z3>`, the same way.
Spec.P256WidePoint.addAffineIncomplete : Projective R → Affine R → Projective R
                        -- p256_wide_point_add_affine_incomplete, written from the C, over
                        -- any commutative ring. Line op:
                        -- `p256_add_affine_incomplete <x> <y> <z> <x2> <y2>` →
                        -- `<X3> <Y3> <Z3>`, each 32 bytes of hex below P-256's p, out of
                        -- the Montgomery domain on both sides.
Spec.P256WideInverse.inverse : (m y : Nat) → ZMod m                   -- p256_wide_inverse,
                        -- written from the C (below): 17 rounds of the binary GCD, y^-1
                        -- modulo an odd m for y coprime to it, and 0 for y = 0. Line op:
                        -- `p256_wide_inverse <m> <y>` → `<inverse>`, each 32 bytes of
                        -- hex, m odd and y below m.
Spec.X25519Edwards.addEntry : Extended R → Entry R → Completed R      -- add_entry of
                        -- x25519_wide_edwards.h, written from the C (below), over any
                        -- commutative ring; with toExtended, the line op
                        -- `x25519_edwards_add <X> <Y> <Z> <T> <y+x> <y-x> <2dxy>` →
                        -- `<X3> <Y3> <Z3> <T3>`, each 32 little-endian bytes of hex below
                        -- 2^255 - 19.
Spec.X25519Edwards.doublePoint : Extended R → Completed R             -- double_point; with
                        -- toExtended, `x25519_edwards_double <X> <Y> <Z> <T>` →
                        -- `<X3> <Y3> <Z3> <T3>`, the same way.
Spec.X25519Edwards.toU : Extended R → R                               -- to_u, (Z + Y) (Z - Y)^-1:
                        -- `x25519_edwards_u <X> <Y> <Z> <T>` → `<u>`, the same way.
Spec.RsaIfma.product  : (n m0inv a b m : Nat) → Array Nat             -- almost_montgomery_product,
                        -- written from the C (below): n rounds on the digits of a and b, and
                        -- normalize_digits, in 8 ⌈n / 8⌉ lanes. Line op:
                        -- `rsa_ifma_product <k> <m0inv> <m> <a> <b>` → the lanes, 8 big-endian
                        -- bytes each, lane 0 first: k and m0inv in decimal, m, a and b hex of
                        -- any length, under product_mul's hypotheses.
Spec.RsaIfma.normalize : (Nat → Nat) → Nat → Nat                       -- normalize_digits. Line op:
                        -- `rsa_ifma_normalize <lanes>` → `<lanes>`, registers of eight lanes of
                        -- 8 big-endian bytes each.
Spec.RsaIfma.powerOfTwoMod : (m k e : Nat) → Nat                       -- rsa_mont.c's
                        -- power_of_two_mod. Line op: `rsa_ifma_power_of_two <k> <m> <e>` → 8k
                        -- bytes, for an odd m of 8k bytes whose top bit is set and an e in
                        -- decimal from 64 (k - 1) to 64 (k + 128).
Spec.RsaIfma.publicOp : (k m0inv m base digitR2 : Nat) → Nat           -- rsa_ifma_public. Line op:
                        -- `rsa_ifma_public <k> <m> <base>` → 8k bytes, under m's own m0inv and
                        -- digitR2 from powerOfTwoMod, for m as above and an 8k-byte base.
Spec.RsaIfma.signPower : (k m0inv m rModM baseR : Nat) → (e : List Nat) → Nat
                        -- one prime's half of rsa_ifma_sign.c's rsa_ifma_sign_power_pair.
                        -- Line op: `rsa_ifma_sign_power <k> <m> <base> <e>` → 8k bytes,
                        -- under m's own m0inv and rModM = 2^(64k) mod m, for an odd m of 8k
                        -- bytes, a base below m in rsa_mont64.c's domain in 8k bytes and the
                        -- exponent's bytes.
Spec.Poly1305Ifma.groupStep : (h first second : Digits) → (x y : Multiplier) → Digits
                        -- one lane of poly1305_ifma.c's group loop, group_sums and carry,
                        -- written from the C (below). Line op:
                        -- `poly1305_ifma_group <digits> <message> <first> <second>` → the
                        -- lanes' digits: three registers of 24 lanes of 8 big-endian bytes,
                        -- digit 0 of lanes 0 to 7 first, and the group's 256 bytes, with every
                        -- digit within Fits.
Spec.Poly1305Ifma.computePowers : (r : Digits) → Powers               -- compute_powers. Line op:
                        -- `poly1305_ifma_powers <words>` → last_first, last_second, by_16
                        -- and by_8, each a register as above, from r's five words of 4
                        -- big-endian bytes, each below 2 ^ 26.
Spec.RsaAvx2.multiply : (D n k0 a b m : Nat) → Array Nat               -- rsa_avx2.c's product,
                        -- written from the C (below): the triangles over 4 ⌈n / 4⌉ lanes and
                        -- the last pass of carries, the result's n digits. Line op:
                        -- `rsa_avx2_multiply <k> <k0> <m> <a> <b>` → the n digits, 8
                        -- big-endian bytes each, digit 0 first: k and k0 in decimal, m, a and
                        -- b hex of any length, under product_mul's hypotheses.
Spec.RsaAvx2.square : (D n k0 a m : Nat) → Array Nat                   -- the square, from its
                        -- own rows. Line op: `rsa_avx2_square <k> <k0> <m> <a>`, as above.
Spec.RsaAvx2.publicOp : (k k0 m base power : Nat) → Nat               -- rsa_avx2_public. Line op:
                        -- `rsa_avx2_public <k> <m> <base>` → 8k bytes, under m's own k0 and
                        -- power = baseTimesPowerOfTwoMod m (k0Of 64 m) (D n) base, for an odd m
                        -- of 8k bytes, two words or more, whose top bit is set, and an 8k-byte
                        -- base.
Spec.RsaAvx2.baseTimesPowerOfTwoMod : (m m0inv e base : Nat) → Nat     -- rsa_mont.c's
                        -- base_times_power_of_two_mod, written from the C (below): the base less
                        -- m once, ⌈e / 64⌉ steps of times_word_mod and one divideByPowerOfTwo.
                        -- Line op: `rsa_avx2_base_power <k> <m> <base>` → 8k bytes, base
                        -- 2 ^ (D n) mod m under m's own -m⁻¹ mod 2 ^ 64, for the m and base
                        -- `rsa_avx2_public` takes.
Spec.X25519Adx.mul : (a b : Nat) → Nat                               -- adx_mul of x25519_adx.c,
                        -- written from the C (below). Line op: `x25519_adx_mul <a> <b>` → 32
                        -- big-endian bytes, from a and b of 32 big-endian bytes each, any
                        -- values below 2 ^ 256. `x25519_adx_add`, `x25519_adx_sub`,
                        -- `x25519_adx_mul_a24 <a>` and `x25519_adx_reduce <a>` answer
                        -- Spec.X25519Adx.add, sub, mulA24 and reduce the same way.
Spec.P256Adx.mulMont : (a b : Nat) → Nat                              -- p256_adx_mul_mont of
                        -- p256_adx_asm.h, written from test/p256_adx_model.h (below). Line op:
                        -- `p256_adx_mul <a> <b>` → 32 big-endian bytes, from a and b of 32
                        -- big-endian bytes each, below p. `p256_adx_reduce <t>` answers
                        -- Spec.P256Adx.reduce of 64 big-endian bytes the same way.
                        -- `p256_arm64_mul <a> <b>` answers the same function for
                        -- p256_arm64_mul_mont of p256_arm64_asm.h, written from
                        -- test/p256_arm64_model.h, whose rounds are model_reduce itself.
Spec.HandshakeParser.parseServerHello : (kex : Kex) → (suiteOffer : SuiteOffer) →
                        (pskOffered : Bool) → (msg : ByteArray) →
                        Except Alert ServerHelloKind                    -- RFC 9846 §4.2.3, §4.2.4.
                        -- Takes the whole Handshake structure of §4 (msg_type,
                        -- uint24 length, body); handshake_parser.c's entry points take the
                        -- body, so the driver frames it. kex is the Makefile's
                        -- KEX variable for a raw or ca build, and twoGroups for
                        -- every TRUST=webpki build. x25519 lists x25519
                        -- (0x001D) alone and pq lists RFC 10024's
                        -- X25519MLKEM768 (0x11EC) alone; twoGroups
                        -- (docs/decisions.md entries 53 and 63) lists
                        -- X25519MLKEM768, x25519 and secp256r1 (0x0017) and
                        -- sends a key share for the first two. A one-group
                        -- build shares the group it lists. A ServerHello may
                        -- select any listed group, and that group fixes the
                        -- server share size (32; 1120, the ML-KEM-768
                        -- ciphertext then the x25519 value; or 65, the
                        -- uncompressed secp256r1 point). A HelloRetryRequest
                        -- may name a listed group the hello sent no share
                        -- for, which is secp256r1 in twoGroups and none in
                        -- the others, and must ask for a change, so a
                        -- one-group build's accepted retry carries a cookie
                        -- and twoGroups' carries a cookie or names secp256r1
                        -- (§4.2.4, §4.3.8).
                        -- suiteOffer names the suites the ClientHello
                        -- can list in cipher_suites (§4.2.2). chacha is TLS_CHACHA20_POLY1305_SHA256 (0x1303)
                        -- alone, the offer of every client build but one.
                        -- chachaAndAes, the SUITE=aesgcm TRUST=webpki
                        -- client (docs/decisions.md entries 45, 58 and 80),
                        -- adds TLS_AES_128_GCM_SHA256 (0x1301) and
                        -- TLS_AES_256_GCM_SHA384 (0x1302). The order the
                        -- hello lists them in, and a caller's list that
                        -- offers fewer, are the C handshake's to check.
                        -- A ServerHello
                        -- or HelloRetryRequest may carry any listed suite,
                        -- and both report it. Whether a ServerHello carries
                        -- the suite of the retry before it (§4.2.4) turns on
                        -- whether a retry happened, so neither parser
                        -- checks it.
                        -- pskOffered is handshake_parser.h's
                        -- psk_mode: §4.3 makes a pre_shared_key response
                        -- admissible only if the ClientHello offered one, which
                        -- the message alone cannot settle.
                        -- Everything else the profile fixes is a byte compare
                        -- against a constant: legacy_version 0x0303, the empty
                        -- legacy_session_id_echo handshake_message.c offers, the build's
                        -- cipher suites, the build's groups. Line op:
                        -- `hs_server_hello <psk|nopsk> <x25519|pq|two-groups>
                        -- <chacha|aesgcm> <msg>` →
                        -- `sh <group> <key_exchange> <selected_identity|-> <suite>`
                        -- / `hrr <cookie|-> <selected_group|-> <suite>`
                        -- / `ERR hs_server_hello reject`.
                        -- The chacha and aesgcm tokens spell the Makefile's
                        -- SUITE values for chacha and chachaAndAes.
                        -- group is the accepted key_share's NamedGroup in
                        -- decimal, read from the message on both sides:
                        -- the C stores it in server_hello_info.group, which
                        -- the handshake copies to ch_tls.group. selected_group
                        -- is the retry key_share's NamedGroup in decimal.
                        -- suite is the message's cipher_suite in decimal.
Spec.HandshakeParser.parseEncryptedExtensions : (serverNameSent : Bool) →
                        (alpnOffered : List ByteArray) → (certTypesOffered : List Nat) →
                        (msg : ByteArray) → Except Alert EncryptedExtensions
                        -- RFC 9846 §4.4.1.
                        -- serverNameSent says whether the ClientHello
                        -- carried server_name: TRUST=webpki's does when its
                        -- configuration has a hostname, and RFC 6066 §3 then
                        -- admits one empty acknowledgement, with data there a
                        -- decode_error; otherwise, and always in the raw and
                        -- ca builds, the acknowledgement is unrequested.
                        -- alpnOffered is the ProtocolNameList the hello
                        -- offered (RFC 7301 §3.1), empty for none; a
                        -- selection must name one of them, and is reported as
                        -- its index. certTypesOffered is the CertificateType
                        -- list its server_certificate_type offered (RFC 7250
                        -- §4.1), empty for none; a selection is one octet the
                        -- list holds (§4.2), and an empty list makes the
                        -- extension unrequested. Line op:
                        -- `hs_encrypted_extensions <sni|nosni> <alpn|-> <types|-> <msg>`
                        -- → `ok <record_size_limit|-> <alpn_index|-> <cert_type|->`
                        -- (RFC 8449 §4, decimal, the extension's own value;
                        -- handshake_parser_ee.c stores it less the inner
                        -- content-type octet) / `ERR ... reject`. alpn is the
                        -- ProtocolNameList's hex and types the CertificateType
                        -- list's hex, one octet per type; cert_type is decimal.
Spec.HandshakeParser.parseCertificate : (msg : ByteArray) → Except Alert Certificate
                        -- RFC 9846 §4.5.1: the empty certificate_request_context
                        -- then the exact-fill CertificateEntry list, whose
                        -- per-entry extensions must be ones the client offered —
                        -- none. Line op: `hs_certificate <msg>` →
                        -- `ok <entry_count> <leaf_cert_data>` / `ERR ... reject`.
Spec.HandshakeParser.parseCertificateVerify : (offer : SignatureOffer) → (msg : ByteArray) →
                        Except Alert CertificateVerify                 -- RFC 9846 §4.5.2:
                        -- one of `offer.certificateVerifyCodes`, then an
                        -- exact-fill `opaque signature<0..2^16-1>`. offer is a
                        -- pinned build's one Scheme, or the TRUST=webpki build's
                        -- five, of which the three leaf-key schemes pass; every
                        -- other scheme gets one verdict. The signature's
                        -- length is the verifier's business, not the parser's.
                        -- Line op: `hs_certificate_verify <rsa|p256|webpki> <msg>` →
                        -- `ok <algorithm> <signature>` / `ERR ... reject`.
Spec.HandshakeParser.verifyContent : (transcriptHash : ByteArray) → ByteArray  -- RFC 9846 §4.5.2's
                        -- signed octets: 64 spaces, the server's context string,
                        -- a zero, the hash; 130 octets over a SHA-256 transcript
                        -- hash and 146 over a SHA-384 one. Line op:
                        -- `hs_verify_content <hash>`, a 32- or 48-byte hash. The
                        -- differential hashes the reply under the scheme and
                        -- compares it with `hsa_hash_signed_content`, and
                        -- bin/diff_x509_mldsa compares the reply itself with
                        -- `hsa_signed_content`, which ML-DSA-87 signs whole.
Spec.Rsa.pssVerify    : (n e : Nat) → (mHash sig : ByteArray) → Bool    -- RFC 8017 §8.1.2,
                        -- rsa_pss_rsae_sha256: SHA-256, MGF1-SHA256, saltLen 32. Domain: any n;
                        -- the C admits 256..CH_RSA_MODULUS_MAX bytes in 8-byte steps (384 in the
                        -- device modes, 512 under CH_TRUST_WEBPKI), and the differential samples
                        -- 2048, 3072 and 4096 bits against a C built with that define.
Spec.Rsa.pssSign      : (n d : Nat) → (mHash salt : ByteArray) →
                        Option ByteArray                                -- RFC 8017 §8.1.1;
                        -- rsaSign is an alias. The spec signs so the oracle can mint
                        -- signatures the C verifier must accept; the C side only verifies.
                        -- salt is explicit so a fixed value gives a reproducible signature.
Spec.Pem.decode?      : (derMax : Nat) → ByteArray → Option ByteArray
                        -- RFC 7468 §2 armour and RFC 4648 §4 base64 for one
                        -- CERTIFICATE block. Domain: the text at most
                        -- `pemMax derMax` bytes; the BEGIN boundary exactly,
                        -- terminated by LF or CRLF; CR and LF ignored anywhere
                        -- in the body, so every text under the cap decodes
                        -- alike at any width (four characters or wider always
                        -- fits; narrower can exceed the cap at full size);
                        -- RFC 4648 §3.5 canonical padding with the unused bits
                        -- zero; the END boundary; nothing but CR and LF after
                        -- it. Four deliberate departures from the RFCs, all
                        -- narrowing: no explanatory text before the boundary
                        -- (§5.2 allows it), no second block, a bare CR is not a
                        -- line terminator (§3's ABNF admits it), and an empty
                        -- body is rejected. Line op: `pemdecode <derMax> <hex>`
                        -- → `ok <der>` / `ERR pem reject`.
Spec.PemBlocks.decodeOne? : (label : List UInt8) → (textMax derMax : Nat) →
                        ByteArray → Option ByteArray
                        -- `pem_decode_one`: Spec.Pem.decode?'s grammar for
                        -- any of the five labels pem.h names (CERTIFICATE,
                        -- PRIVATE KEY, EC PRIVATE KEY, EC PARAMETERS,
                        -- X509 CRL) under
                        -- the caller's two caps; decode?_eq_decodeOne? proves
                        -- it decode? on the CERTIFICATE label. Line op:
                        -- `pemone <label> <textMax> <derMax> <hex>` → `ok
                        -- <der>` / `ERR pemone reject`.
Spec.PemBlocks.readCertificates? : (derCap : Nat) → ByteArray →
                        Option (List ByteArray)
                        -- `pem_blocks_next` called until the text ends: one
                        -- CERTIFICATE block or more, derCap bytes of DER
                        -- together, the writer's buffer. The text rule, for a
                        -- chain and a bundle alike (decision 170), reads a
                        -- block at each line that starts with "-----BEGIN "
                        -- and refuses any other BEGIN line, refuses
                        -- "-----BEGIN " at any other byte, and skips every
                        -- other line; each END line ends its line. The caller
                        -- counts the blocks. Line op:
                        -- `pemcerts <derCap> <hex>` → `ok
                        -- <der>,<der>...` / `ERR pemcerts reject`.
Spec.PemBlocks.readLabels? : List (List UInt8 × Nat) → ByteArray →
                        Option (List ByteArray)
                        -- pem_files.c's `read_blocks`: one block of each
                        -- label in order, each DER within its cap, under
                        -- the same text rule, and no block after them. The
                        -- key file's three shapes read through it
                        -- (`Spec.PemFiles.readKeyFile?`), which the
                        -- `pemkey` line op drives.
Spec.PemFiles.readSubjectKey : ByteArray → Option (ByteArray × ByteArray)
                        -- x509_pem_read_subject_key: a certificate's RFC 5280
                        -- §4.1 outer fields as far as its key, the subject
                        -- Name and the SubjectPublicKeyInfo returned whole,
                        -- nothing judged. Line op: `pemsubjectkey <hex>`.
Spec.PemFiles.readPkcs8, readSec1 : ByteArray → Option (ByteArray × Option ByteArray)
                        -- x509_pem_read_pkcs8 and x509_pem_read_sec1: a P-256
                        -- PrivateKeyInfo of version 0 (RFC 5958 §2) and an
                        -- ECPrivateKey of version 1 (RFC 5915 §3), the curve
                        -- optional inside PKCS #8 and required outside it; the
                        -- 32-byte scalar and any publicKey's X‖Y. Line op:
                        -- `pemkeyder <pkcs8|sec1> <hex>`.
Spec.PemFiles.chainFromPem?, anchorsFromPem? : (derLen max : Nat) → ByteArray → ...
Spec.PemFiles.keyFromPem? : ByteArray → ByteArray → Option (ByteArray × ByteArray)
Spec.PemFiles.keyAlone? : ByteArray → Option (ByteArray × ByteArray)
                        -- the three calls pem_files.h declares, over the readers
                        -- above and Spec.P256.pubKey? for the key's point. A
                        -- chain and a bundle take the caller's DER buffer and
                        -- entries; a chain holds 255 certificates at most, and
                        -- each block's outer fields read. A key's text has
                        -- its cap, and one EC PARAMETERS block that names
                        -- prime256v1 may come before a SEC 1 key. Line ops:
                        -- `pemchain <derLen> <chainMax> <hex>`, `pemanchors
                        -- <derLen> <anchorMax> <hex>` → `ok <name>
                        -- <spki>,<name> <spki>...`, `pemkey <hex> <leaf
                        -- hex>`. keyAlone? is the key call with a NULL leaf
                        -- (docs/decisions.md 275): `pemkey <hex> null`.
Spec.X509Ca.caKey?    : Alg → (derMax : Nat) → ByteArray → Option ByteArray
                        -- provisioning: one PEM certificate to the SPKI key
                        -- bytes ch_cfg.server_pubkey takes. Composes
                        -- Spec.Pem.decode? with the RFC 5280 §4.1 walk. NOT
                        -- Spec.X509.parse's profile, and the differences are
                        -- the point: the signature's framing is read and its
                        -- bytes never checked, validity and issuer and subject
                        -- go unread, basicConstraints must say cA TRUE and any
                        -- pathLenConstraint is accepted (§4.2.1.9), keyUsage is
                        -- optional and must permit keyCertSign when present
                        -- (§4.2.1.3), extendedKeyUsage is not required and is
                        -- rejected when critical like any unrecognized critical
                        -- extension (§4.2). Decoding is not authenticating: this
                        -- yields bytes, never a verdict. Line op:
                        -- `pemcakey <alg> <derMax> <hex>` → `ok <key>` /
                        -- `ERR pemcakey reject`.
Spec.WebpkiTime.readTime : ByteArray → (off : Nat) → Option (Nat × Nat)
                        -- RFC 5280 §4.1.2.5: one Time TLV at off — UTCTime
                        -- YYMMDDHHMMSSZ, its two-digit year 1950..2049 by the
                        -- section's rule, or GeneralizedTime YYYYMMDDHHMMSSZ,
                        -- admitted from 2050 — with X.690 §10.1's minimal length
                        -- and every field in range, the day held to its month in
                        -- its year. `some (packed, end)`: the decimal number
                        -- YYYYMMDDHHMMSS and the offset past the Time. Line op:
                        -- `webpki_time <hex>` → `ok <packed> <end>` /
                        -- `ERR webpki_time reject`.
Spec.WebpkiTime.packSeconds : Nat → Nat
                        -- seconds since 1970-01-01T00:00:00Z in the same packed
                        -- form, over the proleptic Gregorian calendar (RFC 3339
                        -- §5.7's leap rule), clamped at 253402300799
                        -- (9999-12-31T23:59:59Z) so the result stays inside
                        -- readTime's range. Line op: `webpki_pack <seconds>` →
                        -- `<packed>`.
Spec.WebpkiName.hostnameOk : List UInt8 → Bool
                        -- the reference name's shape: 1..253 bytes of
                        -- [A-Za-z0-9.-], every label 1..63 bytes (RFC 1035
                        -- §2.3.4), no label that starts or ends with '-' (RFC
                        -- 1123 §2.1), a last label not all digits (RFC 6066 §3
                        -- forbids an IP literal in server_name). Line op:
                        -- `webpki_hostname <hex>` → `1`/`0`.
Spec.WebpkiName.matchSan : ByteArray → List UInt8 → Bool
                        -- RFC 6125 §6.4 over the dNSName entries of one whole
                        -- GeneralNames (RFC 5280 §4.2.1.6): ASCII
                        -- case-insensitive equality, or a wildcard that is the
                        -- whole leftmost label of the presented name, stands for
                        -- exactly one label of the host and has two labels after
                        -- it. Every entry's tag must be one of GeneralName's nine
                        -- DER identifier bytes and its length minimal and inside
                        -- the SEQUENCE; one entry that breaks either refuses the
                        -- whole GeneralNames. Line op: `webpki_san <san> <host>` →
                        -- `1`/`0`.
Spec.WebpkiName.matchCommonName : ByteArray → List UInt8 → Bool
                        -- the match of a leaf with no subjectAltName under an
                        -- anchor with CH_ANCHOR_RFC5280 (docs/decisions.md 296):
                        -- the subject Name TLV fills the bytes, every
                        -- RelativeDistinguishedName is a SET of one attribute or
                        -- more (RFC 5280 §4.1.2.4), each attribute's value fills
                        -- its SEQUENCE, exactly one attribute is of type
                        -- id-at-commonName, its value is a UTF8String,
                        -- PrintableString or IA5String, and matchDnsName accepts
                        -- it. Line op: `webpki_common_name <subject> <host>` →
                        -- `1`/`0`.
Spec.X509.parse       : Purpose → Alg → (caKey list : ByteArray) →
                        Option (ByteArray × Option Nat)
                        -- profiled chain acceptance over the RFC 9846 §4.5.1
                        -- CertificateEntry list (empty per-entry extensions):
                        -- one entry, the leaf verified directly under caKey;
                        -- or two, the leaf then the intermediate — the
                        -- intermediate verified under caKey and the leaf under
                        -- the intermediate's SPKI. Each certificate: at most
                        -- `certMax alg` bytes — 768 (p256), 1536 (rsa) or
                        -- 7808 (mldsa), mirroring x509.h's per-build
                        -- CH_X509_MAX defaults
                        -- (the C cap is overridable per build; the spec models
                        -- the defaults) — in canonical DER (X.690 §10, with
                        -- §8.19-minimal extnID subidentifiers), the RFC 5280
                        -- v3 profile with its
                        -- arm's extensions — leaf: keyUsage(digitalSignature)
                        -- + extendedKeyUsage(the purpose's one identifier:
                        -- serverAuth under `.server`, the chain a server
                        -- sends, and clientAuth under `.client`, the chain a
                        -- client sends to a server, docs/decisions.md 257);
                        -- intermediate:
                        -- keyUsage(keyCertSign) + basicConstraints(CA=TRUE,
                        -- pathLen 0), extendedKeyUsage forbidden. `some`
                        -- carries the leaf's SPKI key bytes (RSA modulus
                        -- value, or P-256 X‖Y) paired with its notBefore's
                        -- revocation-epoch number: `some (yy*336 +
                        -- (mm-1)*28 + (dd-1))` (0..16799) when the notBefore
                        -- is epoch-shaped — UTCTime, all twelve leading
                        -- characters ASCII digits, YY 00..49, MM 01..12,
                        -- DD 01..28, HHMMSS zero — and `none` in the pair for
                        -- every other valid Time shape (extraction stays
                        -- permissive; the C driver enforces the epoch rule).
                        -- The intermediate's validity digits go unread. Alg
                        -- is rsa (e = 65537, caKey = modulus bytes), p256
                        -- (caKey = X‖Y) or mldsa (caKey = the 2592-byte
                        -- ML-DSA-87 key; id-ml-dsa-87 with absent parameters
                        -- in both identifiers, a 2592-byte SPKI key, and
                        -- Spec.MlDsa.verify under the empty context over the
                        -- TBS DER itself, header included). The spec mints
                        -- no mldsa certificate; bin/diff_x509_mldsa signs
                        -- them with the C test signer. Line op:
                        -- `x509parse <alg> <cakey> <list>` →
                        -- `ok <key> <epoch>` (`-` when the notBefore is not
                        -- epoch-shaped) / `ERR x509 reject`, under
                        -- `.server`. `x509parse_client <alg> <cakey> <list>`
                        -- gives the same lines under `.client`, which
                        -- bin/diff and bin/diff_ecdsa hold
                        -- x509_verify_client_leaf to.
Spec.X509.mint        : CaKey → (serial issuer validity subject leafKey exts :
                        ByteArray) → Option ByteArray
                        -- canonical CA-signed leaf as a one-entry
                        -- CertificateEntry list; the driver supplies every
                        -- field and the CA private key (rsa n/d and a 32-byte
                        -- PSS salt, or p256 d/k), so the C parser must accept
                        -- every minted certificate. `ecdsaSigDer` is the
                        -- spec-side ECDSA-Sig-Value encoder the p256 arm signs
                        -- through. Line ops: `x509mint rsa <n> <d> <salt>
                        -- <serial> <issuer> <validity> <subject> <leafkey>
                        -- <exts>` and `x509mint p256 <d> <k> <serial> ...same
                        -- fields` → `<list>` / `FAIL`.
Spec.X509.mintChain   : (ca int : CaKey) → (serial issuer validity subject
                        leafKey leafExts intExts : ByteArray) →
                        Option ByteArray
                        -- canonical chained pair as a two-entry
                        -- CertificateEntry list: the leaf (leafExts) signed by
                        -- the intermediate key, then the intermediate — its
                        -- SPKI is int's own public key, its extensions
                        -- intExts — signed by the CA. Both certificates share
                        -- the driver-supplied serial, issuer, validity, and
                        -- subject. The C parser must accept every minted
                        -- chain whose extensions are on-profile; off-profile
                        -- intExts mint chains the profile check alone must
                        -- reject. Line ops: `x509mintchain rsa <ca_n> <ca_d>
                        -- <int_n> <int_d> <salt> <serial> <issuer> <validity>
                        -- <subject> <leafkey> <leafexts> <intexts>` and
                        -- `x509mintchain p256 <ca_d> <ca_k> <int_d> <int_k>
                        -- <serial> ...same fields` → `<list>` / `FAIL`.
Spec.X509Client.readLeaf : ByteArray → Except Refusal Leaf
                        -- x509_client_read_leaf: the CertificateEntry list of a
                        -- client's Certificate (RFC 9846 §4.5.1) framed whole,
                        -- one entry or more with no cap on their count, each a
                        -- certificate of 1 byte or more with no extensions,
                        -- and the first entry read as far as its key by
                        -- Spec.PemFiles.readSubjectKey. Gives the leaf's
                        -- SubjectPublicKeyInfo, its SHA-256 and the count of
                        -- entries, and verifies nothing. Line op:
                        -- `x509client_leaf <list>` → `ok <spki> <sha256>
                        -- <entries>` / `ERR x509client_leaf bad_certificate` /
                        -- `ERR x509client_leaf unsupported_extension`.
Spec.X509Client.readKey : ByteArray → Option (Alg × ByteArray)
                        -- x509_client_read_key: a SubjectPublicKeyInfo that
                        -- Spec.X509.readSpki reads whole as a P-256 key, or
                        -- else as an RSA key of the profile. Line op:
                        -- `x509client_key <spki>` → `ok <p256|rsa> <key>` /
                        -- `ERR x509client_key reject`.
Spec.X509Client.verify : Trust → (list : ByteArray) → Verdict
                        -- srv_client_device_verify_chain, the device arm of a
                        -- server's client authentication (docs/decisions.md
                        -- 257). readLeaf's refusal comes first. Then the first
                        -- pin that is the SHA-256 of the leaf's
                        -- SubjectPublicKeyInfo passes the leaf, whose key
                        -- readKey reads, whatever follows the leaf. With no
                        -- such pin the list passes under the CA key by
                        -- Spec.X509.parse .client, and with no CA key it is
                        -- refused. Line op: `x509client_verify <pins>
                        -- <alg|-> <cakey|-> <list>` → `pin <index> <alg> <key>
                        -- <sha256>` / `ca <alg> <key> <entries> <sha256>` /
                        -- `refused <name>`. A refusal is an answer and no
                        -- ERR: bin/diff_x509_client takes its name from the
                        -- spec and holds the C's code and alert to it, since
                        -- parse gives no alert for `chain`. It is verifyWith
                        -- readKey.
Spec.X509Client.readKeyHost : ByteArray → Option (Alg × ByteArray)
                        -- x509_client_read_key in a host server: readKey's
                        -- two keys first, then a SubjectPublicKeyInfo that
                        -- Spec.X509.readSpki reads whole as an ML-DSA-87 key
                        -- (docs/decisions.md 297). Line op:
                        -- `x509client_key_host <spki>` → `ok <p256|rsa|mldsa>
                        -- <key>` / `ERR x509client_key_host reject`.
Spec.X509Client.verifyHost : Trust → (list : ByteArray) → Verdict
                        -- srv_client_device_verify_chain in a host server:
                        -- verifyWith readKeyHost. So a pinned leaf may hold
                        -- an ML-DSA-87 key, and the CA key may be an
                        -- ML-DSA-87 key, beside the two others. A pin stays
                        -- the SHA-256 of the leaf's SubjectPublicKeyInfo.
                        -- Line op: `x509client_verify_host <pins> <alg|->
                        -- <cakey|-> <list>` → verify's replies, with `mldsa`
                        -- as an alg. bin/diff_srv_client_mldsa_host holds the
                        -- C to it.
Spec.WebpkiSpki.readSpki? : ByteArray → Option (KeyAlg × ByteArray)
                        -- TRUST=webpki SubjectPublicKeyInfo (RFC 5280 §4.1.2.7): the
                        -- AlgorithmIdentifier decoded and judged — rsaEncryption with
                        -- NULL (RFC 3279 §2.3.1), id-ecPublicKey with prime256v1 or
                        -- secp384r1 (RFC 5480 §2.1.1) — then the key: RSAPublicKey as
                        -- two DER INTEGERs, exponent 65537, modulus bit length a
                        -- multiple of 64 from 2048 to 8 * modulusMax (512, the
                        -- CH_TRUST_WEBPKI CH_RSA_MODULUS_MAX) and odd, returned as its
                        -- big-endian bytes; or 0x04 ‖ X ‖ Y, returned as X ‖ Y. Whole
                        -- TLV, exact-fill; the C reads a stream and the driver
                        -- projects. The curve check is the verifier's. Line op:
                        -- `webpki_spki <spki>` → `ok <rsa|p256|p384> <key>` /
                        -- `ERR webpki_spki reject`.
Spec.WebpkiSigalg.readSigalg? : ByteArray → Option SigAlg
                        -- the certificate signatureAlgorithm (RFC 5280 §4.1.1.2),
                        -- decoded and judged: sha256WithRSAEncryption and
                        -- sha384WithRSAEncryption with NULL (RFC 4055 §5),
                        -- ecdsa-with-SHA256 and ecdsa-with-SHA384 with no parameters
                        -- (RFC 5758 §3.2). Whole TLV. Line op: `webpki_sigalg <der>` →
                        -- `ok <rsa_sha256|rsa_sha384|ecdsa_sha256|ecdsa_sha384>` /
                        -- `ERR webpki_sigalg reject`.
Spec.WebpkiSigalg.verify : SigAlg → KeyAlg → (key tbs sig : ByteArray) → Bool
                        -- the hash the algorithm names over tlv 0x30 tbs, then RFC 8017
                        -- §8.2.2 with e = 65537 for an RSA algorithm and key, or ECDSA
                        -- over the curve's message hash — FIPS 186-4 §6.4's leftmost
                        -- min(N, outlen) bits as coordinate-length bytes — for an ECDSA
                        -- algorithm and an EC key; false for a family mismatch or a tbs
                        -- over certMax (3072, CH_WEBPKI_CERT_MAX). Line op:
                        -- `webpki_verify <name> <spki> <tbs> <sig>` → 1/0, the spki read
                        -- with readSpki? (refused → 0).
Spec.WebpkiSigalg.sign : SigAlg → Signer → (tbs : ByteArray) → Option (ByteArray × ByteArray)
                        -- the inverse the oracle mints with: (the signer's SPKI in
                        -- encodeSpki's encoding, the signature), none for a family
                        -- mismatch. Line ops: `webpki_sign <name> rsa <n> <d> <tbs>` and
                        -- `webpki_sign <name> p256|p384 <d> <k> <tbs>` → `<spki> <sig>` /
                        -- `FAIL`.
Spec.WebpkiCert.parseCertificate? : (isCa : Bool) → (cert : ByteArray) → Option Certificate
                        -- one TRUST=webpki certificate (RFC 5280 §4.1) under an arm, false
                        -- for the leaf and true for an issuer: at most certificateMax
                        -- (3072, CH_WEBPKI_CERT_MAX) bytes, exact-fill at every level;
                        -- version 3 (§4.1.2.1); a serial readSerial accepts, at most 20
                        -- value bytes (§4.1.2.2); a signature field readSigalg? accepts,
                        -- which the outer signatureAlgorithm equals byte for byte
                        -- (§4.1.1.2); issuer and subject as whole Name TLVs; a validity
                        -- of two readTime values, notBefore no later than notAfter; an
                        -- SPKI readSpki? accepts; readExtensions? at the extensions field
                        -- and nothing after it, so no unique identifier (§4.1.2.8); a BIT
                        -- STRING signature with zero unused bits and one byte or more.
                        -- `some` carries every range as an offset and a length into the
                        -- certificate, the whole SubjectPublicKeyInfo TLV among them. The
                        -- alert a refusal names is not modeled. Line op:
                        -- `webpki_cert <0|1> <cert>` → `ok <tbs off len> <issuer off len>
                        -- <subject off len> <notBefore> <notAfter> <spki off len>
                        -- <rsa|p256|p384> <key> <sigalg> <sig off len>
                        -- <san off len | - 0> <seen> <cA> <pathLen | ->` /
                        -- `ERR webpki_cert reject`.
Spec.WebpkiCert.readExtensions? : (isCa : Bool) → (b : ByteArray) → (off : Nat) →
                        Option (Extensions × Nat)
                        -- extensions [3] EXPLICIT at off (§4.1): 1 to extensionCountMax (16)
                        -- Extensions of at most extensionTlvMax (1024) bytes, §8.19-minimal
                        -- extnIDs, each read at most once — keyUsage with the arm's bit
                        -- among others (readKeyUsage, §4.2.1.3); extendedKeyUsage with
                        -- id-kp-serverAuth among its purposes on the leaf and unread on an
                        -- issuer (§4.2.1.12); basicConstraints in canonical DER, cA equal to
                        -- the arm, critical on an issuer, a pathLenConstraint only with cA
                        -- and at most 32767 (§4.2.1.9); subjectAltName recorded, unread
                        -- (§4.2.1.6) — and every other extension skipped when not critical
                        -- and refused when critical (§4.2). The leaf needs keyUsage,
                        -- extendedKeyUsage and subjectAltName, an issuer keyUsage and
                        -- basicConstraints. Driven through `webpki_cert`.
Spec.Webpki.verifyChain : Config → (list : ByteArray) → Verdict
                        -- the TRUST=webpki chain walk (docs/webpki.md, "The chain
                        -- walk") over one RFC 9846 §4.5.1 CertificateEntry list:
                        -- readEntries? frames one entry or more, each of at most
                        -- certificateMax (3072) bytes; entry 0 parses under the
                        -- leaf arm, its validity covers the clock at both ends
                        -- inclusive, and a dNSName of its subjectAltName matches the
                        -- hostname, or, for a leaf with none, its commonName; then
                        -- walkFrom consults the anchors at each depth before reading
                        -- the next entry, and reads at most chainMax (3)
                        -- certificates. When an anchor holds rfc5280
                        -- (CH_ANCHOR_RFC5280, docs/decisions.md 296), the leaf and
                        -- every issuer parse under the RFC5280 arms, and an anchor
                        -- without the flag refuses a path one of whose
                        -- certificates fails the web profile. `ok` carries the leaf's key, the count of
                        -- certificates read and the index of the first anchor that
                        -- verified the last of them. The four refusals are the four pairs
                        -- of return code and alert the C tells apart: rejected
                        -- (CH_EPROTO), expired, unauthenticated (bad_certificate) and
                        -- unknownCa. The alert itself is not modeled. Line op:
                        -- `webpki_chain <packed clock> <hostname> <anchors> <pins> <list>`
                        -- → `ok <rsa|p256|p384> <key> <path> <anchor> <1|0>` / the
                        -- refusal's name, where <anchors> is `-` or `name.spki` hex pairs
                        -- joined by commas, each after a `+` when it holds the flag and
                        -- with `.certificate` when it carries one, <pins> is `-` or hex
                        -- pins joined by commas,
                        -- and the last field is Spec.WebpkiPin.pathPinned over the path.
Spec.Webpki.walkFrom  : Config → (client rfc5280 : Bool) → (cert : ByteArray) → Certificate →
                        (rest : List ByteArray) → (read below : Nat) → (pathWeb : Bool) →
                        Step
                        -- steps 6a to 6g from one certificate: the first anchor whose
                        -- subject Name equals this certificate's issuer Name and whose
                        -- key verifies it ends the walk, `reached` with read and that
                        -- anchor's index; otherwise the next entry is read as an issuer,
                        -- checked against the clock, this certificate's issuer Name and
                        -- its own pathLenConstraint, and must verify this certificate.
                        -- pathWeb holds while every certificate read holds the web
                        -- profile. Driven through `webpki_chain`.
Spec.WebpkiPin.verifyRawKey : (pins : List ByteArray) → (list : ByteArray) → RawVerdict
                        -- an RFC 7250 RawPublicKey CertificateEntry list (RFC 9846
                        -- §4.5.1): exactly one entry of 1 to spkiMax (550,
                        -- CH_WEBPKI_SPKI_MAX) bytes with an empty extensions vector and
                        -- nothing after it, whose bytes readSpki? reads whole, and a pin
                        -- equal to their SHA-256 (RFC 7858 §4.2). The four refusals are
                        -- the pairs of return code and alert the C tells apart: rejected
                        -- (framing, bad_certificate), unsupported_extension,
                        -- unsupported_certificate and unpinned (CH_EAUTH). Line op:
                        -- `webpki_raw <pins> <list>` → `ok <rsa|p256|p384> <key>` / the
                        -- refusal's name.
Spec.WebpkiPin.pathPinned : (pins : List ByteArray) → (anchors : List Anchor) →
                        (list : ByteArray) → (path anchor : Nat) → Bool
                        -- a pin names the SubjectPublicKeyInfo of one of the first `path`
                        -- entries, each parsed under the arm the walk read it under, or
                        -- of the anchor at index `anchor`; an entry after the path does
                        -- not count. Driven through `webpki_chain` on accepted chains,
                        -- the domain webpki_pin.h's contract names.
Spec.WebpkiPin.verifyLeafPin : (pins : List ByteArray) → (list : ByteArray) → LeafVerdict
                        -- an X.509 CertificateEntry list under SPKI pins alone
                        -- (docs/decisions.md 65): readLeafEntries? frames it as
                        -- readEntries? does, with every entry
                        -- up to leafPinCertificateMax (16375, CH_WEBPKI_LEAF_PIN_CERT_MAX)
                        -- bytes in place of certificateMax; entry 0 read by
                        -- certificateKey?, at most leafPinCertificateMax bytes, only as
                        -- far as its key, the fields after the key framed as whole TLVs
                        -- that fill their containers; and a pin equal to the SHA-256 of
                        -- that SubjectPublicKeyInfo. A pin on another entry names
                        -- nothing. Every CH_EPROTO is rejected, as webpki_chain reports
                        -- them, and a miss is unpinned.
                        -- Line op: `webpki_leaf <pins> <list>` → `ok <rsa|p256|p384>
                        -- <key>` / `rejected` / `unpinned`.
Spec.Handshake.step   : (mode : Mode) → State → Msg → Option State      -- RFC 9846 §4 order of
                        -- server-to-client messages after the ClientHello; none = fatal
                        -- (unexpected_message). Msg has one constructor per line-protocol
                        -- letter (S H E C R V F N K A L); Mode is psk or pinned. `pinned`
                        -- models the raw-pin build; CA builds share the
                        -- message order but no sequence oracle covers them — the e2e
                        -- run does.
Spec.Handshake.accepts : (mode : Mode) → (msgs : List Msg) → Bool       -- fold step from start;
                        -- accept iff every message is legal and the handshake completes
                        -- (connected, optionally then close_notify). Line op:
                        -- `handshake_sequence <mode> <letters>` → 1/0, `-` for the empty sequence.
Spec.Epoch.check      : (bound stored : Nat) → (cert : Option Nat) → Bool
                        -- docs/ca.md, INV-21: handshake.c's epoch_check over one
                        -- leaf. cert is the certificate reader's epoch number —
                        -- `some e` when the notBefore is epoch-shaped
                        -- (leaf.epoch_ok set, value leaf.epoch), `none` for any
                        -- other valid date. Accepts iff
                        -- `stored ≤ e ≤ stored + bound`; the C's two refusals
                        -- differ only by alert. No line op: see "Epoch is not an
                        -- oracle" below.
Spec.Epoch.commit     : (stored : Nat) → (cert : Option Nat) → Nat
                        -- hsa_epoch_commit: raise the stored epoch to e when e is
                        -- strictly higher, else leave it. Takes no bound, because
                        -- the C function reads none.
Spec.Epoch.step       : (bound stored : Nat) → (cert : Option Nat) → Nat
                        -- one CA-mode handshake: commit only where check
                        -- accepted. That is the C's call order — epoch_check in
                        -- hsa_server_auth, hsa_epoch_commit in run after
                        -- expect_finished — and it is what bounds the result.
Spec.Epoch.storedAfter : (bound stored : Nat) → (certs : List (Option Nat)) → Nat
                        -- ch_tls.epoch after one handshake per certificate, in
                        -- order: `certs.foldl (step bound) stored`.
Spec.Epoch.acceptedCount : (bound : Nat) → Nat → List (Option Nat) → Nat
                        -- how many of those handshakes the check accepted, each
                        -- judged against the stored epoch as it stood then.
```

Shared helpers live in `Spec/Bytes.lean` (hex, BE/LE Nat coding, xor).
`Spec/Weierstrass.lean` is the curve arithmetic `Spec/P256.lean` and
`Spec/P384.lean` share: each instantiates it at its own constants and
keeps its own selftest, so the shared module has none and no line op.

A module imports the Mathlib modules it uses, and no module imports
`Mathlib` whole. `diffspec` links the object file of every module that
the spec imports. CI compiles those object files from C on each run,
because Mathlib's cache holds none. When two modules imported `Mathlib`,
that step compiled all 8,312 Mathlib modules and took 13 minutes of the
spec job.

Build with `lake build` inside `spec/`. The build depends on Mathlib:
`lakefile.toml` pins it to the tag `v4.33.0`, the release that targets
the toolchain `lean-toolchain` pins, and `lake-manifest.json` records
the commit that tag named. Run `lake exe cache get` inside `spec/` once
after clone, and again when the pin moves. It downloads Mathlib's
compiled files; without them `lake build` compiles Mathlib from source,
which takes hours, so `make` checks for the files before every `lake
build` and names the command when they are missing. CI runs the same
command in `.github/actions/fetch-mathlib`.

## Epoch is not an oracle

`Spec/Epoch.lean` breaks two rules this file states elsewhere, and
both breaks are deliberate.

It has no line op and no `selftest`. Both functions live in
`handshake_auth.c`: `epoch_check` is `static` there, so nothing
outside that translation unit can call it at all, and while
`hsa_epoch_commit` has external linkage — the state machine in
`handshake.c` calls it after the server Finished — driving it from
`test/diff_test.c` would mean building a whole `handshake_state` with
the epoch callbacks configured, not passing two numbers. So the
differential still has nothing to compare against, and a selftest
would have nothing to check. Rule 3 asks every module for a selftest
because every other module is an oracle; here an unreached one would
be dead code.

That makes the module weaker than the rest of `spec/`, and the weaker
claim is the honest one. On docs/invariants.md's check scale a Lean
theorem "reaches the C only through the differential's agreement" —
and this module has no differential. Its theorems constrain the model
and nothing else. They say what the ordering and bound rule
guarantees for a device that applies it as the model does; no run
compares that model against the C. A C change that breaks the rule —
inverting the comparison in `hsa_epoch_commit`, dropping the bound term
from `epoch_check`, or moving the commit to where a rejected
certificate reaches it — leaves `lake build` green. INV-21 lists what
does guard those on the C side: the `CH_ASSERT` on
`server_finished_ok`, `test_epoch_cfg`, and the e2e `ca-epoch-*` tests.
Reading these definitions against those two C functions is a manual
step, and the module is written for it: both functions are short, and
`check` and `commit` sit next to the C names they model.

The model also drops three things the C does, each named in the
module's own doc comment: the `cfg.epoch_load == NULL` check that turns
the feature off, the `epoch_status`/`epoch_seen` reporting, and the
rule that a commit may run only after the server Finished — that last
one is message order, which `CH_ASSERT(h->server_finished_ok)` enforces
in the C and `Spec.Handshake` models as a trace property.

## TlsWrite models the C

`Spec/TlsWrite.lean` breaks rule 1 on purpose. Its functions are
`records_fill`, `fill_across_key_update` and `ch_writable_len` of the
copy write, and `writable_len_in_place` and `seal_len_max_in_place` of the
in-place seal (`tls_write_rules.h`), written from the C with one `let`
per C local, not from an RFC. Its theorems are about that arithmetic: no sum or product
the C computes wraps a `size_t` of 15 bits or more, and the answer is at
most `cap`. Those are claims about the C's own intermediate values, which
no RFC names, so the model must compute the same values in the same
order.

Rule 1 keeps one misreading of an RFC from making both sides agree. Here
there is no RFC text to misread. The model is exact arithmetic over
`Nat`, and the C computes the same operations modulo `2^w`. The theorems
prove that every value is below `2^w`, so at every width of 15 bits or
more the two give the same answer, as long as the model's operations are
the C's. `test/diff_writable_len.h` checks that at 64 bits, in `bin/diff`
and, under `SUITE=aesgcm` at `CH_TX_PT=16384`, in `bin/diff_webpki_aes`,
so an error in the transcription fails a row. The violation
`inv38-writable-len-last-record-no-overhead` changes one sum in
`records_fill` and requires `bin/diff` to fail.

For the copy write, the model does not state what the answer means: that it is the
most plaintext `ch_write` sends in `cap` bytes. The CBMC harnesses
`writable_len` and `writable_len_suite` prove that at their bounds,
against the real `ch_write`, and `bin/unit` and
`test/key_limit_cases.h` test it. For the in-place seal it does:
`recordCount` and `sealedLen` state the bytes `ch_seal_in_place` writes,
and `writableLenInPlace_spec` and `sealLenMaxInPlace_spec` prove that each
answer is the most n whose bytes fit `cap`. That `sealedLen` counts what
`tcp_seal.c` writes rests on `proof/tcp_seal_len_max_harness.c` and the loop
tests of INV-80.

## P256WidePoint models the C

`Spec/P256WidePoint.lean` breaks rule 1 on purpose, as `Spec/TlsWrite.lean`
does. `addAffineIncomplete` is `p256_wide_point.c`'s
`p256_wide_point_add_affine_incomplete`, written from the C with one `let`
for each C statement. The claim is about that code: the Explicit-Formulas
Database's madd-1998-cmo gives `P + Q` for a finite `P` and an affine `Q`
whose x differ. No standard states those steps, so there is no RFC text to
write them from, and the C's steps are the ones that must be right.
`addAffineIncomplete_represents` proves that over every field. The C's k·G
adds windows 1 to 41 by it (docs/decisions.md 111). `windowSum` is the loop
that adds those windows, and `windowSum_represents` proves that every one of
its additions meets the condition when the digits are odd and at most 63 in
size and `G`'s order is at least `64 ^ 42`, so the loop computes the sum of
the windows' multiples of `G`.

The key exchange's routines are written the same way (docs/decisions.md
112): `toJacobian` and `fromJacobian` are the two conversions,
`doubleJacobian` is the database's dbl-1986-cc-2 and
`addJacobianIncomplete` its add-1998-cmo-2. `toJacobian_represents` and
`fromJacobian_represents` prove that the conversions keep every point,
`doubleJacobian_represents` that the doubling gives `P + P` for every point
of every curve y² = x³ - 3x + b over a field in which 2 is not zero, and
`addJacobianIncomplete_represents` that the addition gives `P + Q` for two
finite points whose x differ. `multiples` and `ladderSum` are the loops of
`p256_wide_mul` that add by it, and `multiples_represents` and
`ladderSum_represents` prove that every one of their additions meets the
condition when the digits are odd and at most 15 in size and the point's
order is at least `16 ^ 63`.

The C keeps each coordinate v as v·2^256 mod p, the Montgomery domain. There
a sum is a sum and the Montgomery product of two coordinates is their
product's, so the C computes the model's coordinates in that domain.
`test/diff_p256_wide_test.c` takes random coordinates and the ones where a
value a formula computes is zero, moves them into the domain, runs each
routine in the C, moves the answer back out and compares it with the model
over `ZMod p`, coordinate for coordinate, in `bin/diff_p256_wide`. So an
error in the transcription fails a row. The violations
`p256-wide-add-affine-incomplete-y3-adds` and
`p256-wide-add-jacobian-incomplete-y3-adds` flip the sign of a term of Y3,
and `p256-wide-from-jacobian-moves-on-x` builds the conversion's mask from X
where the C reads Z, which the points `bin/p256_equiv_test` converts leave
unnoticed; each requires `bin/diff_p256_wide` to fail.

## P256WideInverse models the C

`Spec/P256WideInverse.lean` breaks rule 1 for the same reason. `round` is
one round of `p256_wide_inverse.c`, the optimized binary GCD of Pornin's
"Optimized Binary GCD for Modular Inversion" (https://eprint.iacr.org/2020/972):
`approximation` is its approximations, `stepFactors` its 31 steps and the
four factors they leave, and the round applies the factors to `a` and `b`
over the integers and to `u` and `v` in `ZMod m`, divided by `2 ^ 31`.
`inverse` is 17 rounds. No standard states those steps, and the paper's own
argument for the bound they rest on misses a case (docs/decisions.md 115),
so the C's steps are the ones that must be right.

`run_shrinks` proves that a round's 31 steps take 31 bits off `a` and `b`
between them while `a` is not zero, when a comparison of the approximations
goes the other way from the comparison of `a` and `b` too. `round_mod`,
`round_gcd`, `round_b_odd` and `round_zero` prove what a round keeps, and
`inverse_mul_self` that 17 rounds invert every `y` coprime to an odd `m`
below `2 ^ 256`; `inverse_zero` that they send 0 to 0; and
`inverse_mul_self_p` and `inverse_mul_self_n` state the inverse at P-256's
two moduli, with each prime as a hypothesis.

`inversePublic` is `p256_wide_inverse_public`, which the verifier runs on
its public s: the same rounds, stopped at the first whose `a` is zero. A
round on a zero `a` leaves `a` zero and `v` as it was, so
`inversePublic_eq_inverse` proves that it gives `inverse`'s answer for
every `y` modulo an odd `m` (docs/decisions.md 116).

The C keeps two factors to a 64-bit word and computes the combinations on
four 64-bit words; the model keeps each factor in an integer of its own and
computes the combinations exactly. `proof/p256_wide_inverse_steps_harness.c`
and `proof/p256_wide_inverse_range_harness.c` hold the C's approximations,
steps and factors to references written as the model's moves are, for every
input, and `test/diff_p256_wide_inverse.h` compares the two entries'
answers with `inverse` and `inversePublic` at both moduli in
`bin/diff_p256_wide`. That the C's combinations compute the model's sums on
every input stays with the differential and the C's tests.

## X25519Edwards models the C

`Spec/X25519Edwards.lean` breaks rule 1 on purpose, as
`Spec/P256WidePoint.lean` does. `addEntry`, `doublePoint`, `toExtended` and
`toU` are `x25519_wide_edwards.h`'s `add_entry`, `double_point`,
`to_extended` and `to_u`, written from the C with one `let` for each C
statement (docs/decisions.md 148). The claim is about that code: the
key generation computes s B on edwards25519 and writes the u of its image on
curve25519, which is the u the ladder computes for s and 9. No standard
states those steps.

`addEntry_represents` and `doublePoint_represents` prove that the steps
compute the twisted Edwards addition law over every field in which 2 is not
zero, wherever its denominators are not zero, and `product_sq_ne_one` that
they are never zero for two points of the curve when d is not a square and
-1 is. `toMont` maps a point to the Montgomery curve, as a Weierstrass curve
of Mathlib, by u = (1 + y) / (1 - y) (RFC 7748 section 4.1), and
`toMont_add` proves that it takes a sum to the sum of the images, for every
two points. `toMont_baseMul` and `toU_baseMulExtended` carry that through
`x25519_wide_base_mul`'s loop: the u it writes is the u of the sum of the
digits times the image of B. That the digits add up to the clamped scalar is
`proof/x25519_wide_select_harness.c`'s. `Spec/X25519Ladder.lean` proves that
the ladder of `Spec/X25519.lean` computes the u of k times the image of B for
every k below 2^255, and `toU_keygen_eq_ladder` that the two write the same u
for every clamped scalar. bin/x25519_equiv_test and the differential's base
rows hold the C's two paths to the same bytes.

The C computes in radix 2^51 with redundant words, so each element is packed
to its canonical bytes on the C side. The three rows of
`test/diff_x25519_test.c` take random elements, 0 and 1 among them, and
entries `select_entry` takes from the table, run each routine in the C, and
compare it with the model over `ZMod p`, element for element, in
`bin/diff_x25519_wide`. The violations
`x25519-wide-edwards-double-f-once` and
`x25519-wide-edwards-to-u-swaps-the-sum` change one step each, and each
requires `bin/diff_x25519_wide` to fail.

## RsaIfma models the C

`Spec/RsaIfma.lean` breaks rule 1 for the same reason. `round` is `rsa_ifma.c`'s `add_round`,
the almost-Montgomery product of OpenSSL's rsaz-avx512 code in digits of 52 bits, with one
definition for each of its loops: `lowPass`, `moveDown` and `highPass`, beside the scalar
`digit_zero`. `normalize` is `normalize_digits`, and `registerStep` is one register of its second
loop, written with the C's shifts, ORs, ANDs and XOR. `product`, `publicOp` and `powerOfTwoMod`
are `almost_montgomery_product`, `rsa_ifma_public` and `rsa_mont.c`'s `power_of_two_mod`.
`signPower` is one prime's half of `rsa_ifma_sign.c`'s `rsa_ifma_sign_power_pair`: `doubled` is
`state_setup`'s doublings, `windowTable` the table it builds, `windowDigit` the digit
`table_select` reads and `windowPower` the window's steps. No standard states those steps; RFC
8017 states only what `publicOp_eq` and `signPower_eq` prove they compute.

The model holds a lane in a `Nat` where the C holds a 64-bit word, and each lane operation is the
one `test/rsa_ifma_model_lanes.h` writes from Intel's pseudocode, with the registers laid end to
end. It states nothing about the instructions themselves. `rounds_fit` and `round_fits` prove
that no lane, no `digit_zero` and no scalar sum the C computes passes its type in 128 rounds or
fewer, so the C's words hold the model's numbers on every input.

`product_lt` and `product_mul` prove that the product of `a` and `b` below `2 m` is below `2 m`
and is `a b 2 ^ (-52 n)` modulo `m`, for `m0inv` the C's `-m⁻¹ mod 2 ^ 52`, `4 m ≤ 2 ^ (52 n)` and
at most 128 digits, and `digitCount_fits` that `RSA_IFMA_DIGIT_COUNT` gives `4 m < 2 ^ (52 n)`
for every `m` below `2 ^ (64 k)`. `normalize_value` and `normalize_lt` prove that
`normalize_digits` writes the number its lanes hold modulo `2 ^ (52 count)`, in digits below
`2 ^ 52`, for lanes below `2 ^ 64`: what it drops is the carry out of the top lane. `powerOfTwoStart_lt`
and `powerOfTwoMod_eq` prove that `power_of_two_mod` starts below `m` and writes `2 ^ e mod m`,
with `times_word_mod` taken as its contract, `rem 2 ^ 64 mod m`. `publicOp_eq` proves that the
chain of products computes `base ^ 65537 mod m` for every base below `2 ^ (64 k)`.
`windowPower_eq` proves that the window raises `b` to the number its digits hold on any product
`IsAlmostMontgomery` describes, which `product_lt` and `product_mul` show the kernel's is,
`windowValue_bytes` that its digits read the exponent's bytes, and `signPower_eq` that signing's
exponentiation writes `b ^ e R mod m` for the base `b R mod m` in `rsa_mont64.c`'s domain,
`R = 2 ^ (64 k)`: the doublings move the table's first entries into the kernel's domain and the
last product moves the power back.

`test/diff_rsa_ifma_test.c`, in `bin/diff_rsa_ifma`, compares the kernel, compiled over the lane
model, with these definitions lane for lane at every word count from 32 to 64, and the signing
kernel word for word at every prime word count from 16 to 32, so an error in the transcription
fails a row. The violation `inv41-rsa-ifma-normalize-generate-from-bit-six` hands the register
above the wrong bit of the generate mask, and `inv41-rsa-ifma-sign-digit-low-half-first` reads
each byte's halves in the wrong order, and each requires `bin/diff_rsa_ifma` to fail. That the instructions write the lane model's values stays with
`bin/rsa_ifma_equiv_test`, and that `times_word_mod`'s division computes its contract stays
with the C's tests and the differential's rows of `power_of_two_mod`.

## Poly1305Ifma models the C

`Spec/Poly1305Ifma.lean` breaks rule 1 for the same reason. `multiplyAdd` is `poly1305_ifma.c`'s
`multiply_add`, its eighteen multiplications in the C's order, and `carry` is its one round of
carries, with `Sums.t0`, `Sums.t1` and `Sums.t2` the C's `t0`, `t1` and `t2`. `groupStep` is one
lane of `group_sums` and `carry`, `product` is `multiplier_product`, and `computePowers` is
`compute_powers`, statement for statement, with `select`, `selectOne` and `broadcastFirst` the
C's selects under constant masks. `blockDigits`, `digitsOfWords` and `totalsSums` are
`load_blocks` on one block, `digits_of_words` and `words_of_totals`. RFC 8439 states only the
polynomial these compute.

The model holds a digit in a `Nat` where the C holds a 64-bit lane, and each lane multiplication
is the one `test/poly1305_ifma_model_lanes.h` writes from Intel's pseudocode. It states nothing
about the instructions themselves. `groupStep_bounds` and `product_bounds` prove that from digits
within `Fits` every operand is below `2 ^ 52`, where the instruction reads all of it, and every
sum below `2 ^ 56`, so the C's lanes hold the model's numbers at every group.

`groupStep_mod` and `product_mod` prove what a group step and a product compute modulo
`2 ^ 130 - 5`, and `powers_mod` that lane `l` of the four multipliers holds the power of `r` its
blocks need. No theorem joins the eight lanes' groups into the polynomial of the whole
message: that the lanes' order and the powers add up to RFC 8439's accumulator stays with
`bin/poly1305_equiv_test`, which holds the C to `poly1305.c`'s loop.

`test/diff_poly1305_ifma_test.c`, in `bin/diff_poly1305_ifma`, compares the kernel, compiled over
the lane model, with `groupStep` and `computePowers` digit for digit, so an error in the
transcription fails a row. The violation `poly1305-ifma-last-group-powers-exchanged` hands lanes
0 to 3 the wrong power of `r`, and `bin/poly1305_equiv_test` and the differential both fail on
it. That the instructions write the lane model's values stays with `bin/poly1305_equiv_test` on
a CPU with AVX-512 IFMA.

## RsaAvx2 models the C

`Spec/RsaAvx2.lean` breaks rule 1 for the same reason. `rsa_avx2.c` adds four rows at a time to
registers of four lanes, in a window of registers that moves down one register a group, and the
model adds the same numbers to each lane in the order of the lanes: `multiplyRows` and
`squareRows` are what the rows of `a` add to a lane, `squareMultiplier` the blend of `2 a_r`, `a_r`
and nothing a square's row takes, `lower` the triangles lane by lane, `upperLane` the sum after
the last triangle with the last carry at lane `4 ⌈n / 4⌉`, and `carryPass` `product_core`'s last
loop. A lane's sum is the same natural number in either order, and the C forms none of it above
the lane's whole sum, so the model's bound on the whole sum bounds every partial one. No standard
states those steps; RFC 8017 states only what `publicOp_eq` proves they compute.

The model holds a lane in a `Nat` where the C holds a 64-bit word, and states nothing about the
instructions. `lanes_fit` proves that no lane the C sums passes `2 ^ 64` for any digit width and
count that leave space for `2 n` products of two digits and two carries below `2 ^ (64 - D)`, and
`fits_28`, `fits_27` and `multiply_fits` that the C's widths and counts leave it, so the C's words
hold the model's numbers on every input.

`squareRows_eq` proves that a square's rows put in each lane what the multiplication of `a` by
itself puts there, so the square is that multiplication (`square_eq_multiply`). `product_lt` and
`product_mul` prove that the product of `a` and `b` below `2 m` is below `2 m` and is
`a b 2 ^ (-D n)` modulo `m`, for `k0` the C's `-m⁻¹ mod 2 ^ D`, `4 m ≤ 2 ^ (D n)` and four digits
or more, and `digitCount_fits` that `RSA_AVX2_DIGIT_COUNT` gives `4 m < 2 ^ (D n)` for every `m`
below `2 ^ (64 k)`. `publicOp_eq` proves that the chain of products computes `base ^ 65537 mod m`
for every base below `2 ^ (64 k)` from any power below `2 m` that is `base 2 ^ (D n)` modulo `m`.
`baseTimesPowerOfTwoMod_spec` proves that `rsa_mont.c`'s `base_times_power_of_two_mod` writes such
a power, below `m`: the base less `m` once, `⌈e / 64⌉` steps of `times_word_mod` modeled by their
value as `Spec.RsaIfma` models them, and `divideByPowerOfTwo`, which `divideByPowerOfTwo_lt` and
`divideByPowerOfTwo_mul` prove divides by `2 ^ (64 ⌈e / 64⌉ - e)` modulo `m`. `vp1Avx2_eq` joins
the two: `rsa_vp1_cpu`'s path under `CH_CPU_AVX2` computes `base ^ 65537 mod m`.

`test/diff_rsa_avx2_test.c`, in `bin/diff_rsa_avx2`, compares the kernel, compiled over the lane
model, with these definitions digit for digit at every word count from 32 to 64, so an error in
the transcription fails a row. That the instructions write the lane model's values stays with
`bin/rsa_avx2_equiv_test`.

## X25519Adx models the C

`Spec/X25519Adx.lean` breaks rule 1 for the same reason. `x25519_adx.c` keeps an element as four
64-bit words below `2 ^ 256`, not reduced modulo `p`, and its operations add what passes `2 ^ 256`
back in at word 0 times 38. No standard states that representation: RFC 7748 states only the
values modulo `p`. The model holds the four words' value in a `Nat`, and each definition computes
what the C's loops compute, on that value: `fold` is `model_fold` and the line after it, `mul` is
`model_product` and `model_reduce`, `subtract` is one pass of the borrow loop, and `reduce` is
`adx_reduce` with its two passes of `clearTop`.

The model states nothing about the words: four words hold one value below `2 ^ 256`, and the C's
loops carry from word to word. That no word of those loops wraps is
`proof/x25519_adx_ops_harness.c`'s and `proof/x25519_adx_mul_harness.c`'s, under
`--unsigned-overflow-check`. `fold_lt` and `fold_carried` are the bounds of the fold by 38, and
`fold_carried` is what lets the C add `38` to word 0 alone. `mul_mod`, `add_mod`, `sub_mod` and
`mulA24_mod` prove each operation's value modulo `p`, and `reduce_eq` that `adx_reduce` writes
`a mod p`.

`test/diff_x25519_adx_test.c`, in `bin/diff_x25519_adx`, compares the C over
`test/x25519_adx_model.h` with these definitions on edge words and random ones, so an error in the
transcription fails a row. That the assembly writes the model's words stays with
`bin/x25519_adx_equiv_test`.

## P256Adx models the C

`Spec/P256Adx.lean` breaks rule 1 for the same reason. The Montgomery reduction of
`p256_adx_asm.h` and `test/p256_adx_model.h` is no standard's text: SEC 1 and FIPS 186 state the
field, not how four rounds add multiples of `p` word by word. The model holds the eight words'
value in a `Nat`. `round` is `model_round`: it reads word `k` and adds `u 2 ^ 32` at word `k + 1`
and `u p3` at word `k + 3`, and leaves word `k`, as the C leaves `t[k]`. `reduce` is
`model_reduce`, the four rounds and the one subtraction of `p`.

The model states nothing about the words: that no word of the C wraps, and that each round's carry
is 0 or 1, is the CBMC harnesses' (`proof/p256_adx_reduce_harness.c`,
`proof/p256_adx_mul_harness.c` and `proof/p256_adx_sqr_harness.c`). `reduce_low` and
`reduce_shift` prove that the four rounds leave the value above word 3 at `(T + p L) / 2 ^ 256`,
where `L` is the four values of `u`. `reduce_lt` and `reduce_mod` prove that for `T` below
`p 2 ^ 256` the result is below `p` and is `T / 2 ^ 256` modulo `p`, and `mulMont_lt` and
`mulMont_mod` state it for a product of two elements below `p`.

`test/diff_p256_adx_test.c`, in `bin/diff_p256_adx`, compares the C over `test/p256_adx_model.h`
with these definitions on edge elements and random ones, and the reduction alone on random eight
words below `p 2 ^ 256`, so an error in the transcription fails a row. That the assembly writes the
model's words stays with `bin/p256_adx_equiv_test`.

The same module models the arm64 field's statements, `p256_arm64_asm.h` (decision 215).
`test/p256_arm64_model.h` computes the eight words with `p256_wide_mul_row` or
`p256_wide_sqr_product` and then calls `model_reduce` itself, so `mulMont` is its model and
`mulMont_lt` and `mulMont_mod` are its theorems. `test/diff_p256_arm64_test.c`, in
`bin/diff_p256_arm64`, compares the C over that model with `mulMont` in `p256_arm64_mul` rows, and
`bin/p256_arm64_equiv_test` holds the assembly to the model.

## Where the C and the model split a check

Both sides must refuse the same messages, but they need not refuse them
in the same function. `handshake_parser.c` is a framing parser: it hands what it
read to `handshake.c`, which decides whether the handshake can go on.
The model has no layer above it, so it makes those decisions where it
reads the field. Seven checks fall on opposite sides of that line, and
`test/diff_handshake_parser.h` projects the C answer down to the model's
boundary rather than weakening the model to match the split:

| check | C decides | model decides |
| --- | --- | --- |
| ServerHello with no key_share | `hello_exchange`, on `have_share` | `parseServerHello` |
| selected_identity outside the one offered index | `hsf_accept_server_hello` (`handshake_flight.c`), on `psk_ok`, and under `TRUST=webpki` on `HSP_SEEN_PRE_SHARED_KEY` | `parseServerHello` |
| HelloRetryRequest that asks for no change: no cookie | `hsf_read_server_hello` (`handshake_flight.c`), on an absent cookie | `parseServerHello` |
| CertificateEntry carrying an unoffered extension | the trust mode's certificate parser | `parseCertificate` |
| ServerHello that ignores the offered PSK | `hsf_accept_server_hello` (`handshake_flight.c`), on `psk_ok`: a raw or ca build ends the handshake, and a `TRUST=webpki` build goes on as a full handshake (docs/decisions.md 55) | nothing — both parsers accept it; whether resumption was required sits above them |
| two-group ServerHello that selects x25519 when `ch_cfg.require_pq` kept x25519 off the hello | `hsf_accept_server_hello` (`handshake_flight.c`), against `ch_cfg.require_pq` | nothing — both parsers accept either listed group; the flag sits above them |
| ServerHello after a HelloRetryRequest whose cipher suite is not the retry's (§4.2.4) | `hsf_read_server_hello` (`handshake_flight.c`), against `handshake_state.suite`, which the retry wrote | nothing — both parsers accept any listed suite; whether a retry happened sits above them |

The first four end the handshake on both sides, with one exception:
the unoffered CertificateEntry extension is refused only in a CA-mode
build, where `x509_verify_leaf` requires empty per-entry extensions. A pinned
build never reads the entries — it hashes the certificate into the
transcript and authenticates by the signature — so §4.5.1's MUST-abort
for that extension is unenforced there. The unread extension changes
nothing the signature does not already cover, so the gap is by design;
the model refuses the extension in both builds, and the driver projects
the CA-build verdict.

One more went the other way — the model bounded the CertificateVerify
signature by the pinned key's size, which §4.5.2 does not do and
`handshake_parser.c` leaves to the verifier — and the model gave the check up
rather than the driver paper over it.

## Proven properties

The spec also carries theorems, proved in the same module as the
definition they are about and checked by `lake build`. Where the
differential run shows C-and-spec agreement on the compared domain,
these theorems say what that agreement buys: a property known of the
model, not just a matching answer. All of them quantify over every
input; none assume the RFC vectors.

```
Spec.ChaCha.xor_xor          xor k n c (xor k n c d) = d               -- keystream determinism:
                             -- decryption is encryption (RFC 8439 §2.4)
Spec.Aead.open?_seal         open? of seal's ct (first |pt| bytes) and tag (last 16)
                             -- returns `some pt` for all key/nonce/aad/pt
Spec.Aead.open?_ne_tag       tag ≠ recomputed Poly1305 tag → open? = none
                             -- (needs Spec.Bytes.bytesToHex_inj: open? compares hex)
Spec.Record.aeadOpen_seal    splitting Record.seal's output at 5 and 5+|pt|+1 and
                             -- AEAD-opening with the §7.3 key/iv and §5.3 nonce returns
                             -- `some (pt ++ [ctype])`. `open?_seal` states the same
                             -- round trip at the record layer, where deprotection
                             -- now lives; this one remains as its AEAD-layer step.
Spec.Hkdf.expand_size        (expand prk info len).size = len          -- RFC 5869 §2.3 "first
Spec.Hkdf.expandLabel_size   (expandLabel s l c len).size = len        -- L octets of T"
Spec.Sha256.sha256_size      (sha256 msg).size = 32
Spec.Sha3.sha3_256_size      (sha3_256 msg).size = 32                  -- FIPS 202 §6.1-6.2
Spec.Sha3.sha3_512_size      (sha3_512 msg).size = 64
Spec.Sha3.shake128_size      (shake128 msg outLen).size = outLen
Spec.Sha3.shake256_size      (shake256 msg outLen).size = outLen
Spec.Sha3.absorb_size        (absorb rate padded).size = 200           -- the state string
Spec.Sha3.squeeze_size       (squeeze rate state outLen).size = outLen -- at a real rate
Spec.Sha3.pad_blocks         (pad rate domain msg).size % rate = 0     -- §B.2 pad10*1
Spec.Sha3.pad_prefix         padding keeps the message as a prefix
Spec.MlKem.keygen_ek_size    (keygen d z P).1.size = 384 * P.k + 32    -- FIPS 203 §6.1 key sizes
Spec.MlKem.keygen_dk_size    z.size = 32 → (keygen d z P).2.size = 768 * P.k + 96
Spec.MlKem.encaps_ct_size    encaps ek m P = some (ct, ss) →           -- §6.2
                             -- ct.size = P.k * (32 * P.du) + 32 * P.dv
Spec.MlKem.decaps_size       (decaps dk ct P).size = 32                -- §6.3, both the normal
                             -- and the implicit-reject branch
Spec.MlKem.sizes_768         ek 1184, dk 2400, ct 1088 at ml768        -- FIPS 203 Table 3
Spec.MlKem.sizes_1024        ek 1568, dk 3168, ct 1568 at ml1024
Spec.MlKem.byteEncode_size   (byteEncode F d).size = 32 * d            -- §4.2.1 ByteEncode_d,
Spec.MlKem.encodeVec_size    (encodeVec n v d).size = n * (32 * d)     -- and over an n-vector
Spec.XWing.combiner_size     (combiner ssM ssX ctX pkX).size = 32      -- §5.1
Spec.XWing.decaps_size       decaps sk ct = some ss → ss.size = 32
Spec.MlDsa.sizes_87          pkLen = 2592 ∧ sigLen = 4627              -- FIPS 204 Table 2
Spec.MlDsa.verify_false_of_pk_size     pk.size ≠ pkLen → verify … = false
Spec.MlDsa.verify_false_of_long_context  255 < ctx.size → verify … = false  -- Algorithm 3 step 1
Spec.MlDsa.challenge_of_verify  verify pk msg ctx sig = true → the challenge
                             -- recomputed from pk, mu and sig is some c with
                             -- c = sig's first 64 bytes (soundness of the compare)
Spec.MlDsa.useHint_lt        useHint h r < 16                          -- Algorithm 40, m = 16
Spec.MlDsa.w1Encode_size     (w1Encode w1).size = 128                  -- Algorithm 28, one row
Spec.MlDsa.skLen_87          skLen = 4896                              -- FIPS 204 Table 2
Spec.MlDsa.sign_none_of_long_context  255 < ctx.size → sign … = none   -- Algorithm 2 step 1
Spec.MlDsa.sign_none_of_sk_size       sk.size ≠ skLen → sign … = none
Spec.MlDsa.power2Round_spec  r < q → r = r1 * 2^13 + r0 ∧ -4096 < r0 ≤ 4096  -- Algorithm 35
Spec.MlDsa.packBits_size     (packBits v w).size = 32 * w              -- Algorithm 16
Spec.Drbg.next_key_eq_block  the next key is the counter-0 ChaCha20 block under the
                             -- current key, so key advance does not depend on how many
                             -- output bytes the request asked for (next_key_indep)
Spec.Drbg.next_key_out_disjoint
                             -- the next key comes from keystream bytes 0..31 and the
                             -- output from 32 onward: no output byte is a key byte,
                             -- which is what fast key erasure rests on
Spec.Drbg.next_out_prefix    a shorter request is a prefix of a longer one under the
                             -- same key: every request is cut from one stream
Spec.Drbg.seedKey_size       every seed, of any length, installs a key of the 32 bytes
                             -- next draws under
Spec.Pem.decode?_encode      armour then decode is the identity: for non-empty der
                             -- within derMax whose armoured text fits pemMax,
                             -- decode? derMax (encode w der) = some der at EVERY
                             -- line width w — the decoder accepts all of the
                             -- encoder's range, independent of the C
Spec.Pem.b64Value?_table     b64Value? of the i-th RFC 4648 §4 alphabet character
                             -- is some i, all 64 — the table is the RFC's, not
                             -- a transcription of pem.c's compares
Spec.Pem.decode?_size        decode? derMax input = some d → d.size ≤ derMax
Spec.Pem.decode?_sound       an accepted input has the RFC 7468 frame: the text is
                             -- beginLine, one line terminator, a dash-free body, endLine,
                             -- and a tail of line terminators only — and the body's
                             -- base64, CR and LF removed, is the returned DER
Spec.Pem.encode_fits         (encode w der).size ≤ pemMax derMax for der.size ≤ derMax
                             -- at every width w ≥ 4; encode_fits_zero adds width 0, the
                             -- single-line form — decode?_encode's fits-the-cap
                             -- hypothesis, discharged
Spec.Pem.b64Decode?_isSome_iff
                             -- base64 decode succeeds exactly on the texts B64Grammar
                             -- admits: a non-empty alphabet body plus at most two
                             -- trailing pads, length a multiple of four counting pads,
                             -- and 4 ^ npad dividing the last body value — RFC 4648
                             -- §4 with §3.5's canonical padding, as an iff
Spec.X509Ca.isCaTrue_iff     isCaTrue accepts exactly tlv 0x30 caTrue, alone or
                             -- followed by one INTEGER TLV filling the SEQUENCE
                             -- (any pathLenConstraint content bytes, empty or non-minimal included, unread) — the two
                             -- anchor encodings and nothing else
Spec.Pem.b64Value?_inv       a byte that decodes to v IS the v-th alphabet
                             -- character — with b64Value?_table, the accepted
                             -- alphabet is pinned in both directions
Spec.Pem.b64Value?_lt        b64Value? c = some v → v < 64
Spec.PemBlocks.decode?_eq_decodeOne?
                             decode? derMax = decodeOne? on the CERTIFICATE label at
                             -- pemMax derMax: every Spec.Pem theorem of decode?
                             -- holds of the four-label reader's certificate arm
Spec.PemBlocks.readCertificates?_bounds
                             an accepted run holds one block or more, at most
                             -- derCap bytes of DER together
Spec.PemBlocks.skipText_ended_clear
                             the text a bundle skips to its end holds
                             -- "-----BEGIN " at no byte
Spec.PemBlocks.skipText_block_clear
                             a bundle's block opens at the start of a line where
                             -- "-----BEGIN " starts, and "-----BEGIN " starts at
                             -- no byte before it
Spec.PemBlocks.readBlock?_begins
                             a block of a label reads only where that label's
                             -- BEGIN line starts
Spec.PemBlocks.readCertificates?_begins
                             in a bundle that the run accepts, "-----BEGIN "
                             -- starts only at the start of a line, and
                             -- CERTIFICATE's BEGIN line starts there: a BEGIN
                             -- line of another label refuses the bundle
Spec.PemFiles.keyFromPem?_sound
                             an accepted key's point is pubKey? of its scalar, so
                             -- the scalar is in 1 to n - 1, and the leaf's
                             -- SubjectPublicKeyInfo is P-256's with that point
Spec.PemFiles.keyAlone?_sound
                             a key read with no leaf has the point pubKey? of its
                             -- scalar, so the scalar is in 1 to n - 1
Spec.PemFiles.keyFromPem?_alone
                             a key that a leaf accepts reads with no leaf too,
                             -- to the same scalar and point
Spec.PemFiles.chainFromPem?_bounds
                             an accepted chain holds 1 to chainMax certificates,
                             -- and 255 at most, of at most derLen bytes together,
                             -- each of which readSubjectKey reads
Spec.PemFiles.anchorsFromPem?_bounds
                             an accepted bundle holds 1 to anchorMax roots
Spec.PemFiles.anchorsFromPem?_begins
                             readCertificates?_begins for the bundle call: in an
                             -- accepted bundle, "-----BEGIN " starts only at the
                             -- start of a line, and CERTIFICATE's BEGIN line
                             -- starts there
Spec.PemFiles.chainFromPem?_begins
                             the same for the chain call (decision 170)
Spec.X509Ca.readCertificate_frames
                             an accepted certificate is exactly SEQUENCE(TBS,
                             -- sigAlg, BIT STRING) with the unused-bits octet
                             -- zero and a nonempty signature — trailing bytes
                             -- and inter-TLV junk are build failures
Spec.X509Ca.caKey?_p256_size caKey? .p256 = some k → k.size = 64
Spec.X509Ca.caKey?_rsa_size  caKey? .rsa = some k → 256 ≤ k.size ≤ 384, 8 | k.size
Spec.X509Ca.caKey?_mldsa_size caKey? .mldsa = some k → k.size = 2592
                             -- both tighten what proof/x509ca_harness.c asserts
                             -- of the C entry (the harness holds 0 < len <= max)
Spec.Weierstrass, the curve arithmetic P256 and P384 instantiate, over any
  curve y² = x³ - 3x + b; every theorem about the curve takes `Fact p.Prime`
  and `2 < p` as hypotheses (`weierstrass` is Mathlib's WeierstrassCurve over
  ZMod p with a₄ = -3, a₆ = b; `ofPoint` reads a Mathlib point back as the
  reduced Nat pair):
  powMod_eq                    powMod b e m = b ^ e % m, with no hypothesis on m
  inv_cast                     ((inv x m : ℕ) : ZMod m) = (x : ZMod m)⁻¹ for x ≢ 0,
                               -- m prime — Fermat's little theorem
  inv_mul                      x * inv x m % m = 1 for x % m ≠ 0, m prime
  Curve.onCurve_iff            onCurve x y = true ↔ weierstrass.Equation x y for x y < p
  Curve.add_ofPoint            add (ofPoint P) (ofPoint Q) = ofPoint (P + Q): the affine
                               -- group law is Mathlib's, the P + (-P) = O test and
                               -- the tangent case included (SEC 1 v2 §2.2.1)
  Curve.onCurve_add            closure: on-curve inputs whose sum is affine give an
                               -- on-curve result, when 4a³ + 27b² ≢ 0 (mod p)
  Curve.smul_ofPoint           smul k (ofPoint P) = ofPoint (k • P): double-and-add
                               -- is Mathlib's nsmul
  Curve.ecdsaVerify_ecdsaSign  ecdsaSign d k z = some (r, s) → pubKey? d = some pub →
                               -- ecdsaVerify pub hash r s = true, for a hash of
                               -- coordLen bytes with z its integer, under n prime,
                               -- n • G = 0, G on the curve and p < 2^(8·coordLen).
                               -- Completeness, not soundness: it says the oracle's
                               -- signatures are ones the C must accept
Spec.P256 and Spec.P384 restate seven of these (all but inv_cast) at their
  own constants, under the same names: powMod_eq, inv_mul, onCurve_iff,
  add_ofPoint, onCurve_add, smul_ofPoint, ecdsaVerify_ecdsaSign. `decide`
  discharges `2 < p`, the discriminant, `G` on the curve and
  `p < 2^(8·coordLen)`; `Fact p.Prime`, `Fact n.Prime` and `n • basePoint = 0`
  stay hypotheses, because no tactic certifies a 256- or 384-bit prime
Spec.P256WidePoint, the incomplete additions, the Jacobian doubling and the two
  conversions of p256_wide_point.c (above, "P256WidePoint models the C"), and the
  loops of p256_wide_mul.c that add by the incomplete additions; `Represents b a P`
  says the homogeneous coordinates `a` hold the point P of y² = x³ - 3x + b, the
  point at infinity as (0 : Y : 0) with Y ≠ 0, and `RepresentsJacobian b a P` the
  same in Jacobian coordinates, the point at infinity as any (X : Y : 0):
  addAffineIncomplete_represents
                               Represents b a (some x₁ y₁) → x₁ ≠ x₂ →
                               -- Represents b (addAffineIncomplete a ⟨x₂, y₂⟩)
                               -- (some x₁ y₁ + some x₂ y₂), over every field, every b
  windowSum_represents         every digit odd and at most 63 in size → entry j is
                               -- (d j * 64 ^ j) • G → 1 ≤ i → 64 ^ i ≤ addOrderOf G →
                               -- Represents b (windowSum entry i)
                               -- ((∑ j < i, d j * 64 ^ j) • G)
  windowSum_represents_p256    the same at P-256 for i from 1 to 42, under Fact p.Prime,
                               -- Fact n.Prime and n • G = 0, which make n G's order;
                               -- `decide` discharges 64 ^ 42 ≤ n
  toJacobian_represents        Represents b a P → RepresentsJacobian b (toJacobian a) P,
                               -- every point, over every field
  fromJacobian_represents      RepresentsJacobian b a P → Represents b (fromJacobian a) P,
                               -- every point, over every field
  doubleJacobian_represents    2 ≠ 0 → RepresentsJacobian b a P →
                               -- RepresentsJacobian b (doubleJacobian a) (P + P): every
                               -- point, the point at infinity and a point with y = 0
                               -- among them
  addJacobianIncomplete_represents
                               RepresentsJacobian b a (some x₁ y₁) →
                               -- RepresentsJacobian b c (some x₂ y₂) → x₁ ≠ x₂ →
                               -- RepresentsJacobian b (addJacobianIncomplete a c)
                               -- (some x₁ y₁ + some x₂ y₂), over every field, every b
  multiples_represents         2 ≠ 0 → RepresentsJacobian b a P → 16 ≤ addOrderOf P →
                               -- j ≤ 7 → RepresentsJacobian b (multiples a j)
                               -- ((2 j + 1) • P)
  ladderSum_represents         2 ≠ 0 → every digit odd and at most 15 in size → entry j
                               -- holds e j • P → 16 ^ (m + 1) ≤ addOrderOf P →
                               -- RepresentsJacobian b (ladderSum entry m)
                               -- (ladderScalar e m • P)
  multiples_represents_p256, ladderSum_represents_p256
                               the same at P-256 for every finite P and, for the second,
                               -- m up to 62, under Fact p.Prime, Fact n.Prime and
                               -- n • P = 0, which make n P's order; `decide` discharges
                               -- 2 ≠ 0 mod p, 16 ≤ n and 16 ^ 63 ≤ n
  multiples_z_eq_zero, ladderSum_z_eq_zero
                               a Z of zero stays zero through both loops, over any
                               -- commutative ring: from the point at infinity, every
                               -- multiple and every sum is the point at infinity
Spec.X25519Edwards, the key generation of x25519_wide_edwards.h (above,
  "X25519Edwards models the C"); `Represents a p` says the extended point `a`
  holds the affine point `p`, and `c : Params F` carries d, 2 ≠ 0, d not a
  square and -1 a square:
  addEntry_represents          2 ≠ 0 → a holds p → 1 ± d x1 x2 y1 y2 ≠ 0 → the
                               -- addition of q's entry holds edAdd d p q
  doublePoint_represents       a holds p → p on the curve → 1 ± d x² y² ≠ 0 → the
                               -- doubling holds edAdd d p p
  product_sq_ne_one            2 ≠ 0 → d not a square → -1 a square → two points of
                               -- the curve → (d x1 x2 y1 y2)² ≠ 1: the law is complete
  neg_of_sum_zero              a sum that is the identity is a point and its negative
  toMont_add                   toMont (P + Q) = toMont P + toMont Q, every P and Q
  toMont_neg, toMont_nsmul, toMont_zsmul
                               the map takes negatives and multiples to the same
  toMont_baseMul               toMont (baseMul B e) = (∑ j < 64, e j 16 ^ j) • toMont B
  baseMulExtended_represents   the loop in extended coordinates holds baseMul's point
  toU_baseMulExtended          (baseMul B e).x ≠ 0 → the u the loop writes is montU of
                               -- (∑ j < 64, e j 16 ^ j) • toMont B
Spec.P256WideInverse, the rounds of p256_wide_inverse.c (above, "P256WideInverse
  models the C"); `start a b` is the steps' state at the start of a round on `a`
  and `b`, and `pairStep^[t]` the exact values after `t` steps:
  approximation_error          64 < n → |x - 2 ^ (n - 64) * approximation n x| <
                               -- 2 ^ (n - 33): an approximation's top bits are close
                               -- to the value's, for every x
  run_shrinks                  b odd → after 31 steps the first exact value is 0, or
                               -- the two have lost 31 bits between them:
                               -- len X + len Y + 31 ≤ a.size + b.size
  factors_represent            b odd → t ≤ 31 → 2 ^ t times the exact values after t
                               -- steps is a f0 + b g0 and a f1 + b g1 for the factors
                               -- the steps leave: the C's division is exact
  round_b_odd, round_gcd, round_shrinks, round_zero
                               a round keeps b odd and gcd a b, takes 31 bits off a
                               -- and b unless a reaches 0, and keeps a zero a zero
  round_mod                    m odd → a = u y and b = v y in ZMod m before a round →
                               -- the same after it
  rounds_keep                  all five, over k rounds from (y, m, 1, 0)
  inverse_mul_self             m odd → m < 2 ^ 256 → y < m → Nat.Coprime y m →
                               -- inverse m y * y = 1
  inverse_zero                 inverse m 0 = 0, every m
  inversePublic_eq_inverse     m odd → inversePublic m y = inverse m y, every y: the
                               -- rounds stopped at the first zero a give the same v
  inverse_mul_self_p, inverse_mul_self_n
                               the same at P-256's p and n for every y from 1 to the
                               -- modulus less one, under Fact p.Prime and Fact n.Prime
Spec.RsaIfma, the kernel of rsa_ifma.c and rsa_mont.c's power_of_two_mod (above, "RsaIfma
  models the C"); `value count lanes` is the number `count` lanes hold, 52 bits apart:
  digitCount_fits              m < 2 ^ (64 k) → 4 m < 2 ^ (52 digitCount k)
  rounds_fit                   a 0, m 0 and every b i below 2 ^ 52 → i ≤ 128 → after i rounds
                               -- every lane is at most 2 ^ 61 and digit_zero below 2 ^ 62
  round_fits                   the same digits → i < 128 → round i's scalar sum stays below
                               -- 2 ^ 106 and every lane after its low pass below 2 ^ 62
  normalize_lt                 normalize lanes j < 2 ^ 52, for every lane j
  normalize_value              every lane below count under 2 ^ 64 → value count (normalize
                               -- lanes) = value count lanes % 2 ^ (52 count)
  product_lt, product_mul      (m0inv m + 1) % 2 ^ 52 = 0 → 4 m ≤ 2 ^ (52 n) → n ≤ 128 →
                               -- a < 2 m → b < 2 m → the product is below 2 m, and it times
                               -- 2 ^ (52 n) is a b in ZMod m
  powerOfTwoStart_lt           m odd → 2 ^ (64 k - 1) ≤ m → 1 ≤ k → the start is below m
  powerOfTwoMod_eq             the same → 64 (k - 1) ≤ e → powerOfTwoMod m k e = 2 ^ e % m
  publicOp_eq                  (m0inv m + 1) % 2 ^ 52 = 0 → 2 ^ (64 k - 1) ≤ m < 2 ^ (64 k) →
                               -- digitCount k ≤ 128 → base < 2 ^ (64 k) → publicOp k m0inv m base
                               -- (2 ^ (104 digitCount k) % m) = base ^ 65537 % m
  windowValue_bytes            every byte of e below 256 → the window's 2 |e| digits hold the
                               -- number e's bytes hold
  windowPower_eq               IsAlmostMontgomery m w multiply → w a unit → first and one below
                               -- 2 m, first = w and one = b w in ZMod m → the window over j
                               -- digits is below 2 m and is b ^ windowValue e j * w
  signPower_eq                 (m0inv m + 1) % 2 ^ 52 = 0 → m < 2 ^ (64 k) → digitCount k ≤ 128
                               -- → every byte of e below 256 → signPower k m0inv m
                               -- (2 ^ (64 k) % m) (b 2 ^ (64 k) % m) e = b ^ bytesValue e
                               -- 2 ^ (64 k) % m
Spec.Poly1305Ifma, the kernel of poly1305_ifma.c (above, "Poly1305Ifma models the C"); `Fits`
  is digits 0 and 1 below 2 ^ 44 + 2 ^ 17 and digit 2 below 2 ^ 42 + 2 ^ 17, and `BlockFits` the
  digits load_blocks writes:
  multiplyAdd_value            every operand below 2 ^ 52 → the six sums grow by productValue
  productValue_mod             productValue a (complete r) = a r in ZMod (2 ^ 130 - 5)
  carry_mod                    carry s = s in ZMod (2 ^ 130 - 5)
  multiplyAdd_le               bounds on the operands → bounds on each of the six sums
  carry_fits                   sums that fit → t0, t1 and t2 below 2 ^ 56, and Fits (carry s)
  groupStep_bounds             Fits h → BlockFits first and second → Fits x and y → every
                               -- operand below 2 ^ 52, the sums fit, t0 to t2 below 2 ^ 56,
                               -- and Fits of the result
  groupStep_mod                the same → the result is (h + first) x + second y in ZMod
  product_bounds, product_mod  Fits a → Fits b → the same of multiplier_product, and a b
  blockDigits_value            low < 2 ^ 64 → the digits hold low + 2 ^ 64 high + 2 ^ 128
  blockDigits_fits             high < 2 ^ 64 → BlockFits
  digitsOfWords_value          the digits hold w0 + 2 ^ 26 w1 + ... + 2 ^ 104 w4
  digitsOfWords_fits           every word at most 2 ^ 26 → Fits
  totals_value, totals_lt      words_of_totals keeps t0 + 2 ^ 44 t1 + 2 ^ 88 t2, and from
                               -- totals below 2 ^ 48 writes sums below 2 ^ 60
  powers_mod                   Fits r → lane l of last_first and last_second holds
                               -- r ^ (16 - blockOf l) and r ^ (8 - blockOf l), every lane of
                               -- by_16 and by_8 r ^ 16 and r ^ 8, and each fits
Spec.RsaAvx2, the kernel of rsa_avx2.c (above, "RsaAvx2 models the C"); `value D count lanes` is
  the number `count` lanes hold, D bits apart:
  squareRows_eq                squareRows a p = multiplyRows a a p, for every a and lane p
  square_eq_multiply           square D n k0 a m = multiply D n k0 a a m
  digitCount_fits              m < 2 ^ (64 k) → 4 m < 2 ^ (digitBits k digitCount k)
  lanes_fit                    D ≤ 32 → 2 n (2 ^ D - 1) ^ 2 + 2 2 ^ (64 - D) ≤ 2 ^ 64 → every
                               -- rows p ≤ n (2 ^ D - 1) ^ 2 → every m j < 2 ^ D → every
                               -- triangle's x and every sum of the last loop is below 2 ^ 64
  multiplyRows_le              a multiplication's rows of digits hold at most n products of two
                               -- digits at every lane
  fits_28, fits_27             n ≤ 110 at 28 bits, and n ≤ 152 at 27, leave lanes_fit's space
  multiply_fits                k ≤ 64 → no lane of the multiplication passes 2 ^ 64 at the C's
                               -- digit width and count, for any digits of a, b and m
  product_lt, product_mul      (k0 m + 1) % 2 ^ D = 0 → 4 m ≤ 2 ^ (D n) → 4 ≤ n → a < 2 m →
                               -- b < 2 m → the product is below 2 m, and it times 2 ^ (D n)
                               -- is a b in ZMod m
  publicOp_eq                  (k0 m + 1) % 2 ^ digitBits k = 0 → 2 ^ (64 k - 1) ≤ m <
                               -- 2 ^ (64 k) → 2 ≤ k → base < 2 ^ (64 k) → publicOp k k0 m
                               -- base (2 ^ (2 digitBits k digitCount k) % m) = base ^ 65537 % m
Spec.X25519Adx, the field of x25519_adx.c (above, "X25519Adx models the C"):
  fold_lt                      r < 2 ^ 256 → 38 (c + 1) ≤ 2 ^ 256 → fold r c < 2 ^ 256
  fold_carried                 r < 2 ^ 256 → 2 ^ 256 ≤ r + 38 c → fold r c < 38 (c + 1): the add
                               -- of 38 to word 0 carries out of no word
  fold_mod                     fold r c % p = (r + 38 c) % p
  mul_lt, mul_mod              a, b < 2 ^ 256 → mul a b < 2 ^ 256; mul a b % p = a b % p
  add_lt, add_mod              a, b < 2 ^ 256 → add a b < 2 ^ 256; add a b % p = (a + b) % p
  sub_lt, sub_mod              a, b < 2 ^ 256 → sub a b < 2 ^ 256 and (sub a b + b) % p = a % p
  mulA24_lt, mulA24_mod        a < 2 ^ 256 → mulA24 a < 2 ^ 256; mulA24 a % p = 121666 a % p
  clearTop_lt, clearTop_mod    a < 2 ^ 256 → clearTop a < 2 ^ 255 + 19; it keeps a % p
  reduce_eq                    a < 2 ^ 256 → reduce a = a % p
Spec.P256Adx, the reduction of p256_adx_asm.h (above, "P256Adx models the C"):
  round_add, round_mod         round k t = t + u (p + 1) 2 ^ (64 k), and it changes no word up to k
  reduce_low, reduce_value     after the four rounds the low four words spell low t, and the value
                               -- is t + (p + 1) low t
  reduce_shift                 the value above the low four words times 2 ^ 256 is t + p low t
  reduce_lt                    t < p 2 ^ 256 → reduce t < p
  reduce_mod                   reduce t 2 ^ 256 % p = t % p
  mulMont_lt, mulMont_mod      a, b < p → mulMont a b < p; mulMont a b 2 ^ 256 % p = a b % p
Spec.WebpkiTime.packSeconds_mono
                             a ≤ b → packSeconds a ≤ packSeconds b: the packed clock
                             -- keeps the order of clocks, which is what lets
                             -- notBefore <= now <= notAfter compare packed numbers
Spec.WebpkiTime.readTime_range
                             readTime b off = some (p, end) →
                             -- 19500101000000 ≤ p ≤ 99991231235959: an accepted Time
                             -- packs inside the range the clamped clock stays in
Spec.WebpkiName.hostnameOk_length
                             hostnameOk h → 1 ≤ h.length ≤ 253, the CBMC bound
Spec.WebpkiName.hostnameOk_no_nul
Spec.WebpkiName.hostnameOk_no_star
                             hostnameOk h → 0 ∉ h, and '*' ∉ h: an accepted reference
                             -- name holds neither byte
Spec.WebpkiName.hostnameOk_label_edges
                             hostnameOk h → label ∈ h.splitOn dot → the label's first
                             -- and last bytes, when it has them, are letters or
                             -- digits: no label starts or ends with '-'
Spec.WebpkiName.matchDnsName_mem
                             every byte of a matching presented name is a byte of the
                             -- reference name up to case, or one of the two bytes of
                             -- the wildcard label "*."
Spec.WebpkiName.matchDnsName_no_nul
                             against an accepted reference name, a matching presented
                             -- name holds no NUL
Spec.WebpkiName.matchDnsName_star
                             against an accepted reference name, the only '*' a matching
                             -- presented name can hold is its leading wildcard label:
                             -- the name is "*." then a suffix with no '*'
Spec.WebpkiName.generalNames?_tags
                             generalNames? b = some es → every entry's tag is in
                             -- generalNameTags: a universal tag, a number above 8, the
                             -- wrong constructed bit or the high-tag-number form
                             -- refuses the GeneralNames instead of being skipped
Spec.WebpkiName.matchSan_sound
                             a match is a dNSName entry of a well-formed GeneralNames
                             -- that matchDnsName accepts — no other GeneralName type,
                             -- no fallback to the subject common name
Spec.WebpkiName.matchCommonName_sound
                             a commonName match is the one commonName of a well-formed
                             -- Name, of a string type, that matchDnsName accepts
Spec.WebpkiSpki.readSpki?_rsa_key
                             an accepted RSA key is 256..512 bytes in multiples of 8,
                             -- 2^(8·size − 1) ≤ its value, and its value is odd: the byte
                             -- form of the check rsa_pkcs1_verify applies
Spec.WebpkiSpki.readSpki?_p256_size   an accepted P-256 key is 64 bytes
Spec.WebpkiSpki.readSpki?_p384_size   an accepted P-384 key is 96 bytes
Spec.WebpkiSigalg.readSigalg?_iff
                             readSigalg? b = some a ↔ b = encode a: the decoding reader
                             -- accepts exactly the four encodings the C byte-compares, and
                             -- each names one algorithm
Spec.WebpkiSigalg.curveHash_p256_sha384
                             a 48-byte digest's P-256 message hash is its first 32 bytes
                             -- — the bytes the C's p256_ecdsa_verify reads from the digest
Spec.WebpkiSigalg.curveHash_p384_sha256
                             a 32-byte digest's P-384 message hash is 16 zero bytes then
                             -- the digest — the bytes the C builds
Spec.WebpkiSigalg.curveHash_whole
                             a digest as long as the order is used whole
Spec.WebpkiSigalg.bytesToNatBE_append
                             bytesToNatBE (hi ++ lo) = bytesToNatBE hi * 256 ^ lo.size +
                             -- bytesToNatBE lo: big-endian decoding of a concatenation,
                             -- which curveHash_p256_sha384 and
                             -- bytesToNatBE_zeroPad_append use
Spec.WebpkiSigalg.bytesToNatBE_zeroPad_append
                             zero bytes on the left keep a big-endian value
Spec.WebpkiSigalg.verify_tbs_cap, verify_rsa_sigalg_ec_key, verify_ecdsa_sigalg_rsa_key
                             a tbs over certMax, an RSA algorithm under an EC key and an
                             -- ECDSA algorithm under an RSA key all verify false
Spec.WebpkiCert.parseCertificate?_frames
                             an accepted certificate is exactly tlv 0x30 (tlv 0x30 tbs ++
                             -- encode sigAlg ++ tlv 0x03 sig), where tbs is the input's
                             -- bytes at the recorded range, which lies inside the input,
                             -- sigAlg is the recorded algorithm, and sig holds a zero
                             -- unused-bits octet and a signature byte after it
Spec.WebpkiCert.readExtensions?_subjectAltName, parseCertificate?_subjectAltName
                             the recorded subjectAltName range lies inside the extensions
                             -- field, and so inside the certificate's TBS content
Spec.WebpkiCert.readExtensions?_complete, parseCertificate?_complete
                             under the web arms, the leaf saw keyUsage, extendedKeyUsage
                             -- and subjectAltName, with cA false; an issuer saw keyUsage
                             -- and basicConstraints, with cA true
Spec.WebpkiCert.readExtensions?_complete_rfc5280, parseCertificate?_complete_rfc5280
                             under the RFC5280 arms, cA is the arm's, and an issuer saw
                             -- basicConstraints (RFC 5280 §6.1.4 (k))
Spec.WebpkiCert.parseCertificate?_spki
                             the recorded SubjectPublicKeyInfo range lies inside the TBS
                             -- content and reads back through readSpki? as the recorded
                             -- key, so the bytes an SPKI pin hashes are the key's own
Spec.Webpki.anchorIndex?_verifies
                             the anchor index a walk reports names an anchor that names
                             -- the issuer and verifies the certificate, and no anchor
                             -- before it does
Spec.Webpki.anchorRefusal?_web
                             an anchor without rfc5280 admits no path one of whose
                             -- certificates fails the web profile (docs/decisions.md 296)
Spec.Webpki.walkFrom_reached, verifyChain_ok
                             an accepted chain has a verified signature path to an
                             -- anchor: HasPath holds from the leaf, so every step of
                             -- the path parsed under the issuer arm, covered the clock,
                             -- was named by the certificate below it, stayed inside its
                             -- own pathLenConstraint and verified that certificate,
                             -- and the path ends at the anchor anchorIndex? names, at
                             -- the index and after the count of certificates the
                             -- verdict reports. The key the verdict carries is the
                             -- leaf's own, the leaf's validity covered the clock, and a
                             -- dNSName of the leaf's subjectAltName, or the commonName of
                             -- a leaf with none, matched cfg.hostname
Spec.WebpkiPin.verifyRawKey_ok
                             an accepted raw public key list is one entry of 1 to
                             -- spkiMax bytes and nothing after it, whose bytes readSpki?
                             -- reads whole as the returned key and whose SHA-256 is one
                             -- of the pins
Spec.WebpkiPin.verifyLeafPin_ok
                             an accepted chain under pins alone frames as
                             -- readLeafEntries? frames it, and one of the pins is the
                             -- SHA-256 of the SubjectPublicKeyInfo certificateKey? reads
                             -- out of its first entry, whose key is the one returned
Spec.X509Client.readLeaf_sha256
                             the hash the reader gives is the SHA-256 of the
                             -- SubjectPublicKeyInfo it gives
Spec.X509Client.verify_pin   a list that a pin passes frames whole, its leaf reads
                             -- as far as its SubjectPublicKeyInfo, the pin at the
                             -- reported index is the first that is the SHA-256 of
                             -- those bytes, and the returned key is the one readKey
                             -- reads from them
Spec.X509Client.verify_caKey a list that the CA key passes is one that
                             -- Spec.X509.parse accepts with the client's purpose
                             -- under the CA key the server names, with the leaf's
                             -- key, of at most chainEntriesMax entries, and no pin
                             -- is the SHA-256 of its leaf's key. So
                             -- Spec.X509.parse_key_signed holds of it. Both are
                             -- corollaries of verifyWith_pin and
                             -- verifyWith_caKey, which hold for any reader of a
                             -- pinned leaf's key
Spec.X509Client.verifyHost_pin, verifyHost_caKey
                             the same two statements of a host server's verdict,
                             -- with readKeyHost in readKey's place
Spec.X509Client.readKeyHost_readKey
                             a host server reads each key of a pinned leaf that a
                             -- device server reads, as that server reads it
Spec.X509Client.readKeyHost_mldsa
                             an ML-DSA-87 key that a host server reads is one that
                             -- readKeyOf .mldsa reads whole, from a leaf that
                             -- holds no key readKey reads
Spec.Record.nonce_inj        distinct sequence numbers below 2^64 give distinct record
                             -- nonces (RFC 9846 §5.3): within one traffic key the
                             -- nonce never repeats
Spec.Bytes.natToBytesBE_inj  big-endian encoding is injective below 2^(8*len)
                             -- (Record.nonce_inj rests on it)
Spec.Handshake, over every accepting trace (both modes unless noted):
  count_finished_of_accepts       exactly one Finished (§4.5.3)
  finished_mem_of_accepts         no accepting trace omits Finished
  psk_no_certificate              PSK: no Certificate anywhere (§2.2)
  pinned_one_certificate          pinned: exactly one Certificate (§4.5.1)
  pinned_one_certificateVerify    pinned: exactly one CertificateVerify (§4.5.2)
  pinned_cert_order               pinned: every prefix with CertificateVerify has
                                  Certificate, every prefix with Finished has
                                  CertificateVerify — with the unit counts this is
                                  C before CV before F (§4.5)
  count_serverHello_of_accepts    exactly one ServerHello, HRR path included (§4.2.3)
  count_encryptedExtensions_of_accepts
                                  exactly one EncryptedExtensions (§4.4.1)
  certificateRequest_at_most_one  at most one CertificateRequest (§4.4.2)
  psk_no_certificateRequest       PSK: no CertificateRequest (§4.4.2)
  pinned_certificateRequest_before_certificate
                                  pinned: no CertificateRequest after a prefix that
                                  holds the Certificate (§4.4.2)
  psk_no_certificateVerify        PSK: no CertificateVerify either (§2.2)
  no_post_handshake_before_finished
                                  every prefix holding a NewSessionTicket, KeyUpdate or
                                  application data already holds the Finished — the
                                  handshake precedes traffic (§4.7.1, §4.7.3, §5.1)
  closeNotify_at_most_one         at most one close_notify (§6.1)
  closeNotify_last                nothing follows a close_notify (§6.1)
  connected_stable                a run of post-handshake messages from `connected` stays
                                  connected, so acceptance does not depend on how many
                                  arrive (§4.7.1, §4.7.3, §5.1)
  accepts_decompose               every accepting trace is a flight of at most
                                  `flightBound mode` messages (4 under PSK, 7 under
                                  pinned) reaching `connected`, then post-handshake
                                  messages, then an optional single close_notify —
                                  so the flight decides acceptance and everything
                                  after it is covered by `connected_stable`
  accepts_of_flight               the converse: a flight that reaches `connected` accepts
  hrr_at_most_one                 at most one HelloRetryRequest (§4.2.4)
Spec.TlsWrite, over tls_write.c's arithmetic (docs/verification.md, writable_len_suite):
  recordsFill_fits                for every width w ≥ 15, cap < 2^w and 1 ≤ limit ≤ 16384:
                                  limit + 22, whole * limit, whole + 1 and
                                  (whole + 1) * 22 are below 2^w
  recordsFill_fill_le             records_fill's answer is at most cap
  recordsFill_records             its count is whole or whole + 1
  fillAcrossKeyUpdate_fits        when before is below that count: before * (limit + 22),
                                  the clamp's (2^24 - 1) * limit when the clamp runs,
                                  and the answer before * limit + after are at most cap
  writableLen_le_cap              ch_writable_len's answer is at most cap, at every
                                  limit and before
  writableLen_of_cap_le_before      where before is cap or more, SIZE_MAX among them, the
                                  answer is records_fill's, the answer of a build
                                  with no AES-GCM suite
  writableLenInPlace_clamp_le     the clamp's perKey * limit is at most cap
  writableLenInPlace_le_cap       the in-place answer is at most cap
  writableLenInPlace_eq_writableLen
                                  where no clamp runs, it is the copy write's answer
                                  where before is cap or more
  writableLenInPlace_spec         for 1 ≤ limit: n's records number at most perKey and
                                  take at most cap exactly when n is at most the answer
  sealLenMaxInPlace_spec            for 1 ≤ limit and before ≤ perKey: n's records number
                                  at most perKey and sealedLen n is at most cap
                                  exactly when n is at most ch_seal_len_max's answer
  sealLenMaxInPlace_le_cap          ch_seal_len_max's answer is at most cap
  sealLenMaxInPlace_le_writableLenInPlace
                                  it is at most ch_writable_len's answer
  sealLenMaxInPlace_eq_writableLenInPlace
                                  it is ch_writable_len's answer when the write of
                                  that answer holds at most before records
```

Size lemmas (`Poly.mac_size`, `ChaCha.block_size`, `Aead.seal_size`,
`Record.seal_size`, `Hkdf.hmac_size`) and the `Spec/Bytes.lean` proof
toolkit (fold characterizations, `xorBytes` involution,
`bytesToHex_inj`) support the above and are exported for future proofs.

Not proved, deliberately: functional correctness of the C (CBMC plus
the differential carry that), cryptographic security notions, and the
primality of the NIST constants — the P-256 and P-384 theorems take `p`
prime, `n` prime and `n • G = 0` as hypotheses, because no tactic in
Mathlib certifies a 256- or 384-bit prime and a primality certificate
is out of scope. Not proved yet: the RSA arithmetic. Mathlib carries the number theory they need, so they
are open work rather than out of scope.

Spec.Epoch, over the monotonic revocation epoch (docs/ca.md, INV-21). `bound` is
quantified, so every statement covers every build's CH_EPOCH_BOUND:
  commit_ge                     a commit never lowers the stored epoch
  commit_le_of_check            a commit the check admitted raises it by at most
                                bound; with commit_ge, an admitted commit that
                                moves at all lands in (stored, stored + bound]
  commit_takes_any_epoch        the bound belongs to the call order, not to
                                hsa_epoch_commit: for every bound and stored epoch a
                                certificate bound+1 steps ahead is one the check
                                refuses and the commit would take
  step_idem                     replaying an accepted certificate changes nothing
  storedAfter_ge                over a list of certificates the stored epoch
                                never decreases
  storedAfter_le                and rises by at most bound per accepted
                                certificate: n completed handshakes end no higher
                                than stored + bound * n — the jump bound rule,
                                which no single-step statement expresses
  storedAfter_eq_of_none_accepted
                                a run that accepted nothing ends where it started
  storedAfter_le_maxEpoch       a device at or below CH_EPOCH_MAX that sees only
                                in-range numbers keeps one, so the stored side of
                                `stored + bound` also stays inside uint32

## Proof status by module

The machine-versus-convention line for the spec, kept honest by `make
lint-spec` (hygiene: no escape hatches in the model; every theorem the
`Spec` modules declare rests on Lean's three standard axioms only, private
theorems included). "Vector-checked"
means the module's selftest plus the differential oracle carry it;
"proven" means theorems beyond that.

| module | theorems | what is proven vs only vector-checked |
| --- | --- | --- |
| Bytes | 24 | proof toolkit: fold characterizations, xor involution and left cancellation, hex injectivity, big-endian round trip and injectivity |
| Drbg | 14 | key advance (the next key is the counter-0 block, independent of the request size), key/output disjointness within one keystream, request-prefix consistency, session key chain, the seed key's size |
| HandshakeParser | 16 | the CertificateVerify content is 98 octets before the transcript hash; message-grammar soundness, quantified over all three `Kex` builds and both `SuiteOffer` values: an accepted ServerHello echoes the empty legacy_session_id the profile offers, carries a cipher suite the build offers, selects a group the build lists in supported_groups and carries a key_exchange of exactly `serverShareSize` octets for that group (32 x25519, 1120 hybrid, 65 secp256r1), and any selected_identity it reports is the single index one offered identity puts in range; an accepted HelloRetryRequest carries a cipher suite the build offers and a cookie or a selected group, and a selected group is one the build listed and sent no key share for, so a retry in the x25519 and pq builds carries a cookie and never a group, and a retry in the two-group build names secp256r1 or carries a cookie; a result is a HelloRetryRequest exactly when the Random is §4.2.4's fixed value; an accepted record_size_limit is at least 64 under every offer; an accepted ALPN selection is an index into the offered protocols; an accepted server_certificate_type names a type the ClientHello offered; an accepted CertificateVerify reports an offered scheme that is never RSASSA-PKCS1-v1_5, so a pinned build's is its own pinned SignatureScheme and the webpki build's is one of rsa_pss_rsae_sha256, ecdsa_secp256r1_sha256 and ecdsa_secp384r1_sha384 |
| Handshake | 17 | state-machine safety invariants: exactly one ServerHello, EncryptedExtensions and Finished; no certificate flight under PSK; pinned flight shape and order; HRR bound; no CertificateRequest; no post-handshake message before Finished; close_notify at most once and last |
| Record | 8 | seal/open round trip at both the AEAD and record layers, record size, nonce size, nonce injectivity (distinct sequence numbers never share a nonce), and that an accepted record never carries content type invalid(0) |
| TlsWrite | 14 | `ch_writable_len`'s arithmetic, modeled from the C: every sum and product `records_fill` and `fill_across_key_update` compute fits a `size_t` of every width of 15 bits or more, at every `cap`, every limit from 1 to 16384 and every count of records before a KeyUpdate; the answer is at most `cap`; a count of `cap` or more, `SIZE_MAX` among them, counts no KeyUpdate. That the answer is the most `ch_write` sends in `cap` bytes stays with CBMC's `writable_len` and `writable_len_suite`, at their bounds, and the tests. In a `TRANSPORT=tcp-nonblocking` build, at every size: `ch_writable_len`'s answer is the most plaintext whose records fit `cap`, and `ch_seal_len_max`'s the most whose records and KeyUpdate record fit it together, never above `ch_writable_len`'s and equal to it when the write needs no KeyUpdate (docs/decisions.md 253) |
| ChaCha | 5 | block size, structural lemmas, keystream prefix stability; keystream itself vector-checked |
| Hkdf | 5 | output lengths, schedule wiring and secret sizes; derivations vector-checked |
| Quic | 4 | the packet protection key, IV and header protection key lengths, the next secret's 32 bytes, the two versions' labels pairwise distinct, and reading a version's own Version field back; the salts, labels, Retry keys and nonces and every derivation vector-checked against RFC 9001 and RFC 9369 Appendix A, and the Retry keys and nonces against the secrets each RFC derives them from |
| Aead | 4 | seal/open round trip, tag rejection, output size, pad16 alignment |
| Rsa | 4 | PSS signature and hash size contracts on both sign and verify; the arithmetic stays vector-checked |
| Sha256 | 4 | structural lemmas, padding block alignment and message prefix; compression function vector-checked |
| Sha512 | 5 | output sizes for both hashes (64 and 48 bytes, one private lemma over the shared digest), compression size, padding block alignment and message prefix; compression function vector-checked |
| Weierstrass | 8 | the curve arithmetic P256 and P384 share, proved once over any odd prime `p`: `powMod` is modular exponentiation with no hypothesis on the modulus; Fermat inversion is the field inverse in `ZMod m` and inverts modulo `m`; membership is Mathlib's Weierstrass equation over `ZMod p`; `add` and `smul` agree with Mathlib's `+` and `nsmul` on points read through `ofPoint`, so the group law is Mathlib's, the `P + (-P) = O` test and the tangent case included; closure; and a signature the oracle mints verifies under the key it derives, given `n` prime and `n • G = 0`. No selftest and no line op: nothing drives it but its two instantiations |
| P384 | 7 | `Weierstrass` at the P-384 constants, and its theorems restated at them: `decide` discharges `2 < p`, the discriminant, `G` on the curve and `p < 2^384`; `p` and `n` prime and `n • G = 0` stay hypotheses, because no tactic certifies them. Soundness of the verifier stays executable oracle only: the RFC 6979 A.2.6 vectors and the differential |
| RsaPkcs1 | 4 | the encoding is exactly the modulus length; a signature of the wrong length never verifies and a signed one has the right length; a digest length naming no hash never verifies; the arithmetic stays vector-checked |
| Sha3 | 8 | output lengths for the two hashes and two XOFs, sponge state size, padding block alignment and message prefix; the permutation itself vector-checked |
| MlKem | 8 | FIPS 203 §6.1-6.3 output-length contracts at any parameter set, with ML-KEM-768's (ek 1184, dk 2400, ct 1088) and ML-KEM-1024's (1568, 3168, 1568) stated apart, the shared secret 32 on both decapsulation branches, and the ByteEncode length law they rest on; the NTT, sampling, and compression arithmetic stay vector-checked |
| MlDsa | 6 | FIPS 204 Table 2's sizes at ML-DSA-87; a key of another length and a context over 255 bytes never verify; a signature verifies only when the challenge recomputed from it is its c-tilde; UseHint's value is under 16, through a lemma that Decompose's high part is in 0..15 for every input; and one row of w1Encode is 128 bytes. The NTT, the samplers and the rounding stay checked by Wycheproof's tcId 1 in the selftest, the C's vectors and the differential |
| Poly | 1 | MAC size; arithmetic vector-checked |
| P256 | 7 | `Weierstrass` at the P-256 constants, and its theorems restated at them: `decide` discharges `2 < p`, the discriminant, `G` on the curve and `p < 2^256`; `p` and `n` prime and `n • G = 0` stay hypotheses, because no tactic certifies them. Soundness of the verifier stays executable oracle only: the RFC 6979 A.2.5 vector and the differential |
| P256WidePoint | 13 | the incomplete additions, the Jacobian doubling and the two conversions `p256_wide_point.c` runs, modeled from the C: the incomplete mixed addition gives `P + Q` for a finite `P` and an affine `Q` whose x differ, over every field, and the loop of windows 1 to 41 in `p256_wide_base_mul` meets that condition at every addition, so it computes the sum of the windows' multiples of `G`, at P-256 with `p` and `n` prime and `n • G = 0` as hypotheses; the conversions keep every point; the Jacobian doubling gives `P + P` for every point of every curve y² = x³ - 3x + b over every field in which 2 is not zero, the point at infinity and a point with y = 0 among them; the incomplete Jacobian addition gives `P + Q` for two finite points whose x differ, over every field; and `p256_wide_mul`'s odd multiples and windows 62 to 1 meet that condition at every addition, at P-256 for every finite point with `p` and `n` prime and `n • P = 0` as hypotheses. The two complete additions, the top window of k·G, window 0 of the key exchange and both corrections stay with the C's tests and the differential |
| X25519Edwards | 60 | the key generation `x25519_wide_edwards.h` runs, modeled from the C: its addition of an entry and its doubling compute the twisted Edwards addition law over every field in which 2 is not zero, which is complete when d is not a square and -1 is; the map u = (1 + y) / (1 - y) to the Montgomery curve, as a Weierstrass curve of Mathlib, takes every sum to the sum of the images; and the loop of 64 additions and four doublings writes the u of the sum of its digits times the image of B. The digits' sum is CBMC's, and the ladder's agreement with Mathlib's group stays with the equivalence binary and the differential |
| P256WideInverse | 14 | the binary GCD `p256_wide_inverse.c` runs, modeled from the C: a round's 31 steps on 64-bit approximations take 31 bits off `a` and `b` between them while `a` is not zero, the steps whose comparison of the approximations differs from that of the exact values included; a round keeps `b` odd, `gcd a b`, and `a = u y` and `b = v y` modulo an odd `m`, and leaves a zero `a` zero; 17 rounds invert every `y` coprime to an odd `m` below `2 ^ 256` and send 0 to 0, at P-256's `p` and `n` with each prime as a hypothesis; and the rounds stopped at the first zero `a`, as the verifier's entry runs them, give the same answer for every `y`. That the C's combinations compute the model's sums stays with the C's tests and the differential |
| RsaAvx2 | 15 | the AVX2 kernel of `rsa_avx2.c`, modeled from the C with a lane in a `Nat`: a square's rows put in each lane what the multiplication of `a` by itself puts there; no triangle's sum and no sum of the last pass passes `2 ^ 64` at the C's digit widths and counts; `RSA_AVX2_DIGIT_COUNT` leaves `4 m < 2 ^ (D n)`; the almost-Montgomery product of `a` and `b` below `2 m` is below `2 m` and is `a b 2 ^ (-D n) mod m`; `rsa_mont.c`'s `base_times_power_of_two_mod` writes `base 2 ^ (D n) mod m`; and the chain `rsa_avx2_public` runs from that power computes `base ^ 65537 mod m` for every base below `2 ^ (64 k)`. That the instructions compute the lane model's values stays with `bin/rsa_avx2_equiv_test`, and the order in which the C adds a lane's numbers with the C's tests and the differential |
| X25519Adx | 14 | the x86-64 field of `x25519_adx.c`, modeled from the C with an element's four words in a `Nat`: the fold by 38 of four words and a carry stays below `2 ^ 256`, and below `38 (c + 1)` when it carries, so the add to word 0 carries out of no word; the fold keeps the value modulo `p`; the product, the sum, the difference and the product by 121666 take elements below `2 ^ 256` to one, with the right value modulo `p`; and `adx_reduce` writes `a mod p`. That the C's words hold the model's values rests on the CBMC harnesses and the differential, and that the assembly writes the model's words on `bin/x25519_adx_equiv_test` |
| P256Adx | 13 | the reduction of `p256_adx_asm.h`'s product and square, modeled from `test/p256_adx_model.h` with the eight words in a `Nat`: a round adds `u (p + 1)` at its word and changes no word up to it; the four rounds leave the value above word 3 at `(T + p L) / 2 ^ 256`; and for `T` below `p 2 ^ 256`, every product of two elements below `p`, the result is below `p` and is `T 2 ^ (-256)` modulo `p`. That the C's words hold the model's values rests on the CBMC harnesses and the differential, and that the assembly writes the model's words on `bin/p256_adx_equiv_test` |
| RsaIfma | 13 | the AVX-512 IFMA kernels of `rsa_ifma.c` and `rsa_ifma_sign.c` and `rsa_mont.c`'s `power_of_two_mod`, modeled from the C with a lane in a `Nat`: no lane, `digit_zero` or scalar sum passes its C type in 128 rounds or fewer; `RSA_IFMA_DIGIT_COUNT` leaves `4 m < 2 ^ (52 n)`; the almost-Montgomery product of `a` and `b` below `2 m` is below `2 m` and is `a b 2 ^ (-52 n) mod m`; `normalize_digits` keeps its lanes' number modulo `2 ^ (52 count)` and writes digits below `2 ^ 52`, the mask arithmetic of its second loop included; `power_of_two_mod` starts below `m` and writes `2 ^ e mod m`; the chain `rsa_ifma_public` runs computes `base ^ 65537 mod m` for every base below `2 ^ (64 k)`; and signing's 4-bit window, its table and its moves between `rsa_mont64.c`'s domain and the kernel's compute `b ^ e R mod m` for the base `b R mod m` and the exponent's bytes. That the instructions compute the lane model's values stays with `bin/rsa_ifma_equiv_test`, and `times_word_mod`'s division with the C's tests and the differential |
| Poly1305Ifma | 17 | the AVX-512 IFMA Poly1305 of `poly1305_ifma.c`, modeled from the C with a lane in a `Nat`: from digits within the bounds every operand is below `2 ^ 52` and every sum below `2 ^ 56`, and a group step and a product leave the digits within them again; a group step computes `(h + first) x + second y` and a product `a b` modulo `2 ^ 130 - 5`; `compute_powers` gives lane `l` the power of `r` its blocks need; and the loads and both conversions keep their numbers. That the eight lanes' groups add up to the message's polynomial stays with `bin/poly1305_equiv_test`, and that the instructions compute the lane model's values with the same binary on a CPU with AVX-512 IFMA |
| Pem | 11 | the accepted alphabet pinned in both directions against RFC 4648 §4's table; decode? never yields more than the cap and the bound is attained; armour-then-decode is the identity for every non-empty DER within the caps at every width whose text fits — each hypothesis carries an evaluated countermodel; an accepted input has the RFC 7468 frame with the body's base64 the returned DER; armour at any width of four or more, or as one line, fits the cap, which discharges the round trip's fits hypothesis; base64 acceptance characterized as an iff against the declarative grammar; a byte string's list is its data's, the form `PemBlocks` reads boundaries in |
| PemBlocks | 6 | the four-label reader is `Pem.decode?` on the CERTIFICATE label, so `Pem`'s theorems hold of it there. An accepted run of blocks holds one block or more, at most `derCap` bytes of DER together, under either text rule. The text a bundle skips holds "-----BEGIN " at no byte. A bundle's block opens only at the start of a line where "-----BEGIN " starts. A block reads only under its own label's BEGIN line. In a whole bundle that the run accepts, "-----BEGIN " starts only at the start of a line, and CERTIFICATE's BEGIN line starts there. So a BEGIN line of another label refuses the bundle. Three things stay executable oracle only: the chain's rule between the blocks, the bundle's rule after an END line, and the PRIVATE KEY, EC PRIVATE KEY and EC PARAMETERS arms. `test/diff_pem_files_test.c` builds its texts from random parts and breaks them one rule at a time. It runs them under buffers that every text fits and small ones that a few blocks fill, and at a buffer's size and one byte under it |
| PemFiles | 4 | an accepted key's point is its scalar's under `P256.pubKey?`, so the scalar is in range, and the leaf's key is that point. An accepted chain holds one to `chainMax` certificates, and 255 at most, of at most `derLen` bytes together. Each reads as a certificate's outer fields. An accepted bundle holds one to `anchorMax` roots. In it, "-----BEGIN " starts only at the start of a line, and CERTIFICATE's BEGIN line starts there. Three things stay executable oracle only: what the two key forms, the EC PARAMETERS block and the certificate's outer fields admit. The differential builds keys in random shapes of both forms around a drawn scalar whose point a leaf carries, half of them under an EC PARAMETERS block, whole or broken. Its call rows run each limit at its last admitted value and one past it: the caller's DER buffer and entries, a chain's 255 certificates and the key file's text cap. They reply each anchor's Name and key apart |
| WebpkiTime | 2 | the packed clock keeps the order of clocks (monotone over every count of seconds, the clamp included), and an accepted Time packs inside [19500101000000, 99991231235959]; the field parsing and the calendar conversion stay vector-checked |
| WebpkiName | 10 | an accepted reference name holds no NUL and no '*' and is 1..253 bytes; every label of it starts and ends with a letter or digit, never '-'; every byte of a matching presented name is a reference byte up to case or one of the wildcard label's two, so against an accepted reference name a matching presented name holds no NUL and no '*' but a leading "*."; every entry of an accepted GeneralNames has one of GeneralName's nine tags; a match is a dNSName entry of such a GeneralNames and nothing else; a commonName match is the one commonName of a well-formed Name, of a string type. The label length rules, the all-digit last label and the wildcard's own arithmetic stay vector-checked |
| X509Ca | 8 | isCaTrue accepts exactly the two anchor encodings (the iff is kernel-checked false without its encodeLen-domain bound); an accepted certificate has exactly the SEQUENCE(TBS, sigAlg, BIT STRING) shape with the signature framing intact; the extracted key is exactly 64 bytes, 256..384 in 8-byte steps, or 2592 under ML-DSA-87, tightening the CBMC harness's bound. Acceptance policy beyond the frame is executable oracle only: the differential's minted anchors, near shapes and mutations |
| WebpkiSpki | 3 | the accepted RSA key is 256..512 bytes in multiples of 8 with its top bit set and odd, stated over the returned bytes from a reader that judges the decoded integer; the EC keys are 64 and 96 bytes. Acceptance beyond that is executable oracle only: the differential's spec-encoded keys and their perturbations |
| WebpkiSigalg | 9 | the decoding reader accepts exactly the four canonical encodings, one algorithm each (the byte-compare view and the decode view agree); FIPS 186-4 §6.4's integer rule equals the C's byte cut for P-256 with SHA-384 and its zero pad for P-384 with SHA-256, with the pad lemma and big-endian concatenation lemma under them; the cap and both family mismatches refuse. The signature arithmetic is the RSA, P-256 and P-384 modules' and stays vector-checked |
| WebpkiCert | 8 | an accepted certificate is exactly one Certificate SEQUENCE whose TBS content is the recorded range of the input and whose outer signatureAlgorithm is the encoding of the recorded algorithm; the recorded subjectAltName range lies inside the extensions field and the TBS content; the recorded SubjectPublicKeyInfo range lies inside the TBS content and reads back as the recorded key; under the web arms the leaf saw keyUsage, extendedKeyUsage and subjectAltName with cA false, an issuer keyUsage and basicConstraints with cA true, and under the RFC5280 arms cA is the arm's and an issuer saw basicConstraints. Which values each extension admits, the caps and the other fields stay executable oracle only: the corpus certificates, their single-byte changes and the random extension lists of the differential |
| Webpki | 5 | soundness of the walk: an accepted chain has a verified signature path to an anchor, stated as an inductive `HasPath` and proved for every walk that reaches one, of the length and ending at the anchor index the verdict reports, and that index names the first anchor that verifies; the leaf the accepted key comes from parsed under the leaf arm, was valid at the clock and matched `cfg.hostname` through a dNSName of its own subjectAltName, or its commonName when it has none; an anchor without `rfc5280` admits only a path that holds the web profile. The entry framing and which refusal each failure names stay executable oracle only: the 75 corpus chains, the 5 captures and their clock, hostname, anchor, anchor flag, entry and byte mutations in the differential |
| WebpkiPin | 2 | soundness of the raw public key rule: an accepted list is one CertificateEntry of 1 to `spkiMax` bytes and nothing after it, whose bytes `readSpki?` reads whole as the returned key and whose SHA-256 is one of the pins; and soundness of the leaf rule under pins alone: an accepted chain frames as `readLeafEntries?` frames it and a pin names the key its first entry carries. Which refusal each failure names, what the key reader admits, and path pinning, stay executable oracle only: the corpus and capture chains under a pin on the leaf, the second entry and nothing, reframed and with single bytes changed, the r2 leaf rebuilt on both sides of `leafPinCertificateMax`, the corpus keys framed as raw entries with their reframings, byte changes and random lists, and the chain rows under a pin on each entry, each anchor and nothing, in the differential |
| X25519 | 2 | RFC 7748 §5 clamping: every decoded scalar is a multiple of the cofactor 8, and has bit 254 set with bit 255 clear. The first keeps `k * P` in the prime-order subgroup, the second fixes the ladder's iteration count. The ladder arithmetic itself stays vector-checked |
| X509Client | 3 | soundness of the device arm's verdict on a client's list: a list a pin passes frames whole and the pin is the SHA-256 of the SubjectPublicKeyInfo its leaf carries, whose key is the one returned; a list the CA key passes is one `Spec.X509.parse` accepts with the client's purpose under that key, so `parse_key_signed` holds of it, and no pin names its leaf. The framing of the entries and the two key readers are vector-checked |
| X509Der | 19 | DER canonicality: a length, a TLV, and an INTEGER are accepted only in the one encoding X.690 §10.1 and §8.3.2 admit, so the reader is DER-strict rather than BER-lenient; plus the encode/decode round trips and the §8.19.2 subidentifier rule |
| X509 | 6 | parse soundness: an accepted list reports a key only after a signature over the complete DER of the TBSCertificate that carried it verified under the pinned key, or under an intermediate the pinned key itself signed; the entry is a byte range of the list and no third entry can follow. Under ML-DSA-87 the verified message is that DER itself, not its hash, checked by Spec.MlDsa.verify under the empty context, and the reported key is exactly 2592 bytes. Acceptance policy beyond that is executable oracle only: mint/parse round trips for the single leaf and the chained pair (self-checked signatures; OpenSSL material is exercised by the C strictness suite) and the differential |
| Epoch | 8 | the ordering and bound rule over the epoch value: commit monotonicity, the per-certificate bound, the run-level `stored + bound * accepted` ceiling, replay idempotence, and range preservation. Model only — no differential covers this module (below) |

No module carries zero theorems. P-256 and P-384 were the last two and
the most security-critical. `Spec/Weierstrass.lean` now defines their
arithmetic once and proves it against Mathlib's `WeierstrassCurve`;
each curve instantiates it, and the primality of the constants stays a
hypothesis rather than a claim. The missing theorems, in value order:
X25519 ladder invariants, then the RSA arithmetic lemmas. Both need
number theory, which Mathlib now supplies.
The clamping guarantees needed none, so they came first: they are
properties of the scalar, not of the group, and no differential row
could have caught a clamping bug, since the C and the spec would agree
while both were wrong. The mint-then-parse round trip is deliberately
not on the list: it is completeness, not soundness, a parser that
accepted everything would satisfy it, and the differential already
mints and parses on every row against the real C. The RSA arithmetic is
statable today without an interface change — the factorization enters
as a hypothesis, not an argument — and its proof can draw on Mathlib's
number theory.

None of these theorems say anything about the C. They constrain the
model the differential compares against, so a spec regression fails
`lake build` instead of silently weakening the oracle, and they state
relations across runs — key independence, nonce injectivity, request
prefixes — that a differential row, being one input and one output,
cannot express.

## Writing proofs here

A theorem is read far more often than it is written, and it is read by
someone deciding whether to trust the C. Optimize for that reader.

**The statement is the audit unit.** Its proof is checked by Lean's
kernel; nobody has to follow the tactic script. So a long proof of a
short statement costs an auditor nothing, while a short proof of a
sprawling statement costs everything. Keep a statement to a few lines
and carry no hypothesis it does not need.

**Never restate a definition's internals in a hypothesis — derive
them.** A theorem that assumes how `mint` builds its TBSCertificate,
rather than unfolding the `mint` call it was handed, keeps compiling
after that layout changes: the hypotheses become unsatisfiable and the
theorem turns vacuously true, with nothing failing. Derive what you
need from the call, so a layout change breaks the proof instead of
hollowing the statement.

**Prove the direction that carries weight.** `parse (mint x) = some x`
is completeness, and a parser that accepted everything would satisfy
it. `parse list = some k → a signature over that list verified` is
soundness. Prefer soundness; say which one a theorem gives when it is
not obvious.

Style, in rough order of how much it buys:

- **Name hypotheses for what they say**, never `h1`, `h2`, `hx`. Use
  `h_fits`, `h_minimal`, `h_verified`. The rule the C follows —
  names spell words out — does not stop at the language boundary.
- **Break a goal with `have`**, one named intermediate claim at a time,
  instead of one tactic block that lands the whole thing.
- **Chain equalities with `calc`** rather than a dense `rw` sequence.
  The chain reads like the mathematics; the sequence reads like a
  diff.
- **Go forward, not backward.** `obtain` and `rcases` on what you have
  beat `apply` on what you want, because the reader can follow along
  without running Lean.
- **`refine` with `?_` holes** instead of a bare `apply`, so each
  remaining goal is written down rather than conjured.
- **One deduction per line.** Wrap at 100 columns like everything else.
- **Factor repeated case analysis into a private lemma.** Three
  branches doing the same four steps with different constants is one
  lemma taking those constants. Both directions of an iff repeating
  one arithmetic argument is the same rule.
- **Search the library before writing a lemma.** A private induction
  that re-proves `List.all_takeWhile` or `List.take_left` costs lines
  and review and adds nothing the import did not already carry. Ask
  `exact?` first; grep `Init/Data/List` second.
- **Never state a definitional equality as a lemma.** If `rfl` proves
  it, the kernel already knows it: unfold at the use site with
  `simp only [f]` instead of naming a restatement of `f`'s body.
- **State an equation, not a bundle of consequences.** An invariant
  returned as `∃ x, f = x ∧ bound x ∧ special-case x` makes every
  caller destructure and reassemble. When the quantity has a closed
  form, state `f = the-closed-form` and let callers rewrite once.
- **Inline a fact with one caller** unless its name carries audit
  weight. A one-line `decide` used once reads better at its use site
  than as a named theorem the reader must chase.
- **Cite the standard** in the doc comment — RFC section, X.690 clause,
  FIPS paragraph — the same as the definitions do. `missingDocs` is on,
  so a public declaration without one fails `make check`; the linter
  cannot read a trailing `--` comment, only a `/-- ... -/` block.
- **Delete the debris** once it is green: redundant `have`s, commented
  `rw` chains, single rewrites that collapse into one `rw [a, b, c]`.
  Four of Lean's own linters check this — `unreachableTactic`,
  `unnecessarySimpa`, `unusedRCasesPattern`, `tactic.unusedName`, on in
  `lakefile.toml` — and `make lint-spec` turns their warnings into
  errors, so `make check` fails on debris.

**Prove it, then shrink it.** Most of the simplifications above are
invisible until a working proof exists: the closed form of an
invariant, the library lemma an induction duplicates, the case
analysis two directions share. So treat the first green build as the
midpoint, not the finish. Freeze every public statement byte-for-byte
and make a second pass over the scripts alone; the kernel re-checks
the result, and a diff that touches no public statement is the proof
the pass stayed inside its lane. A simplification that does not build
reverts — small honest wins beat big broken ones.

Naming follows Mathlib's scheme, so a name reads the same on both sides
of an import: `snake_case`, `foo_of_bar` for an implication, suffixes
`_size`, `_inj`, `_canonical`, `_sound`. A Lean reader should
recognize the shape without being told.

**Pick the smallest tactic that closes the goal.** Mathlib is a
dependency, so its tactics are available: `by_contra`, `linarith`,
`nlinarith`, `positivity`, `qify`, `field_simp` and `gcongr` among
them. Prefer the smaller tactic where it suffices, because a reader can
tell what it did: `omega` over `linarith` for linear arithmetic over
`Nat` and `Int`, `decide` for a finite check, the explicit lemma over
`gcongr`. A goal that needs the heavier tactic gets it; the rule says
to try the smaller one first.

Everything in this section is machine-checked except two rules: naming
hypotheses and the choice of tactic. No linter reads intent, so review
checks those two.

`omega`, `decide`, `norm_cast`, and `push_cast` carry most of the
arithmetic here. The model's inductive types derive `DecidableEq`, so
`Decidable.em` is constructive on them.
