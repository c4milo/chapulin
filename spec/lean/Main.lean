import Spec

/-!
Line-protocol dispatcher for the differential oracle (`test/diff_test.c`
drives it over pipes). One request per line, `op arg1 arg2 ...`; byte
arguments are lowercase hex with `-` for the empty string, numeric
arguments (lengths, counters, sequence numbers, content types) are
decimal. One response line per request: hex bytes (`-` when empty),
`FAIL` for an input the modeled function itself refuses (an AEAD open
mismatch, a degenerate P-256 sign/pub input, a refused ML-KEM
encapsulation key, an unsatisfiable RSA sign or X.509 mint), or
`ERR <why>` for a request outside the protocol. P-256 r/s travel as raw 32-byte hex; DER stays on the
C side.
-/

open Spec.Bytes

def hexArg? (s : String) : Option ByteArray :=
  if s == "-" then some ByteArray.empty else hexToBytes? s

def emit (b : ByteArray) : String :=
  if b.size == 0 then "-" else bytesToHex b

/-- P-256 field elements from hex arguments, each 32 big-endian bytes below `p`, and nothing for
any other argument. -/
def p256Coordinates? (args : List String) : Option (List (ZMod Spec.P256.p)) := do
  let coordinates ← args.mapM hexArg?
  guard (coordinates.all fun c => c.size == 32 && bytesToNatBE c < Spec.P256.p)
  return coordinates.map fun c => (bytesToNatBE c : ZMod _)

/-- The field elements of an `x25519_edwards_` row: 32 little-endian bytes each, below p, as
`pack` writes them. -/
def edwardsElements? (args : List String) : Option (List (ZMod Spec.X25519Edwards.p)) := do
  let elements ← args.mapM hexArg?
  guard (elements.all fun e => e.size == 32 && bytesToNatLE e < Spec.X25519Edwards.p)
  return elements.map fun e => (bytesToNatLE e : ZMod _)

/-- Field elements as an `x25519_edwards_` reply. -/
def emitEdwards (elements : List (ZMod Spec.X25519Edwards.p)) : String :=
  " ".intercalate (elements.map fun v => bytesToHex (natToBytesLE v.val 32))

/-- An element of an `x25519_adx_`, `p256_adx_` or `p256_arm64_` row: 32 big-endian bytes, any
value below `2 ^ 256`. -/
def adxElement? (s : String) : Option Nat := do
  let b ← hexArg? s
  guard (b.size == 32)
  return bytesToNatBE b

/-- An element as an `x25519_adx_`, `p256_adx_` or `p256_arm64_` reply: 32 big-endian bytes. -/
def adxEmit (x : Nat) : String :=
  bytesToHex (natToBytesBE x 32)

/-- The QUIC version a `quic_` row names by its Version field in decimal,
and nothing for a field `Spec.Quic.Version.ofField?` does not read. -/
def quicVersion? (field : String) : Option Spec.Quic.Version := do
  Spec.Quic.Version.ofField? (← field.toNat?)

def emitNat? (n : Option Nat) : String :=
  match n with
  | some v => toString v
  | none => "-"

/-- The anchors of a `webpki_chain` request: `-` for none, else anchors
joined by commas, each `name.spki` in hex, or `name.spki.certificate` for
an anchor that carries its certificate (docs/decisions.md 263), with `+`
before an anchor that holds `CH_ANCHOR_RFC5280` (docs/decisions.md 296). -/
def anchorsArg? (s : String) : Option (List Spec.Webpki.Anchor) :=
  if s == "-" then some []
  else (s.splitOn ",").mapM fun spelled =>
    let rfc5280 := spelled.startsWith "+"
    let pair := if rfc5280 then (spelled.drop 1).toString else spelled
    match pair.splitOn "." with
    | [n, k] => do
      let nb ← hexArg? n
      let kb ← hexArg? k
      return { name := nb, spki := kb, rfc5280 := rfc5280 }
    | [n, k, c] => do
      let nb ← hexArg? n
      let kb ← hexArg? k
      let cb ← hexArg? c
      return { name := nb, spki := kb, certificate := some cb, rfc5280 := rfc5280 }
    | _ => none

/-- The certificates whose values `webpki_values_ok` refuses, as a
`webpki_chain` or `webpki_client_chain` request carries them: `-` for
none, else certificates in hex joined by commas (docs/decisions.md 265).
The model reads the check as this list. -/
def refusedArg? (s : String) : Option (ByteArray → Bool) := do
  let refused ← if s == "-" then some [] else (s.splitOn ",").mapM hexToBytes?
  return fun cert => !refused.contains cert

/-- The SPKI pins of a `webpki_chain`, `webpki_raw` or `webpki_leaf`
request: `-` for none, else 32-byte hex pins joined by commas. -/
def pinsArg? (s : String) : Option (List ByteArray) :=
  if s == "-" then some [] else (s.splitOn ",").mapM hexToBytes?

/-- The name of a client's key algorithm in an `x509client_` reply. -/
def clientAlgName : Spec.X509.Alg → String
  | .p256 => "p256"
  | .rsa => "rsa"
  | .mldsa => "mldsa"

/-- An `x509client_verify` or `x509client_verify_host` reply. A refused
list is an answer of the verdict, so its reply is no ERR. -/
def verdictReply : Spec.X509Client.Verdict → String
  | .pin index alg key digest => s!"pin {index} {clientAlgName alg} {emit key} {emit digest}"
  | .caKey alg key entries digest =>
    s!"ca {clientAlgName alg} {emit key} {entries} {emit digest}"
  | .refused refusal => s!"refused {refusal.name}"

/-- A `webpki_sign` reply: the signer's SPKI and the signature, or `FAIL`. -/
def webpkiSigned : Option (ByteArray × ByteArray) → String
  | some (spki, sig) => s!"{emit spki} {emit sig}"
  | none => "FAIL"

/-- A register of `poly1305_ifma.c` from 192 bytes: digit `i` of lane `l` is the 8 big-endian bytes
at `8 (8 i + l)`, digit 0 of lanes 0 to 7 first. -/
def ifmaRegister? (b : ByteArray) : Option Spec.Poly1305Ifma.Register := do
  guard (b.size == 192)
  let digit := fun (i : Nat) (l : Fin 8) =>
    bytesToNatBE (b.extract (8 * (8 * i + l)) (8 * (8 * i + l) + 8))
  return fun l => ⟨digit 0 l, digit 1 l, digit 2 l⟩

/-- A register as `ifmaRegister?` reads one. -/
def ifmaRegisterBytes (register : Spec.Poly1305Ifma.Register) : ByteArray :=
  [0, 1, 2].foldl (init := ByteArray.empty) fun out i =>
    (List.finRange 8).foldl (init := out) fun out l =>
      let x := register l
      out ++ natToBytesBE ([x.d0, x.d1, x.d2].getD i 0) 8

/-- Block `j` of a group's 256 bytes as `load_blocks` reads it: two little-endian halves. -/
def ifmaBlock (m : ByteArray) (j : Nat) : Spec.Poly1305Ifma.Digits :=
  Spec.Poly1305Ifma.blockDigits (bytesToNatLE (m.extract (16 * j) (16 * j + 8)))
    (bytesToNatLE (m.extract (16 * j + 8) (16 * j + 16)))

/-- Five 26-bit words from 20 bytes: word `i` is the 4 big-endian bytes at `4 i`. -/
def vectorWords? (b : ByteArray) : Option Spec.Poly1305Vector.Words := do
  guard (b.size == 20)
  let w := fun (i : Nat) => bytesToNatBE (b.extract (4 * i) (4 * i + 4))
  return ⟨w 0, w 1, w 2, w 3, w 4⟩

/-- A PEM label by the name a `pemone` request gives it. -/
def pemLabel? : String → Option (List UInt8)
  | "certificate" => some Spec.PemBlocks.labelCertificate
  | "private_key" => some Spec.PemBlocks.labelPrivateKey
  | "ec_private_key" => some Spec.PemBlocks.labelEcPrivateKey
  | "ec_parameters" => some Spec.PemBlocks.labelEcParameters
  | "x509_crl" => some Spec.PemBlocks.labelX509Crl
  | _ => none

/-- Byte strings as hex joined by commas, `-` for an empty list. -/
def emitList (bs : List ByteArray) : String :=
  if bs.isEmpty then "-" else ",".intercalate (bs.map emit)

/-- Every module's `selftest`, in order: `ok`, or `FAIL` and the first
module that failed. Each entry is the function, not its result, and
`never_extract` keeps `dispatch` from lifting `selftestAll ()` into a
constant: Lean evaluates such constants when the program starts, so a
self-test there would run on every start of the oracle, not only when
`selftest` is asked for. -/
@[never_extract]
def selftestAll (_ : Unit) : String :=
  let mods : List (String × (Unit → Bool)) := [
    ("sha256", Spec.Sha256.selftest),
    ("sha3", Spec.Sha3.selftest),
    ("sha512", Spec.Sha512.selftest),
    ("mlkem", Spec.MlKem.selftest),
    ("mldsa", Spec.MlDsa.selftest),
    ("hkdf", Spec.Hkdf.selftest),
    ("chacha", Spec.ChaCha.selftest),
    ("poly", Spec.Poly.selftest),
    ("aes", Spec.Aes.selftest),
    ("gcm", Spec.Gcm.selftest),
    ("quic", Spec.Quic.selftest),
    ("aead", Spec.Aead.selftest),
    ("record", Spec.Record.selftest),
    ("tls_write", Spec.TlsWrite.selftest),
    ("x25519", Spec.X25519.selftest),
    ("x25519_edwards", Spec.X25519Edwards.selftest),
    ("xwing", Spec.XWing.selftest),
    ("x25519_adx", Spec.X25519Adx.selftest),
    ("p256", Spec.P256.selftest),
    ("p256_nonce", Spec.P256Nonce.selftest),
    ("p256_wide_point", Spec.P256WidePoint.selftest),
    ("p256_wide_inverse", Spec.P256WideInverse.selftest),
    ("p256_adx", Spec.P256Adx.selftest),
    ("rsa", Spec.Rsa.selftest),
    ("rsa_ifma", Spec.RsaIfma.selftest),
    ("poly1305_ifma", Spec.Poly1305Ifma.selftest),
    ("poly1305_vector", Spec.Poly1305Vector.selftest),
    ("poly1305_wide", Spec.Poly1305Wide.selftest),
    ("rsa_avx2", Spec.RsaAvx2.selftest),
    ("rsa_mont64_adx", Spec.RsaMont64Adx.selftest),
    ("rsa_mont64_square", Spec.RsaMont64Square.selftest),
    ("rsa_division", Spec.RsaDivision.selftest),
    ("p384", Spec.P384.selftest),
    ("p521", Spec.P521.selftest),
    ("rsa_pkcs1", Spec.RsaPkcs1.selftest),
    ("pem", Spec.Pem.selftest),
    ("pem_files", Spec.PemFiles.selftest),
    ("x509", Spec.X509.selftest),
    ("x509ca", Spec.X509Ca.selftest),
    ("x509_client", Spec.X509Client.selftest),
    ("x509_client_mldsa", Spec.X509Client.selftestMldsa),
    ("x509_client_host", Spec.X509Client.selftestHost),
    ("webpki_time", Spec.WebpkiTime.selftest),
    ("webpki_name", Spec.WebpkiName.selftest),
    ("webpki_spki", Spec.WebpkiSpki.selftest),
    ("webpki_sigalg", Spec.WebpkiSigalg.selftest),
    ("webpki_cert", Spec.WebpkiCert.selftest),
    ("webpki", Spec.Webpki.selftest),
    ("webpki_pin", Spec.WebpkiPin.selftest),
    ("drbg", Spec.Drbg.selftest),
    ("handshake", Spec.Handshake.selftest),
    ("handshake_parser", Spec.HandshakeParser.selftest)]
  match mods.find? (fun m => !m.2 ()) with
  | some (name, _) => s!"FAIL {name}"
  | none => "ok"

def dispatch : List String → Option String
  | ["selftest"] => some (selftestAll ())
  | ["sha256", m] => do
    return emit (Spec.Sha256.sha256 (← hexArg? m))
  | ["sha512", m] => do
    return emit (Spec.Sha512.sha512 (← hexArg? m))
  | ["sha384", m] => do
    return emit (Spec.Sha512.sha384 (← hexArg? m))
  | ["sha512_256", m] => do
    return emit (Spec.Sha512.sha512_256 (← hexArg? m))
  | ["sha3_256", m] => do
    return emit (Spec.Sha3.sha3_256 (← hexArg? m))
  | ["sha3_512", m] => do
    return emit (Spec.Sha3.sha3_512 (← hexArg? m))
  | ["shake128", m, len] => do
    let l ← len.toNat?
    -- The XOF output is unbounded; cap a request the way drbg is
    -- capped, so a broken driver line cannot ask for megabytes.
    guard (l <= 4096)
    return emit (Spec.Sha3.shake128 (← hexArg? m) l)
  | ["shake256", m, len] => do
    let l ← len.toNat?
    guard (l <= 4096)
    return emit (Spec.Sha3.shake256 (← hexArg? m) l)
  | ["mlkem_keygen", d, z] => do
    let db ← hexArg? d
    let zb ← hexArg? z
    guard (db.size == 32 && zb.size == 32)
    let (ek, dk) := Spec.MlKem.keygen db zb
    return s!"{emit ek} {emit dk}"
  | ["mlkem_encaps", ek, m] => do
    let ekb ← hexArg? ek
    let mb ← hexArg? m
    guard (mb.size == 32)
    -- FIPS 203 §7.2: an encapsulation key that fails the modulus check
    -- is refused, the FAIL string the aead rows already use.
    match Spec.MlKem.encaps ekb mb with
    | some (ct, ss) => return s!"{emit ct} {emit ss}"
    | none => return "FAIL"
  | ["mlkem_decaps", dk, ct] => do
    let dkb ← hexArg? dk
    let ctb ← hexArg? ct
    guard (dkb.size == 2400 && ctb.size == 1088)
    return emit (Spec.MlKem.decaps dkb ctb)
  -- The same three at ML-KEM-1024 (FIPS 203 Table 2: k = 4, du = 11, dv = 5).
  | ["mlkem1024_keygen", d, z] => do
    let db ← hexArg? d
    let zb ← hexArg? z
    guard (db.size == 32 && zb.size == 32)
    let (ek, dk) := Spec.MlKem.keygen db zb Spec.MlKem.ml1024
    return s!"{emit ek} {emit dk}"
  | ["mlkem1024_encaps", ek, m] => do
    let ekb ← hexArg? ek
    let mb ← hexArg? m
    guard (mb.size == 32)
    match Spec.MlKem.encaps ekb mb Spec.MlKem.ml1024 with
    | some (ct, ss) => return s!"{emit ct} {emit ss}"
    | none => return "FAIL"
  | ["mlkem1024_decaps", dk, ct] => do
    let dkb ← hexArg? dk
    let ctb ← hexArg? ct
    guard (dkb.size == 3168 && ctb.size == 1568)
    return emit (Spec.MlKem.decaps dkb ctb Spec.MlKem.ml1024)
  -- ML-DSA-87 (FIPS 204): the verdict, and the challenge Verify_internal
  -- recomputes from a key, mu and a signature.
  | ["mldsa87_verify", pk, msg, ctx, sig] => do
    return if Spec.MlDsa.verify (← hexArg? pk) (← hexArg? msg) (← hexArg? ctx) (← hexArg? sig)
      then "1" else "0"
  | ["mldsa87_challenge", pk, mu, sig] => do
    match Spec.MlDsa.challenge (← hexArg? pk) (← hexArg? mu) (← hexArg? sig) with
    | some c => return emit c
    | none => return "FAIL"
  -- ML-DSA-87 signing (docs/decisions.md 159): sk and pk from a seed, and
  -- the signature from sk, the message, the context and rnd, or from mu.
  | ["mldsa87_keygen", xi] => do
    match Spec.MlDsa.keyGen (← hexArg? xi) with
    | some (sk, pk) => return emit (sk ++ pk)
    | none => return "FAIL"
  | ["mldsa87_sign", sk, msg, ctx, rnd] => do
    match Spec.MlDsa.sign (← hexArg? sk) (← hexArg? msg) (← hexArg? ctx) (← hexArg? rnd) with
    | some s => return emit s
    | none => return "FAIL"
  -- RejBoundedPoly's loop over 481 stream bytes (docs/decisions.md 176):
  -- the 256 coefficients as skEncode packs them, or FAIL.
  | ["mldsa87_eta_stream", s] => do
    let sb ← hexArg? s
    guard (sb.size == Spec.MlDsa.etaStreamBytes)
    match Spec.MlDsa.rejBoundedStream sb with
    | some values => return emit (Spec.MlDsa.packOffset values 2 3)
    | none => return "FAIL"
  -- SampleInBall's loop over 272 stream bytes (docs/decisions.md 307): the
  -- 256 coefficients as skEncode packs a polynomial of s1, at 3 bits for
  -- 2 minus each, or FAIL.
  | ["mldsa87_ball_stream", s] => do
    let sb ← hexArg? s
    guard (sb.size == Spec.MlDsa.ballBytes)
    match Spec.MlDsa.sampleInBallStream sb with
    | some c =>
      let values := c.map fun v => if v = Spec.MlDsa.q - 1 then (-1 : Int) else (v : Int)
      return emit (Spec.MlDsa.packOffset values 2 3)
    | none => return "FAIL"
  | ["mldsa87_sign_mu", sk, mu, rnd] => do
    match Spec.MlDsa.signMu (← hexArg? sk) (← hexArg? mu) (← hexArg? rnd) with
    | some s => return emit s
    | none => return "FAIL"
  | ["hmac", k, m] => do
    return emit (Spec.Hkdf.hmac (← hexArg? k) (← hexArg? m))
  | ["hkdf_extract", salt, ikm] => do
    return emit (Spec.Hkdf.extract (← hexArg? salt) (← hexArg? ikm))
  | ["hkdf_expand", prk, info, len] => do
    let l ← len.toNat?
    -- RFC 5869 §2.3 caps L at 255*HashLen; past it the one-octet counter wraps.
    if l > 255 * Spec.Hkdf.hashLen then return "ERR hkdf_expand len over 255*HashLen"
    return emit (Spec.Hkdf.expand (← hexArg? prk) (← hexArg? info) l)
  | ["expand_label", secret, label, ctx, len] => do
    let lab ← String.fromUTF8? (← hexArg? label)
    let c ← hexArg? ctx
    let l ← len.toNat?
    -- RFC 9846 §7.1: label<7..255> ("tls13 " + Label) and context<0..255>
    -- are one-byte vectors, so oversize inputs are unencodable; RFC 5869
    -- §2.3 caps L at 255*HashLen. Truncating instead would mint
    -- well-formed output for inputs the RFCs reject.
    if lab.utf8ByteSize + 6 > 255 then return "ERR expand_label label unencodable"
    if c.size > 255 then return "ERR expand_label context unencodable"
    if l > 255 * Spec.Hkdf.hashLen then return "ERR expand_label len over 255*HashLen"
    return emit (Spec.Hkdf.expandLabel (← hexArg? secret) lab c l)
  | ["schedule", psk, ecdhe, h1, h2] => do
    let (cHs, sHs, cAp, sAp) :=
      Spec.Hkdf.schedule (← hexArg? psk) (← hexArg? ecdhe) (← hexArg? h1) (← hexArg? h2)
    return s!"{emit cHs} {emit sHs} {emit cAp} {emit sAp}"
  -- The same five over SHA-384, TLS_AES_256_GCM_SHA384's hash (RFC 9846
  -- §7.1), with the bounds each one checks above at HashLen = 48.
  | ["hmac384", k, m] => do
    return emit (Spec.Hkdf.hmacWith Spec.Hkdf.sha384H (← hexArg? k) (← hexArg? m))
  | ["hkdf384_extract", salt, ikm] => do
    return emit (Spec.Hkdf.extractWith Spec.Hkdf.sha384H (← hexArg? salt) (← hexArg? ikm))
  | ["hkdf384_expand", prk, info, len] => do
    let l ← len.toNat?
    if l > 255 * Spec.Hkdf.sha384H.hashLen then return "ERR hkdf384_expand len over 255*HashLen"
    return emit (Spec.Hkdf.expandWith Spec.Hkdf.sha384H (← hexArg? prk) (← hexArg? info) l)
  -- HMAC and HKDF over SHA-512, which hash.h's calls take and no TLS 1.3
  -- suite runs (docs/decisions.md 246), with RFC 5869 §2.3's bound at
  -- HashLen = 64.
  | ["hmac512", k, m] => do
    return emit (Spec.Hkdf.hmacWith Spec.Hkdf.sha512H (← hexArg? k) (← hexArg? m))
  | ["hkdf512_extract", salt, ikm] => do
    return emit (Spec.Hkdf.extractWith Spec.Hkdf.sha512H (← hexArg? salt) (← hexArg? ikm))
  | ["hkdf512_expand", prk, info, len] => do
    let l ← len.toNat?
    if l > 255 * Spec.Hkdf.sha512H.hashLen then return "ERR hkdf512_expand len over 255*HashLen"
    return emit (Spec.Hkdf.expandWith Spec.Hkdf.sha512H (← hexArg? prk) (← hexArg? info) l)
  | ["expand_label384", secret, label, ctx, len] => do
    let lab ← String.fromUTF8? (← hexArg? label)
    let c ← hexArg? ctx
    let l ← len.toNat?
    if lab.utf8ByteSize + 6 > 255 then return "ERR expand_label384 label unencodable"
    if c.size > 255 then return "ERR expand_label384 context unencodable"
    if l > 255 * Spec.Hkdf.sha384H.hashLen then return "ERR expand_label384 len over 255*HashLen"
    return emit (Spec.Hkdf.expandLabelWith Spec.Hkdf.sha384H (← hexArg? secret) lab c l)
  | ["schedule384", psk, ecdhe, h1, h2] => do
    let (cHs, sHs, cAp, sAp) := Spec.Hkdf.scheduleWith Spec.Hkdf.sha384H
      (← hexArg? psk) (← hexArg? ecdhe) (← hexArg? h1) (← hexArg? h2)
    return s!"{emit cHs} {emit sHs} {emit cAp} {emit sAp}"
  | ["chacha20", key, nonce, counter, data] => do
    let k ← hexArg? key
    let n ← hexArg? nonce
    let ctr ← counter.toNat?
    guard (k.size == 32 && n.size == 12)
    -- UInt32.ofNat would alias 2^32 back onto 0; reject, never wrap.
    if ctr > 0xffffffff then return "ERR chacha20 counter over 32 bits"
    return emit (Spec.ChaCha.xor k n (UInt32.ofNat ctr) (← hexArg? data))
  | ["aes128", key, block] => do
    let k ← hexArg? key
    let b ← hexArg? block
    -- FIPS 197 fixes both at 128 bits, and this tree models no other
    -- key size and no other block size.
    guard (k.size == 16 && b.size == 16)
    return emit (Spec.Aes.encryptBlock k b)
  | ["aes256", key, block] => do
    let k ← hexArg? key
    let b ← hexArg? block
    -- FIPS 197 Table 3's Nk = 8: a 256-bit key and the one block size.
    guard (k.size == 32 && b.size == 16)
    return emit (Spec.Aes.encryptBlock256 k b)
  | ["aes128gcm_seal", key, iv, aad, pt] => do
    let k ← hexArg? key
    let n ← hexArg? iv
    -- AEAD_AES_128_GCM fixes the key at 128 bits, and gcm.h admits
    -- the 96-bit IV alone, so nothing else is in the shared domain.
    guard (k.size == 16 && n.size == 12)
    let (ct, tag) := Spec.Gcm.encrypt k n (← hexArg? aad) (← hexArg? pt)
    return s!"{emit ct} {emit tag}"
  | ["aes128gcm_open", key, iv, aad, ct, tag] => do
    let k ← hexArg? key
    let n ← hexArg? iv
    let t ← hexArg? tag
    guard (k.size == 16 && n.size == 12 && t.size == 16)
    -- A tag that does not match is FAIL in SP 800-38D §7.2, and the C
    -- answers 0 there, so the oracle says so rather than emitting bytes.
    match Spec.Gcm.decrypt? k n (← hexArg? aad) (← hexArg? ct) t with
    | some pt => return emit pt
    | none => return "fail"
  | ["aes256gcm_seal", key, iv, aad, pt] => do
    let k ← hexArg? key
    let n ← hexArg? iv
    -- AEAD_AES_256_GCM fixes the key at 256 bits; the IV is the 96 bits
    -- gcm.h admits, as for AES-128, or the 256 bits aes256_gcm.h takes.
    guard (k.size == 32 && (n.size == 12 || n.size == 32))
    let (ct, tag) := Spec.Gcm.encrypt k n (← hexArg? aad) (← hexArg? pt)
    return s!"{emit ct} {emit tag}"
  | ["aes256gcm_open", key, iv, aad, ct, tag] => do
    let k ← hexArg? key
    let n ← hexArg? iv
    let t ← hexArg? tag
    guard (k.size == 32 && (n.size == 12 || n.size == 32) && t.size == 16)
    match Spec.Gcm.decrypt? k n (← hexArg? aad) (← hexArg? ct) t with
    | some pt => return emit pt
    | none => return "fail"
  | ["ghash", key, aad, ct] => do
    let k ← hexArg? key
    -- The hash subkey is the forward cipher of a zero block under either
    -- key size (SP 800-38D §7.1 step 1).
    guard (k.size == 16 || k.size == 32)
    return emit (Spec.Gcm.ghash k (← hexArg? aad) (← hexArg? ct))
  -- The QUIC rows name the version by its Version field in decimal, and a
  -- field neither RFC 9001 nor RFC 9369 defines is outside the protocol:
  -- the C refuses one with CH_EINVAL before it derives a key.
  | ["quic_initial_keys", field, dcid, direction] => do
    let version ← quicVersion? field
    let d ← hexArg? dcid
    -- RFC 9000 §17.2 caps a version 1 connection ID at 20 bytes, RFC 9369
    -- keeps the cap, and aes_public_key_initial refuses a longer one
    -- rather than truncating.
    if d.size > 20 then return "ERR quic_initial_keys dcid over 20 bytes"
    let client ← match direction with
      | "client" => some true
      | "server" => some false
      | _ => none
    let (key, iv, hp) := Spec.Quic.initialKeys version d client
    return s!"{emit key} {emit iv} {emit hp}"
  | ["quic_packet_keys", field, secret, keyLen] => do
    let version ← quicVersion? field
    let s ← hexArg? secret
    let l ← keyLen.toNat?
    -- A SHA-256 traffic secret, and the key length of an AEAD QUIC uses:
    -- AES-128-GCM's 16 bytes or ChaCha20-Poly1305's and AES-256-GCM's 32.
    guard (s.size == 32 && (l == 16 || l == 32))
    let (key, iv, hp) := Spec.Quic.packetKeys version s l
    return s!"{emit key} {emit iv} {emit hp}"
  | ["quic_key_update", field, secret] => do
    let version ← quicVersion? field
    let s ← hexArg? secret
    guard (s.size == 32)
    -- RFC 9001 §6.1: the next secret, and the ChaCha20-Poly1305 key and
    -- IV the next phase derives from it.
    let next := Spec.Quic.nextSecret version s
    let (key, iv, _) := Spec.Quic.packetKeys version next 32
    return s!"{emit next} {emit key} {emit iv}"
  | ["quic_retry_tag", field, pseudo] => do
    let version ← quicVersion? field
    return emit (Spec.Quic.retryTag version (← hexArg? pseudo))
  | ["poly1305", key, msg] => do
    let k ← hexArg? key
    guard (k.size == 32)
    return emit (Spec.Poly.mac k (← hexArg? msg))
  | ["aead_seal", key, nonce, aad, pt] => do
    let k ← hexArg? key
    let n ← hexArg? nonce
    guard (k.size == 32 && n.size == 12)
    return emit (Spec.Aead.seal k n (← hexArg? aad) (← hexArg? pt))
  | ["aead_open", key, nonce, aad, ct, tag] => do
    let k ← hexArg? key
    let n ← hexArg? nonce
    let t ← hexArg? tag
    guard (k.size == 32 && n.size == 12 && t.size == 16)
    match Spec.Aead.open? k n (← hexArg? aad) (← hexArg? ct) t with
    | some pt => return emit pt
    | none => return "FAIL"
  | ["rec_seal", secret, seq, ctype, pt] => do
    let s ← hexArg? secret
    let q ← seq.toNat?
    let c ← ctype.toNat?
    let p ← hexArg? pt
    guard (s.size == 32 && c < 256)
    -- RFC 9846 §5.1 caps sender plaintext at 2^14, and §5.3 stops one
    -- before the u64 sequence wraps (the C refuses UINT64_MAX). Untended,
    -- both would truncate mod 2^16 / 2^64 into valid-looking records.
    if p.size > 0x4000 then return "ERR rec_seal plaintext over 2^14"
    if q >= 0xffffffffffffffff then return "ERR rec_seal seq at the wrap guard"
    return emit (Spec.Record.seal s q (UInt8.ofNat c) p)
  | ["rec_open", secret, seq, rec] => do
    let s ← hexArg? secret
    let q ← seq.toNat?
    let r ← hexArg? rec
    guard (s.size == 32)
    -- RFC 9846 §5.3 keeps the reader's sequence number 64-bit and unwrapped,
    -- the same guard rec_seal stops at; past it the nonce would repeat.
    if q >= 0xffffffffffffffff then return "ERR rec_open seq at the wrap guard"
    -- One reply for every refusal: the RFC's alerts differ (record_overflow,
    -- bad_record_mac, unexpected_message) but the oracle compares the
    -- accept/refuse boundary, and distinct strings would flag a spec-and-C
    -- disagreement about which MUST fired first as a mismatch.
    match Spec.Record.open? s q r with
    | some (content, ctype) => return s!"ok {ctype.toNat} {emit content}"
    | none => return "ERR rec_open reject"
  | ["xwing_encapsulation_key", sk] => do
    let k ← hexArg? sk
    guard (k.size == 32)
    return emit (Spec.XWing.encapsulationKey k)
  | ["xwing_encaps", pk, eseed] => do
    let p ← hexArg? pk
    let e ← hexArg? eseed
    guard (p.size == 1216 && e.size == 64)
    match Spec.XWing.encaps p e with
    | some (ct, ss) => return s!"{emit ct} {emit ss}"
    | none => return "FAIL"
  | ["xwing_decaps", sk, ct] => do
    let k ← hexArg? sk
    let c ← hexArg? ct
    guard (k.size == 32 && c.size == 1120)
    match Spec.XWing.decaps k c with
    | some ss => return emit ss
    | none => return "FAIL"
  | ["x25519", scalar, point] => do
    let k ← hexArg? scalar
    let u ← hexArg? point
    guard (k.size == 32 && u.size == 32)
    return emit (Spec.X25519.scalarMult k u)
  | ["x25519_ladder", scalar, point] => do
    -- x25519_wide_ladder of x25519_wide.c: the ladder on the scalar's bytes as they come, with
    -- no clamp. The ladder reads bits 254 down to 0, so bit 0 may be 1, and its last swap runs.
    let k ← hexArg? scalar
    let u ← hexArg? point
    guard (k.size == 32 && u.size == 32)
    return emit (Spec.X25519.encodeUCoordinate
      (Spec.X25519.ladder (bytesToNatLE k) (Spec.X25519.decodeUCoordinate u)))
  | ["x25519_base", scalar] => do
    let k ← hexArg? scalar
    guard (k.size == 32)
    return emit (Spec.X25519.base k)
  | ["x25519_adx_mul", a, b] => do
    -- adx_mul of x25519_adx.c (Spec/X25519Adx.lean). Each element, and the answer, is 32
    -- big-endian bytes: a value below 2^256, not reduced mod p, as the C's four words hold it.
    let x ← adxElement? a
    let y ← adxElement? b
    return adxEmit (Spec.X25519Adx.mul x y)
  | ["x25519_adx_add", a, b] => do
    -- adx_add, as x25519_adx_mul.
    let x ← adxElement? a
    let y ← adxElement? b
    return adxEmit (Spec.X25519Adx.add x y)
  | ["x25519_adx_sub", a, b] => do
    -- adx_sub, as x25519_adx_mul.
    let x ← adxElement? a
    let y ← adxElement? b
    return adxEmit (Spec.X25519Adx.sub x y)
  | ["x25519_adx_mul_a24", a] => do
    -- adx_mul_a24, as x25519_adx_mul.
    let x ← adxElement? a
    return adxEmit (Spec.X25519Adx.mulA24 x)
  | ["x25519_adx_reduce", a] => do
    -- adx_reduce, as x25519_adx_mul: the answer is the value below p.
    let x ← adxElement? a
    return adxEmit (Spec.X25519Adx.reduce x)
  | ["p256_adx_mul", a, b] => do
    -- p256_adx_mul_mont of p256_adx_asm.h, as test/p256_adx_model.h writes it
    -- (Spec/P256Adx.lean). Each element, and the answer, is 32 big-endian bytes; the C's
    -- square is this row of a and a.
    let x ← adxElement? a
    let y ← adxElement? b
    return adxEmit (Spec.P256Adx.mulMont x y)
  | ["p256_arm64_mul", a, b] => do
    -- p256_arm64_mul_mont of p256_arm64_asm.h, as test/p256_arm64_model.h writes it: four rows
    -- of p256_wide_mul_row, then model_reduce of test/p256_adx_model.h. So mulMont is its model
    -- too, and mulMont_lt and mulMont_mod are its theorems (Spec/P256Adx.lean). The C's square
    -- is this row of a and a.
    let x ← adxElement? a
    let y ← adxElement? b
    return adxEmit (Spec.P256Adx.mulMont x y)
  | ["p256_adx_reduce", t] => do
    -- model_reduce of test/p256_adx_model.h: eight words as 64 big-endian bytes, the answer as
    -- 32.
    let w ← hexArg? t
    guard (w.size == 64)
    return adxEmit (Spec.P256Adx.reduce (bytesToNatBE w))
  | ["x25519_edwards_add", x, y, z, t, yPlusX, yMinusX, xy2d] => do
    -- add_entry, then to_extended, of x25519_wide_edwards.h (Spec/X25519Edwards.lean).
    let e ← edwardsElements? [x, y, z, t, yPlusX, yMinusX, xy2d]
    let o := Spec.X25519Edwards.toExtended (Spec.X25519Edwards.addEntry
      ⟨e[0]!, e[1]!, e[2]!, e[3]!⟩ ⟨e[4]!, e[5]!, e[6]!⟩)
    return emitEdwards [o.x, o.y, o.z, o.t]
  | ["x25519_edwards_double", x, y, z, t] => do
    -- double_point, then to_extended, the same way.
    let e ← edwardsElements? [x, y, z, t]
    let o := Spec.X25519Edwards.toExtended (Spec.X25519Edwards.doublePoint
      ⟨e[0]!, e[1]!, e[2]!, e[3]!⟩)
    return emitEdwards [o.x, o.y, o.z, o.t]
  | ["x25519_edwards_u", x, y, z, t] => do
    -- The u x25519_wide_base_mul writes last, (Z + Y) / (Z - Y).
    let e ← edwardsElements? [x, y, z, t]
    return emitEdwards [Spec.X25519Edwards.toU ⟨e[0]!, e[1]!, e[2]!, e[3]!⟩]
  | ["drbg", key, nstr] => do
    let k ← hexArg? key
    let n ← nstr.toNat?
    guard (k.size == 32 && n <= 4096)
    let (k2, out) := Spec.Drbg.next k n
    return s!"{emit k2} {emit out}"
  -- The first request after seeding. The C asserts on a seed shorter
  -- than seedMin, so the op refuses one rather than answer for a call
  -- the C never completes.
  | ["drbg_seed", seed, nstr] => do
    let s ← hexArg? seed
    let n ← nstr.toNat?
    guard (s.size >= Spec.Drbg.seedMin && n <= 4096)
    let (k2, out) := Spec.Drbg.next (Spec.Drbg.seedKey s) n
    return s!"{emit k2} {emit out}"
  | ["traffic_upd", secret] => do
    let s ← hexArg? secret
    guard (s.size == 32)
    return emit (Spec.Record.nextSecret s)
  -- ch_writable_len at the limit record_plaintext_max answers, the count
  -- records_before_key_update answers and the records records_per_key
  -- answers: SIZE_MAX for a ChaCha20-Poly1305 key and for a build with no
  -- AES-GCM suite, and the count is 0 while key_update_pending is set. Every number
  -- is decimal, and so is the reply.
  | ["writable_len", cap, limit, before, perKey] => do
    let c ← cap.toNat?
    let l ← limit.toNat?
    let r ← before.toNat?
    let k ← perKey.toNat?
    return toString (Spec.TlsWrite.writableLen c l r k)
  -- ch_writable_len in a TRANSPORT=tcp-nonblocking build, through
  -- writable_len_in_place (tls_write_rules.h): the cap, the limit and the
  -- records per key, each decimal, and so is the reply.
  | ["writable_len_in_place", cap, limit, perKey] => do
    let c ← cap.toNat?
    let l ← limit.toNat?
    let k ← perKey.toNat?
    return toString (Spec.TlsWrite.writableLenInPlace c l k)
  -- ch_seal_len_max in a TRANSPORT=tcp-nonblocking build, through
  -- seal_len_max_in_place (tls_write_rules.h): the cap, the limit, the records
  -- per key and the records before a KeyUpdate, each decimal, and so is the
  -- reply.
  | ["seal_len_max_in_place", cap, limit, perKey, before] => do
    let c ← cap.toNat?
    let l ← limit.toNat?
    let k ← perKey.toNat?
    let b ← before.toNat?
    return toString (Spec.TlsWrite.sealLenMaxInPlace c l k b)
  | ["handshake_sequence", mode, letters] => do
    let m ← match mode with
      | "psk" => some Spec.Handshake.Mode.psk
      | "pinned" => some Spec.Handshake.Mode.pinned
      | _ => none
    let msgs ← Spec.Handshake.seq? (if letters == "-" then "" else letters)
    return if Spec.Handshake.accepts m msgs then "1" else "0"
  -- The four RFC 9846 §4 message parsers take one whole Handshake
  -- structure — msg_type, uint24 length, body — and reply with the
  -- fields the client needs. Every refusal is one string, as `rec_open`
  -- does: the RFC fixes different alerts for different checks (§4.3's
  -- illegal_parameter and unsupported_extension, §9.2's
  -- missing_extension, §6.2's decode_error) and some it leaves to the
  -- implementation, so distinct strings would flag a spec-and-C
  -- disagreement about which MUST fired first as a mismatch. The alert
  -- itself lives in the model, where `Spec.HandshakeParser.Alert` names it.
  | ["hs_server_hello", mode, kex, suite, msg] => do
    let m ← hexArg? msg
    -- `psk` and `nopsk` are handshake_parser.h's `psk_mode`: whether this
    -- client's ClientHello offered a PSK, which RFC 9846 §4.3 makes
    -- the test for whether a pre_shared_key response is admissible.
    let offered ← match mode with
      | "psk" => some true
      | "nopsk" => some false
      | _ => none
    -- `x25519` and `pq` are the Makefile's KEX values for the builds
    -- that offer one group. `two-groups` is the TRUST=webpki build,
    -- which lists X25519MLKEM768, x25519 and secp256r1 and sends a key
    -- share for the first two. The token fixes the groups a ServerHello
    -- may select and the groups a HelloRetryRequest may name: secp256r1
    -- in that build and none in the others. The selected group fixes the
    -- share size.
    let k ← Spec.HandshakeParser.kexOf? kex
    -- `chacha` and `aesgcm` are the Makefile's SUITE values. `aesgcm` is
    -- the SUITE=aesgcm TRUST=webpki client, which offers
    -- TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256 and
    -- TLS_AES_256_GCM_SHA384; every
    -- other client build offers the first alone and takes `chacha`. The
    -- token fixes the suites a ServerHello or HelloRetryRequest may carry.
    let s ← Spec.HandshakeParser.suiteOf? suite
    -- Both accepted replies end with the cipher_suite in decimal.
    return match Spec.HandshakeParser.parseServerHello k s offered m with
      | .ok (.serverHello f) =>
        s!"sh {f.group} {emit f.keyExchange} {emitNat? f.selectedIdentity} {f.cipherSuite}"
      -- The cookie's hex and the selected group in decimal, `-` for
      -- each one the retry does not carry. An accepted cookie is never
      -- empty, so `-` names only an absent one.
      | .ok (.helloRetryRequest f) =>
        s!"hrr {(f.cookie.map emit).getD "-"} {emitNat? f.selectedGroup} {f.cipherSuite}"
      | .error _ => "ERR hs_server_hello reject"
  | ["hs_encrypted_extensions", sni, alpn, certTypes, msg] => do
    let m ← hexArg? msg
    -- `sni` and `nosni` say whether the ClientHello sent server_name:
    -- the TRUST=webpki build does when its configuration has a
    -- hostname, the raw and ca builds never do, and RFC 6066 §3 admits
    -- the acknowledgement only in the first case.
    let sent ← match sni with
      | "sni" => some true
      | "nosni" => some false
      | _ => none
    -- `alpn` carries the protocols the ClientHello offered, as the hex
    -- of the ProtocolNameList it sent, or "-" for a hello that offered
    -- none (RFC 7301 §3.1). Only a TRUST=webpki build offers any.
    let offered ← match alpn with
      | "-" => some []
      | hex => do
        let bytes ← hexArg? hex
        Spec.HandshakeParser.protocolNames? bytes
    -- `certTypes` carries the CertificateType values the ClientHello's
    -- server_certificate_type offered, as the hex of that list, one
    -- octet per type (RFC 7250 §4.1), or "-" for a hello that sent no
    -- such extension. Only a TRUST=webpki build with SPKI pins sends one.
    let typesOffered ← match certTypes with
      | "-" => some []
      | hex => do
        let bytes ← hexArg? hex
        some (bytes.toList.map (·.toNat))
    return match Spec.HandshakeParser.parseEncryptedExtensions sent offered typesOffered m with
      | .ok f =>
        s!"ok {emitNat? f.recordSizeLimit} {emitNat? f.alpnSelected} {emitNat? f.serverCertType}"
      | .error _ => "ERR hs_encrypted_extensions reject"
  | ["hs_certificate", msg] => do
    let m ← hexArg? msg
    return match Spec.HandshakeParser.parseCertificate m with
      | .ok f => s!"ok {f.entryCount} {emit f.leafCert}"
      | .error _ => "ERR hs_certificate reject"
  | ["hs_certificate_verify", alg, msg] => do
    -- `rsa` and `p256` are the pinned builds' one scheme; `webpki` is
    -- the TRUST=webpki build's five-scheme offer.
    let offer ← Spec.HandshakeParser.offerOf? alg
    let m ← hexArg? msg
    return match Spec.HandshakeParser.parseCertificateVerify offer m with
      | .ok f => s!"ok {f.algorithm} {emit f.signature}"
      | .error _ => "ERR hs_certificate_verify reject"
  | ["hs_verify_content", hash] => do
    let h ← hexArg? hash
    -- RFC 9846 §4.5.2 signs over the transcript hash: SHA-256's 32
    -- bytes under TLS_CHACHA20_POLY1305_SHA256 and
    -- TLS_AES_128_GCM_SHA256, SHA-384's 48 under TLS_AES_256_GCM_SHA384.
    guard (h.size == 32 || h.size == 48)
    return emit (Spec.HandshakeParser.verifyContent h)
  | ["p256_pub", d] => do
    let db ← hexArg? d
    guard (db.size == 32)
    match Spec.P256.pubKey? (bytesToNatBE db) with
    | some pub => return emit pub
    | none => return "FAIL"
  | ["p521_pub", d] => do
    -- p521_ecdh_keygen's public key for a scalar: X then Y, 66 bytes each.
    let db ← hexArg? d
    guard (db.size == 66)
    match Spec.P521.pubKey? (bytesToNatBE db) with
    | some pub => return emit pub
    | none => return "FAIL"
  | ["p521_ecdh", d, point] => do
    -- p521_ecdh: the secret of a 66-byte scalar and a 133-byte point, or FAIL for a refusal. A
    -- point whose first byte is not 0x04 is refused, as RFC 9846 §4.3.8.2 has it.
    let db ← hexArg? d
    let pb ← hexArg? point
    guard (db.size == 66 && pb.size == 133)
    if pb[0]! != 4 then return "FAIL"
    let qx := bytesToNatBE (pb.extract 1 67)
    let qy := bytesToNatBE (pb.extract 67 133)
    match Spec.P521.ecdh? (bytesToNatBE db) qx qy with
    | some secret => return emit secret
    | none => return "FAIL"
  | ["p256_sign", d, k, hash] => do
    let db ← hexArg? d
    let kb ← hexArg? k
    let h ← hexArg? hash
    guard (db.size == 32 && kb.size == 32 && h.size == 32)
    match Spec.P256.ecdsaSign (bytesToNatBE db) (bytesToNatBE kb) (bytesToNatBE h) with
    | some (r, s) =>
      return s!"{bytesToHex (natToBytesBE r 32)} {bytesToHex (natToBytesBE s 32)}"
    | none => return "FAIL"
  | ["p256_sign_rfc6979", d, hash] => do
    -- p256_sign: the nonce RFC 6979 derives from d and the hash (Spec/P256Nonce.lean).
    let db ← hexArg? d
    let h ← hexArg? hash
    guard (db.size == 32 && h.size == 32)
    match Spec.P256Nonce.sign? (bytesToNatBE db) h none with
    | some (r, s) =>
      return s!"{bytesToHex (natToBytesBE r 32)} {bytesToHex (natToBytesBE s 32)}"
    | none => return "FAIL"
  | ["p256_sign_hedged", d, noise, hash] => do
    -- p256_sign_hedged: the nonce the hedged form derives from d, 32 bytes of noise and the hash.
    let db ← hexArg? d
    let zb ← hexArg? noise
    let h ← hexArg? hash
    guard (db.size == 32 && zb.size == 32 && h.size == 32)
    match Spec.P256Nonce.sign? (bytesToNatBE db) h (some zb) with
    | some (r, s) =>
      return s!"{bytesToHex (natToBytesBE r 32)} {bytesToHex (natToBytesBE s 32)}"
    | none => return "FAIL"
  | ["p256_verify", pub, hash, r, s] => do
    let pb ← hexArg? pub
    let h ← hexArg? hash
    let rb ← hexArg? r
    let sb ← hexArg? s
    guard (pb.size == 64 && h.size == 32 && rb.size == 32 && sb.size == 32)
    return if Spec.P256.ecdsaVerify pb h (bytesToNatBE rb) (bytesToNatBE sb) then "1" else "0"
  | ["p256_to_jacobian", x, y, z] => do
    -- p256_wide_point_to_jacobian's homogeneous X, Y and Z, each 32 big-endian bytes below p,
    -- out of the Montgomery domain on both sides (Spec/P256WidePoint.lean).
    let field ← p256Coordinates? [x, y, z]
    let o := Spec.P256WidePoint.toJacobian ⟨field[0]!, field[1]!, field[2]!⟩
    return " ".intercalate ([o.x, o.y, o.z].map fun v => bytesToHex (natToBytesBE v.val 32))
  | ["p256_from_jacobian", x, y, z] => do
    -- p256_wide_point_from_jacobian's Jacobian X, Y and Z, the same way.
    let field ← p256Coordinates? [x, y, z]
    let o := Spec.P256WidePoint.fromJacobian ⟨field[0]!, field[1]!, field[2]!⟩
    return " ".intercalate ([o.x, o.y, o.z].map fun v => bytesToHex (natToBytesBE v.val 32))
  | ["p256_double_jacobian", x, y, z] => do
    -- p256_wide_point_double_jacobian's Jacobian X, Y and Z, the same way.
    let field ← p256Coordinates? [x, y, z]
    let o := Spec.P256WidePoint.doubleJacobian ⟨field[0]!, field[1]!, field[2]!⟩
    return " ".intercalate ([o.x, o.y, o.z].map fun v => bytesToHex (natToBytesBE v.val 32))
  | ["p256_half", x] => do
    -- p256_wide_fe_half's element, 32 big-endian bytes below p, halved as it is: the product of
    -- the element and the inverse of 2 that doubleJacobian reads (Spec/P256WidePoint.lean).
    let field ← p256Coordinates? [x]
    let o := ⅟(2 : ZMod Spec.P256.p) * field[0]!
    return bytesToHex (natToBytesBE o.val 32)
  | ["p256_add_jacobian_incomplete", x, y, z, x2, y2, z2] => do
    -- p256_wide_point_add_jacobian_incomplete's two Jacobian points, the same way.
    let field ← p256Coordinates? [x, y, z, x2, y2, z2]
    let o := Spec.P256WidePoint.addJacobianIncomplete ⟨field[0]!, field[1]!, field[2]!⟩
      ⟨field[3]!, field[4]!, field[5]!⟩
    return " ".intercalate ([o.x, o.y, o.z].map fun v => bytesToHex (natToBytesBE v.val 32))
  | ["p256_add_jacobian_affine_incomplete", x, y, z, x2, y2] => do
    -- p256_wide_point_add_jacobian_affine_incomplete's Jacobian X, Y and Z and affine x and y,
    -- the same way.
    let field ← p256Coordinates? [x, y, z, x2, y2]
    let o := Spec.P256WidePoint.addJacobianAffineIncomplete ⟨field[0]!, field[1]!, field[2]!⟩
      ⟨field[3]!, field[4]!⟩
    return " ".intercalate ([o.x, o.y, o.z].map fun v => bytesToHex (natToBytesBE v.val 32))
  | ["p256_add_affine_incomplete", x, y, z, x2, y2] => do
    -- p256_wide_point_add_affine_incomplete's projective X, Y and Z and affine x and y, each
    -- 32 big-endian bytes below p, out of the Montgomery domain on both sides
    -- (Spec/P256WidePoint.lean).
    let field ← p256Coordinates? [x, y, z, x2, y2]
    let o := Spec.P256WidePoint.addAffineIncomplete ⟨field[0]!, field[1]!, field[2]!⟩
      ⟨field[3]!, field[4]!⟩
    return " ".intercalate ([o.x, o.y, o.z].map fun v => bytesToHex (natToBytesBE v.val 32))
  | ["p256_wide_inverse", modulus, value] => do
    -- p256_wide_inverse's modulus and y, each 32 big-endian bytes, y below the modulus and the
    -- modulus odd; the answer is the model's 17 rounds (Spec/P256WideInverse.lean), 32 bytes.
    let mb ← hexArg? modulus
    let yb ← hexArg? value
    guard (mb.size == 32 && yb.size == 32)
    let m := bytesToNatBE mb
    let y := bytesToNatBE yb
    guard (m % 2 == 1 && y < m)
    return bytesToHex (natToBytesBE (Spec.P256WideInverse.inverse m y).val 32)
  | ["p256_wide_inverse_public", modulus, value] => do
    -- p256_wide_inverse_public's modulus and y, the same way: the rounds stopped at the first
    -- zero a (Spec/P256WideInverse.lean).
    let mb ← hexArg? modulus
    let yb ← hexArg? value
    guard (mb.size == 32 && yb.size == 32)
    let m := bytesToNatBE mb
    let y := bytesToNatBE yb
    guard (m % 2 == 1 && y < m)
    return bytesToHex (natToBytesBE (Spec.P256WideInverse.inversePublic m y).val 32)
  | ["rsa_ifma_product", words, m0inv, modulus, a, b] => do
    -- almost_montgomery_product on a and b below 2m, under an m of `words` 64-bit words and
    -- m0inv, its -m⁻¹ mod 2^52 in decimal; m, a and b are big-endian hex of any length. The
    -- answer is the laneCount n lanes of the model's product (Spec/RsaIfma.lean), 8 big-endian
    -- bytes each, lane 0 first. The guard is product_mul's hypotheses.
    let k ← words.toNat?
    let inverse ← m0inv.toNat?
    let m := bytesToNatBE (← hexArg? modulus)
    let x := bytesToNatBE (← hexArg? a)
    let y := bytesToNatBE (← hexArg? b)
    let n := Spec.RsaIfma.digitCount k
    guard (n ≤ 128 && m < 2 ^ (64 * k) && (inverse * m + 1) % 2 ^ 52 == 0 && x < 2 * m &&
      y < 2 * m)
    return bytesToHex ((Spec.RsaIfma.product n inverse x y m).foldl
      (fun out lane => out ++ natToBytesBE lane 8) ByteArray.empty)
  | ["rsa_ifma_normalize", lanes] => do
    -- normalize_digits on registers of eight lanes, each 8 big-endian bytes, lane 0 first; the
    -- answer is the model's normalize of the same lanes, written the same way.
    let bytes ← hexArg? lanes
    guard (bytes.size > 0 && bytes.size % 64 == 0)
    let count := bytes.size / 8
    let values := (List.range count).toArray.map fun j =>
      bytesToNatBE (bytes.extract (8 * j) (8 * j + 8))
    let normalized := Spec.RsaIfma.normalize (Spec.RsaIfma.lanesOf values)
    return bytesToHex ((List.range count).foldl
      (fun out j => out ++ natToBytesBE (normalized j) 8) ByteArray.empty)
  | ["rsa_ifma_power_of_two", words, modulus, exponent] => do
    -- power_of_two_mod under an odd m of `words` 64-bit words whose top bit is set, 8 * words
    -- big-endian bytes, and an exponent in decimal from 64 (words - 1) to 64 (words + 128); the
    -- answer is the model's power of two (Spec/RsaIfma.lean), 8 * words bytes.
    let k ← words.toNat?
    let e ← exponent.toNat?
    let mb ← hexArg? modulus
    guard (mb.size == 8 * k)
    let m := bytesToNatBE mb
    guard (m % 2 == 1 && 2 ^ (64 * k - 1) ≤ m && 64 * (k - 1) ≤ e && e ≤ 64 * (k + 128))
    return bytesToHex (natToBytesBE (Spec.RsaIfma.powerOfTwoMod m k e) (8 * k))
  | ["rsa_ifma_public", words, modulus, base] => do
    -- rsa_vp1_cpu's IFMA path: base^65537 mod m for an odd m of `words` 64-bit words whose top
    -- bit is set and a base of the same 8 * words big-endian bytes. The answer is the model's
    -- publicOp under m's -m⁻¹ mod 2^52 and the model's power_of_two_mod (Spec/RsaIfma.lean).
    let k ← words.toNat?
    let mb ← hexArg? modulus
    let bb ← hexArg? base
    guard (mb.size == 8 * k && bb.size == 8 * k && Spec.RsaIfma.digitCount k ≤ 128)
    let m := bytesToNatBE mb
    guard (m % 2 == 1 && 2 ^ (64 * k - 1) ≤ m)
    let inverse := Spec.RsaIfma.m0invOf m
    guard ((inverse * m + 1) % 2 ^ 52 == 0)
    let digitR2 := Spec.RsaIfma.powerOfTwoMod m k (104 * Spec.RsaIfma.digitCount k)
    return bytesToHex
      (natToBytesBE (Spec.RsaIfma.publicOp k inverse m (bytesToNatBE bb) digitR2) (8 * k))
  | ["rsa_ifma_sign_power", words, modulus, base, exponent] => do
    -- rsa_ifma_sign_power_pair for one prime: base^e R mod m in rsa_mont64.c's domain,
    -- R = 2^(64 words), for an odd m of `words` 64-bit words, 8 * words big-endian bytes, a base
    -- in that domain below m in as many bytes, and the exponent's bytes, most significant first.
    -- The answer is the model's signPower under m's -m⁻¹ mod 2^52 and 2^(64 words) mod m
    -- (Spec/RsaIfma.lean), 8 * words bytes. The guard is signPower_eq's hypotheses.
    let k ← words.toNat?
    let mb ← hexArg? modulus
    let bb ← hexArg? base
    let eb ← hexArg? exponent
    guard (mb.size == 8 * k && bb.size == 8 * k && Spec.RsaIfma.digitCount k ≤ 128)
    let m := bytesToNatBE mb
    let x := bytesToNatBE bb
    guard (m % 2 == 1 && x < m)
    let inverse := Spec.RsaIfma.m0invOf m
    guard ((inverse * m + 1) % 2 ^ 52 == 0)
    let e := eb.toList.map (·.toNat)
    return bytesToHex
      (natToBytesBE (Spec.RsaIfma.signPower k inverse m (2 ^ (64 * k) % m) x e) (8 * k))
  | ["poly1305_ifma_group", digits, message, first, second] => do
    -- One group of poly1305_ifma.c's loop on eight lanes: the lanes' digits, the group's 256
    -- bytes and the digits of its two multipliers, each register as `ifmaRegister?` reads it. The
    -- answer is `groupStep` on each lane (Spec/Poly1305Ifma.lean), lane l taking blocks
    -- `blockOf l` and `8 + blockOf l`, written the same way. The guard is the hypotheses of
    -- `groupStep_bounds` the bytes do not give.
    let h ← ifmaRegister? (← hexArg? digits)
    let x ← ifmaRegister? (← hexArg? first)
    let y ← ifmaRegister? (← hexArg? second)
    let m ← hexArg? message
    guard (m.size == 256 && (List.finRange 8).all fun l =>
      decide (Spec.Poly1305Ifma.Fits (h l)) && decide (Spec.Poly1305Ifma.Fits (x l)) &&
        decide (Spec.Poly1305Ifma.Fits (y l)))
    return bytesToHex (ifmaRegisterBytes fun l =>
      let b := Spec.Poly1305Ifma.blockOf l
      Spec.Poly1305Ifma.groupStep (h l) (ifmaBlock m b) (ifmaBlock m (8 + b))
        (Spec.Poly1305Ifma.complete (x l)) (Spec.Poly1305Ifma.complete (y l)))
  | ["poly1305_vector_blocks", pairs, r, h, message] => do
    -- poly1305_vector_blocks of poly1305_vector.c (Spec/Poly1305Vector.lean's `entry`): passes of
    -- `pairs` pairs, 4 as NEON runs them or 2 as SSE2 does, from r's and the accumulator's words,
    -- each as `vectorWords?` reads them, over whole groups of 64 bytes. The answer is the
    -- accumulator's five words, written the same way. The guard is the entry's contract and the
    -- bounds poly1305.c's loop keeps, which `passStep_bounds` takes.
    let pairsMax ← pairs.toNat?
    guard (pairsMax == 2 || pairsMax == 4)
    let rw ← vectorWords? (← hexArg? r)
    let hw ← vectorWords? (← hexArg? h)
    let m ← hexArg? message
    guard (m.size > 0 && m.size % 64 == 0)
    guard (decide (Spec.Poly1305Vector.PowerFits rw) && decide (Spec.Poly1305Vector.PowerFits hw))
    let block := fun (j : Nat) => Spec.Poly1305Vector.blockWords
      (bytesToNatLE (m.extract (16 * j) (16 * j + 8)))
      (bytesToNatLE (m.extract (16 * j + 8) (16 * j + 16)))
    let out := Spec.Poly1305Vector.entry pairsMax rw hw block (m.size / 64)
    return bytesToHex ([out.w0, out.w1, out.w2, out.w3, out.w4].foldl
      (init := ByteArray.empty) fun acc x => acc ++ natToBytesBE x 4)
  | ["poly1305_wide_blocks", key, acc, message] => do
    -- poly1305_wide_block of poly1305_wide.h (Spec/Poly1305Wide.lean's `block`) once for each
    -- 16 bytes of the message, from r0 and r1 (16 bytes, 8 big-endian bytes each) and the
    -- accumulator's h0, h1 and h2 (24 bytes the same way). The answer is the accumulator after
    -- them, written the same way. The guard is the step's contract: r0 and r1 below 2 ^ 60, r1 a
    -- multiple of 4, h0 and h1 below 2 ^ 64, and h2 at most 4.
    let kb ← hexArg? key
    let ab ← hexArg? acc
    let m ← hexArg? message
    guard (kb.size == 16 && ab.size == 24 && m.size % 16 == 0)
    let limb := fun (b : ByteArray) (i : Nat) => bytesToNatBE (b.extract (8 * i) (8 * i + 8))
    let k : Spec.Poly1305Wide.Key := ⟨limb kb 0, limb kb 1⟩
    let a : Spec.Poly1305Wide.Acc := ⟨limb ab 0, limb ab 1, limb ab 2⟩
    guard (k.r0 < 2 ^ 60 && k.r1 < 2 ^ 60 && k.r1 % 4 == 0 && a.h2 ≤ 4)
    let out := (List.range (m.size / 16)).foldl (init := a) fun a j =>
      Spec.Poly1305Wide.block a k (bytesToNatLE (m.extract (16 * j) (16 * j + 8)))
        (bytesToNatLE (m.extract (16 * j + 8) (16 * j + 16)))
    return bytesToHex (natToBytesBE out.h0 8 ++ natToBytesBE out.h1 8 ++ natToBytesBE out.h2 8)
  | ["poly1305_ifma_powers", words] => do
    -- compute_powers from r's five 26-bit words, 4 big-endian bytes each, word 0 first. The
    -- answer is the model's last_first, last_second, by_16 and by_8, each register as
    -- `ifmaRegister?` reads one.
    let b ← hexArg? words
    guard (b.size == 20)
    let w := fun (i : Nat) => bytesToNatBE (b.extract (4 * i) (4 * i + 4))
    guard ((List.range 5).all fun i => w i < 2 ^ 26)
    let powers := Spec.Poly1305Ifma.computePowers
      (Spec.Poly1305Ifma.digitsOfWords (w 0) (w 1) (w 2) (w 3) (w 4))
    return bytesToHex (ifmaRegisterBytes powers.lastFirst ++ ifmaRegisterBytes powers.lastSecond ++
      ifmaRegisterBytes powers.by16 ++ ifmaRegisterBytes powers.by8)
  | ["rsa_adx_mul", words, m0inv, modulus, a, b] => do
    -- rsa_mont64_adx_mul of rsa_mont64_adx.c, as test/rsa_mont64_adx_model.h writes it
    -- (Spec/RsaMont64Adx.lean): a b R⁻¹ mod m for a and b below m, under an m of `words` 64-bit
    -- words and m0inv, its -m⁻¹ mod 2^64 in decimal; m, a and b are big-endian hex of any
    -- length. The answer is 8 * words big-endian bytes. The guard is montMul_lt's hypotheses.
    let k ← words.toNat?
    let inverse ← m0inv.toNat?
    let m := bytesToNatBE (← hexArg? modulus)
    let x := bytesToNatBE (← hexArg? a)
    let y := bytesToNatBE (← hexArg? b)
    guard (m < 2 ^ (64 * k) && (m * inverse + 1) % 2 ^ 64 == 0 && x < m && y < m)
    return bytesToHex (natToBytesBE (Spec.RsaMont64Adx.montMul k m inverse x y) (8 * k))
  | ["rsa_adx_square", words, m0inv, modulus, a] => do
    -- rsa_mont64_adx_square, as rsa_adx_mul, from the square's own rows.
    let k ← words.toNat?
    let inverse ← m0inv.toNat?
    let m := bytesToNatBE (← hexArg? modulus)
    let x := bytesToNatBE (← hexArg? a)
    guard (m < 2 ^ (64 * k) && (m * inverse + 1) % 2 ^ 64 == 0 && x < m)
    return bytesToHex (natToBytesBE (Spec.RsaMont64Adx.montSquare k m inverse x) (8 * k))
  | ["rsa_blocks_square", words, m0inv, modulus, a] => do
    -- rsa_mont64_blocks_square of rsa_mont64_blocks.c (Spec/RsaMont64Square.lean): its words and
    -- the word above them, (a a + U m) / R below 2m, before the last subtraction, under an m of
    -- `words` 64-bit words and m0inv, its -m⁻¹ mod 2^64 in decimal; m and a are big-endian hex
    -- of any length. The answer is 8 * (words + 1) big-endian bytes. The guard is the C's
    -- contract, a below m, and blocksSquare_montMul's hypotheses.
    let k ← words.toNat?
    let inverse ← m0inv.toNat?
    let m := bytesToNatBE (← hexArg? modulus)
    let x := bytesToNatBE (← hexArg? a)
    guard (m < 2 ^ (64 * k) && (m * inverse + 1) % 2 ^ 64 == 0 && x < m)
    return bytesToHex (natToBytesBE (Spec.RsaMont64Square.blocksSquare k m inverse x) (8 * (k + 1)))
  | ["rsa_division_step", words, modulus, remainder] => do
    -- times_word_mod of rsa_mont.c's host arm (Spec/RsaDivision.lean): rem 2^64 mod m, under an
    -- m of `words` 64-bit words; m and rem are big-endian hex of any length. The answer is
    -- 8 * words big-endian bytes. The guard is timesWord_eq's hypotheses.
    let k ← words.toNat?
    let m := bytesToNatBE (← hexArg? modulus)
    let rem := bytesToNatBE (← hexArg? remainder)
    guard (2 ≤ k && 2 ^ (64 * k - 1) ≤ m && m < 2 ^ (64 * k) && rem < m)
    return bytesToHex (natToBytesBE (Spec.RsaDivision.timesWord k m rem) (8 * k))
  | ["rsa_division_step_blocks", words, modulus, remainder] => do
    -- times_word_mod_blocks, as rsa_division_step, from the step's own sum.
    let k ← words.toNat?
    let m := bytesToNatBE (← hexArg? modulus)
    let rem := bytesToNatBE (← hexArg? remainder)
    guard (2 ≤ k && 2 ^ (64 * k - 1) ≤ m && m < 2 ^ (64 * k) && rem < m)
    return bytesToHex (natToBytesBE (Spec.RsaDivision.timesWordBlocks k m rem) (8 * k))
  | ["rsa_division_public", words, m0inv, modulus, base] => do
    -- rsa_vp1 of rsa_mont.c's host arm for a modulus whose top bit is set (Spec/RsaDivision.lean):
    -- sig^65537 mod m from the division, the squares and the last product, under an m of `words`
    -- 64-bit words and m0inv, its -m⁻¹ mod 2^64 in decimal; m and the base are big-endian hex of
    -- any length. The answer is 8 * words big-endian bytes. The guard is publicOp_eq's
    -- hypotheses.
    let k ← words.toNat?
    let inverse ← m0inv.toNat?
    let m := bytesToNatBE (← hexArg? modulus)
    let sig := bytesToNatBE (← hexArg? base)
    guard (2 ≤ k && 2 ^ (64 * k - 1) ≤ m && m < 2 ^ (64 * k) &&
      (m * inverse + 1) % 2 ^ 64 == 0 && sig < 2 ^ (64 * k))
    return bytesToHex (natToBytesBE (Spec.RsaDivision.publicOp k m inverse sig) (8 * k))
  | ["rsa_avx2_multiply", words, k0, modulus, a, b] => do
    -- rsa_avx2.c's multiplication of a by b, both below 2m, under an m of `words` 64-bit words
    -- and k0, its -m⁻¹ mod 2^D in decimal; m, a and b are big-endian hex of any length. The
    -- answer is the n digits of the model's product (Spec/RsaAvx2.lean), 8 big-endian bytes
    -- each, digit 0 first. The guard is product_mul's hypotheses.
    let k ← words.toNat?
    let inverse ← k0.toNat?
    let m := bytesToNatBE (← hexArg? modulus)
    let x := bytesToNatBE (← hexArg? a)
    let y := bytesToNatBE (← hexArg? b)
    let D := Spec.RsaAvx2.digitBits k
    let n := Spec.RsaAvx2.digitCount k
    guard (4 ≤ n && m < 2 ^ (64 * k) && (inverse * m + 1) % 2 ^ D == 0 && x < 2 * m &&
      y < 2 * m)
    return bytesToHex ((Spec.RsaAvx2.multiply D n inverse x y m).foldl
      (fun out digit => out ++ natToBytesBE digit 8) ByteArray.empty)
  | ["rsa_avx2_square", words, k0, modulus, a] => do
    -- rsa_avx2.c's square of a below 2m, as rsa_avx2_multiply, from the square's own rows.
    let k ← words.toNat?
    let inverse ← k0.toNat?
    let m := bytesToNatBE (← hexArg? modulus)
    let x := bytesToNatBE (← hexArg? a)
    let D := Spec.RsaAvx2.digitBits k
    let n := Spec.RsaAvx2.digitCount k
    guard (4 ≤ n && m < 2 ^ (64 * k) && (inverse * m + 1) % 2 ^ D == 0 && x < 2 * m)
    return bytesToHex ((Spec.RsaAvx2.square D n inverse x m).foldl
      (fun out digit => out ++ natToBytesBE digit 8) ByteArray.empty)
  | ["rsa_avx2_public", words, modulus, base] => do
    -- rsa_vp1_cpu's AVX2 path: base^65537 mod m for an odd m of `words` 64-bit words, two or
    -- more, whose top bit is set and a base of the same 8 * words big-endian bytes. The answer
    -- is the model's publicOp under m's -m⁻¹ mod 2^D, from the model's
    -- base_times_power_of_two_mod for 2^(Dn) under m's -m⁻¹ mod 2^64 (Spec/RsaAvx2.lean).
    let k ← words.toNat?
    let mb ← hexArg? modulus
    let bb ← hexArg? base
    guard (2 ≤ k && mb.size == 8 * k && bb.size == 8 * k)
    let m := bytesToNatBE mb
    guard (m % 2 == 1 && 2 ^ (64 * k - 1) ≤ m)
    let D := Spec.RsaAvx2.digitBits k
    let inverse := Spec.RsaAvx2.k0Of D m
    guard ((inverse * m + 1) % 2 ^ D == 0)
    let b := bytesToNatBE bb
    let power := Spec.RsaAvx2.baseTimesPowerOfTwoMod m (Spec.RsaAvx2.k0Of 64 m)
      (D * Spec.RsaAvx2.digitCount k) b
    return bytesToHex (natToBytesBE (Spec.RsaAvx2.publicOp k inverse m b power) (8 * k))
  | ["rsa_avx2_base_power", words, modulus, base] => do
    -- rsa_mont.c's base_times_power_of_two_mod for rsa_avx2_public: base 2^(Dn) mod m in 8 *
    -- words big-endian bytes, for an odd m of `words` 64-bit words, two or more, whose top bit
    -- is set, and a base of the same bytes. The answer is the model's
    -- baseTimesPowerOfTwoMod under m's -m⁻¹ mod 2^64 (Spec/RsaAvx2.lean).
    let k ← words.toNat?
    let mb ← hexArg? modulus
    let bb ← hexArg? base
    guard (2 ≤ k && mb.size == 8 * k && bb.size == 8 * k)
    let m := bytesToNatBE mb
    guard (m % 2 == 1 && 2 ^ (64 * k - 1) ≤ m)
    let e := Spec.RsaAvx2.digitBits k * Spec.RsaAvx2.digitCount k
    return bytesToHex (natToBytesBE
      (Spec.RsaAvx2.baseTimesPowerOfTwoMod m (Spec.RsaAvx2.k0Of 64 m) e (bytesToNatBE bb)) (8 * k))
  | ["rsa_exp", modulus, base, exponent] => do
    -- rsa_mont64_public_exp: base^e mod m for an odd m > 1 and a base below m, both in the
    -- same big-endian bytes, and a decimal e, odd and at least 3. The answer is the model's
    -- publicExp over ZMod m under R = 2^(64 words), words = (len + 7) / 8 (Spec/RsaExp.lean),
    -- in len bytes. The guard is publicExp_eq's hypotheses.
    let mb ← hexArg? modulus
    let bb ← hexArg? base
    let e ← exponent.toNat?
    guard (0 < mb.size && bb.size == mb.size)
    let m := bytesToNatBE mb
    let x := bytesToNatBE bb
    guard (m % 2 == 1 && 1 < m && x < m && e % 2 == 1 && 3 ≤ e)
    let r : ZMod m := ((2 ^ (64 * ((mb.size + 7) / 8)) : ℕ) : ZMod m)
    let rInv := r⁻¹
    guard (r * rInv == 1)
    return bytesToHex (natToBytesBE (Spec.RsaExp.publicExp r rInv (x : ZMod m) e).val mb.size)
  | ["ed25519_reduce_step", remainder, bit] => do
    -- reduce_step in x25519_wide_ed25519.h: a remainder below L in 32 little-endian bytes and a
    -- bit, 0 or 1. The answer is the model's step (Spec/Ed25519ModL.lean) in 32 little-endian
    -- bytes. The guard is step_eq's hypotheses.
    let ob ← hexArg? remainder
    let b ← bit.toNat?
    guard (ob.size == 32 && b < 2)
    let o := bytesToNatLE ob
    guard (o < Spec.Ed25519ModL.L)
    return bytesToHex (natToBytesLE (Spec.Ed25519ModL.step o b) 32)
  | ["ed25519_mod_l", hash] => do
    -- reduce_mod_l: a 64-byte little-endian hash. The answer is the model's reduceModL
    -- (Spec/Ed25519ModL.lean) in 32 little-endian bytes.
    let hb ← hexArg? hash
    guard (hb.size == 64)
    return bytesToHex (natToBytesLE (Spec.Ed25519ModL.reduceModL (bytesToNatLE hb)) 32)
  | ["ed25519_sign_reduce", hash] => do
    -- scalar_reduce in x25519_wide_ed25519_sign.h: a 64-byte little-endian hash. The answer is
    -- the model's reduce (Spec/Ed25519Sign.lean) in 32 little-endian bytes.
    let hb ← hexArg? hash
    guard (hb.size == 64)
    return bytesToHex (natToBytesLE (Spec.Ed25519Sign.reduce (bytesToNatLE hb)) 32)
  | ["ed25519_sign_muladd", r, k, a] => do
    -- scalar_muladd in x25519_wide_ed25519_sign.h: r, k and a in 32 little-endian bytes each.
    -- The answer is the model's mulAdd (Spec/Ed25519Sign.lean) in 32 little-endian bytes. The
    -- guard is mulAdd_eq's hypotheses on r and k, which the C's callers meet.
    let rb ← hexArg? r
    let kb ← hexArg? k
    let ab ← hexArg? a
    guard (rb.size == 32 && kb.size == 32 && ab.size == 32)
    let rn := bytesToNatLE rb
    let kn := bytesToNatLE kb
    guard (rn < Spec.Ed25519ModL.L && kn < Spec.Ed25519ModL.L)
    return bytesToHex (natToBytesLE (Spec.Ed25519Sign.mulAdd rn kn (bytesToNatLE ab)) 32)
  | ["ed25519_decode", key] => do
    -- decode_point in x25519_wide_ed25519.h: a 32-byte public key. The answer is the model's
    -- decode (Spec/Ed25519Decode.lean), x then y in 32 little-endian bytes each, or FAIL for a
    -- key it refuses.
    let kb ← hexArg? key
    guard (kb.size == 32)
    match Spec.Ed25519Decode.decode (bytesToNatLE kb) with
    | none => return "FAIL"
    | some (x, y) => return bytesToHex (natToBytesLE x.val 32 ++ natToBytesLE y.val 32)
  | ["ed25519_verify_r", key, hram, sigS] => do
    -- ed25519_verify_hram in x25519_wide_ed25519.h: a 32-byte key, the 64-byte hash
    -- SHA-512(R ‖ A ‖ M) and the 32 bytes of S, all little-endian. The answer is the model's
    -- verifyR (Spec/Ed25519Verify.lean), the R the check accepts in 32 little-endian bytes, or
    -- FAIL for a refusal.
    let kb ← hexArg? key
    let hb ← hexArg? hram
    let sb ← hexArg? sigS
    guard (kb.size == 32 && hb.size == 64 && sb.size == 32)
    match Spec.Ed25519Verify.verifyR (bytesToNatLE kb) (bytesToNatLE hb) (bytesToNatLE sb) with
    | none => return "FAIL"
    | some r => return bytesToHex (natToBytesLE r 32)
  | ["ed25519_point_r", key, hram, sigS] => do
    -- The R of ed25519_verify_hram's point with none of its refusals but the key's decode:
    -- the model's pointR (Spec/Ed25519Verify.lean), in 32 little-endian bytes, or FAIL for a key
    -- decode refuses. The arguments are ed25519_verify_r's.
    let kb ← hexArg? key
    let hb ← hexArg? hram
    let sb ← hexArg? sigS
    guard (kb.size == 32 && hb.size == 64 && sb.size == 32)
    match Spec.Ed25519Verify.pointR (bytesToNatLE kb) (bytesToNatLE hb) (bytesToNatLE sb) with
    | none => return "FAIL"
    | some r => return bytesToHex (natToBytesLE r 32)
  | ["p384_pub", d] => do
    let db ← hexArg? d
    guard (db.size == 48)
    match Spec.P384.pubKey? (bytesToNatBE db) with
    | some pub => return emit pub
    | none => return "FAIL"
  | ["p384_sign", d, k, hash] => do
    let db ← hexArg? d
    let kb ← hexArg? k
    let h ← hexArg? hash
    guard (db.size == 48 && kb.size == 48 && h.size == 48)
    match Spec.P384.ecdsaSign (bytesToNatBE db) (bytesToNatBE kb) (bytesToNatBE h) with
    | some (r, s) => return s!"{emit (natToBytesBE r 48)} {emit (natToBytesBE s 48)}"
    | none => return "FAIL"
  | ["p384_verify", pub, hash, r, s] => do
    let pb ← hexArg? pub
    let h ← hexArg? hash
    let rb ← hexArg? r
    let sb ← hexArg? s
    guard (pb.size == 96 && h.size == 48 && rb.size == 48 && sb.size == 48)
    return if Spec.P384.ecdsaVerify pb h (bytesToNatBE rb) (bytesToNatBE sb) then "1" else "0"
  | ["rsa_pkcs1_verify", n, e, digest, sig] => do
    let nb ← hexArg? n
    let eNat ← e.toNat?
    let h ← hexArg? digest
    let sb ← hexArg? sig
    guard (h.size == 32 || h.size == 48)
    return if Spec.RsaPkcs1.pkcs1Verify (bytesToNatBE nb) eNat h sb then "1" else "0"
  | ["rsa_pkcs1_sign", n, d, _e, digest] => do
    let nb ← hexArg? n
    let db ← hexArg? d
    let h ← hexArg? digest
    guard (h.size == 32 || h.size == 48)
    match Spec.RsaPkcs1.pkcs1Sign (bytesToNatBE nb) (bytesToNatBE db) h with
    | some s => return emit s
    | none => return "FAIL"
  | ["rsa_verify", n, e, hash, sig] => do
    let nb ← hexArg? n
    let eNat ← e.toNat?
    let h ← hexArg? hash
    let sb ← hexArg? sig
    guard (h.size == 32)
    return if Spec.Rsa.pssVerify (bytesToNatBE nb) eNat h sb then "1" else "0"
  | ["rsa_sign", n, d, _e, salt, hash] => do
    let nb ← hexArg? n
    let db ← hexArg? d
    let saltb ← hexArg? salt
    let h ← hexArg? hash
    guard (saltb.size == 32 && h.size == 32)
    match Spec.Rsa.rsaSign (bytesToNatBE nb) (bytesToNatBE db) h saltb with
    | some sig => return emit sig
    | none => return "FAIL"
  | ["pemdecode", derMax, pem] => do
    let cap := derMax.toNat?
    let p ← hexArg? pem
    return match cap.bind (fun c => Spec.Pem.decode? c p) with
      | some der => s!"ok {bytesToHex der}"
      | none => "ERR pem reject"
  -- The PEM provisioning files (docs/decisions.md 131): one block of a
  -- label under a caller's caps, a run of CERTIFICATE blocks under a
  -- text rule and a buffer, the two DER readers, and the three calls
  -- pem_files.h declares, the chain and the bundle under the caller's
  -- buffer and entries. A list replies as hex joined by commas, and an
  -- anchor as its Name and its key, a space between them.
  | ["pemone", label, textMax, derMax, pem] => do
    let l ← pemLabel? label
    let t ← textMax.toNat?
    let d ← derMax.toNat?
    let p ← hexArg? pem
    return match Spec.PemBlocks.decodeOne? l t d p with
      | some der => s!"ok {emit der}"
      | none => "ERR pemone reject"
  | ["pemcerts", derCap, pem] => do
    let cap ← derCap.toNat?
    let p ← hexArg? pem
    return match Spec.PemBlocks.readCertificates? cap p with
      | some ders => s!"ok {emitList ders}"
      | none => "ERR pemcerts reject"
  | ["pemsubjectkey", cert] => do
    let c ← hexArg? cert
    return match Spec.PemFiles.readSubjectKey c with
      | some (name, spki) => s!"ok {emit name} {emit spki}"
      | none => "ERR pemsubjectkey reject"
  | ["pemkeyder", form, der] => do
    let d ← hexArg? der
    let read ← match form with
      | "pkcs8" => some Spec.PemFiles.readPkcs8
      | "sec1" => some Spec.PemFiles.readSec1
      | _ => none
    return match read d with
      | some (scalar, point) => s!"ok {emit scalar} {emit (point.getD ByteArray.empty)}"
      | none => "ERR pemkeyder reject"
  | ["pemchain", derLen, chainMax, pem] => do
    let d ← derLen.toNat?
    let m ← chainMax.toNat?
    let p ← hexArg? pem
    return match Spec.PemFiles.chainFromPem? d m p with
      | some certs => s!"ok {emitList certs}"
      | none => "ERR pemchain reject"
  | ["pemanchors", derLen, anchorMax, pem] => do
    let d ← derLen.toNat?
    let m ← anchorMax.toNat?
    let p ← hexArg? pem
    return match Spec.PemFiles.anchorsFromPem? d m p with
      | some anchors =>
        s!"ok {",".intercalate (anchors.map fun a => s!"{emit a.1} {emit a.2.1} {emit a.2.2}")}"
      | none => "ERR pemanchors reject"
  | ["pemkey", pem, "null"] => do
    let p ← hexArg? pem
    return match Spec.PemFiles.keyAlone? p with
      | some (scalar, pub) => s!"ok {emit scalar} {emit pub}"
      | none => "ERR pemkey reject"
  | ["pemkey", pem, leaf] => do
    let p ← hexArg? pem
    let l ← hexArg? leaf
    return match Spec.PemFiles.keyFromPem? p l with
      | some (scalar, pub) => s!"ok {emit scalar} {emit pub}"
      | none => "ERR pemkey reject"
  | ["pemcakey", alg, derMax, pem] => do
    let a ← Spec.X509.algOf? alg
    let cap := derMax.toNat?
    let p ← hexArg? pem
    return match cap.bind (fun c => Spec.X509Ca.caKey? a c p) with
      | some key => s!"ok {bytesToHex key}"
      | none => "ERR pemcakey reject"
  -- The TRUST=webpki routines that read no certificate. A Time is
  -- read at offset 0 of the bytes given, and the reply includes the
  -- offset past it, so the C side's consumption is compared too. The
  -- clock takes a decimal second count; the two name ops answer 1/0.
  | ["webpki_time", tlv] => do
    let b ← hexArg? tlv
    return match Spec.WebpkiTime.readTime b 0 with
      | some (packed, endOff) => s!"ok {packed} {endOff}"
      | none => "ERR webpki_time reject"
  -- The same for a Time of an anchor's own certificate
  -- (docs/decisions.md 263), a GeneralizedTime of any year among them.
  | ["webpki_anchor_time", tlv] => do
    let b ← hexArg? tlv
    return match Spec.WebpkiTime.readAnchorTime b 0 with
      | some (packed, endOff) => s!"ok {packed} {endOff}"
      | none => "ERR webpki_anchor_time reject"
  | ["webpki_pack", seconds] => do
    let s ← seconds.toNat?
    return toString (Spec.WebpkiTime.packSeconds s)
  | ["webpki_hostname", host] => do
    let h ← hexArg? host
    return if Spec.WebpkiName.hostnameOk h.toList then "1" else "0"
  | ["webpki_san", san, host] => do
    let s ← hexArg? san
    let h ← hexArg? host
    return if Spec.WebpkiName.matchSan s h.toList then "1" else "0"
  | ["webpki_common_name", subject, host] => do
    let s ← hexArg? subject
    let h ← hexArg? host
    return if Spec.WebpkiName.matchCommonName s h.toList then "1" else "0"
  | ["x509parse", alg, caKey, list] => do
    let a ← Spec.X509.algOf? alg
    let ck ← hexArg? caKey
    let l ← hexArg? list
    return match Spec.X509.parse .server a ck l with
      | some (key, some epoch) => s!"ok {bytesToHex key} {epoch}"
      | some (key, none) => s!"ok {bytesToHex key} -"
      | none => "ERR x509 reject"
  -- The chain a client sends to a server: the same parse, with a leaf
  -- whose one purpose is id-kp-clientAuth (x509_client.h).
  | ["x509parse_client", alg, caKey, list] => do
    let a ← Spec.X509.algOf? alg
    let ck ← hexArg? caKey
    let l ← hexArg? list
    return match Spec.X509.parse .client a ck l with
      | some (key, some epoch) => s!"ok {bytesToHex key} {epoch}"
      | some (key, none) => s!"ok {bytesToHex key} -"
      | none => "ERR x509 reject"
  -- The list a client sends to a server that names pins or a CA key
  -- (x509_client.h, srv_client_auth_device.h): the reader of its leaf,
  -- the reader of a pinned leaf's key, and the verdict. A CA key of "-"
  -- is a server that names pins alone. A refused list is an answer of
  -- the verdict, which the driver holds the C's code and alert to, so its
  -- reply is no ERR.
  | ["x509client_leaf", list] => do
    let l ← hexArg? list
    return match Spec.X509Client.readLeaf l with
      | .ok leaf => s!"ok {emit leaf.spki} {emit leaf.spkiSha256} {leaf.entries}"
      | .error refusal => s!"ERR x509client_leaf {refusal.name}"
  | ["x509client_key", spki] => do
    let b ← hexArg? spki
    return match Spec.X509Client.readKey b with
      | some (.p256, key) => s!"ok p256 {emit key}"
      | some (_, key) => s!"ok rsa {emit key}"
      | none => "ERR x509client_key reject"
  | ["x509client_verify", pins, caAlg, caKey, list] => do
    let pinList ← pinsArg? pins
    let ca ← if caAlg == "-" then some none else do
      let a ← Spec.X509.algOf? caAlg
      let k ← hexArg? caKey
      some (some (a, k))
    let l ← hexArg? list
    return verdictReply (Spec.X509Client.verify ⟨pinList, ca⟩ l)
  -- The same two for a host server, which reads an ML-DSA-87 key of a
  -- pinned leaf after the two others and takes an ML-DSA-87 CA key, with
  -- the device's pins and replies (docs/decisions.md 297).
  | ["x509client_key_host", spki] => do
    let b ← hexArg? spki
    return match Spec.X509Client.readKeyHost b with
      | some (alg, key) => s!"ok {clientAlgName alg} {emit key}"
      | none => "ERR x509client_key_host reject"
  | ["x509client_verify_host", pins, caAlg, caKey, list] => do
    let pinList ← pinsArg? pins
    let ca ← if caAlg == "-" then some none else do
      let a ← Spec.X509.algOf? caAlg
      let k ← hexArg? caKey
      some (some (a, k))
    let l ← hexArg? list
    return verdictReply (Spec.X509Client.verifyHost ⟨pinList, ca⟩ l)
  -- The same three for a server of PROFILE=cnsa2, whose pins are whole
  -- ML-DSA-87 keys and whose CA key is an ML-DSA-87 key, "-" for none.
  | ["x509client_key_mldsa", spki] => do
    let b ← hexArg? spki
    return match Spec.X509Client.readKeyMldsa b with
      | some key => s!"ok mldsa {emit key}"
      | none => "ERR x509client_key_mldsa reject"
  | ["x509client_verify_mldsa", pins, caKey, list] => do
    let pinList ← pinsArg? pins
    let ca ← if caKey == "-" then some none else (hexArg? caKey).map some
    let l ← hexArg? list
    return match Spec.X509Client.verifyMldsa ⟨pinList, ca⟩ l with
      | .pin index key => s!"pin {index} {emit key}"
      | .caKey key entries => s!"ca {emit key} {entries}"
      | .refused refusal => s!"refused {refusal.name}"
  -- The TRUST=webpki readers take the whole TLV, as the C driver
  -- projects its stream reader onto the whole input. Every refusal is
  -- one string, as rec_open's are.
  | ["webpki_spki", spki] => do
    let b ← hexArg? spki
    return match Spec.WebpkiSpki.readSpki? b with
      | some (alg, key) => s!"ok {alg.name} {emit key}"
      | none => "ERR webpki_spki reject"
  | ["webpki_sigalg", der] => do
    let b ← hexArg? der
    return match Spec.WebpkiSigalg.readSigalg? b with
      | some a => s!"ok {a.name}"
      | none => "ERR webpki_sigalg reject"
  -- The signer is an SPKI, read with readSpki? as the chain walk reads an
  -- issuer's or an anchor's; a refused SPKI verifies nothing.
  | ["webpki_verify", alg, spki, tbs, sig] => do
    let a ← Spec.WebpkiSigalg.SigAlg.ofName? alg
    let spkiB ← hexArg? spki
    let tbsB ← hexArg? tbs
    let sigB ← hexArg? sig
    return match Spec.WebpkiSpki.readSpki? spkiB with
      | none => "0"
      | some (keyAlg, key) =>
        if Spec.WebpkiSigalg.verify a keyAlg key tbsB sigB then "1" else "0"
  -- One certificate under an arm, 0 for a server's leaf, 1 for an issuer in a
  -- server's chain, 2 for the leaf a client presents, 3 for an issuer in a
  -- client's chain, and 4 and 5 for a server's leaf and an issuer under RFC
  -- 5280's rules (webpki.h's WEBPKI_ARM_ values, docs/decisions.md 296). The
  -- reply lists every range as an offset and a length into the certificate,
  -- the dates, the SubjectPublicKeyInfo range, the key, the algorithm, the
  -- signature range, the subjectAltName range (`- 0` when absent), the
  -- webpki_cert.seen byte, cA and the pathLenConstraint (`-` when absent), so
  -- the C side's pointers are compared.
  | ["webpki_cert", arm, cert] => do
    let (isCa, client, rfc5280) ← (match arm with
      | "0" => some (false, false, false) | "1" => some (true, false, false)
      | "2" => some (false, true, false) | "3" => some (true, true, false)
      | "4" => some (false, false, true) | "5" => some (true, false, true) | _ => none)
    let b ← hexArg? cert
    return match Spec.WebpkiCert.parseCertificate? isCa client rfc5280 b with
      | none => "ERR webpki_cert reject"
      | some c =>
        let e := c.extensions
        let san := match e.subjectAltName with
          | some r => s!"{r.off} {r.len}"
          | none => "- 0"
        s!"ok {c.tbs.off} {c.tbs.len} {c.issuer.off} {c.issuer.len} {c.subject.off} " ++
          s!"{c.subject.len} {c.notBefore} {c.notAfter} {c.spki.off} {c.spki.len} " ++
          s!"{c.keyAlg.name} {emit c.key} " ++
          s!"{c.sigAlg.name} {c.signature.off} {c.signature.len} {san} {e.seen} " ++
          s!"{if e.isCa then 1 else 0} {emitNat? e.pathLen}"
  -- An anchor's own certificate (docs/decisions.md 263) under the issuer arm
  -- of a server's chain (0), a client's (1), or a server's under RFC 5280's
  -- rules (2, docs/decisions.md 296): the subject range, the dates,
  -- the SubjectPublicKeyInfo range, the subjectAltName range (`- 0` when
  -- absent), the webpki_cert.seen byte, cA and the pathLenConstraint.
  | ["webpki_anchor_cert", client, cert] => do
    let (c, rfc5280) ← (match client with
      | "0" => some (false, false) | "1" => some (true, false) | "2" => some (false, true)
      | _ => none)
    let b ← hexArg? cert
    return match Spec.WebpkiCert.parseAnchorCertificate? c rfc5280 b with
      | none => "ERR webpki_anchor_cert reject"
      | some a =>
        let e := a.extensions
        let san := match e.subjectAltName with
          | some r => s!"{r.off} {r.len}"
          | none => "- 0"
        s!"ok {a.subject.off} {a.subject.len} {a.notBefore} {a.notAfter} {a.spki.off} " ++
          s!"{a.spki.len} {san} {e.seen} {if e.isCa then 1 else 0} {emitNat? e.pathLen}"
  -- One chain walk: the clock as a packed date, the reference hostname, the
  -- anchors, the SPKI pins, the CertificateEntry list and the certificates
  -- whose values the C refuses. The reply on acceptance is the leaf key, the
  -- path the walk reports and whether a pin names a key on it (1/0), and
  -- otherwise the name of the refusal, which is the pair of return code and
  -- alert the C answers.
  | ["webpki_chain", now, host, anchors, pins, list, refused] => do
    let n ← now.toNat?
    let hostB ← hexArg? host
    let anchorList ← anchorsArg? anchors
    let pinList ← pinsArg? pins
    let listB ← hexArg? list
    let valuesOk ← refusedArg? refused
    let cfg : Spec.Webpki.Config :=
      { anchors := anchorList, hostname := hostB.toList, now := n, valuesOk := valuesOk }
    return match Spec.Webpki.verifyChain cfg listB with
      | .ok alg key path anchor =>
        let pinned := Spec.WebpkiPin.pathPinned pinList anchorList listB path anchor
        s!"ok {alg.name} {emit key} {path} {anchor} {if pinned then 1 else 0}"
      | v => v.name
  -- One CertificateEntry list a client sent, under a server's anchors
  -- (webpki_verify_client_chain), with the certificates whose values the C
  -- refuses. The reply is the leaf key and the path the walk reports on
  -- acceptance, and otherwise the name of the refusal.
  | ["webpki_client_chain", now, anchors, list, refused] => do
    let n ← now.toNat?
    let anchorList ← anchorsArg? anchors
    let listB ← hexArg? list
    let valuesOk ← refusedArg? refused
    let cfg : Spec.Webpki.Config :=
      { anchors := anchorList, hostname := [], now := n, valuesOk := valuesOk }
    return match Spec.Webpki.verifyClientChain cfg listB with
      | .ok alg key path anchor => s!"ok {alg.name} {emit key} {path} {anchor}"
      | v => v.name
  -- One RFC 7250 raw public key list under SPKI pins. The reply is the key
  -- on acceptance and otherwise the name of the refusal, which is the pair
  -- of return code and alert the C answers.
  | ["webpki_raw", pins, list] => do
    let pinList ← pinsArg? pins
    let listB ← hexArg? list
    return match Spec.WebpkiPin.verifyRawKey pinList listB with
      | .ok alg key => s!"ok {alg.name} {emit key}"
      | v => v.name
  -- One X.509 CertificateEntry list under SPKI pins alone. The reply is the
  -- leaf's key on acceptance, "unpinned" when no pin names it, and
  -- "rejected" for every CH_EPROTO the C returns.
  | ["webpki_leaf", pins, list] => do
    let pinList ← pinsArg? pins
    let listB ← hexArg? list
    return match Spec.WebpkiPin.verifyLeafPin pinList listB with
      | .ok alg key => s!"ok {alg.name} {emit key}"
      | v => v.name
  | ["webpki_sign", alg, "rsa", n, d, tbs] => do
    let a ← Spec.WebpkiSigalg.SigAlg.ofName? alg
    let nb ← hexArg? n
    let db ← hexArg? d
    let tbsB ← hexArg? tbs
    return webpkiSigned (Spec.WebpkiSigalg.sign a (.rsa (bytesToNatBE nb) (bytesToNatBE db)) tbsB)
  | ["webpki_sign", alg, "p256", d, k, tbs] => do
    let a ← Spec.WebpkiSigalg.SigAlg.ofName? alg
    let db ← hexArg? d
    let kb ← hexArg? k
    let tbsB ← hexArg? tbs
    guard (db.size == 32 && kb.size == 32)
    return webpkiSigned (Spec.WebpkiSigalg.sign a (.p256 (bytesToNatBE db) (bytesToNatBE kb)) tbsB)
  | ["webpki_sign", alg, "p384", d, k, tbs] => do
    let a ← Spec.WebpkiSigalg.SigAlg.ofName? alg
    let db ← hexArg? d
    let kb ← hexArg? k
    let tbsB ← hexArg? tbs
    guard (db.size == 48 && kb.size == 48)
    return webpkiSigned (Spec.WebpkiSigalg.sign a (.p384 (bytesToNatBE db) (bytesToNatBE kb)) tbsB)
  | ["x509mint", "rsa", n, d, salt, serial, issuer, validity, subject, leafKey, exts] => do
    let nb ← hexArg? n
    let db ← hexArg? d
    let saltB ← hexArg? salt
    let serialB ← hexArg? serial
    let issuerB ← hexArg? issuer
    let validityB ← hexArg? validity
    let subjectB ← hexArg? subject
    let leafKeyB ← hexArg? leafKey
    let extsB ← hexArg? exts
    guard (saltB.size == 32)
    match Spec.X509.mint (.rsa (bytesToNatBE nb) (bytesToNatBE db) saltB) serialB issuerB
        validityB subjectB leafKeyB extsB with
    | some out => return emit out
    | none => return "FAIL"
  | ["x509mint", "p256", d, k, serial, issuer, validity, subject, leafKey, exts] => do
    let db ← hexArg? d
    let kb ← hexArg? k
    let serialB ← hexArg? serial
    let issuerB ← hexArg? issuer
    let validityB ← hexArg? validity
    let subjectB ← hexArg? subject
    let leafKeyB ← hexArg? leafKey
    let extsB ← hexArg? exts
    guard (db.size == 32 && kb.size == 32)
    match Spec.X509.mint (.p256 (bytesToNatBE db) (bytesToNatBE kb)) serialB issuerB validityB
        subjectB leafKeyB extsB with
    | some out => return emit out
    | none => return "FAIL"
  | ["x509mintchain", "rsa", caN, caD, intN, intD, salt, serial, issuer, validity, subject,
      leafKey, leafExts, intExts] => do
    let caNB ← hexArg? caN
    let caDB ← hexArg? caD
    let intNB ← hexArg? intN
    let intDB ← hexArg? intD
    let saltB ← hexArg? salt
    let serialB ← hexArg? serial
    let issuerB ← hexArg? issuer
    let validityB ← hexArg? validity
    let subjectB ← hexArg? subject
    let leafKeyB ← hexArg? leafKey
    let leafExtsB ← hexArg? leafExts
    let intExtsB ← hexArg? intExts
    guard (saltB.size == 32)
    match Spec.X509.mintChain (.rsa (bytesToNatBE caNB) (bytesToNatBE caDB) saltB)
        (.rsa (bytesToNatBE intNB) (bytesToNatBE intDB) saltB) serialB issuerB validityB
        subjectB leafKeyB leafExtsB intExtsB with
    | some out => return emit out
    | none => return "FAIL"
  | ["x509mintchain", "p256", caD, caK, intD, intK, serial, issuer, validity, subject,
      leafKey, leafExts, intExts] => do
    let caDB ← hexArg? caD
    let caKB ← hexArg? caK
    let intDB ← hexArg? intD
    let intKB ← hexArg? intK
    let serialB ← hexArg? serial
    let issuerB ← hexArg? issuer
    let validityB ← hexArg? validity
    let subjectB ← hexArg? subject
    let leafKeyB ← hexArg? leafKey
    let leafExtsB ← hexArg? leafExts
    let intExtsB ← hexArg? intExts
    guard (caDB.size == 32 && caKB.size == 32 && intDB.size == 32 && intKB.size == 32)
    match Spec.X509.mintChain (.p256 (bytesToNatBE caDB) (bytesToNatBE caKB))
        (.p256 (bytesToNatBE intDB) (bytesToNatBE intKB)) serialB issuerB validityB subjectB
        leafKeyB leafExtsB intExtsB with
    | some out => return emit out
    | none => return "FAIL"
  | _ => none

partial def loop (stdin stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then return  -- EOF
  let toks := (line.trimAscii.toString.splitOn " ").filter (· ≠ "")
  let resp :=
    if toks.isEmpty then "ERR empty line"
    else (dispatch toks).getD "ERR unknown op or bad args"
  stdout.putStrLn resp
  stdout.flush
  loop stdin stdout

def main : IO Unit := do
  loop (← IO.getStdin) (← IO.getStdout)
