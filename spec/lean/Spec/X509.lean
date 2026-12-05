import Spec.Bytes
import Spec.Sha256
import Spec.Rsa
import Spec.P256
import Spec.MlDsa
import Spec.X509Der

/-!
Profiled X.509 for the own-CA trust mode, written from X.690 (DER),
RFC 5280, and RFC 9846 §4.5.1 — never from the C sources; the
canonical-DER readers and encoders live in `Spec.X509Der`.

`parse` models the profile over the Certificate message's
CertificateEntry list: one entry (the leaf, signed directly by the
CA) or two (the leaf, then the intermediate that signed it; the
intermediate signed by the CA), each with empty per-entry extensions.
Every certificate is v3 in canonical DER under the build's one
algorithm, at most `certMax alg` bytes — that def's docstring states
the C-cap caveat. The leaf and the intermediate differ only in their
extension arm: the leaf requires keyUsage(digitalSignature) and
extendedKeyUsage(serverAuth); the intermediate requires
keyUsage(keyCertSign) and basicConstraints(CA=TRUE, pathLen 0) and
forbids extendedKeyUsage. Acceptance returns the leaf's SPKI key
bytes together with the revocation-epoch number its notBefore
carries when epoch-shaped (`readTimeEpoch` in `Spec.X509Der`); every
deviation is `none`.

`mint` and `mintChain` are the differential oracle's accept-side
builders: the driver supplies every field and the private keys, and
the C parser must accept every minted certificate.
-/

namespace Spec.X509

open Spec.Bytes

/-- Extension count bound; a walk past it is off-profile. -/
def extCountMax : Nat := 8

/-- Largest single Extension TLV (tag and length octets included). -/
def extTlvMax : Nat := 256

/-- The build's one signature algorithm; RSA fixes `e = 65537`. -/
inductive Alg
  /-- RSA-PSS with SHA-256, MGF1-SHA256, salt length 32 (RFC 8017). -/
  | rsa
  /-- ECDSA over NIST P-256 with SHA-256 (FIPS 186-4). -/
  | p256
  /-- Pure ML-DSA-87 (FIPS 204) over the TBSCertificate itself, with an
  empty context (RFC 9881 §2), PROFILE=cnsa2's TRUST=ca-mldsa. -/
  | mldsa
deriving BEq

/-- Input cap: the largest certificate the profile admits, per
algorithm — x509.h's per-build defaults for CH_X509_MAX. The C cap is
overridable per build; the spec models the defaults. -/
def certMax : Alg → Nat
  | .p256 => 768
  | .rsa => 1536
  | .mldsa => 7808

/-- The line protocol's algorithm token. -/
def algOf? : String → Option Alg
  | "rsa" => some .rsa
  | "p256" => some .p256
  | "mldsa" => some .mldsa
  | _ => none

/-- The CA signing key the oracle mints with: RSA modulus, private
exponent and PSS salt, or a P-256 private scalar and nonce. -/
inductive CaKey
  /-- RSA signer: modulus, private exponent, and the PSS salt, which is
  explicit so a fixed value gives a reproducible signature. -/
  | rsa (n d : Nat) (salt : ByteArray)
  /-- P-256 signer: private scalar and the per-signature nonce. -/
  | p256 (d k : Nat)

/-- The algorithm a signing key belongs to. -/
def CaKey.alg : CaKey → Alg
  | .rsa .. => .rsa
  | .p256 .. => .p256

/-- Hex literal for a pinned constant; a malformed literal falls back
to a 1-byte sentinel no comparison matches. -/
private def hexConst (s : String) : ByteArray :=
  (hexToBytes? s).getD (ByteArray.mk #[0])

/-- ECDSA-Sig-Value (RFC 5480 appendix A): SEQUENCE of the two
signature INTEGERs, in canonical DER. -/
def ecdsaSigDer (r s : Nat) : ByteArray :=
  tlv 0x30 (derIntNat r ++ derIntNat s)

/-! ## Pinned profile constants, assembled from their RFC structure -/

/-- version [0] EXPLICIT INTEGER 2: the one admitted v3 encoding
(RFC 5280 §4.1.2.1). -/
def versionV3 : ByteArray := tlv 0xa0 (tlv 0x02 (hexConst "02"))

/-- AlgorithmIdentifier for SHA-256 with an explicit NULL parameter,
the OpenSSL issuance encoding the profile pins (RFC 4055 §2.1 allows
absent or NULL; the profile admits exactly one). -/
def sha256AlgNull : ByteArray :=
  tlv 0x30 (tlv 0x06 (hexConst "608648016503040201") ++ hexConst "0500")

/-- id-ml-dsa-87, 2.16.840.1.101.3.4.3.19, with its parameters absent:
RFC 9881 §2 names the one AlgorithmIdentifier for both the signature
and the SubjectPublicKeyInfo. -/
def mldsaAlgId : ByteArray := tlv 0x30 (tlv 0x06 (hexConst "608648016503040313"))

/-- The build's one signature AlgorithmIdentifier. P-256:
ecdsa-with-SHA256, parameters absent (RFC 5758 §3.2). RSA: RSASSA-PSS
with SHA-256 in both hash slots, MGF1, saltLength 32, trailerField
absent (RFC 4055 §3.1). ML-DSA-87: `mldsaAlgId`. -/
def sigAlg : Alg → ByteArray
  | .p256 => tlv 0x30 (tlv 0x06 (hexConst "2a8648ce3d040302"))
  | .mldsa => mldsaAlgId
  | .rsa =>
    tlv 0x30 (tlv 0x06 (hexConst "2a864886f70d01010a") ++
      tlv 0x30 (tlv 0xa0 sha256AlgNull ++
        tlv 0xa1 (tlv 0x30 (tlv 0x06 (hexConst "2a864886f70d010108") ++ sha256AlgNull)) ++
        tlv 0xa2 (tlv 0x02 (hexConst "20"))))

/-- SubjectPublicKeyInfo AlgorithmIdentifier: rsaEncryption with its
mandatory NULL parameters (RFC 3279 §2.3.1), id-ecPublicKey with
prime256v1 (RFC 5480 §2.1.1), or `mldsaAlgId` (RFC 9881 §2). -/
def spkiAlgId : Alg → ByteArray
  | .rsa => tlv 0x30 (tlv 0x06 (hexConst "2a864886f70d010101") ++ hexConst "0500")
  | .p256 => tlv 0x30 (tlv 0x06 (hexConst "2a8648ce3d0201") ++ tlv 0x06 (hexConst "2a8648ce3d030107"))
  | .mldsa => mldsaAlgId

/-- publicExponent: 65537 and nothing else (the profile's fixed `e`). -/
def rsaExponent : ByteArray := hexConst "0203010001"

/-- Extension OID contents, arc 2.5.29 (RFC 5280 §4.2.1). -/
def oidKeyUsage : ByteArray := hexConst "551d0f"
/-- extendedKeyUsage, arc 2.5.29.37 (RFC 5280 §4.2.1.12). -/
def oidExtKeyUsage : ByteArray := hexConst "551d25"
/-- basicConstraints, arc 2.5.29.19 (RFC 5280 §4.2.1.9). -/
def oidBasicConstraints : ByteArray := hexConst "551d13"

/-- ExtKeyUsageSyntax holding exactly id-kp-serverAuth
(RFC 5280 §4.2.1.12). -/
def ekuServerAuth : ByteArray := tlv 0x30 (tlv 0x06 (hexConst "2b06010505070301"))

/-- ExtKeyUsageSyntax holding exactly id-kp-clientAuth
(RFC 5280 §4.2.1.12). -/
def ekuClientAuth : ByteArray := tlv 0x30 (tlv 0x06 (hexConst "2b06010505070302"))

/-- The one purpose a leaf's extendedKeyUsage names. x509.c compiles
for one purpose: under its own name it reads the chain a server sends
to a client, and x509_client_ecdsa.c and x509_client_rsa.c compile it
once more each for the chain a client sends to a server
(x509_client.h, docs/decisions.md 257). -/
inductive Purpose
  /-- A server's leaf, which a client verifies: id-kp-serverAuth. -/
  | server
  /-- A client's leaf, which a server verifies: id-kp-clientAuth. -/
  | client
deriving BEq

/-- The ExtKeyUsageSyntax value that a leaf of the purpose holds. -/
def Purpose.eku : Purpose → ByteArray
  | .server => ekuServerAuth
  | .client => ekuClientAuth

/-- BasicConstraints with CA=FALSE: the DEFAULT is absent in DER, so
the content is the empty SEQUENCE (RFC 5280 §4.2.1.9, X.690 §11.5). -/
def bcNotCa : ByteArray := hexConst "3000"

/-- BasicConstraints for the intermediate: CA=TRUE with
pathLenConstraint 0 (RFC 5280 §4.2.1.9), the one admitted encoding —
the hierarchy's depth is pinned at issuance. -/
def bcCaPathlen0 : ByteArray := hexConst "30060101ff020100"

/-- keyUsage with digitalSignature only: the canonical named-bit
encoding (X.690 §11.2.2). -/
def kuDigitalSignature : ByteArray := hexConst "03020780"

/-- keyUsage with keyCertSign (bit 5) only: the canonical named-bit
encoding (X.690 §11.2.2) the chain selftest mints with. -/
def kuKeyCertSign : ByteArray := hexConst "03020204"

/-- One Extension TLV: extnID, critical when TRUE (FALSE is DEFAULT and
stays absent), extnValue OCTET STRING (RFC 5280 §4.1 Extension). -/
def extension (oid : ByteArray) (critical : Bool) (value : ByteArray) : ByteArray :=
  tlv 0x30 (tlv 0x06 oid ++ (if critical then hexConst "0101ff" else ByteArray.empty) ++
    tlv 0x04 value)

/-- The leaf profile's required extension pair:
keyUsage(digitalSignature) critical, extendedKeyUsage(serverAuth)
non-critical. -/
def profileExtensions : ByteArray :=
  extension oidKeyUsage true kuDigitalSignature ++
    extension oidExtKeyUsage false ekuServerAuth

/-- A client leaf's required extension pair:
keyUsage(digitalSignature) critical, extendedKeyUsage(clientAuth)
non-critical. -/
def clientExtensions : ByteArray :=
  extension oidKeyUsage true kuDigitalSignature ++
    extension oidExtKeyUsage false ekuClientAuth

/-- The intermediate profile's required extension pair:
keyUsage(keyCertSign) critical, basicConstraints(CA=TRUE, pathLen 0)
critical. -/
def caExtensions : ByteArray :=
  extension oidKeyUsage true kuKeyCertSign ++
    extension oidBasicConstraints true bcCaPathlen0

/-- keyUsage alone: off-profile input for the reject checks. -/
def keyUsageOnlyExtensions : ByteArray :=
  extension oidKeyUsage true kuDigitalSignature

/-- extendedKeyUsage alone: off-profile input for the reject checks. -/
def ekuOnlyExtensions : ByteArray :=
  extension oidExtKeyUsage false ekuServerAuth

/-- The leaf pair plus an extension whose extnID encodes
subidentifier 37 non-minimally (`55 1d 80 25`): off-profile input for
the X.690 §8.19.2 reject check. -/
def padOidExtensions : ByteArray :=
  profileExtensions ++ extension (hexConst "551d8025") false ekuServerAuth

/-! ## Certificate reader -/

/-- subjectPublicKeyInfo for the build's algorithm; returns the key
bytes. RSA (RFC 3279 §2.3.1): modulus content is the required 0x00 pad
plus a value of 256..384 bytes, a multiple of 8, top byte's bit set,
odd; exponent exactly 65537. P-256 (RFC 5480 §2.2): BIT STRING with 0
unused bits holding uncompressed 0x04‖X‖Y. ML-DSA-87 (RFC 9881 §3):
BIT STRING with 0 unused bits holding the whole 2592-byte public key,
which pkDecode reads at any value (FIPS 204 Algorithm 23). -/
def readSpki (alg : Alg) (b : ByteArray) (off : Nat) : Option (ByteArray × Nat) := do
  let (body, off') ← readTlv b off 0x30
  let o1 ← matchAt body 0 (spkiAlgId alg)
  let (bits, o2) ← readTlv body o1 0x03
  guard (o2 == body.size)
  match alg with
  | .p256 => do
    guard (bits.size == 66)
    guard (bits[0]! == 0 ∧ bits[1]! == 0x04)
    some (bits.extract 2 66, off')
  | .mldsa => do
    guard (bits.size == Spec.MlDsa.pkLen + 1 ∧ bits[0]! == 0)
    some (bits.extract 1 bits.size, off')
  | .rsa => do
    guard (bits.size ≠ 0 ∧ bits[0]! == 0) -- 0 unused bits
    let inner := bits.extract 1 bits.size
    let (seq, ko) ← readTlv inner 0 0x30
    guard (ko == inner.size)
    let (m, mo) ← readTlv seq 0 0x02
    guard (m.size ≥ 2 ∧ m[0]! == 0 ∧ m[1]! &&& 0x80 == 0x80)
    let value := m.extract 1 m.size
    guard (256 ≤ value.size ∧ value.size ≤ 384 ∧ value.size % 8 == 0)
    guard (value[value.size - 1]! &&& 1 == 1) -- the verifier needs an odd modulus
    let eo ← matchAt seq mo rsaExponent
    guard (eo == seq.size)
    some (value, off')

/-- One Extension (RFC 5280 §4.1): SEQUENCE { extnID, critical BOOLEAN
DEFAULT FALSE, extnValue OCTET STRING }. TRUE is exactly `01 01 ff`;
FALSE must be absent. Decoded extensions are checked exactly against
the certificate's arm — `isCa` false for the leaf, true for the
intermediate — and tracked in `seen` (1 = keyUsage,
2 = extendedKeyUsage, 4 = basicConstraints); unknown ones pass only
when non-critical. `purpose` names the one extendedKeyUsage value a
leaf may hold. -/
def readExtension (purpose : Purpose) (isCa : Bool) (b : ByteArray) (off seen : Nat) :
    Option (Nat × Nat) := do
  let (ext, endOff) ← readTlv b off 0x30
  guard (endOff - off ≤ extTlvMax)
  let (oid, o1) ← readTlv ext 0 0x06
  guard (oid.size ≠ 0 ∧ oid.size ≤ 16)
  -- Without minimality, one extnID would have many encodings and a
  -- duplicate could pose as an unknown extension.
  guard (oidMinimal oid)
  let t ← byteAt? ext o1
  let (critical, o2) ←
    if t == 0x01 then
      if o1 + 3 ≤ ext.size ∧ ext[o1 + 1]! == 0x01 ∧ ext[o1 + 2]! == 0xff then
        some (true, o1 + 3)
      else none
    else some (false, o1)
  let (val, o3) ← readTlv ext o2 0x04
  guard (o3 == ext.size)
  if oid == oidKeyUsage then do
    -- The leaf signs handshakes; the intermediate signs certificates.
    guard (readKeyUsage val (if isCa then 0x04 else 0x80) ∧ seen &&& 1 == 0)
    some (seen ||| 1, endOff)
  else if oid == oidExtKeyUsage then do
    -- Purpose fields belong to end entities: forbidden on the
    -- intermediate, exactly the chain's one purpose on the leaf.
    guard (!isCa ∧ val == purpose.eku ∧ seen &&& 2 == 0)
    some (seen ||| 2, endOff)
  else if oid == oidBasicConstraints then do
    guard (val == (if isCa then bcCaPathlen0 else bcNotCa) ∧ seen &&& 4 == 0)
    some (seen ||| 4, endOff)
  else if critical then
    none -- RFC 5280 §4.2: an unrecognized critical extension is rejected
  else
    some (seen, endOff) -- unknown non-critical: skipped, contents unread

/-- The extension walk: at most `fuel` extensions consuming `b`
exactly; returns the seen mask. -/
def extensionWalk (purpose : Purpose) (isCa : Bool) (b : ByteArray) :
    Nat → Nat → Nat → Option Nat
  | 0, off, seen => if off == b.size then some seen else none
  | fuel + 1, off, seen =>
    if off == b.size then some seen
    else do
      let (seen', off') ← readExtension purpose isCa b off seen
      extensionWalk purpose isCa b fuel off' seen'

/-- TBSCertificate body, first byte to last, exact-fill
(RFC 5280 §4.1). issuer and subject are opaque bounded TLVs — no name
matching by design — and validity holds exactly two Times. `isCa`
picks the extension arm. Returns the SPKI key bytes; for the leaf the
notBefore doubles as the revocation epoch, so its number
travels out too — the intermediate's digits go unread. -/
def readTbs (alg : Alg) (purpose : Purpose) (isCa : Bool) (tbs : ByteArray) :
    Option (ByteArray × Option Nat) := do
  let o1 ← matchAt tbs 0 versionV3
  let o2 ← readSerial tbs o1
  let o3 ← matchAt tbs o2 (sigAlg alg)
  let (_, o4) ← readTlv tbs o3 0x30 -- issuer, bound by the CA signature
  let (validity, o5) ← readTlv tbs o4 0x30
  let (v1, epoch) ←
    if isCa then do
      let v1 ← readTime validity 0
      some (v1, (none : Option Nat))
    else readTimeEpoch validity 0
  let v2 ← readTime validity v1
  guard (v2 == validity.size)
  let (_, o6) ← readTlv tbs o5 0x30 -- subject
  let (key, o7) ← readSpki alg tbs o6
  let (wrap, o8) ← readTlv tbs o7 0xa3 -- extensions [3], required
  guard (o8 == tbs.size) -- trailing TBS fields are off-profile
  let (exts, eo) ← readTlv wrap 0 0x30
  guard (eo == wrap.size ∧ exts.size ≠ 0) -- Extensions is SIZE (1..MAX)
  let seen ← extensionWalk purpose isCa exts extCountMax 0 0
  -- The purpose binding is mandatory: keyUsage + extendedKeyUsage on
  -- the leaf, keyUsage + basicConstraints on the intermediate.
  guard (if isCa then seen &&& 1 == 1 ∧ seen &&& 4 == 4 else seen &&& 1 == 1 ∧ seen &&& 2 == 2)
  some (key, epoch)

/-- What a CA's signature covers, given the complete DER of the
TBSCertificate (RFC 5280 §4.1.1.3): RSASSA-PSS and ECDSA sign its
SHA-256, and pure ML-DSA-87 signs the bytes themselves (FIPS 204
Algorithm 2, RFC 9881 §2). -/
def signedBytes : Alg → ByteArray → ByteArray
  | .mldsa, tbsDer => tbsDer
  | _, tbsDer => Spec.Sha256.sha256 tbsDer

/-- The CA signature over `signedBytes`: RSASSA-PSS (RFC 8017 §8.1.2,
e = 65537) against the modulus bytes, ECDSA (SEC 1 v2 §4.1.4) against
the X‖Y point after canonical ECDSA-Sig-Value decoding, or ML-DSA-87's
ML-DSA.Verify (FIPS 204 Algorithm 3) under the empty context. -/
def checkSignature (alg : Alg) (caKey hash sig : ByteArray) : Bool :=
  match alg with
  | .mldsa => Spec.MlDsa.verify caKey hash ByteArray.empty sig
  | .rsa => Spec.Rsa.pssVerify (bytesToNatBE caKey) 65537 hash sig
  | .p256 =>
    if caKey.size ≠ 64 then false
    else
      match ecdsaSigParse sig with
      | none => false
      | some (r, s) => Spec.P256.ecdsaVerify caKey hash r s
where
  /-- ECDSA-Sig-Value: SEQUENCE of two `readDerInt` INTEGERs, exact-fill. -/
  ecdsaSigParse (sig : ByteArray) : Option (Nat × Nat) := do
    let (body, endOff) ← readTlv sig 0 0x30
    guard (endOff == sig.size)
    let (r, o1) ← readDerInt body 0
    let (s, o2) ← readDerInt body o1
    guard (o2 == body.size)
    some (r, s)

/-- Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
signatureValue } (RFC 5280 §4.1), exact-fill at every level. The outer
algorithm must byte-equal the pinned constant and the signature BIT
STRING carries 0 unused bits. Returns `readTbs`'s key-and-epoch pair,
`signedBytes` of the TBS bytes with their own header, and the
signature — the chain step picks whose key must verify them. -/
def readCertificate (alg : Alg) (purpose : Purpose) (isCa : Bool) (cert : ByteArray) :
    Option ((ByteArray × Option Nat) × ByteArray × ByteArray) := do
  let (body, o0) ← readTlv cert 0 0x30
  guard (o0 == cert.size)
  let (tbs, tbsEnd) ← readTlv body 0 0x30
  let keyEpoch ← readTbs alg purpose isCa tbs
  let o1 ← matchAt body tbsEnd (sigAlg alg)
  let (sig, o2) ← readTlv body o1 0x03
  guard (o2 == body.size)
  guard (sig.size ≥ 2 ∧ sig[0]! == 0) -- signature bits fill whole bytes
  some (keyEpoch, signedBytes alg (slice body 0 tbsEnd), sig.extract 1 sig.size)

/-- One CertificateEntry at `off` (RFC 9846 §4.5.1): u24 length,
cert_data — at most the algorithm's `certMax` — empty (u16 0)
per-entry extensions. Returns the certificate bytes and the offset
just past the entry. -/
def entryAt? (alg : Alg) (list : ByteArray) (off : Nat) : Option (ByteArray × Nat) := do
  let b0 ← byteAt? list off
  let b1 ← byteAt? list (off + 1)
  let b2 ← byteAt? list (off + 2)
  let certLen := b0.toNat * 65536 + b1.toNat * 256 + b2.toNat
  guard (certLen ≠ 0 ∧ certLen ≤ certMax alg)
  guard (off + 3 + certLen + 2 ≤ list.size)
  guard (list[off + 3 + certLen]! == 0 ∧ list[off + 3 + certLen + 1]! == 0)
  some (slice list (off + 3) certLen, off + 3 + certLen + 2)

/-- The Certificate message's CertificateEntry list (RFC 9846 §4.5.1):
one entry (the leaf, verified directly under the CA key) or two (the
leaf, then the intermediate — the intermediate verified under the CA
key and the leaf under the intermediate's SPKI), and nothing after
them: the root never travels. `some` carries the leaf's SPKI key
bytes paired with its notBefore's revocation-epoch number —
`none` in the pair when the notBefore is a valid Time off the
range; every off-profile or non-canonical input is `none`. `purpose`
is the chain's: `.server` for the chain a client verifies, `.client`
for the chain a server verifies. -/
def parse (purpose : Purpose) (alg : Alg) (caKey list : ByteArray) :
    Option (ByteArray × Option Nat) := do
  let (leafCert, o1) ← entryAt? alg list 0
  let (leafKeyEpoch, leafHash, leafSig) ← readCertificate alg purpose false leafCert
  if o1 == list.size then do
    guard (checkSignature alg caKey leafHash leafSig)
    some leafKeyEpoch
  else do
    let (intCert, o2) ← entryAt? alg list o1
    guard (o2 == list.size) -- a third entry is off-profile
    let ((intKey, _), intHash, intSig) ← readCertificate alg purpose true intCert
    guard (checkSignature alg caKey intHash intSig)
    guard (checkSignature alg intKey leafHash leafSig)
    some leafKeyEpoch

/-! ## Minting -/

/-- SubjectPublicKeyInfo for the minted leaf: `leafKey` is the RSA
modulus value (top bit set), the P-256 X‖Y point, or the 2592-byte
ML-DSA-87 key. No `CaKey` signs ML-DSA-87, so the spec mints no such
certificate; the differential signs them on the C side. -/
def mintSpki : Alg → ByteArray → Option ByteArray
  | .mldsa, key =>
    if key.size == Spec.MlDsa.pkLen then
      some (tlv 0x30 (spkiAlgId .mldsa ++ tlv 0x03 (ByteArray.mk #[0] ++ key)))
    else none
  | .p256, key =>
    if key.size == 64 then
      some (tlv 0x30 (spkiAlgId .p256 ++ tlv 0x03 (hexConst "0004" ++ key)))
    else none
  | .rsa, m =>
    if m.size ≠ 0 ∧ m[0]! &&& 0x80 == 0x80 then
      some (tlv 0x30 (spkiAlgId .rsa ++
        tlv 0x03 (ByteArray.mk #[0] ++ tlv 0x30 (tlv 0x02 (ByteArray.mk #[0] ++ m) ++ rsaExponent))))
    else none

/-- The CA signature over the TBS digest, as the signature BIT
STRING's whole-byte content. -/
def mintSignature : CaKey → ByteArray → Option ByteArray
  | .rsa n d salt, hash => Spec.Rsa.pssSign n d hash salt
  | .p256 d k, hash => do
    let (r, s) ← Spec.P256.ecdsaSign d k (bytesToNatBE hash)
    some (ecdsaSigDer r s)

/-- One signed certificate around a caller-encoded serial TLV:
`subjectKey` becomes the SPKI and `signer` signs the TBS bytes. -/
def mintCert (signer : CaKey) (serialTlv issuer validity subject subjectKey exts : ByteArray) :
    Option ByteArray := do
  let alg := signer.alg
  let spki ← mintSpki alg subjectKey
  let tbs := tlv 0x30 (versionV3 ++ serialTlv ++ sigAlg alg ++ tlv 0x30 issuer ++
    tlv 0x30 validity ++ tlv 0x30 subject ++ spki ++ tlv 0xa3 (tlv 0x30 exts))
  let sig ← mintSignature signer (Spec.Sha256.sha256 tbs)
  let cert := tlv 0x30 (tbs ++ sigAlg alg ++ tlv 0x03 (ByteArray.mk #[0] ++ sig))
  guard (cert.size ≤ 0xffff) -- encodeLen's domain
  some cert

/-- One CertificateEntry: u24 length, the certificate, empty (u16 0)
per-entry extensions (RFC 9846 §4.5.1). -/
def entryBytes (cert : ByteArray) : ByteArray :=
  natToBytesBE cert.size 3 ++ cert ++ natToBytesBE 0 2

/-- Builds a CA-signed leaf around a caller-encoded serial TLV; the
selftest uses this to mint a genuinely signed certificate whose only
flaw is a non-minimal length. `mint` is the public entry. -/
def mintCore (ca : CaKey) (serialTlv issuer validity subject leafKey exts : ByteArray) :
    Option ByteArray := do
  let cert ← mintCert ca serialTlv issuer validity subject leafKey exts
  some (entryBytes cert)

/-- Canonical CA-signed leaf as a one-entry CertificateEntry list. The
driver supplies every field: serial value bytes, issuer/validity/
subject SEQUENCE contents, the leaf key, and the Extensions content. -/
def mint (ca : CaKey) (serial issuer validity subject leafKey exts : ByteArray) :
    Option ByteArray :=
  mintCore ca (tlv 0x02 serial) issuer validity subject leafKey exts

/-- The signer's own public key: the RSA modulus value bytes, or the
P-256 X‖Y point. -/
def CaKey.pub? : CaKey → Option ByteArray
  | .rsa n _ _ => some (natBytesMin n)
  | .p256 d _ => Spec.P256.pubKey? d

/-- Canonical chained pair as a two-entry CertificateEntry list: the
leaf signed by `int` under the leaf extension arm's fields, then the
intermediate — its SPKI is `int`'s own public key — signed by `ca`
around `intExts`. Both certificates share the driver-supplied serial,
issuer, validity, and subject fields. The C parser must accept every
minted chain whose extensions are on-profile. -/
def mintChain (ca int : CaKey) (serial issuer validity subject leafKey leafExts intExts :
    ByteArray) : Option ByteArray := do
  guard (ca.alg == int.alg)
  let intPub ← int.pub?
  let leafCert ← mintCert int (tlv 0x02 serial) issuer validity subject leafKey leafExts
  let intCert ← mintCert ca (tlv 0x02 serial) issuer validity subject intPub intExts
  some (entryBytes leafCert ++ entryBytes intCert)

set_option compiler.extract_closed false in
/-- Structural checks: a minted certificate parses back to the minted
key — and the epoch number of its epoch-shaped notBefore
(`250101000000Z` is number 8400) — under both algorithms; the last
allowed date (`491228000000Z`, 16799) extracts and the first day past
the end (`491229000000Z`) parses with no epoch; a genuinely
signed variant whose serial
length is long-form fails on canonicality alone; the keyUsage-only
variant fails on the missing EKU and the EKU-only variant on the
missing keyUsage; the non-minimal-extnID variant fails on X.690
§8.19.2 alone; a wrong CA key and a trailing byte fail. A minted chain parses back to the leaf key; the same chain
fails under a wrong CA key, and a chain whose intermediate carries
the leaf's extension arm fails on the profile. The ML-DSA-87
identifier is the one x509.c pins, and its SPKI reader takes exactly a
2592-byte key. -/
def selftest (_ : Unit) : Bool :=
  let serial := hexConst "2a"
  let name := hexConst "310c300a06035504030c03636861"
  let validity := tlv 0x17 (ascii "250101000000Z") ++ tlv 0x18 (ascii "20350101000000Z")
  -- P-256 arm: the RFC 6979 §A.2.5 key as the CA, a second scalar's
  -- point as the leaf key, a third scalar as the chain's intermediate.
  let caD := 0xc9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721
  let caK := 0xa6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60
  let leafD := 0x1b8e05f5ee0f8b25101f13b6dc3d514cbbbf6bc7e2b1c9f2f6a2e15c7a3d4e51
  let intD := 0x2e9f0c2b1d4a68355c7e01f2a9b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5
  let intK := 0x619b8f0a7c2d3e4f5061728394a5b6c7d8e9fa0b1c2d3e4f506172839405161b
  (match Spec.P256.pubKey? caD, Spec.P256.pubKey? leafD with
   | some caPub, some leafPub =>
     let ca := CaKey.p256 caD caK
     let int := CaKey.p256 intD intK
     (match mint ca serial name validity name leafPub profileExtensions with
      | some l =>
        parse .server .p256 caPub l == some (leafPub, some 8400) &&
          (parse .server .p256 leafPub l).isNone && -- wrong CA
          (parse .server .p256 caPub (l ++ ByteArray.mk #[0])).isNone -- trailing byte
      | none => false) &&
       -- Epoch boundary: the last allowed date extracts; the first
       -- day past the end is shape-valid but carries no epoch.
       (let vLast := tlv 0x17 (ascii "491228000000Z") ++ tlv 0x18 (ascii "20350101000000Z")
        match mint ca serial name vLast name leafPub profileExtensions with
        | some l => parse .server .p256 caPub l == some (leafPub, some 16799)
        | none => false) &&
       (let vOff := tlv 0x17 (ascii "491229000000Z") ++ tlv 0x18 (ascii "20350101000000Z")
        match mint ca serial name vOff name leafPub profileExtensions with
        | some l => parse .server .p256 caPub l == some (leafPub, none)
        | none => false) &&
       -- long-form serial length `02 81 01`: signature genuine, DER not
       (match mintCore ca (hexConst "02810101") name validity name leafPub profileExtensions with
        | some l => (parse .server .p256 caPub l).isNone
        | none => false) &&
       (match mint ca serial name validity name leafPub keyUsageOnlyExtensions with
        | some l => (parse .server .p256 caPub l).isNone
        | none => false) &&
       (match mint ca serial name validity name leafPub ekuOnlyExtensions with
        | some l => (parse .server .p256 caPub l).isNone
        | none => false) &&
       (match mint ca serial name validity name leafPub padOidExtensions with
        | some l => (parse .server .p256 caPub l).isNone
        | none => false) &&
       -- The chained pair: leaf under the intermediate, intermediate under
       -- the CA; a wrong CA key and a leaf-profile intermediate both fail.
       (match mintChain ca int serial name validity name leafPub profileExtensions
           caExtensions with
        | some l =>
          parse .server .p256 caPub l == some (leafPub, some 8400) &&
            (parse .server .p256 leafPub l).isNone && -- wrong CA on the chain head
            (parse .server .p256 caPub (l ++ ByteArray.mk #[0])).isNone -- trailing byte
        | none => false) &&
       (match mintChain ca int serial name validity name leafPub profileExtensions
           profileExtensions with
        | some l => (parse .server .p256 caPub l).isNone -- intermediate off its arm
        | none => false) &&
       -- The chain a client sends (x509_client.h). A leaf with the
       -- client pair passes the client's parse and fails the server's,
       -- and a leaf with the server pair fails the client's parse.
       (match mint ca serial name validity name leafPub clientExtensions with
        | some l =>
          parse .client .p256 caPub l == some (leafPub, some 8400) &&
            (parse .server .p256 caPub l).isNone &&
            (parse .client .p256 leafPub l).isNone -- wrong CA
        | none => false) &&
       (match mint ca serial name validity name leafPub profileExtensions with
        | some l => (parse .client .p256 caPub l).isNone
        | none => false) &&
       -- A leaf that names both purposes passes neither parse.
       (let both := extension oidKeyUsage true kuDigitalSignature ++
          extension oidExtKeyUsage false (tlv 0x30 (tlv 0x06 (hexConst "2b06010505070302") ++
            tlv 0x06 (hexConst "2b06010505070301")))
        match mint ca serial name validity name leafPub both with
        | some l => (parse .client .p256 caPub l).isNone && (parse .server .p256 caPub l).isNone
        | none => false) &&
       -- A client leaf under the intermediate: the intermediate's arm
       -- is the same for both purposes.
       (match mintChain ca int serial name validity name leafPub clientExtensions
           caExtensions with
        | some l =>
          parse .client .p256 caPub l == some (leafPub, some 8400) &&
            (parse .server .p256 caPub l).isNone
        | none => false)
   | _, _ => false) &&
  -- ML-DSA-87 arm: the identifier is the 13 bytes x509.c pins, and the
  -- SPKI reader takes a 2592-byte key and refuses 2591 or 2593 bytes.
  -- No CaKey signs ML-DSA-87, so the differential holds the signature
  -- check against certificates the C test signer makes.
  mldsaAlgId == hexConst "300b0609608648016503040313" &&
  (let spkiOf := fun (key : ByteArray) =>
     tlv 0x30 (mldsaAlgId ++ tlv 0x03 (ByteArray.mk #[0] ++ key))
   let key := ByteArray.mk (Array.replicate 2592 0x5a)
   mintSpki .mldsa key == some (spkiOf key) &&
     (readSpki .mldsa (spkiOf key) 0).map Prod.fst == some key &&
     (readSpki .mldsa (spkiOf (key.extract 0 2591)) 0).isNone &&
     (readSpki .mldsa (spkiOf (key ++ ByteArray.mk #[0])) 0).isNone) &&
  -- RSA arm: the module's 2048-bit test key as the CA; the leaf
  -- modulus only has to satisfy the profile's shape checks.
  (let n := 0xa59931eebcc909b93406f4c6999c3b86e086bea972203cb921e806c42c0d73b87b9db6647e15753e232c1f8b8fdfac6210e9866b5eec09ffd62eacfc16b67bcd736d90dae48435130a247e054a4bf821b1c0ccd673ec3240f8686b46e22689c0ab86fd2329a8e10a0fcea94df123459a3ae4d2de6aad52b850c2955e38155be708e9f6dafdc9934e661503bc69463f962aa1f0dabb8427ce065a0f2e6e2bf7650ba0e9c4532d03fb50e5c45447090f00b1e99dd44ba351fb3c78dc2cbf7860e3285789f39a758eb8c314c493d5baf351ba82c3381e4c940574b37f891e63ed5daae377df24ab67d717d5621aa7dc87046359d5b61910ad63d01e56d9bec95a7b
   let d := 0x2bd7f91bebd8d05dbc1421679990ff43b11b8bcc621e7de548405dd63f919a335c6b3fb8b0972ed0f25002d419160fd67102db277f5cc032ffbaa0eb277a4e21f1af2f1c7d4731a42659ce11c97f7ea531224a39773cb07b7a296f49b7a39b722b17d4daa3f3860d7b6cec6f69ea3c49ded0e9b1a08dde2a559b871f887ac337653e73889f8e67b4792ef87e7d53270abcb193e68d576ed631b3756b5f9468c27b006fe67380f3078143774a0567cf1160581bb562768f1e1e1c5371d62ee56d6df2e444f8f516acc5b3330a49d66b6081fc1f1d77ffa212223123208e5a773ece826038c46a425d04787317ff2cb895b4b6710234434263f83f9aa2764c3071
   let salt := hexConst "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
   let leafMod := natToBytesBE (2 ^ 2047 + 987654321) 256
   (match mint (.rsa n d salt) serial name validity name leafMod profileExtensions with
    | some l =>
      parse .server .rsa (natBytesMin n) l == some (leafMod, some 8400) &&
        (parse .server .rsa (natBytesMin n) (l.extract 0 (l.size - 1))).isNone && -- truncation
        (parse .client .rsa (natBytesMin n) l).isNone -- a server's leaf
    | none => false) &&
   (match mint (.rsa n d salt) serial name validity name leafMod clientExtensions with
    | some l =>
      parse .client .rsa (natBytesMin n) l == some (leafMod, some 8400) &&
        (parse .server .rsa (natBytesMin n) l).isNone -- a client's leaf
    | none => false))


/-! ## Parse soundness -/

/-- A successful `Option` bind ran its continuation on a value the
first computation actually produced. -/
private theorem exists_of_bind_eq_some {α β : Type} {x : Option α} {f : α → Option β} {b : β}
    (h : x.bind f = some b) : ∃ a, x = some a ∧ f a = some b := by
  cases x with
  | none => simp at h
  | some a => exact ⟨a, rfl, h⟩

private theorem guard_eq_ite (p : Prop) [Decidable p] :
    (guard p : Option Unit) = if p then some () else none := rfl

/-- A `guard` the do-block ran past held. -/
private theorem bind_guard_eq_some {α : Type} {p : Prop} [Decidable p] {f : Unit → Option α}
    {a : α} (h : (guard p : Option Unit).bind f = some a) : p ∧ f () = some a := by
  rw [guard_eq_ite] at h
  cases Decidable.em p with
  | inl hp => rw [if_pos hp] at h; exact ⟨hp, h⟩
  | inr hp => rw [if_neg hp] at h; simp at h

/-- An accepted CertificateEntry is a byte range of the list it was
read from (RFC 9846 §4.5.1): the entry starts with the u24 length, the
certificate follows, and the u16 zero extensions close it, so the
entry spans `cert.size + 5` bytes and ends at or before the list's end.
The certificate is nonempty and within the algorithm's `certMax`. -/
theorem entryAt?_sound (alg : Alg) (list : ByteArray) (off : Nat) (cert : ByteArray) (off' : Nat)
    (h : entryAt? alg list off = some (cert, off')) :
    cert.size ≠ 0 ∧ cert.size ≤ certMax alg ∧
      off' = off + 3 + cert.size + 2 ∧ off' ≤ list.size ∧
      cert = slice list (off + 3) cert.size := by
  unfold entryAt? at h
  simp only [Option.bind_eq_bind] at h
  obtain ⟨b0, h_byte0, h⟩ := exists_of_bind_eq_some h
  obtain ⟨b1, h_byte1, h⟩ := exists_of_bind_eq_some h
  obtain ⟨b2, h_byte2, h⟩ := exists_of_bind_eq_some h
  obtain ⟨hlen, h⟩ := bind_guard_eq_some h
  obtain ⟨hfit, h⟩ := bind_guard_eq_some h
  obtain ⟨_, h⟩ := bind_guard_eq_some h
  simp only [Option.some.injEq, Prod.mk.injEq] at h
  obtain ⟨rfl, rfl⟩ := h
  have hsz : (slice list (off + 3) (b0.toNat * 65536 + b1.toNat * 256 + b2.toNat)).size
      = b0.toNat * 65536 + b1.toNat * 256 + b2.toNat := by
    rw [slice, ByteArray.size_extract]
    omega
  rw [hsz]
  exact ⟨hlen.1, hlen.2, rfl, by omega, rfl⟩

/--
Parse soundness (RFC 5280 §6.1, RFC 9846 §4.5.1). `parse` never
reports a key it did not first take from a certificate in the list and
verify a signature chain over.

Every accepting run pins the leaf: the reported key and epoch are
exactly what `readCertificate` read out of the list's first
CertificateEntry, and that entry's certificate is the byte range
`slice list 3 leafCert.size`, so the key travelled with the bytes the
leaf hash covers.

The chain then closes in one of two ways, and in both the list holds
nothing else — a third entry cannot hide past the one that ends it.
One entry: the leaf entry runs to `list.size` and the CA key verifies
the leaf's own signature. Two entries: the second entry starts where
the first ends, runs to `list.size` exactly, and its certificate parses
under the intermediate arm — `isCa` true, so keyCertSign and
basicConstraints(CA=TRUE) held; the CA key verifies the intermediate
and the intermediate's own SPKI key verifies the leaf.
-/
theorem parse_sound (purpose : Purpose) (alg : Alg) (caKey list key : ByteArray)
    (epoch : Option Nat) (h : parse purpose alg caKey list = some (key, epoch)) :
    ∃ leafCert o1 leafHash leafSig,
      entryAt? alg list 0 = some (leafCert, o1) ∧
      leafCert = slice list 3 leafCert.size ∧
      o1 = 3 + leafCert.size + 2 ∧
      readCertificate alg purpose false leafCert = some ((key, epoch), leafHash, leafSig) ∧
      ((o1 = list.size ∧ checkSignature alg caKey leafHash leafSig = true) ∨
        (∃ intCert intKey intEpoch intHash intSig,
          o1 ≠ list.size ∧
          entryAt? alg list o1 = some (intCert, list.size) ∧
          intCert = slice list (o1 + 3) intCert.size ∧
          list.size = o1 + 3 + intCert.size + 2 ∧
          readCertificate alg purpose true intCert
            = some ((intKey, intEpoch), intHash, intSig) ∧
          checkSignature alg caKey intHash intSig = true ∧
          checkSignature alg intKey leafHash leafSig = true)) := by
  unfold parse at h
  simp only [Option.bind_eq_bind] at h
  obtain ⟨⟨leafCert, o1⟩, he, h⟩ := exists_of_bind_eq_some h
  simp only at h
  obtain ⟨⟨⟨lk, lep⟩, lh, ls⟩, hc, h⟩ := exists_of_bind_eq_some h
  simp only at h
  obtain ⟨_, _, ho1, _, hslice⟩ := entryAt?_sound alg list 0 leafCert o1 he
  have ho1' : o1 = 3 + leafCert.size + 2 := by omega
  cases hif : o1 == list.size with
  | true =>
    rw [hif] at h
    simp only [if_pos] at h
    obtain ⟨hsig, hres⟩ := bind_guard_eq_some h
    simp only [Option.some.injEq, Prod.mk.injEq] at hres
    obtain ⟨rfl, rfl⟩ := hres
    exact ⟨leafCert, o1, lh, ls, he, hslice, ho1', hc, Or.inl ⟨by simpa using hif, hsig⟩⟩
  | false =>
    rw [hif] at h
    simp only [Bool.false_eq_true, if_false] at h
    obtain ⟨⟨intCert, o2⟩, hie, h⟩ := exists_of_bind_eq_some h
    simp only at h
    obtain ⟨ho2, h⟩ := bind_guard_eq_some h
    obtain ⟨⟨⟨ik, iep⟩, ih, is⟩, hic, h⟩ := exists_of_bind_eq_some h
    simp only at h
    obtain ⟨hs1, h⟩ := bind_guard_eq_some h
    obtain ⟨hs2, hres⟩ := bind_guard_eq_some h
    simp only [Option.some.injEq, Prod.mk.injEq] at hres
    obtain ⟨rfl, rfl⟩ := hres
    have ho2' : o2 = list.size := by simpa using ho2
    subst ho2'
    obtain ⟨_, _, hio, _, hislice⟩ := entryAt?_sound alg list o1 intCert list.size hie
    exact ⟨leafCert, o1, lh, ls, he, hslice, ho1', hc,
      Or.inr ⟨intCert, ik, iep, ih, is, by simpa using hif, hie, hislice, hio, hic, hs1, hs2⟩⟩

/-- What an accepted certificate hands the signature check is
`signedBytes` of the complete DER encoding of the TBSCertificate the
key came from — tag and length octets included, exactly the bytes RFC
5280 §4.1.1.3 says the signature covers: their SHA-256 for RSA-PSS and
ECDSA, and the bytes themselves for ML-DSA-87. The key and epoch are
`readTbs`'s reading of that same TBSCertificate. -/
theorem readCertificate_hash (alg : Alg) (purpose : Purpose) (isCa : Bool) (cert : ByteArray)
    (keyEpoch : ByteArray × Option Nat) (hash sig : ByteArray)
    (h : readCertificate alg purpose isCa cert = some (keyEpoch, hash, sig)) :
    ∃ tbs, readTbs alg purpose isCa tbs = some keyEpoch ∧
      hash = signedBytes alg (tlv 0x30 tbs) := by
  unfold readCertificate at h
  simp only [Option.bind_eq_bind] at h
  obtain ⟨⟨body, o0⟩, hb, h⟩ := exists_of_bind_eq_some h
  simp only at h
  obtain ⟨_, h⟩ := bind_guard_eq_some h
  obtain ⟨⟨tbs, tbsEnd⟩, ht, h⟩ := exists_of_bind_eq_some h
  simp only at h
  obtain ⟨ke, hke, h⟩ := exists_of_bind_eq_some h
  obtain ⟨_, _, h⟩ := exists_of_bind_eq_some h
  obtain ⟨⟨sigBits, o2⟩, _, h⟩ := exists_of_bind_eq_some h
  simp only at h
  obtain ⟨_, h⟩ := bind_guard_eq_some h
  obtain ⟨_, h⟩ := bind_guard_eq_some h
  simp only [Option.some.injEq, Prod.mk.injEq] at h
  obtain ⟨rfl, rfl, _⟩ := h
  obtain ⟨hend, _, hsl⟩ := readTlv_canonical body 0 0x30 tbs tbsEnd ht
  refine ⟨tbs, hke, ?_⟩
  rw [hend, Nat.zero_add, hsl]

/--
The chain reading of `parse_sound` (RFC 5280 §6.1). Whatever key
`parse` reports, it came out of a TBSCertificate by `readTbs`, and the
signature that verified is over `signedBytes` of that same
TBSCertificate's complete DER encoding — tag and length included — so
no accepting path reports a key without checking a signature over the
bytes that carried it.

The verifying key is one the CA stands behind: either `caKey` itself,
or an intermediate's SPKI key read from the entry that closes the
list, whose own TBSCertificate `caKey` signed.
-/
theorem parse_key_signed (purpose : Purpose) (alg : Alg) (caKey list key : ByteArray)
    (epoch : Option Nat) (h : parse purpose alg caKey list = some (key, epoch)) :
    ∃ leafCert leafTbs leafSig signerKey,
      leafCert = slice list 3 leafCert.size ∧
      readCertificate alg purpose false leafCert
        = some ((key, epoch), signedBytes alg (tlv 0x30 leafTbs), leafSig) ∧
      readTbs alg purpose false leafTbs = some (key, epoch) ∧
      checkSignature alg signerKey (signedBytes alg (tlv 0x30 leafTbs)) leafSig = true ∧
      (signerKey = caKey ∨
        ∃ intCert intTbs intEpoch intSig,
          entryAt? alg list (3 + leafCert.size + 2) = some (intCert, list.size) ∧
          readTbs alg purpose true intTbs = some (signerKey, intEpoch) ∧
          checkSignature alg caKey (signedBytes alg (tlv 0x30 intTbs)) intSig = true) := by
  obtain ⟨leafCert, o1, lh, ls, _, hslice, ho1, hc, hbranch⟩ :=
    parse_sound purpose alg caKey list key epoch h
  subst ho1
  obtain ⟨leafTbs, hlt, rfl⟩ :=
    readCertificate_hash alg purpose false leafCert (key, epoch) lh ls hc
  rcases hbranch with ⟨_, hsig⟩ | ⟨intCert, ik, iep, ih, is, _, hie, _, _, hic, hs1, hs2⟩
  · exact ⟨leafCert, leafTbs, ls, caKey, hslice, hc, hlt, hsig, Or.inl rfl⟩
  · obtain ⟨intTbs, hit, rfl⟩ :=
      readCertificate_hash alg purpose true intCert (ik, iep) ih is hic
    exact ⟨leafCert, leafTbs, ls, ik, hslice, hc, hlt, hs2,
      Or.inr ⟨intCert, intTbs, iep, is, hie, hit, hs1⟩⟩

/-! ## The ML-DSA-87 arm -/

/-- The ML-DSA-87 arm of `readSpki` returns exactly the 2592-byte key
(FIPS 204 Table 2, RFC 9881 §3): its guard fixes the BIT STRING at the
key plus the unused-bits octet, and the arm returns what follows that
octet. -/
theorem readSpki_mldsa_size (b : ByteArray) (off : Nat) (key : ByteArray) (off' : Nat)
    (h : readSpki .mldsa b off = some (key, off')) : key.size = Spec.MlDsa.pkLen := by
  unfold readSpki at h
  simp only [Option.bind_eq_bind] at h
  obtain ⟨⟨body, bodyEnd⟩, -, h⟩ := exists_of_bind_eq_some h
  obtain ⟨o1, -, h⟩ := exists_of_bind_eq_some h
  obtain ⟨⟨bits, o2⟩, -, h⟩ := exists_of_bind_eq_some h
  obtain ⟨-, h⟩ := bind_guard_eq_some h
  obtain ⟨h_bits, h⟩ := bind_guard_eq_some h
  simp only [Option.some.injEq, Prod.mk.injEq] at h
  obtain ⟨rfl, -⟩ := h
  have h_size : bits.size = Spec.MlDsa.pkLen + 1 := by simpa using h_bits.1
  rw [ByteArray.size_extract, h_size]
  omega

/-- A key `readTbs` accepts is one `readSpki` read out of the same
TBSCertificate. -/
private theorem readTbs_spki (alg : Alg) (purpose : Purpose) (isCa : Bool) (tbs key : ByteArray)
    (epoch : Option Nat) (h : readTbs alg purpose isCa tbs = some (key, epoch)) :
    ∃ off off', readSpki alg tbs off = some (key, off') := by
  unfold readTbs at h
  simp only [Option.bind_eq_bind] at h
  obtain ⟨o1, -, h⟩ := exists_of_bind_eq_some h
  obtain ⟨o2, -, h⟩ := exists_of_bind_eq_some h
  obtain ⟨o3, -, h⟩ := exists_of_bind_eq_some h
  obtain ⟨⟨issuer, o4⟩, -, h⟩ := exists_of_bind_eq_some h
  obtain ⟨⟨validity, o5⟩, -, h⟩ := exists_of_bind_eq_some h
  -- The two arms read notBefore apart and run the same rest.
  cases isCa <;> simp only [Bool.false_eq_true, ↓reduceIte, Option.bind_some] at h
  all_goals
    obtain ⟨_, -, h⟩ := exists_of_bind_eq_some h
    obtain ⟨_, -, h⟩ := exists_of_bind_eq_some h
    obtain ⟨-, h⟩ := bind_guard_eq_some h
    obtain ⟨⟨_, o6⟩, -, h⟩ := exists_of_bind_eq_some h
    obtain ⟨⟨_, o7⟩, h_spki, h⟩ := exists_of_bind_eq_some h
    obtain ⟨_, -, h⟩ := exists_of_bind_eq_some h
    obtain ⟨-, h⟩ := bind_guard_eq_some h
    obtain ⟨_, -, h⟩ := exists_of_bind_eq_some h
    obtain ⟨-, h⟩ := bind_guard_eq_some h
    obtain ⟨_, -, h⟩ := exists_of_bind_eq_some h
    obtain ⟨-, h⟩ := bind_guard_eq_some h
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, -⟩ := h
    exact ⟨o6, o7, h_spki⟩

/--
The ML-DSA-87 reading of `parse_key_signed` (RFC 5280 §6.1, RFC 9881
§2). A key `parse .mldsa` reports is a whole 2592-byte ML-DSA-87 key,
read by `readTbs` out of a TBSCertificate whose complete DER — tag and
length included, not a hash of it — verified under FIPS 204's
ML-DSA.Verify with the empty context. The verifying key is the pinned
CA key, or an intermediate's SPKI key out of a TBSCertificate the CA
key verified the same way.
-/
theorem parse_mldsa_signed (purpose : Purpose) (caKey list key : ByteArray)
    (epoch : Option Nat) (h : parse purpose .mldsa caKey list = some (key, epoch)) :
    key.size = Spec.MlDsa.pkLen ∧
      ∃ leafTbs leafSig signerKey,
        readTbs .mldsa purpose false leafTbs = some (key, epoch) ∧
        Spec.MlDsa.verify signerKey (tlv 0x30 leafTbs) ByteArray.empty leafSig = true ∧
        (signerKey = caKey ∨
          ∃ intTbs intEpoch intSig,
            readTbs .mldsa purpose true intTbs = some (signerKey, intEpoch) ∧
            Spec.MlDsa.verify caKey (tlv 0x30 intTbs) ByteArray.empty intSig = true) := by
  obtain ⟨_, leafTbs, leafSig, signerKey, -, -, h_leaf, h_verified, h_signer⟩ :=
    parse_key_signed purpose .mldsa caKey list key epoch h
  obtain ⟨off, off', h_spki⟩ := readTbs_spki .mldsa purpose false leafTbs key epoch h_leaf
  refine ⟨readSpki_mldsa_size leafTbs off key off' h_spki,
    leafTbs, leafSig, signerKey, h_leaf, h_verified, ?_⟩
  rcases h_signer with h_ca | ⟨_, intTbs, intEpoch, intSig, -, h_int, h_int_verified⟩
  · exact Or.inl h_ca
  · exact Or.inr ⟨intTbs, intEpoch, intSig, h_int, h_int_verified⟩

end Spec.X509
