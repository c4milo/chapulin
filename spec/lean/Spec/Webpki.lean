import Spec.WebpkiCert
import Spec.WebpkiName

/-!
The chain walk of the `TRUST=webpki` trust mode (`webpki.c`), written
from docs/webpki.md's "The chain walk", "Validity", "Hostnames" and
"Trust anchors" over the certificate model of `Spec.WebpkiCert`, the
hostname matcher of `Spec.WebpkiName` and the signature verifier of
`Spec.WebpkiSigalg`.

`verifyChain` takes a configuration — the anchors, the reference
hostname and the clock as a packed date — and one RFC 9846 §4.5.1
CertificateEntry list, and answers one of five verdicts. An accepted
chain reports the leaf's key and the path it verified: how many entries
it read, leaf first, and the index of the anchor that verified the last
of them, which is where the SPKI pins of `Spec.WebpkiPin` may match. The
four refusals are exactly the four the C's return code and alert tell
apart, so the differential compares them:

* `rejected` is the C's `CH_EPROTO`: the list framing, a certificate the
  profile refuses, an issuer whose subject is not this certificate's
  issuer, and a pathLenConstraint the CA certificates under it exceed,
  where a self-issued certificate does not count (RFC 5280 §6.1.4 (l));
* `expired` is `CH_EAUTH` with `certificate_expired`;
* `unauthenticated` is `CH_EAUTH` with `bad_certificate`: no dNSName
  matches the hostname, or a signature fails under its issuer;
* `unknownCa` is `CH_EAUTH` with `unknown_ca`: the entries ran out, or
  `chainMax` certificates were read, before an anchor verified.

An anchor that carries its certificate (docs/decisions.md 263) gives the
first three of those refusals as an issuer does, and `unknownCa` when its
certificate names another subject or key.

The order is the C's, and it is what the verdicts mean: the leaf's
profile, then its validity, then the hostname, then the walk, which
consults the anchors before it reads each next entry. It stops at the
first anchor that names the issuer, verifies the signature and, when it
carries its certificate, admits the path. When none does, the first
anchor that verified and refused ends the walk with its refusal.

What the model leaves out: the alert itself, which
test/webpki_chain_test.c pins, and the entry bytes after the
terminating certificate, which the walk never reads and this model never
parses either.
-/

namespace Spec.Webpki

open Spec.Bytes Spec.X509 Spec.WebpkiSpki Spec.WebpkiSigalg Spec.WebpkiCert

/-- `CH_WEBPKI_CHAIN_MAX`: the certificates the walk reads and verifies. -/
def chainMax : Nat := 3

/-- One trust anchor: a root's subject Name as its whole DER `Name` TLV,
its public key as its whole DER `SubjectPublicKeyInfo`, and, when the
caller gives it, the root's own certificate (docs/decisions.md 263). An
anchor without its certificate has no dates and no extensions to read. -/
structure Anchor where
  /-- The subject Name TLV, compared byte for byte against an issuer Name. -/
  name : ByteArray
  /-- The SubjectPublicKeyInfo, read by `Spec.WebpkiSpki.readSpki?`. -/
  spki : ByteArray
  /-- The root's certificate, read as an issuer when the anchor ends a
  path. -/
  certificate : Option ByteArray := none
  /-- `CH_ANCHOR_RFC5280`: the anchor ends a path whose certificates hold
  RFC 5280's rules and fail the web profile (docs/decisions.md 296). -/
  rfc5280 : Bool := false

/-- What the caller configures: the anchors, the reference hostname, and
the clock as the packed date `Spec.WebpkiTime` produces. -/
structure Config where
  /-- The anchors, tried in order at every depth. -/
  anchors : List Anchor
  /-- The hostname a leaf's subjectAltName must name. -/
  hostname : List UInt8
  /-- The clock, packed as `YYYYMMDDHHMMSS`. -/
  now : Nat
  /-- Whether one certificate's values hold to X.690's content rules and
  to RFC 5280's rules on each extension's value (`webpki_values_ok`,
  docs/decisions.md 265). The model takes this check as given, and the
  differential passes the C's answer for each certificate. -/
  valuesOk : ByteArray → Bool := fun _ => true

/-- The walk's answer. -/
inductive Verdict where
  /-- The chain verified: the leaf's key algorithm and key, the count of
  entries on the path, and the index of the anchor that ended it. -/
  | ok (alg : KeyAlg) (key : ByteArray) (path anchor : Nat)
  /-- `CH_EPROTO`: the framing or the profile. -/
  | rejected
  /-- The clock lies outside a validity. -/
  | expired
  /-- The hostname does not match, or a signature fails under its issuer. -/
  | unauthenticated
  /-- No anchor verified before the entries or `chainMax` ran out. -/
  | unknownCa

/-- The name the differential compares. -/
def Verdict.name : Verdict → String
  | .ok _ _ _ _ => "ok"
  | .rejected => "rejected"
  | .expired => "expired"
  | .unauthenticated => "unauthenticated"
  | .unknownCa => "unknown_ca"

/-- What the walk from one certificate reaches. `reached` is an anchor
that verified; the other four are `Verdict`'s refusals. -/
inductive Step where
  /-- An anchor named the issuer and verified the signature: the count of
  certificates read, and that anchor's index. -/
  | reached (path anchor : Nat)
  /-- `CH_EPROTO`. -/
  | rejected
  /-- The clock lies outside an issuer's validity. -/
  | expired
  /-- A signature fails under its issuer. -/
  | unauthenticated
  /-- The entries or `chainMax` ran out. -/
  | unknownCa
  deriving DecidableEq, Repr

/-- One `CertificateEntry`: a u24 certificate length from 1 to `certMax`,
the certificate, and a u16 extensions vector this mode requires to be
empty. Reads at most `fuel - 1` entries, so a list with more refuses. -/
def entriesFrom (certMax : Nat) :
    Nat → ByteArray → Nat → List ByteArray → Option (List ByteArray)
  | 0, _, _, _ => none
  | fuel + 1, b, off, acc =>
    if off == b.size then (if acc.isEmpty then none else some acc.reverse)
    else if b.size < off + 3 then none
    else
      let len := 65536 * b[off]!.toNat + 256 * b[off + 1]!.toNat + b[off + 2]!.toNat
      if len == 0 || certMax < len || b.size < off + 5 + len then none
      else if b[off + 3 + len]! != 0 || b[off + 4 + len]! != 0 then none
      else entriesFrom certMax fuel b (off + 5 + len) (slice b (off + 3) len :: acc)

/-- The CertificateEntry list: one entry or more, of at most
`certificateMax` bytes each, filling the list exactly. An entry takes at
least six bytes, so one more fuel than the list has bytes reads every
entry the list can hold. The C stores the first
`CH_WEBPKI_FLIGHT_ENTRIES` alone, more than the `chainMax` that the walk
reads, so the walk answers the same over the whole list. -/
def readEntries? (list : ByteArray) : Option (List ByteArray) :=
  entriesFrom certificateMax (list.size + 1) list 0 []

/-- `notBefore ≤ now ≤ notAfter`, both ends inclusive (RFC 5280
§4.1.2.5). -/
def validityCovers (c : Certificate) (now : Nat) : Bool :=
  decide (c.notBefore ≤ now) && decide (now ≤ c.notAfter)

/-- RFC 5280 §4.2.1.9 and §6.1.4 (l): `below` is the number of CA
certificates between an issuer and the leaf that are not self-issued,
which its pathLenConstraint bounds; an absent constraint admits any
number. -/
def pathLenAdmits (issuer : Certificate) (below : Nat) : Bool :=
  match issuer.extensions.pathLen with
  | none => true
  | some p => below ≤ p

/-- The issuer Name TLV of a parsed certificate. -/
def issuerName (cert : ByteArray) (c : Certificate) : ByteArray :=
  slice cert c.issuer.off c.issuer.len

/-- The subject Name TLV of a parsed certificate. -/
def subjectName (cert : ByteArray) (c : Certificate) : ByteArray :=
  slice cert c.subject.off c.subject.len

/-- RFC 5280 §6.1: a certificate is self-issued when its subject Name
equals its issuer Name, which is what a CA re-keying under its own Name
issues for the new key. -/
def selfIssued (cert : ByteArray) (c : Certificate) : Bool :=
  subjectName cert c == issuerName cert c

/-- `cert`'s signature under a key: the TBSCertificate content the
verifier re-emits the header for, and the signature BIT STRING's bytes. -/
def verifyUnder (cert : ByteArray) (c : Certificate) (alg : KeyAlg) (key : ByteArray) : Bool :=
  Spec.WebpkiSigalg.verify c.sigAlg alg key (slice cert c.tbs.off c.tbs.len)
    (slice cert c.signature.off c.signature.len)

/-- Step 6a for one anchor: its subject Name equals `cert`'s issuer Name
and its key verifies `cert`'s signature. An anchor whose
SubjectPublicKeyInfo the reader refuses verifies nothing. -/
def anchorVerifies (cert : ByteArray) (c : Certificate) (a : Anchor) : Bool :=
  a.name == issuerName cert c &&
    (match readSpki? a.spki with
     | none => false
     | some (alg, key) => verifyUnder cert c alg key)

/-- The refusals an anchor's own certificate gives: the profile or its
pathLenConstraint, its validity, and a certificate of another subject or
key. -/
inductive AnchorRefusal where
  /-- `CH_EPROTO` with `unsupported_certificate`. -/
  | rejected
  /-- `CH_EAUTH` with `certificate_expired`. -/
  | expired
  /-- `CH_EAUTH` with `unknown_ca`. -/
  | unknownCa
  deriving DecidableEq, Repr

/-- The walk's step for an anchor's refusal. -/
def AnchorRefusal.step : AnchorRefusal → Step
  | .rejected => .rejected
  | .expired => .expired
  | .unknownCa => .unknownCa

/-- Step 6a for an anchor that carries its certificate
(docs/decisions.md 263): the certificate parses under the issuer arm of
the purpose `client` names, under the RFC5280 issuer arm when the walk
runs the RFC5280 arms and the anchor holds the flag, with its serial, its
signature on itself and
the encoding of its dates not judged (`parseAnchorCertificate?`), names
the anchor's subject and key byte for
byte, is valid at the clock, and has a pathLenConstraint that admits the
`below` CA certificates under it, and holds its values to
`cfg.valuesOk`. `none` admits the path, as an anchor without its
certificate does. A certificate of another subject or key is
not this anchor's, and reads as `unknownCa`. Before all of that, an anchor
without `rfc5280` refuses a path one of whose certificates fails the web
profile, `pathWeb` false (docs/decisions.md 296). -/
def anchorRefusal? (cfg : Config) (client rfc5280 pathWeb : Bool) (a : Anchor) (below : Nat) :
    Option AnchorRefusal :=
  if !pathWeb && !a.rfc5280 then some .rejected
  else
  match a.certificate with
  | none => none
  | some root =>
    match parseAnchorCertificate? client (rfc5280 && a.rfc5280) root with
    | none => some .rejected
    | some rc =>
      if slice root rc.subject.off rc.subject.len != a.name ||
          slice root rc.spki.off rc.spki.len != a.spki then
        some .unknownCa
      else if !(decide (rc.notBefore ≤ cfg.now) && decide (cfg.now ≤ rc.notAfter)) then
        some .expired
      else if !(match rc.extensions.pathLen with | none => true | some p => below ≤ p) then
        some .rejected
      else if !cfg.valuesOk root then some .rejected
      else none

/-- Step 6a over the anchors from index `i`, every one in order, so a root
re-keyed or renewed under one Name works. The first anchor that verifies
`cert` and admits the path ends the walk: `.inl` with its index. When
none does, `.inr` holds `refused`, the first refusal of an anchor that
verified, or `none` when no anchor verified. -/
def anchorSearch (cfg : Config) (client rfc5280 pathWeb : Bool) (cert : ByteArray)
    (c : Certificate) (below : Nat) :
    List Anchor → Nat → Option AnchorRefusal → Nat ⊕ Option AnchorRefusal
  | [], _, refused => .inr refused
  | a :: more, i, refused =>
    if anchorVerifies cert c a then
      match anchorRefusal? cfg client rfc5280 pathWeb a below with
      | none => .inl i
      | some refusal =>
        anchorSearch cfg client rfc5280 pathWeb cert c below more (i + 1)
          (if refused.isSome then refused else some refusal)
    else anchorSearch cfg client rfc5280 pathWeb cert c below more (i + 1) refused

/-- Steps 6a to 6g from the certificate in hand, which `read`
certificates into the chain with `below` of the issuers among them not
self-issued. `client` is `true` in the chain a client presents, whose
issuers and anchor certificates are read under that chain's purpose
(docs/decisions.md 263). `rfc5280` is `true` when the walk reads the
issuers under the RFC5280 issuer arm, and `pathWeb` is `true` while every
certificate read holds the web profile (docs/decisions.md 296). The
anchors come first at every depth, so a
chain that reaches one leaves the entries after it unread, and an anchor
that verified and refused the path ends the walk with its refusal. -/
def walkFrom (cfg : Config) (client rfc5280 : Bool) (cert : ByteArray) (c : Certificate)
    (rest : List ByteArray) (read below : Nat) (pathWeb : Bool) : Step :=
  match anchorSearch cfg client rfc5280 pathWeb cert c below cfg.anchors 0 none with
  | .inl anchor => .reached read anchor
  | .inr (some refusal) => refusal.step
  | .inr none =>
    if read == chainMax then .unknownCa
    else
      match rest with
      | [] => .unknownCa
      | next :: more =>
        match parseCertificate? true client rfc5280 next with
        | none => .rejected
        | some issuer =>
          if !validityCovers issuer cfg.now then .expired
          else if subjectName next issuer != issuerName cert c then .rejected
          else if !pathLenAdmits issuer below then .rejected
          else if !verifyUnder cert c issuer.keyAlg issuer.key then .unauthenticated
          else walkFrom cfg client rfc5280 next issuer more (read + 1)
            (if selfIssued next issuer then below else below + 1)
            (pathWeb && issuer.extensions.webProfile true rfc5280)

/-- Step 5: a dNSName of the leaf's subjectAltName matches the reference
hostname. A leaf with no subjectAltName, which the RFC5280 leaf arm alone
admits, matches by the one commonName of its subject (docs/decisions.md
296). -/
def hostMatches (leafBytes : ByteArray) (leaf : Certificate) (host : List UInt8) : Bool :=
  match leaf.extensions.subjectAltName with
  | none => Spec.WebpkiName.matchCommonName (subjectName leafBytes leaf) host
  | some r => Spec.WebpkiName.matchSan (slice leafBytes r.off r.len) host

/-- Whether one of the anchors holds `rfc5280`. The walk then reads the
leaf and every issuer under the RFC5280 arms, and with none it reads them
under the web profile's (docs/decisions.md 296). -/
def anyRfc5280 (anchors : List Anchor) : Bool := anchors.any (·.rfc5280)

/-- The whole walk over one CertificateEntry list. A path that reaches an
anchor is accepted when each of its `path` certificates holds its values
to `cfg.valuesOk`, and the entries after it are not read. -/
def verifyChain (cfg : Config) (list : ByteArray) : Verdict :=
  match readEntries? list with
  | none => .rejected
  | some [] => .rejected
  | some (leafBytes :: rest) =>
    match parseCertificate? false false (anyRfc5280 cfg.anchors) leafBytes with
    | none => .rejected
    | some leaf =>
      if !validityCovers leaf cfg.now then .expired
      else if !hostMatches leafBytes leaf cfg.hostname then .unauthenticated
      else
        match walkFrom cfg false (anyRfc5280 cfg.anchors) leafBytes leaf rest 1 0
            (leaf.extensions.webProfile false (anyRfc5280 cfg.anchors)) with
        | .reached path anchor =>
          if ((leafBytes :: rest).take path).all cfg.valuesOk then
            .ok leaf.keyAlg leaf.key path anchor
          else .rejected
        | .rejected => .rejected
        | .expired => .expired
        | .unauthenticated => .unauthenticated
        | .unknownCa => .unknownCa

/-- The walk a server runs over the CertificateEntry list a client sent
(`webpki_verify_client_chain`, docs/decisions.md 257). It is
`verifyChain`'s walk with three differences: the leaf and its issuers are
read under the arms of a client's chain, no hostname is matched, so
`cfg.hostname` is read nowhere, and no anchor's `rfc5280` changes an arm
(docs/decisions.md 296). -/
def verifyClientChain (cfg : Config) (list : ByteArray) : Verdict :=
  match readEntries? list with
  | none => .rejected
  | some [] => .rejected
  | some (leafBytes :: rest) =>
    match parseCertificate? false true false leafBytes with
    | none => .rejected
    | some leaf =>
      if !validityCovers leaf cfg.now then .expired
      else
        match walkFrom cfg true false leafBytes leaf rest 1 0 true with
        | .reached path anchor =>
          if ((leafBytes :: rest).take path).all cfg.valuesOk then
            .ok leaf.keyAlg leaf.key path anchor
          else .rejected
        | .rejected => .rejected
        | .expired => .expired
        | .unauthenticated => .unauthenticated
        | .unknownCa => .unknownCa

/-- Hex for a selftest constant; a malformed literal becomes one byte no
reader accepts. -/
private def hex (s : String) : ByteArray := (hexToBytes? s).getD (ByteArray.mk #[0])

/-- The corpus P-384 root's subject Name TLV
(test/webpki_corpus.h, `webpki_corpus_name_root_p384`). -/
def rootP384Name : ByteArray := hex
  ("303a310b3009060355040613025553310f300d060355040a0c06436f72707573311a301806035504030c11436f" ++
   "7270757320502d33383420526f6f74")

/-- The same root's SubjectPublicKeyInfo. -/
def rootP384Spki : ByteArray := hex
  ("3076301006072a8648ce3d020106052b8104002203620004f46519a97e1933bb9895601ab933026b2da86345c9" ++
   "ab9d4ceb1799154c3cd9f6d388d5939f4115ea57a498b4197916df6c8d12308b76b046d963b5b7d717153e6de0" ++
   "29f1ab15a119d1ffede111bf0cb4f74810f4e54830ffa72bc999e14f69db")

/-- The corpus `anchor_key_mismatch` anchor: the root's Name over another
P-384 key. -/
def impostorP384Spki : ByteArray := hex
  ("3076301006072a8648ce3d020106052b81040022036200045c8984a17b7c704e3f953bcb5d6c826dee8f5712b1" ++
   "87d98fe406fc13bb73cbe8b2ce7fb98033c5d3de5b067143cfcc494ff00e12e6bfb9f6960e6837e89bfb624b2e" ++
   "a757026c5293201ec34d498febd8d0eb2dd187e1d932f8c5db16355590ff")

/-- The same root's certificate (test/webpki_corpus.h,
`webpki_corpus_anchor_certificate_root_p384`), valid from 2025 to 2040,
with no extendedKeyUsage and no pathLenConstraint. -/
def rootP384Certificate : ByteArray := hex
  ("308201e130820168a003020102020104300a06082a8648ce3d040303303a310b300906035504061302555331" ++
   "0f300d060355040a0c06436f72707573311a301806035504030c11436f7270757320502d33383420526f6f74" ++
   "301e170d3235303130313030303030305a170d3430313233313233353935395a303a310b3009060355040613" ++
   "025553310f300d060355040a0c06436f72707573311a301806035504030c11436f7270757320502d33383420" ++
   "526f6f743076301006072a8648ce3d020106052b8104002203620004f46519a97e1933bb9895601ab933026b" ++
   "2da86345c9ab9d4ceb1799154c3cd9f6d388d5939f4115ea57a498b4197916df6c8d12308b76b046d963b5b7" ++
   "d717153e6de029f1ab15a119d1ffede111bf0cb4f74810f4e54830ffa72bc999e14f69dba3423040300f0603" ++
   "551d130101ff040530030101ff300e0603551d0f0101ff040403020106301d0603551d0e04160414d9c3e3e6" ++
   "50ed33e56381d80031e486e9426654d3300a06082a8648ce3d0403030367003064023049f9c1875e4ca9dd73" ++
   "5ff83a7fd178e0b17c4327eb76ed8ecf4d64a1964fa43f0194be09cfa6c3e5c0b2c2ca7a3245c902303fc0ea" ++
   "ff30b4ba10802ce1835751149775c50a725bfec0c2725e5cf4313097f042cf52b858a8c328543b8a98d528e5" ++
   "e4")

/-- One CertificateEntry around a certificate. -/
def entry (cert : ByteArray) : ByteArray :=
  natToBytesBE cert.size 3 ++ cert ++ ByteArray.mk #[0, 0]

/-- The corpus `r2` message's CertificateEntry list: the P-256 leaf and
its P-256 intermediate, under the P-384 root. -/
def r2List : ByteArray := entry r2Leaf ++ entry r2Issuer

/-- `s3.example.test`, the hostname every minted corpus leaf names. -/
def corpusHost : List UInt8 := "s3.example.test".toUTF8.toList

/-- The corpus `r2` configuration at a clock inside both validities. -/
def r2Config : Config :=
  { anchors := [⟨rootP384Name, rootP384Spki, none, false⟩], hostname := corpusHost,
    now := 20260701000000 }

set_option compiler.extract_closed false in
/-- The corpus r2 chain accepted over a path of two entries ending at
anchor 0, and at anchor 1 behind the impostor anchor, which names the
issuer and verifies nothing; and one refusal per rule: the clock one
second past the leaf's notAfter and one before its notBefore, a hostname
no dNSName names, an anchor whose Name matches over another key, no
anchor at all, and an empty list. A list of five entries ends at the same
anchor, and is refused when the fifth has an extensions vector. Then an anchor that
carries its certificate: the root's admits, the intermediate's names
another subject and refuses, the root's after it still admits, and bytes
the issuer arm refuses. Then the values check: it refuses the chain for
either certificate of the path and for the root an anchor carries, and
does not read an entry after the path. Last, the walk over a client's
chain: accepted under a hostname no dNSName names, and refused by the
clock, with no anchor, for an issuer as its leaf, for an empty list and
for an issuer whose values fail. -/
def selftest (_ : Unit) : Bool :=
  let ok := verifyChain r2Config r2List
  let leafKey := match parseCertificate? false false false r2Leaf with
    | some c => c.key
    | none => ByteArray.empty
  let clock := fun (n : Nat) => verifyChain { r2Config with now := n } r2List
  let host := fun (h : String) =>
    verifyChain { r2Config with hostname := h.toUTF8.toList } r2List
  let anchors := fun (a : List Anchor) => verifyChain { r2Config with anchors := a } r2List
  let four := r2List ++ entry r2Leaf ++ entry r2Leaf
  let rekeyed :=
    anchors [⟨rootP384Name, impostorP384Spki, none, false⟩, ⟨rootP384Name, rootP384Spki, none, false⟩]
  let carried := fun (cert : ByteArray) => (⟨rootP384Name, rootP384Spki, some cert, false⟩ : Anchor)
  let failing := fun (cert : ByteArray) => { r2Config with valuesOk := fun b => b != cert }
  (match ok with
   | .ok alg key path anchor => alg == .p256 && key == leafKey && key.size == 64 && path == 2 &&
       anchor == 0
   | _ => false) &&
    (match rekeyed with
     | .ok _ _ path anchor => path == 2 && anchor == 1
     | _ => false) &&
    ok.name == "ok" &&
    (clock 20261231235959).name == "ok" &&
    (clock 20270101000000).name == "expired" &&
    (clock 20260101000000).name == "ok" &&
    (clock 20251231235959).name == "expired" &&
    (host "other.example.test").name == "unauthenticated" &&
    (anchors [⟨rootP384Name, impostorP384Spki, none, false⟩]).name == "unknown_ca" &&
    (anchors [carried rootP384Certificate]).name == "ok" &&
    (anchors [carried r2Issuer]).name == "unknown_ca" &&
    (match anchors [carried r2Issuer, carried rootP384Certificate] with
     | .ok _ _ path anchor => path == 2 && anchor == 1
     | _ => false) &&
    (anchors [carried (rootP384Certificate ++ ByteArray.mk #[0])]).name == "rejected" &&
    (anchors []).name == "unknown_ca" &&
    (match verifyChain r2Config (four ++ entry r2Leaf) with
     | .ok _ _ path anchor => path == 2 && anchor == 0
     | _ => false) &&
    (verifyChain r2Config (four ++ ByteArray.mk #[0, 0, 1, 0x30, 0, 1])).name == "rejected" &&
    (verifyChain r2Config ByteArray.empty).name == "rejected" &&
    (verifyChain r2Config (entry r2Issuer)).name == "rejected" &&
    (verifyChain (failing r2Leaf) r2List).name == "rejected" &&
    (verifyChain (failing r2Issuer) r2List).name == "rejected" &&
    (verifyChain { failing rootP384Certificate with anchors := [carried rootP384Certificate] }
      r2List).name == "rejected" &&
    (match verifyChain (failing rootP384Certificate) (r2List ++ entry rootP384Certificate) with
     | .ok _ _ path anchor => path == 2 && anchor == 0
     | _ => false) &&
    -- The walk over a client's chain: the r2 leaf names id-kp-clientAuth,
    -- so the walk accepts the chain whatever hostname the configuration
    -- holds, and keeps every other refusal.
    (match verifyClientChain { r2Config with hostname := "other.example.test".toUTF8.toList }
        r2List with
     | .ok alg key path anchor => alg == .p256 && key == leafKey && path == 2 && anchor == 0
     | _ => false) &&
    (verifyClientChain { r2Config with now := 20270101000000 } r2List).name == "expired" &&
    (verifyClientChain { r2Config with anchors := [] } r2List).name == "unknown_ca" &&
    (verifyClientChain r2Config (entry r2Issuer)).name == "rejected" &&
    (verifyClientChain r2Config ByteArray.empty).name == "rejected" &&
    (verifyClientChain (failing r2Issuer) r2List).name == "rejected" &&
    -- An anchor with rfc5280 (docs/decisions.md 296): the r2 chain holds
    -- the web profile, so a flag on its anchor or on another one leaves
    -- it accepted. A leaf with no subjectAltName parses under the RFC5280
    -- leaf arm alone. It then matches by its commonName, s3.example.test,
    -- and fails on its issuer's signature, which covered the leaf before
    -- the change. Under another host it fails at the commonName, and
    -- under no flag at the parse. A client's chain reads no flag.
    let flagged : Anchor := ⟨rootP384Name, rootP384Spki, none, true⟩
    let noSan := r2LeafWith
      ((r2LeafExtensions.eraseIdx 3).foldl (· ++ ·) ByteArray.empty)
    let noSanList := entry noSan ++ entry r2Issuer
    (anchors [flagged]).name == "ok" &&
    (match anchors [⟨rootP384Name, impostorP384Spki, none, true⟩,
        ⟨rootP384Name, rootP384Spki, none, false⟩] with
     | .ok _ _ path anchor => path == 2 && anchor == 1
     | _ => false) &&
    (verifyChain { r2Config with anchors := [flagged] } noSanList).name == "unauthenticated" &&
    (verifyChain { r2Config with anchors := [flagged], hostname := "other.example.test".toUTF8.toList }
      noSanList).name == "unauthenticated" &&
    (verifyChain r2Config noSanList).name == "rejected" &&
    (match parseCertificate? false false true noSan with
     | some c => hostMatches noSan c corpusHost &&
         !hostMatches noSan c "other.example.test".toUTF8.toList
     | none => false) &&
    (verifyClientChain { r2Config with anchors := [flagged] } r2List).name == "ok"

/-- A verified signature path from the certificate in hand to an anchor,
of `path` certificates counted from the one `read` numbers, ending at the
anchor with index `anchor`: either that anchor is the first to name this
certificate's issuer and verify its signature, or the next entry is an
issuer this mode admits under the purpose `client` names, valid at the
clock, named by this certificate, whose pathLenConstraint admits the
`below` CA certificates under it, whose key verifies this certificate, and
which itself heads such a path, counted below it unless it is
self-issued. `pathWeb` holds while every certificate read holds the web
profile (docs/decisions.md 296). -/
inductive HasPath (cfg : Config) (client rfc5280 : Bool) :
    ByteArray → Certificate → List ByteArray → Nat → Nat → Bool → Nat → Nat → Prop where
  /-- Step 6a: an anchor ends the path. -/
  | anchor {cert : ByteArray} {c : Certificate} {rest : List ByteArray} {read below anchor : Nat}
      {pathWeb : Bool}
      (h : anchorSearch cfg client rfc5280 pathWeb cert c below cfg.anchors 0 none = .inl anchor) :
      HasPath cfg client rfc5280 cert c rest read below pathWeb read anchor
  /-- Steps 6c to 6g: the next entry is the issuer, and the path goes on. -/
  | issuer {cert : ByteArray} {c : Certificate} {read below path anchor : Nat} {pathWeb : Bool}
      (next : ByteArray) (more : List ByteArray) (ic : Certificate)
      (h_parse : parseCertificate? true client rfc5280 next = some ic)
      (h_valid : validityCovers ic cfg.now = true)
      (h_name : (subjectName next ic == issuerName cert c) = true)
      (h_path : pathLenAdmits ic below = true)
      (h_sig : verifyUnder cert c ic.keyAlg ic.key = true)
      (h_more : HasPath cfg client rfc5280 next ic more (read + 1)
        (if selfIssued next ic then below else below + 1)
        (pathWeb && ic.extensions.webProfile true rfc5280) path anchor) :
      HasPath cfg client rfc5280 cert c (next :: more) read below pathWeb path anchor

/-- The index an anchor search from index `i` returns names an anchor
that verifies `cert` and whose certificate, when it carries one, admits
the path; and each anchor before it verifies nothing or refuses the
path. -/
theorem anchorSearch_ends (cfg : Config) (client rfc5280 pathWeb : Bool) (cert : ByteArray)
    (c : Certificate) (below : Nat) :
    ∀ (l : List Anchor) (i : Nat) (refused : Option AnchorRefusal) (anchor : Nat),
      anchorSearch cfg client rfc5280 pathWeb cert c below l i refused = .inl anchor →
        ∃ k, anchor = i + k ∧ ∃ h_lt : k < l.length, anchorVerifies cert c l[k] = true ∧
          anchorRefusal? cfg client rfc5280 pathWeb l[k] below = none ∧
          ∀ j (h_before : j < k), anchorVerifies cert c l[j] = false ∨
            (anchorRefusal? cfg client rfc5280 pathWeb l[j] below).isSome = true := by
  intro l
  induction l with
  | nil =>
    intro i refused anchor h
    simp [anchorSearch] at h
  | cons a more ih =>
    intro i refused anchor h
    unfold anchorSearch at h
    split at h
    · rename_i h_verifies
      split at h
      · rename_i h_none
        simp only [Sum.inl.injEq] at h
        subst h
        refine ⟨0, by omega, by simp, by simpa using h_verifies, by simpa using h_none, ?_⟩
        intro j h_before
        omega
      · rename_i refusal h_some
        obtain ⟨k, h_eq, h_lt, h_v, h_r, h_first⟩ := ih _ _ _ h
        refine ⟨k + 1, by omega, by simpa using h_lt, by simpa using h_v, by simpa using h_r, ?_⟩
        intro j h_before
        cases j with
        | zero => exact Or.inr (by simp [h_some])
        | succ j => simpa using h_first j (by omega)
    · rename_i h_not
      obtain ⟨k, h_eq, h_lt, h_v, h_r, h_first⟩ := ih _ _ _ h
      refine ⟨k + 1, by omega, by simpa using h_lt, by simpa using h_v, by simpa using h_r, ?_⟩
      intro j h_before
      cases j with
      | zero => exact Or.inl (by simpa using h_not)
      | succ j => simpa using h_first j (by omega)

/-- An anchor without `rfc5280` admits no path one of whose certificates
fails the web profile (docs/decisions.md 296). -/
theorem anchorRefusal?_web (cfg : Config) (client rfc5280 pathWeb : Bool) (a : Anchor)
    (below : Nat) (h : anchorRefusal? cfg client rfc5280 pathWeb a below = none)
    (h_flag : a.rfc5280 = false) : pathWeb = true := by
  unfold anchorRefusal? at h
  cases pathWeb <;> simp_all

/-- A walk that reaches an anchor has a verified signature path to it, of
the length and at the anchor the walk reports. -/
theorem walkFrom_reached (cfg : Config) (client rfc5280 : Bool) (rest : List ByteArray) :
    ∀ (cert : ByteArray) (c : Certificate) (read below : Nat) (pathWeb : Bool) (path anchor : Nat),
      walkFrom cfg client rfc5280 cert c rest read below pathWeb = .reached path anchor →
        HasPath cfg client rfc5280 cert c rest read below pathWeb path anchor := by
  induction rest with
  | nil =>
    intro cert c read below pathWeb path anchor h
    rw [walkFrom] at h
    split at h
    · rename_i found h_anchor
      simp only [Step.reached.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      exact .anchor h_anchor
    · rename_i refusal _
      cases refusal <;> simp [AnchorRefusal.step] at h
    · split at h <;> simp at h
  | cons next more ih =>
    intro cert c read below pathWeb path anchor h
    rw [walkFrom] at h
    split at h
    · rename_i found h_anchor
      simp only [Step.reached.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      exact .anchor h_anchor
    · rename_i refusal _
      cases refusal <;> simp [AnchorRefusal.step] at h
    split at h
    · simp at h
    split at h
    · simp at h
    rename_i ic h_parse
    split at h
    · simp at h
    rename_i h_valid
    split at h
    · simp at h
    rename_i h_name
    split at h
    · simp at h
    rename_i h_path
    split at h
    · simp at h
    rename_i h_sig
    refine .issuer next more ic h_parse ?_ ?_ ?_ ?_ (ih next ic (read + 1) _ _ path anchor h)
    · simpa using h_valid
    · simpa [bne] using h_name
    · simpa using h_path
    · simpa using h_sig

/-- Soundness: an accepted chain is the leaf of a CertificateEntry list
the framing admits, parsed under the leaf arm that the anchors' flags
choose, valid at the clock,
matched by its own subjectAltName, or by its commonName when it has
none, against `cfg.hostname`, and the head of
a verified signature path of `path` certificates to the anchor at index
`anchor`, each of which holds its values to `cfg.valuesOk`; and the key the
verdict carries is that leaf's own. -/
theorem verifyChain_ok (cfg : Config) (list : ByteArray) (alg : KeyAlg) (key : ByteArray)
    (path anchor : Nat) (h : verifyChain cfg list = .ok alg key path anchor) :
    ∃ leafBytes rest leaf,
      readEntries? list = some (leafBytes :: rest) ∧
        parseCertificate? false false (anyRfc5280 cfg.anchors) leafBytes = some leaf ∧
        leaf.keyAlg = alg ∧ leaf.key = key ∧
        validityCovers leaf cfg.now = true ∧
        hostMatches leafBytes leaf cfg.hostname = true ∧
        HasPath cfg false (anyRfc5280 cfg.anchors) leafBytes leaf rest 1 0
          (leaf.extensions.webProfile false (anyRfc5280 cfg.anchors)) path anchor ∧
        ((leafBytes :: rest).take path).all cfg.valuesOk = true := by
  unfold verifyChain at h
  split at h
  · simp at h
  · simp at h
  rename_i leafBytes rest h_entries
  split at h
  · simp at h
  rename_i leaf h_leaf
  split at h
  · simp at h
  rename_i h_valid
  split at h
  · simp at h
  rename_i h_matched
  split at h
  · rename_i found_path found_anchor h_walk
    split at h
    · rename_i h_values
      simp only [Verdict.ok.injEq] at h
      obtain ⟨h_alg, h_key, rfl, rfl⟩ := h
      exact ⟨leafBytes, rest, leaf, h_entries, h_leaf, h_alg, h_key, by simpa using h_valid,
        by simpa using h_matched,
        walkFrom_reached cfg false _ rest leafBytes leaf 1 0 _ _ _ h_walk,
        h_values⟩
    · simp at h
  all_goals simp at h

/-- Soundness of the walk over a client's chain: an accepted chain is the
leaf of a CertificateEntry list the framing admits, parsed under the arm
of the leaf a client presents, valid at the clock, and the head of a
verified signature path of `path` certificates to the anchor at index
`anchor`, each of which holds its values to `cfg.valuesOk`; and the key the
verdict carries is that leaf's own. No hostname is among the conditions. -/
theorem verifyClientChain_ok (cfg : Config) (list : ByteArray) (alg : KeyAlg) (key : ByteArray)
    (path anchor : Nat) (h : verifyClientChain cfg list = .ok alg key path anchor) :
    ∃ leafBytes rest leaf,
      readEntries? list = some (leafBytes :: rest) ∧
        parseCertificate? false true false leafBytes = some leaf ∧
        leaf.keyAlg = alg ∧ leaf.key = key ∧
        validityCovers leaf cfg.now = true ∧
        HasPath cfg true false leafBytes leaf rest 1 0 true path anchor ∧
        ((leafBytes :: rest).take path).all cfg.valuesOk = true := by
  unfold verifyClientChain at h
  split at h
  · simp at h
  · simp at h
  rename_i leafBytes rest h_entries
  split at h
  · simp at h
  rename_i leaf h_leaf
  split at h
  · simp at h
  rename_i h_valid
  split at h
  · rename_i found_path found_anchor h_walk
    split at h
    · rename_i h_values
      simp only [Verdict.ok.injEq] at h
      obtain ⟨h_alg, h_key, rfl, rfl⟩ := h
      exact ⟨leafBytes, rest, leaf, h_entries, h_leaf, h_alg, h_key, by simpa using h_valid,
        walkFrom_reached cfg true false rest leafBytes leaf 1 0 true _ _ h_walk, h_values⟩
    · simp at h
  all_goals simp at h

end Spec.Webpki
