import Spec.Bytes
import Spec.Sha256
import Spec.PemFiles
import Spec.X509

/-!
# The chain a client sends, under a CA key or pins

Written from RFC 9846 §4.5.1 (the CertificateEntry list and the
extensions an entry may hold), RFC 5280 §4.1 (a Certificate read as far
as its key) and docs/decisions.md 257 (the device arm of a server's
client authentication, where a pin is the SHA-256 of a DER
SubjectPublicKeyInfo), and never from the C sources.

A server names the key of its clients' CA, pins, or both. Three
functions:

* `readLeaf`: every entry of the list framed, and the first entry, the
  leaf, read as far as its SubjectPublicKeyInfo by
  `Spec.PemFiles.readSubjectKey`, with no judgement of its fields;
* `readKey`: a SubjectPublicKeyInfo read whole as a P-256 key or as an
  RSA key by `Spec.X509.readSpki`, which is the key a pinned leaf
  signs its CertificateVerify with;
* `verify`: the verdict. A pin that holds the SHA-256 of the leaf's
  SubjectPublicKeyInfo passes the client, whatever follows the leaf.
  Otherwise the chain passes under the CA key by `Spec.X509.parse` with
  the client's purpose, or the client is refused.

`verify` is `verifyWith readKey`, the verdict of a device server. A host
server signs ML-DSA-87 and takes a client's ML-DSA-87 key too:
`verifyHost` is `verifyWith readKeyHost`, which reads an ML-DSA-87 key
after the two others. Its pin stays the SHA-256 of a
SubjectPublicKeyInfo (docs/decisions.md 297).

A server of PROFILE=cnsa2 has a verdict of its own, `verifyMldsa`: its
CA key is an ML-DSA-87 key, and a pin is the client's whole ML-DSA-87
key, which the server compares with the key of the leaf (the ruling of
2026-12-06 in docs/decisions.md 257). That verdict reads no SHA-256.
-/

namespace Spec.X509Client

open Spec.Bytes Spec.X509

/-- Why a list is refused. The first four are the alert of the refusal;
`chain` is every refusal of `Spec.X509.parse`, which gives no alert. -/
inductive Refusal where
  /-- The framing of an entry, or a leaf `readSubjectKey` refuses. -/
  | badCertificate
  /-- An entry with extensions: the CertificateRequest offered none that
  an entry may hold (RFC 9846 §4.5.1). -/
  | unsupportedExtension
  /-- A pin names the leaf's key, and the key is neither a P-256 key nor
  an RSA key of the profile, nor in a host server an ML-DSA-87 key. -/
  | unsupportedCertificate
  /-- Pins alone, and no pin names the leaf's key. -/
  | unpinned
  /-- The chain does not verify under the CA key. -/
  | chain
  /-- A chain of more entries than `chainEntriesMax` that verified, which
  `Spec.X509.parse` never gives. -/
  | internalError
deriving BEq

/-- The name the differential compares. -/
def Refusal.name : Refusal → String
  | .badCertificate => "bad_certificate"
  | .unsupportedExtension => "unsupported_extension"
  | .unsupportedCertificate => "unsupported_certificate"
  | .unpinned => "unpinned"
  | .chain => "chain"
  | .internalError => "internal_error"

/-- One CertificateEntry at `off` (RFC 9846 §4.5.1): a certificate of one
byte or more behind its 3-byte length, then the 2-byte length of its
extensions, which is zero. Returns the certificate and the offset past
the entry. A cut entry is `badCertificate`, and so is an empty
certificate; an entry with extensions is `unsupportedExtension`. -/
def entryAt (list : ByteArray) (off : Nat) : Except Refusal (ByteArray × Nat) :=
  if list.size < off + 3 then .error .badCertificate
  else
    let len := 65536 * list[off]!.toNat + 256 * list[off + 1]!.toNat + list[off + 2]!.toNat
    if len == 0 || list.size < off + 3 + len + 2 then .error .badCertificate
    else if list[off + 3 + len]! != 0 || list[off + 3 + len + 1]! != 0 then
      .error .unsupportedExtension
    else .ok (slice list (off + 3) len, off + 3 + len + 2)

/-- The entries from `off` to the end of the list, after `acc`. An entry
takes six bytes or more, so `fuel` of one more than the list's bytes
reads every entry the list can hold. -/
def entriesFrom : Nat → ByteArray → Nat → List ByteArray → Except Refusal (List ByteArray)
  | 0, _, _, _ => .error .badCertificate
  | fuel + 1, list, off, acc =>
    match entryAt list off with
    | .error refusal => .error refusal
    | .ok (cert, next) =>
      if next == list.size then .ok (acc ++ [cert])
      else entriesFrom fuel list next (acc ++ [cert])

/-- Every entry of the list, one or more, with no cap on their count. -/
def readEntries (list : ByteArray) : Except Refusal (List ByteArray) :=
  entriesFrom (list.size + 1) list 0 []

/-- What `readLeaf` gives of a list. -/
structure Leaf where
  /-- The leaf's SubjectPublicKeyInfo, its whole TLV. -/
  spki : ByteArray
  /-- The SHA-256 of `spki`, which a pin holds. -/
  spkiSha256 : ByteArray
  /-- The count of entries in the list. -/
  entries : Nat

/-- The list framed whole, and its first entry read as far as its key.
The refusal of the first entry that does not frame comes before the
leaf's. -/
def readLeaf (list : ByteArray) : Except Refusal Leaf :=
  match readEntries list with
  | .error refusal => .error refusal
  | .ok [] => .error .badCertificate
  | .ok (leaf :: rest) =>
    match Spec.PemFiles.readSubjectKey leaf with
    | none => .error .badCertificate
    | some (_, spki) => .ok ⟨spki, Spec.Sha256.sha256 spki, rest.length + 1⟩

/-- A SubjectPublicKeyInfo that `Spec.X509.readSpki` reads whole under
`alg`: the key's bytes. -/
def readKeyOf (alg : Alg) (spki : ByteArray) : Option ByteArray :=
  match readSpki alg spki 0 with
  | some (key, next) => if next == spki.size then some key else none
  | none => none

/-- The key of a pinned leaf: a P-256 key first, then an RSA key of the
profile, and nothing after either. -/
def readKey (spki : ByteArray) : Option (Alg × ByteArray) :=
  match readKeyOf .p256 spki with
  | some key => some (.p256, key)
  | none => (readKeyOf .rsa spki).map fun key => (.rsa, key)

/-- The key of a pinned leaf in a host server: `readKey`'s two
algorithms first, then an ML-DSA-87 key, and nothing after it
(docs/decisions.md 297). -/
def readKeyHost (spki : ByteArray) : Option (Alg × ByteArray) :=
  match readKey spki with
  | some found => some found
  | none => (readKeyOf .mldsa spki).map fun key => (.mldsa, key)

/-- What a server trusts of its clients: pins, each the SHA-256 of a
SubjectPublicKeyInfo, and the key of the clients' CA with its algorithm.
A server names one of the two or both. -/
structure Trust where
  /-- The pins, in the order the server lists them. -/
  pins : List ByteArray
  /-- The CA key and its algorithm, when the server names one. -/
  caKey : Option (Alg × ByteArray)

/-- The most entries a chain under the CA key holds: the leaf and one
intermediate. -/
def chainEntriesMax : Nat := 2

/-- The answer for a client's list. -/
inductive Verdict where
  /-- The pin at `index` names the leaf's key. -/
  | pin (index : Nat) (alg : Alg) (key : ByteArray) (spkiSha256 : ByteArray)
  /-- The chain of `entries` entries verified under the CA key. -/
  | caKey (alg : Alg) (key : ByteArray) (entries : Nat) (spkiSha256 : ByteArray)
  /-- Neither. -/
  | refused (refusal : Refusal)

/-- The index of the first pin that is `digest`. -/
def pinIndex (pins : List ByteArray) (digest : ByteArray) : Option Nat :=
  pins.findIdx? (· == digest)

/-- The verdict under `keyOf`, the reader of a pinned leaf's key
(docs/decisions.md 257). The list frames whole and its leaf reads as far
as its key, or the reader's refusal is the answer. A pin is asked first:
the first pin that holds the SHA-256 of the leaf's SubjectPublicKeyInfo
passes the leaf, whose key `keyOf` must read. With no such pin the chain
passes under the CA key, by `Spec.X509.parse` with the client's purpose,
and with no CA key the client is refused. -/
def verifyWith (keyOf : ByteArray → Option (Alg × ByteArray)) (trust : Trust)
    (list : ByteArray) : Verdict :=
  match readLeaf list with
  | .error refusal => .refused refusal
  | .ok leaf =>
    match pinIndex trust.pins leaf.spkiSha256 with
    | some index =>
      match keyOf leaf.spki with
      | some (alg, key) => .pin index alg key leaf.spkiSha256
      | none => .refused .unsupportedCertificate
    | none =>
      match trust.caKey with
      | none => .refused .unpinned
      | some (alg, caKey) =>
        match parse .client alg caKey list with
        | none => .refused .chain
        | some (key, _) =>
          if leaf.entries > chainEntriesMax then .refused .internalError
          else .caKey alg key leaf.entries leaf.spkiSha256

/-- The verdict of a device server, whose pinned leaf holds a P-256 key
or an RSA key. -/
def verify (trust : Trust) (list : ByteArray) : Verdict :=
  verifyWith readKey trust list

/-- The verdict of a host server, whose pinned leaf may hold an ML-DSA-87
key too (docs/decisions.md 297). -/
def verifyHost (trust : Trust) (list : ByteArray) : Verdict :=
  verifyWith readKeyHost trust list

/-- One CertificateEntry around `cert`, with no extensions. -/
def entry (cert : ByteArray) : ByteArray :=
  natToBytesBE cert.size 3 ++ cert ++ ByteArray.mk #[0, 0]

/-- A leaf minted under a P-256 CA with the client's purpose: the
reader gives its SubjectPublicKeyInfo and counts its entries, and
`readKey` reads the leaf's key from it. A pin on that key passes the
leaf at the pin's own index, under a wrong CA key too and with a second
entry of any bytes after the leaf. With no such pin the chain passes
under the CA key alone. Pins alone that do not name the key refuse it,
as `unpinned`. An entry with extensions, a cut list and an empty list
are the reader's refusals, ahead of a pin. -/
def selftest (_ : Unit) : Bool :=
  let serial := ByteArray.mk #[0x2a]
  let name := (hexToBytes? "310c300a06035504030c03636861").getD ByteArray.empty
  let validity := tlv 0x17 (ascii "250101000000Z") ++ tlv 0x18 (ascii "20350101000000Z")
  let caD := 0xc9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721
  let caK := 0xa6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60
  let leafD := 0x1b8e05f5ee0f8b25101f13b6dc3d514cbbbf6bc7e2b1c9f2f6a2e15c7a3d4e51
  let other := ByteArray.mk (Array.replicate 32 0x5a)
  match Spec.P256.pubKey? caD, Spec.P256.pubKey? leafD with
  | some caPub, some leafPub =>
    match mint (.p256 caD caK) serial name validity name leafPub clientExtensions with
    | none => false
    | some list =>
      match readLeaf list with
      | .error _ => false
      | .ok leaf =>
        let pin := leaf.spkiSha256
        let two := list ++ entry other
        let extended := list.extract 0 (list.size - 1) ++ ByteArray.mk #[1, 0]
        leaf.entries == 1 && leaf.spki.size == 91 &&
          (readKey leaf.spki).map (·.2) == some leafPub &&
          (readKey (leaf.spki ++ ByteArray.mk #[0])).isNone &&
          (match verify ⟨[other, pin], none⟩ list with
           | .pin 1 .p256 key digest => key == leafPub && digest == pin
           | _ => false) &&
          (match verify ⟨[pin, pin], some (.p256, leafPub)⟩ two with
           | .pin 0 .p256 key _ => key == leafPub
           | _ => false) &&
          (match verify ⟨[other], some (.p256, caPub)⟩ list with
           | .caKey .p256 key 1 digest => key == leafPub && digest == pin
           | _ => false) &&
          (match verify ⟨[other], some (.p256, caPub)⟩ two with
           | .refused .chain => true
           | _ => false) &&
          (match verify ⟨[other], none⟩ list with
           | .refused .unpinned => true
           | _ => false) &&
          (match verify ⟨[pin], some (.p256, caPub)⟩ extended with
           | .refused .unsupportedExtension => true
           | _ => false) &&
          (match verify ⟨[pin], none⟩ (list.extract 0 (list.size - 1)) with
           | .refused .badCertificate => true
           | _ => false) &&
          (match verify ⟨[pin], none⟩ ByteArray.empty with
           | .refused .badCertificate => true
           | _ => false)
  | _, _ => false

/-!
## Under PROFILE=cnsa2
-/

/-- The key of a client's leaf in the profile: an ML-DSA-87 key read
whole by `Spec.X509.readSpki`, and nothing after it. -/
def readKeyMldsa (spki : ByteArray) : Option ByteArray :=
  readKeyOf .mldsa spki

/-- What a server of the profile trusts of its clients: pins, each a
whole ML-DSA-87 key, and the ML-DSA-87 key of the clients' CA. -/
structure TrustMldsa where
  /-- The pins, in the order the server lists them. -/
  pins : List ByteArray
  /-- The CA key, when the server names one. -/
  caKey : Option ByteArray

/-- The answer of a server of the profile for a client's list. -/
inductive VerdictMldsa where
  /-- The pin at `index` is the leaf's key. -/
  | pin (index : Nat) (key : ByteArray)
  /-- The chain of `entries` entries verified under the CA key. -/
  | caKey (key : ByteArray) (entries : Nat)
  /-- Neither. -/
  | refused (refusal : Refusal)

/-- The pin that is the key of a leaf's SubjectPublicKeyInfo, and that
key. A leaf whose key `readKeyMldsa` does not read has no pin. -/
def pinnedKey (pins : List ByteArray) (spki : ByteArray) : Option (Nat × ByteArray) :=
  match readKeyMldsa spki with
  | none => none
  | some key => (pinIndex pins key).map fun index => (index, key)

/-- The verdict of a server of the profile (docs/decisions.md 257). The
list frames whole and its leaf reads as far as its key, or the reader's
refusal is the answer. A pin is asked first: the first pin that is the
leaf's ML-DSA-87 key passes the leaf. With no such pin the chain passes
under the CA key, by `Spec.X509.parse` with the client's purpose and
ML-DSA-87, and with no CA key the client is refused. A leaf with another
key has no pin, so it is `unpinned` or the chain's refusal. -/
def verifyMldsa (trust : TrustMldsa) (list : ByteArray) : VerdictMldsa :=
  match readLeaf list with
  | .error refusal => .refused refusal
  | .ok leaf =>
    match pinnedKey trust.pins leaf.spki with
    | some (index, key) => .pin index key
    | none =>
      match trust.caKey with
      | none => .refused .unpinned
      | some caKey =>
        match parse .client .mldsa caKey list with
        | none => .refused .chain
        | some (key, _) =>
          if leaf.entries > chainEntriesMax then .refused .internalError
          else .caKey key leaf.entries

/-- A leaf of the profile's form around `key`, signed by no one: its
signature is 4,627 zero bytes. The pin arm reads no signature, and the
chain under a CA key refuses it. -/
def mldsaLeaf (key : ByteArray) : Option ByteArray := do
  let spki ← mintSpki .mldsa key
  let name := (hexToBytes? "310c300a06035504030c03636861").getD ByteArray.empty
  let validity := tlv 0x17 (ascii "250101000000Z") ++ tlv 0x18 (ascii "20350101000000Z")
  let tbs := tlv 0x30 (versionV3 ++ tlv 0x02 (ByteArray.mk #[0x2a]) ++ sigAlg .mldsa ++
    tlv 0x30 name ++ tlv 0x30 validity ++ tlv 0x30 name ++ spki ++
    tlv 0xa3 (tlv 0x30 clientExtensions))
  let cert := tlv 0x30 (tbs ++ sigAlg .mldsa ++
    tlv 0x03 (ByteArray.mk #[0] ++ ByteArray.mk (Array.replicate 4627 0)))
  some (entry cert)

/-- The profile's verdict on a leaf of an ML-DSA-87 key: a pin that is
the key passes it at the pin's own index, ahead of a CA key, and with a
second entry of any bytes after the leaf. A pin that is the SHA-256 of
its SubjectPublicKeyInfo, the form a pin has outside the profile, names
nothing. With no pin the chain under a CA key refuses the unsigned leaf,
and pins alone refuse it as `unpinned`. A P-256 leaf has no pin. -/
def selftestMldsa (_ : Unit) : Bool :=
  let key := ByteArray.mk (Array.replicate Spec.MlDsa.pkLen 0x11)
  let other := ByteArray.mk (Array.replicate Spec.MlDsa.pkLen 0x22)
  match mldsaLeaf key with
  | none => false
  | some list =>
    match readLeaf list with
    | .error _ => false
    | .ok leaf =>
      let two := list ++ entry other
      readKeyMldsa leaf.spki == some key &&
        (readKeyMldsa (leaf.spki ++ ByteArray.mk #[0])).isNone &&
        (match verifyMldsa ⟨[other, key], none⟩ list with
         | .pin 1 k => k == key
         | _ => false) &&
        (match verifyMldsa ⟨[key, key], some key⟩ two with
         | .pin 0 k => k == key
         | _ => false) &&
        (match verifyMldsa ⟨[Spec.Sha256.sha256 leaf.spki], none⟩ list with
         | .refused .unpinned => true
         | _ => false) &&
        (match verifyMldsa ⟨[other], some key⟩ list with
         | .refused .chain => true
         | _ => false) &&
        (match verifyMldsa ⟨[], some other⟩ ByteArray.empty with
         | .refused .badCertificate => true
         | _ => false)

/-!
## In a host server
-/

/-- The host server's verdict on a leaf of an ML-DSA-87 key: a pin that
is the SHA-256 of its SubjectPublicKeyInfo passes it with its key, where
a device server's verdict refuses that key as `unsupportedCertificate`.
A pin that is the whole key, the profile's form, names nothing. With no
pin, the chain under an ML-DSA-87 CA key refuses the unsigned leaf. -/
def selftestHost (_ : Unit) : Bool :=
  let key := ByteArray.mk (Array.replicate Spec.MlDsa.pkLen 0x11)
  let other := ByteArray.mk (Array.replicate Spec.MlDsa.pkLen 0x22)
  match mldsaLeaf key with
  | none => false
  | some list =>
    match readLeaf list with
    | .error _ => false
    | .ok leaf =>
      let pin := leaf.spkiSha256
      (match readKeyHost leaf.spki with
       | some (.mldsa, k) => k == key
       | _ => false) &&
        (readKey leaf.spki).isNone &&
        (readKeyHost (leaf.spki ++ ByteArray.mk #[0])).isNone &&
        (match verifyHost ⟨[other, pin], none⟩ list with
         | .pin 1 .mldsa k digest => k == key && digest == pin
         | _ => false) &&
        (match verify ⟨[pin], none⟩ list with
         | .refused .unsupportedCertificate => true
         | _ => false) &&
        (match verifyHost ⟨[key], none⟩ list with
         | .refused .unpinned => true
         | _ => false) &&
        (match verifyHost ⟨[other], some (.mldsa, other)⟩ list with
         | .refused .chain => true
         | _ => false)

/-!
## Proofs
-/

/-- The digest the reader gives is the SHA-256 of the
SubjectPublicKeyInfo it gives. -/
theorem readLeaf_sha256 (list : ByteArray) (leaf : Leaf) (h : readLeaf list = .ok leaf) :
    leaf.spkiSha256 = Spec.Sha256.sha256 leaf.spki := by
  unfold readLeaf at h
  split at h
  · simp at h
  · simp at h
  · split at h
    · simp at h
    · simp only [Except.ok.injEq] at h
      subst h
      rfl

/-- Soundness of a pin under any reader of a pinned leaf's key: the list
frames whole, its leaf reads as far as its SubjectPublicKeyInfo, a pin of
the server is the SHA-256 of those bytes, and the returned key is the one
`keyOf` reads from them. -/
theorem verifyWith_pin (keyOf : ByteArray → Option (Alg × ByteArray)) (trust : Trust)
    (list : ByteArray) (index : Nat) (alg : Alg) (key digest : ByteArray)
    (h : verifyWith keyOf trust list = .pin index alg key digest) :
    ∃ leaf, readLeaf list = .ok leaf ∧ digest = Spec.Sha256.sha256 leaf.spki ∧
      pinIndex trust.pins digest = some index ∧ keyOf leaf.spki = some (alg, key) := by
  unfold verifyWith at h
  split at h
  · simp at h
  rename_i leaf h_leaf
  split at h
  · rename_i pin_index h_pin
    split at h
    · rename_i read_alg read_key h_key
      simp only [Verdict.pin.injEq] at h
      obtain ⟨rfl, rfl, rfl, rfl⟩ := h
      exact ⟨leaf, h_leaf, readLeaf_sha256 list leaf h_leaf, h_pin, h_key⟩
    · simp at h
  · split at h
    · simp at h
    · split at h
      · simp at h
      · split at h <;> simp at h

/-- Soundness of the CA key under any reader of a pinned leaf's key: with
no pin on the leaf's key, an accepted list is one `Spec.X509.parse`
accepts with the client's purpose under the CA key the server names, and
the returned key is the leaf's. So `Spec.X509.parse_key_signed` holds of
it. -/
theorem verifyWith_caKey (keyOf : ByteArray → Option (Alg × ByteArray)) (trust : Trust)
    (list : ByteArray) (alg : Alg) (key digest : ByteArray) (entries : Nat)
    (h : verifyWith keyOf trust list = .caKey alg key entries digest) :
    ∃ caKey epoch, trust.caKey = some (alg, caKey) ∧
      parse .client alg caKey list = some (key, epoch) ∧ entries ≤ chainEntriesMax ∧
      pinIndex trust.pins digest = none := by
  unfold verifyWith at h
  split at h
  · simp at h
  rename_i leaf h_leaf
  split at h
  · split at h <;> simp at h
  · rename_i h_pin
    split at h
    · simp at h
    · rename_i trust_alg ca_key h_trust
      split at h
      · simp at h
      · rename_i leaf_key epoch h_parse
        split at h
        · simp at h
        · rename_i h_entries
          simp only [Verdict.caKey.injEq] at h
          obtain ⟨rfl, rfl, rfl, rfl⟩ := h
          exact ⟨ca_key, epoch, h_trust, h_parse, Nat.le_of_not_lt h_entries, h_pin⟩

/-- Soundness of a pin: the list frames whole, its leaf reads as far as
its SubjectPublicKeyInfo, a pin of the server is the SHA-256 of those
bytes, and the returned key is the one `readKey` reads from them. -/
theorem verify_pin (trust : Trust) (list : ByteArray) (index : Nat) (alg : Alg)
    (key digest : ByteArray) (h : verify trust list = .pin index alg key digest) :
    ∃ leaf, readLeaf list = .ok leaf ∧ digest = Spec.Sha256.sha256 leaf.spki ∧
      pinIndex trust.pins digest = some index ∧ readKey leaf.spki = some (alg, key) :=
  verifyWith_pin readKey trust list index alg key digest h

/-- Soundness of the CA key: with no pin on the leaf's key, an accepted
list is one `Spec.X509.parse` accepts with the client's purpose under
the CA key the server names, and the returned key is the leaf's. So
`Spec.X509.parse_key_signed` holds of it. -/
theorem verify_caKey (trust : Trust) (list : ByteArray) (alg : Alg) (key digest : ByteArray)
    (entries : Nat) (h : verify trust list = .caKey alg key entries digest) :
    ∃ caKey epoch, trust.caKey = some (alg, caKey) ∧
      parse .client alg caKey list = some (key, epoch) ∧ entries ≤ chainEntriesMax ∧
      pinIndex trust.pins digest = none :=
  verifyWith_caKey readKey trust list alg key digest entries h

/-- A host server reads every key of a pinned leaf that a device server
reads, as that server reads it (docs/decisions.md 297). -/
theorem readKeyHost_readKey (spki : ByteArray) (found : Alg × ByteArray)
    (h : readKey spki = some found) : readKeyHost spki = some found := by
  simp [readKeyHost, h]

/-- The ML-DSA-87 key a host server reads of a pinned leaf is one that
`Spec.X509.readSpki` reads whole, and the leaf holds no key that a device
server reads. -/
theorem readKeyHost_mldsa (spki key : ByteArray) (h : readKeyHost spki = some (.mldsa, key)) :
    readKey spki = none ∧ readKeyOf .mldsa spki = some key := by
  unfold readKeyHost at h
  split at h
  · rename_i found h_key
    simp only [Option.some.injEq] at h
    subst h
    unfold readKey at h_key
    split at h_key
    · simp at h_key
    · cases h_rsa : readKeyOf .rsa spki <;> simp [h_rsa] at h_key
  · rename_i h_key
    cases h_mldsa : readKeyOf .mldsa spki <;> simp_all

/-- Soundness of a pin in a host server: `verifyWith_pin` under
`readKeyHost`. -/
theorem verifyHost_pin (trust : Trust) (list : ByteArray) (index : Nat) (alg : Alg)
    (key digest : ByteArray) (h : verifyHost trust list = .pin index alg key digest) :
    ∃ leaf, readLeaf list = .ok leaf ∧ digest = Spec.Sha256.sha256 leaf.spki ∧
      pinIndex trust.pins digest = some index ∧ readKeyHost leaf.spki = some (alg, key) :=
  verifyWith_pin readKeyHost trust list index alg key digest h

/-- Soundness of the CA key in a host server: `verifyWith_caKey` under
`readKeyHost`. -/
theorem verifyHost_caKey (trust : Trust) (list : ByteArray) (alg : Alg) (key digest : ByteArray)
    (entries : Nat) (h : verifyHost trust list = .caKey alg key entries digest) :
    ∃ caKey epoch, trust.caKey = some (alg, caKey) ∧
      parse .client alg caKey list = some (key, epoch) ∧ entries ≤ chainEntriesMax ∧
      pinIndex trust.pins digest = none :=
  verifyWith_caKey readKeyHost trust list alg key digest entries h

/-- A key `pinnedKey` gives is the one `readKeyMldsa` reads, at the index
of the first pin that is that key. -/
theorem pinnedKey_some (pins : List ByteArray) (spki : ByteArray) (index : Nat) (key : ByteArray)
    (h : pinnedKey pins spki = some (index, key)) :
    readKeyMldsa spki = some key ∧ pinIndex pins key = some index := by
  unfold pinnedKey at h
  split at h
  · simp at h
  · rename_i read_key h_key
    cases h_pin : pinIndex pins read_key with
    | none => simp [h_pin] at h
    | some found =>
      simp only [h_pin, Option.map_some, Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      exact ⟨h_key, h_pin⟩

/-- Soundness of a pin in the profile: the list frames whole, its leaf
reads as far as its SubjectPublicKeyInfo, that SubjectPublicKeyInfo holds
an ML-DSA-87 key and nothing after it, and the pin at the index is that
key. No hash takes part. -/
theorem verifyMldsa_pin (trust : TrustMldsa) (list : ByteArray) (index : Nat) (key : ByteArray)
    (h : verifyMldsa trust list = .pin index key) :
    ∃ leaf, readLeaf list = .ok leaf ∧ readKeyMldsa leaf.spki = some key ∧
      pinIndex trust.pins key = some index := by
  unfold verifyMldsa at h
  split at h
  · simp at h
  rename_i leaf h_leaf
  split at h
  · rename_i pin_index pin_key h_pin
    simp only [VerdictMldsa.pin.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    exact ⟨leaf, h_leaf, pinnedKey_some trust.pins leaf.spki _ _ h_pin⟩
  · split at h
    · simp at h
    · split at h
      · simp at h
      · split at h <;> simp at h

/-- Soundness of the CA key in the profile: with no pin on the leaf's
key, an accepted list is one `Spec.X509.parse` accepts with the client's
purpose and ML-DSA-87 under the CA key the server names, and the returned
key is the leaf's. -/
theorem verifyMldsa_caKey (trust : TrustMldsa) (list : ByteArray) (key : ByteArray)
    (entries : Nat) (h : verifyMldsa trust list = .caKey key entries) :
    ∃ leaf caKey epoch, readLeaf list = .ok leaf ∧ trust.caKey = some caKey ∧
      parse .client .mldsa caKey list = some (key, epoch) ∧ entries ≤ chainEntriesMax ∧
      pinnedKey trust.pins leaf.spki = none := by
  unfold verifyMldsa at h
  split at h
  · simp at h
  rename_i leaf h_leaf
  split at h
  · simp at h
  · rename_i h_pin
    split at h
    · simp at h
    · rename_i ca_key h_trust
      split at h
      · simp at h
      · rename_i leaf_key epoch h_parse
        split at h
        · simp at h
        · rename_i h_entries
          simp only [VerdictMldsa.caKey.injEq] at h
          obtain ⟨rfl, rfl⟩ := h
          exact ⟨leaf, ca_key, epoch, h_leaf, h_trust, h_parse, Nat.le_of_not_lt h_entries,
            h_pin⟩

end Spec.X509Client
