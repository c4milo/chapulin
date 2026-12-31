import Spec.Bytes
import Spec.Sha3
import Spec.MlKem
import Spec.X25519

/-!
X-Wing, the key encapsulation mechanism that combines ML-KEM-768 and
X25519, written from draft-connolly-cfrg-xwing-kem-10 only. HPKE registers
it as MLKEM768-X25519.

ML-KEM-768 comes from `Spec.MlKem`, X25519 from `Spec.X25519` and the two
hashes from `Spec.Sha3`, so this module states the composition and
restates none of the four.

The draft does not mention an all-zero X25519 secret. `xwing.h` refuses it, as RFC 7748 §6.1 permits, so `encaps` and `decaps` answer
`none` there. `encaps` also answers `none` for a key that fails the checks
of FIPS 203 §7.2, which the draft's §5.4 requires of ML-KEM.
-/

namespace Spec.XWing
open Spec.Bytes
open Spec.Sha3

/-- The label of §5.3, whose six characters draw an X-Wing. -/
def label : ByteArray := ascii "\\.//^\\"

/-- §5.3, Combiner: SHA3-256 over the two shared secrets, X25519's
ciphertext and public key, and the label. -/
def combiner (ssM ssX ctX pkX : ByteArray) : ByteArray :=
  sha3_256 (ssM ++ ssX ++ ctX ++ pkX ++ label)

/-- A decapsulation key, expanded (§5.2). -/
structure Expanded where
  /-- ML-KEM-768's decapsulation key. -/
  skM : ByteArray
  /-- X25519's scalar. -/
  skX : ByteArray
  /-- ML-KEM-768's encapsulation key. -/
  pkM : ByteArray
  /-- X25519's public key. -/
  pkX : ByteArray

/-- §5.2, expandDecapsulationKey: SHAKE256 stretches the 32 bytes to
ML-KEM's d and z and X25519's scalar. -/
def expand (sk : ByteArray) : Expanded :=
  let expanded := shake256 sk 96
  let (pkM, skM) := Spec.MlKem.keygen (expanded.extract 0 32) (expanded.extract 32 64)
  let skX := expanded.extract 64 96
  ⟨skM, skX, pkM, Spec.X25519.base skX⟩

/-- §5.2.1: the encapsulation key of a decapsulation key, ML-KEM's part
first. -/
def encapsulationKey (sk : ByteArray) : ByteArray :=
  let k := expand sk
  k.pkM ++ k.pkX

/-- RFC 7748 §6.1's check: whether an X25519 secret is 32 zeros. -/
def isZero (secret : ByteArray) : Bool := bytesToNatLE secret == 0

/-- §5.4.1, EncapsulateDerand: the ciphertext and the shared secret.
`eseed` is ML-KEM's message and then X25519's scalar. -/
def encaps (pk eseed : ByteArray) : Option (ByteArray × ByteArray) :=
  let pkX := pk.extract 1184 1216
  let ekX := eseed.extract 32 64
  let ctX := Spec.X25519.base ekX
  let ssX := Spec.X25519.scalarMult ekX pkX
  match Spec.MlKem.encaps (pk.extract 0 1184) (eseed.extract 0 32) with
  | some (ctM, ssM) => if isZero ssX then none else some (ctM ++ ctX, combiner ssM ssX ctX pkX)
  | none => none

/-- §5.5, Decapsulate. A ciphertext that somebody changed gives another
secret, by ML-KEM's implicit rejection and by the combiner. -/
def decaps (sk ct : ByteArray) : Option ByteArray :=
  let k := expand sk
  let ctX := ct.extract 1088 1120
  let ssX := Spec.X25519.scalarMult k.skX ctX
  if isZero ssX then
    none
  else
    some (combiner (Spec.MlKem.decaps k.skM (ct.extract 0 1088)) ssX ctX k.pkX)

/-- The shared secret is 32 bytes (§5.1). -/
theorem combiner_size (ssM ssX ctX pkX : ByteArray) : (combiner ssM ssX ctX pkX).size = 32 :=
  sha3_256_size _

/-- Each shared secret that `decaps` answers is 32 bytes (§5.1). -/
theorem decaps_size (sk ct ss : ByteArray) (h_decaps : decaps sk ct = some ss) : ss.size = 32 := by
  simp only [decaps] at h_decaps
  split at h_decaps
  · simp at h_decaps
  · rw [← Option.some.inj h_decaps]
    exact combiner_size _ _ _ _

/-- Test vector: the first of the draft's Appendix C. The encapsulation
key and the ciphertext are compared by their SHA3-256, computed from the
draft's bytes. -/
def selftest (_ : Unit) : Bool :=
  -- A malformed literal falls back to a 1-byte sentinel, which fails the
  -- checks instead of testing the empty string.
  let hx (s : String) : ByteArray := (hexToBytes? s).getD (ByteArray.mk #[0])
  let sk := hx "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
  let eseed := hx ("3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2" ++
                   "35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2")
  let ss := "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384"
  let pk := encapsulationKey sk
  match encaps pk eseed with
  | some (ct, secret) =>
    pk.size == 1216 && ct.size == 1120
      && bytesToHex (sha3_256 pk) ==
           "5121745904643ad9dfacca7869292c19a8a69533b53e60666b7db910b4ad6367"
      && bytesToHex (sha3_256 ct) ==
           "c0abd149f83f45324ac3a7ddc7606c71f257e5ea86113522834a0ee1bcb34e3e"
      && bytesToHex secret == ss
      && (decaps sk ct).map bytesToHex == some ss
      -- The point 0 has a low order, and both calls refuse it.
      && (encaps (pk.extract 0 1184 ++ natToBytesLE 0 32) eseed).isNone
      && (decaps sk (ct.extract 0 1088 ++ natToBytesLE 0 32)).isNone
  | none => false

end Spec.XWing
