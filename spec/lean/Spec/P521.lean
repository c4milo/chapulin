import Spec.Weierstrass

/-!
Elliptic Curve Diffie-Hellman over NIST P-521 (secp521r1), the group a
host server selects last (docs/decisions.md 261), with the domain
parameters of FIPS 186-4 §D.1.2.5 (same values as SEC 2 v2 §2.6.1).

The arithmetic is `Spec/Weierstrass.lean` at these parameters, as
`Spec/P384.lean` is at its own: plain `Nat` arithmetic with an explicit
`% p` after every operation, affine `Option (Nat × Nat)` points with
`none` for the point at infinity, and Fermat inversion. Every public name
here but `ecdh?` is that module's definition applied to `curve`, so the
theorems below are its theorems at these constants; `decide` discharges
the decidable facts about them: `2 < p`, the discriminant, `G` on the
curve, `p` below `2^528`. What stays a hypothesis is what no tactic
certifies: `p` prime.

`ecdh?` is the key exchange of SEC 1 v2 §3.3.1 as RFC 9846 §7.4.2 uses
it, with the checks RFC 9846 §4.3.8.2 asks of a peer's share. The C
side, `src/p521_ecdh.c`, is held to it by `test/diff_p521_test.c`.
-/

namespace Spec.P521

open Spec.Bytes

/-- Field prime `p = 2^521 - 1` (FIPS 186-4 §D.1.2.5), written out so no
tactic has to fold an exponent above 256. -/
def p : Nat :=
  0x1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff

/-- Curve `y^2 = x^3 + ax + b` with `a ≡ -3 (mod p)` (FIPS 186-4 §D.1.2.5). -/
def a : Nat := p - 3

/-- Coefficient `b` (FIPS 186-4 §D.1.2.5). -/
def b : Nat :=
  0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00

/-- Group order `n`; the cofactor is 1 (FIPS 186-4 §D.1.2.5). -/
def n : Nat :=
  0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409

/-- Base point x-coordinate `G_x` (FIPS 186-4 §D.1.2.5). -/
def gx : Nat :=
  0x00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66

/-- Base point y-coordinate `G_y` (FIPS 186-4 §D.1.2.5). -/
def gy : Nat :=
  0x011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650

/-- A coordinate, a scalar or a shared secret is 66 bytes (RFC 9846
§4.3.8.2). -/
def coordLen : Nat := 66

/-- The domain parameters as `Spec/Weierstrass.lean` takes them. -/
abbrev curve : Spec.Weierstrass.Curve :=
  { p := p, b := b, n := n, gx := gx, gy := gy, coordLen := coordLen }

/-- Affine point; `none` is the point at infinity. -/
abbrev Point := Option (Nat × Nat)

/-- Membership: both coordinates below `p` and `y^2 ≡ x^3 - 3x + b`. -/
def onCurve (x y : Nat) : Bool := curve.onCurve x y

/-- Affine point addition, the point at infinity included. -/
def add : Point → Point → Point := curve.add

/-- Scalar multiplication by double-and-add over the bits of `k`. -/
def smul (k : Nat) (pt : Point) : Point := curve.smul k pt

/-- Public key `Q = d·G` encoded as X‖Y, 66 bytes each big-endian (SEC 1
v2 §2.3.3 uncompressed, without the 0x04 tag); `none` unless
`d ∈ [1, n-1]`. -/
def pubKey? (d : Nat) : Option ByteArray := curve.pubKey? d

/-- The shared secret of SEC 1 v2 §3.3.1: the X coordinate of `d·Q`, 66
bytes big-endian with its leading zeros (RFC 9846 §7.4.2). `none` unless
`d ∈ [1, n-1]` and `Q = (qx, qy)` is on the curve with both coordinates
below `p` (RFC 9846 §4.3.8.2), or when `d·Q` is the point at infinity. -/
def ecdh? (d qx qy : Nat) : Option ByteArray :=
  if d == 0 || d ≥ n || !onCurve qx qy then none
  else (smul d (some (qx, qy))).map fun xy => natToBytesBE xy.1 coordLen

/-! ## Proven properties

The decidable facts about the constants, checked by the kernel. -/

-- `+kernel`: the elaborator refuses to fold an exponent above 256 and
-- warns; the kernel folds it, as `Spec/P384.lean` notes.
/-- The hypothesis every `Spec/Weierstrass.lean` theorem about the curve
takes: it makes the reduced `p - 3` cast to `-3`. -/
private theorem two_lt_p : 2 < p := by decide +kernel

/-- The curve is nonsingular: `4a^3 + 27b^2 ≢ 0 (mod p)` (SEC 1 v2
§3.1.1.2.1). -/
private theorem discriminant_ne_zero : (4 * a ^ 3 + 27 * b ^ 2) % p ≠ 0 := by decide +kernel

/-- The base point is on the curve (SEC 1 v2 §3.1.1.2.1). -/
private theorem g_onCurve : onCurve gx gy = true := by decide +kernel

/-- Membership is Mathlib's Weierstrass equation on the reduced
coordinates, for the curve `curve.weierstrass` with `a₄ = -3`, `a₆ = b`. -/
theorem onCurve_iff [Fact p.Prime] {x y : Nat} (h_x_lt : x < p) (h_y_lt : y < p) :
    onCurve x y = true ↔ curve.weierstrass.Equation x y :=
  curve.onCurve_iff two_lt_p h_x_lt h_y_lt

/-- `add` computes Mathlib's group law on points read through `ofPoint`,
the point at infinity included (SEC 1 v2 §2.2.1). -/
theorem add_ofPoint [Fact p.Prime] (P Q : curve.weierstrass.Point) :
    add (curve.ofPoint P) (curve.ofPoint Q) = curve.ofPoint (P + Q) :=
  curve.add_ofPoint two_lt_p P Q

/-- `smul` computes Mathlib's `nsmul`. -/
theorem smul_ofPoint [Fact p.Prime] (k : Nat) (P : curve.weierstrass.Point) :
    smul k (curve.ofPoint P) = curve.ofPoint (k • P) :=
  curve.smul_ofPoint two_lt_p k P

/-- The base point `G` as a Mathlib point. -/
def basePoint [Fact p.Prime] : curve.weierstrass.Point :=
  curve.basePoint two_lt_p discriminant_ne_zero g_onCurve

/-- A secret is 66 bytes, whatever its leading bytes hold (RFC 9846
§7.4.2: leading zeros are not truncated). -/
theorem ecdh?_size {d qx qy : Nat} {s : ByteArray} (h_secret : ecdh? d qx qy = some s) :
    s.size = coordLen := by
  unfold ecdh? at h_secret
  split at h_secret
  · contradiction
  · obtain ⟨xy, -, rfl⟩ := Option.map_eq_some_iff.mp h_secret
    exact natToBytesBE_size _ _

/-- A peer's point off the curve, or with a coordinate at or above `p`,
gives no secret (RFC 9846 §4.3.8.2). -/
theorem ecdh?_off_curve {d qx qy : Nat} (h_off : onCurve qx qy = false) : ecdh? d qx qy = none := by
  simp [ecdh?, h_off]

/-- A scalar outside `[1, n-1]` gives no secret. -/
theorem ecdh?_out_of_range {d qx qy : Nat} (h_range : d = 0 ∨ n ≤ d) : ecdh? d qx qy = none := by
  rcases h_range with h_zero | h_above
  · simp [ecdh?, h_zero]
  · simp [ecdh?, h_above]

/-- On a point of the curve and a scalar in range, the secret is the X
coordinate of Mathlib's `d • Q`, encoded in 66 bytes. -/
theorem ecdh?_ofPoint [Fact p.Prime] {d qx qy : Nat} (Q : curve.weierstrass.Point)
    (h_Q : curve.ofPoint Q = some (qx, qy)) (h_on : onCurve qx qy = true) (h_d_pos : d ≠ 0)
    (h_d_lt : d < n) :
    ecdh? d qx qy = (curve.ofPoint (d • Q)).map fun xy => natToBytesBE xy.1 coordLen := by
  have h_smul := smul_ofPoint d Q
  rw [h_Q] at h_smul
  simp [ecdh?, h_d_pos, Nat.not_le.mpr h_d_lt, h_on, h_smul]

set_option compiler.extract_closed false in
/-- Wycheproof's `ecdh_secp521r1_ecpoint_test.json` case 1, "normal
case": its private key, the peer's point and the secret; then `G`'s
encoding as the public key of 1, and refusals of a point off the curve,
a coordinate at `p`, and the scalars 0 and `n`. -/
def selftest (_ : Unit) : Bool :=
  let hx := fun s => (hexToBytes? s).getD (ByteArray.mk #[0])
  let d := 0x01939982b529596ce77a94bc6efd03e92c21a849eb4f87b8f619d506efc9bb22e7c61640c90d598f795b64566dc6df43992ae34a1341d458574440a7371f611c7dcd
  let qx := 0x0064da3e94733db536a74a0d8a5cb2265a31c54a1da6529a198377fbd38575d9d79769ca2bdf2d4c972642926d444891a652e7f492337251adf1613cf3077999b5ce
  let qy := 0x00e04ad19cf9fd4722b0c824c069f70c3c0e7ebc5288940dfa92422152ae4a4f79183ced375afb54db1409ddf338b85bb6dbfc5950163346bb63a90a70c5aba098f7
  let shared := hx "01f1e410f2c6262bce6879a3f46dfb7dd11d30eeee9ab49852102e1892201dd10f27266c2cf7cbccc7f6885099043dad80ff57f0df96acf283fb090de53df95f7d87"
  (match ecdh? d qx qy with
   | some s => bytesToHex s == bytesToHex shared
   | none => false) &&
  (match pubKey? 1 with
   | some q => bytesToHex q == bytesToHex (natToBytesBE gx coordLen ++ natToBytesBE gy coordLen)
   | none => false) &&
  ecdh? d qx (qy + 1) == none &&
  ecdh? d (qx + p) qy == none &&
  ecdh? 0 qx qy == none &&
  ecdh? n qx qy == none

end Spec.P521
