import Spec.MlDsaLanes

/-!
Barrett's product of ML-DSA-87's two transforms (docs/decisions.md 360).

`mld_barrett_mul` in `mldsa_poly.h` multiplies a coefficient `a` by a twiddle
factor `z`, with `zt`, the twisted value of `z`. It computes
`t = (a zt + 2^31) >> 32` in 64 bits, keeps `t` as an `int32_t`, and returns the
low 32 bits of `a z - t q`. `mlds_barrett_mul` in `mldsa_sign_poly.h` computes the
same value in constant time.

`Twisted z zt` states what a twiddle factor and its twisted value meet:
`|z| <= (q - 1) / 2`, `zt` is even, and `zt q` is within `q` of `z 2^32`.
`bin/mldsa_test` checks it for each entry of `MLD_ZETAS` and `MLD_ZETAS_TWISTED` and
for the two factors of the inverse transform's last layer.

`barrettMul_eq` proves that no wrap changes the value, for every `int32_t` `a`: the
result is `a z - t q` over the integers. `barrettMul_modEq` proves that it is
congruent to `a z` modulo `q`, and `barrettMul_lt` that it is under `q` in absolute
value. CBMC does not prove that bound: its formula relates two products of free
values, and the solver gave no answer in 40 minutes. So the stubs of the CBMC
harnesses take it from here.

The lanes compute the same value in other steps. `vpmuldq_lane_eq` holds
`barrett_known` of `mldsa_avx2_lanes.h`, and `wide_barrett_known` of
`mldsa_avx512_lanes.h`, to `barrettMul` for all integers. `neon_lane_eq` holds
`multiply` of `mldsa_neon_ntt.h`, whose SQRDMULH saturates, to it for every
`int32_t` `a` and each `Twisted` pair.
-/

namespace Spec.MlDsaBarrett

open Spec.MlDsaLanes (q lo32s high lo32s_congr lo32s_modEq ediv_sub_of_modEq)

/-- `t` of `mld_barrett_mul`: `(int32_t)(((int64_t)a * zt + ((int64_t)1 << 31)) >> 32)`. -/
def quotient (a zt : Int) : Int := high (a * zt + 2 ^ 31)

/-- `mld_barrett_mul(a, z, zt)`: the `int32_t` value of `a z - t q` modulo `2^32`. -/
def barrettMul (a z zt : Int) : Int := lo32s (a * z - quotient a zt * q)

/-- `z` is a twiddle factor and `zt` its twisted value: `z` is centered, and `zt` is the even
integer nearest `z 2^32 / q`, which the last two terms state without a fraction. -/
def Twisted (z zt : Int) : Prop :=
  |z| ≤ (q - 1) / 2 ∧ 2 ∣ zt ∧ |z * 2 ^ 32 - zt * q| < q

/-- `a` is an `int32_t`. -/
def IsInt32 (a : Int) : Prop := -2 ^ 31 ≤ a ∧ a < 2 ^ 31

/-- `lo32s` keeps an `int32_t`. -/
theorem lo32s_of_isInt32 {x : Int} (h_range : IsInt32 x) : lo32s x = x := by
  obtain ⟨h_low, h_high⟩ := h_range
  unfold lo32s
  omega

/-- A twisted value is at most `2^31` in absolute value. -/
theorem twisted_abs_le {z zt : Int} (h_twisted : Twisted z zt) : |zt| ≤ 2 ^ 31 := by
  obtain ⟨h_centered, -, h_nearest⟩ := h_twisted
  rw [abs_le] at h_centered ⊢
  rw [abs_lt] at h_nearest
  norm_num [q] at h_centered h_nearest ⊢
  omega

/-- `a zt` for an `int32_t` `a` and a twisted value: at most `2^62` in absolute value. -/
theorem product_abs_le {a z zt : Int} (h_int32 : IsInt32 a) (h_twisted : Twisted z zt) :
    |a * zt| ≤ 2 ^ 62 := by
  have h_a : |a| ≤ 2 ^ 31 := abs_le.mpr ⟨h_int32.1, h_int32.2.le⟩
  calc |a * zt| = |a| * |zt| := abs_mul a zt
    _ ≤ 2 ^ 31 * 2 ^ 31 := mul_le_mul h_a (twisted_abs_le h_twisted) (abs_nonneg zt) (by norm_num)
    _ = 2 ^ 62 := by norm_num

/-- The conversion of `t` to `int32_t` changes no value. -/
theorem quotient_eq {a z zt : Int} (h_int32 : IsInt32 a) (h_twisted : Twisted z zt) :
    quotient a zt = (a * zt + 2 ^ 31) / 2 ^ 32 := by
  have h_product := abs_le.mp (product_abs_le h_int32 h_twisted)
  refine lo32s_of_isInt32 ⟨?_, ?_⟩ <;> norm_num at h_product ⊢ <;> omega

/-- `a z - t q` over the integers is under `q` in absolute value. -/
theorem difference_abs_lt {a z zt : Int} (h_int32 : IsInt32 a) (h_twisted : Twisted z zt) :
    |a * z - quotient a zt * q| < q := by
  rw [quotient_eq h_int32 h_twisted]
  -- a times the gap between z 2^32 and zt q is at most 2^31 (q - 1).
  have h_gap : |z * 2 ^ 32 - zt * q| ≤ q - 1 := Int.le_sub_one_of_lt h_twisted.2.2
  have h_a : |a| ≤ 2 ^ 31 := abs_le.mpr ⟨h_int32.1, h_int32.2.le⟩
  have h_scaled : |a * (z * 2 ^ 32 - zt * q)| ≤ 2 ^ 31 * (q - 1) := by
    rw [abs_mul]
    exact mul_le_mul h_a h_gap (abs_nonneg _) (by norm_num)
  have h_terms : a * (z * 2 ^ 32 - zt * q) = a * z * 2 ^ 32 - a * zt * q := by ring
  rw [h_terms] at h_scaled
  -- The rest is linear in a z and a zt.
  generalize a * z = az at h_scaled ⊢
  generalize a * zt = azt at h_scaled ⊢
  rw [abs_le] at h_scaled
  rw [abs_lt]
  norm_num [q] at h_scaled ⊢
  omega

/-- No wrap changes `mld_barrett_mul`'s value: it is `a z - t q` over the integers. -/
theorem barrettMul_eq {a z zt : Int} (h_int32 : IsInt32 a) (h_twisted : Twisted z zt) :
    barrettMul a z zt = a * z - quotient a zt * q := by
  have h_bound := abs_lt.mp (difference_abs_lt h_int32 h_twisted)
  refine lo32s_of_isInt32 ⟨?_, ?_⟩
  · have h_q : -2 ^ 31 ≤ -q := by norm_num [q]
    exact h_q.trans h_bound.1.le
  · have h_q : q < 2 ^ 31 := by norm_num [q]
    exact h_bound.2.trans h_q

/-- `mld_barrett_mul` gives a value congruent to `a z` modulo `q`. -/
theorem barrettMul_modEq {a z zt : Int} (h_int32 : IsInt32 a) (h_twisted : Twisted z zt) :
    barrettMul a z zt ≡ a * z [ZMOD q] := by
  rw [barrettMul_eq h_int32 h_twisted]
  exact (Int.modEq_iff_dvd.mpr ⟨quotient a zt, by ring⟩)

/-- `mld_barrett_mul` gives a value under `q` in absolute value. -/
theorem barrettMul_lt {a z zt : Int} (h_int32 : IsInt32 a) (h_twisted : Twisted z zt) :
    |barrettMul a z zt| < q := by
  rw [barrettMul_eq h_int32 h_twisted]
  exact difference_abs_lt h_int32 h_twisted

/-- `barrett_known` in one lane, for the twiddle's `remainder` and `twisted`: `montgomery_known`
of `mldsa_avx2_lanes.h` with the modulus `-q`. The first VPMULDQ multiplies `a` by `twisted`, the
second its low 32 bits by `-q`, the third `a` by `remainder`, and VPSUBD takes the high halves. -/
def vpmuldqLane (a remainder twisted : Int) : Int :=
  lo32s (high (a * remainder) - high (lo32s (a * twisted) * -q))

/-- The lanes of `barrett_known` write `mld_barrett_mul`'s value, for all `a`, `z` and `zt`, with
an entry of `MLD_ZETAS_REMAINDER` as the remainder. -/
theorem vpmuldq_lane_eq (a z zt : Int) :
    vpmuldqLane a (z * 2 ^ 32 - zt * q) zt = barrettMul a z zt := by
  -- Rounding a zt / 2^32 half up leaves the low 32 bits of a zt, read as an int32.
  have h_round : (a * zt + 2 ^ 31) / 2 ^ 32 * 2 ^ 32 = a * zt - lo32s (a * zt) := by
    unfold lo32s
    omega
  -- So the difference of the two products is 2^32 times a z - t q.
  have h_exact : a * (z * 2 ^ 32 - zt * q) - lo32s (a * zt) * -q =
      (a * z - (a * zt + 2 ^ 31) / 2 ^ 32 * q) * 2 ^ 32 := by
    linear_combination q * h_round
  have h_low : a * (z * 2 ^ 32 - zt * q) ≡ lo32s (a * zt) * -q [ZMOD 2 ^ 32] :=
    (Int.modEq_iff_dvd.mpr ⟨_, h_exact.trans (mul_comm _ _)⟩).symm
  have h_high : a * (z * 2 ^ 32 - zt * q) / 2 ^ 32 - lo32s (a * zt) * -q / 2 ^ 32 =
      a * z - (a * zt + 2 ^ 31) / 2 ^ 32 * q := by
    rw [ediv_sub_of_modEq h_low, h_exact, Int.mul_ediv_cancel _ (by norm_num)]
  refine lo32s_congr ((Int.ModEq.sub (lo32s_modEq _) (lo32s_modEq _)).trans ?_)
  rw [h_high]
  exact Int.ModEq.sub_left _ (Int.ModEq.mul_right q (lo32s_modEq _).symm)

/-- SQRDMULH in one 32-bit lane: the high half of `2 a b + 2^31`, saturated to an `int32_t`. -/
def sqrdmulh (a b : Int) : Int :=
  max (-2 ^ 31) (min (2 ^ 31 - 1) ((2 * a * b + 2 ^ 31) / 2 ^ 32))

/-- `multiply` of `mldsa_neon_ntt.h` in one lane, for `halved`, an entry of `MLD_ZETAS_HALVED`:
MUL, SQRDMULH and MLS. -/
def neonLane (a z halved : Int) : Int := lo32s (lo32s (a * z) - sqrdmulh a halved * q)

/-- The NEON lanes write `mld_barrett_mul`'s value. -/
theorem neon_lane_eq {a z zt : Int} (h_int32 : IsInt32 a) (h_twisted : Twisted z zt) :
    neonLane a z (zt / 2) = barrettMul a z zt := by
  have h_product := abs_le.mp (product_abs_le h_int32 h_twisted)
  have h_quotient : sqrdmulh a (zt / 2) = quotient a zt := by
    rw [quotient_eq h_int32 h_twisted]
    have h_doubled : 2 * a * (zt / 2) = a * zt := by
      calc 2 * a * (zt / 2) = a * (2 * (zt / 2)) := by ring
        _ = a * zt := by rw [Int.mul_ediv_cancel' h_twisted.2.1]
    unfold sqrdmulh
    rw [h_doubled]
    generalize a * zt = azt at h_product ⊢
    norm_num at h_product ⊢
    omega
  unfold neonLane barrettMul
  rw [h_quotient]
  exact lo32s_congr (Int.ModEq.sub_right _ (lo32s_modEq _))

end Spec.MlDsaBarrett
