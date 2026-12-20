import Mathlib.Tactic

/-!
The Montgomery product of `mldsa_avx2_lanes.h`, the AVX2 lanes of
`mldsa_vector.c` (docs/decisions.md 314).

`mld_montgomery_reduce` in `mldsa_poly.h` takes the 64-bit product `a b`,
computes `t`, the `int32_t` value of the low 32 bits of `a b q^-1`, and
returns `(a b - t q) >> 32` as an `int32_t`. The lanes compute it in another
order. `bq`, the low 32 bits of `b q^-1`, is either an entry of
`MLD_ZETAS_QINV` or one VPMULLD. VPMULDQ multiplies `a` by `bq`, and a second
VPMULDQ multiplies the low 32 bits of that product by `q`. VPMULDQ also
multiplies `a` by `b`. The lanes then keep the high 32 bits of each product,
and VPSUBD writes their difference.

`montgomeryReduce` is the C's scalar function and `lane` is the lanes'
form, each on the C's operations. `lane_eq` proves that the two are equal
for all integers `a` and `b`, with no bound on either: the low halves of
`a b` and `t q` are equal, so no borrow passes from them into the high
halves. So the lanes write `mld_montgomery_reduce`'s value for every pair
of `int32_t` operands, and `bin/mldsa_vector_equiv_test` compares the two
coefficient for coefficient.

The row sums of `mldsa_row_avx2.h` and `mldsa_row_avx512.h` reduce a 64-bit sum of products
with the same steps (docs/decisions.md 349). `reduce_lane_eq` proves that they write
`mld_row_reduce`'s value for every sum.
-/

namespace Spec.MlDsaLanes

/-- ML-DSA's modulus, `MLD_Q`. -/
def q : Int := 8380417

/-- `MLD_QINV`: `q^-1` modulo `2^32`. -/
def qinv : Int := 58728449

/-- The `int32_t` value of the low 32 bits of `x`: the cast `(int32_t)(uint32_t)`,
VPMULLD's result, and the operand each VPMULDQ reads from a 64-bit lane. -/
def lo32s (x : Int) : Int := (x + 2 ^ 31) % 2 ^ 32 - 2 ^ 31

/-- The `int32_t` value of bits 32 to 63 of `x`: an arithmetic shift right by
32, then the cast to `int32_t`, as the C and the lanes both read a 64-bit
product. -/
def high (x : Int) : Int := lo32s (x / 2 ^ 32)

/-- `mld_montgomery_reduce((int64_t)a * b)`. -/
def montgomeryReduce (a b : Int) : Int :=
  high (a * b - lo32s (a * b * qinv) * q)

/-- `montgomery_known` and `montgomery_multiply` of `mldsa_avx2_lanes.h` in one
lane: `bq` from `b`, then the three VPMULDQ, the high halves and VPSUBD. -/
def lane (a b : Int) : Int :=
  let bq := lo32s (b * qinv)
  lo32s (high (a * b) - high (lo32s (a * bq) * q))

/-- `lo32s` reads `x` modulo `2^32` alone. -/
theorem lo32s_congr {x y : Int} (h_same : x ≡ y [ZMOD 2 ^ 32]) : lo32s x = lo32s y := by
  have h_shifted : (x + 2 ^ 31) % 2 ^ 32 = (y + 2 ^ 31) % 2 ^ 32 :=
    Int.ModEq.add_right (2 ^ 31) h_same
  unfold lo32s
  rw [h_shifted]

/-- `lo32s x` is `x` modulo `2^32`. -/
theorem lo32s_modEq (x : Int) : lo32s x ≡ x [ZMOD 2 ^ 32] := by
  have h_mod : (x + 2 ^ 31) % 2 ^ 32 ≡ x + 2 ^ 31 [ZMOD 2 ^ 32] := Int.mod_modEq _ _
  have h_back := Int.ModEq.sub_right (2 ^ 31) h_mod
  simpa [lo32s] using h_back

/-- Two integers equal modulo `2^32` have high parts that differ by their
difference over `2^32`: no borrow passes from the low halves. -/
theorem ediv_sub_of_modEq {x y : Int} (h_same : x ≡ y [ZMOD 2 ^ 32]) :
    x / 2 ^ 32 - y / 2 ^ 32 = (x - y) / 2 ^ 32 := by
  have h_low : x % 2 ^ 32 = y % 2 ^ 32 := h_same
  norm_num at h_low ⊢
  omega

/-- `q qinv` is 1 modulo `2^32`. -/
theorem q_qinv : q * qinv ≡ 1 [ZMOD 2 ^ 32] := by
  unfold q qinv
  decide

/-- The lanes write `mld_montgomery_reduce`'s value, for all `a` and `b`. -/
theorem lane_eq (a b : Int) : lane a b = montgomeryReduce a b := by
  -- The low 32 bits of a bq are those of a b qinv, so both forms compute one t.
  have h_t : lo32s (a * lo32s (b * qinv)) = lo32s (a * b * qinv) := by
    apply lo32s_congr
    have h_bq := Int.ModEq.mul_left a (lo32s_modEq (b * qinv))
    simpa [mul_assoc] using h_bq
  -- t q has the low 32 bits of a b.
  have h_tq : a * b ≡ lo32s (a * b * qinv) * q [ZMOD 2 ^ 32] := by
    have h_t_mod : lo32s (a * b * qinv) ≡ a * b * qinv [ZMOD 2 ^ 32] := lo32s_modEq _
    have h_times_q := Int.ModEq.mul_right q h_t_mod
    have h_one := Int.ModEq.mul_left (a * b) q_qinv
    calc a * b = a * b * 1 := by ring
      _ ≡ a * b * (q * qinv) [ZMOD 2 ^ 32] := h_one.symm
      _ = a * b * qinv * q := by ring
      _ ≡ lo32s (a * b * qinv) * q [ZMOD 2 ^ 32] := h_times_q.symm
  have h_high := ediv_sub_of_modEq h_tq
  -- VPSUBD wraps modulo 2^32, as the cast of the scalar's quotient does.
  have h_wrap := Int.ModEq.sub (lo32s_modEq (a * b / 2 ^ 32))
    (lo32s_modEq (lo32s (a * b * qinv) * q / 2 ^ 32))
  show lo32s (lo32s (a * b / 2 ^ 32) - lo32s (lo32s (a * lo32s (b * qinv)) * q / 2 ^ 32)) =
    lo32s ((a * b - lo32s (a * b * qinv) * q) / 2 ^ 32)
  rw [h_t, ← h_high]
  exact lo32s_congr h_wrap

/-- `mld_row_reduce(sum)` in `mldsa_poly.h`: `mld_montgomery_reduce` of a row's 64-bit sum
(docs/decisions.md 349). -/
def rowReduce (s : Int) : Int :=
  high (s - lo32s (s * qinv) * q)

/-- `row_sums_reduce` of `mldsa_row_avx2.h` and `wide_row_sums_reduce` of `mldsa_row_avx512.h`
in one 64-bit lane: a VPMULDQ of the sum's low 32 bits by `q^-1`, a VPMULDQ of that product's
low 32 bits by `q`, the high halves and VPSUBD. -/
def reduceLane (s : Int) : Int :=
  lo32s (high s - high (lo32s (lo32s s * qinv) * q))

/-- The lanes write `mld_row_reduce`'s value, for every sum `s`: the proof of `lane_eq` with
the sum in place of the product. -/
theorem reduce_lane_eq (s : Int) : reduceLane s = rowReduce s := by
  have h_t : lo32s (lo32s s * qinv) = lo32s (s * qinv) :=
    lo32s_congr (Int.ModEq.mul_right qinv (lo32s_modEq s))
  have h_tq : s ≡ lo32s (s * qinv) * q [ZMOD 2 ^ 32] := by
    have h_t_mod : lo32s (s * qinv) ≡ s * qinv [ZMOD 2 ^ 32] := lo32s_modEq _
    have h_times_q := Int.ModEq.mul_right q h_t_mod
    have h_one := Int.ModEq.mul_left s q_qinv
    calc s = s * 1 := by ring
      _ ≡ s * (q * qinv) [ZMOD 2 ^ 32] := h_one.symm
      _ = s * qinv * q := by ring
      _ ≡ lo32s (s * qinv) * q [ZMOD 2 ^ 32] := h_times_q.symm
  have h_high := ediv_sub_of_modEq h_tq
  have h_wrap := Int.ModEq.sub (lo32s_modEq (s / 2 ^ 32))
    (lo32s_modEq (lo32s (s * qinv) * q / 2 ^ 32))
  show lo32s (lo32s (s / 2 ^ 32) - lo32s (lo32s (lo32s s * qinv) * q / 2 ^ 32)) =
    lo32s ((s - lo32s (s * qinv) * q) / 2 ^ 32)
  rw [h_t, ← h_high]
  exact lo32s_congr h_wrap

end Spec.MlDsaLanes
