import Mathlib.Tactic
import Spec.MlDsa

/-!
The form of FIPS 204 Algorithm 29, SampleInBall, that `mlds_ball_from_stream`
in `mldsa_sign_pack.c` runs (docs/decisions.md 307).

SampleInBall's step `i` moves `c[j]` to `c[i]` and puts the next sign at
`c[j]`. So each sign keeps its value and only moves. The C keeps the
position of each sign in place of the coefficients: entry `e` is the
position of the sign that step `256 - tau + e` placed. At a step that keeps
`j`, the entry at `j` takes `i`, and entry `i - (256 - tau)` takes `j`.
Then a readout gives coefficient `n` the sign of the entry at `n`, or 0.

`ballFromStream_eq` proves that the steps and the readout over 272 bytes
give `Spec.MlDsa.sampleInBallStream` on every stream. `entries_injective`
proves that no two placed entries share a position. So at most one sign
is at each `n`, and the C's OR of the masked signs at `n` is the sum that
`readout` takes. The C's model is `step` and `readout`;
`proof/mldsa_sign_ball_harness.c` holds the C's bytes to them.
-/

namespace Spec.MlDsaBall

open Spec.MlDsa

/-- `ball_step` on the entries and the index `i`: at a step that keeps `j`,
entry `i - (256 - tau)` takes `j`, and an entry at `j` takes `i`. -/
def step (st : (Nat → Nat) × Nat) (j : Nat) : (Nat → Nat) × Nat :=
  if st.2 < 256 ∧ j ≤ st.2 then
    (fun e => if e = st.2 - (256 - tau) then j else if st.1 e = j then st.2 else st.1 e,
      st.2 + 1)
  else st

/-- `ball_readout`: coefficient `n` from the first `placed` entries, the sum
of the signs of the entries at `n`. -/
def readout (signs placed : Nat) (entries : Nat → Nat) (n : Nat) : Nat :=
  ((List.range placed).map fun e => if entries e = n then ballSign signs e else 0).sum

/-- `mlds_ball_from_stream`: the steps over the bytes after the first 8,
from `i = 196`, then the readout of the `i - 196` placed entries. -/
def ballFromStream (s : ByteArray) : Option (Array Nat) :=
  let st := (List.range (ballBytes - 8)).foldl (fun st b => step st s[8 + b]!.toNat)
    (fun _ => 0, 256 - tau)
  if st.2 = 256 then
    some (Array.ofFn (n := 256) fun n => readout (ballSigns s) (st.2 - (256 - tau)) st.1 n)
  else none

section Readout

variable (signs : Nat)

theorem readout_succ (placed : Nat) (entries : Nat → Nat) (n : Nat) :
    readout signs (placed + 1) entries n =
      readout signs placed entries n + if entries placed = n then ballSign signs placed else 0 := by
  simp [readout, List.range_succ]

/-- Two sets of entries that agree on which entry is at `n` give one readout. -/
theorem readout_congr {placed n n' : Nat} {entries entries' : Nat → Nat}
    (h_same : ∀ e < placed, (entries e = n ↔ entries' e = n')) :
    readout signs placed entries n = readout signs placed entries' n' := by
  unfold readout
  congr 1
  refine List.map_congr_left fun e h_e => ?_
  rw [List.mem_range] at h_e
  simp only [h_same e h_e]

theorem readout_none {placed n : Nat} {entries : Nat → Nat}
    (h_none : ∀ e < placed, entries e ≠ n) : readout signs placed entries n = 0 := by
  induction placed with
  | zero => rfl
  | succ placed ih =>
      rw [readout_succ, ih fun e h_e => h_none e (by omega), if_neg (h_none placed (by omega))]

end Readout

section Steps

/-- The model's state stands for the spec's: one index `i`, every placed
entry below it, and each coefficient the readout of the placed entries. -/
def Agrees (signs : Nat) (c m : (Nat → Nat) × Nat) : Prop :=
  c.2 = m.2 ∧ 256 - tau ≤ m.2 ∧ (∀ e < m.2 - (256 - tau), m.1 e < m.2) ∧
    ∀ n, c.1 n = readout signs (m.2 - (256 - tau)) m.1 n

theorem start_agrees (signs : Nat) :
    Agrees signs (fun _ => 0, 256 - tau) (fun _ => 0, 256 - tau) := by
  refine ⟨rfl, le_rfl, fun e h_e => by simp at h_e, fun n => ?_⟩
  simp [readout]

theorem step_agrees {signs : Nat} {c m : (Nat → Nat) × Nat} (j : Nat)
    (h_agrees : Agrees signs c m) : Agrees signs (ballStep signs c j) (step m j) := by
  obtain ⟨coeffs, i⟩ := c
  obtain ⟨entries, i'⟩ := m
  obtain ⟨h_index, h_low, h_below, h_coeffs⟩ := h_agrees
  simp only at h_index h_low h_below h_coeffs
  subst h_index
  unfold ballStep step
  simp only
  by_cases h_taken : i < 256 ∧ j ≤ i
  · rw [if_pos h_taken, if_pos h_taken]
    obtain ⟨h_lt, h_le⟩ := h_taken
    have h_tau : tau = 60 := rfl
    have h_placed : i + 1 - (256 - tau) = i - (256 - tau) + 1 := by omega
    have h_sign : i + tau - 256 = i - (256 - tau) := by omega
    -- Each entry below k is under i, so none of them is i, and the one at j
    -- takes i.
    have h_moved : ∀ e < i - (256 - tau), ∀ n, n ≠ j → n ≠ i →
        ((if entries e = j then i else entries e) = n ↔ entries e = n) := by
      intro e h_e n h_j h_i
      have := h_below e h_e
      split_ifs with h_at <;> omega
    refine ⟨rfl, by omega, fun e h_e => ?_, fun n => ?_⟩
    · dsimp only at h_e ⊢
      have h_entry := h_below e
      split_ifs <;> omega
    · dsimp only
      rw [h_placed, readout_succ, h_sign]
      set k := i - (256 - tau) with h_k
      rw [if_pos (rfl : k = k)]
      -- Below k, the new entries are the old ones, with the one at j at i.
      have h_new : ∀ e < k, (if e = k then j else if entries e = j then i else entries e) =
          if entries e = j then i else entries e := fun e h_e => if_neg (Nat.ne_of_lt h_e)
      by_cases h_nj : n = j
      · -- No entry below k is at j after the step, and entry k is.
        subst h_nj
        rw [if_pos rfl, if_pos rfl, readout_none signs fun e h_e => ?_, zero_add]
        rw [h_new e h_e]
        have := h_below e h_e
        split_ifs <;> omega
      · rw [if_neg h_nj, if_neg (Ne.symm h_nj), add_zero]
        by_cases h_ni : n = i
        · -- The entry at i after the step is the one at j before it.
          subst h_ni
          rw [if_pos rfl, h_coeffs j]
          refine readout_congr signs fun e h_e => ?_
          rw [h_new e h_e]
          have := h_below e h_e
          split_ifs <;> constructor <;> intro <;> omega
        · rw [if_neg h_ni, h_coeffs n]
          refine readout_congr signs fun e h_e => ?_
          rw [h_new e h_e]
          exact (h_moved e h_e n h_nj h_ni).symm
  · rw [if_neg h_taken, if_neg h_taken]
    exact ⟨rfl, h_low, h_below, h_coeffs⟩

private theorem foldl_agrees (signs : Nat) (byte : Nat → Nat) (bs : List Nat)
    {c m : (Nat → Nat) × Nat} (h_agrees : Agrees signs c m) :
    Agrees signs (bs.foldl (fun st b => ballStep signs st (byte b)) c)
      (bs.foldl (fun st b => step st (byte b)) m) := by
  induction bs generalizing c m with
  | nil => exact h_agrees
  | cons b bs ih => exact ih (step_agrees (byte b) h_agrees)

/-- The C's steps and readout give SampleInBall's loop on every stream. -/
theorem ballFromStream_eq (s : ByteArray) : ballFromStream s = sampleInBallStream s := by
  obtain ⟨h_index, -, -, h_coeffs⟩ := foldl_agrees (ballSigns s) (fun b => s[8 + b]!.toNat)
    (List.range (ballBytes - 8)) (start_agrees (ballSigns s))
  unfold ballFromStream sampleInBallStream
  simp only at h_index h_coeffs ⊢
  rw [h_index]
  split_ifs
  · simp only [h_coeffs]
  · rfl

/-- The entries after the steps over the bytes `js` from the start. -/
def run (js : List Nat) : (Nat → Nat) × Nat := js.foldl step (fun _ => 0, 256 - tau)

/-- Every placed entry is under `i`, and no two of them are at one position. -/
def Distinct (m : (Nat → Nat) × Nat) : Prop :=
  256 - tau ≤ m.2 ∧ (∀ e < m.2 - (256 - tau), m.1 e < m.2) ∧
    ∀ e₁ < m.2 - (256 - tau), ∀ e₂ < m.2 - (256 - tau), m.1 e₁ = m.1 e₂ → e₁ = e₂

theorem step_distinct {m : (Nat → Nat) × Nat} (j : Nat) (h_distinct : Distinct m) :
    Distinct (step m j) := by
  obtain ⟨entries, i⟩ := m
  obtain ⟨h_low, h_below, h_injective⟩ := h_distinct
  simp only at h_low h_below h_injective
  unfold step
  by_cases h_taken : i < 256 ∧ j ≤ i
  · rw [if_pos h_taken]
    obtain ⟨h_lt, h_le⟩ := h_taken
    have h_tau : tau = 60 := rfl
    refine ⟨by dsimp only; omega, fun e h_e => ?_, fun e₁ h₁ e₂ h₂ h_same => ?_⟩
    · dsimp only at h_e ⊢
      have := h_below e
      split_ifs <;> omega
    · dsimp only at h₁ h₂ h_same
      have h_below₁ := h_below e₁
      have h_below₂ := h_below e₂
      split_ifs at h_same <;>
        first | omega | exact h_injective e₁ (by omega) e₂ (by omega) (by omega)
  · rw [if_neg h_taken]
    exact ⟨h_low, h_below, h_injective⟩

private theorem foldl_distinct (js : List Nat) {m : (Nat → Nat) × Nat}
    (h_distinct : Distinct m) : Distinct (js.foldl step m) := by
  induction js generalizing m with
  | nil => exact h_distinct
  | cons j js ih => exact ih (step_distinct j h_distinct)

/-- No two placed entries share a position, after any run of steps. So at
most one entry is at each position `n`, and the C's OR of the masked signs
at `n` equals `readout`'s sum. -/
theorem entries_injective (js : List Nat) {e₁ e₂ : Nat}
    (h₁ : e₁ < (run js).2 - (256 - tau)) (h₂ : e₂ < (run js).2 - (256 - tau))
    (h_same : (run js).1 e₁ = (run js).1 e₂) : e₁ = e₂ :=
  (foldl_distinct js (m := (fun _ => 0, 256 - tau)) ⟨le_rfl, by simp, by simp⟩).2.2
    e₁ h₁ e₂ h₂ h_same

end Steps

end Spec.MlDsaBall
