/-!
How much plaintext one `ch_write` seals into `cap` bytes of records:
`ch_writable_len` in `tls_write.c`, and the two helpers it calls, `records_fill`
and `fill_across_key_update`. And how much one `ch_seal_in_place` seals in a
buffer of `cap` bytes: `ch_writable_len` in a `TRANSPORT=tcp-nonblocking` build,
`writable_len_in_place` in `tls_write_rules.h`, which reads `records_fill` too. Each definition here is one C function over
`Nat`, with one `let` for each C local in the order the C computes them, so a
reader can check each line against `tls_write.c`.

The C computes on `size_t`, which is 32 bits on the target devices and 64 bits
on a host. An unsigned sum or product whose exact value is below `2^w` keeps
that value in a `size_t` of `w` bits (C11 §6.2.5). `recordsFill_fits` and
`fillAcrossKeyUpdate_fits` prove that every sum and product the C computes is
below `2^w`, for every width `w` of 15 bits or more, every `cap` below `2^w`
and every `limit` from 1 to 16384. So at every such width each C operation
gives the value the matching `let` here gives, and `writableLen_le_cap` proves
that the answer is at most `cap`. C11 §7.20.3 sets the least `SIZE_MAX` at 65535, so every
`size_t` has 16 bits or more. 15 bits is the least width the proofs need:
`limit + REC_OVERHEAD` is 16406 at the largest `limit`, and 16406 needs 15
bits.

The model takes these facts from the C, which `tls_write.c`, `cfg.h`,
`ct.h` and `record.h` state:

- `record_plaintext_max` answers the smaller of `peer_limit` and `CH_TX_PT`,
  and `cfg.h` asserts that `CH_TX_PT` is 512 to 16384. So `limit` is at most
  16384.
- `ch_writable_len` returns 0 when `limit` is 0, before `records_fill`
  divides. So every division here is by 23 or more.
- `records_per_key` gives `perKey`, the data records one write key seals
  before `ch_write` sends the KeyUpdate that retires it:
  `REC_AES_GCM_RECORDS_MAX - 1` under AES-GCM, and `SIZE_MAX` under
  ChaCha20-Poly1305 and in a build without `-DCH_SUITE_AES_GCM`.
- `records_before_key_update` gives `before`. It answers 0 while
  `key_update_pending` is set, because the KeyUpdate that a peer's request
  requires goes out before the next data record. Otherwise under AES-GCM it
  computes `perKey - seq` in `uint64_t` when `seq < perKey`, and answers 0
  otherwise. So `before` is 0 to 2^24 - 1, which a `size_t` of 24 bits or
  more holds unchanged, and `ct.h` refuses any build whose `size_t` has
  fewer than 32 bits. Under ChaCha20-Poly1305 it answers `SIZE_MAX`. Every
  theorem here takes any `before` and any `perKey`, so none of them depends
  on what the cast to `size_t` keeps.
- `writableLen_of_cap_le_before` proves that `writableLen` returns what
  `records_fill` returns for every `before` of `cap` or more, and `SIZE_MAX`
  is such a `before`.

This module is written from the C, not from an RFC, and CONTRACT.md says why.
`test/diff_writable_len.h` compares `writableLen` with the C's
`ch_writable_len` in `bin/diff` and, under `SUITE=aesgcm`, in
`bin/diff_webpki_aes`.
-/
namespace Spec.TlsWrite

/-- `REC_OVERHEAD` (`record.h`): the 22 bytes one sealed record adds to its
plaintext, the 5-byte header, the inner content type and the 16-byte AEAD tag
(RFC 9846 §5.2). -/
def recOverhead : Nat := 22

/-- `CH_KEY_UPDATE_RECORD_LEN` (`tls.h`): the 27 bytes of one sealed KeyUpdate
record, `REC_OVERHEAD`, the 4-byte handshake header and the 1-byte
request_update (RFC 9846 §4.7.3). -/
def keyUpdateRecordLen : Nat := 27

/-- `REC_AES_GCM_RECORDS_MAX` (`record.h`): the most records one AES-GCM write
key seals, 2^24. `ch_write` sends the KeyUpdate record at the last of them, so
a key seals at most `REC_AES_GCM_RECORDS_MAX - 1` data records. -/
def aesGcmRecordsMax : Nat := 16777216

/-- The largest `CH_TX_PT` that `cfg.h` admits, 16384, the most plaintext RFC
9846 §5.1 lets one record carry (docs/decisions.md 71). -/
def txPtMax : Nat := 16384

/-- What `records_fill` computes for one `cap` and one `limit`: its four
locals, under the C's names, and its two results. -/
structure RecordsFill where
  /-- `whole`: how many whole records, of `limit` bytes of plaintext each, `cap`
  holds. -/
  whole : Nat
  /-- `in_whole`: the plaintext of those whole records. -/
  inWhole : Nat
  /-- `overhead`: the overhead of `whole + 1` records. -/
  overhead : Nat
  /-- `with_one_more`: what `cap` holds for plaintext after that overhead, or 0. -/
  withOneMore : Nat
  /-- `*records`: how many records `ch_write` sends `fill` in. -/
  records : Nat
  /-- The return value: the most plaintext `cap` bytes of records carry. -/
  fill : Nat

/-- `records_fill (cap, limit, &records)`: the most plaintext that `cap` bytes
of records carry at `limit` bytes of plaintext per record, and how many
records that is. -/
def recordsFill (cap limit : Nat) : RecordsFill :=
  let whole := cap / (limit + recOverhead)
  let inWhole := whole * limit
  let overhead := (whole + 1) * recOverhead
  let withOneMore := if cap > overhead then cap - overhead else 0
  if withOneMore > inWhole then
    { whole, inWhole, overhead, withOneMore, records := whole + 1, fill := withOneMore }
  else
    { whole, inWhole, overhead, withOneMore, records := whole, fill := inWhole }

/-- What `fill_across_key_update` computes for one `cap`, `limit`, `before` and
`perKey`: its four locals, under the C's names, and its result. -/
structure FillAcross where
  /-- `left`: what `cap` holds after `before` whole records. -/
  left : Nat
  /-- `rest`: what `left` holds after the KeyUpdate record, or 0. -/
  rest : Nat
  /-- `records`: how many records `records_fill` counts in `rest`. -/
  records : Nat
  /-- `after`: the plaintext of those records, cut to `perKey` records when
  there are more. -/
  after : Nat
  /-- The return value, `before * limit + after`. -/
  fill : Nat

/-- `fill_across_key_update (cap, limit, before, per_key)`: the most plaintext
`cap` bytes carry when `ch_write` sends `before` whole records under the current
key, then the KeyUpdate record, then at most `perKey` records under the next
key. `ch_writable_len` calls it only when `before` is below the count
`records_fill` returns for `cap`. `cap - before * (limit + REC_OVERHEAD)` stops
at 0 here where the C's would wrap, and `fillAcrossKeyUpdate_fits` proves that
the product is at most `cap` at every call, so the two agree there. -/
def fillAcrossKeyUpdate (cap limit before perKey : Nat) : FillAcross :=
  let left := cap - before * (limit + recOverhead)
  let rest := if left > keyUpdateRecordLen then left - keyUpdateRecordLen else 0
  let records := (recordsFill rest limit).records
  let after := if records > perKey then perKey * limit else (recordsFill rest limit).fill
  { left, rest, records, after, fill := before * limit + after }

/-- `ch_writable_len (t, cap)`, where `limit` is what `record_plaintext_max (t)`
answers, `before` is what `records_before_key_update (t)` answers and `perKey`
is what `records_per_key (t)` answers. -/
def writableLen (cap limit before perKey : Nat) : Nat :=
  if limit = 0 then 0
  else
    let records := (recordsFill cap limit).records
    let fill := (recordsFill cap limit).fill
    if records > before then (fillAcrossKeyUpdate cap limit before perKey).fill else fill

/-- `records_fill`'s count is `whole`, or `whole + 1` when one more record
carries a byte. -/
theorem recordsFill_records (cap limit : Nat) :
    (recordsFill cap limit).records = (recordsFill cap limit).whole ∨
      (recordsFill cap limit).records = (recordsFill cap limit).whole + 1 := by
  simp only [recordsFill]
  split <;> split <;> dsimp only <;> omega

/-- The whole records and their overhead fit `cap`: `records_fill`'s one
division, read back. -/
private theorem recordsFill_whole_mul_le (cap limit : Nat) :
    (recordsFill cap limit).whole * (limit + recOverhead) ≤ cap := by
  have h_quotient := Nat.div_mul_le_self cap (limit + recOverhead)
  simp only [recordsFill]
  split <;> split <;> exact h_quotient

/-- `records_fill`'s answer is at most `cap`: the records it counts fit. -/
theorem recordsFill_fill_le (cap limit : Nat) : (recordsFill cap limit).fill ≤ cap := by
  have h_quotient := Nat.div_mul_le_self cap (limit + recOverhead)
  have h_product := Nat.mul_add (cap / (limit + recOverhead)) limit recOverhead
  simp only [recordsFill]
  split <;> split <;> dsimp only <;> omega

/-- `records_fill`'s answer carries at least the whole records' plaintext. -/
private theorem recordsFill_whole_mul_le_fill (cap limit : Nat) :
    (recordsFill cap limit).whole * limit ≤ (recordsFill cap limit).fill := by
  simp only [recordsFill]
  split <;> split <;> dsimp only <;> omega

/-- `records_fill` counts at most `cap` records, since each takes a byte of
`cap` or more. -/
private theorem recordsFill_records_le (cap limit : Nat) :
    (recordsFill cap limit).records ≤ cap := by
  have h_quotient := Nat.div_le_self cap (limit + recOverhead)
  have h_overhead : cap / (limit + recOverhead) + 1 ≤
      (cap / (limit + recOverhead) + 1) * recOverhead :=
    Nat.le_mul_of_pos_right _ (by decide)
  simp only [recordsFill]
  split <;> split <;> dsimp only <;> omega

/-- Every sum and product `records_fill` computes fits a `size_t` of `w` bits:
`limit + REC_OVERHEAD`, `whole * limit`, `whole + 1` and
`(whole + 1) * REC_OVERHEAD`. It needs a `limit` of 1 or more, which
`ch_writable_len` checks before the call: at a `limit` of 0,
`(whole + 1) * REC_OVERHEAD` is `2^w` or more for a `cap` near `2^w`. -/
theorem recordsFill_fits (w cap limit : Nat) (h_width : 15 ≤ w) (h_cap : cap < 2 ^ w)
    (h_limit_pos : 1 ≤ limit) (h_limit : limit ≤ txPtMax) :
    limit + recOverhead < 2 ^ w ∧ (recordsFill cap limit).inWhole < 2 ^ w ∧
      (recordsFill cap limit).whole + 1 < 2 ^ w ∧ (recordsFill cap limit).overhead < 2 ^ w := by
  have h_pow_15 : 2 ^ 15 ≤ 2 ^ w := Nat.pow_le_pow_right (by decide) h_width
  have h_quotient := Nat.div_mul_le_self cap (limit + recOverhead)
  have h_product := Nat.mul_add (cap / (limit + recOverhead)) limit recOverhead
  have h_whole_le_in_whole : cap / (limit + recOverhead) ≤ cap / (limit + recOverhead) * limit :=
    Nat.le_mul_of_pos_right _ h_limit_pos
  simp only [recordsFill]
  split <;> split <;> dsimp only <;> simp only [recOverhead, txPtMax] at * <;> omega

/-- Every product and sum `fill_across_key_update` computes is at most `cap`, so
it fits the `size_t` that holds `cap`: `before * (limit + REC_OVERHEAD)`, which
is `before` whole records; the clamp's `per_key * limit`, when the clamp runs;
and the return value, `before * limit + after`. `before` is below the records
`cap` carries, as `ch_writable_len` checks before the call, and every one of
them but the last is whole, so `before` whole records fit `cap`. `rest` is at
most `cap`, so `recordsFill_fits` covers the `records_fill` call on it, and
`limit + REC_OVERHEAD`. -/
theorem fillAcrossKeyUpdate_fits (cap limit before perKey : Nat)
    (h_width : before < (recordsFill cap limit).records) :
    before * (limit + recOverhead) ≤ cap ∧
      ((fillAcrossKeyUpdate cap limit before perKey).records > perKey → perKey * limit ≤ cap) ∧
      (fillAcrossKeyUpdate cap limit before perKey).fill ≤ cap := by
  have h_before_whole : before ≤ (recordsFill cap limit).whole := by
    rcases recordsFill_records cap limit with h_count | h_count <;> omega
  have h_before_fits : before * (limit + recOverhead) ≤ cap :=
    Nat.le_trans (Nat.mul_le_mul_right _ h_before_whole) (recordsFill_whole_mul_le cap limit)
  -- rest is what cap holds after those records and the KeyUpdate record.
  have h_rest_fits :
      (fillAcrossKeyUpdate cap limit before perKey).rest + before * (limit + recOverhead) ≤ cap := by
    simp only [fillAcrossKeyUpdate]
    split <;> omega
  generalize h_rest : (fillAcrossKeyUpdate cap limit before perKey).rest = rest at h_rest_fits
  simp only [fillAcrossKeyUpdate] at h_rest ⊢
  rw [h_rest]
  -- The clamp runs only when rest holds perKey whole records, whose plaintext
  -- is at most rest.
  have h_fill_le := recordsFill_fill_le rest limit
  have h_clamp : (recordsFill rest limit).records > perKey → perKey * limit ≤ rest := by
    intro h_over
    have h_whole_at_least : perKey ≤ (recordsFill rest limit).whole := by
      rcases recordsFill_records rest limit with h_count | h_count <;> omega
    calc perKey * limit
        ≤ (recordsFill rest limit).whole * limit := Nat.mul_le_mul_right limit h_whole_at_least
      _ ≤ (recordsFill rest limit).fill := recordsFill_whole_mul_le_fill rest limit
      _ ≤ rest := h_fill_le
  have h_product := Nat.mul_add before limit recOverhead
  split <;> omega

/-- `ch_writable_len`'s answer is at most `cap`, for every `limit`, every
`before` and every `perKey`, `SIZE_MAX` for a ChaCha20-Poly1305 key among
them. -/
theorem writableLen_le_cap (cap limit before perKey : Nat) :
    writableLen cap limit before perKey ≤ cap := by
  simp only [writableLen]
  split
  · exact Nat.zero_le cap
  · split
    · rename_i h_crosses
      exact (fillAcrossKeyUpdate_fits cap limit before perKey h_crosses).2.2
    · exact recordsFill_fill_le cap limit

/-- At a `before` of `cap` or more, `ch_writable_len` answers what `records_fill`
answers and counts no KeyUpdate. `SIZE_MAX`, the `before` of a ChaCha20-Poly1305
key while `key_update_pending` is clear, is at least every `cap` a `size_t`
holds. -/
theorem writableLen_of_cap_le_before (cap limit before perKey : Nat) (h_limit_pos : 1 ≤ limit)
    (h_width : cap ≤ before) :
    writableLen cap limit before perKey = (recordsFill cap limit).fill := by
  have h_records := recordsFill_records_le cap limit
  simp only [writableLen]
  rw [if_neg (by omega), if_neg (by omega)]

/-- `writable_len_in_place (cap, limit, per_key)` (`tls_write_rules.h`):
`ch_writable_len` in a `TRANSPORT=tcp-nonblocking` build, where `limit` is
what `record_plaintext_max (t)` answers and `perKey` what `records_per_key (t)`
answers. It counts no KeyUpdate record, because `ch_seal_in_place` writes that
record into its side buffer, and it cuts at `perKey` records, because that
call seals every record of a write under one key (docs/decisions.md 248). -/
def writableLenInPlace (cap limit perKey : Nat) : Nat :=
  if limit = 0 then 0
  else
    let records := (recordsFill cap limit).records
    let fill := (recordsFill cap limit).fill
    if records > perKey then perKey * limit else fill

/-- The clamp's product is at most `cap`: `records_fill` found more than `perKey`
records in `cap`, so `perKey` whole records' plaintext fits it. So the C's
`per_key * limit` fits the `size_t` that holds `cap`. -/
theorem writableLenInPlace_clamp_le (cap limit perKey : Nat)
    (h_more : (recordsFill cap limit).records > perKey) : perKey * limit ≤ cap := by
  have h_records := recordsFill_records cap limit
  have h_whole_fill := recordsFill_whole_mul_le_fill cap limit
  have h_fill := recordsFill_fill_le cap limit
  have h_whole : perKey ≤ (recordsFill cap limit).whole := by omega
  calc perKey * limit ≤ (recordsFill cap limit).whole * limit := Nat.mul_le_mul_right limit h_whole
    _ ≤ (recordsFill cap limit).fill := h_whole_fill
    _ ≤ cap := h_fill

/-- `ch_writable_len`'s answer in a `TRANSPORT=tcp-nonblocking` build is at
most `cap`, for every `limit` and every `perKey`, `SIZE_MAX` for a
ChaCha20-Poly1305 key among them. -/
theorem writableLenInPlace_le_cap (cap limit perKey : Nat) :
    writableLenInPlace cap limit perKey ≤ cap := by
  simp only [writableLenInPlace]
  split
  · exact Nat.zero_le cap
  · split
    · rename_i h_more
      exact writableLenInPlace_clamp_le cap limit perKey h_more
    · exact recordsFill_fill_le cap limit

/-- Where no clamp runs, the in-place answer is the copy write's at a `before` of
`cap` or more: the records alone, with no KeyUpdate record among them. -/
theorem writableLenInPlace_eq_writableLen (cap limit before perKey : Nat) (h_limit_pos : 1 ≤ limit)
    (h_width : cap ≤ before) (h_key : cap ≤ perKey) :
    writableLenInPlace cap limit perKey = writableLen cap limit before perKey := by
  have h_records := recordsFill_records_le cap limit
  rw [writableLen_of_cap_le_before cap limit before perKey h_limit_pos h_width]
  simp only [writableLenInPlace]
  rw [if_neg (by omega), if_neg (by omega)]

/-- `seal_len_max_in_place (cap, limit, per_key, before)` (`tls_write_rules.h`):
`ch_seal_len_max` in a `TRANSPORT=tcp-nonblocking` build, where `before` is what
`records_before_key_update (t)` answers. A write of `before` records or fewer
writes no KeyUpdate, so its records take up to `cap`. A longer one writes the
KeyUpdate record into side first, so its records take up to `cap` less
`keyUpdateRecordLen`, and at most `perKey` of them (docs/decisions.md 253).
`withKeyUpdate` is the C's local `with`, which Lean reserves. -/
def sealLenMaxInPlace (cap limit perKey before : Nat) : Nat :=
  let without := writableLenInPlace cap limit before
  if cap < keyUpdateRecordLen then without
  else
    let withKeyUpdate := writableLenInPlace (cap - keyUpdateRecordLen) limit perKey
    if withKeyUpdate > without then withKeyUpdate else without

/-- The records `ch_seal_in_place` cuts `n` bytes into at `limit` bytes a
record, as `layout_of` in `tcp_seal.c` counts them: none for no byte, else
`(n - 1) / limit + 1`. -/
def recordCount (n limit : Nat) : Nat :=
  if n = 0 then 0 else (n - 1) / limit + 1

/-- The bytes one `ch_seal_in_place` of `n` bytes writes: its records, each
`recOverhead` bytes longer than its plaintext, and the KeyUpdate record it
writes into side first when the write holds more records than `before`, the
rule of `key_for_write` in `tcp_seal.c`. -/
def sealedLen (n limit before : Nat) : Nat :=
  n + recordCount n limit * recOverhead +
    (if recordCount n limit > before then keyUpdateRecordLen else 0)

/-- `k` records of `limit` bytes each are `k` records. -/
private theorem recordCount_mul (k limit : Nat) (h_limit : 1 ≤ limit) :
    recordCount (k * limit) limit = k := by
  cases k with
  | zero => simp [recordCount]
  | succ k =>
    have h_product : (k + 1) * limit = k * limit + limit := Nat.succ_mul k limit
    have h_quotient : ((k + 1) * limit - 1) / limit = k :=
      Nat.div_eq_of_lt_le (by omega) (by omega)
    simp only [recordCount, h_quotient]
    rw [if_neg (by omega)]

/-- `n` bytes fill their records: they are more than the plaintext of one
record fewer, and at most that of all of them. -/
private theorem recordCount_bounds (n limit : Nat) (h_limit : 1 ≤ limit) :
    n ≤ recordCount n limit * limit ∧ (recordCount n limit - 1) * limit < n ∨ n = 0 := by
  by_cases h_zero : n = 0
  · exact Or.inr h_zero
  · refine Or.inl ⟨?_, ?_⟩
    · have h_upper := Nat.lt_div_mul_add (a := n - 1) (b := limit) (by omega)
      simp only [recordCount, if_neg h_zero, Nat.succ_mul]
      omega
    · have h_lower := Nat.div_mul_le_self (n - 1) limit
      simp only [recordCount, if_neg h_zero, Nat.add_sub_cancel]
      omega

/-- More bytes take as many records or more. -/
private theorem recordCount_mono (n m limit : Nat) (h_le : n ≤ m) :
    recordCount n limit ≤ recordCount m limit := by
  simp only [recordCount]
  split
  · exact Nat.zero_le _
  · rw [if_neg (by omega)]
    exact Nat.succ_le_succ (Nat.div_le_div_right (by omega))

/-- What `records_fill` answers, in its two cases: `whole + 1` records whose
last carries a byte or more and which take `cap` whole, or `whole` records of
`limit` bytes each, where one more record would carry no byte. -/
private theorem recordsFill_cases (cap limit : Nat) :
    (recordsFill cap limit).whole = cap / (limit + recOverhead) ∧
      ((recordsFill cap limit).records = (recordsFill cap limit).whole + 1 ∧
          (recordsFill cap limit).fill + (recordsFill cap limit).records * recOverhead = cap ∧
          (recordsFill cap limit).whole * limit < (recordsFill cap limit).fill ∨
        (recordsFill cap limit).records = (recordsFill cap limit).whole ∧
          (recordsFill cap limit).fill = (recordsFill cap limit).whole * limit ∧
          cap ≤ (recordsFill cap limit).fill +
            ((recordsFill cap limit).whole + 1) * recOverhead) := by
  simp only [recordsFill]
  split <;> split <;> dsimp only <;> omega

/-- `cap` holds fewer than `whole + 1` records of `limit` bytes. -/
private theorem recordsFill_lt (cap limit : Nat) :
    cap < (recordsFill cap limit).whole * limit + limit +
      ((recordsFill cap limit).whole + 1) * recOverhead := by
  have h_positive : 0 < limit + recOverhead := by simp only [recOverhead]; omega
  have h_succ := Nat.lt_mul_div_succ cap h_positive
  rw [(recordsFill_cases cap limit).1]
  rw [Nat.mul_comm, Nat.mul_add, Nat.add_one_mul] at h_succ
  omega

/-- `records_fill`'s answer is `records` records, and they fit `cap`. -/
private theorem recordsFill_count (cap limit : Nat) (h_limit : 1 ≤ limit) :
    recordCount (recordsFill cap limit).fill limit = (recordsFill cap limit).records ∧
      (recordsFill cap limit).fill + (recordsFill cap limit).records * recOverhead ≤ cap := by
  have h_below := recordsFill_lt cap limit
  have h_whole := recordsFill_whole_mul_le cap limit
  rw [Nat.mul_add] at h_whole
  rcases (recordsFill_cases cap limit).2 with
    ⟨h_records, h_takes_cap, h_more⟩ | ⟨h_records, h_fill⟩
  · rw [h_records] at h_takes_cap ⊢
    rw [Nat.add_one_mul] at h_takes_cap h_below
    have h_quotient : ((recordsFill cap limit).fill - 1) / limit = (recordsFill cap limit).whole :=
      Nat.div_eq_of_lt_le (by omega) (by rw [Nat.add_one_mul]; omega)
    refine ⟨?_, by rw [Nat.add_one_mul]; omega⟩
    simp only [recordCount, h_quotient]
    rw [if_neg (by omega)]
  · rw [h_records, h_fill.1]
    exact ⟨recordCount_mul _ limit h_limit, by omega⟩

/-- `records_fill`'s answer is the most: any `m` bytes whose records fit `cap`
are at most it. -/
private theorem le_recordsFill_of_fits (cap limit m : Nat) (h_limit : 1 ≤ limit)
    (h_fits : m + recordCount m limit * recOverhead ≤ cap) : m ≤ (recordsFill cap limit).fill := by
  have h_below := recordsFill_lt cap limit
  have h_at_least := recordsFill_whole_mul_le_fill cap limit
  rcases recordCount_bounds m limit h_limit with ⟨h_upper, h_lower⟩ | h_zero
  · by_cases h_few : recordCount m limit ≤ (recordsFill cap limit).whole
    · calc m ≤ recordCount m limit * limit := h_upper
        _ ≤ (recordsFill cap limit).whole * limit := Nat.mul_le_mul_right limit h_few
        _ ≤ (recordsFill cap limit).fill := h_at_least
    · -- More records than whole: exactly whole + 1, whose plaintext cap less
      -- their overhead holds.
      have h_count : recordCount m limit = (recordsFill cap limit).whole + 1 := by
        have h_not_more : recordCount m limit - 1 ≤ (recordsFill cap limit).whole := by
          refine Nat.le_of_not_lt fun h_more => ?_
          have h_product : ((recordsFill cap limit).whole + 1) * limit =
              (recordsFill cap limit).whole * limit + limit := Nat.add_one_mul _ _
          have h_count_product := Nat.mul_le_mul_right limit (show
            (recordsFill cap limit).whole + 1 ≤ recordCount m limit - 1 by omega)
          have h_overhead := Nat.mul_le_mul_right recOverhead (show
            (recordsFill cap limit).whole + 1 ≤ recordCount m limit by omega)
          omega
        omega
      rcases (recordsFill_cases cap limit).2 with
        ⟨h_records, h_takes_cap, _⟩ | ⟨h_records, h_fill⟩
      · rw [h_records, ← h_count] at h_takes_cap
        omega
      · have h_overhead := Nat.mul_le_mul_right recOverhead (show
          (recordsFill cap limit).whole + 1 ≤ recordCount m limit by omega)
        rw [h_count, Nat.add_sub_cancel] at h_lower
        omega
  · omega

/-- `ch_writable_len`'s answer in a `TRANSPORT=tcp-nonblocking` build is the
most plaintext whose records one key seals and `cap` holds: `n` bytes in at
most `perKey` records fit `cap` exactly when `n` is at most the answer. -/
theorem writableLenInPlace_spec (cap limit perKey n : Nat) (h_limit : 1 ≤ limit) :
    recordCount n limit ≤ perKey ∧ n + recordCount n limit * recOverhead ≤ cap ↔
      n ≤ writableLenInPlace cap limit perKey := by
  have h_answer : writableLenInPlace cap limit perKey =
      if (recordsFill cap limit).records > perKey then perKey * limit
      else (recordsFill cap limit).fill := by
    simp only [writableLenInPlace, if_neg (show ¬limit = 0 by omega)]
  rw [h_answer]
  constructor
  · rintro ⟨h_count, h_fits⟩
    split
    · rcases recordCount_bounds n limit h_limit with ⟨h_upper, _⟩ | h_zero
      · exact Nat.le_trans h_upper (Nat.mul_le_mul_right limit h_count)
      · omega
    · exact le_recordsFill_of_fits cap limit n h_limit h_fits
  · intro h_le
    -- The answer's own records fit, and fewer bytes take no more records.
    have h_answer_fits : ∀ answer, answer = (if (recordsFill cap limit).records > perKey then
        perKey * limit else (recordsFill cap limit).fill) →
        recordCount answer limit ≤ perKey ∧
          answer + recordCount answer limit * recOverhead ≤ cap := by
      intro answer h_is
      split at h_is
      · rename_i h_more
        have h_whole_records : perKey ≤ (recordsFill cap limit).whole := by
          rcases recordsFill_records cap limit with h_count | h_count <;> omega
        have h_whole := recordsFill_whole_mul_le cap limit
        have h_key := Nat.mul_le_mul_right (limit + recOverhead) h_whole_records
        simp only [Nat.mul_add] at h_key h_whole
        rw [h_is, recordCount_mul perKey limit h_limit]
        exact ⟨Nat.le_refl _, by omega⟩
      · obtain ⟨h_count, h_fits⟩ := recordsFill_count cap limit h_limit
        rw [h_is, h_count]
        exact ⟨by omega, h_fits⟩
    obtain ⟨h_count, h_fits⟩ := h_answer_fits _ rfl
    have h_mono := recordCount_mono _ _ limit h_le
    have h_overhead := Nat.mul_le_mul_right recOverhead h_mono
    exact ⟨by omega, by omega⟩

/-- `ch_seal_len_max`'s answer is the most plaintext one `ch_seal_in_place` seals
when its records and its KeyUpdate record share `cap` bytes: `n` bytes, in
records one key seals, fit with the KeyUpdate their write needs exactly when
`n` is at most the answer. `before` is at most `perKey`, as
`records_before_key_update` answers. So every `n` up to the answer fits, and
one byte more does not (docs/decisions.md 253). -/
theorem sealLenMaxInPlace_spec (cap limit perKey before n : Nat) (h_limit : 1 ≤ limit)
    (h_before : before ≤ perKey) :
    recordCount n limit ≤ perKey ∧ sealedLen n limit before ≤ cap ↔
      n ≤ sealLenMaxInPlace cap limit perKey before := by
  have h_without := writableLenInPlace_spec cap limit before n h_limit
  have h_with := writableLenInPlace_spec (cap - keyUpdateRecordLen) limit perKey n h_limit
  simp only [sealLenMaxInPlace, sealedLen]
  by_cases h_key_update : recordCount n limit > before
  · -- More records than `before`: the KeyUpdate record goes first.
    rw [if_pos h_key_update]
    split
    · constructor
      · rintro ⟨_, h_fits⟩
        omega
      · intro h_le
        have h_fits_without := h_without.mpr h_le
        omega
    · constructor
      · rintro ⟨h_count, h_fits⟩
        have h_le_with := h_with.mp ⟨h_count, by omega⟩
        split <;> omega
      · intro h_le
        split at h_le
        · obtain ⟨h_count, h_fits⟩ := h_with.mpr h_le
          exact ⟨h_count, by omega⟩
        · have h_fits_without := h_without.mpr h_le
          omega
  · -- `before` records or fewer: no KeyUpdate.
    rw [if_neg h_key_update]
    have h_count_before : recordCount n limit ≤ before := by omega
    split
    · constructor
      · rintro ⟨_, h_fits⟩
        exact h_without.mp ⟨h_count_before, by omega⟩
      · intro h_le
        obtain ⟨_, h_fits⟩ := h_without.mpr h_le
        exact ⟨by omega, by omega⟩
    · constructor
      · rintro ⟨_, h_fits⟩
        have h_le_without := h_without.mp ⟨h_count_before, by omega⟩
        split <;> omega
      · intro h_le
        split at h_le
        · obtain ⟨h_count, h_fits⟩ := h_with.mpr h_le
          exact ⟨h_count, by omega⟩
        · obtain ⟨_, h_fits⟩ := h_without.mpr h_le
          exact ⟨by omega, by omega⟩

/-- `ch_seal_len_max`'s answer is at most `cap`, for every `limit`, `perKey` and
`before`, `SIZE_MAX` among them. -/
theorem sealLenMaxInPlace_le_cap (cap limit perKey before : Nat) :
    sealLenMaxInPlace cap limit perKey before ≤ cap := by
  have h_without := writableLenInPlace_le_cap cap limit before
  have h_with := writableLenInPlace_le_cap (cap - keyUpdateRecordLen) limit perKey
  simp only [sealLenMaxInPlace]
  split
  · exact h_without
  · split <;> omega

/-- `ch_seal_len_max`'s answer passes `ch_seal_in_place`'s check: it is at most
`ch_writable_len`'s, so a seal of it is never refused for its length. -/
theorem sealLenMaxInPlace_le_writableLenInPlace (cap limit perKey before : Nat)
    (h_limit : 1 ≤ limit) (h_before : before ≤ perKey) :
    sealLenMaxInPlace cap limit perKey before ≤ writableLenInPlace cap limit perKey := by
  obtain ⟨h_count, h_fits⟩ := (sealLenMaxInPlace_spec cap limit perKey before
    (sealLenMaxInPlace cap limit perKey before) h_limit h_before).mpr (Nat.le_refl _)
  simp only [sealedLen] at h_fits
  exact (writableLenInPlace_spec cap limit perKey _ h_limit).mp ⟨h_count, by omega⟩

/-- Where the write of `ch_writable_len`'s answer needs no KeyUpdate,
`ch_seal_len_max` answers the same. -/
theorem sealLenMaxInPlace_eq_writableLenInPlace (cap limit perKey before : Nat)
    (h_limit : 1 ≤ limit) (h_before : before ≤ perKey)
    (h_no_key_update : recordCount (writableLenInPlace cap limit perKey) limit ≤ before) :
    sealLenMaxInPlace cap limit perKey before = writableLenInPlace cap limit perKey := by
  have h_le := sealLenMaxInPlace_le_writableLenInPlace cap limit perKey before h_limit h_before
  obtain ⟨h_count, h_fits⟩ := (writableLenInPlace_spec cap limit perKey
    (writableLenInPlace cap limit perKey) h_limit).mpr (Nat.le_refl _)
  have h_ge := (sealLenMaxInPlace_spec cap limit perKey before
    (writableLenInPlace cap limit perKey) h_limit h_before).mp
    ⟨h_count, by
      simp only [sealedLen,
        if_neg (show ¬recordCount (writableLenInPlace cap limit perKey) limit > before by omega)]
      omega⟩
  omega

set_option compiler.extract_closed false in
/-- The rows the C's own tests state, at the two limits they use. At a limit of
512, `tls.h`'s: a record of no byte, of one byte, of 512 bytes, and one byte
more; and 0 at a limit of 0. `test/session_write_tests.h`'s with
`key_update_pending` set under ChaCha20-Poly1305: the KeyUpdate record first, and
no cut after it. At a
limit of 63, `test/key_limit_cases.h`'s: at an AES-GCM key's ceiling a record
of one byte costs a KeyUpdate record as well; one record before it, the first
record does not and the second does; and at the largest `cap` one KeyUpdate
and no second. `ch_seal_len_max`'s rows: with no KeyUpdate due it answers
`ch_writable_len`'s; with one pending a byte needs a KeyUpdate record and a record
of its own; and one data record before an AES-GCM key's ceiling, a second
record costs the KeyUpdate record too. `2^64 - 1` is `SIZE_MAX` on a 64-bit
host. -/
def selftest (_ : Unit) : Bool :=
  let sizeMax := 2 ^ 64 - 1
  let aesPerKey := aesGcmRecordsMax - 1
  let record := 63 + recOverhead
  let keyUpdateAndByte := keyUpdateRecordLen + recOverhead + 1
  let wholeAfter := (sizeMax - keyUpdateRecordLen) / (512 + recOverhead)
  let restAfter := sizeMax - keyUpdateRecordLen - wholeAfter * (512 + recOverhead)
  writableLen recOverhead 512 sizeMax sizeMax == 0 &&
  writableLen (recOverhead + 1) 512 sizeMax sizeMax == 1 &&
  writableLen (512 + recOverhead) 512 sizeMax sizeMax == 512 &&
  writableLen (512 + 2 * recOverhead) 512 sizeMax sizeMax == 512 &&
  writableLen (512 + 2 * recOverhead + 1) 512 sizeMax sizeMax == 513 &&
  writableLen 4096 0 sizeMax sizeMax == 0 &&
  writableLen (keyUpdateRecordLen + recOverhead) 512 0 sizeMax == 0 &&
  writableLen (keyUpdateRecordLen + recOverhead + 1) 512 0 sizeMax == 1 &&
  writableLen (keyUpdateRecordLen + 512 + 2 * recOverhead) 512 0 sizeMax == 512 &&
  writableLen (keyUpdateRecordLen + 512 + 2 * recOverhead + 1) 512 0 sizeMax == 513 &&
  writableLen sizeMax 512 0 sizeMax ==
    wholeAfter * 512 + (if restAfter > recOverhead then restAfter - recOverhead else 0) &&
  writableLen (keyUpdateAndByte - 1) 63 0 aesPerKey == 0 &&
  writableLen keyUpdateAndByte 63 0 aesPerKey == 1 &&
  writableLen sizeMax 63 0 aesPerKey == (aesGcmRecordsMax - 1) * 63 &&
  writableLen (recOverhead + 1) 63 1 aesPerKey == 1 &&
  writableLen record 63 1 aesPerKey == 63 &&
  writableLen (record + keyUpdateAndByte - 1) 63 1 aesPerKey == 63 &&
  writableLen (record + keyUpdateAndByte) 63 1 aesPerKey == 64 &&
  writableLen sizeMax 63 1 aesPerKey == aesGcmRecordsMax * 63 &&
  writableLenInPlace recOverhead 512 sizeMax == 0 &&
  writableLenInPlace (recOverhead + 1) 512 sizeMax == 1 &&
  writableLenInPlace (512 + 2 * recOverhead + 1) 512 sizeMax == 513 &&
  writableLenInPlace 4096 0 sizeMax == 0 &&
  writableLenInPlace (2 * record) 63 aesPerKey == 126 &&
  writableLenInPlace sizeMax 63 aesPerKey == (aesGcmRecordsMax - 1) * 63 &&
  sealLenMaxInPlace (512 + 2 * recOverhead + 1) 512 sizeMax sizeMax == 513 &&
  sealLenMaxInPlace (keyUpdateRecordLen - 1) 512 sizeMax 0 == 0 &&
  sealLenMaxInPlace keyUpdateAndByte 512 sizeMax 0 == 1 &&
  sealLenMaxInPlace (keyUpdateAndByte - 1) 512 sizeMax 0 == 0 &&
  sealLenMaxInPlace (record + keyUpdateAndByte - 1) 63 aesPerKey 1 == 63 &&
  sealLenMaxInPlace (record + keyUpdateAndByte) 63 aesPerKey 1 == 64 &&
  sealLenMaxInPlace sizeMax 63 aesPerKey 1 == (aesGcmRecordsMax - 1) * 63

end Spec.TlsWrite
