// The differential residue check's driver (test/residue_diff.h,
// docs/decisions.md 269).
#include "residue_diff.h"

#include <stdio.h>
#include <string.h>

// test/stack_residue.c, compiled as a source of its own.
void stack_residue_take(volatile uint8_t *below, size_t n, uint8_t *copy);
void stack_residue_fill(volatile uint8_t *below, size_t n, uint8_t value);
const char *stack_residue_unsearched(void);

#define RESIDUE_PAINT 0xa5
// residue_paint paints this many bytes below the copy as well, so the
// copy's lowest bytes are painted wherever a compiler puts each function's
// array in its frame.
#define RESIDUE_PAINT_MARGIN ((size_t)512)
// The bytes of a window that set an output's byte apart.
#define RESIDUE_WINDOW ((size_t)4)
// The runs with each secret, which alternate: a byte depends on the secret
// when every run with one secret leaves it the same, and the two secrets
// leave it different.
#define RESIDUE_RUNS 3
// The bytes that differ, which a failed row prints at most.
#define RESIDUE_PRINT_MAX 16
// residue_trial is the caller of each call. It writes this value over an
// array of this length in its own frame, so each copy shows where the
// caller's frame lies.
#define RESIDUE_CALLER 0x3c
#define RESIDUE_CALLER_BYTES ((size_t)256)
// The array's lowest bytes, which hold the value alone and name the array
// in a copy.
#define RESIDUE_CALLER_RUN ((size_t)64)
// The bytes of the secret that the array holds above them, as a canary: the
// check must leave them out, as it leaves out the caller's whole frame.
#define RESIDUE_CALLER_SECRET ((size_t)8)
// The array lies within this many bytes of the top of a copy.
#define RESIDUE_CALLER_SEARCH ((size_t)1024)

uint8_t residue_secret[RESIDUE_SECRET_MAX];
uint8_t residue_output[RESIDUE_OUTPUT_MAX];
uint8_t residue_secret_output[RESIDUE_OUTPUT_MAX];
uint32_t residue_cpu;
const char *residue_known;
const char *residue_skipped;

static uint8_t secret_first[RESIDUE_SECRET_MAX];
static uint8_t secret_second[RESIDUE_SECRET_MAX];
static uint8_t snapshot[RESIDUE_DIFF_BYTES];
static uint8_t harness[RESIDUE_DIFF_BYTES];
static uint8_t copy_first[RESIDUE_DIFF_BYTES];
static uint8_t copy_second[RESIDUE_DIFF_BYTES];
static uint8_t copy_later[RESIDUE_DIFF_BYTES];
static uint8_t unstable[RESIDUE_DIFF_BYTES];
static uint8_t output_first[RESIDUE_OUTPUT_MAX];
static uint8_t output_second[RESIDUE_OUTPUT_MAX];
static uint8_t output_later[RESIDUE_OUTPUT_MAX];
// The index in a copy of the lowest byte of residue_trial's array, which
// residue_runs finds: the call's frames lie below it. RESIDUE_DIFF_BYTES
// where the copy does not hold the array.
static size_t caller_line;

void residue_diff_escape(const uint8_t *p) {
    (void)p;
}

const char *residue_diff_unsearched(void) {
    return stack_residue_unsearched();
}

static __attribute__((noinline)) void residue_paint(void) {
    volatile uint8_t below[RESIDUE_DIFF_BYTES + RESIDUE_PAINT_MARGIN];
    stack_residue_fill(below, sizeof below, RESIDUE_PAINT);
}

static __attribute__((noinline)) void residue_snapshot(void) {
    volatile uint8_t below[RESIDUE_DIFF_BYTES];
    stack_residue_take(below, RESIDUE_DIFF_BYTES, snapshot);
}

// Writes the secret of the next run. The run reads it from
// residue_secret, whose address is the same in each run.
static __attribute__((noinline)) void residue_load(const uint8_t *secret) {
    memcpy(residue_secret, secret, RESIDUE_SECRET_MAX);
    memset(residue_output, 0, RESIDUE_OUTPUT_MAX);
    memset(residue_secret_output, 0, RESIDUE_OUTPUT_MAX);
}

// The caller of one run: the paint, then the call. Its frame holds an
// array of RESIDUE_CALLER, and the call's frames lie below that frame.
//
// residue_run takes the copy after this function returns, from the stack
// pointer it called this function with. So the top of the copy lies in
// this frame, and the copy holds each byte of the call's frames. What
// residue_snapshot's own prologue writes under its stack pointer lies in
// this frame too, above the array's lowest byte, and the check counts no
// byte there. On macOS that prologue calls ___chkstk_darwin, which stores
// two registers there, and a register holds what the call left in it
// (docs/decisions.md 269, as amended on 2026-12-05).
//
// RESIDUE_CALLER_SECRET bytes of the array hold the secret, so a check
// that counts this frame fails each row on every target.
static __attribute__((noinline)) void residue_trial(void (*call)(void)) {
    volatile uint8_t caller[RESIDUE_CALLER_BYTES];
    stack_residue_fill(caller, sizeof caller, RESIDUE_CALLER);
    for (size_t i = 0; i < RESIDUE_CALLER_SECRET; i++) {
        caller[RESIDUE_CALLER_RUN + i] = residue_secret[i];
    }
    residue_paint();
    if (call != NULL) {
        call();
    }
}

static __attribute__((noinline)) void residue_keep(uint8_t *copy, uint8_t *output) {
    memcpy(copy, snapshot, RESIDUE_DIFF_BYTES);
    memcpy(output, residue_output, RESIDUE_OUTPUT_MAX);
}

// One run of call with secret, which keeps its copy of the stack and its
// output. Every run enters from residue_runs, so each one's frames lie at
// the same depth. With no call, the run copies what the harness writes
// itself.
static __attribute__((noinline)) void residue_run(void (*call)(void), const uint8_t *secret,
                                                  uint8_t *copy, uint8_t *output) {
    residue_load(secret);
    residue_trial(call);
    residue_snapshot();
    residue_keep(copy, output);
}

// The index of the lowest byte of residue_trial's array in the copy of the
// run with no call, which ran with the first secret: RESIDUE_CALLER_RUN
// bytes of RESIDUE_CALLER and then the array's bytes of that secret, near
// the top. RESIDUE_DIFF_BYTES where the copy holds no such bytes.
static size_t residue_caller_line(void) {
    size_t held = RESIDUE_CALLER_RUN + RESIDUE_CALLER_SECRET;
    for (size_t i = RESIDUE_DIFF_BYTES - RESIDUE_CALLER_SEARCH; i + held <= RESIDUE_DIFF_BYTES;
         i++) {
        size_t run = 0;
        while (run < RESIDUE_CALLER_RUN && harness[i + run] == RESIDUE_CALLER) {
            run++;
        }
        if (run == RESIDUE_CALLER_RUN &&
            memcmp(&harness[i + run], secret_first, RESIDUE_CALLER_SECRET) == 0) {
            return i;
        }
    }
    return RESIDUE_DIFF_BYTES;
}

// Marks each byte of copy that a later run with the same secret left
// different.
static void residue_mark_unstable(const uint8_t *copy) {
    for (size_t i = 0; i < RESIDUE_DIFF_BYTES; i++) {
        unstable[i] |= (uint8_t)(copy[i] != copy_later[i]);
    }
}

// The runs of one row. The first has no call, and copies what the harness
// writes itself: a frame record of residue_paint's, or a probe that
// gcc's -fstack-clash-protection writes into residue_snapshot's frame on
// arm64, after the call. Then RESIDUE_RUNS runs with each secret, which
// alternate.
static __attribute__((noinline)) void residue_runs(void (*call)(void)) {
    residue_run(NULL, secret_first, harness, output_later);
    caller_line = residue_caller_line();
    memset(unstable, 0, sizeof unstable);
    residue_run(call, secret_first, copy_first, output_first);
    residue_run(call, secret_second, copy_second, output_second);
    for (size_t run = 1; run < RESIDUE_RUNS; run++) {
        residue_run(call, secret_first, copy_later, output_later);
        residue_mark_unstable(copy_first);
        residue_run(call, secret_second, copy_later, output_later);
        residue_mark_unstable(copy_second);
    }
}

// The two secrets: every byte of the second differs from the first's.
static void residue_secrets(void) {
    for (size_t i = 0; i < RESIDUE_SECRET_MAX; i++) {
        secret_first[i] = (uint8_t)(0x3b + 7 * i + (i >> 8));
        secret_second[i] = (uint8_t)(secret_first[i] ^ (0x5c + 2 * (i % 101) + 1));
    }
}

// Whether the RESIDUE_WINDOW bytes at window occur in output's first n
// bytes, in their order or in the reverse order.
static int residue_in_output(const uint8_t *window, const uint8_t *output, size_t n) {
    for (size_t at = 0; at + RESIDUE_WINDOW <= n; at++) {
        int same = 1;
        int reversed = 1;
        for (size_t k = 0; k < RESIDUE_WINDOW; k++) {
            same &= window[k] == output[at + k];
            reversed &= window[k] == output[at + RESIDUE_WINDOW - 1 - k];
        }
        if (same || reversed) {
            return 1;
        }
    }
    return 0;
}

// Whether byte i of both copies lies in a window that occurs in the
// output of its own run.
static int residue_from_output(size_t i, size_t output_len) {
    size_t start = i >= RESIDUE_WINDOW - 1 ? i - (RESIDUE_WINDOW - 1) : 0;
    for (size_t w = start; w <= i && w + RESIDUE_WINDOW <= RESIDUE_DIFF_BYTES; w++) {
        if (residue_in_output(&copy_first[w], output_first, output_len) &&
            residue_in_output(&copy_second[w], output_second, output_len)) {
            return 1;
        }
    }
    return 0;
}

// How far below the caller's array the lowest byte lies that the first
// run wrote, or 0 when it wrote none. A byte that holds what the harness
// writes there itself is not the call's.
static size_t residue_depth(void) {
    for (size_t i = 0; i < caller_line; i++) {
        if (copy_first[i] != RESIDUE_PAINT && copy_first[i] != harness[i]) {
            return caller_line - i;
        }
    }
    return 0;
}

// The bytes below the caller's array that depend on the secret: the same
// in every run with one secret, and different between the two secrets.
static size_t residue_count(const residue_row *row, int print) {
    residue_runs(row->call);
    size_t count = 0;
    for (size_t i = 0; i < caller_line; i++) {
        if (copy_first[i] == copy_second[i] || unstable[i] ||
            residue_from_output(i, row->output_len)) {
            continue;
        }
        if (print && count < RESIDUE_PRINT_MAX) {
            (void)printf("      %zu bytes below the caller: %02x and %02x\n", caller_line - i,
                         copy_first[i], copy_second[i]);
        }
        count++;
    }
    return count;
}

// Whether a row fails: a call that wrote too deep for the copy, a call
// that left residue no mark names, or the canary's call that left none.
static int residue_fails(const residue_row *row, const char *known, size_t count, int deep) {
    if (deep) {
        return 1;
    }
    if (row->found) {
        return count == 0;
    }
    return known == NULL && count != 0;
}

// One row: 0 when it holds, 1 when it fails.
static int residue_diff_row(const residue_row *row) {
    // A first run binds the call's symbols where a loader binds them
    // lazily, which would write to the stack in the first run alone.
    residue_known = NULL;
    residue_skipped = NULL;
    residue_load(secret_first);
    residue_trial(row->call);
    if (residue_skipped != NULL) {
        (void)printf("  skip %-24s (%s): %s\n", row->name, row->what, residue_skipped);
        return 0;
    }
    const char *known = row->known != NULL ? row->known : residue_known;
    size_t count = residue_count(row, 0);
    if (caller_line == RESIDUE_DIFF_BYTES) {
        (void)printf("  FAIL %-24s the copy does not hold the frame of the call's caller\n",
                     row->name);
        return 1;
    }
    size_t depth = residue_depth();
    int deep = depth + RESIDUE_DIFF_FLOOR > caller_line;
    int fails = residue_fails(row, known, count, deep);
    (void)printf("  %s %-24s %6zu bytes depend on the secret, %6zu deep  (%s)%s\n",
                 fails ? "FAIL" : "ok  ", row->name, count, depth, row->what,
                 known != NULL ? " [known]" : "");
    if (deep) {
        (void)printf("      the call wrote within %zu bytes of the copy's end: raise "
                     "RESIDUE_DIFF_BYTES\n",
                     RESIDUE_DIFF_FLOOR);
    }
    if (fails && row->found) {
        (void)printf("      the check found no copy of the secret that the call keeps\n");
    } else if (fails && count != 0) {
        (void)residue_count(row, 1);
    }
    return fails;
}

int residue_diff_run(const residue_row *rows, size_t count) {
    residue_secrets();
    int failures = 0;
    for (size_t i = 0; i < count; i++) {
        failures += residue_diff_row(&rows[i]);
    }
    return failures;
}
