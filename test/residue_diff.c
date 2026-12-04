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
// The bytes that differ, which a failed row prints at most.
#define RESIDUE_PRINT_MAX 16

uint8_t residue_secret[RESIDUE_SECRET_MAX];
uint8_t residue_output[RESIDUE_OUTPUT_MAX];
uint8_t residue_secret_output[RESIDUE_OUTPUT_MAX];
uint32_t residue_cpu;
const char *residue_known;
const char *residue_skipped;

static uint8_t secret_first[RESIDUE_SECRET_MAX];
static uint8_t secret_second[RESIDUE_SECRET_MAX];
static uint8_t snapshot[RESIDUE_DIFF_BYTES];
static uint8_t copy_first[RESIDUE_DIFF_BYTES];
static uint8_t copy_second[RESIDUE_DIFF_BYTES];
static uint8_t noise[RESIDUE_DIFF_BYTES];
static uint8_t output_first[RESIDUE_OUTPUT_MAX];
static uint8_t output_second[RESIDUE_OUTPUT_MAX];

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

// One run: the paint, the call, and the copy of the stack below this
// frame, where the call's frames lay.
static __attribute__((noinline)) void residue_trial(void (*call)(void)) {
    residue_paint();
    call();
    residue_snapshot();
}

static __attribute__((noinline)) void residue_keep(uint8_t *copy, uint8_t *output) {
    memcpy(copy, snapshot, RESIDUE_DIFF_BYTES);
    memcpy(output, residue_output, RESIDUE_OUTPUT_MAX);
}

// Two runs from the same code: the first with first's secret, the second
// with second's.
static __attribute__((noinline)) void residue_pair(void (*call)(void), const uint8_t *first,
                                                   const uint8_t *second) {
    residue_load(first);
    residue_trial(call);
    residue_keep(copy_first, output_first);
    residue_load(second);
    residue_trial(call);
    residue_keep(copy_second, output_second);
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

// How far below the top of the copy the lowest byte lies that the first
// run wrote, or 0 when it wrote none.
static size_t residue_depth(void) {
    for (size_t i = 0; i < RESIDUE_DIFF_BYTES; i++) {
        if (copy_first[i] != RESIDUE_PAINT) {
            return RESIDUE_DIFF_BYTES - i;
        }
    }
    return 0;
}

// The bytes that depend on the secret, after a pair with one secret and a
// pair with two.
static size_t residue_count(const residue_row *row, int print) {
    residue_pair(row->call, secret_first, secret_first);
    for (size_t i = 0; i < RESIDUE_DIFF_BYTES; i++) {
        noise[i] = copy_first[i] != copy_second[i];
    }
    residue_pair(row->call, secret_first, secret_second);
    size_t count = 0;
    for (size_t i = 0; i < RESIDUE_DIFF_BYTES; i++) {
        if (copy_first[i] == copy_second[i] || noise[i] ||
            residue_from_output(i, row->output_len)) {
            continue;
        }
        if (print && count < RESIDUE_PRINT_MAX) {
            (void)printf("      %zu bytes below the caller: %02x and %02x\n",
                         RESIDUE_DIFF_BYTES - i, copy_first[i], copy_second[i]);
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
    size_t depth = residue_depth();
    int deep = depth + RESIDUE_DIFF_FLOOR > RESIDUE_DIFF_BYTES;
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
