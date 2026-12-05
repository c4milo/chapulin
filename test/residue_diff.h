// The differential residue check (docs/decisions.md 269). A row is one
// call that takes a secret. The check runs the call from the same code,
// with two secrets and the same public inputs, three times with each
// secret in turns, and copies the dead stack below its caller after each
// run. A byte that each run with one secret leaves the same, and that the
// two secrets leave different, depends on the secret, so a wipe missed
// it. The check needs no idea of the form a residue takes: a key's bytes,
// a hash's message schedule and a ladder's field elements are all bytes
// that differ.
//
// Five things are not residue, and the check sets them apart:
//
//   - a byte that differs between two runs with the same secret. The runs
//     enter the call through one function, but the harness's own
//     registers may differ between them, and the call's prologue writes
//     them to its frame. A byte can also change from one run to the next
//     for a cause the check cannot see, as on a macOS runner;
//   - a byte that belongs to the call's public output, which the row
//     declares: a window of four bytes around it occurs in the output of
//     each run, in either byte order;
//   - a byte that the harness writes itself. A first run with no call
//     copies them: a frame record of the paint's, or a probe that a
//     compiler writes into the frame of the copy after the call, as gcc's
//     -fstack-clash-protection does on arm64. A byte that holds the
//     harness's own value is not the call's;
//   - a byte of the caller's own frame. The top of the copy lies in the
//     dead frame of the function that made the call, and the check counts
//     the bytes below that frame alone. The function that takes the copy
//     writes there after the call: its prologue stores what it must, and
//     on macOS it calls ___chkstk_darwin, which stores two registers under
//     the stack pointer. A register holds what the call left in it, and
//     no wipe of the stack clears a register;
//   - a byte below the copy. The check paints the stack before each run
//     and fails a row whose call wrote within RESIDUE_DIFF_FLOOR bytes of
//     the copy's lowest byte, so the copy reaches under the call's deepest
//     frame.
//
// A row whose call is known to leave residue names why in known, or its
// call names why in residue_known, and the check reports its count and
// passes it. Which bytes a call leaves
// depends on the compiler and the target, so a mark says what a call may
// leave, and a build where it leaves none still passes. Every other row
// fails on one byte. tools/residue-cover.py requires a row, or a line of
// test/residue_exempt.txt, for each function of the headers it reads.
#ifndef CH_TEST_RESIDUE_DIFF_H
#define CH_TEST_RESIDUE_DIFF_H

#include <stddef.h>
#include <stdint.h>

// The bytes of dead stack each run copies: the lowest bytes of the frame
// of the call's caller, and the stack below it.
#define RESIDUE_DIFF_BYTES ((size_t)65536)
// A call that writes within this many bytes of the copy's lowest byte may
// have written below it, so the row fails.
#define RESIDUE_DIFF_FLOOR ((size_t)1024)
// The longest secret a row reads, and the longest public output.
#define RESIDUE_SECRET_MAX ((size_t)4096)
#define RESIDUE_OUTPUT_MAX ((size_t)8192)

typedef struct {
    // The function the row calls, as tools/residue-cover.py reads it.
    const char *name;
    // What the row's call does, in a few words, for the report.
    const char *what;
    // Makes the call: its secret is in residue_secret, and it writes its
    // public output to residue_output.
    void (*call)(void);
    // The bytes of residue_output the call writes and an observer sees.
    size_t output_len;
    // NULL, or why the call may still leave residue (docs/decisions.md
    // 269).
    const char *known;
    // 1 when the check must find residue: the canary's row alone, which
    // shows that the check finds a copy of a secret.
    int found;
} residue_row;

// The secret of the run, which the check writes before each run.
extern uint8_t residue_secret[RESIDUE_SECRET_MAX];
// The call's public output, which the check reads after each run.
extern uint8_t residue_output[RESIDUE_OUTPUT_MAX];
// Where a call writes an output that is a secret, which the check does not
// read and does not set apart.
extern uint8_t residue_secret_output[RESIDUE_OUTPUT_MAX];
// The ch_cfg.cpu value a host build's rows pass to the calls that take one.
extern uint32_t residue_cpu;
// A row's call writes why the path it ran may leave residue, where its
// mark holds on some paths alone, as a known mark does for the whole row.
// The check sets it to NULL before each row.
extern const char *residue_known;
// A row's call writes why it ran nothing under this value, as a host
// build's AES-GCM rows do for a value without CH_CPU_CONSTANT_TIME_AES. The
// check sets it to NULL before each row, and reports the row as skipped.
extern const char *residue_skipped;

// Runs each row and prints one line for each. Returns the rows that
// failed.
int residue_diff_run(const residue_row *rows, size_t count);

// Does nothing, in a source of its own, so a caller's compiler keeps the
// bytes at p that it hands over: the canary row's copy of its secret.
void residue_diff_escape(const uint8_t *p);

// Why this binary's copies hold no claim, or NULL where they hold one
// (test/stack_residue.c).
const char *residue_diff_unsearched(void);

// The tables of rows, one for each file of rows.
extern const residue_row residue_rows_canary[];
extern const size_t residue_rows_canary_count;
extern const residue_row residue_rows_hash[];
extern const size_t residue_rows_hash_count;
extern const residue_row residue_rows_aead[];
extern const size_t residue_rows_aead_count;
extern const residue_row residue_rows_kex[];
extern const size_t residue_rows_kex_count;

#endif
