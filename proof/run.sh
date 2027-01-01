#!/usr/bin/env bash
# Runs every CBMC harness through a budget-aware parallel pool. The
# proofs are independent, but each SAT instance can eat gigabytes, so a
# job is admitted by its memory weight against the machine's budget,
# plus a free core; unbounded parallelism would thrash the machine into
# being slower than sequential. The weight is the tier default (fast
# 2 GB; slow 6 GB, or 12 GB under the external solver) unless the launch
# line carries one sized from a measured peak. The biggest measured fast
# peak was handshake_parser at 9.9 GB, so its launch line carries
# fast:10 (its comment records a later 4.6 GB measurement); sha256,
# now in the slow tier, peaked at 6.5 GB and carries slow:7. Each proof checks
# memory safety (bounds, pointer validity), UB (signed overflow,
# undefined shifts, division), and the harness's explicit asserts, over
# all inputs within the documented bounds; --unwinding-assertions proves
# the loop bounds themselves.
#
# Results are cached by content: a harness whose inputs are byte-identical
# to its last VERIFICATION SUCCESSFUL run is skipped. The key hashes the
# cbmc version, the exact argv, and the preprocessed translation unit of
# the harness and every dependency source — cc -E resolves the include
# closure, so any header edit lands in the key and re-proves. Identical
# input, identical verdict; PROVE_NO_CACHE=1 forces a full re-run.
#
# Structure is layered, mlkem-native style: leaf modules (ct, buf,
# sha256, chacha20, poly1305, aead, x25519 field ops) are proven concrete;
# upper layers (hkdf, record, the handshake driver) are proven against
# contract-checking stubs of the layer below — every stub asserts
# pointer/size validity and havocs outputs, so nothing upper depends on
# crypto values. Most stubbed layers are proven in their own harnesses.
# docs/verification.md lists the sources no launched harness compiles,
# such as srv_flight.c under srv_accept; a stub of one of those asserts a
# contract that tests carry, and so does a stub that assumes more than its
# layer's harness proves (proof/handshake_harness.c says which).
#
# Every harness gets its full dependency closure on the command line — a
# missing body would make CBMC havoc the callee and the proof unsound, so
# results are rejected on "no body". Results are also rejected when cbmc
# warns that an --unwindset id names a loop or a function the goto model
# does not have: that entry bounds nothing, and the loop it was written
# for runs under the global --unwind instead
# (https://github.com/c4milo/chapulin/issues/136). `cbmc --show-loops`
# on a harness's command lists the ids it has. Loops that contain block
# functions get tight per-loop bounds; plain byte loops get the buffer
# bound.
#
# x25519 splits by check set and by shape: the mul harnesses run
# without the signed-overflow class (mul's 256 symbolic multiplies
# never converge under SAT with it) at one caller aliasing shape per
# formula, x25519_mul proves the overflow lemma for that arithmetic
# with full checks, and x25519_ops proves the linear ops whole with
# full checks. x25519_step and x25519_tail prove the ladder keeps its
# words inside the range those proofs assume, with mul's multiply
# replaced by the magnitude contract (proof/x25519_stubs.h) that
# x25519_mul discharges on the native multiply and x25519_mul_ct on
# the shipped decomposition. p256 and rsa split by check set the same way, and
# handshake_parser/eeparse split one parser per formula: SAT time grows
# super-linearly with formula size, so two small instances beat one big
# one by hours.
set -uo pipefail
# Every path below is relative to the repo root, and set -e is off, so a
# failed cd would run the proofs against the sources in the caller's
# directory instead.
cd "$(dirname "$0")/.." || exit 1

# Tier argument: "fast" (seconds-to-minutes; make check-slow runs it
# through the prove target, and CI runs that on every push to main but
# not on a pull request, so make check never runs a proof), "slow" (the
# SAT heavyweights, run by CI and before release), or "all" (default).
# A harness that takes more than about five minutes on the runner of the
# check workflow's prove job goes to the slow tier. An edit to a header
# most harnesses read, cfg.h for one, re-proves the whole fast tier, and
# on 2026-09-24 that took 91 minutes with nine such harnesses in it (353
# to 816 s each); they now run nightly, one job each.
TIER="${1:-all}"

CBMC="${CBMC:-cbmc}"

# SAT back end. kissat, when installed, replaces the built-in solver:
# measured on the largest parser formula it returned a verdict in 93
# minutes where the built-in solver had none after 131 — verdicts are
# solver-independent, only the search differs. PROVE_SOLVER=builtin
# forces the built-in solver. PROVE_SOLVER=smt2 routes through
# incremental z3 instead; measured a memory loss on this codebase (z3
# peaked near 22 GB on the aead proof because the bit-vector-heavy
# crypto bit-blasts inside the SMT solver too), kept as an escape hatch
# for a future arithmetic-heavy harness.
SOLVER_ARGS=()
case "${PROVE_SOLVER:-auto}" in
smt2)
    command -v z3 >/dev/null || { echo "PROVE_SOLVER=smt2 needs z3"; exit 1; }
    SOLVER_ARGS=(--incremental-smt2-solver "z3 -smt2 -in")
    ;;
builtin) ;;
*)
    if command -v kissat >/dev/null; then
        SOLVER_ARGS=(--external-sat-solver kissat)
    fi
    ;;
esac

# The slow tier's default weight is solver-dependent: the external-solver
# path materializes the whole formula before the DIMACS handoff and the
# heavyweights peak past 10 GB there (measured as cbmc-side OOMs on a
# 16 GB box), where the built-in incremental solver stays under 6.
SLOW_W=6
# Guarded copy: bash 3.2 errors on expanding an empty array under set -u,
# and SOLVER_ARGS is empty whenever the built-in solver is in use.
SLOW_SOLVER_ARGS=()
if [ ${#SOLVER_ARGS[@]} -gt 0 ]; then
    SLOW_SOLVER_ARGS=("${SOLVER_ARGS[@]}")
fi
if [ ${#SOLVER_ARGS[@]} -gt 0 ] && [ "${SOLVER_ARGS[0]}" = "--external-sat-solver" ]; then
    SLOW_W=12
fi

LOGDIR=proof/results
CACHEDIR=proof/.cache
mkdir -p "$LOGDIR" "$CACHEDIR"
BASE=(--bounds-check --pointer-check --pointer-overflow-check
      --undefined-shift-check --div-by-zero-check
      --unwinding-assertions --slice-formula)

# Admission budget: total memory minus headroom for the OS and whatever
# else is open, and two cores held back. Each solver also runs under a
# hard address-space cap: weight + 4 GB for fast jobs, + 10 for slow
# ones, floor 6 (Linux/CI,
# where OOM bites hardest; a no-op on macOS, which lacks ulimit -v) so an
# outlier dies as a clean FAILED instead of dragging the machine into
# swap. ulimit -v caps VIRTUAL address space, which runs well above
# resident size — size caps from measured peaks, not wishes: a 5.7 GB-RSS
# solve dies under a 6 GB VA cap. PROVE_JOBS still caps the number of
# concurrent jobs when set.
MEM_GB=8
if [ "$(uname)" = "Darwin" ]; then
    MEM_GB=$(($(sysctl -n hw.memsize) / 1073741824))
elif [ -r /proc/meminfo ]; then
    MEM_GB=$(awk '/MemAvailable/ {print int($2 / 1048576)}' /proc/meminfo)
fi
BUDGET_GB=$((MEM_GB - 6))
if [ "$BUDGET_GB" -lt 4 ]; then BUDGET_GB=4; fi
# The external solver is a big-box optimization: its slow-tier jobs
# weigh 12 GB, and a machine whose budget cannot admit that would
# serialize them at a weight it cannot honor. Fall back to the built-in
# solver for the slow tier there. The fast tier keeps the external
# solver either way: its wins live there — the ServerHello parser
# returns no verdict in 131 minutes built-in and under a minute with
# kissat — and its jobs never carry the slow tier's weight.
#
# PROVE_ONLY is the exception, and it is what CI runs: one harness per
# job. The weight decides only how many jobs share a machine, the
# launch loop admits a lone job whatever it weighs, and the
# address-space cap below is MEM_GB-1 either way. So the downgrade
# would cost kissat's hours and buy nothing.
if [ "$SLOW_W" -gt "$BUDGET_GB" ] && [ -z "${PROVE_ONLY:-}" ]; then
    echo "prove: budget ${BUDGET_GB} GB cannot admit ${SLOW_W} GB external-solver jobs; the slow tier uses the built-in solver"
    SLOW_SOLVER_ARGS=()
    SLOW_W=6
fi
CPU_CAP=$(($(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4) - 2))
if [ "$CPU_CAP" -lt 1 ]; then CPU_CAP=1; fi
if [ -n "${PROVE_JOBS:-}" ] && [ "$PROVE_JOBS" -lt "$CPU_CAP" ]; then
    CPU_CAP=$PROVE_JOBS
fi

HASHER="shasum -a 256"
command -v shasum >/dev/null || HASHER="sha256sum"

# Everything the verdict depends on, in one hash: the checker's version,
# the exact argv, and the preprocessed sources. -D__CPROVER__ keeps the
# include closure aligned with what cbmc itself reads.
cache_key() {
    {
        "$CBMC" --version 2>/dev/null
        printf '%s\n' "$@"
        # Launch-line defines (-DCH_PIN_ECDSA and friends) select code;
        # the preprocess must see them or an edit inside a gated block
        # would reuse another variant's cached proof. A launch line's
        # include directory, the -Itest that finds the rsa_ifma lane
        # model, goes in too: without it cc -E stops at that #include, and
        # an edit to the header it names would reuse the cached proof.
        local a defs=""
        for a in "$@"; do
            case "$a" in
            -D* | -I?*) defs="$defs $a" ;;
            esac
        done
        for a in "$@"; do
            # defs holds one -D or -I argument per flag, and the unquoted
            # expansion below passes each one to cc as its own argument.
            # shellcheck disable=SC2086
            case "$a" in
            *.c) cc -E -D__CPROVER__ $defs -I src -I include/chapulin -I . "$a" 2>/dev/null || true ;;
            esac
        done
    } | $HASHER | awk '{print $1}'
}

# Whether a finished job's log is a verdict this script may cache: cbmc
# exited 0 and printed VERIFICATION SUCCESSFUL, no callee lacked a body,
# and no unwindset id bounded a loop the model does not have. The report
# loop below prints why a log that fails this is not verified.
verified() { # rc log
    [ "$1" -eq 0 ] &&
        grep -q "VERIFICATION SUCCESSFUL" "$2" &&
        ! grep -q "no body for callee" "$2" &&
        ! grep -q "^loop identifier .* provided with unwindset" "$2"
}

# Live jobs as "pid:gb:name" entries in a plain string — macOS ships bash
# 3.2, where expanding an empty array under set -u is an error. A job is
# done once it has written its exit status to $LOGDIR/<name>.rc, whatever
# kill -0 says of its process id: once the job exits, the kernel may give
# that id to a new process, and kill -0 then answers for that process.
RUNNING=""
INFLIGHT_N=0
INFLIGHT_GB=0
inflight() {
    local live="" sum=0 n=0 e pid rest
    for e in $RUNNING; do
        pid=${e%%:*}
        rest=${e#*:}
        if [ ! -f "$LOGDIR/${rest#*:}.rc" ] && kill -0 "$pid" 2>/dev/null; then
            live="$live $e"
            sum=$((sum + ${rest%%:*}))
            n=$((n + 1))
        fi
    done
    RUNNING=$live
    INFLIGHT_N=$n
    INFLIGHT_GB=$sum
}

NJOBS=0
NCACHED=0
# launch <tier>[:<weight-gb>] <mode> <name> <unwind> <unwindset> [deps...]
# The optional weight overrides the tier default (fast 2, slow 6) for
# harnesses whose measured peak demands it; the address-space cap adds
# the tier's headroom on top.
launch() {
    local tier="$1"
    shift
    local w=""
    case "$tier" in
    *:*)
        w="${tier##*:}"
        tier="${tier%%:*}"
        ;;
    esac
    # A weight above the budget could never be admitted and the
    # launch loop would wait forever; clamp it and let the address-
    # space cap turn a genuinely oversized solve into a named FAILED.
    if [ -n "$w" ] && [ "$w" -gt "$BUDGET_GB" ]; then
        echo "prove: clamping $2 weight ${w} to the ${BUDGET_GB} GB budget"
        w=$BUDGET_GB
    fi
    if [ "$TIER" != "all" ] && [ "$TIER" != "$tier" ]; then
        return
    fi
    # PROVE_ONLY runs a single named harness. CI gives each slow proof
    # its own job this way, so one that never converges starves only
    # itself of the job's time budget instead of the whole tier.
    if [ -n "${PROVE_ONLY:-}" ] && [ "$PROVE_ONLY" != "$2" ]; then
        return
    fi
    if [ -z "$w" ]; then
        w=2
        if [ "$tier" = "slow" ]; then
            w=$SLOW_W
        fi
    fi
    local mode="$1" name="$2" unwind="$3" unwindset="$4"
    shift 4
    local flags=("${BASE[@]}" --signed-overflow-check)
    if [ "$mode" = "noovf" ]; then
        flags=("${BASE[@]}")
    fi
    # cfg.h demands a declared entropy pattern
    # (https://github.com/c4milo/chapulin/issues/41). Every harness either
    # defines ch_rand_bytes itself or never reaches randomness, so they all
    # declare extern, the same way the host binaries in the Makefile do.
    # -DCH_NATIVE_WIDEMUL, for the same reason the Makefile passes it to host
    # binaries: ct.h has no architecture allowlist, and proving the four 16x16
    # pieces inside every poly1305, x25519 and mlkem formula multiplies the
    # multiply count these solvers already struggle with. The composed proofs
    # therefore verify the single-multiply form. ctwidemul proves the two
    # forms compute the same function at 8-bit operands, the widest bound
    # whose formula converges, so those verdicts carry to a target that runs
    # the decomposition for operands inside that bound. x25519_mul_ct proves
    # the product bound the ladder proofs rest on directly on the
    # decomposition, at the full operand range
    # (https://github.com/c4milo/chapulin/issues/145). Both harnesses
    # override this with CH_CT_WIDEMUL, which ct.h lets win.
    # A host object's line, one that passes -DCH_CPU_RUNTIME, gets no
    # -DCH_NATIVE_WIDEMUL: ct.h refuses the pair, because a host object
    # takes the multiply's timing from ch_cfg.cpu (docs/decisions.md 89).
    # A file a host line compiles under its own names is on the
    # decomposition, as it is in that object. No host line's formula holds
    # a widening product: each stubs the AEAD or calls none.
    local widemul_def="-DCH_NATIVE_WIDEMUL" arg
    for arg in "$@"; do
        if [ "$arg" = "-DCH_CPU_RUNTIME" ]; then
            widemul_def=""
        fi
    done
    local args=("proof/${name}_harness.c" "$@" -DCH_RAND_EXTERN)
    if [ -n "$widemul_def" ]; then
        args+=("$widemul_def")
    fi
    args+=(-I src -I include/chapulin -I . --unwind "$unwind")
    # bash 3.2 errors on expanding an empty array under set -u, so each
    # arm checks its length before expanding, as the caller below does.
    local solver=()
    if [ "$tier" = "slow" ]; then
        if [ ${#SLOW_SOLVER_ARGS[@]} -gt 0 ]; then
            solver=("${SLOW_SOLVER_ARGS[@]}")
        fi
    elif [ ${#SOLVER_ARGS[@]} -gt 0 ]; then
        solver=("${SOLVER_ARGS[@]}")
    fi
    if [ ${#solver[@]} -gt 0 ]; then
        args+=("${solver[@]}")
    fi
    if [ -n "$unwindset" ]; then
        args+=(--unwindset "$unwindset")
    fi

    local key=""
    if [ "${PROVE_NO_CACHE:-0}" != 1 ]; then
        key=$(cache_key "${args[@]}" "${flags[@]}")
        if [ -n "$key" ] && [ -f "$CACHEDIR/$name-$key.ok" ]; then
            printf '%-14s cached (inputs unchanged since last success)\n' "$name"
            NCACHED=$((NCACHED + 1))
            return
        fi
    fi

    while :; do
        inflight
        if [ "$INFLIGHT_N" -eq 0 ]; then
            break # never deadlock: an oversized job runs alone
        fi
        if [ "$INFLIGHT_N" -lt "$CPU_CAP" ] && [ $((INFLIGHT_GB + w)) -le "$BUDGET_GB" ]; then
            break
        fi
        sleep 1
    done
    # Fast jobs get a tight cap sized from their measured peaks. Slow
    # jobs get weight + 10: cbmc's VIRTUAL footprint under the built-in
    # solver runs far past resident (measured on CI: the aead formula
    # died at a 10 GB VA cap in 43 s, and x25519 proved all 501
    # properties and then died in the final phase), and slow jobs run
    # close to serial anyway, so the OS's OOM handling is the real
    # backstop there.
    local headroom=4
    if [ "$tier" = "slow" ]; then headroom=10; fi
    local cap_gb=$((w + headroom))
    if [ "$cap_gb" -lt 6 ]; then cap_gb=6; fi
    # Never hand a solver more address space than the machine has:
    # past that line the OS kills the runner, not the job.
    if [ "$MEM_GB" -gt 2 ] && [ "$cap_gb" -gt $((MEM_GB - 1)) ]; then cap_gb=$((MEM_GB - 1)); fi
    # A status a previous run left would read as this job's.
    rm -f "$LOGDIR/$name.rc"
    (
        log="$LOGDIR/$name.log"
        ulimit -v $((cap_gb * 1024 * 1024)) 2>/dev/null || true
        t0=$SECONDS
        "$CBMC" "${args[@]}" "${flags[@]}" > "$log" 2>&1
        rc=$?
        echo "run.sh: wall $((SECONDS - t0))s" >> "$log"
        # The key is recorded as soon as the proof ends, not when the
        # report loop reaches it: a run the workflow's limit stops still
        # keeps every proof it finished.
        if [ -n "$key" ] && verified "$rc" "$log"; then
            rm -f "$CACHEDIR/$name-"*.ok
            : > "$CACHEDIR/$name-$key.ok"
        fi
        # The job's own exit status, which the report loop and inflight
        # read in place of what wait and kill -0 say of its process id.
        echo "$rc" > "$LOGDIR/$name.rc"
        exit $rc
    ) &
    NAMES[NJOBS]="$name"
    PIDS[NJOBS]=$!
    NJOBS=$((NJOBS + 1))
    RUNNING="$RUNNING $!:$w:$name"
}

# Shortest first: on CI the slow jobs run close to serial, and a run
# that hits the workflow timeout banks every finished proof — so the
# order decides how much a partial run saves. Re-dispatching the
# workflow finishes the remainder from the banked cache.
#
# Every line that links ct.c links proof/ct_wipe_stub.c beside it: the
# byte loop ct_wipe was before docs/decisions.md 91, with the contract of
# ct_wipe.c, which only the ct_wipe line reads. Where a comment below says
# ct.c is on a line because the code wipes, the stub is the ct_wipe the
# line links, and the ct_wipe.0 bounds count its iterations.
#
# hkdf_expand splits one function per formula: widening the domains to
# the contract bounds (info at the CH_ASSERT bound, output 96) stopped
# the combined formula converging in 1800 s. The info bound was a
# literal 64 and is HKDF_INFO_MAX now, 54 at the default label cap, so
# the harness proves the contract rather than a number above it.
# Measured apart (kissat), first at the old 64 and then at 54 on an
# arm64 development machine: expand 745 s / 2.2 GB, then 525 s / 2.1 GB
# over 283 properties; expand_label 747 s / 2.2 GB, then 549 s / 2.16 GB
# over 299. Re-measured after hash_len joined the signatures, with make
# check running beside them: expand 283 properties, 660 s wall and 631 s
# of CPU, 1.95 GB; expand_label 299, 668 s wall and 640 s of CPU, 1.98 GB.
launch slow full hkdf_expand 120 "hkdf_expand.0:5" --object-bits 11 src/ct.c proof/ct_wipe_stub.c
launch slow full hkdf_expand_label 120 "hkdf_expand.0:5" --object-bits 11 src/ct.c proof/ct_wipe_stub.c
# The SHA-384 arms of the two lines above, under CH_HASH_SHA384 with
# hash_len fixed at 48: output up to three 48-byte blocks, info up to the
# 70-byte HKDF_INFO_MAX that build declares, and the SHA-512 context
# stubs' 208-byte fill and wipe, which set the unwindset. Measured (arm64
# macOS, cbmc 6.11.0, kissat, PROVE_ONLY=<name> PROVE_NO_CACHE=1
# /usr/bin/time -l, slow tier, with make check running beside them):
# expand 348 properties, 1817 s wall and 1365 s of CPU, 3.50 GB peak;
# expand_label 364 properties, 1828 s wall and 1375 s of CPU, 3.61 GB.
launch slow full hkdf384_expand 130 "hkdf_expand.0:5,fill_nondet.0:209,ct_wipe.0:209" --object-bits 11 src/ct.c proof/ct_wipe_stub.c
launch slow full hkdf384_expand_label 130 "hkdf_expand.0:5,fill_nondet.0:209,ct_wipe.0:209" --object-bits 11 src/ct.c proof/ct_wipe_stub.c
# These three prove aead.c's framing against the contract stubs in
# proof/aead_stubs.h rather than compiling chacha20.c and poly1305.c into
# every formula. Concretely they returned no verdict in five hours a night;
# measured now: 3 s, 2 s and 2 s. What the stubs model, and what moved from
# proof to argument, is written at the top of that header
# (https://github.com/c4milo/chapulin/issues/56).
launch fast full aead 85 "fill_nondet.0:65" src/ct.c proof/ct_wipe_stub.c
launch fast full aead_overlap 85 "fill_nondet.0:65" src/ct.c proof/ct_wipe_stub.c
launch fast full aead_forge 85 "fill_nondet.0:65" src/ct.c proof/ct_wipe_stub.c
# aead_inplace has no launch line: its formula returned no verdict in an
# hour under kissat (3.8 GB and climbing), and an unconverged launch line
# proves nothing (docs/proofs.md). The harness is written and reviewed, so
# adding the line is the whole job once the formula converges.
launch slow:5 noovf x25519 65 "" src/ct.c proof/ct_wipe_stub.c
launch slow:5 noovf x25519_mul_alias_a 65 ""
launch slow:5 noovf x25519_mul_alias_b 65 ""
launch slow:5 noovf x25519_mul_inputs_alias 65 ""
launch slow:5 noovf x25519_sqr 65 ""
# The two drivers, over the record reader's contract: b7cf0f3 stubbed the
# reader and the formulas converge (https://github.com/c4milo/chapulin/issues/37).
# The nightlies of 2026-09-02 proved handshake_pin (1673 properties, 245 s
# and 274 s on two runs) and handshake_psk (1671 properties, 1743 s). A
# second handshake_psk run that evening failed at the runner's memory
# limit, 10 GB resident on a 16 GB machine
# (https://github.com/c4milo/chapulin/issues/140).
#
# ct_wipe.0 is 449: ch_handshake wipes the whole handshake_state, and
# sizeof(handshake_state) is 448 against a global unwind of 100. fill_nondet.0
# is 618: send_client_hello passes sizeof t->tx - REC_HDR, which is 617, and
# the ClientHello stub fills all of it. Both bounds were short or absent until
# https://github.com/c4milo/chapulin/issues/37 stubbed the record reader; the
# driver returned no verdict before that, so the unwinding assertions never
# ran. fill_buf_nondet.0 is 97: the record reader's stubs fill at most the
# 96-byte receive buffer, and both lengths they fill are symbolic to symbolic
# execution, so that loop unrolls to its bound on every message and needs a
# bound of its own (the harness says why).
#
# The psk harness sat at the nightly runner's memory limit
# (https://github.com/c4milo/chapulin/issues/140) because the ClientHello stub
# filled a symbolic n <= 617 bytes, 618 guarded array updates per call that the
# formula kept, and the reader's fills shared that 618 bound. Measured under
# this script's flags (kissat; /usr/bin/time -l plus a 1 s RSS sampler of cbmc
# and its kissat child, on a 10-core M1 Pro running other proofs), before and
# after: psk 1671 properties, 1462 s, cbmc 5.9 GB, kissat 5.9 GB, then 1683,
# 231 s, cbmc 1.6 GB, kissat 7.8 GB; pin 1673, 415 s, cbmc 5.9 GB, kissat
# 4.2 GB, then 1685, 55 s, cbmc 1.1 GB, kissat 2.2 GB. In the pinned
# ubuntu-24.04 container (cbmc 6.11.0, kissat 4.0.4, VmHWM from /proc) the
# psk harness now takes 191 s at cbmc 1.9 GB and kissat 3.7 GB, 5.6 GB
# together, where the runner measured 10 GB of cbmc alone. kissat's peak
# on this one formula has been 3.7, 5.7 and 7.8 GB across three solves,
# so the tier's 12 GB default weight stays.
# handshake_flight.c joins both lines because the flight handlers moved
# there out of handshake.c, which these harnesses still include whole.
# Re-measured under this script's flags with the handlers external
# (kissat, PROVE_NO_CACHE=1 /usr/bin/time -l, 10-core M1 Pro, one formula
# at a time): psk 1784 properties in 195 s at 3.78 GB resident, pin 1786
# in 48 s at 1.73 GB, where the numbers above read 1683 in 231 s and 1685
# in 55 s.
# The property counts move because the six wipes hsf_derive_handshake_secrets
# gained are six more objects to check.
# The drivers now take the Certificate fork from ch_tls.psk_selected, and
# the harness asserts what the session reports: a PSK session that
# connects has psk_selected set, and a pinned one never does
# (docs/decisions.md 55). Measured the same way on 2026-09-24, with other
# lanes' work on the machine: psk 1809 properties in 147 s at 5.94 GB, pin
# 1811 in 41 s at 3.69 GB, the peak being kissat's, which has varied as
# much between solves of one formula before. The psk assertion still holds
# with decline_psk's refusal removed, because a PSK configuration carries
# no pin and check_certificate_verify then verifies nothing, so no
# declined session connects either way; bin/unit's handler row is what
# catches that mutant (inv14-raw-accepts-declined-psk).
# The key schedule then took a hash length, the transcript became
# ch_transcript, and hsr_restart_transcript joined the stubbed record
# reader as a contract stub that transcript384 proves (docs/decisions.md
# 58). Measured the same way on 2026-09-24: psk 1808 properties in 179 s
# at 4.76 GB, pin 1810 in 41 s at 3.55 GB.
# The driver then checked that the ServerHello and the server Finished
# each end their record (INV-39), and hsr_check_record_end joined the
# stubbed reader as a stub of its contract, which answers both ways.
# Measured the same way on 2026-09-27: psk 1831 properties in 261 s at
# 4.29 GB, pin 1833 in 86 s at 2.40 GB.
# hsf_begin then drew through rand_draw, which calls the stubbed
# ch_rand_bytes under the proofs' RAND=extern (docs/decisions.md 77).
# Measured the same way the same day: psk 1831 properties in 149 s at
# 5.81 GB, pin 1833 in 54 s at 3.51 GB.
# ch_handshake then built the first ClientHello before run, refusing one
# the staging array cannot hold (docs/decisions.md 84), and a failed send
# took internal_error (docs/decisions.md 76). Measured through
# proof/prove-one.sh on 2026-09-30, at a load average between 30 and 45:
# psk 1861 properties in 206 s at 6.09 GB, pin 1863 in 123 s at 3.04 GB.
# With rand_draw writing zero to the bytes before the source runs
# (docs/decisions.md 141), through proof/prove-one.sh with PROVE_NO_CACHE=1
# on 2026-10-20 at a load average near 106: psk 1867 properties in 612 s at
# 2.37 GB, pin 1869 in 242 s at 2.98 GB.
# hsf_begin then checked each draw right after it, and PROFILE=cnsa2 took
# no x25519 draw (docs/decisions.md 151). Measured the same way on
# 2026-10-25 at a load average near 35: psk 1867 properties in 561 s at
# 2.43 GB, pin 1869 in 137 s at 1.28 GB.
# A raw client then held a slot of its own (docs/decisions.md 257). With
# its presenting flight in this formula, symbolic execution ran past 15
# minutes without an end. So hca_select answers 0 here, and hsf_present
# below proves that flight. Measured the same way on 2026-12-06, on 4
# x86-64 cores with hsf_present's proofs beside it: psk 2377 properties in
# 236 s at 3.25 GB, pin 2379 in 84 s at 2.39 GB.
launch slow full handshake_psk 100 "fill_nondet.0:618,fill_buf_nondet.0:97,ct_wipe.0:449" src/handshake_auth.c src/handshake_auth_content.c src/handshake_flight.c src/handshake_flight_last.c src/buf.c src/ct.c proof/ct_wipe_stub.c
launch slow full handshake_pin 100 "fill_nondet.0:618,fill_buf_nondet.0:97,ct_wipe.0:449" src/handshake_auth.c src/handshake_auth_content.c src/handshake_flight.c src/handshake_flight_last.c src/buf.c src/ct.c proof/ct_wipe_stub.c
# hsf_present: the last flight of a client that presents a chain, which
# the handshake harnesses leave out (docs/decisions.md 257). The TCP line
# proves hsf_present_records' records and the QUIC line hsf_present's
# writer, each over handshake_flight_last.c and the stubs the harness
# names. The fill bound is the stubs' certificate, 520 bytes, plus one: a
# flight longer than HSF_RECORD_PT, so a limit above it shows the clamp.
# The global unwind of 11 bounds records_put, which takes at most ten
# records at the least limit, 63. memcpy and ct_wipe are contract stubs
# in the harness: with the shipped copy or the wipe loop, symbolic
# execution followed o->send into records_put and did not end. Measured
# through proof/prove-one.sh with PROVE_NO_CACHE=1 on 2026-12-06, on 4
# x86-64 cores, cbmc 6.11.0 and kissat: hsf_present 556 properties in
# 141 s at 0.26 GB, hsf_present_quic 374 in 1 s at 0.03 GB.
launch fast full hsf_present 11 "fill_nondet.0:521" src/handshake_flight_last.c
launch fast full hsf_present_quic 5 "fill_nondet.0:521" -DCH_TRANSPORT_QUIC_NONBLOCKING src/handshake_flight_last.c
# ML-KEM's chained-product functions, one formula each; the inverse
# NTT is two half formulas, because the whole transform returns no
# verdict in 900 s (the mlkem comment below states the split). Measured
# on 2026-12-19 on x86-64 Linux (PROVE_ONLY, PROVE_NO_CACHE=1, cbmc
# 6.11.0, kissat, cbmc and the solver together, two or three proofs at a
# time on 4 cores): mlkem_ntt 836 properties, 384 s, 4.9 GB;
# mlkem_basemul 888, 369 s, 5.4 GB; mlkem_basemul_first 888, 123 s,
# 4.2 GB. Each row term reads b1·zeta from b's cache, where it formed
# the product, and the two proofs took 1,995 s and 533 s before the
# cache (docs/decisions.md 344 and 345). The
# butterflies of each transform prove once for each twiddle factor, the
# NTT's in four parts, since one formula's time grows faster than its
# butterflies (docs/decisions.md 345). Measured on 2026-12-19 the same way,
# with --conversion-check: mlkem_ntt_layers 937, 288 s, 0.19 GB;
# mlkem_ntt_layer5 937, 556 s, 0.20 GB; mlkem_ntt_layer6_low 937, 1,311 s,
# 0.21 GB; mlkem_ntt_layer6_high 937, 1,309 s, 0.20 GB; mlkem_invntt_layers
# 938, 1,062 s, 0.77 GB. Each weight is its peak, rounded up to 1 GB.
launch slow:6 full mlkem_ntt 260 ""
launch slow:4 full mlkem_invntt_low 260 ""
launch slow:4 full mlkem_invntt_high 260 ""
launch slow:6 full mlkem_basemul 260 ""
launch slow:5 full mlkem_basemul_first 260 ""
launch slow:1 full mlkem_ntt_layers 260 "" --conversion-check
launch slow:1 full mlkem_ntt_layer5 260 "" --conversion-check
launch slow:1 full mlkem_ntt_layer6_low 260 "" --conversion-check
launch slow:1 full mlkem_ntt_layer6_high 260 "" --conversion-check
launch slow:1 full mlkem_invntt_layers 260 "" --conversion-check
# Measured kissat-path peaks (macOS /usr/bin/time -l, RSS): handshake_parser
# 9.9 GB when its weight was set (4aa2eb7), sha256 5.7 GB — both above
# the default weight and cap. handshake_parser's unwindset carried
# main.0:600 from the first version of its harness, whose main looped;
# c8e3c79 removed the last of those loops and kept the entry. The
# model's loops are fill_nondet.0, hsp_parse_server_hello.0 and
# memcmp.0 (`cbmc --show-loops`), so the entry bounded nothing and is
# gone (https://github.com/c4milo/chapulin/issues/136). Measured without
# it: 663 properties, 58 s, 4.6 GB, and 656 properties, 63 s, 4.0 GB
# once the EncryptedExtensions parser left handshake_parser.c for
# handshake_parser_ee.c. The weight stays at 10: the address-space cap
# it sizes applies on Linux only, where this formula was not
# re-measured.
launch fast:10 full handshake_parser 260 "hsp_parse_server_hello.0:66" src/handshake_parser.c src/buf.c
# The same harness in the client that offers both cipher suites
# (docs/decisions.md entry 45): cipher_suite may carry AES-128-GCM there,
# and the harness asserts an accepted message carries one of the two
# offered suites. -DCH_CPU_RUNTIME, the host object that carries the
# suite, answers ct.h's refusal of the suite define; the parser runs no
# cipher, so no AES source is compiled. Measured (cbmc 6.11.0, kissat, PROVE_NO_CACHE=1 /usr/bin/time -l
# over this script, a spec build running beside it): 761 properties, 76 s,
# 4.5 GB peak, the parent's shape, and 675 properties, 65 s, 4.1 GB once
# the EncryptedExtensions parser left handshake_parser.c. The same
# formula with an assert that no accepted message carries AES-128-GCM
# fails it (1 of 762), so that arm is reached. -DCH_TRUST_WEBPKI now
# compiles the two-group key_share arms too, the x25519 share and the
# hybrid one (docs/decisions.md entry 53), and the formula grew to 719
# properties, 128 s, 5.1 GB peak (the same command, nothing beside it).
# With TLS_AES_256_GCM_SHA384 as a third offered suite (docs/decisions.md
# entry 58): 719 properties, 93 s, 4.45 GB peak.
# In the host object (-DCH_CPU_RUNTIME, docs/decisions.md 89), which gets no
# -DCH_NATIVE_WIDEMUL, measured the same way on 2026-10-03
# (PROVE_ONLY=handshake_parser_suite PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro):
# 743 properties, 128 s, 6.13 GB peak.
launch fast:10 full handshake_parser_suite 260 "hsp_parse_server_hello.0:66" src/handshake_parser.c src/buf.c -DCH_SUITE_AES_GCM -DCH_TRUST_WEBPKI -DCH_CPU_RUNTIME
launch fast full eeparse 260 "hsp_parse_encrypted_exts.0:66" src/handshake_parser_ee.c src/buf.c
launch fast full certparse 260 "" src/handshake_parser.c src/buf.c
# certrequest bounds the parser's extension walk at 18: its 64-byte body
# holds at most 16 extensions of 4 bytes. It bounds the walk of the scheme
# list at 29: one signature_algorithms in that body holds at most 27
# schemes. Measured through proof/prove-one.sh with PROVE_NO_CACHE=1 on
# 2026-12-02, on 4 x86-64 cores.
launch fast full certrequest 70 "find_signature_algorithms.0:18,read_signature_algorithms.0:29" src/handshake_parser.c src/buf.c
# The same parser in PROFILE=cnsa2's raw-mldsa client, whose list walk
# also reports mldsa87. Measured the same way on 2026-12-06: 598
# properties, 68 s, 0.32 GB.
launch fast full certrequest_mldsa 70 "find_signature_algorithms.0:18,read_signature_algorithms.0:29" src/handshake_parser.c src/buf.c -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM -DCH_AES_EXTERN -DCH_AES_EXTERN_CONSTANT_TIME
# The eeparse lines compile handshake_parser_ee.c, which holds the
# EncryptedExtensions parser alone; the certparse, certverify and
# handshake_parser lines compile handshake_parser.c, which holds the
# other three parsers.
#
# The TRUST=webpki arms of the same two parsers, at the same 256-byte
# bound: EncryptedExtensions admitting one empty server_name
# acknowledgement when the ClientHello sent server_name and one
# server_certificate_type from the certificate types it offered, and
# writing decode_error for either one of the wrong length, and
# CertificateVerify admitting three schemes, with certparse_webpki
# asserting that an accepted scheme is one of them (the assertion fails
# when one of the three is struck from it, so it is reached). Both
# eeparse harnesses assert the alert contract: the parser keeps the seed
# or writes unsupported_extension, and the webpki arm may also write
# decode_error and illegal_parameter. eeparse_webpki draws whether
# server_name was sent and the certificate type offer over every value,
# and asserts that an accepted certificate type is the caller's seed or
# one the offer holds; with the offer check replaced by a check against
# both types this client knows, the formula fails that assertion (1 of
# 544), so it is reached. It drives the block with an empty ALPN offer,
# the shape a caller that skips ALPN configures, and asserts that the
# parser then reports no selection; eeparse_alpn below proves the arm
# that reads an offered protocol. -DCH_TRUST_WEBPKI is on the launch
# line because handshake_parser_ee.c is its own translation unit.
# Measured (cbmc 6.11.0, kissat, PROVE_NO_CACHE=1 /usr/bin/time -l over
# this script, one harness at a time): eeparse_webpki 550 properties,
# 132 s and 128 s over two runs, peaking at 2.6 GB and 5.9 GB, which its
# weight records. The ALPN and certificate type arms sit inside the
# per-extension read, so their formulas ride along on every extension,
# and the certificate type arm took the time up from 61 s. eeparse 378
# properties, 34 s, 2.1 GB, inside the fast tier's default weight;
# certparse 525 properties, 0.7 s, 36 MB; certparse_webpki 532
# properties, 0.6 s, 36 MB.
launch fast:6 full eeparse_webpki 260 "hsp_parse_encrypted_exts.0:66" -DCH_TRUST_WEBPKI src/handshake_parser_ee.c src/buf.c
# eeparse_alpn: the ALPN arm (RFC 7301 §3.2) at the offer bound
# ch_connect admits — CH_ALPN_MAX names of up to CH_ALPN_NAME_MAX bytes,
# every byte and every length symbolic — over any extension body up to
# 40 bytes. It asserts the selection contract on top of memory safety:
# an accepted body names a protocol the offer holds, a refused one
# leaves the caller's CH_ALPN_NONE, and the alert is the seed or one of
# the arm's two. It reaches the static parse_alpn by including
# handshake_parser_ee.c, so buf.c is its whole dependency line. Driving the
# same offer through the whole EncryptedExtensions loop instead
# multiplies the two bounds: at a 256-byte message that formula reached
# the SAT solver after 21 minutes with no verdict, and at 48 bytes it
# verified once at 14.7 GB and then lost its solver to the machine's
# memory. Measured (cbmc 6.11.0, kissat, PROVE_NO_CACHE=1
# /usr/bin/time -l over this script): 616 properties, 4 s, 414 MB, and
# 552 properties, 5 s, 377 MB once it included handshake_parser_ee.c
# rather than handshake_parser.c.
launch fast full eeparse_alpn 260 "parse_alpn.0:9,memcmp.0:33" -DCH_TRUST_WEBPKI src/buf.c
launch fast full certparse_webpki 260 "" -DCH_TRUST_WEBPKI src/handshake_parser.c src/buf.c
# certverify_webpki: the arm that reads what certparse_webpki parsed.
# The scheme must be the one the leaf key's family can produce, and only
# the P-384 scheme's signed content takes SHA-384. Both rules run over
# every scheme value and every leaf key byte, which the vectors in
# test/webpki_auth_vectors.h sample at three families. The record
# reader, the hashes and the three verifiers are stubs the harness
# defines; handshake_record, sha256, sha512 and the three verifier
# harnesses prove them. Measured (cbmc 6.11.0, kissat, PROVE_NO_CACHE=1
# /usr/bin/time -l over this script, one harness at a time): 766
# properties, 3.4 s, 44 MB, well inside the fast tier's default weight.
# main never reaches the SPKI pin half of hsa_server_auth, so the log
# names no callee without a body for webpki_verify_raw_key,
# webpki_verify_leaf_pin or webpki_path_pinned; webpki_pin and
# webpki_leaf_pin prove them. Re-measured when webpki_server_key took the
# leaf pin call: 802 properties, 1.6 s, 45 MB.
# Each of the three inv14-webpki-certificate-verify violations fails a
# named assertion here as well as bin/webpki_auth_test.
launch fast full certverify_webpki 260 "fill_nondet.0:513" -DCH_TRUST_WEBPKI src/handshake_parser.c src/buf.c
# The three calls a server checks a client's CertificateVerify with
# (docs/decisions.md 257), which exist in a build with a server role
# beside TRUST=webpki: certverify_webpki's stubs, and the part of its
# harness that drives the three over every key family byte.
# Measured on 2026-12-01 through proof/prove-one.sh with PROVE_NO_CACHE=1, on 4 x86-64 cores
# (cbmc 6.11.0, kissat): 857 properties, 1 s.
launch fast full certverify_client 260 "fill_nondet.0:513" -DCH_TRUST_WEBPKI -DCH_ROLE_SERVER -DCH_ROLE_BOTH src/handshake_parser.c src/buf.c
# webpki_ticket: the resumption rule of a TRUST=webpki client
# (webpki_ticket.h), at a hostname of up to CH_HOSTNAME_MAX bytes and up
# to 12 anchors, over every PSK field NULL or set. No cap bounds the
# anchor count since docs/decisions.md 131. The hash reads each anchor
# the same way, so 12 stand for any count. buf.c,
# ct.c and hkdf.c are real; SHA-256 is the contract stub in harness.h,
# which the harness comment prices. The unwindset bounds the hostname
# loop at 254, the anchor loop at 13 and the pin loop at 5, because symex
# cannot read those bounds from the harness's assumptions; loop 0 is
# CH_ASSERT's do-while. ct_wipe clears hkdf.c's 112-byte SHA-256
# context. Measured (cbmc 6.11.0, kissat, PROVE_NO_CACHE=1
# /usr/bin/time -l over this script): 942 properties, 9 s, 149 MB. The
# same formula with its verdict assertion narrowed to an unset config
# fails, so the formula reaches the ticket path. With the harness's own
# bound in place of the cap, on 2026-10-13: 948 properties, 8 s,
# 0.15 GB. On 2026-10-14, with the cpu argument (docs/decisions.md 132):
# 954 properties, 8 s, 0.15 GB.
launch fast full webpki_ticket 66 "fill_nondet.0:254,webpki_ticket_config_hash.1:254,webpki_ticket_config_hash.2:13,webpki_ticket_config_hash.3:5,ct_wipe.0:113" --object-bits 10 -DCH_TRUST_WEBPKI src/buf.c src/ct.c proof/ct_wipe_stub.c src/hkdf.c
# webpki_ticket_host: the same harness in a host object (-DCH_CPU_RUNTIME),
# over any 32-bit ch_cfg.cpu. The stubs of the calls on the SHA-256
# instructions run the portable calls and assert the bit. main asserts
# that a ticket check under the bit ran them (docs/decisions.md 132). The
# unwindset is webpki_ticket's: the host arm adds no loop.
# Measured on 2026-10-14 (cbmc 6.11.0, kissat,
# PROVE_ONLY=webpki_ticket_host PROVE_NO_CACHE=1 /usr/bin/time -l, M1
# Pro): 970 properties, 14 s, 0.25 GB. inv16-webpki-ticket-final-on-portable
# fails it.
launch fast full webpki_ticket_host 66 "fill_nondet.0:254,webpki_ticket_config_hash.1:254,webpki_ticket_config_hash.2:13,webpki_ticket_config_hash.3:5,ct_wipe.0:113" --object-bits 10 -DCH_TRUST_WEBPKI -DCH_CPU_RUNTIME src/buf.c src/ct.c proof/ct_wipe_stub.c src/hkdf.c
# sha256_update and sha256_final call their bodies and then wipe
# SHA256_BELOW_LEN bytes, 768, through sha256_wipe_frame
# (docs/decisions.md 268), in chacha20's form: CBMC reads the volatile
# pointer as the value it was initialized with, and the stub's loop proves
# that the wipe writes inside sha256_wipe_frame's array. The loops of the
# two bodies keep the bounds the entries' loops had. Measured on
# 2026-12-04 (x86-64 Linux, cbmc 6.11.0, kissat, PROVE_NO_CACHE=1
# /usr/bin/time -v proof/prove-one.sh sha256): 555 properties, 362 s,
# 6.5 GB, above the 5.7 GB the weight of 6 was sized from, so it is 7.
# ct_wipe.0 counts the stub's loop over SHA256_BELOW_LEN, which
# docs/decisions.md 272 raised to 768. Measured again on 2026-12-08 the
# same way: 555 properties, 401 s, 6.5 GB.
launch slow:7 full sha256 3 "fill_nondet.0:97,sha256_update_body.0:66,sha256_update_body.1:3,sha256_update_body.2:66,sha256_final_body.0:65,sha256_final_body.1:9,sha256_final_body.2:9,compress.0:17,compress.1:49,compress.2:65,ct_wipe.0:769" proof/ct_wipe_stub.c
# SHA-512 splits as ML-KEM does: the framing over a stubbed compression,
# and the compression alone. One formula carrying both hashes and the
# real compression returned no verdict in 43 min at a 12.9 GB peak; the
# sha512 path alone with the real compression verified in 1308 s at
# 15.3 GB, above the nightly runner's memory. The compression's cost was
# never its own: over any state and block it proves in under a second.
# The framing harness — both hashes, the compression stubbed — first
# closed in seven hours at 10.2 GB with sha256.c's padding idiom, which
# routes each pad byte through update; written flat into the pending
# block (sha512.c's finalize) it closes in nine minutes. Measured after
# the split (cbmc 6.11.0, kissat, /usr/bin/time -l): sha512_compress
# 0.5 s / 24 MB, 259 properties; sha512 536 s / 2.0 GB, 417 properties.
launch fast full sha512_compress 3 "main.0:9,fill_nondet.0:129,sha512_compress.0:17,sha512_compress.1:65,sha512_compress.2:81,load_be64.0:9"
# A device object's five calls that hash call their bodies and then wipe
# SHA512_BELOW_LEN bytes, 1,024, through sha512_wipe_frame
# (docs/decisions.md 270), in sha256.c's form: the stub's loop proves that
# the wipe writes inside sha512_wipe_frame's array. The two bodies' loops
# keep the bounds the entries' loops had. Measured on 2026-12-04 (x86-64
# Linux, cbmc 6.11.0, kissat, PROVE_NO_CACHE=1 /usr/bin/time -v
# proof/prove-one.sh sha512): 416 properties, 759 s, 0.83 GB.
launch slow:3 full sha512 3 "fill_nondet.0:193,sha512_update_body.0:130,sha512_update_body.1:3,sha512_update_body.2:130,sha512_final_body.0:9,sha512_compress.0:9,store_be64.0:9,finalize.0:130,finalize.1:130,ct_wipe.0:1025" proof/ct_wipe_stub.c
# SHA-512 as a host object runs it (docs/decisions.md 127): sha512.c's
# first arm over sha512_compress_blocks.c, which the lines above do not
# compile. It splits the same way, the framing over a stubbed compression
# and the compression alone, and the compression's value splits once
# more, because the whole function against sha512_compress in one formula
# returned no verdict in nine minutes at 1.4 GB.
# sha512_compress_blocks runs the function over any state and zero, one
# and two blocks, each on an array of exactly that many, for its memory
# accesses. sha512_compress_blocks_steps proves four of its steps
# against FIPS 180-4's own forms over every input: the four sigma
# functions, Ch and Maj, the ring's next word at each of sixteen indices
# and eight renamed rounds. sha512_compress_blocks_advancing proves a
# fifth, eight rounds that each replace a ring word first, at both
# indices the file calls it with. No line here proves a value of the load
# of a block's words or of the sum that ends a block: tests hold those
# two and the order of the calls. sha512_host runs the first arm's
# framing: an update from any context over an input of up to 320 bytes,
# both finals from any context, and both whole-message calls, with the
# compression a contract that sha512_compress_blocks discharges. A first
# shape of it, one message in two chunks on a stack array, passed 6 GB
# with no verdict; a heap input of exactly its length and a fresh context
# for each call took the formula from 14.0 to 7.7 million clauses.
# The loop bounds: havoc_state's eight words, fill_nondet's two blocks,
# the compression's four passes of sixteen rounds and two blocks, the
# steps' eight and sixteen words, and in sha512_host the context's eight
# words and its 128-byte block, the stub's eight words, the digest's
# eight, and the 512 bytes ct_wipe clears below a compression call, which
# also bounds the 208 of a context.
# Measured (cbmc 6.11.0, kissat, PROVE_NO_CACHE=1 through this script on
# an M1 Pro at a load average of 10 to 40): sha512_compress_blocks 1563
# properties, 4 s, 82 MB; sha512_compress_blocks_steps 1946 properties,
# 44 s, 271 MB; sha512_compress_blocks_advancing 1940 properties, 30 s,
# 424 MB; sha512_host 589 properties, 41 to 72 s and a 2.6 to 3.0 GB
# peak over its runs, which is why its weight is 4.
launch fast full sha512_compress_blocks 2 "havoc_state.0:9,fill_nondet.0:257,sha512_compress_blocks.0:5,sha512_compress_blocks.1:3" -DCH_CPU_RUNTIME
launch fast full sha512_compress_blocks_steps 2 "prove_next_word.0:17,prove_eight_rounds.0:9,prove_eight_rounds.1:9" -DCH_CPU_RUNTIME
launch fast full sha512_compress_blocks_advancing 2 "main.0:9,main.1:17,main.2:9,main.3:17" -DCH_CPU_RUNTIME
launch fast:4 full sha512_host 2 "havoc_context.0:9,fill_nondet.0:129,ct_wipe.0:513,sha512_compress_blocks.0:9,store_digest.0:9" proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
# sha3.c moves bytes between a message and the lanes in block_xor and
# block_bytes, three loops each: bytes up to a lane's first byte (at most
# 7), whole lanes (a block's 21 at most, 4 in sha3_stream's 32-byte
# pieces), and the bytes that do not fill a lane (at most 7).
# absorb_whole_blocks.0 and squeeze.0 are the loops that hold a
# permutation, so their bounds are the number of copies of it a formula
# carries. Every loop here has a bound, because a loop left at the
# default unwinding of 26 is 26 copies of its body (docs/proofs.md).
# sha3_round holds the round and the 24 of them to
# proof/sha3_reference.h, whose shift register runs 167 steps at most.
# sha3_round also holds sha3_inverted_lanes.h's round and its 24 rounds
# (docs/decisions.md 195 and 216), and the ANDN form's round and its 24
# rounds (docs/decisions.md 217), and the deferred form's round and its
# 24 rounds (docs/decisions.md 323). The plain and the deferred
# permutations' loops take 25, and the loop of two rounds of each of the
# two other forms takes 13: it runs 12 times and leaves at its end test
# (docs/decisions.md 218).
# The harnesses compile the object that runs keccak_f1600_plain, so the
# entries that run the permutation wipe SHA3_BELOW_LEN, 1,024 bytes, of
# the stack below their bodies (docs/decisions.md 219), and ct_wipe.0
# takes 1,025 in sha3 and sha3_stream: the stub's loop runs once a byte.
# Measured (cbmc 6.11.0, kissat, /usr/bin/time -l, user time on an M1
# Pro at a load average of 5 to 12):
#   sha3          3,625 properties, 120 s, 2.4 GB
#   sha3_stream   3,663 properties,  99 s, 2.0 GB
#   sha3_round    6,317 properties,  47 s, 1.0 GB
launch fast:4 full sha3 26 "keccak_f1600_plain.0:25,keccak_rounds_inverted.0:13,keccak_rounds_andn.0:13,block_xor.0:8,block_xor.1:22,block_xor.2:8,block_bytes.0:8,block_bytes.1:22,block_bytes.2:8,absorb_whole_blocks.0:3,squeeze.0:3,shake_init.0:26,ct_wipe.0:1025,fill_nondet.0:202" src/ct.c proof/ct_wipe_stub.c
launch fast:3 full sha3_stream 26 "keccak_f1600_plain.0:25,keccak_rounds_inverted.0:13,keccak_rounds_andn.0:13,block_xor.0:8,block_xor.1:5,block_xor.2:8,block_bytes.0:8,block_bytes.1:5,block_bytes.2:8,absorb_whole_blocks.0:1,squeeze.0:2,fill_context.0:26,fill_nondet.0:33,ct_wipe.0:1025" src/ct.c proof/ct_wipe_stub.c
launch fast full sha3_round 26 "keccak_f1600_plain.0:25,keccak_rounds_inverted.0:13,keccak_rounds_andn.0:13,keccak_f1600_deferred.0:25,reference_f1600.0:25,reference_theta.0:6,reference_theta.1:6,reference_theta.2:6,reference_rho.0:25,reference_pi.0:6,reference_pi.1:6,reference_chi.0:6,reference_chi.1:6,reference_rc.0:9,reference_rc.1:256,reference_round_constant.0:8,ct_wipe.0:201,main.0:26,main.1:26,main.2:26,main.3:25,main.4:26" src/ct.c proof/ct_wipe_stub.c
# ML-KEM splits six ways: the KEM layer over contract stubs of the
# polynomial layer; the polynomial layer minus its chained-product
# functions; and one slow formula each for the NTT, the two halves of
# the inverse NTT, and the base multiplication, whose signed-overflow
# proofs over full-range coefficients are the SAT-hard part. SAT cost
# grows with the multiply count in one formula, so the split follows
# the multiplies — and every formula keeps the checks on, no noovf
# mode. Measured on 2026-12-19 on x86-64 Linux, as the slow lines above:
# the invntt halves 836 properties each, 96 s at 2.8 GB and 98 s at
# 2.9 GB, and mlkem 707, 50 s, 4.8 GB. On 2026-12-18 mlkem took 677, 45 s
# and 4.2 GB, and the 578 of commit 800d6bc2 36 s and 1.8 GB. The stubs'
# bounds at a free index cost that memory, and each transform's domain at
# each call 0.6 GB more (docs/decisions.md 344 and 345). With the stub of
# b's cache mlkem proves 768 properties in 45 s at 5.0 GB. The weight is the
# peak. The largest wipe is the 2,048 bytes below the frames of
# mlk_pke_keygen and mlk_pke_encrypt (docs/decisions.md 372 and 374).
launch fast:6 full mlkem 385 "fill_nondet.0:2401,ct_wipe.0:2049,ct_memeq.0:1089,mlk_matvec_row.0:5,mlk_dot_ek.0:5,mlk_pke_keygen.0:5,mlk_pke_keygen.1:5,mlk_pke_encrypt.0:5,mlk_pke_encrypt.1:5,mlk_pke_decrypt.0:5" src/ct.c proof/ct_wipe_stub.c
# mlk_sample_stream.0 is the loop over the stream's chunks, which moved there from
# mlk_sample_ntt (docs/decisions.md 361). Measured on 2026-12-19 on x86-64 Linux, as the
# slow lines above: mlkem_poly 1,015 properties, 130 s, 3.5 GB; mlkem_poly_1024 1,201,
# 209 s, 3.6 GB; mlkem_poly_two_ranks 1,499, 138 s, 4.0 GB; mlkem_sums_reduce 850, 207 s,
# 1.8 GB; mlkem_sample_bound 921, 4 s, 0.1 GB (docs/decisions.md 345). The mlkem_poly
# of commit 800d6bc2, 1,088 properties, took 93 s and 3.4 GB. mlkem_mulcache, with
# --conversion-check, proved 973 properties in 135 s at 0.6 GB (docs/decisions.md 344).
launch fast:4 full mlkem_poly 260 "mlk_sample_stream.0:65,mlk_sample_groups.0:9,fill_nondet.0:1537,ct_wipe.0:225" src/ct.c proof/ct_wipe_stub.c
launch fast full mlkem_sums_reduce 260 ""
launch fast full mlkem_mulcache 260 "" --conversion-check
launch fast full mlkem_sample_bound 260 ""
# The same two formulas at ML-KEM-1024 (docs/decisions.md 150), whose
# object holds K = 4, du = 11 and dv = 5. The NTT, its inverse and the
# base multiplication read one polynomial, so their four harnesses cover
# both sets. mlkem_1024's bounds follow its sizes: the modulus check walks
# 512 three-byte groups, the dk fill is 3168 bytes, the largest wipe is a
# polyvec of 2048 bytes, and the ciphertext compare is 1568 bytes.
# Measured on an M1 Pro on 2026-10-24 (PROVE_NO_CACHE=1
# proof/prove-one.sh, cbmc 6.11.0, kissat), beside the two formulas at
# ML-KEM-768 on the same text: mlkem 560 properties, 51 s, 1.9 GB;
# mlkem_1024 560 properties, 148 s, 2.7 GB; mlkem_poly 1083 properties,
# 310 s, 3.9 GB; mlkem_poly_1024 1269 properties, 263 s, 4.3 GB. On
# 2026-12-19 on x86-64 Linux, as the slow lines above: mlkem_1024 707
# properties, 66 s, 7.6 GB, where the 578 of commit 800d6bc2 took 53 s
# and 3.0 GB. With the stub of b's cache: 768, 65 s, 8.0 GB. Each weight is
# its peak.
launch fast:8 full mlkem_1024 385 "fill_nondet.0:3169,ct_wipe.0:2049,ct_memeq.0:1569,mlk_modulus_check.0:513,mlk_matvec_row.0:5,mlk_dot_ek.0:5,mlk_pke_keygen.0:5,mlk_pke_keygen.1:5,mlk_pke_encrypt.0:5,mlk_pke_encrypt.1:5,mlk_pke_decrypt.0:5" src/ct.c proof/ct_wipe_stub.c -DCH_MLKEM_1024
launch fast:4 full mlkem_poly_1024 260 "mlk_sample_stream.0:65,mlk_sample_groups.0:9,fill_nondet.0:1537,ct_wipe.0:225" src/ct.c proof/ct_wipe_stub.c -DCH_MLKEM_1024
# The same two formulas on an object that runs both ranks (docs/decisions.md
# 177), whose calls take the rank at run time. mlkem_poly_two_ranks
# reaches K = 3 and K = 4 from one free rank value. The KEM layer takes a
# formula for each rank, mlkem_two_ranks_768 and mlkem_two_ranks_1024,
# with mlkem_1024's bounds, the sizes of the larger rank: a free rank made
# every offset into dk and the ciphertext symbolic, and cbmc passed its
# 40-minute limit. The six loops over the rank run 4 times at most, and
# each KEM formula bounds them at 5: left to the default of 385, cbmc held
# 8 GB after 33 minutes. Measured on 2026-11-02 in an amd64 container on
# the M1 (proof/prove-one.sh, kissat): mlkem_two_ranks_768 566 properties,
# 258 s, 2.4 GB; mlkem_two_ranks_1024 566, 625 s, 3.0 GB;
# mlkem_poly_two_ranks 1567, 214 s, 2.0 GB. On 2026-12-18 on x86-64
# Linux, as the slow lines above: mlkem_two_ranks_768 677, 45 s, 4.8 GB;
# mlkem_two_ranks_1024 677, 64 s, 6.8 GB. On 2026-12-19, with each
# transform's domain asserted at each call: 707, 46 s, 5.3 GB, and 707,
# 60 s, 7.6 GB. With the stub of b's cache: 768, 45 s, 5.7 GB, and 768,
# 72 s, 8.0 GB. Each weight is its peak.
launch fast:6 full mlkem_two_ranks_768 385 "fill_nondet.0:3169,ct_wipe.0:2049,ct_memeq.0:1569,mlk_modulus_check.0:513,mlk_matvec_row.0:5,mlk_dot_ek.0:5,mlk_pke_keygen.0:5,mlk_pke_keygen.1:5,mlk_pke_encrypt.0:5,mlk_pke_encrypt.1:5,mlk_pke_decrypt.0:5" src/ct.c proof/ct_wipe_stub.c -DCH_MLKEM_TWO_RANKS
launch fast:8 full mlkem_two_ranks_1024 385 "fill_nondet.0:3169,ct_wipe.0:2049,ct_memeq.0:1569,mlk_modulus_check.0:513,mlk_matvec_row.0:5,mlk_dot_ek.0:5,mlk_pke_keygen.0:5,mlk_pke_keygen.1:5,mlk_pke_encrypt.0:5,mlk_pke_encrypt.1:5,mlk_pke_decrypt.0:5" src/ct.c proof/ct_wipe_stub.c -DCH_MLKEM_TWO_RANKS
launch fast:4 full mlkem_poly_two_ranks 260 "mlk_sample_stream.0:65,mlk_sample_groups.0:9,fill_nondet.0:1537,ct_wipe.0:225" src/ct.c proof/ct_wipe_stub.c -DCH_MLKEM_TWO_RANKS
# ML-DSA-87 verification (docs/decisions.md 154), four formulas: the layer
# in mldsa.c over stubs of the polynomial layer, the polynomial layer and
# the two transforms over the contracts of the coefficient functions
# (proof/mldsa_stubs.h), and those functions on every input. The loop
# formulas hold no multiply. Every loop's count is a constant, so the
# global bound covers each: 257 coefficients, and mldsa_poly's 640-byte z
# fill. Measured on an M1 Pro on 2026-10-25 through proof/prove-one.sh,
# under load 120 to 140 (cbmc 6.11.0, kissat), wall time and the peak of
# cbmc and kissat together: mldsa 280 properties, 16 s, 0.5 GB; mldsa_poly
# 561 properties, 77 s, 3.0 GB; mldsa_ntt 519 properties, 58 s, 2.0 GB;
# mldsa_coefficient 25 properties, 3 s, 0.2 GB. mldsa_poly takes a weight
# of 3 from its peak. Since a row's sums take one reduction
# (docs/decisions.md 349), in a Linux x86-64 container of 4 cores and
# 16 GB on 2026-12-19, two proofs at a time: mldsa 329, 259 s, 4.7 GB;
# mldsa_poly 624, 154 s, 2.2 GB; mldsa_ntt 567, 144 s, 1.6 GB; mldsa_row
# 570, 462 s, 2.2 GB; mldsa_coefficient 30, 7 s. mldsa_row's inner loop
# over a call's entries takes its own bound, 9: a call adds up to
# MLD_ROW_PRODUCTS, 8, products (docs/decisions.md 349 as amended).
# mldsa takes a weight of 5
# and mldsa_row of 3. Since the inverse NTT takes its bound
# (docs/decisions.md 353), in the same container on 2026-12-20, wall time
# alone, with no peak taken: mldsa_ntt 609, 112 s, and mldsa_poly 671,
# 188 s, each beside another proof; mldsa 344, 221 s, alone. Since a row
# of w sums the product of -NTT(c) (docs/decisions.md 349 as amended),
# one proof at a time beside make check: mldsa_coefficient 30, 5 s;
# mldsa_poly 661, 160 s; mldsa_row 604, 516 s; mldsa 356, 223 s.
# Since the transforms take Barrett's product (docs/decisions.md 360), in
# the same container on 2026-12-21, one or two proofs at a time beside
# other work, wall time alone: mldsa_coefficient 33, 6 s; mldsa_ntt 609,
# 170 s; mldsa_poly 668, 240 s; mldsa_row 611, 786 s. The stubs give the
# product the bound that spec/lean/Spec/MlDsaBarrett.lean proves: CBMC
# gave no verdict on that bound in 50 minutes.
launch fast:5 full mldsa 258 "" src/ct.c proof/ct_wipe_stub.c
launch fast:3 full mldsa_poly 642 ""
launch fast full mldsa_ntt 258 "mld_poly_ntt.2:9,mld_poly_invntt_tomont.2:9"
launch fast:3 full mldsa_row 258 "mld_poly_row.0:9"
launch fast full mldsa_coefficient 2 ""
# ML-DSA-87 signing (docs/decisions.md 159), sixteen formulas. The
# signer's layer in mldsa_signer.c, one formula for signing through 814
# rounds and one for key generation, over stubs of a round, a row of key
# generation, the samplers, the encodings, the transforms and
# mldsa87_verify; ct_wipe there is the byte loop over sk, pk and sig and a
# havoc over a typed state, whose byte loop passed 7.9 GB. One round in
# mldsa_sign_round.c over stubs of its steps. Each step of
# mldsa_sign_steps.c once, over stubs of its layers and of the
# coefficient functions (proof/mldsa_sign_step_stubs.h): the commitment,
# the response, the encoding, and the hints and a row of key generation at
# the first row and the last. The products and the transforms over the
# contracts of the coefficient functions (proof/mldsa_sign_stubs.h). The
# encodings. One step of each masked sampler from every state: the whole
# loop of RejBoundedPoly, 962 steps of a 256-position scan, passed 7.8 GB
# in cbmc's symbolic execution after 1,108 s. And the coefficient
# functions on every input, on the native multiply and on ct.h's 16x16
# decomposition. Each loop's count is a constant, so the global bound
# covers each but the round loop's 814, the 640-byte fills and the wipes
# of sk and sig. Measured on an M1 Pro on 2026-10-26 through run.sh's flags
# with kissat, under load 10 to 77, wall time and the peak of cbmc and
# kissat together: mldsa_signer 343 properties, 53 s, 5.1 GB;
# mldsa_signer_keygen 315, 10 s, 4.3 GB; mldsa_sign_round 122, 92 s, 0.4 GB;
# mldsa_sign_commit 448, 376 s, 7.6 GB; mldsa_sign_response 360, 160 s,
# 2.0 GB; mldsa_sign_hint_row 370, 51 s, 1.1 GB; mldsa_sign_hint_row0 370,
# 49 s, 1.2 GB; mldsa_sign_keygen_row 448, 9 s, 0.8 GB;
# mldsa_sign_keygen_row0 448, 8 s, 0.8 GB; mldsa_sign_encode 359, 12 s,
# 0.4 GB; mldsa_sign_poly 244, 57 s, 2.9 GB; mldsa_sign_ntt 238, 190 s,
# 2.0 GB; mldsa_sign_pack 265, 26 s, 1.6 GB; mldsa_sign_pack_widths, the
# host form on two 64-bit words (docs/decisions.md 317 and 318), 494, 30 s,
# 1.3 GB on 2026-12-12 at a load near 70;
# mldsa_sign_coefficient 61,
# 21 s, 0.2 GB; mldsa_sign_coefficient_ct 60, 44 s, 0.1 GB. Each weight is
# its peak. Since the commitment keeps y for the response
# (docs/decisions.md 313), on an M1 Pro on 2026-12-12 at a load of 50 to
# 110: mldsa_sign_round 114 properties, 585 s, 0.41 GB; mldsa_sign_commit
# 572, 1,148 s, 7.4 GB; mldsa_sign_response 567, 193 s, 1.7 GB. Since a
# row's sums take one reduction and the commitment keeps NTT(y)
# (docs/decisions.md 349), in a Linux x86-64 container of 4 cores and
# 16 GB on 2026-12-19, two proofs at a time: mldsa_signer 356, 39 s,
# 4.5 GB; mldsa_signer_keygen 327, 11 s, 4.2 GB; mldsa_sign_round 114,
# 130 s, 0.36 GB; mldsa_sign_commit 614, 448 s, 5.1 GB, where the commit
# before took 572, 349 s, 8.1 GB on the same machine; mldsa_sign_response
# 609, 19 s, 0.5 GB; mldsa_sign_hint_row 615, 40 s, 0.7 GB;
# mldsa_sign_hint_row0 615, 41 s, 0.7 GB; mldsa_sign_keygen_row 609, 23 s,
# 1.0 GB; mldsa_sign_keygen_row0 609, 23 s, 1.0 GB; mldsa_sign_encode 604,
# 8 s, 0.3 GB; mldsa_sign_poly 384, 181 s, 2.8 GB; mldsa_sign_ntt 378,
# 131 s, 1.6 GB; mldsa_sign_row 381, 692 s, 3.0 GB; mldsa_sign_coefficient
# 67, 62 s, 0.2 GB; mldsa_sign_coefficient_ct 63, 32 s, 0.1 GB. Each stub
# and harness joins a polynomial's bounds in one assumption
# (docs/proofs.md): with one for each coefficient, mldsa_sign_commit took
# 2,891 s and 11.9 GB alone. mldsa_sign_row takes a weight of 3, and
# mldsa_sign_commit of 6. Since the inverse NTT takes its bound
# (docs/decisions.md 353), in the same container on 2026-12-20, two proofs
# at a time, wall time alone, with no peak taken: mldsa_sign_round 114,
# 159 s; mldsa_sign_commit 629, 659 s; mldsa_sign_response 624, 21 s;
# mldsa_sign_hint_row 630, 48 s; mldsa_sign_hint_row0 630, 47 s;
# mldsa_sign_keygen_row 624, 32 s; mldsa_sign_keygen_row0 624, 34 s;
# mldsa_sign_encode 619, 9 s; mldsa_sign_poly 426, 131 s; mldsa_sign_ntt
# 420, 122 s.
# Since the transforms take Barrett's product (docs/decisions.md 360), in
# the same container on 2026-12-21: mldsa_sign_ntt 427, 163 s;
# mldsa_sign_poly 433, 198 s; mldsa_sign_row 429, 777 s;
# mldsa_sign_coefficient 70, 111 s; mldsa_sign_coefficient_ct 63, 27 s.
# mldsa_sign_samplers, since RejBoundedPoly's passes joined it
# (docs/decisions.md 176), holds 962 entries, past cbmc's default of 64
# for an array it splits into one symbol per element. As one array each of
# the ten passes' 9,620 stores rewrote it whole, and CI's prove job stopped
# the harness at the address-space cap at weights 2 and 6.
# --max-field-sensitivity-array-size 962 splits it: 312 properties, 412 s,
# 0.65 GB resident, in an Ubuntu 24.04 amd64 container under Rosetta with
# the pinned cbmc and kissat, against 2.0 GB without the flag.
# mldsa_sign_samplers_padded proves the padded form a host object compiles,
# whose passes run over 976 positions of a 992-entry array
# (docs/decisions.md 200): 313 properties, 536 s on an M1 Pro at a load
# average of 40. Since RejBoundedPoly's last five passes moved to 8-bit
# entries (docs/decisions.md 308), the two hold 400 and 402 properties:
# 54 s each, 0.34 GB, on an M1 Pro at a load average of 3 to 13. Since
# the entries' loop takes a range of bytes (docs/decisions.md 313), they
# hold 424 and 426: 71 s and 55 s, 0.32 GB, at a load average of 70 to 160.
# SampleInBall's masked loop (docs/decisions.md 307), on an
# M1 Pro at a load average of 7 to 9, wall time and the peak of cbmc and
# kissat together: mldsa_sign_ball 303 properties, 187 s, 2.5 GB;
# mldsa_sign_ball_stream 285, 98 s, 4.7 GB. As one harness the two took
# 381 s and 7.3 GB.
launch fast:6 full mldsa_signer 816 "ct_wipe.0:4628" src/ct.c
launch fast:5 full mldsa_signer_keygen 258 "ct_wipe.0:4897" src/ct.c
launch fast full mldsa_sign_round 258 ""
launch fast:6 full mldsa_sign_commit 258 "" src/ct.c proof/ct_wipe_stub.c
launch fast full mldsa_sign_response 258 "" src/ct.c proof/ct_wipe_stub.c
launch fast full mldsa_sign_hint_row 258 "" src/ct.c proof/ct_wipe_stub.c
launch fast full mldsa_sign_hint_row0 258 "" src/ct.c proof/ct_wipe_stub.c
launch fast full mldsa_sign_keygen_row 258 "" src/ct.c proof/ct_wipe_stub.c
launch fast full mldsa_sign_keygen_row0 258 "" src/ct.c proof/ct_wipe_stub.c
launch fast full mldsa_sign_encode 258 "fill_nondet.0:641" src/ct.c proof/ct_wipe_stub.c
launch fast:3 full mldsa_sign_poly 258 "mlds_poly_ntt.2:9,mlds_poly_invntt_tomont.2:9"
launch fast full mldsa_sign_ntt 258 "mlds_poly_ntt.2:9,mlds_poly_invntt_tomont.2:9"
launch fast full mldsa_sign_pack 642 "" src/ct.c proof/ct_wipe_stub.c
launch fast full mldsa_sign_pack_widths 642 "" src/ct.c proof/ct_wipe_stub.c
launch fast full mldsa_sign_samplers 963 "" --max-field-sensitivity-array-size 962 src/ct.c proof/ct_wipe_stub.c
launch fast full mldsa_sign_samplers_padded 977 "" --max-field-sensitivity-array-size 992 src/ct.c proof/ct_wipe_stub.c
launch fast:3 full mldsa_sign_ball 257 "" src/ct.c proof/ct_wipe_stub.c
launch fast:5 full mldsa_sign_ball_stream 273 "" src/ct.c proof/ct_wipe_stub.c
launch fast full mldsa_sign_coefficient 2 ""
launch fast full mldsa_sign_coefficient_ct 2 ""
launch fast:3 full mldsa_sign_row 258 "mlds_poly_row.0:8"
# A host object's signer (docs/decisions.md 191), two formulas over the
# same stubs and over stubs of the lanes, the four-way and two-way
# samplers and the multi-state squeeze of the secret streams:
# mlds_expand with the response and the last row of the hints on the
# key's NTTs in st->ex, and the commitment on the rows of A in st->ex.
# Each wipe of the secret streams (docs/decisions.md 309) covers eight
# streams of 680 bytes on x86-64 (docs/decisions.md 337), so ct_wipe.0
# takes 5,441 iterations.
# Measured on an M1 Pro on 2026-12-12 at a load of 3 to 30, wall time
# and the peak of cbmc and kissat together. On the x86-64 arms, which
# CI reads (clang's preprocessor for x86_64-apple-darwin, then cbmc
# --arch x86_64): mldsa_sign_expanded 772 properties, 790 s, 8.0 GB;
# mldsa_sign_expanded_commit 765, 251 s, 8.1 GB. On the arm64 arms
# through proof/run.sh: 772, 843 s, 8.1 GB, and 765, 222 s, 7.7 GB.
# Each weight is its peak. Since the commitment keeps y
# (docs/decisions.md 313), on the arm64 arms at a load of 50 to 160:
# mldsa_sign_expanded 771, 4,987 s, 5.0 GB, and mldsa_sign_expanded_commit
# 763, 1,572 s, 4.0 GB. Since the round's lanes (docs/decisions.md 317), on
# the x86-64 arms at a load of 3 to 18: mldsa_sign_expanded_commit 808,
# 195 s, 6.3 GB; mldsa_sign_expanded 816, 546 s, 3.6 GB. Since the round's
# calls on sixteen lanes (docs/decisions.md 329), on the x86-64 arm at a
# load of 26 to 75: mldsa_sign_expanded 828, 1,042 s, 4.7 GB. Since a row's
# sums take one reduction (docs/decisions.md 349), in a Linux x86-64
# container of 4 cores and 16 GB on 2026-12-19, two proofs at a time:
# mldsa_sign_expanded 871, 234 s, 7.0 GB; mldsa_sign_expanded_commit
# 869, 1,646 s, 7.4 GB. Since the inverse NTT takes its bound
# (docs/decisions.md 353), in the same container on 2026-12-20, wall time
# alone, with no peak taken: mldsa_sign_expanded 886, 475 s, beside
# another proof, and mldsa_sign_expanded_commit 884, 1,389 s, alone. The
# second failed at its address-space cap when it started beside another
# proof, since run.sh sizes the cap from the memory free at the start.
# Since A takes groups of three across rows on arm64 (docs/decisions.md
# 354), in the same container on 2026-12-20, wall time, one proof at a
# time, beside make check: on the x86-64 arms mldsa_sign_expanded 911
# properties, 607 s, and mldsa_sign_expanded_commit 906, 1,361 s. On the
# arm64 arms, with CBMC naming a script that runs cbmc --arch arm64 and
# a gcc first on the path that runs aarch64-linux-gnu-gcc: 936, 256 s,
# and 931, 1,442 s.
launch fast:8 full mldsa_sign_expanded 258 "ct_wipe.0:5441" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
launch fast:8 full mldsa_sign_expanded_commit 258 "ct_wipe.0:5441" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
# record: measured 830 s / 3.0 GB (kissat) since the direction-domain
# and in-place-open shapes joined the formula. With rec_dir's suite and
# its key and IV derived at the suite's hash (docs/decisions.md entry
# 58): 435 properties, 596 s, 3.88 GB peak (arm64 macOS, cbmc 6.11.0,
# kissat, PROVE_ONLY=record PROVE_NO_CACHE=1 /usr/bin/time -l). With
# rec_seal's plaintext copy one memmove: 412 properties, 620 s, 4.28 GB
# maximum resident set, the same command at a load average near 15. With
# the seal and the open called through aead.h's AEAD_SEAL_CPU and
# AEAD_OPEN_CPU, which are aead_seal and aead_open in this device build
# (docs/decisions.md 89): 412 properties, 561 s, 4.45 GB on 2026-10-03.
# With a seal in place at out + REC_HDR, where ch_write_parts copies a
# record's plaintext (docs/decisions.md 167), measured on 2026-10-31 on an
# ubuntu-24.04 runner (PROVE_ONLY=record PROVE_NO_CACHE=1 /usr/bin/time -v,
# cbmc 6.11.0, kissat): 415 properties, 753 s, 2.9 GB peak.
# With the last open in place as pt == rec + REC_HDR too, the shape
# ch_read_in_place uses (tcp_read.c), measured on 2026-11-27 in an amd64
# Linux container of 4 cores and 16 GB, the formula before and after the
# change at once, beside other work (PROVE_ONLY=record PROVE_NO_CACHE=1
# /usr/bin/time -v bash proof/run.sh slow, kissat): before, 415
# properties, 827 s, 2.94 GB; after, 416 properties, 965 s, 2.99 GB.
launch slow:4 full record 165 "" src/ct.c proof/ct_wipe_stub.c
# record_suite: rec_dir_init_suite, rec_dir_update and one seal and one
# open in the -DCH_SUITE_AES_GCM build, over each of the three suites,
# with hkdf, the ChaCha20 AEAD and the AES-GCM traffic entries stubbed to
# their contracts; the stubs assert the suite's hash and key length.
# Measured (arm64 macOS, cbmc 6.11.0, kissat, PROVE_ONLY=record_suite
# PROVE_NO_CACHE=1 /usr/bin/time -l): 579 properties, 30 s, 0.59 GB peak.
# rec_dir_update deriving at SHA256_LEN under every suite fails the hash
# assertion, and an AES dispatch that names AES-128-GCM alone fails the
# seal and open assertions, so both properties are reached. With the seal
# at any sequence number, refusing the wrap and an AES-GCM record at or
# past REC_AES_GCM_RECORDS_MAX and nothing else: 592 properties, 18 s,
# 0.64 GB peak at a load average near 25. With rec_seal's plaintext copy
# one memmove: 569 properties, 31 s, 0.58 GB maximum resident set. With
# the AES-GCM open stub writing its output either way, zeros on a
# mismatch (docs/decisions.md 85): 570 properties, 17 s, 0.59 GB at a
# load average near 40.
# In the host object (-DCH_CPU_RUNTIME, docs/decisions.md 89), which gets no
# -DCH_NATIVE_WIDEMUL, measured the same way on 2026-10-03
# (PROVE_ONLY=record_suite PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro):
# 576 properties, 20 s, 0.59 GB peak. With the direction's cpu, and
# aead_seal_cpu, aead_open_cpu and aes_traffic_key_cpu, the entries that
# take it, stubbed beside the others: 605 properties, 19 s, 0.58 GB. With
# the stub of aes_traffic_key_cpu writing the schedule's second cpu byte
# as well (docs/decisions.md 130), on 2026-10-13 (PROVE_ONLY=record_suite
# PROVE_NO_CACHE=1, the summed resident size of run.sh, cbmc and the
# solver polled once a second, at a load average near 15): 629
# properties, 31 s, 0.99 GB.
# With a host object's stored schedule (docs/decisions.md 160), whose
# store and load are contract stubs here, on 2026-10-27
# (PROVE_ONLY=record_suite PROVE_NO_CACHE=1, the summed resident size of
# cbmc and the solver polled every two seconds, load near 10): 730
# properties, 14 s, 0.55 GB, with the store under the AES bit alone.
# With the powers of the hash subkey stored beside the schedule
# (docs/decisions.md 234): the direction's 256 bytes of them and the 256
# bytes of a frame's aes_traffic_key fill the two unwindset bounds, and the
# AEAD stubs require the key's pointer to be the direction's powers where
# it stored them and NULL where it did not. Measured as above on
# 2026-11-14, on an M1 Pro at a load average near 20: 772 properties, 21 s,
# 0.60 GB. On an ubuntu-26.04 runner (run 43617004553): 37 s, and the
# largest VmPeak of cbmc and kissat 0.71 GB.
# With the open in place as pt == rec and as pt == rec + REC_HDR beside
# its own buffer, the shapes ch_read and ch_read_in_place use, measured on
# 2026-11-27 in an amd64 Linux container of 4 cores and 16 GB, each run
# alone (PROVE_ONLY=record_suite PROVE_NO_CACHE=1 /usr/bin/time -v bash
# proof/run.sh fast, kissat): before, 772 properties, 36 s, 0.69 GB in
# two runs; after, 773 properties, 59 s and 62 s, 1.04 GB.
launch fast full record_suite 250 "ct_wipe.0:257,fill_nondet.0:257" src/ct.c proof/ct_wipe_stub.c -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME
# The x25519 ladder keeps its words inside the range the field-op proofs
# assume (https://github.com/c4milo/chapulin/issues/50). x25519_step
# proves one loop step on the shipped step(): from any state with
# every word in (-2^17, 2^17), the step hands mul only operands under
# 2^18 and lands back inside the bound, so the 255 steps follow by
# induction. x25519_tail proves mul's output form, one invert round and
# the final multiply and pack from the same bound. Both replace mul's
# multiply with the magnitude contract in proof/x25519_stubs.h, which
# x25519_mul discharges: the step over the real products had no verdict
# past 14 GB, and even with the contract, one formula holding the step
# and the tail together had none after 27 minutes, so they are two.
# Measured (kissat): x25519_step 473 properties, 513 s, 2.6 GB;
# x25519_tail 458 properties, 156 s, 2.6 GB.
launch slow:3 full x25519_step 17 ""
launch fast:3 full x25519_tail 17 ""
launch fast full rsa 385 "fill_nondet.0:385,ct_memeq.0:33,greater_or_equal.0:385,modulus_bits.0:385,modulus_bits.1:9,mgf1.0:12,emsa_pss_verify.0:352,emsa_pss_verify.1:320,encoded_message_verifies.0:385" --object-bits 11 --max-field-sensitivity-array-size 385 src/ct.c proof/ct_wipe_stub.c
# rsa_host: rsa.c as a host object compiles it, over
# proof/sha256_path_stubs.h. Each hash call of a decode runs on the path the
# caller's cpu value names, and rsa_pss_verify's on sha256.c
# (docs/decisions.md 334). One call at rsa's first alignment, so the bounds
# are rsa's. Measured on 2026-12-15 (cbmc 6.11.0, kissat,
# PROVE_ONLY=rsa_host PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro): 302
# properties, 13 s, 204 MB.
launch fast full rsa_host 385 "fill_nondet.0:385,ct_memeq.0:33,greater_or_equal.0:385,modulus_bits.0:385,modulus_bits.1:9,mgf1.0:12,emsa_pss_verify.0:352,emsa_pss_verify.1:320,encoded_message_verifies.0:385" --object-bits 11 --max-field-sensitivity-array-size 385 src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
# rsa_webpki is the same harness with CH_TRUST_WEBPKI set, so
# CH_RSA_MODULUS_MAX is 512 (RSA-4096, the bound the webpki build
# accepts): every bound above grows from the 384-byte width to the
# 512-byte one, and the field-sensitivity size follows. Measured (cbmc
# 6.11.0, kissat, /usr/bin/time -l): 250 properties, 70 s, 595 MB for
# cbmc and 89 MB for kissat.
launch fast full rsa_webpki 513 "fill_nondet.0:513,ct_memeq.0:33,greater_or_equal.0:513,modulus_bits.0:513,modulus_bits.1:9,mgf1.0:16,emsa_pss_verify.0:480,emsa_pss_verify.1:448,encoded_message_verifies.0:513" --object-bits 11 --max-field-sensitivity-array-size 513 src/ct.c proof/ct_wipe_stub.c
# rsa_pkcs1 is rsa's shape without the alignment pins: v1.5 fills every
# em_len byte, so the modulus stays wholly nondet and one call per
# admitted digest length runs the encode-and-compare end to end over the
# same rsa_vp1 stub. Measured (cbmc 6.11.0, kissat, /usr/bin/time -l):
# 321 properties, 9.8 s, 105 MB.
launch fast full rsa_pkcs1 385 "fill_nondet.0:385,ct_memeq.0:385,ct_wipe.0:385,greater_or_equal.0:385" --object-bits 11 --max-field-sensitivity-array-size 385 src/ct.c proof/ct_wipe_stub.c
# rsa_pkcs1_webpki: the same harness at the 512-byte bound, as rsa_webpki
# is to rsa. Measured (cbmc 6.11.0, kissat, /usr/bin/time -l): 321
# properties, 17 s, 154 MB for cbmc and 84 MB for kissat.
launch fast full rsa_pkcs1_webpki 513 "fill_nondet.0:513,ct_memeq.0:513,ct_wipe.0:513,greater_or_equal.0:513" --object-bits 11 --max-field-sensitivity-array-size 513 src/ct.c proof/ct_wipe_stub.c
# rsa_pkcs1_verify_exponent, the DNSSEC RSA check
# (https://github.com/c4milo/chapulin/issues/189), over contract stubs of
# the two rsa_mont64 calls and of rsa_vp1_cpu. The harness bounds the
# modulus at 129 bytes and
# the line sets CH_RSA_MODULUS_MAX to 136, so the verifier's buffers match:
# with the length free at 384 bytes kissat ran out of memory. Measured on
# 2026-10-31 in the pinned amd64 container: 397 properties, 32 s, 0.45 GB.
# With the cpu value of decision 327, on 2026-12-14 on arm64 macOS with
# cbmc 6.11.0 (PROVE_NO_CACHE=1, /usr/bin/time -l): 429 properties, 24 s,
# 1.8 GB, where the harness before it took 17 s and 1.1 GB.
# rsa_pkcs1_exponent_2048 runs the harness at 256 and 257 bytes, the
# lengths at which the exponent 65537 picks rsa_vp1_cpu or does not: 429
# properties, 39 s, 4.2 GB, so the line takes a weight of 5. Six
# mutations of that branch each fail one of the two lines: no rule on the
# length, no floor, no step, any exponent, a cpu value with bits removed,
# and no call of rsa_vp1_cpu.
launch fast full rsa_pkcs1_exponent 130 "fill_nondet.0:130,ct_memeq.0:130,greater_or_equal.0:130" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_DNSSEC -DCH_RSA_MODULUS_MAX=136
launch fast:5 full rsa_pkcs1_exponent_2048 258 "fill_nondet.0:258,ct_memeq.0:258,greater_or_equal.0:258" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_DNSSEC -DCH_RSA_MODULUS_MAX=264
launch fast full p256 85 "" src/buf.c
# p256_field is the constant-time twin, and it proves more than p256 does
# because the arithmetic is written as masks: every masked choice against
# a reference that branches, the field contract on add, subtract and
# negate, the three predicates, the byte round trip, and memory safety
# over full-range words in every aliasing shape a point routine uses. The
# Montgomery product is memory-safe here and nothing asserts its value --
# equality of multipliers is the hard SAT instance (docs/proofs.md) -- so
# its value rests on test/p256_field_test.c and its carry chain on the
# p256_mul lemma below. Measured (cbmc 6.11.0, kissat, /usr/bin/time -l):
# 524 properties, 4.7 s, and 64 MB of cbmc, the higher of two runs.
launch fast full p256_field 34 ""
# p256_scalar is the signer's arithmetic mod the group order, and it
# proves what p256_field's twin proves one modulus over: every masked
# choice against a reference that branches, the two predicates, the byte
# round trip, and the two contracts p256_sign.c rests on -- that
# p256_scalar_reduce lands ANY 256-bit value below n, which is what makes
# a message hash a valid z and an x coordinate a valid r, and that
# p256_scalar_add leaves a scalar. The Montgomery product is memory-safe
# here and nothing asserts its value: equality of multipliers is the hard
# SAT instance (docs/proofs.md), so its value rests on
# test/p256_sign_test.c. p256_scalar_inverse is not called -- 512
# Montgomery products in one formula return no verdict -- and only its
# exponent index expressions are proven in bounds, which is what the
# unwindset below bounds at 257. Measured (cbmc 6.11.0, kissat,
# /usr/bin/time -l): 483 properties, 4.6 s, and 60 MB of cbmc, the higher
# of two runs. p256_scalar_add, p256_scalar_reduce and
# p256_scalar_reduced_mask wipe the temporaries they name
# (p256_scalar.h), and the harness defines the ct_wipe they call, the
# loop of proof/ct_wipe_stub.c with a count of the bytes it was handed, so
# a routine that returns without a wipe fails: 498 properties, 5.1 s, and
# 66 MB, the higher of two runs.
launch fast full p256_scalar 34 "prove_exponent_index_bounds.0:257"
# p256_point is the complete addition and the affine reader over the
# field stubs in proof/p256_field_stubs.h, the layering hkdf_harness.c
# uses: one addition runs 14 Montgomery products and a formula that
# unrolled them would return no verdict. It covers all four aliasing
# shapes, including both inputs the same object, which is the doubling
# the ladder performs and the shape a formula that wrote a coordinate
# before its last read would get wrong. ct.c is on the line because
# p256_point_affine wipes its inverse. Measured (cbmc 6.11.0, kissat,
# /usr/bin/time -l): 176 properties, 2.2 s, and 40 MB of cbmc.
launch fast full p256_point 34 "" src/ct.c proof/ct_wipe_stub.c
# p256_point_ladder is one round of p256_point_mul over the same field
# stubs, on the shipped ladder_round rather than a copy, for any scalar,
# any three points and any bit index in [0, 255]: the index and the shift
# the round reads the scalar with are proven in bounds, and the mask the
# round builds is 0 or all ones at every cswap, which is the ladder's
# whole constant-time claim. The loop in p256_point_mul calls nothing but
# this round, 256 times, and carries the proof the way ladder() carries
# x25519's step(). The 256 rounds unrolled in one formula returned no
# verdict in 42 minutes. Measured (cbmc 6.11.0, kissat, /usr/bin/time -l):
# 152 properties, 0.4 s, and 26 MB of cbmc.
launch fast full p256_point_ladder 34 ""
# p521_field, p521_mul, p521_point, p521_point_ladder and p521_ecdh are the
# same layers for secp521r1's key exchange (docs/decisions.md 261), each
# harness the shape of its P-256 twin. p521_field adds the fold of a
# product: for every 34 words at or below (p - 1)^2 the answer is an
# element and the sum of the bits below bit 521 and above it, less p at
# most once. The unwind bounds are the 66 bytes of an element, the 34
# words of a product and the 133 bytes of a point, and ct_wipe.0 counts
# the 204 bytes of the points p521_ecdh.c wipes. Measured (cbmc 6.11.0,
# kissat, peak resident set from getrusage, on an x86-64 Linux machine):
# p521_field 525 properties, 47 s, 130 MB; p521_mul 4, 2 s, 55 MB;
# p521_point 189, 2 s, 75 MB; p521_point_ladder 151, 1 s, 42 MB;
# p521_ecdh 312, 2 s, 63 MB.
launch fast full p521_field 67 ""
launch fast full p521_mul 18 ""
launch fast full p521_point 134 "" src/ct.c proof/ct_wipe_stub.c
launch fast full p521_point_ladder 18 ""
launch fast full p521_ecdh 134 "ct_wipe.0:205" src/ct.c proof/ct_wipe_stub.c
# p256_sign is the RFC 6979 generator and the DER writer with the
# arithmetic stubbed by proof/p256_scalar_stubs.h and
# proof/p256_point_stubs.h, the layering hkdf_harness.c uses: the real
# p256_sign runs 512 complete point additions and a formula that unrolled
# them would return no verdict. The stubs havoc every candidate nonce, so
# the proof covers every acceptance pattern the four candidates can have,
# including none of them. Two claims beyond memory safety: the generator
# spends the same number of HMACs and keys whatever those candidates were,
# which is the constant-time claim p256_sign.h makes about the retry, and
# the DER writer stays inside P256_SIG_MAX and writes a minimal INTEGER
# for every pair of 32-byte scalars. Measured (cbmc 6.11.0, kissat,
# /usr/bin/time -l): 791 properties, 36 s, and 1.2 GB of cbmc; and 792
# properties, 15 s, 1.24 GB once p256_sign_key_ok became a call of its
# own and the harness called it directly too. The generator keeps two
# SHA-256 midstates beside K and V (docs/decisions.md 147), so its wipe
# covers 288 bytes and ct_wipe unwinds 289 times. Measured on GitHub's
# ubuntu-24.04 runner (cbmc 6.11.0, kissat, prove-one.sh with
# PROVE_NO_CACHE=1): 831 properties in 29 s, and a reach of 77.1%. The
# hedged entry (docs/decisions.md 153) adds the tail's two forms byte for
# byte and the claim that each entry writes a signature only after the
# on-curve stub and the scalar check's ct_memeq both passed. The harness
# writes ct_memeq out, so it keeps the answer, and the line drops ct.c,
# which has its own harness. Its frame holds more objects than 2^8, so
# the line takes --object-bits 10. Measured through prove-one.sh with
# PROVE_NO_CACHE=1 on an arm64 macOS machine: 876 properties in 66 s at a
# load average near 25, 187 s near 75, 2.0 GB of resident memory at the
# peak, and a reach of 81.0%.
launch fast:3 full p256_sign 100 "ct_wipe.0:289" --object-bits 10 src/buf.c proof/ct_wipe_stub.c
# p256_ecdh is the three public entries over the scalar and point layers
# stubbed to their contracts, proof/p256_scalar_stubs.h and
# proof/p256_point_stubs.h, which p256_sign shares: memory safety over any
# 65 peer bytes and any 32 scalar bytes, that each entry answers 0 or 1,
# and that a refusal leaves no private key, no public key and no shared
# secret behind, for every verdict the stubbed arithmetic can give. The
# ladder and the point decode are p256_point's, so nothing here unrolls
# them; a harness that did returned no verdict in 854 s. Measured (cbmc
# 6.11.0, kissat, /usr/bin/time -l): 284 properties, 1.4 s, and 27 MB of
# cbmc. With each call that answers 1 required to have found the scalar
# below n and not zero, measured on 2026-10-31 the same way on the M1 Pro
# at a load average near 37: 286 properties, 5 s, 28 MB. Each entry
# wipes P256_ECDH_BELOW_LEN bytes, 1,536, below its own frame after its
# body (docs/decisions.md 289), and the harness's ct_wipe is
# proof/ct_wipe_stub.c's loop. Measured with PROVE_ONLY=p256_ecdh
# PROVE_NO_CACHE=1 on 2026-12-04 the same way: 286 properties, 2 s, 48 MB.
launch fast full p256_ecdh 100 "ct_wipe.0:1537" src/ct.c proof/ct_wipe_stub.c
# webpki_spki: webpki_read_spki over any bytes up to CH_WEBPKI_CERT_MAX,
# with the real DER primitives, rbuf and ct_memeq, at the webpki
# CH_RSA_MODULUS_MAX of 512. x509_der.c is its own translation unit on
# the line because webpki_spki.c has a static of the same name.
# Measured (cbmc 6.11.0, kissat, /usr/bin/time -l): 977 properties,
# 16 s, 2.1 GB. The input is now a heap object of exactly its length, as
# in webpki_cert_key. Under run.sh (PROVE_ONLY=webpki_spki
# PROVE_NO_CACHE=1 /usr/bin/time -l, load average near 2) the fixed
# array measured 977 properties, 15 s, 2.08 GB and 8.9 million clauses,
# and the heap object 989 properties, 2.3 s, 0.09 GB and 0.36 million
# clauses. An assert in each key arm, a modulus under
# CH_RSA_MODULUS_MAX on the RSA arm and 0 on the other two, fails all
# three (3 of 992), so every arm is reached, the RSA one at the largest
# modulus.
launch fast full webpki_spki 22 "" -DCH_TRUST_WEBPKI src/x509_der.c src/buf.c src/ct.c proof/ct_wipe_stub.c
# webpki_sigalg: webpki_read_sigalg concrete at the same bound, and
# webpki_verify's dispatch over any certificate and signer with the two
# hashes and the three verifiers stubbed to their headers' contracts.
# The global unwind of 50 covers the stubs' 48-byte memcmp and their
# 48-byte digest fill. Measured (cbmc 6.11.0, kissat, /usr/bin/time -l):
# 1392 properties, 10 s, 1.1 GB. webpki_read_sigalg's input is now a
# heap object of exactly its length, as in webpki_cert_key. Under run.sh
# (PROVE_ONLY=webpki_sigalg PROVE_NO_CACHE=1 /usr/bin/time -l, load
# average near 2) the fixed array measured 1392 properties, 9.5 s,
# 1.08 GB, and the heap object 1400 properties, 7.5 s, 0.54 GB. Both
# formulas hold 1.3 million clauses, because the reader reads its 12 or
# 15 bytes at fixed offsets. An assert on the reader's success that n is
# under CH_WEBPKI_CERT_MAX fails (1 of 1401), so the reader succeeds at
# the bound.
launch fast full webpki_sigalg 50 "" -DCH_TRUST_WEBPKI src/x509_der.c src/buf.c src/ct.c proof/ct_wipe_stub.c
# webpki_sigalg_host compiles the same harness as a host object does,
# where the hashes and two verifiers take the caller's cpu value
# (docs/decisions.md 334).
launch fast full webpki_sigalg_host 50 "" -DCH_TRUST_WEBPKI -DCH_CPU_RUNTIME src/x509_der.c src/buf.c src/ct.c proof/ct_wipe_stub.c
# p384 is p256's harness at twelve words: the same concrete pieces, the
# same two loop drivers left to their proven bodies, sig up to 112 bytes
# (a valid one is at most 104), the bit walk over [0,383]. Measured (cbmc
# 6.11.0, kissat, /usr/bin/time -l): 975 properties, 46 s, 410 MB.
launch fast full p384 113 "" src/buf.c
launch fast full hkdf 120 "" src/ct.c proof/ct_wipe_stub.c
# hkdf384: the hmac and extract proof under CH_HASH_SHA384, with keys up
# to 160 bytes, one past SHA-512's 128-byte block plus 32, and extract's
# hash_len free over the two values the dispatcher takes. Measured the
# way the expand lines above were: 347 properties, 6 s, 0.10 GB peak.
# The SHA-256 proof on the line above measured 282 properties, 2 s,
# 0.04 GB after hash_len joined the signatures.
launch fast full hkdf384 170 "fill_nondet.0:209,ct_wipe.0:209" src/ct.c proof/ct_wipe_stub.c
# hkdf512: the same proof under CH_HASH, a HASH=on object's define
# (docs/decisions.md 246), with hmac_sha512 called too and extract's
# hash_len free over the three values the dispatcher takes. The keys and
# the loops are hkdf384's. Measured on 2026-11-25 (cbmc 6.11.0, kissat
# 4.0.4, x86-64 Linux, /usr/bin/time -v): 402 properties, 8 s, 0.18 GB.
launch fast full hkdf512 170 "fill_nondet.0:209,ct_wipe.0:209" src/ct.c proof/ct_wipe_stub.c
# io: 462 s and 3.6 GB under this script's own flags, measured on
# 2026-10-17 once io_send_all moved to io_send below: 122 properties.
# The read half of the transport shim over the caller's callbacks,
# proven against a recv that honours no contract: it returns any int, so
# read_exact's got <= 0 || got > n is under proof rather than assumed.
# The 16-byte buffer bounds its per-byte loop, which is what sets the
# unwind.
launch slow:4 full io 24 ""
# io_send: io_send_all against a send that returns any int. A send that
# moves one byte a call runs the loop once for each of the 16 bytes, and
# the unwind is one more than that. Measured on 2026-10-17 (cbmc 6.11.0,
# kissat, /usr/bin/time -l, these flags, M1 Pro): 113 properties, 9 s,
# 0.09 GB. With an assert of 0 at the CH_OK tail, that assert fails, so
# the tail is reached.
launch fast full io_send 17 ""
# record_whole_len: how long a TRANSPORT=tcp-nonblocking caller's record
# is and where it ends, ch_tcp_record_len and ch_tcp_whole_len over every
# n up to 2^20 and every byte, in a heap object CBMC allocates exactly n
# bytes long, so a read on either side of p[0..n) fails. buf.c is real.
# Neither call has a loop, so the global unwind bounds nothing. Measured
# under this script's flags (arm64 macOS, cbmc 6.11.0, kissat,
# /usr/bin/time -l): 481 properties, 0.3 s, 22 MB, and 499 properties,
# 0.3 s, 22 MB once tcp_nonblocking_fail sealed the alert record of a
# failure, code the harness includes and never calls (docs/decisions.md
# 76). With ch_tcp_record_len (docs/decisions.md 294), on 2026-12-06 on
# x86-64 Linux under /usr/bin/time -v: 579 properties, 0.3 s, 20 MB.
launch fast full record_whole_len 2 "" -DCH_TRANSPORT_TCP_NONBLOCKING src/buf.c
# write_parts: ch_write_parts over three parts of up to nine bytes in all,
# at record limits of 1 to 4, with wb_bytes as a byte loop: the
# records hold the parts joined, every record but the last is full, and
# the pending KeyUpdate goes first (the harness states why those bounds).
# tls_write_parts.1 turns once a record, nine times at most, and
# parts_copy_record.0 and parts_skip_empty.0 three times at most, and
# wb_bytes.0 four. tls_write_parts.0 is CH_ASSERT's do-while.
# Measured on 2026-10-31 on an ubuntu-24.04 runner (PROVE_ONLY=write_parts
# PROVE_NO_CACHE=1 /usr/bin/time -v, cbmc 6.11.0, kissat): 386
# properties, 125 s, 1.8 GB peak. With buf.c's memcpy in place of
# proof/wbuf_byte_stub.c the formula passed 6 GB in 19 s.
launch fast full write_parts 2 "tls_write_parts.1:10,parts_copy_record.0:4,parts_skip_empty.0:4,rec_seal.0:5,main.0:10,fill_nondet.0:10,wb_bytes.0:5" proof/wbuf_byte_stub.c
# writable_len: ch_writable_len over any peer_limit and any cap, then its
# answer written through the real ch_write at caps up to 1,630 bytes and a
# peer_limit from 63, with and without a pending KeyUpdate answer, with
# rec_seal, hspost_send_key_update and io_send_all stubbed to their
# contracts. Its record loop, ch_write.1 then and tls_write_parts.1 now,
# turns at most 20 times there. Measured the same way (PROVE_ONLY=writable_len PROVE_NO_CACHE=1):
# 420 properties, 58 s, 185 MB. The harness records the forms that took
# longer. With the send path in tls_write.c, which the harness includes in
# place of tls.c: 71 properties, 77 s, 200 MB at a load average near 25.
# The 349 that went were tls.c's calls, which no path here reaches. With
# the pending answer (docs/decisions.md 138), measured on 2026-10-18 on an
# ubuntu-24.04 runner (PROVE_ONLY=writable_len PROVE_NO_CACHE=1
# /usr/bin/time -v, cbmc 6.11.0, kissat): 118 properties, 210 s, 0.11 GB
# peak. With ch_write as ch_write_parts over one part and wb_bytes as
# proof/wbuf_length_stub.c (docs/decisions.md 167), measured on 2026-10-31
# the same way: 342 properties, 271 s, 0.28 GB peak. The same formula over
# three parts of any lengths returned no verdict in 120 minutes;
# write_parts proves the loop over parts at its own bound.
launch fast full writable_len 2 "tls_write_parts.1:21" proof/wbuf_length_stub.c
# writable_len_suite: the answer through the real ch_write in the
# -DCH_SUITE_AES_GCM build, where ch_write sends a KeyUpdate at an AES-GCM
# write key's ceiling and ch_writable_len counts it, over each of the three
# suites and every write sequence number below the ceiling, with
# hspost_send_key_update stubbed to its contract beside rec_seal and
# io_send_all. Its cap holds three records of the session's own limit, so
# tls_write.1 turns at most four times. writable_len_suite_any proves the
# call safe over any input in that build. Beside each other in one
# formula, the two returned no verdict in 14 minutes, 11.5 of them in
# kissat, at a load average near 20. Measured apart (PROVE_ONLY=<name>
# PROVE_NO_CACHE=1 /usr/bin/time -l ./proof/run.sh fast):
# writable_len_suite 143 properties, 49 s, 72 MB at a load average near
# 11; writable_len_suite_any 72 properties, under a second, 20 MB.
# In the host object (-DCH_CPU_RUNTIME, docs/decisions.md 89), which gets no
# -DCH_NATIVE_WIDEMUL, measured the same way on 2026-10-03
# (PROVE_ONLY=writable_len_suite PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro):
# 143 properties, 44 s, 0.07 GB peak. With the pending answer
# (docs/decisions.md 138), measured on 2026-10-18 on an ubuntu-24.04 runner
# (PROVE_ONLY=writable_len_suite PROVE_NO_CACHE=1 /usr/bin/time -v):
# 169 properties, 45 s, 0.04 GB peak. With ch_write as ch_write_parts and
# wb_bytes as proof/wbuf_length_stub.c (docs/decisions.md 167), measured
# on 2026-10-31 the same way: 393 properties, 62 s, 0.11 GB peak.
launch fast full writable_len_suite 2 "tls_write_parts.1:5" -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME proof/wbuf_length_stub.c
# In the host object (-DCH_CPU_RUNTIME, docs/decisions.md 89), which gets no
# -DCH_NATIVE_WIDEMUL, measured the same way on 2026-10-03
# (PROVE_ONLY=writable_len_suite_any PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro):
# 72 properties, 1 s, 0.02 GB peak. With any key_update_pending, measured on
# 2026-10-18 on an ubuntu-24.04 runner the same way: 78 properties, under
# a second, 0.02 GB peak.
launch fast full writable_len_suite_any 2 "" -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME
# ch_fail: tls.h's contract for every session state and every description
# byte, over a stub of tlsi_fail (docs/decisions.md 164). is_error_alert's
# loop reads 26 entries, so 27 unwinds it. Measured on 2026-10-28
# (PROVE_ONLY=ch_fail PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro): MEASURE.
launch fast full ch_fail 2 "is_error_alert.0:27"
# keysched: 13 s under this script's own flags. Extract and Expand-Label sequencing
# over 32-byte secrets; sha256 is harness.h's stub, since the schedule's
# arithmetic is length handling rather than compression.
launch fast full keysched 120 "" src/ct.c proof/ct_wipe_stub.c
# keysched384: the same harness under CH_HASH_SHA384, every secret,
# transcript hash and PSK at 48 bytes. Measured the same way: 359
# properties, 27 s, 0.28 GB peak; the SHA-256 line above measured 294
# properties, 18 s, 0.18 GB after hash_len joined the signatures.
launch fast full keysched384 130 "fill_nondet.0:209,ct_wipe.0:209" src/ct.c proof/ct_wipe_stub.c
# transcript384: the transcript's two hashes and hsr_transcript_hash,
# transcript_hash_after and hsr_restart_transcript under CH_HASH_SHA384,
# hash_len free over 32 and 48, with both hashes stubbed to their
# contracts; the SHA-512 context stubs' 208-byte fill sets the unwindset.
# Measured the same way: 434 properties, 5 s, 0.05 GB peak. A synthetic
# message buffer of SHA256_LEN in hsr_restart_transcript fails five
# bounds properties at hash_len 48.
launch fast full transcript384 70 "fill_nondet.0:209"
# The same harness under the EXPORTER axis, which compiles two more ks_
# calls and widens hkdf's label cap from 12 to 32. It would be a second
# launch line rather than a define on the one above for quic_step_ca's
# reason: the two builds serialize different-sized info buffers, and a
# proof at one size does not carry to the other.
#
# No launch line: this formula has not been seen to converge. Measured
# under this script's flags on an arm64 development machine, with the
# same -DCH_EXPORTER -DHKDF_LABEL_MAX=32 ct.c the line would carry: no
# verdict in 10 minutes at 1.4 GB with the label length free over 1..32,
# and none in 7 minutes 50 seconds at 1.16 GB with it fixed at 13 and
# 32 and only the label's bytes, the context length and the output
# length free. The base proof above converges in 13 s, so what costs is
# specific to the two exporter calls and not yet located: strlen over
# free bytes and the wider info copy are the suspects, and neither has
# been measured alone. A line here would hang the fast tier, which is
# the mistake CLAUDE.md names. Until it converges, ks_exp_master and
# ks_exporter are covered by bin/exporter_test's cross-checked vectors
# and refusals, and docs/verification.md says not proved.
# epoch: 0 s, 27 MB. The CA arm's own rules. handshake_ca drives the whole CA
# driver and has no launch line: its header records the runs that returned no
# verdict (https://github.com/c4milo/chapulin/issues/37). handshake_psk and
# handshake_pin run the same driver over the stubbed record reader and
# converge. So this proves the part that is specific to the arm -- the
# verdict matching its reported status, and the stored epoch never moving
# backwards -- and leaves the driver's record reading to handshake_psk and
# handshake_pin.
launch fast full epoch 40 "" src/ct.c proof/ct_wipe_stub.c
# Weighted from the measured peak: 694 properties, 2.6 GB RSS in 293 s,
# up from 1.9 GB in 154 s before handle_ticket read the ticket's
# extensions vector, compared rb_left against zero and refused a message
# its fields do not fill (INV-25). Measured again on 2026-09-24 at 211 to
# 226 s and 4.1 to 4.8 GB peak on an M1 Pro, over the slow tier's line
# at the top of this file, so it runs nightly: slow:5 covers that peak.
# With the ks_ calls taking the suite's hash length and the ticket
# carrying psk_len (docs/decisions.md 58): 695 properties, 261 s,
# 4.26 GB peak. With the on_ticket stub asserting that no ticket with a
# lifetime of 0 is handed over (docs/decisions.md 72): 708 properties,
# 230 to 236 s, and 3.85 and 5.68 GB peak on two runs
# (PROVE_ONLY=handshake_post /usr/bin/time -l ./proof/run.sh slow), so
# the weight is 6. With the assertion that a KeyUpdate rekeys only as the
# last message of its input (INV-39): 709 properties, 120 and 125 s, and
# 3.01 and 4.37 GB peak on two runs on 2026-09-27, so the weight stays 6.
# With the assertion that illegal_parameter, for a request_update neither
# 0 nor 1, is the one alert the parser writes (INV-14): 746 properties,
# 111 s, 4.17 GB peak at a load average near 30. With decode_error beside
# it, for a KeyUpdate body that is not one byte and a NewSessionTicket
# whose fields do not fill it (INV-14): 758 properties, 107 s, 5.32 GB
# peak at a load average near 6, under the weight of 6. With the KeyUpdate
# answer sent through hspost_send_key_update, which ch_write shares: 758
# properties, 130 s, 2.43 GB peak at a load average near 15. With the
# ticket zeroed before handle_ticket fills it (docs/decisions.md 79): 759
# properties, 115 s, 3.42 GB peak on 2026-09-29. With internal_error for a
# KeyUpdate answer that could not be sealed or sent (docs/decisions.md 76):
# 765 properties, 139 s, 5.13 GB peak at a load average between 20 and 30
# on 2026-09-29, under the weight of 6. With the answer left to ch_write,
# the run limit, and the assertion that the limit refuses only a KeyUpdate
# the other refusals admit (docs/decisions.md 138), measured on 2026-10-18
# on an ubuntu-24.04 runner (PROVE_ONLY=handshake_post PROVE_NO_CACHE=1
# /usr/bin/time -v bash proof/run.sh slow): 771 properties, 123 s, 1.45 GB
# peak. With the trust a raw or ca ticket names, over any presented ticket,
# external PSK and pin slot, and the trust check over the same slots
# (docs/decisions.md 142): 1002 properties, 673 s, 1.9 GB peak on an M1 Pro
# on 2026-10-19 (PROVE_NO_CACHE=1 proof/prove-one.sh handshake_post), at a
# load average near 106, so the weight stays 6.
launch slow:6 full handshake_post 132 "handle_post_handshake.0:33,fill_nondet.0:130" --object-bits 11 src/buf.c src/ct.c proof/ct_wipe_stub.c src/session.c
# The only launch line that builds the hybrid key exchange
# (https://github.com/c4milo/chapulin/issues/47). kem_secret over any seed,
# any server ciphertext and any server share, with mlkem and x25519 stubbed to
# their headers' contracts — their own harnesses prove the arithmetic, and
# driving a 2400-byte expansion and 256 symbolic multiplies here would be the
# shape docs/proofs.md says not to build. Re-measured with handshake_flight.c
# beside handshake.c: 639 properties, 2.9 s, 74 MB (kissat), where it read 508
# in 3 s and 78 MB before the handlers moved out of the driver. kem_secret
# now wipes the seed h->dz once the dk is expanded from it, and the harness
# asserts all 64 bytes zero on both exits: 641 properties, 3.6 s, 75 MB
# (PROVE_NO_CACHE=1 /usr/bin/time -l over this script). Renamed kem_secret
# when PROFILE=cnsa2 took its ML-KEM-1024 arm (docs/decisions.md 151):
# 671 properties, 12 s, 85 MB at a load average near 30. The hybrid ServerHello
# parser stays unproven: the 256-byte handshake_parser bound cannot hold a
# 1,128-byte key share.
launch fast full hybrid_secret 65 "fill_nondet.0:2401,ct_wipe.0:2401" -DCH_KEX_PQ src/ct.c proof/ct_wipe_stub.c
# The same function under PROFILE=cnsa2 (docs/decisions.md 151): an
# ML-KEM-1024 dk of 3168 bytes, a 32-byte ikm and no x25519, so CH_OK is
# the only exit, and both wipes of the seed hold. Measured through
# proof/prove-one.sh with PROVE_NO_CACHE=1 on 2026-10-25 at a load average
# near 30: 737 properties, 16 s, 101 MB.
launch fast full kem_secret_cnsa2 65 "fill_nondet.0:3169,ct_wipe.0:3169" -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM -DCH_AES_EXTERN -DCH_AES_EXTERN_CONSTANT_TIME src/ct.c proof/ct_wipe_stub.c
# The server's half of the hybrid, and its group choice: srv_kex.c over any
# groups and shares a parsed ClientHello reports, with mlkem_encaps_derand,
# x25519 and ch_rand_bytes stubbed to their headers' contracts, the shape
# hybrid_secret above takes on the client. The harness states the six facts
# it proves beside memory safety, among them the preference, RFC 10024's
# order of the two secrets and the wipes on both exits. Measured (arm64
# macOS, cbmc 6.11.0, kissat, PROVE_ONLY=srv_kex PROVE_NO_CACHE=1
# /usr/bin/time -l over this script, on a machine running other lanes'
# work): 438 properties, 1.4 s, 0.04 GB peak. The same formula with an
# assert of 0 at each of its six arms -- the x25519 share, the hybrid
# share, the refused key, the refused secret and both accepted secrets --
# fails all six, and with srv_kex_secret's two halves swapped it fails
# the two order assertions, so the arms are reached and the order is held.
# With secp256r1 as the third group (docs/decisions.md 63), the three
# p256_ecdh entries stubbed to their contracts and a fill of the 65-byte
# point, measured the same way: 561 properties, 2.7 s, 0.14 GB. A probe
# asserting false at the P-256 share, the refused point and the refused
# P-256 secret fails all three. With both draws through rand_draw, which
# reads the session's configuration (docs/decisions.md 77), measured the
# same way on 2026-09-27: 573 properties, 2.8 s, 0.14 GB. With rand_draw
# writing zero to the bytes before the source runs (docs/decisions.md 141),
# through proof/prove-one.sh with PROVE_NO_CACHE=1 on 2026-10-20 at a load
# average near 106: 603 properties, 18 s, 0.09 GB. With srv_kex_begin
# called over an x25519_base stub, in the pinned amd64 container on
# 2026-10-31: 628 properties, 12 s, 0.09 GB. With ML-KEM-1024 as a fourth
# group, ahead of the others, and the encapsulation stub taking the rank
# (docs/decisions.md 179), the same way on 2026-11-02: 710 properties,
# 7 s, 0.17 GB. With every set of groups left out and the bits
# srv_kex_begin writes from each list srv_config_ok admits
# (docs/decisions.md 260), through proof/prove-one.sh with
# PROVE_NO_CACHE=1 on 2026-12-02, on 4 x86-64 cores: 817 properties, 3 s,
# 0.16 GB.
launch fast full srv_kex 66 "fill_nondet.0:66,same.0:33,zero.0:65,name_groups.0:5,groups_excluded.0:5" src/ct.c proof/ct_wipe_stub.c -DCH_ROLE_SERVER
# The PROFILE=cnsa2 arm of srv_kex.c (docs/decisions.md 162): the
# selection, the share and the secret of ML-KEM-1024 alone, with the
# encapsulation stubbed by its contract under each name a host object's
# dispatch can call. fill_nondet covers the 1,568-byte encapsulation key.
launch fast full srv_kex_cnsa2 34 "fill_nondet.0:1569" src/ct.c proof/ct_wipe_stub.c -DCH_ROLE_SERVER -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA
# The TRUST=webpki client's three-group rules (docs/decisions.md 63):
# handshake_groups.c with ch_rand_bytes, the P-256 keygen and exchange, and
# x25519 stubbed to their headers' contracts, the srv_kex shape on the
# client. The harness states the six facts it proves beside memory safety.
# Measured (cbmc 6.11.0, kissat, PROVE_ONLY=handshake_groups
# PROVE_NO_CACHE=1 /usr/bin/time -l over this script, M1 Pro): 253
# properties, 1.7 s, 0.04 GB. A probe asserting false in each arm -- the
# cookie retry taken, the retry refused under require_pq, the P-256
# secret accepted and refused, and the x25519 secret refused -- fails all
# five, so every arm is reached. With the draw through rand_draw
# (docs/decisions.md 77), measured the same way on 2026-09-27: 259
# properties, 1.9 s, 0.04 GB. With rand_draw writing zero to the bytes
# before the source runs (docs/decisions.md 141), through
# proof/prove-one.sh with PROVE_NO_CACHE=1 on 2026-10-20 at a load average
# near 106: 277 properties, 10 s, 0.05 GB.
launch fast full handshake_groups 66 "fill_nondet.0:66,zero.0:65" -DCH_TRUST_WEBPKI src/ct.c proof/ct_wipe_stub.c
# The parser half of the hybrid build
# (https://github.com/c4milo/chapulin/issues/47). parse_key_share is driven
# directly because handshake_parser bounds its message at 256 bytes and a
# hybrid key_share extension is 1,128: raising that bound would grow the fast
# tier's heaviest formula (9.9 GB) rather than add a second cheap one. Proves
# two facts. First, what hybrid_secret's harness assumes: on acceptance the
# parser returns a whole readable ciphertext inside the bytes it consumed, so
# this proof discharges that assumption. Second, that the group the parser
# records is the one this build offers, the value ch_tls.group reports and
# cfg.require_pq compares. Measured: 661 properties, 1 s, 207 MB (kissat,
# /usr/bin/time -l over this script), and 648 properties, 1 s, 197 MB once
# the EncryptedExtensions parser left the handshake_parser.c it includes.
launch fast full key_share 1200 "fill_nondet.0:1133" -DCH_KEX_PQ src/buf.c
# The same arm in the build that offers two groups with a key share for each
# (docs/decisions.md entry 53): -DCH_TRUST_WEBPKI turns on CH_KEX_TWO_GROUPS,
# where a ServerHello may select x25519 with a 32-byte share beside the
# hybrid one, and a retry key_share is refused as in every build. cfg.h
# refuses -DCH_KEX_PQ beside it. The harness states the x25519 shape's
# contract beside the hybrid one. That require_pq refuses an x25519
# selection is hsf_accept_server_hello's check, and bin/webpki_session_test
# tests it; this formula holds the parser alone. Measured (cbmc 6.11.0,
# kissat, PROVE_NO_CACHE=1 /usr/bin/time -l over this script): 696
# properties, 1.5 s and 1.6 s in two runs, 0.22 GB peak, where the formula
# with the retry shape the arm no longer accepts measured 704 properties,
# 1.4 s, 0.21 GB. The same formula with an assert of 0 in the x25519 arm
# and in the hybrid arm fails both, so both arms are reached. With
# secp256r1 listed without a share (docs/decisions.md 63) the arm takes two
# more shapes, a ServerHello selecting secp256r1 with a 65-byte point and a
# retry naming secp256r1, which a one-group build still refuses: 740
# properties, 1.3 s, 0.23 GB (PROVE_ONLY=key_share_webpki PROVE_NO_CACHE=1
# /usr/bin/time -l), and a probe in each of the two new arms fails both.
launch fast full key_share_webpki 1200 "fill_nondet.0:1133" -DCH_TRUST_WEBPKI src/buf.c
# handshake_message.c was the last library source no harness compiled
# (https://github.com/c4milo/chapulin/issues/33). Beyond memory safety this
# checks the constant handshake.c asserts CH_TX_STAGE against: at CH_HELLO_MAX
# the build always succeeds, so the bound is sufficient rather than plausible.
# wbuf is real here — refusing to overflow is its contract, and the point is
# that the builder uses it correctly. fill_nondet.0 is the only loop in the
# goto model (`cbmc --show-loops`): wb_bytes copies with memcpy and has
# none, so the wb_bytes.0 entry this line carried from the day it was
# written matched nothing and is gone
# (https://github.com/c4milo/chapulin/issues/136). Measured: 486
# properties, 3 s, 61 MB (kissat).
launch fast full hello_build 400 "fill_nondet.0:321" src/buf.c
# hello_build_webpki: the builder's TRUST=webpki arm — the server_name
# extension over any hostname of up to CH_HOSTNAME_MAX bytes and none at
# length 0, the ALPN extension over any offer of up to CH_ALPN_MAX names
# of up to CH_ALPN_NAME_MAX bytes, the five signature schemes, and the
# server_certificate_type offer of SPKI pins, which the harness stubs to
# answer every offer webpki_cert_types_offered can give, and the two key
# shares, the one secp256r1 share of a retry hello, or the hybrid one
# alone under a nondet require_pq (docs/decisions.md entries 53 and 63) —
# against that build's CH_HELLO_MAX of 2396, which the certificate path in
# a resuming hello raised from 2371 (docs/decisions.md 55) and the third
# listed group from 2394. The sufficiency assertion is tight: moved to
# CH_HELLO_MAX - 1 it fails, and a probe asserting false after the
# two-type offer is written
# fails too, so that arm is reached; a probe in each require_pq arm of
# write_two_groups fails both, and so does one asserting that no secp256r1
# retry hello is built. With the retry arm (docs/decisions.md 63):
# 602 properties, 109 s, 0.19 GB (PROVE_ONLY=hello_build_webpki
# PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro, other lanes' work on the
# machine). The two ALPN loops carry their own bounds
# because the global 400 unrolled both past the array they walk, and
# CBMC then ran out of addressed objects (--object-bits, 256) rather than
# returning a verdict. Measured (cbmc 6.11.0, kissat, PROVE_NO_CACHE=1
# /usr/bin/time -l over this script): 584 properties, 62 s, 170 MB with
# one key share, and 602 properties, 65 s and 88 s in two runs, 160 MB,
# with both. With signature_algorithms and server_certificate_type in the
# pre_shared_key arm too: 602 properties, 79 s, 160 MB, and the assertion
# moved to CH_HELLO_MAX - 1 still fails. An assertion that a PSK hello ends
# with its binders list, which would make pre_shared_key's position a
# proof, returned no verdict in nine minutes at 5.7 GB of kissat, so it is
# not here and the tests hold that order.
launch fast full hello_build_webpki 400 "fill_nondet.0:321,main.0:9,write_alpn.0:9" -DCH_TRUST_WEBPKI src/buf.c
# hello_build_suite: the same builder in the SUITE=aesgcm TRUST=webpki
# client, whose cipher_suites are suite.h's default order or a caller's
# list of 1 to SUITE_HELD_COUNT code points, and whose ticket may carry a
# SHA-384 binder (docs/decisions.md 80). -DCH_CPU_RUNTIME answers ct.h's
# refusal of the suite define, and the harness takes any ch_cfg.cpu, so
# the default order is the three suites or ChaCha20 alone by the
# CH_CPU_CONSTANT_TIME_AES bit (docs/decisions.md 89); the builder runs no
# cipher, so no AES source is compiled. main.1 is the loop that fills the list and
# write_cipher_suites.0 the loop that writes it, each at most three
# suites. Measured (cbmc 6.11.0, kissat, PROVE_ONLY=hello_build_suite
# PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro): 659 properties, 131 s,
# 0.17 GB. A probe asserting that no hello over a three-suite list is
# built fails, and so does one asserting that no hello with a SHA-384
# binder is built, so both arms are reached. The sufficiency assertion is
# tight here too: moved to CH_HELLO_MAX - 1 it fails.
# In the host object (-DCH_CPU_RUNTIME, docs/decisions.md 89), which gets no
# -DCH_NATIVE_WIDEMUL, measured the same way on 2026-10-03
# (PROVE_ONLY=hello_build_suite PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro):
# 671 properties, 165 s, 0.17 GB peak.
launch fast full hello_build_suite 400 "fill_nondet.0:321,main.0:9,main.1:4,write_alpn.0:9,write_cipher_suites.0:4" -DCH_TRUST_WEBPKI -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME src/buf.c
# x509: primitives concrete (both variants), the walker with stubbed
# primitives. The ECDSA walker proves the full two-entry bound in
# every check; the RSA walker's formula is a SAT heavyweight, so it
# runs in the slow tier at the single-max-RSA-certificate bound.
# Weights are measured peaks (kissat): der 1.4 GB, parse_ecdsa
# 2.4 GB (down from 5.6 with the typed stub stores), parse rsa
# 7.1 GB. Re-measured under run.sh (PROVE_ONLY=<name> PROVE_NO_CACHE=1
# /usr/bin/time -l) on 2026-09-27: x509der 939 properties, 42 s, 2.5 GB
# and 8.6 million clauses at a load average near 2; x509der_ecdsa 915,
# 47 s, 2.9 GB and 8.1 million at a load average of 27 to 49;
# parse_ecdsa 983, 835 s, 7.1 GB and 10.0 million at a load average of 5
# to 257, so its weight is now 8.
# The ML-DSA-87 variants (docs/decisions.md 157), and the two walkers
# again after x509.c's signed_part, measured under run.sh
# (PROVE_ONLY=<name> PROVE_NO_CACHE=1 /usr/bin/time -l) on 2026-10-26,
# with a watcher that stops a run past 8 GB resident (cbmc 6.11.0,
# kissat): x509der_mldsa 906 properties, 70 s, 3.9 GB, its SPKI arm over
# a 2624-byte buffer of its own; x509parse_mldsa 990, 580 s, 4.9 GB;
# x509parse_ecdsa 983, 877 s, 7.8 GB; x509parse 983, 2032 s, 8.1 GB.
# x509parse_mldsa's SPKI stub hands back the 2592-byte key in an object
# of its own: a list that held it took the formula past 8 GB at 2640
# bytes. Probes of assert(0) at its CH_OK tail and at the leaf-under-
# intermediate refusal each fail at the 256-byte bound.
# All four keep fixed arrays where webpki_cert takes a heap object of
# the input's exact length (docs/proofs.md). As heap objects, x509der's
# inputs made 6.5 million clauses but peaked at 4.9 GB in 52 s, and at
# 5.2 GB in 48 s with every object freed only at the end. parse_ecdsa's
# list made 23.5 million clauses and had no verdict after 11 minutes.
# parse rsa's list made 23.5 million clauses against the fixed array's
# 29.5 million, with 5.0 million variables against 3.5 million, and it
# shares its harness with parse_ecdsa, so it keeps the array too.
# The nightly of 2026-10-29 failed x509parse at its memory cap: every
# property passed, then kissat died as it grew one array from 4 to 8 GB
# (https://github.com/c4milo/chapulin/issues/210). ct_memeq's body made 28
# of the 29.5 million clauses, because it read each compared byte of the
# list at a symbolic offset. The three walkers now stub ct_memeq to its
# contract, as webpki_chain does, and link no ct.c. Measured on
# 2026-10-30 in an amd64 container with the nightly's cbmc and kissat:
# x509parse 968 properties, 1.35 million clauses, 494 s, 0.97 GB of
# address space; x509parse_ecdsa 968, 352 s, 0.88 GB; x509parse_mldsa
# 975, 279 s, 0.89 GB.
# The provisioning path (https://github.com/c4milo/chapulin/issues/39),
# proved in three pieces because the decoder is the shape bounded model
# checking pays most for: a per-character state machine over symbolic
# bytes, measured at roughly the third power of the input length.
#
# pem_step carries the weight. It proves pad_ok against RFC 4648
# section 3.5. It proves base64_step's invariant from an ARBITRARY state
# and any class, so induction over it holds at any length, not just the
# driver's bound. It proves match_line against both boundaries of each of
# the four labels. base64 proves base64_class against section 4's table
# and pem.c's four classes on all 256 bytes, and base64.c holds that
# function in constant time (docs/decisions.md 131). Measured 0.3 s,
# 25 MB, 550 properties before the labels. With the labels and the
# classes, under run.sh (PROVE_ONLY=<name> PROVE_NO_CACHE=1, kissat,
# capped by resident size), on 2026-10-13 at a load average near 12:
# pem_step 553 properties, 2 s, 0.22 GB; base64 4 properties, under 1 s.
# pem_begins_boundary took pem_begins_block's place, and pem_step proves
# its answer exact. Later on 2026-10-13, at a load average near 56: 556
# properties, 2 s, 0.11 GB.
#
# pem proves the whole entry at the SHIPPED caps with the input length
# bounded. 64 is the floor. The shortest input that the decoder accepts is
# 57 bytes, and at 56 the CH_OK arm is unreachable. Its assertion then
# passes vacuously while the run still says SUCCESSFUL. An assertion of 0
# there confirms it. Measured at 64: 63 s / 1.4 GB rsa, 71 s / 1.5 GB
# ecdsa, 551 properties. Higher bounds converge and cost more, and they
# cover no new shape: 80 is 195 s / 4.6 GB, 160 is 1348 s / 7.3 GB. The
# differential in test/diff_pem.h runs the full range to CH_PEM_MAX
# against the Lean oracle, so the extra bound buys quantum count rather
# than coverage. What no bound here proves is stated in
# docs/verification.md. Measured with the label table and the wipe of the
# base64 state (docs/decisions.md 131), on 2026-10-13 at load averages of
# 12 to 27: pem 553 properties, 121 s, 2.5 GB; pem_ecdsa 553, 114 s,
# 2.1 GB. With the body loop on base64_class's classes, at load averages
# of 43 to 80: pem 553, 242 s, 2.2 GB; pem_ecdsa 553, 96 s, 2.4 GB.
#
# pem_one drives pem_decode_one over the three labels of a key file, at
# the same bound. It writes into the key's buffer or into the EC
# PARAMETERS block's buffer of 10 bytes. The bound covers EC PRIVATE KEY.
# Its boundary lines are 30 and 28 bytes, and the END line needs no
# terminator. So the shortest input that the decoder accepts is 63
# bytes. An assertion of 0 in the CH_OK arm, with the label held to EC
# PRIVATE KEY, fails (138 s, 1.3 GB). So that arm is reached. Measured:
# 551 properties, 127 s, 2.0 GB at a load average near 25. With the EC
# PARAMETERS label and its buffer (docs/decisions.md 131), on 2026-10-13
# at a load average near 15: 551 properties, 79 s, 3.0 GB. An assertion
# that no EC PARAMETERS block is accepted in its own buffer fails (91 s,
# 2.0 GB). So that arm is reached too.
#
# pem_blocks proves pem_blocks_init and pem_blocks_next over 64 bytes of
# text. Those are the text rules between a chain's and a bundle's blocks,
# and the name of each block's DER. pem.c's two calls are stubbed to what
# pem and pem_step prove. 64 bytes hold two of the stub's blocks of 27
# bytes or more and the gaps around them. The driver calls
# pem_blocks_next three times: two calls that read a block and one that
# ends the run. The first form of this proof ran out of cbmc's 256
# objects. It had a loop over lines around a loop over a line's bytes,
# and a copy of the reader per byte. The next form had one loop over the
# bytes and one copy per gap. That was pem_read_certificates, the run's
# reader before the caller sized its buffers: 478 properties, 187 s,
# 3.3 GB at a load average near 17. As pem_blocks_next, one block a call
# into a buffer of up to 8 bytes (docs/decisions.md 131), on 2026-10-13 at
# a load average near 16: 504 properties, 164 s, 1.9 GB. A driver of
# four calls took 184 s and 4.7 GB for the same verdict. An assertion
# that no call after the first reads a block fails under each rule (30 s
# and 125 s). So the bound covers the second block.
# The bundle's rule of 2026-10-13 stops the scan at the first
# "-----BEGIN ", and the stubs now record what the scan asked. With those
# assertions, later that day at a load average near 30: 559 properties,
# 215 s, 2.1 GB. Three probes fail, and no other assertion (502 s,
# 2.3 GB). One says that no bundle reads a second block. One says that
# "-----BEGIN " inside a line never refuses. One says that the scan
# after a block never ends the run. So the formula reaches each new arm.
# A review then found that no assertion placed the scan's first
# question: a mutant that skipped the text's first byte unasked passed
# all 559. The driver now gives the stubs the offset of the text's first
# byte. Two assertions hold the first question there, and hold that a
# call that asked about no byte had no text. On 2026-10-14: 574
# properties, 196 s and 3.8 GB at a load average near 30, and 172 s and
# 3.2 GB near 45. The form before it took 326 s and 2.4 GB near 35. A
# driver that computed the offset under the bundle's rule alone took
# 154 s and 4.4 GB, so the weight is 5. That mutant fails those two
# assertions and no other (280 s, 2.7 GB). So does a mutant that skips
# the text's first line (551 s, 3.6 GB).
#
# x509_pem proves the certificate walk and the P-256 key compare over any
# input of up to 2^40 bytes, a heap object of its exact length. The
# three x509_der.h primitives are stubbed to what x509der proves. 2^40
# stands for no cap, since the key call passes its caller's leaf with no
# cap of its own. Measured: 514 properties, 178 s, 0.36 GB at a load
# average near 13; at 3,073 bytes, 39 s and 0.09 GB. Over the real
# primitives the walk alone had no verdict in 300 s at a load average
# near 30. x509_pem_key proves the two key readers over the real
# primitives and a heap DER of up to one past CH_PEM_KEY_DER_MAX: 1040
# properties, 16 s, 0.51 GB. It adds x509_pem_parameters_are_p256 over a
# heap DER of up to one past CH_PEM_PARAMETERS_DER_MAX. On 2026-10-13 at a
# load average near 15: 1062 properties, 12 s, 0.55 GB.
#
# pem_files proves the three calls of pem_files.h, with every reader below
# them stubbed to what its own harness proves. Its first form gave each
# call up to twelve entries. Each pass made the four locals that
# is_certificate passes by address. So the unwindset held the loops over
# the blocks to 13: 894 properties, 235 s, 1.4 GB at a load average near
# 26. Now the caller sizes the buffers (docs/decisions.md 131). The harness
# gives up to 4 entries and 16 bytes of DER. The unwindset holds the loops
# to 6, one past the fifth block that a call refuses. pem_files_host
# runs the same harness in a host object, where the cpu value picks the
# multiply. The stub of x509_pem_parameters_are_p256 requires the DER
# that pem_read_block wrote, and no other byte of its buffer
# (inv05-pem-key-parameters-length-unchecked). On 2026-10-13 at a load
# average near 33: pem_files 1006 properties, 30 s, 0.73 GB;
# pem_files_host 1006 properties, 21 s, 0.74 GB.
# A run with four probes fails each probe in both objects (28 s, 0.9 GB).
# Two probes accept a chain and a bundle of two or more blocks that fill
# the caller's entries. Two accept a key under its EC PARAMETERS block and
# a key alone. So the formulas reach every arm.
# With each key file's run through pem_blocks under the bundle's rule and
# the stubs recording each run's labels (docs/decisions.md 170), measured
# on 2026-10-31 on an ubuntu-24.04 runner (PROVE_ONLY=<name>
# PROVE_NO_CACHE=1 /usr/bin/time -v): pem_files 900 properties, 341 s,
# 3.7 GB peak; pem_files_host 900 properties, 339 s, 3.6 GB peak.
# With the key call's leaf NULL or a buffer (docs/decisions.md 275),
# measured on 2026-12-04 on an x86-64 Linux container at a load average
# near 1, peak from getrusage of the children: pem_files 1128 properties,
# 281 s, 2.56 GB peak; pem_files_host 1128 properties, 335 s, 2.55 GB.
#
# x509ca proves the provisioning walk over any input, with the DER
# primitives stubbed to the contracts x509der proves. Measured 7 s /
# 0.34 GB rsa, 5 s / 0.15 GB ecdsa, 730 properties. x509ca_mldsa sets
# CH_X509_MAX to 2688 in place of 7808, which passed 8 GB in 17 s, and
# unwinds the wipe and the harness's check of the 2592-byte key: 760
# properties, 24 s, 2.6 GB (docs/decisions.md 157).
launch fast full base64 66 "" -DCH_JWS -DCH_SCRAM src/base64.c
launch fast full pem_step 66 "" src/base64.c src/buf.c src/ct.c proof/ct_wipe_stub.c
launch fast full pem_step_ecdsa 66 "" src/base64.c src/buf.c src/ct.c proof/ct_wipe_stub.c
launch fast:3 full pem 66 "" -DCH_PROOF_PEM_LEN=64 src/base64.c src/buf.c src/ct.c proof/ct_wipe_stub.c
launch fast:3 full pem_ecdsa 66 "" -DCH_PROOF_PEM_LEN=64 src/base64.c src/buf.c src/ct.c proof/ct_wipe_stub.c
launch fast:3 full pem_one 66 "" -DCH_PROOF_PEM_LEN=64 src/base64.c src/buf.c src/ct.c proof/ct_wipe_stub.c
# One rule for a chain, a key file and a bundle, and a label the caller
# names (docs/decisions.md 170), measured on 2026-10-31 on an ubuntu-24.04
# runner (PROVE_ONLY=pem_blocks PROVE_NO_CACHE=1 /usr/bin/time -v, cbmc
# 6.11.0, kissat): 544 properties, 144 s, 0.76 GB peak.
launch fast:5 full pem_blocks 66 "" -DCH_PROOF_BLOCKS_LEN=64 src/buf.c
launch fast full x509_pem 66 "" src/buf.c
launch fast full x509_pem_key 33 "ct_memeq.0:22" src/x509_der.c src/buf.c src/ct.c proof/ct_wipe_stub.c
launch fast:4 full pem_files 152 "ch_chain_from_pem_tcp_blocking.4:6,ch_anchors_from_pem_tcp_blocking.4:6,ch_crls_from_pem_tcp_blocking.4:6" -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI src/buf.c src/ct.c proof/ct_wipe_stub.c
launch fast:4 full pem_files_host 152 "ch_chain_from_pem_tcp_blocking.4:6,ch_anchors_from_pem_tcp_blocking.4:6,ch_crls_from_pem_tcp_blocking.4:6" -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI -DCH_CPU_RUNTIME src/buf.c src/ct.c proof/ct_wipe_stub.c
# The RSA key call (docs/decisions.md 184), measured on 2026-11-03 in the
# chapulin-lab:amd64 container on the M1 at a load average near 19
# (PROVE_ONLY=<name> PROVE_NO_CACHE=1 /usr/bin/time -v). x509_pem_rsa
# proves the PKCS #8 reader and the key compare over the DER stubs of
# proof/x509_der_layer.h, at 2^40 bytes: 590 properties, 688 s, 0.26 GB.
# Over the real primitives the reader at CH_PEM_RSA_KEY_DER_MAX gave no
# verdict in 20 minutes. x509_pem_rsa_integer proves
# x509_pem_integer_to_bytes at the two field lengths of the bound of 384
# and its contract over fields of up to 6 bytes: 992 properties, 1114 s,
# 1.6 GB. At a symbolic field length it gave no verdict in 25 minutes.
# pem_files_rsa and pem_files_rsa_host prove the call over its stubs:
# 940 properties, 34 s, 0.23 GB, and 944 properties, 170 s, 0.48 GB.
# With a NULL leaf too (docs/decisions.md 275), on 2026-12-04 on an
# x86-64 Linux container at a load average near 0.5: 945 properties, 5 s,
# 0.20 GB, and 954 properties, 29 s, 0.45 GB.
# Their first stubs wrote whole fields and ran the solver out of memory.
launch fast full x509_pem_rsa 8 "" -DCH_ROLE_SERVER src/buf.c
launch slow:2 full x509_pem_rsa_integer 9 "x509_pem_integer_to_bytes.2:514,x509_pem_integer_to_bytes.3:514" -DCH_ROLE_SERVER src/x509_der.c src/buf.c src/ct.c proof/ct_wipe_stub.c
launch fast full pem_files_rsa 1802 "" -DCH_ROLE_SERVER src/buf.c src/ct.c proof/ct_wipe_stub.c
launch fast full pem_files_rsa_host 1802 "" -DCH_ROLE_SERVER -DCH_CPU_RUNTIME src/buf.c src/ct.c proof/ct_wipe_stub.c
launch fast:1 full x509ca 400 "fill_nondet.0:1537" src/buf.c src/ct.c proof/ct_wipe_stub.c
launch fast:1 full x509ca_ecdsa 400 "fill_nondet.0:1537" src/buf.c src/ct.c proof/ct_wipe_stub.c
launch fast:1 full x509ca_mldsa 400 "fill_nondet.0:2689,ct_wipe.0:2593,main.0:2593" src/buf.c src/ct.c proof/ct_wipe_stub.c
# The TRUST=webpki pieces that read no certificate. webpki_time proves
# the Time reader over 40 nondet bytes from any reader state and the
# clock packer over every uint64. The packer's order, a later clock
# never packing lower, is left to the Lean model and the differential,
# because asserting it over two nondet clocks returned no verdict in 30
# minutes where the rest closes in seconds (the harness header says
# so). webpki_name proves the hostname shape check at its real
# 253-byte bound, and the per-entry dNSName compare with a 253-byte
# host and a presented name of up to 1024 bytes, the Extension bound;
# fill_nondet.0:1025 unwinds the fill of that name. The walk over a
# whole GeneralNames is webpki_san below, because one formula holding
# both wrote a 7.9 GB CNF at a 64-byte GeneralNames and returned no
# verdict. webpki_san splits that walk the way pem_step and pem split
# the PEM decoder: one entry (read_entry) from any reader state at the
# real 1024-byte GeneralNames bound, and the loop over it at 32 bytes,
# the bound where the unrolled loop converges. The same formula with
# the loop at 64 bytes ran in kissat for 16 minutes with no verdict,
# and before the split the whole walk at 1024 bytes was still
# converting SSA at 30 minutes. The entry's contract, position forward
# by two or more and never past the end, is the induction step that
# extends the loop's proof to any length. Measured (cbmc 6.11.0,
# kissat, /usr/bin/time -l, plus cbmc and kissat resident size summed
# once a second): webpki_time 1065 properties, 4.3 s, 80 MB;
# webpki_name 1019 properties, 171 s, 9.4 GB peak for one process
# (maximum resident set size 9430302720 bytes under /usr/bin/time -l,
# run alone through PROVE_ONLY on 2026-09-16 with no other proof
# beside it). Two earlier readings, 205 s at 4.9 GB for this formula
# and 5.8 GB for the 977-property one, were taken while other proofs
# held 6 GB of swap, and resident size reads low under swap. The
# 9.4 GB reading is above the fast:7 weight the launch line carries;
# webpki_san 975
# properties, 234 s, 2.6 GB for one process and 3.1 GiB summed, which
# fast:4 covers.
#
# webpki_name and webpki_san keep fixed arrays where webpki_cert takes a
# heap object of the input's exact length (docs/proofs.md). Under run.sh
# (PROVE_ONLY=<name> PROVE_NO_CACHE=1 /usr/bin/time -l) on 2026-09-27:
# webpki_name 1019 properties, 208 s, 5.2 GB and 14.8 million clauses at
# a load average of 18 to 79. With the host and the name as heap
# objects its formula grew to 41.5 million clauses and returned no
# verdict in 30 minutes at a load average of 3 to 368, because both
# calls read the host at every position from an offset they compute.
# webpki_san 1011 properties, 213 s of wall time and 209 s of CPU,
# 2.6 GB and 6.5 million clauses at a load average of 4 to 17. With
# read_entry's content as a heap object it held 3.8 million clauses, but
# took 317 s of CPU at 2.9 GB, and 321 s of CPU at 1.6 GB against 236 s
# at 2.1 GB in a second pair of runs.
launch fast full webpki_time 41 "" src/buf.c src/x509_der.c src/ct.c proof/ct_wipe_stub.c
launch fast:7 full webpki_name 254 "fill_nondet.0:1025" src/buf.c src/x509_der.c src/ct.c proof/ct_wipe_stub.c
launch fast:4 full webpki_san 17 "fill_nondet.0:1025,webpki_match_san.0:17" -DCH_PROOF_SAN_LEN=32 -DCH_PROOF_HOST_LEN=16 src/buf.c src/x509_der.c src/ct.c proof/ct_wipe_stub.c
# webpki_common_name: the commonName reader of a leaf with no
# subjectAltName under a flagged anchor (docs/decisions.md 296), split as
# webpki_san is. One attribute from any reader state over a SET of up to
# 256 bytes, then the whole reader over a Name of up to 32 bytes. That
# Name leaves 30 bytes of content, and each SET that is not refused takes
# 8 or more of them, its header and an attribute of 6 bytes or more, so
# the loop over the SETs (read_common_name.1) runs at most 3 times and
# the loop over one SET's attributes (read_common_name.0) at most 4. A
# value in that Name is 19 bytes at most, which first_label_len walks.
# With the default bound of 17 on both loops the formula passed the
# 4 GB memory cap in 12 minutes. With these bounds, measured on
# 2026-12-07 under this file's flags on 4 x86-64 cores at a load average
# near 5 (cbmc 6.11.0, kissat 4.0.4, PROVE_ONLY=webpki_common_name
# PROVE_NO_CACHE=1, time): 1076 properties, 1150 s wall and 742 s of
# CPU, with kissat at 1.0 GB resident by ps.
launch fast:4 full webpki_common_name 17 "fill_nondet.0:257,read_common_name.0:6,read_common_name.1:5,first_label_len.0:21" -DCH_PROOF_SUBJECT_LEN=32 -DCH_PROOF_HOST_LEN=16 src/buf.c src/x509_der.c src/ct.c proof/ct_wipe_stub.c
# The TRUST=webpki certificate parser and its extension walk. Every
# number below is cbmc 6.11.0 with kissat under /usr/bin/time -l on a
# 10-core development machine, measured while other proofs ran beside
# it; "under run.sh" means PROVE_ONLY through this script's own launch.
#
# webpki_cert proves webpki_parse_certificate over any bytes up to one
# past CH_WEBPKI_CERT_MAX and any arm value, with the four readers it
# hands fields to stubbed to the contracts their own harnesses prove and
# the DER primitives real. Under run.sh: 1200 properties, 189 s, 3.7 GB.
# The same formula with an assert of 0 at its CH_OK tail fails that one
# assert (1 of 1201, 300 s, 4.4 GB), so the tail is reached; fast:5
# covers that peak. Re-measured under run.sh when the parser started
# recording the SubjectPublicKeyInfo TLV, which the tail now asserts
# lies inside tbs around the key: 1232 properties, 222 s, 3.2 GB.
#
# The extension walk splits the way webpki_san does, because a harness
# cannot replace its statics with their contracts, so every composition
# unrolls the readers below it. webpki_ext proves the pieces that read
# one element at the real 1024-byte bound (one KeyPurposeId and
# x509_read_extension from any reader state, basicConstraints over any
# extnValue) and the purposes loop at 64 bytes. Under run.sh: 1217
# properties, 386 s, 3.0 GB; run apart, the x509_read_extension half
# peaked at 5.0 GB in 54 s, which slow:5 covers. The three pieces at the
# 1024-byte bound now read heap objects of exactly their input's length,
# as in webpki_cert_key. Under run.sh (PROVE_ONLY=webpki_ext
# PROVE_NO_CACHE=1 /usr/bin/time -l) the fixed arrays measured 1217
# properties, 448 s with 375 s of CPU, 2.95 GB and 8.9 million clauses at
# a load average of 9 to 270, and the heap objects 1219 properties, 482 s
# with 393 s of CPU, 2.05 GB and 3.2 million clauses at a load average
# of 4 to 181: the clauses fell and the time did not. An assert in each
# piece's success path, a purpose ending at the end of a full value, an
# extension of CH_WEBPKI_EXT_TLV_MAX bytes and a pathLenConstraint of
# 32767, fails all three (3 of 1222, 529 s, 1.47 GB), so each piece is
# reached at its bound. slow:4 covers 3.3 GB, the highest peak seen from
# these formulas.
#
# The decoders of the two key identifiers (part 2) and id_repeats over
# a table of up to 15 extnIDs of 1 to 16 bytes (part 32) joined the
# line when the walk began to refuse a repeat of any extension
# (docs/decisions.md 263). Under run.sh (PROVE_ONLY=webpki_ext
# PROVE_NO_CACHE=1 /usr/bin/time -v), in an Ubuntu x86-64 container with
# the pinned cbmc and kissat, beside a differential run: 1426
# properties, 1157 s, 1.17 GB. An assert that each decoder answers 0,
# that no entry is equal, and that a table of 15 holds an equal entry
# fails all four (4 of 1337 with parts 2 and 32 alone, 370 s, 0.42 GB),
# so each is reached at its bound.
#
# webpki_ext_one judges one Extension from any reader and walk state
# over a list of up to CH_PROOF_ONE_LEN bytes: at 64 bytes 249 s and
# 1.6 GB; at 96 bytes 900 s and 2.6 GB, and under run.sh 1217
# properties, 1278 s, 2.4 GB; at 128 bytes no verdict in 31 minutes. So
# it runs at 96 bytes in the slow tier. Since it returns the extnID it
# read and decodes the key identifiers, under run.sh in the container
# above: 1354 properties, 1400 s, 1.9 GB, beside webpki_ext_walk for the
# last 8 minutes.
#
# webpki_ext_walk runs webpki_read_extensions whole over up to
# CH_PROOF_EXT_LEN bytes read from their first byte. From any reader
# state the walk converged at 32 bytes (314 s, 3.0 GB), where an assert
# of 0 on each arm's success tail showed neither tail reached, and at
# 40 bytes (1583 s, 5.3 GB); at 48 and 64 bytes it returned no verdict
# in 31 minutes, kissat at 7.4 GB in one 64-byte run. From the first
# byte it converged at 48 bytes (1218 properties, 1519 s, 3.0 GB; under
# run.sh 1255 s, 5.0 GB), the first measured bound that holds the leaf's
# shortest accepted field of 47 bytes, and returned no verdict at 64
# bytes in 30 minutes. At 48 bytes an assert of 0 on each arm's success
# tail fails both (2 of 1220, 2687 s, 7.5 GB), so both tails are
# reached. So it runs at 48 bytes in the slow tier. Since it keeps the
# extnIDs it read and decodes the key identifiers, under run.sh in the
# container above: 1294 properties, 4322 s, 5.2 GB, beside webpki_ext_one
# for the first 8 minutes. slow:6 covers that peak.
#
# webpki_ext_harness.c calls each part only in the lines whose
# CH_PROOF_PARTS bit names it, and cbmc drops a static function nothing
# calls, so a change to one part's code leaves the other lines' goto
# models and reach shares alone. cbmc --show-properties lists 1188
# properties for webpki_ext_one and 1168 for webpki_ext_walk, where all
# three lines listed 1215 when every part was in every model; each
# property that left was in a part the line does not run.
#
# Re-measured under run.sh when the reader stubs moved to
# proof/webpki_cert_stubs.h, webpki_parse_certificate took its head from
# read_certificate_head and read_tbs_key, and webpki_read_certificate_key
# joined the file unreached here (docs/decisions.md 65), on an arm64 macOS
# development machine: 1250 properties, 217 s at 3.8 GB with one other
# proof running, 212 s at 5.6 GB beside a differential run, and 217 s at
# 6.2 GB alone. fast:7 covers the highest of those peaks. Re-measured when
# read_certificate_head took its cap as a parameter, CH_WEBPKI_CERT_MAX
# from the call this harness proves: 1250 properties, 205 s, 4.7 GB at a
# load average of 3 to 6. The certificate is now a heap object of exactly
# n bytes, as in webpki_cert_key. Under run.sh (PROVE_ONLY=webpki_cert
# PROVE_NO_CACHE=1 /usr/bin/time -l) the fixed array measured 1250
# properties, 224 s, 4.54 GB and 21.3 million clauses at a load average
# of 5 to 7, and the heap object 1252 properties, 133 s, 0.67 GB and 1.3
# million clauses at a load average of 3 to 5. An assert at the CH_OK
# tail that n is under CH_WEBPKI_CERT_MAX fails that one assert (1 of
# 1253, 167 s, 0.70 GB), so a certificate at the cap reaches the tail.
# The tier's default weight covers that peak. With the answer the parse
# records in webpki_cert.values (docs/decisions.md 265), on 2026-12-04 on
# x86-64 Linux beside two other proofs: 1375 properties, 155 s, 0.20 GB.
launch fast full webpki_cert 17 "ct_memeq.0:16" -DCH_TRUST_WEBPKI src/x509_der.c src/buf.c src/ct.c proof/ct_wipe_stub.c
# webpki_cert_anchor: the same harness over webpki_parse_anchor_certificate,
# the parse of an anchor's own certificate (docs/decisions.md 263), whose
# serialNumber and signature fields are framed and not judged and whose
# dates webpki_read_anchor_time reads. One formula over both parses
# failed at the runner's memory cap beside another proof, so each parse
# has its own line, and webpki_cert's measurements above stand. Under
# run.sh (PROVE_ONLY=webpki_cert_anchor PROVE_NO_CACHE=1 /usr/bin/time -v)
# it took 286 s and 108 MB at a load average of 4 to 6 on x86-64 Linux.
# With the answer the parse records: 1374 properties, 330 s, 108 MB.
# The tier's default weight covers that peak.
launch fast full webpki_cert_anchor 17 "ct_memeq.0:16" -DCH_TRUST_WEBPKI src/x509_der.c src/buf.c src/ct.c proof/ct_wipe_stub.c
# webpki_cert_key proves webpki_read_certificate_key, the reader a leaf
# pinned with no anchor goes through, over the same stubs, with x509_skip
# real for the fields it frames after the key, and over a certificate of
# any n bytes up to one past CH_WEBPKI_LEAF_PIN_CERT_MAX, the cap under
# pins alone (docs/decisions.md 65): its pointers land inside the
# certificate as webpki_cert's do, the extensions reader never runs, and
# the fields it does not write keep the caller's values. The certificate
# is a heap object of exactly n bytes, as in record_whole_len, because
# cbmc 6.11 gives each read at a symbolic offset into a fixed-size array
# clauses in proportion to the array's length, with --arrays-uf-always or
# without it. At this bound a fixed array of
# CH_WEBPKI_LEAF_PIN_CERT_MAX + 1 bytes proved 1304 properties in 754 s
# with kissat at 9.1 GB over 78 million clauses, more than webpki_pin's
# 7.4 GB, whose kissat address space on the nightly runner grew to its
# 13 GB cap. The heap object's formula has 0.8 million clauses.
# Under run.sh (cbmc 6.11.0, kissat, PROVE_NO_CACHE=1 /usr/bin/time -l,
# load average 3 to 4 on a 10-core arm64 macOS machine): 1318
# properties, 109 s, 0.44 GB. An assert at the CH_OK tail that n is under
# CH_WEBPKI_LEAF_PIN_CERT_MAX fails that one assert (1 of 1319, 112 s,
# 0.31 GB), so a certificate at the cap reaches the tail. Over a fixed
# array one past CH_WEBPKI_CERT_MAX it proved 1316 properties in 180 s at
# 4.2 GB. inv05-webpki-leaf-key-reads-extensions fails it. With the
# answer the parse records, on 2026-12-04 on x86-64 Linux beside two
# other proofs: 1441 properties, 133 s, 0.27 GB.
launch fast full webpki_cert_key 17 "ct_memeq.0:16" -DCH_TRUST_WEBPKI src/x509_der.c src/buf.c src/ct.c proof/ct_wipe_stub.c
# The three webpki_ext lines pass -DCH_TRUST_WEBPKI, which compiles the
# record of each value's answer in webpki_ext.c (docs/decisions.md 265).
# Measured on 2026-12-04 on x86-64 Linux beside one other proof:
# webpki_ext 1448 properties, 1041 s, 1.1 GB; webpki_ext_one 1377, 1015 s,
# 2.6 GB; webpki_ext_walk 1317, 3223 s, 5.3 GB.
launch slow:4 full webpki_ext 18 "fill_nondet.0:65,read_ext_key_usage.0:23,oid_minimal.0:17,ct_memeq.0:17,id_repeats.0:16,repeat_check.0:16,repeat_check.1:16,repeat_check.2:16" -DCH_TRUST_WEBPKI src/x509_der.c src/buf.c src/ct.c proof/ct_wipe_stub.c
launch slow:3 full webpki_ext_one 18 "fill_nondet.0:97,read_ext_key_usage.0:33,oid_minimal.0:17,ct_memeq.0:9" -DCH_TRUST_WEBPKI -DCH_PROOF_ONE_LEN=96 src/x509_der.c src/buf.c src/ct.c proof/ct_wipe_stub.c
launch slow:6 full webpki_ext_walk 18 "fill_nondet.0:49,webpki_read_extensions.0:8,read_ext_key_usage.0:13,oid_minimal.0:17,ct_memeq.0:17,id_repeats.0:8" -DCH_TRUST_WEBPKI --object-bits 11 -DCH_PROOF_EXT_LEN=48 src/x509_der.c src/buf.c src/ct.c proof/ct_wipe_stub.c
# The TRUST=webpki chain walk, over a CertificateEntry list of up to
# CH_PROOF_LIST_LEN bytes and CH_PROOF_ANCHORS anchors of unconstrained
# bytes, with the five calls it makes stubbed to the contracts their own
# harnesses prove. docs/webpki.md expected this to be the hardest formula
# in the tree; it is not, because the stubs keep every certificate byte
# out of it. What the formula does not say is which chains reach CH_OK:
# the verify and match stubs answer a nondet verdict, so the walk's
# soundness is the Lean model's and the corpus test's, not this proof's.
#
# 48 bytes is the bound: read_entries refuses a zero-length certificate,
# so the shortest entry it accepts is 6 bytes (a 3-byte length, one
# certificate byte, a 2-byte extensions vector) and 48 bytes holds
# exactly eight. Entries past CH_WEBPKI_FLIGHT_ENTRIES, which
# read_entries frames and does not store, and the CH_WEBPKI_CHAIN_MAX
# refusal are inside that. Measured (cbmc 6.11.0, kissat,
# /usr/bin/time -l, these flags): 1103 properties, 105 s, 3.3 GB at 48
# bytes and 2 anchors, re-measured when read_entries' refusal started
# writing its own alert; 1097 properties, 113 s and 3.0 GB before that; 142 s and 6.6 GB at 48 bytes and 3 anchors, and 62
# s and 1.9 GB at 30 bytes. The same formula with an assert of 0 at its
# CH_OK tail fails that one assert (1 of 1098, 133 s, 3.1 GB), so the
# tail is reached. fast:4 covers the peak. Re-measured under run.sh when
# the walk started reporting path_entries and anchor_index and the tail
# started asserting them against the certificates parsed and the anchor
# that verified: 1204 properties, 138 s, 3.6 GB; with an assert of 0 at
# the tail, 1 of 1205 fails (240 s, 2.3 GB, beside another proof).
# Re-measured when webpki.c gained webpki_read_leaf_entry, which this
# formula holds unreached: 1216 properties, 122 s and 5.6 GB alone, and
# 126 s and 7.3 GB beside another proof. The tree before that change
# measured 1204 properties, 131 s and 4.6 GB the same day, so the peak had
# already moved past the 3.6 GB recorded above; fast:8 covers the highest
# peak seen.
# ct_memeq is a stub of its contract since 2026-10-05, the sixth. With the
# real loop, how much the solver needed followed the order in which cbmc
# numbered its symbols more than what the C said. In an Ubuntu 24.04
# x86-64 container with the pinned cbmc and kissat (PROVE_ONLY=webpki_chain
# PROVE_NO_CACHE=1, peaks read from /proc/<pid>/status), the tree at
# 02435f99 proved 1204 properties in 131 s with kissat's address space at
# 3.0 GB. The tree at 767c86ca differs from it, for this formula, in the
# prototypes of six p256_point.h functions the walk never calls, and
# there kissat reached 11.4 GB and the 12 GB cap of a fast:8 job ended
# it, on CI twice and in the container. With the stub: 1176 properties,
# 74 s, kissat 4.2 GB of address space and 2.4 GB resident; with one, two
# and five unused prototypes at the top of the harness, 4.2, 4.2 and 2.7
# GB; and an assert of 0 at the CH_OK tail fails that one assert (1 of
# 1177, 110 s, 4.4 GB). fast:8 stays, whose 12 GB cap is 2.7 times the
# highest of those peaks. Re-measured on 2026-12-04, when the walk began
# to hold each certificate of a path to webpki_values_ok and the tail to
# assert one call for each entry (docs/decisions.md 265): 1391
# properties, 113 s, 1.6 GB, beside another proof and make check. When
# the parse began to record the answer and the tail to assert that no
# entry answered a refusal: 1402 properties, 125 s, 2.5 GB, beside two
# other proofs.
launch fast:8 full webpki_chain 49 "main.0:3,fill_nondet.0:49,read_entries.0:9,anchor_ends_path.0:3,walk.0:5,webpki_anchors_rfc5280.0:3" -DCH_TRUST_WEBPKI -DCH_PROOF_LIST_LEN=48 src/buf.c
# webpki_client_chain: the same harness over webpki_verify_client_chain,
# the walk a server runs over a client's chain (docs/decisions.md 257).
# CH_WEBPKI_CLIENT_CHAIN_TEST gives the client-only object of this line
# the entry, and three stubs stand for SHA-256. Both lines name walk.0,
# the loop that both entries run since the walk became one function.
# Measured in an Ubuntu 24.04 x86-64 container with the pinned cbmc and
# kissat, one harness at a time (PROVE_NO_CACHE=1, beside no other
# proof): webpki_chain 1248 properties in 108 s, and webpki_client_chain
# 1306 properties in 104 s. An assert of 0 at the CH_OK tail of
# webpki_client_chain fails that one assert, so the tail is reached. The
# three lines of webpki_ext proved 1219, 1190 and 1171 properties there,
# the last in 1799 s. With the values check (docs/decisions.md 265),
# measured on 2026-12-04 beside another proof and make check:
# webpki_client_chain 1449 properties, 141 s, 2.6 GB. When the parse
# began to record the answer: 1460 properties, 127 s, 1.8 GB.
launch fast:8 full webpki_client_chain 49 "main.0:3,fill_nondet.0:49,read_entries.0:9,anchor_ends_path.0:3,walk.0:5,sha256_final.0:33" -DCH_TRUST_WEBPKI -DCH_WEBPKI_CLIENT_CHAIN_TEST -DCH_PROOF_LIST_LEN=48 src/buf.c
# webpki_client_chain_host compiles the same harness as a host object
# does, where the SHA-256 of the leaf's key takes trust->cpu
# (docs/decisions.md 334). Measured on arm64 macOS
# (PROVE_ONLY=webpki_client_chain_host PROVE_NO_CACHE=1 /usr/bin/time -l,
# one proof at a time): 1595 properties in 91 s, and webpki_client_chain
# 1575 in 89 s. With the entries past the stored ones in the bound
# (docs/decisions.md 367), the three side by side on x86-64 Linux:
# webpki_chain 1532 properties in 191 s, webpki_client_chain 1590 in
# 182 s and webpki_client_chain_host 1610 in 201 s.
launch fast:8 full webpki_client_chain_host 49 "main.0:3,fill_nondet.0:49,read_entries.0:9,anchor_ends_path.0:3,walk.0:5,sha256_final_cpu.0:33" -DCH_TRUST_WEBPKI -DCH_WEBPKI_CLIENT_CHAIN_TEST -DCH_CPU_RUNTIME -DCH_PROOF_LIST_LEN=48 src/buf.c
# webpki_pin: the SPKI pin calls of webpki_pin.c (webpki_pin.h). The raw
# public key half runs at its real bound, a list one byte past an entry at
# CH_WEBPKI_SPKI_MAX, so both sides of the entry cap and of the exact fill
# are inside it, under CH_SPKI_PIN_MAX pins or fewer; the path half runs
# over a 24-byte list, CH_WEBPKI_CHAIN_MAX entries of a few bytes and one
# past them, two anchors and any leaf. webpki_read_entry, rbuf and
# ct_memeq are real; webpki_read_spki and webpki_parse_certificate are
# stubs to what webpki_spki and webpki_cert prove, and SHA-256 is
# harness.h's contract with a record of what it hashed. The global unwind
# of 5 bounds the pin loop at CH_SPKI_PIN_MAX and the path loop at
# CH_WEBPKI_CHAIN_MAX; the unwindset covers the 128-byte pin fill and the
# two 32-byte compares. copy_key's one memcpy is a stub to C's contract,
# which also asserts the copy fits webpki_leaf_info.key; the harness says
# why. With the copy's data flow in the formula, copying a key of up to
# CH_WEBPKI_KEY_MAX bytes from any offset of the 556-byte list was 31.1 of
# the raw half's 31.6 million clauses: 1347 properties, 385 s at
# 7.4 GB on arm64 macOS, and on the nightly's Linux runner kissat reached
# its 13 GB address-space cap at 8.1 GB resident. Measured with the stub
# (cbmc 6.11.0, kissat, PROVE_NO_CACHE=1 over this script): 1330
# properties, 24 s at 0.9 GB on arm64 macOS; 26 s on x86-64 Linux, with
# kissat's address space peaking at 0.9 GB. With an assert of 0 at the
# raw half's CH_OK tail and at the path half's tail after a match, those
# two fail, so both tails are reached. The raw list is now a heap object
# of exactly its length, as in webpki_cert_key. Under run.sh
# (PROVE_ONLY=webpki_pin PROVE_NO_CACHE=1 /usr/bin/time -l, load average
# near 2) the fixed array measured 1318 properties, 21 s, 1.47 GB and
# 0.88 million clauses, and the heap object 1396 properties, 20 s,
# 1.04 GB and 0.69 million clauses. An assert at the raw half's CH_OK
# tail that the entry is under CH_WEBPKI_SPKI_MAX fails (1 of 1397), so
# an entry at the cap reaches the tail.
launch fast full webpki_pin 5 "fill_nondet.0:129,ct_memeq.0:33,memcmp.0:33" -DCH_TRUST_WEBPKI src/webpki.c src/buf.c src/ct.c proof/ct_wipe_stub.c
# webpki_pin_host compiles the same harness as a host object does, where
# the SHA-256 of a pin compare takes the configuration's ch_cfg.cpu
# (docs/decisions.md 334). Measured on arm64 macOS (PROVE_ONLY=webpki_pin_host
# PROVE_NO_CACHE=1 /usr/bin/time -l): 1694 properties in 22 s, and
# webpki_pin beside it 1675 in 23 s.
launch fast full webpki_pin_host 5 "fill_nondet.0:129,ct_memeq.0:33,memcmp.0:33" -DCH_TRUST_WEBPKI -DCH_CPU_RUNTIME src/webpki.c src/buf.c src/ct.c proof/ct_wipe_stub.c
# webpki_leaf_pin proves webpki_verify_leaf_pin, the rule for a chain
# under SPKI pins alone (docs/decisions.md 65), apart from the other two
# calls, whose formula is near its weight already. The list framing in
# webpki.c is real over a 30-byte list, five one-byte entries, one past
# CH_WEBPKI_FLIGHT_ENTRIES. Pins alone store only the leaf, so
# no count caps the framing loop, and the global unwind of 6 covers its
# four entries after the leaf and the test that ends it. Each entry's cap
# is CH_WEBPKI_LEAF_PIN_CERT_MAX, far longer than any entry a 30-byte list
# holds: the cap is one compare in webpki_read_entry, which webpki_pin
# proves on both sides of CH_WEBPKI_SPKI_MAX, and test/webpki_leaf_pins.h
# holds both sides of this one. webpki_read_certificate_key is a stub to what
# webpki_cert_key proves, and SHA-256 a stub that records what it hashed.
# Under run.sh (cbmc 6.11.0, kissat, PROVE_NO_CACHE=1 /usr/bin/time -l):
# 1269 properties, 77 s, 1.6 GB, measured when the loop lost the count
# cap; 1280 properties, 38 s and 1.7 GB over 24 bytes before that. An
# assert at the CH_OK tail that five one-byte entries are refused fails,
# so the tail is reached with a list past the old cap. Re-measured when
# the entry cap and the stub's certificate cap moved from
# CH_WEBPKI_CERT_MAX to CH_WEBPKI_LEAF_PIN_CERT_MAX, at a load average of
# 3 to 8: 1269 properties, 46 s, 1.2 GB; an assert of 0 at the CH_OK
# tail fails that one assert (1 of 1270, 64 s, 3.9 GB).
launch fast full webpki_leaf_pin 6 "fill_nondet.0:129,ct_memeq.0:33,memcmp.0:33" -DCH_TRUST_WEBPKI src/webpki.c src/buf.c src/ct.c proof/ct_wipe_stub.c
# webpki_values: webpki_values_ok, the values check that the walk holds each
# certificate of a path to (docs/decisions.md 265), over stubs of the five
# readers it calls, each to what its own harness proves. Measured on
# 2026-12-04 with /usr/bin/time -v under this file's flags, on 4 x86-64
# cores (cbmc 6.11.0, kissat 4.0.4): 138 properties, 3 s, 0.05 GB. An
# assert of 0 at the tail fails, and so does one that no two extensions
# pass, so the tail is reached with two extensions taken.
launch fast full webpki_values 10 "fill_nondet.0:17,extensions_ok.0:10" -DCH_TRUST_WEBPKI src/webpki_values.c
# peer_chain: the copy of a verified path to the caller's buffer, its
# reader and ch_peer_certificate (peer_chain.c, docs/decisions.md 259),
# over any list of up to 30 bytes, any path_entries, any buffer of up to 34
# bytes, any index and any session. It proves the three calls' memory
# accesses and peer_chain.h's contracts: a refusal leaves no certificate,
# each kept certificate reads back byte for byte, a certificate the
# reader gives lies inside the buffer, and a session reports one only when
# it is connected, read a chain and selected no PSK.
launch fast full peer_chain 8 "fill_nondet.0:35,memcmp.0:31,peer_chain_certificate.0:11" -DCH_TRUST_WEBPKI src/buf.c src/ct.c proof/ct_wipe_stub.c
# peer_chain_keep_none, the call of a server whose client sent no
# certificate (docs/decisions.md 257), which exists in a build with a
# server role: over any buffer of up to 34 bytes it writes the count and no
# other byte, and the reader then reports no certificate at any index.
# Measured on 2026-12-01 through proof/prove-one.sh with PROVE_NO_CACHE=1, on 4 x86-64 cores
# (cbmc 6.11.0, kissat): 500 properties, 1 s.
launch fast full peer_chain_keep_none 8 "fill_nondet.0:35,peer_chain_certificate.0:11" -DCH_TRUST_WEBPKI -DCH_ROLE_SERVER -DCH_ROLE_BOTH src/buf.c src/ct.c proof/ct_wipe_stub.c
launch fast:3 full x509der 452 "fill_nondet.0:449,ct_memeq.0:68" src/buf.c src/ct.c proof/ct_wipe_stub.c
launch fast:3 full x509der_ecdsa 452 "fill_nondet.0:449,ct_memeq.0:68" src/buf.c src/ct.c proof/ct_wipe_stub.c
launch fast:3 full x509der_mldsa 452 "fill_nondet.0:2625,ct_memeq.0:68" src/buf.c src/ct.c proof/ct_wipe_stub.c
launch slow:2 full x509parse_ecdsa 260 "fill_nondet.0:257" src/buf.c proof/ct_wipe_stub.c
launch slow:2 full x509parse_mldsa 260 "fill_nondet.0:257" src/buf.c proof/ct_wipe_stub.c
launch slow:2 full x509parse 844 "fill_nondet.0:841" src/buf.c proof/ct_wipe_stub.c
# The chain a client sends to a server (docs/decisions.md 257). The two
# copies of x509.c's walker, x509_client_ecdsa.c and x509_client_rsa.c,
# take x509parse's harness at x509parse's bounds, each in a build whose own
# CH_X509_KEY_MAX and CH_X509_MAX are the other algorithm's: a copy reads
# its sizes from its own algorithm, and the key it copies out must fit
# x509_client_leaf_info. x509_client proves the call that picks a copy,
# over stubs of both. Measured on 2026-12-05 through proof/prove-one.sh
# with PROVE_NO_CACHE=1, on 4 x86-64 cores (cbmc 6.11.0, kissat 4.0.4),
# both parse proofs at once, with a sample of each process's resident
# memory once a second: x509_client_parse_ecdsa 969 properties, 263 s,
# cbmc 0.15 GB and kissat 0.15 GB; x509_client_parse_rsa 969, 337 s, cbmc
# 0.26 GB and kissat 0.24 GB; x509_client 64 properties, 1 s. A probe of
# assert(0) at the CH_OK tail fails in each parse proof, so each reaches
# it. The same day x509parse_ecdsa took 222 s and x509parse 439 s, with
# 969 properties each.
launch slow:2 full x509_client_parse_ecdsa 260 "fill_nondet.0:257" -DCH_ROLE_SERVER src/buf.c proof/ct_wipe_stub.c
launch slow:2 full x509_client_parse_rsa 844 "fill_nondet.0:841" -DCH_ROLE_SERVER -DCH_PIN_ECDSA src/buf.c proof/ct_wipe_stub.c
launch fast full x509_client 386 "" -DCH_ROLE_SERVER
# The copy and the call in a server of PROFILE=cnsa2 (x509_client_mldsa.c,
# docs/decisions.md 257). x509_client_parse_mldsa takes x509parse_mldsa's
# bound, in an object of the profile with no pin, whose own CH_X509_KEY_MAX
# is an RSA build's 384 bytes. x509_client_mldsa proves the call over a
# stub of the copy, whose key is 2592 bytes. Measured on 2026-12-06
# through proof/prove-one.sh with PROVE_NO_CACHE=1, on 4 x86-64 cores
# (cbmc 6.11.0, kissat 4.0.4), both at once, with a sample of each
# process's resident memory once a second: x509_client_parse_mldsa 976
# properties, 278 s, cbmc 0.14 GB and kissat 0.15 GB; x509_client_mldsa 63
# properties, 4 s, cbmc 0.57 GB. A probe of assert(0) at the CH_OK tail
# fails in each, so each reaches it.
launch slow:2 full x509_client_parse_mldsa 260 "fill_nondet.0:257" src/buf.c proof/ct_wipe_stub.c
launch fast full x509_client_mldsa 2594 ""
# x509_client_host proves the same call in a host server, which holds the
# three copies (docs/decisions.md 297), over a stub of each. Each stub
# now leaves the leaf's key buffer as one unknown slice, and one index
# stands for each byte of it: a loop of a byte at a time over 2,592
# bytes made x509_client_host peak at 4.8 GB. Measured on 2026-12-07
# through proof/prove-one.sh with PROVE_NO_CACHE=1, on an Apple M1 Pro
# (cbmc 6.11.0, kissat 4.0.4): x509_client 168 properties, 0.4 s, 0.02
# GB; x509_client_mldsa 150, 3 s, 0.18 GB; x509_client_host 174, 3 s,
# 0.19 GB. A probe of assert(0) at each algorithm's CH_OK tail and at the
# refusal fails 3 of 3, 2 of 2 and 4 of 4 times.
launch fast full x509_client_host 2594 "" -DCH_ROLE_SERVER -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA
# x509_verify_one_ecdsa, x509_verify_one_rsa and x509_verify_one_mldsa prove
# verify_one in each copy of x509.c as a host server compiles it, over a
# stub of the verifier's _cpu entry: one call, with the caller's cpu value,
# key, signature and signed part, for each key length the copy admits
# (proof/x509_verify_one.h, docs/decisions.md 334).
launch fast full x509_verify_one_ecdsa 1 "" -DCH_ROLE_SERVER -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA
launch fast full x509_verify_one_rsa 1 "" -DCH_ROLE_SERVER -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA
launch fast full x509_verify_one_mldsa 1 "" -DCH_ROLE_SERVER -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA
# The two readers of a leaf whose key a pin may name (x509_client.h,
# docs/decisions.md 257), each over contract stubs of the calls it makes,
# with buf.c real (INV-5). x509_client_read_leaf: any list of up to 20
# bytes, which holds three entries, and any answer of
# x509_pem_read_subject_key. It holds the walk of the list to a walk on
# indices that the harness writes apart from the code. x509_client_read_key:
# any SubjectPublicKeyInfo of up to 448 bytes and any answer of
# x509_der.h's two key readers. One formula held both at first: a copy of
# up to 384 bytes from any offset of a 448-byte array made 19.3 million
# clauses, and kissat passed the memory cap. The key reader's stub now
# gives the key as an object of exactly the key's length, apart from the
# input (docs/proofs.md), which made 0.58 million clauses and fails a
# read of one byte past the key. The global bound is 6 because the leaf
# reader's loop holds locals whose address is taken, and a bound of 449
# on it ran CBMC out of addressed objects. Measured on 2026-12-05 through
# proof/prove-one.sh with PROVE_NO_CACHE=1, on 4 x86-64 cores (cbmc
# 6.11.0, kissat 4.0.4): x509_client_read_leaf 738 properties, 4 s;
# x509_client_read_key 632 properties, 3 s. A probe of assert(0) before
# each return and at the end of each part fails in both, 3 of 3 and 2 of
# 2, so each formula reaches every end. Measured again on 2026-12-06,
# after both readers took the profile's arm: 750 properties, 5 s, and
# 662 properties, 3 s.
launch fast full x509_client_read_leaf 6 "fill_nondet.0:33,prove_read_leaf.0:33" -DCH_ROLE_SERVER src/buf.c
launch fast full x509_client_read_key 6 "" -DCH_ROLE_SERVER src/buf.c
# The same two readers in a server of PROFILE=cnsa2, under its defines: the
# leaf reader hashes nothing, and the key reader takes an ML-DSA-87 key
# alone, from a SubjectPublicKeyInfo of up to 2,624 bytes. Measured on
# 2026-12-06 the same way, with the peak resident memory of the largest
# child process: x509_client_read_leaf_mldsa 603 properties, 2 s, 0.05 GB;
# x509_client_read_key_mldsa 643 properties, 9 s, 0.21 GB. The same probe
# fails 3 of 3 and 2 of 2.
launch fast full x509_client_read_leaf_mldsa 6 "fill_nondet.0:33" -DCH_ROLE_SERVER -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA src/buf.c
launch fast full x509_client_read_key_mldsa 6 "" -DCH_ROLE_SERVER -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA src/buf.c
# The key reader in a host server, which takes an ML-DSA-87 key after the
# other two (docs/decisions.md 297), from a SubjectPublicKeyInfo of up to
# 2,624 bytes. The leaf reader compiles there as it does in any server
# outside the profile, so x509_client_read_leaf proves it. Measured on
# 2026-12-07 the same way as x509_client_host: x509_client_read_key 668
# properties, 2 s, 0.12 GB; x509_client_read_key_mldsa 643, 5 s, 0.36 GB;
# x509_client_read_key_host 681, 23 s, 1.8 GB. A probe of assert(0) where
# each reader took the input and where none did fails 3 of 3, 2 of 2 and
# 4 of 4 times.
launch fast full x509_client_read_key_host 6 "" -DCH_ROLE_SERVER -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA src/buf.c
# chacha20_block and a device object's chacha20_xor call their bodies and
# then wipe CHACHA20_BELOW_LEN bytes, 512, through wipe_frame
# (docs/decisions.md 229). CBMC reads the volatile pointer as the value it
# was initialized with, wipe_frame, as proof/ct_wipe_harness.c says of
# ct_wipe.c's pointer, and the stub's loop proves that wipe writes inside
# wipe_frame's array; its 512 stores take an unwinding of their own.
# Measured on an M1 Pro on 2026-11-13 at a load average of 64 to 80 (cbmc
# 6.11.0, kissat, PROVE_NO_CACHE=1 /usr/bin/time -l): 320 properties,
# 345 s, 0.96 GB.
launch fast full chacha20 165 "xor_body.1:5,ct_wipe.0:513" proof/ct_wipe_stub.c
# The AES-128 forward cipher and the two aes_public_key constructors,
# TRANSPORT=quic-nonblocking. HKDF is a contract stub (proof/aes_stubs.h), so
# this formula holds the key schedule and the cipher and not five HMAC
# derivations; that header states what the composition gives up.
# Re-measured on the commit that moved this file under the codegen gates
# (arm64 macOS, the pinned cbmc, PROVE_NO_CACHE=1 /usr/bin/time -l): 434
# properties, 26 s, 0.67 GB peak. The 377 recorded before predates the
# split of the cipher into quic_aes_soft.c. With the QUIC version the two
# constructors take (docs/decisions.md 79), unconstrained, and measured
# the same way at PROVE_ONLY=aes: 436 properties, 55 s, 0.67 GB peak.
# Version 2's salt, Retry key and labels sit beside version 1's in
# per-version tables, and the formula then addresses more objects than
# cbmc's default eight object bits number: it stops with "too many
# addressed objects" before the solver runs. --object-bits 9 numbers 512.
# Measured the same way: 439 properties, 26 s, 0.67 GB peak.
launch fast full aes 45 "fill_nondet.0:177" --object-bits 9 -DCH_TRANSPORT_QUIC_NONBLOCKING
# The software AES-256 reference and the round-count dispatch in
# aes_encrypt_schedule, under -DCH_AES_256_TEST, which only tests and
# proofs define: the key schedule's 52 words, the fourteen rounds and both
# arms of the dispatch over a havocked round count. HKDF is the stub
# the aes harness uses. Measured (arm64 macOS, cbmc 6.11.0, kissat,
# PROVE_NO_CACHE=1 /usr/bin/time -l): 614 properties, 25 s, 0.92 GB peak;
# 619 properties, 25 s, 0.92 GB with version 2's keys (docs/decisions.md 79).
launch fast full aes256 60 "fill_nondet.0:241" -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_AES_256_TEST
# The traffic-key constructor a -DCH_SUITE_AES_GCM build compiles, in
# the TCP host object, which holds the AES instructions alone, over
# contract stubs of aes_hw.c's four entries the harness defines, because
# CBMC cannot read the instructions: both key lengths, the round count
# each writes, and the dispatch that count drives for one block. Counter
# mode's whole blocks go from gcm.c to gcm_hw.c, which reads the round
# count gcm.c passes, so aes.c holds no dispatch for them. Measured the
# same way: 140 properties, under 1 s, 0.02 GB peak; 145 properties, under
# 1 s, 0.02 GB with version 2's keys compiled beside it, and again once the
# counter-mode dispatch left aes.c.
# In the host object (-DCH_CPU_RUNTIME, docs/decisions.md 89), which gets no
# -DCH_NATIVE_WIDEMUL, measured the same way on 2026-10-03
# (PROVE_ONLY=aes_traffic PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro):
# 124 properties, 1 s, 0.02 GB peak. With the schedule's cpu byte, which
# aes_traffic_key_init zeroes and aes_traffic_key_cpu writes: 136
# properties, under 1 s, 0.02 GB. With the second byte, cpu_high, which
# both write as well (docs/decisions.md 130), on 2026-10-13
# (PROVE_ONLY=aes_traffic PROVE_NO_CACHE=1, the summed resident size of
# run.sh, cbmc and the solver polled once a second, at a load average near
# 15): 148 properties, 1 s, 0.01 GB.
# With aes_traffic_key_store and aes_traffic_key_load, whose 244 bytes the
# unwindset bounds (docs/decisions.md 160), measured as record_suite's was
# on 2026-10-27: 221 properties, 2 s, under 0.01 GB.
# With a host object's aes_traffic_key holding the pointer to its owner's
# stored powers (docs/decisions.md 234), which makes the struct 256 bytes
# and its wipe's bound 257. Measured as above on
# 2026-11-14: 234 properties, 5 s, 0.04 GB.
launch fast full aes_traffic 45 "fill_nondet.0:245,ct_wipe.0:257" proof/ct_wipe_stub.c -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME
# aes.c in the QUIC host suite object, which holds the AES instructions
# and the table, over contract stubs of both ciphers' six entries: an
# Initial key takes the instructions only under a ch_cfg.cpu that holds
# CH_CPU_CONSTANT_TIME_AES, out of every 32-bit value, the Retry key
# takes the table under any, a traffic key of either length never takes
# the table (docs/decisions.md 81 and 89). gcm.c's own check keeps a
# schedule the table runs out of gcm_hw.c, which no harness reads. HKDF
# is the stub the aes harness uses. Measured (arm64 macOS, cbmc 6.11.0,
# kissat, PROVE_NO_CACHE=1 /usr/bin/time -l): 196 properties, 1 s, 0.03 GB
# peak, and again once the counter-mode entry left aes.c.
# An Initial key expanded on the instructions without the bit fails it
# (inv26-runtime-absent-expands-on-instructions).
# In the host object (-DCH_CPU_RUNTIME, docs/decisions.md 89), which gets no
# -DCH_NATIVE_WIDEMUL, measured the same way on 2026-10-03
# (PROVE_ONLY=aes_runtime PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro):
# 196 properties, 1 s, 0.03 GB peak. With the schedule's cpu byte, which
# the Initial constructor writes and the Retry constructor zeroes: 214
# properties, 1 s, 0.03 GB. With the second byte, cpu_high, which both
# constructors write as well (docs/decisions.md 130), measured as
# aes_traffic's was on 2026-10-13: 232 properties, 2 s, 0.03 GB.
# With a loaded schedule's cipher byte (docs/decisions.md 160), measured as
# aes_traffic's was on 2026-10-27: 305 properties, 2 s, under 0.01 GB.
# With the 256-byte aes_traffic_key of decision 234, measured as
# aes_traffic's was: 316 properties, 5 s, 0.04 GB.
launch fast full aes_runtime 45 "fill_nondet.0:245,ct_wipe.0:257" proof/ct_wipe_stub.c -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME
# aes_extern.c, the AES=extern implementation, under the SUITE=aesgcm
# AES=extern defines, so its AES-256 pair is compiled beside the AES-128
# one. ch_aes_block is a contract stub the harness defines, because the
# image holds its body. Measured (arm64 macOS, cbmc 6.11.0, kissat,
# PROVE_NO_CACHE=1 /usr/bin/time -l): 114 properties, under 1 s, 0.04 GB
# peak. An aes_cipher_block_256 that passes AES_128_KEY fails the
# key-length assertion.
launch fast full aes_extern 2 "fill_nondet.0:241" -DCH_SUITE_AES_GCM -DCH_AES_EXTERN -DCH_AES_EXTERN_CONSTANT_TIME
# The three RFC 9001 §5.1 derivations and the §6.1 key update. HKDF is
# the same contract stub the aes harness uses, so this formula holds the
# framing of the three calls and not four HMAC derivations; ct.c is
# compiled in because quic_keys_update wipes its own copy of the new
# secret. Measured, these flags: 79 properties, 0.24 s, 0.02 GB peak; 106
# properties, under 1 s, 0.02 GB with the QUIC version each call takes
# (docs/decisions.md 79); 107 properties, under 1 s, 0.02 GB once the
# version chooses between version 1's labels and version 2's.
launch fast full quic_keys 45 "fill_nondet.0:177" src/ct.c proof/ct_wipe_stub.c -DCH_TRANSPORT_QUIC_NONBLOCKING
# quic_keys_suite: the three derivations and the update in the
# -DCH_SUITE_AES_GCM QUIC build, over each of the three suites, with HKDF
# a stub that asserts the suite's hash and key lengths.
# Measured the same way: 141 properties, 1 s, 0.04 GB peak. An update
# that derives at SHA256_LEN under every suite fails two of the hash
# assertions. The one-suite line above measured 106 properties, under
# 1 s, 0.02 GB. With the QUIC version, and the stub holding every label to
# the four that version names (docs/decisions.md 79): 142 properties, 2 s,
# 0.04 GB; 144 properties, 13 s, 0.57 GB once those four are version 1's
# or version 2's by the version's index.
# In the host object (-DCH_CPU_RUNTIME, docs/decisions.md 89), which gets no
# -DCH_NATIVE_WIDEMUL, measured the same way on 2026-10-03
# (PROVE_ONLY=quic_keys_suite PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro):
# 144 properties, 14 s, 0.57 GB peak.
# With a host object's stored schedule (docs/decisions.md 160), whose
# 244-byte wipe and stub fill the unwindset bounds, measured as
# record_suite's was on 2026-10-27: 179 properties, 14 s, 0.71 GB.
# With the powers of the hash subkey stored beside the schedule
# (docs/decisions.md 234), whose 256-byte wipe and stub fill the unwindset
# bounds: the store under the AES bit alone, none for a header protection
# key, and no power of a key before in a set that stores none. Measured as
# record_suite's was on 2026-11-14: 202 properties, 21 s, 1.09 GB. On an
# ubuntu-26.04 runner (run 43617004553): 26 s, and the largest VmPeak of
# cbmc and kissat 0.98 GB, inside the fast tier's cap.
# With a 1-RTT receive set's derivation and update (docs/decisions.md 234,
# the addendum of 2026-11-16), measured the same way on 2026-11-16: 223
# properties, 60 s of user time (263 s of wall time at a load average of
# 21 to 27), 0.91 GB.
launch fast full quic_keys_suite 60 "ct_wipe.0:257,fill_nondet.0:257" src/ct.c proof/ct_wipe_stub.c -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME
# The RFC 9001 §5.8 Retry tag check. gcm_seal and aes_public_key_retry
# are contract stubs the harness defines, so this formula holds the one
# call's framing and its verdict and not AES-128-GCM; the harness states
# what those stubs assert. ct.c is compiled in because the verdict is
# ct_memeq's. Measured on an idle development machine (arm64 macOS, the
# pinned cbmc, kissat, PROVE_NO_CACHE=1 /usr/bin/time -l over this
# script): 160 properties, 3.5 s, 0.10 GB peak. With the QUIC version,
# any value, and the refusal that writes no tag byte (docs/decisions.md
# 79): 172 properties, 20 s, 0.23 GB peak. With version 2 derived and the
# gcm_seal stub holding each version to the nonce its RFC prints: 185
# properties, 11 s, 0.21 GB. A quic_retry.c whose version 2 entry names
# version 1's nonce fails that assertion (1 of 185).
launch fast full quic_retry 70 "fill_nondet.0:177" src/ct.c proof/ct_wipe_stub.c -DCH_TRANSPORT_QUIC_NONBLOCKING
# The Initial packet path: both entries over unconstrained lengths, with
# the eight calls they make stubbed to their contracts
# (proof/quic_initial_stubs.h). The cipher, the AEAD and the header
# protection pair are proven by their own harnesses, so this formula
# holds the length refusals and the offsets alone. The unwindset is the
# one the other quic lines carry, because the key schedule an
# aes_public_key holds is what fill_nondet writes most of. Measured on a
# development machine (arm64 macOS, the pinned cbmc, kissat,
# /usr/bin/time -l): 285 properties, 10 s, 0.23 GB peak; 289 properties,
# 11 s, 0.25 GB with the QUIC version each entry refuses or admits
# (docs/decisions.md 79); 290 properties, 6 s, 0.25 GB with the open stub
# writing zeros on a mismatch (docs/decisions.md 85).
launch fast full quic_initial 40 "fill_nondet.0:177" -DCH_TRANSPORT_QUIC_NONBLOCKING
# RFC 9001 §5.3 packet protection, §5.4 header protection, the §6.5 key
# set selection and the §6.6 limits, over a 40-byte packet with a
# symbolic length and a symbolic packet number offset. ChaCha20 and the
# AEAD are contract stubs inside the harness, which states what that
# gives up; buf.c is compiled in because the header copy is a wb_bytes,
# and ct.c because every path wipes. The unwindset is fill_nondet over
# the three key sets, 132 bytes, which is the only loop past the global
# bound. Measured (cbmc 6.11.0, kissat, /usr/bin/time -l, these flags):
# 923 properties, 9.7 s, 0.23 GB peak. The same formula with an assert
# of 0 at each of its three CH_OK tails fails all three (3 of 926, 4
# iterations), so every tail is reached. With quic_pn_read and
# quic_pn_decode shifting by constants alone: 921 properties, 7 s.
launch fast full quic_packet 65 "fill_nondet.0:133" src/buf.c src/ct.c proof/ct_wipe_stub.c -DCH_TRANSPORT_QUIC_NONBLOCKING
# quic_packet_suite: the same file in the -DCH_SUITE_AES_GCM QUIC build,
# over each of the three suites: the mask, the seal and the Handshake open
# run the cipher the set's suite names at its key length, and the seal
# counts and refuses under AES-GCM's §6.6 limit alone. Every cipher is a
# contract stub, because the AES entries run on the instructions.
# Measured (arm64 macOS, cbmc 6.11.0, kissat, PROVE_ONLY=quic_packet_suite
# PROVE_NO_CACHE=1 /usr/bin/time -l): 1142 properties, 23 s, 0.45 GB peak.
# A header protection key cut to AES_128_KEY under every suite fails the
# key length assertion, and a seal that skips the §6.6 check fails the
# limit assertion, so both are reached. The one-suite line above
# measured 923 properties, 8 s, 0.23 GB after quic_packet_seal lost its
# const. With the AES-GCM open stub writing its output either way, zeros
# on a mismatch (docs/decisions.md 85): 1143 properties, 15 s, 0.47 GB at
# a load average near 40.
# In the host object (-DCH_CPU_RUNTIME, docs/decisions.md 89), which gets no
# -DCH_NATIVE_WIDEMUL, measured the same way on 2026-10-03
# (PROVE_ONLY=quic_packet_suite PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro):
# 1143 properties, 20 s, 0.48 GB peak. With the ch_cfg.cpu each packet
# call takes first, and the entries that take it stubbed beside the
# others: 1154 properties, 11 s, 0.48 GB. With the stub of
# aes_traffic_key_cpu writing the schedule's second cpu byte as well
# (docs/decisions.md 130), measured as record_suite's was on 2026-10-13:
# 1159 properties, 21 s, 0.82 GB. With quic_pn_read and quic_pn_decode
# shifting by constants alone: 1158 properties, 15 s, 0.48 GB.
# With a host object's stored schedule (docs/decisions.md 160): the stored
# byte of a key set is unconstrained, so both the load and the expansion
# run. Measured as record_suite's was on 2026-10-27: 1260 properties,
# 13 s, 0.37 GB.
# With the pointer to the set's stored powers in each packet's key
# (docs/decisions.md 234): the AEAD stubs require it to be the set's powers
# where the set stored a schedule and NULL where it did not, the mask's
# key to point at none, and the 256-byte key's wipe takes a bound of its
# own. Measured as record_suite's was on 2026-11-14: 1298 properties, 26 s,
# 0.45 GB.
launch fast full quic_packet_suite 250 "ct_wipe.0:257" src/buf.c src/ct.c proof/ct_wipe_stub.c -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME
# AEAD_AES_128_GCM's memory safety, its refusal, which leaves zeros where
# the plaintext went, and
# GHASH on its own. The forward cipher is a contract stub
# (proof/gcm_stubs.h); the unwindset names hash_data and
# counter_mode because both loop on a symbolic count, and without them
# each unwinds to the global 130 and carries 130 copies of SP
# 800-38D's 128-step multiply. The wipe of the running multiple sits
# inside multiply_by_subkey, so the solver carries one 16-byte volatile
# loop per call, and hash_data unwinds to 3 of them. Measured after the
# stub took the name gcm.c calls, aes_encrypt_schedule (arm64
# macOS, the pinned cbmc, kissat, PROVE_NO_CACHE=1 /usr/bin/time -l over
# this script, two other processes busy on two of ten cores):
# gcm_safety 388 properties, 416 s, 2.5 GB peak; gcm_refusal
# 393 properties, 34 s, 1.9 GB; ghash 386 properties, 235 s,
# 1.8 GB. The property counts are the ones recorded before 234ec4e.
# gcm_refusal peaked at 0.97 GB at 3ff8517 under the same command,
# so its weight moves from 1 to 2. Measured again under the same command
# after gcm.c gained its arm for the AES instructions, which these lines
# do not compile because they define no host object, at load averages of 3.4 to 6.0 on ten
# cores: gcm_safety 388 properties, 370 s, 2.6 GB; gcm_refusal
# 393 properties, 33 s, 1.9 GB; ghash 386 properties, 213 s, 1.8 GB.
# Measured again after the seal split into hash_start, gcm_hw.c's whole
# passes and hash_finish, whose portable arm these lines compile, at load
# averages of 6 to 8: gcm_safety 438 properties, 376 s, 2.8 GB;
# gcm_refusal 443 properties, 50 s, 1.3 GB; ghash 436 properties, 232 s,
# 1.8 GB. Measured again after the open took the seal's order, decrypting
# while it hashes and wiping its output on a mismatch (docs/decisions.md
# 85), at load averages of 15 to 40: gcm_safety 457 properties, 279 s,
# 2.7 GB; gcm_refusal 464 properties, 50 s, 1.5 GB. gcm_refusal with
# -DCH_GCM_REACH=1 and with -DCH_GCM_REACH=2 each fails its one assertion,
# 1 of 460, in 57 s and 66 s at 0.57 GB, so both arms are reached.
# Measured again after the GHASH bodies moved from gcm.c to gcm_ghash.h,
# which gcm.c includes (docs/decisions.md 130), on 2026-10-13
# (PROVE_ONLY=<name> PROVE_NO_CACHE=1, the summed resident size of run.sh,
# cbmc and the solver polled once a second, at load averages of 4 to 15):
# gcm_safety 457 properties, 248 s, 5.8 GB; gcm_refusal 464 properties,
# 72 s, 1.8 GB; ghash 454 properties, 319 s, 2.4 GB.
# Neither proves a functional or authenticity property; the two harnesses
# that state those carry no launch line, below.
launch slow:3 full gcm_safety 130 "fill_nondet.0:177,hash_data.1:3,counter_mode.1:3" --object-bits 11 src/ct.c proof/ct_wipe_stub.c -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_GCM_PT_MAX=32 -DCH_GCM_AAD_MAX=32
launch slow:2 full gcm_refusal 130 "fill_nondet.0:177,hash_data.1:3,counter_mode.1:3" --object-bits 11 src/ct.c proof/ct_wipe_stub.c -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_GCM_PT_MAX=32 -DCH_GCM_AAD_MAX=32
launch slow:2 full ghash 130 "fill_nondet.0:257,hash_data.1:17" src/ct.c proof/ct_wipe_stub.c -DCH_TRANSPORT_QUIC_NONBLOCKING
# gcm_avx512.c's two entries (docs/decisions.md 130), over stubs of the 512-bit kernel's four
# functions, of ct_wipe and of avx512_wipe_registers that record each call: each entry calls the
# kernel's function for its direction and round count once, with its own arguments, then wipes
# GCM_AVX512_BELOW_LEN bytes once through wipe_frame, and then wipes the registers once. The
# harness's ct_wipe is proof/ct_wipe_stub.c's loop, and the line links no other.
# CH_GCM_AVX512_MODEL opens the file's x86-64 guard on the machine cbmc runs on.
# gcm_avx512_wipe compiles a build with the suite, which holds both key sizes, and
# gcm_avx512_wipe_quic a QUIC build without it. Measured one line at a time with
# PROVE_ONLY=<name> PROVE_NO_CACHE=1 on 2026-10-13 (cbmc 6.11.0, kissat 4.0.4, an M1 Pro), the
# summed resident size of run.sh, cbmc and the solver polled once a second:
#   gcm_avx512_wipe         62 properties, 2 s, 39 MB
#   gcm_avx512_wipe_quic    62 properties, 2 s, 39 MB
launch fast full gcm_avx512_wipe 2 "ct_wipe.0:2561" -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME -DCH_GCM_AVX512_MODEL --unsigned-overflow-check
launch fast full gcm_avx512_wipe_quic 2 "ct_wipe.0:2561" -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_CPU_RUNTIME -DCH_GCM_AVX512_MODEL --unsigned-overflow-check
# poly1305.c as a device object compiles it: poly1305_update and poly1305_final wipe
# POLY1305_BELOW_LEN bytes, 640, below their own frame after the block loop
# (docs/decisions.md 288), and the harness's ct_wipe is proof/ct_wipe_stub.c's loop. Measured
# with PROVE_ONLY=poly1305 PROVE_NO_CACHE=1 on 2026-12-04 (cbmc 6.11.0, kissat 4.0.4, an M1 Pro),
# the largest resident size /usr/bin/time -l gave: 495 properties, 99 s, 1.38 GB. Before the
# wipe the line took 81 s and 0.79 GB.
launch fast full poly1305 85 "blocks.0:8,ct_wipe.0:641" src/ct.c proof/ct_wipe_stub.c
# The ROLE=server authentication flight: the two slot predicates over
# every SignatureScheme code point, the CertificateVerify signed content
# of RFC 9846 section 4.5.2 at every transcript length the contract
# admits, and both refusals srv_sign_certificate_verify documents.
# SHA-256 is a contract stub, so this formula holds the assembly and the
# selection and not the compression function; no signer exists in this
# tree, so the harness states what stays out of reach. ct.c is compiled
# in because three paths wipe. The global unwind covers fill_nondet over
# the 384-byte signature buffer, which is the longest loop here.
# Measured on an idle development machine (arm64 macOS, cbmc 6.11.0,
# kissat, PROVE_NO_CACHE=1 /usr/bin/time -l through this script): 385
# properties, 8 s, 0.43 GB peak, after srv_select_sigalg moved into
# srv_auth.c; the 223 this line once recorded was stale, because the
# source before that move also measures 385. The same formula with an
# assert of 0 at each of its four tails -- the assembly's wipe, the cap
# refusal, the signing refusal and the provisioned arm of the boot
# check -- fails all four, so every tail is reached.
# srv_identities_usable, the rule a configuration is held to before a
# session starts, took the formula to 464 properties, 10 s and 0.54 GB
# measured the same way, and an assert against either of its two answers
# fails. The RSA-PSS salt drawn here and handed to rsa_pss_sign, with
# ch_rand_bytes stubbed to its contract (docs/decisions.md 77), took it to
# 474 properties, 8 s and 0.56 GB, PROVE_ONLY=srv_auth PROVE_NO_CACHE=1
# /usr/bin/time -l, and an assert of 0 in that stub fails. With rand_draw
# writing zero to the salt before the source runs (docs/decisions.md 141),
# through proof/prove-one.sh with PROVE_NO_CACHE=1 on 2026-10-20 at a load
# average near 106: 474 properties, 48 s, 0.63 GB. The ECDSA noise drawn
# in sign_ecdsa and handed to the p256_sign_hedged stub, which asserts the
# noise readable (docs/decisions.md 153), took it to 479 properties, 8 s
# and 0.34 GB of resident memory, the same way on 2026-10-25.
launch fast full srv_auth 385 "" src/ct.c proof/ct_wipe_stub.c -DCH_ROLE_SERVER
# The same entries under CH_SIGN_MLDSA, which every host server sets, with
# the mldsa87 slot beside the other two and srv_mldsa.h's calls stubbed
# (docs/decisions.md 180). Measured in the pinned amd64 container on
# 2026-11-02: 497 properties, 112 s, 0.41 GB.
launch fast full srv_auth_mldsa 385 "" src/ct.c proof/ct_wipe_stub.c -DCH_ROLE_SERVER -DCH_SIGN_MLDSA
# A TRUST=webpki client's own certificate, handshake_client_auth.c
# (docs/decisions.md 257): the scheme for every offer and the
# CertificateVerify in every buffer, with the signers stubbed as in
# srv_auth (hca); the slot and sink rule over two unconstrained slots of
# up to 255 certificates (hca_chain); and the Certificate message's head,
# then any entry's prefix once a head is written (hca_head). The global
# unwind covers fill_nondet over the 512-byte RSA objects of a
# TRUST=webpki build and ct_wipe over the 520-byte message. Each sum of a
# chain is in a formula of its own: hca_config_ok beside a second sum of
# the same chain ran past 300 s at 32 certificates, with no claim that
# related the two. Measured on x86-64 Linux with the pinned CBMC and
# kissat on 2026-12-03: hca 679 properties, 37 s, 2.57 GB; hca_chain
# 677, 44 s, 1.06 GB; hca_head 709, 1,130 s, 0.66 GB. hca_head proves
# that a written head leaves no length outside the prefix's CH_ASSERT,
# over a symbolic entry, and that link is its cost: with the prefix's
# contract assumed it took 94 s. It runs in the slow tier.
launch fast:3 full hca 521 "" src/ct.c proof/ct_wipe_stub.c -DCH_TRUST_WEBPKI -DCH_TRANSPORT_TCP_NONBLOCKING
launch fast full hca_chain 521 "" src/ct.c proof/ct_wipe_stub.c -DCH_TRUST_WEBPKI -DCH_TRANSPORT_TCP_NONBLOCKING
launch slow:2 full hca_head 521 "" src/ct.c proof/ct_wipe_stub.c -DCH_TRUST_WEBPKI -DCH_TRANSPORT_TCP_NONBLOCKING
# The same calls in a raw client, which holds the slot of its TRUST value's
# algorithm alone (srv_cfg_types.h): the scheme and the CertificateVerify
# (hca_rsa, hca_ecdsa), and the slot and sink rule (hca_chain_rsa,
# hca_chain_ecdsa). hca_head's sum reads no field a scheme sets, so its
# proof covers these objects too. Measured on x86-64 Linux with the pinned
# CBMC and kissat on 2026-12-06, one at a time: hca_rsa 649 properties,
# 28 s, 1.12 GB; hca_ecdsa 598, 13 s, 0.16 GB; hca_chain_rsa 647, 37 s,
# 0.68 GB; hca_chain_ecdsa 596, 27 s, 0.66 GB.
launch fast full hca_rsa 521 "" src/ct.c proof/ct_wipe_stub.c -DCH_TRANSPORT_TCP_NONBLOCKING
launch fast full hca_ecdsa 521 "" src/ct.c proof/ct_wipe_stub.c -DCH_TRANSPORT_TCP_NONBLOCKING
launch fast full hca_chain_rsa 521 "" src/ct.c proof/ct_wipe_stub.c -DCH_TRANSPORT_TCP_NONBLOCKING
launch fast full hca_chain_ecdsa 521 "" src/ct.c proof/ct_wipe_stub.c -DCH_TRANSPORT_TCP_NONBLOCKING
# The same calls in PROFILE=cnsa2's raw-mldsa client, which holds the
# ML-DSA-87 slot alone, with the signer and the signed content stubbed
# (hca_mldsa), and the slot and sink rule (hca_chain_mldsa). The global
# unwind covers a chain of 255 certificates. hca_mldsa links its own
# contract of ct_wipe, since the loop over a refused buffer of up to 4,635
# bytes did not fit 12 GB. Measured on x86-64 Linux with the pinned CBMC
# and kissat on 2026-12-06, one at a time: hca_mldsa 542 properties, 7 s,
# 0.35 GB; hca_chain_mldsa 543, 8 s, 0.37 GB.
launch fast full hca_mldsa 257 "" src/ct.c -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM -DCH_AES_EXTERN -DCH_AES_EXTERN_CONSTANT_TIME
launch fast full hca_chain_mldsa 257 "" src/ct.c proof/ct_wipe_stub.c -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM -DCH_AES_EXTERN -DCH_AES_EXTERN_CONSTANT_TIME
# The PROFILE=cnsa2 server's authentication, srv_mldsa.c (docs/decisions.md
# 162), over one unconstrained mldsa87 slot, every scheme and every
# selection hash length, with the signer, the verifier, the transcript
# snapshot and the two srv_frag calls as contract stubs. fill_nondet runs
# to the 4,627-byte signature, ct_wipe to the 146-byte content and the
# padding loop to 64. Measured below.
launch fast full srv_mldsa 2 "fill_nondet.0:4628,ct_wipe.0:147,signed_content.0:65" src/buf.c proof/ct_wipe_stub.c -DCH_ROLE_SERVER -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA
# The same file in a host server outside the profile, where it is the third
# identity and defines srv_mldsa.h's calls alone (docs/decisions.md 180).
# The transcript stub fills at each suite's constant length: a fill of a
# length that is one of two values ran fill_nondet's loop to its bound, and
# the formula did not finish in 50 minutes. Measured in the pinned amd64
# container on 2026-11-02: 747 properties, 15 s, 0.16 GB, and srv_mldsa
# above 747 properties, 17 s, 0.16 GB.
launch fast full srv_mldsa_host 2 "fill_nondet.0:4628,ct_wipe.0:147,signed_content.0:65" src/buf.c proof/ct_wipe_stub.c -DCH_ROLE_SERVER -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA
# The server's ticket selection and issue, srv_resume.c, over any
# identities and binders lists up to the bounds the harness states, any
# ticket key, clock, modes and ALPN selection, with srv_ticket.c, the key
# schedule and the builders as contract stubs. It is in the slow tier
# because it measured over the fast tier's two minutes and 3 GB: 1017
# properties, 186 s, 4.22 GB peak (arm64 macOS, cbmc 6.11.0, kissat,
# PROVE_ONLY=srv_resume PROVE_NO_CACHE=1 /usr/bin/time -l over this script,
# slow tier). An assert of 0 at the decrypt_error, the refusal, the
# selected-ticket and the sent-ticket arms fails all four, so every arm is
# reached. Before the binders bound fell to one binder and the start of a
# second, the same formula took 268 s and 7.4 GB. With the assertion that
# a selected ticket leaves no signature scheme: 1024 properties, 138 s,
# 4.95 GB, measured the same way on 2026-09-24. With a ticket resumed
# only under a suite of its own hash (docs/decisions.md 58), and the
# selection's hash length set to SHA256_LEN, the one hash this build
# holds: 1046 properties, 143 s, 7.94 GB, measured the same way the same
# day. The peak is the solver's; the nightly runs this proof in a job of
# its own. With the ticket's draw through rand_draw (docs/decisions.md
# 77): 1046 properties, 149 s, 4.92 GB, measured the same way on
# 2026-09-27. With the ticket's QUIC version (docs/decisions.md 79), four
# bytes more of ticket in the identities and an 88-byte srv_ticket_contents
# for the wipes: 1072 properties, 155 s and 154 s, and 9.97 GB and 5.51 GB
# peak on two runs on 2026-09-29, where the unchanged formula measured
# 132 s and 5.65 GB the same day, all under a watchdog that kills the run
# past 12 GB resident. On x86-64 Linux, in an ubuntu:24.04 container with
# CI's pinned cbmc 6.11.0 and kissat rel-4.0.4, the same formula took
# 124 s, 2.71 GB of address space and 1.68 GB resident, sampled from
# /proc, well under the nightly's cap of about 13 GB. Dropping the
# version test from ticket_holds fails the assertion that a selected
# ticket records the session's version. With rand_draw writing zero to the
# bytes before the source runs (docs/decisions.md 141), through
# proof/prove-one.sh with PROVE_NO_CACHE=1 on 2026-10-20 at a load average
# near 106: 1072 properties, 632 s, 1.56 GB peak. With ticket_key_previous
# (docs/decisions.md 220), the asserts on the order of the two opens and
# on the seal's key, through proof/prove-one.sh with PROVE_NO_CACHE=1 on
# 2026-11-11, beside a make check at -j4: 1087 properties, 1311 s, and
# reach 84.8%, 395 locations against the floor of 383. That run recorded
# no peak, and a cap of 12 GiB on resident memory did not stop it.
launch slow full srv_resume 120 "fill_nondet.0:122,find_ticket.0:24,binder_at.0:36,ct_wipe.0:92,ct_memeq.0:33" src/buf.c src/ct.c proof/ct_wipe_stub.c -DCH_ROLE_SERVER
# The two ticket rules of a server that asks its client for a certificate
# (docs/decisions.md 257, INV-86), in a build with a server role beside
# TRUST=webpki: a server that requires one opens and selects no ticket,
# and a session that certified its client issues none. It runs two parts
# of srv_resume's harness alone, each of which ends before the walk over
# the offered identities, so it is in the fast tier.
# Measured on 2026-12-01 through proof/prove-one.sh with PROVE_NO_CACHE=1, on 4 x86-64 cores
# (cbmc 6.11.0, kissat): 1085 properties, 2 s.
launch fast full srv_resume_client_auth 120 "fill_nondet.0:122,find_ticket.0:24,binder_at.0:36,ct_wipe.0:92,ct_memeq.0:33" src/buf.c src/ct.c proof/ct_wipe_stub.c -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI
# gcm and gcm_forge have no launch line, for the reason
# aead_inplace has none: neither formula returned a verdict, and an
# unconverged launch line proves nothing (docs/proofs.md). Measured with
# the flags above, at --unwind 130 and "fill_nondet.0:177": the gcm
# harness ran 2,144 s under kissat with no verdict, and gcm_forge passed ten
# minutes at 2.6 GB resident and climbing. The unwind is what costs: SP
# 800-38D §6.3's multiply is 128 steps per block, gcm_seal and gcm_open
# each run it once per block plus twice more, and both harnesses run the
# whole pipeline twice over symbolic data. Both harnesses are written and
# reviewed, so adding the lines is the whole job once the formulas
# converge -- the likely next step is the split aead needed, one property
# per formula, and a bound below one block.
# The ROLE=server message builders and the HelloRetryRequest cookie. Both
# compile under -DCH_ROLE_SERVER, which is what declares anything in either
# source. buf.c is real in both, because refusing to overflow is the writer's
# contract and the point is that the callers use it correctly; ct.c and hkdf.c
# are real in the cookie, and SHA-256 alone is the contract stub in
# harness.h, which the harness comment prices. The unwindsets name
# fill_nondet over the longest buffer each harness havocs: the cookie at
# SRV_COOKIE_MAX in the builders, and one byte past it in the cookie's own
# open case. Measured on a development machine (arm64 macOS, cbmc 6.11.0,
# kissat, PROVE_NO_CACHE=1 /usr/bin/time -l over this script): srv_message 551
# properties, 4 s, 0.14 GB peak, with the ServerHello's pre_shared_key and
# the NewSessionTicket builder; srv_cookie 797 properties, 3 s, 0.07 GB. The
# same srv_message formula with its ServerHello assertion tightened to n < cap
# fails, so the formula reaches the builder rather than passing vacuously.
# The ServerHello now carries either group's share, the 1120-byte hybrid one
# included, into a buffer one byte past SRV_SERVER_HELLO_MAX, and two more
# assertions hold that bound: no ServerHello is longer, and a buffer that long
# always holds one. Measured under the same command: 553 properties, 9 s,
# 0.18 GB peak. With the bound one byte smaller both assertions fail, so it is
# tight in both directions. srv_certificate_fits joined it, its verdict
# asserted equal to the chain rule over two entries of any length: 604
# properties, 11 s, 0.77 GB peak. With the rule's bound one byte lower or
# one byte higher in the harness the assertion fails, so it is exact.
launch fast full srv_message 130 "fill_nondet.0:118" src/buf.c -DCH_ROLE_SERVER
# srv_build_certificate_request, the message of a server that asks its
# client for a certificate (docs/decisions.md 257), which exists in a
# build with a server role outside PROFILE=cnsa2: over any capacity, any
# schemes and any count of them, it writes the length of 1 to 5 schemes or
# nothing, with an empty context and the caller's schemes in their order.
# Measured on 2026-12-05 through proof/prove-one.sh with PROVE_NO_CACHE=1,
# on 4 x86-64 cores (cbmc 6.11.0, kissat 4.0.4), beside a build: 505
# properties, 28 s.
launch fast full srv_message_certificate_request 130 "" src/buf.c -DCH_ROLE_SERVER
launch fast full srv_cookie 130 "fill_nondet.0:119" src/buf.c src/ct.c proof/ct_wipe_stub.c src/hkdf.c -DCH_ROLE_SERVER
# srv_cookie_host: the same harness in a host object (-DCH_CPU_RUNTIME),
# over any 32-bit cpu value. The stub of the HMAC on the SHA-256
# instructions runs the portable call and asserts the bit. Each proof
# asserts that a call that computed a MAC under the bit ran the stub
# (docs/decisions.md 334). The unwindset is srv_cookie's: the host arm adds
# no loop. Measured on 2026-12-15 (cbmc 6.11.0, kissat,
# PROVE_ONLY=srv_cookie_host PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro):
# 799 properties, 3 s, 87 MB. inv16-srv-cookie-mac-on-portable fails it,
# and so does a MAC whose HMAC runs on the instructions under each value.
launch fast full srv_cookie_host 130 "fill_nondet.0:119" src/buf.c src/ct.c proof/ct_wipe_stub.c src/hkdf.c -DCH_ROLE_SERVER -DCH_CPU_RUNTIME
# The same harness for the PROFILE=cnsa2 cookie: HMAC-SHA-384, a 48-byte MAC
# and a 133-byte cookie, with SHA-384 the contract stub beside SHA-256's.
# fill_nondet and ct_wipe cover the 208-byte SHA-384 context, the
# largest object it runs over. The profile's server is a host object, so
# the harness holds the MAC to the cpu value as srv_cookie_host does, over
# a stub of hmac_hw. inv16-srv-cookie-cnsa2-mac-on-portable fails it.
# Measured the same way on 2026-12-15: 865 properties, 5 s, 135 MB.
launch fast full srv_cookie_cnsa2 130 "fill_nondet.0:209,ct_wipe.0:209" src/buf.c src/ct.c proof/ct_wipe_stub.c src/hkdf.c -DCH_ROLE_SERVER -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA
# srv_select_suite: suite.h's srv_first_offered_suite, the walk
# srv_select runs over the server's order, in the -DCH_SUITE_AES_GCM
# build, over every offer of the three suites and every order of up to
# three code points; the choice is offered, held, in the order, and
# first. Measured the same way: 41 properties, under 1 s, 0.02 GB peak. A
# walk that takes the first suite in the order whether or not the client
# offered it fails three of the assertions.
# In the host object (-DCH_CPU_RUNTIME, docs/decisions.md 89), which gets no
# -DCH_NATIVE_WIDEMUL, measured the same way on 2026-10-03
# (PROVE_ONLY=srv_select_suite PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro):
# 41 properties, under 1 s, 0.02 GB peak.
launch fast full srv_select_suite 5 "" -DCH_ROLE_SERVER -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME
# srv_select_runtime: the default order a host object's session takes
# from its ch_cfg.cpu, any 32-bit value, which is ChaCha20 alone unless the
# value holds CH_CPU_CONSTANT_TIME_AES, and the same walk over it, which
# then selects no suite suite_runs_here refuses (docs/decisions.md 81 and
# 89).
# Measured the same way: 67 properties, under 1 s, 0.02 GB peak. A value
# without the bit given the default order fails it.
# In the host object (-DCH_CPU_RUNTIME, docs/decisions.md 89), which gets no
# -DCH_NATIVE_WIDEMUL, measured the same way on 2026-10-03
# (PROVE_ONLY=srv_select_runtime PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro):
# 67 properties, under 1 s, 0.02 GB peak.
launch fast full srv_select_runtime 5 "" -DCH_ROLE_SERVER -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME
# The resumption ticket's seal and open, over every contents and every
# ticket length up to one byte past SRV_TICKET_LEN. buf.c and ct.c are real;
# aead_seal and aead_open are contract stubs the harness defines, which the
# harness comment prices. fill_nondet's longest call is the 109-byte ticket.
# Measured (arm64 macOS, cbmc 6.11.0, kissat, PROVE_ONLY=srv_ticket
# PROVE_NO_CACHE=1 /usr/bin/time -l over this script): 693 properties, 1 s,
# 0.03 GB peak. The same formula with an assert of 0 at the seal's success
# arm and at the open's CH_OK and refusal arms fails all three, so every arm
# is reached. With the ticket's QUIC version, a 108-byte ticket and version
# 2 of the format (docs/decisions.md 79): 711 properties, 1 s, 0.03 GB,
# measured the same way on 2026-09-29.
launch fast full srv_ticket 110 "fill_nondet.0:110" src/buf.c src/ct.c proof/ct_wipe_stub.c -DCH_ROLE_SERVER
# The same harness for the PROFILE=cnsa2 tickets: AES-256-GCM on a key
# expanded on srv_ticket.c's frame, with version byte 3, and the three AES
# calls stubbed by contract. fill_nondet and ct_wipe cover the expanded key,
# the largest object either one runs over.
launch fast full srv_ticket_cnsa2 130 "fill_nondet.0:260,ct_wipe.0:260" src/buf.c src/ct.c proof/ct_wipe_stub.c -DCH_ROLE_SERVER -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA
# The QUIC server's Retry token, the same shape as the cookie above: buf.c,
# ct.c and hkdf.c real, SHA-256 the contract stub in harness.h, and both
# calls over unconstrained inputs, the address length and the two connection
# ID lengths included. It compiles under both defines, because only a server
# role with TRANSPORT=quic-nonblocking declares anything in quic_token.c. fill_nondet's
# longest call is the stub's 112-byte SHA-256 context, so it unwinds to 113,
# and the harness's four loops over one connection ID unwind to 21. Measured
# on a development machine (arm64 macOS, cbmc 6.11.0, kissat,
# PROVE_ONLY=quic_token PROVE_NO_CACHE=1 /usr/bin/time -l over this script):
# 916 properties, 36 s and 52 s in two runs, 1.02 GB peak. The same formula
# with an assert of 0 at each call's CH_OK tail and refusal tail fails all
# four, so every tail is reached. With the QUIC version under the tag and
# refused unless quic_version_derived admits it (docs/decisions.md 79): 916
# properties, 30 s, 1.04 GB, measured the same way on 2026-09-29; a check
# that drops the version from the refusal fails both CH_EINVAL assertions.
# With the cpu value first, refused unless cpu_value_ok admits it
# (docs/decisions.md 330): 916 properties, 38 s, 1.04 GB, measured the same
# way on 2026-12-14 on an M1 Pro. A check that drops the cpu value from the
# refusal fails both CH_EINVAL assertions.
launch fast full quic_token 130 "fill_nondet.0:113,prove_mint.1:21,prove_mint.2:21,prove_check.1:21,prove_check.2:21" src/buf.c src/ct.c proof/ct_wipe_stub.c src/hkdf.c -DCH_ROLE_SERVER -DCH_TRANSPORT_QUIC_NONBLOCKING
# quic_token_host: the same harness in a host object (-DCH_CPU_RUNTIME),
# over any 32-bit cpu value. The stub of the HMAC on the SHA-256
# instructions runs the portable call and asserts the bit. Each proof
# asserts that a CH_OK answer under the bit ran the stub
# (docs/decisions.md 330). The unwindset is quic_token's: the host arm
# adds no loop. Measured on 2026-12-14 (cbmc 6.11.0, kissat,
# PROVE_ONLY=quic_token_host PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro):
# 918 properties, 35 s, 1.17 GB. inv16-quic-token-tag-on-portable fails
# it, and so does a tag whose HMAC runs on the instructions under each
# value.
launch fast full quic_token_host 130 "fill_nondet.0:113,prove_mint.1:21,prove_mint.2:21,prove_check.1:21,prove_check.2:21" src/buf.c src/ct.c proof/ct_wipe_stub.c src/hkdf.c -DCH_ROLE_SERVER -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_CPU_RUNTIME
# The ROLE=server ClientHello parser, split in two at srv_read_extension,
# the one entry between its files. This line is the readers half: every
# reader in srv_parser_ext.c over an unconstrained extension body, any
# type and any offset, with buf.c and ct.c real and SHA-256 the contract
# stub in harness.h. Measured (arm64 macOS, cbmc 6.11.0, kissat,
# /usr/bin/time -l, idle machine): 927 properties, 34 s, 985 MB. With the
# pre_shared_key reader recording its two lists: 987 properties, 37 s of
# solver time and 0.62 GB, measured at 72 s wall on a machine running
# other lanes' proofs. With supported_groups and key_share reading both
# groups: 1000 properties, 27 s, 0.92 GB (PROVE_ONLY=srv_parser_ext
# PROVE_NO_CACHE=1 /usr/bin/time -l). With secp256r1 as a third group
# (docs/decisions.md 63): 1012 properties, 29 s, 1.05 GB. EXT_MAX keeps a
# body under the 32 bytes of the shortest share, so this formula holds the
# key_share reader's refusals and its walk; bin/srv_test holds each group's
# exact length.
launch fast:2 full srv_parser_ext 26 "fill_nondet.0:129,ct_memeq.0:33" src/buf.c src/ct.c proof/ct_wipe_stub.c -DCH_ROLE_SERVER
# The caller's choice from the client's ALPN list (docs/decisions.md 258):
# srv_alpn.c over any list of up to 12 bytes, whatever its bytes, and every
# answer a choose_alpn can give, with buf.c and ct.c real. It proves the
# walk's memory accesses and what srv_alpn.h states of each answer: a
# choice is a name that stands in the client's list, and any other answer
# leaves the session's list empty. A list of 40 bytes did not converge in
# 10 minutes, so bin/srv_flight_test holds the pair at CH_ALPN_NAME_MAX.
launch fast full srv_alpn 14 "fill_nondet.0:34,ct_memeq.0:13" src/buf.c src/ct.c proof/ct_wipe_stub.c -DCH_ROLE_SERVER
# A server's authentication of its client with a certificate
# (docs/decisions.md 257): srv_client_auth.c over any message of up to 24
# bytes, any configuration and any verdict of the calls it makes, which are
# contract stubs, with buf.c real. It proves the rule of a configuration
# that asks and names one arm, that the request holds its arm's schemes,
# that a list is checked by its arm before it is taken, that an empty list
# passes only where no certificate is required, that the session records
# a client only after its signature verified, and that each message
# enters the transcript once, on CH_OK alone (INV-86). srv_client_auth
# compiles the file for a TRUST=webpki object, which holds both arms, and
# srv_client_auth_no_webpki for an object that holds the device arm alone.
# srv_client_auth_device proves that arm's own file,
# srv_client_auth_device.c, over any pins, any CA key and any verdict of
# the readers and verifiers it calls, with buf.c and ct.c real: the rule
# of its configuration, exactly, and the two ways a client passes.
# first_pin's inner loop is loop 0 and its outer loop 1, since CBMC
# numbers a loop by its back edge. Measured on 2026-12-05 through
# proof/prove-one.sh with PROVE_NO_CACHE=1, on 4 x86-64 cores (cbmc
# 6.11.0, kissat 4.0.4): srv_client_auth 1896 properties, 12 s;
# srv_client_auth_no_webpki 1029 properties, 2 s; srv_client_auth_device
# 1310 properties, 5 s. A probe of assert(0) before each return and at
# the end of each part fails 18 of 18 times in srv_client_auth and in
# srv_client_auth_device. In srv_client_auth_no_webpki 12 of 18 fail: the
# 6 others sit in the three parts of the host arm, which that build does
# not compile, in the branch of prove_config that clears the device arm,
# and in the host arm's tail of prove_certificate_verify.
launch fast full srv_client_auth 49 "" -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI src/buf.c
launch fast full srv_client_auth_no_webpki 49 "" -DCH_ROLE_SERVER src/buf.c
launch fast full srv_client_auth_device 34 "fill_nondet.0:385,pin_names.0:4,first_pin.1:4" -DCH_ROLE_SERVER src/buf.c src/ct.c proof/ct_wipe_stub.c
# srv_client_auth_device_host proves the same file under a host server's
# defines, where the arm takes ML-DSA-87 beside the other two algorithms
# (docs/decisions.md 297): a CA key of 2,592 bytes, mldsa87 first beside
# pins, and a verifier that takes the signed content whole. fill_nondet
# writes the leaf's 2,592-byte key buffer. Measured on 2026-12-07 through
# proof/prove-one.sh with PROVE_NO_CACHE=1, on an Apple M1 Pro (cbmc
# 6.11.0, kissat 4.0.4): srv_client_auth_device 1336 properties, 6 s, 178
# MB; srv_client_auth_device_host 1407 properties, 19 s, 3.4 GB, which
# is its weight. A probe of assert(0) on each of the five ML-DSA-87 paths
# of the host harness fails 5 of 5 times.
launch fast:4 full srv_client_auth_device_host 34 "fill_nondet.0:2593,pin_names.0:4,first_pin.1:4" -DCH_ROLE_SERVER -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA src/buf.c src/ct.c proof/ct_wipe_stub.c
# srv_client_auth_mldsa proves the profile's own file of that arm,
# srv_client_auth_mldsa.c, under the defines of the PROFILE=cnsa2 server:
# the same rules over a CA key and pins that are whole ML-DSA-87 keys of
# 2,592 bytes, which ct_memeq compares whole, and the one scheme, mldsa87.
# first_pin's inner loop is loop 0 and its outer loop 1. The key reader's
# stub keeps first_pin of the key it wrote, because the verifier's stub
# writes the leaf again. Measured on 2026-12-06 through proof/prove-one.sh
# with PROVE_NO_CACHE=1, on 4 x86-64 cores (cbmc 6.11.0, kissat 4.0.4):
# 926 properties, 187 s, and 0.91 GB at the peak resident memory of the
# largest child process. A probe of assert(0) before each return and at
# the end of each part fails 14 of 14 times.
launch fast full srv_client_auth_mldsa 34 "ct_memeq.0:2593,pin_names.0:3,first_pin.0:2593,first_pin.1:3" -DCH_ROLE_SERVER -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA src/buf.c src/ct.c proof/ct_wipe_stub.c
# The certificate revocation lists a server checks its client's chain
# against (docs/decisions.md 262, INV-88). webpki_crl proves the reader over
# any bytes of up to 96 and any answer of its DER primitives, which are the
# stubs of proof/x509_der_layer.h and two of its own, with the signature
# algorithm and the dates as the stubs of proof/webpki_cert_stubs.h. 96 bytes
# hold a CRL with one entry. With x509_der.c real, its formula grew past
# 13 GB at 96 bytes and gave no verdict. webpki_crl_check proves the check of
# a path of 1 or 2 certificates against 1 or 2 CRLs, with the reader, the
# walk's calls and the verifier as contract stubs and the DER primitives
# real. Measured on 2026-12-02 through proof/prove-one.sh with
# PROVE_NO_CACHE=1, on 4 x86-64 cores (cbmc 6.11.0, kissat): webpki_crl
# 150 s and webpki_crl_check 69 s. With an assert(0) after the last assertion of each
# part, each fails, so a read with an entry, a listed serial, CH_OK over a
# path of two certificates and certificate_revoked are each reached.
launch fast full webpki_crl 3 "fill_nondet.0:97,extensions_ok.0:6,ct_memeq.0:4,webpki_crl_lists.0:17" --object-bits 10 -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI src/buf.c src/ct.c proof/ct_wipe_stub.c
launch fast full webpki_crl_check 3 "fill_nondet.0:49,ct_memeq.0:49" --object-bits 10 -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI src/x509_der.c src/buf.c src/ct.c proof/ct_wipe_stub.c
# The same readers under the PROFILE=cnsa2 server's defines, and the one
# shape a 24-byte body cannot hold: a key_share entry for ML-KEM-1024 at its
# 1,568-byte length or one byte either side, which srv_parser_ext_cnsa2_share
# walks in at most two entries.
launch fast:2 full srv_parser_ext_cnsa2 26 "fill_nondet.0:129,ct_memeq.0:33" src/buf.c src/ct.c proof/ct_wipe_stub.c -DCH_ROLE_SERVER -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA
# The same readers in a host server outside the profile, whose
# signature_algorithms reader sets the mldsa87 bit beside the other two
# (docs/decisions.md 180): 1036 properties, 183 s and 0.27 GB of resident
# memory on an M1 Pro at a load average near 25 (2026-11-02).
launch fast:2 full srv_parser_ext_mldsa 26 "fill_nondet.0:129,ct_memeq.0:33" src/buf.c src/ct.c proof/ct_wipe_stub.c -DCH_ROLE_SERVER -DCH_SIGN_MLDSA
launch fast full srv_parser_ext_cnsa2_share 3 "fill_nondet.0:1580" src/buf.c src/ct.c proof/ct_wipe_stub.c -DCH_ROLE_SERVER -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA
# The same shape in a server outside the profile, which holds ML-KEM-1024
# beside its other three groups (docs/decisions.md 179). Measured in the
# pinned amd64 container on 2026-11-02: 1026 properties, 5 s, 0.40 GB.
launch fast full srv_parser_ext_mlkem1024_share 3 "fill_nondet.0:1580" src/buf.c src/ct.c proof/ct_wipe_stub.c -DCH_ROLE_SERVER
# The walk half, proof/srv_parser_walk_harness.c: srv_parser.c real with
# srv_read_extension stubbed to its contract, over any message up to 64
# bytes, which leaves space for five empty extensions after the head.
#
# It had no launch line before docs/decisions.md 59, and the cause was the
# SHA-256 contract stub in harness.h, not the walk. That stub havocs a
# 112-byte context on every call: the formula converged in 0.32 s at 818
# properties with fill_nondet bounded at 97, which is too small to cover
# the context, and returned no verdict in 200 s at 113. The harness now
# keeps SHA-256 stubs of its own that hold no context, because the walk
# never reads it. Making it converge showed two faults in the harness
# itself, both fixed: the reader stub wrote any alert byte, and the refusal
# assertion left out unsupported_extension, which srv_parser_ext.c writes
# for quic_transport_parameters in a TCP build. The stub now writes one of
# the four alerts the readers write and consumes any part of its body.
#
# The cost is the two walks that loop inside a loop: the duplicate check
# reads the block up to each extension, and the frozen digest reads the
# whole block once per covered extension. Before the parser bounded the
# extension count, the formula returned no verdict in 18 minutes at 64
# bytes, and at 60 it took 548 s and 2.25 GB peak beside the
# srv_parser_frozen formula.
#
# The bound changed the cost. The harness takes SRV_CLIENT_HELLO_EXT_MAX at
# 4, and the unwind bounds below hold the count's loop, the duplicate
# check's two loops, the walk and the frozen digest's two loops to four
# extensions, one fewer than a 64-byte message holds. Each unwinding
# assertion fails if its loop ever runs over a fifth extension, which is
# the claim that the count is checked before both walks
# (docs/decisions.md 59).
# Measured under this script's flags (arm64 macOS, cbmc 6.11.0, kissat,
# PROVE_ONLY=srv_parser_walk PROVE_NO_CACHE=1 /usr/bin/time -l, on a
# machine whose load average stood above 40 from other work): 834
# properties, 489 s, 1.34 GB peak. That is still past the fast tier's
# budget, so the nightly keeps its job, and the weight stays 3. With
# srv_ext_over_max moved below srv_ext_duplicate, the unwinding assertion
# of type_before, the duplicate check's inner loop, fails: 1 of 834
# properties, 492 s (test/violations/srv-parser-ext-max-after-duplicate.violation).
# So the formula holds blocks past the bound, and the refusal is what
# keeps them out of both walks. With check_required's supported_versions
# refusal removed, the assertion that an accepted hello carried
# supported_versions fails (420 s; 794 s at 60 bytes before the bound), so
# the formula holds accepted hellos too and does not pass on refusals
# alone.
# parse_head.0 is the one pass over cipher_suites that replaced a
# srv_list_has call per suite (docs/decisions.md 58), at the bound
# srv_list_has.0 had; at the default unwind of 8 its unwinding assertion
# fails. Measured under this script's flags on 2026-09-24: 834 properties, 304 s, 1.20 GB peak.
launch slow:3 full srv_parser_walk 8 "main.0:65,sha256_final.0:33,parse_head.0:33,srv_ext_over_max.0:5,srv_ext_duplicate.0:5,type_before.0:4,srv_parse_client_hello.0:5,next_covered.0:5,add_frozen_extensions.0:5" src/buf.c src/ct.c proof/ct_wipe_stub.c -DCH_ROLE_SERVER
# The frozen digest's walk and the duplicate check under it, over any
# extension block up to 24 bytes, six extensions: the walk reads only
# inside the block, srv_ext_duplicate answers 1 on a whole block exactly
# when two types match, and on a whole block with no duplicate the walk
# hands SHA-256 each covered extension once, whole, in strictly ascending
# type order (docs/decisions.md 59). buf.c and srv_parser.c are real;
# SHA-256 is a stub of the harness's own that records what it is handed.
# Measured the same way, with srv_parser_walk solving beside it for its
# first 548 s: 700 properties, 909 s, 1.85 GB peak; an earlier run beside
# other lanes' proofs took 947 s at 1.72 GB. The cost is the walk: split by
# property at the same 24 bytes, each beside other formulas, memory safety
# alone took 209 s, the duplicate answer alone 51 s and the order and count
# alone 393 s, and all of it at 16 bytes took 161 s. Four mutants of
# srv_parser.c each fail it: the walk in wire order fails the ascending
# assertion (162 s); a pass that keeps the first covered extension at or
# above lowest_type rather than the smallest, and one that takes only types
# strictly above it, fail the count (592 s and 991 s); and srv_ext_duplicate
# over recognized types alone fails the duplicate answer (822 s).
launch slow:3 full srv_parser_frozen 8 "main.0:25" src/buf.c -DCH_ROLE_SERVER
# srv_ext_over_max, the count that bounds both walks above
# (docs/decisions.md 59), over any extension block up to 24 bytes:
# memory safe, 1 exactly when the block begins with more than
# SRV_CLIENT_HELLO_EXT_MAX whole extensions, and never a header read past
# the one that passes the bound. The harness takes the bound at 3, so six
# empty extensions sit on both sides of it, and the count's loop is bounded
# at four passes: its unwinding assertion fails if the walk reads a fifth
# header. buf.c and srv_parser.c are real. Measured the same way: 565
# properties, 1 s, 0.03 GB peak. Two mutants of srv_ext_over_max fail it:
# the bound one higher fails the loop bound, and with that bound raised to
# 5 it fails the answer; a count that walks the whole block before it
# answers fails the loop bound. Asserting each answer in turn fails both,
# so both are reached.
launch fast full srv_parser_count 8 "main.0:25,srv_ext_over_max.0:4,whole_prefix.0:7" src/buf.c -DCH_ROLE_SERVER
launch fast full buf 100 ""
# handshake_record on its own, so the two drivers can stub it
# (https://github.com/c4milo/chapulin/issues/37). Before this harness,
# proof-coverage reported the module as covered by handshake_psk and
# handshake_pin alone, and neither returned a verdict, so that coverage was
# nominal. Both drivers converge over the stub now (their launch lines above
# carry the 2026-09-02 numbers), and the reader's own contract is proven here.
#
# The receive buffer and CH_NO_DATA_RECORDS_MAX are small on purpose: the formula costs
# their product with the fetch bound. Every reader state stays reachable
# because the harness havocs pt_off, pt_len, ccs_seen, no_data_records and every buffer
# byte on entry rather than walking records to get there. Measured under this
# script's flags: 567 properties, 457 s, 0.99 GB.
# fill_nondet.0 is 113 because hsr_transcript_hash now runs
# transcript_hash_after, whose sha256_update stub havocs the 112-byte
# context copy before sha256_final writes the digest. Measured the same
# way on 2026-09-24 (arm64 macOS, cbmc 6.11.0, kissat,
# PROVE_ONLY=handshake_record PROVE_NO_CACHE=1 /usr/bin/time -l): 597
# properties, 530 s, 3.51 GB peak. With both alert branches of the fetch
# loop calling hsr_refuse_alert (docs/decisions.md 75): 693 properties,
# 805 s wall and 689 s user at a load average near 30, and 5.59 GB peak,
# so the weight is 6.
launch slow:6 full handshake_record 65 "hsr_fetch_record.0:6,hsr_next_msg.0:11,fill_nondet.0:113,fill_buf_nondet.0:13" --object-bits 11 -DCH_NO_DATA_RECORDS_MAX=1 -DCH_PROOF_RXBUF=12
# The TRANSPORT=quic-nonblocking driver and its step table, one formula each, with
# the contract between them written twice: quic_driver stubs
# hsq_advance to what quic_step.h states, and quic_step proves the
# table against that same statement, so a reader checks the pair rather
# than one side. quic_driver compiles the QUIC arm of
# handshake_record.c and all of quic_config.c real, which is what makes
# it the harness proof-cover credits for those two. Each harness says what
# it does not carry.
#
# Measured under this script's flags (kissat, PROVE_NO_CACHE=1
# /usr/bin/time -l, 10-core M1 Pro, one formula at a time on an otherwise
# idle machine): quic_driver 1455 properties, 72 s, 0.84 GB resident,
# and 1461 properties, 78 s of solver time and 0.91 GB after quic_config.c
# took the webpki resumption rule, measured at 116 s wall on a machine
# running other lanes' proofs. After a failure kept the write keys for
# ch_quic_seal_close and the harness proved that call and the failure's
# wipe over havocked key bytes (docs/decisions.md 57): 1525 properties,
# 93 to 95 s of solver time, 103 to 119 s wall at load 10 to 21, 0.97 GB
# resident; the unchanged harness measured 83 s and 0.89 GB on the same
# machine that day. A second assert_dead on the integrity-limit path took
# the formula to 1.54 GB, so that path checks the bits alone;
# quic_step 546 properties, 4.0 s, 42 MB; quic_step_ca 553 properties,
# 4.8 s, 45 MB. After the table took its Certificate fork from
# ch_tls.psk_selected and the harness asserted that fork
# (docs/decisions.md 55): quic_step 559 properties, 3.7 s, 42 MB;
# quic_step_ca 566 properties, 4.6 s, 45 MB. With the fork read from
# cfg.psk instead, quic_step fails that assertion. With quic_fail writing
# ch_tls.alert_sent beside q->alert (docs/decisions.md 75): quic_driver
# 1663 properties, 86 s, 0.98 GB. With the QUIC version rules and the
# switch (docs/decisions.md 79), the packet calls' proof in
# proof/quic_driver_packets.h: quic_driver 1772 properties, 109 s wall,
# 1.43 GB peak; quic_step 583 properties, 6.3 s, 43 MB; quic_step_ca 590
# properties, 8.2 s, 46 MB. An assert of 0 after the switch's
# success assertions fails that one assert (1 of 1773), so the formula
# reaches a switch that succeeds. With quic_config.c's ticket version rule
# (docs/decisions.md 79): quic_driver 1790 properties, 93 s, 0.99 GB, on
# 2026-09-29. With the ch_cfg.cpu each packet stub takes first
# (docs/decisions.md 89): quic_driver 1813 properties, 125 s, 0.99 GB, on
# 2026-10-03. With the floor on an external PSK's length and the trust
# check of a presented ticket, a contract stub in proof/quic_driver_stubs.h
# (docs/decisions.md 140 and 142): quic_driver 1895 properties, 1092 s on
# 2026-10-20 (PROVE_NO_CACHE=1 proof/prove-one.sh quic_driver), at a load
# average near 106, 1.5 GB peak. Until then ch_quic_init refused every
# configuration here, because its 12-byte buffer is under CH_MIN_RXBUF,
# and the asserts on an accepted one held over no path. With init_buf at
# the floor, on an ubuntu-24.04 runner on 2026-10-21 (PROVE_ONLY=quic_driver
# PROVE_NO_CACHE=1 /usr/bin/time -v bash proof/run.sh fast): 1896
# properties, 117 s, 1.04 GB. ch_quic_open discarded every packet here
# too, because 12 bytes hold no header protection sample, so no packet
# call ran. With a 20-byte packet, and key_phase held to the one bit
# every entry keeps, measured the same way: 1897 properties, 61 s,
# 1.04 GB. Without that hold the open stub's assert of one bit fails.
# With a presented ticket of any fields, the same way: 1911 properties,
# 114 s to 169 s in three runs, 1.04 GB. With quic_config.c's pin rule
# read from CH_TAKES_PINS (docs/decisions.md 151), through
# proof/prove-one.sh at a load average near 33: 1911 properties, 237 s,
# 1.90 GB.
# quic_driver carries fast:4 rather than the tier default of 2: the tier
# default caps its address space at 6 GB, and cbmc's virtual footprint on
# this formula runs past that and dies mid-solve at about 70 s, where
# resident size stays under a gigabyte. The CA harness exists because
# hsa_epoch_commit sits behind CH_TRUST_CA and its wipe bound is the
# larger handshake_state that mode carries.
launch fast:4 full quic_driver 5 "fill_nondet.0:257,ct_wipe.0:441,drive.0:8,assert_dead.0:33,zero_bytes.0:133" -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_PROOF_RXBUF=12 src/handshake_record.c src/quic_config.c src/ct.c proof/ct_wipe_stub.c
# quic_step's fill bound is HSF_LAST_FLIGHT_MAX + 1, 45: the stub of
# hsf_complete fills the client's last flight, the empty Certificate and
# the Finished, 8 + 4 + 32 bytes in this SHA-256 build.
launch fast full quic_step 5 "fill_nondet.0:45,ct_wipe.0:441" -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_PROOF_RXBUF=12 src/ct.c proof/ct_wipe_stub.c
# quic_config_webpki: the configuration rules ch_quic_init applies under
# TRUST=webpki, which are webpki_cfg_ok's plus RFC 9001's, SPKI pins
# included (docs/decisions.md 64). quic_driver compiles quic_config.c
# without CH_TRUST_WEBPKI, so its formula holds the raw arm alone, and no
# other harness compiles webpki_cfg.c. quic_config.c and webpki_cfg.c are
# real; webpki_hostname_ok, webpki_resumption_ok and ct_memeq are
# contract stubs the harness states, proven by webpki_name, webpki_ticket
# and ct. The global unwind of 9 bounds the ALPN loops, whose walk runs
# at most CH_ALPN_MAX times; the unwindset gives the anchor loops 13 and
# the hostname fill 255. Measured under this script's flags (arm64 macOS,
# cbmc 6.11.0, kissat, PROVE_ONLY=quic_config_webpki PROVE_NO_CACHE=1
# /usr/bin/time -l): 557 properties, 1.8 s, 68 MB peak, and 588
# properties, 3.9 s, 123 MB once the ticket age and lifetime joined the
# configuration and the verdict, and 594 properties, 6 s, 0.16 GB once
# the original QUIC version joined it (docs/decisions.md 79), and 613
# properties, 5 s, 0.14 GB once the ticket's version joined it, measured
# on 2026-09-29; a quic_config_ok that skips ticket_version_ok fails the
# ticket version assertion. With the real
# ct_memeq the same formula took 141 s and 2.67 GB. Narrowing the verdict
# assertion to exclude pins alone with no hostname, pins beside anchors
# at both caps, or a presented ticket fails each, so the formula reaches
# all three. inv14-webpki-cfg-resumption-first fails it. No cap bounds the
# anchor count since docs/decisions.md 131. So a set anchors pointer
# holds its count, up to the harness's array of 12. On 2026-10-13 at a
# load average near 15: 607 properties, 5 s, 0.13 GB;
# quic_config_webpki_suite 770 properties, 6 s, 0.19 GB. On 2026-10-14,
# with the cpu rule in the webpki_resumption_ok stub of the host object
# (docs/decisions.md 132): 607 properties, 6 s, 0.12 GB;
# quic_config_webpki_suite 777 properties, 6 s, 0.15 GB.
launch fast full quic_config_webpki 9 "fill_nondet.0:255,webpki_resumption_ok.0:13,havoc_anchors.0:13,anchors_ok.0:13" -DCH_TRUST_WEBPKI -DCH_TRANSPORT_QUIC_NONBLOCKING src/quic_config.c src/webpki_cfg.c
# quic_config_webpki_suite: the same rules in the SUITE=aesgcm build,
# which add the client's suite list, ch_cfg.cipher_suites: any code points
# in an array of SUITE_HELD_COUNT beside a count of any size, so the
# formula shows the rule reads no entry past the cap before it refuses the
# count (docs/decisions.md 80). The global unwind of 9 bounds its loops,
# which run at most three times. Measured the same way: 705 properties,
# 6 s, 0.14 GB, and quic_config_webpki's own line, re-run beside it, 594
# properties, 5 s, 0.13 GB. A probe asserting that no three-suite list is
# taken fails, and the harness's rule narrowed to two suites fails the
# suite assertion, so the cap the code admits is exact. With the ticket's
# QUIC version: 724 properties, 6 s, 0.17 GB, measured on 2026-09-29.
# The suite build is a host object (-DCH_CPU_RUNTIME, docs/decisions.md
# 89), so the rules add ch_cfg.cpu, any 32-bit value: CH_OK only for a
# value with CH_CPU_PROBED and no bit cpu_cfg.h leaves undefined for the
# architecture, and without CH_CPU_CONSTANT_TIME_AES only for a list that
# names no AES-GCM suite. A value without CH_CPU_PROBED admitted, or an
# AES-GCM suite admitted without the AES bit, fails it.
# In the host object (-DCH_CPU_RUNTIME, docs/decisions.md 89), which gets no
# -DCH_NATIVE_WIDEMUL, measured the same way on 2026-10-03
# (PROVE_ONLY=quic_config_webpki_suite PROVE_NO_CACHE=1 /usr/bin/time -l, M1 Pro):
# 782 properties, 6 s, 0.14 GB peak.
launch fast full quic_config_webpki_suite 9 "fill_nondet.0:255,webpki_resumption_ok.0:13,havoc_anchors.0:13,anchors_ok.0:13" -DCH_TRUST_WEBPKI -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME src/quic_config.c src/webpki_cfg.c
launch fast full quic_step_ca 5 "fill_nondet.0:45,ct_wipe.0:849" -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_TRUST_CA -DCH_PROOF_RXBUF=12 src/ct.c proof/ct_wipe_stub.c
# The ROLE=server public calls and the flight driver above them. The
# fourteen srv_flight.h handlers are contract stubs the harness defines,
# because a handler and the driver that calls it are separate formulas;
# srv_auth.c's two entries are stubs for a second reason the harness
# states, that the real pair signs and verifies with a havocked ch_cfg
# that names no provisioned identity, which would leave this formula
# proving one branch.
#
# Three unwindset entries are what make this formula converge, and each
# one was measured rather than guessed. alpn_ok.0 and
# alpn_name_repeats.0 are 9 because the ALPN walk runs at most
# CH_ALPN_MAX times: alpn_ok refuses a count above it before the loop, so
# the global unwind of 100 was unrolling a nest that can only reach 8 by
# 8, each iteration carrying a 33-deep ct_memeq, and the run had no
# verdict after 13 minutes. fill_names carries the 256-byte ALPN bound on
# a loop of its own, because an unwindset entry bounds a loop and not a
# call site: the same bound on fill_nondet unrolls that loop 256 times at
# the four 32-byte call sites the flight stubs make as well. ct_wipe.0 is
# 521 for the reason the two client drivers give, that the driver wipes
# the whole handshake_state on the way out; a server's is 520 bytes since
# it carries a resumed ticket's instant, the 32-byte ML-KEM shared secret
# of a hybrid key exchange and the 32-byte P-256 scalar of a secp256r1 one
# (docs/decisions.md 63).
#
# Measured under this script's flags (arm64 macOS, the pinned cbmc,
# kissat, PROVE_ONLY=srv_accept PROVE_NO_CACHE=1 /usr/bin/time -l, on a
# development machine running other lanes' work): 871 properties, 32 s,
# 2.39 GB peak, with srv_resume.h's ticket call stubbed beside the
# fourteen handlers, and 871 properties, 35 s, 2.39 GB once ct_wipe.0 rose
# to 489 for the ML-KEM secret, and 871 properties, 29 s, 2.39 GB at 521 for
# the P-256 scalar, and 876 properties, 33 s, 2.32 GB once srv_config_ok
# asked srv_identities_usable, stubbed like the other two srv_auth.c
# entries. With hsr_check_record_end, the check before a key change,
# stubbed beside them (INV-39): 894 properties, 84 s, 1.60 GB on a loaded
# machine. With tlsi_fail recording the alert it chooses and choosing none
# after the peer's fatal alert (docs/decisions.md 75): 906 properties,
# 45 s, 2.64 GB. With ch_srv_accept marking its session a server's
# (INV-14): 912 properties, 38 s, 2.64 GB. With keys_ok's refusal of a
# server key of zero bytes or a ticket key equal to the cookie key
# (docs/decisions.md 139), through proof/prove-one.sh with PROVE_NO_CACHE=1
# on 2026-10-20 at a load average near 106: 973 properties, 138 s, 1.34 GB.
# That harness kept cookie_key in scratch, which holds zeros alone, so
# keys_ok refused every path. The properties held over the refusal alone,
# and proof-reach read 27.6% (proof/minimum-reach.txt). The figures below
# are from ubuntu-24.04 runners on 2026-10-21 (PROVE_ONLY=srv_accept
# PROVE_NO_CACHE=1 /usr/bin/time -v bash proof/run.sh fast). The harness
# before keys_ok, at e1db679b: 943 properties, 18 s, 1.42 GB. With two
# keys of 32 bytes of any value: 979 properties, 301 s to 334 s in five
# runs, 1.42 GB, which is over the five minutes of the fast tier. With
# zeros and one byte of any value in each key, and the assert on the keys'
# rules: 998 properties, 101 s to 114 s in three runs, 1.42 GB. With
# ch_srv_check's assert on the same rules: 999 properties, 145 s, 1.43 GB
# (run 39589768232).
# srv_store_selection then took the handshake state and dropped the
# server's record_size_limit for a hello that offered none
# (https://github.com/c4milo/chapulin/issues/206). Through
# proof/prove-one.sh with PROVE_NO_CACHE=1 on 2026-10-26 at a load average
# near 15 (Apple M1, macOS, whose resident peaks read above the runner's):
# 1011 properties, 103 s, 4.94 GB, and reach 95.6% against the 95.5 floor.
# With ticket_key_previous, a third key array and its four refusals
# (docs/decisions.md 220), through proof/prove-one.sh with
# PROVE_NO_CACHE=1 on 2026-11-11, beside a make check at -j4: 1065
# properties, 129 s, and reach 95.8%. That run recorded no peak, and a cap
# of 12 GiB on resident memory did not stop it.
# With any group list of up to 5 code points and the assert that a flight
# runs only under one that meets srv_cfg.h's rules (docs/decisions.md
# 260), through proof/prove-one.sh with PROVE_NO_CACHE=1 on 2026-12-02, on
# 4 x86-64 cores (cbmc 6.11.0, kissat): 1202 properties, 107 s, 1.43 GB.
# With the key of a client's leaf in the handshake state, which the device
# arm keeps from the Certificate to the CertificateVerify
# (docs/decisions.md 257), ct_wipe.0 goes from 521 to 929: the state is
# 928 bytes. Through proof/prove-one.sh with PROVE_NO_CACHE=1 on
# 2026-12-05, on 4 x86-64 cores (cbmc 6.11.0, kissat 4.0.4), beside a
# second proof: 1315 properties, 60 s. At 521 the wipe's unwinding
# assertion failed.
# The weight is 3 because the peaks above pass the fast tier's 2 GB default.
launch fast:3 full srv_accept 100 "alpn_ok.0:9,groups_ok.0:5,fill_groups.0:6,groups_meet_rules.0:5,alpn_name_repeats.0:9,ct_wipe.0:929,ct_memeq.0:33,fill_names.0:257,fill_nondet.0:33" -DCH_ROLE_SERVER src/srv.c src/srv_handshake.c src/ct.c proof/ct_wipe_stub.c src/session.c
# The same driver in the object whose server asks its client for a
# certificate (docs/decisions.md 257): a server role beside TRUST=webpki,
# which compiles the request in the flight and the reading of the client's
# Certificate and CertificateVerify. The stubs count whose turn it is
# (INV-86).
# The handshake state is 1,192 bytes in this object, so the harness states
# ct_wipe's contract over one memset and the line links no
# proof/ct_wipe_stub.c: at srv_accept's bound of 521 passes the wipe's
# unwinding assertion failed. Measured on 2026-12-01 through proof/prove-one.sh with PROVE_NO_CACHE=1, on 4 x86-64 cores
# (cbmc 6.11.0, kissat):
# 1183 properties, 52 s and 72 s in two runs. With the driver's
# CertificateVerify call removed, the stub of srv_read_client_finished
# fails its turn. With srv_accept's group list, the same way on
# 2026-12-02: 1296 properties, 53 s, 1.43 GB. With the stubs of
# hca_slots_empty and hca_config_ok, which ch_srv_accept calls once a
# TRUST=webpki client can present a certificate, on 2026-12-04 with
# other proofs beside it: 1318 properties, 136 s, 1.43 GB.
launch fast:3 full srv_accept_client_auth 100 "alpn_ok.0:9,groups_ok.0:5,fill_groups.0:6,groups_meet_rules.0:5,alpn_name_repeats.0:9,ct_memeq.0:33,fill_names.0:257,fill_nondet.0:33" -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI src/srv.c src/srv_handshake.c src/ct.c src/session.c
# The ROLE=server tcp-nonblocking driver and the inbound framing under it, with
# srv_accept's layering: srv_tcp_nonblocking.c and tcp_nonblocking_frame.c
# real, the fifteen handlers contract stubs. It covers the step table, the
# record loop and the wipe without resting on a handler, and the alert record a
# failure pushes: rec_seal and srv_out_alert are stubs that assert the seal
# runs under a key the wipe has not cleared and that a failure pushes at most
# one record.
#
# This harness had no launch line until 2026-10-30
# (https://github.com/c4milo/chapulin/issues/211). Its formula was never
# measured to a verdict, and four faults of the harness stood in the way:
# CBMC's default 256 objects, no stub for hsr_refuse_alert, a saved state
# with a peer_limit above CH_TX_PT, and the INV-17 check on a session that
# was already dead. The byte wipe of the 1,221-byte ch_tls.tx then took the
# formula to 11.8 GB, so the harness states ct_wipe's contract over one
# memset. Measured on 2026-10-30 in the pinned amd64 container, the way the
# runner runs it: 1656 properties, 97 s, 1.26 GB resident.
launch fast:2 full srv_tcp_nonblocking 4 "fill_nondet.0:33,no_secret_left.0:33" --object-bits 10 -DCH_ROLE_SERVER -DCH_TRANSPORT_TCP_NONBLOCKING src/tcp_nonblocking_frame.c src/ct.c src/buf.c
# The same driver in the object whose server asks its client for a
# certificate (docs/decisions.md 257): a server role beside TRUST=webpki,
# which compiles the two steps that read the client's Certificate and
# CertificateVerify. The stubs count whose turn it is, and the harness
# holds each step the driver leaves to that turn (INV-86).
# Measured on 2026-12-01 through proof/prove-one.sh with PROVE_NO_CACHE=1, on 4 x86-64 cores
# (cbmc 6.11.0, kissat): 1868 properties, 117 s. With the step after the flight set to the
# Finished's, or the step after a Certificate that carried a list, the
# harness's two step assertions fail, and the Finished stub's turn with
# them. The line above re-measured after the two steps took numbers 2 and
# 3: 1754 properties, 82 s.
launch fast:2 full srv_tcp_nonblocking_client_auth 4 "fill_nondet.0:33,no_secret_left.0:33" --object-bits 10 -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI -DCH_TRANSPORT_TCP_NONBLOCKING src/tcp_nonblocking_frame.c src/ct.c src/buf.c
# The ROLE=server QUIC driver, srv_quic.c, with srv_tcp_nonblocking's
# layering: the driver, quic_fail.c and the QUIC arm of
# handshake_record.c real, the fifteen handlers the contract stubs of
# proof/srv_flight_stubs.h, and quic_keys.c and quic_retry_tag stubs.
# ct_wipe writes its zeros with one memset; at a loop bound of 440 the
# server's handshake state ran past it. Measured on 2026-10-31 in the
# pinned amd64 container: 1557 properties, 55 s to 61 s, 0.66 GB
# resident.
# Every server outside PROFILE=cnsa2 then took the two steps that read a
# client's Certificate and CertificateVerify, for the device arm
# (docs/decisions.md 257), so drive's loop runs twice more here too: at a
# bound of 5 its unwinding assertion failed, and 7 holds it. Measured on
# 2026-12-05 on x86-64 Linux: 1747 properties, 102 s.
launch fast:2 full srv_quic 5 "fill_nondet.0:257,drive.0:7,zero_bytes.0:133" -DCH_ROLE_SERVER -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_PROOF_RXBUF=12 src/handshake_record.c src/ct.c
# The QUIC driver in the object whose server asks its client for a
# certificate under anchors, as srv_tcp_nonblocking_client_auth is to
# srv_tcp_nonblocking. Its table had two more steps that take a message
# before the device arm gave them to every server, so drive's loop ran
# twice more: at a bound of 5 its unwinding assertion failed, and 7 holds
# it.
# Measured on 2026-12-01 through proof/prove-one.sh with PROVE_NO_CACHE=1, on 4 x86-64 cores
# (cbmc 6.11.0, kissat): 1729 properties, 88 s. Each of the two step mutants fails the
# Finished stub's turn and both step assertions. The line above
# re-measured: 1615 properties, 45 s.
launch fast:2 full srv_quic_client_auth 5 "fill_nondet.0:257,drive.0:7,zero_bytes.0:133" -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_PROOF_RXBUF=12 src/handshake_record.c src/ct.c
# The client's tcp-nonblocking driver, in two formulas with the
# quic_step and quic_driver layering. tcp_nonblocking runs init, the
# real step table, ch_tcp_out and ch_tcp_close, with the
# handshake_flight.h and handshake_auth.h handlers as contract stubs.
# tcp_nonblocking_in runs ch_tcp_in over a stub of
# tcp_nonblocking_advance that states the contract the first proves. In
# one formula the record loop around the real table took 292 s, near the
# fast tier's five minutes. Measured on 2026-10-31 in the pinned amd64
# container: tcp_nonblocking 1755 properties, 7 s to 11 s, 80 MB resident;
# tcp_nonblocking_in 1628, 72 s, 1.32 GB.
launch fast full tcp_nonblocking 4 "fill_nondet.0:129,no_secret_left.0:33" --object-bits 10 -DCH_TRANSPORT_TCP_NONBLOCKING src/tcp_nonblocking.c src/tcp_entry.c src/tcp_nonblocking_step.c src/tcp_nonblocking_frame.c src/ct.c src/buf.c
launch fast:2 full tcp_nonblocking_in 4 "fill_nondet.0:129,no_secret_left.0:33" --object-bits 10 -DCH_TRANSPORT_TCP_NONBLOCKING src/tcp_nonblocking.c src/tcp_entry.c src/tcp_nonblocking_frame.c src/ct.c src/buf.c
# ch_read_in_place's body, tls_read_in_place (tcp_read.c), with session.c's
# wipes and buf.c's reader real, and rec_open, rec_seal, hspost_handle,
# hspost_part, hsr_refuse_alert and ct_wipe contract stubs
# (proof/tcp_read_stubs.h). The call takes one record, so no loop walks
# records: fill_held.1 copies a message's bytes into tx, any_session.0
# stores a header's 4 bytes, and the global bound of 2 covers the
# CH_ASSERT macros' one-pass loops. The caller's p sits at either end of a
# fixed array: as a heap object of n bytes, one record took cbmc past 6 GB
# before the solver started. tcp_read takes a session between messages
# and 20 bytes of caller input. tcp_read_parts takes a session that holds
# a message in parts, at every held_fill, and 14 bytes: it stores into tx
# at an index the solver does not know. tcp_read_joined is tcp_read_parts
# with two checks more, of the bytes of a joined message, and runs in the
# slow tier. Measured on 2026-11-28 in an amd64 Linux container of 4 cores
# and 16 GB, beside other work (PROVE_NO_CACHE=1 /usr/bin/time -v bash
# proof/prove-one.sh <name>, cbmc 6.11.0, kissat): tcp_read 1511
# properties, 11 s, 0.09 GB peak; tcp_read_parts 1511 properties, 336 s,
# 0.95 GB, and 197 s and 228 s in two runs of earlier forms of the
# harness; tcp_read_joined 1533 properties, 1052 s, 1.03 GB. With a
# session at its own address or at another (docs/decisions.md 251),
# measured the same day: tcp_read 1524 properties, 14 s; tcp_read_parts
# 1524, 383 s, 0.54 GB; tcp_read_joined 1546, 942 s, 0.70 GB. With
# tls_close_in in the file (docs/decisions.md 252): tcp_read 1572
# properties, 14 s; tcp_read_parts 1572, 272 s, 0.59 GB; tcp_read_joined
# 1594, 876 s, 0.60 GB.
launch fast full tcp_read 2 "fill_held.1:15,any_session.0:5" -DCH_TRANSPORT_TCP_NONBLOCKING src/tcp_read.c src/session.c src/buf.c
launch fast full tcp_read_parts 2 "fill_held.1:9,any_session.0:5" -DCH_TRANSPORT_TCP_NONBLOCKING src/tcp_read.c src/session.c src/buf.c
launch slow full tcp_read_joined 2 "fill_held.1:9,any_session.0:5" -DCH_TRANSPORT_TCP_NONBLOCKING src/tcp_read.c src/session.c src/buf.c
# ch_seal_in_place's, ch_writable_len's, ch_close_out's and ch_fail_out's
# bodies (tcp_seal.c), with rec_seal, hspost_seal_key_update,
# tlsi_fail_into, tlsi_seal_alert and tlsi_wipe contract stubs. tcp_seal
# proves the seal. The caller's buf sits at either end of an array of 72
# bytes, which holds three records at a limit of 1 or 2 bytes, so
# seal_records.0, which moves and seals each record from the last to the
# first, turns three times at most, and seal_records.1, CH_ASSERT's
# do-while inside it, once a turn. tcp_seal_suite is the same formula
# under -DCH_SUITE_AES_GCM, with the write key's suite and sequence number
# unconstrained. tcp_seal_rest proves ch_writable_len's answer, the close
# and the failure, at any record limit and a cap of 11 bits. One formula
# of all four took 291 s to 342 s of CPU at a buffer of 80 bytes, over the
# fast tier's five minutes, because each 64-bit division costs the solver
# a divider. Measured on 2026-11-27 in an amd64 Linux container of 4 cores
# and 16 GB, beside other work (proof/prove-one.sh under /usr/bin/time -v,
# cbmc 6.11.0, kissat): tcp_seal 534 properties, 162 s of CPU, 1.26 GB
# peak; tcp_seal_suite 558, 198 s, 1.27 GB; tcp_seal_rest 466, 14 s,
# 0.04 GB. With the tlsi_seal_alert stub's CH_ECAP, tcp_seal_rest took
# 475 properties, 17 s of CPU and 0.04 GB the same day. With the session's
# address (docs/decisions.md 251), the two seal formulas take a session at
# its own address, and tcp_seal_rest one at either, with the seal's
# refusal at another: with either address the seal's formula gave no
# verdict in 400 s. Measured on 2026-11-28 in the same container, beside
# other work: tcp_seal 570 properties, 183 s of CPU, 1.26 GB;
# tcp_seal_suite 594, 340 s to 365 s in three runs, 1.55 GB; tcp_seal_rest
# 512, 41 s, 0.11 GB. tcp_seal_suite's formula is the size it was before
# the address, 1,500,946 variables then and 1,500,947 now, and its solve
# took 208 s then. The check workflow's runner solved it in 170 s at
# a90651a (run 46042879100), 0.8 times this container's seconds.
launch fast full tcp_seal 2 "fill_nondet.0:73,seal_records.0:4,seal_records.1:4,is_error_alert.0:27" -DCH_TRANSPORT_TCP_NONBLOCKING src/tcp_seal.c
launch fast full tcp_seal_suite 2 "fill_nondet.0:73,seal_records.0:4,seal_records.1:4,is_error_alert.0:27" -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_SUITE_AES_GCM src/tcp_seal.c
launch fast full tcp_seal_rest 2 "fill_nondet.0:73,seal_records.0:4,seal_records.1:4,is_error_alert.0:27" -DCH_TRANSPORT_TCP_NONBLOCKING src/tcp_seal.c
# tcp_seal_len_max and tcp_seal_len_max_suite prove ch_seal_len_max's answer
# (docs/decisions.md 253): the most plaintext whose records and the
# KeyUpdate a seal of it writes first fit cap together, at any record limit
# and a cap of 11 bits, and at most ch_writable_len's answer. The suite line
# builds it under -DCH_SUITE_AES_GCM, with the write key's suite and
# sequence number unconstrained, so records_per_key's AES-GCM arm runs. The
# call holds no loop; the unwind bounds are tcp_seal_harness.c's. Measured
# on 2026-12-02 in an amd64 Linux container of 4 cores, three formulas at
# once, cbmc 6.11.0 with --sat-solver cadical, where kissat was not to be
# had: tcp_seal_len_max 456 properties in 99 s, tcp_seal_len_max_suite 486 in
# 137 s. Under the built-in solver tcp_seal_len_max took 450 s alone, and
# 211 s without the check against ch_writable_len, its costliest division.
launch fast full tcp_seal_len_max 2 "fill_nondet.0:73,seal_records.0:4,seal_records.1:4,is_error_alert.0:27" -DCH_TRANSPORT_TCP_NONBLOCKING src/tcp_seal.c
launch fast full tcp_seal_len_max_suite 2 "fill_nondet.0:73,seal_records.0:4,seal_records.1:4,is_error_alert.0:27" -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_SUITE_AES_GCM src/tcp_seal.c
# hspost_seal_key_update's body (handshake_post.c), the KeyUpdate that
# ch_seal_in_place writes into side, with rec_seal and rec_dir_update
# contract stubs. The rec_seal stub writes any length when it refuses, as
# record.h allows, so the proof holds the call to the 0 that
# handshake_post.h states. fill_nondet.0 fills one record of 27 bytes.
# Measured on 2026-11-27 in an amd64 Linux container of 4 cores and 16 GB
# (proof/prove-one.sh under /usr/bin/time -v, cbmc 6.11.0, kissat): 379
# properties, 0.3 s of CPU, 0.02 GB peak.
launch fast full key_update_seal 2 "fill_nondet.0:28" -DCH_TRANSPORT_TCP_NONBLOCKING src/handshake_post.c
# ch_close_in's body, tls_close_in (tcp_read.c), over the session and the
# stubs of proof/tcp_read_harness.c, with session.c's failure and wipe
# real. any_session.0 stores a header's 4 bytes.
# Measured on 2026-11-28 in an amd64 Linux container of 4 cores and 16 GB
# (PROVE_NO_CACHE=1 /usr/bin/time -v bash proof/prove-one.sh tcp_close_in,
# cbmc 6.11.0, kissat): 1581 properties, 2 s, 0.05 GB peak.
launch fast full tcp_close_in 2 "any_session.0:5" -DCH_TRANSPORT_TCP_NONBLOCKING src/tcp_read.c src/session.c src/buf.c
# hspost_part's body (handshake_post.c), the header of a post-handshake
# message in parts that ch_read_in_place holds or reads past
# (docs/decisions.md 250). The call reaches no other function. main.0
# stores the header's 4 bytes. hspost_part_both builds the formula again
# for an object of both roles, where the session's server mark takes any
# value. Measured on 2026-11-28 in the same container: hspost_part 364
# properties, 0.2 s, 0.02 GB peak; hspost_part_both 388, 0.3 s, 0.02 GB.
launch fast full hspost_part 2 "main.0:5" -DCH_TRANSPORT_TCP_NONBLOCKING src/handshake_post.c
launch fast full hspost_part_both 2 "main.0:5" -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_ROLE_SERVER -DCH_ROLE_BOTH src/handshake_post.c
# hspost_trust_host: the trust of a raw or ca ticket, both callers of
# hspost_trust_hash (handshake_post.c), in a host object of both roles, the
# one host object whose client holds that code. Each hash takes the path
# that the configuration's ch_cfg.cpu names (docs/decisions.md 334). The
# harness includes handshake_post.c, ct_memeq is real, and SHA-256's calls
# on each path are stubs that record what each one read. ct_wipe.0 wipes a
# state of 112 bytes. Measured on 2026-12-15 (cbmc 6.11.0, kissat,
# PROVE_NO_CACHE=1 /usr/bin/time -l ./proof/prove-one.sh hspost_trust_host,
# M1 Pro): 674 properties, 16 s, 0.24 GB. Each inv16-ticket-trust
# violation fails it.
launch fast full hspost_trust_host 33 "ct_wipe.0:113" -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_CPU_RUNTIME src/ct.c proof/ct_wipe_stub.c
# The ROLE=server flight handlers, with srv_accept's layering turned
# around: the fifteen handlers are real here and everything they call is
# a contract stub, so the two formulas together cover the driver and the
# handlers without either resting on the other's code. ct.c is real,
# because the two constant-time comparisons are the handlers' own steps.
# srv_out.h's five calls are stubs (proof/srv_out_stubs.h), so no record
# loop of srv_out.c is in the formula. The harness states which three
# bounds are the harness's and not the build's.
#
# The unwindset entries are the loops a global bound would unroll to no
# purpose: ct_wipe runs over the 64-byte key exchange secret, ct_memeq
# over the echoed cookie, which srv_check_retry_hello holds to h->cookie
# and which the parser stub frames in at most the 117 bytes of
# cookie_bytes, and fill_nondet's longest call is the 117-byte cookie the
# mint stub writes. The chain loop runs CHAIN_MAX
# times, inside the global bound of 4.
#
# This harness had no launch line until 2026-10-30
# (https://github.com/c4milo/chapulin/issues/211). It returned no verdict
# in 55 minutes at --unwind 40 while srv_flight.c held the record writer.
# That writer moved to srv_out.c, and the harness then lacked stubs for
# srv_out.h's calls, srv_kex_begin and hsr_restart_transcript. Its parser
# stub also wrote a truncated_len past the body, which srv_parser.h
# forbids. proof/coverage.py --reach then showed two parts no path ran:
# the client Finished, longer than the 16 bytes the reader stub yielded,
# and the ALPN arms, with no list in the configuration. Measured on
# 2026-10-30 in the pinned amd64 container, the way the runner runs it:
# 1686 properties, 34 s, 1.25 GB resident. On 2026-12-04 each handler
# began to start from any cookie the mint can write, so the retry check
# compares a nonzero h->cookie_len; on an x86-64 Linux host that
# measured 1718 properties, 65 s, 2.26 GB resident, so its weight is 3.
# srv_alpn.c is real here, with buf.c for its walk, so srv_select's ALPN
# verdict is proved over the code that gives it. The harness sets no
# choose_alpn, and the srv_alpn harness proves the ask. With them, on
# 2026-12-04 on the same host with make check beside it, it measured
# 2286 properties, 89 s, 2.26 GB resident, so the weight stays 3.
launch fast:3 full srv_flight 4 "ct_wipe.0:65,ct_memeq.0:118,fill_nondet.0:118" -DCH_ROLE_SERVER src/ct.c proof/ct_wipe_stub.c src/srv_alpn.c src/buf.c
# srv_out.c, the server's handshake output, under each transport: the
# record split, the plaintext header, the writer that streams the
# Certificate, and the alert on each refusal. rec_seal, the transport, the
# transcript's SHA-256 and memcpy are contract stubs; the harness says why
# memcpy is one. Each loop has its own bound: the record loop runs at most
# 4 times and the writer's at most 5 over a peer limit of 64 or more.
# Measured on 2026-10-31 in the pinned amd64 container, in two runs:
# srv_out 301 properties, 79 s to 128 s, 169 MB resident;
# srv_out_nonblocking 320, 79 s to 165 s, 172 MB; srv_out_quic 240, 9 s
# to 16 s, 81 MB. Over QUIC the message bound is
# 260 bytes, so the writer fills to CH_TX_PT; at 260 the TCP formulas took
# 215 s and reached no more lines.
launch fast full srv_out 2 "fill_nondet.0:129,srv_frag_bytes.0:6,srv_out_sealed.0:5" -DCH_ROLE_SERVER src/srv_out.c
launch fast full srv_out_nonblocking 2 "fill_nondet.0:129,srv_frag_bytes.0:6,srv_out_sealed.0:5" -DCH_ROLE_SERVER -DCH_TRANSPORT_TCP_NONBLOCKING src/srv_out.c
launch fast full srv_out_quic 2 "fill_nondet.0:129,srv_frag_bytes.0:7" -DCH_ROLE_SERVER -DCH_TRANSPORT_QUIC_NONBLOCKING src/srv_out.c
# ct proves ct_memeq and the contract of proof/ct_wipe_stub.c, the
# ct_wipe every other line links. ct_wipe proves ct_wipe.c, the body that
# ships, to the same contract with its 16-byte word, and ct_wipe_u32 with
# the 4-byte word of a 32-bit target, over a heap buffer of up to 96 bytes
# and n up to 64 (docs/decisions.md 144). The head loop and the tail loop
# each run at most 15 times, and the word loop at most 4 times with the
# 16-byte word and 16 times with the 4-byte one.
launch fast full ct 65 ""
launch fast full ct_wipe 1 "ct_wipe.0:16,ct_wipe.1:17,ct_wipe.2:16"
launch fast full ct_wipe_u32 1 "ct_wipe.0:16,ct_wipe.1:17,ct_wipe.2:16"
# The 16x16 decomposition, which is what every other proof rests on. Those
# formulas verify the single-multiply form, because the launch line above
# asserts CH_NATIVE_WIDEMUL; a target with no constant-time widening multiply
# runs the decomposition instead, so the verdicts carry only if the two forms
# compute the same function. This proves that. UB and shift range at full
# 32-bit width, the products themselves at 8-bit operands -- the same bound
# softmul uses, and for the same reason: multiplier equivalence is the classic
# hard SAT instance. The x25519 ladder proofs ask less of the decomposition,
# a product bound rather than equality, and x25519_mul_ct below proves that
# at the ladder's full operand range. Measured, these flags: 6 properties,
# 31 s.
launch fast:3 full ctwidemul 65 "" -DCH_WIDEMUL_BOUND=0xFFU
# The software multiply, for cores with no multiplier. UB and the fixed
# loop counts over unconstrained 32- and 64-bit inputs; the product
# itself against the C operator only at 8-bit operands, the widest
# bound whose formula converges. Measured: 5 properties, 34 s. The
# harness comment carries the widths that gave no verdict; multiplier
# equivalence is the classic hard SAT instance.
launch fast full softmul 65 ""
launch fast full x25519_mul 20 ""
# The same lemma with ct_widemul_s resolved to the 16x16 decomposition
# firmware ships (the harness defines CH_CT_WIDEMUL), so the product
# bound proof/x25519_stubs.h states is proven on the multiply that runs
# on the target, not only on the native arm x25519_mul compiles
# (https://github.com/c4milo/chapulin/issues/145). A bound is a cheaper
# question than ctwidemul's equality: the product block alone proves in
# 21 s. Measured, these flags: 8 properties, 128 s, 1.7 GB, and 2.1 GB
# summed with kissat, which fast:3 covers.
launch fast:3 full x25519_mul_ct 20 ""
launch fast full x25519_ops 260 ""
# The wide X25519 field, x25519_wide.c, and its ladder (INV-34). Every line
# compiles the field as a host object does, under -DCH_CPU_RUNTIME, which
# its body and ct.h's ct_mul128 sit behind, and every
# line adds --unsigned-overflow-check. The field computes in uint64_t and
# unsigned __int128, where C defines every wrap, so the checks this script
# passes by default see none of them; with the flag, each column sum, each
# carry between columns, each carry folded in times 19, each doubled or
# scaled word and each a + 2p - b is a property of its own.
# x25519_wide_mul, x25519_wide_sqr and x25519_wide_ops run the real
# 64x64->128 multiply. x25519_wide_step and x25519_wide_tail run the
# contract in proof/x25519_wide_stubs.h, and x25519_wide_mul128 discharges it
# on the real multiply; x25519_wide_invert runs the whole of invert() over
# it. None of these needs the split the 16-word field's mul does: a
# 64x64->128 product of operands with their top bits clear converges in
# seconds with every check on. Measured one line at a time with
# PROVE_ONLY=<name> PROVE_NO_CACHE=1 /usr/bin/time -l ./proof/run.sh fast
# (cbmc 6.11.0, kissat 4.0.4, an M1 Pro), on 2026-10-03, once the file
# compiled x25519.c's clamp and all-zero check inside it, whose two entries
# add 15 properties to each line that compiles the file:
#   x25519_wide_mul128     3 properties, 1 s, 20 MB
#   x25519_wide_mul     1463 properties, 4 s, 618 MB
#   x25519_wide_sqr     1462 properties, 2 s, 292 MB
#   x25519_wide_ops     1613 properties, 2 s, 44 MB
#   x25519_wide_step    1509 properties, 6 s, 224 MB
#   x25519_wide_tail    1511 properties, 4 s, 141 MB
#   x25519_wide_invert  1487 properties, 19 s, 2.7 GB, then fast:3
# One step over the real products instead of the contract also converged,
# in 64 s at 4.5 GB, past what this tier admits; it has no line, and the
# contract's composition is what x25519_wide_step states.
# docs/decisions.md 152 bounds a product under the contract by its
# operands' widths (proof/x25519_wide_bound.h), so the proofs see each carry
# that carry_columns narrows to a word. On a GitHub runner (ubuntu-24.04,
# the same cbmc and kissat), /usr/bin/time -v read these lines before and
# after it:
#   x25519_wide_step     3 s, 127 MB, then  9 s, 277 MB
#   x25519_wide_tail     4 s,  99 MB, then  6 s, 150 MB
#   x25519_wide_invert  22 s, 1.5 GB, then 131 s, 3.5 GB, hence fast:4
#   x25519_wide_edwards  7 s, 203 MB, then 15 s, 532 MB
launch fast full x25519_wide_mul128 2 "" -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full x25519_wide_mul 6 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full x25519_wide_sqr 6 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full x25519_wide_ops 256 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full x25519_wide_step 6 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full x25519_wide_tail 41 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast:4 full x25519_wide_invert 101 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
# The wide field's key generation, x25519_wide_edwards.h (docs/decisions.md
# 144), under the same flags. x25519_wide_select runs recode() and
# select_entry() on their real bodies and the shipped table: the digits add
# up to the scalar, and the scan returns the row's entry, its negative or the
# identity, word for word. x25519_wide_edwards runs one addition of an entry
# and one doubling over the contract above, the inductive step of the key
# generation's loops, and the sums of its tail. Both read a row whose
# words are unconstrained below 2^51: a row of the shipped table at a
# symbolic index ran out of memory in cbmc's conversion to SSA within 12 s.
# Measured one line at a time with PROVE_ONLY=<name> PROVE_NO_CACHE=1
# /usr/bin/time -v ./proof/run.sh fast on a GitHub ubuntu-24.04 runner
# (cbmc 6.11.0, kissat 4.0.4), on 2026-10-24, run 40142481095:
#   x25519_wide_select   1892 properties, 38 s, 161 MB
#   x25519_wide_edwards  1941 properties,  6 s, 203 MB
launch fast full x25519_wide_select 65 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full x25519_wide_edwards 9 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
# The 64-bit-limb Poly1305 step of poly1305_wide.h, which aead_avx2.c's one
# pass runs beside the AVX2 ChaCha20 rounds (docs/decisions.md 206), under
# the flags of the wide X25519 field: -DCH_CPU_RUNTIME, behind which the
# header and ct.h's ct_mul128 sit, and --unsigned-overflow-check.
# poly1305_wide runs one block step on the real 64x64->128 multiply, and
# poly1305_wide_words the conversions to and from poly1305.c's words.
# spec/lean/Spec/Poly1305Wide.lean proves what the step computes.
# Measured with PROVE_ONLY=<name> PROVE_NO_CACHE=1 /usr/bin/time -l
# ./proof/run.sh fast (cbmc 6.11.0, an M1 Pro), on 2026-11-08:
#   poly1305_wide        235 properties, 7 s, 190 MB
#   poly1305_wide_words  324 properties, 1 s, 20 MB
launch fast full poly1305_wide 17 "" -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full poly1305_wide_words 6 "" -DCH_CPU_RUNTIME --unsigned-overflow-check
# Ed25519 verification on the same field, x25519_wide_ed25519.h, for
# DNSSEC algorithm 15 (https://github.com/c4milo/chapulin/issues/189).
# x25519_wide_ed25519 proves to_entry() writes canonical words, the entry
# form x25519_wide_edwards's step takes, so the verifier's loop stays in
# INV-34's bounds by induction. x25519_wide_ed25519_mod_l proves one step
# of h mod L keeps the remainder below L. It runs without
# --unsigned-overflow-check: its borrow chain and its loop exit wrap on
# purpose, multi-word integer arithmetic and not the field's words. Over
# 512 steps in one formula cbmc gave no verdict in 15 minutes. Measured on
# 2026-10-31 in the pinned amd64 container: 2630 properties, 4 s, 98 MB;
# and 2474 properties, 2 s.
launch fast full x25519_wide_ed25519 9 "ct_wipe.0:41" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_TRUST_WEBPKI --unsigned-overflow-check
launch fast full x25519_wide_ed25519_mod_l 9 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_TRUST_WEBPKI
# Ed25519 signing's arithmetic modulo L (x25519_wide_ed25519_sign.h,
# docs/decisions.md 223): scalar_settle, scalar_add and scalar_double give
# their values from any input in their domains, and one step of
# scalar_muladd keeps the sum below L.
launch fast full x25519_wide_ed25519_sign 9 "ct_wipe.0:41" src/ct.c proof/ct_wipe_stub.c src/sha512.c src/sha512_compress_blocks.c -DCH_CPU_RUNTIME -DCH_TRUST_WEBPKI -DCH_JWS
# jws_sign.c, the JWS signer's dispatcher, over contract stubs of the
# three signers and SHA-256 (docs/decisions.md 223). With the caller's cpu
# value at each signer and the count of the SHA-256 calls on each path
# (decision 330), on 2026-12-14 on arm64 macOS with cbmc 6.11.0
# (PROVE_ONLY=jws_sign PROVE_NO_CACHE=1, /usr/bin/time -l): 257
# properties, 4 s, 0.42 GB. With one update or the final of that hash on
# sha256.c, or a value without the hash bits at ed25519_sign, one property
# fails.
launch fast full jws_sign 66 "fill_nondet.0:113,sign_rs256.0:73,ct_wipe.0:513" -DCH_CPU_RUNTIME -DCH_JWS -DCH_TRUST_WEBPKI -DCH_ROLE_SERVER -DCH_ROLE_BOTH src/jws_sign.c src/ct.c proof/ct_wipe_stub.c
# The radix-2^64 field, x25519_adx.c (docs/decisions.md 165), over its
# model, test/x25519_adx_model.h: CBMC reads no assembly, so each line
# compiles the file with -DCH_X25519_ADX_MODEL, as bin/x25519_adx_model_test
# does, and bin/x25519_adx_equiv_test holds the assembly to the model.
# x25519_adx_ops, x25519_adx_mul and x25519_adx_sqr run the model's
# operations on any words, the last two on the real 64x64->128 multiply,
# under the wide field's flags. The product and the square run apart: in one
# harness they took 460 s and 2.2 GB, and apart each took 30 s.
# x25519_adx_ladder runs the whole entry over stubs of the five operations,
# which are total. It takes no --unsigned-overflow-check, because
# x25519.c's all-zero check calls ct.c's ct_memeq, whose subtraction wraps
# by design. Measured one line at a time with PROVE_ONLY=<name>
# PROVE_NO_CACHE=1 ./proof/run.sh fast in the docker-check image under
# amd64 emulation on an M1 Pro (cbmc 6.11.0 with its own solver, since the
# image holds no kissat), on 2026-10-29, peak memory from the cgroup:
#   x25519_adx_ops     596 properties,  3 s, 125 MB
#   x25519_adx_mul     519 properties, 30 s, 550 MB
#   x25519_adx_sqr     519 properties, 32 s, 580 MB
#   x25519_adx_ladder  263 properties, 28 s, 450 MB
launch fast full x25519_adx_ops 33 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_X25519_ADX_MODEL -Itest --unsigned-overflow-check
launch fast full x25519_adx_mul 9 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_X25519_ADX_MODEL -Itest --unsigned-overflow-check
launch fast full x25519_adx_sqr 9 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_X25519_ADX_MODEL -Itest --unsigned-overflow-check
launch fast full x25519_adx_ladder 321 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_X25519_ADX_MODEL -Itest
# The wide P-256 arithmetic of a host object (docs/decisions.md 94): four
# 64-bit words under p256_wide_field.c and p256_wide_scalar.c, the point
# formulas in p256_wide_point.c, the two scalar multiplications in
# p256_wide_mul.c, the table of multiples of G in p256_wide_table.c and the
# stack wipe in p256_wide_wipe.c. Every line compiles
# its file as a host object does, under -DCH_CPU_RUNTIME, and every line adds
# --unsigned-overflow-check, for the reason the wide X25519 lines above give:
# the words are uint64_t and the products unsigned __int128, where C defines
# every wrap.
# The layers are p256_field's, one field over. p256_wide_row runs the one
# routine every product goes through, p256_wide_word.h's row, on the real
# 64x64->128 multiply, and holds the header's two carry steps to a 128-bit
# reference. Those steps have three forms, and the compiler picks one
# (P256_WIDE_CARRY in the header). cbmc takes its preprocessor from the
# machine it runs on, clang's on a Mac and gcc's on a runner, so each
# harness that reads the steps names the form: the builtins, which clang
# compiles. p256_wide_row_sum is p256_wide_row once more on the 128-bit
# sums, which gcc compiles outside x86-64. One reference holds both, so a
# verdict over one form is a verdict over the other. gcc's form for x86-64
# is two intrinsics, which cbmc cannot read: bin/p256_equiv_test and the
# vectors hold it, under gcc. p256_wide_sqr runs the header's square of
# four words on the real multiply, ten products whose top word fits only
# because the square is below 2^512, on the builtins (docs/decisions.md
# 105); the field's and the scalar's harnesses replace it with any eight
# words, as they replace a row.
# p256_wide_field runs every routine with no product on
# its real body, and the Montgomery reduction, which for this prime is shifts
# and adds, to its bound. p256_wide_field_mul and p256_wide_scalar run the
# products over the row's contract, proof/p256_wide_stubs.h, and each
# inverse whole over a contract of p256_wide_inverse, which the four
# p256_wide_inverse lines below prove. p256_wide_point runs the point
# formulas over the field's stubs. p256_wide_digit runs the digits of a
# scalar and the scan of a table row on their real bodies: the digits add up
# to k | 1 for every k, and the scan returns the row's entry at the index.
# p256_wide_mul runs the whole of both scalar multiplications over the
# point's stubs and the shipped table, which is on its line.
# Measured one line at a time with PROVE_ONLY=<name> PROVE_NO_CACHE=1
# /usr/bin/time -l ./proof/run.sh all (cbmc 6.11.0, kissat 4.0.4, an M1 Pro),
# on 2026-10-04. Other builds held the machine's load average between 20 and
# 150 on ten cores, so the time is the run's CPU seconds and not its wall
# clock, which was up to ten times that:
#   p256_wide_row        128 properties,  3 s, 243 MB
#   p256_wide_row_sum    116 properties,  4 s, 154 MB
#   p256_wide_sqr         69 properties,  4 s, 444 MB
#   p256_wide_field      919 properties,  8 s, 174 MB
#   p256_wide_field_mul  664 properties,  5 s,  66 MB
#   p256_wide_scalar     392 properties,  7 s, 255 MB
#   p256_wide_point      319 properties,  3 s,  70 MB
#   p256_wide_digit      371 properties, 29 s, 519 MB
#   p256_wide_mul        423 properties, 38 s, 412 MB
#   p256_wide_wipe        40 properties,  1 s,  25 MB
# The p256_wide_sqr, p256_wide_field, p256_wide_field_mul and p256_wide_scalar lines
# were measured again on 2026-10-06, after the square of four words joined
# p256_wide_word.h (docs/decisions.md 105), one at a time through proof/prove-one.sh at a
# load average of 36 to 180, and their times are run.sh's wall clock. The
# p256_wide_digit and p256_wide_mul lines were measured again on 2026-10-07,
# after the table grew to 43 rows of 32 entries (docs/decisions.md 109), the
# same way at a load average of about 3. The p256_wide_point and
# p256_wide_mul lines were measured again on 2026-10-07, after the key
# exchange moved to Jacobian coordinates (docs/decisions.md 112), the same way
# at a load average of about 5, and the p256_wide_field, p256_wide_field_mul,
# p256_wide_digit and p256_wide_mul lines again after the addition and the
# subtraction moved into p256_wide_field.h, inline (docs/decisions.md 114).
# The p256_wide_field_mul and p256_wide_scalar lines were measured again on
# 2026-10-07, after both inverses moved to p256_wide_inverse.c
# (docs/decisions.md 115), the same way at a load average of about 3; the
# field's line now links ct.c and the wipe's stub, for the inverse's wipe.
# p256_wide_mul runs with
# --no-array-field-sensitivity. By default cbmc tracks an array of up to 64
# elements element by element, and over the 1,376 entries the base
# multiplication reads, the line took 492 s that way; without that tracking it
# proves in 36 s. The flag changes how cbmc encodes an array and nothing the
# line proves.
# The two lines with --object-bits 10 track more than 256 objects: each
# product's locals have their addresses taken, and the lines run 10 and 12
# products. p256_wide_mul's ct_wipe bound is the 768 bytes of the eight
# multiples p256_wide_mul wipes.
# The field multiply over the real products instead of the contract also
# converged, 694 properties in 165 s at 474 MB, and has no line: it states the
# row's claim four more times and nothing else.
launch fast full p256_wide_row 2 "" -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full p256_wide_row_sum 2 "" -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full p256_wide_sqr 2 "" -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full p256_wide_field 34 "" -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full p256_wide_field_mul 6 "ct_wipe.0:33" --object-bits 10 src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full p256_wide_scalar 34 "" --object-bits 10 src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full p256_wide_point 100 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full p256_wide_digit 66 "" -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full p256_wide_mul 65 "ct_wipe.0:769" src/ct.c proof/ct_wipe_stub.c src/p256_wide_table.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full p256_wide_wipe 2 "ct_wipe.0:3073" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
# rsa_sign64.c's wipe below its four wrappers (docs/decisions.md 181), the
# p256_wide_wipe shape at the 512-byte bound, whose array is 16,384 bytes.
# Measured in the pinned amd64 container on 2026-11-03: 40 properties,
# 23 s, 0.14 GB. With the wrappers, the same way, rsa_sign64_power and
# its _webpki twin took 186 and 223 s, rsa_sign64_crt and its twin 22 and
# 56 s, and the window and IFMA lines their old times.
launch fast full rsa_sign64_wipe 2 "ct_wipe.0:16385" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_RSA_MODULUS_MAX=512 --unsigned-overflow-check
# The wide inverse, p256_wide_inverse.c (docs/decisions.md 115), in five harnesses.
# p256_wide_inverse_steps holds the approximations and one step to references that branch,
# over every input, and the unpacking of the factors over the range of each, on the builtins'
# form of the step's subtraction; p256_wide_inverse_steps_sum is the same proof on the 128-bit
# difference, gcc's form outside x86-64 (docs/decisions.md 243). Both run without
# --unsigned-overflow-check, because the masks and the packed factors wrap on purpose and the
# equalities fix every value they compute. p256_wide_inverse_range proves that range of the
# reference's 31 steps, in one formula, as only the whole run bounds it; it is in the slow
# tier. p256_wide_inverse runs the combinations of a round with the check on, over a row
# contract whose word above the four is at most x, which the row's value gives, and
# p256_wide_inverse_round one round whole over proof/p256_wide_stubs.h's rows, for its memory
# accesses and its shifts, without the check for the reason above. No line runs the inverse
# whole: its 17 rounds in one formula kept cbmc's symbolic execution going for 18 minutes with
# no formula, and each round is the same call on the same state.
# Measured one line at a time through proof/prove-one.sh (cbmc 6.11.0, kissat 4.0.4, an M1
# Pro), on 2026-10-07, at a load average of about 3:
#   p256_wide_inverse_steps   1004 properties,  27 s, 161 MB
#   p256_wide_inverse_range    119 properties, 506 s, 238 MB
#   p256_wide_inverse          850 properties,   1 s,  41 MB
#   p256_wide_inverse_round    848 properties,   1 s,  26 MB
# And on 2026-11-19, at a load average of about 4, after decision 243:
#   p256_wide_inverse_steps       1010 properties, 37 s, 196 MB
#   p256_wide_inverse_steps_sum    994 properties, 27 s, 203 MB
launch fast full p256_wide_inverse_steps 257 "" -DCH_CPU_RUNTIME
launch fast full p256_wide_inverse_steps_sum 257 "" -DCH_CPU_RUNTIME
launch slow full p256_wide_inverse_range 32 "" -DCH_CPU_RUNTIME
launch fast full p256_wide_inverse 34 "" -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full p256_wide_inverse_round 33 "" -DCH_CPU_RUNTIME
# p256_wide_verify: the host object's ECDSA P-256 verifier over contracts of
# the wide entries it calls, with p256_scalar.c's marshalling, reduction
# and range predicates on their real bodies (docs/decisions.md 96 and
# 104). The bound is the 64 bytes of the key that fill_nondet writes. The
# line runs without --unsigned-overflow-check, as p256_scalar's does:
# p256_scalar.c builds its masks and its borrows from sums that wrap on
# purpose, and p256_wide_verify.c adds nothing itself.
launch fast full p256_wide_verify 65 "" src/p256_scalar.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
# The verifier's variable-time points, p256_wide_verify_point.c
# (docs/decisions.md 104), in two harnesses over proof/p256_wide_field_stubs.h,
# as p384_wide_point and p384_wide_digits split P-384's: the formulas, the
# table of the key's multiples, the key's conversion and the last
# comparison in one, and the signed digits of any scalar on their real
# body, whose loop walks 256 bits, with the two additions of a digit's
# multiple in the other. Each links p256_wide_table.c, whose row 0 the
# additions of G's multiples read. Measured (cbmc 6.11.0, kissat,
# prove-capped.sh on the M1 Pro), again on 2026-10-07 with the table of 43
# rows of 32 entries (docs/decisions.md 109):
#   p256_wide_verify_point   281 properties, 4 s, 155 MB
#   p256_wide_verify_digits  281 properties, 6 s, 330 MB
# and p256_wide_verify above, over the new entries' contracts, 547 properties,
# 4 s, 83 MB.
launch fast full p256_wide_verify_point 9 "" --object-bits 10 src/p256_wide_table.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full p256_wide_verify_digits 9 "signed_digits.0:257" --object-bits 10 src/p256_wide_table.c -DCH_CPU_RUNTIME --unsigned-overflow-check
# The x86-64 P-256 field, p256_adx_field.c (docs/decisions.md 171), over its
# model, test/p256_adx_model.h: CBMC reads no assembly, so each line compiles
# the file with -DCH_P256_ADX_MODEL, as bin/p256_adx_model_test does, and
# bin/p256_adx_equiv_test holds the assembly to the model. p256_adx_reduce
# runs the model's reduction on any eight words, and p256_adx_mul and
# p256_adx_sqr run its product and square on the real multiply. Every line
# checks that no word wraps. The point files the copy compiles
# once more are the wide files' text, which the lines above prove.
# p256_adx_reduce holds the model's final subtraction to
# p256_wide_fe_reduce_once, and no more of the reduction: a formula that
# held one model round to reduce_round, a multiply by p's top word against
# shifted copies of u, ran 20 minutes under kissat with no verdict. Measured
# one line at a time with PROVE_ONLY=<name> PROVE_NO_CACHE=1 ./proof/run.sh
# fast on an M1 Pro (cbmc 6.11.0, kissat) on 2026-11-01, peak memory the
# summed resident size of the run's processes:
#   p256_adx_reduce  768 properties,  3 s,  117 MB
#   p256_adx_mul     210 properties, 37 s, 2826 MB
#   p256_adx_sqr     210 properties, 35 s, 1529 MB
launch fast full p256_adx_reduce 9 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_P256_ADX_MODEL -Itest --unsigned-overflow-check
launch fast full p256_adx_mul 9 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_P256_ADX_MODEL -Itest --unsigned-overflow-check
launch fast full p256_adx_sqr 9 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_P256_ADX_MODEL -Itest --unsigned-overflow-check
# The arm64 P-256 field, p256_arm64_field.c (docs/decisions.md 215), over its
# model, test/p256_arm64_model.h, for p256_adx_field.c's reason: each line
# compiles the file with -DCH_P256_ARM64_MODEL, as bin/p256_arm64_model_test
# does, and bin/p256_arm64_equiv_test holds the assembly to the model. The
# model's rows are p256_wide_mul_row's and its square p256_wide_sqr_product's,
# on the overflow builtins, and its reduction is model_reduce, which
# p256_adx_reduce proves above. p256_arm64_mul and p256_arm64_sqr run the
# product and the square on the real multiply, and check that no word wraps.
# Measured one line at a time with PROVE_ONLY=<name> PROVE_NO_CACHE=1
# ./proof/run.sh fast on an M1 Pro (cbmc 6.11.0, kissat) on 2026-11-10, peak
# memory the largest resident size of the run's processes:
#   p256_arm64_mul   579 properties, 51 s, 2521 MB
#   p256_arm64_sqr   579 properties, 14 s,  756 MB
launch fast full p256_arm64_mul 9 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_P256_ARM64_MODEL -Itest --unsigned-overflow-check
launch fast full p256_arm64_sqr 9 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_P256_ARM64_MODEL -Itest --unsigned-overflow-check
# P-384 on six 64-bit words, which a host object verifies with
# (docs/decisions.md 97): three layers, each over a contract of the one
# below it. p384_wide_field runs every routine of p384_wide_field.c but
# the Fermat loop over a contract of the multiply, the one
# rsa_mont64_mul128 above proves of ct_mul128, with
# --unsigned-overflow-check on, so no sum in the file wraps.
# p384_wide_point runs the points of p384_wide_point.c over contracts of
# the field's product, sum and difference, which proof/p384_wide_stubs.h
# holds. p384_wide_digits runs the signed digits of any scalar on their
# real body, whose loop walks 384 bits, and the addition of any one
# digit. One harness for both ran 148 s in 3.4 GB. p384_wide_verify runs
# the whole of p384_wide_verify.c over contracts of the points. The
# global unwind of 97 covers the 96 bytes of a key. Measured (cbmc
# 6.11.0, kissat, /usr/bin/time -l):
#   p384_wide_field   513 properties, 59 s, 1.7 GB, hence fast:3
#   p384_wide_point   608 properties, 94 s, 2.6 GB, hence fast:4
#   p384_wide_digits  611 properties, 19 s, 377 MB
#   p384_wide_verify  511 properties,  1 s,  29 MB
launch fast:3 full p384_wide_field 49 "" -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast:4 full p384_wide_point 97 "" -DCH_CPU_RUNTIME
launch fast full p384_wide_digits 9 "signed_digits.0:385" -DCH_CPU_RUNTIME
launch fast full p384_wide_verify 97 "" -DCH_CPU_RUNTIME
# drbg: ch_drbg_seed hashes a seed of 32 to 96 bytes through the SHA-256
# stub, then wipes the 112-byte context, so the stub's fill_nondet and
# ct_wipe each loop 112 times, past the global bound. Measured (cbmc
# 6.11.0, kissat, /usr/bin/time -l): 131 properties, 23 s, 671 MB.
launch fast full drbg 100 "ch_rand_bytes.3:4,fill_nondet.0:113,ct_wipe.0:113" src/ct.c proof/ct_wipe_stub.c
launch fast full p256_mul 20 ""
# p384_mul is p256_mul's carry lemma at twelve words. Measured (cbmc
# 6.11.0, kissat, /usr/bin/time -l): 7 properties, 2.1 s, 106 MB.
launch fast full p384_mul 20 ""
launch fast full rsa_mul 20 "fill_nondet.0:385,from_bytes.0:97,main.0:97,to_bytes.0:97"
# rsa_mul_webpki: the marshalling at 128 words, the WORDS_MAX of a
# CH_TRUST_WEBPKI build (RSA-4096); the carry lemma is bound-free.
# Measured (cbmc 6.11.0, kissat, /usr/bin/time -l): 331 properties,
# 2.1 s, 73 MB.
launch fast full rsa_mul_webpki 20 "fill_nondet.0:513,from_bytes.0:129,main.0:129,to_bytes.0:129"
# The signer: the marshalling and every word helper at 96 words, the mask,
# the key test and the exponent index, plus the CIOS carry lemma. One
# global unwind of 385 covers all of it, so the line carries no unwindset.
# Until docs/decisions.md 334 the harness drove the PSS encoder too, which
# rsa_pss_encode below now proves, and the longest loop was fill_nondet
# over the 384-byte encoded message. Measured (cbmc
# 6.11.0, kissat, /usr/bin/time -l, with other jobs on the machine): 759
# properties, 7 s, 194 MB, and 761 properties, 8 s, 205 MB with the key
# test, where an assert of 0 on the arm that admits a key fails. With the
# salt an argument the encoder takes rather than a draw it makes, so the
# harness holds no ch_rand_bytes stub (docs/decisions.md 77), PROVE_ONLY=rsa_sign
# PROVE_NO_CACHE=1 /usr/bin/time -l: 755 properties, 8 s, 206 MB. Without
# the encoder, on 2026-12-15 the same way with other jobs on the machine:
# 577 properties, 16 s, 207 MB.
launch fast full rsa_sign 385 "" src/ct.c proof/ct_wipe_stub.c
# rsa_pss_encode: the PSS encoder whole over a stubbed SHA-256, at the
# 384-byte encoded message, which fill_nondet's loop and MGF1's mask walk.
# rsa_pss_encode_host: the encoder as a host object compiles it, over
# proof/sha256_path_stubs.h. Each hash call of an encoding runs on the path
# the signer's cpu value names (docs/decisions.md 334). Measured on
# 2026-12-15 the same way: 262 properties, 8 s, 69 MB, and 274 properties,
# 3 s, 48 MB.
launch fast full rsa_pss_encode 385 "" src/ct.c proof/ct_wipe_stub.c
launch fast full rsa_pss_encode_host 385 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
# rsa_sign_blind: the ladder's exponent blinding (docs/decisions.md 186).
# The helpers at EXPONENT_WORDS_MAX, blinded_exponent at WORDS_MAX, and
# its two steps' values at one word against 64-bit and 128-bit sums.
# The bound is 397: ct_wipe writes the exponent's EXPONENT_WORDS_MAX words,
# 396 bytes, one store a pass. Measured on CI's prove job (cbmc 6.11.0,
# kissat): 683 properties, 13 s.
launch fast full rsa_sign_blind 397 "" src/ct.c proof/ct_wipe_stub.c
# rsa_mont64.c, RSA's Montgomery arithmetic on 64-bit words, which a host
# object runs for rsa_vp1 (docs/decisions.md 95). Every line compiles the
# file as a host object does, under -DCH_CPU_RUNTIME, which its body and
# ct.h's ct_mul128 sit behind.
# rsa_mont64_mul128 proves the bound proof/rsa_mont64_stubs.h states for a
# product on the real multiply, and every other line but rsa_mont64_ops
# runs that contract in its place. rsa_mont64_step proves the step
# rsa_mont64.h defines equal to the 128-bit sum that file puts in its
# place, for every product the contract admits, in the compare form clang
# compiles, whose two adds wrap on purpose, and so without the wrap check
# (docs/decisions.md 117). rsa_mont64_step_sum proves the same of the sum
# form gcc compiles, which wraps nothing, with the check.
# rsa_mont64_sums, rsa_mont64_ops and rsa_mont64_mul128 add
# --unsigned-overflow-check, for the reason the wide X25519 field's lines
# do: the file computes in uint64_t and unsigned __int128, and its header
# says no sum in it wraps but the two it names.
# rsa_mont64_sums runs the multiplication at four words with that check
# on, and beside it the product and sum the CRT's recombination calls.
# rsa_mont64_ops runs the marshalling and that recombination's sum,
# difference and reduction at the build's bound, with the check on.
# rsa_mont64_mul, rsa_mont64_init and rsa_mont64_public run the
# multiplication at the build's bound without the check, each for its
# memory accesses: the multiplication alone in its four aliasing shapes,
# the square in its two (docs/decisions.md 106) and the product and sum at
# a prime's words, the modulus setup with its five squares, and the public
# operation with its two multiplications and sixteen squares. The setup
# also runs neg_inverse, whose arithmetic wraps on purpose. The _webpki
# lines are the same harnesses at RSA-4096's 64 words and 512 bytes.
# The multiplication whole at 48 words with the wrap check on returned no
# verdict in five minutes at 8.5 GB, which is why the check runs at four
# words and the bound's line runs without it.
# Measured one line at a time with PROVE_ONLY=<name> PROVE_NO_CACHE=1
# /usr/bin/time -l ./proof/run.sh all (cbmc 6.11.0, kissat 4.0.4, an M1
# Pro), on 2026-10-04. The machine's load average was 11 to 142 for all
# but the first line, so the time is the processor time of cbmc
# and the solver, user and system, where wall time measured the load:
#   rsa_mont64_mul128            3 properties,   1 s, 22 MB
#   rsa_mont64_ops             610 properties,  21 s, 1.2 GB
#   rsa_mont64_ops_webpki      610 properties,  31 s, 1.5 GB
# The two rsa_mont64_ops lines were measured again on 2026-10-09 through
# proof/prove-one.sh, at a load average of 3 to 5, after the sum with its
# output and both operands one array joined them, the doubling
# rsa_ifma_sign.c's state_setup runs (wall time, the largest process and
# the summed size of cbmc and the solver):
#   rsa_mont64_ops             851 properties,  21 s, 1.6 GB, 2.0 GB
#   rsa_mont64_ops_webpki      851 properties,  42 s, 1.5 GB, 2.1 GB, hence fast:3
# The byte moves then took a word at a time (docs/decisions.md 209), and
# the two lines took an unwindset. It bounds each word loop of
# rsa_mont64_from_bytes and rsa_mont64_to_bytes by the word count, 48 or
# 64, and each loop of the bytes at the front by seven. Under the line's
# one bound, the byte count, a word loop unwound eight times too often,
# and rsa_mont64_ops passed 8.6 GB with no verdict in 2,324 s. Measured
# on 2026-11-10 through proof/prove-one.sh under /usr/bin/time -l, one
# line at a time, at a load average of 27 to 52. The same two lines of
# the tree before the change, 1148c176, ran at the same load, and the
# last two rows are theirs (the processor time of cbmc and the solver,
# user and system, and the largest process):
#   rsa_mont64_ops            1091 properties,  38 s, 0.68 GB
#   rsa_mont64_ops_webpki     1091 properties,  66 s, 0.73 GB
#   rsa_mont64_ops             845 properties,  41 s, 0.76 GB, before
#   rsa_mont64_ops_webpki      845 properties,  66 s, 1.39 GB, before
# The lines below that read the step's sum (docs/decisions.md 117) were
# measured again the same way on 2026-10-07 through proof/prove-one.sh,
# one at a time, at a load average of 2 to 5:
#   rsa_mont64_step              3 properties,   1 s, 20 MB
#   rsa_mont64_step_sum          7 properties,   1 s, 20 MB
#   rsa_mont64_sums            816 properties,  10 s, 355 MB
#   rsa_mont64_mul             709 properties,  38 s, 981 MB
#   rsa_mont64_mul_webpki      709 properties,  60 s, 1.7 GB
#   rsa_mont64_init            697 properties,  47 s, 834 MB
#   rsa_mont64_init_webpki     697 properties,  77 s, 1.5 GB
#   rsa_mont64_public          721 properties, 109 s, 2.5 GB, hence fast:3
#   rsa_mont64_public_webpki   721 properties, 161 s, 4.4 GB, hence slow
# The cost of the last four is cbmc's own symbolic execution. A stub of
# the multiply that assumes nothing moved rsa_mont64_mul by a second.
# Each multiplication at 48 words adds about 6 s, and the public operation
# makes eighteen.
launch fast full rsa_mont64_mul128 2 "" -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full rsa_mont64_step 2 "" -DCH_CPU_RUNTIME
launch fast full rsa_mont64_step_sum 2 "" -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full rsa_mont64_sums 6 "ct_wipe.0:49" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full rsa_mont64_ops 385 "rsa_mont64_from_bytes.0:49,rsa_mont64_from_bytes.1:8,rsa_mont64_to_bytes.0:49,rsa_mont64_to_bytes.1:8" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast:3 full rsa_mont64_ops_webpki 513 "rsa_mont64_from_bytes.0:65,rsa_mont64_from_bytes.1:8,rsa_mont64_to_bytes.0:65,rsa_mont64_to_bytes.1:8" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full rsa_mont64_mul 50 "ct_wipe.0:401" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
launch fast full rsa_mont64_mul_webpki 66 "ct_wipe.0:529" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
# rsa_mont64_blocks.c, the multiplication and square in blocks of four words that a clang build
# for arm64 runs (docs/decisions.md 118). Every line over proof/rsa_mont64_stubs.h above runs
# rsa_mont64.c's own loops, and these three set RSA_MONT64_BLOCKS to 1, include the blocks and
# run them through the same two entries, over the same product contract. rsa_mont64_blocks_sums
# runs them at four words and at eight with the wrap check on, the square also through
# rsa_mont64_blocks_square itself, since rsa_mont64_mont_square runs a square of up to 16 words
# as the blocks' multiplication. rsa_mont64_blocks and its _webpki variant run them at the
# build's bound without the check, for their memory accesses, and the square at 16 and 20 words
# too. The largest array either wipes is k + 2 words, which the unwind of ct_wipe's loop covers
# byte by byte (docs/decisions.md 192).
# Measured one line at a time through proof/prove-one.sh on 2026-10-08 (cbmc 6.11.0, kissat
# 4.0.4, an M1 Pro) at a load average of 13 to 17, so the time is the processor time of cbmc and
# the solver:
#   rsa_mont64_blocks_sums    1265 properties,  70 s, 1.5 GB
#   rsa_mont64_blocks         1088 properties, 235 s, 1.3 GB
#   rsa_mont64_blocks_webpki  1088 properties, 450 s, 2.2 GB, hence slow
# After decision 192's square, on 2026-11-08 at a load average of 25 to 60, in wall time:
#   rsa_mont64_blocks_sums    1658 properties, 133 s
#   rsa_mont64_blocks         1486 properties, 930 s
# The prove job's runner took about 1.35 times the M1's processor time on the rsa_mont64 lines
# above, which puts the last line near ten minutes there.
launch fast full rsa_mont64_blocks_sums 10 "ct_wipe.0:81" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
# rsa_mont64_blocks_reduce proves that the blocks' last subtraction writes
# reduce_once's words for every input at four and eight words, and
# rsa_mont64_bytes that the byte moves write a byte loop's words at every
# length up to 24 bytes (docs/decisions.md 209). Neither formula holds a
# multiply. rsa_mont64_bytes takes each length as a number in a loop:
# under one unconstrained length it took 111 s. Measured on 2026-11-10
# through proof/prove-one.sh, in wall time:
#   rsa_mont64_blocks_reduce  2066 properties,  30 s
#   rsa_mont64_bytes           965 properties,   4 s
launch fast full rsa_mont64_blocks_reduce 9 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full rsa_mont64_bytes 26 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
launch fast full rsa_mont64_blocks 50 "ct_wipe.0:401" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
launch slow full rsa_mont64_blocks_webpki 66 "ct_wipe.0:529" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
# rsa_mont64_addcarry.c, the multiplication and square in rows whose carries go down
# _addcarry_u64 chains, which a gcc build for x86-64 runs at every word count (docs/decisions.md
# 122). These three set RSA_MONT64_ADDCARRY to 1 and the add with carry to its 128-bit sum form,
# include the rows and run them through the same two entries, over the same product contract.
# rsa_mont64_addcarry_sums runs them at four words and at eight with the wrap check on.
# rsa_mont64_addcarry and its _webpki variant run them at the build's bound without the check,
# for their memory accesses. The multiplication's array is 2k + 1 words, which the unwind of
# ct_wipe's loop covers byte by byte. Measured one line at a time through proof/prove-one.sh on
# 2026-10-09 (cbmc 6.11.0, kissat 4.0.4, an M1 Pro) at a load average of 18 to 22, so the time
# is the processor time of cbmc and the solver:
#   rsa_mont64_addcarry_sums     981 properties,  47 s, 1.1 GB
#   rsa_mont64_addcarry          821 properties,  72 s, 1.4 GB
#   rsa_mont64_addcarry_webpki   821 properties, 124 s, 2.4 GB, hence weight 3
launch fast full rsa_mont64_addcarry_sums 10 "ct_wipe.0:137" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full rsa_mont64_addcarry 50 "ct_wipe.0:777" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
launch fast:3 full rsa_mont64_addcarry_webpki 66 "ct_wipe.0:1033" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
# rsa_mont64_adx.c, the window's multiplication and square on MULX, ADCX and ADOX
# (docs/decisions.md 183), compiled over test/rsa_mont64_adx_model.h, which writes the words the
# assembly writes, under the same product contract. rsa_mont64_adx_sums runs both at four words
# and at eight with the wrap check on. rsa_mont64_adx and its _webpki variant run them at the
# build's bound without it, for their memory accesses. Measured one line at a time through
# proof/run.sh's PROVE_ONLY on 2026-11-03 (an M1 Pro, a load average of 12 to 19):
#   rsa_mont64_adx_sums     1185 properties,  37 s, 0.34 GB
#   rsa_mont64_adx          1045 properties,  64 s, 0.41 GB
#   rsa_mont64_adx_webpki   1045 properties, 130 s, 0.62 GB
launch fast full rsa_mont64_adx_sums 10 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -Itest --unsigned-overflow-check
launch fast full rsa_mont64_adx 50 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -Itest
launch fast full rsa_mont64_adx_webpki 66 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -Itest
launch fast full rsa_mont64_init 385 "ct_wipe.0:401" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
launch fast full rsa_mont64_init_webpki 513 "ct_wipe.0:529" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
launch fast:3 full rsa_mont64_public 385 "ct_wipe.0:401" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
# rsa_mont64_exp.c, the DNSSEC public operation with the key's own
# exponent (https://github.com/c4milo/chapulin/issues/189), over contract
# stubs of rsa_mont64.c's calls. rsa_mont64_exp proves the memory
# accesses at every word count and every 64-bit exponent;
# rsa_mont64_exp_schedule proves the count of squarings and products for
# exponents below 2^32 at one word, because over 64 bits the count gave no
# verdict in 20 minutes. Measured on 2026-10-31 in the pinned amd64
# container: 91 properties, 5 s, 0.10 GB; and 97 properties, 37 s,
# 0.10 GB.
launch fast full rsa_mont64_exp 66 "ct_wipe.0:385,fill_nondet.0:385" src/ct.c proof/ct_wipe_stub.c src/rsa_mont64_exp.c -DCH_CPU_RUNTIME -DCH_DNSSEC
launch fast full rsa_mont64_exp_schedule 66 "ct_wipe.0:385,fill_nondet.0:385" src/ct.c proof/ct_wipe_stub.c src/rsa_mont64_exp.c -DCH_CPU_RUNTIME -DCH_DNSSEC
# dnssec.c, the DNSSEC check's key reader and dispatcher, over contract
# stubs of the RSA and P-256 checks. Measured on 2026-10-31 in the pinned
# amd64 container: 583 properties, 5 s, 0.06 GB. With the cpu value 0
# that those two stubs assert (decision 327), on 2026-12-14 on arm64
# macOS: 609 properties, 2 s, 0.07 GB. With a nondet cpu value that the
# call takes and hands to both stubs (decision 330), the same day and
# machine: 676 properties, 2 s, 0.07 GB.
launch fast full dnssec 10 "fill_nondet.0:97" -DCH_CPU_RUNTIME -DCH_DNSSEC -DCH_TRUST_WEBPKI src/dnssec.c src/buf.c
# dnssec.c's four hash calls over contract stubs of SHA-1, SHA-256 and
# SHA-512 and any cpu value (docs/decisions.md 330): each refusal, the
# path each hash runs on the value its init took, and the wipe of the
# whole state. The loops count the bytes of a state, CH_DNSSEC_HASH_SIZE,
# 216. Measured on 2026-12-14 on arm64 macOS with cbmc 6.11.0
# (PROVE_ONLY=dnssec_hash PROVE_NO_CACHE=1, /usr/bin/time -l):
# 704 properties, 3 s, 0.18 GB.
launch fast full dnssec_hash 6 "fill_nondet.0:217,all_zero.0:217,ct_wipe.0:217" -DCH_CPU_RUNTIME -DCH_DNSSEC -DCH_TRUST_WEBPKI src/dnssec.c src/buf.c src/ct.c proof/ct_wipe_stub.c
# jws.c, the JWS check's key reader and dispatcher (docs/decisions.md
# 221), over contract stubs of the three verifiers and the two hashes.
# base64_codec.c and base64.c are linked because jws.c defines
# ch_base64url_encode and ch_base64url_decode over them; main calls
# neither, and base64_codec proves them. Measured on 2026-11-11 in an
# Ubuntu 24.04 amd64 container with the pinned cbmc and kissat
# (PROVE_NO_CACHE=1, /usr/bin/time -v): 974 properties, 4 s, 0.09 GB.
# With the cpu value of decision 327, on 2026-12-14 on arm64 macOS with
# cbmc 6.11.0 (PROVE_ONLY=jws PROVE_NO_CACHE=1, /usr/bin/time -l): 1,023
# properties, 2 s, 0.10 GB. Without the test of the cpu value, or with 0
# in place of the value for any verifier or for SHA-256, one property
# fails. With the count of EdDSA's SHA-512 calls on each path (decision
# 330), the same day and machine: 1,028 properties, 2 s, 0.11 GB. With
# one update or the final of that hash on sha512.c, one property fails.
# With the ES256 test of the signature's length removed, or the RS256
# floor, one property fails.
launch fast full jws 10 "fill_nondet.0:268" -DCH_CPU_RUNTIME -DCH_JWS -DCH_TRUST_WEBPKI src/jws.c src/buf.c src/base64_codec.c src/base64.c src/ct.c proof/ct_wipe_stub.c
# base64_codec.c, base64url's encoder and decoder, at 0 to 7 bytes and 0
# to 10 characters: each is the other's inverse there, accepted text is
# canonical, and the encoder's test of the buffer is jws.h's compare at
# every length. Measured in the same container: 389 properties, 10 s,
# 0.13 GB. With the decoder's test of the last group's spare bits
# removed, or its wipe after a refusal, one property fails. With
# scram.h's padded base64 beside it, on 2026-11-11: 476 properties, 74 s,
# 0.31 GB.
launch fast full base64_codec 14 "" -DCH_CPU_RUNTIME -DCH_JWS -DCH_SCRAM -DCH_TRUST_WEBPKI src/base64.c src/ct.c proof/ct_wipe_stub.c
# scram.c, the SCRAM parts' public calls (docs/decisions.md 222):
# ch_ct_compare against a plain compare, and the three calls that
# forward. ch_pbkdf2_hmac_sha256 takes a nondet cpu value, refuses the
# ones cpu_value_ok refuses and hands every other one on
# (docs/decisions.md 330). Measured on 2026-12-14 on arm64 macOS with
# cbmc 6.11.0 (PROVE_ONLY=scram PROVE_NO_CACHE=1, /usr/bin/time -l): 51
# properties, 1 s, 0.02 GB. With the test of the cpu value removed, or
# with CH_CPU_PROBED alone handed on, one property fails.
launch fast full scram 12 "" -DCH_CPU_RUNTIME -DCH_SCRAM -DCH_TRUST_WEBPKI src/scram.c src/ct.c
# pbkdf2.c, PBKDF2-HMAC-SHA-256 over a stub of SHA-256: two blocks of
# output, three iterations, and a password on each side of the block that
# a longer one is hashed down to. The block loop and the iteration loop
# take their own bounds, 3 each: at the default 68 cbmc copied the PRF
# 4,624 times and gave no formula in 7 minutes. cbmc numbers an inner
# loop before the loop around it, so those two are
# pbkdf2_hmac_sha256.1 and block_of.2 (cbmc --show-loops). Measured in
# the Ubuntu 24.04 amd64 container on 2026-11-11: 172 properties, 32 s,
# 0.22 GB. With a nondet cpu value and a stub of SHA-256 on each path,
# which records the path of each call (docs/decisions.md 330), on
# 2026-12-14 on arm64 macOS with cbmc 6.11.0: 174 properties, 18 s,
# 0.24 GB. With one update or one final on sha256.c, one property fails.
launch fast full pbkdf2 68 "pbkdf2_hmac_sha256.1:3,block_of.2:3,ct_wipe.0:225" -DCH_CPU_RUNTIME -DCH_SCRAM -DCH_TRUST_WEBPKI src/ct.c proof/ct_wipe_stub.c
# x509_end_point.c, the tls-server-end-point channel binding, over any 56
# bytes, with x509_der.c's real readers and stubs of the three hashes.
# Measured in the same container: 904 properties, 112 s, 0.20 GB. With a
# nondet cpu value and a stub of each hash on each path
# (docs/decisions.md 330), on 2026-12-14 on arm64 macOS with cbmc 6.11.0:
# 906 properties, 57 s, 0.55 GB. With one hash on the portable entry, or
# the test of the cpu value removed, one property fails.
launch fast full x509_end_point 12 "fill_nondet.0:65,main.0:65,main.1:65" -DCH_CPU_RUNTIME -DCH_SCRAM -DCH_TRUST_WEBPKI src/x509_end_point.c src/x509_der.c src/buf.c src/ct.c
# x509_fields.c, the readers of a certificate's fields (docs/decisions.md
# 259), over any 80 bytes as a certificate and any 24 as a list. It
# calls them through x509_fields_calls.c, as x509_character, x509_values
# and x509_keys do. It proves six calls' memory accesses and x509_fields.h's contracts:
# every range a call gives lies in the caller's bytes, a refusal writes
# nothing and leaves a list as it was, and a call that takes an item
# leaves a list two bytes shorter or more that ends where the list ended,
# which proof/x509_fields_lists_stub.c holds its callers to. It and the three
# lines after it link proof/x509_fields_content_stub.c in place of
# x509_fields_content.c, whose rules x509_content and
# x509_content_strings prove. Measured on 2026-12-03 with /usr/bin/time
# -v under this file's flags, on 4 x86-64 cores (cbmc 6.11.0, kissat
# 4.0.4): 1670 properties, 307 s, 0.81 GB. Before the rules it took 188 s
# and 0.76 GB: each stub's free answer adds paths. Re-measured on
# 2026-12-04, when the harness began to call x509_fields_read_uncompared
# in place of ch_x509_fields_read on any path (docs/decisions.md 265):
# 1670 properties, 511 s and 1.25 GB, beside two other proofs and a
# differential.
launch fast full x509_fields 12 "fill_nondet.0:81,ct_memeq.0:81,oid_minimal.0:17" -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_fields.c src/x509_fields_calls.c src/x509_der.c src/buf.c src/ct.c proof/x509_fields_content_stub.c
# ch_x509_integer_read, the seventh call of x509_fields.c, over any content
# of up to 24 bytes and any buffer for it: its memory accesses, its three
# results, that a refusal writes nothing, and, for content of up to 8
# bytes, that the sign and the absolute value are those of the two's
# complement value in one 64-bit word. Measured with the stub as
# x509_fields was: 1423 properties, 3 s, 0.06 GB.
launch fast full x509_integer 26 "" -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_fields.c src/x509_der.c src/buf.c src/ct.c proof/x509_fields_content_stub.c
# ch_x509_character_next, the eighth call, in x509_fields_text.c, over
# any tag and any 6 bytes: its memory accesses, its three results, that a
# call which takes no character writes nothing, and that the bytes it
# takes of a UTF8String are the one encoding RFC 3629 gives the
# character. A second arm proves that it takes that encoding of every
# character. Measured in the same container: 634 properties, 1 s,
# 0.03 GB.
launch fast full x509_character 8 "" -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_fields_text.c src/x509_fields_calls.c src/buf.c
# x509_fields_content.c, the X.690 rules the readers hold each value to,
# over any tag and any 16 bytes: each rule's answer against this
# harness's own form of it, but those of the three string types whose
# characters take more than one byte. Measured as x509_fields was: 322
# properties, 2 s, 0.15 GB.
launch fast full x509_content 18 "" -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_fields_content.c
# The rule of those three string types over any 8 bytes, through
# x509_fields_text.c's real reader: a UTF8String against RFC 3629's
# syntax, and a BMPString and a UniversalString against their widths.
# The content ends where its array ends, because an allocation of a
# length that cbmc does not know took 6.5 GB at 6 bytes. Measured as
# x509_fields was: 712 properties, 15 s, 0.20 GB.
launch fast full x509_content_strings 10 "" -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_fields_content.c src/x509_fields_text.c src/buf.c
# x509_fields_values.c, the readers of three extensions' values, over
# any 10 bytes: ch_x509_object_next's results as the other list readers',
# ch_x509_basic_constraints_read's, and ch_x509_key_usage_read's, whose
# value on CH_OK is the one encoding of its mask. A second arm proves
# that the call reads every mask from that encoding. Measured in the
# same container: 1348 properties, 1 s, 0.05 GB. With the stub, as
# x509_fields was measured: 1509 properties, 1 s, 0.05 GB.
launch fast full x509_values 26 "" -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_fields_values.c src/x509_fields_calls.c src/x509_der.c src/buf.c src/ct.c proof/x509_fields_content_stub.c
# ch_x509_public_key_read in x509_fields.c, and the readers of the two key
# identifiers in x509_fields_values.c, over any 12 bytes: each call's
# results, that a refusal writes nothing, and where the ranges lie in
# the caller's bytes. The unwindset covers the fill and the compare of a
# struct of up to 56 bytes. Measured in the same container: 2037
# properties, 6 s, 0.08 GB. With the stub, as x509_fields was measured:
# 2042 properties, 7 s, 0.09 GB.
launch fast full x509_keys 14 "fill_nondet.0:57,memcmp.0:57" -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_fields.c src/x509_fields_values.c src/x509_fields_calls.c src/x509_der.c src/buf.c src/ct.c proof/x509_fields_content_stub.c
# ch_x509_extension_value_check (docs/decisions.md 264), in layers. Each
# file's harnesses link stubs of the layer below, which hold their callers
# to the contracts that the lower harnesses prove: x509_extension_readers
# proves the readers that x509_extension_check.c shares with the other
# files, to proof/x509_extension_readers_stub.c's contract, and
# x509_fields proves the list readers of x509_fields.c, to
# proof/x509_fields_lists_stub.c's. The table and the checks of
# x509_extension_check.c link proof/x509_extension_checks_stub.c in place
# of the other four files. The whole call over the real files did not
# leave symbolic execution in 25 minutes: each list in a list unrolled
# x509_der.c's length loop at each call of each pass. Each value is up to
# 12 bytes, 16 for an ORAddress. Each harness proves one check, so its
# unwindset gives a loop the most items the loop holds in that check: the
# three arms of policies in one harness, with a symbolic arm, took 323 s
# and 4.6 GB, and each alone took 4 s or less. Measured on 2026-12-03
# with /usr/bin/time -v under this file's flags, on 4 x86-64 cores (cbmc
# 6.11.0, kissat 4.0.4), most with other proofs running:
# x509_extension_readers 2222 properties, 3 s, 0.06 GB;
# x509_extension_table 1920, 89 s, 0.76 GB; x509_extension_unknown 1935,
# 8 s, 0.20 GB.
launch fast full x509_extension_readers 14 "fill_nondet.0:13,ct_memeq.0:13" -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_extension_check.c proof/x509_extension_checks_stub.c src/x509_fields.c src/x509_fields_values.c src/x509_der.c src/buf.c src/ct.c proof/x509_fields_content_stub.c
launch fast full x509_extension_table 7 "x509_extension_value_ok.0:22,ct_memeq.0:10,fill_nondet.0:13,main.0:22,key_usage_mask.0:10" --object-bits 10 -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_extension_check.c proof/x509_extension_checks_stub.c src/x509_fields.c src/x509_fields_values.c src/x509_der.c src/buf.c src/ct.c proof/x509_fields_content_stub.c
launch fast full x509_extension_unknown 3 "x509_extension_value_ok.0:22,ct_memeq.0:10,fill_nondet.0:10,is_known.0:22,same_id.0:10" --object-bits 10 -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_extension_check.c proof/x509_extension_checks_stub.c src/x509_fields.c src/x509_fields_values.c src/x509_der.c src/buf.c src/ct.c proof/x509_fields_content_stub.c
# ch_x509_public_key_check (docs/decisions.md 266), with x509_der.c, buf.c
# and ct.c real, and the content rules and the three curves' checks
# stubbed. The defines are a host server object's, so the P-521 arm is in
# the formula. The key's array is 2593 bytes, an ML-DSA-87 key and one,
# and no loop reads it. Measured on 2026-12-04 with /usr/bin/time -v
# under this file's flags, on 4 x86-64 cores (cbmc 6.11.0, kissat
# 4.0.4): 1055 properties, 89 s, 0.79 GB. Re-measured on 2026-12-04,
# when rsa_key_ok began to give the two INTEGERs (docs/decisions.md 276):
# 1079 properties, 101 s, 0.74 GB.
launch fast full x509_public_key_check 3 "ct_memeq.0:11,same.0:10,fill_nondet.0:11" -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI -DCH_ROLE_SERVER -DCH_ROLE_BOTH src/x509_public_key_check.c proof/x509_public_key_check_stub.c src/x509_der.c src/buf.c src/ct.c proof/x509_fields_content_stub.c
# ch_x509_rsa_public_key_read (docs/decisions.md 276), over any 13 bytes
# of key: the same files as x509_public_key_check, but the real content
# rules of x509_fields_content.c, so that the reader and the check give
# one answer for one key. Measured on 2026-12-04 under this file's flags,
# on 4 x86-64 cores (cbmc 6.11.0, kissat 4.0.4): 1399 properties, 3 s,
# 0.09 GB.
launch fast full x509_rsa_public_key_read 14 "ct_memeq.0:11,same.0:10" -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI -DCH_ROLE_SERVER -DCH_ROLE_BOTH src/x509_public_key_check.c proof/x509_public_key_check_stub.c src/x509_der.c src/buf.c src/ct.c src/x509_fields_content.c src/x509_fields_text.c
# ch_x509_time_read (docs/decisions.md 279), over any 16 bytes of content
# and a NULL in each pointer: its answers, that a refusal writes nothing,
# and that the fields it gives are in range and are the content's digits,
# through the real webpki_time.c. The harness states the Gregorian rule
# with no division: a first form that unpacked the packed date with six
# 64-bit divisions ran 10 minutes with no verdict. Measured on 2026-12-04
# under this file's flags, on 4 x86-64 cores (cbmc 6.11.0, cbmc's own
# solver): 1480 properties, 1 s, 0.07 GB.
launch fast full x509_time_read 17 "" -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_fields_time.c src/webpki_time.c src/x509_der.c src/buf.c src/ct.c proof/ct_wipe_stub.c
# ch_x509_object_arcs_read (docs/decisions.md 281), over any 11 bytes of
# content, any arc_max and a NULL in each pointer: its answers, that a
# refusal writes nothing, and that it writes as many arcs as it counts and
# no more. The values arm holds each arc to its subidentifier over any 8
# bytes. One formula of both claims at 11 bytes took 136 s, so they are
# two. Measured on 2026-12-05 under this file's flags, on x86-64 Linux
# (cbmc 6.11.0, cbmc's own solver): 678 properties, 24 s, 0.49 GB, and
# 708 properties, 12 s. The ECAP claim fails when the shift check reads
# one bit too few, and the values claim when 80 splits as 1.40.
launch fast full x509_object_arcs_read 13 "" -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_fields_arcs.c src/x509_fields_content.c src/buf.c
launch fast full x509_object_arcs_values 10 "" -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_fields_arcs.c src/x509_fields_content.c src/buf.c
# The five checks of x509_extension_names.c, over the readers' stubs and
# the stub of an ORAddress: x509_extension_alternative_names 972
# properties, 161 s, 0.71 GB; x509_extension_general_name 971, 14 s,
# 0.15 GB; x509_extension_access 972, 13 s, 0.17 GB;
# x509_extension_name_constraints 972, 201 s, 0.78 GB;
# x509_extension_distribution_points 973, 502 s, 2.15 GB. The harness
# x509_extension_reasons includes the file and reads one ReasonFlags
# alone: 975 properties, 0.4 s, 0.02 GB.
launch fast full x509_extension_alternative_names 7 "fill_nondet.0:13,x509_extension_name.0:6,x509_extension_attributes.0:6" --object-bits 10 -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_extension_names.c proof/x509_extension_or_address_stub.c proof/x509_extension_readers_stub.c proof/x509_fields_lists_stub.c proof/x509_fields_content_stub.c src/buf.c
launch fast full x509_extension_general_name 7 "fill_nondet.0:13" -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_extension_names.c proof/x509_extension_or_address_stub.c proof/x509_extension_readers_stub.c proof/x509_fields_lists_stub.c proof/x509_fields_content_stub.c src/buf.c
launch fast full x509_extension_access 3 "fill_nondet.0:13" --object-bits 10 -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_extension_names.c proof/x509_extension_or_address_stub.c proof/x509_extension_readers_stub.c proof/x509_fields_lists_stub.c proof/x509_fields_content_stub.c src/buf.c
launch fast full x509_extension_name_constraints 4 "fill_nondet.0:13" --object-bits 10 -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_extension_names.c proof/x509_extension_or_address_stub.c proof/x509_extension_readers_stub.c proof/x509_fields_lists_stub.c proof/x509_fields_content_stub.c src/buf.c
launch fast:3 full x509_extension_distribution_points 5 "fill_nondet.0:13,x509_extension_distribution_points_ok.0:3,x509_extension_name.0:4,x509_extension_attributes.0:4" --object-bits 11 -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_extension_names.c proof/x509_extension_or_address_stub.c proof/x509_extension_readers_stub.c proof/x509_fields_lists_stub.c proof/x509_fields_content_stub.c src/buf.c
launch fast full x509_extension_reasons 3 "fill_nondet.0:13" --object-bits 10 -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI proof/x509_extension_or_address_stub.c proof/x509_extension_readers_stub.c proof/x509_fields_lists_stub.c proof/x509_fields_content_stub.c src/buf.c
# x509_extension_policies.c and x509_extension_resources.c, whose
# harnesses include the file to reach its static functions:
# x509_extension_policies 840 properties, 60 s, 1.06 GB;
# x509_extension_policy_mappings 837, 3 s, 0.05 GB;
# x509_extension_user_notice 837, 4 s, 0.05 GB; x509_extension_qualifier
# 837, 3 s, 0.08 GB; x509_extension_address_blocks 802, 10 s, 0.25 GB;
# x509_extension_as_identifiers 801, 40 s, 0.24 GB; x509_extension_proxy
# 800, 1 s, 0.03 GB; x509_extension_address_choice 801, 7 s, 0.09 GB;
# x509_extension_as_choice 801, 12 s, 0.13 GB.
launch fast full x509_extension_policies 3 "fill_nondet.0:13,policy_seen.0:2,policy_ok.0:2,notice_reference_ok.0:2" --object-bits 10 -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI proof/x509_extension_readers_stub.c proof/x509_fields_lists_stub.c proof/x509_fields_content_stub.c src/buf.c
launch fast full x509_extension_policy_mappings 3 "fill_nondet.0:13" --object-bits 10 -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI proof/x509_extension_readers_stub.c proof/x509_fields_lists_stub.c proof/x509_fields_content_stub.c src/buf.c
launch fast full x509_extension_user_notice 4 "fill_nondet.0:13" --object-bits 10 -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI proof/x509_extension_readers_stub.c proof/x509_fields_lists_stub.c proof/x509_fields_content_stub.c src/buf.c
launch fast full x509_extension_qualifier 3 "fill_nondet.0:13" --object-bits 10 -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI proof/x509_extension_readers_stub.c proof/x509_fields_lists_stub.c proof/x509_fields_content_stub.c src/buf.c
launch fast full x509_extension_address_blocks 3 "fill_nondet.0:13" --object-bits 10 -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI proof/x509_extension_readers_stub.c proof/x509_fields_lists_stub.c proof/x509_fields_content_stub.c src/buf.c
launch fast full x509_extension_as_identifiers 5 "fill_nondet.0:13" --object-bits 10 -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI proof/x509_extension_readers_stub.c proof/x509_fields_lists_stub.c proof/x509_fields_content_stub.c src/buf.c
launch fast full x509_extension_proxy 2 "fill_nondet.0:13" --object-bits 10 -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI proof/x509_extension_readers_stub.c proof/x509_fields_lists_stub.c proof/x509_fields_content_stub.c src/buf.c
launch fast full x509_extension_address_choice 5 "fill_nondet.0:13" --object-bits 10 -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI proof/x509_extension_readers_stub.c proof/x509_fields_lists_stub.c proof/x509_fields_content_stub.c src/buf.c
launch fast full x509_extension_as_choice 6 "fill_nondet.0:13" --object-bits 10 -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI proof/x509_extension_readers_stub.c proof/x509_fields_lists_stub.c proof/x509_fields_content_stub.c src/buf.c
# x509_extension_or_address.c over the readers' stub: 677 properties,
# 162 s, 0.28 GB.
launch fast full x509_extension_or_address 5 "fill_nondet.0:17,extension_attributes_ok.0:3" --object-bits 10 -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI src/x509_extension_or_address.c proof/x509_extension_readers_stub.c src/buf.c
# hash.c, the hashes, HMAC and HKDF as public calls (docs/decisions.md
# 246), over stubs of every hash, HMAC and HKDF call below it and any CPU
# value: each refusal, the path a stream runs on the value its init took,
# the wipe of a whole state, and the arguments hkdf.c's CH_ASSERTs hold.
# The loops count the bytes of a state, at most CH_SHAKE_STATE_SIZE, 240.
# Measured on 2026-11-25 (cbmc 6.11.0, kissat 4.0.4, x86-64 Linux,
# /usr/bin/time -v): 305 properties, 12 s, 0.28 GB.
launch fast full hash 6 "fill_nondet.0:241,all_zero.0:241,ct_wipe.0:241" -DCH_CPU_RUNTIME -DCH_HASH -DCH_TRUST_WEBPKI src/hash.c src/ct.c proof/ct_wipe_stub.c
# xchacha20.c, XChaCha20-Poly1305 for stored data (docs/decisions.md 362),
# and ChaCha20-Poly1305 beside it, over stubs of chacha20_block and the
# AEAD's two entries: each refusal, the subkey, the nonces, and the zeros of
# a refused open. The longest loop counts a block's 64 bytes. Measured on
# 2026-12-26 (cbmc 6.11.0, kissat 4.0.4, x86-64 Linux): 504 properties, 2 s,
# 0.09 GB.
launch fast full xchacha20 33 "ct_wipe.0:65" -DCH_CPU_RUNTIME -DCH_XCHACHA20 -DCH_TRUST_WEBPKI src/xchacha20.c src/ct.c proof/ct_wipe_stub.c
# xwing.c, the X-Wing KEM (docs/decisions.md 370), over stubs of every
# hash, ML-KEM and X25519 call below it: each refusal, the split of the
# expanded seed and of the random bytes, the combiner's input, and the
# zeros of a refused key or ciphertext. The longest loop wipes an expanded
# key of 2464 bytes. Measured on 2026-12-31 (cbmc 6.11.0, kissat 4.0.4, arm64
# macOS, beside other work): 416 properties, 121 s, 1.93 GB.
launch fast full xwing 97 "ct_wipe.0:2465" -DCH_CPU_RUNTIME -DCH_XWING -DCH_TRUST_WEBPKI src/xwing.c src/ct.c proof/ct_wipe_stub.c
# aes256_gcm.c, AES-256-GCM under a 32-byte nonce (docs/decisions.md 371),
# over stubs of the AES block and of GHASH: each refusal, H, J0, inc32 from
# any J0, the tag, and the zeros of a refused open. The longest loop wipes
# the 288 bytes of a call's state. Measured on 2026-12-31 (cbmc 6.11.0,
# kissat 4.0.4, arm64 macOS, beside other work): 506 properties, 72 s,
# 0.65 GB.
launch fast full aes256_gcm 34 "ct_wipe.0:289" -DCH_CPU_RUNTIME -DCH_SUITE_AES_GCM -DCH_AES256_GCM -DCH_TRUST_WEBPKI src/aes256_gcm.c src/ct.c proof/ct_wipe_stub.c
# p256_key_pem.c, a new P-256 key pair and its PEM file (docs/decisions.md
# 363), over a stub of p256_ecdh_keygen_cpu. The longest loop unwound is
# ct_wipe's over the file's 241 bytes. Measured on 2026-12-25 (cbmc 6.11.0,
# kissat 4.0.4, x86-64 Linux): 665 properties, 17 s.
launch fast full p256_key_pem 131 "ct_wipe.0:242" -DCH_CPU_RUNTIME -DCH_CERTIFICATE_REQUEST -DCH_TRUST_WEBPKI src/base64.c src/buf.c src/ct.c proof/ct_wipe_stub.c
# certificate_request.c over stubs of the key pair, the signer, SHA-256 and
# the writer (docs/decisions.md 363): the rule for names against a second
# statement of it, each refusal, and the buffer of any names. Measured the
# same way: 724 properties, 25 s.
launch fast full certificate_request 7 "fill_nondet.0:114,ct_wipe.0:33,main.1:33,p256_sign_hedged_cpu.0:33,ct_memeq.0:33" -DCH_CPU_RUNTIME -DCH_CERTIFICATE_REQUEST -DCH_TRUST_WEBPKI src/webpki_name.c src/ct.c proof/ct_wipe_stub.c
# certificate_sign.c over certificate_sign_stubs.h, the stubs of its two
# readers, the dates, the key pair, the signer and the writer, and over
# harness.h's SHA-256 (docs/decisions.md 364).
launch fast full certificate_sign 7 "fill_nondet.0:114,ct_wipe.0:33,p256_sign_hedged_cpu.0:33,ct_memeq.0:33" -DCH_CPU_RUNTIME -DCH_CERTIFICATE_REQUEST -DCH_TRUST_WEBPKI src/webpki_name.c src/ct.c proof/ct_wipe_stub.c
# ca_certificate_sign.c over the same stubs (docs/decisions.md 369): a root,
# an intermediate, and an order with one of the request and the authority.
launch fast full ca_certificate_sign 7 "fill_nondet.0:114,ct_wipe.0:33,p256_sign_hedged_cpu.0:33,ct_memeq.0:66" -DCH_CPU_RUNTIME -DCH_CERTIFICATE_REQUEST -DCH_TRUST_WEBPKI src/webpki_name.c src/ct.c proof/ct_wipe_stub.c
# certificate_sign_read.c: any request of up to 264 bytes through the real
# x509_der.c, and the authority's certificate over stubs of the walk's parse.
launch fast full certificate_sign_read 5 "fill_nondet.0:265,ct_memeq.0:65" -DCH_CPU_RUNTIME -DCH_CERTIFICATE_REQUEST -DCH_TRUST_WEBPKI src/buf.c src/x509_der.c src/ct.c proof/ct_wipe_stub.c
# The writer of a certificate's dates (docs/decisions.md 364).
launch fast full webpki_write_time 18 "" -DCH_CERTIFICATE_REQUEST src/buf.c src/x509_der.c src/ct.c proof/ct_wipe_stub.c
# sha1.c, the SHA-1 a DNSSEC=on object holds for NSEC3 and DS digests of
# type 1 (docs/decisions.md 169): init, one update of up to a block and
# the final padding, which writes into the block directly, so a final runs
# at most two compressions. Measured on 2026-10-31 in the pinned amd64
# container: 463 properties, 24 s, 98 MB.
launch fast full sha1 3 "fill_nondet.0:65,sha1_update.0:65,sha1_update.1:4,sha1_update.2:65,sha1_final.0:9,sha1_final.1:6,compress.0:17,compress.1:65,compress.2:81" -DCH_DNSSEC src/sha1.c
launch slow full rsa_mont64_public_webpki 513 "ct_wipe.0:529" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
# rsa_mont_host runs rsa_mont.c's host arm, rsa_vp1 as a host object
# compiles it, whole: for a modulus with its top bit set, the division
# that multiplies the base by R (docs/decisions.md 103 and 208), over the
# product contract, with rsa_mont64_modulus_init, rsa_mont64_public,
# rsa_mont64_mont_square and rsa_mont64_mont_mul as contracts that the
# lines above discharge. The step that adds the modulus back wraps a
# word to zero on purpose, so none of the four lines takes the wrap check.
# rsa_mont_host_blocks and its _webpki line run the same harness with
# RSA_MONT64_BLOCKS set to 1, where the largest length takes each step in
# blocks of four words. rsa_mont_division_sums takes the wrap check for
# the two functions those steps add with: rsa_mont64_block_add over every
# input, and add_modulus_blocks at 8 words.
# Measured with proof/prove-one.sh under /usr/bin/time -l (cbmc 6.11.0,
# kissat, an M1 Pro) on 2026-11-10, at a load average of 40 to 55. The
# time is the processor time of cbmc and the solver, and the size the
# largest single process:
#   rsa_mont_host           938 properties, 38 s, 1.5 GB, hence fast:3
#   rsa_mont_host_blocks   1304 properties, 87 s, 0.7 GB, hence fast:3
#   rsa_mont_division_sums 1410 properties,  1 s, 22 MB
# The two _webpki lines were not measured that day. On 2026-10-07
# rsa_mont_host_webpki took 60 s and 5.2 GB over the division of R^2,
# hence slow, and rsa_mont_host_blocks_webpki takes its tier.
launch fast:3 full rsa_mont_host 385 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
launch slow full rsa_mont_host_webpki 513 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
launch fast:3 full rsa_mont_host_blocks 385 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
launch slow full rsa_mont_host_blocks_webpki 513 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
launch fast full rsa_mont_division_sums 9 "" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
# rsa_ifma.c, RSA's public operation on AVX-512 IFMA, which an x86-64 host
# object runs for a session whose ch_cfg.cpu holds CH_CPU_AVX512_IFMA, and
# rsa_mont.c's power_of_two_mod, which computes the 2^(104n) mod m it takes.
# CBMC cannot read the intrinsics, so the lines that compile rsa_ifma.c
# compile it under -DCH_RSA_IFMA_MODEL over test/rsa_ifma_model_lanes.h, the
# model of each instruction in portable C, which -Itest finds, as the
# Makefile builds bin/rsa_ifma_model_test. proof/rsa_ifma_stubs.h states the
# contracts they run over: each lane multiplication adds any value below
# 2^52 to a lane, the scalar product of two digits is any value below 2^104,
# and in the memory lines every lane operation is a contract that loads or
# stores eight words and returns any value.
# rsa_ifma_lanes discharges those contracts on the model's real operations
# and the real multiply. rsa_ifma_sums proves no sum in the product or in
# normalize_digits wraps, at 1 and 2 registers, with --unsigned-overflow-check
# on; one product at 10 registers and 79 digits wrote 58 million clauses
# under its flags and was not run. rsa_ifma_public runs rsa_ifma_public whole
# for its memory accesses at the smallest and the largest register count of
# each build, 5 and 8 registers and 10 under CH_TRUST_WEBPKI, and
# rsa_ifma_product the copies of the product between them, 6 and 7, and 8
# and 9 under CH_TRUST_WEBPKI. With only the multiplications as contracts,
# rsa_ifma_public_5 took 204 s and 5.6 GB, nearly all of it symbolic
# execution of the model's loops over eight lanes; with every lane operation
# a contract it takes 45 s.
# rsa_mont_power runs power_of_two_mod for its memory accesses at 32 words and
# the build's largest count with the exponents rsa_vp1_cpu passes, over the
# product contract of proof/rsa_mont64_stubs.h, and without the wrap check,
# for the reason the rsa_mont_host lines give. rsa_mont_power_value proves its
# value at two words, on the real multiply and division, for exponents 64 to
# 131: no step, or one step whose quotient estimate is below 16. Wider
# estimates are the multiplier equivalence docs/proofs.md calls the classic
# hard instance: exponents 64 to 135 returned no verdict in 600 s, 160 alone
# none in 600 s, and 64 to 191 none in 1200 s.
# Measured one line at a time through proof/prove-one.sh on 2026-10-09 (cbmc
# 6.11.0, kissat 4.0.4, an M1 Pro) at a load average of 3 to 11, under a
# sampler that summed the resident size of every process in the run. The
# time is the processor time of cbmc and the solver. The first size is
# /usr/bin/time -l's, the largest single process, and the second the
# sampler's peak sum, which counts cbmc and kissat while both are alive:
#   rsa_ifma_lanes            66 properties,   6 s, 349 MB, 407 MB
#   rsa_ifma_sums           1428 properties,  49 s, 1.6 GB, 2.6 GB, hence fast:3
#   rsa_ifma_public_5       1119 properties,  45 s, 1.8 GB, 1.8 GB
#   rsa_ifma_public         1119 properties, 105 s, 4.0 GB, 4.0 GB, hence fast:4
#   rsa_ifma_public_webpki  1119 properties, 164 s, 6.2 GB, 6.3 GB, hence slow:7
#   rsa_ifma_product        1117 properties,  15 s, 652 MB, 675 MB
#   rsa_ifma_product_webpki 1117 properties,  25 s, 1.1 GB, 1.1 GB
#   rsa_mont_power           870 properties,  24 s, 1.8 GB, 3.2 GB, hence fast:4
#   rsa_mont_power_webpki    870 properties,  36 s, 2.7 GB, 4.7 GB, hence fast:5
#   rsa_mont_power_value     233 properties,  18 s, 211 MB, 298 MB
# rsa_ifma_public_webpki takes the slow tier for its memory, as
# rsa_mont64_public_webpki does.
launch fast full rsa_ifma_lanes 9 "" -DCH_CPU_RUNTIME
launch fast:3 full rsa_ifma_sums 65 "almost_montgomery_product_core.1:17" -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL -Itest --unsigned-overflow-check
launch fast full rsa_ifma_public_5 257 "" -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL -Itest
launch fast:4 full rsa_ifma_public 385 "" -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL -Itest
launch slow:7 full rsa_ifma_public_webpki 513 "" -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL -Itest
launch fast full rsa_ifma_product 65 "" -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL -Itest
launch fast full rsa_ifma_product_webpki 81 "" -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL -Itest
launch fast:4 full rsa_mont_power 51 "" -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL
launch fast:5 full rsa_mont_power_webpki 66 "" -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL
launch fast full rsa_mont_power_value 132 "power_of_two_mod.1:2" -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL
# rsa_ifma_sign.c, RSA signing's two exponentiations on AVX-512 IFMA,
# which an x86-64 host object runs for a session whose ch_cfg.cpu holds
# CH_CPU_AVX512_IFMA and the multiply bit (docs/decisions.md 120). Its lines
# compile it over the lane model as the rsa_ifma lines compile rsa_ifma.c,
# and each has a variant under CH_TRUST_WEBPKI, the 512-byte bound, whose
# primes take five registers. rsa_ifma_sign_pair runs the copies of the two
# products side by side, 3 and 4 registers and 5 under CH_TRUST_WEBPKI, in
# each aliasing shape the exponentiation calls them in, for their memory
# accesses, over proof/rsa_ifma_stubs.h's contracts for every lane
# operation. rsa_ifma_sign_select proves table_select writes the digit's
# entry, every lane of it, on the model's own lane operations, which run no
# multiplication. rsa_ifma_sign_setup runs state_setup and state_finish at
# every prime word count, and proves the two conversions between words and
# digits inverse at each. rsa_ifma_sign_power runs rsa_ifma_sign_power_pair
# whole at the smallest and the largest prime word count, with one-byte
# exponents, for its memory accesses. Those two lines run the three
# rsa_mont64.c entries the file calls as proof/rsa_ifma_sign_stubs.h's
# contracts: with rsa_mont64.c's own text there, the setup line passed 8 GB
# in two minutes. rsa_ifma_sign_wipe runs the wipe of the stack below the
# caller, whose ct_wipe loop must run exactly its array's length. No sum of
# the round wraps: the round is rsa_ifma_product.h's, which rsa_ifma_sums
# proves through rsa_ifma.c.
# Measured one line at a time through proof/prove-one.sh on 2026-10-09
# (cbmc 6.11.0, kissat 4.0.4, an M1 Pro), at a load average of 3 to 7, as
# the rsa_ifma lines above were: properties, wall time, the largest
# process's resident size and the summed size of cbmc and the solver.
#   rsa_ifma_sign_pair            1223 properties,  20 s, 796 MB, 782 MB
#   rsa_ifma_sign_pair_webpki     1223 properties,  18 s, 776 MB, 762 MB
#   rsa_ifma_sign_select           723 properties, 268 s, 473 MB, 728 MB
#   rsa_ifma_sign_select_webpki    723 properties,  70 s, 440 MB, 625 MB
#   rsa_ifma_sign_setup           1390 properties,  78 s, 1.9 GB, 2.6 GB, hence fast:3
#   rsa_ifma_sign_setup_webpki    1390 properties, 153 s, 3.6 GB, 4.5 GB, hence fast:5
#   rsa_ifma_sign_power           1362 properties, 327 s, 4.9 GB, 4.7 GB, hence fast:5
#   rsa_ifma_sign_power_webpki    1362 properties, 474 s, 6.9 GB, 6.6 GB, hence slow:7
#   rsa_ifma_sign_wipe             725 properties,   9 s, 112 MB, 127 MB
#   rsa_ifma_sign_wipe_webpki      725 properties,   7 s, 147 MB, 148 MB
# rsa_ifma_sign_power_webpki takes the slow tier for its memory, as
# rsa_ifma_public_webpki does.
# rsa_ifma_sign_power runs with --max-field-sensitivity-array-size 0. By
# default cbmc tracks an array of up to 64 elements element by element.
# Without that tracking the line's cover run peaks 2 GiB lower, which the
# nightly runner needs (proof/minimum-reach.txt). The flag changes how cbmc
# encodes an array and nothing the line proves. Measured on 2026-12-21
# through proof/prove-one.sh on one ubuntu 24.04 amd64 machine (cbmc
# 6.11.0, kissat 4.0.4), beside another cbmc run each time: 1603
# properties in 434 s at 5.0 GB resident without the flag, and in 317 s at
# 2.0 GB with it. The harness then took the multiply contract without an
# assumption (proof/rsa_mont64_stubs.h), and the line took 292 s at 2.0 GB.
# rsa_ifma_sign_power_webpki, which compiles the same harness file, took
# 523 s at 7.1 GB there without the flag.
launch fast full rsa_ifma_sign_pair 33 "" -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL -Itest
launch fast full rsa_ifma_sign_pair_webpki 41 "" -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL -Itest
launch fast full rsa_ifma_sign_select 33 "" -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL -Itest
launch fast full rsa_ifma_sign_select_webpki 41 "" -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL -Itest
launch fast:3 full rsa_ifma_sign_setup 49 "ct_wipe.0:209" proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL -Itest
launch fast:5 full rsa_ifma_sign_setup_webpki 53 "ct_wipe.0:273" proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL -Itest
launch fast:5 full rsa_ifma_sign_power 33 "ct_wipe.0:5185" --max-field-sensitivity-array-size 0 proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL -Itest
launch slow:7 full rsa_ifma_sign_power_webpki 41 "ct_wipe.0:6465" proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL -Itest
launch fast full rsa_ifma_sign_wipe 2 "ct_wipe.0:15361" proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL -Itest
launch fast full rsa_ifma_sign_wipe_webpki 2 "ct_wipe.0:20481" proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL -Itest
# poly1305_ifma.c, Poly1305's block loop on AVX-512 IFMA, which an x86-64
# host object runs for a session whose ch_cfg.cpu holds CH_CPU_AVX512_IFMA
# beside the multiply bit. The lines that compile it compile it under
# -DCH_POLY1305_IFMA_MODEL over test/poly1305_ifma_model_lanes.h, the model
# of each instruction in portable C, which -Itest finds, as
# bin/poly1305_equiv_test builds it. proof/poly1305_ifma_stubs.h states the
# contracts they run over: each lane multiplication asserts that its
# operands are below 2^52 and adds a value below the power of two the
# operands' bit lengths give. poly1305_ifma_lanes discharges those
# contracts on the model's real multiplications. poly1305_ifma_sums proves
# no sum wraps and every carried number keeps its bounds, with
# --unsigned-overflow-check on, from the start through a group and the lane
# totals, and poly1305_ifma_product the same of one product of two powers,
# the step compute_powers repeats. poly1305_ifma_blocks runs
# poly1305_ifma_blocks whole for its memory accesses at one group and at
# two, with each product any value and ct_wipe the stub's loop over the
# struct of powers, 1,944 bytes in the model's layout. Its message's length
# is a choice of two, so symbolic execution cannot tell when the group loop
# ends, and without poly1305_ifma_blocks.1:2 it unrolled the loop toward
# the global bound and grew past 6 GB with no verdict in 1,200 s.
# Measured one line at a time through proof/prove-one.sh on 2026-10-09 (cbmc
# 6.11.0, kissat 4.0.4, an M1 Pro) at a load average of 3 to 9, under a
# sampler that summed the resident size of every process in the run. The
# time is the processor time of cbmc and the solver. The first size is
# /usr/bin/time -l's, the largest single process, and the second the
# sampler's peak sum:
#   poly1305_ifma_lanes      37 properties,  79 s, 510 MB, 583 MB
#   poly1305_ifma_sums     1849 properties,  73 s, 1.4 GB, 2.0 GB
#   poly1305_ifma_product  1808 properties,  28 s, 785 MB, 1.1 GB
#   poly1305_ifma_blocks   1757 properties,  13 s, 591 MB, 986 MB
# One formula that ran compute_powers whole on the bounded contracts took
# 315 s and 2.9 GB, so poly1305_ifma_product proves its step instead.
launch fast full poly1305_ifma_lanes 9 "" -DCH_CPU_RUNTIME
launch fast full poly1305_ifma_sums 257 "" -DCH_CPU_RUNTIME -DCH_POLY1305_IFMA_MODEL -Itest --unsigned-overflow-check
launch fast full poly1305_ifma_product 9 "" -DCH_CPU_RUNTIME -DCH_POLY1305_IFMA_MODEL -Itest --unsigned-overflow-check
launch fast full poly1305_ifma_blocks 513 "poly1305_ifma_blocks.1:2,ct_wipe.0:1945" proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_POLY1305_IFMA_MODEL -Itest
# aead_avx512.c, the one-pass ChaCha20-Poly1305 of an x86-64 host object on
# AVX-512 (docs/decisions.md 226), and chacha20_avx512.c, whose kernel the
# open runs over its last bytes, both over the lane models,
# test/chacha20_avx512_model_lanes.h and test/poly1305_ifma_model_lanes.h,
# as bin/aead_avx512_equiv_test builds them. Each line runs a seal or an
# open whole for its memory accesses at 2,048 bytes and one rest, the three
# ways a message ends: aead_avx512 a rest of 0, aead_avx512_row 37 and
# aead_avx512_last 300. aead_avx512_halves and aead_avx512_row_halves run
# the first two in clang's layout of a pass's groups, the layout goto-cc
# does not take (docs/decisions.md 238). Each IFMA product is any value
# (proof/poly1305_ifma_stubs.h), and ct_wipe is the stub's loop. Each line
# has one length, so symbolic execution finds where each loop over passes
# or groups ends. One harness with the three lengths ran 77 minutes in
# symbolic execution and gave no verdict. Each such loop keeps its own
# bound: one pass in each entry's loop and in chacha20_avx512.c's
# whole_passes, and four groups in hash_rest's. The other loops past the
# global bound of 17 are the input's fill, the wipe of the struct of
# powers, 1,944 bytes in the model's layout, the stub of the update after
# the last group, 44 bytes at most, and xor_partial's last bytes, 44 at
# most. Measured on an M1 Pro on 2026-11-12 at a load average of 20 to 24
# (cbmc 6.11.0, /usr/bin/time -l): 3,772 properties on each line, in 542,
# 368 and 827 s, at 2.4, 2.9 and 2.0 GB resident. On an x86-64 runner the
# formulas are larger: under the fast tier's default weight of 2, whose
# address-space cap is 6 GB, cbmc's address space peaked at 5.3 and 5.9 GB
# on the first two lines, and the third died at the cap (check.yml run
# 43361141856; sampled from /proc in a lab run, 3,865 properties on each
# line). So each line takes a weight of 6, a cap of 10 GB, under which the
# third proved in 116 s with cbmc's address space at 7.6 GB and kissat's at
# 6.3 GB (docs/decisions.md 228).
launch fast:6 full aead_avx512 17 "fill_nondet.0:2349,ct_wipe.0:1945,aead_avx512_seal.1:2,aead_avx512_open.1:2,whole_passes.0:2,hash_rest.1:5,poly1305_update_unwiped_native.0:45,xor_partial.0:45" --object-bits 12 proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_AEAD_AVX512_MODEL -DCH_CHACHA20_AVX512_MODEL -DCH_POLY1305_IFMA_MODEL -Itest
launch fast:6 full aead_avx512_row 17 "fill_nondet.0:2349,ct_wipe.0:1945,aead_avx512_seal.1:2,aead_avx512_open.1:2,whole_passes.0:2,hash_rest.1:5,poly1305_update_unwiped_native.0:45,xor_partial.0:45" --object-bits 12 proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_AEAD_AVX512_MODEL -DCH_CHACHA20_AVX512_MODEL -DCH_POLY1305_IFMA_MODEL -Itest
launch fast:6 full aead_avx512_last 17 "fill_nondet.0:2349,ct_wipe.0:1945,aead_avx512_seal.1:2,aead_avx512_open.1:2,whole_passes.0:2,hash_rest.1:5,poly1305_update_unwiped_native.0:45,xor_partial.0:45" --object-bits 12 proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_AEAD_AVX512_MODEL -DCH_CHACHA20_AVX512_MODEL -DCH_POLY1305_IFMA_MODEL -Itest
launch fast:6 full aead_avx512_halves 17 "fill_nondet.0:2349,ct_wipe.0:1945,aead_avx512_seal.1:2,aead_avx512_open.1:2,whole_passes.0:2,hash_rest.1:5,poly1305_update_unwiped_native.0:45,xor_partial.0:45" --object-bits 12 proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_AEAD_AVX512_MODEL -DCH_CHACHA20_AVX512_MODEL -DCH_POLY1305_IFMA_MODEL -Itest
launch fast:6 full aead_avx512_row_halves 17 "fill_nondet.0:2349,ct_wipe.0:1945,aead_avx512_seal.1:2,aead_avx512_open.1:2,whole_passes.0:2,hash_rest.1:5,poly1305_update_unwiped_native.0:45,xor_partial.0:45" --object-bits 12 proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_AEAD_AVX512_MODEL -DCH_CHACHA20_AVX512_MODEL -DCH_POLY1305_IFMA_MODEL -Itest
# rsa_avx2.c, RSA's public operation on AVX2, which an x86-64 host object
# runs for a session whose ch_cfg.cpu holds CH_CPU_AVX2 and not
# CH_CPU_AVX512_IFMA (docs/decisions.md 122). As for rsa_ifma.c, the lines
# compile the file under -DCH_RSA_AVX2_MODEL over
# test/rsa_avx2_model_lanes.h, which -Itest finds, and proof/rsa_avx2_stubs.h
# states the contracts: each lane multiplication gives a value at or below
# (2^29 - 1)^2 for two operands below 2^29, and in the memory lines every
# lane operation is a contract that loads or stores four words and returns
# any value. rsa_avx2_lanes discharges them on the model's real operations.
# The rsa_avx2_sums lines prove no sum of a product wraps, at 2 and 3
# groups, with --unsigned-overflow-check on, one product a line: the four
# products in one formula passed 8 GB in the solver. rsa_avx2_number runs
# the conversions between words and digits at every word count, and
# rsa_avx2_chain makes each call rsa_avx2_public makes, once, at the
# smallest and the largest word count of each copy of the product: 32 and
# 48 words, and 49 and 64 under CH_TRUST_WEBPKI. No line runs
# rsa_avx2_public whole: at 32 words its eighteen products returned no
# verdict in 1200 s, all of it symbolic execution, which took 12 s of
# processor time for one multiplication at 19 groups and 114 s for four.
# A line that ran a multiplication and a square at a word count that was
# any value from 32 to 48 passed 8 GB in symbolic execution.
# rsa_mont_power_avx2 runs base_times_power_of_two_mod with the exponents
# of the base 2^(Dn) mod m rsa_avx2_public takes.
# Measured one line at a time through proof/prove-one.sh on 2026-10-09 (cbmc
# 6.11.0, kissat 4.0.4, an M1 Pro) at a load average of 5 to 30, under a
# sampler that summed the resident size of every process in the run. The
# time is the processor time of cbmc and the solver. The first size is
# /usr/bin/time -l's, the largest single process, and the second the
# sampler's peak sum:
#   rsa_avx2_lanes                     58 properties,   0 s,  31 MB
#   rsa_avx2_sums_multiply_2         1983 properties,   8 s, 1.4 GB, 1.8 GB
#   rsa_avx2_sums_multiply_3         1983 properties,  19 s, 2.2 GB, 2.8 GB, hence fast:3
#   rsa_avx2_sums_square_2           1983 properties,   9 s, 1.4 GB, 1.8 GB
#   rsa_avx2_sums_square_3           1983 properties,  19 s, 2.2 GB, 2.8 GB, hence fast:3
#   rsa_avx2_sums_multiply_2_webpki  1995 properties,  11 s, 1.9 GB, 2.5 GB, hence fast:3
#   rsa_avx2_sums_multiply_3_webpki  1995 properties,  23 s, 2.3 GB, 3.0 GB, hence fast:4
#   rsa_avx2_sums_square_2_webpki    1995 properties,  11 s, 1.9 GB, 2.5 GB, hence fast:3
#   rsa_avx2_sums_square_3_webpki    1995 properties,  16 s, 2.2 GB, 2.9 GB, hence fast:3
#   rsa_avx2_number                  1763 properties,  18 s, 1.2 GB, 1.9 GB
#   rsa_avx2_number_webpki           1775 properties,  27 s, 1.6 GB, 2.6 GB, hence fast:3
#   rsa_avx2_chain_32                1747 properties,  34 s, 519 MB, 541 MB
#   rsa_avx2_chain                   1747 properties,  91 s, 1.0 GB, 1.0 GB
#   rsa_avx2_chain_49_webpki         1759 properties, 102 s, 1.2 GB, 1.2 GB
#   rsa_avx2_chain_webpki            1759 properties, 197 s, 1.8 GB, 1.9 GB
#   rsa_mont_power_avx2              1127 properties,  27 s, 1.1 GB, hence fast:4 (decision 233)
#   rsa_mont_power_avx2_webpki       1127 properties,  50 s, 0.6 GB, hence fast:5 (decision 233)
# The two rsa_mont_power_avx2 rows were measured again on 2026-11-13, after
# decision 233, at a load average of 27 to 40, with /usr/bin/time -l alone.
launch fast full rsa_avx2_lanes 5 "" --unsigned-overflow-check
launch fast full rsa_avx2_sums_multiply_2 21 "" -DCH_CPU_RUNTIME -DCH_RSA_AVX2_MODEL -Itest --unsigned-overflow-check
launch fast:3 full rsa_avx2_sums_multiply_3 21 "" -DCH_CPU_RUNTIME -DCH_RSA_AVX2_MODEL -Itest --unsigned-overflow-check
launch fast full rsa_avx2_sums_square_2 21 "" -DCH_CPU_RUNTIME -DCH_RSA_AVX2_MODEL -Itest --unsigned-overflow-check
launch fast:3 full rsa_avx2_sums_square_3 21 "" -DCH_CPU_RUNTIME -DCH_RSA_AVX2_MODEL -Itest --unsigned-overflow-check
launch fast:3 full rsa_avx2_sums_multiply_2_webpki 21 "" -DCH_CPU_RUNTIME -DCH_RSA_AVX2_MODEL -Itest --unsigned-overflow-check
launch fast:4 full rsa_avx2_sums_multiply_3_webpki 21 "" -DCH_CPU_RUNTIME -DCH_RSA_AVX2_MODEL -Itest --unsigned-overflow-check
launch fast:3 full rsa_avx2_sums_square_2_webpki 21 "" -DCH_CPU_RUNTIME -DCH_RSA_AVX2_MODEL -Itest --unsigned-overflow-check
launch fast:3 full rsa_avx2_sums_square_3_webpki 21 "" -DCH_CPU_RUNTIME -DCH_RSA_AVX2_MODEL -Itest --unsigned-overflow-check
launch fast full rsa_avx2_number 121 "" -DCH_CPU_RUNTIME -DCH_RSA_AVX2_MODEL -Itest
launch fast:3 full rsa_avx2_number_webpki 161 "" -DCH_CPU_RUNTIME -DCH_RSA_AVX2_MODEL -Itest
launch fast full rsa_avx2_chain_32 257 "" -DCH_CPU_RUNTIME -DCH_RSA_AVX2_MODEL -Itest
launch fast full rsa_avx2_chain 385 "" -DCH_CPU_RUNTIME -DCH_RSA_AVX2_MODEL -Itest
launch fast full rsa_avx2_chain_49_webpki 393 "" -DCH_CPU_RUNTIME -DCH_RSA_AVX2_MODEL -Itest
launch fast full rsa_avx2_chain_webpki 513 "" -DCH_CPU_RUNTIME -DCH_RSA_AVX2_MODEL -Itest
launch fast:4 full rsa_mont_power_avx2 51 "" -DCH_CPU_RUNTIME -DCH_RSA_AVX2_MODEL
launch fast:5 full rsa_mont_power_avx2_webpki 66 "" -DCH_CPU_RUNTIME -DCH_RSA_AVX2_MODEL
# rsa_sign64.c, the RSA signer on those words, which a host object runs
# for a session that states its multiply (docs/decisions.md 95). It
# multiplies only through rsa_mont64.c, so rsa_sign64_power's and
# rsa_sign64_crt's lines run the contracts in proof/rsa_sign64_stubs.h in
# place of that file's entries, and the rsa_mont64 lines above discharge
# them.
# rsa_sign64_window proves the two pieces that read an exponent, the digit
# and the read of the table, with --unsigned-overflow-check on.
# rsa_sign64_power runs the exponentiation whole for its memory accesses,
# once at the longest exponent a signature walks, a prime's bytes and the
# 8 its blinding adds (docs/decisions.md 187), over one word and once at a
# prime's largest word count under a two-byte exponent. Its unwind is one
# past the step count, and the wipe's is one past the table's bytes.
# The two bounds at once returned no verdict in fifteen minutes when the
# table held whole moduli, 768 steps of 48 words, with cbmc still
# unwinding.
# rsa_sign64_crt runs the six pieces a CRT signature joins, each whole:
# the blinding of dp and dq, the reduction of the message modulo a prime,
# Garner's recombination, the key test, the check of a signature and the
# copy to the caller, at
# the largest modulus and, where a length decides an index, at 8 bytes
# below it. It states what the last three compare and copy over the
# bytes and words the contracts wrote, which proof/rsa_sign64_stubs.h
# keeps. rsa_sign64_sp1 itself is not run: whole, it is rsa_sign64_power
# at both bounds at once, twice. Its unwind is one past the modulus's
# bytes.
# Measured as the lines above were, on 2026-10-04, at a load average of
# about 100:
#   rsa_sign64_window          374 properties,   8 s, 340 MB
#   rsa_sign64_window_webpki   374 properties,  10 s, 371 MB
#   rsa_sign64_power           719 properties, 132 s, 434 MB
#   rsa_sign64_power_webpki    719 properties, 257 s, 576 MB
#   rsa_sign64_crt             772 properties,  20 s, 586 MB
#   rsa_sign64_crt_webpki      772 properties,  28 s, 893 MB
# With the blinded exponents (docs/decisions.md 187), on CI's prove job on
# 2026-11-05: rsa_sign64_power 754 properties, 38 s; its webpki twin 754,
# 65 s; rsa_sign64_crt 808, 13 s, and its twin 808, 18 s; rsa_sign64_ifma
# 871, 8 s, and its twin 871, 11 s.
# rsa_sign64_power took 40 s and 63 s before table_select read each mask
# back through a volatile pointer, and 116 s and 219 s at a load average
# of 12 to 41 while it still wrote zeros to its output first. The window
# lines took 190 MB and 232 MB then: the output's own words are an input
# of the read now.
# rsa_sign64_ifma runs the AVX-512 IFMA arm under -DCH_RSA_IFMA_MODEL,
# which compiles it on any target (docs/decisions.md 120): both_powers,
# the check and the copy, with the two kernels and the wipe below the
# caller as contracts in the harness that record what each call was
# handed. It states the arguments of each call, that a wipe follows each,
# and rsa_sign64_crt's statements of the check and the copy. Measured on
# 2026-10-09 through proof/prove-one.sh at a load average of 6 (wall
# time, the largest process and the summed size of cbmc and the solver):
#   rsa_sign64_ifma            849 properties,  13 s, 529 MB, 527 MB
#   rsa_sign64_ifma_webpki     849 properties,  17 s, 793 MB, 776 MB
launch fast full rsa_sign64_window 385 "" proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full rsa_sign64_window_webpki 513 "" proof/ct_wipe_stub.c -DCH_CPU_RUNTIME --unsigned-overflow-check
launch fast full rsa_sign64_power 401 "ct_wipe.0:3073" proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
launch fast full rsa_sign64_power_webpki 529 "ct_wipe.0:4097" proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
launch fast full rsa_sign64_crt 385 "ct_wipe.0:385" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
launch fast full rsa_sign64_crt_webpki 513 "ct_wipe.0:513" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME
launch fast full rsa_sign64_ifma 385 "ct_wipe.0:385" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL
launch fast full rsa_sign64_ifma_webpki 513 "ct_wipe.0:513" src/ct.c proof/ct_wipe_stub.c -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL

FAIL=0
i=0
while [ "$i" -lt "$NJOBS" ]; do
    # The status the job wrote decides, and wait's answer only blocks until
    # the job ends. bash 5.2 forgets a job's status once a new child of this
    # shell takes the job's process id, and a long run forks thousands of
    # children where the kernel's pid_max is 32768, as in a container. wait
    # then answers 127, "is not a child of this shell", or the status of the
    # new child, which can be 0. A job that wrote no status, because a signal
    # ended it first, is never verified.
    wait "${PIDS[$i]}" 2>/dev/null
    rc=$?
    name="${NAMES[$i]}"
    log="$LOGDIR/$name.log"
    job_rc=""
    if [ -r "$LOGDIR/$name.rc" ]; then
        read -r job_rc < "$LOGDIR/$name.rc" || job_rc=""
    fi
    case "$job_rc" in
    '' | *[!0-9]*)
        if [ "$rc" -eq 0 ]; then rc=1; fi
        ;;
    *) rc=$job_rc ;;
    esac
    wall=$(awk '/^run.sh: wall/ {print $3}' "$log")
    printf '%-14s' "$name"
    if grep -q "no body for callee" "$log"; then
        echo "UNSOUND (missing body)"
        grep "no body" "$log" | sort -u
        FAIL=1
    elif [ "$rc" -ne 0 ] || ! grep -q "VERIFICATION SUCCESSFUL" "$log"; then
        if grep -qiE "bad_alloc|out of memory|out-of-memory|Cannot allocate|Killed" "$log"; then
            echo "FAILED (memory cap: raise the harness weight or split it)"
        elif [ -z "$job_rc" ]; then
            echo "FAILED (the job wrote no exit status)"
        else
            echo "FAILED"
        fi
        grep -E "FAILURE" "$log" | sort -u | head -10
        FAIL=1
    elif grep -q "^loop identifier .* provided with unwindset" "$log"; then
        # cbmc's three warnings for an id that bounds no single loop:
        # "does not match any loop" when the function has no such loop,
        # "for non-existent function" when the model has no such
        # function, and "is ambiguous" when more than one loop matches.
        # A verdict under any of them is not the verdict the launch line
        # claims, so it is neither reported as verified nor cached.
        # cbmc's line names the id.
        echo "FAILED (unwindset names a loop the goto model does not have)"
        grep "^loop identifier .* provided with unwindset" "$log" | sort -u
        FAIL=1
    else
        awk -v w="$wall" '/^\*\* .* failed/ {printf " %s  %s\n", $0, w; exit}' "$log"
    fi
    i=$((i + 1))
done

if [ $FAIL -ne 0 ]; then
    exit 1
fi
# A PROVE_ONLY that matched no launch line proves nothing, and "all
# verified" over zero jobs reads as success. A typo in the harness name
# lands here; fail rather than bless it.
if [ -n "${PROVE_ONLY:-}" ] && [ $((NJOBS + NCACHED)) -eq 0 ]; then
    echo "prove: PROVE_ONLY='$PROVE_ONLY' matched no launch line in the $TIER tier"
    exit 1
fi
echo "prove($TIER): $NJOBS proved + $NCACHED cached, all verified"
