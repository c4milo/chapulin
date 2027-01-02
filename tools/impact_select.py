#!/usr/bin/env python3
"""Turns a changed path into the commands that gate it.

One selector per kind of gate, and plan() runs them in order: the test
binaries and the lanes that write their own compile lines, the CBMC
harnesses, the differential, the library builds make check runs, the
codegen ceilings, the make targets that run a changed helper script, the
violations, and the lints. Each one adds a command, the reason it is in
the plan, and the gates it covers.

The rule is over-select, never miss, and tools/impact.py states it.
A path no selector places never falls through to a thin plan: plan()
sends it to full_plan(), which runs everything.
"""

import functools
import pathlib
import shlex

from impact_map import Entry, Plan, is_wide, known
from impact_read import ROOT, SUFFIXES, expand, run, script_target


# Binaries whose own make target builds them but does not run them, and
# the command that does. bin/diff needs the Lean oracle built first, and
# the two enumerations compare against it, so each runs through the
# target that builds the spec.
RUN_VIA = {
    "diff": "make diff",
    "handshake_sequence_test": "make handshake-sequence",
    "handshake_sequence_pq": "make handshake-sequence-pq",
}

# A gate whose command is not `make <target>`. wycheproof-ct-widemul
# builds the decomposed-multiply vectors and ct-widemul-check is the
# target that runs them with the two binaries beside them; san-check
# needs the optimization level named, because "passed UBSan" says
# nothing without one (Makefile, O); cxx-check links the packaged
# object, and RAND has no default, so a bare `make cxx-check` stops at
# cfg.h's #error the way the examples do.
#
# The -run targets and the Wycheproof tests are the work behind a stamped
# gate (tools/stamp.py): each is the command its gate runs when its
# inputs changed, and a Wycheproof test reads the vectors the wycheproof
# target writes. So each runs through the gate. The ML-DSA-87 signer's
# test is one of them, so a source it compiles selects make wycheproof.
GATE_COMMAND = {
    "wycheproof-ct-widemul": "make ct-widemul-check",
    "san-check": "make san-check SAN=1 O=0",
    "cxx-check": "make cxx-check RAND=extern",
    "lint-cppcheck-run": "make lint-cppcheck",
    "lint-invariants-run": "make lint-invariants",
    "lint-runtime-symbols-run": "make lint-runtime-symbols",
    "lint-stack-run": "make lint-stack",
    "lint-trust-separation-run": "make lint-trust-separation",
    "lint-zig-build-run": "make lint-zig-build",
    **{target: "make wycheproof"
       for build in ("default", "host", "aes-extern", "mldsa-library")
       for target in (f"wycheproof-{build}", f"wycheproof-run-{build}")},
}

# The catches lines a test/violations entry can name for a gate that a
# recipe or a helper script selects, so the violation counts as covered by
# the make command beside it: a wrapper script, or the sequence shard
# runner with the binary its target passes it.
WRAPPER_GATES = {
    "make wycheproof": ["test/wycheproof.sh"],
    "make handshake-sequence": ["test/handshake_sequence_shards.sh ./bin/handshake_sequence_test"],
    "make handshake-sequence-pq": ["test/handshake_sequence_shards.sh ./bin/handshake_sequence_pq"],
    "make lint-stack-walk": ["test/lint-stack-walk.sh"],
    "make lint-p256-wide": ["test/lint-p256-wide.sh"],
    "make lint-x25519-wide": ["test/lint-x25519-wide.sh"],
    "make lint-mlkem-zetas-lanes": ["test/lint-mlkem-zetas-lanes.sh"],
    "make lint-frame-align": ["test/lint-frame-align.sh"],
    "make lint-schedule-order": ["test/lint-schedule-order.sh"],
    "make lint-proof-cover": ["test/lint-proof-cover.sh"],
    "make lint-prove-status": ["test/prove-status-check.sh"],
    "make lint-bench-numbers": ["test/lint-bench-numbers.sh"],
    "make lint-pins": ["test/lint-pins.sh"],
}

# Targets whose recipe stops unless a variable names what to run, and
# the commands that run them instead. A bare `make prove-one` and a bare
# `make cross-check` each print what to set and exit 1, so emitting one
# fails the whole run: select_proofs names the harness, and the two
# docker lanes pass CROSS and RUNNER.
NEEDS_VARIABLE = {
    "prove-one": [],
    "cross-check": ["test/docker-mips.sh", "test/docker-riscv32.sh"],
    # RAND has no default, so a bare `make lib-check` stops at cfg.h's
    # #error. The target reaches this selector at all only when the
    # impact tool itself runs under TRANSPORT=quic-nonblocking: there the lib-check
    # recipe writes quic.c's name in the message that says why the
    # RAND=extern import check stands down, and a recipe that names a
    # source is what select_recipe_gates looks for.
    "lib-check": ["make lib-check RAND=drbg",
                  "make lib-check cxx-check RAND=extern"],
    # A bare `make rsa-ifma-sde-check` stops unless SDE64 names Intel SDE's
    # sde64 and the compiler builds an x86-64 host object. Only the
    # nightly's rsa-ifma-sde job sets up both, so no plan runs the target.
    # Its recipe names sources because it compiles the host Wycheproof
    # binary.
    "rsa-ifma-sde-check": [],
    # The OpenSSL API's two inner targets build over one packaged object,
    # under the axes that check-openssl-api and san-openssl-api pass in a
    # recursive make (the Makefile's OPENSSL_API_AXES). A bare make of
    # either names no RAND and stops at cfg.h's #error.
    "openssl-api-check": ["make check-openssl-api"],
    "san-openssl-api-run": ["make san-openssl-api"],
}

# Targets no single change selects on its own. Each is an aggregate
# whose whole point is to run the others, so naming one here would turn
# a one-file change into a full run without saying so.
AGGREGATES = {"ci", "lint", "prove-all", "impact", "impact-run", "fmt",
              "clean", "check"}


# The catches lines that name the host object's qemu lane: the lane
# itself, and the lane with one of the 29 arguments that run one part
# alone. A violation of chacha20.c's use_avx2 or gcm_vaes.h's gcm_use_vaes
# names x86-kernels, because only an x86-64 binary compiles either
# function, and that argument fails on a machine whose qemu cannot run
# the kernels' rows. A violation of what sha256_hw.c or sha512_hw.c
# computes or wipes names sha2-equiv, because the machine's own CPU may
# lack the instructions and the qemu models have them. A violation of an
# entry only an arm64 object compiles with two paths names
# arm64-hash-count, which runs the counting binaries built for arm64. A
# violation of the x86-64 intrinsics in p256_wide_word.h's carry steps
# names p256-equiv, because only gcc for x86-64 reads that form and the
# lane compiles with it. A violation of what sha3_hw.c computes or leaves
# on the stack names keccak, because the file has a body under clang
# alone and the lane builds it with clang for arm64. A violation of
# mlkem_vector.c's SSE2 or NEON arm names mlkem-vector, because a machine's
# own compiler reads one arm, a violation of mldsa_vector.c or of the
# dispatch to it names mldsa-vector, because a machine's own compiler
# reads one of its two arms, a
# violation of keccak_avx2.c or
# mlkem_avx2.c names mlkem-avx2, because the two have a body on x86-64
# alone, a violation of mldsa_avx2.c or of its two callers' rows names
# mldsa-avx2, a violation of poly1305_avx2.c names poly1305-avx2, one of
# aead_avx2.c names aead-avx2, and one of
# chacha20_avx2.c names chacha20-avx2, for the same reason. A violation
# of the NEON arm of chacha20_vector.c names vector-neon, because an
# x86-64 runner never compiles that arm. A violation of chacha20_sve2.c's
# copy names sve2, because the copy has a body on arm64 alone and needs a
# CPU with SVE2. A violation of keccak_neon.c, its
# round or its two samplers names keccak-neon, for the same reason. A violation of either of aes_hw.c's key expansions names
# aes-equiv, because a machine's own compiler reads one of the two. A
# violation of gcm_arm64.c names ghash-equiv, because the file has a body
# on arm64 alone and the nightly runs its violations on x86-64. A
# violation that hands an RSA verifier 0 in place of a
# session's ch_cfg.cpu names rsa-ifma-callers, because only an x86-64
# object sends the public operation to AVX-512 IFMA. rsa-ifma runs the
# webpki loop's rows of CH_CPU_AVX512_IFMA alone, on the x86-64 model
# without AVX-512 IFMA: a server under the bit must die of SIGILL in
# ch_srv_check, and one without it must pass, so a violation whose server
# check runs rsa_ifma.c's kernel without the bit, or runs rsa_mont64.c
# under it, can name it. A violation of rsa_mont64_addcarry.c's intrinsic,
# its wipes or the define that picks it names rsa-addcarry, because only
# a gcc build for x86-64 runs the rows and the lane builds it with that gcc.
# A violation of rsa_avx2_lanes.h's instructions names rsa-avx2, because
# the AVX2 kernel has a body on x86-64 alone. A violation of x25519_adx.c
# or of the dispatch to it in widemul.h names x25519-adx, and one of
# p256_adx_asm.h or of the dispatch to it in widemul.h and p256.c names
# p256-adx, for the same reason. One of p256_arm64_asm.h or of the
# dispatch to it names p256-arm64, which builds the arm64 binaries with gcc:
# the assembly has a body on arm64 alone, and CI's machines are x86-64. A
# violation of rsa_mont64_adx_asm.h or
# of the dispatch to it in rsa_sign64.c names rsa-adx, for the same
# reason. A violation of sha3_hw.c's x86-64 copy or of the dispatch to it
# in sha3.h names sha3-bmi, for the same reason. A violation of
# sha512_avx2.c's kernel, of the wipe after it or of where its sums lie
# names sha512-avx2, for the same reason, and because the lane builds it
# with gcc, the compiler under which the declared alignment of the sums
# decides where they lie, and under which the Makefile's flag for that
# file decides the order of the kernel's instructions. A violation of the
# kernel's frame budget, or of a wiped length that gcc's frame fits and
# clang's does not, names sha512-stack, which runs the frame-budget lint
# for the x86-64 object that holds the kernel and builds
# bin/sha2_equiv_test with clang for x86-64. A violation of the loop of
# keccak_rounds_inverted or keccak_rounds_andn names sha3-stack. That part
# builds bin/sha3_equiv_test_host and bin/sha3_hw_equiv_test for x86-64
# with the frame pointer, because a Linux build without it has one
# general register more. No runner builds for macOS on x86-64
# (docs/decisions.md 218). A violation of sha3.c's wipe of the stack below
# its entries names sha3-device. That part builds bin/sha3_equiv_test as a
# device object under gcc and clang for x86-64 and arm64 and under gcc for
# mips32r2, whose frames are the deepest (docs/decisions.md 219). A
# violation that only a handshake on one architecture shows names
# x86-loops or arm64-loops. Each part builds and runs the rows of the
# two loops for its architecture alone, which the run with no argument
# reaches only after 20 to 40 minutes of the other parts.
AES_RUNTIME_QEMU_GATES = ["test/docker-aes-runtime-qemu.sh",
                          "test/docker-aes-runtime-qemu.sh x86-kernels",
                          "test/docker-aes-runtime-qemu.sh sha2-equiv",
                          "test/docker-aes-runtime-qemu.sh sha512-avx2",
                          "test/docker-aes-runtime-qemu.sh sha512-stack",
                          "test/docker-aes-runtime-qemu.sh sha3-stack",
                          "test/docker-aes-runtime-qemu.sh arm64-hash-count",
                          "test/docker-aes-runtime-qemu.sh p256-equiv",
                          "test/docker-aes-runtime-qemu.sh keccak",
                          "test/docker-aes-runtime-qemu.sh mlkem-vector",
                          "test/docker-aes-runtime-qemu.sh mldsa-vector",
                          "test/docker-aes-runtime-qemu.sh mlkem-avx2",
                          "test/docker-aes-runtime-qemu.sh mldsa-avx2",
                          "test/docker-aes-runtime-qemu.sh poly1305-avx2",
                          "test/docker-aes-runtime-qemu.sh aead-avx2",
                          "test/docker-aes-runtime-qemu.sh chacha20-avx2",
                          "test/docker-aes-runtime-qemu.sh vector-neon",
                          "test/docker-aes-runtime-qemu.sh sve2",
                          "test/docker-aes-runtime-qemu.sh keccak-neon",
                          "test/docker-aes-runtime-qemu.sh aes-equiv",
                          "test/docker-aes-runtime-qemu.sh ghash-equiv",
                          "test/docker-aes-runtime-qemu.sh rsa-ifma-callers",
                          "test/docker-aes-runtime-qemu.sh rsa-ifma",
                          "test/docker-aes-runtime-qemu.sh rsa-addcarry",
                          "test/docker-aes-runtime-qemu.sh rsa-avx2",
                          "test/docker-aes-runtime-qemu.sh x25519-adx",
                          "test/docker-aes-runtime-qemu.sh p256-adx",
                          "test/docker-aes-runtime-qemu.sh p256-arm64",
                          "test/docker-aes-runtime-qemu.sh widemul-dispatch",
                          "test/docker-aes-runtime-qemu.sh rsa-adx",
                          "test/docker-aes-runtime-qemu.sh sha3-bmi",
                          "test/docker-aes-runtime-qemu.sh sha3-device",
                          "test/docker-aes-runtime-qemu.sh x86-loops",
                          "test/docker-aes-runtime-qemu.sh arm64-loops"]

# What "everything" means, in the order to run it: the two tiers, then
# the targets only the nightly runs. Each entry is (tier, command, reason).
# full_plan() attaches every gate in the tree to the first command, so a
# caller reading the plan's gate list sees the whole set.
FULL_COMMANDS = [
    ("check", "make check", "the one-minute tier: lint, every unit and vector "
                            "binary, the packaged-object export list"),
    ("slow", "make check-slow", "proofs, e2e, the differential, the sequence "
                                "enumeration, the fast violation tier"),
    ("nightly", "make diff-ecdsa", "the ecdsa differential arm"),
    ("nightly", "make diff-pq", "the KEX=pq differential arm"),
    ("nightly", "make diff-webpki", "the TRUST=webpki differential arm"),
    ("nightly", "make handshake-sequence-pq", "the KEX=pq sequence enumeration"),
    ("nightly", "make prove-slow", "the SAT heavyweights"),
    ("nightly", "make test-invariants", "every violation, not only the fast tier"),
    ("nightly", "make lint-wide-multiply-gcc",
     "the codegen gate under the Arm GNU gcc"),
    ("nightly", "make m3-check", "the bare-metal Cortex-M3 roster under QEMU"),
    ("nightly", "make san-check SAN=1 O=0", "the ASan and UBSan lane"),
    ("nightly", "test/docker-mips.sh", "the mips cross lane, which runs "
                                       "cross-check under qemu-mips"),
    ("nightly", "test/docker-riscv32.sh", "the riscv32 cross lane, which runs "
                                          "cross-check under qemu-riscv32"),
    ("nightly", "make ct-taint", "the taint lane, which runs the secret-key operations "
                                 "under Valgrind's Memcheck in CI's arm64 and x86-64 "
                                 "kernels jobs"),
    ("nightly", "make ct-binsec", "the binary lane, which runs BINSEC's checkct over "
                                  "the binaries of test/binsec in ci-slow"),
    ("nightly", "test/docker-aes-runtime-qemu.sh",
     "the host object's qemu lane, which runs the rows of each ch_cfg.cpu "
     "value under qemu-x86_64 on CPU models without the instructions the "
     "value does not name"),
]



def library_source(path):
    """Whether path names a library source: a file directly in src/."""
    return path.startswith("src/") and path.count("/") == 1

def full_plan(mapping, why):
    entries = [Entry("everything", "# " + why,
                     "an unmapped change selects every gate (over-select, "
                     "never miss)")]
    gates = set(mapping.runnable)
    gates |= {f"proof/prove-one.sh {n}" for n in mapping.harnesses}
    gates |= {f"test/{p.name}" for p in ROOT.glob("test/*.sh")}
    gates |= set(AES_RUNTIME_QEMU_GATES)
    gates |= set(CT_BINSEC_GATES)
    # test/avx512-run.sh takes its binary as an argument, and a violation
    # of a library header names both in its catches line.
    gates |= {f"{AVX512_RUN_SCRIPT} bin/{name}" for name in AVX512_RUN_BINARIES}
    for tier, command, reason in FULL_COMMANDS:
        entries.append(Entry("everything", command, reason, (), tier))
    # Every gate the tree holds, carried by the first command so a
    # caller reading the plan's gate list sees the whole set.
    entries[1].gates = sorted(gates)
    return entries


# bin/diff's driver compiled once more per define, and the rows that
# meet real C in that arm alone. The Makefile states each one at the
# target: the P-256 certificate rows at diff-ecdsa, the 1120-byte hybrid
# share at diff-pq, and the empty server_name acknowledgement with the
# three CertificateVerify schemes at diff-webpki. So a change bin/diff
# compiles can break an arm and leave `make diff` green.
DIFF_ARMS = [
    ("make diff-ecdsa", "the ecdsa arm compiles the same driver, and the "
                        "P-256 certificate rows run only there"),
    ("make diff-pq", "the KEX=pq arm compiles the same driver, and the "
                     "1120-byte hybrid share runs only there"),
    ("make diff-webpki", "the TRUST=webpki arm compiles the same driver, and "
                         "the webpki parser rows run only there"),
]


def select_tests(out, sources):
    """Every bin/ target whose sources name a changed file, and every
    script that runs one of those binaries. A bin/ rule lists what it
    compiles, so this is a lookup rather than a guess."""
    mapping = out.mapping
    for path in sources:
        for target in sorted(mapping.sources):
            if path not in mapping.sources[target]:
                continue
            name = target[len("bin/"):]
            if name not in mapping.runnable:
                continue
            if name in mapping.direct_run:
                command = RUN_VIA.get(name, f"make run-{name}")
                out.add("tests", command,
                        f"bin/{name} compiles {path} "
                        f"(the Makefile names it in the recipe)",
                        [name] + WRAPPER_GATES.get(command, []))
            if name == "diff":
                for command, reason in DIFF_ARMS:
                    out.add("differential", command, reason)
            for script in sorted(mapping.script_runs.get(name, ())):
                build = sorted(f"bin/{b}"
                               for b in mapping.script_binaries[script])
                # RAND has no default, and the examples link the packaged
                # object, so a bare make stops at cfg.h's #error. check
                # builds them the same way.
                out.add("tests", "make RAND=extern " + " ".join(build),
                        f"{script} runs these and builds none of them",
                        tier=mapping.tier_of(script, [script]))
                out.add("tests", script,
                        f"{script} runs bin/{name}, which compiles {path}",
                        [script, name])


def select_recipe_gates(out, sources):
    """Every gate that compiles or reads a changed source in its own
    recipe rather than through a bin/ rule.

    The scope is the target's own prerequisites and recipe, expanded, so
    this covers the lanes that write their compile lines out — the three
    differential arms, the Wycheproof suites, the sanitizer lane, the
    Cortex-M3 roster — and the lints whose recipe names its file list,
    such as lint-trust-separation. A target that needs a variable is
    named in NEEDS_VARIABLE above and runs through the commands listed
    there."""
    mapping = out.mapping
    for target in sorted(mapping.gates):
        if target.startswith("bin/") or target in AGGREGATES:
            continue
        scope = mapping.scope(target)
        hit = next((p for p in sources if p in scope), None)
        if hit is None:
            continue
        group = "lint" if target.startswith("lint-") else "tests"
        if target in NEEDS_VARIABLE:
            for command in NEEDS_VARIABLE[target]:
                out.add(group, command,
                        f"the {target} recipe compiles {hit}, and this "
                        f"command supplies the variables it needs")
            continue
        command = GATE_COMMAND.get(target, f"make {target}")
        out.add(group, command, f"the {target} recipe names {hit}",
                WRAPPER_GATES.get(command, []))


def select_proofs(out, csources):
    """Every CBMC harness whose launch line or includes name the file."""
    for path in csources:
        for name in sorted(out.mapping.harnesses):
            tier, sources = out.mapping.harnesses[name]
            if path in sources:
                out.add("proofs", f"make prove-one HARNESS={name}",
                        f"proof/{name}_harness.c compiles {path} "
                        f"(proof/run.sh {tier} tier)",
                        [f"proof/prove-one.sh {name}"])


# The differential arms and the two enumerations, with the gate each one
# runs. Any change under spec/ selects all of them: the differential is
# one binary run per arm, so there is nothing finer to select.
SPEC_GATES = [
    ("make diff", "the spec is the differential's oracle", ["diff"]),
    ("make diff-ecdsa", "the ecdsa arm reads the same oracle", []),
    ("make diff-pq", "the KEX=pq arm reads the same oracle", []),
    ("make diff-webpki", "the TRUST=webpki arm reads the same oracle", []),
    ("make handshake-sequence",
     "the enumeration compares against spec/lean/.lake/build/bin/diffspec",
     ["handshake_sequence_test"]),
    ("make handshake-sequence-pq",
     "the KEX=pq enumeration compares against the same binary",
     ["handshake_sequence_pq"]),
]


def select_spec(out, changed):
    if not any(p.startswith("spec/") for p in changed):
        return
    out.add("differential", "make lint-spec",
            "spec/ changed, and lint-spec bans the escape hatches in the model")
    for command, reason, gates in SPEC_GATES:
        out.add("differential", command, reason, gates)


def select_modes(out, sources, builds, lib):
    """The library builds `make check` runs, one per target in the
    Makefile's CHECK_LIBRARY_BUILDS that runs make (Mapping.library_builds).

    Each target builds the packaged object for one configuration under
    its own defines, and a check-stack target holds that object's frames
    to its own budget, so a source another configuration filters out is
    compiled there and nowhere else — and so is an #ifdef body only that
    configuration's defines keep. tls.c, handshake_auth.c,
    handshake_message.c, handshake_parser.c and handshake_parser_ee.c each
    hold a CH_TRUST_WEBPKI block the default object compiles out, so every
    target that packages the file is selected, not the default one alone.
    The plan runs the target itself, so it runs what check runs, with its
    variables and its stamp."""
    for path in sources:
        for target in sorted(builds):
            commands, compiled = builds[target]
            if path not in compiled:
                continue
            gates = [script for words in commands
                     for script in out.mapping.wrapped.get(" ".join(words), [])]
            out.add("modes", f"make {target}",
                    f"make check runs {target}, and its `make {shlex.join(commands[0])}` "
                    f"compiles {path}", gates)
        # The mode partition reads every axis value's packaged source
        # list, and the webpki rows read git's list of root webpki*.c
        # files, which no make variable holds.
        if path in lib:
            out.add("modes", "make lint-trust-separation",
                    f"{path} is packaged by some object, and this gate holds "
                    f"each axis value to its own source list")


# The files test/lib-pair-check.sh is or compiles. No bin/ rule names
# them, so the script is the one gate that reads them.
LIB_PAIR_FILES = {"test/lib-pair-check.sh", "test/lib_pair_half.c",
                  "test/lib_pair_main.c", "test/lib_pair.h"}


def select_pairs(out, changed, lib):
    """test/lib-pair-check.sh, which links two packaged objects of
    different transports into one image: a source some object packages
    can break it, and so can the files the script compiles."""
    for path in changed:
        if path in lib or path in LIB_PAIR_FILES:
            out.add("modes", "test/lib-pair-check.sh",
                    f"{path} is packaged by some object or compiled by the "
                    f"script, and the script links objects of two "
                    f"transports into one image",
                    ["test/lib-pair-check.sh"])


# The OpenSSL API (docs/decisions.md 256): the layer in openssl/, its
# tests and its scripts. No packaged object compiles the layer's sources
# and no bin/ rule names them.
# The layer and its C tests, which make lint-zig-build compiles too, and
# the scripts beside them, which it does not run.
OPENSSL_API_SOURCES = ("openssl/", "test/openssl_api")
OPENSSL_API_PREFIXES = OPENSSL_API_SOURCES + ("test/openssl-api",)
OPENSSL_API_BUILD = "check-openssl-api"
OPENSSL_API_SCRIPT = "test/openssl-api.sh"
# The layer's tests read the memory table of this document
# (test/openssl_api_memory_tests.h).
OPENSSL_API_DOCUMENT = "docs/openssl.md"
# test/violations.py runs a path, and a make target is not a path, so
# this script runs san-openssl-api's tests at API 3 for a violation
# whose fault only the sanitizers stop on every compiler.
OPENSSL_API_SAN_SCRIPT = "test/openssl-api-san-check.sh"


def select_openssl_api(out, changed, builds):
    """The OpenSSL API's three gates. make check's check-openssl-api
    builds the layer over one packaged object at both lines of the API
    and runs its tests. san-openssl-api runs those tests under the
    sanitizers. test/openssl-api.sh holds the layer to OpenSSL's headers,
    demo programs and peers. A file of the layer can break all three, and
    so can a source that object packages, because the layer makes that
    object's calls. Where the compiler fails the host test the first two
    print a SKIP line, as they do when make check and san-check run
    them."""
    commands, compiled = builds.get(OPENSSL_API_BUILD, ((), set()))
    gates = [script for words in commands
             for script in out.mapping.wrapped.get(" ".join(words), [])]
    if OPENSSL_API_DOCUMENT in changed:
        why = (f"{OPENSSL_API_DOCUMENT} holds the memory table, and the layer's "
               f"tests hold each row to a measurement")
        out.add("modes", f"make {OPENSSL_API_BUILD}", f"{why}, and this target runs them",
                gates)
        out.add("tests", "make san-openssl-api",
                f"{why}, and this target runs them under the sanitizers")
    for path in changed:
        if not (path.startswith(OPENSSL_API_PREFIXES) or path in compiled):
            continue
        why = (f"{path} is a file of the OpenSSL API, or a source the "
               f"object under it packages")
        out.add("modes", f"make {OPENSSL_API_BUILD}",
                f"{why}, and this target builds the layer and runs its tests", gates)
        out.add("tests", "make san-openssl-api",
                f"{why}, and this target runs the layer's tests under the sanitizers")
        out.add("tests", OPENSSL_API_SCRIPT,
                f"{why}, and the script holds the layer to OpenSSL's headers, "
                f"demo programs and peers", [OPENSSL_API_SCRIPT])
        out.add("tests", f"make {script_target(OPENSSL_API_SAN_SCRIPT)}",
                f"{why}, and this command runs the layer's tests at API 3 under the "
                f"sanitizers, as {OPENSSL_API_SAN_SCRIPT} does", [OPENSSL_API_SAN_SCRIPT])


# test/docker-aes-runtime-qemu.sh runs test/aes-runtime-qemu.sh, which
# compiles x86-64 and arm64 copies of these binaries into bin/qemu/ and
# bin/qemu-arm64/ and runs them under qemu-x86_64 and qemu-aarch64
# (docs/decisions.md 81, 89, 90, 93 and 94). No make rule builds the
# copies. The script asks make for each binary's source list and names its
# test files itself, and the sources of these 32 rules hold every
# file it compiles.
AES_RUNTIME_QEMU_BINARIES = ("bin/aes_runtime_test", "bin/quic_loop_aes",
                             "bin/webpki_loop_aes", "bin/quic_test_hw",
                             "bin/x86_kernels_test", "bin/sha2_equiv_test",
                             "bin/hash_runtime_test", "bin/hash_runtime_exporter_test",
                             "bin/p256_equiv_test", "bin/sha3_hw_equiv_test",
                             "bin/mlkem_hw_equiv_test", "bin/mlkem_vector_equiv_test",
                             "bin/mlkem_avx2_equiv_test", "bin/poly1305_equiv_test",
                             "bin/tcp_blocking_loop_host", "bin/webpki_auth_host",
                             "bin/aes_equiv_test", "bin/rsa_addcarry_equiv_test",
                             "bin/rsa_sign_equiv_test", "bin/rsa_avx2_equiv_test",
                             "bin/ghash_equiv_test", "bin/x25519_adx_equiv_test",
                             "bin/widemul_runtime_test", "bin/p256_adx_equiv_test",
                             "bin/p256_adx_verify_equiv_test", "bin/p256_arm64_equiv_test",
                             "bin/p256_arm64_verify_equiv_test", "bin/mldsa_vector_equiv_test",
                             "bin/mldsa_runtime_test", "bin/rsa_mont64_adx_test",
                             "bin/sha3_equiv_test_host", "bin/sha3_equiv_test")
AES_RUNTIME_QEMU_FILES = {"test/aes-runtime-qemu.sh", "test/docker-aes-runtime-qemu.sh"}


# The sources test/hash-builds.sh compiles. hash_hw.h and keccak_hw.h,
# which the copies include, are library headers and select every gate.
HASH_BUILDS_SOURCES = {"src/sha256.c", "src/sha512.c", "src/sha512_compress.c", "src/sha512_compress_blocks.c",
                       "src/hkdf.c", "src/keysched.c",
                       "src/sha256_hw.c", "src/sha512_hw.c", "src/sha512_avx2.c", "src/hkdf_hw.c", "src/keysched_hw.c",
                       "src/sha3.c", "src/mlkem.c", "src/mlkem_poly.c", "src/mlkem_sample.c", "src/mlkem_poly_native.c",
                       "src/mlkem_avx2.c", "src/sha3_hw.c"}


# The sources, beside chacha20.c and poly1305.c, whose entries
# test/chacha-builds.sh holds to the word of their own frame
# (docs/decisions.md 293). ct.h, which defines the word, is a library
# header and selects every gate.
FRAME_WORD_SOURCES = {"src/sha256.c", "src/sha512.c", "src/sha3.c", "src/x25519.c", "src/x25519_wide.c",
                      "src/gcm_hw.c", "src/gcm_vaes.c"}


def select_aes_runtime_qemu(out, changed):
    """test/docker-aes-runtime-qemu.sh: a source the lane compiles can
    break it, and so can the two scripts."""
    compiled = set().union(*(out.mapping.sources.get(b, set())
                             for b in AES_RUNTIME_QEMU_BINARIES))
    for path in changed:
        if path in compiled or path in AES_RUNTIME_QEMU_FILES:
            out.add("tests", "test/docker-aes-runtime-qemu.sh",
                    f"{path} is compiled or run by the host object's qemu lane, "
                    f"which runs each ch_cfg.cpu value's rows on CPU models without "
                    f"the instructions the value does not name",
                    AES_RUNTIME_QEMU_GATES)


# test/avx512-run.sh runs one binary on a CPU with what CH_CPU_AVX512
# names, or under Intel SDE where SDE64 names it (docs/decisions.md 130).
# The violations that only a run of a 512-bit kernel sees name it with the
# binary: the AES-GCM kernel, the one-pass AEAD, the wipe below
# chacha20_xor_cpu after the ChaCha20 kernel (docs/decisions.md 274) and
# the kernel's depth at -Os (docs/decisions.md 377),
# the four-way Keccak's AVX-512VL form (docs/decisions.md 311), and
# ML-DSA-87's eight-way Keccak and sixteen lanes (docs/decisions.md 318).
# The script runs no make, so a source that binary compiles, or the script
# itself, selects the build of the binary and the run, which carries the
# violations' catches line as its gate.
AVX512_RUN_BINARIES = ("gcm_avx512_equiv_test", "aead_avx512_equiv_test", "residue_diff_host",
                       "mlkem_avx2_equiv_test", "mldsa_avx2_equiv_test",
                       "mldsa_vector_equiv_test", "chacha20_equiv_test_os")
AVX512_RUN_SCRIPT = "test/avx512-run.sh"


def select_avx512_runs(out, changed):
    """test/avx512-run.sh: a source its binary compiles can break the
    run, and so can the script."""
    for name in AVX512_RUN_BINARIES:
        compiled = out.mapping.sources.get(f"bin/{name}", set())
        hits = [p for p in changed if p in compiled or p == AVX512_RUN_SCRIPT]
        if not hits:
            continue
        out.add("tests", f"make RAND=extern bin/{name}",
                f"{AVX512_RUN_SCRIPT} runs bin/{name} and builds nothing")
        command = f"{AVX512_RUN_SCRIPT} bin/{name}"
        out.add("tests", command,
                f"{hits[0]} is compiled or run by bin/{name}, which "
                f"{AVX512_RUN_SCRIPT} runs on a CPU with what CH_CPU_AVX512 "
                f"names or under Intel SDE", [command])


# test/ct-taint.sh runs make ct-taint, the taint lane, which links
# bin/ct_taint_test and runs it under Valgrind's Memcheck
# (docs/decisions.md 155). No check runs the target, because it needs
# Valgrind, so a source the binary compiles, or the script, selects it here.
CT_TAINT_SCRIPT = "test/ct-taint.sh"


def select_ct_taint(out, changed):
    """test/ct-taint.sh: a source bin/ct_taint_test compiles can break the
    lane, and so can the script."""
    compiled = out.mapping.sources.get("bin/ct_taint_test", set())
    hits = [p for p in changed if p in compiled or p == CT_TAINT_SCRIPT]
    if hits:
        out.add("tests", f"make {script_target(CT_TAINT_SCRIPT)}",
                f"{hits[0]} is compiled or run by bin/ct_taint_test, which the "
                f"taint lane runs under Valgrind's Memcheck", [CT_TAINT_SCRIPT])


# test/ct-binsec.sh builds the binaries of test/binsec from the sources
# make print-binsec-srcs names, and runs BINSEC's checkct on each in
# docker (docs/decisions.md 350). No check runs it, so a source a row
# compiles, a file of test/binsec, the script and the arm64 generator
# select it here. A violation names the row that catches it, so the run
# carries each row as a gate.
CT_BINSEC_SCRIPT = "test/ct-binsec.sh"
CT_BINSEC_ROWS = ("x25519-rv32im", "x25519-m3", "mlkem-rv32im", "mlkem-refused-rv32im",
                  "mlkem-m3", "mlkem-refused-m3", "mlkem-x86-64", "mlkem-refused-x86-64",
                  "mlkem-arm64", "mlkem-refused-arm64")
CT_BINSEC_GATES = [CT_BINSEC_SCRIPT] + [f"{CT_BINSEC_SCRIPT} {row}" for row in CT_BINSEC_ROWS]
CT_BINSEC_FILES = {CT_BINSEC_SCRIPT, "tools/binsec_arm64.py"}


@functools.cache
def ct_binsec_sources():
    """The sources print-binsec-srcs names, which the rows compile. The
    Makefile does not change while a plan is read, so make runs once."""
    r = run("make", "-s", "--no-print-directory", "print-binsec-srcs")
    if r.returncode != 0:
        raise SystemExit(f"impact: make print-binsec-srcs failed: {r.stderr.strip()}")
    return set(r.stdout.split())


def select_ct_binsec(out, changed):
    """test/ct-binsec.sh: a source a row compiles can break the lane, and so
    can a driver, the script and the arm64 generator."""
    lane = [p for p in changed if p in CT_BINSEC_FILES or p.startswith("test/binsec/")]
    sources = [p for p in changed if library_source(p)]
    hits = lane + sorted(set(sources) & ct_binsec_sources()) if sources else lane
    if hits:
        out.add("tests", CT_BINSEC_SCRIPT,
                f"{hits[0]} is compiled or run by test/ct-binsec.sh, which runs BINSEC's "
                f"checkct over the binaries of test/binsec", CT_BINSEC_GATES)


# test/script-builds.sh builds the programs the bench and platform
# scripts compile from source lists of their own (docs/decisions.md 88).
# Any library source can gain a call into a file one of those lists leaves
# out, and each script it runs, bench/openssl.sh, which two of them
# source, and the sources under bench/ and test/qemu/ those scripts
# compile, can break a build of its own.
# tools/bench-numbers.py and the files it imports, which render bench/'s
# CSVs into the tables and charts lint-bench-numbers compares.
BENCH_NUMBER_TOOLS = {"tools/bench-numbers.py", "tools/bench_handshake.py",
                      "tools/bench_record.py", "tools/bench_scoreboard.py",
                      "tools/inplace_chart.py", "tools/speed_chart.py",
                      "tools/speed_history.py", "tools/speed_release.py",
                      "tools/charts_release.sh"}

SCRIPT_BUILDS_FILES = {"test/script-builds.sh", "bench/aead.sh", "bench/record.sh",
                       "bench/primitives.sh", "bench/openssl.sh", "test/qemu-m3.sh",
                       "bench/inplace.sh", "bench/cpu_value.sh", "bench/neoverse.sh"}


def select_script_builds(out, changed):
    """test/script-builds.sh: every library source, the scripts it runs,
    and the C under bench/ and test/qemu/ they compile."""
    for path in changed:
        root_source = library_source(path) and path.endswith(".c")
        script_source = (path.startswith(("bench/", "test/qemu/"))
                         and path.endswith((".c", ".h")))
        if root_source or script_source or path in SCRIPT_BUILDS_FILES:
            out.add("tests", "test/script-builds.sh",
                    f"{path} is compiled or run by test/script-builds.sh, which "
                    f"builds what scripts compile from their own source lists",
                    ["test/script-builds.sh"])


# The files make lint-zig-build reads beside the packaged sources: the Zig
# build, the Zig API the package's module is built from, the localizer it
# runs, what its scripts compile, the helper that lists the lengths
# the public headers name, and the corpus the loops take the r2 chain
# from. The Zig project under test/zig-consumer/ is selected by its
# prefix below.
ZIG_API_FILES = {"chapulin.zig", "chapulin_tcp.zig", "chapulin_quic.zig",
                 "chapulin_quic_token.zig", "chapulin_ticket.zig", "chapulin_pem.zig",
                 "chapulin_dnssec.zig", "chapulin_cpu.zig", "chapulin_cfg.zig",
                 "chapulin_identity.zig", "chapulin_session.zig", "chapulin_tcp_io.zig"}
ZIG_BUILD_FILES = {"build.zig", "build.zig.zon", "test/zig-build-check.sh",
                   "test/zig-cache-check.sh",
                   "test/localize-check.sh", "test/build_test.c",
                   "tools/public-constants.py",
                   "test/webpki_corpus.h"} | LIB_PAIR_FILES | ZIG_API_FILES


def select_zig(out, changed, lib):
    """make lint-zig-build, which builds packaged objects with build.zig and
    holds each to make's: a source some object packages can break it, and
    so can the Zig build, the localizer and the files its scripts compile.
    It builds the OpenSSL API too, and runs the layer's tests over it.
    test/zig-cache-check.sh is its third script, which holds the choice of
    the Zig cache directory."""
    for path in changed:
        if (path in lib or path in ZIG_BUILD_FILES
                or path.startswith(("tools/localize_", "test/localize/", "test/zig-consumer/")
                                   + OPENSSL_API_SOURCES)):
            out.add("modes", "make lint-zig-build",
                    f"{path} is packaged by some object or read by the Zig "
                    f"build's check, which builds objects both ways",
                    ["test/zig-build-check.sh", "test/localize-check.sh",
                     "test/zig-cache-check.sh"])
        # test/tx-record-builds.sh runs build.zig's TX_RECORD refusals
        # beside make's and the headers'. A library header or the Makefile
        # selects every gate already, so the Zig build and the script are
        # the paths left to name.
        if path in ("build.zig", "build.zig.zon", "test/tx-record-builds.sh"):
            out.add("tests", "test/tx-record-builds.sh",
                    f"{path} is read by the TX_RECORD script, which holds "
                    f"build.zig's refusals to make's",
                    ["test/tx-record-builds.sh"])
        # test/widemul-builds.sh does the same for a host object's two
        # multiplies and its wide X25519 field: the lists build.zig writes
        # for it, and its refusals of a WIDEMUL value and of the X25519
        # option (docs/decisions.md 87 and 89).
        if path in ("build.zig", "build.zig.zon", "test/widemul-builds.sh"):
            out.add("tests", "test/widemul-builds.sh",
                    f"{path} is read by the widening-multiply script, which "
                    f"holds build.zig's lists and refusals to make's",
                    ["test/widemul-builds.sh"])
        # test/host-builds.sh does the same for the host test: the define
        # build.zig writes for each target, beside the Makefile's and
        # cpu_cfg.h's (docs/decisions.md 89).
        if path in ("build.zig", "build.zig.zon", "test/host-builds.sh"):
            out.add("tests", "test/host-builds.sh",
                    f"{path} is read by the host test's script, which holds "
                    f"build.zig's host test to make's and cpu_cfg.h's",
                    ["test/host-builds.sh"])


def select_codegen(out, csources, lib):
    """The gates that read what the compiler emits rather than the
    source: the per-file multiply and branch ceilings, the runtime-call
    allowlist, and the two cross lanes that run the roster elsewhere."""
    mapping = out.mapping
    codegen = set(mapping.variables.get("CODEGEN_SRCS", "").split())
    cross = mapping.scope("cross-check")
    for path in csources:
        if path in codegen:
            for script in ("test/lint-wide-multiply.sh",
                           "test/lint-wide-multiply-gcc.sh",
                           "test/lint-runtime-symbols.sh"):
                out.add("codegen", f"make {script_target(script)}",
                        f"{path} is in CODEGEN_SRCS, whose emitted code "
                        f"{script} holds at its recorded ceiling", [script])
        if path in codegen or path in cross:
            for script in ("test/docker-mips.sh", "test/docker-riscv32.sh"):
                out.add("codegen", script,
                        f"the lane compiles {path} and runs it under its "
                        f"own toolchain", [script])
        if path in lib:
            out.add("codegen", "make lint-codegen-partition",
                    f"{path} must be in exactly one of the two gate lists")


def select_runners(out, changed):
    """The make targets whose recipe names a changed helper script.

    A Python or shell helper under tools/, test/, proof/ or bench/ has
    no prerequisite list, so the recipe that names it is the only
    statement of which gate it belongs to. A recipe that runs the helper
    and one that lints it both count: either can fail on the change."""
    helpers = [p for p in changed if p.endswith((".py", ".sh"))]
    for path in helpers:
        for target in sorted(out.mapping.rules):
            if target.startswith("bin/") or target in AGGREGATES:
                continue
            _prereqs, recipe = out.mapping.rules[target]
            if not any(path in expand(line, out.mapping.variables)
                       for line in recipe):
                continue
            if target in NEEDS_VARIABLE:
                for command in NEEDS_VARIABLE[target]:
                    out.add("lint", command,
                            f"the {target} recipe names {path}, and this "
                            f"command supplies the variables it needs")
                continue
            command = GATE_COMMAND.get(target, f"make {target}")
            out.add("lint", command, f"the {target} recipe names {path}",
                    WRAPPER_GATES.get(command, []))


def select_violations(out, changed):
    """Every violation that edits a changed file, and every violation
    the change itself adds or edits."""
    names = sorted(n for n, (f, _c) in out.mapping.violations.items()
                   if f in changed)
    if names:
        out.add("violations", "python3 test/violations.py " + " ".join(names),
                f"{len(names)} violation(s) edit these files; each requires "
                f"its target to fail")
    edited = sorted(pathlib.Path(p).stem for p in changed
                    if p.startswith("test/violations/"))
    if edited:
        out.add("violations", "python3 test/violations.py " + " ".join(edited),
                "the changed violations themselves")


# Lints that read every tracked .c and .h, so any source change selects
# them. The one that reads the library sources alone is below.
# The third element, where one is present, names the wrapper script a
# test/violations entry can put on its catches line for that same gate,
# so the violation the lint catches counts as covered by this command.
SOURCE_LINTS = [
    ("make lint-size", "every tracked .c and .h stays under 500 lines", ()),
    ("make lint-format", "clang-format covers every source", ()),
    ("make lint-tidy", "clang-tidy reads $(LINT_C) and $(HDRS)", ("test/lint-tidy.sh",)),
    ("make lint-cppcheck", "cppcheck reads $(LINT_C)", ("test/lint-cppcheck.sh",)),
    ("make lint-invariants", "semgrep scans every tracked .c and .h",
     ("test/lint-invariants.sh",)),
]


def select_lints(out, changed, csources, lib):
    for command, reason, gates in SOURCE_LINTS if csources else []:
        out.add("lint", command, reason, list(gates))
    if any(p in ZIG_API_FILES for p in changed):
        out.add("lint", "make lint-size",
                "the Zig API's files stay under 500 lines, as the C does")
    # lint-proof-cover asks which shipped source a harness proves, so a
    # library source selects it and a test main does not. It also reads
    # every library source, a source no build packages yet included
    # (tools/proof-cover.py's NOT_YET_PACKAGED), so a .c file in src/ selects
    # it too. The frame budget
    # is per packaged object, so select_modes above runs the frame-budget
    # check of each object that compiles a source instead of one
    # lint-stack for every source.
    for path in csources:
        if path in lib or (library_source(path) and path.endswith(".c")):
            out.add("lint", "make lint-proof-cover",
                    f"{path} is a library source, so it needs a build that packages "
                    f"it and a full harness or an audit entry",
                    ["test/lint-proof-cover.sh"])
    # lint-exact-fill reads the .c files in src/, so a library source selects it
    # whether or not the packaged object carries that source: the lint
    # judges the reader, not the object.
    for path in csources:
        if library_source(path):
            out.add("lint", "make lint-exact-fill",
                    f"{path} is a library source, and tools/exact-fill.py reads "
                    f"every reader in one",
                    ["test/lint-exact-fill.sh"])
            break
    # The three gates that read the mode's own files. lint-quic-partition
    # compiles each quic file and checks which build keeps it;
    # lint-quic-surface compares quic.h against docs/quic.md's interface
    # table, against the stubs test/quic_stub_test.c would call if any
    # were left, and against the sources that may include each AES key
    # header; bin/quic_driver_test is
    # the build itself, which INV-26 turns into a check of its own, since
    # ch_quic holds no key and the key type is incomplete outside three
    # sources, so a write to a key field elsewhere does not compile. All
    # three read the .c files as well as the headers, so a root quic path
    # selects them whichever suffix it carries. The AES and GCM sources a
    # SUITE=aesgcm build compiles carry no quic prefix, because that build
    # compiles them over TCP too, and the same three gates still read them:
    # INV-26 holds their keys, and lint-quic-partition judges each with the
    # suite's defines. So an aes*, gcm* or ghash* path in src/ selects
    # them as well. quic_aes_soft.c, which a suite build refuses, keeps
    # the prefix and is selected through it.
    quic_root = [p for p in csources if library_source(p)
                 and p.startswith(("src/quic", "src/aes", "src/gcm", "src/ghash"))]
    if quic_root:
        out.add("lint", "make lint-quic-partition",
                "a root quic, AES or GCM source changed, and this gate holds "
                "each such file to the build that compiles it",
                ["test/lint-quic-partition.sh"])
        out.add("unit", "make bin/quic_driver_test",
                "the compiler is half of INV-26: a key field the session no "
                "longer holds names nothing",
                ["test/quic-builds.sh"])
    # handshake_message.c holds the refusal of SUITE=aesgcm in a raw or ca
    # client (docs/decisions.md entry 45), and test/quic-builds.sh compiles
    # that file on both sides of the refusal, beside ct.h's two.
    if "src/handshake_message.c" in csources:
        out.add("tests", "test/quic-builds.sh",
                "handshake_message.c refuses the AES suite in a raw or ca "
                "client, and this script compiles it either side of that",
                ["test/quic-builds.sh"])
    # chacha20.c calls the vector ChaCha20 only in a host object, and
    # test/chacha-builds.sh compiles it either side of that define, beside
    # chacha20_vector.h's two refusals, and reads which path each of its
    # two entries calls. A device object's poly1305.c calls no vector
    # path, and the script compiles it under each multiply.
    if "src/chacha20.c" in csources:
        out.add("tests", "test/chacha-builds.sh",
                "chacha20.c calls the vector paths in a host object alone, and "
                "this script compiles it either side of that define",
                ["test/chacha-builds.sh"])
    # chacha20_avx2.c turns AVX2 on for its own functions alone, and the
    # script compiles it for x86-64 with no instruction flag and requires
    # the kernel there (docs/decisions.md 90).
    if "src/chacha20_avx2.c" in csources:
        out.add("tests", "test/chacha-builds.sh",
                "chacha20_avx2.c turns AVX2 on for its own functions, and this "
                "script compiles it for x86-64 with no instruction flag",
                ["test/chacha-builds.sh"])
    # chacha20_avx512.c does the same for AVX-512F, and the script requires
    # its call to avx512_wipe_registers.
    if "src/chacha20_avx512.c" in csources:
        out.add("tests", "test/chacha-builds.sh",
                "chacha20_avx512.c turns AVX-512F on for its own functions, and this "
                "script compiles it for x86-64 with no instruction flag",
                ["test/chacha-builds.sh"])
    # aead_avx512.c turns AVX-512F and IFMA on for its own functions, and
    # the script requires the register wipe at the end of its seal
    # (docs/decisions.md 226).
    if "src/aead_avx512.c" in csources:
        out.add("tests", "test/chacha-builds.sh",
                "aead_avx512.c turns AVX-512F and IFMA on for its own functions, and "
                "this script requires its seal's call to avx512_wipe_registers",
                ["test/chacha-builds.sh"])
    # avx512_wipe.c holds the one block of assembly that zeros the AVX-512
    # registers, and the script compiles it for x86-64 and requires a zeroing
    # instruction for each register.
    if "src/avx512_wipe.c" in csources:
        out.add("tests", "test/chacha-builds.sh",
                "avx512_wipe.c zeros the AVX-512 registers, and this script "
                "requires its instruction for each register on x86-64",
                ["test/chacha-builds.sh"])
    # poly1305_avx2.c does the same for the AVX2 Poly1305, and the script
    # requires the kernel in its native copy for x86-64 and nowhere else
    # (docs/decisions.md 110).
    if set(csources) & {"src/poly1305_avx2.c", "src/poly1305_avx2_native.c", "src/poly1305_ifma.c",
                        "src/poly1305_ifma_native.c"}:
        out.add("tests", "test/chacha-builds.sh",
                "poly1305_avx2.c turns AVX2 on for its own functions, and this "
                "script compiles its native copy for x86-64 with no instruction flag",
                ["test/chacha-builds.sh"])
    # record.c builds a record's nonce in nonce_of, which is never inlined,
    # and the script requires rec_seal and rec_open to call it in a host
    # object for x86-64 and for arm64 (docs/decisions.md 292).
    if "src/record.c" in csources:
        out.add("tests", "test/chacha-builds.sh",
                "record.c builds a record's nonce out of line, and this script "
                "requires rec_seal and rec_open to call nonce_of",
                ["test/chacha-builds.sh"])
    # An entry that calls its body and then the wipe below writes zero to
    # the word of its own frame on x86-64, and the script requires that of
    # each such entry by name (docs/decisions.md 293).
    for path in sorted(FRAME_WORD_SOURCES & set(csources)):
        out.add("tests", "test/chacha-builds.sh",
                f"{path} holds an entry that wipes the stack below, and this script "
                f"requires the entry to write zero to the word of its own frame",
                ["test/chacha-builds.sh"])
    # mlkem.c calls the vector NTT in a host object alone, and
    # test/mlkem-builds.sh compiles it either side of that define and
    # reads which transforms it calls (docs/decisions.md 101), and which
    # entries the copy for the four-way Keccak calls (107). The script also
    # reads every library source for an include of keccak_avx2.h or a call
    # into it, so a change to any library source selects it.
    if set(csources) & {"src/mlkem.c", "src/mlkem_avx2.c", "src/keccak_avx2.c"}:
        out.add("tests", "test/mlkem-builds.sh",
                "mlkem.c calls the vector NTT in a host object alone, and this "
                "script compiles it either side of that define",
                ["test/mlkem-builds.sh"])
    elif any(library_source(p) for p in csources):
        out.add("tests", "test/mlkem-builds.sh",
                "a library source changed, and this script requires that none but "
                "keccak_avx2.c and mlkem_avx2.c reach the four-way Keccak",
                ["test/mlkem-builds.sh"])
    # test/hash-builds.sh compiles the hash sources, their copies,
    # sha256_hw.c, sha512_hw.c and sha3_hw.c, either side of
    # -DCH_CPU_RUNTIME and for x86-64 and arm64 with no instruction flag,
    # and reads which file holds each hash's instructions and which hash
    # each copy calls (docs/decisions.md 93 and 99).
    for path in sorted(HASH_BUILDS_SOURCES & set(csources)):
        out.add("tests", "test/hash-builds.sh",
                f"{path} is compiled by this script, which holds each hash's "
                f"instructions to its file and each copy to the hash it calls",
                ["test/hash-builds.sh"])
    if "src/poly1305.c" in csources:
        out.add("tests", "test/chacha-builds.sh",
                "a device object's poly1305.c calls no vector path, and this "
                "script compiles it under each multiply",
                ["test/chacha-builds.sh"])
        out.add("tests", "test/widemul-builds.sh",
                "poly1305.c's native copy calls the vector Poly1305 in a host "
                "object, and this script compiles both copies as that object does",
                ["test/widemul-builds.sh"])
    # rsa_mont.c calls rsa_mont64.c's arithmetic in a host object alone
    # (docs/decisions.md 95). Both arms give the same bytes, so no test of
    # the verifiers tells which one an object compiled, and the script
    # compiles the file either side of the define and reads its calls. It
    # reads rsa_mont64.c's calls into rsa_mont64_addcarry.c's rows the same
    # way (docs/decisions.md 122). It also compiles rsa_ifma.c, rsa_avx2.c
    # and rsa_mont.c's calls into them for x86-64 and arm64, and reads every
    # library source for an include of rsa_ifma.h or rsa_avx2.h or a call into
    # either, so a change to any library source selects it.
    if set(csources) & {"src/rsa_mont.c", "src/rsa_mont64.c", "src/rsa_mont64_blocks.c",
                        "src/rsa_mont64_addcarry.c", "src/rsa_ifma.c", "src/rsa_avx2.c"}:
        out.add("tests", "test/widemul-builds.sh",
                "rsa_mont.c calls the 64-bit arithmetic in a host object "
                "alone, and this script compiles it either side of that define",
                ["test/widemul-builds.sh"])
    elif any(library_source(p) for p in csources):
        out.add("tests", "test/widemul-builds.sh",
                "a library source changed, and this script requires that none but "
                "rsa_mont.c include rsa_ifma.h or call rsa_ifma_public",
                ["test/widemul-builds.sh"])
    # p256.c hands a signature to p256_wide_verify.c in a host object alone
    # (docs/decisions.md 96). Both arms give the same verdict, so no test
    # of the verifier tells which one an object compiled, and the script
    # compiles the file either side of the define and reads its call.
    if "src/p256.c" in csources or "src/p256_wide_verify.c" in csources:
        out.add("tests", "test/widemul-builds.sh",
                "p256.c calls the wide verifier in a host object alone, and "
                "this script compiles it either side of that define",
                ["test/widemul-builds.sh"])
    # The same for P-384 (docs/decisions.md 97): p384.c hands a signature
    # to p384_wide_verify.c in a host object alone, and p384_field.c has a
    # body in a device object alone.
    p384_files = {"src/p384.c", "src/p384_field.c", "src/p384_wide_field.c", "src/p384_wide_point.c",
                  "src/p384_wide_verify.c"}
    if p384_files & set(csources):
        out.add("tests", "test/widemul-builds.sh",
                "p384.c calls the 64-bit verifier in a host object alone, and "
                "this script compiles it and p384_field.c either side of that "
                "define",
                ["test/widemul-builds.sh"])
    # lint-quic-surface also reads every library source for an include of a
    # key header, aes_public_key.h, aes_traffic_key.h or aes_schedule.h,
    # outside the files each one names, so any library source selects it.
    if any(library_source(p) for p in csources) or "docs/quic.md" in changed:
        out.add("lint", "make lint-quic-surface",
                "quic.h and docs/quic.md must name one public surface, and "
                "only the sources each AES key header names may include it",
                ["test/lint-quic-surface.sh"])
    if any(p.endswith(".sh") or p.startswith(".githooks/") for p in changed):
        out.add("lint", "make lint-shellcheck",
                "shellcheck reads every tracked script")
    if any(p in ("proof/run.sh", "test/prove-status-check.sh") for p in changed):
        out.add("lint", "make lint-prove-status",
                "proof/run.sh must report each harness's own verdict",
                ["test/prove-status-check.sh"])
    if any(p.startswith("proof/") for p in changed):
        out.add("lint", "make lint-matrix",
                "the nightly matrix must name every slow launch line",
                ["test/lint-matrix.sh"])
        out.add("lint", "make lint-proof-cover",
                "a harness change moves what the signed-overflow claim rests on",
                ["test/lint-proof-cover.sh"])
        out.add("lint", "make proof-coverage",
                "a harness with no launch line proves nothing")
        out.add("lint", "make proof-reach-smoke",
                "check runs one cover pass through proof/coverage.py --reach, "
                "on the epoch harness")
    if any(p.startswith("test/violations/") for p in changed):
        out.add("lint", "make lint-violation-builds",
                "a script target must name the binaries it runs")
    # tools/shard-matrix.py splits the violations through test/violations.py
    # --shard, and no recipe names that file for lint-matrix.
    if "test/violations.py" in changed:
        out.add("lint", "make lint-matrix",
                "each sharded job's parts must split the violations",
                ["test/lint-matrix.sh"])
    if any(p.startswith("docs/") or p in ("README.md", "SECURITY.md",
                                          "CONTRIBUTING.md") for p in changed):
        out.add("lint", "make lint-docs", "the README must name every document")
    if any(p.startswith(("docs/", "bench/")) or p == "README.md" or p in BENCH_NUMBER_TOOLS
           for p in changed):
        out.add("lint", "make lint-bench-numbers",
                "the published memory numbers come from bench/",
                ["test/lint-bench-numbers.sh"])
    # tools/toolchain-pins.py holds README.md's "Tested compilers" box to
    # the pins (INV-95); a pin edit already selects every gate.
    if any(p in ("README.md", "tools/toolchain-pins.py") for p in changed):
        out.add("lint", "make lint-pins",
                "the README must name the compilers the pins select",
                ["test/lint-pins.sh"])
    if "docs/verification.md" in changed:
        out.add("lint", "make proof-coverage",
                "docs/verification.md must name every launched harness at its tier")
    if any(p in ("docs/verification.md", "tools/wycheproof-total.py",
                 "test/gen_wycheproof.py") for p in changed):
        out.add("lint", "make check-wycheproof",
                "docs/verification.md must state the Wycheproof total the vectors hold")
    out.add("lint", "make lint-issue-links",
            "every issue reference carries its full URL, in any changed file")
    out.add("lint", "make lint-conflict-markers",
            "no tracked file keeps a merge marker")


def plan(changed, mapping):
    """The gates the changed paths can break."""
    changed = sorted(set(changed))
    for path in changed:
        why = is_wide(path, mapping)
        if why:
            return full_plan(mapping, why)
        if not known(path):
            return full_plan(mapping,
                             f"{path} matches no rule in "
                             f"tools/impact_select.py")
    out = Plan(mapping)
    # Two lists, because two questions are asked of them: the lints below
    # read the tracked .c and .h files, and a recipe compiles .cpp and
    # .hpp as well (test/hpp_test.cpp, chapulin.hpp).
    sources = [p for p in changed if p.endswith(SUFFIXES)]
    csources = [p for p in changed if p.endswith((".c", ".h"))]
    lib = mapping.lib_sources()
    select_tests(out, sources)
    select_recipe_gates(out, sources)
    select_proofs(out, csources)
    select_spec(out, changed)
    select_modes(out, sources, mapping.library_builds(), lib)
    select_pairs(out, changed, lib)
    select_openssl_api(out, changed, mapping.library_builds())
    select_aes_runtime_qemu(out, changed)
    select_avx512_runs(out, changed)
    select_ct_taint(out, changed)
    select_ct_binsec(out, changed)
    select_script_builds(out, changed)
    select_zig(out, changed, lib)
    select_codegen(out, csources, lib)
    select_runners(out, changed)
    select_violations(out, changed)
    select_lints(out, changed, csources, lib)
    return out.entries
