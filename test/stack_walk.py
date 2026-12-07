#!/usr/bin/env python3
"""Checks that bench/stack.py follows a call and a tail call, keeps apart
two static functions of one name, and compiles what make packages.

Run from the repository root:
python3 test/stack_walk.py bench/stack.py bench/stack_objects.py

bench/stack.py reads the call graph from the relocations objdump prints
under each call and jump, and adds the frames on the deepest path. This
compiles a five-object fixture for arm64 and x86-64 Mach-O and as ELF for
the host's architecture, reads the objects with the script's own
functions, and requires these walks, each with the frames the .su files
give:

- entry() reaches deep() through first(), whose first instruction is its
  tail call to deep(). The walk once read the target objdump prints on
  that branch line, a placeholder that names first() itself, and dropped
  the edge. In a host object that took chacha20_xor's jump to
  chacha20_vector_xor out of the call graph.
- wide() and narrow() each call a static helper() of their own object,
  with a different frame and different callees. The walk once keyed a
  function by its symbol alone, so it took the larger frame and both
  sets of callees for each helper(). It also compiled every library source
  then, and the two together put p384.c's point_add() and rsa_mont.c's
  mont_mul() under a TRUST=raw-ecdsa build's p256_ecdsa_verify(), so
  that build's ch_connect peak read 720 bytes high.
- wiped() calls wipe_frame() through a volatile function pointer, and
  wiped_tail() jumps to it through the same pointer, as the stack wipes
  of p256_wide_wipe.c and sha512.c do. No relocation names the callee of
  such a call, and the walk once added no edge for it, so it left the
  wipes' frames out of every peak. In a host object that put
  ch_p256_key_from_pem's peak at 1,472 bytes, where the frames through
  p256_wide_wipe_below add up to 3,760.
- copied() calls a static fill(), which gcc copies as fill.constprop.0
  and its .su file names fill.constprop.

In an ELF object a relocation names a symbol with no _ before it and with
an addend after it, and names the volatile function pointer by its
section and an offset there. The walk once read a Mach-O object alone,
and stopped on the first ELF one.

It also requires the walks to name sink(), which no object defines, as
the one call they count no frame for, STACK_PRUNE to take out one static
helper() by the name the report prints, the script to stop on a volatile
function pointer whose initializer names no function and on one that no
instruction loads, and stack.py's main() to compile the sources make
packages for the build it walks, with the defines make packages them
with. The script must stop on a .su line for a function the object does
not define, on two copies whose .su names are one, and on an ELF object
with code in two sections.

CLANG names the compiler, and STACK_NM and STACK_OBJDUMP the tools the
script reads with. make lint-stack-walk passes the pinned LLVM ones,
which read Mach-O and ELF on any host. On Linux the check compiles the
fixture again with cc and reads it with the host's nm and objdump, as
bench/sram.sh runs the walk there. gcc counts the return address an
x86-64 call pushes in the callee's figure, where clang leaves it out, and
GNU objdump prints a branch's own target with no 0x.
"""

import importlib.util
import os
import platform
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

# noinline keeps each call a call. first() does nothing but call deep(),
# so clang compiles that call to a jump at its first instruction. On
# x86-64 that takes -fomit-frame-pointer, because the frame pointer's
# setup would come first, and under gcc -fcf-protection=none, because
# Ubuntu's gcc puts endbr64 first. Every other call passes a local's
# address on, or has a call after it that does, so none of them is a tail
# call.
FIXTURE = """\
void sink(volatile unsigned char *p);

__attribute__((noinline)) void deep(void) {
    volatile unsigned char buf[256];
    sink(buf);
}

__attribute__((noinline)) void first(void) {
    deep();
}

void entry(void) {
    volatile unsigned char buf[32];
    first();
    sink(buf);
}
"""

# wide.c's helper() has the larger frame and calls deep(); narrow.c's has
# the smaller one and calls nothing the walk measures.
WIDE = """\
void sink(volatile unsigned char *p);
void deep(void);

__attribute__((noinline)) static void helper(void) {
    volatile unsigned char buf[512];
    deep();
    sink(buf);
}

void wide(void) {
    volatile unsigned char buf[32];
    helper();
    sink(buf);
}
"""

NARROW = """\
void sink(volatile unsigned char *p);

__attribute__((noinline)) static void helper(void) {
    volatile unsigned char buf[16];
    sink(buf);
}

void narrow(void) {
    volatile unsigned char buf[32];
    helper();
    sink(buf);
}
"""

# wiped() calls wipe_frame() through the pointer and calls sink() after
# it, so the call stays a call. wiped_tail() does nothing but the call,
# so clang compiles it to a jump through the pointer.
WIPED = """\
void sink(volatile unsigned char *p);

static void wipe_frame(void) {
    volatile unsigned char below[1024];
    sink(below);
}

static void (*const volatile wipe_frame_call)(void) = wipe_frame;

void wiped(void) {
    volatile unsigned char buf[32];
    sink(buf);
    wipe_frame_call();
    sink(buf);
}

void wiped_tail(void) {
    wipe_frame_call();
}
"""

# gcc passes fill() the one length copied() gives it, as a copy of fill()
# that takes none. fill() keeps a frame of its own, so the deepest path
# runs through it under each compiler.
COPIED = """\
void sink(volatile unsigned char *p);

__attribute__((noinline)) static void fill(volatile unsigned char *p, unsigned n) {
    volatile unsigned char tail[16];
    for (unsigned i = 0; i < n; i++)
        p[i] = tail[i % sizeof tail];
    sink(tail);
}

void copied(void) {
    volatile unsigned char buf[64];
    fill(buf, sizeof buf);
    sink(buf);
}
"""

SOURCES = {"fixture.c": FIXTURE, "wide.c": WIDE, "narrow.c": NARROW, "wiped.c": WIPED,
           "copied.c": COPIED}

# Two functions whose symbols name two copies of one function, as gcc
# names them, so the .su file names both put.part. PREFIX stands for the
# format's prefix.
COPIES = """\
void sink(volatile unsigned char *p);
void put_first(void) __asm__("PREFIXput.part.0");
void put_second(void) __asm__("PREFIXput.part.1");

void put_first(void) {
    volatile unsigned char buf[16];
    sink(buf);
}

void put_second(void) {
    volatile unsigned char buf[48];
    sink(buf);
}
"""

# Each walk the check requires: its entry point, the functions on its
# deepest path, each as the object whose .su file gives its frame and its
# name there, how many steps of the path are calls rather than jumps, and
# the path as the report prints it. first() jumps to deep(), so that step
# pushes no return address.
WALKS = [
    ("entry", [("fixture", "entry"), ("fixture", "first"), ("fixture", "deep")], 1,
     "entry > first > deep"),
    ("wide", [("wide", "wide"), ("wide", "helper"), ("fixture", "deep")], 2,
     "wide > wide.o:helper > deep"),
    ("narrow", [("narrow", "narrow"), ("narrow", "helper")], 1, "narrow > narrow.o:helper"),
    ("wiped", [("wiped", "wiped"), ("wiped", "wipe_frame")], 1, "wiped > wiped.o:wipe_frame"),
    ("wiped_tail", [("wiped", "wiped_tail"), ("wiped", "wipe_frame")], 0,
     "wiped_tail > wiped.o:wipe_frame"),
    ("copied", [("copied", "copied"), ("copied", "fill")], 1, "copied > copied.o:fill"),
]

# The suffix gcc gives a copy it makes of a function, as in
# fill.constprop.0. The check names each function without it, so a walk
# reads the same under each compiler.
COPY = re.compile(r"(?:\.(?:constprop|isra|part)(?:\.[0-9]+)?)+$")


class Target(NamedTuple):
    label: str
    compiler: list[str]
    flags: list[str]  # beyond the script's
    push: int  # the bytes a call pushes
    tools: tuple[str, str] | None  # nm and objdump, or None for STACK_NM's and STACK_OBJDUMP's


# The ELF target for each host architecture, its flags, and the bytes a
# call pushes. Ubuntu's gcc for arm64 puts bti c first, as its gcc for
# x86-64 puts endbr64.
HOSTS = {
    "x86_64": ("x86_64-linux-gnu", ["-fomit-frame-pointer", "-fcf-protection=none"], 8),
    "aarch64": ("aarch64-linux-gnu", ["-mbranch-protection=none"], 0),
    "arm64": ("aarch64-linux-gnu", ["-mbranch-protection=none"], 0),
}


def targets(clang: str) -> list[Target]:
    """Mach-O for each architecture and ELF for the host's, each compiled
    with clang, and on Linux the host's cc."""
    machine = platform.machine()
    if machine not in HOSTS:
        sys.exit(f"lint-stack-walk: the walk reads arm64 and x86-64 objects; this host is "
                 f"{machine}")
    elf, flags, push = HOSTS[machine]
    out = [Target("arm64-apple-macos", [clang, "--target=arm64-apple-macos"], [], 0, None),
           Target("x86_64-apple-macos", [clang, "--target=x86_64-apple-macos"],
                  ["-fomit-frame-pointer"], 8, None),
           Target(elf, [clang, f"--target={elf}"], flags, push, None)]
    if sys.platform == "linux":
        out.append(Target(f"cc for {elf}", ["cc"], flags, push, ("nm", "objdump")))
    return out


def su_frames(tmp: Path) -> dict[tuple[str, str], int]:
    """Each function's frame as the .su files give it, by object and name,
    read here rather than through the script."""
    out = {}
    for su in tmp.glob("*.su"):
        for line in su.read_text().splitlines():
            where, size = line.split("\t")[:2]
            out[(su.stem, COPY.sub("", where.split(":")[-1]))] = int(size)
    return out


def stopped(call) -> str:
    """The message call stops the script with, or nothing."""
    try:
        call()
    except SystemExit as stop:
        return str(stop)
    return "nothing"


def compile_sources(tmp: Path, target: Target, flags: list[str], sources: dict[str, str]) -> None:
    """Compiles each source to an object in tmp, and writes the text the
    preprocessor makes of it beside the object, where the script reads the
    volatile function pointers. clang calls __stack_chk_fail by default for
    a Darwin target, and -fno-stack-protector leaves sink() the one
    function the fixture calls and does not define."""
    for name, text in sources.items():
        (tmp / name).write_text(text)
        command = [*target.compiler, *flags, *target.flags, "-fno-stack-protector", name]
        subprocess.run([*command, "-c"], cwd=tmp, check=True)
        subprocess.run([*command, "-E", "-o", Path(name).with_suffix(".i").name], cwd=tmp,
                       check=True)


def stops(stack, objects, tmp: Path, target: Target, arch) -> list[tuple[str, str]]:
    """What the script stops with on each input the walk cannot read, and
    what it must stop with."""
    flags = stack.cflags(target.compiler)
    out = [(stopped(lambda: stack.volatile_pointers("extern void (*volatile hook)(void);",
                                                    "hook.i")),
            "stack.py: hook.i declares hook, a volatile function pointer whose initializer "
            "names no function")]
    with open(tmp / "narrow.i", "a") as text:
        text.write("static void (*const volatile unused_call)(void) = helper;\n")
    out.append((stopped(lambda: stack.object_edges(tmp / "narrow.o", {})),
                "stack.py: narrow.o holds unused_call, a volatile function pointer that no "
                "instruction loads"))
    with open(tmp / "fixture.su", "a") as su:
        su.write("fixture.c:1:1:ghost\t16\tstatic\n")
    out.append((stopped(lambda: stack.frames(tmp, arch)),
                "stack.py: fixture.su gives a frame to ghost, and fixture.o defines no function "
                "of that name"))
    (tmp / "copies").mkdir()
    compile_sources(tmp / "copies", target, flags,
                    {"copies.c": COPIES.replace("PREFIX", arch.prefix)})
    out.append((stopped(lambda: stack.su_keys(tmp / "copies" / "copies.o", arch)),
                "stack.py: copies.o defines put.part.0 and put.part.1, whose frames its .su "
                "file names alike"))
    if arch.elf:
        (tmp / "sections").mkdir()
        compile_sources(tmp / "sections", target, [*flags, "-ffunction-sections"],
                        {"fixture.c": FIXTURE})
        obj = tmp / "sections" / "fixture.o"
        out.append((stopped(lambda: objects.architecture(obj, objects.disassembly(obj))),
                    "stack.py: fixture.o holds code in .text.deep, .text.first, .text.entry; "
                    "each section of an ELF object starts at address 0, so the walk reads code "
                    "in one"))
    return out


def walked(stack, objects, tmp: Path, target: Target) -> dict:
    """What the script reads of the fixture compiled for target."""
    compile_sources(tmp, target, stack.cflags(target.compiler), SOURCES)
    edges, arch = stack.callgraph(tmp)
    frames = stack.frames(tmp, arch)
    walks = [(entry, stack.deepest(entry, frames, edges, ()), functions, calls, chain)
             for entry, functions, calls, chain in WALKS]
    # Every object calls sink() and none defines it, so the report names
    # it as the one call the walks count no frame for.
    lines = stack.report(frames, edges, [walk[0] for walk in WALKS], arch.return_address)
    # STACK_PRUNE names a function as the report prints it, so
    # narrow.o:helper takes out narrow()'s helper() and leaves wide()'s,
    # and a bare helper names no function and stops the script.
    accepted = stopped(lambda: stack.prune(frames, edges, ["narrow.o:helper"]))
    pruned = [stack.deepest(entry, frames, edges, ())[0] for entry in ("wide", "narrow")]
    refused = stopped(lambda: stack.prune(frames, edges, ["helper"]))
    return {"su": su_frames(tmp), "pushed": arch.return_address, "walks": walks,
            "lines": lines, "accepted": accepted, "pruned": pruned, "refused": refused,
            "stops": stops(stack, objects, tmp, target, arch)}


def walks_hold(label: str, read: dict, pushed: int) -> dict[str, int]:
    """Each walk's depth as the .su files give it, by entry, or nothing
    where a walk reads another depth or path."""
    wants = {}
    for entry, (depth, path), functions, calls, chain in read["walks"]:
        want = sum(read["su"][f] for f in functions) + pushed * calls
        got = f"{depth} B via {' > '.join(COPY.sub('', p) for p in path)}"
        if got != f"{want} B via {chain}":
            print(f"lint-stack-walk: {label}: the walk from {entry} reads {got}; "
                  f"want {want} B via {chain}")
            return {}
        print(f"lint-stack-walk: {label}: {got}")
        wants[entry] = want
    return wants


def report_holds(label: str, read: dict, wants: dict[str, int]) -> bool:
    ok = True
    frameless = "(no frame counted for the calls no object defines: sink)"
    if frameless not in read["lines"]:
        print(f"lint-stack-walk: {label}: the report reads {read['lines'][len(WALKS):]}; want "
              f"the line {frameless}")
        ok = False
    want_pruned = [wants["wide"], read["su"][("narrow", "narrow")]]
    if read["accepted"] != "nothing" or read["pruned"] != want_pruned:
        print(f"lint-stack-walk: {label}: pruning narrow.o:helper prints {read['accepted']} "
              f"and leaves wide and narrow at {read['pruned'][0]} and {read['pruned'][1]} B; "
              f"want nothing, and {want_pruned[0]} and {want_pruned[1]} B")
        ok = False
    if read["refused"] != "stack.py: STACK_PRUNE names no function called helper":
        print(f"lint-stack-walk: {label}: pruning helper prints {read['refused']}; want the "
              f"message that STACK_PRUNE names no function called helper")
        ok = False
    for got, want in read["stops"]:
        if got != want:
            print(f"lint-stack-walk: {label}: the script prints {got}; want {want}")
            ok = False
    return ok


def check(stack, objects, target: Target) -> bool:
    saved = objects.NM, objects.OBJDUMP
    if target.tools:
        objects.NM, objects.OBJDUMP = target.tools
    try:
        with tempfile.TemporaryDirectory() as td:
            read = walked(stack, objects, Path(td), target)
    finally:
        objects.NM, objects.OBJDUMP = saved
    # first() is a jump and nothing else, so its figure holds what the
    # compiler counts of the call into it: nothing under clang, and under
    # gcc the return address an x86-64 call pushes.
    pushed = target.push - read["su"][("fixture", "first")]
    if read["pushed"] != pushed:
        print(f"lint-stack-walk: {target.label}: the script adds {read['pushed']} B a call "
              f"pushes; want {pushed} B")
        return False
    wants = walks_hold(target.label, read, pushed)
    return bool(wants) and report_holds(target.label, read, wants)


def check_names(stack, clang: str) -> bool:
    """unnumbered() takes the numbers off a copy's name as gcc's .su file
    does, and cflags() asks for -mno-red-zone where the compiler targets
    x86-64 alone."""
    names = ["put.isra.0", "put.isra", "sign_digest.part.0.constprop.0",
             "sign_digest.part.0.constprop", "x25519_base"]
    got = [stack.unnumbered(name) for name in names]
    want = ["put.isra", "put.isra", "sign_digest.part.constprop", "sign_digest.part.constprop",
            "x25519_base"]
    red_zone = ["-mno-red-zone" in stack.cflags([clang, f"--target={triple}"])
                for triple in ("x86_64-linux-gnu", "aarch64-linux-gnu")]
    if got != want or red_zone != [True, False]:
        print(f"lint-stack-walk: stack.py names {names} {got}, and asks for -mno-red-zone for "
              f"x86-64 and arm64: {red_zone}; want {want}, and [True, False]")
        return False
    return True


class Compiled(Exception):
    """Ends stack.py's main() once it names what it compiles."""


def check_sources(stack) -> bool:
    """main() compiles the sources make packages for the build it walks,
    with the defines make packages them with, and no other library source. It
    once compiled every library source, so a TRUST=raw-ecdsa walk read p384.c
    and rsa_mont.c, which that build does not package. The check walks
    that build because its defines name more than RAND's: without
    -DCH_PIN_ECDSA, handshake_auth.c calls the RSA verifier that build does
    not compile."""
    def build(tmp, srcs, flags):
        raise Compiled(srcs, flags)

    stack.build = build
    os.environ["STACK_MAKE"] = "TRUST=raw-ecdsa"
    os.environ["STACK_CFLAGS"] = ""
    try:
        stack.main()
        got = None
    except Compiled as compiled:
        got = (compiled.args[0], compiled.args[1])
    env = {k: v for k, v in os.environ.items() if k not in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL")}
    lines = subprocess.run(["make", "-s", "--no-print-directory", "print-lib-lists",
                            "RAND=extern", "TRUST=raw-ecdsa"], env=env, check=True,
                           capture_output=True, text=True).stdout.splitlines()
    want = (lines[0].split(), lines[1].split())
    if got != want:
        print(f"lint-stack-walk: stack.py compiles {got}; want make's {want}")
        return False
    print(f"lint-stack-walk: stack.py compiles the {len(want[0])} sources make packages")
    return True


def load(name: str, path: str):
    """The module at path, under name, so that stack.py's import of
    stack_objects finds the file make names."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def main() -> int:
    objects = load("stack_objects", sys.argv[2])
    stack = load("stack", sys.argv[1])
    clang = os.environ.get("CLANG") or "clang"
    results = [check(stack, objects, target) for target in targets(clang)]
    results.append(check_names(stack, clang))
    results.append(check_sources(stack))
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
