#!/usr/bin/env python3
"""Worst-case stack per entry point, computed from the code, not by hand.

Builds the sources the Makefile packages for one build with
-fstack-usage, extracts the real call graph from the object code (the
branch relocations `objdump -d -r` prints under every call and tail call
in an arm64 or x86-64 object, Mach-O or ELF), and walks the max-weight
path under each public entry point. A call through a volatile function pointer has
no such relocation, so the walk reads its callee from the pointer's
initializer in the preprocessed source. The stack wipes call their frames
that way. Two kinds of call add frames the walk cannot count, and the
report names both rather than leave them out silently: calls through
other pointers, the caller's send/recv/on_ticket hooks, which the object
code does not name; and calls to functions no object defines, in the C
library or the image, such as memcpy and ch_rand_bytes, which have no .su
line. Each peak leaves out their frames.
"""
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

from stack_objects import TARGET, Arch, architecture, disassembly, functions, instructions, run, \
    unnumbered

ROOT = Path(__file__).resolve().parent.parent
# The public calls, per build, by their C names. ch_pubkey_from_pem exists only under
# a CA mode, so it is measured only when the object defines it -- but an
# entry that is listed and absent is a script bug, not a build variant,
# so main() names the difference instead of printing a silent 0. Its
# name carries the transport (x509_ca.h), and this script builds
# TRANSPORT=tcp-blocking, the one whose calls ENTRIES names.
ENTRIES = ["ch_connect", "ch_read", "ch_write", "ch_close"]
CA_ENTRIES = ["ch_pubkey_from_pem_tcp_blocking"]
# The PEM calls (pem_files.h): a server role exports the chain and the
# P-256 and RSA key calls, and a TRUST=webpki object the bundle call. The
# script measures each where the object defines it, as it measures
# CA_ENTRIES.
PEM_ENTRIES = ["ch_chain_from_pem_tcp_blocking", "ch_p256_key_from_pem_tcp_blocking",
               "ch_rsa_key_from_pem_tcp_blocking", "ch_anchors_from_pem_tcp_blocking"]
# A ROLE=server build exports ch_srv_accept where a client exports
# ch_connect, and shares the other three.
SERVER_ENTRIES = ["ch_srv_accept", "ch_read", "ch_write", "ch_close"]

# STACK_MAKE: the make variables that name the build to walk, as a make
# command line takes them (e.g. TRUST=raw-ecdsa); empty walks the default
# build. The script compiles the sources make packages for that build,
# with the defines make packages them with (print-lib-lists), and no
# other root source, so the walk reads the functions that build's object
# holds. When it compiled every root source, the report listed
# ch_pubkey_from_pem for every build, where only a ca build exports it.
# RAND=extern comes first, so STACK_MAKE can replace it: cfg.h refuses a
# build that declares no entropy pattern, and the walk links no
# generator, so it measures the extern shape.
# STACK_CFLAGS: compile flags beyond the build's defines, such as
# -DCH_AES_EXTERN_CONSTANT_TIME, the statement about the hardware that a
# SUITE=aesgcm AES=extern build needs and the Makefile never writes.
# STACK_PRUNE: comma-separated functions removed from the graph, for
# paths a mode provably never enters, named as the report prints them.
# PSK mode never calls hsa_server_auth (the psk_selected check in
# handshake.c's run()), so pruning it measures the PSK-mode peak from the
# same objects.
# -fstack-usage reports how much each prologue subtracts from the stack
# pointer. An x86-64 function that calls nothing may also use up to 128
# bytes below the stack pointer without subtracting them (the red zone),
# and its figure then leaves those bytes out. -mno-red-zone makes the
# prologue subtract them, so each figure counts every byte its function
# uses. cflags() passes it where the compiler targets x86-64 alone: clang
# uses no red zone on arm64, and the flag leaves every arm64 object byte
# for byte the same, and gcc for arm64 refuses the flag.
CFLAGS = ["-std=c11", "-O2", "-fstack-usage"]
# The declarator of a function pointer whose qualifiers include volatile,
# such as (*const volatile name)(. chapulin calls a function through such
# a pointer so that the compiler cannot delete the call or compile the
# callee into the caller (sha512.c, p256_wide_wipe.c). The walk follows
# the call to the function the pointer's initializer names, and stops on a
# declaration of another form. Each one in the tree has this form:
#     static void (*const volatile wipe_frame_call)(void) = wipe_frame;
# A pointer declared through a typedef has no such declarator, and the
# walk does not find it.
VOLATILE_POINTER = re.compile(r"\(\s*\*\s*((?:(?:const|volatile)\s+)+)(\w+)\s*\)\s*\(")
INITIALIZER = re.compile(r"[^()]*\)\s*=\s*(\w+)\s*;")


def library() -> tuple[list[str], list[str]]:
    """The sources and the defines of the build STACK_MAKE names, as make
    prints them for the object it packages."""
    command = ["make", "-s", "--no-print-directory", "-C", str(ROOT), "print-lib-lists",
               "RAND=extern", *shlex.split(os.environ.get("STACK_MAKE", ""))]
    # The child make gets no MAKEFLAGS, MFLAGS or MAKELEVEL, so it runs as
    # a make started from a shell. A make that runs this script, as make
    # lint-stack-walk does, names its jobserver in MAKEFLAGS, and GNU make
    # warns when it cannot use it. make's own error, such as a TRUST value
    # it refuses, goes to stderr.
    env = {k: v for k, v in os.environ.items() if k not in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL")}
    made = subprocess.run(command, stdout=subprocess.PIPE, text=True, env=env)
    lines = made.stdout.splitlines()
    if made.returncode != 0 or len(lines) != 2 or not lines[0].split():
        sys.exit(f"stack.py: {shlex.join(command)} printed no source list")
    return lines[0].split(), lines[1].split()


def flags_of_its_own() -> dict[str, list[str]]:
    """The flags make gives one source and no other, by source. sha512_avx2.c
    takes -fno-schedule-insns2 where cc is gcc for x86-64 (the Makefile's
    unit_cflags, docs/decisions.md 128). build compiles each source alone, as
    make's rule for the packaged object does, so it adds them as that rule
    does."""
    command = ["make", "-s", "--no-print-directory", "-C", str(ROOT), "print-unit-cflags"]
    env = {k: v for k, v in os.environ.items() if k not in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL")}
    made = subprocess.run(command, stdout=subprocess.PIPE, text=True, env=env)
    if made.returncode != 0:
        sys.exit(f"stack.py: {shlex.join(command)} failed")
    listed = (line.split() for line in made.stdout.splitlines())
    return {words[0]: words[1:] for words in listed if words}


def build(tmp: Path, srcs: list[str], flags: list[str]) -> None:
    """Compiles each source to an object in tmp, and writes the text the
    preprocessor makes of it under the same flags beside the object, from
    which object_edges reads the volatile function pointers."""
    own = flags_of_its_own()
    common = cflags(["cc"])
    for src in srcs:
        command = ["cc", *common, *own.get(src, []), "-I", str(ROOT / "src"),
                   "-I", str(ROOT / "include" / "chapulin"), "-I", str(ROOT / "include"), "-I", str(ROOT),
                   str(ROOT / src), *flags]
        subprocess.run([*command, "-c"], cwd=tmp, check=True, capture_output=True)
        subprocess.run([*command, "-E", "-o", Path(src).with_suffix(".i").name], cwd=tmp,
                       check=True, capture_output=True)


def cflags(compiler: list[str]) -> list[str]:
    """CFLAGS, and -mno-red-zone where compiler targets x86-64, as its
    -dumpmachine names the target."""
    if run(*compiler, "-dumpmachine").startswith("x86_64"):
        return [*CFLAGS, "-mno-red-zone"]
    return CFLAGS


def su_keys(obj: Path, arch: Arch) -> dict[str, str]:
    """Each function obj defines, as its key, by its name less the numbers
    of a copy. Two copies of one function have one such name, and the
    script stops on them rather than give one of them the other's frame."""
    out = {}
    for _, name, key in functions(obj, arch):
        if unnumbered(name) in out:
            sys.exit(f"stack.py: {obj.name} defines {out[unnumbered(name)]} and {key}, whose "
                     f"frames its .su file names alike")
        out[unnumbered(name)] = key
    return out


def frames(tmp: Path, arch: Arch) -> dict[str, int]:
    """Each function's frame by its key, from the .su file -fstack-usage
    writes beside each object."""
    out = {}
    for su in tmp.glob("*.su"):
        keys = su_keys(su.with_suffix(".o"), arch)
        for line in su.read_text().splitlines():
            parts = line.split("\t")
            if len(parts) < 2 or not parts[1].isdigit():
                continue
            name = unnumbered(parts[0].split(":")[-1])
            if name not in keys:
                sys.exit(f"stack.py: {su.name} gives a frame to {name}, and "
                         f"{su.with_suffix('.o').name} defines no function of that name")
            out[keys[name]] = int(parts[1])
    return out


def volatile_pointers(text: str, name: str) -> dict[str, str]:
    """Each volatile function pointer the preprocessed text declares, as
    its name and the name of the function its initializer names. One
    with no such initializer stops the script, because the walk cannot
    name the function a call through it runs."""
    out = {}
    for m in VOLATILE_POINTER.finditer(text):
        if "volatile" not in m.group(1).split():
            continue
        initializer = INITIALIZER.match(text, m.end())
        if not initializer:
            sys.exit(f"stack.py: {name} declares {m.group(2)}, a volatile function pointer "
                     f"whose initializer names no function")
        out[m.group(2)] = initializer.group(1)
    return out


def preprocessed(obj: Path) -> str:
    """The text the preprocessor made of obj's source, which build writes
    beside the object."""
    text = obj.with_suffix(".i")
    if not text.exists():
        sys.exit(f"stack.py: no {text.name} beside {obj.name}, so the walk cannot read the "
                 f"volatile function pointers of its source")
    return text.read_text()


def owner(starts: list[tuple[int, str]], addr: int) -> str | None:
    """The function that holds addr: the last one to start at or before it."""
    fn = None
    for start, name in starts:
        if start <= addr:
            fn = name
    return fn


def direct_callee(mnemonic: str, operands: str, callee: str | None, arch: Arch,
                  starts: list[tuple[int, str]], keys: dict[str, str]) -> str | None:
    """The key of the function a call or a jump names: the one the
    relocation under it names, or with no relocation, the function that
    holds the address objdump prints."""
    if callee is not None:
        return keys.get(callee, callee)
    if mnemonic not in arch.calls | arch.jumps:
        return None
    target = TARGET.match(operands)
    return owner(starts, int(target.group(1), 16)) if target else None


def add_edge(callees: dict[str, int], callee: str, pushed: int) -> None:
    callees[callee] = max(callees.get(callee, 0), pushed)


def object_edges(obj: Path, edges: dict[str, dict[str, int]]) -> Arch:
    """Adds each call and tail call in obj to edges, as the callee's key
    and the bytes the call pushes, and returns obj's architecture."""
    listing = disassembly(obj)
    arch = architecture(obj, listing)
    # objdump labels the start of a section ltmp0 rather than the function
    # there, so each function's start comes from nm.
    defined = functions(obj, arch)
    starts = [(addr, key) for addr, _, key in defined]
    # A relocation names a function by its name: a static function when obj
    # defines one under it, and otherwise a global function.
    keys = {name: key for _, name, key in defined}
    pointers = volatile_pointers(preprocessed(obj), obj.with_suffix(".i").name)
    # The callee of the volatile pointer each function loaded last, until
    # the function branches to the address the pointer holds.
    loaded: dict[str, str] = {}
    used = set()
    for addr, mnemonic, operands, callee, symbols in instructions(obj, listing, arch):
        fn = owner(starts, addr)
        callees = edges.setdefault(fn, {})
        callee = direct_callee(mnemonic, operands, callee, arch, starts, keys)
        if callee is not None and callee != fn:
            add_edge(callees, callee, arch.return_address if mnemonic in arch.calls else 0)
        for symbol in set(symbols) & pointers.keys():
            loaded[fn] = keys.get(pointers[symbol], pointers[symbol])
            used.add(symbol)
        if fn in loaded and operands.startswith(arch.register_operand) and \
                mnemonic in arch.register_calls | arch.register_jumps:
            add_edge(callees, loaded.pop(fn),
                     arch.return_address if mnemonic in arch.register_calls else 0)
    unread(obj, loaded, sorted(set(pointers) - used))
    return arch


def unread(obj: Path, loaded: dict[str, str], unused: list[str]) -> None:
    """Stops the script on a load with no branch after it, or a pointer no
    instruction loads, because either means the walk misread a call."""
    if loaded:
        sys.exit(f"stack.py: {', '.join(loaded)} loads a volatile function "
                 f"pointer and makes no branch to a loaded address after it")
    if unused:
        sys.exit(f"stack.py: {obj.name} holds {', '.join(unused)}, a volatile "
                 f"function pointer that no instruction loads")


def callgraph(tmp: Path) -> tuple[dict[str, dict[str, int]], Arch]:
    """Each function's callees, each with the bytes its call pushes, and
    the objects' architecture, whose return_address a call into an entry
    point pushes."""
    edges: dict[str, dict[str, int]] = {}
    archs = {object_edges(obj, edges) for obj in sorted(tmp.glob("*.o"))}
    if len(archs) != 1:
        sys.exit(f"stack.py: the objects hold {len(archs)} architectures, not one")
    return edges, archs.pop()


def deepest(fn: str, frames: dict, edges: dict, seen: tuple) -> tuple[int, list[str]]:
    if fn in seen:  # cycle guard; none expected
        return 0, []
    best, path = 0, []
    for callee, pushed in sorted(edges.get(fn, {}).items()):
        if callee in frames:
            d, p = deepest(callee, frames, edges, seen + (fn,))
            if pushed + d > best:
                best, path = pushed + d, p
    return frames.get(fn, 0) + best, [fn] + path


def uncounted(frames: dict, edges: dict, entries: list[str]) -> list[str]:
    """The functions a walk from entries calls and counts no frame for,
    as the report prints them: the ones no object defines."""
    seen, todo, out = set(), list(entries), set()
    while todo:
        fn = todo.pop()
        if fn in seen:
            continue
        seen.add(fn)
        for callee in edges.get(fn, {}):
            if callee in frames:
                todo.append(callee)
            else:
                out.add(callee)
    return sorted(out)


def prune(frames: dict, edges: dict, names: list[str]) -> None:
    """Removes each function names lists from frames and edges, by its key,
    which is how the report prints it: a global function by its C name, and
    a static one as obj.o:name. A name that matches no function stops the
    script: the graph would stay whole, and the report would give the
    unpruned peak as the pruned one."""
    unmatched = [name for name in names if name not in frames]
    if unmatched:
        sys.exit(f"stack.py: STACK_PRUNE names no function called {', '.join(unmatched)}")
    for name in names:
        edges.pop(name, None)
        del frames[name]
        for callees in edges.values():
            callees.pop(name, None)


def report(frames: dict, edges: dict, entries: list[str], pushed: int) -> list[str]:
    """The report's lines: each entry's peak and the path that sets it,
    then the calls whose frames each peak leaves out. The call into an
    entry point pushes a return address too, so an entry's figure is what
    a call to it takes from its caller's stack."""
    lines = []
    for entry in entries:
        depth, path = deepest(entry, frames, edges, ())
        lines.append(f"{entry:12} {pushed + depth:5} B  via {' > '.join(path)}")
    lines.append(f"(no frame counted for the calls no object defines: "
                 f"{', '.join(uncounted(frames, edges, entries)) or 'none'})")
    lines.append("(caller hooks — send/recv/on_ticket — are called through pointers and run on "
                 "the caller's own stack budget)")
    return lines


def main() -> int:
    srcs, defines = library()
    entries = ENTRIES
    if "-DCH_ROLE_SERVER" in defines and "-DCH_ROLE_BOTH" not in defines:
        entries = SERVER_ENTRIES
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        build(tmp, srcs, defines + os.environ.get("STACK_CFLAGS", "").split())
        cg, arch = callgraph(tmp)
        fr = frames(tmp, arch)
        prune(fr, cg, [f for f in os.environ.get("STACK_PRUNE", "").split(",") if f])
        missing = [e for e in entries if e not in fr]
        if missing:
            # A frame of 0 for a real entry point means the symbol was
            # not measured, and deepest() would report it as free.
            print(f"stack.py: no frame for {', '.join(missing)}", file=sys.stderr)
            return 1
        optional = [e for e in CA_ENTRIES + PEM_ENTRIES if e in fr]
        print("\n".join(report(fr, cg, entries + optional, arch.return_address)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
