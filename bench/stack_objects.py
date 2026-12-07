#!/usr/bin/env python3
"""How bench/stack.py reads an object: its file format and architecture,
its functions, and each instruction with the names its relocations give.

bench/stack.py imports this module, and test/stack_walk.py reads it at the
path make lint-stack-walk names. It reads arm64 and x86-64 objects, Mach-O
or ELF, through nm and objdump.
"""
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

# The tools that read the objects. LLVM's llvm-nm and llvm-objdump read a
# Mach-O object on any host, which is how test/stack_walk.py runs the walk
# on Linux. On Linux the host's nm and objdump read its compiler's ELF
# objects, which is how bench/sram.sh runs the walk there.
NM = os.environ.get("STACK_NM") or "nm"
OBJDUMP = os.environ.get("STACK_OBJDUMP") or "objdump"


class Arch(NamedTuple):
    prefix: str  # what the format writes before a C name to make its symbol
    relocations: frozenset[str]  # the types of the relocations that name a callee
    calls: frozenset[str]
    jumps: frozenset[str]
    return_address: int  # bytes a call pushes that no frame's figure counts
    # The branches to an address the code loaded: their mnemonics, and the
    # text objdump prints at the start of the operand of each one.
    register_calls: frozenset[str]
    register_jumps: frozenset[str]
    register_operand: str
    elf: bool  # the object is ELF, which the comment above ARCHES describes


# The architectures this reads, by the file format objdump names. objdump
# prints a call or jump to another function with a placeholder target and
# puts the relocation that names the callee under it. The placeholder is
# the branch's own address on arm64, so a branch at a function's first
# instruction reads as a branch to that function itself. On x86-64 it is
# the next instruction's address, so a branch that ends where the next
# function starts reads as a branch to that function. So a relocation,
# where there is one, names the callee. bl leaves the return address in
# x30, and the callee saves x30 in its own frame; an x86-64 call pushes
# the return address between the two frames, where neither figure counts
# it. A jump is a tail call and pushes nothing. The caller holds no frame
# by then, but the walk adds the caller's frame to the callee's depth
# anyway, which can only overstate a peak. A call through a pointer loads
# the pointer and then branches to the address it holds: blr or br on
# arm64, and on x86-64 a call or jmp whose operand, a register or a memory
# address, objdump prints after a *. The relocation under the load names
# the pointer, and on x86-64 the load can be the branch itself. clang's
# figure leaves out the return address an x86-64 call pushes, and gcc's
# counts it in the callee's figure, so architecture() sets return_address
# to 0 for an object that gcc compiled.
#
# Mach-O writes a C name as its symbol with _ before it, and ELF writes it
# with nothing; the walk names a function by its C name. In an ELF object
# objdump prints a relocation's addend after its symbol, as in memcpy-0x4,
# and a relocation names a static object by its section and an offset in
# it, as in .data.rel.ro.local-0x4; named() reads both. The assembler
# writes no relocation for a call or a jump to a function of the same
# section, and objdump then prints the target itself, as 0 <deep> (GNU) or
# 0x0 <deep> (LLVM). Each section of an ELF object starts at address 0, so
# the walk reads an object whose code sits in one section, and stops on
# another. R_X86_64_PC32 names no callee here: it marks each load of a
# volatile function pointer, and a branch carries it only to a function of
# another section.
def arm64(prefix: str, relocations: set[str], elf: bool) -> Arch:
    return Arch(prefix, frozenset(relocations), frozenset({"bl"}), frozenset({"b"}), 0,
                frozenset({"blr"}), frozenset({"br"}), "", elf)


def x86_64(prefix: str, relocations: set[str], elf: bool) -> Arch:
    calls, jumps = frozenset({"call", "callq"}), frozenset({"jmp", "jmpq"})
    return Arch(prefix, frozenset(relocations), calls, jumps, 8, calls, jumps, "*", elf)


ARCHES = {
    "mach-o arm64": arm64("_", {"ARM64_RELOC_BRANCH26"}, False),
    "mach-o 64-bit x86-64": x86_64("_", {"X86_64_RELOC_BRANCH"}, False),
    "elf64-littleaarch64": arm64("", {"R_AARCH64_CALL26", "R_AARCH64_JUMP26"}, True),
    "elf64-x86-64": x86_64("", {"R_X86_64_PLT32"}, True),
}
# An x86-64 processor adds a RIP-relative displacement to the address of
# the next instruction, so the addend of these relocations counts from the
# end of the instruction, and an arm64 relocation's addend is the offset
# itself.
FROM_END = frozenset({"R_X86_64_PC32", "R_X86_64_PLT32"})
# An instruction line of objdump -d -r: address, encoding, mnemonic and
# operands. objdump prints each relocation on a line of its own under the
# instruction it applies to, as an address, a type and a symbol.
INSTRUCTION = re.compile(r"^\s*([0-9a-f]+):\s[0-9a-f ]+\t(\S+)\s*(.*)$")
RELOCATION = re.compile(r"^\s+([0-9a-f]+):\s+([A-Z0-9_]+)\s+(\S+)$")
# A relocation's symbol and the addend objdump prints after it.
ADDEND = re.compile(r"(.+?)([+-]0x[0-9a-f]+)?")
# The target a branch with no relocation prints first in its operand.
TARGET = re.compile(r"(?:0x)?([0-9a-f]+)(?:\s|$)")
# A line of objdump -t for a function or an object (F or O in the last of
# its seven flags) that an ELF object defines: its value, its section and
# its name.
DEFINED = re.compile(r"^([0-9a-f]+) .{6}[FO] (\S+)\t[0-9a-f]+ (?:\.hidden )?(\S+)$", re.M)


def run(*command: str) -> str:
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def disassembly(obj: Path) -> str:
    """objdump's listing of obj's code, with the relocations under each
    instruction."""
    return run(OBJDUMP, "-d", "-r", str(obj))


def gcc_compiled(obj: Path) -> bool:
    """Whether gcc compiled obj, as the .comment section of an ELF object
    says: gcc writes GCC: and its version there, and clang writes clang
    version and its own."""
    dump = run(OBJDUMP, "-s", "-j", ".comment", str(obj))
    words = re.findall(r"^ [0-9a-f]+ ((?:[0-9a-f]+ )+)", dump, re.M)
    return bytes.fromhex("".join(words)).lstrip(b"\0").startswith(b"GCC: ")


def architecture(obj: Path, listing: str) -> Arch:
    form = re.search(r"file format (.+)$", listing, re.M)
    name = form.group(1).strip() if form else "no file format"
    if name not in ARCHES:
        sys.exit(f"stack.py: objdump reads {obj.name} as {name}; the walk reads "
                 f"{', '.join(ARCHES)} objects")
    sections = re.findall(r"^Disassembly of section (\S+):$", listing, re.M)
    if ARCHES[name].elf and len(sections) > 1:
        sys.exit(f"stack.py: {obj.name} holds code in {', '.join(sections)}; each section "
                 f"of an ELF object starts at address 0, so the walk reads code in one")
    if ARCHES[name].elf and ARCHES[name].return_address and gcc_compiled(obj):
        return ARCHES[name]._replace(return_address=0)
    return ARCHES[name]


def locations(obj: Path) -> dict[tuple[str, int], str]:
    """Each function and object an ELF object defines, by its section and
    its offset there."""
    return {(section, int(value, 16)): name
            for value, section, name in DEFINED.findall(run(OBJDUMP, "-t", str(obj)))}


def named(text: str, bias: int, arch: Arch, located: dict[tuple[str, int], str]) -> str:
    """The name a relocation's text gives: its symbol less the format's
    prefix and the addend. Where the symbol is a section that located
    holds, the name is the one at the addend's offset there, which bias
    moves to the end of the instruction where FROM_END says so."""
    symbol, addend = ADDEND.fullmatch(text).groups()
    offset = (int(addend, 16) if addend else 0) + bias
    return located.get((symbol, offset), symbol.removeprefix(arch.prefix))


def listed(listing: str) -> list[tuple[int, str, str, list[tuple[int, str, str]]]]:
    """Each instruction's address, mnemonic and operands, and each
    relocation under it as its address, its type and its text."""
    out = []
    for line in listing.splitlines():
        m = RELOCATION.match(line)
        if m and out:
            out[-1][3].append((int(m.group(1), 16), m.group(2), m.group(3)))
            continue
        m = INSTRUCTION.match(line)
        if m:
            out.append((int(m.group(1), 16), m.group(2), m.group(3), []))
    return out


def instructions(obj: Path, listing: str,
                 arch: Arch) -> list[tuple[int, str, str, str | None, list[str]]]:
    """Each instruction's address, mnemonic and operands, the name the
    relocation under it gives a callee, or None, and the names the other
    relocations under it give."""
    located = locations(obj) if arch.elf else {}
    lines = listed(listing)
    ends = [address for address, *_ in lines[1:]] + [None]
    out = []
    for (addr, mnemonic, operands, relocations), end in zip(lines, ends):
        callee, symbols = None, []
        for at, kind, text in relocations:
            bias = (end or at + 4) - at if kind in FROM_END else 0
            if kind in arch.relocations:
                callee = named(text, bias, arch, located)
            else:
                symbols.append(named(text, bias, arch, located))
        out.append((addr, mnemonic, operands, callee, symbols))
    return out


def functions(obj: Path, arch: Arch) -> list[tuple[int, str, str]]:
    """Each function obj defines, in address order, as its start, its
    name and its key in the walk. A name is the symbol less the format's
    prefix. A global function's key is its name. A static function's key
    is obj.o:name, because two objects can each define a static function
    under one name, and a call names the one in its own object. gcc names
    a copy it makes of a function with a suffix, as in put.isra.0."""
    symbol = re.escape(arch.prefix) + r"([A-Za-z0-9_.]+)"
    return [(int(addr, 16), name, f"{obj.name}:{name}" if kind == "t" else name)
            for addr, kind, name in re.findall(rf"^([0-9a-f]+) ([tT]) {symbol}$",
                                               run(NM, "-n", str(obj)), re.M)]


def unnumbered(name: str) -> str:
    """name less the numbers of gcc's copies. A .su file of gcc's names
    put.isra.0 put.isra, and sign_digest.part.0.constprop.0
    sign_digest.part.0.constprop, so the walk compares both less them."""
    return re.sub(r"\.[0-9]+(?=\.|$)", "", name)
