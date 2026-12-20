#!/usr/bin/env python3
"""Write the lines of a BINSEC script that model two parts of AArch64 for one binary.

Run from the repository root:

    llvm-objdump -d <binary> | python3 tools/binsec_arm64.py > <stubs.ini>

test/ct-binsec.sh runs it for each arm64 row (docs/decisions.md 350). BINSEC
dfe4739 reads an arm64 binary wrong in two ways:

- It lifts no TBL, and cuts the path at each one. The script replaces each
  TBL opcode of the binary by its semantics in DBA. The Arm Architecture
  Reference Manual's TBL description gives them: each byte of the result is
  the table byte that its index names, and 0 where the index is past the
  table.
- A write of fewer than 128 bits to a SIMD&FP register keeps the bits above
  it, where the architecture sets them to zero: the manual's V[] assignment
  zero-extends the value it writes. The script adds a hook at the instruction
  after each such write, which sets the bits above the write to zero before
  that instruction runs.

A hook runs each time its address runs. So the script refuses a binary where
the address after a partial write is the target of a branch or a symbol,
since a path that jumps there did not make that write. It refuses an indirect
branch whose register a 64-bit load did not set just before it, which is how
a jump table reaches a target that no instruction names. It refuses a TBL
form it does not know. test/binsec/arm64_check.S holds the output to known
values.
"""

import re
import sys

# A line of llvm-objdump -d: the address, the 32-bit word, the mnemonic and
# the operands.
INSTRUCTION = re.compile(r"^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(\S+)\s*(.*)$")
# A symbol's line: its address and its name.
SYMBOL = re.compile(r"^([0-9a-f]+) <([^>]+)>:$")
# The target of a direct branch, as llvm-objdump prints it.
BRANCH_TARGET = re.compile(r"\b0x([0-9a-f]+) <")
# The compares whose first operand is a source: they write the flags alone.
FLAG_COMPARES = ("fcmp", "fcmpe", "fccmp", "fccmpe")
# The mnemonics of a direct branch with a target in its operands.
DIRECT_BRANCHES = ("b", "bl", "cbz", "cbnz", "tbz", "tbnz")
# The instructions to look back at for the load of an indirect branch's
# register.
INDIRECT_LOOKBACK = 4
# A register's width in bits, by the letter of its scalar name.
SCALAR_BITS = {"b": 8, "h": 16, "s": 32, "d": 64}
# The arrangements of a 64-bit vector.
HALF_ARRANGEMENTS = ("8b", "4h", "2s", "1d")
# The bits of a SIMD&FP register.
REGISTER_BITS = 128
# The bits of one TBL index and of one result byte.
BYTE_BITS = 8
# The bytes of a register and of a 64-bit vector.
FULL_BYTES = 16
HALF_BYTES = 8
# The registers of a TBL table, which the architecture bounds at 4.
TABLE_REGISTERS_MAX = 4
# The count of SIMD&FP registers, which a table's list wraps at.
SIMD_REGISTERS = 32


def fail(message):
    print(f"binsec_arm64: {message}", file=sys.stderr)
    sys.exit(1)


def read(lines):
    """Return the instructions and the addresses of the symbols."""
    instructions = []
    symbols = set()
    for line in lines:
        symbol = SYMBOL.match(line)
        if symbol:
            symbols.add(int(symbol.group(1), 16))
            continue
        match = INSTRUCTION.match(line)
        if match:
            address, word, mnemonic, operands = match.groups()
            instructions.append((int(address, 16), word, mnemonic, operands.strip()))
    return instructions, symbols


def branch_targets(instructions):
    targets = set()
    for _, _, mnemonic, operands in instructions:
        if mnemonic in DIRECT_BRANCHES or mnemonic.startswith("b."):
            for target in BRANCH_TARGET.findall(operands):
                targets.add(int(target, 16))
    return targets


def check_indirect(instructions):
    """Refuse an indirect branch whose register no 64-bit load just set."""
    for index, (address, _, mnemonic, operands) in enumerate(instructions):
        if mnemonic != "br":
            continue
        register = operands.split()[0]
        before = instructions[max(0, index - INDIRECT_LOOKBACK):index]
        loads = [i for i in before if i[2] == "ldr" and i[3].startswith(register + ",")]
        if not loads:
            fail(f"br {register} at {address:#x} has no 64-bit load of {register} before it")


def destinations(mnemonic, operands):
    """Return each SIMD&FP register the instruction writes and the bits it writes."""
    if mnemonic.startswith("st") or mnemonic in ("tbl", "tbx") + FLAG_COMPARES:
        return []
    if operands.startswith("{"):
        if "]" in operands.split("}")[1].split(",")[0]:
            return []
        names = listed_registers(operands)
    else:
        names = [operands.split(",")[0].strip()]
        if mnemonic in ("ldp", "ldnp"):
            names.append(operands.split(",")[1].strip())
    return [width for width in (register_write(name) for name in names) if width]


def register_write(name):
    """Return (register, bits) for a write of fewer than 128 bits, else None."""
    scalar = re.fullmatch(r"([bhsd])(\d+)", name)
    if scalar:
        return int(scalar.group(2)), SCALAR_BITS[scalar.group(1)]
    vector = re.fullmatch(r"v(\d+)\.(\w+)", name)
    if vector and vector.group(2) in HALF_ARRANGEMENTS:
        return int(vector.group(1)), REGISTER_BITS // 2
    return None


def hooks(instructions, symbols, targets):
    lines = []
    for index, (address, _, mnemonic, operands) in enumerate(instructions):
        writes = destinations(mnemonic, operands)
        if not writes:
            continue
        if index + 1 >= len(instructions):
            fail(f"{mnemonic} at {address:#x} is the last instruction")
        after = instructions[index + 1][0]
        if after in targets or after in symbols:
            fail(f"the address after {mnemonic} at {address:#x} is a branch target")
        lines.append(f"# {mnemonic} {operands}: the bits above the write are 0")
        lines.append(f"hook {after:#x} with")
        for register, bits in writes:
            lines.append(f"  q{register}{{{REGISTER_BITS - 1}..{bits}}} := 0<{REGISTER_BITS - bits}>")
        lines.append("end")
    return lines


def listed_registers(operands):
    """Return the names of the registers that the operands' braces list, in order.

    llvm-objdump writes each register, but a list may name its first and last
    with a dash between them, so the script writes the ones between."""
    listed = operands[operands.index("{") + 1:operands.index("}")]
    if "-" not in listed:
        return [name.strip() for name in listed.split(",")]
    first, last = (name.strip() for name in listed.split("-"))
    start = re.fullmatch(r"v(\d+)\.(\w+)", first)
    end = re.fullmatch(r"v(\d+)\.(\w+)", last)
    if not start or not end or start.group(2) != end.group(2):
        fail(f"{{{listed}}}: a list the script does not read")
    count = (int(end.group(1)) - int(start.group(1))) % SIMD_REGISTERS + 1
    return [f"v{(int(start.group(1)) + k) % SIMD_REGISTERS}.{start.group(2)}" for k in range(count)]


def table_registers(operands):
    names = listed_registers(operands)
    first = re.fullmatch(r"v(\d+)\.16b", names[0])
    if not first or len(names) > TABLE_REGISTERS_MAX:
        fail(f"tbl {operands}: a table form the script does not model")
    start = int(first.group(1))
    for k, name in enumerate(names):
        if name != f"v{(start + k) % SIMD_REGISTERS}.16b":
            fail(f"tbl {operands}: a table whose registers do not follow each other")
    return [(start + k) % SIMD_REGISTERS for k in range(len(names))]


def tbl_replacement(word, operands):
    match = re.fullmatch(r"v(\d+)\.(16b|8b), \{[^}]*\}, v(\d+)\.(16b|8b)", operands)
    if not match or match.group(2) != match.group(4):
        fail(f"tbl {operands}: a form the script does not model")
    result, arrangement, index = int(match.group(1)), match.group(2), int(match.group(3))
    table = table_registers(operands)
    table_bits = REGISTER_BITS * len(table)
    concatenated = " :: ".join(f"q{register}" for register in reversed(table))
    if len(table) > 1:
        concatenated = f"({concatenated})"
    count = FULL_BYTES if arrangement == "16b" else HALF_BYTES
    parts = []
    for byte in reversed(range(count)):
        low = byte * BYTE_BITS
        shift = f"((uext{table_bits} q{index}{{{low + BYTE_BITS - 1}..{low}}}) lsl 3)"
        parts.append(f"({concatenated} lsr {shift}){{{BYTE_BITS - 1}..0}}")
    if count == HALF_BYTES:
        parts.insert(0, f"0<{REGISTER_BITS // 2}>")
    opcode = " ".join(word[i:i + 2] for i in (6, 4, 2, 0))
    return [
        f"# tbl {operands}: a byte whose index is past the table is 0",
        f"replace opcode {opcode} by",
        f"  q{result} := " + " :: ".join(parts),
        "end",
    ]


def replacements(instructions):
    lines = []
    seen = set()
    for _, word, mnemonic, operands in instructions:
        if mnemonic == "tbx":
            fail(f"tbx {operands}: a form the script does not model")
        if mnemonic != "tbl" or word in seen:
            continue
        seen.add(word)
        lines.extend(tbl_replacement(word, operands))
    return lines


def main():
    instructions, symbols = read(sys.stdin)
    if not instructions:
        fail("read no instruction")
    check_indirect(instructions)
    targets = branch_targets(instructions)
    lines = replacements(instructions) + hooks(instructions, symbols, targets)
    print("\n".join(lines))


if __name__ == "__main__":
    main()
