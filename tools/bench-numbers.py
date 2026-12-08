# docs/performance.md publishes speed, memory and flash figures that only
# bench/ can know, and the README's "At a glance" table repeats three of
# them. Both used to be one README. Nothing tied the prose to the CSVs, so the flash figure sat at 26.4
# kB while the real number was 27.3: bench/device-ram.sh had quietly dropped
# four modules and no one could tell. The Memory table drifted the same way
# (three stale stack rows, https://github.com/c4milo/chapulin/issues/90).
# This renders the numbers the CSVs imply and fails when either document
# disagrees.
#
# The decomposition sentence under the speed table went the same way once:
# its nine percentages, the milliseconds and the flash came from a scratch
# run with -DCH_NATIVE_WIDEMUL that no file recorded
# (https://github.com/c4milo/chapulin/issues/146). Each instruction CSV now
# carries that run as its native_insns column and the device model as its
# `total (CH_NATIVE_WIDEMUL)` row, and this renders the sentence from them,
# along with the two sentences that restate its mips32r2 figures.
#
# It compares rendered strings rather than parsing prose, so the rounding
# rule lives here and the documents follow it. tools/bench_record.py does
# the same for the record tables bench/record.sh's CSVs fill,
# tools/bench_scoreboard.py for the table that sets chapulin beside
# OpenSSL in docs/performance-openssl.md, from those CSVs and
# bench/primitives.sh's, and
# tools/bench_handshake.py for the server handshake tables
# bench/handshake-n2.sh's CSV fills. tools/speed_release.py draws that
# table as a chart for each CPU at each release, against the previous
# release's, and check_release runs its cases (docs/decisions.md 254).
# tools/inplace_chart.py draws each of bench/inplace.sh's CSVs, and its
# check_charts fails when a committed chart is not what its CSV draws, or
# docs/performance.md does not show it.
import csv
import re
import sys

from bench_handshake import check_handshake
from bench_record import check_record
from bench_scoreboard import PAGE as SCOREBOARD_PAGE, check_scoreboard
from inplace_chart import check_charts as check_inplace_charts
from speed_release import check_release

MHZ_HZ = 500_000  # 500 MHz at one instruction per cycle, in kilo-instructions

# CSV op -> the README table label that must carry its numbers.
OPS = {
    "aead_seal_1kib": "AEAD seal, per 1 KB record",
    "sha256_1kib": "SHA-256, per 1 KB",
    "x25519_scalarmult": "x25519 scalar multiply",
    "rsa_pss_verify_3072": "RSA-3072 PSS verify (default)",
    "p256_ecdsa_verify": "P-256 verify (`TRUST=raw-ecdsa`)",
    "handshake_crypto": "full pinned handshake crypto (`KEX=x25519`)",
    "mlkem_keygen": "ML-KEM-768 keygen (`KEX=pq`)",
    "mlkem_decaps": "ML-KEM-768 decapsulate (`KEX=pq`)",
    "handshake_crypto_pq": "full hybrid handshake crypto (`KEX=pq`)",
}

# The device model's row for the default build, KEX=pq, whose modules
# compile with -DCH_KEX_PQ (bench/device-ram.sh, docs/decisions.md 291).
PQ_TOTAL = "total (KEX=pq)"

# The three instruction CSVs in the speed table's column order. Each carries
# an insns column over the multiply decomposition firmware ships and a
# native_insns column over the same driver built with -DCH_NATIVE_WIDEMUL.
# The first cell is how the decomposition sentence names the target.
TARGETS = [
    ("mips32r2", "bench/results-insn.csv"),
    ("the Cortex-M3", "bench/results-insn-m3.csv"),
    ("rv32imac", "bench/results-insn-rv32.csv"),
]

# The rows the decomposition sentence prices, in the order it states them,
# and the rows it says the decomposition leaves unchanged.
DECOMPOSED_OPS = ["aead_seal_1kib", "x25519_scalarmult", "handshake_crypto"]
UNCHANGED_OPS = ["sha256_1kib", "rsa_pss_verify_3072", "p256_ecdsa_verify"]

# The sentence docs/verification.md and docs/porting.md each
# carry, restating the mips32r2 handshake percentage and the flash.
RESTATED = re.compile(r"the pinned handshake's crypto costs (\d+%) more on mips32r2, "
                      r"and the decomposition is ([0-9.]+ kB) of flash")

# README Memory table row label -> the bench/results-sram.csv quantities its
# cells carry, one list per column. A cell that shows two figures, such as
# "5504 / 3696", lists both. A label that opens with ** is a bold row, and
# the table bolds its cells too.
MEMORY = [
    ("`ch_tls` under `KEX=x25519` (includes 622 B TX staging)",
     [["session_struct_arm64"], ["session_struct_rv32"]]),
    ("receive buffer you provide (2048 shown; floor `CH_MIN_RXBUF`)",
     [["receive_buffer"], ["receive_buffer"]]),
    ("**total static working set, `KEX=x25519`**",
     [["static_working_set_arm64"], ["static_working_set_rv32"]]),
    ("`ch_tls` under `KEX=pq`, the default (includes 1806 B TX staging)",
     [["session_struct_pq_arm64"], ["session_struct_pq_rv32"]]),
    ("**total static working set, `KEX=pq`, the default** (2048 buffer)",
     [["static_working_set_pq_arm64"], ["static_working_set_pq_rv32"]]),
    ("`ch_tls` under `TRUST=webpki` (includes 2401 B TX staging)",
     [["session_struct_webpki_arm64"], ["session_struct_webpki_rv32"]]),
    ("**total static working set, `TRUST=webpki`** (12338 buffer, its floor)",
     [["static_working_set_webpki_arm64"], ["static_working_set_webpki_rv32"]]),
    ("peak stack, `ch_connect` (`KEX=x25519`, `TRUST=raw-rsa`)", [["stack_connect_rsa"]]),
    ("peak stack, `ch_connect` (`TRUST=raw-ecdsa`)", [["stack_connect_ecdsa"]]),
    ("peak stack, `ch_connect` (PSK)", [["stack_connect_psk"]]),
    ("peak stack, `ch_connect` (`TRUST=ca-rsa` / `TRUST=ca-ecdsa`)",
     [["stack_connect_ca_rsa", "stack_connect_ca_ecdsa"]]),
    ("peak stack, `ch_connect` (`TRUST=webpki`)", [["stack_connect_webpki"]]),
    ("peak stack, `ch_read` (worst case: KeyUpdate rekey)", [["stack_read"]]),
    ("peak stack, `ch_connect` (`KEX=pq`)", [["stack_connect_pq"]]),
    ("peak stack, `ch_write` / `ch_close`", [["stack_write", "stack_close"]]),
    ("`ch_tls` under `ROLE=server` (includes 1669 B TX staging)",
     [["session_struct_server_arm64"], ["session_struct_server_rv32"]]),
    ("**total static working set, `ROLE=server`** (2048 buffer)",
     [["static_working_set_server_arm64"], ["static_working_set_server_rv32"]]),
    ("peak stack, `ch_srv_accept` (`ROLE=server`)", [["stack_accept_server"]]),
    ("`ch_tls` under `ROLE=server SUITE=aesgcm`", [["session_struct_server_aes_arm64"]]),
    ("**total static working set, `ROLE=server SUITE=aesgcm`** (2048 buffer)",
     [["static_working_set_server_aes_arm64"]]),
    ("peak stack, `ch_srv_accept` (`ROLE=server SUITE=aesgcm`)", [["stack_accept_server_aes"]]),
    ("`ch_tls` under `TRUST=webpki SUITE=aesgcm`", [["session_struct_webpki_aes_arm64"]]),
    ("**total static working set, `TRUST=webpki SUITE=aesgcm`** (12338 buffer, its floor)",
     [["static_working_set_webpki_aes_arm64"]]),
    ("peak stack, `ch_connect` (`TRUST=webpki SUITE=aesgcm`)", [["stack_connect_webpki_aes"]]),
    ("`ch_tls` under `TRUST=webpki`, host object", [["session_struct_webpki_host_arm64"]]),
    ("**total static working set, `TRUST=webpki`, host object** (12338 buffer, its floor)",
     [["static_working_set_webpki_host_arm64"]]),
    ("`ch_tls` under `ROLE=server`, host object", [["session_struct_server_host_arm64"]]),
    ("**total static working set, `ROLE=server`, host object** (2048 buffer)",
     [["static_working_set_server_host_arm64"]]),
    ("`ch_tls` under `PROFILE=cnsa2 TRUST=raw-mldsa`", [["session_struct_cnsa2_mldsa_arm64"]]),
    ("**total static working set, `PROFILE=cnsa2 TRUST=raw-mldsa`** (7843 buffer, its floor)",
     [["static_working_set_cnsa2_mldsa_arm64"]]),
    ("`ch_tls` under `PROFILE=cnsa2 TRUST=ca-mldsa`", [["session_struct_cnsa2_ca_mldsa_arm64"]]),
    ("**total static working set, `PROFILE=cnsa2 TRUST=ca-mldsa`** (15656 buffer, its floor)",
     [["static_working_set_cnsa2_ca_mldsa_arm64"]]),
    ("peak stack, `ch_connect` (`PROFILE=cnsa2 TRUST=raw-mldsa`)", [["stack_connect_cnsa2_mldsa"]]),
    ("peak stack, `ch_connect` (`PROFILE=cnsa2 TRUST=ca-mldsa`)",
     [["stack_connect_cnsa2_ca_mldsa"]]),
    ("`ch_tls` under `TRUST=raw-mldsa`",
     [["session_struct_mldsa_pq_arm64"], ["session_struct_mldsa_pq_rv32"]]),
    ("**total static working set, `TRUST=raw-mldsa`** (7843 buffer, its floor)",
     [["static_working_set_mldsa_pq_arm64"], ["static_working_set_mldsa_pq_rv32"]]),
    ("`ch_tls` under `TRUST=ca-mldsa`",
     [["session_struct_ca_mldsa_pq_arm64"], ["session_struct_ca_mldsa_pq_rv32"]]),
    ("**total static working set, `TRUST=ca-mldsa`** (15656 buffer, its floor)",
     [["static_working_set_ca_mldsa_pq_arm64"], ["static_working_set_ca_mldsa_pq_rv32"]]),
    ("peak stack, `ch_connect` (`TRUST=raw-mldsa`)", [["stack_connect_mldsa_pq"]]),
    ("peak stack, `ch_connect` (`TRUST=ca-mldsa`)", [["stack_connect_ca_mldsa_pq"]]),
    ("`ch_tls` under `PROFILE=cnsa2 ROLE=server` (host object)", [["session_struct_cnsa2_server_arm64"]]),
    ("**total static working set, `PROFILE=cnsa2 ROLE=server`** (2179 buffer, its floor)",
     [["static_working_set_cnsa2_server_arm64"]]),
    ("peak stack, `ch_srv_accept` (`PROFILE=cnsa2 ROLE=server`)", [["stack_accept_cnsa2_server"]]),
]

# The stack figures that the Memory prose states. Each entry is a sentence
# with {} in place of each figure, and one list per {} of the
# bench/results-sram.csv quantities that figure states. One figure can
# state two quantities, such as the one peak "under both" ca modes. Its
# list names both, and the two must agree. A STACK_MAKE or STACK_PRUNE
# value in a sentence is the one bench/sram.sh measures the figure with.
# Commit 4d32968d moved ch_pubkey_from_pem's peak to 640 bytes, and the
# prose kept 576 and 496 until commit 1bc84ce0, because no check read it.
STACK_PROSE = [
    ("The whole chain peaks at {} bytes", [["stack_connect_pq"]]),
    ("Its `ch_connect` peaks at {} bytes in the host object this host builds, through "
     "`rsa_sign64.c`'s RSA-PSS signer",
     [["stack_connect_webpki"]]),
    ("(`STACK_PRUNE=hca_write_certificate_verify`) the deepest chain is ML-KEM's decapsulation, "
     "at {} bytes",
     [["stack_connect_webpki_without_hca_write_certificate_verify"]]),
    ("(`STACK_PRUNE=hca_write_certificate_verify,mlkem_decaps_rank,mlkem_keygen_dk_rank,"
     "mlkem_decaps_rank_hw,mlkem_keygen_dk_rank_hw`) "
     "it is the chain walk into an RSA verify on 64-bit words, at {} bytes",
     [["stack_connect_webpki_without_hca_write_certificate_verify_mlkem"]]),
    ("(`STACK_MAKE='TRUST=webpki HOST_TARGET=' STACK_PRUNE=mlkem_decaps_rank,mlkem_keygen_dk_rank`) "
     "its deepest chain is `rsa_sign.c`'s ladder, at {} bytes",
     [["stack_connect_webpki_device_without_mlkem"]]),
    ("(`STACK_PRUNE=mlkem_decaps_rank,mlkem_keygen_dk_rank,hca_write_certificate_verify`) "
     "it is the chain walk into an RSA-4096 verify on 32-bit words, at {} bytes",
     [["stack_connect_webpki_device_without_mlkem_hca_write_certificate_verify"]]),
    ("`ch_srv_accept` peaks at {} bytes in the host object this host builds",
     [["stack_accept_server"]]),
    ("(`STACK_PRUNE=srv_mldsa_send_certificate_verify`) the deepest chain is `rsa_sign64.c`'s RSA-PSS "
     "signer, at {} bytes",
     [["stack_accept_server_without_srv_mldsa_send_certificate_verify"]]),
    ("(`STACK_PRUNE=srv_mldsa_send_certificate_verify,rsa_sign64_pss`) it is the verify of a "
     "client's ML-DSA-87 chain, at {} bytes",
     [["stack_accept_server_without_srv_mldsa_send_certificate_verify_rsa_sign64_pss"]]),
    ("(`STACK_PRUNE=srv_mldsa_send_certificate_verify,rsa_sign64_pss,mldsa87_verify,"
     "mldsa87_verify_cpu`) it is the encapsulation to the client's key into K-PKE encrypt and "
     "Keccak, at {} bytes",
     [["stack_accept_server_without_srv_mldsa_send_certificate_verify_rsa_sign64_pss_mldsa87_verify"]]),
    ("(`STACK_PRUNE=srv_mldsa_send_certificate_verify,rsa_sign64_pss,mldsa87_verify,"
     "mldsa87_verify_cpu,srv_kex_share`) it is the verify of a client's chain under a pinned RSA "
     "CA key, at {} bytes",
     [["stack_accept_server_without_srv_mldsa_send_certificate_verify_rsa_sign64_pss_mldsa87_verify"
       "_srv_kex_share"]]),
    ("its `ch_srv_accept` peaks at {} bytes, through the encapsulation "
     "(`STACK_MAKE='ROLE=server TRUST=none HOST_TARGET='`)",
     [["stack_accept_server_device"]]),
    ("There the signer's deepest chain is `rsa_sign.c`'s ladder, at {} bytes "
     "(`STACK_PRUNE=srv_kex_share`)",
     [["stack_accept_server_device_without_srv_kex_share"]]),
    ("The call itself measures {} bytes of stack under both `TRUST=ca-rsa` and "
     "`TRUST=ca-ecdsa`",
     [["stack_pubkey_from_pem_ca_rsa", "stack_pubkey_from_pem_ca_ecdsa"]]),
    ("On arm64 `bench/stack.py` measures {} bytes of stack for the chain call, {} for "
     "the key call and {} for the bundle call",
     [["stack_chain_from_pem"], ["stack_p256_key_from_pem"], ["stack_anchors_from_pem"]]),
    ("its key call peaks at {} bytes (`STACK_MAKE='ROLE=server TRUST=none HOST_TARGET='`)",
     [["stack_p256_key_from_pem_device"]]),
    ("So a host program gives the key call {} bytes of stack", [["stack_p256_key_from_pem"]]),
    ("On arm64 it peaks at {} bytes in `ROLE=server TRUST=none`", [["stack_rsa_key_from_pem"]]),
    ("and there the call peaks at {} bytes, through the verification of its signature",
     [["stack_rsa_key_from_pem_device"]]),
    ("`ch_connect` peaks through the ML-DSA-87 signer of the client's certificate, at {} bytes in "
     "the raw mode and {} in the CA mode", [["stack_connect_cnsa2_mldsa"], ["stack_connect_cnsa2_ca_mldsa"]]),
    ("(`STACK_PRUNE=hca_write_certificate_verify`) the deepest chain is ML-KEM-1024's decapsulation, "
     "at {} bytes in the raw mode and {} in the CA mode",
     [["stack_connect_cnsa2_mldsa_without_hca_write_certificate_verify"],
      ["stack_connect_cnsa2_ca_mldsa_without_hca_write_certificate_verify"]]),
    ("(`STACK_PRUNE=hca_write_certificate_verify,mlkem_decaps_rank,mlkem_keygen_dk_rank`) it is the "
     "ML-DSA-87 verify, at {} bytes in the raw mode and {} in the CA mode",
     [["stack_connect_cnsa2_mldsa_without_hca_write_certificate_verify_mlkem"],
      ["stack_connect_cnsa2_ca_mldsa_without_hca_write_certificate_verify_mlkem"]]),
    ("The session struct is {} bytes in both modes, the size of the default build's",
     [["session_struct_mldsa_pq_arm64", "session_struct_ca_mldsa_pq_arm64", "session_struct_pq_arm64"]]),
    ("`ch_connect` peaks through the same signer, at {} bytes in the raw mode and {} in the CA mode",
     [["stack_connect_mldsa_pq"], ["stack_connect_ca_mldsa_pq"]]),
    ("(`STACK_PRUNE=hca_write_certificate_verify`) the deepest chain is the verify of the server's "
     "signature, at {} bytes in the raw mode and {} in the CA mode",
     [["stack_connect_mldsa_pq_without_hca_write_certificate_verify"],
      ["stack_connect_ca_mldsa_pq_without_hca_write_certificate_verify"]]),
]


def render_insns(n):
    """Instruction count as the table writes it: thousands under a million."""
    if n < 1_000_000:
        return "%d k" % round(n / 1000)
    return "%.1f M" % (n / 1_000_000)


def render_ms(n):
    """Milliseconds at 500 MHz, 1 IPC: two decimals under a millisecond."""
    ms = n / MHZ_HZ
    return "%.2f" % ms if ms < 1 else "%d" % round(ms)


def render_percent_more(insns, native):
    """The decomposition's cost as the sentence states it: the shipped count
    over the native one, as a whole percent of the native count."""
    return "%d%%" % round(100 * (insns - native) / native)


def read_csv(path, column):
    """Each row's first cell mapped to its named column, as an integer. The
    first uncommented row is the header that names the columns; a cell
    that is not a number is skipped."""
    rows = {}
    index = None
    with open(path) as f:
        for row in csv.reader(f):
            if not row or row[0].startswith("#"):
                continue
            if index is None:
                if column not in row:
                    print("lint-bench-numbers: %s has no %s column" % (path, column))
                    return rows
                index = row.index(column)
                continue
            try:
                rows[row[0]] = int(row[index])
            except (ValueError, IndexError):
                continue
    return rows


def prose(text):
    """The text with each run of whitespace as one space, so a sentence
    matches however the source wraps it."""
    return re.sub(r"\s+", " ", text)


def table_row(readme, label, cell_count):
    """The cells of the table row carrying this label, whatever its spacing."""
    pattern = r"\|\s*%s\s*\|" % re.escape(label) + r"\s*([^|]+?)\s*\|" * cell_count
    m = re.search(pattern, readme)
    return None if m is None else m.groups()


def check_speed(readme):
    """Each speed row, rendered from the mips32r2, Cortex-M3 and rv32imac counts."""
    rc = 0
    columns = [(path, read_csv(path, "insns")) for _, path in TARGETS]
    for op, label in OPS.items():
        missing = [path for path, counts in columns if op not in counts]
        if missing:
            for path in missing:
                print("lint-bench-numbers: %s missing from %s" % (op, path))
            rc = 1
            continue
        mips, m3, rv32 = (counts[op] for _, counts in columns)
        want = (render_insns(mips), render_ms(mips), render_insns(m3), render_insns(rv32))
        got = table_row(readme, label, len(want))
        if got is None:
            print("lint-bench-numbers: docs/performance.md has no speed row for %r" % label)
            rc = 1
        elif got != want:
            print("lint-bench-numbers: %r says %s; the CSVs render as %s"
                  % (label, " / ".join(got), " / ".join(want)))
            rc = 1
    return rc


def check_decomposition(readme):
    """The decomposition sentence's clause for each target: what the three
    rows the decomposition sets cost over the native multiply, and that
    the rows it calls unchanged are."""
    rc = 0
    text = prose(readme)
    for target, path in TARGETS:
        insns = read_csv(path, "insns")
        native = read_csv(path, "native_insns")
        missing = [op for op in DECOMPOSED_OPS + UNCHANGED_OPS
                   if op not in insns or op not in native]
        if missing:
            print("lint-bench-numbers: %s lacks insns or native_insns for %s"
                  % (path, ", ".join(missing)))
            rc = 1
            continue
        want = tuple(render_percent_more(insns[op], native[op]) for op in DECOMPOSED_OPS)
        m = re.search(r"on %s, AEAD seal costs (\d+%%) more, x25519 (\d+%%) more, "
                      r"and the pinned handshake (\d+%%) more" % re.escape(target), text)
        if m is None:
            print("lint-bench-numbers: the decomposition sentence has no clause for %s" % target)
            rc = 1
        elif m.groups() != want:
            print("lint-bench-numbers: the decomposition sentence says %s costs %s more; "
                  "%s renders as %s" % (target, " / ".join(m.groups()), path, " / ".join(want)))
            rc = 1
        moved = [op for op in UNCHANGED_OPS if insns[op] != native[op]]
        if moved:
            print("lint-bench-numbers: the decomposition sentence calls SHA-256 and both "
                  "signature verifies unchanged, but %s moves %s" % (path, ", ".join(moved)))
            rc = 1
    return rc


def check_decomposition_mips(readme):
    """The mips32r2 clause's milliseconds and the flash the decomposition
    takes, then the two sentences that restate that clause."""
    rc = 0
    text = prose(readme)
    insns = read_csv("bench/results-insn.csv", "insns")
    native = read_csv("bench/results-insn.csv", "native_insns")
    flash = read_csv("bench/results-device.csv", "mips_flash_B")
    if "handshake_crypto" not in native or "total (CH_NATIVE_WIDEMUL)" not in flash:
        print("lint-bench-numbers: bench/results-insn.csv lacks native_insns for "
              "handshake_crypto, or bench/results-device.csv the total (CH_NATIVE_WIDEMUL) row")
        return 1
    want_ms = render_ms(insns["handshake_crypto"] - native["handshake_crypto"])
    m = re.search(r"the pinned handshake \d+% more, or (\d+) ms at 500 MHz", text)
    if m is None:
        print("lint-bench-numbers: the decomposition sentence does not state the mips32r2 "
              "handshake cost in milliseconds")
        rc = 1
    elif m.group(1) != want_ms:
        print("lint-bench-numbers: the decomposition sentence says the mips32r2 handshake "
              "costs %s ms more; bench/results-insn.csv renders as %s" % (m.group(1), want_ms))
        rc = 1
    want_kb = "%.1f kB" % ((flash["total"] - flash["total (CH_NATIVE_WIDEMUL)"]) / 1024)
    m = re.search(r"of which the multiply decomposition is ([0-9.]+ kB)", text)
    if m is None:
        print("lint-bench-numbers: docs/performance.md does not state the flash the decomposition takes")
        rc = 1
    elif m.group(1) != want_kb:
        print("lint-bench-numbers: docs/performance.md says the multiply decomposition is %s of flash, "
              "the device model says %s" % (m.group(1), want_kb))
        rc = 1
    want = (render_percent_more(insns["handshake_crypto"], native["handshake_crypto"]), want_kb)
    return rc | check_restated("docs/verification.md",
                               prose(open("docs/verification.md").read()), want) \
        | check_restated("docs/porting.md", prose(open("docs/porting.md").read()), want)


def check_restated(name, text, want):
    """One file's restatement of the mips32r2 handshake percentage and the
    decomposition's flash, against the pair the CSVs render."""
    m = RESTATED.search(text)
    if m is None:
        print("lint-bench-numbers: %s does not restate the mips32r2 handshake percentage "
              "and the decomposition's flash" % name)
        return 1
    if m.groups() != want:
        print("lint-bench-numbers: %s restates the decomposition as %s more and %s; "
              "bench/ renders as %s more and %s" % (name, m.group(1), m.group(2), want[0], want[1]))
        return 1
    return 0


def check_memory(readme):
    """Each Memory table row, and the figures the Memory prose states."""
    sram = read_csv("bench/results-sram.csv", "bytes")
    needed = [q for _, columns in MEMORY + STACK_PROSE for cells in columns for q in cells]
    missing = sorted(set(q for q in needed if q not in sram))
    if missing:
        print("lint-bench-numbers: bench/results-sram.csv lacks %s" % ", ".join(missing))
        return 1
    rc = 0
    for label, columns in MEMORY:
        cell = "**%s**" if label.startswith("**") else "%s"
        want = tuple(cell % " / ".join(str(sram[q]) for q in cells) for cells in columns)
        got = table_row(readme, label, len(columns))
        if got is None:
            print("lint-bench-numbers: docs/performance.md has no memory row for %r" % label)
            rc = 1
        elif got != want:
            print("lint-bench-numbers: %r says %s; bench/results-sram.csv renders as %s"
                  % (label, " | ".join(got), " | ".join(want)))
            rc = 1
    return rc | check_memory_prose(readme, sram) | check_stack_prose(readme, sram)


def check_memory_prose(readme, sram):
    """The two Memory sentences that state what rv32 saves."""
    rc = 0
    # "needs N bytes less than the host figure in either device build":
    # one N for the KEX=x25519 and KEX=pq builds, so their differences must
    # agree before the prose can. TRUST=webpki carries four more
    # pointer-sized fields and gets its own sentence and its own N.
    less = sram["session_struct_arm64"] - sram["session_struct_rv32"]
    less_pq = sram["session_struct_pq_arm64"] - sram["session_struct_pq_rv32"]
    less_webpki = sram["session_struct_webpki_arm64"] - sram["session_struct_webpki_rv32"]
    m = re.search(r"needs ([0-9]+) bytes less than the host figure in either device\s+build",
                  readme)
    m_webpki = re.search(r"so that build needs ([0-9]+)\s+bytes less than the host figure\s+on\s+rv32",
                         readme)
    if less != less_pq:
        print("lint-bench-numbers: rv32 saves %d bytes under KEX=x25519 but %d under "
              "KEX=pq; docs/performance.md states one figure for both" % (less, less_pq))
        rc = 1
    elif not m or not m_webpki:
        print("lint-bench-numbers: docs/performance.md does not state the rv32 saving for the device "
              "builds and for TRUST=webpki")
        rc = 1
    elif m.group(1) != "%d" % less or m_webpki.group(1) != "%d" % less_webpki:
        print("lint-bench-numbers: docs/performance.md says rv32 saves %s bytes (device builds) and %s "
              "(TRUST=webpki), the CSV says %d and %d"
              % (m.group(1), m_webpki.group(1), less, less_webpki))
        rc = 1
    return rc


def check_stack_prose(readme, sram):
    """Each sentence of STACK_PROSE, wherever the Memory prose states it,
    with each figure written as the prose writes a byte count."""
    rc = 0
    text = prose(readme)
    for sentence, figures in STACK_PROSE:
        for quantities in figures:
            if len(set(sram[q] for q in quantities)) > 1:
                print("lint-bench-numbers: bench/results-sram.csv measures %s as %s bytes, and "
                      "docs/performance.md states one figure for them: %r"
                      % (" and ".join(quantities),
                         " and ".join(str(sram[q]) for q in quantities), sentence))
                rc = 1
        want = tuple("{:,}".format(sram[quantities[0]]) for quantities in figures)
        pattern = "([0-9,]+)".join(re.escape(part) for part in sentence.split("{}"))
        found = re.findall(pattern, text)
        if not found:
            print("lint-bench-numbers: docs/performance.md does not state %r" % sentence)
            rc = 1
        for got in found:
            got = got if isinstance(got, tuple) else (got,)
            if got != want:
                print("lint-bench-numbers: docs/performance.md says %r; bench/results-sram.csv "
                      "renders it as %r" % (sentence.format(*got), sentence.format(*want)))
                rc = 1
    return rc


def check_flash(readme):
    """The two totals rows of the device model, as kB in the prose: the
    default build, KEX=pq, and the KEX=x25519 build."""
    rc = 0
    flash = read_csv("bench/results-device.csv", "mips_flash_B")
    if "total" not in flash or PQ_TOTAL not in flash:
        print("lint-bench-numbers: bench/results-device.csv lacks the total or the %r row"
              % PQ_TOTAL)
        return 1
    want = ("%.1f kB" % (flash[PQ_TOTAL] / 1024), "%.1f kB" % (flash["total"] / 1024))
    m = re.search(r"Flash is ([0-9.]+ kB) for the default build, `KEX=pq`, and ([0-9.]+ kB) "
                  r"under\s+`KEX=x25519`", readme)
    if not m:
        print("lint-bench-numbers: docs/performance.md does not state the two flash figures")
        rc = 1
    elif m.groups() != want:
        print("lint-bench-numbers: docs/performance.md says flash is %s and %s, the device model "
              "says %s and %s" % (m.groups() + want))
        rc = 1
    return rc


def check_floor(readme):
    """Two x25519 per handshake: the recurring floor in ms, and its share of
    the pinned handshake's crypto, both from the mips32r2 column."""
    insns = read_csv("bench/results-insn.csv", "insns")
    two = 2 * insns["x25519_scalarmult"]
    want_ms = render_ms(two)
    want_pct = "%d" % round(100 * two / insns["handshake_crypto"])
    m = re.search(r"so about (\d+) ms is the recurring floor and (\d+)% of the "
                  r"pinned handshake's crypto", prose(readme))
    if not m:
        print("lint-bench-numbers: docs/performance.md does not state the two-x25519 floor")
        return 1
    if (m.group(1), m.group(2)) != (want_ms, want_pct):
        print("lint-bench-numbers: docs/performance.md says two x25519 are %s ms and %s%% of the "
              "pinned handshake; bench/results-insn.csv renders as %s ms and %s%%"
              % (m.group(1), m.group(2), want_ms, want_pct))
        return 1
    return 0


def check_flash_ecdsa(readme):
    """The ecdsa trade: RSA's verifier and signer out, P-256's modules in,
    and the TRUST=raw-ecdsa build's own total. bench/device-ram.sh compiles
    that build with -DCH_PIN_ECDSA, so its total is not the KEX=x25519
    total less RSA plus P-256: the define changes the modules both share."""
    flash = read_csv("bench/results-device.csv", "mips_flash_B")
    rsa = flash["rsa"] + flash["rsa_mont"] + flash["rsa_sign"]
    p256 = sum(b for module, b in flash.items()
               if module.endswith(" (TRUST=raw-ecdsa)") and not module.startswith("total"))
    want = tuple("%.1f kB" % (b / 1024) for b in (rsa, p256, flash["total (TRUST=raw-ecdsa)"]))
    m = re.search(r"trades ([0-9.]+ kB) of RSA for ([0-9.]+ kB) of P-256 and totals "
                  r"([0-9.]+ kB)", prose(readme))
    if not m:
        print("lint-bench-numbers: docs/performance.md does not state the ecdsa flash trade")
        return 1
    if m.groups() != want:
        print("lint-bench-numbers: docs/performance.md says the ecdsa mode trades %s of RSA for %s of P-256 "
              "and totals %s; the device model says %s, %s and %s" % (m.groups() + want))
        return 1
    return 0


def check_speed_ecdsa(readme):
    """The ecdsa trade's speed side: P-256 verify over RSA-3072-PSS verify,
    from the mips32r2 column."""
    insns = read_csv("bench/results-insn.csv", "insns")
    want = "%.1f" % (insns["p256_ecdsa_verify"] / insns["rsa_pss_verify_3072"])
    m = re.search(r"Its verify costs ([0-9.]+) times the default's on mips32r2", prose(readme))
    if not m:
        print("lint-bench-numbers: docs/performance.md does not state the ecdsa verify's speed")
        return 1
    if m.group(1) != want:
        print("lint-bench-numbers: docs/performance.md says the ecdsa verify costs %s times the default's; "
              "bench/results-insn.csv renders as %s" % (m.group(1), want))
        return 1
    return 0


def check_decision_x25519():
    """docs/decisions.md entry 7's cost of one x25519, in both columns."""
    insns = read_csv("bench/results-insn.csv", "insns")
    native = read_csv("bench/results-insn.csv", "native_insns")
    want = (render_ms(insns["x25519_scalarmult"]), render_ms(native["x25519_scalarmult"]))
    m = re.search(r"a scalar multiplication takes about (\d+) ms on the mips32r2 reference "
                  r"target, or (\d+) ms in a build that asserts `CH_NATIVE_WIDEMUL`",
                  prose(open("docs/decisions.md").read()))
    if not m:
        print("lint-bench-numbers: docs/decisions.md does not state x25519's cost")
        return 1
    if m.groups() != want:
        print("lint-bench-numbers: docs/decisions.md says x25519 takes %s ms and %s ms; "
              "bench/results-insn.csv renders as %s ms and %s ms" % (m.groups() + want))
        return 1
    return 0


def check_glance(readme):
    """The README's two At a glance memory rows, for the default build,
    KEX=pq, and for the KEX=x25519 build: each one's 32-bit static working
    set, its peak stack and its flash, the same figures docs/performance.md
    states in full (docs/decisions.md 291)."""
    sram = read_csv("bench/results-sram.csv", "bytes")
    flash = read_csv("bench/results-device.csv", "mips_flash_B")
    rows = [
        ("default build", ("static_working_set_pq_rv32", "stack_connect_pq", PQ_TOTAL)),
        ("`KEX=x25519` build", ("static_working_set_rv32", "stack_connect_rsa", "total")),
    ]
    rc = 0
    for label, (static, stack, total) in rows:
        want = (str(sram[static]), str(sram[stack]), "%.1f kB" % (flash[total] / 1024))
        m = re.search(r"\| Memory, %s \| (\d+) B static working set on a 32-bit "
                      r"device, receive buffer included; (\d+) B peak stack, measured on arm64; "
                      r"([0-9.]+ kB) of flash \|" % re.escape(label), readme)
        if not m:
            print("lint-bench-numbers: README has no At a glance memory row for the %s" % label)
            rc = 1
        elif m.groups() != want:
            print("lint-bench-numbers: README's At a glance row for the %s says %s B, %s B and %s; "
                  "bench/ renders as %s B, %s B and %s" % ((label,) + m.groups() + want))
            rc = 1
    return rc


def main():
    readme = open("docs/performance.md").read()
    rc = 0
    rc |= check_glance(open("README.md").read())
    rc |= check_speed(readme)
    rc |= check_decomposition(readme)
    rc |= check_decomposition_mips(readme)
    rc |= check_memory(readme)
    rc |= check_flash(readme)
    rc |= check_flash_ecdsa(readme)
    rc |= check_floor(readme)
    rc |= check_speed_ecdsa(readme)
    rc |= check_decision_x25519()
    rc |= check_record(readme)
    rc |= check_scoreboard(open(SCOREBOARD_PAGE).read(), readme)
    rc |= check_inplace_charts()
    rc |= check_release()
    rc |= check_handshake(readme)
    if rc == 0:
        print("lint-bench-numbers: docs/performance.md's figures, its record tables, its charts "
              "and its server handshake tables, docs/performance-openssl.md's table beside "
              "OpenSSL, the README's At a glance rows and docs/decisions.md's x25519 cost match "
              "bench/")
    return rc


if __name__ == "__main__":
    sys.exit(main())
