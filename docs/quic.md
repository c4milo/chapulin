# QUIC handshake mode

A `TRANSPORT=quic-nonblocking` build runs the TLS 1.3 client this tree already has over
QUIC's CRYPTO frames instead of TLS records, and protects QUIC packets with the
keys that handshake produces. It takes handshake bytes from the caller, hands
handshake bytes back, seals and opens packets on request, and opens no socket.

It exists because colibri, an HTTP/2 and HTTP/3 library, calls chapulin through
stompy, and HTTP/3 runs over QUIC. chapulin covers HTTP/1.1 and HTTP/2 over TLS
and TCP today, which is what stompy's S3 client needs, so this mode is about
HTTP/3 alone.

The mode is not a QUIC client. chapulin owns every key and every packet's
protection. colibri owns everything that is not cryptography: packet numbers,
ACKs, loss recovery, congestion control, flow control, streams, connection IDs,
Retry and version negotiation logic, and path validation. RFC 9001 §4.1.3 and
§4.1.4 define the interface a TLS stack gives QUIC; §5 defines the packet
protection that interface feeds. This mode covers both and stops there.

This document states what the mode is, the AES exception it needs and how the
build holds it, the interface it exposes, the suspendable driver step by step
with the state each step leaves behind, what the build reuses, the bounds that
need measuring, what the mode does not do, what it does not check or provide,
and which `CLAUDE.md` sentences and numbered invariants a `TRANSPORT=quic-nonblocking`
build falsifies. An appendix holds three replacement texts: the two AES rules
and the file-pair chain. The section "What changes in `CLAUDE.md`" holds the
other eight sentences, "What changes in `docs/invariants.md`" holds the four
invariants the mode amends and the two it adds, and "What changes in
`docs/decisions.md`" holds the five entries it falsifies beside entry 6.

`docs/decisions.md` entry 38 records the trade. `docs/webpki.md` is the model
for this document's shape, and the trust mode it describes is unaffected: a
QUIC build is still a raw mode, a CA mode or `TRUST=webpki`.

## Status

Decided, the interface is written, the build axis carries it, and the mode
is implemented. The design has chapulin owning packet protection at every
level, with the AES exception below. `quic.c`, `quic_config.c` and
`quic_step.c` run the handshake over CRYPTO frames, and the six
packet-protection sources under them protect the packets. The Makefile's
`TRANSPORT` axis packages all of it: `make lib TRANSPORT=quic-nonblocking` links an
object that exports the eighteen `ch_quic_` calls. `make quic-footprint`
prints what exists, read from the tree, and `make lint-quic-partition` holds
the mode to the files named `quic*`. The next section states the stub rule
the mode was built under, which has no subject left here.

`quic_config.[ch]` is not in the file list below. It holds the configuration
rules `ch_quic_init` applies and the stored revocation epoch it loads, which
are `tls.c`'s and which a `TRANSPORT=quic-nonblocking` object does not compile. They sit
in their own pair because `CLAUDE.md` caps a hand-written file at 500 lines
and `quic.c` was at it. Under `TRUST=webpki` the trust rules are not copied
there: `quic_config.c` calls `webpki_cfg_ok`, the function `ch_connect`
calls, so SPKI pins, anchors and tickets mean the same thing on both
transports (`docs/decisions.md` entry 64).

Every claim about chapulin names the file and line it came from, or
names the file and the function, make target, variable or numbered entry
it came from, which stays true when lines move. A line citation in this
document that names no commit was read at commit `156d8e5`. A citation
read at another commit is followed by "at" and that commit. A citation
that gives only a colon and a line number continues the file and commit
of the nearest line citation before it in its paragraph or table row.
`make lint-doc-citations` holds each line citation to its file at its
commit (`docs/decisions.md` entry 341). Numbers
marked *measured* come from a program that ran, or
from a command whose text is given. *Derived* means a formula over measured
inputs, and the formula is shown. Nothing here is an estimate, and no number in
this file substitutes for `bench/sram.sh`.

Every RFC line number cites the plain-text file rfc-editor.org publishes:
`rfc9001.txt`, `rfc9000.txt`, `rfc8999.txt`, `rfc9221.txt`, `rfc7301.txt` and
`rfc9846.txt`. This tree carries them, in `docs/rfcs/`, with their SHA-256
sums beside them. A line number means nothing against a different printing of
the same document, so `make lint-rfcs` holds each file to its recorded hash
and refuses a citation to an RFC the tree does not carry. The megabyte buys
an auditor the ability to check a citation without leaving the repository,
which is the whole reason the citations carry line numbers at all. TLS 1.3 is cited as RFC
9846, as the rest of the tree cites it (`docs/decisions.md` entry 4). QUIC is
RFC 9000, QUIC-TLS is RFC 9001, loss recovery is RFC 9002, the
version-independent header shape is RFC 8999, ALPN is RFC 7301, and unreliable
datagrams are RFC 9221.

The programs quoted below ran outside the repository. They are evidence, not
code to land.

## The stubs and the marker

The build axis landed with the first line of code and not after it, so every
later lane had a target that compiled and every check already ran on the new
axis. That meant the mode's `.c` files existed before the mode did: each one
defined every function its header declares and implemented none, and the mode
linked and did nothing. Three rules held that state, and each was checked
rather than stated.

1. **Every stub fails closed.** A stub returned a refusal its header
   documents and wrote nothing through its out-parameters. No stub returned
   `CH_OK`. A stub that could would have handed a caller an unprotected packet
   the day it linked.
2. **Every stub is greppable and counted.** A stub body carried one line, in
   one fixed form: `// CH_QUIC_STUB: not implemented yet; this call fails
   closed and writes nothing.` `make quic-footprint` counts that line per
   function, so the report read "43 declared, 39 stubbed, 4 implemented"
   rather than a count of definitions. The Makefile's `QUIC_STUB_SRCS` grepped
   the same line, and two checks carried an exception bounded by that list:
   `lint-tidy`'s stub pass, with `readability-non-const-parameter` off, and
   `lib-check`'s `RAND=extern` import check.
3. **A test proves rule 1.** `bin/quic_stub_test` called every function that
   was still a stub, required each refusal, and filled every buffer it passed
   with `0xa5` before the call and compared it after, so "writes nothing" was
   measured. `make lint-quic-surface` failed on a stub the file never called.

Every function is implemented now, so the marker matches nothing and the
three rules have no subject. `QUIC_STUB_SRCS`, the two exceptions,
`bin/quic_stub_test` and the mutant on `quic_step.c` went in the commit that
implemented the last stub, as INV-28 said they would. `make quic-footprint`
still counts the marker and reports 0 stubbed, and `make lint-quic-surface`
still holds `quic.h` to the interface table below. INV-28 then held the same
three rules over the `ROLE=server` stubs, which carried `CH_SRV_STUB`, and it
retired in turn when the last of those was implemented; `docs/invariants.md`
records the retirement above its first entry.

Two things the axis did that this document did not plan, both named in the
Makefile beside the list they change. `QUIC_PENDING` held the four sources
that keep their TLS text and need a QUIC arm — `handshake_parser.c`,
`handshake_record.c`, `handshake_auth.c` and `handshake_post.c` — for as long
as the object could not compile them. Every arm landed with the driver, so
the list is empty and the object compiles all four beside
`handshake_message.c`. The parser's arm now sits in `handshake_parser_ee.c`,
which took `hsp_parse_encrypted_exts` out of `handshake_parser.c`, and the
object compiles that file too. The name stays because `TRANSPORT_FILTER` and
`tools/quic-partition.py` read it. And `LIB_VARIANT` gained `$(TRANSPORT)` as
a term, so no two transports write an object of the same name to the same
path.

## What QUIC asks of a TLS stack

RFC 9001 §4.1.3 states the split (`rfc9001.txt:462-464`): QUIC takes the
unprotected content of TLS handshake records as the content of CRYPTO frames,
and TLS record protection is not used by QUIC. So the stack produces and
consumes bare handshake messages — the 4-byte header and its body — with no
record header, no inner content type, no padding and no record AEAD.

RFC 9001 §4.1.4 names what TLS hands over per encryption level
(`rfc9001.txt:546-553`): a secret, an AEAD function and a KDF. QUIC then derives
the packet protection key, the packet protection IV and the header protection
key by the labels in §5.1. In this mode that derivation happens inside the TLS
object.

Four encryption levels, three packet number spaces, and CRYPTO frames in three
of the four levels (RFC 9001 §4.1.3, `rfc9001.txt:455-460`):

| level | packet number space | carries CRYPTO frames | secret comes from |
| --- | --- | --- | --- |
| Initial | Initial | yes | the client's Destination Connection ID, not TLS (RFC 9001 §5.2) |
| 0-RTT | application data | no | TLS, if 0-RTT is offered |
| Handshake | Handshake | yes | TLS |
| 1-RTT | application data | yes | TLS |

The order of the handover, from the client column of RFC 9001 §4.1.5 Figure 5
(`rfc9001.txt:597-632`), with the transport parameters added from §8.2
(`rfc9001.txt:1930-1932`): QUIC gives TLS its transport parameters, asks for
bytes and gets the ClientHello; gives TLS the server's Initial-level bytes and
gets the Handshake keys; gives TLS the server's Handshake-level bytes and gets
the client Finished, the completion signal and the 1-RTT keys. After that TLS
is passive. It still consumes CRYPTO bytes, because a NewSessionTicket arrives
that way.

One ordering rule shapes the interface below. RFC 9001 §4.1.4 says the
availability of new keys is always a result of providing inputs to TLS
(`rfc9001.txt:530-531`). A QUIC stack never polls for keys; it delivers bytes
and collects what that delivery produced.

## What the derivation costs, measured

RFC 9001 §5.1 derives packet keys with TLS 1.3's HKDF-Expand-Label
(`rfc9001.txt:1017-1021`), so every QUIC label goes through the `tls13 ` prefix
`hkdf.c` writes. Six labels are involved: `client in` and `server in` (§5.2),
`quic key`, `quic iv` and `quic hp` (§5.1), and `quic ku` (§6.1). QUIC version
2 replaces the last four with `quicv2 key`, `quicv2 iv`, `quicv2 hp` and
`quicv2 ku` (RFC 9369 §3.3.2, `rfc9369.txt:167-174`). The longest is 10 bytes
and `HKDF_LABEL_MAX` is 12 (`hkdf.h:81`), so no constant moves. QUIC always
passes a zero-length context (`rfc9001.txt:1021`).

*Measured*, 2026-09-16. A program linking the tree's unmodified `hkdf.c`,
`chacha20.c`, `poly1305.c`, `aead.c`, `ct.c` and `sha256.c`, and nothing else,
reproduces RFC 9001 Appendix A.1's Initial secrets and keys for both directions
and every value of Appendix A.5:

    quic key             c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8
    quic iv              e0459b3474bdd0e44a41c144
    quic hp              25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4
    quic ku              1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9
    payload ciphertext   655e5cd55c41f69080575d7999c25a5bfb
    mask                 aefefe7d03
    packet               4cfe4189655e5cd55c41f69080575d7999c25a5bfb

The last line is a complete, wire-valid QUIC 1-RTT packet built out of this
tree. Three facts follow.

The key schedule needs no change. `keysched.c` includes only `ct.h` and `hkdf.h`
(`keysched.c:3-4` at `3432a5d`) and holds no reference to the record layer.

The ChaCha20 header protection of RFC 9001 §5.4.4 already exists.
`chacha20_block(key, nonce, counter, out)` (`chacha20.h:23-24`) is the function
§5.4.4 names (`rfc9001.txt:1338-1362`). `counter` is `sample[0..3]` read as a
little-endian 32-bit value, byte by byte: §5.4.4 says an implementation that
takes a 32-bit integer in place of the byte sequence reads that sequence
little-endian (`rfc9001.txt:1344-1347`), and `CLAUDE.md` forbids assuming host
endianness. `nonce` is `sample[4..15]` taken as bytes. `chacha20_block` writes
64 bytes (`chacha20.h:12`, `chacha20.h:24`), of which `quic_packet.c` reads
the first 5 as the mask. Appendix A.5 is the unit vector that pins the byte
order: `sample = 5e5cd55c41f69080575d7999c25a5bfb` and `mask = aefefe7d03`
(`rfc9001.txt:2546-2547`), which the measured program above reproduces. The
header comment says the function exists to derive the Poly1305 one-time key
(`chacha20.h:22`), and QUIC gives it a second caller.

The AEAD already takes a variable-length associated data. `aead_seal` and
`aead_open` take an `aad` pointer and an `aad_len` (`aead.h:19-29`). The TLS
record layer always passes its fixed 5-byte header and the function never
assumed that; a QUIC packet's associated data is the whole unprotected header
(`rfc9001.txt:1141-1143`), whose length varies.

The same program derives the Initial-level keys correctly too — the 16-byte
`quic key` and 16-byte `quic hp` of Appendix A.1. Deriving them is not the
problem. Using them is.

## Where packet protection lives

### The requirement

RFC 9001 §5 and §5.2: Initial packets use AEAD_AES_128_GCM with keys derived
from the Destination Connection ID of the client's first Initial packet
(`rfc9001.txt:989-991`). RFC 9001 §5.4.1 makes header protection follow the
AEAD, and §5.4.3 makes the Initial level's mask `AES-ECB(hp_key, sample)`
(`rfc9001.txt:1336`). RFC 9001 §5.8 computes the Retry Integrity Tag with
AEAD_AES_128_GCM under a key and a nonce the RFC prints
(`rfc9001.txt:1499-1502`), and RFC 9000 §17.2.5.2 makes a client discard a
Retry packet whose tag does not validate.

None of it is negotiable. The salt, the AEAD and the hash belong to the QUIC
version and are fixed before any TLS message is parsed (RFC 9001 §5.2). A
client that selects TLS_CHACHA20_POLY1305_SHA256 still performs AES-128-GCM and
AES-128-ECB on Initial packets, because the TLS suite does not reach that level.
The Handshake and 1-RTT levels are unaffected, and the measured packet above is
a complete 1-RTT packet built from this tree with nothing added.

The AES surface is narrow. GCM uses only the forward cipher function (NIST SP
800-38D), and the §5.4.3 mask is one forward block (FIPS 197), so no inverse
cipher is needed. It is still AES, plus GHASH.

### The rule it contradicts

`CLAUDE.md` at `3432a5d`: "ChaCha20/Poly1305/x25519 are constant time by construction — keep
them that way; AES never enters this codebase precisely to avoid tables."
`docs/decisions.md` entry 6 recorded the same trade at `3432a5d`: "Cost: the IoT profile's
mandatory AES-CCM suite and AES-only servers. Gain: constant time by
construction on any core — no lookup tables, no timing claim to defend."
Both have since taken the exception this section argues for, and "What
changes in `CLAUDE.md`" says where.

The rule is categorical and the reason under it is not. The reason is about
what a lookup table leaks, and a table leaks the key it is indexed with. Every
key AES touches in QUIC is public, and the RFC says so in its own words.

### Every key AES touches in QUIC is public

**Initial.** The secret comes from HKDF-Extract with a salt of
`0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a` and the Destination Connection ID
field as input keying material (`rfc9001.txt:1051-1055`). The salt is printed
in the RFC (`rfc9001.txt:1066`). The Destination Connection ID travels in the
clear in every long header (RFC 8999 §5.1, `rfc8999.txt:181-182`). RFC 9001
draws the conclusion itself (`rfc9001.txt:999-1001`): because anyone can
compute the Initial keys, Initial packets are not considered to have
confidentiality or integrity protection. QUIC version 2 changes the salt to
`0x0dede3def700a6db819381be6e269dcbf9bd2ed9`, which RFC 9369 §3.3.1 prints
(`rfc9369.txt:158-165`), and the labels, which §3.3.2 prints, and nothing
else about the derivation, so the same conclusion holds for its Initial keys.

**Retry.** RFC 9001 §5.8 prints the key and the nonce
(`rfc9001.txt:1499-1502`): K is 128 bits equal to
`0xbe0c690b9f66575a1d766b54e368c84e` and N is 96 bits equal to
`0x461599d35d632bf2239825bb`. RFC 9001 §5 says the same of these packets
(`rfc9001.txt:1002-1003`): Retry packets use a fixed key and so lack
confidentiality and integrity protection. RFC 9369 §3.3.3 prints version 2's
pair, `0x8fb4b01b56ac48e260fbcbcead7ccc92` and `0xd86969bc2d7c6d9990efb04a`
(`rfc9369.txt:176-188`).

**Header protection at those levels.** The mask key is `quic hp` derived from
the same Initial secret (RFC 9001 §5.1, `rfc9001.txt:1029-1032`), so it is
public for the same reason the packet key is.

So the complete list of key bytes an AES implementation in this tree ever sees
is three items in each QUIC version: a 16-byte packet key and a 16-byte header
protection key, both expanded from `HKDF-Extract(initial_salt, dcid)` under
the version's salt and labels, and one 16-byte constant the version's RFC
prints. No traffic secret `keysched.c` derives is among them.

### The AES exception, stated as an invariant

The argument above is only as good as the rule that keeps it true tomorrow, so
the rule has to be checkable, not merely stated. It is INV-26 in
`docs/invariants.md`, which stopped at INV-27 when this was written (`docs/invariants.md:279` at `e7cc18a`), in the
entry shape INV-20 already uses for the certificate parser, at the weaker of
the two Semgrep grades for the reason below.

**What it forbids, exactly.** No source in this tree may pass a key to `aes.c`
or `gcm.c` other than these three: the `hkdf_expand_label` output over
`initial_secret`, where `initial_secret` is `hkdf_extract` over the printed
salt of the packet's QUIC version, RFC 9001 §5.2's or RFC 9369 §3.3.1's, and
the Destination Connection ID the caller supplied; the header protection key
expanded from that same secret; and the 16-byte constant RFC 9001 §5.8 or RFC
9369 §3.3.3 prints. Equivalently and more bluntly: exactly two library sources may call
a symbol `aes.h` or `gcm.h` declares, `quic_initial.c` (the Initial packet
path) and `quic_retry.c` (the Retry tag, minted and checked), and no other file may call one
or construct the key type below. Every symbol those two headers declare begins
`aes_` or `gcm_`; the invariant states that naming rule too, so its claim and
the Semgrep rule that checks it name the same set of symbols.

**No session field holds an AES key, and the key type is opaque outside three
sources.** `aes.h` declares a key type, `aes_public_key`, and two
constructors: `aes_public_key_initial`, over the Initial secret's inputs, and
`aes_public_key_retry`, over the §5.8 constant. Every `aes_` and `gcm_` entry
takes that type and nothing else, so a call that passes a `rec_dir` key or a
bare `uint8_t` array does not compile.

`ch_quic` stores the Destination Connection ID in `initial_dcid` and
`initial_dcid_len`, and stores no key. `ch_quic_initial_keys` copies those
bytes and derives nothing; `quic_initial.c` builds the one direction's key each
packet needs on its own stack, and `quic_retry.c` does the same with the §5.8
constant. So no key object outlives a call, and the shape that used to defeat
this rule has no target: a file could write `q->initial_tx.key.round_keys` and
`quic_initial.c` would then pass that struct to `aes_encrypt_block` as a
permitted caller, and today `initial_tx` does not exist.

Because nothing stores a key by value, the type can be opaque, and it is.
`aes.h` declares `typedef struct aes_public_key aes_public_key;` and
stops. `aes_public_key.h` holds the body, and exactly three sources include it:
`aes.c`, `quic_initial.c` and `quic_retry.c`, the three that build a key
on a stack frame. In every other file the type is incomplete, so
`aes_public_key k;`, `aes_public_key k[1];`, an assignment and a write to a
field are each a compiler error rather than a pattern someone has to match.
Zero heap does not forbid this, because the three sources that need the body
are the three that include the header carrying it.

So INV-26 is now two things with different grades. Building a key is a
compile-time refusal. Naming an `aes_` or `gcm_` entry is Semgrep-tripwire on
`docs/invariants.md`'s scale — an identifier ban, which catches honest drift
and not a determined reintroduction under another name
(`docs/invariants.md:34-35`). The allowlist that keeps the type incomplete is a
tripwire too: a fourth name added to `KEY_HOLDERS` in
`tools/quic-footprint.py` is a diff a reviewer looks for.

**What the change does not close.** A file can write a traffic secret into
`q->initial_dcid` instead, and the constructor will derive an AES key from it.
That is safer than writing round keys, because `hkdf_extract` and three
`hkdf_expand_label` calls sit between the write and the S-box: what the table
is indexed with is an HKDF output, not the secret, and recovering it by cache
timing gives an attacker the Initial packet protection key that RFC 9001 §5
says anyone can compute anyway. `WIDEMUL_CEILING` holds `hkdf.c` and `sha256.c`
at 0 wide multiplies and `lint-wide-multiply` holds each one's
conditional-branch count per compiler and target, so a branch a compiler puts
on secret bytes shows as a count that grew. The write is still wrong and
review is still what catches it.
`docs/invariants.md` INV-26 states it in the same words.

**How the build catches the rest.** Four checks, three of which already exist
for something else.

1. A Semgrep rule, `inv-26-aes-public-keys-only`, written as the family shape
   `inv-5-profiled-cert-parser` uses (`.semgrep/invariants.yml:212-226`)
   rather than as a list of names. `pattern-either:` holds four branches, the
   shape `inv-1-seal-only-in-record` uses for its two alternatives
   (`.semgrep/invariants.yml:191-193`). The first branch is a `patterns:`
   block with `pattern: $F(...)` and `metavariable-regex: metavariable: $F,
   regex: ^(aes|gcm)_`, the conjunction shape `inv-5-profiled-cert-parser`
   uses, because the regex constrains the same node the pattern matched. The
   second branch is the same `metavariable-regex` over a bare `pattern: $F`,
   which matches the name used as a value: `&aes_encrypt_block`, a function
   pointer assigned from the name, the name passed as an argument. The first
   branch matches none of those, because the later call through the pointer
   binds `$F` to the pointer's own name, so taking the address alone would
   otherwise defeat the rule. The rule carried two more branches,
   `pattern: aes_public_key $K = ...;` and
   `pattern: aes_key_schedule $K = ...;`, and they are gone: an initializer
   needs the type's body, and outside the three sources that include
   `aes_public_key.h` there is no body, so the compiler refuses the edit before
   a pattern could match it. Either branch is an error outside
   `paths: exclude: [test,
   proof, fuzz, spec, bench, bin, examples, quic_initial.c, quic_retry.c, aes.c, gcm.c]`, the two permitted
   callers and the two definition sites. The regex covers every symbol `aes.h`
   and `gcm.h` declare under those two prefixes, including a symbol
   added tomorrow, which an enumerated list of names would not, and check 4
   below is what holds that premise. It is still a
   tripwire rather than structural, because this tree grades this exact
   construct that way: `inv-5-profiled-cert-parser` is built from the same two
   pieces, `pattern: $F(...)` with a prefix-family `metavariable-regex`
   (`.semgrep/invariants.yml:213`, `:220`), and its own message calls it
   tripwire grade, catching honest drift by name and not a reintroduction
   under another name (`.semgrep/invariants.yml:206-207`,
   `docs/invariants.md:316`). An AES entry point named something else evades
   `^(aes|gcm)_`. So the invariant states the naming rule that makes its claim
   and this check say the same thing: every symbol `aes.h` and `gcm.h` declare
   begins `aes_` or `gcm_`, and INV-26 claims that no library source outside
   `quic_initial.c` and `quic_retry.c` names a symbol that begins `aes_`
   or `gcm_`. Check 4 fails the build when
   that naming rule stops holding. `.semgrep/invariants.yml`
   held 13 rules at `3432a5d` (*measured*,
   `grep -c 'id:' .semgrep/invariants.yml`), and
   `lint-invariants` runs them.
2. `lint-codegen-partition` (`Makefile`) already forced every library
   source into exactly one of two hand-kept lists at `3432a5d`: `WIDEMUL_CEILING`, the
   secret-bearing sources held at a wide-multiply count, which held 24 files
   then, and `WIDEMUL_PUBLIC`, the sources whose every operand is public,
   which held 19. The two summed to the 43 `.c` files at the repository root.
   `aes.c` and `gcm.c` went into `WIDEMUL_PUBLIC`, beside the entry the list
   carries for each file saying what that file may see
   (`Makefile`). The Makefile states the consequence in its own
   words: "A secret arriving in any of these is a design change, and this list
   is where it lands." Moving `aes.c` out of that list is the diff a reviewer
   looks for, and the `SUITE=aesgcm` build made it: that build passes `aes.c`
   and `gcm.c` a traffic key, so both now sit in `WIDEMUL_CEILING`
   (`CODEGEN_SRCS` in the `Makefile`).
3. `lib-check` (`Makefile`) diffs the packaged object's exported symbols
   against `PUBLIC` (`Makefile`) and fails on any difference. No `aes_` or
   `gcm_` symbol is in `PUBLIC`, so the AES cannot leave the object and be
   reused on something else by a caller.
4. `lint-quic-surface` (`Makefile`) runs `tools/quic-footprint.py
   --check-surface`, which already reads `aes.h` and `gcm.h` for its
   report. It fails on three things. A function or a function-like macro in
   either header named outside the `aes_` and `gcm_` family: check 1 matches
   names, so a name outside what it matches is AES the rule never sees. A type
   either header gives a body, which would put a key back within reach of
   every file that includes them. And any library source outside `aes.c`,
   `quic_initial.c` and `quic_retry.c` that includes `aes_public_key.h`, which
   is the one line that undoes the opacity. All three turn a premise from a
   comment into a check.

**The mutants that prove checks 1 and 4 work.** One `.violation` file whose edit adds
a call to `aes_encrypt_block` on the 1-RTT packet path in `quic_packet.c`,
with `invariant: INV-26`, `file: quic_packet.c`,
`catches: test/lint-invariants.sh` and no `builds:` line. The framework takes
a `bin/` binary by name or a script by path (`test/violations.py:184-187`), and
a make target is neither, so `test/lint-invariants.sh` is a new script, in the
shape of `test/lint-wide-multiply.sh`, that runs `make lint-invariants`. The
work creates it, and `SH_SRCS` reads the tracked `*.sh` files rather than a
hand-kept list (`Makefile`), so `lint-shellcheck` picks it up with no
further edit. A script target
with no `builds:` line rebuilds nothing (`test/violations.py:189`,
`test/violations.py:219-225`), so the edit is one Semgrep matches whether or
not it compiles. `test/violations/` held 89 files at `3432a5d` (*measured*,
`ls test/violations/*.violation | wc -l`), `test/violations.py` applies the
edit and requires the named target to fail, and an edit whose old text no
longer matches fails as stale rather than passing silently.

The value branch and check 4 each get the same treatment, because a branch no
mutant fires is a branch nobody has seen work.
`inv26-aes-entry-taken-as-value.violation` stores `&aes_encrypt_block_hp` in a
function pointer in `quic_packet.c` and calls through the pointer, so the call
branch matches nothing and the value branch is what fails
`test/lint-invariants.sh`. `inv26-cipher-entry-off-prefix.violation` adds a
`quic_encrypt_block` declaration to `aes.h` and fails
`test/lint-quic-surface.sh`, a second script in the shape of
`test/lint-quic-partition.sh`. `inv26-key-header-fourth-reader.violation` adds
`#include "aes_public_key.h"` to `quic_packet.c` and fails the same script,
because that include is what makes a key buildable there.

**The mutant that proves the compiler works.** A compiler refusal needs a catch
target that compiles, and `test/violations.py` counts a build failure under a
`builds:` line as `unguarded` rather than `caught`, because an edit that will
not compile proves nothing about the tests
(`test/violations.py:255-260`). A script target builds nothing of its own, so
the compiler's refusal becomes the script's own exit status.
`test/quic-builds.sh` runs `make bin/quic_driver_test`, which compiles every
`QUIC_SRCS` file, and `inv26-secret-into-stored-key.violation` writes a byte of
`q->t.wr_secret` into `q->initial_tx.key.round_keys` in `quic.c` and requires
that script to fail. That is the original bypass, and it now names a member
that does not exist.

### The AES axis, and what each value means

A device object's Makefile `AES` variable picks which implementation of the
AES-128 key expansion and forward cipher it carries, and a host object, the
one `TRUST=webpki`, `ROLE=server` and `ROLE=both` build on arm64 or x86-64
(`docs/decisions.md` entry 89), carries the AES instructions and takes no
`AES` value. `aes_block.h` states the contract every implementation meets,
and `aes.c` calls it: that file owns the `aes_public_key`, derives the RFC
9001 keys into it, and hands round keys down as plain bytes.

| object | source | what it is |
| --- | --- | --- |
| device, `AES=soft` (default) | `quic_aes_soft.c` | FIPS 197 in C, with the S-box as a 256-byte table |
| device, `AES=extern` | `aes_extern.c` | forwards to `ch_aes_block`, which the image defines, with a 16-byte or a 32-byte key |
| host | `aes_hw.c`, `ghash_hw.c`, `gcm_hw.c`, `gcm_vaes.c`, `gcm_avx512.c` and `gcm_avx512_kernel.c`, and in a QUIC object `quic_aes_soft.c` | the compiler's AES intrinsics, ARMv8 or x86-64, turned on per function, GHASH on the carry-less multiply, and counter mode and the one-pass seal and open on both, and on x86-64 the whole seal and open on 512-bit registers (decision 130); the table beside them for QUIC's public keys; the caller's `CH_CPU_CONSTANT_TIME_AES` bit in `ch_cfg.cpu` picks for each session |

The host object is the one that changes GHASH and counter mode as well as
the cipher. For a schedule on the instructions, `gcm.c`'s
`multiply_by_subkey` and `hash_data` call `gcm_multiply_by_subkey_hw` and
`gcm_hash_data_hw` in `ghash_hw.c`, which compute the same GF(2^128)
products with three carry-less 64-bit products per block, Karatsuba's form,
in vector registers. The data loop multiplies up to eight blocks by powers
of H, which each call computes first, and reduces once per pass, with two
more carry-less products. A device object runs `gcm.c`'s portable multiply,
128 masked steps per block, and compiles no `ghash_hw.c`, and so does a
QUIC host object for a schedule on the table. Counter mode's whole blocks
go to `gcm_hw.c`'s `gcm_counter_blocks_hw`, which runs eight counter blocks
through the rounds together and wipes its keystream once per call, and a
seal's whole passes of eight blocks go to its `gcm_seal_passes_hw`, which
runs each pass's AES rounds and then GHASH's products of the pass before in
one loop, so the core runs both instructions at once. The table and a
peripheral run one block per call, and so does the last partial block in
every object. `ghash_hw.h` and `gcm_hw.h` state the contracts, and
`ghash_vector.h` holds the GHASH steps both `.c` files compile. Each is a
pair of its own rather than more entries in `aes_block.h`, because `aes.c`
alone calls that header and `gcm.c` alone calls these two.

One implementation per device object, the way a `TRUST` value puts one
pinned algorithm in one object. The table and `aes_extern.c` define the
same two entries, so a second one would not link; `lint-trust-separation`
checks the packaged source list per build, and
`test/violations/aes-two-implementations-in-one-object.violation` is the
mutant that proves it fires. The host object's QUIC object is the one pair
admitted (`docs/decisions.md` entries 81 and 89). It holds `aes_hw.c`,
`ghash_hw.c`, `gcm_hw.c`, `gcm_vaes.c`, `gcm_avx512.c`,
`gcm_avx512_kernel.c` and `quic_aes_soft.c`, whose two entries take the
names `aes_soft_expand_round_keys` and `aes_soft_cipher_block` there, so
the seven link together. Each
`aes_key_schedule` records the cipher that expanded it, and `aes.c` and
`gcm.c` run it on that one: an Initial key on the instructions when the
session's `ch_cfg.cpu` holds `CH_CPU_CONSTANT_TIME_AES` and on the table
otherwise, the Retry key on the table, and a traffic key on the
instructions whatever the bits say. A session without the bit also holds
ChaCha20 alone for traffic, so it runs no AES instruction and no
carry-less multiply. The lint's host rows admit that pair and no other,
and its TCP suite host object holds no table.

The entries take plain byte arrays rather than an `aes_key_schedule`. That is
INV-26's first check holding: `aes_public_key.h` is the one file that gives
`aes_public_key` a body, exactly three sources include it, and an
implementation that took the struct would have to become a fourth. Taking
bytes keeps the count at three, so none of the implementations can build a
key object at all.

**Detection is the caller's, at run time.** The host test picks the
architecture when the object is built: the compiler targets arm64 or x86-64,
NEON or SSE2 on a little-endian core, and has `unsigned __int128`, and the
object compiles with `-DCH_CPU_RUNTIME`, which `cpu_cfg.h` refuses on any
other target. `aes_hw.c` uses the ARMv8 crypto extensions on arm64
(`<arm_neon.h>`, `vaeseq_u8` and `vaesmcq_u8`) and AES-NI on x86-64
(`<wmmintrin.h>`, `_mm_aesenc_si128` and `_mm_aesenclast_si128`). On x86-64
the second, with SSE2's shifts and exclusive-ors, also expands a key a round
key at a time in vector registers, and arm64 expands it a word at a time
(decision 123). `ghash_hw.c` uses `vmull_p64`, the 64-bit
PMULL the Arm C Language Extensions put in the AES extension, on arm64, and
PCLMULQDQ, `_mm_clmulepi64_si128`, on x86-64. Neither file takes an
instruction flag: a target pragma at the top of each puts the target
attribute on each of its functions, `+aes` on arm64 and `aes` and `pclmul`
on x86-64, so the instructions appear in those files alone, and the rest of
the object runs on any CPU of its architecture. The caller probes the CPU
and states what it found in `ch_cfg.cpu`; every init call refuses a value
without `CH_CPU_PROBED`. Nothing here probes a CPU and nothing asks an
operating system. An arm64 core cannot answer the question itself --
reading `ID_AA64ISAR0_EL1` from EL0 takes SIGILL -- so runtime detection
means per-OS code, which the C11-and-libc rule forbids and which the
bare-metal m3 and freertos lanes have nobody to ask. A builder who passes
`-march` for a newer CPU makes the whole object require that CPU, whatever
the bits say. The intrinsic headers are the compiler's own, so they are not
third-party code.

### What the AES axis proves

CBMC cannot read an intrinsic. An AES instruction has no C body to unwind, and
`ch_aes_block` is a function this tree does not contain, so the proofs cover
`quic_aes_soft.c`'s cipher alone. `aes_hw.c` is held to it by test, and
`aes_extern.c`'s forwarding is proved over a contract stub of the hook. This is
what each one rests on, and nothing more:

| path | proved | tested |
| --- | --- | --- |
| `soft` | `proof/aes_harness.c`: memory safety and absence of UB over unconstrained inputs at the module's real bound. `spec/lean/Spec/Aes.lean` through `test/diff_aes.h`: the cipher against FIPS 197 as the spec states it | FIPS 197 §B and §C.1, RFC 9001 Appendix A, RFC 9369 Appendix A, SP 800-38D and Wycheproof AES-GCM, in `bin/quic_test` |
| host | `proof/aes_runtime_harness.c`: `aes.c` in the QUIC host suite object, over contract stubs of both ciphers' six entries, is memory-safe and UB-free, puts an Initial key on the instructions only under a `ch_cfg.cpu` that holds `CH_CPU_CONSTANT_TIME_AES`, out of every 32-bit value, the Retry key on the table, and a traffic key of either length never on the table. `proof/aes_traffic_harness.c`: the traffic-key constructor in the TCP host object, over stubs of the instructions. `proof/srv_select_runtime_harness.c` and `proof/quic_config_webpki_suite_harness.c`: the default order and the `ch_cfg.cpu` rule. The instructions themselves: nothing | `bin/aes_equiv_test`: the round keys and the cipher block against `soft`, byte for byte, over fixed edge cases, every single-bit key and block, and 200,000 random pairs, and 2,258 cases of the multi-block counter mode against `soft` one block at a time: every block count through three passes and a block, counters that wrap past 2^32 at every place in a pass, and the three layouts `gcm.c` passes, and a search of the stack each key expansion leaves for any word the expansion computed, on arm64's word loop or x86-64's register expansion (decision 123). `bin/ghash_equiv_test`: GHASH on the carry-less multiply against `gcm.c`'s portable GHASH, byte for byte, at three levels: 117,409 multiplies (zero, one, x^127, all ones and R against each other, every pair of single-bit operands, 1,000 squares and 100,000 random pairs), 617 runs of the data loop over every length from 0 to 415 bytes, which is three passes of eight blocks and more, and 200 random lengths up to 16,384, a check that no power of H, no power's two halves added and none of the last pass's sums stays on the stack below a call to the data loop, the one-pass seal or the one-pass open, nor the last keystream of either, and 3,213 whole AEAD cases (seal, GHASH, open with the genuine tag and with one bit of it flipped, which must leave zeros, the in-place seal, and opens in place and five bytes below the ciphertext), every payload length through three passes of the counter mode among them. `bin/quic_test_hw`: the same published vectors `bin/quic_test` runs, once with the Initial keys on the instructions and once on the table. `bin/wycheproof_test_host`: the AES-GCM suite, run once with the AES bit and once without. `bin/diff_quic_hw`: the AES and GCM rows of the Lean differential, which `make diff` runs where the host test passes. `bin/aes_runtime_test`: RFC 9001 and RFC 9369 Appendix A with the bit and without it, the SP 800-38D and FIPS 197 vectors under traffic keys, and a count of every call into the table, the instructions and the carry-less multiply. `test/aes-runtime-qemu.sh`, in CI's mips job: that binary and both suite loop binaries built for x86-64 under `qemu-x86_64 -cpu max,-aes,-pclmulqdq`, where the rows without the bit pass and the rows with it die of SIGILL. `test/aes-runtime-disasm.sh`, in CI's arm64 and macOS jobs: three host objects, disassembled, hold the AES and carry-less multiply instructions in `aes_hw.c`'s, `ghash_hw.c`'s, `gcm_hw.c`'s and `gcm_vaes.c`'s functions alone. `bin/aes_suite_test`, `bin/quic_suite_test`, the QUIC, tcp-nonblocking and blocking loop tests, `bin/webpki_session_aes` and `bin/srv_flight_test_aes` |
| `extern` | `proof/aes_extern_harness.c`: the four entries are memory-safe and UB-free over unconstrained inputs, each expansion writes the key and then zeros at exactly the bound `aes_block.h` states, and each cipher entry calls the hook once with the stored key, the key length its name says, a readable input and a writable output, `in == out` included. The hook is a contract stub, so nothing about the cipher it computes is proved | through `test/aes_extern_hook.c`, a stand-in hook that runs `soft`'s cipher for both key lengths and aborts on any other: `bin/quic_test_extern`, the same published vectors `bin/quic_test` runs, AES-256 included, and the layout each expansion writes; `bin/wycheproof_test_aes_extern`: the AES-GCM suite; `bin/diff_quic_extern`: the AES and GCM rows of the Lean differential; `bin/aes_suite_test_extern`, `bin/quic_suite_test_extern` and both loop tests; e2e's client and server tests against OpenSSL under each suite. What the image's peripheral computes is not tested here and cannot be |

`bin/ghash_equiv_test` is a QUIC host object, whose `gcm.c` holds both
GHASH bodies and runs the one a schedule names, and it compiles `gcm.c` a
second time, through `test/ghash_equiv_soft.c`, under renamed entries,
which reach the portable GHASH's two static steps the proofs cover. The
AEAD cases run one copy under a schedule on the instructions, with
`ghash_hw.c`'s GHASH and the multi-block counter mode, and the other under
a schedule on the table, with the portable GHASH and the one-block counter
loop; `bin/aes_equiv_test` holds the two block ciphers to each other.
Every pair of single-bit operands puts each product degree from 0 to 254
through the reduction on its own.
`test/violations/ghash-hw-reduction-constant.violation` reduces by
0xc400000000000000 where the reversed field polynomial needs 0xc200000000000000,
`ghash-hw-cross-product-halves-swapped.violation` swaps the two halves of the
middle term, the cross products' sum, `ghash-hw-powers-reversed.violation` runs a pass's blocks
against the powers of H in the wrong order, and
`ghash-hw-partial-block-dropped.violation` drops a last partial block; each
requires that binary to fail. `ghash-hw-powers-wipe-skipped.violation` stops the
data loop's wipe before the powers of H, `ghash-hw-sums-past-wipe.violation`
moves the pass's sums past the end of that wipe, and
`ghash-hw-powers-held-in-registers.violation` reads the powers through an
ordinary pointer, so the compiler holds them in registers and copies some to
stack slots of its own; the binary's copy of the stack below one call finds
each. `gcm-hw-seal-last-pass-unhashed.violation` drops the one-pass seal's hash
of its last pass, and `gcm-hw-seal-hashes-plaintext.violation` hashes the pass
before's plaintext, which only a seal into a second buffer shows;
`gcm-hw-open-hashes-after-decrypt.violation` hashes each pass of the one-pass
open after it decrypts it, which only an open in place or below its ciphertext
shows. The AEAD cases find all three. All ten edit the shared C after the
instruction, not either architecture's arm, so they land on an ARMv8 runner and
an x86-64 one alike.

Two more mutants hold the build rather than the arithmetic, because the
equivalence test cannot see a host object that runs the portable GHASH on a
schedule the instructions run: the bytes agree and only the time differs.
`ghash-hw-falls-back-to-portable.violation` guards the TCP host object's
GHASH on a macro no build defines, and `test/quic-builds.sh` fails it,
because that script compiles `gcm.c` for each host object and requires the
object to call both `ghash_hw.c` entries. `ghash-hw-source-unpackaged.violation`
drops `ghash_hw.c` from the host object's source list, and
`lint-trust-separation` fails it. `aes-hw-counter-falls-back-to-one-block.violation`
does to counter mode what the first does to GHASH, and the same script fails
it, because it also requires the object to call `gcm_counter_blocks_hw`,
`gcm_seal_passes_hw` and `gcm_open_passes_hw`. For an arm64 target the
script requires `gcm_seal_arm64`, `gcm_open_arm64` and their EOR3 copies in
place of the two pass entries, and no counter mode call in the TCP suite
object, which runs every schedule on `gcm_arm64.c` (`docs/decisions.md` entry
158).

`bin/aes_equiv_test` compares three things. The round keys are compared
whole, so a key schedule that diverges is named at the schedule rather than
three rounds later inside a block; the cipher output is compared, which is the
answer callers depend on; and the multi-block counter mode is compared with
`soft`'s cipher run one block at a time, output and returned counter both. It
also runs both implementations with `in == out`, the aliasing `gcm.c` uses for
its counter block. `aes-hw-counter-short-pass-dropped.violation` skips a last
pass shorter than eight blocks, and `aes-hw-counter-wrap-carries-into-iv.violation`
carries a counter's wrap past 2^32 into the IV bytes; that binary fails each.
`test/violations/aes-hw-diverges-from-soft.violation` starts the hardware key
expansion with an unrotated word and requires that binary to fail, so the
equivalence check is itself checked. The two architectures share the expansion
and supply helpers of their own (decisions 123 and 158), so that mutant edits
arm64's helpers and seven more edit the shared code or one architecture's
helpers. Each names `test/docker-aes-runtime-qemu.sh
aes-equiv`, which builds the binary for both architectures and runs each under
qemu, so each lands on every machine. The binary also searches the stack each
key expansion leaves for any word the expansion computed.

**What none of this proves.** An `AES=extern` build is verified by this tree
up to the hook and no further: the tests above run a stand-in, and the
integrator owns the real `ch_aes_block` the way it owns `ch_rand_bytes`. And a
host object's AES is checked on the architecture the runner has: a run on an
ARMv8 host exercises the `vaeseq_u8` arm and leaves the AES-NI arm compiled
but unrun, and the reverse on x86-64. Both arms are exercised only across both
CI jobs. The same holds for `ghash_hw.c`: an ARMv8 runner runs PMULL and
leaves the PCLMULQDQ arm compiled but unrun. `bin/aes_equiv_test` alone runs
on both architectures in one job: `test/aes-runtime-qemu.sh aes-equiv` builds
it for x86-64 and for arm64 and runs each under qemu in CI's mips job. A host
session without the AES
bit is shown to run no instruction on x86-64 alone: QEMU's arm64 models all
implement the AES extension and none turns it off, so on arm64 that claim
rests on `bin/aes_runtime_test`'s counts and on `test/aes-runtime-disasm.sh`,
which finds the instructions in `aes_hw.c`'s, `ghash_hw.c`'s and
`gcm_hw.c`'s functions alone.

None of the three rows is a timing measurement. Every entry above compares
bytes, and no check in this tree times an AES instruction or a table lookup.
What the rows do carry is a branch count: `aes.c`, `quic_aes_soft.c`,
`aes_extern.c` and `gcm.c` are in `BRANCH_SRCS`, so a compiler that
lowers one of their masked selects to a conditional branch fails
`lint-wide-multiply`. `aes_hw.c`, `ghash_hw.c` and `gcm_hw.c` are not and
cannot be: every spec targets a core that fails the host test, where
`cpu_cfg.h` stops the define these files hold their body under.
`ghash_vector.h`, which the last two compile, holds no select to lower: its
multiply is shifts, masks, exclusive-ors and the instruction.

So whether an AES instruction, the carry-less multiply or an AES peripheral
runs in constant time is a claim this tree never checks. It asks someone to
make it instead. `-DCH_SUITE_AES_GCM` is how a build says it carries a TLS
cipher suite whose AEAD is AES-GCM, and therefore hands AES a traffic key;
`ct.h` refuses that build unless it is a host object, whose caller states
in `ch_cfg.cpu`'s `CH_CPU_CONSTANT_TIME_AES` that this CPU's AES
instructions and carry-less multiply run in constant time in the mode its
thread runs in, a statement that covers both instructions
(`docs/decisions.md` entries 50 and 89), or takes `AES=extern` and defines
`CH_AES_EXTERN_CONSTANT_TIME`, the build's assertion about the peripheral
behind `ch_aes_block` (`docs/decisions.md` entry 68). A host session
without the bit runs ChaCha20 for every traffic key. Under `AES=extern`
GHASH runs on `gcm.c`'s portable multiply, which the branch count above
holds, so that flag claims nothing about GHASH. No mechanism in this tree
can observe a peripheral's timing: the statement is the whole of the
claim. `__ARM_FEATURE_AES`, `__AES__` and `__PCLMUL__` do not carry it --
they say the instructions exist -- and `ct.h` refuses the same inference for
the widening multiply
([#53](https://github.com/c4milo/chapulin/issues/53)). INV-26 in
docs/invariants.md states what that build would need and what is already in
place for it.

**What the axis does not change.** INV-26 still bounds which keys reach this
cipher, in every object. An AES instruction takes no table, so a host
object's traffic keys meet no S-box lookup where a device object on
`AES=soft` would; whether the instructions' latency depends on their
operands is the claim `CH_CPU_CONSTANT_TIME_AES` states above, and that
property is what `docs/decisions.md` entry 6 says a secret-key AES suite
would need. A key from the TLS key schedule reaches `aes.c` only in a
`-DCH_SUITE_AES_GCM` build, as an `aes_traffic_key`, and `ct.h` refuses that
build on `AES=soft` (`docs/decisions.md` entries 45, 58 and 68). An
`AES=extern` build cannot state its timing from this tree: what `ch_aes_block`
costs is the peripheral's, and the firmware author states it with
`CH_AES_EXTERN_CONSTANT_TIME` or the suite build does not compile.

### The AES-GCM suites over QUIC

A `-DCH_SUITE_AES_GCM` build protects Handshake and 1-RTT packets with the
suite the ServerHello selected, because RFC 9001 §5.3 makes the packet AEAD
the negotiated one (`rfc9001.txt:1109-1113`) and §5.4.3 makes AES header
protection follow an AES suite (`docs/decisions.md` entry 58). What runs, per
level:

| level | packet protection | header protection | key |
| --- | --- | --- | --- |
| Initial | AEAD_AES_128_GCM (§5.2) | AES-128-ECB (§5.4.3) | public, every build |
| Handshake and 1-RTT, ChaCha20 selected | AEAD_CHACHA20_POLY1305 | ChaCha20 (§5.4.4) | traffic secret |
| Handshake and 1-RTT, `TLS_AES_128_GCM_SHA256` | AEAD_AES_128_GCM | AES-128-ECB (§5.4.3) | traffic secret, SHA-256 schedule |
| Handshake and 1-RTT, `TLS_AES_256_GCM_SHA384` | AEAD_AES_256_GCM | AES-256-ECB (§5.4.3) | traffic secret, SHA-384 schedule |

Every key in the last two rows is secret, so it takes `aes_traffic_key` and
runs on the AES instructions or, under `AES=extern`, on the image's
`ch_aes_block`, never on the S-box (INV-26). `quic_keys` and `quic_hp_key`
record the suite; `quic_packet.c` builds the traffic key on its frame for
each packet and each mask and wipes it there, so no key set holds a
schedule. A 1-RTT key update derives the next set at the suite's hash and
keeps the suite. Each AES-GCM key set counts the packets it seals and
refuses the 2^23rd, §6.6's confidentiality limit (`rfc9001.txt:1812-1813`);
initiating the key update §6.6 asks for before that is colibri's
(`rfc9001.txt:1803-1805`). The TCP record layer's AES-GCM ceiling,
`REC_AES_GCM_RECORDS_MAX`, before which `ch_write` sends a KeyUpdate by
itself (docs/decisions.md 78), does not apply here: RFC 9001 §6 forbids
the TLS KeyUpdate message on this transport (`rfc9001.txt:1566-1568`), and
these counts hold the AES-GCM key sets instead.

What holds it:

- `bin/quic_suite_test`: for both AES suites, the "quic key", "quic iv"
  and "quic hp" values at the suite's hash and a 1-RTT packet sealed with
  its header protection, byte for byte, against an independent Python
  computation; then the packet opened, the key update and the §6.6 count.
  No publication prints a QUIC packet under an AES-256-GCM key or a SHA-384
  schedule, which is why the computation is independent rather than
  published: RFC 9001 Appendix A protects its 1-RTT example with ChaCha20.
  The computation reproduces Appendix A.5's values from its printed secret
  before it computes these.
- `bin/quic_loop_aes`: this tree's client against this tree's server in the
  `ROLE=both TRUST=webpki TRANSPORT=quic-nonblocking SUITE=aesgcm` host object, one
  row per suite, ChaCha20 included, each a full handshake, the ticket it
  issued resumed, and a 1-RTT key update.
- `bin/quic_suite_test_extern` and `bin/quic_loop_aes_extern`: the same two
  on `AES=extern`, with `test/aes_extern_hook.c` as the hook.
- The `quic_keys_suite` and `quic_packet_suite` proofs: the three
  derivations and the update derive at the suite's hash and key length, and
  the mask, the seal and the open run the cipher the set's suite names at
  its key length, with each cipher a contract stub.
- `inv26-quic-hp-key-cut-to-aes128.violation` keys header protection with
  16 bytes under every AES suite, and `bin/quic_suite_test` fails on it.

### What the AES axis costs in time, measured

The two runs below were measured on `AES=hw` objects, the value that chose
the AES instructions when the object was built. `docs/decisions.md` entry
89 replaced it with the host object, whose sessions under
`CH_CPU_CONSTANT_TIME_AES` run the same functions, each turning the
instructions on for itself. The tables were not measured again.

*Measured*, 2026-09-24, by `bench/aead.sh` (`make bench-aead`), which wrote
`bench/results-aead-arm64.csv`. The machine is an Apple M1 Pro under macOS
(Darwin 25.6.0), and the compiler is Apple clang 21.0.0 at `-O2`, the level the
packaged object uses. The library sources are those of `6dd570f` with
`ghash_hw.c` added, which is the change that moved GHASH onto the
carry-less multiply under `AES=hw`. The load average was 3.1 during the recorded
run. Two more runs at the same load agree with it within 4.2% on every row but
the `AES=hw` seal rows, whose spread is described below.

Each figure is the median nanoseconds per payload byte over 101 samples, with 16
bytes of associated data. The CSV has every row, the open rows of the other
AEADs included.

| ns per byte | 64 B | 1200 B | 1350 B | 16384 B |
| --- | --- | --- | --- | --- |
| ChaCha20-Poly1305 seal, the packaged 16x16 multiply | 7.06 | 3.58 | 3.62 | 3.37 |
| ChaCha20-Poly1305 seal, `CH_NATIVE_WIDEMUL` | 4.96 | 2.30 | 2.35 | 2.14 |
| AES-128-GCM seal, `AES=soft` | 68.6 | 45.9 | 46.1 | 44.8 |
| AES-128-GCM seal, `AES=hw` | 3.05 | 1.39 | 1.21 | 1.11 |
| AES-128-GCM open, `AES=hw` | 3.05 | 1.19 | 1.20 | 1.10 |
| its counter mode, `AES=soft` | 9.24 | 9.12 | 9.18 | 9.10 |
| its counter mode, `AES=hw` | 0.74 | 0.57 | 0.58 | 0.56 |
| its GHASH, `AES=soft`: `gcm.c`'s portable multiply | 55.9 | 36.6 | 36.8 | 35.6 |
| its GHASH, `AES=hw`: `ghash_hw.c` on PMULL | 1.93 | 0.61 | 0.61 | 0.55 |

What the numbers show:

- With `AES=hw`, AES-128-GCM is now faster than ChaCha20-Poly1305 at every size.
  A seal takes 0.43 of the packaged ChaCha20-Poly1305 seal's time at 64 bytes
  and 0.33 to 0.39 from 1200 bytes up, and 0.62 of the `CH_NATIVE_WIDEMUL`
  one's at 64 bytes and 0.51 to 0.60 from 1200 bytes up. Before this change the
  same seal took 8.0 to 10.9 times as long as the packaged ChaCha20-Poly1305.
- GHASH on PMULL is 29 times faster than the portable multiply at 64 bytes and
  60 to 65 times faster from 1200 bytes up. It is now about half of an
  `AES=hw` open from 1200 bytes up, where the portable GHASH was 98% to 99% of
  the `AES=hw` seal. At 64 bytes it is 63%, and 3.5 times its cost per byte at
  16,384 bytes. Each GHASH call runs work that does not grow with the data:
  one forward-cipher block for the hash subkey, one more multiply for the block
  of lengths, and a 64-byte wipe per entry into `ghash_hw.c`.
- `AES=soft` runs the same code as before. Its GHASH is 80% to 82% of its seal, and an
  `AES=soft` seal takes 9.7 to 13.3 times as long as the packaged
  ChaCha20-Poly1305.
- The `AES=hw` seal rows are the least stable in the file. Their spread between
  the 25th and 75th percentile reaches 15.8% at 1200 bytes, and the three runs
  disagree by up to 15.5% at 16,384 bytes. The open rows, which run the same
  two halves in the other order, spread 0.2% to 0.4% in the recorded run, and at
  1200 bytes the seal's median sits 16% above the open's. The earlier
  prototype's seal row showed the same excess. Its cause was not measured, so
  the open row is the steadier figure for what the AEAD costs.
- The multiply measured here is the plain form: four carry-less products and a
  reduction per block, no table of the powers of H, and no Karatsuba split.
  `ghash_hw.c` has since moved to eight blocks per reduction against powers of
  H, and then to Karatsuba's three products with the reduction on the
  instruction; docs/performance.md measures those forms, and this table was
  not measured again.

*Measured* on x86-64, 2026-09-24, by the same script started by hand from
`.github/workflows/bench.yml`, which wrote `bench/results-aead-x86_64.csv`. The
machine is a GitHub-hosted runner with an AMD EPYC 7763 under Linux 6.17, and
the compiler is gcc 13.3 at `-O2`, with `-maes -mpclmul` for the `AES=hw` rows.
The tree is `4e02293`; the CSV's header says `4e02293-dirty` because the script
truncated that tracked file before it named the tree, which `bench/aead.sh` no
longer does. The load average stayed under 0.8. No row's spread between the
25th and 75th percentile passed 2.8%. The runner's CPU is not fixed: the
previous run drew an Intel Xeon Platinum 8573C, so the two runs' figures are
not comparable to each other.

| ns per byte | 64 B | 1200 B | 1350 B | 16384 B |
| --- | --- | --- | --- | --- |
| ChaCha20-Poly1305 seal, the packaged 16x16 multiply | 11.6 | 6.04 | 6.09 | 5.73 |
| ChaCha20-Poly1305 seal, `CH_NATIVE_WIDEMUL` | 7.17 | 3.25 | 3.30 | 3.02 |
| AES-128-GCM seal, `AES=soft` | 198 | 135 | 135 | 132 |
| AES-128-GCM seal, `AES=hw` | 6.38 | 3.02 | 3.01 | 2.84 |
| AES-128-GCM open, `AES=hw` | 5.84 | 2.97 | 2.96 | 2.81 |
| its counter mode, `AES=hw` | 1.77 | 1.66 | 1.67 | 1.66 |
| its GHASH, `AES=hw`: `ghash_hw.c` on PCLMULQDQ | 3.97 | 1.32 | 1.31 | 1.17 |

What the x86-64 numbers show:

- `AES=hw` AES-128-GCM is faster than ChaCha20-Poly1305 at every size here too,
  by less than on arm64: a seal takes 0.49 to 0.55 of the packaged
  ChaCha20-Poly1305 seal's time, and 0.89 to 0.94 of the `CH_NATIVE_WIDEMUL`
  one's.
- The counter mode, not GHASH, is the larger half of an `AES=hw` seal from 1200
  bytes up: 1.66 ns of 2.84 at 16,384 bytes.
- From 1200 bytes up the `AES=hw` seal and open agree within 1.7%. At 64 bytes
  the seal takes 9% longer than the open.

### What the AES exception costs, against today's counts

Every count in the *today* column is *measured* at `3432a5d` with the command
shown. Every count in the *what is pending* column is *derived* from it or from
the design above, and each cell carries its derivation.

| what is pending | today | command |
| --- | --- | --- |
| CBMC launch lines: 2 more, one `full` harness per new source, plus one more if the GCM formula splits the way `aead`'s did — four harness files, three launch lines (`proof/run.sh:375-379`) | 83 launch lines, 86 harness files | `grep -c '^[[:space:]]*launch ' proof/run.sh`; `ls proof/*_harness.c \| wc -l` |
| Lean modules: 2 more, `Spec/Aes.lean` and `Spec/Gcm.lean`, plus rows in `test/diff_test.c` | 30 modules in `spec/lean/Spec/` | `ls spec/lean/Spec/*.lean \| wc -l` |
| Wycheproof: one suite, `aes_gcm_test.json`, and one generator arm | 18 vector files across 9 generator arms | read `test/gen_wycheproof.py:395-425` at `3432a5d` |
| `lint-wide-multiply`: 16 more `BRANCH_CEILING` entries, for `quic_keys.c` and `quic_packet.c` across 8 compiler and architecture specs. `aes.c` and `gcm.c` need none: `WIDEMUL_PUBLIC` means no codegen gate compiles them, and `lint-codegen-partition` fails a file in both lists (`Makefile`) | 96 entries, 12 files across 8 specs | `Makefile:2020-2047` at `3432a5d` |
| `docs/invariants.md`: 1 more invariant, INV-26. INV-27, the mode's partition, landed with the interface headers | stops at INV-27 | `docs/invariants.md:279` at `e7cc18a` |
| `test/violations/`: one new mutant | 89 files | `ls test/violations/*.violation \| wc -l` |
| `.semgrep/invariants.yml`: 1 new rule, `inv-26-aes-public-keys-only`, carrying two patterns | 13 rules | `grep -c 'id:' .semgrep/invariants.yml` |

Three notes on that table. The GCM split is not a guess about difficulty; it is
what happened to `aead`, which carries four harness files and only three launch
lines, because the fourth formula returned no verdict in an hour under kissat
and an unconverged launch line proves nothing (`proof/run.sh:378-379`,
`proof/run.sh:375-377`). Every new launch line must be measured with
`/usr/bin/time -v` under `run.sh`'s own flags before it is committed
(`docs/proofs.md`). AES-ECB has no Wycheproof suite of its own, so the forward
block function's vectors come from FIPS 197's appendix and belong in
`test/unit_test.c` beside the other RFC vectors.

### The new sources, by name

Every gate above reads a file name: the Semgrep `paths: exclude:` list, the
`WIDEMUL_CEILING` and `WIDEMUL_PUBLIC` rows, the `proof/` harness names and
the `CLAUDE.md` dependency chain. These are the names, so an author can start
the gates with the first line of code. Each pair is one concern, and each
joins exactly one of the two `lint-codegen-partition` lists.

| pair | concern | codegen list, and why | harness | place in `CLAUDE.md`'s chain |
| --- | --- | --- | --- | --- |
| `aes.[ch]` | the AES-128 forward cipher (FIPS 197), the `aes_public_key` type, declared incomplete here and given a body by `aes_public_key.h`, and its two constructors | `WIDEMUL_PUBLIC`: every key it sees is public by INV-26. It now sits in `WIDEMUL_CEILING`, because the `SUITE=aesgcm` build passes it a traffic key | `aes_harness.c` | beside `chacha20.[ch]`, under `hkdf.[ch]`, which the constructors call |
| `aes_public_key.h` | the body of `aes_public_key`, and nothing else. `aes.c`, `quic_initial.c` and `quic_retry.c` include it; every other file sees the incomplete type `aes.h` declares | none: it holds no code | none of its own; `aes_harness.c` compiles it | beside `aes.[ch]` |
| `gcm.[ch]` | AEAD_AES_128_GCM seal and open, and GHASH (SP 800-38D) | `WIDEMUL_PUBLIC`: the same three keys, and GHASH multiplies a public key by public ciphertext. It now sits in `WIDEMUL_CEILING`, for `aes.[ch]`'s reason | `gcm_harness.c`, split the way `aead` split if a formula fails to converge | beside `aead.[ch]` |
| `quic_keys.[ch]` | the §5.1 labels `quic key`, `quic iv` and `quic hp`, the §6.1 `quic ku` step, and the per-level, per-direction key set that replaces `rec_dir`. It writes one `quic_hp_key` per direction per level when that level's traffic secret arrives, and the `quic ku` step rewrites the packet key and IV alone (RFC 9001 §5.4 and §6.1, `rfc9001.txt:1172-1174`, `rfc9001.txt:1607`) | `WIDEMUL_CEILING`, held at 0: it derives from traffic secrets. It joins `BRANCH_SRCS` with `quic_packet.c`, which is where the 16 new `BRANCH_CEILING` entries land | `quic_keys_harness.c` | in place of `record.[ch]` |
| `quic_packet.[ch]` | §5.3 packet protection and §5.4.4 header protection under ChaCha20-Poly1305, the §6.5 receive key-set selection — the Key Phase bit picks the phase and the recovered packet number tells the previous phase from the next — the §5.4.2 length check and the §6.6 counters | `WIDEMUL_CEILING`, held at 0: it holds 1-RTT keys. It joins `BRANCH_SRCS` too, with both halves counted: §9.5 puts a MUST on the open path and another on the seal path | `quic_packet_harness.c`, and one more for open if the seal-and-open formula does not converge | beside `quic_keys.[ch]` |
| `quic_initial.[ch]` | the Initial packet path: AES-128-GCM seal and open and the §5.4.3 AES-ECB mask, each taking the Destination Connection ID and deriving its own key on its own stack (INV-26). Each also takes which endpoint the caller is, `CH_QUIC_ENDPOINT_CLIENT` or `CH_QUIC_ENDPOINT_SERVER`: §5.2 gives each endpoint its own Initial secret, the seal derives the caller's and the open derives the other's, and `quic.c` names the client at both calls | `WIDEMUL_PUBLIC`: the Initial keys are public (RFC 9001 §5) | `quic_initial_harness.c` | beside `quic_packet.[ch]`, over `aes.[ch]` and `gcm.[ch]` |
| `quic_retry.[ch]` | the §5.8 Retry integrity tag under the printed key and nonce. `quic_retry_tag` writes one and `quic_retry_ok` checks one, and the check calls the mint, so the two cannot disagree. Neither decides whether to send a Retry or what its token holds: RFC 9000 §8.1.2 leaves address validation to the server, and colibri owns it | `WIDEMUL_PUBLIC`: the key is printed in the RFC | `quic_retry_harness.c` | beside `quic_initial.[ch]` |
| `handshake_flight.[ch]` | the flight handlers both drivers call, moved out of `handshake.c` with their bodies unchanged but for the two edits "Entry points and their contracts" names: 233 of its 395 lines. Every build compiles it | `WIDEMUL_CEILING`, held at 0: it holds every handshake secret | none of its own; `handshake_psk`, `handshake_pin` and the step harnesses compile it, which is what `tools/proof-cover.py` requires | between `handshake_auth.[ch]` and `handshake.[ch]` |
| `quic_step.[ch]` | `HSQ_STEP_*`, `hsq_advance` and the six step functions: one whole handshake message each | `WIDEMUL_CEILING`, held at 0: the steps derive and install traffic secrets | `quic_step_harness.c`, one launch line per step and mode | beside `handshake.[ch]`, over `handshake_flight.[ch]` |
| `quic.[ch]` | `ch_quic`, which `quic_session.h` declares, the `ch_quic_` entries, the input loop and the staged output. The wipe that replaces `tlsi_wipe` (`session.c:25-37`), because what it wipes is key sets rather than `rec_dir`, is `quic_wipe` in `quic_fail.c`, beside the failure path `quic_fail` | `WIDEMUL_CEILING`, held at 0, where `tls.c` sits today | `quic_driver_harness.c` | in place of `tls.[ch]`, above every file in this table |

`aes.[ch]` and `gcm.[ch]` are the only pairs the AES exception adds; the other
seven are the transport, and `aes_public_key.h` is a header of its own with no
`.c` file: it holds the body of `aes_public_key` and nothing else, so the
three sources that build a key on a stack frame include it and every other
file sees an incomplete type. Four of the nine names appear in gate 1's
`paths: exclude:` list — `aes.c`, `gcm.c`, `quic_initial.c` and `quic_retry.c`. The
other five are absent from it on purpose: a call from any of them to a symbol
`aes.h` or `gcm.h` declares is exactly the error that rule reports. The
`WIDEMUL_PUBLIC` reason column joins the list's existing comment block
(`Makefile`) as its own entries, and every `WIDEMUL_CEILING` row is
an entry of the form `<name>.c:0` beside the twenty-four the list carried
at `3432a5d`.

The table adds five `WIDEMUL_CEILING` entries, and four of them need a gate
change before they compile at all. Both gates that read the list build every
file on it under one fixed flag set with no transport define:
`lint-wide-multiply` (`Makefile:2085` at `3432a5d`) and `lint-runtime-symbols`
(`Makefile:2163-2165` at `3432a5d`), each with `-DCH_RAND_EXTERN -DCH_KEX_PQ -I.` and nothing
else. `quic.c`, `quic_keys.c`, `quic_packet.c` and `quic_step.c` do not
compile without `-DCH_TRANSPORT_QUIC_NONBLOCKING`, because `CH_LEVEL_*` and the new
`ch_cfg` fields sit under that guard, and adding the define to the shared line
breaks `record.c`, `io.c`, `session.c`, `handshake.c` and `tls.c`, which stay
on the same list. `handshake_flight.c` is the fifth entry and needs nothing,
because both transports compile it. Every mode-specific source in the tree
at `3432a5d` sat in `WIDEMUL_PUBLIC` instead (`Makefile:1802-1804` at `3432a5d`), which these two
gates never compile, and `sha3.c` and `mlkem*.c` are on the gated list only
because the shared line hardcodes `-DCH_KEX_PQ`. `lint-wide-multiply` treats a
failed compile as a failure rather than a zero, in its own words: "a count of
zero from a failed compile is not a measurement" (`Makefile`). So
`WIDEMUL_CEILING` gains per-file defines, in the shape `WIDEMUL_CEILING_SPEC`
already uses for per-spec ceiling overrides (read at
`Makefile:5457`): a list of `file:defines` entries that both gate lines add for
that file alone. The QUIC sources carry `-DCH_TRANSPORT_QUIC_NONBLOCKING` there and the
five TLS sources carry nothing. Every new `WIDEMUL_CEILING` entry also needs
`lint-runtime-symbols` an `RV_ALLOWED` decision, because that gate names every
compiler-runtime symbol a file pulls on rv32ic.

The work creates two files that are neither a pair nor a library source.
`test/lint-invariants.sh` is the AES mutant's catch target, above.
`test/quic_driver_test.c` builds `bin/quic_driver_test`, which is the catch
target of the QUIC driver's mutants. It was also to hold the QUIC sequence
differential against the Lean oracle, the work INV-22's amended mechanism
names, and that differential has not landed: the file runs no sequence
against the oracle. Both join the Makefile edits table below.

`quic_packet.c`, `quic_initial.c` and `quic_retry.c` read the packet through
the `rbuf` reader and write sealed output through the `wbuf` writer, as
`CLAUDE.md:370-371` requires of every other file. Header protection is the one
exception, and it is an exception because the mask is applied in place: RFC
9001 §5.4.1 XORs the first mask byte into the low four bits of byte 0 for a
long header and the low five bits for a short header, and XORs the next
`pn_len` mask bytes into the packet number field; the remaining mask bytes go
unused (`rfc9001.txt:1164-1170`, `rfc9001.txt:1188-1193`,
`rfc9001.txt:1202-1211`). `level` picks the width: `CH_LEVEL_INITIAL` and
`CH_LEVEL_HANDSHAKE` carry long headers and take the four-bit width,
`CH_LEVEL_APPLICATION` carries a short header and takes the five-bit one. All
of it happens inside a buffer the caller owns. One pair of functions in
`quic_packet.c` does it, `quic_header_protect` and `quic_header_unprotect`.
Each takes the five mask bytes as an argument and computes no mask, so
`quic_initial.c` computes its AES-ECB mask under the Initial keys and calls the
same pair, and no other file writes a masked byte. The `pn_off + 4 + 16` length
check runs before either, so the bytes they touch are inside a range already
proved present.

Both widths and the `pn_len` count take the boundary test `CLAUDE.md`
requires, against the RFC's own vectors first. Appendix A.2's long-header
Initial packet XORs `mask[0] & 0x0f` into byte 0 and four mask bytes into a
4-byte packet number (`rfc9001.txt:2401`, `rfc9001.txt:2411-2417`). Appendix
A.5's short-header 1-RTT packet XORs `mask[0] & 0x1f` into byte 0 and three
mask bytes into a 3-byte packet number: `4200bff4` and `aefefe7d03` give
`4cfe4189` (`rfc9001.txt:2539-2548`). Two constructed cases over A.5's key and
sample pin the ends of the range, because the RFC prints no vector at either:
a 1-byte packet number, where `mask[2]` through `mask[4]` stay unused, and a
4-byte one, where `mask[4]` is the last byte used. The `CLAUDE.md` table below
carries the replacement sentence.

Two concerns the mode needs are not new pairs, because the design puts them in
files that already exist. Reassembling one level's ordered CRYPTO bytes into
whole handshake messages, with the `cfg.buf_len` bound and the §4.1.3 refusals,
is the QUIC arm of `handshake_record.[ch]`, beside the record arm a tcp-blocking build
compiles. colibri orders the bytes by CRYPTO frame offset before it calls, so
chapulin never reads an offset. That leaves one bound on colibri's side of the
call, and it is worth stating because the obvious way to size it is wrong.
RFC 9000 §7.5 makes an endpoint buffer at least 4096 bytes of out-of-order
CRYPTO frames and close with `CRYPTO_BUFFER_EXCEEDED` rather than fail the
handshake. That is not `cfg.buf_len`: `cfg.buf_len` bounds one whole handshake
message, and under a raw mode `CH_QUIC_MIN_RXBUF` is 490, below the 4096 floor
and correctly so, because a 490-byte message and 4096 bytes of out-of-order
frames measure different things. A caller that sized its reassembly buffer from
`cfg.buf_len` would fail a handshake whose frames arrived out of order. §7.5
adds that a larger limit during the handshake is what admits larger keys, which
is the `KEX=pq` case: the hybrid ServerHello alone is 1,184 bytes.

chapulin holds the other half of the bound, and holds it in code rather than in
this paragraph. A message header naming a body past `cfg.buf_len` returns
`CH_ECAP` from `ch_quic_crypto_in` and kills the session, so no delivery grows
the object past the buffer the caller supplied, whatever the caller's own
reassembly did. NewSessionTicket stays in
`handshake_post.[ch]`, where `handle_ticket` (`handshake_post.c:102-161`) keeps
its `static` linkage and a QUIC-only wrapper reaches it. "Suspending the
driver" states both arms.

One more thing moves that is not a count. `README.md:845-849` at `022711d` names an AES-CCM
build flag as the likeliest v2 addition. That range is the one this commit
produces: the same commit adds two lines above that paragraph, which starts at
`README.md:843` at `3432a5d`. That paragraph has to say instead that
an AES exists in one build, protects two packet types, and is not available for
negotiation. The sentence in `CLAUDE.md` and entry 6 change in the commit that
lands the first AES source, not before; the appendix holds both replacement
texts.

### What a reader should be suspicious of

A constrained primitive tends to grow callers.

The safety here comes from who calls the code, not from how the code is
written. A table-driven AES is a table-driven AES whatever comment sits above
it. The day a 1-RTT traffic secret is passed to `aes_encrypt_block`, this tree
has a timing claim to defend and entry 6's stated gain is gone — not
degraded, gone, because the gain was "no timing claim to defend."

The key type makes that day an initializer or a constructor call a reviewer
can see, the Semgrep rule makes it a failed build, and the other two gates
make an edit around both visible rather than silent; the mutant proves the
first gate works. None of them stops a maintainer who edits the key type's
constructors, the Semgrep rule, `aes.c`'s codegen list entry and the invariant
in one commit.
What stops that is a reviewer reading the diff, which is what
`docs/decisions.md` entry 32 says this codebase optimizes for.

The second suspicion is narrower and worth naming: INV-26 puts one
exception in a rule that has had none, and the next request will cite it. The
answer to that request is the invariant's own text, which permits three named
key sources and no fourth.

### The decision: chapulin owns packet protection at every level

chapulin holds every key a QUIC connection uses, derives them all, seals and
opens every packet at every level, computes every header protection mask,
validates the Retry tag, wipes a level's keys when colibri calls
`ch_quic_discard` (RFC 9001 §4.9) and wipes the rest on close. colibri writes
no crypto.

Cost, and most of it is this tree's.

- The AES exception above, with the verification debt the table counts.
- The transport's own exported calls grew from four to the eighteen
  `ch_quic_` calls below, against `docs/decisions.md` entry 28. `PUBLIC` was
  `ch_connect ch_read ch_write ch_close $(PUBLIC_RAND) $(PUBLIC_CA)` at `3432a5d`
  (`Makefile:363` at `3432a5d`), so the four TLS names were one term of three. The
  `TRANSPORT` axis replaced that term with `PUBLIC_TRANSPORT`, selected the way
  `PUBLIC_CA` is selected on `TRUST`: eight names under `TRANSPORT=tcp-blocking`,
  and under `TRANSPORT=quic-nonblocking` the eighteen `ch_quic_` calls with
  `ch_ticket_obfuscated_age`, `ch_alert_sent` and `ch_alert_received`, which
  both transports export. `PUBLIC` now lists `PUBLIC_ROLE`, which a client
  takes from `PUBLIC_TRANSPORT`, then `PUBLIC_RAND`, `PUBLIC_CA`,
  `PUBLIC_PEM`, `PUBLIC_EXPORT` and `PUBLIC_BUILD`. It gives nine names a
  symbol that carries the transport (`TRANSPORT_NAMED` in the `Makefile`,
  docs/decisions.md 61).
  The other terms keep their meaning: `ch_pubkey_from_pem` under a CA mode,
  `ch_drbg_seed` and `ch_rand_bytes` under `RAND=drbg` (docs/decisions.md
  67), and the build record in every object (docs/decisions.md 56).
  `PUBLIC_PEM` holds `ch_chain_from_pem`, `ch_p256_key_from_pem` and
  `ch_rsa_key_from_pem` under a server role and `ch_anchors_from_pem` under `TRUST=webpki`
  (docs/decisions.md 131), so a `TRUST=webpki` QUIC client exports
  `ch_anchors_from_pem` as well. A raw or CA QUIC client holds no PEM
  call. So it exports twenty-two symbols under `TRUST=raw-rsa RAND=extern`,
  twenty-three under a CA mode, twenty-four under `RAND=drbg`, and
  twenty-five under both (*measured* at `c754665`: `make lib-check
  TRANSPORT=quic-nonblocking` with those variables prints the count). The
  sixteenth `ch_quic_` call, `ch_quic_seal_close`, landed with
  `docs/decisions.md` entry 57, and the seventeenth and eighteenth,
  `ch_quic_switch_version` and `ch_quic_negotiated_version`, with entry 79.
  It cannot be a second term added to the first,
  because `lib-check` diffs the object's exported symbols against `PUBLIC` for
  exact equality (`Makefile`), so a `PUBLIC_TRANSPORT` carrying both
  sets fails every build.
- The suspendable driver, planned in its own section below. It is the larger
  piece.
- Three sets of 1-RTT receive keys instead of the one `rec_dir` per direction
  the session holds today (`record.h:39-54`). Two of the three are a normative
  floor: RFC 9001 §6.3 makes an endpoint retain two sets of packet protection
  keys for receiving, the current phase's and the next phase's
  (`rfc9001.txt:1711-1712`). The third, the previous phase's, is the policy
  choice this record makes, because §6.5 opens a delayed packet from the old
  phase under it and a two-set client discards that packet.
- One exception to entry 21's fail-closed rule, inside this tree rather than in
  the caller. `ch_quic_open` must report "discard this packet" and keep the
  session alive, because RFC 9001 §5.5 says failure to unprotect a packet does
  not necessarily indicate a protocol error or an attack
  (`rfc9001.txt:1373-1376`). INV-13 is the invariant that exception amends, and
  "What changes in `docs/invariants.md`" holds the replacement text; without it
  entry 21 is weakened quietly.
- One more build axis in the gates that read a build axis by name.

Gain.

- No crypto in colibri. Every traffic secret a QUIC connection uses is
  derived, held, used and wiped inside one object this tree proves. The one
  secret that leaves is the one that leaves today, the resumption PSK
  `on_ticket` hands out, and it is a key for a future connection.
- RFC 9001 §9.5 requires the whole receive path to run in constant time
  (`rfc9001.txt:2110-2112`): header protection removal, packet number recovery
  and packet protection removal MUST be applied together without timing and
  other side channels. §6.3 adds the same demand for the Key Phase bit
  (`rfc9001.txt:1684-1686`), and §9.5 puts a second MUST on the send path:
  packet payloads and packet numbers must be free of side channels that reveal
  the packet number or the size it was encoded in (`rfc9001.txt:2114-2116`).
  So the packet number and the length the caller encoded it in are secret bytes
  for both rules, and neither the nonce construction nor the mask application
  takes a branch or a memory index on either. Both halves are one function each
  in `quic_packet.c`, under `CLAUDE.md`'s constant-time rules, inside
  `lint-wide-multiply`'s multiply and conditional-branch counts and inside a
  CBMC harness. `quic_initial.c` runs the same three steps for Initial packets
  and no codegen gate compiles it, because it sits in `WIDEMUL_PUBLIC`. What
  the gate would measure there leaks nothing: anyone can compute the Initial
  keys and open the packet, so the packet number the §9.5 side channel would
  reveal is already public (RFC 9001 §5, `rfc9001.txt:999-1001`). The
  constant-time rule still binds the code; the gate is what the Initial level
  does not need.
- One implementation of the six QUIC labels, so the `tls13 ` prefix and the
  zero-length context are written once.
- QUIC interop bugs are fixed in one repository.

### Considered and rejected: colibri owns packet protection

chapulin would expose the state machine, the per-level traffic secrets of RFC
9001 §4.1.4, the `quic_transport_parameters` body in both directions, and the
alert description of §4.8. colibri would seal and open every packet at every
level.

The cost is mostly colibri's, and it is larger than it looks. A 32-byte secret
per level per direction would be the whole of what leaves the object, so
colibri would implement: HKDF-Expand-Label with the `tls13 ` prefix,
HMAC-SHA-256 and SHA-256 under it, the six QUIC labels, ChaCha20-Poly1305
packet protection, the §5.4.4 ChaCha20 mask, AEAD_AES_128_GCM, the §5.4.3
AES-ECB mask and the §5.8 Retry tag. That is seven primitives, not two. The
secret-bearing 1-RTT crypto would then sit outside this tree's proofs, which is
the cost entry 36 refused to pay for the certificate parser: "Verifying the
chain in the caller instead of here was considered and rejected: it duplicates
a certificate parser in a second language, outside this tree's proofs." §9.5's
constant-time MUST would be re-argued there with no `lint-wide-multiply`, no
CBMC harness and no Lean module. And live traffic secrets would leave the
object. One secret leaves it today, the resumption PSK in `ch_ticket.psk`
(`ticket.h:42` at `4bc1100`), through `on_ticket` (`cfg.h:363` at `4bc1100`, `handshake_post.c:163-172` at `4bc1100`). It
is a key for a future connection, not a live traffic secret. Secrets enter
through `ch_cfg.psk` (`cfg.h:322` at `4bc1100`) and `ch_drbg_seed` (`drbg.h:47`). The
rejected split would add one 32-byte traffic secret per level per direction
to that, and each would be the first live key to leave.

Two ways to shrink that list were considered with it: export the per-level key
derivation so HKDF stays here, or export the ChaCha20 packet protection and
mask too, so only the Initial and Retry AES is colibri's. Each widens `PUBLIC`
and `lib-check`'s list, and the second is the decision above with the AES
exception removed and the AES duplicated.

What this split would have kept: `CLAUDE.md`'s AES sentence and entry 6 as
written, no AES object, no INV-26, no new Wycheproof suite, and fewer new
symbols in `PUBLIC`. It would not have kept GHASH out of a codegen gate,
because no gate measured it either way when this was decided: `gcm.c` sat in
`WIDEMUL_PUBLIC`, and neither `lint-wide-multiply` nor `lint-runtime-symbols`
compiles a file on that list. The `SUITE=aesgcm` build has since moved `gcm.c`
into `WIDEMUL_CEILING`. The suspendable driver and
the parser change are identical work either way.

### Considered and rejected: a second TLS stack for HTTP/3

colibri would adopt a second TLS stack for HTTP/3 and chapulin would stay the
TLS-over-TCP client for HTTP/1.1 and HTTP/2.

One product would then have two trust models, two failure disciplines and two
key-exchange policies. Entry 12's fail-closed post-quantum property — a
`KEX=pq` build offers X25519MLKEM768 alone and fails closed against a server
without it — would hold on the TCP path and not on the QUIC path. Entry 21's
fail-closed rule would hold on one and not the other. `TRUST=webpki`'s anchors,
hostname rule and absent revocation (`docs/webpki.md`) would be configured
twice, in two shapes. Two stacks are two audit targets, against entry 32's
stated optimization target.

What it would have kept: no work here, no AES anywhere in this tree, and the
adopted stack brings RFC 9002 loss recovery and congestion control — the
largest part of QUIC, and the part chapulin never owns.

## What the mode is

A build axis, not a run-time flag, for the same reason `TRUST` and `KEX`
are builds: within a mode the client offers exactly one of everything
(`CLAUDE.md`), and QUIC inverts rules the TCP builds must keep. RFC 9001 §6
forbids the TLS KeyUpdate that entry 3 keeps and `handshake_post.c:181-203`
implements. RFC 9001 §8.4 forbids a client from requesting compatibility mode
(`rfc9001.txt:1979-1980`); `handshake_message.c:207` already sends an empty
legacy_session_id, so nothing changes there. The ChangeCipherSpec tolerance
at `handshake_record.c:59-65` goes with the record layer (§4.1.3,
`rfc9001.txt:462-464`), because QUIC provides no means to carry that record
(`rfc9001.txt:1977-1978`). RFC 9001 §4.1.3 removes the record layer that
entry 19's `record_size_limit` sizes.

`LIB_VARIANT` was `$(PIN)-$(TRUST)-$(KEX)-$(RAND)` at `3432a5d` (`Makefile:287` at `3432a5d`), so
the axis became a fifth term in it: `TRANSPORT=quic-nonblocking`, against `TRANSPORT=tcp-blocking` as
the default. `LIB_VARIANT` now names ten variables, `TX_RECORD` when it is
set, and the host test's result for a host object (`LIB_VARIANT` in the
`Makefile`); `PIN`
is now half of a `TRUST` value (`docs/decisions.md` entry 40). `TRUST`, `KEX`
and `RAND` keep their meaning in a QUIC build. One
key-exchange group per build stays (entry 12), so a `KEX=pq` QUIC build offers
X25519MLKEM768 alone and fails closed against a server without it, the same as
over TCP.

## The interface it exposes

`ch_connect`, `ch_read`, `ch_write` and `ch_close` (`tls.h`) are a
byte-stream API over a socket the library drives. None of them fits. A QUIC
object exports a different set. `PUBLIC_TRANSPORT` holds eight names under
`TRANSPORT=tcp-blocking`, those four with `ch_writable_len`,
`ch_ticket_obfuscated_age`, `ch_alert_sent` and `ch_alert_received`, and under
`TRANSPORT=quic-nonblocking` these eighteen with the last three of those,
selected the way `PUBLIC_CA` is selected on `TRUST` (`Makefile`). `PUBLIC`
adds the other axes' terms (`Makefile`), so `lib-check`'s list for a QUIC
client is these eighteen, those three and the build record, twenty-two
symbols, plus `ch_pubkey_from_pem` under a CA mode, and `ch_drbg_seed` and
`ch_rand_bytes` under `RAND=drbg`.
These are the names the header uses.

| call | what it does |
| --- | --- |
| `ch_quic_init(q, cfg)` | validates the configuration, prepares the state machine and builds the ClientHello into `t.tx` and sets `tx_len`. It sends nothing, and the caller takes those bytes with `ch_quic_crypto_out`. Refuses with `CH_EINVAL` for the same errors `tls.c:108-113` refuses today, minus the `cfg.send` and `cfg.recv` checks, which have no meaning here; under `TRUST=webpki` those are `webpki_cfg_ok`'s, SPKI pins included (`docs/decisions.md` entry 64). Keeps the `cfg.buf_len >= CH_MIN_RXBUF` check, for the reason below, and keeps the ALPN rules: `webpki_cfg_ok` applies them under `TRUST=webpki` (`webpki_cfg.c:201`), and `quic_config.c` carries its own `alpn_ok` for the raw and ca modes. Adds three rules of its own, which "Suspending the driver" states: the caller's transport parameters, `on_level_ready`, and an ALPN offer of at least one protocol. In a host object it also refuses a `cfg.cpu` without `CH_CPU_PROBED`, or with a bit the object does not define for its architecture (`cpu_cfg.h`, `docs/decisions.md` entry 89), as every init call does |
| `ch_quic_initial_keys(q, dcid, dcid_len)` | stores the caller's Destination Connection ID, which RFC 9001 §5.2 derives the Initial keys from, and marks both directions of the Initial level ready. It derives no key: the packet calls do that on their own stack (INV-26). The caller calls it again after a Retry, because the secrets change then (`rfc9001.txt:1092-1094`) |
| `ch_quic_crypto_in(q, level, p, n)` | delivers the bytes CRYPTO frames carried at one level, in order. Runs the state machine until it needs more bytes, then returns |
| `ch_quic_crypto_out(q, level, out, cap, out_len)` | hands out the one handshake message the client has to send at that level, whole or not at all. Returns `CH_OK` and no bytes when nothing is pending there, and `CH_ECAP` with nothing consumed when `cap` is shorter than the message, so the caller can call again with a larger buffer |
| `ch_quic_seal(q, level, version, pn, pn_len, hdr, hdr_len, pt, pt_len, out, cap, out_len)` | protects one packet in `version`, the Version field the caller wrote into a long header and the negotiated version at the 1-RTT level, whose short header names none. The Initial level admits the original and the negotiated version and derives the Initial key under the one given; the Handshake and 1-RTT levels admit the negotiated version alone, because both endpoints send those packets in it (RFC 9369 §4.1, `rfc9369.txt:246-259`); any other version returns `CH_EINVAL`, writes nothing and counts nothing. The seal itself runs in order: the nonce from the IV and the packet number, the header as associated data (RFC 9001 §5.3), then the header protection mask over byte 0 and the `pn_len` packet number bytes the caller encoded (§5.4). It writes one whole packet into `out` and modifies neither `hdr` nor `pt`: it copies the `hdr_len` header bytes into `out`, seals `pt` after them, and applies the header protection mask to the copy in `out`. `hdr` carries the packet number field the caller encoded, so `hdr_len` counts those bytes and `pn_len` says how many of the last ones they are; `pn` is that same number and it builds the nonce. `*out_len` is `hdr_len + pt_len + 16`, and a `cap` below it returns `CH_ECAP` with nothing written. It refuses a packet it cannot sample with `CH_EINVAL` and seals nothing. It refuses with `CH_EINVAL`, and seals nothing, a `pn` below the next packet number of the level's space or of 2^62 or more: RFC 9000 §12.3 makes each packet of a space increase the number by at least one (`rfc9000.txt:3819-3830`), and the nonce is the IV XOR `pn`, so a number sealed twice under one key repeats a nonce. A space's next number is 0 until a seal at its level returns `CH_OK` and `pn + 1` after it. A Retry, a version change and a key update keep it (`docs/decisions.md` entry 316, INV-94). The sample starts 4 bytes after the packet number offset and is 16 bytes long, and RFC 9001 §5.4.2 requires the encoded packet number and the protected payload to run at least 4 bytes past it (`rfc9001.txt:1283-1286`). That is `pn_len + pt_len >= 4` here, because the AEAD adds 16 bytes. Writing the padding is colibri's, because colibri frames the packet, and the refusal is what keeps the sample inside `out`. The boundary test is that `pn_len + pt_len == 4` seals and `pn_len + pt_len == 3` returns `CH_EINVAL`. RFC 9001 §9.5 carries a second MUST for this direction: packet payloads and packet numbers must be free of side channels that reveal the packet number or the size it was encoded in (`rfc9001.txt:2114-2116`). So `pn` and `pn_len` are secret bytes for that rule, and the nonce construction and the mask application take no branch and no memory index on either. Under the Initial keys, and under the Handshake and 1-RTT keys of an AES-GCM suite, it counts the packets it seals under one key set against §6.6's confidentiality limit and refuses the 2^23rd; a 1-RTT key update starts the count again |
| `ch_quic_seal_close(q, level, version, pn, pn_len, hdr, hdr_len, pt, pt_len, out, cap, out_len)` | seals the one CONNECTION_CLOSE packet a failed session sends at one level, with `ch_quic_seal`'s arguments and argument refusals, then wipes that level's write keys and clears its write bit, so a second call there returns `CH_EINVAL`. It runs only when `t.state` is `CH_ST_FAILED` and the level's write bit is set, which a failure leaves at each level whose write keys were installed. `pt` is one CONNECTION_CLOSE frame of type 0x1c, followed by nothing or by PADDING frames alone; chapulin builds no frame and checks none. A packet above `CH_QUIC_CLOSE_MAX`, 1200 bytes with header and tag, returns `CH_EINVAL`. "When a session fails" below states what the caller does, and `docs/decisions.md` entry 57 why |
| `ch_quic_open(q, level, version, pkt, pkt_len, pn_off, largest_pn, current_phase_lowest_pn, key_set, pn, pt_len)` | refuses, with `CH_EINVAL` and before it reads a byte or counts a failure, a packet whose `version` its level does not admit: the levels admit what `ch_quic_seal`'s do, because a server keeps its original version's Initial receive keys until a Handshake packet in the negotiated version opens (`rfc9369.txt:252-254`) and an endpoint drops a Handshake or 1-RTT packet in any other version (`rfc9369.txt:256-259`). Otherwise it removes header protection, recovers the packet number and removes packet protection in one call, because RFC 9001 §9.5 requires the three applied together without timing side channels (`rfc9001.txt:2110-2112`). `largest_pn` is the largest packet number the caller has successfully processed in that packet number space, the value RFC 9000 §17.1 and Appendix A.3 recover from (`rfc9000.txt:8350-8351`). `current_phase_lowest_pn` is the lowest packet number the caller has processed in the current key phase, which §6.5's selection rule reads. Discards a packet shorter than `pn_off + 4 + 16` bytes before it samples (§5.4.2). A call at `CH_LEVEL_APPLICATION` while `t.state` is below `CH_ST_CONNECTED` returns `CH_EINVAL` and changes nothing, because RFC 9001 §5.7 forbids a client from processing a 1-RTT packet before the TLS handshake is complete even when it already holds the 1-RTT keys (`rfc9001.txt:1484-1486`). At the 1-RTT level it selects the receive key set by §6.5's rule rather than by the Key Phase bit alone: the previous phase and the next phase carry the same Key Phase value (`rfc9001.txt:1735-1737`), so the bit picks the phase and, when the bit differs from the current phase's bit, the recovered packet number decides (`rfc9001.txt:1739-1743`) — below `current_phase_lowest_pn` the previous keys open the packet, at or above it the next keys do. That keeps the §5.5 MUST at `rfc9001.txt:1365-1369`, which forbids opening a higher-numbered packet under the previous keys. The phase compare and the packet number compare both run branchless under §9.5, in the mask arithmetic `ct.h` supplies, never an `if` and never an index a secret chooses. It writes the set that opened the packet to `key_set`: `CH_QUIC_KEY_PREVIOUS`, `CH_QUIC_KEY_CURRENT` or `CH_QUIC_KEY_NEXT`. It works in place in `pkt`, which the caller owns and which holds one whole packet. The two new parameters are `uint64_t *pn` and `size_t *pt_len`. On `CH_OK` the unprotected header sits at the front of `pkt`, the plaintext follows it at `pn_off + pn_len`, `*pt_len` is the plaintext length in bytes and `*pn` is the recovered packet number; a call that does not return `CH_OK` leaves both outputs alone. A packet whose tag does not match returns `CH_QUIC_DISCARD` with its header unprotected at the front of `pkt`, which the call does before the AEAD runs, and with zeros where its payload was under AES-GCM, which every Initial packet and the AES-GCM suites use, because that open decrypts while it hashes and wipes what it wrote (`gcm.h`, `docs/decisions.md` entry 85), or with the ciphertext there under ChaCha20-Poly1305; the tag bytes and every byte past `pkt_len`, such as a packet coalesced after this one, stay as they arrived, so the caller can still compare the datagram's last 16 bytes with its Stateless Reset tokens (`rfc9000.txt:3486-3497`). `*pn` is the value RFC 9000 Appendix A.3 decodes (`rfc9000.txt:8350-8351`), and the caller has no other source for it: it feeds the next call's `largest_pn` and `current_phase_lowest_pn`, and §6.4's KEY_UPDATE_ERROR compares it against the packet numbers of newer key phases, which §6.4 leaves colibri to judge. Recovering it a second time in the caller would put packet number recovery outside the function §9.5 requires it to share with the two unprotect steps (`rfc9001.txt:2110-2112`). A `CH_QUIC_KEY_NEXT` result is a peer-initiated key update, and the caller must call `ch_quic_key_update` before it seals the ACK (§6.2, `rfc9001.txt:1654-1656`). A successful open leaves the unprotected header in `pkt`, so the caller reads byte 0 there for the reserved bits, the Key Phase bit and the packet number length. A packet whose Key Phase bit differs from the current phase and that then fails to authenticate under the selected key set is a discard, and it changes no key set: `ch_quic_open` never installs an update, and `key_set` is written only on a successful open. That is the second §5.5 MUST, which discards a packet that appears to trigger a key update and cannot be unprotected (`rfc9001.txt:1369-1371`), and §6.3 gives the reason, that packets carrying an apparent key update are easy to forge (`rfc9001.txt:1706-1707`). A packet that fails to authenticate is a discard rather than a session failure (§5.5), and it raises the connection-wide §6.6 count of failed opens; the call that carries `open_failures` past 2^36 returns `CH_QUIC_AEAD_LIMIT` and makes the session dead, so no later call processes a packet |
| `ch_quic_retry_ok(q, version, pseudo, n, tag)` | recomputes the §5.8 tag under the key and nonce `version` prints and compares it with `ct_memeq`. A server sends a Retry in the original version and a client ignores a Retry in any other (`rfc9369.txt:221-222`), so it answers 0 for a `version` other than `cfg.quic_original_version` |
| `ch_quic_switch_version(q, version)` | makes `version` the negotiated version, the one switch RFC 9369 §4.1 gives a client, which learns that version from the first long header whose Version field differs from the original (`rfc9369.txt:240-242`). It succeeds once: on a live client session that waits for the ServerHello, before any CRYPTO byte from the server was delivered, to a version this build derives that is not the negotiated one; anything else returns `CH_EINVAL` and changes nothing. The first CRYPTO byte fixes the negotiated version, because the server sends every CRYPTO frame in it (`rfc9369.txt:236-244`). No key moves: every Initial key is derived per packet from `initial_dcid`, and no Handshake key exists yet. A client object declares it and a server object does not. This build derives version 1 and version 2, so a session started in either switches to the other once; the ServerHello step then derives the Handshake keys and the Finished step the 1-RTT keys under the negotiated version's labels |
| `ch_quic_negotiated_version(q)` | reports `t.quic_negotiated_version`, the version every Handshake and 1-RTT packet carries and their keys are derived under: `cfg.quic_original_version` from init on, until a client's switch or a server's `ch_srv_cfg.choose_version` answer at its first ClientHello (`docs/quic_server.md`, "The negotiated version"), and 0 after a refused init |
| `ch_quic_key_update(q)` | advances the 1-RTT send secret with `quic ku` (§6.1), toggles `key_phase`, which is the bit the caller must set in byte 0 of every 1-RTT header it seals from then on (RFC 9001 §6.1, `rfc9001.txt:1615-1616`), moves the current receive key set to previous and holds it, promotes the next receive keys to current and generates the next ones (§6.3). No call derives a receive key set while it opens a packet: RFC 9001 §6.3 makes that a timing signal an attacker reads (`rfc9001.txt:1692-1696`), and §9.5 says an endpoint generates and saves the next set after receiving a key update (`rfc9001.txt:2122-2123`). It rewrites the packet protection key and the packet protection IV of every set it touches from the new `quic ku` secret, and it leaves both `quic_hp_key` values alone: RFC 9001 §5.4 keeps one header protection key for the whole connection (`rfc9001.txt:1172-1174`) and §6.1 says the header protection key is not updated (`rfc9001.txt:1607`). A build that derived a new one would compute a mask the peer cannot reproduce, and every 1-RTT packet after the first update would fail header protection removal at both ends. It never drops a set: RFC 9001 §6.1 makes an endpoint retain its old keys until a packet sent under the new keys opens (`rfc9001.txt:1637-1638`), and `ch_quic_drop_previous_keys` is the only call that wipes the previous set. The caller initiates under §6.1's two MUST NOTs, not before the handshake is confirmed and not before a packet under the current keys was acknowledged (`rfc9001.txt:1618-1621`), and responds under §6.2 when `ch_quic_open` reports `CH_QUIC_KEY_NEXT`: then this call is mandatory before the ACK is sealed It returns `CH_EINVAL` and changes nothing after `ch_quic_discard` of the Application level, because no 1-RTT set is left to advance. |
| `ch_quic_key_phase(q)` | reports `key_phase`, the Key Phase bit the current 1-RTT send key carries. `ch_quic_seal` writes it into byte 0 of its copy of each short header at `CH_LEVEL_APPLICATION`, whatever the caller's header holds there. chapulin holds the send key and the bit that names it, so the two cannot disagree |
| `ch_quic_drop_previous_keys(q)` | wipes the previous 1-RTT receive key set, after which a packet from the old key phase is a discard. colibri calls it when its own PTO timer fires, which is the retention period §6.5 leaves to the endpoint |
| `ch_quic_discard(q, level)` | wipes that level's key sets in both directions. After a discard, `ch_quic_seal` and `ch_quic_open` at that level return `CH_EINVAL` and change nothing, the code that leaves the session live, because a packet under discarded keys is one the caller drops rather than a peer error. `ch_quic_crypto_in` at that level fails the session with `CH_EPROTO` and `ch_quic_error_code` reports 0x0a, which is the §4.1.3 rule for CRYPTO bytes at a level this client has left. A call at a level whose keys are not installed yet is `CH_EINVAL` for the same reason, so a seal at `CH_LEVEL_APPLICATION` before the Finished step changes nothing. No later handshake step sets a discarded level's bits again unless it derives that level's keys itself (INV-81). RFC 9001 §4.9.1 makes a client discard Initial keys when it first sends a Handshake packet (`rfc9001.txt:942-946`), and §4.9.2 makes it discard Handshake keys when the handshake is confirmed (`rfc9001.txt:953-954`) |
| `ch_quic_state(q)` | reports whether the handshake is complete in the sense of RFC 9001 §4.1.1: this client has sent its Finished and verified the server's. It reports complete only after `ch_quic_crypto_out` has handed the Finished to the caller, never while those bytes are still staged |
| `ch_quic_tls(q)` | returns `&q->t`, the `ch_tls` inside the session, which alert.h's calls and session_report.h's calls take |
| `ch_quic_levels_ready(q)` | reports `q->levels_ready`: the bit `CH_QUIC_LEVEL_BIT(level, direction)` is set while that direction at that level can protect or open packets |
| `ch_quic_alert(q)` | reports the alert description. `ch_quic_error_code` is what the caller puts on the wire; this call names the TLS alert behind it, and `ch_alert_sent(ch_quic_tls(q))` answers the same (alert.h, `docs/decisions.md` 75), while `ch_alert_received(ch_quic_tls(q))` reads 0, because QUIC carries no alert record |
| `ch_quic_error_code(q)` | reports the transport error code the caller sends in CONNECTION_CLOSE (RFC 9001 §4.8). It returns a `uint64_t`, because that field is a variable-length integer (RFC 9000 §19.19, `rfc9000.txt:6670-6671`), even though every value this mode produces fits in 16 bits. It returns 0x0a, PROTOCOL_VIOLATION, for the four refusals RFC 9001 makes a connection error of that type — CRYPTO bytes at a level below `rx_level`, CRYPTO bytes at a higher level while bytes at a lower one sit unconsumed (§4.1.3, `rfc9001.txt:482-486`, `rfc9001.txt:491-493`), a post-handshake CertificateRequest (§4.4) and a NewSessionTicket whose `early_data` names any `max_early_data_size` but 0xffffffff (§4.6.1, `rfc9001.txt:808-809`) — and 0x0100 plus `ch_quic_alert`'s description for every other failure |
| `ch_quic_close(q)` | wipes every secret a `ch_quic_discard` has not wiped yet, the write keys a failure kept for `ch_quic_seal_close` included, and marks the session dead |

Two callbacks in `ch_cfg` carry what a return value cannot:

| callback | what it does |
| --- | --- |
| `on_level_ready(io, level, direction)` | reports that one direction at one encryption level can now protect or unprotect packets. It carries no key material: no secret leaves the object through it. It fires inside `ch_quic_crypto_in`, never from a poll, because RFC 9001 §4.1.4 makes new keys a result of providing input to TLS (`rfc9001.txt:530-531`) |
| `on_transport_params(io, body, len)` | hands the server's `quic_transport_parameters` body to the caller. The body is opaque to TLS (RFC 9001 §8.2) |

**One level produces two calls, one per direction.** Two is right, for two
reasons in the RFC. §4.1.4 says TLS indicates that reading *or* writing keys at
that level are available (`rfc9001.txt:526-528`), which is two indications.
§5.1 says each encryption level has separate secret values for each direction
(`rfc9001.txt:1010-1012`). In this client the two fire back to back, because
`handshake_flight.c:350` computes `c_hs` and `s_hs` together and
`handshake_flight.c:477` does the same for the application secrets, but the
interface still reports them separately so a caller can install a read key
before it has anything to send.

**`cfg.buf_len` stays, and what it now bounds.** Today `buf_len` does two jobs.
It is checked against `CH_MIN_RXBUF` at `tls.c:111` and `tls.c:358` so the
largest server flight fits, and its value minus record overhead is advertised
as `record_size_limit` at `handshake.c:161-162`, which is why `cfg.h:353-354`
can say "the peer can never overflow it". QUIC deletes the second job and
leaves the first, so `buf_len` becomes the *only* cap on what a peer can send
into this object. It bounds the largest single handshake message at one
encryption level, and the driver refuses a message that could never fit rather
than assume one does. One message, not one flight: the driver feeds, peeks and
runs a step per message, and it enforces the bound at the message header, the
check `handshake_post.c:264` already makes. "Suspending the driver" gives the
termination argument that rests on it. The constant is `CH_QUIC_MIN_RXBUF`,
defined in `cfg.h` beside `CH_TRUST_MIN_RXBUF` and `CH_KEX_MIN_RXBUF`. It is
the maximum of three terms: the trust term without its 22 record bytes, the
key-exchange term without its 5 record-header bytes, and the server's
transport-parameters body. Under `TRANSPORT=quic-nonblocking`, `CH_MIN_RXBUF` is
`CH_QUIC_MIN_RXBUF` and nothing else, because the two TLS terms measure a
record stream this build has no record layer for (`cfg.h:197` keeps its meaning
under `TRANSPORT=tcp-blocking`). The shape of the formula is the tree's, not the mode's:
`CH_MIN_RXBUF` is already a maximum over per-feature terms, and a QUIC build
takes the maximum over the QUIC terms.

Each term loses the record bytes a CRYPTO stream does not pay, and no term is
dropped. The trust term is `2 * (CH_X509_MAX + 5) + 8 + 22` under a CA mode
(`cfg.h:151`), `4 * (3072 + 5) + 8 + 22`, 12,338 bytes, under `TRUST=webpki`
(`cfg.h:157`) and 512 under a raw mode (`cfg.h:159`); the 22 bytes pay for
the record that completes a message (`cfg.h:138-142`), and a CRYPTO stream has
no such record. The key-exchange term is `5 + 4 + 40 + 6 + 1128 + 6` under
`KEX=pq` (`cfg.h:162`), 1,189 bytes, of which the leading 5 are the record
header (`cfg.h:143-145`); the 1,184 bytes left are the hybrid ServerHello
message itself, which a QUIC build must hold whole like any other message.
Dropping that term would floor a `TRANSPORT=quic-nonblocking KEX=pq TRUST=raw-rsa` build at
the trust term alone, 512 at most, against that 1,184-byte message. The third
term is the server's transport-parameters body, which has no measurement in
this tree. `CH_QUIC_MIN_RXBUF` is the maximum of the three, and each term is
measured before it is written. Dropping the check would leave the object with
no bound at all.

**Configuration.** Two new configuration fields carry the client's own encoded
transport parameters, `ch_cfg.transport_params` and
`ch_cfg.transport_params_len`, which the hello copies unread. The ALPN list
already exists: `ch_cfg.alpn_protocols` and `ch_cfg.alpn_count`
(`cfg.h:433-434`), the server's choice in `ch_tls.alpn_selected`
(`session.h:310`) with `CH_ALPN_NONE` (`cfg.h:281`) for no selection, and the
`alpn_ok` check `webpki_cfg_ok` makes for `ch_connect` (`webpki_cfg.c:201`). `docs/webpki.md` states what the
caller sets and what the client refuses, and `docs/decisions.md` entry 37
states why. At `3432a5d` only a `TRUST=webpki` build declared them; RFC 9001 §8.1
makes them mandatory in every trust mode of a `TRANSPORT=quic-nonblocking` build
(`rfc9001.txt:1891-1895`), so their guards now name `CH_TRANSPORT_QUIC_NONBLOCKING`
and `CH_ROLE_SERVER` beside `CH_TRUST_WEBPKI`, and `ch_quic_init` applies the
ALPN rules through `quic_config_ok`. One rule differs from
`docs/webpki.md`'s: there a server that sends no ALPN extension leaves
`ch_tls.alpn_selected` at `CH_ALPN_NONE` and the handshake completes. Under
`TRANSPORT=quic-nonblocking`, §8.1 makes a client close with `no_application_protocol` when
no protocol is negotiated (`rfc9001.txt:1897-1902`), so `CH_ALPN_NONE` after
EncryptedExtensions is a failure with that alert.

Zero heap is unchanged in kind. There is still one session struct and one
caller-supplied buffer, and no allocation anywhere. The struct's size changes;
see the next section.

## When a session fails

RFC 9001 §4.8 turns a TLS alert into a QUIC connection error: the error code
is 0x0100 plus the alert, sent in a CONNECTION_CLOSE frame of type 0x1c
(`rfc9001.txt:883-887`). RFC 9000 §10.2.3 asks for that frame at each level
the peer may read before the handshake is confirmed. A server sends it in
Initial and Handshake packets (`rfc9000.txt:3306-3308`), and an endpoint
with 1-RTT keys sends it in Handshake and 1-RTT packets
(`rfc9000.txt:3316-3320`). So a failed session keeps the write keys those
packets need and nothing else, and `docs/decisions.md` entry 57 states why.
The server driver fails through the same `quic_fail`, so the rule is the
same for both roles.

What survives the failure, by level. A level keeps its keys only when its
write bit in `levels_ready` was set when the session failed, which means its
keys were installed and not discarded.

| level | what the session keeps | when it is wiped |
| --- | --- | --- |
| Initial | `initial_dcid` and `initial_dcid_len`, which the seal derives the Initial send key from. That key is public: RFC 9001 §5.2 derives it from a printed salt and a connection ID that travels in the clear | right after `ch_quic_seal_close` seals at that level, or at `ch_quic_close` |
| Handshake | `handshake_tx` and `handshake_hp_tx`, the secret packet protection key, IV and header protection key this endpoint writes with | the same |
| 1-RTT | `app_tx` and `app_hp_tx`, secret | the same |

Every read key, `hs`, `t.rd_secret`, `t.wr_secret` and `t.res_master` are
wiped when the session fails, and every read bit is cleared. So
`ch_quic_open` returns `CH_EINVAL` at every level, the Initial level
included, although the connection ID it would derive from is still stored.

What colibri does after a call leaves the session dead: `ch_quic_crypto_in`,
`ch_srv_quic_crypto_in`, or `ch_quic_open` with `CH_QUIC_AEAD_LIMIT`.

1. It reads `ch_quic_error_code`. That is 0x0100 plus `ch_quic_alert` for a
   TLS alert, and 0x0a for the PROTOCOL_VIOLATION refusals `quic.h` lists.
   It stays readable until `ch_quic_close`.
2. At each level it can send, it builds the packet header and one
   CONNECTION_CLOSE frame of type 0x1c that carries that code, and calls
   `ch_quic_seal_close` once. At the 1-RTT level it writes byte 0's Key
   Phase bit from `ch_quic_key_phase`, as for any short header. A level
   whose keys never existed returns `CH_EINVAL`, so colibri may call all
   three levels and send what seals.
3. It sends the packets, coalesced into one datagram if it chooses (RFC 9000
   §12.2). A client's datagram that carries an Initial packet must be at
   least 1200 bytes long (RFC 9000 §14.1). A client adds PADDING frames after the
   CONNECTION_CLOSE frame inside the Initial packet, or pads the datagram after the
   sealed packets; §14.1 names both (`rfc9000.txt:4642-4645`). PADDING carries nothing,
   so the packet still says only what the close says.
4. It calls `ch_quic_close`, which wipes any write key a level did not use.

`ch_quic_seal_close` returns `CH_OK` once per level: it writes the packet,
then wipes that level's write keys and clears its write bit. A second call at
that level returns `CH_EINVAL`. `CH_ECAP` means `cap` was short, and
`CH_EINVAL` also covers a session that has not failed, a packet above
`CH_QUIC_CLOSE_MAX`, and every argument refusal `ch_quic_seal` makes. Neither
code changes anything, so the keys stay for a later call.

What chapulin does not check is the frame. It seals the bytes it is given,
and checking that they are one CONNECTION_CLOSE frame would mean parsing QUIC
frames, which colibri owns. `CH_QUIC_CLOSE_MAX` bounds the packet at 1200
bytes, header and tag included, which is RFC 9000 §14's smallest maximum
datagram size (`rfc9000.txt:4598-4599`). A close needs a few dozen bytes, so
the bound refuses nothing a close needs, and it caps what a caller that
passes other bytes can send under a kept key.

`bin/quic_driver_test` fails a client after its Handshake keys exist and
seals both closes, with the Initial one filled with PADDING to
`CH_QUIC_CLOSE_MAX` exactly and one byte more refused. `bin/quic_loop_test` fails this tree's server with
no_application_protocol at the Initial level and with a KeyUpdate at the
Handshake level, and fails the client with decrypt_error. The other end opens
each close and reads back the frame, and each test reads the session's bytes
to check what was wiped. The `quic_driver` proof covers the same rules over
any saved state, and five `inv17-` violations each break one of them.

## Suspending the driver

This is the largest single piece of work in the mode, larger than the AES. It
decides what the mode costs.

### What the driver does today

`ch_handshake` (`handshake.c:156`) puts a `handshake_state` on its own stack
frame (`handshake.c:157`), calls `run(&h)` (`handshake.c:172`), and wipes the
frame before returning (`handshake.c:174`). `run` (`handshake.c:87`) is one
straight-line function. It blocks on the wire at five call sites, every one of
them a call to `hsr_next_msg`:

| site | message it waits for |
| --- | --- |
| `handshake_flight.c:195` (`hsf_read_server_hello`) | ServerHello, reached once or twice, because `hello_exchange` calls it again after a HelloRetryRequest (`handshake.c:75`) |
| `handshake_flight.c:366` | EncryptedExtensions |
| `handshake_auth.c:280` (`hsa_server_auth`) | Certificate |
| `handshake_auth.c:104` (`check_certificate_verify`) | CertificateVerify |
| `handshake_flight.c:443` (`hsf_read_finished`) | server Finished |

All five call `hsr_next_msg` (`handshake_record.c:125`), which loops calling
`hsr_fetch_record` (`handshake_record.c:78`, called at
`handshake_record.c:143`) until a whole message sits in `cfg.buf`, and
`hsr_fetch_record` calls `io_read_record` (`handshake_record.c:90`), which
blocks on `cfg.recv` (`cfg.h:362`). A sixth pull sits after the handshake, at
`handshake_post.c:334`.

So the driver calls the network; the network does not call the driver. A QUIC
interface reverses that: `ch_quic_crypto_in` must return when the bytes it was
handed run out, and resume where it stopped when the caller brings more.

### The design: one whole message per step

The QUIC object runs one step per arriving handshake message. A step is a
function of one whole message and the saved state, and it runs only when a
whole message is already in `cfg.buf`. Nothing inside a step waits, so no
step needs a resume point inside itself, and the stored state is a single
step number rather than a program counter.

Three rules hold the design together.

1. **The QUIC reader never waits, and the driver never runs a step without a
   whole message.** Under `TRANSPORT=quic-nonblocking`, `hsr_next_msg` keeps its name,
   signature and contract — "yields the next complete handshake message, raw
   (header included) for the transcript" (`handshake_record.h:245-272`) — and
   reads no record: it yields the message the driver has already checked is
   present. That check is `hsr_peek_message`, a new pure function the driver
   calls first.
2. **The protocol handlers move out of `handshake.c` into
   `handshake_flight.c`, which both transports compile.** The QUIC object gets
   no second copy of the HelloRetryRequest transcript rule, the acceptance
   checks, the binder, the key derivation or the Finished check.
3. **Every step advances the stored step number, and a step number no step
   wrote kills the session.** There is no other way to reach a handler.

**The session object.** `TRANSPORT=quic-nonblocking` exports `ch_quic`, which holds a
`ch_tls`, the `handshake_state` that today lives on `ch_handshake`'s frame,
and the driver's own fields:

```c
typedef struct {
    ch_tls t;
    handshake_state hs;   // hs.t == &q->t, rewritten at every public entry
    uint8_t step;         // HSQ_STEP_*, below
    uint8_t rx_level;     // the one level whose CRYPTO bytes cfg.buf holds
    uint8_t tx_level;     // the level of the bytes in t.tx, when tx_len != 0
    uint8_t alert;        // what ch_quic_alert reports after a failure
    size_t tx_len;        // 0 when nothing is pending
    uint8_t key_phase;    // the Key Phase bit the current 1-RTT set carries
    uint8_t initial_dcid[CH_QUIC_DCID_MAX]; // the Initial level derives from these
    uint8_t initial_dcid_len;               // 0 through CH_QUIC_DCID_MAX
    quic_keys handshake_rx, handshake_tx;   // the Handshake level
    quic_hp_key handshake_hp_rx, handshake_hp_tx; // fixed for the connection
    quic_keys app_tx;                       // the 1-RTT send set
    quic_receive_keys app_rx[CH_QUIC_KEY_SETS]; // previous, current, next
    quic_hp_key app_hp_rx, app_hp_tx;       // fixed for the connection
    uint64_t open_failures;   // RFC 9001 6.6, connection-wide, every level
    uint64_t initial_sealed;  // RFC 9001 6.6, the Initial keys alone
} ch_quic;
```

One `quic_keys` value is one direction at one encryption level: the packet
protection key and the packet protection IV RFC 9001 §5.1 derives under
`quic key` and `quic iv`. The header protection key §5.1 derives under
`quic hp` is a separate value, `quic_hp_key`, one per direction per encryption
level, because its lifetime is different. §5.4 keeps one header protection
key for the whole connection, with the value not changing after a key update
(`rfc9001.txt:1172-1174`), and §6.1 states the same rule for the update step:
the header protection key is not updated (`rfc9001.txt:1607`). So each
`quic_hp_key` is written once, when that level's traffic secret first arrives,
and `ch_quic_key_update` never rewrites one. The Initial level stores neither
value. Its AEAD is AES-128-GCM (§5.2) and its header protection is AES-ECB
(§5.4.3), and INV-26 keeps every AES key off this struct: `initial_dcid` holds
the Destination Connection ID the keys come from, and `quic_initial.c` builds
one `aes_public_key` per packet on its own stack.
`aes_public_key_initial(k, dcid, dcid_len, direction)` writes all three fields
of it: the 16-byte AEAD_AES_128_GCM packet protection key expanded into its
round keys, the 12-byte packet protection IV, and the 16-byte AES-128-ECB
header protection key expanded into its own round keys, which are RFC 9001
§5.1's `quic key`, `quic iv` and `quic hp` over the Initial secret.
`aes_public_key_retry()` writes the §5.8 key alone and leaves the IV and the
header protection key zero, because the Retry tag takes the nonce §5.8 prints
and applies no header protection, and `quic_retry.c` is its only caller. So the
§5.4 rule that the header protection key never changes holds at every level:
`ch_quic_key_update` rewrites no `quic_hp_key` and reaches no Initial key at
all, and `ch_quic_initial_keys` rewrites `initial_dcid`, which §5.2 requires
after a Retry and which is not a key update. `CH_QUIC_KEY_SETS` is 3 and
its slots are the `#define`d indices `CH_QUIC_KEY_PREVIOUS` 0,
`CH_QUIC_KEY_CURRENT` 1 and `CH_QUIC_KEY_NEXT` 2, which are the same three
values `ch_quic_open` writes to `key_set` and the only names this record gives
them. §6.3 makes two of the three a floor
(`rfc9001.txt:1711-1712`) and the previous set is this record's policy
choice, stated in "The decision" above. `ch_quic_open` never indexes
`app_rx` by a value a secret chose: it reads all three slots and masks the
chosen one out, which is what §9.5 and §6.3 require of the selection
(`rfc9001.txt:2110-2112`, `rfc9001.txt:1684-1686`). So each slot is a
`quic_receive_keys`, which holds the key, the IV and the suite alone. A
packet opens under the copy `quic_keys_select` makes, and that copy loads no
stored AES schedule and no stored GHASH powers (docs/decisions.md 160 and
234).

Zero heap holds: one static struct, one caller buffer, no allocation. Under
`-DCH_TRANSPORT_QUIC_NONBLOCKING` the `ch_tls` inside it drops `rd` and `wr`
(`session.h:177-178`), `peer_limit` (`session.h:202`), `keys` (`session.h:213`)
and `send_epochs` (`session.h:357`), and its `tx` loses the `REC_HDR` prefix of
`session.h:398`. It keeps `rd_secret` and `wr_secret` (`session.h:184-185`),
which hold the 1-RTT traffic secrets the `quic ku` step reads: `ks_master`
already writes them (`handshake_flight.c:477`), and a second pair of fields under
another name would be a second name for one thing. It keeps `pt_off` and
`pt_len` (`session.h:360-361`) with
the meaning the TLS reader gives them at `handshake_record.c:128-129`: the
unread bytes inside `cfg.buf`, here the unread CRYPTO bytes of one level.
Every one of those edits is an `#ifdef` or `#ifndef`, so the preprocessed
struct a TCP build compiles is the text it is today. `alpn_selected`
(`session.h:292-311`) is the precedent.

**The step numbers.** `HSQ_STEP_AWAIT_SERVER_HELLO` 0,
`HSQ_STEP_AWAIT_RETRY_HELLO` 1, `HSQ_STEP_AWAIT_ENCRYPTED_EXTENSIONS` 2,
`HSQ_STEP_AWAIT_CERTIFICATE` 3, `HSQ_STEP_AWAIT_CERTIFICATE_VERIFY` 4,
`HSQ_STEP_AWAIT_FINISHED` 5 and `HSQ_STEP_COMPLETE` 6. They are `#define`d
`uint8_t` values, not an enum, in the style `CH_ST_START` and its three
neighbours already use (`session.h:164-167`), and `ch_quic.step` stores one.
The psk and pin configurations differ at one step:
`HSQ_STEP_AWAIT_ENCRYPTED_EXTENSIONS` advances to `HSQ_STEP_AWAIT_FINISHED`
when `cfg.psk` is set and to `HSQ_STEP_AWAIT_CERTIFICATE` when it is not,
which is the branch `handshake.c:119` takes today and the fork
`spec/lean/Spec/Handshake.lean:104-105` models.

**The levels.** `CH_LEVEL_INITIAL` 0, `CH_LEVEL_HANDSHAKE` 1 and
`CH_LEVEL_APPLICATION` 2, declared in `quic_cfg.h`, which `cfg.h` includes under the QUIC guard.
`rx_level` moves twice, once in the ServerHello step and once in the Finished
step. No code indexes a key field by `rx_level`; each step installs keys into
the fields of one named level.

**`ch_quic_init(q, cfg)` builds the ClientHello.** It zeroes `q`, copies the
configuration, and applies the rules `ch_connect` applies today
(`tls.c:100-150` for raw and ca, `tls.c:345-360` for webpki) minus the
`cfg.send` and `cfg.recv` checks, which have no meaning here. It keeps
`buf_len >= CH_MIN_RXBUF` and the ALPN rules, which `webpki_cfg_ok` applies
under `TRUST=webpki` (`webpki_cfg.c:201`) and `quic_config.c`'s own `alpn_ok`
applies in the raw and ca modes, and adds three rules of its own: the caller's encoded transport parameters are present
and within `CH_TRANSPORT_PARAMS_MAX`, `on_level_ready` is not NULL, and the
ALPN offer names at least one protocol, because RFC 9001 §8.1 makes ALPN
mandatory. Any failure sets `CH_ST_FAILED` and returns `CH_EINVAL`. Then it
runs `hsf_begin`, builds the ClientHello into `t.tx` and sets `tx_len`,
`tx_level = CH_LEVEL_INITIAL`, `step = HSQ_STEP_AWAIT_SERVER_HELLO`,
`rx_level = CH_LEVEL_INITIAL` and `t.state = CH_ST_START`. It sends nothing:
colibri takes the bytes with `ch_quic_crypto_out`. Building the hello here
rather than at the first `ch_quic_crypto_out` costs one step value fewer and
needs no field saying a hello is pending, and it makes
`HSQ_STEP_AWAIT_SERVER_HELLO` mean exactly what Lean's `start` means,
"ClientHello sent" (`spec/lean/Spec/Handshake.lean:65-66`).

**`ch_quic_crypto_in(q, level, p, n)` is the one suspension point.** It
asserts `t.state <= CH_ST_FAILED`, the contract-point guard `tls.c:267`
uses, and rewrites `hs.t = &q->t` so a copied session cannot leave a dangling
pointer in the public calls. Then:

- a failed or closed session returns `CH_EPROTO`, the code `ch_write` returns
  for a state that is not `CH_ST_CONNECTED` (`tls_write.c:93-95`); the rule here is
  narrower, because this call takes CRYPTO bytes throughout the handshake;
- `level` above `CH_LEVEL_APPLICATION`, or `tx_len != 0`, returns `CH_EINVAL`
  and changes nothing, the meaning `cfg.h:97` gives that code, and `t.tx`
  holds one message at a time;
- `level` above `rx_level` splits in two, on the unread window `pt_off` and
  `pt_len` name. With `pt_off != pt_len`, bytes at a lower level sit
  unconsumed while keys for a higher one arrive, which RFC 9001 §4.1.3 makes
  a connection error of type PROTOCOL_VIOLATION (`rfc9001.txt:491-493`): the
  session fails with `CH_EPROTO`, and `ch_quic_error_code` reports 0x0a. With
  `pt_off == pt_len` it is `CH_EINVAL` and nothing changes, because a level
  whose keys are not installed is QUIC's to hold (`rfc9001.txt:488-490`) and
  the caller may deliver the same bytes again once it is;
- `level` below `rx_level` is a byte at a level this client has left. RFC 9001
  §4.1.3 makes data that extends past the end of what was already received at
  that level a connection error of type PROTOCOL_VIOLATION
  (`rfc9001.txt:482-486`). colibri delivers each level's CRYPTO bytes once and
  in order, so every byte that reaches this arm is such a byte: the session
  fails with `CH_EPROTO`, and `ch_quic_error_code` reports 0x0a. A
  retransmitted CRYPTO frame is legal on the wire and colibri drops its bytes
  rather than delivering them again;
- otherwise the driver loops: copy what fits into `cfg.buf`, ask
  `hsr_peek_message` whether a whole message is present, run one step if it
  is, return `CH_OK` if it is not.

The loop terminates and never resizes anything, for a reason worth stating
because a proof rests on it. The copy compacts first, so `pt_off` is 0 and the
copy takes `min(n, buf_len - pt_len)` bytes. If input bytes remain after a
copy, the buffer is full; `pt_len == buf_len >= CH_MIN_RXBUF`, and every term
of `CH_QUIC_MIN_RXBUF` is at least 490, the raw trust term without its 22
record bytes, so `hsr_peek_message` can read a 4-byte header, and it either
refuses the message or finds it whole. So a full buffer never reports "more
bytes needed", which means that answer implies every input byte was taken. Each
iteration consumes at least four buffer bytes or ends the call.

After a step returns, the driver makes one more check. A step that moved
`rx_level` or staged a message must leave `cfg.buf` empty and consume the
whole delivery; a leftover byte fails the session with `CH_EPROTO`, and
`ch_quic_error_code` reports 0x0a. RFC 9001 §4.1.3 makes unconsumed data from
a previous encryption level a connection error of type PROTOCOL_VIOLATION
when keys for a higher level arrive (`rfc9001.txt:488-493`), and the same
check covers the HelloRetryRequest: the server's second flight answers the
second ClientHello (RFC 9846 §4.2.4, `rfc9846.txt:1444`), so an Initial byte
that arrives with the HelloRetryRequest, before that hello has gone out, is
out of order.

**`hsq_advance(q)` is the one switch**, in `quic_step.c`. It maps the
stored step to one of six step functions — `HSQ_STEP_AWAIT_SERVER_HELLO` and
`HSQ_STEP_AWAIT_RETRY_HELLO` share one — and its default arm sets
`unexpected_message` and returns `CH_EPROTO`. So a one-byte corruption of
`step` kills the session rather than faulting or running a handler: it does
not reach `ch_assert_fail`, and it does not run a step.

**The ServerHello step, with the HelloRetryRequest restart.** It calls
`hsf_read_server_hello`, which is today's `read_server_hello`
(`handshake_flight.c`) moved whole, transcript rule and cookie copy
included. On a HelloRetryRequest it checks the stored step: at
`HSQ_STEP_AWAIT_RETRY_HELLO` a second HelloRetryRequest is
`unexpected_message`, which is the refusal `handshake.c:79-82` makes today
by call position; otherwise it builds the retry ClientHello into `t.tx` and
sets the step to `HSQ_STEP_AWAIT_RETRY_HELLO`. `t.tx` is free at that moment
because `ch_quic_crypto_in` refuses input while `tx_len != 0`. On an
accepted ServerHello it runs `hsf_accept_server_hello`
(`handshake_flight.c`) and `hsf_derive_handshake_secrets`
(`handshake_flight.c`), installs the Handshake-level packet keys, fires
`on_level_ready` twice, sets `rx_level = CH_LEVEL_HANDSHAKE` and advances the
step. The derivation runs in the same call as the read because
`info.server_ct` points into `cfg.buf` under `KEX=pq` and `TRUST=webpki`
(`CH_KEX_HYBRID`, `handshake_parser.h`) and the ML-KEM decapsulation reads it.
`info.server_pub` is a copy the parser writes into the struct
(`handshake_parser.h:57`), so a classic build could defer the derivation; the
design keeps one step for both so the step table has one shape.

**The rest of the flight**, one step each.

| step | what it runs | where it goes |
| --- | --- | --- |
| `HSQ_STEP_AWAIT_ENCRYPTED_EXTENSIONS` | `hsf_read_encrypted_extensions` (`handshake_flight.c`), whose QUIC arm hands the `quic_transport_parameters` body to `on_transport_params` | `HSQ_STEP_AWAIT_FINISHED` when `t.psk_selected` says the ServerHello selected the PSK, `HSQ_STEP_AWAIT_CERTIFICATE` otherwise |
| `HSQ_STEP_AWAIT_CERTIFICATE` | `hsa_server_auth`, whose QUIC arm reads one message: a CertificateRequest, which it checks, hashes and records in `hs.certificate_requested`, or the Certificate, after which it returns right after it hashes the message, with `hs.leaf`, `t.pin_slot` and the epoch status written | `HSQ_STEP_AWAIT_CERTIFICATE` again after a request, which comes once (RFC 9846 §4.4.2), and `HSQ_STEP_AWAIT_CERTIFICATE_VERIFY` after the Certificate |
| `HSQ_STEP_AWAIT_CERTIFICATE_VERIFY` | `hsa_read_certificate_verify`, QUIC only, which is `handshake_auth.c:334-343`: take the transcript hash, then `check_certificate_verify` unchanged | `HSQ_STEP_AWAIT_FINISHED` |
| `HSQ_STEP_AWAIT_FINISHED` | `hsf_read_finished` (`handshake_flight.c`), `hsa_epoch_commit` under a CA mode (`handshake.c:136-138`), then `hsf_complete`: `ks_master`, the empty Certificate built and hashed when the server asked for one (RFC 9846 §4.5.1), the client Finished built and hashed, `ks_res_master`. Both messages go into `t.tx` at the Handshake level. Where a slot of a `TRUST=webpki` client matches the request, `hsf_present` (`handshake_flight_last.c`) runs in place of `hsf_complete`: it hands the Certificate and the CertificateVerify to `on_crypto_out` at the Handshake level, and the Finished alone goes into `t.tx` (docs/decisions.md 257); the application secrets become the 1-RTT send set `app_tx` and two 1-RTT receive sets: `app_rx[CH_QUIC_KEY_CURRENT]` from the server application traffic secret and `app_rx[CH_QUIC_KEY_NEXT]` from that secret advanced once with `quic ku`, so the next set exists before any packet arrives under it. `app_rx[CH_QUIC_KEY_PREVIOUS]` stays zero until the first `ch_quic_key_update`. Then two `on_level_ready` calls | `HSQ_STEP_COMPLETE`, and `hs` is wiped here |
| `HSQ_STEP_COMPLETE` | the message is a NewSessionTicket or the session dies. `hspost_take_ticket` reaches `handle_ticket` (`handshake_post.c`); every other type is `unexpected_message` and `CH_EPROTO`, and the step records the message type it refused, because two of them take different codes on the wire: a CertificateRequest is PROTOCOL_VIOLATION, 0x0a (RFC 9001 §4.4, `rfc9001.txt:736-738`), and a KeyUpdate is 0x010a, which is 0x0100 plus unexpected_message (RFC 9001 §6, `rfc9001.txt:1566-1568`). `ch_quic_error_code` reads that record. The QUIC arm of `handle_ticket` reads the ticket's extension block: an absent `early_data` and an `early_data` whose `max_early_data_size` is 0xffffffff are accepted, and any other value fails the session with `CH_EPROTO` and makes `ch_quic_error_code` report 0x0a, because RFC 9001 §4.6.1 puts an unconditional client MUST on it (`rfc9001.txt:808-809`) | `HSQ_STEP_COMPLETE` |

Two details in that table are load-bearing. The wipe of `hs` at
`HSQ_STEP_COMPLETE` is INV-17's rule that handshake secrets die at CONNECTED
(`docs/invariants.md`), one round trip earlier than the tcp-blocking driver
reaches it at `handshake.c:174`. And the CertificateVerify step recomputes
the transcript hash rather than carrying it from the Certificate step, which
is correct only while nothing touches `t.transcript` between the two steps; a
comment at the recompute names that dependency.

**`ch_quic_crypto_out(q, level, out, cap, out_len)` is all or nothing.** With
nothing pending at that level it returns `CH_OK` and no bytes. With `cap`
shorter than the staged message it returns `CH_ECAP` and consumes nothing, so
the caller can call again with a larger buffer; that short buffer is the
caller's, not the peer's, and it does not kill the session. Otherwise it
copies the whole message and clears `tx_len`. Refusing a partial drain keeps
an offset out of the saved state, and colibri holds sent CRYPTO bytes for
retransmission anyway (RFC 9001 §4.9). When the step is `HSQ_STEP_COMPLETE`
and the bytes handed out are the client Finished, `t.state` becomes
`CH_ST_CONNECTED`: that is the moment RFC 9001 §4.1.1 names, the stack has
sent its Finished and verified the peer's. `ch_quic_state` reports `t.state`,
so it never reports complete while the Finished is still staged.

**Failure is one function.** `quic_fail` copies `hs.alert` into `q->alert`,
wipes `hs`, every read key, `t.rd_secret`, `t.wr_secret` and `t.res_master`,
clears `tx_len`, `t.pt_off`, `t.pt_len` and every read bit of `levels_ready`,
and sets `CH_ST_FAILED`. It keeps the write keys of each level whose write bit
is set, for the one CONNECTION_CLOSE packet `ch_quic_seal_close` seals there,
and wipes the write keys of a level whose bit is clear ("When a session
fails" below). It is what `tlsi_fail` (`session.c`) is for TLS, minus
the alert record, which QUIC has no way to carry. `ch_quic_alert` then reports
`q->alert`, and `ch_quic_close` wipes every field above, the kept write keys
included, and sets `CH_ST_CLOSED`.

Cognitive complexity is what `clang-tidy` measures against the threshold of
15 (`.clang-tidy:98`), and the shape above is built for it: no function holds
more than one message's worth of logic, and the one switch does nothing but
dispatch.

### What moves out of `handshake.c`

`handshake_flight.c` takes the handlers with the prefix `hsf_`. Their bodies
are unchanged but for the two edits "Entry points and their contracts" names:
six wipes added inside `hsf_derive_handshake_secrets`, and one reordering
inside `hsf_complete`. Both transports compile it. *Measured* after the move:
`handshake.c` went from 395 lines to 156, and `handshake_flight.c` is 347.
What stays in `handshake.c` is the tcp-blocking driver: `run`'s call order, the record
header and `io_send_all` at `handshake.c:33-40` at `f7c90d2` and `:45-50`, the
`rec_dir_init` installs at `:94-97` and `:125-129` at `f7c90d2`, and `ch_handshake` itself
(`:133-156` at `f7c90d2`), unchanged.

The alternative to that move is a second copy of about 150 lines of protocol
logic in the QUIC object: the HelloRetryRequest transcript rule, the
acceptance checks, the binder computation, the Finished check and the key
derivation. The proofs, the sequence oracle and the violation files would
then cover one of the two copies. Auditable beats compact (`CLAUDE.md`).

### The state that survives a return

Everything between calls lives in the one `ch_quic`. *Measured* 2026-09-16,
compiling the tree's unmodified headers at `3432a5d` against a program outside
the tree with `cc -std=c11 -DCH_RAND_EXTERN -I.` and the mode's own defines:

    sizeof(handshake_state) = 448   TRUST=raw-rsa        sizeof(ch_tls) = 1144
    sizeof(handshake_state) = 856   TRUST=ca-rsa     sizeof(ch_tls) = 1144
    sizeof(handshake_state) = 536   TRUST=ca-ecdsa   sizeof(ch_tls) = 1144
    sizeof(handshake_state) = 976   TRUST=webpki         sizeof(ch_tls) = 1744
    sizeof(handshake_state) = 512   KEX=pq               sizeof(ch_tls) = 2328
    sizeof(rec_dir)         = 56    all five

The two CA rows are the largest device numbers, and a CA-mode QUIC build is
a device build this mode keeps. `handshake_record.h:146-148` holds
`x509_leaf_info leaf;` under `#ifdef CH_TRUST_CA`, the field the raw rows do
not carry, and `leaf.key` is `CH_X509_KEY_MAX` bytes: 384 under the default
an rsa mode and 64 under an ecdsa mode (`x509.h:35-39`). Those 320 bytes are the
whole difference between 856 and 536.

The 448 cross-checks against the tree itself: `proof/run.sh:454-455` unwinds
`ct_wipe` to 449 for the handshake harnesses, which is that frame plus one.

These are struct sizes, not docs/performance.md's memory rows, and no arithmetic
over them produces one. The QUIC `handshake_state` is smaller than the TCP one
by the four fields fenced out below; the QUIC `ch_tls` is smaller by the five
fields listed above and by the `REC_HDR` prefix on `tx`, and larger by nothing;
`ch_quic` adds the driver's own fields, the two Initial keys, the two Handshake
key sets, the 1-RTT send set, the three 1-RTT receive sets and the four
`quic_hp_key` values, two per level at the two levels whose header protection is
ChaCha20. `CLAUDE.md` forbids estimating these numbers. `bench/sram.sh` measures
`sizeof(ch_tls)` from `-D` probes (`bench/sram.sh:28-76`), and it needs a
`-DCH_TRANSPORT_QUIC_NONBLOCKING` probe over the real header before
docs/performance.md says anything.

Each row names a field, the bound a harness assumes on entry and asserts on
exit, and why the field must outlive the call. The bounds are the inductive
shape `proof/handshake_record_harness.c:202-210` already uses for `pt_off`
and `pt_len`.

| field | type | bound | why it survives the return |
| --- | --- | --- | --- |
| `hs.t` | `ch_tls *` | none: every public entry rewrites it to `&q->t` | every `hsf_` and `hsa_` function reaches `cfg`, the transcript, `group`, `pin_slot` and the epoch fields through it |
| `hs.priv`, `hs.pub`, `hs.random` | `uint8_t[32]` each | any bytes | the retry ClientHello resends the same share and random (`handshake_flight.c:81-90`), and `priv` feeds x25519 at the accepted ServerHello (`handshake_flight.c:324`). Wiped at the end of `hsf_derive_handshake_secrets` |
| `hs.dz`, `KEX=pq`, `TRUST=webpki` and `PROFILE=cnsa2` only | `uint8_t[64]` | any bytes | the seed re-expands for the retry share and for decapsulation (`hsf_build_client_hello`, `kem_secret`). Wiped in `hsf_derive_handshake_secrets` once the dk is expanded, or, when a webpki ServerHello selects x25519, before the exchange runs (`x25519_secret`) |
| `hs.early`, `hs.binder_key` | `uint8_t[32]` each | any bytes | the retry binder (`handshake_flight.c:102`) and `ks_handshake` (`handshake_flight.c:350`). Wiped with `priv` |
| `hs.handshake_secret` | `uint8_t[32]` | any bytes | `ks_master` at the Finished step (`handshake_flight.c:477`) |
| `hs.c_hs`, `hs.s_hs` | `uint8_t[32]` each | any bytes | the client Finished (`handshake_flight.c:488`) and the server Finished check (`handshake_flight.c:458`); `s_hs` also seeds the Handshake-level packet keys |
| `hs.master` | `uint8_t[32]` | any bytes | written and read inside `hsf_complete` (`handshake_flight.c:477`, `:492`); it survives no call and sits in the struct only because the struct is one piece |
| `hs.cookie`, `hs.cookie_len` | `uint8_t[HSP_COOKIE_MAX]`, `size_t` | `cookie_len <= HSP_COOKIE_MAX` (`handshake_parser.h:22`) | the retry echo (`handshake_flight.c:79-90`, `:184-187`) |
| `hs.alert` | `uint8_t` | any | each step seeds it before it parses (`handshake_flight.c:394`, `handshake_auth.c:114`, `:257`, `:294`, `:312`); a later step's failure reports it |
| `hs.server_finished_ok` | `uint8_t` | any | `hsf_read_finished` sets it (`handshake_flight.c:464`) and `hsa_epoch_commit` asserts it (`handshake_auth.c:237`), both inside the Finished step |
| `hs.leaf` | `x509_leaf_info` under a CA mode, `webpki_leaf_info` under `TRUST=webpki` | `key_len <= CH_X509_KEY_MAX` (`public_sizes.h`) or `<= CH_WEBPKI_KEY_MAX` (`webpki.h:38`) | written at the Certificate step, read at the CertificateVerify step. This is the reason `hsa_server_auth` becomes two entry points |
| fenced out under QUIC: `hs.record_size_limit`, `hs.encrypted`, `hs.ccs_seen`, `hs.no_data_records` (`handshake_record.h:117-120`) | — | — | only the TCP hello builder (`handshake_flight.c:77`) and the TCP record reader (`handshake_record.c:25`, `:63-64`, `:74-75`) read them |
| `step` | `uint8_t` | the full byte range; the default arm refuses every value above 6 | names the message the driver waits for |
| `rx_level` | `uint8_t` | the full range; compared, never an index | the one level whose CRYPTO bytes `cfg.buf` holds |
| `tx_level`, `tx_len` | `uint8_t`, `size_t` | `tx_len <= CH_TX_STAGE` | the one message colibri has not taken yet |
| `alert` | `uint8_t` | any | what `ch_quic_alert` answers after `hs` is wiped |
| `t.pt_off`, `t.pt_len` | `size_t` each | `pt_off <= pt_len <= cfg.buf_len` | the unread CRYPTO bytes of `rx_level` |
| `handshake_rx`, `handshake_tx`, `handshake_hp_rx`, `handshake_hp_tx`, `app_tx`, `app_rx`, `app_hp_rx`, `app_hp_tx`, `key_phase`, and `ch_tls`'s own `rd_secret` and `wr_secret` | `quic_keys`, `quic_receive_keys[CH_QUIC_KEY_SETS]`, `quic_hp_key`, `uint8_t`, `uint8_t[32]` | `app_rx`'s three slots are the named indices, never a computed one | written into the fields of one named level; read by the packet calls and by `quic ku`. Each `quic_hp_key` is written once and never rewritten, which is the §6.1 rule (`rfc9001.txt:1607`) |
| `initial_dcid`, `initial_dcid_len` | `uint8_t[CH_QUIC_DCID_MAX]`, `uint8_t` | `initial_dcid_len <= CH_QUIC_DCID_MAX`, RFC 9000 §17.2's cap (`rfc9000.txt:4991-4998`) | the Destination Connection ID the Initial keys are derived from, written by `ch_quic_initial_keys` and read by the two Initial packet calls, which build the key they need on their own stack. It holds no key, which is INV-26 |
| `t.quic_negotiated_version`, `t.cfg.quic_original_version` | `uint32_t` each | any value; each init call refuses an original version `quic_version_derived` does not admit and starts the negotiated version at it | the version each packet call holds its argument to, and the one the Handshake and 1-RTT keys are derived under. After init only a client's `ch_quic_switch_version` and a server's `choose_version` answer write it, once each. Neither is secret, so no wipe clears them |
| `app_rx_installed` | `uint8_t` | three bits, one per slot of `app_rx` at `QUIC_KEY_SET_BIT` | which slots hold a set derived from a traffic secret, which `ch_quic_open` reads for the slot a packet selects. The step that derives the current and the next set writes their bits, `ch_quic_key_update` sets the previous set's, `ch_quic_drop_previous_keys` clears it, and a discard, a failure and a close clear all three (INV-81) |
| `levels_ready` | `uint8_t` | six bits, one per level per direction at `CH_QUIC_LEVEL_BIT` | the only answer to "installed and not discarded", which the packet calls read on every call. A key set of all-zero bytes is a legitimate derivation, so no call decides that question by comparing key bytes. A failure clears every read bit and keeps the write bits; each one left admits one `ch_quic_seal_close`, which clears it |
| `error_code` | `uint64_t` | 0, or a QUIC transport error code | the code `ch_quic_error_code` reports for the four refusals RFC 9001 makes a connection error of type PROTOCOL_VIOLATION. `quic_fail_level`, `quic_refuse_unread` and those four steps are its only writers, and the caller reads it after the call that failed |
| `open_failures`, `initial_sealed` | `uint64_t` each | `open_failures` stops the session at RFC 9001 §6.6's integrity limit, `initial_sealed` at its confidentiality limit | the §6.6 counts are per connection, so every call adds to the count the last call left |

Five things are never saved: a pointer into `cfg.buf` past the step that took
it, a `server_hello_info`, a transcript hash, a parse cursor inside a message,
and any secret past the step that reads it last.

**What bounds `cfg.buf`.** Today `hsr_next_msg` waits until `4 + msg_len`
bytes sit in `cfg.buf` and returns a pointer into it
(`handshake_record.c:135-140`), and the peer cannot overflow that buffer
because its size minus record overhead was advertised as `record_size_limit`.
QUIC removes the advertisement, so `cfg.buf_len` is the only bound a peer
meets, and the driver enforces it at the message header: a message that could
never fit is refused there, the check `handshake_post.c:264` already makes.
Three CRYPTO streams exist, one per level, each starting at offset 0 (RFC
9000 §19.6, `rfc9000.txt:6162-6163`), and in practice a client never has two
in flight at once, so one buffer suffices. The level rules above are what
keep that true rather than assumed.

### Entry points and their contracts

Every function that takes a message requires `raw_len >= 4`, `raw` inside
`cfg.buf`, and `raw_len` agreeing with the 3-byte header — the contract
`proof/handshake_record_harness.c:202-208` proves of the TLS reader today.

**`handshake_flight.[ch]`, prefix `hsf_`, in every build.** `hsf_begin`
(`handshake_flight.c:31-62`, including the two `CH_ASSERT`s that no drawn
value is all-zero, four under `KEX=pq`, at `handshake_flight.c:47-52`);
`hsf_build_client_hello` (`handshake_flight.c:69-106`, with the `KEX=pq`
expansion frame of `:117-128`), which returns the message length or 0 with
`ALERT_INTERNAL_ERROR` and the transcript untouched; `hsf_read_server_hello`
(`handshake_flight.c:191-226`); `hsf_accept_server_hello`
(`handshake_flight.c:256-306`); `hsf_derive_handshake_secrets`
(`handshake_flight.c:308-359` plus `hybrid_secret`, `:138-150`), which added
six wipes and clears `priv`, `pub`, `random`, `dz`, `early` and `binder_key`
on both exits (`handshake_flight.c:338-353`). Before the move those six died
at the frame wipe of `handshake.c:174`, which in the QUIC driver is a round
trip away. Then `hsf_read_encrypted_extensions`
(`handshake_flight.c:361-434`); `hsf_read_finished`
(`handshake_flight.c:436-466`); and `hsf_complete`, which requires
`server_finished_ok` and runs `ks_master`, the client Finished and
`ks_res_master` (`handshake_flight.c:477`, `:484-490`, `:492`). None of them
calls the record layer, the I/O shim or a `tlsi_` function. One ordering
changed for TLS inside `hsf_complete`: `ks_res_master` runs before the client
Finished goes out rather than after, where the tree ran `ks_master`,
`send_client_finished` and `ks_res_master` in that order. Nothing observable
depends on it, because a failed send wipes the session either way.

**`handshake_auth.[ch]`, prefix `hsa_`.** `hsa_server_auth` keeps its TLS
contract (`handshake_auth.h:13-16`); under `CH_TRANSPORT_QUIC_NONBLOCKING`, and
under `CH_TRANSPORT_TCP_NONBLOCKING` too, it returns
`CH_OK` right after `transcript_update` at `handshake_auth.c:325`.
`hsa_read_certificate_verify` is new, declared under `#if` for those two
transports alone, and requires a preceding `hsa_server_auth` that returned `CH_OK` in the same
session. `hsa_epoch_commit` does not change.

**`handshake_record.[ch]`, prefix `hsr_`.** The tcp-blocking arm
(`handshake_record.c:19-150`) sits under `#ifndef CH_TRANSPORT_QUIC_NONBLOCKING`;
`hsr_transcript_hash` (`:257-260`) stays in both. The QUIC arm adds
`hsr_feed`, which compacts the unread window the way
`handshake_record.c:80-84` does, copies what fits and returns the count;
`hsr_peek_message`, which is pure and answers "a whole message of this
length", "more bytes needed", `CH_EPROTO` with `ALERT_DECODE_ERROR` for
`msg_len > 0x4000` (the rule at `handshake_record.c:132-134`, whose tcp-blocking arm
returns `CH_EPROTO` and sets no alert, so the QUIC arm adds one) or `CH_ECAP`
with `ALERT_INTERNAL_ERROR` for a message that cannot fit `cfg.buf_len`; and
the QUIC `hsr_next_msg`, whose one difference from the tcp-blocking one the header
states in a paragraph: it never waits. It returns neither `CH_EIO` nor
`CH_EAUTH`.

**`quic_step.[ch]`, prefix `hsq_`, QUIC only.** The `HSQ_STEP_*` values
and `hsq_advance`, which requires a whole message at `pt_off` and on `CH_OK`
may raise the step, move `rx_level`, write `t.tx`, install keys and fire the
callbacks. On an error it leaves the alert in `hs.alert` and the caller kills
the session. It has external linkage so the driver's harness can stub it. The
six step functions and the hello builder stay `static` and the step harness
reaches them by `#include`, the way `proof/certverify_webpki_harness.c:106`
already reaches a static function.

**`quic.[ch]`, the public file beside `tls.[ch]`.** The entries in "The
interface it exposes" and `drive`, the static function that holds the input
loop. The failure path, `quic_fail` and `quic_wipe`, sits in `quic_fail.[ch]`,
which the server driver calls too. `ch_quic` itself sits in `quic_session.h`, which `quic.h`
includes, with the rules of what survives a return.
`PUBLIC_TRANSPORT` takes these eighteen names and the three calls both
transports export in place of the eight tcp-blocking ones
under `TRANSPORT=quic-nonblocking`, and `lib-check` (`Makefile`) holds the
object to `PUBLIC`, which adds the other axes' terms. It is a
selection on one term, not an addition: `lib-check` diffs the object's
exported symbols against `PUBLIC` for exact equality (`Makefile`), so
a `PUBLIC_TRANSPORT` carrying both sets fails a tcp-blocking build by the eighteen
`ch_quic_` names and a QUIC build by the five TCP calls it does not define. `ch_pubkey_from_pem`,
`ch_drbg_seed` and `ch_rand_bytes` are unchanged on both transports, so a CA-mode
QUIC client object exports twenty-three symbols and a `TRUST=ca-rsa RAND=drbg` one
twenty-five (*measured* at `c754665` by `make lib-check`). The
ALPN configuration rules `webpki_cfg.c:91-133` holds apply here in every
trust mode: `webpki_cfg_ok` applies them under `TRUST=webpki`, `quic_config.c`
carries its own copy for the raw and ca modes, and `quic_config.c`'s `alpn_ok`
adds in every mode the rule that the offer names a protocol.

**`handshake_post.[ch]`.** `handle_ticket` stays `static` at
`handshake_post.c:102`. Under `#ifdef CH_TRANSPORT_QUIC_NONBLOCKING` the file gains
`hspost_take_ticket`, a wrapper that calls it; `handle_key_update`
(`:197-203`), `handle_post_handshake` (`:258-284`) and `hspost_read`
(`:360-367`) sit under `#ifndef`.

**New `ch_cfg` fields, under the QUIC guard.** `ch_cfg.transport_params`, a
`const uint8_t *`, and `ch_cfg.transport_params_len`, a `size_t` at most
`CH_TRANSPORT_PARAMS_MAX`; `ch_quic_init` refuses a null pointer or a zero
length with `CH_EINVAL`, and `handshake_message.c` copies those bytes unread
into extension 0x39;
`on_level_ready(io, level, direction)` with `CH_KEY_READ` and `CH_KEY_WRITE`;
and `on_transport_params(io, body, len)`. Both callbacks fire from a step
inside `ch_quic_crypto_in`, which is what RFC 9001 §4.1.4 requires
(`rfc9001.txt:530-531`), and neither may call back into `q`. That
re-entrancy rule is a caller contract with no run-time check, and `cfg.h`
states it. So is one more: colibri delivers each level's CRYPTO bytes once,
in order, and never re-delivers bytes chapulin has consumed. A retransmitted
CRYPTO frame is a duplicate colibri drops; chapulin holds no offset and
cannot tell one from new data. `quic_cfg.h` states that one.

**The return codes, in one sentence each.** `CH_OK` from
`ch_quic_crypto_in` means the driver needs more bytes or has finished the
ones it got. `CH_EINVAL` means the caller called out of order and nothing
changed. `CH_ECAP` from `ch_quic_crypto_out` means the caller's buffer was
short and nothing was consumed. `CH_QUIC_DISCARD` from `ch_quic_open` means the
packet is gone and the session is live (RFC 9001 §5.5).
`CH_QUIC_AEAD_LIMIT` from `ch_quic_open` means `open_failures` passed 2^36 and
the session is dead. Every other error means the session is now
dead, `ch_quic_alert` names the alert and `ch_quic_error_code` names the
transport error code. `quic_cfg.h`, which `cfg.h` includes under the QUIC
guard, holds two codes beside `CH_EINVAL`, both `int` like every other
`ch_err` code. `CH_QUIC_DISCARD`
(-7) is what `ch_quic_open` returns for a packet it cannot authenticate and for
one too short to sample; it leaves every field of `q` unchanged except
`open_failures`, and the session stays live. `CH_QUIC_AEAD_LIMIT` (-8) is what
the call that carries `open_failures` past RFC 9001 §6.6's 2^36 returns; it
leaves the session dead. No other call returns either. Both keep the `CH_QUIC_`
prefix rather than the `CH_E` shape the codes at `cfg.h:91-97` use, because
neither has a meaning on the TCP transports.

### What it costs the `TRANSPORT=tcp-blocking` builds

Behaviour: two body edits land on the TLS path, neither is observable, and
nothing else changes. `hsf_derive_handshake_secrets` gains six wipes, which
only shorten the lifetimes of `priv`, `pub`, `random`, `dz`, `early` and
`binder_key`: nothing reads them after the derivation, and the frame wipe at
`handshake.c:174` already ends them. `hsf_complete` runs `ks_res_master`
(`handshake_flight.c:492`) before the client Finished goes out
(`handshake.c:144`) rather than after, which changes only whether
`t.res_master` is written when that send
fails; `tlsi_fail` calls `tlsi_wipe` (`session.c:46-51`) and `tlsi_wipe` wipes
`res_master` (`session.c:30`), so a failed send leaves the same zeroed field
either way, and no caller reads `res_master` except through `on_ticket` after
the handshake. The same messages go out in the same order and every refusal
keeps its alert. `make check` and `make check-slow`
are what hold that, in particular the 466,286-sequence enumeration of
`test/handshake_sequence_test.c` against the Lean oracle
(`docs/invariants.md:2990-2995`) and the e2e run against a real server.

Object bytes: one object changes, and the PR says which by comparing every
`bin/obj/<variant>/*.o` before and after. `LIB_CFLAGS` (`Makefile`) is
`CFLAGS` (`Makefile`) at `-O2` with no `-g`, so the only line numbers
inside a packaged object are `CH_ASSERT`'s `__LINE__` (`ch_assert.h:14-19`).
Every edit listed below other than `handshake.c`'s is an `#ifdef` fence or an
addition below the last `CH_ASSERT` in its file, so the preprocessed text a
TCP build compiles does not move. `handshake.c` is the exception: its two
`CH_ASSERT`s, four under `KEX=pq`, moved into `hsf_begin`
(`handshake_flight.c:47-52`), so `handshake.o` changes in every
tcp-blocking variant, and the partially linked `chapulin.o` with it. Deleting lines
above those assertions to hold the numbers is line golf, and `tls.c:316-321`
already records why this tree refuses that trade.

| file | the edit |
| --- | --- |
| `handshake.c` | the 233 lines listed above move to `handshake_flight.c`; `run`'s call order and `ch_handshake` stay |
| `handshake_auth.c` | `handshake_auth.c:325-350` gain a QUIC arm that returns `CH_OK`; `hsa_read_certificate_verify` is added below `:332`. No line above `:237` changes |
| `handshake_record.c` | `#ifndef` around the `io.h` and `record.h` includes and `handshake_record.c:20-148`; the QUIC arm after `:141` at `3432a5d` |
| `handshake_post.c` | `#ifndef` around `handshake_post.c:181-284` and `:286-367`; `hspost_take_ticket` after `:153` at `3432a5d`; and an `#ifdef CH_TRANSPORT_QUIC_NONBLOCKING` arm at `handshake_post.c:123-134`, where the body reads the extension block's length and skips its bytes today (`handshake_post.c:98-99` states why), which instead reads the block, refuses any `early_data` whose `max_early_data_size` is not 0xffffffff, and records the refusal so `ch_quic_error_code` reports 0x0a rather than the bare `CH_EPROTO` of `handshake_post.c:137`. The arm is a fence, so the text a TCP build preprocesses does not move |
| `session.h` | fences around `session.h:177-178`, `:202`, `:213` and `:357`; a QUIC-shaped `tx` beside `:398`; `alpn_selected`'s guard at `:292` widens to webpki or quic |
| `cfg.h` | the ALPN block (`cfg.h:261-281`, `:425-434`) widens to webpki or quic; a new QUIC block carries `CH_LEVEL_*`, `CH_KEY_*`, `CH_TRANSPORT_PARAMS_MAX`, the two fields and the two callbacks |
| `handshake_message.c`, `handshake_parser_ee.c` | the QUIC arms "The parser change, in full" specifies, plus `ALERT_MISSING_EXTENSION` 109 and `ALERT_NO_APPLICATION_PROTOCOL` 120 in `handshake_message.h:210-249`. The parser's arm sits in `handshake_parser_ee.c` beside `hsp_parse_encrypted_exts`, which that file took out of `handshake_parser.c` |
| `tls.c` | the ALPN rule functions `tls.c:329-371` at `3432a5d` left `tls.c`: `webpki_cfg.c` holds them, and `webpki_cfg_ok` applies them for `ch_connect` and `ch_quic_init` under `TRUST=webpki`. The raw and ca QUIC builds compile no `webpki_cfg.c`, so `quic_config.c` carries its own copy in `alpn_ok` |
| `Makefile` | `SRCS` and `HDRS` gain `handshake_flight`; a `TRANSPORT` axis beside `TRUST`, defaulting to `tcp-blocking`, which under `quic-nonblocking` adds `-DCH_TRANSPORT_QUIC_NONBLOCKING`, drops `io.c record.c session.c handshake.c tls.c` and adds `quic.c quic_step.c` and the packet-protection sources; `LIB_VARIANT`; a `PUBLIC_TRANSPORT` variable and `PUBLIC` rewritten as `$(PUBLIC_TRANSPORT) $(PUBLIC_RAND) $(PUBLIC_CA)`, selected on the new axis the way `PUBLIC_CA` is selected on `TRUST`, which later axes widened ("The decision" above gives `PUBLIC` as it stands); `lint-trust-separation` rows; per-file defines on `WIDEMUL_CEILING`, read at `Makefile:5459-5460` and `:5577-5580`; an `RV_ALLOWED` decision for each of the five new `WIDEMUL_CEILING` entries, and a row only where the file pulls a runtime symbol, because a row for a file that pulls nothing prints a line on every run (`Makefile:5590-5593`); a `bin/quic_driver_test` target over `test/quic_driver_test.c`, which `check` runs beside the other test binaries and which `test-invariants-fast` gains as a prerequisite (`Makefile`); a `cxx-check TRANSPORT=quic-nonblocking` invocation beside the three at `:2880`, `:2901-2903` and `:2907`; a `bin/quic_test` target over `test/quic_vectors.c`, in the shape of `bin/sha3_test`; and the three lint passes that read a file name. `LINT_C` gains the nine new sources and `test/quic_driver_test.c`, and `HDRS` gains the nine new headers, so `lint-format` and `lint-cppcheck` read them. `lint-tidy` gains a third pass in the shape of the `-DCH_TRUST_WEBPKI` pass in its recipe, over `quic.c quic_step.c quic_keys.c quic_packet.c quic_initial.c quic_retry.c aes.c gcm.c handshake_flight.c handshake_record.c handshake_post.c handshake_parser_ee.c handshake_message.c handshake_auth.c test/quic_driver_test.c` with `-DCH_TRANSPORT_QUIC_NONBLOCKING`, and the four sources that need the define are filtered out of the first pass the way `webpki.c` is, because that pass declares no transport and reads none of the QUIC arms |
| `test/violations.py` | `FAST_TARGETS` (`test/violations.py:326-345`) gains `"quic_driver_test"` and `"test/lint-invariants.sh"`. Without both names the nine driver mutants and the AES one fall into the slow tier (`test/violations.py:468-471`), which `check-slow` does not run: its `ci-mutants` step in the `Makefile` runs `test-invariants-fast` alone, so they would run in the nightly and not in the run `CLAUDE.md` calls the definition of done |
| `io.c`, `record.c`, `session.c`, `keysched.c` | nothing |

### What it does to the proofs

Every launch line here, new or moved, is measured with `/usr/bin/time -v`
under `run.sh`'s exact flags before it is committed, and no tier is assigned
before that measurement (`docs/proofs.md`). Every `--unwindset` identifier is
checked against `cbmc --show-loops`. A new slow line also needs its row in
the nightly matrix (`.github/workflows/nightly.yml:52`), which `lint-matrix`
(`Makefile`) holds equal to `run.sh`'s slow tier.

1. **`handshake_psk` and `handshake_pin` (`proof/run.sh:454-455`) keep their
   shape and must be re-measured anyway.** `proof/handshake_harness.c` still
   includes `handshake.c` whole (`proof/handshake_harness.c:407`), still stubs `hsr_fetch_record` and
   `hsr_next_msg` as the nondeterministic source (`:323-374`), and still
   starts `run` from the zeroed frame `ch_handshake` builds
   (`handshake.c:158`). Two edits: the launch lines add `handshake_flight.c`
   beside `handshake_auth.c buf.c ct.c`, because the handlers now live there,
   and the stubs move into a shared header the step harness includes too, so
   the stub contracts stay one text. `ct_wipe.0:449` stays, because the TLS
   `handshake_state` is still 448 bytes. `proof/run.sh:410-416` records what
   these two cost today: the psk harness 1683 properties, 231 s, 1.6 GB of cbmc
   and 7.8 GB of kissat on the development machine, and 191 s at 1.9 GB and
   3.7 GB in the pinned container; the pin harness 1685 properties and 55 s.
   The same stubs over the same driver give no reason to expect growth, and
   no reason is not a measurement.
2. **`handshake_crypto`, new.** The QUIC arm of `handshake_record.c` at
   `-DCH_PROOF_RXBUF=12`: `hsr_feed`, `hsr_peek_message`, `hsr_next_msg` and
   `hsr_transcript_hash`, all real. It proves that `hsr_feed` writes nothing
   past `buf_len` and returns what it says, that "more bytes needed" leaves
   every buffer byte and both offsets equal to a copy taken after the feed
   and implies the whole input was taken, that a whole message satisfies the
   five properties `proof/handshake_record_harness.c:202-208` asserts, that
   `CH_EPROTO` names `ALERT_DECODE_ERROR` and `CH_ECAP` names
   `ALERT_INTERNAL_ERROR`, and the window bound on exit (`:210`).
3. **`quic_step_*`, new, one launch line per step and mode.**
   `proof/quic_step_harness.c` with selector files in the
   `CH_PROOF_PSK` and `CH_PROOF_PIN` pattern (`proof/handshake_psk_harness.c:5-7`):
   the ServerHello and EncryptedExtensions steps in both modes, because those
   two read `cfg.psk`, and the Certificate, CertificateVerify, Finished and
   complete steps in pin configuration, because the psk configuration never
   reaches the certificate steps and the other two read no mode. Each
   includes `quic_step.c` and compiles `handshake_flight.c
   handshake_auth.c buf.c ct.c` with `-DCH_TRANSPORT_QUIC_NONBLOCKING`. The saved state
   is havocked per the table above, and havocked the way `docs/proofs.md`
   requires: every array through a typed nondet fill and never a byte-count
   fill of a typed object, the transcript through the harness's own
   transcript fill, `cookie_len` and `leaf.key_len` constrained to their
   caps, `cfg.buf` at `CH_PROOF_RXBUF` bytes — 96 for these harnesses, the size
   `proof/handshake_harness.c:422` already gives the handshake harnesses —
   with `pt_off <= pt_len <= CH_PROOF_RXBUF`, `tx_len <= CH_TX_STAGE`, and
   `step` assumed equal to the selector's value — except the complete step,
   which assumes `step >= HSQ_STEP_COMPLETE` over the whole byte range so the
   default arm is inside the formula. Each operand is havocked freshly
   before each call. The assertions on exit are the window bound, the caps,
   that `CH_OK` below `HSQ_STEP_COMPLETE` raises the step, that `CH_OK` from
   `HSQ_STEP_AWAIT_RETRY_HELLO` lands on `HSQ_STEP_AWAIT_ENCRYPTED_EXTENSIONS`
   — the second-HelloRetryRequest refusal stated as a property — that an
   error leaves `tx_len` alone, and that a step value above
   `HSQ_STEP_COMPLETE` returns `CH_EPROTO` with `unexpected_message` and
   changes nothing else.
4. **`handshake_quic`, new.** `quic.c` at `-DCH_PROOF_RXBUF=12` with the
   QUIC `handshake_record.c` real and `hsq_advance` stubbed to the contract
   above, so the stub's list and the step assertions are one contract a
   reviewer reads as a pair. That 12 is the value
   `proof/handshake_record_harness.c:54-55` and `proof/run.sh:1734` already
   use, and it is inside item 3's 96, so every state this harness reaches
   is inside the window item 3 discharges. It proves that any error leaves
   `CH_ST_FAILED`, `tx_len == 0`, `pt_off == pt_len == 0` and the wiped
   secrets zero; that `CH_EINVAL` leaves every field equal to the entry
   copy; that a non-empty `t.tx`, and `level` above `rx_level` with
   `pt_off == pt_len`, are refused with `CH_EINVAL`; that `level` above
   `rx_level` with `pt_off != pt_len`, and `level` below `rx_level`, fail
   with `CH_EPROTO` and make `ch_quic_error_code` report 0x0a; that a
   `CH_LEVEL_APPLICATION` open below `CH_ST_CONNECTED` is `CH_EINVAL`; and
   that a short `cap` in `ch_quic_crypto_out` changed nothing.
5. **Moved lines.** `hybrid_secret` (`proof/run.sh:909`) includes
   `handshake_flight.c` instead of `handshake.c` and is re-measured.
   `certverify_webpki` (`:567`) does not move, because
   `check_certificate_verify` stays at `handshake_auth.c:100-181` and the
   harness's `hsr_next_msg` stub still fits it. `epoch` (`proof/run.sh:869`) does not
   move, because the QUIC arm at `handshake_auth.c:327-350` is `#ifdef`-fenced,
   so a TCP build preprocesses the text it compiles today and nothing above
   the `CH_ASSERT` at `handshake_auth.c:237` moves.
   `handshake_post` (`proof/run.sh:895`), `handshake_record` (`:1734`) and `io`
   (`:789`) keep their subjects. Each proves a TCP arm that a TCP build
   still compiles, so none of the three is retired: the design keeps
   `handshake_record.c` and `handshake_post.c` in both transports, and it
   leaves `io.c` to the TCP builds alone.
6. **Coverage.** `tools/proof-cover.py` fails a shipped source that no `full`
   harness compiles and no `AUDITED` entry lists. Items 1 and 3 compile
   `handshake_flight.c`, item 3 compiles `quic_step.c`, item 4 compiles
   `quic.c`, and item 2 compiles the QUIC arm of `handshake_record.c`. No
   `AUDITED` entry is added.
7. **Mutants, planted before the code lands.** Each is planted, watched to
   make the named target fail, and landed as a `test/violations/*.violation`
   file. `test/violations.py:141-143` requires four header fields —
   `invariant`, `file`, `catches` and `reason` — and exits on the file
   before it applies the edit when one is missing, so each mutant's
   `invariant` and `catches` values are named here. All nine catch on
   `bin/quic_driver_test`, the new binary "The new sources, by name" adds,
   and `catches: quic_driver_test` is how a violation file names it
   (`test/violations.py:184-187` reads a name without a slash as
   `bin/<name>`).

   | mutant | `file` | `invariant` | `catches` |
   | --- | --- | --- | --- |
   | the second-HelloRetryRequest compare removed from the ServerHello step | `quic_step.c` | INV-14 | `quic_driver_test` |
   | `level < rx_level` accepted in `ch_quic_crypto_in` | `quic.c` | INV-22 | `quic_driver_test` |
   | the leftover-byte check removed from the driver, so bytes after the ServerHello survive the level move | `quic.c` | INV-22 | `quic_driver_test` |
   | the `tx_len != 0` refusal dropped, so a second `ch_quic_crypto_in` overwrites the staged hello | `quic.c` | INV-13 | `quic_driver_test` |
   | `hsr_peek_message` accepting a message larger than `cfg.buf_len` | `handshake_record.c` | INV-2 | `quic_driver_test` |
   | a KeyUpdate accepted at `HSQ_STEP_COMPLETE` | `quic_step.c` | INV-22 | `quic_driver_test` |
   | the CertificateRequest arm folded into the KeyUpdate arm, so `ch_quic_error_code` reports 0x010a for a post-handshake CertificateRequest | `quic_step.c` | INV-22 | `quic_driver_test` |
   | the §5.7 check removed from `ch_quic_open`, so a 1-RTT packet opens before `t.state` reaches `CH_ST_CONNECTED` | `quic.c` | INV-22 | `quic_driver_test` |
   | the next receive keys promoted inside `ch_quic_open` before the open succeeds, so a forged Key Phase bit installs a key update | `quic.c` | INV-13 | `quic_driver_test` |
   | the `seen` check removed from `hsp_parse_encrypted_exts`, so an EncryptedExtensions with no `quic_transport_parameters` is accepted | `handshake_parser_ee.c` | INV-14 | `quic_driver_test` |

The Lean oracle moves with the driver. `spec/lean/Spec/Handshake.lean`'s `State`
(`spec/lean/Spec/Handshake.lean:64-80`) names the same states the step numbers do, constructor for
constructor except `closed`, which no C step reaches because `ch_quic_close` is
the caller's call. One arm differs: `.connected, .keyUpdate => some .connected`
(`spec/lean/Spec/Handshake.lean:115`) is what RFC 9001 §6 forbids. The spec gains a
transport parameter, that one arm answers `none` under `quic`, every existing
theorem keeps its content over both values, gaining the level in `step`'s
arguments and in its own binders, and one new theorem says an accepted QUIC
trace contains no KeyUpdate. The alphabet gains the encryption level, because
the two refusals the QUIC driver adds are level rules and a message-only oracle
cannot judge them. `seq?` reads each message as one letter under `tls` and as a
level digit — 0 for Initial, 1 for Handshake, 2 for application — followed by
the message letter under `quic`, and `step` takes the level beside the message.
Under `quic` a message below the level the trace has reached and a message
above it with bytes unread both answer `none`, which is what
`ch_quic_crypto_in` does in "Suspending the driver". `bin/quic_driver_test`
drives the pairs, so the two level mutants fail against the oracle rather than
against a hand-written case alone. The oracle command at
`spec/lean/Main.lean:368-374` takes the transport as a fourth word, and the TLS test
passes `tls`. The QUIC sequence differential never draws application data or
close_notify, so its input domain stays inside what the C and the spec agree on
(`CLAUDE.md`). None of this oracle work has landed: the `handshake_sequence`
command in `spec/lean/Main.lean` takes no transport, `spec/lean/Spec/Handshake.lean`
has no QUIC arm, and `bin/quic_driver_test` runs no sequence, so INV-22's check
still names the TCP run alone.

### What a reader should be suspicious of here

1. **`hsr_next_msg` names two functions.** One blocks in `cfg.recv`, the
   other cannot. They share a name, a signature and a contract sentence, and
   an auditor reading a step has to know which object they are in. The header
   says so in a paragraph, and the QUIC body is short enough to read whole.
2. **The driver's harness stubs `hsq_advance`.** The composition is sound
   only if the step formulas assert everything the stub assumes. A property
   the stub assumes and no step asserts is a gap, so the two lists are
   reviewed as one contract.
3. **`handshake.o` changes in every tcp-blocking build.** A reviewer reads the
   `handshake.c` diff as a move, function by function against the ranges
   above, rather than comparing objects.
4. **`CH_EINVAL` leaves the session live.** A caller that ignores it stalls
   instead of failing closed. Killing the session on a caller mistake would
   punish the peer for colibri's bug, so the header says which return codes
   mean dead and which mean call again.
5. **Callbacks fire before the step that installed the keys returns.** A
   callback that re-enters `q` corrupts the step, and nothing checks it at
   run time.
6. **Secrets sit in SRAM between calls.** `handshake_secret`, `c_hs` and
   `s_hs` live for one round trip, from the ServerHello step to the Finished
   step, where the tcp-blocking driver holds them only inside one call
   (`handshake.c:174`). The wipe inside `hsf_derive_handshake_secrets` and
   the wipe of `hs` at `HSQ_STEP_COMPLETE` are what bound the rest.
7. **INV-22's mechanism stops being "no state variable to desynchronize"**
   (`docs/invariants.md:2967-2975`) for the QUIC build. What replaces it is the
   stored step, the default arm, the Lean `State` the step numbers copy,
   and the QUIC sequence
   differential, and that differential is real work in
   `test/handshake_sequence_server.h` that was to land with the driver, not
   after. The driver landed without it, and INV-22 still says "no state
   variable to desynchronize"; "What changes in `docs/invariants.md`" carries
   the amendment as proposed.

### The summary of this section

The suspendable driver moves 233 of `handshake.c`'s 395 lines into
`handshake_flight.c`, which both transports compile; adds `quic_step.c`
and `quic.c`; splits `hsa_server_auth` into two entry points; adds the
reader that takes bytes at `t.pt_off` beside the record reader in
`handshake_record.c`;
moves 448 bytes of handshake state, 856 under `TRUST=ca-rsa`, 976 under
`TRUST=webpki` and 512 under `KEX=pq`, from a stack frame into the session;
changes `handshake.o` in every
tcp-blocking build; and needs ten or so new launch lines plus three re-measured ones.
The AES is two files with published vectors and a bounded formula each. A
reader pricing this mode should weigh this section, not the AES one.

## What is reused, and what changes

One reuse fraction over every `.c` file at the repository root — 43 files,
8,167 lines at `3432a5d` — is not a property of anything shipped. No build
compiles all 43: `PIN`, `TRUST` and `KEX` each filter or extend the list
(`Makefile:177-243` at `3432a5d`; the one assignment is `Makefile:235` at `3432a5d`). So the fraction is
given per build.

*Measured*, at `3432a5d`, by `make print-lib-srcs` for each variant and
`wc -l` over the files it names. The formula is
`reuse = unchanged lines / that variant's total lines`.

| build | files | lines | unchanged | changed | replaced | reuse |
| --- | --- | --- | --- | --- | --- | --- |
| device, `TRUST=raw-rsa KEX=x25519` | 22 | 3460 | 12 files, 1335 | 5 files, 1135 | 5 files, 990 | 1335 / 3460 = 38.6% |
| device, `TRUST=raw-rsa KEX=pq` | 25 | 4242 | 15 files, 2117 | 1135 | 990 | 2117 / 4242 = 49.9% |
| device, `TRUST=ca-rsa` | 26 | 4676 | 16 files, 2551 | 1135 | 990 | 2551 / 4676 = 54.6% |
| host, `TRUST=webpki` | 36 | 6517 | 26 files, 4392 | 1135 | 990 | 4392 / 6517 = 67.4% |

The two rows the mode is about are the first and the last. The changed and
replaced columns hold the same ten files in every build, which is why the
fraction rises with the variant's size: a webpki object carries about 3,000
more lines of certificate and signature code (4392 − 1335 = 3057), and none of
it touches the transport. Weigh the device row. On the smallest build that
ships, QUIC reuses two lines in five, and the part of that object this work
touches, the ten files, is three fifths of it (2,125 of 3,460).

The replaced five are `record.c` 98, `io.c` 44, `session.c` 40, `handshake.c`
395 and `tls.c` 413, 990 lines. A QUIC object compiles none of them. That
column overstates what is rewritten in one place: 233 of `handshake.c`'s 395
lines move into `handshake_flight.c` with their bodies unchanged but for the
two edits named above, and every
build compiles that file, so the protocol logic those lines hold is reused
rather than replaced. "Suspending the driver" gives the ranges. The
`tlsi_wipe` half of `session.c` (`session.c:25-37`) is rewritten as `quic_wipe`
in `quic_fail.c`, because what it wipes is key sets rather than `rec_dir`.

The changed five are `handshake_message.c` 147, `handshake_parser.c` 396,
`handshake_record.c` 141, `handshake_auth.c` 298 and `handshake_post.c` 153,
1,135 lines. Each keeps its TLS text and gains a QUIC arm under an `#ifdef`, so
both transports compile all five. `handshake_parser.c`'s arm now sits in
`handshake_parser_ee.c`, which took `hsp_parse_encrypted_exts` out of it, and
both transports compile that file too. The two the driver adds arms to are
`handshake_record.c`, which gains the reader that takes bytes at `t.pt_off`
beside the record reader, and `handshake_post.c`, whose `handle_ticket`
(`handshake_post.c:102-161`) stays `static` and gains a QUIC-only wrapper. "The
new sources, by name" lists every new pair.

The driver touches the record layer at 15 call sites in three files, counted by
`grep` for `io_send_all`, `io_read_record`, `rec_seal`, `rec_open`,
`rec_dir_init` and `rec_dir_update`: `handshake.c` 7, `handshake_post.c` 6,
`handshake_record.c` 2. Outside the handshake files, `session.c` has 3 and
`tls.c` 4, for 22 in all.

Four behaviours replace those 15 sites:

1. **Output.** `handshake.c:47` sends the ClientHello after writing a 5-byte
   record header by hand (`handshake.c:38-46`), `handshake.c:56` sends the
   sealed client Finished, and `handshake_post.c:185` sends a sealed KeyUpdate
   reply. The first two become one staged message in `ch_tls.tx` that
   `ch_quic_crypto_out` hands to the caller, tagged with its level; the
   middlebox version byte at `handshake.c:44` goes with the record header.
   The third has no QUIC counterpart, because a KeyUpdate message is a
   connection error there (RFC 9001 §6).
2. **Input.** `handshake_record.c:90` and `handshake_post.c:334` call
   `io_read_record`, which blocks on `cfg.recv`. Both sit inside the arms a
   QUIC build fences out. The bytes arrive through `ch_quic_crypto_in`
   instead, by the plan above.
3. **Key installation.** `handshake.c:106-107` and `handshake.c:148-149`
   install four traffic secrets into `rec_dir` structures through
   `rec_dir_init`, which derives the TLS `key` and `iv` labels
   (`record.c:78-86`). Each becomes a `quic key` and `quic iv` derivation
   into that level's `quic_keys` value and a `quic hp` derivation into its
   `quic_hp_key`, plus one `on_level_ready` call.
   `rec_dir_update`'s `traffic upd` label (`record.c:95`) is replaced by
   `quic ku` (RFC 9001 §6.1).
4. **Framing.** The record header, the ChangeCipherSpec tolerance
   (`handshake_record.c:59-65`), the alert record path and the
   `record_size_limit` sizing (`handshake.c:161-162`) all go.

The five changed files:

| file | lines | change |
| --- | --- | --- |
| `handshake_message.c` | 147 | drop the `record_size_limit` extension (`handshake_message.c:264-266`), add `quic_transport_parameters` at code point 0x39 (RFC 9001 §8.2, `rfc9001.txt:1923`), and move `write_alpn` (`handshake_message.c:17-39`) out of `CH_TRUST_WEBPKI` so a device QUIC build sends ALPN too (RFC 9001 §8.1) |
| `handshake_parser.c`, whose EncryptedExtensions parser is now `handshake_parser_ee.c` | 396 | one new admitted extension with a body to read, `quic_transport_parameters`, and the ALPN arm (`handshake_parser_ee.c:60-87`, `:94-100`) lifted out of `CH_TRUST_WEBPKI`; see below |
| `handshake_record.c` | 141 | the record arm (`handshake_record.c:19-150`) goes under `#ifndef CH_TRANSPORT_QUIC_NONBLOCKING`; `hsr_transcript_hash` (`:257-260`) stays in both; the QUIC arm adds `hsr_feed`, `hsr_peek_message` and a non-waiting `hsr_next_msg` |
| `handshake_auth.c` | 298 | its verification logic is unchanged, but its two `hsr_next_msg` calls at `handshake_auth.c:280` and `:104` are suspension points, so `hsa_server_auth` splits into two entry points |
| `handshake_post.c` | 153 | `handle_ticket` (`handshake_post.c:102-161`) is reached through a QUIC-only wrapper, and gains an `#ifdef CH_TRANSPORT_QUIC_NONBLOCKING` arm at `:123-134` that reads the extension block instead of skipping it, refuses any `early_data` whose `max_early_data_size` is not 0xffffffff, and records the refusal so `ch_quic_error_code` reports 0x0a rather than the bare `CH_EPROTO` of `:137`; the arm is a fence, so a TCP build compiles the text it compiles today. `handle_key_update` (`:197-203`), `handle_post_handshake` (`:258-284`) and `hspost_read` (`:360-367`) go under `#ifndef CH_TRANSPORT_QUIC_NONBLOCKING` |

The message builders, the transcript, the PSK binder, the Finished MAC, the
HelloRetryRequest transcript restart and the whole authentication flight stay
as they are. RFC 9001 §4.7 keeps HelloRetryRequest: QUIC does not treat it
differently from any other handshake message in Initial packets.

### The parser change, in full

`hsp_parse_encrypted_exts`, which now sits in `handshake_parser_ee.c`, admitted
exactly four extension types at `3432a5d` (`handshake_parser.c:336-396` at `3432a5d`)
— `record_size_limit`, `supported_groups`, and under
`TRUST=webpki` one empty `server_name` acknowledgement and one ALPN selection
the ClientHello offered (`handshake_parser.c:303-312` at `3432a5d`) — and refused every
other one (`handshake_parser.c:382-388` at `3432a5d`): with `unsupported_extension` in a
device build, and under `TRUST=webpki` with the alert
`unadmitted_extension_alert` named (`handshake_parser.c:322-327` at `3432a5d`). That
parser would have failed every QUIC handshake closed at that line. Three things
follow.

1. **`quic_transport_parameters`, code point 0x39.** One more admitted type,
   and an out parameter carrying the body to the caller, because the body is
   opaque to TLS (RFC 9001 §8.2) and the QUIC layer needs it. That changes the
   function's signature.

   Admitting the type is not the whole edit, because §8.2 puts a client MUST
   on its absence: a client that receives an EncryptedExtensions without
   `quic_transport_parameters` MUST close the connection with error 0x016d
   (`rfc9001.txt:1932-1936`). The parser at `3432a5d` ended its loop and returned `CH_OK`
   with `seen` unread (`handshake_parser.c:395` at `3432a5d`), so admitting one more type
   would accept an EncryptedExtensions that carries none. Under
   `CH_TRANSPORT_QUIC_NONBLOCKING` the function reads the mask before it returns: a
   message with the `quic_transport_parameters` bit clear writes
   `ALERT_MISSING_EXTENSION` and returns `CH_EPROTO`, and §4.8's 0x0100
   conversion makes `ch_quic_error_code` report 0x016d, the code §8.2 names.
   That takes the boundary test `CLAUDE.md` requires: one EncryptedExtensions
   carrying the extension accepted, the same message with it removed refused
   with alert 109.

   The admitted arm for 0x39 sits under `#ifdef CH_TRANSPORT_QUIC_NONBLOCKING` alone,
   never under the webpki-or-quic guard the ALPN block takes, so a
   `TRANSPORT=tcp-blocking` build still reaches the unadmitted arm and answers
   `unsupported_extension` (`handshake_parser_ee.c:265`, 110 at
   `handshake_message.h:239`). RFC 9001 §8.2 requires exactly that of an
   implementation that understands the extension on a transport that is not
   QUIC (`rfc9001.txt:1945-1949`), so a unit row sends 0x39 in
   EncryptedExtensions to a `TRANSPORT=tcp-blocking` build and requires alert 110.
2. **The server's ALPN reply, in every trust mode.** A hello that offers ALPN
   must accept the answer, and RFC 9001 §8.1 requires a client to close with
   `no_application_protocol` when negotiation fails, so this extension cannot
   be tolerated and ignored the way `supported_groups` is
   (`handshake_parser_ee.c:247`: "tolerated; its body is deliberately unread").
   ALPN landed in 545bf5d under `TRUST=webpki` alone: `write_alpn`
   (`handshake_message.c:17-39`) sends the offer and `parse_alpn`
   (`handshake_parser_ee.c:60-87`) reads the `ProtocolNameList`, requires
   exactly one name and requires a name the ClientHello offered. The second
   requirement is this client's own rule: RFC 7301 §3.2 expects a server to
   select only a protocol the client supports (`rfc7301.txt:256-258`) and
   states no client-side check. The device TCP builds still send none
   (`examples/server/README.md:35`). The QUIC work moved both out of
   `CH_TRUST_WEBPKI`, under a guard that also names `CH_TRANSPORT_QUIC_NONBLOCKING`,
   and added the `no_application_protocol` alert, which no
   build sent at `3432a5d`. That alert replaced one that existed. `parse_alpn`'s
   no-match arm wrote `ALERT_ILLEGAL_PARAMETER` at `3432a5d`
   (`handshake_parser.c:292` at `3432a5d`), which is 47 (`handshake_message.h:221`), so
   §4.8's 0x0100 conversion reaches the wire as 0x012f, where RFC 9001 §8.1
   requires 0x0178 from a client whenever ALPN negotiation fails
   (`rfc9001.txt:1901-1902`). So under
   `CH_TRANSPORT_QUIC_NONBLOCKING` that arm writes `ALERT_NO_APPLICATION_PROTOCOL`, and a
   `TRANSPORT=tcp-blocking` build keeps `illegal_parameter` for the reason the comment
   at `handshake_parser_ee.c:53-55` already gives: the body is well formed and
   its value is not acceptable. Both arms of that fork take the boundary test
   `CLAUDE.md` requires: one offered name accepted, one unoffered name
   refused, with 120 under `TRANSPORT=quic-nonblocking` and 47 under `TRANSPORT=tcp-blocking`.
3. **Two alert descriptions and the harness contract.** `missing_extension`
   (109) for a ClientHello or EncryptedExtensions without
   `quic_transport_parameters` (RFC 9001 §8.2, `rfc9001.txt:1935`) and
   `no_application_protocol` (120) for a failed ALPN negotiation (RFC 9001
   §8.1, `rfc9001.txt:1899`) are both absent from
   `handshake_message.h:113-129` at `3432a5d`. Adding them widens the parser's alert
   contract, which `proof/eeparse_harness.c:64-79` and
   `proof/eeparse_alpn_harness.c` assert by name, so three launch lines move:
   `eeparse` (`proof/run.sh:495`), `eeparse_webpki` (`proof/run.sh:531`) and
   `eeparse_alpn` (`proof/run.sh:548`). The harness also proves at a 256-byte
   message (`proof/eeparse_harness.c:23`), and a QUIC EncryptedExtensions
   carrying a transport-parameters body plus an ALPN reply can exceed that, so
   the bound is a second thing to re-measure.

A fourth item is smaller but real: the `seen` bitmask at
`handshake_parser.c:355-357` at `3432a5d` used four bits of a `uint8_t` then and would use
five. That fits. The cognitive-complexity ceiling of 15 is the constraint to
watch, not the mask.

### One existing proof bound moves with the AEAD reuse

`aead.c` carries over unchanged, but its proof does not.
`proof/aead_harness.c:19` declares `uint8_t aad[16]` and `:31` assumes
`aad_len <= 16`, so the harness proves `aead_seal` and `aead_open` for
associated data up to 16 bytes. A QUIC packet's associated data is the whole
unprotected header (`rfc9001.txt:1141-1143`), and the RFC's own client Initial
example is 22 bytes: `c300000001088394c8f03e5157080000449e00000002` at
`rfc9001.txt:2401`. A long header with maximum-length connection IDs and a
Retry token is larger still. So taking this reuse moves an existing launch
line: the AAD bound in `proof/aead_harness.c` rises, and `proof/run.sh:375`
must be re-measured with `/usr/bin/time -v` under `run.sh`'s flags. The same
applies to `aead_overlap` and `aead_forge` (`proof/run.sh:376-377`), which
share the shape. This is not new work the QUIC mode adds; it is existing work
the QUIC mode disturbs.

## Bounds that need measuring

No value here is chosen yet, except the one RFC 9001 fixes. Each row says
what sets the bound and how it is measured, the way `docs/webpki.md` states
its caps.

| bound | what sets it | how it is measured |
| --- | --- | --- |
| `CH_QUIC_MIN_RXBUF` | the largest single handshake message at one level. `CH_MIN_RXBUF` stays the maximum `cfg.h:197` already takes, over three terms: the trust term with the 22 record bytes removed, the key-exchange term with its 5 record-header bytes removed, and the server's transport-parameters body. QUIC removes the check that caps the buffer today: `cfg.buf`'s size is advertised as `record_size_limit` so the peer can never overflow it (`cfg.h:353-354`, `handshake.c:161-162`) | derive each term the way the tree derives it today. The trust term is `2 * (CH_X509_MAX + 5) + 8 + 22` under ca (`cfg.h:151`), `4 * (3072 + 5) + 8 + 22`, 12,338 bytes, under webpki (`cfg.h:157`) and 512 under raw (`cfg.h:159`); the 22 bytes are a completing record's cost (`cfg.h:138-142`), which a CRYPTO stream does not pay. The key-exchange term is `5 + 4 + 40 + 6 + 1128 + 6` under `KEX=pq` (`cfg.h:162`), 1,189 bytes, of which 1,184 are the hybrid ServerHello message and 5 are the record header (`cfg.h:143-145`). The third term is the whole EncryptedExtensions that carries the server's transport parameters, and no measurement of it exists in this tree. What to measure: one real server's whole EncryptedExtensions, from the first byte of its 4-byte handshake header to its last, and not the body alone, because the two terms beside it are whole messages too; take the largest seen across servers. The frame around the body is 4 bytes of handshake header, 2 of extension-block length and 4 of extension header, and the same message carries the ALPN reply RFC 9001 §8.1 makes mandatory (`rfc9001.txt:1891-1895`), 4 + 2 + 1 + the selected name. Where it enters: `CH_QUIC_PARAMS_MIN_RXBUF` in `cfg.h` and nowhere else, which `CH_QUIC_MIN_RXBUF` takes the maximum over and `ch_quic_init` checks `cfg.buf_len` against. Who can measure it: an outside QUIC server. A chapulin server cannot, because it would see the bodies clients send it, which is the other direction. What a caller does meanwhile: size `cfg.buf_len` to the EncryptedExtensions its own server sends rather than to `CH_QUIC_MIN_RXBUF`, because a floor that accounts for no body does not bound that message; one that does not fit returns `CH_ECAP` from `ch_quic_crypto_in` and leaves the session dead, so a buffer guessed low fails every handshake attempt rather than one. A caller that already knows the message defines `CH_QUIC_PARAMS_MIN_RXBUF` to it at build time and gets the check back |
| the shortest packet `ch_quic_open` samples | RFC 9001 §5.4.2: the sample starts 4 bytes after the packet number offset and is 16 bytes long, and a packet too short to contain a complete sample MUST be discarded | fixed by the RFC, not measured: `ch_quic_open` discards a packet shorter than `pn_off + 4 + 16` bytes before it samples, and the boundary test is that the last valid length opens and the first invalid one discards |
| the shortest packet `ch_quic_seal` can sample | RFC 9001 §5.4.2: the encoded packet number and the protected payload must run at least 4 bytes past the 16-byte sample (`rfc9001.txt:1283-1286`), which is `pn_len + pt_len >= 4` here, because the AEAD adds 16 bytes | fixed by the RFC, not measured: `ch_quic_seal` returns `CH_EINVAL` and writes nothing below it, and the boundary test is that `pn_len + pt_len == 4` seals and `pn_len + pt_len == 3` refuses |
| the §6.6 integrity limit | RFC 9001 §6.6: the endpoint closes once the count of received packets that fail authentication exceeds the limit of the AEAD in use, which is 2^36 invalid packets for AEAD_CHACHA20_POLY1305 (`rfc9001.txt:1830-1831`) | fixed by the RFC, not measured: the boundary test is that the 2^36th failed open returns `CH_QUIC_DISCARD` and the 2^36+1st returns `CH_QUIC_AEAD_LIMIT` |
| the out-of-order CRYPTO buffer | RFC 9000 §7.5 makes an endpoint support at least 4096 bytes of out-of-order CRYPTO data, or close with CRYPTO_BUFFER_EXCEEDED | the caller's, under the interface above: chapulin takes ordered bytes. It belongs in colibri's bounds |
| the largest handshake message | `hsr_next_msg` refuses `msg_len > 0x4000` (`handshake_record.c:132`), which is this client's own choice | unchanged. RFC 9000 and RFC 9001 state no per-message limit; the buffer rule of RFC 9000 §7.5 (`rfc9000.txt:2154-2157`) is the only bound they give, and `CH_QUIC_MIN_RXBUF` above is the real bound here |
| `CH_HELLO_MAX` and `CH_TX_STAGE` | the QUIC hello drops 6 bytes of `record_size_limit` and adds `quic_transport_parameters`, plus ALPN in the device builds, which do not send it over TLS | measured: `session.h` holds 1141 for raw and ca classic, 2325 under `KEX=pq` and 2625 under `TRUST=webpki`, which offers both groups with a key share for each in every build (`docs/decisions.md` 51), each the TLS value plus 254 and, in the two device modes, plus 270 again. `quic.c` asserts `CH_HELLO_MAX` against `CH_TX_STAGE`, so a stale value fails the build |
| the session struct | `ch_quic` holds a `ch_tls`, the `handshake_state` that lives on a stack frame today, the driver's own fields, the two Initial keys, the two Handshake key sets, the 1-RTT send set, the three 1-RTT receive sets and the four `quic_hp_key` values; the components are measured under "Suspending the driver" | `bench/sram.sh`, with a `-DCH_TRANSPORT_QUIC_NONBLOCKING` probe beside its `-DCH_KEX_PQ` and `-DCH_TRUST_WEBPKI` ones (`bench/sram.sh:28-49`), over the real header. No arithmetic over the components in that section is the answer |
| the 1-RTT key sets | RFC 9001 §6.3 makes two receive sets a floor, current and next (`rfc9001.txt:1711-1712`); the previous set is this record's policy choice, for the delayed packets §6.5 opens | `CH_QUIC_KEY_SETS` is 3, so the count is fixed and only `sizeof(quic_keys)`, `sizeof(quic_receive_keys)` and `sizeof(quic_hp_key)` are left to measure; measure the struct again after them |
| the transport-parameters body, both directions | the client's body is the caller's; the server's arrives in EncryptedExtensions | capture real server bodies, as `docs/webpki.md` captured real chains. This tree holds no QUIC bytes today, and a chapulin server would not close this row: it would see the bodies clients send it, which is the other direction |
| `STACK_BUDGET` | the `Makefile` sets 2560 by default, raises it to 4096 for `TRUST=webpki` and to 3072 for `KEX=pq`; `STACK_BUDGET_KEX_HYBRID` (`Makefile`, 6656) holds the ML-KEM sources alone, which every `TRUST=webpki` object carries | measure the mode's own object list under `lint-stack`; never carry another mode's ceiling |
| the SRAM row | `bench/sram.sh` regenerates docs/performance.md's numbers from `sizeof` probes and `bench/stack.py`; `bench/device-ram.sh` sizes the packaged modules from `make print-lib-srcs` (`bench/device-ram.sh:82`) | add a probe for the new axis to each script; `LIB_VARIANT` (`Makefile`) gains the axis. `CLAUDE.md` forbids estimating these |

## What the mode does not do

chapulin owns every key and every packet's protection, and nothing else. The
rest is colibri's.

- **No packet framing.** colibri decodes the long and short headers, finds the
  packet number offset, and hands chapulin a header slice and a payload slice
  (RFC 9000 §17).
- **No reserved-bit check.** RFC 9000 §17.2 and §17.3.1 protect the two
  reserved bits of byte 0 with header protection and make a non-zero value a
  connection error of type PROTOCOL_VIOLATION, checkable only after both
  header protection and packet protection come off, because discarding the
  packet after header protection alone opens an attack
  (`rfc9000.txt:5508-5510`, `rfc9000.txt:5053-5056`). A successful
  `ch_quic_open` leaves the unprotected header in `pkt`, so colibri reads
  byte 0 there and raises that error itself. chapulin does not read those
  bits and reports nothing about them.
- **No packet number spaces, no send-side packet numbers and no ACKs.** colibri
  chooses what it sends and tracks three spaces (RFC 9000 §12.5, §17.1).
  chapulin keeps one number for each space, the next one a seal may take, and
  refuses a seal under a lower number, because a number sealed twice under one
  key repeats a nonce (docs/decisions.md 316, INV-94).
  chapulin recovers a received packet number inside `ch_quic_open` only
  because RFC 9001 §9.5 requires that recovery to happen without a timing side
  channel alongside the two unprotect steps (`rfc9001.txt:2110-2112`).
- **No CRYPTO frame parsing.** colibri decodes frames and orders bytes by
  offset (RFC 9000 §19.6).
- **No streams.** RFC 9000 §2 through §4 are colibri's.
- **No transport parameter encoding, decoding or checking.** The extension body
  is opaque to TLS (RFC 9001 §8.2), and the checks RFC 9000 §7.3 requires
  compare parameters against connection IDs the TLS stack never sees.
- **No 0-RTT.** Entry 2 stands, and QUIC does not use TLS early data anyway
  (RFC 9001 §4.6.1).
- **No key update policy.** chapulin derives with `quic ku`, holds the key
  sets, and reports through `ch_quic_open`'s `key_set` which set opened a
  packet. When to initiate under §6.1's two MUST NOTs is colibri's; the bit
  it writes is `ch_quic_key_phase`'s answer. Retention is split rather than
  handed over, because the keys are here and the timer is there: `ch_quic_key_update` moves the
  current receive set to previous and holds it, which is the §6.1 MUST
  (`rfc9001.txt:1637-1638`), and colibri ends the retention period §6.5
  leaves to the endpoint by calling `ch_quic_drop_previous_keys`. A
  peer-initiated update is split the same way: `ch_quic_open` detects it as
  `CH_QUIC_KEY_NEXT`, and colibri calls `ch_quic_key_update` before it seals
  the ACK (§6.2).
- **No key discard schedule.** RFC 9001 §4.9.1 makes a client discard Initial
  keys when it first sends a Handshake packet (`rfc9001.txt:942-946`), and
  §4.9.2 makes it discard Handshake keys when the handshake is confirmed
  (`rfc9001.txt:953-954`), which at the client is the receipt of a
  HANDSHAKE_DONE frame (§4.1.2, `rfc9001.txt:417-418`). Both events are
  colibri's to see, because chapulin sends no packets and reads no frames.
  The wipe itself is chapulin's, through `ch_quic_discard`. `ch_quic_state`
  reports complete (§4.1.1), never confirmed (§4.1.2).
- **No loss recovery, congestion control or flow control.** RFC 9002 entire,
  and RFC 9000 §4.
- **No connection IDs, address validation, path validation or migration.** RFC
  9000 §5.1, §8, §9.
- **No Retry logic and no version negotiation.** chapulin checks a Retry tag
  when asked (`ch_quic_retry_ok`) and re-derives Initial keys when asked
  (`ch_quic_initial_keys`); whether to accept the Retry, the token, and RFC
  8999 §5 and §6 version negotiation are colibri's. So is RFC 9368's
  version_information: a client learns the negotiated version from a long
  header and calls `ch_quic_switch_version`, and a server's caller answers
  `ch_srv_cfg.choose_version`, and chapulin derives the keys of the version
  named, holds tickets to the version that issued them, and binds a Retry
  token to the original version (`docs/quic_server.md`). RFC 9221
  datagrams are outside the interface.
- **No connection close frame.** chapulin reports the error code and seals
  the one CONNECTION_CLOSE packet per level a failed session has to send
  (`ch_quic_seal_close`); colibri builds the frame (RFC 9001 §4.8).
- **No second transport in one object.** `TRANSPORT` is a build axis, so a QUIC
  object holds no record layer and a TCP object holds no QUIC code.
- **A server role, since 2026-09-20.** `ROLE=server` with `TRANSPORT=quic-nonblocking`
  builds and runs the handshake; `docs/quic_server.md` states what it needs and
  where it first spoke to another implementation.

## What the mode does not check or provide

Read this as part of the profile, not as a list of future work.

- **The fail-closed rule gains an exception, and it is inside this tree.**
  chapulin fails closed: `rec_open` returns -1, the caller treats every -1 as
  fatal (`record.h:102-103`), `handshake_record.c:38-41` raises
  `bad_record_mac`, and entry 21 makes the rule general. QUIC requires the
  opposite for packets. RFC 9001 §5.5 says failure to unprotect a packet does
  not necessarily indicate a protocol error or an attack
  (`rfc9001.txt:1373-1376`), and §6.6 closes only when the integrity limit is
  exceeded. So `ch_quic_open` reports a discard and keeps the session alive.
  The inversion sits here, at exactly one function, and INV-13 is the
  invariant it amends; "What changes in `docs/invariants.md`" holds the
  replacement text, without which entry 21 is weakened without anyone
  noticing.
- **The integrity limit is one count for the connection, and it is
  chapulin's.** RFC 9001 §6.6 counts received packets that fail
  authentication within the connection, across all keys, and makes the
  endpoint close with AEAD_LIMIT_REACHED and process no more packets once
  that count exceeds the limit of the AEAD in use (`rfc9001.txt:1823-1827`).
  The AEAD in use is the one TLS negotiated. ChaCha20-Poly1305's integrity
  limit is 2^36 invalid packets and AES-GCM's is 2^52
  (`rfc9001.txt:1829-1831`), and the count stops the session at 2^36
  under every suite, the stricter of the two (`docs/decisions.md` entry
  58). So `ch_quic` holds one `open_failures`
  counter, not one per key set, and every failed `ch_quic_open` raises it at
  every level, Initial included. The call that carries the count past 2^36
  returns `CH_QUIC_AEAD_LIMIT` and makes the session dead, so no later call
  processes a packet; colibri sends the CONNECTION_CLOSE with
  AEAD_LIMIT_REACHED.
- **The confidentiality limit is per key set, and the AES-GCM key sets pay
  it.** RFC 9001 §6.6 makes an endpoint count the packets it encrypts under
  each set of keys. For AEAD_AES_128_GCM and AEAD_AES_256_GCM the
  confidentiality limit is 2^23 encrypted packets; for
  AEAD_CHACHA20_POLY1305 it exceeds the packet number space and is
  disregarded (`rfc9001.txt:1812-1815`). So the count is pending under the
  Initial keys, and under each Handshake and 1-RTT key set of an AES-GCM
  suite (`docs/decisions.md` entry 58): `initial_sealed` counts what
  `ch_quic_seal` seals at the Initial level, `quic_keys.sealed` counts what
  one Handshake or 1-RTT set seals, and each call refuses the 2^23rd under
  its set. A 1-RTT key update writes a new set whose count starts at zero,
  and initiating it before the limit is colibri's
  (`rfc9001.txt:1803-1805`). Two details make this client stricter than the
  RFC and never weaker: §6.6 stops an endpoint once the count exceeds the
  limit (`rfc9001.txt:1800-1802`), so refusing the 2^23rd refuses one legal
  packet, and `ch_quic_initial_keys` does not reset `initial_sealed` when a
  Retry produces a new set of Initial keys, so one running count covers both
  sets. The close is colibri's.
- **A 1-RTT packet before the handshake completes is refused here.** RFC 9001
  §5.7 forbids a client from processing an incoming 1-RTT protected packet
  before the TLS handshake is complete (`rfc9001.txt:1484-1486`), and this
  design opens the window that rule is about: the Finished step installs the
  1-RTT key set and fires `on_level_ready` twice, and `t.state` becomes
  `CH_ST_CONNECTED` only later, when `ch_quic_crypto_out` hands the Finished
  to the caller. Between those two moments colibri holds a read key it may
  not use yet. So `ch_quic_open` at `CH_LEVEL_APPLICATION` returns
  `CH_EINVAL` and changes nothing while `t.state` is below
  `CH_ST_CONNECTED`, and colibri buffers the packet and delivers it again
  after `ch_quic_state` reports complete.
- **A packet without a complete sample is discarded here.** RFC 9001 §5.4.2
  makes an endpoint discard packets that are not long enough to contain a
  complete sample. `ch_quic_open` enforces it: a packet shorter than
  `pn_off + 4 + 16` bytes is a discard before any key is touched. The bounds
  table carries the row.
- **The peer-initiated key update and its error are split.** RFC 9001 §6.2
  makes the response to a peer's key update mandatory: a packet that opens
  under the next keys means the peer updated, and the endpoint MUST update
  its send keys before it sends an acknowledgment (`rfc9001.txt:1654-1656`).
  `ch_quic_open` reports the `CH_QUIC_KEY_NEXT` result; colibri calls
  `ch_quic_key_update` before it seals the ACK. §6.4 makes it a connection
  error of type KEY_UPDATE_ERROR when a packet opens under old keys after
  newer keys were used for packets with lower packet numbers. chapulin
  reports the key set and the recovered packet number; colibri, which holds
  the packet numbers, raises the error.
- **A post-handshake CertificateRequest has a different error code.** RFC
  9001 §4.4 makes a client treat one as a connection error of type
  PROTOCOL_VIOLATION (0x0a). `handshake_post.c:271-276` answers every unknown
  post-handshake type with `CH_EPROTO` and a TLS alert today. Under
  `TRANSPORT=quic-nonblocking` the driver refuses the message the same way, so chapulin
  detects it; the code on the wire is the transport's PROTOCOL_VIOLATION, not
  0x0100 plus the alert, so colibri reads `ch_quic_error_code`, which returns
  0x0a for this refusal and 0x0100 plus the alert description for the
  failures that are not on its list.
- **Unconsumed bytes at a lower level are refused here.** RFC 9001 §4.1.3
  makes it a connection error of type PROTOCOL_VIOLATION when keys for a
  higher level arrive and TLS has not consumed data from a previous level
  (`rfc9001.txt:491-493`). That is a different rule from the one about data
  at a level this client has already left (`rfc9001.txt:482-486`), and
  "Suspending the driver" states both beside each other. chapulin holds the
  reassembly buffer, so `ch_quic_crypto_in` enforces this one in two places:
  a delivery at a level above `rx_level` while `pt_off != pt_len` fails with
  `CH_EPROTO`, and a step that moved `rx_level` and left a byte in `cfg.buf`
  fails with `CH_EPROTO` in the same call. The same delivery with
  `pt_off == pt_len` is `CH_EINVAL` instead, because no bytes went
  unconsumed and the caller may deliver them again once the keys are
  installed. `ch_quic_error_code` reports 0x0a for both failures, unless
  the first byte left over opens a KeyUpdate: RFC 9001 §6 makes a KeyUpdate
  0x010a wherever it arrives (`rfc9001.txt:1565-1568`), so
  `quic_refuse_unread` reports that code instead.
- **The server's transport parameters reach the caller before this client has
  authenticated the server.** `on_transport_params` fires from the
  EncryptedExtensions step, which in pin and webpki modes runs before
  CertificateVerify. RFC 9001 §8.2 says the value of transport parameters is
  not authenticated until the handshake completes, so any use of them cannot
  depend on their authenticity (`rfc9001.txt:1940-1942`). chapulin hands the
  bytes over and checks nothing about them; colibri waits for
  `ch_quic_state` to report complete before it acts on anything whose safety
  rests on them.
- **No connection ID checks.** RFC 9000 §7.3 requires matching
  `initial_source_connection_id`, `original_destination_connection_id` and
  `retry_source_connection_id` against connection IDs on the wire. chapulin
  sees the Destination Connection ID colibri hands to `ch_quic_initial_keys`
  and nothing else.
- **ALPN was in one mode.** 545bf5d added ALPN under `TRUST=webpki`
  (`handshake_message.c:5-27` at `3432a5d`, `handshake_parser.c:275-294` at `3432a5d`); the device
  TCP builds still send none, which is what `examples/server/README.md:35` describes.
  RFC 9001 §8.1 makes ALPN mandatory for QUIC, so a device QUIC build now
  carries both halves outside `CH_TRUST_WEBPKI`, `write_alpn` in
  `handshake_message.c` and `parse_alpn` in `handshake_parser_ee.c`, and
  closes with `no_application_protocol` when the server selects none.
- **No ticket reuse rule.** RFC 9001 §4.5 says clients SHOULD NOT reuse
  tickets, which is a SHOULD, and nothing in `handshake_post.c` holds it.
  Reuse is the caller's choice, as it is over TLS. §4.6.1's `early_data`
  rule is a client MUST and does not sit here: the `HSQ_STEP_COMPLETE` row
  in "Suspending the driver" states where the QUIC arm of `handle_ticket`
  enforces it. RFC 9369 §5's version rule does sit here: `handle_ticket`
  writes the connection's negotiated version into `ch_ticket.quic_version`,
  and `ch_quic_init` refuses a resuming configuration whose ticket's
  `quic_version` is not its `quic_original_version`
  (`rfc9369.txt:268-271`). A client that stores a ticket starts the
  resuming connection in the ticket's version (`docs/decisions.md` 79).
- **No change to the trust mode.** A QUIC build is still a raw mode, a CA mode or
  `webpki`, and `docs/webpki.md`'s own "What the mode does not check" list —
  no revocation, no Certificate Transparency, no name constraints — applies
  unchanged. A `webpki` QUIC client takes SPKI pins as a TCP one does, pins
  alone, anchors alone or both, with tickets bound to the pins
  (`docs/decisions.md` entry 64).
- **Nothing in the repository proves anything about a live QUIC endpoint.**
  `test/e2e.sh` runs against `openssl s_server`, which does not speak QUIC, so
  a QUIC end-to-end test needs a server this tree does not have. Every existing
  suite stays hermetic.
- **Nothing about QUIC is proved yet.** The 83 launch lines in `proof/run.sh`,
  the 30 modules in `spec/lean/Spec/` and the 89 files in `test/violations/` cover
  the TCP transports. "Verification pending" lists what the mode needs, and what a mode
  needs and does not have.

## Verification pending

The tree's rules decide this section; QUIC adds nothing to it. A crypto or
protocol change touches the code, its Lean spec and the tests in one commit
(`CLAUDE.md`), and `make check-slow` must pass before the change is done.

**CBMC.** `tools/proof-cover.py` fails a shipped source that no `full` harness
compiles and no `AUDITED` entry lists, so every new `.c` needs a harness.
Against 83 launch lines and 86 harness files at `3432a5d`:

- New: one per new source, by the names in "The new sources, by name":
  `quic_keys.c`, `quic_packet.c`, `quic_initial.c`, `quic_retry.c`,
  `quic_step.c` and `quic.c`, plus `aes.c` and `gcm.c`, all
  landed. `handshake_flight.c` is the exception and needs no harness of its
  own: `handshake_psk`, `handshake_pin` and `hybrid_secret` compile it, which
  is what `tools/proof-cover.py` asks for. The QUIC arm of
  `handshake_record.c` and `quic_config.c` in a raw build are compiled into
  `quic_driver` rather than a harness of their own; `quic_config_webpki` proves
  the `TRUST=webpki` arm, with `webpki_cfg.c` real. The transport parameters add
  no source: `handshake_message.c` writes them and `handshake_parser_ee.c` reads
  them. `gcm` split the way `aead` did — five harness files, three
  launch lines, because two formulas returned no verdict.
- Moved: `aead`, `aead_overlap` and `aead_forge` (`proof/run.sh:375-377`) for
  the AAD bound; `eeparse`, `eeparse_webpki` and `eeparse_alpn`
  (`proof/run.sh:495`, `:531`, `:548`) for the parser's alert contract and
  message bound; `handshake_psk` and `handshake_pin` (`proof/run.sh:454-455`),
  which keep their harness shape and gain `handshake_flight.c` on the line; and
`hybrid_secret` (`proof/run.sh:909`), which includes `handshake_flight.c` in
place of `handshake.c`.
  `proof/run.sh:410-416` records what those two cost after the ClientHello
  stub's fill became a constant `cap` rather than a symbolic `n`
  (`proof/handshake_harness.c:170-179`); the `fill_nondet.0:618` bound stays
  on both lines. A source that moves between objects re-opens that
  measurement.
- Retired: none. `handshake_record` (`proof/run.sh:1734`), `handshake_post`
  (`:895`) and `io` (`:789`) each prove an arm a TCP build still compiles,
  so all three keep their subjects. "Suspending the driver" says why.

Every one of those lines, new or moved, must be measured with
`/usr/bin/time -v` under `run.sh`'s exact flags before it is committed
(`docs/proofs.md`). A launch line whose formula has not been seen to converge
proves nothing.

**Lean.** `spec/lean/Spec/Record.lean` models the TLS record layer and its
`nextSecret` is `traffic upd`; it says nothing about QUIC and does not move. A
QUIC mode needs its own modules — the key labels of §5.1 and §6.1, the §5.3
seal and open, the §5.4 mask, and AES and GHASH for INV-26 — and an
amendment to `HandshakeParser.lean` for `quic_transport_parameters` (it models
the ALPN reply already), against the 30 modules the spec held at `3432a5d`. Each new
module needs rows in `test/diff_test.c`, whose input domain stays inside what
the C and the spec agree on.

**Tests.** RFC 9001 Appendix A.1 through A.5 are exact vectors, and so are RFC
9369's for QUIC version 2 (`test/quic_version2_tests.h`, over the values
`test/quic_v2_vectors.h` copies from `docs/rfcs/rfc9369.txt`). They live
in `test/quic_vectors.c`, which builds `bin/quic_test` under
`-DCH_TRANSPORT_QUIC_NONBLOCKING` over the mode's sources and the primitives they call.
That line grows with the sections: it carries `hkdf.c sha256.c ct.c` for the
AES ones today, and a lane adds its own source when it adds its section.
`test/quic_vectors.c` compiles `aes.c` rather than linking it, because
FIPS 197's vectors fix the key and INV-26 keeps the two constructors the only
public way to write an `aes_public_key`; compiling the source in also gives the
test `aes_public_key.h`'s body of that type, which no library source outside the
three INV-26 admits can see. So that source stays off the link line. That is
the shape `bin/sha3_test` (`Makefile`) and `bin/mlkem_test`
(`Makefile`) already use for a mode's own sources, and `check` builds
and runs it beside the other test binaries. The Wycheproof AES-GCM suite runs
there too. `test/unit_test.c` gains nothing: it includes `tls.h` and calls
`rec_seal` (`test/unit_test.c:23`, `:286-316`), which a `-DCH_TRANSPORT_QUIC_NONBLOCKING`
build does not compile. A.1's Initial keys and the header protection masks
A.2 and A.3 print guard `aes.c` today, beside FIPS 197's own block
vectors; the rest of A.2, A.3 and A.4 waits for the sources that seal and open
a packet. Wycheproof gains one suite. The sequence
enumerations and the violation files follow the rule every other mode follows:
a mutation experiment that finds an unguarded rule lands a `.violation` file,
never a new lint.

**Fuzz.** `fuzz/` holds eight libFuzzer targets over the attacker-facing
parsers, and the nightly runs them at `FUZZ_TIME=295` inside a 45-minute cap
(`.github/workflows/nightly.yml:557`, `:576`), which `lint-fuzz-budget` holds
as targets times seconds under that cap (`Makefile`). The mode adds
one target, `fuzz/fuzz_quic.c`, over `ch_quic_crypto_in` and the QUIC arm of
`handshake_record.c`, which is where a peer's bytes arrive. Nine targets do
not fit at 295 s, so the same commit lowers `FUZZ_TIME` to 260, which reads 39
minutes, the trade the comment at `.github/workflows/nightly.yml:567-575`
already records for the sixth, seventh and eighth targets. `ch_quic_open`
takes no target of its own: its input is one packet under a key a fuzzer would
have to forge, and `quic_packet_harness.c` proves that path over unconstrained
input instead.

**Gates that read a build axis by name.** `LIB_VARIANT` (`Makefile`),
`PUBLIC` and `lib-check` (`Makefile`),
`lint-trust-separation`, `lint-stack`, `lint-matrix`, `lint-impact` with
`docs/impact.md`, `lint-proof-cover`, `lint-codegen-partition`,
`lint-wide-multiply`, `lint-runtime-symbols` with an `RV_ALLOWED` decision for
each new gated source, `make cxx-check` with `chapulin.hpp` and `test/hpp_test.cpp`,
`test/violations.py`'s `FAST_TARGETS` (`test/violations.py:326-345`) with
`"quic_driver_test"` and `"test/lint-invariants.sh"` and `test-invariants-fast`
(`Makefile`) with `bin/quic_driver_test`, `bench/sram.sh`, and `make
coverage` (`Makefile`), whose object sets are written by hand per
mode: the mode adds a `TRANSPORT=quic-nonblocking` pass beside the `TRUST=webpki` one in
the `coverage` recipe, over `bin/quic_test` and `bin/quic_driver_test`, and
`COVERAGE_FLOOR` (`Makefile`) moves in the same diff by the ratchet rule
stated there. That pass is the one check here that still waits: the mode is
implemented and `bin/quic_driver_test` runs in `check`, so "What is still
open" carries it and the comment above `COVERAGE_FLOOR` names what the
commit that adds it does. `test/spec_coverage.py`'s `SRCS` list holds the
quic sources, which read as rows saying "not built" because its C coverage
build runs `test/diff_test.c` alone, and "What is still open" carries the
run that builds `test/diff_quic_test.c` there. Its op count needs no edit:
it reads every test main that includes `test/diff_driver.h`, and each header
that main includes, so `test/diff_quic.h`'s ops count as driven. Every
one of those needs a row or a run for the new axis, which is work that is done
with the first line of code and not after it, and a gate that waits says so in
"What is still open" rather than staying silent. `test/e2e.sh` is the exception:
it stays a TCP suite, for the reason "What the mode does not check or provide"
gives, and "What is still open" holds the choice. The `FAST_TARGETS` pair is
the one whose absence is silent: a `catches` value outside that set runs in the
slow tier (`test/violations.py:468-471`), and `check-slow` runs
`test-invariants-fast` alone (`Makefile`), so without both names every
mutant this record plans runs in the nightly and not in `make check-slow`.

`cxx-check` is the one that cannot be answered with a row. It runs inside `make
check`, once per trust mode (`Makefile:753` at `3432a5d`, `:764`, `:767`), and links
`test/hpp_test.cpp` against the packaged object (`Makefile`).
`chapulin.hpp` calls `ch_close`, `ch_connect`, `ch_write` and `ch_read`
(`chapulin.hpp:513`, `:520`, `:525`, `:535`), and a `TRANSPORT=quic-nonblocking` object
exports none of the four, so `make check TRANSPORT=quic-nonblocking` failed at the link
until the wrapper had a QUIC arm. The
decision is to give the wrapper a QUIC arm rather than to skip the gate:
`chapulin.hpp` puts today's `Session` class under `#ifndef CH_TRANSPORT_QUIC_NONBLOCKING`
and adds a `Quic` class under `#ifdef CH_TRANSPORT_QUIC_NONBLOCKING` that forwards the
eighteen entries and adds only the RAII cleanup, byte views and typed results
`CLAUDE.md:497-502` allows it; `test/hpp_test.cpp` gains a QUIC part; and
`check` gains a fourth `cxx-check` invocation with `TRANSPORT=quic-nonblocking`. `Config`
(`chapulin.hpp:202-455`) forks with `Session`, because it builds `ch_cfg` and
carries the `Io` callbacks (`chapulin.hpp:116`) a QUIC build has no use for, and
the two new callbacks and `ch_cfg.transport_params` surface there. Skipping the
gate under one axis would leave the largest API surface in the tree with no C++
check, which is the one thing that sentence exists to prevent. It has landed:
`chapulin.hpp` holds `Quic` under the `#else` of that `#ifndef`, and `check`
runs `cxx-check` against a QUIC object in two library builds,
`check-lib-quic` and `check-lib-quic-raw-aes-runtime`.

## What is still open

The mode, its owner split and the AES exception are decided. These are not:

- the `BRANCH_CEILING` entries for `quic_keys.c` and `quic_packet.c`. The
  table above needs 16, across 8 compiler and architecture specs, and neither
  file joins `BRANCH_SRCS` while it is a stub: a count measured against an
  empty body records nothing and falls the day the code lands. Both join that
  list, with their numbers measured under each spec, in the commit that
  implements them. `WIDEMUL_CEILING` already holds both at 0, and
  `WIDEMUL_DEFINES` gives them the transport define the shared gate lines do
  not pass;
- the CBMC harnesses the mode needs: every source has one now, by the table
  above, and `proof/run.sh` names what each launch line costs. `gcm` and
  `gcm_forge` still carry no launch line, because neither formula has
  returned a verdict;

- `CH_QUIC_MIN_RXBUF`: its formula, measured against the largest single
  handshake message of each term — the trust term's Certificate, the
  key-exchange term's hybrid ServerHello (`cfg.h:162`) and the server's
  transport-parameters body;
- `sizeof(quic_keys)` and the struct size that follows from it. The count of
  1-RTT receive key sets is not open: RFC 9001 §6.3 makes two a floor
  (`rfc9001.txt:1711-1712`), the only choice was between two and three, and
  this record takes three so §6.5 can open a delayed packet from the
  previous phase. That choice fixes `ch_quic_open`'s selection rule and its
  `current_phase_lowest_pn` argument;
- the exact `ch_quic_open` signature beyond the arguments named above:
  `largest_pn` is the caller's largest successfully processed packet number
  in that space (RFC 9000 Appendix A.3, `rfc9000.txt:8350-8351`),
  `current_phase_lowest_pn` is the lowest it has processed under the current
  key phase, the outputs are `key_set`, `pn` and `pt_len`, and what else
  colibri's packet number reconstruction needs is open;
- the `handshake_psk` and `handshake_pin` cost after the driver becomes
  resumable, which only a run can answer;
- the `make coverage` target. The recipe builds its object sets by hand, one per
  PIN over `$(SRCS)` and one over the webpki sources, and neither names a QUIC
  source, so the QUIC sources contribute nothing to `COVERAGE_FLOOR`. The
  QUIC pass lands in the shape of the webpki pass, with `bin/quic_test` and
  `bin/quic_driver_test` in its run list, and that commit moves the floor to
  CI's re-measured reading. The comment above `COVERAGE_FLOOR` carries the
  same debt;
- the `spec-coverage` target. `test/spec_coverage.py` measures C coverage over
  a build of `test/diff_test.c` alone, so the quic sources, `aes.c` and
  `gcm.c` read "not built" although `bin/diff_quic` compares four of them
  against the spec. The fix builds and runs `test/diff_quic_test.c` there
  too, and the comment above the script's `SRCS` list carries the same
  debt;
- the end-to-end tests. `test/e2e.sh` runs against `openssl s_server`, which
  speaks no QUIC, so this suite has no QUIC test. The mode's first interop
  evidence came from outside the tree: on 2026-09-23 colibri's
  `tools/quic_aioquic.sh` ran colibri's endpoint over a `ROLE=both` object
  at 9c903d8 against aioquic 1.3.0, as client and as server, and moved
  three files each way. A test here would repeat that on every
  `make check-slow`. The three candidates are an OpenSSL 3.5 QUIC
  server, a Go `quic-go` echo server beside the Go echo server the suite
  already starts, and no test at all, which leaves `make check-slow` green on
  a transport nothing has ever spoken to. The commit that landed `quic.[ch]`
  named none: `bin/quic_driver_test` drives the driver to the Handshake level
  with a ServerHello the test builds itself, and every message after that
  one is encrypted under keys only a server holds, so the record still
  claims no interop.

## What changes in `CLAUDE.md`

A `TRANSPORT=quic-nonblocking` build falsifies ten sentences in `CLAUDE.md` at `3432a5d`.
The AES sentence and the file-pair chain are in the appendix. Each row names
the sentence, its replacement, the commit that was to apply it, and where the
row stands against `CLAUDE.md` at `c754665`. Every one of those commits has
landed, and none changed `CLAUDE.md` as planned. One sentence changed in other
words, two need no change, six landed on 2026-09-30 in the wording the
replacement column holds, after `CLAUDE.md`'s owner approved it, and one is
proposed and not landed.

| sentence | replacement | commit | status at `c754665` |
| --- | --- | --- | --- |
| `CLAUDE.md:103-104` at `3432a5d`, "AES never enters this codebase precisely to avoid tables" | the appendix text | the first AES source, `aes.[ch]` | landed in other words: `CLAUDE.md:232-334` at `c754665` admits AES for two purposes, QUIC's public keys and the traffic keys of a `SUITE=aesgcm` build |
| `CLAUDE.md:10-11` at `3432a5d`, "Zero heap. No malloc anywhere, ever — one static `ch_tls` session struct plus a caller-provided record buffer is the entire working set." | "Zero heap. No malloc anywhere, ever — one static session struct, `ch_tls`, `ch_tcp` or `ch_quic` by `TRANSPORT`, plus one caller-provided buffer is the entire working set; `RAND=drbg` adds `drbg.c`'s generator state." | `quic.[ch]` | landed on 2026-09-30 in this wording. Before it, `CLAUDE.md:12-13` at `c754665` still names `ch_tls` and a record buffer alone |
| `CLAUDE.md:140-141` at `3432a5d`, "All parsing goes through the bounds-checked `rbuf` reader and all output bytes through the `wbuf` writer; no raw buffer arithmetic outside them." | the same sentence, then: "QUIC header protection is an exception: `quic_packet.c` XORs the mask into the packet in place (RFC 9001 §5.4.1), after a length check covers every byte it touches." | `quic_packet.[ch]` | proposed, not landed: `CLAUDE.md:370-371` at `c754665` admits no exception. The planned text called header protection the one exception, which is false: `record.c` writes the record header by index and `io.c` reads it the same way |
| `CLAUDE.md:249-254` at `3432a5d`, "`chapulin.hpp` is an optional, header-only C++ wrapper ... `make cxx-check` compiles it against the packaged library object as part of check." | the same sentence, then: "A `TRANSPORT=quic-nonblocking` object exports the `ch_quic_` entries and none of the four TLS calls, so the wrapper forks with the object: `Session` sits under `#ifndef CH_TRANSPORT_QUIC_NONBLOCKING` and `Quic` under `#ifdef CH_TRANSPORT_QUIC_NONBLOCKING`, forwarding the QUIC entries and adding no logic either. `cxx-check` runs on both transports." | `quic.[ch]` | no longer needed: `CLAUDE.md:497-502` at `c754665` names no transport and holds for each. `chapulin.hpp` holds `Session` under `#ifndef CH_TRANSPORT_QUIC_NONBLOCKING` and `Quic` under its `#else`, and `check-lib-quic` runs `cxx-check` against a QUIC object |
| `CLAUDE.md:144-145` at `3432a5d`, "Operational errors (bad peer input, short buffers, I/O failure) return `ch_err` codes and fail closed — alert, wipe keys, dead session." | the same sentence, then: "INV-13 lists the results that are not errors in this sense: refusals on entry, calls the session cannot take, and the non-blocking transports' `CH_ECAP`, `CH_QUIC_DISCARD` and `CH_TCP_AGAIN`." | `quic_packet.[ch]` for the first, `quic.[ch]` for the second | landed on 2026-09-30 in this wording. Before it, `CLAUDE.md:374-376` at `c754665` names none. The planned "two stated exceptions and no others" is false: `ch_quic_crypto_out`'s `CH_ECAP` also leaves a QUIC session live |
| `CLAUDE.md:148-150` at `3432a5d`, "Record size discipline: the client always sends `record_size_limit` (RFC 8449) sized to the caller's buffer. A peer record over the limit is a protocol error, not a resize." | "a TCP client always sends" in place of "the client always sends", then: "A QUIC build sends none (RFC 9001 §4.1.3): `cfg.buf_len` bounds one handshake message, and a longer one fails the session." | the `handshake_record.[ch]` QUIC arm | landed on 2026-09-30 in this wording. Before it, `CLAUDE.md:379-384` at `c754665` says a QUIC build refuses `TX_RECORD`, and still says the client always sends `record_size_limit` |
| `CLAUDE.md:151-152` at `3432a5d`, "RFC MUSTs we keep even though this is minimal: HelloRetryRequest handling, KeyUpdate receipt, ..." | the same bullet, then: "Over QUIC both roles refuse a TLS KeyUpdate as a connection error and update packet keys instead (RFC 9001 §6), and a server sends no change_cipher_spec (§8.4)." | `quic.[ch]` | landed on 2026-09-30 in this wording. Before it, `CLAUDE.md:385-395` at `c754665` lists KeyUpdate receipt for both roles and the server's change_cipher_spec |
| `CLAUDE.md:53-86` at `3432a5d`, the file-pair chain, which names every library file and none of the nine new pairs, and ends "Firmware takes everything below `tls.[ch]` as-is and supplies I/O callbacks and `ch_rand_bytes`" (`CLAUDE.md:79-80` at `3432a5d`) | one sentence after "Firmware takes everything below `tls.[ch]` as-is and supplies I/O callbacks and `ch_rand_bytes`": "A QUIC object compiles `quic.[ch]` and the other `quic_*` sources in place of `io`, `record`, `session`, `handshake`, `tls` and `tls_write`, and its firmware supplies `ch_rand_bytes` and no I/O callbacks." It takes the place of the appendix's chain, which no longer matches the tree | each pair's own commit adds its entry, and the last one lands the whole chain | landed on 2026-09-30 in this wording. Before it, the chain at `CLAUDE.md:100-163` at `c754665` carries `aes.[ch]` and `gcm.[ch]` but no QUIC transport pair, and ends at `tls.[ch]` |
| `CLAUDE.md:215-221` at `3432a5d`, "Every change passes `make check` ... and `make check-slow` (proofs, e2e against a real TLS 1.3 server, ...)" | the same sentence, then: "The `TRANSPORT` axis does not multiply those runs. `make check` and `make check-slow` build the `TRANSPORT=tcp-blocking` binaries and add one `cxx-check TRANSPORT=quic-nonblocking` build, one `bin/quic_test` run and one `bin/quic_driver_test` run. The QUIC object has no e2e test until a QUIC server joins the suite, because `test/e2e.sh` runs `openssl s_server`, which speaks no QUIC; \"What is still open\" names that choice." | `quic.[ch]` | no longer needed: `CLAUDE.md:459-469` at `c754665` names no transport and stays true. `check` runs `bin/quic_test`, `bin/quic_driver_test` and the QUIC loop tests (`CHECK_RUN_BINS`), and "What is still open" names the QUIC e2e test the suite lacks |
| `CLAUDE.md:46-52` at `3432a5d`, "TRUST=webpki keeps that rule ... and breaks it twice ... offers the list of ALPN protocols the caller configured" | a sentence after "the server takes it or the handshake fails closed": "A QUIC client breaks that rule in every trust mode: RFC 9001 §8.1 requires ALPN, so it offers the caller's list and closes with no_application_protocol when the server selects none." | the commit that moves `write_alpn` and `parse_alpn` out of `CH_TRUST_WEBPKI` | landed on 2026-09-30 in this wording. Before it, `write_alpn` and `parse_alpn` sit under a guard that names `CH_TRUST_WEBPKI` or `CH_TRANSPORT_QUIC_NONBLOCKING`, but `CLAUDE.md:60-61` at `c754665` still says a client offers exactly one of everything within a mode |

## What changes in `docs/invariants.md`

A `TRANSPORT=quic-nonblocking` build falsifies four numbered invariants and adds two. The
file stopped at INV-27 when this was written (`docs/invariants.md:279` at `e7cc18a`) and
now runs to INV-39. Each row names the entry, what replaces it, the commit that
was to apply it, and where the row stands against `docs/invariants.md` at
`c754665`. Every one of those commits has landed. Two more entries take a
sentence rather than a row: INV-14's claim listed the refusals
(`docs/invariants.md:462-468` at `e7cc18a`) and INV-18's claim said all state lives in
`ch_tls`, and a QUIC build adds refusals to the first and holds its state in
`ch_quic`. Both now name the transport: INV-14 lists `ch_quic_init`'s
refusals, and INV-18 names `ch_tcp` and `ch_quic` beside `ch_tls`, as INV-2
does through it.

| entry | replacement | commit | status at `c754665` |
| --- | --- | --- | --- |
| INV-1, "one sealing path" (`docs/invariants.md:36-46` at `e7cc18a`). Its claim is "Record protection is the only path that seals or opens bytes", its mechanism "only `record.c` calls them", and `inv-1-seal-only-in-record` implements it with `paths: exclude: [test, proof, fuzz, spec, bench, bin, examples, record.c, aead.c]` (`.semgrep/invariants.yml:99-110` at `e7cc18a`). A QUIC build calls `aead_seal` and `aead_open` from `quic_packet.c`, so the claim is false and the rule fails on the first line of code | the claim becomes "Record protection is the only path that seals or opens bytes under `TRANSPORT=tcp-blocking`, and packet protection is the only one under `TRANSPORT=quic-nonblocking`"; the mechanism names `record.c` as the TLS caller and `quic_packet.c` as the QUIC one, and adds that `quic_initial.c` and `quic_retry.c` seal and open with `gcm_seal` and `gcm_open`, which INV-26 governs and this rule does not match; the check names the amended `inv-1-seal-only-in-record`, whose exclude list becomes `[test, proof, fuzz, spec, bench, bin, examples, record.c, aead.c, quic_packet.c]` | `quic_packet.[ch]` | landed in other words: INV-1 names `quic_packet.c` and `srv_ticket.c` as callers beside `record.c`, and `inv-1-seal-only-in-record` excludes both |
| INV-13, "no resumable errors" (`docs/invariants.md:448-458` at `e7cc18a`). Its claim is "Every error kills the session: alert, wipe, dead. There is no error a caller can retry past", its mechanism "`tlsi_fail` is the single funnel", and its check the 466k-sequence run | the claim gains "under `TRANSPORT=quic-nonblocking` two errors leave the session live and nothing else does: `ch_quic_open`'s discard of a packet it cannot authenticate (RFC 9001 §5.5), which raises the §6.6 count and changes no key set, because `ch_quic_open` never installs an update and writes `key_set` only on a successful open, and `CH_EINVAL` from a `ch_quic_` entry, which changed nothing and may be called again"; the mechanism names `quic_fail` as the QUIC funnel beside `tlsi_fail`; the check names the QUIC sequence differential in `bin/quic_driver_test`, which asserts that no other return code leaves the session live | `quic.[ch]` for the `CH_EINVAL` half, `quic_packet.[ch]` for the discard | landed in other words: INV-13 counts `CH_QUIC_DISCARD` and `CH_EINVAL` among the results that are not errors, names `quic_fail` beside `tlsi_fail` and `tcp_nonblocking_fail`, and its check names `bin/quic_driver_test`, which runs no sequence differential |
| INV-17, "secrets die at phase boundaries" (`docs/invariants.md:770-780` at `e7cc18a`). Its claim is "every failure path wipes through `tlsi_wipe`" (`:772-773`) and its check "the wipe sits in the single `tlsi_fail` funnel" (`:777`). A QUIC object compiles no `session.c`, so neither function exists in it | the claim and the check name `quic_fail` under `TRANSPORT=quic-nonblocking` beside `tlsi_fail` under `TRANSPORT=tcp-blocking`, and the claim adds that the QUIC driver wipes `hs` at `HSQ_STEP_COMPLETE`, one round trip before the tcp-blocking driver reaches the same wipe at `handshake.c:174` | `quic.[ch]` | landed in other words: INV-17 names `quic_fail` beside `tlsi_wipe` and the write keys a QUIC failure keeps |
| INV-22, "the server's flight arrives in one order" (`docs/invariants.md:732-766` at `e7cc18a`). Its mechanism is "There is no state variable to desynchronize; the order is the call order" (`:746-747`), and its check is `handshake_sequence_test` (`:755`), which links a raw-mode client over the tcp-blocking driver (`:758`). A QUIC build stores `ch_quic.step`, so the mechanism is false there and the check covers no QUIC trace | the mechanism gains: under `TRANSPORT=quic-nonblocking` the order is the stored `ch_quic.step`, `hsq_advance`'s default arm, which answers `unexpected_message` for every value above `HSQ_STEP_COMPLETE`, and the step numbers that copy Lean's `State` constructor for constructor, and under `TRANSPORT=tcp-nonblocking` the stored `ch_tcp.step` and the same default arm in `tcp_nonblocking_step.c`; the check adds the `quic_step` harness, which proves `hsq_advance`'s default arm, and a QUIC sequence run against the same oracle stays pending | `quic_step.[ch]` | proposed, not landed: INV-22 still says "no state variable to desynchronize", which `ch_quic.step` and `ch_tcp.step` falsify, and the QUIC sequence differential the planned check named does not exist |
| INV-26, new: the AES exception. "The AES exception, stated as an invariant" above holds its claim, its mechanism, its check `inv-26-aes-public-keys-only` and its violation | the whole entry, written in the shape INV-20 uses, with its **Check** field reading "Semgrep-tripwire (`inv-26-aes-public-keys-only`)" and its claim naming the `aes_` and `gcm_` prefixes the rule matches, so the claim and the check say the same thing | the first AES source, `aes.[ch]` | landed: INV-26 holds the entry, and its check names `inv-26-aes-public-keys-only` |
| INV-27, new: the partition. Every file in src/ that only a `TRANSPORT=quic-nonblocking` build compiles is named `quic*`, and the Makefile's `QUIC_SHARED` and `QUIC_CONDITIONAL` name the mode's text that is not | the whole entry, written in the shape INV-20 uses, with its **Check** field reading "Semgrep-tripwire grade (`make lint-quic-partition`, `tools/quic-partition.py`)" and three mutants in `test/violations/` measuring it | the interface headers, which landed it | landed |

## What changes in `docs/decisions.md`

A `TRANSPORT=quic-nonblocking` build falsifies five more entries, beside entry 6, which the
appendix replaces whole. Each row names the entry, what replaces it, the commit
that was to apply it, and where the row stands against `docs/decisions.md` at
`c754665`. Every one of those commits has landed. Entry 38 records
the trade and names each conflict; these rows amend the entries it conflicts
with, so a reader holding `docs/decisions.md` alone reads no absolute that a
QUIC build breaks. Entry 6 took the appendix text whole, with a sentence added
for the `SUITE=aesgcm` build.

| entry | replacement | commit | status at `c754665` |
| --- | --- | --- | --- |
| entry 3, "The MUSTs stay despite minimalism" (`docs/decisions.md:17-21`), whose list reads "KeyUpdate both directions" (`:18`) | the entry gains: "KeyUpdate receipt is the TLS message over TCP; a `TRANSPORT=quic-nonblocking` build treats that message as a connection error and takes the packet-level key update of RFC 9001 §6 instead." | `quic.[ch]` | proposed, not landed: entry 3 still lists "KeyUpdate both directions" |
| entry 19, "`record_size_limit` is the receive buffer's size" (`docs/decisions.md`) | the entry gains: "A `TRANSPORT=quic-nonblocking` build sends no `record_size_limit`, because RFC 9001 §4.1.3 removes the record layer. There `cfg.buf_len` bounds one encryption level's reassembled CRYPTO bytes, and `CH_QUIC_MIN_RXBUF` is the floor it must meet." | the `handshake_record.[ch]` QUIC arm | proposed, not landed: entry 19 names no transport |
| entry 21, "Every operational error fails closed" (`docs/decisions.md`) | the entry gains: "INV-13 lists the results that are not errors in this sense: refusals on entry, calls the session cannot take, and the non-blocking transports' `CH_ECAP`, `CH_QUIC_DISCARD` (RFC 9001 §5.5) and `CH_TCP_AGAIN`." | `quic_packet.[ch]` for the first, `quic.[ch]` for the second | proposed, not landed: entry 21 names no exception, and the planned "two stated exceptions and no others" is false, because `ch_quic_crypto_out`'s `CH_ECAP` also leaves a QUIC session live |
| entry 28, "Four exported symbols" (`docs/decisions.md`) | the heading and the first sentence become "**Four exported symbols under `TRANSPORT=tcp-blocking`, fifteen under `TRANSPORT=quic-nonblocking`.** The library packages as one relocatable object; partial linking plus symbol localization does the namespacing. `PUBLIC` is `$(PUBLIC_TRANSPORT) $(PUBLIC_RAND) $(PUBLIC_CA)`, and the transport axis selects the first term rather than adding to it." | `quic.[ch]` | landed in other words: entry 28 now says each axis sets its own list of calls (entries 38, 41 and 43) and entry 56 adds `ch_build` to every object. The planned "fifteen" is stale: a QUIC client object exports twenty-two symbols (*measured* at `c754665`, `make lib-check TRANSPORT=quic-nonblocking TRUST=raw-rsa RAND=extern`) |
| entry 37, "A `TRUST=webpki` caller offers a list of application protocols and the server picks one" (`docs/decisions.md`) | the entry gains: "A `TRANSPORT=quic-nonblocking` build offers the same ALPN list in every trust mode, because RFC 9001 §8.1 requires it, and closes with `no_application_protocol` when no protocol is negotiated." | the commit that moves `write_alpn` and `parse_alpn` out of `CH_TRUST_WEBPKI` | proposed, not landed: the code moved, but entry 37 still says failing the handshake when the server sends no ALPN extension was rejected, and a QUIC build fails it |

## Appendix: replacement text

The first two replacements below are the AES ones, planned for the commit that
landed the first AES source. Both landed: entry 6 reads the second
text whole, with a sentence added for the `SUITE=aesgcm` build, and `CLAUDE.md`
took the first in other words, which "What changes in `CLAUDE.md`" cites. The
third is the file-pair chain, planned for each pair's own commit. It did not
land, and the `CLAUDE.md` table's chain row proposes one sentence in its place.

**`CLAUDE.md`**, replacing the sentence that `CLAUDE.md:103-104` held at `3432a5d` ("ChaCha20/
Poly1305/x25519 are constant time by construction — keep them that way; AES
never enters this codebase precisely to avoid tables."):

> ChaCha20/Poly1305/x25519 are constant time by construction — keep them
> that way. AES is table-driven and exists in one place for one reason: RFC
> 9001 fixes AES-128-GCM for QUIC Initial packets (§5.2), AES-128-ECB for
> their header protection (§5.4.3) and the Retry integrity tag (§5.8), and
> every key those three use is public — derived from a printed salt and a
> connection ID that travels in the clear, or printed in the RFC itself.
> `aes.[ch]` and `gcm.[ch]` take a key type, `aes_public_key`, whose
> body lives in `aes_public_key.h` and which only `quic_initial.c` and
> `quic_retry.c` may build; `ch_quic` stores no key at all. INV-26 states
> the rule, the compiler refuses a key object elsewhere, a Semgrep rule
> holds the calls, `.violation` mutants prove each fires, and both files
> sit in `WIDEMUL_PUBLIC`. No key from the TLS key
> schedule is ever passed to AES, and AES is never a cipher suite.

**`docs/decisions.md` entry 6**, replacing the whole entry (`docs/decisions.md:38-42` at `022711d`):

> 6. **ChaCha20-Poly1305 only as a cipher suite; AES exists for QUIC's
>    public-key packets alone.** Cost: the IoT profile's mandatory AES-CCM
>    suite and AES-only servers. Gain: constant time by construction on any
>    core for every secret this tree holds — no lookup table is ever indexed
>    with a key from the TLS key schedule, so there is no timing claim to
>    defend. The one AES in the tree protects QUIC Initial packets and checks
>    the Retry tag, where RFC 9001 §5 states the keys are public, and entry
>    38 and INV-26 state how the build keeps it there. An AES-CCM build flag
>    is the most likely future concession, and it would not reuse that AES.

**`CLAUDE.md`**, replacing the file-pair chain that `CLAUDE.md:53-86` held at `3432a5d`. Each new
pair sits at the place "The new sources, by name" gives it, and the pairs a
`TRANSPORT=quic-nonblocking` build compiles in place of another are written beside it:

> - One concern per file pair, dependencies pointing down only:
>   `ct.[ch]` (constant-time bytes) ← `sha256.[ch]` + `sha3.[ch]` +
>   `sha512.[ch]`/`sha512_compress.[ch]` (SHA-384 and SHA-512; the
>   TRUST=webpki build packages them, other builds keep them test-only) ←
>   `mlkem.[ch]`/`mlkem_poly.[ch]` (ML-KEM-768; the KEX=pq build packages
>   them with `sha3.[ch]`, other builds keep them test-only) ← `hkdf.[ch]`
>   (HMAC + HKDF + TLS labels) ← `chacha20.[ch]` + `poly1305.[ch]` +
>   `aes.[ch]` with `aes_public_key.h` (the AES-128 forward cipher of FIPS
>   197 and the `aes_public_key` type, TRANSPORT=quic-nonblocking; INV-26 names the three
>   keys it may see) ← `aead.[ch]` (RFC 8439 seal/open) + `gcm.[ch]`
>   (AEAD_AES_128_GCM and GHASH, TRANSPORT=quic-nonblocking) ← `x25519.[ch]` +
>   `p256.[ch]` + `rsa.[ch]`/`rsa_mont.c` (pinned-mode verify) +
>   `p384.[ch]`/`p384_field.[ch]` + `rsa_pkcs1.[ch]` (the chain signatures a
>   public CA writes, TRUST=webpki) ←
>   `pem.[ch]` (RFC 7468 armour and RFC 4648 base64, decode only) +
>   `x509_der.[ch]` (canonical DER, read by both certificate verifiers) +
>   `x509.[ch]` (profiled certificate verify, the CA modes) +
>   `webpki.[ch]` with `webpki_cert.c`, `webpki_ext.c`, `webpki_name.c`,
>   `webpki_sigalg.c`, `webpki_spki.c` and `webpki_time.c` (chain verify
>   against caller-supplied anchors, TRUST=webpki) ←
>   `record.[ch]` (record layer, TRANSPORT=tcp-blocking) or `quic_keys.[ch]` (the
>   RFC 9001 §5.1 labels and the §6.1 key update) + `quic_packet.[ch]`
>   (§5.3 packet protection and §5.4.4 header protection) +
>   `quic_initial.[ch]` (the Initial packets, over `aes.[ch]` and
>   `gcm.[ch]`) + `quic_retry.[ch]` (the §5.8 Retry tag), TRANSPORT=quic-nonblocking ←
>   `handshake_parser.[ch]` (message parsers) ←
>   `handshake_record.[ch]` (record reading and message reassembly under
>   TRANSPORT=tcp-blocking, one level's ordered CRYPTO bytes reassembled into
>   messages under TRANSPORT=quic-nonblocking) ←
>   `handshake_auth.[ch]` (server authentication: the Certificate and
>   CertificateVerify flight, the CA build's revocation epoch, and the
>   webpki build's chain walk and hostname check) ←
>   `handshake_flight.[ch]` (the flight handlers both transports compile) ←
>   `handshake.[ch]` (client state machine, TRANSPORT=tcp-blocking) or
>   `quic_step.[ch]` (one step per whole handshake message,
>   TRANSPORT=quic-nonblocking) ←
>   `handshake_post.[ch]` (NewSessionTicket and KeyUpdate, the messages
>   that arrive after the handshake) ← `tls.[ch]` (public API,
>   TRANSPORT=tcp-blocking) or `quic.[ch]` (public API, TRANSPORT=quic-nonblocking) ← demo/test
>   mains. A `TRANSPORT=quic-nonblocking` build compiles `quic_step`, `quic`,
>   `quic_keys`, `quic_packet`, `quic_initial` and `quic_retry`, with `aes`
>   and `gcm` under the last two, in place of `io`, `record`, `session`,
>   `handshake` and `tls`, and compiles `handshake_flight`,
>   `handshake_record` and `handshake_post` as a `TRANSPORT=tcp-blocking` build does.
>   Firmware takes everything below `tls.[ch]` or `quic.[ch]` as-is,
>   supplies `ch_rand_bytes` in both, and supplies I/O callbacks only under
>   `TRANSPORT=tcp-blocking`, because a QUIC object opens no socket.
>   One pair sits off that chain rather than in it: `x509_ca.[ch]`
>   (provisioning — one PEM certificate to the key bytes
>   `ch_cfg.server_pubkey` takes) reads `pem.[ch]` and `x509.[ch]`, and
>   no library source reads it. A CA-mode build exports its
>   `ch_pubkey_from_pem` as a fifth public call, which firmware calls
>   while provisioning and no session reaches.
