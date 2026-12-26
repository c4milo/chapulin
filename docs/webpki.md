# Web PKI trust mode

`TRUST=webpki` verifies a server's certificate chain against trust anchors the
caller supplies, checks the chain's validity dates against a clock the caller
supplies, and checks the server's hostname against the leaf's
subjectAltName. It exists so a host-side client can reach a public endpoint —
an S3-compatible object store is the case it was built for.

It is the third trust mode, beside the raw modes, which pin the server's own
key, and the CA modes, which pin a CA key the chain must reach. It also takes
SPKI pins, and with them RFC 7250 raw public keys, for a DNS-over-TLS caller
(see "Raw public keys and SPKI pins"). Those two are
the device modes: they read no clock and no names, and this mode does not
change them. A `webpki` object needs a clock, a hostname and a receive buffer
far larger than a device carries, so it is not for a device.

This document states the profile, the bounds and — at the end, in its own
section — what the mode does not check. Read that section before deploying.

`docs/decisions.md` records why the mode exists at all, and the argument it
overturns. Entry 17 used to say public CAs were a non-goal for the whole
client; it now scopes that to the device modes.

## Status

Implemented. The build mode, the configuration below, the ClientHello, the
EncryptedExtensions reply, the ALPN negotiation, the certificate files and
the chain walk in `webpki.c` are all in the tree, and `handshake_auth.c` runs
the walk before it checks CertificateVerify against the leaf key the walk
copied out.
`test/e2e.sh` runs that handshake against a local `openssl s_server` over
a root, intermediate and leaf it mints for the run: the client verifies
the chain, and the four negative tests each fail closed with `CH_EAUTH`.
`test/e2e.sh` checks that return code and does not observe the alert;
`test/webpki_cert_test.c` and `test/webpki_chain_test.c` pin the alerts
`webpki.h`'s table names. No test here opens a network connection, and
the captures under `test/webpki_captures/` are the only bytes in this
tree a public endpoint ever sent.

Numbers marked *measured* come from a capture or a build. Numbers marked
*derived* come from a formula over measured inputs. Nothing here is an
estimate, and no number in this file is a substitute for `bench/sram.sh`.

## What a public chain actually looks like

Every bound below comes from these captures, taken 2026-09-15 and kept
under `test/webpki_captures/`. The point of recording them is that the
mode's caps are answers to measurements rather than round numbers.

| endpoint | entries | `Certificate` body | shape, leaf first |
| --- | --- | --- | --- |
| `s3.amazonaws.com` | 3 | 4419 B | RSA-2048 leaf (2104 B) ← Amazon RSA 2048 M04 ← Amazon Root CA 1, cross-signed by Starfield |
| `storage.googleapis.com` | 3 | 3791 B | P-256 leaf, sha256WithRSA ← WR2, RSA-2048 ← GTS Root R1, RSA-4096 |
| `r2.cloudflarestorage.com` | 3 | 2925 B | P-256 leaf, ecdsa-with-SHA256 ← WE1, P-256, ecdsa-with-SHA384 ← GTS Root R4, P-384 |
| `acme-v02.api.letsencrypt.org` | 4 | 3605 B | P-256 leaf, ecdsa-with-SHA384 ← YE2, P-384 ← Root YE, P-384 ← ISRG Root X2, P-384 |

Four facts follow, and each one drives a decision further down.

1. **The chain's links are signed by different algorithm families.** A P-256
   leaf sits under an RSA-2048 issuer at Google and under a P-384 issuer at
   Let's Encrypt. One object must therefore carry every verifier. This is why
   `CLAUDE.md`'s "never both in one library object" now scopes to raw and ca.
2. **Digest length and curve order disagree.** Let's Encrypt signs a P-256
   leaf with `ecdsa-with-SHA384`. Certificate signatures carry no
   curve-to-hash binding; only CertificateVerify does, in RFC 9846 §4.3.3. So
   ECDSA verification takes the leftmost `min(bitlen(n), bitlen(H))` bits per
   FIPS 186-4 §6.4, and a fixed 32-byte digest parameter cannot express it.
3. **Every chain ends in a certificate the client must not need.** Amazon
   sends its root cross-signed by Starfield; Google sends its roots
   cross-signed by GlobalSign. The walk therefore consults the anchors before
   it reads the next entry, and stops at the first anchor that both names the
   issuer and verifies the signature.
4. **A leaf carries more extensions, and a larger one, than the ca profile
   admits.** The S3 leaf has ten extensions, and its subjectAltName Extension
   TLV is 653 bytes, of which the extnValue is 640. The ca profile caps them
   at eight extensions and a 256-byte Extension TLV.

## Algorithms

Chain signatures, all of which the captures show in use:

| signature | where it appears |
| --- | --- |
| `sha256WithRSAEncryption`, PKCS#1 v1.5 | every AWS link; the GCS leaf and intermediate |
| `sha384WithRSAEncryption`, PKCS#1 v1.5 | issued, though absent from the captures |
| `ecdsa-with-SHA256` | the R2 leaf |
| `ecdsa-with-SHA384` | the Let's Encrypt links, the GTS root links |

Public keys: RSA 2048, 3072 and 4096 bit moduli, and ECDSA P-256 and P-384.
An RSA `publicExponent` must be 65537: `webpki_spki.c` compares its DER
bytes against that one encoding and refuses every other value.
RSA-4096 is not optional — GTS Root R1 is a 4096-bit key, so a client that
refuses one cannot reach Google Cloud Storage.

RSA-PSS does not appear in a public chain and is not admitted for one. It
stays the CertificateVerify algorithm, where RFC 9846 requires it for an RSA
key. PKCS#1 v1.5 is admitted for certificate signatures and refused for
CertificateVerify, which RFC 9846 §4.3.3 forbids: `rsa_pkcs1_*` codepoints
appear in `signature_algorithms` for certificates only.

CertificateVerify carries one scheme, and the leaf key's family decides which:
`rsa_pss_rsae_sha256` for an RSA key, `ecdsa_secp256r1_sha256` for P-256 and
`ecdsa_secp384r1_sha384` for P-384 (RFC 9846 §4.5.2).
`check_certificate_verify` in `handshake_auth.c` refuses every other pairing
with `illegal_parameter`, and verifies the signature that passes under that
family's own verifier. The P-384 scheme is the one place in this client where
the signed content takes SHA-384; the transcript hash inside that content stays
32 bytes, because the cipher suite fixes it. `test/webpki_auth_test.c` drives
the arm over one corpus chain per family with the signatures in
`test/webpki_auth_vectors.h`, `test/e2e.sh` runs the two ECDSA arms against a
local `openssl s_server`, and the `certverify_webpki` CBMC harness proves the
binding and the hash choice over every scheme value and every leaf key family.

SHA-384 needs a SHA-512 core, so `sha512.[ch]` is new. It is packaged only in
a webpki object, the way `sha3.[ch]` is packaged only where ML-KEM is: under
`KEX=pq` and in a webpki object.

### Refused, and why

- **SHA-1 in any signature.** Web PKI retired it in 2017.
- **Moduli below 2048 bits.**
- **An RSA `publicExponent` other than 65537.** Every captured RSA key
  carries 65537, and one admitted encoding keeps the reader a byte compare.
- **P-521, brainpool, and every other curve.** Two curves cover the captures.
- **Ed25519.** No public CA issues it for TLS server authentication.

## Key exchange

Every webpki build offers three groups, which `docs/decisions.md` entries 39,
53 and 63 decide, and the Makefile refuses a `KEX` value beside
`TRUST=webpki`, because it would select nothing. The ClientHello lists
X25519MLKEM768, x25519 and secp256r1 in `supported_groups`, and carries a key
share for the first two in the same order: the 1216-byte hybrid share, then a
32-byte x25519 share that repeats the x25519 half of the hybrid one (RFC 9954
§3.2 permits the reuse). A server selects either of those in one round trip,
and the client wipes the unused ML-KEM seed as soon as the ServerHello selects
x25519. The raw and ca modes keep entry 12's one group per build.

secp256r1, the key exchange RFC 9846 §9.1 makes a MUST, is listed with no
share. A server that holds it and neither of the others, nghttpd 1.52.0 on
OpenSSL 3.0 among them, answers with a HelloRetryRequest that names it, and
the retry hello carries one secp256r1 share, the 65-byte uncompressed point,
in place of the two shares, with a cookie when the retry sent one. The P-256
key pair is drawn only then, and the retry wipes the first hello's x25519 and
ML-KEM key pairs. The ServerHello must select secp256r1, the client checks
the server's point is on the curve, and the shared secret is its 32-byte X
coordinate. `ch_group` reports `CH_GROUP_SECP256R1`. That server costs
one extra round trip.

So a HelloRetryRequest can ask this client for a cookie, for secp256r1, or for
both. The refusals, each an `illegal_parameter` abort before any key exists
(RFC 9846 §4.2.4, §4.3.8 and §4.3.8.2):

- a HelloRetryRequest that names the hybrid or x25519, whose share the hello
  already carried, or any group the hello did not list;
- a HelloRetryRequest with neither a cookie nor a group, which asks for no
  change;
- a HelloRetryRequest that names secp256r1 when `ch_cfg.require_pq` kept it
  off the hello;
- a ServerHello that selects secp256r1 when no retry named it, or selects
  the hybrid or x25519 after one did;
- a secp256r1 share of any length but 65, or a point that is not on the
  curve or whose form byte is not 0x04;
- a ServerHello that selects x25519 when `ch_cfg.require_pq` kept x25519 off
  the hello.

Measured 2026-09-09 with an ML-KEM-only offer, where a refusal is a
`handshake_failure` alert and not a silent fallback:

| endpoint | X25519MLKEM768 |
| --- | --- |
| `s3.amazonaws.com`, and `us-east-1`, `us-west-2`, `eu-central-1`, `ap-southeast-2`, `us-gov-west-1` | negotiates |
| `storage.googleapis.com`, `r2.cloudflarestorage.com`, `s3.filebase.com`, `play.min.io` | negotiates |
| Wasabi, Backblaze B2, DigitalOcean Spaces, Storj | refuses; accepts X25519, P-256, P-384 |

So the hybrid runs against every AWS region tried, and Google and Cloudflare
besides. The four that refuse it accept X25519, and a server that accepts
X25519 selects the x25519 share in the first round trip, which `test/e2e.sh`
checks against an OpenSSL server restricted to x25519. That is entry 39's
trade: entry 12's fail-closed property does not survive the second group,
and secp256r1 is a third classic group beside it.
A caller that wants it back sets `ch_cfg.require_pq`. The flag drops x25519 and secp256r1 from the hello, so a server
without the hybrid finds no common group and fails the handshake, and
the group must be `CH_GROUP_X25519MLKEM768` when the ServerHello is
accepted. `ch_group` reports the group the ServerHello selected in every
build, so a caller that does not set the flag can still see which exchange
ran.

## The chain walk

The order matters. `webpki.h`'s alert table maps each failure to the alert the
walk sends, and several steps share one alert. `depth` is 0 at the leaf.

1. Read the `Certificate` message. Refuse a non-empty
   `certificate_request_context`. Read every entry's framing, its
   length and its extensions vector: refuse an entry over
   `CH_WEBPKI_CERT_MAX`, and a non-empty extensions vector on any entry,
   the last with `unsupported_extension` (see "Decisions"). Store the
   first `CH_WEBPKI_FLIGHT_ENTRIES` entries, and skip each later one once
   its framing is read.
2. Read entry 0 as the leaf.
3. Check the leaf's profile: version 3, a serial inside 20 value bytes, a
   subjectAltName present, `keyUsage` asserting `digitalSignature`,
   `extendedKeyUsage` asserting `id-kp-serverAuth`, `basicConstraints` not
   asserting CA, no `nameConstraints`, no unrecognized critical extension,
   no extension twice, and key identifiers that decode (see below).
4. Check the leaf's validity against `now_seconds`.
5. Match the hostname against the leaf's subjectAltName `dNSName` entries.
6. Then, for the certificate in hand at each depth:
   a. **Consult the anchors first.** Take each anchor whose subject Name
      equals this certificate's issuer Name, byte for byte, in array
      order, and verify this certificate's signature under its public key.
      Pass over an anchor whose key does not verify it. An anchor with no
      certificate then completes the path. An anchor that carries its
      certificate completes it only when that certificate passes the
      issuer checks (see "Trust anchors"). On the first anchor that
      completes the path, stop, and read no further entry. When anchors
      verified the signature and every one refused the path, fail with the
      first refusal and its alert, and read no further entry.
   b. Otherwise read the next entry as the issuer. If there is none, fail.
   c. Check the issuer's profile: `basicConstraints` critical and asserting
      CA, `keyUsage` asserting `keyCertSign`, a `pathLenConstraint` that
      admits the CA certificates below it, where a self-issued one does
      not count (RFC 5280 §6.1.4 (l); see "Decisions"), an
      `extendedKeyUsage`, when present, that lists the chain's purpose, no
      `nameConstraints`, critical or not, and no unrecognized critical
      extension. The purpose is `id-kp-serverAuth` for a server's chain and
      `id-kp-clientAuth` for a client's. `anyExtendedKeyUsage` alone is not
      the purpose (`docs/decisions.md` 263). No extension appears twice, and
      the key identifiers decode.
   d. Check the issuer's validity against `now_seconds`.
   e. Check that the issuer's subject Name equals this certificate's issuer
      Name, byte for byte.
   f. Verify this certificate's signature under the issuer's public key.
   g. Descend.
7. When an anchor completes the path, hold each certificate the walk read,
   the leaf first, to the values check. The parse of each entry at step 2
   or 6c recorded its answer. Refuse a path with a certificate that fails
   it with `bad_certificate` (see "The values of a certificate").

### Under an anchor that holds `CH_ANCHOR_RFC5280`

An anchor whose `flags` hold `CH_ANCHOR_RFC5280` holds the chains it ends
to RFC 5280's rules in place of the web profile (`webpki_cfg.h`,
`docs/decisions.md` 296). The walk reads the leaf before it knows which
anchor ends the path. So when any anchor holds the flag, it reads every
certificate of a server's chain under these rules:

- The leaf: a `keyUsage`, an `extendedKeyUsage` and a subjectAltName are
  each optional, as RFC 5280 §4.2.1.3 and §4.2.1.12 allow. One that is
  present keeps its rule of step 3. The leaf is still version 3, and its
  `basicConstraints`, where present, asserts no CA.
- The name: a leaf with a subjectAltName matches by its `dNSName` entries
  alone, as in step 5. A leaf with none matches by its subject's
  `commonName` (see "Hostnames").
- An issuer: the `basicConstraints` asserts CA, critical or not, as RFC
  5280 §6.1.4 (k) requires. A `keyUsage` is optional, and one that is
  present asserts `keyCertSign` (§6.1.4 (n)). Every other rule of step 6c
  holds.
- An anchor's own certificate: the issuer's rules when the anchor holds
  the flag, and the web profile's when it does not.

The walk also records whether each certificate of the path holds the web
profile. An anchor without the flag refuses a path in which one does not,
with `unsupported_certificate`, the alert that the web profile's parse
sends. With no anchor flagged, the walk runs as the steps above say, with
the same alerts. A server's `client_anchors` takes no flag: each server
init call refuses one with `CH_EINVAL`, and a client's chain keeps its
rules (see "The chain a client sends to a server").

### Rules on every certificate

Each certificate that the walk parses holds two more rules: the leaf, an
issuer, and an anchor's own certificate. RFC 5280 §4.2 forbids a second
instance of any extension, so the walk refuses two extensions whose
`extnID`s hold equal bytes, with `unsupported_certificate`. A
`subjectKeyIdentifier` and an `authorityKeyIdentifier`, when present, must
decode by the syntax of RFC 5280 §4.2.1.2 and §4.2.1.1, or the walk sends
`bad_certificate`. The walk reads the `authorityCertIssuer` for its tag
and its length alone. It compares no key identifier with another: it
chains by Name and by signature (step 6). OpenSSL marks a certificate
with a repeat of an extension it decodes, or with a key identifier that
does not decode, invalid, and never takes it as an issuer
(`docs/decisions.md` 263).

### The values of a certificate

The steps above read the fields that the profile names. They skip a Name,
the value of an extension that the walk does not read, and a non-critical
extension, each as one TLV. The values check holds those bytes to their
rules too (`docs/decisions.md` 265). `webpki_values_ok` in
`webpki_values.c` states it over one certificate, which it reads with the
readers of `x509_fields_read.h`:

- the fields of the Certificate and of its TBSCertificate, in DER;
- each RelativeDistinguishedName of the issuer's and the subject's Name,
  and the value of each attribute, under X.690's rules for its universal
  type (INV-85);
- the subjectPublicKeyInfo, whose key is a BIT STRING;
- each Extension, whose value `x509_extension_value_ok` holds to the ASN.1
  module of its RFC and to RFC 5280's rules on that one value (INV-90).

The check does not compare the outer signatureAlgorithm with the
TBSCertificate's signature field. The parse of each entry compares them
at step 3 or 6c, and the parse of an anchor's certificate does not
(`docs/decisions.md` 263).

The walk runs `webpki_values_ok` on an anchor's certificate alone. For an
entry of the list, the parse at step 2 or 6c gives the same answer, and
writes it to `webpki_cert.values`:

- `webpki_cert.c` holds the issuer's and the subject's Name to
  `x509_extension_name`;
- `webpki_ext.c` holds the value of each Extension to
  `x509_extension_value_ok` as it reads the Extension.

The fields, the key and the list of extensions need no second read: the
parse already holds each of them to rules as strict as the check's. The
parse refuses no certificate for its answer. The walk keeps one flag. A
refusal in the answer of any entry it read sets the flag, and step 7
judges it. So the check takes
effect once every other step admitted the path, and each earlier refusal
keeps its own alert. It reads no entry after the path. An anchor
that carries its certificate takes the check last among its issuer checks.
A certificate that fails it is that anchor's refusal, and the walk tries
the next anchor that verifies. Pins alone read a leaf only as far as its
key (`docs/decisions.md` 65), and the check does not run there.

OpenSSL verifies two of the corpus rows that the check refuses (see "Where
this profile is stricter than OpenSSL").

Step 6a is what makes the measured AWS flight cost two signature
verifications and leave the third entry unparsed and unverified; the next
paragraph says what the walk still reads of it. Step 6a is also what makes a root re-keyed under one Name work, because every anchor
naming the issuer is tried rather than only the first.

The certificate bytes of a trailing entry after the terminating certificate
are never parsed, so a trailing entry may hold anything a CertificateEntry
frames. That reverses the ca profile deliberately, because a server may
append certificates the walk never needs — every captured chain does. A
strictness test pins the behaviour by replacing the trailing entry with
invalid DER and requiring success. The entry's framing is still read, on
every entry: its length must fit the list and the cap, and its extensions
vector must be empty.

Name chaining alone never authorizes anything. An anchor whose subject Name
matches but whose key does not verify the signature fails, and the corpus
carries that case.

### Validity

`notBefore <= now_seconds <= notAfter`, both ends inclusive. RFC 5280
§4.1.2.5 makes `notAfter` the last instant of validity, not the first instant
of expiry, and treating the two ends alike is why the boundary tests can name
`notAfter` valid and `notAfter + 1` invalid.

The same rule holds for every issuer the walk reads, at step 6d: the corpus
rows `issuer_not_after_boundary` and `issuer_not_before_boundary` sit on an
intermediate's two boundaries with the leaf valid throughout, and
`issuer_expired` and `issuer_not_yet_valid` are one second past each.

An anchor of a Name and a key alone has no dates, so none is read. An anchor
that carries its certificate has the certificate's dates, and step 6a reads
them under the same rule (`docs/decisions.md` 263). `ch_anchors_from_pem`
keeps each root's certificate, so an expired root in a bundle completes no
path. The corpus row `anchor_expired` holds that case.

Dates are compared as a packed field-wise number rather than as a count of
seconds, so no comparison needs a division. `docs/proofs.md` records what a
division costs a formula: `pem.c`'s `x % 4` on a `size_t` became a 64-bit
division circuit and 73 minutes of symbolic execution, against 84 seconds for
`x & 3U`. Only the one routine that converts the caller's clock runs a
division, once per connection, outside any peer input.

### Hostnames

The reference name is checked for shape before anything is matched against
it: only `[A-Za-z0-9.-]`, no empty label, no leading or trailing dot, no
label over 63 bytes, no label that starts or ends with `-`, and a last label
that is not all digits, because RFC 6066 forbids an IP literal in
`server_name`.

That check is the whole defence against a leaf whose subjectAltName carries
`evil.example\0s3.amazonaws.com`. It is what guarantees the reference name
holds no NUL and no `*`, after which the matcher compares equal-length byte
ranges and a NUL in a presented name can only fail. It therefore has its own
invariant and its own mutant, because nothing else in the mode would notice
if it were removed.

The hyphen rule is the label rule of RFC 952 as RFC 1123 §2.1 amends it. A
label holds letters, digits and hyphens, and it starts and ends with a letter
or a digit. RFC 1123 allows a leading digit, which RFC 952 did not. So
`-a.b`, `a.b-`, `a-.b` and `a.-b` fail the check, and `a-b` and
`xn--abc.example` pass it. rustls-webpki refuses such a reference name the
same way. Go's `crypto/x509` checks only the start of a label: its
`validHostname` refuses a label that starts with `-` and accepts one that
ends with it.

The matcher applies no hyphen rule to a presented name. A presented label
that starts or ends with `-` matches only a reference label equal to it up to
case, and the check refuses a reference name that holds such a label.

Matching is `dNSName` only. There is no fallback to the subject common name,
which is the rule every modern client follows and which OpenSSL's
`-verify_hostname` does not — see the divergence table below. The one
exception is a leaf with no subjectAltName under an anchor that holds
`CH_ANCHOR_RFC5280` (`docs/decisions.md` 296). The subject of that leaf
must hold exactly one `commonName` over all its RelativeDistinguishedNames,
a PrintableString, an IA5String or a UTF8String. The walk matches its value
as it matches one `dNSName`, with the same wildcard rule. A subject with two
commonNames or none, or one of another string type, matches no name. RFC
9525 §2 says that a common name must not identify a service. OpenSSL's
`X509_check_host`, libpq and curl read it all the same, so the flag reads
it too. A leaf with a subjectAltName matches by its `dNSName` entries
alone, even when the commonName names the host.

The walk reads the tag and the length of every GeneralName entry, including
the entries after a match. The tag must be one of the nine DER identifier
bytes of the CHOICE arms in RFC 5280 §4.2.1.6 (`a0`, `81`, `82`, `a3`, `a4`,
`a5`, `86`, `87`, `88`), and the length must be minimal and inside the
SEQUENCE. Any other entry refuses the whole subjectAltName, even after a
match. The tag rule refuses the high-tag-number form, whose tag number
continues past the first byte. A reader that took one tag byte would read
the next byte as the length, and bytes inside that entry's content could
then be read as a `dNSName` entry and match.

A `dNSName` byte outside ASCII equals no byte of the reference name. That
entry does not match, and the subjectAltName is not refused for it.

A wildcard matches one label, in the leftmost position, as an entire label.
So `*.example.test` matches `s3.example.test`, and does not match
`example.test`, `a.b.example.test`, or anything under a name with fewer
labels than the pattern. There is no partial-label wildcard: `s3*.example`
matches nothing. A pattern with fewer than two labels after the wildcard
matches nothing, so `*.com` matches nothing. That count is the whole rule.
This mode carries no public suffix list, so `*.co.uk` matches `a.co.uk`.
The cost: a CA that issued a certificate for `*.co.uk` would let one key
answer for every name under `co.uk`, and this client would accept it. The
CA/Browser Forum Baseline Requirements forbid a CA to issue that
certificate, and that rule is the only defence here.

The caller supplies an A-label. A hostname with non-ASCII bytes fails
`ch_connect`, and converting a U-label to punycode is the caller's job.

## Trust anchors

`ch_cfg.anchors` points at `ch_cfg.anchor_count` entries of
`ch_trust_anchor`. Each entry is a subject Name as its DER `Name` TLV
(`name`, `name_len`), and a public key as its DER `SubjectPublicKeyInfo`
(`spki`, `spki_len`). An entry may also carry the root's whole DER
certificate (`certificate`, `certificate_len`), which the walk then
checks as it checks an issuer (see "An anchor's own certificate"). Its
`flags` hold 0, or `CH_ANCHOR_RFC5280`, which holds the chains the anchor
ends to RFC 5280's rules (see "Under an anchor that holds
`CH_ANCHOR_RFC5280`"). The caller embeds the roots it wants; nothing is bundled, nothing is fetched,
and the array is the whole trust boundary.

The rest of the configuration is the hostname and the clock:

- `ch_cfg.hostname` and `ch_cfg.hostname_len`: the ASCII hostname the
  leaf must name, sent as the ClientHello's `server_name`.
- `ch_cfg.now_seconds` and `ch_cfg.clock_io`: the caller's clock, a
  function that answers seconds since 1970-01-01T00:00:00Z. Each init
  call calls it once, with `clock_io`, and checks every certificate of
  the connection at that answer. NULL means no clock.

`ch_connect` returns `CH_EINVAL` before it sends a byte when:

- `anchor_count` is 0, or any entry has a NULL or empty `name` or
  `spki`, or a `certificate` and a `certificate_len` that disagree about
  whether a certificate is set, or `flags` that hold a bit other than
  `CH_ANCHOR_RFC5280`. Pins that stand alone are the exception
  (see "Raw public keys and SPKI pins"). No cap bounds the count;
- the hostname fails `webpki_hostname_ok`, or is unset beside anchors;
- `now_seconds` is NULL beside anchors, or it answers 0;
- `spki_pin_count` is over `CH_SPKI_PIN_MAX`, or a pin list and its count
  disagree about whether pins are set;
- a PSK field is set and the fields do not present a ticket bound to this
  hostname and these anchors (see "Resumption" below);
- either `server_pubkey` slot, or its length, is set;
- an epoch callback is set;
- `buf_len` is under `CH_MIN_RXBUF`, 12,338 bytes in this mode;
- in a host object, the build on an arm64 or x86-64 host, `cpu` lacks
  `CH_CPU_PROBED` or holds a bit the object does not define for its
  architecture (`cpu_cfg.h`, docs/decisions.md 89).

`ch_trust_anchor`, `CH_SPKI_PIN_MAX` and the `ch_cfg` fields above
exist only in a `TRUST=webpki` build, and the two clock fields also in
a server role. So the raw and ca client objects keep the `ch_cfg` and
`ch_tls` layout they had before this mode.
`webpki_cfg.h` declares them and states each field's rule, and
`webpki_cfg.c` checks the rules. A raw or ca build that sets one of the
fields fails to compile. `chapulin.hpp` forwards them through
`Config::anchors`, `Config::hostname`, `Config::clock`,
`Config::alpn` and `Config::spki_pins`, which a raw or ca build does not
declare either.

Measured anchor sizes, from the captures: 120 B for a P-384 key, 294 B for
RSA-2048, 550 B for RSA-4096.

The endpoints this document measures need nine roots. Amazon Trust
Services is five roots: Amazon Root CA 1 through 4 and the legacy
Starfield Services Root G2. AWS documents that an endpoint may move
between them without notice. Let's Encrypt needs two, ISRG Root X1 for
RSA chains and X2 for ECDSA. Google Trust Services needs GTS Root R1 and
R4 for the GCS and R2 captures above.

No cap bounds `anchor_count` (`docs/decisions.md` 131). A cap of 12 did
until 2026-10-13, and it refused a system bundle of 150 roots or more.
At each step the walk compares each anchor's Name with the issuer's
Name, and it verifies a signature only under an anchor whose Name
matches. On an M1 the walk of the r2 chain took 338 µs under 12 anchors
and 335 µs under 150, a ratio of 0.99. Its root came last each time. The
two signature checks take that time, and the comparison of the Names
costs less than their noise.

A step checks the signature under each anchor whose Name is the issuer's
Name, and then under the next entry. Let k be the largest number of
anchors that share one Name. A peer then forces at most k + 1 signature
checks in a step. A walk has `CH_WEBPKI_CHAIN_MAX` steps, and its last
step checks no next entry, so a walk runs 3(k + 1) - 1 checks at most.
In Homebrew's bundle of 192 roots, two roots share one Name, so k is 2.

A client that takes tickets, with `on_ticket` set, also hashes the Name,
the key and the certificate of every anchor at init. The hash goes into
`ch_tls.ticket_config_hash` and binds a ticket to the configuration
(`webpki_ticket.h`). A connect that presents a ticket hashes them to
check its binding. So a connect that presents a ticket and takes tickets
hashes them twice. A connect that does neither hashes nothing
(`docs/decisions.md` 132). The cost grows with the count. On the M1,
`sha256.c` ran the hash in 267,000 instructions under 12 anchors and
3,466,000 under 150. The SHA-256 instructions ran it in 20,600 and
245,000. A session runs them when its `ch_cfg.cpu` holds
`CH_CPU_CONSTANT_TIME_SHA256`. The walk of a chain of a P-256 leaf and
an RSA-2048 intermediate ran 959,000 and 968,000. Decision 131 measured
a full handshake that hashed at every init on `sha256.c`. At 150 anchors
it took about 190 µs more than at 12, 5% of its 3.5 ms.

Any anchor may certify any name. The mode offers no per-anchor name
constraint, so an anchor's authority is total: configure only anchors whose
authority you accept over every name you will connect to.

`ch_anchors_from_pem` (`pem_files.h`, `docs/decisions.md` 131) fills the
array from a CA bundle file that the caller has read into memory. It
takes one CERTIFICATE block or more. It reads every block that opens at
a BEGIN line, or it refuses the file. A BEGIN line is a line that starts
with `-----BEGIN `, the first 11 bytes of RFC 7468's pre-encapsulation
boundary, whatever follows them.

- The call reads a block at `-----BEGIN CERTIFICATE-----`. Every other
  BEGIN line refuses the file. OpenSSL's TRUSTED CERTIFICATE and the
  legacy X509 CERTIFICATE are such lines. `openssl x509` reads one
  TRUSTED CERTIFICATE block and writes it as a CERTIFICATE block. The
  output holds none of the trust fields that OpenSSL adds.
- `-----BEGIN ` at any other byte of a line refuses the file. Otherwise
  the call would skip a block behind an indent, or behind a UTF-8
  byte-order mark that some Windows editors write, with its text. The
  bundle would then read without that root. So a comment that holds
  `-----BEGIN ` refuses the file too.
- Every other line is text, and the call skips it before the blocks,
  between them and after them. So the name lines that curl's
  `cacert.pem` carries above each root read. A comment that holds
  `-----BEGIN` with no space after it is text too.
- The 11 bytes must match byte for byte. A line that differs inside them
  is text, for example `-----begin ` or a tab after `BEGIN`. The call
  then skips that block's body and END line as text too, and reads the
  bundle without that root. OpenSSL and LibreSSL also read no root from
  such a block.

The caller gives two buffers and their sizes: a DER buffer of `der_len`
bytes and an array of `anchor_max` entries. The call writes each
certificate's DER into the buffer and points `name`, `spki` and
`certificate` into it. It
refuses a bundle that does not fit either buffer, and it does not cut the
bundle short. A buffer of `pem_len / 4 * 3` bytes holds the DER of any
bundle. It reads each certificate's outer fields as far as its key and
judges nothing else: no signature, date, extension or key algorithm.
Homebrew's `ca-certificates` bundle of 192 roots decodes whole, and so
does `/etc/ssl/cert.pem` on macOS, 128 roots under LibreSSL's text lines.

### An anchor's own certificate

An anchor that carries its certificate ends a path only when the
certificate passes the checks the walk makes of an issuer at steps 6c and
6d (`docs/decisions.md` 263):

- its dates cover `now_seconds`, or the walk sends `certificate_expired`;
- `basicConstraints` is critical and asserts CA, `keyUsage` asserts
  `keyCertSign`, and no unrecognized critical extension appears;
- no extension appears twice, or the walk sends `unsupported_certificate`,
  and its key identifiers decode, or the walk sends `bad_certificate`;
- its `pathLenConstraint` admits the CA certificates below it, or the walk
  sends `unsupported_certificate`;
- its `extendedKeyUsage`, when present, lists the chain's purpose;
- its subject and its `SubjectPublicKeyInfo` equal the anchor's `name`
  and `spki` byte for byte, or the walk sends `unknown_ca`.

The walk never verifies the root's signature on itself, and it rests no
trust on the root's serial number. So the parse of an anchor's
certificate, `webpki_parse_anchor_certificate`, does not judge four
fields that the parse of a chain entry judges:

- the serialNumber, which it frames as one INTEGER;
- the TBS signature field, which it frames as one SEQUENCE;
- the outer signatureAlgorithm, which it frames as one SEQUENCE and does
  not compare with the TBS field;
- the encoding of the dates: it takes a GeneralizedTime of any year,
  where RFC 5280 §4.1.2.5 asks for UTCTime through 2049.

The signature must still be a BIT STRING of at least one byte, and every
field must frame whole.

Ubuntu 24.04's `ca-certificates` 20260816 bundle holds 120 roots. The
parse of a chain entry refuses 15 of them. 13 of those are roots the walk
can reach: roots that sign themselves under SHA-1 or SHA-512, roots of
serial 0, and Certum Trusted Network CA 2, whose dates before 2050 are
GeneralizedTime. The anchor parse refuses 2. NetLock Arany's RSA key has
the exponent 43147, and e-Szigno TLS Root CA 2023's key is P-521. The walk
cannot verify a signature under either key (see "Algorithms"), so it never
parses either certificate.

An expired copy of a root and its renewed copy may carry one Name and one
key. The walk tries both, in array order, so the renewed copy ends the
path whichever comes first. The OpenSSL API keeps both copies in its
store (`docs/openssl.md`).

## Application protocols (ALPN)

`ch_cfg.alpn_protocols` points at `ch_cfg.alpn_count` entries of
`ch_alpn_protocol`, each a protocol name and its length. The ClientHello
sends them as RFC 7301 §3.1's `ProtocolNameList`, in the caller's order,
and the server picks one. This is the mode's second negotiation surface,
after the signature schemes, and `docs/decisions.md` entry 37 states what
it costs and what it buys.

Offering nothing is legal: leave both fields zero and the hello carries no
ALPN extension. Otherwise `ch_connect` returns `CH_EINVAL` before it sends
a byte when:

- `alpn_count` is outside 1 to `CH_ALPN_MAX`, or is set without
  `alpn_protocols`, or `alpn_protocols` is set without a count;
- any entry has a NULL `name`, an empty one, or one over
  `CH_ALPN_NAME_MAX` bytes;
- two entries carry the same name. A repeat would make the server's
  selection name two indices, and `ch_alpn_selected` reports one.

`ch_alpn_selected` answers the index in `ch_cfg.alpn_protocols` of the
protocol the server selected, or `CH_ALPN_NONE` when it selected none.
Read it after `ch_connect` returns `CH_OK` and branch on it. There is no
copy and no second buffer: the caller already owns the names.

**A silent server is not a failure.** RFC 7301 §3.2 lets a server that
does not implement ALPN answer without the extension, and this client
accepts that: the handshake completes and `ch_tls.alpn_selected` is
`CH_ALPN_NONE`. Failing closed there would refuse every endpoint that
speaks `http/1.1` by convention. A caller that needs a protocol checks the
field and closes the session itself.

What the client does refuse, all fatal:

| the EncryptedExtensions ALPN extension | alert |
| --- | --- |
| more than one `ProtocolName` | `decode_error` |
| a `ProtocolName` of zero bytes | `decode_error` |
| a list length the names do not fill, or a byte past the one name | `decode_error` |
| a name the ClientHello did not offer | `illegal_parameter` |
| any ALPN extension when the caller offered none | `unsupported_extension` |
| a second ALPN extension in the same message | `illegal_parameter`, the alert `handshake.c` seeds for this message |

RFC 7301 §3.2 fixes the first three by structure: the reply is the client's
own structure "except that the 'ProtocolNameList' MUST contain exactly one
'ProtocolName'", and §3.1 gives a `ProtocolName` 1 to 255 bytes. A body that
is not one whole name has a length RFC 9846 §6 calls a `decode_error`. A
name outside the offer is well formed and unacceptable, §6.2's
`illegal_parameter`: §3.2 gives the server no way to select outside the
offer, and one that shares no protocol with the client sends a
`no_application_protocol` alert instead.

## Resumption

A connection presents a ticket an earlier session received, and resumes
without a certificate. RFC 9846 §4.7.1 lets a client resume only when the
new `server_name` is valid for the certificate of the original session
(`rfc9846.txt:3222-3224`). A resumed handshake checks no chain and no
hostname, so this mode binds each ticket to the configuration that
received it, and refuses to present it under any other.

- **What the caller does.** `on_ticket` hands over a ticket whose
  `binding`, in this build, holds 32 more bytes. The caller keeps it with
  `ch_ticket_save`, as in every mode, and the copy holds the binding. To
  resume, it sets the full chain configuration as usual, then `ticket` to
  the kept copy and `ticket_age_ms` to its age.
- **Which sessions bind tickets.** Set `on_ticket` in the `ch_cfg` that
  you pass to the init call. A session whose init call saw `on_ticket`
  hashes its configuration then, and binds each ticket it receives to
  that hash. A session whose init call saw no `on_ticket` gives no
  ticket to anyone. That is true also when the caller sets `on_ticket`
  in the session after the init call. Its init call hashes the
  configuration only to check a ticket that the session presents. The
  hash and the binding run on the session's SHA-256 path. So a ticket
  bound under one `ch_cfg.cpu` resumes under any other
  (`docs/decisions.md` 132).
- **What the binding covers.** `webpki_ticket_config_hash` hashes the
  hostname with its ASCII capitals in lower case, then every anchor's
  `name`, `spki`, `certificate` and `flags` in array order, then the
  SPKI pins, each field prefixed by its length. An anchor with no
  certificate adds the length 0 and no bytes. The flags are 8 bytes, so a
  ticket that a chain earned under `CH_ANCHOR_RFC5280` does not resume
  under the web profile (`docs/decisions.md` 296).
  The binding is HMAC-SHA256 keyed by the ticket's PSK over the label
  `chapulin webpki ticket` and that hash. `webpki_ticket.h` states the
  bytes, and `test/webpki_resume_cases.h` checks them against a value
  computed outside this tree.
- **What `ch_connect` refuses, with `CH_EINVAL` and no byte sent.** A
  ticket whose binding does not match this hostname, these anchors and
  these pins. A
  binding from another ticket, because the key is that ticket's PSK. A
  PSK that is not 32 bytes, an identity outside 1 to `CH_TICKET_ID_MAX`
  bytes, a ticket of lifetime 0, an external PSK, and an external PSK
  beside a ticket. `ch_tcp_init` applies the same rules.
- **The same name in other capitals resumes.** The chain walk matches
  names without case (RFC 6125 §6.4.1), so `S3.Example.TEST` resumes a
  ticket `s3.example.test` received.
- **The same anchors in another order do not.** The hash reads the array
  as given. A caller that rebuilds its anchor array in a different order
  loses its tickets and makes one full handshake.
- **ALPN is not bound.** Every handshake, resumed or not, negotiates ALPN
  again, and `ch_alpn_selected` reports the new answer. RFC 9846 ties
  the application protocol to a ticket only for 0-RTT data, which this
  client never sends.
- **The resuming hello offers the certificate path too.** It carries
  the five signature schemes, and `server_certificate_type` when SPKI pins
  are set, ahead of `pre_shared_key`, which stays the last extension
  because the binder covers every byte before it. A retry hello after a
  HelloRetryRequest carries the same extensions and a new binder.
- **A declined ticket becomes a full handshake.** A ServerHello with no
  `pre_shared_key` declined the ticket. The client wipes the PSK's early
  secret and binder key, derives the early secret of no PSK
  (`rfc9846.txt:4182-4185`), and reads Certificate and CertificateVerify
  as a handshake with no ticket does: the chain, the clock, the hostname,
  the anchors and any SPKI pins are all checked. A pre_shared_key that
  names any identity but 0 is refused with `illegal_parameter`.
  `docs/decisions.md` entry 55 says why the hello offers both, and records
  the dns.google measurement behind it.
- **`ch_psk_selected` says which one happened.** It is 1 when the
  server selected the ticket and sent no certificate, and 0 when the
  handshake was a full one, whether the hello offered a ticket or not.
- **The ticket's age is checked before a byte is sent.** The caller sets
  `ticket_age_ms`, as in every mode, and the hello computes the
  obfuscated age from it and the ticket's `age_add`. An age above the
  ticket's lifetime, or above the seven days RFC 9846 §4.7.1 allows any
  ticket, is refused with `CH_EINVAL` (docs/decisions.md 72 and 134).
- **A `TRANSPORT=quic-nonblocking` webpki client resumes the same way.**
  `ch_quic_init` takes the configuration hash as `ch_connect` does, so the
  tickets a QUIC session hands to `on_ticket` carry a binding to its
  hostname, anchors and SPKI pins, and `quic_config.c` checks a presented
  ticket with the same `webpki_cfg_ok`, which runs `webpki_resumption_ok`,
  refusing the same shapes with `CH_EINVAL`. `bin/quic_loop_webpki`
  resumes a bound ticket against this tree's QUIC server, with and without
  pins, checks the binding on the ticket it issues next, and refuses a
  pinned session's ticket under another pin set;
  `docs/quic_server.md`, "Resumption", says what a QUIC caller does.

## Raw public keys and SPKI pins

RFC 8310 §9 asks a DNS-over-TLS client to implement RFC 7250 raw public
keys, and to offer them only when it has an SPKI pin set
(`rfc8310.txt:1134-1138`). An SPKI pin is the SHA-256 of a DER
SubjectPublicKeyInfo (RFC 7858 §4.2, `rfc7858.txt:434-440`), and the
caller sets up to `CH_SPKI_PIN_MAX` (4) of them in `ch_cfg.spki_pins`.

- **The offer.** With pins and no anchors, the ClientHello sends
  `server_certificate_type` (RFC 7250 §4.1) listing RawPublicKey, then
  X509. Without pins, or with anchors, it sends no extension, and the
  server sends the X.509 type RFC 9846 §4.5.1 defaults to. A raw key
  beside anchors would pass on its pin alone, with no name and no date
  checked, and RFC 8310 §6.4 asks for both (`docs/decisions.md` 305). A
  server that selects a type all the same is refused with
  `unsupported_extension`. A
  resuming hello makes the same offer, because a server that declines the
  ticket sends a Certificate after all (see "Resumption").
- **Pins alone** are a whole configuration: no anchors, no clock, and no
  hostname unless the caller wants one sent as `server_name`. This is RFC
  8310's "SPKI + IP" profile. The server proves it holds a pinned leaf
  key, sent raw or inside a certificate (`docs/decisions.md` 65), which
  reaches a DNS server with no certificate from a public CA and a public
  resolver whose certificate the caller pins. Without a hostname the hello
  carries no `server_name`, and an EncryptedExtensions that acknowledges
  one anyway is refused with `unsupported_extension`, because the server
  acknowledged a name nobody sent (RFC 6066 §3).
- **A raw public key** arrives under pins alone. It carries no name and
  no dates, so the pins are the whole check: the one CertificateEntry must hold a SubjectPublicKeyInfo
  the mode's key rules accept, and one pin must equal its SHA-256. The
  key then verifies CertificateVerify, as a leaf key does.
- **A chain under pins alone** has no anchor, clock or hostname to check
  it against, so a pin must name the leaf's key and no other key counts.
  Every entry is framed as the walk frames it, but only the leaf is kept,
  so the walk's `CH_WEBPKI_CERT_MAX` does not cap the size: the 16 KiB
  handshake message cap and the receive buffer do. Every entry, the leaf included,
  may take `CH_WEBPKI_LEAF_PIN_CERT_MAX` bytes, 16375, the most one entry
  holds in a message body of 0x4000 bytes. A caller whose server sends a
  Certificate message larger than `CH_TRUST_MIN_RXBUF`, such as a large
  leaf or a long chain, sizes `cfg.buf_len` to hold the whole message.
  The leaf, entry 0, is read only as far as its SubjectPublicKeyInfo
  (`webpki_read_certificate_key`):
  version, serial number, signature algorithm, issuer, validity, subject
  and key, each by the reader the walk uses, the dates for their shape
  alone. The extensions field, the outer signature algorithm and the
  signature are skipped as whole TLVs: each must still end where its
  container ends (INV-25), and nothing inside it is read. Neither are the
  names, the dates' values or any entry after the leaf. One pin must equal the SHA-256
  of the leaf's SubjectPublicKeyInfo, and the leaf's key then verifies
  CertificateVerify, which is what proves the server holds it. A pin on
  an intermediate or a root names nothing here: with no name to check, a
  pin on a CA key would accept any certificate that CA issued.
- **A pinned leaf key breaks when the operator rotates it.** A leaf is
  reissued often, and a reissued leaf may carry a new key. RFC 7858 §4.2
  asks for a backup pin, so a caller pins the next key beside the
  current one, or keeps a second configuration with anchors and a
  hostname to fall back to.
- **A chain beside pins** must pass everything a chain passes without pins
  — the anchors, the clock, the hostname — and one pin must also name a
  key on the path the walk verified: the leaf, an intermediate the walk
  used, or the anchor that verified. RFC 8310 §6.4 asks a client
  configured with both a name and pins to require both
  (`rfc8310.txt:805-814`), and RFC 7858 §4.2 pins the validated chain. A
  certificate the server sent beyond that path does not count, so a
  pinned certificate appended to a chain another CA signed does not pass.
  The pin check reads each certificate of the path under the rules the
  walk read it under. When an anchor holds `CH_ANCHOR_RFC5280`, those are
  RFC 5280's rules, so a pin may name a leaf with no subjectAltName (see
  "Under an anchor that holds `CH_ANCHOR_RFC5280`").
- **What the server chose** is what `ch_server_cert_type` reports:
  `CH_CERT_TYPE_RAW_PUBLIC_KEY` (2) or `CH_CERT_TYPE_X509` (0).
- **How the server signed** is what `ch_peer_scheme` reports: the scheme
  of its CertificateVerify, `CH_SCHEME_ECDSA_SECP256R1_SHA256`,
  `CH_SCHEME_ECDSA_SECP384R1_SHA384` or `CH_SCHEME_RSA_PSS_RSAE_SHA256`,
  once the signature verified, and 0 in a session that a ticket resumed.
  A server that asked for a certificate reports its client's scheme the
  same way (docs/decisions.md 282).
- **Refusals.** A key no pin names, a chain under pins alone whose
  leaf key no pin names, and one whose pins name only an intermediate or
  a root: `bad_certificate`, `CH_EAUTH`. A leaf under pins alone the key
  reader refuses: `unsupported_certificate` for a key or signature
  algorithm the mode does not admit, `bad_certificate` for malformed DER,
  both `CH_EPROTO`. A chain under pins alone with an entry over
  `CH_WEBPKI_LEAF_PIN_CERT_MAX`: `bad_certificate`, `CH_EPROTO`. A
  CertificateVerify the pinned leaf key did not make:
  `decrypt_error`, `CH_EAUTH`. A `server_certificate_type` in
  EncryptedExtensions the client did not offer, or naming a type it did
  not list, is refused there, before any Certificate arrives.
  `webpki_pin.h` and `handshake_parser.h` give the full table.
- **Rotation.** RFC 7858 §4.2 asks for a backup pin. Any pin may match, so
  a caller rotating a server key sets the old and the new pin together,
  and removes the old one after the server moves.
- **Tickets** bind the pin set as well as the hostname and the anchors
  (see "Resumption"), so a pin change makes the next connection a full
  handshake.
- **Over QUIC.** A `TRANSPORT=quic-nonblocking` webpki client takes pins
  with the meaning above: `ch_quic_init` checks the configuration with the
  same `webpki_cfg_ok`, the hello carries the same offer, and the same
  `webpki_server_key` judges the Certificate (`docs/decisions.md` 64).
  RFC 9250 §5.1 gives a DNS-over-QUIC client the authentication
  requirements RFC 7858 and RFC 8310 give a DNS-over-TLS one, SPKI pins
  included.
  `bin/quic_loop_webpki` runs all three configurations against this
  tree's QUIC server (`test/quic_loop_pins.h`), pins alone against its
  chain with a pin on the leaf and on the intermediate. That server sends
  no raw public key, so a raw key accepted end to end is tested over TCP
  alone, against `openssl s_server -enable_server_rpk`.
- **Not here.** The server role neither sends nor accepts a raw public
  key: it ignores the extension and sends its certificate, which a
  configuration with anchors verifies as before. Client raw public
  keys (`client_certificate_type`) are not offered, because this client
  sends no certificate.

## The certificates the session verified

A session keeps no certificate: it hashes the Certificate message and
reads the leaf's key. A caller that reads the certificates after the
handshake gives the session a buffer for them (`docs/decisions.md` 259,
INV-84).

```c
static uint8_t chain_buffer[CH_MIN_RXBUF]; /* at least cfg.buf_len bytes */

cfg.peer_chain = chain_buffer;
cfg.peer_chain_cap = sizeof chain_buffer;
/* ... the handshake ... */
const uint8_t *der = NULL;
size_t der_len = 0;
for (size_t i = 0; ch_peer_certificate(&session, i, &der, &der_len) == CH_OK; i++) {
    /* der_len bytes of DER at der: index 0 is the leaf */
}
```

- **What the buffer holds.** The certificates of the path the walk
  verified, the leaf first, each as the server sent it. An entry that
  the server sent after the path is not there. Under pins alone the
  session read the leaf alone, so the buffer holds that one.
- **When the call answers.** Only for a connected session. It answers
  `CH_EINVAL` for a session that resumed with a ticket, and for one
  whose server sent a raw public key: neither read a certificate. A
  caller that resumes keeps what it read on the full handshake.
- **The buffer's size.** At least `cfg.buf_len` bytes, which the init call
  checks. A Certificate message that the session takes then always
  fits.
- **Whose bytes.** The buffer is the caller's. `ch_peer_certificate` gives
  pointers into it, and the caller keeps the buffer while it reads them. A
  caller reads the buffer through the call alone: the session writes it
  before the server's CertificateVerify verified, and the call answers
  only after.
- **Servers.** A server's configuration refuses a buffer, because this
  server reads no certificate.

A host object built with `X509_FIELDS=on` reads a certificate's fields
(`x509_fields.h`). `ch_x509_fields_read` gives each field as a range of
the certificate's bytes. `ch_x509_sequence_open` opens a Name or the
value of a subjectAltName, and four calls each take one item off a list:

```c
ch_x509_fields fields;
ch_x509_range names;
ch_x509_range attributes;
ch_x509_attribute attribute;
int got = 0;
if (ch_x509_fields_read(der, der_len, &fields) != CH_OK ||
    ch_x509_sequence_open(&fields.subject, &names) != CH_OK) {
    return 0;
}
while ((got = ch_x509_name_next(&names, &attributes)) == 1) {
    while ((got = ch_x509_attribute_next(&attributes, &attribute)) == 1) {
        /* attribute.type, attribute.value_tag and attribute.value */
    }
    if (got != 0) {
        return 0;
    }
}
```

A seventh call, `ch_x509_integer_read`, reads an INTEGER's content as a
sign and an absolute value. It writes the absolute value to a buffer of
the caller's, which holds as many bytes as the content:

```c
uint8_t abs[21]; /* the longest serial number of RFC 5280, with its byte of 0 */
size_t abs_len = 0;
uint8_t negative = 0;
if (ch_x509_integer_read(&fields.serial, abs, sizeof abs, &abs_len, &negative) != CH_OK) {
    return 0;
}
```

The eighth call, `ch_x509_character_next`, takes one character off a
string, such as an attribute's value, and gives its code point. It
reads a UTF8String, a BMPString, a UniversalString and the five string
types of one byte a character:

```c
ch_x509_range rest = attribute.value;
uint32_t character = 0;
while ((got = ch_x509_character_next(attribute.value_tag, &rest, &character)) == 1) {
    /* character: a code point of Unicode, and no surrogate */
}
```

Five more calls read the values of five extensions.
`ch_x509_basic_constraints_read` gives cA and the content of a
pathLenConstraint, and `ch_x509_key_usage_read` gives the mask of a
KeyUsage's bits, as `CH_X509_KEY_USAGE_` names them. `ch_x509_object_next`
takes one identifier off the list of an extendedKeyUsage, which
`ch_x509_sequence_open` opens. `ch_x509_subject_key_identifier_read`
gives a subjectKeyIdentifier's bytes, and
`ch_x509_authority_key_identifier_read` gives an authorityKeyIdentifier's
keyIdentifier, authorityCertIssuer and authorityCertSerialNumber, each
where it is present. `ch_x509_public_key_read` splits
`ch_x509_fields.public_key_info` into the key's algorithm, its parameters
and the key.

These calls return no verdict. The session judged the certificate, and
they find its fields. They hold each field to canonical DER, so they may
refuse the leaf of a session under pins alone, which read that leaf's key
and no other field.

One more call answers about one extension's value.
`ch_x509_extension_value_check` takes an extension as
`ch_x509_extension_next` gives it, and answers `CH_OK` when the value is
in the notation of its RFC and keeps the rules RFC 5280 §4.2 states on
that value (docs/decisions.md 264). It knows 21 extnIDs and takes the
value of any other:

```c
while ((got = ch_x509_extension_next(&rest, &extension)) == 1) {
    if (ch_x509_extension_value_check(&extension) != CH_OK) {
        /* a value that its extension may not hold */
    }
}
```

One more answers about a certificate's key. `ch_x509_public_key_check`
takes the key as `ch_x509_public_key_read` gives it, and answers `CH_OK`
when the key is a key of its algorithm (docs/decisions.md 266). It takes
five algorithms, each to its RFC: rsaEncryption, P-256 and P-384, P-521
in a host server object, Ed25519 and ML-DSA-87. It refuses any other
algorithm, a point off its curve and a compressed point.
`ch_x509_rsa_public_key_read` gives the modulus and the exponent of an
rsaEncryption key that the check takes, each as an INTEGER's content
that `ch_x509_integer_read` reads (docs/decisions.md 276). It refuses
every other key, and judges no key's size.
`ch_x509_time_read` gives the six fields of a certificate's notBefore or
notAfter (docs/decisions.md 279). It reads a Time as the walk reads an
anchor's own dates, through `webpki_time.c`, so it takes a
GeneralizedTime of any year and judges no rule that binds a CA's choice
of encoding.

`ch_x509_object_arcs_read` gives the arcs of an OBJECT IDENTIFIER that
the other readers gave, such as an extension's extnID
(docs/decisions.md 281). It reads a subidentifier of 64 bits at most,
and refuses an identifier with a longer one.

## The chain a client sends to a server

A server that asks its client for a certificate judges the client's
chain with this mode's walk (docs/decisions.md 257).
`webpki_verify_client_chain` is the entry, and `srv_client_auth.c` calls
it for the client's Certificate message. [server.md](server.md), "Client
certificates", states how a caller asks and what a session reports.

The walk over a client's chain differs from the walk over a server's
chain in three ways.

- **The anchors.** The walk ends at the anchors a server names for its
  clients. `ch_cfg.anchors` judge the server that a client connects to,
  and this walk reads none of them. No anchor of a server's
  `client_anchors` holds a flag: each server init call refuses one with
  `CH_EINVAL`, so a client's chain keeps the web profile
  (`docs/decisions.md` 296).
- **The purpose.** The leaf needs extendedKeyUsage with id-kp-clientAuth
  among its purposes. A leaf that names id-kp-serverAuth alone is
  refused, as a server's leaf that names the client purpose alone is. An
  issuer with an extendedKeyUsage needs id-kp-clientAuth among its
  purposes too (`docs/decisions.md` 263).
- **No hostname.** A server holds no name for its client, so the walk
  matches none. The leaf then needs no subjectAltName. The walk records
  one that the leaf carries and reads no byte of it.

Every other rule is the rule of a server's chain: the leaf's keyUsage
with digitalSignature, a basicConstraints that asserts no CA, the
validity of each certificate at the clock, each issuer's profile and
pathLenConstraint, each signature, and the bounds below.

The walk also returns the SHA-256 of the leaf's whole
SubjectPublicKeyInfo, the bytes an SPKI pin hashes. A server reports it
for the client it authenticated.

A private CA often issues a client certificate with no keyUsage and no
extendedKeyUsage. The walk refuses it with `unsupported_certificate`.
OpenSSL accepts it, because it reads an absent extendedKeyUsage as
every purpose. A certificate passes when its CA writes
`keyUsage = critical, digitalSignature` and
`extendedKeyUsage = clientAuth`.

The checks: `bin/webpki_cert_test` holds each rule of the leaf's arm,
and the loop binaries run both walks over every corpus row
(`test/webpki_client_chain_tests.h`). `Spec.WebpkiCert` and
`Spec.Webpki` model the arm and the walk, `make diff-webpki` compares
the C with them, and the `webpki_client_chain` harness proves the walk
([verification.md](verification.md)).

## A client's own certificate

A client in this mode can present a chain when a server asks for one
(docs/decisions.md 257). It holds two slots in `ch_cfg`, each a
`ch_identity`, the type of a server's identities. A raw or ca client
holds the one of its `TRUST` value's algorithm (docs/usage.md,
"Presenting the device's own certificate"):

- `client_ecdsa_p256`, an ECDSA P-256 key;
- `client_rsa_pss`, an RSA-PSS key of 2,048 to 4,096 bits.

`ch_chain_from_pem`, `ch_p256_key_from_pem` and `ch_rsa_key_from_pem`
decode the files of each slot. A slot is empty, with every field 0 or
NULL, or provisioned in full. Every init call refuses a slot with part
of its fields, a chain that a Certificate message cannot frame, key
lengths of the other scheme, and a private key the signer refuses.

The client presents a slot only when the request's
`signature_algorithms` names its scheme. The ECDSA slot comes first. A
request that names neither scheme of a provisioned slot gets an empty
Certificate (RFC 9846 §4.5.1). The client sends no chain without a
request.

The flight after the server's Finished is the Certificate, the
CertificateVerify and the Finished. It grows with the chain, so a
non-blocking client hands most of it to a call of its caller's:

- A tcp-nonblocking client names `ch_cfg.on_record_out`. It hands that
  call each sealed record of the flight but the last, in order. The
  caller sends those bytes before the bytes of the next `ch_tcp_out`.
- A QUIC client names `ch_cfg.on_crypto_out`. It hands that call the
  CRYPTO bytes of the Certificate and the CertificateVerify, at the
  Handshake level. The caller sends them before the bytes of the next
  `ch_quic_crypto_out`.

Each sink is required beside a provisioned slot and NULL beside none.
A sink that returns nonzero fails the handshake with `CH_EIO` and
internal_error. A blocking client sends the flight through its I/O
callback. A TCP record of the flight carries at most 512 bytes of
plaintext, or the server's `record_size_limit` where that is less.

INV-89 states the rules, and `bin/handshake_client_auth_test`, the loop
tests and `test/e2e.sh` hold them.

## Bounds

Every cap and the measurement behind it. *Derived* means a formula over
measured inputs, and the formula is given.

| constant | value | where it comes from |
| --- | --- | --- |
| `CH_WEBPKI_CERT_MAX` | 3072 | measured: the largest captured certificate is the 2104 B S3 leaf; the walk's cap, which pins alone do not apply |
| `CH_WEBPKI_LEAF_PIN_CERT_MAX` | 16375 | derived: `0x4000 - 1 - 3 - 3 - 2`, one entry filling the largest Certificate message body; every entry's cap under pins alone |
| `CH_WEBPKI_CHAIN_MAX` | 3 | measured: the Let's Encrypt capture needs 3 (leaf, YE2, Root YE, then the ISRG Root X2 anchor); the other three need 2 |
| `CH_WEBPKI_FLIGHT_ENTRIES` | 4 | measured: Let's Encrypt sends 4; the entries the walk stores and the receive floor counts, and no cap on what a server sends (docs/decisions.md 367) |
| `CH_TRUST_MIN_RXBUF` | 12338 B | derived: `4 * (3072 + 5) + 8 + 22`, a Certificate message of four entries at the cap plus the record that completes it |
| `CH_WEBPKI_EXT_COUNT_MAX` | 16 | measured: the S3 leaf carries 10 |
| `CH_WEBPKI_EXT_TLV_MAX` | 1024 | measured: the S3 leaf's subjectAltName Extension TLV is 653 B |
| `CH_HOSTNAME_MAX` | 253 | DNS's own limit |
| `CH_ALPN_MAX` | 8 | ClientHello budget: eight names of 32 bytes cost the hello 270 B |
| `CH_ALPN_NAME_MAX` | 32 | the same budget; every protocol ID this tree offers or tests is under 11 B |
| `CH_RSA_MODULUS_MAX` | 512 under webpki, 384 otherwise | measured: GTS Root R1 is RSA-4096 |

`CH_WEBPKI_CERT_MAX` leaves 46% margin over the largest certificate
measured. `CH_WEBPKI_CHAIN_MAX` of 3 admits one two-intermediate
hierarchy; each further entry is one more signature an unauthenticated
peer can force before any anchor is consulted, and one more certificate
in the formula least likely to converge.

`CH_WEBPKI_LEAF_PIN_CERT_MAX` is not a measurement. Pins alone parse the
leaf only as far as its key and parse no other entry, so the message
bounds them rather than a margin over captured chains: the handshake
reader refuses a body over 0x4000 bytes, and the body spends 9 bytes on
the empty certificate_request_context, the list length, and one entry's
length and empty extensions vector. The QUIC Interop Runner's
amplificationlimit case sends a leaf of 5,514 bytes, twenty 250-byte
names in its subjectAltName, which the walk refuses and pins alone take
(`docs/decisions.md` 65). The webpki_cert_key proof covers the key
reader to one byte past the cap.

The ClientHello this mode sends carries a `server_name` extension of up
to 262 bytes, an ALPN extension of up to 270, three groups with a key
share for the first two, and the certificate path: five signature
schemes, 16 bytes, and with SPKI pins the `server_certificate_type`
offer, 7 bytes at most. So its largest hello, `CH_HELLO_MAX`, is 2,396
bytes, 2,416 under `SUITE=aesgcm`, and 2,650 over QUIC. The session's TX
staging array, `CH_TX_STAGE`, grows to match, and
`test/webpki_session_cases.h` measures the built hello against both
numbers. `test/quic_loop_webpki.h` measures the QUIC one: at 2,650 bytes
it holds the `server_certificate_type` offer, which goes out over QUIC
since `ch_quic_init` takes pins, and it is 7 bytes shorter without pins. A resuming hello sets that maximum, because it carries the
certificate path and the `pre_shared_key` extension both. A hello with no
ticket is at most 2,029 bytes. The retry hello to secp256r1 is 1,187
bytes shorter than a cookie retry, because its one 69-byte share replaces
the first hello's two.

`CH_ALPN_MAX` and `CH_ALPN_NAME_MAX` are that budget split two ways. The
extension costs 4 type and length bytes, 2 list-length bytes, and one
length byte per name, so eight names of 32 bytes cost 270. RFC 7301 §3.1
allows a `ProtocolName` of up to 255 bytes, and four of those would cost
the hello a kilobyte; 32 bytes holds every protocol ID this tree offers
or tests, the longest being `http/1.1` at 8. Eight names is four times
the two-name offer an HTTP caller sends.

`CH_WEBPKI_FLIGHT_ENTRIES` is sized separately from the walk, because a
server may append entries the walk never reads and every captured chain
does. It counts the entries the walk stores and the ones the receive
floor holds at their largest. A server may send more:
`api.stripe.com` sends five, 7,908 bytes in all, because its list holds
two paths. Pins alone store only the leaf, and they cap each entry at
`CH_WEBPKI_LEAF_PIN_CERT_MAX` rather than `CH_WEBPKI_CERT_MAX`. A caller whose server sends a longer chain or a
larger certificate sizes the receive buffer to hold its whole
Certificate message: at most a 4-byte header and a body of 0x4000
bytes, and over TCP the 22 bytes of the record that completes it,
16,410 bytes in all. `CH_TRUST_MIN_RXBUF` follows the formula `cfg.h` uses for the ca
mode, widened from 2 entries to 4: the message's 8 bytes of framing, the
cap + 5 per entry, and the 22 bytes of the record that completes the
message — its header, its inner content type and its AEAD tag — which
`handshake_record.c` holds beside the message while it reassembles it.
`test/rxbuf_floor_tests.h` reassembles that message at the floor and
fails it one byte under. That floor is the number that puts this mode
on a host; a device build stays at 512 bytes.

`CH_HOSTNAME_MAX` is DNS's own limit rather than something shorter. A
cap of 128 was considered and rejected: an S3 PrivateLink name of the
form `<bucket>.<vpce-id>-<az-id>.s3.<region>.vpce.amazonaws.com` reaches
roughly 127 bytes and exceeds 128 with a long region, and the failure
would be `CH_EINVAL` at `ch_connect`.

`CH_RSA_MODULUS_MAX` resolves to 384 under raw and ca, so those objects
do not change. Under webpki it widens `rsa_pss_verify`'s accepted domain
as well, which moves that function's CBMC bound and its Lean domain in
that build; the commit that makes the change carries both.

## What the mode does not check

Read this list as part of the profile, not as a list of future work.

- **No revocation of a server's certificate.** A client reads no CRL, no
  OCSP and no OCSP stapling. A stolen server key authenticates until its
  certificate expires. Short certificate lifetimes are the whole
  mitigation, and the CA/Browser Forum is shortening them: ballot SC-081
  takes the maximum to 200 days in March 2026, 100 days in March 2027 and
  47 days in March 2029. A server checks the chain its client presents
  against the CRLs its caller gives it, and fetches none
  (docs/decisions.md 262): the complete CRLs of one CA, with no critical
  extension, as `ch_srv_cfg.client_crls` states.
- **No Certificate Transparency.** SCTs are not read. The consequence differs
  from revocation's: mis-issuance by any anchor in the array is undetectable
  to this client, and CT is the only ecosystem control that would catch it.
  The CT poison extension is critical, so a precertificate is refused by the
  unknown-critical rule rather than by a rule of its own.
- **No name constraints, and no policy extensions.** The walk does not
  apply `nameConstraints`, so it refuses a certificate that carries one,
  critical or not, in an intermediate and in an anchor's certificate
  (`docs/decisions.md` 263). A constraint the walk skipped would let a
  constrained sub-CA issue for every name, and the CA/Browser Forum lets
  such a sub-CA mark the extension non-critical. `policyConstraints`,
  `inhibitAnyPolicy` and `policyMappings` are refused when critical,
  because RFC 5280 requires refusing a critical extension a client cannot
  honour, and skipped when not, because the walk requires no policy. This
  is a real interop limit rather than a bug: this mode cannot verify a
  chain under a technically constrained sub-CA.
- **A resumed connection checks no certificate.** It authenticates the
  server by the ticket's PSK. The chain, the clock and the hostname were
  checked by the full handshake that issued the ticket, and the binding
  (see "Resumption") holds the ticket to that hostname and those anchors.
  A certificate that expired since, or an anchor distrusted without the
  anchor array changing, is not checked again until the next full
  handshake. A server that declines the ticket gives that full handshake
  in the same connection.
- **No clock-skew tolerance.** The clock's answer is compared exactly. As
  certificate lifetimes shorten, a fleet whose clock drifts turns a soft
  failure into a hard one, so the caller owns keeping the clock right.
- **Pins alone check no name, no date and no chain above the leaf.** Under
  SPKI pins with no anchors a chain passes on a pin on its leaf's key and a
  CertificateVerify under that key, and nothing else about it is read. An
  expired leaf, or one issued for another name or by a CA no one trusts,
  passes when its key is pinned. A caller who wants the name and the dates
  checked sets anchors and a hostname beside the pins, and the chain then
  passes the walk as well as the pin (see "Raw public keys and SPKI pins"
  and `docs/decisions.md` 65).
- **Nothing in the repository proves anything about a live endpoint.** Every
  test is hermetic against a local server, as every other suite in this tree
  is. The captures in this document were taken by hand and are recorded as
  fixtures; nothing in `make check` or `make check-slow` reaches the network.

## Where this profile is stricter than OpenSSL

`test/gen_webpki_corpus.py` runs every corpus chain through `openssl verify
-purpose sslserver -verify_hostname` as an oracle, and fails unless the
disagreements are exactly the twenty-four it expects. openssl agrees on 51 of
75 corpus chains. Twenty-two of the twenty-four disagreements are rows where
this mode refuses what openssl accepts. Twenty of them are the table below. Its
`nameConstraints` row covers three corpus rows: `critical_name_constraints`,
`satisfied_name_constraints` and `anchor_name_constraints`. Its policy row
covers two: `leaf_bad_policies` and `anchor_bad_inhibit_any_policy`. Its
`keyUsage` row covers two: `key_usage_no_digital_signature` and
`rfc5280_key_usage_no_digital_signature`. Its row of an anchor without the
flag covers seven: `rfc5280_unflagged`, `rfc5280_other_anchor`,
`rfc5280_issuer_other_anchor`, `rfc5280_leaf_other_anchor`,
`anchor_no_key_usage`, `anchor_no_key_usage_other_anchor` and
`anchor_noncritical_basic_constraints`. Each is a rule that would otherwise
rot unnoticed, so each carries a `test/violations/` mutant.

| case | openssl | this mode | why |
| --- | --- | --- | --- |
| leaf with no subjectAltName | accepts | refuses | openssl falls back to the common name; this mode does only under `CH_ANCHOR_RFC5280` |
| `keyUsage` without `digitalSignature` | accepts | refuses | openssl admits `keyEncipherment` for `sslserver`; TLS 1.3 has no RSA key transport |
| SHA-1 signature | accepts | refuses | web PKI retired SHA-1 in 2017 |
| RSA-1024 leaf | accepts | refuses | below the modulus floor |
| `nameConstraints`, critical or not, in an intermediate or an anchor's certificate | accepts | refuses | openssl implements them; this mode does not, and a constraint it does not apply would widen the CA's authority |
| leaf over `CH_WEBPKI_CERT_MAX` | accepts | refuses | the walk caps each certificate at 3072 bytes; SPKI pins alone take it (`docs/decisions.md` 65) |
| an unknown extension twice | accepts | refuses | RFC 5280 §4.2 forbids a second instance of any extension; openssl marks a repeat of the extensions it decodes alone |
| a `certificatePolicies` or `inhibitAnyPolicy` value that its RFC refuses | accepts | refuses | `openssl verify` reads neither extension unless a caller asks for its policy check; the walk holds every value to its RFC (`docs/decisions.md` 265) |
| a chain outside the web profile, under an anchor without `CH_ANCHOR_RFC5280` | accepts | refuses | openssl holds every chain to RFC 5280 §6.1; this mode holds a chain to the web profile unless the anchor that ends it holds the flag (`docs/decisions.md` 296) |
| a leaf with no subjectAltName and two commonNames that name the host, under the flag | accepts | refuses | openssl matches each commonName; the flag reads a subject with exactly one (`docs/decisions.md` 296) |

The other two are `leaf_asserts_ca` and `rfc5280_leaf_asserts_ca`: the
leaf's basicConstraints asserts CA, which this mode refuses with the flag
or without it, and openssl, under `-purpose sslserver`, does not read. The
rows where openssl refuses what this mode accepts are `not_after_boundary`
and `issuer_not_after_boundary`: at `now_seconds` equal to a certificate's
`notAfter`, openssl's `X509_cmp_time` reports that certificate expired, and
this mode accepts it, as "Validity" above states.

## Decisions

Two rules where this mode could have been stricter than the RFCs, what it
does, and why.

- **A self-issued certificate does not count against `pathLenConstraint`.**
  RFC 5280 §6.1 calls a certificate self-issued when its subject Name
  equals its issuer Name, which is what a CA re-keying under its own Name
  issues for the new key under the old one. §6.1.4 (l) leaves such a
  certificate out of the count `pathLenConstraint` bounds, and OpenSSL
  follows the RFC. The stricter rule — count every certificate on the
  path — was considered and rejected: it refuses a re-keyed CA's chain
  that every other client accepts, and a public CA re-keys without
  notice. The walk therefore counts, for each issuer, the CA
  certificates it read below it whose subject Name differs from their
  issuer Name (`webpki.c`, `self_issued` and `path_len_admits`;
  `spec/lean/Spec/Webpki.lean`, `selfIssued` and `pathLenAdmits`). Every other
  rule still applies to a self-issued certificate: it is parsed under the
  issuer arm, its validity is checked, and it verifies under the next
  key. The corpus row `rekeyed_intermediate` pins the acceptance and
  `path_len_exceeded` the refusal it does not relax; the differential
  compares both against the spec.
- **A CertificateEntry extension is refused on every entry, with
  `unsupported_extension`.** RFC 9846 §4.5.1 lets a server answer a
  `status_request` or `signed_certificate_timestamp` extension inside an
  entry, and §4.3 says a peer that receives an extension it did not offer
  aborts with `unsupported_extension`. This client offers neither, so an
  entry extension is a reply to a request nobody made, wherever it sits:
  the walk reads every entry's framing, the trailing ones included, and
  refuses a non-empty extensions vector on any of them with that alert
  (`read_entries` in `webpki.c`). Skipping the vector on a trailing entry
  was considered and rejected: the walk would then accept bytes the RFC
  tells it to refuse, and the framing is read either way.

## Verification

What is proved, what is tested, and at what bounds. The rule
[`docs/verification.md`](verification.md) follows holds here: never overclaim.

- **Wycheproof.** Eight suites the new code needs, all present at the pinned
  `WYCHEPROOF_COMMIT`, so no new fetched input needs a hash:
  `rsa_signature_2048_sha256` (259 cases), `_3072_sha256` (259),
  `_4096_sha256` (258), `_2048_sha384` (258), `_4096_sha384` (259),
  `ecdsa_secp384r1_sha384` (504), `ecdsa_secp384r1_sha256` (472) and
  `ecdsa_secp256r1_sha512` (554). The last two are the guard for the
  digest-length rule: they are the cases where digest length and curve order
  disagree in each direction. Wycheproof's `rsa_signature_*` suites are
  PKCS#1 v1.5 verification suites, which is the operation this mode needs.
- **SHA-384 has no Wycheproof suite.** Wycheproof does not test plain hashes.
  Its vectors are RFC 6234 and NIST CAVP, and docs/verification.md says so
  rather than letting "Wycheproof" imply coverage it does not have.
- **Lean spec and theorems.** Every new module gets a spec module, as all 23
  existing C modules do. `spec/lean/` gains mathlib, which unblocks the arithmetic
  theorems `spec/lean/CONTRACT.md` records as blocked: P-256, P-384, the RSA
  lemmas and the X25519 ladder invariants. mathlib v4.33.0 targets
  `leanprover/lean4:v4.33.0`, which `spec/lean/lean-toolchain` already pins, so no
  toolchain moves. P-256 and P-384 theorems are in this work; the X25519 and
  RSA lemmas become newly possible and are filed separately rather than
  absorbed here.
- **Differential testing has an asymmetry worth stating.** Random inputs
  essentially never form a valid signature, so a differential run over
  signature verification exercises the reject path. The accept path rests on
  the Wycheproof vectors above. Hostname matching is the opposite case — a
  pure predicate over a small alphabet, where random sampling covers the
  space meaningfully — and it is where the differential effort goes.
- **CBMC.** A harness per module, at the module's real bound. Two were
  expected to be hard and are called out rather than promised: the
  certificate parser, whose ca-mode counterpart already records no verdict in
  25 minutes for a two-entry formula at 7.1 GB, and the name matcher, whose
  cost grows with roughly the cube of input length. Where a bound cannot be
  reached, docs/verification.md states the partial bound that was reached. The
  walk itself turned out cheap rather than hard, because its harness stubs the
  parser and the verifiers and so keeps every certificate byte out of the
  formula: `webpki_chain` proves 1103 properties in 117 s at 3.0 GB over a
  48-byte entry list (cbmc 6.11.0 with kissat under `/usr/bin/time -l`,
  through `proof/run.sh` on 2026-09-16). What that costs is soundness: the
  stubs answer an unconstrained verdict, so the proof says nothing about which
  chains the walk accepts, and `spec/lean/Spec/Webpki.lean` states that
  property instead.
- **Fixtures.** Two corpora, doing different jobs. The captured chains above
  carry real extension bulk and test the bounds. A generated corpus of 53
  chains — 15 positive (the four shapes above, a P-384 leaf, one wildcard
  match, the two leaf validity boundaries, the two issuer validity boundaries,
  a re-keyed intermediate, an intermediate restricted to the server
  purpose, an anchor that carries its certificate, a root renewed under
  one Name and key, and an entry the walk does not read), 38 negative
  taking one rule each — is
  small, offline and deterministic, and tests the logic. `test/gen_webpki_corpus.py` renders
  both into exact RFC 9846 §4.5.1 `Certificate` message bytes, so a test feeds
  the parser what the wire would. `test/webpki_auth_vectors.h` adds a
  CertificateVerify signature over three of those chains, one per leaf key
  family, which is what `test/webpki_auth_test.c` drives `hsa_server_auth`
  with.
