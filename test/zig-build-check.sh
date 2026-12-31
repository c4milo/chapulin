#!/usr/bin/env bash
# Builds the packaged object both ways, with make and with build.zig, and
# requires the two to agree (docs/decisions.md 69). make lint-zig-build
# runs it in check with no argument, over the default object, the four
# colibri links, stompy's, a SUITE=aesgcm tcp-nonblocking object and colibri's
# QUIC object holding both widening multiplies. check-slow
# runs it with --roster, which adds the configuration of every lib-check
# build in check. Both runs also build colibri's HTTP/2 object with
# build.zig alone for x86-64's baseline CPU, whatever this machine is
# (the cross rows below).
#
# The Zig build runs in bin/zig/consumer/package, a copy of exactly the
# files build.zig.zon's .paths names, because that is what a dependent
# receives.
# Before the copy, .paths must name every library source and header git
# tracks, the Zig API's files, every tools/localize_*.zig file, the
# OpenSSL API's sources, headers and lists of calls, and
# nothing else but the build files, the license and the README.
#
# Both builds must refuse SCRAM=on without HASH=on, and each must give
# that reason (docs/decisions.md 330).
#
# For each configuration, the two objects must have:
#
#   - the same sources: make print-lib-srcs against lib-srcs.txt;
#   - the same defines: make print-lib-def, with the hardware statements the
#     configuration makes, against lib-def.txt;
#   - the same exports: the names nm -g lists as defined, by lib-check's
#     rule;
#   - the same public headers, in one order: make print-lib-headers, which
#     make's chapulin.h includes, against lib-headers.txt, which chapulin.c
#     is translated from;
#   - the same build record: test/build_test.c, compiled under make's
#     defines and linked against the Zig object, must read the record its
#     headers compute, as lib-check requires of make's object.
#
# Then the module the package exports must describe the object it builds
# and carry it (docs/decisions.md 70 and 73). test/zig-consumer, copied to
# bin/zig/consumer around the package, is a Zig project that depends on
# the package as colibri does. For each configuration the script builds
# and runs these programs against the module "chapulin", which carries
# the object:
#
#   - matches.zig, which requires chapulin.c to declare every name the
#     object exports, every function it declares under a ch_ name to be
#     one the object exports or imports, which nm -u lists, and the build
#     record to equal what chapulin.c's translated types compute. The
#     second is what keeps a public header from declaring a call the
#     object lacks, which a program would compile and fail to link.
#     Before it, tools/public-constants.py lists the lengths and caps the
#     public headers' comments name in regions the object compiles, and
#     fails when one is not defined for the consumer; matches.zig then
#     requires chapulin.c to declare and evaluate each one. Then
#     tools/must-use.py requires each public call that returns int to
#     carry CH_MUST_USE, expanded to warn_unused_result.
#   - unit.zig, the API's unit tests: each value's toCfg field by field,
#     the Ticket constructors, the error of every ch_err code, and every
#     declaration the object has, compiled.
#   - for a ROLE=both object, loop.zig, which runs a client and a server of
#     the object against each other through the API, over the r2 chain of
#     test/webpki_corpus.h, which the script copies beside it. In each
#     transport it resumes the ticket of a client with the default
#     values. A client whose takes_tickets is false must set no
#     on_ticket, store no configuration hash and keep no ticket, and its
#     ticket must still resume (docs/decisions.md 132). Under
#     SUITE=aesgcm its tcp-nonblocking loop also has each side write across
#     its AES-GCM write key's ceiling (loop_key_limit.zig). In every
#     object it has the server read one KeyUpdate past the run limit,
#     which read must return as error.KeyUpdateLimit
#     (loop_key_update_run.zig).
#
# matches.zig reads only the headers chapulin.c is translated from, and
# build.zig translates x509_ca.h and drbg.h only for an object that
# exports their call. A C program of any other object can still include
# either one, so where chapulin.c leaves one out, the script translates
# it under the same defines with zig translate-c and holds the result to
# matches.zig's second rule.
#
# Zig keys its cache on the paths of a compile as written. The consumer
# names the package's directory with no "..", so the dependency compiles
# under the paths the package build above used and takes its object from
# the cache.
#
# One Zig cache directory holds the builds of one content of the files an
# #include of the staged package can name, and no other (use_cache below).
# Zig 0.16.0 can install a stale object from a directory that saw two.
# With --cache-of DIR PARENT the script names that directory for the C
# files under DIR, makes it under PARENT, and builds nothing:
# test/zig-cache-check.sh holds the rule through it.
#
# Last, one image links colibri's two Zig objects of different
# transports, the tcp-nonblocking ROLE=both object and the QUIC one, and
# runs each half, as test/lib-pair-check.sh does with make's objects
# (docs/decisions.md 61). It does so twice: from C halves compiled under
# make's defines, and as test/zig-consumer's pair.zig, which imports the
# module of each object and starts a client through each one's API.
#
# Each configuration builds both objects and compares them in a process
# of its own, as many at once as the machine has cores. With every object
# and program built, the seven took 5.1 to 5.3 s on an M-series Mac, and
# the eight took 4.5 to 5.4 s at a load average of 11 to 13. The eight
# left once docs/decisions.md 89 merged the AES rows took 5.4 s at a load
# average of 8, and the seven left once it removed the CHACHA row took 5.0
# to 5.1 s at a load average of 28 to 30.
#
# On a host compiler the script also builds the OpenSSL API with
# build.zig, once for each line of it (docs/decisions.md 365). Its sources
# must be make's OPENSSL_API_SRCS, and its archives must export the line's
# list of calls and no other name. Then zig cc links the layer's tests,
# a configure script's probe and a shared library against the archives,
# and the tests run. zig cc is the linker on purpose: its runtime library
# lacks the names that libgcc alone defines, such as __cpu_model. Last,
# build.zig must refuse the layer over any other configuration.
#
# test/violations.py runs a script by path and reads its exit status.
cd "$(dirname "$0")/.." || exit 1
export LC_ALL=C
# Each row below names what it builds. A recursion that inherited the
# variables of a `make check TRUST=webpki` would build something else.
unset MAKEFLAGS MFLAGS MAKELEVEL
root=$(pwd)
zig=${ZIG:-zig}
cc=${CC:-cc}
out=bin/zig
consumer=$out/consumer
package=$consumer/package
# The Zig cache directory of this run, which use_cache names.
cache=
# How many Zig cache directories a run leaves: its own, and the one the
# run before it used. test/violations.py runs the script on the tree as it
# is and then on one edit, again and again, so the first of each pair finds
# its directory.
caches_kept=2
mk() { make -s --no-print-directory CC="$cc" "$@"; }

# Zig compiles for the macOS version it runs on, and cc links for the
# SDK's; linking for the first keeps ld from warning about each object.
link_flags=()
[ "$(uname)" != Darwin ] || link_flags=("-mmacosx-version-min=$(sw_vers -productVersion)")

# Each configuration: a name, the make variables, and the hardware
# statements it makes, which make takes in CFLAGS and build.zig as options.
# The first is the default object; the next four are the ones colibri
# links: its HTTP/2 client and server objects, and its QUIC object under
# the two trust modes its checks and its interop runner use. Then comes
# stompy's, colibri's TCP object at TX_RECORD=16384 (docs/decisions.md 71
# and 73). Then comes a tcp-nonblocking ROLE=both object under SUITE=aesgcm,
# whose loop writes across each AES-GCM write key's ceiling
# (docs/decisions.md 78). It and the QUIC rows are host objects on the
# M-series Macs and CI's x86_64 runner, which hold the AES instructions,
# and their loops state CH_CPU_CONSTANT_TIME_AES and
# CH_CPU_CONSTANT_TIME_MULTIPLY (fixture.zig's cpuAnswer,
# docs/decisions.md 89), so they run the AES instructions and the native
# copies of the files built on the multiply, the vector Poly1305 among
# them, and every session of theirs runs the vector ChaCha20. AES=extern
# would need a ch_aes_block that encrypts, and hooks.zig's stops the
# program. The next row is stdx's object: the hash calls beside SCRAM's
# (docs/decisions.md 246). The last adds the readers of a certificate's
# fields to it (docs/decisions.md 259).
configs=(
    "default|RAND=extern|"
    "h2|RAND=extern TRANSPORT=tcp-nonblocking ROLE=both TRUST=webpki EXPORTER=on|"
    "h2-server|RAND=extern TRANSPORT=tcp-nonblocking ROLE=server TRUST=none EXPORTER=on|"
    "quic|RAND=extern TRANSPORT=quic-nonblocking ROLE=both TRUST=webpki SUITE=aesgcm KEYLOG=on|"
    "quic-interop|RAND=extern TRANSPORT=quic-nonblocking ROLE=both TRUST=raw-ecdsa SUITE=aesgcm KEYLOG=on|"
    "tx-record|RAND=extern TRUST=webpki TRANSPORT=tcp-nonblocking ROLE=both TX_RECORD=16384|"
    "record-aes|RAND=extern TRANSPORT=tcp-nonblocking ROLE=both TRUST=webpki SUITE=aesgcm|"
    "cnsa2-server|RAND=extern PROFILE=cnsa2 ROLE=server TRUST=none|"
    "hash|RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki SCRAM=on HASH=on|"
    "x509-fields|RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki SCRAM=on HASH=on X509_FIELDS=on|"
    "xchacha20|RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki SCRAM=on HASH=on XCHACHA20=on|"
    "xwing|RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki SCRAM=on HASH=on XWING=on|"
    "aes256-gcm|RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki SUITE=aesgcm XCHACHA20=on XWING=on AES256_GCM=on|"
)
# The configuration of every other lib-check build in check, in its order,
# so every value of every axis meets build.zig at least once. The server
# on AES=extern is a device object, which a host compiler builds when
# HOST_TARGET, the host test's result, is set empty, in make and in
# build.zig alike (docs/decisions.md 89).
roster=(
    "drbg|RAND=drbg|"
    "session|RAND=session TRUST=webpki TRANSPORT=tcp-nonblocking ROLE=both|"
    "ca-rsa|RAND=extern TRUST=ca-rsa|"
    "ca-ecdsa|RAND=extern TRUST=ca-ecdsa|"
    "webpki|RAND=extern TRUST=webpki|"
    "webpki-tcp-nonblocking|RAND=extern TRUST=webpki TRANSPORT=tcp-nonblocking|"
    "quic-raw|RAND=extern TRANSPORT=quic-nonblocking EXPORTER=off|"
    "quic-webpki-both|RAND=extern TRUST=webpki TRANSPORT=quic-nonblocking ROLE=both KEYLOG=on EXPORTER=off|"
    "server|RAND=extern ROLE=server TRUST=none|"
    "server-tcp-nonblocking|RAND=extern ROLE=server TRUST=none TRANSPORT=tcp-nonblocking|"
    "raw-ecdsa-x25519|RAND=extern TRUST=raw-ecdsa KEX=x25519|"
    "mldsa|RAND=extern TRUST=raw-mldsa|"
    "ca-mldsa|RAND=extern TRUST=ca-mldsa|"
    "mldsa-tcp-nonblocking|RAND=extern TRUST=raw-mldsa TRANSPORT=tcp-nonblocking|"
    "ca-mldsa-quic|RAND=extern TRUST=ca-mldsa TRANSPORT=quic-nonblocking|"
    "cnsa2|RAND=extern PROFILE=cnsa2 AES=extern|CH_AES_EXTERN_CONSTANT_TIME"
    "cnsa2-ca|RAND=extern PROFILE=cnsa2 AES=extern TRUST=ca-ecdsa|CH_AES_EXTERN_CONSTANT_TIME"
    "cnsa2-tcp-nonblocking|RAND=extern PROFILE=cnsa2 AES=extern TRANSPORT=tcp-nonblocking|CH_AES_EXTERN_CONSTANT_TIME"
    "cnsa2-quic|RAND=extern PROFILE=cnsa2 AES=extern TRANSPORT=quic-nonblocking|CH_AES_EXTERN_CONSTANT_TIME"
    "cnsa2-mldsa|RAND=extern PROFILE=cnsa2 AES=extern TRUST=raw-mldsa|CH_AES_EXTERN_CONSTANT_TIME"
    "cnsa2-ca-mldsa|RAND=extern PROFILE=cnsa2 AES=extern TRUST=ca-mldsa|CH_AES_EXTERN_CONSTANT_TIME"
    "cnsa2-ca-mldsa-quic|RAND=extern PROFILE=cnsa2 AES=extern TRUST=ca-mldsa TRANSPORT=quic-nonblocking|CH_AES_EXTERN_CONSTANT_TIME"
    "exporter|RAND=extern EXPORTER=on|"
    "dnssec-record|RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki DNSSEC=on|"
    "dnssec-quic|RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki EXPORTER=off DNSSEC=on|"
    "jws-record|RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki DNSSEC=on JWS=on|"
    "jws-quic|RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki EXPORTER=off JWS=on|"
    "scram-record|RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki DNSSEC=on JWS=on SCRAM=on HASH=on|"
    "jws-both|RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki ROLE=both DNSSEC=on JWS=on SCRAM=on HASH=on|"
    "scram-quic|RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki EXPORTER=off SCRAM=on HASH=on|"
    "hash-quic|RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki EXPORTER=off HASH=on|"
    "x509-fields-quic|RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki EXPORTER=off X509_FIELDS=on|"
    "xchacha20-quic|RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki EXPORTER=off XCHACHA20=on|"
    "xwing-quic|RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki EXPORTER=off XWING=on|"
    "aes256-gcm-quic|RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki SUITE=aesgcm EXPORTER=off AES256_GCM=on|"
    "certificate-request|RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki SCRAM=on HASH=on XCHACHA20=on CERTIFICATE_REQUEST=on|"
    "certificate-request-quic|RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki EXPORTER=off CERTIFICATE_REQUEST=on|"
    "server-quic-keylog|RAND=extern ROLE=server TRUST=none TRANSPORT=quic-nonblocking EXPORTER=off KEYLOG=on|"
    "server-aes|RAND=extern ROLE=server TRUST=none SUITE=aesgcm|"
    "server-aes-extern|RAND=extern ROLE=server TRUST=none SUITE=aesgcm AES=extern HOST_TARGET=|CH_AES_EXTERN_CONSTANT_TIME"
    "cnsa2-server-tcp-nonblocking|RAND=extern PROFILE=cnsa2 ROLE=server TRUST=none TRANSPORT=tcp-nonblocking|"
    "cnsa2-server-quic|RAND=extern PROFILE=cnsa2 ROLE=server TRUST=none TRANSPORT=quic-nonblocking|"
)
# Configurations build.zig builds for a target other than this machine's,
# with the -D options after the second bar. make builds only for its own
# cc's target, so these rows compare nothing and require only that the
# Zig build succeeds. The one row builds colibri's HTTP/2 host object for
# x86-64's baseline CPU, which has no AVX-512: rsa_ifma.c compiles there
# only because build.zig adds the evex512 feature to an x86-64 host
# object's target (docs/decisions.md 119), and an arm64 machine runs the
# row too.
cross=(
    "h2-x86-64-baseline|RAND=extern TRANSPORT=tcp-nonblocking ROLE=both TRUST=webpki EXPORTER=on|-Dtarget=x86_64-linux-gnu -Dcpu=baseline"
)
case ${1:-} in
"") ;;
--roster) configs+=("${roster[@]}") ;;
--cache-of)
    [ $# -eq 3 ] || {
        echo "usage: $0 --cache-of DIR PARENT" >&2
        exit 2
    }
    ;;
*)
    echo "usage: $0 [--roster | --cache-of DIR PARENT]" >&2
    exit 2
    ;;
esac

fail() {
    echo "lint-zig-build: $*" >&2
    exit 1
}

# The names an object exports, sorted, by lib-check's rule.
exports() {
    nm -g "$1" | awk '$2 ~ /^[TDSBR]$/ {print $3}' | sed 's/^_//' | sort
}

# The ch_ names an object imports, sorted: the hooks the image defines.
# nm -u prints the name alone on Mach-O and after a U on ELF.
imports() {
    nm -u "$1" | awk '{print $NF}' | sed 's/^_//' | grep '^ch_' | sort -u
}

# Words, one per line, sorted.
sorted() {
    tr ' ' '\n' | sed '/^$/d' | sort
}

same() {
    [ "$2" = "$3" ] && return 0
    diff <(printf '%s\n' "$2") <(printf '%s\n' "$3") >&2
    fail "$1 (< make, > zig)"
}

stage_package() {
    local listed want
    listed=$(sed -n '/\.paths = \.{/,/}/p' build.zig.zon | grep -o '"[^"]*"' | tr -d '"' | sort)
    want=$({
        git ls-files '*.hpp' 'chapulin*.zig' | grep -v /
        git ls-files 'src/*.c' 'src/*.h' 'include/chapulin/*.h'
        git ls-files 'tools/localize_*.zig'
        git ls-files 'openssl/*.c' 'openssl/*.h' 'openssl/*.zig' 'openssl/calls_api*.txt'
        printf '%s\n' build.zig build.zig.zon LICENSE README.md
    } | sort)
    if [ "$listed" != "$want" ]; then
        diff <(printf '%s\n' "$want") <(printf '%s\n' "$listed") >&2
        fail "build.zig.zon's .paths differ from the files a dependent needs (< wanted, > listed)"
    fi
    rm -rf "$consumer"
    mkdir -p "$package"
    # shellcheck disable=SC2086 # one path per word, as .paths lists them
    tar -cf - $listed | tar -xf - -C "$package" || fail "copying the package failed"
    cp test/zig-consumer/* test/webpki_corpus.h test/pem_fixtures.h "$consumer/" || fail "copying test/zig-consumer failed"
}

# The files an #include of the C files under a directory can name,
# sorted: each header, and each source that another file includes, as
# sha3_hw.c includes sha3.c.
include_targets() { # $1 = the directory
    local name
    {
        find "$1" -type f -name '*.h'
        grep -rhoE --include='*.[ch]' '#[[:space:]]*include[[:space:]]*"[^"]+\.c"' "$1" |
            sed 's/.*[/"]\([^/"]*\)"$/\1/' | sort -u | while read -r name; do
            find "$1" -type f -name "$name"
        done
    } | sort -u
}

# Names in cache the Zig cache directory for the C files under a
# directory, makes it under a parent directory, and deletes every other
# one there but the newest caches_kept - 1.
#
# The directory's name holds a hash of the files include_targets lists,
# their names and their bytes, so no directory holds the builds of two
# contents of them. Zig 0.16.0 needs that. A zig build that compiles some
# of an object's sources and takes the others from its cache records the
# headers of the compiled sources alone. A later edit to a header that
# only the other sources include changes no file the record names, and zig
# build installs the object it built before the edit. Two sources with a
# header each show it: build, edit the first source, build, edit the
# second header, build. test/violations.py met it as a verdict that
# differed from run to run. In one directory, after a first build, a
# violation in pem_files.h and then one in tls_write_rules.h ran the
# second on the object of the unedited tree, and reported it unguarded.
#
# A source that nothing includes is not in the hash: zig build names every
# source it compiles before it reads its cache, so an edit to one compiles
# it again in the directory it has.
use_cache() { # $1 = the directory of the C files, $2 = the parent directory
    local sum=sha256sum key dir
    command -v sha256sum > /dev/null 2>&1 || sum="shasum -a 256"
    # A macro in the place of the file name would hide the file from
    # include_targets.
    if grep -rhE --include='*.[ch]' '^[[:space:]]*#[[:space:]]*include' "$1" |
        grep -qvE 'include[[:space:]]*["<]'; then
        fail "an #include under $1 names its file through a macro, which include_targets cannot read"
    fi
    # shellcheck disable=SC2086 # sum is a command and its option
    key=$(include_targets "$1" | xargs $sum | $sum | cut -c1-16)
    [ "${#key}" -eq 16 ] || fail "hashing the files an #include can name failed"
    cache=$2/cache-$key
    mkdir -p "$cache" || fail "making $cache failed"
    # The newest directory is the one this run uses.
    touch "$cache"
    # shellcheck disable=SC2012 # ls orders by time, and each name is cache- and 16 hex digits
    ls -dt "$2"/cache-* | tail -n +$((caches_kept + 1)) | while read -r dir; do
        rm -rf "$dir"
    done
}

if [ "${1:-}" = --cache-of ]; then
    use_cache "$2" "$3"
    printf '%s\n' "$cache"
    exit 0
fi

# The options of one configuration as test/zig-consumer takes them: the
# make variables, then each hardware statement as NAME=true.
zig_row() {
    local v row=$1
    for v in $2; do row="$row $v=true"; done
    printf '%s\n' "$row"
}

# consume NAME PREFIX OPTION...
#
# Builds test/zig-consumer with the given options, and installs its
# program under PREFIX.
consume() {
    local name=$1 prefix=$2
    shift 2
    (cd "$consumer" && "$zig" build --summary none --prefix "$root/$prefix" --cache-dir "$cache" "$@") \
        > "$prefix/zig-consumer.log" 2>&1 || {
        cat "$prefix/zig-consumer.log" >&2
        fail "$name: test/zig-consumer does not build against the package's module and object"
    }
}

# The hardware statements as defines, the way make's CFLAGS carries them.
statement_defs() {
    local v
    for v in $1; do printf -- '-D%s ' "$v"; done
}

# Whether this compiler can build a configuration: SUITE=aesgcm needs a
# host object or AES=extern, which the Makefile probes for and check's
# library builds skip without.
buildable() {
    case " $1 " in
    *" AES=extern "*) true ;;
    *" SUITE=aesgcm "*) [ -n "$host" ] ;;
    # The PROFILE=cnsa2 server is a host object alone (docs/decisions.md 162).
    *" PROFILE=cnsa2 ROLE=server "*) [ -n "$host" ] ;;
    *) true ;;
    esac
}

# build_make NAME MAKE-VARIABLES STATEMENTS
#
# Builds make's object for one configuration, and writes the three lines
# make lib-pair-object prints for it, its path, its defines and its flags,
# to bin/zig/NAME/make-object.txt.
build_make() {
    local name=$1 vars make_cflags=() lines
    read -r -a vars <<< "$2"
    [ -z "$3" ] || make_cflags=("CFLAGS=$lib_cflags $(statement_defs "$3")")
    lines=$(mk -j2 lib-pair-object "${vars[@]}" "${make_cflags[@]}") || fail "$name: make lib-pair-object failed"
    printf '%s\n' "$lines" | tail -n 3 > "$out/$name/make-object.txt"
}

# build_zig NAME MAKE-VARIABLES STATEMENTS
#
# Builds the Zig object of one configuration from the staged package, with
# each make variable and each statement as a -D option.
build_zig() {
    local name=$1 vars statements options=() v
    read -r -a vars <<< "$2"
    read -r -a statements <<< "$3"
    for v in "${vars[@]}"; do options+=("-D$v"); done
    for v in "${statements[@]}"; do options+=("-D$v=true"); done
    (cd "$package" && "$zig" build install lib-lists --summary none --prefix "$root/$out/$name" \
        --cache-dir "$cache" "${options[@]}") > "$out/$name/zig-build.log" 2>&1 || {
        cat "$out/$name/zig-build.log" >&2
        fail "$name: zig build ${options[*]} failed"
    }
}

# build_cross NAME MAKE-VARIABLES ZIG-OPTIONS
#
# Builds the Zig object of one cross row from the staged package, with
# each make variable as a -D option and the row's own options after them.
build_cross() {
    local name=$1 vars options=() v
    read -r -a vars <<< "$2"
    read -r -a options <<< "$3"
    for v in "${vars[@]}"; do options+=("-D$v"); done
    mkdir -p "$out/$name"
    (cd "$package" && "$zig" build install --summary none --prefix "$root/$out/$name" \
        --cache-dir "$cache" "${options[@]}") > "$out/$name/zig-build.log" 2>&1 || {
        cat "$out/$name/zig-build.log" >&2
        fail "$name: zig build ${options[*]} failed"
    }
    [ -s "$out/$name/lib/chapulin.o" ] || fail "$name: zig build ${options[*]} wrote no object"
    echo "lint-zig-build: $name: zig build ${options[*]} builds the object"
}

# The public headers whose calls TRUST, ROLE or RAND decides, so that an
# object of any transport can lack them:
#  - x509_ca.h declares the ca modes' ch_pubkey_from_pem;
#  - pem_files.h declares a server role's ch_chain_from_pem and
#    ch_p256_key_from_pem, and TRUST=webpki's ch_anchors_from_pem;
#  - drbg.h declares RAND=drbg's ch_drbg_seed.
optional_headers=(include/chapulin/x509_ca.h include/chapulin/pem_files.h include/chapulin/drbg.h)

# check_optional_headers NAME ZIG-OBJECT
#
# Translates each of optional_headers that chapulin.c is not translated
# from, under the defines chapulin.c is translated under, and fails when
# the translation declares a ch_ function the object neither exports nor
# imports: the rule matches.zig holds chapulin.c to.
check_optional_headers() {
    local name=$1 provided defines header symbol checked=""
    provided=$({ exports "$2"; imports "$2"; } | sort -u)
    read -r -a defines <<< "$(tr '\n' ' ' < "$out/$name/lib-def.txt")"
    for header in "${optional_headers[@]}"; do
        ! grep -qxF "$header" "$out/$name/lib-headers.txt" || continue
        "$zig" translate-c -lc --cache-dir "$cache" -Isrc -Iinclude/chapulin -Iinclude -I. "${defines[@]}" "$header" \
            > "$out/$name/${header##*/}.zig" 2> "$out/$name/${header##*/}.err" || {
            cat "$out/$name/${header##*/}.err" >&2
            fail "$name: zig translate-c $header failed"
        }
        while read -r symbol; do
            grep -qxF "$symbol" <<< "$provided" ||
                fail "$name: $header declares $symbol, which the object neither exports nor imports"
        done < <(sed -n 's/^pub extern fn \(ch_[A-Za-z0-9_]*\)(.*/\1/p' "$out/$name/${header##*/}.zig")
        checked="$checked $header"
    done
    [ -z "$checked" ] ||
        echo "lint-zig-build: $name: the public headers chapulin.c is not translated from declare no ch_ call the object lacks:$checked"
}

# check NAME MAKE-VARIABLES STATEMENTS
#
# Builds both objects of one configuration and compares them.
check() {
    local name=$1 vars
    read -r -a vars <<< "$2"
    mkdir -p "$out/$name"
    build_make "$@"
    build_zig "$@"
    local make_obj make_defs make_flags zig_obj=$out/$name/lib/chapulin.o
    make_obj=$(sed -n 1p "$out/$name/make-object.txt")
    make_defs=$(sed -n 2p "$out/$name/make-object.txt")
    make_flags=$(sed -n 3p "$out/$name/make-object.txt")

    same "$name: build.zig compiles other sources than make" \
        "$(mk print-lib-srcs "${vars[@]}" | sorted)" "$(sorted < "$out/$name/lib-srcs.txt")"
    same "$name: build.zig passes other defines than make" \
        "$(printf '%s ' "$make_defs" "$(statement_defs "$3")" | sorted)" "$(sorted < "$out/$name/lib-def.txt")"
    same "$name: the Zig object exports other names than make's" "$(exports "$make_obj")" "$(exports "$zig_obj")"
    same "$name: build.zig names other public headers than make" \
        "$(mk print-lib-headers "${vars[@]}" | tr ' ' '\n' | sed '/^$/d')" "$(cat "$out/$name/lib-headers.txt")"

    local def_words flag_words
    read -r -a def_words <<< "$make_defs"
    read -r -a flag_words <<< "$make_flags"
    "$cc" "${flag_words[@]}" "${def_words[@]}" "${link_flags[@]}" -Isrc -Iinclude/chapulin -Iinclude -I. -o "$out/$name/build_test" \
        test/build_test.c "$zig_obj" || fail "$name: test/build_test.c does not link against the Zig object"
    "$out/$name/build_test" > /dev/null ||
        fail "$name: the Zig object's build record disagrees with the headers compiled under make's defines"
    echo "lint-zig-build: $name: the same sources, defines, $(exports "$zig_obj" | wc -l | tr -d ' ') exports and build record as make's object"

    # The lengths and caps the public headers name, each of which the
    # consumer must be able to name too.
    python3 tools/public-constants.py "$cc" "$out/$name/lib-headers.txt" "$out/$name/lib-def.txt" \
        > "$out/$name/constants.txt" ||
        fail "$name: a public header names a constant this object's consumer cannot see"
    # Each public call that returns a result code warns where a caller
    # drops it (result.h's CH_MUST_USE, docs/decisions.md 143).
    local marked
    marked=$(python3 tools/must-use.py "$cc" "$out/$name/lib-headers.txt" "$out/$name/lib-def.txt") ||
        fail "$name: a public call that returns a result code carries no CH_MUST_USE"
    echo "lint-zig-build: $name: the $marked public calls that return int carry CH_MUST_USE"

    local symbol declared=()
    for symbol in $(exports "$zig_obj"); do declared+=("-Dexport=$symbol"); done
    for symbol in $(imports "$zig_obj"); do declared+=("-Dimport=$symbol"); done
    while read -r symbol; do declared+=("-Dconstant=$symbol"); done < "$out/$name/constants.txt"
    zig_row "$2" "$3" > "$out/$name/zig-row.txt"
    # A ROLE=both object has a client and a server to run against each
    # other.
    local both=0
    case " $2 " in
    *" ROLE=both "*) both=1 declared+=("-Dloop") ;;
    esac
    consume "$name" "$out/$name" "-Dobject=$(cat "$out/$name/zig-row.txt")" "${declared[@]}"
    "$out/$name/bin/matches" ||
        fail "$name: the Zig object's build record disagrees with chapulin.c's types"
    echo "lint-zig-build: $name: chapulin.c declares the object's exports, no ch_ call the object lacks, and the $(wc -l < "$out/$name/constants.txt" | tr -d ' ') lengths its headers name, and has the types its build record describes"
    check_optional_headers "$name" "$zig_obj"
    "$out/$name/bin/unit" > "$out/$name/unit.log" 2>&1 || {
        cat "$out/$name/unit.log" >&2
        fail "$name: the API's unit tests failed"
    }
    echo "lint-zig-build: $name: the API's unit tests passed: $(tail -n 1 "$out/$name/unit.log")"
    [ "$both" -eq 1 ] || return 0
    "$out/$name/bin/loop" > "$out/$name/loop.log" 2>&1 || {
        cat "$out/$name/loop.log" >&2
        fail "$name: a client and a server of the object did not run against each other through the API"
    }
    echo "lint-zig-build: $name: $(tail -n 1 "$out/$name/loop.log")"
}

# Compiles test/lib_pair_half.c under the defines and flags of one
# configuration's make object, the way a program compiles its calls to
# that object.
compile_half() {
    local name=$1 def_words flag_words
    read -r -a def_words <<< "$(sed -n 2p "$out/$name/make-object.txt")"
    read -r -a flag_words <<< "$(sed -n 3p "$out/$name/make-object.txt")"
    "$cc" "${flag_words[@]}" "${def_words[@]}" -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -c test/lib_pair_half.c -o "$out/pair-$name.o" ||
        fail "pair: compiling the $name half failed"
}

# Links the h2 and quic Zig objects into one image with a C half for each,
# and runs it. Then builds test/zig-consumer's pair.zig against the same
# two configurations, and runs it.
pair() {
    local image=$out/pair flag_words
    compile_half h2
    compile_half quic
    read -r -a flag_words <<< "$(sed -n 3p "$out/h2/make-object.txt")"
    "$cc" "${flag_words[@]}" -DLIB_PAIR_TCP_NONBLOCKING -DLIB_PAIR_QUIC_NONBLOCKING -DLIB_PAIR_KEYLOG \
        -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -c test/lib_pair_main.c -o "$out/pair-main.o" || fail "pair: compiling the main failed"
    "$cc" "${link_flags[@]}" -o "$image" "$out/pair-main.o" "$out/pair-h2.o" "$out/pair-quic.o" \
        "$out/h2/lib/chapulin.o" "$out/quic/lib/chapulin.o" ||
        fail "pair: one image does not link the tcp-nonblocking ROLE=both object beside the QUIC one"
    "./$image" || fail "pair: the image exited $?"
    echo "lint-zig-build: one image links colibri's tcp-nonblocking ROLE=both and QUIC objects, and each half ran"

    mkdir -p "$out/zig-pair"
    consume "zig pair" "$out/zig-pair" "-Dh2=$(cat "$out/h2/zig-row.txt")" "-Dquic=$(cat "$out/quic/zig-row.txt")"
    "$out/zig-pair/bin/pair" || fail "zig pair: the program exited $?"
    echo "lint-zig-build: one Zig program imports the modules of colibri's tcp-nonblocking ROLE=both and QUIC objects, links both objects, and each half ran"

    # docs/decisions.md 245: the one module of both nonblocking objects,
    # which defines ch_assert_fail for a program that defines none.
    mkdir -p "$out/zig-both"
    consume "zig both" "$out/zig-both" "-Dboth=RAND=session TRANSPORT=nonblocking ROLE=both TRUST=webpki EXPORTER=on"
    if "$out/zig-both/bin/both" > "$out/zig-both/both.log" 2>&1; then
        fail "zig both: the program ran past the module's ch_assert_fail"
    fi
    grep -q "chapulin assertion failed: both (both.zig:1)" "$out/zig-both/both.log" ||
        fail "zig both: the module's ch_assert_fail did not stop the program with its condition"
    "$out/zig-both/bin/both_hook" > "$out/zig-both/both_hook.log" 2>&1 || fail "zig both: both_hook exited $?"
    grep -q "both_hook: the program's hook ran: both_hook (both_hook.zig:2)" "$out/zig-both/both_hook.log" ||
        fail "zig both: the module's ch_assert_fail did not call the program's chapulinAssertFail"
    echo "lint-zig-build: one module of both nonblocking objects links both, defines ch_assert_fail, and calls a program's chapulinAssertFail"
}

# Waits for every check started so far, prints each one's output in the
# order it started, and clears the lists. Returns 1 when any check failed.
# SCRAM's H() and HMAC() are hash.h's ch_sha256_hash and ch_hmac
# (docs/decisions.md 330). So make and build.zig must each refuse
# SCRAM=on without HASH=on, with that reason and no other error. The hash
# row above builds the same configuration with HASH=on in both.
refused_scram_alone() {
    local vars=(RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki SCRAM=on) options=() v
    local log=$out/scram-alone.log reason="SCRAM=on needs HASH=on"
    for v in "${vars[@]}"; do options+=("-D$v"); done
    if mk print-lib-def "${vars[@]}" > "$log" 2>&1; then
        fail "scram-alone: make takes SCRAM=on without HASH=on"
    fi
    grep -q "$reason" "$log" || fail "scram-alone: make refuses SCRAM=on for another reason: $(head -n 1 "$log")"
    if (cd "$package" && "$zig" build lib-lists --summary none --prefix "$root/$out/scram-alone" \
        --cache-dir "$cache" "${options[@]}") > "$log" 2>&1; then
        fail "scram-alone: build.zig takes SCRAM=on without HASH=on"
    fi
    grep -q "$reason" "$log" || fail "scram-alone: build.zig refuses SCRAM=on for another reason: $(head -n 1 "$log")"
    echo "lint-zig-build: scram-alone: make and build.zig each refuse SCRAM=on without HASH=on"
}

# openssl_api LINE
#
# Builds the OpenSSL API at one line with build.zig, and links it as a
# program does.
openssl_api() {
    local line=$1 name=openssl-api-$1 dir=$out/openssl-api-$1
    local program=(-std=c11 -D_DEFAULT_SOURCE "-DCH_OPENSSL_API=$line" -Iopenssl/include)
    mkdir -p "$dir"
    build_zig "$name" "$openssl_axes OPENSSL_API=$line" ""
    same "$name: openssl/library.zig compiles other sources than make" \
        "$(mk print-openssl-api-srcs | sorted)" "$(sorted < "$dir/openssl-api-srcs.txt")"
    same "$name: libssl.a exports other names than openssl/calls_api$line.txt (< listed, > exported)" \
        "$(sort "openssl/calls_api$line.txt")" "$(exports "$dir/lib/libssl.a")"
    [ -z "$(imports "$dir/lib/libssl.a")" ] || fail "$name: libssl.a imports a chapulin hook from its program"
    cmp -s "$dir/lib/libssl.a" "$dir/lib/libcrypto.a" || fail "$name: libcrypto.a is not a copy of libssl.a"
    "$zig" cc "${program[@]}" -o "$dir/openssl_api_test" test/openssl_api_test.c "$dir/lib/libssl.a" ||
        fail "$name: zig cc does not link the layer's tests against libssl.a"
    "$dir/openssl_api_test" test/openssl_api_fixtures > "$dir/test.log" 2>&1 || {
        tail -n 20 "$dir/test.log" >&2
        fail "$name: the layer's tests failed over the archive build.zig made"
    }
    printf 'char SSL_new(void);\nint main(void) { return SSL_new(); }\n' > "$dir/probe.c"
    "$zig" cc -o "$dir/probe" "$dir/probe.c" "-L$dir/lib" -lssl -lcrypto ||
        fail "$name: a configure probe of SSL_new does not link with zig cc"
    [ "$(uname)" = Darwin ] ||
        "$zig" cc -shared -o "$dir/probe.so" -Wl,--whole-archive "$dir/lib/libssl.a" -Wl,--no-whole-archive ||
        fail "$name: a shared library cannot link libssl.a"
    echo "lint-zig-build: $name: make's sources, the list's $(exports "$dir/lib/libssl.a" | wc -l | tr -d ' ') calls, and $(tail -n 1 "$dir/test.log")"
}

# build.zig must refuse the layer over another configuration, with that
# reason.
refused_openssl_axes() {
    local log=$out/openssl-axes.log row vars options v
    # KEYLOG=on is one axis more: the archives would import ch_keylog.
    for row in "RAND=session TRUST=webpki" "$openssl_axes KEYLOG=on"; do
        options=()
        read -r -a vars <<< "$row"
        for v in "${vars[@]}"; do options+=("-D$v"); done
        if (cd "$package" && "$zig" build lib-lists --summary none --prefix "$root/$out/openssl-axes" \
            --cache-dir "$cache" "${options[@]}" -DOPENSSL_API=3) > "$log" 2>&1; then
            fail "openssl-axes: build.zig builds the OpenSSL API over [$row]"
        fi
        grep -q "OPENSSL_API=3 sits on one configuration" "$log" ||
            fail "openssl-axes: build.zig refuses [$row] for another reason: $(head -n 1 "$log")"
    done
    echo "lint-zig-build: openssl-axes: build.zig refuses the OpenSSL API over another configuration"
}

collect() {
    local i status=0
    for i in "${!names[@]}"; do
        wait "${pids[$i]}" || status=1
        cat "$out/${names[$i]}.out"
    done
    names=()
    pids=()
    return "$status"
}

command -v "$zig" > /dev/null || fail "$zig is missing; the pin is ZIG_VERSION in tools/toolchain.env"
mkdir -p "$out"
stage_package
use_cache "$consumer" "$root/$out"
host=$(mk print-host-target)
lib_cflags=$(mk print-lib-cflags)
openssl_axes=$(mk print-openssl-api-axes)
# A compiler that fails the host test gets the host refusal first.
[ -z "$host" ] || refused_scram_alone
[ -z "$host" ] || refused_openssl_axes
jobs=$(getconf _NPROCESSORS_ONLN 2> /dev/null || echo 4)
names=()
pids=()
rc=0
skipped=""
for row in "${configs[@]}"; do
    IFS='|' read -r name vars statements <<< "$row"
    if ! buildable "$vars"; then
        echo "SKIP lint-zig-build $name: $cc cannot build [$vars]"
        skipped="$skipped $name"
        continue
    fi
    check "$name" "$vars" "$statements" > "$out/$name.out" 2>&1 &
    names+=("$name")
    pids+=("$!")
    [ ${#pids[@]} -lt "$jobs" ] || collect || rc=1
done
for row in "${cross[@]}"; do
    IFS='|' read -r name vars options <<< "$row"
    build_cross "$name" "$vars" "$options" > "$out/$name.out" 2>&1 &
    names+=("$name")
    pids+=("$!")
    [ ${#pids[@]} -lt "$jobs" ] || collect || rc=1
done
if [ -n "$host" ]; then
    for line in 3 4; do
        openssl_api "$line" > "$out/openssl-api-$line.out" 2>&1 &
        names+=("openssl-api-$line")
        pids+=("$!")
        [ ${#pids[@]} -lt "$jobs" ] || collect || rc=1
    done
else
    echo "SKIP lint-zig-build openssl-api: $cc fails the host test"
fi
collect || rc=1
[ "$rc" -eq 0 ] || exit 1
case " $skipped " in
*" quic "*) echo "SKIP lint-zig-build pair: $cc cannot build the QUIC object" ;;
*) pair ;;
esac
