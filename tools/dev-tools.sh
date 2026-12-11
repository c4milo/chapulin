#!/usr/bin/env bash
# Installs the tools `make check` and `make check-slow` run, on a
# development machine or in a cloud session: what CI's jobs install, at the
# versions tools/toolchain.env pins, with the scripts CI runs
# (.github/actions/*/install.sh). `make dev-tools` installs the first list,
# and `make dev-tools-slow` installs both lists.
#
#   tools/dev-tools.sh            installs every tool of the first list
#   tools/dev-tools.sh slow       installs every tool of both lists
#   tools/dev-tools.sh zig cbmc   installs the named tools
#   tools/dev-tools.sh env        prints the PATH a shell needs, and installs
#                                 nothing
#   tools/dev-tools.sh link DIR   links the commands of both lists into DIR,
#                                 and installs nothing
#
# The first list, by the name an argument takes, each in CI's place:
#
#   - llvm: clang, lld, clang-tidy, clang-format and llvm of LLVM_MAJOR,
#     from apt.llvm.org
#   - zig: ~/zig
#   - cppcheck: ~/cppcheck-inst, built from its source
#   - shellcheck: ~/shellcheck-inst
#   - semgrep: ~/semgrep-inst, a Python environment of its own, from
#     .semgrep/requirements.txt with its hashes
#   - cbmc: the release's .deb
#   - lean: elan into ~/.elan, then Mathlib's compiled files into
#     spec/lean/.lake
#   - commitlint: tools/node_modules, with npm ci
#
# The second list holds what the slow, mutants and prove jobs install
# beyond the first, for make check-slow:
#
#   - openssl: ~/openssl-inst, built from its source, for test/e2e.sh
#   - arm-gnu: the Arm GNU toolchain in ~/armtc, for the violations that
#     make lint-wide-multiply-gcc catches
#   - rust: the release of RUST_VERSION, with rustup, for test/e2e.sh
#   - qemu: qemu-system-arm, with apt, for test/qemu-m3.sh
#   - kissat: ~/kissat-inst, for make prove
#
# Two more install by name alone, because neither check runs them:
#
#   - valgrind: ~/valgrind-inst, for make insn-gate-host and make ct-taint
#   - sde: ~/sde, for make insn-gate-sde
#
# Go is in no list: CI installs it with actions/setup-go, and
# tools/toolchain.env pins no hash of it.
#
# Each download is checked against its pinned hash before it is unpacked
# or run, by the script that downloads it. A tool that is at its pin
# already is left as it is. Where a machine cannot download the source
# archive of cppcheck or kissat, the script makes that archive from a
# clone of the pinned tag, and the same hash check holds it.
#
# No C compiler is in either list. make check compiles with cc, and CI's
# is the gcc of Ubuntu 26.04. An older gcc can refuse a source that CI's
# compiles: gcc 13.3 stops at a warning in test/aead_avx512_equiv_test.c
# that gcc 14.2 does not give. Name a newer one, as in make check
# CC=gcc-14.
#
# The scripts are CI's, so they need what a runner has: x86-64 Linux with
# apt and sudo, and curl, wget, gpg, cmake, a C compiler, python3 and npm.
# rust needs rustup, which a runner has too.
# The script stops and names what is missing. On another system, install
# by hand the versions tools/toolchain.env pins: make lint-toolchain names
# each tool that differs.
#
# CI puts each place on PATH through GITHUB_PATH. A shell does it with:
#
#   eval "$(tools/dev-tools.sh env)"
#
# A shell that cannot run that line finds the commands of both lists after
# tools/dev-tools.sh link DIR, where DIR is a directory on its PATH, such
# as /usr/local/bin.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
# shellcheck source=tools/toolchain.env
. tools/toolchain.env

CHECK_TOOLS=(llvm zig cppcheck shellcheck semgrep cbmc lean commitlint)
SLOW_TOOLS=(openssl arm-gnu rust qemu kissat)
# The places CI adds to PATH, and semgrep's environment.
PLACES=("$HOME/zig" "$HOME/cppcheck-inst/bin" "$HOME/shellcheck-inst" "$HOME/semgrep-inst/bin"
    "$HOME/.elan/bin" "$HOME/kissat-inst" "$HOME/valgrind-inst/bin" "$HOME/openssl-inst/bin"
    "$HOME/armtc/bin")
# The commands of both lists that those places hold. Semgrep's environment
# gives semgrep alone, because its python would hide the machine's. The
# Arm GNU toolchain's commands are each file arm-none-eabi-* of its place.
COMMANDS=("$HOME/zig/zig" "$HOME/cppcheck-inst/bin/cppcheck" "$HOME/shellcheck-inst/shellcheck"
    "$HOME/semgrep-inst/bin/semgrep" "$HOME/.elan/bin/elan" "$HOME/.elan/bin/lake"
    "$HOME/.elan/bin/lean" "$HOME/kissat-inst/kissat" "$HOME/openssl-inst/bin/openssl")
WORK=""

usage() {
    sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'
}

# The lines a shell evaluates to find the installed tools: the places that
# exist, before the PATH it has, and the two variables CI sets.
print_env() {
    local place path=""
    for place in "${PLACES[@]}"; do
        if [ -d "$place" ]; then
            path="$path$place:"
        fi
    done
    printf 'export PATH="%s%s"\n' "$path" "\$PATH"
    if [ -d "$HOME/valgrind-inst/include" ]; then
        printf 'export VALGRIND_INCLUDE="%s"\n' "$HOME/valgrind-inst/include"
    fi
    if [ -x "$HOME/sde/sde64" ]; then
        printf 'export SDE64="%s"\n' "$HOME/sde/sde64"
    fi
}

# Links each installed command of both lists into a directory.
link_commands() { # $1 = the directory
    local command
    if [ ! -d "$1" ]; then
        echo "dev-tools: link: $1 is not a directory" >&2
        return 2
    fi
    for command in "${COMMANDS[@]}" "$HOME"/armtc/bin/arm-none-eabi-*; do
        if [ -x "$command" ]; then
            ln -sf "$command" "$1/"
        fi
    done
}

# Stops unless this is the system CI's install scripts run on, with the
# commands they call.
require_runner() {
    local name missing=()
    if [ "$(uname -s)" != Linux ] || [ "$(uname -m)" != x86_64 ] || ! command -v apt-get >/dev/null; then
        echo "dev-tools: CI's install scripts run on x86-64 Linux with apt, and this is" \
            "$(uname -s) $(uname -m)." >&2
        echo "dev-tools: install by hand the versions tools/toolchain.env pins;" \
            "make lint-toolchain names each tool that differs." >&2
        exit 1
    fi
    for name in sudo curl wget gpg cmake cc make python3 npm tar xz sha256sum; do
        if ! command -v "$name" >/dev/null; then
            missing+=("$name")
        fi
    done
    if [ "${#missing[@]}" -gt 0 ]; then
        echo "dev-tools: missing ${missing[*]}, which CI's install scripts call" >&2
        exit 1
    fi
}

# Runs one of CI's install scripts as its action.yml does: in a directory
# of its own, which is its RUNNER_TEMP. GITHUB_PATH and GITHUB_ENV are
# files that nothing reads, because print_env names the places.
ci_install() { # $1 = the action; the rest = NAME=value, the inputs its action.yml passes
    local action=$1
    shift
    (cd "$WORK" && env RUNNER_TEMP="$WORK" GITHUB_PATH="$WORK/github-path" \
        GITHUB_ENV="$WORK/github-env" "$@" bash "$ROOT/.github/actions/$action/install.sh")
}

# Whether a command's version output holds the pin.
at_pin() { # $1 = the pin's text; the rest = the command that prints the version
    local pin=$1
    shift
    grep -qF -- "$pin" < <("$@" 2>/dev/null)
}

# Writes the archive GitHub serves for a tag, from a clone of the tag: the
# tag's files under one directory, as a tar file that gzip -n packs. A cloud
# session's proxy serves a public repository's git reads and refuses its
# archive download. The install script checks the file against the pinned
# hash, as it checks a download.
archive_from_git() { # $1 = owner/repository, $2 = the tag, $3 = the archive's directory, $4 = the file
    local clone=$WORK/clone-${1##*/}
    rm -rf "$clone"
    GIT_LFS_SKIP_SMUDGE=1 git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$2" \
        "https://github.com/$1" "$clone"
    git -C "$clone" archive --format=tar --prefix="$3/" "$2" | gzip -n >"$4"
}

install_llvm() {
    ci_install install-llvm MAJOR="$LLVM_MAJOR" SHA256="$LLVM_KEY_SHA256" \
        WITH_CLANG_TIDY=true WITH_CLANG_FORMAT=true WITH_LLVM=true
}

install_zig() {
    if [ "$("$HOME/zig/zig" version 2>/dev/null || true)" = "$ZIG_VERSION" ]; then
        return 0
    fi
    ci_install install-zig VERSION="$ZIG_VERSION" SHA256="$ZIG_LINUX_X86_64_SHA256"
}

install_cppcheck() {
    local inputs=(VERSION="$CPPCHECK_VERSION" SHA256="$CPPCHECK_SHA256")
    if at_pin "$CPPCHECK_VERSION" "$HOME/cppcheck-inst/bin/cppcheck" --version; then
        return 0
    fi
    if ! ci_install install-cppcheck "${inputs[@]}"; then
        echo "dev-tools: cppcheck: making the archive from a clone of the tag" >&2
        archive_from_git danmar/cppcheck "$CPPCHECK_VERSION" "cppcheck-$CPPCHECK_VERSION" \
            "$WORK/cppcheck-$CPPCHECK_VERSION.tar.gz"
        ci_install install-cppcheck "${inputs[@]}"
    fi
}

# check.yml installs shellcheck in a step of its own, with these commands.
install_shellcheck() {
    local dir=$HOME/shellcheck-inst tarball
    if at_pin "version: $SHELLCHECK_VERSION" "$dir/shellcheck" --version; then
        return 0
    fi
    tarball="shellcheck-v$SHELLCHECK_VERSION.linux.x86_64.tar.xz"
    mkdir -p "$dir"
    curl -fsSL -o "$WORK/$tarball" \
        "https://github.com/koalaman/shellcheck/releases/download/v$SHELLCHECK_VERSION/$tarball"
    echo "$SHELLCHECK_SHA256  $WORK/$tarball" | sha256sum -c -
    tar xJf "$WORK/$tarball" -C "$dir" --strip-components=1 \
        "shellcheck-v$SHELLCHECK_VERSION/shellcheck"
}

# check.yml installs semgrep with pip into the runner's Python. A
# development machine's Python may refuse that, so semgrep gets an
# environment of its own. The hashes of the requirements file hold each
# package.
install_semgrep() {
    local dir=$HOME/semgrep-inst
    python3 -m venv "$dir"
    "$dir/bin/pip" install --quiet --require-hashes -r .semgrep/requirements.txt
    "$dir/bin/semgrep" --version
}

# dpkg installs the .deb and none of the packages it depends on. A runner
# holds them. Where a machine does not, apt installs them, and the pin
# check below still decides.
install_cbmc() {
    if at_pin "$CBMC_VERSION" cbmc --version; then
        return 0
    fi
    if ! ci_install install-cbmc VERSION="$CBMC_VERSION" SHA256="$CBMC_DEB_SHA256"; then
        sudo apt-get -y -q -f install
    fi
    at_pin "$CBMC_VERSION" cbmc --version || {
        echo "dev-tools: cbmc is not the pinned $CBMC_VERSION" >&2
        return 1
    }
}

install_lean() {
    ci_install install-elan SHA256="$ELAN_INIT_SHA256"
    (cd spec/lean && PATH="$HOME/.elan/bin:$PATH" bash "$ROOT/.github/actions/fetch-mathlib/fetch.sh")
}

install_commitlint() {
    npm ci --prefix tools
}

# The slow job builds the release and puts it on PATH ahead of the
# runner's OpenSSL 3.0, then probes it.
install_openssl() {
    if ! at_pin "OpenSSL $OPENSSL_VERSION " "$HOME/openssl-inst/bin/openssl" version; then
        ci_install install-openssl VERSION="$OPENSSL_VERSION" SHA256="$OPENSSL_SHA256"
    fi
    PATH="$HOME/openssl-inst/bin:$PATH" bash "$ROOT/.github/actions/install-openssl/probe.sh"
}

# The mutants job puts ~/armtc/bin on PATH, where M3_CC in
# test/platforms.mk finds arm-none-eabi-gcc. The compiler writes the
# release's name with a capital R.
install_arm_gnu() {
    if grep -qiF -- "$ARM_GNU_VERSION" < <("$HOME/armtc/bin/arm-none-eabi-gcc" --version 2>/dev/null); then
        return 0
    fi
    ci_install install-arm-gnu VERSION="$ARM_GNU_VERSION" SHA256="$ARM_GNU_LINUX_SHA256"
}

# The slow job runs rustup with these arguments, then makes the release the
# default. test/e2e.sh names the release in RUSTUP_TOOLCHAIN, so this
# script leaves the default of the machine as it is.
install_rust() {
    if ! command -v rustup >/dev/null; then
        echo "dev-tools: rust needs rustup, which installs the release" >&2
        return 1
    fi
    rustup toolchain install "$RUST_VERSION" --profile minimal
}

# The slow job installs the package with this action, and no pin names a
# version of it.
install_qemu() {
    if command -v qemu-system-arm >/dev/null; then
        return 0
    fi
    ci_install apt-install PACKAGES=qemu-system-arm ARCHIVES="$WORK/apt-archives"
}

install_kissat() {
    local inputs=(VERSION="$KISSAT_VERSION" SHA256="$KISSAT_SHA256")
    if ! ci_install install-kissat "${inputs[@]}"; then
        echo "dev-tools: kissat: making the archive from a clone of the tag" >&2
        archive_from_git arminbiere/kissat "$KISSAT_VERSION" "kissat-$KISSAT_VERSION" \
            "$WORK/kissat.tar.gz"
        ci_install install-kissat "${inputs[@]}"
    fi
}

install_valgrind() {
    if at_pin "valgrind-$VALGRIND_VERSION" "$HOME/valgrind-inst/bin/valgrind" --version; then
        return 0
    fi
    ci_install install-valgrind VERSION="$VALGRIND_VERSION" SHA256="$VALGRIND_SHA256"
}

install_sde() {
    if at_pin "${SDE_VERSION%%-*}" "$HOME/sde/sde64" -version; then
        return 0
    fi
    ci_install install-sde VERSION="$SDE_VERSION" DOWNLOAD_ID="$SDE_DOWNLOAD_ID" SHA256="$SDE_SHA256"
}

main() {
    local name names=("$@")
    case "${1:-}" in
    env)
        print_env
        return 0
        ;;
    link)
        if [ "$#" -ne 2 ]; then
            echo "dev-tools: link takes one directory" >&2
            return 2
        fi
        link_commands "$2"
        return 0
        ;;
    slow)
        names=("${CHECK_TOOLS[@]}" "${SLOW_TOOLS[@]}")
        ;;
    -h | --help)
        usage
        return 0
        ;;
    esac
    if [ "${#names[@]}" -eq 0 ]; then
        names=("${CHECK_TOOLS[@]}")
    fi
    for name in "${names[@]}"; do
        if ! declare -F "install_${name//-/_}" >/dev/null; then
            echo "dev-tools: no tool named $name; tools/dev-tools.sh --help lists them" >&2
            return 2
        fi
    done
    require_runner
    WORK=$(mktemp -d)
    trap 'rm -rf "$WORK"' EXIT
    for name in "${names[@]}"; do
        echo "dev-tools: $name" >&2
        "install_${name//-/_}"
    done
    echo "dev-tools: installed ${names[*]}. A shell finds them after:" \
        "eval \"\$(tools/dev-tools.sh env)\"" >&2
}

main "$@"
