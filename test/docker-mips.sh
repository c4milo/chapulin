#!/usr/bin/env bash
# Runs the mips CI lane locally: lint-wide-multiply-gcc under Bootlin's
# pinned mips32 gcc, then the cross-check roster built with it for
# mips32r2 and run under qemu-mips user mode, inside an x86_64 ubuntu
# container (the toolchain ships x86_64 host binaries). Mirrors the mips
# job in .github/workflows/check.yml; tools/toolchain.env pins the
# toolchain and the container. The toolchain download lands in
# bin/mipstc-docker.tar.xz and is reused. Needs docker (OrbStack works);
# skips without it.
set -euo pipefail

if [ "${1:-}" != "--inside" ]; then
    cd "$(dirname "$0")/.."
    # shellcheck source=tools/toolchain.env
    . tools/toolchain.env
    command -v docker >/dev/null 2>&1 || {
        echo "SKIP mips local lane: docker not available" >&2
        exit 0
    }
    exec docker run --rm --platform linux/amd64 \
        -e "MIPS_TC_VERSION=$MIPS_TC_VERSION" \
        -e "MIPS_TC_SHA256=$MIPS_TC_SHA256" \
        -v "$PWD":/src -w /src "ubuntu@$UBUNTU_DIGEST" \
        bash /src/test/docker-mips.sh --inside
fi

# ---- inside the container from here on ----
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null
apt-get install -y -q make python3 git ca-certificates curl xz-utils \
    libarchive-tools qemu-user >/dev/null

# The tarball stays in bin/, and the toolchain unpacks into the
# container's own file system: the sysroot holds names that differ in case
# alone, which a macOS volume cannot hold side by side. bsdtar unpacks it,
# because GNU tar in Ubuntu 26.04 opens each path with the openat2 call,
# and Rosetta has no openat2 (docs/decisions.md 92).
archive=/src/bin/mipstc-docker.tar.xz
if ! echo "${MIPS_TC_SHA256:?}  $archive" | sha256sum -c - >/dev/null 2>&1; then
    url="https://toolchains.bootlin.com/downloads/releases/toolchains/mips32/tarballs/mips32--glibc--${MIPS_TC_VERSION:?}.tar.xz"
    # A fresh checkout has no bin/, and curl writes into no directory it
    # did not find.
    mkdir -p /src/bin
    curl -sSL -o "$archive" "$url"
    echo "${MIPS_TC_SHA256:?}  $archive" | sha256sum -c -
fi
tc=/opt/mipstc
mkdir -p "$tc"
bsdtar -xJf "$archive" -C "$tc" --strip-components=1

# The same two steps the CI job runs, in its order: lint-wide-multiply-gcc
# under this gcc -- both mips32r2 specs match its -dumpmachine, and the -O2 one
# holds poly1305.c at the two madd it records
# (https://github.com/c4milo/chapulin/issues/122) -- then the suites.
# test/violations/inv16-widemul-compare-carries.violation names this
# script as its catch target for the same reason, and
# test/violations/inv16-quic-pn-window-64bit-shift.violation for the -Os
# spec's count of calls to libgcc's 64-bit shift routines.
make lint-wide-multiply-gcc WIDEMUL_GCC="$tc/bin/mips-linux-gcc"
make cross-check CROSS="$tc/bin/mips-linux-" RUNNER=qemu-mips CROSS_EXTRA=-march=mips32r2
