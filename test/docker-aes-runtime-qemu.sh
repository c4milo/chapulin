#!/usr/bin/env bash
# Runs test/aes-runtime-qemu.sh inside an ubuntu container: a host
# object's rows under each ch_cfg.cpu value, run under qemu-x86_64 and
# qemu-aarch64 on CPU models without the instructions the value does not
# name (docs/decisions.md 81, 89, 90, 93 and 94). It hands that script its
# own argument, which runs one part of it: "x86-kernels" builds and runs
# bin/x86_kernels_test alone, which counts the calls into the x86-64
# kernels; "sha2-equiv" bin/sha2_equiv_test alone, for x86-64 and for
# arm64, which holds sha256_hw.c and sha512_hw.c to the portable code on
# the instructions qemu's max models have; "sha512-avx2"
# bin/sha2_equiv_test, bin/sha512_test_host and bin/hkdf384_test_host
# alone, for x86-64, which hold sha512_avx2.c's kernel to the portable
# code and run the published vectors on it; "sha512-stack" make
# lint-stack-run for the x86-64 host object that holds that kernel, and
# bin/sha2_equiv_test alone as clang builds it for x86-64, which
# measures the stack the two SHA-512 compression functions write under
# the compiler whose frames are the deepest; "sha3-stack"
# bin/sha3_equiv_test_host and bin/sha3_hw_equiv_test alone, for x86-64
# with the frame pointer under gcc and clang, which search the stack each
# SHA-3 call leaves;
# "arm64-hash-count" the three
# counting binaries for arm64, which alone compiles the SHA-512 entries;
# "p256-equiv" bin/p256_equiv_test alone, for x86-64 and for arm64,
# which holds the wide P-256 files to the files under their own names on
# the two forms of their carry steps that gcc reads; "keccak"
# bin/sha3_hw_equiv_test and bin/mlkem_hw_equiv_test alone, which clang
# builds for arm64, the one object that holds Keccak on the SHA-3
# instructions; "aes-equiv" bin/aes_equiv_test alone, for x86-64 and for
# arm64, which holds aes_hw.c's two key expansions to the table and
# searches the stack each leaves; "ghash-equiv" bin/ghash_equiv_test
# alone, for arm64, which holds gcm_arm64.c's whole AEAD to gcm.c and
# searches the stack each seal and open leaves; "mldsa-vector"
# bin/mldsa_vector_equiv_test and bin/mldsa_runtime_test alone, for arm64
# and for x86-64, which hold ML-DSA-87's lanes to the loops and count the
# calls into them under each ch_cfg.cpu value; "mldsa-avx2"
# bin/mldsa_avx2_equiv_test alone, for x86-64, which holds ML-DSA-87's
# four-way sampler of A to mld_sample_ntt; "rsa-ifma-callers"
# bin/tcp_blocking_loop_host and bin/webpki_auth_host alone, for x86-64,
# which count the RSA public operations each caller of the verifiers
# sends to AVX-512 IFMA; and
# "rsa-ifma" bin/webpki_loop_aes alone for x86-64, whose server runs
# ch_srv_check with and without CH_CPU_AVX512_IFMA on a model without
# AVX-512 IFMA; and "rsa-addcarry" bin/rsa_addcarry_equiv_test and
# bin/rsa_sign_equiv_test alone, which gcc builds for x86-64 on
# rsa_mont64_addcarry.c's rows; "p256-arm64" bin/p256_arm64_equiv_test,
# bin/p256_arm64_verify_equiv_test and bin/widemul_runtime_test alone,
# which gcc builds for arm64 over p256_arm64_asm.h; and "vector-neon"
# bin/chacha20_equiv_test and bin/poly1305_equiv_test alone, for arm64,
# which hold the NEON ChaCha20 and Poly1305 to the portable loops and
# search the stack each call leaves; and "sve2" bin/chacha20_equiv_test
# alone, for arm64 as clang builds it, which holds chacha20_sve2.c's copy
# to the portable loop at each SVE vector length; and "keccak-neon"
# bin/keccak_neon_equiv_test and bin/mldsa_runtime_test alone, for arm64,
# which hold the two-way and three-way Keccak, its samplers and the secret
# streams to the proven code;
# and "sha3-device" bin/sha3_equiv_test alone as a device object builds
# it, for x86-64 and arm64 under gcc and clang and for mips32r2 under
# gcc, which measures how deep sha3.c's bodies write below their entries
# and searches the stack each SHA-3 call leaves.
# The mips job in .github/workflows/check.yml runs this script with no
# argument. The x86-64 runner's libc.a is the amd64v3 build, which holds
# BMI and AVX2 instructions, and the container's is the amd64 build.
# tools/toolchain.env pins the container, the gcc and the Bootlin mips gcc.
# The container's apt supplies clang, the cross gcc and qemu-user.
#
# The container runs on the host's architecture, and the script compiles
# for the other one with the cross gcc: x86_64-linux-gnu-gcc on an arm64
# host and aarch64-linux-gnu-gcc on an x86-64 one. A container of the other
# architecture would run gcc under emulation, about ten times slower. Each
# qemu emulates the same CPU model on either host.
#
# test/violations/inv26-runtime-initial-seal-ignores-answer.violation
# names this script with "x86-loops" as its catch target, as does the
# violation that hashes a client's transcript under bits its caller never
# set, and the violation that runs ML-KEM's hashes on the SHA-3
# instructions without the bit names it with "arm64-loops". The
# violations of chacha20.c's use_avx2 and gcm_vaes.h's gcm_use_vaes name
# it with "x86-kernels", the violations of sha256_hw.c's and sha512_hw.c's
# constants and wipes with "sha2-equiv", the violations of
# sha512_avx2.c's kernel with "sha512-avx2", the violations of that
# kernel's frame budget and of the two wiped lengths that gcc's frames
# fit and clang's do not with "sha512-stack", the violations of the loops
# of keccak_rounds_inverted and keccak_rounds_andn with "sha3-stack", the
# violations of the SHA-512 entries with "arm64-hash-count", the two
# violations of the
# intrinsics in p256_wide_word.h's carry steps with "p256-equiv", the
# violations of what sha3_hw.c leaves on the stack with "keccak", the
# violations of aes_hw.c's two key expansions with "aes-equiv", the
# violation of gcm_arm64.c's wipe with "ghash-equiv", and the
# violations that hand an RSA verifier 0 in place of a session's
# ch_cfg.cpu with "rsa-ifma-callers", and the violations of the rows'
# intrinsic, their wipes and the define that picks them with
# "rsa-addcarry", and the violations of the NEON arms of
# chacha20_vector.c and poly1305_vector.c with "vector-neon", the
# violations of chacha20_sve2.c's copy with "sve2", the
# violations of keccak_neon.c and its samplers with "keccak-neon", the
# violations of p256_arm64_asm.h and of the dispatch to it with
# "p256-arm64", and the violations of sha3_hw.c's x86-64 copy and of the
# dispatch to it in sha3.h with "sha3-bmi", and the violations of
# sha3.c's wipe of the stack below its entries with "sha3-device".
# Needs docker (OrbStack works); skips without it.
set -euo pipefail

if [ "${1:-}" != "--inside" ]; then
    cd "$(dirname "$0")/.."
    # shellcheck source=tools/toolchain.env
    . tools/toolchain.env
    command -v docker >/dev/null 2>&1 || {
        echo "SKIP the host object's qemu lane: docker not available" >&2
        exit 0
    }
    exec docker run --rm --name "chapulin-qemu-lane-$$" \
        -e "GCC_DEB_VERSION=$GCC_DEB_VERSION" -e "GCC_SUITE=$GCC_SUITE" \
        -e "MIPS_TC_VERSION=$MIPS_TC_VERSION" -e "MIPS_TC_SHA256=$MIPS_TC_SHA256" \
        -v "$PWD":/src -w /src "ubuntu@$UBUNTU_DIGEST" \
        bash /src/test/docker-aes-runtime-qemu.sh --inside "$@"
fi
shift

# ---- inside the container from here on ----
export DEBIAN_FRONTEND=noninteractive
# The mips gcc is Bootlin's, as in the mips job, and it ships x86_64 host
# binaries alone. On an arm64 host the container runs them through the
# binfmt handler that Docker Desktop and OrbStack register for x86_64,
# with the x86_64 C library and zlib from Ubuntu's archive.
if [ "$(uname -m)" != x86_64 ]; then
    # The amd64 source names the same three suites as the arm64 source.
    # Otherwise apt sees two versions of libc6 and refuses both.
    codename=$(sed -n 's/^VERSION_CODENAME=//p' /etc/os-release)
    dpkg --add-architecture amd64
    sed -i 's/^Types: deb$/Types: deb\nArchitectures: arm64/' /etc/apt/sources.list.d/ubuntu.sources
    cat > /etc/apt/sources.list.d/amd64.sources <<EOF
Types: deb
Architectures: amd64
URIs: http://archive.ubuntu.com/ubuntu
Suites: $codename $codename-updates $codename-security
Components: main
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
fi
apt-get update -q >/dev/null
if [ "$(uname -m)" = x86_64 ]; then
    apt-get install -y -q make gcc libc6-dev gcc-aarch64-linux-gnu libc6-dev-arm64-cross qemu-user clang \
        ca-certificates curl libarchive-tools xz-utils >/dev/null
else
    apt-get install -y -q make gcc libc6-dev gcc-x86-64-linux-gnu libc6-dev-amd64-cross qemu-user clang \
        ca-certificates curl libarchive-tools xz-utils libc6:amd64 zlib1g:amd64 >/dev/null
fi
# The host gcc, as .github/actions/install-gcc installs it in the mips job.
VERSION="$GCC_DEB_VERSION" SUITE="$GCC_SUITE" bash .github/actions/install-gcc/install.sh >/dev/null
# The mips toolchain, as test/docker-mips.sh unpacks it, from the same
# tarball in bin/.
archive=/src/bin/mipstc-docker.tar.xz
if ! echo "${MIPS_TC_SHA256:?}  $archive" | sha256sum -c - >/dev/null 2>&1; then
    url="https://toolchains.bootlin.com/downloads/releases/toolchains/mips32/tarballs/mips32--glibc--${MIPS_TC_VERSION:?}.tar.xz"
    # A fresh checkout has no bin/, and curl writes into no directory it
    # did not find.
    mkdir -p /src/bin
    curl -sSL -o "$archive" "$url"
    echo "${MIPS_TC_SHA256:?}  $archive" | sha256sum -c -
fi
mkdir -p /opt/mipstc
bsdtar -xJf "$archive" -C /opt/mipstc --strip-components=1
MIPS_CC=/opt/mipstc/bin/mips-linux-gcc exec ./test/aes-runtime-qemu.sh "$@"
