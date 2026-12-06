#!/usr/bin/env bash
# The guard in include/chapulin/profile_cfg.h that holds an ML-DSA-87 pin
# outside PROFILE=cnsa2 to the X25519MLKEM768 hybrid (docs/decisions.md
# 295). The Makefile and build.zig refuse KEX=x25519 beside the pin, so
# they never ask for the build the guard refuses. A firmware tree that
# compiles the sources itself does, and there the guard stops it. `make
# check` runs this script, and it is the catch target of the violation
# that drops the guard:
#
#   - src/tls.c under CH_PIN_MLDSA without CH_KEX_PQ must stop at the
#     guard, with the guard's words;
#   - under CH_PIN_MLDSA and CH_KEX_PQ it must compile, in a raw build and
#     in a CA build;
#   - under CH_PIN_MLDSA and the profile's defines it must compile.
cd "$(dirname "$0")/.." || exit 1

cc=${CC:-cc}

fail() {
    echo "mldsa-builds: $*" >&2
    exit 1
}

# Checks src/tls.c's syntax under the given defines. tls.c includes cfg.h,
# which includes profile_cfg.h.
syntax() {
    "$cc" -std=c11 -D_DEFAULT_SOURCE -DCH_RAND_EXTERN -Isrc -Iinclude/chapulin -Iinclude -I. \
        -fsyntax-only "$@" src/tls.c
}

if out=$(syntax -DCH_PIN_MLDSA 2>&1); then
    fail "src/tls.c compiled under CH_PIN_MLDSA without CH_KEX_PQ; profile_cfg.h must refuse it"
fi
case $out in
*"runs the X25519MLKEM768 hybrid: pass -DCH_KEX_PQ"*) ;;
*)
    printf '%s\n' "$out" >&2
    fail "src/tls.c under CH_PIN_MLDSA without CH_KEX_PQ failed, but not at profile_cfg.h's guard"
    ;;
esac
syntax -DCH_PIN_MLDSA -DCH_KEX_PQ || fail "src/tls.c must compile under CH_PIN_MLDSA and CH_KEX_PQ"
syntax -DCH_TRUST_CA -DCH_PIN_MLDSA -DCH_KEX_PQ ||
    fail "src/tls.c must compile under CH_TRUST_CA, CH_PIN_MLDSA and CH_KEX_PQ"
syntax -DCH_PIN_MLDSA -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM -DCH_AES_EXTERN \
    -DCH_AES_EXTERN_CONSTANT_TIME || fail "src/tls.c must compile under CH_PIN_MLDSA and the profile's defines"
echo "mldsa-builds: profile_cfg.h refuses an ML-DSA-87 pin on x25519 alone, and admits it on the hybrid and under the profile"
