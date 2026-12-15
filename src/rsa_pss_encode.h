// EMSA-PSS-ENCODE (RFC 8017 9.1.1) for rsa_pss_rsae_sha256: SHA-256,
// MGF1-SHA256 and a 32-byte salt. Both RSA-PSS signers call it: the ladder
// in rsa_sign.c and the 64-bit signer, rsa_sign64_pss. The encoding sits in
// a file of its own so that rsa_sign.c compiles to one object in a host
// object and in a device object (test/widemul-builds.sh). The hashes here
// follow the caller's cpu value, and rsa_sign.c holds no code that reads
// it (docs/decisions.md 334).
#ifndef CH_RSA_PSS_ENCODE_H
#define CH_RSA_PSS_ENCODE_H

#include <stddef.h>
#include <stdint.h>

#include "rsa_sign.h"

// Writes the encoded message of msg_hash under salt into the em_len bytes
// at em. It runs H and MGF1's hashes where cpu, the caller's ch_cfg.cpu,
// puts a session's SHA-256 (sha256.h). A device object passes 0, and no
// code there reads it. Every byte it writes ends up inside the signature,
// so none of it is secret.
//
// Requires: em_len >= 32 + RSA_PSS_SALT_LEN + 2 and em_len <=
// CH_RSA_MODULUS_MAX, which rsa_pss_sign_key_ok's test gives, and a salt
// that is not all zero, which CH_ASSERT checks (INV-4). Where cpu holds
// CH_CPU_CONSTANT_TIME_SHA256, what sha256.h's entries require.
void rsa_pss_encode(uint32_t cpu, const uint8_t msg_hash[32], const uint8_t salt[RSA_PSS_SALT_LEN],
                    uint8_t *em, size_t em_len);

#endif
