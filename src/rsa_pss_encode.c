// rsa_pss_encode.h's encoder: EMSA-PSS-ENCODE (RFC 8017 9.1.1) with
// SHA-256, MGF1-SHA256 and a 32-byte salt, for both RSA-PSS signers. Every
// byte it reads and writes ends up inside the signature, so none of it is
// secret. The file branches on two values that are not loop counters, and
// both are public: mgf1 takes the smaller of the remaining mask length and
// 32, and rsa_pss_encode asserts that the salt its caller drew is not all
// zero, which the signature publishes anyway.
#include "rsa_pss_encode.h"

#include <string.h>

#include "ch_assert.h"
#include "ct.h"
#include "sha256.h"

#define HLEN 32               // SHA-256 output
#define SLEN RSA_PSS_SALT_LEN // salt length, fixed by rsa_pss_rsae_sha256

// MGF1 (RFC 8017 B.2.1) with SHA-256: mask[0..len) is the leftmost len
// bytes of Hash(seed || counter) blocks, counter a 4-byte big-endian
// index that starts at 0. The verifier holds its own copy of this, static
// to rsa.c. cpu is the caller's cpu value, which picks the path of each
// hash in a host object (docs/decisions.md 334).
static void mgf1(uint32_t cpu, const uint8_t *seed, size_t seed_len, uint8_t *mask, size_t len) {
    (void)cpu; // a device object's SHA-256 takes no description of the CPU (sha256.h)
    size_t off = 0;
    uint32_t counter = 0;
    while (off < len) {
        uint8_t counter_bytes[4] = {(uint8_t)(counter >> 24), (uint8_t)(counter >> 16),
                                    (uint8_t)(counter >> 8), (uint8_t)counter};
        uint8_t digest[SHA256_LEN];
        sha256 h;
        sha256_init(&h);
        SHA256_UPDATE_CPU(cpu, &h, seed, seed_len);
        SHA256_UPDATE_CPU(cpu, &h, counter_bytes, sizeof counter_bytes);
        SHA256_FINAL_CPU(cpu, &h, digest);
        size_t take = len - off < SHA256_LEN ? len - off : SHA256_LEN;
        memcpy(mask + off, digest, take);
        off += take;
        counter++;
    }
}

// The SLEN-byte salt is the one the caller drew. rsa_pss_sign has already
// established em_len >= HLEN + SLEN + 2. No byte here steers anything. cpu
// picks the path of H and of MGF1's hashes, as mgf1 reads it.
void rsa_pss_encode(uint32_t cpu, const uint8_t msg_hash[32], const uint8_t salt[SLEN], uint8_t *em,
                    size_t em_len) {
    (void)cpu; // as in mgf1
    // INV-4's check on the salt draw, which the caller makes (srv_auth.c).
    // A source that returns without writing leaves the salt zero, every
    // signature over one message becomes the same bytes, and nothing
    // downstream notices. A real draw is all-zero with probability 2^-256,
    // so this checks the integrator's source against rand.h's contract,
    // which is what CH_ASSERT is for.
    {
        static const uint8_t unwritten[SLEN] = {0};
        CH_ASSERT(!ct_memeq_public(salt, unwritten, SLEN));
    }

    // H = Hash(0x00 * 8 || msg_hash || salt) sits between DB and the
    // trailer byte.
    static const uint8_t zeros8[8] = {0};
    size_t db_len = em_len - HLEN - 1;
    uint8_t *hh = em + db_len;
    sha256 h;
    sha256_init(&h);
    SHA256_UPDATE_CPU(cpu, &h, zeros8, sizeof zeros8);
    SHA256_UPDATE_CPU(cpu, &h, msg_hash, HLEN);
    SHA256_UPDATE_CPU(cpu, &h, salt, SLEN);
    SHA256_FINAL_CPU(cpu, &h, hh);
    em[em_len - 1] = 0xbc;

    // DB = PS (zeros) || 0x01 || salt, masked with MGF1(H).
    size_t ps_len = em_len - SLEN - HLEN - 2;
    memset(em, 0, ps_len);
    em[ps_len] = 0x01;
    memcpy(em + ps_len + 1, salt, SLEN);
    uint8_t mask[CH_RSA_MODULUS_MAX];
    mgf1(cpu, hh, HLEN, mask, db_len);
    for (size_t i = 0; i < db_len; i++) {
        em[i] ^= mask[i];
    }

    // emBits is 8 * em_len - 1 here, so exactly one leading bit is
    // cleared. That keeps EM below 2^(8*em_len - 1), which is at or below
    // the modulus, so RSASP1's input is in range by construction.
    em[0] &= 0x7f;
}
