// Proves: srv_cookie_mint writes only inside the caller's buffer and reports
// the length the hash fixes, and srv_cookie_open reads only inside the bytes
// the client echoed and reports one of its two verdicts.
//
// The properties, over unconstrained inputs at the module's real bound, any
// 32-bit cpu value among them.
// Memory safety and absence of UB on both calls, which is what the automatic
// checks discharge. The mint's length contract: zero, or a length that fits
// cap and equals the format's own. The sufficiency of SRV_COOKIE_MAX, which
// srv_flight.h asserts against HSP_COOKIE_MAX -- at that capacity the mint
// always succeeds. And the open's: a CH_OK answer reports a hash length the
// caller's buffer holds, over a cookie whose length is the one its suite
// fixes.
//
// proof/run.sh launches it three times. srv_cookie is the device arm, which
// holds one HMAC and reads no value. srv_cookie_host is the same harness
// with -DCH_CPU_RUNTIME, the host arm, where the MAC runs on the path the
// cpu value names (docs/decisions.md 334). srv_cookie_cnsa2 is the profile's
// server, a host object alone, whose MAC is HMAC-SHA-384. The host arm's
// HMAC on the hash instructions is a contract stub below, which runs the
// portable call it stands for. The stub asserts that the call's cpu value
// names the instructions of the MAC's hash. After a mint that wrote a
// cookie, and after an open that read a cookie of the right length, each
// proof asserts that under such a value the stub ran.
//
// What it does not prove, and why. SHA-256 is the contract stub in harness.h,
// so hmac_sha256 runs over a digest CBMC picks freshly each call. That makes
// the MAC comparison unconstrained and puts the round trip -- a minted cookie
// opens back to what it carried -- out of reach of this formula. The round
// trip and the tamper sweep are tested instead, in test/srv_cookie_tests.h,
// and sha256_harness.c proves the hash itself.
#define CH_PROOF_STUB_SHA256
#include "harness.h"

#include <string.h>

uint16_t nondet_u16(void);

#include "srv_cookie.c"

// One byte more than the longest cookie the format admits, so the open case
// covers a cookie that is too long as well as every length below it.
#define COOKIE_BUF (SRV_COOKIE_MAX + 1)

static uint8_t key[CH_SRV_COOKIE_KEY_LEN];
static uint8_t ch1_hash[SRV_COOKIE_HASH_MAX];
static uint8_t frozen[SHA256_LEN];
static uint8_t minted[SRV_COOKIE_MAX];
static uint8_t cookie[COOKIE_BUF];

#ifdef CH_CPU_RUNTIME
// The cpu value of the call under proof, and whether the HMAC on the
// instructions ran in it.
static uint32_t harness_cpu;
static int hmac_ran;

// hkdf_hw.c holds intrinsics, which CBMC cannot read. Each stub has the
// contract of the portable call it is named for (hkdf.h) and runs that call,
// over harness.h's hash stubs.
#ifdef CH_PROFILE_CNSA2
#define MAC_ON_INSTRUCTIONS(cpu) sha512_on_instructions(cpu)
void hmac_hw(size_t hash_len, const uint8_t *hmac_key, size_t hmac_key_len, const uint8_t *msg,
             size_t msg_len, uint8_t *out) {
    __CPROVER_assert(hash_len == SHA384_LEN, "hmac_hw: the profile's MAC is HMAC-SHA-384");
    __CPROVER_assert(MAC_ON_INSTRUCTIONS(harness_cpu), "hmac_hw: only under the bit");
    hmac_ran = 1;
    hmac(hash_len, hmac_key, hmac_key_len, msg, msg_len, out);
}
#else
#define MAC_ON_INSTRUCTIONS(cpu) sha256_on_instructions(cpu)
void hmac_sha256_hw(const uint8_t *hmac_key, size_t hmac_key_len, const uint8_t *msg,
                    size_t msg_len, uint8_t out[SHA256_LEN]) {
    __CPROVER_assert(MAC_ON_INSTRUCTIONS(harness_cpu), "hmac_hw: only under the bit");
    hmac_ran = 1;
    hmac_sha256(hmac_key, hmac_key_len, msg, msg_len, out);
}
#endif
#endif

// A cpu value for one call: any 32-bit value. The host arm records it for the
// stub, and clears the stub's record.
static uint32_t havoc_cpu(void) {
    uint32_t cpu = nondet_u32();
#ifdef CH_CPU_RUNTIME
    harness_cpu = cpu;
    hmac_ran = 0;
#endif
    return cpu;
}

// For a call that computed a MAC: in the host arm the HMAC ran on the
// instructions where cpu names them. The stub asserts that it ran nowhere
// else.
static void assert_mac_path(uint32_t cpu) {
#ifdef CH_CPU_RUNTIME
    __CPROVER_assert(!MAC_ON_INSTRUCTIONS(cpu) || hmac_ran,
                     "under the bit the cookie's MAC runs on the instructions");
#else
    (void)cpu;
#endif
}

static void prove_mint(void) {
    fill_nondet(key, sizeof key);
    fill_nondet(ch1_hash, sizeof ch1_hash);
    fill_nondet(frozen, sizeof frozen);

    size_t hash_len = nondet_size_t();
    __CPROVER_assume(hash_len <= SRV_COOKIE_HASH_MAX);
    size_t cap = nondet_size_t();
    __CPROVER_assume(cap <= sizeof minted);

    uint32_t cpu = havoc_cpu();
    size_t n = srv_cookie_mint(cpu, key, nondet_u16(), nondet_u16(), ch1_hash, hash_len, frozen,
                               minted, cap);

    __CPROVER_assert(n <= cap, "a minted cookie fits the buffer it was given");
    if (n != 0) {
        assert_mac_path(cpu);
    }
    __CPROVER_assert(n == 0 || n == 5 + hash_len + SHA256_LEN + SRV_COOKIE_MAC_LEN,
                     "a minted cookie is as long as the hash it carries makes it");
    // srv_flight.h asserts SRV_COOKIE_MAX against HSP_COOKIE_MAX, so the
    // constant has to be sufficient for every cookie this mint can write.
    if (cap == SRV_COOKIE_MAX && hash_len >= SHA256_LEN) {
        __CPROVER_assert(n != 0, "SRV_COOKIE_MAX always suffices");
    }
}

static void prove_open(void) {
    fill_nondet(key, sizeof key);
    fill_nondet(cookie, sizeof cookie);

    size_t n = nondet_size_t();
    __CPROVER_assume(n <= sizeof cookie);

    uint16_t suite;
    uint16_t group;
    size_t hash_len;
    uint8_t out_hash[SRV_COOKIE_HASH_MAX];
    uint8_t out_frozen[SHA256_LEN];

    uint32_t cpu = havoc_cpu();
    int rc = srv_cookie_open(cpu, key, cookie, n, &suite, &group, out_hash, &hash_len, out_frozen);

    __CPROVER_assert(rc == CH_OK || rc == CH_EPROTO, "open answers one of its two verdicts");
    if (rc == CH_OK) {
        assert_mac_path(cpu);
        __CPROVER_assert(hash_len <= SRV_COOKIE_HASH_MAX,
                         "the reported hash length fits the buffer the caller supplies");
        __CPROVER_assert(n == 5 + hash_len + SHA256_LEN + SRV_COOKIE_MAC_LEN,
                         "an opened cookie is as long as the suite it names makes it");
    }
}

int main(void) {
    prove_mint();
    prove_open();
    return 0;
}
