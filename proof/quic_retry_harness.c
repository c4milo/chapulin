// Proves: quic_retry_tag and quic_retry_ok read only inside the
// pseudo-packet and the tag they are handed, commit no undefined
// behavior, agree on the tag gcm_seal computes over that pseudo-packet,
// and answer 0 for a tag that differs from it in one byte. It runs over
// any pseudo-packet up to RETRY_PSEUDO_MAX bytes, any length up to that
// bound, and a difference at any tag position by any nonzero amount. A
// tag differing in two bytes or more is not proved here; ct_harness
// proves ct_memeq over its whole domain.
//
// The QUIC version is any value. For one quic_version_derived refuses,
// quic_retry_tag returns CH_EINVAL and writes no tag byte, and
// quic_retry_ok answers 0 to the genuine tag; for one it admits, version
// 1 or version 2, both behave as above, the aes_public_key_retry stub
// asserts the version it is handed is the one quic_retry.c admitted, and
// the gcm_seal stub asserts the nonce that version's RFC prints.
//
// The two entries are the server's and the client's halves of RFC 9001
// §5.8, so the harness drives both: main() mints a tag and hands it
// straight to the check, which is what a chapulin server and a chapulin
// client do across a connection.
//
// The two calls quic_retry_ok makes are contract stubs below, so this
// formula holds the Retry step's own framing rather than AES-128-GCM.
// aes_harness proves the cipher and the two constructors;
// gcm_safety, gcm_refusal and ghash prove the AEAD; and
// test/quic_vectors.c checks the whole computation against RFC 9001
// Appendix A.4.
//
// The gcm_seal stub asserts more than pointer validity, because RFC
// 9001 §5.8 fixes every input this one caller passes: the key
// aes_public_key_retry wrote, the nonce §5.8 prints for version 1 or RFC
// 9369 §3.3.3 prints for version 2, the caller's pseudo-packet as
// associated data, and an empty plaintext. Each is an assertion below,
// so a quic_retry.c that built its own nonce, took one version's nonce
// for the other's, or sealed the pseudo-packet as plaintext instead of
// as associated data, fails here and not only in the vector test.
//
// The length bound is this harness's, not the module's. quic_retry.h
// states no bound on n, and every byte of the pseudo-packet is read
// inside gcm_seal, which is stubbed here and proven at its own bound.
// 64 covers Appendix A.4's 29-byte pseudo-packet with space either side.
#include "harness.h"

#include "aes_public_key.h"
#include "gcm.h"
#include "quic_version.h"

// The pseudo-packet bound this formula runs to.
#define RETRY_PSEUDO_MAX 64

// RFC 9001 §5.8's printed nonce for version 1, 0x461599d35d632bf2239825bb
// (rfc9001.txt:1501-1502), and RFC 9369 §3.3.3's for version 2,
// 0xd86969bc2d7c6d9990efb04a (rfc9369.txt:184), written here from the
// RFCs and not read from quic_retry.c. The nonce of the version
// aes_public_key_retry was last handed is the only one gcm_seal may be
// handed here, and the stub below asserts that.
static const uint8_t EXPECTED_NONCE_V1[AES_IV] = {0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63,
                                                  0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb};
static const uint8_t EXPECTED_NONCE_V2[AES_IV] = {0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c,
                                                  0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a};
static uint32_t stub_retry_version;

// The pseudo-packet and the version main() passes, so the stubs can check
// that the bytes gcm_seal is handed as associated data are the caller's
// own, and that aes_public_key_retry is asked for the caller's version.
static const uint8_t *harness_pseudo;
static size_t harness_n;
static uint32_t harness_version;

// The key image aes_public_key_retry writes. Havoc'd once, so every call
// sees the same key and no output byte is a value this harness chose.
static aes_public_key stub_key;
static int stub_key_ready;

static void stub_key_init(void) {
    if (!stub_key_ready) {
        fill_nondet(stub_key.key.round_keys, sizeof stub_key.key.round_keys);
        fill_nondet(stub_key.iv, sizeof stub_key.iv);
        fill_nondet(stub_key.hp.round_keys, sizeof stub_key.hp.round_keys);
        stub_key_ready = 1;
    }
}

void aes_public_key_retry(aes_public_key *k, uint32_t version) {
    __CPROVER_assert(__CPROVER_w_ok(k, sizeof *k), "aes_public_key_retry: key writable");
    __CPROVER_assert(quic_version_derived(version),
                     "aes_public_key_retry: a version quic_retry.c admitted");
    __CPROVER_assert(version == harness_version,
                     "aes_public_key_retry: the version the caller named");
    stub_retry_version = version;
    stub_key_init();
    *k = stub_key;
}

// The tag model: GCM_TAG bytes that are a function of the associated
// data, its length and the key, and of nothing else. Being a function is
// what lets a genuine tag match on the second call; depending on every
// associated-data byte is what keeps a changed pseudo-packet from
// tagging the same way. The mixing is a rotate and an xor, never a
// multiply, for the reason proof/aead_stubs.h states.
static void stub_tag_of(const uint8_t *aad, size_t aad_len, uint8_t tag[GCM_TAG]) {
    stub_key_init();
    for (size_t i = 0; i < GCM_TAG; i++) {
        tag[i] = stub_key.key.round_keys[i];
    }
    uint8_t carry = (uint8_t)aad_len;
    for (size_t i = 0; i < aad_len; i++) {
        carry = (uint8_t)(((carry << 1) | (carry >> 7)) ^ aad[i]);
        // & 15 rather than % GCM_TAG: CBMC builds a modulo from the C, so
        // a divisor becomes a 64-bit division circuit (docs/proofs.md).
        tag[i & (GCM_TAG - 1)] = (uint8_t)(tag[i & (GCM_TAG - 1)] ^ carry);
    }
}

void gcm_seal(const aes_public_key *k, const uint8_t nonce[AES_IV], const uint8_t *aad,
              size_t aad_len, const uint8_t *pt, size_t n, uint8_t *ct, uint8_t tag[GCM_TAG]) {
    __CPROVER_assert(__CPROVER_r_ok(k, sizeof *k), "gcm_seal: key readable");
    __CPROVER_assert(__CPROVER_r_ok(nonce, AES_IV), "gcm_seal: nonce readable");
    __CPROVER_assert(aad_len == 0 || __CPROVER_r_ok(aad, aad_len), "gcm_seal: aad readable");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(pt, n), "gcm_seal: plaintext readable");
    __CPROVER_assert(n == 0 || __CPROVER_w_ok(ct, n), "gcm_seal: ciphertext writable");
    __CPROVER_assert(__CPROVER_w_ok(tag, GCM_TAG), "gcm_seal: tag writable");

    // What RFC 9001 §5.8 fixes, checked at the one call that passes it.
    // The first AES_128_KEY bytes of a schedule are the key itself (FIPS
    // 197 §5.2), so comparing them is comparing the §5.8 key.
    stub_key_init();
    for (size_t i = 0; i < AES_128_KEY; i++) {
        __CPROVER_assert(k->key.round_keys[i] == stub_key.key.round_keys[i],
                         "gcm_seal: sealing under the key aes_public_key_retry wrote");
    }
    const uint8_t *expected =
        stub_retry_version == CH_QUIC_VERSION_2 ? EXPECTED_NONCE_V2 : EXPECTED_NONCE_V1;
    for (size_t i = 0; i < AES_IV; i++) {
        __CPROVER_assert(nonce[i] == expected[i], "gcm_seal: the nonce the version's RFC prints");
    }
    __CPROVER_assert(n == 0, "gcm_seal: the empty plaintext of RFC 9001 §5.8");
    __CPROVER_assert(aad == harness_pseudo && aad_len == harness_n,
                     "gcm_seal: the caller's whole pseudo-packet as associated data");

    // No ciphertext byte is written: n is 0 above, so there are none.
    (void)ct;
    stub_tag_of(aad, aad_len, tag);
}

#include "quic_retry.c"

int main(void) {
    uint8_t pseudo[RETRY_PSEUDO_MAX];
    fill_nondet(pseudo, sizeof pseudo);
    size_t n = nondet_size_t();
    __CPROVER_assume(n <= sizeof pseudo);
    harness_pseudo = pseudo;
    harness_n = n;

    uint8_t want[GCM_TAG];
    stub_tag_of(pseudo, n, want);
    uint32_t version = nondet_u32();
    harness_version = version;
    int derived = quic_version_derived(version);
    __CPROVER_assert(quic_retry_ok(version, pseudo, n, want) == derived,
                     "a genuine Retry tag validates in a derived version and in no other");

    // A version the build derives no keys for mints nothing.
    uint8_t minted[GCM_TAG];
    uint8_t before[GCM_TAG];
    fill_nondet(minted, sizeof minted);
    for (size_t i = 0; i < GCM_TAG; i++) {
        before[i] = minted[i];
    }
    int rc = quic_retry_tag(version, pseudo, n, minted);
    if (!derived) {
        __CPROVER_assert(rc == CH_EINVAL, "an underived version is refused");
        for (size_t i = 0; i < GCM_TAG; i++) {
            __CPROVER_assert(minted[i] == before[i], "a refused version writes no tag byte");
        }
        return 0;
    }

    // The server's half: the tag it mints over the same pseudo-packet.
    // Both assertions matter. The first holds the minted bytes to the
    // model of §5.8 rather than to whatever the check recomputes, and the
    // second is the round trip a real connection runs.
    __CPROVER_assert(rc == CH_OK, "a derived version mints");
    for (size_t i = 0; i < GCM_TAG; i++) {
        __CPROVER_assert(minted[i] == want[i], "the minted tag is the tag §5.8 fixes");
    }
    __CPROVER_assert(quic_retry_ok(version, pseudo, n, minted) == 1,
                     "a minted Retry tag validates");

    // One tag byte different, at any position and by any nonzero amount.
    // RFC 9000 §17.2.5.2 makes the client discard that Retry packet.
    uint8_t forged[GCM_TAG];
    for (size_t i = 0; i < GCM_TAG; i++) {
        forged[i] = want[i];
    }
    size_t at = nondet_size_t();
    uint8_t delta = nondet_u8();
    __CPROVER_assume(at < GCM_TAG);
    __CPROVER_assume(delta != 0);
    forged[at] = (uint8_t)(forged[at] ^ delta);
    __CPROVER_assert(quic_retry_ok(version, pseudo, n, forged) == 0,
                     "a tag that differs in one byte does not");
    return 0;
}
