// Unit tests: RFC vectors for every primitive. FIPS 180-4 / RFC 4231 /
// RFC 5869 / RFC 8439 / RFC 7748, including the iterated x25519 vectors
// that catch carry-chain bugs single vectors miss.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aead.h"
#include "buf.h"
#include "ch_assert.h"
#include "chacha20.h"
#include "ct.h"
#include "handshake.h"
#include "handshake_message.h"
#include "handshake_parser.h"
#include "hkdf.h"
#include "p256.h"
#include "poly1305.h"
#include "rand.h"
#include "record.h"
#include "sha256.h"
#include "test_hash.h"
#include "test_random.h"
#include "test_widemul.h"
#include "tls.h"
#include "x25519.h"

static int failures = 0;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            failures++;                                                                            \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
        }                                                                                          \
    } while (0)

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

// Decodes hex into out; returns byte count. Test-only, trusts its input.
static uint8_t nibble(char c) {
    if (c >= '0' && c <= '9') {
        return (uint8_t)(c - '0');
    }
    return (uint8_t)(c - 'a' + 10);
}

static size_t unhex(const char *hex, uint8_t *out) {
    size_t n = strlen(hex) / 2;
    for (size_t i = 0; i < n; i++) {
        out[i] = (uint8_t)((nibble(hex[2 * i]) << 4) | nibble(hex[2 * i + 1]));
    }
    return n;
}

static int eq_hex(const uint8_t *got, const char *hex) {
    uint8_t want[512];
    size_t n = unhex(hex, want);
    return memcmp(got, want, n) == 0;
}

// FIPS 180-4's SHA-256 examples, through the entries a session of this binary's object calls
// (test/test_hash.h): the portable code, and in a host binary run under the SHA-256 bit, the
// CPU's SHA-256 instructions.
static void test_sha256(void) {
    uint8_t d[SHA256_LEN];
    TEST_SHA256_OF((const uint8_t *)"", 0, d);
    CHECK(eq_hex(d, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    TEST_SHA256_OF((const uint8_t *)"abc", 3, d);
    CHECK(eq_hex(d, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    const char *two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    TEST_SHA256_OF((const uint8_t *)two, strlen(two), d);
    CHECK(eq_hex(d, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
    // Streaming across odd boundaries must match one-shot.
    sha256 s;
    sha256_init(&s);
    for (size_t i = 0; i < strlen(two); i++) {
        TEST_SHA256_UPDATE(&s, (const uint8_t *)two + i, 1);
    }
    uint8_t d2[SHA256_LEN];
    TEST_SHA256_FINAL(&s, d2);
    CHECK(memcmp(d, d2, SHA256_LEN) == 0);
    // One million times "a", the third example: 15,625 blocks, taken 1,000 bytes an update, so
    // an update holds whole blocks and leaves a partial one for the next.
    static uint8_t chunk[1000];
    memset(chunk, 'a', sizeof chunk);
    sha256_init(&s);
    for (size_t i = 0; i < 1000; i++) {
        TEST_SHA256_UPDATE(&s, chunk, sizeof chunk);
    }
    TEST_SHA256_FINAL(&s, d);
    CHECK(eq_hex(d, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
}

static void test_hmac_hkdf(void) {
    // RFC 4231 case 1 and case 2 (short key).
    uint8_t key[131];
    uint8_t out[SHA256_LEN];
    memset(key, 0x0b, 20);
    TEST_HMAC_SHA256(key, 20, (const uint8_t *)"Hi There", 8, out);
    CHECK(eq_hex(out, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
    TEST_HMAC_SHA256((const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?",
                     28, out);
    CHECK(eq_hex(out, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    // RFC 4231 case 6: 131-byte key forces the hash-the-key path.
    memset(key, 0xaa, 131);
    TEST_HMAC_SHA256(key, 131,
                     (const uint8_t *)"Test Using Larger Than Block-Size Key - Hash Key First", 54,
                     out);
    CHECK(eq_hex(out, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
    // The block-size boundary (RFC 2104 §2): a 64-byte key is used as it
    // is, and a 65-byte key is hashed first. Key bytes 0, 1, 2, ...; the
    // tags come from Python's hmac module, outside this tree.
    for (size_t i = 0; i < 65; i++) {
        key[i] = (uint8_t)i;
    }
    TEST_HMAC_SHA256(key, 64, (const uint8_t *)"chapulin hmac key boundary", 26, out);
    CHECK(eq_hex(out, "49806c179f5bedbbe28bd7f3607ff99b468e6f568ee7d1cb24a5dddefa0ea2c4"));
    TEST_HMAC_SHA256(key, 65, (const uint8_t *)"chapulin hmac key boundary", 26, out);
    CHECK(eq_hex(out, "b23cee979aeb89a51ede4850d4779591edc21f1908b43499bd665310bcc74a8c"));

    // RFC 5869 case 1.
    uint8_t ikm[22];
    uint8_t salt[13];
    uint8_t info[10];
    uint8_t prk[SHA256_LEN];
    uint8_t okm[42];
    memset(ikm, 0x0b, sizeof ikm);
    unhex("000102030405060708090a0b0c", salt);
    unhex("f0f1f2f3f4f5f6f7f8f9", info);
    TEST_HKDF_EXTRACT(SHA256_LEN, salt, sizeof salt, ikm, sizeof ikm, prk);
    CHECK(eq_hex(prk, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"));
    TEST_HKDF_EXPAND(SHA256_LEN, prk, info, sizeof info, okm, sizeof okm);
    CHECK(eq_hex(okm, "3cb25f25faacd57a90434f64d0362f2a"
                      "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                      "34007208d5b887185865"));
}

static void test_chacha20(void) {
    // RFC 8439 §2.4.2.
    uint8_t key[CHACHA20_KEY];
    uint8_t nonce[CHACHA20_NONCE];
    uint8_t ct[128];
    unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key);
    unhex("000000000000004a00000000", nonce);
    const char *pt = "Ladies and Gentlemen of the class of '99: If I could offer you "
                     "only one tip for the future, sunscreen would be it.";
    chacha20_xor(key, nonce, 1, (const uint8_t *)pt, ct, strlen(pt));
    CHECK(eq_hex(ct, "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
                     "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
                     "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
                     "5af90bbf74a35be6b40b8eedf2785e42874d"));
    // Round-trip in place.
    chacha20_xor(key, nonce, 1, ct, ct, strlen(pt));
    CHECK(memcmp(ct, pt, strlen(pt)) == 0);
}

static void test_poly1305(void) {
    // RFC 8439 §2.5.2.
    uint8_t key[POLY1305_KEY];
    uint8_t tag[POLY1305_TAG];
    unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", key);
    const char *msg = "Cryptographic Forum Research Group";
    poly1305 p;
    poly1305_init(&p, key);
    widemul_poly1305_update(TEST_WIDEMUL, &p, (const uint8_t *)msg, strlen(msg));
    widemul_poly1305_final(TEST_WIDEMUL, &p, tag);
    CHECK(eq_hex(tag, "a8061dc1305136c6c22b8baf0c0127a9"));
    // Same message, byte-at-a-time.
    poly1305_init(&p, key);
    for (size_t i = 0; i < strlen(msg); i++) {
        widemul_poly1305_update(TEST_WIDEMUL, &p, (const uint8_t *)msg + i, 1);
    }
    widemul_poly1305_final(TEST_WIDEMUL, &p, tag);
    CHECK(eq_hex(tag, "a8061dc1305136c6c22b8baf0c0127a9"));
}

static void test_aead(void) {
    // RFC 8439 §2.8.2.
    uint8_t key[AEAD_KEY];
    uint8_t nonce[AEAD_NONCE];
    uint8_t aad[12];
    uint8_t ct[128];
    uint8_t tag[AEAD_TAG];
    uint8_t back[128];
    unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", key);
    unhex("070000004041424344454647", nonce);
    unhex("50515253c0c1c2c3c4c5c6c7", aad);
    const char *pt = "Ladies and Gentlemen of the class of '99: If I could offer you "
                     "only one tip for the future, sunscreen would be it.";
    aead_seal(TEST_WIDEMUL, key, nonce, aad, sizeof aad, (const uint8_t *)pt, strlen(pt), ct, tag);
    CHECK(eq_hex(ct, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                     "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                     "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                     "3ff4def08e4b7a9de576d26586cec64b6116"));
    CHECK(eq_hex(tag, "1ae10b594f09e26a7e902ecbd0600691"));
    CHECK(aead_open(TEST_WIDEMUL, key, nonce, aad, sizeof aad, ct, strlen(pt), tag, back) == 1);
    CHECK(memcmp(back, pt, strlen(pt)) == 0);
    // Backward-overlap decrypt (pt 5 bytes below ct), as rec_open does it.
    uint8_t framed[5 + 128];
    aead_seal(TEST_WIDEMUL, key, nonce, aad, sizeof aad, (const uint8_t *)pt, strlen(pt),
              framed + 5, tag);
    CHECK(aead_open(TEST_WIDEMUL, key, nonce, aad, sizeof aad, framed + 5, strlen(pt), tag,
                    framed) == 1);
    CHECK(memcmp(framed, pt, strlen(pt)) == 0);
    // Any flipped bit anywhere must fail closed.
    tag[3] ^= 1;
    CHECK(aead_open(TEST_WIDEMUL, key, nonce, aad, sizeof aad, ct, strlen(pt), tag, back) == 0);
    tag[3] ^= 1;
    ct[17] ^= 0x80;
    CHECK(aead_open(TEST_WIDEMUL, key, nonce, aad, sizeof aad, ct, strlen(pt), tag, back) == 0);
}

static void test_x25519(void) {
    uint8_t k[X25519_LEN];
    uint8_t u[X25519_LEN];
    uint8_t out[X25519_LEN];
    // RFC 7748 §5.2 vectors.
    unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", k);
    unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", u);
    CHECK(widemul_x25519_cpu(TEST_SESSION_CPU, TEST_WIDEMUL, out, k, u) == 1);
    CHECK(eq_hex(out, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"));
    unhex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", k);
    unhex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493", u);
    CHECK(widemul_x25519_cpu(TEST_SESSION_CPU, TEST_WIDEMUL, out, k, u) == 1);
    CHECK(eq_hex(out, "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"));

    // §5.2 iterated: k = result, u = old k; 1,000 rounds.
    unhex("0900000000000000000000000000000000000000000000000000000000000000", k);
    memcpy(u, k, X25519_LEN);
    for (int i = 0; i < 1000; i++) {
        uint8_t next[X25519_LEN];
        (void)widemul_x25519_cpu(TEST_SESSION_CPU, TEST_WIDEMUL, next, k, u);
        memcpy(u, k, X25519_LEN);
        memcpy(k, next, X25519_LEN);
        if (i == 0) {
            CHECK(eq_hex(k, "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"));
        }
    }
    CHECK(eq_hex(k, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"));

    // §6.1 Diffie-Hellman: both directions agree and match the vector.
    uint8_t apriv[32];
    uint8_t apub[32];
    uint8_t bpriv[32];
    uint8_t bpub[32];
    uint8_t s1[32];
    uint8_t s2[32];
    unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", apriv);
    unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", bpriv);
    widemul_x25519_base(TEST_WIDEMUL, apub, apriv);
    CHECK(eq_hex(apub, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    widemul_x25519_base(TEST_WIDEMUL, bpub, bpriv);
    CHECK(eq_hex(bpub, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
    CHECK(widemul_x25519_cpu(TEST_SESSION_CPU, TEST_WIDEMUL, s1, apriv, bpub) == 1);
    CHECK(widemul_x25519_cpu(TEST_SESSION_CPU, TEST_WIDEMUL, s2, bpriv, apub) == 1);
    CHECK(memcmp(s1, s2, 32) == 0);
    CHECK(eq_hex(s1, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"));

    // All-zero point (low order) must be rejected.
    uint8_t zero[X25519_LEN] = {0};
    CHECK(widemul_x25519_cpu(TEST_SESSION_CPU, TEST_WIDEMUL, out, apriv, zero) == 0);
}

static void test_ct(void) {
    uint8_t a[7] = {1, 2, 3, 4, 5, 6, 7};
    uint8_t b[7] = {1, 2, 3, 4, 5, 6, 7};
    CHECK(ct_memeq(a, b, 7) == 1);
    b[6] = 8;
    CHECK(ct_memeq(a, b, 7) == 0);
    CHECK(ct_memeq(a, b, 0) == 1);
    ct_wipe(a, sizeof a);
    const uint8_t z[7] = {0};
    CHECK(memcmp(a, z, 7) == 0);

    // ct_wipe writes zero to p[0..n) and no byte before or after it, for
    // each n from 0 to 96 at each offset from 0 to 31 of a 32-byte
    // boundary. That covers each count of head bytes, words and tail bytes
    // of a word of 4, 8 or 16 bytes (docs/decisions.md 144). A null p
    // with n 0 is valid.
    _Alignas(32) uint8_t span[32 + 96 + 32];
    size_t wrong = 0;
    for (size_t offset = 0; offset < 32; offset++) {
        for (size_t n = 0; n <= 96; n++) {
            memset(span, 0xA5, sizeof span);
            ct_wipe(span + offset, n);
            for (size_t i = 0; i < sizeof span; i++) {
                uint8_t want = (i >= offset && i < offset + n) ? 0 : 0xA5;
                wrong += span[i] != want;
            }
        }
    }
    CHECK(wrong == 0);
    ct_wipe(NULL, 0);
}

static void test_buf(void) {
    uint8_t mem[8];
    wbuf w;
    wb_init(&w, mem, sizeof mem);
    wb_u8(&w, 1);
    size_t mark = wb_mark(&w, 2);
    wb_u24(&w, 0x020304);
    wb_patch16(&w, mark);
    CHECK(!w.err && w.len == 6);
    CHECK(mem[1] == 0 && mem[2] == 3); // patched length = 3 bytes after mark
    wb_bytes(&w, mem, 3);              // overruns: 6 + 3 > 8
    CHECK(w.err);

    rbuf r;
    rb_init(&r, mem, 6);
    CHECK(rb_u8(&r) == 1 && rb_u16(&r) == 3 && rb_u24(&r) == 0x020304);
    CHECK(rb_left(&r) == 0 && !r.err);
    (void)rb_u8(&r);
    CHECK(r.err && rb_left(&r) == 0);
}

static void test_record(void) {
    uint8_t secret[SHA256_LEN];
    ch_rand_bytes(secret, sizeof secret);
    rec_dir tx;
    rec_dir rx;
    TEST_CPU_DIR(tx);
    TEST_CPU_DIR(rx);
    rec_dir_init(&tx, secret);
    rec_dir_init(&rx, secret);

    const char *msg = "matando sapos desde 2026";
    uint8_t rec[128];
    uint8_t pt[128];
    for (int i = 0; i < 3; i++) { // sequence numbers must track
        size_t record_len = 0;
        CHECK(rec_seal(&tx, REC_APPDATA, (const uint8_t *)msg, strlen(msg), rec, sizeof rec,
                       &record_len) == 0);
        size_t pt_len = 0;
        uint8_t type = 0;
        CHECK(rec_open(&rx, rec, record_len, pt, sizeof pt, &pt_len, &type) == 0);
        CHECK(type == REC_APPDATA && pt_len == strlen(msg) && memcmp(pt, msg, pt_len) == 0);
    }
    // Tampered record must fail, and a KeyUpdate rekey must still track.
    size_t record_len = 0;
    CHECK(rec_seal(&tx, REC_APPDATA, (const uint8_t *)msg, strlen(msg), rec, sizeof rec,
                   &record_len) == 0);
    rec[REC_HDR] ^= 1;
    size_t pt_len = 0;
    uint8_t type = 0;
    CHECK(rec_open(&rx, rec, record_len, pt, sizeof pt, &pt_len, &type) == -1);
    uint8_t s2[SHA256_LEN];
    memcpy(s2, secret, sizeof s2);
    rec_dir_update(secret, &tx);
    rec_dir_update(s2, &rx);
    CHECK(memcmp(secret, s2, sizeof s2) == 0);
    CHECK(rec_seal(&tx, REC_ALERT, (const uint8_t *)"\1\0", 2, rec, sizeof rec, &record_len) == 0);
    CHECK(rec_open(&rx, rec, record_len, pt, sizeof pt, &pt_len, &type) == 0);
    CHECK(type == REC_ALERT && pt_len == 2);
}

#include "p256_tests.h"
#include "rfc8439_tests.h"
#include "rfc8448_tests.h"
#include "session_tests.h"

#include "handshake_flight.h"
#include "io_read_tests.h"
#include "io_send_tests.h"
#include "psk_decline_tests.h"
#include "session_report_tests.h"

#include "rsa.h"
#include "rsa_wide_vectors.h"

// rsa.h's CH_RSA_MODULUS_MAX is 384 in every build this main links: the
// device modes stop at RSA-3072. The RSA-4096 and RSA-4032 vectors that
// bin/rsa_test verifies at the webpki bound are refused here by the
// size check, before any arithmetic runs — the same bytes, the other
// verdict, so the bound is what decides.
_Static_assert(CH_RSA_MODULUS_MAX == 384, "unit links rsa.c at the device bound");
static void test_rsa_device_bound(void) {
    uint8_t digest[SHA256_LEN];
    sha256_of((const uint8_t *)rsa4096_message, strlen(rsa4096_message), digest);
    CHECK(memcmp(digest, rsa4096_sha256_digest, sizeof digest) == 0);
    CHECK(sizeof n4096 == 512);
    CHECK(rsa_pss_verify(n4096, sizeof n4096, digest, rsa4096_pss_sig, sizeof rsa4096_pss_sig) ==
          0);
    sha256_of((const uint8_t *)rsa4032_message, strlen(rsa4032_message), digest);
    CHECK(memcmp(digest, rsa4032_sha256_digest, sizeof digest) == 0);
    CHECK(sizeof n4032 == 504);
    CHECK(rsa_pss_verify(n4032, sizeof n4032, digest, rsa4032_pss_sig, sizeof rsa4032_pss_sig) ==
          0);
}

// ch_result_text (result.h): each code a TCP build defines has a text of its own, and a code
// no header defines answers the text for an unknown code.
static void test_result_text(void) {
    static const int codes[] = {CH_OK,      CH_EIO,    CH_EPROTO,    CH_EAUTH,           CH_ECAP,
                                CH_ECLOSED, CH_EINVAL, CH_TCP_AGAIN, CH_KEY_UPDATE_LIMIT};
    const char *unknown = ch_result_text(-100);
    CHECK(strcmp(unknown, "unknown result code") == 0);
    CHECK(strcmp(ch_result_text(CH_OK), "success") == 0);
    for (size_t i = 0; i < sizeof codes / sizeof codes[0]; i++) {
        CHECK(strcmp(ch_result_text(codes[i]), unknown) != 0);
        for (size_t j = 0; j < i; j++) {
            CHECK(strcmp(ch_result_text(codes[i]), ch_result_text(codes[j])) != 0);
        }
    }
}

// A host binary takes the ch_cfg.cpu value it runs under as its one
// argument (test/test_cpu.h); every other binary takes none.
int main(int argc, char **argv) {
    test_take_cpu(argc, argv);
    test_result_text();
    test_session_report();
    test_ct();
    test_sha256();
    test_hmac_hkdf();
    test_chacha20();
    test_poly1305();
    test_aead();
    test_rfc8439_appendix();
    test_rfc8439_poly1305();
    test_x25519();
    test_p256();
    test_buf();
    test_record();
    test_io_send_all();
    test_io_read_record_limit();
    test_rfc8448_1rtt();
    test_rfc8448_binder();
    test_rfc8448_hrr();
    test_seq_exhaustion();
    test_post_handshake();
    test_peer_close_notify();
    test_ticket_exact_fill();
    test_alerts_and_epochs();
    test_peer_fatal_alert();
    test_alert_record_length();
    test_alert_inside_message();
    test_failure_alert_recorded();
    test_connect_cfg();
    test_rxbuf_floor();
    test_pinned_hello_extensions();
    test_psk_hello_bytes();
    test_hello_staging_boundary();
    test_connect_psk_identity_bounds();
    test_connect_hello_send_fails();
    test_epoch_cfg();
    test_ticket_age_cfg();
    test_ticket_trust_cfg();
    test_ticket_trust_slot();
    test_ticket_obfuscated_age();
    test_ch_write();
    test_writable_len();
    test_write_parts();
    test_key_update_one_answer();
    test_key_update_pending_at_close();
    test_key_update_at_epoch_cap();
    test_key_update_run();
    test_key_update_run_refusal_order();
    test_key_update_run_no_data_limit();
    test_split_tickets_within_the_no_data_limit();
    test_split_tickets_without_end();
    test_key_update_request();
    test_key_update_ends_record();
    test_ticket_lifetime_zero();
    test_record_padding();
    test_rsa_device_bound();
    test_decline_handler();
    if (failures > 0) {
        (void)fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    (void)printf("unit: all tests passed\n");
    return 0;
}
