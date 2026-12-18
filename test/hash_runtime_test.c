// bin/hash_runtime_test: which SHA-256, which SHA-512 and which SHA-3 a host
// object's hash calls run under each ch_cfg.cpu value (docs/decisions.md 93).
// test/hash_runtime_sha3.h says which SHA-3 a value picks.
// sha256.h's sha256_on_instructions picks sha256_hw.c's code where the
// value holds CH_CPU_CONSTANT_TIME_SHA256. sha512.h's
// sha512_on_instructions picks sha512_hw.c's where it holds
// CH_CPU_CONSTANT_TIME_SHA512 on arm64 and CH_CPU_AVX2 on x86-64, where
// that file runs sha512_avx2.c's kernel (docs/decisions.md 128). hkdf.h's
// hash_on_instructions picks the copies hkdf_hw.c and keysched_hw.c hold
// where the value holds the bit of the hash a call runs. The two paths of
// a hash compute the same bytes, so no vector can tell which ran:
// test/hash_runtime_count.c counts the calls into each instead, and runs
// every one on sha256.c's or sha512.c's code, so this binary runs no hash
// instruction and none of the kernel's, and gives the same verdict on every
// CPU of its architecture. test/hash_runtime_compress_count.c counts which
// compression function sha512.c's code then calls.
//
// Every row runs under each of the 256 values the eight bits beside
// CH_CPU_PROBED make, and under 0, which a wiped record direction holds. On
// x86-64 the SHA-3 rows run under those 256 with each set of the two bits
// test/hash_runtime_sha3.h names too.
// CH_CPU_AVX512_IFMA, 0x100, picks no hash. A row is one call that takes a
// session's value. It runs first under CH_CPU_PROBED alone, which names no
// instruction, and that run's calls into sha256.c and sha512.c are the row's
// counts. Under the value, the row must then, for each of the two hashes:
//
//   - make every one of those calls on the instructions where the value
//     holds the hash's bit, and none on sha256.c or sha512.c;
//   - make every one on that file where it does not, and none on the
//     instructions;
//   - write the same bytes either way.
//
// So a predicate that reads another bit fails under the values that hold
// one bit and not the other, an entry that leaves a call on the other path
// fails its count, a copy that calls a hash under its own name fails it
// too, and a SHA-384 call that follows the SHA-256 bit, or a SHA-256 call
// that follows the SHA-512 bit, fails under a value with one of the two.
// On x86-64 a SHA-512 call follows CH_CPU_AVX2, and one that follows the
// SHA-512 bit or the SHA-256 bit fails the same way.
//
// The rows: sha256.h's three entries and sha512.h's five; hkdf.h's five
// and keysched.h's, at each hash length; p256_sign_cpu, whose RFC 6979
// nonce runs HMAC-SHA-256, and under CH_JWS ed25519_sign, which hashes on
// SHA-512 (test/hash_runtime_signers.h); transcript.h's two; in a server role
// srv_hash_signed_content, the SHA-256 of a CertificateVerify's signed
// content, and srv_parse_client_hello, whose frozen digest is a SHA-256
// of the ClientHello, and srv_cookie_mint with srv_cookie_open, whose MAC is
// an HMAC-SHA-256 (test/hash_runtime_srv.h); a record direction's keying
// and its KeyUpdate, which read the direction's cpu, under each suite; in
// a QUIC build a level's keys, their update and an Initial packet
// (test/hash_runtime_quic.h); and in a TRUST=webpki build webpki_ticket.h's
// three calls (test/hash_runtime_webpki.h) and rsa_pss_verify_cpu, whose
// decode hashes on SHA-256 (test/hash_runtime_rsa.h), and ML-KEM-768's key
// generation, encapsulation and decapsulation, whose SHA-3 and SHAKE calls
// take the value (test/hash_runtime_mlkem.h). That build also runs
// the two RSA-PSS signers under one value and rsa_pss_verify, which takes no
// value, apart from the rows. The Makefile builds the file twice: as a QUIC
// TRUST=webpki object with the suites, and as a TCP server object with the
// exporter, whose two entries a QUIC object lacks.
//
// One row computes more than hashes: the Initial packet's seal runs
// AES-128-GCM, on the path the value's AES and VAES bits pick. That row
// clears the bits that pick an AES or ChaCha20 path, so no row runs an
// instruction a CPU may lack, and test/aes-runtime-qemu.sh runs both
// binaries on a CPU model without any of them.
//
// What each path computes is held elsewhere: bin/sha2_equiv_test calls
// them against the portable code, and the host vector binaries and the
// host Wycheproof test run the published vectors on them.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ch_assert.h"
#include "hash_runtime_count.h"
#include "hkdf.h"
#include "keysched.h"
#include "record.h"
#include "sha256.h"
#include "sha512.h"
#include "suite.h"
#include "transcript.h"

#if !defined(CH_CPU_RUNTIME) || !defined(CH_SUITE_AES_GCM)
#error "bin/hash_runtime_test is a host object with the suites: -DCH_CPU_RUNTIME -DCH_SUITE_AES_GCM"
#endif

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

static int failures = 0;
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            failures++;                                                                            \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
        }                                                                                          \
    } while (0)

#define INPUT ((size_t)300)
#define KEY ((size_t)100)
#define OUTPUT ((size_t)256)

// Where a call that writes two or three secrets writes its second and third.
#define SECOND ((size_t)HKDF_HASH_MAX)
#define THIRD ((size_t)(2 * HKDF_HASH_MAX))

// What every row reads: a message, a key longer than a SHA-256 block, which
// HMAC hashes before it uses it, a pseudorandom key of the longest hash,
// which is RFC 5869's name for the secret HKDF-Expand takes, and a
// transcript hash of that length.
static uint8_t input[INPUT];
static uint8_t key[KEY];
static uint8_t pseudorandom_key[HKDF_HASH_MAX];
static uint8_t transcript_hash[HKDF_HASH_MAX];
// What a row writes, which must be the same bytes on either path.
static uint8_t output[OUTPUT];
// The hash length and the suite the rows that take one run at.
static size_t row_hash_len;
static uint16_t row_suite;

static void fill(uint8_t *p, size_t n, uint8_t seed) {
    for (size_t i = 0; i < n; i++) {
        p[i] = (uint8_t)(seed + 7 * i);
    }
}

// What a value names, written here apart from the library's predicates so
// that a wrong predicate fails a row: the SHA-256 instructions under the
// SHA-256 bit, and sha512_hw.c's calls under the SHA-512 bit on arm64 and
// under CH_CPU_AVX2 on x86-64.
static int names_sha256(uint32_t cpu) {
    return (cpu & CH_CPU_CONSTANT_TIME_SHA256) != 0;
}

static int names_sha512(uint32_t cpu) {
#ifdef __aarch64__
    return (cpu & CH_CPU_CONSTANT_TIME_SHA512) != 0;
#else
    return (cpu & CH_CPU_AVX2) != 0;
#endif
}

static void reset_calls(void) {
    memset(&sha3_portable_calls, 0, sizeof sha3_portable_calls);
    memset(&sha3_hw_calls, 0, sizeof sha3_hw_calls);
    memset(&sha256_portable_calls, 0, sizeof sha256_portable_calls);
    memset(&sha256_hw_calls, 0, sizeof sha256_hw_calls);
    memset(&sha512_c_calls, 0, sizeof sha512_c_calls);
    memset(&sha512_hw_calls, 0, sizeof sha512_hw_calls);
}

static int same_calls(const hash_calls *a, const hash_calls *b) {
    return a->updates == b->updates && a->finals == b->finals &&
           a->whole_messages == b->whole_messages;
}

static int no_calls(const hash_calls *a) {
    static const hash_calls none = {0, 0, 0};
    return same_calls(a, &none);
}

// One call that takes a session's ch_cfg.cpu and writes into output.
typedef struct {
    const char *name;
    void (*call)(uint32_t cpu);
} row;

// Whether one hash's calls since the last reset are the counted ones, all
// on the path on_instructions names.
static int calls_on(int on_instructions, const hash_calls *counted, const hash_calls *portable,
                    const hash_calls *hw) {
    const hash_calls *taken = on_instructions ? hw : portable;
    const hash_calls *left = on_instructions ? portable : hw;
    return same_calls(taken, counted) && no_calls(left);
}

#include "hash_runtime_sha3.h"

// The row under cpu, against the same row under CH_CPU_PROBED alone.
static void check_row(const row *r, uint32_t cpu) {
    uint8_t want[OUTPUT];
    memset(output, 0, sizeof output);
    reset_calls();
    r->call(CH_CPU_PROBED);
    hash_calls counted256 = sha256_portable_calls;
    hash_calls counted512 = sha512_c_calls;
    hash_calls counted3 = sha3_portable_calls;
    int probed_alone_ok =
        no_calls(&sha256_hw_calls) && no_calls(&sha512_hw_calls) && no_calls(&sha3_hw_calls);
    memcpy(want, output, sizeof want);

    memset(output, 0, sizeof output);
    reset_calls();
    r->call(cpu);
    int sha256_ok =
        calls_on(names_sha256(cpu), &counted256, &sha256_portable_calls, &sha256_hw_calls);
    int sha512_ok = calls_on(names_sha512(cpu), &counted512, &sha512_c_calls, &sha512_hw_calls);
    int sha3_ok = sha3_calls_ok(r->name, cpu, &counted3);
    int bytes_ok = memcmp(output, want, sizeof want) == 0;
    CHECK(probed_alone_ok);
    CHECK(sha256_ok);
    CHECK(sha512_ok);
    CHECK(sha3_ok);
    CHECK(bytes_ok);
    if (!probed_alone_ok || !sha256_ok || !sha512_ok || !bytes_ok) {
        (void)fprintf(stderr,
                      "hash runtime: %s at hash length %zu, suite 0x%04x, under ch_cfg.cpu 0x%x: "
                      "SHA-256 made %lu, %lu and %lu calls on sha256.c and %lu, %lu and %lu on "
                      "the instructions, and SHA-512 %lu, %lu and %lu on sha512.c and %lu, %lu "
                      "and %lu on the instructions\n",
                      r->name, row_hash_len, (unsigned)row_suite, (unsigned)cpu,
                      sha256_portable_calls.updates, sha256_portable_calls.finals,
                      sha256_portable_calls.whole_messages, sha256_hw_calls.updates,
                      sha256_hw_calls.finals, sha256_hw_calls.whole_messages,
                      sha512_c_calls.updates, sha512_c_calls.finals, sha512_c_calls.whole_messages,
                      sha512_hw_calls.updates, sha512_hw_calls.finals,
                      sha512_hw_calls.whole_messages);
    }
}

#include "hash_runtime_hashes.h"

// The calls that take no value run sha256.c and sha512.c, whatever a
// session states.
static void check_plain_names(void) {
    sha256 s;
    sha512 wide;
    reset_calls();
    sha256_init(&s);
    sha256_update(&s, input, INPUT);
    sha256_final(&s, output);
    sha256_of(input, INPUT, output);
    sha384_init(&wide);
    sha512_update(&wide, input, INPUT);
    sha384_final(&wide, output);
    sha512_of(input, INPUT, output);
    hmac_sha256(key, KEY, input, INPUT, output);
    hmac(SHA384_LEN, key, KEY, input, INPUT, output);
    hkdf_expand_label(SHA256_LEN, pseudorandom_key, "key", NULL, 0, output, 32);
    ks_verify_data(SHA256_LEN, pseudorandom_key, transcript_hash, output);
    ks_verify_data(SHA384_LEN, pseudorandom_key, transcript_hash, output);
    CHECK(no_calls(&sha256_hw_calls) && no_calls(&sha512_hw_calls));
    CHECK(!no_calls(&sha256_portable_calls) && !no_calls(&sha512_c_calls));
}

// hkdf.h's entries. hmac_sha256_cpu runs SHA-256 at every hash length.
static void row_hmac_sha256(uint32_t cpu) {
    hmac_sha256_cpu(cpu, key, KEY, input, INPUT, output);
}

static void row_hmac(uint32_t cpu) {
    hmac_cpu(cpu, row_hash_len, key, KEY, input, INPUT, output);
}

static void row_hkdf_extract(uint32_t cpu) {
    hkdf_extract_cpu(cpu, row_hash_len, key, KEY, input, INPUT, output);
}

static void row_hkdf_expand(uint32_t cpu) {
    hkdf_expand_cpu(cpu, row_hash_len, pseudorandom_key, input, 20, output, 3 * row_hash_len + 5);
}

static void row_hkdf_expand_label(uint32_t cpu) {
    hkdf_expand_label_cpu(cpu, row_hash_len, pseudorandom_key, "c hs traffic", transcript_hash,
                          row_hash_len, output, row_hash_len);
}

// keysched.h's entries.
static void row_ks_early(uint32_t cpu) {
    ks_early_cpu(cpu, row_hash_len, key, KEY, 1, output, output + SECOND);
}

static void row_ks_verify_data(uint32_t cpu) {
    ks_verify_data_cpu(cpu, row_hash_len, pseudorandom_key, transcript_hash, output);
}

static void row_ks_handshake(uint32_t cpu) {
    ks_handshake_cpu(cpu, row_hash_len, pseudorandom_key, key, 32, transcript_hash, output,
                     output + SECOND, output + THIRD);
}

static void row_ks_master(uint32_t cpu) {
    ks_master_cpu(cpu, row_hash_len, pseudorandom_key, transcript_hash, output, output + SECOND,
                  output + THIRD);
}

static void row_ks_res_master(uint32_t cpu) {
    ks_res_master_cpu(cpu, row_hash_len, pseudorandom_key, transcript_hash, output);
}

static void row_ks_res_psk(uint32_t cpu) {
    ks_res_psk_cpu(cpu, row_hash_len, pseudorandom_key, key, 8, output);
}

#ifdef CH_EXPORTER
static void row_ks_exp_master(uint32_t cpu) {
    ks_exp_master_cpu(cpu, row_hash_len, pseudorandom_key, transcript_hash, output);
}

static void row_ks_exporter(uint32_t cpu) {
    ks_exporter_cpu(cpu, row_hash_len, pseudorandom_key, "EXPORTER-test", input, INPUT, output, 80);
}
#endif

// transcript.h's entries. A build with SHA-384 hashes the transcript with
// both hashes, so the update runs SHA-256 at either hash length, the
// update after a selection runs the one hash_len names, and so does the
// digest.
static void row_transcript(uint32_t cpu) {
    ch_transcript t;
    transcript_init(&t);
    transcript_update_cpu(cpu, &t, input, 100);
    transcript_update_selected_cpu(cpu, &t, row_hash_len, input + 100, 70);
    transcript_hash_after_cpu(cpu, &t, row_hash_len, input + 170, 50, output);
}

// A record direction, which reads its own cpu: keyed under row_suite, then
// rekeyed as KeyUpdate rekeys it. The row clears the value's AES bit, as
// row_quic_keys does and for its reason (test/hash_runtime_quic.h).
static void row_record_direction(uint32_t cpu_value) {
    uint32_t cpu = cpu_value & ~(uint32_t)CH_CPU_CONSTANT_TIME_AES;
    uint8_t traffic_secret[HKDF_HASH_MAX];
    memcpy(traffic_secret, pseudorandom_key, sizeof traffic_secret);
    rec_dir d;
    memset(&d, 0, sizeof d);
    d.cpu = cpu;
    rec_dir_init_suite(&d, traffic_secret, row_suite);
    memcpy(output, d.key, sizeof d.key);
    memcpy(output + sizeof d.key, d.iv, sizeof d.iv);
    rec_dir_update(traffic_secret, &d);
    memcpy(output + 64, d.key, sizeof d.key);
    memcpy(output + 64 + sizeof d.key, d.iv, sizeof d.iv);
    memcpy(output + 128, traffic_secret, sizeof traffic_secret);
    CHECK(d.cpu == cpu);
}

#include "hash_runtime_mlkem.h"
#include "hash_runtime_quic.h"
#include "hash_runtime_rsa.h"
#include "hash_runtime_signers.h"
#include "hash_runtime_srv.h"
#include "hash_runtime_webpki.h"

// The rows that take no hash length and no suite.
static const row fixed_rows[] = {
    {"sha256_update_cpu and sha256_final_cpu", row_sha256_update_final      },
    {"sha256_of_cpu",                          row_sha256_of                },
    {"sha512_update_cpu and sha512_final_cpu", row_sha512_update_final      },
    {"sha512_update_cpu and sha384_final_cpu", row_sha384_update_final      },
    {"sha512_of_cpu",                          row_sha512_of                },
    {"sha384_of_cpu",                          row_sha384_of                },
    {"sha3_256_cpu",                           row_sha3_256                 },
    {"sha3_512_cpu",                           row_sha3_512                 },
    {"shake_absorb_cpu and shake_squeeze_cpu", row_shake                    },
    {"hmac_sha256_cpu",                        row_hmac_sha256              },
    {"p256_sign_cpu",                          row_p256_sign                },
    {"p256_sign_hedged_cpu",                   row_p256_sign_hedged         },
#ifdef CH_JWS
    {"ed25519_sign",                           row_ed25519_sign             },
#endif
#ifdef CH_ROLE_SERVER
    {"srv_parse_client_hello",                 row_srv_parse_client_hello   },
    {"srv_cookie_mint and srv_cookie_open",    row_srv_cookie               },
    {"x509_verify_client_leaf",                row_x509_client_chain        },
    {"x509_client_read_leaf",                  row_x509_client_read_leaf    },
#endif
#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
    {"quic_initial_seal",                      row_quic_initial             },
#endif
#ifdef CH_TRUST_WEBPKI
    {"webpki_ticket_config_hash",              row_webpki_ticket_config_hash},
    {"webpki_ticket_binding",                  row_webpki_ticket_binding    },
    {"webpki_resumption_ok",                   row_webpki_resumption_ok     },
    {"rsa_pss_verify_cpu",                     row_rsa_pss_verify           },
    {"webpki_verify_signed under SHA-256",     row_webpki_signed_sha256     },
    {"webpki_verify_signed under SHA-384",     row_webpki_signed_sha384     },
#endif
};

// The rows that run the hash row_hash_len names.
static const row hash_rows[] = {
    {"hmac_cpu",                              row_hmac                 },
    {"hkdf_extract_cpu",                      row_hkdf_extract         },
    {"hkdf_expand_cpu",                       row_hkdf_expand          },
    {"hkdf_expand_label_cpu",                 row_hkdf_expand_label    },
    {"ks_early_cpu",                          row_ks_early             },
    {"ks_verify_data_cpu",                    row_ks_verify_data       },
    {"ks_handshake_cpu",                      row_ks_handshake         },
    {"ks_master_cpu",                         row_ks_master            },
    {"ks_res_master_cpu",                     row_ks_res_master        },
    {"ks_res_psk_cpu",                        row_ks_res_psk           },
#ifdef CH_EXPORTER
    {"ks_exp_master_cpu",                     row_ks_exp_master        },
    {"ks_exporter_cpu",                       row_ks_exporter          },
#endif
    {"the transcript",                        row_transcript           },
#ifdef CH_ROLE_SERVER
    {"srv_hash_signed_content",               row_srv_signed_content   },
#endif
#ifdef CH_TRUST_WEBPKI
    {"hsa_hash_signed_content under SHA-256", row_signed_content_sha256},
    {"hsa_hash_signed_content under SHA-384", row_signed_content_sha384},
    {"hsa_hash_client_signed_content",        row_client_signed_content},
#endif
};

// The rows that run under the suite row_suite names.
static const row suite_rows[] = {
    {"a record direction",  row_record_direction},
#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
    {"a QUIC level's keys", row_quic_keys       },
#endif
};

#define COUNT(a) (sizeof(a) / sizeof(a)[0])

// The rows of sha3.h's entries once more under each of the 256 values with each set of
// sha3_copy_bits but the empty one, which no other row's path reads, and the count of those values.
static unsigned check_sha3_values(void) {
    static const row sha3_rows[] = {
        {"sha3_256_cpu",                           row_sha3_256},
        {"sha3_512_cpu",                           row_sha3_512},
        {"shake_absorb_cpu and shake_squeeze_cpu", row_shake   },
    };
    unsigned values = 0;
    for (size_t k = 1; k < COUNT(sha3_copy_bits); k++) {
        for (uint32_t bits = 0; bits < 256 && failures == 0; bits++) {
            for (size_t i = 0; i < COUNT(sha3_rows); i++) {
                check_row(&sha3_rows[i], CH_CPU_PROBED | (bits << 1) | sha3_copy_bits[k]);
            }
            check_mlkem(CH_CPU_PROBED | (bits << 1) | sha3_copy_bits[k]);
            values++;
        }
    }
    return values;
}

static void check_value(uint32_t cpu) {
    static const size_t hash_lens[] = {SHA256_LEN, SHA384_LEN};
    static const uint16_t suites[] = {SUITE_CHACHA20_POLY1305_SHA256, SUITE_AES_128_GCM_SHA256,
                                      SUITE_AES_256_GCM_SHA384};
    row_hash_len = 0;
    row_suite = 0;
    for (size_t i = 0; i < COUNT(fixed_rows); i++) {
        check_row(&fixed_rows[i], cpu);
    }
    check_mlkem(cpu);
    for (size_t h = 0; h < COUNT(hash_lens); h++) {
        row_hash_len = hash_lens[h];
        for (size_t i = 0; i < COUNT(hash_rows); i++) {
            check_row(&hash_rows[i], cpu);
        }
    }
    row_hash_len = 0;
    for (size_t s = 0; s < COUNT(suites); s++) {
        row_suite = suites[s];
        for (size_t i = 0; i < COUNT(suite_rows); i++) {
            check_row(&suite_rows[i], cpu);
        }
    }
}

int main(void) {
    fill(input, sizeof input, 0x99);
    fill(key, sizeof key, 0x11);
    fill(pseudorandom_key, sizeof pseudorandom_key, 0x44);
    fill(transcript_hash, sizeof transcript_hash, 0x55);
    setup_webpki_rows();
    setup_rsa_rows();
    check_plain_names();
    // The eight bits beside CH_CPU_PROBED are 0x02 to 0x100, so the 256
    // values are the probe's bit and each of 0 to 255 shifted up one.
    for (uint32_t bits = 0; bits < 256 && failures == 0; bits++) {
        check_value(CH_CPU_PROBED | (bits << 1));
    }
    check_value(0);
    check_mlkem_more_values();
    check_rsa_calls_apart();
    unsigned values = check_sha3_values();
    // A host object compresses on sha512_compress_blocks.c, and never on
    // sha512_compress.c's function, the reference (docs/decisions.md 127).
    CHECK(sha512_compress_blocks_calls != 0 && sha512_compress_calls == 0);
    if (failures == 0) {
        (void)printf("hash runtime: under each of 257 ch_cfg.cpu values, every SHA-256 call of "
                     "every row ran on the instructions where CH_CPU_CONSTANT_TIME_SHA256 was "
                     "set and on sha256.c anywhere else, every SHA-512 call on sha512_hw.c "
                     "where CH_CPU_CONSTANT_TIME_SHA512 was set in an arm64 object or CH_CPU_AVX2 "
                     "in an x86-64 one, and on sha512.c anywhere else, and under those and %u "
                     "more every SHA-3 call, ML-KEM-768's in a TRUST=webpki build too, on "
                     "sha3_hw.c where the SHA-3 bit was set in an arm64 "
                     "object that clang compiled or CH_CPU_BMI1 and CH_CPU_BMI2_ADX in an x86-64 "
                     "one, and on sha3.c anywhere else\n",
                     values);
    }
    return failures != 0;
}
