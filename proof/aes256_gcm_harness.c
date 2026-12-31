// Proves: aes256_gcm.c's two calls are memory safe and free of UB over any
// key, nonce, aad and message of up to the harness's bounds, NULL pointers
// with a length of 0 and a message in place among them, and any CPU value.
// And that they compute what NIST SP 800-38D section 7 states for an IV of
// 256 bits, over the AES block and the GHASH that the stubs answer:
// - both answer CH_EINVAL exactly for a value cpu_value_ok refuses, one
//   without CH_CPU_CONSTANT_TIME_AES, or a length above
//   CH_AES256_GCM_LEN_MAX, and then run nothing;
// - H is the block of zeros under the caller's key, and J0 is the GHASH of
//   the nonce and its length;
// - block i of the message is under the block of J0 with i + 1 added to its
//   last 32 bits modulo 2^32, for any J0;
// - the tag is the GHASH of the aad, the ciphertext and their lengths,
//   under the block of J0;
// - an open answers CH_OK exactly when that tag is the caller's, runs no
//   counter block before the answer, and leaves zeros when it refuses.
//
// aes_traffic_key_init, aes_traffic_key_cpu, aes_encrypt_schedule and
// gcm_hash_data_hw are stubs in this file. Each asserts the inputs that the
// step of section 7 gives it and answers any bytes. The aes_traffic harness
// and bin/ghash_equiv_test hold the real ones. ct.c is real, and ct_wipe is
// proof/ct_wipe_stub.c's loop.
//
// Bounds. MESSAGE_MAX is two blocks and one byte, so the counter increases
// between blocks and the last block is partial.
#include "harness.h"

#include "aes256_gcm.h"
#include "aes_traffic_key.h"
#include "cpu.h"
#include "ghash_hw.h"

#define MESSAGE_MAX 33
#define AAD_MAX 3

// The inputs of the call under proof, which the stubs compare theirs to.
static uint32_t cpu;
static int seals;
static uint8_t key[CH_AES256_GCM_KEY_LEN];
static uint8_t nonce[CH_AES256_GCM_NONCE_LEN];
static uint8_t aad[AAD_MAX];
static const uint8_t *aad_given;
static size_t aad_len;
static uint8_t message[MESSAGE_MAX]; // the input's bytes before the call
static const uint8_t *hashed;        // where the ciphertext is
static size_t n;

// What the stubs answered.
static uint8_t subkey[AES_BLOCK];
static uint8_t first_counter[AES_BLOCK];
static uint8_t tag_mask[AES_BLOCK];
static uint8_t tag_hash[AES_BLOCK];
static uint8_t keystream[MESSAGE_MAX + AES_BLOCK];
static uint8_t last_hash[AES_BLOCK];
static int keys;
static int described;
static int subkeys;
static int masks;
static size_t counters;
static int hashes;

static size_t message_blocks(void) {
    return (n + AES_BLOCK - 1) / AES_BLOCK;
}

void aes_traffic_key_init(aes_traffic_key *k, const uint8_t *given, size_t key_len) {
    __CPROVER_assert(__CPROVER_w_ok(k, sizeof *k), "the schedule is writable");
    __CPROVER_assert(key_len == AES_256_KEY, "the key is AES-256's");
    size_t i = nondet_size_t();
    __CPROVER_assume(i < AES_256_KEY);
    __CPROVER_assert(given[i] == key[i], "the cipher runs under the caller's key");
    aes_traffic_key any;
    *k = any;
    keys++;
}

void aes_traffic_key_cpu(aes_traffic_key *k, uint32_t value) {
    (void)k;
    __CPROVER_assert(keys == 1 && value == cpu, "the key records the caller's value");
    described++;
}

// The block after J0's i-th increment, as section 6.2 defines inc32.
static void assert_counter(const uint8_t *in, size_t i) {
    uint32_t count = ((uint32_t)first_counter[12] << 24) | ((uint32_t)first_counter[13] << 16) |
                     ((uint32_t)first_counter[14] << 8) | first_counter[15];
    count += (uint32_t)i + 1;
    for (size_t at = 0; at < 12; at++) {
        __CPROVER_assert(in[at] == first_counter[at], "inc32 keeps the first 96 bits");
    }
    __CPROVER_assert(in[12] == (uint8_t)(count >> 24) && in[13] == (uint8_t)(count >> 16) &&
                         in[14] == (uint8_t)(count >> 8) && in[15] == (uint8_t)count,
                     "inc32 adds one modulo 2^32");
}

void aes_encrypt_schedule(const aes_key_schedule *s, const uint8_t in[AES_BLOCK],
                          uint8_t out[AES_BLOCK]) {
    __CPROVER_assert(__CPROVER_r_ok(s, sizeof *s), "the schedule is readable");
    __CPROVER_assert(keys == 1 && described == 1, "the key was expanded");
    uint8_t *answer;
    if (subkeys == 0) {
        size_t i = nondet_size_t();
        __CPROVER_assume(i < AES_BLOCK);
        __CPROVER_assert(in[i] == 0, "H is the block of zeros");
        answer = subkey;
        subkeys++;
    } else if (masks == (seals ? 0 : 1) && counters < message_blocks()) {
        assert_counter(in, counters);
        answer = keystream + counters * AES_BLOCK;
        counters++;
    } else {
        size_t i = nondet_size_t();
        __CPROVER_assume(i < AES_BLOCK);
        __CPROVER_assert(in[i] == first_counter[i], "the tag is under the block of J0");
        answer = tag_mask;
        masks++;
    }
    fill_nondet(answer, AES_BLOCK);
    for (size_t i = 0; i < AES_BLOCK; i++) {
        out[i] = answer[i];
    }
}

// The GHASH of the block that holds two lengths, in bits.
static void assert_lengths(const uint8_t *data, size_t first, size_t second) {
    for (size_t i = 0; i < 8; i++) {
        __CPROVER_assert(data[i] == (uint8_t)(((uint64_t)first * 8) >> (56 - 8 * i)),
                         "the first 64 bits are the aad's length");
        __CPROVER_assert(data[8 + i] == (uint8_t)(((uint64_t)second * 8) >> (56 - 8 * i)),
                         "the last 64 bits are the data's length");
    }
}

// The step of the current hash, 0 for the aad, 1 for the data and 2 for the
// lengths, and whether the padded last block of its bytes is due.
static int step;
static int last_due;

// The bytes that a step hashes.
static const uint8_t *step_bytes(int is_tag) {
    if (step == 0) {
        return aad_given;
    }
    return is_tag ? hashed : nonce;
}

static size_t step_len(int is_tag) {
    if (step == 0) {
        return is_tag ? aad_len : 0;
    }
    return is_tag ? n : sizeof nonce;
}

// The whole blocks of a step, at the caller's own pointer, or the last
// block, whose missing bytes are zeros.
static void assert_step(const uint8_t *data, size_t len, int is_tag) {
    const uint8_t *bytes = step_bytes(is_tag);
    size_t total = step_len(is_tag);
    size_t rest = total % AES_BLOCK;
    size_t i = nondet_size_t();
    if (last_due) {
        __CPROVER_assume(i < AES_BLOCK);
        __CPROVER_assert(len == AES_BLOCK, "the last block is whole");
        __CPROVER_assert(data[i] == (i < rest ? bytes[total - rest + i] : 0), "zeros pad it");
    } else {
        __CPROVER_assume(i < total - rest);
        __CPROVER_assert(data[i] == bytes[i], "the hash is over the step's bytes");
    }
}

// Two hashes of three steps: J0's, and the tag's.
void gcm_hash_data_hw(uint8_t acc[AES_BLOCK], const uint8_t *given_subkey, const uint8_t *powers,
                      const uint8_t *data, size_t len) {
    int is_tag = hashes == 1;
    __CPROVER_assert(hashes < 2, "two hashes run");
    __CPROVER_assert(powers == NULL, "no stored power is given");
    __CPROVER_assert(len == 0 || __CPROVER_r_ok(data, len), "the data is readable");
    size_t i = nondet_size_t();
    __CPROVER_assume(i < AES_BLOCK);
    __CPROVER_assert(given_subkey[i] == subkey[i], "the hash is under H");
    __CPROVER_assert(acc[i] == last_hash[i], "the hash continues, from zeros");
    __CPROVER_assert(!is_tag || counters == (seals ? message_blocks() : 0),
                     "a seal hashes what it encrypted, and an open hashes first");
    if (step == 2) {
        __CPROVER_assert(len == AES_BLOCK, "the lengths fill one block");
        assert_lengths(data, is_tag ? aad_len : 0, is_tag ? n : sizeof nonce);
    } else {
        size_t total = step_len(is_tag);
        __CPROVER_assert(last_due || len == total - total % AES_BLOCK, "the whole blocks");
        if (len != 0) {
            assert_step(data, len, is_tag);
        }
    }
    fill_nondet(last_hash, AES_BLOCK);
    if (len == 0) {
        // No data leaves the hash as it was.
        for (size_t at = 0; at < AES_BLOCK; at++) {
            last_hash[at] = acc[at];
        }
    }
    for (size_t at = 0; at < AES_BLOCK; at++) {
        acc[at] = last_hash[at];
    }
    if (step != 2) {
        last_due = !last_due && step_len(is_tag) % AES_BLOCK != 0;
        step += !last_due;
        return;
    }
    for (size_t at = 0; at < AES_BLOCK; at++) {
        *(is_tag ? &tag_hash[at] : &first_counter[at]) = last_hash[at];
        last_hash[at] = 0;
    }
    step = 0;
    hashes++;
}

static void assert_taken(int rc, const uint8_t *out, const uint8_t *tag) {
    int tag_holds = 1;
    for (size_t i = 0; i < GCM_TAG; i++) {
        tag_holds &= tag[i] == (uint8_t)(tag_hash[i] ^ tag_mask[i]);
    }
    __CPROVER_assert(hashes == 2 && masks == 1 && subkeys == 1, "each step of section 7 runs once");
    __CPROVER_assert(rc == (tag_holds ? CH_OK : CH_EAUTH), "the tag alone decides the answer");
    __CPROVER_assert(!seals || tag_holds, "a seal writes the tag");
    __CPROVER_assert(counters == (tag_holds ? message_blocks() : 0),
                     "a refused open decrypts nothing");
    size_t i = nondet_size_t();
    __CPROVER_assume(i < MESSAGE_MAX && i < n);
    __CPROVER_assert(out[i] == (tag_holds ? (uint8_t)(message[i] ^ keystream[i]) : 0),
                     "the output is the input under the counter blocks, or zeros");
}

int main(void) {
    uint8_t in[MESSAGE_MAX];
    uint8_t other[MESSAGE_MAX];
    uint8_t tag[CH_AES256_GCM_TAG_LEN];
    cpu = nondet_u32();
    seals = nondet_u8() & 1;
    fill_nondet(key, sizeof key);
    fill_nondet(nonce, sizeof nonce);
    fill_nondet(aad, sizeof aad);
    fill_nondet(tag, sizeof tag);
    for (size_t i = 0; i < MESSAGE_MAX; i++) {
        in[i] = message[i] = nondet_u8();
    }
    aad_len = nondet_size_t();
    n = nondet_size_t();
    // Any length the calls refuse, and any the harness's buffers hold.
    __CPROVER_assume(aad_len <= AAD_MAX || (uint64_t)aad_len > CH_AES256_GCM_LEN_MAX);
    __CPROVER_assume(n <= MESSAGE_MAX || (uint64_t)n > CH_AES256_GCM_LEN_MAX);
    int taken = cpu_value_ok(cpu) && (cpu & CH_CPU_CONSTANT_TIME_AES) != 0 &&
                (uint64_t)aad_len <= CH_AES256_GCM_LEN_MAX && (uint64_t)n <= CH_AES256_GCM_LEN_MAX;
    aad_given = aad_len == 0 && (nondet_u8() & 1) ? NULL : aad;
    int empty_null = n == 0 && (nondet_u8() & 1);
    uint8_t *input = empty_null ? NULL : in;
    uint8_t *output = empty_null ? NULL : (nondet_u8() & 1) ? in : other;
    hashed = seals ? output : input;
    int rc = seals ? ch_aes256_gcm_seal(cpu, key, nonce, aad_given, aad_len, input, n, output, tag)
                   : ch_aes256_gcm_open(cpu, key, nonce, aad_given, aad_len, input, n, tag, output);
    __CPROVER_assert((rc == CH_EINVAL) == !taken, "a refusal is the value's or a length's");
    __CPROVER_assert(keys == taken, "a refusal expands no key");
    if (taken) {
        assert_taken(rc, output, tag);
    }
    return 0;
}
