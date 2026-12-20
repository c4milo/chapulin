// Violation file for semgrep --test: each `ruleid:` line must be
// flagged by the named rule, each `ok:` line must not. This file
// never compiles and never should; it proves the tripwires trip.
#include <stddef.h>
#include <stdint.h>

// ruleid: inv-2-freestanding
#include <stdio.h>
// ruleid: inv-2-freestanding
#include <stdlib.h>
// ruleid: inv-2-freestanding
#include <time.h>

typedef struct {
    uint64_t seq;
} fake_dir;

// The key type aes.h declares. This fixture gives it a body,
// which the tree's own headers no longer do: aes.h declares it
// incomplete and aes_public_key.h holds the body, so a library source
// that does not include that header cannot declare one at all. The body
// is here because the lines below take a pointer to one and write a
// field of one, and semgrep --test needs a file it can parse.
typedef struct {
    uint8_t round_keys[176];
} fake_round_keys;

typedef struct {
    fake_round_keys key;
} aes_public_key;

// A function pointer of the shape aes_encrypt_block has. The value
// branch of inv-26-aes-public-keys-only exists for this: a pointer
// that holds an aes_ entry, and a later call through the pointer that
// names no aes_ symbol at all.
typedef void (*block_fn)(const aes_public_key *k, const uint8_t *in, uint8_t *out);

// ok: inv-18-no-global-mutable-state
static const uint8_t table[4] = {1, 2, 3, 4};
// ruleid: inv-18-no-global-mutable-state
static int g_counter;
// ruleid: inv-18-no-global-mutable-state
static uint8_t g_key[32] = {0};

// ok: inv-18-no-global-mutable-state
static int helper(int x);

void ch_rand_bytes(uint8_t *p, size_t n);
void rand_draw(const void *cfg, uint8_t *p, size_t n);
void aead_seal(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
               const uint8_t *pt, size_t n, uint8_t *out, uint8_t *tag);
int memcmp(const void *a, const void *b, size_t n);
int pkcs1_verify(const uint8_t *sig, size_t n);
int x509_read_header(void *r, uint8_t tag, size_t *out_len);
int asn1_get_tag(const uint8_t *p, size_t n);
int der_parse(const uint8_t *sig, size_t n, uint8_t *r, uint8_t *s);
int x509_verify_leaf(const uint8_t *list, size_t list_len, const uint8_t *ca_key_a, size_t ca_a_len,
                     const uint8_t *ca_key_b, size_t ca_b_len, void *out, uint8_t *alert);
int x509_verify_client_leaf(uint8_t algorithm, const uint8_t *ca_key, size_t ca_key_len,
                            const uint8_t *list, size_t list_len, void *out, uint8_t *alert);
int x509_client_chain_ecdsa(const uint8_t *list, size_t list_len, const uint8_t *ca_key_a,
                            size_t ca_a_len, const uint8_t *ca_key_b, size_t ca_b_len, void *out,
                            uint8_t *alert);
int x509_client_chain_rsa(const uint8_t *list, size_t list_len, const uint8_t *ca_key_a,
                          size_t ca_a_len, const uint8_t *ca_key_b, size_t ca_b_len, void *out,
                          uint8_t *alert);
int webpki_verify_leaf_pin(const uint8_t *list, size_t list_len, const void *cfg, void *out,
                           uint8_t *alert);
int webpki_read_certificate_key(const uint8_t *cert, size_t cert_len, void *out, uint8_t *alert);
long time(long *t);
void *malloc(size_t n);
void free(void *p);
void aes_encrypt_block(const aes_public_key *k, const uint8_t *in, uint8_t *out);
void gcm_seal(const aes_public_key *k, const uint8_t *nonce, const uint8_t *pt, size_t pt_len,
              uint8_t *out, uint8_t *tag);
void take_block_fn(block_fn f);
void quic_header_protect(uint8_t *pkt, size_t pn_off, size_t pn_len, uint8_t level,
                         const uint8_t *mask);

static int helper(int x) {
    fake_dir d;
    // ruleid: inv-10-seq-reset-only-in-record
    d.seq = 0;
    fake_dir *pd = &d;
    // ruleid: inv-10-seq-reset-only-in-record
    pd->seq = 0;
    // ok: inv-10-seq-reset-only-in-record
    d.seq = 1;

    uint8_t buf[32];
    // The hook called beside rand_draw rather than through it.
    // ruleid: inv-4-one-draw-path
    ch_rand_bytes(buf, sizeof buf);
    // ok: inv-4-one-draw-path
    // ruleid: inv-4-randomness-files, inv-4-randomness-calls
    rand_draw(0, buf, sizeof buf);

    // ruleid: inv-1-seal-only-in-record
    aead_seal(buf, buf, buf, 0, buf, 0, buf, buf);

    // ruleid: inv-16-no-variable-time-compare
    return memcmp(buf, buf, 32) == x;
}

int use_everything(void) {
    // ruleid: inv-2-no-allocator
    void *p = malloc(16);
    // ruleid: inv-2-no-allocator
    free(p);

    uint8_t buf[32];
    size_t len = 0;
    // ruleid: inv-5-profiled-cert-parser
    x509_read_header(0, 0x30, &len);
    // ruleid: inv-5-profiled-cert-parser
    asn1_get_tag(buf, sizeof buf);
    // ruleid: inv-5-profiled-cert-parser
    der_parse(buf, sizeof buf, buf, buf);
    // The RFC 9001 §5.4.1 header protection call quic_initial.c and
    // quic_packet.c make. "header" ends in the letters the DER prefix
    // spells, and the rule reads a name component rather than a
    // substring, so this call is not a parser.
    // ok: inv-5-profiled-cert-parser
    quic_header_protect(buf, 1, 4, 0, buf);
    // ruleid: inv-20-cert-entry-point
    x509_verify_leaf(buf, sizeof buf, buf, sizeof buf, buf, sizeof buf, 0, buf);
    // ruleid: inv-20-client-chain-entry
    x509_verify_client_leaf(1, buf, sizeof buf, buf, sizeof buf, 0, buf);
    // ruleid: inv-20-client-chain-copies
    x509_client_chain_ecdsa(buf, sizeof buf, buf, sizeof buf, 0, 0, 0, buf);
    // ruleid: inv-20-client-chain-copies
    x509_client_chain_rsa(buf, sizeof buf, buf, sizeof buf, 0, 0, 0, buf);
    // ruleid: inv-20-client-leaf-readers
    x509_client_read_leaf(buf, sizeof buf, 0, buf);
    // ruleid: inv-20-client-leaf-readers
    x509_client_read_key(buf, sizeof buf, 0);
    // ruleid: inv-20-webpki-leaf-pin-entry
    webpki_verify_leaf_pin(buf, sizeof buf, 0, 0, buf);
    // ruleid: inv-20-webpki-leaf-key-reader
    webpki_read_certificate_key(buf, sizeof buf, 0, buf);
    // ruleid: inv-20-no-time-calls
    time(0);

    // Two ways to make a key without calling anything. The rule reads
    // neither, and it no longer needs to: in the tree this type is
    // incomplete outside aes_public_key.h's three readers, so both lines
    // are a compiler error there rather than a pattern to match.
    // ok: inv-26-aes-public-keys-only
    aes_public_key uninitialized;
    // ok: inv-26-aes-public-keys-only
    aes_public_key k = {{{0}}};
    // ruleid: inv-26-aes-public-keys-only
    aes_encrypt_block(&k, buf, buf);
    // ruleid: inv-26-aes-public-keys-only
    gcm_seal(&uninitialized, buf, buf, 0, buf, buf);
    // The traffic families are the other rule's, and the public-key rule
    // leaves them alone: record.c names them, and this rule reads record.c.
    // ok: inv-26-aes-public-keys-only
    // ruleid: inv-26-aes-traffic-keys-only
    gcm_traffic_seal(&uninitialized, buf, buf, 0, buf, buf);
    // ok: inv-26-aes-public-keys-only
    // ruleid: inv-26-aes-traffic-keys-only
    aes_traffic_key_init(&uninitialized, buf, 16);

    // The name used as a value rather than called. Each of these three
    // leaves the call branch nothing to match, so the value branch is
    // what fires.
    // ruleid: inv-26-aes-public-keys-only
    block_fn fp = aes_encrypt_block;
    // ruleid: inv-26-aes-public-keys-only
    take_block_fn(&aes_encrypt_block);
    // ruleid: inv-26-aes-public-keys-only
    take_block_fn(aes_encrypt_block);
    // The call through the pointer names no aes_ symbol, so no branch
    // matches it. The line above is where the rule fires instead.
    // ok: inv-26-aes-public-keys-only
    fp(&k, buf, buf);
    // A write to a field of a key the file already holds. No branch
    // matches this either. In the tree it is a compiler error outside
    // aes_public_key.h's three readers, and inside them it is the shape
    // docs/invariants.md INV-26 states as the review obligation.
    // ok: inv-26-aes-public-keys-only
    k.key.round_keys[0] = buf[0];

    // ruleid: inv-6-no-pkcs1
    return pkcs1_verify(0, 0) + helper(1);
}

// The call counts inv-4-randomness-calls holds. Each function takes the
// name of one the rule admits, and this file never compiles, so a second
// definition of a name is only a second shape to test. The files rule
// reads no path list here, so it fires on every call below.

// ok: inv-4-randomness-calls
void srv_kex_begin(uint8_t *priv) {
    // ruleid: inv-4-randomness-files
    rand_draw(0, priv, 32);
}

// A second call, nested after the admitted one.
// ruleid: inv-4-randomness-calls
int srv_send_server_hello(uint8_t *random32, int retry) {
    // ruleid: inv-4-randomness-files
    rand_draw(0, random32, 32);
    if (retry) {
        // ruleid: inv-4-randomness-files
        rand_draw(0, random32, 32);
    }
    return 0;
}

// A second call after a loop that holds the admitted one.
// ruleid: inv-4-randomness-calls
static void draw_p256_key(uint8_t *draw, int drawn) {
    for (int i = 0; i < 4 && !drawn; i++) {
        // ruleid: inv-4-randomness-files
        rand_draw(0, draw, 32);
    }
    // ruleid: inv-4-randomness-files
    rand_draw(0, draw, 32);
}

// ok: inv-4-randomness-calls
void hsf_begin(uint8_t *priv, uint8_t *random, uint8_t *dz) {
    // ruleid: inv-4-randomness-files
    rand_draw(0, priv, 32);
    // ruleid: inv-4-randomness-files
    rand_draw(0, random, 32);
    // ruleid: inv-4-randomness-files
    rand_draw(0, dz, 64);
}

// ruleid: inv-4-randomness-calls
void hsf_begin(uint8_t *priv, uint8_t *random, uint8_t *dz) {
    // ruleid: inv-4-randomness-files
    rand_draw(0, priv, 32);
    // ruleid: inv-4-randomness-files
    rand_draw(0, random, 32);
    // ruleid: inv-4-randomness-files
    rand_draw(0, dz, 64);
    // ruleid: inv-4-randomness-files
    rand_draw(0, random, 32);
}

// The callers inv-71-public-shake-matrix-only admits: the two matrix
// samplers, whose stream comes from the public seed rho.
void mlk_sample_ntt(mlk_poly *p, const uint8_t seed[32], uint8_t x0, uint8_t x1) {
    shake s;
    // ok: inv-71-public-shake-matrix-only
    shake128_init_public(&s);
}

int mld_sample_ntt_cpu(uint32_t cpu, mld_poly *p, const uint8_t rho[32], uint8_t s, uint8_t r) {
    shake xof;
    // ok: inv-71-public-shake-matrix-only
    shake128_init_public_hw(&xof);
    return 0;
}

// A secret stream on the public context, under either name.
void mlk_sample_cbd(mlk_poly *p, const uint8_t seed[32], uint8_t nonce) {
    shake s;
    // ruleid: inv-71-public-shake-matrix-only
    shake128_init_public(&s);
    // ruleid: inv-71-public-shake-matrix-only
    shake128_init_public_hw(&s);
    // ok: inv-71-public-shake-matrix-only
    shake128_init(&s);
}

// The entries inv-17-secret-keccak-body-in-entry admits: each body inside
// its own entry, which wipes after it.
void keccak_avx2_shake256(uint8_t *const out[4], size_t blocks, const uint8_t *const in[4],
                          size_t n, uint32_t cpu) {
    keccak_x4 state;
    // ok: inv-17-secret-keccak-body-in-entry
    keccak_avx2_shake256_squeeze(&state, out, blocks, in, n, cpu);
    ct_wipe(&state, sizeof state);
}

void keccak_neon_shake256(uint32_t cpu, uint8_t *const out[3], size_t blocks,
                          const uint8_t *const in[3], size_t n) {
    keccak_x3 state;
    // ok: inv-17-secret-keccak-body-in-entry
    keccak_neon_shake256_squeeze(&state, cpu, out, blocks, in, n);
    ct_wipe(&state, sizeof state);
}

void keccak_neon_shake256_x4(uint32_t cpu, uint8_t *const out[4], size_t blocks,
                             const uint8_t *const in[4], size_t n) {
    keccak_neon_x4 state;
    // ok: inv-17-secret-keccak-body-in-entry
    keccak_neon_shake256_squeeze_x4(&state, cpu, out, blocks, in, n);
    ct_wipe(&state, sizeof state);
}

void keccak_avx512_shake256_x8(uint8_t *const out[8], size_t blocks, const uint8_t *const in[8],
                               size_t n) {
    keccak_x8 state;
    // ok: inv-17-secret-keccak-body-in-entry
    keccak_avx512_shake256_squeeze_x8(&state, out, blocks, in, n);
    ct_wipe(&state, sizeof state);
}

// The callers inv-69-keccak-neon-sha3-form-public admits: the choice of the
// form for a secret, and those that run the form on the streams of rho.
static inline void keccak_neon_permute_x3_cpu(keccak_x3 *s, uint32_t cpu) {
    if ((cpu & CH_CPU_CONSTANT_TIME_SHA3) != 0) {
        // ok: inv-69-keccak-neon-sha3-form-public
        keccak_neon_permute_x3(s);
        return;
    }
    keccak_neon_permute_x3_eor3(s);
}

static inline void keccak_neon_permute_x4_cpu(keccak_neon_x4 *s, uint32_t cpu) {
    if ((cpu & CH_CPU_CONSTANT_TIME_SHA3) != 0) {
        // ok: inv-69-keccak-neon-sha3-form-public
        keccak_neon_permute_x4(s);
        return;
    }
    keccak_neon_permute_x4_eor3(s);
}

static int mld_sample_x3(keccak_x3 *s) {
    // ok: inv-69-keccak-neon-sha3-form-public
    keccak_neon_permute_x3(s);
    return 1;
}

static int mld_sample_x4(keccak_neon_x4 *s) {
    // ok: inv-69-keccak-neon-sha3-form-public
    keccak_neon_permute_x4(s);
    return 1;
}

// A body of the secret streams that runs the SHA-3 form whatever the bits
// state.
void keccak_neon_shake256_squeeze_any(keccak_x3 *s, uint32_t cpu) {
    // ruleid: inv-69-keccak-neon-sha3-form-public
    keccak_neon_permute_x3(s);
    // ok: inv-69-keccak-neon-sha3-form-public
    keccak_neon_permute_x3_cpu(s, cpu);
}

// The same body over the four states.
void keccak_neon_shake256_squeeze_any_x4(keccak_neon_x4 *s, uint32_t cpu) {
    // ruleid: inv-69-keccak-neon-sha3-form-public
    keccak_neon_permute_x4(s);
    // ok: inv-69-keccak-neon-sha3-form-public
    keccak_neon_permute_x4_cpu(s, cpu);
}

// The sampler's entry, which hands the streams to mld_sample_x3 and
// mld_sample_x4 and runs no permutation itself.
int mld_sample_ntt_neon(uint32_t cpu, keccak_x3 *s) {
    (void)cpu;
    // ruleid: inv-69-keccak-neon-sha3-form-public
    keccak_neon_permute_x3(s);
    return mld_sample_x3(s);
}

// A signer's caller that runs a body itself, and so skips the wipes.
void mlds_shake256_avx2(uint8_t *const out[4], size_t blocks, const uint8_t *const in[4], size_t n,
                        uint32_t cpu) {
    keccak_x4 state;
    // ruleid: inv-17-secret-keccak-body-in-entry
    keccak_avx2_shake256_squeeze(&state, out, blocks, in, n, cpu);
    // ok: inv-17-secret-keccak-body-in-entry
    keccak_avx2_shake256(out, blocks, in, n, cpu);
}

void mlds_shake256_neon(uint32_t cpu, uint8_t *const out[3], size_t blocks,
                        const uint8_t *const in[3], size_t n) {
    keccak_x3 state;
    // ruleid: inv-17-secret-keccak-body-in-entry
    keccak_neon_shake256_squeeze(&state, cpu, out, blocks, in, n);
}

void mlds_shake256_neon_x4(uint32_t cpu, uint8_t *const out[4], size_t blocks,
                           const uint8_t *const in[4], size_t n) {
    keccak_neon_x4 state;
    // ruleid: inv-17-secret-keccak-body-in-entry
    keccak_neon_shake256_squeeze_x4(&state, cpu, out, blocks, in, n);
    // ok: inv-17-secret-keccak-body-in-entry
    keccak_neon_shake256_x4(cpu, out, blocks, in, n);
}

void mlds_shake256_avx512(uint8_t *const out[8], size_t blocks, const uint8_t *const in[8],
                          size_t n) {
    keccak_x8 state;
    // ruleid: inv-17-secret-keccak-body-in-entry
    keccak_avx512_shake256_squeeze_x8(&state, out, blocks, in, n);
    // ok: inv-17-secret-keccak-body-in-entry
    keccak_avx512_shake256_x8(out, blocks, in, n);
}

// inv-81's three rules over the 1-RTT receive sets.
void quic_drop_previous_keys(ch_quic_priv *q) {
    // ok: inv-81-previous-set-wipe-clears-flag
    ct_wipe(&q->app_rx[CH_QUIC_KEY_PREVIOUS], sizeof q->app_rx[CH_QUIC_KEY_PREVIOUS]);
    q->previous_installed = 0;
}

void quic_drop_previous_keys_forgets(ch_quic_priv *q) {
    // ruleid: inv-81-previous-set-wipe-clears-flag
    ct_wipe(&q->app_rx[CH_QUIC_KEY_PREVIOUS], sizeof q->app_rx[CH_QUIC_KEY_PREVIOUS]);
}

void quic_wipe_all_forgets(ch_quic_priv *q) {
    // ruleid: inv-81-previous-set-wipe-clears-flag
    ct_wipe(q->app_rx, sizeof q->app_rx);
    ct_wipe(&q->app_hp_rx, sizeof q->app_hp_rx);
}

int quic_key_update(ch_quic_priv *q) {
    // ok: inv-81-previous-set-move-sets-flag
    q->app_rx[CH_QUIC_KEY_PREVIOUS] = q->app_rx[CH_QUIC_KEY_CURRENT];
    q->previous_installed = 1;
    return 0;
}

int quic_key_update_forgets(ch_quic_priv *q) {
    // ruleid: inv-81-previous-set-move-sets-flag
    q->app_rx[CH_QUIC_KEY_PREVIOUS] = q->app_rx[CH_QUIC_KEY_CURRENT];
    return 0;
}

int open_at_level(ch_quic_priv *q, uint8_t *pkt, size_t n, uint8_t *set, uint64_t *pn,
                  size_t *len) {
    // ok: inv-81-open-reads-session-flag
    (void)quic_packet_open_application(0, q->app_rx, q->previous_installed, &q->app_hp_rx, 0, pkt,
                                       n, 1, 0, 0, set, pn, len);
    // ruleid: inv-81-open-reads-session-flag
    return quic_packet_open_application(0, q->app_rx, 1, &q->app_hp_rx, 0, pkt, n, 1, 0, 0, set, pn,
                                        len);
}
