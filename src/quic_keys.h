// QUIC packet protection keys (RFC 9001 §5.1) and the key update of
// §6.1, for every encryption level whose AEAD is the cipher suite TLS
// negotiated: TLS_CHACHA20_POLY1305_SHA256, and under -DCH_SUITE_AES_GCM
// TLS_AES_128_GCM_SHA256 and TLS_AES_256_GCM_SHA384 too
// (docs/decisions.md 58). It takes the place of record.[ch] in a
// TRANSPORT=quic-nonblocking build: rec_dir holds one direction of TLS record
// protection, and the types here hold one direction of one QUIC
// encryption level. The Initial level is the exception and takes
// aes.h's aes_public_key instead, because RFC 9001 §5.2 fixes
// AEAD_AES_128_GCM there.
//
// Pure derivation. Nothing here seals, opens, samples a packet or reads
// a packet number; quic_packet.[ch] does that over the values this file
// writes. Only a TRANSPORT=quic-nonblocking build compiles it. docs/quic.md states
// the mode.
#ifndef CH_QUIC_KEYS_H
#define CH_QUIC_KEYS_H
#ifdef CH_TRANSPORT_QUIC_NONBLOCKING

#include <stddef.h>
#include <stdint.h>

#include "aead.h"
#include "cfg.h"
#include "chacha20.h"
#include "public_sizes.h"
#include "sha256.h"
#include "suite.h"

// CH_QUIC_KEY_SETS and the three names that index the key sets,
// CH_QUIC_KEY_PREVIOUS, CH_QUIC_KEY_CURRENT and CH_QUIC_KEY_NEXT, are in
// public_sizes.h, because ch_quic_open reports one to its caller.

// The library builds as C, so the guard always runs. It holds the array
// size and the slot names to one statement of the same fact.
#ifndef __cplusplus
_Static_assert(CH_QUIC_KEY_SETS == CH_QUIC_KEY_NEXT + 1,
               "the key set count and its slot names must agree");
#endif

// One direction of one encryption level: the packet protection key and
// the packet protection IV of RFC 9001 §5.1, derived under the labels
// "quic key" and "quic iv" (rfc9001.txt:1029-1032), or "quicv2 key" and
// "quicv2 iv" in QUIC version 2 (rfc9369.txt:167-174). It carries no
// sequence number, where rec_dir carries one: QUIC's packet number
// comes from the caller on every call, so nothing here counts packets.
typedef struct {
    uint8_t key[AEAD_KEY];
    uint8_t iv[AEAD_NONCE];
#ifdef CH_SUITE_AES_GCM
    // Which AEAD this set runs, as the suite's code point, as rec_dir
    // records it; key holds suite_key_len(suite) bytes and zero past
    // them. sealed counts the packets quic_packet_seal protected under
    // this set, which RFC 9001 §6.6 limits for AES-GCM
    // (rfc9001.txt:1812-1813); a key update writes a new set and so
    // starts the count again. Both are public.
    uint16_t suite;
    // 1 when quic_keys_init_suite wrote schedule and ghash_powers below,
    // and 0 under ChaCha20, under a cpu without CH_CPU_CONSTANT_TIME_AES,
    // and in a set quic_keys_select chose, which copies neither:
    // quic_packet.c then expands the key at each use, and the AEAD
    // computes its powers. Public. A device object stores neither and
    // never reads it.
    uint8_t stored;
    uint64_t sealed;
#endif
#ifdef CH_AES_STORED_SCHEDULE
    // The expanded schedule of key under an AES-GCM suite, the bytes of
    // one aes_key_schedule, which quic_keys_init_suite writes with the key
    // and quic_packet.c copies onto its frame for each packet. Zero under
    // ChaCha20. A host object alone holds it (suite.h, docs/decisions.md
    // 160).
    uint8_t schedule[SUITE_AES_SCHEDULE_LEN];
    // The powers H^1 to H^8 of key's hash subkey under an AES-GCM suite,
    // which quic_keys_init_suite writes with schedule, so a key update
    // writes them again, and each packet's seal or open reads them here.
    // Zero where stored is 0, and quic_keys_select copies none
    // (suite.h, docs/decisions.md 234).
    uint8_t ghash_powers[SUITE_GHASH_POWERS_LEN];
#endif
} quic_keys;

// One 1-RTT receive key set: the packet protection key and IV of
// quic_keys, and the suite in a build with several suites. ch_quic holds
// three, CH_QUIC_KEY_PREVIOUS, CH_QUIC_KEY_CURRENT and CH_QUIC_KEY_NEXT.
// quic_keys_select copies the key and the IV of the one a packet selects
// into a quic_keys on its frame, with stored at 0. RFC 9001 §9.5 makes
// the selection secret (rfc9001.txt:2110-2112), so a stored schedule or
// stored powers could be read only through a masked copy of all three
// sets. That copy costs more than an expansion (docs/decisions.md 160 and
// 234). So this type holds no schedule and no powers, in any object. It
// holds no count either, because no packet is sealed under it.
typedef struct {
    uint8_t key[AEAD_KEY];
    uint8_t iv[AEAD_NONCE];
#ifdef CH_SUITE_AES_GCM
    // Which AEAD this set runs, as quic_keys records it; key holds
    // suite_key_len(suite) bytes and zero past them. Public.
    uint16_t suite;
#endif
} quic_receive_keys;

// The bit of ch_quic's app_rx_installed for one of the three receive sets,
// named by CH_QUIC_KEY_PREVIOUS, CH_QUIC_KEY_CURRENT or CH_QUIC_KEY_NEXT.
// The argument is always one of those names and never the set that a packet
// selects, which is secret, so the shift is by a public amount.
#define QUIC_KEY_SET_BIT(set) ((uint8_t)(1U << (set)))

// The header protection key of RFC 9001 §5.1, derived under the label
// "quic hp", or "quicv2 hp" in QUIC version 2, one per direction per
// encryption level. It is a type of
// its own rather than a third field of quic_keys because its lifetime
// differs: §5.4 uses the same header protection key for the whole
// connection, with the value not changing after a key update
// (rfc9001.txt:1172-1174), and §6.1 repeats the rule for the update
// step, where the header protection key is not updated
// (rfc9001.txt:1607). So each value here is written once, when that
// level's traffic secret arrives, and quic_keys_update never touches
// one. A build that derived a new header protection key on an update
// would compute a mask the peer cannot reproduce, and every 1-RTT
// packet after the first update would fail header protection removal at
// both ends.
typedef struct {
    uint8_t key[CHACHA20_KEY];
#ifdef CH_SUITE_AES_GCM
    // The suite whose header protection this key runs: ChaCha20 (§5.4.4)
    // or AES (§5.4.3), with key holding suite_key_len(suite) bytes.
    uint16_t suite;
#endif
#ifdef CH_AES_STORED_SCHEDULE
    // The expanded schedule of key under an AES suite, and whether it
    // holds one, as quic_keys keeps them, which quic_hp_key_init_suite
    // writes and quic_hp_mask reads.
    uint8_t schedule[SUITE_AES_SCHEDULE_LEN];
    uint8_t stored;
#endif
} quic_hp_key;

// Derives one direction's packet protection key and IV from that
// direction's traffic secret under one QUIC version's labels, which
// quic_version.h holds: HKDF-Expand-Label(secret, "quic key", "",
// AEAD_KEY) and HKDF-Expand-Label(secret, "quic iv", "", AEAD_NONCE) in
// version 1, and "quicv2 key" and "quicv2 iv" in version 2
// (rfc9369.txt:167-174). QUIC passes a zero-length context to every one
// of these labels (RFC 9001 §5.1, rfc9001.txt:1017-1021,
// rfc9001.txt:1029-1032). RFC 9001 Appendix A.5 is the version 1 vector
// for the 1-RTT level and RFC 9369 Appendix A.5 the version 2 one
// (rfc9369.txt:584-638).
//
// Requires: cpu is the session's ch_cfg.cpu in a host object, where it
// picks the code the derivation's hash runs on (hkdf.h), and any
// value in a device object, which holds one path and never reads it, as
// quic_packet.h's calls take it; k is not NULL; version is the session's
// negotiated version, ch_tls.quic_negotiated_version, which is one
// quic_version_derived admits; secret holds SHA256_LEN bytes, one of the
// traffic secrets keysched.c derives for this level and direction. The
// caller owns the secret and this call does not wipe it, because the §6.1
// update step reads it again.
//
// Writes k whole and cannot fail, so it returns nothing. It is the
// rec_dir_init of this transport.
void quic_keys_init(uint32_t cpu, quic_keys *k, uint32_t version, const uint8_t secret[SHA256_LEN]);

// quic_keys_init for a 1-RTT receive set: the same two derivations, under
// the same requirements, written into r whole. It stores no schedule and
// no powers, because r holds neither.
void quic_receive_keys_init(uint32_t cpu, quic_receive_keys *r, uint32_t version,
                            const uint8_t secret[SHA256_LEN]);

// Derives one direction's header protection key from the same traffic
// secret under the same version's label: HKDF-Expand-Label(secret,
// "quic hp", "", CHACHA20_KEY) in version 1, and "quicv2 hp" in
// version 2.
//
// Requires: h is not NULL; cpu, version and secret are the ones
// quic_keys_init took for this level and direction. The caller calls it
// once per direction per level, when that level's traffic secret arrives,
// and never again for that level: the value does not change for the life
// of the connection (rfc9001.txt:1172-1174).
//
// Writes h whole and cannot fail, so it returns nothing.
void quic_hp_key_init(uint32_t cpu, quic_hp_key *h, uint32_t version,
                      const uint8_t secret[SHA256_LEN]);

#ifdef CH_SUITE_AES_GCM
// quic_keys_init, quic_hp_key_init and quic_receive_keys_init for a
// build that holds several suites: each derives at the suite's hash from a
// secret that long, the packet protection key and the header protection
// key at the suite's key length, and records the suite. RFC 9001 §5.1
// derives every one of these with the suite's HKDF (rfc9001.txt:1017-1021)
// and §5.4.3 keys AES header protection with the AEAD's key size. The
// three calls without the suffix are these calls with
// TLS_CHACHA20_POLY1305_SHA256.
void quic_keys_init_suite(uint32_t cpu, quic_keys *k, uint32_t version, const uint8_t *secret,
                          uint16_t suite);
void quic_hp_key_init_suite(uint32_t cpu, quic_hp_key *h, uint32_t version, const uint8_t *secret,
                            uint16_t suite);
void quic_receive_keys_init_suite(uint32_t cpu, quic_receive_keys *r, uint32_t version,
                                  const uint8_t *secret, uint16_t suite);
#define QUIC_KEYS_INIT_SUITE(cpu, k, version, secret, suite)                                       \
    quic_keys_init_suite((cpu), (k), (version), (secret), (suite))
#define QUIC_RECEIVE_KEYS_INIT_SUITE(cpu, r, version, secret, suite)                               \
    quic_receive_keys_init_suite((cpu), (r), (version), (secret), (suite))
#define QUIC_HP_KEY_INIT_SUITE(cpu, h, version, secret, suite)                                     \
    quic_hp_key_init_suite((cpu), (h), (version), (secret), (suite))
#else
// A build with one suite keys every level with ChaCha20 and never
// evaluates suite, as REC_DIR_INIT_SUITE does (record.h).
#define QUIC_KEYS_INIT_SUITE(cpu, k, version, secret, suite)                                       \
    quic_keys_init((cpu), (k), (version), (secret))
#define QUIC_RECEIVE_KEYS_INIT_SUITE(cpu, r, version, secret, suite)                               \
    quic_receive_keys_init((cpu), (r), (version), (secret))
#define QUIC_HP_KEY_INIT_SUITE(cpu, h, version, secret, suite)                                     \
    quic_hp_key_init((cpu), (h), (version), (secret))
#endif

// The key update of RFC 9001 §6.1: secret' =
// HKDF-Expand-Label(secret, "quic ku", "", Hash.length) at the hash of
// k's suite (rfc9001.txt:1605-1607, rfc9001.txt:1612-1613), under "quicv2
// ku" in version 2 (rfc9369.txt:167-174), written back over secret, then
// the packet protection key and IV re-derived from it into k, each under
// version's label (quic_version.h). The caller owns the traffic secret
// and passes it here, the way rec_dir_update takes the TLS one.
//
// It rewrites the packet protection key and the IV and nothing else. No
// quic_hp_key is passed to it, because §6.1 does not update the header
// protection key (rfc9001.txt:1607), and the type system says so: this
// call cannot reach one.
//
// Requires: cpu as quic_keys_init takes it; k is not NULL; secret holds
// the current 1-RTT traffic secret for that direction, as many bytes as
// the hash of k's suite; version is the one k was derived under, the
// session's negotiated version. Only the 1-RTT level takes this call:
// keys at other levels are never updated, because they come from the
// handshake alone (rfc9001.txt:1629-1631).
//
// Writes the new secret over secret and k whole, wipes its own copy of
// the new secret, and cannot fail, so it returns nothing. The caller
// wipes the old key set it no longer needs; this call never drops one,
// because RFC 9001 §6.1 makes an endpoint retain its old keys until a
// packet under the new keys opens (rfc9001.txt:1637-1638).
void quic_keys_update(uint32_t cpu, uint8_t *secret, quic_keys *k, uint32_t version);

// quic_keys_update for a 1-RTT receive set: the same next secret, written
// back over secret, and the key and the IV derived from it into r, under
// the same requirements. The suite stays r's own.
void quic_receive_keys_update(uint32_t cpu, uint8_t *secret, quic_receive_keys *r,
                              uint32_t version);

#endif // CH_TRANSPORT_QUIC_NONBLOCKING
#endif
