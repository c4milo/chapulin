// The server's key exchange: which group it selects from a ClientHello,
// the key_exchange bytes its ServerHello carries for that group, and the
// input keying material the key schedule extracts from. srv_flight.c
// calls the four functions here from srv_select, srv_check_retry_hello,
// srv_send_server_hello and srv_derive_handshake_secrets; this pair
// writes no message and sends nothing. Only a ROLE=server build
// compiles it.
//
// Every server build holds four groups, ML-KEM-1024, X25519MLKEM768,
// x25519 and secp256r1, and the Makefile KEX variable selects nothing
// here: KEX chooses a raw or ca client's one group, and a server has no
// such choice (docs/decisions.md 54). The server prefers ML-KEM-1024,
// the one key exchange CNSA 2.0 names (docs/decisions.md 179). Then it
// prefers the hybrid, because its recorded traffic stays confidential
// against a later quantum computer, then x25519. It takes secp256r1 last,
// only from a client that lists none of the others: RFC 9846 §9.1 makes secp256r1
// a MUST and X25519 a SHOULD (rfc9846.txt:4548-4550), and one P-256
// scalar multiplication here takes 1,228 microseconds against x25519's
// 953, measured on an M1 Pro (bench/notes-primitives.md,
// docs/decisions.md 63). A host server object outside PROFILE=cnsa2 holds
// a fifth group, secp521r1, and takes it after secp256r1, only from a
// client that lists none of the other four (docs/decisions.md 261).
//
// ML-KEM-1024 follows draft-ietf-tls-mlkem. The client's key_exchange is
// the encapsulation key, MLKEM_EK_LEN_1024 bytes, the server's is the
// ciphertext, MLKEM_CT_LEN_1024 bytes, and the shared secret is the
// MLKEM_SS_LEN-byte ML-KEM shared secret. The object holds both ML-KEM
// ranks, because mlkem.h sets CH_MLKEM_TWO_RANKS in every server role
// outside the profile (docs/decisions.md 177), and each call names its
// rank.
//
// The hybrid follows RFC 10024. The client's key_exchange is the
// ML-KEM-768 encapsulation key, MLKEM_EK_LEN_768 bytes, then its x25519
// public value. The server's is the ML-KEM-768 ciphertext,
// MLKEM_CT_LEN_768 bytes, then its own x25519 public value. The shared secret is the
// ML-KEM shared secret, then the x25519 one. The ML-KEM bytes come first
// in all three despite the group's name, and handshake_flight.c's
// kem_secret reads them in the same order on the client.
//
// secp256r1 follows RFC 9846 §4.3.8.2 and §7.4.2. Each side's
// key_exchange is its point in the 65-byte uncompressed form, and the
// shared secret is the 32-byte X coordinate of the product, with no
// leading zero dropped (rfc9846.txt:4266-4276). The arithmetic is
// p256_ecdh.[ch], which runs the same instructions whatever the scalar
// holds. secp521r1 follows the same sections over p521_ecdh.[ch]: a
// 133-byte point and a 66-byte X coordinate.
//
// Every value a branch here reads is public: the group, the client's
// shares, and the verdicts, the encapsulation key check, the P-256 point
// check, whether a drawn P-256 candidate was in range and the x25519
// all-zero check, which the peer learns from the alert anyway. The
// secrets, the encapsulation randomness, the P-256 scalar, the ML-KEM
// shared secret and the x25519 and P-256 ones, are copied and wiped and
// never branched on.
#ifndef CH_SRV_KEX_H
#define CH_SRV_KEX_H
#ifdef CH_ROLE_SERVER

#include <stddef.h>
#include <stdint.h>

#include "handshake_record.h"
#include "mlkem.h"
#include "p256_ecdh.h"
#include "srv_parser.h"
#include "x25519.h"
#ifdef CH_SRV_P521
#include "p521_ecdh.h"
#endif

// The longest key_exchange this server writes, the ML-KEM-1024
// ciphertext, and the longest input keying material it derives: the
// hybrid's two shared secrets side by side, SRV_KEX_HYBRID_SECRET bytes,
// or in a server that holds secp521r1 its 66-byte X coordinate. Every
// other group uses the first bytes of each array.
//
// A PROFILE=cnsa2 server holds ML-KEM-1024 alone (docs/decisions.md 162).
// Its input keying material is the MLKEM_SS_LEN-byte shared secret, as
// the profile's client reads it. srv_kex_group answers
// CH_GROUP_MLKEM1024 for a hello that lists it and 0 for every other, and
// srv_kex_share and srv_kex_secret run that group alone.
#define SRV_KEX_SHARE_MAX MLKEM_CT_LEN_1024
#define SRV_KEX_HYBRID_SECRET (MLKEM_SS_LEN + X25519_LEN)
#ifdef CH_PROFILE_CNSA2
#define SRV_KEX_SECRET_MAX MLKEM_SS_LEN
#elif defined(CH_SRV_P521)
#define SRV_KEX_SECRET_MAX P521_SECRET_LEN
#else
#define SRV_KEX_SECRET_MAX SRV_KEX_HYBRID_SECRET
#endif
#if !defined(__cplusplus) && !defined(CH_PROFILE_CNSA2)
_Static_assert(CH_HYBRID_SERVER_SHARE <= SRV_KEX_SHARE_MAX && P256_POINT_LEN <= SRV_KEX_SHARE_MAX &&
                   P256_SECRET_LEN <= SRV_KEX_SECRET_MAX &&
                   SRV_KEX_HYBRID_SECRET <= SRV_KEX_SECRET_MAX,
               "every group's share and secret fit the arrays");
#endif
#if !defined(__cplusplus) && defined(CH_SRV_P521)
_Static_assert(P521_POINT_LEN <= SRV_KEX_SHARE_MAX && P521_SECRET_LEN <= SRV_KEX_SECRET_MAX,
               "secp521r1's share and secret fit the arrays");
#endif

// Starts this session's key exchange, which srv_begin calls once. It
// writes h->groups_excluded from h->t->cfg.srv.groups, which srv_config_ok
// held to srv_cfg.h's rules, so the server reads the caller's list once.
// Then it draws the x25519 key pair: the scalar into h->priv through
// rand_draw (INV-4) and its public value into h->pub. CH_ASSERT holds the
// source to rand.h's contract, as srv_begin's other draws are held. A
// PROFILE=cnsa2 server runs no x25519, so it draws nothing.
void srv_kex_begin(handshake_state *h);

// The group this server selects, read from the client's supported_groups
// alone, among the groups excluded leaves in. excluded is
// h->groups_excluded: SRV_GROUP_ bits this build holds, of the groups the
// caller's set leaves out (srv_cfg.h). A listed group that excluded names
// counts as one the client did not list. The order among the others is
// fixed, and the caller's set does not change it (docs/decisions.md 260):
// CH_GROUP_MLKEM1024 when the client listed it, else
// CH_GROUP_X25519MLKEM768 when the client listed that, else
// CH_GROUP_X25519 when the client listed that, else CH_GROUP_SECP256R1
// when the client listed that, else, in a server that holds it,
// CH_GROUP_SECP521R1 when the client listed that (docs/decisions.md 261),
// else 0, which srv_select answers with handshake_failure
// (rfc9846.txt:1145-1148).
//
// The key_share does not move the choice. RFC 9846 §4.3.8 asks a server
// that respects the client's preferences to select from supported_groups
// first and then send a ServerHello or a HelloRetryRequest depending on
// the key_share (rfc9846.txt:2172-2177). This server applies its own
// preference the same way, so a client that lists the hybrid and shares
// only x25519 gets a HelloRetryRequest naming the hybrid, one that shares
// both gets the hybrid in one round trip, and one that lists x25519 and
// shares only secp256r1 gets a HelloRetryRequest naming x25519. A client
// that lists ML-KEM-1024 and shares only the hybrid gets a
// HelloRetryRequest naming ML-KEM-1024.
//
// It is a predicate over public values and changes nothing.
uint16_t srv_kex_group(const client_hello *ch, uint8_t excluded);

// Whether the client's key_share carried an entry for group. Returns 0 for
// a group this build does not hold. srv_select answers with a HelloRetryRequest
// exactly when this is 0 for the group srv_kex_group chose
// (rfc9846.txt:1158-1161).
int srv_kex_shared(const client_hello *ch, uint16_t group);

// Writes this server's KeyShareEntry.key_exchange for group into share and
// its length into *share_len.
//
// For x25519 it copies h->pub, X25519_LEN bytes. For X25519MLKEM768 it
// draws the 32-byte ML-KEM encapsulation randomness through rand_draw
// (INV-4), encapsulates at rank 3 to the encapsulation key that begins
// ch->hybrid_share, writes the ciphertext and then h->pub, and keeps the
// ML-KEM shared secret in h->mlkem_ss for srv_kex_secret. For ML-KEM-1024
// it does the same at rank 4 to ch->mlkem_share, and writes the
// ciphertext alone. The randomness is wiped before this returns, on both
// exits. For secp256r1 it first
// checks the client's point, ch->p256_share, as RFC 9846 §4.3.8.2
// requires (rfc9846.txt:2277-2286), then draws the P-256 key pair through
// rand_draw (INV-4), the scalar into h->p256_priv and the uncompressed
// point into share, P256_POINT_LEN bytes. A candidate outside [1, n-1] is
// drawn again, up to P256_ECDH_DRAWS draws in all, and CH_ASSERT holds
// the generator to rand.h's contract past that. For secp521r1 it does the
// same over ch->p521_share and h->p521_priv: P521_POINT_LEN bytes, up to
// P521_ECDH_DRAWS draws of 66 bytes, each keeping its low 521 bits.
//
// Requires srv_begin to have run, so h->pub holds the server's x25519
// public value; a group srv_kex_group returned; and a ch whose share for
// that group is set. The last is a call-order rule, because srv_select
// requires a HelloRetryRequest rather than a ServerHello for a hello that
// carried no share for its group, and CH_ASSERT holds it.
//
// Returns CH_OK with share and *share_len written. Returns CH_EPROTO, with
// h->mlkem_ss, h->p256_priv and h->p521_priv zero and nothing written to *share_len,
// when the client's share fails its check: for either ML-KEM group, a coefficient
// of the encapsulation key at or above the modulus, the check FIPS 203
// §7.2 requires before encapsulation, which RFC 10024 has the server
// abort on; for secp256r1 and secp521r1, a point that is not on the curve
// or not in the uncompressed form. The caller answers illegal_parameter,
// before any ServerHello goes out and, for those two, before anything is
// drawn.
int srv_kex_share(handshake_state *h, const client_hello *ch, uint16_t group,
                  uint8_t share[SRV_KEX_SHARE_MAX], size_t *share_len);

// Writes the input keying material for group into ikm and its length into
// *ikm_len: for x25519, the x25519 shared secret of h->priv and
// ch->x25519_share; for ML-KEM-1024, h->mlkem_ss, MLKEM_SS_LEN bytes;
// for X25519MLKEM768, h->mlkem_ss, then the x25519
// shared secret of h->priv and the x25519 public value that ends
// ch->hybrid_share, the order RFC 10024 fixes and handshake_flight.c's
// kem_secret computes on the client; for secp256r1, the P-256 shared
// secret of h->p256_priv and ch->p256_share, P256_SECRET_LEN bytes; for
// secp521r1, the P-521 shared secret of h->p521_priv and ch->p521_share,
// P521_SECRET_LEN bytes with its leading zeros (rfc9846.txt:4266-4276).
//
// Requires srv_kex_share to have run for the same group and ch, and the
// share it reads to still point at live bytes in cfg.buf.
//
// Wipes h->priv, h->pub, h->mlkem_ss, h->p256_priv and h->p521_priv on
// both exits, because the key exchange is over either way (INV-17).
//
// Returns CH_OK with *ikm_len bytes of ikm written. Returns CH_EPROTO with
// all SRV_KEX_SECRET_MAX bytes of ikm zero when x25519 yields the all-zero
// shared secret, which RFC 9846 §7.4.2 makes a MUST (rfc9846.txt:4293-4295)
// and RFC 10024 keeps for the hybrid's x25519 half, or when p256_ecdh or
// p521_ecdh refuses the client's point, which srv_kex_share already
// checked; the caller answers illegal_parameter (INV-3).
int srv_kex_secret(handshake_state *h, const client_hello *ch, uint16_t group,
                   uint8_t ikm[SRV_KEX_SECRET_MAX], size_t *ikm_len);

#endif // CH_ROLE_SERVER
#endif
