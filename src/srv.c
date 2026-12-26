// The two calls a ROLE=server object exports beyond ch_read, ch_write and
// ch_close. srv.h states both contracts; this file checks the caller's
// configuration and hands the session to srv_handshake.
//
// It is the mirror of tls.c's ch_connect, and it refuses the same way:
// every rule is a named predicate over ch_cfg, every refusal is
// CH_EINVAL before a byte goes out, and the session is left dead rather
// than half-live.
#include "srv.h"
#include "session_convert.h"
#include "tls_calls.h"

#ifdef CH_ROLE_SERVER

#include <string.h>

#include "ct.h"
#include "handshake_client_auth.h"
#include "handshake_message.h"
#include "rand_draw.h"
#include "srv_auth.h"
#include "srv_client_auth.h"
#include "srv_flight.h"
#include "srv_handshake.h"
#ifdef CH_CPU_RUNTIME
#include "cpu.h"
#endif

// One offered ALPN protocol name: a non-NULL pointer and 1 to
// CH_ALPN_NAME_MAX bytes, which is the shape cfg.h states for the field.
//
// The three ALPN rules below repeat tls.c's, which a TRUST=webpki client
// compiles. A server object compiles neither that arm nor any other copy,
// so the rules are written once per object. Moving them to a file both
// roles compile is pending and is not this file's to make.
static int alpn_name_ok(const ch_alpn_protocol *protocol) {
    return protocol->name != NULL && protocol->name_len > 0 &&
           protocol->name_len <= CH_ALPN_NAME_MAX;
}

// Whether entry i repeats a name an earlier entry already offers. A
// repeat would let two indices name one protocol, so ch_tls.alpn_selected
// could not report which one the caller meant.
static int alpn_name_repeats(const ch_cfg *cfg, size_t i) {
    for (size_t j = 0; j < i; j++) {
        if (cfg->alpn_protocols[i].name_len == cfg->alpn_protocols[j].name_len &&
            ct_memeq(cfg->alpn_protocols[i].name, cfg->alpn_protocols[j].name,
                     cfg->alpn_protocols[i].name_len)) {
            return 1;
        }
    }
    return 0;
}

// The ALPN rule: offering nothing is legal and selects nothing, so a NULL
// list with a count of 0 passes, except over QUIC. An offer is 1 to
// CH_ALPN_MAX entries, each a name alpn_name_ok accepts and none repeating
// another. A count without a list, or a list without a count, is a
// configuration with a field missing. A caller that chooses from the
// client's list holds no list of its own (srv_cfg.h, choose_alpn): the two
// would be two answers to one hello. A QUIC server holds one of the two,
// and srv_quic.c refuses a hello for which its caller chose no protocol.
static int alpn_ok(const ch_cfg *cfg) {
    if (cfg->alpn_protocols == NULL || cfg->srv.choose_alpn != NULL) {
        int no_list = cfg->alpn_protocols == NULL && cfg->alpn_count == 0;
#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
        // RFC 9001 §8.1: a QUIC endpoint MUST use ALPN to agree on the
        // application protocol, so a QUIC server with no list of its own
        // chooses from the client's, or it could complete no handshake.
        return no_list && cfg->srv.choose_alpn != NULL;
#else
        return no_list;
#endif
    }
    if (cfg->alpn_count == 0 || cfg->alpn_count > CH_ALPN_MAX) {
        return 0;
    }
    for (size_t i = 0; i < cfg->alpn_count; i++) {
        if (!alpn_name_ok(&cfg->alpn_protocols[i]) || alpn_name_repeats(cfg, i)) {
            return 0;
        }
    }
    return 1;
}

// The client-only fields, which all answer "do I trust this peer". A
// server that requests no client certificate never asks, so a
// configuration that sets one of them is a provisioning mistake and not a
// second trust path (srv_cfg.h). Each length is refused without its
// pointer too: that is a PSK or a pin with a field missing, and the same
// rule a TRUST=webpki client applies to the pin fields.
static int client_fields_unset(const ch_cfg *cfg) {
#ifdef CH_SRV_CLIENT_AUTH
    // The fields of a server that asks its client for a certificate, and
    // the buffer for that client's certificates, which a server that asks
    // nothing leaves unset (srv_client_auth.h).
    if (!srv_client_auth_config_ok(cfg)) {
        return 0;
    }
#endif
#ifdef CH_CLIENT_PRESENTS
    // This object's client's own certificate and the sink of its last
    // flight (cfg.h): a server proves itself with ch_srv_cfg's identities
    // and writes through ch_srv_cfg's sinks instead.
    if (!hca_slots_empty(cfg) || !hca_config_ok(cfg)) {
        return 0;
    }
#endif
    return cfg->psk == NULL && cfg->psk_len == 0 && cfg->psk_id == NULL && cfg->psk_id_len == 0 &&
           cfg->ticket == NULL && cfg->ticket_age_ms == 0 && cfg->server_pubkey == NULL &&
           cfg->server_pubkey_len == 0 && cfg->server_pubkey2 == NULL &&
           cfg->server_pubkey2_len == 0 && cfg->require_pq == 0 && cfg->epoch_load == NULL &&
           cfg->epoch_store == NULL;
}

// The SNI rule: a name the server cannot report is a name it must not
// require, so require_server_name needs sni_buf. A capacity without a
// buffer is the same field missing, and leaving both at zero drops every
// name the clients send (srv_cfg.h).
static int sni_ok(const ch_srv_cfg *srv) {
    return srv->sni_buf != NULL || (srv->sni_cap == 0 && srv->require_server_name == 0);
}

// The caller's set of groups (srv_cfg.h): NULL with a count of 0, or 1
// to SRV_GROUP_COUNT code points of groups this build holds.
static int groups_ok(const ch_srv_cfg *srv) {
    if (srv->groups == NULL) {
        return srv->group_count == 0;
    }
    if (srv->group_count == 0 || srv->group_count > SRV_GROUP_COUNT) {
        return 0;
    }
    for (size_t i = 0; i < srv->group_count; i++) {
        if (srv_group_bit(srv->groups[i]) == 0) {
            return 0;
        }
    }
    return 1;
}

#ifdef CH_SUITE_AES_GCM
// The suite order rule (srv_cfg.h): no list takes the default order, and
// a list is 1 to 3 code points, each one this build holds. A count
// without a list, or a list without a count, is a field missing.
static int suites_ok(const ch_srv_cfg *srv) {
    if (srv->cipher_suites == NULL) {
        return srv->cipher_suite_count == 0;
    }
    if (srv->cipher_suite_count == 0 || srv->cipher_suite_count > 3) {
        return 0;
    }
    for (size_t i = 0; i < srv->cipher_suite_count; i++) {
        if (suite_hash_len(srv->cipher_suites[i]) == 0) {
            return 0;
        }
    }
    return 1;
}
#endif

#if defined(CH_CPU_RUNTIME) && defined(CH_SUITE_AES_GCM)
// Whether every suite the server's list names can run on this CPU: none
// is AES-GCM when the caller did not set CH_CPU_CONSTANT_TIME_AES. Such a
// list is refused rather than cut down to the suites that run
// (docs/decisions.md 81 and 89). suites_ok has already bounded the count.
static int suites_run_here(const ch_cfg *cfg) {
    for (size_t i = 0; i < cfg->srv.cipher_suite_count; i++) {
        if (!suite_runs_here(cfg, cfg->srv.cipher_suites[i])) {
            return 0;
        }
    }
    return 1;
}
#endif

#ifdef CH_CPU_RUNTIME
// A PROFILE=cnsa2 server runs AES-256-GCM alone, its tickets included, and
// a session without CH_CPU_CONSTANT_TIME_AES runs no AES-GCM suite, so the
// profile refuses such a session rather than run no suite at all
// (docs/decisions.md 162). Every other server takes any value cpu_bits_ok
// takes.
static int profile_cpu_ok(const ch_cfg *cfg) {
#ifdef CH_PROFILE_CNSA2
    return (cfg->cpu & CH_CPU_CONSTANT_TIME_AES) != 0;
#else
    (void)cfg;
    return 1;
#endif
}
#endif

// The bytes of a key nothing filled: a static array holds them until
// something writes it.
static const uint8_t unfilled_key[CH_SRV_COOKIE_KEY_LEN];
_Static_assert(CH_SRV_COOKIE_KEY_LEN == CH_SRV_TICKET_KEY_LEN,
               "the two server keys are one length");

// Whether a ticket key is set and its own: its bytes are not all zero,
// and they are not cookie_key's bytes. A key whose bytes are all zero is
// refused as unset, because whoever guesses it resumes as this server
// with every client that kept a ticket. srv_cfg.h gives the cookie its
// own key. The keys are secret, so each compare is ct_memeq's.
static int ticket_key_own(const uint8_t *key, const uint8_t *cookie_key) {
    return !ct_memeq(key, unfilled_key, sizeof unfilled_key) &&
           !ct_memeq(key, cookie_key, CH_SRV_TICKET_KEY_LEN);
}

// The three keys' rules (srv_cfg.h): cookie_key set, and its bytes not all
// zero, because whoever guesses it mints cookies. ticket_key NULL or its
// own key. ticket_key_previous NULL, or its own key beside a ticket_key
// with other bytes. A previous key with no ticket_key would open tickets
// and issue none, and a previous key with ticket_key's bytes shows a key
// change that wrote one key twice (docs/decisions.md 220).
static int keys_ok(const ch_srv_cfg *srv) {
    if (srv->cookie_key == NULL || ct_memeq(srv->cookie_key, unfilled_key, sizeof unfilled_key)) {
        return 0;
    }
    if (srv->ticket_key == NULL) {
        return srv->ticket_key_previous == NULL;
    }
    if (!ticket_key_own(srv->ticket_key, srv->cookie_key)) {
        return 0;
    }
    if (srv->ticket_key_previous == NULL) {
        return 1;
    }
    return ticket_key_own(srv->ticket_key_previous, srv->cookie_key) &&
           !ct_memeq(srv->ticket_key_previous, srv->ticket_key, CH_SRV_TICKET_KEY_LEN);
}

// The server's own fields: at least one provisioned identity to prove
// this endpoint with, every provisioned identity one the flight can
// sign with and send, and the two keys. RFC 9846 §9.2 makes the cookie
// extension mandatory to implement and a stateless retry cannot be
// minted without its key, so an unset cookie_key fails the
// configuration rather than the first client that sends an empty
// client_shares list. An identity the flight cannot use is refused here
// for the same reason (srv_auth.h).
static int srv_fields_ok(const ch_cfg *cfg) {
#ifdef CH_SUITE_AES_GCM
    if (!suites_ok(&cfg->srv)) {
        return 0;
    }
#endif
#if defined(CH_CPU_RUNTIME) && defined(CH_SUITE_AES_GCM)
    if (!suites_run_here(cfg)) {
        return 0;
    }
#endif
    return srv_identity_live(cfg) != 0 && srv_identities_usable(cfg) && keys_ok(&cfg->srv) &&
           sni_ok(&cfg->srv) && groups_ok(&cfg->srv);
}

// The transport the caller supplies, and the buffer every message this
// server reads has to fit. CH_MIN_RXBUF is the floor this tree already
// declares; srv.h says the role's own floor waits on a bench/sram.sh
// measurement, and this file states no number of its own before then.
static int transport_ok(const ch_cfg *cfg) {
#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
    // A QUIC server drives no socket: the caller owns UDP and hands this
    // stack CRYPTO bytes, so send and recv are unset here rather than
    // required, and the sink those bytes leave through takes their place
    // (srv_cfg.h, on_crypto_out).
    return cfg->buf != NULL && cfg->buf_len >= CH_MIN_RXBUF && cfg->send == NULL &&
           cfg->recv == NULL && cfg->srv.on_crypto_out != NULL && cfg->on_level_ready != NULL;
#elif defined(CH_TRANSPORT_TCP_NONBLOCKING)
    // A tcp-nonblocking server drives no socket: the caller owns it. The
    // flight leaves through on_record_out (srv_cfg.h), and once the session
    // is connected ch_read_in_place reads the caller's bytes and
    // ch_seal_in_place seals into the caller's storage. No call sends
    // through send or reads through recv, so one that is set is refused
    // (tcp_nonblocking.h, INV-28).
    return cfg->buf != NULL && cfg->send == NULL && cfg->recv == NULL &&
           cfg->buf_len >= CH_MIN_RXBUF && cfg->srv.on_record_out != NULL;
#else
    return cfg->buf != NULL && cfg->send != NULL && cfg->recv != NULL &&
           cfg->buf_len >= CH_MIN_RXBUF;
#endif
}

// External in every build, so one header serves all three transports: a
// blocking build calls it only from ch_srv_accept below, and the
// non-blocking builds call it from srv_quic.c and srv_tcp_nonblocking.c. The
// packaged object localizes it like every other internal symbol. Under
// RAND=session the source of random bytes is checked with the rest,
// because every server driver draws its key share in its init call
// (rand.h).
int srv_config_ok(const ch_cfg *cfg) {
#ifdef CH_RAND_SESSION
    if (!rand_source_ok(cfg)) {
        return 0;
    }
#endif
#ifdef CH_CPU_RUNTIME
    // The caller's description of its CPU, which picks what this session
    // runs (cpu_cfg.h), before any rule that reads it.
    if (!cpu_bits_ok(cfg) || !profile_cpu_ok(cfg)) {
        return 0;
    }
#endif
    return srv_fields_ok(cfg) && client_fields_unset(cfg) && alpn_ok(cfg) && transport_ok(cfg);
}

// Only the blocking transport has an accept call: the other two return
// to their caller between messages, and srv_handshake.c is not in either
// object for this to call.
#if !defined(CH_TRANSPORT_QUIC_NONBLOCKING) && !defined(CH_TRANSPORT_TCP_NONBLOCKING)
int srv_accept(ch_tls_priv *t, const ch_cfg *cfg) {
    memset(t, 0, sizeof *t);
    t->cfg = *cfg;
    t->server = 1; // what ch_read refuses a NewSessionTicket on (handshake_post.c)
    if (!srv_config_ok(cfg)) {
        t->state = CH_ST_FAILED;
        return CH_EINVAL;
    }
    t->now_seconds = cfg_clock_read(cfg); // the instant every ticket rule reads
#ifdef CH_SRV_CLIENT_AUTH
    if (!srv_client_auth_clock_ok(cfg, t->now_seconds)) {
        t->state = CH_ST_FAILED;
        return CH_EINVAL;
    }
#endif
#ifdef CH_CPU_RUNTIME
    tlsi_record_cpu(t);
#endif
    return srv_handshake(t);
}

// srv.h's call: it converts the caller's storage once (docs/decisions.md 185).
int ch_srv_accept(ch_tls *t, const ch_cfg *cfg) {
    return srv_accept(tls_priv(t), cfg);
}
#endif

int ch_srv_check(const ch_cfg *cfg) {
    uint8_t live = srv_identity_live(cfg);
    // The two keys follow the rules ch_srv_accept applies, so a key that
    // nothing filled fails here, at boot, and not at the first client.
    if (live == 0 || !srv_identities_usable(cfg) || !keys_ok(&cfg->srv)) {
        return CH_EINVAL;
    }
#ifdef CH_RAND_SESSION
    // The RSA identity's check signs, and the signature draws a salt from
    // the source cfg names, so a configuration with none is refused before
    // either check, whichever identities it holds, as every server init
    // call refuses it.
    if (!rand_source_ok(cfg)) {
        return CH_EINVAL;
    }
#endif
#ifdef CH_CPU_RUNTIME
    // Every init call refuses this description of the CPU, so the check
    // refuses it too, before either identity signs.
    if (!cpu_bits_ok(cfg) || !profile_cpu_ok(cfg)) {
        return CH_EINVAL;
    }
#endif
#ifdef CH_PROFILE_CNSA2
    // The profile's one identity signs and verifies once (srv_mldsa.h).
    return srv_identity_check(cfg, SIGALG_MLDSA87);
#else
    if ((live & SRV_IDENTITY_ECDSA_P256) != 0 &&
        srv_identity_check(cfg, SIGALG_ECDSA_P256_SHA256) != CH_OK) {
        return CH_EINVAL;
    }
    if ((live & SRV_IDENTITY_RSA_PSS) != 0 &&
        srv_identity_check(cfg, SIGALG_RSA_PSS_RSAE_SHA256) != CH_OK) {
        return CH_EINVAL;
    }
#ifdef CH_SIGN_MLDSA
    if ((live & SRV_IDENTITY_MLDSA87) != 0 && srv_identity_check(cfg, SIGALG_MLDSA87) != CH_OK) {
        return CH_EINVAL;
    }
#endif
    return CH_OK;
#endif
}

#endif // CH_ROLE_SERVER
