// Proves: every builder in srv_message.c writes only inside the caller's
// buffer, for any capacity, and reports a length that fits the buffer it was
// given; and srv_certificate_fits answers exactly the chain rule
// srv_message.h states.
//
// Five properties, over unconstrained inputs at each builder's real bound.
// Memory safety and absence of UB, which is what the automatic checks
// discharge. The return contract srv_message.h states once for all of them:
// zero, or a length that fits cap. The three refusals a builder makes on
// something other than cap -- a cert_data length past the three-byte field, a
// request_update that is neither of its two legal values, and a
// transport-parameters body past CH_TRANSPORT_PARAMS_MAX. The bound
// session.h sizes ch_tls.tx by: a ServerHello over either group's share is
// never longer than SRV_SERVER_HELLO_MAX, and a buffer of that length always
// holds it, so the constant is sufficient rather than plausible. And the
// chain rule's verdict, over CHAIN_MAX entries of any length and either
// pointer, against the rule computed here the long way.
//
// The wbuf writer is real, not stubbed: refusing to overflow is its contract,
// and the point here is that each builder uses it correctly. Every operand is
// havocked again before the call that reads it, so no call inherits a value
// an earlier path constrained.
#include "harness.h"

#include <string.h>

uint16_t nondet_u16(void);

// For SRV_COOKIE_MAX alone: srv_build_hello_retry_request takes the bytes
// srv_cookie_mint produced, and that constant is the length bound the caller
// hands it. No call into srv_cookie.c is made here.
#include "srv_cookie.h"

#include "srv_message.c"

// Larger than any message these builders emit under the bounds below, so the
// capacity draw covers both a buffer that is enough and one that is not. The
// largest is the HelloRetryRequest at the longest cookie: 73 bytes of head
// and framing, 12 of supported_versions and key_share, and 123 of cookie.
#define OUT_MAX 256

// The longest signature this harness hands the CertificateVerify builder. The
// builder's only length-dependent step is the wb_bytes that copies it, so a
// short bound covers the copy; the arm above UINT16_MAX below covers the
// refusal, which returns before it reads a byte.
#define SIG_MAX 64

// The longest quic_transport_parameters body this harness hands the
// EncryptedExtensions builder, for the reason SIG_MAX is short: the one
// length-dependent step is the wb_bytes that copies it. The real cap is
// CH_TRANSPORT_PARAMS_MAX (cfg.h), which the second call below draws past to
// reach the refusal, and that arm returns before it reads a byte.
#define PARAMS_MAX 16

// The chain length the certificate cases run at. srv_certificate_message_len
// is the only call that walks it, one addition per entry.
#define CHAIN_MAX 2

// A fresh selection. Every member is drawn through its own type, never by
// filling the struct through a byte pointer, so each holds the whole range
// its type admits.
static selection nondet_selection(void) {
    selection sel;
    sel.suite = nondet_u16();
    sel.hash_len = nondet_u8();
    sel.group = nondet_u16();
    sel.sigalg = nondet_u16();
    sel.need_retry = nondet_u8();
    sel.psk_selected = nondet_u8();
    return sel;
}

static uint8_t out[OUT_MAX];
static uint8_t random32[SRV_RANDOM];
static uint8_t session_id[SRV_SESSION_ID_MAX];
// The ServerHello's own buffer, one byte past the longest one, and the
// longest share it carries. The share is not filled: the builder copies it
// with wb_bytes and reads nothing from it, so its content is every content.
static uint8_t hello_out[SRV_SERVER_HELLO_MAX + 1];
static uint8_t share[CH_HYBRID_SERVER_SHARE];
static uint8_t cookie[SRV_COOKIE_MAX];
static uint8_t sig[SIG_MAX];
static uint8_t der[16];
static uint8_t params[PARAMS_MAX];

// Any capacity the buffer can hold, drawn fresh for every call.
static size_t nondet_cap(void) {
    size_t cap = nondet_size_t();
    __CPROVER_assume(cap <= sizeof out);
    return cap;
}

// Any legacy_session_id length RFC 9846 §4.2.2 admits, which is what
// srv_parse_client_hello holds a ClientHello's to.
static size_t nondet_session_id_len(void) {
    size_t len = nondet_size_t();
    __CPROVER_assume(len <= SRV_SESSION_ID_MAX);
    return len;
}

static void prove_hellos(void) {
    selection sel = nondet_selection();
    size_t cap = nondet_size_t();
    __CPROVER_assume(cap <= sizeof hello_out);
    fill_nondet(random32, sizeof random32);
    fill_nondet(session_id, sizeof session_id);
    // The two share lengths srv_kex_share writes (srv_kex.h).
    size_t share_len = (nondet_u8() & 1) ? X25519_LEN : CH_HYBRID_SERVER_SHARE;
    size_t n = srv_build_server_hello(hello_out, cap, &sel, random32, session_id,
                                      nondet_session_id_len(), share, share_len);
    __CPROVER_assert(n <= cap, "a built ServerHello fits the buffer it was given");
    __CPROVER_assert(n <= SRV_SERVER_HELLO_MAX, "no ServerHello is longer than its bound");
    __CPROVER_assert(cap < SRV_SERVER_HELLO_MAX || n != 0,
                     "SRV_SERVER_HELLO_MAX bytes always hold a ServerHello");

    sel = nondet_selection();
    cap = nondet_cap();
    fill_nondet(session_id, sizeof session_id);
    fill_nondet(cookie, sizeof cookie);
    size_t cookie_len = nondet_size_t();
    __CPROVER_assume(cookie_len <= sizeof cookie);
    n = srv_build_hello_retry_request(out, cap, &sel, session_id, nondet_session_id_len(), cookie,
                                      cookie_len);
    __CPROVER_assert(n <= cap, "a built HelloRetryRequest fits the buffer it was given");
}

static void prove_fixed_records(void) {
    size_t cap = nondet_cap();
    size_t n = srv_build_compat_ccs(out, cap);
    __CPROVER_assert(n <= cap, "a built change_cipher_spec fits the buffer it was given");
    // The record's six bytes are fixed, so a capacity that holds them always
    // succeeds and reports exactly that length.
    __CPROVER_assert(cap < SRV_CCS_RECORD_LEN || n == SRV_CCS_RECORD_LEN,
                     "SRV_CCS_RECORD_LEN bytes always suffice for the dummy record");

    cap = nondet_cap();
    uint8_t request_update = nondet_u8();
    n = srv_build_key_update(out, cap, request_update);
    __CPROVER_assert(n <= cap, "a built KeyUpdate fits the buffer it was given");
    __CPROVER_assert(request_update <= 1 || n == 0,
                     "a request_update outside its two legal values is refused");
}

static void prove_encrypted_extensions(void) {
    size_t cap = nondet_cap();
    fill_nondet(sig, sizeof sig);
    ch_alpn_protocol selected;
    selected.name = sig;
    selected.name_len = nondet_size_t();
    __CPROVER_assume(selected.name_len <= CH_ALPN_NAME_MAX);
    fill_nondet(params, sizeof params);
    // Three arms, each drawn on its own: a NULL selection sends no ALPN
    // extension, a limit of 0 sends no record_size_limit, and a NULL body
    // sends no quic_transport_parameters.
    const ch_alpn_protocol *arm = (nondet_u8() & 1) ? &selected : NULL;
    const uint8_t *body = (nondet_u8() & 1) ? params : NULL;
    size_t body_len = nondet_size_t();
    __CPROVER_assume(body_len <= sizeof params);
    size_t n = srv_build_encrypted_extensions(out, cap, nondet_u16(), arm, body, body_len);
    __CPROVER_assert(n <= cap, "a built EncryptedExtensions fits the buffer it was given");

    // The refusal above CH_TRANSPORT_PARAMS_MAX. The builder returns before
    // it reads a byte of the body, so params goes in at a length it does not
    // hold and the call must still read none of it.
    cap = nondet_cap();
    body_len = nondet_size_t();
    __CPROVER_assume(body_len > CH_TRANSPORT_PARAMS_MAX);
    n = srv_build_encrypted_extensions(out, cap, nondet_u16(), NULL, params, body_len);
    __CPROVER_assert(n == 0, "a transport-parameters body past its cap is refused");
}

static void prove_certificate(void) {
    ch_cert chain[CHAIN_MAX];
    for (size_t i = 0; i < CHAIN_MAX; i++) {
        chain[i].der = der;
        chain[i].len = nondet_size_t();
        __CPROVER_assume(chain[i].len <= sizeof der);
    }
    ch_identity id;
    id.chain = chain;
    id.chain_count = nondet_u8();
    __CPROVER_assume(id.chain_count <= CHAIN_MAX);
    id.priv = NULL;
    id.priv_len = 0;
    id.pub = NULL;
    id.pub_len = 0;

    size_t total = srv_certificate_message_len(&id);
    __CPROVER_assert(total >= 8, "a Certificate message is never shorter than its fixed head");

    size_t cap = nondet_cap();
    size_t n = srv_build_certificate_header(out, cap, &id);
    __CPROVER_assert(n <= cap, "a built Certificate header fits the buffer it was given");
    __CPROVER_assert(n == 0 || n == 8, "a written Certificate header is eight bytes");

    cap = nondet_cap();
    size_t cert_len = nondet_size_t();
    n = srv_build_certificate_entry_prefix(out, cap, cert_len);
    __CPROVER_assert(n <= cap, "a built certificate entry prefix fits the buffer it was given");
    __CPROVER_assert(cert_len <= 0xFFFFFFu || n == 0,
                     "a cert_data length past the three-byte field is refused");

    cap = nondet_cap();
    n = srv_build_certificate_entry_suffix(out, cap);
    __CPROVER_assert(n <= cap, "a built certificate entry suffix fits the buffer it was given");
}

// The chain rule, over any length and either pointer in each entry: its
// verdict is exactly the rule srv_message.h states, computed here the
// long way. No length is bounded, so a sum that could wrap inside the
// rule would show as a wrong verdict.
static void prove_certificate_fits(void) {
    ch_cert chain[CHAIN_MAX];
    for (size_t i = 0; i < CHAIN_MAX; i++) {
        chain[i].der = (nondet_u8() & 1) ? der : NULL;
        chain[i].len = nondet_size_t();
    }
    ch_identity id;
    id.chain = chain;
    id.chain_count = nondet_u8();
    __CPROVER_assume(id.chain_count <= CHAIN_MAX);
    id.priv = NULL;
    id.priv_len = 0;
    id.pub = NULL;
    id.pub_len = 0;

    // Every entry names 1 to 2^24 - 1 bytes at a pointer, and the
    // entries' frames and bytes leave the header's 3-byte length space for
    // the context and list lengths. Each len is below 2^24 before it is
    // added, so this sum cannot wrap.
    int shaped = 1;
    size_t entries = 0;
    for (size_t i = 0; i < id.chain_count; i++) {
        shaped = shaped && chain[i].der != NULL && chain[i].len >= 1 && chain[i].len <= 0xFFFFFFu;
        if (shaped) {
            entries += 5 + chain[i].len;
        }
    }
    int want = shaped && entries <= 0xFFFFFFu - 4;
    __CPROVER_assert(srv_certificate_fits(&id) == want,
                     "the chain rule is the one srv_message.h states");
}

static void prove_signed_messages(void) {
    size_t cap = nondet_cap();
    fill_nondet(sig, sizeof sig);
    size_t sig_len = nondet_size_t();
    // The caller gives sig_len readable bytes, which SIG_MAX bounds. The
    // second arm is the refusal above the two-byte field, which the builder
    // answers before it reads the signature, so no readable bytes are needed
    // there.
    __CPROVER_assume(sig_len <= SIG_MAX || sig_len > UINT16_MAX);
    size_t n = srv_build_certificate_verify(out, cap, nondet_u16(), sig, sig_len);
    __CPROVER_assert(n <= cap, "a built CertificateVerify fits the buffer it was given");
    __CPROVER_assert((sig_len != 0 && sig_len <= UINT16_MAX) || n == 0,
                     "a signature length outside the two-byte field is refused");

    cap = nondet_cap();
    fill_nondet(sig, sizeof sig);
    size_t hash_len = nondet_size_t();
    __CPROVER_assume(hash_len <= SIG_MAX);
    n = srv_build_finished(out, cap, sig, hash_len);
    __CPROVER_assert(n <= cap, "a built Finished fits the buffer it was given");
}

#ifdef CH_PROOF_CERTIFICATE_REQUEST
// srv_build_certificate_request, the message of a server that asks its
// client for a certificate (docs/decisions.md 257), over any capacity,
// any schemes and any count of them. The launch line
// srv_message_certificate_request runs this part alone, in a build that
// holds the builder: a server role outside PROFILE=cnsa2.
static void prove_certificate_request(void) {
    static uint8_t out[OUT_MAX];
    size_t cap = nondet_size_t();
    __CPROVER_assume(cap <= sizeof out);
    // One code point more than the builder takes, so the count alone
    // refuses the sixth.
    uint16_t schemes[SRV_CERTIFICATE_REQUEST_SCHEMES_MAX + 1];
    for (size_t i = 0; i < SRV_CERTIFICATE_REQUEST_SCHEMES_MAX + 1; i++) {
        schemes[i] = nondet_u16();
    }
    size_t count = nondet_size_t();
    __CPROVER_assume(count <= SRV_CERTIFICATE_REQUEST_SCHEMES_MAX + 1);
    size_t n = srv_build_certificate_request(out, cap, schemes, count);
    size_t want = SRV_CERTIFICATE_REQUEST_LEN(count);
    int admitted = count >= 1 && count <= SRV_CERTIFICATE_REQUEST_SCHEMES_MAX && cap >= want;
    __CPROVER_assert(n == (admitted ? want : 0),
                     "the request is its one length for 1 to 5 schemes, or nothing for another "
                     "count or in a buffer that is shorter");
    if (n != 0) {
        // RFC 9846 section 4.3.2: a handshake's request has an empty
        // context, and the lengths its fields state are their own.
        __CPROVER_assert(out[0] == HS_CERTIFICATE_REQUEST && out[4] == 0,
                         "the request carries an empty context");
        __CPROVER_assert(((size_t)out[1] << 16 | (size_t)out[2] << 8 | out[3]) == n - 4,
                         "the request's length is its body's");
        __CPROVER_assert(((size_t)out[5] << 8 | out[6]) == n - 7,
                         "the extensions fill the rest of the body");
        __CPROVER_assert(((size_t)out[7] << 8 | out[8]) == EXT_SIGNATURE_ALGORITHMS &&
                             ((size_t)out[9] << 8 | out[10]) == n - 11 &&
                             ((size_t)out[11] << 8 | out[12]) == 2 * count,
                         "its one extension is signature_algorithms, whose list fills it");
        for (size_t i = 0; i < count; i++) {
            __CPROVER_assert(((size_t)out[13 + 2 * i] << 8 | out[14 + 2 * i]) == schemes[i],
                             "each scheme, in the caller's order");
        }
    }
}

int main(void) {
    prove_certificate_request();
    return 0;
}
#else
int main(void) {
    prove_hellos();
    prove_fixed_records();
    prove_encrypted_extensions();
    prove_certificate();
    prove_certificate_fits();
    prove_signed_messages();
    return 0;
}
#endif // CH_PROOF_CERTIFICATE_REQUEST
