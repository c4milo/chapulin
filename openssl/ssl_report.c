// What a program reads of a connection: the verdict, the version, the
// cipher suite, the ALPN protocol, the names, the group with its name,
// the type of the peer's signature and the exporter. Contract in openssl/ssl.h and
// openssl/tls1.h. Each call reads chapulin's report of the session
// (session_report.h), or what the SSL keeps.
#include "ssl_calls.h"

#include <string.h>

#include <openssl/obj_mac.h>

#include "cpu_statement.h"
#include "error_queue.h"

long SSL_get_verify_result(const SSL *ssl) {
    return ssl->verify_result;
}

const char *SSL_get_version(const SSL *s) {
    (void)s;
    return "TLSv1.3";
}

int SSL_version(const SSL *ssl) {
    (void)ssl;
    return TLS1_3_VERSION;
}

// The session's report, or NULL before the handshake is complete.
static const ch_tls *report_of(const SSL *s) {
    return s->phase == SSL_PHASE_CONNECTED ? s->report : NULL;
}

const SSL_CIPHER *SSL_get_current_cipher(const SSL *s) {
    const ch_tls *t = report_of(s);
    return t != NULL ? suite_cipher(ch_suite(t)) : NULL;
}

void SSL_get0_alpn_selected(const SSL *ssl, const unsigned char **data, unsigned int *len) {
    const ch_tls *t = report_of(ssl);
    uint8_t selected = t != NULL ? ch_alpn_selected(t) : CH_ALPN_NONE;
    *data = NULL;
    *len = 0;
    if (selected != CH_ALPN_NONE && selected < CH_ALPN_MAX) {
        *data = ssl->alpn_names[selected].name;
        *len = (unsigned int)ssl->alpn_names[selected].name_len;
    }
}

const char *SSL_get_servername(const SSL *s, int type) {
    if (type != TLSEXT_NAMETYPE_host_name) {
        return NULL;
    }
    if (s->role == SSL_ROLE_SERVER) {
        const ch_tls *t = report_of(s);
        return t != NULL && ch_sni_len(t) != 0 ? s->server_name : NULL;
    }
    return s->server_name[0] != '\0' ? s->server_name : NULL;
}

int SSL_get_servername_type(const SSL *s) {
    return SSL_get_servername(s, TLSEXT_NAMETYPE_host_name) != NULL ? TLSEXT_NAMETYPE_host_name
                                                                    : -1;
}

const char *SSL_get0_peername(SSL *s) {
    if (s->role != SSL_ROLE_CLIENT || s->phase != SSL_PHASE_CONNECTED) {
        return NULL;
    }
    return s->verify_name[0] != '\0' ? s->verify_name : s->server_name;
}

const COMP_METHOD *SSL_get_current_compression(const SSL *s) {
    (void)s;
    return NULL;
}

long report_negotiated_group(const SSL *s) {
    const ch_tls *t = report_of(s);
    uint16_t group = t != NULL ? ch_group(t) : 0;
    switch (group) {
    case 0:
        return NID_undef;
    case CH_GROUP_X25519:
        return NID_X25519;
    case CH_GROUP_SECP256R1:
        return NID_X9_62_prime256v1;
    case CH_GROUP_SECP521R1:
        return NID_secp521r1;
    default:
        return TLSEXT_nid_unknown | (long)group;
    }
}

// The name that OpenSSL 3.6.5 and 4.0.3 give each group: the TLS
// registry's name of a curve in lower case, and of a group with ML-KEM in
// upper case.
const char *SSL_get0_group_name(SSL *s) {
    const ch_tls *t = s != NULL ? report_of(s) : NULL;
    switch (t != NULL ? ch_group(t) : 0) {
    case CH_GROUP_X25519:
        return "x25519";
    case CH_GROUP_SECP256R1:
        return "secp256r1";
    case CH_GROUP_SECP521R1:
        return "secp521r1";
    case CH_GROUP_X25519MLKEM768:
        return "X25519MLKEM768";
    case CH_GROUP_MLKEM1024:
        return "MLKEM1024";
    default:
        return NULL;
    }
}

// The type of key that signs under scheme, a CH_SCHEME_ value
// (webpki_cfg.h), as OpenSSL 3.6.5 and 4.0.3 number it, or NID_undef for
// 0 and for a scheme the layer has no row for.
static int scheme_key_type(uint16_t scheme) {
    switch (scheme) {
    case CH_SCHEME_ECDSA_SECP256R1_SHA256:
    case CH_SCHEME_ECDSA_SECP384R1_SHA384:
        return NID_X9_62_id_ecPublicKey;
    case CH_SCHEME_RSA_PSS_RSAE_SHA256:
        return NID_rsassaPss;
    default:
        return NID_undef;
    }
}

int SSL_get_peer_signature_type_nid(const SSL *s, int *pnid) {
    const ch_tls *t = s != NULL ? report_of(s) : NULL;
    int type = t != NULL ? scheme_key_type(ch_peer_scheme(t)) : NID_undef;
    if (type == NID_undef || pnid == NULL) {
        return 0;
    }
    *pnid = type;
    return 1;
}

int SSL_session_reused(const SSL *s) {
    const ch_tls *t = report_of(s);
    return t != NULL && ch_psk_selected(t) != 0;
}

int SSL_export_keying_material(SSL *s, unsigned char *out, size_t olen, const char *label,
                               size_t llen, const unsigned char *context, size_t contextlen,
                               int use_context) {
    char terminated[CH_EXPORT_LABEL_MAX + 1] = {0};
    (void)use_context;
    if (s->phase != SSL_PHASE_CONNECTED || label == NULL || llen == 0 ||
        llen > CH_EXPORT_LABEL_MAX || memchr(label, 0, llen) != NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT,
                 "the exporter takes a connected session and a label of 1 to 32 bytes");
        return 0;
    }
    memcpy(terminated, label, llen);
    uint64_t entered = cpu_timing_enter();
    int rc = ch_export(ch_tcp_tls(&s->session), terminated, context, contextlen, out, olen);
    cpu_timing_leave(entered);
    if (rc != CH_OK) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT,
                 "the exporter writes 1 to 255 bytes, and takes a context with its length");
        return 0;
    }
    return 1;
}
