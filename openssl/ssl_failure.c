// How a failed session reads through OpenSSL's API: the error the queue
// takes, and a client's verdict. Contract in ssl_calls.h.
//
// chapulin reports a failure as one result code and one alert: the
// fatal alert this side's failure chose, or the one the peer sent
// (alert.h). This file turns those into the nearest of OpenSSL's
// reasons. It reads no byte of the peer's.
#include "ssl_calls.h"

#include "error_queue.h"

// The alert descriptions of RFC 9846 §6.2 that chapulin chooses.
#define ALERT_UNEXPECTED_MESSAGE 10
#define ALERT_BAD_RECORD_MAC 20
#define ALERT_RECORD_OVERFLOW 22
#define ALERT_HANDSHAKE_FAILURE 40
#define ALERT_BAD_CERTIFICATE 42
#define ALERT_UNSUPPORTED_CERTIFICATE 43
#define ALERT_CERTIFICATE_REVOKED 44
#define ALERT_CERTIFICATE_EXPIRED 45
#define ALERT_CERTIFICATE_UNKNOWN 46
#define ALERT_UNKNOWN_CA 48
#define ALERT_DECODE_ERROR 50
#define ALERT_PROTOCOL_VERSION 70
#define ALERT_INTERNAL_ERROR 80
#define ALERT_UNRECOGNIZED_NAME 112
#define ALERT_CERTIFICATE_REQUIRED 116
#define ALERT_NO_APPLICATION_PROTOCOL 120

// The SSL_R_ value for a failure that chose this alert, or 0 for an
// alert chapulin does not choose.
static int reason_of_alert(uint8_t alert) {
    switch (alert) {
    case ALERT_UNEXPECTED_MESSAGE:
        return SSL_R_UNEXPECTED_MESSAGE;
    case ALERT_BAD_RECORD_MAC:
        return SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC;
    case ALERT_RECORD_OVERFLOW:
        return SSL_R_LENGTH_TOO_LONG;
    case ALERT_HANDSHAKE_FAILURE:
        return SSL_R_NO_SHARED_CIPHER;
    case ALERT_BAD_CERTIFICATE:
    case ALERT_UNSUPPORTED_CERTIFICATE:
    case ALERT_CERTIFICATE_REVOKED:
    case ALERT_CERTIFICATE_EXPIRED:
    case ALERT_CERTIFICATE_UNKNOWN:
    case ALERT_UNKNOWN_CA:
        return SSL_R_CERTIFICATE_VERIFY_FAILED;
    case ALERT_DECODE_ERROR:
        return SSL_R_BAD_LENGTH;
    case ALERT_PROTOCOL_VERSION:
        return SSL_R_UNSUPPORTED_PROTOCOL;
    case ALERT_INTERNAL_ERROR:
        return ERR_R_INTERNAL_ERROR;
    case ALERT_UNRECOGNIZED_NAME:
        // OpenSSL's server refuses a host name longer than 255 bytes with
        // this alert and this reason, and chapulin's server refuses one
        // longer than 253 (docs/decisions.md 306).
        return SSL_R_BAD_EXTENSION;
    case ALERT_CERTIFICATE_REQUIRED:
        return SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE;
    case ALERT_NO_APPLICATION_PROTOCOL:
        return SSL_R_TLSV1_ALERT_NO_APPLICATION_PROTOCOL;
    default:
        return 0;
    }
}

// The X509_V_ERR_ value for an alert that judges a certificate, and 0
// for any other alert.
static long verdict_of_alert(uint8_t alert) {
    switch (alert) {
    case ALERT_BAD_CERTIFICATE:
    case ALERT_UNSUPPORTED_CERTIFICATE:
        return X509_V_ERR_CERT_REJECTED;
    case ALERT_CERTIFICATE_REVOKED:
        return X509_V_ERR_CERT_REVOKED;
    case ALERT_CERTIFICATE_EXPIRED:
        return X509_V_ERR_CERT_HAS_EXPIRED;
    case ALERT_CERTIFICATE_UNKNOWN:
        // A server chooses it for a certificate that no revocation list
        // covers (docs/decisions.md 262).
        return X509_V_ERR_UNABLE_TO_GET_CRL;
    case ALERT_UNKNOWN_CA:
        return X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
    default:
        return 0;
    }
}

// The error line's text for an alert that reason_of_alert knows.
static const char *detail_of_alert(uint8_t alert) {
    switch (alert) {
    case ALERT_UNEXPECTED_MESSAGE:
        return "chapulin chose the alert unexpected_message";
    case ALERT_BAD_RECORD_MAC:
        return "chapulin chose the alert bad_record_mac";
    case ALERT_RECORD_OVERFLOW:
        return "chapulin chose the alert record_overflow";
    case ALERT_HANDSHAKE_FAILURE:
        return "chapulin chose the alert handshake_failure: the two sides share no suite, group "
               "or scheme";
    case ALERT_BAD_CERTIFICATE:
        return "chapulin chose the alert bad_certificate: a signature, a field or the name does "
               "not hold";
    case ALERT_UNSUPPORTED_CERTIFICATE:
        return "chapulin chose the alert unsupported_certificate";
    case ALERT_CERTIFICATE_REVOKED:
        return "chapulin chose the alert certificate_revoked: a revocation list lists a "
               "certificate of the client's chain";
    case ALERT_CERTIFICATE_UNKNOWN:
        return "chapulin chose the alert certificate_unknown: no revocation list covers a "
               "certificate of the client's chain";
    case ALERT_CERTIFICATE_EXPIRED:
        return "chapulin chose the alert certificate_expired: a certificate is not valid at this "
               "time";
    case ALERT_UNKNOWN_CA:
        return "chapulin chose the alert unknown_ca: the chain reaches no root the context trusts";
    case ALERT_DECODE_ERROR:
        return "chapulin chose the alert decode_error";
    case ALERT_PROTOCOL_VERSION:
        return "chapulin chose the alert protocol_version: the peer does not run TLS 1.3";
    case ALERT_INTERNAL_ERROR:
        return "chapulin chose the alert internal_error";
    case ALERT_UNRECOGNIZED_NAME:
        return "chapulin chose the alert unrecognized_name: the client's server_name is longer "
               "than 253 bytes, the longest DNS name";
    case ALERT_CERTIFICATE_REQUIRED:
        return "chapulin chose the alert certificate_required: the client presented no "
               "certificate, and SSL_VERIFY_FAIL_IF_NO_PEER_CERT requires one";
    case ALERT_NO_APPLICATION_PROTOCOL:
        return "chapulin chose the alert no_application_protocol";
    default:
        return NULL;
    }
}

static int mark_failed(SSL *s) {
    session_mark_not_resumable(s);
    s->phase = SSL_PHASE_FAILED;
    s->last_error = SSL_ERROR_SSL;
    s->want = SSL_NOTHING;
    return 0;
}

void failure_alert(SSL *s, uint8_t alert) {
    uint8_t record[CH_ALERT_RECORD_LEN];
    size_t record_len = 0;
    int failed = ch_fail_out(ch_tcp_tls(&s->session), alert, record, sizeof record, &record_len);
    if (failed == CH_OK && transport_queue(s, record, record_len)) {
        (void)transport_flush(s);
    }
    if (failed == CH_OK) {
        info_report(s, SSL_CB_WRITE_ALERT, INFO_ALERT_FATAL(alert));
    }
}

int failure_refuse(SSL *s, int reason, const char *detail) {
    ERRQ_PUT_TEXT(ERR_LIB_SSL, reason, detail);
    return mark_failed(s);
}

// The reason for a result code whose failure chose no alert that
// reason_of_alert knows.
static int reason_of_result(const SSL *s, int rc) {
    switch (rc) {
    case CH_EAUTH:
        return SSL_R_CERTIFICATE_VERIFY_FAILED;
    case CH_EIO:
        return SSL_R_UNEXPECTED_EOF_WHILE_READING;
    case CH_ECAP:
        return SSL_R_LENGTH_TOO_LONG;
    case CH_KEY_UPDATE_LIMIT:
        return SSL_R_TOO_MANY_KEY_UPDATES;
    default:
        return s->phase == SSL_PHASE_CONNECTED ? SSL_R_RECORD_LAYER_FAILURE
                                               : SSL_R_SSL_HANDSHAKE_FAILURE;
    }
}

int failure_record(SSL *s, int rc) {
    const ch_tls *t = ch_tcp_tls(&s->session);
    uint8_t received = ch_alert_received(t);
    uint8_t sent = ch_alert_sent(t);
    int reason = reason_of_alert(sent);
    long verdict = verdict_of_alert(sent);
    if (received != 0) {
        info_report(s, SSL_CB_READ_ALERT, INFO_ALERT_FATAL(received));
    }
    if (sent != 0) {
        info_report(s, SSL_CB_WRITE_ALERT, INFO_ALERT_FATAL(sent));
    }
    if (received != 0) {
        // The peer's fatal alert: OpenSSL's reason is 1000 above its description.
        ERRQ_PUT(ERR_LIB_SSL, 1000 + received, "the peer sent this fatal alert");
    } else if (reason != 0) {
        ERRQ_PUT_TEXT(ERR_LIB_SSL, reason, detail_of_alert(sent));
    } else {
        ERRQ_PUT_TEXT(ERR_LIB_SSL, reason_of_result(s, rc), ch_result_text(rc));
    }
    // A client whose handshake failed holds a failed verdict already. The
    // alert names a nearer one where it judges the peer's certificate,
    // and the verify callback hears that one. A server chooses such an
    // alert for the certificate of its client alone.
    if (verdict != 0) {
        s->verify_result = verdict;
        verify_report(s);
    }
    (void)mark_failed(s);
    return -1;
}

int failure_transport(SSL *s, int moved) {
    int handshake = s->phase != SSL_PHASE_CONNECTED;
    session_mark_not_resumable(s);
    s->phase = SSL_PHASE_FAILED;
    s->want = SSL_NOTHING;
    if (moved == TRANSPORT_END) {
        // An input that ends before the peer's close_notify: somebody may
        // have cut the connection (RFC 9846 §6.1).
        ERRQ_PUT_TEXT(ERR_LIB_SSL, SSL_R_UNEXPECTED_EOF_WHILE_READING,
                      handshake ? "the input ended inside the handshake"
                                : "the input ended with no close_notify");
        s->last_error = SSL_ERROR_SSL;
    }
    return -1;
}
