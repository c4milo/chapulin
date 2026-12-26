// The callbacks that receive a connection's events, the text of an alert
// and the text of a connection's state. Contract in
// openssl/ssl_ctx_events.h, openssl/ssl.h and ssl_calls.h.
//
// chapulin reports a session's state and no step of its handshake
// (session_report.h), so the layer has four events to report and four
// texts to give. It keeps the message and the key log callbacks and
// calls neither.
#include "ssl_calls.h"

void SSL_CTX_set_info_callback(SSL_CTX *ctx, void (*cb)(const SSL *ssl, int type, int val)) {
    ctx->info_callback = cb;
}

void SSL_CTX_set_msg_callback(SSL_CTX *ctx,
                              void (*cb)(int write_p, int version, int content_type,
                                         const void *buf, size_t len, SSL *ssl, void *arg)) {
    ctx->msg_callback = cb;
}

void SSL_CTX_set_keylog_callback(SSL_CTX *ctx, SSL_CTX_keylog_cb_func cb) {
    ctx->keylog_callback = cb;
}

SSL_CTX_keylog_cb_func SSL_CTX_get_keylog_callback(const SSL_CTX *ctx) {
    return ctx->keylog_callback;
}

// The AlertLevel in the second byte: 1 for warning, 2 for fatal (RFC 9846
// section 6).
const char *SSL_alert_type_string_long(int value) {
    switch (value >> 8) {
    case 1:
        return "warning";
    case 2:
        return "fatal";
    default:
        return "unknown";
    }
}

// OpenSSL's text of each AlertDescription it names: TLS 1.3's (RFC 9846
// section 6), and the older ones of the TLS registry that OpenSSL still
// names. A description that is not here, such as missing_extension,
// reads "unknown", as in OpenSSL.
static const struct {
    uint8_t description;
    const char *text;
} alert_texts[] = {
    {0,   "close notify"                   },
    {10,  "unexpected message"             },
    {20,  "bad record mac"                 },
    {21,  "decryption failed"              },
    {22,  "record overflow"                },
    {30,  "decompression failure"          },
    {40,  "handshake failure"              },
    {41,  "no certificate"                 },
    {42,  "bad certificate"                },
    {43,  "unsupported certificate"        },
    {44,  "certificate revoked"            },
    {45,  "certificate expired"            },
    {46,  "certificate unknown"            },
    {47,  "illegal parameter"              },
    {48,  "unknown CA"                     },
    {49,  "access denied"                  },
    {50,  "decode error"                   },
    {51,  "decrypt error"                  },
    {60,  "export restriction"             },
    {70,  "protocol version"               },
    {71,  "insufficient security"          },
    {80,  "internal error"                 },
    {90,  "user canceled"                  },
    {100, "no renegotiation"               },
    {110, "unsupported extension"          },
    {111, "certificate unobtainable"       },
    {112, "unrecognized name"              },
    {113, "bad certificate status response"},
    {114, "bad certificate hash value"     },
    {115, "unknown PSK identity"           },
    {120, "no application protocol"        },
};

const char *SSL_alert_desc_string_long(int value) {
    uint8_t description = (uint8_t)(value & 0xff);
    for (size_t i = 0; i < sizeof alert_texts / sizeof alert_texts[0]; i++) {
        if (alert_texts[i].description == description) {
            return alert_texts[i].text;
        }
    }
    return "unknown";
}

void info_report(const SSL *s, int type, int val) {
    if (s->ctx->info_callback != NULL) {
        s->ctx->info_callback(s, type, val);
    }
}

const char *SSL_state_string_long(const SSL *s) {
    switch (s->phase) {
    case SSL_PHASE_NEW:
        return "before SSL initialization";
    case SSL_PHASE_CONNECTED:
        return "SSL negotiation finished successfully";
    case SSL_PHASE_FAILED:
        return "error";
    default:
        return "unknown state";
    }
}
