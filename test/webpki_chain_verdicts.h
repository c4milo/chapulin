// The verdict each rule of the generated corpus reaches under
// webpki_verify_chain, and the row of webpki.h's alert table that names
// its answer. Included by test/webpki_chain_test.c.
#ifndef CH_TEST_WEBPKI_CHAIN_VERDICTS_H
#define CH_TEST_WEBPKI_CHAIN_VERDICTS_H

#include <stdint.h>

#include "handshake_message.h"
#include "result.h"

// The verdict one rule reaches: what webpki_verify_chain returns and
// the alert it leaves behind. "ok" keeps the caller's seed.
typedef struct {
    const char *rule;
    int rc;
    uint8_t alert;
} verdict;

// Every value webpki_corpus_chain.expected takes, and the row of
// webpki.h's alert table that names its answer.
static const verdict verdicts[] = {
    {"ok",                                  CH_OK,     ALERT_BAD_CERTIFICATE        },
    // now_seconds outside a validity
    {"expired",                             CH_EAUTH,  ALERT_CERTIFICATE_EXPIRED    },
    {"not_yet_valid",                       CH_EAUTH,  ALERT_CERTIFICATE_EXPIRED    },
    // no dNSName matches the hostname
    {"hostname_mismatch",                   CH_EAUTH,  ALERT_BAD_CERTIFICATE        },
    {"wildcard_two_labels",                 CH_EAUTH,  ALERT_BAD_CERTIFICATE        },
    {"wildcard_public_suffix",              CH_EAUTH,  ALERT_BAD_CERTIFICATE        },
    // a recognized off-profile fact in one certificate
    {"no_subject_alt_name",                 CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"key_usage_no_digital_signature",      CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"no_server_auth_eku",                  CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"leaf_asserts_ca",                     CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"sha1_signature",                      CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"rsa_1024_leaf",                       CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"critical_name_constraints",           CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"intermediate_not_ca",                 CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"issuer_no_server_auth_eku",           CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"noncritical_name_constraints",        CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"issuer_eku_client_only",              CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    // a path the web profile refuses, which ends at an anchor without
    // CH_ANCHOR_RFC5280 (docs/decisions.md 296)
    {"web_profile",                         CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    // the anchor's own certificate, checked as an issuer
    {"anchor_expired",                      CH_EAUTH,  ALERT_CERTIFICATE_EXPIRED    },
    {"anchor_not_ca",                       CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"anchor_no_cert_sign",                 CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"anchor_eku_client_only",              CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"anchor_path_len_exceeded",            CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"anchor_name_constraints",             CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"anchor_web_profile",                  CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    // an extension list that RFC 5280 section 4.2 forbids
    {"leaf_repeated_extension",             CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"issuer_repeated_key_identifier",      CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"issuer_bad_key_identifier",           CH_EPROTO, ALERT_BAD_CERTIFICATE        },
    {"anchor_bad_authority_key_identifier", CH_EPROTO, ALERT_BAD_CERTIFICATE        },
    // a value that X.690 or RFC 5280 section 4.2 refuses, in a field the
    // walk reads for no other rule (docs/decisions.md 265)
    {"leaf_bad_value",                      CH_EPROTO, ALERT_BAD_CERTIFICATE        },
    {"issuer_bad_value",                    CH_EPROTO, ALERT_BAD_CERTIFICATE        },
    {"anchor_bad_value",                    CH_EPROTO, ALERT_BAD_CERTIFICATE        },
    // the walk's own off-profile facts
    {"path_len_exceeded",                   CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    {"issuer_name_mismatch",                CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE},
    // a signature that fails under its issuer
    {"corrupt_signature",                   CH_EAUTH,  ALERT_BAD_CERTIFICATE        },
    // the entries run out before an anchor verifies
    {"anchor_key_mismatch",                 CH_EAUTH,  ALERT_UNKNOWN_CA             },
    // an entry over CH_WEBPKI_CERT_MAX, which pins alone take
    {"leaf_over_cert_max",                  CH_EPROTO, ALERT_BAD_CERTIFICATE        },
};
#endif
