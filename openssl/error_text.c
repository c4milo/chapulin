// The texts of the reasons the layer queues, and of the verdicts
// SSL_get_verify_result reports. Constant data: nothing loads it.
#include "error_queue.h"

#include <stddef.h>

#include <openssl/bioerr.h>
#include <openssl/evperr.h>
#include <openssl/pemerr.h>
#include <openssl/pkcs12.h>
#include <openssl/sslerr.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509err.h>

typedef struct {
    int number;
    const char *text;
} numbered_text;

static const char *find_text(const numbered_text *table, size_t count, int number) {
    for (size_t i = 0; i < count; i++) {
        if (table[i].number == number) {
            return table[i].text;
        }
    }
    return NULL;
}

static const numbered_text ssl_reasons[] = {
    {SSL_R_BAD_WRITE_RETRY,                     "bad write retry"                    },
    {SSL_R_BIO_NOT_SET,                         "bio not set"                        },
    {SSL_R_TOO_MANY_KEY_UPDATES,                "too many key updates"               },
    {SSL_R_CERTIFICATE_VERIFY_FAILED,           "certificate verify failed"          },
    {SSL_R_CONNECTION_TYPE_NOT_SET,             "connection type not set"            },
    {SSL_R_VERSION_TOO_HIGH,                    "version too high"                   },
    {SSL_R_NO_CERTIFICATE_ASSIGNED,             "no certificate assigned"            },
    {SSL_R_NO_CERTIFICATE_SET,                  "no certificate set"                 },
    {SSL_R_NO_CIPHER_MATCH,                     "no cipher match"                    },
    {SSL_R_NO_PRIVATE_KEY_ASSIGNED,             "no private key assigned"            },
    {SSL_R_NO_PROTOCOLS_AVAILABLE,              "no protocols available"             },
    {SSL_R_NO_SHARED_CIPHER,                    "no shared cipher"                   },
    {SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE,   "peer did not return a certificate"  },
    {SSL_R_NULL_SSL_CTX,                        "null ssl ctx"                       },
    {SSL_R_NULL_SSL_METHOD_PASSED,              "null ssl method passed"             },
    {SSL_R_PROTOCOL_IS_SHUTDOWN,                "protocol is shutdown"               },
    {SSL_R_SSL_HANDSHAKE_FAILURE,               "ssl handshake failure"              },
    {SSL_R_UNEXPECTED_MESSAGE,                  "unexpected message"                 },
    {SSL_R_UNKNOWN_CERTIFICATE_TYPE,            "unknown certificate type"           },
    {SSL_R_UNSUPPORTED_PROTOCOL,                "unsupported protocol"               },
    {SSL_R_UNSUPPORTED_SSL_VERSION,             "unsupported ssl version"            },
    {SSL_R_WRONG_VERSION_NUMBER,                "wrong version number"               },
    {SSL_R_BAD_LENGTH,                          "bad length"                         },
    {SSL_R_BAD_EXTENSION,                       "bad extension"                      },
    {SSL_R_SSL_SESSION_ID_CONTEXT_TOO_LONG,     "ssl session id context too long"    },
    {SSL_R_UNINITIALIZED,                       "uninitialized"                      },
    {SSL_R_PRIVATE_KEY_MISMATCH,                "private key mismatch"               },
    {SSL_R_NOT_REPLACING_CERTIFICATE,           "not replacing certificate"          },
    {SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC, "decryption failed or bad record mac"},
    {SSL_R_INVALID_CONFIG,                      "invalid config"                     },
    {SSL_R_NOT_SERVER,                          "not server"                         },
    {SSL_R_UNEXPECTED_EOF_WHILE_READING,        "unexpected eof while reading"       },
    {SSL_R_RECORD_LAYER_FAILURE,                "record layer failure"               },
    {SSL_R_BAD_VALUE,                           "bad value"                          },
    {SSL_R_VERSION_TOO_LOW,                     "version too low"                    },
    {SSL_R_CA_KEY_TOO_SMALL,                    "ca key too small"                   },
    {SSL_R_EE_KEY_TOO_SMALL,                    "ee key too small"                   },
    {SSL_R_LENGTH_TOO_LONG,                     "length too long"                    },
    {SSL_R_SHUTDOWN_WHILE_IN_INIT,              "shutdown while in init"             },
    {SSL_R_SSLV3_ALERT_UNEXPECTED_MESSAGE,      "tls alert unexpected message"       },
    {SSL_R_SSLV3_ALERT_BAD_RECORD_MAC,          "tls alert bad record mac"           },
    {SSL_R_TLSV1_ALERT_RECORD_OVERFLOW,         "tls alert record overflow"          },
    {SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE,       "tls alert handshake failure"        },
    {SSL_R_SSLV3_ALERT_BAD_CERTIFICATE,         "tls alert bad certificate"          },
    {SSL_R_SSLV3_ALERT_UNSUPPORTED_CERTIFICATE, "tls alert unsupported certificate"  },
    {SSL_R_SSLV3_ALERT_CERTIFICATE_REVOKED,     "tls alert certificate revoked"      },
    {SSL_R_SSLV3_ALERT_CERTIFICATE_EXPIRED,     "tls alert certificate expired"      },
    {SSL_R_SSLV3_ALERT_CERTIFICATE_UNKNOWN,     "tls alert certificate unknown"      },
    {SSL_R_SSLV3_ALERT_ILLEGAL_PARAMETER,       "tls alert illegal parameter"        },
    {SSL_R_TLSV1_ALERT_UNKNOWN_CA,              "tls alert unknown ca"               },
    {SSL_R_TLSV1_ALERT_ACCESS_DENIED,           "tls alert access denied"            },
    {SSL_R_TLSV1_ALERT_DECODE_ERROR,            "tls alert decode error"             },
    {SSL_R_TLSV1_ALERT_DECRYPT_ERROR,           "tls alert decrypt error"            },
    {SSL_R_TLSV1_ALERT_PROTOCOL_VERSION,        "tls alert protocol version"         },
    {SSL_R_TLSV1_ALERT_INSUFFICIENT_SECURITY,   "tls alert insufficient security"    },
    {SSL_R_TLSV1_ALERT_INTERNAL_ERROR,          "tls alert internal error"           },
    {SSL_R_TLSV1_ALERT_INAPPROPRIATE_FALLBACK,  "tls alert inappropriate fallback"   },
    {SSL_R_TLSV1_ALERT_USER_CANCELLED,          "tls alert user cancelled"           },
    {SSL_R_TLSV13_ALERT_MISSING_EXTENSION,      "tls alert missing extension"        },
    {SSL_R_TLSV1_ALERT_UNKNOWN_PSK_IDENTITY,    "tls alert unknown psk identity"     },
    {SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED,   "tls alert certificate required"     },
    {SSL_R_TLSV1_ALERT_NO_APPLICATION_PROTOCOL, "tls alert no application protocol"  },
};

static const numbered_text bio_reasons[] = {
    {BIO_R_NO_SUCH_FILE, "no such file"},
};

static const numbered_text pem_reasons[] = {
    {PEM_R_BAD_BASE64_DECODE, "bad base64 decode"},
    {PEM_R_BAD_END_LINE,      "bad end line"     },
    {PEM_R_NO_START_LINE,     "no start line"    },
};

static const numbered_text evp_reasons[] = {
    {EVP_R_DIFFERENT_KEY_TYPES,   "different key types"  },
    {EVP_R_EXPECTING_AN_RSA_KEY,  "expecting an rsa key" },
    {EVP_R_DIFFERENT_PARAMETERS,  "different parameters" },
    {EVP_R_INVALID_KEY,           "invalid key"          },
    {EVP_R_UNKNOWN_BITS,          "unknown bits"         },
    {EVP_R_UNKNOWN_SECURITY_BITS, "unknown security bits"},
};

static const numbered_text x509_reasons[] = {
    {X509_R_UNABLE_TO_GET_CERTS_PUBLIC_KEY, "unable to get certs public key"},
    {X509_R_KEY_TYPE_MISMATCH,              "key type mismatch"             },
    {X509_R_KEY_VALUES_MISMATCH,            "key values mismatch"           },
};

static const numbered_text pkcs12_reasons[] = {
    {PKCS12_R_INVALID_NULL_PKCS12_POINTER, "invalid null pkcs12 pointer"},
};

static const numbered_text common_reasons[] = {
    {ERR_R_MALLOC_FAILURE,              "malloc failure"                       },
    {ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED, "called a function you should not call"},
    {ERR_R_PASSED_NULL_PARAMETER,       "passed a null parameter"              },
    {ERR_R_INTERNAL_ERROR,              "internal error"                       },
    {ERR_R_PASSED_INVALID_ARGUMENT,     "passed invalid argument"              },
    {ERR_R_OPERATION_FAIL,              "operation fail"                       },
    {ERR_R_UNSUPPORTED,                 "unsupported"                          },
    {ERR_R_SYS_LIB,                     "system lib"                           },
    {ERR_R_PEM_LIB,                     "PEM lib"                              },
    {ERR_R_X509_LIB,                    "X509 lib"                             },
    {ERR_R_ASN1_LIB,                    "ASN1 lib"                             },
    {ERR_R_BIO_LIB,                     "BIO lib"                              },
};

const char *errq_reason_text(int lib, int reason) {
    const char *text = NULL;
    if (lib == ERR_LIB_SSL) {
        text = find_text(ssl_reasons, sizeof ssl_reasons / sizeof ssl_reasons[0], reason);
    } else if (lib == ERR_LIB_PEM) {
        text = find_text(pem_reasons, sizeof pem_reasons / sizeof pem_reasons[0], reason);
    } else if (lib == ERR_LIB_BIO) {
        text = find_text(bio_reasons, sizeof bio_reasons / sizeof bio_reasons[0], reason);
    } else if (lib == ERR_LIB_PKCS12) {
        text = find_text(pkcs12_reasons, sizeof pkcs12_reasons / sizeof pkcs12_reasons[0], reason);
    } else if (lib == ERR_LIB_EVP) {
        text = find_text(evp_reasons, sizeof evp_reasons / sizeof evp_reasons[0], reason);
    } else if (lib == ERR_LIB_X509) {
        text = find_text(x509_reasons, sizeof x509_reasons / sizeof x509_reasons[0], reason);
    }
    if (text == NULL) {
        text = find_text(common_reasons, sizeof common_reasons / sizeof common_reasons[0], reason);
    }
    return text;
}

static const numbered_text verdicts[] = {
    {X509_V_OK,                                    "ok"                                            },
    {X509_V_ERR_UNSPECIFIED,                       "unspecified certificate verification error"    },
    {X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT,         "unable to get issuer certificate"              },
    {X509_V_ERR_UNABLE_TO_GET_CRL,                 "unable to get certificate CRL"                 },
    {X509_V_ERR_CERT_SIGNATURE_FAILURE,            "certificate signature failure"                 },
    {X509_V_ERR_CERT_NOT_YET_VALID,                "certificate is not yet valid"                  },
    {X509_V_ERR_CERT_HAS_EXPIRED,                  "certificate has expired"                       },
    {X509_V_ERR_OUT_OF_MEM,                        "out of memory"                                 },
    {X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT,       "self-signed certificate"                       },
    {X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN,         "self-signed certificate in certificate chain"  },
    {X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, "unable to get local issuer certificate"        },
    {X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE,   "unable to verify the first certificate"        },
    {X509_V_ERR_CERT_CHAIN_TOO_LONG,               "certificate chain too long"                    },
    {X509_V_ERR_CERT_REVOKED,                      "certificate revoked"                           },
    {X509_V_ERR_NO_ISSUER_PUBLIC_KEY,              "issuer certificate doesn't have a public key"  },
    {X509_V_ERR_INVALID_PURPOSE,                   "unsuitable certificate purpose"                },
    {X509_V_ERR_CERT_UNTRUSTED,                    "certificate not trusted"                       },
    {X509_V_ERR_CERT_REJECTED,                     "certificate rejected"                          },
    {X509_V_ERR_SUBJECT_ISSUER_MISMATCH,           "subject issuer mismatch"                       },
    {X509_V_ERR_AKID_SKID_MISMATCH,                "authority and subject key identifier mismatch" },
    {X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH,       "authority and issuer serial number mismatch"   },
    {X509_V_ERR_KEYUSAGE_NO_CERTSIGN,              "key usage does not include certificate signing"},
    {X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE,     "key usage does not include digital signature"  },
    {X509_V_ERR_APPLICATION_VERIFICATION,          "application verification failure"              },
    {X509_V_ERR_HOSTNAME_MISMATCH,                 "hostname mismatch"                             },
    {X509_V_ERR_INVALID_CALL,                      "invalid certificate verification context"      },
    {X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM,   "unsupported signature algorithm"               },
    {X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH,
     "subject signature algorithm and issuer public key algorithm mismatch"                        },
    {X509_V_ERR_INVALID_CA,                        "invalid CA certificate"                        },
};

const char *X509_verify_cert_error_string(long n) {
    const char *text = NULL;
    if (n >= 0 && n <= X509_V_ERR_INVALID_CA) {
        text = find_text(verdicts, sizeof verdicts / sizeof verdicts[0], (int)n);
    }
    return text != NULL ? text : "unknown certificate verification error";
}
