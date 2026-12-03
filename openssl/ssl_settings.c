// Contract in ssl_settings.h.
#include "ssl_settings.h"

#include <string.h>

#include <openssl/ssl.h>

#include "error_queue.h"

// 1 for a version number of TLS that the API line takes as a bound.
// OpenSSL 4 refuses SSL 3.0 as a bound, and OpenSSL 3 takes it.
static int is_tls_version(long version) {
#if CH_OPENSSL_API >= 4
    return version >= TLS1_VERSION && version <= TLS1_3_VERSION;
#else
    return version >= SSL3_VERSION && version <= TLS1_3_VERSION;
#endif
}

long settings_set_min_version(int *bound, long version) {
    if (version != 0 && !is_tls_version(version)) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_BAD_VALUE, "not a TLS version this API line takes");
        return 0;
    }
    *bound = (int)version;
    return 1;
}

long settings_set_max_version(int *bound, long version) {
    if (version != 0 && !is_tls_version(version)) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_BAD_VALUE, "not a TLS version this API line takes");
        return 0;
    }
    if (version != 0 && version < TLS1_3_VERSION) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_UNSUPPORTED_PROTOCOL,
                 "TLS 1.3 is the one version: a ceiling under it leaves none");
        return 0;
    }
    *bound = (int)version;
    return 1;
}

int settings_tls13_allowed(uint64_t options, int min_version, int max_version) {
    if (options & SSL_OP_NO_TLSv1_3) {
        return 0;
    }
    return min_version <= TLS1_3_VERSION && (max_version == 0 || max_version >= TLS1_3_VERSION);
}

int settings_set_alpn(alpn_list *list, const unsigned char *protos, unsigned int protos_len) {
    if (!alpn_list_set(list, protos, protos_len)) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_BAD_VALUE,
                 "an ALPN list holds 8 names of 1 to 32 bytes at most, and no name twice");
        return 1;
    }
    return 0;
}

int settings_set_suites(suite_list *list, const char *str) {
    if (!suite_list_parse(list, str)) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_NO_CIPHER_MATCH,
                 "the suites are TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256 and "
                 "TLS_CHACHA20_POLY1305_SHA256");
        return 0;
    }
    return 1;
}

long settings_set_groups(group_list *list, const char *str) {
    if (str == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return 0;
    }
    if (!group_list_parse(list, str)) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT,
                 "the groups are X25519MLKEM768, MLKEM1024, X25519 and P-256, between colons");
        return 0;
    }
    return 1;
}

long settings_refuse_sigalgs(void) {
    ERRQ_PUT(ERR_LIB_SSL, ERR_R_UNSUPPORTED,
             "chapulin's signature schemes are fixed: a client offers the ones its chain walk "
             "verifies, and a server signs with its key's");
    return 0;
}

int settings_set_name(char *out, size_t len_max, const char *name) {
    if (name == NULL) {
        out[0] = '\0';
        return 1;
    }
    size_t name_len = strlen(name);
    if (name_len == 0 || name_len > len_max) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_BAD_VALUE, "a host name holds 1 to 253 bytes");
        return 0;
    }
    memcpy(out, name, name_len + 1);
    return 1;
}
