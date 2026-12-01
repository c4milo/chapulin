// The protocol version numbers (RFC 9846 §4.2.1 and its predecessors).
// The layer runs TLS 1.3 alone. The older numbers stay, because a program
// passes them to SSL_CTX_set_min_proto_version as a floor.
#ifndef OPENSSL_PROV_SSL_H
#define OPENSSL_PROV_SSL_H

#define SSL_MAX_MASTER_KEY_LENGTH 48

#define SSL3_VERSION 0x0300
#define TLS1_VERSION 0x0301
#define TLS1_1_VERSION 0x0302
#define TLS1_2_VERSION 0x0303
#define TLS1_3_VERSION 0x0304
#define DTLS1_VERSION 0xFEFF
#define DTLS1_2_VERSION 0xFEFD
#define DTLS1_BAD_VER 0x0100

#endif
