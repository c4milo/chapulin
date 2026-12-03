// The numbers of the record layer and of the handshake messages, by
// OpenSSL's names: the content types of RFC 9846 §5.1 and the
// HandshakeType values of RFC 9846 §4. ssl.h includes this header, as
// OpenSSL's does. A program reads them in a message callback, which the
// layer takes and never calls (openssl/ssl_ctx.h,
// SSL_CTX_set_msg_callback), so they serve its compile alone.
#ifndef OPENSSL_SSL3_H
#define OPENSSL_SSL3_H

#include <openssl/prov_ssl.h>

#define SSL3_RANDOM_SIZE 32
#define SSL3_VERSION_MAJOR 0x03

// The ContentType of a record (RFC 9846 §5.1).
#define SSL3_RT_CHANGE_CIPHER_SPEC 20
#define SSL3_RT_ALERT 21
#define SSL3_RT_HANDSHAKE 22
#define SSL3_RT_APPLICATION_DATA 23

// The pseudo content types OpenSSL hands a message callback for a
// record's header and for its inner content type.
#define SSL3_RT_HEADER 0x100
#define SSL3_RT_INNER_CONTENT_TYPE 0x101

// The HandshakeType of a message (RFC 9846 §4), and the types of the
// older versions that OpenSSL names beside them.
#define SSL3_MT_HELLO_REQUEST 0
#define SSL3_MT_CLIENT_HELLO 1
#define SSL3_MT_SERVER_HELLO 2
#define SSL3_MT_NEWSESSION_TICKET 4
#define SSL3_MT_END_OF_EARLY_DATA 5
#define SSL3_MT_ENCRYPTED_EXTENSIONS 8
#define SSL3_MT_CERTIFICATE 11
#define SSL3_MT_SERVER_KEY_EXCHANGE 12
#define SSL3_MT_CERTIFICATE_REQUEST 13
#define SSL3_MT_SERVER_DONE 14
#define SSL3_MT_CERTIFICATE_VERIFY 15
#define SSL3_MT_CLIENT_KEY_EXCHANGE 16
#define SSL3_MT_FINISHED 20
#define SSL3_MT_CERTIFICATE_STATUS 22
#define SSL3_MT_SUPPLEMENTAL_DATA 23
#define SSL3_MT_KEY_UPDATE 24
#define SSL3_MT_MESSAGE_HASH 254

#endif
