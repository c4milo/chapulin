// The object types of OpenSSL's API. Each is opaque: a program holds a
// pointer and reads the object through calls.
#ifndef OPENSSL_TYPES_H
#define OPENSSL_TYPES_H

#include <openssl/e_os2.h>

typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_method_st SSL_METHOD;
typedef struct ssl_session_st SSL_SESSION;
typedef struct ssl_cipher_st SSL_CIPHER;

typedef struct bio_st BIO;
typedef struct bio_method_st BIO_METHOD;
// The bytes a memory BIO holds, as BIO_get_mem_ptr gives them
// (openssl/buffer.h).
typedef struct buf_mem_st BUF_MEM;

// One struct holds every kind of ASN.1 string, as in OpenSSL
// (openssl/asn1.h), so each of these names the same type.
typedef struct asn1_string_st ASN1_INTEGER;
typedef struct asn1_string_st ASN1_BIT_STRING;
typedef struct asn1_string_st ASN1_OCTET_STRING;
typedef struct asn1_string_st ASN1_PRINTABLESTRING;
typedef struct asn1_string_st ASN1_IA5STRING;
typedef struct asn1_string_st ASN1_UTF8STRING;
typedef struct asn1_string_st ASN1_STRING;
typedef struct asn1_string_st ASN1_TIME;
typedef struct asn1_object_st ASN1_OBJECT;
// A value of any ASN.1 type. The layer has no call that reads one: the
// name stays because a GENERAL_NAME names it (openssl/x509v3.h).
typedef struct asn1_type_st ASN1_TYPE;

// A whole number of any length (openssl/bn.h).
typedef struct bignum_st BIGNUM;

// Diffie-Hellman parameters, of which the layer keeps nothing
// (openssl/dh.h).
typedef struct dh_st DH;
// An RSA key that EVP_PKEY_get1_RSA gives, of which the layer holds no
// number (openssl/rsa.h).
typedef struct rsa_st RSA;

// An AlgorithmIdentifier of a certificate, and its SubjectPublicKeyInfo
// (openssl/x509.h). OpenSSL shows the first one's struct, and the layer
// shows neither.
typedef struct X509_algor_st X509_ALGOR;
typedef struct X509_pubkey_st X509_PUBKEY;

typedef struct x509_st X509;
typedef struct X509_name_st X509_NAME;
// A certificate revocation list (openssl/x509.h).
typedef struct X509_crl_st X509_CRL;
// One entry of what PEM_X509_INFO_read_bio gives, whose struct
// openssl/x509.h shows. OpenSSL names the type there, with the struct.
typedef struct X509_info_st X509_INFO;
// A private key of an X509_INFO. The layer reads no key into one, so the
// type stays opaque (openssl/x509.h).
typedef struct private_key_st X509_PKEY;
typedef struct x509_store_st X509_STORE;
typedef struct x509_store_ctx_st X509_STORE_CTX;
// A root or a revocation list of a store, as X509_STORE_get0_objects
// gives it (openssl/x509_vfy.h).
typedef struct x509_object_st X509_OBJECT;
// The flags of a verification, which X509_STORE_set1_param gives a
// store (openssl/x509_vfy.h).
typedef struct X509_VERIFY_PARAM_st X509_VERIFY_PARAM;
typedef struct x509_lookup_st X509_LOOKUP;
typedef struct x509_lookup_method_st X509_LOOKUP_METHOD;

typedef struct evp_md_st EVP_MD;
// A private key that chapulin signs with, which the layer's key reads
// make and SSL_CTX_use_PrivateKey takes, or a certificate's public key
// (openssl/evp.h).
typedef struct evp_pkey_st EVP_PKEY;
// A cipher. The layer has no cipher: the name stays because an
// EVP_CIPHER_INFO names it (openssl/evp.h).
typedef struct evp_cipher_st EVP_CIPHER;
// A cipher and its IV, whose struct openssl/evp.h shows. OpenSSL names
// the type there, with the struct.
typedef struct evp_cipher_info_st EVP_CIPHER_INFO;
typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct hmac_ctx_st HMAC_CTX;
// The layer has no engine (OPENSSL_NO_ENGINE). The name stays because
// EVP_DigestInit_ex and HMAC_Init_ex take one, which must be NULL.
typedef struct engine_st ENGINE;

// The layer has no compression (OPENSSL_NO_COMP). The name stays because
// SSL_get_current_compression returns one, which is NULL.
typedef struct comp_method_st COMP_METHOD;

// The callback SSL_CTX_set_default_passwd_cb takes
// (openssl/ssl_ctx_identity.h), and the PEM reads of openssl/pem.h,
// which call it for no block.
typedef int pem_password_cb(char *buf, int size, int rwflag, void *userdata);

typedef struct ossl_init_settings_st OPENSSL_INIT_SETTINGS;

// A program's own pointers in an object (openssl/crypto.h).
typedef struct crypto_ex_data_st CRYPTO_EX_DATA;
// OpenSSL's library context. The layer has none: the one member that
// names it, CRYPTO_EX_DATA's ctx, stays NULL.
typedef struct ossl_lib_ctx_st OSSL_LIB_CTX;

#endif
