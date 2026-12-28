# The OpenSSL API

A program written against OpenSSL's libssl compiles against the headers in
`openssl/include/` and runs TLS 1.3 on chapulin. It makes the calls it made before:
`SSL_CTX_new`, `SSL_new`, `SSL_connect`, `SSL_accept`, `SSL_read`, `SSL_write`, `SSL_shutdown`
and the calls around them. The layer serves both lines of OpenSSL's API, 3.x and 4.x, from one
tree.

The layer is not part of the library. It sits on chapulin's public calls, as `chapulin.hpp` and
the Zig API do, and it adds no TLS rule. It moves bytes between the program's BIOs and chapulin,
and it turns chapulin's results into OpenSSL's. No byte that a peer sent is parsed in the layer.

[Decision 256](decisions.md) holds the rulings behind this page, and
[issue 225](https://github.com/c4milo/chapulin/issues/225) the request.

## Building a program against it

`make openssl-api` builds the library for one line of the API and prints its path. It runs with
the axes of the object the layer sits on:

```sh
make openssl-api RAND=session TRUST=webpki TRANSPORT=tcp-nonblocking ROLE=both \
    SUITE=aesgcm EXPORTER=on TX_RECORD=16384 HASH=on SCRAM=on X509_FIELDS=on OPENSSL_API=3
```

A program then compiles with the same line and links the archive:

```sh
cc -DCH_OPENSSL_API=3 -Iopenssl/include -o program program.c path/to/libssl.a
```

- `OPENSSL_API` and `CH_OPENSSL_API` are 3 or 4, and 3 when neither is given. The library and
  the program take the same value.
- `libssl.a` holds the layer and a copy of the chapulin object. Every symbol in it is local but
  the calls of `openssl/calls_api3.txt` or `openssl/calls_api4.txt`, so the program sees no `ch_`
  call.
- Both compile with `-fPIC`, so a shared library links the archive too, as PostgreSQL's
  `libpq.so` does. The packaged object keeps its own flags. `-fPIC` changes how the code
  addresses its data, and no value it computes (decision 69).
- The archive imports no hook from the program. The layer defines `ch_assert_fail`, and it gives
  each session its random source.
- `libcrypto.a` beside `libssl.a` holds the same object, by Camilo's ruling of 2026-12-02. So a
  build that looks for both libraries by name finds them, as PostgreSQL's does. A link that
  names both, as `-lssl -lcrypto` does, takes the object from the first archive. The second
  then defines no call that the link lacks.

The layer needs a hosted system on arm64 or x86-64: Linux or macOS, with sockets, files and
`getentropy`.

### From a Zig project

A project whose `build.zig.zon` names chapulin gets the same archives from `build.zig`
(decision 365). It passes the axes above and `OPENSSL_API`, and takes three named lazy paths:

```zig
const chapulin = b.dependency("chapulin", .{
    .target = target,
    .RAND = .session,
    .TRUST = .webpki,
    .TRANSPORT = .@"tcp-nonblocking",
    .ROLE = .both,
    .SUITE = .aesgcm,
    .EXPORTER = .on,
    .TX_RECORD = @as([]const u8, "16384"),
    .HASH = .on,
    .SCRAM = .on,
    .X509_FIELDS = .on,
    .OPENSSL_API = .@"3",
});
const headers = chapulin.namedLazyPath("openssl-include");
const ssl = chapulin.namedLazyPath("libssl.a");
const crypto = chapulin.namedLazyPath("libcrypto.a");
```

`openssl-include` holds `openssl/ssl.h` and the other headers. The archives link with `zig cc`,
clang or gcc. `build.zig` refuses `OPENSSL_API` over any other configuration, and builds no
layer when the option is absent. Without the option, chapulin is the object alone.

## The object

The layer sits on one configuration of chapulin's packaged object. `openssl/chapulin_object.h`
refuses any other at compile time.

| Axis | Why the layer needs it |
| --- | --- |
| `TRANSPORT=tcp-nonblocking` | The caller moves the bytes. So a BIO that would block gives `SSL_ERROR_WANT_READ`, and chapulin opens and seals each record where the layer holds it. |
| `ROLE=both` | `SSL_connect` and `SSL_accept` in one library. |
| `TRUST=webpki` | A client that verifies a public chain against roots and a host name. |
| `RAND=session` | The layer names each session's random source, and the object imports none. |
| `SUITE=aesgcm`, a host object | The three TLS 1.3 cipher suites, and every fast path under the CPU value the layer states. |
| `EXPORTER=on` | `SSL_export_keying_material`. |
| `TX_RECORD=16384` | One record carries what an OpenSSL record carries. |
| `HASH=on` | The digests of `openssl/evp.h` and the HMAC of `openssl/hmac.h`. |
| `SCRAM=on` | The compare that `CRYPTO_memcmp` runs. |
| `X509_FIELDS=on` | The readers of a certificate's fields, which the `X509_` calls give a program. |

## Both lines of the API

`CH_OPENSSL_API` picks the line. The line decides what the headers declare and what the version
macros report.

| | Line 3 | Line 4 |
| --- | --- | --- |
| `OPENSSL_VERSION_NUMBER` | `0x30000000` | `0x40000000` |
| `OPENSSL_VERSION_TEXT` | `OpenSSL 3.0.0+chapulin ...` | `OpenSSL 4.0.0+chapulin ...` |
| The host name call | `SSL_set1_host` | `SSL_set1_dnsname`, and `SSL_set1_host` with OpenSSL 4's deprecation mark |
| `BIO_eof` | a macro | a call |
| `SSL_CTX_set_min_proto_version(ctx, SSL3_VERSION)` | returns 1 | returns 0 |
| `ERR_NUM_ERRORS` | 16 | not defined |
| `struct asn1_string_st` | shown, as OpenSSL 3 shows it | hidden, as OpenSSL 4 hides it |
| A certificate's name, an entry, its object and its string | given without `const` | given as `const` |
| `X509_NAME_get_text_by_NID` | declared | declared with OpenSSL 4's deprecation mark |
| Calls of line 4 alone | | `SSL_add1_dnsname`, `SSL_set1_ipaddr`, `SSL_CTX_is_server`, `SSL_CTX_get0_alpn_protos`, `SSL_get0_alpn_protos` |

Each line reports the first release of its line, `x.0.0`. A program that tests the version for a
call of a later release then does not ask for a call the layer may lack. A program that must
know it runs on the layer tests `OPENSSL_IS_CHAPULIN`.

A program can ask for an older level of the API with `OPENSSL_API_COMPAT`, and `macros.h` reads
it as OpenSSL's does. A call that OpenSSL 3.0 deprecated carries its mark at the level 30000 and
above, and `OPENSSL_NO_DEPRECATED` there leaves the call out. Line 4 does the same for OpenSSL
4.0's marks at the level 40000. PostgreSQL asks for the level of 1.1.1, `0x10101000L`, and reads
the DH calls with no mark. A level above the line's, such as `0x30500000L` on line 3, stops the
compile, as OpenSSL 3.0's headers stop it.

`SSL_get_error` reads no error queue in either line. OpenSSL 4 made that change, and the layer
gives line 3 the same answer: each call that returns 0 or less writes why into its `SSL`.

## What a program calls

`openssl/calls_api3.txt` and `openssl/calls_api4.txt` list every call, 413 and 423 names. Each
header states its calls' contracts. By group:

| Group | Calls |
| --- | --- |
| Context | `TLS_method`, `TLS_client_method`, `TLS_server_method`, `SSL_CTX_new`, `SSL_CTX_free`, `SSL_CTX_up_ref`, options, modes, version bounds |
| Trust | `SSL_CTX_set_verify`, `SSL_CTX_load_verify_locations`, `_file`, `_dir`, `SSL_CTX_set_default_verify_paths`, `SSL_get_verify_result`, `X509_STORE_CTX_get_error`, `_set_error`, `_get_error_depth`, `_get_current_cert`, `_get0_store`, `X509_STORE_CTX_free` |
| The store | `X509_STORE_new`, `X509_STORE_free`, `X509_STORE_up_ref`, `SSL_CTX_get_cert_store`, `SSL_CTX_set_cert_store`, `SSL_CTX_set1_cert_store`, `X509_STORE_load_locations`, `X509_STORE_load_file`, `X509_STORE_load_path`, `X509_STORE_set_default_paths`, `X509_STORE_set_flags`, `X509_STORE_add_lookup`, `X509_LOOKUP_file`, `X509_load_crl_file`, `X509_STORE_add_cert`, `X509_STORE_add_crl`, `X509_STORE_set_verify_cb`, `X509_VERIFY_PARAM_new`, `_free`, `_set_flags`, `X509_STORE_set1_param`, `X509_STORE_get0_objects`, `X509_OBJECT_get_type`, `_get0_X509`, `_get0_X509_CRL`, `d2i_X509_CRL_bio` |
| A server's clients | `SSL_load_client_CA_file`, `SSL_CTX_set_client_CA_list`, `SSL_CTX_get_client_CA_list`, `SSL_CTX_add_client_CA`, `sk_X509_NAME_num`, `sk_X509_NAME_value`, `sk_X509_NAME_pop_free`, `X509_NAME_free` |
| Identity | `SSL_CTX_use_certificate_chain_file`, `SSL_CTX_use_certificate_file`, `SSL_CTX_use_PrivateKey_file`, `SSL_CTX_check_private_key`, `SSL_get_certificate`, `SSL_CTX_set_default_passwd_cb`, `_userdata`, `SSL_use_PrivateKey_file`, `SSL_check_private_key` |
| Keys and certificates from memory | `PEM_read_bio_PrivateKey`, `d2i_PrivateKey_bio`, `EVP_PKEY_free`, `d2i_X509`, `d2i_X509_bio`, `SSL_CTX_use_certificate`, `SSL_CTX_use_PrivateKey`, `SSL_CTX_use_cert_and_key`, `X509_check_private_key`, `SSL_CTX_set_security_level`, and the macros `SSL_CTX_clear_chain_certs`, `SSL_CTX_add0_chain_cert`, `SSL_CTX_add1_chain_cert` and `SSL_CTX_set0_chain`, and `SSL_CTX_add_extra_chain_cert`, which refuses |
| PKCS #12 | `d2i_PKCS12_bio`, `PKCS12_parse`, `PKCS12_free`, each of which refuses |
| Connection | `SSL_new`, `SSL_free`, `SSL_set_fd`, `SSL_set_bio`, `SSL_connect`, `SSL_accept`, `SSL_do_handshake`, `SSL_read`, `SSL_read_ex`, `SSL_peek`, `SSL_write`, `SSL_write_ex`, `SSL_pending`, `SSL_get_read_ahead`, `SSL_shutdown`, `SSL_get_error` |
| A program's own pointers | `CRYPTO_get_ex_new_index`, `CRYPTO_free_ex_index`, `CRYPTO_new_ex_data`, `CRYPTO_free_ex_data`, `CRYPTO_set_ex_data`, `CRYPTO_get_ex_data`, the `_set_ex_data` and `_get_ex_data` calls of `SSL`, `SSL_CTX`, `X509_STORE` and `X509_STORE_CTX` with their `_get_ex_new_index` and `_app_data` macros, `SSL_get_ex_data_X509_STORE_CTX_idx` |
| Names and ALPN | `SSL_set_tlsext_host_name`, `SSL_set1_host`, `SSL_get_servername`, `SSL_CTX_set_alpn_protos`, `SSL_set_alpn_protos`, `SSL_get0_alpn_selected`, `SSL_CTX_set_alpn_select_cb`, `SSL_select_next_proto` |
| Report | `SSL_get_version`, `SSL_get_current_cipher`, the `SSL_CIPHER_` getters, `SSL_session_reused`, `SSL_get_peer_signature_type_nid`, `SSL_export_keying_material`, `SSL_CTX_set_info_callback`, `SSL_state_string_long`, `SSL_get_current_compression` |
| Resumption | `SSL_get1_session`, `SSL_get_session` with its name `SSL_get0_session`, `SSL_set_session`, `SSL_SESSION_up_ref`, `SSL_SESSION_free`, `SSL_CTX_sess_set_new_cb`, `SSL_SESSION_get_timeout`, `SSL_SESSION_is_resumable`, `i2d_SSL_SESSION`, `d2i_SSL_SESSION` |
| The peer's certificate | `SSL_get0_peer_certificate`, `SSL_get1_peer_certificate`, `SSL_get_peer_certificate`, `X509_up_ref`, `X509_free`, `i2d_X509`, `X509_digest` |
| A certificate's names | `X509_get_subject_name`, `X509_get_issuer_name`, `X509_NAME_entry_count`, `X509_NAME_get_index_by_NID`, `X509_NAME_get_entry`, `X509_NAME_get_text_by_NID`, `X509_NAME_ENTRY_get_object`, `X509_NAME_ENTRY_get_data`, `ASN1_STRING_length`, `ASN1_STRING_type`, `ASN1_STRING_get0_data`, `X509_get_version`, `X509_NAME_print_ex`, `ASN1_STRING_print_ex`, `ASN1_STRING_to_UTF8` |
| A certificate's serial number | `X509_get_serialNumber`, `ASN1_INTEGER_to_BN`, `BN_bn2dec`, `BN_free` |
| A certificate's dates | `X509_get0_notBefore`, `X509_get0_notAfter`, `ASN1_TIME_print`, `ASN1_TIME_to_tm` |
| A key's type | `X509_get_pubkey`, `SSL_get_privatekey`, `EVP_PKEY_get_id` with its name `EVP_PKEY_id`, `EVP_PKEY_copy_parameters`, `EVP_PKEY_get1_RSA`, `RSA_flags`, `RSA_free` |
| A key's names and numbers | `X509_get0_pubkey`, `EVP_PKEY_get0_type_name`, `EVP_PKEY_is_a`, `EVP_PKEY_get_group_name`, `EVP_PKEY_get_default_digest_name`, `EVP_PKEY_get_bits` and `EVP_PKEY_get_security_bits` with their names `EVP_PKEY_bits` and `EVP_PKEY_security_bits`, `EVP_PKEY_get_bn_param`, `BN_num_bits`, `BN_num_bytes`, `BN_print`, `BN_clear_free` |
| DH parameters | `PEM_read_bio_DHparams`, `PEM_read_DHparams`, `SSL_CTX_set_tmp_dh`, `DH_check`, `DH_free` |
| A certificate from PEM text, and as PEM text | `PEM_read_bio_X509`, `PEM_read_bio_X509_AUX`, `PEM_write_bio_X509` |
| Roots from memory | `PEM_X509_INFO_read_bio`, `sk_X509_INFO_num`, `sk_X509_INFO_value`, `sk_X509_INFO_pop_free`, `X509_INFO_free`, `X509_CRL_free` |
| Issuers | `X509_check_issued` |
| Groups | `SSL_CTX_set1_groups_list`, `SSL_set1_groups_list`, and their `_curves_list` names, `SSL_get0_group_name` |
| A certificate's alternative names and its chain | `X509_get_ext_d2i`, `sk_GENERAL_NAME_num`, `sk_GENERAL_NAME_value`, `sk_GENERAL_NAME_pop_free`, `GENERAL_NAME_free`, `GENERAL_NAMES_free`, `SSL_get_peer_cert_chain`, `SSL_get0_verified_chain`, `sk_X509_num`, `sk_X509_value`, `sk_X509_new_null`, `sk_X509_push`, `sk_X509_pop`, `sk_X509_pop_free`, `sk_X509_free` |
| A certificate's extensions | `X509_get_ext_count`, `X509_get_ext`, `X509_EXTENSION_get_object`, `X509_EXTENSION_get_critical`, `X509V3_EXT_print`, `X509_get_ext_by_NID`, `X509V3_EXT_d2i`, `X509_get0_extensions`, `sk_X509_EXTENSION_num`, `sk_X509_EXTENSION_value`, `X509_EXTENSION_get_data` |
| A certificate's signature and key info | `X509_get0_signature`, `X509_ALGOR_get0`, `X509_get_X509_PUBKEY`, `X509_PUBKEY_get0_param`, `i2d_X509_PUBKEY`, `ASN1_STRING_print` |
| Object identifiers and signatures | `OBJ_nid2sn`, `OBJ_nid2ln`, `OBJ_obj2nid`, `OBJ_txt2nid`, `OBJ_obj2txt`, `i2t_ASN1_OBJECT`, `i2a_ASN1_OBJECT`, `OBJ_find_sigid_algs`, `X509_get_signature_nid`, `X509_get_signature_info`, `EVP_get_digestbyname`, `EVP_get_digestbynid` |
| BIO | `BIO_new`, `BIO_free`, `BIO_read`, `BIO_write`, `BIO_printf`, `BIO_ctrl`, the retry macros, `BIO_s_socket`, `BIO_s_file`, `BIO_read_filename`, `BIO_s_mem`, `BIO_get_mem_ptr`, `BIO_new_bio_pair`, `BIO_new_accept`, `BIO_meth_new`, `BIO_lookup_ex`, `BIO_socket`, `BIO_connect` |
| Errors | `ERR_get_error`, `ERR_peek_error`, `ERR_error_string_n`, `ERR_print_errors_fp`, `ERR_clear_error` |
| Digests and HMAC | `EVP_sha256`, `EVP_sha384`, `EVP_sha512`, `EVP_sha512_256`, `EVP_MD_CTX_new`, `EVP_DigestInit_ex`, `EVP_DigestUpdate`, `EVP_DigestFinal_ex`, `HMAC_CTX_new`, `HMAC_Init_ex`, `HMAC_Update`, `HMAC_Final` |
| Library | `CRYPTO_set_mem_functions`, `OPENSSL_malloc`, `OPENSSL_free`, `OPENSSL_cleanse`, `CRYPTO_memcmp`, `OPENSSL_init_ssl`, `OpenSSL_version`, `RAND_bytes` |

The last two groups, and the `CRYPTO_` calls of a program's own pointers, are libcrypto's calls
in OpenSSL. `libssl.a` holds them, and so does `libcrypto.a`, which holds the same object.

## Where the layer differs from OpenSSL

chapulin has one profile, and the layer adds no rule to it. So some settings that OpenSSL
honors, the layer cannot honor. The rule for each is decision 256's: the layer refuses the
setting, or checks more than the setting asks for. No call succeeds while it checks less than
OpenSSL would. Each refusal of a handshake comes before the connection sends a byte, and queues
an error that names the setting.

| Setting | OpenSSL | The layer |
| --- | --- | --- |
| A client without `SSL_VERIFY_PEER`, the mode of a new context | Goes on after a chain that does not verify | Verifies all the same. chapulin has no client that does not verify, so a chain or a name that does not verify fails the handshake under every mode. |
| A client's verify callback | Calls it for each certificate, and goes on where it answers 1 | Calls it once, with chapulin's verdict and no certificate. A 0 for a server that chapulin verified fails the connection. A 1 for a server that chapulin refused changes nothing. |
| A server's verify callback | Calls it for each certificate of a client's chain, and goes on where it answers 1 | Calls it once, with chapulin's verdict, for a client that presented a certificate. A 0 for a client that chapulin verified fails the connection. A 1 for a client that chapulin refused changes nothing. |
| A client with no root | Fails after the server's flight | The first `SSL_connect` returns -1 with `SSL_ERROR_WANT_WRITE` and sends no byte, so a program can load roots, as curl does. The next call fails before it sends a byte ("The store" below). |
| A client with no host name | Verifies the chain and no name | `SSL_connect` fails. The name is `SSL_set1_host`'s, or else `SSL_set_tlsext_host_name`'s. |
| `SSL_set1_host` and `SSL_set_tlsext_host_name` with two names | Sends one and verifies the other | `SSL_connect` fails. chapulin sends the name it verifies. |
| An IP address as the host, a second host name | Verifies them | Refused. chapulin verifies one DNS name. |
| A server's leaf of version 1, or whose basicConstraints asserts CA | Takes it | Refuses it, and the client reports `X509_V_ERR_CERT_REJECTED`. A version 1 leaf has no extension that limits its key, and a leaf that asserts CA makes the server's key a CA's key ("Verification" below). |
| A server's leaf whose subjectAltName holds no DNS name, or with no subjectAltName and two commonNames | Matches the host name against each commonName | Matches no name, and the client reports `X509_V_ERR_CERT_REJECTED`. chapulin reads the one commonName of a leaf with no subjectAltName ("Verification" below). |
| A host name, an ALPN list or a suite list set after the handshake started | Takes it | The setter fails. chapulin holds pointers to the ones the layer checked. |
| `SSL_get0_group_name` and `SSL_get_negotiated_group` of a connection that is not complete | Name the group once the key exchange ran: on a server that read the ClientHello, after a handshake that failed later, after a connection that failed, and before the handshake on a client that holds a session. `SSL_get0_group_name` stops the program for an `SSL` with no session. | Return NULL and `NID_undef`. The layer reports a connection whose handshake is complete, and no other. |
| `SSL_VERIFY_PEER` on a server with no root | Asks, and fails each client that presents a certificate | `SSL_accept` fails before it reads a byte. chapulin's server asks only where it can verify the answer. |
| A client certificate with no keyUsage or no extendedKeyUsage | Takes it: an absent extension allows every use | Refuses it with unsupported_certificate. chapulin's profile requires keyUsage with digitalSignature and extendedKeyUsage with clientAuth ("Client certificates" below). |
| `SSL_VERIFY_POST_HANDSHAKE` on a server | Asks when the program calls `SSL_verify_client_post_handshake` | `SSL_accept` fails. chapulin's server asks inside the handshake alone, and the layer has no such call. |
| `SSL_CTX_set_client_CA_list` and `SSL_CTX_add_client_CA` | Send the names in the CertificateRequest | Keep the list and send none. chapulin's request names no CA, so a client that holds several certificates cannot choose one by its issuer. |
| `SSL_CTX_add_extra_chain_cert` | Keeps the certificate in a list of the context, and sends that list after each leaf whose identity has no chain of its own. Returns 1 for a NULL certificate. | Returns 0 with `ERR_R_UNSUPPORTED` queued and keeps nothing, so the program keeps its certificate. `SSL_CTX_add0_chain_cert` adds a certificate to the chain of one identity (decision 286). |
| A server's tickets under `SSL_VERIFY_PEER` | Resumes a session with the client's certificate in it, and runs no new check | Issues no ticket to a client that presented a certificate, and resumes none under `SSL_VERIFY_FAIL_IF_NO_PEER_CERT`. Each such connection verifies the certificate anew. |
| A ceiling under TLS 1.3, `SSL_OP_NO_TLSv1_3` | Runs TLS 1.2 | The setter returns 0, or the handshake fails. |
| `SSL_CTX_set_security_level` above 2 | Checks each key at the level, and refuses session tickets from level 3 | Each connection of the context fails before it sends a byte, with `SSL_R_INVALID_CONFIG`. chapulin checks keys at level 2 ("Security levels" below). |
| `SSL_OP_IGNORE_UNEXPECTED_EOF` | Reads an input that ends with no close_notify as a clean end | The bit is kept and changes nothing. That end stays `SSL_ERROR_SSL` with `SSL_R_UNEXPECTED_EOF_WHILE_READING`. |
| A read after this side's `SSL_shutdown` | Reads until the peer's close_notify | Fails. chapulin wipes the session's keys with this side's close_notify. A program reads to `SSL_ERROR_ZERO_RETURN` first. |
| A second `SSL_shutdown` that lacks the peer's close_notify | Reads for it | Returns -1. The first call returns 0, as in OpenSSL. |
| A context that made an `SSL` | Takes more identities | The loaders of identities return 0. Sessions point into the identities. |
| A store that a session started on | Takes more roots and lists | The loaders return 0 with `ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED`. Sessions point into both ("The store" below). |
| A certificate of the store that is not self-signed, without `X509_V_FLAG_PARTIAL_CHAIN` | Puts it on a path between the peer's chain and a self-signed root of the store | Puts it on no path. chapulin takes no issuer from outside the peer's chain, so a peer that leaves out its intermediates fails. |
| A root that repeats an extension, or whose key identifier does not decode, under `X509_V_FLAG_PARTIAL_CHAIN` | Takes it as no issuer, and reports `X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY` | chapulin's walk refuses the root, and the client reports `X509_V_ERR_CERT_REJECTED` ("The store" below) |
| `X509_check_issued` over a certificate that OpenSSL decodes and chapulin's readers refuse | Answers from the certificate's fields | Refuses the pair. A value that does not decode gives `X509_V_ERR_UNSPECIFIED`. An issuer's key that chapulin does not compute with gives `X509_V_ERR_NO_ISSUER_PUBLIC_KEY`, or at line 4 `X509_V_ERR_CERT_SIGNATURE_FAILURE` for a certificate checked against itself ("Whether one certificate issued another" below). |
| A peer's certificate that carries an unknown extension twice | Takes it: it marks a repeat of the extensions it decodes alone | Refuses it with unsupported_certificate. RFC 5280 §4.2 forbids a repeat of any extension. |
| `SSL_CTX_set_default_verify_paths` and `X509_STORE_set_default_paths` that add no root | Return 1 and clear the error queue, whether a path can be read or not | Return 0 with the error of the file or the directory queued. A program that goes on verifies under no root, and its handshake fails there. |
| A ClientHello whose host name holds a byte of 0 | Refuses it with `SSL_R_BAD_EXTENSION` and an alert | The server refuses it with `SSL_R_BAD_EXTENSION`, writes no byte of its flight and closes with no alert (decision 304) |
| A ClientHello whose host name is 254 or 255 bytes long | Takes it, and refuses a longer one with `SSL_R_BAD_EXTENSION` and unrecognized_name | Refuses it as a longer one: no DNS name is longer than 253 bytes (decision 306) |
| A file of a directory of roots or of lists whose name is not a hash, a period and a number | Never opens it | Never reads it. A file whose name has that form is read whole, whatever hash its name holds: the layer computes no hash (decision 304). |
| `X509_STORE_add_lookup` and `X509_load_crl_file` | Take every lookup method, and a PEM or a DER file of lists | Take `X509_LOOKUP_file()` alone, and a PEM file that chapulin reads whole or not at all |
| `SSL_CTX_set_timeout` under 604800 | Issues tickets of that life | The server issues no ticket. chapulin's tickets have one lifetime, 7 days. |
| A client's tickets | Kept in every session | Kept under `SSL_SESS_CACHE_CLIENT` alone, because chapulin binds each ticket to a hash of the roots. |
| `i2d_SSL_SESSION` and `d2i_SSL_SESSION` | Write and read OpenSSL's ASN.1 | Write and read a format of the layer's own, and refuse OpenSSL's bytes with `SSL_R_UNKNOWN_SSL_VERSION` ("Session export" below) |
| `d2i_SSL_SESSION` with a slot | Writes the session into `*a` | Frees the program's reference to `*a` and writes the new session there. A connection may read the ticket that `*a` holds. |
| A connection that fails | Offers its session no more where a fatal alert went either way | Offers its session no more after any failure, an alert or not |
| The new-session callback on a server | Gets each ticket that the server issues | Is kept and never called. A server makes no session of its tickets. |
| `SSL_get_session` after a handshake that resumed nothing | A new session, with no ticket until one arrives | NULL until a ticket arrives |
| A new context's timeout | 7200 seconds, which each client session takes | 604800, the life of chapulin's tickets. A client session takes it the same way. |
| A server's ALPN callback | Sends the name the callback selected | Sends it where the client offered it. A name that the client did not offer, or one of more than 32 bytes, fails the handshake with internal_error. |
| A server with no ALPN callback | Negotiates no protocol | Selects from `SSL_CTX_set_alpn_protos`' list: the first of its names that the client offers. A list holds 8 names of 32 bytes at most. |
| A key file | PEM or DER, with or without a password, before or after its chain | A PKCS #8 or a SEC 1 key with no password, after its chain: PEM text, or DER with `SSL_FILETYPE_ASN1`. chapulin checks that the key is the certificate's. A PKCS #1 key is refused, with `ERR_R_PEM_LIB` from PEM and `ERR_R_ASN1_LIB` from DER, the reasons of OpenSSL's refusals. `SSL_CTX_set_default_passwd_cb` keeps its callback, and no call makes it. |
| A key from memory before its certificate | Keeps the key until a certificate arrives | `SSL_CTX_use_PrivateKey` returns 0 with `SSL_R_NO_CERTIFICATE_ASSIGNED`. chapulin checks the key against the certificate as it reads the key ("Keys and certificates from memory" below). |
| A key from memory that is not the certificate's | Refuses it with `X509_R_KEY_VALUES_MISMATCH` or `X509_R_KEY_TYPE_MISMATCH` | Refuses it with `SSL_R_PRIVATE_KEY_MISMATCH`, and the identity stays as it was |
| A chain call with no certificate that waits for its key | Changes the chain of the context's current certificate, or of an empty slot | `SSL_CTX_clear_chain_certs`, `SSL_CTX_add0_chain_cert` and `SSL_CTX_add1_chain_cert` return 0 with `SSL_R_NO_CERTIFICATE_ASSIGNED`. A chain goes with its key. |
| `SSL_CTX_use_certificate` over a chain that waits for its key | Replaces the certificate and keeps the chain of its slot | Starts a new chain of the one certificate |
| `SSL_CTX_set0_chain` with a stack | Takes the stack as the chain | Returns 0 with `ERR_R_UNSUPPORTED`. A program adds each certificate. |
| A certificate's key that chapulin's readers do not take, such as a DSA, a secp256k1 or a brainpoolP256r1 key | Passes level 2 where the key gives 112 bits of security or more | Refused with `SSL_R_EE_KEY_TOO_SMALL` for a leaf and `SSL_R_CA_KEY_TOO_SMALL` for a certificate of the chain, at each level that `SSL_CTX_set_security_level` sets. |
| `PEM_read_bio_PrivateKey` of a PKCS #1 key, a key under a password, or a key that chapulin does not sign with | Reads it | Refuses it with `ERR_R_UNSUPPORTED`. chapulin reads a PKCS #8 or a SEC 1 key of ECDSA P-256, RSA or ML-DSA-87. |
| `PEM_read_bio_PrivateKey` past a block that is no certificate, revocation list or public key | Skips the block | Refuses the text with `ERR_R_UNSUPPORTED` |
| `d2i_PrivateKey_bio` of a PKCS #1 key | Reads it | Refuses it with `ERR_R_UNSUPPORTED` |
| `SSL_CTX_use_PrivateKey` of a public key | Takes one that matches the certificate, and fails at the first signature | Returns 0 with `ERR_R_UNSUPPORTED`. The keys of `X509_get_pubkey` and `SSL_get_privatekey` hold no private number ("A key's type" below). |
| `SSL_get_privatekey` of a context with keys of two kinds or of three | The key in use | NULL, as `SSL_get_certificate` gives NULL |
| `X509_get_pubkey` of a key that chapulin's key check refuses, such as a secp256k1, a DSA or an RSASSA-PSS key | Gives the key | Returns NULL with `ERR_R_UNSUPPORTED` |
| `EVP_PKEY_get_bits`, `EVP_PKEY_get_security_bits` and `EVP_PKEY_get_bn_param` of an RSA private key, and of the RSA key that `SSL_get_privatekey` gives | Give the key's numbers | Return 0 with `ERR_R_UNSUPPORTED`. The key of the identity's certificate gives them ("A key's names and numbers" below). |
| `EVP_PKEY_get_security_bits` of an RSA key of more than 17,320 bits | 280 bits from 17,321 bits, and more for a longer key | 272 bits, the strength of 16,384 bits, the longest key OpenSSL verifies a signature under |
| `EVP_PKEY_get_bn_param` of an ECDSA key's `p`, `qx` and `qy` | Gives the number | Returns 0 and queues nothing. The layer gives an RSA key's `n` and `e`. |
| `EVP_PKEY_get_group_name` with a buffer of the name's length, or of 0 | Returns 0. Writes the name with no terminator, and reads a buffer of 0 as one of the name's length. | Returns 0 with `ERR_R_PASSED_INVALID_ARGUMENT` and writes nothing |
| `EVP_PKEY_get0_type_name`, `EVP_PKEY_get_default_digest_name`, `BN_num_bits` and `BN_print` with a NULL key or number | Stop the program | Return NULL or 0 |
| `RSA_flags` | `RSA_FLAG_FIPS_METHOD` for a key of the default provider | 0. Neither sets `RSA_METHOD_FLAG_NO_CHECK`, so curl checks its key against its certificate under both. |
| `ASN1_TIME_print` of a Time with a fraction of a second or an offset from UTC, which a program writes at line 3 | Prints it | Writes `Bad time value` and returns 0. DER forbids both in a certificate (RFC 5280 section 4.1.2.5). |
| `d2i_X509`, `d2i_X509_bio` and `d2i_X509_CRL_bio` with bytes after the certificate or the list | Read the certificate or the list and leave the rest | Refuse the bytes. Each call reads one certificate or one list whole. |
| A PKCS #12 file | Reads its key and its certificates, under the password | `d2i_PKCS12_bio` returns NULL with `ERR_R_UNSUPPORTED`. A program loads the same key and certificates from PEM or DER. |
| `SSL_use_PrivateKey_file`, a key for one connection | Loads it for the certificate that the connection holds | Loads it for the chain that the context loaded with no key, before the handshake starts. Without that chain it returns 0 with `SSL_R_NO_CERTIFICATE_ASSIGNED` ("A client that presents a certificate" below). |
| An ML-DSA-87 identity on a client | Presents it to a server that asks | `SSL_connect` fails before it sends a byte, with `SSL_R_INVALID_CONFIG`. chapulin's client presents an ECDSA P-256 or an RSA-PSS certificate. |
| `X509_STORE_set_flags` with a flag beside `X509_V_FLAG_CRL_CHECK`, `X509_V_FLAG_CRL_CHECK_ALL`, `X509_V_FLAG_PARTIAL_CHAIN` and `X509_V_FLAG_TRUSTED_FIRST` | Makes that flag's checks | Returns 0, and each connection that reads the store then fails before it sends a byte, with `SSL_R_INVALID_CONFIG`. chapulin takes no other verification flag. |
| `X509_VERIFY_PARAM_set_flags` with such a flag | Sets it and returns 1 | Returns 0 with `ERR_R_UNSUPPORTED` and marks the parameters refused. `X509_STORE_set1_param` with them returns 0, and each connection that reads the store then fails as above. |
| `X509_STORE_get0_objects` | Gives the objects the store holds, and writes nothing | Makes the objects at the first call, and adds those of each root and list the store took since at each later call. So it writes to the store: call it from one thread at a time, as OpenSSL asks of a store that threads share. |
| `X509_STORE_CTX_free` | Frees a context that `X509_STORE_CTX_new` made | Frees nothing. The layer has no `X509_STORE_CTX_new`, and a callback's context lives on the stack of the call that runs the callback. |
| `X509_V_FLAG_CRL_CHECK` | Checks the peer's chain against the lists the store holds, on either side | A server checks its client's chain ("Certificate revocation lists" below). A client fails before it sends a byte: chapulin's client reads no list. |
| A file of certificates and certificate revocation lists | Loads both | Returns 0. A file holds one kind of block, roots or lists. The same text in memory loads through `PEM_X509_INFO_read_bio` and the two add calls ("Roots from memory" below). |
| The info callback | Gets each step of a handshake, with `SSL_CB_LOOP` and `SSL_CB_EXIT` | Gets the start and the end of a handshake and each alert. chapulin reports no step, and `SSL_state_string_long` reads "unknown state" inside a handshake. |
| The message callback, `SSL_CTX_set_msg_callback` | Gets each record's header and each handshake message | Is kept and never called. chapulin hands the layer no record and no message. |
| The key log callback, `SSL_CTX_set_keylog_callback` | Gets each secret, which curl and libpq write to the file that `SSLKEYLOGFILE` or `sslkeylogfile` names | Is kept and never called, so the file gets no line. chapulin gives its caller no secret outside a `KEYLOG=on` object (decision 44), and the layer's object is not one. The call returns no value, so it cannot fail. |
| `SSL_CTX_set1_sigalgs_list` and `SSL_set1_sigalgs_list` | Set the signature schemes a side offers and takes | Return 0 with `ERR_R_UNSUPPORTED`. chapulin's schemes are fixed. |
| Early data | A client sends it under a ticket that allows it | None is sent. `SSL_SESSION_get_max_early_data` returns 0, `SSL_write_early_data` returns 0 with `ERR_R_UNSUPPORTED`, and `SSL_get_early_data_status` gives `SSL_EARLY_DATA_NOT_SENT`. |
| `SSL_CTX_set_post_handshake_auth` | The client offers a certificate after the handshake, when the server asks | The client offers nothing. chapulin's client sends no post_handshake_auth extension, so a server asks inside the handshake alone. |
| `SSL_CTX_set_read_ahead` and `SSL_CTX_set_default_read_buffer_len` | Read records ahead into a buffer of that length | A new `SSL` takes the read-ahead value, and reads ahead into a buffer of 17 KiB when it is set ("Input and output" below). The layer keeps nothing of the length. |
| `CRYPTO_get_ex_new_index` | Registers an index of any class, and copies an object's pointers through `dup_func` | Registers 31 indexes a class, for the classes of the layer's objects alone. Another class returns -1. The layer copies no object, so it calls no `dup_func` ("A program's own pointers" below). |
| A verify callback's `X509_STORE_CTX` | Lives for the verification of a chain | Lives for one call of the callback, and runs its class's callbacks for that call |
| `BIO_get_mem_ptr` | Gives the BIO's own `BUF_MEM`, which lives on under `BIO_NOCLOSE` | Gives a `BUF_MEM` that the call writes: it names the bytes the BIO holds at the call, and belongs to the BIO. The layer has no `BUF_MEM_` call. |
| A digest or an HMAC under `EVP_md5`, `EVP_sha1` or `EVP_sha224` | Computes it | `EVP_DigestInit_ex` and `HMAC_Init_ex` return 0 with `ERR_R_UNSUPPORTED`. chapulin has none of the three. |
| `EVP_MD_fetch` of `"SHA1"`, `"MD5"` or `"SHA224"` | Gives the digest of the default provider | Returns NULL with `ERR_R_UNSUPPORTED`. chapulin has none of the three (decision 300). |
| `EVP_MD_fetch` under a library context or a property query | Fetches under them | Returns NULL with `ERR_R_UNSUPPORTED`. The layer has no library context and no provider. |
| An HMAC under `EVP_sha512_256` | Computes it | `HMAC_Init_ex` returns 0 with `ERR_R_UNSUPPORTED`. chapulin's HMAC takes SHA-256, SHA-384 and SHA-512 alone. |
| A long HMAC message | Hashes each update as it comes | Keeps each update's bytes until `HMAC_Final`. chapulin computes an HMAC in one call. |
| `X509_get_signature_info` on an RSASSA-PSS certificate | Reads the digest in the algorithm's parameters | Returns 0. The layer reads no parameters, and chapulin's client takes no certificate that RSASSA-PSS signed. |
| The type of a string of a name | The ASN.1 type, with a type of its own for a tag it does not know | The tag byte the certificate has, which is OpenSSL's type for each string type |
| `X509_NAME_print_ex` and `ASN1_STRING_print_ex` | Print under each set of flags | Print a name under `XN_FLAG_RFC2253`, and under `XN_FLAG_ONELINE` with either separator of one line, with or without `XN_FLAG_SPC_EQ` and `ASN1_STRFLGS_ESC_MSB`. Print a string under `ASN1_STRFLGS_RFC2253` with or without `ASN1_STRFLGS_ESC_MSB`. Other flags return -1. |
| A name with an attribute type that has no name, under `XN_FLAG_RFC2253` | Writes the type as its arcs and the value in hexadecimal | Returns -1 and writes nothing. The layer names the 25 attribute types of `openssl/obj_mac.h`. |
| The same name on one line | Writes the first 79 characters of the type's arcs, and the value as text | Writes the arcs whole and the value as text. Returns -1 and writes nothing for arcs of 80 characters or more, and for a type that `OBJ_obj2txt` gives no text for. |
| `OBJ_obj2txt`, `i2t_ASN1_OBJECT` and `i2a_ASN1_OBJECT` of an identifier with an arc above 2^64 - 1 | Write the arc | Return -1. chapulin's reader gives arcs of 64 bits (decision 281). |
| `i2a_ASN1_OBJECT` of an identifier of more than 586 bytes, which `OBJ_obj2txt` gives no text for | Writes `<INVALID>` and the identifier's bytes | Returns -1 and writes nothing |
| `ASN1_STRING_to_UTF8` of a UTCTime or a GeneralizedTime | Converts it | Returns -1. The strings are the eight types chapulin's reader reads. |
| `X509_ALGOR` | Shows the struct's two members | Shows no struct. A program reads an algorithm with `X509_ALGOR_get0`. |
| `X509_ALGOR_get0` of parameters of a universal type other than NULL, OBJECT IDENTIFIER and SEQUENCE, such as an OCTET STRING | Gives the type's number and the value's content | Gives `V_ASN1_OTHER` and the value with its tag and its length, as both give a value of another class. chapulin's readers name those three types (decision 284). |
| The `flags` of an `ASN1_STRING` that lies inside its object, which a program of line 3 can read | Holds OpenSSL's own flag 0x80 | Holds no such flag. A BIT STRING's flags hold `ASN1_STRING_FLAG_BITS_LEFT` under both. |
| `PEM_write_bio_X509` to a BIO that takes a part of the text | Writes the text in pieces, up to the write that fails | Hands the BIO the whole text in one write |
| A value of a name that is no string, or whose bytes are no characters of its type | Writes the first in hexadecimal, and reads no certificate with the second | Returns -1 and writes nothing. chapulin's reader takes UTF-8 in its shortest form alone. |
| An otherName or an ediPartyName among a certificate's alternative names | Gives its value | Gives the entry with its kind and a NULL value. chapulin has no reader of those two. |
| `SSL_get0_verified_chain` | Ends with the root | Ends with the certificate the root signed. chapulin copies the certificates the peer sent, and the root is not among them. |
| `SSL_get_peer_cert_chain` | Every certificate the peer sent, and on a server all but the client's own | The certificates of the path chapulin verified, the peer's own first, on a server too. One that the peer sent after them is not there. |
| `X509_get_ext_d2i` for an extension other than the subjectAltName | Decodes it | Returns NULL with the extension's critical flag in `*crit` and an error queued, where the certificate has it |
| `OBJ_nid2sn` of a number the layer has no object for | The name | NULL, with an error queued. `openssl/obj_mac.h` holds the layer's 97. |
| `OBJ_txt2nid` of a name or numbers the layer has no object for | The number | `NID_undef` |
| `X509V3_EXT_print` of an extension other than subjectAltName, basicConstraints, keyUsage and extendedKeyUsage | Writes its text | Returns 0 with `ERR_R_UNSUPPORTED` queued for one OpenSSL writes, and treats one the layer has no row for as OpenSSL treats one it knows no printer for ("A certificate's extensions" below) |
| `X509V3_EXT_print` of a directoryName, an otherName or a registeredID, or of a purpose the layer has no name for | Writes them | Returns 0 with `ERR_R_UNSUPPORTED` queued, and writes nothing |
| `X509V3_EXT_print` of a value that is not DER, such as a keyUsage whose last bit is 0 | Writes what it reads | Returns 0 with `ERR_R_UNSUPPORTED` queued. chapulin's readers take DER alone. |
| A certificate whose list of extensions is not DER | Reads it | The layer holds no such certificate: loading one as a server's own fails |
| A PEM block with header lines, such as a key's under a password | Decrypts it with the password callback | Refuses it with `ERR_R_UNSUPPORTED`. The layer reads no block under a password ("PEM text" below). |
| White space inside a line of base64 | Skips it | Refuses the block with `PEM_R_BAD_BASE64_DECODE`. chapulin's `ch_base64_decode` takes no white space. |
| `PEM_read_bio_X509_AUX` of a `TRUSTED CERTIFICATE` block | Reads the certificate and its trust settings | Refuses it with `ERR_R_UNSUPPORTED`. The layer keeps no trust settings. |
| `PEM_X509_INFO_read_bio` of a `TRUSTED CERTIFICATE` block | Reads the certificate and its trust settings into an entry | Refuses the text with `ERR_R_UNSUPPORTED`. The layer keeps no trust settings. |
| `PEM_X509_INFO_read_bio` of a block whose label holds `PRIVATE KEY` | Reads the key into an entry, and decrypts it under a password | Refuses the text with `ERR_R_UNSUPPORTED`. The layer reads no key from a bundle ("Roots from memory" below). |
| `PEM_X509_INFO_read_bio` of a revocation list that chapulin's server does not apply | Reads it into an entry | Refuses the text with `ERR_R_ASN1_LIB`. The layer holds no list that a store cannot check a chain against. |
| A `PEM_X509_INFO_read_bio` into a program's stack that fails | Frees the entries the stack held, and leaves them in it | Frees the entries it added and takes them out. The stack holds what it held. |
| `PEM_read_bio_DHparams` and `PEM_read_DHparams` | Read a `DH PARAMETERS` or an `X9.42 DH PARAMETERS` block, and decode its numbers | Read a `DH PARAMETERS` block alone and keep nothing of it ("DH parameters" below) |
| `DH_check` | Tests the parameters | Returns 0: the layer calls no parameters good |
| `SSL_CTX_set1_groups_list` on a server | Since 3.5, the list's order is the server's preference, and `*`, `-`, `/` and `DEFAULT` mark key shares, removals, tuples and the default list | The list makes the server's set smaller and orders nothing ("Groups" below). The marks are refused. |
| `SSL_CTX_set1_groups_list` on a client | Offers the groups of the list | `SSL_connect` fails before it sends a byte. chapulin's client offers its own groups. |

## What the layer leaves out

A call the layer has no part of is not declared, so a program that makes it fails to compile.
`openssl/configuration.h` defines OpenSSL's `OPENSSL_NO_` macro for each family that is left
out whole: TLS 1.2 and older, DTLS, QUIC through this API, compression, engines, SRP, PSK
callbacks, DSA, OCSP stapling, CT, ECH and kernel TLS. It defines `OPENSSL_NO_MD5` too:
chapulin has no MD5, and a program that tests the macro, as curl does, takes MD5 from its
own code. `EVP_md5` is the one call of such a family that stays declared ("Digests and HMAC"
below). DH parameters have no such macro: a
server takes them and keeps nothing ("DH parameters" below). Early data has no such macro in
OpenSSL either: a client of the layer sends none, and its three calls say so ("Where the layer
differs from OpenSSL" above).

Three groups of calls need a call that chapulin's core does not have yet. Each is a decision
of its own, and a program that needs one of them cannot move to the layer today.

- **A server's choice of identity by callback.** `SSL_CTX_set_tlsext_servername_callback` and
  `SSL_CTX_set_client_hello_cb`. chapulin holds one identity for each kind of key, with no
  choice by name. The ALPN callback is there (decision 258).
- **A client's choice of identity by callback.** `SSL_CTX_set_client_cert_cb`. chapulin's
  client holds its identities before the handshake starts, and chooses one by the scheme
  that the server's request names (decision 257). A client of the layer presents the
  identity of its context or of its connection ("Client certificates" below).
- **A KeyUpdate that the program starts.** `SSL_key_update`. chapulin answers the peer's and
  updates an AES-GCM key at its limit, and it has no call that starts one.

Also not declared: the `SSL_CONF_` calls, the SSL filter BIO and the connect BIO
(`BIO_f_ssl`, `BIO_new_ssl_connect`), and the session callbacks of a cache,
`SSL_CTX_sess_set_get_cb` and `SSL_CTX_sess_set_remove_cb`. Nor is the callback that
verifies a chain in OpenSSL's place, `SSL_CTX_set_cert_verify_callback`, with
`SSL_set_retry_verify`, which pauses a handshake for it: chapulin verifies each chain
itself.

## The programs it is built toward

Camilo ruled on 2026-12-01 that the layer's targets are OpenSSL's own demo programs, and then
PostgreSQL, curl and Redpanda. The demo programs build with no edit and run today, and so do
PostgreSQL 18.6 and curl 8.23.0. Redpanda does not build against the layer yet. This section
states how far each one is.

`test/openssl-api-programs.sh` fetches each program at the commit `tools/toolchain.env` pins. It
counts the OpenSSL functions that the program's sources name, and how many of them the layer
has. The count is of names: no compiler read the sources, so a name under an `#ifdef` that a
build leaves out still counts. It counts the functions OpenSSL exports, so a macro such as
`SSL_CTX_set1_groups_list` does not count.

| Program part | Functions it names | The layer has | The layer lacks |
| --- | --- | --- | --- |
| PostgreSQL 18.6, the server's TLS | 81 | 81 | 0 |
| PostgreSQL 18.6, libpq's TLS | 70 | 63 | 7 |
| PostgreSQL 18.6, hashes, HMAC and random bytes | 21 | 21 | 0 |
| curl 8.23.0, the TLS backend | 243 | 179 | 64 |
| curl 8.23.0, hashes and NTLM | 13 | 8 | 5 |
| Redpanda 26.2.2, Seastar's TLS | 128 | 119 | 9 |
| Redpanda 26.2.2, Seastar's hashes | 11 | 11 | 0 |
| Redpanda 26.2.2, its own sources | 71 | 23 | 48 |

A compiler reads further than the count. On 2026-12-02 PostgreSQL 18.6 was configured with
`--with-ssl=openssl`, the layer's headers and the directory of its two archives, and built whole
with no edit. `test/openssl-api-postgres.sh` repeats the run at both lines, and the nightly runs
it. Its first runs found a hang: the layer read records ahead, and psql waited for a reply that
the layer held. The layer now reads one record at a time ("Input and output" below, decision
294).

- **`configure`** finds `CRYPTO_new_ex_data` in `libcrypto` and `SSL_new` in `libssl`, and
  then `SSL_CTX_set_ciphersuites`, `X509_get_signature_info`, `SSL_CTX_set_num_tickets` and
  `SSL_CTX_set_keylog_callback`. It does not find `SSL_CTX_set_cert_cb`, and PostgreSQL builds
  without it. The names that libpq lacks stand under an `#ifdef` that this build leaves out:
  `SSL_CTX_set_cert_cb` and the engine calls with the `SSL_use_PrivateKey` of their key. A build
  with `--enable-cassert` also calls `SSL_get_read_ahead`, which the layer has. The layer keeps
  the keylog callback without a call, so libpq's `sslkeylogfile` writes no line, and libpq
  prints no warning. The script requires configure to find these names, the build to pass with
  `-Werror`, no file to read a header of another OpenSSL, and no program to load a shared
  OpenSSL.
- **The server and psql** run over the layer, under the layer's P-256 test identity, with
  `cert` authentication and a map of each client's common name. The server's `ssl_groups` is
  `X25519MLKEM768`, so each connection runs the hybrid key exchange. psql with
  `sslmode=verify-full` and the layer's test root connects over TLS 1.3 with
  TLS_AES_256_GCM_SHA384, with an ECDSA P-256 and with an RSA client certificate.
  `pg_stat_ssl` gives each client's name and serial number, and `sslinfo` gives them too.
  `sslinfo`'s `ssl_extension_info()` gives each of the certificate's five extensions with
  OpenSSL's text ("A certificate's extensions" below). psql fails with a wrong host name, with a wrong root, and
  under `sslmode=require` with no root, which chapulin verifies all the same. With no client
  certificate it reads "connection requires a valid client certificate". With the key of
  another certificate it reads "could not load private key file". With a certificate that the
  server refuses, it reads the server's alert. A server whose `ssl_groups` is `MLKEM1024`
  refuses psql, because the layer's client does not offer ML-KEM-1024 ("Groups" below). So a
  server that read no list fails the script. The script repeats each of these. On
  2026-12-02 OpenSSL 3.6.5's `s_client -starttls postgres` verified the same server, and got
  X25519 under PostgreSQL's default `ssl_groups`. The script does not repeat that.
- **PostgreSQL's SSL suite**, `src/test/ssl`, runs with two edits of its tree.
  `001_ssltests.pl`'s block of keys under a password loads the same certificate's key with no
  password, because chapulin reads no key under a password. And each of the suite's 22 keys
  in PKCS #1 form is written again as PKCS #8 in its own form, 20 of them PEM and 2 DER: the
  form that chapulin reads (decision 184). On 2026-12-07 the script ran it at both lines,
  with the same results, after the layer set `CH_ANCHOR_RFC5280` on each root (decision 296)
  and read DER key files.

  | File | Tests | Pass |
  | --- | --- | --- |
  | `001_ssltests.pl` | 240 | 96 |
  | `002_scram.pl` | 22 | 8 |
  | `003_sslinfo.pl` | 5 | 3 |

  `003_sslinfo.pl` stops after its fifth test: its first connection fails, and the next query
  that it makes over the connection raises an error. `test/openssl_api_postgres_tests.txt`
  names each case that fails, with its cause, and the script reads each cause back in the
  case's message. Every other case must pass. The server starts under each of the suite's keys
  and loads its revocation lists ("Certificate revocation lists" below). No failure is a name
  that the layer lacks. Each has one of these causes:
  - **The suite's server certificates**, 76 cases. Six of the 14 are version 1 leaves, which
    chapulin refuses under every root (decision 296). The other eight are version 3 leaves
    that the server sends alone. Their issuer, server_ca, is in libpq's root file and is not
    self-signed, and chapulin takes no issuer from outside the peer's chain ("The store"
    below). So libpq reads "certificate verify failed" for each case. Each case of `cert`
    authentication fails there first, and some cases also name the server by an IP address,
    which chapulin does not match (docs/webpki.md). The script reads each of the suite's
    server certificates for one of the two causes. On 2026-12-07 a client of the layer
    connected to `openssl s_server` under `server-multiple-alt-names.crt`, a leaf with no
    keyUsage and no extendedKeyUsage, when the server sent server_ca after it. Under the leaf
    alone it read unknown_ca. The script does not repeat that.
  - **A refusal that a decision states**, 4 cases. `sslmode=require` with no root, which
    chapulin verifies all the same (decision 256). libpq's `sslcrldir`, a directory of
    revocation lists on a client (decision 262), in 2 cases. A ceiling of TLS 1.2.
  - **A key under a password**, 2 cases, which the layer does not read.
  - **A server with no root of its clients**, 1 case. The server's `ssl_ca_file` holds a leaf
    and no CA certificate, so the layer's `SSL_accept` refuses before it reads a byte, and
    psql reads "unexpected eof while reading". OpenSSL's server sends an alert there.

On 2026-12-05 curl 8.23.0 was configured with cmake and `-DCURL_USE_OPENSSL=ON`. Its
`OPENSSL_ROOT_DIR` held the layer's headers and its two archives, and its C flags held
`-DCH_OPENSSL_API=3`, and then `=4` in a second build. curl built whole at both lines with
no edit of its sources. The builds had no HTTP/2, HTTP/3, compression, IDN, PSL, LDAP, SSH
or GSS-API, each of which names a library of its own. `test/openssl-api-curl.sh` repeats the
run at both lines, and the nightly runs it.

- **The build.** libcurl, the curl tool and curl's test programs compile and link with no
  warning, and no file reads a header of another OpenSSL. `curl -V` prints `OpenSSL/3.0.0`
  at line 3 and `OpenSSL/4.0.0` at line 4. So each name of the table that the layer lacks
  stands in code that these builds leave out.
- **One edit, in curl's test tree.** `tests/libtest/lib758.c` names
  `SSL_CTX_set_cert_verify_callback` and `SSL_set_retry_verify`, which the layer does not
  declare ("What the layer leaves out" above). Its guard was changed to leave the program
  out under the layer, so test 758 checks nothing there.
- **A connection.** At line 3 curl prints `SSL connection using TLSv1.3 /
  TLS_AES_256_GCM_SHA384 / X25519 / id-ecPublicKey`, the line that it prints over OpenSSL
  3.0.13. At line 4 it prints the group as `x25519`, the name that OpenSSL 3.6.5 and 4.0.3
  give ("Groups" below). Then it prints the certificate's subject, dates, issuer and key,
  and `SSL certificate verified via OpenSSL.`
- **curl's suite**, `runtests.pl -a -n -j8`, ran at each line, with stunnel 5.72 on OpenSSL
  3.0.13 as the suite's TLS server. Of the 1,680 tests that ran, 1,624 passed at each line,
  and the same 56 failed. The same curl with the same options on OpenSSL 3.0.13 passed
  1,676. Its 4 failures, tests of curl's own documents and sources, fail over the layer too.
  So 52 tests fail over the layer alone. No failure is a name that the layer lacks. Each
  has one of these causes:
  - **A connection that no check can refuse**, 50 tests. 46 run curl with `-k`,
    `--insecure` or `--proxy-insecure`, and 4 test programs set `CURLOPT_SSL_VERIFYPEER`
    to 0. None loads a root. chapulin verifies all the same (decision 256), so each
    connection fails before it sends a byte.
  - **A revocation list on a client**, test 313. The layer refuses `--crlfile` (decision
    262), and curl ends with error 35 where the test expects 60.
  - **A ceiling of TLS 1.2**, test 2090. The layer refuses `--tls-max 1.2`. The test also
    reads the lines of `SSLKEYLOGFILE`, and the layer writes none.

  Three more tests failed in a first run, before the layer defined `OPENSSL_NO_MD5`:
  curl's unit tests of MD5 and of HMAC-MD5, and Digest authentication to a proxy (1601,
  1612 and 2824). curl took MD5 from `EVP_md5`, which refuses. It now runs its own MD5
  ("Digests and HMAC" below), and the three pass.
- **Among the tests that pass** are the suite's tests of what the layer does for curl:
  - a server verified under a CA bundle from a file (310) and from memory (678), and by
    the first and by the last of its alternative names (3000, 3001);
  - a public key pinned in DER, in PEM and by its SHA-256, each with the right pin and
    with a wrong one (2034, 2035, 2037, 2038, 2041, 2042);
  - a client's certificate from files (2088) and from memory (2095);
  - a session cache that connections share (3207);
  - five tests that expect a failure, each of which ends with the error that it expects
    (305, 311, 312, 404, 2118).

The script repeats that run at both lines. It fetches curl at the commit that
`tools/toolchain.env` pins, makes the one edit of `lib758.c`, and builds over a prefix of the
layer's headers and archives:

- **The build.** curl's own `CURL_WERROR` makes each warning an error. A compiler hides the
  warnings of a system header. So under gcc, the nightly's compiler, the build reads the
  layer's headers as plain headers, and a warning in one fails it too. Under clang it reads
  them as system headers, as a program reads OpenSSL's. curl turns on clang's
  `-Wcast-function-type-strict`, which refuses the casts of the layer's stack macros, and
  those of OpenSSL's `safestack.h` too. Each header of OpenSSL that curl names and the layer
  lacks is a stub that stops a compile. The script reads the headers that ninja recorded, and
  requires each OpenSSL header to be one of the prefix's.
- **The version.** `curl -V` must name `OpenSSL/3.0.0` or `OpenSSL/4.0.0`.
- **The suite.** It leaves out the tests of curl's own documents, which need man pages that
  the build does not make, so the 4 failures under OpenSSL 3.0.13 do not run. Of the 1,669
  tests that ran on 2026-12-06, 1,617 passed at each line and the same 52 failed.
  `test/openssl_api_curl_tests.txt` names the 18 tests above that must pass and the 52 that
  must fail, each with its cause. The script reads each cause back in the test's own file:
  `-k`, `--insecure` or `--proxy-insecure` in its command, `CURLOPT_SSL_VERIFYPEER` set to 0
  in its program, `--crlfile`, or `--tls-max 1.2`. Every other test that runs must pass. A
  test outside the list that fails runs once more alone, and fails the script if it fails
  again. A test of the list that passes fails the script too, so the list cannot go stale.

A name the layer lacks is the smaller part of the work. Each program also asks for something
that chapulin's core does not do, and no call of the layer can supply it:

- **The server's certificate.** libpq reads it after every handshake and fails the connection
  without one. It matches the host name itself, from the certificate's names. curl does the
  same, and Seastar reads the subject of a peer for Redpanda's principal. The core gives its
  caller the certificates now, and the layer the leaf ("The peer's certificate" below).
- **A handshake that verification does not end.** curl sets `SSL_VERIFY_NONE` on every
  connection and reads `SSL_get_verify_result` after the handshake. libpq installs a verify
  callback that returns its input. The layer takes both, and chapulin verifies all the same
  ("Verification" below). `curl -k` and libpq's `sslmode=require` ask for a server that no
  check can refuse. chapulin has no such client, so those connections fail where the chain or
  the name does not verify, or where the program loaded no root.
- **A server's choice at the ClientHello.** PostgreSQL's server registers an ALPN callback on
  every connection, and refuses a client whose list holds no `postgresql`. Seastar registers
  one too. The core's server now asks its caller to choose from the client's list (decision
  258), and the layer has `SSL_CTX_set_alpn_select_cb` over it.
- **Client certificates.** PostgreSQL's `cert` authentication and Redpanda's mutual TLS ask a
  client for a certificate. The core's server asks for one and verifies it (decision 257),
  and a server of the layer does so under `SSL_VERIFY_PEER` ("Client certificates" below).
  The core's client presents one too, and a client of the layer presents the identity that
  curl loads into its context or that libpq loads into its connection.
- **libcrypto.** Each program hashes, computes HMACs and draws random bytes through libcrypto,
  and curl and Redpanda parse keys and verify signatures with it. chapulin has SHA-2, SHA-3,
  HMAC, HKDF, PBKDF2, base 64 and three signature verifiers. It has no MD5, MD4, DES or
  AES-CBC, and SHA-1 for DNSSEC alone. The layer has the digests and the HMAC that PostgreSQL
  names ("Digests and HMAC" below). Seastar's WebSocket server hashes its handshake with
  SHA-1, so it fails each handshake over the layer (decision 300). PostgreSQL's MD5 passwords and its `md5()` function then
  fail as they do under OpenSSL's FIPS provider. curl tests `OPENSSL_NO_MD5`, which the layer
  defines, and runs its own MD5.

The order of work follows the table: PostgreSQL's server, then libpq, then curl, then Redpanda.
PostgreSQL's server needs the fewest names and no certificate of a peer.

Camilo ruled on these on 2026-12-01, and decision 256 holds each ruling. The core gives its
caller the verified chain's DER and readers of a certificate's fields. The core's server
reports the client's ALPN list and takes its caller's choice. The core gets mutual TLS, as
[issue 226](https://github.com/c4milo/chapulin/issues/226) decides it. The core gets no client
that does not verify. The ALPN choice is built (decision 258), and so are the chain's DER and
the field readers (decision 259). Mutual TLS has its server half, in a `TRUST=webpki` object
(decision 257), and the layer's server calls over it, with a check of the client's chain
against revocation lists (decision 262). Its client half is built in the core, and so are
the layer's client calls over it ("A client that presents a certificate" below).

## Memory

chapulin's object allocates nothing, and that does not change. OpenSSL's API hands out objects,
so the layer allocates them, through the three calls that `CRYPTO_set_mem_functions` names. The
C library's `malloc`, `realloc` and `free` are the default. A program that allows no heap names
calls over a pool of its own, with the call OpenSSL gave it for that.

Measured with a counting allocator on x86-64 Linux, for one connection under the test identity.
A block that `realloc` grows counts once, at its last size:

| Object | Allocations | Bytes |
| --- | --- | --- |
| `SSL_CTX_new` | 3 | 3,400: 3,224 for the context, 152 for its store and 24 for its list of CA names |
| A root file | 13 | 3,298: 541 for its DER and 224 for its four arrays of anchors. The call frees 697 for the file, 56 for the decoded anchors and 1,780 for an `X509` of the certificate, as OpenSSL's loader reads one |
| A chain file of one P-256 certificate | 9 | 7,302: 746 for the file, which the call frees, 561 for its DER, 4,080 for the list of its certificates, and 1,915 for the server's own certificate with its extensions, its two names, its serial number and the stack of its extensions |
| Its key file | 1 | 242: the file, which the call frees |
| `SSL_new` | 1 | 42,710: 8,864 for the session, 17,408 for its input and 16,438 for its output |
| The handshake | 1, freed when the handshake ends | 16,645 |
| A client's buffer for the server's certificates | 1, freed when the handshake ends | 16,645 |
| The server's certificates, for one of 510 bytes | 9 | 2,003: 32 for the list, 56 for the stack `SSL_get_peer_cert_chain` gives, 1,536 for the certificate with its fields and its extensions, 99 and 172 for its two names, 20 for its serial number, and 88 for the stack of its extensions |
| `SSL_get1_peer_certificate` | 0 | 0 |
| `SSL_read`, `SSL_write`, `SSL_shutdown` | 0 | 0 |
| A read that receives a ticket | 1 | 480: the ticket's session |
| `SSL_get1_session` | 0 | 0 |
| `i2d_SSL_SESSION` into a buffer it allocates | 1 | 756, for a ticket and a certificate of 510 bytes |
| `d2i_SSL_SESSION` | 10 | 2,483: 480 for the session and 2,003 for its certificate, as in the row of the server's certificates |
| The first `CRYPTO_set_ex_data` of an object | 1 | 256: the object's 32 pointers |

chapulin's read hands the layer each ticket and allocates nothing. The `SSL` keeps the ticket in
its own block, and makes the ticket's session once chapulin's call returned. A server's output grows with its certificate chain, since chapulin pushes a whole flight
in one call.

`SSL_free` wipes the session's keys through `ch_tcp_close`, and the ticket. It wipes the two
buffers, which hold the plaintext of the last records, under `SSL_OP_CLEANSE_PLAINTEXT`, as
OpenSSL does.

The error queue allocates nothing. Each thread's queue is 4,496 bytes of thread-local storage: 16
codes, each with its own copy of the text that `ERR_print_errors_fp` writes after it. For a file
that a call could not open, that text is the path. So a program may free or reuse the path before
it prints the queue, as it may with OpenSSL. The queue keeps the first 255 bytes of a longer path
([INV-96](invariants.md), [decision 342](decisions.md)).

## Input and output

chapulin does no input or output. Every byte enters or leaves the layer through a BIO.

- `SSL_set_fd` makes a socket BIO over the program's descriptor. It reads with `read` and writes
  with `write`, as OpenSSL's does.
- `BIO_s_mem` and `BIO_new_bio_pair` hold bytes in memory, for a program that moves them itself.
- `BIO_s_file` with `BIO_read_filename` opens a file to read, as curl reads a bundle of
  certificates. The layer's file BIO reads alone, so `BIO_C_SET_FILENAME` refuses a mode that
  writes.
- `BIO_meth_new` makes a kind of the program's own, which is how a program puts its event loop
  under an `SSL`.
- `BIO_new_accept`, `BIO_lookup_ex`, `BIO_socket` and `BIO_connect` open sockets for a program
  that asks the BIO calls to.

A read copies the plaintext once: chapulin opens each record where the layer read it, and
`SSL_read` copies the bytes to the program's buffer. A write copies once too: `SSL_write` copies
the program's bytes into the layer's buffer, behind space for a record header, and chapulin seals
them there.

A connection reads one record at a time, as OpenSSL does by default. It reads the record's
5-byte header from the BIO, asks chapulin's `ch_tcp_record_len` for the record's length, and
reads the rest of the record (decision 294). So a record that the layer has not opened stays in
the BIO. libpq and curl rely on that: when `SSL_pending` is 0, they wait for the socket, and the
socket shows each record that the program has not read. With `SSL_CTX_set_read_ahead` set
before `SSL_new`, the connection reads what the BIO gives, as far as its buffer of 17 KiB, and
`SSL_has_pending` tells a program what it holds.

## The CPU

chapulin probes no CPU. A session runs its fast paths only where its caller states what the CPU
has and how its instructions run. A program written against OpenSSL makes no such statement, so
the layer makes it, by the rule the owner gave stdx on 2026-11-26 (`openssl/cpu_statement.h`):

- On x86-64 it states the instructions the CPU and the system report, and constant-time AES and
  multiply on every core. Those instructions are on Intel's list of instructions whose time does
  not depend on their data, and no program can read DOITM.
- On arm64 with FEAT_DIT it states every constant-time bit the CPU has instructions for. Each
  call of the layer that runs chapulin's code sets PSTATE.DIT on its thread first, and puts the
  thread's earlier value back when it returns.
- On arm64 without FEAT_DIT it states no timing, and a session runs ChaCha20 on the portable
  multiply.

On x86-64 the layer reads CPUID and XCR0 itself. The compiler's `__builtin_cpu_supports` needs a
name that libgcc defines and Zig's runtime library does not (decision 365).

## Random bytes and the clock

Each session draws its random bytes from the operating system, through `getentropy`. The program
stops if the system gives none. `RAND_bytes` draws from the same source. The clock is `time`:
a client judges certificate dates at the second its handshake starts.

## Verification

chapulin judges the server's chain and name, and reports a refusal as one result and one alert.
`SSL_get_verify_result` gives the nearest of OpenSSL's verdicts. A client answers a failure
until its handshake has verified the server, and `X509_V_OK` after. A server answers
`X509_V_OK`, and the verdict of the table after chapulin refused its client's chain.

| chapulin's alert | The verdict |
| --- | --- |
| unknown_ca | `X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY` |
| certificate_expired, also for a certificate that is not valid yet | `X509_V_ERR_CERT_HAS_EXPIRED` |
| bad_certificate, also for a name the certificate does not carry | `X509_V_ERR_CERT_REJECTED` |
| unsupported_certificate, certificate_revoked | `X509_V_ERR_CERT_REJECTED` |
| a failure with none of these | `X509_V_ERR_UNSPECIFIED` |

Two verdicts come from the layer's own refusals, before the handshake: a context with no root
gives `X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY`, and a client with no host name gives
`X509_V_ERR_INVALID_CALL`.

A program reads `X509_V_OK` or not. The other numbers serve its log line.

The verify mode changes no verdict. chapulin verifies the chain and the name in every client
handshake, under `SSL_VERIFY_NONE` too. So a program that sets `SSL_VERIFY_NONE` to reach a
server whose chain does not verify gets a failed handshake, and a client with no root or no
name still fails before it sends a byte.

A client's verify callback gets chapulin's verdict, in one call for one handshake. The
callback is the `SSL`'s, or else its store's ("A store's objects, callback and parameters"
below):

- For a server that chapulin verified, `preverify_ok` is 1 and the error is `X509_V_OK`. The
  call comes after the client's Finished is sent. A callback that answers 0 fails the
  connection: the client sends the fatal alert certificate_unknown, and the handshake call
  returns -1 with `SSL_R_CERTIFICATE_VERIFY_FAILED`. `SSL_get_verify_result` then gives the
  error that the callback set, or `X509_V_ERR_UNSPECIFIED`.
- For a server that chapulin refused, `preverify_ok` is 0 and the error is the verdict of the
  table above. The session is dead before the call, so the answer changes nothing. Under
  OpenSSL an answer of 1 there accepts the certificate.

The `X509_STORE_CTX` holds the error and one certificate. `X509_STORE_CTX_get_error` and
`X509_STORE_CTX_set_error` read and write the error. `X509_STORE_CTX_get_current_cert` gives
the peer's own certificate for a peer that chapulin verified, and NULL for one it refused:
chapulin hands its caller no certificate of a chain it did not verify.
`X509_STORE_CTX_get_error_depth` gives 0, because chapulin reports no place in the chain.
`X509_STORE_CTX_get0_store` gives the store of the connection ("A store's objects, callback and
parameters" below). A callback that reads a chain fails to compile. A server's callback gets the
verdict on its client's certificate the same way ("Client certificates" below).

Each root keeps its certificate, so chapulin checks a root's dates, its profile and its
`pathLenConstraint` as OpenSSL does. A root renewed under its own Name and key is a second
root: the store keeps a root once for each Name, key and certificate, so the renewed copy is
there beside an expired one, and a chain under it verifies.

Each root of a client's store holds the chains under it to RFC 5280's rules. chapulin's own
API holds a chain to the web profile instead, unless the anchor that ends it sets
`CH_ANCHOR_RFC5280` (decision 296, [webpki.md](webpki.md), "Under an anchor that holds
`CH_ANCHOR_RFC5280`"). The layer sets that bit on each root, whatever loader read it, because
OpenSSL holds every root to one rule. So the chain of a private CA connects as under OpenSSL:

- An issuer, and a root's own certificate, holds a basicConstraints with cA set, critical or
  not. A keyUsage is optional, and one that is present asserts keyCertSign.
- The server's leaf is version 3. A keyUsage, an extendedKeyUsage and a subjectAltName are
  each optional. A keyUsage that is present asserts digitalSignature, and an extendedKeyUsage
  that is present lists id-kp-serverAuth.
- A leaf with no subjectAltName matches the host name by its subject's commonName, under the
  rules of a DNS name and its wildcard. A subject with two commonNames, or none, matches no
  name.

A version 1 leaf and a leaf that asserts CA stay refused, where OpenSSL takes them. The roots
of a server's clients take no bit, so a client's chain keeps chapulin's profile ("Client
certificates" below). `test/openssl-api-fixtures.sh private` writes a chain as PostgreSQL's
guide makes one: a root with no keyUsage and a leaf with key identifiers alone. The layer's
client takes it for the leaf's commonName and refuses it for another name, and
`test/openssl-api.sh` requires `openssl verify` to give the same two verdicts.

`SSL_CTX_set_default_verify_paths` reads the file `SSL_CERT_FILE` names and the directory
`SSL_CERT_DIR` names. With neither, it reads the first of these that exists:
`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`,
`/etc/ssl/ca-bundle.pem`, `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`,
`/etc/ssl/cert.pem` and `/usr/local/share/certs/ca-root-nss.crt`. Where it adds no root, it
returns 0, and OpenSSL 3.6.5's returns 1 ("Where the layer differs from OpenSSL" above).
libpq's `sslrootcert=system` then reads "could not load system root certificate paths".

A directory, from `SSL_CERT_DIR`, `SSL_CTX_load_verify_locations` or
`X509_STORE_load_locations`, gives the files that `openssl rehash` names: 8 lowercase
hexadecimal digits, a period and a decimal number, with the letter `r` before the number for a
file of revocation lists. The layer reads no other file of the directory, so a key or a chain
that sits beside the roots adds no root. It does not compute the hash of a subject: a file
whose name has the form is read, and each certificate in it becomes a root (decision 304).

## The store

A context reads its roots and its revocation lists from an `X509_STORE`. A program can make
one with `X509_STORE_new` and give it to several contexts, as curl does to read a bundle once.

```c
X509_STORE *store = X509_STORE_new();
X509_STORE_load_file(store, "ca-bundle.crt");
SSL_CTX_set1_cert_store(first, store);
SSL_CTX_set1_cert_store(second, store);
X509_STORE_free(store);
```

- **References.** A context holds a reference to its store, and so does each session that
  started on it. `SSL_CTX_set_cert_store` takes the program's reference, and
  `SSL_CTX_set1_cert_store` takes one of its own. The context frees the store it held
  before. A context whose store is NULL holds no root: its loads return 0, and its client
  refuses.
- **When a session takes the store.** A session takes its context's store at its first
  handshake call, and not at `SSL_new`. From then on the store takes no more roots and no
  more lists, through any context that holds it, because the session points into both. The
  loads return 0 with `ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED`. OpenSSL takes them.
- **A client with no root waits one call.** curl loads its roots after its first
  `SSL_connect` call, or in the BIO callback that call makes. So a client whose store holds
  no root that ends a path returns -1 from its first handshake call, with
  `SSL_ERROR_WANT_WRITE`. It sends no byte and queues no error. The next call starts the
  handshake, or fails before it sends a byte when there is still no root.
- **Which roots end a path.** With `X509_V_FLAG_PARTIAL_CHAIN`, each root ends a path, as in
  OpenSSL. Without it, a root ends a path only where OpenSSL calls it self-signed
  (decision 263). The layer reads each root with chapulin's readers and compares the fields:
  - its issuer and its subject are equal byte for byte;
  - an authorityKeyIdentifier's keyIdentifier equals the subjectKeyIdentifier, where both
    are present;
  - an authorityKeyIdentifier's serial number equals the root's, and the first
    directoryName of its issuer equals the root's issuer, where each is present;
  - its signature algorithm names the type of its key, or names RSASSA-PSS beside an RSA
    key;
  - it carries no extension twice, each extension's value decodes, and as a proxy
    certificate it is no CA and names no alternative name. OpenSSL marks any other
    certificate invalid, and takes it as no issuer (decision 267).

  OpenSSL compares names in a canonical form, so the layer finds fewer roots self-signed,
  never more.
- **`X509_V_FLAG_TRUSTED_FIRST`** is taken and changes nothing. chapulin's walk reads the
  roots before the next certificate of the chain, under either flag (docs/webpki.md, step
  6a).
- **A certificate of the store that is not self-signed.** OpenSSL can put one on the path
  between the peer's chain and a self-signed root of the store. chapulin takes no issuer from
  outside the peer's chain, so without `X509_V_FLAG_PARTIAL_CHAIN` such a certificate is on
  no path. A peer that sends its intermediates connects.
- **The file lookup.** `X509_STORE_add_lookup` gives a store's one lookup for
  `X509_LOOKUP_file()`, the one method a program can name, and refuses NULL.
  `X509_load_crl_file` adds the lists of a PEM file to the store and returns how many it added.
  It refuses a DER file.
- **A root that OpenSSL takes as no issuer.** OpenSSL takes no certificate as an issuer
  that repeats an extension, or whose key identifiers do not decode, under either flag.
  chapulin's walk refuses each such certificate: the leaf, an intermediate, and a root of
  the store (docs/webpki.md, "The chain walk"). So under `X509_V_FLAG_PARTIAL_CHAIN` the
  client fails with `X509_V_ERR_CERT_REJECTED`, where OpenSSL reports
  `X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY`.

The checks: `test/openssl_api_store_tests.h` holds the store's references, its loads, its
lookup, its flags and the one wait, and runs a client under each root of
`test/openssl_api_fixtures/store_*_root.pem` with each flag. `test/openssl-api.sh` holds
`openssl verify` to that file's table of roots, with and without `-partial_chain`.

## A store's objects, callback and parameters

Seastar treats a store as OpenSSL's own code does. It reads the roots of a store, sets a verify
callback on the store, gives the store its flags through an `X509_VERIFY_PARAM`, and reads a
revocation list from DER (decision 298).

```c
X509_VERIFY_PARAM *param = X509_VERIFY_PARAM_new();
X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL);
X509_STORE_set1_param(store, param);
X509_VERIFY_PARAM_free(param);
X509_STORE_set_verify_cb(store, verify_callback);
```

- **The objects.** `X509_STORE_get0_objects` gives a stack that belongs to the store. It holds
  an `X509_OBJECT` of type `X509_LU_X509` for each root, and one of type `X509_LU_CRL` for each
  list. The store keeps its roots and its lists as DER for chapulin, so the call makes the
  objects when a program first asks. The first call puts the roots first and the lists after
  them, and each later call adds the roots and then the lists that the store took since.
  `X509_OBJECT_get0_X509` and `X509_OBJECT_get0_X509_CRL` give NULL for NULL and for the
  other type, as in OpenSSL. The certificate and the list belong to the store.
- **One thread at a time.** OpenSSL says that a program must not read the objects of a store
  that threads share. The layer's call writes to the store, so call it from one thread at a
  time. OpenSSL 4 marks the call deprecated, and so does the layer's line 4.
- **Memory.** The first call returns NULL, with `ERR_R_MALLOC_FAILURE` queued, when it cannot
  make the stack. A later failure gives the stack as far as the call got, with the error
  queued, and the next call goes on from there.
- **The store's callback.** `X509_STORE_set_verify_cb` sets a callback that a connection runs
  when its `SSL` holds none, as OpenSSL does. An `SSL` takes its context's callback at
  `SSL_new`, and `SSL_set_verify` sets its own. The store's callback gets what an `SSL`'s
  gets ("Verification" above), and a NULL callback removes it. `X509_STORE_CTX_get0_store`
  gives the store of the connection, where a program keeps its own pointers ("A program's own
  pointers" below).
- **The parameters.** `X509_VERIFY_PARAM_set_flags` takes the flags that
  `X509_STORE_set_flags` takes ("The store" above), and `X509_STORE_set1_param` sets them on a
  store. A NULL `X509_VERIFY_PARAM` sets nothing and returns 1, as in OpenSSL. Another flag
  returns 0 with `ERR_R_UNSUPPORTED`, and marks the parameters refused. `X509_STORE_set1_param`
  with refused parameters returns 0, and each connection that reads the store then fails
  before it sends a byte, with `SSL_R_INVALID_CONFIG`. A program may read neither result, so
  the refusal stays with the parameters and then with the store.
- **A list from DER.** `d2i_X509_CRL_bio` reads one list, as `d2i_X509_bio` reads one
  certificate: the rest of the BIO, 16 MiB at most, and no byte after the list. chapulin must
  take the list ("Certificate revocation lists" below). The call replaces the list that its
  second argument points at, and leaves it for a NULL return.

The checks: `test/openssl_api_store_objects_tests.h` holds the objects of an empty store, of a
store with a root and a list, and of a store that a session started on. It runs a client
under a store's callback, under an `SSL`'s callback beside it, and with no callback. It holds
the flags of parameters, their refusal, and lists that `d2i_X509_CRL_bio` takes and refuses.
`test/openssl_api_fixtures/crl_list.der` is `crl_list.pem` in DER. 12 mutants of decision 298
hold each check.

## Whether one certificate issued another

`X509_check_issued(issuer, subject)` answers `X509_V_OK` where `issuer` may have issued
`subject`, and otherwise names the first check that failed. curl calls it for the certificate
of `CURLOPT_ISSUERCERT`, and to find the leaf's issuer for OCSP stapling.

```c
if (X509_check_issued(issuer, server_cert) != X509_V_OK) {
    /* the server's certificate is not the issuer's */
}
```

The call applies OpenSSL's checks in OpenSSL's order (decision 267), over chapulin's readers:

1. The issuer's subject is the subject's issuer, byte for byte, or the call answers
   `X509_V_ERR_SUBJECT_ISSUER_MISMATCH`.
2. Neither certificate is one that OpenSSL marks invalid, or the call answers
   `X509_V_ERR_UNSPECIFIED`. Such a certificate carries an extension twice, carries a value
   that does not decode, or is a proxy certificate that is a CA or names an alternative name.
3. The subject's authorityKeyIdentifier names the issuer's key identifier, serial number and
   issuer where it holds each, or the call answers `X509_V_ERR_AKID_SKID_MISMATCH` or
   `X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH`.
4. The issuer's key decodes and the subject's signature algorithm names its type, or the call
   answers `X509_V_ERR_NO_ISSUER_PUBLIC_KEY`, `X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM` or
   `X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH`.
5. An issuer with a keyUsage sets keyCertSign, or digitalSignature for a proxy certificate, or
   the call answers `X509_V_ERR_KEYUSAGE_NO_CERTSIGN` or
   `X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE`.

At line 4, two certificates of one issuer and one serial number are one certificate, as in
OpenSSL 4. Between steps 2 and 3 the call then answers `X509_V_OK` where the certificate is
self-signed, and `X509_V_ERR_CERT_SIGNATURE_FAILURE` otherwise. Step 5 still runs.

The call verifies no signature, as OpenSSL's does not. It refuses some pairs that OpenSSL takes:
it compares names byte for byte, holds each extension's value to its RFC, and takes no key that
chapulin does not compute with, such as one on secp256k1.

The checks: `test/openssl_api_issued_tests.h` holds 46 pairs to their verdicts at each line,
and `test/openssl-api-fixtures.sh issued` writes the certificates.

## The peer's certificate

A client reads the certificate of its server once the handshake is complete, and a server
with `SSL_VERIFY_PEER` the certificate that its client presented.
`SSL_get0_peer_certificate` gives the `SSL`'s own reference, and `SSL_get1_peer_certificate`
one more, which `X509_free` gives up. The object is a copy of the leaf in DER, as the peer
sent it. `i2d_X509` gives the bytes and `X509_digest` their hash, under SHA-256, SHA-384 or
SHA-512.

- **What it is.** The leaf of the chain that chapulin verified. chapulin copies the
  certificates of the path it verified to a buffer the layer gives it, and reports them only once
  the session is connected (decision 259, INV-84). The layer copies them when the handshake
  completes. It reads no byte of a certificate itself.
- **A resumed connection** read no certificate. It reports the one of the handshake that gave
  the ticket, where the program made its `SSL_SESSION` after that handshake completed, as OpenSSL
  reports the session's.
- **No certificate.** Each call returns NULL for a server that asked for none or whose client
  presented none, for a connection that is not complete, and for one that failed.
- **A failed allocation** of the copy fails the handshake with internal_error. OpenSSL fails a
  handshake the same way.
- **A certificate that OpenSSL's decoder refuses.** chapulin's walk takes a few certificates
  that OpenSSL's `d2i_X509` refuses, such as a name that holds a VisibleString or a key whose
  BIT STRING counts unused bits. The layer reads each certificate with chapulin's readers
  (decision 259) and refuses such a certificate, as OpenSSL does. The connection ends with the
  alert that OpenSSL 3.6.5 sends: bad_certificate from a client and decode_error from a server.
  The queued error is `ERR_R_UNSUPPORTED`. chapulin has sent its Finished by then, and OpenSSL
  sends the alert before its Finished. The program reads and writes no byte on the connection.
  `PEM_read_bio_X509` refuses such a certificate too, and a store takes none of a file of roots
  that holds one, as OpenSSL's loader takes none.

## The type of the peer's signature

curl prints the type of key that signed the peer's CertificateVerify, beside the group of the
connection. `SSL_get_peer_signature_type_nid` writes it once the handshake is complete.

- **Two types.** `EVP_PKEY_EC` for an ECDSA signature under P-256 or P-384, and
  `EVP_PKEY_RSA_PSS` for an RSA-PSS signature, as OpenSSL 3.6.5 and 4.0.3 give them.
  chapulin reports the scheme of the signature that it verified (decision 282), and the layer
  gives OpenSSL's number for that scheme. `OBJ_nid2sn` gives the names that curl prints,
  `id-ecPublicKey` and `RSASSA-PSS`.
- **No signature, no type.** The call returns 0, writes nothing and queues no error where
  the peer signed nothing. That is before the handshake is complete, after one that failed,
  in a session that a ticket resumed, and on a server whose client presented no certificate.
  OpenSSL answers the same in each case.

The checks: `test/openssl_api_peer_signature_tests.h` reads the type on a client and on a
server, for an ECDSA P-256 and an RSA key, and each case of no signature.
`test/openssl-api.sh` runs `openssl s_client` with an ECDSA P-384 and with an RSA certificate
against a server of the layer, which prints the type of each client's signature.

## Client certificates

A server with `SSL_VERIFY_PEER` asks its client for a certificate. chapulin's server makes
the request and verifies the answer (decision 257, [server.md](server.md), "Client
certificates"). The layer gives it the mode and the context's roots.

```c
SSL_CTX_load_verify_locations(ctx, "clients-ca.pem", NULL);
SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
/* after SSL_accept */
X509 *client = SSL_get1_peer_certificate(ssl);
```

- **The roots** are the ones `SSL_CTX_load_verify_locations` and its three siblings loaded. A
  client's chain must end at one of them. A server that asks with no root fails `SSL_accept`
  before it reads a byte.
- **The mode.** With `SSL_VERIFY_FAIL_IF_NO_PEER_CERT` a client that presents no certificate
  fails the handshake: the server sends certificate_required, and the error is
  `SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE`. Without it that client connects, and
  `SSL_get0_peer_certificate` gives NULL. `SSL_VERIFY_CLIENT_ONCE` changes nothing, because
  TLS 1.3 has no second handshake. `SSL_VERIFY_POST_HANDSHAKE` fails `SSL_accept`.
- **What a certificate must hold.** chapulin's profile for a client's leaf: keyUsage with
  digitalSignature, extendedKeyUsage with clientAuth, a key of P-256, P-384 or RSA, and dates
  that hold now. OpenSSL takes a certificate with neither extension, and many private CAs
  issue one. chapulin refuses it with unsupported_certificate. A CA configuration needs
  `keyUsage = critical, digitalSignature` and `extendedKeyUsage = clientAuth`. The roots of
  a server's clients take no `CH_ANCHOR_RFC5280`, so these rules hold under every root
  (decision 296).
- **The callback** gets one verdict in one call, as a client's does. For a client that
  chapulin verified, `preverify_ok` is 1 and `X509_STORE_CTX_get_current_cert` gives the
  client's certificate. For one that chapulin refused, `preverify_ok` is 0, the error is the
  verdict of the table in "Verification", and the certificate is NULL. PostgreSQL's callback
  logs that error and reads the certificate only where there is one. For a client that
  presented no certificate the callback is not called.
- **The list of CA names.** A new context holds a list of no name.
  `SSL_load_client_CA_file` gives the subject of each certificate of a bundle, and
  `SSL_CTX_set_client_CA_list` takes the list. `SSL_CTX_add_client_CA` adds a copy of a
  certificate's subject behind the last name, a name that the list holds already too, and
  the program keeps its certificate. `SSL_CTX_get_client_CA_list` gives the context's list,
  which the program does not free. OpenSSL sends those names in its request. chapulin's
  request names no CA, so the layer keeps the list and sends none.
- **Tickets.** A server issues no ticket to a client that presented a certificate, and with
  `SSL_VERIFY_FAIL_IF_NO_PEER_CERT` it resumes none. So each connection of such a client
  verifies the certificate anew, an expiry date included. OpenSSL resumes a session with the
  client's certificate in it and runs no new check.
- **A client of the layer** presents a certificate ("A client that presents a certificate"
  below).

### A client that presents a certificate

A client presents the identity of its context, which curl loads, or an identity of the
connection, which libpq loads. chapulin's client holds an ECDSA P-256 slot and an RSA-PSS
slot, and signs with the one whose scheme the server's request names (decision 257). The
layer fills the slots from the identities that the loaders hold.

```c
SSL_CTX_use_certificate_chain_file(ctx, "client.crt");
SSL_CTX_use_PrivateKey_file(ctx, "client.key", SSL_FILETYPE_PEM);
```

- **The kinds of key.** One ECDSA P-256 identity and one RSA identity, with the loaders of a
  server's identities. A context that holds an ML-DSA-87 identity fails `SSL_connect` before
  it sends a byte, with `SSL_R_INVALID_CONFIG`. OpenSSL presents that identity.
- **A key for one connection.** libpq loads the chain into the context, calls `SSL_new`,
  and then loads the key with `SSL_use_PrivateKey_file`, as PEM and, where that fails, as
  DER. The connection then holds an
  identity of its own: a copy of the context's chain, and that key. The context and its
  other connections hold no key. The call needs a chain that the context loaded with no
  key, and a handshake that has not started. Without the chain it returns 0 with
  `SSL_R_NO_CERTIFICATE_ASSIGNED`, and after the start with
  `ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED`. A key that is not the chain's leaves the connection as
  it was. `SSL_check_private_key` and `SSL_get_certificate` answer for the connection's
  identity.
- **A server that does not ask** gets no certificate. A client with a chain and no key
  answers a request with an empty Certificate (RFC 9846 §4.5.1), as OpenSSL's does, and a
  server that requires a certificate then ends the handshake with certificate_required.
- **The flight.** chapulin writes the client's last flight in records of at most 512 bytes
  of plaintext, and hands each one to the layer, which queues it on the connection's
  output. That output holds the flight of the context's longest chain.

The checks: `test/openssl_api_client_auth_tests.h` holds a server's settings, the request and
the ticket rules in one process, and `test/openssl_api_client_certificate_tests.h` holds a
client's identities. `test/openssl-api.sh` runs `test/openssl_api_client_auth_server.c`
against `openssl s_client` with a certificate, with none, and with one that names no purpose.
It runs `test/openssl_api_client_certificate_client.c` against `openssl s_server`, which
requires a certificate: with the ECDSA and the RSA identity of its context, with a key of
the connection, and with no key.

## Certificate revocation lists

A server that asks its client for a certificate checks the client's chain against the CRLs
its store holds, when the program sets `X509_V_FLAG_CRL_CHECK` (decision 262, INV-88).
PostgreSQL's server does this for `ssl_crl_file` and `ssl_crl_dir`.

```c
X509_STORE *store = SSL_CTX_get_cert_store(ctx);
X509_STORE_load_locations(store, "clients-ca.crl", NULL);
X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL);
```

- **Loading.** `X509_STORE_load_locations` and `SSL_CTX_load_verify_locations` take a file
  of `X509 CRL` blocks, or a directory of such files, through `ch_crls_from_pem`. A file
  that holds certificates and CRLs in one is refused: chapulin reads a file of one kind of
  block. Put the roots and the lists in two files, or read the text into memory and add each
  entry ("Roots from memory" below). `X509_load_crl_file` reads a file of
  lists through the store's file lookup, as curl reads `CURLOPT_CRLFILE`. `d2i_X509_CRL_bio`
  reads one list from DER, as Seastar reads one from memory ("A store's objects, callback and
  parameters" below). A store that a
  session started on takes no more lists, as it takes no more roots ("The store" above).
- **The scope.** `X509_V_FLAG_CRL_CHECK` checks the client's leaf, and
  `X509_V_FLAG_CRL_CHECK_ALL` beside it checks each certificate of the path below the
  anchor. `X509_V_FLAG_CRL_CHECK_ALL` alone checks nothing, as in OpenSSL.
- **The lists chapulin uses.** The complete CRLs of one CA, with a nextUpdate, and with no
  critical extension or critical entry extension. So a delta CRL, a CRL with an issuing
  distribution point and an indirect CRL are refused when they load. Each checked
  certificate needs a CRL of its issuer, signed by its issuer's key, whose dates hold now.
- **The verdict.** A certificate that a list names ends the handshake with
  certificate_revoked, and `SSL_get_verify_result` gives `X509_V_ERR_CERT_REVOKED`. A
  certificate that no list covers ends it with certificate_unknown, and the result is
  `X509_V_ERR_UNABLE_TO_GET_CRL`. A server that sets the flag with no list fails
  `SSL_accept` before it reads a byte, with that same result.
- **A client** checks no list: chapulin's client reads no CRL (docs/webpki.md, "What the
  mode does not check"). A client whose store sets `X509_V_FLAG_CRL_CHECK` fails before it
  sends a byte, with `ERR_R_UNSUPPORTED`.

The checks: `test/openssl_api_crl_tests.h` holds the store, the flags and the refusals, and
`test/openssl-api.sh` runs the server of "Client certificates" with a list against
`openssl s_client` with a certificate that the list names, one that it does not, and one
that no list covers.

## A certificate's names

`X509_get_subject_name` and `X509_get_issuer_name` give a certificate's two names. A name is a
list of entries in the certificate's order, and each entry is one attribute: an object
identifier and a string. chapulin's readers find each field (`x509_fields.h`, decision 259),
and the layer copies the places they give. It reads no byte of a certificate itself.

- **A string is the certificate's bytes.** `ASN1_STRING_get0_data` gives them with no
  conversion, and `ASN1_STRING_type` the tag they came under: 12 for a UTF8String, 19 for a
  PrintableString. A value may hold a byte of 0. So a program reads a name that a decision
  rests on with its length, as libpq does.
- **A byte of 0 follows three kinds of string**, as OpenSSL ends each `ASN1_STRING`: the value
  of a name's attribute, the string of an alternative name, and a certificate's two dates. The
  layer holds a copy of each for that byte. A program such as curl calls `strlen` on such a
  string and compares the result with its length. The other strings, such as a serial number
  and an extension's value, are the certificate's bytes with no byte of 0 after them.
- **`X509_NAME_get_text_by_NID`** copies the first value of a type, cut to the buffer, with a
  terminator. OpenSSL 4 marks it deprecated, because a byte of 0 in a value ends the text early.
- **Object identifiers.** `openssl/obj_mac.h` holds the `NID_`, `SN_` and `LN_` macros of 61
  identifiers: 25 attributes of a name, 14 extensions, 14 signature algorithms, 6 digests and
  2 key types. `tools/openssl_api_objects.py` writes them, and the bytes of each, from the
  pinned release of OpenSSL, so no name, number or byte is typed by hand. A program that names
  another macro fails to compile. An attribute whose type the layer has no number for is still
  an entry of its name, with the number `NID_undef`.
- **The signature algorithm.** `X509_get_signature_nid` gives its number, and
  `X509_get_signature_info` its digest, its key type and its bits of security, from OpenSSL's
  own table. libpq picks the hash of its channel binding from them.
- **A name as text.** `X509_NAME_print_ex` writes a name in RFC 2253's form under
  `XN_FLAG_RFC2253`: the last RelativeDistinguishedName first, a `,` between two of them, a
  `+` between two attributes of one, and each value with RFC 2253's escapes. PostgreSQL's
  server maps a client to a role by that text, so it must be OpenSSL's byte for byte, and
  `test/openssl-api.sh` holds seven subjects to what the `openssl` binary prints. chapulin's
  reader `ch_x509_character_next` gives each character of a value (decision 259): a
  UTF8String, a BMPString, a UniversalString, or one of five types of one byte a character.
  The layer writes the character in UTF-8 and decodes no byte itself.
  `ASN1_STRING_print_ex` writes one value the same way. A value of one character is its
  last character and not its first, as in OpenSSL, so a lone `#` takes no backslash.
- **A name on one line.** Under `XN_FLAG_ONELINE` the same call writes the certificate's
  order, with `, ` between two RelativeDistinguishedNames, ` + ` between two attributes of
  one and ` = ` between a type and its value (decision 283). curl prints a subject and an
  issuer with three changes, and the layer takes each alone or together:
  `XN_FLAG_SEP_SPLUS_SPC` writes `; ` between two names, no `XN_FLAG_SPC_EQ` writes `=`, and
  no `ASN1_STRFLGS_ESC_MSB` writes a byte above 0x7f as it is. A value that holds one of
  `, + < > ;`, or begins with a space or a `#`, or ends with a space, stands between double
  quotes, and those characters then take no backslash. A type the layer has no number for
  is written as its arcs, such as `1.2.3.4.5`. The script holds the same seven subjects to
  the `openssl` binary in both forms of one line.
- **A string in UTF-8.** `ASN1_STRING_to_UTF8` gives a value's characters in UTF-8, in
  memory that the caller frees with `OPENSSL_free`. curl calls it for a common name that is
  no UTF8String. The strings are the eight types that chapulin's reader reads.
- **An identifier as text.** `OBJ_obj2txt` writes the long name of an identifier the layer
  has a number for, such as `commonName`, and the arcs of any other, or of each when the
  caller asks for numbers. `i2t_ASN1_OBJECT` is the same call, and `i2a_ASN1_OBJECT` writes
  the text to a BIO. chapulin's reader `ch_x509_object_arcs_read` gives the arcs (decision
  281), and the layer writes each in decimal.

## A certificate's serial number and a server's own certificate

`X509_get_serialNumber` gives a certificate's serial number as an `ASN1_INTEGER`, held as
OpenSSL holds one: the bytes of the absolute value with no leading byte of 0, and the type
`V_ASN1_NEG_INTEGER` for a number below zero. chapulin's reader `ch_x509_integer_read` gives the
sign and the bytes (decision 259), so the layer reads no byte of the INTEGER's encoding.

- **As a decimal text.** `ASN1_INTEGER_to_BN` makes a `BIGNUM` of the number, `BN_bn2dec`
  writes its decimal digits, and `BN_free` frees it. PostgreSQL's server reports a client's
  serial number through these three. The layer's `BIGNUM` holds a number to print. It has no
  arithmetic, and no other call makes one.
- **A peer's serial number is above zero.** chapulin's walk refuses a certificate whose serial
  number is zero, is below zero or is longer than 20 bytes (RFC 5280 section 4.1.2.2). So only
  a certificate that no walk judged, a server's own, shows another one.
- **`SSL_get_certificate`** gives the first certificate of the connection's identity: the
  chain that the context loaded with its key, or the identity that `SSL_use_PrivateKey_file`
  made for the connection. PostgreSQL's server hashes it for the `tls-server-end-point` channel binding.
  A context may hold one chain for each kind of key: ECDSA P-256, RSA and ML-DSA-87. chapulin
  does not report which one a handshake signed with. So the call gives NULL for a context that
  holds chains of two kinds or of three, where OpenSSL gives the one in use. A server that
  binds a channel to its certificate loads one chain.
- **A chain file whose first certificate the readers refuse does not load.**
  `SSL_CTX_use_certificate_chain_file` makes the `X509` when it reads the file, so it fails for
  a first certificate that is not canonical DER (decision 259).

## A certificate's dates

`X509_get0_notBefore` and `X509_get0_notAfter` give a certificate's two dates as `ASN1_TIME`
strings over the `X509`'s own bytes. Each holds a Time's characters, as OpenSSL holds them: a
UTCTime of 13 with the type `V_ASN1_UTCTIME`, or a GeneralizedTime of 15 with the type
`V_ASN1_GENERALIZEDTIME`. `ASN1_STRING_type`, `ASN1_STRING_length` and `ASN1_STRING_get0_data`
read them.

`ASN1_TIME_print` writes a date as OpenSSL writes it, such as `Dec  1 03:30:27 2026 GMT`. curl
prints each certificate's dates this way. chapulin's reader `ch_x509_time_read` gives the six
fields (decision 279), so the layer reads no character of a Time itself.

- **A Time that the reader refuses prints `Bad time value`.** The call writes that text,
  returns 0 and queues no error, as OpenSSL does. The type names the length, so a UTCTime of 15
  characters is refused. The reader holds each field to its range, and the day to its month's
  length in its year.
- **A fraction of a second, or an offset from UTC.** OpenSSL prints such a Time, and the layer
  refuses it: DER forbids both in a certificate. No `X509` of the layer holds one. Only a
  program at line 3, which can write the struct, makes one.
- **A NULL argument.** Each OpenSSL call stops the program. The layer's two date calls return
  NULL, and `ASN1_TIME_print` writes `Bad time value`.
- **`ASN1_TIME_to_tm`.** Seastar reads a peer's notAfter as a `struct tm`. The call writes the
  six fields of the reader, the day of the year and the day of the week, and 0 in every other
  member, as OpenSSL does. A NULL Time gives the time now, as UTC, from the clock that the layer
  reads (decision 256). A Time that the reader refuses returns 0, queues no error and leaves the
  `struct tm`, as in OpenSSL. The day of the week comes from the count of days of the Gregorian
  calendar. OpenSSL's formula gives another day for January and February of the year 0 alone.

The checks: `test/openssl_api_time_tests.h` prints the dates of three fixtures, and at line 3
the Times that OpenSSL 3.6.5 and 4.0.3 print or refuse. It reads two dates of a fixture and the
time now as a `struct tm`. At line 3 it reads eight dates from the year 1 to 9999, among them
the days around the leap days of 1600, 2000 and 2100, and five Times that the call refuses.
Python's calendar gave each day of the week and of the year.

## A key's type

curl reads the type of its own key and of its certificate's key before it checks the two
against each other:

- `SSL_get_privatekey` gives the key of the connection's identity. The identity owns it, so the
  program does not free it. It gives NULL where `SSL_get_certificate` gives NULL (above).
- `X509_get_pubkey` gives a certificate's key, which the program frees with `EVP_PKEY_free`.
  `X509_get0_pubkey` gives the same key, which the program does not free ("A key's names and
  numbers" below).
- `EVP_PKEY_get_id`, and its name `EVP_PKEY_id`, give the type: `EVP_PKEY_RSA`, `EVP_PKEY_EC`
  for an ECDSA key of any curve, `EVP_PKEY_ED25519`, or `EVP_PKEY_KEYMGMT`, -1, for an
  ML-DSA-87 key. OpenSSL 3.6.5 and 4.0.3 give -1 too.
- `EVP_PKEY_copy_parameters` answers whether two keys share their parameters. A key's type and
  its curve fix them, so the call writes nothing. It queues OpenSSL's reasons for keys of two
  types, and for two curves.
- `EVP_PKEY_get1_RSA` gives an RSA key as an `RSA`, and `RSA_flags` gives its method's flags.
  curl skips its check of an RSA key whose method sets `RSA_METHOD_FLAG_NO_CHECK`. The layer's
  flags are 0, where OpenSSL's are `RSA_FLAG_FIPS_METHOD`, so curl checks the key under both.
  `RSA_free` frees the `RSA`.

These keys hold no private number (decisions 280 and 285). A certificate's key is a part of
its certificate, and the key of `SSL_get_privatekey` holds its type alone. So
`SSL_CTX_use_PrivateKey` refuses them with `ERR_R_UNSUPPORTED`. OpenSSL takes a public key that
matches the certificate, and then fails at the first signature.

- **A key that chapulin's check refuses.** `X509_get_pubkey` gives a key that
  `ch_x509_public_key_check` takes (decision 266): RSA, ECDSA on P-256, P-384 or P-521,
  Ed25519 and ML-DSA-87. It returns NULL with `ERR_R_UNSUPPORTED` for another key, such as
  secp256k1, DSA or RSASSA-PSS, which OpenSSL gives. No identity holds such a key, since
  chapulin's key reads take none.
- **A NULL argument.** OpenSSL's `EVP_PKEY_get_id`, `EVP_PKEY_copy_parameters` and
  `EVP_PKEY_get1_RSA` stop the program. The layer's give `EVP_PKEY_NONE`, and 0 or NULL with an
  error queued.

The checks: `test/openssl_api_key_type_tests.h` reads the type of each kind of key, compares
the parameters of keys across types and curves, and reads the key of each kind of identity.

## A key's names and numbers

curl prints the key of each certificate of a chain: the name of its type, its curve, its
length and its strength in bits, and for `CURLOPT_CERTINFO` an RSA key's modulus and exponent.
It asks the key of the peer's certificate for the digest of a channel binding. The layer has
those calls (decision 285).

- **One key for each certificate.** `X509_get0_pubkey` gives the certificate's key, the same
  one at each call, and the program does not free it. `X509_get_pubkey` gives that key with
  a reference to the certificate, which `EVP_PKEY_free` gives back. So the key stays after
  the program's `X509_free`, as in OpenSSL. Neither call allocates.
- **The names.** `EVP_PKEY_get0_type_name` gives `RSA`, `EC`, `ED25519` or `ML-DSA-87`.
  `EVP_PKEY_is_a` answers 1 for each name OpenSSL has for the key's type, in any letter
  case: the name above, the name of its identifier, such as `rsaEncryption`,
  `id-ecPublicKey` or `id-ml-dsa-87`, and the identifier's arcs. It answers 0 for the name
  of a curve or of a signature.
- **The curve.** `EVP_PKEY_get_group_name` writes `prime256v1`, `secp384r1` or `secp521r1`
  and its length, and returns 0 with nothing queued for a key with no curve. A buffer must
  hold the name and its terminator, or the call writes nothing.
- **The digest.** `EVP_PKEY_get_default_digest_name` returns 1 with `SHA256` for an RSA and
  an ECDSA key, and 2 with `UNDEF` for an Ed25519 and an ML-DSA-87 key, whose signatures
  take no digest. It cuts the name to the buffer, as OpenSSL does.
- **The length and the strength.** `EVP_PKEY_get_bits` and `EVP_PKEY_get_security_bits`
  give OpenSSL's two numbers for each key:

  | Key | Bits | Bits of strength |
  | --- | --- | --- |
  | ECDSA P-256 | 256 | 128 |
  | ECDSA P-384 | 384 | 192 |
  | ECDSA P-521 | 521 | 256 |
  | Ed25519 | 256 | 128 |
  | ML-DSA-87 | 20,736 | 256 |
  | RSA | The bits of its modulus | 80 for 1,024 bits, 112 for 2,048, 128 for 3,072, 152 for 4,096 |

  An RSA key's strength comes from a table of the 34 lengths where OpenSSL 3.6.5 and 4.0.3
  give 8 bits more, up to 272 bits for 16,384 bits. A longer key reads as 272 bits, where
  OpenSSL gives 280 from 17,321 bits.
- **An RSA key's numbers.** `EVP_PKEY_get_bn_param` gives the modulus under `n` and the
  exponent under `e`, each in a new `BIGNUM` or in the one the caller holds.
  `openssl/core_names.h` holds the six names curl asks for. Any other name returns 0 with
  nothing queued, and so does a key that is no RSA key. chapulin's readers give both
  numbers (decision 276), and the layer reads no byte of the key.
- **A BIGNUM.** `BN_num_bits` counts the bits of the number, and `BN_num_bytes` its bytes.
  `BN_print` writes it in upper-case hexadecimal from the first digit that is not 0, with a
  `-` before a number below 0, in one write. `BN_clear_free` wipes and frees it.
- **A private key.** The layer keeps a private key's text for chapulin and reads no byte of
  it. An ECDSA and an ML-DSA-87 private key answer by their type, as a certificate's key
  does. An RSA private key gives its names, and its three calls of numbers return 0 with
  `ERR_R_UNSUPPORTED`, where OpenSSL gives the numbers. The same holds for the RSA key that
  `SSL_get_privatekey` gives, and the key of `SSL_get_certificate` gives the numbers.
- **No key.** `EVP_PKEY_get_bits` and `EVP_PKEY_get_security_bits` of NULL return 0 with
  `EVP_R_UNKNOWN_BITS` and `EVP_R_UNKNOWN_SECURITY_BITS`, and `EVP_PKEY_get_group_name` and
  `EVP_PKEY_get_bn_param` with `EVP_R_INVALID_KEY`, as in OpenSSL.

The checks: `test/openssl_api_key_info_tests.h` reads each answer for eight certificates'
keys, each name of each type, each buffer, and a key after its certificate is freed.
`test/openssl_api_key_numbers_tests.h` writes RSA certificates in memory and reads the
strength at each of the 34 lengths and at the length before it, and each number in
hexadecimal. `test/openssl-api.sh` holds three keys' length, curve, modulus and exponent to
the `openssl` binary.

## A certificate's alternative names

`X509_get_ext_d2i(x, NID_subject_alt_name, &crit, NULL)` gives the names of the certificate's
subjectAltName as a stack of `GENERAL_NAME`, which the program frees. Each name is a copy, so
the stack lives past its `X509`. libpq and curl match a host name against these names.

- **What a name holds.** Its kind in `type`, and its value in the member of `d` that the kind
  names: a string for a DNS name, an e-mail address, a URI and an IP address, a name for a
  directoryName, and an object for a registeredID. Each string is the certificate's bytes, with
  no terminator.
- **Two kinds have no value.** chapulin has no reader of an otherName or an ediPartyName. Such
  a name is an entry of the stack with its `type`, and its member is NULL. OpenSSL gives a
  value there.
- **One extension is decoded.** For another number the call returns NULL and writes the
  extension's critical flag to `*crit`, with an error queued, where the certificate has that
  extension. It writes -1 only where the certificate lacks it. So a program does not read an
  extension that the layer cannot decode as one that is absent.
- **Stacks.** `openssl/safestack.h` and `openssl/stack.h` hold OpenSSL's stack macros for the
  two types the layer hands out, `GENERAL_NAME` and `X509`, with the calls that read, fill and
  free a stack. The layer has none that sorts or searches one. `sk_X509_pop` takes the last
  certificate off a stack, and the program then frees that certificate.
- **The chain.** `SSL_get_peer_cert_chain` and `SSL_get0_verified_chain` give the certificates
  of the path chapulin verified, the leaf first, as a stack the connection owns. The root is
  not among them: chapulin copies the certificates the peer sent, and checks the root's own
  certificate in place (docs/webpki.md, "An anchor's own certificate"). The stack holds a
  reference of its own to each certificate. So a program that takes one off it with
  `sk_X509_pop` frees that one, as with OpenSSL, and the connection keeps its certificate.
  `test/openssl_api_stack_tests.h` holds both.

The other fields of an `X509` are not written yet ("What the layer leaves out").

## A certificate's extensions

PostgreSQL's `sslinfo` extension lists a client certificate's extensions with
`X509_get_ext_count` and `X509_get_ext`, and writes each value with `X509V3_EXT_print`. The
layer holds these calls by Camilo's ruling of 2026-12-02. Each certificate holds its extensions
in its own block, so no call allocates. curl reads the same list as a stack, which the read of
a certificate makes ("A certificate's signature and key info" below).

- **The list** is the certificate's, in its order: each extension's identifier, whose number
  `OBJ_obj2nid` gives, and its critical flag. chapulin's reader takes the list whole or not at
  all, so a certificate whose list is not DER is no certificate the layer holds.
- **`X509V3_EXT_print`** writes OpenSSL's text of six extensions, behind the indent: a
  subjectAltName's DNS names, email addresses, URIs and IP addresses, basicConstraints with its
  pathLenConstraint, keyUsage's bits by OpenSSL's names, extendedKeyUsage's purposes by their
  long names, and the two key identifiers in hexadecimal. An authorityKeyIdentifier writes
  each field on a line of its own, behind the indent, where it holds more than its
  keyIdentifier: `keyid:` and the keyIdentifier, each name of the issuer, and `serial:` and
  the absolute value of the serial number, as OpenSSL writes them. chapulin's readers give
  each value (decision 259), and the layer reads no byte of the certificate. The tests hold
  each text to what OpenSSL 3.6.5 writes for the same extension.
- **Where OpenSSL writes nothing**, as for a keyUsage with no bit, an empty extendedKeyUsage,
  an authorityKeyIdentifier with no field or a DNS name with a byte of 0, the call returns 0
  and writes nothing.
- **Where OpenSSL writes a text the layer does not**, as for a directoryName, a purpose the
  layer has no name for, a pathLenConstraint of 2^64 or more or an authorityKeyIdentifier's
  serial number whose content passes 21 bytes, the call returns 0 with `ERR_R_UNSUPPORTED`
  queued and writes nothing. `sslinfo` then raises its error for the certificate. RFC 5280
  §4.1.2.2 holds a serial number to 20 bytes, and its content takes one more for the sign.
- **A key identifier that does not decode**, such as an INTEGER in its place, is refused the
  same way. OpenSSL returns 0 there too, and under `X509V3_EXT_ERROR_UNKNOWN` it writes
  `<Parse Error>` and returns 1.
- **An extension OpenSSL knows no printer for** follows the flag, as in OpenSSL: 0 under
  `X509V3_EXT_DEFAULT`, `<Not Supported>` under `X509V3_EXT_ERROR_UNKNOWN`, and a refusal for
  the two flags that dump its bytes. The layer reads an extension whose identifier it has no
  row for as such an extension.
- **`X509_get_ext_by_NID`** gives the place of the first extension of the number after
  `lastpos`, from the first for a negative `lastpos`, as OpenSSL does. It gives -1 where none
  follows, for `NID_undef`, which names no extension, and for a NULL certificate. It gives -2
  for a number with no row in the layer's table, whose rows are fewer than OpenSSL's.
- **`X509V3_EXT_d2i`** decodes a subjectAltName, as `X509_get_ext_d2i` does ("A certificate's
  alternative names" above). It gives NULL with no error for an extension whose identifier has
  no row, as OpenSSL does for a type it knows no method of. For another extension it gives NULL
  with `ERR_R_UNSUPPORTED`, where OpenSSL decodes it. Seastar finds a peer's subjectAltName
  with the first call and decodes it with the second.
- **`OBJ_txt2nid`** takes a short or a long name with its case, or an identifier's numbers,
  separated by dots or spaces, as OpenSSL reads them. Its answer is a number of the layer's
  table, which holds the purposes of extendedKeyUsage too.

## A certificate's signature and key info

curl describes each certificate of a server's chain for `CURLOPT_CERTINFO`, and pins a server's
key by the hash of its SubjectPublicKeyInfo. The layer has the calls of both (decision 284).
Each part belongs to its `X509` and lives as long as it. chapulin's readers found each one when
the certificate was read (decision 259), so no call here reads a byte of the certificate, and
none allocates but `i2d_X509_PUBKEY` for a NULL buffer and `PEM_write_bio_X509` for its text.

- **The signature.** `X509_get0_signature` gives signatureValue as a BIT STRING, whose bytes
  are the signature, and signatureAlgorithm as an `X509_ALGOR`.
- **An algorithm.** `X509_ALGOR_get0` gives an algorithm's identifier, the type of its
  parameters and their value. The layer names five types. `V_ASN1_UNDEF` is no parameters, as
  an ECDSA or an Ed25519 signature has. `V_ASN1_NULL` is RSA's. `V_ASN1_OBJECT` is an OBJECT
  IDENTIFIER, such as a key's curve, as an `ASN1_OBJECT`. `V_ASN1_SEQUENCE` is a SEQUENCE,
  such as RSASSA-PSS's, as a string of the value with its tag and its length.
  `V_ASN1_OTHER` is any other value, as such a string too. The layer compares the parameters
  with a NULL's two bytes, and asks chapulin's readers whether they are one OBJECT IDENTIFIER
  or one SEQUENCE. OpenSSL shows the struct of an `X509_ALGOR`, and the layer does not.
- **The key info.** `X509_get_X509_PUBKEY` gives the SubjectPublicKeyInfo.
  `X509_PUBKEY_get0_param` gives its algorithm and the bytes of its key, and judges no key:
  `X509_get_pubkey` does ("A key's type" above). `i2d_X509_PUBKEY` gives its DER, the bytes
  curl hashes for `CURLOPT_PINNEDPUBLICKEY`, as `i2d_X509` gives a certificate's.
- **The extensions as a stack.** `X509_get0_extensions` gives the certificate's extensions as
  a stack whose items are the ones `X509_get_ext` gives, and NULL for a certificate with none,
  as OpenSSL does. The read of a certificate makes the stack, so a certificate that several
  threads hold needs no lock for it. `X509_EXTENSION_get_data` gives an extension's value, the
  content of its OCTET STRING.
- **A string's bytes.** `ASN1_STRING_print` writes a string's bytes with a `.` in place of each
  byte below a space, but a line feed and a carriage return, and of each byte above `~`. curl
  prints an extension's value with it where `X509V3_EXT_print` has no text for the extension.
- **The PEM block.** `PEM_write_bio_X509` writes the certificate as OpenSSL writes it: its
  DER in base64 on lines of 64 characters, between the two lines of the label `CERTIFICATE`.
- **No certificate, algorithm or key.** OpenSSL's program stops at a NULL one. The layer's
  calls give NULL, `V_ASN1_UNDEF` or 0, and `X509_PUBKEY_get0_param` and `PEM_write_bio_X509`
  queue an error.

## Groups

`SSL_CTX_set1_groups_list` and `SSL_set1_groups_list` name the groups a server may select.
chapulin's server holds five in the layer's object, and selects the first of them that the
client lists, in this order: ML-KEM-1024, X25519MLKEM768, X25519, P-256, then P-521 (decisions
54, 63, 179 and 261). The list
makes that set smaller and orders nothing: chapulin's own order stays among the groups the
list names (Camilo's ruling of 2026-12-02, decision 260). So PostgreSQL's default,
`X25519:prime256v1`, selects X25519 for a client that lists it, and P-256 for one that lists
P-256 alone. PostgreSQL's SSL suite sets `X25519:prime256v1:secp521r1`, which the layer
takes (decision 261).

- **The names** are OpenSSL's, compared without their case: `X25519MLKEM768`, `MLKEM1024`,
  `X25519`, `secp256r1` as `P-256` and `prime256v1` too, and `secp521r1` as `P-521` too. A
  list may name a group twice.
- **A name the layer does not know** is refused, as OpenSSL refuses one. Behind a `?` it is
  dropped, as OpenSSL 3.5 drops one, but a list that drops every name is refused.
- **OpenSSL 3.5's marks** `*`, `-` and `/`, and its list `DEFAULT`, are refused: a key share,
  a removal or a tuple has no meaning for a server whose order is fixed. The layer refuses a
  list it cannot read whole, and does not read it in part.
- **A connection** copies its context's list at `SSL_new`, and takes a list of its own until
  its handshake starts.
- **A client** with a list fails its handshake before it sends a byte. chapulin's client
  offers X25519MLKEM768 and X25519 with a key share each, then P-256 with none.
- **The group a handshake ran**, `SSL_get_negotiated_group`, is OpenSSL's number for it on
  both sides: `NID_X25519`, `NID_X9_62_prime256v1` or `NID_secp521r1`. X25519MLKEM768 and
  ML-KEM-1024 have no NID, so each reads as its code point beside `TLSEXT_nid_unknown`, as in
  OpenSSL. curl prints the group's name with `OBJ_nid2sn` at line 3 of the API.
- **The group's name**, `SSL_get0_group_name`, is the name that OpenSSL 3.6.5 and 4.0.3 give
  it: `x25519`, `secp256r1`, `secp521r1`, `X25519MLKEM768` or `MLKEM1024`. curl prints it at
  line 4 of the API. A session that a ticket resumed ran a key exchange too, so it names its
  group. The call returns NULL, with no error queued, where `SSL_get_negotiated_group`
  returns `NID_undef`, and for a NULL `SSL` (decision 287).

The checks: `test/openssl_api_groups_tests.h` reads the name on both sides of a connection
under X25519, X25519MLKEM768 and P-256, in a resumed session, after `SSL_shutdown`, before
the handshake, after one that failed, and after a connection that failed. The layer's client
lists neither ML-KEM-1024 nor secp521r1. So `test/openssl-api.sh` runs
`openssl s_client -groups` with each of the five groups against a server of the layer, which
prints the name. For the two groups with ML-KEM that name must be the one that `s_client`
prints.

## PEM text

The PEM reads, of DH parameters and of a certificate, read one block a call from a BIO or from a
file the program opened (RFC 7468). `PEM_X509_INFO_read_bio` reads every block of a BIO ("Roots
from memory" below). `openssl/pem_text.c` reads the text by the line rules of
OpenSSL 3's `PEM_read_bio_ex`, so the layer takes no text that OpenSSL refuses.

- **The block a read takes.** A read takes text up to the end line of the first block whose
  label it reads. It reads each block before that one whole, decodes its base64 and drops it,
  and fails where one does not decode, as OpenSSL does. It stops after the end line, so the
  next read of the same BIO finds the next block. curl reads a bundle of certificates this way.
- **The lines.** A line is read in pieces of 254 bytes, as OpenSSL's `BIO_gets` reads it, and
  each piece loses the bytes at its end that compare at most `' '`. A byte order mark before
  the first begin line is dropped. A blank line ends a header, and a second one ends the read.
  After a header, each data line holds 64 characters but the last.
- **What the layer refuses where OpenSSL reads on.** A block with header lines, such as a key's
  under a password. White space inside a line of base64, because chapulin's `ch_base64_decode`
  takes none. A read takes 16 MiB of text at most.
- **`PEM_read_bio_X509`** takes a block of the label `CERTIFICATE` or `X509 CERTIFICATE`, and
  `PEM_read_bio_X509_AUX` a `TRUSTED CERTIFICATE` block too, which it refuses: the layer keeps no
  trust settings. chapulin's readers then read the block's bytes as one certificate, as they read
  a peer's ("The peer's certificate" above). Where `x` is not NULL, the call frees `*x` and
  writes the new object there.

## Roots from memory

curl's `CURLOPT_CAINFO_BLOB` gives a bundle of roots in memory, which may hold revocation lists
too. curl reads it with `PEM_X509_INFO_read_bio`, and adds each entry's certificate and list to
its store (decision 271).

```c
BIO *text = BIO_new_mem_buf(bundle, (int)bundle_len);
STACK_OF(X509_INFO) *entries = PEM_X509_INFO_read_bio(text, NULL, NULL, NULL);
for (int i = 0; i < sk_X509_INFO_num(entries); i++) {
    X509_INFO *entry = sk_X509_INFO_value(entries, i);
    if (entry->x509 != NULL) X509_STORE_add_cert(store, entry->x509);
    if (entry->crl != NULL) X509_STORE_add_crl(store, entry->crl);
}
sk_X509_INFO_pop_free(entries, X509_INFO_free);
```

- **The read.** `PEM_X509_INFO_read_bio` reads every block to the end of the text, by the
  rules of "PEM text" above. A `CERTIFICATE` or `X509 CERTIFICATE` block gives an entry's
  certificate, and an `X509 CRL` block its list. A block of a field that the entry holds
  already starts the next entry, as in OpenSSL. A block of another label is decoded and
  dropped. A text with no such block gives a stack with no entry.
- **The blocks it refuses.** A block whose label holds `PRIVATE KEY`: the layer reads no key
  from a bundle, and OpenSSL would decrypt it under the password callback. A `TRUSTED
  CERTIFICATE` block: the layer keeps no trust settings. A block with header lines, as "PEM
  text" above states. Each refusal fails the whole read, with `ERR_R_UNSUPPORTED`.
- **What an entry holds.** A certificate is one that chapulin's readers take, as a peer's is
  ("The peer's certificate" above). A list is one that chapulin's server applies: a complete
  CRL of one CA, with a nextUpdate and no critical extension ("Certificate revocation lists"
  above). `ch_crls_from_pem` reads it when the entry is made, so a list that chapulin refuses
  fails the read with `ERR_R_ASN1_LIB`. OpenSSL reads such a list, and its client applies
  none of them either.
- **A read that fails.** The read returns NULL, and frees the entries it added. With a stack
  of the program's, it takes those entries out, and the stack holds what it held. OpenSSL
  also frees the entries that the stack held, and leaves them in it. A block with no base64
  fails the read with `PEM_R_BAD_BASE64_DECODE` queued, where OpenSSL queues no error.
- **The add calls.** `X509_STORE_add_cert` and `X509_STORE_add_crl` write the entry's DER as a
  PEM block, and give it to the store as a file's block is given. So a root or a list added
  from memory is held to the same rules as one loaded from a file ("The store" above). A
  certificate that the store holds adds no root, and the call returns 1, as in OpenSSL. A list
  that the store holds adds a second copy, which changes no verdict. A store that a session
  started on takes no more, and NULL is refused. Each refusal returns 0 with an error queued.
- **A bundle of roots and lists.** A file that holds both kinds of block is refused by the
  store's loads. The same text in memory loads through these calls, because each call adds
  one block.

The checks: `test/openssl_api_info_tests.h` reads 23 texts into entries, adds them to a store,
and runs a client against roots from memory and a server against lists from memory.
`test/openssl-api-fixtures.sh info` writes the texts.

## Keys and certificates from memory

curl's `CURLOPT_SSLCERT_BLOB` and `CURLOPT_SSLKEY_BLOB` give a client's certificate and key in
memory, in PEM or in DER. curl reads each with the calls of this section, and loads them into
its context (decision 277).

```c
X509 *leaf = PEM_read_bio_X509_AUX(text, NULL, NULL, NULL);
SSL_CTX_use_certificate(ctx, leaf);
SSL_CTX_clear_chain_certs(ctx);
X509 *ca;
while ((ca = PEM_read_bio_X509(text, NULL, NULL, NULL)) != NULL)
    SSL_CTX_add0_chain_cert(ctx, ca);
EVP_PKEY *key = PEM_read_bio_PrivateKey(key_text, NULL, NULL, NULL);
SSL_CTX_use_PrivateKey(ctx, key);
EVP_PKEY_free(key);
```

- **The key reads.** `PEM_read_bio_PrivateKey` skips each certificate, trusted certificate,
  revocation list and public key, as OpenSSL does, and reads a `PRIVATE KEY` or an `EC PRIVATE
  KEY` block. `d2i_PrivateKey_bio` reads the rest of the BIO as a PKCS #8 key, and else as a
  SEC 1 key. chapulin's key calls read the bytes as an ECDSA P-256, an RSA or an ML-DSA-87
  key, with no certificate (decision 275). The `EVP_PKEY` holds the key's PEM text, which
  `EVP_PKEY_free` wipes. A PKCS #1 key, a key under a password and a key of another algorithm
  are refused. OpenSSL reads each of them.
- **The certificate reads.** `d2i_X509` and `d2i_X509_bio` read one certificate whole, as a
  peer's is read ("The peer's certificate" above). A byte after it fails the call.
- **The identity.** `SSL_CTX_use_certificate` starts a chain of the one certificate, which
  waits for its key, as a chain file does. `SSL_CTX_add0_chain_cert` and
  `SSL_CTX_add1_chain_cert` add a certificate at the end of that chain, and
  `SSL_CTX_clear_chain_certs` keeps its first certificate alone. `add0` takes the program's
  reference on success, and `add1` leaves it. `SSL_CTX_use_PrivateKey` hands chapulin the key
  with the chain's first certificate, and chapulin checks that the two are a pair. The chain
  and the key then make the context's identity of their kind. A chain holds 255 certificates
  at most.
- **OpenSSL's level 2.** OpenSSL refuses a certificate whose key gives fewer than 112 bits of
  security, under its default level. The layer refuses the same keys at
  `SSL_CTX_use_certificate`, at the chain calls and at `SSL_CTX_use_certificate_chain_file`:
  an RSA key under 2048 bits, which `ch_x509_rsa_public_key_read` measures (decision 276),
  and a key that chapulin's readers do not take. The leaf fails with `SSL_R_EE_KEY_TOO_SMALL`
  and a certificate of the chain with `SSL_R_CA_KEY_TOO_SMALL`. It checks them so at each
  level that `SSL_CTX_set_security_level` sets ("Security levels" below).
- **PKCS #12.** `d2i_PKCS12_bio` reads nothing and returns NULL with `ERR_R_UNSUPPORTED`.
  `PKCS12_parse` writes NULL to the key and the certificate, as OpenSSL does for a NULL file,
  and fails. A PKCS #12 file protects its key with a cipher that chapulin does not have.
- **Extra chain certificates.** `SSL_CTX_add_extra_chain_cert` returns 0 with
  `ERR_R_UNSUPPORTED` and keeps nothing (decision 286). OpenSSL keeps such a certificate in a
  list of the context, and sends that list after each leaf whose identity has no chain of its
  own. chapulin holds each identity with its whole chain, so a program adds a certificate
  with `SSL_CTX_add0_chain_cert`. curl makes the call for the CA certificates of a PKCS #12
  file alone, which the layer refuses first.

The checks: `test/openssl_api_key_tests.h` reads keys and certificates in each form, and
`test/openssl_api_key_chain_tests.h` builds identities from memory. A client verifies a server
through an intermediate that `SSL_CTX_add0_chain_cert` added, and fails without it.
`test/openssl_api_ca_list_tests.h` holds the refusal of an extra chain certificate, beside
the list of CA names.
`test/openssl-api-fixtures.sh keys` writes the keys and certificates, among them an RSA leaf of
2047 bits and an RSA root of 1024 bits.

## A key's certificate

Seastar loads a server's identity in one call, and asks whether a key is a certificate's
(decision 299).

```c
SSL_CTX_use_cert_and_key(ctx, leaf, key, chain, 1);
if (X509_check_private_key(leaf, key) != 1)
    /* the key is not the leaf's */;
```

- **The identity in one call.** `SSL_CTX_use_cert_and_key` makes the leaf, each certificate of
  the stack after it, and the key one identity of the kind of the leaf's key. It checks what
  the calls of "Keys and certificates from memory" check, at OpenSSL's level 2, and chapulin
  checks that the key and the leaf are a pair. The context copies each certificate's DER, so
  the program frees what it passed.
- **The override.** OpenSSL keeps one identity for each kind of key, and a certificate that
  waits for its key holds its kind's place. With an override of 0 the call refuses with
  `SSL_R_NOT_REPLACING_CERTIFICATE` where the context holds an identity of the leaf's kind, or
  where a certificate of that kind waits. With 1 it replaces both. A certificate of another
  kind waits on.
- **A refusal changes nothing.** Each refusal leaves every identity and the waiting
  certificate as they were. A key that is not the leaf's fails with
  `SSL_R_PRIVATE_KEY_MISMATCH`. So does a leaf whose key chapulin signs with none of, since
  the layer reads no private key of that kind.
- **A NULL key.** OpenSSL takes it, keeps the leaf's public key, and fails at the first
  signature. The layer refuses it with `ERR_R_PASSED_NULL_PARAMETER`. It refuses a key that
  holds no private key with `ERR_R_UNSUPPORTED`, as `SSL_CTX_use_PrivateKey` does.
- **Whether a key is a certificate's.** `X509_check_private_key` hands chapulin a private key
  with the certificate, as `SSL_CTX_use_PrivateKey` does, and chapulin answers whether the two
  are a pair. So the layer compares no number of a key itself. A public key matches where its
  certificate holds the same subjectPublicKeyInfo. The call keeps OpenSSL's answers and
  reasons:
  - `X509_R_KEY_TYPE_MISMATCH` for a key of another type. A P-256, a P-384 and a P-521 key are
    each an EC key, as OpenSSL types them, so two curves give the next reason.
  - `X509_R_KEY_VALUES_MISMATCH` for a key of the type that is not the certificate's, and for
    a NULL key.
  - `X509_R_UNABLE_TO_GET_CERTS_PUBLIC_KEY` for a NULL certificate.
- **Where the layer cannot answer.** A certificate whose key chapulin's check refuses, such as
  a secp256k1 key, has no public key ("A key's names and numbers" above). The call then fails
  with `X509_R_UNABLE_TO_GET_CERTS_PUBLIC_KEY`, where OpenSSL compares the keys. The key that
  `SSL_get_privatekey` gives holds its kind alone, so the call fails with `ERR_R_UNSUPPORTED`.
  A buffer that cannot be allocated fails it with `ERR_R_MALLOC_FAILURE`. None of these answers
  1.

The checks: `test/openssl_api_cert_and_key_tests.h` builds identities in one call, with each
override and each refusal. It holds `X509_check_private_key` to each answer above, for a key of
each kind that chapulin signs with.

## Security levels

OpenSSL's security level bounds the keys that a connection takes. Its default is 2, keys of 112
bits of security or more. Seastar sets the level of each context (decision 299).

- **What chapulin checks.** chapulin checks each key at level 2, whatever the program sets. The
  layer refuses a certificate whose key is under level 2 when a context loads it ("Keys and
  certificates from memory" above). chapulin refuses a peer's RSA key under 2048 bits and a
  SHA-1 signature (docs/webpki.md).
- **A level of 2 or less** changes nothing. The layer checks more than levels 0 and 1 ask for,
  which INV-82 allows.
- **A level above 2** asks for more than chapulin checks: level 3 refuses an RSA key under 3072
  bits. `SSL_CTX_set_security_level` keeps the level and queues nothing. It returns nothing,
  and Seastar reads the error queue after it. `SSL_new` copies the context's level, as OpenSSL
  does. A connection whose level is above 2 then fails before it sends a byte, with
  `SSL_R_INVALID_CONFIG`. A level set after `SSL_new` changes no connection of that `SSL`.
- **No other call.** The layer has no `SSL_CTX_get_security_level` and no
  `SSL_set_security_level`. No program of the list names them.

The checks: `test/openssl_api_cert_and_key_tests.h` connects pairs at levels -1 to 2, and fails
each pair whose client or server is above 2. It connects a pair whose levels were set after
`SSL_new`.

## Session export

curl keeps each ticket that a server sends. Its new-session callback writes the session as bytes,
and a later connection reads them back and offers the session (decision 273).

```c
static int new_session(SSL *ssl, SSL_SESSION *session) {
    int len = i2d_SSL_SESSION(session, NULL);
    /* keep len bytes, written by i2d_SSL_SESSION(session, &buffer) */
    return 0; /* the program keeps no reference */
}

SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
SSL_CTX_sess_set_new_cb(ctx, new_session);
/* later, for a new connection to the same server */
const unsigned char *at = kept;
SSL_SESSION *session = d2i_SSL_SESSION(NULL, &at, kept_len);
SSL_set_session(ssl, session);
SSL_SESSION_free(session);
```

- **The callback.** A client calls it under `SSL_SESS_CACHE_CLIENT` alone, the mode in which it
  keeps tickets. It runs inside the `SSL_read` or `SSL_peek` that received the ticket, after
  chapulin's call returned, so it may call the layer. A callback that returns 0 keeps no
  reference, and one that returns 1 keeps the one it was given. `SSL_get_session` then gives
  the same session. A server never calls it.
- **The bytes.** They are the layer's own format, which OpenSSL does not read, and the layer
  reads none of OpenSSL's. They hold the ticket: its PSK, its identity, its lifetime, its
  age_add, its epoch and its binding. They also hold when the ticket arrived, the session's
  timeout, and the certificates the server presented. Their first two bytes name the format's
  version. The bytes hold the PSK, so a program keeps them as it keeps a key.
- **The import.** `d2i_SSL_SESSION` reads one session and moves `*pp` past it. It reads no byte
  past the session's own length. It refuses bytes of another version with
  `SSL_R_UNKNOWN_SSL_VERSION`, and a length that passes the bytes given or that the fields do
  not fill with `SSL_R_BAD_LENGTH`. It refuses a PSK other than 32 or 48 bytes, an identity
  other than 1 to 320 bytes, a lifetime of 0 and a certificate that chapulin's readers refuse
  with `ERR_R_ASN1_LIB`. With a slot, it frees the program's reference to `*a` and writes the
  new session there.
- **When a session resumes.** chapulin checks the ticket's binding before it sends a byte: the
  roots and the host name must be those of the connection that received it. A ticket of another
  configuration, or bytes changed in the binding or the PSK, give a full handshake. The layer
  also keeps OpenSSL's rules. A client offers no session that a resumed handshake used under
  `SSL_SESS_CACHE_CLIENT`, as OpenSSL uses a TLS 1.3 ticket once. Nor does it offer one whose
  connection failed, or was freed after its handshake with no close_notify sent. The bytes carry
  no such mark, as OpenSSL's carry none, so a session read back from bytes resumes.
- **`SSL_SESSION_is_resumable`.** It answers 1 for a session that the rules above leave a
  client to offer, and 0 for one they do not, or for NULL. Seastar asks it before it keeps a
  session. Each session of the layer holds a ticket.
- **`SSL_get_session`.** It gives the newest ticket's session. Before one arrives it gives the
  session that `SSL_set_session` gave, until a handshake completes without resuming it. Then it
  gives NULL, where OpenSSL gives a new session with no ticket.
- **The timeout.** A session takes its context's timeout when the ticket arrives, and 7200
  seconds for a timeout of 0, as OpenSSL's does. A new context's timeout is 604800. Neither the
  layer nor OpenSSL reads the timeout: a program's cache does. chapulin offers no ticket past
  its lifetime.
- **No secret.** The layer declares no `SSL_SESSION_get_master_key`. A session of TLS 1.3 has no
  master secret, and curl names the call only where OpenSSL has no key log callback.

The checks: `test/openssl_api_session_tests.h` exports sessions, resumes from them, and holds the
import to each refusal above, and the use of a session to OpenSSL's three rules. A probe of
OpenSSL 3.6.5 and 4.0.3 gave those rules and the timeouts.

## DH parameters

A server of TLS 1.2 or older runs the DHE key exchange over parameters that the program sets.
TLS 1.3 negotiates a named group and reads no parameters (RFC 9846 §4.2.7), in OpenSSL as here,
and chapulin speaks TLS 1.3 alone. So the layer takes the parameters and keeps nothing of them,
by Camilo's ruling of 2026-12-02.

- **`PEM_read_bio_DHparams` and `PEM_read_DHparams`** read the first `DH PARAMETERS` block
  by the rules of "PEM text" below, and give a `DH` object that keeps nothing of it. The
  block's bytes must be one DER SEQUENCE, which chapulin's `ch_x509_sequence_open` checks. The
  reads take no INTEGER out of the SEQUENCE, because no call uses one.
- **`SSL_CTX_set_tmp_dh`** returns 1 and changes no connection.
- **`DH_check`** returns 0 with an error queued and writes no bit to its codes. The layer calls
  no parameters good, because no handshake tests them.
- **`DH_free`** frees the object.

PostgreSQL's server reads its built-in parameters with `PEM_read_bio_DHparams` and sets them,
so it starts with its default settings. It tests the parameters of an operator's
`ssl_dh_params_file` with `DH_check`. That file then stops the server at start, and at a
reload the server logs the refusal and keeps its built-in parameters.

## A program's own pointers

OpenSSL keeps a program's own pointers in its objects, by index. curl keeps its connection at
index 0 of each `SSL`, and reads the `SSL` from a verify callback's `X509_STORE_CTX`. Seastar
keeps a pointer at index 0 of an `SSL` and of an `X509_STORE`. PostgreSQL's configure looks for
`CRYPTO_new_ex_data` in `libcrypto`. The layer holds these calls, by Camilo's ruling of
2026-12-02.

- **The classes** are those of the layer's objects: `SSL`, `SSL_CTX`, a context's
  `X509_STORE`, a verify callback's `X509_STORE_CTX`, and `CRYPTO_EX_INDEX_APP` for a program's
  own objects. `CRYPTO_get_ex_new_index` refuses another class with `ERR_R_UNSUPPORTED`, because
  the layer makes no object of it and would run no callback.
- **An index** is 0, which a program uses with no registration, or one that
  `CRYPTO_get_ex_new_index` and the `_get_ex_new_index` macros give: 1 to 31 in each class. The
  registry belongs to the process, as OpenSSL's does. A thread registers an index with one
  atomic add and takes no lock. `CRYPTO_free_ex_index` stops an index's callbacks for each
  object made or freed after it, and its slot is not used again.
- **The callbacks** run at the end of the call that makes an object, so `new_func` reads a
  whole object. They run at the start of the call that frees it, so `free_func` gets the
  pointer the program set. The layer copies no object, so it calls no `dup_func`.
- **The pointers** of an object take 256 bytes, which its first `CRYPTO_set_ex_data`
  allocates. An object of which a program sets no pointer allocates nothing for them. A failed
  allocation returns 0 with `ERR_R_MALLOC_FAILURE`.
- **A verify callback's context** lives for one call of the callback. At the index that
  `SSL_get_ex_data_X509_STORE_CTX_idx` gives, it holds the `SSL` that called the callback. That
  pointer is a member of its own, so a handshake allocates nothing to give it. The first call
  of `SSL_get_ex_data_X509_STORE_CTX_idx` registers the index, and each call gives the same one.

## Digests and HMAC

`openssl/evp.h` and `openssl/hmac.h` give a program chapulin's hashes under OpenSSL's names.
The layer computes nothing itself: each digest and each HMAC is a call of chapulin's `hash.h`,
under the CPU statement of "The CPU" above.

- **Digests.** `EVP_sha256`, `EVP_sha384`, `EVP_sha512` and `EVP_sha512_256` run chapulin's
  stream calls. An `EVP_MD_CTX` is one allocation, which `EVP_MD_CTX_free` wipes. curl hashes
  HTTP's Digest authentication with SHA-512/256 (RFC 7616), and chapulin gives it no other use
  (decision 278).
- **The digests chapulin lacks.** `EVP_md5`, `EVP_sha1` and `EVP_sha224` return an object with
  the digest's length, because programs name all three. `EVP_DigestInit_ex` and `HMAC_Init_ex`
  fail for each with `ERR_R_UNSUPPORTED`. OpenSSL fails the same way for a digest that no
  loaded provider has, so a program that runs under the FIPS provider handles it.
- **`OPENSSL_NO_MD5`.** `openssl/configuration.h` defines it, as an OpenSSL that is built
  with no MD5 does (Camilo's ruling of 2026-12-05, decision 290). curl tests the macro and
  then runs its own MD5, so its Digest authentication with MD5 works. OpenSSL declares no
  `EVP_md5` under the macro. The layer declares it all the same, because PostgreSQL names
  it under no test of the macro, and it refuses as above.
- **HMAC.** chapulin computes an HMAC in one call over a whole key and a whole message. So an
  `HMAC_CTX` keeps a copy of the key and the bytes of each `HMAC_Update`, and `HMAC_Final`
  makes the one call. Its memory grows with the message. The layer wipes each block before it
  frees it.
- **No HMAC over SHA-512/256.** chapulin's `ch_hmac` takes no number for it, so
  `HMAC_Init_ex` fails for `EVP_sha512_256` with `ERR_R_UNSUPPORTED`. The layer gives the hash
  a number of its own, which the HMAC calls refuse.
- **Engines.** The layer has none. An `impl` that is not NULL fails the init.
- **Digests by name.** `EVP_MD_fetch` gives each of the four by a name that OpenSSL's
  provider gives it, such as `"SHA2-256"`, and `EVP_MD_free` leaves the digest's constant
  object as it is. It gives none of the three that chapulin lacks. It returns NULL with
  `ERR_R_UNSUPPORTED` for them, as OpenSSL does when no loaded provider has the algorithm.
  Seastar's WebSocket server fetches SHA-1 for its handshake (RFC 6455 section 4.2.2), so it
  fails each handshake, and Seastar's TLS works (Camilo's ruling of 2026-12-08, decision
  300). A library context and a property query are refused the same way.
- **One digest in one call.** `EVP_Digest` runs the init, the update and the final on a
  context on its own stack, and the final wipes the hash state.
- **Base 64.** `EVP_EncodeBlock` is chapulin's `ch_base64_encode`, with a NUL after the text.
- **`CRYPTO_memcmp`** is chapulin's `ch_ct_compare`.

The layer has no cipher, no signature and no key type. A program that names one of them fails
to compile.

## What the layer costs

`bench/openssl_api.sh` times one program, `bench/openssl_api.c`, over the layer and over
OpenSSL's own libssl, and the same rows through chapulin's own calls
(`bench/openssl_api_native.c`). A client and a server run in one process over a BIO pair, so no
socket is in a figure. The programs run in turns, and a cell is the median of 5 turns of 31
samples each.

The table is one run of the tree `3666e93`, on the cloud machine that built this layer: a
virtual Intel Xeon at 2.10 GHz with AVX-512, 4 cores, Linux 6.18, gcc 13.3, under the CPU value
`0xf1f`. It is not one of the machines of [performance-openssl.md](performance-openssl.md), and
those machines have not run it yet. `bench/results-openssl-api-linux-x86_64-gcc.csv` holds the
figures. Two more runs of that tree gave each of the layer's figures within 3% of the table's.

| TLS_AES_256_GCM_SHA384 | The layer | chapulin's calls | OpenSSL 3.6.5 | Layer / chapulin | Layer / OpenSSL |
| --- | --- | --- | --- | --- | --- |
| A handshake, both sides | 492 µs | 462 µs | 898 µs | 1.07 | 0.55 |
| Write and read 100 bytes | 367 ns | 270 ns | 847 ns | 1.36 | 0.43 |
| Write and read 1,024 bytes | 556 ns | 439 ns | 1.09 µs | 1.27 | 0.51 |
| Write and read 4,096 bytes | 1.20 µs | 967 ns | 1.69 µs | 1.24 | 0.71 |
| Write and read 16,384 bytes | 4.59 µs | 3.13 µs | 5.00 µs | 1.47 | 0.92 |

| TLS_CHACHA20_POLY1305_SHA256 | The layer | chapulin's calls | OpenSSL 3.6.5 | Layer / chapulin | Layer / OpenSSL |
| --- | --- | --- | --- | --- | --- |
| A handshake, both sides | 517 µs | 472 µs | 856 µs | 1.10 | 0.60 |
| Write and read 100 bytes | 1.08 µs | 994 ns | 2.71 µs | 1.09 | 0.40 |
| Write and read 1,024 bytes | 1.70 µs | 1.54 µs | 3.21 µs | 1.10 | 0.53 |
| Write and read 4,096 bytes | 3.56 µs | 3.32 µs | 5.51 µs | 1.07 | 0.65 |
| Write and read 16,384 bytes | 11.6 µs | 10.1 µs | 14.1 µs | 1.15 | 0.82 |

What the columns say:

- **Beside OpenSSL.** A program that moves to the layer loses no speed in any row measured here.
  The handshake rows compare one key exchange and one signature: each library's client and
  server agree on X25519MLKEM768 by default, and the server signs with the ECDSA P-256 test
  identity.
- **Beside chapulin's calls.** The layer costs the copies that OpenSSL's API asks for. chapulin's
  calls work in place, and `SSL_write` and `SSL_read` each take or fill a buffer of the
  program's. In this benchmark a message is copied four times through the layer and once through
  chapulin's calls: into the layer's output, through the BIO pair twice, and out of the layer's
  input. Over a socket the kernel makes the BIO's two copies for both.
- **The one copy OpenSSL does not make.** OpenSSL seals from the program's buffer into its own.
  chapulin seals in place, so the layer copies first and seals after. A call of the core that
  seals from another buffer would remove that copy. It is not built, and the 16 KiB row under
  AES-GCM is where it shows: 0.92 of OpenSSL's time.
- **What moves the small rows.** The benchmark's client and server are two blocks of one
  process, and the rows of 4,096 bytes and less move with where the allocator puts those blocks.
  An earlier tree whose `SSL` was 8 bytes shorter read 338 ns in the 100-byte row under AES-GCM.
  This tree reads about 330 ns there with 56 bytes of padding before its input. The code that
  runs is the same in each, so a difference of 40 ns in those rows is no finding.

## How it is checked

- `make check` runs `check-openssl-api`: it builds the library at both lines and runs
  `test/openssl_api_test.c`, which calls only what a program calls. The test runs a client and a
  server in one process, every refusal above, and a counting allocator that requires every block
  to come back. The target then requires the archive's linkable names to be the line's list, a
  header of the layer to declare each listed name, and the object to import no `ch_` name.
- `make check-slow` runs `test/openssl-api.sh`. For each line it generates the headers of the
  release `tools/toolchain.env` pins, 3.5.10 and 4.1.1, and compiles
  `test/openssl_api_agreement.c`: the compile fails when a declaration, a constant or a macro
  of the layer is not OpenSSL's. It then builds that release's own demo programs against the
  layer with no edit, and runs them against `openssl s_server`, `openssl s_client` with a
  KeyUpdate, and Go's `crypto/tls`. Last, it runs a server of the layer that asks for a
  client certificate against `openssl s_client` with one and without one, and a client of
  the layer that presents one against `openssl s_server`. That server also prints the type
  of each client's signature, for an ECDSA P-256, an ECDSA P-384 and an RSA client, and the
  name of the group of each key exchange, for the five groups that `s_client` offers it.
- The nightly runs `test/openssl-api-postgres.sh` and `test/openssl-api-curl.sh`. Each builds
  its program against the layer at both lines and runs the program's own TLS suite ("The
  programs it is built toward" above).
- `check-openssl-api` also links the two archives as a configure script's probes link them,
  and on Linux links `libssl.a` whole into a shared library.
- `check-openssl-api` also compiles `test/openssl_api_deprecated.c` five ways, for the
  deprecation marks: it must compile at the level of 1.1.1, with and without
  `OPENSSL_NO_DEPRECATED`, and must not compile at the line's own level, with
  `OPENSSL_NO_DEPRECATED` there, or at a level above the line.
- `make lint-zig-build` builds the archives at both lines with `build.zig`, holds their sources
  and names to make's, and runs `test/openssl_api_test.c` over them, linked by `zig cc`
  ([INV-36](invariants.md)).
- [INV-82](invariants.md) states the rule of the refusals, and `test/violations/inv82-*` hold a
  mutant for each one.
- `check-openssl-api` also compiles `test/openssl_api_error_constant.c` five ways, for the texts
  that the error queue's macros refuse ([INV-96](invariants.md)).
- `make san-check` runs `san-openssl-api`: the same test at both lines, with every source of the
  layer under the address and undefined-behavior sanitizers. The leak check there requires each
  block to come back too.
- `make lint-tidy`, `make lint-cppcheck` and `make lint-format` read the layer's sources with the
  library's, under the library's rules. Two checks are off for the layer, each with its reason
  in the Makefile: a call's macros and parameters are OpenSSL's text.
- The layer carries no CBMC harness and no Lean model. It holds no TLS rule, and the proofs
  stay with the code that does. It parses one thing of a peer's: `SSL_select_next_proto` walks
  the ALPN list that a server's callback was given, after chapulin held that list to its
  syntax. So the layer's memory safety rests on the tests above.
