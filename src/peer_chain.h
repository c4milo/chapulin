// The hand-over of the certificates a session verified
// (docs/decisions.md 259).
//
// A buffer is the caller's storage, ch_cfg.peer_chain. A session writes it
// once, with peer_chain_keep, after its verification of the peer's path
// passed. ch_peer_certificate (session_report.h) reads it for the caller
// once the session is connected. The buffer's layout is this file's own:
//
//   uint8_t count;                  1 to 255 certificates
//   count times, the leaf first:
//     uint24 der_len;               big-endian, at least 1
//     uint8_t der[der_len];         one certificate's DER, as the peer sent it
//
// This pair copies and frames bytes. It reads no DER and judges no
// certificate: the verifier did that before the copy.
#ifndef CH_PEER_CHAIN_H
#define CH_PEER_CHAIN_H

#include <stddef.h>
#include <stdint.h>

// Copies the first path_entries certificates of list to the buffer. list is
// the certificate_list of a Certificate message (RFC 9846 §4.5.1):
// CertificateEntry structures, each a certificate behind a 3-byte length
// and its extensions behind a 2-byte length. path_entries is the count
// the verifier read on the path it accepted, so the buffer holds the
// certificates the session verified and no entry that it only framed.
//
// Returns CH_OK with the buffer written as above. Returns CH_ECAP, with
// the buffer's count 0, when buffer_cap is too small for the certificates,
// and with nothing written when buffer_cap is 0. Returns CH_EPROTO, with
// the buffer's count 0, when path_entries is 0 and when list does not hold
// path_entries whole entries of at least one certificate byte each. The
// verification before this call rules the second result out, and
// webpki_cfg.h's rule for the buffer rules the first out.
int peer_chain_keep(const uint8_t *list, size_t list_len, uint8_t path_entries, uint8_t *buffer,
                    size_t buffer_cap);

#ifdef CH_ROLE_SERVER
// Writes a buffer that holds no certificate: what a server keeps of a
// client that answered its CertificateRequest with none
// (srv_client_auth.c). peer_chain_certificate then answers CH_EINVAL at
// every index. Writes nothing when buffer_cap is 0.
void peer_chain_keep_none(uint8_t *buffer, size_t buffer_cap);
#endif

// The certificate at index in a buffer peer_chain_keep wrote: index 0 is
// the leaf. Returns CH_OK with *der and *der_len naming its DER inside
// the buffer. Returns CH_EINVAL, with neither written, for an index at or
// past the buffer's count, and for a buffer whose bytes are not what
// peer_chain_keep writes.
int peer_chain_certificate(const uint8_t *buffer, size_t buffer_cap, size_t index,
                           const uint8_t **der, size_t *der_len);

#endif
