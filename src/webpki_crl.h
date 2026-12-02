// Certificate revocation lists, which a server checks the chain its client
// presents against (docs/decisions.md 262). The CRLs are DER the caller
// read, in ch_srv_cfg.client_crls. A client's check of a server reads no
// CRL (docs/webpki.md, "What the mode does not check").
//
// The rules are RFC 5280 §5's profile and §6.3's processing, restricted to
// the complete CRLs of one CA: the reader refuses a delta CRL, a CRL with
// an issuing distribution point and an indirect CRL, which §5 requires no
// conforming application to process (rfc5280.txt:3058-3060). Every input
// is public, so the code is variable time. webpki_crl.c reads a CRL, and
// webpki_crl_check.c checks a client's path.
#ifndef CH_WEBPKI_CRL_H
#define CH_WEBPKI_CRL_H

#include <stddef.h>
#include <stdint.h>

#include "srv_cfg.h"
#include "webpki.h"

#if defined(CH_TRUST_WEBPKI) && defined(CH_ROLE_SERVER)

// One CRL this file reads. Every pointer points into the caller's DER.
// tbs is the TBSCertList's content without its header, the bytes the
// signature covers after the re-emitted header. issuer is the issuer Name
// TLV, header included, which a certificate's issuer must equal byte for
// byte. this_update and next_update are packed dates (webpki_read_time).
// revoked is the content of revokedCertificates, NULL with revoked_len 0
// when the list is absent.
typedef struct {
    const uint8_t *tbs;
    size_t tbs_len;
    const uint8_t *issuer;
    size_t issuer_len;
    uint64_t this_update;
    uint64_t next_update;
    const uint8_t *revoked;
    size_t revoked_len;
    uint8_t sigalg; // WEBPKI_SIG_*, equal in the TBSCertList and the outer field
    const uint8_t *sig;
    size_t sig_len;
} webpki_crl;

// Reads one CertificateList (RFC 5280 §5.1) that fills der, len bytes.
// Returns 1 and fills out for a CRL this file applies, and 0 for any
// other: DER it does not read, a version other than v1 or v2, a signature
// algorithm the walk does not take or two that differ, an extension in a
// v1 CRL, no nextUpdate, an empty revokedCertificates, a serial number
// that is not a minimal INTEGER, and any critical extension or critical
// entry extension (§5.2 and §5.3).
int webpki_crl_read(const uint8_t *der, size_t len, webpki_crl *out);

// Whether crl lists the serial number whose INTEGER content is serial,
// serial_len bytes. Both encodings are minimal, so equal bytes are equal
// numbers. Requires a crl webpki_crl_read filled.
int webpki_crl_lists(const webpki_crl *crl, const uint8_t *serial, size_t serial_len);

// Whether every CRL of crls, count of them, is one webpki_crl_read
// applies. Every init call and ch_srv_check run it.
int webpki_crls_ok(const ch_crl *crls, size_t count);

// What the check of a client's path judges against: the server's CRLs,
// the scope, the anchors the walk ended at, and the CPU the signatures
// verify on.
typedef struct {
    const ch_crl *crls;
    size_t crl_count;
    uint8_t scope; // CH_CRL_SCOPE_LEAF or CH_CRL_SCOPE_CHAIN
    const ch_trust_anchor *anchors;
    uint32_t cpu;
} webpki_crl_trust;

// Checks the path webpki_verify_client_chain verified: the first
// path->path_entries certificates of list, the leaf first, then the anchor
// at path->anchor_index. Under CH_CRL_SCOPE_LEAF it checks the leaf, and
// under CH_CRL_SCOPE_CHAIN every certificate of the path. A CRL applies to
// a certificate when its issuer equals the certificate's issuer, its
// signature verifies under the issuer's key, and now_seconds lies between
// its thisUpdate and its nextUpdate (RFC 5280 §6.3.3). Returns CH_OK when
// each checked certificate has a CRL that applies and none lists it.
// Returns CH_EAUTH with certificate_revoked for a certificate a CRL that
// applies lists, and with certificate_unknown for one that no CRL applies
// to (RFC 9846 §6.2).
//
// Requires a path webpki_verify_client_chain accepted from list, of 1 to
// CH_WEBPKI_CHAIN_MAX entries, and a scope of the two above.
int webpki_check_client_crls(const uint8_t *list, size_t list_len, const webpki_leaf_info *path,
                             const webpki_crl_trust *trust, uint64_t now_seconds, uint8_t *alert);

#endif
#endif
