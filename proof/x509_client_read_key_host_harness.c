// The host server variant of the x509_client_read_key proof: the same
// harness in a server that signs ML-DSA-87, whose reader takes an
// ML-DSA-87 key after a P-256 key and an RSA key (docs/decisions.md 297).
// The launch line passes the defines of that object, -DCH_ROLE_SERVER
// -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA. A proof name is one launch line, so
// the variant gets its own file, the certparse_webpki precedent.
#if !defined(CH_SIGN_MLDSA) || defined(CH_PROFILE_CNSA2)
#error "x509_client_read_key_host needs a host server's defines on its launch line"
#endif
#include "x509_client_read_key_harness.c"
