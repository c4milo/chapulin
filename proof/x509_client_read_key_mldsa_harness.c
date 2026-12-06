// The PROFILE=cnsa2 variant of the x509_client_read_key proof: the same
// harness in a server of the profile, whose reader takes an ML-DSA-87 key
// alone (docs/decisions.md 257). The profile's defines come from the launch
// line, as they do for srv_client_auth_mldsa. A proof name is one launch
// line, so the variant gets its own file, the certparse_webpki precedent.
#ifndef CH_PROFILE_CNSA2
#error "x509_client_read_key_mldsa needs -DCH_PROFILE_CNSA2 on its launch line"
#endif
#include "x509_client_read_key_harness.c"
