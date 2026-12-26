// srv_client_auth_harness.c for an object with a server role and no
// TRUST=webpki, which holds the device arm of decision 257 alone: it has
// no anchor, no CRL and no buffer for the client's chain. The launch line
// passes -DCH_ROLE_SERVER and no trust mode, so srv_client_auth.c compiles
// as that object compiles it.
#include "srv_client_auth_harness.c"
