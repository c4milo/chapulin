// srv_client_auth_device_harness.c for a host server object, which signs
// ML-DSA-87 and so takes a client's ML-DSA-87 key beside the other two
// algorithms (docs/decisions.md 297). The launch line passes the defines of
// that object, -DCH_ROLE_SERVER -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA, so
// srv_client_auth_device.c compiles as that object compiles it.
#include "srv_client_auth_device_harness.c"
