// Proves: ch_srv_accept and the blocking server driver (srv.c,
// srv_handshake.c) in an object whose server asks its client for a
// certificate (docs/decisions.md 257), with the request in the server's
// flight and the reading of the client's Certificate and
// CertificateVerify. proof/srv_accept_harness.c holds the stubs, the
// harness and the statement of what is proved, and its launch line's
// defines select the build: a server role beside TRUST=webpki.
#include "srv_accept_harness.c"
