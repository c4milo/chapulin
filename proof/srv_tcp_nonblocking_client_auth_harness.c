// Proves: the tcp-nonblocking server driver (srv_tcp_nonblocking.c) in an
// object whose server asks its client for a certificate
// (docs/decisions.md 257), with the two steps that read the client's
// Certificate and CertificateVerify. proof/srv_tcp_nonblocking_harness.c
// holds the stubs, the harness and the statement of what is proved, and
// its launch line's defines select the build: a server role beside
// TRUST=webpki.
#include "srv_tcp_nonblocking_harness.c"
