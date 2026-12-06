// The QUIC variant of the hsf_present proof: hsf_present over the QUIC
// driver's writer, which takes the flight's pieces in order. The transport
// comes from the launch line. A proof name is one launch line, so the
// variant gets its own file, the certparse_webpki precedent.
#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
#error "hsf_present_quic needs -DCH_TRANSPORT_QUIC_NONBLOCKING on its launch line"
#endif
#include "hsf_present_harness.c"
