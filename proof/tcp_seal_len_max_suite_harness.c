// Proves proof/tcp_seal_len_max_harness.c's claims on ch_seal_len_max again in
// the -DCH_SUITE_AES_GCM build, which proof/run.sh's tcp_seal_len_max_suite
// launch line passes, with the write key's suite and sequence number
// unconstrained. There records_per_key and records_before_key_update read
// the suite, so the formula covers an AES-GCM write key at every sequence
// number below its ceiling and past it (docs/decisions.md 253).
#include "tcp_seal_len_max_harness.c"
