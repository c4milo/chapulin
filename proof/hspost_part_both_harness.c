// Proves proof/hspost_part_harness.c's claims again in an object of both
// roles, which proof/run.sh's hspost_part_both launch line builds with
// -DCH_ROLE_SERVER -DCH_ROLE_BOTH. There the session's server mark takes
// any value, so the formula covers a server's refusal of a
// NewSessionTicket that the session cannot hold.
#include "hspost_part_harness.c"
