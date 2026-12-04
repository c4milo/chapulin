// Proves arm 3 of proof/x509_extension_policies_cases.h: one policy
// qualifier read alone, under anyPolicy and under any other policy
// (docs/decisions.md 261).
#define ARM_FIRST 3
#define ARM_LAST 3

#include "x509_extension_policies.c"

#include "x509_extension_policies_cases.h"
