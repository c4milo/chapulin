// The arm of the x509_object_arcs_read proof that holds the values of the
// arcs to the content's subidentifiers, over contents of up to 8 bytes.
// See that file for what the harness proves. test/x509_fields_arcs.h
// holds the values at each edge of 64 bits.
#define ARCS_CHECK_VALUES 1
#define CONTENT_MAX 8

#include "x509_object_arcs_read_harness.c"
