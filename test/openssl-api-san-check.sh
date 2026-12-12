#!/usr/bin/env bash
# The catch target for a violation of the OpenSSL API in test/violations/
# (INV-82) whose fault is undefined behavior that a compiler may hide. It
# runs the tests of test/openssl-api-check.sh under the address and
# undefined-behavior sanitizers, as make san-check's san-openssl-api does.
# A signed overflow then stops the test on every compiler. Without the
# sanitizers, clang can widen the sum to 64 bits and give the right
# answer, so the plain build passes on broken code.
#
# The command stays on one line, because tools/impact_read.py reads it
# from this file.
cd "$(dirname "$0")/.." || exit 1
exec make -s san-openssl-api-run RAND=session TRUST=webpki TRANSPORT=tcp-nonblocking ROLE=both SUITE=aesgcm EXPORTER=on TX_RECORD=16384 HASH=on SCRAM=on X509_FIELDS=on OPENSSL_API=3 O=2
