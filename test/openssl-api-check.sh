#!/usr/bin/env bash
# The catch target for the violations of the OpenSSL API in
# test/violations/ (INV-80). test/violations.py runs a script by path
# with no arguments and reads its exit status, and a make target is not a
# path, so this is the path. It builds the layer from the sources on
# disk, which are the edited sources while a violation is applied, and
# runs the layer's tests at the 3.x line of the API: a nonzero exit is a
# test objecting.
#
# This runs the first of the two commands make check's check-openssl-api
# target runs (Makefile, OPENSSL_API_AXES), and tools/impact.py runs that
# target for a file of the layer. The command stays on one line, because
# tools/impact_read.py reads it from this file to pair the two.
cd "$(dirname "$0")/.." || exit 1
exec make -s openssl-api-check RAND=session TRUST=webpki TRANSPORT=tcp-nonblocking ROLE=both SUITE=aesgcm EXPORTER=on TX_RECORD=16384 HASH=on SCRAM=on X509_FIELDS=on OPENSSL_API=3
