// The rsa_pkcs1_exponent proof at a modulus of 256 and of 257 bytes: the
// shortest length at which the exponent 65537 takes rsa_vp1_cpu, and the
// next one, which is no whole number of 8-byte words and so takes
// rsa_mont64_public_exp (https://github.com/c4milo/chapulin/issues/237).
// The other proof's lengths end at 129 bytes and reach neither. A proof
// name is one launch line, so the lengths get their own file, the
// rsa_pkcs1_webpki precedent. The launch line sets CH_RSA_MODULUS_MAX to
// 264, the next whole number of words.
#define N_MIN 256
#define N_MAX 257
#include "rsa_pkcs1_exponent_harness.c"
