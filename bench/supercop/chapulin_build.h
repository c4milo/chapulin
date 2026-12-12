// The defines of the host object that bench/supercop.sh builds inside
// SUPERCOP: -DCH_CPU_RUNTIME, and the library object's default entropy
// pattern, under which the library imports ch_rand_bytes. No ML-KEM or
// ML-DSA source calls ch_rand_bytes. SUPERCOP compiles each file with
// flags of its own, so each file that compiles a library source, and each
// adapter, includes this file first.
#define CH_CPU_RUNTIME 1
#define CH_RAND_EXTERN 1
