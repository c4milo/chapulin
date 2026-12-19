// The twiddle factors of ML-KEM-768's NTT: mlkem_poly.c's loops read them,
// and in a host object mlkem_vector.c reads them too. Each file that
// includes this header holds its own copy of the two tables, 512 bytes, and
// a device object holds mlkem_poly.c's alone.
//
// MLK_ZETAS[k] = zeta^bitreverse7(k) mod q, reduced to (-q/2, q/2]. zeta =
// 17 is the primitive 256th root fixed by FIPS 203. The forward and inverse
// transforms read entries 1 to 127, one for each block of butterflies, and
// the base multiplication reads entries 64 to 127.
//
// MLK_ZETAS_TWISTED[k] = round(MLK_ZETAS[k] * 2^15 / q), the second
// operand of mlk_barrett_mul (mlkem_poly.c, docs/decisions.md 345). Each
// lies within 16251 in magnitude, so its double fits in 16 bits too.
//
// The inverse NTT ends with a product by MLK_INVNTT_FACTOR = 2^16 / 128 mod q: the 1/128 of its
// seven layers, and the R = 2^16 that undoes the R^-1 of mlk_poly_sums_reduce's reduction.
// MLK_INVNTT_FACTOR_TWISTED = round(512 * 2^15 / q) is its twisted value.
#ifndef CH_MLKEM_ZETAS_H
#define CH_MLKEM_ZETAS_H

#include <stdint.h>

#define MLK_INVNTT_FACTOR 512
#define MLK_INVNTT_FACTOR_TWISTED 5040

static const int16_t MLK_ZETAS[128] = {
    1,     -1600, -749,  -40,   -687,  630,   -1432, 848,   1062,  -1410, 193,  797,   -543,
    -69,   569,   -1583, 296,   -882,  1339,  1476,  -283,  56,    -1089, 1333, 1426,  -1235,
    535,   -447,  -936,  -450,  -1355, 821,   289,   331,   -76,   -1573, 1197, -1025, -1052,
    -1274, 650,   -1352, -816,  632,   -464,  33,    1320,  -1414, -1010, 1435, 807,   452,
    1438,  -461,  1534,  -927,  -682,  -712,  1481,  648,   -855,  -219,  1227, 910,   17,
    -568,  583,   -680,  1637,  723,   -1041, 1100,  1409,  -667,  -48,   233,  756,   -1173,
    -314,  -279,  -1626, 1651,  -540,  -1540, -1482, 952,   1461,  -642,  939,  -1021, -892,
    -941,  733,   -992,  268,   641,   1584,  -1031, -1292, -109,  375,   -780, -1239, 1645,
    1063,  319,   -556,  757,   -1230, 561,   -863,  -735,  -525,  1092,  403,  1026,  1143,
    -1179, -554,  886,   -1607, 1212,  -1455, 1029,  -1219, -394,  885,   -1175};

static const int16_t MLK_ZETAS_TWISTED[128] = {
    10,     -15749, -7373,  -394,   -6762,  6201,   -14095, 8347,  10453,  -13879, 1900,   7845,
    -5345,  -679,   5601,   -15582, 2914,   -8682,  13180,  14529, -2786,  551,    -10719, 13121,
    14036,  -12156, 5266,   -4400,  -9213,  -4429,  -13338, 8081,  2845,   3258,   -748,   -15483,
    11782,  -10089, -10355, -12540, 6398,   -13308, -8032,  6221,  -4567,  325,    12993,  -13918,
    -9942,  14125,  7943,   4449,   14155,  -4538,  15099,  -9125, -6713,  -7008,  14578,  6378,
    -8416,  -2156,  12078,  8957,   167,    -5591,  5739,   -6693, 16113,  7117,   -10247, 10828,
    13869,  -6565,  -472,   2293,   7441,   -11546, -3091,  -2746, -16005, 16251,  -5315,  -15159,
    -14588, 9371,   14381,  -6319,  9243,   -10050, -8780,  -9262, 7215,   -9764,  2638,   6309,
    15592,  -10148, -12717, -1073,  3691,   -7678,  -12196, 16192, 10463,  3140,   -5473,  7451,
    -12107, 5522,   -8495,  -7235,  -5168,  10749,  3967,   10099, 11251,  -11605, -5453,  8721,
    -15818, 11930,  -14322, 10129,  -11999, -3878,  8711,   -11566};

#endif
