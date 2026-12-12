// Lab only, never merged: loops one PQC operation of OpenSSL through its
// public EVP calls, for a profiler that names functions. argv: op
// (keygen|sign|verify|kem_keygen|encaps|decaps), count.
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static EVP_PKEY *generate(const char *name) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    EVP_PKEY *key = NULL;
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_generate(ctx, &key) <= 0) {
        fprintf(stderr, "keygen %s failed\n", name);
        exit(1);
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        return 2;
    }
    const char *op = argv[1];
    long count = strtol(argv[2], NULL, 0);
    unsigned char msg[32] = {2}, sig[4627], ct[1088], ss[32];
    size_t sig_len = sizeof sig, ct_len = sizeof ct, ss_len = sizeof ss;
    EVP_PKEY *dsa = generate("ML-DSA-87");
    EVP_PKEY *kem = generate("ML-KEM-768");
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (EVP_DigestSignInit_ex(md, NULL, NULL, NULL, NULL, dsa, NULL) <= 0 ||
        EVP_DigestSign(md, sig, &sig_len, msg, sizeof msg) <= 0) {
        fprintf(stderr, "sign failed\n");
        return 1;
    }
    EVP_PKEY_CTX *kc = EVP_PKEY_CTX_new_from_pkey(NULL, kem, NULL);
    if (EVP_PKEY_encapsulate_init(kc, NULL) <= 0 ||
        EVP_PKEY_encapsulate(kc, ct, &ct_len, ss, &ss_len) <= 0) {
        fprintf(stderr, "encaps failed\n");
        return 1;
    }
    unsigned acc = 0;
    for (long i = 0; i < count; i++) {
        if (strcmp(op, "keygen") == 0) {
            EVP_PKEY *k = generate("ML-DSA-87");
            EVP_PKEY_free(k);
        } else if (strcmp(op, "sign") == 0) {
            size_t n = sizeof sig;
            EVP_MD_CTX_reset(md);
            EVP_DigestSignInit_ex(md, NULL, NULL, NULL, NULL, dsa, NULL);
            acc += (unsigned)EVP_DigestSign(md, sig, &n, msg, sizeof msg);
        } else if (strcmp(op, "verify") == 0) {
            EVP_MD_CTX_reset(md);
            EVP_DigestVerifyInit_ex(md, NULL, NULL, NULL, NULL, dsa, NULL);
            acc += (unsigned)EVP_DigestVerify(md, sig, sig_len, msg, sizeof msg);
        } else if (strcmp(op, "kem_keygen") == 0) {
            EVP_PKEY *k = generate("ML-KEM-768");
            EVP_PKEY_free(k);
        } else if (strcmp(op, "encaps") == 0) {
            size_t a = sizeof ct, b = sizeof ss;
            EVP_PKEY_encapsulate_init(kc, NULL);
            acc += (unsigned)EVP_PKEY_encapsulate(kc, ct, &a, ss, &b);
        } else {
            size_t b = sizeof ss;
            EVP_PKEY_decapsulate_init(kc, NULL);
            acc += (unsigned)EVP_PKEY_decapsulate(kc, ss, &b, ct, ct_len);
        }
    }
    printf("%u\n", acc);
    return 0;
}
