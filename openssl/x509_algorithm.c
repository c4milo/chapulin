// An AlgorithmIdentifier of a certificate: X509_ALGOR_get0. Contracts in
// openssl/x509.h and x509_object.h.
//
// chapulin's readers give an algorithm's identifier and the whole TLV of
// its parameters (x509_fields.h). The layer reads no byte of the
// parameters. It compares them with a NULL's two bytes, and asks
// chapulin's readers whether they are one OBJECT IDENTIFIER or one
// SEQUENCE.
#include <string.h>

#include <openssl/asn1.h>
#include <openssl/x509.h>

#include "x509_object.h"

// The whole TLV of a NULL (X.690 section 8.8).
static const uint8_t null_tlv[] = {0x05, 0x00};

// 1 where parameters are an OBJECT IDENTIFIER, whose content *oid then
// is. chapulin's readers give parameters of one TLV and no byte after
// it, so the one item of the list is the whole of them.
static int parameters_are_object(const ch_x509_range *parameters, ch_x509_range *oid) {
    ch_x509_range rest = *parameters;
    return ch_x509_object_next(&rest, oid) == 1;
}

// The type of parameters that are no NULL and no OBJECT IDENTIFIER.
static int parameters_tlv_type(const ch_x509_range *parameters) {
    ch_x509_range content;
    return ch_x509_sequence_open(parameters, &content) == CH_OK ? V_ASN1_SEQUENCE : V_ASN1_OTHER;
}

void x509_algorithm_fill(X509_ALGOR *algorithm, const ch_x509_range *oid,
                         const ch_x509_range *parameters) {
    ch_x509_range object;
    algorithm->algorithm.oid = oid->bytes;
    algorithm->algorithm.oid_len = oid->len;
    algorithm->algorithm.nid = object_nid(oid->bytes, oid->len);
    if (parameters->len == 0) {
        algorithm->parameters_type = V_ASN1_UNDEF;
        return;
    }
    if (parameters->len == sizeof null_tlv &&
        memcmp(parameters->bytes, null_tlv, sizeof null_tlv) == 0) {
        algorithm->parameters_type = V_ASN1_NULL;
        return;
    }
    if (parameters_are_object(parameters, &object)) {
        algorithm->parameters_type = V_ASN1_OBJECT;
        algorithm->parameters_object.oid = object.bytes;
        algorithm->parameters_object.oid_len = object.len;
        algorithm->parameters_object.nid = object_nid(object.bytes, object.len);
        return;
    }
    algorithm->parameters_type = parameters_tlv_type(parameters);
    // A value that chapulin's readers give holds 65,535 bytes at most.
    algorithm->parameters_tlv.length = (int)parameters->len;
    algorithm->parameters_tlv.type = algorithm->parameters_type;
    algorithm->parameters_tlv.data = (unsigned char *)parameters->bytes;
    algorithm->parameters_tlv.flags = 0;
}

// What X509_ALGOR_get0 gives for parameters of a type that is not
// V_ASN1_UNDEF.
static const void *parameters_value(const X509_ALGOR *algor) {
    switch (algor->parameters_type) {
    case V_ASN1_NULL:
        return NULL;
    case V_ASN1_OBJECT:
        return &algor->parameters_object;
    default:
        return &algor->parameters_tlv;
    }
}

void X509_ALGOR_get0(const ASN1_OBJECT **paobj, int *pptype, const void **ppval,
                     const X509_ALGOR *algor) {
    if (paobj != NULL) {
        *paobj = algor != NULL ? &algor->algorithm : NULL;
    }
    if (pptype == NULL) {
        return;
    }
    *pptype = algor != NULL ? algor->parameters_type : V_ASN1_UNDEF;
    if (ppval != NULL && *pptype != V_ASN1_UNDEF) {
        *ppval = parameters_value(algor);
    }
}
