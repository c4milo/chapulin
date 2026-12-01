// What a GENERAL_NAME, an OTHERNAME and an EDIPARTYNAME hold, with
// OpenSSL's members at OpenSSL's places (openssl/x509v3.h includes this
// header and states what the layer fills). OpenSSL has no such header:
// the three structs stand in a file of their own so that
// test/openssl_api_agreement.c can read them beside OpenSSL's.
#ifndef OPENSSL_CHAPULIN_GENERAL_NAME_H
#define OPENSSL_CHAPULIN_GENERAL_NAME_H

struct otherName_st {
    ASN1_OBJECT *type_id;
    ASN1_TYPE *value;
};

struct EDIPartyName_st {
    ASN1_STRING *nameAssigner;
    ASN1_STRING *partyName;
};

struct GENERAL_NAME_st {
    int type;
    union {
        char *ptr;
        OTHERNAME *otherName;
        ASN1_IA5STRING *rfc822Name;
        ASN1_IA5STRING *dNSName;
        ASN1_STRING *x400Address;
        X509_NAME *directoryName;
        EDIPARTYNAME *ediPartyName;
        ASN1_IA5STRING *uniformResourceIdentifier;
        ASN1_OCTET_STRING *iPAddress;
        ASN1_OBJECT *registeredID;
        // OpenSSL's older names for the members above.
        ASN1_OCTET_STRING *ip;
        X509_NAME *dirn;
        ASN1_IA5STRING *ia5;
        ASN1_OBJECT *rid;
        ASN1_TYPE *other;
    } d;
};

#endif
