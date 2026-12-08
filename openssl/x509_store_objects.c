// The objects of a store, which X509_STORE_get0_objects gives. Contracts
// in openssl/x509_vfy.h.
//
// OpenSSL's store holds each root and each list as an object from the
// start. The layer's store holds the anchors and the lists that
// chapulin's sessions take (trust_roots.h). It makes an object of each
// only when a program asks for the objects: most programs never do, and
// a system bundle holds more than a hundred roots.
#include "ssl_calls.h"

#include <openssl/x509_vfy.h>

#include "error_queue.h"
#include "x509_crl.h"

struct x509_object_st {
    X509_LOOKUP_TYPE type;
    union {
        X509 *x509;    // X509_LU_X509
        X509_CRL *crl; // X509_LU_CRL
    } data;
};

// Frees an object with its certificate or its list.
static void object_free(void *item) {
    X509_OBJECT *object = item;
    if (object->type == X509_LU_X509) {
        X509_free(object->data.x509);
    } else {
        X509_CRL_free(object->data.crl);
    }
    OPENSSL_free(object);
}

void store_objects_free(X509_STORE *xs) {
    OPENSSL_sk_pop_free((OPENSSL_STACK *)xs->objects, object_free);
}

// Pushes object onto the stack of xs. Returns 1, or 0 with an error
// queued and object freed when memory runs out.
static int push_object(X509_STORE *xs, X509_OBJECT *object) {
    if (OPENSSL_sk_push((OPENSSL_STACK *)xs->objects, object) == 0) {
        object_free(object);
        return 0;
    }
    return 1;
}

// A new object that holds no certificate and no list yet, or NULL with
// an error queued.
static X509_OBJECT *object_new(X509_LOOKUP_TYPE type) {
    X509_OBJECT *object = OPENSSL_zalloc(sizeof *object);
    if (object == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    object->type = type;
    return object;
}

// Adds an object of each root of xs that the stack holds none of.
// Returns 1, or 0 with an error queued when memory runs out: the stack
// then holds the roots before that one.
static int add_root_objects(X509_STORE *xs) {
    const trust_roots *roots = &xs->roots;
    while (xs->object_root_count < roots->count) {
        const ch_trust_anchor *anchor = &roots->anchors[xs->object_root_count];
        X509_OBJECT *object = object_new(X509_LU_X509);
        if (object == NULL) {
            return 0;
        }
        // The store took each root only after x509_from_der read it
        // (trust_roots.c), so this read fails for memory alone.
        object->data.x509 = x509_from_der(anchor->certificate, anchor->certificate_len);
        if (object->data.x509 == NULL) {
            OPENSSL_free(object);
            return 0;
        }
        if (!push_object(xs, object)) {
            return 0;
        }
        xs->object_root_count++;
    }
    return 1;
}

// Adds an object of each list of xs that the stack holds none of, as
// add_root_objects adds the roots.
static int add_list_objects(X509_STORE *xs) {
    const trust_roots *roots = &xs->roots;
    while (xs->object_crl_count < roots->crl_count) {
        const ch_crl *list = &roots->crls[xs->object_crl_count];
        X509_OBJECT *object = object_new(X509_LU_CRL);
        if (object == NULL) {
            return 0;
        }
        // chapulin took the list when the store took it.
        object->data.crl = x509_crl_copy(list->der, list->len);
        if (object->data.crl == NULL) {
            OPENSSL_free(object);
            return 0;
        }
        if (!push_object(xs, object)) {
            return 0;
        }
        xs->object_crl_count++;
    }
    return 1;
}

STACK_OF(X509_OBJECT) * X509_STORE_get0_objects(const X509_STORE *xs) {
    // OpenSSL's call reads the store alone. The layer's makes the objects
    // the store lacks. X509_STORE_new allocated the store without const,
    // so the write is defined.
    X509_STORE *store = (X509_STORE *)xs;
    if (store->objects == NULL) {
        store->objects = (STACK_OF(X509_OBJECT) *)OPENSSL_sk_new_null();
        if (store->objects == NULL) {
            return NULL;
        }
    }
    if (add_root_objects(store)) {
        (void)add_list_objects(store);
    }
    return store->objects;
}

X509_LOOKUP_TYPE X509_OBJECT_get_type(const X509_OBJECT *a) {
    return a->type;
}

X509 *X509_OBJECT_get0_X509(const X509_OBJECT *a) {
    return a != NULL && a->type == X509_LU_X509 ? a->data.x509 : NULL;
}

X509_CRL *X509_OBJECT_get0_X509_CRL(const X509_OBJECT *a) {
    return a != NULL && a->type == X509_LU_CRL ? a->data.crl : NULL;
}
