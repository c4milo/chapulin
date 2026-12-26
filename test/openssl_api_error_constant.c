// What ERRQ_PUT and ERRQ_PUT_SYSTEM take as a text (openssl/error_queue.h,
// INV-96): a string literal that the queue's buffer holds, or NULL. The
// Makefile's openssl-api-check compiles this file as it compiles a source
// of the layer. It must compile as it stands. With REFUSED_TEXT set to 1,
// 2, 3 or 4, the compile must stop at the macro's own message. It runs
// nothing.
#include "error_queue.h"

#include <stddef.h>

static void put_each(const char *parameter, int first) {
    ERRQ_PUT(ERR_LIB_SSL, ERR_R_INTERNAL_ERROR,
             "a text of "
             "two literals");
    ERRQ_PUT(ERR_LIB_SSL, ERR_R_INTERNAL_ERROR, NULL);
    ERRQ_PUT_SYSTEM(1, "a literal");
    ERRQ_PUT_SYSTEM(1, NULL);
    ERRQ_PUT_TEXT(ERR_LIB_SSL, ERR_R_INTERNAL_ERROR, first ? "one literal" : "another");
    ERRQ_PUT_SYSTEM_TEXT(1, parameter);
#ifdef REFUSED_TEXT
    char buffer[] = "bytes of this frame";
    buffer[0] = 'B';
#if REFUSED_TEXT == 1
    ERRQ_PUT(ERR_LIB_SSL, ERR_R_INTERNAL_ERROR, parameter);
#elif REFUSED_TEXT == 2
    ERRQ_PUT(ERR_LIB_SSL, ERR_R_INTERNAL_ERROR, buffer);
#elif REFUSED_TEXT == 3
    ERRQ_PUT_SYSTEM(1, parameter);
#elif REFUSED_TEXT == 4
#define TEXT_OF_64 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    ERRQ_PUT_SYSTEM(1, TEXT_OF_64 TEXT_OF_64 TEXT_OF_64 TEXT_OF_64);
#endif
#endif
}

int main(int argc, char **argv) {
    put_each(argv[0], argc == 1);
    return 0;
}
