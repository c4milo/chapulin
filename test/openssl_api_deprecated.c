// The marks of OpenSSL's deprecated declarations, as a program reads
// them (openssl/macros.h). The Makefile's openssl-api-check compiles this
// file with -Werror five ways, and each verdict is OpenSSL's:
//   - with OPENSSL_API_COMPAT at 1.1.1, as PostgreSQL asks, it compiles;
//   - with OPENSSL_NO_DEPRECATED at 1.1.1 too, it still compiles;
//   - at the line's own level, DH_free carries its mark and the compile
//     fails;
//   - with OPENSSL_NO_DEPRECATED at that level, dh.h leaves DH_free out
//     and the compile fails;
//   - with OPENSSL_API_COMPAT above the line, macros.h stops the compile.
// It runs nothing.
#include <openssl/dh.h>

void deprecated_free(DH *dh);

void deprecated_free(DH *dh) {
    DH_free(dh);
}
