// The declaration of SUPERCOP's include/crypto_declassify.h, for the
// build of `bench/supercop.sh --build`. Under TIMECOP the call marks
// bytes as public; elsewhere it does nothing.
#ifndef crypto_declassify_h
#define crypto_declassify_h

extern void crypto_declassify(const void *, unsigned long long);

#endif
