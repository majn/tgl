#ifndef __TGL_CRYPTO_CNG_H__
#define __TGL_CRYPTO_CNG_H__

#ifdef TGL_USE_CNG

#include "tools.h"
#include <bcrypt.h>

void tgl_cng_hash_data (BCRYPT_HASH_HANDLE hash, const unsigned char *d, size_t n);
void tgl_cng_hash (LPCWSTR algorithm, const unsigned char *d, size_t n,
                   unsigned char *md, ULONG md_len);

#endif

#endif
