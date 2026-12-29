/*
    This file is part of tgl-library

    This library is free software; you can redistribute it and/or
    modify it under the terms of the GNU Lesser General Public
    License as published by the Free Software Foundation; either
    version 2.1 of the License, or (at your option) any later version.

    This library is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
    Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public
    License along with this library; if not, write to the Free Software
    Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
*/

#include "config.h"

#ifdef TGL_USE_CNG

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "cng.h"
#include "sha.h"

void tgl_cng_hash_data (BCRYPT_HASH_HANDLE hash, const unsigned char *d, size_t n) {
  while (n > 0) {
    ULONG chunk = n > (size_t) ULONG_MAX ? ULONG_MAX : (ULONG) n;
    ensure (SUCCEEDED (BCryptHashData (hash, (PUCHAR) d, chunk, 0)));
    d += chunk;
    n -= chunk;
  }
}

void tgl_cng_hash (LPCWSTR algorithm, const unsigned char *d, size_t n,
                   unsigned char *md, ULONG md_len) {
  BCRYPT_ALG_HANDLE alg = NULL;
  BCRYPT_HASH_HANDLE hash = NULL;
  PUCHAR obj = NULL;
  ULONG obj_len = 0, cb = 0;

  ensure (SUCCEEDED (BCryptOpenAlgorithmProvider (&alg, algorithm, NULL, 0)));
  ensure (SUCCEEDED (BCryptGetProperty (alg, BCRYPT_OBJECT_LENGTH,
    (PUCHAR) &obj_len, sizeof (obj_len), &cb, 0)));
  obj = (PUCHAR) malloc (obj_len);
  ensure (obj != NULL);
  ensure (SUCCEEDED (BCryptCreateHash (alg, &hash, obj, obj_len, NULL, 0, 0)));
  tgl_cng_hash_data (hash, d, n);
  ensure (SUCCEEDED (BCryptFinishHash (hash, md, md_len, 0)));
  BCryptDestroyHash (hash);
  BCryptCloseAlgorithmProvider (alg, 0);
  free (obj);
}

void TGLC_sha1 (const unsigned char *d, size_t n, unsigned char *md) {
  tgl_cng_hash (BCRYPT_SHA1_ALGORITHM, d, n, md, 20);
}

void TGLC_sha256 (const unsigned char *d, size_t n, unsigned char *md) {
  tgl_cng_hash (BCRYPT_SHA256_ALGORITHM, d, n, md, 32);
}

struct TGLC_sha256_ctx {
  BCRYPT_ALG_HANDLE alg;
  BCRYPT_HASH_HANDLE hash;
  PUCHAR obj;
  ULONG obj_len;
};

TGLC_sha256_ctx *TGLC_sha256_ctx_new (void) {
  TGLC_sha256_ctx *ret = (TGLC_sha256_ctx *) calloc (1, sizeof (*ret));
  ULONG obj_len = 0, cb = 0;
  if (!ret) { return NULL; }
  if (!SUCCEEDED (BCryptOpenAlgorithmProvider (&ret->alg, BCRYPT_SHA256_ALGORITHM, NULL, 0))) {
    free (ret);
    return NULL;
  }
  if (!SUCCEEDED (BCryptGetProperty (ret->alg, BCRYPT_OBJECT_LENGTH,
        (PUCHAR) &obj_len, sizeof (obj_len), &cb, 0))) {
    BCryptCloseAlgorithmProvider (ret->alg, 0);
    free (ret);
    return NULL;
  }
  ret->obj = (PUCHAR) malloc (obj_len);
  ret->obj_len = obj_len;
  if (!ret->obj ||
      !SUCCEEDED (BCryptCreateHash (ret->alg, &ret->hash, ret->obj, obj_len, NULL, 0, 0))) {
    free (ret->obj);
    BCryptCloseAlgorithmProvider (ret->alg, 0);
    free (ret);
    return NULL;
  }
  return ret;
}

void TGLC_sha256_ctx_update (TGLC_sha256_ctx *ctx, const unsigned char *d, size_t n) {
  tgl_cng_hash_data (ctx->hash, d, n);
}

void TGLC_sha256_ctx_final (TGLC_sha256_ctx *ctx, unsigned char md[32]) {
  ensure (SUCCEEDED (BCryptFinishHash (ctx->hash, md, 32, 0)));
  BCryptDestroyHash (ctx->hash);
  ctx->hash = NULL;
}

void TGLC_sha256_ctx_free (TGLC_sha256_ctx *ctx) {
  if (!ctx) { return; }
  if (ctx->hash) { BCryptDestroyHash (ctx->hash); }
  if (ctx->alg) { BCryptCloseAlgorithmProvider (ctx->alg, 0); }
  if (ctx->obj) {
    memset (ctx->obj, 0, ctx->obj_len);
    free (ctx->obj);
  }
  memset (ctx, 0, sizeof (*ctx));
  free (ctx);
}

#endif
