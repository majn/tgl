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

    Copyright Ben Wiederhake 2015
*/

#include "config.h"

#ifdef TGL_AVOID_OPENSSL

/* Marginally speed up compilation */
#define GCRYPT_NO_MPI_MACROS
/* Fail-fast when something becomes deprecated. */
#define GCRYPT_NO_DEPRECATED

#include <string.h>
#include <stdlib.h>
#include <gcrypt.h>

#include "sha.h"

void TGLC_sha1 (const unsigned char *d, size_t n, unsigned char *md) {
  gcry_md_hash_buffer (GCRY_MD_SHA1, md, d, n);
}
void TGLC_sha256 (const unsigned char *d, size_t n, unsigned char *md) {
  gcry_md_hash_buffer (GCRY_MD_SHA256, md, d, n);
}

struct TGLC_sha256_ctx {
  gcry_md_hd_t hd;
};

TGLC_sha256_ctx *TGLC_sha256_ctx_new (void) {
  TGLC_sha256_ctx *ret = malloc (sizeof (*ret));
  if (!ret) { return NULL; }
  if (gcry_md_open (&ret->hd, GCRY_MD_SHA256, 0) != 0) {
    free (ret);
    return NULL;
  }
  return ret;
}

void TGLC_sha256_ctx_update (TGLC_sha256_ctx *ctx, const unsigned char *d, size_t n) {
  gcry_md_write (ctx->hd, d, n);
}

void TGLC_sha256_ctx_final (TGLC_sha256_ctx *ctx, unsigned char md[32]) {
  memcpy (md, gcry_md_read (ctx->hd, GCRY_MD_SHA256), 32);
}

void TGLC_sha256_ctx_free (TGLC_sha256_ctx *ctx) {
  if (!ctx) { return; }
  gcry_md_close (ctx->hd);
  free (ctx);
}

#endif
