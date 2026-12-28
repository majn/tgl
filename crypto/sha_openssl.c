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

#if !defined(TGL_AVOID_OPENSSL) && !defined(TGL_USE_COMMONCRYPTO)

#include <openssl/sha.h>
#include <stdlib.h>
#include <string.h>

#include "sha.h"

void TGLC_sha1 (const unsigned char *d, size_t n, unsigned char *md) {
  SHA1 (d, n, md);
}
void TGLC_sha256 (const unsigned char *d, size_t n, unsigned char *md) {
  SHA256 (d, n, md);
}

struct TGLC_sha256_ctx {
  SHA256_CTX ctx;
};

TGLC_sha256_ctx *TGLC_sha256_ctx_new (void) {
  TGLC_sha256_ctx *ret = malloc (sizeof (*ret));
  if (!ret) { return NULL; }
  SHA256_Init (&ret->ctx);
  return ret;
}

void TGLC_sha256_ctx_update (TGLC_sha256_ctx *ctx, const unsigned char *d, size_t n) {
  SHA256_Update (&ctx->ctx, d, n);
}

void TGLC_sha256_ctx_final (TGLC_sha256_ctx *ctx, unsigned char md[32]) {
  SHA256_Final (md, &ctx->ctx);
}

void TGLC_sha256_ctx_free (TGLC_sha256_ctx *ctx) {
  if (!ctx) { return; }
  memset (ctx, 0, sizeof (*ctx));
  free (ctx);
}

#endif
