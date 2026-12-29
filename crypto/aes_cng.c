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

#include <stdlib.h>
#include <string.h>

#include "aes.h"
#include "aes_ige.h"
#include "cng.h"

#define AES_BLOCK_BYTES TGLC_AES_BLOCK_BYTES
#define AES_CTR_BATCH_BLOCKS 64

typedef struct aes_cng_ctx {
  BCRYPT_ALG_HANDLE alg;
  BCRYPT_KEY_HANDLE key;
  PUCHAR obj;
  ULONG obj_len;
} aes_cng_ctx;

static int aes_cng_open (aes_cng_ctx *c, const unsigned char *key_bytes) {
  ULONG obj_len = 0, cb = 0;
  memset (c, 0, sizeof (*c));
  if (!SUCCEEDED (BCryptOpenAlgorithmProvider (&c->alg, BCRYPT_AES_ALGORITHM, NULL, 0))) {
    return 0;
  }
  if (!SUCCEEDED (BCryptSetProperty (c->alg, BCRYPT_CHAINING_MODE,
        (PUCHAR) BCRYPT_CHAIN_MODE_ECB, sizeof (BCRYPT_CHAIN_MODE_ECB), 0))) {
    BCryptCloseAlgorithmProvider (c->alg, 0);
    return 0;
  }
  if (!SUCCEEDED (BCryptGetProperty (c->alg, BCRYPT_OBJECT_LENGTH,
        (PUCHAR) &obj_len, sizeof (obj_len), &cb, 0))) {
    BCryptCloseAlgorithmProvider (c->alg, 0);
    return 0;
  }
  c->obj = (PUCHAR) malloc (obj_len);
  c->obj_len = obj_len;
  if (!c->obj) {
    BCryptCloseAlgorithmProvider (c->alg, 0);
    return 0;
  }
  if (!SUCCEEDED (BCryptGenerateSymmetricKey (c->alg, &c->key, c->obj, obj_len,
        (PUCHAR) key_bytes, TGLC_AES_KEY_BYTES, 0))) {
    free (c->obj);
    BCryptCloseAlgorithmProvider (c->alg, 0);
    return 0;
  }
  return 1;
}

static void aes_cng_close (aes_cng_ctx *c) {
  if (c->key) { BCryptDestroyKey (c->key); }
  if (c->alg) { BCryptCloseAlgorithmProvider (c->alg, 0); }
  if (c->obj) {
    memset (c->obj, 0, c->obj_len);
    free (c->obj);
  }
  memset (c, 0, sizeof (*c));
}

static int aes_cng_block (aes_cng_ctx *c, int encrypt, const unsigned char *in, unsigned char *out) {
  ULONG cb = 0;
  NTSTATUS st;
  if (encrypt) {
    st = BCryptEncrypt (c->key, (PUCHAR) in, AES_BLOCK_BYTES, NULL, NULL, 0,
                        out, AES_BLOCK_BYTES, &cb, 0);
  } else {
    st = BCryptDecrypt (c->key, (PUCHAR) in, AES_BLOCK_BYTES, NULL, NULL, 0,
                        out, AES_BLOCK_BYTES, &cb, 0);
  }
  return SUCCEEDED (st) && cb == AES_BLOCK_BYTES;
}

void TGLC_aes_set_encrypt_key (const unsigned char *userKey, const int bits, TGLC_aes_key *key) {
  ensure (bits == TGLC_AES_KEY_BYTES * 8);
  memcpy (key->key, userKey, TGLC_AES_KEY_BYTES);
}

void TGLC_aes_set_decrypt_key (const unsigned char *userKey, const int bits, TGLC_aes_key *key) {
  TGLC_aes_set_encrypt_key (userKey, bits, key);
}

static int aes_cng_ige_block (void *ctx, int encrypt,
                              const unsigned char *in, unsigned char *out) {
  return aes_cng_block ((aes_cng_ctx *) ctx, encrypt, in, out);
}

void TGLC_aes_ige_encrypt (const unsigned char *in, unsigned char *out, size_t length,
                           const TGLC_aes_key *key, unsigned char *ivec, const int enc) {
  aes_cng_ctx ctx;
  ensure (!(length % AES_BLOCK_BYTES));
  ensure (aes_cng_open (&ctx, key->key));
  if (enc) {
    tgl_aes_ige_encrypt (in, out, length / AES_BLOCK_BYTES, ivec, &ctx, aes_cng_ige_block);
  } else {
    tgl_aes_ige_decrypt (in, out, length / AES_BLOCK_BYTES, ivec, &ctx, aes_cng_ige_block);
  }
  aes_cng_close (&ctx);
}

struct TGLC_aes_ctr_ctx {
  aes_cng_ctx aes;
  unsigned char counter[AES_BLOCK_BYTES];
  unsigned char ks[AES_BLOCK_BYTES];
  size_t ks_len;
  size_t ks_pos;
};

TGLC_aes_ctr_ctx *TGLC_aes_ctr_new (const unsigned char key[TGLC_AES_KEY_BYTES], const unsigned char iv[TGLC_AES_BLOCK_BYTES]) {
  TGLC_aes_ctr_ctx *ret = (TGLC_aes_ctr_ctx *) calloc (1, sizeof (*ret));
  if (!ret) { return NULL; }
  if (!aes_cng_open (&ret->aes, key)) {
    free (ret);
    return NULL;
  }
  memcpy (ret->counter, iv, AES_BLOCK_BYTES);
  ret->ks_len = 0;
  ret->ks_pos = 0;
  return ret;
}

static void ctr_increment (unsigned char counter[AES_BLOCK_BYTES]) {
  int i;
  for (i = AES_BLOCK_BYTES - 1; i >= 0; --i) {
    if (++counter[i] != 0) { break; }
  }
}

void TGLC_aes_ctr_run (TGLC_aes_ctr_ctx *ctx, const unsigned char *in, unsigned char *out, size_t length) {
  size_t off = 0;
  while (off < length) {
    if (ctx->ks_pos < ctx->ks_len) {
      size_t take = ctx->ks_len - ctx->ks_pos;
      if (take > length - off) { take = length - off; }
      size_t i;
      for (i = 0; i < take; ++i) {
        out[off + i] = in[off + i] ^ ctx->ks[ctx->ks_pos + i];
      }
      ctx->ks_pos += take;
      off += take;
    } else {
      unsigned char ctr[AES_CTR_BATCH_BLOCKS * AES_BLOCK_BYTES];
      unsigned char stream[AES_CTR_BATCH_BLOCKS * AES_BLOCK_BYTES];
      size_t remaining = length - off;
      size_t blocks = (remaining + AES_BLOCK_BYTES - 1) / AES_BLOCK_BYTES;
      if (blocks > AES_CTR_BATCH_BLOCKS) { blocks = AES_CTR_BATCH_BLOCKS; }
      size_t b;
      for (b = 0; b < blocks; ++b) {
        memcpy (ctr + b * AES_BLOCK_BYTES, ctx->counter, AES_BLOCK_BYTES);
        ctr_increment (ctx->counter);
      }
      ULONG cb = 0;
      ensure (SUCCEEDED (BCryptEncrypt (ctx->aes.key, ctr, (ULONG) (blocks * AES_BLOCK_BYTES),
        NULL, NULL, 0, stream, (ULONG) (blocks * AES_BLOCK_BYTES), &cb, 0)));
      ensure (cb == blocks * AES_BLOCK_BYTES);
      size_t bytes = blocks * AES_BLOCK_BYTES;
      if (bytes > remaining) {
        size_t extra = bytes - remaining;
        /* Keystream bytes for the last partial block are saved for the next call. */
        memcpy (ctx->ks, stream + remaining, extra);
        ctx->ks_len = extra;
        ctx->ks_pos = 0;
        bytes = remaining;
      }
      size_t i;
      for (i = 0; i < bytes; ++i) {
        out[off + i] = in[off + i] ^ stream[i];
      }
      off += bytes;
    }
  }
}

void TGLC_aes_ctr_free (TGLC_aes_ctr_ctx *ctx) {
  if (!ctx) { return; }
  aes_cng_close (&ctx->aes);
  memset (ctx, 0, sizeof (*ctx));
  free (ctx);
}

#endif
