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
#include "tools.h"

#ifdef TGL_USE_COMMONCRYPTO

#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <CommonCrypto/CommonCryptor.h>

#include "aes.h"
#include "aes_ige.h"

#define AES_BLOCK_BYTES TGLC_AES_BLOCK_BYTES

void TGLC_aes_set_encrypt_key (const unsigned char *userKey, const int bits, TGLC_aes_key *key) {
  ensure (bits == TGLC_AES_KEY_BYTES * 8);
  memcpy (key->key, userKey, TGLC_AES_KEY_BYTES);
}

void TGLC_aes_set_decrypt_key (const unsigned char *userKey, const int bits, TGLC_aes_key *key) {
  TGLC_aes_set_encrypt_key (userKey, bits, key);
}

static int aes_ecb_block (void *ctx, int encrypt,
                          const unsigned char *in, unsigned char *out) {
  const TGLC_aes_key *key = (const TGLC_aes_key *) ctx;
  size_t moved = 0;
  CCCryptorStatus status = CCCrypt (encrypt ? kCCEncrypt : kCCDecrypt,
                                    kCCAlgorithmAES, kCCOptionECBMode,
                                    key->key, TGLC_AES_KEY_BYTES, NULL,
                                    in, AES_BLOCK_BYTES,
                                    out, AES_BLOCK_BYTES, &moved);
  return status == kCCSuccess && moved == AES_BLOCK_BYTES;
}

void TGLC_aes_ige_encrypt (const unsigned char *in, unsigned char *out, size_t length,
                           const TGLC_aes_key *key, unsigned char *ivec, const int enc) {
  ensure (!(length % AES_BLOCK_BYTES));
  if (enc) {
    tgl_aes_ige_encrypt (in, out, length / AES_BLOCK_BYTES, ivec, (void *) key, aes_ecb_block);
  } else {
    tgl_aes_ige_decrypt (in, out, length / AES_BLOCK_BYTES, ivec, (void *) key, aes_ecb_block);
  }
}

struct TGLC_aes_ctr_ctx {
  CCCryptorRef cryptor;
};

TGLC_aes_ctr_ctx *TGLC_aes_ctr_new (const unsigned char key[TGLC_AES_KEY_BYTES], const unsigned char iv[TGLC_AES_BLOCK_BYTES]) {
  TGLC_aes_ctr_ctx *ret = malloc (sizeof (*ret));
  if (!ret) { return NULL; }
  CCCryptorStatus status = CCCryptorCreateWithMode (kCCEncrypt, kCCModeCTR,
    kCCAlgorithmAES, ccNoPadding, iv, key, TGLC_AES_KEY_BYTES,
    NULL, 0, 0, kCCModeOptionCTR_BE, &ret->cryptor);
  if (status != kCCSuccess) {
    free (ret);
    return NULL;
  }
  return ret;
}

void TGLC_aes_ctr_run (TGLC_aes_ctr_ctx *ctx, const unsigned char *in, unsigned char *out, size_t length) {
  unsigned char tmp[4096];
  while (length > 0) {
    size_t chunk = length > sizeof (tmp) ? sizeof (tmp) : length;
    memcpy (tmp, in, chunk);
    size_t moved = 0;
    CCCryptorStatus status = CCCryptorUpdate (ctx->cryptor, tmp, chunk, out, chunk, &moved);
    ensure (status == kCCSuccess && moved == chunk);
    in += chunk;
    out += chunk;
    length -= chunk;
  }
}

void TGLC_aes_ctr_free (TGLC_aes_ctr_ctx *ctx) {
  if (!ctx) { return; }
  CCCryptorRelease (ctx->cryptor);
  free (ctx);
}

#endif
