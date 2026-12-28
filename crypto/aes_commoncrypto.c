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

#ifdef TGL_USE_COMMONCRYPTO

#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <CommonCrypto/CommonCryptor.h>

#include "aes.h"

#define AES_BLOCK_BYTES 16
#define AES_KEY_BYTES 32

typedef char check_struct_sizes[(sizeof (TGLC_aes_key) == AES_KEY_BYTES) - 1];

void TGLC_aes_set_encrypt_key (const unsigned char *userKey, const int bits, TGLC_aes_key *key) {
  assert (bits == AES_KEY_BYTES * 8);
  memcpy (key->_dummy, userKey, AES_KEY_BYTES);
}

void TGLC_aes_set_decrypt_key (const unsigned char *userKey, const int bits, TGLC_aes_key *key) {
  TGLC_aes_set_encrypt_key (userKey, bits, key);
}

static void aes_ecb_block (CCOperation op, const TGLC_aes_key *key,
                           const unsigned char *in, unsigned char *out) {
  size_t moved = 0;
  CCCryptorStatus status = CCCrypt (op, kCCAlgorithmAES, kCCOptionECBMode,
                                    key->_dummy, AES_KEY_BYTES, NULL,
                                    in, AES_BLOCK_BYTES,
                                    out, AES_BLOCK_BYTES, &moved);
  assert (status == kCCSuccess && moved == AES_BLOCK_BYTES);
}

static void do_xor_block (const unsigned char *in, const unsigned char *with, unsigned char *out) {
  int i;
  for (i = 0; i < AES_BLOCK_BYTES; ++i) {
    out[i] = in[i] ^ with[i];
  }
}

static void do_ige_encrypt (const unsigned char *in, unsigned char *out,
                            size_t n_blocks, const TGLC_aes_key *key, unsigned char *ivec) {
  unsigned char buf[2 * AES_BLOCK_BYTES];
  unsigned char *prev_x = buf;
  unsigned char *cur_x = buf + AES_BLOCK_BYTES;
  memcpy (prev_x, ivec + AES_BLOCK_BYTES, AES_BLOCK_BYTES);
  const unsigned char *prev_y = ivec;

  unsigned char tmp[AES_BLOCK_BYTES];
  size_t i;
  for (i = 0; i < n_blocks; ++i) {
    memcpy (cur_x, in, AES_BLOCK_BYTES);
    do_xor_block (in, prev_y, out);
    aes_ecb_block (kCCEncrypt, key, out, tmp);
    do_xor_block (tmp, prev_x, out);
    prev_y = out;
    in += AES_BLOCK_BYTES;
    out += AES_BLOCK_BYTES;
    unsigned char *tmp_x = cur_x;
    cur_x = prev_x;
    prev_x = tmp_x;
  }
  if (n_blocks > 0) {
    memcpy (ivec + AES_BLOCK_BYTES, prev_x, AES_BLOCK_BYTES);
    memcpy (ivec, prev_y, AES_BLOCK_BYTES);
  }
}

static void do_ige_decrypt (const unsigned char *in, unsigned char *out,
                            size_t n_blocks, const TGLC_aes_key *key, unsigned char *ivec) {
  unsigned char buf[2 * AES_BLOCK_BYTES];
  unsigned char *prev_y = buf;
  unsigned char *cur_y = buf + AES_BLOCK_BYTES;
  memcpy (prev_y, ivec, AES_BLOCK_BYTES);
  const unsigned char *prev_x = ivec + AES_BLOCK_BYTES;

  unsigned char tmp[AES_BLOCK_BYTES];
  size_t i;
  for (i = 0; i < n_blocks; ++i) {
    memcpy (cur_y, in, AES_BLOCK_BYTES);
    do_xor_block (in, prev_x, out);
    aes_ecb_block (kCCDecrypt, key, out, tmp);
    do_xor_block (tmp, prev_y, out);
    prev_x = out;
    in += AES_BLOCK_BYTES;
    out += AES_BLOCK_BYTES;
    unsigned char *tmp_y = cur_y;
    cur_y = prev_y;
    prev_y = tmp_y;
  }
  if (n_blocks > 0) {
    memcpy (ivec, prev_y, AES_BLOCK_BYTES);
    memcpy (ivec + AES_BLOCK_BYTES, prev_x, AES_BLOCK_BYTES);
  }
}

void TGLC_aes_ige_encrypt (const unsigned char *in, unsigned char *out, size_t length,
                           const TGLC_aes_key *key, unsigned char *ivec, const int enc) {
  assert (!(length % AES_BLOCK_BYTES));
  if (enc) {
    do_ige_encrypt (in, out, length / AES_BLOCK_BYTES, key, ivec);
  } else {
    do_ige_decrypt (in, out, length / AES_BLOCK_BYTES, key, ivec);
  }
}

struct TGLC_aes_ctr_ctx {
  CCCryptorRef cryptor;
};

TGLC_aes_ctr_ctx *TGLC_aes_ctr_new (const unsigned char key[32], const unsigned char iv[16]) {
  TGLC_aes_ctr_ctx *ret = malloc (sizeof (*ret));
  if (!ret) { return NULL; }
  CCCryptorStatus status = CCCryptorCreateWithMode (kCCEncrypt, kCCModeCTR,
    kCCAlgorithmAES, ccNoPadding, iv, key, AES_KEY_BYTES,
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
    assert (status == kCCSuccess && moved == chunk);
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
