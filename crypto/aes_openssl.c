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

#include <stdlib.h>
#include <openssl/aes.h>
#include <openssl/evp.h>

#include "aes.h"
#include "meta.h"

typedef char check_struct_sizes[(sizeof (AES_KEY) == sizeof (TGLC_aes_key)) - 1];

TGLC_WRAPPER_ASSOC(aes_key,AES_KEY)

void TGLC_aes_set_encrypt_key (const unsigned char *userKey, const int bits, TGLC_aes_key *key) {
  int success = AES_set_encrypt_key(userKey, bits, unwrap_aes_key (key));
  assert (0 == success);
}

void TGLC_aes_set_decrypt_key (const unsigned char *userKey, const int bits, TGLC_aes_key *key) {
  int success = AES_set_decrypt_key(userKey, bits, unwrap_aes_key (key));
  assert (0 == success);
}

void TGLC_aes_ige_encrypt (const unsigned char *in, unsigned char *out, size_t length, const TGLC_aes_key *key, unsigned char *ivec, const int enc) {
  AES_ige_encrypt (in, out, length, unwrap_aes_key (key), ivec, enc);
}

struct TGLC_aes_ctr_ctx {
  EVP_CIPHER_CTX *ctx;
};

TGLC_aes_ctr_ctx *TGLC_aes_ctr_new (const unsigned char key[32], const unsigned char iv[16]) {
  TGLC_aes_ctr_ctx *ret = malloc (sizeof (*ret));
  if (!ret) { return NULL; }
  ret->ctx = EVP_CIPHER_CTX_new ();
  if (!ret->ctx) { free (ret); return NULL; }
  if (EVP_EncryptInit_ex (ret->ctx, EVP_aes_256_ctr (), NULL, key, iv) != 1) {
    EVP_CIPHER_CTX_free (ret->ctx);
    free (ret);
    return NULL;
  }
  return ret;
}

void TGLC_aes_ctr_run (TGLC_aes_ctr_ctx *ctx, const unsigned char *in, unsigned char *out, size_t length) {
  while (length) {
    int chunk = length > (1 << 30) ? (1 << 30) : (int)length;
    int out_len = 0;
    assert (EVP_EncryptUpdate (ctx->ctx, out, &out_len, in, chunk) == 1);
    assert (out_len == chunk);
    in += chunk;
    out += chunk;
    length -= (size_t)chunk;
  }
}

void TGLC_aes_ctr_free (TGLC_aes_ctr_ctx *ctx) {
  if (!ctx) { return; }
  EVP_CIPHER_CTX_free (ctx->ctx);
  free (ctx);
}

#endif
