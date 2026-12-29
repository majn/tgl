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

#ifndef __TGL_CRYPTO_AES_H__
#define __TGL_CRYPTO_AES_H__

#include <stddef.h> /* size_t */

#include "config.h"

#define TGLC_AES_KEY_BYTES 32
#define TGLC_AES_BLOCK_BYTES 16

#if defined(TGL_USE_OPENSSL)
#include <openssl/aes.h>
typedef struct TGLC_aes_key {
  AES_KEY key;
} TGLC_aes_key;
#else
typedef struct TGLC_aes_key {
  unsigned char key[TGLC_AES_KEY_BYTES];
} TGLC_aes_key;
#endif

void TGLC_aes_set_encrypt_key (const unsigned char *userKey, const int bits, TGLC_aes_key *key);
void TGLC_aes_set_decrypt_key (const unsigned char *userKey, const int bits, TGLC_aes_key *key);
void TGLC_aes_ige_encrypt (const unsigned char *in, unsigned char *out, size_t length, const TGLC_aes_key *key, unsigned char *ivec, const int enc);

typedef struct TGLC_aes_ctr_ctx TGLC_aes_ctr_ctx;

TGLC_aes_ctr_ctx *TGLC_aes_ctr_new (const unsigned char key[TGLC_AES_KEY_BYTES], const unsigned char iv[TGLC_AES_BLOCK_BYTES]);
void TGLC_aes_ctr_run (TGLC_aes_ctr_ctx *ctx, const unsigned char *in, unsigned char *out, size_t length);
void TGLC_aes_ctr_free (TGLC_aes_ctr_ctx *ctx);

#endif
