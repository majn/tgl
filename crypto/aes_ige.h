#ifndef __TGL_CRYPTO_AES_IGE_H__
#define __TGL_CRYPTO_AES_IGE_H__

#include <stddef.h>
#include <string.h>

#include "aes.h"
#include "tools.h"

typedef int (*tgl_aes_ige_block_fn) (void *ctx, int encrypt,
    const unsigned char *in, unsigned char *out);

static void tgl_aes_ige_xor (const unsigned char *in, const unsigned char *with,
                             unsigned char *out) {
  int i;
  for (i = 0; i < TGLC_AES_BLOCK_BYTES; ++i) {
    out[i] = in[i] ^ with[i];
  }
}

static void tgl_aes_ige_encrypt (const unsigned char *in, unsigned char *out,
                                 size_t n_blocks, unsigned char *ivec,
                                 void *ctx, tgl_aes_ige_block_fn block) {
  unsigned char buf[2 * TGLC_AES_BLOCK_BYTES];
  unsigned char *prev_x = buf;
  unsigned char *cur_x = buf + TGLC_AES_BLOCK_BYTES;
  memcpy (prev_x, ivec + TGLC_AES_BLOCK_BYTES, TGLC_AES_BLOCK_BYTES);
  const unsigned char *prev_y = ivec;

  unsigned char tmp[TGLC_AES_BLOCK_BYTES];
  size_t i;
  for (i = 0; i < n_blocks; ++i) {
    memcpy (cur_x, in, TGLC_AES_BLOCK_BYTES);
    tgl_aes_ige_xor (in, prev_y, out);
    ensure (block (ctx, 1, out, tmp));
    tgl_aes_ige_xor (tmp, prev_x, out);
    prev_y = out;
    in += TGLC_AES_BLOCK_BYTES;
    out += TGLC_AES_BLOCK_BYTES;
    unsigned char *tmp_x = cur_x;
    cur_x = prev_x;
    prev_x = tmp_x;
  }
  if (n_blocks > 0) {
    memcpy (ivec + TGLC_AES_BLOCK_BYTES, prev_x, TGLC_AES_BLOCK_BYTES);
    memcpy (ivec, prev_y, TGLC_AES_BLOCK_BYTES);
  }
}

static void tgl_aes_ige_decrypt (const unsigned char *in, unsigned char *out,
                                 size_t n_blocks, unsigned char *ivec,
                                 void *ctx, tgl_aes_ige_block_fn block) {
  unsigned char buf[2 * TGLC_AES_BLOCK_BYTES];
  unsigned char *prev_y = buf;
  unsigned char *cur_y = buf + TGLC_AES_BLOCK_BYTES;
  memcpy (prev_y, ivec, TGLC_AES_BLOCK_BYTES);
  const unsigned char *prev_x = ivec + TGLC_AES_BLOCK_BYTES;

  unsigned char tmp[TGLC_AES_BLOCK_BYTES];
  size_t i;
  for (i = 0; i < n_blocks; ++i) {
    memcpy (cur_y, in, TGLC_AES_BLOCK_BYTES);
    tgl_aes_ige_xor (in, prev_x, out);
    ensure (block (ctx, 0, out, tmp));
    tgl_aes_ige_xor (tmp, prev_y, out);
    prev_x = out;
    in += TGLC_AES_BLOCK_BYTES;
    out += TGLC_AES_BLOCK_BYTES;
    unsigned char *tmp_y = cur_y;
    cur_y = prev_y;
    prev_y = tmp_y;
  }
  if (n_blocks > 0) {
    memcpy (ivec, prev_y, TGLC_AES_BLOCK_BYTES);
    memcpy (ivec + TGLC_AES_BLOCK_BYTES, prev_x, TGLC_AES_BLOCK_BYTES);
  }
}

#endif
