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

    You should have received a copy of the GNU Lesser General Public License
    along with this library; if not, write to the Free Software Foundation,
    Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
*/

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#include "crypto/aes.h"
#include "crypto/rand.h"
#include "tools.h"
#include "tgl.h"
#include "transport.h"

enum {
  BASE_ABRIDGED = 0,
  BASE_INTERMEDIATE,
  BASE_PADDED_INTERMEDIATE,
  BASE_FULL
};

struct tgl_transport {
  int base;
  int obfuscated;
  TGLC_aes_ctr_ctx *enc;
  TGLC_aes_ctr_ctx *dec;
  unsigned int seq_no;
  unsigned char init[64];
  int init_len;
};

static int transport_base (int type) {
  switch (type) {
  case TGL_TRANSPORT_ABRIDGED:
    return BASE_ABRIDGED;
  case TGL_TRANSPORT_INTERMEDIATE:
    return BASE_INTERMEDIATE;
  case TGL_TRANSPORT_PADDED_INTERMEDIATE:
    return BASE_PADDED_INTERMEDIATE;
  case TGL_TRANSPORT_FULL:
    return BASE_FULL;
  case TGL_TRANSPORT_OBFUSCATED_ABRIDGED:
    return BASE_ABRIDGED;
  case TGL_TRANSPORT_OBFUSCATED_INTERMEDIATE:
    return BASE_INTERMEDIATE;
  case TGL_TRANSPORT_OBFUSCATED_PADDED_INTERMEDIATE:
    return BASE_PADDED_INTERMEDIATE;
  default:
    return -1;
  }
}

static unsigned int read_u32_le (const unsigned char *p) {
  return (unsigned int)p[0] | ((unsigned int)p[1] << 8) | ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
}

static void write_u32_le (unsigned char *p, unsigned int v) {
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
  p[2] = (unsigned char)((v >> 16) & 0xff);
  p[3] = (unsigned char)((v >> 24) & 0xff);
}

struct tgl_transport *tgl_transport_new (int type, int dc_id) {
  int base = transport_base (type);
  if (base < 0) { return NULL; }
  struct tgl_transport *t = calloc (1, sizeof (*t));
  if (!t) { return NULL; }
  t->base = base;
  t->obfuscated = type >= TGL_TRANSPORT_OBFUSCATED_ABRIDGED;

  switch (base) {
  case BASE_ABRIDGED:
    if (!t->obfuscated) { t->init[0] = 0xef; t->init_len = 1; }
    break;
  case BASE_INTERMEDIATE:
    if (!t->obfuscated) {
      write_u32_le (t->init, 0xeeeeeeeeU);
      t->init_len = 4;
    }
    break;
  case BASE_PADDED_INTERMEDIATE:
    if (!t->obfuscated) {
      write_u32_le (t->init, 0xddddddddU);
      t->init_len = 4;
    }
    break;
  case BASE_FULL:
    t->init_len = 0;
    break;
  }

  if (!t->obfuscated) { return t; }

  for (int attempt = 0; attempt < 10; attempt++) {
    assert (TGLC_rand_bytes (t->init, 64) > 0);
    if (t->init[0] == 0xef) { continue; }
    unsigned int first = read_u32_le (t->init);
    if (first == 0x44414548U || first == 0x54534f50U || first == 0x20544547U ||
        first == 0x4954504fU || first == 0xddddddddU || first == 0xeeeeeeeeU ||
        first == 0x02010316U) {
      continue;
    }
    if (read_u32_le (t->init + 4) == 0) { continue; }
    break;
  }
  unsigned int magic = base == BASE_ABRIDGED ? 0xefefefefU :
                       base == BASE_INTERMEDIATE ? 0xeeeeeeeeU : 0xddddddddU;
  write_u32_le (t->init + 56, magic);
  int16_t dc = (int16_t)dc_id;
  t->init[60] = (unsigned char)(dc & 0xff);
  t->init[61] = (unsigned char)((dc >> 8) & 0xff);

  unsigned char rev[64];
  for (int i = 0; i < 64; i++) { rev[i] = t->init[63 - i]; }
  t->enc = TGLC_aes_ctr_new (t->init + 8, t->init + 40);
  t->dec = TGLC_aes_ctr_new (rev + 8, rev + 40);
  if (!t->enc || !t->dec) {
    tgl_transport_free (t);
    return NULL;
  }
  unsigned char encrypted[64];
  TGLC_aes_ctr_run (t->enc, t->init, encrypted, 64);
  memcpy (t->init + 56, encrypted + 56, 8);
  t->init_len = 64;
  return t;
}

void tgl_transport_free (struct tgl_transport *t) {
  if (!t) { return; }
  TGLC_aes_ctr_free (t->enc);
  TGLC_aes_ctr_free (t->dec);
  free (t);
}

int tgl_transport_init_bytes (struct tgl_transport *t, unsigned char out[64]) {
  if (!t) { return -1; }
  memcpy (out, t->init, (size_t)t->init_len);
  return t->init_len;
}

int tgl_transport_encode (struct tgl_transport *t, const void *payload, int len, unsigned char *out, int out_cap) {
  if (!t || !payload || len < 0) { return -1; }
  int frame_len = 0;
  switch (t->base) {
  case BASE_ABRIDGED: {
    if (len & 3) { return -1; }
    int words = len >> 2;
    if (words < 127) {
      if (out_cap < 1 + len) { return -1; }
      out[0] = (unsigned char)words;
      memcpy (out + 1, payload, (size_t)len);
      frame_len = 1 + len;
    } else {
      if (words >= (1 << 24) || out_cap < 4 + len) { return -1; }
      out[0] = 0x7f;
      out[1] = (unsigned char)(words & 0xff);
      out[2] = (unsigned char)((words >> 8) & 0xff);
      out[3] = (unsigned char)((words >> 16) & 0xff);
      memcpy (out + 4, payload, (size_t)len);
      frame_len = 4 + len;
    }
    break;
  }
  case BASE_INTERMEDIATE:
    if (out_cap < 4 + len) { return -1; }
    write_u32_le (out, (unsigned int)len);
    memcpy (out + 4, payload, (size_t)len);
    frame_len = 4 + len;
    break;
  case BASE_PADDED_INTERMEDIATE: {
    unsigned char rnd = 0;
    if (TGLC_rand_bytes (&rnd, 1) <= 0) { return -1; }
    int pad = rnd & 15;
    if (out_cap < 4 + len + pad) { return -1; }
    write_u32_le (out, (unsigned int)(len + pad));
    memcpy (out + 4, payload, (size_t)len);
    if (pad > 0 && TGLC_rand_bytes (out + 4 + len, pad) <= 0) { return -1; }
    frame_len = 4 + len + pad;
    break;
  }
  case BASE_FULL: {
    int total = len + 12;
    if (out_cap < total) { return -1; }
    write_u32_le (out, (unsigned int)total);
    write_u32_le (out + 4, t->seq_no++);
    memcpy (out + 8, payload, (size_t)len);
    uLong crc = crc32 (0L, Z_NULL, 0);
    crc = crc32 (crc, out, (uInt)(8 + len));
    write_u32_le (out + 8 + len, (unsigned int)crc);
    frame_len = total;
    break;
  }
  default:
    return -1;
  }
  if (t->obfuscated) {
    TGLC_aes_ctr_run (t->enc, out, out, (size_t)frame_len);
  }
  return frame_len;
}

int tgl_transport_decrypt (struct tgl_transport *t, unsigned char *data, int len) {
  if (!t || len < 0) { return -1; }
  if (t->obfuscated && len > 0) {
    TGLC_aes_ctr_run (t->dec, data, data, (size_t)len);
  }
  return 0;
}

int tgl_transport_parse_frame (struct tgl_transport *t, const unsigned char *buf, int len,
                               int *consumed, const unsigned char **payload, int *payload_len) {
  if (!t || len < 0 || !consumed || !payload || !payload_len) { return -1; }
  switch (t->base) {
  case BASE_ABRIDGED: {
    if (len < 1) { return 0; }
    unsigned char b0 = buf[0];
    if (b0 >= 1 && b0 <= 0x7e) {
      int plen = (int)b0 * 4;
      if (len < 1 + plen) { return 0; }
      *consumed = 1 + plen;
      *payload = buf + 1;
      *payload_len = plen;
      return 1;
    }
    if (b0 == 0x7f) {
      if (len < 4) { return 0; }
      int plen = ((int)buf[1] | ((int)buf[2] << 8) | ((int)buf[3] << 16)) * 4;
      if (len < 4 + plen) { return 0; }
      *consumed = 4 + plen;
      *payload = buf + 4;
      *payload_len = plen;
      return 1;
    }
    return -1;
  }
  case BASE_INTERMEDIATE:
  case BASE_PADDED_INTERMEDIATE: {
    if (len < 4) { return 0; }
    unsigned int plen = read_u32_le (buf);
    if (plen & 0x80000000U) { return -1; }
    if ((unsigned int)len < 4 + plen) { return 0; }
    *consumed = 4 + (int)plen;
    *payload = buf + 4;
    *payload_len = (int)plen;
    return 1;
  }
  case BASE_FULL: {
    if (len < 4) { return 0; }
    unsigned int total = read_u32_le (buf);
    if (total < 12 || total > (unsigned int)len) { return total < 12 ? -1 : 0; }
    unsigned int expected = read_u32_le (buf + total - 4);
    uLong crc = crc32 (0L, Z_NULL, 0);
    crc = crc32 (crc, buf, (uInt)(total - 4));
    if ((unsigned int)crc != expected) { return -1; }
    *consumed = (int)total;
    *payload = buf + 8;
    *payload_len = (int)total - 12;
    return 1;
  }
  }
  return -1;
}
