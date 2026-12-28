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

#include <stdlib.h>
#include <string.h>

#include "bn.h"
#include "corecrypto_api.h"
#include "rsa_pem.h"

struct TGLC_rsa {
  TGLC_bn *n;
  TGLC_bn *e;
};

TGLC_rsa *TGLC_rsa_new (unsigned long e, int n_bytes, const unsigned char *n) {
  if (n_bytes <= 0) { return NULL; }
  TGLC_rsa *ret = calloc (1, sizeof (*ret));
  if (!ret) { return NULL; }
  ret->e = TGLC_bn_new ();
  TGLC_bn_set_word (ret->e, e);
  ret->n = TGLC_bn_bin2bn (n, n_bytes, NULL);
  return ret;
}

TGLC_bn *TGLC_rsa_n (TGLC_rsa *key) {
  return key->n;
}

TGLC_bn *TGLC_rsa_e (TGLC_rsa *key) {
  return key->e;
}

void TGLC_rsa_free (TGLC_rsa *key) {
  if (!key) { return; }
  if (key->n) { TGLC_bn_free (key->n); }
  if (key->e) { TGLC_bn_free (key->e); }
  free (key);
}

static char *read_file (FILE *fp, size_t *out_len) {
  size_t cap = 4096;
  size_t len = 0;
  char *buf = malloc (cap);
  if (!buf) { return NULL; }
  for (;;) {
    if (len + 1024 + 1 > cap) {
      cap *= 2;
      char *nb = realloc (buf, cap);
      if (!nb) {
        free (buf);
        return NULL;
      }
      buf = nb;
    }
    size_t r = fread (buf + len, 1, 1024, fp);
    len += r;
    if (r < 1024) {
      if (ferror (fp)) {
        free (buf);
        return NULL;
      }
      break;
    }
  }
  buf[len] = 0;
  *out_len = len;
  return buf;
}

static int b64_val (int c) {
  if (c >= 'A' && c <= 'Z') { return c - 'A'; }
  if (c >= 'a' && c <= 'z') { return c - 'a' + 26; }
  if (c >= '0' && c <= '9') { return c - '0' + 52; }
  if (c == '+') { return 62; }
  if (c == '/') { return 63; }
  return -1;
}

static unsigned char *b64_decode (const char *s, size_t *out_len) {
  size_t cap = strlen (s) / 4 * 3 + 4;
  unsigned char *out = malloc (cap);
  if (!out) { return NULL; }
  size_t n = 0;
  int val = 0;
  int valb = -8;
  const char *p;
  for (p = s; *p; p++) {
    char c = *p;
    if (c == '-') { break; }
    if (c == '\r' || c == '\n' || c == ' ' || c == '\t') { continue; }
    if (c == '=') { break; }
    int v = b64_val ((unsigned char) c);
    if (v < 0) {
      free (out);
      return NULL;
    }
    val = (val << 6) | v;
    valb += 6;
    if (valb >= 0) {
      out[n ++] = (unsigned char) ((val >> valb) & 0xff);
      valb -= 8;
    }
  }
  *out_len = n;
  return out;
}

TGLC_rsa *TGLC_pem_read_RSAPublicKey (FILE *fp) {
  size_t text_len = 0;
  char *text = read_file (fp, &text_len);
  if (!text) { return NULL; }
  const char *rsa_marker = "-----BEGIN RSA PUBLIC KEY-----";
  const char *spki_marker = "-----BEGIN PUBLIC KEY-----";
  const char *marker = strstr (text, rsa_marker);
  size_t marker_len = strlen (rsa_marker);
  if (!marker) {
    marker = strstr (text, spki_marker);
    marker_len = strlen (spki_marker);
  }
  if (!marker) {
    free (text);
    return NULL;
  }
  const char *body = marker + marker_len;
  size_t der_len = 0;
  unsigned char *der = b64_decode (body, &der_len);
  free (text);
  if (!der) { return NULL; }
  size_t units = CC_N_OF_BYTES (der_len);
  size_t sz = CC_RSA_PUB_CTX_SIZE (units);
  ccrsa_pub_ctx_t key = calloc (1, sz);
  if (!key) {
    free (der);
    return NULL;
  }
  key->n = units;
  int rv = ccrsa_import_pub (key, der_len, der);
  free (der);
  if (rv != 0) {
    free (key);
    return NULL;
  }
  uint8_t modbuf[1024];
  uint8_t expbuf[1024];
  size_t modlen = sizeof (modbuf);
  size_t explen = sizeof (expbuf);
  rv = ccrsa_get_pubkey_components (key, modbuf, &modlen, expbuf, &explen);
  free (key);
  if (rv != 0) { return NULL; }
  TGLC_bn *n = TGLC_bn_bin2bn (modbuf, (int) modlen, NULL);
  TGLC_bn *e = TGLC_bn_bin2bn (expbuf, (int) explen, NULL);
  if (!n || !e) {
    TGLC_bn_free (n);
    TGLC_bn_free (e);
    return NULL;
  }
  TGLC_rsa *ret = calloc (1, sizeof (*ret));
  if (!ret) {
    TGLC_bn_free (n);
    TGLC_bn_free (e);
    return NULL;
  }
  ret->n = n;
  ret->e = e;
  return ret;
}

#endif
