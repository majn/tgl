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
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "bn.h"
#include "corecrypto_api.h"

typedef unsigned __int128 u128;

#define BN_UNITS 128

struct TGLC_bn {
  cc_unit d[BN_UNITS];
  int neg;
};

struct TGLC_bn_ctx {
  int dummy;
};

static int bn_is_zero (const TGLC_bn *a) {
  return ccn_bitlen (BN_UNITS, a->d) == 0;
}

static void bn_copy_raw (TGLC_bn *r, const cc_unit *d, int neg) {
  memcpy (r->d, d, sizeof (r->d));
  r->neg = neg && ccn_bitlen (BN_UNITS, r->d) != 0;
}

static void bn_copy (TGLC_bn *r, const TGLC_bn *a) {
  memcpy (r->d, a->d, sizeof (r->d));
  r->neg = a->neg;
}

static void bn_set_zero (TGLC_bn *a) {
  memset (a->d, 0, sizeof (a->d));
  a->neg = 0;
}

TGLC_bn_ctx *TGLC_bn_ctx_new (void) {
  return calloc (1, sizeof (TGLC_bn_ctx));
}

void TGLC_bn_ctx_free (TGLC_bn_ctx *ctx) {
  free (ctx);
}

TGLC_bn *TGLC_bn_new (void) {
  return calloc (1, sizeof (TGLC_bn));
}

void TGLC_bn_free (TGLC_bn *a) {
  free (a);
}

void TGLC_bn_clear_free (TGLC_bn *a) {
  if (!a) { return; }
  volatile cc_unit *p = a->d;
  size_t i;
  for (i = 0; i < BN_UNITS; i++) { p[i] = 0; }
  free (a);
}

int TGLC_bn_cmp (const TGLC_bn *a, const TGLC_bn *b) {
  if (a->neg != b->neg) { return a->neg ? -1 : 1; }
  int c = ccn_cmp (BN_UNITS, a->d, b->d);
  if (c < 0) { c = -1; } else if (c > 0) { c = 1; }
  return a->neg ? -c : c;
}

int TGLC_bn_is_prime (const TGLC_bn *a, int checks, void (*callback) (int, int, void *),
                      TGLC_bn_ctx *ctx, void *cb_arg) {
  (void) checks;
  (void) callback;
  (void) ctx;
  (void) cb_arg;
  if (a->neg) { return 0; }
  int bits = (int) ccn_bitlen (BN_UNITS, a->d);
  if (bits < 2) { return 0; }
  if ((a->d[0] & 1) == 0) {
    return bits == 2 && a->d[0] == 2;
  }
  uint8_t pbuf[BN_UNITS * CC_UNIT_SIZE];
  size_t bytes = (size_t) (bits + 7) / 8;
  ccn_write_uint (BN_UNITS, a->d, bytes, pbuf);
  size_t gp_size = ccdh_gp_size (bytes);
  void *gp = calloc (1, gp_size);
  if (!gp) { return 0; }
  const uint8_t g[1] = { 2 };
  const uint8_t q[1] = { 2 };
  int rv = ccdh_init_gp_from_bytes (gp, CC_N_OF_BYTES (bytes),
                                    bytes, pbuf,
                                    1, g,
                                    1, q, 0);
  free (gp);
  return rv == 0;
}

int TGLC_bn_bn2bin (const TGLC_bn *a, unsigned char *to) {
  int bits = (int) ccn_bitlen (BN_UNITS, a->d);
  int bytes = (bits + 7) / 8;
  if (bytes > 0) {
    ccn_write_uint (BN_UNITS, a->d, (size_t) bytes, to);
  }
  return bytes;
}

TGLC_bn *TGLC_bn_bin2bn (const unsigned char *s, int len, TGLC_bn *ret) {
  int allocated = 0;
  if (!ret) {
    ret = TGLC_bn_new ();
    if (!ret) { return NULL; }
    allocated = 1;
  }
  memset (ret->d, 0, sizeof (ret->d));
  ret->neg = 0;
  if (len > 0) {
    if (ccn_read_uint (BN_UNITS, ret->d, (size_t) len, s) != 0) {
      if (allocated) { TGLC_bn_free (ret); }
      return NULL;
    }
  }
  return ret;
}

int TGLC_bn_set_word (TGLC_bn *a, unsigned long w) {
  if (!a) { return 0; }
  memset (a->d, 0, sizeof (a->d));
  a->d[0] = (cc_unit) w;
  a->neg = 0;
  return 1;
}

unsigned long TGLC_bn_get_word (const TGLC_bn *a) {
  if (a->neg && !bn_is_zero (a)) { return ~(unsigned long) 0; }
  if (ccn_bitlen (BN_UNITS, a->d) > 64) { return ~(unsigned long) 0; }
  return (unsigned long) a->d[0];
}

int TGLC_bn_num_bits (const TGLC_bn *a) {
  return (int) ccn_bitlen (BN_UNITS, a->d);
}

static void bn_addsub (TGLC_bn *r, const TGLC_bn *a, const TGLC_bn *b, int subtract) {
  int bs = b->neg ^ (subtract ? 1 : 0);
  if (bn_is_zero (a)) {
    bn_copy_raw (r, b->d, bs);
    return;
  }
  if (bn_is_zero (b)) {
    bn_copy (r, a);
    return;
  }
  cc_unit tmp[BN_UNITS];
  if (a->neg == bs) {
    ccn_add (BN_UNITS, tmp, a->d, b->d);
    bn_copy_raw (r, tmp, a->neg);
    return;
  }
  int c = ccn_cmp (BN_UNITS, a->d, b->d);
  if (c == 0) {
    bn_set_zero (r);
    return;
  }
  if (c > 0) {
    ccn_sub (BN_UNITS, tmp, a->d, b->d);
    bn_copy_raw (r, tmp, a->neg);
  } else {
    ccn_sub (BN_UNITS, tmp, b->d, a->d);
    bn_copy_raw (r, tmp, bs);
  }
}

void TGLC_bn_sub (TGLC_bn *r, const TGLC_bn *a, const TGLC_bn *b) {
  bn_addsub (r, a, b, 1);
}

void TGLC_bn_add (TGLC_bn *r, const TGLC_bn *a, const TGLC_bn *b) {
  bn_addsub (r, a, b, 0);
}

void TGLC_bn_mul (TGLC_bn *r, const TGLC_bn *a, const TGLC_bn *b, TGLC_bn_ctx *ctx) {
  (void) ctx;
  int abits = (int) ccn_bitlen (BN_UNITS, a->d);
  int bbits = (int) ccn_bitlen (BN_UNITS, b->d);
  if (abits == 0 || bbits == 0) {
    bn_set_zero (r);
    return;
  }
  int na = (abits + 63) / 64;
  int nb = (bbits + 63) / 64;
  ensure (na + nb <= BN_UNITS);
  cc_unit tmp[BN_UNITS];
  memset (tmp, 0, sizeof (tmp));
  int i, j;
  for (i = 0; i < na; i++) {
    u128 carry = 0;
    for (j = 0; j < nb; j++) {
      u128 cur = (u128) a->d[i] * b->d[j] + tmp[i + j] + carry;
      tmp[i + j] = (cc_unit) cur;
      carry = cur >> 64;
    }
    int k = i + nb;
    while (carry && k < BN_UNITS) {
      u128 cur = (u128) tmp[k] + carry;
      tmp[k] = (cc_unit) cur;
      carry = cur >> 64;
      k ++;
    }
  }
  bn_copy_raw (r, tmp, a->neg ^ b->neg);
}

static int bn_div_impl (TGLC_bn *dv, TGLC_bn *rem, const TGLC_bn *a, const TGLC_bn *d) {
  if (bn_is_zero (d)) { return 0; }
  cc_unit q[BN_UNITS];
  cc_unit r[BN_UNITS];
  memset (q, 0, sizeof (q));
  memset (r, 0, sizeof (r));
  if (!bn_is_zero (a)) {
    int bits = (int) ccn_bitlen (BN_UNITS, a->d);
    int bit;
    for (bit = bits - 1; bit >= 0; bit--) {
      cc_unit carry = 0;
      int i;
      for (i = 0; i < BN_UNITS; i++) {
        cc_unit next = r[i] >> 63;
        r[i] = (r[i] << 1) | carry;
        carry = next;
      }
      if ((a->d[bit / 64] >> (bit % 64)) & 1) {
        r[0] |= 1;
      }
      if (ccn_cmp (BN_UNITS, r, d->d) >= 0) {
        ccn_sub (BN_UNITS, r, r, d->d);
        q[bit / 64] |= ((cc_unit) 1) << (bit % 64);
      }
    }
  }
  if (dv) {
    bn_copy_raw (dv, q, bn_is_zero (a) ? 0 : (a->neg ^ d->neg));
  }
  if (rem) {
    bn_copy_raw (rem, r, bn_is_zero (a) ? 0 : a->neg);
  }
  return 1;
}

int TGLC_bn_div (TGLC_bn *dv, TGLC_bn *rem, const TGLC_bn *a, const TGLC_bn *d,
                 TGLC_bn_ctx *ctx) {
  (void) ctx;
  return bn_div_impl (dv, rem, a, d);
}

int TGLC_bn_mod_mul (TGLC_bn *r, const TGLC_bn *a, const TGLC_bn *b,
                     const TGLC_bn *m, TGLC_bn_ctx *ctx) {
  if (bn_is_zero (m)) { return 0; }
  TGLC_bn *prod = TGLC_bn_new ();
  TGLC_bn *rem = TGLC_bn_new ();
  if (!prod || !rem) {
    TGLC_bn_free (prod);
    TGLC_bn_free (rem);
    return 0;
  }
  TGLC_bn_mul (prod, a, b, ctx);
  int ok = bn_div_impl (NULL, rem, prod, m);
  if (ok && rem->neg) {
    TGLC_bn_add (rem, rem, m);
  }
  if (ok) { bn_copy (r, rem); }
  TGLC_bn_free (prod);
  TGLC_bn_free (rem);
  return ok;
}

int TGLC_bn_mod_exp (TGLC_bn *r, const TGLC_bn *a, const TGLC_bn *p,
                     const TGLC_bn *m, TGLC_bn_ctx *ctx) {
  if (bn_is_zero (m)) { return 0; }
  if (m->neg || p->neg) { return 0; }
  if (TGLC_bn_num_bits (m) == 1 && m->d[0] == 1) {
    bn_set_zero (r);
    return 1;
  }
  if (bn_is_zero (p)) {
    TGLC_bn_set_word (r, 1);
    return 1;
  }
  TGLC_bn *base = TGLC_bn_new ();
  if (!base) { return 0; }
  if (!bn_div_impl (NULL, base, a, m)) {
    TGLC_bn_free (base);
    return 0;
  }
  if (base->neg) {
    TGLC_bn_add (base, base, m);
  }
  if (TGLC_bn_num_bits (p) == 1) {
    bn_copy (r, base);
    TGLC_bn_free (base);
    return 1;
  }
  if ((m->d[0] & 1) == 0) {
    TGLC_bn *res = TGLC_bn_new ();
    if (!res) {
      TGLC_bn_free (base);
      return 0;
    }
    TGLC_bn_set_word (res, 1);
    int bits = TGLC_bn_num_bits (p);
    int bit;
    int ok = 1;
    for (bit = bits - 1; bit >= 0 && ok; bit--) {
      ok = TGLC_bn_mod_mul (res, res, res, m, ctx);
      if (ok && ((p->d[bit / 64] >> (bit % 64)) & 1)) {
        ok = TGLC_bn_mod_mul (res, res, base, m, ctx);
      }
    }
    if (ok) { bn_copy (r, res); }
    TGLC_bn_free (base);
    TGLC_bn_free (res);
    return ok;
  }

  int mod_bits = (int) ccn_bitlen (BN_UNITS, m->d);
  int exp_bits = (int) ccn_bitlen (BN_UNITS, p->d);
  size_t mod_bytes = (size_t) (mod_bits + 7) / 8;
  size_t exp_bytes = (size_t) (exp_bits + 7) / 8;
  size_t nmod = CC_N_OF_BYTES (mod_bytes);
  size_t nexp = CC_N_OF_BYTES (exp_bytes);
  size_t n = nmod > nexp ? nmod : nexp;
  size_t sz = CC_RSA_PUB_CTX_SIZE (n);
  ccrsa_pub_ctx_t key = calloc (1, sz);
  if (!key) {
    TGLC_bn_free (base);
    return 0;
  }
  key->n = n;
  uint8_t modbuf[BN_UNITS * CC_UNIT_SIZE];
  uint8_t expbuf[BN_UNITS * CC_UNIT_SIZE];
  ccn_write_uint (BN_UNITS, m->d, mod_bytes, modbuf);
  ccn_write_uint (BN_UNITS, p->d, exp_bytes, expbuf);
  int rv = ccrsa_make_pub (key, exp_bytes, expbuf, mod_bytes, modbuf);
  if (rv != 0) {
    free (key);
    TGLC_bn_free (base);
    return 0;
  }
  cc_unit out[BN_UNITS];
  memset (out, 0, sizeof (out));
  rv = ccrsa_pub_crypt (key, out, base->d);
  free (key);
  TGLC_bn_free (base);
  if (rv != 0) { return 0; }
  memset (r->d, 0, sizeof (r->d));
  memcpy (r->d, out, n * sizeof (cc_unit));
  r->neg = 0;
  return 1;
}

#endif
