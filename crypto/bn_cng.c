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

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "bn.h"
#include "cng.h"
#include <tommath.h>

struct TGLC_bn {
  mp_int v;
};

struct TGLC_bn_ctx {
  char unused;
};

TGLC_bn_ctx *TGLC_bn_ctx_new (void) {
  return (TGLC_bn_ctx *) calloc (1, sizeof (struct TGLC_bn_ctx));
}

void TGLC_bn_ctx_free (TGLC_bn_ctx *ctx) {
  free (ctx);
}

TGLC_bn *TGLC_bn_new (void) {
  TGLC_bn *a = (TGLC_bn *) malloc (sizeof (*a));
  if (!a) { return NULL; }
  if (mp_init (&a->v) != MP_OKAY) {
    free (a);
    return NULL;
  }
  return a;
}

void TGLC_bn_free (TGLC_bn *a) {
  if (!a) { return; }
  mp_clear (&a->v);
  free (a);
}

void TGLC_bn_clear_free (TGLC_bn *a) {
  if (!a) { return; }
  if (a->v.dp) {
    memset (a->v.dp, 0, (size_t) a->v.alloc * sizeof (mp_digit));
  }
  mp_clear (&a->v);
  free (a);
}

int TGLC_bn_cmp (const TGLC_bn *a, const TGLC_bn *b) {
  return (int) mp_cmp (&a->v, &b->v);
}

int TGLC_bn_is_prime (const TGLC_bn *a, int checks, void (*callback) (int, int, void *), TGLC_bn_ctx *ctx, void *cb_arg) {
  mp_bool result = MP_NO;
  int rounds;
  (void) callback;
  (void) ctx;
  (void) cb_arg;

  if (a->v.sign == MP_NEG || mp_cmp_d (&a->v, 2) == MP_LT) {
    return 0;
  }
  rounds = checks > 0 ? checks : 32;
  ensure (mp_prime_is_prime (&a->v, rounds, &result) == MP_OKAY);
  return result == MP_YES ? 1 : 0;
}

int TGLC_bn_bn2bin (const TGLC_bn *a, unsigned char *to) {
  size_t len = mp_ubin_size (&a->v);
  size_t written = 0;
  if (len > 0) {
    ensure (mp_to_ubin (&a->v, to, len, &written) == MP_OKAY);
  }
  return (int) len;
}

TGLC_bn *TGLC_bn_bin2bn (const unsigned char *s, int len, TGLC_bn *ret) {
  TGLC_bn *out = ret;
  if (len < 0) { return NULL; }
  if (!out) {
    out = TGLC_bn_new ();
    if (!out) { return NULL; }
  }
  mp_zero (&out->v);
  if (len > 0) {
    ensure (mp_from_ubin (&out->v, s, (size_t) len) == MP_OKAY);
  }
  return out;
}

int TGLC_bn_set_word (TGLC_bn *a, unsigned long w) {
  mp_set_u64 (&a->v, (uint64_t) w);
  return 1;
}

unsigned long TGLC_bn_get_word (const TGLC_bn *a) {
  if (mp_ubin_size (&a->v) > sizeof (unsigned long)) {
    return ULONG_MAX;
  }
  return mp_get_mag_ul (&a->v);
}

int TGLC_bn_num_bits (const TGLC_bn *a) {
  return mp_count_bits (&a->v);
}

static void bn_binary (TGLC_bn *r, const TGLC_bn *a, const TGLC_bn *b, int op) {
  mp_int t;
  ensure (mp_init (&t) == MP_OKAY);
  ensure ((op ? mp_sub (&a->v, &b->v, &t) : mp_add (&a->v, &b->v, &t)) == MP_OKAY);
  mp_exch (&t, &r->v);
  mp_clear (&t);
}

void TGLC_bn_sub (TGLC_bn *r, const TGLC_bn *a, const TGLC_bn *b) {
  bn_binary (r, a, b, 1);
}

void TGLC_bn_add (TGLC_bn *r, const TGLC_bn *a, const TGLC_bn *b) {
  bn_binary (r, a, b, 0);
}

void TGLC_bn_mul (TGLC_bn *r, const TGLC_bn *a, const TGLC_bn *b, TGLC_bn_ctx *ctx) {
  mp_int t;
  (void) ctx;
  ensure (mp_init (&t) == MP_OKAY);
  ensure (mp_mul (&a->v, &b->v, &t) == MP_OKAY);
  mp_exch (&t, &r->v);
  mp_clear (&t);
}

int TGLC_bn_mod_mul (TGLC_bn *r, const TGLC_bn *a, const TGLC_bn *b, const TGLC_bn *m, TGLC_bn_ctx *ctx) {
  mp_int t;
  (void) ctx;
  if (mp_iszero (&m->v)) { return 0; }
  ensure (mp_init (&t) == MP_OKAY);
  ensure (mp_mulmod (&a->v, &b->v, &m->v, &t) == MP_OKAY);
  mp_exch (&t, &r->v);
  mp_clear (&t);
  return 1;
}

int TGLC_bn_div (TGLC_bn *dv, TGLC_bn *rem, const TGLC_bn *a, const TGLC_bn *d, TGLC_bn_ctx *ctx) {
  mp_int q, r;
  (void) ctx;
  if (mp_iszero (&d->v)) { return 0; }
  ensure (mp_init_multi (&q, &r, NULL) == MP_OKAY);
  ensure (mp_div (&a->v, &d->v, dv ? &q : NULL, rem ? &r : NULL) == MP_OKAY);
  if (dv) { mp_exch (&q, &dv->v); }
  if (rem) { mp_exch (&r, &rem->v); }
  mp_clear_multi (&q, &r, NULL);
  return 1;
}

int TGLC_bn_mod_exp (TGLC_bn *r, const TGLC_bn *a, const TGLC_bn *p, const TGLC_bn *m, TGLC_bn_ctx *ctx) {
  mp_int res;
  (void) ctx;
  if (mp_iszero (&m->v)) { return 0; }
  if (mp_cmp_d (&m->v, 1) == MP_EQ) {
    mp_zero (&r->v);
    return 1;
  }
  if (mp_iszero (&p->v)) {
    mp_set_u64 (&r->v, 1);
    return 1;
  }
  ensure (mp_init (&res) == MP_OKAY);
  ensure (mp_exptmod (&a->v, &p->v, &m->v, &res) == MP_OKAY);
  mp_exch (&res, &r->v);
  mp_clear (&res);
  return 1;
}

#endif
