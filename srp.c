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
#include <string.h>
#include <stddef.h>

#include "crypto/bn.h"
#include "crypto/kdf.h"
#include "crypto/rand.h"
#include "crypto/sha.h"
#include "tools.h"
#include "tgl.h"
#include "mtproto-utils.h"
#include "srp.h"

static void srp_hash_salted (const void *data, size_t data_len,
                             const unsigned char *salt, size_t salt_len,
                             unsigned char out[32]) {
  TGLC_sha256_ctx *h = TGLC_sha256_ctx_new ();
  assert (h);
  if (salt_len) { TGLC_sha256_ctx_update (h, salt, salt_len); }
  if (data_len) { TGLC_sha256_ctx_update (h, data, data_len); }
  if (salt_len) { TGLC_sha256_ctx_update (h, salt, salt_len); }
  TGLC_sha256_ctx_final (h, out);
  TGLC_sha256_ctx_free (h);
}

void tgl_srp_password_hash (const char *password, int password_len,
                            const unsigned char *salt1, int salt1_len,
                            const unsigned char *salt2, int salt2_len,
                            unsigned char out[32]) {
  unsigned char buf[32];
  unsigned char dk[64];
  if (password_len < 0) { password_len = 0; }
  srp_hash_salted (password, password_len, salt1, salt1_len, buf);
  srp_hash_salted (buf, sizeof (buf), salt2, salt2_len, buf);
  TGLC_pbkdf2_hmac_sha512 (buf, sizeof (buf), salt1, salt1_len, 100000, dk, sizeof (dk));
  srp_hash_salted (dk, sizeof (dk), salt2, salt2_len, out);
  memset (buf, 0, sizeof (buf));
  memset (dk, 0, sizeof (dk));
}

static void srp_password_hash (const char *password,
                               const unsigned char *salt1, size_t salt1_len,
                               const unsigned char *salt2, size_t salt2_len,
                               unsigned char out[32]) {
  tgl_srp_password_hash (password, (int)strlen (password), salt1, (int)salt1_len, salt2, (int)salt2_len, out);
}

static int srp_bn_to_bytes (TGLC_bn *bn, unsigned char out[256]) {
  int bits = TGLC_bn_num_bits (bn);
  if (bits > 2048) { return -1; }
  int len = (bits + 7) / 8;
  memset (out, 0, 256);
  if (len > 0 && TGLC_bn_bn2bin (bn, out + 256 - len) != len) { return -1; }
  return 0;
}

int tgl_srp_compute_proof (struct tgl_state *TLS, const struct tgl_srp_params *params,
                           const char *password,
                           unsigned char A_bytes[256], unsigned char M1[32]) {
  int res = -1;
  unsigned char x[32];
  unsigned char a_bytes[256];
  unsigned char g_bytes[256], B_bytes[256], S_bytes[256];
  unsigned char u_bytes[32], k_bytes[32], K[32];
  unsigned char h1[32], h2[32], salt1_hash[32], salt2_hash[32];
  enum {
    BN_ZERO, BN_P, BN_G, BN_B, BN_X, BN_A, BN_AA,
    BN_U, BN_K, BN_V, BN_KV, BN_T, BN_EXP, BN_S, BN_COUNT
  };
  TGLC_bn *bn[BN_COUNT];
  int i;

  memset (bn, 0, sizeof (bn));
  memset (a_bytes, 0, sizeof (a_bytes));
  memset (S_bytes, 0, sizeof (S_bytes));
  memset (K, 0, sizeof (K));

  if (params->p_len <= 0 || params->p_len > 256 || params->g < 2 || params->g > 7 ||
      params->B_len < 248 || params->B_len > 256 ||
      params->salt1_len <= 0 || params->salt2_len <= 0) {
    return -1;
  }

  for (i = 0; i < BN_COUNT; i++) {
    bn[i] = TGLC_bn_new ();
    if (!bn[i]) { goto out; }
  }

  srp_password_hash (password, params->salt1, params->salt1_len, params->salt2, params->salt2_len, x);
  if (TGLC_bn_bin2bn (params->p, params->p_len, bn[BN_P]) != bn[BN_P]) { goto out; }
  if (!TGLC_bn_set_word (bn[BN_ZERO], 0)) { goto out; }
  if (!TGLC_bn_set_word (bn[BN_G], (unsigned long)params->g)) { goto out; }
  if (tglmp_check_DH_params (TLS, bn[BN_P], params->g) < 0) { goto out; }
  if (TGLC_bn_bin2bn (params->B, params->B_len, bn[BN_B]) != bn[BN_B]) { goto out; }
  if (TGLC_bn_cmp (bn[BN_ZERO], bn[BN_B]) >= 0 || TGLC_bn_cmp (bn[BN_B], bn[BN_P]) >= 0) { goto out; }
  if (TGLC_bn_bin2bn (x, sizeof (x), bn[BN_X]) != bn[BN_X]) { goto out; }

  if (TGLC_rand_bytes (a_bytes, sizeof (a_bytes)) <= 0) { goto out; }
  if (TGLC_bn_bin2bn (a_bytes, sizeof (a_bytes), bn[BN_A]) != bn[BN_A]) { goto out; }
  if (TGLC_bn_num_bits (bn[BN_A]) == 0) { goto out; }
  if (!TGLC_bn_mod_exp (bn[BN_AA], bn[BN_G], bn[BN_A], bn[BN_P], TLS->TGLC_bn_ctx)) { goto out; }
  if (srp_bn_to_bytes (bn[BN_AA], A_bytes) < 0) { goto out; }
  if (srp_bn_to_bytes (bn[BN_G], g_bytes) < 0) { goto out; }
  if (srp_bn_to_bytes (bn[BN_B], B_bytes) < 0) { goto out; }

  TGLC_sha256_ctx *h = TGLC_sha256_ctx_new ();
  if (!h) { goto out; }
  TGLC_sha256_ctx_update (h, A_bytes, 256);
  TGLC_sha256_ctx_update (h, B_bytes, 256);
  TGLC_sha256_ctx_final (h, u_bytes);
  TGLC_sha256_ctx_free (h);
  if (TGLC_bn_bin2bn (u_bytes, sizeof (u_bytes), bn[BN_U]) != bn[BN_U]) { goto out; }

  h = TGLC_sha256_ctx_new ();
  if (!h) { goto out; }
  TGLC_sha256_ctx_update (h, params->p, params->p_len);
  TGLC_sha256_ctx_update (h, g_bytes, 256);
  TGLC_sha256_ctx_final (h, k_bytes);
  TGLC_sha256_ctx_free (h);
  if (TGLC_bn_bin2bn (k_bytes, sizeof (k_bytes), bn[BN_K]) != bn[BN_K]) { goto out; }

  if (!TGLC_bn_mod_exp (bn[BN_V], bn[BN_G], bn[BN_X], bn[BN_P], TLS->TGLC_bn_ctx)) { goto out; }
  if (!TGLC_bn_mod_mul (bn[BN_KV], bn[BN_V], bn[BN_K], bn[BN_P], TLS->TGLC_bn_ctx)) { goto out; }
  TGLC_bn_sub (bn[BN_T], bn[BN_B], bn[BN_KV]);
  if (TGLC_bn_cmp (bn[BN_T], bn[BN_ZERO]) < 0) {
    TGLC_bn_add (bn[BN_T], bn[BN_T], bn[BN_P]);
  }
  TGLC_bn_mul (bn[BN_EXP], bn[BN_U], bn[BN_X], TLS->TGLC_bn_ctx);
  TGLC_bn_add (bn[BN_EXP], bn[BN_EXP], bn[BN_A]);
  if (!TGLC_bn_mod_exp (bn[BN_S], bn[BN_T], bn[BN_EXP], bn[BN_P], TLS->TGLC_bn_ctx)) { goto out; }
  if (srp_bn_to_bytes (bn[BN_S], S_bytes) < 0) { goto out; }

  TGLC_sha256 (S_bytes, 256, K);
  TGLC_sha256 (params->p, params->p_len, h1);
  TGLC_sha256 (g_bytes, 256, h2);
  for (i = 0; i < 32; i++) { h1[i] ^= h2[i]; }
  TGLC_sha256 (params->salt1, params->salt1_len, salt1_hash);
  TGLC_sha256 (params->salt2, params->salt2_len, salt2_hash);

  h = TGLC_sha256_ctx_new ();
  if (!h) { goto out; }
  TGLC_sha256_ctx_update (h, h1, sizeof (h1));
  TGLC_sha256_ctx_update (h, salt1_hash, sizeof (salt1_hash));
  TGLC_sha256_ctx_update (h, salt2_hash, sizeof (salt2_hash));
  TGLC_sha256_ctx_update (h, A_bytes, 256);
  TGLC_sha256_ctx_update (h, B_bytes, 256);
  TGLC_sha256_ctx_update (h, K, sizeof (K));
  TGLC_sha256_ctx_final (h, M1);
  TGLC_sha256_ctx_free (h);
  res = 0;

out:
  for (i = 0; i < BN_COUNT; i++) {
    if (bn[i]) { TGLC_bn_free (bn[i]); }
  }
  memset (x, 0, sizeof (x));
  memset (a_bytes, 0, sizeof (a_bytes));
  memset (S_bytes, 0, sizeof (S_bytes));
  memset (K, 0, sizeof (K));
  return res;
}
