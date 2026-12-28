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

#ifndef __TGL_SRP_H__
#define __TGL_SRP_H__

struct tgl_state;

struct tgl_srp_params {
  const unsigned char *salt1;
  int salt1_len;
  const unsigned char *salt2;
  int salt2_len;
  int g;
  const unsigned char *p;
  int p_len;
  const unsigned char *B;
  int B_len;
};

int tgl_srp_compute_proof (struct tgl_state *TLS, const struct tgl_srp_params *params,
                           const char *password,
                           unsigned char A[256], unsigned char M1[32]);

void tgl_srp_password_hash (const char *password, int password_len,
                            const unsigned char *salt1, int salt1_len,
                            const unsigned char *salt2, int salt2_len,
                            unsigned char out[32]);

#endif
