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

#include "cng.h"
#include "kdf.h"

void TGLC_pbkdf2_hmac_sha512 (const unsigned char *password, size_t password_len,
                              const unsigned char *salt, size_t salt_len,
                              unsigned long iterations,
                              unsigned char *out, size_t out_len) {
  BCRYPT_ALG_HANDLE alg = NULL;
  ensure (SUCCEEDED (BCryptOpenAlgorithmProvider (&alg, BCRYPT_SHA512_ALGORITHM, NULL,
    BCRYPT_ALG_HANDLE_HMAC_FLAG)));
  ensure (SUCCEEDED (BCryptDeriveKeyPBKDF2 (alg,
    (PUCHAR) password, (ULONG) password_len,
    (PUCHAR) salt, (ULONG) salt_len,
    (ULONGLONG) iterations,
    out, (ULONG) out_len, 0)));
  BCryptCloseAlgorithmProvider (alg, 0);
}

#endif
