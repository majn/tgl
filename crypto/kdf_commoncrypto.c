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
#include <limits.h>
#include <stdint.h>
#include <CommonCrypto/CommonCryptoError.h>
#include <CommonCrypto/CommonKeyDerivation.h>

#include "kdf.h"

void TGLC_pbkdf2_hmac_sha512 (const unsigned char *password, size_t password_len,
                              const unsigned char *salt, size_t salt_len,
                              unsigned long iterations,
                              unsigned char *out, size_t out_len) {
  ensure (iterations <= UINT_MAX);
  ensure (CCKeyDerivationPBKDF (kCCPBKDF2, (const char *) password, password_len,
                                (const uint8_t *) salt, salt_len,
                                kCCPRFHmacAlgSHA512, (uint) iterations,
                                out, out_len) == kCCSuccess);
}

#endif
