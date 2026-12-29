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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cng.h"
#include <wincrypt.h>

#include "bn.h"
#include "rsa_pem.h"

struct TGLC_rsa {
  TGLC_bn *n;
  TGLC_bn *e;
};

TGLC_rsa *TGLC_rsa_new (unsigned long e, int n_bytes, const unsigned char *n) {
  TGLC_rsa *ret = (TGLC_rsa *) calloc (1, sizeof (*ret));
  if (!ret) { return NULL; }
  ret->e = TGLC_bn_new ();
  ret->n = TGLC_bn_new ();
  if (!ret->e || !ret->n) {
    TGLC_bn_free (ret->e);
    TGLC_bn_free (ret->n);
    free (ret);
    return NULL;
  }
  if (!TGLC_bn_set_word (ret->e, e) ||
      !TGLC_bn_bin2bn (n, n_bytes, ret->n)) {
    TGLC_bn_free (ret->e);
    TGLC_bn_free (ret->n);
    free (ret);
    return NULL;
  }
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
  TGLC_bn_clear_free (key->e);
  TGLC_bn_clear_free (key->n);
  free (key);
}

static TGLC_rsa *rsa_from_cng_blob (const void *blob, DWORD blob_len) {
  const BCRYPT_RSAKEY_BLOB *hdr = (const BCRYPT_RSAKEY_BLOB *) blob;
  const unsigned char *p;
  TGLC_rsa *rsa;
  size_t exp_off, mod_off;

  if (blob_len < sizeof (*hdr)) { return NULL; }
  if (hdr->Magic != BCRYPT_RSAPUBLIC_MAGIC) { return NULL; }
  if (hdr->cbPublicExp == 0 || hdr->cbModulus == 0) { return NULL; }
  exp_off = sizeof (*hdr);
  mod_off = exp_off + (size_t) hdr->cbPublicExp;
  if (mod_off + (size_t) hdr->cbModulus > blob_len) { return NULL; }

  rsa = (TGLC_rsa *) calloc (1, sizeof (*rsa));
  if (!rsa) { return NULL; }
  p = (const unsigned char *) blob;
  rsa->e = TGLC_bn_bin2bn (p + exp_off, (int) hdr->cbPublicExp, NULL);
  rsa->n = TGLC_bn_bin2bn (p + mod_off, (int) hdr->cbModulus, NULL);
  if (!rsa->e || !rsa->n) {
    TGLC_rsa_free (rsa);
    return NULL;
  }
  return rsa;
}

static TGLC_rsa *rsa_from_der (const unsigned char *der, DWORD der_len) {
  void *decoded = NULL;
  DWORD decoded_len = 0;
  TGLC_rsa *rsa = NULL;

  if (CryptDecodeObjectEx (X509_ASN_ENCODING, CNG_RSA_PUBLIC_KEY_BLOB,
        der, der_len, CRYPT_DECODE_ALLOC_FLAG, NULL, &decoded, &decoded_len)) {
    rsa = rsa_from_cng_blob (decoded, decoded_len);
    LocalFree (decoded);
    if (rsa) { return rsa; }
  }

  decoded = NULL;
  decoded_len = 0;
  if (CryptDecodeObjectEx (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        X509_PUBLIC_KEY_INFO, der, der_len, CRYPT_DECODE_ALLOC_FLAG, NULL,
        &decoded, &decoded_len)) {
    const CERT_PUBLIC_KEY_INFO *pki = (const CERT_PUBLIC_KEY_INFO *) decoded;
    void *inner = NULL;
    DWORD inner_len = 0;
    if (CryptDecodeObjectEx (X509_ASN_ENCODING, CNG_RSA_PUBLIC_KEY_BLOB,
          pki->PublicKey.pbData, pki->PublicKey.cbData,
          CRYPT_DECODE_ALLOC_FLAG, NULL, &inner, &inner_len)) {
      rsa = rsa_from_cng_blob (inner, inner_len);
      LocalFree (inner);
    }
    LocalFree (decoded);
  }
  return rsa;
}

TGLC_rsa *TGLC_pem_read_RSAPublicKey (FILE *fp) {
  long file_len;
  char *text = NULL;
  size_t text_len;
  char *body;
  char *end;
  DWORD der_len = 0;
  unsigned char *der = NULL;
  TGLC_rsa *rsa = NULL;

  if (!fp) { return NULL; }
  if (fseek (fp, 0, SEEK_END) != 0) { return NULL; }
  file_len = ftell (fp);
  if (file_len <= 0) { return NULL; }
  rewind (fp);
  text = (char *) malloc ((size_t) file_len + 1);
  if (!text) { return NULL; }
  text_len = fread (text, 1, (size_t) file_len, fp);
  text[text_len] = '\0';
  if (text_len == 0) { goto cleanup; }

  body = strstr (text, "-----BEGIN");
  if (body) {
    body = strchr (body, '\n');
    if (!body) { goto cleanup; }
    body++;
  } else {
    body = text;
  }
  end = strstr (body, "-----");
  if (end) { *end = '\0'; }
  if (!CryptStringToBinaryA (body, (DWORD) strlen (body), CRYPT_STRING_BASE64,
        NULL, &der_len, NULL, NULL) || der_len == 0) {
    goto cleanup;
  }
  der = (unsigned char *) malloc (der_len);
  if (!der) { goto cleanup; }
  if (!CryptStringToBinaryA (body, (DWORD) strlen (body), CRYPT_STRING_BASE64,
        der, &der_len, NULL, NULL)) {
    goto cleanup;
  }
  rsa = rsa_from_der (der, der_len);

cleanup:
  free (der);
  free (text);
  return rsa;
}

#endif
