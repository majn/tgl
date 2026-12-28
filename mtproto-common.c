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

    Copyright Nikolay Durov, Andrey Lopatin 2012-2013
              Vitaly Valtman 2013-2015
*/

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#define	_FILE_OFFSET_BITS	64

#include <assert.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#ifdef WIN32
#include <winsock2.h>
#else
#include <netdb.h>
#endif

#include "crypto/aes.h"
#include "crypto/rand.h"
#include "crypto/sha.h"

#include "mtproto-common.h"
#include "tools.h"

#ifdef __APPLE__
#include <mach/clock.h>
#include <mach/mach.h>
#endif

#include <errno.h>

#ifndef O_BINARY
#define O_BINARY 0
#endif

static int __packet_buffer[PACKET_BUFFER_SIZE + 16];
int *tgl_packet_ptr;
int *tgl_packet_buffer = __packet_buffer + 16;

static long long rsa_encrypted_chunks, rsa_decrypted_chunks;

//int verbosity;

#ifndef WIN32
static int get_random_bytes (struct tgl_state *TLS, unsigned char *buf, int n) {
  int r = 0, h = open ("/dev/random", O_RDONLY | O_NONBLOCK);
  if (h >= 0) {
    r = read (h, buf, n);
    if (r > 0) {
      vlogprintf (E_DEBUG, "added %d bytes of real entropy to secure random numbers seed\n", r);
    } else {
      r = 0;
    }
    close (h);
  }

  if (r < n) {
    h = open ("/dev/urandom", O_RDONLY);
    if (h < 0) {
      return r;
    }
    int s = read (h, buf + r, n - r);
    close (h);
    if (s > 0) {
      r += s;
    }
  }

  if (r >= (int) sizeof (long)) {
    *(long *)buf ^= lrand48 ();
    srand48 (*(long *)buf);
  }

  return r;
}
#else
static HCRYPTPROV hCryptoServiceProvider = 0;
static int get_random_bytes (struct tgl_state *TLS, unsigned char *buf, int n) {
	if (hCryptoServiceProvider == 0) {
		/* Crypto init */
		CryptAcquireContextA(&hCryptoServiceProvider, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
	}
	
	if (!CryptGenRandom(hCryptoServiceProvider, n, buf)) {
		return -1;
	}
    
	
	return n;
}
#endif


/* RDTSC */
#if defined(__i386__)
#define HAVE_RDTSC
static __inline__ unsigned long long rdtsc (void) {
  unsigned long long int x;
  __asm__ volatile ("rdtsc" : "=A" (x));
  return x;
}
#elif defined(__x86_64__)
#define HAVE_RDTSC
static __inline__ unsigned long long rdtsc (void) {
  unsigned hi, lo;
  __asm__ __volatile__ ("rdtsc" : "=a"(lo), "=d"(hi));
  return ((unsigned long long) lo) | (((unsigned long long) hi) << 32);
}
#endif

void tgl_prng_seed (struct tgl_state *TLS, const char *password_filename, int password_length) {
  struct timespec T;
  tgl_my_clock_gettime (CLOCK_REALTIME, &T);
  TGLC_rand_add (&T, sizeof (T), 4.0);
#ifdef HAVE_RDTSC
  unsigned long long r = rdtsc ();
  TGLC_rand_add (&r, 8, 4.0);
#endif
  unsigned short p = getpid ();
  TGLC_rand_add (&p, sizeof (p), 0.0);
#ifndef WIN32
  p = getppid ();
  TGLC_rand_add (&p, sizeof (p), 0.0);
#endif
  unsigned char rb[32];
  int s = get_random_bytes (TLS, rb, 32);
  if (s > 0) {
    TGLC_rand_add (rb, s, s);
  }
  memset (rb, 0, sizeof (rb));
  if (password_filename && password_length > 0) {
    int fd = open (password_filename, O_RDONLY | O_BINARY);
    if (fd < 0) {
      vlogprintf (E_WARNING, "Warning: fail to open password file - \"%s\", %s.\n", password_filename, strerror(errno));
    } else {
      unsigned char *a = talloc0 (password_length);
      int l = read (fd, a, password_length);
      if (l < 0) {
        vlogprintf (E_WARNING, "Warning: fail to read password file - \"%s\", %s.\n", password_filename, strerror(errno));
      } else {
        vlogprintf (E_DEBUG, "read %d bytes from password file.\n", l);
        TGLC_rand_add (a, l, l);
      }
      close (fd);
      tfree_secure (a, password_length);
    }
  }
  TLS->TGLC_bn_ctx = TGLC_bn_ctx_new ();
  ensure_ptr (TLS->TGLC_bn_ctx);
}

int tgl_serialize_bignum (TGLC_bn *b, char *buffer, int maxlen) {
  int itslen = TGLC_bn_num_bytes (b);
  int reqlen;
  if (itslen < 254) {
    reqlen = itslen + 1;
  } else {
    reqlen = itslen + 4;
  }
  int newlen = (reqlen + 3) & -4;
  int pad = newlen - reqlen;
  reqlen = newlen;
  if (reqlen > maxlen) {
    return -reqlen;
  }
  if (itslen < 254) {
    *buffer++ = itslen;
  } else {
    *(int *)buffer = (itslen << 8) + 0xfe;
    buffer += 4;
  }
  int l = TGLC_bn_bn2bin (b, (unsigned char *)buffer);
  assert (l == itslen);
  buffer += l;
  while (pad --> 0) {
    *buffer++ = 0;
  }
  return reqlen;
}


long long tgl_do_compute_rsa_key_fingerprint (TGLC_rsa *key) {
  static char tempbuff[4096];
  static unsigned char sha[20]; 
  assert (TGLC_rsa_n (key) && TGLC_rsa_e (key));
  int l1 = tgl_serialize_bignum (TGLC_rsa_n (key), tempbuff, 4096);
  assert (l1 > 0);
  int l2 = tgl_serialize_bignum (TGLC_rsa_e (key), tempbuff + l1, 4096 - l1);
  assert (l2 > 0 && l1 + l2 <= 4096);
  TGLC_sha1 ((unsigned char *)tempbuff, l1 + l2, sha);
  return *(long long *)(sha + 12);
}

void tgl_out_cstring (const char *str, long len) {
  assert (len >= 0 && len < (1 << 24));
  assert ((char *) packet_ptr + len + 8 < (char *) (packet_buffer + PACKET_BUFFER_SIZE));
  char *dest = (char *) packet_ptr;
  if (len < 254) {
    *dest++ = len;
  } else {
    *packet_ptr = (len << 8) + 0xfe;
    dest += 4;
  }
  memcpy (dest, str, len);
  dest += len;
  while ((long) dest & 3) {
    *dest++ = 0;
  }
  packet_ptr = (int *) dest;
}

void tgl_out_cstring_careful (const char *str, long len) {
  assert (len >= 0 && len < (1 << 24));
  assert ((char *) packet_ptr + len + 8 < (char *) (packet_buffer + PACKET_BUFFER_SIZE));
  char *dest = (char *) packet_ptr;
  if (len < 254) {
    dest++;
    if (dest != str) {
      memmove (dest, str, len);
    }
    dest[-1] = len;
  } else {
    dest += 4;
    if (dest != str) {
      memmove (dest, str, len);
    }
    *packet_ptr = (len << 8) + 0xfe;
  }
  dest += len;
  while ((long) dest & 3) {
    *dest++ = 0;
  }
  packet_ptr = (int *) dest;
}


void tgl_out_data (const void *data, long len) {
  assert (len >= 0 && len < (1 << 24) && !(len & 3));
  assert ((char *) packet_ptr + len + 8 < (char *) (packet_buffer + PACKET_BUFFER_SIZE));
  memcpy (packet_ptr, data, len);
  packet_ptr += len >> 2;
}

int *tgl_in_ptr, *tgl_in_end;

int tgl_fetch_bignum (TGLC_bn *x) {
  int l = prefetch_strlen ();
  if (l < 0) {
    return l;
  }
  char *str = fetch_str (l);
  assert (TGLC_bn_bin2bn ((unsigned char *) str, l, x) == x);
  return l;
}

int tgl_pad_rsa_encrypt (struct tgl_state *TLS, char *from, int from_len, char *to, int size, TGLC_bn *N, TGLC_bn *E) {
  int bits = TGLC_bn_num_bits (N);
  assert (bits >= 2041 && bits <= 2048);
  assert (from_len > 0 && from_len <= 144);
  assert (size >= 256);

  unsigned char data[192];
  unsigned char buf[224];
  unsigned char enc[256];
  unsigned char key[32], iv[32], hash[32], hash2[32];
  int i;

  memcpy (data, from, from_len);
  assert (TGLC_rand_bytes (data + from_len, sizeof (data) - from_len) > 0);

  TGLC_bn *x = TGLC_bn_new ();
  TGLC_bn *y = TGLC_bn_new ();
  assert (x && y);

  for (;;) {
    assert (TGLC_rand_bytes (key, sizeof (key)) > 0);
    TGLC_sha256_ctx *h = TGLC_sha256_ctx_new ();
    assert (h);
    TGLC_sha256_ctx_update (h, key, sizeof (key));
    TGLC_sha256_ctx_update (h, data, sizeof (data));
    TGLC_sha256_ctx_final (h, hash);
    TGLC_sha256_ctx_free (h);

    memcpy (buf, data, sizeof (data));
    for (i = 0; i < (int)(sizeof (data) / 2); i++) {
      unsigned char t = buf[i];
      buf[i] = buf[sizeof (data) - 1 - i];
      buf[sizeof (data) - 1 - i] = t;
    }
    memcpy (buf + sizeof (data), hash, sizeof (hash));
    memset (iv, 0, sizeof (iv));

    TGLC_aes_key ak;
    TGLC_aes_set_encrypt_key (key, 256, &ak);
    TGLC_aes_ige_encrypt (buf, enc + 32, sizeof (buf), &ak, iv, 1);
    memset (&ak, 0, sizeof (ak));

    TGLC_sha256 (enc + 32, sizeof (enc) - 32, hash2);
    for (i = 0; i < 32; i++) {
      enc[i] = key[i] ^ hash2[i];
    }

    TGLC_bn_bin2bn (enc, sizeof (enc), x);
    if (TGLC_bn_cmp (x, N) < 0) {
      assert (TGLC_bn_mod_exp (y, x, E, N, TLS->TGLC_bn_ctx) == 1);
      int l = TGLC_bn_num_bytes (y);
      assert (l <= 256);
      memset (to, 0, 256 - l);
      TGLC_bn_bn2bin (y, (unsigned char *) to + 256 - l);
      break;
    }
  }

  memset (key, 0, sizeof (key));
  memset (hash, 0, sizeof (hash));
  memset (hash2, 0, sizeof (hash2));
  memset (enc, 0, sizeof (enc));
  TGLC_bn_free (x);
  TGLC_bn_free (y);
  rsa_encrypted_chunks += 1;
  return 256;
}

int tgl_pad_rsa_decrypt (struct tgl_state *TLS, char *from, int from_len, char *to, int size, TGLC_bn *N, TGLC_bn *D) {
  if (from_len < 0 || from_len > 0x1000 || (from_len & 0xff)) {
    return -1;
  }
  int chunks = (from_len >> 8);
  int bits = TGLC_bn_num_bits (N);
  assert (bits >= 2041 && bits <= 2048);
  assert (size >= chunks * 255);
  int i;
  TGLC_bn *x = TGLC_bn_new ();
  TGLC_bn *y = TGLC_bn_new ();
  assert(x);
  assert(y);
  for (i = 0; i < chunks; i++) {
    ++rsa_decrypted_chunks;
    TGLC_bn_bin2bn ((unsigned char *) from, 256, x);
    assert (TGLC_bn_mod_exp (y, x, D, N, TLS->TGLC_bn_ctx) == 1);
    int l = TGLC_bn_num_bytes (y);
    if (l > 255) {
      TGLC_bn_free (x);
      TGLC_bn_free (y);
      return -1;
    }
    assert (l >= 0 && l <= 255);
    memset (to, 0, 255 - l);
    TGLC_bn_bn2bin (y, (unsigned char *) to + 255 - l);
    to += 255;
  }
  TGLC_bn_free (x);
  TGLC_bn_free (y);
  return chunks * 255;
}

static unsigned char aes_key_raw[32], aes_iv[32];
static TGLC_aes_key aes_key;

void tgl_init_aes_unauth (const char server_nonce[16], const char hidden_client_nonce[32], int encrypt) {
  static unsigned char buffer[64], hash[20];
  memcpy (buffer, hidden_client_nonce, 32);
  memcpy (buffer + 32, server_nonce, 16);
  TGLC_sha1 (buffer, 48, aes_key_raw);
  memcpy (buffer + 32, hidden_client_nonce, 32);
  TGLC_sha1 (buffer, 64, aes_iv + 8);
  memcpy (buffer, server_nonce, 16);
  memcpy (buffer + 16, hidden_client_nonce, 32);
  TGLC_sha1 (buffer, 48, hash);
  memcpy (aes_key_raw + 20, hash, 12);
  memcpy (aes_iv, hash + 12, 8);
  memcpy (aes_iv + 28, hidden_client_nonce, 4);
  if (encrypt) {
    TGLC_aes_set_encrypt_key (aes_key_raw, 32*8, &aes_key);
  } else {
    TGLC_aes_set_decrypt_key (aes_key_raw, 32*8, &aes_key);
  }
  memset (aes_key_raw, 0, sizeof (aes_key_raw));
}

void tgl_init_aes_auth_ex (const char auth_key[256], const char msg_key[16], int encrypt,
                           void *_key, unsigned char iv[32]) {
  TGLC_aes_key *key = _key;
  unsigned char buffer[52], sha256_a[32], sha256_b[32], kr[32];
  int x = encrypt ? 0 : 8;
  //  sha256_a = SHA256 (msg_key + substr (auth_key, x, 36));
  //  sha256_b = SHA256 (substr (auth_key, 40 + x, 36) + msg_key);
  //  aes_key = substr (sha256_a, 0, 8) + substr (sha256_b, 8, 16) + substr (sha256_a, 24, 8);
  //  aes_iv = substr (sha256_b, 0, 8) + substr (sha256_a, 8, 16) + substr (sha256_b, 24, 8);
  memcpy (buffer, msg_key, 16);
  memcpy (buffer + 16, auth_key + x, 36);
  TGLC_sha256 (buffer, 52, sha256_a);

  memcpy (buffer, auth_key + 40 + x, 36);
  memcpy (buffer + 36, msg_key, 16);
  TGLC_sha256 (buffer, 52, sha256_b);

  memcpy (kr, sha256_a, 8);
  memcpy (kr + 8, sha256_b + 8, 16);
  memcpy (kr + 24, sha256_a + 24, 8);
  memcpy (iv, sha256_b, 8);
  memcpy (iv + 8, sha256_a + 8, 16);
  memcpy (iv + 24, sha256_b + 24, 8);

  if (encrypt) {
    TGLC_aes_set_encrypt_key (kr, 32*8, key);
  } else {
    TGLC_aes_set_decrypt_key (kr, 32*8, key);
  }
  memset (kr, 0, sizeof (kr));
  memset (sha256_a, 0, sizeof (sha256_a));
  memset (sha256_b, 0, sizeof (sha256_b));
  memset (buffer, 0, sizeof (buffer));
}

void tgl_init_aes_auth (const char auth_key[256], const char msg_key[16], int encrypt) {
  tgl_init_aes_auth_ex (auth_key, msg_key, encrypt, &aes_key, aes_iv);
}

int tgl_mtproto2_encrypt_message (const char auth_key[256], struct encrypted_message *enc) {
  const int MINSZ = offsetof (struct encrypted_message, message);
  const int UNENCSZ = offsetof (struct encrypted_message, server_salt);
  const int x = 0;

  int enc_len = (MINSZ - UNENCSZ) + enc->msg_len;
  assert (enc->msg_len >= 0 && enc->msg_len <= MAX_MESSAGE_INTS * 4 - 32 && !(enc->msg_len & 3));
  int max_size = MAX_MESSAGE_INTS * 4 + (MINSZ - UNENCSZ);
  int max_pad = max_size - enc_len;
  if (max_pad > 1024) { max_pad = 1024; }

  int pad_len = (16 - (enc_len & 15)) & 15;
  if (pad_len < 12) { pad_len += 16; }
  if (pad_len > max_pad) { return -1; }
  int pad_choices = (max_pad - pad_len) / 16 + 1;
  unsigned char rnd[4];
  if (TGLC_rand_bytes (rnd, sizeof (rnd)) <= 0) { return -1; }
  unsigned int r = (unsigned int)rnd[0] | ((unsigned int)rnd[1] << 8) | ((unsigned int)rnd[2] << 16) | ((unsigned int)rnd[3] << 24);
  pad_len += (int)(r % (unsigned int)pad_choices) * 16;
  assert (pad_len >= 12 && pad_len <= 1024 && ((enc_len + pad_len) & 15) == 0 && enc_len + pad_len <= max_size);
  if (TGLC_rand_bytes ((unsigned char *)&enc->server_salt + enc_len, pad_len) <= 0) { return -1; }

  unsigned char msg_key_large[32];
  TGLC_sha256_ctx *h = TGLC_sha256_ctx_new ();
  if (!h) { return -1; }
  TGLC_sha256_ctx_update (h, (const unsigned char *)auth_key + 88 + x, 32);
  TGLC_sha256_ctx_update (h, (const unsigned char *)&enc->server_salt, enc_len + pad_len);
  TGLC_sha256_ctx_final (h, msg_key_large);
  TGLC_sha256_ctx_free (h);
  memcpy (enc->msg_key, msg_key_large + 8, 16);

  TGLC_aes_key aes_key;
  unsigned char aes_iv[32];
  tgl_init_aes_auth_ex (auth_key, enc->msg_key, 1, &aes_key, aes_iv);
  int res = tgl_pad_aes_encrypt_ex (&aes_key, aes_iv, (char *) &enc->server_salt, enc_len + pad_len, (char *) &enc->server_salt, max_size);
  memset (&aes_key, 0, sizeof (aes_key));
  memset (aes_iv, 0, sizeof (aes_iv));
  return res;
}

int tgl_mtproto2_decrypt_message (const char auth_key[256], struct encrypted_message *enc, int len) {
  const int MINSZ = offsetof (struct encrypted_message, message);
  const int UNENCSZ = offsetof (struct encrypted_message, server_salt);
  const int x = 8;

  if (len < MINSZ) { return -1; }
  int declen = (len - UNENCSZ) & ~15;
  if (declen < MINSZ - UNENCSZ) { return -1; }
  TGLC_aes_key aes_key;
  unsigned char aes_iv[32];
  tgl_init_aes_auth_ex (auth_key, enc->msg_key, 0, &aes_key, aes_iv);
  int l = tgl_pad_aes_decrypt_ex (&aes_key, aes_iv, (char *)&enc->server_salt, declen, (char *)&enc->server_salt, declen);
  memset (&aes_key, 0, sizeof (aes_key));
  memset (aes_iv, 0, sizeof (aes_iv));
  if (l != declen) { return -1; }

  int msg_len = enc->msg_len;
  int pad_len = declen - (MINSZ - UNENCSZ) - msg_len;
  if ((msg_len & 3) || msg_len <= 0 || msg_len > declen - (MINSZ - UNENCSZ) || pad_len < 12 || pad_len > 1024) { return -1; }

  unsigned char msg_key_large[32];
  TGLC_sha256_ctx *h = TGLC_sha256_ctx_new ();
  if (!h) { return -1; }
  TGLC_sha256_ctx_update (h, (const unsigned char *)auth_key + 88 + x, 32);
  TGLC_sha256_ctx_update (h, (const unsigned char *)&enc->server_salt, declen);
  TGLC_sha256_ctx_final (h, msg_key_large);
  TGLC_sha256_ctx_free (h);
  if (memcmp (enc->msg_key, msg_key_large + 8, 16)) { return -1; }
  return 0;
}

int tgl_pad_aes_encrypt (char *from, int from_len, char *to, int size) {
  int padded_size = (from_len + 15) & -16;
  assert (from_len > 0 && padded_size <= size);
  if (from_len < padded_size) {
    assert (TGLC_rand_pseudo_bytes ((unsigned char *) from + from_len, padded_size - from_len) >= 0);
  }
  TGLC_aes_ige_encrypt ((unsigned char *) from, (unsigned char *) to, padded_size, &aes_key, aes_iv, 1);
  return padded_size;
}

int tgl_pad_aes_decrypt (char *from, int from_len, char *to, int size) {
  if (from_len <= 0 || from_len > size || (from_len & 15)) {
    return -1;
  }
  TGLC_aes_ige_encrypt ((unsigned char *) from, (unsigned char *) to, from_len, &aes_key, aes_iv, 0);
  return from_len;
}

/* Per-connection AES unauth init + encrypt/decrypt - avoids data race on
   static aes_key/aes_iv when multiple DCs process DH exchanges simultaneously.
   The caller provides its own key/IV buffers. */
void tgl_init_aes_unauth_ex (const char server_nonce[16], const char hidden_client_nonce[32], int encrypt,
                              void *_key, unsigned char iv[32]) {
  TGLC_aes_key *key = _key;
  unsigned char buf[64], hash[20], kr[32];
  memcpy (buf, hidden_client_nonce, 32);
  memcpy (buf + 32, server_nonce, 16);
  TGLC_sha1 (buf, 48, kr);
  memcpy (buf + 32, hidden_client_nonce, 32);
  TGLC_sha1 (buf, 64, iv + 8);
  memcpy (buf, server_nonce, 16);
  memcpy (buf + 16, hidden_client_nonce, 32);
  TGLC_sha1 (buf, 48, hash);
  memcpy (kr + 20, hash, 12);
  memcpy (iv, hash + 12, 8);
  memcpy (iv + 28, hidden_client_nonce, 4);
  if (encrypt) {
    TGLC_aes_set_encrypt_key (kr, 32*8, key);
  } else {
    TGLC_aes_set_decrypt_key (kr, 32*8, key);
  }
  memset (kr, 0, sizeof (kr));
}

int tgl_pad_aes_encrypt_ex (void *_key, unsigned char iv[32],
                             char *from, int from_len, char *to, int size) {
  TGLC_aes_key *key = _key;
  int padded_size = (from_len + 15) & -16;
  assert (from_len > 0 && padded_size <= size);
  if (from_len < padded_size) {
    assert (TGLC_rand_pseudo_bytes ((unsigned char *) from + from_len, padded_size - from_len) >= 0);
  }
  TGLC_aes_ige_encrypt ((unsigned char *) from, (unsigned char *) to, padded_size, key, iv, 1);
  return padded_size;
}

int tgl_pad_aes_decrypt_ex (void *_key, unsigned char iv[32],
                             char *from, int from_len, char *to, int size) {
  TGLC_aes_key *key = _key;
  if (from_len <= 0 || from_len > size || (from_len & 15)) {
    return -1;
  }
  TGLC_aes_ige_encrypt ((unsigned char *) from, (unsigned char *) to, from_len, key, iv, 0);
  return from_len;
}
