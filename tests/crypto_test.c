/*
    Self-contained crypto backend tests (no external reference libraries).
*/

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto/aes.h"
#include "crypto/bn.h"
#include "crypto/kdf.h"
#include "crypto/md5.h"
#include "crypto/rand.h"
#include "crypto/rsa_pem.h"
#include "crypto/sha.h"

static int failures = 0;

static void check (int cond, const char *what) {
  if (!cond) {
    fprintf (stderr, "FAIL: %s\n", what);
    failures++;
  }
}

static int hex_val (int c) {
  if (c >= '0' && c <= '9') { return c - '0'; }
  if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
  if (c >= 'A' && c <= 'F') { return c - 'A' + 10; }
  return -1;
}

static size_t hex_decode (const char *hex, unsigned char *out, size_t max) {
  size_t len = strlen (hex);
  if (len & 1) { return 0; }
  size_t n = len / 2;
  if (n > max) { return 0; }
  size_t i;
  for (i = 0; i < n; i++) {
    int hi = hex_val (hex[2 * i]);
    int lo = hex_val (hex[2 * i + 1]);
    if (hi < 0 || lo < 0) { return 0; }
    out[i] = (unsigned char) ((hi << 4) | lo);
  }
  return n;
}

static int buf_eq_hex (const unsigned char *buf, size_t len, const char *hex) {
  unsigned char expected[1024];
  size_t n = hex_decode (hex, expected, sizeof (expected));
  return n == len && memcmp (buf, expected, len) == 0;
}

static TGLC_bn *bn_from_hex (const char *hex) {
  unsigned char buf[1024];
  size_t n = hex_decode (hex, buf, sizeof (buf));
  if (!n) { return NULL; }
  return TGLC_bn_bin2bn (buf, (int) n, NULL);
}

static int bn_eq_hex (const TGLC_bn *a, const char *hex) {
  unsigned char buf[1024];
  unsigned char expected[1024];
  size_t n = hex_decode (hex, expected, sizeof (expected));
  int got = TGLC_bn_bn2bin (a, buf);
  return got == (int) n && memcmp (buf, expected, n) == 0;
}

static void test_hashes (void) {
  const unsigned char msg[] = "The quick brown fox jumps over the lazy dog";
  size_t msg_len = sizeof (msg) - 1;
  unsigned char md[64];

  TGLC_md5 (msg, msg_len, md);
  check (buf_eq_hex (md, 16, "9e107d9d372bb6826bd81d3542a419d6"), "md5");

  TGLC_sha1 (msg, msg_len, md);
  check (buf_eq_hex (md, 20, "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"), "sha1");

  TGLC_sha256 (msg, msg_len, md);
  check (buf_eq_hex (md, 32,
    "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"), "sha256");

  TGLC_sha256_ctx *ctx = TGLC_sha256_ctx_new ();
  check (ctx != NULL, "sha256 ctx alloc");
  if (ctx) {
    TGLC_sha256_ctx_update (ctx, msg, 10);
    TGLC_sha256_ctx_update (ctx, msg + 10, msg_len - 10);
    TGLC_sha256_ctx_final (ctx, md);
    TGLC_sha256_ctx_free (ctx);
    check (buf_eq_hex (md, 32,
      "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"), "sha256 ctx");
  }

  unsigned char dk[64];
  TGLC_pbkdf2_hmac_sha512 ((const unsigned char *) "password", 8,
                           (const unsigned char *) "salt", 4,
                           4096, dk, sizeof (dk));
  check (buf_eq_hex (dk, sizeof (dk),
    "d197b1b33db0143e018b12f3d1d1479e6cdebdcc97c5c0f87f6902e072f457b5"
    "143f30602641b3d55cd335988cb36b84376060ecd532e039b742a239434af2d5"), "pbkdf2");
}

static void test_aes (void) {
  unsigned char key[32], iv[32], in[64], out[64], back[64], work_iv[32];
  int i;
  for (i = 0; i < 32; i++) { key[i] = (unsigned char) i; }
  for (i = 0; i < 32; i++) { iv[i] = (unsigned char) (0x20 + i); }
  for (i = 0; i < 64; i++) { in[i] = (unsigned char) i; }

  TGLC_aes_key ak;
  TGLC_aes_set_encrypt_key (key, 256, &ak);
  memcpy (work_iv, iv, sizeof (work_iv));
  TGLC_aes_ige_encrypt (in, out, sizeof (in), &ak, work_iv, 1);
  check (buf_eq_hex (out, sizeof (out),
    "42e66e1a756cccf5b27acc47523ad074ee39bf54e3db37bbdf415df6b400fca9"
    "77f708327c9e9341cc3dc8efd31e76463daa65b1f0d0252f790d77f1824a662c"), "aes ige encrypt");
  check (buf_eq_hex (work_iv, sizeof (work_iv),
    "3daa65b1f0d0252f790d77f1824a662c303132333435363738393a3b3c3d3e3f"), "aes ige iv");

  TGLC_aes_set_decrypt_key (key, 256, &ak);
  memcpy (work_iv, iv, sizeof (work_iv));
  memcpy (back, out, sizeof (back));
  TGLC_aes_ige_encrypt (back, back, sizeof (back), &ak, work_iv, 0);
  check (memcmp (back, in, sizeof (in)) == 0, "aes ige decrypt in place");

  unsigned char ckey[32], civ[16], pin[64], pout[64], pout2[64];
  for (i = 0; i < 32; i++) { ckey[i] = (unsigned char) (0x40 + i); }
  for (i = 0; i < 16; i++) { civ[i] = (unsigned char) (0x60 + i); }
  for (i = 0; i < 64; i++) { pin[i] = (unsigned char) (0x80 + i); }
  TGLC_aes_ctr_ctx *ctx = TGLC_aes_ctr_new (ckey, civ);
  check (ctx != NULL, "aes ctr alloc");
  if (ctx) {
    memcpy (pout, pin, sizeof (pin));
    TGLC_aes_ctr_run (ctx, pout, pout, 20);
    TGLC_aes_ctr_run (ctx, pout + 20, pout + 20, sizeof (pout) - 20);
    TGLC_aes_ctr_free (ctx);
    check (buf_eq_hex (pout, sizeof (pout),
      "efa7d5bde49845f30c18c72bf186b1c20cc31ad2a6ae40c0cd0764603e234e39"
      "da2e22c04ef2305ca6e2d2edfb0d631670701de02d1f665b43ec64fa9471da34"), "aes ctr in place");
    ctx = TGLC_aes_ctr_new (ckey, civ);
    check (ctx != NULL, "aes ctr alloc 2");
    if (ctx) {
      TGLC_aes_ctr_run (ctx, pin, pout2, sizeof (pin));
      TGLC_aes_ctr_free (ctx);
      check (memcmp (pout, pout2, sizeof (pout)) == 0, "aes ctr chunked");
    }
  }
}

static void test_bn (void) {
  static const char *a_hex = "123456789abcdef0fedcba98765432100123456789abcdef";
  static const char *b_hex = "fedcba98765432101234567890abcdef1234567890abcdef";
  TGLC_bn_ctx *ctx = TGLC_bn_ctx_new ();
  check (ctx != NULL, "bn ctx alloc");
  TGLC_bn *a = bn_from_hex (a_hex);
  TGLC_bn *b = bn_from_hex (b_hex);
  TGLC_bn *r = TGLC_bn_new ();
  TGLC_bn *t = TGLC_bn_new ();
  check (a && b && r && t, "bn alloc");
  if (!a || !b || !r || !t) { return; }

  check (bn_eq_hex (a, a_hex), "bn bin2bn/bn2bin");
  check (TGLC_bn_cmp (a, b) < 0, "bn cmp");

  TGLC_bn_add (r, a, b);
  check (bn_eq_hex (r, "0111111111111111011111111106ffffff13579be01a579bde"), "bn add");

  TGLC_bn_sub (r, a, b);
  check (TGLC_bn_cmp (r, t) < 0, "bn sub negative cmp");
  check (bn_eq_hex (r, "eca8641fdb97531f13579be01a579bdf1111111107000000"), "bn sub magnitude");

  TGLC_bn_mul (r, a, b, ctx);
  check (bn_eq_hex (r,
    "121fa00ad77d74232273b07252349499995b7650f1a3ac60fdbac0986a9939de"
    "ede05ff5328828bdca5e208919f2a521"), "bn mul");

  TGLC_bn_div (r, t, b, a, ctx);
  check (bn_eq_hex (r, "0e"), "bn div quotient");
  check (bn_eq_hex (t, "e2222222221811110f02468acf09468add"), "bn div remainder");

  TGLC_bn *m = bn_from_hex ("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
  check (m != NULL, "bn modulus parse");
  if (m) {
    check (TGLC_bn_mod_mul (r, a, b, m, ctx), "bn mod_mul ret");
    check (bn_eq_hex (r,
      "995b7650f1a3ac60fdbac0987cb8da2ef00f9d78bac413469817196dd49dc10a"), "bn mod_mul");
  }

  const char *prime_hex =
    "E1C0641F4B632983CC641FC4B7EE6650D8C4E6D90854B8A3125ECF9B76EB2B56"
    "7758D24A0D62FB0061EE56DE3167056AED98435A5E91DB8EA6E27BFDFBD07A30"
    "76731C53F8575C9EB69602C762A65C25B47142790CE8CA4417DE6B544088F4F5D"
    "61FDCBE72B287B685384281C9B3CD3ADB149D4ECD1777A93493D34D808FFCF3"
    "9EF8FC68FFA938E5F5B58090AF30023602AA5CA577CD9CD8DB535B3311224616"
    "D39479B2C6FC86B7CF6CA21A10F9F71EBCE59ED5770DEAF8DDD57EACBFB292B4"
    "610D4CAB4E1468DE9DDB9D04E43B15BAB43E2A1186ED0652A60E596827D0764B"
    "1F2A3472606B1F92AA0A98AFA46CFB13113A0752FCFF8D71BA337963B7433063";
  TGLC_bn *p = bn_from_hex (prime_hex);
  check (p != NULL && TGLC_bn_num_bits (p) == 2048, "bn prime parse");
  if (p) {
    check (TGLC_bn_is_prime (p, 0, NULL, ctx, NULL) == 1, "bn 2048 prime");

    TGLC_bn *pm1 = TGLC_bn_new ();
    TGLC_bn_set_word (r, 1);
    TGLC_bn_sub (pm1, p, r);
    check (TGLC_bn_is_prime (pm1, 0, NULL, ctx, NULL) == 0, "bn even composite");
    TGLC_bn_set_word (r, 3);
    TGLC_bn_mul (t, p, r, ctx);
    check (TGLC_bn_is_prime (t, 0, NULL, ctx, NULL) == 0, "bn odd composite");
    TGLC_bn_free (pm1);

    TGLC_bn *base = TGLC_bn_new ();
    TGLC_bn *exp = TGLC_bn_new ();
    TGLC_bn *res = TGLC_bn_new ();
    TGLC_bn_set_word (base, 2);
    TGLC_bn_set_word (exp, 65537);
    check (TGLC_bn_mod_exp (res, base, exp, p, ctx), "bn modexp ret 1");
    check (bn_eq_hex (res,
      "6FD7DD0F89CFA1E2548F0A6A25C0F65047C2FF9B1B54D92F752B5BC4EB428954"
      "226A2EA15363AEE42FE77E23DE7938B4DD172E28B3643F96E46D55120C79907D"
      "88CA6B5FD141A9F2494DD1A40A2F26D0837F6935804C39C39DEB110662D28529"
      "19C0EE2C8A51E6142E3D38CAA905B957D5691EB3A208526ABB30F2E901CBB852"
      "2CC9DCE67A8C6FC89EC876CE8FBF502B9FB64597EE3230BE8D914182800E2E35"
      "F7616C112A0192C86736181DB99657A8A603D7816691E2330E630E4BE83489FF"
      "CF357827A30F540AC92C1A20FB83EF6484E65B883D8A486285A6FFF37C60E96D"
      "C51CAE3E1B87894400C5694AE0579BC494A26E8142E8FF36E1239D3C55BEB5A9"), "bn modexp 65537");

    const char *e2_hex = "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"
                          "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5";
    TGLC_bn *e2 = bn_from_hex (e2_hex);
    check (e2 != NULL, "bn e2 parse");
    if (e2) {
      check (TGLC_bn_mod_exp (res, base, e2, p, ctx), "bn modexp ret 2");
      check (bn_eq_hex (res,
        "B6AE324037D7F6D600BC738D85CA883AE9F035906C5ECDCE7EE107A0441B307E"
        "104282FFB144EF9BEF0FB872A1C591C5C21B36AB379394BB583EDB1DAB5442D3"
        "ABFEAAFAA2A40244404DD847D42CFD01616E8A53ED9F32838EAF67E13E32D353"
        "F7B2BDB4904801ED47F38CFABED1B6B9AF93977467EFBB957B3E4B226FE2EB91"
        "7B6F5EF545896E04000D909F63920F4149C68531A702133AD1CCE78FBA060D09"
        "58A8CED6BAC9CC55E3BB0AA1AA7BEB13AEA8FE232031D37FCC0350028C60B848"
        "70EA80C875B26CA9D05062015B5EEC42D4C391E43D28421F1A123B7D79270B84"
        "AEBF31A3013506CEA6D45DBF6AFEA7B02BE7CAC233098E250A7EE6B7A8BAC744"), "bn modexp 256-bit");
      TGLC_bn_free (e2);
    }
    TGLC_bn_free (base);
    TGLC_bn_free (exp);
    TGLC_bn_free (res);
  }

  int small_primes[] = { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 97, 997, 65537 };
  int i;
  for (i = 0; i < (int) (sizeof (small_primes) / sizeof (small_primes[0])); i++) {
    TGLC_bn_set_word (r, (unsigned long) small_primes[i]);
    check (TGLC_bn_is_prime (r, 0, NULL, ctx, NULL) == 1, "small prime");
  }
  int small_composites[] = { 0, 1, 4, 6, 9, 15, 21, 25, 49, 121, 999, 65535, 65536 };
  for (i = 0; i < (int) (sizeof (small_composites) / sizeof (small_composites[0])); i++) {
    TGLC_bn_set_word (r, (unsigned long) small_composites[i]);
    check (TGLC_bn_is_prime (r, 0, NULL, ctx, NULL) == 0, "small composite");
  }

  TGLC_bn_free (m);
  TGLC_bn_free (p);
  TGLC_bn_free (a);
  TGLC_bn_free (b);
  TGLC_bn_free (r);
  TGLC_bn_free (t);
  TGLC_bn_ctx_free (ctx);
}

#ifndef TGL_AVOID_OPENSSL
static void test_rsa_pem (void) {
  static const char pem[] =
    "-----BEGIN RSA PUBLIC KEY-----\n"
    "MIIBCgKCAQEAr6Wr/juneI2FGu4eRkMsLAs4sY8Q7NLIh7EFoJSTs4OQPnk+YH+2\n"
    "twYpv8+c1+Uzeb3IHoGYHwLChZy41LgOXseB21qloNaqSWHR+K/IPbfLxhPvIL8Q\n"
    "bLd1rTAKRsfoC+dipGg1bPQFRmGpSdw+coEmtK9zXTIdH3Vcdhtcvb8GYYKa4/T+\n"
    "GMjBOt7V4BxP2hNZHTYoKLuA9CvFDAhIP3CfiK6bAgt4ne20ysUr7oTuvJyk1rSv\n"
    "g2vtMgDKmQPF6TuPxyssHIW8gWanWyn53qrInR8JLgVfLkzD70Rb9ou/60KNjMfi\n"
    "uQFOK4RAVGgzMrUzHzBztuUw7uWTgT6ZBwIDAQAB\n"
    "-----END RSA PUBLIC KEY-----\n";
  static const char mod_hex[] =
    "AFA5ABFE3BA7788D851AEE1E46432C2C0B38B18F10ECD2C887B105A09493B383"
    "903E793E607FB6B70629BFCF9CD7E53379BDC81E81981F02C2859CB8D4B80E5E"
    "C781DB5AA5A0D6AA4961D1F8AFC83DB7CBC613EF20BF106CB775AD300A46C7E8"
    "0BE762A468356CF4054661A949DC3E728126B4AF735D321D1F755C761B5CBDBF"
    "0661829AE3F4FE18C8C13ADED5E01C4FDA13591D362828BB80F42BC50C08483F"
    "709F88AE9B020B789DEDB4CAC52BEE84EEBC9CA4D6B4AF836BED3200CA9903C5"
    "E93B8FC72B2C1C85BC8166A75B29F9DEAAC89D1F092E055F2E4CC3EF445BF68B"
    "BFEB428D8CC7E2B9014E2B844054683332B5331F3073B6E530EEE593813E9907";
  FILE *fp = tmpfile ();
  check (fp != NULL, "tmpfile");
  if (!fp) { return; }
  fputs (pem, fp);
  rewind (fp);
  TGLC_rsa *key = TGLC_pem_read_RSAPublicKey (fp);
  fclose (fp);
  check (key != NULL, "rsa pem parse");
  if (key) {
    check (TGLC_bn_get_word (TGLC_rsa_e (key)) == 65537, "rsa pem e");
    check (TGLC_bn_num_bits (TGLC_rsa_n (key)) == 2048, "rsa pem bits");
    check (bn_eq_hex (TGLC_rsa_n (key), mod_hex), "rsa pem modulus");
    TGLC_rsa_free (key);
  }
}
#endif

static void test_rand (void) {
  unsigned char buf[32];
  memset (buf, 0, sizeof (buf));
  check (TGLC_rand_bytes (buf, sizeof (buf)) > 0, "rand bytes");
  int nz = 0;
  size_t i;
  for (i = 0; i < sizeof (buf); i++) { nz |= buf[i]; }
  check (nz != 0, "rand bytes non-zero");
  check (TGLC_rand_pseudo_bytes (buf, sizeof (buf)) >= 0, "rand pseudo bytes");
}

int main (void) {
#if defined(TGL_USE_COMMONCRYPTO)
  printf ("crypto backend: CommonCrypto/CoreCrypto\n");
#elif defined(TGL_AVOID_OPENSSL)
  printf ("crypto backend: libgcrypt\n");
#elif defined(TGL_USE_CNG)
  printf ("crypto backend: Windows CNG\n");
#else
  printf ("crypto backend: OpenSSL\n");
#endif
  test_hashes ();
  test_aes ();
  test_bn ();
#ifndef TGL_AVOID_OPENSSL
  test_rsa_pem ();
#endif
  test_rand ();
  if (failures) {
    fprintf (stderr, "%d test(s) failed\n", failures);
    return 1;
  }
  printf ("crypto tests passed\n");
  return 0;
}
