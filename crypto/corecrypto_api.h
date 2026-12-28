/*
    Minimal declarations for the macOS private CoreCrypto library.
    Only the subset used by the CommonCrypto backend is declared here.
*/

#ifndef __TGL_CORECRYPTO_API_H__
#define __TGL_CORECRYPTO_API_H__

#include <stddef.h>
#include <stdint.h>

typedef uint64_t cc_unit;
typedef size_t cc_size;

typedef const struct cczp_funcs *cczp_funcs_t;

struct cczp {
  cc_size n;
  cc_unit bitlen;
  cczp_funcs_t funcs;
  cc_unit ccn[1];
};

struct ccrsa_pub_ctx {
  cc_size n;
  cc_unit bitlen;
  cczp_funcs_t funcs;
  cc_unit ccn[1];
};

typedef struct ccrsa_pub_ctx *ccrsa_pub_ctx_t;
typedef const struct ccrsa_pub_ctx *ccrsa_const_pub_ctx_t;

#define CC_UNIT_SIZE 8
#define CC_N_OF_BYTES(bytes) (((size_t) (bytes) + CC_UNIT_SIZE - 1) / CC_UNIT_SIZE)
#define CC_SIZE_OF_BYTES(bytes) (CC_N_OF_BYTES (bytes) * CC_UNIT_SIZE)
#define CC_RSA_PUB_CTX_SIZE(nunits) \
  (sizeof (struct cczp) + CC_UNIT_SIZE + 3 * (nunits) * CC_UNIT_SIZE)

void ccn_zero (cc_size n, cc_unit *r);
void ccn_seti (cc_size n, cc_unit *r, cc_unit v);
size_t ccn_bitlen (cc_size n, const cc_unit *s);
int ccn_cmp (cc_size n, const cc_unit *s, const cc_unit *t);
cc_unit ccn_add (cc_size n, cc_unit *r, const cc_unit *s, const cc_unit *t);
cc_unit ccn_sub (cc_size n, cc_unit *r, const cc_unit *s, const cc_unit *t);
int ccn_read_uint (cc_size n, cc_unit *r, size_t data_nbytes, const uint8_t *data);
size_t ccn_write_uint_size (cc_size n, const cc_unit *s);
void ccn_write_uint (cc_size n, const cc_unit *s, size_t out_size, void *out);

size_t ccdh_gp_size (size_t nbytes);
int ccdh_init_gp_from_bytes (void *gp, cc_size n,
                             size_t p_nbytes, const uint8_t *p,
                             size_t g_nbytes, const uint8_t *g,
                             size_t q_nbytes, const uint8_t *q,
                             cc_size l);

int ccrsa_make_pub (ccrsa_pub_ctx_t pubk,
                    size_t exp_nbytes, const uint8_t *exp,
                    size_t mod_nbytes, const uint8_t *mod);
int ccrsa_import_pub (ccrsa_pub_ctx_t key, size_t inlen, const uint8_t *der);
int ccrsa_pub_crypt (ccrsa_pub_ctx_t key, cc_unit *out, const cc_unit *in);
int ccrsa_get_pubkey_components (ccrsa_const_pub_ctx_t pubkey,
                                 uint8_t *modulus, size_t *modulus_length,
                                 uint8_t *exponent, size_t *exponent_length);

#endif
