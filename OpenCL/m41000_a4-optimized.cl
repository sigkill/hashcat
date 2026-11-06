/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_pcfg.h)
#include M2S(INCLUDE_PATH/inc_pcfg.cl)
#include M2S(INCLUDE_PATH/inc_scalar.cl)
#include M2S(INCLUDE_PATH/inc_cipher_sm4.cl)
#endif

#ifdef REAL_SHM
#define PCFG_HASH_SHARED_DECL          \
  LOCAL_VK u32 s_sbox[256];            \
  for (u32 i = lid; i < 256; i += lsz) \
  {                                    \
    s_sbox[i] = SM4_SBOX[i];           \
  }                                    \
  SYNC_THREADS ();

#define PCFG_HASH_SHARED_BIND(hc) \
  (hc)->s_sbox = s_sbox;
#endif

typedef struct pcfg_hash_ctx
{
  u32 pt[4];

  #ifdef REAL_SHM
  LOCAL_AS u32 *s_sbox;
  #endif

} pcfg_hash_ctx_t;

DECLSPEC void pcfg_hash_init (PRIVATE_AS pcfg_hash_ctx_t *hc, GLOBAL_AS const salt_t *salt_bufs, const u32 salt_pos, MAYBE_UNUSED GLOBAL_AS const void *esalt_bufs, MAYBE_UNUSED GLOBAL_AS const digest_t *digests_buf, MAYBE_UNUSED const u32 digest_pos)
{
  hc->pt[0] = salt_bufs[salt_pos].salt_buf[0];
  hc->pt[1] = salt_bufs[salt_pos].salt_buf[1];
  hc->pt[2] = salt_bufs[salt_pos].salt_buf[2];
  hc->pt[3] = salt_bufs[salt_pos].salt_buf[3];
}

DECLSPEC void pcfg_hash_setup (MAYBE_UNUSED PRIVATE_AS pcfg_hash_ctx_t *hc, MAYBE_UNUSED PRIVATE_AS u32 *w, MAYBE_UNUSED const u32 pw_len)
{
}

DECLSPEC bool pcfg_sm4_ecb (PRIVATE_AS const u32 *ukey, PRIVATE_AS u32 *dgst, PRIVATE_AS const pcfg_hash_ctx_t *hc)
{
  #ifdef REAL_SHM
  LOCAL_AS u32 *s_sbox = hc->s_sbox;
  #else
  CONSTANT_AS u32a *s_sbox = SM4_SBOX;
  #endif

  u32 rk[32];

  sm4_set_encrypt_key (rk, ukey, s_sbox);

  u32 ct[4];

  sm4_encrypt_block (rk, hc->pt, ct, s_sbox);

  dgst[0] = ct[0];
  dgst[1] = ct[1];
  dgst[2] = ct[2];
  dgst[3] = ct[3];

  return true;
}

DECLSPEC bool pcfg_hash (PRIVATE_AS const pcfg_hash_ctx_t *hc, PRIVATE_AS u32 *w, const u32 len, PRIVATE_AS u32 *dgst)
{
  if (len > 16) return false;

  return pcfg_sm4_ecb (w, dgst, hc);
}

DECLSPEC bool pcfg_hash_global (PRIVATE_AS const pcfg_hash_ctx_t *hc, GLOBAL_AS const u32 *w, const u32 len, PRIVATE_AS u32 *dgst)
{
  if (len > 16) return false;

  u32 ukey[4];

  for (u32 i = 0; i < 4; i++) ukey[i] = ((i * 4) < len) ? w[i] : 0;

  return pcfg_sm4_ecb (ukey, dgst, hc);
}

#define PCFG_KERNEL_MXX m41000_mxx
#define PCFG_KERNEL_SXX m41000_sxx

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_pcfg_kernel.cl)
#endif
