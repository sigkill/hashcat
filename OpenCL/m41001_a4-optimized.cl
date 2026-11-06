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
#include M2S(INCLUDE_PATH/inc_cipher_magma.cl)
#endif

#ifdef REAL_SHM
#define PCFG_HASH_SHARED_DECL          \
  LOCAL_VK u32 s_pi[128];              \
  for (u32 i = lid; i < 128; i += lsz) \
  {                                    \
    s_pi[i] = MAGMA_PI[i];             \
  }                                    \
  SYNC_THREADS ();

#define PCFG_HASH_SHARED_BIND(hc) \
  (hc)->s_pi = s_pi;
#endif

typedef struct pcfg_hash_ctx
{
  u32 pt[2];

  #ifdef REAL_SHM
  LOCAL_AS u32 *s_pi;
  #endif

} pcfg_hash_ctx_t;

DECLSPEC void pcfg_hash_init (PRIVATE_AS pcfg_hash_ctx_t *hc, GLOBAL_AS const salt_t *salt_bufs, const u32 salt_pos, MAYBE_UNUSED GLOBAL_AS const void *esalt_bufs, MAYBE_UNUSED GLOBAL_AS const digest_t *digests_buf, MAYBE_UNUSED const u32 digest_pos)
{
  hc->pt[0] = salt_bufs[salt_pos].salt_buf[0];
  hc->pt[1] = salt_bufs[salt_pos].salt_buf[1];
}

DECLSPEC void pcfg_hash_setup (MAYBE_UNUSED PRIVATE_AS pcfg_hash_ctx_t *hc, MAYBE_UNUSED PRIVATE_AS u32 *w, MAYBE_UNUSED const u32 pw_len)
{
}

DECLSPEC bool pcfg_magma_ecb (PRIVATE_AS const u32 *ukey, PRIVATE_AS u32 *dgst, PRIVATE_AS const pcfg_hash_ctx_t *hc)
{
  #ifdef REAL_SHM
  LOCAL_AS u32 *s_pi = hc->s_pi;
  #else
  CONSTANT_AS u32a *s_pi = MAGMA_PI;
  #endif

  u32 rk[32];

  magma_set_encrypt_key (rk, ukey);

  u32 ct[2];

  magma_encrypt_block (rk, hc->pt, ct, s_pi);

  dgst[0] = ct[0];
  dgst[1] = ct[1];
  dgst[2] = 0;
  dgst[3] = 0;

  return true;
}

DECLSPEC bool pcfg_hash (PRIVATE_AS const pcfg_hash_ctx_t *hc, PRIVATE_AS u32 *w, const u32 len, PRIVATE_AS u32 *dgst)
{
  if (len > 32) return false;

  return pcfg_magma_ecb (w, dgst, hc);
}

DECLSPEC bool pcfg_hash_global (PRIVATE_AS const pcfg_hash_ctx_t *hc, GLOBAL_AS const u32 *w, const u32 len, PRIVATE_AS u32 *dgst)
{
  if (len > 32) return false;

  u32 ukey[8];

  for (u32 i = 0; i < 8; i++) ukey[i] = ((i * 4) < len) ? w[i] : 0;

  return pcfg_magma_ecb (ukey, dgst, hc);
}

#define PCFG_KERNEL_MXX m41001_mxx
#define PCFG_KERNEL_SXX m41001_sxx

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_pcfg_kernel.cl)
#endif

