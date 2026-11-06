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
#include M2S(INCLUDE_PATH/inc_cipher_columnar.cl)
#endif

typedef struct pcfg_hash_ctx
{
  u32 pt[4];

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

DECLSPEC bool pcfg_columnar_kpa (PRIVATE_AS const u32 *ukey, const u32 len, PRIVATE_AS const pcfg_hash_ctx_t *hc, PRIVATE_AS u32 *dgst)
{
  if (len == 0 || len > 16) return false;

  if ((16 % len) != 0) return false;

  columnar_encrypt_16 (ukey, len, hc->pt, dgst);

  return true;
}

DECLSPEC bool pcfg_hash (PRIVATE_AS const pcfg_hash_ctx_t *hc, PRIVATE_AS u32 *w, const u32 len, PRIVATE_AS u32 *dgst)
{
  return pcfg_columnar_kpa (w, len, hc, dgst);
}

DECLSPEC bool pcfg_hash_global (PRIVATE_AS const pcfg_hash_ctx_t *hc, GLOBAL_AS const u32 *w, const u32 len, PRIVATE_AS u32 *dgst)
{
  u32 ukey[4];

  for (u32 i = 0; i < 4; i++) ukey[i] = ((i * 4) < len) ? w[i] : 0;

  return pcfg_columnar_kpa (ukey, len, hc, dgst);
}

#define PCFG_KERNEL_MXX m41008_mxx
#define PCFG_KERNEL_SXX m41008_sxx

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_pcfg_kernel.cl)
#endif

