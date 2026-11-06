/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#define SECP256K1_TMPS_TYPE PRIVATE_AS

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#include M2S(INCLUDE_PATH/inc_hash_ripemd160.cl)
#include M2S(INCLUDE_PATH/inc_ecc_secp256k1.cl)
#include M2S(INCLUDE_PATH/inc_bitcoin_address.cl)
#endif

#define COMPARE_S M2S(INCLUDE_PATH/inc_comp_single.cl)
#define COMPARE_M M2S(INCLUDE_PATH/inc_comp_multi.cl)

KERNEL_FQ KERNEL_FA void m40902_init (KERN_ATTR_BASIC ())
{
}

KERNEL_FQ KERNEL_FA void m40902_loop (KERN_ATTR_BASIC ())
{
}

KERNEL_FQ KERNEL_FA void m40902_comp (KERN_ATTR_BASIC ())
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  // the private key is sha256 of the passphrase, as big endian bytes

  u32 w[16] = { 0 };

  const u32 pw_len = pws[gid].pw_len;

  for (u32 i = 0; i < pw_len; i++)
  {
    const u8 byte = (u8) (pws[gid].i[i >> 2] >> ((i & 3u) << 3));

    w[i / 4] |= ((u32) byte) << (24 - (i % 4) * 8);
  }

  sha256_ctx_t ctx;

  sha256_init (&ctx);
  sha256_update (&ctx, w, pw_len);
  sha256_final (&ctx);

  // the point multiplication wants the key as little endian words

  PRIVATE_AS u32 key_le[8];

  for (u32 i = 0; i < 8; i++)
  {
    key_le[i] = ctx.h[7u - i];
  }

  secp256k1_t preG;

  set_precomputed_basepoint_g (&preG);

  u32 x[8];
  u32 y[8];

  point_mul_xy (x, y, key_le, &preG);

  u32 h160[5];

  hash160_pubkey_compressed (h160, x, y);

  const u32 r0 = h160[0];
  const u32 r1 = h160[1];
  const u32 r2 = h160[2];
  const u32 r3 = h160[3];

  #define il_pos 0

  #ifdef KERNEL_STATIC
  #include COMPARE_M
  #endif
}
