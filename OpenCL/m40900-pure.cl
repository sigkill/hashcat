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
#include M2S(INCLUDE_PATH/inc_hash_scrypt.cl)
#include M2S(INCLUDE_PATH/inc_hash_base58.cl)
#include M2S(INCLUDE_PATH/inc_cipher_aes.cl)
#include M2S(INCLUDE_PATH/inc_ecc_secp256k1.cl)
#include M2S(INCLUDE_PATH/inc_bitcoin_address.cl)
#endif

#define COMPARE_S M2S(INCLUDE_PATH/inc_comp_single.cl)
#define COMPARE_M M2S(INCLUDE_PATH/inc_comp_multi.cl)

typedef struct bip38
{
  u32 flagbyte;
  u32 addrhash;
  u32 enc1[4];
  u32 enc2[4];

} bip38_t;

KERNEL_FQ KERNEL_FA void m40900_init (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, bip38_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  scrypt_pbkdf2_ggg (pws[gid].i, pws[gid].pw_len, salt_bufs[SALT_POS_HOST].salt_buf, salt_bufs[SALT_POS_HOST].salt_len, tmps[gid].in, SCRYPT_SZ);

  scrypt_blockmix_in (tmps[gid].in, tmps[gid].out, SCRYPT_SZ);
}

KERNEL_FQ KERNEL_FA void m40900_loop_prepare (KERN_ATTR_TMPS (scrypt_tmp_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 bid = get_group_id (0);

  scrypt_smix_init_kernel (tmps[0].out, sizeof (tmps[0]), d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, lid, bid, GID_CNT, SALT_REPEAT, MODULE_TUNE);
}

KERNEL_FQ KERNEL_FA void m40900_loop (KERN_ATTR_TMPS (scrypt_tmp_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 bid = get_group_id (0);

  scrypt_smix_loop_kernel (tmps[0].out, sizeof (tmps[0]), d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, lid, bid, GID_CNT, SALT_REPEAT, MODULE_TUNE, LOOP_CNT);
}

KERNEL_FQ KERNEL_FA void m40900_comp (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, bip38_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  /**
   * aes shared
   */

  #ifdef REAL_SHM

  LOCAL_VK u32 s_td0[256];
  LOCAL_VK u32 s_td1[256];
  LOCAL_VK u32 s_td2[256];
  LOCAL_VK u32 s_td3[256];
  LOCAL_VK u32 s_td4[256];

  LOCAL_VK u32 s_te0[256];
  LOCAL_VK u32 s_te1[256];
  LOCAL_VK u32 s_te2[256];
  LOCAL_VK u32 s_te3[256];
  LOCAL_VK u32 s_te4[256];

  for (u32 i = lid; i < 256; i += lsz)
  {
    s_td0[i] = td0[i];
    s_td1[i] = td1[i];
    s_td2[i] = td2[i];
    s_td3[i] = td3[i];
    s_td4[i] = td4[i];

    s_te0[i] = te0[i];
    s_te1[i] = te1[i];
    s_te2[i] = te2[i];
    s_te3[i] = te3[i];
    s_te4[i] = te4[i];
  }

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_td0 = td0;
  CONSTANT_AS u32a *s_td1 = td1;
  CONSTANT_AS u32a *s_td2 = td2;
  CONSTANT_AS u32a *s_td3 = td3;
  CONSTANT_AS u32a *s_td4 = td4;

  CONSTANT_AS u32a *s_te0 = te0;
  CONSTANT_AS u32a *s_te1 = te1;
  CONSTANT_AS u32a *s_te2 = te2;
  CONSTANT_AS u32a *s_te3 = te3;
  CONSTANT_AS u32a *s_te4 = te4;

  #endif

  if (gid >= GID_CNT) return;

  scrypt_blockmix_out (tmps[gid].out, tmps[gid].in, SCRYPT_SZ);

  u32 out[16];

  scrypt_pbkdf2_ggp (pws[gid].i, pws[gid].pw_len, tmps[gid].in, SCRYPT_SZ, out, 64);

  // the final pbkdf2 output is little endian packed words, i.e. byte n of the derived key is
  // (out[n / 4] >> (8 * (n & 3))) & 0xff

  // derivedhalf1 = digest bytes 0..15, derivedhalf2 = digest bytes 16..31, the AES-256 key is
  // digest bytes 32..63. All words are big endian, ready for the AES code below.

  #define KEYLEN 60

  u32 ks[KEYLEN];

  aes256_set_decrypt_key (ks, out + 8, s_te0, s_te1, s_te2, s_te3, s_td0, s_td1, s_td2, s_td3);

  u32 d1[4];
  u32 d2[4];

  aes256_decrypt (ks, esalt_bufs[DIGESTS_OFFSET_HOST].enc1, d1, s_td0, s_td1, s_td2, s_td3, s_td4);
  aes256_decrypt (ks, esalt_bufs[DIGESTS_OFFSET_HOST].enc2, d2, s_td0, s_td1, s_td2, s_td3, s_td4);

  for (u32 i = 0; i < 4; i++)
  {
    d1[i] ^= out[    i];
    d2[i] ^= out[4 + i];
  }

  // the private key is the 32 plaintext bytes, big endian, as the reversed little endian word
  // order expected by the point multiplication

  u32 key_le[8];

  for (u32 i = 0; i < 4; i++)
  {
    key_le[i]     = hc_swap32_S (d2[3 - i]);
    key_le[4 + i] = hc_swap32_S (d1[3 - i]);
  }

  secp256k1_t preG;

  set_precomputed_basepoint_g (&preG);

  u32 x[8];
  u32 y[8];

  point_mul_xy (x, y, key_le, &preG);

  u32 h160[5];

  if ((esalt_bufs[DIGESTS_OFFSET_HOST].flagbyte & 0x20) == 0x20)
  {
    hash160_pubkey_compressed (h160, x, y);
  }
  else
  {
    hash160_pubkey_uncompressed (h160, x, y);
  }

  // rebuild the 25 byte address payload: version byte 0x00, hash160, sha256d checksum

  u8 payload[25];

  payload[0] = 0x00;

  for (u32 i = 0; i < 20; i++)
  {
    payload[1 + i] = (h160[i >> 2] >> (8 * (i & 3))) & 0xff;
  }

  u32 w[16] = { 0 };

  for (u32 i = 0; i < 21; i++) // version byte 0x00 + hash160, big endian
  {
    w[i >> 2] |= ((u32) payload[i]) << (24 - 8 * (i & 3));
  }

  sha256_ctx_t ctx;

  sha256_init  (&ctx);
  sha256_update (&ctx, w, 21);
  sha256_final (&ctx);

  u32 chk[8];

  for (u32 i = 0; i < 8; i++) chk[i] = ctx.h[i];

  sha256_init  (&ctx);
  sha256_update (&ctx, chk, 32);
  sha256_final (&ctx);

  payload[21] = (ctx.h[0] >> 24) & 0xff;
  payload[22] = (ctx.h[0] >> 16) & 0xff;
  payload[23] = (ctx.h[0] >>  8) & 0xff;
  payload[24] = (ctx.h[0] >>  0) & 0xff;

  // base58check encode the address, then the digest is the sha256d of its string form

  u8 b58[64];

  u32 b58sz = sizeof (b58); // b58enc () takes the capacity and includes the NUL in its result

  if (b58enc (b58, &b58sz, payload, 25) == false) return;

  const u32 b58_len = b58sz - 1;

  u32 s[16] = { 0 };

  for (u32 i = 0; i < b58_len; i++)
  {
    s[i >> 2] |= ((u32) b58[i]) << (24 - 8 * (i & 3));
  }

  sha256_init  (&ctx);
  sha256_update (&ctx, s, b58_len);
  sha256_final (&ctx);

  u32 h0[8];

  for (u32 i = 0; i < 8; i++) h0[i] = ctx.h[i];

  sha256_init  (&ctx);
  sha256_update (&ctx, h0, 32);
  sha256_final (&ctx);

  const u32 r0 = ctx.h[0];
  const u32 r1 = 0;
  const u32 r2 = 0;
  const u32 r3 = 0;

  #define il_pos 0

  #ifdef KERNEL_STATIC
  #include COMPARE_M
  #endif
}
