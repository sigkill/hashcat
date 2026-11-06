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
#include M2S(INCLUDE_PATH/inc_hash_sha512.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#include M2S(INCLUDE_PATH/inc_hash_ripemd160.cl)
#include M2S(INCLUDE_PATH/inc_bitcoin_address.cl)
#include M2S(INCLUDE_PATH/inc_ecc_secp256k1.cl)
#endif

#define COMPARE_S M2S(INCLUDE_PATH/inc_comp_single.cl)
#define COMPARE_M M2S(INCLUDE_PATH/inc_comp_multi.cl)

#define BIP39_SALT_PREFIX_LEN  8u
#define BIP39_PBKDF2_ROUNDS  2048u

typedef struct bip39_tmp
{
  u64 master[8];

} bip39_tmp_t;

DECLSPEC u8 bip39_pw_get_byte (GLOBAL_AS const pw_t *pws_local, const u64 gid_local, const u32 idx)
{
  const u32 word = pws_local[gid_local].i[idx >> 2];
  const u32 shift = (idx & 3u) << 3;

  return (u8) (word >> shift);
}

// Packs a byte buffer into the big-endian words the shared sha512 code reads.

DECLSPEC void bip39_bytes_to_words_be (PRIVATE_AS const u8 *src, const u32 len, PRIVATE_AS u32 *dst, const u32 dst_words)
{
  for (u32 i = 0; i < dst_words; i++)
  {
    const u32 base = i * 4u;

    dst[i] = ((u32) ((base + 0u) < len ? src[base + 0u] : 0u) << 24)
           | ((u32) ((base + 1u) < len ? src[base + 1u] : 0u) << 16)
           | ((u32) ((base + 2u) < len ? src[base + 2u] : 0u) <<  8)
           | ((u32) ((base + 3u) < len ? src[base + 3u] : 0u) <<  0);
  }
}

DECLSPEC void bip39_u64_to_words_be (PRIVATE_AS const u64 *src, const u32 count, PRIVATE_AS u32 *dst)
{
  for (u32 i = 0; i < count; i++)
  {
    dst[(i * 2u) + 0u] = h32_from_64_S (src[i]);
    dst[(i * 2u) + 1u] = l32_from_64_S (src[i]);
  }
}

DECLSPEC void bip39_u64_to_bytes_be (PRIVATE_AS const u64 *src, PRIVATE_AS u8 *dst)
{
  for (u32 i = 0; i < 8; i++)
  {
    const u64 v = src[i];

    dst[(i * 8) + 0] = (u8) (v >> 56);
    dst[(i * 8) + 1] = (u8) (v >> 48);
    dst[(i * 8) + 2] = (u8) (v >> 40);
    dst[(i * 8) + 3] = (u8) (v >> 32);
    dst[(i * 8) + 4] = (u8) (v >> 24);
    dst[(i * 8) + 5] = (u8) (v >> 16);
    dst[(i * 8) + 6] = (u8) (v >>  8);
    dst[(i * 8) + 7] = (u8) (v >>  0);
  }
}

DECLSPEC void bip39_bytes_be32_to_words_le (PRIVATE_AS const u8 *src, PRIVATE_AS u32 *dst)
{
  for (u32 i = 0; i < 8; i++)
  {
    const u32 offset = 28u - (i * 4u);

    dst[i] = ((u32) src[offset + 0] << 24) | ((u32) src[offset + 1] << 16) | ((u32) src[offset + 2] << 8) | ((u32) src[offset + 3] << 0);
  }
}

// PBKDF2-HMAC-SHA512 over the mnemonic as the password and "mnemonic" as the salt, 2048 rounds and
// a single output block, which is the BIP39 seed. The ipad and opad states depend only on the
// mnemonic, so they are computed once and every round starts from a copy. Ported from the working
// m36000 kernel.

DECLSPEC void bip39_pbkdf2_seed (GLOBAL_AS const u8 *mnemonic_bytes, const u32 mnemonic_len, PRIVATE_AS u64 *seed)
{
  sha512_hmac_ctx_t ctx_base;

  sha512_hmac_init_global_swap (&ctx_base, (GLOBAL_AS const u32 *) mnemonic_bytes, mnemonic_len);

  const u8 prefix[BIP39_SALT_PREFIX_LEN] = { 'm', 'n', 'e', 'm', 'o', 'n', 'i', 'c' };

  PRIVATE_AS u8 salt_bytes[BIP39_SALT_PREFIX_LEN + 4];

  for (u32 i = 0; i < BIP39_SALT_PREFIX_LEN; i++)
  {
    salt_bytes[i] = prefix[i];
  }

  const u32 salt_len = BIP39_SALT_PREFIX_LEN;

  salt_bytes[salt_len + 0] = 0;
  salt_bytes[salt_len + 1] = 0;
  salt_bytes[salt_len + 2] = 0;
  salt_bytes[salt_len + 3] = 1;

  PRIVATE_AS u32 salt_words[(BIP39_SALT_PREFIX_LEN + 4 + 3) / 4];

  bip39_bytes_to_words_be (salt_bytes, salt_len + 4, salt_words, (BIP39_SALT_PREFIX_LEN + 4 + 3) / 4);

  sha512_hmac_ctx_t ctx = ctx_base;

  sha512_hmac_update (&ctx, salt_words, salt_len + 4);
  sha512_hmac_final (&ctx);

  PRIVATE_AS u64 carry[8];

  for (u32 i = 0; i < 8; i++)
  {
    carry[i] = ctx.opad.h[i];
    seed[i]  = ctx.opad.h[i];
  }

  for (u32 round = 1; round < BIP39_PBKDF2_ROUNDS; round++)
  {
    u32 w0[4];
    u32 w1[4];
    u32 w2[4];
    u32 w3[4];
    u32 w4[4];
    u32 w5[4];
    u32 w6[4];
    u32 w7[4];

    PRIVATE_AS u32 carry_words[16];

    bip39_u64_to_words_be (carry, 8, carry_words);

    for (u32 i = 0; i < 4; i++)
    {
      w0[i] = carry_words[0 + i];
      w1[i] = carry_words[4 + i];
      w2[i] = carry_words[8 + i];
      w3[i] = carry_words[12 + i];

      w4[i] = 0;
      w5[i] = 0;
      w6[i] = 0;
      w7[i] = 0;
    }

    sha512_hmac_ctx_t ctx_round = ctx_base;

    sha512_hmac_update_128 (&ctx_round, w0, w1, w2, w3, w4, w5, w6, w7, 64);
    sha512_hmac_final (&ctx_round);

    for (u32 i = 0; i < 8; i++)
    {
      carry[i] = ctx_round.opad.h[i];
      seed[i] ^= ctx_round.opad.h[i];
    }
  }
}

// The BIP32 master key and chain code are HMAC-SHA512 of the seed under the fixed key
// "Bitcoin seed".

DECLSPEC void bip39_derive_bip32_master (PRIVATE_AS const u64 *seed, PRIVATE_AS u64 *master)
{
  const u8 key_bytes[12] = { 'B', 'i', 't', 'c', 'o', 'i', 'n', ' ', 's', 'e', 'e', 'd' };

  PRIVATE_AS u32 key_words[3];

  bip39_bytes_to_words_be (key_bytes, 12, key_words, 3);

  sha512_hmac_ctx_t ctx;

  sha512_hmac_init (&ctx, key_words, 12);

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];
  u32 w4[4];
  u32 w5[4];
  u32 w6[4];
  u32 w7[4];

  PRIVATE_AS u32 seed_words[16];

  bip39_u64_to_words_be (seed, 8, seed_words);

  for (u32 i = 0; i < 4; i++)
  {
    w0[i] = seed_words[0 + i];
    w1[i] = seed_words[4 + i];
    w2[i] = seed_words[8 + i];
    w3[i] = seed_words[12 + i];

    w4[i] = 0;
    w5[i] = 0;
    w6[i] = 0;
    w7[i] = 0;
  }

  sha512_hmac_update_128 (&ctx, w0, w1, w2, w3, w4, w5, w6, w7, 64);
  sha512_hmac_final (&ctx);

  for (u32 i = 0; i < 8; i++)
  {
    master[i] = ctx.opad.h[i];
  }
}

KERNEL_FQ KERNEL_FA void m40901_init (KERN_ATTR_TMPS (bip39_tmp_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 pw_len = pws[gid].pw_len;

  PRIVATE_AS u64 seed[8];

  for (u32 i = 0; i < 8; i++)
  {
    seed[i] = 0;
  }

  bip39_pbkdf2_seed ((GLOBAL_AS const u8 *) pws[gid].i, pw_len, seed);

  PRIVATE_AS u64 master[8];

  for (u32 i = 0; i < 8; i++)
  {
    master[i] = 0;
  }

  bip39_derive_bip32_master (seed, master);

  for (u32 i = 0; i < 8; i++)
  {
    tmps[gid].master[i] = master[i];
  }
}

KERNEL_FQ KERNEL_FA void m40901_loop (KERN_ATTR_TMPS (bip39_tmp_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;
}

KERNEL_FQ KERNEL_FA void m40901_comp (KERN_ATTR_TMPS (bip39_tmp_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  PRIVATE_AS u64 master[8];

  for (u32 i = 0; i < 8; i++)
  {
    master[i] = tmps[gid].master[i];
  }

  // The private key is the first 32 bytes of the master (big endian), as little endian words for
  // the point multiplication.

  PRIVATE_AS u8 master_bytes[64];

  bip39_u64_to_bytes_be (master, master_bytes);

  PRIVATE_AS u32 key_le[8];

  bip39_bytes_be32_to_words_le (master_bytes, key_le);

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
