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

  u32 addrhash;        // 4 bytes, little endian packed
  u32 ownerentropy[2]; // 8 bytes, little endian packed

  u32 enc1p1[2];       // first 8 bytes of encrypted part 1, big endian packed
  u32 enc2[4];         // encrypted part 2 (16 bytes), big endian packed

} bip38_t;

// the second scrypt of BIP-38 EC multiplied keys (N = 1024, r = 1, p = 1) cannot use the
// generic smix helpers, they have r locked at compile time. These are the r = 1 versions.

DECLSPEC void m40903_salsa_r1 (PRIVATE_AS u32 *X)
{
  u32 x[16];

  for (int j = 0; j < 16; j++) x[j] = X[j];

  for (int r = 0; r < 4; r++)
  {
    // column rounds

    x[ 4] ^= hc_rotl32_S (x[ 0] + x[12], 7);
    x[ 8] ^= hc_rotl32_S (x[ 4] + x[ 0], 9);
    x[12] ^= hc_rotl32_S (x[ 8] + x[ 4], 13);
    x[ 0] ^= hc_rotl32_S (x[12] + x[ 8], 18);

    x[ 9] ^= hc_rotl32_S (x[ 5] + x[ 1], 7);
    x[13] ^= hc_rotl32_S (x[ 9] + x[ 5], 9);
    x[ 1] ^= hc_rotl32_S (x[13] + x[ 9], 13);
    x[ 5] ^= hc_rotl32_S (x[ 1] + x[13], 18);

    x[14] ^= hc_rotl32_S (x[10] + x[ 6], 7);
    x[ 2] ^= hc_rotl32_S (x[14] + x[10], 9);
    x[ 6] ^= hc_rotl32_S (x[ 2] + x[14], 13);
    x[10] ^= hc_rotl32_S (x[ 6] + x[ 2], 18);

    x[ 3] ^= hc_rotl32_S (x[15] + x[11], 7);
    x[ 7] ^= hc_rotl32_S (x[ 3] + x[15], 9);
    x[11] ^= hc_rotl32_S (x[ 7] + x[ 3], 13);
    x[15] ^= hc_rotl32_S (x[11] + x[ 7], 18);

    // row rounds

    x[ 1] ^= hc_rotl32_S (x[ 0] + x[ 3], 7);
    x[ 2] ^= hc_rotl32_S (x[ 1] + x[ 0], 9);
    x[ 3] ^= hc_rotl32_S (x[ 2] + x[ 1], 13);
    x[ 0] ^= hc_rotl32_S (x[ 3] + x[ 2], 18);

    x[ 6] ^= hc_rotl32_S (x[ 5] + x[ 4], 7);
    x[ 7] ^= hc_rotl32_S (x[ 6] + x[ 5], 9);
    x[ 4] ^= hc_rotl32_S (x[ 7] + x[ 6], 13);
    x[ 5] ^= hc_rotl32_S (x[ 4] + x[ 7], 18);

    x[11] ^= hc_rotl32_S (x[10] + x[ 9], 7);
    x[ 8] ^= hc_rotl32_S (x[11] + x[10], 9);
    x[ 9] ^= hc_rotl32_S (x[ 8] + x[11], 13);
    x[10] ^= hc_rotl32_S (x[ 9] + x[ 8], 18);

    x[12] ^= hc_rotl32_S (x[15] + x[14], 7);
    x[13] ^= hc_rotl32_S (x[12] + x[15], 9);
    x[14] ^= hc_rotl32_S (x[13] + x[12], 13);
    x[15] ^= hc_rotl32_S (x[14] + x[13], 18);
  }

  for (int j = 0; j < 16; j++) X[j] += x[j];
}

DECLSPEC void m40903_blockmix_r1 (PRIVATE_AS u32 *in_buf, PRIVATE_AS u32 *out_buf)
{
  u32 T[16];

  for (int j = 0; j < 16; j++) T[j] = in_buf[16 + j];

  for (int i = 0; i < 32; i += 16)
  {
    for (int j = 0; j < 16; j++) T[j] ^= in_buf[i + j];

    m40903_salsa_r1 (T);

    for (int j = 0; j < 16; j++) out_buf[i + j] = T[j];
  }
}


DECLSPEC void m40903_romix_r1 (PRIVATE_AS u32 *X, GLOBAL_AS u32 *V)
{
  u32 X2[32];

  for (u32 i = 0; i < 1024; i++)
  {
    for (int j = 0; j < 32; j++) V[i * 32 + j] = X[j];

    m40903_blockmix_r1 (X, X2);

    for (int j = 0; j < 32; j++) X[j] = X2[j];

  }

  for (u32 i = 0; i < 1024; i++)
  {
    const u32 j = X[16] & (1024 - 1);

    for (int k = 0; k < 32; k++) X[k] ^= V[j * 32 + k];

    m40903_blockmix_r1 (X, X2);

    for (int k = 0; k < 32; k++) X[k] = X2[k];
  }

}

KERNEL_FQ KERNEL_FA void m40903_init (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, bip38_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  scrypt_pbkdf2_ggg (pws[gid].i, pws[gid].pw_len, salt_bufs[SALT_POS_HOST].salt_buf, salt_bufs[SALT_POS_HOST].salt_len, tmps[gid].in, SCRYPT_SZ);

  scrypt_blockmix_in (tmps[gid].in, tmps[gid].out, SCRYPT_SZ);
}

KERNEL_FQ KERNEL_FA void m40903_loop_prepare (KERN_ATTR_TMPS (scrypt_tmp_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 bid = get_group_id (0);

  scrypt_smix_init_kernel (tmps[0].out, sizeof (tmps[0]), d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, lid, bid, GID_CNT, SALT_REPEAT, MODULE_TUNE);
}

KERNEL_FQ KERNEL_FA void m40903_loop (KERN_ATTR_TMPS (scrypt_tmp_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 bid = get_group_id (0);

  scrypt_smix_loop_kernel (tmps[0].out, sizeof (tmps[0]), d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, lid, bid, GID_CNT, SALT_REPEAT, MODULE_TUNE, LOOP_CNT);
}

KERNEL_FQ KERNEL_FA void m40903_comp (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, bip38_t))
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

  /**
   * passfactor = scrypt result (or sha256d (scrypt result || ownerentropy) for
   * lot/sequence keys, flagbyte 0x04)
   */

  u32 passfactor[8];

  if ((esalt_bufs[DIGESTS_OFFSET_HOST].flagbyte & 0x04) == 0)
  {
    scrypt_pbkdf2_ggp (pws[gid].i, pws[gid].pw_len, tmps[gid].in, SCRYPT_SZ, passfactor, 32);
  }
  else
  {
    u32 out2[16];

    scrypt_pbkdf2_ggp (pws[gid].i, pws[gid].pw_len, tmps[gid].in, SCRYPT_SZ, out2, 64);

    // the scrypt output and ownerentropy words are little endian packed,
    // sha256_update expects big endian packed words

    u32 w[10];

    w[0] = hc_swap32_S (out2[0]);
    w[1] = hc_swap32_S (out2[1]);
    w[2] = hc_swap32_S (out2[2]);
    w[3] = hc_swap32_S (out2[3]);
    w[4] = hc_swap32_S (out2[4]);
    w[5] = hc_swap32_S (out2[5]);
    w[6] = hc_swap32_S (out2[6]);
    w[7] = hc_swap32_S (out2[7]);
    w[8] = hc_swap32_S (esalt_bufs[DIGESTS_OFFSET_HOST].ownerentropy[0]);
    w[9] = hc_swap32_S (esalt_bufs[DIGESTS_OFFSET_HOST].ownerentropy[1]);

    sha256_ctx_t ctx;

    sha256_init   (&ctx);
    sha256_update (&ctx, w, 40);
    sha256_final  (&ctx);

    u32 h0[8];

    for (u32 i = 0; i < 8; i++) h0[i] = ctx.h[i];

    sha256_init   (&ctx);
    sha256_update (&ctx, h0, 32);
    sha256_final  (&ctx);

    for (u32 i = 0; i < 8; i++) passfactor[i] = hc_swap32_S (ctx.h[i]);
  }

  /**
   * passpoint = compressed public key of the passfactor
   */

  u32 key_le[8];

  for (u32 i = 0; i < 8; i++)
  {
    key_le[i] = hc_swap32_S (passfactor[7 - i]);
  }


  secp256k1_t preG;

  set_precomputed_basepoint_g (&preG);


  u32 x[8];
  u32 y[8];

  point_mul_xy (x, y, key_le, &preG);

  /**
   * passpoint (33 bytes) for pbkdf2: plain little endian packed words
   */

  u32 pp_le[9];

  u8 ppb[36];

  ppb[0] = 0x02 | (y[0] & 1);

  for (u32 i = 0; i < 8; i++)
  {
    for (u32 j = 0; j < 4; j++)
    {
      ppb[1 + i * 4 + j] = (u8) ((x[7 - i] >> (24 - j * 8)) & 0xff);
    }
  }

  ppb[33] = 0;
  ppb[34] = 0;
  ppb[35] = 0;

  for (u32 k = 0; k < 9; k++)
  {
    pp_le[k] = ((u32) ppb[4 * k + 0] <<  0)
             | ((u32) ppb[4 * k + 1] <<  8)
             | ((u32) ppb[4 * k + 2] << 16)
             | ((u32) ppb[4 * k + 3] << 24);
  }

  secp256k1_t preP;

  // decompress the passpoint y coordinate: transform_public wants native
  // little endian x words

  // point_mul_xy () outputs coordinates as 32 bit limbs, least significant
  // word first: the same layout point_get_coords () consumes

  u32 pp_x[8];
  u32 pp_y[8];

  for (u32 i = 0; i < 8; i++)
  {
    pp_x[i] = x[i];
    pp_y[i] = y[i];
  }

  point_get_coords (&preP, pp_x, pp_y);

  /**
   * second scrypt: N = 1024, r = 1, p = 1, input passpoint (33 bytes),
   * salt addrhash (4) || ownerentropy (8), output 64 bytes
   */

  u32 salt2[3];

  salt2[0] = esalt_bufs[DIGESTS_OFFSET_HOST].addrhash;
  salt2[1] = esalt_bufs[DIGESTS_OFFSET_HOST].ownerentropy[0];
  salt2[2] = esalt_bufs[DIGESTS_OFFSET_HOST].ownerentropy[1];

  u32 X[32];

  scrypt_pbkdf2_ppp (pp_le, 33, salt2, 12, X, 128);


  GLOBAL_AS u32 *V2 = tmps[gid].out + SCRYPT_CNT4;

  m40903_romix_r1 (X, V2);

  u32 dk[16];

  scrypt_pbkdf2_ppp (pp_le, 33, X, 128, dk, 64);


  /**
   * AES-256 decryption, AES key = digest bytes 32..63 (dk words are little endian packed)
   */

  #define KEYLEN 60

  u32 ks[KEYLEN];

  aes256_set_decrypt_key (ks, dk + 8, s_te0, s_te1, s_te2, s_te3, s_td0, s_td1, s_td2, s_td3);

  u32 dec2[4];

  aes256_decrypt (ks, esalt_bufs[DIGESTS_OFFSET_HOST].enc2, dec2, s_td0, s_td1, s_td2, s_td3, s_td4);

  // encrypted part 1 is only 8 bytes in the blob, its last 8 bytes are dec2[0:8] xor dk[16:24]

  u32 e1[4];

  e1[0] = esalt_bufs[DIGESTS_OFFSET_HOST].enc1p1[0];
  e1[1] = esalt_bufs[DIGESTS_OFFSET_HOST].enc1p1[1];
  e1[2] = dec2[0] ^ dk[4];
  e1[3] = dec2[1] ^ dk[5];

  u32 dec1[4];

  aes256_decrypt (ks, e1, dec1, s_td0, s_td1, s_td2, s_td3, s_td4);

  /**
   * seedb (24 bytes) = dec1 xor dk[0:16] || dec2[8:16] xor dk[24:32]
   */

  u32 seedb[6];

  for (u32 i = 0; i < 4; i++)
  {
    seedb[i] = dec1[i] ^ dk[i];
  }

  seedb[4] = dec2[2] ^ dk[6];
  seedb[5] = dec2[3] ^ dk[7];


  /**
   * factorb = sha256d (seedb)
   */

  u32 w[16] = { 0 };

  for (u32 i = 0; i < 6; i++)
  {
    w[i] = hc_swap32_S (seedb[i]);
  }

  sha256_ctx_t ctx;

  sha256_init   (&ctx);
  sha256_update (&ctx, w, 24);
  sha256_final  (&ctx);

  u32 h0[8];

  for (u32 i = 0; i < 8; i++) h0[i] = ctx.h[i];

  sha256_init   (&ctx);
  sha256_update (&ctx, h0, 32);
  sha256_final  (&ctx);

  u32 key_le2[8];

  for (u32 i = 0; i < 8; i++)
  {
    key_le2[i] = ctx.h[7 - i];
  }


  /**
   * privkey = passpoint * factorb
   */

  u32 x2[8];
  u32 y2[8];

  point_mul_xy (x2, y2, key_le2, &preP);

  u32 h160[5];

  if ((esalt_bufs[DIGESTS_OFFSET_HOST].flagbyte & 0x20) == 0x20)
  {
    hash160_pubkey_compressed (h160, x2, y2);
  }
  else
  {
    hash160_pubkey_uncompressed (h160, x2, y2);
  }


  // rebuild the 25 byte address payload: version byte 0x00, hash160, sha256d checksum

  u8 payload[25];

  payload[0] = 0x00;

  for (u32 i = 0; i < 20; i++)
  {
    payload[1 + i] = (h160[i >> 2] >> (8 * (i & 3))) & 0xff;
  }

  u32 b58w[16] = { 0 };

  for (u32 i = 0; i < 21; i++) // version byte 0x00 + hash160, big endian
  {
    b58w[i >> 2] |= ((u32) payload[i]) << (24 - 8 * (i & 3));
  }

  sha256_init  (&ctx);
  sha256_update (&ctx, b58w, 21);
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

  u32 hs[8];

  for (u32 i = 0; i < 8; i++) hs[i] = ctx.h[i];

  sha256_init  (&ctx);
  sha256_update (&ctx, hs, 32);
  sha256_final (&ctx);

  // digest[0] in the module is stored little endian packed (matching the
  // salt layout the second scrypt expects), while ctx.h is a big endian chunk

  const u32 r0 = hc_swap32_S (ctx.h[0]);
  const u32 r1 = 0;
  const u32 r2 = 0;
  const u32 r3 = 0;

  #define il_pos 0

  #ifdef KERNEL_STATIC
  #include COMPARE_M
  #endif
}
