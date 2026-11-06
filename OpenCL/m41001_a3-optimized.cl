/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

//#define NEW_SIMD_CODE

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_simd.cl)
#include M2S(INCLUDE_PATH/inc_cipher_magma.cl)
#endif

DECLSPEC void m41001m (SHM_TYPE u32a *s_pi, PRIVATE_AS u32 *w, const u32 pw_len, KERN_ATTR_FUNC_VECTOR ())
{

  /**
   * modifiers are taken from args
   */

  /**
   * Salt prep
   */


  u32 pt[2];

  pt[0] = salt_bufs[SALT_POS_HOST].salt_buf[0];
  pt[1] = salt_bufs[SALT_POS_HOST].salt_buf[1];


  /**
   * loop
   */

  u32 w0l = w[0];

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    const u32x w0r = words_buf_r[il_pos / VECT_SIZE];

    const u32x w0 = w0l | w0r;


        u32 ukey[8];
    
        ukey[0] = w0;
        ukey[1] = w[1];
        ukey[2] = w[2];
        ukey[3] = w[3];
        ukey[4] = w[4];
        ukey[5] = w[5];
        ukey[6] = w[6];
        ukey[7] = w[7];
    
        u32 rk[32];
    
        magma_set_encrypt_key (rk, ukey);
    
        u32 ct[2];
    
        magma_encrypt_block (rk, pt, ct, s_pi);
    
        const u32x r0 = ct[0];
        const u32x r1 = ct[1];
        const u32x r2 = 0;
        const u32x r3 = 0;
    
        COMPARE_M_SIMD (r0, r1, r2, r3);

  }
}


DECLSPEC void m41001s (SHM_TYPE u32a *s_pi, PRIVATE_AS u32 *w, const u32 pw_len, KERN_ATTR_FUNC_VECTOR ())
{

  /**
   * modifiers are taken from args
   */

  /**
   * Salt prep
   */


  u32 pt[2];

  pt[0] = salt_bufs[SALT_POS_HOST].salt_buf[0];
  pt[1] = salt_bufs[SALT_POS_HOST].salt_buf[1];


  /**
   * digest
   */

  const u32 search[4] =
  {
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R0],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R1],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R2],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R3]
  };


  /**
   * loop
   */

  u32 w0l = w[0];

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    const u32x w0r = words_buf_r[il_pos / VECT_SIZE];

    const u32x w0 = w0l | w0r;


        u32 ukey[8];
    
        ukey[0] = w0;
        ukey[1] = w[1];
        ukey[2] = w[2];
        ukey[3] = w[3];
        ukey[4] = w[4];
        ukey[5] = w[5];
        ukey[6] = w[6];
        ukey[7] = w[7];
    
        u32 rk[32];
    
        magma_set_encrypt_key (rk, ukey);
    
        u32 ct[2];
    
        magma_encrypt_block (rk, pt, ct, s_pi);
    
        const u32x r0 = ct[0];
        const u32x r1 = ct[1];
        const u32x r2 = 0;
        const u32x r3 = 0;
    
        COMPARE_S_SIMD (r0, r1, r2, r3);

  }
}


KERNEL_FQ KERNEL_FA void m41001_m04 (KERN_ATTR_VECTOR ())
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  /**
   * magma shared
   */

  #ifdef REAL_SHM

  LOCAL_VK u32 s_pi[128];

  for (u32 i = lid; i < 128; i += lsz)
  {
    s_pi[i] = MAGMA_PI[i];
  }

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_pi = MAGMA_PI;

  #endif


  if (gid >= GID_CNT) return;


  /**
   * base
   */

  u32 w[16];

  w[ 0] = pws[gid].i[ 0];
  w[ 1] = pws[gid].i[ 1];
  w[ 2] = pws[gid].i[ 2];
  w[ 3] = pws[gid].i[ 3];
  w[ 4] = 0;
  w[ 5] = 0;
  w[ 6] = 0;
  w[ 7] = 0;
  w[ 8] = 0;
  w[ 9] = 0;
  w[10] = 0;
  w[11] = 0;
  w[12] = 0;
  w[13] = 0;
  w[14] = 0;
  w[15] = 0;

  const u32 pw_len = pws[gid].pw_len & 63;

  /**
   * main
   */

  m41001m (s_pi, w, pw_len, pws, rules_buf, combs_buf, words_buf_r, tmps, hooks, bitmaps_buf_s1_a, bitmaps_buf_s1_b, bitmaps_buf_s1_c, bitmaps_buf_s1_d, bitmaps_buf_s2_a, bitmaps_buf_s2_b, bitmaps_buf_s2_c, bitmaps_buf_s2_d, plains_buf, digests_buf, hashes_shown, salt_bufs, esalt_bufs, d_return_buf, d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, kernel_param, gid, lid, lsz);
}


KERNEL_FQ KERNEL_FA void m41001_m08 (KERN_ATTR_VECTOR ())
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  /**
   * magma shared
   */

  #ifdef REAL_SHM

  LOCAL_VK u32 s_pi[128];

  for (u32 i = lid; i < 128; i += lsz)
  {
    s_pi[i] = MAGMA_PI[i];
  }

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_pi = MAGMA_PI;

  #endif


  if (gid >= GID_CNT) return;


  /**
   * base
   */

  u32 w[16];

  w[ 0] = pws[gid].i[ 0];
  w[ 1] = pws[gid].i[ 1];
  w[ 2] = pws[gid].i[ 2];
  w[ 3] = pws[gid].i[ 3];
  w[ 4] = pws[gid].i[ 4];
  w[ 5] = pws[gid].i[ 5];
  w[ 6] = pws[gid].i[ 6];
  w[ 7] = pws[gid].i[ 7];
  w[ 8] = 0;
  w[ 9] = 0;
  w[10] = 0;
  w[11] = 0;
  w[12] = 0;
  w[13] = 0;
  w[14] = 0;
  w[15] = 0;

  const u32 pw_len = pws[gid].pw_len & 63;

  /**
   * main
   */

  m41001m (s_pi, w, pw_len, pws, rules_buf, combs_buf, words_buf_r, tmps, hooks, bitmaps_buf_s1_a, bitmaps_buf_s1_b, bitmaps_buf_s1_c, bitmaps_buf_s1_d, bitmaps_buf_s2_a, bitmaps_buf_s2_b, bitmaps_buf_s2_c, bitmaps_buf_s2_d, plains_buf, digests_buf, hashes_shown, salt_bufs, esalt_bufs, d_return_buf, d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, kernel_param, gid, lid, lsz);
}


KERNEL_FQ KERNEL_FA void m41001_m16 (KERN_ATTR_VECTOR ())
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  /**
   * magma shared
   */

  #ifdef REAL_SHM

  LOCAL_VK u32 s_pi[128];

  for (u32 i = lid; i < 128; i += lsz)
  {
    s_pi[i] = MAGMA_PI[i];
  }

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_pi = MAGMA_PI;

  #endif


  if (gid >= GID_CNT) return;


  /**
   * base
   */

  u32 w[16];

  w[ 0] = pws[gid].i[ 0];
  w[ 1] = pws[gid].i[ 1];
  w[ 2] = pws[gid].i[ 2];
  w[ 3] = pws[gid].i[ 3];
  w[ 4] = pws[gid].i[ 4];
  w[ 5] = pws[gid].i[ 5];
  w[ 6] = pws[gid].i[ 6];
  w[ 7] = pws[gid].i[ 7];
  w[ 8] = 0;
  w[ 9] = 0;
  w[10] = 0;
  w[11] = 0;
  w[12] = 0;
  w[13] = 0;
  w[14] = 0;
  w[15] = 0;

  const u32 pw_len = pws[gid].pw_len & 63;

  /**
   * main
   */

  m41001m (s_pi, w, pw_len, pws, rules_buf, combs_buf, words_buf_r, tmps, hooks, bitmaps_buf_s1_a, bitmaps_buf_s1_b, bitmaps_buf_s1_c, bitmaps_buf_s1_d, bitmaps_buf_s2_a, bitmaps_buf_s2_b, bitmaps_buf_s2_c, bitmaps_buf_s2_d, plains_buf, digests_buf, hashes_shown, salt_bufs, esalt_bufs, d_return_buf, d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, kernel_param, gid, lid, lsz);
}


KERNEL_FQ KERNEL_FA void m41001_s04 (KERN_ATTR_VECTOR ())
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  /**
   * magma shared
   */

  #ifdef REAL_SHM

  LOCAL_VK u32 s_pi[128];

  for (u32 i = lid; i < 128; i += lsz)
  {
    s_pi[i] = MAGMA_PI[i];
  }

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_pi = MAGMA_PI;

  #endif


  if (gid >= GID_CNT) return;


  /**
   * base
   */

  u32 w[16];

  w[ 0] = pws[gid].i[ 0];
  w[ 1] = pws[gid].i[ 1];
  w[ 2] = pws[gid].i[ 2];
  w[ 3] = pws[gid].i[ 3];
  w[ 4] = 0;
  w[ 5] = 0;
  w[ 6] = 0;
  w[ 7] = 0;
  w[ 8] = 0;
  w[ 9] = 0;
  w[10] = 0;
  w[11] = 0;
  w[12] = 0;
  w[13] = 0;
  w[14] = 0;
  w[15] = 0;

  const u32 pw_len = pws[gid].pw_len & 63;

  /**
   * main
   */

  m41001s (s_pi, w, pw_len, pws, rules_buf, combs_buf, words_buf_r, tmps, hooks, bitmaps_buf_s1_a, bitmaps_buf_s1_b, bitmaps_buf_s1_c, bitmaps_buf_s1_d, bitmaps_buf_s2_a, bitmaps_buf_s2_b, bitmaps_buf_s2_c, bitmaps_buf_s2_d, plains_buf, digests_buf, hashes_shown, salt_bufs, esalt_bufs, d_return_buf, d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, kernel_param, gid, lid, lsz);
}


KERNEL_FQ KERNEL_FA void m41001_s08 (KERN_ATTR_VECTOR ())
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  /**
   * magma shared
   */

  #ifdef REAL_SHM

  LOCAL_VK u32 s_pi[128];

  for (u32 i = lid; i < 128; i += lsz)
  {
    s_pi[i] = MAGMA_PI[i];
  }

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_pi = MAGMA_PI;

  #endif


  if (gid >= GID_CNT) return;


  /**
   * base
   */

  u32 w[16];

  w[ 0] = pws[gid].i[ 0];
  w[ 1] = pws[gid].i[ 1];
  w[ 2] = pws[gid].i[ 2];
  w[ 3] = pws[gid].i[ 3];
  w[ 4] = pws[gid].i[ 4];
  w[ 5] = pws[gid].i[ 5];
  w[ 6] = pws[gid].i[ 6];
  w[ 7] = pws[gid].i[ 7];
  w[ 8] = 0;
  w[ 9] = 0;
  w[10] = 0;
  w[11] = 0;
  w[12] = 0;
  w[13] = 0;
  w[14] = 0;
  w[15] = 0;

  const u32 pw_len = pws[gid].pw_len & 63;

  /**
   * main
   */

  m41001s (s_pi, w, pw_len, pws, rules_buf, combs_buf, words_buf_r, tmps, hooks, bitmaps_buf_s1_a, bitmaps_buf_s1_b, bitmaps_buf_s1_c, bitmaps_buf_s1_d, bitmaps_buf_s2_a, bitmaps_buf_s2_b, bitmaps_buf_s2_c, bitmaps_buf_s2_d, plains_buf, digests_buf, hashes_shown, salt_bufs, esalt_bufs, d_return_buf, d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, kernel_param, gid, lid, lsz);
}


KERNEL_FQ KERNEL_FA void m41001_s16 (KERN_ATTR_VECTOR ())
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  /**
   * magma shared
   */

  #ifdef REAL_SHM

  LOCAL_VK u32 s_pi[128];

  for (u32 i = lid; i < 128; i += lsz)
  {
    s_pi[i] = MAGMA_PI[i];
  }

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_pi = MAGMA_PI;

  #endif


  if (gid >= GID_CNT) return;


  /**
   * base
   */

  u32 w[16];

  w[ 0] = pws[gid].i[ 0];
  w[ 1] = pws[gid].i[ 1];
  w[ 2] = pws[gid].i[ 2];
  w[ 3] = pws[gid].i[ 3];
  w[ 4] = pws[gid].i[ 4];
  w[ 5] = pws[gid].i[ 5];
  w[ 6] = pws[gid].i[ 6];
  w[ 7] = pws[gid].i[ 7];
  w[ 8] = 0;
  w[ 9] = 0;
  w[10] = 0;
  w[11] = 0;
  w[12] = 0;
  w[13] = 0;
  w[14] = 0;
  w[15] = 0;

  const u32 pw_len = pws[gid].pw_len & 63;

  /**
   * main
   */

  m41001s (s_pi, w, pw_len, pws, rules_buf, combs_buf, words_buf_r, tmps, hooks, bitmaps_buf_s1_a, bitmaps_buf_s1_b, bitmaps_buf_s1_c, bitmaps_buf_s1_d, bitmaps_buf_s2_a, bitmaps_buf_s2_b, bitmaps_buf_s2_c, bitmaps_buf_s2_d, plains_buf, digests_buf, hashes_shown, salt_bufs, esalt_bufs, d_return_buf, d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, kernel_param, gid, lid, lsz);
}


