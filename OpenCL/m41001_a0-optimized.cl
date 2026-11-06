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
#include M2S(INCLUDE_PATH/inc_rp_optimized.h)
#include M2S(INCLUDE_PATH/inc_rp_optimized.cl)
#include M2S(INCLUDE_PATH/inc_simd.cl)
#include M2S(INCLUDE_PATH/inc_cipher_magma.cl)
#endif

KERNEL_FQ KERNEL_FA void m41001_m04 (KERN_ATTR_RULES ())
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
   * modifier
   */

  u32 pw_buf0[4];
  u32 pw_buf1[4];

  pw_buf0[0] = pws[gid].i[0];
  pw_buf0[1] = pws[gid].i[1];
  pw_buf0[2] = pws[gid].i[2];
  pw_buf0[3] = pws[gid].i[3];
  pw_buf1[0] = pws[gid].i[4];
  pw_buf1[1] = pws[gid].i[5];
  pw_buf1[2] = pws[gid].i[6];
  pw_buf1[3] = pws[gid].i[7];


  const u32 pw_len = pws[gid].pw_len & 63;

  /**
   * Salt prep
   */

  u32 pt[2];

  pt[0] = salt_bufs[SALT_POS_HOST].salt_buf[0];
  pt[1] = salt_bufs[SALT_POS_HOST].salt_buf[1];


  /**
   * loop
   */

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    u32 w0[4] = { 0 };
    u32 w1[4] = { 0 };

    // A rule can grow the word past the 32 byte key.

    const u32x out_len = apply_rules_vect_optimized (pw_buf0, pw_buf1, pw_len, rules_buf, il_pos, w0, w1);

    if (out_len > 32) continue;


        u32 ukey[8];
    
        ukey[0] = w0[0];
        ukey[1] = w0[1];
        ukey[2] = w0[2];
        ukey[3] = w0[3];
        ukey[4] = w1[0];
        ukey[5] = w1[1];
        ukey[6] = w1[2];
        ukey[7] = w1[3];
    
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

KERNEL_FQ KERNEL_FA void m41001_m08 (KERN_ATTR_RULES ())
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
   * modifier
   */

  u32 pw_buf0[4];
  u32 pw_buf1[4];

  pw_buf0[0] = pws[gid].i[0];
  pw_buf0[1] = pws[gid].i[1];
  pw_buf0[2] = pws[gid].i[2];
  pw_buf0[3] = pws[gid].i[3];
  pw_buf1[0] = pws[gid].i[4];
  pw_buf1[1] = pws[gid].i[5];
  pw_buf1[2] = pws[gid].i[6];
  pw_buf1[3] = pws[gid].i[7];


  const u32 pw_len = pws[gid].pw_len & 63;

  /**
   * Salt prep
   */

  u32 pt[2];

  pt[0] = salt_bufs[SALT_POS_HOST].salt_buf[0];
  pt[1] = salt_bufs[SALT_POS_HOST].salt_buf[1];


  /**
   * loop
   */

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    u32 w0[4] = { 0 };
    u32 w1[4] = { 0 };

    // A rule can grow the word past the 32 byte key.

    const u32x out_len = apply_rules_vect_optimized (pw_buf0, pw_buf1, pw_len, rules_buf, il_pos, w0, w1);

    if (out_len > 32) continue;


        u32 ukey[8];
    
        ukey[0] = w0[0];
        ukey[1] = w0[1];
        ukey[2] = w0[2];
        ukey[3] = w0[3];
        ukey[4] = w1[0];
        ukey[5] = w1[1];
        ukey[6] = w1[2];
        ukey[7] = w1[3];
    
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

KERNEL_FQ KERNEL_FA void m41001_m16 (KERN_ATTR_RULES ())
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
   * modifier
   */

  u32 pw_buf0[4];
  u32 pw_buf1[4];

  pw_buf0[0] = pws[gid].i[0];
  pw_buf0[1] = pws[gid].i[1];
  pw_buf0[2] = pws[gid].i[2];
  pw_buf0[3] = pws[gid].i[3];
  pw_buf1[0] = pws[gid].i[4];
  pw_buf1[1] = pws[gid].i[5];
  pw_buf1[2] = pws[gid].i[6];
  pw_buf1[3] = pws[gid].i[7];


  const u32 pw_len = pws[gid].pw_len & 63;

  /**
   * Salt prep
   */

  u32 pt[2];

  pt[0] = salt_bufs[SALT_POS_HOST].salt_buf[0];
  pt[1] = salt_bufs[SALT_POS_HOST].salt_buf[1];


  /**
   * loop
   */

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    u32 w0[4] = { 0 };
    u32 w1[4] = { 0 };

    // A rule can grow the word past the 32 byte key.

    const u32x out_len = apply_rules_vect_optimized (pw_buf0, pw_buf1, pw_len, rules_buf, il_pos, w0, w1);

    if (out_len > 32) continue;


        u32 ukey[8];
    
        ukey[0] = w0[0];
        ukey[1] = w0[1];
        ukey[2] = w0[2];
        ukey[3] = w0[3];
        ukey[4] = w1[0];
        ukey[5] = w1[1];
        ukey[6] = w1[2];
        ukey[7] = w1[3];
    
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

KERNEL_FQ KERNEL_FA void m41001_s04 (KERN_ATTR_RULES ())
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
   * modifier
   */

  u32 pw_buf0[4];
  u32 pw_buf1[4];

  pw_buf0[0] = pws[gid].i[0];
  pw_buf0[1] = pws[gid].i[1];
  pw_buf0[2] = pws[gid].i[2];
  pw_buf0[3] = pws[gid].i[3];
  pw_buf1[0] = pws[gid].i[4];
  pw_buf1[1] = pws[gid].i[5];
  pw_buf1[2] = pws[gid].i[6];
  pw_buf1[3] = pws[gid].i[7];


  const u32 pw_len = pws[gid].pw_len & 63;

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

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    u32 w0[4] = { 0 };
    u32 w1[4] = { 0 };

    // A rule can grow the word past the 32 byte key.

    const u32x out_len = apply_rules_vect_optimized (pw_buf0, pw_buf1, pw_len, rules_buf, il_pos, w0, w1);

    if (out_len > 32) continue;


        u32 ukey[8];
    
        ukey[0] = w0[0];
        ukey[1] = w0[1];
        ukey[2] = w0[2];
        ukey[3] = w0[3];
        ukey[4] = w1[0];
        ukey[5] = w1[1];
        ukey[6] = w1[2];
        ukey[7] = w1[3];
    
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

KERNEL_FQ KERNEL_FA void m41001_s08 (KERN_ATTR_RULES ())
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
   * modifier
   */

  u32 pw_buf0[4];
  u32 pw_buf1[4];

  pw_buf0[0] = pws[gid].i[0];
  pw_buf0[1] = pws[gid].i[1];
  pw_buf0[2] = pws[gid].i[2];
  pw_buf0[3] = pws[gid].i[3];
  pw_buf1[0] = pws[gid].i[4];
  pw_buf1[1] = pws[gid].i[5];
  pw_buf1[2] = pws[gid].i[6];
  pw_buf1[3] = pws[gid].i[7];


  const u32 pw_len = pws[gid].pw_len & 63;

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

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    u32 w0[4] = { 0 };
    u32 w1[4] = { 0 };

    // A rule can grow the word past the 32 byte key.

    const u32x out_len = apply_rules_vect_optimized (pw_buf0, pw_buf1, pw_len, rules_buf, il_pos, w0, w1);

    if (out_len > 32) continue;


        u32 ukey[8];
    
        ukey[0] = w0[0];
        ukey[1] = w0[1];
        ukey[2] = w0[2];
        ukey[3] = w0[3];
        ukey[4] = w1[0];
        ukey[5] = w1[1];
        ukey[6] = w1[2];
        ukey[7] = w1[3];
    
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

KERNEL_FQ KERNEL_FA void m41001_s16 (KERN_ATTR_RULES ())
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
   * modifier
   */

  u32 pw_buf0[4];
  u32 pw_buf1[4];

  pw_buf0[0] = pws[gid].i[0];
  pw_buf0[1] = pws[gid].i[1];
  pw_buf0[2] = pws[gid].i[2];
  pw_buf0[3] = pws[gid].i[3];
  pw_buf1[0] = pws[gid].i[4];
  pw_buf1[1] = pws[gid].i[5];
  pw_buf1[2] = pws[gid].i[6];
  pw_buf1[3] = pws[gid].i[7];


  const u32 pw_len = pws[gid].pw_len & 63;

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

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    u32 w0[4] = { 0 };
    u32 w1[4] = { 0 };

    // A rule can grow the word past the 32 byte key.

    const u32x out_len = apply_rules_vect_optimized (pw_buf0, pw_buf1, pw_len, rules_buf, il_pos, w0, w1);

    if (out_len > 32) continue;


        u32 ukey[8];
    
        ukey[0] = w0[0];
        ukey[1] = w0[1];
        ukey[2] = w0[2];
        ukey[3] = w0[3];
        ukey[4] = w1[0];
        ukey[5] = w1[1];
        ukey[6] = w1[2];
        ukey[7] = w1[3];
    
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

