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
#include M2S(INCLUDE_PATH/inc_cipher_speck.cl)
#endif

KERNEL_FQ KERNEL_FA void m41003_m04 (KERN_ATTR_RULES ())
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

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

  u32 pt[4];

  pt[0] = salt_bufs[SALT_POS_HOST].salt_buf[0];
  pt[1] = salt_bufs[SALT_POS_HOST].salt_buf[1];
  pt[2] = salt_bufs[SALT_POS_HOST].salt_buf[2];
  pt[3] = salt_bufs[SALT_POS_HOST].salt_buf[3];


  /**
   * loop
   */

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    u32 w0[4] = { 0 };
    u32 w1[4] = { 0 };

    const u32x out_len = apply_rules_vect_optimized (pw_buf0, pw_buf1, pw_len, rules_buf, il_pos, w0, w1);

    if (out_len > 16) continue;


        u32 ukey[4];

        ukey[0] = w0[0];
        ukey[1] = w0[1];
        ukey[2] = w0[2];
        ukey[3] = w0[3];

        // key words are little-endian 64-bit halves: k0 = w[0..1], l0 = w[2..3]

        const u64 k0 = hl32_to_64_S (ukey[1], ukey[0]);
        const u64 l0 = hl32_to_64_S (ukey[3], ukey[2]);

        u64 ks[32];

        speck128_set_encrypt_key (ks, l0, k0);

        const u64 bx = hl32_to_64_S (pt[1], pt[0]);
        const u64 by = hl32_to_64_S (pt[3], pt[2]);

        u64 cx;
        u64 cy;

        speck128_encrypt_block (ks, bx, by, &cx, &cy);

        const u32x r0 = l32_from_64_S (cx);
        const u32x r1 = h32_from_64_S (cx);
        const u32x r2 = l32_from_64_S (cy);
        const u32x r3 = h32_from_64_S (cy);

        COMPARE_M_SIMD (r0, r1, r2, r3);

  }
}


KERNEL_FQ KERNEL_FA void m41003_m08 (KERN_ATTR_RULES ())
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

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

  u32 pt[4];

  pt[0] = salt_bufs[SALT_POS_HOST].salt_buf[0];
  pt[1] = salt_bufs[SALT_POS_HOST].salt_buf[1];
  pt[2] = salt_bufs[SALT_POS_HOST].salt_buf[2];
  pt[3] = salt_bufs[SALT_POS_HOST].salt_buf[3];


  /**
   * loop
   */

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    u32 w0[4] = { 0 };
    u32 w1[4] = { 0 };

    const u32x out_len = apply_rules_vect_optimized (pw_buf0, pw_buf1, pw_len, rules_buf, il_pos, w0, w1);

    if (out_len > 16) continue;


        u32 ukey[4];

        ukey[0] = w0[0];
        ukey[1] = w0[1];
        ukey[2] = w0[2];
        ukey[3] = w0[3];

        // key words are little-endian 64-bit halves: k0 = w[0..1], l0 = w[2..3]

        const u64 k0 = hl32_to_64_S (ukey[1], ukey[0]);
        const u64 l0 = hl32_to_64_S (ukey[3], ukey[2]);

        u64 ks[32];

        speck128_set_encrypt_key (ks, l0, k0);

        const u64 bx = hl32_to_64_S (pt[1], pt[0]);
        const u64 by = hl32_to_64_S (pt[3], pt[2]);

        u64 cx;
        u64 cy;

        speck128_encrypt_block (ks, bx, by, &cx, &cy);

        const u32x r0 = l32_from_64_S (cx);
        const u32x r1 = h32_from_64_S (cx);
        const u32x r2 = l32_from_64_S (cy);
        const u32x r3 = h32_from_64_S (cy);

        COMPARE_M_SIMD (r0, r1, r2, r3);

  }
}


KERNEL_FQ KERNEL_FA void m41003_m16 (KERN_ATTR_RULES ())
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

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

  u32 pt[4];

  pt[0] = salt_bufs[SALT_POS_HOST].salt_buf[0];
  pt[1] = salt_bufs[SALT_POS_HOST].salt_buf[1];
  pt[2] = salt_bufs[SALT_POS_HOST].salt_buf[2];
  pt[3] = salt_bufs[SALT_POS_HOST].salt_buf[3];


  /**
   * loop
   */

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    u32 w0[4] = { 0 };
    u32 w1[4] = { 0 };

    const u32x out_len = apply_rules_vect_optimized (pw_buf0, pw_buf1, pw_len, rules_buf, il_pos, w0, w1);

    if (out_len > 16) continue;


        u32 ukey[4];

        ukey[0] = w0[0];
        ukey[1] = w0[1];
        ukey[2] = w0[2];
        ukey[3] = w0[3];

        // key words are little-endian 64-bit halves: k0 = w[0..1], l0 = w[2..3]

        const u64 k0 = hl32_to_64_S (ukey[1], ukey[0]);
        const u64 l0 = hl32_to_64_S (ukey[3], ukey[2]);

        u64 ks[32];

        speck128_set_encrypt_key (ks, l0, k0);

        const u64 bx = hl32_to_64_S (pt[1], pt[0]);
        const u64 by = hl32_to_64_S (pt[3], pt[2]);

        u64 cx;
        u64 cy;

        speck128_encrypt_block (ks, bx, by, &cx, &cy);

        const u32x r0 = l32_from_64_S (cx);
        const u32x r1 = h32_from_64_S (cx);
        const u32x r2 = l32_from_64_S (cy);
        const u32x r3 = h32_from_64_S (cy);

        COMPARE_M_SIMD (r0, r1, r2, r3);

  }
}


KERNEL_FQ KERNEL_FA void m41003_s04 (KERN_ATTR_RULES ())
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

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

  u32 pt[4];

  pt[0] = salt_bufs[SALT_POS_HOST].salt_buf[0];
  pt[1] = salt_bufs[SALT_POS_HOST].salt_buf[1];
  pt[2] = salt_bufs[SALT_POS_HOST].salt_buf[2];
  pt[3] = salt_bufs[SALT_POS_HOST].salt_buf[3];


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

    const u32x out_len = apply_rules_vect_optimized (pw_buf0, pw_buf1, pw_len, rules_buf, il_pos, w0, w1);

    if (out_len > 16) continue;


        u32 ukey[4];

        ukey[0] = w0[0];
        ukey[1] = w0[1];
        ukey[2] = w0[2];
        ukey[3] = w0[3];

        // key words are little-endian 64-bit halves: k0 = w[0..1], l0 = w[2..3]

        const u64 k0 = hl32_to_64_S (ukey[1], ukey[0]);
        const u64 l0 = hl32_to_64_S (ukey[3], ukey[2]);

        u64 ks[32];

        speck128_set_encrypt_key (ks, l0, k0);

        const u64 bx = hl32_to_64_S (pt[1], pt[0]);
        const u64 by = hl32_to_64_S (pt[3], pt[2]);

        u64 cx;
        u64 cy;

        speck128_encrypt_block (ks, bx, by, &cx, &cy);

        const u32x r0 = l32_from_64_S (cx);
        const u32x r1 = h32_from_64_S (cx);
        const u32x r2 = l32_from_64_S (cy);
        const u32x r3 = h32_from_64_S (cy);

        COMPARE_S_SIMD (r0, r1, r2, r3);

  }
}


KERNEL_FQ KERNEL_FA void m41003_s08 (KERN_ATTR_RULES ())
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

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

  u32 pt[4];

  pt[0] = salt_bufs[SALT_POS_HOST].salt_buf[0];
  pt[1] = salt_bufs[SALT_POS_HOST].salt_buf[1];
  pt[2] = salt_bufs[SALT_POS_HOST].salt_buf[2];
  pt[3] = salt_bufs[SALT_POS_HOST].salt_buf[3];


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

    const u32x out_len = apply_rules_vect_optimized (pw_buf0, pw_buf1, pw_len, rules_buf, il_pos, w0, w1);

    if (out_len > 16) continue;


        u32 ukey[4];

        ukey[0] = w0[0];
        ukey[1] = w0[1];
        ukey[2] = w0[2];
        ukey[3] = w0[3];

        // key words are little-endian 64-bit halves: k0 = w[0..1], l0 = w[2..3]

        const u64 k0 = hl32_to_64_S (ukey[1], ukey[0]);
        const u64 l0 = hl32_to_64_S (ukey[3], ukey[2]);

        u64 ks[32];

        speck128_set_encrypt_key (ks, l0, k0);

        const u64 bx = hl32_to_64_S (pt[1], pt[0]);
        const u64 by = hl32_to_64_S (pt[3], pt[2]);

        u64 cx;
        u64 cy;

        speck128_encrypt_block (ks, bx, by, &cx, &cy);

        const u32x r0 = l32_from_64_S (cx);
        const u32x r1 = h32_from_64_S (cx);
        const u32x r2 = l32_from_64_S (cy);
        const u32x r3 = h32_from_64_S (cy);

        COMPARE_S_SIMD (r0, r1, r2, r3);

  }
}


KERNEL_FQ KERNEL_FA void m41003_s16 (KERN_ATTR_RULES ())
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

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

  u32 pt[4];

  pt[0] = salt_bufs[SALT_POS_HOST].salt_buf[0];
  pt[1] = salt_bufs[SALT_POS_HOST].salt_buf[1];
  pt[2] = salt_bufs[SALT_POS_HOST].salt_buf[2];
  pt[3] = salt_bufs[SALT_POS_HOST].salt_buf[3];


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

    const u32x out_len = apply_rules_vect_optimized (pw_buf0, pw_buf1, pw_len, rules_buf, il_pos, w0, w1);

    if (out_len > 16) continue;


        u32 ukey[4];

        ukey[0] = w0[0];
        ukey[1] = w0[1];
        ukey[2] = w0[2];
        ukey[3] = w0[3];

        // key words are little-endian 64-bit halves: k0 = w[0..1], l0 = w[2..3]

        const u64 k0 = hl32_to_64_S (ukey[1], ukey[0]);
        const u64 l0 = hl32_to_64_S (ukey[3], ukey[2]);

        u64 ks[32];

        speck128_set_encrypt_key (ks, l0, k0);

        const u64 bx = hl32_to_64_S (pt[1], pt[0]);
        const u64 by = hl32_to_64_S (pt[3], pt[2]);

        u64 cx;
        u64 cy;

        speck128_encrypt_block (ks, bx, by, &cx, &cy);

        const u32x r0 = l32_from_64_S (cx);
        const u32x r1 = h32_from_64_S (cx);
        const u32x r2 = l32_from_64_S (cy);
        const u32x r3 = h32_from_64_S (cy);

        COMPARE_S_SIMD (r0, r1, r2, r3);

  }
}

