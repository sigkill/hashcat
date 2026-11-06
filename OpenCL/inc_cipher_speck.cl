/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 *
 * Speck128/128 (Beaulieu et al., ePrint 2013/404): 128-bit block,
 * 128-bit key, 32 rounds, ARX construction with 64-bit words.
 * Round function: x = (ror64 (x, 8) + y) ^ k; y = rol64 (y, 3) ^ x.
 */

#include "inc_cipher_speck.h"

DECLSPEC void speck128_set_encrypt_key (PRIVATE_AS u64 ks[32], const u64 l0, const u64 k0)
{
  u64 l = l0;
  u64 k = k0;

  ks[0] = k;

  for (u32 i = 0; i < 31; i++)
  {
    l = (k + hc_rotr64_S (l, 8)) ^ (u64) i;

    k = hc_rotl64_S (k, 3) ^ l;

    ks[i + 1] = k;
  }
}

DECLSPEC void speck128_encrypt_block (PRIVATE_AS const u64 ks[32], const u64 in_x, const u64 in_y, PRIVATE_AS u64 *out_x, PRIVATE_AS u64 *out_y)
{
  u64 x = in_x;
  u64 y = in_y;

  for (u32 i = 0; i < SPECK128_ROUNDS; i++)
  {
    x = (hc_rotr64_S (x, 8) + y) ^ ks[i];

    y = hc_rotl64_S (y, 3) ^ x;
  }

  *out_x = x;
  *out_y = y;
}
