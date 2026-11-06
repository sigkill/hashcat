/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 *
 * RC5-32/12/16 (Rivest, 1994): 64-bit block, up to 16 byte key,
 * little-endian words, data-dependent rotations.
 */

#include "inc_cipher_rc5.h"

DECLSPEC void rc5_set_encrypt_key (PRIVATE_AS u32 S[26], PRIVATE_AS const u32 *ukey)
{
  // expanded key schedule: S[0..25] for 12 rounds, key as 4 LE words

  u32 L[4];

  L[0] = ukey[0];
  L[1] = ukey[1];
  L[2] = ukey[2];
  L[3] = ukey[3];

  S[0] = 0xB7E15163u;

  for (u32 i = 1; i < 26; i++)
  {
    S[i] = S[i - 1] + 0x9E3779B9u;
  }

  u32 i = 0;
  u32 j = 0;
  u32 A = 0;
  u32 B = 0;

  // 3 * max (t, c) = 3 * max (26, 4) mixing steps

  for (u32 k = 0; k < 78; k++)
  {
    A = S[i] = hc_rotl32_S (S[i] + A + B, 3);

    B = L[j] = hc_rotl32_S (L[j] + A + B, (A + B) & 31);

    i++;

    if (i == 26) i = 0;

    j++;

    if (j == 4) j = 0;
  }
}

DECLSPEC void rc5_encrypt_block (PRIVATE_AS const u32 S[26], PRIVATE_AS const u32 *in, PRIVATE_AS u32 *out)
{
  u32 a = in[0] + S[0];
  u32 b = in[1] + S[1];

  for (u32 i = 1; i <= 12; i++)
  {
    a = hc_rotl32_S (a ^ b, b & 31) + S[2 * i];
    b = hc_rotl32_S (b ^ a, a & 31) + S[2 * i + 1];
  }

  out[0] = a;
  out[1] = b;
}
