/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 *
 * GOST R 34.12-2015 "Magma" (GOST 28147-89 structure, TC26 S-boxes).
 * 64-bit block, 256-bit key, 32 rounds. Big-endian block and key words,
 * the hashcat input words are little-endian and get byte-swapped here.
 *
 * The TC26 PI table is stored flat: row i, column j is PI[i][j] at index i*16 + j.
 * The per-nibble substitution in _g (a, k) picks row i for nibble i of t = a + k.
 */

#include "inc_cipher_magma.h"

CONSTANT_VK u32a MAGMA_PI[128] =
{
  12,  4,  6,  2, 10,  5, 11,  9, 14,  8, 13,  7,  0,  3, 15,  1,
   6,  8,  2,  3,  9, 10,  5, 12,  1, 14,  4,  7, 11, 13,  0, 15,
  11,  3,  5,  8,  2, 15, 10, 13, 14,  1,  7,  4, 12,  9,  6,  0,
  12,  8,  2,  1, 13,  4, 15,  6,  7,  0, 10,  5,  3, 14,  9, 11,
   7, 15,  5, 10,  8,  1,  6, 13,  0,  9,  3, 14, 11,  4,  2, 12,
   5, 13, 15,  6,  9,  2, 12, 10, 11,  7,  8,  1,  4,  3, 14,  0,
   8, 14,  2,  5,  6,  9,  1, 12, 15,  4, 11,  0, 13, 10,  3,  7,
   1,  7, 14, 13,  0,  5,  8,  3,  4, 15, 10,  6,  9, 12, 11,  2
};

// GOST 28147-89 round function: S-boxes over t = a + k, then rotate left 11

DECLSPEC u32 magma_g (const u32 a, const u32 k, SHM_TYPE const u32 *s_pi)
{
  const u32 t = a + k;

  u32 o = 0;

  o |= s_pi[ 0 * 16 + ((t >>  0) & 0xf)] <<  0;
  o |= s_pi[ 1 * 16 + ((t >>  4) & 0xf)] <<  4;
  o |= s_pi[ 2 * 16 + ((t >>  8) & 0xf)] <<  8;
  o |= s_pi[ 3 * 16 + ((t >> 12) & 0xf)] << 12;
  o |= s_pi[ 4 * 16 + ((t >> 16) & 0xf)] << 16;
  o |= s_pi[ 5 * 16 + ((t >> 20) & 0xf)] << 20;
  o |= s_pi[ 6 * 16 + ((t >> 24) & 0xf)] << 24;
  o |= s_pi[ 7 * 16 + ((t >> 28) & 0xf)] << 28;

  return hc_rotl32_S (o, 11);
}

// ukey comes in as hashcat little-endian words (password bytes) and is
// byte-swapped to the big-endian 32-bit words the key schedule works on.
// Key schedule: K1..K8 repeated 3 times, then K8..K1 reversed.

DECLSPEC void magma_set_encrypt_key (PRIVATE_AS u32 rk[32], PRIVATE_AS const u32 *ukey)
{
  u32 be[8];

  for (int i = 0; i < 8; i++)
  {
    be[i] = hc_swap32_S (ukey[i]);
  }

  for (int i = 0; i < 24; i++)
  {
    rk[i] = be[i & 7];
  }

  for (int i = 0; i < 8; i++)
  {
    rk[24 + i] = be[7 - i];
  }
}

// in/out are 2 hashcat little-endian words each (8 bytes); they are swapped
// to big-endian on the way in and back on the way out. 31 rounds of
// (a, b) = (b, a ^ g (b, k)) then a final a ^= g (b, k31) without a swap.

DECLSPEC void magma_encrypt_block (PRIVATE_AS const u32 rk[32], PRIVATE_AS const u32 *in, PRIVATE_AS u32 *out, SHM_TYPE const u32 *s_pi)
{
  u32 a = hc_swap32_S (in[0]);
  u32 b = hc_swap32_S (in[1]);

  for (int i = 0; i < 31; i++)
  {
    const u32 t = a;

    a = b;
    b = t ^ magma_g (b, rk[i], s_pi);
  }

  a = a ^ magma_g (b, rk[31], s_pi);

  out[0] = hc_swap32_S (a);
  out[1] = hc_swap32_S (b);
}
