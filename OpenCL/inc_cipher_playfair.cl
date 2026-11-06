/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 *
 * Playfair cipher (Wheatstone, 1854): digraph substitution on a 5x5
 * key-dependent square, I/J merged. Digraph rules: same row -> letters
 * to the right (wrap), same column -> letters below (wrap), otherwise
 * rectangle corner swap (first CT letter shares the row of the first
 * PT letter).
 *
 * Byte order: PT/CT (salt/digest) bytes and key bytes are little-endian
 * within each u32 (matches hex_to_u32 and the pw_t convention).
 */

#include "inc_cipher_playfair.h"

DECLSPEC u32 pf_le_byte (PRIVATE_AS const u32 *w, const u32 i)
{
  return (w[i / 4] >> ((i % 4) * 8)) & 0xff;
}

DECLSPEC void pf_le_set (PRIVATE_AS u32 *w, const u32 i, const u32 v)
{
  const u32 s = (i % 4) * 8;

  w[i / 4] = (w[i / 4] & ~(0xffu << s)) | ((v & 0xff) << s);
}

DECLSPEC u32 pf_key_byte (PRIVATE_AS const u32 *w, const u32 i)
{
  return (w[i / 4] >> ((i % 4) * 8)) & 0xff;
}

DECLSPEC void playfair_encrypt_16 (PRIVATE_AS const u32 *key_buf, const u32 key_len, PRIVATE_AS const u32 *pt, PRIVATE_AS u32 *ct)
{
  // build the 5x5 square from the keyword (dedup, J -> I),
  // then the remaining alphabet in order (J skipped)

  u32 sq[25];
  u32 posv[26]; // letter index (A=0..Z=25, slot 9 = J unused) -> square index

  u32 seen = 0;
  u32 n = 0;

  for (u32 i = 0; i < key_len; i++)
  {
    u32 b = pf_key_byte (key_buf, i);

    if ((b < 'A') || (b > 'Z')) continue;

    if (b == 'J') b = 'I';

    const u32 idx = b - 'A';

    if (seen & (1u << idx)) continue;

    seen |= 1u << idx;

    sq[n] = b;

    posv[idx] = n;

    n++;
  }

  for (u32 l = 0; l < 26; l++)
  {
    if (l == 9) continue; // J

    if (seen & (1u << l)) continue;

    sq[n] = 'A' + l;

    posv[l] = n;

    n++;
  }

  // encrypt the 16-letter plaintext digraph by digraph

  ct[0] = 0;
  ct[1] = 0;
  ct[2] = 0;
  ct[3] = 0;

  for (u32 i = 0; i < 16; i += 2)
  {
    u32 a = pf_le_byte (pt, i);
    u32 b = pf_le_byte (pt, i + 1);

    if (a == 'J') a = 'I';
    if (b == 'J') b = 'I';

    const u32 pa = posv[a - 'A'];
    const u32 pb = posv[b - 'A'];

    const u32 ra = pa / 5;
    const u32 ca = pa % 5;
    const u32 rb = pb / 5;
    const u32 cb = pb % 5;

    u32 c0;
    u32 c1;

    if (ra == rb)
    {
      c0 = sq[ra * 5 + ((ca + 1) % 5)];
      c1 = sq[rb * 5 + ((cb + 1) % 5)];
    }
    else if (ca == cb)
    {
      c0 = sq[((ra + 1) % 5) * 5 + ca];
      c1 = sq[((rb + 1) % 5) * 5 + cb];
    }
    else
    {
      c0 = sq[ra * 5 + cb];
      c1 = sq[rb * 5 + ca];
    }

    pf_le_set (ct, i,     c0);
    pf_le_set (ct, i + 1, c1);
  }
}
