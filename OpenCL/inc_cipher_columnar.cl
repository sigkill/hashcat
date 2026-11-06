/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 *
 * Columnar transposition: rows = 16 / key_len. For each source column
 * its output rank is the number of columns sorting before it
 * (by key byte, then by position); column content is copied to
 * ct[rank * rows ... rank * rows + rows - 1]. Caller must ensure
 * 16 % key_len == 0 and key_len >= 1.
 *
 * Byte order: PT/CT (salt/digest) bytes and key bytes are little-endian
 * within each u32 (matches hex_to_u32 and the pw_t convention).
 */

#include "inc_cipher_columnar.h"

DECLSPEC u32 co_le_byte (PRIVATE_AS const u32 *w, const u32 i)
{
  return (w[i / 4] >> ((i % 4) * 8)) & 0xff;
}

DECLSPEC void co_le_set (PRIVATE_AS u32 *w, const u32 i, const u32 v)
{
  const u32 s = (i % 4) * 8;

  w[i / 4] = (w[i / 4] & ~(0xffu << s)) | ((v & 0xff) << s);
}

DECLSPEC u32 co_key_byte (PRIVATE_AS const u32 *w, const u32 i)
{
  return (w[i / 4] >> ((i % 4) * 8)) & 0xff;
}

DECLSPEC void columnar_encrypt_16 (PRIVATE_AS const u32 *key_buf, const u32 key_len, PRIVATE_AS const u32 *pt, PRIVATE_AS u32 *ct)
{
  ct[0] = 0;
  ct[1] = 0;
  ct[2] = 0;
  ct[3] = 0;

  if (key_len == 0 || (16 % key_len) != 0) return; // degenerate, cannot match

  const u32 rows = 16 / key_len;

  for (u32 col = 0; col < key_len; col++)
  {
    const u32 kc = co_key_byte (key_buf, col);

    u32 rank = 0;

    for (u32 j = 0; j < key_len; j++)
    {
      const u32 kj = co_key_byte (key_buf, j);

      if (kj < kc) { rank++; continue; }
      if (kj == kc && j < col) rank++;
    }

    for (u32 r = 0; r < rows; r++)
    {
      const u32 o = rank * rows + r;

      co_le_set (ct, o, co_le_byte (pt, r * key_len + col));
    }
  }
}
