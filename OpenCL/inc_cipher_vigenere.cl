/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 *
 * Vigenere cipher: ct[i] = 'A' + (pt[i] + key[i mod keylen]) mod 26,
 * letters relative to 'A'.
 *
 * Byte order: PT/CT (salt/digest) bytes and key bytes are little-endian
 * within each u32 (matches hex_to_u32 and the pw_t convention).
 */

#include "inc_cipher_vigenere.h"

DECLSPEC u32 vg_le_byte (PRIVATE_AS const u32 *w, const u32 i)
{
  return (w[i / 4] >> ((i % 4) * 8)) & 0xff;
}

DECLSPEC void vg_le_set (PRIVATE_AS u32 *w, const u32 i, const u32 v)
{
  const u32 s = (i % 4) * 8;

  w[i / 4] = (w[i / 4] & ~(0xffu << s)) | ((v & 0xff) << s);
}

DECLSPEC void vigenere_encrypt_16 (PRIVATE_AS const u32 *key_buf, const u32 key_len, PRIVATE_AS const u32 *pt, PRIVATE_AS u32 *ct)
{
  ct[0] = 0;
  ct[1] = 0;
  ct[2] = 0;
  ct[3] = 0;

  if (key_len == 0) // degenerate, cannot match a real digest
  {
    ct[0] = pt[0];
    ct[1] = pt[1];
    ct[2] = pt[2];
    ct[3] = pt[3];

    return;
  }

  for (u32 i = 0; i < 16; i++)
  {
    const u32 j  = i % key_len;

    const u32 p  = vg_le_byte (pt, i) - 'A';
    const u32 k  = ((key_buf[j / 4] >> ((j % 4) * 8)) & 0xff) - 'A';

    vg_le_set (ct, i, 'A' + ((p + k) % 26));
  }
}
