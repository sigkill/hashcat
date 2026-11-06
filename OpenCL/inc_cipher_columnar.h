/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 *
 * Columnar transposition cipher: 16-letter plaintext written row-wise
 * into a grid of key_len columns, columns read in key-letter rank order
 * (rank by byte value, ties by position). key_len must divide 16.
 */

#ifndef INC_CIPHER_COLUMNAR_H
#define INC_CIPHER_COLUMNAR_H

DECLSPEC void columnar_encrypt_16 (PRIVATE_AS const u32 *key_buf, const u32 key_len, PRIVATE_AS const u32 *pt, PRIVATE_AS u32 *ct);

#endif // INC_CIPHER_COLUMNAR_H
