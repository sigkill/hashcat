/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 *
 * Playfair cipher (Wheatstone, 1854): digraph substitution on a 5x5
 * key-dependent Polybius square (I/J merged). KPA mode: 16-letter
 * plaintext (A-Z) -> 16-letter ciphertext, keyword = password (A-Z
 * letters used, others skipped, J treated as I).
 */

#ifndef INC_CIPHER_PLAYFAIR_H
#define INC_CIPHER_PLAYFAIR_H

DECLSPEC void playfair_encrypt_16 (PRIVATE_AS const u32 *key_buf, const u32 key_len, PRIVATE_AS const u32 *pt, PRIVATE_AS u32 *ct);

#endif // INC_CIPHER_PLAYFAIR_H
