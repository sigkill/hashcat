/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 *
 * Vigenere cipher (16th c.): polyalphabetic shift cipher,
 * shift_i = key[i mod keylen]. KPA mode: 16-letter plaintext
 * (A-Z) -> 16-letter ciphertext, keyword = password (A-Z).
 */

#ifndef INC_CIPHER_VIGENERE_H
#define INC_CIPHER_VIGENERE_H

DECLSPEC void vigenere_encrypt_16 (PRIVATE_AS const u32 *key_buf, const u32 key_len, PRIVATE_AS const u32 *pt, PRIVATE_AS u32 *ct);

#endif // INC_CIPHER_VIGENERE_H
