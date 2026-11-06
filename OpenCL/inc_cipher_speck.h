/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 *
 * Speck128/128 (Beaulieu et al., ePrint 2013/404): 128-bit block,
 * 128-bit key, 32 rounds, ARX construction with 64-bit words.
 */

#ifndef INC_CIPHER_SPECK_H
#define INC_CIPHER_SPECK_H

#define SPECK128_ROUNDS 32

DECLSPEC void speck128_set_encrypt_key (PRIVATE_AS u64 ks[32], const u64 l0, const u64 k0);
DECLSPEC void speck128_encrypt_block (PRIVATE_AS const u64 ks[32], const u64 in_x, const u64 in_y, PRIVATE_AS u64 *out_x, PRIVATE_AS u64 *out_y);

#endif // INC_CIPHER_SPECK_H
