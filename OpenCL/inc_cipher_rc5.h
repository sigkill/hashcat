/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifndef INC_CIPHER_RC5_H
#define INC_CIPHER_RC5_H

DECLSPEC void rc5_set_encrypt_key (PRIVATE_AS u32 S[26], PRIVATE_AS const u32 *ukey);
DECLSPEC void rc5_encrypt_block (PRIVATE_AS const u32 S[26], PRIVATE_AS const u32 *in, PRIVATE_AS u32 *out);

#endif // INC_CIPHER_RC5_H
