/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifndef INC_CIPHER_MAGMA_H
#define INC_CIPHER_MAGMA_H

DECLSPEC u32 magma_g (const u32 a, const u32 k, SHM_TYPE const u32 *s_pi);
DECLSPEC void magma_set_encrypt_key (PRIVATE_AS u32 rk[32], PRIVATE_AS const u32 *ukey);
DECLSPEC void magma_encrypt_block (PRIVATE_AS const u32 rk[32], PRIVATE_AS const u32 *in, PRIVATE_AS u32 *out, SHM_TYPE const u32 *s_pi);

#endif // INC_CIPHER_MAGMA_H
