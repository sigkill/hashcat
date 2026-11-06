/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifndef INC_CIPHER_SM4_H
#define INC_CIPHER_SM4_H

DECLSPEC u32 sm4_tau (const u32 a, SHM_TYPE const u32 *s_sbox);
DECLSPEC u32 sm4_T_transform (const u32 a, SHM_TYPE const u32 *s_sbox);
DECLSPEC u32 sm4_Tp_transform (const u32 a, SHM_TYPE const u32 *s_sbox);
DECLSPEC void sm4_set_encrypt_key (PRIVATE_AS u32 rk[32], PRIVATE_AS const u32 *ukey, SHM_TYPE const u32 *s_sbox);
DECLSPEC void sm4_encrypt_block (PRIVATE_AS const u32 rk[32], PRIVATE_AS const u32 *in, PRIVATE_AS u32 *out, SHM_TYPE const u32 *s_sbox);

#endif // INC_CIPHER_SM4_H
