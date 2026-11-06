/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include <inttypes.h>
#include "common.h"
#include "types.h"
#include "modules.h"
#include "bitops.h"
#include "convert.h"
#include "shared.h"
#include "parser.h"
#include "memory.h"
#include "emu_inc_hash_sha256.h"
#include "emu_inc_hash_base58.h"

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_5;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_CRYPTOCURRENCY_WALLET;
static const char *HASH_NAME      = "Bitcoin BIP-39 mnemonic to P2PKH address (empty passphrase)";
static const u64   KERN_TYPE      = 40901;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_MULTIHASH_DESPITE_ESALT
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MP_MULTI_DISABLE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_NATIVE_THREADS;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
static const char *ST_HASH        = "$bip39$1BZ9j3F7m4H1RPyeDp5iFwpR31SB6zrs19";

#include "hooks_common.c"

typedef struct bip39_tmp
{
  u64 ipad[8];
  u64 opad[8];

  u64 dgst[8];
  u64 out[8];

} bip39_tmp_t;

typedef struct bip39
{
  u32 addr[16];
  u32 addr_len;

} bip39_t;

static const char *SIGNATURE_BIP39 = "$bip39$";

static const u32 PBKDF2_ROUNDS = 2048;

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (bip39_tmp_t);

  return tmp_size;
}

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (bip39_t);

  return esalt_size;
}

static void bip39_sha256d (const u8 *in, const int in_len, u8 *out32)
{
  sha256_ctx_t ctx;

  // sha256_update () reads big-endian packed words, so pack the byte buffer first

  u32 w[16] = { 0 };

  for (int i = 0; i < in_len; i++)
  {
    w[i / 4] |= (u32) in[i] << (24 - (i % 4) * 8);
  }

  sha256_init (&ctx);
  sha256_update (&ctx, w, in_len);
  sha256_final (&ctx);

  u32 h0[8];

  for (int i = 0; i < 8; i++) h0[i] = ctx.h[i];

  sha256_init (&ctx);
  sha256_update (&ctx, h0, 32);
  sha256_final (&ctx);

  for (int i = 0; i < 8; i++)
  {
    out32[4 * i + 0] = (ctx.h[i] >> 24) & 0xff;
    out32[4 * i + 1] = (ctx.h[i] >> 16) & 0xff;
    out32[4 * i + 2] = (ctx.h[i] >>  8) & 0xff;
    out32[4 * i + 3] = (ctx.h[i] >>  0) & 0xff;
  }
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  bip39_t *bip39 = (bip39_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 2;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_BIP39;

  token.len_min[0] = 7;
  token.len_max[0] = 7;
  token.attr[0]    = TOKEN_ATTR_VERIFY_SIGNATURE;

  token.len_min[1] = 26;
  token.len_max[1] = 34;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // the fixed PBKDF2 salt "mnemonic" with an empty passphrase, 2048 iterations

  salt->salt_buf[0] = 0x6d656e6d; // "mnem" little endian packed
  salt->salt_buf[1] = 0x6f6e6963; // "onic"
  salt->salt_buf[2] = 0;
  salt->salt_buf[3] = 0;
  salt->salt_len    = 8;

  salt->salt_iter = PBKDF2_ROUNDS - 1;

  // verify base58check: the address is a 25 byte payload with version byte 0x00 and a sha256d
  // checksum, holding the hash160 of the compressed public key

  u8 bin[64];

  u32 bin_len = sizeof (bin);

  if (b58dec (bin, &bin_len, token.buf[1], token.len[1]) == false) return (PARSER_HASH_ENCODING);

  if (bin_len != 25) return (PARSER_HASH_LENGTH);

  const u32 off = (u32) sizeof (bin) - bin_len;

  const u8 *key = bin + off;

  if (key[0] != 0x00) return (PARSER_HASH_VALUE);

  u8 chk[32];

  bip39_sha256d (key, 21, chk);

  if (chk[0] != key[21] || chk[1] != key[22] || chk[2] != key[23] || chk[3] != key[24]) return (PARSER_HASH_ENCODING);

  // the digest is the hash160 of the compressed public key, the 20 bytes after the version byte;
  // the kernel returns the words little endian packed, matching the other secp256k1 modes

  for (u32 i = 0; i < 5; i++)
  {
    const u32 o = 1 + (i * 4);

    digest[i] = ((u32) key[o + 3] << 24) | ((u32) key[o + 2] << 16) | ((u32) key[o + 1] << 8) | (u32) key[o + 0];
  }

  // keep the address string for hash_encode (), little endian packed

  const int addr_len = token.len[1];

  memset (bip39->addr, 0, sizeof (bip39->addr));

  for (int i = 0; i < addr_len; i++)
  {
    bip39->addr[i / 4] |= ((u32) token.buf[1][i]) << (8 * (i % 4));
  }

  bip39->addr_len = (u32) addr_len;

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const bip39_t *bip39 = (const bip39_t *) esalt_buf;

  u8 addr[35];

  for (u32 i = 0; i < bip39->addr_len; i++)
  {
    addr[i] = (u8) ((bip39->addr[i / 4] >> (8 * (i % 4))) & 0xff);
  }

  addr[bip39->addr_len] = 0;

  return snprintf (line_buf, line_size, "%s%s", SIGNATURE_BIP39, (char *) addr);
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_tmp_size                 = module_tmp_size;
}
