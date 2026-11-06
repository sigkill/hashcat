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
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_CRYPTOCURRENCY_WALLET;
static const char *HASH_NAME      = "Bitcoin BIP-38 encrypted private key, non-EC-multiplied (6P)";
static const u64   KERN_TYPE      = 40900;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MP_MULTI_DISABLE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_NATIVE_THREADS;
static const u64   KERN_BITS      = KERN_BIT_LOOP_PREPARE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "TestingOneTwoThree";
static const char *ST_HASH        = "$bip38$6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg";

#include "hooks_common.c"

static u64         module_kern_bits      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS;       }

typedef struct bip38
{
  u32 flagbyte;
  u32 addrhash;
  u32 enc1[4];
  u32 enc2[4];

} bip38_t;

static const char *SIGNATURE_BIP38 = "$bip38$";

static const u32 SCRYPT_THREADS = 4;

#include "scrypt_common.c"

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (bip38_t);

  return esalt_size;
}

static void bip38_sha256d (const u8 *in, const int in_len, u8 *out32)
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

  bip38_t *bip38 = (bip38_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 2;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_BIP38;

  token.len_min[0] = 7;
  token.len_max[0] = 7;
  token.attr[0]    = TOKEN_ATTR_VERIFY_SIGNATURE;

  token.len_min[1] = 50;
  token.len_max[1] = 64;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // scrypt settings, fixed by the BIP-38 non-EC-multiplied derivation

  salt->scrypt_N = 16384;
  salt->scrypt_r = 8;
  salt->scrypt_p = 8;

  salt->salt_iter    = salt->scrypt_N;
  salt->salt_repeats = salt->scrypt_p - 1;

  u8 bin[64];

  u32 bin_len = sizeof (bin);

  if (b58dec (bin, &bin_len, token.buf[1], token.len[1]) == false) return (PARSER_HASH_ENCODING);

  if (bin_len != 43) return (PARSER_HASH_LENGTH);

  // b58dec () right-aligns its output in the buffer

  const u32 off = (u32) sizeof (bin) - bin_len;

  const u8 *key = bin + off;

  // verify base58check checksum: sha256d (payload)[0..3] == last 4 bytes

  u8 chk[32];

  bip38_sha256d (key, bin_len - 4, chk);

  if (chk[0] != key[39] || chk[1] != key[40] || chk[2] != key[41] || chk[3] != key[42]) return (PARSER_HASH_ENCODING);

  if (key[0] != 0x01 || key[1] != 0x42) return (PARSER_HASH_VALUE);

  bip38->flagbyte = key[2];

  if ((bip38->flagbyte & ~0x20u) != 0xC0) return (PARSER_HASH_VALUE);

  bip38->addrhash = ((u32) key[3] << 24) | ((u32) key[4] << 16) | ((u32) key[5] << 8) | (u32) key[6];

  for (int i = 0; i < 4; i++)
  {
    bip38->enc1[i] = ((u32) key[10 + i * 4] << 24) | ((u32) key[ 9 + i * 4] << 16) | ((u32) key[ 8 + i * 4] << 8) | (u32) key[ 7 + i * 4];
    bip38->enc2[i] = ((u32) key[26 + i * 4] << 24) | ((u32) key[25 + i * 4] << 16) | ((u32) key[24 + i * 4] << 8) | (u32) key[23 + i * 4];
  }

  // the digest is the address hash, used as salt for the scrypt derivation

  digest[0] = bip38->addrhash;
  digest[1] = 0;
  digest[2] = 0;
  digest[3] = 0;

  // the scrypt kernel swaps salt words to big endian, so store the addrhash low endian packed

  salt->salt_buf[0] = (((bip38->addrhash >> 24) & 0xff) <<  0)
                    | (((bip38->addrhash >> 16) & 0xff) <<  8)
                    | (((bip38->addrhash >>  8) & 0xff) << 16)
                    | (((bip38->addrhash >>  0) & 0xff) << 24);
  salt->salt_buf[1] = 0;
  salt->salt_buf[2] = 0;
  salt->salt_buf[3] = 0;
  salt->salt_len    = 4;

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const bip38_t *bip38 = (const bip38_t *) esalt_buf;

  u8 bin[43];

  bin[0] = 0x01;
  bin[1] = 0x42;
  bin[2] = (u8) bip38->flagbyte;
  bin[3] = (u8) (bip38->addrhash >> 24);
  bin[4] = (u8) (bip38->addrhash >> 16);
  bin[5] = (u8) (bip38->addrhash >>  8);
  bin[6] = (u8) (bip38->addrhash >>  0);

  for (int i = 0; i < 4; i++)
  {
    bin[ 7 + i * 4] = (u8) (bip38->enc1[i] >> 24);
    bin[ 8 + i * 4] = (u8) (bip38->enc1[i] >> 16);
    bin[ 9 + i * 4] = (u8) (bip38->enc1[i] >>  8);
    bin[10 + i * 4] = (u8) (bip38->enc1[i] >>  0);

    bin[23 + i * 4] = (u8) (bip38->enc2[i] >> 24);
    bin[24 + i * 4] = (u8) (bip38->enc2[i] >> 16);
    bin[25 + i * 4] = (u8) (bip38->enc2[i] >>  8);
    bin[26 + i * 4] = (u8) (bip38->enc2[i] >>  0);
  }

  u8 checksum[32];

  bip38_sha256d (bin, 39, checksum);

  for (int i = 0; i < 4; i++) bin[39 + i] = checksum[i];

  u8 b58[65];

  u32 b58_len = 0;

  if (b58enc (b58, &b58_len, bin, 43) == false) return (-1);

  b58[b58_len] = 0;

  return snprintf (line_buf, line_size, "%s%s", SIGNATURE_BIP38, (char *) b58);
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_benchmark_cost           = scrypt_module_benchmark_cost;
  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_extra_buffer_size        = scrypt_module_extra_buffer_size;
  module_ctx->module_extra_tmp_size           = scrypt_module_extra_tmp_size;
  module_ctx->module_extra_tuningdb_block     = scrypt_module_extra_tuningdb_block;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_jit_build_options        = scrypt_module_jit_build_options;
  module_ctx->module_kernel_accel_max         = scrypt_module_kernel_accel_max;
  module_ctx->module_kernel_loops_max         = scrypt_module_kernel_loops_max;
  module_ctx->module_kernel_loops_min         = scrypt_module_kernel_loops_min;
  module_ctx->module_kernel_threads_max       = scrypt_module_kernel_threads_max;
  module_ctx->module_kern_bits                = module_kern_bits;
  module_ctx->module_register_options         = scrypt_module_register_options;
  module_ctx->module_tmp_size                 = scrypt_module_tmp_size;
  module_ctx->module_tune_variants            = scrypt_module_tune_variants;
}
