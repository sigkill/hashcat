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
static const char *HASH_NAME      = "Bitcoin BIP-38 encrypted private key, EC-multiplied (6P)";
static const u64   KERN_TYPE      = 40903;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MP_MULTI_DISABLE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_NATIVE_THREADS;
static const u64   KERN_BITS      = KERN_BIT_LOOP_PREPARE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "TestingOneTwoThree";
static const char *ST_HASH        = "$bip38$6PfQu77ygVyJLZjfvMLyhLMQbYnu5uguoJJ4kMCLqWwPEdfpwANVS76gTX";

#include "hooks_common.c"

static u64         module_kern_bits      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS;       }

typedef struct bip38
{
  u32 flagbyte;

  u32 addrhash;        // 4 bytes, little endian packed
  u32 ownerentropy[2]; // 8 bytes, little endian packed

  u32 enc1p1[2];       // first 8 bytes of encrypted part 1, big endian packed
  u32 enc2[4];         // encrypted part 2 (16 bytes), big endian packed

} bip38_t;

static const char *SIGNATURE_BIP38 = "$bip38$";

static const u32 SCRYPT_THREADS = 4;

#include "scrypt_common.c"

// the second scrypt of the EC-multiplied scheme (N = 1024, r = 1) keeps its V in the tmps
// buffer past the first scrypt state, one candidate: this many bytes to each of the two halves

#define BIP38_EC_V2_SIZE (128 * 1024)

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (bip38_t);

  return esalt_size;
}

static u64 module_extra_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const hashes_t *hashes)
{
  const u64 tmp_size = scrypt_module_extra_tmp_size (hashconfig, user_options, user_options_extra, hashes);

  // the error sentinels pass through unchanged

  if (tmp_size & (3ULL << 62)) return tmp_size;

  return tmp_size + 2 * BIP38_EC_V2_SIZE;
}

static char *module_jit_build_options (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const hashes_t *hashes, MAYBE_UNUSED const hc_device_param_t *device_param)
{
  const u32 scrypt_N = (hashes->salts_buf[0].scrypt_N == 0) ? hashes->st_salts_buf[0].scrypt_N : hashes->salts_buf[0].scrypt_N;
  const u32 scrypt_r = (hashes->salts_buf[0].scrypt_r == 0) ? hashes->st_salts_buf[0].scrypt_r : hashes->salts_buf[0].scrypt_r;
  const u32 scrypt_p = (hashes->salts_buf[0].scrypt_p == 0) ? hashes->st_salts_buf[0].scrypt_p : hashes->salts_buf[0].scrypt_p;

  u64 tmp_size = (scrypt_r > 0xffff) || (scrypt_p > 0xffff) ? (1ULL << 40) : 128ULL * scrypt_r * scrypt_p;

  tmp_size *= 2; // see scrypt_module_extra_tmp_size for details

  tmp_size += 2 * BIP38_EC_V2_SIZE;

  char *jit_build_options = NULL;

  const u32 expected_threads = scrypt_exptected_threads (hashconfig, user_options, user_options_extra, device_param);

  // this mode sets OPTS_TYPE_THREAD_MULTI_DISABLE, so the per-candidate path always applies

  const bool coop = scrypt_coop (hashconfig, user_options, user_options_extra, device_param);

  hc_asprintf (&jit_build_options, "-D FIXED_LOCAL_SIZE=%u -D SCRYPT_R=%u -D SCRYPT_P=%u -D SCRYPT_TMP_ELEM=%" PRIu64 "%s",
    expected_threads,
    scrypt_r,
    scrypt_p,
    tmp_size / 4,
    (coop == true) ? " -D SCRYPT_COOP" : "");

  return jit_build_options;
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

  // scrypt settings, fixed by the BIP-38 EC-multiplied derivation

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

  if (key[0] != 0x01 || key[1] != 0x43) return (PARSER_HASH_VALUE);

  bip38->flagbyte = key[2];

  // bit 0x20 marks compressed keys, bit 0x04 lot/sequence keys

  if ((bip38->flagbyte & ~0x24u) != 0x00) return (PARSER_HASH_VALUE);

  bip38->addrhash = ((u32) key[3] <<  0)
                  | ((u32) key[4] <<  8)
                  | ((u32) key[5] << 16)
                  | ((u32) key[6] << 24);

  bip38->ownerentropy[0] = ((u32) key[ 7] <<  0)
                         | ((u32) key[ 8] <<  8)
                         | ((u32) key[ 9] << 16)
                         | ((u32) key[10] << 24);

  bip38->ownerentropy[1] = ((u32) key[11] <<  0)
                         | ((u32) key[12] <<  8)
                         | ((u32) key[13] << 16)
                         | ((u32) key[14] << 24);

  for (int i = 0; i < 2; i++)
  {
    bip38->enc1p1[i] = ((u32) key[15 + i * 4 + 3] << 24) | ((u32) key[15 + i * 4 + 2] << 16) | ((u32) key[15 + i * 4 + 1] << 8) | (u32) key[15 + i * 4 + 0];
  }

  for (int i = 0; i < 4; i++)
  {
    bip38->enc2[i]   = ((u32) key[23 + i * 4 + 3] << 24) | ((u32) key[23 + i * 4 + 2] << 16) | ((u32) key[23 + i * 4 + 1] << 8) | (u32) key[23 + i * 4 + 0];
  }

  // the digest is the address hash, used as salt for the second scrypt derivation

  digest[0] = bip38->addrhash;
  digest[1] = 0;
  digest[2] = 0;
  digest[3] = 0;

  // the scrypt kernel swaps salt words to big endian, so store the ownerentropy low endian packed.
  // for the EC-multiplied scheme the first scrypt takes the ownerentropy as its salt.

  salt->salt_buf[0] = bip38->ownerentropy[0];
  salt->salt_buf[1] = bip38->ownerentropy[1];
  salt->salt_buf[2] = 0;
  salt->salt_buf[3] = 0;
  // for lot/sequence keys the first scrypt takes only the first four bytes as its salt
  salt->salt_len    = (bip38->flagbyte & 0x04) ? 4 : 8;

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const bip38_t *bip38 = (const bip38_t *) esalt_buf;

  u8 bin[43];

  bin[0] = 0x01;
  bin[1] = 0x43;
  bin[2] = (u8) bip38->flagbyte;
  bin[3] = (u8) (bip38->addrhash >>  0);
  bin[4] = (u8) (bip38->addrhash >>  8);
  bin[5] = (u8) (bip38->addrhash >> 16);
  bin[6] = (u8) (bip38->addrhash >> 24);

  bin[ 7] = (u8) (bip38->ownerentropy[0] >>  0);
  bin[ 8] = (u8) (bip38->ownerentropy[0] >>  8);
  bin[ 9] = (u8) (bip38->ownerentropy[0] >> 16);
  bin[10] = (u8) (bip38->ownerentropy[0] >> 24);
  bin[11] = (u8) (bip38->ownerentropy[1] >>  0);
  bin[12] = (u8) (bip38->ownerentropy[1] >>  8);
  bin[13] = (u8) (bip38->ownerentropy[1] >> 16);
  bin[14] = (u8) (bip38->ownerentropy[1] >> 24);

  for (int i = 0; i < 2; i++)
  {
    bin[15 + i * 4 + 0] = (u8) (bip38->enc1p1[i] >>  0);
    bin[15 + i * 4 + 1] = (u8) (bip38->enc1p1[i] >>  8);
    bin[15 + i * 4 + 2] = (u8) (bip38->enc1p1[i] >> 16);
    bin[15 + i * 4 + 3] = (u8) (bip38->enc1p1[i] >> 24);
  }

  for (int i = 0; i < 4; i++)
  {
    bin[23 + i * 4 + 0] = (u8) (bip38->enc2[i] >>  0);
    bin[23 + i * 4 + 1] = (u8) (bip38->enc2[i] >>  8);
    bin[23 + i * 4 + 2] = (u8) (bip38->enc2[i] >> 16);
    bin[23 + i * 4 + 3] = (u8) (bip38->enc2[i] >> 24);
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
  module_ctx->module_extra_tmp_size           = module_extra_tmp_size;
  module_ctx->module_extra_tuningdb_block     = scrypt_module_extra_tuningdb_block;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_jit_build_options        = module_jit_build_options;
  module_ctx->module_kernel_accel_max         = scrypt_module_kernel_accel_max;
  module_ctx->module_kernel_loops_max         = scrypt_module_kernel_loops_max;
  module_ctx->module_kernel_loops_min         = scrypt_module_kernel_loops_min;
  module_ctx->module_kernel_threads_max       = scrypt_module_kernel_threads_max;
  module_ctx->module_kern_bits                = module_kern_bits;
  module_ctx->module_register_options         = scrypt_module_register_options;
  module_ctx->module_tmp_size                 = scrypt_module_tmp_size;
  module_ctx->module_tune_variants            = scrypt_module_tune_variants;
}
