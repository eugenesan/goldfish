// SHA-256 streaming/one-shot for unified_sighash.c (goldfish-nexus).
//
// Ported from kern-nexus main/core/crypto_utils.c's hash subset.  An earlier
// report of wrong legacy mbedtls_sha256_* streaming digests on ARM was traced
// to caller stack/seek bugs (not mbedTLS); `--selftest sha` on the Nexus 5
// passes for legacy one-shot/streaming, PSA, and this fallback (2026-12-25).
// GOLDFISH_USE_PSA=1 (Nexus and host simulator/tests) uses PSA; the #else
// branch is a small self-contained SHA-256 so the upstream RP2350 board env
// (no mbedTLS dep) still builds.  device_verify.c and seedkeeper.c use
// mbedTLS one-shot/streaming directly (all four paths pass the self-test).
#include "crypto_utils.h"
#include <string.h>

#if defined(GOLDFISH_USE_PSA) && GOLDFISH_USE_PSA
#include <psa/crypto.h>

static int ensure_psa_init(void) {
  static int ready = 0;
  if (ready) return 1;
  if (psa_crypto_init() != PSA_SUCCESS) return 0;
  ready = 1;
  return 1;
}

_Static_assert(sizeof(psa_hash_operation_t) <=
                   sizeof(((crypto_sha256_ctx_t *)0)->opaque_),
               "crypto_sha256_ctx_t opaque storage too small for "
               "psa_hash_operation_t");

static psa_hash_operation_t *sha256_op(crypto_sha256_ctx_t *ctx) {
  return (psa_hash_operation_t *)ctx->opaque_;
}

int crypto_sha256(const uint8_t *data, size_t data_len, uint8_t *hash_out) {
  if (!data || !hash_out)
    return CRYPTO_ERR_INVALID_ARG;
  if (!ensure_psa_init())
    return CRYPTO_ERR_INTERNAL;
  size_t hash_len = 0;
  psa_status_t st = psa_hash_compute(PSA_ALG_SHA_256, data, data_len, hash_out,
                                     CRYPTO_SHA256_SIZE, &hash_len);
  return (st == PSA_SUCCESS && hash_len == CRYPTO_SHA256_SIZE)
             ? CRYPTO_OK
             : CRYPTO_ERR_INTERNAL;
}

int crypto_sha256_begin(crypto_sha256_ctx_t *ctx) {
  if (!ctx)
    return CRYPTO_ERR_INVALID_ARG;
  memset(ctx, 0, sizeof(*ctx));
  if (!ensure_psa_init())
    return CRYPTO_ERR_INTERNAL;
  if (psa_hash_setup(sha256_op(ctx), PSA_ALG_SHA_256) != PSA_SUCCESS)
    return CRYPTO_ERR_INTERNAL;
  ctx->active_ = 1;
  return CRYPTO_OK;
}

int crypto_sha256_update(crypto_sha256_ctx_t *ctx, const uint8_t *data,
                         size_t data_len) {
  if (!ctx || !ctx->active_ || (!data && data_len > 0))
    return CRYPTO_ERR_INVALID_ARG;
  if (data_len == 0)
    return CRYPTO_OK;
  return psa_hash_update(sha256_op(ctx), data, data_len) == PSA_SUCCESS
             ? CRYPTO_OK
             : CRYPTO_ERR_INTERNAL;
}

int crypto_sha256_finish(crypto_sha256_ctx_t *ctx,
                         uint8_t hash_out[CRYPTO_SHA256_SIZE]) {
  if (!ctx || !ctx->active_ || !hash_out)
    return CRYPTO_ERR_INVALID_ARG;
  size_t hash_len = 0;
  psa_status_t st =
      psa_hash_finish(sha256_op(ctx), hash_out, CRYPTO_SHA256_SIZE, &hash_len);
  ctx->active_ = 0;
  return (st == PSA_SUCCESS && hash_len == CRYPTO_SHA256_SIZE)
             ? CRYPTO_OK
             : CRYPTO_ERR_INTERNAL;
}

void crypto_sha256_abort(crypto_sha256_ctx_t *ctx) {
  if (ctx && ctx->active_) {
    psa_hash_abort(sha256_op(ctx));
    ctx->active_ = 0;
  }
}

#else /* plain portable SHA-256 fallback (upstream RP2350 board env) */

typedef struct {
  uint32_t h[8];
  uint64_t total;
  uint8_t buf[64];
  size_t used;
} sha256_state_t;

_Static_assert(sizeof(sha256_state_t) <=
                   sizeof(((crypto_sha256_ctx_t *)0)->opaque_),
               "crypto_sha256_ctx_t opaque storage too small");

static const uint32_t K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
    0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
    0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
    0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
    0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
    0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
    0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
    0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

static uint32_t ror32(uint32_t x, int n) {
  return (x >> n) | (x << (32 - n));
}

static void sha256_block(sha256_state_t *s, const uint8_t *p) {
  uint32_t w[64];
  for (int i = 0; i < 16; i++)
    w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
           ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
  for (int i = 16; i < 64; i++) {
    uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3];
  uint32_t e = s->h[4], f = s->h[5], g = s->h[6], h = s->h[7];
  for (int i = 0; i < 64; i++) {
    uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
    uint32_t ch = (e & f) ^ (~e & g);
    uint32_t t1 = h + S1 + ch + K256[i] + w[i];
    uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t t2 = S0 + maj;
    h = g; g = f; f = e; e = d + t1;
    d = c; c = b; b = a; a = t1 + t2;
  }
  s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
  s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

static sha256_state_t *sha_state(crypto_sha256_ctx_t *ctx) {
  return (sha256_state_t *)ctx->opaque_;
}

static void sha256_init(sha256_state_t *s) {
  static const uint32_t iv[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u,
                                 0xa54ff53au, 0x510e527fu, 0x9b05688cu,
                                 0x1f83d9abu, 0x5be0cd19u};
  memcpy(s->h, iv, sizeof(iv));
  s->total = 0;
  s->used = 0;
}

static void sha256_update_state(sha256_state_t *s, const uint8_t *data,
                                size_t len) {
  s->total += len;
  while (len) {
    size_t n = 64 - s->used;
    if (n > len) n = len;
    memcpy(s->buf + s->used, data, n);
    s->used += n;
    data += n;
    len -= n;
    if (s->used == 64) {
      sha256_block(s, s->buf);
      s->used = 0;
    }
  }
}

static void sha256_final_state(sha256_state_t *s, uint8_t out[32]) {
  uint64_t bits = s->total * 8;
  uint8_t pad[72];
  size_t padlen = (s->used < 56) ? 56 - s->used : 120 - s->used;
  memset(pad, 0, sizeof(pad));
  pad[0] = 0x80;
  uint8_t lenbe[8];
  for (int i = 0; i < 8; i++) lenbe[i] = (uint8_t)(bits >> (56 - 8 * i));
  sha256_update_state(s, pad, padlen);
  s->total -= padlen; /* length bytes below are not message data */
  sha256_update_state(s, lenbe, 8);
  for (int i = 0; i < 8; i++) {
    out[i * 4] = (uint8_t)(s->h[i] >> 24);
    out[i * 4 + 1] = (uint8_t)(s->h[i] >> 16);
    out[i * 4 + 2] = (uint8_t)(s->h[i] >> 8);
    out[i * 4 + 3] = (uint8_t)s->h[i];
  }
}

int crypto_sha256(const uint8_t *data, size_t data_len, uint8_t *hash_out) {
  crypto_sha256_ctx_t ctx;
  if (!data || !hash_out)
    return CRYPTO_ERR_INVALID_ARG;
  crypto_sha256_begin(&ctx);
  crypto_sha256_update(&ctx, data, data_len);
  return crypto_sha256_finish(&ctx, hash_out);
}

int crypto_sha256_begin(crypto_sha256_ctx_t *ctx) {
  if (!ctx)
    return CRYPTO_ERR_INVALID_ARG;
  memset(ctx, 0, sizeof(*ctx));
  sha256_init(sha_state(ctx));
  ctx->active_ = 1;
  return CRYPTO_OK;
}

int crypto_sha256_update(crypto_sha256_ctx_t *ctx, const uint8_t *data,
                         size_t data_len) {
  if (!ctx || !ctx->active_ || (!data && data_len > 0))
    return CRYPTO_ERR_INVALID_ARG;
  if (data_len)
    sha256_update_state(sha_state(ctx), data, data_len);
  return CRYPTO_OK;
}

int crypto_sha256_finish(crypto_sha256_ctx_t *ctx,
                         uint8_t hash_out[CRYPTO_SHA256_SIZE]) {
  if (!ctx || !ctx->active_ || !hash_out)
    return CRYPTO_ERR_INVALID_ARG;
  sha256_final_state(sha_state(ctx), hash_out);
  ctx->active_ = 0;
  return CRYPTO_OK;
}

void crypto_sha256_abort(crypto_sha256_ctx_t *ctx) {
  if (ctx && ctx->active_) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->active_ = 0;
  }
}

#endif
