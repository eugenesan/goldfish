#pragma once
// Minimal SHA-256 helpers ported from kern-nexus main/core/crypto_utils.h
// (only the hashing API used by unified_sighash.c).  On the Nexus/host
// builds GOLDFISH_USE_PSA selects the PSA streaming hash verified on-device;
// the plain-SHA256 fallback keeps the upstream RP2350 board env dependency-free.
#include <stddef.h>
#include <stdint.h>

#define CRYPTO_SHA256_SIZE 32

#define CRYPTO_OK 0
#define CRYPTO_ERR_INVALID_ARG -1
#define CRYPTO_ERR_INTERNAL -2

int crypto_sha256(const uint8_t *data, size_t data_len, uint8_t *hash_out);

typedef struct {
  uint64_t align_;
  uint8_t opaque_[512];
  int active_;
} crypto_sha256_ctx_t;

int crypto_sha256_begin(crypto_sha256_ctx_t *ctx);
int crypto_sha256_update(crypto_sha256_ctx_t *ctx, const uint8_t *data,
                         size_t data_len);
int crypto_sha256_finish(crypto_sha256_ctx_t *ctx,
                         uint8_t hash_out[CRYPTO_SHA256_SIZE]);
void crypto_sha256_abort(crypto_sha256_ctx_t *ctx);
