#include "seedqr.h"
#include "seed_create.h"
#include <stdio.h>
#include <string.h>
#include <wally_crypto.h>

void secure_zero(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

void seedqr_wipe(SeedEntropy *e) { secure_zero(e, sizeof(*e)); }

// Standard SeedQR: 4-digit word indexes -> 11-bit groups -> entropy || checksum.
static SeedQrResult decode_standard(const uint8_t *d, size_t len, SeedEntropy *out) {
    const size_t words = len / 4;
    const size_t ent_bytes = words == 12 ? 16 : 32;
    const size_t cs_bits = ent_bytes / 4;          // 4 bits for 12 words, 8 for 24
    uint8_t bits[33] = {0};                        // 24 * 11 = 264 bits
    size_t bitpos = 0;

    for (size_t w = 0; w < words; w++) {
        uint16_t idx = 0;
        for (int k = 0; k < 4; k++) idx = idx * 10 + (d[w * 4 + k] - '0');
        if (idx > 2047) { secure_zero(bits, sizeof(bits)); return SEEDQR_BAD_WORD_INDEX; }
        for (int b = 10; b >= 0; b--, bitpos++)
            if (idx & (1u << b)) bits[bitpos / 8] |= 0x80 >> (bitpos % 8);
    }

    uint8_t hash[32];
    wally_sha256(bits, ent_bytes, hash, 32);
    // Compare the checksum bits that follow the entropy with the hash prefix.
    uint8_t given = bits[ent_bytes];
    uint8_t expected = hash[0];
    uint8_t mask = uint8_t(0xFF << (8 - cs_bits));
    bool ok = (given & mask) == (expected & mask);

    if (ok) {
        memcpy(out->bytes, bits, ent_bytes);
        out->len = ent_bytes;
    }
    secure_zero(bits, sizeof(bits));
    secure_zero(hash, sizeof(hash));
    return ok ? SEEDQR_OK : SEEDQR_BAD_CHECKSUM;
}

SeedQrResult seedqr_decode(const uint8_t *data, size_t len, bool byte_mode, SeedEntropy *out) {
    memset(out, 0, sizeof(*out));
    if (len == 48 || len == 96) {
        bool digits = true;
        for (size_t i = 0; i < len; i++) digits &= data[i] >= '0' && data[i] <= '9';
        if (digits) return decode_standard(data, len, out);
    }
    // Compact SeedQR is raw bytes in a byte-mode QR, as SeedSigner reads it. Any
    // 16/32 bytes would pass for one: a numeric or alphanumeric QR of that
    // length is not taken as a seed anyone could guess.
    if (byte_mode && (len == 16 || len == 32)) {
        memcpy(out->bytes, data, len);
        out->len = len;
        return SEEDQR_OK;
    }
    return SEEDQR_NOT_SEEDQR;
}

void seedqr_standard(const SeedEntropy &e, char out[97]) {
    uint16_t idx[24];
    int n = seed_word_indexes(e, idx);
    for (int w = 0; w < n; w++) {
        unsigned v = idx[w];
        out[4 * w] = char('0' + (v / 1000) % 10);
        out[4 * w + 1] = char('0' + (v / 100) % 10);
        out[4 * w + 2] = char('0' + (v / 10) % 10);
        out[4 * w + 3] = char('0' + v % 10);
    }
    out[4 * n] = 0;
    secure_zero(idx, sizeof(idx));
}
