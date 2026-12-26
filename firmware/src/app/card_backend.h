#pragma once
#include <stddef.h>
#include <stdint.h>
#include "seedqr.h"

// goldfish-nexus task 0 boundary: SeedKeeper/NFC card backend for the planned
// "alternative camera" card source, Backup -> Save to card, and maintenance
// screen.  The Nexus target will implement this over kern-nexus's NFC +
// SeedKeeper stack (secure channel, PIN-first).  The simulator serves a small
// in-memory card in src/sim/card_backend_sim.cpp so those screens can be laid
// out and exercised headlessly before the device port.

#define CARD_PIN_MIN 4
#define CARD_PIN_MAX 16
#define CARD_LABEL_MAX 32
#define CARD_TYPE_MASTERSEED 0x10
#define CARD_TYPE_BIP39_MNEMONIC 0x30

enum CardResult {
    CARD_OK = 0,
    CARD_ABSENT,
    CARD_BAD_PIN,
    CARD_PIN_LOCKED,
    CARD_NOT_FOUND,
    CARD_FULL,
    CARD_IO,
};

struct CardSecret {
    uint16_t id;
    uint8_t type;
    char label[CARD_LABEL_MAX + 1];
};

// Card present in the field / reader.
bool card_present();
// Verify the card PIN (4..16 chars).  On success the card is unlocked for the
// following list/export/save/delete operation; call card_lock() when done.
// A wrong PIN returns CARD_BAD_PIN and decrements *tries_left when non-null.
CardResult card_verify_pin(const char *pin, int *tries_left);
void card_lock();
// Copy up to cap secret headers; returns the number written or CARD_IO.
int card_list(CardSecret *out, int cap);
// Export a mnemonic-type secret as BIP39 entropy, for wallet_load().
CardResult card_export_seed(uint16_t id, SeedEntropy *out);
// Save the loaded seed's entropy under a label (default = fingerprint).
CardResult card_save_seed(const char *label, const SeedEntropy &e, uint16_t *out_id);
CardResult card_delete_secret(uint16_t id);
