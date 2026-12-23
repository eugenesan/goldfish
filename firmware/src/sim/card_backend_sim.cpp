// In-memory SeedKeeper card stand-in for the desktop simulator (task 0).
// PIN is 1234; one sample 12-word mnemonic is preloaded (all-zero BIP39
// entropy = "abandon ... about"), and Save appends up to four entries.
#include "../app/card_backend.h"
#include <string.h>

struct MockSecret {
    bool used;
    uint16_t id;
    uint8_t type;
    char label[CARD_LABEL_MAX + 1];
    SeedEntropy entropy;
};

static MockSecret secrets[4];
static bool initialised;
static bool present = true;
static bool unlocked;
static int pin_tries = 3;
static uint16_t next_id = 1;

static void init_card() {
    if (initialised) return;
    initialised = true;
    secrets[0].used = true;
    secrets[0].id = 1;
    secrets[0].type = CARD_TYPE_MASTERSEED;
    strncpy(secrets[0].label, "Sim seed", CARD_LABEL_MAX);
    secrets[0].entropy.len = 16;   // zero bytes: valid 12-word BIP39 entropy
    next_id = 2;
}

bool card_present() {
    init_card();
    return present;
}

CardResult card_verify_pin(const char *pin, int *tries_left) {
    init_card();
    if (!present) return CARD_ABSENT;
    if (!pin) return CARD_BAD_PIN;
    const size_t len = strlen(pin);
    if (pin_tries <= 0) {
        if (tries_left) *tries_left = 0;
        return CARD_PIN_LOCKED;
    }
    if (len < CARD_PIN_MIN || len > CARD_PIN_MAX || strcmp(pin, "1234") != 0) {
        pin_tries--;
        if (tries_left) *tries_left = pin_tries;
        unlocked = false;
        return pin_tries <= 0 ? CARD_PIN_LOCKED : CARD_BAD_PIN;
    }
    unlocked = true;
    if (tries_left) *tries_left = pin_tries;
    return CARD_OK;
}

void card_lock() { unlocked = false; }

int card_list(CardSecret *out, int cap) {
    init_card();
    if (!present) return CARD_IO;
    if (!unlocked || !out || cap < 0) return CARD_IO;
    int n = 0;
    for (const MockSecret &s : secrets) {
        if (!s.used) continue;
        if (n < cap) {
            out[n].id = s.id;
            out[n].type = s.type;
            memcpy(out[n].label, s.label, sizeof(out[n].label));
        }
        n++;
    }
    return n;
}

CardResult card_export_seed(uint16_t id, SeedEntropy *out) {
    init_card();
    if (!present) return CARD_ABSENT;
    if (!unlocked) return CARD_BAD_PIN;
    if (!out) return CARD_IO;
    for (const MockSecret &s : secrets) {
        if (s.used && s.id == id) {
            if (s.type != CARD_TYPE_MASTERSEED && s.type != CARD_TYPE_BIP39_MNEMONIC)
                return CARD_IO;
            *out = s.entropy;
            return CARD_OK;
        }
    }
    return CARD_NOT_FOUND;
}

CardResult card_save_seed(const char *label, const SeedEntropy &e, uint16_t *out_id) {
    init_card();
    if (!present) return CARD_ABSENT;
    if (!unlocked) return CARD_BAD_PIN;
    if (e.len != 16 && e.len != 32) return CARD_IO;
    for (MockSecret &s : secrets) {
        if (s.used) continue;
        s.used = true;
        s.id = next_id++;
        s.type = CARD_TYPE_MASTERSEED;
        memset(s.label, 0, sizeof(s.label));
        if (label) strncpy(s.label, label, CARD_LABEL_MAX);
        s.entropy = e;
        if (out_id) *out_id = s.id;
        return CARD_OK;
    }
    return CARD_FULL;
}

CardResult card_delete_secret(uint16_t id) {
    init_card();
    if (!present) return CARD_ABSENT;
    if (!unlocked) return CARD_BAD_PIN;
    for (MockSecret &s : secrets) {
        if (s.used && s.id == id) {
            memset(&s, 0, sizeof(s));
            return CARD_OK;
        }
    }
    return CARD_NOT_FOUND;
}
