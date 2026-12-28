#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "seedkeeper.h"
#include "seedqr.h"

// SeedKeeper card session for the Goldfish UI (goldfish-nexus Phase 1b).
// Wraps kert/nexus's NFC dispatcher + SeedKeeper applet stack: a PIN-first,
// single-presentation card session with secure channel required, plus the
// flows the UI needs (identify, load, generate new, save, list/info/delete).
//
// All calls are blocking (call them after showing a "tap the card" screen);
// the simulator's virtual card returns immediately and PC/SC waits for the
// reader's card.  The session keys and PIN copy are scrubbed on close.

// Close any open reader/session and wipe its secrets.  Safe to call anytime.
void sk_card_close();
void sk_card_cancel_work();
void sk_card_reset_cancel();
bool sk_card_identified();
/* The user pressed Send PIN / Cancel on the card check screen. */
void sk_card_accept_identity();
void sk_card_reject_identity();

// Standalone read-only identification (no PIN): SELECT, GET_STATUS, secure
// channel init and authentikey fingerprint.  `is_new` reports whether this
// authentikey fingerprint was not seen earlier this runtime; identifying here
// marks it seen.  Fills fp (32 bytes) on success.
int sk_card_identify(uint8_t fp[32], bool *is_new, char *err, size_t err_cap);

// PIN-first open and login: prepares the reader, waits for a card, selects the
// applet, refuses plaintext cards, establishes the secure channel, pins the
// card authentikey and verifies `pin`.
int sk_card_login(const char *pin, char *err, size_t err_cap);

// Re-open the card and verify the PIN already held by the session (used after
// a link loss or when an operation asks for one fresh presentation).
int sk_card_relogin(char *err, size_t err_cap);

// Card status/memory (requires login).
int sk_card_info(kern_seedkeeper_card_status_t *status,
                 kern_seedkeeper_memory_status_t *mem, char *err,
                 size_t err_cap);

// List all secret headers (requires login).  *count is capacity in / count out.
int sk_card_list(kern_seedkeeper_header_t *out, size_t *count, char *err,
                 size_t err_cap);

// Export a secret payload (requires login).
int sk_card_export(uint16_t id, uint8_t *out, size_t *out_len, char *err,
                   size_t err_cap);

// Delete a secret by id (requires login).
int sk_card_delete(uint16_t id, char *err, size_t err_cap);

// Generate a 32-byte entropy seed on the card, export it, and delete the
// temporary secret from the card.  No device randomness is mixed (Goldfish's
// trusted-card path keeps the no-local-RNG invariant).  On success out->len=32.
int sk_card_generate_seed(SeedEntropy *out, char *err, size_t err_cap);

// Export the chosen mnemonic-type secret, unpack its BIP39 payload (entropy +
// optional stored passphrase), verify the stored master seed.  The UI must
// call sk_card_load_apply() on the UI thread for the result (worker threads
// only prepare data, never mutate wallet state).
int sk_card_load_prepare(uint16_t id, SeedEntropy *out, char *passphrase,
                         size_t pass_cap, size_t *pass_len, char *err,
                         size_t err_cap);
int sk_card_load_apply(const SeedEntropy *e, const char *passphrase,
                       size_t pass_len);

// Convenience wrapper (prepare + apply in the caller's thread).
int sk_card_load_secret(uint16_t id, char *err, size_t err_cap);

// Save the loaded seed to the card as a BIP39 Masterseed secret with `label`
// (passphrase not stored: Goldfish never keeps the passphrase text, like its
// other backup methods; load accepts combined mnemonic+passphrase secrets).
int sk_card_save_loaded(const char *label, uint16_t *id_out, char *err,
                        size_t err_cap);

// Four BIP39 words from a 32-byte card fingerprint (two 24-bit slices of
// SHA-256(fp), two 11-bit indices each) and the first 8 fingerprint hex chars.
void sk_card_fingerprint_words(const uint8_t fp[32], char w1[32], size_t c1,
                               char w2[32], size_t c2, char w3[32], size_t c3,
                               char w4[32], size_t c4, char hex[17]);

bool sk_card_logged_in();

// First-time setup of a blank card (setup_done == 0): requires an accepted
// identity (Send PIN / Check card).  Identifies the card with no PIN,
// requires the applet not be set up and a secure channel, sends INS 0x2A
// with a random discarded PUK, then verifies/logs in with the new PIN.
int sk_card_setup_new(const char *pin, char *err, size_t err_cap);

// Change the card PIN (INS 0x44) on a set-up card, preserving all secrets.
// Requires an accepted identity; the applet verifies the old PIN (a wrong
// old PIN burns exactly one try, reported as N tries left) and no retry is
// made on failure.  On success the session PIN becomes new_pin.
int sk_card_change_pin(const char *old_pin, const char *new_pin, char *err,
                       size_t err_cap);

typedef struct {
  int puk_stage;  /* 1 when the next prompted entry is a PUK (PIN blocked) */
  int tries_left; /* tries remaining for the current stage */
  int done;       /* card reset confirmed via GET_STATUS (setup_done == 0) */
  int aborted;    /* correct PIN or correct PUK entered; card not reset */
} SkResetStep;

// One prompted attempt of the v0.2 burn-based factory reset.  PIN stage:
// wrong PIN burns a try; 63C0/9C0C moves to the PUK stage; correct PIN
// aborts.  PUK stage: wrong PUK burns a try; FF00 wipes the card and is
// confirmed with GET_STATUS; correct PUK aborts/unblocks.  Stage is
// re-derived from GET_STATUS on entry so an interrupted reset resumes.
// Refuses protocol < 0.2 and setup_done == 0; never blindly resends.
int sk_card_factory_reset_step(bool puk_stage, const char *attempt,
                               SkResetStep *out, char *err, size_t err_cap);

// User-readable status text for a card status word (0/9000 -> communication
// failed, as in kern's page).
void sk_card_describe_status(uint16_t sw, char *buf, size_t cap);
