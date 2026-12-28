#include "seedkeeper_card.h"

#include <stdio.h>
#include <string.h>
#include <wally_bip32.h>
#include <wally_bip39.h>
#include <wally_core.h>
#include <wally_crypto.h>

#include "multisig.h"
#include "nfc.h"
#include "psbt_review.h"
#include "wallet.h"

#define SK_TEMP_LABEL "goldfish-temp"
#define SK_MAX_SEEN 8

static kern_nfc_t s_nfc;
static kern_seedkeeper_t s_sk;
static bool s_open;
static bool s_logged_in;
static char s_pin[SEEDKEEPER_PIN_MAX + 1];
static uint8_t s_card_fp[32];
static bool s_card_identified;
/* Identity accepted for this powered session: set only by Send PIN on the
 * Check card screen (after the live encrypted 0xAD check) and required when
 * a PIN is sent.  Not secret, cleared only on power-off (static RAM zero). */
static uint8_t s_identified_fp[32];
static bool s_identified_valid;
/* Shown to the user, not accepted yet. */
static uint8_t s_pending_fp[32];
static bool s_pending_valid;
static bool s_other_card;
/* Fingerprint of the card logged in for the current card session; used to
 * reject a swapped card on reconnect/relogin. */
static uint8_t s_session_fp[32];
static bool s_session_valid;
/* Status cache from the last identify/GET_STATUS of the open card. */
static bool s_status_valid;
static bool s_setup_done;
static kern_seedkeeper_card_status_t s_status;
static volatile bool s_cancel_requested;
static uint8_t s_seen_fps[SK_MAX_SEEN][32];
static int s_seen_count;

static void sk_scrub(void *p, size_t n) {
  volatile uint8_t *v = (volatile uint8_t *)p;
  while (n--)
    *v++ = 0;
}

static int nfc_transmit(void *ctx, const uint8_t *apdu, size_t apdu_len,
                        uint8_t *resp, size_t *resp_len, uint8_t *sw1,
                        uint8_t *sw2) {
  return kern_nfc_transceive((kern_nfc_t *)ctx, apdu, apdu_len, resp, resp_len,
                             sw1, sw2);
}

static int nfc_cancelled(void *ctx) {
  (void)ctx;
  return s_cancel_requested ? 1 : 0;
}

static int nfc_reactivate(void *ctx) {
  kern_nfc_t *n = (kern_nfc_t *)ctx;
  if (!n || !n->ops)
    return -1;
  if (kern_nfc_reactivate(n) == 0)
    return 0;
  /* Fall back to a full prepare + bounded wait when the chip has not
   * been configured yet or lost the card. */
  kern_nfc_close(n);
  memset(n, 0, sizeof(*n));
  n->fd = -1;
  if (kern_nfc_prepare(n) != 0)
    return -1;
  return kern_nfc_wait_card_ms(n, 800);
}

static const kern_seedkeeper_transport_t s_transport = {
    .transmit = nfc_transmit,
    .reactivate = nfc_reactivate,
    .cancelled = nfc_cancelled,
};

void sk_card_cancel_work(void) {
  s_cancel_requested = true;
  kern_nfc_cancel();
}

void sk_card_reset_cancel(void) {
  s_cancel_requested = false;
  kern_nfc_reset_cancel();
}

void sk_card_describe_status(uint16_t sw, char *buf, size_t cap) {
  if (sw == 0 || sw == 0x9000) {
    snprintf(buf, cap, "Card communication failed");
    return;
  }
  seedkeeper_describe_status(sw, buf, cap);
}

static void sk_err_status(const kern_seedkeeper_t *sk, char *err,
                          size_t err_cap) {
  if (!err || !err_cap)
    return;
  if (sk && sk->last_sw && sk->last_sw != SEEDKEEPER_SW_OK)
    sk_card_describe_status(sk->last_sw, err, err_cap);
  else
    snprintf(err, err_cap, "Card communication failed");
}

static void sk_err_status_hint(const kern_seedkeeper_t *sk, char *err,
                               size_t err_cap) {
  if (!err || !err_cap)
    return;
  char msg[64];
  sk_err_status(sk, msg, sizeof(msg));
  snprintf(err, err_cap, "%s. See SeedKeeper hub > Card info.", msg);
}

static void sk_cache_status(const kern_seedkeeper_card_status_t *st) {
  if (!st)
    return;
  s_status = *st;
  s_status_valid = true;
  s_setup_done = st->setup_done != 0;
}

static int sk_pin_ok(const char *pin) {
  if (!pin)
    return 0;
  size_t n = strlen(pin);
  if (n < SEEDKEEPER_PIN_MIN || n > SEEDKEEPER_PIN_MAX)
    return 0;
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)pin[i];
    if (c < 0x20 || c > 0x7e)
      return 0;
  }
  return 1;
}

static int sk_protocol_v02(const kern_seedkeeper_card_status_t *st) {
  return st->protocol_major > 0 ||
         (st->protocol_major == 0 && st->protocol_minor >= 2);
}

static void sk_forget_session_pin() {
  s_logged_in = false;
  sk_scrub(s_pin, sizeof(s_pin));
  s_session_valid = false;
}

void sk_card_close() {
  if (s_open)
    kern_nfc_close(&s_nfc);
  s_open = false;
  s_logged_in = false;
  s_card_identified = false;
  s_session_valid = false;
  s_status_valid = false;
  s_setup_done = false;
  memset(&s_status, 0, sizeof(s_status));
  sk_scrub(s_pin, sizeof(s_pin));
  sk_scrub(s_card_fp, sizeof(s_card_fp));
  sk_scrub(s_session_fp, sizeof(s_session_fp));
  sk_scrub(&s_sk, sizeof(s_sk));
  sk_scrub(&s_nfc, sizeof(s_nfc));
  memset(&s_sk, 0, sizeof(s_sk));
  memset(&s_nfc, 0, sizeof(s_nfc));
  s_nfc.fd = -1;
}

bool sk_card_logged_in() { return s_logged_in; }

static bool seen_before(const uint8_t fp[32]) {
  for (int i = 0; i < s_seen_count; i++)
    if (memcmp(s_seen_fps[i], fp, 32) == 0)
      return true;
  return false;
}

static void remember_fp(const uint8_t fp[32]) {
  if (seen_before(fp))
    return;
  if (s_seen_count < SK_MAX_SEEN) {
    memcpy(s_seen_fps[s_seen_count++], fp, 32);
  } else {
    memmove(s_seen_fps[0], s_seen_fps[1], (SK_MAX_SEEN - 1) * 32);
    memcpy(s_seen_fps[SK_MAX_SEEN - 1], fp, 32);
  }
}

/* Bring up the reader, select the applet, refuse plaintext cards, establish
 * the secure channel and read the authentikey fingerprint.  No PIN involved. */
static int card_identify(const char *pin, bool store_pin, bool remember,
                         const uint8_t *expected_fp, bool *is_new, char *err,
                         size_t err_cap) {
  s_logged_in = false;
  s_card_identified = false;
  s_status_valid = false;
  s_setup_done = false;
  memset(&s_status, 0, sizeof(s_status));
  memset(s_card_fp, 0, sizeof(s_card_fp));

  sk_scrub(&s_nfc, sizeof(s_nfc));
  memset(&s_nfc, 0, sizeof(s_nfc));
  s_nfc.fd = -1;
  if (kern_nfc_prepare(&s_nfc) != 0) {
    if (err)
      snprintf(err, err_cap, "NFC device unavailable");
    return -1;
  }
  if (kern_nfc_wait_card(&s_nfc) != 0) {
    if (err)
      snprintf(err, err_cap, "No card found");
    return -1;
  }
  seedkeeper_init(&s_sk, s_transport, &s_nfc);
  seedkeeper_require_secure_channel(&s_sk, 1);
  if (expected_fp)
    seedkeeper_set_expected_authentikey_fp(&s_sk, expected_fp);
  s_open = true;
  if (seedkeeper_refresh(&s_sk) != 0) {
    sk_err_status(&s_sk, err, err_cap);
    return -1;
  }
  kern_seedkeeper_card_status_t st;
  if (seedkeeper_card_status(&s_sk, &st) != 0) {
    sk_err_status(&s_sk, err, err_cap);
    return -1;
  }
  if (!st.needs_secure_channel) {
    if (err)
      snprintf(err, err_cap, "Secure-channel card required");
    return -1;
  }
  sk_cache_status(&st);
  if (seedkeeper_sc_identify(&s_sk) != 0) {
    s_other_card = expected_fp && s_sk.auth_failed;
    if (s_sk.auth_failed && err)
      snprintf(err, err_cap,
               expected_fp ? "Different card" : "Card identity mismatch");
    else
      sk_err_status(&s_sk, err, err_cap);
    return -1;
  }
  /* Liveness proof: a recorded 0x81 handshake reply cannot answer an
   * encrypted 0xAD through the fresh ECDH session.  A not-yet-set-up
   * applet refuses 0xAD (9C04) until INS 0x2A runs, so blank-card setup
   * relies on the fresh 0x81 handshake and the Check-card confirmation. */
  if (st.setup_done && seedkeeper_verify_authentikey_live(&s_sk) != 0) {
    if (s_sk.auth_failed && err)
      snprintf(err, err_cap, "Card identity mismatch");
    else if (err)
      snprintf(err, err_cap, "Card did not prove its identity");
    return -1;
  }
  if (seedkeeper_authentikey_fingerprint(&s_sk, s_card_fp) != 0) {
    if (err)
      snprintf(err, err_cap, "Could not read card identity");
    return -1;
  }
  s_other_card = expected_fp && memcmp(s_card_fp, expected_fp, 32) != 0;
  if (s_other_card) {
    if (err)
      snprintf(err, err_cap, "Different card");
    return -1;
  }
  s_card_identified = true;
  if (is_new)
    *is_new = remember && !seen_before(s_card_fp);
  if (remember)
    remember_fp(s_card_fp);
  if (!pin) {
    /* Only shown so far: the PIN goes to this card after the user accepts it
     * (sk_card_accept_identity). */
    memcpy(s_pending_fp, s_card_fp, 32);
    s_pending_valid = true;
  }
  if (pin) {
    if (!st.setup_done) {
      if (err)
        snprintf(err, err_cap, "Card is not set up. See SeedKeeper hub > Set up card.");
      return -1;
    }
    if (store_pin) {
      sk_scrub(s_pin, sizeof(s_pin));
      snprintf(s_pin, sizeof(s_pin), "%s", pin);
    }
    if (seedkeeper_verify_pin(&s_sk, pin) != 0) {
      if (s_sk.auth_failed && err)
        snprintf(err, err_cap, "Card changed; tap it again");
      else
        sk_err_status(&s_sk, err, err_cap);
      return -1;
    }
    s_logged_in = true;
  }
  return 0;
}

int sk_card_identify(uint8_t fp[32], bool *is_new, char *err, size_t err_cap) {
  /* The UI clears the cancel flag before starting the worker; clearing it
   * here could swallow a Cancel pressed just after the worker starts. */
  sk_card_close();
  if (card_identify(nullptr, false, true, nullptr, is_new, err, err_cap) != 0)
    return -1;
  if (fp)
    memcpy(fp, s_card_fp, 32);
  return 0;
}

bool sk_card_identified() { return s_identified_valid; }

void sk_card_accept_identity() {
  if (!s_pending_valid)
    return;
  memcpy(s_identified_fp, s_pending_fp, 32);
  s_identified_valid = true;
  s_pending_valid = false;
}

void sk_card_reject_identity() {
  s_pending_valid = false;
  s_identified_valid = false;
}

int sk_card_login(const char *pin, char *err, size_t err_cap) {
  if (!pin || strlen(pin) < SEEDKEEPER_PIN_MIN ||
      strlen(pin) > SEEDKEEPER_PIN_MAX) {
    if (err)
      snprintf(err, err_cap, "PIN must be %d to %d characters",
               SEEDKEEPER_PIN_MIN, SEEDKEEPER_PIN_MAX);
    return -1;
  }
  if (!s_identified_valid) {
    if (err)
      snprintf(err, err_cap, "Identify the card first (SeedKeeper > Identify)");
    return -1;
  }
  uint8_t expected[32];
  memcpy(expected, s_identified_fp, 32);
  /* Fast path: the card was just identified for the Check card screen and the
   * secure channel is still open.  Verify the PIN on that same session so the
   * user does not need to re-tap/re-identify the card; the session keys are
   * bound to the accepted card, and a wrong PIN/card status is returned
   * without retrying.  On a lost link fall back to a fresh open below. */
  if (s_open && s_card_identified &&
      memcmp(s_card_fp, expected, 32) == 0) {
    if (!s_status_valid || !s_setup_done) {
      if (err)
        snprintf(err, err_cap,
                 "Card is not set up. See SeedKeeper hub > Set up card.");
      sk_scrub(expected, sizeof(expected));
      return -1;
    }
    sk_scrub(s_pin, sizeof(s_pin));
    snprintf(s_pin, sizeof(s_pin), "%s", pin);
    int rc = seedkeeper_verify_pin(&s_sk, pin);
    if (rc == 0) {
      s_logged_in = true;
      memcpy(s_session_fp, expected, 32);
      s_session_valid = true;
      sk_scrub(expected, sizeof(expected));
      return 0;
    }
    if (rc != SEEDKEEPER_ERR_IO) {
      if (rc == SEEDKEEPER_ERR_CANCEL) {
        if (err)
          snprintf(err, err_cap, "Cancelled");
      } else {
        sk_err_status(&s_sk, err, err_cap);
      }
      sk_scrub(expected, sizeof(expected));
      return -1;
    }
  }
  sk_card_close();
  s_other_card = false;
  int rc = card_identify(pin, true, false, expected, nullptr, err, err_cap);
  if (rc == 0) {
    memcpy(s_session_fp, expected, 32);
    s_session_valid = true;
  } else if (s_other_card) {
    /* Not the accepted card: the next attempt shows the new one first. */
    sk_card_reject_identity();
  }
  sk_scrub(expected, sizeof(expected));
  return rc;
}

int sk_card_relogin(char *err, size_t err_cap) {
  if (!s_pin[0]) {
    if (err)
      snprintf(err, err_cap, "PIN not entered");
    return -1;
  }
  if (!s_session_valid) {
    if (err)
      snprintf(err, err_cap, "Identify the card first (SeedKeeper > Identify)");
    return -1;
  }
  char pin[SEEDKEEPER_PIN_MAX + 1];
  uint8_t expected[32];
  snprintf(pin, sizeof(pin), "%s", s_pin);
  memcpy(expected, s_session_fp, 32);
  if (s_open)
    kern_nfc_close(&s_nfc);
  s_open = false;
  int rc = card_identify(pin, false, false, expected, nullptr, err, err_cap);
  if (rc == 0) {
    memcpy(s_session_fp, expected, 32);
    s_session_valid = true;
  }
  sk_scrub(pin, sizeof(pin));
  sk_scrub(expected, sizeof(expected));
  return rc;
}

static void sk_err_set(char *err, size_t err_cap, const char *msg) {
  if (err && err_cap)
    snprintf(err, err_cap, "%s", msg ? msg : "Card error");
}

/* Re-open the card (no PIN) pinned to the accepted identity.  Used by the
 * maintenance flows after a PIN screen or a card removal; never sends a
 * credential by itself. */
static int card_reopen_expected(const uint8_t expected[32], char *err,
                                size_t err_cap) {
  if (s_open && s_card_identified &&
      memcmp(s_card_fp, expected, 32) == 0)
    return 0;
  sk_card_close();
  s_other_card = false;
  int rc = card_identify(nullptr, false, false, expected, nullptr, err,
                         err_cap);
  if (rc != 0 && s_other_card) {
    /* A different card was presented: make the next attempt show it first. */
    sk_card_reject_identity();
  }
  return rc;
}

int sk_card_setup_new(const char *pin, char *err, size_t err_cap) {
  if (!sk_pin_ok(pin)) {
    if (err && err_cap)
      snprintf(err, err_cap, "PIN must be %d to %d characters",
               SEEDKEEPER_PIN_MIN, SEEDKEEPER_PIN_MAX);
    return -1;
  }
  if (!s_identified_valid) {
    sk_err_set(err, err_cap,
               "Identify the card first (SeedKeeper > Identify)");
    return -1;
  }
  uint8_t expected[32];
  memcpy(expected, s_identified_fp, 32);
  if (card_reopen_expected(expected, err, err_cap) != 0) {
    sk_scrub(expected, sizeof(expected));
    return -1;
  }
  if (!s_status_valid || s_setup_done) {
    sk_err_set(err, err_cap,
               "Card is already set up. Use Change PIN or Card info in SeedKeeper hub.");
    sk_scrub(expected, sizeof(expected));
    return -1;
  }
  int rc = seedkeeper_setup_card(&s_sk, pin);
  if (rc != 0) {
    if (rc == SEEDKEEPER_ERR_RANDOM)
      sk_err_set(err, err_cap,
                 "Random generation failed; card was not changed.");
    else if (rc == SEEDKEEPER_ERR_CANCEL)
      sk_err_set(err, err_cap, "Cancelled");
    else if (s_sk.last_sw == SEEDKEEPER_SW_SETUP_ALREADY_DONE)
      sk_err_set(err, err_cap,
                 "Card is already set up. Use Change PIN or Card info in SeedKeeper hub.");
    else
      sk_err_status_hint(&s_sk, err, err_cap);
    sk_scrub(expected, sizeof(expected));
    return -1;
  }
  /* The applet setup does not validate the PIN; log in via VERIFY_PIN. */
  s_setup_done = true;
  if (s_status_valid) {
    s_status.setup_done = 1;
    s_status.pin_tries_left = SEEDKEEPER_PIN_TRIES_DEFAULT;
    s_status.puk_tries_left = 1;
  }
  if (seedkeeper_verify_pin(&s_sk, pin) != 0) {
    if (s_sk.last_sw == SEEDKEEPER_SW_OK || s_sk.last_sw == 0)
      sk_err_set(err, err_cap,
                 "Card was set up, but PIN verification failed. See Card info in SeedKeeper hub.");
    else
      sk_err_status_hint(&s_sk, err, err_cap);
    sk_scrub(expected, sizeof(expected));
    return -1;
  }
  sk_scrub(s_pin, sizeof(s_pin));
  snprintf(s_pin, sizeof(s_pin), "%s", pin);
  memcpy(s_session_fp, expected, 32);
  s_session_valid = true;
  s_logged_in = true;
  sk_scrub(expected, sizeof(expected));
  return 0;
}

int sk_card_change_pin(const char *old_pin, const char *new_pin, char *err,
                       size_t err_cap) {
  if (!sk_pin_ok(old_pin) || !sk_pin_ok(new_pin)) {
    if (err && err_cap)
      snprintf(err, err_cap, "PIN must be %d to %d characters",
               SEEDKEEPER_PIN_MIN, SEEDKEEPER_PIN_MAX);
    return -1;
  }
  if (strcmp(old_pin, new_pin) == 0) {
    sk_err_set(err, err_cap, "New PIN must differ from current PIN");
    return -1;
  }
  if (!s_identified_valid) {
    sk_err_set(err, err_cap,
               "Identify the card first (SeedKeeper > Identify)");
    return -1;
  }
  uint8_t expected[32];
  memcpy(expected, s_identified_fp, 32);
  if (card_reopen_expected(expected, err, err_cap) != 0) {
    sk_scrub(expected, sizeof(expected));
    return -1;
  }
  if (!s_status_valid || !s_setup_done) {
    sk_err_set(err, err_cap,
               "Card is not set up. Use Set up card in SeedKeeper hub.");
    sk_scrub(expected, sizeof(expected));
    return -1;
  }
  int rc = seedkeeper_change_pin(&s_sk, old_pin, new_pin);
  if (rc != 0) {
    sk_forget_session_pin();
    if (rc == SEEDKEEPER_ERR_CANCEL)
      sk_err_set(err, err_cap, "Cancelled");
    else if (s_sk.last_sw == SEEDKEEPER_SW_PIN_BLOCKED)
      sk_err_set(err, err_cap,
                 "PIN is blocked. Use Factory reset in SeedKeeper hub (see Card info).");
    else if ((s_sk.last_sw & 0xFFF0) == SEEDKEEPER_SW_PIN_FAILED)
      sk_err_status_hint(&s_sk, err, err_cap);
    else
      sk_err_status_hint(&s_sk, err, err_cap);
    sk_scrub(expected, sizeof(expected));
    return -1;
  }
  sk_scrub(s_pin, sizeof(s_pin));
  snprintf(s_pin, sizeof(s_pin), "%s", new_pin);
  memcpy(s_session_fp, expected, 32);
  s_session_valid = true;
  s_logged_in = true;
  if (s_status_valid)
    s_status.pin_tries_left = SEEDKEEPER_PIN_TRIES_DEFAULT;
  sk_scrub(expected, sizeof(expected));
  return 0;
}

int sk_card_factory_reset_step(bool puk_stage, const char *attempt,
                               SkResetStep *out, char *err, size_t err_cap) {
  if (!out)
    return -1;
  memset(out, 0, sizeof(*out));
  if (attempt && !sk_pin_ok(attempt)) {
    if (err && err_cap)
      snprintf(err, err_cap, "%s must be %d to %d characters",
               puk_stage ? "PUK" : "PIN", SEEDKEEPER_PIN_MIN,
               SEEDKEEPER_PIN_MAX);
    return -1;
  }
  if (!s_identified_valid) {
    sk_err_set(err, err_cap,
               "Identify the card first (SeedKeeper > Identify)");
    return -1;
  }
  uint8_t expected[32];
  memcpy(expected, s_identified_fp, 32);
  if (card_reopen_expected(expected, err, err_cap) != 0) {
    sk_scrub(expected, sizeof(expected));
    return -1;
  }
  kern_seedkeeper_card_status_t st;
  if (seedkeeper_card_status(&s_sk, &st) != 0) {
    sk_err_status_hint(&s_sk, err, err_cap);
    sk_scrub(expected, sizeof(expected));
    return -1;
  }
  sk_cache_status(&st);
  if (!sk_protocol_v02(&st)) {
    sk_err_set(err, err_cap,
               "Factory reset requires SeedKeeper v0.2 or newer");
    sk_scrub(expected, sizeof(expected));
    return -1;
  }
  if (!st.setup_done) {
    sk_err_set(err, err_cap,
               "Card is not set up. Use Set up card in SeedKeeper hub.");
    sk_scrub(expected, sizeof(expected));
    return -1;
  }
  if (st.pin_tries_left < 0 || st.puk_tries_left < 0) {
    sk_err_set(err, err_cap,
               "Card did not report PIN/PUK tries. See SeedKeeper hub > Card info.");
    sk_scrub(expected, sizeof(expected));
    return -1;
  }
  bool stage_puk = st.pin_tries_left == 0;
  if (!attempt || stage_puk != puk_stage) {
    /* Probe (attempt == NULL) or re-derived from the card counters, so a
     * resumed/interrupted reset enters the right stage without sending a
     * typed attempt. */
    out->puk_stage = stage_puk ? 1 : 0;
    out->tries_left = stage_puk ? st.puk_tries_left : st.pin_tries_left;
    sk_scrub(expected, sizeof(expected));
    return 0;
  }
  if (stage_puk) {
    if (st.puk_tries_left <= 0) {
      sk_err_set(err, err_cap,
                 "PUK is blocked. See SeedKeeper hub > Card info.");
      sk_scrub(expected, sizeof(expected));
      return -1;
    }
    int rc = seedkeeper_unblock_pin(&s_sk, attempt);
    if (rc == 0) {
      /* Correct PUK: PIN unblocked, no reset. */
      out->puk_stage = 1;
      out->aborted = 1;
      out->tries_left = SEEDKEEPER_PIN_TRIES_DEFAULT;
      sk_forget_session_pin();
      sk_scrub(expected, sizeof(expected));
      return 0;
    }
    if (rc == SEEDKEEPER_ERR_STATUS) {
      uint16_t sw = s_sk.last_sw;
      if (sw == SEEDKEEPER_SW_RESET_TO_FACTORY) {
        kern_seedkeeper_card_status_t st2;
        int src = seedkeeper_card_status(&s_sk, &st2);
        if (src == 0)
          sk_cache_status(&st2);
        if (src == 0 && !st2.setup_done) {
          out->puk_stage = 1;
          out->done = 1;
          out->tries_left = 0;
          sk_forget_session_pin();
          sk_scrub(expected, sizeof(expected));
          return 0;
        }
        sk_err_set(err, err_cap,
                   "Card reset could not be confirmed. See SeedKeeper hub > Card info.");
        sk_scrub(expected, sizeof(expected));
        return -1;
      }
      if ((sw & 0xFFF0) == SEEDKEEPER_SW_PIN_FAILED) {
        out->puk_stage = 1;
        out->tries_left = sw & 0xF;
        sk_scrub(expected, sizeof(expected));
        return 0;
      }
      if (sw == SEEDKEEPER_SW_PIN_BLOCKED)
        sk_err_set(err, err_cap,
                   "PUK is blocked. See SeedKeeper hub > Card info.");
      else
        sk_err_status_hint(&s_sk, err, err_cap);
      sk_scrub(expected, sizeof(expected));
      return -1;
    }
    if (rc == SEEDKEEPER_ERR_CANCEL) {
      sk_err_set(err, err_cap, "Cancelled");
      sk_scrub(expected, sizeof(expected));
      return -1;
    }
    if (rc == SEEDKEEPER_ERR_IO) {
      /* No blind resend of a counter-burning APDU.  Re-read GET_STATUS on
       * a fresh connection to see whether FF00 already reset the card. */
      uint8_t expected2[32];
      memcpy(expected2, expected, 32);
      kern_seedkeeper_card_status_t st2;
      bool read_ok = false;
      sk_card_close();
      s_other_card = false;
      if (card_identify(nullptr, false, false, expected2, nullptr, nullptr,
                        0) == 0 &&
          seedkeeper_card_status(&s_sk, &st2) == 0) {
        sk_cache_status(&st2);
        read_ok = true;
      }
      sk_scrub(expected2, sizeof(expected2));
      if (read_ok && !st2.setup_done) {
        out->puk_stage = 1;
        out->done = 1;
        out->tries_left = 0;
        sk_forget_session_pin();
        sk_scrub(expected, sizeof(expected));
        return 0;
      }
      if (read_ok) {
        out->puk_stage = st2.pin_tries_left == 0 ? 1 : 0;
        out->tries_left = out->puk_stage ? st2.puk_tries_left
                                         : st2.pin_tries_left;
      }
      sk_err_set(err, err_cap,
                 "Card link lost. Reset was not retried; see SeedKeeper hub > Card info.");
      sk_scrub(expected, sizeof(expected));
      return -1;
    }
    sk_err_status_hint(&s_sk, err, err_cap);
    sk_scrub(expected, sizeof(expected));
    return -1;
  }

  /* PIN stage: deliberate wrong PIN burns one try; correct PIN aborts. */
  int rc = seedkeeper_verify_pin(&s_sk, attempt);
  if (rc == 0) {
    out->puk_stage = 0;
    out->aborted = 1;
    out->tries_left = SEEDKEEPER_PIN_TRIES_DEFAULT;
    sk_forget_session_pin();
    sk_scrub(s_sk.pin, sizeof(s_sk.pin));
    s_sk.pin[0] = '\0';
    s_sk.pin_verified = 0;
    sk_scrub(expected, sizeof(expected));
    return 0;
  }
  if (rc == SEEDKEEPER_ERR_STATUS) {
    uint16_t sw = s_sk.last_sw;
    if (sw == SEEDKEEPER_SW_PIN_BLOCKED) {
      kern_seedkeeper_card_status_t st2 = st;
      if (seedkeeper_card_status(&s_sk, &st2) == 0)
        sk_cache_status(&st2);
      out->puk_stage = 1;
      out->tries_left = st2.puk_tries_left >= 0 ? st2.puk_tries_left : 0;
      sk_scrub(expected, sizeof(expected));
      return 0;
    }
    if ((sw & 0xFFF0) == SEEDKEEPER_SW_PIN_FAILED) {
      int left = sw & 0xF;
      if (left == 0) {
        /* 63C0 is the applet's zero-tries-left blocked status; move to the
         * PUK stage without spending another useless prompt. */
        kern_seedkeeper_card_status_t st2 = st;
        if (seedkeeper_card_status(&s_sk, &st2) == 0)
          sk_cache_status(&st2);
        out->puk_stage = 1;
        out->tries_left = st2.puk_tries_left >= 0 ? st2.puk_tries_left : 0;
      } else {
        out->puk_stage = 0;
        out->tries_left = left;
      }
      sk_scrub(expected, sizeof(expected));
      return 0;
    }
    if (sw == SEEDKEEPER_SW_SETUP_NOT_DONE)
      sk_err_set(err, err_cap,
                 "Card is not set up. Use Set up card in SeedKeeper hub.");
    else
      sk_err_status_hint(&s_sk, err, err_cap);
    sk_scrub(expected, sizeof(expected));
    return -1;
  }
  if (rc == SEEDKEEPER_ERR_CANCEL) {
    sk_err_set(err, err_cap, "Cancelled");
    sk_scrub(expected, sizeof(expected));
    return -1;
  }
  if (rc == SEEDKEEPER_ERR_IO) {
    /* Re-read GET_STATUS only; never auto-resend VERIFY_PIN. */
    uint8_t expected2[32];
    memcpy(expected2, expected, 32);
    kern_seedkeeper_card_status_t st2;
    bool read_ok = false;
    sk_card_close();
    s_other_card = false;
    if (card_identify(nullptr, false, false, expected2, nullptr, nullptr,
                      0) == 0 &&
        seedkeeper_card_status(&s_sk, &st2) == 0) {
      sk_cache_status(&st2);
      read_ok = true;
    }
    sk_scrub(expected2, sizeof(expected2));
    if (read_ok && !st2.setup_done) {
      out->puk_stage = 1;
      out->done = 1;
      out->tries_left = 0;
      sk_forget_session_pin();
      sk_scrub(expected, sizeof(expected));
      return 0;
    }
    if (read_ok) {
      out->puk_stage = st2.pin_tries_left == 0 ? 1 : 0;
      out->tries_left = out->puk_stage ? st2.puk_tries_left
                                       : st2.pin_tries_left;
    }
    sk_err_set(err, err_cap,
               "Card link lost. Reset was not retried; see SeedKeeper hub > Card info.");
    sk_scrub(expected, sizeof(expected));
    return -1;
  }
  sk_err_status_hint(&s_sk, err, err_cap);
  sk_scrub(expected, sizeof(expected));
  return -1;
}

/* Operations retry once after a lost ISO-DEP session, re-opening the card with
 * the PIN already held (the UI treats those as link loss). */
static bool retryable_sw(uint16_t sw) {
  return sw == 0 || sw == 0x6E00 || sw == 0x6D00 || sw == 0x9C06 ||
         sw == 0x6982;
}

static void close_reader_only(void) {
  if (s_open)
    kern_nfc_close(&s_nfc);
  s_open = false;
  s_logged_in = false;
}

int sk_card_info(kern_seedkeeper_card_status_t *status,
                 kern_seedkeeper_memory_status_t *mem, char *err,
                 size_t err_cap) {
  if (!s_logged_in) {
    if (err)
      snprintf(err, err_cap, "Card not open");
    return -1;
  }
  for (int attempt = 0; attempt < 2; attempt++) {
    int rc = seedkeeper_card_status(&s_sk, status);
    if (rc == 0)
      rc = seedkeeper_memory_status(&s_sk, mem);
    if (rc == 0)
      return 0;
    if (attempt == 0 && retryable_sw(s_sk.last_sw)) {
      close_reader_only();
      if (sk_card_relogin(err, err_cap) != 0)
        return -1;
      continue;
    }
    sk_err_status(&s_sk, err, err_cap);
    return -1;
  }
  return -1;
}

int sk_card_list(kern_seedkeeper_header_t *out, size_t *count, char *err,
                 size_t err_cap) {
  if (!s_logged_in) {
    if (err)
      snprintf(err, err_cap, "Card not open");
    return -1;
  }
  size_t cap = *count;
  for (int attempt = 0; attempt < 2; attempt++) {
    size_t n = cap;
    int rc = seedkeeper_list_headers(&s_sk, out, &n);
    if (rc == 0) {
      *count = n;
      return 0;
    }
    if (rc == SEEDKEEPER_ERR_SPACE) {
      if (err)
        snprintf(err, err_cap, "Too many secrets on the card");
      return -1;
    }
    if (attempt == 0 && retryable_sw(s_sk.last_sw)) {
      close_reader_only();
      if (sk_card_relogin(err, err_cap) != 0)
        return -1;
      continue;
    }
    sk_err_status(&s_sk, err, err_cap);
    return -1;
  }
  return -1;
}

int sk_card_export(uint16_t id, uint8_t *out, size_t *out_len, char *err,
                   size_t err_cap) {
  if (!s_logged_in) {
    if (err)
      snprintf(err, err_cap, "Card not open");
    return -1;
  }
  size_t cap = *out_len;
  for (int attempt = 0; attempt < 2; attempt++) {
    size_t n = cap;
    int rc = seedkeeper_export_secret(&s_sk, id, out, &n);
    if (rc == 0) {
      *out_len = n;
      return 0;
    }
    if (attempt == 0 && retryable_sw(s_sk.last_sw)) {
      close_reader_only();
      if (sk_card_relogin(err, err_cap) != 0)
        return -1;
      continue;
    }
    sk_err_status(&s_sk, err, err_cap);
    return -1;
  }
  return -1;
}

int sk_card_delete(uint16_t id, char *err, size_t err_cap) {
  if (!s_logged_in) {
    if (err)
      snprintf(err, err_cap, "Card not open");
    return -1;
  }
  for (int attempt = 0; attempt < 2; attempt++) {
    int rc = seedkeeper_reset_secret(&s_sk, id);
    if (rc >= 0)
      return 0;
    if (attempt == 0 && retryable_sw(s_sk.last_sw)) {
      close_reader_only();
      if (sk_card_relogin(err, err_cap) != 0)
        return -1;
      continue;
    }
    sk_err_status(&s_sk, err, err_cap);
    return -1;
  }
  return -1;
}

int sk_card_generate_seed(SeedEntropy *out, char *err, size_t err_cap) {
  if (!out) {
    if (err)
      snprintf(err, err_cap, "Bad argument");
    return -1;
  }
  memset(out, 0, sizeof(*out));
  if (!s_logged_in) {
    if (err)
      snprintf(err, err_cap, "Card not open");
    return -1;
  }
  uint16_t id = 0;
  uint8_t fp[SEEDKEEPER_FINGERPRINT_SIZE];
  int rc = seedkeeper_generate_masterseed(
      &s_sk, 32, SK_TEMP_LABEL, SEEDKEEPER_EXPORT_PLAINTEXT_ALLOWED, &id, fp);
  if (rc != 0) {
    sk_err_status(&s_sk, err, err_cap);
    return -1;
  }
  uint8_t secret[128];
  size_t secret_len = sizeof(secret);
  rc = seedkeeper_export_secret(&s_sk, id, secret, &secret_len);
  if (rc != 0) {
    sk_err_status(&s_sk, err, err_cap);
    if (seedkeeper_reset_secret(&s_sk, id) != 0 && err)
      snprintf(err, err_cap,
               "Card link lost; a temporary 'goldfish-temp' secret may remain on the card");
    sk_scrub(secret, sizeof(secret));
    return -1;
  }
  uint8_t bytes[64];
  size_t bytes_len = 0;
  rc = seedkeeper_plain_secret_bytes(secret, secret_len, bytes, sizeof(bytes),
                                     &bytes_len);
  sk_scrub(secret, sizeof(secret));
  if (rc != 0 || bytes_len != 32) {
    if (err)
      snprintf(err, err_cap, "The card returned an unusable secret");
    (void)seedkeeper_reset_secret(&s_sk, id);
    sk_scrub(bytes, sizeof(bytes));
    return -1;
  }
  memcpy(out->bytes, bytes, 32);
  out->len = 32;
  sk_scrub(bytes, sizeof(bytes));
  if (seedkeeper_reset_secret(&s_sk, id) != 0) {
    if (err)
      snprintf(err, err_cap,
               "Temporary 'goldfish-temp' secret could not be deleted; remove it from the card");
    sk_scrub(out, sizeof(*out));
    return -1;
  }
  /* Only the temporary secret created by this operation is removed; never
   * scan by label (a user secret may legitimately share a label). */
  return 0;
}

int sk_card_load_prepare(uint16_t id, SeedEntropy *out, char *passphrase,
                         size_t pass_cap, size_t *pass_len, char *err,
                         size_t err_cap) {
  if (!out || !passphrase || !pass_len)
    return -1;
  memset(out, 0, sizeof(*out));
  passphrase[0] = 0;
  *pass_len = 0;
  if (!s_logged_in) {
    if (err)
      snprintf(err, err_cap, "Card not open");
    return -1;
  }
  uint8_t secret[512];
  size_t secret_len = sizeof(secret);
  if (sk_card_export(id, secret, &secret_len, err, err_cap) != 0) {
    sk_scrub(secret, sizeof(secret));
    return -1;
  }
  uint8_t entropy[64];
  uint8_t stored_seed[64];
  size_t entropy_len = 0, stored_len = 0;
  size_t plen = 0;
  int rc = seedkeeper_unpack_bip39(secret, secret_len, entropy,
                                   sizeof(entropy), &entropy_len, passphrase,
                                   pass_cap, &plen);
  if (rc == 0)
    rc = seedkeeper_bip39_master_seed(secret, secret_len, stored_seed,
                                      sizeof(stored_seed), &stored_len);
  sk_scrub(secret, sizeof(secret));
  if (rc != 0) {
    if (err)
      snprintf(err, err_cap, "Secret is not a BIP39 Masterseed");
    sk_scrub(entropy, sizeof(entropy));
    sk_scrub(passphrase, pass_cap);
    return -1;
  }
  char *mnemonic = nullptr;
  uint8_t derived[64];
  bool ok = bip39_mnemonic_from_bytes(nullptr, entropy, entropy_len,
                                      &mnemonic) == WALLY_OK &&
            mnemonic &&
            bip39_mnemonic_to_seed512(mnemonic, plen ? passphrase : "",
                                      derived, sizeof(derived)) == WALLY_OK &&
            stored_len == sizeof(derived) &&
            memcmp(stored_seed, derived, sizeof(derived)) == 0;
  if (mnemonic)
    wally_free_string(mnemonic);
  sk_scrub(derived, sizeof(derived));
  sk_scrub(stored_seed, sizeof(stored_seed));
  if (!ok || entropy_len > sizeof(out->bytes)) {
    if (err)
      snprintf(err, err_cap, "Card secret does not match its seed");
    sk_scrub(entropy, sizeof(entropy));
    sk_scrub(passphrase, pass_cap);
    return -1;
  }
  memcpy(out->bytes, entropy, entropy_len);
  out->len = entropy_len;
  *pass_len = plen;
  sk_scrub(entropy, sizeof(entropy));
  return 0;
}

int sk_card_load_apply(const SeedEntropy *e, const char *passphrase,
                       size_t pass_len) {
  if (!e || !e->len)
    return -1;
  psbt_clear();
  multisig_clear();
  bool ok = wallet_load(*e);
  if (ok && pass_len && passphrase)
    ok = wallet_set_passphrase(passphrase);
  if (!ok) {
    wallet_wipe();
    return -1;
  }
  return 0;
}

int sk_card_load_secret(uint16_t id, char *err, size_t err_cap) {
  SeedEntropy e;
  char passphrase[256];
  size_t pass_len = 0;
  if (sk_card_load_prepare(id, &e, passphrase, sizeof(passphrase), &pass_len,
                           err, err_cap) != 0) {
    seedqr_wipe(&e);
    sk_scrub(passphrase, sizeof(passphrase));
    return -1;
  }
  int rc = sk_card_load_apply(&e, passphrase, pass_len);
  seedqr_wipe(&e);
  sk_scrub(passphrase, sizeof(passphrase));
  if (rc != 0) {
    if (err)
      snprintf(err, err_cap, "Could not load the card's seed");
    return -1;
  }
  return 0;
}

int sk_card_save_loaded(const char *label, uint16_t *id_out, char *err,
                        size_t err_cap) {
  if (!s_logged_in) {
    if (err)
      snprintf(err, err_cap, "Card not open");
    return -1;
  }
  SeedEntropy e;
  if (!wallet_entropy(&e)) {
    if (err)
      snprintf(err, err_cap, "No seed is loaded");
    return -1;
  }
  char *mnemonic = nullptr;
  uint8_t seed[64];
  bool ok = bip39_mnemonic_from_bytes(nullptr, e.bytes, e.len, &mnemonic) ==
                WALLY_OK &&
            mnemonic &&
            bip39_mnemonic_to_seed512(mnemonic, "", seed, sizeof(seed)) ==
                WALLY_OK;
  if (mnemonic)
    wally_free_string(mnemonic);
  if (!ok) {
    sk_scrub(seed, sizeof(seed));
    if (err)
      snprintf(err, err_cap, "Could not derive the seed");
    return -1;
  }
  uint8_t payload[512];
  size_t payload_len = 0;
  int rc = seedkeeper_pack_bip39(seed, sizeof(seed), e.bytes, e.len, "",
                                 payload, sizeof(payload), &payload_len);
  sk_scrub(seed, sizeof(seed));
  if (rc != 0) {
    if (err)
      snprintf(err, err_cap, "Could not pack the secret");
    return -1;
  }
  if (!label || !label[0])
    label = "goldfish";
  uint8_t fp[SEEDKEEPER_FINGERPRINT_SIZE];
  for (int attempt = 0; attempt < 2; attempt++) {
    uint16_t id = 0;
    rc = seedkeeper_import_secret(
        &s_sk, SEEDKEEPER_TYPE_MASTERSEED, SEEDKEEPER_SUBTYPE_BIP39, label,
        payload, payload_len, &id, fp);
    if (rc == 0) {
      sk_scrub(payload, sizeof(payload));
      if (id_out)
        *id_out = id;
      return 0;
    }
    if (attempt == 0 && retryable_sw(s_sk.last_sw)) {
      close_reader_only();
      if (sk_card_relogin(err, err_cap) != 0) {
        sk_scrub(payload, sizeof(payload));
        return -1;
      }
      continue;
    }
    sk_err_status(&s_sk, err, err_cap);
    break;
  }
  sk_scrub(payload, sizeof(payload));
  return -1;
}

void sk_card_fingerprint_words(const uint8_t fp[32], char w1[32], size_t c1,
                               char w2[32], size_t c2, char w3[32], size_t c3,
                               char w4[32], size_t c4, char hex[17]) {
  char *outs[4] = {w1, w2, w3, w4};
  size_t caps[4] = {c1, c2, c3, c4};
  for (int i = 0; i < 4; i++)
    if (outs[i] && caps[i])
      outs[i][0] = 0;
  if (hex)
    hex[0] = 0;
  uint8_t digest[32];
  if (wally_sha256(fp, 32, digest, sizeof(digest)) != WALLY_OK)
    return;
  struct words *wordlist = nullptr;
  if (bip39_get_wordlist(nullptr, &wordlist) == WALLY_OK && wordlist) {
    for (int i = 0; i < 2; i++) {
      const uint8_t *p = digest + 3 * i;
      uint32_t val = ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
      const char *a = bip39_get_word_by_index(wordlist, (val >> 11) & 0x7FF);
      const char *b = bip39_get_word_by_index(wordlist, val & 0x7FF);
      if (a && outs[2 * i] && caps[2 * i])
        snprintf(outs[2 * i], caps[2 * i], "%s", a);
      if (b && outs[2 * i + 1] && caps[2 * i + 1])
        snprintf(outs[2 * i + 1], caps[2 * i + 1], "%s", b);
    }
  }
  if (hex) {
    static const char hexd[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
      hex[2 * i] = hexd[fp[i] >> 4];
      hex[2 * i + 1] = hexd[fp[i] & 0xF];
    }
    hex[16] = 0;
  }
  sk_scrub(digest, sizeof(digest));
}
