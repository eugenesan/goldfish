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

static const kern_seedkeeper_transport_t s_transport = {
    .transmit = nfc_transmit,
};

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

void sk_card_close() {
  if (s_open)
    kern_nfc_close(&s_nfc);
  s_open = false;
  s_logged_in = false;
  s_card_identified = false;
  sk_scrub(s_pin, sizeof(s_pin));
  sk_scrub(s_card_fp, sizeof(s_card_fp));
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
                         bool *is_new, char *err, size_t err_cap) {
  s_logged_in = false;
  s_card_identified = false;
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
  if (!st.setup_done) {
    if (err)
      snprintf(err, err_cap, "Card is not set up");
    return -1;
  }
  if (!st.needs_secure_channel) {
    if (err)
      snprintf(err, err_cap, "Secure-channel card required");
    return -1;
  }
  if (seedkeeper_sc_identify(&s_sk) != 0) {
    if (s_sk.auth_failed && err)
      snprintf(err, err_cap, "Card identity mismatch");
    else
      sk_err_status(&s_sk, err, err_cap);
    return -1;
  }
  if (seedkeeper_authentikey_fingerprint(&s_sk, s_card_fp) != 0) {
    if (err)
      snprintf(err, err_cap, "Could not read card identity");
    return -1;
  }
  s_card_identified = true;
  if (is_new)
    *is_new = remember && !seen_before(s_card_fp);
  if (remember)
    remember_fp(s_card_fp);
  if (pin) {
    if (store_pin) {
      sk_scrub(s_pin, sizeof(s_pin));
      snprintf(s_pin, sizeof(s_pin), "%s", pin);
    }
    /* Pin the identified fingerprint for the login that follows. */
    seedkeeper_set_expected_authentikey_fp(&s_sk, s_card_fp);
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
  sk_card_close();
  if (card_identify(nullptr, false, true, is_new, err, err_cap) != 0)
    return -1;
  if (fp)
    memcpy(fp, s_card_fp, 32);
  return 0;
}

int sk_card_login(const char *pin, char *err, size_t err_cap) {
  if (!pin || strlen(pin) < SEEDKEEPER_PIN_MIN ||
      strlen(pin) > SEEDKEEPER_PIN_MAX) {
    if (err)
      snprintf(err, err_cap, "PIN must be %d to %d characters",
               SEEDKEEPER_PIN_MIN, SEEDKEEPER_PIN_MAX);
    return -1;
  }
  sk_card_close();
  return card_identify(pin, true, false, nullptr, err, err_cap);
}

int sk_card_relogin(char *err, size_t err_cap) {
  if (!s_pin[0]) {
    if (err)
      snprintf(err, err_cap, "PIN not entered");
    return -1;
  }
  char pin[SEEDKEEPER_PIN_MAX + 1];
  snprintf(pin, sizeof(pin), "%s", s_pin);
  if (s_open)
    kern_nfc_close(&s_nfc);
  s_open = false;
  int rc = card_identify(pin, false, false, nullptr, err, err_cap);
  sk_scrub(pin, sizeof(pin));
  return rc;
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

static void cleanup_temp_secrets(void) {
  kern_seedkeeper_header_t hdrs[32];
  size_t n = 32;
  if (seedkeeper_list_headers(&s_sk, hdrs, &n) != 0)
    return;
  for (size_t i = 0; i < n; i++) {
    if (hdrs[i].label_valid && strcmp(hdrs[i].label, SK_TEMP_LABEL) == 0)
      (void)seedkeeper_reset_secret(&s_sk, hdrs[i].id);
  }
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
  cleanup_temp_secrets();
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
    (void)seedkeeper_reset_secret(&s_sk, id);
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
    sk_err_status(&s_sk, err, err_cap);
    sk_scrub(out, sizeof(*out));
    return -1;
  }
  /* Best-effort: remove any entropy companion or temp orphan. */
  cleanup_temp_secrets();
  return 0;
}

int sk_card_load_secret(uint16_t id, char *err, size_t err_cap) {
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
  char passphrase[256];
  size_t pass_len = 0;
  int rc = seedkeeper_unpack_bip39(secret, secret_len, entropy,
                                   sizeof(entropy), &entropy_len, passphrase,
                                   sizeof(passphrase), &pass_len);
  if (rc == 0)
    rc = seedkeeper_bip39_master_seed(secret, secret_len, stored_seed,
                                      sizeof(stored_seed), &stored_len);
  sk_scrub(secret, sizeof(secret));
  if (rc != 0) {
    if (err)
      snprintf(err, err_cap, "Secret is not a BIP39 Masterseed");
    sk_scrub(entropy, sizeof(entropy));
    sk_scrub(passphrase, sizeof(passphrase));
    return -1;
  }

  char *mnemonic = nullptr;
  uint8_t derived[64];
  bool ok = bip39_mnemonic_from_bytes(nullptr, entropy, entropy_len,
                                      &mnemonic) == WALLY_OK &&
            mnemonic &&
            bip39_mnemonic_to_seed512(mnemonic, pass_len ? passphrase : "",
                                      derived, sizeof(derived)) == WALLY_OK &&
            stored_len == sizeof(derived) &&
            memcmp(stored_seed, derived, sizeof(derived)) == 0;
  if (mnemonic)
    wally_free_string(mnemonic);
  sk_scrub(derived, sizeof(derived));
  sk_scrub(stored_seed, sizeof(stored_seed));
  if (!ok) {
    if (err)
      snprintf(err, err_cap, "Card secret does not match its seed");
    sk_scrub(entropy, sizeof(entropy));
    sk_scrub(passphrase, sizeof(passphrase));
    return -1;
  }

  SeedEntropy e;
  memset(&e, 0, sizeof(e));
  memcpy(e.bytes, entropy, entropy_len);
  e.len = entropy_len;
  sk_scrub(entropy, sizeof(entropy));

  psbt_clear();
  multisig_clear();
  ok = wallet_load(e);
  if (ok && pass_len)
    ok = wallet_set_passphrase(passphrase);
  seedqr_wipe(&e);
  sk_scrub(passphrase, sizeof(passphrase));
  if (!ok) {
    wallet_wipe();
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
