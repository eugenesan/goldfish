// Secure-channel SeedKeeper tests through the virtual card NFC backend.
// goldfish-nexus Phase 1a: exercises the real kern SeedKeeper stack with
// SEEDKEEPER_SECURE_CHANNEL=1 (INS 0x81/0x82, authentikey recovery, export
// signature) over components/nfc/nfc_mock.c.
#include <unity.h>
#include <stdio.h>
#include <string.h>

#include "nfc.h"
#include "nfc_backend.h"
#include "nfc_mock.h"
#include "seedkeeper.h"

static int nfc_transmit(void *ctx, const uint8_t *apdu, size_t apdu_len,
                        uint8_t *resp, size_t *resp_len, uint8_t *sw1,
                        uint8_t *sw2) {
  return kern_nfc_transceive((kern_nfc_t *)ctx, apdu, apdu_len, resp, resp_len,
                             sw1, sw2);
}

static void open_card(kern_nfc_t *nfc, kern_seedkeeper_t *sk) {
  kern_nfc_mock_reset();
  memset(nfc, 0, sizeof(*nfc));
  nfc->fd = -1;
  TEST_ASSERT_EQUAL(0, kern_nfc_prepare(nfc));
  TEST_ASSERT_EQUAL(0, kern_nfc_wait_card(nfc));
  seedkeeper_init(sk, (kern_seedkeeper_transport_t){.transmit = nfc_transmit},
                  nfc);
  seedkeeper_require_secure_channel(sk, 1);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_refresh(sk));
  kern_seedkeeper_card_status_t st;
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_card_status(sk, &st));
  TEST_ASSERT_EQUAL(1, st.setup_done);
  TEST_ASSERT_EQUAL(1, st.needs_secure_channel);
  TEST_ASSERT_EQUAL(5, st.pin_tries_left);
  TEST_ASSERT_EQUAL(1, st.puk_tries_left);
}

static void test_secure_channel_full_flow(void) {
  kern_nfc_t nfc;
  kern_seedkeeper_t sk;
  open_card(&nfc, &sk);

  uint8_t fp[32];
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_sc_identify(&sk));
  TEST_ASSERT_EQUAL(0, seedkeeper_authentikey_fingerprint(&sk, fp));
  TEST_ASSERT_TRUE(fp[0] || fp[1] || fp[2] || fp[3]);
  TEST_ASSERT_EQUAL(1, sk.authentikey_ready);

  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_verify_pin(&sk, "123456"));
  TEST_ASSERT_EQUAL(1, sk.pin_verified);

  /* Two preloaded secrets: zero-entropy 12-word and a mixed 24-word seed. */
  kern_seedkeeper_header_t hdrs[8];
  size_t n = 8;
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_list_headers(&sk, hdrs, &n));
  TEST_ASSERT_EQUAL(2, n);
  TEST_ASSERT_EQUAL_STRING("Sim seed 12", hdrs[0].label);
  TEST_ASSERT_EQUAL_STRING("Sim seed 24", hdrs[1].label);
  TEST_ASSERT_EQUAL(SEEDKEEPER_TYPE_MASTERSEED, hdrs[0].type);
  TEST_ASSERT_EQUAL(SEEDKEEPER_SUBTYPE_BIP39, hdrs[0].subtype);
  TEST_ASSERT_EQUAL(SEEDKEEPER_TYPE_MASTERSEED, hdrs[1].type);
  TEST_ASSERT_EQUAL(SEEDKEEPER_SUBTYPE_BIP39, hdrs[1].subtype);

  uint8_t secret[512];
  size_t secret_len = sizeof(secret);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK,
                    seedkeeper_export_secret(&sk, hdrs[0].id, secret,
                                             &secret_len));
  uint8_t entropy[32], stored[64];
  size_t entropy_len = 0, stored_len = 0;
  char pass[64];
  size_t pass_len = 0;
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK,
                    seedkeeper_unpack_bip39(secret, secret_len, entropy,
                                            sizeof(entropy), &entropy_len,
                                            pass, sizeof(pass), &pass_len));
  TEST_ASSERT_EQUAL(16, entropy_len);
  for (size_t i = 0; i < 16; i++)
    TEST_ASSERT_EQUAL(0, entropy[i]);
  TEST_ASSERT_EQUAL(0, pass_len);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK,
                    seedkeeper_bip39_master_seed(secret, secret_len, stored,
                                                 sizeof(stored), &stored_len));
  TEST_ASSERT_EQUAL(64, stored_len);
  TEST_ASSERT_EQUAL_HEX8(0x5e, stored[0]);   // standard abandon...about seed
  TEST_ASSERT_EQUAL_HEX8(0xe4, stored[63]);

  secret_len = sizeof(secret);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK,
                    seedkeeper_export_secret(&sk, hdrs[1].id, secret,
                                             &secret_len));
  entropy_len = stored_len = pass_len = 0;
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK,
                    seedkeeper_unpack_bip39(secret, secret_len, entropy,
                                            sizeof(entropy), &entropy_len,
                                            pass, sizeof(pass), &pass_len));
  TEST_ASSERT_EQUAL(32, entropy_len);
  TEST_ASSERT_EQUAL_HEX8(0x67, entropy[0]);   // Sim seed 24 entropy
  TEST_ASSERT_EQUAL_HEX8(0x5f, entropy[31]);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK,
                    seedkeeper_bip39_master_seed(secret, secret_len, stored,
                                                 sizeof(stored), &stored_len));
  TEST_ASSERT_EQUAL(64, stored_len);
  TEST_ASSERT_EQUAL_HEX8(0xb1, stored[0]);
  TEST_ASSERT_EQUAL_HEX8(0x56, stored[63]);

  /* Import a third BIP39 secret and read it back. */
  uint8_t payload[128];
  size_t payload_len = 0;
  uint8_t new_entropy[16];
  for (size_t i = 0; i < sizeof(new_entropy); i++)
    new_entropy[i] = (uint8_t)(i + 1);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK,
                    seedkeeper_pack_bip39(stored, sizeof(stored), new_entropy,
                                          sizeof(new_entropy), "pass", payload,
                                          sizeof(payload), &payload_len));
  uint16_t id = 0;
  uint8_t cardfp[4];
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK,
                    seedkeeper_import_secret(&sk, SEEDKEEPER_TYPE_MASTERSEED,
                                             SEEDKEEPER_SUBTYPE_BIP39, "backup",
                                             payload, payload_len, &id,
                                             cardfp));
  TEST_ASSERT_TRUE(id != hdrs[0].id);
  n = 8;
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_list_headers(&sk, hdrs, &n));
  TEST_ASSERT_EQUAL(3, n);
  secret_len = sizeof(secret);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK,
                    seedkeeper_export_secret(&sk, id, secret, &secret_len));
  TEST_ASSERT_EQUAL(payload_len, secret_len);
  TEST_ASSERT_EQUAL_MEMORY(payload, secret, payload_len);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_reset_secret(&sk, id));
  n = 8;
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_list_headers(&sk, hdrs, &n));
  TEST_ASSERT_EQUAL(2, n);

  /* Card-side generation and the plain-secret helper. */
  uint16_t new_id = 0;
  uint8_t gfp[4], bytes[32];
  size_t bytes_len = 0;
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK,
                    seedkeeper_generate_masterseed(
                        &sk, 32, "generated",
                        SEEDKEEPER_EXPORT_PLAINTEXT_ALLOWED, &new_id, gfp));
  TEST_ASSERT_TRUE(new_id != 0);
  secret_len = sizeof(secret);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK,
                    seedkeeper_export_secret(&sk, new_id, secret, &secret_len));
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK,
                    seedkeeper_plain_secret_bytes(secret, secret_len, bytes,
                                                  sizeof(bytes), &bytes_len));
  TEST_ASSERT_EQUAL(32, bytes_len);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_reset_secret(&sk, new_id));

  kern_seedkeeper_memory_status_t mem;
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_memory_status(&sk, &mem));
  TEST_ASSERT_EQUAL(2, mem.nb_secrets);

  kern_nfc_close(&nfc);
}

static void test_wrong_pin_and_lock(void) {
  kern_nfc_t nfc;
  kern_seedkeeper_t sk;
  open_card(&nfc, &sk);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_sc_identify(&sk));
  TEST_ASSERT_EQUAL(SEEDKEEPER_ERR_STATUS,
                    seedkeeper_verify_pin(&sk, "000000"));
  char text[64];
  seedkeeper_describe_status(sk.last_sw, text, sizeof(text));
  TEST_ASSERT_TRUE(strstr(text, "PIN is incorrect") != nullptr);
  TEST_ASSERT_EQUAL(0, sk.pin_verified);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_verify_pin(&sk, "123456"));
  kern_nfc_close(&nfc);
}

static int dummy_transmit(void *ctx, const uint8_t *apdu, size_t apdu_len,
                          uint8_t *resp, size_t *resp_len, uint8_t *sw1,
                          uint8_t *sw2) {
  (void)ctx;
  (void)apdu;
  (void)apdu_len;
  (void)resp;
  (void)resp_len;
  (void)sw1;
  (void)sw2;
  return -1;
}

static void test_secure_channel_setup_change_reset(void) {
  kern_nfc_t nfc;
  kern_seedkeeper_t sk;
  kern_seedkeeper_card_status_t st;
  uint8_t blob[4] = {0x00, 0xAA, 0xBB, 0xCC};
  uint8_t fp[SEEDKEEPER_FINGERPRINT_SIZE];
  uint16_t id = 0;

  kern_nfc_mock_blank();
  memset(&nfc, 0, sizeof(nfc));
  nfc.fd = -1;
  TEST_ASSERT_EQUAL(0, kern_nfc_prepare(&nfc));
  TEST_ASSERT_EQUAL(0, kern_nfc_wait_card(&nfc));
  seedkeeper_init(&sk, (kern_seedkeeper_transport_t){.transmit = nfc_transmit},
                  &nfc);
  seedkeeper_require_secure_channel(&sk, 1);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_refresh(&sk));
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_card_status(&sk, &st));
  TEST_ASSERT_EQUAL(0, st.setup_done);
  TEST_ASSERT_EQUAL(1, st.needs_secure_channel);
  TEST_ASSERT_EQUAL(0, st.pin_tries_left);
  TEST_ASSERT_EQUAL(0, st.puk_tries_left);

  /* 0x81 identifies a blank card; 0xAD is refused until setup is done. */
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_sc_identify(&sk));
  TEST_ASSERT_EQUAL(SEEDKEEPER_ERR_STATUS,
                    seedkeeper_verify_authentikey_live(&sk));
  TEST_ASSERT_EQUAL_HEX16(SEEDKEEPER_SW_SETUP_NOT_DONE, sk.last_sw);
  TEST_ASSERT_EQUAL(SEEDKEEPER_ERR_STATUS,
                    seedkeeper_verify_pin(&sk, "123456"));
  TEST_ASSERT_EQUAL_HEX16(SEEDKEEPER_SW_SETUP_NOT_DONE, sk.last_sw);

  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_setup_card(&sk, "2468"));
  TEST_ASSERT_EQUAL(SEEDKEEPER_ERR_STATUS,
                    seedkeeper_setup_card(&sk, "9999"));
  TEST_ASSERT_EQUAL_HEX16(SEEDKEEPER_SW_SETUP_ALREADY_DONE, sk.last_sw);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_card_status(&sk, &st));
  TEST_ASSERT_EQUAL(1, st.setup_done);
  TEST_ASSERT_EQUAL(5, st.pin_tries_left);
  TEST_ASSERT_EQUAL(1, st.puk_tries_left);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_verify_authentikey_live(&sk));
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_verify_pin(&sk, "2468"));
  TEST_ASSERT_EQUAL(SEEDKEEPER_ERR_STATUS,
                    seedkeeper_verify_pin(&sk, "123456"));
  TEST_ASSERT_EQUAL_HEX16(0x63C4, sk.last_sw);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_verify_pin(&sk, "2468"));

  TEST_ASSERT_EQUAL(SEEDKEEPER_OK,
                    seedkeeper_import_secret(&sk, SEEDKEEPER_TYPE_DATA, 0,
                                             "keep", blob, sizeof(blob), &id,
                                             fp));
  TEST_ASSERT_EQUAL(SEEDKEEPER_ERR_STATUS,
                    seedkeeper_change_pin(&sk, "0000", "13579"));
  TEST_ASSERT_EQUAL_HEX16(0x63C4, sk.last_sw);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_change_pin(&sk, "2468", "13579"));
  TEST_ASSERT_EQUAL(1, sk.pin_verified);
  TEST_ASSERT_EQUAL_STRING("13579", sk.pin);
  kern_seedkeeper_header_t h[4];
  size_t n = 4;
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_list_headers(&sk, h, &n));
  TEST_ASSERT_EQUAL(1, n);
  TEST_ASSERT_EQUAL_STRING("keep", h[0].label);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_verify_pin(&sk, "13579"));

  /* Burn PIN to 0, then wrong PUK (1 try) resets to factory. */
  for (int i = 0; i < 5; i++)
    TEST_ASSERT_EQUAL(SEEDKEEPER_ERR_STATUS,
                      seedkeeper_verify_pin(&sk, "0000"));
  TEST_ASSERT_EQUAL_HEX16(0x63C0, sk.last_sw);
  TEST_ASSERT_EQUAL(SEEDKEEPER_ERR_STATUS,
                    seedkeeper_unblock_pin(&sk, "123456"));
  TEST_ASSERT_EQUAL_HEX16(SEEDKEEPER_SW_RESET_TO_FACTORY, sk.last_sw);
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_card_status(&sk, &st));
  TEST_ASSERT_EQUAL(0, st.setup_done);
  /* Before setup again, SeedKeeper commands are refused (9C04). */
  kern_seedkeeper_memory_status_t mem;
  TEST_ASSERT_EQUAL(SEEDKEEPER_ERR_STATUS, seedkeeper_memory_status(&sk, &mem));
  TEST_ASSERT_EQUAL_HEX16(SEEDKEEPER_SW_SETUP_NOT_DONE, sk.last_sw);
  int setup_done = -1, pin_tries = -1, puk_tries = -1, secrets = -1;
  kern_nfc_mock_get_status(0, &setup_done, &pin_tries, &puk_tries, &secrets);
  TEST_ASSERT_EQUAL(0, setup_done);
  TEST_ASSERT_EQUAL(0, secrets);

  /* Card is reusable via setup again. */
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_refresh(&sk));
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_setup_card(&sk, "2468"));
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_verify_pin(&sk, "2468"));
  TEST_ASSERT_EQUAL(SEEDKEEPER_OK, seedkeeper_card_status(&sk, &st));
  TEST_ASSERT_EQUAL(1, st.setup_done);
  TEST_ASSERT_EQUAL(5, st.pin_tries_left);
  TEST_ASSERT_EQUAL(1, st.puk_tries_left);
  kern_nfc_close(&nfc);
}

static void test_plaintext_refused_when_required(void) {
  kern_seedkeeper_t sk;
  seedkeeper_init(&sk, (kern_seedkeeper_transport_t){.transmit = dummy_transmit},
                  nullptr);
  seedkeeper_require_secure_channel(&sk, 1);
  sk.needs_secure_channel = 0;
  /* Sensitive commands are refused before the transport is touched. */
  TEST_ASSERT_EQUAL(SEEDKEEPER_ERR_DOWNGRADE,
                    seedkeeper_verify_pin(&sk, "123456"));
  uint8_t out[32];
  size_t out_len = sizeof(out);
  TEST_ASSERT_EQUAL(SEEDKEEPER_ERR_DOWNGRADE,
                    seedkeeper_export_secret(&sk, 1, out, &out_len));
  uint8_t secret[4] = {1, 2, 3, 4};
  TEST_ASSERT_EQUAL(SEEDKEEPER_ERR_DOWNGRADE,
                    seedkeeper_import_secret(&sk, SEEDKEEPER_TYPE_DATA, 0, "x",
                                             secret, sizeof(secret), nullptr,
                                             nullptr));
  TEST_ASSERT_EQUAL(SEEDKEEPER_ERR_DOWNGRADE,
                    seedkeeper_setup_card(&sk, "2468"));
  TEST_ASSERT_EQUAL(SEEDKEEPER_ERR_DOWNGRADE,
                    seedkeeper_change_pin(&sk, "1234", "2468"));
  TEST_ASSERT_EQUAL(SEEDKEEPER_ERR_DOWNGRADE,
                    seedkeeper_unblock_pin(&sk, "puk1"));
}

void setUp() {}
void tearDown() {}

int main(int argc, char **argv) {
  UNITY_BEGIN();
  RUN_TEST(test_secure_channel_full_flow);
  RUN_TEST(test_wrong_pin_and_lock);
  RUN_TEST(test_secure_channel_setup_change_reset);
  RUN_TEST(test_plaintext_refused_when_required);
  return UNITY_END();
}
