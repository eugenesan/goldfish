"""G10 worker/fault-injection regressions for SeedKeeper (sim mock card).

Covers the security-review findings that only appear with real worker
threads and a card that misbehaves:
  G1 replay: a recorded 0x81 handshake reply cannot pass identity/live check;
  G2 swap: dropping the link after login and switching to card B is rejected
     before any PIN/save/delete reaches B;
  G3 cancel: cancelling a delayed card operation returns to the UI, applies
     no partial wallet/card result, and a later operation still works.
"""
import time

from flows import load_by_words
from test_nexus_features import choose_card_secret, confirm_card, pin, wait_screen

PIN = "123456"


def stats(dev):
    """Parse mock_stats into (A, B) dicts of pin/save/del counters."""
    line = dev.cmd("mock_stats")[0]
    out = []
    for side in ("A ", "B "):
        part = line.split(side, 1)[1].split(" ", 3)
        vals = {x.split("=")[0]: int(x.split("=")[1]) for x in line.split(side, 1)[1].split()[:3]}
        out.append(vals)
    return out[0], out[1]


def open_seedkeeper_hub(dev):
    dev.cmd("tap 220 20")
    dev.tap("SeedKeeper")
    assert dev.screen == "SK_HUB"


def test_seedkeeper_replay_identify_fails_without_pin(dev):
    open_seedkeeper_hub(dev)
    dev.tap("Identify card")
    wait_screen(dev, "SK_TEXT")
    dev.tap("Done")

    # Replay the recorded handshake in a fresh login attempt with a PIN.
    dev.cmd("mock_replay 1")
    dev.tap("Card info")
    assert dev.screen == "SK_PIN"
    pin(dev)
    wait_screen(dev, "SK_ERROR", ms=8000)
    assert ("identity" in dev.text().lower() or "different card" in dev.text().lower()), dev.text()
    a, b = stats(dev)
    assert a["pin"] == 0 and b["pin"] == 0, (a, b)


def test_seedkeeper_swap_after_login_load_rejected(dev):
    dev.cmd("mock_drop_after_login 1")
    dev.tap("New / Load seed")
    dev.tap("SeedKeeper load")
    pin(dev)
    confirm_card(dev)
    wait_screen(dev, "SK_ERROR", ms=8000)
    assert "Different card" in dev.text(), dev.text()
    a, b = stats(dev)
    assert a["pin"] == 1 and b == {"pin": 0, "save": 0, "del": 0}, (a, b)

    # Same-card retry succeeds once the real card A is back.
    dev.cmd("mock_swap 0")
    dev.tap("Back")
    assert dev.screen == "SK_PIN"
    pin(dev)
    choose_card_secret(dev, "Sim seed 12")
    wait_screen(dev, "WALLET", ms=8000)
    a, b = stats(dev)
    assert b == {"pin": 0, "save": 0, "del": 0}, (a, b)


def test_seedkeeper_swap_after_login_save_rejected(dev):
    mnemonic = "crew marble private differ race truly blush basket crater affair prepare unique"
    load_by_words(dev, mnemonic)
    dev.tap("Wallet options")
    dev.scroll_down()
    dev.tap("Back up")
    dev.tap("SeedKeeper")
    dev.tap("I understand")
    dev.key("OK")
    assert dev.screen == "SK_PIN"
    dev.cmd("mock_drop_after_login 1")
    pin(dev)
    confirm_card(dev)
    wait_screen(dev, "SK_ERROR", ms=8000)
    assert "Different card" in dev.text(), dev.text()
    a, b = stats(dev)
    assert b == {"pin": 0, "save": 0, "del": 0}, (a, b)
    assert a["save"] == 0

    # Same-card retry completes the save.
    dev.cmd("mock_swap 0")
    dev.tap("Back")
    pin(dev)
    wait_screen(dev, "SK_TEXT", ms=8000)
    assert "Saved on the card as secret 0003" in dev.text(), dev.text()
    a, b = stats(dev)
    assert b == {"pin": 0, "save": 0, "del": 0}, (a, b)
    assert a["save"] == 1


def test_seedkeeper_cancel_discards_load(dev):
    dev.tap("New / Load seed")
    dev.tap("SeedKeeper load")
    pin(dev)
    wait_screen(dev, "SK_CARD_CONFIRM")
    dev.cmd("mock_delay 150")
    dev.tap("Send PIN")
    assert dev.screen == "SK_BUSY"
    dev.tap("Cancel")
    assert dev.screen == "NEW_SEED"
    time.sleep(0.6)
    dev.wait(200)
    assert dev.screen == "NEW_SEED"
    a, b = stats(dev)
    assert a["pin"] == 0 and b == {"pin": 0, "save": 0, "del": 0}, (a, b)

    # Next operation must still accept the PIN and load the card seed.
    dev.cmd("mock_delay 0")
    dev.tap("SeedKeeper load")
    pin(dev)
    choose_card_secret(dev, "Sim seed 12")
    wait_screen(dev, "WALLET", ms=8000)
    assert "73c5 da0a" in dev.text()


def test_seedkeeper_cancel_discards_save(dev):
    mnemonic = "crew marble private differ race truly blush basket crater affair prepare unique"
    load_by_words(dev, mnemonic)
    dev.tap("Wallet options")
    dev.scroll_down()
    dev.tap("Back up")
    dev.tap("SeedKeeper")
    dev.tap("I understand")
    dev.key("OK")
    assert dev.screen == "SK_PIN"
    pin(dev)
    wait_screen(dev, "SK_CARD_CONFIRM")
    dev.cmd("mock_delay 150")
    dev.tap("Send PIN")
    assert dev.screen == "SK_BUSY"
    dev.tap("Cancel")
    assert dev.screen != "SK_TEXT"
    time.sleep(0.6)
    dev.wait(200)
    assert dev.screen != "SK_TEXT"
    a, b = stats(dev)
    assert a["save"] == 0 and b == {"pin": 0, "save": 0, "del": 0}, (a, b)


def test_seedkeeper_swap_before_delete_rejected(dev):
    open_seedkeeper_hub(dev)
    dev.tap("Secrets")
    pin(dev)
    confirm_card(dev)
    wait_screen(dev, "SK_SECRETS", ms=8000)
    assert "Sim seed 12" in dev.texts() and "Sim seed 24" in dev.texts()
    dev.tap("Sim seed 12")
    assert dev.screen == "SK_SECRET"
    dev.cmd("mock_drop_next 1")     # drop the delete command and swap to card B
    dev.tap("Delete secret")
    assert "Delete secret?" in dev.text()
    dev.tap("Delete")
    wait_screen(dev, "SK_ERROR", ms=8000)
    assert "Different card" in dev.text(), dev.text()
    a, b = stats(dev)
    assert b == {"pin": 0, "save": 0, "del": 0}, (a, b)
    assert a["del"] == 0
