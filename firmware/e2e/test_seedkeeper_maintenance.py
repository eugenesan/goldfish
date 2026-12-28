"""SeedKeeper card maintenance flows on the simulator virtual card.

Covers blank-card setup, Change PIN (keeping secrets), wrong-current-PIN
try burn, factory-reset confirmations, PIN burn to PUK stage, cancel/resume,
correct-PIN abort, FF00 wipe and setup again.
"""
import re

from test_nexus_features import confirm_card, wait_screen


def enter_pin(dev, value):
    if dev.has_key("123"):
        dev.key("123")
    for ch in value:
        dev.key(ch)
    dev.key("OK")


def status(dev):
    line = dev.cmd("mock_status")[0]
    m = re.search(r"A setup=(\d+) pin=(\d+) puk=(\d+) secrets=(\d+)", line)
    assert m, line
    return {
        "setup": int(m.group(1)),
        "pin": int(m.group(2)),
        "puk": int(m.group(3)),
        "secrets": int(m.group(4)),
    }


def open_hub(dev):
    dev.cmd("tap 220 20")
    dev.tap("SeedKeeper")
    assert dev.screen == "SK_HUB"


def wait_pin_prompt(dev, text, ms=8000):
    dev.wait_for(lambda: dev.screen == "SK_PIN" and text in dev.text(), ms=ms,
                 what="the %s PIN prompt" % text)


def start_reset(dev):
    open_hub(dev)
    dev.scroll_down()
    dev.tap("Factory reset")
    assert "Factory reset card?" in dev.text()
    dev.tap("Continue")
    assert "Really reset card?" in dev.text()
    dev.tap("Reset card")
    wait_screen(dev, "SK_CARD_CONFIRM", ms=8000)
    confirm_card(dev)
    wait_pin_prompt(dev, "Reset PIN (5 left)")


def test_seedkeeper_blank_card_setup(dev):
    dev.cmd("mock_blank")
    assert status(dev) == {"setup": 0, "pin": 0, "puk": 0, "secrets": 0}
    open_hub(dev)
    assert "Set up card" in dev.texts()
    dev.tap("Set up card")
    wait_pin_prompt(dev, "New card PIN")
    assert "PINs" not in dev.text()

    # Mismatch returns to the first step without touching the card.
    enter_pin(dev, "2468")
    wait_pin_prompt(dev, "Confirm new PIN")
    enter_pin(dev, "1111")
    wait_pin_prompt(dev, "New card PIN")
    assert "do not match" in dev.text()
    assert status(dev) == {"setup": 0, "pin": 0, "puk": 0, "secrets": 0}

    enter_pin(dev, "2468")
    wait_pin_prompt(dev, "Confirm new PIN")
    enter_pin(dev, "2468")
    assert "No PIN recovery exists" in dev.text()
    assert "PUK is random and discarded" in dev.text()
    dev.tap("Set up")
    wait_screen(dev, "SK_CARD_CONFIRM", ms=8000)
    confirm_card(dev)
    wait_screen(dev, "SK_TEXT", ms=8000)
    assert "Card set up" in dev.text()
    assert status(dev) == {"setup": 1, "pin": 5, "puk": 1, "secrets": 0}

    dev.tap("Done")
    assert dev.screen == "SK_HUB"
    dev.tap("Card info")
    wait_pin_prompt(dev, "SeedKeeper PIN")
    enter_pin(dev, "2468")
    wait_screen(dev, "SK_TEXT", ms=8000)
    assert "Setup done" in dev.text()
    assert "PIN tries left 5" in dev.text() and "PUK tries left 1" in dev.text()
    assert "Secrets 0" in dev.text()


def test_seedkeeper_reset_refused_on_blank_card(dev):
    dev.cmd("mock_blank")
    open_hub(dev)
    dev.scroll_down()
    dev.tap("Factory reset")
    dev.tap("Continue")
    dev.tap("Reset card")
    wait_screen(dev, "SK_CARD_CONFIRM", ms=8000)
    confirm_card(dev)
    wait_screen(dev, "SK_ERROR", ms=8000)
    assert "Card is not set up" in dev.text()
    assert status(dev) == {"setup": 0, "pin": 0, "puk": 0, "secrets": 0}


def test_seedkeeper_setup_refuses_already_setup_card(dev):
    open_hub(dev)
    dev.tap("Set up card")
    wait_pin_prompt(dev, "New card PIN")
    enter_pin(dev, "2468")
    wait_pin_prompt(dev, "Confirm new PIN")
    enter_pin(dev, "2468")
    assert "No PIN recovery exists" in dev.text()
    dev.tap("Set up")
    wait_screen(dev, "SK_CARD_CONFIRM", ms=8000)
    confirm_card(dev)
    wait_screen(dev, "SK_ERROR", ms=8000)
    assert "already set up" in dev.text()
    assert "Card info" in dev.text()
    assert status(dev) == {"setup": 1, "pin": 5, "puk": 1, "secrets": 2}


def test_seedkeeper_change_pin_keeps_secrets(dev):
    assert status(dev) == {"setup": 1, "pin": 5, "puk": 1, "secrets": 2}
    open_hub(dev)
    dev.scroll_down()
    dev.tap("Change PIN")
    wait_pin_prompt(dev, "Current PIN")
    assert "Wrong current PIN burns one try" in dev.text()
    enter_pin(dev, "123456")
    wait_pin_prompt(dev, "New PIN")
    enter_pin(dev, "2468")
    wait_pin_prompt(dev, "Confirm new PIN")
    enter_pin(dev, "2468")
    wait_screen(dev, "SK_CARD_CONFIRM", ms=8000)
    confirm_card(dev)
    wait_screen(dev, "SK_TEXT", ms=8000)
    assert "PIN changed" in dev.text()
    assert status(dev) == {"setup": 1, "pin": 5, "puk": 1, "secrets": 2}

    dev.tap("Done")
    assert dev.screen == "SK_HUB"
    dev.tap("Card info")
    wait_pin_prompt(dev, "SeedKeeper PIN")
    enter_pin(dev, "123456")
    wait_screen(dev, "SK_ERROR", ms=8000)
    assert "PIN is incorrect, 4 tries left" in dev.text()
    assert status(dev) == {"setup": 1, "pin": 4, "puk": 1, "secrets": 2}
    dev.tap("Back")
    assert dev.screen == "SK_HUB"
    dev.tap("Card info")
    wait_pin_prompt(dev, "SeedKeeper PIN")
    enter_pin(dev, "2468")
    wait_screen(dev, "SK_TEXT", ms=8000)
    assert "Secrets 2" in dev.text()
    assert "PIN tries left 5" in dev.text() and "PUK tries left 1" in dev.text()


def test_seedkeeper_change_pin_wrong_current_burns_one(dev):
    open_hub(dev)
    dev.scroll_down()
    dev.tap("Change PIN")
    wait_pin_prompt(dev, "Current PIN")
    enter_pin(dev, "000000")
    wait_pin_prompt(dev, "New PIN")
    enter_pin(dev, "2468")
    wait_pin_prompt(dev, "Confirm new PIN")
    enter_pin(dev, "2468")
    wait_screen(dev, "SK_CARD_CONFIRM", ms=8000)
    confirm_card(dev)
    wait_screen(dev, "SK_ERROR", ms=8000)
    assert "PIN is incorrect, 4 tries left" in dev.text()
    assert "See SeedKeeper hub > Card info" in dev.text()
    assert status(dev) == {"setup": 1, "pin": 4, "puk": 1, "secrets": 2}


def test_seedkeeper_reset_cancel_and_resume(dev):
    start_reset(dev)
    enter_pin(dev, "000000")
    wait_pin_prompt(dev, "Reset PIN (4 left)")
    assert "4" in dev.text() and "Correct PIN" not in dev.text()
    assert status(dev) == {"setup": 1, "pin": 4, "puk": 1, "secrets": 2}

    dev.back()
    wait_screen(dev, "SK_TEXT")
    assert "Reset stopped" in dev.text()
    assert "4 tries left" in dev.text()
    assert status(dev) == {"setup": 1, "pin": 4, "puk": 1, "secrets": 2}

    # Resume: GET_STATUS re-derives the stage and tries without a new burn.
    dev.tap("Done")
    assert dev.screen == "SK_HUB"
    dev.scroll_down()
    dev.tap("Factory reset")
    dev.tap("Continue")
    dev.tap("Reset card")
    wait_pin_prompt(dev, "Reset PIN (4 left)")
    assert status(dev) == {"setup": 1, "pin": 4, "puk": 1, "secrets": 2}


def test_seedkeeper_reset_correct_pin_aborts(dev):
    start_reset(dev)
    enter_pin(dev, "000000")
    wait_pin_prompt(dev, "Reset PIN (4 left)")
    enter_pin(dev, "123456")
    wait_screen(dev, "SK_TEXT", ms=8000)
    assert "Reset aborted" in dev.text()
    assert "correct PIN" in dev.text()
    assert "secrets were kept" in dev.text()
    assert status(dev) == {"setup": 1, "pin": 5, "puk": 1, "secrets": 2}


def test_seedkeeper_reset_burn_wipe_and_setup_again(dev):
    start_reset(dev)
    for left in (4, 3, 2, 1):
        enter_pin(dev, "000000")
        wait_pin_prompt(dev, "Reset PIN (%d left)" % left)

    enter_pin(dev, "000000")
    dev.wait_for(lambda: dev.screen == "SK_PIN" and "Reset PUK (1 left)" in dev.text(),
                 ms=8000, what="the reset PUK prompt")
    assert "Enter a wrong PUK; correct PUK aborts." in dev.text()
    assert status(dev) == {"setup": 1, "pin": 0, "puk": 1, "secrets": 2}

    enter_pin(dev, "000000")
    wait_screen(dev, "SK_TEXT", ms=8000)
    assert "Card reset" in dev.text()
    assert "Set up card now" in dev.texts()
    assert status(dev) == {"setup": 0, "pin": 0, "puk": 0, "secrets": 0}

    dev.tap("Set up card now")
    wait_pin_prompt(dev, "New card PIN")
    enter_pin(dev, "2468")
    wait_pin_prompt(dev, "Confirm new PIN")
    enter_pin(dev, "2468")
    assert "No PIN recovery exists" in dev.text()
    dev.tap("Set up")
    wait_screen(dev, "SK_TEXT", ms=8000)
    assert "Card set up" in dev.text()
    assert status(dev) == {"setup": 1, "pin": 5, "puk": 1, "secrets": 0}

    dev.tap("Done")
    assert dev.screen == "SK_HUB"
    dev.tap("Card info")
    wait_pin_prompt(dev, "SeedKeeper PIN")
    enter_pin(dev, "2468")
    wait_screen(dev, "SK_TEXT", ms=8000)
    assert "Setup done" in dev.text() and "Secrets 0" in dev.text()


def test_seedkeeper_reset_resume_at_puk_stage(dev):
    start_reset(dev)
    for left in (4, 3, 2, 1):
        enter_pin(dev, "000000")
        wait_pin_prompt(dev, "Reset PIN (%d left)" % left)
    enter_pin(dev, "000000")
    dev.wait_for(lambda: dev.screen == "SK_PIN" and "Reset PUK (1 left)" in dev.text(),
                 ms=8000, what="the reset PUK prompt")
    dev.back()
    wait_screen(dev, "SK_TEXT")
    assert "Reset stopped" in dev.text() and "PUK" in dev.text()
    assert status(dev) == {"setup": 1, "pin": 0, "puk": 1, "secrets": 2}

    # Re-entering the flow derives the PUK stage directly from GET_STATUS.
    dev.tap("Done")
    assert dev.screen == "SK_HUB"
    dev.scroll_down()
    dev.tap("Factory reset")
    dev.tap("Continue")
    dev.tap("Reset card")
    dev.wait_for(lambda: dev.screen == "SK_PIN" and "Reset PUK (1 left)" in dev.text(),
                 ms=8000, what="the resumed reset PUK prompt")
    assert status(dev) == {"setup": 1, "pin": 0, "puk": 1, "secrets": 2}
