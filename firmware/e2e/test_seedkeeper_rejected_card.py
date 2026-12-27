"""A card the user did not accept must never receive the PIN."""
from test_nexus_features import choose_card_secret, confirm_card, pin, wait_screen
from test_seedkeeper_security import open_seedkeeper_hub, stats


def start_load(dev):
    dev.tap("New / Load seed")
    dev.tap("SeedKeeper load")
    pin(dev)


def test_cancelled_card_is_asked_again(dev):
    dev.cmd("mock_swap 1")
    start_load(dev)
    wait_screen(dev, "SK_CARD_CONFIRM")
    dev.tap("Cancel")
    dev.tap("SeedKeeper load")
    pin(dev)
    wait_screen(dev, "SK_CARD_CONFIRM", ms=8000)
    assert stats(dev)[1]["pin"] == 0


def test_hub_identify_is_not_acceptance(dev):
    dev.cmd("mock_swap 1")
    open_seedkeeper_hub(dev)
    dev.tap("Identify card")
    wait_screen(dev, "SK_TEXT")
    dev.tap("Done")
    dev.tap("Card info")
    pin(dev)
    wait_screen(dev, "SK_CARD_CONFIRM", ms=8000)
    assert stats(dev)[1]["pin"] == 0


def test_other_card_after_acceptance_is_asked_again(dev):
    """Accepted card B, then card A: refused, then offered for checking."""
    dev.cmd("mock_swap 1")
    start_load(dev)
    confirm_card(dev)
    choose_card_secret(dev, "Sim seed 12")
    wait_screen(dev, "WALLET", ms=8000)
    dev.cmd("tap 220 20")
    dev.tap("SeedKeeper")
    dev.cmd("mock_swap 0")
    dev.tap("Card info")
    pin(dev)
    wait_screen(dev, "SK_ERROR", ms=8000)
    assert "Different card" in dev.text()
    dev.tap("Back")
    dev.tap("Card info")
    pin(dev)
    wait_screen(dev, "SK_CARD_CONFIRM", ms=8000)
    assert stats(dev)[0]["pin"] == 0
