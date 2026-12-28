"""Nexus UI revisions: SeedKeeper flows over the simulator virtual card
(PIN 123456, preloaded 12- and 24-word seeds) and unified-sighash
review/signing."""
from flows import connect_wallet, fingerprint_on_screen, load_by_words, review_and_sign
from hostwallet import Seed, Wallet


PIN = "123456"
SIM_SEED_24 = ("grunt spoon bleak can blush warm farm fame country file argue melody "
               "future version donor best property labor style sign oppose mixture air weapon")


def pin(dev):
    if dev.has_key("123"):
        dev.key("123")
    for d in PIN:
        dev.key(d)
    dev.key("OK")


def wait_screen(dev, name, ms=3000):
    dev.wait_for(lambda: dev.screen == name, ms=ms, what="the %s screen" % name)


def confirm_card(dev):
    """First card login in a boot shows the live card identity before the PIN."""
    wait_screen(dev, "SK_CARD_CONFIRM")
    assert "Confirm this card before sending the PIN." in dev.text()
    assert "Card fingerprint:" in dev.text() and "Send PIN" in dev.texts()
    dev.tap("Send PIN")


def choose_card_secret(dev, label="Sim seed 12"):
    """After card login, the virtual card offers its two preloaded masterseeds."""
    wait_screen(dev, "SK_LOAD_LIST")
    assert "Choose secret" in dev.text()
    assert "Sim seed 12" in dev.texts() and "Sim seed 24" in dev.texts()
    dev.tap(label)


def test_seedkeeper_load_from_new_load_seed(dev):
    dev.tap("New / Load seed")
    assert dev.screen == "NEW_SEED"
    assert "SeedKeeper new" in dev.texts() and "SeedKeeper load" in dev.texts()
    dev.tap("SeedKeeper load")
    assert dev.screen == "SK_PIN" and "SeedKeeper PIN" in dev.text()
    pin(dev)
    confirm_card(dev)
    choose_card_secret(dev, "Sim seed 12")
    wait_screen(dev, "WALLET")
    assert fingerprint_on_screen(dev) == Seed("abandon " * 11 + "about").fingerprint
    # The hamburger menu is still reachable once a seed is loaded (Wallet).
    dev.cmd("tap 220 20")
    assert dev.screen == "HOME_MENU"
    assert "Power off" in dev.texts() and "SeedKeeper" in dev.texts()


def test_seedkeeper_loads_preloaded_24_word_seed(dev):
    """The virtual card also holds a 24-word seed selectable without typing."""
    dev.tap("New / Load seed")
    dev.tap("SeedKeeper load")
    pin(dev)
    confirm_card(dev)
    wait_screen(dev, "SK_LOAD_LIST")
    assert "Sim seed 12" in dev.texts() and "Sim seed 24" in dev.texts()
    assert "id 0001" in dev.text() and "id 0002" in dev.text()
    dev.tap("Sim seed 24")
    wait_screen(dev, "WALLET")
    assert fingerprint_on_screen(dev) == Seed(SIM_SEED_24).fingerprint


def test_seedkeeper_new_reviews_then_loads(dev):
    dev.tap("New / Load seed")
    dev.tap("SeedKeeper new")
    pin(dev)
    confirm_card(dev)
    wait_screen(dev, "BACKUP_WARNING")
    dev.tap("I understand")
    assert dev.screen == "BACKUP_WORDS"
    words = [t for t in dev.texts() if t.isdigit()]
    for _ in range(7):
        dev.scroll_down()
        dev.wait(500)
    dev.tap("Written down")
    assert "Seed ready" in dev.text()
    dev.tap("Use now")
    assert "Use without testing?" in dev.text()
    use = [w for w in dev.widgets() if w.kind == "label" and w.text == "Use now"][-1]
    dev._tap(use)
    assert dev.screen == "WALLET" and "SeedKeeper" not in dev.text()


def test_seedkeeper_pin_accepts_letters(dev):
    dev.tap("New / Load seed")
    dev.tap("SeedKeeper load")
    assert dev.screen == "SK_PIN" and "SeedKeeper PIN" in dev.text()
    dev.key("abc")
    for ch in "abcd":
        dev.key(ch)
    assert "****_" in dev.text()
    for _ in range(4):
        dev.key("Del")
    pin(dev)
    confirm_card(dev)
    choose_card_secret(dev, "Sim seed 12")
    wait_screen(dev, "WALLET")
    assert fingerprint_on_screen(dev) == Seed("abandon " * 11 + "about").fingerprint


def test_seedkeeper_pin_show_characters(dev):
    """SeedKeeper PIN starts hidden; the eye toggles show characters, and
    re-entering the PIN screen hides them again."""
    dev.tap("New / Load seed")
    dev.tap("SeedKeeper load")
    assert dev.screen == "SK_PIN" and "SeedKeeper PIN" in dev.text()
    dev.key("abc")
    for ch in "abcd":
        dev.key(ch)
    assert "****_" in dev.texts()
    dev.tap_icon("EYE_OFF")
    assert "abcd_" in dev.texts()
    dev.tap_icon("EYE")
    assert "****_" in dev.texts()
    dev.back()
    assert dev.screen == "NEW_SEED"
    dev.tap("SeedKeeper load")
    assert dev.screen == "SK_PIN"
    dev.key("abc")
    dev.key("a")
    assert "****_" not in dev.texts() and "*_" in dev.texts()


def test_seedkeeper_hub_identify_info_and_secrets(dev):
    dev.cmd("tap 220 20")
    dev.wait(150)
    dev.tap("SeedKeeper")
    assert dev.screen == "SK_HUB"
    dev.tap("Identify card")
    wait_screen(dev, "SK_TEXT")
    assert "Card fingerprint:" in dev.text() and "NEW CARD" in dev.text()
    dev.tap("Done")
    assert dev.screen == "SK_HUB"
    dev.tap("Card info")
    assert dev.screen == "SK_PIN"
    pin(dev)
    confirm_card(dev)
    wait_screen(dev, "SK_TEXT")
    assert "Protocol" in dev.text() and "Secrets 2" in dev.text()
    dev.tap("Done")
    assert dev.screen == "SK_HUB"
    dev.tap("Secrets")
    pin(dev)
    wait_screen(dev, "SK_SECRETS")
    assert "Sim seed 12" in dev.texts() and "Sim seed 24" in dev.texts()
    dev.tap("Sim seed 12")
    assert dev.screen == "SK_SECRET" and "Masterseed" in dev.text() and "0001" in dev.text()
    dev.tap("Delete secret")
    assert "Delete secret?" in dev.text()
    dev.tap("Delete")
    wait_screen(dev, "SK_TEXT")
    assert "was deleted" in dev.text()
    dev.tap("Done")
    assert dev.screen == "SK_HUB"


def test_seedkeeper_save_backup(dev):
    mnemonic = "crew marble private differ race truly blush basket crater affair prepare unique"
    load_by_words(dev, mnemonic)
    dev.tap("Wallet options")
    dev.scroll_down()
    dev.tap("Back up")
    assert "SeedKeeper" in dev.texts()
    dev.tap("SeedKeeper")
    assert dev.screen == "BACKUP_WARNING" and "this card" in dev.text()
    dev.tap("I understand")
    assert dev.screen == "SK_LABEL" and Seed(mnemonic).fingerprint + "_" in dev.text()
    dev.key("OK")                              # default seed fingerprint label
    assert dev.screen == "SK_PIN"
    pin(dev)
    confirm_card(dev)
    wait_screen(dev, "SK_TEXT")
    assert "Saved on the card as secret 0003" in dev.text()
    dev.tap("Done")
    assert dev.screen == "WALLET_OPTIONS"


def test_unified_sighash_review_and_sign(dev):
    mnemonic = "crew marble private differ race truly blush basket crater affair prepare unique"
    load_by_words(dev, mnemonic)
    fingerprint, path, key = connect_wallet(dev)
    assert (fingerprint, path) == (Seed(mnemonic).fingerprint, "84h/1h/0h")
    wallet = Wallet.singlesig(key)
    psbt = wallet.create_psbt([wallet.fund(0, 50_000)], [(wallet.address(4), 40_000)], fee=500, change_index=0)
    psbt.inputs[0].sighash_type = 0x21
    dev.tap("Scan QR")
    dev.scan(psbt.to_base64())
    assert dev.screen == "PSBT_OVERVIEW", dev.text()
    assert "UNIFIED|ALL" in dev.text()
    assert ("This transaction uses Unified SIGHASH (0x21) and is valid only on XBT "
            "(Bitcoin on Blake2b). Sign only if that is your intention.") in dev.text()
    top = [w for w in dev.widgets() if w.kind == "label" and w.y1 < 48]
    title = next(w for w in top if w.text == "Review")
    chip = next(w for w in top if w.text == "UNIFIED|ALL")
    assert title.x2 < chip.x1, (title, chip)   # the pill must not cover the title
    signed, (overview, pay, change, confirm) = review_and_sign(dev)
    assert "UNIFIED|ALL" in overview
    assert "This only signs. Your wallet sends it." in confirm
    assert "XBT" not in confirm and "UNIFIED (0x21)" not in confirm
    sig = next(iter(signed.inputs[0].partial_sigs.values()))
    assert sig[-1] == 0x21


def test_hamburger_settings_about_analyze(dev):
    dev.cmd("tap 220 20")
    assert dev.screen == "HOME_MENU"
    assert all(t in dev.texts() for t in ("Power off", "SeedKeeper", "Settings", "About"))
    dev.tap("Settings")
    assert dev.screen == "SETTINGS"
    assert "50%" in dev.texts() and "1 min" in dev.texts() and "5 min" in dev.texts()
    dev.tap("Screen brightness")
    assert dev.screen == "SETTINGS_BRIGHTNESS" and "50%" in dev.texts()
    dev.back()
    assert dev.screen == "SETTINGS"
    dev.tap("Screensaver")
    assert dev.screen == "SETTINGS_SCREENSAVER"
    dev.tap("2 min")
    assert dev.screen == "SETTINGS" and "2 min" in dev.texts()
    dev.tap("Session timeout")
    assert dev.screen == "SETTINGS_SESSION" and "2 min" not in dev.texts()
    dev.tap("5 min")
    assert dev.screen == "SETTINGS" and "5 min" in dev.texts()
    dev.back()
    assert dev.screen == "HOME_MENU"
    dev.tap("About")
    assert dev.screen == "ABOUT" and "Version" in dev.text()
    assert "Linux 7.3 LTS" not in dev.text()   # kernel info is only the uname below
    dev.wait_for(lambda: "Measurement incomplete" in dev.text() or "Device fingerprint" in dev.text(),
                 ms=3000, what="analyze results")
    assert "Kern files" not in dev.text()
    assert "Boot reason" not in dev.text() and "BCB request" not in dev.text() and "Boot hint" not in dev.text()
    assert "Bootloader (aboot)" not in dev.text()   # only Device + Recovery rows are shown
    dev.back()
    assert dev.screen == "HOME_MENU"


def test_session_timeout_auto_poweroff(dev):
    dev.cmd("tap 220 20")
    dev.tap("Settings")
    dev.tap("Session timeout")
    dev.tap("2 min")
    assert dev.screen == "SETTINGS"
    try:
        dev.wait(121000)   # fake clock: 121 s > 2 min session timeout
    except RuntimeError as e:
        assert "simulator died" in str(e)
    else:
        raise AssertionError("auto power-off did not fire at the session timeout")
