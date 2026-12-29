"""Back up: the ways to copy a seed off the signer, from Wallet options for
the loaded seed. Words is the list a new seed shows; SeedQR is the card flow
with its optional check; Word numbers is each word's place in the BIP-39
list. Seed ready, for a seed just made, only says where the menu is.

All seeds here are public test seeds. Never real funds.
"""
from embit import bip39

from flows import fingerprint_on_screen, load_by_words
from hostwallet import Seed, seedqr

MNEMONIC = "crew marble private differ race truly blush basket crater affair prepare unique"
STRANGER = Seed("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")


def numbers(words):
    """What Word numbers shows: counted from 1, four digits."""
    return ["%04d" % (bip39.WORDLIST.index(w) + 1) for w in words]


def shown_numbers(dev):
    return [t for t in dev.texts() if len(t) == 4 and t.isdigit()]


def new_seed_ready(dev):
    """A new seed from dice, written down, on Seed ready. Returns its words."""
    dev.tap("New / Load seed")
    dev.tap("Dice rolls")
    for roll in "63124551326645213355162443316625514432216653411526":
        dev.tap_icon("DICE_" + roll)
    dev.tap("I understand")
    texts = dev.texts()
    words = [texts[i + 1] for i, t in enumerate(texts) if t.isdigit()]
    for _ in range(3):
        dev.scroll_down()
        dev.wait(500)
    dev.tap("Written down")
    assert "Seed ready" in dev.text() and len(words) == 12
    return words


def test_seedqr_card_is_copied_and_checked(dev):
    """Back up, SeedQR: the SeedQR on the signer's screen, copied square by
    square onto a card, passes the card check. A wrong card doesn't."""
    load_by_words(dev, MNEMONIC)
    dev.tap("Wallet options")
    dev.scroll_down()
    dev.tap("Back up")
    assert dev.screen == "BACKUP_OPTIONS"
    dev.tap("SeedQR")
    dev.tap("I understand")
    card = dev.read_qr(raw=True)               # what ends up on the card
    assert card == seedqr(MNEMONIC, compact=True)
    dev.tap("Start copying")
    parts = 0
    while "Check card" not in dev.texts():
        dev.tap("Next")
        parts += 1
    assert "Part 16 of 16" in dev.text() and parts == 15   # 21x21 in 5x5 parts
    dev.tap("Check card")
    assert dev.screen == "BACKUP_SCAN", dev.text()
    dev.scan(seedqr(STRANGER.mnemonic, compact=True))
    assert dev.screen == "BACKUP_SCAN" and "Backup checked" not in dev.text()
    dev.scan(card)
    assert "Backup checked" in dev.text()
    assert fingerprint_on_screen(dev) == Seed(MNEMONIC).fingerprint


def test_backup_as_words(dev):
    """Back up, Words: the loaded seed's words in order, after the offline
    warning; Cancel there goes to the Back up menu, and "Written down" to
    Wallet options."""
    load_by_words(dev, MNEMONIC)
    dev.tap("Wallet options")
    dev.scroll_down()
    dev.tap("Back up")
    assert dev.texts().index("Words") < dev.texts().index("SeedQR")   # first in the menu
    dev.tap("Words")
    assert dev.screen == "BACKUP_WARNING" and "these words" in dev.text()
    dev.tap("Cancel")
    assert dev.screen == "BACKUP_OPTIONS"
    dev.tap("Words")
    dev.tap("I understand")
    assert dev.screen == "BACKUP_WORDS"
    texts = dev.texts()
    for _ in range(3):
        dev.scroll_down()
        dev.wait(500)
        texts += dev.texts()
    shown = [w for w in dict.fromkeys(texts) if w in MNEMONIC.split()]
    assert shown == MNEMONIC.split(), dev.text()
    dev.tap("Written down")
    assert dev.screen == "WALLET_OPTIONS"


def test_backup_as_word_numbers(dev):
    """Back up, Word numbers: each word's place in the BIP-39 word list counted
    from 1, four digits, in the seed's order, after the offline warning.
    Cancel on the warning and Back go to the Back up menu."""
    load_by_words(dev, MNEMONIC)
    dev.tap("Wallet options")
    dev.scroll_down()
    dev.tap("Back up")
    dev.tap("Word numbers")
    assert dev.screen == "BACKUP_WARNING" and "these numbers" in dev.text()
    dev.tap("Cancel")
    assert dev.screen == "BACKUP_OPTIONS"
    dev.tap("Word numbers")
    dev.tap("I understand")
    assert dev.screen == "BACKUP_NUMBERS"
    want = numbers(MNEMONIC.split())
    assert 1 <= min(map(int, want)) and max(map(int, want)) <= 2048
    assert shown_numbers(dev) == want, dev.text()
    words = [t for t in dev.texts() if t in MNEMONIC.split()]
    assert words == MNEMONIC.split()             # beside each number, to check against
    dev.back()
    assert dev.screen == "BACKUP_OPTIONS"
    dev.tap("Word numbers")
    dev.tap("I understand")
    dev.tap("Done")
    assert dev.screen == "WALLET_OPTIONS"


def test_seed_ready_points_to_options_for_other_backups(dev):
    """Seed ready has no way into the Back up menu: it says where the other
    ways are, and they are there once the seed is loaded."""
    words = new_seed_ready(dev)
    assert "More ways to back up" not in dev.texts()
    assert "Other backup options are available after loading" in dev.text()
    dev.tap("Use now")
    use = [w for w in dev.widgets() if w.kind == "label" and w.text == "Use now"][-1]   # the question's own, on top
    dev._tap(use)
    dev.tap("Wallet options")
    dev.tap("Back up")
    dev.tap("Word numbers")
    dev.tap("I understand")
    assert shown_numbers(dev) == numbers(words), dev.text()


def test_backup_as_hole_punch(dev):
    """Back up, Hole punch: after the offline warning, what it takes and how it
    works, then every washer's front (the word, its number digit by digit, and
    each digit again in its quarter) and back (the word's place). The dots
    themselves are test_washer's."""
    load_by_words(dev, MNEMONIC)
    dev.tap("Wallet options")
    dev.scroll_down()
    dev.tap("Back up")
    dev.tap("Hole punch")
    assert dev.screen == "BACKUP_WARNING" and "these dots" in dev.text()
    dev.tap("Cancel")
    assert dev.screen == "BACKUP_OPTIONS"
    dev.tap("Hole punch")
    dev.tap("I understand")
    assert dev.screen == "BACKUP_PUNCH_INTRO"
    for title, button in [("You need", "Next"), ("Word numbers", "Next"), ("How it works", "Next"), ("Start at the top", "Next"), ("The back", "Start")]:
        assert title in dev.texts(), dev.text()
        if title == "You need":
            assert "12 steel washers" in dev.texts()
        if title == "Word numbers":
            assert "BIP-39 word list" in dev.text()
        if title == "Start at the top":
            assert "No other dot near the edge" in dev.text()
        for word in MNEMONIC.split():
            assert word not in dev.texts()            # the example is never the seed
        dev.tap(button)
    words = MNEMONIC.split()
    for i, (word, number) in enumerate(zip(words, numbers(words)), 1):
        assert dev.screen == "BACKUP_PUNCH" and f"Washer {i} of 12" in dev.texts(), dev.text()
        assert f"{i}. {word}" in dev.texts()
        digits = [t for t in dev.texts() if len(t) == 1 and t.isdigit()]
        assert sorted(digits) == sorted(number * 2), dev.text()   # beside the word, and one in each quarter
        assert "first" in dev.texts()
        dev.tap("Back side")
        assert f"Back: word {i}, {i} dot{'s' if i > 1 else ''}" in dev.texts(), dev.text()
        assert word not in dev.text()
        dev.tap("Done" if i == 12 else "Next washer")
    assert dev.screen == "WALLET_OPTIONS"


def test_hole_punch_back_leaves_to_the_menu(dev):
    """Back on a washer goes to the Back up menu; starting again starts at the first page."""
    load_by_words(dev, MNEMONIC)
    dev.tap("Wallet options")
    dev.scroll_down()
    dev.tap("Back up")
    dev.tap("Hole punch")
    dev.tap("I understand")
    for button in ["Next", "Next", "Next", "Next", "Start", "Back side", "Next washer"]:
        dev.tap(button)
    assert "Washer 2 of 12" in dev.texts()
    dev.back()                                  # it would start at washer 1 again: asks
    assert "Stop punching?" in dev.text() and dev.screen == "BACKUP_PUNCH"
    dev.tap("Cancel")
    assert "Washer 2 of 12" in dev.texts()
    dev.back()
    dev.tap("Stop")
    assert dev.screen == "BACKUP_OPTIONS"
    dev.tap("Hole punch")
    dev.tap("I understand")
    assert "You need" in dev.texts()
    for button in ["Next", "Next", "Next", "Next", "Start"]:
        dev.tap(button)
    assert "Washer 1 of 12" in dev.texts()
    dev.back()                                  # nothing punched yet, nothing to ask
    assert dev.screen == "BACKUP_OPTIONS"


def test_seedqr_back_asks_past_the_first_part(dev):
    """Back on a part leaves the copying for the whole QR, and Start copying
    begins at part 1: past the first part it asks."""
    load_by_words(dev, MNEMONIC)
    dev.tap("Wallet options")
    dev.scroll_down()
    dev.tap("Back up")
    dev.tap("SeedQR")
    dev.tap("I understand")
    dev.tap("Start copying")
    assert "Part 1 of 16" in dev.text()
    dev.back()                                  # nothing copied yet, nothing to ask
    assert dev.screen == "BACKUP_QR"
    dev.tap("Start copying")
    dev.tap("Next")
    dev.tap("Next")
    assert "Part 3 of 16" in dev.text()
    dev.back()                                  # the top bar's (the bottom arrow is one part back)
    assert "Stop copying?" in dev.text() and dev.screen == "BACKUP_BLOCK"
    dev.tap("Cancel")
    assert "Part 3 of 16" in dev.text()
    dev.back()
    dev.tap("Stop")
    assert dev.screen == "BACKUP_QR"
    dev.tap("Start copying")
    assert "Part 1 of 16" in dev.text()


def test_discarding_a_new_seed_asks(dev):
    """Discard on a new seed's warning wipes the seed, rolls and all: it asks."""
    dev.tap("New / Load seed")
    dev.tap("Dice rolls")
    for roll in "63124551326645213355162443316625514432216653411526":
        dev.tap_icon("DICE_" + roll)
    assert dev.screen == "BACKUP_WARNING"
    dev.tap("Discard")
    assert "Discard this seed?" in dev.text() and dev.screen == "BACKUP_WARNING"
    dev.tap("Cancel")
    dev.tap("I understand")
    assert dev.screen == "BACKUP_WORDS"
    dev.back()
    dev.tap("Discard")
    yes = [w for w in dev.widgets() if w.kind == "label" and w.text == "Discard"][-1]   # the question's own, on top
    dev.cmd("tap %d %d" % ((yes.x1 + yes.x2) // 2, (yes.y1 + yes.y2) // 2))
    assert dev.screen == "NEW_SEED"


def disk_from_options(dev):
    dev.scroll_down()
    dev.wait(100)
    dev.tap("Disk")


def open_disk(dev):
    """Back up, Disk: the Back up menu scrolls on the 240x320 sim to reach Disk."""
    dev.tap("Wallet options")
    dev.scroll_down()
    dev.tap("Back up")
    disk_from_options(dev)


def disk_layout(dev, compact=False):
    """The cells on each physical row of the list, in order. Each word cell is
    one label "NN word" (or "N word" with Pad 0 off); Standard keeps the
    numbered text, Compact returns just the 4-letter word."""
    import re
    rows = []
    for t in dev.texts():
        if t.startswith("Side ") and "Row " in t:
            rows.append([])
        elif rows and re.fullmatch(r"\d{1,2} [a-z]+", t):
            num, word = t.split(" ", 1)
            rows[-1].append(word if compact else t)
    return rows


def disk_rows(dev, compact=False):
    """The physical rows as layout strings."""
    return [" ".join(cells) for cells in disk_layout(dev, compact)]


def open_disk_menu(dev):
    dev.cmd("tap %d 26" % (dev.screenshot().size[0] - 22))


def tap_menu(dev, text, row=None):
    hits = [w for w in dev.widgets() if w.kind == "label" and w.text == text and w.on]
    if row is not None:
        rw = next(w for w in dev.widgets() if w.kind == "label" and w.text == row and w.on)
        ry = (rw.y1 + rw.y2) // 2
        hits = [w for w in hits if abs((w.y1 + w.y2) // 2 - ry) < 8]
    dev._tap(hits[-1])   # the popup is on the top layer, after the screen


def disk_mode(dev, name):
    open_disk_menu(dev)
    tap_menu(dev, name, "Layout")
    assert dev.screen == "BACKUP_DISK"


def has_row(dev, side, row, chars):
    texts = dev.texts()
    for i, t in enumerate(texts):
        if (t.startswith("Side ") and ("Side " + side) in t and ("Row " + row) in t
                and i + 1 < len(texts) and texts[i + 1] == chars + "/60"):
            return True
    return False


def test_backup_as_disk_standard_and_compact(dev):
    """Back up, Disk: offline warning, then the unified single-column layout
    with numbered full words (Standard) and first four letters with gray
    numbers (Compact), with per-row Side · Row and chars headers."""
    load_by_words(dev, MNEMONIC)
    open_disk(dev)
    assert dev.screen == "BACKUP_WARNING" and "this disk" in dev.text()
    dev.tap("Cancel")
    assert dev.screen == "BACKUP_OPTIONS"
    disk_from_options(dev)
    dev.tap("I understand")
    assert dev.screen == "BACKUP_DISK"
    assert has_row(dev, "1/1", "1/2", "55")
    assert has_row(dev, "1/1", "2/2", "59")
    rows = disk_rows(dev)
    assert rows == ["01 crew 02 marble 03 private 04 differ 05 race 06 truly",
                    "07 blush 08 basket 09 crater 10 affair 11 prepare 12 unique"], rows
    # Standard is one full-width mono word per line (no ellipsis).
    ws = {w.text: w for w in dev.widgets() if w.kind == "label" and w.text in ("01 crew", "02 marble")}
    assert ws["01 crew"].y1 < ws["02 marble"].y1
    assert ws["01 crew"].x1 == ws["02 marble"].x1
    # Standard and compact both live in the three-dot menu now.
    assert "Standard" not in dev.texts() or not any(w.text == "Standard" and w.kind == "label" and w.on
                                                    for w in dev.widgets())
    disk_mode(dev, "Compact")
    assert has_row(dev, "1/1", "1/2", "29")
    assert has_row(dev, "1/1", "2/2", "29")
    rows = disk_rows(dev, compact=True)
    assert rows == ["crew marb priv diff race trul", "blus bask crat affa prep uniq"], rows
    ws = {w.text: w for w in dev.widgets() if w.kind == "label" and w.text in ("01 crew", "02 marb")}
    assert ws["01 crew"].y1 < ws["02 marb"].y1
    assert ws["01 crew"].x1 == ws["02 marb"].x1
    # The rendered cell has a visible space between the gray number and word.
    img = dev.screenshot("disk_compact_gap.ppm").convert("RGB")
    w = ws["01 crew"]
    cols = [x for x in range(w.x1, w.x2 + 1)
            if any(min(img.getpixel((x, y))) < 200 for y in range(w.y1, w.y2 + 1))]
    runs = []
    for x in cols:
        if runs and x <= runs[-1][1] + 1:
            runs[-1] = (runs[-1][0], x)
        else:
            runs.append((x, x))
    assert any(b[0] - a[1] - 1 >= 6 for a, b in zip(runs, runs[1:])), runs
    dev.tap("Done")
    assert dev.screen == "WALLET_OPTIONS"

def test_disk_24_words_standard_two_sides_compact_one_side(dev):
    """A 24-word seed with room for the spaces: standard spans two sides
    (6 words per row), all shown in one scrollable list with no Next side
    button; compact puts all 24 words on one side, split 12+12 across rows,
    in the same single-column display."""
    mnemonic = ("grunt spoon bleak can blush warm farm fame country file argue melody "
                "future version donor best property labor style sign oppose mixture air weapon")
    assert bip39.mnemonic_is_valid(mnemonic)
    load_by_words(dev, mnemonic)
    open_disk(dev)
    dev.tap("I understand")
    assert dev.screen == "BACKUP_DISK"
    texts = dev.texts()
    assert any(t.startswith("Side 1/2") for t in texts), texts
    assert any(t.startswith("Side 2/2") for t in texts), texts
    assert not any(t.startswith("Side 3/") for t in texts), texts
    assert "Next side" not in texts
    rows = disk_layout(dev)
    assert [len(r) for r in rows] == [6, 6, 6, 6], rows
    cells = [c for row in rows for c in row]
    assert len(cells) == 24 and cells[0] == "01 grunt" and cells[11] == "12 melody"
    assert cells[12] == "13 future" and cells[-1] == "24 weapon", cells
    disk_mode(dev, "Compact")
    assert has_row(dev, "1/1", "1/2", "59")
    assert has_row(dev, "1/1", "2/2", "59")
    rows = disk_rows(dev, compact=True)
    assert len(rows) == 2, rows
    assert rows[0] == "grun spoo blea can blus warm farm fame coun file argu melo"
    assert rows[1] == "futu vers dono best prop labo styl sign oppo mixt air weap"
    dev.tap("Done")
    assert dev.screen == "WALLET_OPTIONS"


def test_disk_auto_disables_pad0_to_fit_two_sides(dev):
    """A 24-word seed that needs five rows with Pad 0 on (three sides) fits
    two sides once Pad 0 is automatically turned off (four rows, 225 chars)."""
    mnemonic = ("maple snake surround innocent decorate tank beyond fashion act guitar "
                "diet phone sweet parrot exhibit upper march head prevent track slight "
                "cluster problem garage")
    assert bip39.mnemonic_is_valid(mnemonic)
    load_by_words(dev, mnemonic)
    open_disk(dev)
    dev.tap("I understand")
    assert dev.screen == "BACKUP_DISK"
    texts = dev.texts()
    assert any(t.startswith("Side 1/2") for t in texts), texts
    assert any(t.startswith("Side 2/2") for t in texts), texts
    assert not any(t.startswith("Side 3/") for t in texts), texts
    headers = [t for t in texts if t.startswith("Side ") and "Row " in t]
    chars = [t for t in texts if t.endswith("/60")]
    assert list(zip(headers, chars)) == [
        ("Side 1/2  ·  Row 1/2", "55/60"), ("Side 1/2  ·  Row 2/2", "60/60"),
        ("Side 2/2  ·  Row 1/2", "57/60"), ("Side 2/2  ·  Row 2/2", "50/60")], (headers, chars)
    cells = [c for row in disk_layout(dev) for c in row]
    assert cells[0] == "1 maple" and cells[-1] == "24 garage", cells


def test_disk_warns_third_side_in_red(dev):
    """The worst-case valid seed (24 eight-letter words, 287 chars with Pad 0
    on / 278 with it off) cannot fit 240 chars, so Pad 0 is disabled and the
    third side is drawn in red as a warning."""
    mnemonic = ("acoustic announce artefact attitude bachelor broccoli business category "
                "champion cinnamon congress consider convince cupboard daughter december "
                "decorate decrease describe dinosaur disagree discover disorder exchange")
    assert bip39.mnemonic_is_valid(mnemonic)
    assert len(mnemonic.replace(" ", "")) == 192
    load_by_words(dev, mnemonic)
    open_disk(dev)
    dev.tap("I understand")
    assert dev.screen == "BACKUP_DISK"
    texts = dev.texts()
    assert any(t.startswith("Side 1/3") for t in texts), texts
    assert any(t.startswith("Side 2/3") for t in texts), texts
    assert any(t.startswith("Side 3/3") for t in texts), texts
    assert [t for t in texts if t.endswith("/60")] == [
        "43/60", "43/60", "46/60", "47/60", "47/60", "47/60"], texts
    cells = [c for row in disk_layout(dev) for c in row]
    assert cells[0] == "1 acoustic" and cells[-1] == "24 exchange", cells
    for _ in range(8):
        dev.scroll_down()
        dev.wait(150)
    img = dev.screenshot("disk_third_side_red.ppm").convert("RGB")
    red = sum(count for count, (r, g, b) in img.getcolors(maxcolors=1 << 20) if r > 150 and g < 80 and b < 80)
    assert red > 1000, red
    dev.tap("Done")
    assert dev.screen == "WALLET_OPTIONS"

def test_disk_menu_rows_and_pad_zero(dev):
    """Disk's three-dot menu chooses Layout Standard/Compact, 1/2 rows and
    Pad 0 Yes/No. Changing them recomputes sides, splitting words evenly; all
    sides are in one scrollable list. Compact splits its words across both
    rows when rows=2 and uses the same single-column display as Standard."""
    load_by_words(dev, MNEMONIC)
    open_disk(dev)
    dev.tap("I understand")
    assert dev.screen == "BACKUP_DISK"
    open_disk_menu(dev)
    texts = dev.texts()
    assert "Layout" in texts and "Rows" in texts and "Pad 0" in texts and "Spread" in texts
    assert "Characters" not in texts
    tap_menu(dev, "1", "Rows")
    texts = dev.texts()
    assert any(t.startswith("Side 1/2") and "Row 1/1" in t for t in texts) and "55/60" in texts, texts
    assert any(t.startswith("Side 2/2") and "Row 1/1" in t for t in texts) and "59/60" in texts, texts
    assert "Next side" not in texts
    cells = [c for row in disk_layout(dev) for c in row]
    assert len(cells) == 12 and cells[0] == "01 crew" and cells[6] == "07 blush" and cells[-1] == "12 unique", cells
    w0 = next(w for w in dev.widgets() if w.kind == "label" and w.text == "01 crew")
    before = dev.screenshot("disk_pad_on.ppm").convert("RGB")
    open_disk_menu(dev)
    tap_menu(dev, "No", "Pad 0")
    assert dev.screen == "BACKUP_DISK"
    texts = dev.texts()
    assert any(t.startswith("Side 1/2") and "Row 1/1" in t for t in texts) and "49/60" in texts, texts
    assert any(t.startswith("Side 2/2") and "Row 1/1" in t for t in texts) and "56/60" in texts, texts
    cells = [c for row in disk_layout(dev) for c in row]
    assert len(cells) == 12 and cells[0] == "1 crew" and cells[6] == "7 blush" and cells[-1] == "12 unique", cells
    w1 = next(w for w in dev.widgets() if w.kind == "label" and w.text == "1 crew")
    assert w1.x1 == w0.x1 and w1.y1 == w0.y1
    after = dev.screenshot("disk_pad_off.ppm").convert("RGB")
    # Right of the fixed number column, the words are pixel-identical.
    word_box = (w0.x1 + 30, w0.y1, w0.x2, w0.y2)
    assert before.crop(word_box).tobytes() == after.crop(word_box).tobytes()
    disk_mode(dev, "Compact")
    texts = dev.texts()
    assert any(t.startswith("Side 1/1") and "Row 1/1" in t for t in texts) and "59/60" in texts, texts
    rows = disk_rows(dev, compact=True)
    assert rows == ["crew marb priv diff race trul blus bask crat affa prep uniq"], rows
    assert "1 crew" in texts and "12 uniq" in texts   # Pad 0 off also formats the gray compact numbers
    open_disk_menu(dev)
    tap_menu(dev, "2", "Rows")
    assert dev.screen == "BACKUP_DISK"
    rows = disk_rows(dev, compact=True)
    assert rows == ["crew marb priv diff race trul", "blus bask crat affa prep uniq"], rows
    assert "1 crew" in dev.texts() and "12 uniq" in dev.texts()
    assert any(t.startswith("Side 1/1") and "Row 1/2" in t for t in dev.texts())
    assert any(t.startswith("Side 1/1") and "Row 2/2" in t for t in dev.texts())
    dev.tap("Done")
    assert dev.screen == "WALLET_OPTIONS"


def test_disk_spread_yes_no_controls_row_distribution(dev):
    """Spread Yes splits the words evenly across the rows (6+6); Spread No
    packs rows to capacity (8+4 for these short words)."""
    mnemonic = " ".join(["act"] * 11 + ["box"])
    assert bip39.mnemonic_is_valid(mnemonic)
    load_by_words(dev, mnemonic)
    open_disk(dev)
    dev.tap("I understand")
    assert dev.screen == "BACKUP_DISK"
    assert any(t.startswith("Side 1/1") and "Row 1/2" in t for t in dev.texts())
    assert [len(r) for r in disk_layout(dev)] == [6, 6], disk_layout(dev)
    assert dev.texts().count("41/60") == 2, dev.texts()
    open_disk_menu(dev)
    tap_menu(dev, "No", "Spread")
    assert dev.screen == "BACKUP_DISK"
    rows = disk_layout(dev)
    assert [len(r) for r in rows] == [8, 4], rows
    assert any(t.startswith("Side 1/1") and "Row 1/2" in t for t in dev.texts())
    assert any(t.startswith("Side 1/1") and "Row 2/2" in t for t in dev.texts())
    assert "55/60" in dev.texts() and "27/60" in dev.texts(), dev.texts()
    # Compact still counts fixed-width 4-character cells (3-letter words
    # padded), so twelve short words fill 12*4 + 11 spaces = 59 characters.
    disk_mode(dev, "Compact")
    assert has_row(dev, "1/1", "1/1", "59"), dev.texts()
    dev.tap("Done")
    assert dev.screen == "WALLET_OPTIONS"

def test_disk_tap_marks_written_and_menu_order(dev):
    """Back up lists Disk above SeedKeeper. Tapping a word in Disk turns it
    into a green pill, and tapping again clears it."""
    load_by_words(dev, MNEMONIC)
    dev.tap("Wallet options")
    dev.scroll_down()
    dev.tap("Back up")
    texts = dev.texts()
    assert texts.index("Disk") < texts.index("SeedKeeper"), texts
    dev.tap("Disk")
    dev.tap("I understand")
    assert dev.screen == "BACKUP_DISK"
    dev.wait(200)
    before = dev.screenshot("disk_a.ppm").tobytes()
    dev.tap("crew")
    dev.wait(200)
    marked = dev.screenshot("disk_b.ppm").tobytes()
    assert marked != before
    dev.tap("crew")
    dev.wait(200)
    cleared = dev.screenshot("disk_c.ppm").tobytes()
    assert cleared == before
