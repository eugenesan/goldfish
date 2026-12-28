"""Nothing of a seed stays in memory once it's gone from the screen: after
Forget, or after leaving the flow that showed it (security review #127,
finding 2).

Unlike the other tests this one reaches into the firmware: it reads the
simulator's memory through /proc (the test is its parent process), at the
addresses `nm` gives for the buffers that held a copy. Public test seeds
only. Never real funds.
"""
import subprocess

import pytest

from device import BINARY, FIRMWARE
from flows import load_by_qr

MNEMONIC = "crew marble private differ race truly blush basket crater affair prepare unique"
DEMO_PAGE = FIRMWARE / "sim" / "samples" / "handwritten_page_demo.png"
DEMO_WORDS = "happy gold fish swim round glass tank sign forget hello again satoshi".split()


def _symbols():
    out = subprocess.run(["nm", "-S", "-C", str(BINARY)], capture_output=True, text=True, check=True).stdout
    syms = {}
    for line in out.splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4:
            syms[parts[3]] = (int(parts[0], 16), int(parts[1], 16))
    return syms


def memory(dev, match):
    """The bytes of the one static whose (demangled) name `match` accepts."""
    found = [v for name, v in _symbols().items() if match(name)]
    assert len(found) == 1, found
    offset, size = found[0]
    with open(BINARY, "rb") as f:
        pie = f.read(18)[16] == 3   # ELF type DYN: nm's addresses are relative to where it's loaded
    base = 0
    if pie:
        binary = str(BINARY.resolve())
        with open("/proc/%d/maps" % dev.proc.pid) as maps:
            base = next(int(l.split("-")[0], 16) for l in maps if l.split()[-1] == binary)
    try:
        with open("/proc/%d/mem" % dev.proc.pid, "rb") as mem:
            mem.seek(base + offset)
            return mem.read(size)
    except PermissionError:   # kernel.yama.ptrace_scope 2 or 3: no reading even a child's memory
        pytest.skip("can't read the simulator's memory (ptrace_scope)")


def lvgl_pool(dev):
    return memory(dev, lambda n: n.startswith("work_mem_int"))


def quirc_code(dev):
    return memory(dev, lambda n: n.startswith("qrscan_frame(") and n.endswith("::code"))


def forget(dev):
    dev.tap("Wallet options")
    dev.scroll_down()
    dev.wait(100)
    dev.scroll_down()
    dev.tap("Forget seed")
    dev.tap("Forget")
    assert dev.screen == "HOME"


def read_demo_page(dev):
    dev.tap("Scan")
    dev.show_page(DEMO_PAGE)
    dev.wait(300)
    dev.shutter()
    dev.wait_for(lambda: dev.screen == "PAGE_FOUND", ms=8000, what="the words to be found")
    dev.wait(200)   # past the fade-in
    dev.tap("Read")
    dev.wait_for(lambda: dev.screen == "PAGE_REVIEW", ms=20000, what="the words to be read")
    dev.wait(200)
    # The list shows the words, so LVGL holds copies now: this test can see them.
    pool = lvgl_pool(dev)
    assert all(w.encode() in pool for w in DEMO_WORDS)


def words_in(pool):
    # The app's own copy holds some of the demo words ("goldfish", "Forget
    # seed", "Ready to sign"): those can't show a leak, the other eight can.
    return [w for w in DEMO_WORDS if w not in ("gold", "fish", "sign", "forget") and w.encode() in pool]


def test_seedqr_squares_go_with_forget(dev):
    load_by_qr(dev, MNEMONIC)
    forget(dev)
    assert not any(quirc_code(dev))


def test_written_words_go_when_the_seed_loads(dev):
    read_demo_page(dev)
    dev.tap("Matches my backup")
    dev.wait_for(lambda: dev.screen == "WALLET", what="the seed to load")
    dev.wait(300)   # past the fade-in: the list's screen is deleted
    assert words_in(lvgl_pool(dev)) == []
    forget(dev)
    dev.wait(300)
    assert words_in(lvgl_pool(dev)) == []


def test_written_words_go_when_the_list_is_left(dev):
    """Back from the list returns to a fresh scanner (the words stay in
    buffers the app wipes), then Home."""
    read_demo_page(dev)
    dev.back()
    dev.tap("Discard")
    dev.wait(300)
    assert dev.screen == "SCAN_SEED", dev.text()
    assert words_in(lvgl_pool(dev)) == []
    while dev.screen != "HOME":
        dev.back()
    dev.wait(300)
    assert words_in(lvgl_pool(dev)) == []
