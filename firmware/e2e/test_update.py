"""Home hamburger menu and PowerOff (Nexus UI revisions): PowerOff page,
Cancel, long press opens PowerOff from anywhere, short press fast-forwards
the screensaver idle counter to 0 (no lock/wipe).  The historic simulator
UPDATE screen is not on the Home top-right anymore."""
import pytest


def open_menu(dev):
    dev.cmd("tap 220 20")                      # top-right hamburger button
    dev.wait(150)
    assert dev.screen == "HOME_MENU", dev.screen


def test_home_menu_power_off_and_cancel(dev):
    assert dev.screen == "HOME"
    open_menu(dev)
    assert "Power off" in dev.text() and "SeedKeeper" in dev.text()
    dev.tap("Power off")
    assert dev.screen == "POWER_OFF" and "Power off?" in dev.text()
    dev.tap("Cancel")
    assert dev.screen == "HOME_MENU"


def test_power_off_confirm_wipes_and_exits(dev):
    open_menu(dev)
    dev.tap("Power off")
    assert dev.screen == "POWER_OFF"
    with pytest.raises(RuntimeError, match="died"):
        dev.tap("Power off")
    assert dev.proc.wait(timeout=10) == 0


def test_power_button_short_fast_forwards_screensaver(dev):
    assert dev.screen == "HOME"
    assert dev.cmd("saver") == ["0"]
    dev.cmd("power short")
    assert dev.cmd("saver") == ["1"]
    dev.cmd("tap 120 160")                      # tap wakes, nothing else
    dev.wait(100)
    assert dev.cmd("saver") == ["0"]
    assert dev.screen == "HOME"
    dev.tap("Enter words")                      # not Home/Wallet: normal path does not engage
    assert dev.screen == "ENTER_WORDS"
    dev.cmd("power short")
    assert dev.cmd("saver") == ["0"]


def test_screensaver_closes_camera_page(dev):
    dev.tap("Scan")
    assert dev.screen == "SCAN_SEED"
    dev.wait(61000)                      # fake clock past the 60s saver idle
    assert dev.screen == "HOME"          # camera page closed, not saver-over-camera
    assert dev.cmd("saver") == ["1"]
    dev.cmd("tap 120 160")               # tap wakes, nothing else
    dev.wait(100)
    assert dev.cmd("saver") == ["0"]
    assert dev.screen == "HOME"


def test_power_button_long_opens_power_off_and_cancel_returns(dev):
    dev.tap("Enter words")
    assert dev.screen == "ENTER_WORDS"
    dev.cmd("power long")
    dev.wait(100)
    assert dev.screen == "POWER_OFF" and "Power off?" in dev.text()
    dev.tap("Cancel")
    assert dev.screen == "ENTER_WORDS"


def test_battery_indicator_and_poweroff_warning(dev):
    dev.cmd("battery 42 1")
    dev.tap("Enter words")          # rebuild Home with the gauge present
    assert dev.screen == "ENTER_WORDS"
    dev.back()
    assert dev.screen == "HOME"
    assert "42%" not in dev.text()   # percentage lives on About / power-off page
    open_menu(dev)
    dev.tap("Power off")
    assert dev.screen == "POWER_OFF"
    assert "WARNING" in dev.text() and "warm boot" in dev.text()
    assert "Battery: 42%" in dev.text()
    assert "Details: About page" in dev.text()
    assert "Blinking light after restart" in dev.text()
    dev.tap("Cancel")
    assert dev.screen == "HOME_MENU"
    dev.tap("About")
    assert dev.screen == "ABOUT" and "Battery: 42%" in dev.text()
    dev.cmd("battery -1 0")
