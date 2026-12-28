#include "ui.h"
#include <lvgl.h>
#include <ctype.h>
#include <math.h>
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <wally_core.h>
#include <src/libs/qrcode/qrcodegen.h>
#include "address_verify.h"
#include "amount.h"
#include "bip85.h"
#include "multisig.h"
#include "page_reader.h"
#include "psbt_review.h"
#include "seed_create.h"
#include "washer.h"
#include "entropy_check.h"
#include "qrscan.h"
#include "seedqr.h"
#include "theme.h"
#include "ur.h"
#include "version.h"
#include "wallet.h"
#include "seedkeeper_card.h"
#include "word_reader.h"
#include "device_verify.h"
#include "src/libs/qrcode/qrcodegen.h"
#include "src/stdlib/builtin/lv_tlsf.h"

using namespace th;

// Weak on the host simulator (which has no partition block devices); the
// Nexus target links components/nexus5/device_verify.c.
extern "C" int device_verify_measure(device_verify_result_t *out) __attribute__((weak));
extern "C" void device_verify_words4(const uint8_t sha[32], char w1[32], char w2[32], char w3[32], char w4[32]) __attribute__((weak));
bool wipe_arm_failed(void) __attribute__((weak));
extern "C" int device_verify_light_fingerprint(uint8_t global_sha[32], uint8_t recovery_sha[32]) __attribute__((weak));

static UiScreen current = UI_HOME;
static bool fresh_backup;                // Seed loaded screen follows a checked backup
static void new_seed_wipe();
static void sk_card_ui_close();
static void sk_clear_flow_secrets();
static void sk_new_cb(lv_event_t *);
static void sk_load_cb(lv_event_t *);
static void sk_save_cb(lv_event_t *);
static UiScreen power_off_back = UI_HOME;
// The BIP-85 child loaded with Use it: its number and fingerprint, for the
// Wallet chip. Shown only while that fingerprint is the loaded one.
static char loaded_child[11];
static uint8_t loaded_child_fp[4];
static int brightness = 50;
// RAM-only settings (stateless: reset on boot/power off).
static uint32_t saver_idle_ms = 60000;       // screensaver after 1 min; closes camera pages first
#ifdef GOLDFISH_BARE_SHELL
static uint32_t session_timeout_ms = 0; // dev builds: off (long grab/debug sessions must not self-power-off)
#else
static uint32_t session_timeout_ms = 300000; // auto power-off after 5 min inactivity
#endif

// LVGL frees without wiping, so its pool keeps what screens held: a label's
// copy of a word read from a written backup, the draw tasks that drew a
// SeedQR's squares. After each screen change, once the screen before is
// deleted, every free block is taken, zeroed and given back.
static void lvgl_wipe_free() {
    void *held = nullptr;
    for (;;) {
        lv_mem_monitor_t m;
        lv_mem_monitor(&m);
        size_t n = m.free_biggest_size;
        void *p = nullptr;
        // a large request is rounded up to its size class: step down until one fits
        while (n >= sizeof(void *) && !(p = lv_malloc(n))) n -= n / 32 + 1;
        if (!p) break;
        secure_zero(p, lv_tlsf_block_size(p));   // all of it, also a tail too small to split off
        *(void **)p = held;
        held = p;
    }
    while (held) {
        void *next = *(void **)held;
        lv_free(held);
        held = next;
    }
}

// SCREEN_LOADED comes just before the old screen is deleted: wipe right after,
// on a timer made once, so a nearly full pool can't skip it.
static lv_timer_t *wipe_timer;
static void wipe_timer_cb(lv_timer_t *t) {
    lv_timer_pause(t);
    lvgl_wipe_free();
}
static void screen_loaded_cb(lv_event_t *) {
    if (!wipe_timer) { lvgl_wipe_free(); return; }   // no timer: at least what was freed before
    lv_timer_reset(wipe_timer);
    lv_timer_resume(wipe_timer);
}

// The typing screens (Enter words, Passphrase) can be turned on their side:
// the keys are then a third wider, the device held like a phone typing in
// landscape. The button at the right end of their bar turns the screen and
// turns it back; the choice is kept until the cable comes out, and every other
// screen stays upright. The display then counts 320 across and 240 down and
// the platform turns the panel and the touches (platform_landscape).
static bool kb_landscape;   // as the turn button left it
static bool landscape;      // how the display is turned now
static bool turned;         // by the ui_goto under way
static int scr_w() { return landscape ? H : W; }
static int scr_h() { return landscape ? W : H; }
static void orient(bool on) {
    if (on == landscape) return;
    landscape = on;
    turned = true;
    lv_display_set_resolution(nullptr, scr_w(), scr_h());
    platform_landscape(on);
}

static void show(lv_obj_t *scr) {
    if (!wipe_timer) {
        wipe_timer = lv_timer_create(wipe_timer_cb, 0, nullptr);
        lv_timer_pause(wipe_timer);
    }
    lv_obj_add_event_cb(scr, screen_loaded_cb, LV_EVENT_SCREEN_LOADED, nullptr);
    // No fade when the display was just turned: the screen before is laid out for the other way.
    // The card busy screen loads instantly: its 80ms timer then blocks on
    // NFC inside the timer callback, which must not overlap an unfinished
    // fade/old PIN screen (observed as the PIN page bleeding through).
    bool instant = turned || current == UI_SK_BUSY;
    lv_screen_load_anim(scr, instant ? LV_SCR_LOAD_ANIM_NONE : LV_SCR_LOAD_ANIM_FADE_IN, instant ? 0 : 120, 0, true);
    turned = false;
}

// Before a step that holds the screen (deriving a key from a seed): "Loading…"
// over everything, drawn now. The next ui_goto (once its screen is built), or
// loading_hide, takes it away.
static lv_obj_t *loading;
static void loading_hide();
static void loading_show() {
    loading_hide();
    loading = lv_obj_create(lv_layer_top());
    lv_obj_remove_style_all(loading);
    lv_obj_remove_flag(loading, LV_OBJ_FLAG_CLICKABLE);   // taps reach the next screen while it fades
    lv_obj_set_size(loading, LV_PCT(100), LV_PCT(100));   // the display may be turned under it
    lv_obj_set_style_bg_opa(loading, LV_OPA_COVER, 0);
    lv_obj_set_style_bg_color(loading, BG, 0);
    lv_obj_center(text(loading, "Loading" "\xE2\x80\xA6", &rethink_24, TEXT));
    lv_refr_now(nullptr);
}
static void loading_hide() {
    if (!loading) return;
    lv_obj_clean(loading);                   // the words go now; the cover stays until the next screen's
    lv_obj_fade_out(loading, 120, 120);      // fade-in (from the old screen) is done, then fades itself
    lv_obj_delete_delayed(loading, 240);
    loading = nullptr;
}
static void go_cb(lv_event_t *e) { ui_goto((UiScreen)(intptr_t)lv_event_get_user_data(e)); }
static void to_menu_cb(lv_event_t *) { ui_goto(UI_WALLET_OPTIONS); }
static void to_wallet_cb(lv_event_t *) { ui_goto(UI_WALLET); }
static void go_cb_multisig(lv_event_t *) { ui_goto(UI_MULTISIG_OPTIONS); }
static void to_home_cb(lv_event_t *) { ui_goto(UI_HOME); }
#define GO(s) ((void *)(intptr_t)(s))

static void place_bottom(lv_obj_t *o) { lv_obj_align(o, LV_ALIGN_BOTTOM_MID, 0, -M); }

// A confirmation over the screen that asks, for a step that changes which
// wallet this is or throws something away: what will happen, Cancel, and the
// step's own word on the button. It sits on the top layer, so the screen under
// it and its state stay as they are; any change of screen closes it.
static lv_obj_t *ask_scrim, *menu_scrim, *word_list_scrim, *addr_list_scrim;   // questions/menus/dropdowns
static void (*ask_run)();
static void word_list_close() {
    if (word_list_scrim) {
        lv_obj_add_flag(word_list_scrim, LV_OBJ_FLAG_HIDDEN);
        lv_obj_delete_async(word_list_scrim);
    }
    word_list_scrim = nullptr;
}
static void addr_list_close() {
    if (addr_list_scrim) {
        lv_obj_add_flag(addr_list_scrim, LV_OBJ_FLAG_HIDDEN);
        lv_obj_delete_async(addr_list_scrim);
    }
    addr_list_scrim = nullptr;
}
static void ask_close() {
    if (ask_scrim) {
        lv_obj_add_flag(ask_scrim, LV_OBJ_FLAG_HIDDEN);   // gone from the next draw, before a step that holds the screen
        lv_obj_delete_async(ask_scrim);                  // a tap on its own button gets here
    }
    ask_scrim = nullptr;
    ask_run = nullptr;
    if (menu_scrim) {
        lv_obj_add_flag(menu_scrim, LV_OBJ_FLAG_HIDDEN);
        lv_obj_delete_async(menu_scrim);
    }
    menu_scrim = nullptr;
    word_list_close();
    addr_list_close();
}
void ui_confirm(bool yes) {
    void (*run)() = ask_run;
    if (!ask_scrim) return;
    ask_close();
    if (yes && run) run();
}
static void ask_no_cb(lv_event_t *) { ui_confirm(false); }
static void ask_yes_cb(lv_event_t *) { ui_confirm(true); }
// mono: text to check character by character, shown as it is (not copied: it may be a secret).
static void ask(const char *title, const char *body, const char *yes, void (*run)(), bool danger = false,
                const char *mono = nullptr) {
    ask_close();
    ask_run = run;
    ask_scrim = lv_obj_create(lv_layer_top());
    lv_obj_remove_style_all(ask_scrim);
    lv_obj_set_size(ask_scrim, LV_PCT(100), LV_PCT(100));
    lv_obj_set_style_bg_color(ask_scrim, lv_color_black(), 0);
    lv_obj_set_style_bg_opa(ask_scrim, LV_OPA_50, 0);
    lv_obj_add_flag(ask_scrim, LV_OBJ_FLAG_CLICKABLE);       // taps beside the card go nowhere
    lv_obj_remove_flag(ask_scrim, LV_OBJ_FLAG_SCROLLABLE);
    const int IN = scr_w() - 2 * M - 28;
    lv_obj_t *c = card(ask_scrim, IN + 28, LV_SIZE_CONTENT);
    lv_obj_set_style_pad_all(c, 14, 0);
    lv_obj_set_style_pad_row(c, 10, 0);
    lv_obj_set_flex_flow(c, LV_FLEX_FLOW_COLUMN);
    lv_obj_center(c);
    lv_obj_set_width(text(c, title, &inter_17_semi, TEXT, LV_TEXT_ALIGN_LEFT), IN);
    if (mono) {
        lv_obj_t *m = lv_label_create(c);
        lv_label_set_text_static(m, mono);
        lv_obj_set_style_text_font(m, &mono_16, 0);
        lv_obj_set_style_text_color(m, TEXT, 0);
        lv_obj_set_width(m, IN);
    }
    lv_obj_set_width(text(c, body, &inter_13, TEXT_2, LV_TEXT_ALIGN_LEFT), IN);
    lv_obj_t *row = lv_obj_create(c);
    lv_obj_remove_style_all(row);
    lv_obj_set_size(row, IN, 44);
    lv_obj_t *no = btn_ghost(row, "Cancel", ask_no_cb, nullptr, TEXT);
    lv_obj_set_size(no, 72, 44);
    lv_obj_align(no, LV_ALIGN_LEFT_MID, 0, 0);
    lv_obj_t *go = danger ? btn_danger(row, yes, ask_yes_cb) : btn_primary(row, yes, ask_yes_cb);
    lv_obj_set_size(go, IN - 72 - 8, 44);
    lv_obj_align(go, LV_ALIGN_RIGHT_MID, 0, 0);
}

// Secondary + primary side by side at the bottom.
static void bottom_pair(lv_obj_t *secondary, lv_obj_t *primary) {
    lv_obj_set_size(secondary, 76, 48);
    lv_obj_set_width(primary, CW - 76 - 8);
    lv_obj_align(secondary, LV_ALIGN_BOTTOM_LEFT, M, -M);
    lv_obj_align(primary, LV_ALIGN_BOTTOM_RIGHT, -M, -M);
    lv_obj_set_style_bg_opa(secondary, LV_OPA_COVER, 0);
    lv_obj_set_style_bg_color(secondary, SURFACE_2, 0);
}

// The space from y down to the bottom buttons. Scrolls if what goes in it is
// taller (only for huge amounts), so nothing runs under the buttons.
static lv_obj_t *scroll_area(lv_obj_t *scr, int y) {
    lv_obj_t *a = lv_obj_create(scr);
    lv_obj_remove_style_all(a);
    // Full width, with the side margins as padding: the scrollbar sits at the
    // very edge of the screen, clear of the cards.
    lv_obj_set_size(a, W, H - M - BTN_H - 4 - y);
    lv_obj_set_style_pad_hor(a, M, 0);
    lv_obj_align(a, LV_ALIGN_TOP_MID, 0, y);
    lv_obj_set_scroll_dir(a, LV_DIR_VER);
    lv_obj_set_style_pad_right(a, 0, LV_PART_SCROLLBAR);
    lv_obj_set_style_width(a, 3, LV_PART_SCROLLBAR);
    lv_obj_set_style_bg_color(a, TEXT_3, LV_PART_SCROLLBAR);
    lv_obj_set_style_bg_opa(a, LV_OPA_COVER, LV_PART_SCROLLBAR);
    lv_obj_set_style_radius(a, 2, LV_PART_SCROLLBAR);
    return a;
}

// White rounded card holding a QR code (the white is the quiet zone).
// The QR is drawn here, not with lv_qrcode: that one always uses byte mode and
// ECC medium, then grows the version to fill the space at the same scale, so an
// animated PSBT frame came out 73 modules wide at 2 px. Here an uppercase UR
// part goes in alphanumeric mode at ECC low, at the smallest version, as large
// as fits: a 30-byte fragment is 33 modules at 5 px (about 0.64 mm each), a
// 41-module code 4 px.
constexpr int QR_PX = 165;               // the code itself: 33 modules x 5 px
constexpr int QR_CARD = QR_PX + 16;      // plus the white quiet zone
constexpr int QR_FULL = 212;             // full-screen view, drawn within QR_FIT unless zoom asks more
static const lv_color_t QR_LIGHT = lv_color_white();
// A 1-bit canvas for a QR, side x side, in the given static buffer: palette
// index 0 light, 1 dark.
static lv_obj_t *qr_canvas(lv_obj_t *parent, lv_draw_buf_t *buf, uint8_t *data, uint32_t size, int side) {
    lv_draw_buf_init(buf, side, side, LV_COLOR_FORMAT_I1, LV_STRIDE_AUTO, data, size);
    lv_draw_buf_set_flag(buf, LV_IMAGE_FLAGS_MODIFIABLE);
    lv_obj_t *qr = lv_canvas_create(parent);
    lv_canvas_set_draw_buf(qr, buf);
    lv_canvas_set_palette(qr, 0, lv_color_to_32(QR_LIGHT, LV_OPA_COVER));
    lv_canvas_set_palette(qr, 1, lv_color_to_32(lv_color_black(), LV_OPA_COVER));
    lv_obj_center(qr);
    return qr;
}

static lv_obj_t *qr_card_px(lv_obj_t *parent, int y, lv_obj_t **qr_out, int px) {
    lv_obj_t *c = lv_obj_create(parent);
    lv_obj_remove_style_all(c);
    lv_obj_set_size(c, px + 16, px + 16);
    lv_obj_set_style_bg_color(c, QR_LIGHT, 0);
    lv_obj_set_style_bg_opa(c, LV_OPA_COVER, 0);
    lv_obj_set_style_radius(c, 16, 0);
    lv_obj_set_style_border_color(c, BORDER, 0);
    lv_obj_set_style_border_width(c, 1, 0);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, y);
    static uint8_t buf_data[LV_DRAW_BUF_SIZE(QR_PX, QR_PX, LV_COLOR_FORMAT_I1)];
    static lv_draw_buf_t buf;
    lv_obj_t *qr = qr_canvas(c, &buf, buf_data, sizeof(buf_data), px);
    *qr_out = qr;
    return c;
}
static lv_obj_t *qr_card(lv_obj_t *parent, int y, lv_obj_t **qr_out) {
    return qr_card_px(parent, y, qr_out, QR_PX);
}

// Draws text (NUL-terminated) into a qr_card's canvas, and into `also` if
// given (the full-screen view of the same frame). Encoded once: choosing the
// mask is most of a frame's time (153 ms of 212 for a 256-byte part).
// A module is as large as fits QR_FIT pixels, or `module_px` where a canvas has
// the room (the full-screen view's zoom buttons).
constexpr int QR_FIT = 204;
static void qr_set(lv_obj_t *canvas, const char *s, lv_obj_t *also = nullptr,
                   qrcodegen_Mask mask = qrcodegen_Mask_AUTO, int module_px = 0) {
    static uint8_t qr[qrcodegen_BUFFER_LEN_MAX], tmp[qrcodegen_BUFFER_LEN_MAX];
    bool ok = qrcodegen_encodeText(s, tmp, qr, qrcodegen_Ecc_LOW, qrcodegen_VERSION_MIN, qrcodegen_VERSION_MAX,
                                   mask, false);
    lv_obj_t *canvases[] = {canvas, also};
    for (lv_obj_t *c : canvases) {
        if (!c) continue;
        lv_draw_buf_t *buf = lv_canvas_get_draw_buf(c);
        uint8_t *px = buf->data + 8;   // past the two-colour palette
        uint32_t stride = buf->header.stride;
        int side = buf->header.w;   // square: QR_PX, or QR_FULL when tapped full screen
        memset(px, 0, stride * side);
        if (ok) {
            int n = qrcodegen_getSize(qr);
            int scale = module_px && n * module_px <= side ? module_px : (side < QR_FIT ? side : QR_FIT) / n;
            int off = (side - n * scale) / 2;
            for (int y = 0; y < n * scale; y++)
                for (int x = 0; x < n * scale; x++)
                    if (qrcodegen_getModule(qr, x / scale, y / scale))
                        px[(off + y) * stride + ((off + x) >> 3)] |= 0x80 >> ((off + x) & 7);
        }
        lv_image_cache_drop(buf);
        lv_obj_invalidate(c);
    }
}

// ---------------------------------------------------------------- home
static lv_obj_t *quiet_link(lv_obj_t *parent, const char *s, lv_event_cb_t cb, void *ud);
static void restore_cb(lv_event_t *);
static void new_seed_cb(lv_event_t *);
static void child_start_cb(lv_event_t *);

// The keys are narrower than a fingertip, so every key (KB_CHAR: characters,
// space, Del, the layer keys and OK alike) shows itself in a balloon above the
// finger and only acts on release, once: none repeats while held. LVGL drops
// the press when the finger slides off the key; kb_touch_cb keeps it and
// follows the finger:
// - onto another key: that one is held instead, so a wrong key is corrected
//   by sliding;
// - onto a key that is off, or onto OK: the held key stays;
// - well above the keyboard: the press is called off.
// A lifting finger rolls and often reports a last position on the next key,
// so a key held for less than KB_SETTLE ms when the finger lifts gives way to
// the one held before it (kb_lift_cb).
constexpr int KB_CHAR = LV_BUTTONMATRIX_CTRL_POPOVER | LV_BUTTONMATRIX_CTRL_NO_REPEAT;
constexpr uint32_t KB_NONE = LV_BUTTONMATRIX_BUTTON_NONE, KB_SETTLE = 100;
constexpr int KB_CALL_OFF = 24;   // px above the keyboard
static bool kb_sliding;           // a key callback during the pick-up isn't a key press
static uint32_t kb_held = KB_NONE, kb_before = KB_NONE, kb_since;

static bool kb_is_char(lv_obj_t *kb, uint32_t b) {
    return b != KB_NONE && lv_buttonmatrix_has_button_ctrl(kb, b, LV_BUTTONMATRIX_CTRL_POPOVER);
}

static void kb_touch_cb(lv_event_t *e) {
    if (kb_sliding) return;
    lv_obj_t *kb = lv_event_get_target_obj(e);
    lv_event_code_t code = lv_event_get_code(e);
    uint32_t b = lv_buttonmatrix_get_selected_button(kb);
    if (code == LV_EVENT_PRESSED) {
        kb_held = kb_before = b;
    } else if (code == LV_EVENT_PRESSING) {
        lv_point_t p;
        lv_indev_get_point(lv_event_get_indev(e), &p);
        lv_area_t a;
        lv_obj_get_coords(kb, &a);
        if (p.y < a.y1 - KB_CALL_OFF) {
            b = KB_NONE;
        } else if (b == KB_NONE) {               // LVGL let go of the key, or there was none
            kb_sliding = true;
            lv_obj_send_event(kb, LV_EVENT_PRESSED, lv_event_get_indev(e));   // the key under the finger
            kb_sliding = false;
            b = lv_buttonmatrix_get_selected_button(kb);
            if (!kb_is_char(kb, b) || !strcmp(lv_buttonmatrix_get_button_text(kb, b), "OK")) b = kb_held;
        }
        lv_buttonmatrix_set_selected_button(kb, b);
        if (b != kb_held) {
            kb_before = kb_held;
            kb_held = b;
            kb_since = lv_tick_get();
        }
    }
    // LVGL only redraws the key's own column; the balloon is wider.
    static uint32_t shown = KB_NONE;
    b = lv_obj_has_state(kb, LV_STATE_PRESSED) ? lv_buttonmatrix_get_selected_button(kb) : KB_NONE;
    if (b != shown) lv_obj_invalidate(kb);
    shown = b;
}

// Before LVGL types the held key on release.
static void kb_lift_cb(lv_event_t *e) {
    lv_obj_t *kb = lv_event_get_target_obj(e);
    if (kb_held != KB_NONE && kb_before != KB_NONE && lv_tick_elaps(kb_since) < KB_SETTLE)
        lv_buttonmatrix_set_selected_button(kb, kb_before);
}

// Room above the top row for the raised balloon: LVGL keeps one row's worth.
constexpr int KB_RAISE = 20;
static void kb_ext_cb(lv_event_t *e) {
    int32_t *s = (int32_t *)lv_event_get_param(e);
    lv_event_set_ext_draw_size(e, *s + KB_RAISE);
}

// The balloon: LVGL's own popover is the pressed key stretched one row up, as
// narrow as the key and with the same small letter. Over its upper half goes a
// wider box with the character in a large font, kept inside the screen.
static void kb_draw_cb(lv_event_t *e) {
    lv_obj_t *kb = lv_event_get_target_obj(e);
    lv_draw_task_t *t = lv_event_get_draw_task(e);
    lv_draw_dsc_base_t *base = (lv_draw_dsc_base_t *)lv_draw_task_get_draw_dsc(t);
    uint32_t b = lv_buttonmatrix_get_selected_button(kb);
    if (base->part != LV_PART_ITEMS || base->id1 != b || !lv_obj_has_state(kb, LV_STATE_PRESSED) ||
        !lv_buttonmatrix_has_button_ctrl(kb, b, LV_BUTTONMATRIX_CTRL_POPOVER)) return;
    if (lv_draw_task_get_type(t) == LV_DRAW_TASK_TYPE_LABEL) {   // the small letter: the balloon has it
        lv_draw_task_get_label_dsc(t)->opa = LV_OPA_TRANSP;
        return;
    }
    if (lv_draw_task_get_type(t) != LV_DRAW_TASK_TYPE_FILL) return;
    const char *key = lv_buttonmatrix_get_button_text(kb, b);
    const lv_font_t *font = key[1] ? &inter_17_semi : &mono_26;   // "Del", "space": a word, smaller
    int BW = LV_MAX(46, lv_text_get_width(key, strlen(key), font, 0) + 20);
    lv_area_t a;
    lv_draw_task_get_area(t, &a);                 // the key and the row above it
    a.y2 = a.y1 + (a.y2 - a.y1) / 2 - 2 - KB_RAISE;   // the row above, and KB_RAISE higher: clear of a thumb
    a.y1 -= KB_RAISE;
    a.x1 = LV_CLAMP(2, (a.x1 + a.x2 + 1 - BW) / 2, scr_w() - 2 - BW);
    a.x2 = a.x1 + BW - 1;
    lv_draw_rect_dsc_t r;
    lv_draw_rect_dsc_init(&r);
    r.bg_color = ACCENT;
    r.radius = 10;
    lv_draw_rect(base->layer, &r, &a);
    lv_draw_label_dsc_t l;
    lv_draw_label_dsc_init(&l);
    l.text = key;
    l.font = font;
    l.color = lv_color_white();
    l.align = LV_TEXT_ALIGN_CENTER;
    a.y1 += (a.y2 - a.y1 + 1 - lv_font_get_line_height(l.font)) / 2;
    lv_draw_label(base->layer, &l, &a);
}

// Look of the on-screen keyboards (button matrices): Enter words and Passphrase.
static void kb_style(lv_obj_t *kb) {
    lv_obj_set_style_bg_opa(kb, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(kb, 0, 0);
    lv_obj_set_style_pad_all(kb, 4, 0);
    lv_obj_set_style_pad_gap(kb, 3, 0);
    lv_obj_set_style_bg_color(kb, SURFACE_2, LV_PART_ITEMS);
    lv_obj_set_style_bg_opa(kb, LV_OPA_COVER, LV_PART_ITEMS);
    lv_obj_set_style_radius(kb, 7, LV_PART_ITEMS);
    lv_obj_set_style_border_width(kb, 0, LV_PART_ITEMS);
    lv_obj_set_style_shadow_width(kb, 0, LV_PART_ITEMS);
    lv_obj_set_style_text_font(kb, &inter_17_semi, LV_PART_ITEMS);
    lv_obj_set_style_text_color(kb, TEXT, LV_PART_ITEMS);
    lv_obj_set_style_bg_color(kb, ACCENT_DIM, LV_PART_ITEMS | LV_STATE_PRESSED);
    lv_obj_add_event_cb(kb, kb_touch_cb, LV_EVENT_PRESSED, nullptr);
    lv_obj_add_event_cb(kb, kb_touch_cb, LV_EVENT_PRESSING, nullptr);
    lv_obj_add_event_cb(kb, kb_touch_cb, LV_EVENT_RELEASED, nullptr);
    lv_obj_add_event_cb(kb, kb_touch_cb, LV_EVENT_PRESS_LOST, nullptr);
    lv_obj_add_event_cb(kb, kb_lift_cb,lv_event_code_t(LV_EVENT_RELEASED | LV_EVENT_PREPROCESS), nullptr);
    lv_obj_remove_flag(kb, LV_OBJ_FLAG_SCROLLABLE);   // a slide over the keys is not a scroll
    lv_obj_add_flag(kb, LV_OBJ_FLAG_SEND_DRAW_TASK_EVENTS);
    lv_obj_add_event_cb(kb, kb_draw_cb, LV_EVENT_DRAW_TASK_ADDED, nullptr);
    lv_obj_add_event_cb(kb, kb_ext_cb, LV_EVENT_REFR_EXT_DRAW_SIZE, nullptr);
}

// Turn screen in the typing screens' menu: the screen is built again the
// other way, with what was typed (see orient).
constexpr int TURN_W = 40;
void ui_turn() {
    if (ui_current() != UI_ENTER_WORDS && ui_current() != UI_PASSPHRASE) return;
    kb_landscape = !kb_landscape;
    ui_goto(ui_current());
}
// New seed's, Enter words' and Passphrase's menu button: three small dots stacked at the
// right end of the bar, no heavier than the back arrow (ui_words_menu).
static void menu_dots_cb(lv_obj_t *bar, lv_event_cb_t cb) {
    lv_obj_t *menu = lv_button_create(bar);
    lv_obj_remove_style_all(menu);
    lv_obj_set_size(menu, TURN_W, 44);
    lv_obj_align(menu, LV_ALIGN_RIGHT_MID, -2, 2);
    lv_obj_set_ext_click_area(menu, 8);
    lv_obj_add_event_cb(menu, cb, LV_EVENT_CLICKED, nullptr);
    for (int i = -1; i <= 1; i++) {
        lv_obj_t *dot = lv_obj_create(menu);
        lv_obj_remove_style_all(dot);
        lv_obj_remove_flag(dot, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_size(dot, 3, 3);
        lv_obj_set_style_radius(dot, LV_RADIUS_CIRCLE, 0);
        lv_obj_set_style_bg_color(dot, TEXT_2, 0);
        lv_obj_set_style_bg_opa(dot, LV_OPA_COVER, 0);
        lv_obj_align(dot, LV_ALIGN_CENTER, 0, i * 6);
    }
}
static void words_menu_click_cb(lv_event_t *) { ui_words_menu(); }
static void menu_dots(lv_obj_t *bar) { menu_dots_cb(bar, words_menu_click_cb); }

// Battery indication (ported from kern's ui/battery.c): LVGL battery
// symbol + charge bolt, refreshed every 2 s.  The bolt uses the 8px
// Montserrat so its glyph height matches the battery outline's actual
// pixel height.  Hidden when no gauge is available.  The percentage
// lives on About / the power-off page (battery_state_line).
static const char *battery_icon_for(int pct) {
    return pct >= 76 ? LV_SYMBOL_BATTERY_FULL
           : pct >= 40 ? LV_SYMBOL_BATTERY_3
           : pct >= 20 ? LV_SYMBOL_BATTERY_2
           : pct >= 5 ? LV_SYMBOL_BATTERY_1
                      : LV_SYMBOL_BATTERY_EMPTY;
}
static bool battery_state_line(char *buf, size_t cap) {
    int pct = -1;
    bool charging = false;
    if (!platform_battery_state(&pct, &charging) || pct < 0)
        return false;
    snprintf(buf, cap, "Battery: %d%%%s", pct,
             charging ? " · charging"
                      : platform_charger_connected() ? " · charger connected" : "");
    return true;
}
static void battery_update_label(lv_obj_t *row) {
    lv_obj_t *icon = lv_obj_get_child(row, 0);
    lv_obj_t *bolt = lv_obj_get_child(row, 1);
    int pct = -1;
    bool charging = false;
    if (!platform_battery_state(&pct, &charging) || pct < 0) {
        lv_obj_add_flag(row, LV_OBJ_FLAG_HIDDEN);
        return;
    }
    lv_label_set_text(icon, battery_icon_for(pct));
    lv_obj_set_style_text_color(icon,
                                pct >= 76 ? GREEN
                                : pct >= 40 ? TEXT
                                : pct >= 20 ? AMBER
                                            : RED,
                                0);
    if (charging)
        lv_obj_clear_flag(bolt, LV_OBJ_FLAG_HIDDEN);
    else
        lv_obj_add_flag(bolt, LV_OBJ_FLAG_HIDDEN);
    lv_obj_clear_flag(row, LV_OBJ_FLAG_HIDDEN);
}
static void battery_timer_cb(lv_timer_t *t) { battery_update_label((lv_obj_t *)lv_timer_get_user_data(t)); }
static void battery_label_deleted_cb(lv_event_t *e) { lv_timer_delete((lv_timer_t *)lv_event_get_user_data(e)); }
static lv_obj_t *battery_indicator(lv_obj_t *parent) {
    lv_obj_t *row = lv_obj_create(parent);
    lv_obj_remove_style_all(row);
    lv_obj_set_size(row, LV_SIZE_CONTENT, LV_SIZE_CONTENT);
    lv_obj_set_flex_flow(row, LV_FLEX_FLOW_ROW);
    lv_obj_set_style_pad_column(row, 1, 0);
    text(row, "", &lv_font_montserrat_14, TEXT_3);
    text(row, LV_SYMBOL_CHARGE, &lv_font_montserrat_8, GREEN);
    battery_update_label(row);
    lv_timer_t *t = lv_timer_create(battery_timer_cb, 2000, row);
    lv_obj_add_event_cb(row, battery_label_deleted_cb, LV_EVENT_DELETE, t);
    return row;
}

// Top-right hamburger menu (Nexus UI revisions, bootstrap §4.9): PowerOff
// and SeedKeeper; Analyze device / Settings are deferred.  Available on Home
// before a seed and on Wallet once one is loaded.
static void home_menu_button(lv_obj_t *scr) {
    lv_obj_t *menu = lv_button_create(scr);
    lv_obj_remove_style_all(menu);
    lv_obj_set_size(menu, 44, 40);
    lv_obj_align(menu, LV_ALIGN_TOP_RIGHT, -2, 0);
    lv_obj_set_ext_click_area(menu, 12);
    lv_obj_set_style_bg_color(menu, SURFACE_2, LV_STATE_PRESSED);
    lv_obj_set_style_bg_opa(menu, LV_OPA_COVER, LV_STATE_PRESSED);
    lv_obj_set_style_radius(menu, 10, 0);
    lv_obj_add_event_cb(menu, go_cb, LV_EVENT_CLICKED, GO(UI_HOME_MENU));
    for (int i = -1; i <= 1; i++) {
        lv_obj_t *bar = lv_obj_create(menu);
        lv_obj_remove_style_all(bar);
        lv_obj_remove_flag(bar, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_size(bar, 20, 2);
        lv_obj_set_style_radius(bar, 1, 0);
        lv_obj_set_style_bg_color(bar, TEXT_2, 0);
        lv_obj_set_style_bg_opa(bar, LV_OPA_COVER, 0);
        lv_obj_align(bar, LV_ALIGN_CENTER, 0, i * 6);
    }
}

static void build_home() {
    lv_obj_t *scr = screen();
    lv_obj_t *logo = lv_image_create(scr);
    lv_image_set_src(logo, &goldfish_logo);
    // Logo, name and tagline (about 116px tall) centred in the 176px above Enter words.
    lv_obj_align(logo, LV_ALIGN_TOP_MID, 0, 16);
    lv_obj_align(text(scr, "goldfish", &rethink_32, TEXT), LV_ALIGN_TOP_MID, 0, 74);
    lv_obj_align(para(scr, "Sign and forget."), LV_ALIGN_TOP_MID, 0, 114);
#if defined(GOLDFISH_NEXUS_TARGET) && !defined(GOLDFISH_BARE_SHELL)
    if (wipe_arm_failed && wipe_arm_failed())
        lv_obj_align(text(scr, "WARNING: RAM wipe unavailable", &inter_13, RED),
                     LV_ALIGN_TOP_MID, 0, 142);
#endif
    home_menu_button(scr);
    // The board has no Wi-Fi or Bluetooth hardware, and this firmware has no USB stack
    // (USB is power only): say so where a phone shows its radios.
    lv_obj_t *radios = text(scr, ICON_WIFI_OFF "  " ICON_BT_OFF, &inter_13, TEXT_3);
    lv_obj_align(radios, LV_ALIGN_TOP_LEFT, 8, 6);
    lv_obj_t *usb = lv_image_create(scr);
    lv_image_set_src(usb, &usb_off_13);
    lv_obj_update_layout(radios);
    lv_obj_align_to(usb, radios, LV_ALIGN_OUT_RIGHT_MID, 7, 0);
    lv_obj_t *bat = battery_indicator(scr);
    lv_obj_align_to(bat, usb, LV_ALIGN_OUT_RIGHT_MID, 7, 0);
    // Loading a seed you have: scan it or type it, grouped at the bottom.
    lv_obj_t *words = btn_ghost(scr, ICON_KEYBOARD "   Enter words", restore_cb, nullptr, TEXT);
    lv_obj_set_height(words, 48);
    lv_obj_set_style_bg_opa(words, LV_OPA_COVER, 0);
    lv_obj_align(words, LV_ALIGN_BOTTOM_MID, 0, -128);
    lv_obj_t *scan = btn_primary(scr, ICON_CAMERA "   Scan", go_cb, GO(UI_SCAN_SEED));
    lv_obj_align(scan, LV_ALIGN_BOTTOM_MID, 0, -72);
    lv_obj_t *newload = btn_ghost(scr, ICON_DICE "  New / Load seed", new_seed_cb, nullptr, TEXT);
    lv_obj_set_height(newload, 48);
    lv_obj_align(newload, LV_ALIGN_BOTTOM_MID, 0, -16);
    show(scr);
}

// ---------------------------------------------------------------- scanning
#define PREV_W 240
#define PREV_H 180
// Also lent to the word reader while words are read (nothing shows it then;
// preview_image() takes it back): the board's heap can't hold all of the
// reader's buffers.
alignas(4) static uint8_t preview_buf[PREV_W * PREV_H];
static_assert(sizeof(preview_buf) >= WR_LEND_BYTES, "the word reader's loan doesn't fit");
static lv_image_dsc_t preview_dsc;
static lv_obj_t *preview_img, *scan_msg, *scan_sub, *scan_bar;
static uint32_t preview_last_ms;
#ifdef GOLDFISH_NEXUS_TARGET
static uint32_t preview_period_ms = 150;
#else
static uint32_t preview_period_ms = 100;
#endif
static lv_obj_t *scan_hints;   // what the wallet scanner takes, until a status
// Scan seed: a shutter under the picture. A tap arms it: its ring fills while
// the view holds still, then the picture is taken. A tip over the picture
// says "Hold still" meanwhile, or why a picture was no use; the status "Hold
// still" waits for the camera's pictures (ui_page_read), when moving would
// spoil them. A status (two lines) takes the shutter's place.
static lv_obj_t *shutter, *shutter_ring, *hold_tip;
// Scan speed, per second: frames from the camera, QRs decoded, quirc's time
// per frame (average and slowest). A long press on the preview shows it in
// its own line at the bottom, above the progress bar.
static lv_obj_t *scan_stats;
static uint32_t st_t0, st_frames, st_codes, st_ms, st_max;
static lv_timer_t *scan_timer;
// SCAN_SEED: written words, read once the shutter is tapped and the view holds still, or a SeedQR, read as soon as it is seen
enum ScanMode { SCAN_SEED, SCAN_WALLET, SCAN_CONFIRM };
static ScanMode scan_mode;
// Scan QR starts with a short shutter, which keeps animated QRs on a screen
// sharp. Paper in room light needs more: after ASSIST_MS without a read it
// gets Scan seed's long exposure, and a read brings the short one back.
// A tap on the picture zooms in 2x, for a code too fine for the whole view
// (a descriptor on paper); the chip in its corner says which.
#define ASSIST_MS 1000
static bool qr_assist, qr_zoomed;
static uint32_t qr_last_read;
static lv_obj_t *zoom_chip;
static AddressCheck check;
static int qr_w, qr_h;
static UrDecoder ur_dec;
static PsbtReview review;
static int out_index;

// Written words on Scan seed are never read by themselves: a view at rest
// says nothing about being ready. A tap on the shutter or the picture arms
// it, and the picture is taken once the view has then held still for
// ARM_STEADY_MS (the tap itself shakes the device; a picture at the tap
// would be the blurred one), or after ARM_MAX_MS for hands that never hold
// still. A second tap disarms. A QR never starts it (a tap is ignored while
// a finder pattern is seen, and one seen disarms), but a blurry one can look
// like words: Words found offers Retake.
#ifdef GOLDFISH_NEXUS_TARGET
// Nexus captures one full-resolution frame and picks the sharpest of a short
// burst, so it needs only a short settle after the tap; movement no longer
// cancels the capture or makes the user chase "Hold still".
#define ARM_STEADY_MS 150
#define ARM_MAX_MS 150
#else
#define ARM_STEADY_MS 700
#define ARM_MAX_MS 3000
#endif
#define STEADY_DIFF 6       // mean block change + strongly changed blocks that counts as moving
#ifdef GOLDFISH_NEXUS_TARGET
#define SHUTTER_HOLD_TIP "Taking picture"
#else
#define SHUTTER_HOLD_TIP "Hold still"
#endif
static uint8_t steady_ref[(PREV_W / 4) * (PREV_H / 4)];   // the last preview, small: a picture of the seed, wiped by scan_stop
static uint8_t steady_cur[(PREV_W / 4) * (PREV_H / 4)];
static int steady_ref_mean;
static bool steady_have;
static bool armed;
static uint32_t armed_at, steady_since;
static bool hold_tip_focusing;
static bool camera_sweeping() {
#ifdef GOLDFISH_NEXUS_TARGET
    return platform_camera_sweeping();
#else
    return false;
#endif
}

#ifdef GOLDFISH_NEXUS_TARGET
// Background QR decode worker (kern-style): the UI thread presents camera
// frames straight to the framebuffer and queues a copy of the latest frame;
// this thread runs quirc on it and hands decoded payloads back through a
// small ring.  Preview/touch therefore stay responsive while a dense code
// is being identified, exactly as in kern-nexus's scanner engine.
static pthread_mutex_t scan_dec_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t scan_dec_cond = PTHREAD_COND_INITIALIZER;
static pthread_t scan_dec_thread;
static bool scan_dec_running;
static bool scan_dec_stop;
static bool scan_dec_fallback;
static uint8_t *scan_dec_buf[2];
static size_t scan_dec_cap[2];
static int scan_dec_w[2], scan_dec_h[2];
static bool scan_dec_ready[2];
static int scan_dec_pending;
static QrPayload scan_payload_queue[4];
static int scan_payload_head, scan_payload_count;
static int scan_finders_latest;
static int scan_outline_latest[8];
static bool scan_outline_have;
static unsigned long scan_dec_tries, scan_dec_ok, scan_dec_total_ms, scan_dec_max_ms;
// LVGL overlay rects (logical x,y,w,h) restored over the native preview.
static int scan_overlay_rects[16][4];
static int scan_overlay_count;

static void scan_overlay_add(int x, int y, int w, int h) {
    if (scan_overlay_count >= 16) return;
    scan_overlay_rects[scan_overlay_count][0] = x;
    scan_overlay_rects[scan_overlay_count][1] = y;
    scan_overlay_rects[scan_overlay_count][2] = w;
    scan_overlay_rects[scan_overlay_count][3] = h;
    scan_overlay_count++;
}

static void *scan_worker_fn(void *) {
    int my_w = 0, my_h = 0;
    for (;;) {
        int idx = -1, w = 0, h = 0;
        uint8_t *buf = nullptr;
        pthread_mutex_lock(&scan_dec_mtx);
        while (!scan_dec_stop && !scan_dec_ready[0] && !scan_dec_ready[1])
            pthread_cond_wait(&scan_dec_cond, &scan_dec_mtx);
        if (scan_dec_stop) {
            pthread_mutex_unlock(&scan_dec_mtx);
            break;
        }
        idx = scan_dec_ready[scan_dec_pending] ? scan_dec_pending : 1 - scan_dec_pending;
        scan_dec_ready[idx] = false;
        scan_dec_pending = 1 - idx;
        w = scan_dec_w[idx];
        h = scan_dec_h[idx];
        buf = scan_dec_buf[idx];
        pthread_mutex_unlock(&scan_dec_mtx);
        if (!buf || w <= 0 || h <= 0)
            continue;
        if (w != my_w || h != my_h) {
            qrscan_free();
            if (!qrscan_init(w, h)) {
                pthread_mutex_lock(&scan_dec_mtx);
                scan_finders_latest = 0;
                scan_outline_have = false;
                pthread_mutex_unlock(&scan_dec_mtx);
                continue;
            }
            my_w = w;
            my_h = h;
        }
        QrPayload payload;
        memset(&payload, 0, sizeof(payload));
        uint32_t t = lv_tick_get();
        bool found = qrscan_frame(buf, &payload);
        uint32_t ms = lv_tick_elaps(t);
        int finders = qrscan_finders();
        int outline_xy[8];
        bool have_outline = qrscan_outline(outline_xy);
        pthread_mutex_lock(&scan_dec_mtx);
        scan_finders_latest = finders;
        scan_outline_have = have_outline;
        if (have_outline) memcpy(scan_outline_latest, outline_xy, sizeof(outline_xy));
        scan_dec_tries++;
        scan_dec_total_ms += ms;
        if (ms > scan_dec_max_ms) scan_dec_max_ms = ms;
        if (found) {
            scan_dec_ok++;
            if (scan_payload_count == 4) {   // drop oldest: UI polls every tick
                memset(&scan_payload_queue[scan_payload_head], 0, sizeof(QrPayload));
                scan_payload_head = (scan_payload_head + 1) % 4;
                scan_payload_count--;
            }
            int tail = (scan_payload_head + scan_payload_count) % 4;
            scan_payload_queue[tail] = payload;
            scan_payload_count++;
            memset(&payload, 0, sizeof(payload));
        }
        pthread_mutex_unlock(&scan_dec_mtx);
        if (found)
            memset(&payload, 0, sizeof(payload));
    }
    return nullptr;
}

static bool scan_worker_start(int w, int h) {
    if (scan_dec_running)
        return true;
    if (scan_dec_fallback)
        return false;
    size_t need = size_t(w) * size_t(h);
    const size_t min_cap = size_t(1080) * 1280;
    if (need < min_cap)
        need = min_cap;
    for (int i = 0; i < 2; i++) {
        if (scan_dec_cap[i] < need) {
            if (scan_dec_buf[i]) {
                volatile uint8_t *v = scan_dec_buf[i];
                for (size_t k = 0; k < scan_dec_cap[i]; k++) v[k] = 0;
                free(scan_dec_buf[i]);
                scan_dec_buf[i] = nullptr;
                scan_dec_cap[i] = 0;
            }
            scan_dec_buf[i] = (uint8_t *)malloc(need);
            if (!scan_dec_buf[i]) {
                scan_dec_fallback = true;
                return false;
            }
            scan_dec_cap[i] = need;
        }
    }
    pthread_mutex_lock(&scan_dec_mtx);
    scan_dec_stop = false;
    scan_dec_ready[0] = scan_dec_ready[1] = false;
    scan_payload_head = scan_payload_count = 0;
    scan_finders_latest = 0;
    scan_outline_have = false;
    scan_dec_tries = scan_dec_ok = scan_dec_total_ms = scan_dec_max_ms = 0;
    pthread_mutex_unlock(&scan_dec_mtx);
    if (pthread_create(&scan_dec_thread, nullptr, scan_worker_fn, nullptr) != 0) {
        scan_dec_fallback = true;
        return false;
    }
    scan_dec_running = true;
    return true;
}

static void scan_worker_stop() {
    scan_dec_fallback = false;
    if (!scan_dec_running)
        return;
    pthread_mutex_lock(&scan_dec_mtx);
    scan_dec_stop = true;
    pthread_cond_broadcast(&scan_dec_cond);
    pthread_mutex_unlock(&scan_dec_mtx);
    pthread_join(scan_dec_thread, nullptr);
    scan_dec_running = false;
    pthread_mutex_lock(&scan_dec_mtx);
    for (int i = 0; i < 2; i++) {
        if (scan_dec_buf[i]) {
            volatile uint8_t *v = scan_dec_buf[i];
            for (size_t k = 0; k < scan_dec_cap[i]; k++) v[k] = 0;
            free(scan_dec_buf[i]);
            scan_dec_buf[i] = nullptr;
            scan_dec_cap[i] = 0;
        }
        scan_dec_ready[i] = false;
    }
    for (int i = 0; i < 4; i++)
        memset(&scan_payload_queue[i], 0, sizeof(QrPayload));
    scan_payload_head = scan_payload_count = 0;
    scan_outline_have = false;
    pthread_mutex_unlock(&scan_dec_mtx);
}

static void scan_worker_queue(const uint8_t *frame, int w, int h) {
    if (!scan_dec_running || !frame || w <= 0 || h <= 0)
        return;
    pthread_mutex_lock(&scan_dec_mtx);
    int idx = scan_dec_pending;
    size_t n = size_t(w) * size_t(h);
    if (scan_dec_buf[idx] && scan_dec_cap[idx] >= n) {
        memcpy(scan_dec_buf[idx], frame, n);
        scan_dec_w[idx] = w;
        scan_dec_h[idx] = h;
        scan_dec_ready[idx] = true;
        pthread_cond_signal(&scan_dec_cond);
    }
    pthread_mutex_unlock(&scan_dec_mtx);
}

static bool scan_poll_payload(QrPayload *out) {
    pthread_mutex_lock(&scan_dec_mtx);
    if (!scan_payload_count) {
        pthread_mutex_unlock(&scan_dec_mtx);
        return false;
    }
    *out = scan_payload_queue[scan_payload_head];
    memset(&scan_payload_queue[scan_payload_head], 0, sizeof(QrPayload));
    scan_payload_head = (scan_payload_head + 1) % 4;
    scan_payload_count--;
    pthread_mutex_unlock(&scan_dec_mtx);
    return true;
}

static int scan_finders_now() {
    if (scan_dec_running) {
        pthread_mutex_lock(&scan_dec_mtx);
        int f = scan_finders_latest;
        pthread_mutex_unlock(&scan_dec_mtx);
        return f;
    }
    return qrscan_finders();
}
#else
static int scan_finders_now() { return qrscan_finders(); }
#endif

// camera_off false: just the preview stops (reading a page takes more pictures)
static void scan_stop(bool camera_off = true) {
    if (scan_timer) lv_timer_delete(scan_timer);
    scan_timer = nullptr;
#ifdef GOLDFISH_NEXUS_TARGET
    scan_worker_stop();
    platform_camera_preview_active(false);
    scan_overlay_count = 0;
#endif
    platform_camera_zoom(false);   // Scan QR's; the next screen wants the whole view
    zoom_chip = nullptr;
    if (camera_off) platform_camera_stop();
    qrscan_free();
    qr_w = qr_h = 0;
    memset(preview_buf, 0, sizeof(preview_buf));
    memset(steady_ref, 0, sizeof(steady_ref));
    steady_have = false;
    hold_tip_focusing = false;
    armed = false;
}

static bool starts_with_ci(const QrPayload &p, const char *s) {
    size_t n = strlen(s);
    return p.len >= n && strncasecmp((const char *)p.data, s, n) == 0;
}

static bool looks_like_psbt(const QrPayload &p) {
    return starts_with_ci(p, "ur:crypto-psbt") || starts_with_ci(p, "cHNidP") || starts_with_ci(p, "B$") ||
           (p.len >= 5 && memcmp(p.data, "psbt\xff", 5) == 0);
}

static bool unread_said;        // the status is outline_show's "Can't read this QR yet"
static const char *scan_prompt;   // scan_msg's line before any status

static void scan_status(const char *msg, const char *sub, lv_color_t c) {
    unread_said = false;
    if (scan_hints) lv_obj_add_flag(scan_hints, LV_OBJ_FLAG_HIDDEN);
    if (shutter) lv_obj_add_flag(shutter, LV_OBJ_FLAG_HIDDEN);
    if (hold_tip) lv_obj_add_flag(hold_tip, LV_OBJ_FLAG_HIDDEN);
    if (armed) { armed = false; lv_arc_set_value(shutter_ring, 0); }   // a status ends the wait
    lv_obj_remove_flag(scan_msg, LV_OBJ_FLAG_HIDDEN);
    lv_obj_remove_flag(scan_sub, LV_OBJ_FLAG_HIDDEN);
    lv_label_set_text(scan_msg, msg);
    lv_obj_set_style_text_color(scan_msg, c, 0);
    lv_label_set_text(scan_sub, sub ? sub : "");
}

static void psbt_complete(const uint8_t *data, size_t len) {
    scan_stop();
    psbt_load(data, len, &review);
    ur_decoder_reset(&ur_dec);
    ui_goto(review.error == PSBT_OK ? UI_PSBT_OVERVIEW : UI_PSBT_ERROR);
}

static void handle_seed_payload(QrPayload &p) {
    SeedEntropy e;
    SeedQrResult r = seedqr_decode(p.data, p.len, p.mode == QR_MODE_BYTE, &e);
    bool is_psbt = looks_like_psbt(p);
    memset(&p, 0, sizeof(p));
    if (r == SEEDQR_OK) {
        scan_stop();
        loading_show();
        bool ok = wallet_load(e);
        seedqr_wipe(&e);
        ui_goto(ok ? UI_WALLET : UI_HOME);
        return;
    }
    seedqr_wipe(&e);
    if (r == SEEDQR_BAD_CHECKSUM || r == SEEDQR_BAD_WORD_INDEX) scan_status("Damaged QR", "The checksum is wrong", RED);
    else if (is_psbt) scan_status("That's a transaction", "Load your seed first", AMBER);
    else scan_status("No seed found", "This QR doesn't hold a seed", AMBER);
}

// A multisig descriptor shown to the scanner. It is only used once the user
// has checked it on the Multisig wallet screen (ms_confirmed). One wallet at a
// time: while one is in use the scanner doesn't take another (Leave multisig first).
static bool ms_confirmed;
static bool ms_scan;          // the scanner was opened from the Multisig screen: back there
bool ui_scanning_multisig() { return ms_scan; }
static bool pass_from_scan;   // Passphrase was opened from the scanner: back there
static bool pass_asked;       // the scanner asked about a passphrase already
// Where Passphrase goes back to, applied or not.
static UiScreen pass_back() { return pass_from_scan ? UI_SCAN : UI_WALLET; }

static void ms_passphrase_apply() {
    pass_from_scan = true;
    ui_goto(UI_PASSPHRASE);
}

static void descriptor_result(MsResult r) {
    if (r == MS_OK) {
        ms_confirmed = false;
        scan_stop();
        ur_decoder_reset(&ur_dec);
        ui_goto(UI_MULTISIG);
    } else if (r == MS_SAME) {
        ur_decoder_reset(&ur_dec);
        scan_status("Already in use", "This wallet is loaded", GREEN);
    } else if (r == MS_IN_USE) {
        ur_decoder_reset(&ur_dec);
        scan_status("A wallet is in use", "Leave it first: Options, Multisig", AMBER);
    } else if (r == MS_NOT_OURS) {
        scan_status("Wrong descriptor", "This seed isn't one of its keys", AMBER);
        // The device can't tell why; a passphrase not entered yet is the likely reason.
        if (!wallet_has_passphrase() && !pass_asked) {
            pass_asked = true;
            ask("Do you use a passphrase?", "This seed isn't one of the wallet's keys. Enter the passphrase, then scan again.",
                "Enter it", ms_passphrase_apply);
        }
    } else if (r == MS_NO_ORIGIN) {
        scan_status("Key fingerprint missing", "Re-add keys with fingerprints", AMBER);
    } else if (r == MS_UNSUPPORTED) {
        scan_status("Not supported yet", "Only wsh(sortedmulti) multisig", AMBER);
    } else if (r == MS_NOT_P2WSH) {
        scan_status("Not supported yet", "Only native segwit (P2WSH)", AMBER);
    } else {
        scan_status("Damaged descriptor", "Export it again", RED);
    }
}

// Plain text descriptor. False if the QR isn't one.
static bool handle_descriptor_text(const QrPayload &p) {
    MsResult r = multisig_load((const char *)p.data, p.len, false);
    if (r == MS_NOT_DESCRIPTOR) return false;
    descriptor_result(r);
    return true;
}

// How much of an animated QR has come in: the status and the bar.
static void ur_progress_show() {
    char m[32];
    snprintf(m, sizeof(m), "%d%% received", ur_decoder_percent(&ur_dec));
    scan_status(m, "Hold steady until it's done", ACCENT);
    lv_obj_remove_flag(scan_bar, LV_OBJ_FLAG_HIDDEN);
    lv_bar_set_value(scan_bar, ur_decoder_percent(&ur_dec), LV_ANIM_ON);
}

// A UR part: a transaction or a multisig descriptor.
static void handle_ur(QrPayload &p) {
    const uint8_t *payload; size_t plen;
    UrResult r = ur_decoder_add(&ur_dec, (const char *)p.data, p.len, &payload, &plen);
    if (r == UR_COMPLETE && ur_dec.type == UR_TYPE_PSBT) {
        psbt_complete(payload, plen);
    } else if (r == UR_COMPLETE) {
        MsResult m = ur_dec.type == UR_TYPE_OUTPUT ? multisig_load_ur_output(payload, plen, false)
                                                   : multisig_load((const char *)payload, plen, false);
        if (m != MS_NOT_DESCRIPTOR) descriptor_result(m);
        else scan_status("Nothing to sign or verify", "Show a transaction or an address", AMBER);
    } else if (r == UR_PROGRESS) {
        ur_progress_show();
    } else if (r == UR_WRONG_TYPE) {
        scan_status("Nothing to sign or verify", "Show a transaction or an address", AMBER);
    } else if (r == UR_TOO_BIG && starts_with_ci(p, "ur:crypto-psbt")) {
        // No use scanning on: say why on the error screen, with room for what to do.
        scan_stop();
        psbt_clear();
        memset(&review, 0, sizeof(review));
        review.error = PSBT_TOO_BIG;
        ur_decoder_reset(&ur_dec);
        ui_goto(UI_PSBT_ERROR);
    } else if (r == UR_TOO_BIG) {
        scan_status("Too big", "More than this signer takes", AMBER);
    }
}

// The wallet's one scanner: a transaction to sign, an address to verify, or a
// multisig descriptor. Each is told apart by its own format, so the order only
// decides which message a QR that is none of them gets.
static void handle_wallet_payload(QrPayload &p) {
    static uint8_t raw[sizeof(QrPayload::data) * 3 / 4];   // one QR of base64
    if (starts_with_ci(p, "ur:")) { handle_ur(p); return; }
    if (starts_with_ci(p, "cHNidP")) {
        // libwally wants a C string without line breaks: drop whitespace in place.
        size_t len = 0;
        for (size_t i = 0; i < p.len; i++)
            if (!isspace(p.data[i])) p.data[len++] = p.data[i];
        p.len = len;
        size_t n = 0;
        if (len < sizeof(p.data)) {
            p.data[len] = 0;
            if (wally_base64_to_bytes((const char *)p.data, 0, raw, sizeof(raw), &n) == WALLY_OK && n &&
                n <= sizeof(raw)) {
                psbt_complete(raw, n);
                return;
            }
        }
    }
    if (p.len >= 5 && memcmp(p.data, "psbt\xff", 5) == 0) { psbt_complete(p.data, p.len); return; }
    if (starts_with_ci(p, "B$")) { scan_status("BBQr not supported", "Export it as UR instead", AMBER); return; }
    if (handle_descriptor_text(p)) return;

    AddressParse r = address_parse(p.data, p.len, &check);
    if (r == ADDR_OK) {
        scan_stop();
        ui_goto(UI_VERIFY_RESULT);
        return;
    }
    if (r == ADDR_UNSUPPORTED) { scan_status("Not supported yet", "Only bc1q addresses for now", AMBER); return; }
    if (r == ADDR_NEEDS_DESCRIPTOR) { scan_status("Multisig address", "Scan the descriptor first", AMBER); return; }

    SeedEntropy e;
    bool seed = seedqr_decode(p.data, p.len, p.mode == QR_MODE_BYTE, &e) == SEEDQR_OK;
    seedqr_wipe(&e);
    if (seed) scan_status("That's a seed", "A seed is already loaded", AMBER);
    else scan_status("Nothing to sign or verify", "Show a transaction or an address", AMBER);
}

static void handle_confirm_payload(QrPayload &p);
static const char *const SEED_CROWDED = "More light, fill the view";   // PAGE_CROWDED

static bool cam_err;   // the scan screen is showing platform_camera_error()

#define SHUTTER 64
// Scan seed's shutter in place of a status, and the tip over the picture (none: hidden)
static void shutter_show(const char *tip) {
    unread_said = false;   // the status it takes the place of
    lv_obj_add_flag(scan_msg, LV_OBJ_FLAG_HIDDEN);
    lv_obj_add_flag(scan_sub, LV_OBJ_FLAG_HIDDEN);
    lv_obj_remove_flag(shutter, LV_OBJ_FLAG_HIDDEN);
    if (tip) lv_label_set_text(lv_obj_get_child(hold_tip, 0), tip);
    if (tip) lv_obj_remove_flag(hold_tip, LV_OBJ_FLAG_HIDDEN);
    else lv_obj_add_flag(hold_tip, LV_OBJ_FLAG_HIDDEN);
}

// The preview's mean change per pixel since the last frame (also one with a
// QR, so the first frame after it counts as a move); -1 on the first frame.
// Use a 4x4 block average and remove each frame's overall brightness: sensor
// grain and exposure settling then don't read as hand movement, while a moved
// page still does.
static int steady_step() {
    int k = 0, sum = 0;
    for (int by = 0; by < PREV_H; by += 4) {
        for (int bx = 0; bx < PREV_W; bx += 4, k++) {
            unsigned s = 0;
            for (int y = by; y < by + 4; y++) {
                const uint8_t *row = preview_buf + y * PREV_W;
                for (int x = bx; x < bx + 4; x++) s += row[x];
            }
            uint8_t v = uint8_t((s + 8) / 16);
            steady_cur[k] = v;
            sum += v;
        }
    }
    int mean = sum / k;
    if (!steady_have) {
        memcpy(steady_ref, steady_cur, (size_t)k);
        steady_ref_mean = mean;
        steady_have = true;
        return -1;
    }
    int diff = 0, changed = 0;
    for (int i = 0; i < k; i++) {
        int d = abs((int(steady_cur[i]) - mean) - (int(steady_ref[i]) - steady_ref_mean));
        diff += d;
        if (d > 12) changed++;
    }
    memcpy(steady_ref, steady_cur, (size_t)k);
    steady_ref_mean = mean;
    // A fraction of changed blocks (not a raw count) so sensor grain on the
    // 60x45 grid can't look like movement; a shifted page still changes most.
    return diff / k + changed * 100 / k;
}

// On the Nexus target, QR decoding runs continuously in the background; a
// real QR payload is handled when decoded.  Finder-pattern-only detections
// (quirc can see false finders in dense handwriting) must not throw away a
// written-page shutter tap.
static bool shutter_blocked_by_qr() {
#ifdef GOLDFISH_NEXUS_TARGET
    return false;
#else
    return scan_finders_now() != 0;
#endif
}

static void disarm() {
    armed = false;
    hold_tip_focusing = false;
    lv_arc_set_value(shutter_ring, 0);
    shutter_show(nullptr);
}

// The shutter, or a tap on the picture: armed, and a second tap disarms
void ui_shutter() {
    if (ui_current() != UI_SCAN_SEED || !scan_timer || cam_err) return;
    if (armed) { disarm(); return; }
    if (shutter_blocked_by_qr()) return;
    armed = true;
    armed_at = steady_since = lv_tick_get();
    hold_tip_focusing = camera_sweeping();
    shutter_show(hold_tip_focusing ? "Focusing" : SHUTTER_HOLD_TIP);
}

// A camera frame on Scan seed with no QR read. Armed: moving starts the
// wait over. Not armed: a status or a tip the view has moved off (no QR in
// it) gives way to the shutter again.
static void view_watch() {
    bool moved = steady_step() > STEADY_DIFF;
    if (armed) {
        if (shutter_blocked_by_qr()) disarm();
        else if (camera_sweeping()) {
            // Focus can take a few seconds; don't hold the steady ring, but
            // don't reset the tap's overall timeout (previous code reset
            // armed_at every frame and could stay in Focusing forever).
            steady_since = lv_tick_get();
            if (!hold_tip_focusing) {
                hold_tip_focusing = true;
                lv_label_set_text(lv_obj_get_child(hold_tip, 0), "Focusing");
            }
        } else {
            if (hold_tip_focusing) {
                hold_tip_focusing = false;
                lv_label_set_text(lv_obj_get_child(hold_tip, 0), SHUTTER_HOLD_TIP);
            }
            if (moved) steady_since = lv_tick_get();
        }
        return;
    }
    if (!moved || shutter_blocked_by_qr()) return;
    if (lv_obj_has_flag(shutter, LV_OBJ_FLAG_HIDDEN) || !lv_obj_has_flag(hold_tip, LV_OBJ_FLAG_HIDDEN)) shutter_show(nullptr);
}

// Armed, every tick (smoother than the camera's frames) once its frame, if
// any, has been looked at: the ring, from how long the view has held still,
// and the picture once it is full.
static void armed_tick() {
    if (st_frames == 0) { lv_arc_set_value(shutter_ring, 0); return; }   // camera not up yet
    const uint32_t elapsed = lv_tick_elaps(armed_at);
    const bool sweeping = camera_sweeping();
    if (sweeping && elapsed < ARM_MAX_MS + 2000) { lv_arc_set_value(shutter_ring, 0); return; }
    const uint32_t held = lv_tick_elaps(steady_since);
    const bool take = held >= ARM_STEADY_MS || elapsed >= (sweeping ? ARM_MAX_MS + 2000 : ARM_MAX_MS);
    lv_arc_set_value(shutter_ring, take ? 100 : int(held * 100 / ARM_STEADY_MS));
    if (take) ui_page_read();   // its status disarms, a picture or none
}


static void outline_show(bool read, int w, int h);
static uint32_t scan_last_ms;
#ifdef GOLDFISH_NEXUS_TARGET
static void scan_handle_payload_target(QrPayload &p) {
    if (scan_mode == SCAN_SEED) { steady_step(); handle_seed_payload(p); }
    else if (scan_mode == SCAN_WALLET) handle_wallet_payload(p);
    else handle_confirm_payload(p);
    memset(&p, 0, sizeof(p));
}

static void scan_tick_target() {
    QrPayload p;
    if (scan_poll_payload(&p)) {
        outline_show(true, qr_w, qr_h);
        st_codes++;
        qr_last_read = lv_tick_get();
        scan_handle_payload_target(p);
        return;
    }
    int w, h;
    const uint8_t *frame = platform_camera_frame(&w, &h);
    if (!frame) {
        const char *err = platform_camera_error();
        if (err && !cam_err) { scan_status("Camera error", err, RED); cam_err = true; }
        if (armed) armed_tick();
        return;
    }
    if (cam_err) { scan_status("Camera is back", "Show the QR again", TEXT); cam_err = false; }
    /* Native preview straight into fb0 (kern-style); falls back to the
     * LVGL preview image for non-square frames.  preview_buf is only a
     * cheap point-sampled copy for steady detection on this target: the
     * displayed picture is the full-resolution frame. */
    bool native = platform_camera_preview_present(frame, w, h);
    {
        // Small 4x4 area average for steady detection (the displayed preview
        // is the full native frame). Point sampling aliased sensor grain into
        // large frame-to-frame block changes, so "Hold still" never settled.
        const int iw = w >= 4 ? 4 : w, ih = h >= 4 ? 4 : h;
        int xoff[PREV_W];
        for (int x = 0; x < PREV_W; x++) {
            int sx = x * w / PREV_W - iw / 2;
            if (sx < 0) sx = 0;
            if (sx + iw > w) sx = w - iw;
            xoff[x] = sx * iw;
        }
        for (int y = 0; y < PREV_H; y++) {
            int sy = y * h / PREV_H - ih / 2;
            if (sy < 0) sy = 0;
            if (sy + ih > h) sy = h - ih;
            const uint8_t *rows[4];
            for (int k = 0; k < ih; k++) rows[k] = frame + size_t(sy + k) * w;
            uint8_t *o = preview_buf + y * PREV_W;
            for (int x = 0; x < PREV_W; x++) {
                const int sx = xoff[x] / iw;
                unsigned sum = 0;
                for (int k = 0; k < ih; k++) {
                    const uint8_t *p = rows[k] + sx;
                    for (int j = 0; j < iw; j++) sum += p[j];
                }
                o[x] = uint8_t(sum / (unsigned)(iw * ih));
            }
        }
    }
    (void)native;
    lv_obj_invalidate(preview_img);   // triggers the flush that blits the native frame
    st_frames++;
    if (st_frames == 1 && armed) {     // tapped before the first frame: count from now
        armed_at = steady_since = lv_tick_get();
        hold_tip_focusing = camera_sweeping();
        if (hold_tip_focusing) lv_label_set_text(lv_obj_get_child(hold_tip, 0), "Focusing");
    }

    bool queued = false;
    bool found = false;
    uint32_t dt = 0;
    if (scan_dec_running || scan_worker_start(w, h)) {
        scan_worker_queue(frame, w, h);
        queued = true;
        qr_w = w;
        qr_h = h;
    } else {
        if (w != qr_w || h != qr_h) {
            if (!qrscan_init(w, h)) { scan_status("Camera error", "Restart the device", RED); return; }
            qr_w = w; qr_h = h;
        }
        uint32_t t = lv_tick_get();
        found = qrscan_frame(frame, &p);
        dt = lv_tick_elaps(t);
        st_codes += found;
        int outline_xy[8];
        bool have_outline = qrscan_outline(outline_xy);
        pthread_mutex_lock(&scan_dec_mtx);
        scan_dec_tries++;
        scan_dec_ok += found ? 1 : 0;
        scan_dec_total_ms += dt;
        if (dt > scan_dec_max_ms) scan_dec_max_ms = dt;
        scan_finders_latest = qrscan_finders();
        scan_outline_have = have_outline;
        if (have_outline) memcpy(scan_outline_latest, outline_xy, sizeof(outline_xy));
        pthread_mutex_unlock(&scan_dec_mtx);
        if (found) {
            outline_show(true, w, h);
            qr_last_read = lv_tick_get();
            scan_handle_payload_target(p);
            return;
        }
    }
    outline_show(found, w, h);
    if (scan_mode != SCAN_SEED) {
        bool assist = !found && lv_tick_elaps(qr_last_read) >= ASSIST_MS;
        if (assist != qr_assist) platform_camera_long_exposure(qr_assist = assist);
    }
    if (lv_tick_elaps(st_t0) >= 1000) {
        uint32_t span = lv_tick_elaps(st_t0);
        unsigned long tries = 0, total = 0, mx = 0;
        pthread_mutex_lock(&scan_dec_mtx);
        tries = scan_dec_tries;
        total = scan_dec_total_ms;
        mx = scan_dec_max_ms;
        pthread_mutex_unlock(&scan_dec_mtx);
        unsigned long avg = tries ? total / tries : 0;
        (void)queued;
        lv_label_set_text_fmt(scan_stats, "%lu.%lu fps  %lu.%lu qr/s  %lu ms (%lu)",
                              (unsigned long)(st_frames * 1000 / span), (unsigned long)(st_frames * 10000 / span % 10),
                              (unsigned long)(st_codes * 1000 / span), (unsigned long)(st_codes * 10000 / span % 10),
                              avg, mx);
        st_t0 = lv_tick_get();
        st_frames = st_codes = 0;
    }
    if (scan_mode == SCAN_SEED) {
        view_watch();
        if (armed) armed_tick();
    }
}
#endif

static void scan_tick(lv_timer_t *) {
    if (ask_scrim) return;   // a question over the scanner: wait for the answer
#ifdef GOLDFISH_NEXUS_TARGET
    scan_tick_target();
    return;
#else
    int w, h;
    const uint8_t *frame = platform_camera_frame(&w, &h);
    if (!frame) {
        const char *err = platform_camera_error();
        if (err && !cam_err) { scan_status("Camera error", err, RED); cam_err = true; }
        if (armed) armed_tick();   // no new frame to judge: the wait goes on
        return;
    }
    if (cam_err) { scan_status("Camera is back", "Show the QR again", TEXT); cam_err = false; }
    if (w != qr_w || h != qr_h) {
        if (!qrscan_init(w, h)) { scan_status("Camera error", "Restart the device", RED); return; }
        qr_w = w; qr_h = h;
    }
    // Area-average the camera frame into the 240x180 preview.  Point
    // sampling a 1080-wide frame aliases the sensor's shot noise into
    // single logical pixels (blown up 4.5x by the display), which read as
    // heavy grain even though the full-res frame decodes and measures fine.
    for (int y = 0; y < PREV_H; y++) {
        int sy0 = (int)((long long)y * h / PREV_H);
        int sy1 = (int)((long long)(y + 1) * h / PREV_H);
        if (sy1 <= sy0) sy1 = sy0 + 1;
        if (sy1 > h) sy1 = h;
        for (int x = 0; x < PREV_W; x++) {
            int sx0 = (int)((long long)x * w / PREV_W);
            int sx1 = (int)((long long)(x + 1) * w / PREV_W);
            if (sx1 <= sx0) sx1 = sx0 + 1;
            if (sx1 > w) sx1 = w;
            unsigned sum = 0;
            int n = 0;
            for (int sy = sy0; sy < sy1; sy++) {
                const uint8_t *row = frame + (size_t)sy * w;
                for (int sx = sx0; sx < sx1; sx++) sum += row[sx];
                n += sx1 - sx0;
            }
            preview_buf[y * PREV_W + x] = (uint8_t)(sum / (unsigned)n);
        }
    }
    if (lv_tick_elaps(preview_last_ms) >= preview_period_ms) {
        preview_last_ms = lv_tick_get();
        lv_obj_invalidate(preview_img);
    }

    static QrPayload p;   // static: 3KB is a lot of stack on the RP2350
    uint32_t t = lv_tick_get();
    bool found = qrscan_frame(frame, &p);
    uint32_t dt = lv_tick_elaps(t);
    outline_show(found, w, h);
    st_frames++;
    st_codes += found;
    st_ms += dt;
    if (dt > st_max) st_max = dt;
    if (scan_mode != SCAN_SEED) {
        if (found) qr_last_read = lv_tick_get();
        bool assist = !found && lv_tick_elaps(qr_last_read) >= ASSIST_MS;
        if (assist != qr_assist) platform_camera_long_exposure(qr_assist = assist);
    }
    if (lv_tick_elaps(st_t0) >= 1000) {
        uint32_t span = lv_tick_elaps(st_t0);
        lv_label_set_text_fmt(scan_stats, "%lu.%lu fps  %lu.%lu qr/s  %lu ms (%lu)",
                              (unsigned long)(st_frames * 1000 / span), (unsigned long)(st_frames * 10000 / span % 10),
                              (unsigned long)(st_codes * 1000 / span), (unsigned long)(st_codes * 10000 / span % 10),
                              (unsigned long)(st_frames ? st_ms / st_frames : 0), (unsigned long)st_max);
        st_t0 = lv_tick_get();
        st_frames = st_codes = st_ms = st_max = 0;
    }
    if (!found) {
        if (scan_mode == SCAN_SEED) {
            view_watch();   // first: this frame's movement or QR counts before the picture is decided
            if (armed) armed_tick();
        }
        return;
    }
    if (scan_mode == SCAN_SEED) { steady_step(); handle_seed_payload(p); }
    else if (scan_mode == SCAN_WALLET) handle_wallet_payload(p);
    else handle_confirm_payload(p);
    memset(&p, 0, sizeof(p));
#endif
}

#ifdef GOLDFISH_NEXUS_TARGET
void ui_dev_scan_stats(char *out, size_t n) {
    unsigned long tries = 0, ok = 0, total = 0, mx = 0;
    int finders = 0;
    pthread_mutex_lock(&scan_dec_mtx);
    tries = scan_dec_tries;
    ok = scan_dec_ok;
    total = scan_dec_total_ms;
    mx = scan_dec_max_ms;
    finders = scan_dec_running ? scan_finders_latest : qrscan_finders();
    pthread_mutex_unlock(&scan_dec_mtx);
    snprintf(out, n, "frames=%u codes=%u dec=%lu/%lu avg=%lu max=%lu finders=%d dims=%dx%d",
             (unsigned)st_frames, (unsigned)st_codes, tries, ok,
             (unsigned long)(tries ? total / tries : 0), mx, finders, qr_w, qr_h);
}
void ui_dev_set_preview_ms(unsigned ms) { preview_period_ms = ms; }
#endif

static void page_flow_wipe();
static void page_tick(lv_timer_t *t);
static lv_timer_t *page_timer;

static void scan_back_cb(lv_event_t *) {
    if (scan_mode == SCAN_SEED && page_timer) {   // finding the words: cancel, the live camera again
        page_flow_wipe();
        ui_goto(UI_SCAN_SEED);
        return;
    }
    scan_stop();
    ur_decoder_reset(&ur_dec);
    ui_goto(scan_mode == SCAN_SEED ? UI_HOME : scan_mode == SCAN_CONFIRM ? UI_BACKUP_BLOCK
            : ms_scan ? UI_MULTISIG_OPTIONS : UI_WALLET);
}

// The QR the camera sees, outlined on the preview where it is, as in Dove's
// scanner: amber while it can't be read yet (too far, blurred, moving), green
// once it was read. The camera gives a few frames a second and a code comes
// and goes between them, so the outline (and its green) is kept
// OUTLINE_HOLD_MS past the last frame that had it. A code seen for UNREAD_MS
// without a read gets a status under the picture that says so and what to
// do; it goes when the code is read or leaves the view.
#define OUTLINE_HOLD_MS 600
#define UNREAD_MS 1500
static lv_obj_t *outline;
static lv_point_precise_t outline_pts[5];
static bool outline_read;
static uint32_t outline_seen, outline_read_at, unread_since;
static bool unread_have;

static void unread_clear() {
    if (!unread_said) return;
    unread_said = false;
    if (scan_mode == SCAN_SEED) { shutter_show(nullptr); return; }   // the shutter again, in its place
    // an animated QR part way in (the decoder's word: the bar can outlast it): its progress again
    if (scan_mode == SCAN_WALLET && ur_dec.seq_len && ur_dec.found < ur_dec.seq_len) { ur_progress_show(); return; }
    lv_label_set_text(scan_msg, scan_prompt);
    lv_obj_set_style_text_color(scan_msg, TEXT, 0);
    lv_label_set_text(scan_sub, "");
    if (scan_hints && lv_obj_has_flag(scan_stats, LV_OBJ_FLAG_HIDDEN)) lv_obj_remove_flag(scan_hints, LV_OBJ_FLAG_HIDDEN);
}

static bool scan_outline_get(int xy[8]) {
#ifdef GOLDFISH_NEXUS_TARGET
    pthread_mutex_lock(&scan_dec_mtx);
    bool have = scan_outline_have;
    if (have) memcpy(xy, scan_outline_latest, sizeof(scan_outline_latest));
    pthread_mutex_unlock(&scan_dec_mtx);
    return have;
#else
    return qrscan_outline(xy);
#endif
}

static void outline_show(bool read, int w, int h) {
    int xy[8];
    if (!scan_outline_get(xy)) {
        if (lv_tick_elaps(outline_seen) >= OUTLINE_HOLD_MS) {
            lv_obj_add_flag(outline, LV_OBJ_FLAG_HIDDEN);
            unread_have = false;
            unread_clear();
        }
        return;
    }
    outline_seen = lv_tick_get();
    if (read) {
        unread_have = false;
        unread_clear();   // before the read's own status, if it has one
    } else if (!unread_have) {
        unread_have = true;
        unread_since = outline_seen;
    } else if (!unread_said && lv_tick_elaps(unread_since) >= UNREAD_MS) {
        scan_status("Can't read this QR yet", "Move closer and hold steady", AMBER);
        unread_said = true;
    }
    if (read) outline_read_at = outline_seen;
    else if (outline_read && lv_tick_elaps(outline_read_at) < OUTLINE_HOLD_MS) read = true;
    outline_read = read;
    lv_obj_set_style_line_color(outline, read ? GREEN : AMBER, 0);
    for (int i = 0; i < 5; i++) {
        outline_pts[i].x = xy[i % 4 * 2] * PREV_W / w;
        outline_pts[i].y = xy[i % 4 * 2 + 1] * PREV_H / h;
    }
    lv_line_set_points(outline, outline_pts, 5);
    lv_obj_remove_flag(outline, LV_OBJ_FLAG_HIDDEN);
}

// Viewfinder corner brackets around the target area of the preview.
static void corners(lv_obj_t *parent, int cx, int cy, int cw, int ch) {
    const int L = 22, T = 3;
    for (int i = 0; i < 4; i++) {
        int sx = (i & 1) ? 1 : -1, sy = (i & 2) ? 1 : -1;
        int x0 = cx + sx * cw / 2, y0 = cy + sy * ch / 2;
        for (int k = 0; k < 2; k++) {
            lv_obj_t *a = lv_obj_create(parent);
            lv_obj_remove_style_all(a);
            lv_obj_set_style_bg_color(a, ACCENT, 0);
            lv_obj_set_style_bg_opa(a, LV_OPA_COVER, 0);
            lv_obj_set_style_radius(a, 2, 0);
            int w = k ? T : L, hh = k ? L : T;
            lv_obj_set_size(a, w, hh);
            lv_obj_set_pos(a, sx < 0 ? x0 : x0 - w, sy < 0 ? y0 : y0 - hh);
#ifdef GOLDFISH_NEXUS_TARGET
            lv_obj_update_layout(a);
            scan_overlay_add(lv_obj_get_x(a), lv_obj_get_y(a), w, hh);
#endif
        }
    }
}

// preview_buf on screen, under the top bar. A screen that shows it takes it
// back from the word reader (reads fail until it's set up again), so the
// picture is never the reader's working memory.
static void preview_image(lv_obj_t *scr) {
    if (word_reader_holds(preview_buf)) word_reader_free();
    preview_dsc.header.magic = LV_IMAGE_HEADER_MAGIC;
    preview_dsc.header.cf = LV_COLOR_FORMAT_L8;
    preview_dsc.header.w = PREV_W;
    preview_dsc.header.h = PREV_H;
    preview_dsc.header.stride = PREV_W;
    preview_dsc.data_size = sizeof(preview_buf);
    preview_dsc.data = preview_buf;
    preview_img = lv_image_create(scr);
    lv_image_set_src(preview_img, &preview_dsc);
    lv_obj_set_pos(preview_img, 0, BAR);
    outline = lv_line_create(scr);   // over the picture, under everything else on it
    lv_obj_remove_flag(outline, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_flag(outline, LV_OBJ_FLAG_HIDDEN);
    lv_obj_set_pos(outline, 0, BAR);
    lv_obj_set_size(outline, PREV_W, PREV_H);
    lv_obj_set_style_line_width(outline, 3, 0);
    lv_obj_set_style_line_rounded(outline, true, 0);
    outline_read = unread_have = unread_said = false;
}

void ui_scan_zoom() {
    if (!zoom_chip) return;   // only Scan QR has it
    platform_camera_zoom(qr_zoomed = !qr_zoomed);
    lv_label_set_text(lv_obj_get_child(zoom_chip, 0), qr_zoomed ? "2x" : "1x");
}

static void build_scan(ScanMode mode) {
    scan_mode = mode;
#ifdef GOLDFISH_NEXUS_TARGET
    scan_overlay_count = 0;
#endif
    preview_last_ms = lv_tick_get() - 1000;
    scan_last_ms = lv_tick_get() - 1000;
    cam_err = false;
    armed = false;
    bool seed = mode == SCAN_SEED;
    platform_camera_long_exposure(seed);   // a seed holds still; animated QRs need a short shutter
    qr_assist = qr_zoomed = false;
    qr_last_read = lv_tick_get();
    platform_camera_zoom(false);
    if (mode == SCAN_WALLET) ur_decoder_reset(&ur_dec);
    lv_obj_t *scr = screen();
    static const char *titles[] = {"Scan seed", "Scan", "Check card"};
    // The title says what is scanned; one line says what to do. The second
    // line stays empty until there is something to report. Scan seed shows
    // its shutter instead of both lines, until a status. The wallet's scanner
    // says what it takes instead, until a status.
    static const char *prompts[] = {"", "", "Let's check it matches"};
    lv_obj_t *bar = topbar(scr, titles[mode], scan_back_cb);
    // Turns the picture around, for a camera module that sits the other way
    // up from the kit's: in the bar, opposite the back arrow and like it. Not
    // while a page is read: the words are found on the still and cut from
    // the pictures after it, which must come the same way up.
    lv_obj_t *rot = lv_button_create(bar);
    lv_obj_remove_style_all(rot);
    lv_obj_set_size(rot, 44, 44);
    lv_obj_align(rot, LV_ALIGN_RIGHT_MID, -4, 2);
    lv_obj_set_ext_click_area(rot, 12);
    lv_obj_add_event_cb(rot, [](lv_event_t *) { if (!page_timer) platform_camera_rotate(); }, LV_EVENT_CLICKED, nullptr);
    lv_obj_center(text(rot, ICON_ROTATE, &icons_17, TEXT_2));
    preview_image(scr);
#ifdef GOLDFISH_NEXUS_TARGET
    platform_camera_preview_active(true);
#endif
    st_t0 = lv_tick_get();
    st_frames = st_codes = st_ms = st_max = 0;
    scan_stats = text(scr, "", &inter_13, TEXT_3, LV_TEXT_ALIGN_CENTER);
    lv_obj_align(scan_stats, LV_ALIGN_BOTTOM_MID, 0, -22);
    lv_obj_add_flag(scan_stats, LV_OBJ_FLAG_HIDDEN);
    lv_obj_add_flag(preview_img, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_event_cb(preview_img, [](lv_event_t *) {
        if (lv_obj_has_flag(scan_stats, LV_OBJ_FLAG_HIDDEN)) lv_obj_remove_flag(scan_stats, LV_OBJ_FLAG_HIDDEN);
        else lv_obj_add_flag(scan_stats, LV_OBJ_FLAG_HIDDEN);
        if (scan_hints) lv_obj_add_flag(scan_hints, LV_OBJ_FLAG_HIDDEN);   // it would sit under the readout
    }, LV_EVENT_LONG_PRESSED, nullptr);
    // Tap on the picture (not the zoom chip) triggers a fresh AE/AF on every
    // scanner.  Scan seed's shutter disc below the picture is the capture
    // button; a tap on the picture itself no longer arms the shutter.
    lv_obj_add_event_cb(preview_img, [](lv_event_t *) { platform_camera_trigger(); }, LV_EVENT_SHORT_CLICKED, nullptr);
    zoom_chip = nullptr;
    if (!seed) {
        zoom_chip = chip(scr, "1x", TEXT, SURFACE);
        lv_obj_update_layout(zoom_chip);   // between the corner marks, mid right
        lv_obj_align(zoom_chip, LV_ALIGN_TOP_RIGHT, -6, BAR + (PREV_H - lv_obj_get_height(zoom_chip)) / 2);
        lv_obj_add_flag(zoom_chip, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_ext_click_area(zoom_chip, 10);
        lv_obj_add_event_cb(zoom_chip, [](lv_event_t *) { ui_scan_zoom(); }, LV_EVENT_CLICKED, nullptr);
#ifdef GOLDFISH_NEXUS_TARGET
        lv_obj_update_layout(zoom_chip);
        scan_overlay_add(lv_obj_get_x(zoom_chip), lv_obj_get_y(zoom_chip),
                         lv_obj_get_width(zoom_chip), lv_obj_get_height(zoom_chip));
#endif
    }
    // a seed: a square as tall as the preview (a QR, or a written page, is still read anywhere in the picture)
    if (seed) corners(scr, W / 2, BAR + PREV_H / 2, PREV_H - 16, PREV_H - 16);
    else corners(scr, W / 2, BAR + PREV_H / 2, 150, 150);

    scan_msg = text(scr, scan_prompt = prompts[mode], &inter_17_semi, TEXT, LV_TEXT_ALIGN_CENTER);
    lv_obj_align(scan_msg, LV_ALIGN_TOP_MID, 0, BAR + PREV_H + (seed ? 18 : 14));
    scan_sub = text(scr, "", &inter_13, TEXT_3, LV_TEXT_ALIGN_CENTER);
    // one line each, kept off the screen edge: status texts are written to fit, this only catches a slip
    lv_obj_t *lines[] = {scan_msg, scan_sub};
    for (lv_obj_t *l : lines) {
        lv_obj_set_width(l, CW);
        lv_label_set_long_mode(l, LV_LABEL_LONG_DOT);
    }
    lv_obj_align(scan_sub, LV_ALIGN_TOP_MID, 0, BAR + PREV_H + (seed ? 44 : 40));
    scan_hints = nullptr;
    shutter = hold_tip = nullptr;
    if (seed) {
        // a camera's shutter: an accent disc in a ring that fills, once tapped, as the view holds still
        shutter = lv_obj_create(scr);
        lv_obj_remove_style_all(shutter);
        lv_obj_remove_flag(shutter, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_size(shutter, SHUTTER, SHUTTER);
        lv_obj_set_style_radius(shutter, LV_RADIUS_CIRCLE, 0);
        lv_obj_set_ext_click_area(shutter, 8);
        lv_obj_align(shutter, LV_ALIGN_TOP_MID, 0, BAR + PREV_H + (H - BAR - PREV_H - SHUTTER) / 2);
        shutter_ring = lv_arc_create(shutter);
        lv_obj_remove_style_all(shutter_ring);
        lv_obj_remove_flag(shutter_ring, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_size(shutter_ring, SHUTTER, SHUTTER);
        lv_arc_set_rotation(shutter_ring, 270);
        lv_arc_set_bg_angles(shutter_ring, 0, 360);
        lv_arc_set_range(shutter_ring, 0, 100);
        lv_arc_set_value(shutter_ring, 0);
        lv_obj_set_style_arc_width(shutter_ring, 4, LV_PART_MAIN);
        lv_obj_set_style_arc_color(shutter_ring, SURFACE_2, LV_PART_MAIN);
        lv_obj_set_style_arc_width(shutter_ring, 4, LV_PART_INDICATOR);
        lv_obj_set_style_arc_color(shutter_ring, ACCENT, LV_PART_INDICATOR);
        lv_obj_set_style_arc_rounded(shutter_ring, false, LV_PART_INDICATOR);
        lv_obj_t *disc = lv_obj_create(shutter);
        lv_obj_remove_style_all(disc);
        lv_obj_remove_flag(disc, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_size(disc, SHUTTER - 14, SHUTTER - 14);
        lv_obj_set_style_radius(disc, LV_RADIUS_CIRCLE, 0);
        lv_obj_set_style_bg_color(disc, ACCENT, 0);
        lv_obj_set_style_bg_opa(disc, LV_OPA_COVER, 0);
        lv_obj_center(disc);
        lv_obj_center(text(disc, ICON_CAMERA, &icons_34, BG, LV_TEXT_ALIGN_CENTER));
        lv_obj_add_flag(disc, LV_OBJ_FLAG_EVENT_BUBBLE);
        // the disc goes pale under the finger
        auto press = [](lv_event_t *e) {
            bool down = lv_event_get_code(e) == LV_EVENT_PRESSED;
            lv_obj_set_style_bg_color(lv_obj_get_child(shutter, 1), down ? ACCENT_DIM : ACCENT, 0);
        };
        lv_obj_add_event_cb(shutter, press, LV_EVENT_PRESSED, nullptr);
        lv_obj_add_event_cb(shutter, press, LV_EVENT_RELEASED, nullptr);
        lv_obj_add_event_cb(shutter, press, LV_EVENT_PRESS_LOST, nullptr);
        lv_obj_add_event_cb(shutter, [](lv_event_t *) { ui_shutter(); }, LV_EVENT_CLICKED, nullptr);
        // the tip: a pill over the foot of the picture
        hold_tip = lv_obj_create(scr);
        lv_obj_remove_style_all(hold_tip);
        lv_obj_remove_flag(hold_tip, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_size(hold_tip, LV_SIZE_CONTENT, 32);
        lv_obj_set_style_pad_hor(hold_tip, 16, 0);
        lv_obj_set_style_radius(hold_tip, LV_RADIUS_CIRCLE, 0);
        lv_obj_set_style_bg_color(hold_tip, BG, 0);
        lv_obj_set_style_bg_opa(hold_tip, LV_OPA_80, 0);
        lv_obj_t *tip = text(hold_tip, "", &inter_17_semi, TEXT, LV_TEXT_ALIGN_CENTER);
        lv_obj_set_style_max_width(tip, CW, 0);   // tips are written to fit; this only keeps a slip on screen
        lv_obj_center(tip);
#ifdef GOLDFISH_NEXUS_TARGET
        lv_obj_align(hold_tip, LV_ALIGN_TOP_MID, 0, BAR + PREV_H + 6);   // below the native preview rect
#else
        lv_obj_align(hold_tip, LV_ALIGN_TOP_MID, 0, BAR + PREV_H - 44);   // low, off the words a page fits between the corners
#endif
        lv_obj_add_flag(hold_tip, LV_OBJ_FLAG_HIDDEN);
        lv_obj_add_flag(scan_msg, LV_OBJ_FLAG_HIDDEN);   // until a status
        lv_obj_add_flag(scan_sub, LV_OBJ_FLAG_HIDDEN);
    }
    if (mode == SCAN_WALLET) {
        pass_asked = false;
        scan_hints = text(scr, ms_scan ? "The wallet's QR\nfrom your wallet app" : "Transactions, addresses\nand multisig wallets",
                          &inter_15, TEXT_2, LV_TEXT_ALIGN_CENTER);
        lv_obj_align(scan_hints, LV_ALIGN_TOP_MID, 0, BAR + PREV_H + 16);
    }

    scan_bar = lv_bar_create(scr);
    lv_obj_set_size(scan_bar, CW, 4);
    lv_bar_set_range(scan_bar, 0, 100);
    lv_obj_set_style_bg_color(scan_bar, SURFACE_2, LV_PART_MAIN);
    lv_obj_set_style_bg_color(scan_bar, ACCENT, LV_PART_INDICATOR);
    lv_obj_align(scan_bar, LV_ALIGN_BOTTOM_MID, 0, -14);
    lv_obj_add_flag(scan_bar, LV_OBJ_FLAG_HIDDEN);

#ifdef GOLDFISH_NEXUS_TARGET
    platform_camera_preview_overlays(&scan_overlay_rects[0][0], scan_overlay_count);
#endif
    show(scr);
    // often: the camera has the next frame under way, the tick only collects it
#ifdef GOLDFISH_NEXUS_TARGET
    scan_timer = lv_timer_create(scan_tick, 10, nullptr);
#else
    scan_timer = lv_timer_create(scan_tick, 30, nullptr);
#endif
}

// ---------------------------------------------------------------- seed screens
// Small quiet text button, e.g. for destructive actions that shouldn't compete
// with the main action. Red only appears on the confirmation screen.
static lv_obj_t *quiet_link(lv_obj_t *parent, const char *s, lv_event_cb_t cb, void *ud) {
    lv_obj_t *b = lv_button_create(parent);
    lv_obj_remove_style_all(b);
    lv_obj_set_size(b, LV_SIZE_CONTENT, 36);
    lv_obj_set_style_pad_hor(b, 12, 0);
    lv_obj_set_style_radius(b, 10, 0);
    lv_obj_set_style_bg_color(b, SURFACE_2, LV_STATE_PRESSED);
    lv_obj_set_style_bg_opa(b, LV_OPA_COVER, LV_STATE_PRESSED);
    lv_obj_add_event_cb(b, cb, LV_EVENT_CLICKED, ud);
    lv_obj_t *l = text(b, s, &inter_13, TEXT_3);
    lv_obj_center(l);
    return b;
}

// Home once a seed is loaded, with the same shape as Home before one: the
// logo and a title on top, the fingerprint to check against the wallet app,
// the everyday action as the primary button at the bottom, everything else
// one step away.
static void build_wallet() {
    lv_obj_t *scr = screen();
    home_menu_button(scr);
    lv_obj_t *bat = battery_indicator(scr);
    lv_obj_align(bat, LV_ALIGN_TOP_LEFT, 8, 6);
    bool pass = wallet_has_passphrase();
    const MsInfo *ms = multisig_info();   // a multisig wallet is loaded for this seed
    uint8_t wfp[4];
    wallet_fingerprint(wfp);
    bool child = loaded_child[0] && !memcmp(wfp, loaded_child_fp, 4);
    const char *note = fresh_backup ? (pass ? "Backup checked. The card has no passphrase."
                                            : "Backup checked. Write the fingerprint on your card.")
                                    : nullptr;
    fresh_backup = false;
    // Chips and a backup note together don't fit under the logo: drop it.
    int y = (pass || ms || child) && note ? -44 : 0;
    if (!y) {
        lv_obj_t *logo = lv_image_create(scr);
        lv_image_set_src(logo, &goldfish_logo);
        lv_obj_align(logo, LV_ALIGN_TOP_MID, 0, 18);
    }
    lv_obj_align(text(scr, "Ready to sign", &rethink_24, TEXT), LV_ALIGN_TOP_MID, 0, y + 80);
    char fp[9], spaced[12];
    wallet_fingerprint_hex(fp);
    snprintf(spaced, sizeof(spaced), "%.4s %.4s", fp, fp + 4);
    lv_obj_align(fingerprint_pill(scr, spaced), LV_ALIGN_TOP_MID, 0, y + 118);

    // What the fingerprint stands for, when it isn't just the seed; otherwise
    // what happens to it.
    y += 160;
    if (pass || ms || child) {
        lv_obj_t *row = lv_obj_create(scr);
        lv_obj_remove_style_all(row);
        lv_obj_set_size(row, LV_SIZE_CONTENT, LV_SIZE_CONTENT);
        lv_obj_set_flex_flow(row, LV_FLEX_FLOW_ROW);
        lv_obj_set_style_pad_column(row, 6, 0);
        if (child) {
            char tag[24];
            snprintf(tag, sizeof(tag), ICON_KEY " CHILD #%s", loaded_child);
            chip(row, tag, ACCENT, ACCENT_DIM);
        }
        if (pass) chip(row, ICON_SHIELD " PASSPHRASE", ACCENT, ACCENT_DIM);
        if (ms) {
            char tag[24];
            snprintf(tag, sizeof(tag), ICON_USERS " %d OF %d", ms->m, ms->n);
            chip(row, tag, ACCENT, ACCENT_DIM);
        }
        lv_obj_align(row, LV_ALIGN_TOP_MID, 0, y - 4);
        y += 28;
    } else if (!note) {
        note = "Forgotten when you unplug.";
    }
    if (note) lv_obj_align(para(scr, note, &inter_13, TEXT_3), LV_ALIGN_TOP_MID, 0, y);

    lv_obj_t *opts = btn_ghost(scr, ICON_WALLET "   Wallet options", go_cb, GO(UI_WALLET_OPTIONS), TEXT);
    lv_obj_set_height(opts, 48);
    lv_obj_set_style_bg_opa(opts, LV_OPA_COVER, 0);
    lv_obj_align(opts, LV_ALIGN_BOTTOM_MID, 0, -M - 48 - 8);
    lv_obj_align(btn_primary(scr, ICON_CAMERA "   Scan QR", go_cb, GO(UI_SCAN)), LV_ALIGN_BOTTOM_MID, 0, -M);
    show(scr);
}

// ---------------------------------------------------------------- passphrase
// BIP-39 passphrase, typed after the seed is loaded. The keyboard only has
// printable ASCII, which NFKD leaves as it is, so the bytes go to PBKDF2 as
// typed. The text lives in pass_buf until OK or until the screen is left
// (ui_goto wipes it); after that only the derived key remains.
constexpr int PASS_MAX = 64, PASS_COLS = 18;   // 4 lines of mono_16 in the field
constexpr int PASS_COLS_TURNED = 26;           // turned: the confirmation is wider, 3 lines
static char pass_buf[PASS_MAX + 1];
static char txt_pass[PASS_MAX + 8];            // as shown: line breaks and the cursor
static char txt_ask[PASS_MAX + 8];             // as shown on the confirmation: line breaks only
static bool pass_hidden;
static int pass_layer;                         // index into pass_maps
static lv_obj_t *pass_field, *pass_note, *pass_kb, *pass_toggle, *pass_clear;
static lv_obj_t *pass_line;                    // turned: the one line the text runs in,
static int pass_room;                          // and the field's width inside
static const char *const pass_maps[4][36] = {
    {"q", "w", "e", "r", "t", "y", "u", "i", "o", "p", "\n",
     "a", "s", "d", "f", "g", "h", "j", "k", "l", "\n",
     "z", "x", "c", "v", "b", "n", "m", "Del", "\n",
     "ABC", "123", "space", "OK", ""},
    {"Q", "W", "E", "R", "T", "Y", "U", "I", "O", "P", "\n",
     "A", "S", "D", "F", "G", "H", "J", "K", "L", "\n",
     "Z", "X", "C", "V", "B", "N", "M", "Del", "\n",
     "abc", "123", "space", "OK", ""},
    {"1", "2", "3", "4", "5", "6", "7", "8", "9", "0", "\n",
     "-", "/", ":", ";", "(", ")", "$", "&", "@", "\"", "\n",
     ".", ",", "?", "!", "'", "#", "_", "Del", "\n",
     "abc", "#+=", "space", "OK", ""},
    {"[", "]", "{", "}", "<", ">", "\n",
     "%", "^", "*", "+", "=", "\n",
     "|", "\\", "~", "`", "Del", "\n",
     "abc", "123", "space", "OK", ""},
};

static void pass_wipe() {
    secure_zero(pass_buf, sizeof(pass_buf));
    secure_zero(txt_pass, sizeof(txt_pass));
    secure_zero(txt_ask, sizeof(txt_ask));
    pass_layer = 0;                            // pass_hidden stays as the user set it
}

static void pass_refresh() {
    int n = (int)strlen(pass_buf), o = 0;
    for (int i = 0; i <= n; i++) {             // one cell per character, then the cursor
        if (i && i % PASS_COLS == 0 && !landscape) txt_pass[o++] = '\n';
        txt_pass[o++] = i == n ? '_' : pass_hidden ? '*' : pass_buf[i];
    }
    txt_pass[o] = 0;
    lv_label_set_text_static(pass_field, txt_pass);
    if (landscape) {
        // One line beside Clear (and "Full"): its end stays in view, the start runs out on the left.
        lv_obj_remove_flag(pass_line, LV_OBJ_FLAG_HIDDEN);
        int room = pass_room - (n == PASS_MAX ? 76 : n ? 44 : 0);
        lv_obj_set_width(pass_line, room);
        bool fits = lv_text_get_width(txt_pass, o, &mono_16, 0) <= room;
        lv_obj_align(pass_field, fits ? LV_ALIGN_LEFT_MID : LV_ALIGN_RIGHT_MID, 0, 0);
        if (n == PASS_MAX) lv_label_set_text(pass_note, "Full");
        // Empty: only what OK would do; what can be typed the keys already show (it took two lines here).
        else lv_label_set_text(pass_note, n || !wallet_has_passphrase() ? "" : "Leave empty to remove it");
        lv_obj_set_width(pass_note, n ? LV_SIZE_CONTENT : pass_room - 14);   // empty: after the cursor
        lv_obj_align(pass_note, n ? LV_ALIGN_RIGHT_MID : LV_ALIGN_LEFT_MID, n ? -44 : 14, 0);
        if (n) lv_obj_remove_flag(pass_clear, LV_OBJ_FLAG_HIDDEN);
        else lv_obj_add_flag(pass_clear, LV_OBJ_FLAG_HIDDEN);
        lv_label_set_text(lv_obj_get_child(pass_toggle, 0), pass_hidden ? ICON_EYE_OFF : ICON_EYE);
        return;
    }
    // Bottom line of the field: what an empty passphrase does, or that it's full.
    if (n == PASS_MAX) lv_label_set_text(pass_note, "Full");   // short: it shares the last line with Clear
    else lv_label_set_text(pass_note, n ? "" : wallet_has_passphrase() ? "Leave empty to remove it"
                                                                        : "Letters, digits and symbols");
    lv_obj_align(pass_note, n ? LV_ALIGN_BOTTOM_RIGHT : LV_ALIGN_BOTTOM_LEFT, n ? -48 : 0, 0);
    if (n) lv_obj_remove_flag(pass_clear, LV_OBJ_FLAG_HIDDEN);   // beside it, right of the last line
    else lv_obj_add_flag(pass_clear, LV_OBJ_FLAG_HIDDEN);
    lv_label_set_text(lv_obj_get_child(pass_toggle, 0), pass_hidden ? ICON_EYE_OFF : ICON_EYE);
}

static void pass_set_layer(int layer) {
    pass_layer = layer;
    const char *const *map = pass_maps[layer];
    lv_buttonmatrix_set_map(pass_kb, map);
    // Wider keys for everything that isn't a single character; OK looks like a
    // primary button. Every key acts on release and none repeats while held: a
    // repeating letter would add characters unnoticed, a repeating Del would
    // take more than was meant (Clear empties the field), a repeating layer
    // key would flip layers, and an OK touched by mistake can be slid off.
    // Every key gets the popover (KB_CHAR).
    static lv_buttonmatrix_ctrl_t ctrl[36];
    int b = 0;
    for (int i = 0; map[i][0]; i++) {
        if (!strcmp(map[i], "\n")) continue;
        bool key = map[i][1] != 0;
        int c = !key ? 1 : !strcmp(map[i], "space") ? 4 : !strcmp(map[i], "OK") ? 2 | LV_BUTTONMATRIX_CTRL_CHECKED : 2;
        c |= KB_CHAR;
        ctrl[b++] = lv_buttonmatrix_ctrl_t(c);
    }
    lv_buttonmatrix_set_ctrl_map(pass_kb, ctrl);
}

// "Use" / "Remove" on the confirmation: derive the key.
static void pass_apply() {
    if (ui_current() != UI_PASSPHRASE) return;
    secure_zero(txt_ask, sizeof(txt_ask));
    loading_show();
    if (wallet_set_passphrase(pass_buf)) { ui_goto(pass_back()); return; }   // wipes pass_buf
    loading_hide();
    pass_refresh();                            // the old key is still loaded: say so, keep the text
    lv_label_set_text(pass_note, "Couldn't apply it. Try again.");
    if (landscape) lv_obj_set_width(pass_note, pass_room);   // two lines
    lv_obj_align(pass_note, landscape ? LV_ALIGN_LEFT_MID : LV_ALIGN_BOTTOM_LEFT, 0, 0);
    lv_obj_add_flag(pass_clear, LV_OBJ_FLAG_HIDDEN);   // the note takes the whole line; a key brings Clear back
    if (landscape) lv_obj_add_flag(pass_line, LV_OBJ_FLAG_HIDDEN);   // and the text's, which is the only one
}

void ui_passphrase_key(const char *k) {
    if (ui_current() != UI_PASSPHRASE) return;
    size_t n = strlen(pass_buf);
    if (!strcmp(k, "OK")) {
        if (!n && !wallet_has_passphrase()) { ui_goto(pass_back()); return; }   // nothing to change
        // Every passphrase is valid and gives a wallet, so a typo can't be told
        // from the right one afterwards: the text to check, shown whatever
        // the eye says, before the key is derived.
        if (!n) { ask("Remove the passphrase?", "Back to the wallet of the seed alone.", "Remove", pass_apply); return; }
        int o = 0, cols = landscape ? PASS_COLS_TURNED : PASS_COLS;
        for (size_t i = 0; i < n; i++) {
            if (i && i % cols == 0) txt_ask[o++] = '\n';
            txt_ask[o++] = pass_buf[i];
        }
        txt_ask[o] = 0;
        char body[96];
        snprintf(body, sizeof(body), "%d character%s. A typo gives another wallet, with nothing in it.", (int)n, n == 1 ? "" : "s");
        ask("Use this passphrase?", body, "Use", pass_apply, false, txt_ask);
        return;
    }
    if (!strcmp(k, "Del")) { if (n) pass_buf[n - 1] = 0; }
    else if (!strcmp(k, "Clear")) secure_zero(pass_buf, sizeof(pass_buf));
    else if (!strcmp(k, "abc")) pass_set_layer(0);
    else if (!strcmp(k, "ABC")) pass_set_layer(1);
    else if (!strcmp(k, "123")) pass_set_layer(2);
    else if (!strcmp(k, "#+=")) pass_set_layer(3);
    else if (n < PASS_MAX) {
        char c = !strcmp(k, "space") ? ' ' : k[1] ? 0 : k[0];
        if (c >= 0x20 && c <= 0x7E) { pass_buf[n] = c; pass_buf[n + 1] = 0; }
    }
    pass_refresh();
}

static void pass_kb_cb(lv_event_t *) {
    uint32_t b = lv_buttonmatrix_get_selected_button(pass_kb);
    if (b != LV_BUTTONMATRIX_BUTTON_NONE && !kb_sliding) ui_passphrase_key(lv_buttonmatrix_get_button_text(pass_kb, b));
}
static void pass_clear_cb(lv_event_t *) { ui_passphrase_key("Clear"); }
static void pass_toggle_cb(lv_event_t *) {
    pass_hidden = !pass_hidden;
    pass_refresh();
}


// Back with something typed asks first: it is up to 64 characters to type again.
static void pass_leave() { ui_goto(pass_from_scan ? UI_SCAN : UI_WALLET_OPTIONS); }
static void pass_back_cb(lv_event_t *) {
    if (pass_buf[0]) ask("Discard this passphrase?", "The text typed so far is forgotten.", "Discard", pass_leave, true);
    else pass_leave();
}

static void build_passphrase() {
    lv_obj_t *scr = screen();
    // Turned, there is no height for a title and four lines: the field is one
    // line in the bar, between the back arrow and the eye.
    lv_obj_t *bar = topbar(scr, landscape ? "" : "Passphrase", pass_back_cb);
    lv_obj_set_width(bar, scr_w());
    lv_obj_align(lv_obj_get_child(bar, 0), LV_ALIGN_LEFT_MID, 50, 2);   // the title: centred, it would run under the eye
#ifndef GOLDFISH_NEXUS_TARGET
    menu_dots(bar);   // Turn screen
#endif
    // An eye beside it: open while the passphrase is shown, crossed out while it is hidden.
    constexpr int FIELD_X = 50, TOGGLE_W = 36;   // FIELD_X: past the back arrow
    pass_toggle = lv_button_create(bar);
    lv_obj_remove_style_all(pass_toggle);
    lv_obj_set_size(pass_toggle, TOGGLE_W, 44);
    lv_obj_align(pass_toggle, LV_ALIGN_RIGHT_MID, -2 - TURN_W, 2);
    lv_obj_add_event_cb(pass_toggle, pass_toggle_cb, LV_EVENT_CLICKED, nullptr);
    lv_obj_center(text(pass_toggle, ICON_EYE, &icons_17, TEXT_2));

    pass_room = scr_w() - FIELD_X - TOGGLE_W - TURN_W - 2 - 2 * 10;
    lv_obj_t *f = landscape ? card(bar, pass_room + 2 * 10, 40) : card(scr, CW, 86);
    lv_obj_set_style_pad_ver(f, landscape ? 0 : 6, 0);
    if (landscape) lv_obj_set_style_pad_hor(f, 10, 0);
    if (landscape) lv_obj_align(f, LV_ALIGN_LEFT_MID, FIELD_X, 2);
    else lv_obj_align(f, LV_ALIGN_TOP_MID, 0, BAR);
    pass_line = f;
    if (landscape) {
        // The back arrow's touch area reaches under the field's start: touches there are the arrow's.
        lv_obj_remove_flag(f, LV_OBJ_FLAG_CLICKABLE);
        pass_line = lv_obj_create(f);
        lv_obj_remove_style_all(pass_line);
        lv_obj_remove_flag(pass_line, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_remove_flag(pass_line, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_height(pass_line, 40);
        lv_obj_align(pass_line, LV_ALIGN_LEFT_MID, 0, 0);
    }
    pass_field = text(pass_line, "", &mono_16, TEXT, LV_TEXT_ALIGN_LEFT);
    lv_obj_align(pass_field, LV_ALIGN_TOP_LEFT, 0, 0);
    pass_note = text(f, "", &inter_13, TEXT_3, LV_TEXT_ALIGN_LEFT);
    pass_clear = lv_button_create(f);            // the whole text at once: Del takes one character a tap
    lv_obj_remove_style_all(pass_clear);
    lv_obj_set_ext_click_area(pass_clear, 12);
    lv_obj_add_event_cb(pass_clear, pass_clear_cb, LV_EVENT_CLICKED, nullptr);
    text(pass_clear, "Clear", &inter_13, TEXT_2);
    lv_obj_align(pass_clear, landscape ? LV_ALIGN_RIGHT_MID : LV_ALIGN_BOTTOM_RIGHT, 0, 0);

    pass_kb = lv_buttonmatrix_create(scr);
    lv_obj_set_size(pass_kb, scr_w(), landscape ? scr_h() - BAR : 4 * 44 + 8);
    lv_obj_align(pass_kb, LV_ALIGN_BOTTOM_MID, 0, 0);
    kb_style(pass_kb);
    lv_obj_set_style_bg_color(pass_kb, TEXT, LV_PART_ITEMS | LV_STATE_CHECKED);
    lv_obj_set_style_text_color(pass_kb, BG, LV_PART_ITEMS | LV_STATE_CHECKED);
    lv_obj_set_style_bg_color(pass_kb, TEXT_2, LV_PART_ITEMS | LV_STATE_CHECKED | LV_STATE_PRESSED);
    lv_obj_add_event_cb(pass_kb, pass_kb_cb, LV_EVENT_VALUE_CHANGED, nullptr);
    pass_set_layer(pass_layer);
    pass_refresh();
    show(scr);
}

static void backup_options_cb(lv_event_t *);
static void addresses_start_cb(lv_event_t *);

// Groups by what a row works on and how often: the wallet (Connect wallet once
// per wallet, Addresses to browse receive/change addresses, Passphrase every
// time one is used, as nothing is saved), then the seed itself (backed up once,
// so below the fold), then the rare ones: Network and Forget seed. Only Connect
// wallet, the step every setup needs, has an orange icon; the rest are grey.
// Every row says what it does. The list scrolls, so more options can join it.
static void build_wallet_options() {
    lv_obj_t *scr = screen();
    topbar(scr, "Options", to_wallet_cb);

    lv_obj_t *list = lv_obj_create(scr);
    lv_obj_remove_style_all(list);
    lv_obj_set_size(list, W, H - BAR);
    lv_obj_align(list, LV_ALIGN_TOP_MID, 0, BAR);
    lv_obj_set_style_pad_hor(list, M, 0);
    lv_obj_set_style_pad_top(list, 2, 0);
    lv_obj_set_style_pad_bottom(list, M, 0);
    lv_obj_set_style_pad_row(list, 12, 0);
    lv_obj_set_flex_flow(list, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_scroll_dir(list, LV_DIR_VER);
    lv_obj_set_style_width(list, 3, LV_PART_SCROLLBAR);
    lv_obj_set_style_bg_color(list, TEXT_3, LV_PART_SCROLLBAR);
    lv_obj_set_style_bg_opa(list, LV_OPA_COVER, LV_PART_SCROLLBAR);

    // Same row shape everywhere, so titles and sublines line up.
    const int RH = 60;
    char ms_sub[24] = "Not in use";
    if (const MsInfo *ms = multisig_info()) snprintf(ms_sub, sizeof(ms_sub), "%d of %d in use", ms->m, ms->n);
    struct Row { const char *icon, *title, *sub; lv_event_cb_t cb; void *ud; };
    const Row rows[] = {
        {ICON_WALLET, "Connect wallet", "Set up watch-only", go_cb, GO(UI_EXPORT_XPUB)},
        {ICON_QR, "Addresses", "Receive and change", addresses_start_cb, nullptr},
        {ICON_SHIELD, "Passphrase", wallet_has_passphrase() ? "On, tap to change" : "Optional extra word", go_cb,
         GO(UI_PASSPHRASE)},
        {ICON_USERS, "Multisig", ms_sub, go_cb, GO(UI_MULTISIG_OPTIONS)},
        {ICON_QR, "Back up", "Back up your seed", backup_options_cb, nullptr},
        {ICON_KEY, "Child seed", "Derived from this one", child_start_cb, nullptr},
        {ICON_COINS, "Network", wallet_testnet() ? "Testnet" : "Mainnet", go_cb, GO(UI_NETWORK)},
        {ICON_TRASH, "Forget seed", "Power off does it too", go_cb, GO(UI_WIPE_CONFIRM)},
    };
    const int groups[] = {4, 2, 2};
    int at = 0;
    for (int g = 0; g < 3; g++) {
        int n = groups[g];
        lv_obj_t *c = card(list, CW, n * RH + n - 1 + 2);
        lv_obj_set_style_pad_all(c, 0, 0);
        lv_obj_set_style_clip_corner(c, true, 0);
        for (int i = 0; i < n; i++, at++) {
            if (i) divider(c, i * (RH + 1) - 1);
            const Row &d = rows[at];
            lv_obj_t *r = list_row(c, d.icon, d.title, d.sub, d.cb, d.ud);
            lv_obj_set_height(r, RH);
            lv_obj_align(r, LV_ALIGN_TOP_MID, 0, i * (RH + 1));
            if (at) {   // all but Connect wallet: the icon in grey
                lv_obj_t *ic = lv_obj_get_child(r, 0);
                lv_obj_set_style_bg_color(ic, SURFACE_2, 0);
                lv_obj_set_style_text_color(lv_obj_get_child(ic, 0), TEXT_2, 0);
            }
        }
    }
    show(scr);
}

static int address_chunks(lv_obj_t *parent, const char *a);
static int address_chunks_at(lv_obj_t *parent, const char *a, int y);

// ---------------------------------------------------------------- addresses
// Wallet options -> Addresses: browse this wallet's receive (chain 0) and
// change (chain 1) addresses. The top title is a drop-down (like Enter words'
// word list) for jumping between address slots; the three-dot menu selects
// Receive/Change. The active multisig wallet is used when one is loaded;
// otherwise this seed's single-key BIP-84 wallet on the Network setting's
// network (like Connect wallet). The address text card and QR are sized to
// share one 240x320 screen without scrolling. Each chain keeps its own
// position while open; opening it again starts at Receive #0.
static int addr_chain;
static uint32_t addr_index[2];
constexpr uint32_t ADDR_BROWSE_SLOTS = 20;   // BIP44 gap limit

static void addresses_start_cb(lv_event_t *) {
    addr_chain = 0;
    addr_index[0] = addr_index[1] = 0;
    ui_goto(UI_ADDRESSES);
}
static void addr_chain_cb(lv_event_t *e) {
    const intptr_t what = (intptr_t)lv_event_get_user_data(e);
    ask_close();
    if (ui_current() != UI_ADDRESSES || (what != 0 && what != 1)) return;
    if ((int)what != addr_chain) {
        addr_chain = (int)what;
        ui_goto(UI_ADDRESSES);
    }
}
static void addr_menu_open();
static void addr_menu_click_cb(lv_event_t *) { addr_menu_open(); }
static void addr_menu_open() {
    if (ui_current() != UI_ADDRESSES) return;
    ask_close();
    menu_scrim = lv_obj_create(lv_layer_top());
    lv_obj_remove_style_all(menu_scrim);
    lv_obj_set_size(menu_scrim, LV_PCT(100), LV_PCT(100));
    lv_obj_set_style_bg_color(menu_scrim, lv_color_black(), 0);
    lv_obj_set_style_bg_opa(menu_scrim, LV_OPA_30, 0);
    lv_obj_add_flag(menu_scrim, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_remove_flag(menu_scrim, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_event_cb(menu_scrim, [](lv_event_t *) { ask_close(); }, LV_EVENT_CLICKED, nullptr);
    constexpr int IN = 196, ROW = 44, SEG = 66;
    lv_obj_t *c = card(menu_scrim, IN + 16, LV_SIZE_CONTENT);
    lv_obj_set_style_pad_all(c, 8, 0);
    lv_obj_set_style_pad_row(c, 0, 0);
    lv_obj_set_flex_flow(c, LV_FLEX_FLOW_COLUMN);
    lv_obj_align(c, LV_ALIGN_TOP_RIGHT, -6, BAR - 4);
    auto pair = [&](const char *label, const char *a, const char *b, intptr_t va, intptr_t vb, bool second) {
        lv_obj_t *row = lv_obj_create(c);
        lv_obj_remove_style_all(row);
        lv_obj_set_size(row, IN, ROW);
        lv_obj_remove_flag(row, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_align(text(row, label, &inter_15, TEXT), LV_ALIGN_LEFT_MID, 6, 0);
        lv_obj_t *sw = lv_obj_create(row);
        lv_obj_remove_style_all(sw);
        lv_obj_remove_flag(sw, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_size(sw, 2 * SEG + 4, 32);
        lv_obj_align(sw, LV_ALIGN_RIGHT_MID, -2, 0);
        lv_obj_set_style_radius(sw, LV_RADIUS_CIRCLE, 0);
        lv_obj_set_style_bg_color(sw, SURFACE_2, 0);
        lv_obj_set_style_bg_opa(sw, LV_OPA_COVER, 0);
        for (int i = 0; i < 2; i++) {
            const bool on = (i == 1) == second;
            lv_obj_t *k = lv_button_create(sw);
            lv_obj_remove_style_all(k);
            lv_obj_set_size(k, SEG, 28);
            lv_obj_align(k, i ? LV_ALIGN_RIGHT_MID : LV_ALIGN_LEFT_MID, i ? -2 : 2, 0);
            lv_obj_set_ext_click_area(k, 6);
            lv_obj_set_style_radius(k, LV_RADIUS_CIRCLE, 0);
            lv_obj_set_style_bg_color(k, ACCENT_DIM, 0);
            lv_obj_set_style_bg_opa(k, on ? LV_OPA_COVER : LV_OPA_TRANSP, 0);
            lv_obj_add_event_cb(k, addr_chain_cb, LV_EVENT_CLICKED, (void *)(i ? vb : va));
            lv_obj_center(text(k, i ? b : a, &inter_13, on ? ACCENT : TEXT_2));
        }
    };
    pair("Chain", "Receive", "Change", 0, 1, addr_chain == 1);
}

static void addr_list_select_cb(lv_event_t *e) {
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (ui_current() != UI_ADDRESSES || i < 0 || i >= (int)ADDR_BROWSE_SLOTS) return;
    addr_index[addr_chain] = uint32_t(i);
    addr_list_close();
    ui_goto(UI_ADDRESSES);
}
static void addr_list_open() {
    if (ui_current() != UI_ADDRESSES) return;
    ask_close();
    addr_list_scrim = lv_obj_create(lv_layer_top());
    lv_obj_remove_style_all(addr_list_scrim);
    lv_obj_set_size(addr_list_scrim, LV_PCT(100), LV_PCT(100));
    lv_obj_set_style_bg_color(addr_list_scrim, lv_color_black(), 0);
    lv_obj_set_style_bg_opa(addr_list_scrim, LV_OPA_30, 0);
    lv_obj_add_flag(addr_list_scrim, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_remove_flag(addr_list_scrim, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_event_cb(addr_list_scrim, [](lv_event_t *) { addr_list_close(); }, LV_EVENT_CLICKED, nullptr);

    constexpr int ROW_H = 40, PAD = 4;
    int max_rows = (scr_h() - BAR - 12) / ROW_H;
    if (max_rows > 8) max_rows = 8;
    if (max_rows < 3) max_rows = 3;
    const int visible = (int)ADDR_BROWSE_SLOTS < max_rows ? (int)ADDR_BROWSE_SLOTS : max_rows;
    const int cw = W - 12, ch = visible * ROW_H + 2 * PAD + 2;
    lv_obj_t *c = card(addr_list_scrim, cw, ch);
    lv_obj_set_style_pad_all(c, PAD, 0);
    lv_obj_add_flag(c, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_scroll_dir(c, LV_DIR_VER);
    lv_obj_set_scrollbar_mode(c, LV_SCROLLBAR_MODE_OFF);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, BAR - 2);
    const int inner = cw - 2 * PAD - 2;
    const int cur = (int)addr_index[addr_chain];
    const char *chain = addr_chain ? "Change" : "Receive";
    for (int i = 0; i < (int)ADDR_BROWSE_SLOTS; i++) {
        char row[32];
        snprintf(row, sizeof(row), "%d  %s", i, chain);
        lv_obj_t *w = text(c, row, &mono_16, i == cur ? ACCENT : TEXT, LV_TEXT_ALIGN_LEFT);
        lv_label_set_long_mode(w, LV_LABEL_LONG_CLIP);
        lv_obj_set_size(w, inner, ROW_H);
        lv_obj_set_pos(w, 0, i * ROW_H);
        lv_obj_set_style_pad_left(w, 10, 0);
        lv_obj_set_style_pad_top(w, 11, 0);
        lv_obj_set_style_radius(w, 8, 0);
        if (i == cur) {
            lv_obj_set_style_bg_color(w, ACCENT_DIM, 0);
            lv_obj_set_style_bg_opa(w, LV_OPA_COVER, 0);
        }
        lv_obj_set_style_bg_color(w, SURFACE_2, LV_STATE_PRESSED);
        lv_obj_set_style_bg_opa(w, LV_OPA_COVER, LV_STATE_PRESSED);
        lv_obj_add_flag(w, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_add_event_cb(w, addr_list_select_cb, LV_EVENT_CLICKED, (void *)(intptr_t)i);
    }
    lv_obj_update_layout(c);
    if (cur >= visible) lv_obj_scroll_to_y(c, (cur - visible + 1) * ROW_H, LV_ANIM_OFF);
}

// Tapping the address QR fills the screen with the same large QR and light
// border as the signed-PSBT full-screen view; a tap anywhere closes it.
static lv_obj_t *addr_qr_full;
static char addr_qr_text[96];   // public address shown in the full-screen QR
static void addr_qr_full_deleted_cb(lv_event_t *) { addr_qr_full = nullptr; }
static void addr_qr_full_close_cb(lv_event_t *) {
    if (addr_qr_full) lv_obj_delete(addr_qr_full);
    addr_qr_full = nullptr;
}
static void addr_qr_full_open_cb(lv_event_t *) {
    if (addr_qr_full || !addr_qr_text[0]) return;
    addr_qr_full = lv_obj_create(lv_screen_active());
    lv_obj_remove_style_all(addr_qr_full);
    lv_obj_set_size(addr_qr_full, W, H);
    lv_obj_set_pos(addr_qr_full, 0, 0);
    lv_obj_set_style_bg_color(addr_qr_full, lv_color_black(), 0);
    lv_obj_set_style_bg_opa(addr_qr_full, LV_OPA_COVER, 0);
    lv_obj_add_flag(addr_qr_full, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_event_cb(addr_qr_full, addr_qr_full_close_cb, LV_EVENT_CLICKED, nullptr);
    lv_obj_add_event_cb(addr_qr_full, addr_qr_full_deleted_cb, LV_EVENT_DELETE, nullptr);
    lv_obj_t *sq = lv_obj_create(addr_qr_full);   // the light quiet zone around it
    lv_obj_remove_style_all(sq);
    lv_obj_set_size(sq, W, W);
    lv_obj_set_style_bg_color(sq, QR_LIGHT, 0);
    lv_obj_set_style_bg_opa(sq, LV_OPA_COVER, 0);
    lv_obj_center(sq);
    lv_obj_remove_flag(sq, LV_OBJ_FLAG_CLICKABLE);
    static uint8_t buf_data[LV_DRAW_BUF_SIZE(QR_FULL, QR_FULL, LV_COLOR_FORMAT_I1)];
    static lv_draw_buf_t buf;
    lv_obj_t *canvas = qr_canvas(sq, &buf, buf_data, sizeof(buf_data), QR_FULL);
    lv_obj_remove_flag(canvas, LV_OBJ_FLAG_CLICKABLE);
    qr_set(canvas, addr_qr_text, nullptr, qrcodegen_Mask_AUTO, 0);
    lv_obj_align(text(addr_qr_full, ICON_CLOSE, &inter_17_semi, lv_color_white()), LV_ALIGN_TOP_RIGHT, -14, 11);
}
static void addr_qr_full_close() {
    if (addr_qr_full) lv_obj_delete(addr_qr_full);
    addr_qr_full = nullptr;
}

static void build_addresses() {
    lv_obj_t *scr = screen();
    const MsInfo *ms = multisig_info();
    const bool held_ms = !ms && multisig_other_key();
    const bool testnet = ms ? ms->testnet : wallet_testnet();
    const int chain = addr_chain == 1 ? 1 : 0;
    const uint32_t idx = addr_index[chain];
    char addr[96] = "";
    const bool ok = ms ? multisig_address(chain, idx, addr, sizeof(addr)) > 0
                       : address_at(testnet, chain, (int)idx, addr, sizeof(addr)) > 0;
    if (ok) snprintf(addr_qr_text, sizeof(addr_qr_text), "%s", addr);
    else addr_qr_text[0] = 0;

    char title[24];
    snprintf(title, sizeof(title), "%s #%u", chain ? "Change" : "Receive", (unsigned)idx);
    lv_obj_t *bar = topbar(scr, "", to_menu_cb);
    menu_dots_cb(bar, addr_menu_click_cb);
    lv_obj_t *tb = lv_button_create(bar);
    lv_obj_remove_style_all(tb);
    lv_obj_set_size(tb, LV_SIZE_CONTENT, 44);
    lv_obj_set_flex_flow(tb, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(tb, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_hor(tb, 10, 0);
    lv_obj_set_style_pad_column(tb, 4, 0);
    lv_obj_set_style_radius(tb, 10, 0);
    lv_obj_set_style_bg_color(tb, SURFACE_2, LV_STATE_PRESSED);
    lv_obj_set_style_bg_opa(tb, LV_OPA_COVER, LV_STATE_PRESSED);
    lv_obj_add_event_cb(tb, [](lv_event_t *) { addr_list_open(); }, LV_EVENT_CLICKED, nullptr);
    text(tb, title, &inter_17_semi, TEXT);
    text(tb, LV_SYMBOL_DOWN, &lv_font_montserrat_14, TEXT_3);
    lv_obj_align(tb, LV_ALIGN_CENTER, 0, 2);

    lv_obj_t *c = card(scr, CW, 0);
    constexpr int PAD_Y = 6;
    lv_obj_set_style_pad_ver(c, PAD_Y, 0);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, BAR + 2);
    int y0 = 0;
    if (testnet) {
        lv_obj_t *cl = caption(c, "TESTNET");
        lv_obj_set_style_text_color(cl, AMBER, 0);
        lv_obj_align(cl, LV_ALIGN_TOP_LEFT, 0, 0);
        y0 = 20;
    }
    if (held_ms) {
        lv_obj_t *note = para(c, "Single-key address: multisig not in use", &inter_13, AMBER);
        lv_obj_set_width(note, lv_pct(100));
        lv_obj_set_style_text_align(note, LV_TEXT_ALIGN_LEFT, 0);
        lv_obj_align(note, LV_ALIGN_TOP_LEFT, 0, y0);
        lv_obj_update_layout(note);
        y0 += lv_obj_get_height(note) + 4;
    }
    int h;
    if (ok) {
        h = y0 + address_chunks_at(c, addr, y0);
    } else {
        lv_obj_t *err = text(c, "Couldn't derive this address", &inter_15, RED, LV_TEXT_ALIGN_CENTER);
        lv_obj_set_width(err, lv_pct(100));
        lv_obj_align(err, LV_ALIGN_TOP_MID, 0, y0 + 4);
        lv_obj_update_layout(err);
        h = y0 + 4 + lv_obj_get_height(err);
    }
    const int card_h = h + 2 * PAD_Y;
    lv_obj_set_height(c, card_h);
    if (ok) {
        constexpr int GAP = 6, BOTTOM = 4;
        int avail = H - (BAR + 2) - card_h - GAP - BOTTOM;
        int qr_px = LV_MIN(QR_PX, avail - 16);
        if (qr_px < 96) qr_px = 96;
        lv_obj_t *qr = nullptr;
        lv_obj_t *qc = qr_card_px(scr, 0, &qr, qr_px);
        lv_obj_align_to(qc, c, LV_ALIGN_OUT_BOTTOM_MID, 0, GAP);
        lv_obj_add_flag(qc, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_add_event_cb(qc, addr_qr_full_open_cb, LV_EVENT_CLICKED, nullptr);
        qr_set(qr, addr);
    }
    show(scr);
}

// A public key as a QR, and under it what's in it: the start and end of the
// key, to compare with what the wallet app imported, and "Tap for extra
// details". A tap anywhere under the bar swaps the QR for everything in it:
// fingerprint, path and the whole key. Connect
// wallet's single-key key and the Multisig screen's key both look like this.
static bool key_details;   // the card shows the text instead of the QR
static char xpub[180];     // the key shown: Connect wallet's or Multisig's, one at a time

void ui_key_details() {
    if (ui_current() != UI_EXPORT_XPUB && ui_current() != UI_MULTISIG_KEY) return;
    key_details = !key_details;
    ui_goto(ui_current());
}
static void key_details_cb(lv_event_t *) { ui_key_details(); }

static void build_key(const char *bar, lv_event_cb_t back, const char *xpub) {
    lv_obj_t *scr = screen();
    // In the details, Back returns to the QR.
    topbar(scr, bar, key_details ? key_details_cb : back);

    // "[fingerprint/path]key": split into its parts for the screen.
    size_t n = strlen(xpub);
    const char *close = strchr(xpub, ']');
    const char *key = close ? close + 1 : xpub;
    char fp[9] = "", path[40] = "m";
    if (close && close - xpub > 9) {
        memcpy(fp, xpub + 1, 8);
        size_t o = 1;
        for (const char *c = xpub + 9; c < close && o + 2 < sizeof(path); c++) path[o++] = *c == 'h' ? '\'' : *c;
        path[o] = 0;
    }

    if (key_details) {
        lv_obj_t *c = card(scr, CW, LV_SIZE_CONTENT);
        lv_obj_align(c, LV_ALIGN_TOP_MID, 0, BAR + 2);
        lv_obj_add_flag(c, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_add_event_cb(c, key_details_cb, LV_EVENT_CLICKED, nullptr);
        // Fingerprint and path as rows, a rule, then the key in groups of
        // four spread over the card's width.
        char fps[10];
        snprintf(fps, sizeof(fps), "%.4s %.4s", fp, fp + 4);
        int y = 0;
        if (fp[0]) {   // a key without its origin has neither
            y = kv(c, 0, "Fingerprint", fps);
            y += 8 + kv(c, y + 8, "Path", path) + 12;
            divider(c, y);
        } else {
            y = -12;
        }
        lv_obj_t *box = lv_obj_create(c);   // address_chunks keeps 20 px for a caption at the top
        lv_obj_remove_style_all(box);
        lv_obj_set_size(box, lv_pct(100), LV_SIZE_CONTENT);
        lv_obj_align(box, LV_ALIGN_TOP_LEFT, 0, y + 12 - 20);
        address_chunks(box, key);
        lv_obj_t *grid = lv_obj_get_child(box, -1);
        lv_obj_set_style_flex_main_place(grid, LV_FLEX_ALIGN_SPACE_BETWEEN, 0);
        lv_obj_set_style_pad_row(grid, 6, 0);
        // All groups as wide as a full one, so a short last group keeps the columns.
        uint32_t groups = lv_obj_get_child_count(grid);   // none when there's no key
        int cw = groups ? lv_obj_get_width(lv_obj_get_child(grid, 0)) : 0;
        for (uint32_t i = 0; i < groups; i++) lv_obj_set_width(lv_obj_get_child(grid, i), cw);
        show(scr);
        return;
    }

    // A tap anywhere under the bar opens the details: on the QR, the lines
    // under it or beside them.
    lv_obj_t *tap = lv_obj_create(scr);
    lv_obj_remove_style_all(tap);
    lv_obj_set_size(tap, W, H - BAR);
    lv_obj_set_pos(tap, 0, BAR);
    lv_obj_add_event_cb(tap, key_details_cb, LV_EVENT_CLICKED, nullptr);

    lv_obj_t *qr;
    lv_obj_t *qc = qr_card(scr, BAR + 2, &qr);
    if (n) qr_set(qr, xpub);
    lv_obj_add_flag(qc, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_event_cb(qc, key_details_cb, LV_EVENT_CLICKED, nullptr);

    // The start and end of the key, then a line that says a tap shows all of it.
    char shortkey[24] = "";
    if (n && strlen(key) >= 12) snprintf(shortkey, sizeof(shortkey), "%.8s\xE2\x80\xA6%s", key, key + strlen(key) - 4);
    lv_obj_t *sk = text(scr, shortkey, &mono_16, TEXT_2);
    lv_obj_align(sk, LV_ALIGN_TOP_MID, 0, BAR + 2 + QR_CARD + 12);
    lv_obj_align_to(text(scr, "Tap for extra details", &inter_13, TEXT_3), sk, LV_ALIGN_OUT_BOTTOM_MID, 0, 4);
    show(scr);
}

// Connect wallet: this seed's single-key wallet, on the network from Wallet
// options. A multisig key is on the Multisig screen.
static void build_export_xpub() {
    if (!wallet_export_xpub(xpub, sizeof(xpub))) xpub[0] = 0;
    build_key("Your public key", to_menu_cb, xpub);
}

// ---------------------------------------------------------------- multisig screen
// Multisig, from Wallet options: a screen, not a mode. With no wallet loaded,
// the two ways in: scan the wallet app's descriptor, or show this seed's key
// to add to a new wallet (the standard BIP-48 one, on the Network setting's
// network). With one in use: its details again, our key in it (at the path
// the descriptor gives, whatever the Network setting says), and Leave.
static void ms_scan_cb(lv_event_t *) {
    ms_scan = true;
    ui_goto(UI_SCAN);
}

// Leave multisig: forget the descriptor, keep the seed. Until now only Forget
// seed or unplugging did that.
static void ms_leave_apply() {
    multisig_clear();
    ui_goto(UI_MULTISIG_OPTIONS);
}
static void ms_leave_cb(lv_event_t *) {
    if (!multisig_loaded() && !multisig_other_key()) return;
    ask("Leave the multisig wallet?",
        "Its transactions and addresses are refused until you scan its descriptor again. The seed stays loaded.",
        "Leave", ms_leave_apply);
}

static void build_multisig_key() {
    const MsInfo *ms = multisig_info();
    if (ms) {
        if (!multisig_export_key(xpub, sizeof(xpub))) xpub[0] = 0;
        build_key("Your public key", go_cb_multisig, xpub);
        return;
    }
    if (!wallet_export_xpub(xpub, sizeof(xpub), true)) xpub[0] = 0;
    build_key("Your public key", go_cb_multisig, xpub);
}

// Fingerprints with "This seed" marked, and the first receive address: the
// check screen's details, below `y` in `parent`. Returns the height used.
static int ms_details(lv_obj_t *parent, int y);

static void build_multisig_options() {
    lv_obj_t *scr = screen();
    const MsInfo *ms = multisig_info();
    const int RH = 60;
    struct Row { const char *icon, *title, *sub; lv_event_cb_t cb; void *ud; };
    if (!ms) {
        topbar(scr, "Multisig", to_menu_cb);
        // A wallet held for another passphrase is still one at a time: Leave
        // it, rather than load another over it.
        const bool held = multisig_other_key();
        const Row rows[] = {
            held ? Row{ICON_USERS, "Leave multisig", "Forget this wallet", ms_leave_cb, nullptr}
                 : Row{ICON_CAMERA, "Load multisig", "Scan descriptor QR", ms_scan_cb, nullptr},
            {ICON_QR, "Show public key", "To add to a new wallet", go_cb, GO(UI_MULTISIG_KEY)},
        };
        const int n = 2;
        lv_obj_t *c = card(scr, CW, n * RH + n - 1 + 2);
        lv_obj_set_style_pad_all(c, 0, 0);
        lv_obj_set_style_clip_corner(c, true, 0);
        lv_obj_align(c, LV_ALIGN_TOP_MID, 0, BAR + 8);
        for (int i = 0; i < n; i++) {
            if (i) divider(c, i * (RH + 1) - 1);
            lv_obj_t *r = list_row(c, rows[i].icon, rows[i].title, rows[i].sub, rows[i].cb, rows[i].ud);
            lv_obj_set_height(r, RH);
            lv_obj_align(r, LV_ALIGN_TOP_MID, 0, i * (RH + 1));
        }
        // A wallet loaded under another passphrase waits, unused, until it's back.
        if (held)
            lv_obj_align(para(scr, "A wallet is loaded for another passphrase.", &inter_13, TEXT_3), LV_ALIGN_TOP_MID, 0,
                         BAR + 8 + n * RH + n - 1 + 2 + 16);
        show(scr);
        return;
    }
    char title[24];
    snprintf(title, sizeof(title), "%d of %d multisig", ms->m, ms->n);
    topbar(scr, title, to_menu_cb);
    lv_obj_t *area = scroll_area(scr, BAR + 2);
    lv_obj_set_height(area, H - BAR - 2);
    lv_obj_set_style_pad_bottom(area, M, 0);
    int y = ms_details(area, 0) + 8;
    const Row rows[] = {
        {ICON_QR, "Show public key", "Your key in this wallet", go_cb, GO(UI_MULTISIG_KEY)},
        {ICON_USERS, "Leave multisig", "Forget this wallet", ms_leave_cb, nullptr},
    };
    lv_obj_t *c = card(area, CW, 2 * RH + 1 + 2);
    lv_obj_set_style_pad_all(c, 0, 0);
    lv_obj_set_style_clip_corner(c, true, 0);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, y);
    for (int i = 0; i < 2; i++) {
        if (i) divider(c, i * (RH + 1) - 1);
        lv_obj_t *r = list_row(c, rows[i].icon, rows[i].title, rows[i].sub, rows[i].cb, rows[i].ud);
        lv_obj_set_height(r, RH);
        lv_obj_align(r, LV_ALIGN_TOP_MID, 0, i * (RH + 1));
    }
    show(scr);
}

// ---------------------------------------------------------------- network
// Which network Connect wallet's key is for, from Wallet options. Signing and
// Verify address read the network from what they scan, not from this.
static bool network_to;
static void network_apply() {
    wallet_set_testnet(network_to);
    ui_goto(UI_WALLET_OPTIONS);
}
static void network_cb(lv_event_t *e) {
    network_to = lv_event_get_user_data(e) != nullptr;
    if (network_to == wallet_testnet()) { ui_goto(UI_WALLET_OPTIONS); return; }   // as it is
    if (network_to)
        ask("Switch to Testnet?", "Connect wallet will show this seed's testnet key. Testnet coins are worth nothing.",
            "Switch", network_apply);
    else
        ask("Switch to Mainnet?", "Connect wallet will show this seed's mainnet key, for real bitcoin.", "Switch",
            network_apply);
}

static void build_network() {
    lv_obj_t *scr = screen();
    topbar(scr, "Network", to_menu_cb);
    bool tn = wallet_testnet();
    lv_obj_t *c = card(scr, CW, 2 * 62 + 1 + 2);
    lv_obj_set_style_pad_all(c, 0, 0);
    lv_obj_set_style_clip_corner(c, true, 0);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, BAR + 8);
    lv_obj_t *r1 = list_row(c, nullptr, "Mainnet", "Real bitcoin", network_cb, nullptr);
    lv_obj_align(r1, LV_ALIGN_TOP_MID, 0, 0);
    divider(c, 62);
    lv_obj_t *r2 = list_row(c, nullptr, "Testnet", "Also signet", network_cb, (void *)1);
    lv_obj_align(r2, LV_ALIGN_TOP_MID, 0, 63);
    // A radio on each row, so the two read as a choice.
    lv_obj_t *rows[] = {r1, r2};
    for (lv_obj_t *r : rows) {
        const bool on = (r == r2) == tn;
        lv_obj_t *ring = lv_obj_create(r);
        lv_obj_remove_style_all(ring);
        lv_obj_remove_flag(ring, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_size(ring, 20, 20);
        lv_obj_set_style_radius(ring, LV_RADIUS_CIRCLE, 0);
        lv_obj_set_style_border_width(ring, 2, 0);
        lv_obj_set_style_border_color(ring, on ? ACCENT : TEXT_3, 0);
        lv_obj_align(ring, LV_ALIGN_RIGHT_MID, -16, 0);
        if (!on) continue;
        lv_obj_t *dot = lv_obj_create(ring);
        lv_obj_remove_style_all(dot);
        lv_obj_remove_flag(dot, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_size(dot, 10, 10);
        lv_obj_set_style_radius(dot, LV_RADIUS_CIRCLE, 0);
        lv_obj_set_style_bg_color(dot, ACCENT, 0);
        lv_obj_set_style_bg_opa(dot, LV_OPA_COVER, 0);
        lv_obj_center(dot);
    }
    lv_obj_align(para(scr, "For the watch-only key. Signing reads the network from the transaction.",
                      &inter_13, TEXT_3),
                 LV_ALIGN_TOP_MID, 0, BAR + 8 + 127 + 16);
    show(scr);
}

static void wipe_cb(lv_event_t *) {
    psbt_clear();
    multisig_clear();
    wallet_wipe();
    loaded_child[0] = 0;
    ui_goto(UI_HOME);
}

static void build_wipe_confirm() {
    lv_obj_t *scr = screen();
    lv_obj_align(icon_badge(scr, ICON_TRASH, RED, RED_DIM, 64), LV_ALIGN_TOP_MID, 0, 44);
    lv_obj_align(text(scr, "Forget seed?", &rethink_24, TEXT), LV_ALIGN_TOP_MID, 0, 126);
    char fp[9], msg[128];
    wallet_fingerprint_hex(fp);
    snprintf(msg, sizeof(msg), "Removes " ICON_FINGERPRINT " %.4s %.4s until you load it again.", fp, fp + 4);
    lv_obj_align(para(scr, msg), LV_ALIGN_TOP_MID, 0, 162);
    bottom_pair(btn_ghost(scr, "Cancel", go_cb, GO(UI_WALLET_OPTIONS), TEXT), btn_danger(scr, "Forget", wipe_cb));
    show(scr);
}


// ---------------------------------------------------------------- update
// The ROM bootloader instead of a BOOT button. Only reached from Home, so no
// seed is in RAM; restarting clears RAM anyway.
static void reboot_cb(lv_event_t *) { platform_reboot_to_bootloader(); }

static void build_update() {
    lv_obj_t *scr = screen();
    lv_obj_align(text(scr, "Update firmware?", &rethink_24, TEXT), LV_ALIGN_TOP_MID, 0, 60);
    lv_obj_align(para(scr, "It restarts as a USB drive for firmware.uf2 or the flasher page. Unplug to cancel."),
                 LV_ALIGN_TOP_MID, 0, 100);
    bottom_pair(btn_ghost(scr, "Cancel", go_cb, GO(UI_HOME), TEXT), btn_primary(scr, "Restart", reboot_cb));
    show(scr);
}

// ---------------------------------------------------------------- new seed, restore, backup
// New seed is a tool: entropy only ever comes from the user (dice, coins, or
// words drawn by hand with coin flips for the last word, see seed_create.h),
// then the user writes down the words. Seed
// ready's Test backup drops the new seed, to be typed in from the backup, which
// tests it; its Use now loads the seed untested. Both ask first. Enter words loads straight away. Back up, SeedQR runs the card
// flow for the loaded seed.
static int new_words = 12;               // 12 or 24: picked on New seed, or before Enter words
static char entropy_in[257];             // dice '1'..'6' or coins '1'/'0' so far
static int entropy_n;
static bool entropy_dice;
static uint16_t word_idx[24];
#define WORD_EMPTY 0xffffu
static int word_n;                       // slot the editor shows
static int word_len;                     // slots in the word list (12/24, changed by + / -)
static char word_prefix[9];
static uint8_t last_ok[256];             // bitmap: valid last words for word_idx
static SeedEntropy pending;              // len 0: none
static uint8_t qr_buf[qrcodegen_BUFFER_LEN_FOR_VERSION(2)];   // the pending seed's SeedQR
static int qr_n;                         // modules per side, 0: none
static int block_i;
static bool backup_existing;             // backing up the loaded seed, not a new one
static int backup_kind;                  // what the warning leads to: 0 words, 1 QR card, 2 word numbers, 3 hole punch, 5 disk
static bool backup_menu;                 // started from the Back up menu: Cancel and the last step go back there
static int punch_step, punch_i;          // hole punch: which page before the washers, which washer
static bool punch_back;                  // its back, after its front
// What a washer drawing shows, read when it is drawn. number: the front, with the
// 12 o'clock dot; 0 with mark: that dot alone; back: that many dots.
static struct PunchView { int16_t number, back; bool mark, arrow; float px; } punch_view;
static bool drawing;                     // Draw words: n-1 words by hand, then coins for the last
static bool final_flips;                 // the coin screen is collecting the last word's bits
static bool child_seed;                  // pending is a BIP-85 child of the loaded seed
static bool child_out;                   // Export: the warning leads to the child's QR, not its words
static bool child_compact;               // that QR as Compact (signing devices), not Standard (phones)
static UiScreen backup_cancel = UI_NEW_SEED;   // where Cancel/Discard on the warning goes
static bool child_failed;                // the last Continue couldn't derive a child
static char child_num[11] = "0";         // child number; reset when a length is picked, not by new_seed_wipe
// Seed material shown on screen. lv_label_set_text would copy it into the LVGL
// heap, which is freed without wiping; these labels point at static buffers
// (lv_label_set_text_static) that new_seed_wipe() zeroes.
// The listings of words (Enter words' suggestions): a horizontally scrollable
// chip strip (as Kern's keyboard), showing up to 32 matches at once and
// keeping typing when a prefix has more candidates than that.
#define WORD_SUGG 32
static char txt_words[24][12], txt_field[16], txt_sugg[WORD_SUGG][12], txt_tail[64];
// Word editor dropdown rows (word or "empty", with its place); wiped with the seed.
static char word_list_text[24][24];
static char word_confirm_fp[10];          // spaced fingerprint beside Accept
// Disk backup layout: MicroSeed rows of 60 chars, up to 24 rows x 64 chars.
static bool disk_compact;                // compact: 4-letter words; 60x2 fits 24 on one side
static bool disk_pad_zero = true;        // standard layout: "01 word" vs "1 word"
static bool disk_spread = true;          // spread evenly across rows/sides vs compress rows
static int disk_sides, disk_rows_n;
static int disk_rows_per_side = 2;
static uint8_t disk_row_start[24], disk_row_count[24];   // words (global index start/count) per row
static uint8_t disk_row_side[24], disk_row_in_side[24], disk_side_rows[24];
static uint32_t disk_written;            // bit per word index: tapped as written
static uint32_t disk_over_mask;          // words on sides beyond the two-side disk capacity
static bool disk_layout_pad;             // Pad 0 for the layout pass being built
static char disk_rows[24][64];           // unwrapped row text, wiped by new_seed_wipe
static char disk_cells[24][16];          // word cells, wiped with the seed
static char disk_nums[24][4];            // gray compact word numbers, wiped with the seed
static char disk_labels[24][24];         // displayed "NN word" label text, wiped with the seed

// ---------------------------------------------------------------- written page
// Written words on Scan seed: one still of the written backup (platform_camera_still), its
// words found by page_reader in reading order, each word's strip cut from a
// sharper picture taken in bands of rows (platform_camera_band), then each
// read by word_reader, then one list of the words ("slots") to check against
// the backup. The strips are kept in the still's memory until the list is
// done, to show each word's own picture; they and the words are wiped by
// page_flow_wipe().
// Smooth the captured photo into the 240x180 preview shown on Words found,
// with a box average over each destination pixel's source area.  Point
// sampling a 1080-wide frame turns sensor grain into heavy visible noise.
static void page_preview_from(const uint8_t *src, int sw, int sh) {
    for (int y = 0; y < PREV_H; y++) {
        int sy0 = y * sh / PREV_H, sy1 = (y + 1) * sh / PREV_H;
        if (sy1 <= sy0) sy1 = sy0 + 1;
        if (sy1 > sh) sy1 = sh;
        for (int x = 0; x < PREV_W; x++) {
            int sx0 = x * sw / PREV_W, sx1 = (x + 1) * sw / PREV_W;
            if (sx1 <= sx0) sx1 = sx0 + 1;
            if (sx1 > sw) sx1 = sw;
            unsigned sum = 0;
            int n = 0;
            for (int sy = sy0; sy < sy1; sy++) {
                const uint8_t *row = src + (size_t)sy * sw;
                for (int sx = sx0; sx < sx1; sx++) sum += row[sx];
                n += sx1 - sx0;
            }
            preview_buf[y * PREV_W + x] = (uint8_t)(sum / (unsigned)n);
        }
    }
    // Note: do not blur further here.  At 240x180 a word is only ~10 pixels
    // tall, and even a 3x3 pass washes the handwriting out when enlarged 4.5x.
}

struct PageCand { int16_t word; bool ok, cut; uint8_t piece; int16_t y0, y1; };
// word -1: unknown; piece -1: no picture; guess: an unknown word's best reading,
// not sure enough to fill in (often right in poor light), -1 if none
struct Slot { int16_t word; int16_t piece; bool typed; int16_t guess = -1; };
#define MAX_SLOTS 48
static Page page;
static uint8_t *page_still;   // board/sim: still + strip store; target: full-resolution captured frame
static int page_w, page_h;    // detector coordinates (same as page_still on board/sim; half the target frame)
static size_t page_room;
static uint8_t *page_src;     // target: full-resolution frame (points at page_still); null on board/sim
static int page_src_w, page_src_h;
static uint8_t *page_view;    // target: downscaled detector copy
static size_t page_view_size;
static bool page_hi;          // target single-frame high-resolution path
static uint8_t *page_strip_store;   // target: strips kept separately while the frame is used to cut them
static size_t page_strip_cap;
// A word's strip in the store: its first sw columns (the word), the rest paper of shade med.
struct StoredStrip { uint32_t off; uint8_t sw, med; };   // sw 0: the store was full
static StoredStrip stored[PAGE_MAX_WORDS];
static size_t store_used;
static uint8_t *band_buf;   // one band of the sharper picture, band_rows x page_w * CAM_ZOOM
static int band_rows;
enum PageStep { PAGE_FIND, PAGE_BANDS, PAGE_READ };
static PageStep page_step;
static const char *page_err;   // the sharp picture failed: why, shown on Words found
static bool page_averaged;     // dim light: the still is the mean of several frames, the strips come from it
// More words found than a seed and a few strays can be: in dim light noise
// reads as ink, and the rows break into dozens of narrow boxes. No picture
// is taken; Scan seed asks for more light instead.
#define PAGE_CROWDED 40   // a numbered 24-word page finds up to ~26
static bool page_crowded;
static PageCand cands[PAGE_MAX_WORDS];
static int ncands, read_i;
static Slot slots[MAX_SLOTS];
static int nslots, open_slot;
// Check words' scroll, kept while a word is fixed: back on the list where it was left.
static lv_obj_t *page_review_list;
static int32_t page_review_y;

static int edit_slot = -1;   // the keyboard is filling (or inserting at) this slot
static bool edit_insert;
// "Remove extra word": the list waits for a tap on the word to drop (only the
// user can tell a heading or a passphrase line from a seed word).
static bool page_picking_extra;
// The last word's checksum-fitting suggestion, and the slot it was worked out for (-1: none).
static int page_suggest = -1, page_suggest_slot = -1;
static lv_timer_t *suggest_timer;
static uint8_t page_strip_buf[WR_H * WR_W];
static lv_image_dsc_t page_strip_dsc;

// page_strip_buf as an image source, its old picture dropped from LVGL's cache.
static const lv_image_dsc_t *page_strip_src() {
    page_strip_dsc.header.magic = LV_IMAGE_HEADER_MAGIC;
    page_strip_dsc.header.cf = LV_COLOR_FORMAT_L8;
    page_strip_dsc.header.w = WR_W;
    page_strip_dsc.header.h = WR_H;
    page_strip_dsc.header.stride = WR_W;
    page_strip_dsc.data_size = sizeof(page_strip_buf);
    page_strip_dsc.data = page_strip_buf;
    lv_image_cache_drop(&page_strip_dsc);
    return &page_strip_dsc;
}

static void page_flow_wipe() {
    if (page_timer) { lv_timer_delete(page_timer); page_timer = nullptr; }
    if (suggest_timer) { lv_timer_delete(suggest_timer); suggest_timer = nullptr; }
    page_suggest = page_suggest_slot = -1;
    page_averaged = false;
    if (band_buf) { secure_zero(band_buf, (size_t)band_rows * page_w * CAM_ZOOM); free(band_buf); }
    band_buf = nullptr;
    if (page_view) { secure_zero(page_view, page_view_size); free(page_view); }
    page_view = nullptr;
    page_view_size = 0;
    if (page_strip_store) { secure_zero(page_strip_store, page_strip_cap); free(page_strip_store); }
    page_strip_store = nullptr;
    page_strip_cap = 0;
    if (page_still) {
        platform_camera_stop();
#ifdef GOLDFISH_NEXUS_TARGET
        if (page_hi) platform_camera_page_frame_free();
        else platform_camera_still_free();
#else
        platform_camera_still_free();
#endif
    }
    secure_zero(preview_buf, sizeof(preview_buf));   // Words found's copy of the photo
    page_still = nullptr;
    page_src = nullptr;
    page_hi = false;
    secure_zero(stored, sizeof(stored));
    store_used = 0;
    word_reader_free();
    secure_zero(&page, sizeof(page));
    secure_zero(cands, sizeof(cands));
    secure_zero(slots, sizeof(slots));
    secure_zero(page_strip_buf, sizeof(page_strip_buf));
    page_picking_extra = false;
    page_err = nullptr;
    page_crowded = false;
    ncands = read_i = nslots = open_slot = 0;
    edit_slot = -1;
}

static void new_seed_wipe() {
    page_flow_wipe();
    seedqr_wipe(&pending);
    secure_zero(entropy_in, sizeof(entropy_in));
    secure_zero(word_idx, sizeof(word_idx));
    secure_zero(word_prefix, sizeof(word_prefix));
    secure_zero(last_ok, sizeof(last_ok));
    secure_zero(qr_buf, sizeof(qr_buf));
    secure_zero(txt_words, sizeof(txt_words));
    secure_zero(txt_field, sizeof(txt_field));
    secure_zero(txt_sugg, sizeof(txt_sugg));
    secure_zero(txt_tail, sizeof(txt_tail));
    secure_zero(word_list_text, sizeof(word_list_text));
    secure_zero(word_confirm_fp, sizeof(word_confirm_fp));
    secure_zero(disk_rows, sizeof(disk_rows));
    secure_zero(disk_cells, sizeof(disk_cells));
    secure_zero(disk_nums, sizeof(disk_nums));
    secure_zero(disk_labels, sizeof(disk_labels));
    secure_zero(disk_row_start, sizeof(disk_row_start));
    secure_zero(disk_row_count, sizeof(disk_row_count));
    secure_zero(disk_row_side, sizeof(disk_row_side));
    secure_zero(disk_row_in_side, sizeof(disk_row_in_side));
    secure_zero(disk_side_rows, sizeof(disk_side_rows));
    for (int i = 0; i < 24; i++) word_idx[i] = WORD_EMPTY;
    entropy_n = word_n = qr_n = block_i = 0;
    word_len = new_words;
    disk_compact = false;
    disk_sides = disk_rows_n = 0;
    disk_rows_per_side = 2;
    disk_pad_zero = true;
    disk_spread = true;
    disk_written = 0;
    disk_over_mask = 0;
    disk_layout_pad = true;
    backup_existing = backup_menu = drawing = final_flips = child_seed = child_out = child_compact = false;
    backup_kind = 0;
    punch_step = punch_i = 0;
    punch_back = false;
    secure_zero(&punch_view, sizeof(punch_view));
    backup_cancel = UI_NEW_SEED;
}

void ui_seed_entry(UiScreen method, int words, bool draw) {
    new_seed_wipe();
    new_words = words == 24 ? 24 : 12;
    word_len = new_words;
    drawing = draw;
    ui_goto(method);
}

// New seed makes 12 words unless its menu was set to 24; Home starts at
// 12, Back keeps what was picked. Enter words starts at 12 (from Seed ready, at
// the new seed's length); its menu
// changes it at any word (words_length_cb).
static void method_cb(lv_event_t *e) { ui_seed_entry((UiScreen)(intptr_t)lv_event_get_user_data(e), new_words); }
static void draw_cb(lv_event_t *) { ui_seed_entry(UI_ENTER_WORDS, new_words, true); }
static void to_new_seed_cb(lv_event_t *) { ui_seed_entry(UI_NEW_SEED, new_words); }
static void new_seed_cb(lv_event_t *) { ui_seed_entry(UI_NEW_SEED, 12); }
static void restore_cb(lv_event_t *) { ui_seed_entry(UI_ENTER_WORDS, 12); }
// Seed ready's Enter words: the backup just written has new_words words, so it starts there.
static void retype_run() { ui_seed_entry(UI_ENTER_WORDS, new_words); }
// Seed ready's Test backup: the new seed is forgotten here, so it asks first.
void ui_seed_test() {
    if (ui_current() != UI_SEED_READY || child_seed) return;
    ask("Wrote it all down?", "Goldfish forgets this seed now, and you type it back in from your backup. Check you have every word and the fingerprint.",
        "Continue", retype_run);
}
static void retype_cb(lv_event_t *) { ui_seed_test(); }
// Seed words 12 | 24 in New seed's menu: 12 is the default and enough, so 24
// stays out of the way, in the menu, for those who want it.
static void new_length_cb(lv_event_t *) {
    new_words = new_words == 12 ? 24 : 12;
    ui_goto(UI_NEW_SEED);
}

// The Back up menu is reached from Wallet options, for the loaded seed: a copy
// of it goes into `pending` for as long as the menu and what it leads to are open.
static bool backup_take_loaded() {
    new_seed_wipe();
    if (!wallet_entropy(&pending)) return false;
    new_words = wallet_word_count();
    backup_existing = true;
    return true;
}
void ui_backup_options() {
    if (backup_take_loaded()) ui_goto(UI_BACKUP_OPTIONS);
}
static void backup_options_cb(lv_event_t *) { ui_backup_options(); }
static void backup_start(int kind) {
    if (!pending.len) return;
    backup_kind = kind;
    punch_step = punch_i = 0;
    punch_back = false;
    disk_compact = false;
    disk_sides = disk_rows_n = 0;
    disk_rows_per_side = 2;
    disk_pad_zero = true;
    disk_spread = true;
    disk_written = 0;
    disk_over_mask = 0;
    disk_layout_pad = true;
    secure_zero(disk_rows, sizeof(disk_rows));
    secure_zero(disk_cells, sizeof(disk_cells));
    secure_zero(disk_nums, sizeof(disk_nums));
    secure_zero(disk_labels, sizeof(disk_labels));
    secure_zero(disk_row_start, sizeof(disk_row_start));
    secure_zero(disk_row_count, sizeof(disk_row_count));
    secure_zero(disk_row_side, sizeof(disk_row_side));
    secure_zero(disk_row_in_side, sizeof(disk_row_in_side));
    secure_zero(disk_side_rows, sizeof(disk_side_rows));
    backup_menu = true;
    ui_goto(UI_BACKUP_WARNING);
}
void ui_backup_loaded() {
    if (backup_take_loaded()) backup_start(1);
}
void ui_backup_numbers() {
    if (backup_take_loaded()) backup_start(2);
}
void ui_backup_disk() {
    if (backup_take_loaded()) backup_start(5);
}
void ui_backup_punch() {
    if (backup_take_loaded()) backup_start(3);
}
static void backup_words_cb(lv_event_t *) { backup_start(0); }
static void backup_existing_cb(lv_event_t *) { backup_start(1); }
static void backup_numbers_cb(lv_event_t *) { backup_start(2); }
static void backup_disk_cb(lv_event_t *) { backup_start(5); }
static void backup_punch_cb(lv_event_t *) { backup_start(3); }
// Leaving the Back up menu: back to Wallet options, where it was opened.
static void backup_exit_cb(lv_event_t *) { ui_goto(UI_WALLET_OPTIONS); }

static void build_new_seed() {
    lv_obj_t *scr = screen();
    menu_dots(topbar(scr, "New/Load seed", to_home_cb));   // Seed words 12 | 24

    const int RH = 52, STEP = RH + 1;
    lv_obj_t *c = card(scr, CW, 5 * STEP - 1);
    lv_obj_set_style_pad_all(c, 0, 0);
    lv_obj_set_style_clip_corner(c, true, 0);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, BAR + 2);
    char dice[24], coins[24];
    snprintf(dice, sizeof(dice), "%d rolls of one die", seed_dice_rolls(new_words));
    snprintf(coins, sizeof(coins), "%d coin flips", seed_coin_flips(new_words));
    char draw[32];
    snprintf(draw, sizeof(draw), "%d from a hat", new_words);
    struct Row { const char *icon, *title, *sub; lv_event_cb_t cb; void *ud; };
    const Row rows[] = {
        {ICON_DICE, "Dice rolls", dice, method_cb, GO(UI_ENTROPY_DICE)},
        {ICON_COINS, "Coin flips", coins, method_cb, GO(UI_ENTROPY_COINS)},
        {ICON_KEYBOARD, "Draw words", draw, draw_cb, nullptr},
        {ICON_SHIELD, "SeedKeeper new", "Generated on the card", sk_new_cb, nullptr},
        {ICON_WALLET, "SeedKeeper load", "From a card backup", sk_load_cb, nullptr},
    };
    for (int i = 0; i < 5; i++) {
        if (i) divider(c, i * STEP - 1);
        lv_obj_t *r = list_row(c, rows[i].icon, rows[i].title, rows[i].sub, rows[i].cb, rows[i].ud);
        lv_obj_set_height(r, RH);
        lv_obj_align(r, LV_ALIGN_TOP_MID, 0, i * STEP);
    }
    show(scr);
}

// ---------------------------------------------------------------- dice / coins
static lv_obj_t *ent_count, *ent_tail, *ent_bar;

static int entropy_needed() {
    if (final_flips) return seed_final_word_flips(new_words);
    return entropy_dice ? seed_dice_rolls(new_words) : seed_coin_flips(new_words);
}

static void entropy_refresh() {
    int need = entropy_needed();
    lv_label_set_text_fmt(ent_count, "%d of %d", entropy_n, need);
    lv_bar_set_value(ent_bar, entropy_n * 100 / need, LV_ANIM_OFF);
    // The most recent entries, so a mistyped one is easy to spot and undo.
    char *t = txt_tail;
    int show_n = entropy_dice ? 10 : 16, from = entropy_n > show_n ? entropy_n - show_n : 0, o = 0;
    for (int i = from; i < entropy_n; i++) {
        if (i > from && (entropy_dice || (i % 4) == 0)) t[o++] = ' ';
        t[o++] = entropy_in[i];
    }
    t[o] = 0;
    lv_label_set_text_static(ent_tail, t);
}

void ui_entropy_input(char c) {
    if ((ui_current() != UI_ENTROPY_DICE && ui_current() != UI_ENTROPY_COINS) || entropy_n >= entropy_needed()) return;
    entropy_in[entropy_n++] = c;
    if (entropy_n < entropy_needed()) { entropy_refresh(); return; }
    entropy_in[entropy_n] = 0;
    // Advisory only, and only once everything is in: the seed is derived from
    // exactly what was typed either way. The last word's few flips are too few to judge.
    if (!final_flips && entropy_check(entropy_in, entropy_n, entropy_dice)) { ui_goto(UI_ENTROPY_SUSPECT); return; }
    ui_entropy_accept();
}

void ui_entropy_accept() {
    UiScreen s = ui_current();
    if ((s != UI_ENTROPY_SUSPECT && s != UI_ENTROPY_DICE && s != UI_ENTROPY_COINS) || entropy_n != entropy_needed()) return;
    bool ok = final_flips   ? seed_final_word(word_idx, new_words, entropy_in, &pending)
              : entropy_dice ? seed_from_dice(entropy_in, entropy_n, new_words, &pending)
                             : seed_from_coins(entropy_in, entropy_n, new_words, &pending);
    secure_zero(entropy_in, sizeof(entropy_in));
    secure_zero(word_idx, sizeof(word_idx));
    for (int i = 0; i < 24; i++) word_idx[i] = WORD_EMPTY;
    entropy_n = word_n = 0;
    final_flips = false;
    ui_goto(ok ? UI_BACKUP_WARNING : UI_NEW_SEED);
}

void ui_entropy_restart() {
    if (ui_current() != UI_ENTROPY_SUSPECT) return;
    secure_zero(entropy_in, sizeof(entropy_in));
    entropy_n = 0;
    ui_goto(entropy_dice ? UI_ENTROPY_DICE : UI_ENTROPY_COINS);
}

static void entropy_accept_cb(lv_event_t *) { ui_entropy_accept(); }
static void entropy_restart_cb(lv_event_t *) { ui_entropy_restart(); }

// Every roll is in and they look invented (entropy_check.h). Nothing is said
// while typing, so nobody "fixes" their numbers along the way.
static void build_entropy_suspect() {
    lv_obj_t *scr = screen();
    lv_obj_align(icon_badge(scr, ICON_WARNING, AMBER, AMBER_DIM, 56), LV_ALIGN_TOP_MID, 0, 20);
    lv_obj_t *t = text(scr, entropy_dice ? "These rolls look made up" : "These flips look made up", &rethink_24, TEXT);
    lv_obj_set_width(t, CW);
    lv_label_set_long_mode(t, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_align(t, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_align(t, LV_ALIGN_TOP_MID, 0, 86);
    lv_obj_align(para(scr, entropy_dice ? "Real dice rarely fall like this. Anyone who guesses your rolls can take your bitcoin."
                                        : "Real coins rarely fall like this. Anyone who guesses your flips can take your bitcoin."),
                 LV_ALIGN_TOP_MID, 0, 150);
    lv_obj_align(quiet_link(scr, entropy_dice ? "I really rolled these" : "I really flipped these", entropy_accept_cb, nullptr),
                 LV_ALIGN_BOTTOM_MID, 0, -M - 52);
    place_bottom(btn_primary(scr, "Start over", entropy_restart_cb));
    show(scr);
}

static void entropy_key_cb(lv_event_t *e) { ui_entropy_input((char)(intptr_t)lv_event_get_user_data(e)); }
static void entropy_undo_cb(lv_event_t *) {
    if (entropy_n) entropy_in[--entropy_n] = 0;
    entropy_refresh();
}

// A keypad key: dice, coins and the child number keypad. Its pressed colour
// stays for a moment after the finger lifts, which until then covers the key:
// the colour goes on at once and comes off late.
constexpr uint32_t KEY_LINGER_MS = 500, KEY_FADE_MS = 100;
static const lv_style_prop_t key_tr_props[] = {LV_STYLE_BG_COLOR, 0};
static const lv_style_transition_dsc_t key_tr_on = {key_tr_props, nullptr, lv_anim_path_linear, 0, 0};
static const lv_style_transition_dsc_t key_tr_off = {key_tr_props, nullptr, lv_anim_path_linear, KEY_FADE_MS, KEY_LINGER_MS};
static lv_obj_t *key_button(lv_obj_t *scr, int x, int y, int w, int h, lv_event_cb_t cb, intptr_t v) {
    lv_obj_t *b = lv_button_create(scr);
    lv_obj_remove_style_all(b);
    lv_obj_set_size(b, w, h);
    lv_obj_set_pos(b, x, y);
    lv_obj_set_style_radius(b, 14, 0);
    lv_obj_set_style_bg_color(b, SURFACE, 0);
    lv_obj_set_style_bg_opa(b, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(b, BORDER, 0);
    lv_obj_set_style_border_width(b, 1, 0);
    lv_obj_set_style_bg_color(b, ACCENT_DIM, LV_STATE_PRESSED);
    lv_obj_set_style_transition(b, &key_tr_on, LV_STATE_PRESSED);
    lv_obj_set_style_transition(b, &key_tr_off, 0);
    lv_obj_add_event_cb(b, cb, LV_EVENT_CLICKED, (void *)v);
    return b;
}

static lv_obj_t *entropy_key(lv_obj_t *scr, int x, int y, int w, int h, const char *icon, const char *small, char v) {
    lv_obj_t *b = key_button(scr, x, y, w, h, entropy_key_cb, v);
    if (!small) {
        lv_obj_center(text(b, icon, &icons_40, TEXT));   // a die face
        return b;
    }
    // A coin: round, with the side's picture, and its value underneath.
    lv_obj_t *coin = lv_obj_create(b);
    lv_obj_remove_style_all(coin);
    lv_obj_remove_flag(coin, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_size(coin, 68, 68);
    lv_obj_set_style_radius(coin, LV_RADIUS_CIRCLE, 0);
    lv_obj_set_style_bg_color(coin, ACCENT_DIM, 0);
    lv_obj_set_style_bg_opa(coin, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(coin, ACCENT, 0);
    lv_obj_set_style_border_width(coin, 2, 0);
    lv_obj_align(coin, LV_ALIGN_CENTER, 0, -12);
    lv_obj_center(text(coin, icon, &icons_40, ACCENT));
    lv_obj_align(text(b, small, &inter_13, TEXT_3), LV_ALIGN_CENTER, 0, 40);
    return b;
}

static void word_recall();

// From the last word's coin flips, back to the drawn words.
static void final_flips_back_cb(lv_event_t *) {
    final_flips = false;
    secure_zero(entropy_in, sizeof(entropy_in));
    entropy_n = 0;
    word_n--;
    word_recall();
    ui_goto(UI_ENTER_WORDS);
}

static void entropy_leave() { to_new_seed_cb(nullptr); }
static void entropy_back_cb(lv_event_t *) {
    if (!entropy_n) { entropy_leave(); return; }
    ask(entropy_dice ? "Discard these rolls?" : "Discard these flips?",
        entropy_dice ? "The rolls entered so far are forgotten." : "The flips entered so far are forgotten.",
        "Discard", entropy_leave, true);
}

static void build_entropy(bool dice) {
    entropy_dice = dice;
    lv_obj_t *scr = screen();
    topbar(scr, final_flips ? "Last word" : dice ? "Dice rolls" : "Coin flips",
           final_flips ? final_flips_back_cb : entropy_back_cb);
    ent_count = text(scr, "", &rethink_24, TEXT);
    lv_obj_align(ent_count, LV_ALIGN_TOP_MID, 0, BAR + 2);
    ent_bar = lv_bar_create(scr);
    lv_obj_set_size(ent_bar, CW, 4);
    lv_bar_set_range(ent_bar, 0, 100);
    lv_obj_set_style_bg_color(ent_bar, SURFACE_2, LV_PART_MAIN);
    lv_obj_set_style_bg_color(ent_bar, ACCENT, LV_PART_INDICATOR);
    lv_obj_align(ent_bar, LV_ALIGN_TOP_MID, 0, BAR + 36);
    ent_tail = text(scr, "", &mono_16, TEXT_2);
    lv_obj_align(ent_tail, LV_ALIGN_TOP_MID, 0, BAR + 50);
    lv_obj_align(text(scr, dice ? "Roll one die, tap what it shows" : "Flip a coin, tap what it shows",
                      &inter_13, TEXT_3),
                 LV_ALIGN_TOP_MID, 0, BAR + 76);

    const int y0 = BAR + 104;
    if (dice) {
        static const char *faces[] = {ICON_DICE_1, ICON_DICE_2, ICON_DICE_3, ICON_DICE_4, ICON_DICE_5, ICON_DICE_6};
        const int kw = (CW - 16) / 3, kh = 56;
        for (int i = 0; i < 6; i++)
            entropy_key(scr, M + (i % 3) * (kw + 8), y0 + (i / 3) * (kh + 8), kw, kh, faces[i], nullptr, char('1' + i));
    } else {
        const int kw = (CW - 8) / 2;
        entropy_key(scr, M, y0, kw, 120, ICON_HEADS, "Heads = 1", '1');
        entropy_key(scr, M + kw + 8, y0, kw, 120, ICON_TAILS, "Tails = 0", '0');
    }
    lv_obj_align(quiet_link(scr, "Undo", entropy_undo_cb, nullptr), LV_ALIGN_BOTTOM_MID, 0, -8);
    entropy_refresh();
    show(scr);
}

// ---------------------------------------------------------------- enter words
static lv_obj_t *word_field, *word_kb, *word_sugg_row;
static int sugg_idx[WORD_SUGG];
static const char *kb_map[] = {"q", "w", "e", "r", "t", "y", "u", "i", "o", "p", "\n",
                               "a", "s", "d", "f", "g", "h", "j", "k", "l", "\n",
                               "z", "x", "c", "v", "b", "n", "m", "Del", ""};
// A word by its number, its place in the BIP-39 word list counted from 1 (0001
// to 2048): read back from a metal backup of word numbers or punched washers.
// Type by abc | 123 in Enter words' menu switches to it.
static const char *num_map[] = {"1", "2", "3", "4", "\n", "5", "6", "7", "8", "\n", "9", "0", "Del", ""};
static bool word_numbers;   // the keyboard has digits: the field holds a word's number

static bool word_filled_slot(int i) { return i >= 0 && i < 24 && word_idx[i] != WORD_EMPTY && word_idx[i] < 2048; }
static bool word_any_filled() {
    for (int i = 0; i < 24; i++)
        if (word_filled_slot(i)) return true;
    return false;
}
static bool word_prior_filled() {
    for (int i = 0; i + 1 < word_len; i++)
        if (!word_filled_slot(i)) return false;
    return true;
}
static bool word_all_filled() {
    for (int i = 0; i < word_len; i++)
        if (!word_filled_slot(i)) return false;
    return true;
}
static bool word_valid_len() { return word_len == 12 || word_len == 24; }
static bool word_seed_ready() {
    if (!word_valid_len() || !word_all_filled()) return false;
    SeedEntropy e;
    bool ok = seed_from_words(word_idx, word_len, &e);
    seedqr_wipe(&e);
    return ok;
}
static bool word_is_last() {
    return edit_slot < 0 && !drawing && word_valid_len() && word_n == word_len - 1 && word_prior_filled();
}
static bool word_allowed(int i) { return !word_is_last() || ((last_ok[i >> 3] >> (i & 7)) & 1); }
static void sugg_cb(lv_event_t *e);

// Words the user may pick with this prefix: count, and the first `max` of them.
static int word_matches(const char *prefix, int *out, int max) {
    int first, cnt = seed_words_with_prefix(prefix, &first), n = 0;
    for (int i = first; cnt && i < first + cnt; i++) {
        if (!word_allowed(i)) continue;
        if (n < max) out[n] = i;
        n++;
    }
    return n;
}

// Whether a word may be picked whose number starts with these digits (up to four).
static bool number_leads(const char *digits) {
    int l = strlen(digits), lo = atoi(digits), span = 1;
    for (int k = l; k < 4; k++) { lo *= 10; span *= 10; }
    for (int v = lo < 1 ? 1 : lo; v < lo + span && v <= 2048; v++)
        if (word_allowed(v - 1)) return true;
    return false;
}

static void words_refresh() {
    snprintf(txt_field, sizeof(txt_field), "%s_", word_prefix);
    lv_label_set_text_static(word_field, txt_field);
    int n = 0;
    if (word_numbers) {   // four digits: the one word with that number
        int v = atoi(word_prefix);
        if (strlen(word_prefix) == 4 && v >= 1 && v <= 2048 && word_allowed(v - 1)) sugg_idx[n++] = v - 1;
    } else if (word_prefix[0]) {
        n = word_matches(word_prefix, sugg_idx, WORD_SUGG);
        if (n > WORD_SUGG) n = 0;   // too many to scroll (1-2 letters): keep typing
    }
    while (lv_obj_get_child_count(word_sugg_row) > 0)
        lv_obj_delete(lv_obj_get_child(word_sugg_row, 0));
    if (n > 0) {
        lv_obj_remove_flag(word_sugg_row, LV_OBJ_FLAG_HIDDEN);
        const int chip_h = landscape ? 38 : 40;   // same as the row; not measured before layout
        for (int i = 0; i < n; i++) {
            snprintf(txt_sugg[i], sizeof(txt_sugg[i]), "%s", seed_word(sugg_idx[i]));
            lv_obj_t *s = lv_button_create(word_sugg_row);
            lv_obj_remove_style_all(s);
            lv_obj_set_size(s, LV_SIZE_CONTENT, chip_h);
            lv_obj_set_style_pad_hor(s, 10, 0);
            lv_obj_set_style_radius(s, 12, 0);
            lv_obj_set_style_bg_color(s, ACCENT_DIM, 0);
            lv_obj_set_style_bg_opa(s, LV_OPA_COVER, 0);
            lv_obj_set_style_bg_color(s, ACCENT, LV_STATE_PRESSED);
            lv_obj_add_event_cb(s, sugg_cb, LV_EVENT_CLICKED, (void *)(intptr_t)i);
            lv_obj_t *l = text(s, "", &inter_17_semi, ACCENT);
            lv_label_set_text_static(l, txt_sugg[i]);
            lv_obj_center(l);
        }
        lv_obj_update_layout(word_sugg_row);
        lv_obj_scroll_to_x(word_sugg_row, 0, LV_ANIM_OFF);
    } else {
        lv_obj_add_flag(word_sugg_row, LV_OBJ_FLAG_HIDDEN);
    }
    // Only letters (or digits) that still lead to a word (on the last word: one with a valid checksum).
    size_t l = strlen(word_prefix);
    for (uint32_t b = 0, keys = word_numbers ? 11 : 27; b < keys; b++) {
        const char *k = lv_buttonmatrix_get_button_text(word_kb, b);
        if (k[1]) continue;   // Del
        char p[10];
        memcpy(p, word_prefix, l);
        p[l] = k[0];
        p[l + 1] = 0;
        bool ok = word_numbers ? l < 4 && number_leads(p)
                               : l + 1 < sizeof(word_prefix) && word_matches(p, nullptr, 0) > 0;
        if (ok) lv_buttonmatrix_clear_button_ctrl(word_kb, b, LV_BUTTONMATRIX_CTRL_DISABLED);
        else lv_buttonmatrix_set_button_ctrl(word_kb, b, LV_BUTTONMATRIX_CTRL_DISABLED);
    }
}

static bool load_words();
static bool page_set_word(int idx);
static void word_list_open();

// The word entered on the screen about to show, if there was one (Back, and
// forward again over words already entered): in the field, to accept as it is
// or change. Without it Back showed an empty field, and one lost one's place.
static void word_recall() {
    word_prefix[0] = 0;
    if (word_n >= 0 && word_n < word_len && word_filled_slot(word_n)) {
        uint16_t idx = word_idx[word_n];
        if (word_numbers) snprintf(word_prefix, sizeof(word_prefix), "%04d", idx + 1);
        else snprintf(word_prefix, sizeof(word_prefix), "%s", seed_word(idx));
    }
}

static void last_ok_fill() {
    memset(last_ok, 0, sizeof(last_ok));
    if (!word_valid_len() || !word_prior_filled()) return;
    uint16_t last[128];
    int n = seed_valid_last_words(word_idx, word_len, last);
    for (int i = 0; i < n; i++) last_ok[last[i] >> 3] |= 1 << (last[i] & 7);
    secure_zero(last, sizeof(last));
}

// Seed words 12 | 24 in Enter words' menu: the length can change at any word and
// the words entered stay (a backup's first words are the same either way).
// Back to 12 from word 13 or later goes to word 12, and the words after it
// stay too, so a tap by mistake is undone by tapping 24 (load_words takes
// the first 12 and wipes the rest).
static void words_length_cb(int target) {
    target = target == 24 ? 24 : 12;
    new_words = target;
    word_len = target;
    const bool moved = word_n > word_len - 1;
    if (moved) word_n = word_len - 1;
    last_ok_fill();
    // Letters typed stay if this is still the same word and they still lead to
    // one (the last word takes only those that fit the checksum).
    if (moved || !word_prefix[0] || !word_matches(word_prefix, nullptr, 0)) word_recall();
    ui_goto(UI_ENTER_WORDS);
}

static bool word_accept(int idx) {
    if (edit_slot >= 0) return page_set_word(idx);   // the keyboard was opened from the list
    if (idx < 0 || word_n < 0 || word_n >= word_len || !word_allowed(idx)) return false;
    word_idx[word_n] = uint16_t(idx);
    word_prefix[0] = 0;
    word_n++;
    if (drawing && word_n == word_len - 1) {   // the last word comes from coin flips
        final_flips = true;
        entropy_n = 0;
        ui_goto(UI_ENTROPY_COINS);
        return true;
    }
    if (word_n >= word_len) word_n = word_len > 0 ? word_len - 1 : 0;
    word_recall();
    if (word_is_last()) last_ok_fill();
    ui_goto(UI_ENTER_WORDS);
    if (word_seed_ready()) word_list_open();   // show the checked list (scrolled to Accept)
    return true;
}

// All of word_idx in: load the seed (or back to the start if the checksum is wrong).
static bool load_words() {
    SeedEntropy e;
    bool ok = seed_from_words(word_idx, word_n, &e);
    secure_zero(word_idx, sizeof(word_idx));
    for (int i = 0; i < 24; i++) word_idx[i] = WORD_EMPTY;
    word_n = 0;
    word_len = new_words;
    if (ok) loading_show();
    ok = ok && wallet_load(e);
    seedqr_wipe(&e);
    ui_goto(ok ? UI_WALLET : UI_HOME);
    return ok;
}

bool ui_enter_word(const char *w) {
    int first;
    if (ui_current() != UI_ENTER_WORDS || !seed_words_with_prefix(w, &first) || strcmp(seed_word(first), w)) return false;
    return word_accept(first);
}

bool ui_words_accept() {
    if (ui_current() != UI_ENTER_WORDS || !word_seed_ready()) return false;
    word_list_close();
    word_n = word_len;
    return load_words();
}

static void sugg_cb(lv_event_t *e) { word_accept(sugg_idx[(intptr_t)lv_event_get_user_data(e)]); }

void ui_word_key(const char *k) {
    if (ui_current() != UI_ENTER_WORDS) return;
    size_t l = strlen(word_prefix);
    if (!strcmp(k, "Del")) { if (l) word_prefix[l - 1] = 0; }
    else if (l + 1 < sizeof(word_prefix)) { word_prefix[l] = k[0]; word_prefix[l + 1] = 0; }
    words_refresh();
}

// Type by abc | 123: the other keyboard, with this word (if entered before) in its terms.
void ui_words_numbers(bool on) {
    if (ui_current() != UI_ENTER_WORDS || word_numbers == on) return;
    word_numbers = on;
    if (edit_slot >= 0) word_prefix[0] = 0;
    else word_recall();
    ui_goto(UI_ENTER_WORDS);
}

static void kb_cb(lv_event_t *e) {
    uint32_t b = lv_buttonmatrix_get_selected_button(word_kb);
    if (b != LV_BUTTONMATRIX_BUTTON_NONE && !kb_sliding) ui_word_key(lv_buttonmatrix_get_button_text(word_kb, b));
}

static void words_leave() {
    if (drawing) to_new_seed_cb(nullptr);
    else ui_goto(UI_HOME);
}
static void words_back_cb(lv_event_t *) {
    if (edit_slot >= 0) { edit_slot = -1; word_prefix[0] = 0; ui_goto(UI_PAGE_REVIEW); return; }   // back to the list
    if (!word_n) {
        if (word_any_filled()) ask("Discard these words?", "The words entered so far are forgotten.", "Discard", words_leave, true);
        else words_leave();
        return;
    }
    word_n--;
    last_ok_fill();
    word_recall();
    ui_goto(UI_ENTER_WORDS);
}

// The menu under the three dots at the right of New seed's, Enter words' and
// Passphrase's bars: Turn screen on the two with a keyboard, Seed words 12 | 24
// on New seed and Enter words, and Type by abc | 123 (letters or word numbers)
// on Enter words. A pair shows which is in use.
static void words_menu_cb(lv_event_t *e) {
    const intptr_t what = (intptr_t)lv_event_get_user_data(e);
    const bool new_seed = ui_current() == UI_NEW_SEED;
    ask_close();
    if (what == 0) ui_turn();
    else if (what == 1 || what == 2) ui_words_numbers(what == 2);
    else if (what == 12 || what == 24) {
        if (new_seed) { if (new_words != what) new_length_cb(nullptr); }
        else if (new_words != what || word_len != what) words_length_cb((int)what);
    }
}
void ui_words_menu() {
    const bool new_seed = ui_current() == UI_NEW_SEED, words = ui_current() == UI_ENTER_WORDS;
    if (!new_seed && !words && ui_current() != UI_PASSPHRASE) return;
    ask_close();
    menu_scrim = lv_obj_create(lv_layer_top());
    lv_obj_remove_style_all(menu_scrim);
    lv_obj_set_size(menu_scrim, LV_PCT(100), LV_PCT(100));
    lv_obj_set_style_bg_color(menu_scrim, lv_color_black(), 0);
    lv_obj_set_style_bg_opa(menu_scrim, LV_OPA_30, 0);
    lv_obj_add_flag(menu_scrim, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_remove_flag(menu_scrim, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_event_cb(menu_scrim, [](lv_event_t *) { ask_close(); }, LV_EVENT_CLICKED, nullptr);   // a tap beside it closes it
    constexpr int IN = 184, ROW = 44, SEG = 40;
    lv_obj_t *c = card(menu_scrim, IN + 16, LV_SIZE_CONTENT);
    lv_obj_set_style_pad_all(c, 8, 0);
    lv_obj_set_style_pad_row(c, 0, 0);
    lv_obj_set_flex_flow(c, LV_FLEX_FLOW_COLUMN);
    lv_obj_align(c, LV_ALIGN_TOP_RIGHT, -6, BAR - 4);
    // Turn screen (not on New seed): the whole row is the button.  The
    // Nexus target keeps all screens upright (platform_landscape is a no-op).
#ifndef GOLDFISH_NEXUS_TARGET
    if (!new_seed) {
        lv_obj_t *turn = lv_button_create(c);
        lv_obj_remove_style_all(turn);
        lv_obj_set_size(turn, IN, ROW);
        lv_obj_set_style_radius(turn, 10, 0);
        lv_obj_set_style_bg_color(turn, SURFACE_2, LV_STATE_PRESSED);
        lv_obj_set_style_bg_opa(turn, LV_OPA_COVER, LV_STATE_PRESSED);
        lv_obj_add_event_cb(turn, words_menu_cb, LV_EVENT_CLICKED, nullptr);
        lv_obj_align(text(turn, "Turn screen", &inter_15, TEXT), LV_ALIGN_LEFT_MID, 6, 0);
    }
#endif
    // The word-slot list, also reachable while the screen is turned (where
    // the title is not a drop-down) and after dismissing the checked list.
    if (words && !drawing && edit_slot < 0) {
        lv_obj_t *wl = lv_button_create(c);
        lv_obj_remove_style_all(wl);
        lv_obj_set_size(wl, IN, ROW);
        lv_obj_set_style_radius(wl, 10, 0);
        lv_obj_set_style_bg_color(wl, SURFACE_2, LV_STATE_PRESSED);
        lv_obj_set_style_bg_opa(wl, LV_OPA_COVER, LV_STATE_PRESSED);
        lv_obj_add_event_cb(wl, [](lv_event_t *) { word_list_open(); }, LV_EVENT_CLICKED, nullptr);
        lv_obj_align(text(wl, "Word list", &inter_15, TEXT), LV_ALIGN_LEFT_MID, 6, 0);
    }
    // A row with two choices, the one in use highlighted.
    auto pair = [&](const char *label, const char *a, const char *b, intptr_t va, intptr_t vb, bool second) {
        lv_obj_t *row = lv_obj_create(c);
        lv_obj_remove_style_all(row);
        lv_obj_set_size(row, IN, ROW);
        lv_obj_remove_flag(row, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_align(text(row, label, &inter_15, TEXT), LV_ALIGN_LEFT_MID, 6, 0);
        lv_obj_t *sw = lv_obj_create(row);
        lv_obj_remove_style_all(sw);
        lv_obj_remove_flag(sw, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_size(sw, 2 * SEG + 4, 32);
        lv_obj_align(sw, LV_ALIGN_RIGHT_MID, -2, 0);
        lv_obj_set_style_radius(sw, LV_RADIUS_CIRCLE, 0);
        lv_obj_set_style_bg_color(sw, SURFACE_2, 0);
        lv_obj_set_style_bg_opa(sw, LV_OPA_COVER, 0);
        for (int i = 0; i < 2; i++) {
            const bool on = (i == 1) == second;
            lv_obj_t *k = lv_button_create(sw);
            lv_obj_remove_style_all(k);
            lv_obj_set_size(k, SEG, 28);
            lv_obj_align(k, i ? LV_ALIGN_RIGHT_MID : LV_ALIGN_LEFT_MID, i ? -2 : 2, 0);
            lv_obj_set_ext_click_area(k, 6);
            lv_obj_set_style_radius(k, LV_RADIUS_CIRCLE, 0);
            lv_obj_set_style_bg_color(k, ACCENT_DIM, 0);
            lv_obj_set_style_bg_opa(k, on ? LV_OPA_COVER : LV_OPA_TRANSP, 0);
            lv_obj_add_event_cb(k, words_menu_cb, LV_EVENT_CLICKED, (void *)(i ? vb : va));
            lv_obj_center(text(k, i ? b : a, &inter_13, on ? ACCENT : TEXT_2));
        }
    };
    if (new_seed || (words && !drawing && edit_slot < 0)) pair("Seed words", "12", "24", 12, 24, new_words == 24);   // not for a drawn seed, nor while fixing one word of a page
    if (words) pair("Type by", "abc", "123", 1, 2, word_numbers);
}

// The word editor's title opens a dropdown of every word slot (Enter words,
// upright, not while drawing the last word or fixing one word of a page).
// The list keeps the selected 12 or 24 slots: - removes a word, shifts the
// following words up and leaves an empty slot at the end; + inserts an empty
// word before its row and shifts the following words down, discarding the
// trailing empty slot (so + is disabled/greyed while the last word is filled).
// Tapping a word's label moves it to the keyboard's field.
static bool word_list_editable() {
    return ui_current() == UI_ENTER_WORDS && edit_slot < 0 && !drawing;
}
static void word_list_refresh() {
    // Free the old list now: with 24 rows, leaving it for async deletion while
    // building the replacement exceeded the simulator's small LVGL heap.
    if (word_list_scrim) {
        lv_obj_delete(word_list_scrim);
        word_list_scrim = nullptr;
    }
    ui_goto(UI_ENTER_WORDS);
    word_list_open();
}
static void word_list_accept_cb(lv_event_t *) {
    if (!word_list_editable() || !word_seed_ready()) return;
    ui_words_accept();
}
static bool word_list_can_insert() {
    return word_valid_len() && !word_filled_slot(word_len - 1);
}
static void word_list_plus_cb(lv_event_t *e) {
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (!word_list_editable() || !word_list_can_insert() || i < 0 || i >= word_len) return;
    for (int j = word_len - 1; j > i; j--) word_idx[j] = word_idx[j - 1];
    word_idx[i] = WORD_EMPTY;
    if (i <= word_n) word_n++;
    if (word_n >= word_len) word_n = word_len - 1;
    word_prefix[0] = 0;
    last_ok_fill();
    word_recall();
    word_list_refresh();
}
static void word_list_minus_cb(lv_event_t *e) {
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (!word_list_editable() || !word_valid_len() || i < 0 || i >= word_len) return;
    for (int j = i; j + 1 < word_len; j++) word_idx[j] = word_idx[j + 1];
    word_idx[word_len - 1] = WORD_EMPTY;
    if (word_n > i) word_n--;
    if (word_n >= word_len) word_n = word_len - 1;
    word_prefix[0] = 0;
    last_ok_fill();
    word_recall();
    word_list_refresh();
}
static void word_list_select_cb(lv_event_t *e) {
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (!word_list_editable() || i < 0 || i >= word_len) return;
    word_list_close();
    word_n = i;
    word_prefix[0] = 0;
    last_ok_fill();
    word_recall();
    ui_goto(UI_ENTER_WORDS);
}
static void word_list_open() {
    if (!word_list_editable()) return;
    ask_close();
    word_list_scrim = lv_obj_create(lv_layer_top());
    lv_obj_remove_style_all(word_list_scrim);
    lv_obj_set_size(word_list_scrim, LV_PCT(100), LV_PCT(100));
    lv_obj_set_style_bg_color(word_list_scrim, lv_color_black(), 0);
    lv_obj_set_style_bg_opa(word_list_scrim, LV_OPA_30, 0);
    lv_obj_add_flag(word_list_scrim, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_remove_flag(word_list_scrim, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_event_cb(word_list_scrim, [](lv_event_t *) { word_list_close(); }, LV_EVENT_CLICKED, nullptr);

    constexpr int ROW_H = 40, SIDE_W = 30, PAD = 4, ACCEPT_H = 44, GAP = 6;
    int max_rows = (scr_h() - BAR - 12) / ROW_H;
    if (max_rows > 8) max_rows = 8;
    if (max_rows < 3) max_rows = 3;
    const int visible = word_len < max_rows ? word_len : max_rows;
    const int cw = W - 12, ch = visible * ROW_H + 2 * PAD + 2;
    lv_obj_t *c = card(word_list_scrim, cw, ch);
    lv_obj_set_style_pad_all(c, PAD, 0);
    lv_obj_add_flag(c, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_scroll_dir(c, LV_DIR_VER);
    lv_obj_set_scrollbar_mode(c, LV_SCROLLBAR_MODE_OFF);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, BAR - 2);

    const int inner = cw - 2 * PAD - 2;   // card border and padding
    const int word_w = inner - 2 * SIDE_W - 4;
    const bool can_insert = word_list_can_insert();
    for (int i = 0; i < word_len; i++) {
        const int y = i * ROW_H;
        const bool filled = word_filled_slot(i);
        if (filled) snprintf(word_list_text[i], sizeof(word_list_text[i]), "%d  %s", i + 1, seed_word(word_idx[i]));
        else snprintf(word_list_text[i], sizeof(word_list_text[i]), "%d  empty", i + 1);
        auto side = [&](const char *s, int x, bool on, lv_event_cb_t cb) {
            lv_obj_t *b = text(c, s, &inter_17_semi, on ? TEXT : TEXT_3);
            lv_obj_set_size(b, SIDE_W, ROW_H);
            lv_obj_set_pos(b, x, y);
            lv_obj_set_style_text_align(b, LV_TEXT_ALIGN_CENTER, 0);
            lv_obj_set_style_pad_top(b, 9, 0);
            if (on) {
                lv_obj_set_ext_click_area(b, 4);
                lv_obj_set_style_radius(b, 8, 0);
                lv_obj_set_style_bg_color(b, ACCENT_DIM, LV_STATE_PRESSED);
                lv_obj_set_style_bg_opa(b, LV_OPA_COVER, LV_STATE_PRESSED);
                lv_obj_add_flag(b, LV_OBJ_FLAG_CLICKABLE);
                lv_obj_add_event_cb(b, cb, LV_EVENT_CLICKED, (void *)(intptr_t)i);
            }
            return b;
        };
        side("+", 0, can_insert, word_list_plus_cb);
        side("-", inner - SIDE_W, word_valid_len(), word_list_minus_cb);
        lv_obj_t *w = text(c, "", &mono_16, filled ? (i == word_n ? ACCENT : TEXT) : TEXT_3, LV_TEXT_ALIGN_LEFT);
        lv_label_set_text_static(w, word_list_text[i]);
        lv_label_set_long_mode(w, LV_LABEL_LONG_DOT);
        lv_obj_set_size(w, word_w, ROW_H);
        lv_obj_set_pos(w, SIDE_W + 2, y);
        lv_obj_set_style_pad_left(w, 4, 0);
        lv_obj_set_style_pad_top(w, 11, 0);
        lv_obj_set_style_radius(w, 8, 0);
        if (i == word_n) {
            lv_obj_set_style_bg_color(w, ACCENT_DIM, 0);
            lv_obj_set_style_bg_opa(w, LV_OPA_COVER, 0);
        }
        lv_obj_set_style_bg_color(w, SURFACE_2, LV_STATE_PRESSED);
        lv_obj_set_style_bg_opa(w, LV_OPA_COVER, LV_STATE_PRESSED);
        lv_obj_add_flag(w, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_add_event_cb(w, word_list_select_cb, LV_EVENT_CLICKED, (void *)(intptr_t)i);
    }
    const bool ready = word_seed_ready();
    if (ready) {
        word_confirm_fp[0] = 0;
        SeedEntropy fe;
        if (seed_from_words(word_idx, word_len, &fe)) {
            char hex[9];
            if (seed_fingerprint_hex(fe, hex))
                snprintf(word_confirm_fp, sizeof(word_confirm_fp), "%.4s %.4s", hex, hex + 4);
            seedqr_wipe(&fe);
        }
        lv_obj_t *row = lv_obj_create(c);
        lv_obj_remove_style_all(row);
        lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_remove_flag(row, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_size(row, inner, ACCEPT_H);
        lv_obj_set_pos(row, 0, word_len * ROW_H + GAP);
        lv_obj_set_flex_flow(row, LV_FLEX_FLOW_ROW);
        lv_obj_set_flex_align(row, LV_FLEX_ALIGN_SPACE_BETWEEN, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
        lv_obj_set_style_pad_column(row, 4, 0);
        fingerprint_pill(row, word_confirm_fp);
        lv_obj_t *acc = btn_primary(row, "Accept", word_list_accept_cb);
        lv_obj_set_size(acc, 80, ACCEPT_H);
    }
    lv_obj_update_layout(c);
    int scroll_y = 0;
    if (ready) {
        scroll_y = word_len * ROW_H + GAP + ACCEPT_H - visible * ROW_H + 2;
    } else if (word_n >= visible) {
        scroll_y = (word_n - visible + 1) * ROW_H;
    }
    if (scroll_y > 0) lv_obj_scroll_to_y(c, scroll_y, LV_ANIM_OFF);
}

static void build_enter_words() {
    lv_obj_t *scr = screen();
    char title[24];
    snprintf(title, sizeof(title), "Word %d of %d", (edit_slot >= 0 ? edit_slot : word_n) + 1,
             drawing ? new_words - 1 : edit_slot >= 0 ? new_words : word_len);
    // Turned: the field is in the bar, with which word this is ("3 of 12") at
    // its right in place of the title; under it one row with the two
    // suggestions and, at its right, what upright goes around them.
    constexpr int FIELD_X = 50, ROW_Y = BAR + 2, ROW_H = 38, COUNT_W = 58;
    const bool list_title = !landscape && edit_slot < 0 && !drawing;
    lv_obj_t *bar = topbar(scr, landscape || list_title ? "" : title, words_back_cb);
    if (list_title) {
        lv_obj_t *tb = lv_button_create(bar);
        lv_obj_remove_style_all(tb);
        lv_obj_set_size(tb, LV_SIZE_CONTENT, 44);
        lv_obj_set_flex_flow(tb, LV_FLEX_FLOW_ROW);
        lv_obj_set_flex_align(tb, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
        lv_obj_set_style_pad_hor(tb, 10, 0);
        lv_obj_set_style_pad_column(tb, 4, 0);
        lv_obj_set_style_radius(tb, 10, 0);
        lv_obj_set_style_bg_color(tb, SURFACE_2, LV_STATE_PRESSED);
        lv_obj_set_style_bg_opa(tb, LV_OPA_COVER, LV_STATE_PRESSED);
        lv_obj_add_event_cb(tb, [](lv_event_t *) { word_list_open(); }, LV_EVENT_CLICKED, nullptr);
        text(tb, title, &inter_17_semi, TEXT);
        text(tb, LV_SYMBOL_DOWN, &lv_font_montserrat_14, TEXT_3);
        lv_obj_align(tb, LV_ALIGN_CENTER, 0, 2);
    }
    lv_obj_set_width(bar, scr_w());
    menu_dots(bar);
    if (landscape) lv_obj_align(text(bar, title + 5, &inter_13, TEXT_3), LV_ALIGN_RIGHT_MID, -2 - TURN_W - 4, 2);   // past "Word "
    lv_obj_t *f = landscape ? card(bar, scr_w() - FIELD_X - TURN_W - 4 - COUNT_W, 40) : card(scr, CW, 40);
    lv_obj_set_style_pad_ver(f, 0, 0);
    if (landscape) lv_obj_align(f, LV_ALIGN_LEFT_MID, FIELD_X, 2);
    else lv_obj_align(f, LV_ALIGN_TOP_MID, 0, BAR + 2);
    // The back arrow's touch area reaches under the field's start: touches there are the arrow's.
    if (landscape) lv_obj_remove_flag(f, LV_OBJ_FLAG_CLICKABLE);
    word_field = text(f, "", &mono_22, TEXT, LV_TEXT_ALIGN_LEFT);
    lv_obj_align(word_field, LV_ALIGN_LEFT_MID, 0, 0);

    // A horizontally scrollable hint chip strip just above the keyboard.
    const int sugg_y = landscape ? ROW_Y : H - (3 * 44 + 8) - 48;
    word_sugg_row = lv_obj_create(scr);
    lv_obj_remove_style_all(word_sugg_row);
    lv_obj_set_pos(word_sugg_row, M, sugg_y);
    lv_obj_set_size(word_sugg_row, scr_w() - 2 * M, landscape ? ROW_H : 40);
    lv_obj_set_flex_flow(word_sugg_row, LV_FLEX_FLOW_ROW);
    lv_obj_set_style_pad_all(word_sugg_row, 0, 0);
    lv_obj_set_style_pad_column(word_sugg_row, 6, 0);
    lv_obj_set_scroll_dir(word_sugg_row, LV_DIR_HOR);
    lv_obj_set_scrollbar_mode(word_sugg_row, LV_SCROLLBAR_MODE_OFF);
    lv_obj_add_flag(word_sugg_row, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(word_sugg_row, LV_OBJ_FLAG_SCROLL_ELASTIC);
    lv_obj_add_flag(word_sugg_row, LV_OBJ_FLAG_HIDDEN);

    word_kb = lv_buttonmatrix_create(scr);
    lv_buttonmatrix_set_map(word_kb, word_numbers ? num_map : kb_map);
    lv_obj_set_size(word_kb, scr_w(), landscape ? scr_h() - ROW_Y - ROW_H - 2 : 3 * 44 + 8);
    lv_obj_align(word_kb, LV_ALIGN_BOTTOM_MID, 0, 0);
    kb_style(word_kb);
    lv_obj_set_style_bg_opa(word_kb, LV_OPA_30, LV_PART_ITEMS | LV_STATE_DISABLED);
    lv_obj_set_style_text_color(word_kb, TEXT_3, LV_PART_ITEMS | LV_STATE_DISABLED);
    const int keys = word_numbers ? 11 : 27;
    lv_buttonmatrix_set_button_width(word_kb, keys - 1, 2);   // "Del" spans two keys
    for (int b = 0; b < keys; b++) lv_buttonmatrix_set_button_ctrl(word_kb, b, lv_buttonmatrix_ctrl_t(KB_CHAR));   // Del too
    lv_obj_add_event_cb(word_kb, kb_cb, LV_EVENT_VALUE_CHANGED, nullptr);
    words_refresh();
    show(scr);
}


// ---------------------------------------------------------------- written page screens
// A box over word candidate i on the photo under the top bar (amber: a gap
// where a word should be). Shared styles: a page can have 160 boxes, each a bare object.
static lv_style_t box_style, gap_style;
static lv_obj_t *word_box(lv_obj_t *scr, int i) {
    static bool styled;
    if (!styled) {
        lv_style_init(&box_style);
        lv_style_set_border_width(&box_style, 1);
        lv_style_set_border_color(&box_style, ACCENT);
        lv_style_set_bg_opa(&box_style, LV_OPA_TRANSP);
        lv_style_init(&gap_style);
        lv_style_set_border_color(&gap_style, AMBER);
        styled = true;
    }
    float xy[8], x0 = 1e9f, y0 = 1e9f, x1 = -1e9f, y1 = -1e9f;
    page_corners(&page, cands[i].piece, xy);
    for (int k = 0; k < 4; k++) {
        x0 = fminf(x0, xy[2 * k]); x1 = fmaxf(x1, xy[2 * k]);
        y0 = fminf(y0, xy[2 * k + 1]); y1 = fmaxf(y1, xy[2 * k + 1]);
    }
    int bx = int(x0 * PREV_W / page_w) - 1, by = int(y0 * PREV_H / page_h) - 1;
    lv_obj_t *o = lv_obj_create(scr);
    lv_obj_remove_style_all(o);
    lv_obj_add_style(o, &box_style, 0);
    if (page.words[cands[i].piece].guessed) lv_obj_add_style(o, &gap_style, 0);
    lv_obj_remove_flag(o, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_pos(o, bx, BAR + by);
    lv_obj_set_size(o, int(x1 * PREV_W / page_w) + 2 - bx, int(y1 * PREV_H / page_h) + 2 - by);
    return o;
}

// Taking the picture on Scan seed: the frozen photo dimmed under an accent
// frame, so it reads as taken, not hung; then each word found boxed, grey
// until its sharper strip is cut, accent once it is (a gap stays amber): the
// only motion while the camera holds the screen.
static lv_obj_t *page_boxes[PAGE_MAX_WORDS];

bool ui_page_read() {
    int w, h;
#ifdef GOLDFISH_NEXUS_TARGET
    uint8_t *g = platform_camera_page_frame(&w, &h, &page_room);
#else
    uint8_t *g = platform_camera_still(&w, &h, &page_room);
#endif
    if (!g) {
        // Leave the wait disarmed even though its shutter stays hidden under
        // the status, or the next tap would disarm instead of taking a photo.
        armed = false;
        hold_tip_focusing = false;
        lv_arc_set_value(shutter_ring, 0);
        scan_status("No picture yet", "Hold still and try again", AMBER);
        return false;
    }
    // The camera stays on for the sharper bands, and this screen stays up with the
    // preview frozen until Words found: about a second, the user holding still.
    if (scan_timer) { lv_timer_delete(scan_timer); scan_timer = nullptr; }
    lv_obj_add_flag(outline, LV_OBJ_FLAG_HIDDEN);   // no more frames to take it away
#ifdef GOLDFISH_NEXUS_TARGET
    scan_worker_stop();
    platform_camera_preview_active(false);
#endif
    qrscan_free();   // the QR scanner's buffers: the sharp picture and the reader need the RAM
    qr_w = qr_h = 0;
    page_still = g;
#ifdef GOLDFISH_NEXUS_TARGET
    page_hi = true;
    page_src = g; page_src_w = w; page_src_h = h;
    page_w = w / 2; page_h = h / 2;   // 1080x810 -> detector 540x405 (zoom 2)
#else
    page_hi = false;
    page_src = nullptr; page_src_w = w; page_src_h = h;
    page_w = w; page_h = h;
#endif
    ncands = 0;
    read_i = 0;
    lv_obj_t *taken = lv_obj_create(lv_obj_get_screen(preview_img));   // Scan seed, even mid fade-in
    lv_obj_remove_style_all(taken);
    lv_obj_remove_flag(taken, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_pos(taken, 0, BAR);
    lv_obj_set_size(taken, PREV_W, PREV_H);
    lv_obj_set_style_bg_color(taken, BG, 0);
    lv_obj_set_style_bg_opa(taken, LV_OPA_40, 0);
    lv_obj_set_style_border_color(taken, ACCENT, 0);
    lv_obj_set_style_border_width(taken, 2, 0);
#ifdef GOLDFISH_NEXUS_TARGET
    scan_status("Taking picture", "One moment", TEXT);
#else
    scan_status("Taking picture", "Hold still until done", TEXT);
#endif
    lv_refr_now(nullptr);   // before the first slow step, or the tap seems to do nothing
    page_step = PAGE_FIND;   // finding the words is the timer's first step, not this tap's:
                             // slow work inside a tap leaves LVGL waiting for a release, and it ate the next tap
    if (page_timer) lv_timer_delete(page_timer);
    page_timer = lv_timer_create(page_tick, 10, nullptr);
    return true;
}

// The words on the page, as candidates to read. False if there are none.
static bool page_find_words() {
    const uint8_t *find_img = page_hi ? page_view : page_still;
    if (page_find(find_img, page_w, page_h, &page)) {
        // Rows the page reader only guessed (a gap in a column) count only if
        // words are missing: a complete page gets no extra "?" rows.
        // Unsure pieces (often strays) are read but not counted.
        int found = 0, present = 0;
        for (int i = 0; i < page.n; i++) {
            present += !page.words[i].guessed;
            found += !page.words[i].guessed && !page.words[i].unsure;
        }
        if (found > PAGE_CROWDED) { page_crowded = true; return false; }
        // nothing typed yet: 12 or 24 words, from how many are on the page
        // (strays and a few unfound words either way)
        if (!word_n) new_words = found > 16 ? 24 : 12;
        // A guessed gap is only a missing word if the page has fewer pieces
        // than words; an unsure piece (e.g. the short word CRY) already fills
        // its slot and must not get a second empty box below it.
        for (int i = 0; i < page.n && ncands < PAGE_MAX_WORDS; i++)
            if (!page.words[i].guessed || word_n + present < new_words) {
                int y0 = 0, y1 = 0;
                if (!page_hi) page_strip_rows(&page, i, CAM_ZOOM, PAGE_SHIFT * CAM_ZOOM, &y0, &y1);   // room to look for where it moved
                cands[ncands++] = {-1, false, false, uint8_t(i), int16_t(y0), int16_t(y1)};
            }
    }
    return ncands > 0;
}

// The band: as many rows as the tallest word needs, or more (fewer pictures),
// as far as RAM allows; a word taller than that is cut from what the band has.
static bool page_band_alloc() {
    int zw = page_w * CAM_ZOOM, zh = page_h * CAM_ZOOM, need = 1;
    for (int i = 0; i < ncands; i++) need = cands[i].y1 - cands[i].y0 > need ? cands[i].y1 - cands[i].y0 : need;
    band_rows = 96 * 1024 / zw > need ? 96 * 1024 / zw : need;
    if (band_rows > zh) band_rows = zh;
    for (; band_rows >= 16 && !(band_buf = (uint8_t *)malloc((size_t)band_rows * zw)); band_rows /= 2) {}
    return band_buf != nullptr;
}

// A strip, cut into page_strip_buf, into the store. On the board/sim the
// still's memory is the store (the still itself isn't needed once the words
// are found); on the target the full frame is still needed to cut every strip,
// so strips live in their own allocation.
static uint8_t *page_store_base(size_t *cap) {
    if (page_hi) { *cap = page_strip_cap; return page_strip_store; }
    *cap = page_room;
    return page_still;
}

static void page_store(int piece, int sw) {
    size_t n = (size_t)WR_H * sw, cap = 0;
    uint8_t *base = page_store_base(&cap);
    if (!base || store_used + n > cap) { stored[piece] = {0, 0, 0}; return; }
    stored[piece] = {uint32_t(store_used), uint8_t(sw), page_strip_buf[WR_W - 1]};
    for (int y = 0; y < WR_H; y++) memcpy(base + store_used + y * sw, page_strip_buf + y * WR_W, sw);
    store_used += n;
}

static void page_restore(int piece) {
    const StoredStrip &st = stored[piece];
    uint8_t *base = page_hi ? page_strip_store : page_still;
    for (int y = 0; y < WR_H; y++) {
        if (base && st.sw) memcpy(page_strip_buf + y * WR_W, base + st.off + y * st.sw, st.sw);
        memset(page_strip_buf + y * WR_W + st.sw, st.sw ? st.med : 230, WR_W - st.sw);
    }
}

// One band: from the highest word not cut yet down, every word that fits is
// cut from it. False if the camera gave no picture. In dim light the still is
// the mean of several frames and a band would be one frame's noise: the band
// is the still (its copy in preview_buf) at CAM_ZOOM times the size instead.
static bool page_band() {
    int start = -1;
    for (int i = 0; i < ncands; i++)
        if (!cands[i].cut && (start < 0 || cands[i].y0 < start)) start = cands[i].y0;
    int zw = page_w * CAM_ZOOM, zh = page_h * CAM_ZOOM, b0 = start + band_rows > zh ? zh - band_rows : start;
    if (page_averaged) {
        for (int y = 0; y < band_rows; y++)
            for (int x = 0; x < zw; x++)
                band_buf[y * zw + x] = preview_buf[((b0 + y) * PREV_H / zh) * PREV_W + x * PREV_W / zw];
    } else if (!platform_camera_band(b0, band_rows, band_buf)) return false;
    for (int i = 0; i < ncands; i++) {
        PageCand &c = cands[i];
        if (c.cut || !(c.y0 == start || (c.y0 >= b0 && c.y1 <= b0 + band_rows))) continue;
        // where the word is in this later, sharper frame: matched against the
        // photo as shown (preview_buf, a copy of the still: the still's memory
        // is filling up with strips)
        int dx, dy;
        page_band_shift(preview_buf, PREV_W, PREV_H, band_buf, b0, band_rows, CAM_ZOOM, &page, c.piece, &dx, &dy);
        // the letters the photo missed: the box (here and on Words found) grows to them
        // On a tilted page the grown end can leave the band (its rows were picked
        // for the box as found): then the box stays as it was.
        auto outside = [&]() {
            int r0, r1;
            page_strip_rows(&page, c.piece, CAM_ZOOM, 0, &r0, &r1);
            return (b0 > r0 + dy ? b0 - r0 - dy : 0) + (r1 + dy > b0 + band_rows ? r1 + dy - b0 - band_rows : 0);
        };
        PageWord was = page.words[c.piece];
        int out = outside();
        page_band_refine(band_buf, b0, band_rows, CAM_ZOOM, dx, dy, &page, c.piece);
        if (outside() > out) page.words[c.piece] = was;
        lv_obj_delete(page_boxes[i]);
        page_boxes[i] = word_box(lv_obj_get_screen(preview_img), i);
        page_store(c.piece, page_strip_band(band_buf, b0, band_rows, CAM_ZOOM, dx, dy, &page, c.piece, page_strip_buf));
        c.cut = true;
        if (!page.words[c.piece].guessed) lv_obj_set_style_border_color(page_boxes[i], ACCENT, 0);
    }
    return true;
}

#ifdef GOLDFISH_NEXUS_TARGET
// Target single-frame path: every strip comes straight from the one captured
// full-resolution frame at an exact integer scale over the detector view
// (1080x810 over 540x405 -> zoom 2). No later camera frame, no motion shift.
static void page_cut_source() {
    int zoom = page_w ? page_src_w / page_w : 1;
    for (int i = 0; i < ncands; i++) {
        PageCand &c = cands[i];
        if (c.cut) continue;
        int sw = page_strip_band(page_src, 0, page_src_h, zoom, 0, 0, &page, c.piece, page_strip_buf);
        page_store(c.piece, sw);
        c.cut = true;
        if (!page.words[c.piece].guessed) lv_obj_set_style_border_color(page_boxes[i], ACCENT, 0);
    }
}
#endif



// ---- the reading scene: the strip the word reader gets, the fish above
// it, and the words read line up below as they come. No animation: a read
// holds the screen for about a second on the board, so it couldn't run.
constexpr int ST_H = (WR_H * CW + WR_W - 1) / WR_W;      // the strip, scaled to fill a CW-wide pill
constexpr int LIST_ROWS = 3;                             // the last words read, as rows
static int st_y;                                         // st_y: under the fish
static lv_obj_t *page_strip_img, *page_count, *page_of;
static bool page_cut;   // the current word's strip is cut and shown, not read yet

// One word read, added to the list as a row like those on Check words
// (page_row and page_row_draw_cb): number, word (or "?"), and a check or a
// warning. Only the last LIST_ROWS stay: a page can have many stray pieces.
static lv_obj_t *page_box;
static void page_list_add(int n, bool ok, int word) {
    int rows = lv_obj_get_child_count(page_box);
    if (rows) {   // the card's divider, under every row but the last
        lv_obj_t *prev = lv_obj_get_child(page_box, -1);
        lv_obj_set_style_border_side(prev, LV_BORDER_SIDE_BOTTOM, 0);
        lv_obj_set_style_border_width(prev, 1, 0);
        lv_obj_set_style_border_color(prev, BORDER, 0);
    }
    if (rows == LIST_ROWS) { lv_obj_delete(lv_obj_get_child(page_box, 0)); rows--; }
    for (int i = 0; i < rows; i++) lv_obj_set_y(lv_obj_get_child(page_box, i), i * 36);
    lv_obj_t *l = text(page_box, ok ? seed_word(word) : "?", &mono_22, ok ? TEXT : AMBER, LV_TEXT_ALIGN_LEFT);
    lv_obj_set_size(l, CW - 2, 36);
    lv_obj_set_pos(l, 0, rows * 36);
    lv_obj_set_style_pad_left(l, 46, 0);
    lv_obj_set_style_pad_top(l, 5, 0);
    // placed from the row's corner, as page_row_draw_cb draws them (children start inside the padding)
    lv_obj_t *num = text(l, "", &inter_13, TEXT_3, LV_TEXT_ALIGN_RIGHT);
    lv_label_set_text_fmt(num, "%d", n);
    lv_obj_set_width(num, 26);
    lv_obj_set_pos(num, 4 - 46, 11 - 5);
    lv_obj_t *mark = text(l, ok ? ICON_CHECK : ICON_WARNING, &inter_13, ok ? GREEN : AMBER, LV_TEXT_ALIGN_RIGHT);
    lv_obj_set_width(mark, 40 - CARD_PX);
    lv_obj_set_pos(mark, CW - 2 - 40 - 46, 11 - 5);
    lv_obj_set_height(page_box, (rows + 1) * 36 + 2);
    lv_obj_remove_flag(page_box, LV_OBJ_FLAG_HIDDEN);
}

static void build_page_scene(lv_obj_t *scr) {
    // where it is: "Word 7 of 24", left of the fish
    lv_obj_align(caption(scr, "READING"), LV_ALIGN_TOP_LEFT, M, BAR + 10);
    page_count = text(scr, "", &rethink_32, TEXT, LV_TEXT_ALIGN_LEFT);
    lv_obj_align(page_count, LV_ALIGN_TOP_LEFT, M, BAR + 28);
    page_of = text(scr, "", &inter_13, TEXT_3, LV_TEXT_ALIGN_LEFT);
    lv_obj_align(page_of, LV_ALIGN_TOP_LEFT, M, BAR + 64);

    // The fish sits right of the count, centred in a 79px band so the strip
    // below starts where it always has.
    lv_obj_t *fish = lv_image_create(scr);
    lv_image_set_src(fish, &goldfish_reading);
    lv_obj_set_pos(fish, W - M - goldfish_reading.header.w, BAR + (79 - goldfish_reading.header.h) / 2);
    st_y = BAR + 79 + 8;

    // the strip the word reader gets
    lv_obj_t *frame = lv_obj_create(scr);
    lv_obj_remove_style_all(frame);
    lv_obj_set_size(frame, CW, ST_H);
    lv_obj_align(frame, LV_ALIGN_TOP_MID, 0, st_y);
    lv_obj_set_style_radius(frame, 10, 0);
    lv_obj_set_style_clip_corner(frame, true, 0);
    lv_obj_set_style_bg_color(frame, SURFACE_2, 0);
    lv_obj_set_style_bg_opa(frame, LV_OPA_COVER, 0);
    lv_obj_remove_flag(frame, LV_OBJ_FLAG_SCROLLABLE);
    page_strip_img = lv_image_create(frame);
    lv_image_set_src(page_strip_img, page_strip_src());
    lv_image_set_pivot(page_strip_img, 0, 0);
    lv_image_set_scale(page_strip_img, (LV_SCALE_NONE * CW + WR_W - 1) / WR_W);
    lv_obj_set_size(page_strip_img, CW, ST_H);
    lv_image_set_inner_align(page_strip_img, LV_IMAGE_ALIGN_TOP_LEFT);
    lv_obj_add_flag(page_strip_img, LV_OBJ_FLAG_HIDDEN);

    // the last words read, in a card like Check words
    page_box = card(scr, CW, 38);
    lv_obj_align(page_box, LV_ALIGN_TOP_MID, 0, st_y + ST_H + 14);
    lv_obj_set_style_pad_all(page_box, 0, 0);
    lv_obj_set_style_clip_corner(page_box, true, 0);
    lv_obj_remove_flag(page_box, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(page_box, LV_OBJ_FLAG_HIDDEN);   // until the first word
}

// Every piece found, in reading order (the camera is only offered before the
// first word), but no more than the seed's words where the extra ones can't
// be words of it (page_fit_slots).
static void page_make_slots() {
    uint8_t pieces[PAGE_MAX_WORDS] = {}, at[PAGE_MAX_WORDS] = {};
    bool ok[PAGE_MAX_WORDS] = {}, keep[PAGE_MAX_WORDS] = {};
    int n = 0;
    for (int i = 0; i < ncands; i++)
        if (cands[i].ok || !page.words[cands[i].piece].unsure) {   // an unsure piece not read: a stray, no row
            at[n] = uint8_t(i);
            pieces[n] = cands[i].piece;
            ok[n++] = cands[i].ok;
        }
    page_fit_slots(&page, pieces, ok, n, new_words, keep);
    nslots = 0;
    page_review_y = 0;
    for (int k = 0; k < n && nslots < MAX_SLOTS; k++) {
        if (!keep[k]) continue;
        const PageCand &c = cands[at[k]];
        slots[nslots++] = {int16_t(c.ok ? c.word : -1), int16_t(c.piece), false, int16_t(c.ok ? -1 : c.word)};
    }
    secure_zero(word_idx, sizeof(word_idx));
    for (int i = 0; i < 24; i++) word_idx[i] = WORD_EMPTY;
    secure_zero(cands, sizeof(cands));
    word_n = 0;
    word_len = new_words;
}

static void page_fail(const char *msg, const char *sub) {
    page_flow_wipe();
    ui_goto(UI_SCAN_SEED);
    scan_status(msg, sub, AMBER);
}

// Out of memory: which step, and the largest block left (found by trying),
// so a report from a board says where RAM ran out.
static void page_oom(const char *what) {
    static char sub[64];
    // the largest block, then everything allocatable, block by block, then all given back
    void *held[24];
    int nh = 0, largest = 0, total = 0;
    for (int kb = 160; kb > 0 && nh < 24;) {
        void *volatile p = malloc((size_t)kb * 1024);   // volatile: the compiler may not drop a malloc it can see freed
        if (p) { held[nh++] = p; total += kb; if (!largest) largest = kb; }
        else kb -= 2;
    }
    for (int i = 0; i < nh; i++) free(held[i]);
    snprintf(sub, sizeof(sub), "Out of memory (%s %d/%d KB)", what, largest, total);
    page_fail(sub, "Restart the device");
}

// One step per tick, so the screen keeps up: find the words, then one band
// at a time (the user holds still until the camera is done), then, after
// Words found, each word in two ticks: show its strip, then read it and add
// it to the list (a word can take a second on the board).
static void page_tick(lv_timer_t *t) {
    if (page_step == PAGE_FIND) {
#ifdef GOLDFISH_NEXUS_TARGET
        if (page_hi) {
            page_averaged = false;
            // Detector view at half the native frame: enough detail for boxes
            // (24-word pages get ~18 px word height instead of ~9) while the
            // full frame stays untouched for cutting strips at zoom 2.
            page_view_size = (size_t)page_w * page_h;
            page_view = (uint8_t *)malloc(page_view_size);
            if (!page_view) { page_oom("Words"); return; }
            for (int y = 0; y < page_h; y++)
                for (int x = 0; x < page_w; x++) {
                    const uint8_t *a = page_src + (size_t)(2 * y) * page_src_w + 2 * x;
                    const uint8_t *b = a + page_src_w;
                    page_view[y * page_w + x] = uint8_t((a[0] + a[1] + b[0] + b[1] + 2) >> 2);
                }
        } else
#endif
        {
            // dim light: more frames into the still, here and not in the tap that
            // took it (slow work there ate the next tap), under "Hold still"
            page_averaged = platform_camera_still_average();
        }
        // Words found shows the photo as the preview did; kept in preview_buf
        // (idle now), as the still's memory becomes the strips' store.
        {
            const uint8_t *pv = page_hi ? page_src : page_still;
            int pw = page_hi ? page_src_w : page_w, ph = page_hi ? page_src_h : page_h;
            page_preview_from(pv, pw, ph);
        }
        lv_obj_invalidate(preview_img);   // the still, frozen on Scan seed
        bool found = page_find_words();
#ifdef GOLDFISH_NEXUS_TARGET
        if (page_hi && page_view) {
            secure_zero(page_view, page_view_size);
            free(page_view);
            page_view = nullptr;
            page_view_size = 0;
        }
#endif
        if (found) {
            if (page_hi) {
                // Every candidate gets at most a full WR_W strip; the exact
                // widths are counted as they are cut.
                page_strip_cap = (size_t)ncands * WR_H * WR_W;
                page_strip_store = page_strip_cap ? (uint8_t *)malloc(page_strip_cap) : nullptr;
                if (page_strip_cap && !page_strip_store) { page_oom("Words"); return; }
            }
            page_step = PAGE_BANDS;   // the sharp picture right away, while the user holds still
            for (int i = 0; i < ncands; i++) {
                page_boxes[i] = word_box(lv_obj_get_screen(preview_img), i);
                if (!page.words[cands[i].piece].guessed) lv_obj_set_style_border_color(page_boxes[i], TEXT_3, 0);
            }
            lv_refr_now(nullptr);   // each band holds the screen: show the boxes first
        } else if (page_crowded) {   // far too many shapes for words: the live camera again, and why
            page_flow_wipe();
            ui_goto(UI_SCAN_SEED);
            shutter_show(SEED_CROWDED);
        } else { platform_camera_stop(); ui_goto(UI_PAGE_FOUND); }   // nothing found: the photo, to see why
        return;
    }
    if (page_step == PAGE_BANDS) {
#ifdef GOLDFISH_NEXUS_TARGET
        if (page_hi) {
            page_cut_source();
            platform_camera_stop();
            platform_camera_page_frame_free();
            page_still = nullptr;
            page_src = nullptr;
            page_step = PAGE_READ;
            ui_goto(UI_PAGE_FOUND);
            return;
        }
#endif
        if (!band_buf && !page_band_alloc()) { page_oom("Camera"); return; }
        if (!page_band()) {   // Words found says why, over the photo (Scan seed has no room for it)
            const char *err = platform_camera_error();
            page_err = err ? err : "Hold still and try again";
            platform_camera_stop();
            ui_goto(UI_PAGE_FOUND);
            return;
        }
        int cut = 0;
        for (int i = 0; i < ncands; i++) cut += cands[i].cut;
        if (cut < ncands) { lv_refr_now(nullptr); return; }
        platform_camera_stop();   // the still stays: it's the strips' store now
        secure_zero(band_buf, (size_t)band_rows * page_w * CAM_ZOOM);
        free(band_buf);
        band_buf = nullptr;
        page_step = PAGE_READ;   // once the user says so: the camera is done, they can move
        ui_goto(UI_PAGE_FOUND);
        return;
    }
    if (read_i < ncands && !page_cut) {
        page_restore(cands[read_i].piece);
        lv_obj_remove_flag(page_strip_img, LV_OBJ_FLAG_HIDDEN);
        lv_image_set_src(page_strip_img, page_strip_src());
        lv_label_set_text_fmt(page_count, "%d", read_i + 1);
        lv_label_set_text_fmt(page_of, "of %d", ncands);   // pieces found: strays and guessed rows too
        page_cut = true;
        lv_timer_set_period(t, LV_DEF_REFR_PERIOD + 5);   // let the strip show before the read holds the screen
        return;
    }
    if (read_i < ncands) {
        // preview_image() took the reader's memory back: say so, not a list of unread words
        if (!word_reader_holds(preview_buf)) { page_fail("Reading stopped", "Hold still and try again"); return; }
        WordResult r;
#ifdef GOLDFISH_NEXUS_TARGET
        cands[read_i].ok = word_reader_read_consensus(page_strip_buf, nullptr, &r);
#else
        cands[read_i].ok = word_reader_read(page_strip_buf, nullptr, &r);
#endif
        cands[read_i].word = int16_t(r.word);
        page_list_add(read_i + 1, cands[read_i].ok, r.word);
        read_i++;
        page_cut = false;
        lv_timer_set_period(t, LV_MIN(120, 2400 / ncands));   // a moment on the result, ~2.4 s at most in all
        return;
    }
    lv_timer_delete(page_timer);
    page_timer = nullptr;
    secure_zero(page_strip_buf, sizeof(page_strip_buf));
    word_reader_free();
    page_make_slots();
    ui_goto(UI_PAGE_REVIEW);
}

// Back while reading, or Retake: stop, and take another picture.
static void page_reading_back_cb(lv_event_t *) {
    page_flow_wipe();
    ui_goto(UI_SCAN_SEED);
}

bool ui_page_found_read() {
    if (ui_current() != UI_PAGE_FOUND || !ncands || page_err) return false;
    lv_obj_add_flag(preview_img, LV_OBJ_FLAG_HIDDEN);   // the reader takes preview_buf; the fade still draws this screen
    if (!word_reader_init(preview_buf)) { page_oom("Reader"); return false; }
    page_cut = false;
    ui_goto(UI_PAGE_READING);
    return true;
}
static void page_found_read_cb(lv_event_t *) { ui_page_found_read(); }

// The photo as the preview showed it, each word found boxed (amber: a gap
// where a word should be), so a bad picture is retaken before the slow part.
static void build_page_found() {
    lv_obj_t *scr = screen();
    topbar(scr, page_err ? "No picture" : ncands ? "Words found" : "No words found", page_reading_back_cb);
    preview_image(scr);   // filled when the words were found
    for (int i = 0; i < ncands; i++) word_box(scr, i);
    lv_obj_t *msg = text(scr, "", &inter_13, ncands && !page_err ? TEXT_2 : AMBER, LV_TEXT_ALIGN_CENTER);
    if (page_err) lv_label_set_text(msg, page_err);
    else if (ncands) lv_label_set_text_fmt(msg, "%d found: one box per word?", ncands);
    else lv_label_set_text(msg, "Fill the view, words level");
    lv_obj_set_width(msg, CW);
    lv_label_set_long_mode(msg, LV_LABEL_LONG_DOT);
    lv_obj_align(msg, LV_ALIGN_TOP_MID, 0, BAR + PREV_H + 6);
    if (ncands && !page_err) bottom_pair(btn_ghost(scr, "Retake", page_reading_back_cb, nullptr, TEXT),
                            btn_primary(scr, "Read", page_found_read_cb));
    else place_bottom(btn_primary(scr, ICON_CAMERA "   Retake", page_reading_back_cb));
    show(scr);
}

static void build_page_reading() {
    lv_obj_t *scr = screen();
    topbar(scr, "Reading words", page_reading_back_cb);
    build_page_scene(scr);
    show(scr);
    if (page_timer) lv_timer_delete(page_timer);
    page_timer = lv_timer_create(page_tick, 10, nullptr);
}

// ---- the list
static int page_unknown() {
    int n = 0;
    for (int i = 0; i < nslots; i++) n += slots[i].word < 0;
    return n;
}

// Exactly the backup's words, all known, and a valid checksum.
static bool page_checksum_ok() {
    if (nslots != new_words || page_unknown()) return false;
    uint16_t idx[24];
    for (int i = 0; i < nslots; i++) idx[i] = uint16_t(slots[i].word);
    SeedEntropy e;
    bool ok = seed_from_words(idx, nslots, &e);
    seedqr_wipe(&e);
    secure_zero(idx, sizeof(idx));
    return ok;
}

static bool page_set_word(int idx) {
    if (idx < 0 || edit_slot < 0 || (edit_insert && nslots >= MAX_SLOTS)) return false;
    if (edit_insert && nslots < MAX_SLOTS) {
        memmove(&slots[edit_slot + 1], &slots[edit_slot], sizeof(Slot) * (nslots - edit_slot));
        slots[edit_slot] = {int16_t(idx), -1, true};
        nslots++;
    } else if (!edit_insert) {
        slots[edit_slot] = {int16_t(idx), slots[edit_slot].piece, true};
    }
    edit_slot = -1;
    word_prefix[0] = 0;
    page_suggest_slot = -1;
    ui_goto(UI_PAGE_REVIEW);
    return true;
}

int ui_page_count() { return nslots; }
int ui_page_slot(int i) { return i >= 0 && i < nslots ? slots[i].word : -1; }
void ui_page_open(int i) {
    if (i < 0 || i >= nslots) return;
    open_slot = i;
    ui_goto(UI_PAGE_WORD);
}
static void page_keyboard(int slot, bool insert) {
    edit_slot = slot;
    edit_insert = insert;
    word_prefix[0] = 0;
    ui_goto(UI_ENTER_WORDS);
}
void ui_page_type() { if (ui_current() == UI_PAGE_WORD) page_keyboard(open_slot, false); }
void ui_page_insert() { if (ui_current() == UI_PAGE_WORD && nslots < MAX_SLOTS) page_keyboard(open_slot, true); }
void ui_page_add() { if (ui_current() == UI_PAGE_REVIEW && nslots < MAX_SLOTS) page_keyboard(nslots, true); }
void ui_page_remove() {
    if (ui_current() != UI_PAGE_WORD) return;
    memmove(&slots[open_slot], &slots[open_slot + 1], sizeof(Slot) * (nslots - open_slot - 1));
    secure_zero(&slots[--nslots], sizeof(Slot));
    page_suggest_slot = -1;
    ui_goto(UI_PAGE_REVIEW);
}
bool ui_page_confirm() {
    if (ui_current() != UI_PAGE_REVIEW || !page_checksum_ok()) return false;
    for (int i = 0; i < nslots; i++) word_idx[i] = uint16_t(slots[i].word);
    for (int i = nslots; i < 24; i++) word_idx[i] = WORD_EMPTY;
    word_n = nslots;
    word_len = nslots;
    page_flow_wipe();
    return load_words();
}

static void page_row_cb(lv_event_t *e) {
    int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (!page_picking_extra) { ui_page_open(i); return; }
    page_picking_extra = false;
    memmove(&slots[i], &slots[i + 1], sizeof(Slot) * (nslots - i - 1));
    secure_zero(&slots[--nslots], sizeof(Slot));
    page_suggest_slot = -1;
    ui_goto(UI_PAGE_REVIEW);
}
static void page_pick_extra_cb(lv_event_t *) { page_picking_extra = true; ui_goto(UI_PAGE_REVIEW); }
static void page_cancel_pick_cb(lv_event_t *) { page_picking_extra = false; ui_goto(UI_PAGE_REVIEW); }
static void page_add_cb(lv_event_t *) { ui_page_add(); }
static void page_confirm_cb(lv_event_t *) { ui_page_confirm(); }
static void page_leave() {
    page_flow_wipe();
    // Back to a fresh scanner, not the typed-word editor: the page flow is
    // entered from Scan seed now (the old camera-in-Enter-words path is gone).
    ui_goto(UI_SCAN_SEED);
}
static void page_back_cb(lv_event_t *) {
    if (page_picking_extra) { page_picking_extra = false; ui_goto(UI_PAGE_REVIEW); return; }   // cancel picking
    ask("Discard these words?", "The words read from the picture are forgotten.", "Discard", page_leave, true);
}
static void page_list_cb(lv_event_t *) { ui_goto(UI_PAGE_REVIEW); }
static void page_type_cb(lv_event_t *) { ui_page_type(); }
static void page_insert_cb(lv_event_t *) { ui_page_insert(); }
static void page_remove_cb(lv_event_t *) { ui_page_remove(); }

// One row of the list: a single clickable label ("12  vendor"). One object
// per row, not a button with three labels: a 24-word list plus the screen
// fading out plus a pressed button's layer ran LVGL's 96 KB heap out, and its
// allocator hung.
// A row's number (small, grey) and status (read from the photo, typed, or
// unread), drawn onto the row label instead of being objects of their own:
// one object per row keeps a 24-word list well inside LVGL's heap.
static void page_row_draw_cb(lv_event_t *e) {
    int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (i < 0 || i >= nslots) return;
    lv_layer_t *layer = lv_event_get_layer(e);
    lv_area_t a;
    lv_obj_get_coords(lv_event_get_target_obj(e), &a);
    char num[12];
    snprintf(num, sizeof(num), "%d", i + 1);
    lv_draw_label_dsc_t d;
    lv_draw_label_dsc_init(&d);
    d.font = &inter_13;
    d.color = TEXT_3;
    d.align = LV_TEXT_ALIGN_RIGHT;
    d.text = num;
    d.text_local = 1;   // copied: drawing may happen after this returns
    lv_area_t na = {a.x1 + 4, a.y1 + 11, a.x1 + 30, a.y2};
    lv_draw_label(layer, &d, &na);
    const Slot &sl = slots[i];
    d.align = LV_TEXT_ALIGN_RIGHT;
    d.text = sl.word < 0 ? ICON_WARNING : sl.typed || sl.piece < 0 ? ICON_KEYBOARD : ICON_CHECK;
    d.color = sl.word < 0 ? AMBER : sl.typed || sl.piece < 0 ? TEXT_3 : GREEN;
    lv_area_t ia = {a.x2 - 40, a.y1 + 11, a.x2 - CARD_PX, a.y2};
    lv_draw_label(layer, &d, &ia);
}

static lv_obj_t *page_row(lv_obj_t *parent, int y, const char *word, lv_color_t c, bool rule, lv_event_cb_t cb,
                          void *ud, bool marks) {
    lv_obj_t *l = text(parent, word, &mono_22, c, LV_TEXT_ALIGN_LEFT);
    lv_obj_set_size(l, CW - 2, 36);
    lv_obj_set_pos(l, 0, y);
    lv_obj_set_style_pad_left(l, 46, 0);
    lv_obj_set_style_pad_top(l, 5, 0);
    lv_obj_set_style_bg_color(l, SURFACE_2, LV_STATE_PRESSED);
    lv_obj_set_style_bg_opa(l, LV_OPA_COVER, LV_STATE_PRESSED);
    if (rule) {   // the card's divider, as a border on the row itself: no extra object
        lv_obj_set_style_border_side(l, LV_BORDER_SIDE_BOTTOM, 0);
        lv_obj_set_style_border_width(l, 1, 0);
        lv_obj_set_style_border_color(l, BORDER, 0);
    }
    lv_obj_add_flag(l, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_event_cb(l, cb, LV_EVENT_CLICKED, ud);
    if (marks) lv_obj_add_event_cb(l, page_row_draw_cb, LV_EVENT_DRAW_MAIN_END, ud);
    return l;
}

static int page_first_unknown() {
    for (int i = 0; i < nslots; i++) if (slots[i].word < 0) return i;
    return -1;
}
static void page_fix_cb(lv_event_t *) { ui_page_open(page_first_unknown()); }

static void build_page_review() {
    lv_obj_t *scr = screen();
    topbar(scr, "Check words", page_back_cb);
    int unknown = page_unknown(), first = page_first_unknown();
    bool ready = page_checksum_ok();

    // The status says what's wrong; the button below says (and does) the next
    // step, so it's clear without scrolling to the rows that need fixing.
    char status[64], action[40];
    lv_color_t sc = AMBER;
    lv_event_cb_t act = nullptr;
    if (unknown) {
        snprintf(status, sizeof(status), unknown == 1 ? "1 word couldn't be read" : "%d words couldn't be read", unknown);
        snprintf(action, sizeof(action), "Fix word %d", first + 1);
        act = page_fix_cb;
    } else if (nslots < new_words) {
        snprintf(status, sizeof(status), "%d of %d words found", nslots, new_words);
        snprintf(action, sizeof(action), ICON_KEYBOARD "   Add word %d", nslots + 1);
        act = page_add_cb;
    } else if (nslots > new_words && page_picking_extra) {
        snprintf(status, sizeof(status), "Tap the word to remove");
        snprintf(action, sizeof(action), "Cancel");
        act = page_cancel_pick_cb;
        sc = TEXT_2;
    } else if (nslots > new_words) {
        snprintf(status, sizeof(status), "%d words, backup has %d", nslots, new_words);
        snprintf(action, sizeof(action), ICON_TRASH "   Remove extra word");
        act = page_pick_extra_cb;
    } else if (!ready) {
        snprintf(status, sizeof(status), "A word may be misread");
        snprintf(action, sizeof(action), "Invalid checksum");
    } else {
        // all in and the checksum fits: say so, and whether the photo read them all
        bool typed = false;
        for (int i = 0; i < nslots; i++) typed |= slots[i].typed || slots[i].piece < 0;
        if (typed) snprintf(status, sizeof(status), ICON_CHECK "  %d words \xC2\xB7 valid seed", nslots);
        else snprintf(status, sizeof(status), ICON_CHECK "  All %d read \xC2\xB7 valid seed", nslots);
        snprintf(action, sizeof(action), "Matches my backup");
        act = page_confirm_cb;
        sc = GREEN;
    }
    // the status in a tinted pill as wide as the list, centred over it
    lv_obj_t *pill = lv_obj_create(scr);
    lv_obj_remove_style_all(pill);
    lv_obj_remove_flag(pill, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_size(pill, CW, 30);
    lv_obj_set_style_bg_color(pill, lv_color_eq(sc, GREEN) ? GREEN_DIM : lv_color_eq(sc, AMBER) ? AMBER_DIM : SURFACE_2, 0);
    lv_obj_set_style_bg_opa(pill, LV_OPA_COVER, 0);
    lv_obj_set_style_radius(pill, LV_RADIUS_CIRCLE, 0);
    lv_obj_center(text(pill, status, &inter_15, sc));
    lv_obj_align(pill, LV_ALIGN_TOP_MID, 0, BAR);

    // the words in a card, like the menus: rows with a rule between them
    lv_obj_t *list = page_review_list = scroll_area(scr, BAR + 38);
    lv_obj_set_style_pad_bottom(list, M - 4, 0);   // scrolled to the end: a gap above the button
    int rows = nslots + (nslots < new_words);
    lv_obj_t *box = card(list, CW, rows * 36 + 2);
    lv_obj_set_style_pad_all(box, 0, 0);
    lv_obj_set_style_clip_corner(box, true, 0);
    lv_obj_remove_flag(box, LV_OBJ_FLAG_SCROLLABLE);
    int y = 0;
    for (int i = 0; i < nslots; i++, y += 36) {
        bool known = slots[i].word >= 0;
        page_row(box, y, known ? seed_word(slots[i].word) : "?", known ? TEXT : AMBER, i + 1 < rows, page_row_cb,
                 (void *)(intptr_t)i, true);
    }
    if (nslots < new_words) page_row(box, y, "+ add a word", TEXT_3, false, page_add_cb, nullptr, false);
    lv_obj_update_layout(list);
    lv_obj_scroll_to_y(list, page_review_y, LV_ANIM_OFF);   // bounded: a shorter list stops at its end

    lv_obj_t *btn = page_picking_extra ? btn_ghost(scr, action, act, nullptr, TEXT) : btn_primary(scr, action, act ? act : page_list_cb);
    place_bottom(btn);
    if (!act) {
        lv_obj_add_state(btn, LV_STATE_DISABLED);
        lv_obj_set_style_bg_opa(btn, LV_OPA_30, LV_STATE_DISABLED);
    }
    show(scr);
}

// ---- one word: its picture, and what to do with it
static uint8_t page_last_ok[256];   // bitmap: last words that fit the other words' checksum

static bool page_last_allowed(int i) { return (page_last_ok[i >> 3] >> (i & 7)) & 1; }

// The last word, when it's unread but every other word is known: its picture
// read again among only the words that fit the checksum (8 for 24 words, 128
// for 12), offered only if one leads clearly; never put in by itself. A last
// word read for sure (or typed) gets no offer: then a misread sits elsewhere,
// and a word that fits would turn one wrong word into a valid seed with two.
static int page_last_suggestion(const Slot &sl) {
    if (open_slot != new_words - 1 || nslots != new_words || sl.piece < 0 || sl.word >= 0) return -1;
    for (int i = 0; i < nslots - 1; i++) if (slots[i].word < 0) return -1;
    uint16_t idx[24], last[128];
    for (int i = 0; i < nslots; i++) idx[i] = uint16_t(slots[i].word < 0 ? 0 : slots[i].word);
    int n = seed_valid_last_words(idx, new_words, last);
    memset(page_last_ok, 0, sizeof(page_last_ok));
    for (int i = 0; i < n; i++) page_last_ok[last[i] >> 3] |= 1 << (last[i] & 7);
    secure_zero(idx, sizeof(idx));
    secure_zero(last, sizeof(last));
    WordResult r;
    int w = -1;
    if (word_reader_init(preview_buf)) {   // idle here: no screen shows it
        if (word_reader_read(page_strip_buf, page_last_allowed, &r)) w = r.word;
        word_reader_free();
    }
    secure_zero(page_last_ok, sizeof(page_last_ok));
    return w;
}

// The re-read takes a moment on the board: done by a timer once the word's
// screen shows, never inside the tap that opened it.
static void page_suggest_tick(lv_timer_t *) {
    lv_timer_delete(suggest_timer);
    suggest_timer = nullptr;
    if (ui_current() != UI_PAGE_WORD) return;
    page_suggest = page_last_suggestion(slots[open_slot]);
    page_suggest_slot = open_slot;
    if (page_suggest >= 0) ui_goto(UI_PAGE_WORD);
}

int ui_page_suggestion() { return ui_current() == UI_PAGE_WORD ? page_suggest : -1; }
void ui_page_use_suggestion() {
    if (ui_current() != UI_PAGE_WORD || page_suggest < 0) return;
    slots[open_slot].word = int16_t(page_suggest);
    slots[open_slot].typed = true;
    ui_goto(UI_PAGE_REVIEW);
}
static void page_suggest_cb(lv_event_t *) { ui_page_use_suggestion(); }

// An unread word's best guess, offered on its screen (the checksum's suggestion comes first).
int ui_page_guess() {
    if (ui_current() != UI_PAGE_WORD || page_suggest >= 0) return -1;
    const Slot &sl = slots[open_slot];
    return sl.word < 0 && sl.piece >= 0 ? sl.guess : -1;
}
void ui_page_use_guess() {
    int g = ui_page_guess();
    if (g < 0) return;
    slots[open_slot].word = int16_t(g);
    slots[open_slot].typed = true;   // the user's pick, like a typed word
    ui_goto(UI_PAGE_REVIEW);
}
static void page_guess_cb(lv_event_t *) { ui_page_use_guess(); }

static void build_page_word() {
    const Slot &sl = slots[open_slot];
    lv_obj_t *scr = screen();
    char title[24];
    snprintf(title, sizeof(title), "Word %d of %d", open_slot + 1, new_words);
    topbar(scr, title, page_list_cb);

    int y = BAR + 8;
    if (sl.piece >= 0) {   // the word's own picture, as cut from the photo
        page_restore(sl.piece);
        lv_obj_t *frame = card(scr, CW, WR_H + 16);
        lv_obj_set_style_pad_all(frame, 8, 0);
        lv_obj_align(frame, LV_ALIGN_TOP_MID, 0, y);
        lv_obj_t *img = lv_image_create(frame);
        lv_image_set_src(img, page_strip_src());
        lv_obj_center(img);
        y += WR_H + 28;
    } else {
        lv_obj_align(text(scr, "Typed", &inter_13, TEXT_3), LV_ALIGN_TOP_MID, 0, y + 12);
        y += 40;
    }
    if (sl.word >= 0) lv_obj_align(text(scr, seed_word(sl.word), &mono_22, TEXT), LV_ALIGN_TOP_MID, 0, y + 8);
    else lv_obj_align(text(scr, "Couldn't read it", &inter_17_semi, AMBER), LV_ALIGN_TOP_MID, 0, y + 10);
    if (page_suggest_slot != open_slot) {
        page_suggest = -1;
        if (open_slot == new_words - 1 && !suggest_timer) suggest_timer = lv_timer_create(page_suggest_tick, 50, nullptr);
    }
    int guess = ui_page_guess();
    if (page_suggest >= 0 || guess >= 0) {
        lv_obj_align(text(scr, page_suggest >= 0 ? "This one fits the checksum:" : "Best guess, if it matches:",
                          &inter_13, TEXT_3), LV_ALIGN_TOP_MID, 0, y + 44);
        lv_obj_t *b = page_suggest >= 0 ? btn_ghost(scr, seed_word(page_suggest), page_suggest_cb, nullptr, ACCENT)
                                        : btn_ghost(scr, seed_word(guess), page_guess_cb, nullptr, ACCENT);
        lv_obj_set_style_bg_color(b, ACCENT_DIM, 0);
        lv_obj_set_style_bg_opa(b, LV_OPA_COVER, 0);
        lv_obj_align(b, LV_ALIGN_TOP_MID, 0, y + 64);
    }

    lv_obj_align(quiet_link(scr, "Add a word before this", page_insert_cb, nullptr), LV_ALIGN_BOTTOM_MID, 0, -M - 52);
    bottom_pair(btn_ghost(scr, ICON_TRASH, page_remove_cb, nullptr, TEXT),
                btn_primary(scr, sl.word >= 0 ? ICON_KEYBOARD "   Change" : ICON_KEYBOARD "   Type it", page_type_cb));
    show(scr);
}

// ---------------------------------------------------------------- backup
// A card is a Compact SeedQR (byte mode, ECC L): 21x21 for 12 words, 25x25 for
// 24, the fewest squares to copy by hand. A child for another wallet is a
// Standard SeedQR (numeric, ECC L, 25x25 for its 12 words): phone wallets
// such as BlueWallet read that one and skip Compact.
static bool backup_make_qr(bool standard = false) {
    static uint8_t tmp[sizeof(qr_buf)], seg_buf[sizeof(qr_buf)];
    char digits[97];   // on the stack: the heap has no room to spare
    qrcodegen_Segment seg;
    if (standard) {
        seedqr_standard(pending, digits);
        seg = qrcodegen_makeNumeric(digits, seg_buf);
    } else {
        seg = qrcodegen_makeBytes(pending.bytes, pending.len, seg_buf);
    }
    bool ok = qrcodegen_encodeSegmentsAdvanced(&seg, 1, qrcodegen_Ecc_LOW, 1, 2, qrcodegen_Mask_AUTO, false, tmp, qr_buf);
    secure_zero(tmp, sizeof(tmp));
    secure_zero(seg_buf, sizeof(seg_buf));
    secure_zero(digits, sizeof(digits));
    qr_n = ok ? qrcodegen_getSize(qr_buf) : 0;
    return ok && qr_n == (standard || new_words == 24 ? 25 : 21);
}

// Discard, once confirmed: wipe the seed and go back to where the flow started.
static void backup_discard() {
    UiScreen to = backup_cancel;
    new_seed_wipe();
    ui_goto(to);
}
static void backup_cancel_cb(lv_event_t *) {
    ask("Discard this seed?", "The new seed is forgotten.", "Discard", backup_discard, true);
}

static void build_backup_warning() {
    lv_obj_t *scr = screen();
    lv_obj_align(icon_badge(scr, ICON_WARNING, AMBER, AMBER_DIM, 64), LV_ALIGN_TOP_MID, 0, 36);
    lv_obj_align(text(scr, child_out ? "Keep it private" : "Keep it offline", &rethink_24, TEXT), LV_ALIGN_TOP_MID, 0, 118);
    lv_obj_align(para(scr, child_out ? "Anyone with this QR can take the child's bitcoin.\nScan it only with the wallet you'll use."
                           : backup_kind == 4 ? "Anyone with this card can spend your bitcoin.\nKeep the card safe and never write the PIN on it."
                           : backup_kind == 5 ? "Anyone with this disk can take your bitcoin.\nKeep it safe and never show it to anyone else."
                           : backup_kind == 3 ? "Anyone with these dots can take your bitcoin.\nNever photograph them or draw them anywhere else."
                           : backup_kind == 2 ? "Anyone with these numbers can take your bitcoin.\nNever photograph them or type them anywhere else."
                           : backup_kind == 1 ? "Anyone with this QR can take your bitcoin.\nNever photograph it or scan it anywhere else."
                                              : "Anyone with these words can take your bitcoin.\nNever photograph them or type them anywhere else."),
                 LV_ALIGN_TOP_MID, 0, 154);
    // A child goes back to the Export list, still there: Child #n makes it again anyway.
    // From the Back up menu: Cancel goes back to it, and the seed stays as it is.
    // A new seed's first warning: Discard wipes it.
    bottom_pair(child_seed ? btn_ghost(scr, "Cancel", go_cb, GO(UI_CHILD_EXPORT), TEXT)
                : backup_menu ? btn_ghost(scr, "Cancel", go_cb, GO(UI_BACKUP_OPTIONS), TEXT)
                              : btn_ghost(scr, "Discard", backup_cancel_cb, nullptr, TEXT),
                btn_primary(scr, "I understand", go_cb,
                            GO(child_out ? UI_CHILD_QR : backup_kind == 4 ? UI_SK_LABEL
                               : backup_kind == 5 ? UI_BACKUP_DISK
                               : backup_kind == 3 ? UI_BACKUP_PUNCH_INTRO : backup_kind == 2 ? UI_BACKUP_NUMBERS
                               : backup_kind == 1 ? UI_BACKUP_QR : UI_BACKUP_WORDS)));
    show(scr);
}

// Blocks of 5 modules; a remainder joins the last block instead of making a
// sliver (21 = 5+5+5+6). Lines on screen and on the card sit on these edges.
static int blocks_per_side() { return qr_n / 5; }
static bool block_edge(int m) { return m == qr_n || (m % 5 == 0 && m / 5 < blocks_per_side()); }
static int block_len(int b) { return b + 1 < blocks_per_side() ? 5 : qr_n - 5 * b; }

// Modules a SeedQR card template already has printed, the same in every QR of
// its size: the three finder squares with their light border, the timing
// lines (row 7, column G), the dark module beside the lower finder (I14 on
// 21x21), and on 25x25 the alignment square.
static bool preprinted(int x, int y) {
    int far = qr_n - 8;
    if ((x <= 7 || x >= far) && (y <= 7 || y >= far) && !(x >= far && y >= far)) return true;
    if ((y == 6 && x > 7 && x < far) || (x == 6 && y > 7 && y < far)) return true;
    if (x == 8 && y == far) return true;
    return qr_n == 25 && x >= 16 && x <= 20 && y >= 16 && y <= 20;
}

// Part of the SeedQR, drawn module by module: dark squares, light grid lines
// (darker every 5 modules, like the lines on the paper card). With `ring`,
// the view is the active part plus one module around it: neighbours greyed,
// pre-printed modules hatched, the part itself framed.
struct GridView { int c0, r0, cols, rows, cell; bool ring; int ac0, ar0, acols, arows; bool lines = true; };
static GridView whole_view, block_view;

static void grid_draw_cb(lv_event_t *e) {
    const GridView *g = (const GridView *)lv_event_get_user_data(e);
    lv_layer_t *layer = lv_event_get_layer(e);
    lv_area_t a;
    lv_obj_get_coords((lv_obj_t *)lv_event_get_target(e), &a);
    lv_draw_rect_dsc_t d;
    lv_draw_rect_dsc_init(&d);
    d.bg_opa = LV_OPA_COVER;
    d.radius = 0;
    const int o = g->ring ? 1 : 0;   // room for the part's frame at the edge
    auto rect = [&](int x1, int y1, int x2, int y2, lv_color_t c) {
        lv_area_t r = {a.x1 + o + x1, a.y1 + o + y1, a.x1 + o + x2, a.y1 + o + y2};
        d.bg_color = c;
        lv_draw_rect(layer, &d, &r);
    };
    lv_draw_line_dsc_t ld;
    lv_draw_line_dsc_init(&ld);
    ld.width = 1;
    auto line = [&](int x1, int y1, int x2, int y2, lv_color_t c) {
        ld.color = c;
        ld.p1.x = a.x1 + o + x1; ld.p1.y = a.y1 + o + y1;
        ld.p2.x = a.x1 + o + x2; ld.p2.y = a.y1 + o + y2;
        lv_draw_line(layer, &ld);
    };
    const lv_color_t ghost = LV_COLOR_MAKE(0xC4, 0xC0, 0xB8);
    const lv_color_t major = LV_COLOR_MAKE(0x9A, 0x96, 0x8E), minor = LV_COLOR_MAKE(0xD4, 0xD0, 0xC8);
    const int s = g->cell;
    for (int r = 0; r < g->rows; r++)
        for (int c = 0; c < g->cols; c++) {
            int x = g->c0 + c, y = g->r0 + r, x1 = c * s, y1 = r * s;
            if (!qrcodegen_getModule(qr_buf, x, y)) continue;
            bool active = x >= g->ac0 && x < g->ac0 + g->acols && y >= g->ar0 && y < g->ar0 + g->arows;
            if (g->ring && preprinted(x, y)) {
                // Already on the card: diagonal hatch, not a square to fill.
                for (int k = 4; k < 2 * s; k += 6)
                    line(x1 + LV_MIN(k, s), y1 + LV_MAX(0, k - s), x1 + LV_MAX(0, k - s), y1 + LV_MIN(k, s), major);
            } else {
                rect(x1, y1, x1 + s, y1 + s, active ? lv_color_black() : ghost);
            }
        }
    if (!g->ring) {
        if (!g->lines) return;   // a QR to scan, not to copy: no grid across it
        for (int i = 0; i <= g->cols; i++)
            if (block_edge(g->c0 + i)) rect(i * s, 0, i * s, g->rows * s, major);
        for (int i = 0; i <= g->rows; i++)
            if (block_edge(g->r0 + i)) rect(0, i * s, g->cols * s, i * s, major);
        return;
    }
    const lv_color_t faint = LV_COLOR_MAKE(0xE6, 0xE2, 0xDA);
    for (int i = 0; i <= g->cols; i++) rect(i * s, 0, i * s, g->rows * s, faint);
    for (int i = 0; i <= g->rows; i++) rect(0, i * s, g->cols * s, i * s, faint);
    int ax = (g->ac0 - g->c0) * s, ay = (g->ar0 - g->r0) * s, aw = g->acols * s, ah = g->arows * s;
    for (int i = 1; i < g->acols; i++) rect(ax + i * s, ay, ax + i * s, ay + ah, minor);
    for (int i = 1; i < g->arows; i++) rect(ax, ay + i * s, ax + aw, ay + i * s, minor);
    const lv_color_t frame = LV_COLOR_MAKE(0x3A, 0x37, 0x32);
    rect(ax - 1, ay - 1, ax + aw + 1, ay, frame);
    rect(ax - 1, ay + ah, ax + aw + 1, ay + ah + 1, frame);
    rect(ax - 1, ay - 1, ax, ay + ah + 1, frame);
    rect(ax + aw, ay - 1, ax + aw + 1, ay + ah + 1, frame);
}

static lv_obj_t *grid(lv_obj_t *parent, GridView *g) {
    lv_obj_t *o = lv_obj_create(parent);
    lv_obj_remove_style_all(o);
    lv_obj_set_size(o, g->cols * g->cell + 1 + (g->ring ? 2 : 0), g->rows * g->cell + 1 + (g->ring ? 2 : 0));
    lv_obj_add_event_cb(o, grid_draw_cb, LV_EVENT_DRAW_MAIN, g);
    return o;
}

static lv_obj_t *white_card(lv_obj_t *parent, int w, int h) {
    lv_obj_t *c = lv_obj_create(parent);
    lv_obj_remove_style_all(c);
    lv_obj_set_size(c, w, h);
    lv_obj_set_style_bg_color(c, LV_COLOR_MAKE(0xF6, 0xF3, 0xEC), 0);
    lv_obj_set_style_bg_opa(c, LV_OPA_COVER, 0);
    lv_obj_set_style_radius(c, 14, 0);
    return c;
}

static void to_warning_cb(lv_event_t *) { ui_goto(UI_BACKUP_WARNING); }
// Back on a part leaves the copying (the arrow at the bottom is one part back):
// past the first part it asks, since Start copying begins at part 1.
static void block_leave() { ui_goto(UI_BACKUP_QR); }
static void block_back_cb(lv_event_t *) {
    if (block_i) ask("Stop copying?", "Copying starts at part 1 again.", "Stop", block_leave);
    else block_leave();
}


static void block_start_cb(lv_event_t *) { block_i = 0; ui_goto(UI_BACKUP_BLOCK); }

static void build_backup_qr() {
    lv_obj_t *scr = screen();
    if (!backup_make_qr()) {
        lv_obj_align(icon_badge(scr, ICON_WARNING, RED, RED_DIM, 64), LV_ALIGN_TOP_MID, 0, 44);
        lv_obj_align(text(scr, "No QR code", &rethink_24, TEXT), LV_ALIGN_TOP_MID, 0, 126);
        lv_obj_align(para(scr, "The QR code couldn't be made. Nothing was backed up."),
                     LV_ALIGN_TOP_MID, 0, 162);
        place_bottom(btn_primary(scr, "Continue", backup_exit_cb));
        show(scr);
        return;
    }
    topbar(scr, "Back up", to_warning_cb);
    const int cell = 180 / qr_n;
    whole_view = {0, 0, qr_n, qr_n, cell, false, 0, 0, qr_n, qr_n};
    lv_obj_t *c = white_card(scr, qr_n * cell + 17, qr_n * cell + 17);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, BAR + 2);
    lv_obj_center(grid(c, &whole_view));
    place_bottom(btn_primary(scr, "Start copying", block_start_cb));
    show(scr);
}

// Columns A..Y: a Compact SeedQR is at most 25 modules wide.
static void col_label(int col, char out[4]) { snprintf(out, 4, "%c", 'A' + col); }

const uint8_t *ui_backup_qr() { return qr_n ? qr_buf : nullptr; }

void ui_backup_next() {
    int n = blocks_per_side() * blocks_per_side();
    if (block_i + 1 < n) { block_i++; ui_goto(UI_BACKUP_BLOCK); }
    else ui_goto(UI_BACKUP_SCAN);
}
static void block_next_cb(lv_event_t *) { ui_backup_next(); }
static void block_prev_cb(lv_event_t *) {
    if (block_i > 0) { block_i--; ui_goto(UI_BACKUP_BLOCK); }
    else ui_goto(UI_BACKUP_QR);
}
static void block_gesture_cb(lv_event_t *) {
    lv_dir_t d = lv_indev_get_gesture_dir(lv_indev_active());
    if (d == LV_DIR_LEFT) ui_backup_next();
    else if (d == LV_DIR_RIGHT) block_prev_cb(nullptr);
}

// One 5x5 block at a time, labelled with the card's column letters and row
// numbers, inside one module of its neighbours. Every part of the card's grid
// is shown, also the corners that are all pre-printed (all hatched).
static void build_backup_block() {
    lv_obj_t *scr = screen();
    int bs = blocks_per_side(), n = bs * bs;
    char title[32];
    snprintf(title, sizeof(title), "Part %d of %d", block_i + 1, n);
    lv_obj_t *bar = topbar(scr, title, block_back_cb);

    // Where this block sits in the QR: one square per block, this one lit,
    // the ones already copied dimmed.
    const int sq = bs > 4 ? 6 : 7, gap = 2, side = bs * sq + (bs - 1) * gap;
    lv_obj_t *map = lv_obj_create(bar);
    lv_obj_remove_style_all(map);
    lv_obj_set_size(map, side, side);
    lv_obj_align(map, LV_ALIGN_RIGHT_MID, -14, 2);
    for (int b = 0; b < n; b++) {
        lv_obj_t *q = lv_obj_create(map);
        lv_obj_remove_style_all(q);
        lv_obj_set_size(q, sq, sq);
        lv_obj_set_pos(q, (b % bs) * (sq + gap), (b / bs) * (sq + gap));
        lv_obj_set_style_radius(q, 1, 0);
        lv_obj_set_style_bg_color(q, b == block_i ? ACCENT : b < block_i ? TEXT_3 : SURFACE_2, 0);
        lv_obj_set_style_bg_opa(q, LV_OPA_COVER, 0);
    }

    // The part plus one module around it (at most 7x7, also for the 6-wide
    // last part, which has no neighbour past the edge). One cell size for
    // every part, so squares don't change size between parts.
    const int cell = 25;
    int ac0 = (block_i % bs) * 5, ar0 = (block_i / bs) * 5;
    int acols = block_len(block_i % bs), arows = block_len(block_i / bs);
    int c0 = LV_MAX(ac0 - 1, 0), r0 = LV_MAX(ar0 - 1, 0);
    int c1 = LV_MIN(ac0 + acols, qr_n - 1), r1 = LV_MIN(ar0 + arows, qr_n - 1);
    block_view = {c0, r0, c1 - c0 + 1, r1 - r0 + 1, cell, true, ac0, ar0, acols, arows};
    const int gx = 22, gy = 18;
    lv_obj_t *c = white_card(scr, CW, gy + 7 * cell + 4);   // clears the buttons
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, BAR + 2);
    lv_obj_set_pos(grid(c, &block_view), gx - 1, gy - 1);
    const lv_color_t lab = LV_COLOR_MAKE(0x6E, 0x6A, 0x62), lab_dim = LV_COLOR_MAKE(0xB4, 0xB0, 0xA8);
    for (int i = 0; i < block_view.cols; i++) {
        char l[4];
        int col = c0 + i;
        col_label(col, l);
        lv_obj_t *t = text(c, l, &inter_13, col >= ac0 && col < ac0 + acols ? lab : lab_dim, LV_TEXT_ALIGN_CENTER);
        lv_obj_set_width(t, cell);
        lv_obj_set_pos(t, gx + i * cell, 1);
    }
    for (int i = 0; i < block_view.rows; i++) {
        char l[12];
        int row = r0 + i;
        snprintf(l, sizeof(l), "%d", row + 1);
        lv_obj_t *t = text(c, l, &inter_13, row >= ar0 && row < ar0 + arows ? lab : lab_dim, LV_TEXT_ALIGN_RIGHT);
        lv_obj_set_width(t, 18);
        lv_obj_set_pos(t, 0, gy + i * cell + cell / 2 - 8);
    }
    lv_obj_add_event_cb(scr, block_gesture_cb, LV_EVENT_GESTURE, nullptr);
    bool last = block_i + 1 == n;
    // The seed is already backed up elsewhere (wallet, or the written words), so checking is optional.
    lv_obj_t *secondary = last ? btn_ghost(scr, "Done", backup_exit_cb, nullptr, TEXT)
                                                  : btn_ghost(scr, ICON_LEFT, block_prev_cb, nullptr, TEXT);
    bottom_pair(secondary, btn_primary(scr, last ? "Check card" : "Next part", block_next_cb));
    show(scr);
}

// ---------------------------------------------------------------- write down words
// All the words on one list. "Written down" only works once the list has been
// scrolled to its end, so no word is skipped.
static lv_obj_t *words_done_btn;

static void words_done_cb(lv_event_t *) {
    if (backup_existing) { ui_goto(UI_WALLET_OPTIONS); return; }   // the loaded seed's, from the Back up menu
    loading_show();                          // Seed ready works out the fingerprint first
    ui_goto(UI_SEED_READY);
}
static void backup_words_back_cb(lv_event_t *) { ui_goto(UI_BACKUP_WARNING); }

static void words_scroll_cb(lv_event_t *e) {
    if (lv_obj_get_scroll_bottom((lv_obj_t *)lv_event_get_target(e)) <= 2)
        lv_obj_remove_state(words_done_btn, LV_STATE_DISABLED);
}

static void build_backup_words() {
    lv_obj_t *scr = screen();
    char title[32];
    snprintf(title, sizeof(title), "Your %d words", new_words);
    topbar(scr, title, backup_words_back_cb);
    uint16_t idx[24];
    seed_word_indexes(pending, idx);
    lv_obj_t *list = scroll_area(scr, BAR + 4);
    lv_obj_set_style_pad_bottom(list, M - 4, 0);   // scrolled to the end: a gap above the button
    lv_obj_t *c = card(list, CW, new_words * 44 + 16);
    lv_obj_remove_flag(c, LV_OBJ_FLAG_SCROLLABLE);
    for (int w = 0; w < new_words; w++) {
        char num[12];
        snprintf(num, sizeof(num), "%d", w + 1);
        lv_obj_t *n = text(c, num, &inter_15, TEXT_3, LV_TEXT_ALIGN_RIGHT);
        lv_obj_set_width(n, 26);
        lv_obj_align(n, LV_ALIGN_TOP_LEFT, 0, w * 44 + 6);   // on the word's baseline
        bool last = w == new_words - 1;
        snprintf(txt_words[w], sizeof(txt_words[w]), "%s", seed_word(idx[w]));
        lv_obj_t *t = text(c, "", &mono_22, last && drawing ? ACCENT : TEXT, LV_TEXT_ALIGN_LEFT);
        lv_label_set_text_static(t, txt_words[w]);
        lv_obj_align(t, LV_ALIGN_TOP_LEFT, 40, w * 44 + 2);
        if (w) divider(c, w * 44 - 6);
    }
    secure_zero(idx, sizeof(idx));
    words_done_btn = btn_primary(scr, "Written down", words_done_cb);
    place_bottom(words_done_btn);
    lv_obj_add_state(words_done_btn, LV_STATE_DISABLED);
    lv_obj_set_style_bg_opa(words_done_btn, LV_OPA_30, LV_STATE_DISABLED);
    lv_obj_add_event_cb(list, words_scroll_cb, LV_EVENT_SCROLL, nullptr);
    lv_obj_update_layout(list);
    lv_obj_send_event(list, LV_EVENT_SCROLL, nullptr);   // a list that fits needs no scrolling
    show(scr);
}

// ---------------------------------------------------------------- backup options
// Wallet options -> Back up: the ways to copy the seed off the device. Nothing secret is shown here; each way
// starts with the offline warning.
static void build_backup_options() {
    lv_obj_t *scr = screen();
    backup_kind = 0;
    topbar(scr, "Back up", backup_exit_cb);
    const int RH = 44, STEP = RH + 1;
    struct Row { const char *icon, *title, *sub; lv_event_cb_t cb; };
    const Row rows[] = {
        {ICON_SIGN, "Words", "On paper or in metal", backup_words_cb},
        {ICON_QR, "SeedQR", "Copy it onto a card", backup_existing_cb},
        {ICON_HASH, "Word numbers", "For a metal backup", backup_numbers_cb},
        {ICON_WASHER, "Hole punch", "Dots in steel washers", backup_punch_cb},
        {ICON_WASHER, "Disk", "MicroSeed layout", backup_disk_cb},
        {ICON_SHIELD, "SeedKeeper", "Save to a card", sk_save_cb},
    };
    const bool sk = backup_existing && wallet_has_seed();
    const int n = sk ? 6 : 5;
    // The list scrolls so all six fit on the 240x320 logical screen as well
    // as on the 426-row Nexus canvas (where they all fit without scrolling).
    lv_obj_t *list = lv_obj_create(scr);
    lv_obj_remove_style_all(list);
    lv_obj_set_size(list, W, H - BAR);
    lv_obj_align(list, LV_ALIGN_TOP_MID, 0, BAR);
    lv_obj_set_style_pad_hor(list, M, 0);
    lv_obj_set_style_pad_top(list, 2, 0);
    lv_obj_set_style_pad_bottom(list, M, 0);
    lv_obj_set_flex_flow(list, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_scroll_dir(list, LV_DIR_VER);
    lv_obj_set_style_width(list, 3, LV_PART_SCROLLBAR);
    lv_obj_set_style_bg_color(list, TEXT_3, LV_PART_SCROLLBAR);
    lv_obj_set_style_bg_opa(list, LV_OPA_COVER, LV_PART_SCROLLBAR);
    lv_obj_t *c = card(list, CW, n * STEP - 1);
    lv_obj_set_style_pad_all(c, 0, 0);
    lv_obj_set_style_clip_corner(c, true, 0);
    for (int i = 0; i < n; i++) {
        if (i) divider(c, i * STEP - 1);
        lv_obj_t *r = list_row(c, rows[i].icon, rows[i].title, rows[i].sub, rows[i].cb, nullptr);
        lv_obj_set_height(r, RH);
        lv_obj_align(r, LV_ALIGN_TOP_MID, 0, i * STEP);
    }
    show(scr);
}

// Each word as its place in the BIP-39 word list, counted from 1 (abandon is 0001,
// zoo is 2048) and always four digits, for number punches on metal. The word
// is beside it to check against. Not the SeedQR's numbers: those count from 0.
static void to_backup_options_cb(lv_event_t *) { ui_goto(UI_BACKUP_OPTIONS); }
static void build_backup_numbers() {
    lv_obj_t *scr = screen();
    topbar(scr, "Word numbers", to_backup_options_cb);
    uint16_t idx[24];
    seed_word_indexes(pending, idx);
    lv_obj_t *list = scroll_area(scr, BAR + 4);
    lv_obj_set_style_pad_bottom(list, M - 4, 0);
    lv_obj_align(para(list, "Each word's place in the BIP-39 word list, 1 to 2048.", &inter_13, TEXT_3), LV_ALIGN_TOP_MID, 0, 0);
    lv_obj_t *c = card(list, CW, new_words * 44 + 16);
    lv_obj_remove_flag(c, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, 44);
    for (int w = 0; w < new_words; w++) {
        char num[12];
        snprintf(num, sizeof(num), "%d", w + 1);
        lv_obj_t *n = text(c, num, &inter_15, TEXT_3, LV_TEXT_ALIGN_RIGHT);
        lv_obj_set_width(n, 26);
        lv_obj_align(n, LV_ALIGN_TOP_LEFT, 0, w * 44 + 6);
        snprintf(txt_words[w], sizeof(txt_words[w]), "%04d", idx[w] + 1);
        lv_obj_t *t = text(c, "", &mono_22, TEXT, LV_TEXT_ALIGN_LEFT);
        lv_label_set_text_static(t, txt_words[w]);
        lv_obj_align(t, LV_ALIGN_TOP_LEFT, 40, w * 44 + 2);
        lv_obj_align(text(c, seed_word(idx[w]), &inter_13, TEXT_3, LV_TEXT_ALIGN_RIGHT), LV_ALIGN_TOP_RIGHT, 0, w * 44 + 8);
        if (w) divider(c, w * 44 - 6);
    }
    secure_zero(idx, sizeof(idx));
    place_bottom(btn_primary(scr, "Done", backup_exit_cb));
    show(scr);
}

// ---------------------------------------------------------------- disk backup
// MicroSeed layout: up to 2 rows of 60 characters per side. Standard writes
// each word as "NN word" (or "N word" with zero padding off), with spaces
// between numbers/words and between words; compact writes the first four
// letters in fixed 5-character places ("abcd abcd ..."). Spread Yes balances
// words evenly across the minimum sides and their rows; Spread No packs rows
// greedily. Standard and Compact share the same single-column display, one
// word per line in reading order; Compact cuts words to four letters and draws
// their numbers gray.
static void disk_std_token(char *buf, size_t cap, const uint16_t *idx, int j) {
    if (disk_layout_pad) snprintf(buf, cap, "%02d %s", j + 1, seed_word(idx[j]));
    else snprintf(buf, cap, "%d %s", j + 1, seed_word(idx[j]));
}
static int disk_std_token_len(const uint16_t *idx, int j) {
    char tok[20];
    disk_std_token(tok, sizeof(tok), idx, j);
    return (int)strlen(tok);
}

// Rows needed for words [start, end), stopping early once past `limit` (0 = no limit).
static int disk_std_rows_needed(const uint16_t *idx, int start, int end, int chars, int limit) {
    int rows = 0, fill = 0;
    for (int j = start; j < end; j++) {
        const int tl = disk_std_token_len(idx, j);
        if (fill == 0) { rows++; fill = tl; }
        else if (fill + 1 + tl <= chars) fill += 1 + tl;
        else { rows++; fill = tl; }
        if (limit && rows > limit) return rows;
    }
    return rows;
}

static void disk_mark_row(int row, int side, int row_no) {
    disk_row_side[row] = uint8_t(side);
    disk_row_in_side[row] = uint8_t(row_no);
}

static void disk_push_std_row(const uint16_t *idx, int start, int end) {
    if (disk_rows_n >= 24 || start >= end) return;
    char *out = disk_rows[disk_rows_n];
    size_t len = 0;
    for (int j = start; j < end; j++) {
        char tok[20];
        disk_std_token(tok, sizeof(tok), idx, j);
        const size_t tl = strlen(tok);
        if (j > start) out[len++] = ' ';
        memcpy(out + len, tok, tl);
        len += tl;
        out[len] = 0;
    }
    disk_row_start[disk_rows_n] = uint8_t(start);
    disk_row_count[disk_rows_n] = uint8_t(end - start);
    disk_rows_n++;
}

static void disk_emit_standard(const uint16_t *idx, int start, int end, int chars) {
    int j = start;
    while (j < end && disk_rows_n < 24) {
        const int first = j;
        char *out = disk_rows[disk_rows_n];
        size_t len = 0;
        while (j < end) {
            char tok[20];
            disk_std_token(tok, sizeof(tok), idx, j);
            const size_t tl = strlen(tok);
            if (j == first) {
                memcpy(out, tok, tl);
                len = tl;
                j++;
            } else if (len + 1 + tl <= (size_t)chars) {
                out[len++] = ' ';
                memcpy(out + len, tok, tl);
                len += tl;
                j++;
            } else {
                break;
            }
            out[len] = 0;
        }
        disk_row_start[disk_rows_n] = uint8_t(first);
        disk_row_count[disk_rows_n] = uint8_t(j - first);
        disk_rows_n++;
    }
}

static void disk_emit_compact(const uint16_t *idx, int start, int end, int chars) {
    const int slots = chars / 5;
    int j = start;
    while (j < end && disk_rows_n < 24) {
        const int first = j;
        char *out = disk_rows[disk_rows_n];
        size_t len = 0;
        for (int s = 0; s < slots && j < end; s++, j++) {
            const char *w = seed_word(idx[j]);
            char ab[5];
            int k = 0;
            while (k < 4 && w[k]) { ab[k] = w[k]; k++; }
            ab[k] = 0;
            len += (size_t)snprintf(out + len, sizeof(disk_rows[disk_rows_n]) - len,
                                    s == 0 ? "%-4s" : " %-4s", ab);
        }
        disk_row_start[disk_rows_n] = uint8_t(first);
        disk_row_count[disk_rows_n] = uint8_t(j - first);
        disk_rows_n++;
    }
}

// Emit one standard side as one or two evenly split rows when Spread is on.
static void disk_emit_std_side(const uint16_t *idx, int side, int start, int end, int chars, int rows_max) {
    const int m = end - start;
    if (rows_max <= 1 || m <= 1) {
        const int r0 = disk_rows_n;
        disk_push_std_row(idx, start, end);
        if (disk_rows_n > r0) disk_mark_row(r0, side, 1);
        return;
    }
    int best = -1, best_diff = 1000;
    for (int e = start + 1; e < end; e++) {
        if (disk_std_rows_needed(idx, start, e, chars, 1) > 1) continue;
        if (disk_std_rows_needed(idx, e, end, chars, 1) > 1) continue;
        const int d = abs((e - start) - (end - e));
        if (d < best_diff) { best = e; best_diff = d; }
    }
    if (best >= 0) {
        const int r0 = disk_rows_n;
        disk_push_std_row(idx, start, best);
        disk_push_std_row(idx, best, end);
        if (disk_rows_n > r0) disk_mark_row(r0, side, 1);
        if (disk_rows_n > r0 + 1) disk_mark_row(r0 + 1, side, 2);
    } else {
        const int r0 = disk_rows_n;
        disk_emit_standard(idx, start, end, chars);
        for (int r = r0; r < disk_rows_n; r++) disk_mark_row(r, side, r - r0 + 1);
    }
}

static int disk_layout_build(const uint16_t *idx, int n, int rows_max, bool pad_zero) {
    secure_zero(disk_rows, sizeof(disk_rows));
    secure_zero(disk_row_start, sizeof(disk_row_start));
    secure_zero(disk_row_count, sizeof(disk_row_count));
    secure_zero(disk_row_side, sizeof(disk_row_side));
    secure_zero(disk_row_in_side, sizeof(disk_row_in_side));
    secure_zero(disk_side_rows, sizeof(disk_side_rows));
    disk_rows_n = 0;
    disk_sides = 0;
    disk_layout_pad = pad_zero;
    const int chars = 60;
    if (disk_compact) {
        const int slots = chars / 5;
        if (!disk_spread) {
            disk_emit_compact(idx, 0, n, chars);
            disk_sides = (disk_rows_n + rows_max - 1) / rows_max;
            for (int r = 0; r < disk_rows_n; r++)
                disk_mark_row(r, r / rows_max + 1, r % rows_max + 1);
        } else {
            const int cap = slots * rows_max;
            int sides = (n + cap - 1) / cap;
            if (sides < 1) sides = 1;
            const int base = n / sides, rem = n % sides;
            int pos = 0;
            for (int s = 0; s < sides; s++) {
                const int cnt = base + (s < rem ? 1 : 0);
                const int rcount = cnt < rows_max ? cnt : rows_max;
                const int rbase = cnt / rcount, rrem = cnt % rcount;
                for (int r = 0; r < rcount; r++) {
                    const int rc = rbase + (r < rrem ? 1 : 0);
                    const int r0 = disk_rows_n;
                    disk_emit_compact(idx, pos, pos + rc, chars);
                    if (disk_rows_n > r0) disk_mark_row(r0, s + 1, r + 1);
                    pos += rc;
                }
            }
            disk_sides = sides;
        }
    } else if (!disk_spread) {
        // Compress: fill each 60-char row, then group rows into sides.
        disk_emit_standard(idx, 0, n, chars);
        disk_sides = (disk_rows_n + rows_max - 1) / rows_max;
        for (int r = 0; r < disk_rows_n; r++)
            disk_mark_row(r, r / rows_max + 1, r % rows_max + 1);
    } else {
        int min_sides[25];
        min_sides[n] = 0;
        for (int i = n - 1; i >= 0; i--) {
            min_sides[i] = n + 1;
            for (int end = i + 1; end <= n; end++) {
                if (disk_std_rows_needed(idx, i, end, chars, rows_max) <= rows_max) {
                    const int v = 1 + min_sides[end];
                    if (v < min_sides[i]) min_sides[i] = v;
                }
            }
        }
        int sides = min_sides[0];
        if (sides < 1 || sides > n) sides = 1;
        bool equal_ok = n % sides == 0;
        if (equal_ok) {
            const int per = n / sides;
            for (int s = 0; s < sides; s++)
                if (disk_std_rows_needed(idx, s * per, (s + 1) * per, chars, rows_max) > rows_max) equal_ok = false;
        }
        if (equal_ok) {
            const int per = n / sides;
            for (int s = 0; s < sides; s++)
                disk_emit_std_side(idx, s + 1, s * per, (s + 1) * per, chars, rows_max);
        } else {
            int start = 0;
            for (int s = 0; s < sides; s++) {
                const int rem_sides = sides - s;
                int end = n;
                if (rem_sides > 1) {
                    const int desired = int(((long long)(s + 1) * n + sides / 2) / sides);
                    const int lo = start + 1, hi = n - (rem_sides - 1);
                    int best = -1, best_diff = 1000;
                    for (int e = lo; e <= hi; e++) {
                        if (disk_std_rows_needed(idx, start, e, chars, rows_max) > rows_max) continue;
                        if (min_sides[e] > rem_sides - 1) continue;
                        const int d = abs(e - desired);
                        if (d < best_diff) { best = e; best_diff = d; }
                    }
                    end = best >= 0 ? best : lo;
                }
                disk_emit_std_side(idx, s + 1, start, end, chars, rows_max);
                start = end;
            }
        }
        disk_sides = sides;
    }
    for (int r = 0; r < disk_rows_n; r++) {
        const int side = disk_row_side[r];
        if (side >= 1 && side <= 24) disk_side_rows[side - 1]++;
    }
    return disk_sides;
}

static void disk_build_layout() {
    secure_zero(disk_cells, sizeof(disk_cells));
    secure_zero(disk_nums, sizeof(disk_nums));
    secure_zero(disk_labels, sizeof(disk_labels));
    disk_over_mask = 0;
    uint16_t idx[24];
    const int n = seed_word_indexes(pending, idx);
    if (n <= 0) { secure_zero(idx, sizeof(idx)); return; }
    const int rows_max = disk_rows_per_side == 1 ? 1 : 2;
    int sides = disk_layout_build(idx, n, rows_max, disk_pad_zero);
    // Standard: with Pad 0 on, try dropping the leading zero before warning
    // that a seed needs a third side. The switch is remembered for the screen
    // and menu; Pad 0 off saves nine characters on a 24-word seed.
    if (!disk_compact && sides > 2 && disk_pad_zero) {
        disk_pad_zero = false;
        sides = disk_layout_build(idx, n, rows_max, false);
    }
    // Anything past the two sides of a disk is drawn in red as a warning.
    if (sides > 2) {
        for (int r = 0; r < disk_rows_n; r++) {
            if (disk_row_side[r] <= 2) continue;
            const int first = disk_row_start[r], count = disk_row_count[r];
            for (int j = 0; j < count && first + j < 24; j++)
                disk_over_mask |= 1u << (first + j);
        }
    }
    secure_zero(idx, sizeof(idx));
}

static void disk_menu_cb(lv_event_t *e) {
    const intptr_t what = (intptr_t)lv_event_get_user_data(e);
    ask_close();
    if (ui_current() != UI_BACKUP_DISK) return;
    if (what == 1 || what == 2) {
        if (disk_rows_per_side != what) {
            disk_rows_per_side = (int)what;
            ui_goto(UI_BACKUP_DISK);
        }
    } else if (what == 10 || what == 11) {
        const bool pad = what == 11;
        if (disk_pad_zero != pad) {
            disk_pad_zero = pad;
            ui_goto(UI_BACKUP_DISK);
        }
    } else if (what == 20 || what == 21) {
        const bool compact = what == 21;
        if (disk_compact != compact) {
            disk_compact = compact;
            ui_goto(UI_BACKUP_DISK);
        }
    } else if (what == 30 || what == 31) {
        const bool spread = what == 31;
        if (disk_spread != spread) {
            disk_spread = spread;
            ui_goto(UI_BACKUP_DISK);
        }
    }
}

static void disk_menu_open();
static void disk_menu_click_cb(lv_event_t *) { disk_menu_open(); }
static void disk_menu_open() {
    if (ui_current() != UI_BACKUP_DISK) return;
    ask_close();
    menu_scrim = lv_obj_create(lv_layer_top());
    lv_obj_remove_style_all(menu_scrim);
    lv_obj_set_size(menu_scrim, LV_PCT(100), LV_PCT(100));
    lv_obj_set_style_bg_color(menu_scrim, lv_color_black(), 0);
    lv_obj_set_style_bg_opa(menu_scrim, LV_OPA_30, 0);
    lv_obj_add_flag(menu_scrim, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_remove_flag(menu_scrim, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_event_cb(menu_scrim, [](lv_event_t *) { ask_close(); }, LV_EVENT_CLICKED, nullptr);
    constexpr int IN = 196, ROW = 44;
    lv_obj_t *c = card(menu_scrim, IN + 16, LV_SIZE_CONTENT);
    lv_obj_set_style_pad_all(c, 8, 0);
    lv_obj_set_style_pad_row(c, 0, 0);
    lv_obj_set_flex_flow(c, LV_FLEX_FLOW_COLUMN);
    lv_obj_align(c, LV_ALIGN_TOP_RIGHT, -6, BAR - 4);
    auto pair = [&](const char *label, const char *a, const char *b, intptr_t va, intptr_t vb, bool second, int segw) {
        lv_obj_t *row = lv_obj_create(c);
        lv_obj_remove_style_all(row);
        lv_obj_set_size(row, IN, ROW);
        lv_obj_remove_flag(row, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_align(text(row, label, &inter_15, TEXT), LV_ALIGN_LEFT_MID, 6, 0);
        lv_obj_t *sw = lv_obj_create(row);
        lv_obj_remove_style_all(sw);
        lv_obj_remove_flag(sw, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_size(sw, 2 * segw + 4, 32);
        lv_obj_align(sw, LV_ALIGN_RIGHT_MID, -2, 0);
        lv_obj_set_style_radius(sw, LV_RADIUS_CIRCLE, 0);
        lv_obj_set_style_bg_color(sw, SURFACE_2, 0);
        lv_obj_set_style_bg_opa(sw, LV_OPA_COVER, 0);
        for (int i = 0; i < 2; i++) {
            const bool on = (i == 1) == second;
            lv_obj_t *k = lv_button_create(sw);
            lv_obj_remove_style_all(k);
            lv_obj_set_size(k, segw, 28);
            lv_obj_align(k, i ? LV_ALIGN_RIGHT_MID : LV_ALIGN_LEFT_MID, i ? -2 : 2, 0);
            lv_obj_set_ext_click_area(k, 6);
            lv_obj_set_style_radius(k, LV_RADIUS_CIRCLE, 0);
            lv_obj_set_style_bg_color(k, ACCENT_DIM, 0);
            lv_obj_set_style_bg_opa(k, on ? LV_OPA_COVER : LV_OPA_TRANSP, 0);
            lv_obj_add_event_cb(k, disk_menu_cb, LV_EVENT_CLICKED, (void *)(i ? vb : va));
            lv_obj_center(text(k, i ? b : a, &inter_13, on ? ACCENT : TEXT_2));
        }
    };
    pair("Layout", "Standard", "Compact", 20, 21, disk_compact, 64);
    pair("Rows", "1", "2", 1, 2, disk_rows_per_side == 2, 40);
    pair("Pad 0", "No", "Yes", 10, 11, disk_pad_zero, 40);
    pair("Spread", "No", "Yes", 30, 31, disk_spread, 40);
}


// One object per word cell: drawn in custom draw to stay inside LVGL's heap
// on the 24-word list, and tappable to toggle its green written pill.
static void disk_cell_draw_cb(lv_event_t *e) {
    lv_obj_t *cell = lv_event_get_target_obj(e);
    const int wi = (int)(intptr_t)lv_event_get_user_data(e);
    if (wi < 0 || wi >= 24) return;
    lv_layer_t *layer = lv_event_get_layer(e);
    lv_area_t a;
    lv_obj_get_coords(cell, &a);
    const bool on = ((disk_written >> wi) & 1u) != 0;
    if (on) {
        lv_draw_rect_dsc_t r;
        lv_draw_rect_dsc_init(&r);
        r.bg_color = GREEN_DIM;
        r.bg_opa = LV_OPA_COVER;
        r.radius = 10;
        lv_draw_rect(layer, &r, &a);
    }
    constexpr int num_w = 28, num_gap = 6;
    const bool over = ((disk_over_mask >> wi) & 1u) != 0;
    lv_draw_label_dsc_t d;
    lv_draw_label_dsc_init(&d);
    d.font = &mono_22;
    d.text = disk_nums[wi];
    d.color = on ? GREEN : over ? RED : (disk_compact ? TEXT_3 : TEXT);
    d.align = LV_TEXT_ALIGN_RIGHT;
    lv_area_t na = {a.x1, a.y1, a.x1 + num_w - 1, a.y2};
    lv_draw_label(layer, &d, &na);
    d.text = disk_cells[wi];
    d.color = on ? GREEN : over ? RED : TEXT;
    d.align = LV_TEXT_ALIGN_LEFT;
    lv_area_t wa = {a.x1 + num_w + num_gap, a.y1, a.x2, a.y2};
    lv_draw_label(layer, &d, &wa);
}

static void disk_word_cb(lv_event_t *e) {
    lv_obj_t *cell = lv_event_get_target_obj(e);
    const int wi = (int)(intptr_t)lv_event_get_user_data(e);
    if (wi < 0 || wi >= 24 || !cell) return;
    disk_written ^= 1u << wi;
    lv_obj_invalidate(cell);
}

static void build_backup_disk() {
    lv_obj_t *scr = screen();
    disk_build_layout();
    if (!disk_sides) { to_warning_cb(nullptr); return; }
    lv_obj_t *bar = topbar(scr, "Disk backup", to_warning_cb);
    menu_dots_cb(bar, disk_menu_click_cb);

    lv_obj_t *list = scroll_area(scr, BAR + 4);
    lv_obj_set_style_pad_bottom(list, M - 4, 0);
    lv_obj_t *c = card(list, CW, LV_SIZE_CONTENT);
    lv_obj_set_style_pad_hor(c, 2, 0);
    lv_obj_set_style_pad_ver(c, 4, 0);
    lv_obj_set_style_pad_row(c, 3, 0);
    lv_obj_set_flex_flow(c, LV_FLEX_FLOW_COLUMN);
    uint16_t idx[24];
    const int nwords = seed_word_indexes(pending, idx);
    for (int wi = 0; wi < nwords && wi < 24; wi++) {
        if (disk_pad_zero) snprintf(disk_nums[wi], sizeof(disk_nums[wi]), "%02d", wi + 1);
        else snprintf(disk_nums[wi], sizeof(disk_nums[wi]), "%d", wi + 1);
        if (disk_compact) {
            const char *w = seed_word(idx[wi]);
            char ab[5];
            int k = 0;
            while (k < 4 && w[k]) { ab[k] = w[k]; k++; }
            ab[k] = 0;
            snprintf(disk_cells[wi], sizeof(disk_cells[wi]), "%s", ab);
        } else {
            snprintf(disk_cells[wi], sizeof(disk_cells[wi]), "%s", seed_word(idx[wi]));
        }
        snprintf(disk_labels[wi], sizeof(disk_labels[wi]), "%s %s", disk_nums[wi], disk_cells[wi]);
    }
    const int grid_w = CW - 6;   // card border + 2 px padding either side
    constexpr int LINE_H = 23;   // mono_22 line height
    for (int row = 0; row < disk_rows_n; row++) {
        if (!disk_row_count[row]) continue;
        const int side_no = disk_row_side[row] ? disk_row_side[row] : 1;
        const int row_no = disk_row_in_side[row] ? disk_row_in_side[row] : 1;
        const int side_rows = disk_side_rows[side_no - 1] ? disk_side_rows[side_no - 1] : 1;
        lv_obj_t *hdr = lv_obj_create(c);
        lv_obj_remove_style_all(hdr);
        lv_obj_remove_flag(hdr, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_remove_flag(hdr, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_size(hdr, grid_w, LINE_H + 4);
        const bool over = side_no > 2;
        lv_obj_set_style_bg_color(hdr, over ? RED : SURFACE_2, 0);
        lv_obj_set_style_bg_opa(hdr, LV_OPA_COVER, 0);
        lv_obj_set_style_radius(hdr, 6, 0);
        lv_obj_set_style_pad_hor(hdr, 6, 0);
        lv_obj_set_flex_flow(hdr, LV_FLEX_FLOW_ROW);
        lv_obj_set_flex_align(hdr, LV_FLEX_ALIGN_SPACE_BETWEEN, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
        char cap[48], chars[16];
        snprintf(cap, sizeof(cap), "Side %d/%d  \xC2\xB7  Row %d/%d", side_no, disk_sides, row_no, side_rows);
        snprintf(chars, sizeof(chars), "%d/60", (int)strlen(disk_rows[row]));
        text(hdr, cap, &inter_15, over ? lv_color_white() : TEXT, LV_TEXT_ALIGN_LEFT);
        text(hdr, chars, &inter_15, over ? lv_color_white() : TEXT, LV_TEXT_ALIGN_RIGHT);
        const int ntok = disk_row_count[row];
        lv_obj_t *grid = lv_obj_create(c);
        lv_obj_remove_style_all(grid);
        lv_obj_remove_flag(grid, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_remove_flag(grid, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_size(grid, grid_w, ntok * LINE_H);
        for (int j = 0; j < ntok; j++) {
            const int wi = disk_row_start[row] + j;
            // One label per cell carries the text for accessibility/tests,
            // while the custom draw paints the gray number, word and bubble.
            // Keeping one object per word avoids LVGL heap exhaustion on 24 words.
            lv_obj_t *cell = text(grid, disk_labels[wi], &mono_22, TEXT, LV_TEXT_ALIGN_LEFT);
            lv_obj_set_style_text_opa(cell, LV_OPA_TRANSP, 0);
            lv_label_set_long_mode(cell, LV_LABEL_LONG_CLIP);
            lv_obj_set_pos(cell, 0, j * LINE_H);
            lv_obj_set_size(cell, grid_w, LINE_H);
            lv_obj_add_flag(cell, LV_OBJ_FLAG_CLICKABLE);
            lv_obj_add_event_cb(cell, disk_cell_draw_cb, LV_EVENT_DRAW_MAIN, (void *)(intptr_t)wi);
            lv_obj_add_event_cb(cell, disk_word_cb, LV_EVENT_CLICKED, (void *)(intptr_t)wi);
        }
    }
    secure_zero(idx, sizeof(idx));
    place_bottom(btn_primary(scr, "Done", backup_exit_cb));
    show(scr);
}

// ---------------------------------------------------------------- hole punch
// Back up -> Hole punch: the seed as center punch dots in steel washers, one
// washer per word (washer.h has the layout). A few pages first say what it
// takes and how it works, word -> number -> four digits -> dots in four
// quarters; then each washer's front and back are drawn to copy, so nobody has
// to work the dots out. The cross on the screen is the one drawn on paper.
static void punch_draw_cb(lv_event_t *e) {
    const PunchView *v = (const PunchView *)lv_event_get_user_data(e);
    lv_layer_t *layer = lv_event_get_layer(e);
    lv_area_t a;
    lv_obj_get_coords((lv_obj_t *)lv_event_get_target(e), &a);
    const int cx = (a.x1 + a.x2) / 2, cy = (a.y1 + a.y2) / 2;
    auto px = [&](float hundredths) { return (int)lroundf(hundredths * v->px / 100.0f); };
    const lv_color_t line = LV_COLOR_MAKE(0xC4, 0xCE, 0xD6), edge = LV_COLOR_MAKE(0x8A, 0x97, 0x9E);
    lv_draw_rect_dsc_t d;
    lv_draw_rect_dsc_init(&d);
    d.bg_opa = LV_OPA_COVER;
    auto bar = [&](int x1, int y1, int x2, int y2) {
        lv_area_t r = {x1, y1, x2, y2};
        d.radius = 0; d.border_width = 0; d.bg_color = line;
        lv_draw_rect(layer, &d, &r);
    };
    auto disc = [&](int x, int y, int r, lv_color_t fill, lv_color_t border, int bw) {
        lv_area_t c = {cx + x - r, cy + y - r, cx + x + r, cy + y + r};
        d.radius = LV_RADIUS_CIRCLE; d.bg_color = fill;
        d.border_width = bw; d.border_color = border; d.border_opa = LV_OPA_COVER;
        lv_draw_rect(layer, &d, &c);
    };
    // the paper's cross, to the edges; then the washer, its rim (kept clear) paler than where the dots go
    bar(a.x1, cy, a.x2, cy);
    bar(cx, a.y1, cx, a.y2);
    disc(0, 0, px(WASHER_R), LV_COLOR_MAKE(0xEC, 0xEF, 0xF1), edge, 1);
    disc(0, 0, px(WASHER_CLEAR), LV_COLOR_MAKE(0xD3, 0xDB, 0xE0), LV_COLOR_MAKE(0xB4, 0xBE, 0xC5), 1);
    disc(0, 0, px(WASHER_HOLE), lv_color_white(), edge, 1);
    bar(cx - px(WASHER_HOLE) + 1, cy, cx + px(WASHER_HOLE) - 1, cy);
    bar(cx, cy - px(WASHER_HOLE) + 1, cx, cy + px(WASHER_HOLE) - 1);
    WasherDot dots[WASHER_FRONT_MAX];
    int n = v->number ? washer_front(v->number, dots) : v->back ? washer_back(v->back, dots) : 0;
    if (!n && v->mark) n = washer_front(1, dots) ? 1 : 0;   // the 12 o'clock dot alone
    const int r = LV_MAX(1, (int)(62 * v->px / 100.0f));
    for (int i = 0; i < n; i++)
        disc(px(dots[i].x), px(dots[i].y), r, i == 0 && !v->back ? ACCENT : TEXT, TEXT, 0);
    secure_zero(dots, sizeof(dots));
    if (v->arrow) {   // clockwise, outside the first quarter
        lv_draw_arc_dsc_t arc;
        lv_draw_arc_dsc_init(&arc);
        arc.color = ACCENT; arc.width = 2; arc.center.x = cx; arc.center.y = cy;
        arc.radius = px(WASHER_R) + 7; arc.start_angle = 288; arc.end_angle = 340;
        lv_draw_arc(layer, &arc);
        lv_draw_line_dsc_t ld;
        lv_draw_line_dsc_init(&ld);
        ld.color = ACCENT; ld.width = 2;
        const int ex = cx + (int)lroundf((arc.radius - 1) * 0.94f), ey = cy - (int)lroundf((arc.radius - 1) * 0.342f);
        ld.p1.x = ex; ld.p1.y = ey; ld.p2.x = ex - 7; ld.p2.y = ey - 2; lv_draw_line(layer, &ld);
        ld.p2.x = ex + 2; ld.p2.y = ey - 7; lv_draw_line(layer, &ld);
    }
}

// A white band across the screen with the washer in its middle; punch_view says what is on it.
static lv_obj_t *punch_band(lv_obj_t *scr, int y, int h, float px) {
    punch_view.px = px;
    lv_obj_t *b = lv_obj_create(scr);
    lv_obj_remove_style_all(b);
    lv_obj_set_size(b, W, h);
    lv_obj_set_pos(b, 0, y);
    lv_obj_set_style_bg_color(b, lv_color_white(), 0);
    lv_obj_set_style_bg_opa(b, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(b, BORDER, 0);
    lv_obj_set_style_border_width(b, 1, 0);
    lv_obj_set_style_border_side(b, (lv_border_side_t)(LV_BORDER_SIDE_TOP | LV_BORDER_SIDE_BOTTOM), 0);
    lv_obj_remove_flag(b, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_event_cb(b, punch_draw_cb, LV_EVENT_DRAW_MAIN, &punch_view);
    if (punch_view.mark) {
        lv_obj_t *f = text(b, "first", &inter_13, ACCENT, LV_TEXT_ALIGN_LEFT);
        lv_obj_align(f, LV_ALIGN_CENTER, 24, -(int)lroundf(WASHER_R * px / 100.0f) + 4);
    }
    return b;
}

// The number's digits, each in the corner of its quarter (clockwise from the top right). `buf`: four strings that outlive the screen.
static void punch_corners(lv_obj_t *band, int number, char buf[][12], const lv_font_t *f) {
    const int digits[4] = {number / 1000, number / 100 % 10, number / 10 % 10, number % 10};
    const lv_align_t where[4] = {LV_ALIGN_TOP_RIGHT, LV_ALIGN_BOTTOM_RIGHT, LV_ALIGN_BOTTOM_LEFT, LV_ALIGN_TOP_LEFT};
    for (int q = 0; q < 4; q++) {
        snprintf(buf[q], 12, "%d", digits[q]);
        lv_obj_t *t = text(band, "", f, TEXT, LV_TEXT_ALIGN_CENTER);
        lv_label_set_text_static(t, buf[q]);
        lv_obj_align(t, where[q], q < 2 ? -12 : 12, q == 0 || q == 3 ? 4 : -4);
    }
}

// "crew -> 0 4 1 1": the word, then its number with a box per digit. `word` and `buf` (four strings) outlive the screen.
static lv_obj_t *punch_chain(lv_obj_t *scr, const char *word, int number, char buf[][12]) {
    lv_obj_t *row = lv_obj_create(scr);
    lv_obj_remove_style_all(row);
    lv_obj_set_size(row, LV_SIZE_CONTENT, 28);
    lv_obj_set_flex_flow(row, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(row, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_column(row, 4, 0);
    lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_t *w = text(row, "", &inter_15, TEXT_2, LV_TEXT_ALIGN_LEFT);
    lv_label_set_text_static(w, word);
    lv_obj_set_style_pad_hor(text(row, ICON_ARROW_RIGHT, &inter_15, TEXT_3), 4, 0);
    const int digits[4] = {number / 1000, number / 100 % 10, number / 10 % 10, number % 10};
    for (int q = 0; q < 4; q++) {
        lv_obj_t *box = lv_obj_create(row);
        lv_obj_remove_style_all(box);
        lv_obj_set_size(box, 22, 26);
        lv_obj_set_style_radius(box, 6, 0);
        lv_obj_set_style_bg_color(box, SURFACE_2, 0);
        lv_obj_set_style_bg_opa(box, LV_OPA_COVER, 0);
        snprintf(buf[q], 12, "%d", digits[q]);
        lv_obj_t *t = text(box, "", &mono_16, TEXT);
        lv_label_set_text_static(t, buf[q]);
        lv_obj_center(t);
    }
    return row;
}

void ui_punch_next() {
    if (ui_current() == UI_BACKUP_PUNCH_INTRO) {
        if (punch_step < 4) { punch_step++; ui_goto(UI_BACKUP_PUNCH_INTRO); }
        else { punch_i = 0; punch_back = false; ui_goto(UI_BACKUP_PUNCH); }
    } else if (ui_current() == UI_BACKUP_PUNCH) {
        if (!punch_back) { punch_back = true; ui_goto(UI_BACKUP_PUNCH); }
        else if (punch_i + 1 < new_words) { punch_i++; punch_back = false; ui_goto(UI_BACKUP_PUNCH); }
        else ui_goto(UI_WALLET_OPTIONS);
    }
}
void ui_punch_prev() {
    if (ui_current() == UI_BACKUP_PUNCH_INTRO) {
        if (punch_step > 0) { punch_step--; ui_goto(UI_BACKUP_PUNCH_INTRO); }
        else ui_goto(UI_BACKUP_OPTIONS);
    } else if (ui_current() == UI_BACKUP_PUNCH) {
        if (punch_back) { punch_back = false; ui_goto(UI_BACKUP_PUNCH); }
        else if (punch_i > 0) { punch_i--; punch_back = true; ui_goto(UI_BACKUP_PUNCH); }
        else { punch_step = 4; ui_goto(UI_BACKUP_PUNCH_INTRO); }
    }
}
static void punch_next_cb(lv_event_t *) { ui_punch_next(); }
static void punch_prev_cb(lv_event_t *) { ui_punch_prev(); }
// Back on a washer leaves for the Back up menu (the arrow at the bottom is one
// side back): past the first side it asks, since Hole punch begins at washer 1.
static void punch_leave() { ui_goto(UI_BACKUP_OPTIONS); }
static void punch_back_cb(lv_event_t *) {
    if (punch_i || punch_back) ask("Stop punching?", "Hole punch starts at washer 1 again.", "Stop", punch_leave);
    else punch_leave();
}

// Before the first washer, once: what it takes, where a word's number comes from, how it becomes dots, the
// 12 o'clock dot (first, and alone at the edge), and the back. The example is
// the list's last word, never the seed's.
static void build_punch_intro() {
    static char ex[4][12], corner[4][12];
    lv_obj_t *scr = screen();
    punch_view = {};
    if (punch_step == 0) {
        topbar(scr, "You need", punch_prev_cb);
        static char washers[24];
        snprintf(washers, sizeof(washers), "%d steel washers", new_words);
        struct Row { const char *title, *sub; };
        const Row rows[] = {
            {washers, "Stainless, M8 or larger"},
            {"A center punch", "Automatic: press until it clicks"},
            {"Paper and a pen", "For a cross to work on"},
        };
        const int RH = 56;
        lv_obj_t *c = card(scr, CW, 3 * RH + 2);
        lv_obj_set_style_pad_all(c, 0, 0);
        lv_obj_remove_flag(c, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_align(c, LV_ALIGN_TOP_MID, 0, BAR + 8);
        for (int i = 0; i < 3; i++) {
            if (i) divider(c, i * (RH + 1) - 1);
            lv_obj_set_pos(text(c, rows[i].title, &inter_17_semi, TEXT, LV_TEXT_ALIGN_LEFT), CARD_PX, i * (RH + 1) + 9);
            lv_obj_set_pos(text(c, rows[i].sub, &inter_13, TEXT_3, LV_TEXT_ALIGN_LEFT), CARD_PX, i * (RH + 1) + 31);
        }
    } else if (punch_step == 1) {
        topbar(scr, "Word numbers", punch_prev_cb);
        lv_obj_align(para(scr, "Every seed word has a number: its place in the BIP-39 word list.", &inter_13, TEXT_2),
                     LV_ALIGN_TOP_MID, 0, BAR + 4);
        struct Row { const char *number, *word; };
        const Row rows[] = {{"0001", "abandon"}, {"0002", "ability"}, {"0003", "able"}, {"...", ""}, {"2048", "zoo"}};
        const int RH = 28;
        lv_obj_t *c = card(scr, CW, 5 * RH + 12);
        lv_obj_set_style_pad_all(c, 0, 0);
        lv_obj_remove_flag(c, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_align(c, LV_ALIGN_TOP_MID, 0, BAR + 46);
        for (int i = 0; i < 5; i++) {
            lv_obj_set_pos(text(c, rows[i].number, &mono_16, TEXT, LV_TEXT_ALIGN_LEFT), CARD_PX, 6 + i * RH + 4);
            lv_obj_set_pos(text(c, rows[i].word, &inter_15, TEXT_2, LV_TEXT_ALIGN_LEFT), CARD_PX + 64, 6 + i * RH + 4);
        }
    } else if (punch_step == 2) {
        topbar(scr, "How it works", punch_prev_cb);
        lv_obj_align(punch_chain(scr, "zoo", 2048, ex), LV_ALIGN_TOP_MID, 0, BAR + 2);
        punch_view.number = 2048; punch_view.mark = true; punch_view.arrow = true;
        lv_obj_t *b = punch_band(scr, BAR + 34, 150, 5.4f);
        lv_obj_delete(lv_obj_get_child(b, 0));       // "first" is the next page's; the arrow goes there
        punch_corners(b, 2048, corner, &mono_22);
        lv_obj_align(text(scr, "Its number, one digit per quarter", &inter_13, TEXT_2), LV_ALIGN_TOP_MID, 0, BAR + 188);
    } else if (punch_step == 3) {
        topbar(scr, "Start at the top", punch_prev_cb);
        punch_view.mark = true;
        punch_band(scr, BAR + 4, 144, 5.2f);
        lv_obj_align(para(scr, "Punch the top dot first. It marks the front and 12 o'clock.\nNo other dot near the edge.",
                          &inter_13, TEXT_2), LV_ALIGN_TOP_MID, 0, BAR + 153);
    } else {
        topbar(scr, "The back", punch_prev_cb);
        punch_view.back = 3;
        punch_band(scr, BAR + 4, 112, 4.1f);
        lv_obj_align(para(scr, "Turn the washer over and punch which word it is: one dot for the first, as many as "
                               "there are words for the last.", &inter_13, TEXT_2), LV_ALIGN_TOP_MID, 0, BAR + 124);
    }
    place_bottom(btn_primary(scr, punch_step == 4 ? "Start" : "Next", punch_next_cb));
    show(scr);
}

// One side of one washer. Front: the word, its number digit by digit, and the
// dots, each quarter's digit in its corner. Back: the word's place as dots.
static void build_punch() {
    lv_obj_t *scr = screen();
    char title[32];
    snprintf(title, sizeof(title), "Washer %d of %d", punch_i + 1, new_words);
    topbar(scr, title, punch_back_cb);
    uint16_t idx[24];
    seed_word_indexes(pending, idx);
    const int number = idx[punch_i] + 1;
    punch_view = {};
    if (!punch_back) {
        snprintf(txt_tail, sizeof(txt_tail), "%d. %s", punch_i + 1, seed_word(idx[punch_i]));
        lv_obj_align(punch_chain(scr, txt_tail, number, txt_words), LV_ALIGN_TOP_MID, 0, BAR + 2);
        punch_view.number = number; punch_view.mark = true;
        punch_corners(punch_band(scr, BAR + 34, 166, 6.1f), number, txt_words + 4, &mono_22);
    } else {
        snprintf(txt_tail, sizeof(txt_tail), "Back: word %d, %d %s", punch_i + 1, punch_i + 1, punch_i ? "dots" : "dot");
        lv_obj_t *t = text(scr, "", &inter_15, TEXT_2);
        lv_label_set_text_static(t, txt_tail);
        lv_obj_align(t, LV_ALIGN_TOP_MID, 0, BAR + 7);
        punch_view.back = punch_i + 1;
        punch_band(scr, BAR + 34, 166, 6.1f);
    }
    secure_zero(idx, sizeof(idx));
    bool last = punch_back && punch_i + 1 == new_words;
    lv_obj_t *prev = btn_ghost(scr, ICON_LEFT, punch_prev_cb, nullptr, TEXT);
    bottom_pair(prev, btn_primary(scr, last ? "Done" : punch_back ? "Next washer" : "Back side", punch_next_cb));
    lv_obj_set_width(prev, 48);
    lv_obj_set_width(lv_obj_get_child(scr, -1), CW - 48 - 8);
    show(scr);
}

// "Use it" on Child (or on its Seed ready after Words): the child replaces the
// loaded seed, like Forget seed and then loading the child by hand. The seed,
// its passphrase and its multisig wallet are gone until the seed is loaded again.
// A new seed's Seed ready loads it the same way (nothing is loaded then), once
// "Use now" there has asked: that seed's backup hasn't been tested.
static void seed_load() {
    bool child = child_seed;
    loading_show();
    psbt_clear();
    multisig_clear();
    ms_confirmed = false;
    bool ok = wallet_load(pending);
    if (ok && child) {
        snprintf(loaded_child, sizeof(loaded_child), "%s", child_num);
        wallet_fingerprint(loaded_child_fp);
    }
    new_seed_wipe();
    ui_goto(ok ? UI_WALLET : UI_HOME);
}
void ui_seed_use() {
    if (ui_current() != UI_SEED_READY && (ui_current() != UI_CHILD_READY || !child_seed)) return;
    if (child_seed) seed_load();
    else ask("Use without testing?", "If your backup has a mistake, you could lose your funds.", "Use now", seed_load, true);
}
static void seed_use_cb(lv_event_t *) { ui_seed_use(); }

static void go_cb_child_index(lv_event_t *) { ui_goto(UI_CHILD_INDEX); }

// ---------------------------------------------------------------- seed ready
// The end of New seed. Test backup wipes the seed and types it in again from
// the backup, which tests what was written down, so it asks whether all of it
// was written; Use now loads it untested, so it asks too. The fingerprint (PBKDF2) is worked out before the screen
// is built, so "Seed ready" never shows without it.
static void build_seed_ready() {
    char fp[9], spaced[12];
    seed_fingerprint_hex(pending, fp);
    snprintf(spaced, sizeof(spaced), "%.4s %.4s", fp, fp + 4);
    lv_obj_t *scr = screen();
    lv_obj_align(icon_badge(scr, ICON_CHECK, GREEN, GREEN_DIM, 52), LV_ALIGN_TOP_MID, 0, 28);
    char title[32];
    if (child_seed) snprintf(title, sizeof(title), "Child #%s ready", child_num);
    else snprintf(title, sizeof(title), "Seed ready");
    lv_obj_align(text(scr, title, &rethink_24, TEXT), LV_ALIGN_TOP_MID, 0, 92);
    lv_obj_align(fingerprint_pill(scr, spaced), LV_ALIGN_TOP_MID, 0, 136);
    char note[128];
    if (child_seed) snprintf(note, sizeof(note), wallet_has_passphrase() ? "Note #%s and this fingerprint with your main seed's backup. It needs your passphrase too."
                                                                         : "Note #%s and this fingerprint with your main seed's backup.", child_num);
    else snprintf(note, sizeof(note), "Write this fingerprint on your backup. Other backup options are available after loading.");
    lv_obj_align(para(scr, note, &inter_13, TEXT_3), LV_ALIGN_TOP_MID, 0, 180);
    if (child_seed) bottom_pair(btn_ghost(scr, "Done", to_home_cb, nullptr, TEXT), btn_primary(scr, "Use it", seed_use_cb));
    else {
        // "Use now" needs a little more than the usual narrow left button.
        lv_obj_t *use = btn_ghost(scr, "Use now", seed_use_cb, nullptr, TEXT), *test = btn_primary(scr, "Test backup", retype_cb);
        bottom_pair(use, test);
        lv_obj_set_width(use, 84);
        lv_obj_set_width(test, CW - 84 - 8);
    }
    show(scr);
}

// Export on Child #n: a list of where the child goes. Words first, as every
// wallet takes them: the New seed flow. A wallet on a phone scans a
// Standard SeedQR (BlueWallet skips Compact), a signing device such as
// SeedSigner or Jade a Compact one. Each goes through the warning first.
void ui_child_export(ChildExport how) {
    if (ui_current() != UI_CHILD_EXPORT || !child_seed) return;
    child_out = how != CHILD_WORDS;
    child_compact = how == CHILD_DEVICE;
    ui_goto(UI_BACKUP_WARNING);
}
static void to_child_ready_cb(lv_event_t *) { ui_goto(UI_CHILD_READY); }
static void to_child_export_cb(lv_event_t *) { ui_goto(UI_CHILD_EXPORT); }
static void child_export_cb(lv_event_t *e) { ui_child_export((ChildExport)(intptr_t)lv_event_get_user_data(e)); }

static void build_child_export() {
    lv_obj_t *scr = screen();
    char title[32];
    snprintf(title, sizeof(title), "Export child #%s", child_num);
    if (lv_text_get_width(title, strlen(title), &inter_17_semi, 0) > W - 2 * 52) snprintf(title, sizeof(title), "Export child");
    topbar(scr, title, to_child_ready_cb);
    const int RH = 60;
    struct Row { const char *icon, *title, *sub; ChildExport how; };
    const Row rows[] = {
        {ICON_KEY, "Words", "Write them down", CHILD_WORDS},   // first: every wallet takes them
        {ICON_WALLET, "Phone wallet", "Standard SeedQR", CHILD_PHONE},
        {ICON_SIGN, "Signing device", "Compact SeedQR", CHILD_DEVICE},
    };
    lv_obj_t *c = card(scr, CW, 3 * RH + 2 + 2);
    lv_obj_set_style_pad_all(c, 0, 0);
    lv_obj_set_style_clip_corner(c, true, 0);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, BAR + 2);
    for (int i = 0; i < 3; i++) {
        if (i) divider(c, i * (RH + 1) - 1);
        lv_obj_t *r = list_row(c, rows[i].icon, rows[i].title, rows[i].sub, child_export_cb, (void *)(intptr_t)rows[i].how);
        lv_obj_set_height(r, RH);
        lv_obj_align(r, LV_ALIGN_TOP_MID, 0, i * (RH + 1));
    }
    show(scr);
}

// The child as the QR its row asked for, titled with the row's name.
static void build_child_qr() {
    lv_obj_t *scr = screen();
    topbar(scr, child_compact ? "Signing device" : "Phone wallet", to_child_export_cb);
    if (!backup_make_qr(!child_compact)) {
        lv_obj_align(para(scr, "The QR code couldn't be made. Export the words instead."), LV_ALIGN_TOP_MID, 0, BAR + 60);
    } else {
        const int cell = 180 / qr_n;
        whole_view = {0, 0, qr_n, qr_n, cell, false, 0, 0, qr_n, qr_n, false};
        lv_obj_t *c = white_card(scr, qr_n * cell + 17, qr_n * cell + 17);
        lv_obj_align(c, LV_ALIGN_TOP_MID, 0, BAR + 2);
        lv_obj_center(grid(c, &whole_view));
    }
    place_bottom(btn_primary(scr, "Done", to_home_cb));
    show(scr);
}

// Child #n, right after the keypad: its fingerprint, then Use it to sign with
// it here, or Export to hand it to another wallet (as a QR, or its words).
// Signing here needs no words: the seed and the number make the child again.
// Like Seed ready, the fingerprint is worked out before the screen is built.
static void build_child_ready() {
    char fp[9], spaced[12];
    seed_fingerprint_hex(pending, fp);
    snprintf(spaced, sizeof(spaced), "%.4s %.4s", fp, fp + 4);
    lv_obj_t *scr = screen();
    char title[24];
    snprintf(title, sizeof(title), "Child #%s", child_num);
    topbar(scr, title, go_cb_child_index);
    lv_obj_align(fingerprint_pill(scr, spaced), LV_ALIGN_TOP_MID, 0, BAR + 28);
    char note[96];
    snprintf(note, sizeof(note), wallet_has_passphrase() ? "Your seed, passphrase and #%s make this child again. No words to write down."
                                                         : "Your seed and #%s make this child again. No words to write down.", child_num);
    lv_obj_t *made = para(scr, note, &inter_13, TEXT_2);   // three lines with a passphrase: the next one follows it
    lv_obj_align(made, LV_ALIGN_TOP_MID, 0, BAR + 84);
    lv_obj_update_layout(made);
    lv_obj_align_to(para(scr, "Use it replaces your seed. To go back, load your seed again.", &inter_13, TEXT_3),
                    made, LV_ALIGN_OUT_BOTTOM_MID, 0, 18);
    bottom_pair(btn_ghost(scr, "Export", go_cb, GO(UI_CHILD_EXPORT), TEXT), btn_primary(scr, "Use it", seed_use_cb));
    show(scr);
}

static void handle_confirm_payload(QrPayload &p) {
    SeedEntropy e;
    SeedQrResult r = seedqr_decode(p.data, p.len, p.mode == QR_MODE_BYTE, &e);
    memset(&p, 0, sizeof(p));
    bool same = r == SEEDQR_OK && e.len == pending.len && memcmp(e.bytes, pending.bytes, e.len) == 0;
    seedqr_wipe(&e);
    if (same) {
        scan_stop();
        new_seed_wipe();
        fresh_backup = true;
        ui_goto(UI_WALLET);
        return;
    }
    if (r == SEEDQR_OK) scan_status("Wrong seed", "This card has another seed", RED);
    else if (r == SEEDQR_BAD_CHECKSUM || r == SEEDQR_BAD_WORD_INDEX) scan_status("Damaged QR", "Check the squares again", RED);
    else scan_status("No seed found", "Some squares look off", AMBER);
}

// ---------------------------------------------------------------- BIP-85 child seed
// A child of the loaded seed (bip85.h), handed out like a new seed: the same
// warning, words and Seed ready. Same seed and number, same child.
// Always 12 words, like New seed.
static void child_start_cb(lv_event_t *) {
    strcpy(child_num, "0");
    child_failed = false;
    ui_goto(UI_CHILD_INDEX);
}

static lv_obj_t *child_num_lbl;

void ui_child_digit(int k) {
    size_t n = strlen(child_num);
    if (k < 0) {                                     // Del
        if (n > 1) child_num[n - 1] = 0;
        else strcpy(child_num, "0");
    } else {
        char next[12];
        snprintf(next, sizeof(next), "%s%c", strcmp(child_num, "0") ? child_num : "", char('0' + k));
        // Hardened index: a digit that would pass 2147483647 is ignored.
        if (strlen(next) <= 10 && strtoull(next, nullptr, 10) <= BIP85_MAX_INDEX) strcpy(child_num, next);
    }
    if (ui_current() != UI_CHILD_INDEX) return;
    if (child_failed) { child_failed = false; ui_goto(UI_CHILD_INDEX); }   // drop the failure note
    else lv_label_set_text(child_num_lbl, child_num);
}
const char *ui_child_number() { return child_num; }
static void digit_cb(lv_event_t *e) { ui_child_digit((int)(intptr_t)lv_event_get_user_data(e)); }

static void digit_key(lv_obj_t *scr, int x, int y, int w, int h, const char *s, int k) {
    lv_obj_center(text(key_button(scr, x, y, w, h, digit_cb, k), s, k < 0 ? &inter_15 : &mono_22, TEXT));
}

static void child_continue_cb(lv_event_t *) { ui_child_seed((uint32_t)strtoul(child_num, nullptr, 10)); }

static void build_child_index() {
    lv_obj_t *scr = screen();
    topbar(scr, "Child number", to_menu_cb);
    // The number and what it does (or why it failed), then a phone-style keypad
    // whose last key is OK, so no separate button has to squeeze in below.
    child_num_lbl = text(scr, child_num, &mono_26, TEXT);
    lv_obj_align(child_num_lbl, LV_ALIGN_TOP_MID, 0, BAR + 4);
    lv_obj_align(text(scr, child_failed ? "Couldn't make it. Try again." : "Each number, another seed",
                      &inter_13, child_failed ? RED : TEXT_3),
                 LV_ALIGN_TOP_MID, 0, BAR + 40);
    const int GAP = 8, KW = (CW - 2 * GAP) / 3, KH = 40, Y0 = H - M - 4 * KH - 3 * GAP;
    for (int i = 0; i < 9; i++) {
        char d[2] = {char('1' + i), 0};
        digit_key(scr, M + (i % 3) * (KW + GAP), Y0 + (i / 3) * (KH + GAP), KW, KH, d, i + 1);
    }
    const int Y3 = Y0 + 3 * (KH + GAP);
    digit_key(scr, M, Y3, KW, KH, "Del", -1);
    digit_key(scr, M + KW + GAP, Y3, KW, KH, "0", 0);
    lv_obj_t *ok = key_button(scr, M + 2 * (KW + GAP), Y3, KW, KH, child_continue_cb, 0);
    lv_obj_set_style_bg_color(ok, TEXT, 0);
    lv_obj_set_style_border_width(ok, 0, 0);
    lv_obj_set_style_bg_color(ok, TEXT_2, LV_STATE_PRESSED);
    lv_obj_center(text(ok, "OK", &inter_17_semi, BG));
    show(scr);
}

void ui_child_seed(uint32_t index) {
    new_seed_wipe();
    new_words = 12;
    if (!wallet_has_seed() || !bip85_bip39_entropy(*wallet_root(), new_words, index, &pending)) {
        seedqr_wipe(&pending);
        child_failed = true;
        ui_goto(UI_CHILD_INDEX);
        return;
    }
    snprintf(child_num, sizeof(child_num), "%u", unsigned(index));
    child_seed = true;
    backup_cancel = UI_CHILD_INDEX;
    ui_goto(UI_CHILD_READY);
}

// ---------------------------------------------------------------- transaction
static void discard_psbt_cb(lv_event_t *) {
    psbt_clear();
    ui_goto(UI_WALLET);
}

static void scan_descriptor_cb(lv_event_t *) {
    psbt_clear();
    ui_goto(UI_SCAN);
}

static void build_psbt_error() {
    lv_obj_t *scr = screen();
    bool sus = review.error == PSBT_SUSPICIOUS, desc = review.error == PSBT_NEEDS_DESCRIPTOR;
    lv_obj_align(icon_badge(scr, ICON_WARNING, sus ? RED : AMBER, sus ? RED_DIM : AMBER_DIM, 64), LV_ALIGN_TOP_MID, 0, 44);
    lv_obj_align(text(scr, sus ? "Don't sign this" : desc ? "Scan the wallet" : "Can't sign this", &rethink_24, TEXT),
                 LV_ALIGN_TOP_MID, 0, 126);
    lv_obj_align(para(scr, psbt_error_text(review.error)), LV_ALIGN_TOP_MID, 0, 162);
    // The Sign scanner takes the descriptor too.
    if (desc) bottom_pair(btn_ghost(scr, "Back", discard_psbt_cb, nullptr, TEXT), btn_primary(scr, "Scan it", scan_descriptor_cb));
    else place_bottom(btn_primary(scr, "Back to wallet", discard_psbt_cb));
    show(scr);
}

static int recipient_count() {
    int n = 0;
    for (int i = 0; i < review.n_outputs; i++)
        if (!review.outputs[i].is_change && !review.outputs[i].is_self) n++;
    return n;
}

static lv_color_t fee_color(lv_color_t normal) {
    return review.fee_level == FEE_VERY_HIGH ? RED : review.fee_level == FEE_HIGH ? AMBER : normal;
}

// What tripped the fee level: its share of the amount if that did, else the rate.
static void fee_warning(char *out, size_t cap, uint64_t send) {
    const char *pre = review.fee_level == FEE_VERY_HIGH ? ICON_WARNING "  Fee is" : "High fee:";
    uint64_t share = review.fee_level == FEE_VERY_HIGH ? 2 : 10;
    if (!send) snprintf(out, cap, "%s more than the amount", pre);
    else if (review.fee * share >= send)
        snprintf(out, cap, "%s %llu%% of the amount", pre, (unsigned long long)(review.fee * 100 / send));
    else {
        char rate[24];
        fmt_btc(review.fee_rate, rate, sizeof(rate));
        snprintf(out, cap, "%s %s/vB", review.fee_level == FEE_VERY_HIGH ? ICON_WARNING "  Fee rate is" : "High fee rate:", rate);
    }
}

static void build_psbt_overview() {
    lv_obj_t *scr = screen();
    const bool uni = review.has_unified;
    if (review.ms_m) {   // from the multisig wallet: "2 OF 3"
        char ms[16];
        snprintf(ms, sizeof(ms), "%d OF %d", review.ms_m, review.ms_n);
        topbar(scr, "Review", discard_psbt_cb, ms, ACCENT, ACCENT_DIM);
    } else if (uni) {
        topbar(scr, "Review", discard_psbt_cb, "UNIFIED|ALL", ACCENT, ACCENT_DIM);
    } else {
        topbar(scr, "Review", discard_psbt_cb);
    }

    bool self_only = review.spend == 0;
    uint64_t headline = self_only ? review.self : review.spend;
    char cap[48];
    snprintf(cap, sizeof(cap), "%s%s", self_only ? "TO YOURSELF" : "YOU'RE SENDING", review.testnet ? "  \xC2\xB7  TESTNET" : "");
    lv_obj_t *cl = caption(scr, cap);
    if (review.testnet) lv_obj_set_style_text_color(cl, AMBER, 0);
    lv_obj_align(cl, LV_ALIGN_TOP_MID, 0, BAR + 12);
    lv_obj_align(amount(scr, headline, TEXT), LV_ALIGN_TOP_MID, 0, BAR + 32);

    int nrec = recipient_count();
    char rec[12], fee[40], chg[40];
    snprintf(rec, sizeof(rec), "%d", nrec);
    fmt_btc(review.fee, fee, sizeof(fee));
    fmt_btc(review.change, chg, sizeof(chg));
    // Amber if some of it is far down its list: its address screen says why.
    bool far_change = false;
    for (int i = 0; i < review.n_outputs; i++) far_change = far_change || (review.outputs[i].is_change && review.outputs[i].far);
    KvRow rows[4];
    int nrows = 0;
    rows[nrows++] = {nrec == 1 ? "Recipient" : "Recipients", rec, TEXT, false};
    if (uni) rows[nrows++] = {"Sighash", "UNIFIED|ALL", ACCENT, true};
    rows[nrows++] = {"Fee", fee, fee_color(TEXT), true};
    rows[nrows++] = {"Change", review.change ? chg : "None", review.change ? (far_change ? AMBER : GREEN) : TEXT_3, true};
    lv_obj_t *area = scroll_area(scr, BAR + 92);
    lv_obj_t *kvc = kv_card(area, rows, nrows);
    if (uni) {
        lv_obj_t *w = text(area,
                           "This transaction uses Unified SIGHASH (0x21) and is valid only on XBT (Bitcoin on Blake2b). Sign only if that is your intention.",
                           &inter_13, AMBER, LV_TEXT_ALIGN_LEFT);
        lv_label_set_long_mode(w, LV_LABEL_LONG_WRAP);
        lv_obj_set_width(w, CW);
        lv_obj_align_to(w, kvc, LV_ALIGN_OUT_BOTTOM_LEFT, 0, 10);
    }

    out_index = 0;
    place_bottom(btn_primary(scr, "Check addresses", go_cb, GO(UI_PSBT_OUTPUT)));
    show(scr);
}

// Address in groups of four, alternating brightness so it can be compared
// chunk by chunk against the wallet. Four groups per line. Returns the height.
static int address_chunks_at(lv_obj_t *parent, const char *a, int y) {
    lv_obj_t *box = lv_obj_create(parent);
    lv_obj_remove_style_all(box);
    lv_obj_set_size(box, lv_pct(100), LV_SIZE_CONTENT);
    lv_obj_set_flex_flow(box, LV_FLEX_FLOW_ROW_WRAP);
    lv_obj_set_style_pad_column(box, 6, 0);
    lv_obj_set_style_pad_row(box, 4, 0);
    lv_obj_align(box, LV_ALIGN_TOP_LEFT, 0, y);
    size_t n = strlen(a);
    for (size_t g = 0; g * 4 < n; g++) {
        char chunk[5];
        snprintf(chunk, sizeof(chunk), "%.4s", a + g * 4);
        text(box, chunk, &mono_16, (g % 2) ? TEXT_2 : TEXT, LV_TEXT_ALIGN_LEFT);
    }
    lv_obj_update_layout(box);
    return lv_obj_get_height(box);
}
static int address_chunks(lv_obj_t *parent, const char *a) { return address_chunks_at(parent, a, 20); }

void ui_next_output() {
    if (out_index + 1 < review.n_outputs) { out_index++; ui_goto(UI_PSBT_OUTPUT); }
    else ui_goto(UI_PSBT_SIGN);
}

static void next_output_cb(lv_event_t *) { ui_next_output(); }
static void prev_output_cb(lv_event_t *) {
    if (out_index > 0) { out_index--; ui_goto(UI_PSBT_OUTPUT); }
    else ui_goto(UI_PSBT_OVERVIEW);
}

static void build_psbt_output() {
    const PsbtOutput &o = review.outputs[out_index];
    lv_obj_t *scr = screen();
    char title[32];
    snprintf(title, sizeof(title), "Address %d of %d", out_index + 1, review.n_outputs);
    topbar(scr, title, prev_output_cb);

    bool ours = o.is_change || o.is_self;
    // Ours, but further down its list than a wallet app scans (psbt_review.h):
    // amber, with why and the path, and Cancel next to the way on.
    lv_color_t mine = o.far ? AMBER : GREEN, mine_dim = o.far ? AMBER_DIM : GREEN_DIM;
    const char *mark = o.far ? ICON_WARNING : ICON_CHECK;
    char label[40];
    snprintf(label, sizeof(label), "%s  %s", mark, o.is_change ? "YOUR CHANGE" : "YOUR ADDRESS");
    lv_obj_t *tag = ours ? chip(scr, label, mine, mine_dim) : chip(scr, "SENDING TO", TEXT_2, SURFACE_2);
    lv_obj_align(tag, LV_ALIGN_TOP_MID, 0, BAR + 8);
    lv_obj_align(amount(scr, o.amount, ours ? mine : TEXT), LV_ALIGN_TOP_MID, 0, BAR + 36);

    // The warning first, one short line so the address still shows without
    // scrolling. The path, which says how far down, follows the address.
    lv_obj_t *area = scroll_area(scr, BAR + 88);
    lv_obj_t *why = nullptr;
    if (o.far) {
        // plain text under the amber chip, its explanation: one warning, not two
        why = text(area, "Your wallet app may not find it", &inter_13, AMBER, LV_TEXT_ALIGN_CENTER);
        lv_obj_set_width(why, lv_pct(100));
        lv_obj_update_layout(why);
    }
    lv_obj_t *c = card(area, CW, 0);
    if (why) lv_obj_align(c, LV_ALIGN_TOP_LEFT, 0, lv_obj_get_height(why) + 8);
    // Ours: which of the wallet's two lists and where on it, as Verify address
    // says it, so it can't be read as the "Address 2 of 2" above.
    char cap[32] = "ADDRESS";
    if (ours) snprintf(cap, sizeof(cap), "%s ADDRESS #%u", o.is_change ? "CHANGE" : "RECEIVE", (unsigned)o.index);
    lv_obj_align(caption(c, cap), LV_ALIGN_TOP_LEFT, 0, 0);
    int h = 20 + address_chunks(c, o.address);
    if (o.far) {
        lv_obj_align(caption(c, "PATH"), LV_ALIGN_TOP_LEFT, 0, h + 10);
        lv_obj_t *path = para(c, o.path, &mono_16, TEXT);
        lv_obj_set_width(path, lv_pct(100));
        lv_obj_set_style_text_align(path, LV_TEXT_ALIGN_LEFT, 0);
        lv_obj_align(path, LV_ALIGN_TOP_LEFT, 0, h + 30);
        lv_obj_update_layout(path);
        h += 30 + lv_obj_get_height(path);
    }
    lv_obj_set_height(c, h + 2 * CARD_PY);

    bool last = out_index + 1 >= review.n_outputs;
    if (o.far) bottom_pair(btn_ghost(scr, "Cancel", discard_psbt_cb, nullptr, TEXT), btn_primary(scr, "Continue", next_output_cb));
    else place_bottom(btn_primary(scr, last ? "Continue" : "Next address", next_output_cb));
    show(scr);
}

// ---------------------------------------------------------------- sign
// The signed PSBT lives in the UR decoder's message: the decoder is done with
// it once a transaction is loaded (psbt_complete resets it), and is reset
// again only by the next scan, after Done has wiped the signed PSBT.
static uint8_t (&signed_buf)[sizeof(ur_dec.message)] = ur_dec.message;
static size_t signed_len;
static uint32_t signed_checksum;   // the UR message's, worked out once per signed PSBT
static lv_obj_t *swipe_hint;

bool ui_swipe_sign() {
    int n = psbt_sign();
    if (n <= 0) { review.error = n < 0 ? PSBT_TOO_BIG : PSBT_PARSE_FAILED; ui_goto(UI_PSBT_ERROR); return false; }
    signed_len = psbt_serialize(signed_buf, sizeof(signed_buf));
    psbt_clear();
    if (!signed_len) { review.error = PSBT_TOO_BIG; ui_goto(UI_PSBT_ERROR); return false; }
    ui_goto(UI_PSBT_SIGNED);
    return true;
}

static void swipe_cb(lv_event_t *e) {
    lv_obj_t *s = (lv_obj_t *)lv_event_get_target(e);
    int v = lv_slider_get_value(s);
    if (lv_event_get_code(e) == LV_EVENT_VALUE_CHANGED) {
        int opa = 255 - v * 255 / 50;
        lv_obj_set_style_text_opa(swipe_hint, opa < 0 ? 0 : opa, 0);
        return;
    }
    if (v >= 96) ui_swipe_sign();
    else {
        lv_slider_set_value(s, 0, LV_ANIM_ON);   // not far enough: snap back
        lv_obj_set_style_text_opa(swipe_hint, LV_OPA_COVER, 0);
    }
}

// LVGL starts the fill inside the track's padding, which is there to keep the
// knob in; drawn as is, its round ends sit 28 px in from the track's and at
// the knob's centre. Widen it by the padding: track's edge to round the knob.
static void swipe_draw_cb(lv_event_t *e) {
    lv_draw_task_t *t = lv_event_get_draw_task(e);
    if (!t) return;                               // an empty fill: the bar still sends the event
    lv_draw_dsc_base_t *base = (lv_draw_dsc_base_t *)lv_draw_task_get_draw_dsc(t);
    if (base->part != LV_PART_INDICATOR || lv_draw_task_get_type(t) != LV_DRAW_TASK_TYPE_FILL) return;
    lv_draw_fill_dsc_t *f = lv_draw_task_get_fill_dsc(t);
    lv_area_t a;
    lv_draw_task_get_area(t, &a);                 // from inside the padding to the knob's centre
    lv_obj_t *sl = lv_event_get_target_obj(e);
    a.x1 -= lv_obj_get_style_pad_left(sl, LV_PART_MAIN);
    a.x2 += lv_obj_get_style_pad_right(sl, LV_PART_MAIN);
    lv_draw_rect_dsc_t r;
    lv_draw_rect_dsc_init(&r);
    r.bg_color = f->color;
    r.radius = f->radius;
    f->opa = LV_OPA_TRANSP;
    lv_draw_rect(base->layer, &r, &a);
}

static void back_to_outputs_cb(lv_event_t *) {
    out_index = review.n_outputs - 1;
    ui_goto(UI_PSBT_OUTPUT);
}

static void build_psbt_sign() {
    lv_obj_t *scr = screen();
    topbar(scr, "Confirm", back_to_outputs_cb);
    int top = BAR + 8;
    if (review.testnet) {
        lv_obj_align(chip(scr, "TESTNET", AMBER, AMBER_DIM), LV_ALIGN_TOP_MID, 0, BAR);
        top = BAR + 34;
    }

    uint64_t send = review.spend ? review.spend : review.self;
    char vals[3][40];
    fmt_btc(send, vals[0], sizeof(vals[0]));
    fmt_btc(review.fee, vals[1], sizeof(vals[1]));
    fmt_btc(send + review.fee, vals[2], sizeof(vals[2]));
    const KvRow rows[] = {
        {review.spend ? "Send" : "Move", vals[0], TEXT, false},
        {"Fee", vals[1], fee_color(TEXT_2), false},
        {"Total", vals[2], review.fee_level == FEE_VERY_HIGH ? RED : ACCENT, true},
    };
    lv_obj_t *c = kv_card(scr, rows, 3, &mono_16);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, top);
    bool very_high = review.fee_level == FEE_VERY_HIGH;
    if (very_high) {
        lv_obj_set_style_border_color(c, RED, 0);
        lv_obj_set_style_border_width(c, 2, 0);
    }
    lv_obj_t *sl = lv_slider_create(scr);
    lv_obj_remove_style_all(sl);
    lv_obj_set_size(sl, CW, 56);
    lv_slider_set_range(sl, 0, 100);
    lv_obj_set_style_bg_color(sl, SURFACE_2, LV_PART_MAIN);
    lv_obj_set_style_bg_opa(sl, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_radius(sl, 28, LV_PART_MAIN);
    lv_obj_set_style_pad_hor(sl, 28, LV_PART_MAIN);          // knob stays inside the track
    lv_obj_set_style_bg_color(sl, very_high ? RED_DIM : ACCENT_DIM, LV_PART_INDICATOR);
    lv_obj_set_style_bg_opa(sl, LV_OPA_COVER, LV_PART_INDICATOR);
    lv_obj_set_style_radius(sl, 28, LV_PART_INDICATOR);
    lv_obj_set_style_bg_color(sl, very_high ? RED : ACCENT, LV_PART_KNOB);
    lv_obj_set_style_bg_opa(sl, LV_OPA_COVER, LV_PART_KNOB);
    lv_obj_set_style_radius(sl, LV_RADIUS_CIRCLE, LV_PART_KNOB);
    lv_obj_set_style_pad_all(sl, -4, LV_PART_KNOB);
    lv_obj_set_style_bg_image_src(sl, ICON_ARROW_RIGHT, LV_PART_KNOB);
    lv_obj_set_style_text_font(sl, &inter_17_semi, LV_PART_KNOB);
    lv_obj_set_style_text_color(sl, lv_color_white(), LV_PART_KNOB);
    lv_obj_add_event_cb(sl, swipe_cb, LV_EVENT_RELEASED, nullptr);
    lv_obj_add_event_cb(sl, swipe_cb, LV_EVENT_VALUE_CHANGED, nullptr);
    // Only a drag that starts on the knob: elsewhere the knob would jump to the
    // finger, and a second tap on the last address's Continue would sign.
    lv_obj_add_flag(sl, LV_OBJ_FLAG_ADV_HITTEST);
    lv_obj_set_ext_click_area(sl, 8);
    lv_obj_add_flag(sl, LV_OBJ_FLAG_SEND_DRAW_TASK_EVENTS);
    lv_obj_add_event_cb(sl, swipe_draw_cb, LV_EVENT_DRAW_TASK_ADDED, nullptr);
    lv_obj_align(sl, LV_ALIGN_BOTTOM_MID, 0, -(M + 26));
    swipe_hint = text(sl, "Slide to sign", &inter_15, TEXT_2);
    lv_obj_align(swipe_hint, LV_ALIGN_CENTER, 14, 0);

    lv_obj_t *foot = text(scr, "This only signs. Your wallet sends it.", &inter_13, TEXT_3);
    lv_obj_align(foot, LV_ALIGN_BOTTOM_MID, 0, -M);

    // The fee note goes under the card; when long amounts stacked under their
    // labels leave no room above the slider, it takes the footer's line instead.
    if (review.fee_level != FEE_OK) {
        char warn[64];
        fee_warning(warn, sizeof(warn), psbt_fee_base(review));
        lv_obj_t *w = text(scr, warn, &inter_13, very_high ? RED : AMBER);
        lv_obj_align_to(w, c, LV_ALIGN_OUT_BOTTOM_MID, 0, 10);
        lv_obj_update_layout(scr);
        if (lv_obj_get_y2(w) + 8 > lv_obj_get_y(sl)) {
            lv_obj_delete(foot);
            lv_obj_align(w, LV_ALIGN_BOTTOM_MID, 0, -M);
        }
    }
    show(scr);
}

// ---------------------------------------------------------------- signed
static lv_timer_t *anim_timer;
static lv_obj_t *anim_qr;
static uint32_t anim_seq;
#define FRAGMENT_LEN 30   // SeedSigner's size: a 33-module QR, 5 px on the card, 6 px full screen
// A PSBT past 64 parts of 30 bytes (about 1.9 KB: several inputs with their
// previous transactions) goes in 256-byte parts instead, the most a part
// we read takes: a 69-module QR, 2 px on the card, 3 px full screen. A webcam
// held still at the screen reads every one (Sparrow at 480p too), so 5.8 KB
// comes in about 12 s in Sparrow and 8 s in Dove, against some 50 s at 64
// frames of 91 bytes (firmware/docs/dense-qr-test.md).
#define SIGNED_MAX_FRAMES 64
#define DENSE_FRAGMENT_LEN 256

// Tap the QR: it fills the screen's width on black (33 modules at 6 px in a 3-module
// light border); tap again to go back.
static lv_obj_t *qr_full, *qr_full_canvas;

// Full screen only, in the black above the QR: how fine the frames are, for a
// webcam that can't read what the Signed screen picked. One scale, shown as
// the pixels a module gets: the bytes in a part are set so that its QR is the
// largest version with modules of that many pixels across the screen (33,
// 41, 53, 69 and 105 modules), so every size fills the width, and stays
// that version as the part numbers in a frame grow (6 px: 24 bytes, where
// the card's 30 need a 37-module QR from part 24 on). Full screen
// opens on 6 px, or on 3 px for a long PSBT (signed_long: the card's
// 256-byte parts, which have 2 px there); zoom out goes down the scale, zoom
// in up it, each greyed at its end. Icons, not the pixel count: a number of
// pixels means nothing to someone holding the signer to a webcam. A size this
// PSBT is too long for (more than UR_MAX_FRAGMENTS parts) says so in the QR's
// place. 6 px parts are sent as
// ordinary ones, the others as dense ones (anim_tick). The card keeps its own
// parts whatever the zoom says, and isn't drawn while this view covers it:
// a 2 px part's QR would have 1 px there.
static const struct { uint16_t fragment; uint8_t px; } QR_SIZES[] = {
    {24, 6}, {62, 5}, {132, 4}, {DENSE_FRAGMENT_LEN, 3}, {690, 2},
};
static bool signed_long;   // past SIGNED_MAX_FRAMES ordinary parts
static uint8_t qr_size;
static const uint8_t QR_SIZE_LAST = sizeof(QR_SIZES) / sizeof(QR_SIZES[0]) - 1;
static lv_obj_t *qr_zoom_in_lbl, *qr_zoom_out_lbl, *qr_size_msg;
static void anim_tick(lv_timer_t *);

static void qr_zoom_shade() {
    if (qr_zoom_in_lbl) lv_obj_set_style_text_color(qr_zoom_in_lbl, qr_size ? lv_color_white() : TEXT_3, 0);
    if (qr_zoom_out_lbl) lv_obj_set_style_text_color(qr_zoom_out_lbl, qr_size < QR_SIZE_LAST ? lv_color_white() : TEXT_3, 0);
}

void ui_qr_zoom(bool in) {
    if (in ? qr_size == 0 : qr_size == QR_SIZE_LAST) return;
    qr_size += in ? -1 : 1;
    qr_zoom_shade();
    anim_seq = 0;
    anim_tick(nullptr);
}

// Above the QR, left of the way back: zoom out, then zoom in.
static lv_obj_t *qr_zoom_button(lv_obj_t *parent, int x, bool in) {
    lv_obj_t *b = lv_button_create(parent);
    lv_obj_remove_style_all(b);
    lv_obj_set_size(b, 44, 40);
    lv_obj_set_pos(b, x, 0);
    lv_obj_add_event_cb(b, [](lv_event_t *e) { ui_qr_zoom(lv_event_get_user_data(e) != nullptr); },
                        LV_EVENT_CLICKED, in ? (void *)1 : nullptr);
    lv_obj_t *l = text(b, in ? ICON_ZOOM_IN : ICON_ZOOM_OUT, &icons_17, lv_color_white());
    lv_obj_center(l);
    return l;
}

static void qr_full_close_cb(lv_event_t *) {
    lv_obj_delete(qr_full);
    anim_tick(nullptr);   // the card's own first part, before it shows again
}

static void qr_full_deleted_cb(lv_event_t *) {
    qr_full = qr_full_canvas = qr_zoom_in_lbl = qr_zoom_out_lbl = qr_size_msg = nullptr;
    anim_seq = 0;   // the card's own parts again, from the first
}

static void qr_full_open_cb(lv_event_t *) {
    if (qr_full) return;
    qr_full = lv_obj_create(lv_screen_active());
    lv_obj_remove_style_all(qr_full);
    lv_obj_set_size(qr_full, W, H);
    lv_obj_set_pos(qr_full, 0, 0);
    lv_obj_set_style_bg_color(qr_full, lv_color_black(), 0);
    lv_obj_set_style_bg_opa(qr_full, LV_OPA_COVER, 0);
    lv_obj_add_flag(qr_full, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_event_cb(qr_full, qr_full_close_cb, LV_EVENT_CLICKED, nullptr);
    lv_obj_add_event_cb(qr_full, qr_full_deleted_cb, LV_EVENT_DELETE, nullptr);
    lv_obj_t *sq = lv_obj_create(qr_full);   // the light quiet zone around it
    lv_obj_remove_style_all(sq);
    lv_obj_set_size(sq, W, W);
    lv_obj_set_style_bg_color(sq, QR_LIGHT, 0);
    lv_obj_set_style_bg_opa(sq, LV_OPA_COVER, 0);
    lv_obj_center(sq);
    lv_obj_remove_flag(sq, LV_OBJ_FLAG_CLICKABLE);
    static uint8_t buf_data[LV_DRAW_BUF_SIZE(QR_FULL, QR_FULL, LV_COLOR_FORMAT_I1)];
    static lv_draw_buf_t buf;
    qr_full_canvas = qr_canvas(sq, &buf, buf_data, sizeof(buf_data), QR_FULL);
    lv_obj_remove_flag(qr_full_canvas, LV_OBJ_FLAG_CLICKABLE);
    // in the QR's place, for a size this PSBT is too long for (anim_tick)
    qr_size_msg = text(sq, "", &inter_17_semi, lv_color_black());
    lv_obj_set_width(qr_size_msg, W - 48);
    lv_obj_set_style_text_align(qr_size_msg, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_center(qr_size_msg);
    lv_obj_add_flag(qr_size_msg, LV_OBJ_FLAG_HIDDEN);
    qr_zoom_out_lbl = qr_zoom_button(qr_full, 2, false);
    qr_zoom_in_lbl = qr_zoom_button(qr_full, 46, true);
    qr_zoom_shade();
    // the way back, where the Signed screen has the way in (a tap anywhere does it too)
    lv_obj_align(text(qr_full, ICON_CLOSE, &inter_17_semi, lv_color_white()), LV_ALIGN_TOP_RIGHT, -14, 11);
    anim_seq = 0;   // this view's parts, from the first
    anim_tick(nullptr);
}

void ui_qr_full_screen() {
    if (qr_full) lv_obj_delete(qr_full);
    else qr_full_open_cb(nullptr);
}

static void anim_tick(lv_timer_t *) {
    // a part as text: two letters a byte. The camera's preview is idle here.
    char *part = (char *)preview_buf;
    static_assert(sizeof(preview_buf) >= 2 * UR_MAX_SEND_FRAGMENT + 128, "a part's text fits");
    anim_seq++;
    size_t frag = qr_full ? QR_SIZES[qr_size].fragment : signed_long ? DENSE_FRAGMENT_LEN : FRAGMENT_LEN;
    bool dense = frag > FRAGMENT_LEN;
    size_t n = ur_encode_part(signed_buf, signed_len, frag, anim_seq, signed_checksum, part, sizeof(preview_buf));
    // Dense parts with one fixed mask: choosing the best of the 8 is most of
    // a frame's time (153 of 212 ms at 256 bytes, against 19 for one), and
    // mask 0 read as well.
    if (n) qr_set(qr_full ? qr_full_canvas : anim_qr, part, nullptr,
                  dense ? qrcodegen_Mask_0 : qrcodegen_Mask_AUTO, qr_full ? QR_SIZES[qr_size].px : 0);
    // A size that would take more parts than a UR of ours has (UR_MAX_FRAGMENTS):
    // say so where the QR would be.
    if (qr_full) {
        lv_obj_update_flag(qr_full_canvas, LV_OBJ_FLAG_HIDDEN, !n);
        lv_obj_update_flag(qr_size_msg, LV_OBJ_FLAG_HIDDEN, n);
        if (!n)
            lv_label_set_text(qr_size_msg, "Too long to show this large.\nZoom out to see it.");
    }
    // Frames last 250 and 350 ms in turn, 300 on average: a wallet that samples
    // at a fixed period (Sparrow: every 200 ms) can't lock in step with them
    // and keep catching the change from one frame to the next. Dense ones 150
    // and 200 ms: shorter, and Sparrow starts missing them.
    if (anim_timer)
        lv_timer_set_period(anim_timer, dense ? (anim_seq & 1 ? 150 : 200) : (anim_seq & 1 ? 250 : 350));
}

static void signed_done_cb(lv_event_t *) {
    if (anim_timer) lv_timer_delete(anim_timer);
    anim_timer = nullptr;
    memset(signed_buf, 0, sizeof(signed_buf));
    signed_len = 0;
    ui_goto(UI_WALLET);
}

static void build_psbt_signed() {
    lv_obj_t *scr = screen();
    lv_obj_t *bar = topbar(scr, "Signed", nullptr);
    // Full screen: the button in the bar's right corner, or a tap on the QR.
    lv_obj_t *fb = lv_button_create(bar);
    lv_obj_remove_style_all(fb);
    lv_obj_set_size(fb, 44, 44);
    lv_obj_align(fb, LV_ALIGN_RIGHT_MID, -4, 2);
    lv_obj_set_ext_click_area(fb, 12);
    lv_obj_add_event_cb(fb, qr_full_open_cb, LV_EVENT_CLICKED, nullptr);
    lv_obj_center(text(fb, ICON_MAXIMIZE, &icons_17, TEXT_2));
    lv_obj_t *qc = qr_card(scr, BAR, &anim_qr);
    lv_obj_add_flag(qc, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_event_cb(qc, qr_full_open_cb, LV_EVENT_CLICKED, nullptr);
    place_bottom(btn_primary(scr, "Done", signed_done_cb));
    show(scr);
    if (word_reader_holds(preview_buf)) word_reader_free();   // anim_tick writes a part's text there
    signed_long = ur_part_count(signed_len, FRAGMENT_LEN) > SIGNED_MAX_FRAMES;
    qr_size = signed_long ? 3 : 0;   // full screen opens on 3 px, or 6 px
    signed_checksum = ur_checksum(signed_buf, signed_len);
    anim_seq = 0;
    anim_tick(nullptr);
    if (anim_timer) lv_timer_delete(anim_timer);
    anim_timer = lv_timer_create(anim_tick, 300, nullptr);
}

// ---------------------------------------------------------------- verify address
static lv_timer_t *verify_timer;
static lv_obj_t *verify_bar, *verify_lbl;

static void verify_tick(lv_timer_t *) {
    bool done = address_verify_step(&check, 25);
    lv_bar_set_value(verify_bar, check.checked * 100 / check.total, LV_ANIM_OFF);
    lv_label_set_text_fmt(verify_lbl, "%d of %d addresses", check.checked, check.total);
    if (done) {
        lv_timer_delete(verify_timer);
        verify_timer = nullptr;
        ui_goto(UI_VERIFY_RESULT);   // rebuild with the result
    }
}

// The address, plus the amount a BIP-21 URI asks for (if any). Returns its height.
static int address_card(lv_obj_t *parent, int y) {
    bool req = check.amount || check.amount_bad;
    lv_obj_t *c = card(parent, CW, 0);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, y);
    lv_obj_align(caption(c, "ADDRESS"), LV_ALIGN_TOP_LEFT, 0, 0);
    int h = 20 + address_chunks(c, check.address);
    if (req) {
        char b[40] = "Not valid";
        if (!check.amount_bad) fmt_btc(check.amount, b, sizeof(b));
        divider(c, h + 8);
        h += 16 + kv(c, h + 16, "Requests", b, check.amount_bad ? AMBER : TEXT);
    }
    h += 2 * CARD_PY;
    lv_obj_set_height(c, h);
    return h;
}

bool verify_done() { return check.status != VERIFY_SEARCHING; }

static void build_verify() {
    lv_obj_t *scr = screen();
    if (check.status == VERIFY_SEARCHING) {
        topbar(scr, "Verify address");
        lv_obj_align(text(scr, "Checking" "\xE2\x80\xA6", &rethink_24, TEXT), LV_ALIGN_TOP_MID, 0, BAR + 12);
        int h = address_card(scr, BAR + 52);
        verify_bar = lv_bar_create(scr);
        lv_obj_set_size(verify_bar, CW, 6);
        lv_bar_set_range(verify_bar, 0, 100);
        lv_obj_set_style_bg_color(verify_bar, SURFACE_2, LV_PART_MAIN);
        lv_obj_set_style_bg_color(verify_bar, ACCENT, LV_PART_INDICATOR);
        lv_obj_align(verify_bar, LV_ALIGN_TOP_MID, 0, BAR + 52 + h + 24);
        verify_lbl = text(scr, "", &inter_13, TEXT_3);
        lv_obj_align(verify_lbl, LV_ALIGN_TOP_MID, 0, BAR + 52 + h + 40);
        show(scr);
        if (verify_timer) lv_timer_delete(verify_timer);
        verify_timer = lv_timer_create(verify_tick, 30, nullptr);
        return;
    }

    bool ok = check.status == VERIFY_FOUND;
    bool single = check.status == VERIFY_SINGLE_KEY;
    // A requested amount makes the card taller; the badge goes to make room.
    bool req = check.amount || check.amount_bad;
    int y = 16;
    if (!req) {
        lv_obj_align(icon_badge(scr, ok ? ICON_CHECK : ICON_WARNING, ok ? GREEN : single ? AMBER : RED,
                                ok ? GREEN_DIM : single ? AMBER_DIM : RED_DIM, 40),
                     LV_ALIGN_TOP_MID, 0, 14);
        y = 62;
    }
    lv_obj_align(text(scr, ok ? "Address verified" : single ? "Single-key address" : "Not from this seed",
                      &rethink_24, ok ? TEXT : single ? AMBER : RED),
                 LV_ALIGN_TOP_MID, 0, y);
    if (ok) {
        char tag[40];
        snprintf(tag, sizeof(tag), ICON_CHECK "  %s #%d%s", check.chain ? "CHANGE" : "RECEIVE", check.index,
                 check.testnet ? "  \xC2\xB7  TESTNET" : "");
        lv_obj_align(chip(scr, tag, GREEN, GREEN_DIM), LV_ALIGN_TOP_MID, 0, y + 34);
        address_card(scroll_area(scr, y + 66), 0);
    } else {
        char m[96];
        if (single) snprintf(m, sizeof(m), "Not your multisig wallet. This seed alone can spend it.");
        else snprintf(m, sizeof(m), "Checked %d addresses. Don't send here unless you're sure.", check.total);
        lv_obj_align(para(scr, m, &inter_13, TEXT_2), LV_ALIGN_TOP_MID, 0, y + 34);
        address_card(scroll_area(scr, y + 80), 0);
    }
    bottom_pair(btn_ghost(scr, "Scan", go_cb, GO(UI_SCAN), TEXT), btn_primary(scr, "Done", to_wallet_cb));
    show(scr);
}

// ---------------------------------------------------------------- multisig wallet
// A descriptor is only as good as where it came from, so before it is used the
// user checks it against the wallet app: M of N, every key's fingerprint, and
// the first receive address.
void ui_multisig_use() {
    if (ui_current() != UI_MULTISIG) return;
    ms_confirmed = true;
    ui_goto(ms_scan ? UI_MULTISIG_OPTIONS : UI_SCAN);
}
static void ms_use_cb(lv_event_t *) { ui_multisig_use(); }
static void ms_cancel_cb(lv_event_t *) { ui_goto(UI_SCAN); }   // leaving unconfirmed drops it

// The first address on top: it is what to check, and shows without scrolling.
static int ms_details(lv_obj_t *parent, int y) {
    const MsInfo *ms = multisig_info();
    char first[96] = "";
    multisig_address(0, 0, first, sizeof(first));
    lv_obj_t *c = card(parent, CW, 0);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, y);
    lv_obj_t *cap = caption(c, ms->testnet ? "FIRST  \xC2\xB7  TESTNET" : "FIRST ADDRESS");
    if (ms->testnet) lv_obj_set_style_text_color(cap, AMBER, 0);
    lv_obj_align(cap, LV_ALIGN_TOP_LEFT, 0, 0);
    int ch = 20 + address_chunks(c, first) + 2 * CARD_PY;
    lv_obj_set_height(c, ch);
    y += ch + 8;

    static char keys[MS_MAX_KEYS][20], fps[MS_MAX_KEYS][12];
    KvRow rows[MS_MAX_KEYS];
    for (int i = 0; i < ms->n; i++) {
        const uint8_t *f = ms->fingerprint[i];
        if (i == ms->ours) snprintf(keys[i], sizeof(keys[i]), ICON_FINGERPRINT "  This seed");
        else snprintf(keys[i], sizeof(keys[i]), ICON_FINGERPRINT "  Key %d", i + 1);
        snprintf(fps[i], sizeof(fps[i]), "%02x%02x %02x%02x", f[0], f[1], f[2], f[3]);
        rows[i] = {keys[i], fps[i], i == ms->ours ? GREEN : TEXT, i > 0};
    }
    lv_obj_t *kc = kv_card(parent, rows, ms->n, &mono_16);
    lv_obj_align(kc, LV_ALIGN_TOP_MID, 0, y);
    lv_obj_update_layout(kc);
    return y + lv_obj_get_height(kc);
}

static void build_multisig() {
    const MsInfo *ms = multisig_info();
    lv_obj_t *scr = screen();
    char title[24];
    snprintf(title, sizeof(title), "%d of %d multisig", ms->m, ms->n);
    topbar(scr, title, ms_cancel_cb);
    // The fingerprints are only labels the descriptor sets: a wallet app can
    // put its own key under a cosigner's and this screen looks the same. Each
    // cosigner's device checks its own key, so the same first address on
    // N-M+1 devices (this one and N-M others) leaves the app fewer than M keys.
    const int others = ms->n - ms->m > 1 ? ms->n - ms->m : 1;
    char check[72];
    if (others == 1) snprintf(check, sizeof(check), "Check the first address in your app and on another cosigner.");
    else snprintf(check, sizeof(check), "Check the first address in your app and on %d other cosigners.", others);
    lv_obj_t *hint = para(scr, check, &inter_13, TEXT_3);
    lv_obj_set_style_text_align(hint, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_align(hint, LV_ALIGN_TOP_MID, 0, BAR + 2);
    ms_details(scroll_area(scr, BAR + 44), 0);
    bottom_pair(btn_ghost(scr, "Cancel", ms_cancel_cb, nullptr, TEXT), btn_primary(scr, "Use wallet", ms_use_cb));
    show(scr);
}


// ---------------------------------------------------------------- home menu / power off
static void home_poweroff_cb(lv_event_t *) {
    power_off_back = UI_HOME_MENU;
    ui_goto(UI_POWER_OFF);
}
static void home_seedkeeper_cb(lv_event_t *) { ui_goto(UI_SK_HUB); }

static void build_home_menu() {
    lv_obj_t *scr = screen();
    topbar(scr, "Menu", to_home_cb);
    const int RH = 52, STEP = RH + 1;
    lv_obj_t *c = card(scr, CW, 4 * STEP - 1);
    lv_obj_set_style_pad_all(c, 0, 0);
    lv_obj_set_style_clip_corner(c, true, 0);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, BAR + 2);
    struct Row { const char *icon, *title, *sub; lv_event_cb_t cb; void *ud; };
    const Row rows[] = {
        {ICON_CLOSE, "Power off", "Wipe and shut down", home_poweroff_cb, nullptr},
        {ICON_SHIELD, "SeedKeeper", "Card maintenance", home_seedkeeper_cb, nullptr},
        {ICON_KEYBOARD, "Settings", "Brightness, timers", go_cb, GO(UI_SETTINGS)},
        {ICON_FINGERPRINT, "About", "Device details", go_cb, GO(UI_ABOUT)},
    };
    for (int i = 0; i < 4; i++) {
        if (i) divider(c, i * STEP - 1);
        lv_obj_t *r = list_row(c, rows[i].icon, rows[i].title, rows[i].sub, rows[i].cb, rows[i].ud);
        lv_obj_set_height(r, RH);
        lv_obj_align(r, LV_ALIGN_TOP_MID, 0, i * STEP);
    }
    show(scr);
}

// Power-off confirmation with a light device fingerprint (ported from
// kern's ui/power.c): a worker measures the stable-input fingerprint
// while the page is up; the words, the About referral, the second
// wipe-reboot note and the charger-connected warning are shown before
// committing.  Confirm joins the worker, then wipes and powers off.
static lv_obj_t *power_fp_label, *power_batt_label, *power_warn_label;
static lv_timer_t *power_poll;
static volatile bool power_done;
static bool power_vbus;
static int power_measure_rc = -1;
static int power_poll_ticks;
static uint8_t power_global_sha[32];
#if defined(GOLDFISH_NEXUS_TARGET) || defined(GOLDFISH_NEXUS_WORKERS)
static pthread_t power_thread;
static bool power_thread_started;
#endif

static void power_format_fingerprint() {
    if (!power_fp_label)
        return;
    if (power_measure_rc != 0 || !device_verify_words4) {
        lv_label_set_text(power_fp_label, "Measurement incomplete");
        return;
    }
    char w1[32] = "", w2[32] = "", w3[32] = "", w4[32] = "";
    device_verify_words4(power_global_sha, w1, w2, w3, w4);
    char buf[160];
    snprintf(buf, sizeof(buf), "%s %s %s %s", w1, w2, w3, w4);
    lv_label_set_text(power_fp_label, buf);
}

static void power_batt_update(lv_obj_t *label) {
    char b[64];
    if (battery_state_line(b, sizeof(b))) {
        lv_label_set_text(label, b);
        lv_obj_clear_flag(label, LV_OBJ_FLAG_HIDDEN);
    } else {
        lv_obj_add_flag(label, LV_OBJ_FLAG_HIDDEN);
    }
    if (power_warn_label) {
        if (platform_charger_connected())
            lv_obj_clear_flag(power_warn_label, LV_OBJ_FLAG_HIDDEN);
        else
            lv_obj_add_flag(power_warn_label, LV_OBJ_FLAG_HIDDEN);
    }
}
static void power_batt_timer_cb(lv_timer_t *t) { power_batt_update((lv_obj_t *)lv_timer_get_user_data(t)); }

static void power_stop() {
    if (power_poll) { lv_timer_delete(power_poll); power_poll = nullptr; }
#if defined(GOLDFISH_NEXUS_TARGET) || defined(GOLDFISH_NEXUS_WORKERS)
    if (power_thread_started) {
        pthread_join(power_thread, nullptr);
        power_thread_started = false;
    }
#endif
    power_fp_label = nullptr;
    power_batt_label = nullptr;
    power_warn_label = nullptr;
}

#if defined(GOLDFISH_NEXUS_TARGET) || defined(GOLDFISH_NEXUS_WORKERS)
static void *power_thread_fn(void *) {
    uint8_t recovery_sha[32];
    power_measure_rc = device_verify_light_fingerprint
        ? device_verify_light_fingerprint(power_global_sha, recovery_sha)
        : -1;
    power_done = true;
    return nullptr;
}
#endif

static void power_poll_cb(lv_timer_t *) {
    if (!power_done) {
        if (++power_poll_ticks >= 200) {   // 20 s: give up, page stays usable
            if (power_poll) { lv_timer_delete(power_poll); power_poll = nullptr; }
            power_measure_rc = -2;
            power_format_fingerprint();
        }
        return;
    }
    if (power_poll) { lv_timer_delete(power_poll); power_poll = nullptr; }
#if defined(GOLDFISH_NEXUS_TARGET) || defined(GOLDFISH_NEXUS_WORKERS)
    if (power_thread_started) {
        pthread_join(power_thread, nullptr);
        power_thread_started = false;
    }
#endif
    power_format_fingerprint();
}

static void power_off_cancel_cb(lv_event_t *) {
    UiScreen back = power_off_back;
    power_stop();
    ui_goto(back);
}
static void ui_wipe_and_power_off() {
    sk_clear_flow_secrets();
    /* Emergency/confirmed power-off must never wait for a worker or
     * measurement: stop card work, wipe RAM state and power off now. */
    sk_card_cancel_work();
    psbt_clear();
    multisig_clear();
    wallet_wipe();
    loaded_child[0] = 0;
    new_seed_wipe();
    platform_backlight(0);
    platform_power_off();
}
static void power_off_confirm_cb(lv_event_t *) {
    /* Independent of the fingerprint measurement (as in kern): do not
     * wait for power_thread or the flash scan; process exit covers it. */
    ui_wipe_and_power_off();
}
static void build_power_off() {
    lv_obj_t *scr = screen();
    power_vbus = platform_charger_connected();
    power_done = false;
    power_measure_rc = -1;
    power_poll_ticks = 0;
    memset(power_global_sha, 0, sizeof(power_global_sha));

    lv_obj_t *area = scroll_area(scr, 4);
    lv_obj_t *col = lv_obj_create(area);
    lv_obj_remove_style_all(col);
    lv_obj_set_width(col, CW);
    lv_obj_set_height(col, LV_SIZE_CONTENT);
    lv_obj_set_flex_flow(col, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_flex_align(col, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_row(col, 6, 0);
    lv_obj_align(col, LV_ALIGN_TOP_MID, 0, 0);

    lv_obj_t *badge = icon_badge(col, ICON_CLOSE, RED, RED_DIM, 44);
    (void)badge;
    text(col, "Power off?", &rethink_24, TEXT);
    power_warn_label = text(col, "WARNING: USB power detected.\nDisconnect it to prevent\nwarm boot memory leakage.",
                            &inter_15, RED);
    lv_label_set_long_mode(power_warn_label, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(power_warn_label, CW);
    if (!power_vbus)
        lv_obj_add_flag(power_warn_label, LV_OBJ_FLAG_HIDDEN);
    power_batt_label = text(col, "", &inter_15, TEXT_3);
    power_batt_update(power_batt_label);
    {
        lv_timer_t *bt = lv_timer_create(power_batt_timer_cb, 2000, power_batt_label);
        lv_obj_add_event_cb(power_batt_label, battery_label_deleted_cb, LV_EVENT_DELETE, bt);
    }
    text(col, "Device Fingerprint:", &inter_13, TEXT_3);
    power_fp_label = text(col, "aaaaaaaa aaaaaaaa aaaaaaaa aaaaaaaa", &inter_17_semi, GREEN);
    lv_label_set_long_mode(power_fp_label, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(power_fp_label, CW);
    text(col, "Details: About page", &inter_13, TEXT_3);
    lv_obj_t *note = para(col, "Blinking light after restart prior to power off indicates extra memory wipe");
    (void)note;

    bottom_pair(btn_ghost(scr, "Cancel", power_off_cancel_cb, nullptr, TEXT),
                btn_danger(scr, "Power off", power_off_confirm_cb));
    show(scr);

#if defined(GOLDFISH_NEXUS_TARGET) || defined(GOLDFISH_NEXUS_WORKERS)
    if (device_verify_light_fingerprint &&
        pthread_create(&power_thread, nullptr, power_thread_fn, nullptr) == 0) {
        power_thread_started = true;
        power_poll = lv_timer_create(power_poll_cb, 100, nullptr);
        return;
    }
#endif
    power_format_fingerprint();
}

// ---------------------------------------------------------------- SeedKeeper card UI
enum SkFlow {
    SK_FLOW_NONE = 0,
    SK_FLOW_LOAD,
    SK_FLOW_NEW,
    SK_FLOW_SAVE,
    SK_FLOW_HUB_LIST,
    SK_FLOW_HUB_INFO,
    SK_FLOW_HUB_DELETE,
    SK_FLOW_HUB_IDENTIFY,
    SK_FLOW_HUB_SETUP,
    SK_FLOW_HUB_CHANGE_PIN,
    SK_FLOW_HUB_RESET,
};
static SkFlow sk_flow = SK_FLOW_NONE;
static int sk_step;
static UiScreen sk_pin_back = UI_NEW_SEED;
static UiScreen sk_error_back = UI_NEW_SEED;
static UiScreen sk_text_back_screen = UI_HOME;
static char sk_pin[SEEDKEEPER_PIN_MAX + 1];
static char sk_pin_disp[SEEDKEEPER_PIN_MAX + 3];
static char sk_pin_title[40] = "SeedKeeper PIN";
static char sk_pin_hint_msg[96] = "Enter card PIN (4-16 characters)";
static bool sk_pin_hint_err;
/* Multi-step PIN setup/change inputs (scrubbed after copying to the worker
 * or on every cancel/back path). */
static char sk_pin_first[SEEDKEEPER_PIN_MAX + 1];
static char sk_pin_new[SEEDKEEPER_PIN_MAX + 1];
/* Reset burn-loop UI state (PIN stage then PUK stage). */
static bool sk_reset_puk_stage;
static int sk_reset_tries = -1;
/* Optional primary action on the generic result screen (reset -> set up). */
static void (*sk_text_action_cb)();
static char sk_text_action_label[24];
static char sk_label_buf[SEEDKEEPER_MAX_LABEL + 1];
static bool sk_label_inited;
static int sk_label_layer;
static char sk_label_disp[SEEDKEEPER_MAX_LABEL + 16];
static char sk_err_text[96];
static char sk_text_title[32];
static char sk_text_body[1024];
#define SK_MAX_HEADERS 128
static kern_seedkeeper_header_t sk_headers[SK_MAX_HEADERS];
static size_t sk_header_count;
static int sk_mnemonic_idx[SK_MAX_HEADERS];
static size_t sk_mnemonic_count;
static int sk_selected = -1;
static uint16_t sk_delete_id;
static uint16_t sk_saved_id;
static lv_timer_t *sk_timer;
static lv_obj_t *sk_pin_lbl, *sk_pin_hint, *sk_pin_toggle;
static int sk_pin_layer;
static bool sk_pin_hidden = true;
static lv_obj_t *sk_pin_kb;
static lv_obj_t *sk_label_field, *sk_label_kb;

// Card-work worker state (target): busy operations run off the UI thread
// so Back/Cancel stay responsive while waiting for the card; cancelled
// generations discard their result and close the card session on exit.
static lv_timer_t *sk_poll_timer;
static volatile bool sk_work_done;
static volatile bool sk_work_cancelled;
static uint32_t sk_work_gen, sk_work_current;
static char sk_pin_copy[SEEDKEEPER_PIN_MAX + 1];
static char sk_pin_copy_b[SEEDKEEPER_PIN_MAX + 1];
static struct {
    int kind;
    UiScreen screen;
    char err[96];
    SeedEntropy seed;
    char passphrase[256];
    size_t pass_len;
    SkResetStep reset;
} sk_result;
static bool sk_thread_started;
#if defined(GOLDFISH_NEXUS_TARGET) || defined(GOLDFISH_NEXUS_WORKERS)
static pthread_t sk_thread;
#endif

static void sk_clear_flow_secrets() {
    secure_zero(sk_pin_first, sizeof(sk_pin_first));
    secure_zero(sk_pin_new, sizeof(sk_pin_new));
    secure_zero(sk_pin_copy_b, sizeof(sk_pin_copy_b));
    secure_zero(sk_pin, sizeof(sk_pin));
    secure_zero(sk_pin_disp, sizeof(sk_pin_disp));
    sk_pin_hint_err = false;
}

static void sk_pin_prepare(UiScreen back, const char *title, const char *hint) {
    sk_pin_back = back;
    snprintf(sk_pin_title, sizeof(sk_pin_title), "%s", title && title[0] ? title : "SeedKeeper PIN");
    snprintf(sk_pin_hint_msg, sizeof(sk_pin_hint_msg), "%s",
             hint && hint[0] ? hint : "Enter card PIN (4-16 characters)");
    sk_pin_hint_err = false;
    secure_zero(sk_pin, sizeof(sk_pin));
    secure_zero(sk_pin_disp, sizeof(sk_pin_disp));
}

static void sk_close_card_now(bool clear_input) {
    sk_card_close();
    secure_zero(sk_pin_copy, sizeof(sk_pin_copy));
    secure_zero(sk_pin_copy_b, sizeof(sk_pin_copy_b));
    secure_zero(sk_result.passphrase, sizeof(sk_result.passphrase));
    seedqr_wipe(&sk_result.seed);
    if (clear_input) {
        secure_zero(sk_pin, sizeof(sk_pin));
        secure_zero(sk_pin_disp, sizeof(sk_pin_disp));
    }
}

static void sk_card_ui_close() {
    if (sk_timer) { lv_timer_delete(sk_timer); sk_timer = nullptr; }
#if defined(GOLDFISH_NEXUS_TARGET) || defined(GOLDFISH_NEXUS_WORKERS)
    if (sk_thread_started && !sk_work_done) {
        // Worker still owns the card stack: ask it to abandon the result
        // and close on exit; the UI cleanup happens after the join.
        sk_work_cancelled = true;
        sk_work_gen++;
        sk_card_cancel_work();
        return;
    }
    if (sk_thread_started) {
        pthread_join(sk_thread, nullptr);
        sk_thread_started = false;
    }
#endif
    sk_close_card_now(true);
}

static void sk_fail(const char *msg, UiScreen back) {
    snprintf(sk_err_text, sizeof(sk_err_text), "%s", msg && msg[0] ? msg : "Card error");
    sk_error_back = back;
    ui_goto(UI_SK_ERROR);
}

static const char *sk_type_name(uint8_t type) {
    switch (type) {
        case SEEDKEEPER_TYPE_MASTERSEED: return "Masterseed";
        case SEEDKEEPER_TYPE_BIP39_MNEMONIC: return "BIP39 mnemonic";
        case SEEDKEEPER_TYPE_PASSWORD: return "Password";
        case SEEDKEEPER_TYPE_DATA: return "Data";
        case SEEDKEEPER_TYPE_DESCRIPTOR: return "Descriptor";
        default: return "Unknown";
    }
}
static const char *sk_subtype_name(uint8_t type, uint8_t sub) {
    if (type == SEEDKEEPER_TYPE_MASTERSEED && sub == SEEDKEEPER_SUBTYPE_BIP39) return "BIP39";
    return "-";
}
static const char *sk_rights_name(uint8_t rights) {
    switch (rights & 0x03) {
        case 0x01: return "Plaintext allowed";
        case 0x02: return "Secure only";
        default: return "Forbidden";
    }
}
static void sk_format_card_identity(const uint8_t fp[32], bool is_new, bool confirm) {
    char w1[32], w2[32], w3[32], w4[32], hex[17], sha[65];
    sk_card_fingerprint_words(fp, w1, sizeof(w1), w2, sizeof(w2), w3, sizeof(w3), w4, sizeof(w4), hex);
    {
        static const char hx[] = "0123456789abcdef";
        for (int i = 0; i < 32; i++) {
            sha[2 * i] = hx[fp[i] >> 4];
            sha[2 * i + 1] = hx[fp[i] & 15];
        }
        sha[64] = 0;
    }
    snprintf(sk_text_title, sizeof(sk_text_title), "Card");
    if (confirm) {
        snprintf(sk_text_body, sizeof(sk_text_body),
                 "%sConfirm this card before sending the PIN.\n\nCard fingerprint:\n%s %s %s %s\n\nCard ID:\n%s\n\nSHA256:\n%s\n\nCheck the words and SHA256 match the card in your hand before sending the PIN.",
                 is_new ? "NEW CARD\n\n" : "", w1, w2, w3, w4, hex, sha);
    } else {
        snprintf(sk_text_body, sizeof(sk_text_body),
                 "%sCard fingerprint:\n%s %s %s %s\n\nCard ID:\n%s\n\nSHA256:\n%s\n\nCheck the words match the card in your hand.",
                 is_new ? "NEW CARD\n" : "", w1, w2, w3, w4, hex, sha);
    }
}

static void sk_header_label(const kern_seedkeeper_header_t *h, char *out, size_t cap) {
    if (h->label_valid && h->label[0]) snprintf(out, cap, "%s", h->label);
    else snprintf(out, cap, "Secret %04x", h->id);
}

// --- PIN keypad ------------------------------------------------------------
static const char *sk_pin_hint_text() {
    return sk_pin_hint_msg[0] ? sk_pin_hint_msg : "Enter card PIN (4-16 characters)";
}
static void sk_pin_show_hint(lv_obj_t *label, bool err) {
    if (!label) return;
    lv_label_set_text(label, sk_pin_hint_text());
    lv_obj_set_style_text_color(label, err ? RED : TEXT_3, 0);
}
static void sk_pin_refresh() {
    size_t n = strlen(sk_pin), o = 0;
    for (size_t i = 0; i < n; i++) sk_pin_disp[o++] = sk_pin_hidden ? '*' : sk_pin[i];
    sk_pin_disp[o++] = '_';
    sk_pin_disp[o] = 0;
    if (sk_pin_lbl) lv_label_set_text_static(sk_pin_lbl, sk_pin_disp);
    if (sk_pin_toggle)
        lv_label_set_text(lv_obj_get_child(sk_pin_toggle, 0), sk_pin_hidden ? ICON_EYE_OFF : ICON_EYE);
}
static void sk_pin_toggle_cb(lv_event_t *) {
    if (ui_current() != UI_SK_PIN) return;
    sk_pin_hidden = !sk_pin_hidden;
    sk_pin_refresh();
}
void ui_sk_pin_key(int k) {
    if (ui_current() != UI_SK_PIN) return;
    size_t n = strlen(sk_pin);
    if (k < 0) { if (n) sk_pin[n - 1] = 0; }
    else if (k <= 9) {
        if (n < SEEDKEEPER_PIN_MAX) { sk_pin[n] = char('0' + k); sk_pin[n + 1] = 0; }
    } else if (k >= 0x20 && k <= 0x7e && n < SEEDKEEPER_PIN_MAX) {
        sk_pin[n] = char(k);
        sk_pin[n + 1] = 0;
    }
    if (sk_pin_hint) sk_pin_show_hint(sk_pin_hint, false);
    sk_pin_hint_err = false;
    sk_pin_refresh();
}
static void sk_reset_cancel_to_text();
static void sk_setup_start();
static void sk_setup_confirmed_cb() {
    if (sk_flow != SK_FLOW_HUB_SETUP) return;
    sk_step = 0;
    ui_goto(UI_SK_BUSY);
}
static void sk_pin_back_cb(lv_event_t *) {
    if (sk_flow == SK_FLOW_HUB_RESET) {
        sk_clear_flow_secrets();
        sk_reset_cancel_to_text();
        return;
    }
    UiScreen back = sk_pin_back;
    sk_flow = SK_FLOW_NONE;
    sk_clear_flow_secrets();
    ui_goto(back);
}
static void sk_pin_ok_cb(lv_event_t *) {
    if (ui_current() != UI_SK_PIN) return;
    size_t n = strlen(sk_pin);
    if (n < SEEDKEEPER_PIN_MIN || n > SEEDKEEPER_PIN_MAX) {
        if (sk_pin_hint) {
            lv_label_set_text_fmt(sk_pin_hint, "PIN must be %d to %d characters",
                                  SEEDKEEPER_PIN_MIN, SEEDKEEPER_PIN_MAX);
            lv_obj_set_style_text_color(sk_pin_hint, RED, 0);
            sk_pin_hint_err = true;
        }
        return;
    }
    if (sk_flow == SK_FLOW_HUB_SETUP) {
        if (sk_step == 0) {
            memcpy(sk_pin_first, sk_pin, sizeof(sk_pin_first));
            sk_step = 1;
            sk_pin_prepare(UI_SK_HUB, "Confirm new PIN", "Re-enter the same PIN");
            ui_goto(UI_SK_PIN);
            return;
        }
        if (strcmp(sk_pin, sk_pin_first) != 0) {
            secure_zero(sk_pin_first, sizeof(sk_pin_first));
            sk_step = 0;
            sk_pin_prepare(UI_SK_HUB, "New card PIN", "PINs do not match. Choose 4-16 characters.");
            sk_pin_hint_err = true;
            ui_goto(UI_SK_PIN);
            return;
        }
        secure_zero(sk_pin_first, sizeof(sk_pin_first));
        ask("Set up card?",
            "No PIN recovery exists. A forgotten PIN means factory reset and loss of the card's secrets. The PUK is random and discarded.",
            "Set up", sk_setup_confirmed_cb, true);
        return;
    }
    if (sk_flow == SK_FLOW_HUB_CHANGE_PIN) {
        if (sk_step == 0) {
            memcpy(sk_pin_first, sk_pin, sizeof(sk_pin_first));
            sk_step = 1;
            sk_pin_prepare(UI_SK_HUB, "New PIN", "Choose 4-16 characters");
            ui_goto(UI_SK_PIN);
            return;
        }
        if (sk_step == 1) {
            if (strcmp(sk_pin, sk_pin_first) == 0) {
                sk_pin_prepare(UI_SK_HUB, "New PIN", "New PIN must differ from current PIN");
                sk_pin_hint_err = true;
                ui_goto(UI_SK_PIN);
                return;
            }
            memcpy(sk_pin_new, sk_pin, sizeof(sk_pin_new));
            sk_step = 2;
            sk_pin_prepare(UI_SK_HUB, "Confirm new PIN", "Re-enter the new PIN");
            ui_goto(UI_SK_PIN);
            return;
        }
        if (strcmp(sk_pin, sk_pin_new) != 0) {
            secure_zero(sk_pin_new, sizeof(sk_pin_new));
            sk_step = 1;
            sk_pin_prepare(UI_SK_HUB, "New PIN", "PINs do not match. Choose 4-16 characters.");
            sk_pin_hint_err = true;
            ui_goto(UI_SK_PIN);
            return;
        }
        secure_zero(sk_pin_new, sizeof(sk_pin_new));
        sk_step = 0;
        ui_goto(UI_SK_BUSY);
        return;
    }
    if (sk_flow != SK_FLOW_HUB_RESET) sk_step = 0;
    ui_goto(UI_SK_BUSY);
}
void ui_sk_pin_ok() { sk_pin_ok_cb(nullptr); }

/* Card PINs are opaque 4..16-byte strings (Krux PIN_KEYSETS: letters,
 * digits and symbols; the applet stores raw bytes), so the PIN screen uses
 * the standard text keyboard, not a numeric pad (matches kern's SeedKeeper
 * page).  The keyboard defaults to the digits/symbols layer for convenience;
 * abc/ABC/#+= switch layers. */
static void sk_pin_set_layer(int layer) {
    sk_pin_layer = layer;
    if (!sk_pin_kb) return;
    lv_buttonmatrix_set_map(sk_pin_kb, pass_maps[layer]);
    static lv_buttonmatrix_ctrl_t ctrl[36];
    int b = 0;
    const char *const *map = pass_maps[layer];
    for (int i = 0; map[i][0]; i++) {
        if (!strcmp(map[i], "\n")) continue;
        bool key = map[i][1] != 0;
        int c = !key ? 1 : !strcmp(map[i], "space") ? 4 : !strcmp(map[i], "OK") ? 2 | LV_BUTTONMATRIX_CTRL_CHECKED : 2;
        c |= KB_CHAR;
        ctrl[b++] = lv_buttonmatrix_ctrl_t(c);
    }
    lv_buttonmatrix_set_ctrl_map(sk_pin_kb, ctrl);
}
static void sk_pin_kb_cb(lv_event_t *e) {
    (void)e;
    if (ui_current() != UI_SK_PIN || kb_sliding) return;
    uint32_t b = lv_buttonmatrix_get_selected_button(sk_pin_kb);
    if (b == LV_BUTTONMATRIX_BUTTON_NONE) return;
    const char *k = lv_buttonmatrix_get_button_text(sk_pin_kb, b);
    if (!k) return;
    if (!strcmp(k, "OK")) { sk_pin_ok_cb(nullptr); return; }
    if (!strcmp(k, "Del")) { ui_sk_pin_key(-1); return; }
    if (!strcmp(k, "abc")) { sk_pin_set_layer(0); return; }
    if (!strcmp(k, "ABC")) { sk_pin_set_layer(1); return; }
    if (!strcmp(k, "123")) { sk_pin_set_layer(2); return; }
    if (!strcmp(k, "#+=")) { sk_pin_set_layer(3); return; }
    char c = !strcmp(k, "space") ? ' ' : k[1] ? 0 : k[0];
    if (c >= 0x20 && c <= 0x7E) ui_sk_pin_key((unsigned char)c);
}
static void build_sk_pin() {
    lv_obj_t *scr = screen();
    sk_pin_hidden = true;
    lv_obj_t *bar = topbar(scr, sk_pin_title, sk_pin_back_cb);
    // Eye beside the title: crossed out while the PIN is hidden, open while
    // the characters are shown (same toggle as the Passphrase field).
    constexpr int TOGGLE_W = 36;
    sk_pin_toggle = lv_button_create(bar);
    lv_obj_remove_style_all(sk_pin_toggle);
    lv_obj_set_size(sk_pin_toggle, TOGGLE_W, 44);
    lv_obj_align(sk_pin_toggle, LV_ALIGN_RIGHT_MID, -2, 2);
    lv_obj_set_ext_click_area(sk_pin_toggle, 8);
    lv_obj_add_event_cb(sk_pin_toggle, sk_pin_toggle_cb, LV_EVENT_CLICKED, nullptr);
    lv_obj_center(text(sk_pin_toggle, ICON_EYE_OFF, &icons_17, TEXT_2));
    sk_pin_hint = para(scr, sk_pin_hint_text(), &inter_13, sk_pin_hint_err ? RED : TEXT_3);
    lv_obj_align(sk_pin_hint, LV_ALIGN_TOP_MID, 0, BAR + 2);
    lv_obj_t *f = card(scr, CW, 46);
    lv_obj_set_style_pad_all(f, 5, 0);
    lv_obj_align(f, LV_ALIGN_TOP_MID, 0, BAR + 40);
#ifdef GOLDFISH_NEXUS_TARGET
    lv_obj_t *pin_cancel = btn_ghost(scr, "Cancel", sk_pin_back_cb, nullptr, TEXT);
    lv_obj_align(pin_cancel, LV_ALIGN_TOP_MID, 0, BAR + 116);
#endif
    sk_pin_lbl = text(f, "", &mono_16, TEXT, LV_TEXT_ALIGN_LEFT);
    lv_label_set_long_mode(sk_pin_lbl, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(sk_pin_lbl, CW - 10);
    lv_obj_align(sk_pin_lbl, LV_ALIGN_LEFT_MID, 0, 0);
    sk_pin_refresh();
    sk_pin_kb = lv_buttonmatrix_create(scr);
    lv_obj_set_size(sk_pin_kb, W, 4 * 44 + 8);
    lv_obj_align(sk_pin_kb, LV_ALIGN_BOTTOM_MID, 0, 0);
    kb_style(sk_pin_kb);
    lv_obj_set_style_bg_color(sk_pin_kb, TEXT, LV_PART_ITEMS | LV_STATE_CHECKED);
    lv_obj_set_style_text_color(sk_pin_kb, BG, LV_PART_ITEMS | LV_STATE_CHECKED);
    lv_obj_set_style_bg_color(sk_pin_kb, TEXT_2, LV_PART_ITEMS | LV_STATE_CHECKED | LV_STATE_PRESSED);
    lv_obj_add_event_cb(sk_pin_kb, sk_pin_kb_cb, LV_EVENT_VALUE_CHANGED, nullptr);
    sk_pin_set_layer(2);
    show(scr);
}

// --- busy prompt -----------------------------------------------------------
static UiScreen sk_busy_back_screen() {
    if (sk_flow == SK_FLOW_HUB_IDENTIFY || sk_flow == SK_FLOW_HUB_DELETE)
        return UI_SK_HUB;
    if (sk_flow == SK_FLOW_LOAD && sk_step == 1)
        return UI_SK_LOAD_LIST;
    return sk_pin_back;
}
static void sk_busy_cancel_cb(lv_event_t *) {
    sk_work_cancelled = true;
    sk_work_gen++;
    sk_card_cancel_work();
    if (sk_flow == SK_FLOW_HUB_RESET) {
        sk_clear_flow_secrets();
        sk_reset_cancel_to_text();
        return;
    }
    if (sk_flow == SK_FLOW_HUB_SETUP || sk_flow == SK_FLOW_HUB_CHANGE_PIN) {
        sk_flow = SK_FLOW_NONE;
        sk_clear_flow_secrets();
    }
    ui_goto(sk_busy_back_screen());
}
static void sk_busy_tick(lv_timer_t *t);
static void build_sk_busy() {
    lv_obj_t *scr = screen();
    topbar(scr, "SeedKeeper", sk_busy_cancel_cb);
    const char *title = "Tap the card";
    const char *sub = "Hold it against the phone";
    if (sk_flow == SK_FLOW_NEW) sub = "Generating a seed on the card";
    else if (sk_flow == SK_FLOW_LOAD) sub = sk_step ? "Reading the secret" : "Reading the card";
    else if (sk_flow == SK_FLOW_SAVE) sub = "Writing to the card";
    else if (sk_flow == SK_FLOW_HUB_IDENTIFY) { title = "Tap the card"; sub = "Reading the card fingerprint"; }
    else if (sk_flow == SK_FLOW_HUB_LIST) sub = "Listing secrets";
    else if (sk_flow == SK_FLOW_HUB_INFO) sub = "Reading card status";
    else if (sk_flow == SK_FLOW_HUB_DELETE) sub = "Deleting the secret";
    else if (sk_flow == SK_FLOW_HUB_SETUP) sub = "Setting up the card";
    else if (sk_flow == SK_FLOW_HUB_CHANGE_PIN) sub = "Changing the card PIN";
    else if (sk_flow == SK_FLOW_HUB_RESET)
        sub = sk_step < 0 ? "Reading card status" : sk_step ? "Burning a PUK try" : "Burning a PIN try";
    lv_obj_align(icon_badge(scr, ICON_SHIELD, ACCENT, ACCENT_DIM, 64), LV_ALIGN_TOP_MID, 0, 60);
    lv_obj_align(text(scr, title, &rethink_24, TEXT), LV_ALIGN_TOP_MID, 0, 146);
    lv_obj_align(para(scr, sub), LV_ALIGN_TOP_MID, 0, 184);
    lv_obj_align(para(scr, "Keep the card steady until it finishes.", &inter_13, TEXT_3),
                 LV_ALIGN_TOP_MID, 0, 240);
    place_bottom(btn_ghost(scr, "Cancel", sk_busy_cancel_cb, nullptr, TEXT));
    show(scr);
    if (sk_timer) lv_timer_delete(sk_timer);
    sk_timer = lv_timer_create(sk_busy_tick, 150, nullptr);
    lv_timer_set_repeat_count(sk_timer, 1);
}

// --- label entry (SeedKeeper save) ----------------------------------------
static void sk_label_refresh() {
    size_t n = strlen(sk_label_buf), o = 0;
    const int cols = 18;
    for (size_t i = 0; i <= n; i++) {
        if (i && i % cols == 0) sk_label_disp[o++] = '\n';
        sk_label_disp[o++] = i == n ? '_' : sk_label_buf[i];
    }
    sk_label_disp[o] = 0;
    if (sk_label_field) lv_label_set_text_static(sk_label_field, sk_label_disp);
}
static void sk_label_set_layer(int layer) {
    sk_label_layer = layer;
    if (!sk_label_kb) return;
    lv_buttonmatrix_set_map(sk_label_kb, pass_maps[layer]);
    static lv_buttonmatrix_ctrl_t ctrl[36];
    int b = 0;
    const char *const *map = pass_maps[layer];
    for (int i = 0; map[i][0]; i++) {
        if (!strcmp(map[i], "\n")) continue;
        bool key = map[i][1] != 0;
        int c = !key ? 1 : !strcmp(map[i], "space") ? 4 : !strcmp(map[i], "OK") ? 2 | LV_BUTTONMATRIX_CTRL_CHECKED : 2;
        c |= KB_CHAR;
        ctrl[b++] = lv_buttonmatrix_ctrl_t(c);
    }
    lv_buttonmatrix_set_ctrl_map(sk_label_kb, ctrl);
}
void ui_sk_label_ok(const char *label) {
    if (ui_current() != UI_SK_LABEL) return;
    if (label) {
        snprintf(sk_label_buf, sizeof(sk_label_buf), "%s", label);
        if (strlen(sk_label_buf) > SEEDKEEPER_MAX_LABEL) sk_label_buf[SEEDKEEPER_MAX_LABEL] = 0;
    }
    if (!sk_label_buf[0]) snprintf(sk_label_buf, sizeof(sk_label_buf), "goldfish");
    sk_card_ui_close();
    sk_clear_flow_secrets();
    sk_flow = SK_FLOW_SAVE;
    sk_step = 0;
    sk_pin_prepare(UI_SK_LABEL, "SeedKeeper PIN", "Enter card PIN (4-16 characters)");
    ui_goto(UI_SK_PIN);
}
static void sk_label_kb_cb(lv_event_t *e) {
    (void)e;
    if (ui_current() != UI_SK_LABEL || kb_sliding) return;
    uint32_t b = lv_buttonmatrix_get_selected_button(sk_label_kb);
    if (b == LV_BUTTONMATRIX_BUTTON_NONE) return;
    const char *k = lv_buttonmatrix_get_button_text(sk_label_kb, b);
    if (!k) return;
    size_t n = strlen(sk_label_buf);
    if (!strcmp(k, "OK")) { ui_sk_label_ok(nullptr); return; }
    if (!strcmp(k, "Del")) { if (n) sk_label_buf[n - 1] = 0; }
    else if (!strcmp(k, "abc")) sk_label_set_layer(0);
    else if (!strcmp(k, "ABC")) sk_label_set_layer(1);
    else if (!strcmp(k, "123")) sk_label_set_layer(2);
    else if (!strcmp(k, "#+=")) sk_label_set_layer(3);
    else if (n < SEEDKEEPER_MAX_LABEL) {
        char c = !strcmp(k, "space") ? ' ' : k[1] ? 0 : k[0];
        if (c >= 0x20 && c <= 0x7E) { sk_label_buf[n] = c; sk_label_buf[n + 1] = 0; }
    }
    sk_label_refresh();
}
static void sk_label_back_cb(lv_event_t *) { ui_backup_options(); }
static void build_sk_label() {
    if (!sk_label_inited) {
        char fp[9];
        wallet_fingerprint_hex(fp);
        snprintf(sk_label_buf, sizeof(sk_label_buf), "%s", fp[0] ? fp : "goldfish");
        sk_label_inited = true;
        sk_label_layer = 0;
    }
    lv_obj_t *scr = screen();
    topbar(scr, "Card label", sk_label_back_cb);
    lv_obj_align(para(scr, "Name this backup on the card. The seed fingerprint is the default.",
                      &inter_13, TEXT_3), LV_ALIGN_TOP_MID, 0, BAR + 2);
    lv_obj_t *f = card(scr, CW, 46);
    lv_obj_set_style_pad_all(f, 5, 0);
    lv_obj_align(f, LV_ALIGN_TOP_MID, 0, BAR + 40);
#ifdef GOLDFISH_NEXUS_TARGET
    lv_obj_t *label_cancel = btn_ghost(scr, "Cancel", sk_label_back_cb, nullptr, TEXT);
    lv_obj_align(label_cancel, LV_ALIGN_TOP_MID, 0, BAR + 116);
#endif
    sk_label_field = text(f, "", &mono_16, TEXT, LV_TEXT_ALIGN_LEFT);
    lv_label_set_long_mode(sk_label_field, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(sk_label_field, CW - 10);
    lv_obj_align(sk_label_field, LV_ALIGN_TOP_LEFT, 0, 0);
    sk_label_refresh();
    sk_label_kb = lv_buttonmatrix_create(scr);
    lv_obj_set_size(sk_label_kb, W, 4 * 44 + 8);
    lv_obj_align(sk_label_kb, LV_ALIGN_BOTTOM_MID, 0, 0);
    kb_style(sk_label_kb);
    lv_obj_set_style_bg_color(sk_label_kb, TEXT, LV_PART_ITEMS | LV_STATE_CHECKED);
    lv_obj_set_style_text_color(sk_label_kb, BG, LV_PART_ITEMS | LV_STATE_CHECKED);
    lv_obj_set_style_bg_color(sk_label_kb, TEXT_2, LV_PART_ITEMS | LV_STATE_CHECKED | LV_STATE_PRESSED);
    lv_obj_add_event_cb(sk_label_kb, sk_label_kb_cb, LV_EVENT_VALUE_CHANGED, nullptr);
    sk_label_set_layer(sk_label_layer);
    show(scr);
}

// --- card work -------------------------------------------------------------
static void sk_result_fail(const char *msg, UiScreen back) {
    sk_result.kind = 1;
    sk_result.screen = back;
    snprintf(sk_result.err, sizeof(sk_result.err), "%s", msg && msg[0] ? msg : "Card error");
}
static void sk_result_goto(UiScreen scr_) {
    sk_result.kind = 2;
    sk_result.screen = scr_;
}
static bool sk_work_was_cancelled(uint32_t gen) {
    return sk_work_cancelled || gen != sk_work_gen;
}
static void sk_work_fn(uint32_t gen) {
    char err[96] = {0};
    if (sk_flow == SK_FLOW_HUB_IDENTIFY) {
        uint8_t fp[32];
        bool is_new = false;
        if (sk_card_identify(fp, &is_new, err, sizeof(err)) != 0) {
            sk_result_fail(sk_work_was_cancelled(gen) ? "Cancelled" : err,
                           UI_SK_HUB);
            return;
        }
        if (sk_work_was_cancelled(gen)) return;
        sk_format_card_identity(fp, is_new, false);
        sk_text_back_screen = UI_SK_HUB;
        sk_result_goto(UI_SK_TEXT);
        return;
    }

    if (sk_work_was_cancelled(gen)) return;
    bool maintenance = sk_flow == SK_FLOW_HUB_SETUP ||
                       sk_flow == SK_FLOW_HUB_CHANGE_PIN ||
                       sk_flow == SK_FLOW_HUB_RESET;
    if (maintenance && !sk_card_identified()) {
        uint8_t fp[32];
        bool is_new = false;
        if (sk_card_identify(fp, &is_new, err, sizeof(err)) != 0) {
            sk_result_fail(sk_work_was_cancelled(gen) ? "Cancelled" : err, UI_SK_HUB);
            return;
        }
        if (sk_work_was_cancelled(gen)) return;
        sk_format_card_identity(fp, is_new, true);
        sk_result.kind = 5; /* Check card confirmation before PIN/PUK entries */
        return;
    }
    bool need_login = (sk_flow == SK_FLOW_LOAD && sk_step == 0) || sk_flow == SK_FLOW_NEW ||
                      sk_flow == SK_FLOW_SAVE || sk_flow == SK_FLOW_HUB_LIST ||
                      sk_flow == SK_FLOW_HUB_INFO;
    if (need_login && !sk_card_logged_in()) {
        if (!sk_card_identified()) {
            uint8_t fp[32];
            bool is_new = false;
            if (sk_card_identify(fp, &is_new, err, sizeof(err)) != 0) {
                sk_result_fail(sk_work_was_cancelled(gen) ? "Cancelled" : err,
                               sk_pin_back ? sk_pin_back : UI_SK_HUB);
                return;
            }
            if (sk_work_was_cancelled(gen)) return;
            sk_format_card_identity(fp, is_new, true);
            sk_result.kind = 5; /* UI confirms identity before PIN */
            return;
        }
        if (sk_card_login(sk_pin_copy, err, sizeof(err)) != 0) {
            secure_zero(sk_pin_copy, sizeof(sk_pin_copy));
            sk_result_fail(sk_work_was_cancelled(gen) ? "Cancelled" : err,
                           sk_pin_back ? sk_pin_back : UI_SK_PIN);
            return;
        }
        secure_zero(sk_pin_copy, sizeof(sk_pin_copy));
    }
    if (sk_work_was_cancelled(gen)) return;
    if (sk_flow == SK_FLOW_LOAD) {
        if (sk_step == 0) {
            size_t count = sizeof(sk_headers) / sizeof(sk_headers[0]);
            if (sk_card_list(sk_headers, &count, err, sizeof(err)) != 0) {
                sk_result_fail(err, UI_SK_PIN);
                return;
            }
            sk_header_count = count;
            sk_mnemonic_count = 0;
            for (size_t i = 0; i < count && i < sizeof(sk_headers) / sizeof(sk_headers[0]); i++) {
                if (sk_headers[i].type == SEEDKEEPER_TYPE_MASTERSEED)
                    sk_mnemonic_idx[sk_mnemonic_count++] = (int)i;
            }
            if (sk_mnemonic_count == 0) {
                sk_result_fail("No masterseed backups on the card", UI_SK_PIN);
                return;
            }
            if (sk_mnemonic_count == 1) {
                sk_selected = sk_mnemonic_idx[0];
                sk_step = 1;
            } else {
                sk_result_goto(UI_SK_LOAD_LIST);
                return;
            }
        }
        if (sk_step == 1 && sk_work_was_cancelled(gen)) return;
        if (sk_step == 1) {
            if (sk_selected < 0 || (size_t)sk_selected >= sk_header_count) {
                sk_result_fail("No secret chosen", UI_SK_PIN);
                return;
            }
            if (sk_work_was_cancelled(gen)) return;
            if (sk_card_load_prepare(sk_headers[sk_selected].id, &sk_result.seed,
                                     sk_result.passphrase,
                                     sizeof(sk_result.passphrase),
                                     &sk_result.pass_len, err, sizeof(err)) != 0) {
                sk_result_fail(sk_work_was_cancelled(gen) ? "Cancelled" : err,
                               UI_SK_PIN);
                return;
            }
            if (sk_work_was_cancelled(gen)) {
                seedqr_wipe(&sk_result.seed);
                secure_zero(sk_result.passphrase, sizeof(sk_result.passphrase));
                return;
            }
            sk_result.kind = 3; /* UI thread applies wallet load */
            return;
        }
    }
    if (sk_flow == SK_FLOW_NEW) {
        if (sk_work_was_cancelled(gen)) return;
        if (sk_card_generate_seed(&sk_result.seed, err, sizeof(err)) != 0) {
            sk_result_fail(sk_work_was_cancelled(gen) ? "Cancelled" : err,
                           UI_SK_PIN);
            return;
        }
        if (sk_work_was_cancelled(gen)) {
            seedqr_wipe(&sk_result.seed);
            return;
        }
        sk_result.kind = 4; /* UI thread installs pending seed */
        return;
    }
    if (sk_work_was_cancelled(gen)) return;
    if (sk_flow == SK_FLOW_SAVE) {
        if (sk_card_save_loaded(sk_label_buf, &sk_saved_id, err, sizeof(err)) != 0) {
            sk_result_fail(err, UI_SK_PIN);
            return;
        }
        snprintf(sk_text_title, sizeof(sk_text_title), "Saved");
        snprintf(sk_text_body, sizeof(sk_text_body),
                 "Saved on the card as secret %04x.\n\nLabel: %s\n\nLoad it again with SeedKeeper load.",
                 sk_saved_id, sk_label_buf);
        sk_text_back_screen = UI_WALLET_OPTIONS;
        sk_result_goto(UI_SK_TEXT);
        return;
    }
    if (sk_work_was_cancelled(gen)) return;
    if (sk_flow == SK_FLOW_HUB_LIST) {
        size_t count = sizeof(sk_headers) / sizeof(sk_headers[0]);
        if (sk_card_list(sk_headers, &count, err, sizeof(err)) != 0) {
            sk_result_fail(err, UI_SK_PIN);
            return;
        }
        sk_header_count = count;
        sk_result_goto(UI_SK_SECRETS);
        return;
    }
    if (sk_work_was_cancelled(gen)) return;
    if (sk_flow == SK_FLOW_HUB_INFO) {
        kern_seedkeeper_card_status_t st;
        kern_seedkeeper_memory_status_t mem;
        if (sk_card_info(&st, &mem, err, sizeof(err)) != 0) {
            sk_result_fail(err, UI_SK_PIN);
            return;
        }
        snprintf(sk_text_title, sizeof(sk_text_title), "Card");
        snprintf(sk_text_body, sizeof(sk_text_body),
                 "Protocol %u.%u\nApplet %u.%u\nSetup %s\nSecure channel %s\nPIN tries left %d\nPUK tries left %d\n\n"
                 "Secrets %u\nMemory %u total, %u free\nLogs %d total, %d available",
                 st.protocol_major, st.protocol_minor, st.applet_major, st.applet_minor,
                 st.setup_done ? "done" : "not done", st.needs_secure_channel ? "required" : "off",
                 st.pin_tries_left, st.puk_tries_left, mem.nb_secrets, mem.total_memory, mem.free_memory,
                 mem.nb_logs_total, mem.nb_logs_avail);
        sk_text_back_screen = UI_SK_HUB;
        sk_result_goto(UI_SK_TEXT);
        return;
    }
    if (sk_work_was_cancelled(gen)) return;
    if (sk_flow == SK_FLOW_HUB_DELETE) {
        if (!sk_card_logged_in() && sk_card_relogin(err, sizeof(err)) != 0) {
            sk_result_fail(err, UI_SK_HUB);
            return;
        }
        if (sk_card_delete(sk_delete_id, err, sizeof(err)) != 0) {
            sk_result_fail(err, UI_SK_HUB);
            return;
        }
        snprintf(sk_text_title, sizeof(sk_text_title), "Deleted");
        snprintf(sk_text_body, sizeof(sk_text_body), "Secret %04x was deleted from the card.", sk_delete_id);
        sk_text_back_screen = UI_SK_HUB;
        sk_result_goto(UI_SK_TEXT);
        return;
    }
    if (sk_flow == SK_FLOW_HUB_SETUP) {
        if (sk_card_setup_new(sk_pin_copy, err, sizeof(err)) != 0) {
            sk_result_fail(err, UI_SK_HUB);
            return;
        }
        secure_zero(sk_pin_copy, sizeof(sk_pin_copy));
        snprintf(sk_text_title, sizeof(sk_text_title), "Card set up");
        snprintf(sk_text_body, sizeof(sk_text_body),
                 "The card is set up with the PIN you entered.\n\nThere is no PIN recovery: a forgotten PIN means factory reset and loss of the card's secrets. The PUK is random and discarded.");
        sk_text_back_screen = UI_SK_HUB;
        sk_result_goto(UI_SK_TEXT);
        return;
    }
    if (sk_flow == SK_FLOW_HUB_CHANGE_PIN) {
        if (sk_card_change_pin(sk_pin_copy_b, sk_pin_copy, err, sizeof(err)) != 0) {
            sk_result_fail(err, UI_SK_HUB);
            return;
        }
        secure_zero(sk_pin_copy, sizeof(sk_pin_copy));
        secure_zero(sk_pin_copy_b, sizeof(sk_pin_copy_b));
        snprintf(sk_text_title, sizeof(sk_text_title), "PIN changed");
        snprintf(sk_text_body, sizeof(sk_text_body),
                 "The card PIN was changed. Secrets on the card were kept.\n\nUse the new PIN the next time. There is no PIN recovery.");
        sk_text_back_screen = UI_SK_HUB;
        sk_result_goto(UI_SK_TEXT);
        return;
    }
    if (sk_flow == SK_FLOW_HUB_RESET) {
        SkResetStep step;
        if (sk_card_factory_reset_step(sk_step > 0,
                                       sk_step < 0 ? nullptr : sk_pin_copy,
                                       &step, err, sizeof(err)) != 0) {
            sk_result_fail(err, UI_SK_HUB);
            return;
        }
        secure_zero(sk_pin_copy, sizeof(sk_pin_copy));
        sk_result.kind = 6;
        sk_result.reset = step;
        return;
    }
    sk_result_fail("Unknown card operation", UI_HOME);
}

static void sk_reset_cancel_to_text() {
    sk_flow = SK_FLOW_NONE;
    snprintf(sk_text_title, sizeof(sk_text_title), "Reset stopped");
    char where[96];
    if (sk_reset_tries >= 0)
        snprintf(where, sizeof(where), "Last prompt: %s, %d %s left.",
                 sk_reset_puk_stage ? "PUK" : "PIN", sk_reset_tries,
                 sk_reset_tries == 1 ? "try" : "tries");
    else
        snprintf(where, sizeof(where), "Card info in SeedKeeper hub shows the current PIN/PUK tries.");
    snprintf(sk_text_body, sizeof(sk_text_body),
             "Reset stopped. The card was not set up again or wiped unless a PUK entry had already completed.\n\n%s\n\nUse Card info in SeedKeeper hub for the current state. Choose Factory reset again to resume; on cards set up here the PUK is random and discarded, so finishing reset and setting the card up again is the recovery path.",
             where);
    sk_text_action_label[0] = 0;
    sk_text_action_cb = nullptr;
    sk_text_back_screen = UI_SK_HUB;
    sk_reset_puk_stage = false;
    sk_reset_tries = -1;
    ui_goto(UI_SK_TEXT);
}

static void sk_setup_start() {
    sk_clear_flow_secrets();
    sk_text_action_label[0] = 0;
    sk_text_action_cb = nullptr;
    sk_flow = SK_FLOW_HUB_SETUP;
    sk_step = 0;
    sk_pin_prepare(UI_SK_HUB, "New card PIN", "Choose 4-16 characters");
    ui_goto(UI_SK_PIN);
}

static void sk_apply_result(uint32_t gen) {
    if (gen != sk_work_current || sk_work_cancelled || gen != sk_work_gen) {
        sk_close_card_now(false);
        return;
    }
    bool maintenance = sk_flow == SK_FLOW_HUB_SETUP ||
                       sk_flow == SK_FLOW_HUB_CHANGE_PIN ||
                       sk_flow == SK_FLOW_HUB_RESET;
    if (maintenance && sk_result.kind != 5)
        sk_clear_flow_secrets();
    if (sk_result.kind == 1) {
        sk_fail(sk_result.err, sk_result.screen);
    } else if (sk_result.kind == 2) {
        ui_goto(sk_result.screen);
    } else if (sk_result.kind == 3) {
        /* Card load is applied on the UI thread only if still current. */
        bool ok = sk_card_load_apply(&sk_result.seed, sk_result.passphrase,
                                     sk_result.pass_len) == 0;
        seedqr_wipe(&sk_result.seed);
        secure_zero(sk_result.passphrase, sizeof(sk_result.passphrase));
        if (ok) ui_goto(UI_WALLET);
        else sk_fail("Could not load the card's seed", UI_SK_PIN);
    } else if (sk_result.kind == 4) {
        pending = sk_result.seed;
        seedqr_wipe(&sk_result.seed);
        new_words = 24;
        backup_existing = false;
        backup_menu = false;
        backup_kind = 0;
        backup_cancel = UI_NEW_SEED;
        ui_goto(UI_BACKUP_WARNING);
    } else if (sk_result.kind == 5) {
        ui_goto(UI_SK_CARD_CONFIRM);
    } else if (sk_result.kind == 6) {
        SkResetStep r = sk_result.reset;
        sk_clear_flow_secrets();
        if (r.done) {
            sk_flow = SK_FLOW_NONE;
            sk_reset_puk_stage = false;
            sk_reset_tries = -1;
            snprintf(sk_text_title, sizeof(sk_text_title), "Card reset");
            snprintf(sk_text_body, sizeof(sk_text_body),
                     "All secrets on the card were erased and the card is blank.\n\nThere is no PIN recovery. Set the card up again with a new PIN before storing anything on it.");
            sk_text_back_screen = UI_SK_HUB;
            snprintf(sk_text_action_label, sizeof(sk_text_action_label), "Set up card now");
            sk_text_action_cb = sk_setup_start;
            ui_goto(UI_SK_TEXT);
        } else if (r.aborted) {
            sk_flow = SK_FLOW_NONE;
            sk_reset_puk_stage = false;
            sk_reset_tries = -1;
            snprintf(sk_text_title, sizeof(sk_text_title), "Reset aborted");
            if (r.puk_stage)
                snprintf(sk_text_body, sizeof(sk_text_body),
                         "You entered the correct PUK. The card was not reset and the PIN was unblocked. Secrets on the card were kept.");
            else
                snprintf(sk_text_body, sizeof(sk_text_body),
                         "You entered the correct PIN. The card was not reset and its secrets were kept.");
            sk_text_action_label[0] = 0;
            sk_text_action_cb = nullptr;
            sk_text_back_screen = UI_SK_HUB;
            ui_goto(UI_SK_TEXT);
        } else {
            sk_flow = SK_FLOW_HUB_RESET;
            sk_step = r.puk_stage ? 1 : 0;
            sk_reset_puk_stage = r.puk_stage != 0;
            sk_reset_tries = r.tries_left;
            char title[40], hint[96];
            if (r.puk_stage) {
                if (r.tries_left >= 0)
                    snprintf(title, sizeof(title), "Reset PUK (%d left)", r.tries_left);
                else
                    snprintf(title, sizeof(title), "Reset PUK");
                snprintf(hint, sizeof(hint), "Enter a wrong PUK; correct PUK aborts.");
            } else {
                if (r.tries_left >= 0)
                    snprintf(title, sizeof(title), "Reset PIN (%d left)", r.tries_left);
                else
                    snprintf(title, sizeof(title), "Reset PIN");
                snprintf(hint, sizeof(hint), "Enter a wrong PIN; correct PIN aborts.");
            }
            sk_pin_prepare(UI_SK_HUB, title, hint);
            ui_goto(UI_SK_PIN);
        }
    }
}

static void sk_poll_cb(lv_timer_t *t) {
    if (!sk_work_done)
        return;
    lv_timer_delete(t);
    if (sk_poll_timer == t) sk_poll_timer = nullptr;
#if defined(GOLDFISH_NEXUS_TARGET) || defined(GOLDFISH_NEXUS_WORKERS)
    if (sk_thread_started) {
        pthread_join(sk_thread, nullptr);
        sk_thread_started = false;
    }
#endif
    sk_apply_result(sk_work_current);
}

#if defined(GOLDFISH_NEXUS_TARGET) || defined(GOLDFISH_NEXUS_WORKERS)
static void *sk_thread_fn(void *arg) {
    uint32_t gen = (uint32_t)(uintptr_t)arg;
    sk_work_fn(gen);
    secure_zero(sk_pin_copy, sizeof(sk_pin_copy));
    secure_zero(sk_pin_copy_b, sizeof(sk_pin_copy_b));
    if (sk_work_was_cancelled(gen))
        sk_card_close();   // UI zeroes the PIN after joining
    sk_work_done = true;
    return nullptr;
}
#endif

static void sk_start_work() {
#if defined(GOLDFISH_NEXUS_TARGET) || defined(GOLDFISH_NEXUS_WORKERS)
    if (sk_thread_started && !sk_work_done) {
        // Previous cancelled worker still owns the card: ask it to stop and
        // retry shortly (never wipe the PIN just typed).
        sk_card_cancel_work();
        if (sk_timer) lv_timer_delete(sk_timer);
        sk_timer = lv_timer_create(sk_busy_tick, 150, nullptr);
        lv_timer_set_repeat_count(sk_timer, 1);
        return;
    }
    if (sk_thread_started) {
        pthread_join(sk_thread, nullptr);
        sk_thread_started = false;
        sk_close_card_now(false);
    }
#endif
    memcpy(sk_pin_copy, sk_pin, sizeof(sk_pin_copy));
    if (sk_flow == SK_FLOW_HUB_CHANGE_PIN)
        memcpy(sk_pin_copy_b, sk_pin_first, sizeof(sk_pin_copy_b));
    else
        secure_zero(sk_pin_copy_b, sizeof(sk_pin_copy_b));
    secure_zero(sk_result.passphrase, sizeof(sk_result.passphrase));
    seedqr_wipe(&sk_result.seed);
    memset(&sk_result, 0, sizeof(sk_result));
    sk_work_done = false;
    sk_work_cancelled = false;
    sk_work_current = ++sk_work_gen;
    sk_card_reset_cancel();
#if defined(GOLDFISH_NEXUS_TARGET) || defined(GOLDFISH_NEXUS_WORKERS)
    if (pthread_create(&sk_thread, nullptr, sk_thread_fn,
                       (void *)(uintptr_t)sk_work_current) == 0) {
        sk_thread_started = true;
        sk_poll_timer = lv_timer_create(sk_poll_cb, 100, nullptr);
        return;
    }
#endif
    sk_work_fn(sk_work_current);
    secure_zero(sk_pin_copy, sizeof(sk_pin_copy));
    secure_zero(sk_pin_copy_b, sizeof(sk_pin_copy_b));
    sk_thread_started = false;
    sk_apply_result(sk_work_current);
}

static void sk_busy_tick(lv_timer_t *t) {
    if (sk_timer == t) sk_timer = nullptr;
    lv_timer_delete(t);
    if (ui_current() != UI_SK_BUSY) return;
    sk_start_work();
}

// --- error / text result ---------------------------------------------------
static void sk_error_back_cb(lv_event_t *) { ui_goto(sk_error_back); }
static void build_sk_error() {
    lv_obj_t *scr = screen();
    lv_obj_align(icon_badge(scr, ICON_WARNING, RED, RED_DIM, 64), LV_ALIGN_TOP_MID, 0, 44);
    lv_obj_align(text(scr, "Card error", &rethink_24, TEXT), LV_ALIGN_TOP_MID, 0, 126);
    lv_obj_t *p = para(scr, sk_err_text);
    lv_obj_align(p, LV_ALIGN_TOP_MID, 0, 166);
    place_bottom(btn_primary(scr, "Back", sk_error_back_cb));
    show(scr);
}
static void sk_text_done_cb(lv_event_t *) { ui_goto(sk_text_back_screen); }
static void sk_text_action_event(lv_event_t *) {
    void (*cb)() = sk_text_action_cb;
    if (cb) cb();
}
static void build_sk_text() {
    lv_obj_t *scr = screen();
    topbar(scr, sk_text_title, sk_text_done_cb);
    lv_obj_t *area = scroll_area(scr, BAR + 6);
    lv_obj_t *c = card(area, CW, LV_SIZE_CONTENT);
    lv_obj_set_style_pad_all(c, 14, 0);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, 0);
    lv_obj_t *p = text(c, sk_text_body, &inter_15, TEXT, LV_TEXT_ALIGN_LEFT);
    lv_label_set_long_mode(p, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(p, CW - 28);
    lv_obj_align(p, LV_ALIGN_TOP_LEFT, 0, 0);
    if (sk_text_action_cb && sk_text_action_label[0])
        place_bottom(btn_primary(scr, sk_text_action_label, sk_text_action_event));
    else
        place_bottom(btn_primary(scr, "Done", sk_text_done_cb));
    show(scr);
}

static void sk_card_confirm_cancel_cb(lv_event_t *) {
    sk_card_reject_identity();
    if (sk_flow == SK_FLOW_HUB_SETUP || sk_flow == SK_FLOW_HUB_CHANGE_PIN ||
        sk_flow == SK_FLOW_HUB_RESET) {
        sk_flow = SK_FLOW_NONE;
        sk_clear_flow_secrets();
        ui_goto(UI_SK_HUB);
        return;
    }
    ui_goto(sk_pin_back ? sk_pin_back : UI_SK_HUB);
}
static void sk_card_confirm_ok_cb(lv_event_t *) {
    sk_card_accept_identity();
    ui_goto(UI_SK_BUSY);
}
void ui_sk_card_confirm() {
    if (ui_current() == UI_SK_CARD_CONFIRM) sk_card_confirm_ok_cb(nullptr);
}
static void build_sk_card_confirm() {
    lv_obj_t *scr = screen();
    topbar(scr, "Check card", sk_card_confirm_cancel_cb);
    lv_obj_t *area = scroll_area(scr, BAR + 6);
    lv_obj_t *c = card(area, CW, LV_SIZE_CONTENT);
    lv_obj_set_style_pad_all(c, 14, 0);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, 0);
    lv_obj_t *p = text(c, sk_text_body, &inter_15, TEXT, LV_TEXT_ALIGN_LEFT);
    lv_label_set_long_mode(p, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(p, CW - 28);
    lv_obj_align(p, LV_ALIGN_TOP_LEFT, 0, 0);
    bottom_pair(btn_ghost(scr, "Cancel", sk_card_confirm_cancel_cb, nullptr, TEXT),
                btn_primary(scr, "Send PIN", sk_card_confirm_ok_cb));
    show(scr);
}

// --- flows / screens -------------------------------------------------------
static void sk_new_cb(lv_event_t *) {
    if (wallet_has_seed()) return;
    sk_card_ui_close();
    sk_clear_flow_secrets();
    sk_flow = SK_FLOW_NEW;
    sk_step = 0;
    sk_pin_prepare(UI_NEW_SEED, "SeedKeeper PIN", "Enter card PIN (4-16 characters)");
    ui_goto(UI_SK_PIN);
}
static void sk_load_cb(lv_event_t *) {
    if (wallet_has_seed()) return;
    sk_card_ui_close();
    sk_clear_flow_secrets();
    sk_flow = SK_FLOW_LOAD;
    sk_step = 0;
    sk_selected = -1;
    sk_pin_prepare(UI_NEW_SEED, "SeedKeeper PIN", "Enter card PIN (4-16 characters)");
    ui_goto(UI_SK_PIN);
}
static void sk_save_cb(lv_event_t *) {
    if (!wallet_has_seed()) return;
    sk_label_inited = false;
    backup_kind = 4;
    backup_menu = true;
    backup_cancel = UI_BACKUP_OPTIONS;
    ui_goto(UI_BACKUP_WARNING);
}

void ui_sk_choose_secret(int row) {
    if (ui_current() != UI_SK_LOAD_LIST) return;
    if (row < 0 || (size_t)row >= sk_mnemonic_count) return;
    sk_selected = sk_mnemonic_idx[row];
    sk_step = 1;
    ui_goto(UI_SK_BUSY);
}
static void sk_secret_row_cb(lv_event_t *e) {
    int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (ui_current() != UI_SK_LOAD_LIST || i < 0 || (size_t)i >= sk_mnemonic_count) return;
    ui_sk_choose_secret(i);
}

static void build_sk_load_list() {
    lv_obj_t *scr = screen();
    topbar(scr, "Choose secret", to_new_seed_cb);
    lv_obj_t *list = scroll_area(scr, BAR + 2);
    lv_obj_set_style_pad_bottom(list, M - 4, 0);
    if (sk_mnemonic_count == 0) {
        lv_obj_align(para(list, "No masterseed backups on the card."), LV_ALIGN_TOP_MID, 0, 20);
        show(scr);
        return;
    }
    const int RH = 52, STEP = RH + 1;
    lv_obj_t *c = card(list, CW, (int)sk_mnemonic_count * STEP - 1);
    lv_obj_set_style_pad_all(c, 0, 0);
    lv_obj_set_style_clip_corner(c, true, 0);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, 0);
    for (size_t k = 0; k < sk_mnemonic_count; k++) {
        int i = sk_mnemonic_idx[k];
        const kern_seedkeeper_header_t *h = &sk_headers[i];
        char label[SEEDKEEPER_MAX_LABEL + 16], sub[48];
        sk_header_label(h, label, sizeof(label));
        snprintf(sub, sizeof(sub), "id %04x · %s", h->id, sk_type_name(h->type));
        if (k) divider(c, (int)k * STEP - 1);
        lv_obj_t *r = list_row(c, nullptr, label, sub, sk_secret_row_cb, (void *)(intptr_t)k);
        lv_obj_set_height(r, RH);
        lv_obj_align(r, LV_ALIGN_TOP_MID, 0, (int)k * STEP);
    }
    show(scr);
}

// --- maintenance hub -------------------------------------------------------
static void sk_hub_identify_cb(lv_event_t *) {
    sk_card_ui_close();
    sk_clear_flow_secrets();
    sk_flow = SK_FLOW_HUB_IDENTIFY;
    sk_step = 0;
    ui_goto(UI_SK_BUSY);
}
static void sk_hub_list_cb(lv_event_t *) {
    if (sk_card_logged_in()) {
        sk_flow = SK_FLOW_HUB_LIST;
        sk_step = 0;
        ui_goto(UI_SK_BUSY);
        return;
    }
    sk_card_ui_close();
    sk_clear_flow_secrets();
    sk_flow = SK_FLOW_HUB_LIST;
    sk_step = 0;
    sk_pin_prepare(UI_SK_HUB, "SeedKeeper PIN", "Enter card PIN (4-16 characters)");
    ui_goto(UI_SK_PIN);
}
static void sk_hub_info_cb(lv_event_t *) {
    if (sk_card_logged_in()) {
        sk_flow = SK_FLOW_HUB_INFO;
        sk_step = 0;
        ui_goto(UI_SK_BUSY);
        return;
    }
    sk_card_ui_close();
    sk_clear_flow_secrets();
    sk_flow = SK_FLOW_HUB_INFO;
    sk_step = 0;
    sk_pin_prepare(UI_SK_HUB, "SeedKeeper PIN", "Enter card PIN (4-16 characters)");
    ui_goto(UI_SK_PIN);
}
static void sk_hub_setup_cb(lv_event_t *) {
    sk_card_ui_close();
    sk_setup_start();
}
static void sk_hub_change_pin_cb(lv_event_t *) {
    sk_card_ui_close();
    sk_clear_flow_secrets();
    sk_flow = SK_FLOW_HUB_CHANGE_PIN;
    sk_step = 0;
    sk_pin_prepare(UI_SK_HUB, "Current PIN", "Wrong current PIN burns one try");
    ui_goto(UI_SK_PIN);
}
static void sk_reset_confirmed();
static void sk_reset_confirm2();
static void sk_reset_confirm1();
static void sk_hub_reset_cb(lv_event_t *) {
    sk_card_ui_close();
    sk_clear_flow_secrets();
    sk_reset_confirm1();
}
static void sk_reset_confirm1() {
    ask("Factory reset card?",
        "This erases all secrets on the card: burn the PIN tries, then send a wrong PUK. You can stop before the PUK entry.",
        "Continue", sk_reset_confirm2, true);
}
static void sk_reset_confirm2() {
    ask("Really reset card?",
        "All secrets on the card will be permanently lost. The card can be set up again afterwards. Continue?",
        "Reset card", sk_reset_confirmed, true);
}
static void sk_reset_confirmed() {
    sk_clear_flow_secrets();
    sk_flow = SK_FLOW_HUB_RESET;
    sk_step = -1; /* probe GET_STATUS first, then prompt the derived stage */
    sk_reset_puk_stage = false;
    sk_reset_tries = -1;
    sk_pin_prepare(UI_SK_HUB, "Reset", "Reading the card");
    ui_goto(UI_SK_BUSY);
}
static void sk_hub_back_cb(lv_event_t *) {
    sk_flow = SK_FLOW_NONE;
    sk_clear_flow_secrets();
    ui_goto(UI_HOME_MENU);
}
static void build_sk_hub() {
    lv_obj_t *scr = screen();
    topbar(scr, "SeedKeeper", sk_hub_back_cb);
    lv_obj_t *list = lv_obj_create(scr);
    lv_obj_remove_style_all(list);
    lv_obj_set_size(list, W, H - BAR);
    lv_obj_align(list, LV_ALIGN_TOP_MID, 0, BAR);
    lv_obj_set_style_pad_hor(list, M, 0);
    lv_obj_set_style_pad_top(list, 2, 0);
    lv_obj_set_style_pad_bottom(list, M, 0);
    lv_obj_set_style_pad_row(list, 10, 0);
    lv_obj_set_flex_flow(list, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_scroll_dir(list, LV_DIR_VER);
    lv_obj_set_style_width(list, 3, LV_PART_SCROLLBAR);
    lv_obj_set_style_bg_color(list, TEXT_3, LV_PART_SCROLLBAR);
    lv_obj_set_style_bg_opa(list, LV_OPA_COVER, LV_PART_SCROLLBAR);
    const int RH = 48, STEP = RH + 1;
    lv_obj_t *c = card(list, CW, 6 * STEP - 1);
    lv_obj_set_style_pad_all(c, 0, 0);
    lv_obj_set_style_clip_corner(c, true, 0);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, 0);
    struct Row { const char *icon, *title, *sub; lv_event_cb_t cb; };
    const Row rows[] = {
        {ICON_SHIELD, "Identify card", "Check ID/Fingerprint", sk_hub_identify_cb},
        {ICON_WALLET, "Secrets", "List, inspect, delete", sk_hub_list_cb},
        {ICON_HASH, "Card info", "Status and memory", sk_hub_info_cb},
        {ICON_CHECK_CIRCLE, "Set up card", "Blank card: choose PIN", sk_hub_setup_cb},
        {ICON_KEY, "Change PIN", "Keep secrets; new PIN", sk_hub_change_pin_cb},
        {ICON_TRASH, "Factory reset", "Wipe all secrets (v0.2)", sk_hub_reset_cb},
    };
    for (int i = 0; i < 6; i++) {
        if (i) divider(c, i * STEP - 1);
        lv_obj_t *r = list_row(c, rows[i].icon, rows[i].title, rows[i].sub, rows[i].cb, nullptr);
        lv_obj_set_height(r, RH);
        lv_obj_align(r, LV_ALIGN_TOP_MID, 0, i * STEP);
    }
    lv_obj_t *note = para(list, "Cards are trusted. Enter the PIN before tapping the card.", &inter_13, TEXT_3);
    lv_obj_set_width(note, CW);
    show(scr);
}

// hub secret list / properties / delete
static void sk_secrets_back_cb(lv_event_t *) { ui_goto(UI_SK_HUB); }
static void sk_secret_pick_cb(lv_event_t *e) {
    int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (ui_current() != UI_SK_SECRETS || i < 0 || (size_t)i >= sk_header_count) return;
    sk_selected = i;
    ui_goto(UI_SK_SECRET);
}
static void build_sk_secrets() {
    lv_obj_t *scr = screen();
    topbar(scr, "Secrets", sk_secrets_back_cb);
    lv_obj_t *list = scroll_area(scr, BAR + 2);
    lv_obj_set_style_pad_bottom(list, M - 4, 0);
    if (sk_header_count == 0) {
        lv_obj_align(para(list, "No secrets on the card."), LV_ALIGN_TOP_MID, 0, 20);
        show(scr);
        return;
    }
    const int RH = 52, STEP = RH + 1;
    lv_obj_t *c = card(list, CW, (int)sk_header_count * STEP - 1);
    lv_obj_set_style_pad_all(c, 0, 0);
    lv_obj_set_style_clip_corner(c, true, 0);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, 0);
    for (size_t k = 0; k < sk_header_count; k++) {
        const kern_seedkeeper_header_t *h = &sk_headers[k];
        char label[SEEDKEEPER_MAX_LABEL + 16], sub[48];
        sk_header_label(h, label, sizeof(label));
        snprintf(sub, sizeof(sub), "id %04x · %s", h->id, sk_type_name(h->type));
        if (k) divider(c, (int)k * STEP - 1);
        lv_obj_t *r = list_row(c, nullptr, label, sub, sk_secret_pick_cb, (void *)(intptr_t)k);
        lv_obj_set_height(r, RH);
        lv_obj_align(r, LV_ALIGN_TOP_MID, 0, (int)k * STEP);
    }
    show(scr);
}
static void sk_secrets_back_from_props_cb(lv_event_t *) { ui_goto(UI_SK_SECRETS); }
static void sk_delete_confirmed() {
    if (sk_selected < 0 || (size_t)sk_selected >= sk_header_count) return;
    sk_delete_id = sk_headers[sk_selected].id;
    sk_flow = SK_FLOW_HUB_DELETE;
    sk_step = 0;
    ui_goto(UI_SK_BUSY);
}
static void sk_delete_cb(lv_event_t *) {
    if (sk_selected < 0 || (size_t)sk_selected >= sk_header_count) return;
    const kern_seedkeeper_header_t *h = &sk_headers[sk_selected];
    char label[SEEDKEEPER_MAX_LABEL + 16], body[220];
    sk_header_label(h, label, sizeof(label));
    snprintf(body, sizeof(body), "Secret %04x\n%s\n\nThis cannot be undone.", h->id, label);
    ask("Delete secret?", body, "Delete", sk_delete_confirmed, true);
}
static void build_sk_secret() {
    lv_obj_t *scr = screen();
    topbar(scr, "Secret", sk_secrets_back_from_props_cb);
    if (sk_selected < 0 || (size_t)sk_selected >= sk_header_count) {
        lv_obj_align(para(scr, "Secret not found"), LV_ALIGN_TOP_MID, 0, 80);
        show(scr);
        return;
    }
    const kern_seedkeeper_header_t *h = &sk_headers[sk_selected];
    char id[16], label[SEEDKEEPER_MAX_LABEL + 16], fp[2 * SEEDKEEPER_FINGERPRINT_SIZE + 1];
    char plain[16], secure[16];
    snprintf(id, sizeof(id), "%04x", h->id);
    sk_header_label(h, label, sizeof(label));
    for (size_t i = 0; i < SEEDKEEPER_FINGERPRINT_SIZE; i++)
        snprintf(fp + 2 * i, sizeof(fp) - 2 * i, "%02x", h->fingerprint[i]);
    snprintf(plain, sizeof(plain), "%u", h->export_nbplain);
    snprintf(secure, sizeof(secure), "%u", h->export_nbsecure);
    const KvRow rows[] = {
        {"id", id, TEXT, false},
        {"type", sk_type_name(h->type), TEXT, true},
        {"subtype", sk_subtype_name(h->type, h->subtype), TEXT, true},
        {"label", label, TEXT, true},
        {"export", sk_rights_name(h->export_rights), TEXT, true},
        {"plain exports", plain, TEXT, true},
        {"secure exports", secure, TEXT, true},
        {"fingerprint", fp, TEXT, true},
    };
    lv_obj_t *area = scroll_area(scr, BAR + 4);
    lv_obj_t *card = kv_card(area, rows, sizeof(rows) / sizeof(rows[0]));
    lv_obj_align(card, LV_ALIGN_TOP_MID, 0, 0);
    place_bottom(btn_danger(scr, "Delete secret", sk_delete_cb));
    show(scr);
}



// Scripted-flow entry points (same actions as the on-screen rows).
void ui_sk_begin_load() { sk_load_cb(nullptr); }
void ui_sk_begin_new() { sk_new_cb(nullptr); }
void ui_sk_begin_save() { sk_save_cb(nullptr); }
void ui_sk_hub_begin() { ui_goto(UI_SK_HUB); }
void ui_sk_hub_identify() { sk_hub_identify_cb(nullptr); }
void ui_sk_hub_list() { sk_hub_list_cb(nullptr); }
void ui_sk_hub_info() { sk_hub_info_cb(nullptr); }
void ui_sk_hub_setup() { sk_hub_setup_cb(nullptr); }
void ui_sk_hub_change_pin() { sk_hub_change_pin_cb(nullptr); }
void ui_sk_hub_reset() { sk_hub_reset_cb(nullptr); }
void ui_sk_cancel() { sk_busy_cancel_cb(nullptr); }
void ui_sk_secret_open(int index) {
    if (ui_current() != UI_SK_SECRETS || index < 0 || (size_t)index >= sk_header_count) return;
    sk_selected = index;
    ui_goto(UI_SK_SECRET);
}

// ---------------------------------------------------------------- navigation
// Making or entering a seed: only while none is loaded.
static bool seed_entry_screen(UiScreen s) {
    return s == UI_NEW_SEED || s == UI_ENTROPY_DICE || s == UI_ENTROPY_COINS || s == UI_ENTROPY_SUSPECT ||
           s == UI_ENTER_WORDS ||
           s == UI_PAGE_FOUND || s == UI_PAGE_READING || s == UI_PAGE_REVIEW || s == UI_PAGE_WORD;
}
// New seed's warning, words and Seed ready, and the QR card for the loaded seed.
static bool backup_screen(UiScreen s) {
    return s == UI_BACKUP_WARNING || s == UI_BACKUP_WORDS || s == UI_BACKUP_QR || s == UI_BACKUP_NUMBERS ||
           s == UI_BACKUP_DISK || s == UI_BACKUP_PUNCH_INTRO || s == UI_BACKUP_PUNCH ||
           s == UI_BACKUP_OPTIONS ||
           s == UI_BACKUP_BLOCK || s == UI_BACKUP_SCAN || s == UI_SEED_READY || s == UI_CHILD_READY ||
           s == UI_CHILD_EXPORT || s == UI_CHILD_QR;
}

// ---------------------------------------------------------------- brightness
// Drag down from the top edge, on any screen: a panel with a brightness slider
// slides over it. Tap below it or drag it back up to close. RAM only, like
// everything else: full brightness again after unplugging.
constexpr int BRIGHT_MIN = 1;      // low enough that a webcam doesn't overexpose a QR in a dim room
constexpr int BRIGHT_EDGE = 24;    // a drag must start this close to the top
constexpr int BRIGHT_PULL = 32;    // and come down this far
constexpr int BRIGHT_H = 92;
// The slider has no padding to keep its knob inside the track: padding would
// also start the fill 14px in, a notch at the track's left end. Instead its
// value stops half a knob short of each end; the setting maps to that stretch.
constexpr int BRIGHT_SL_H = 28, BRIGHT_SPAN = 1000;
constexpr int BRIGHT_LO = BRIGHT_SPAN * (BRIGHT_SL_H / 2) / CW, BRIGHT_HI = BRIGHT_SPAN - BRIGHT_LO;
static lv_obj_t *bright_scrim, *bright_panel;
static lv_obj_t *saver;   // the screensaver, see below
static bool bright_closing;
static lv_point_t pull_from;
static lv_timer_t *pull_timer;
// The screensaver's level (or the setting, if lower), and the least the open
// brightness panel shows itself at: a setting too dark to see in daylight can
// always be undone, and takes effect when the panel closes.
constexpr int BRIGHT_SEEN = 10;

static void apply_backlight() {
    if (saver) return platform_backlight(LV_MIN(brightness, BRIGHT_SEEN));
    platform_backlight(bright_scrim ? LV_MAX(brightness, BRIGHT_SEEN) : brightness);
}

// The slider is quadratic, so the dim end (where a webcam reads a QR in a dark
// room) gets a fair share of its length: 1 to 5% is the first fifth.
static int bright_from_slider(int c) {
    float t = float(c - BRIGHT_LO) / (BRIGHT_HI - BRIGHT_LO);
    return BRIGHT_MIN + int(lroundf((100 - BRIGHT_MIN) * t * t));
}

static int bright_to_slider(int b) {
    return BRIGHT_LO + int(lroundf(sqrtf(float(b - BRIGHT_MIN) / (100 - BRIGHT_MIN)) * (BRIGHT_HI - BRIGHT_LO)));
}

static void bright_slider_cb(lv_event_t *e) {
    lv_obj_t *sl = (lv_obj_t *)lv_event_get_target(e);
    int v = lv_slider_get_value(sl), c = LV_CLAMP(BRIGHT_LO, v, BRIGHT_HI);
    if (c != v) lv_slider_set_value(sl, c, LV_ANIM_OFF);
    brightness = bright_from_slider(c);
    apply_backlight();
}

static void bright_slide(void *o, int32_t v) { lv_obj_set_y((lv_obj_t *)o, v); }
static void bright_closed(lv_anim_t *) {
    lv_obj_delete(bright_scrim);
    bright_scrim = bright_panel = nullptr;
    bright_closing = false;
    apply_backlight();
}

// Dragged back up: close.
static void bright_push_cb(lv_event_t *e) {
    static int32_t from;
    lv_point_t p;
    lv_indev_get_point(lv_indev_active(), &p);
    if (lv_event_get_code(e) == LV_EVENT_PRESSED) from = p.y;
    else if (from - p.y > BRIGHT_PULL / 2) {
        lv_indev_wait_release(lv_indev_active());
        ui_brightness_panel(false);
    }
}

void ui_brightness_panel(bool open) {
    if (open == (bright_scrim != nullptr) || bright_closing) return;
    lv_anim_t a;
    lv_anim_init(&a);
    lv_anim_set_exec_cb(&a, bright_slide);
    lv_anim_set_duration(&a, 160);
    if (!open) {
        lv_anim_set_var(&a, bright_panel);
        lv_anim_set_values(&a, lv_obj_get_y(bright_panel), -BRIGHT_H - 16);
        lv_anim_set_completed_cb(&a, bright_closed);
        bright_closing = true;   // one close only; taps meanwhile still land on the scrim
        lv_anim_start(&a);
        return;
    }
    bright_scrim = lv_obj_create(lv_layer_top());
    apply_backlight();
    lv_obj_remove_style_all(bright_scrim);
    lv_obj_set_size(bright_scrim, LV_PCT(100), LV_PCT(100));
    lv_obj_set_style_bg_color(bright_scrim, lv_color_black(), 0);
    lv_obj_set_style_bg_opa(bright_scrim, LV_OPA_50, 0);
    lv_obj_add_flag(bright_scrim, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_remove_flag(bright_scrim, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_event_cb(bright_scrim, [](lv_event_t *) { ui_brightness_panel(false); }, LV_EVENT_CLICKED, nullptr);

    bright_panel = lv_obj_create(bright_scrim);
    lv_obj_remove_style_all(bright_panel);
    // Taller than shown by its radius, which sits off screen: only the bottom is rounded.
    lv_obj_set_size(bright_panel, LV_PCT(100), BRIGHT_H + 16);
    lv_obj_set_style_pad_top(bright_panel, 16, 0);
    lv_obj_set_style_bg_color(bright_panel, SURFACE, 0);
    lv_obj_set_style_bg_opa(bright_panel, LV_OPA_COVER, 0);
    lv_obj_set_style_radius(bright_panel, 16, 0);
    lv_obj_add_flag(bright_panel, LV_OBJ_FLAG_CLICKABLE);         // taps on it don't close it
    lv_obj_remove_flag(bright_panel, LV_OBJ_FLAG_SCROLLABLE);      // a scroll would eat the swipe up
    lv_obj_add_event_cb(bright_panel, bright_push_cb, LV_EVENT_PRESSED, nullptr);
    lv_obj_add_event_cb(bright_panel, bright_push_cb, LV_EVENT_PRESSING, nullptr);

    lv_obj_align(caption(bright_panel, "BRIGHTNESS"), LV_ALIGN_TOP_MID, 0, 12);
    lv_obj_t *sl = lv_slider_create(bright_panel);
    lv_obj_remove_style_all(sl);
    lv_obj_set_size(sl, CW, BRIGHT_SL_H);
    lv_slider_set_range(sl, 0, BRIGHT_SPAN);
    lv_slider_set_value(sl, bright_to_slider(brightness), LV_ANIM_OFF);
    lv_obj_set_style_bg_color(sl, SURFACE_2, LV_PART_MAIN);
    lv_obj_set_style_bg_opa(sl, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_radius(sl, 14, LV_PART_MAIN);
    lv_obj_set_style_bg_color(sl, ACCENT_DIM, LV_PART_INDICATOR);
    lv_obj_set_style_bg_opa(sl, LV_OPA_COVER, LV_PART_INDICATOR);
    lv_obj_set_style_radius(sl, 14, LV_PART_INDICATOR);
    lv_obj_set_style_bg_color(sl, ACCENT, LV_PART_KNOB);
    lv_obj_set_style_bg_opa(sl, LV_OPA_COVER, LV_PART_KNOB);
    lv_obj_set_style_radius(sl, LV_RADIUS_CIRCLE, LV_PART_KNOB);
    lv_obj_set_style_pad_all(sl, 2, LV_PART_KNOB);
    lv_obj_set_ext_click_area(sl, 12);
    lv_obj_add_event_cb(sl, bright_slider_cb, LV_EVENT_VALUE_CHANGED, nullptr);
    lv_obj_align(sl, LV_ALIGN_TOP_MID, 0, 36);
    lv_obj_t *grip = lv_obj_create(bright_panel);                // says: drag back up
    lv_obj_remove_style_all(grip);
    lv_obj_remove_flag(grip, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_size(grip, 36, 4);
    lv_obj_set_style_radius(grip, 2, 0);
    lv_obj_set_style_bg_color(grip, TEXT_3, 0);
    lv_obj_set_style_bg_opa(grip, LV_OPA_COVER, 0);
    lv_obj_align(grip, LV_ALIGN_BOTTOM_MID, 0, -8);

    lv_anim_set_var(&a, bright_panel);
    lv_anim_set_values(&a, -BRIGHT_H - 16, -16);
    lv_anim_start(&a);
}

// A touch that starts at the top edge is followed until it comes down far
// enough or lets go, whatever screen is under it: a scrolling list or a button
// would otherwise take the drag for itself. (LVGL tells an input device's
// callbacks about the press, not the movement, so a timer follows it.)
static void pull_tick(lv_timer_t *t) {
    lv_indev_t *in = (lv_indev_t *)lv_timer_get_user_data(t);
    lv_point_t p;
    lv_indev_get_point(in, &p);
    bool down = lv_indev_get_state(in) == LV_INDEV_STATE_PRESSED;
    int dy = p.y - pull_from.y, dx = LV_ABS(p.x - pull_from.x);
    bool sideways = dx > dy && dx > BRIGHT_PULL / 2;
    if (down && !sideways && dy < BRIGHT_PULL) return;
    lv_timer_delete(t);
    pull_timer = nullptr;
    if (!down || sideways || bright_scrim) return;
    lv_indev_reset(in, nullptr);       // whatever was pressed doesn't get a click
    lv_indev_wait_release(in);
    ui_brightness_panel(true);
}

static void pull_cb(lv_event_t *e) {
    lv_indev_t *in = (lv_indev_t *)lv_event_get_target(e);
    lv_indev_get_point(in, &pull_from);
    if (pull_from.y >= BRIGHT_EDGE || bright_scrim || saver || pull_timer) return;
    pull_timer = lv_timer_create(pull_tick, 15, in);
}

// ---------------------------------------------------------------- settings / about / analyze

static void fmt_timeout(uint32_t ms, char *buf, size_t cap) {
    unsigned sec = ms / 1000;
    if (!sec) snprintf(buf, cap, "Off");
    else if (sec % 60 == 0) snprintf(buf, cap, "%u min", sec / 60);
    else snprintf(buf, cap, "%u sec", sec);
}

static const uint16_t saver_choices[] = {0, 60, 120, 180, 240, 300};
static const uint16_t session_choices[] = {0, 120, 180, 240, 300, 360, 420, 480, 540, 600};

static void settings_back_cb(lv_event_t *) { ui_goto(UI_HOME_MENU); }
static void settings_sub_back_cb(lv_event_t *) { ui_goto(UI_SETTINGS); }
static void settings_brightness_cb(lv_event_t *);
static void settings_saver_cb(lv_event_t *);
static void settings_session_cb(lv_event_t *);

static void build_settings() {
    lv_obj_t *scr = screen();
    topbar(scr, "Settings", settings_back_cb);
    char b1[16], b2[16], b3[16];
    snprintf(b1, sizeof(b1), "%d%%", brightness);
    fmt_timeout(saver_idle_ms, b2, sizeof(b2));
    fmt_timeout(session_timeout_ms, b3, sizeof(b3));
    const int RH = 56, STEP = RH + 1;
    lv_obj_t *c = card(scr, CW, 3 * STEP - 1);
    lv_obj_set_style_pad_all(c, 0, 0);
    lv_obj_set_style_clip_corner(c, true, 0);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, BAR + 2);
    struct Row { const char *title, *sub; lv_event_cb_t cb; };
    const Row rows[] = {
        {"Screen brightness", b1, settings_brightness_cb},
        {"Screensaver", b2, settings_saver_cb},
        {"Session timeout", b3, settings_session_cb},
    };
    for (int i = 0; i < 3; i++) {
        if (i) divider(c, i * STEP - 1);
        lv_obj_t *r = list_row(c, nullptr, rows[i].title, rows[i].sub, rows[i].cb, nullptr);
        lv_obj_set_height(r, RH);
        lv_obj_align(r, LV_ALIGN_TOP_MID, 0, i * STEP);
    }
    lv_obj_align(para(scr, "Settings live in RAM only and reset when the seed is forgotten or the phone powers off.",
                      &inter_13, TEXT_3), LV_ALIGN_TOP_MID, 0, BAR + 2 + 3 * STEP + 10);
    show(scr);
}

static lv_obj_t *set_bright_lbl;
static void brightness_slider_cb(lv_event_t *e) {
    int v = (int)lv_slider_get_value((lv_obj_t *)lv_event_get_target(e));
    if (v < BRIGHT_MIN) v = BRIGHT_MIN;
    brightness = v;
    char b[16];
    snprintf(b, sizeof(b), "%d%%", brightness);
    lv_label_set_text(set_bright_lbl, b);
    apply_backlight();
}
static void build_settings_brightness() {
    lv_obj_t *scr = screen();
    topbar(scr, "Brightness", settings_sub_back_cb);
    set_bright_lbl = text(scr, "", &rethink_32, TEXT);
    lv_obj_align(set_bright_lbl, LV_ALIGN_TOP_MID, 0, BAR + 30);
    char b[16];
    snprintf(b, sizeof(b), "%d%%", brightness);
    lv_label_set_text(set_bright_lbl, b);
    lv_obj_t *sl = lv_slider_create(scr);
    lv_obj_set_width(sl, CW);
    lv_obj_align(sl, LV_ALIGN_TOP_MID, 0, BAR + 96);
    lv_slider_set_range(sl, BRIGHT_MIN, 100);
    lv_slider_set_value(sl, brightness, LV_ANIM_OFF);
    lv_obj_set_style_bg_color(sl, SURFACE_2, LV_PART_MAIN);
    lv_obj_set_style_bg_opa(sl, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_bg_color(sl, TEXT, LV_PART_INDICATOR);
    lv_obj_set_style_bg_color(sl, ACCENT, LV_PART_KNOB);
    lv_obj_add_event_cb(sl, brightness_slider_cb, LV_EVENT_VALUE_CHANGED, nullptr);
    lv_obj_align(para(scr, "Drag to set the panel brightness. The default is 50%.",
                      &inter_13, TEXT_3), LV_ALIGN_TOP_MID, 0, BAR + 126);
    show(scr);
}
static void settings_brightness_cb(lv_event_t *) { ui_goto(UI_SETTINGS_BRIGHTNESS); }

static void saver_option_cb(lv_event_t *e) {
    uint16_t sec = (uint16_t)(intptr_t)lv_event_get_user_data(e);
    saver_idle_ms = (uint32_t)sec * 1000;
    if (!saver_idle_ms && ui_screensaver_active()) ui_screensaver(false);
    lv_display_trigger_activity(nullptr);
    ui_goto(UI_SETTINGS);
}
static void session_option_cb(lv_event_t *e) {
    uint16_t sec = (uint16_t)(intptr_t)lv_event_get_user_data(e);
    session_timeout_ms = (uint32_t)sec * 1000;
    lv_display_trigger_activity(nullptr);
    ui_goto(UI_SETTINGS);
}

static void build_settings_saver() {
    lv_obj_t *scr = screen();
    topbar(scr, "Screensaver", settings_sub_back_cb);
    lv_obj_t *list = scroll_area(scr, BAR + 2);
    lv_obj_set_style_pad_bottom(list, M, 0);
    uint32_t cur = saver_idle_ms / 1000;
    uint32_t sess = session_timeout_ms / 1000;
    uint16_t vals[6];
    int n = 0;
    for (size_t i = 0; i < sizeof(saver_choices) / sizeof(*saver_choices); i++) {
        uint16_t v = saver_choices[i];
        bool valid = v == 0 || sess == 0 || (uint32_t)v + 60 <= sess;
        if (valid || v == cur) vals[n++] = v;
    }
    const int RH = 48, STEP = RH + 1;
    lv_obj_t *c = card(list, CW, n * STEP - 1);
    lv_obj_set_style_pad_all(c, 0, 0);
    lv_obj_set_style_clip_corner(c, true, 0);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, 0);
    for (int i = 0; i < n; i++) {
        if (i) divider(c, i * STEP - 1);
        char t[16];
        fmt_timeout(vals[i] * 1000u, t, sizeof(t));
        lv_obj_t *r = list_row(c, nullptr, t, vals[i] == cur ? "In use" : nullptr,
                               saver_option_cb, (void *)(intptr_t)vals[i]);
        lv_obj_set_height(r, RH);
        lv_obj_align(r, LV_ALIGN_TOP_MID, 0, i * STEP);
    }
    show(scr);
}
static void settings_saver_cb(lv_event_t *) { ui_goto(UI_SETTINGS_SCREENSAVER); }

static void build_settings_session() {
    lv_obj_t *scr = screen();
    topbar(scr, "Session timeout", settings_sub_back_cb);
    lv_obj_t *list = scroll_area(scr, BAR + 2);
    lv_obj_set_style_pad_bottom(list, M, 0);
    uint32_t cur = session_timeout_ms / 1000;
    uint32_t saver = saver_idle_ms / 1000;
    uint16_t vals[10];
    int n = 0;
    for (size_t i = 0; i < sizeof(session_choices) / sizeof(*session_choices); i++) {
        uint16_t v = session_choices[i];
        bool valid = v == 0 || saver == 0 || v >= saver + 60;
        if (valid || v == cur) vals[n++] = v;
    }
    const int RH = 48, STEP = RH + 1;
    lv_obj_t *c = card(list, CW, n * STEP - 1);
    lv_obj_set_style_pad_all(c, 0, 0);
    lv_obj_set_style_clip_corner(c, true, 0);
    lv_obj_align(c, LV_ALIGN_TOP_MID, 0, 0);
    for (int i = 0; i < n; i++) {
        if (i) divider(c, i * STEP - 1);
        char t[16];
        fmt_timeout(vals[i] * 1000u, t, sizeof(t));
        lv_obj_t *r = list_row(c, nullptr, t, vals[i] == cur ? "In use" : nullptr,
                               session_option_cb, (void *)(intptr_t)vals[i]);
        lv_obj_set_height(r, RH);
        lv_obj_align(r, LV_ALIGN_TOP_MID, 0, i * STEP);
    }
    show(scr);
}
static void settings_session_cb(lv_event_t *) { ui_goto(UI_SETTINGS_SESSION); }

void ui_settings_set_session_timeout(unsigned seconds) {
    session_timeout_ms = (uint32_t)seconds * 1000u;
    lv_display_trigger_activity(nullptr);
}
unsigned ui_settings_session_timeout() { return session_timeout_ms / 1000u; }

// --- About / Analyze Device ---
static void about_back_cb(lv_event_t *) { ui_goto(UI_HOME_MENU); }

// Analyze Device worker (pthread on target; immediate weak fallback on host).
static lv_obj_t *analyze_body;
static lv_obj_t *about_area;
static lv_timer_t *analyze_timer;
static volatile bool analyze_done;
static device_verify_result_t analyze_res;
#if defined(GOLDFISH_NEXUS_TARGET) || defined(GOLDFISH_NEXUS_WORKERS)
static pthread_t analyze_thread;
static bool analyze_thread_started;
#endif

static void analyze_work() {
    memset(&analyze_res, 0, sizeof(analyze_res));
    if (device_verify_measure)
        (void)device_verify_measure(&analyze_res);
    analyze_done = true;
}
#if defined(GOLDFISH_NEXUS_TARGET) || defined(GOLDFISH_NEXUS_WORKERS)
static void *analyze_thread_fn(void *) {
    analyze_work();
    return nullptr;
}
#endif

static void analyze_text(lv_obj_t *col, const char *s, const lv_font_t *f, lv_color_t c) {
    if (!s || !s[0]) return;
    lv_obj_t *l = text(col, s, f, c, LV_TEXT_ALIGN_LEFT);
    lv_obj_set_width(l, CW - 8);
    lv_label_set_long_mode(l, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_align(l, LV_TEXT_ALIGN_LEFT, 0);
}

static void analyze_hash(lv_obj_t *col, const char *name, const uint8_t sha[32]) {
    bool zero = true;
    for (int i = 0; i < 32; i++) if (sha[i]) { zero = false; break; }
    char words[160] = "";
    if (!zero && device_verify_words4) {
        char w1[32] = "", w2[32] = "", w3[32] = "", w4[32] = "";
        device_verify_words4(sha, w1, w2, w3, w4);
        snprintf(words, sizeof(words), "%s %s %s %s", w1, w2, w3, w4);
    }
    char head[192];
    if (zero) snprintf(head, sizeof(head), "%s: unavailable", name);
    else snprintf(head, sizeof(head), "%s:\n%s", name, words);
    analyze_text(col, head, &inter_15, zero ? TEXT_3 : TEXT);
    if (zero) return;
    static const char HEX[] = "0123456789abcdef";
    char hex[96];
    size_t o = 0;
    memcpy(hex + o, "sha256: ", 8); o += 8;
    for (int b = 0; b < 32; b++) {
        if (b && b % 4 == 0) hex[o++] = ' ';
        hex[o++] = HEX[sha[b] >> 4];
        hex[o++] = HEX[sha[b] & 15];
    }
    hex[o] = 0;
    analyze_text(col, hex, &inter_13, TEXT_2);
}

static void analyze_render() {
    lv_obj_clean(analyze_body);
    lv_obj_t *col = lv_obj_create(analyze_body);
    lv_obj_remove_style_all(col);
    lv_obj_set_width(col, CW);
    lv_obj_set_height(col, LV_SIZE_CONTENT);
    lv_obj_set_flex_flow(col, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(col, 10, 0);
    lv_obj_set_style_pad_bottom(col, M, 0);
    analyze_text(col, analyze_res.unlocked == 1 ? "Bootloader: unlocked"
                              : analyze_res.unlocked == 0 ? "Bootloader: locked"
                                                          : "Bootloader: unknown",
                 &inter_15, TEXT_2);
    analyze_text(col, "Kernel:", &inter_15, TEXT_3);
    analyze_text(col, analyze_res.uname_a[0] ? analyze_res.uname_a : "unavailable", &inter_15, TEXT_2);
    analyze_text(col, "Device fingerprint (also shown on Power off page) represent the aggregate state of the device. Please see documentation for details.",
                 &inter_15, TEXT_3);
    if (!analyze_res.ok) {
        analyze_text(col, "Measurement incomplete: the partition table or a measured partition failed validation.",
                     &inter_15, RED);
    } else {
        analyze_hash(col, "Device fingerprint", analyze_res.global_sha);
        analyze_hash(col, "Recovery (logical)", analyze_res.recovery_logical_sha);
        analyze_hash(col, "Boot (logical)", analyze_res.boot_logical_sha);
    }
    lv_obj_t *scr = lv_obj_get_screen(analyze_body);
    lv_obj_update_layout(scr);
    if (about_area) lv_obj_scroll_to_y(about_area, 0, LV_ANIM_OFF);
}

static void analyze_poll_cb(lv_timer_t *) {
    if (!analyze_done) return;
    if (analyze_timer) { lv_timer_delete(analyze_timer); analyze_timer = nullptr; }
#if defined(GOLDFISH_NEXUS_TARGET) || defined(GOLDFISH_NEXUS_WORKERS)
    if (analyze_thread_started) { pthread_join(analyze_thread, nullptr); analyze_thread_started = false; }
#endif
    analyze_render();
}

bool ui_analyze_ready() { return analyze_done && analyze_timer == nullptr; }

static void analyze_stop() {
    if (analyze_timer) { lv_timer_delete(analyze_timer); analyze_timer = nullptr; }
#if defined(GOLDFISH_NEXUS_TARGET) || defined(GOLDFISH_NEXUS_WORKERS)
    if (analyze_thread_started) { pthread_join(analyze_thread, nullptr); analyze_thread_started = false; }
#endif
    analyze_done = false;
    analyze_body = nullptr;
}

static void analyze_start(lv_obj_t *body) {
    analyze_body = body;
    analyze_text(body, "Measuring flash partitions...", &inter_15, TEXT_2);
    lv_obj_update_layout(lv_obj_get_screen(body));
    analyze_done = false;
#if defined(GOLDFISH_NEXUS_TARGET) || defined(GOLDFISH_NEXUS_WORKERS)
    analyze_thread_started = pthread_create(&analyze_thread, nullptr, analyze_thread_fn, nullptr) == 0;
    if (!analyze_thread_started) analyze_work();
#else
    analyze_work();
#endif
    analyze_timer = lv_timer_create(analyze_poll_cb, 100, nullptr);
}

static void build_about() {
    lv_obj_t *scr = screen();
    topbar(scr, "About", about_back_cb);
    /* The whole page scrolls: header (logo, version, battery), then the
     * Analyze Device section at the end. */
    lv_obj_t *area = lv_obj_create(scr);
    lv_obj_remove_style_all(area);
    lv_obj_set_size(area, W, H - M - (BAR + 2));
    lv_obj_set_style_pad_hor(area, M, 0);
    lv_obj_align(area, LV_ALIGN_TOP_MID, 0, BAR + 2);
    about_area = area;
    lv_obj_set_scroll_dir(area, LV_DIR_VER);
    lv_obj_set_style_pad_bottom(area, M, 0);
    lv_obj_set_style_pad_right(area, 0, LV_PART_SCROLLBAR);
    lv_obj_set_style_width(area, 3, LV_PART_SCROLLBAR);
    lv_obj_set_style_bg_color(area, TEXT_3, LV_PART_SCROLLBAR);
    lv_obj_set_style_bg_opa(area, LV_OPA_COVER, LV_PART_SCROLLBAR);

    lv_obj_t *col = lv_obj_create(area);
    lv_obj_remove_style_all(col);
    lv_obj_set_width(col, CW);
    lv_obj_set_height(col, LV_SIZE_CONTENT);
    lv_obj_set_flex_flow(col, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_flex_align(col, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_START);
    lv_obj_set_style_pad_row(col, 10, 0);
    lv_obj_align(col, LV_ALIGN_TOP_MID, 0, 0);

    lv_obj_t *logo = lv_image_create(col);
    lv_image_set_src(logo, &goldfish_logo);
    text(col, "goldfish", &rethink_24, TEXT);
    text(col, "Sign and forget.", &inter_15, TEXT_2);
    char ver[64];
    snprintf(ver, sizeof(ver), "Version %s", FW_VERSION);
    lv_obj_t *ver_l = text(col, ver, &inter_15, TEXT_3, LV_TEXT_ALIGN_CENTER);
    lv_obj_set_width(ver_l, CW);
    lv_label_set_long_mode(ver_l, LV_LABEL_LONG_WRAP);
#ifdef FW_COMMIT
    if (FW_COMMIT[0]) {
        char com[64];
        snprintf(com, sizeof(com), "commit %s", FW_COMMIT);
        lv_obj_t *com_l = text(col, com, &inter_13, TEXT_3, LV_TEXT_ALIGN_CENTER);
        lv_obj_set_width(com_l, CW);
        lv_label_set_long_mode(com_l, LV_LABEL_LONG_WRAP);
    }
#endif
    char batt[64];
    if (battery_state_line(batt, sizeof(batt)))
        text(col, batt, &inter_15, TEXT_3);

    /* Analyze Device section (worker + render in analyze_start/render). */
    lv_obj_t *sec = lv_obj_create(col);
    lv_obj_remove_style_all(sec);
    lv_obj_set_width(sec, CW);
    lv_obj_set_height(sec, LV_SIZE_CONTENT);
    lv_obj_set_flex_flow(sec, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(sec, 10, 0);
    analyze_start(sec);
    lv_obj_update_layout(scr);
    lv_obj_scroll_to_y(area, 0, LV_ANIM_OFF);
    show(scr);
}

// ---------------------------------------------------------------- screensaver
// A minute untouched on Home or Wallet: the goldfish swims about, with the
// backlight at BRIGHT_SEEN (or the setting, if lower), which also hides the fingerprint. A tap brings the screen back and does nothing else.
constexpr int FISH_W = 84, FISH_H = 48, N_BUBBLES = 8;
// Where the fish swims (its top-left corner); bubbles go up off the screen.
constexpr int X_MIN = 8, X_MAX = W - FISH_W - 8, Y_MIN = 40, Y_MAX = H - FISH_H - 60;
static lv_timer_t *saver_timer, *idle_timer;
static lv_obj_t *saver_fish, *saver_thought, *saver_thought_l;
static struct Bubble { lv_obj_t *o; float x, y; int phase; } bubbles[N_BUBBLES];
static float fish_x, fish_y, fish_ty;
static int fish_dir;   // -1 swims left (the logo's own way), +1 right
static uint32_t saver_t0, saver_last, next_bubble, next_thought, thought_until;
static int thought_i;
// Goldfish memory meets bitcoin. One line each at inter_13, and nothing the device doesn't do.
static const char *const thoughts[] = {
    "Blub.",
    "Don't trust. Verify.",
    "Where was I?",
    "Not your keys... wait, whose?",
    "21 million bubbles. Max.",
    "Ooh, a castle!",
    "Tick tock, next block.",
    "Did I have a seed just now?",
    "Stay humble. Blow bubbles.",
    "Few understand. I forgot.",
    "Low time preference: 3 sec.",
    "No Wi-Fi. Just water.",
    "Unplug me and I forget.",
    "Sign and... what was it?",
};

// The logo turned to face right: the same pixels, each row reversed (RGB565 plane, then alpha).
// Built on the heap while the screensaver is up and freed when it closes, so the
// 12 KB are free again for reading words; without the memory the fish keeps facing left.
constexpr size_t FISH_BYTES = FISH_W * FISH_H * 3;
static uint8_t *fish_right_map;
static lv_image_dsc_t fish_right;
static const lv_image_dsc_t *fish_facing(int dir) {
    if (dir < 0 || goldfish_logo.header.w != FISH_W || goldfish_logo.header.h != FISH_H ||
        goldfish_logo.data_size != FISH_BYTES)
        return &goldfish_logo;
    if (!fish_right_map) {
        if (!(fish_right_map = (uint8_t *)malloc(FISH_BYTES))) return &goldfish_logo;
        const uint8_t *src = goldfish_logo.data;
        uint8_t *rgb = fish_right_map, *a = fish_right_map + FISH_W * FISH_H * 2;
        for (int y = 0; y < FISH_H; y++)
            for (int x = 0; x < FISH_W; x++) {
                int from = y * FISH_W + (FISH_W - 1 - x), to = y * FISH_W + x;
                rgb[to * 2] = src[from * 2];
                rgb[to * 2 + 1] = src[from * 2 + 1];
                a[to] = src[FISH_W * FISH_H * 2 + from];
            }
        fish_right = goldfish_logo;
        fish_right.data = fish_right_map;
    }
    return &fish_right;
}

static bool reached(uint32_t now, uint32_t at) { return (int32_t)(now - at) >= 0; }

static float wave(uint32_t t, int ms_per_turn, int phase_deg = 0) {
    return lv_trigo_sin((int16_t)((t % ms_per_turn) * 360 / ms_per_turn + phase_deg)) / 32767.0f;
}

static void saver_tick(lv_timer_t *) {
    uint32_t now = lv_tick_get(), t = now - saver_t0;
    float dt = LV_MIN(now - saver_last, 100u);
    saver_last = now;

    // Swim to one side, turn, and wander up and down on the way.
    fish_x += fish_dir * 0.03f * dt;
    if ((fish_dir > 0 && fish_x > X_MAX) || (fish_dir < 0 && fish_x < X_MIN)) {
        fish_dir = -fish_dir;
        lv_image_set_src(saver_fish, fish_facing(fish_dir));
        fish_ty = lv_rand(Y_MIN, Y_MAX);
    }
    fish_y += (fish_ty - fish_y) * 0.0015f * dt;
    float bob = 4 * wave(t, 2000);
    lv_obj_set_pos(saver_fish, (int)fish_x, (int)(fish_y + bob));
    lv_image_set_rotation(saver_fish, (int)(fish_dir * 30 * wave(t, 2000, 90)));   // nose follows the bob

    // Bubbles from the mouth, wobbling up.
    int mouth_x = fish_dir > 0 ? (int)fish_x + FISH_W - 8 : (int)fish_x + 8;
    if (reached(now, next_bubble)) {
        for (Bubble &b : bubbles) {
            if (!lv_obj_has_flag(b.o, LV_OBJ_FLAG_HIDDEN)) continue;
            int d = lv_rand(3, 7);
            lv_obj_set_size(b.o, d, d);
            b.x = mouth_x - d / 2;
            b.y = fish_y + bob + FISH_H / 3;
            b.phase = lv_rand(0, 359);
            lv_obj_remove_flag(b.o, LV_OBJ_FLAG_HIDDEN);
            break;
        }
        next_bubble = now + lv_rand(700, 2200);
    }
    for (Bubble &b : bubbles) {
        if (lv_obj_has_flag(b.o, LV_OBJ_FLAG_HIDDEN)) continue;
        b.y -= 0.035f * dt;
        if (b.y < -12) { lv_obj_add_flag(b.o, LV_OBJ_FLAG_HIDDEN); continue; }
        lv_obj_set_pos(b.o, (int)(b.x + 2 * wave(t, 1400, b.phase)), (int)b.y);
    }

    // Now and then, a thought, in a bubble over the fish.
    if (reached(now, next_thought)) {
        lv_label_set_text(saver_thought_l, thoughts[thought_i++ % (sizeof(thoughts) / sizeof(*thoughts))]);
        lv_obj_remove_flag(saver_thought, LV_OBJ_FLAG_HIDDEN);
        thought_until = now + 3000;
        next_thought = now + 10000;
    }
    if (reached(now, thought_until)) lv_obj_add_flag(saver_thought, LV_OBJ_FLAG_HIDDEN);
    lv_obj_update_layout(saver_thought);
    int tw = lv_obj_get_width(saver_thought), th = lv_obj_get_height(saver_thought);
    int ty = (int)fish_y - th - 6;
    if (ty < 4) ty = (int)fish_y + FISH_H + 6;
    lv_obj_set_pos(saver_thought, LV_CLAMP(4, (int)fish_x + FISH_W / 2 - tw / 2, W - tw - 4), ty);
}

static lv_obj_t *saver_part(lv_obj_t *o) {
    lv_obj_remove_flag(o, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_remove_flag(o, LV_OBJ_FLAG_SCROLLABLE);
    return o;
}

bool ui_screensaver_active() { return saver != nullptr; }
void ui_screensaver(bool open) {
    if (open == (saver != nullptr)) return;
    if (!open) {
        lv_timer_delete(saver_timer);
        saver_timer = nullptr;
        lv_obj_delete(saver);
        saver = saver_fish = saver_thought = nullptr;
        free(fish_right_map);   // nothing shows it now
        fish_right_map = nullptr;
        apply_backlight();
        return;
    }
    saver = lv_obj_create(lv_layer_top());
    lv_obj_remove_style_all(saver);
    lv_obj_set_size(saver, W, H);
    lv_obj_set_style_bg_opa(saver, LV_OPA_COVER, 0);
    lv_obj_set_style_bg_color(saver, BG, 0);
    lv_obj_remove_flag(saver, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(saver, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_event_cb(saver, [](lv_event_t *) {
        lv_indev_wait_release(lv_indev_active());   // the tap only wakes the screen
        ui_screensaver(false);
    }, LV_EVENT_PRESSED, nullptr);

    for (Bubble &b : bubbles) {
        b.o = saver_part(lv_obj_create(saver));
        lv_obj_remove_style_all(b.o);
        lv_obj_set_style_radius(b.o, LV_RADIUS_CIRCLE, 0);
        lv_obj_set_style_border_width(b.o, 1, 0);
        lv_obj_set_style_border_color(b.o, lv_color_hex(0xB9C4CA), 0);
        lv_obj_add_flag(b.o, LV_OBJ_FLAG_HIDDEN);
    }

    fish_dir = -1;
    fish_x = X_MAX;
    fish_y = fish_ty = (Y_MIN + Y_MAX) / 2;
    saver_fish = saver_part(lv_image_create(saver));
    lv_image_set_src(saver_fish, fish_facing(fish_dir));
    lv_image_set_pivot(saver_fish, FISH_W / 2, FISH_H / 2);

    saver_thought = saver_part(lv_obj_create(saver));
    lv_obj_remove_style_all(saver_thought);
    lv_obj_set_size(saver_thought, LV_SIZE_CONTENT, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_color(saver_thought, SURFACE, 0);
    lv_obj_set_style_bg_opa(saver_thought, LV_OPA_COVER, 0);
    lv_obj_set_style_border_width(saver_thought, 1, 0);
    lv_obj_set_style_border_color(saver_thought, BORDER, 0);
    lv_obj_set_style_radius(saver_thought, 12, 0);
    lv_obj_set_style_pad_hor(saver_thought, 10, 0);
    lv_obj_set_style_pad_ver(saver_thought, 5, 0);
    saver_thought_l = text(saver_thought, "", &inter_13, TEXT);
    lv_obj_add_flag(saver_thought, LV_OBJ_FLAG_HIDDEN);

    saver_t0 = saver_last = lv_tick_get();
    next_bubble = saver_t0 + 300;
    next_thought = saver_t0 + 2000;
    thought_i = 0;
    saver_tick(nullptr);
#ifdef GOLDFISH_NEXUS_TARGET
    saver_timer = lv_timer_create(saver_tick, 60, nullptr);   // ~17 fps: halves idle redraw cost
#else
    saver_timer = lv_timer_create(saver_tick, 30, nullptr);
#endif
    apply_backlight();
}

static bool scan_camera_page() {
    return current == UI_SCAN_SEED || current == UI_SCAN || current == UI_BACKUP_SCAN ||
           current == UI_PAGE_FOUND || current == UI_PAGE_READING;
}

// Screensaver time on a camera page: close the camera page at once (this
// also stops camd / lets it quiesce promptly), then engage the screensaver
// on Home/Wallet destinations.  This bounds total camera power instead of
// streaming until the 5-minute session timeout.
static void close_camera_for_saver() {
    if ((current == UI_SCAN_SEED || current == UI_PAGE_READING || current == UI_PAGE_FOUND) && (page_timer || page_still)) {
        page_flow_wipe();
        ui_goto(UI_HOME);
    } else if (current == UI_SCAN_SEED || current == UI_SCAN || current == UI_BACKUP_SCAN) {
        scan_back_cb(nullptr);
    } else {
        return;
    }
    if (current == UI_HOME || current == UI_WALLET)
        ui_screensaver(true);
}

static void idle_tick(lv_timer_t *) {
    uint32_t inactive = lv_display_get_inactive_time(nullptr);
    if (session_timeout_ms && inactive >= session_timeout_ms) {
        ui_wipe_and_power_off();
        return;
    }
    if (saver || bright_scrim) return;
    if (saver_idle_ms && inactive >= saver_idle_ms) {
        if (scan_camera_page()) {
            close_camera_for_saver();
            return;
        }
        if (current == UI_HOME || current == UI_WALLET) ui_screensaver(true);
    }
}

// Physical power button (Nexus main loop / simulator tests):
// short press <400 ms fast-forwards the screensaver idle counter to 0 on
// Home/Wallet (the normal saver path engages; a tap still wakes); long press
// >=400 ms opens the PowerOff page from anywhere.  No lock/wipe on short press.
void ui_power_button_short() {
    if (saver) { lv_display_trigger_activity(nullptr); ui_screensaver(false); return; }
    if (scan_camera_page()) { close_camera_for_saver(); return; }
    lv_display_trigger_activity(nullptr);
    if (current == UI_HOME || current == UI_WALLET) ui_screensaver(true);
}
void ui_power_button_long() {
    lv_display_trigger_activity(nullptr);
    if (current == UI_POWER_OFF) return;
    power_off_back = current;
    ui_goto(UI_POWER_OFF);
}

void ui_goto(UiScreen s) {
    ask_close();
    if (s != UI_SK_TEXT) {
        sk_text_action_label[0] = 0;
        sk_text_action_cb = nullptr;
    }
    addr_qr_full_close();
    ui_screensaver(false);
    if (sk_timer) { lv_timer_delete(sk_timer); sk_timer = nullptr; }
    if (s != UI_SK_BUSY && sk_poll_timer) { lv_timer_delete(sk_poll_timer); sk_poll_timer = nullptr; }
    // A card session lives only inside its SeedKeeper result/list screens; a
    // new PIN screen or any normal screen closes and scrubs it.
    bool sk_keep = s == UI_SK_BUSY || s == UI_SK_LOAD_LIST || s == UI_SK_SECRETS ||
                   s == UI_SK_SECRET || s == UI_SK_ERROR || s == UI_SK_TEXT ||
                   s == UI_SK_CARD_CONFIRM;
    if (!sk_keep)
        sk_card_ui_close();
    if (ui_current() == UI_PAGE_REVIEW) page_review_y = lv_obj_get_scroll_y(page_review_list);
    // (Words found shows preview_buf: the photo, kept there; scanning stopped before it)
    // Reading words keeps the camera on: a camera just woken gave blank frames, and the
    // sharp picture comes right after the still (the reading step stops it).
    if (s != UI_SCAN_SEED && s != UI_SCAN && s != UI_BACKUP_SCAN && s != UI_PAGE_FOUND) scan_stop(s != UI_PAGE_READING);
    if (s != UI_PASSPHRASE) pass_wipe();
    if (s != UI_EXPORT_XPUB && s != UI_MULTISIG_KEY) key_details = false;
    if (s != UI_PASSPHRASE && s != UI_SCAN) pass_from_scan = false;
    // Load multisig's scanner comes back to Multisig only within that flow (not after a transaction).
    if (s != UI_SCAN && s != UI_MULTISIG && s != UI_PASSPHRASE && s != UI_MULTISIG_OPTIONS) ms_scan = false;
    // A scanned descriptor that wasn't confirmed on its screen is never used.
    if (s != UI_MULTISIG && !ms_confirmed) multisig_clear();
    if (s == UI_MULTISIG && !multisig_loaded()) s = UI_WALLET;
    // The new seed lives only inside its own flow: leaving it wipes everything.
    if (!seed_entry_screen(s) && !backup_screen(s)) new_seed_wipe();
    bool needs_pending = backup_screen(s) && s != UI_BACKUP_BLOCK && s != UI_BACKUP_SCAN;
    bool needs_qr = s == UI_BACKUP_BLOCK || s == UI_BACKUP_SCAN;
    if ((needs_pending && !pending.len) || (needs_qr && (!pending.len || !qr_n))) { new_seed_wipe(); s = UI_HOME; }
    if (s != UI_VERIFY_RESULT && verify_timer) { lv_timer_delete(verify_timer); verify_timer = nullptr; }
    if (s != UI_PAGE_READING && page_timer) { lv_timer_delete(page_timer); page_timer = nullptr; }
    if (s != UI_PSBT_SIGNED && anim_timer) { lv_timer_delete(anim_timer); anim_timer = nullptr; }
    if (s != UI_ABOUT) analyze_stop();
    if (s != UI_POWER_OFF) power_stop();
    bool neutral = s == UI_HOME_MENU || s == UI_POWER_OFF || s == UI_SK_PIN ||
                   s == UI_SETTINGS || s == UI_SETTINGS_BRIGHTNESS || s == UI_SETTINGS_SCREENSAVER ||
                   s == UI_SETTINGS_SESSION || s == UI_ABOUT ||
                   s == UI_SK_BUSY || s == UI_SK_ERROR || s == UI_SK_TEXT ||
                   s == UI_SK_LOAD_LIST || s == UI_SK_LABEL || s == UI_SK_HUB ||
                   s == UI_SK_SECRETS || s == UI_SK_SECRET ||
                   s == UI_SK_CARD_CONFIRM;
    bool no_seed_yet = s == UI_HOME || s == UI_UPDATE || s == UI_SCAN_SEED || seed_entry_screen(s);
    if (!neutral) {
        if (!no_seed_yet && !backup_screen(s) && !wallet_has_seed()) s = UI_HOME;
        if (no_seed_yet && wallet_has_seed()) { new_seed_wipe(); s = UI_WALLET; }
    }
    current = s;
    orient(kb_landscape && (s == UI_ENTER_WORDS || s == UI_PASSPHRASE));
    switch (s) {
        case UI_HOME: build_home(); break;
        case UI_SCAN_SEED: build_scan(SCAN_SEED); break;
        case UI_WALLET: build_wallet(); break;
        case UI_PASSPHRASE: build_passphrase(); break;
        case UI_WALLET_OPTIONS: build_wallet_options(); break;
        case UI_SCAN: build_scan(SCAN_WALLET); break;
        case UI_VERIFY_RESULT: build_verify(); break;
        case UI_EXPORT_XPUB: build_export_xpub(); break;
        case UI_ADDRESSES: build_addresses(); break;
        case UI_NETWORK: build_network(); break;
        case UI_WIPE_CONFIRM: build_wipe_confirm(); break;
        case UI_PSBT_ERROR: build_psbt_error(); break;
        case UI_PSBT_OVERVIEW: build_psbt_overview(); break;
        case UI_PSBT_OUTPUT: build_psbt_output(); break;
        case UI_PSBT_SIGN: build_psbt_sign(); break;
        case UI_PSBT_SIGNED: build_psbt_signed(); break;
        case UI_NEW_SEED: build_new_seed(); break;
        case UI_ENTROPY_DICE: build_entropy(true); break;
        case UI_ENTROPY_COINS: build_entropy(false); break;
        case UI_ENTROPY_SUSPECT: build_entropy_suspect(); break;
        case UI_ENTER_WORDS: build_enter_words(); break;
        case UI_BACKUP_WARNING: build_backup_warning(); break;
        case UI_BACKUP_WORDS: build_backup_words(); break;
        case UI_BACKUP_OPTIONS: build_backup_options(); break;
        case UI_BACKUP_NUMBERS: build_backup_numbers(); break;
        case UI_BACKUP_DISK: build_backup_disk(); break;
        case UI_BACKUP_PUNCH_INTRO: build_punch_intro(); break;
        case UI_BACKUP_PUNCH: build_punch(); break;
        case UI_SEED_READY: build_seed_ready(); break;
        case UI_BACKUP_QR: build_backup_qr(); break;
        case UI_BACKUP_BLOCK: build_backup_block(); break;
        case UI_BACKUP_SCAN: build_scan(SCAN_CONFIRM); break;
        case UI_CHILD_INDEX: build_child_index(); break;
        case UI_CHILD_READY: build_child_ready(); break;
        case UI_CHILD_EXPORT: build_child_export(); break;
        case UI_CHILD_QR: build_child_qr(); break;
        case UI_MULTISIG: build_multisig(); break;
        case UI_MULTISIG_OPTIONS: build_multisig_options(); break;
        case UI_MULTISIG_KEY: build_multisig_key(); break;
        case UI_PAGE_FOUND: build_page_found(); break;
        case UI_PAGE_READING: build_page_reading(); break;
        case UI_PAGE_REVIEW: build_page_review(); break;
        case UI_PAGE_WORD: build_page_word(); break;
        case UI_UPDATE: build_update(); break;
        case UI_HOME_MENU: build_home_menu(); break;
        case UI_POWER_OFF: build_power_off(); break;
        case UI_SK_PIN: build_sk_pin(); break;
        case UI_SK_BUSY: build_sk_busy(); break;
        case UI_SK_ERROR: build_sk_error(); break;
        case UI_SK_TEXT: build_sk_text(); break;
        case UI_SK_LOAD_LIST: build_sk_load_list(); break;
        case UI_SK_LABEL: build_sk_label(); break;
        case UI_SK_HUB: build_sk_hub(); break;
        case UI_SK_SECRETS: build_sk_secrets(); break;
        case UI_SK_SECRET: build_sk_secret(); break;
        case UI_SETTINGS: build_settings(); break;
        case UI_SETTINGS_BRIGHTNESS: build_settings_brightness(); break;
        case UI_SETTINGS_SCREENSAVER: build_settings_saver(); break;
        case UI_SETTINGS_SESSION: build_settings_session(); break;
        case UI_ABOUT: build_about(); break;
        case UI_SK_CARD_CONFIRM: build_sk_card_confirm(); break;
    }
    apply_backlight();
    loading_hide();   // after the build: Seed ready's PBKDF2 would otherwise count as the cover's fade time
}

#ifdef GOLDFISH_BARE_SHELL
// Dev-shell hook (ui_cmd "scroll <dy>"): scroll the current screen's
// scrollable area, for scripted screenshots and device diagnostics.
static lv_obj_t *dev_find_scroll(lv_obj_t *o) {
    if (!o) return nullptr;
    if (lv_obj_has_flag(o, LV_OBJ_FLAG_SCROLLABLE) &&
        (lv_obj_get_scroll_bottom(o) > 0 || lv_obj_get_scroll_top(o) > 0))
        return o;
    uint32_t n = lv_obj_get_child_count(o);
    for (uint32_t i = 0; i < n; i++) {
        lv_obj_t *r = dev_find_scroll(lv_obj_get_child(o, i));
        if (r) return r;
    }
    return nullptr;
}
void ui_dev_scroll(int dy) {
    lv_obj_t *o = (current == UI_ABOUT && about_area) ? about_area
                                                     : dev_find_scroll(lv_screen_active());
    if (o) lv_obj_scroll_by(o, 0, dy, LV_ANIM_OFF);
}
#endif

UiScreen ui_current() { return current; }

void ui_build() {
    for (lv_indev_t *in = lv_indev_get_next(nullptr); in; in = lv_indev_get_next(in)) {
        if (lv_indev_get_type(in) != LV_INDEV_TYPE_POINTER) continue;
        lv_indev_add_event_cb(in, pull_cb, LV_EVENT_PRESSED, nullptr);
    }
    idle_timer = lv_timer_create(idle_tick, 500, nullptr);
    ui_goto(UI_HOME);
}
