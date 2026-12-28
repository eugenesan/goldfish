#pragma once
#include <stddef.h>
#include <stdint.h>

// QR decoding of grayscale camera frames with quirc. The platform (board camera
// or simulator image loader) supplies frames; the app only sees decoded payloads.

// QR encoding modes, as quirc numbers them (QUIRC_DATA_TYPE_*).
#define QR_MODE_NUMERIC 1
#define QR_MODE_ALPHA   2
#define QR_MODE_BYTE    4
#define QR_MODE_KANJI   8

struct QrPayload {
    uint8_t data[3072];     // enough for a single-frame base64 PSBT
    size_t len;
    int mode;               // QR_MODE_*: the highest mode of the QR's segments
};

bool qrscan_init(int width, int height);
// Decode one 8-bit grayscale frame (width*height bytes). Returns true and fills
// `out` if a QR code was found and decoded.
bool qrscan_frame(const uint8_t *gray, QrPayload *out);
// QR finder patterns (the three corner squares) seen in the last frame, decoded or not.
int qrscan_finders();
// The last frame's QR code, read or not, as its four corners in the frame
// (x, y each, around the code): the scan screens draw its outline. The code
// that was read, else the first one seen. False if the frame held none.
bool qrscan_outline(int xy[8]);
void qrscan_free();
#ifdef GOLDFISH_NEXUS_TARGET
// Native preview: present the latest sensor-orientation square
// frame straight into the framebuffer preview rect (kern-style direct
// blit, integrated with the LVGL flush so LVGL overlays stay visible).
// rects are flat logical x,y,w,h overlay rects restored over the picture.
// platform_camera_frame returns the raw square frame on this target; the
// pointer stays valid until the next camera call / platform_camera_stop.
void platform_camera_preview_active(bool active);
void platform_camera_preview_overlays(const int *rects, int nrects);
bool platform_camera_preview_present(const uint8_t *frame, int width,
                                     int height);
// True while camd's autofocus sweep is running (its lens moves make the
// preview change, and AE must hold still so it doesn't abort the sweep).
bool platform_camera_sweeping();
#endif

// Platform hook: return the latest grayscale frame, or nullptr if none is ready.
// Implemented in src/board (camera) and src/sim (image files).
const uint8_t *platform_camera_frame(int *width, int *height);
// Platform hook: why no frame is coming, as one short line for the scan screen;
// nullptr while the camera works. The board has no serial log to print it to.
const char *platform_camera_error();
// Platform hook: scanning ended. Stop the camera and wipe its frame buffer.
void platform_camera_stop();
// Platform hooks for reading a whole handwritten page (page_reader.h), in two
// pictures of the same view taken while the user holds still:
// - platform_camera_still: what the preview showed (only that: the user framed
//   the page by it), grayscale, *width x *height, enough to find the words.
//   The simulator: the camera image file, at most 500 pixels on its longer
//   side. The board: the middle 240x180 rows of its last frame. Kept until
//   platform_camera_still_free(), which wipes it; once done with the picture
//   the app may write over *room bytes from it (at least width x height:
//   reading a page keeps its strips there).
// - platform_camera_band: rows [y0, y0 + rows) of a fresh picture of the
//   still's view CAM_ZOOM times as large (width * CAM_ZOOM wide), into buf:
//   the board can't hold all of it, so the words' strips are cut band by band.
//   Works after platform_camera_stop (it wakes the camera; stop it again
//   after). False if no picture came.  The Nexus target renders bands from
//   its full 1080x1080 frame at 4x (960x720): 24-word pages have only ~9 px
//   word height in the 240x180 still, and the 4x band keeps the strip
//   source sharp without changing the board's 2x contract.
#ifdef GOLDFISH_NEXUS_TARGET
#define CAM_ZOOM 4
#else
#define CAM_ZOOM 2
#endif
uint8_t *platform_camera_still(int *width, int *height, size_t *room);
bool platform_camera_band(int y0, int rows, uint8_t *buf);
void platform_camera_still_free();
// Platform hook: Scan seed holds a seed still (a SeedQR or a written page), so
// auto exposure may go up to 40ms there; other scans keep it short for
// animated QRs. The board only; a no-op in sim and web.
void platform_camera_long_exposure(bool on);
// Platform hook: manual AE/AF trigger (tap on the scanner picture outside the
// zoom chip). The Nexus adapter requests a fresh camd autofocus sweep and
// re-runs auto exposure; other targets no-op.
void platform_camera_trigger();
// Platform hook: Scan QR's 2x zoom, for a code too fine for the whole view:
// while on, platform_camera_frame gives the middle of the view at twice the
// size (still 240x180). The simulator and the browser ignore it.
void platform_camera_zoom(bool on);
// Platform hook: turn the camera's picture around (180 degrees), for a camera
// module that sits the other way up from the one in Waveshare's kit. Kept in
// RAM until unplugged. The simulator and the browser ignore it.
void platform_camera_rotate();
// Platform hook: battery state for the Home/Wallet indicator and About
// page.  Returns false (percent stays -1) when no battery gauge is
// available on this target; *charging means external power is attached
// and the gauge is not reporting absent (kern's bolt rule).
bool platform_battery_state(int *percent, bool *charging);
// Platform hook: external USB/charger power attached right now (sampled
// synchronously by the power-off page for its warning).
bool platform_charger_connected();
// Platform hook: in light too dim for one frame (the board, at its highest
// gain; the Nexus at high analog gain too), make the still the mean of
// several, waited for (up to ~0.9s on the Nexus, ~0.4s on the board: call it
// from a timer, not a tap, with the user told to hold still). True if it did:
// then the bands would be as noisy as one frame, and the app cuts the strips
// from the still instead. False in sim and web, unless SIM_DIM is set (to
// test that path).
bool platform_camera_still_average();

#ifdef GOLDFISH_NEXUS_TARGET
// Nexus single-frame page capture: burst-capture a few native frames, keep
// the sharpest one rendered as the full-resolution 4:3 viewfinder band (the
// same view the preview showed, normally 1080x810), and keep it until
// platform_camera_page_frame_free() or platform_camera_stop() scrubs it.
// Compared with still+band on the RAM-limited board this is one frozen frame:
// boxes and strips share its coordinate system, with no later hand movement.
uint8_t *platform_camera_page_frame(int *width, int *height, size_t *room);
void platform_camera_page_frame_free();
#endif
