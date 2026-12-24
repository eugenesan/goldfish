#include "qrscan.h"
#include <string.h>
#include <quirc.h>
#include <quirc_internal.h>   // num_capstones: finder patterns seen

static_assert(QR_MODE_NUMERIC == QUIRC_DATA_TYPE_NUMERIC && QR_MODE_ALPHA == QUIRC_DATA_TYPE_ALPHA &&
              QR_MODE_BYTE == QUIRC_DATA_TYPE_BYTE && QR_MODE_KANJI == QUIRC_DATA_TYPE_KANJI, "quirc's modes");

static struct quirc *q;
static int qw, qh;
static int finders;
static bool located;
static int outline[8];

bool qrscan_init(int width, int height) {
    if (!q) q = quirc_new();
    if (!q) return false;
    qw = width; qh = height;
    return quirc_resize(q, width, height) >= 0;
}

bool qrscan_frame(const uint8_t *gray, QrPayload *out) {
    // static: quirc_data holds an 8.9KB payload, too big for the stack; the
    // e2e memory-scrub test also looks up this symbol under qrscan_frame.
    static struct quirc_code code;
    static struct quirc_data data;
    if (!q) return false;
    int w, h;
    uint8_t *img = quirc_begin(q, &w, &h);
    memcpy(img, gray, size_t(w) * h);
    quirc_end(q);
    finders = q->num_capstones;

    bool found = false;
    int n = quirc_count(q);
    located = n > 0;
    for (int i = 0; i < n && !found; i++) {
        quirc_extract(q, i, &code);
        bool read = quirc_decode(&code, &data) == QUIRC_SUCCESS && size_t(data.payload_len) <= sizeof(out->data);
        if (read || i == 0)   // the outline: the code read, else the first one seen
            for (int c = 0; c < 4; c++) { outline[2 * c] = code.corners[c].x; outline[2 * c + 1] = code.corners[c].y; }
        if (read) {
            memcpy(out->data, data.payload, data.payload_len);
            out->len = data.payload_len;
            out->mode = data.data_type;
            found = true;
        }
        // quirc_data can hold a seed, and quirc_code the QR's squares: wipe both
        volatile uint8_t *v = (volatile uint8_t *)&data;
        for (size_t k = 0; k < sizeof(data); k++) v[k] = 0;
        v = (volatile uint8_t *)&code;
        for (size_t k = 0; k < sizeof(code); k++) v[k] = 0;
    }
    // the frame buffer holds a picture of the QR; clear it too
    memset(img, 0, size_t(w) * h);
    return found;
}

int qrscan_finders() { return q ? finders : 0; }
bool qrscan_outline(int xy[8]) {
    if (!q || !located) return false;
    memcpy(xy, outline, sizeof(outline));
    return true;
}

void qrscan_free() {
    if (q) quirc_destroy(q);
    q = nullptr;
    qw = qh = 0;
    finders = 0;
    located = false;
}
