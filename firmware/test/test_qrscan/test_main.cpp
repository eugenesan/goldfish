// QR decoding of the pictures in sim/samples, fitted into a frame the size the
// board camera delivers (240x180).
// Run: pio test -e test
#include <unity.h>
#include <math.h>
#include <string.h>
#include "../../src/app/qrscan.h"
#include "../../src/app/seedqr.h"
#include "../fixtures/seedsigner_vectors.h"

#define STB_IMAGE_IMPLEMENTATION
#define STBI_ONLY_PNG
#include "../../src/sim/stb_image.h"

#define CAM_W 240
#define CAM_H 180
static uint8_t frame[CAM_W * CAM_H];
static QrPayload p;

// "attack pizza motion ... expire", 24 words
static const char *V1_STANDARD =
    "011513251154012711900771041507421289190620080870026613431420201617920614089619290300152408010643";

static void load(const char *path) {
    int w, h, n;
    uint8_t *img = stbi_load(path, &w, &h, &n, 1);
    TEST_ASSERT_NOT_NULL_MESSAGE(img, path);
    memset(frame, 128, sizeof(frame));
    float s = fminf((float)CAM_W / w, (float)CAM_H / h);
    int dw = int(w * s), dh = int(h * s), ox = (CAM_W - dw) / 2, oy = (CAM_H - dh) / 2;
    for (int y = 0; y < dh; y++)
        for (int x = 0; x < dw; x++)
            frame[(oy + y) * CAM_W + ox + x] = img[int(y / s) * w + int(x / s)];
    stbi_image_free(img);
}

void setUp() {
    memset(&p, 0, sizeof(p));
    TEST_ASSERT_TRUE(qrscan_init(CAM_W, CAM_H));
}
void tearDown() { qrscan_free(); }

void test_standard_seedqr() {
    load("sim/samples/vector1_standard_24word.png");
    TEST_ASSERT_TRUE(qrscan_frame(frame, &p));
    TEST_ASSERT_EQUAL(strlen(V1_STANDARD), p.len);
    TEST_ASSERT_EQUAL_MEMORY(V1_STANDARD, p.data, p.len);
    TEST_ASSERT_EQUAL(QR_MODE_NUMERIC, p.mode);
}

void test_compact_seedqr() {
    load("sim/samples/vector4_compact_12word.png");
    TEST_ASSERT_TRUE(qrscan_frame(frame, &p));
    TEST_ASSERT_EQUAL(16, p.len);
    TEST_ASSERT_EQUAL(QR_MODE_BYTE, p.mode);
    SeedEntropy e;
    TEST_ASSERT_EQUAL(SEEDQR_OK, seedqr_decode(p.data, p.len, p.mode == QR_MODE_BYTE, &e));
    TEST_ASSERT_EQUAL(12, seedqr_word_count(e));
}

// Every SeedQR in sim/samples still loads with its QR's own mode.
void test_sample_seedqrs() {
    const char *files[] = {"sim/samples/vector1_compact_24word.png", "sim/samples/vector1_standard_24word.png",
                           "sim/samples/vector4_compact_12word.png", "sim/samples/vector4_standard_12word.png",
                           "sim/samples/demoseed_happy_gold_fish_12word.png",
                           "sim/samples/testseed_height_demise_standard_12word.png"};
    for (const char *f : files) {
        load(f);
        TEST_ASSERT_TRUE_MESSAGE(qrscan_frame(frame, &p), f);
        SeedEntropy e;
        TEST_ASSERT_EQUAL_MESSAGE(SEEDQR_OK, seedqr_decode(p.data, p.len, p.mode == QR_MODE_BYTE, &e), f);
        seedqr_wipe(&e);
    }
}

void test_psbt() {
    load("sim/samples/testpsbt_height_demise_base64.png");
    TEST_ASSERT_TRUE(qrscan_frame(frame, &p));
    TEST_ASSERT_EQUAL(strlen(SINGLESIG_FRAME), p.len);
    TEST_ASSERT_EQUAL_MEMORY(SINGLESIG_FRAME, p.data, p.len);
}

void test_no_qr() {
    memset(frame, 128, sizeof(frame));
    TEST_ASSERT_FALSE(qrscan_frame(frame, &p));
    TEST_ASSERT_EQUAL(0, p.len);
    int xy[8];
    TEST_ASSERT_FALSE(qrscan_outline(xy));
}

// A code the camera sees is outlined where it is, also when it can't be read
// (here: its middle covered).
static void assert_outline_around_middle() {
    int xy[8], x0 = CAM_W, x1 = 0, y0 = CAM_H, y1 = 0;
    TEST_ASSERT_TRUE(qrscan_outline(xy));
    for (int i = 0; i < 4; i++) {
        x0 = xy[2 * i] < x0 ? xy[2 * i] : x0; x1 = xy[2 * i] > x1 ? xy[2 * i] : x1;
        y0 = xy[2 * i + 1] < y0 ? xy[2 * i + 1] : y0; y1 = xy[2 * i + 1] > y1 ? xy[2 * i + 1] : y1;
    }
    TEST_ASSERT_TRUE(x0 >= 0 && x1 < CAM_W && y0 >= 0 && y1 < CAM_H);
    TEST_ASSERT_TRUE(x0 < CAM_W / 2 && x1 > CAM_W / 2 && y0 < CAM_H / 2 && y1 > CAM_H / 2);
    TEST_ASSERT_TRUE(x1 - x0 > CAM_H / 2 && y1 - y0 > CAM_H / 2);
}

void test_outline() {
    load("sim/samples/testpsbt_height_demise_base64.png");
    TEST_ASSERT_TRUE(qrscan_frame(frame, &p));
    assert_outline_around_middle();
    load("sim/samples/testpsbt_height_demise_base64.png");
    for (int y = CAM_H * 2 / 5; y < CAM_H * 3 / 5; y++)
        memset(frame + y * CAM_W + CAM_W * 2 / 5, 128, CAM_W / 5);
    TEST_ASSERT_FALSE(qrscan_frame(frame, &p));
    assert_outline_around_middle();
    memset(frame, 128, sizeof(frame));
    TEST_ASSERT_FALSE(qrscan_frame(frame, &p));
    int xy[8];
    TEST_ASSERT_FALSE(qrscan_outline(xy));
}

void test_frame_before_init() {
    qrscan_free();
    TEST_ASSERT_FALSE(qrscan_frame(frame, &p));
}


// Large camera-like frame exercises the resolution pyramid in qrscan.cpp
// (yes/no/no: quarter -> half -> full fallback).
static uint8_t big_frame[1080 * 810];
static void load_big(const char *path) {
    int w, h, n;
    uint8_t *img = stbi_load(path, &w, &h, &n, 1);
    TEST_ASSERT_NOT_NULL_MESSAGE(img, path);
    memset(big_frame, 128, sizeof(big_frame));
    float s = fminf(700.0f / w, 700.0f / h);
    int dw = int(w * s), dh = int(h * s), ox = (1080 - dw) / 2, oy = (810 - dh) / 2;
    for (int y = 0; y < dh; y++)
        for (int x = 0; x < dw; x++)
            big_frame[(oy + y) * 1080 + ox + x] = img[int(y / s) * w + int(x / s)];
    stbi_image_free(img);
}

void test_large_frame_pyramid() {
    load_big("sim/samples/vector1_standard_24word.png");
    qrscan_free();
    TEST_ASSERT_TRUE(qrscan_init(1080, 810));
    TEST_ASSERT_TRUE(qrscan_frame(big_frame, &p));
    TEST_ASSERT_EQUAL(strlen(V1_STANDARD), p.len);
    TEST_ASSERT_EQUAL_MEMORY(V1_STANDARD, p.data, p.len);
}

void test_large_frame_no_qr() {
    memset(big_frame, 128, sizeof(big_frame));
    qrscan_free();
    TEST_ASSERT_TRUE(qrscan_init(1080, 810));
    TEST_ASSERT_FALSE(qrscan_frame(big_frame, &p));
    TEST_ASSERT_EQUAL(0, p.len);
}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_standard_seedqr);
    RUN_TEST(test_compact_seedqr);
    RUN_TEST(test_sample_seedqrs);
    RUN_TEST(test_psbt);
    RUN_TEST(test_no_qr);
    RUN_TEST(test_outline);
    RUN_TEST(test_frame_before_init);
    RUN_TEST(test_large_frame_pyramid);
    RUN_TEST(test_large_frame_no_qr);
    return UNITY_END();
}
