/*
 * Host-side check of the USB CRC reference (crc_reference.h).
 *
 * The production table-driven crc5_fast()/crc16_fast() live in the sniffer
 * decoder (USBPacketDecoder), which is not part of this integration branch
 * yet. To keep the reference cross-checked until phase 4-5 lands, the same
 * LUT algorithms are mirrored below verbatim; when the decoder arrives this
 * file should call it directly and drop the local copies.
 */

#include <stdio.h>
#include <stdint.h>

#include "crc_reference.h"

static const uint16_t kCrc16NibbleTable[16] = {
  0x0000, 0xCC01, 0xD801, 0x1400, 0xF001, 0x3C00, 0x2800, 0xE401,
  0xA001, 0x6C00, 0x7800, 0xB401, 0x5000, 0x9C01, 0x8801, 0x4400
};

static const uint8_t kCrc5NibbleTable[16] = {
  0x00, 0x16, 0x05, 0x13, 0x0A, 0x1C, 0x0F, 0x19,
  0x14, 0x02, 0x11, 0x07, 0x1E, 0x08, 0x1B, 0x0D
};

/* Mirror of USBPacketDecoder::crc16_fast(). */
static uint16_t crc16_fast(const uint8_t* data, uint8_t length) {
  uint16_t crc = 0xFFFF;
  for (uint8_t i = 0; i < length; i++) {
    uint8_t b = data[i];
    crc = (uint16_t)((crc >> 4) ^ kCrc16NibbleTable[(crc ^ b) & 0x0F]);
    crc = (uint16_t)((crc >> 4) ^ kCrc16NibbleTable[(crc ^ (b >> 4)) & 0x0F]);
  }
  return crc ^ 0xFFFF;
}

/* Mirror of USBPacketDecoder::crc5_fast() (11-bit token payload). */
static uint8_t crc5_fast(uint16_t d) {
  uint8_t c = 0x1F;
  c = (uint8_t)((c >> 4) ^ kCrc5NibbleTable[(c ^ d) & 0x0F]);
  c = (uint8_t)((c >> 4) ^ kCrc5NibbleTable[(c ^ (d >> 4)) & 0x0F]);
  uint8_t d3 = (uint8_t)((d >> 8) & 0x07u);
  for (uint8_t i = 0; i < 3; i++) {
    uint8_t fb = (c ^ (d3 >> i)) & 1u;
    c >>= 1;
    if (fb) c ^= 0x14u;
  }
  return c ^ 0x1Fu;
}

static int failures = 0;
static int checks = 0;

#define CHECK(cond)                                                          \
  do {                                                                       \
    checks++;                                                                \
    if (!(cond)) {                                                           \
      failures++;                                                            \
      printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);               \
    }                                                                        \
  } while (0)

static void test_crc5_exhaustive(void) {
  printf("CRC5: exhaustive over all 11-bit tokens\n");
  for (uint32_t v = 0; v < 0x800; v++) {
    uint8_t ref = crc5_usb((uint16_t)v, 11);
    uint8_t fast = crc5_fast((uint16_t)v);
    if (ref != fast) {
      printf("  FAIL crc5 0x%03x: ref=0x%02x fast=0x%02x\n", v, ref, fast);
      failures++;
      checks++;
      return;
    }
    checks++;
  }

  /* bit_count > 16 must be clamped instead of shifting out of range */
  CHECK(crc5_usb(0xFFFF, 200) == crc5_usb(0xFFFF, 16));
}

static void test_crc16_vectors(void) {
  printf("CRC16: deterministic vectors, lengths 0..64\n");
  uint8_t buf[64];
  uint32_t state = 0x12345678u;

  CHECK(crc16_usb(NULL, 0) == 0);

  for (uint16_t n = 0; n <= 64; n++) {
    for (uint16_t i = 0; i < n; i++) {
      state = state * 1103515245u + 12345u;
      buf[i] = (uint8_t)(state >> 16);
    }
    uint16_t ref = crc16_usb(buf, n);
    uint16_t fast = crc16_fast(buf, (uint8_t)n);
    if (ref != fast) {
      printf("  FAIL crc16 len=%u: ref=0x%04x fast=0x%04x\n", n, ref, fast);
      failures++;
    }
    checks++;
  }
}

int main(void) {
  test_crc5_exhaustive();
  test_crc16_vectors();

  printf("\n%d checks, %d failures\n", checks, failures);
  return failures ? 1 : 0;
}
