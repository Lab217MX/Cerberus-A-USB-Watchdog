/* Guards the coupling between the ramdisk backing store and the burned-in
 * self-test hash: the firmware computes XXH32 over sectors 7-8 (skipping the
 * 11-byte DISK_LABEL prefix) and refuses to start unless it matches. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>

#include "ramdisk.h"

#define P1 2654435761U
#define P2 2246822519U
#define P3 3266489917U
#define P4 668265263U
#define P5 374761393U

static uint32_t rotl32(uint32_t x, int r) {
  return (x << r) | (x >> (32 - r));
}

static uint32_t xxh32_round(uint32_t acc, uint32_t input) {
  acc += input * P2;
  acc = rotl32(acc, 13);
  acc *= P1;
  return acc;
}

static uint32_t xxh32(const void *input, size_t len, uint32_t seed) {
  const uint8_t *p = (const uint8_t *)input;
  const uint8_t *const end = p + len;
  uint32_t h32;

  if (len >= 16) {
    const uint8_t *const limit = end - 16;
    uint32_t v1 = seed + P1 + P2;
    uint32_t v2 = seed + P2;
    uint32_t v3 = seed + 0;
    uint32_t v4 = seed - P1;
    do {
      uint32_t w;
      memcpy(&w, p + 0, 4);  v1 = xxh32_round(v1, w);
      memcpy(&w, p + 4, 4);  v2 = xxh32_round(v2, w);
      memcpy(&w, p + 8, 4);  v3 = xxh32_round(v3, w);
      memcpy(&w, p + 12, 4); v4 = xxh32_round(v4, w);
      p += 16;
    } while (p <= limit);
    h32 = rotl32(v1, 1) + rotl32(v2, 7) + rotl32(v3, 12) + rotl32(v4, 18);
  } else {
    h32 = seed + P5;
  }

  h32 += (uint32_t)len;

  while (p + 4 <= end) {
    uint32_t w;
    memcpy(&w, p, 4);
    h32 += w * P3;
    h32 = rotl32(h32, 17) * P4;
    p += 4;
  }
  while (p < end) {
    h32 += (uint32_t)(*p) * P5;
    h32 = rotl32(h32, 11) * P1;
    p++;
  }

  h32 ^= h32 >> 15;
  h32 *= P2;
  h32 ^= h32 >> 13;
  h32 *= P3;
  h32 ^= h32 >> 16;
  return h32;
}

int main(void) {
  const uint32_t expected = 2362816530u;
  uint32_t got = xxh32((const uint8_t *)msc_disk[7] + 11, 1024, 0);
  if (got != expected) {
    fprintf(stderr, "ramdisk hash mismatch: got %u expected %u\n", got, expected);
    return 1;
  }
  printf("OK: ramdisk sectors 7-8 hash matches valid_hash (%u)\n", got);
  return 0;
}
