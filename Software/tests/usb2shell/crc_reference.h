/*
 * Bit-at-a-time USB CRC reference implementation, kept out of the firmware
 * so it cannot drift into the hot path. crc_test.cpp checks that the
 * table-driven crc5_fast()/crc16_fast() in USBPacketDecoder match it.
 *
 * CRC5:  polynomial x^5 + x^2 + 1 (reflected 0x14), seed/final XOR 0x1F.
 * CRC16: polynomial x^16 + x^15 + x^2 + 1 (reflected 0xA001), seed/final
 *        XOR 0xFFFF. USB transmits LSB first, so bits are shifted in LSB
 *        first as well.
 */
#ifndef CERBERUS_CRC_REFERENCE_H
#define CERBERUS_CRC_REFERENCE_H

#include <stdint.h>

static inline uint8_t crc5_usb(uint16_t data, uint8_t bit_count) {
    if (bit_count > 16) bit_count = 16;  /* shifting data by >=16 is UB */
    uint8_t crc = 0x1F;
    for (uint8_t i = 0; i < bit_count; i++) {
        uint8_t feedback = (uint8_t)((crc & 1) ^ ((data >> i) & 1));
        crc >>= 1;
        if (feedback) crc ^= 0x14;
    }
    return crc ^ 0x1F;
}

static inline uint16_t crc16_usb(const uint8_t *data, uint16_t length) {
    if (data == 0) return 0xFFFF ^ 0xFFFF;  /* same as the empty payload */
    uint16_t crc = 0xFFFF;
    for (uint16_t i = 0; i < length; i++) {
        uint8_t byte_val = data[i];
        for (uint8_t bit = 0; bit < 8; bit++) {
            uint8_t feedback = (uint8_t)((crc & 1) ^ ((byte_val >> bit) & 1));
            crc >>= 1;
            if (feedback) crc ^= 0xA001;
        }
    }
    return crc ^ 0xFFFF;
}

#endif /* CERBERUS_CRC_REFERENCE_H */
