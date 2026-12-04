#ifndef SNIFFER_MODE_H
#define SNIFFER_MODE_H

#include <Arduino.h>
#include <cstdint>

#define SNIFFER_DMA_BUF_WORDS 1024
#include "USBSnifferPIO_RP2040.h"
#include "USBProtocol.h"

// Boot mode selection (Cerberus watchdog / passive USB sniffer). Defined in
// Cerberus.ino, chosen by the boot menu before the host stack starts.
enum { BOOT_MODE_CERBERUS = 0, BOOT_MODE_SNIFFER = 1 };
#define BOOT_MENU_TIMEOUT_MS 8000
extern volatile uint8_t boot_mode;
extern volatile bool boot_mode_ready;

// Helpers implemented in Cerberus.ino (same Core-0 TU as the OLED and the USB
// host device table). GUI_Base.h cannot be included here because its screens
// are non-static and would clash at link time.
bool cerberus_first_device_ids(uint16_t* vid, uint16_t* pid);
const unsigned char* cerberus_usbcable_bitmap();

// Runtime requests from the Core 0 command handler to the sniffer on Core 1
#define SNIFF_REQ_NONE  0
#define SNIFF_REQ_FS    1
#define SNIFF_REQ_LS    2
#define SNIFF_REQ_RESET 3

// Hard limits for the SNIFFER serial console.
#define SNIFF_SOF_DECIM         100
#define SNIFF_MAX_LINES         4
#define SNIFF_PRINT_BUDGET_US   1500

// One lock-free SPSC ring per decoding core (Core 1 even buffers, Core 0 odd
// buffers), drained by Core 0 only. Callbacks never touch Serial or the OLED.
#define PKT_RING_SIZE 32
typedef struct {
  uint32_t timestamp_us;
  uint16_t frame_number;
  uint8_t type;
  uint8_t pid;
  uint8_t addr;
  uint8_t endp;
  uint8_t data_length;
  uint8_t crc_valid;
  uint8_t data[64];
} pkt_rec_t;

extern volatile bool sniffer_ok;
extern volatile USBSpeed sniffer_speed;
extern volatile bool sniffer_show_sof;
extern volatile uint8_t sniff_req;
extern volatile bool sniff_restarting;
extern volatile bool sniff_core0_in_task;

extern pkt_rec_t sniff_ring_c1[PKT_RING_SIZE];
extern pkt_rec_t sniff_ring_c0[PKT_RING_SIZE];
extern volatile uint32_t sniff_head_c1, sniff_tail_c1, sniff_drop_c1;
extern volatile uint32_t sniff_head_c0, sniff_tail_c0, sniff_drop_c0;
extern volatile uint32_t sniff_sof_count;
extern uint32_t sniff_print_drops;
extern USBSnifferPIO sniffer;

void sniff_loop_core0();
void sniffer_print_stats();
void show_sniffer_stats();
void sniff_start(USBSpeed speed);
void sniffer_print_raw(void);
void sniff_reset_rings();
bool serial_write_nb(const char* s, size_t n);
void serial_println_nb(const char* fmt, ...);

#endif
