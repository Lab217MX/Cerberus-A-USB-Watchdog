#ifndef USB_PROXY_H
#define USB_PROXY_H

#include <Arduino.h>
#include "Adafruit_TinyUSB.h"
#include "pico/util/queue.h"
#include "sniffer_mode.h"

// A whole READ(10) window (8 KB) competes with the capture engine for Core 1,
// so the bridge wait must tolerate a window plus host scheduling: 250 ms is the
// safety net, not the expected latency. Linux scsi tolerates seconds; the
// device stack only requires the callback to eventually return.
#define PROXY_TIMEOUT_MS 250

#define PROXY_ST_NONE    0
#define PROXY_ST_WAIT_INQ 1
#define PROXY_ST_READY   2

#define PROXY_INQ_VENDOR_LEN  9
#define PROXY_INQ_PRODUCT_LEN 17
#define PROXY_INQ_REV_LEN     5

#define HID_FWD_DEPTH 16

extern Adafruit_USBD_MSC usb_msc;

extern volatile uint8_t  proxy_msc_state;
extern volatile uint8_t  proxy_msc_addr;
extern volatile uint32_t proxy_blocks;
extern volatile uint16_t proxy_block_size;
extern volatile uint32_t proxy_gen;
extern volatile uint32_t proxy_timeouts;
extern volatile uint32_t proxy_cache_hits;
extern volatile uint32_t proxy_cache_misses;
extern volatile bool     proxy_cache_flush;   // Core 0 -> Core 1 invalidate request
extern volatile bool usb_hid_active;
extern uint8_t hid_rep_id[CFG_TUH_HID];

void proxy_init_queues();
bool msc_ready_callback(void);
void proxy_apply_state(void);
void proxy_device_bringup(void);
void device_stack_watchdog(void);
int32_t proxy_read10(uint32_t lba, void* buffer, uint32_t bufsize);
int32_t proxy_write10(uint32_t lba, uint8_t* buffer, uint32_t bufsize);
void msc_proxy_task(void);
bool proxy_busy(void);      // Core 1: a DUT transaction is in flight
bool proxy_pending(void);   // Core 1: a request is queued for the proxy
void hid_proxy_task(void);
void proxy_msc_mount(uint8_t dev_addr);
void proxy_msc_umount(uint8_t dev_addr);
void proxy_hid_submit(uint8_t dev_addr, uint8_t instance, const uint8_t* report, uint16_t len);

#endif
