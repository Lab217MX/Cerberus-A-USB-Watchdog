#include "usb_proxy.h"
#include "ramdisk.h"
#include <string.h>
#include <pico/stdlib.h>

//
// SNIFFER mode USB proxy: the native device side forwards the DUT to the PC.
// Core 0 owns the device stack (MSC/HID callbacks), Core 1 owns the host stack
// (tuh_msc_scsi_command). Requests cross cores through pico queues.
//
// The device MSC callbacks run inside tud_task(), which the RP2040 core runs
// from yield()/its USB task IRQ. While a callback blocks, EP0 is not serviced,
// so this wait must stay well below the host's control-transfer timeout.
//

volatile uint8_t  proxy_msc_state = PROXY_ST_NONE;
volatile uint8_t  proxy_msc_addr = 0;
volatile uint32_t proxy_blocks = 0;
volatile uint16_t proxy_block_size = 0;
volatile uint32_t proxy_gen = 0;        // bumps when the DUT info above changes
volatile uint32_t proxy_timeouts = 0;   // bridge waits that hit PROXY_TIMEOUT_MS
volatile uint32_t proxy_cache_hits = 0;
volatile uint32_t proxy_cache_misses = 0;
volatile bool     proxy_cache_flush = false;

// Core 1 read-ahead cache: one window of PROXY_CACHE_SECTORS sectors.
#define PROXY_CACHE_SECTORS 16

char proxy_inq_vendor[PROXY_INQ_VENDOR_LEN];
char proxy_inq_product[PROXY_INQ_PRODUCT_LEN];
char proxy_inq_rev[PROXY_INQ_REV_LEN];

typedef struct {
  uint8_t  kind;          // 1 = READ10, 2 = WRITE10
  uint8_t  lun;
  uint8_t  dir_in;
  uint16_t block_count;
  uint32_t tag;
  uint32_t lba;
  uint32_t total_bytes;
  uint8_t* buf;           // owned by Core 0, valid while it waits
} proxy_req_t;

typedef struct {
  uint32_t tag;
  int32_t  result;
  bool     ok;
} proxy_rsp_t;

queue_t proxy_req_q;
queue_t proxy_rsp_q;

// HID forwarding: Core 1 captures DUT reports, Core 0 sends them to the PC.
typedef struct {
  uint8_t kind;           // HID_ITF_PROTOCOL_KEYBOARD / _MOUSE
  uint8_t len;
  uint8_t data[9];
} hid_fwd_t;

queue_t hid_fwd_q;
volatile bool usb_hid_active = false;
uint8_t hid_rep_id[CFG_TUH_HID];   // per host HID instance: report uses an ID


// Native device HID interfaces (added only in SNIFFER mode).
static const uint8_t desc_hid_keyboard[] = {
  0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7,
  0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x95, 0x01,
  0x75, 0x08, 0x81, 0x01, 0x95, 0x05, 0x75, 0x01, 0x05, 0x08, 0x19, 0x01,
  0x29, 0x05, 0x91, 0x02, 0x95, 0x01, 0x75, 0x03, 0x91, 0x01, 0x95, 0x06,
  0x75, 0x08, 0x15, 0x00, 0x25, 0x65, 0x05, 0x07, 0x19, 0x00, 0x29, 0x65,
  0x81, 0x00, 0xC0
};

static const uint8_t desc_hid_mouse[] = {
  0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09,
  0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01,
  0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30,
  0x09, 0x31, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06,
  0xC0, 0xC0
};

Adafruit_USBD_HID usb_hid_kbd(desc_hid_keyboard, sizeof(desc_hid_keyboard),
                              HID_ITF_PROTOCOL_KEYBOARD, 2, false);
Adafruit_USBD_HID usb_hid_mouse(desc_hid_mouse, sizeof(desc_hid_mouse),
                                HID_ITF_PROTOCOL_MOUSE, 2, false);


// Core 0 (device stack): unit-ready state reported to the PC.
bool msc_ready_callback(void) {
  if (!boot_mode_ready) return false;  // boot menu: never expose the ramdisk
  if (boot_mode == BOOT_MODE_SNIFFER) {
    return proxy_msc_state == PROXY_ST_READY &&
           proxy_block_size == DISK_BLOCK_SIZE && proxy_blocks > 0;
  }
  return true;  // Cerberus: ramdisk always ready (unchanged)
}

static void proxy_copy_field(const uint8_t* src, uint8_t n, char* dst, uint8_t dstlen) {
  if (dstlen == 0) return;
  uint8_t i = 0;
  for (; i < n && i < dstlen - 1; i++) {
    char c = (char)src[i];
    dst[i] = (c >= 32 && c < 127) ? c : ' ';
  }
  while (i > 0 && dst[i - 1] == ' ') i--;
  dst[i] = '\0';
}

// Core 1: fill the shared identity from the DUT INQUIRY response.
static void proxy_fill_inquiry(const uint8_t* inq) {
  proxy_copy_field(inq + 8, 8, proxy_inq_vendor, PROXY_INQ_VENDOR_LEN);
  proxy_copy_field(inq + 16, 16, proxy_inq_product, PROXY_INQ_PRODUCT_LEN);
  proxy_copy_field(inq + 32, 4, proxy_inq_rev, PROXY_INQ_REV_LEN);
  if (proxy_inq_vendor[0] == '\0') strcpy(proxy_inq_vendor, "USB");
  if (proxy_inq_product[0] == '\0') strcpy(proxy_inq_product, "DUT");
}

// Core 0: re-attach so the PC re-reads the DUT identity/capacity.
static void usb_device_reenumerate(void) {
  TinyUSBDevice.detach();
  delay(50);
  TinyUSBDevice.attach();
  delay(50);
}

// Core 0: apply a DUT identity/capacity change and make the PC re-read it.
void proxy_apply_state(void) {
  static uint32_t seen = 0;
  uint32_t g = proxy_gen;
  if (g == seen) return;
  seen = g;

  // The DUT identity/capacity changed and the device side will re-enumerate:
  // drop Core 1's read-ahead window as well.
  proxy_cache_flush = true;

  if (proxy_msc_state == PROXY_ST_READY && proxy_block_size == DISK_BLOCK_SIZE && proxy_blocks > 0) {
    usb_msc.setCapacity(proxy_blocks, proxy_block_size);
    usb_msc.setID(proxy_inq_vendor, proxy_inq_product, proxy_inq_rev);
    SerialTinyUSB.println("[proxy] DUT media attached");
    usb_device_reenumerate();
  } else {
    usb_msc.setCapacity(0, DISK_BLOCK_SIZE);
    usb_msc.setID("Cerberus", "USB Proxy", "1.0");
    SerialTinyUSB.println("[proxy] no media");
  }
}

// Core 0, after the mode menu: neutral MSC + boot HID keyboard/mouse. The
// native device re-enumerates once so the PC sees the whole composite.
void proxy_device_bringup(void) {
  usb_msc.setCapacity(0, DISK_BLOCK_SIZE);
  usb_msc.setID("Cerberus", "USB Proxy", "1.0");
  usb_msc.setMaxLun(0);  // single LUN: the DUT's LUN 0

  TinyUSBDevice.detach();
  delay(100);
  bool kbd_ok = usb_hid_kbd.begin();
  bool mouse_ok = usb_hid_mouse.begin();
  usb_hid_active = kbd_ok && mouse_ok;
  TinyUSBDevice.attach();
  delay(100);

  SerialTinyUSB.println(usb_hid_active ? "[proxy] CDC+MSC+HID ready"
                                       : "[proxy] HID init FAILED");
}

// Core 0 rescue: if the PC enumerated us and later dropped the configuration
// (which is what a failed enumeration after an EP0 stall looks like), re-attach
// so the host can retry instead of leaving the board wedged until a replug.
// Bounded: only after 3 s unmounted, one attempt every 5 s, at most 3 times.
void device_stack_watchdog(void) {
  static bool was_mounted = false;
  static uint32_t unmounted_since = 0;
  static uint32_t last_rescue = 0;
  static uint8_t rescues = 0;

  uint32_t now = millis();
  if (tud_mounted()) {
    was_mounted = true;
    unmounted_since = 0;
    rescues = 0;
    return;
  }
  if (!was_mounted) return;           // no host has ever configured us
  if (unmounted_since == 0) {
    unmounted_since = now;
    return;
  }
  if ((now - unmounted_since) < 3000) return;
  if ((now - last_rescue) < 5000 || rescues >= 3) return;

  last_rescue = now;
  unmounted_since = 0;
  rescues++;
  SerialTinyUSB.println("[proxy] device watchdog: re-enumerating");
  usb_device_reenumerate();
}

// ------------- Cross-core SCSI bridge -------------

static uint32_t proxy_tag_next = 1;

// Core 0, in IRQ context (the device MSC callback runs inside tud_task from
// the USB task IRQ): spin (sleep_us yields in IRQ-safe SDK terms) until Core 1
// answers. PROXY_TIMEOUT_MS bounds EP0 starvation; it is a safety net, not the
// expected latency (a full read-ahead window can take a few tens of ms).
static int32_t proxy_xfer(proxy_req_t* req) {
  if (proxy_msc_state != PROXY_ST_READY) return -1;

  proxy_rsp_t stale;
  while (queue_try_remove(&proxy_rsp_q, &stale)) {
    // drop responses from a previous timed-out transfer
  }

  req->tag = proxy_tag_next++;
  if (proxy_tag_next == 0) proxy_tag_next = 1;
  if (!queue_try_add(&proxy_req_q, req)) return -1;

  const uint32_t start = to_ms_since_boot(get_absolute_time());
  proxy_rsp_t rsp;
  while (true) {
    while (queue_try_remove(&proxy_rsp_q, &rsp)) {
      if (rsp.tag == req->tag) return rsp.ok ? rsp.result : -1;
    }
    if (proxy_msc_state != PROXY_ST_READY) return -1;  // DUT gone
    if (to_ms_since_boot(get_absolute_time()) - start > PROXY_TIMEOUT_MS) {
      proxy_timeouts++;
      return -1;
    }
    // The DMA ring keeps rotating while we spin here; decode our half now or
    // the start of the transfer (the CBW) is overwritten before it is read.
    sniff_service_core0_decode();
    sleep_us(250);
  }
}

// Staging buffers for the device<->DUT data path. If a request times out,
// the still-running host transfer writes into staging memory, never into
// TinyUSB's device buffer, which the stack reuses for the next CBW/CSW.
// Three slots: a timed-out transfer can still be touching its buffer when
// the next request is submitted, and a third slot guarantees the new request
// (and the one after a second timeout) never shares memory with an orphan.
static uint8_t proxy_stage[3][DISK_BLOCK_SIZE] __attribute__((aligned(4)));
static uint8_t proxy_stage_next = 0;

int32_t proxy_read10(uint32_t lba, void* buffer, uint32_t bufsize) {
  uint16_t bs = proxy_block_size;
  if (bs == 0 || bufsize == 0 || bufsize > sizeof(proxy_stage[0])) return -1;
  if ((bufsize % bs) != 0) return -1;

  proxy_req_t req;
  memset(&req, 0, sizeof(req));
  req.kind = 1;
  req.dir_in = 1;
  req.block_count = (uint16_t)(bufsize / bs);
  req.lba = lba;
  req.total_bytes = bufsize;
  req.buf = proxy_stage[proxy_stage_next++ % 3];

  int32_t n = proxy_xfer(&req);
  if (n != (int32_t)bufsize) return -1;  // short/failed read: let the host retry
  memcpy(buffer, req.buf, bufsize);
  return n;
}

int32_t proxy_write10(uint32_t lba, uint8_t* buffer, uint32_t bufsize) {
  uint16_t bs = proxy_block_size;
  if (bs == 0 || bufsize == 0 || bufsize > sizeof(proxy_stage[0])) return -1;
  if ((bufsize % bs) != 0) return -1;

  proxy_req_t req;
  memset(&req, 0, sizeof(req));
  req.kind = 2;
  req.dir_in = 0;
  req.block_count = (uint16_t)(bufsize / bs);
  req.lba = lba;
  req.total_bytes = bufsize;
  req.buf = proxy_stage[proxy_stage_next++ % 3];
  memcpy(req.buf, buffer, bufsize);  // snapshot: TinyUSB reuses its buffer

  int32_t n = proxy_xfer(&req);
  return (n == (int32_t)bufsize) ? n : -1;
}

// ------------- Core 1: DUT host transactions -------------

static msc_cbw_t s_proxy_cbw;
static uint8_t   s_proxy_inq[36] __attribute__((aligned(4)));
static bool      s_proxy_busy = false;
static uint32_t  s_proxy_busy_since = 0;
static uint8_t   s_proxy_kind = 0;   // 0 idle, 1 INQUIRY, 2 direct xfer, 3 cache fill
static uint32_t  s_proxy_tag = 0;
static proxy_req_t s_proxy_req;
static uint32_t  s_proxy_try_ms = 0;

// Read-ahead cache owned by Core 1. The window is filled with one READ(10) of
// up to PROXY_CACHE_SECTORS sectors and served to subsequent requests.
static uint8_t  s_rd_cache[PROXY_CACHE_SECTORS * DISK_BLOCK_SIZE] __attribute__((aligned(4)));
static uint32_t s_rd_cache_lba = 0;
static uint16_t s_rd_cache_count = 0;
static bool     s_rd_cache_valid = false;

// Parameters of the window currently being filled.
static uint32_t s_fill_lba = 0;
static uint16_t s_fill_count = 0;
static uint32_t s_fill_bytes = 0;

static bool proxy_complete_cb(uint8_t daddr, const tuh_msc_complete_data_t* d);

static void proxy_cache_invalidate(void) {
  s_rd_cache_valid = false;
}

static void proxy_reply(const proxy_req_t* req, bool ok, int32_t result) {
  // Core 0 waits for one tag at a time, so anything already in the response
  // queue belongs to a transaction it timed out on. Drop it before publishing
  // this response: a full (depth 1) queue would otherwise swallow the reply
  // and turn a recovered transfer into a second timeout.
  proxy_rsp_t stale;
  while (queue_try_remove(&proxy_rsp_q, &stale)) {
  }
  proxy_rsp_t rsp;
  rsp.tag = req->tag;
  rsp.ok = ok;
  rsp.result = result;
  queue_try_add(&proxy_rsp_q, &rsp);
}

bool proxy_busy(void) {
  return s_proxy_busy;
}

bool proxy_pending(void) {
  return !queue_is_empty(&proxy_req_q);
}

// Serve a request entirely from the valid window. Caller checked coverage.
static void proxy_cache_serve(const proxy_req_t* req, uint16_t bs) {
  const uint8_t* src = s_rd_cache + (uint32_t)(req->lba - s_rd_cache_lba) * bs;
  memcpy(req->buf, src, req->total_bytes);
  proxy_reply(req, true, (int32_t)req->total_bytes);
}

static bool proxy_start_read(uint8_t lun, const proxy_req_t* req) {
  s_proxy_req = *req;
  s_proxy_tag = req->tag;
  s_proxy_kind = 2;
  if (!tuh_msc_read10(proxy_msc_addr, lun, req->buf, req->lba,
                      req->block_count, proxy_complete_cb, 0)) {
    s_proxy_kind = 0;
    return false;
  }
  s_proxy_busy = true;
  s_proxy_busy_since = to_ms_since_boot(get_absolute_time());
  return true;
}

static void proxy_finish_cache_fill(const tuh_msc_complete_data_t* d, bool ok, uint32_t rx) {
  (void)d;
  uint16_t bs = proxy_block_size;

  if (ok && bs != 0 && rx >= s_fill_bytes &&
      s_proxy_req.lba >= s_fill_lba &&
      (s_proxy_req.lba - s_fill_lba) + (s_proxy_req.total_bytes / bs) <= s_fill_count) {
    s_rd_cache_lba = s_fill_lba;
    s_rd_cache_count = s_fill_count;
    s_rd_cache_valid = true;
    proxy_cache_serve(&s_proxy_req, bs);
    s_proxy_kind = 0;
    return;
  }

  // Window read failed: drop the cache and retry the request directly so a
  // CHECK CONDITION does not turn into a hard failure.
  proxy_cache_invalidate();
  if (!proxy_start_read(s_proxy_req.lun, &s_proxy_req)) {
    proxy_reply(&s_proxy_req, false, -1);
  }
}

static bool proxy_complete_cb(uint8_t daddr, const tuh_msc_complete_data_t* d) {
  (void)daddr;
  s_proxy_busy = false;

  bool ok = (d != NULL) && (d->csw != NULL) &&
            (d->csw->status == MSC_CSW_STATUS_PASSED);
  uint32_t rx = 0;
  if (ok && d->cbw != NULL) {
    uint32_t total = d->cbw->total_bytes;
    uint32_t residue = d->csw->data_residue;
    rx = (residue <= total) ? (total - residue) : 0;
  }

  if (s_proxy_kind == 1) {
    if (ok && rx >= 36) {
      proxy_fill_inquiry(s_proxy_inq);
      proxy_blocks = tuh_msc_get_block_count(proxy_msc_addr, 0);
      proxy_block_size = (uint16_t)tuh_msc_get_block_size(proxy_msc_addr, 0);
      __dmb();
      proxy_msc_state = PROXY_ST_READY;
      __dmb();
      proxy_gen++;
    } else {
      proxy_msc_state = PROXY_ST_NONE;
      __dmb();
      proxy_gen++;
    }
    s_proxy_kind = 0;
    return true;
  }

  if (s_proxy_kind == 3) {
    proxy_finish_cache_fill(d, ok, rx);
    return true;
  }

  proxy_reply(&s_proxy_req, ok,
              ok ? ((s_proxy_req.kind == 1) ? (int32_t)rx : (int32_t)s_proxy_req.total_bytes)
                 : -1);
  s_proxy_kind = 0;
  return true;
}

// Core 1, called once per loop1(): never blocks, one transaction in flight.
void msc_proxy_task(void) {
  if (proxy_cache_flush) {
    proxy_cache_flush = false;
    proxy_cache_invalidate();
  }

  // A completion that never arrives (BOT abort, device gone) must not wedge the
  // proxy forever: after 1 s, drop the in-flight marker. The host MSC refuses a
  // new transfer while it is still busy, so this only unblocks bookkeeping; a
  // late completion carries the old tag and Core 0 discards it.
  if (s_proxy_busy &&
      (uint32_t)(to_ms_since_boot(get_absolute_time()) - s_proxy_busy_since) > 1000) {
    s_proxy_busy = false;
    s_proxy_kind = 0;
  }

  if (proxy_msc_state == PROXY_ST_WAIT_INQ && !s_proxy_busy) {
    uint32_t now = to_ms_since_boot(get_absolute_time());
    if ((uint32_t)(now - s_proxy_try_ms) < 20) return;
    s_proxy_try_ms = now;

    if (!tuh_msc_mounted(proxy_msc_addr)) {
      proxy_msc_state = PROXY_ST_NONE;
      return;
    }

    memset(&s_proxy_cbw, 0, sizeof(s_proxy_cbw));
    s_proxy_cbw.signature = 0x43425355u;
    s_proxy_cbw.tag = 0x43455242u;  // "CERB"
    s_proxy_cbw.total_bytes = 36;
    s_proxy_cbw.dir = 0x80;
    s_proxy_cbw.lun = 0;
    s_proxy_cbw.cmd_len = 6;
    s_proxy_cbw.command[0] = SCSI_CMD_INQUIRY;
    s_proxy_cbw.command[4] = 36;

    s_proxy_kind = 1;
    if (tuh_msc_scsi_command(proxy_msc_addr, &s_proxy_cbw, s_proxy_inq, proxy_complete_cb, 0)) {
      s_proxy_busy = true;
      s_proxy_busy_since = to_ms_since_boot(get_absolute_time());
    } else {
      s_proxy_kind = 0;
    }
    return;
  }

  if (proxy_msc_state != PROXY_ST_READY || s_proxy_busy) return;

  proxy_req_t req;
  if (!queue_try_remove(&proxy_req_q, &req)) return;

  uint16_t bs = proxy_block_size;

  if (req.kind == 1 && bs != 0 && req.total_bytes <= PROXY_CACHE_SECTORS * DISK_BLOCK_SIZE) {
    uint16_t nsec = (uint16_t)(req.total_bytes / bs);

    // Hit: the whole request lies inside the cached window.
    if (s_rd_cache_valid && req.lba >= s_rd_cache_lba &&
        (req.lba - s_rd_cache_lba) + nsec <= s_rd_cache_count) {
      proxy_cache_hits++;
      proxy_cache_serve(&req, bs);
      return;
    }

    // Miss: read a fresh window that starts at the requested LBA, clipped to
    // the device end, and serve this request from it once complete.
    proxy_cache_misses++;
    uint32_t count = PROXY_CACHE_SECTORS;
    if (proxy_blocks <= req.lba) {
      proxy_cache_invalidate();
      proxy_reply(&req, false, -1);
      return;
    }
    uint32_t avail = proxy_blocks - req.lba;
    if (avail < count) count = avail;
    if (nsec == 0) nsec = 1;

    s_fill_lba = req.lba;
    s_fill_count = (uint16_t)count;
    s_fill_bytes = count * bs;
    s_proxy_req = req;
    s_proxy_tag = req.tag;
    s_proxy_kind = 3;

    if (!tuh_msc_read10(proxy_msc_addr, req.lun, s_rd_cache, s_fill_lba,
                        s_fill_count, proxy_complete_cb, 0)) {
      s_proxy_kind = 0;
      proxy_reply(&req, false, -1);
      return;
    }
    s_proxy_busy = true;
    s_proxy_busy_since = to_ms_since_boot(get_absolute_time());
    return;
  }

  // Writes are write-through: no cached sector may survive them.
  if (req.kind != 1) proxy_cache_invalidate();

  s_proxy_req = req;
  s_proxy_tag = req.tag;
  s_proxy_kind = 2;

  bool ok;
  if (req.kind == 1) {
    ok = tuh_msc_read10(proxy_msc_addr, req.lun, req.buf, req.lba,
                        req.block_count, proxy_complete_cb, 0);
  } else {
    ok = tuh_msc_write10(proxy_msc_addr, req.lun, req.buf, req.lba,
                         req.block_count, proxy_complete_cb, 0);
  }

  if (ok) {
    s_proxy_busy = true;
    s_proxy_busy_since = to_ms_since_boot(get_absolute_time());
  } else {
    proxy_reply(&req, false, -1);
    s_proxy_kind = 0;
  }
}

// Core 1 host callbacks: register the DUT.
void proxy_msc_mount(uint8_t dev_addr) {
  proxy_msc_addr = dev_addr;
  proxy_blocks = tuh_msc_get_block_count(dev_addr, 0);
  proxy_block_size = (uint16_t)tuh_msc_get_block_size(dev_addr, 0);
  s_proxy_busy = false;
  s_proxy_kind = 0;
  proxy_cache_invalidate();
  s_proxy_try_ms = 0;
  proxy_msc_state = PROXY_ST_WAIT_INQ;
  SerialTinyUSB.println("[proxy] MSC DUT attached");
  if (proxy_block_size != DISK_BLOCK_SIZE) {
    SerialTinyUSB.println("[proxy] DUT block size unsupported");
  }
}

void proxy_msc_umount(uint8_t dev_addr) {
  if (dev_addr != proxy_msc_addr) return;
  proxy_cache_invalidate();
  proxy_msc_state = PROXY_ST_NONE;
  __dmb();
  proxy_gen++;
  SerialTinyUSB.println("[proxy] MSC DUT removed");
}

// ------------- HID forwarding -------------

// Core 1: copy boot keyboard/mouse reports into the forwarding queue.
void proxy_hid_submit(uint8_t dev_addr, uint8_t instance, const uint8_t* report, uint16_t len) {
  if (!usb_hid_active) return;

  uint8_t proto = tuh_hid_interface_protocol(dev_addr, instance);
  if (proto != HID_ITF_PROTOCOL_KEYBOARD && proto != HID_ITF_PROTOCOL_MOUSE) return;

  if (instance < CFG_TUH_HID && hid_rep_id[instance] && len > 0) {
    report++;  // strip the report ID: the PC-side descriptors have none
    len--;
  }

  hid_fwd_t m;
  m.kind = proto;
  if (proto == HID_ITF_PROTOCOL_KEYBOARD) {
    if (len < 8) return;
    m.len = 8;
    memcpy(m.data, report, 8);
  } else {
    if (len < 3) return;
    m.len = 3;  // boot mouse: buttons, x, y (wheel/pan are dropped)
    memcpy(m.data, report, 3);
  }
  queue_try_add(&hid_fwd_q, &m);
}

// Core 0: send queued reports through the native HID interfaces.
void hid_proxy_task(void) {
  if (!usb_hid_active) return;

  hid_fwd_t m;
  for (uint8_t i = 0; i < 8; i++) {
    if (!queue_try_remove(&hid_fwd_q, &m)) break;
    if (m.kind == HID_ITF_PROTOCOL_KEYBOARD) {
      if (usb_hid_kbd.ready()) usb_hid_kbd.sendReport(0, m.data, m.len);
    } else {
      if (usb_hid_mouse.ready()) usb_hid_mouse.sendReport(0, m.data, m.len);
    }
  }
}

void proxy_init_queues() {
  queue_init(&proxy_req_q, sizeof(proxy_req_t), 1);
  queue_init(&proxy_rsp_q, sizeof(proxy_rsp_t), 1);
  queue_init(&hid_fwd_q, sizeof(hid_fwd_t), HID_FWD_DEPTH);
}
