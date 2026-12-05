#include "sniffer_mode.h"
#include "usb_proxy.h"
#include "Petme8x8.h"
#include "Picopixel.h"
#include <Adafruit_SSD1306.h>
#include <hardware/watchdog.h>
#include <hardware/structs/io_bank0.h>
#include <pico/stdlib.h>
#include <stdarg.h>
#include <string.h>

#ifndef HOST_PIN_DP
#define HOST_PIN_DP 0       // D+ for the host bus; D- = D+ + 1 (matches Cerberus.ino)
#endif
#ifndef OLED_WIDTH
#define OLED_WIDTH 128
#endif

// The OLED object lives in Cerberus.ino (Core 0 owns it).
extern Adafruit_SSD1306 display;

volatile bool sniffer_ok = false;
volatile USBSpeed sniffer_speed = USBSpeed::FULL_SPEED;
volatile bool sniffer_show_sof = false;

// Runtime requests from the Core 0 command handler to the sniffer on Core 1
#define SNIFF_REQ_NONE  0
#define SNIFF_REQ_FS    1
#define SNIFF_REQ_LS    2
#define SNIFF_REQ_RESET 3
volatile uint8_t sniff_req = SNIFF_REQ_NONE;
volatile bool sniff_restarting = false;  // Core 1 is re-arming PIO/DMA
volatile bool sniff_core0_in_task = false;  // Core 0 is inside taskCore0()

pkt_rec_t sniff_ring_c1[PKT_RING_SIZE];
pkt_rec_t sniff_ring_c0[PKT_RING_SIZE];
volatile uint32_t sniff_head_c1 = 0, sniff_tail_c1 = 0, sniff_drop_c1 = 0;
volatile uint32_t sniff_head_c0 = 0, sniff_tail_c0 = 0, sniff_drop_c0 = 0;
volatile uint32_t sniff_sof_count = 0;
uint32_t sniff_print_drops = 0;      // Core 0: lines dropped to keep CDC non-blocking

USBSnifferPIO sniffer;

static void sniff_store(pkt_rec_t* ring, volatile uint32_t* head,
                        volatile uint32_t* tail, volatile uint32_t* drops,
                        const USBPacket& pkt) {
  if (pkt.pid == USBPID::SOF) {
    // Both decoding cores can call this; keep the counter coherent.
    uint32_t n = __atomic_add_fetch(&sniff_sof_count, 1u, __ATOMIC_RELAXED);
    if (!sniffer_show_sof) return;
    // ~1000 SOF/s would flood the console (and can wedge the CDC): sample.
    if ((n % SNIFF_SOF_DECIM) != 0) return;
  }

  uint32_t h = *head;
  uint32_t used = (uint32_t)(h - *tail);
  if (used >= PKT_RING_SIZE) {
    (*drops)++;
    return;
  }
  // Overload policy: the CBW (31 B) and CSW (13 B) are short DATA packets, and
  // losing one hides a whole transfer. Keep the last quarter of the ring for
  // them and drop full-size payloads first.
  if ((USBPacketType)pkt.type == USBPacketType::DATA && pkt.data_length >= 32
      && used >= (PKT_RING_SIZE - PKT_RING_SIZE / 4)) {
    (*drops)++;
    return;
  }

  pkt_rec_t* r = &ring[h & (PKT_RING_SIZE - 1)];
  r->timestamp_us = pkt.timestamp_us;
  r->seq = pkt.capture_seq;
  r->frame_number = pkt.frame_number;
  r->type = (uint8_t)pkt.type;
  r->pid = pkt.pid;
  r->addr = pkt.addr;
  r->endp = pkt.endp;
  r->crc_valid = pkt.crc_valid ? 1 : 0;
  r->data_length = (pkt.data_length > sizeof(r->data)) ? (uint8_t)sizeof(r->data) : pkt.data_length;
  memcpy(r->data, pkt.data, r->data_length);

  __dmb();
  *head = h + 1;
}

void sniff_on_packet_core1(const USBPacket& pkt) {
  sniff_store(sniff_ring_c1, &sniff_head_c1, &sniff_tail_c1, &sniff_drop_c1, pkt);
}

void sniff_on_packet_core0(const USBPacket& pkt) {
  sniff_store(sniff_ring_c0, &sniff_head_c0, &sniff_tail_c0, &sniff_drop_c0, pkt);
}

void sniff_reset_rings() {
  sniff_tail_c1 = sniff_head_c1;
  sniff_tail_c0 = sniff_head_c0;
  sniff_drop_c1 = 0;
  sniff_drop_c0 = 0;
}

// Runs on Core 1 (setup1 before the mode is known, loop1 on speed changes).
void sniff_start(USBSpeed speed) {
  sniffer.end();
  sniff_reset_rings();

  bool ok = sniffer.begin(HOST_PIN_DP, speed, 1);
  if (ok) {
    sniffer.onPacket(sniff_on_packet_core1);
    sniffer.onPacketCore0(sniff_on_packet_core0);
    sniffer.enableDualCore(true);
  }
  sniffer_ok = ok;
  sniffer_speed = speed;

  char msg[48];
  if (ok) {
    snprintf(msg, sizeof(msg), "[sniffer] %s capture started",
             (speed == USBSpeed::LOW_SPEED) ? "low-speed" : "full-speed");
  } else {
    snprintf(msg, sizeof(msg), "[sniffer] begin FAILED (PIO/DMA busy)");
  }
  SerialTinyUSB.println(msg);
}

static bool sniff_pop(pkt_rec_t* ring, volatile uint32_t* head,
                      volatile uint32_t* tail, pkt_rec_t* out) {
  uint32_t t = *tail;
  __dmb();
  if (t == *head) return false;
  *out = ring[t & (PKT_RING_SIZE - 1)];
  *tail = t + 1;
  return true;
}

// Peek the oldest record without advancing the consumer index, so the two
// per-core rings can be merged back into capture order before printing.
static bool sniff_peek(pkt_rec_t* ring, volatile uint32_t* head,
                       volatile uint32_t* tail, pkt_rec_t* out) {
  uint32_t t = *tail;
  __dmb();
  if (t == *head) return false;
  *out = ring[t & (PKT_RING_SIZE - 1)];
  return true;
}

static const char* sniff_pid_label(uint8_t pid) {
  switch (pid) {
    case USBPID::OUT:   return "OUT  ";
    case USBPID::IN:    return "IN   ";
    case USBPID::SOF:   return "SOF  ";
    case USBPID::SETUP: return "SETUP";
    case USBPID::DATA0: return "DATA0";
    case USBPID::DATA1: return "DATA1";
    case USBPID::ACK:   return "ACK  ";
    case USBPID::NAK:   return "NAK  ";
    case USBPID::STALL: return "STALL";
    case USBPID::PRE:   return "PRE  ";
    default:            return "?????";
  }
}

static const char* sniff_indent(uint8_t type) {
  switch ((USBPacketType)type) {
    case USBPacketType::TOKEN:     return "";
    case USBPacketType::DATA:      return "  ";
    case USBPacketType::HANDSHAKE: return "    ";
    default:                       return "";
  }
}

static const char* sniff_mod_name(uint8_t bit) {
  static const char* names[8] = { "LCtrl", "LShft", "LAlt", "LGui",
                                  "RCtrl", "RShft", "RAlt", "RGui" };
  return (bit < 8) ? names[bit] : NULL;
}

static const char* sniff_key_name(uint8_t k) {
  if (k >= 0x04 && k <= 0x1D) {
    static char letter;
    letter = (char)('a' + (k - 0x04));
    return &letter;
  }
  if (k >= 0x1E && k <= 0x27) {
    static char digit;
    digit = (k == 0x27) ? '0' : (char)('1' + (k - 0x1E));
    return &digit;
  }
  switch (k) {
    case 0x28: return "Enter";
    case 0x29: return "Esc";
    case 0x2A: return "Backspace";
    case 0x2B: return "Tab";
    case 0x2C: return "Space";
    case 0x2D: return "-";
    case 0x2E: return "=";
    case 0x2F: return "[";
    case 0x30: return "]";
    case 0x31: return "\\";
    case 0x32: return "#";
    case 0x33: return ";";
    case 0x34: return "'";
    case 0x35: return "`";
    case 0x36: return ",";
    case 0x37: return ".";
    case 0x38: return "/";
    case 0x39: return "CapsLock";
    case 0x49: return "Insert";
    case 0x4A: return "Home";
    case 0x4B: return "PgUp";
    case 0x4C: return "Delete";
    case 0x4D: return "End";
    case 0x4E: return "PgDn";
    case 0x4F: return "Right";
    case 0x50: return "Left";
    case 0x51: return "Down";
    case 0x52: return "Up";
    default: break;
  }
  if (k >= 0x3A && k <= 0x45) {
    static char fn[4];
    snprintf(fn, sizeof(fn), "F%u", (unsigned)(k - 0x39));
    return fn;
  }
  return NULL;
}

// Core 0: write only if the CDC TX FIFO can take the whole line. The Adafruit
// CDC write() blocks (yielding) while the host is not draining, and a blocked
// Core 0 stops servicing tud_task()/EP0.
bool serial_write_nb(const char* s, size_t n) {
  if (n == 0) return true;
  int space = SerialTinyUSB.availableForWrite();
  if (space < (int)n) return false;
  SerialTinyUSB.write((const uint8_t*)s, n);
  return true;
}

// printf-style line built in RAM and emitted in one non-blocking write.
void serial_println_nb(const char* fmt, ...) {
  char line[128];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(line, sizeof(line) - 2, fmt, ap);
  va_end(ap);
  if (n < 0) return;
  if (n > (int)sizeof(line) - 3) n = (int)sizeof(line) - 3;
  line[n++] = '\r';
  line[n++] = '\n';
  line[n] = '\0';
  if (!serial_write_nb(line, (size_t)n)) {
    sniff_print_drops++;
  }
}

// Core 0: true if `line` is a piece of the device's own console output. The
// device stack has no TX->RX loopback, but a host-side serial monitor/bridge
// can echo everything we print; the shell must never treat that as a command.
bool sniffer_line_is_own_output(const char* line) {
  const char* p = line;
  while (*p == ' ' || *p == '\t') p++;

  // Capture lines: "[  1234567] IN    addr=.." (see sniff_print_packet).
  if (*p == '[') {
    const char* q = p + 1;
    while (*q == ' ') q++;
    if (*q >= '0' && *q <= '9') {
      while (*q >= '0' && *q <= '9') q++;
      if (*q == ']') {
        q++;
        while (*q == ' ') q++;
        static const char* const labels[] = {
          "OUT", "IN", "SOF", "SETUP", "DATA0", "DATA1", "ACK", "NAK", "STALL", "PRE"
        };
        for (uint8_t i = 0; i < sizeof(labels) / sizeof(labels[0]); i++) {
          const char* l = labels[i];
          uint8_t k = 0;
          while (l[k] && q[k] == l[k]) k++;
          if (l[k] == '\0') return true;
        }
      }
    }
  }

  static const char* const prefixes[] = {
    "[sniffer]", "[proxy]", "[+]", "[!]", "[menu]", "===", "BTN ", "No input",
    "Capture", "Running", "Decode", "Clock", "Buffers", "Packets", "CRC err",
    "SYNC err", "Stuff err", "Overflow", "Truncated", "FIFO over", "Ring drops", "CDC full",
    "SOF seen", "HID:", "clkdiv", "pad level", "burst ", "last buffer",
    "logical[", "HELP   -", "F      -", "L      -", "R      -",
    "S      -", "SOF    -", "RAW    -", "REBOOT -"
  };
  for (uint8_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
    const char* pfx = prefixes[i];
    const char* s = p;
    while (*pfx && *s == *pfx) { s++; pfx++; }
    if (*pfx == '\0') return true;
  }
  return false;
}

static int sniff_append(char* buf, int cap, int pos, const char* fmt, ...) {
  if (pos >= cap - 1) return cap - 1;
  va_list ap;
  va_start(ap, fmt);
  int w = vsnprintf(buf + pos, cap - pos, fmt, ap);
  va_end(ap);
  if (w < 0) return pos;
  pos += w;
  return (pos >= cap) ? cap - 1 : pos;
}

// Core 0 only: formats one captured packet and emits it in a single
// non-blocking write (dropped and counted if the console is behind).
#define SNIFF_LINE_MAX 256
static void sniff_print_packet(const pkt_rec_t* r) {
  char out[SNIFF_LINE_MAX];
  int n = 0;

  n = sniff_append(out, sizeof(out), n, "%s[%10lu] %s", sniff_indent(r->type),
                   (unsigned long)r->timestamp_us, sniff_pid_label(r->pid));

  if ((USBPacketType)r->type == USBPacketType::TOKEN) {
    if (r->pid == USBPID::SOF) {
      n = sniff_append(out, sizeof(out), n, " frame=%u", (unsigned)r->frame_number);
    } else {
      n = sniff_append(out, sizeof(out), n, " addr=%u ep=%u",
                       (unsigned)r->addr, (unsigned)r->endp);
    }
  } else if ((USBPacketType)r->type == USBPacketType::DATA) {
    n = sniff_append(out, sizeof(out), n, " len=%-2u  ", (unsigned)r->data_length);
    for (uint8_t i = 0; i < r->data_length; i++) {
      n = sniff_append(out, sizeof(out), n, "%02X ", r->data[i]);
    }
  }

  if ((USBPacketType)r->type != USBPacketType::HANDSHAKE) {
    n = sniff_append(out, sizeof(out), n, " [%s]", r->crc_valid ? "OK" : "CRC_ERR");
  }

  // HID boot-keyboard heuristic: 8-byte DATA on a real endpoint, byte 1
  // reserved to zero. Without the endpoint check every 8-byte control payload
  // (descriptors, SCSI CDBs) was reported as a keyboard report.
  if ((r->pid == USBPID::DATA0 || r->pid == USBPID::DATA1)
      && r->endp != 0 && r->data_length == 8 && r->crc_valid
      && r->data[1] == 0) {
    n = sniff_append(out, sizeof(out), n, "\r\n   HID:");
    bool any_mod = false;
    for (uint8_t b = 0; b < 8; b++) {
      if (r->data[0] & (1u << b)) {
        n = sniff_append(out, sizeof(out), n, " %s", sniff_mod_name(b));
        any_mod = true;
      }
    }
    bool any_key = false;
    for (uint8_t i = 2; i < 8; i++) {
      uint8_t k = r->data[i];
      if (k < 0x04) continue;
      const char* name = sniff_key_name(k);
      if (name) n = sniff_append(out, sizeof(out), n, " [%s]", name);
      else n = sniff_append(out, sizeof(out), n, " [0x%02X]", k);
      any_key = true;
    }
    if (!any_mod && !any_key) n = sniff_append(out, sizeof(out), n, " (release)");
  }

  n = sniff_append(out, sizeof(out), n, "\r\n");
  if (!serial_write_nb(out, (size_t)n)) sniff_print_drops++;
}

void sniffer_print_stats() {
  USBSnifferStats st = sniffer.stats();
  // Non-blocking: a long dump must never wedge Core 0 (see serial_write_nb).
  serial_println_nb("\r\n=== SNIFFER STATS ===");
  serial_println_nb("Capture   : %s",
                    (sniffer_speed == USBSpeed::LOW_SPEED) ? "Low-Speed" : "Full-Speed");
  serial_println_nb("Running   : %s", st.running ? "yes" : "no");
  serial_println_nb("Decode    : %s-core", st.dual_core ? "dual" : "single");
  serial_println_nb("Clock     : %lu MHz", (unsigned long)(st.sys_clock_hz / 1000000UL));
  serial_println_nb("Buffers   : %u words x %u",
                    (unsigned)st.dma_buf_words, (unsigned)st.dma_buf_count);
  serial_println_nb("Packets   : %lu", (unsigned long)st.packets_decoded);
  serial_println_nb("CRC err   : %lu", (unsigned long)st.crc_errors);
  serial_println_nb("SYNC err  : %lu", (unsigned long)st.sync_errors);
  serial_println_nb("Stuff err : %lu", (unsigned long)st.stuffing_errors);
  serial_println_nb("Overflow  : %lu", (unsigned long)st.overflow_errors);
  serial_println_nb("Truncated : %lu", (unsigned long)st.truncated_errors);
  serial_println_nb("FIFO over : %lu", (unsigned long)st.fifo_overruns);
  serial_println_nb("Ring drops: %lu", (unsigned long)(sniff_drop_c1 + sniff_drop_c0));
  serial_println_nb("CDC full  : %lu (lines dropped)", (unsigned long)sniff_print_drops);
  serial_println_nb("SOF seen  : %lu%s", (unsigned long)sniff_sof_count,
                    sniffer_show_sof ? " (shown)" : " (filtered)");
  const char* msc = (proxy_msc_state == PROXY_ST_READY) ? "ready"
                  : (proxy_msc_state == PROXY_ST_WAIT_INQ) ? "init" : "none";
  serial_println_nb("Proxy MSC : %s (%lu blocks x %u)", msc,
                    (unsigned long)proxy_blocks, (unsigned)proxy_block_size);
  serial_println_nb("Proxy HID : %s", usb_hid_active ? "on" : "off");
  serial_println_nb("Proxy TO  : %lu", (unsigned long)proxy_timeouts);
  serial_println_nb("Proxy cache: %lu hit / %lu miss",
                    (unsigned long)proxy_cache_hits, (unsigned long)proxy_cache_misses);
  serial_println_nb("=====================");
}

// SNIFFER diagnostic: one non-blocking dump of the whole sampling chain.
// The DMA words are printed raw (as the PIO wrote them); the decoder
// complements them because Pico-PIO-USB sets INOVER=INVERT on the shared pads.
void sniffer_print_raw(void) {
  USBSnifferStats st = sniffer.stats();
  const uint sm = sniffer.smIndex();
  const uint pio_idx = sniffer.pioIndex();
  PIO pio = (pio_idx == 0) ? pio0 : pio1;

  serial_println_nb("=== RAW DIAG ===");
  serial_println_nb("clk %lu MHz  clkdiv_calc %.3f  pio%u sm%u",
                    (unsigned long)(st.sys_clock_hz / 1000000UL),
                    st.pio_clock_div, pio_idx, sm);

  if (st.running) {
    const uint32_t cd = pio->sm[sm].clkdiv;
    const float cd_inst = (float)(cd >> 16) + (float)((cd >> 8) & 0xFFu) / 256.0f;
    serial_println_nb("clkdiv_reg %lu+%lu/256 = %.4f  enabled %d",
                      (unsigned long)(cd >> 16), (unsigned long)((cd >> 8) & 0xFFu),
                      cd_inst, (int)((pio->ctrl >> sm) & 1u));
    serial_println_nb("rx fifo level %u  empty %d  buffers %lu  overruns %lu",
                      pio_sm_get_rx_fifo_level(pio, sm),
                      pio_sm_is_rx_fifo_empty(pio, sm) ? 1 : 0,
                      (unsigned long)sniffer.completedBuffers(),
                      (unsigned long)st.fifo_overruns);
  } else {
    serial_println_nb("sniffer not running");
  }

  const uint32_t ino0 = (io_bank0_hw->io[0].ctrl >> IO_BANK0_GPIO0_CTRL_INOVER_LSB) & 0x3u;
  const uint32_t ino1 = (io_bank0_hw->io[1].ctrl >> IO_BANK0_GPIO1_CTRL_INOVER_LSB) & 0x3u;
  serial_println_nb("pad level D+=%d D-=%d  INOVER %lu/%lu (1=peri input inverted)",
                    gpio_get(0), gpio_get(1),
                    (unsigned long)ino0, (unsigned long)ino1);

  // 32 back-to-back pad samples: toggling here means the bus is alive.
  uint32_t dp = 0, dm = 0;
  for (int i = 0; i < 32; i++) {
    dp = (dp << 1) | (gpio_get(0) ? 1u : 0u);
    dm = (dm << 1) | (gpio_get(1) ? 1u : 0u);
  }
  serial_println_nb("burst  D+=%08lX D-=%08lX", (unsigned long)dp, (unsigned long)dm);

  serial_println_nb("pkt %lu  sync %lu  crc %lu  overruns %lu",
                    (unsigned long)st.packets_decoded, (unsigned long)st.sync_errors,
                    (unsigned long)st.crc_errors, (unsigned long)st.fifo_overruns);

  uint32_t words[16];
  uint16_t n = sniffer.debugReadLastBuffer(words, 16);
  serial_println_nb("last buffer: %u words (raw, pre-complement)", n);
  for (uint16_t i = 0; (uint16_t)(i + 3) < n; i = (uint16_t)(i + 4)) {
    serial_println_nb("  %02u: %08lX %08lX %08lX %08lX", (unsigned)i,
                      (unsigned long)words[i], (unsigned long)words[i + 1],
                      (unsigned long)words[i + 2], (unsigned long)words[i + 3]);
  }
  if (n >= 4) {
    serial_println_nb("logical[0..3]: %08lX %08lX %08lX %08lX",
                      (unsigned long)(words[0] ^ SNIFFER_WORD_XOR),
                      (unsigned long)(words[1] ^ SNIFFER_WORD_XOR),
                      (unsigned long)(words[2] ^ SNIFFER_WORD_XOR),
                      (unsigned long)(words[3] ^ SNIFFER_WORD_XOR));
  }
}

void show_sniffer_stats() {
  USBSnifferStats st = sniffer.stats();
  uint16_t dvid = 0, dpid = 0;
  bool dut = cerberus_first_device_ids(&dvid, &dpid);

  display.clearDisplay();
  display.setTextColor(SSD1306_WHITE);
  display.setTextSize(1);
  display.setTextWrap(false);

  display.setFont(&Petme8x8);
  display.setCursor(1, 11); display.print("Sniffer");

  if (!sniffer_ok) {
    display.setFont(NULL);
    const char* msg = "begin FAILED";
    int16_t x1, y1;
    uint16_t w, h;
    display.getTextBounds(msg, 0, 0, &x1, &y1, &w, &h);
    int16_t x = (int16_t)((OLED_WIDTH - (int16_t)w) / 2);
    if (x < 0) x = 0;
    display.setCursor(x, 32);
    display.print(msg);
    display.display();
    display.setFont(NULL);
    return;
  }

  display.setFont(&Picopixel);
  display.setCursor(3, 20);  display.printf("P:%lu", (unsigned long)st.packets_decoded);
  display.setCursor(31, 20); display.printf("C:%lu", (unsigned long)st.crc_errors);
  display.setCursor(60, 20); display.printf("D:%lu", (unsigned long)st.sync_errors);
  display.setCursor(3, 30);  display.printf("FIFO:%lu", (unsigned long)st.fifo_overruns);
  display.setCursor(49, 30); display.printf("DROP:%lu", (unsigned long)(sniff_drop_c1 + sniff_drop_c0));
  display.setCursor(3, 39);  display.printf("SOF:%lu", (unsigned long)sniff_sof_count);
  const char* msc = (proxy_msc_state == PROXY_ST_READY) ? "rdy"
                  : (proxy_msc_state == PROXY_ST_WAIT_INQ) ? "init" : "none";
  display.setCursor(49, 39); display.printf("MSC:%s", msc);
  display.setCursor(3, 48);  display.printf("HID:%s", usb_hid_active ? "on" : "off");
  if (dut) {
    display.setCursor(3, 57);
    display.printf("DUT:%04X:%04X", dvid, dpid);
  } else {
    display.setCursor(3, 57);
    display.print("DUT:none");
  }
  if (dut) {
    display.drawBitmap(101, 39, cerberus_usbcable_bitmap(), 21, 21, SSD1306_WHITE);
  }

  display.display();
  display.setFont(NULL);
}

// Decode one odd DMA slot. Called from the Core 0 loop and from the proxy wait
// inside the device MSC callback, where Core 0 would otherwise sit idle while
// the DMA ring laps and the start of every DUT transfer (the CBW) is lost.
void sniff_service_core0_decode() {
  // Also called from the USB IRQ (MSC callback): never re-enter taskCore0().
  if (sniff_req != SNIFF_REQ_NONE || sniff_restarting || sniff_core0_in_task) return;
  sniff_core0_in_task = true;
  __dmb();
  if (!sniff_restarting) sniffer.taskCore0();
  sniff_core0_in_task = false;
}

// Core 0 side of SNIFFER mode: decode odd buffers, then print a bounded batch
// so the next taskCore0() call is only a few hundred microseconds away.
void sniff_loop_core0() {
  // Feed the SNIFFER-mode watchdog: if this loop stops for 8 s the board
  // reboots instead of staying wedged until a physical replug.
  watchdog_update();

  // Device-side proxy work owned by Core 0.
  hid_proxy_task();
  proxy_apply_state();
  device_stack_watchdog();

  // Stay out of the DMA ring while Core 1 is re-arming it for a speed change.
  // Publish taskCore0() activity so Core 1's teardown never races us.
  if (sniff_req == SNIFF_REQ_NONE && !sniff_restarting) {
    sniff_service_core0_decode();

    // Bounded burst: a few lines and a few hundred microseconds per pass, so
    // tud_task() is serviced again almost immediately. A line that does not fit
    // in the CDC is dropped: blocking here starves the rings and loses the
    // newest packets (the CSW that ends every transfer).
    uint32_t t0 = time_us_32();
    for (uint8_t n = 0; n < SNIFF_MAX_LINES; n++) {
      if ((time_us_32() - t0) > SNIFF_PRINT_BUDGET_US) break;

      // Merge the two per-core rings by capture order (DMA buffer index) so
      // the printed stream stays monotonic even if one core decodes later.
      pkt_rec_t a, b;
      bool ha = sniff_peek(sniff_ring_c0, &sniff_head_c0, &sniff_tail_c0, &a);
      bool hb = sniff_peek(sniff_ring_c1, &sniff_head_c1, &sniff_tail_c1, &b);
      if (!ha && !hb) break;

      bool take0;
      if (ha && hb) take0 = (int32_t)(a.seq - b.seq) <= 0;
      else          take0 = ha;

      pkt_rec_t rec = take0 ? a : b;
      // Do not print a packet from buffer S until the other core has decoded
      // every buffer it owns before S; otherwise an older packet could still
      // arrive after this one and break monotonicity.
      uint32_t other = take0 ? sniffer.nextDecodeIndex()
                             : sniffer.nextDecodeIndexCore0();
      if ((int32_t)(other - rec.seq) <= 0) break;

      if (take0) sniff_pop(sniff_ring_c0, &sniff_head_c0, &sniff_tail_c0, &rec);
      else       sniff_pop(sniff_ring_c1, &sniff_head_c1, &sniff_tail_c1, &rec);
      sniff_print_packet(&rec);
    }
  }

  static uint32_t last_oled = 0;
  uint32_t now = millis();
  if (now - last_oled >= 2000) {
    last_oled = now;
    show_sniffer_stats();
  }
}

