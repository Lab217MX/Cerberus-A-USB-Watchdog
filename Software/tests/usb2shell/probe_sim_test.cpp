/*
 * End-to-end test of the usb2shell probe state machine.
 *
 * A fake TinyUSB MSC host answers the CBWs that usb2shell_probe.cpp emits,
 * modelling several devices (ordinary stick, ATA bridge without CDL, honest
 * CDL drive, malicious MODE SENSE header on (10), on (6), failing (10)).
 * The test asserts the verdict, the command count and that no write command
 * is ever issued.
 */

#include <stdio.h>
#include <string.h>

#include "Arduino.h"
#include "Adafruit_TinyUSB.h"
#include "usb2shell.h"
#include "usb2shell_probe.h"

/* --------------------------------------------------------------------- */
/* fake platform                                                         */
/* --------------------------------------------------------------------- */

static unsigned long g_now = 1000;
extern "C" unsigned long millis(void) { return g_now; }

typedef struct {
  uint8_t  inq_version;
  const char *vendor;
  bool     vpd89_present;
  uint16_t vpd89_len;
  bool     rsoc_claim[4]; /* READ_16, WRITE_16, READ_32, WRITE_32 */
  uint8_t  cdlp;
  bool     ms10_ok;
  uint16_t ms10_field;   /* mode data length field                 */
  uint16_t ms10_bd;      /* block descriptor length                */
  uint8_t  ms10_page;
  uint8_t  ms10_subpage;
  bool     ms6_ok;
  uint8_t  ms6_field;
  uint8_t  ms6_bd;
  uint8_t  ms6_page;
} model_t;

static model_t g_model;

static bool     g_pending = false;
static msc_cbw_t g_cbw;
static msc_csw_t g_csw;
static uint8_t *g_data = NULL;
static uint32_t g_len = 0;
static tuh_msc_complete_cb_t g_cb = NULL;
static uintptr_t g_arg = 0;
static uint8_t g_daddr = 0;

static int g_cmd_inquiry = 0;
static int g_cmd_vpd = 0;
static int g_cmd_rsoc = 0;
static int g_cmd_ms10 = 0;
static int g_cmd_ms6 = 0;
static int g_cmd_other = 0;

bool tuh_msc_ready(uint8_t dev_addr) {
  (void)dev_addr;
  return true;
}

bool tuh_msc_scsi_command(uint8_t daddr, const msc_cbw_t *cbw, void *data,
                          tuh_msc_complete_cb_t complete_cb, uintptr_t arg) {
  g_daddr = daddr;
  g_cbw = *cbw;
  g_data = (uint8_t *)data;
  g_len = cbw->total_bytes;
  g_cb = complete_cb;
  g_arg = arg;
  g_pending = true;
  return true;
}

static void fake_fail(void) {
  g_csw.status = MSC_CSW_STATUS_FAILED;
  g_csw.data_residue = g_len;
}

static void fake_deliver(void) {
  if (!g_pending) return;
  g_pending = false;

  memset(g_data, 0, g_len);
  g_csw.signature = MSC_CSW_SIGNATURE;
  g_csw.tag = g_cbw.tag;
  g_csw.status = MSC_CSW_STATUS_PASSED;
  g_csw.data_residue = 0;

  const uint8_t *c = g_cbw.command;

  switch (c[0]) {
    case 0x12: {  /* INQUIRY */
      if (c[1] & 0x01) {  /* EVPD */
        g_cmd_vpd++;
        const uint16_t alloc = (uint16_t)((c[3] << 8) | c[4]);
        if (c[2] != 0x89 || alloc != g_len || g_len < 4) {
          g_cmd_other++;
          fake_fail();
          break;
        }
        if (!g_model.vpd89_present) { fake_fail(); break; }
        uint16_t plen = g_model.vpd89_len ? g_model.vpd89_len : 60;
        g_data[0] = 0x00;
        g_data[1] = 0x89;
        g_data[2] = (uint8_t)(plen >> 8);
        g_data[3] = (uint8_t)(plen & 0xFF);
        break;
      }

      g_cmd_inquiry++;
      if (g_len < 36) { fake_fail(); break; }
      g_data[0] = 0x00;
      g_data[2] = g_model.inq_version;
      g_data[3] = 0x02;
      g_data[4] = 31;
      memset(&g_data[8], ' ', 8);
      memcpy(&g_data[8], g_model.vendor,
             strlen(g_model.vendor) > 8 ? 8 : strlen(g_model.vendor));
      memcpy(&g_data[16], "USB 3.0 DISK    ", 16);
      memcpy(&g_data[32], "1.00", 4);
      break;
    }

    case 0xA3: {  /* REPORT SUPPORTED OPERATION CODES */
      g_cmd_rsoc++;
      int idx = -1;
      const uint8_t op = c[3];
      const uint16_t sa = (uint16_t)((c[4] << 8) | c[5]);
      const uint32_t alloc = ((uint32_t)c[6] << 24) |
                             ((uint32_t)c[7] << 16) |
                             ((uint32_t)c[8] << 8) | c[9];
      if (op == 0x88 && c[2] == 1 && sa == 0) idx = 0;
      else if (op == 0x8A && c[2] == 1 && sa == 0) idx = 1;
      else if (op == 0x7F && c[2] == 3 && sa == 0x09) idx = 2;
      else if (op == 0x7F && c[2] == 3 && sa == 0x0B) idx = 3;

      /* reject a malformed RSOC (wrong service action or allocation length) */
      if (idx < 0 || alloc != ((idx < 2) ? 20u : 16u) ||
          g_len != ((idx < 2) ? 20u : 16u)) {
        g_cmd_other++;
        fake_fail();
        break;
      }
      if (!g_model.rsoc_claim[idx]) { fake_fail(); break; }
      g_data[0] = 0x00;
      g_data[1] = (uint8_t)(0x03 | (g_model.cdlp << 3));
      break;
    }

    case 0x5A: {  /* MODE SENSE(10) */
      g_cmd_ms10++;
      if (!g_model.ms10_ok) { fake_fail(); break; }
      g_data[0] = (uint8_t)(g_model.ms10_field >> 8);
      g_data[1] = (uint8_t)(g_model.ms10_field & 0xFF);
      g_data[6] = (uint8_t)(g_model.ms10_bd >> 8);
      g_data[7] = (uint8_t)(g_model.ms10_bd & 0xFF);
      g_data[8] = g_model.ms10_page;
      g_data[9] = g_model.ms10_subpage;
      g_data[10] = 0x00;
      g_data[11] = 0x1A;
      break;
    }

    case 0x1A: {  /* MODE SENSE(6) */
      g_cmd_ms6++;
      if (!g_model.ms6_ok) { fake_fail(); break; }
      g_data[0] = g_model.ms6_field;
      g_data[1] = 0x00;
      g_data[2] = 0x00;
      g_data[3] = g_model.ms6_bd;
      g_data[4] = g_model.ms6_page;
      g_data[5] = 0x1A;
      break;
    }

    default:
      g_cmd_other++;
      fake_fail();
      break;
  }

  tuh_msc_complete_data_t d;
  d.cbw = &g_cbw;
  d.csw = &g_csw;
  d.scsi_data = g_data;
  d.user_arg = g_arg;
  if (g_cb) g_cb(g_daddr, &d);
}

/* --------------------------------------------------------------------- */
/* harness                                                               */
/* --------------------------------------------------------------------- */

static u2s_result_t g_result;
static bool g_reported = false;
static int g_reports = 0;

static void on_report(uint8_t dev_addr, const u2s_result_t *r) {
  (void)dev_addr;
  g_result = *r;
  g_reported = true;
  g_reports++;
}

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond)                                                          \
  do {                                                                       \
    g_checks++;                                                              \
    if (!(cond)) {                                                           \
      g_failures++;                                                          \
      printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);               \
    }                                                                        \
  } while (0)

#define CHECK_EQ(a, b)                                                       \
  do {                                                                       \
    g_checks++;                                                              \
    long _a = (long)(a), _b = (long)(b);                                     \
    if (_a != _b) {                                                          \
      g_failures++;                                                          \
      printf("  FAIL %s:%d  %s == %s  (%ld != %ld)\n", __FILE__, __LINE__,   \
             #a, #b, _a, _b);                                                \
    }                                                                        \
  } while (0)

static void run(const model_t *m, const char *name) {
  printf("%s\n", name);

  g_model = *m;
  g_now = 1000;
  g_pending = false;
  g_reported = false;
  g_reports = 0;
  memset(&g_result, 0, sizeof(g_result));
  g_cmd_inquiry = g_cmd_vpd = g_cmd_rsoc = g_cmd_ms10 = g_cmd_ms6 = g_cmd_other = 0;

  u2s_probe_start(1, 0);

  for (int i = 0; i < 500 && !g_reported; i++) {
    g_now += 5;
    fake_deliver();
    u2s_probe_task();
  }

  CHECK(g_reported);
  CHECK_EQ(g_reports, 1);
  CHECK(!u2s_probe_busy());
  CHECK_EQ(g_cmd_other, 0);   /* never a MODE SELECT or anything else */
}

static model_t base_model(void) {
  model_t m;
  memset(&m, 0, sizeof(m));
  m.inq_version   = 0x07;
  m.vendor        = "ATA     ";
  m.rsoc_claim[0] = true;   /* READ_16 */
  m.cdlp          = 1;
  m.ms10_ok       = true;
  m.ms10_field    = 36;     /* data.length 38 = 8 + 4 + 26 */
  m.ms10_bd       = 0;
  m.ms10_page     = 0x0A;
  m.ms10_subpage  = 0xF2;
  m.ms6_ok        = true;
  m.ms6_field     = 9;      /* data.length 10 = 4 + 2 + 4 */
  m.ms6_bd        = 0;
  m.ms6_page      = 0x0A;
  return m;
}

static void test_abort_discards_probe(void) {
  printf("abort drops the probe without a verdict\n");
  model_t normal = base_model();
  normal.vendor = "SanDisk ";
  run(&normal, "prime last result");

  u2s_probe_start(2, 0);
  u2s_probe_task();        /* pick up the request */
  u2s_probe_task();        /* submit INQUIRY      */
  u2s_probe_abort(2);
  CHECK(!u2s_probe_busy());

  fake_deliver();          /* completion that was still in flight */
  u2s_probe_task();
  CHECK_EQ(g_reports, 1);  /* abort did not publish a verdict */

  uint8_t addr = 0;
  const u2s_result_t *last = u2s_probe_last(&addr);
  CHECK(last != NULL);
  CHECK_EQ(addr, 1);
  CHECK_EQ(last->verdict, U2S_VERDICT_CLEAN);
}

static void test_timeout_discards_inflight(void) {
  printf("timeout discards the in-flight completion\n");
  model_t normal = base_model();
  normal.vendor = "SanDisk ";
  run(&normal, "prime last result");

  g_reported = false;
  u2s_probe_start(2, 0);
  u2s_probe_task();
  u2s_probe_task();

  g_now += 4000;
  u2s_probe_task();        /* deadline expires, probe finishes */
  CHECK(g_reported);
  CHECK(g_result.flags & U2S_FLAG_TIMEOUT);
  CHECK_EQ(g_reports, 2);

  fake_deliver();          /* stale completion for the timed-out command */
  u2s_probe_task();
  CHECK_EQ(g_reports, 2);
}

int main(void) {
  u2s_probe_set_report(on_report);

  model_t normal = base_model();
  normal.vendor = "SanDisk ";
  run(&normal, "ordinary stick: INQUIRY + VPD 0x89, then CLEAN");
  CHECK_EQ(g_result.verdict, U2S_VERDICT_CLEAN);
  CHECK_EQ(g_cmd_inquiry, 1);
  CHECK_EQ(g_cmd_vpd, 1);
  CHECK_EQ(g_cmd_rsoc, 0);
  CHECK_EQ(g_cmd_ms10, 0);
  CHECK(!g_result.is_ata);

  model_t spc4 = base_model();
  spc4.inq_version = 0x06;   /* SPC-4: kernel skips the CDL check */
  run(&spc4, "ATA bridge on SPC-4: CLEAN without further commands");
  CHECK_EQ(g_result.verdict, U2S_VERDICT_CLEAN);
  CHECK_EQ(g_cmd_vpd, 0);    /* vendor already says ATA */
  CHECK_EQ(g_cmd_rsoc, 0);

  model_t nonAtaNoVpd = base_model();
  nonAtaNoVpd.vendor = "Generic ";
  nonAtaNoVpd.vpd89_present = false;
  run(&nonAtaNoVpd, "non-ATA without VPD 0x89: CLEAN after the VPD INQUIRY");
  CHECK_EQ(g_result.verdict, U2S_VERDICT_CLEAN);
  CHECK_EQ(g_cmd_inquiry, 1);
  CHECK_EQ(g_cmd_vpd, 1);
  CHECK_EQ(g_cmd_rsoc, 0);
  CHECK_EQ(g_cmd_ms10, 0);
  CHECK(!g_result.is_ata);

  /* The real PoC: arbitrary vendor, ATA via VPD 0x89, hostile MODE SENSE. */
  model_t poc = base_model();
  poc.vendor = "C7AB    ";
  poc.vpd89_present = true;
  poc.vpd89_len = 60;
  poc.ms10_field = 0;    /* data.length = 2 */
  poc.ms10_bd = 56;      /* offset = 64     */
  run(&poc, "C7AB PoC: ATA via VPD 0x89, hostile MODE SENSE(10) => HOSTILE");
  CHECK_EQ(g_result.verdict, U2S_VERDICT_HOSTILE);
  CHECK(g_result.is_ata);
  CHECK(g_result.ata_via_vpd);
  CHECK_EQ(g_result.vpd89_len, 60);
  CHECK_EQ(g_cmd_vpd, 1);
  CHECK_EQ(g_cmd_rsoc, 1);
  CHECK_EQ(g_cmd_ms10, 1);
  CHECK(g_result.flags & U2S_FLAG_UNDERFLOW);

  /* Vendor already ATA: the VPD INQUIRY must not be sent even if supported. */
  model_t ataWithVpd = base_model();
  ataWithVpd.vpd89_present = true;
  run(&ataWithVpd, "ATA vendor skips the VPD 0x89 INQUIRY");
  CHECK_EQ(g_result.verdict, U2S_VERDICT_CAPABLE);
  CHECK_EQ(g_cmd_vpd, 0);
  CHECK(!g_result.ata_via_vpd);   /* determined by the vendor field */
  CHECK(g_result.is_ata);

  model_t nonAtaVpdHonest = base_model();
  nonAtaVpdHonest.vendor = "C7AB    ";
  nonAtaVpdHonest.vpd89_present = true;
  run(&nonAtaVpdHonest, "non-ATA vendor + VPD 0x89 + CDL: CAPABLE");
  CHECK_EQ(g_result.verdict, U2S_VERDICT_CAPABLE);
  CHECK(g_result.ata_via_vpd);
  CHECK_EQ(g_cmd_vpd, 1);

  model_t nocdl = base_model();
  nocdl.rsoc_claim[0] = false;
  run(&nocdl, "ATA bridge, no CDL: CLEAN after all four REPORT OP CODES");
  CHECK_EQ(g_result.verdict, U2S_VERDICT_CLEAN);
  CHECK_EQ(g_cmd_rsoc, 4);
  CHECK_EQ(g_cmd_ms10, 0);

  model_t write16 = base_model();
  write16.rsoc_claim[0] = false;
  write16.rsoc_claim[1] = true;   /* only WRITE_16 claims CDL */
  run(&write16, "CDL only on WRITE_16: CAPABLE after two queries");
  CHECK_EQ(g_result.verdict, U2S_VERDICT_CAPABLE);
  CHECK_EQ(g_cmd_rsoc, 2);
  CHECK_EQ(g_cmd_ms10, 1);

  model_t write32 = base_model();
  write32.rsoc_claim[0] = false;
  write32.rsoc_claim[1] = false;
  write32.rsoc_claim[2] = false;
  write32.rsoc_claim[3] = true;   /* only WRITE_32 claims CDL */
  run(&write32, "CDL only on WRITE_32: CAPABLE after four queries");
  CHECK_EQ(g_result.verdict, U2S_VERDICT_CAPABLE);
  CHECK_EQ(g_cmd_rsoc, 4);

  model_t honest = base_model();
  run(&honest, "honest CDL drive: CAPABLE, both mode sense variants");
  CHECK_EQ(g_result.verdict, U2S_VERDICT_CAPABLE);
  CHECK_EQ(g_cmd_rsoc, 1);
  CHECK_EQ(g_cmd_ms10, 1);
  CHECK_EQ(g_cmd_ms6, 1);

  model_t hostile10 = base_model();
  hostile10.ms10_field = 0;      /* data.length = 2 */
  hostile10.ms10_bd = 56;        /* offset = 64      */
  run(&hostile10, "hostile MODE SENSE(10): HOSTILE, MS(6) not needed");
  CHECK_EQ(g_result.verdict, U2S_VERDICT_HOSTILE);
  CHECK_EQ(g_result.kernel_offset, 64);
  CHECK_EQ(g_result.kernel_len, 64);
  CHECK_EQ(g_result.variant, 1);
  CHECK(g_result.flags & U2S_FLAG_UNDERFLOW);
  CHECK_EQ(g_cmd_ms6, 0);

  model_t hostile6 = base_model();
  hostile6.ms6_field = 0;        /* data.length = 1 */
  hostile6.ms6_bd = 60;          /* offset = 64     */
  run(&hostile6, "hostile only on MODE SENSE(6): HOSTILE");
  CHECK_EQ(g_result.verdict, U2S_VERDICT_HOSTILE);
  CHECK_EQ(g_result.kernel_offset, 64);
  CHECK_EQ(g_result.variant, 2);
  CHECK_EQ(g_cmd_ms6, 1);

  model_t ms10fail = base_model();
  ms10fail.ms10_ok = false;      /* CHECK CONDITION on MODE SENSE(10) */
  run(&ms10fail, "MODE SENSE(10) rejected, MODE SENSE(6) clean: CAPABLE");
  CHECK_EQ(g_result.verdict, U2S_VERDICT_CAPABLE);
  CHECK(g_result.flags & U2S_FLAG_BAD_STATUS);
  CHECK_EQ(g_cmd_ms6, 1);

  model_t ms10failhostile6 = ms10fail;
  ms10failhostile6.ms6_field = 0;
  ms10failhostile6.ms6_bd = 60;
  run(&ms10failhostile6, "MODE SENSE(10) rejected, MODE SENSE(6) hostile: HOSTILE");
  CHECK_EQ(g_result.verdict, U2S_VERDICT_HOSTILE);

  test_abort_discards_probe();
  test_timeout_discards_inflight();

  printf("\n%d checks, %d failures\n", g_checks, g_failures);
  return g_failures ? 1 : 0;
}
