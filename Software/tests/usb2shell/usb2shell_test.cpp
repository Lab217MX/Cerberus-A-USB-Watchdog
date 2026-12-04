/*
 * Host-side unit tests for the usb2shell detection core.
 *
 * The vectors are written from the kernel source (scsi_cdl_check /
 * scsi_cdl_enable) and from the usb2shell.com write-up, not from our own
 * parser, so they catch a misreading of the protocol.
 *
 * Build:  make        (runs the C and the C++ build)
 */

#include <stdio.h>
#include <string.h>

#include "usb2shell.h"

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

#define CHECK_EQ(a, b)                                                       \
  do {                                                                       \
    checks++;                                                                \
    long _a = (long)(a), _b = (long)(b);                                     \
    if (_a != _b) {                                                          \
      failures++;                                                            \
      printf("  FAIL %s:%d  %s == %s  (%ld != %ld)\n", __FILE__, __LINE__,   \
             #a, #b, _a, _b);                                                \
    }                                                                        \
  } while (0)

/* --------------------------------------------------------------------- */
/* fixtures                                                              */
/* --------------------------------------------------------------------- */

/* Standard INQUIRY response: 36 bytes. */
static void make_inquiry(uint8_t inq[36], uint8_t version, const char *vendor) {
  memset(inq, 0, 36);
  inq[0] = 0x00;             /* direct access block device */
  inq[2] = version;          /* SPC version byte           */
  inq[3] = 0x02;             /* response data format       */
  inq[4] = 31;               /* additional length          */
  memcpy(&inq[8], vendor, strlen(vendor) > 8 ? 8 : strlen(vendor));
  memcpy(&inq[16], "USB 3.0 DISK    ", 16);
  memcpy(&inq[32], "1.00", 4);
}

/* MODE SENSE(10) reply with a well-formed header. */
static size_t make_mode_sense_ok(uint8_t buf[64], uint16_t page_len) {
  memset(buf, 0, 64);
  uint16_t total = (uint16_t)(U2S_MODE_HEADER_LEN + 4 + page_len);
  uint16_t field = (uint16_t)(total - 2);   /* header field excludes itself */
  buf[0] = (uint8_t)(field >> 8);
  buf[1] = (uint8_t)(field & 0xFF);
  buf[2] = 0x00;                            /* medium type           */
  buf[3] = 0x00;                            /* device specific       */
  buf[4] = 0x00;                            /* LONGLBA               */
  buf[5] = 0x00;
  buf[6] = 0x00;                            /* block descriptor len  */
  buf[7] = 0x00;
  buf[8] = U2S_CDL_PAGE;                    /* 0x0A                  */
  buf[9] = U2S_CDL_SUBPAGE;                 /* 0xF2                  */
  buf[10] = (uint8_t)(page_len >> 8);
  buf[11] = (uint8_t)(page_len & 0xFF);
  return total;
}

/* MODE SENSE(6) reply: 4-byte header, no subpage addressing. */
static size_t make_mode_sense6_ok(uint8_t buf[64], uint8_t page_len) {
  memset(buf, 0, 64);
  buf[0] = (uint8_t)(U2S_MODE6_HEADER_LEN + 2 + page_len - 1); /* data.length */
  buf[1] = 0x00;                       /* medium type                 */
  buf[2] = 0x00;
  buf[3] = 0x00;                       /* block descriptor length     */
  buf[4] = U2S_CDL_PAGE;               /* page code                   */
  buf[5] = page_len;
  return (size_t)U2S_MODE6_HEADER_LEN + 2 + page_len;
}

/* MODE SENSE(10) reply an attacker uses: the header lies. */
static void make_mode_sense_hostile(uint8_t buf[64], uint16_t field,
                                    uint16_t bd_len) {
  memset(buf, 0, 64);
  buf[0] = (uint8_t)(field >> 8);
  buf[1] = (uint8_t)(field & 0xFF);
  buf[6] = (uint8_t)(bd_len >> 8);
  buf[7] = (uint8_t)(bd_len & 0xFF);
}

/* --------------------------------------------------------------------- */
/* tests                                                                 */
/* --------------------------------------------------------------------- */

static void test_cdb_builders(void) {
  printf("cdb builders\n");
  uint8_t cdb[12];

  u2s_cdb_report_opcodes(cdb, U2S_OP_READ_16);
  CHECK_EQ(cdb[0], 0xA3);     /* MAINTENANCE IN                 */
  CHECK_EQ(cdb[1], 0x0C);     /* REPORT SUPPORTED OPERATION CODES */
  CHECK_EQ(cdb[2], 1);        /* one command format            */
  CHECK_EQ(cdb[3], 0x88);     /* READ_16                       */
  CHECK_EQ(((uint32_t)cdb[6] << 24) | ((uint32_t)cdb[7] << 16) |
           ((uint32_t)cdb[8] << 8) | cdb[9], 20); /* BE32 at 6..9 */

  /* service-action form (READ_32: VARIABLE_LENGTH_CMD + sa 0x0009) */
  u2s_cdb_report_opcodes_sa(cdb, U2S_OP_VARIABLE_LENGTH, U2S_SA_READ_32);
  CHECK_EQ(cdb[2], 3);        /* one command + service action  */
  CHECK_EQ(cdb[3], 0x7F);     /* VARIABLE_LENGTH_CMD           */
  CHECK_EQ((cdb[4] << 8) | cdb[5], 0x0009);
  CHECK_EQ(((uint32_t)cdb[6] << 24) | ((uint32_t)cdb[7] << 16) |
           ((uint32_t)cdb[8] << 8) | cdb[9], 16); /* COMMAND_SIZE(0x7F)=12 */

  u2s_cdb_mode_sense_cdl(cdb);
  CHECK_EQ(cdb[0], 0x5A);     /* MODE SENSE(10) */
  CHECK_EQ(cdb[1], 0x08);     /* DBD=1          */
  CHECK_EQ(cdb[2], 0x0A);     /* page           */
  CHECK_EQ(cdb[3], 0xF2);     /* subpage        */
  CHECK_EQ((cdb[7] << 8) | cdb[8], 64);

  uint8_t cdb6[6];
  u2s_cdb_inquiry_vpd(U2S_VPD_ATA, cdb6);
  CHECK_EQ(cdb6[0], U2S_OP_INQUIRY);
  CHECK_EQ(cdb6[1], 0x01);    /* EVPD                     */
  CHECK_EQ(cdb6[2], 0x89);    /* ATA Information page     */
  CHECK_EQ((cdb6[3] << 8) | cdb6[4], U2S_VPD_ALLOC);
}

static void test_inquiry_gate(void) {
  printf("inquiry gate\n");
  uint8_t inq[36];
  u2s_result_t r;

  /* ATA bridge on SPC-5 (0x07 -> scsi_level 8): keep going */
  make_inquiry(inq, 0x07, "ATA     ");
  u2s_result_init(&r);
  u2s_eval_inquiry(&r, inq, 36);
  CHECK(r.is_ata);
  CHECK_EQ(r.scsi_level, 8);
  CHECK_EQ(r.verdict, U2S_VERDICT_UNKNOWN);   /* undecided so far */

  /* ATA bridge on SPC-4 (0x06 -> 7): kernel never calls scsi_cdl_check */
  make_inquiry(inq, 0x06, "ATA     ");
  u2s_result_init(&r);
  u2s_eval_inquiry(&r, inq, 36);
  CHECK_EQ(r.scsi_level, 7);
  CHECK_EQ(r.verdict, U2S_VERDICT_CLEAN);

  /* Ordinary stick: undecided, the probe must ask VPD 0x89 next */
  make_inquiry(inq, 0x07, "SanDisk ");
  u2s_result_init(&r);
  u2s_eval_inquiry(&r, inq, 36);
  CHECK(!r.is_ata);
  CHECK_EQ(r.verdict, U2S_VERDICT_UNKNOWN);
  CHECK_EQ(r.stage, U2S_STAGE_INQUIRY);

  /* Truncated reply */
  u2s_result_init(&r);
  u2s_eval_inquiry(&r, inq, 12);
  CHECK(r.flags & U2S_FLAG_SHORT_REPLY);
}

static void test_vpd89(void) {
  printf("VPD page 0x89\n");
  uint8_t vpd[64];
  u2s_result_t r;

  /* full page: header + 60 bytes */
  memset(vpd, 0, sizeof(vpd));
  vpd[0] = 0x00;
  vpd[1] = U2S_VPD_ATA;
  vpd[2] = 0x00;
  vpd[3] = 0x3C;                 /* 60-byte page */
  u2s_result_init(&r);
  CHECK(u2s_eval_vpd89(&r, vpd, 64));
  CHECK(r.is_ata);
  CHECK(r.ata_via_vpd);
  CHECK_EQ(r.vpd89_len, 60);
  CHECK_EQ(r.stage, U2S_STAGE_VPD);

  /* header-only page is enough for the kernel's presence check */
  u2s_result_init(&r);
  CHECK(u2s_eval_vpd89(&r, vpd, 4));
  CHECK(r.is_ata);

  /* wrong page code, zero page length, short and NULL: absent */
  u2s_result_init(&r);
  vpd[1] = 0x88;
  CHECK(!u2s_eval_vpd89(&r, vpd, 64));
  CHECK(!r.is_ata);

  u2s_result_init(&r);
  vpd[1] = U2S_VPD_ATA;
  vpd[3] = 0x00;
  CHECK(!u2s_eval_vpd89(&r, vpd, 4));

  u2s_result_init(&r);
  CHECK(!u2s_eval_vpd89(&r, vpd, 3));
  CHECK(!u2s_eval_vpd89(&r, NULL, 0));

  /* vendor string is not ATA, VPD establishes it */
  uint8_t inq[36];
  make_inquiry(inq, 0x07, "C7AB    ");
  u2s_result_init(&r);
  u2s_eval_inquiry(&r, inq, 36);
  CHECK(!r.is_ata);
  vpd[3] = 0x3C;
  CHECK(u2s_eval_vpd89(&r, vpd, 64));
  CHECK(r.is_ata);
  CHECK(r.ata_via_vpd);
}

static void test_report_opcodes(void) {
  printf("report supported operation codes\n");
  uint8_t buf[20];
  u2s_result_t r;

  memset(buf, 0, sizeof(buf));

  /* supported, CDLP = 1 */
  buf[1] = 0x0B;   /* bits 4:3 = 01, bits 1:0 = 11 */
  u2s_result_init(&r);
  u2s_eval_report_opcodes(&r, buf, sizeof(buf));
  CHECK(r.cdl_claimed);
  CHECK_EQ(r.cdlp, 1);

  /* supported, CDLP = 2 */
  buf[1] = 0x13;
  u2s_result_init(&r);
  u2s_eval_report_opcodes(&r, buf, sizeof(buf));
  CHECK(r.cdl_claimed);
  CHECK_EQ(r.cdlp, 2);

  /* supported, no CDL */
  buf[1] = 0x03;
  u2s_result_init(&r);
  u2s_eval_report_opcodes(&r, buf, sizeof(buf));
  CHECK(!r.cdl_claimed);
  CHECK_EQ(r.verdict, U2S_VERDICT_CLEAN);

  /* not supported */
  buf[1] = 0x00;
  u2s_result_init(&r);
  u2s_eval_report_opcodes(&r, buf, sizeof(buf));
  CHECK(!r.cdl_claimed);

  /* short reply: the kernel treats RSOC as failed -> no CDL */
  u2s_result_init(&r);
  u2s_eval_report_opcodes(&r, buf, 5);
  CHECK(!r.cdl_claimed);
  CHECK(r.flags & U2S_FLAG_SHORT_REPLY);
}

static void test_mode_sense_legit(void) {
  printf("mode sense, conforming CDL device\n");
  uint8_t buf[64];
  u2s_result_t r;
  u2s_sim_t sim;

  size_t rx = make_mode_sense_ok(buf, 26);
  u2s_simulate_kernel(buf, rx, U2S_MODE_HEADER_LEN, &sim);
  CHECK(!sim.underflow);
  CHECK_EQ(sim.offset, 8);
  CHECK_EQ(sim.len, 30);
  CHECK(!sim.oob_clear);
  CHECK(!sim.oob_leak);

  u2s_result_init(&r);
  u2s_eval_mode_sense(&r, buf, rx);
  CHECK_EQ(r.data_length, rx);
  CHECK_EQ(r.block_descriptor_len, 0);
  CHECK_EQ(r.verdict, U2S_VERDICT_CAPABLE);
}

static void test_mode_sense_hostile_big(void) {
  printf("mode sense, hostile (block descriptor past the buffer)\n");
  uint8_t buf[64];
  u2s_result_t r;
  u2s_sim_t sim;

  /* mode data length field 0 -> data.length = 2, block descriptor length 56 */
  make_mode_sense_hostile(buf, 0x0000, 56);
  u2s_simulate_kernel(buf, 64, U2S_MODE_HEADER_LEN, &sim);
  CHECK(sim.underflow);
  CHECK_EQ(sim.offset, 64);
  CHECK_EQ(sim.len, 64);
  CHECK(sim.oob_clear);
  CHECK(sim.oob_leak);

  u2s_result_init(&r);
  u2s_eval_mode_sense(&r, buf, 64);
  CHECK_EQ(r.verdict, U2S_VERDICT_HOSTILE);
  CHECK(r.flags & U2S_FLAG_UNDERFLOW);
  CHECK(r.flags & U2S_FLAG_OOB_CLEAR);
  CHECK(r.flags & U2S_FLAG_OOB_LEAK);
  CHECK_EQ(r.kernel_offset, 64);
  CHECK_EQ(r.kernel_len, 64);
}

static void test_mode_sense_hostile_creep(void) {
  printf("mode sense, hostile (one byte past, minimal wrap)\n");
  uint8_t buf[64];
  u2s_result_t r;
  u2s_sim_t sim;

  /* data.length = 8 (field 6), block descriptor length 1 -> offset 9 */
  make_mode_sense_hostile(buf, 0x0006, 1);
  u2s_simulate_kernel(buf, 64, U2S_MODE_HEADER_LEN, &sim);
  CHECK(sim.underflow);
  CHECK_EQ(sim.offset, 9);
  CHECK_EQ(sim.len, 64);
  CHECK(!sim.oob_clear);       /* buf_data[4] = buf[13], still inside   */
  CHECK(sim.oob_leak);         /* 9 + 64 > 64: stack tail goes to device */

  u2s_result_init(&r);
  u2s_eval_mode_sense(&r, buf, 64);
  CHECK_EQ(r.verdict, U2S_VERDICT_HOSTILE);
}

static void test_mode_sense_hostile_max(void) {
  printf("mode sense, hostile (block descriptor length 0xFFFF)\n");
  uint8_t buf[64];
  u2s_result_t r;
  u2s_sim_t sim;

  make_mode_sense_hostile(buf, 0x0000, 0xFFFF);
  u2s_simulate_kernel(buf, 64, U2S_MODE_HEADER_LEN, &sim);
  CHECK(sim.underflow);
  CHECK_EQ(sim.offset, 65543);   /* no 16-bit wrap: size_t arithmetic */
  CHECK_EQ(sim.len, 64);
  CHECK(sim.oob_clear);
  CHECK(sim.oob_leak);

  u2s_result_init(&r);
  u2s_eval_mode_sense(&r, buf, 64);
  CHECK_EQ(r.kernel_offset, 65543);
  CHECK_EQ(r.verdict, U2S_VERDICT_HOSTILE);
}

static void test_mode_sense_suspects(void) {
  printf("mode sense, non-conforming but not the exploit\n");
  uint8_t buf[64];
  u2s_result_t r;
  size_t rx;

  /* block descriptors returned although DBD=1 asked for none */
  rx = make_mode_sense_ok(buf, 26);
  buf[6] = 0x00;
  buf[7] = 0x08;                        /* bd_len = 8 */
  u2s_result_init(&r);
  u2s_eval_mode_sense(&r, buf, rx);
  CHECK_EQ(r.verdict, U2S_VERDICT_SUSPECT);
  CHECK(r.flags & U2S_FLAG_BD_PRESENT);

  /* answers a different mode page than the one requested */
  rx = make_mode_sense_ok(buf, 26);
  buf[8] = 0x08;                        /* Caching page */
  u2s_result_init(&r);
  u2s_eval_mode_sense(&r, buf, rx);
  CHECK_EQ(r.verdict, U2S_VERDICT_SUSPECT);
  CHECK(r.flags & U2S_FLAG_WRONG_PAGE);

  /* claims more data than the 64-byte allocation */
  rx = make_mode_sense_ok(buf, 26);
  buf[0] = 0x00;
  buf[1] = 0x50;                        /* data.length = 82 */
  u2s_result_init(&r);
  u2s_eval_mode_sense(&r, buf, 38);
  CHECK_EQ(r.verdict, U2S_VERDICT_SUSPECT);

  /* short reply, header says 0 -> kernel underflows against zeroed buffer */
  memset(buf, 0, 64);
  u2s_result_init(&r);
  u2s_eval_mode_sense(&r, buf, 4);
  CHECK(r.flags & U2S_FLAG_SHORT_REPLY);
  CHECK_EQ(r.verdict, U2S_VERDICT_HOSTILE);
}


static void test_mode_sense_short_bounds(void) {
  printf("mode sense, short replies never read past rx_bytes\n");
  uint8_t buf[64];
  u2s_result_t r;
  size_t full = make_mode_sense_ok(buf, 26);

  /* MODE SENSE(10): header is 8 bytes, page code needs 10 */
  u2s_result_init(&r);
  u2s_eval_mode_sense(&r, buf, 8);
  CHECK(r.flags & U2S_FLAG_SHORT_REPLY);
  CHECK(!(r.flags & U2S_FLAG_WRONG_PAGE));

  u2s_result_init(&r);
  u2s_eval_mode_sense(&r, buf, 9);
  CHECK(r.flags & U2S_FLAG_SHORT_REPLY);
  CHECK(!(r.flags & U2S_FLAG_WRONG_PAGE));

  /* MODE SENSE(6): header is 4 bytes, page code needs 5 */
  full = make_mode_sense6_ok(buf, 4);
  u2s_result_init(&r);
  u2s_eval_mode_sense6(&r, buf, 4);
  CHECK(r.flags & U2S_FLAG_SHORT_REPLY);
  CHECK(!(r.flags & U2S_FLAG_WRONG_PAGE));

  /* full reply still detects a wrong page */
  full = make_mode_sense_ok(buf, 26);
  buf[8] = 0x08;
  u2s_result_init(&r);
  u2s_eval_mode_sense(&r, buf, full);
  CHECK(r.flags & U2S_FLAG_WRONG_PAGE);
}

static void test_mode_sense6(void) {
  printf("mode sense(6) variants\n");
  uint8_t buf[64];
  u2s_result_t r;
  u2s_sim_t sim;
  size_t rx;

  /* conforming reply */
  rx = make_mode_sense6_ok(buf, 4);
  u2s_simulate_kernel(buf, rx, U2S_MODE6_HEADER_LEN, &sim);
  CHECK(!sim.underflow);
  CHECK_EQ(sim.offset, 4);
  CHECK_EQ(sim.len, 6);

  u2s_result_init(&r);
  u2s_eval_mode_sense6(&r, buf, rx);
  CHECK_EQ(r.verdict, U2S_VERDICT_CAPABLE);
  CHECK_EQ(r.variant, 2);

  /* hostile: data.length = 1, block descriptor length 60 -> offset 64 */
  memset(buf, 0, 64);
  buf[0] = 0x00;
  buf[3] = 0x3C;
  u2s_result_init(&r);
  u2s_eval_mode_sense6(&r, buf, 64);
  CHECK_EQ(r.verdict, U2S_VERDICT_HOSTILE);
  CHECK_EQ(r.kernel_offset, 64);
  CHECK(r.flags & U2S_FLAG_UNDERFLOW);

  /* MODE SENSE(10) clean, MODE SENSE(6) hostile: the worst one wins */
  rx = make_mode_sense_ok(buf, 26);
  u2s_result_init(&r);
  u2s_eval_mode_sense(&r, buf, rx);
  CHECK_EQ(r.verdict, U2S_VERDICT_CAPABLE);
  memset(buf, 0, 64);
  buf[0] = 0x00;
  buf[3] = 0x40;
  u2s_eval_mode_sense6(&r, buf, 64);
  CHECK_EQ(r.verdict, U2S_VERDICT_HOSTILE);
  CHECK_EQ(r.variant, 2);
}

static void test_flag_text(void) {
  printf("flag formatting\n");
  char out[64];

  u2s_flag_text(0, out, sizeof(out));
  CHECK(strcmp(out, "-") == 0);

  u2s_flag_text(U2S_FLAG_UNDERFLOW | U2S_FLAG_OOB_LEAK, out, sizeof(out));
  CHECK(strcmp(out, "UNDERFLOW,OOB_LEAK") == 0);

  u2s_flag_text(U2S_FLAG_SUBMIT_FAILED | U2S_FLAG_WRONG_PAGE |
                    U2S_FLAG_BD_PRESENT, out, sizeof(out));
  CHECK(strcmp(out, "SUBMIT_FAILED,WRONG_PAGE,BD_PRESENT") == 0);

  /* truncation must stay NUL-terminated */
  char small[8];
  u2s_flag_text(U2S_FLAG_UNDERFLOW | U2S_FLAG_OOB_CLEAR, small, sizeof(small));
  CHECK(strlen(small) < sizeof(small));
}

int main(void) {
  test_cdb_builders();
  test_inquiry_gate();
  test_vpd89();
  test_report_opcodes();
  test_mode_sense_legit();
  test_mode_sense_hostile_big();
  test_mode_sense_hostile_creep();
  test_mode_sense_hostile_max();
  test_mode_sense_suspects();
  test_mode_sense_short_bounds();
  test_mode_sense6();
  test_flag_text();

  printf("\n%d checks, %d failures\n", checks, failures);
  return failures ? 1 : 0;
}
