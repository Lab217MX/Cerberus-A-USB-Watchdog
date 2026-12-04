/*********************************************************************
  usb2shell detection core — CVE-2026-98232  (implementation)

  Pure C, no Arduino or TinyUSB headers: this file is compiled both by
  the Arduino toolchain (as C++) and by the host-side unit tests.
*********************************************************************/

#include "usb2shell.h"

#include <stdio.h>

#if defined(__cplusplus)
extern "C" {
#endif

static uint16_t u2s_be16(const uint8_t *p) {
  return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

uint8_t u2s_worse(uint8_t a, uint8_t b) {
  return (a > b) ? a : b;
}

void u2s_result_init(u2s_result_t *r) {
  if (!r) return;
  memset(r, 0, sizeof(*r));
  r->verdict = U2S_VERDICT_UNKNOWN;
  r->stage   = U2S_STAGE_IDLE;
}

/* COMMAND_SIZE(opcode) from include/scsi/scsi.h: table[opcode >> 5]. */
static uint8_t u2s_command_size(uint8_t opcode) {
  static const uint8_t sizes[8] = {6, 10, 10, 12, 16, 12, 10, 10};
  return sizes[(opcode >> 5) & 0x07];
}

void u2s_cdb_report_opcodes_sa(uint8_t cdb[12], uint8_t opcode, uint16_t sa) {
  const uint32_t request_len = 4u + u2s_command_size(opcode);

  memset(cdb, 0, 12);
  cdb[0] = U2S_OP_MAINTENANCE_IN;
  cdb[1] = U2S_MI_REPORT_OPCODES;      /* service action */
  if (sa != 0) {
    cdb[2] = 3;                        /* one command format + service action */
    cdb[3] = opcode;
    cdb[4] = (uint8_t)(sa >> 8);
    cdb[5] = (uint8_t)(sa & 0xFF);
  } else {
    cdb[2] = 1;                        /* one command format */
    cdb[3] = opcode;
  }
  /* allocation length: header (4) + COMMAND_SIZE(opcode), BE32 at cdb[6..9] */
  cdb[6] = (uint8_t)(request_len >> 24);
  cdb[7] = (uint8_t)(request_len >> 16);
  cdb[8] = (uint8_t)(request_len >> 8);
  cdb[9] = (uint8_t)(request_len & 0xFF);
}

void u2s_cdb_report_opcodes(uint8_t cdb[12], uint8_t opcode) {
  u2s_cdb_report_opcodes_sa(cdb, opcode, 0);
}

void u2s_cdb_mode_sense_cdl(uint8_t cdb[12]) {
  memset(cdb, 0, 12);
  cdb[0] = U2S_OP_MODE_SENSE_10;
  cdb[1] = 0x08;                       /* DBD: no block descriptors */
  cdb[2] = U2S_CDL_PAGE;               /* 0x0A */
  cdb[3] = U2S_CDL_SUBPAGE;            /* 0xF2 (ATA feature page) */
  cdb[7] = (uint8_t)(U2S_MODE_SENSE_ALLOC >> 8);
  cdb[8] = (uint8_t)(U2S_MODE_SENSE_ALLOC & 0xFF);
}

void u2s_cdb_mode_sense6_cdl(uint8_t cdb[6]) {
  memset(cdb, 0, 6);
  cdb[0] = U2S_OP_MODE_SENSE_6;
  cdb[1] = 0x08;                       /* DBD: no block descriptors */
  cdb[2] = U2S_CDL_PAGE;               /* 0x0A; (6) cannot address subpages */
  cdb[4] = U2S_MODE_SENSE_ALLOC;
}

void u2s_cdb_inquiry_vpd(uint8_t page, uint8_t cdb[6]) {
  memset(cdb, 0, 6);
  cdb[0] = U2S_OP_INQUIRY;
  cdb[1] = 0x01;                       /* EVPD */
  cdb[2] = page;
  cdb[3] = (uint8_t)(U2S_VPD_ALLOC >> 8);
  cdb[4] = (uint8_t)(U2S_VPD_ALLOC & 0xFF);
}

void u2s_eval_inquiry(u2s_result_t *r, const uint8_t *inq, size_t len) {
  if (!r) return;
  if (!inq || len < 16) {
    r->flags |= U2S_FLAG_SHORT_REPLY;
    r->verdict = u2s_worse(r->verdict, U2S_VERDICT_UNKNOWN);
    return;
  }

  /* sdev->scsi_level = inq[2] & 0x0f, then +1 as done in scsi_add_lun() */
  r->inquiry_version = (uint8_t)(inq[2] & 0x0F);
  r->scsi_level = r->inquiry_version;
  if (r->scsi_level >= 2 ||
      (r->scsi_level == 1 && (inq[3] & 0x0F) == 1)) {
    r->scsi_level++;
  }

  memcpy(r->vendor, &inq[8], 8);
  r->vendor[8] = '\0';
  r->is_ata = (memcmp(&inq[8], "ATA     ", 8) == 0);
  r->stage = U2S_STAGE_INQUIRY;

  /*
   * The kernel only calls scsi_cdl_check() for SPC-5 and later. Whether
   * the device counts as ATA does not matter yet: if the vendor field is
   * not "ATA     " the probe asks for VPD page 0x89, which is what the
   * kernel actually uses (sdev->vpd_pg89) to reach scsi_cdl_enable().
   */
  if (r->scsi_level < U2S_SCSI_SPC_5) {
    r->verdict = u2s_worse(r->verdict, U2S_VERDICT_CLEAN);
    r->stage   = U2S_STAGE_DONE;
  }
}

bool u2s_eval_vpd89(u2s_result_t *r, const uint8_t *buf, size_t rx_bytes) {
  if (!r) return false;
  r->stage = U2S_STAGE_VPD;

  /* scsi_vpd_inquiry(): page byte must match and the page length be non-zero */
  if (!buf || rx_bytes < 4 || buf[1] != U2S_VPD_ATA) return false;

  const uint16_t page_len = u2s_be16(&buf[2]);
  if (page_len == 0) return false;

  r->vpd89_len    = page_len;
  r->is_ata       = true;
  r->ata_via_vpd  = true;
  return true;
}

void u2s_eval_report_opcodes_ex(u2s_result_t *r, const uint8_t *buf,
                                size_t len, size_t expected_len) {
  if (!r) return;
  r->stage = U2S_STAGE_REPORT_OPCODES;

  /* scsi_report_opcode() asks for `expected_len` bytes; short is a failure. */
  if (!buf || len < expected_len || len < 4) {
    r->flags |= U2S_FLAG_SHORT_REPLY;
    r->verdict = u2s_worse(r->verdict, U2S_VERDICT_CLEAN);
    r->stage = U2S_STAGE_DONE;
    return;
  }

  r->cdlp = (uint8_t)((buf[1] & 0x18) >> 3);
  const bool supported = ((buf[1] & 0x03) == 0x03);
  if (supported && (r->cdlp == 1 || r->cdlp == 2)) {
    r->cdl_claimed = true;
  }

  if (!r->cdl_claimed) {
    /* No CDL: scsi_cdl_enable() is never called. */
    r->verdict = u2s_worse(r->verdict, U2S_VERDICT_CLEAN);
    r->stage = U2S_STAGE_DONE;
  }
}

void u2s_eval_report_opcodes(u2s_result_t *r, const uint8_t *buf, size_t len) {
  u2s_eval_report_opcodes_ex(r, buf, len, 20);
}

/* Extract mode data length, block descriptor length and data.length. */
typedef struct {
  uint16_t mode_len;
  uint16_t bd_len;
  uint32_t data_len;
} u2s_mode_fields_t;

static void u2s_mode_fields(const uint8_t *b, uint8_t header_len,
                            u2s_mode_fields_t *f) {
  if (header_len == U2S_MODE_HEADER_LEN) {
    f->mode_len = u2s_be16(&b[0]);            /* data.length     */
    f->bd_len   = u2s_be16(&b[6]);            /* block descr len */
    f->data_len = (uint32_t)f->mode_len + 2;
  } else {
    f->mode_len = b[0];                       /* data.length     */
    f->bd_len   = b[3];                       /* block descr len */
    f->data_len = (uint32_t)f->mode_len + 1;
  }
}

void u2s_simulate_kernel(const uint8_t *buf, size_t rx_bytes,
                         uint8_t header_len, u2s_sim_t *out) {
  uint8_t zeros[U2S_MODE_SENSE_ALLOC];
  const uint8_t *b = buf;
  u2s_mode_fields_t f;

  if (!out) return;
  memset(out, 0, sizeof(*out));
  if (header_len != U2S_MODE_HEADER_LEN && header_len != U2S_MODE6_HEADER_LEN) {
    header_len = U2S_MODE_HEADER_LEN;
  }

  /*
   * scsi_mode_sense() memsets the 64-byte buffer before the transfer, so a
   * short reply leaves the rest zeroed. Reproduce that.
   */
  if (!b || rx_bytes < header_len) {
    memset(zeros, 0, sizeof(zeros));
    if (b) {
      size_t n = (rx_bytes < sizeof(zeros)) ? rx_bytes : sizeof(zeros);
      memcpy(zeros, b, n);
    }
    b = zeros;
  }

  u2s_mode_fields(b, header_len, &f);
  const size_t data_len = f.data_len;
  const size_t bd_len = f.bd_len;
  const size_t offset = (size_t)header_len + bd_len;

  out->underflow = (data_len < offset);
  out->offset    = (uint32_t)offset;

  if (out->underflow) {
    /* min_t(size_t, sizeof(buf), negative) -> 64 */
    out->len = U2S_MODE_SENSE_ALLOC;
  } else {
    size_t avail = data_len - offset;
    out->len = (uint8_t)((avail > U2S_MODE_SENSE_ALLOC)
                             ? U2S_MODE_SENSE_ALLOC
                             : avail);
  }

  /* buf_data[4] is read and modified in place by scsi_cdl_enable() */
  out->oob_clear = (offset + 4) >= U2S_MODE_SENSE_ALLOC;
  /* the MODE SELECT that follows reads len bytes starting at buf + offset */
  out->oob_leak = ((size_t)out->offset + out->len) > U2S_MODE_SENSE_ALLOC;
}

static void u2s_eval_mode_common(u2s_result_t *r, const uint8_t *buf,
                                 size_t rx_bytes, uint8_t header_len) {
  u2s_sim_t sim;
  u2s_mode_fields_t f;
  uint16_t flags = 0;
  uint8_t verdict;
  uint16_t mode_len = 0;
  uint32_t data_len = 0;
  uint16_t bd_len = 0;

  u2s_simulate_kernel(buf, rx_bytes, header_len, &sim);

  const bool usable = (buf != NULL && rx_bytes >= header_len);
  if (usable) {
    u2s_mode_fields(buf, header_len, &f);
    mode_len = f.mode_len;
    bd_len   = f.bd_len;
    data_len = f.data_len;
  }

  if (sim.underflow) flags |= U2S_FLAG_UNDERFLOW;
  if (sim.oob_clear) flags |= U2S_FLAG_OOB_CLEAR;
  if (sim.oob_leak)  flags |= U2S_FLAG_OOB_LEAK;
  if (!usable)       flags |= U2S_FLAG_SHORT_REPLY;

  /*
   * The page code lives after the header. Only compare it when the reply
   * actually carries those bytes; otherwise record a short reply instead
   * of reading past rx_bytes.
   */
  const size_t page_bytes = (header_len == U2S_MODE_HEADER_LEN) ? 2 : 1;
  bool wrong_page = false;
  if (usable) {
    if (rx_bytes < (size_t)header_len + page_bytes) {
      flags |= U2S_FLAG_SHORT_REPLY;
    } else if (header_len == U2S_MODE_HEADER_LEN) {
      wrong_page = (buf[8] != U2S_CDL_PAGE ||
                    buf[9] != U2S_CDL_SUBPAGE);
    } else {
      wrong_page = ((buf[4] & 0x3F) != U2S_CDL_PAGE);
    }
  }
  if (wrong_page)    flags |= U2S_FLAG_WRONG_PAGE;
  if (bd_len > 0)    flags |= U2S_FLAG_BD_PRESENT;

  if (sim.underflow) {
    /*
     * No conforming device reports a block descriptor longer than the mode
     * data. This is the exploit primitive, not a device quirk.
     */
    verdict = U2S_VERDICT_HOSTILE;
  } else if (!usable || bd_len > 0 || wrong_page ||
             data_len > U2S_MODE_SENSE_ALLOC) {
    verdict = U2S_VERDICT_SUSPECT;
  } else {
    verdict = U2S_VERDICT_CAPABLE;
  }

  const uint16_t new_flags = (uint16_t)(flags & (uint16_t)~r->flags);
  r->flags |= flags;

  /* keep the detail fields of the most severe (or most detailed) variant */
  if (verdict > r->verdict || r->variant == 0 ||
      (verdict == r->verdict && new_flags != 0)) {
    r->mode_data_length     = mode_len;
    r->block_descriptor_len = bd_len;
    r->data_length          = data_len;
    r->rx_bytes             = (uint16_t)rx_bytes;
    r->kernel_offset        = sim.offset;
    r->kernel_len           = sim.len;
    r->variant              = (header_len == U2S_MODE_HEADER_LEN) ? 1 : 2;
  }

  if (usable) r->mode_sense_ok = true;
  r->verdict = u2s_worse(r->verdict, verdict);
  r->stage = U2S_STAGE_DONE;
}

void u2s_eval_mode_sense(u2s_result_t *r, const uint8_t *buf, size_t rx_bytes) {
  if (!r) return;
  r->stage = U2S_STAGE_MODE_SENSE;
  u2s_eval_mode_common(r, buf, rx_bytes, U2S_MODE_HEADER_LEN);
}

void u2s_eval_mode_sense6(u2s_result_t *r, const uint8_t *buf, size_t rx_bytes) {
  if (!r) return;
  r->stage = U2S_STAGE_MODE_SENSE;
  u2s_eval_mode_common(r, buf, rx_bytes, U2S_MODE6_HEADER_LEN);
}

const char *u2s_verdict_name(uint8_t verdict) {
  switch (verdict) {
    case U2S_VERDICT_CLEAN:   return "CLEAN";
    case U2S_VERDICT_SUSPECT: return "SUSPECT";
    case U2S_VERDICT_CAPABLE: return "CAPABLE";
    case U2S_VERDICT_HOSTILE: return "HOSTILE";
    default:                  return "UNKNOWN";
  }
}

const char *u2s_flag_text(uint16_t flags, char *out, size_t out_len) {
  static const struct {
    uint16_t bit;
    const char *name;
  } names[] = {
    { U2S_FLAG_UNDERFLOW,    "UNDERFLOW" },
    { U2S_FLAG_OOB_CLEAR,    "OOB_CLEAR" },
    { U2S_FLAG_OOB_LEAK,     "OOB_LEAK" },
    { U2S_FLAG_SHORT_REPLY,  "SHORT_REPLY" },
    { U2S_FLAG_BAD_STATUS,   "BAD_STATUS" },
    { U2S_FLAG_TIMEOUT,      "TIMEOUT" },
    { U2S_FLAG_SUBMIT_FAILED, "SUBMIT_FAILED" },
    { U2S_FLAG_WRONG_PAGE,   "WRONG_PAGE" },
    { U2S_FLAG_BD_PRESENT,   "BD_PRESENT" },
  };

  if (!out || out_len == 0) return "";
  out[0] = '\0';

  size_t used = 0;
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    if (!(flags & names[i].bit)) continue;
    int n = snprintf(out + used, out_len - used, "%s%s",
                     (used != 0) ? "," : "", names[i].name);
    if (n < 0) break;
    used += (size_t)n;
    if (used >= out_len) {
      used = out_len - 1;
      break;
    }
  }
  if (out[0] == '\0') snprintf(out, out_len, "-");
  return out;
}

#if defined(__cplusplus)
}
#endif
