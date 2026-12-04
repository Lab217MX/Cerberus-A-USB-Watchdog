/*********************************************************************
  usb2shell detection — TinyUSB MSC host glue (implementation)

  The kernel scsi_cdl_check() asks REPORT SUPPORTED OPERATION CODES for
  READ_16, WRITE_16, READ_32 and WRITE_32 (short-circuit OR), then, only
  when one of them claims CDL, scsi_cdl_enable() issues MODE SENSE(10)
  and MODE SENSE(6) for ATA devices.

  ATA is established the way the kernel does it: by the presence of VPD
  page 0x89 (sdev->vpd_pg89). The INQUIRY vendor string "ATA     " is
  only a shortcut that avoids the extra VPD INQUIRY; every other device
  gets one standard INQUIRY EVPD, which is harmless.

  Stages 2..4 are only sent when stage 1 says the device could reach the
  vulnerable kernel path, so a normal USB stick sees one extra INQUIRY
  and nothing else.
*********************************************************************/

#include <Arduino.h>
#include "Adafruit_TinyUSB.h"

#include "usb2shell.h"
#include "usb2shell_probe.h"

#define U2S_CBW_SIGNATURE   0x43425355u
#define U2S_CBW_TAG         0x55325343u  /* "U2SC" */
#define U2S_DIR_IN          0x80u
#define U2S_TIMEOUT_MS      3000u
#define U2S_INQUIRY_LEN     36u

enum {
  U2S_ST_IDLE = 0,
  U2S_ST_SUBMIT_INQUIRY,
  U2S_ST_WAIT_INQUIRY,
  U2S_ST_SUBMIT_VPD,
  U2S_ST_WAIT_VPD,
  U2S_ST_SUBMIT_RSOC,
  U2S_ST_WAIT_RSOC,
  U2S_ST_SUBMIT_MODE,
  U2S_ST_WAIT_MODE,
  U2S_ST_SUBMIT_MODE6,
  U2S_ST_WAIT_MODE6,
  U2S_ST_FINISH
};

/* Same order as the kernel's scsi_cdl_check() OR chain. */
typedef struct {
  uint8_t  opcode;
  uint16_t sa;
  uint16_t xfer_len;
} u2s_rsoc_cmd_t;

static const u2s_rsoc_cmd_t s_rsoc_cmds[] = {
  { U2S_OP_READ_16,         0,                20 },
  { U2S_OP_WRITE_16,        0,                20 },
  { U2S_OP_VARIABLE_LENGTH, U2S_SA_READ_32,   16 },
  { U2S_OP_VARIABLE_LENGTH, U2S_SA_WRITE_32,  16 },
};
enum { U2S_RSOC_COUNT = sizeof(s_rsoc_cmds) / sizeof(s_rsoc_cmds[0]) };

static uint8_t  s_buf[U2S_MODE_SENSE_ALLOC] __attribute__((aligned(4)));
static msc_cbw_t s_cbw;

static u2s_result_t    s_res;
static u2s_report_cb_t s_report = NULL;

static uint8_t  s_addr = 0;
static uint8_t  s_lun = 0;
static uint8_t  s_state = U2S_ST_IDLE;
static uint8_t  s_rsoc_idx = 0;
static uint32_t s_deadline = 0;

/*
 * Generation token: bumped when a probe starts, times out or is aborted.
 * A completion carrying an older token belongs to a probe that is gone
 * and must not touch the current one. The CBW tag separates two
 * consecutive commands of the same probe.
 */
static uint32_t s_gen = 0;
static uint32_t s_tag = U2S_CBW_TAG;

static volatile bool    s_pending = false;
static volatile uint8_t s_pending_addr = 0;
static volatile uint8_t s_pending_lun = 0;

static bool     s_have_last = false;
static uint8_t  s_last_addr = 0;
static u2s_result_t s_last;

static uint16_t xfer_rx_bytes(const tuh_msc_complete_data_t *d) {
  uint32_t total = d->cbw->total_bytes;
  uint32_t residue = d->csw->data_residue;
  if (residue > total) return 0;
  return (uint16_t)(total - residue);
}

static bool xfer_ok(const tuh_msc_complete_data_t *d) {
  return d->csw->status == MSC_CSW_STATUS_PASSED;
}

static bool cb_valid(uint8_t daddr, const tuh_msc_complete_data_t *d,
                     uint8_t state) {
  return d != NULL && d->cbw != NULL && d->csw != NULL &&
         daddr == s_addr && s_state == state &&
         d->user_arg == s_gen && d->cbw->tag == s_tag;
}

static bool state_in_flight(void) {
  switch (s_state) {
    case U2S_ST_SUBMIT_INQUIRY:
    case U2S_ST_WAIT_INQUIRY:
    case U2S_ST_SUBMIT_VPD:
    case U2S_ST_WAIT_VPD:
    case U2S_ST_SUBMIT_RSOC:
    case U2S_ST_WAIT_RSOC:
    case U2S_ST_SUBMIT_MODE:
    case U2S_ST_WAIT_MODE:
    case U2S_ST_SUBMIT_MODE6:
    case U2S_ST_WAIT_MODE6:
      return true;
    default:
      return false;
  }
}

static bool send_cdb(uint16_t total_bytes, const uint8_t *cdb,
                     uint8_t cmd_len, uint8_t next_state,
                     tuh_msc_complete_cb_t cb) {
  memset(&s_cbw, 0, sizeof(s_cbw));
  s_cbw.signature   = U2S_CBW_SIGNATURE;
  s_cbw.tag         = ++s_tag;
  s_cbw.total_bytes = total_bytes;
  s_cbw.dir         = (total_bytes > 0) ? U2S_DIR_IN : 0;
  s_cbw.lun         = s_lun;
  s_cbw.cmd_len     = cmd_len;
  memcpy(s_cbw.command, cdb, cmd_len);

  /* the kernel memsets its mode-sense buffer; a short reply leaves zeros */
  memset(s_buf, 0, sizeof(s_buf));

  if (!tuh_msc_scsi_command(s_addr, &s_cbw, s_buf, cb, s_gen)) return false;

  s_state    = next_state;
  s_deadline = millis() + U2S_TIMEOUT_MS;
  return true;
}

static bool on_inquiry(uint8_t daddr, const tuh_msc_complete_data_t *d) {
  if (!cb_valid(daddr, d, U2S_ST_WAIT_INQUIRY)) return true;

  if (!xfer_ok(d)) {
    s_res.flags |= U2S_FLAG_BAD_STATUS;
    s_res.verdict = u2s_worse(s_res.verdict, U2S_VERDICT_UNKNOWN);
    s_state = U2S_ST_FINISH;
    return true;
  }

  /* a short INQUIRY is zero padded by the kernel: parse what arrived */
  u2s_eval_inquiry(&s_res, s_buf, xfer_rx_bytes(d));
  const bool undecided = (s_res.verdict == U2S_VERDICT_UNKNOWN) &&
                         !(s_res.flags & U2S_FLAG_SHORT_REPLY);
  if (!undecided) {
    s_state = U2S_ST_FINISH;
  } else if (s_res.is_ata) {
    /* vendor already says ATA: no need for the extra VPD INQUIRY */
    s_state = U2S_ST_SUBMIT_RSOC;
  } else {
    /*
     * The kernel uses VPD page 0x89, not the vendor string, to decide ATA.
     * INQUIRY EVPD is a standard, harmless request for every MSC device.
     */
    s_state = U2S_ST_SUBMIT_VPD;
  }
  s_deadline = millis() + U2S_TIMEOUT_MS;
  return true;
}

static bool on_vpd(uint8_t daddr, const tuh_msc_complete_data_t *d) {
  if (!cb_valid(daddr, d, U2S_ST_WAIT_VPD)) return true;

  if (xfer_ok(d) &&
      u2s_eval_vpd89(&s_res, s_buf, xfer_rx_bytes(d))) {
    s_state = U2S_ST_SUBMIT_RSOC;
    s_deadline = millis() + U2S_TIMEOUT_MS;
    return true;
  }

  /* No ATA Information page: the device cannot reach scsi_cdl_enable(). */
  s_res.verdict = u2s_worse(s_res.verdict, U2S_VERDICT_CLEAN);
  s_res.stage = U2S_STAGE_DONE;
  s_state = U2S_ST_FINISH;
  return true;
}

static void rsoc_advance_or_finish(void) {
  if (++s_rsoc_idx < U2S_RSOC_COUNT) {
    s_state = U2S_ST_SUBMIT_RSOC;
    s_deadline = millis() + U2S_TIMEOUT_MS;
  } else {
    /* none of the four commands claimed CDL */
    s_res.verdict = u2s_worse(s_res.verdict, U2S_VERDICT_CLEAN);
    s_res.stage = U2S_STAGE_DONE;
    s_state = U2S_ST_FINISH;
  }
}

static bool on_report_opcodes(uint8_t daddr,
                              const tuh_msc_complete_data_t *d) {
  if (!cb_valid(daddr, d, U2S_ST_WAIT_RSOC)) return true;

  if (xfer_ok(d)) {
    /* ILLEGAL REQUEST on the others just means "command not supported". */
    u2s_eval_report_opcodes_ex(&s_res, s_buf, xfer_rx_bytes(d),
                               s_rsoc_cmds[s_rsoc_idx].xfer_len);
  }

  if (s_res.cdl_claimed) {
    s_state = U2S_ST_SUBMIT_MODE;
    s_deadline = millis() + U2S_TIMEOUT_MS;
  } else {
    rsoc_advance_or_finish();
  }
  return true;
}

static bool on_mode_sense(uint8_t daddr, const tuh_msc_complete_data_t *d) {
  if (!cb_valid(daddr, d, U2S_ST_WAIT_MODE)) return true;

  if (!xfer_ok(d)) {
    /*
     * CHECK CONDITION here makes scsi_cdl_enable() bail out before the
     * MODE SELECT, so this variant is harmless. MODE SENSE(6) may still be
     * the one a host uses, so ask the other variant before deciding.
     */
    s_res.flags |= U2S_FLAG_BAD_STATUS;
    s_res.verdict = u2s_worse(s_res.verdict, U2S_VERDICT_CLEAN);
    s_state = U2S_ST_SUBMIT_MODE6;
    s_deadline = millis() + U2S_TIMEOUT_MS;
    return true;
  }

  u2s_eval_mode_sense(&s_res, s_buf, xfer_rx_bytes(d));
  /*
   * The kernel sends MODE SENSE(6) or (10) depending on the device's
   * use_10_for_ms flag, so ask the other variant as well: a hostile device
   * may only misbehave on one of them.
   */
  s_state = (s_res.verdict == U2S_VERDICT_HOSTILE) ? U2S_ST_FINISH
                                                   : U2S_ST_SUBMIT_MODE6;
  s_deadline = millis() + U2S_TIMEOUT_MS;
  return true;
}

static bool on_mode_sense6(uint8_t daddr, const tuh_msc_complete_data_t *d) {
  if (!cb_valid(daddr, d, U2S_ST_WAIT_MODE6)) return true;

  if (!xfer_ok(d)) {
    s_res.flags |= U2S_FLAG_BAD_STATUS;
    s_res.stage = U2S_STAGE_DONE;
    s_state = U2S_ST_FINISH;
    return true;
  }

  u2s_eval_mode_sense6(&s_res, s_buf, xfer_rx_bytes(d));
  s_state = U2S_ST_FINISH;
  return true;
}

static void probe_finish(void) {
  s_state = U2S_ST_IDLE;
  s_res.stage = U2S_STAGE_DONE;

  s_last = s_res;
  s_last_addr = s_addr;
  s_have_last = true;

  if (s_report) s_report(s_addr, &s_res);
}

static void probe_begin(uint8_t daddr, uint8_t lun) {
  u2s_result_init(&s_res);
  s_addr = daddr;
  s_lun  = lun;
  s_rsoc_idx = 0;
  s_gen++;
  s_state = U2S_ST_SUBMIT_INQUIRY;
  s_deadline = millis() + U2S_TIMEOUT_MS;
}

void u2s_probe_set_report(u2s_report_cb_t cb) {
  s_report = cb;
}

void u2s_probe_start(uint8_t dev_addr, uint8_t lun) {
  /*
   * May be called from either core (mount callback or the serial console),
   * so only publish a request here: the state machine, which lives in the
   * same thread as USBHost.task(), picks it up and owns every other field.
   */
  s_pending_lun  = lun;
  s_pending_addr = dev_addr;
  s_pending      = true;
}

void u2s_probe_abort(uint8_t dev_addr) {
  if (s_pending && s_pending_addr == dev_addr) {
    s_pending = false;
  }
  if (s_state != U2S_ST_IDLE && s_addr == dev_addr) {
    /* Drop the probe without publishing a verdict or touching s_last. */
    s_gen++;
    u2s_result_init(&s_res);
    s_state = U2S_ST_IDLE;
  }
}

const u2s_result_t *u2s_probe_last(uint8_t *dev_addr) {
  if (!s_have_last) return NULL;
  if (dev_addr) *dev_addr = s_last_addr;
  return &s_last;
}

bool u2s_probe_busy(void) {
  return (s_state != U2S_ST_IDLE) || s_pending;
}

void u2s_probe_task(void) {
  uint8_t cdb[16] = {0};

  /*
   * A single deadline covers submit and wait: if the interface stays busy
   * (host stack reading blocks, device stalling) the probe gives up instead
   * of hanging the state machine forever. Bumping the generation discards
   * any completion still in flight.
   */
  if (state_in_flight() && (int32_t)(millis() - s_deadline) >= 0) {
    s_res.flags |= U2S_FLAG_TIMEOUT;
    s_res.stage = U2S_STAGE_DONE;
    s_gen++;
    s_state = U2S_ST_FINISH;
  }

  switch (s_state) {
    case U2S_ST_IDLE:
      if (s_pending) {
        uint8_t addr = s_pending_addr;
        uint8_t lun  = s_pending_lun;
        s_pending = false;
        probe_begin(addr, lun);
      }
      break;

    case U2S_ST_SUBMIT_INQUIRY: {
      if (!tuh_msc_ready(s_addr)) break;

      cdb[0] = U2S_OP_INQUIRY;
      cdb[4] = U2S_INQUIRY_LEN;
      if (!send_cdb(U2S_INQUIRY_LEN, cdb, 6, U2S_ST_WAIT_INQUIRY,
                    on_inquiry)) {
        /* keep retrying until the deadline, as before */
        break;
      }
      break;
    }

    case U2S_ST_SUBMIT_VPD: {
      if (!tuh_msc_ready(s_addr)) break;

      u2s_cdb_inquiry_vpd(U2S_VPD_ATA, cdb);
      if (!send_cdb(U2S_VPD_ALLOC, cdb, 6, U2S_ST_WAIT_VPD, on_vpd)) {
        s_res.flags |= U2S_FLAG_SUBMIT_FAILED;
        s_res.stage = U2S_STAGE_DONE;
        s_state = U2S_ST_FINISH;
      }
      break;
    }

    case U2S_ST_SUBMIT_RSOC: {
      if (!tuh_msc_ready(s_addr)) break;

      const u2s_rsoc_cmd_t *c = &s_rsoc_cmds[s_rsoc_idx];
      u2s_cdb_report_opcodes_sa(cdb, c->opcode, c->sa);
      if (!send_cdb(c->xfer_len, cdb, 12, U2S_ST_WAIT_RSOC,
                    on_report_opcodes)) {
        s_res.flags |= U2S_FLAG_SUBMIT_FAILED;
        s_res.stage = U2S_STAGE_DONE;
        s_state = U2S_ST_FINISH;
      }
      break;
    }

    case U2S_ST_SUBMIT_MODE: {
      if (!tuh_msc_ready(s_addr)) break;

      u2s_cdb_mode_sense_cdl(cdb);
      if (!send_cdb(U2S_MODE_SENSE_ALLOC, cdb, 10, U2S_ST_WAIT_MODE,
                    on_mode_sense)) {
        s_res.flags |= U2S_FLAG_SUBMIT_FAILED;
        s_res.stage = U2S_STAGE_DONE;
        s_state = U2S_ST_FINISH;
      }
      break;
    }

    case U2S_ST_SUBMIT_MODE6: {
      if (!tuh_msc_ready(s_addr)) break;

      u2s_cdb_mode_sense6_cdl(cdb);
      if (!send_cdb(U2S_MODE_SENSE_ALLOC, cdb, 6, U2S_ST_WAIT_MODE6,
                    on_mode_sense6)) {
        s_res.flags |= U2S_FLAG_SUBMIT_FAILED;
        s_res.stage = U2S_STAGE_DONE;
        s_state = U2S_ST_FINISH;
      }
      break;
    }

    case U2S_ST_WAIT_INQUIRY:
    case U2S_ST_WAIT_VPD:
    case U2S_ST_WAIT_RSOC:
    case U2S_ST_WAIT_MODE:
    case U2S_ST_WAIT_MODE6:
      /* completion callbacks drive the transition; the deadline is above */
      break;

    case U2S_ST_FINISH:
      probe_finish();
      break;

    default:
      s_state = U2S_ST_IDLE;
      break;
  }
}
