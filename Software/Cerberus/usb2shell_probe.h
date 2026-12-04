/*********************************************************************
  usb2shell detection — host-side probe glue (TinyUSB MSC host)

  Runs the same SCSI interrogation the Linux kernel performs while it
  scans a new mass-storage device, and reports the verdict through a
  callback so the sketch decides how to show it.

  SPC-5 devices are interrogated. A device whose INQUIRY vendor field is
  "ATA     " skips straight to REPORT OP CODES; otherwise the probe first
  asks for VPD page 0x89, which is what the kernel uses to identify ATA
  (sdev->vpd_pg89). That extra INQUIRY is standard and harmless, so an
  ordinary USB stick sees exactly one extra command and no more.

  Requires Adafruit_TinyUSB >= 3.6.0 (cbw-based tuh_msc_scsi_command).
*********************************************************************/

#ifndef CERBERUS_USB2SHELL_PROBE_H
#define CERBERUS_USB2SHELL_PROBE_H

#include <stdint.h>
#include "usb2shell.h"

typedef void (*u2s_report_cb_t)(uint8_t dev_addr, const u2s_result_t *r);

/* Register the sink for finished probes (called from probe_task context). */
void u2s_probe_set_report(u2s_report_cb_t cb);

/* Queue a probe for a freshly mounted MSC device. */
void u2s_probe_start(uint8_t dev_addr, uint8_t lun);

/* Advance the state machine; call from loop(). */
void u2s_probe_task(void);

/* Drop a queued/running probe (device unplugged). */
void u2s_probe_abort(uint8_t dev_addr);

/* Last finished result, or NULL. */
const u2s_result_t *u2s_probe_last(uint8_t *dev_addr);

bool u2s_probe_busy(void);

#endif /* CERBERUS_USB2SHELL_PROBE_H */
