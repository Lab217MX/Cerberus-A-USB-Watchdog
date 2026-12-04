/* Stand-in for Adafruit_TinyUSB.h, carrying the declarations the glue uses,
 * copied verbatim from Adafruit_TinyUSB_Arduino 3.8.1
 * (src/class/msc/msc.h and src/class/msc/msc_host.h). */
#ifndef STUB_ADAFRUIT_TINYUSB_H
#define STUB_ADAFRUIT_TINYUSB_H

#include <stdint.h>
#include <stdbool.h>

typedef enum {
  MSC_CBW_SIGNATURE = 0x43425355,
  MSC_CSW_SIGNATURE = 0x53425355
} msc_signature_t;

typedef enum {
  MSC_CSW_STATUS_PASSED = 0,
  MSC_CSW_STATUS_FAILED,
  MSC_CSW_STATUS_PHASE_ERROR
} msc_csw_status_t;

typedef struct __attribute__((packed)) {
  uint32_t signature;
  uint32_t tag;
  uint32_t total_bytes;
  uint8_t  dir;
  uint8_t  lun;
  uint8_t  cmd_len;
  uint8_t  command[16];
} msc_cbw_t;

typedef struct __attribute__((packed)) {
  uint32_t signature;
  uint32_t tag;
  uint32_t data_residue;
  uint8_t  status;
} msc_csw_t;

typedef struct {
  const msc_cbw_t *cbw;
  const msc_csw_t *csw;
  void            *scsi_data;
  uintptr_t        user_arg;
} tuh_msc_complete_data_t;

typedef bool (*tuh_msc_complete_cb_t)(uint8_t dev_addr,
                                      const tuh_msc_complete_data_t *cb_data);

bool tuh_msc_ready(uint8_t dev_addr);
bool tuh_msc_scsi_command(uint8_t daddr, const msc_cbw_t *cbw, void *data,
                          tuh_msc_complete_cb_t complete_cb, uintptr_t arg);

#endif
