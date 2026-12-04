/*********************************************************************
  usb2shell detection core — CVE-2026-98232

  Portable (no Arduino / TinyUSB dependencies) logic that reproduces the
  exact command sequence the Linux SCSI core uses during the automatic
  scan of a new USB mass-storage device, and classifies the device from
  the answers it gives.

  Kernel side, Linux 6.5 .. 6.12.111 (vulnerable):
    scsi_add_lun() -> scsi_cdl_check() -> scsi_cdl_enable()

  scsi_cdl_check() asks REPORT SUPPORTED OPERATION CODES for READ_16,
  WRITE_16, READ_32 and WRITE_32, and only proceeds when the device
  advertises SPC-5 or newer (INQUIRY byte 2 >= 0x07) and answers
  "command supported" with CDLP != 0.

  scsi_cdl_enable() then sends, for ATA devices, the CDL mode page. The
  kernel decides "ATA" from the presence of VPD page 0x89 (ATA Information,
  sdev->vpd_pg89), NOT from the INQUIRY vendor string, so this probe checks
  the vendor field first (fast path) and otherwise issues INQUIRY EVPD 0x89:

      MODE SENSE(10), DBD=1, page 0x0A, subpage 0xF2, alloc 64

  and trusts the returned parameter header. The vulnerable code was:

      len = min_t(size_t, sizeof(buf),
                  data.length - data.header_length -
                  data.block_descriptor_length);   (wraps to 64)
      buf_data = buf + data.header_length +
                 data.block_descriptor_length;      (can point past buf)

  with data.length = be16(buf[0..1]) + 2, header_length = 8 and
  block_descriptor_length = be16(buf[6..7]). A device that reports
  block_descriptor_length > data.length - 8 underflows the size_t, the
  transfer length becomes 64 and the MODE SELECT that follows ships
  64 bytes of kernel stack back to the device; the byte clear at
  buf_data[4] lands outside the buffer.

  No conforming device produces such a header, so the inconsistency is
  itself the exploit fingerprint.

  Reference: https://usb2shell.com/  (CVE-2026-98232, Drivesec S.r.l.)
  Fix: 3d676e458fe0 "scsi: core: Validate MODE SENSE lengths in
       scsi_cdl_enable()"
*********************************************************************/

#ifndef CERBERUS_USB2SHELL_H
#define CERBERUS_USB2SHELL_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* SCSI opcodes / constants used by the probe */
#define U2S_OP_INQUIRY          0x12
#define U2S_OP_MAINTENANCE_IN   0xA3
#define U2S_OP_MODE_SENSE_10    0x5A
#define U2S_MI_REPORT_OPCODES   0x0C
#define U2S_OP_READ_16          0x88
#define U2S_OP_WRITE_16         0x8A
#define U2S_OP_VARIABLE_LENGTH  0x7F
#define U2S_SA_READ_32          0x09
#define U2S_SA_WRITE_32         0x0B
#define U2S_VPD_ATA             0x89  /* ATA Information, kernel vpd_pg89 */
#define U2S_VPD_ALLOC           64    /* fits s_buf; only the header matters */

#define U2S_OP_MODE_SENSE_6     0x1A
#define U2S_CDL_PAGE            0x0A
#define U2S_CDL_SUBPAGE         0xF2
#define U2S_MODE_SENSE_ALLOC    64
#define U2S_MODE_HEADER_LEN     8   /* MODE SENSE(10) */
#define U2S_MODE6_HEADER_LEN    4   /* MODE SENSE(6)  */

/* Kernel scsi_level values (include/scsi/scsi.h) */
#define U2S_SCSI_SPC_5          8

/* Verdicts, ordered by severity for max() comparisons */
typedef enum {
  U2S_VERDICT_UNKNOWN = 0,  /* probe could not complete / no answer     */
  U2S_VERDICT_CLEAN,        /* not applicable: no ATA/CDL/SPC-5 claim   */
  U2S_VERDICT_SUSPECT,      /* non-conforming reply, not the exploit    */
  U2S_VERDICT_CAPABLE,      /* reaches the vulnerable kernel path       */
  U2S_VERDICT_HOSTILE       /* exploit primitive present (length wrap)  */
} u2s_verdict_t;

/* Detail flags. Nine flags do not fit in a byte, so the field is uint16_t. */
#define U2S_FLAG_UNDERFLOW    0x001  /* data.length < 8 + block_descriptor_len  */
#define U2S_FLAG_OOB_CLEAR    0x002  /* buf_data[4] outside the 64-byte buffer  */
#define U2S_FLAG_OOB_LEAK     0x004  /* 64-byte MODE SELECT reads past buffer   */
#define U2S_FLAG_SHORT_REPLY  0x008  /* reply too short for the fields read     */
#define U2S_FLAG_BAD_STATUS   0x010  /* device returned CHECK CONDITION         */
#define U2S_FLAG_TIMEOUT      0x020  /* command never completed                 */
#define U2S_FLAG_SUBMIT_FAILED 0x040 /* command could not be queued             */
#define U2S_FLAG_WRONG_PAGE   0x080  /* answered a different mode page          */
#define U2S_FLAG_BD_PRESENT   0x100  /* block descriptors despite DBD=1         */

/* Probe stages, in execution order */
typedef enum {
  U2S_STAGE_IDLE = 0,
  U2S_STAGE_INQUIRY,
  U2S_STAGE_VPD,
  U2S_STAGE_REPORT_OPCODES,
  U2S_STAGE_MODE_SENSE,
  U2S_STAGE_DONE
} u2s_stage_t;

typedef struct {
  uint8_t  verdict;               /* u2s_verdict_t                          */
  uint16_t flags;                 /* U2S_FLAG_*                             */
  uint8_t  stage;                 /* last stage reached (u2s_stage_t)       */
  uint8_t  inquiry_version;       /* INQUIRY byte 2, low nibble             */
  uint8_t  scsi_level;            /* value the kernel derives from it       */
  uint8_t  cdlp;                  /* CDLP bits from REPORT OP CODES         */
  uint8_t  variant;               /* 0 none, 1 = MODE SENSE(10), 2 = MS(6)  */
  /*
   * True when the device is ATA for scsi_cdl_enable(): either its INQUIRY
   * vendor field is "ATA     " or it exposes VPD page 0x89. The kernel only
   * looks at sdev->vpd_pg89, so the vendor shortcut is just an optimisation
   * that avoids the extra INQUIRY for devices that already say ATA.
   */
  bool     is_ata;                /* vendor == "ATA     " or VPD 0x89       */
  bool     ata_via_vpd;           /* is_ata was established by VPD 0x89      */
  uint16_t vpd89_len;             /* page length field of VPD 0x89, 0 if none */
  bool     cdl_claimed;           /* a probed command reported CDLP 1 or 2  */
  bool     mode_sense_ok;         /* MODE SENSE returned a usable header    */
  uint16_t mode_data_length;      /* raw be16(buf[0..1])                    */
  uint32_t data_length;           /* mode_data_length + 2                   */
  uint16_t block_descriptor_len;  /* raw be16(buf[6..7])                    */
  uint16_t rx_bytes;              /* bytes actually received                */
  uint32_t kernel_offset;         /* 8 + block_descriptor_len               */
  uint8_t  kernel_len;            /* what the buggy kernel passes to SELECT */
  char     vendor[9];             /* NUL-terminated INQUIRY vendor field    */
} u2s_result_t;

/* Result of replaying the vulnerable arithmetic on a MODE SENSE reply. */
typedef struct {
  uint8_t  len;         /* size_t truncation of the wrapped length        */
  uint32_t offset;      /* buf + offset handed to MODE SELECT             */
  bool     underflow;   /* the size_t expression went negative            */
  bool     oob_clear;   /* buf_data[4] is outside the 64-byte buffer      */
  bool     oob_leak;    /* offset + 64 > sizeof(buf)                      */
} u2s_sim_t;

/* --- lifecycle ---------------------------------------------------- */
void u2s_result_init(u2s_result_t *r);

/* --- CDB builders (12-byte commands, zero filled) ------------------ */
void u2s_cdb_inquiry_vpd(uint8_t page, uint8_t cdb[6]);
void u2s_cdb_report_opcodes(uint8_t cdb[12], uint8_t opcode);
void u2s_cdb_report_opcodes_sa(uint8_t cdb[12], uint8_t opcode, uint16_t sa);
void u2s_cdb_mode_sense_cdl(uint8_t cdb[12]);      /* MODE SENSE(10) */
void u2s_cdb_mode_sense6_cdl(uint8_t cdb[6]);      /* MODE SENSE(6)  */

/* --- evaluators ---------------------------------------------------- */
/* inq: raw 36-byte standard INQUIRY response. */
void u2s_eval_inquiry(u2s_result_t *r, const uint8_t *inq, size_t len);

/* buf: REPORT SUPPORTED OPERATION CODES one-command response (>= 4). */
void u2s_eval_report_opcodes(u2s_result_t *r, const uint8_t *buf, size_t len);

/*
 * buf: INQUIRY EVPD page 0x89 response. Returns true when the page is
 * present (page code 0x89 and a non-zero page length, as the kernel
 * requires in scsi_vpd_inquiry()) and marks the result as ATA. A page that
 * only carries the 4-byte header is accepted: the kernel's presence check
 * requests just that header.
 */
bool u2s_eval_vpd89(u2s_result_t *r, const uint8_t *buf, size_t rx_bytes);

/*
 * Same as above but with the allocation length the kernel requested for
 * this particular command (20 for READ_16/WRITE_16, 16 for the 0x7F
 * variants); a shorter reply is treated as a failed query.
 */
void u2s_eval_report_opcodes_ex(u2s_result_t *r, const uint8_t *buf,
                                size_t len, size_t expected_len);

/*
 * buf: MODE SENSE data, rx_bytes = bytes actually received. Both variants
 * are evaluated because the kernel picks MODE SENSE(6) or (10) depending on
 * sdev->use_10_for_ms, and a hostile device can answer each differently.
 */
void u2s_eval_mode_sense(u2s_result_t *r, const uint8_t *buf, size_t rx_bytes);
void u2s_eval_mode_sense6(u2s_result_t *r, const uint8_t *buf, size_t rx_bytes);

/* --- helpers ------------------------------------------------------- */
/* Higher (more severe) of two verdicts. */
uint8_t u2s_worse(uint8_t a, uint8_t b);

/* Replay what the vulnerable kernel would compute from this header. */
void u2s_simulate_kernel(const uint8_t *buf, size_t rx_bytes,
                         uint8_t header_len, u2s_sim_t *out);

const char *u2s_verdict_name(uint8_t verdict);
const char *u2s_flag_text(uint16_t flags, char *out, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* CERBERUS_USB2SHELL_H */
