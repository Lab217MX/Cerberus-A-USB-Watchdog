/* Symbols the usb2shell report block in Cerberus.ino expects from the rest
 * of the sketch, with the same shapes as the real ones. */
#ifndef STUB_SKETCH_STUBS_H
#define STUB_SKETCH_STUBS_H

#include <stdint.h>
#include "Arduino.h"

#define LOGO_EVIL_SYMBOL  3
#define LOGO_ALERT_SYMBOL 2

void showStatus(const char *message, uint8_t logoIndex);
void setNeoColor(uint8_t r, uint8_t g, uint8_t b);
void ui_print(const char *s);
void ui_println(const char *s);
void ui_printf(const char *fmt, ...);
void enqueue_status(const char *s, uint8_t logo);
void enqueue_led(uint8_t r, uint8_t g, uint8_t b);
void last_device_mark_suspicious(const char *reason);

typedef struct {
  bool was_suspicious;
  char suspicious_reason[16];
} last_device_info_stub_t;

extern last_device_info_stub_t last_device;
extern uint8_t last_msc_addr;
extern bool descriptor_view_active;

#endif
