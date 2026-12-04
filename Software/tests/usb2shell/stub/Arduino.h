/* Minimal stand-in for the Arduino core, only what the usb2shell glue and
 * the sketch report block need. Signatures mirror the real API. */
#ifndef STUB_ARDUINO_H
#define STUB_ARDUINO_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

unsigned long millis(void);

typedef struct SerialStub {
  void printf(const char *fmt, ...);
  void println(const char *s);
  void println(void);
  void print(const char *s);
  int available(void);
  int read(void);
} SerialStub;

extern SerialStub SerialTinyUSB;

#ifdef __cplusplus
}
#endif

#endif
