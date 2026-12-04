/* Minimal RP2040 hardware/timer.h stand-in for host builds of
 * USBPacketDecoder.cpp. Only the timer_hw->timerawl access is needed. */
#ifndef STUB_HARDWARE_TIMER_H
#define STUB_HARDWARE_TIMER_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct hw_timer_stub {
  volatile uint32_t timerawl;
};

extern struct hw_timer_stub stub_timer_hw;

#ifdef __cplusplus
}
#endif

#define timer_hw (&stub_timer_hw)

#endif /* STUB_HARDWARE_TIMER_H */
