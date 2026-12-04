# Host-side tests for the usb2shell detection code.
#
#   make        run everything:
#                 - protocol core, built as C99 and as C++11
#                 - TinyUSB glue, type-checked against stub headers that
#                   mirror Adafruit_TinyUSB_Arduino declarations
#                 - probe state machine (fake MSC host)
#                 - CRC reference vs a table-driven implementation
#                 - the ramdisk self-test hash
#   make clean
#
# The core is plain C on purpose: it must compile in the Arduino toolchain
# (as C++) and here (as C99) without pulling in Arduino headers.

CORE      := ../../Cerberus
CFLAGS    := -std=c99 -Wall -Wextra -Werror -I$(CORE)
CXXFLAGS  := -std=c++11 -Wall -Wextra -Werror -I$(CORE) -Istub
CXX       ?= g++

all: run

usb2shell_test_c: usb2shell_test.cpp $(CORE)/usb2shell.h $(CORE)/usb2shell.cpp
	gcc $(CFLAGS) -x c usb2shell_test.cpp $(CORE)/usb2shell.cpp -o $@

usb2shell_test_cpp: usb2shell_test.cpp $(CORE)/usb2shell.h $(CORE)/usb2shell.cpp
	$(CXX) $(CXXFLAGS) usb2shell_test.cpp $(CORE)/usb2shell.cpp -o $@

probe_glue.o: $(CORE)/usb2shell_probe.cpp stub/Adafruit_TinyUSB.h stub/Arduino.h
	$(CXX) $(CXXFLAGS) -c $(CORE)/usb2shell_probe.cpp -o $@

probe_sim_test: probe_sim_test.cpp $(CORE)/usb2shell_probe.cpp $(CORE)/usb2shell.cpp
	$(CXX) $(CXXFLAGS) probe_sim_test.cpp $(CORE)/usb2shell_probe.cpp $(CORE)/usb2shell.cpp -o $@

crc_test: crc_test.cpp crc_reference.h
	$(CXX) $(CXXFLAGS) crc_test.cpp -o $@

ramdisk_hash_test: ramdisk_hash_test.cpp $(CORE)/ramdisk.h $(CORE)/ramdisk.cpp
	$(CXX) -std=c++11 -Wall -Wextra -Werror -I$(CORE) ramdisk_hash_test.cpp $(CORE)/ramdisk.cpp -o $@

run: usb2shell_test_c usb2shell_test_cpp probe_glue.o probe_sim_test crc_test ramdisk_hash_test
	./usb2shell_test_c
	./usb2shell_test_cpp
	./probe_sim_test
	./crc_test
	./ramdisk_hash_test
	@echo "OK: core (C/C++), probe glue, probe sim, CRC reference and ramdisk hash all pass"

clean:
	rm -rf usb2shell_test_c usb2shell_test_cpp probe_sim_test probe_glue.o crc_test ramdisk_hash_test

.PHONY: all run clean
