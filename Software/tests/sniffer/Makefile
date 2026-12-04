# Host-side regression test for the vendored USBPacketDecoder (no hardware).
#
#   make            build with ASan+UBSan and run
#   make clean
#
# Sources come from ../../Cerberus; stubs/ supply the few Arduino/SDK bits the
# decoder includes (Arduino.h and hardware/timer.h).
SRC      ?= ../../Cerberus
BUILD    ?= build
CXX      ?= g++
SANITIZE ?= -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer
CXXFLAGS ?= -std=gnu++17 -O1 -g -Wall -Wextra -Werror $(SANITIZE)

TEST := $(BUILD)/decoder_test

.PHONY: test clean
test: $(TEST)
	$(TEST)

$(TEST): decoder_test.cpp $(SRC)/USBPacketDecoder.cpp $(SRC)/USBPacketDecoder.h $(SRC)/USBProtocol.h stubs/Arduino.h stubs/hardware/timer.h
	@mkdir -p $(BUILD)
	$(CXX) $(CXXFLAGS) -Istubs -I$(SRC) decoder_test.cpp $(SRC)/USBPacketDecoder.cpp -o $@

clean:
	rm -rf $(BUILD)
