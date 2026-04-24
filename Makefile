# Makefile for breakpad-stackwalker
#
# Usage:
#   make                  - native host build (for unit testing)
#   make ARCH=arm32       - cross-compile for ARMv7-A hard-float (32-bit)
#   make ARCH=arm64       - cross-compile for ARMv8-A (64-bit)
#   make test             - host-native build + run tests
#   make clean            - remove build artefacts

ARCH ?= host

ifeq ($(ARCH),arm32)
  CXX      := arm-linux-gnueabihf-g++
  ARCHFLAGS := -march=armv7-a -mfloat-abi=hard -mfpu=vfpv3-d16
else ifeq ($(ARCH),arm64)
  CXX      := aarch64-linux-gnu-g++
  ARCHFLAGS := -march=armv8-a
else
  CXX      := g++
  ARCHFLAGS :=
endif

CXXFLAGS := $(ARCHFLAGS) -O2 -std=c++11 -fno-exceptions -fno-rtti \
            -Wall -Wextra -Wshadow -Isrc

SRCS := src/minidump_map.cpp     \
        src/stream_index.cpp     \
        src/module_map.cpp       \
        src/thread_extract.cpp   \
        src/stack_scanner.cpp    \
        src/fingerprint.cpp      \
        src/breakpad_stackwalker.cpp

OUT_DIR := build/$(ARCH)
TARGET  := $(OUT_DIR)/breakpad-stackwalker

.PHONY: all clean test

all: $(TARGET)

$(OUT_DIR):
	mkdir -p $(OUT_DIR)

$(TARGET): $(SRCS) $(wildcard src/*.h) | $(OUT_DIR)
	$(CXX) $(CXXFLAGS) -o $@ $(SRCS)

test:
	$(MAKE) ARCH=host
	mkdir -p tests/out
	python3 tests/gen_minidump.py
	./build/host/breakpad-stackwalker tests/out/test_arm32.dmp \
	    > tests/out/actual_arm32.txt 2>tests/out/err_arm32.txt; \
	    echo "exit:$$?" >> tests/out/actual_arm32.txt
	python3 tests/check_output.py tests/out/actual_arm32.txt \
	    tests/out/expected_arm32.txt
	./build/host/breakpad-stackwalker tests/out/test_arm64.dmp \
	    > tests/out/actual_arm64.txt 2>tests/out/err_arm64.txt; \
	    echo "exit:$$?" >> tests/out/actual_arm64.txt
	python3 tests/check_output.py tests/out/actual_arm64.txt \
	    tests/out/expected_arm64.txt
	@echo "=== All tests passed ==="

clean:
	rm -rf build/ tests/out/
