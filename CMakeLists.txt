cmake_minimum_required(VERSION 3.16)
project(breakpad_lite)

# Usage:
#   cmake -DARCH=arm32 ..   -> cross-compile for ARMv7-A hard-float
#   cmake -DARCH=arm64 ..   -> cross-compile for AArch64
#   cmake ..                -> native host build (for tests / development)

set(ARCH "host" CACHE STRING "Target architecture: arm32 | arm64 | host")

if(ARCH STREQUAL "arm32")
    set(CMAKE_SYSTEM_NAME Linux)
    set(CMAKE_SYSTEM_PROCESSOR arm)
    set(CMAKE_C_COMPILER   arm-linux-gnueabihf-gcc)
    set(CMAKE_CXX_COMPILER arm-linux-gnueabihf-g++)
    add_compile_options(-march=armv7-a -mfloat-abi=hard -mfpu=neon)
    message(STATUS "Cross-compiling for ARM32 (ARMv7-A hard-float)")
elseif(ARCH STREQUAL "arm64")
    set(CMAKE_SYSTEM_NAME Linux)
    set(CMAKE_SYSTEM_PROCESSOR aarch64)
    set(CMAKE_C_COMPILER   aarch64-linux-gnu-gcc)
    set(CMAKE_CXX_COMPILER aarch64-linux-gnu-g++)
    add_compile_options(-march=armv8-a)
    message(STATUS "Cross-compiling for ARM64 (ARMv8-A)")
else()
    message(STATUS "Building for host (native)")
endif()

add_subdirectory(src)
