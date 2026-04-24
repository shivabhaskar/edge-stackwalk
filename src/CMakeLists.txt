cmake_minimum_required(VERSION 3.16)
project(breakpad_stackwalker CXX)

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Common compile options – no exceptions, no RTTI, optimised
add_compile_options(-O2 -fno-exceptions -fno-rtti -Wall -Wextra -Wpedantic)

# Source files
set(SRCS
    breakpad_stackwalker.cpp
    minidump_map.cpp
    stream_index.cpp
    module_map.cpp
    thread_extract.cpp
    stack_scanner.cpp
    fingerprint.cpp
)

add_executable(breakpad_stackwalker ${SRCS})
target_include_directories(breakpad_stackwalker PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

# Optional: compile with MurmurHash3 fingerprinting instead of CRC32
option(FINGERPRINT_MURMUR "Use MurmurHash3 instead of CRC32 for fingerprinting" OFF)
if(FINGERPRINT_MURMUR)
    target_compile_definitions(breakpad_stackwalker PRIVATE FINGERPRINT_MURMUR)
endif()

# Installation
install(TARGETS breakpad_stackwalker DESTINATION bin)
