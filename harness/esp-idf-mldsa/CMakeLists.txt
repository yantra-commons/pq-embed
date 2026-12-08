# pq-embed hardware harness: ML-DSA verify cycles, stack high-water mark, one JSON line each.
# Requires ESP-IDF >= 6.0 and a recursive clone of https://github.com/espressif/esp-pqc
# pointed to by the ESP_PQC_PATH environment variable (see docs/hardware-measurements.md).
cmake_minimum_required(VERSION 3.16)

if(NOT DEFINED ENV{ESP_PQC_PATH})
    message(FATAL_ERROR "Set ESP_PQC_PATH to a recursive clone of https://github.com/espressif/esp-pqc")
endif()
set(EXTRA_COMPONENT_DIRS "$ENV{ESP_PQC_PATH}")

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(pq_embed_harness)
