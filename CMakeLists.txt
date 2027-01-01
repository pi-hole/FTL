# Pi-hole: A black hole for Internet advertisements
# (c) 2020 Pi-hole, LLC (https://pi-hole.net)
# Network-wide ad blocking via your own hardware.
#
# FTL Engine
# /CMakeList.txt
#
# This file is copyright under the latest version of the EUPL.
# Please see LICENSE file for your rights under this license.

# C17 supports requires minimum CMake version 3.21
# GCC 8.1.0
# LLVM Clang 7.0.0
cmake_minimum_required(VERSION 3.21)
set(CMAKE_C_STANDARD 17)

project(PIHOLE_FTL C)

set(DNSMASQ_VERSION pi-hole-v2.93+73)
# Base directory holding Pi-hole's configuration and state (pihole.toml,
# dnsmasq.conf, the databases, ...). Packagers can relocate the whole tree with
#   cmake -DPIHOLE_SYSCONF_DIR=/opt/pihole/etc ...
# The default matches the historical hardcoded location. This is a build-time
# knob only and does not add a runtime override.
set(PIHOLE_SYSCONF_DIR "/etc/pihole" CACHE STRING "Base directory for Pi-hole configuration")
if(NOT PIHOLE_SYSCONF_DIR MATCHES "^/")
    message(FATAL_ERROR "PIHOLE_SYSCONF_DIR must be an absolute path, got \"${PIHOLE_SYSCONF_DIR}\"")
endif()
if(PIHOLE_SYSCONF_DIR MATCHES "/$")
    message(FATAL_ERROR "PIHOLE_SYSCONF_DIR must not end in a slash, got \"${PIHOLE_SYSCONF_DIR}\"")
endif()
add_compile_definitions(PIHOLE_SYSCONF_DIR="${PIHOLE_SYSCONF_DIR}")

set(PIHOLE_STATE_DIR "${PIHOLE_SYSCONF_DIR}" CACHE STRING "Directory for Pi-hole mutable state (databases, leases, backups)")
if(NOT PIHOLE_STATE_DIR MATCHES "^/")
    message(FATAL_ERROR "PIHOLE_STATE_DIR must be an absolute path, got \"${PIHOLE_STATE_DIR}\"")
endif()
if(PIHOLE_STATE_DIR MATCHES "/$")
    message(FATAL_ERROR "PIHOLE_STATE_DIR must not end in a slash, got \"${PIHOLE_STATE_DIR}\"")
endif()
add_compile_definitions(PIHOLE_STATE_DIR="${PIHOLE_STATE_DIR}")

set(PIHOLE_SHARE_DIR "${PIHOLE_SYSCONF_DIR}" CACHE STRING "Directory for Pi-hole shared/read-only data (macvendor database, versions file)")
if(NOT PIHOLE_SHARE_DIR MATCHES "^/")
    message(FATAL_ERROR "PIHOLE_SHARE_DIR must be an absolute path, got \"${PIHOLE_SHARE_DIR}\"")
endif()
if(PIHOLE_SHARE_DIR MATCHES "/$")
    message(FATAL_ERROR "PIHOLE_SHARE_DIR must not end in a slash, got \"${PIHOLE_SHARE_DIR}\"")
endif()
add_compile_definitions(PIHOLE_SHARE_DIR="${PIHOLE_SHARE_DIR}")

set(PIHOLE_WEBROOT "/var/www/html" CACHE STRING "Default web server document root")
if(NOT PIHOLE_WEBROOT MATCHES "^/")
    message(FATAL_ERROR "PIHOLE_WEBROOT must be an absolute path, got \"${PIHOLE_WEBROOT}\"")
endif()
if(PIHOLE_WEBROOT MATCHES "/$")
    message(FATAL_ERROR "PIHOLE_WEBROOT must not end in a slash, got \"${PIHOLE_WEBROOT}\"")
endif()
add_compile_definitions(PIHOLE_WEBROOT="${PIHOLE_WEBROOT}")

set(PIHOLE_LOG_DIR "/var/log/pihole" CACHE STRING "Directory for Pi-hole log files")
if(NOT PIHOLE_LOG_DIR MATCHES "^/")
    message(FATAL_ERROR "PIHOLE_LOG_DIR must be an absolute path, got \"${PIHOLE_LOG_DIR}\"")
endif()
if(PIHOLE_LOG_DIR MATCHES "/$")
    message(FATAL_ERROR "PIHOLE_LOG_DIR must not end in a slash, got \"${PIHOLE_LOG_DIR}\"")
endif()
add_compile_definitions(PIHOLE_LOG_DIR="${PIHOLE_LOG_DIR}")

set(PIHOLE_PID_FILE "/run/pihole-FTL.pid" CACHE STRING "Path of the FTL PID file")
if(NOT PIHOLE_PID_FILE MATCHES "^/")
    message(FATAL_ERROR "PIHOLE_PID_FILE must be an absolute path, got \"${PIHOLE_PID_FILE}\"")
endif()
add_compile_definitions(PIHOLE_PID_FILE="${PIHOLE_PID_FILE}")

set(PIHOLE_SCRIPT "/usr/local/bin/pihole" CACHE STRING "Path of the pihole script FTL runs for gravity updates")
if(NOT PIHOLE_SCRIPT MATCHES "^/")
    message(FATAL_ERROR "PIHOLE_SCRIPT must be an absolute path, got \"${PIHOLE_SCRIPT}\"")
endif()
add_compile_definitions(PIHOLE_SCRIPT="${PIHOLE_SCRIPT}")

option(FTL_EXIT_ON_RESTART "Exit with the restart code instead of re-executing FTL, leaving the restart to a supervisor" OFF)
if(FTL_EXIT_ON_RESTART)
    add_compile_definitions(FTL_EXIT_ON_RESTART)
endif()

add_subdirectory(src)
