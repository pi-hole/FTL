# Pi-hole: A black hole for Internet advertisements
# (c) 2020 Pi-hole, LLC (https://pi-hole.net)
# Network-wide ad blocking via your own hardware.
#
# FTL Engine
# /src/CMakeList.txt
#
# This file is copyright under the latest version of the EUPL.
# Please see LICENSE file for your rights under this license.

# Default to a release with debug info build
if (NOT EXISTS ${CMAKE_BINARY_DIR}/CMakeCache.txt)
    if (NOT CMAKE_BUILD_TYPE)
        set(CMAKE_BUILD_TYPE "RelWithDebInfo" CACHE STRING "" FORCE)
    endif()
endif()

# Do not add run time path information
# This ensures CMake does not add rpath information to the binary and
# subsequently strip it from the binary during install causing the binary
# validation to fail. RPATH is not needed for the FTL binary
SET(CMAKE_SKIP_RPATH TRUE)

# Put runtime output, i.e. pihole-FTL, in the root of the build dir
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR})

# SQLITE_OMIT_LOAD_EXTENSION: This option omits the entire extension loading mechanism from SQLite, including sqlite3_enable_load_extension() and sqlite3_load_extension() interfaces. (needs -ldl linking option, otherwise)
# SQLITE_DEFAULT_MEMSTATUS=0: This setting causes the sqlite3_status() interfaces that track memory usage to be disabled. This helps the sqlite3_malloc() routines run much faster, and since SQLite uses sqlite3_malloc() internally, this helps to make the entire library faster.
# SQLITE_OMIT_DEPRECATED: Omitting deprecated interfaces and features will not help SQLite to run any faster. It will reduce the library footprint, however. And it is the right thing to do.
# SQLITE_OMIT_PROGRESS_CALLBACK: The progress handler callback counter must be checked in the inner loop of the bytecode engine. By omitting this interface, a single conditional is removed from the inner loop of the bytecode engine, helping SQL statements to run slightly faster.
# SQLITE_OMIT_SHARED_CACHE: This option builds SQLite without support for shared cache mode. The sqlite3_enable_shared_cache() is omitted along with a fair amount of logic within the B-Tree subsystem associated with shared cache management. This compile-time option is recommended most applications as it results in improved performance and reduced library footprint.
# SQLITE_DEFAULT_FOREIGN_KEYS=1: This macro determines whether enforcement of foreign key constraints is enabled or disabled by default for new database connections.
# SQLITE_DQS=0: This setting disables the double-quoted string literal misfeature.
# SQLITE_ENABLE_DBPAGE_VTAB: Enables the SQLITE_DBPAGE virtual table. Warning: writing to the SQLITE_DBPAGE virtual table can very easily cause unrecoverably database corruption. It is needed for the .recover SQLite3 command.
# SQLITE_ENABLE_DBSTAT_VTAB: Enables the dbstat virtual table. It is needed for the .diskused SQLite3 command.
# SQLITE_TEMP_STORE=1: This option sets the default value for the temp_store pragma to 1. This means that temporary tables and indices are always stored on disk. This is the default setting.
# SQLITE_DEFAULT_CACHE_SIZE=4096: Per-connection page cache. Positive value means pages (not kiB), so at the default 4 kiB page size this caps each sqlite3 connection's private cache at ~16 MiB. Previously set to 16384 (= ~64 MiB/conn), which was oversized for FTL's workload: the mmap-backed on-disk query DB lets the kernel page cache cover cold reads for free, and both long-lived handles (the query database, gravity_db) work against small hot sets. 16 MiB is still comfortably larger than either hot set.
# SQLITE_DEFAULT_SYNCHRONOUS=1: Use normal synchronous mode (default is 2)
# SQLITE_LIKE_DOESNT_MATCH_BLOBS: This option causes the LIKE operator to only match BLOB values against BLOB values and TEXT values against TEXT values. This compile-time option makes SQLite run more efficiently when processing queries that use the LIKE operator.
# HAVE_MALLOC_H + HAVE_MALLOC_USABLE_SIZE: This option causes SQLite to try to use the malloc_usable_size() function to obtain the actual size of memory allocations from the underlying malloc() system interface. Applications are encouraged to use HAVE_MALLOC_USABLE_SIZE whenever possible.
# HAVE_FDATASYNC: This option causes SQLite to try to use the fdatasync() system call to sync the database file to disk when committing a transaction. Syncing using fdatasync() is faster than syncing using fsync() as fdatasync() does not wait for the file metadata to be written to disk.
# SQLITE_DEFAULT_WORKER_THREADS=0: This option sets the default number of worker threads to use when doing parallel sorting and indexing. The default is 0 which means to use a single thread. Do not increase this value as it, ironically, can cause performance degradation and definitely increases total memory usage.
# SQLITE_MAX_PREPARE_RETRY=200: This option sets the maximum number of automatic re-preparation attempts that can occur after encountering a schema change. This can be caused by running ANALYZE which is done periodically by FTL.
# SQLITE_ENABLE_CARRAY: Enable the carray virtual table module
# SQLITE_ENABLE_PERCENTILE: Enable the percentile aggregate function
# SQLITE_DEFAULT_JOURNAL_SIZE_LIMIT=33554432: Cap the rollback journal / WAL file at 32 MiB. Without this, the -wal file on the on-disk query database can grow unbounded between checkpoints on busy resolvers, increasing latency and disk usage. Applied as a compile-time default so every connection inherits it (including attached databases).
set(SQLITE_DEFINES "-DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_OMIT_DEPRECATED -DSQLITE_OMIT_PROGRESS_CALLBACK -DSQLITE_OMIT_SHARED_CACHE -DSQLITE_DEFAULT_FOREIGN_KEYS=1 -DSQLITE_DQS=0 -DSQLITE_ENABLE_DBPAGE_VTAB -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_TEMP_STORE=1 -DSQLITE_DEFAULT_CACHE_SIZE=4096 -DSQLITE_DEFAULT_SYNCHRONOUS=1 -DSQLITE_DEFAULT_JOURNAL_SIZE_LIMIT=33554432 -DSQLITE_LIKE_DOESNT_MATCH_BLOBS -DHAVE_MALLOC_H -DHAVE_MALLOC_USABLE_SIZE -DHAVE_FDATASYNC -DSQLITE_DEFAULT_WORKER_THREADS=0 -DSQLITE_MAX_PREPARE_RETRY=200 -DSQLITE_ENABLE_CARRAY=1 -DSQLITE_ENABLE_PERCENTILE=1")

# Code hardening and debugging improvements
# -fstack-protector-strong: The program will be resistant to having its stack overflowed
# -Wl,-z,relro: reduces the possible areas of memory in a program that can be used by an attacker that performs a successful memory corruption exploit
# -Wl,-z,now: When combined with RELRO above, this further reduces the regions of memory available to memory corruption attacks
# -g3: More debugging information
# -fno-omit-frame-pointer: get nicer stacktraces
# -funwind-tables: Generate static data for unwinding
# -fasynchronous-unwind-tables: Increased reliability of backtraces
# -fexceptions: Enable table-based thread cancellation
# -Wl,-z,defs: Detect and reject underlinking (phenomenon caused by missing shared library arguments when invoking the linked editor to produce another shared library)
# -Wl,-z,now: Disable lazy binding
# -Wl,-z,relro: Read-only segments after relocation
# -fno-common: Emit globals without explicit initializer from `.bss` to `.data`. This causes GCC to reject multiple definitions of global variables. This is the new default from GCC-10 on.
if (CMAKE_C_COMPILER_ID STREQUAL "GNU")
    set(HARDENING_FLAGS "-fstack-protector-strong -Wl,-z,relro,-z,now -fexceptions -funwind-tables -fasynchronous-unwind-tables -Wl,-z,defs -Wl,-z,now -Wl,-z,relro -fno-common")
    set(DEBUG_FLAGS "-rdynamic -fno-omit-frame-pointer")
endif()

# -Wall: This enables all the warnings about constructions that some users consider questionable, and that are easy to avoid (or modify to prevent the warning), even in conjunction with macros. This also enables some language-specific warnings described in C++ Dialect Options and Objective-C and Objective-C++ Dialect Options.
# -Wextra: This enables some extra warning flags that are not enabled by -Wall.
# -Wno-unused-parameter: Disable warning for unused parameters. For threads that don't need arguments, we still have to provide a void* args which is then unused.
set(WARN_FLAGS "-Wall -Wextra -Wno-unused-parameter")

# Extra warning flags we apply only to the FTL part of the code (used not for foreign code such as dnsmasq and SQLite3)
set(EXTRAWARN_GCC6 "-Werror \
                    -Waddress \
                    -Wlogical-op \
                    -Wmissing-field-initializers \
                    -Woverlength-strings \
                    -Wformat=2 \
                    -Wformat-signedness \
                    -Wuninitialized \
                    -Wnull-dereference \
                    -Wshift-overflow=2 \
                    -Wunused-const-variable=2 \
                    -Wstrict-aliasing \
                    -Warray-bounds=2 \
                    -Wno-aggressive-loop-optimizations \
                    -Wswitch-enum \
                    -Wshadow \
                    -Wfloat-equal \
                    -Wbad-function-cast \
                    -Wwrite-strings \
                    -Wparentheses \
                    -Wlogical-op \
                    -Wstrict-prototypes \
                    -Wmissing-prototypes \
                    -Wredundant-decls \
                    -Wmissing-field-initializers \
                    -Wnormalized=nfkc \
                    -Woverride-init \
                    -Wpacked \
                    -Winline \
                    -Wpacked \
                    -Wredundant-decls \
                    -Wnested-externs \
                    -Wvla \
                    -Wvector-operation-performance \
                    -Wvolatile-register-var \
                    -Wdisabled-optimization \
                    -Wpointer-sign \
                    -Wstack-protector \
                    -Woverlength-strings")

# Extra warnings flags available only in GCC 7 and higher
if(CMAKE_C_COMPILER_ID STREQUAL "GNU" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 7)
    set(EXTRAWARN_GCC7 "-Wformat-overflow=2 \
                        -Wformat-truncation=2 \
                        -Wstringop-overflow=4 \
                        -Walloc-zero \
                        -Wint-in-bool-context")
else()
    set(EXTRAWARN_GCC7 "")
endif()

# Extra warnings flags available only in GCC 8 and higher
if(CMAKE_C_COMPILER_ID STREQUAL "GNU" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 8)
    set(EXTRAWARN_GCC8 "-Wduplicated-cond \
                        -Wduplicated-branches \
                        -Wcast-align=strict \
                        -Wlogical-not-parentheses \
                        -Wmultistatement-macros \
                        -Wmissing-attributes \
                        -Wsuggest-attribute=pure \
                        -Wsuggest-attribute=const \
                        -Wsuggest-attribute=malloc \
                        -Wsuggest-attribute=format \
                        -Wsuggest-attribute=cold")
else()
    set(EXTRAWARN_GCC8 "")
endif()

# Extra warnings flags available only in GCC 9 and higher
# The only new warning -Wabsolute-value is implied by -Wextra

# Extra warnings flags available only in GCC 10 and higher
# The new option -Wstring-compare is implied by -Wextra
# The new option -Wzero-length-bounds is implied by -Warray-bounds

# Extra warnings flags available only in GCC 11 and higher
# All new options are implied by either -Wall or -Wextra \

# Extra warnings flags available only in GCC 12 and higher
if(CMAKE_C_COMPILER_VERSION VERSION_EQUAL 12 OR CMAKE_C_COMPILER_VERSION VERSION_GREATER 12)
set(EXTRAWARN_GCC12 "-Wbidi-chars \
                     -Warray-compare")
else()
set(EXTRAWARN_GCC12 "")
endif()

# Extra warnings flags available only in GCC 13 and higher
if(CMAKE_C_COMPILER_VERSION VERSION_EQUAL 13 OR CMAKE_C_COMPILER_VERSION VERSION_GREATER 13)
set(EXTRAWARN_GCC13 "-Wenum-int-mismatch")
else()
set(EXTRAWARN_GCC13 "")
endif()

# Set extrawarn flags if CC is GCC
if (CMAKE_C_COMPILER_ID STREQUAL "GNU")
   set(EXTRAWARN "${EXTRAWARN_GCC6} \
                  ${EXTRAWARN_GCC7} \
                  ${EXTRAWARN_GCC8} \
                  ${EXTRAWARN_GCC12} \
                  ${EXTRAWARN_GCC13}")
elseif (CMAKE_C_COMPILER_ID STREQUAL "Clang")
    set(EXTRAWARN "
                   -Werror \
                   -Wnewline-eof \
                   -Wno-dangling-else \
                   -Wno-gnu-zero-variadic-macro-arguments \
                   -Wno-gnu-variable-sized-type-not-at-end \
                   -Wno-declaration-after-statement \
                   -Wno-reserved-identifier \
                   -Wno-reserved-macro-identifier")
else()
    message(WARNING "Unknown compiler, not setting warnings flags")
    set(EXTRAWARN "")
endif()

# Remove extra spaces from EXTRAWARN
string(REGEX REPLACE " +" " " EXTRAWARN "${EXTRAWARN}")

# Separate EXTRAWARN into a list of arguments
separate_arguments(EXTRAWARN)

# -Wxor-used-as-pow

# Do we want to compile a statically linked executable?
if(DEFINED ENV{STATIC})
    if($ENV{STATIC} STREQUAL "true")
        set(STATIC true)
    else()
        set(STATIC false)
    endif()
endif()
if(STATIC)
    message(STATUS "Compiling statically linked executable")
    SET(CMAKE_FIND_LIBRARY_SUFFIXES ".a")
    SET(BUILD_SHARED_LIBS OFF)
else()
    message(STATUS "Compiling dynamically linked executable")
endif()
# Position-independent executable (image ASLR). -fPIE compiles the objects
# position-independent; the executable is then linked PIE via -pie (dynamic
# build) or -static-pie (static build, set on the link line below). A plain
# -static silently overrides -pie and yields a non-PIE binary with a fixed load
# address, so the static build - the one we actually ship - must use -static-pie.
if (CMAKE_C_COMPILER_ID STREQUAL "GNU")
    set(HARDENING_FLAGS "${HARDENING_FLAGS} -fPIE")
    if(NOT STATIC)
        set(HARDENING_FLAGS "${HARDENING_FLAGS} -pie")
    endif()
endif()

# Emit each function/variable in its own section so the linker can drop the
# unreferenced ones at link time (-Wl,--gc-sections). Combined with the static
# libraries built with the same flags (see the ftl-build image), this strips dead
# code - including large unused parts of OpenSSL - from the shipped binary.
if (CMAKE_C_COMPILER_ID STREQUAL "GNU" OR CMAKE_C_COMPILER_ID STREQUAL "Clang")
    set(HARDENING_FLAGS "${HARDENING_FLAGS} -ffunction-sections -fdata-sections")
    add_link_options(-Wl,--gc-sections)
endif()

# -FILE_OFFSET_BITS=64: used by stat(). Avoids problems with files > 2 GB on 32bit machines
# We define HAVE_POLL_H as this is needed for the musl builds to succeed
set(CMAKE_C_FLAGS "-std=c17 -pipe ${WARN_FLAGS} -D_FILE_OFFSET_BITS=64 ${HARDENING_FLAGS} ${DEBUG_FLAGS} ${CMAKE_C_FLAGS} -DHAVE_POLL_H ${SQLITE_DEFINES}")

# -Wp,-D_FORTIFY_SOURCE=3 and -O1 or higher: This causes certain unsafe glibc functions to be replaced with their safer counterparts. _FORTIFY_SOURCE requires -O1 or higher to build. We may have to undefine _FORTIFY_SOURCE to avoid a warning about the redefinition of this macro
set(CMAKE_C_FLAGS_DEBUG "-O0 -g3")
set(CMAKE_C_FLAGS_RELEASE "-O3 -DNDEBUG -funroll-loops -Wp,-U_FORTIFY_SOURCE -Wp,-D_FORTIFY_SOURCE=3")
set(CMAKE_C_FLAGS_RELWITHDEBINFO "${CMAKE_C_FLAGS_RELEASE} -g3")
set(CMAKE_C_FLAGS_MINSIZEREL "-Os -DNDEBUG -Wp,-U_FORTIFY_SOURCE -Wp,-D_FORTIFY_SOURCE=3")

# We ship with debug information so crash backtraces resolve to file:line, which
# makes DWARF the largest part of the binary. Compressing it is lossless as gdb
# and addr2line decompress transparently, and the link option is what also
# covers the statically linked libraries we do not compile ourselves. zstd
# compresses marginally better but needs binutils >= 2.40 to be read back.
include(CheckCSourceCompiles)
set(CMAKE_REQUIRED_FLAGS "-g -gz=zlib")
set(CMAKE_REQUIRED_LINK_OPTIONS "-Wl,--compress-debug-sections=zlib")
check_c_source_compiles("int main(void) { return 0; }" HAVE_COMPRESSED_DEBUG_SECTIONS)
unset(CMAKE_REQUIRED_FLAGS)
unset(CMAKE_REQUIRED_LINK_OPTIONS)
if(HAVE_COMPRESSED_DEBUG_SECTIONS)
    string(APPEND CMAKE_C_FLAGS_DEBUG " -gz=zlib")
    string(APPEND CMAKE_C_FLAGS_RELWITHDEBINFO " -gz=zlib")
    add_link_options(-Wl,--compress-debug-sections=zlib)
endif()

set(sources
        args.c
        args.h
        capabilities.c
        capabilities.h
        daemon.c
        daemon.h
        datastructure.c
        datastructure.h
        dnsmasq_interface.c
        dnsmasq_interface.h
        edns0.c
        edns0.h
        enums.h
        events.c
        events.h
        files.c
        files.h
        FTL.h
        gc.c
        gc.h
        log.c
        log.h
        lookup-table.c
        lookup-table.h
        main.c
        main.h
        metrics.h
        name-history.c
        name-history.h
        overTime.c
        overTime.h
        procps.c
        procps.h
        regex.c
        regex_r.h
        resolve.c
        resolve.h
        shmem.c
        shmem.h
        signals.c
        signals.h
        timers.c
        timers.h
        version.c
        version.h
        )

# version.c is generated by gen_version.cmake
add_custom_target(
        gen_version ALL
        COMMAND ${CMAKE_COMMAND} -DCMAKE_C_COMPILER=${CMAKE_C_COMPILER} -P ${CMAKE_CURRENT_SOURCE_DIR}/gen_version.cmake
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
        BYPRODUCTS ${CMAKE_CURRENT_SOURCE_DIR}/version.c
        COMMENT "Generating version.c using gen_version.cmake")

add_library(core OBJECT ${sources})
target_compile_options(core PRIVATE ${EXTRAWARN})
target_compile_definitions(core PRIVATE DNSMASQ_VERSION=\"${DNSMASQ_VERSION}\")
target_include_directories(core PRIVATE ${PROJECT_SOURCE_DIR}/src)
add_dependencies(core gen_version)

add_executable(pihole-FTL
        $<TARGET_OBJECTS:core>
        $<TARGET_OBJECTS:api>
        $<TARGET_OBJECTS:api_docs>
        $<TARGET_OBJECTS:webserver>
        $<TARGET_OBJECTS:civetweb>
        $<TARGET_OBJECTS:cJSON>
        $<TARGET_OBJECTS:miniz>
        $<TARGET_OBJECTS:zip>
        $<TARGET_OBJECTS:database>
        $<TARGET_OBJECTS:dnsmasq>
        $<TARGET_OBJECTS:sqlite3>
        $<TARGET_OBJECTS:lua>
        $<TARGET_OBJECTS:ftl_lua>
        $<TARGET_OBJECTS:tre-regex>
        $<TARGET_OBJECTS:syscalls>
        $<TARGET_OBJECTS:tomlc17>
        $<TARGET_OBJECTS:config>
        $<TARGET_OBJECTS:tools>
        $<TARGET_OBJECTS:ntp>
        $<TARGET_OBJECTS:dotdoh>
        $<TARGET_OBJECTS:cluster>
        )
if(STATIC)
    set_target_properties(pihole-FTL PROPERTIES LINK_SEARCH_START_STATIC ON)
    set_target_properties(pihole-FTL PROPERTIES LINK_SEARCH_END_STATIC ON)
    target_link_libraries(pihole-FTL -static-libgcc -static-pie)
    set(LIBRARY_SUFFIX "${CMAKE_STATIC_LIBRARY_SUFFIX}")
else()
    find_library(LIBMATH m)
    target_link_libraries(pihole-FTL ${LIBMATH})
    set(LIBRARY_SUFFIX "")
endif()
set(CMAKE_THREAD_PREFER_PTHREAD TRUE)
set(THREADS_PREFER_PTHREAD_FLAG TRUE)
find_package(Threads REQUIRED)

# for DNSSEC we need the nettle (+ hogweed) crypto and the gmp math libraries
find_library(LIBHOGWEED NAMES libhogweed${LIBRARY_SUFFIX} hogweed HINTS /usr/local/lib64)
find_library(LIBGMP NAMES libgmp${LIBRARY_SUFFIX} gmp)
find_library(LIBNETTLE NAMES libnettle${LIBRARY_SUFFIX} nettle HINTS /usr/local/lib64)

# for IDN2 we need the idn2 library. It in turn depends on the unistring
# library, but only the static build needs to link unistring directly: a
# dynamic build gets it transitively through libidn2.so, so it does not need
# the libunistring development files (headers / unversioned .so) at all.
find_library(LIBIDN2 NAMES libidn2${LIBRARY_SUFFIX} idn2)
# unistring is needed directly only for static builds, but we look it up and
# report its availability in every build for diagnostics.
find_library(LIBUNISTRING NAMES libunistring${LIBRARY_SUFFIX} unistring)

# Echo library search results to the console
if(LIBHOGWEED)
    message(STATUS "Found libhogweed: ${LIBHOGWEED}")
else()
    message(FATAL_ERROR "libhogweed not found, but it is required")
endif()
if(LIBGMP)
    message(STATUS "Found libgmp: ${LIBGMP}")
else()
    message(FATAL_ERROR "libgmp not found, but it is required")
endif()
if(LIBNETTLE)
    message(STATUS "Found libnettle: ${LIBNETTLE}")
else()
    message(FATAL_ERROR "libnettle not found, but it is required")
endif()
if(LIBIDN2)
    message(STATUS "Found libidn2: ${LIBIDN2}")
else()
    message(FATAL_ERROR "libidn2 not found, but it is required")
endif()
if(LIBUNISTRING)
    message(STATUS "Found libunistring: ${LIBUNISTRING}")
else()
    if(STATIC)
        message(FATAL_ERROR "libunistring not found, but it is required for static builds")
    else()
        message(STATUS "libunistring not found (not required for dynamic builds)")
    endif()
endif()

target_link_libraries(pihole-FTL rt Threads::Threads ${LIBHOGWEED} ${LIBGMP} ${LIBNETTLE} ${LIBIDN2})
if(STATIC)
    target_link_libraries(pihole-FTL ${LIBUNISTRING})
endif()

if(LUA_DL STREQUAL "true")
    find_library(LIBDL dl)
    target_link_libraries(pihole-FTL ${LIBDL})
endif()

add_subdirectory(api)
add_subdirectory(webserver)
add_subdirectory(zip)
add_subdirectory(database)
add_subdirectory(dnsmasq)
add_subdirectory(lua)
add_subdirectory(lua/scripts)
add_subdirectory(tre-regex)
add_subdirectory(syscalls)
add_subdirectory(config)
add_subdirectory(tools)
add_subdirectory(ntp)
add_subdirectory(dotdoh)
add_subdirectory(cluster)

# Standalone regression harness for the in-memory tar parser (zip/tar.c).
# It #includes tar.c directly to reach the file-internal helpers, stubs the
# few FTL* syscall wrappers tar.c needs (instead of linking syscalls/log) and
# reuses the cJSON object library. The "TAR parser regression harness" bats
# test runs the resulting binary. It is deliberately NOT given the strict
# EXTRAWARN/-Werror flags applied to FTL code, matching the lighter warning
# level the test was written against.
#
# Only built on request so an ordinary build does not produce it: `./build.sh
# test` enables it for local runs, and the CI Dockerfile passes
# -DBUILD_TAR_REGRESSION=ON at build time (the test step runs the binary later).
option(BUILD_TAR_REGRESSION "Build the tar parser regression test harness" OFF)
if(BUILD_TAR_REGRESSION)
    add_executable(tar_regression
            ${PROJECT_SOURCE_DIR}/test/tar_regression.c
            $<TARGET_OBJECTS:cJSON>)
    target_include_directories(tar_regression PRIVATE ${PROJECT_SOURCE_DIR}/src)

    # Optional ASan/UBSan instrumentation for local runs:
    #   ./build.sh "-DTAR_REGRESSION_SANITIZE=ON" test
    # Off by default so the static (musl) CI builds, where the sanitizer runtime
    # is not available, keep linking.
    option(TAR_REGRESSION_SANITIZE "Build the tar regression test with ASan/UBSan" OFF)
    if(TAR_REGRESSION_SANITIZE)
        target_compile_options(tar_regression PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(tar_regression PRIVATE -fsanitize=address,undefined)
    endif()
endif()

# Standalone regression harness for the dotdoh leaf units (URI parser and
# DoT/DoH framing). It #includes the self-contained implementation .c files
# directly; no object dependencies are needed. The "dotdoh regression
# harness" bats test runs the resulting binary. Deliberately NOT given the
# strict EXTRAWARN/-Werror flags applied to FTL code.
#
# Only built on request: `./build.sh test` enables it for local runs and the
# CI Dockerfile passes -DBUILD_DOTDOH_REGRESSION=ON at build time.
option(BUILD_DOTDOH_REGRESSION "Build the dotdoh regression test harness" OFF)
if(BUILD_DOTDOH_REGRESSION)
    add_executable(dotdoh_regression
            ${PROJECT_SOURCE_DIR}/test/dotdoh_regression.c)
    target_include_directories(dotdoh_regression PRIVATE ${PROJECT_SOURCE_DIR}/src)

    # Optional ASan/UBSan instrumentation for local runs:
    #   ./build.sh "-DDOTDOH_REGRESSION_SANITIZE=ON" test
    option(DOTDOH_REGRESSION_SANITIZE "Build the dotdoh regression test with ASan/UBSan" OFF)
    if(DOTDOH_REGRESSION_SANITIZE)
        target_compile_options(dotdoh_regression PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(dotdoh_regression PRIVATE -fsanitize=address,undefined)
    endif()
endif()

# Standalone regression harness for the internal PTR resolver. It compiles
# src/resolve.c a second time and stubs the FTL wrappers that file needs, so a
# scripted DNS server can replay a stale response against the real resolver.
# The "PTR stale-response regression harness" bats test runs the resulting
# binary. Deliberately NOT given the strict EXTRAWARN/-Werror flags applied to
# FTL code.
#
# -fvisibility=hidden is load-bearing here: with default visibility the entry
# points of resolve.c are GC roots for -Wl,--gc-sections, so the linker keeps
# resolveClients() and DNSclient_thread() and then fails on their references
# into shared memory, the event queue and the thread helpers. The section flags
# are set on this target rather than inherited, so the harness links without
# changing how the shipped binary is built.
#
# Only built on request: `./build.sh test` enables it for local runs and the
# CI Dockerfile passes -DBUILD_PTR_RESPONSE_REGRESSION=ON at build time.
option(BUILD_PTR_RESPONSE_REGRESSION "Build the PTR response regression test harness" OFF)
if(BUILD_PTR_RESPONSE_REGRESSION)
    add_executable(ptr_response_regression
            ${PROJECT_SOURCE_DIR}/test/ptr_response_regression.c
            ${PROJECT_SOURCE_DIR}/src/resolve.c)
    target_include_directories(ptr_response_regression PRIVATE ${PROJECT_SOURCE_DIR}/src)
    target_compile_options(ptr_response_regression PRIVATE -fvisibility=hidden -ffunction-sections -fdata-sections)
    target_link_options(ptr_response_regression PRIVATE -Wl,--gc-sections)
    target_link_libraries(ptr_response_regression Threads::Threads)

    # Optional ASan/UBSan instrumentation for local runs:
    #   ./build.sh "-DPTR_RESPONSE_REGRESSION_SANITIZE=ON" test
    option(PTR_RESPONSE_REGRESSION_SANITIZE "Build the PTR response regression test with ASan/UBSan" OFF)
    if(PTR_RESPONSE_REGRESSION_SANITIZE)
        target_compile_options(ptr_response_regression PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(ptr_response_regression PRIVATE -fsanitize=address,undefined)
    endif()
endif()

# Standalone regression harness for cache_make_stat()'s TXT_STAT_SERVERS /
# TXT_API_* buffer bookkeeping (GHSA-8fc6-q9x4-892v). It compiles the real
# src/dnsmasq/cache.c a second time and stubs the handful of dnsmasq externals
# that file needs but this harness does not otherwise provide, including a
# fake get_api_string() that deliberately shrinks the shared buffer - see
# test/txt_stat_regression.c for why that fake stands in for the real one.
# The "TXT stat buffer regression harness" bats test runs the resulting
# binary. Deliberately NOT given the strict EXTRAWARN/-Werror flags applied
# to FTL code.
#
# Only built on request: `./build.sh test` enables it for local runs and the
# CI Dockerfile passes -DBUILD_TXT_STAT_REGRESSION=ON at build time.
option(BUILD_TXT_STAT_REGRESSION "Build the TXT stat buffer regression test harness" OFF)
if(BUILD_TXT_STAT_REGRESSION)
    add_executable(txt_stat_regression
            ${PROJECT_SOURCE_DIR}/test/txt_stat_regression.c
            ${PROJECT_SOURCE_DIR}/src/dnsmasq/cache.c)
    target_include_directories(txt_stat_regression PRIVATE
            ${PROJECT_SOURCE_DIR}/src
            ${PROJECT_SOURCE_DIR}/src/lua
            ${PROJECT_SOURCE_DIR}/src/dnsmasq)
    target_compile_definitions(txt_stat_regression PRIVATE
            VERSION=\"${DNSMASQ_VERSION}\"
            CONFFILE=\"/etc/pihole/dnsmasq.conf\"
            HAVE_POLL_H)

    # Optional ASan/UBSan instrumentation for local runs:
    #   ./build.sh "-DTXT_STAT_REGRESSION_SANITIZE=ON" test
    # Off by default so the static (musl) CI builds, where the sanitizer
    # runtime is not available, keep linking.
    option(TXT_STAT_REGRESSION_SANITIZE "Build the TXT stat buffer regression test with ASan/UBSan" OFF)
    if(TXT_STAT_REGRESSION_SANITIZE)
        target_compile_options(txt_stat_regression PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(txt_stat_regression PRIVATE -fsanitize=address,undefined)
    endif()
endif()

# Standalone regression harness for the in-memory gzip parser (zip/gzip.c).
# It #includes gzip.c directly to reuse implementation-private constants, stubs
# the few FTL* wrappers gzip.c needs, and reuses the miniz object library. The
# "GZIP parser regression harness" bats test runs the resulting binary. It is
# deliberately NOT given the strict EXTRAWARN/-Werror flags applied to FTL code,
# matching the lighter warning level the test was written against.
#
# Only built on request so an ordinary build does not produce it: `./build.sh
# test` enables it for local runs, and the CI Dockerfile passes
# -DBUILD_GZIP_REGRESSION=ON at build time (the test step runs the binary later).
option(BUILD_GZIP_REGRESSION "Build the gzip parser regression test harness" OFF)
if(BUILD_GZIP_REGRESSION)
    add_executable(gzip_regression
            ${PROJECT_SOURCE_DIR}/test/gzip_regression.c
            $<TARGET_OBJECTS:miniz>)
    target_include_directories(gzip_regression PRIVATE ${PROJECT_SOURCE_DIR}/src)

    # Optional ASan/UBSan instrumentation for local runs:
    #   ./build.sh "-DGZIP_REGRESSION_SANITIZE=ON" test
    # Off by default so the static (musl) CI builds, where the sanitizer runtime
    # is not available, keep linking.
    option(GZIP_REGRESSION_SANITIZE "Build the gzip regression test with ASan/UBSan" OFF)
    if(GZIP_REGRESSION_SANITIZE)
        target_compile_options(gzip_regression PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(gzip_regression PRIVATE -fsanitize=address,undefined)
    endif()
endif()

# optional headers - may depend on type or version of the C standard library
include(CheckIncludeFile)

check_include_file("sys/random.h" HAVE_RANDOM_H)
if(HAVE_RANDOM_H)
    target_compile_definitions(config PRIVATE USE_GETRANDOM)
    target_compile_definitions(core PRIVATE USE_GETRANDOM)
    target_compile_definitions(dotdoh PRIVATE USE_GETRANDOM)
    if(TARGET dotdoh_regression)
        target_compile_definitions(dotdoh_regression PRIVATE USE_GETRANDOM)
    endif()
endif()

# <unwind.h> is part of GCC's libgcc — available on ALL targets (musl+glibc, static+dynamic)
# _Unwind_Backtrace() is already linked via -lgcc/-static-libgcc; no find_library needed
check_include_file("unwind.h" HAVE_UNWIND_H)
if(HAVE_UNWIND_H)
    target_compile_definitions(core PRIVATE USE_UNWIND)
    message(STATUS "Building FTL with _Unwind_Backtrace support: YES")
else()
    message(STATUS "Building FTL with _Unwind_Backtrace support: NO")
endif()

# Embed the source root so crash backtraces can show project-relative paths
# (e.g. "src/args.c" instead of "/home/user/FTL/src/args.c").
target_compile_definitions(core PRIVATE SOURCE_ROOT="${CMAKE_SOURCE_DIR}/")

option(USE_CONNTRACK "Build FTL with dnsmasq conntrack support, if available" ON)

check_include_file("libnetfilter_conntrack/libnetfilter_conntrack.h" HAVE_LIBNETFILTER_CONNTRACK_H)
find_library(LIBNETFILTER_CONNTRACK NAMES libnetfilter_conntrack${LIBRARY_SUFFIX} netfilter_conntrack)
if(HAVE_LIBNETFILTER_CONNTRACK_H AND LIBNETFILTER_CONNTRACK AND USE_CONNTRACK)
    message(STATUS "Building FTL with dnsmasq conntrack support: YES")
    target_compile_definitions(dnsmasq PRIVATE HAVE_CONNTRACK)
    target_link_libraries(pihole-FTL ${LIBNETFILTER_CONNTRACK})
else()
    message(STATUS "Building FTL with dnsmasq conntrack support: NO")
endif()

option(USE_NFTSET "Build FTL with dnsmasq nftset support, if available" ON)

check_include_file("nftables/libnftables.h" HAVE_LIBNFTABLES_H)
find_library(LIBNFTABLES NAMES libnftables${LIBRARY_SUFFIX} nftables)
if(HAVE_LIBNFTABLES_H AND LIBNFTABLES AND USE_NFTSET)
    message(STATUS "Building FTL with dnsmasq nftset support: YES")
    target_compile_definitions(dnsmasq PRIVATE HAVE_NFTSET)
    target_link_libraries(pihole-FTL ${LIBNFTABLES})
else()
    message(STATUS "Building FTL with dnsmasq nftset support: NO")
endif()

option(USE_DBUS "Build FTL with dnsmasq DBus support, if available" ON)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}")
find_package(DBus)
if(DBUS_FOUND AND USE_DBUS)
    message(STATUS "Building FTL with dnsmasq DBus support: YES")
    target_compile_definitions(core PRIVATE HAVE_DBUS)
    target_compile_definitions(dnsmasq PRIVATE HAVE_DBUS)
    target_include_directories(dnsmasq PRIVATE ${DBUS_INCLUDE_DIRS})
    target_link_libraries(pihole-FTL ${DBUS_LIBRARIES})
else()
    message(STATUS "Building FTL with dnsmasq DBus support: NO")
endif()

option(USE_READLINE "Build FTL with readline support, if available" ON)

find_library(LIBREADLINE NAMES libreadline${LIBRARY_SUFFIX} readline)
find_library(LIBHISTORY NAMES libhistory${LIBRARY_SUFFIX} history)
find_library(LIBTERMCAP NAMES libtermcap${LIBRARY_SUFFIX} termcap)
if(LIBREADLINE AND LIBHISTORY AND LIBTERMCAP AND USE_READLINE)
    message(STATUS "Building FTL with readline support: YES")
    target_compile_definitions(lua PRIVATE LUA_USE_READLINE)
    target_compile_definitions(ftl_lua PRIVATE LUA_USE_READLINE)
    target_compile_definitions(sqlite3 PRIVATE HAVE_READLINE)
    target_link_libraries(pihole-FTL ${LIBREADLINE} ${LIBHISTORY} ${LIBTERMCAP})
else()
    message(STATUS "Building FTL with readline support: NO")
endif()

option(USE_JOURNAL "Build FTL with native journal support, if available" ON)

find_library(LIBJOURNAL NAMES libjournal${LIBRARY_SUFFIX} journal)
if(LIBJOURNAL AND USE_JOURNAL)
    message(STATUS "Building FTL with native journal support: YES")
    target_compile_definitions(core PRIVATE HAVE_LIBJOURNAL)
    target_link_libraries(pihole-FTL ${LIBJOURNAL})
else()
    message(STATUS "Building FTL with native journal support: NO")
endif()

if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
    set(CMAKE_INSTALL_PREFIX "/usr" CACHE PATH "..." FORCE)
endif()

option(USE_TLS "Build FTL with TLS support, if available" ON)

find_library(LIBSSL NAMES libssl${LIBRARY_SUFFIX} ssl)
find_library(LIBCRYPTO NAMES libcrypto${LIBRARY_SUFFIX} crypto)
if(LIBSSL AND LIBCRYPTO AND USE_TLS)
    # OpenSSL is used by the TLS terminator, the x509 certificate handling and
    # the dotdoh client. civetweb itself is always built without TLS (NO_SSL,
    # set in its own CMakeLists) since the terminator does TLS termination now.
    message(STATUS "Building FTL with TLS support: YES")
    target_compile_definitions(core PRIVATE HAVE_TLS)
    target_compile_definitions(webserver PRIVATE HAVE_TLS)
    target_compile_definitions(dotdoh PRIVATE HAVE_TLS)
    # Link against OpenSSL, the order is important (libssl depends on libcrypto)
    target_link_libraries(pihole-FTL ${LIBSSL} ${LIBCRYPTO})

    # HTTP/2 for the TLS terminator (nghttp2). Optional: without it the
    # terminator negotiates HTTP/1.1 only.
    find_library(LIBNGHTTP2 NAMES libnghttp2${LIBRARY_SUFFIX} nghttp2)
    if(LIBNGHTTP2)
        message(STATUS "Building FTL with HTTP/2 support: YES")
        target_compile_definitions(webserver PRIVATE HAVE_HTTP2)
        # The dotdoh client auto-negotiates HTTP/2 (DoH2) on https:// upstreams.
        target_compile_definitions(dotdoh PRIVATE HAVE_HTTP2)
        target_link_libraries(pihole-FTL ${LIBNGHTTP2})
    else()
        message(STATUS "Building FTL with HTTP/2 support: NO (nghttp2 not found)")
    endif()

    # libcurl is the HTTP client used to talk to the other nodes of a cluster.
    # It is built against the same OpenSSL as the rest of FTL
    find_library(LIBCURL NAMES libcurl${LIBRARY_SUFFIX} curl)
    if(LIBCURL)
        message(STATUS "Building FTL with cluster support: YES")
        target_compile_definitions(core PRIVATE HAVE_CURL)
        target_compile_definitions(cluster PRIVATE HAVE_CURL)
        target_compile_definitions(api PRIVATE HAVE_CURL)
        # A shared libcurl names its own dependencies, an archive does not.
        # Checked on the library found, as a dynamic build falls back to the
        # archive when there is no shared one
        if(LIBCURL MATCHES "\\.a$")
            # Inside a group with what it draws on: OpenSSL and nghttp2 are
            # already on the link line, but ahead of libcurl, and a static
            # archive only answers symbols that are still undefined when the
            # linker reaches it
            set(CURL_GROUP ${LIBCURL} ${LIBSSL} ${LIBCRYPTO})
            if(LIBNGHTTP2)
                list(APPEND CURL_GROUP ${LIBNGHTTP2})
            endif()
            target_link_libraries(pihole-FTL -Wl,--start-group ${CURL_GROUP} -Wl,--end-group)
            # ...plus zlib for the content encodings and libidn2 for the
            # internationalized hostnames it may have been built with. zlib
            # from its archive however FTL is linked, so a dynamic build gains
            # no runtime dependency on it
            find_library(LIBZ NAMES libz.a libz${LIBRARY_SUFFIX} z)
            if(LIBZ)
                target_link_libraries(pihole-FTL ${LIBZ})
            endif()
            target_link_libraries(pihole-FTL ${LIBIDN2})
        else()
            target_link_libraries(pihole-FTL ${LIBCURL})
        endif()
    else()
        message(STATUS "Building FTL with cluster support: NO (libcurl not found)")
    endif()

    # HTTP/3 for the TLS terminator (OpenSSL QUIC + nghttp3). Requires nghttp3
    # AND OpenSSL >= 4.0, which provides SSL_get_peer_addr() (the per-connection
    # QUIC peer getter used to forward the real client IP). Against an older
    # OpenSSL such as 3.5.x, HTTP/3 and QUIC are disabled at build time and the
    # terminator serves HTTP/1.1 and (if built) HTTP/2 only.
    include(CheckCSourceCompiles)
    check_c_source_compiles("
#include <openssl/opensslv.h>
#if OPENSSL_VERSION_NUMBER < 0x40000000L
#error OpenSSL < 4.0 has no QUIC peer-address API
#endif
int main(void) { return 0; }
" OPENSSL_HAS_QUIC_PEER_ADDR)

    # DoQ (RFC 9250) rides on OpenSSL's QUIC alone - it carries DNS directly on
    # QUIC streams, so unlike DoH3 it needs no HTTP/3 library. Gate it on the
    # OpenSSL version only, so a build without nghttp3 still speaks DoQ.
    if(OPENSSL_HAS_QUIC_PEER_ADDR)
        message(STATUS "Building FTL with DoQ (DNS-over-QUIC) support: YES")
        target_compile_definitions(dotdoh PRIVATE HAVE_QUIC)
    else()
        message(STATUS "Building FTL with DoQ (DNS-over-QUIC) support: NO (OpenSSL < 4.0)")
    endif()

    find_library(LIBNGHTTP3 NAMES libnghttp3${LIBRARY_SUFFIX} nghttp3)
    if(LIBNGHTTP3 AND OPENSSL_HAS_QUIC_PEER_ADDR)
        message(STATUS "Building FTL with HTTP/3 support: YES")
        target_compile_definitions(webserver PRIVATE HAVE_HTTP3)
        # The dotdoh client speaks DoH3 (HTTP/3 over QUIC) on h3:// upstreams.
        target_compile_definitions(dotdoh PRIVATE HAVE_HTTP3)
        target_link_libraries(pihole-FTL ${LIBNGHTTP3})
    elseif(LIBNGHTTP3)
        message(STATUS "Building FTL with HTTP/3 support: NO (OpenSSL < 4.0 lacks the QUIC peer-address API)")
    else()
        message(STATUS "Building FTL with HTTP/3 support: NO (nghttp3 not found)")
    endif()
else()
    message(STATUS "Building FTL with TLS support: NO")
endif()

# After finishing building the FTL binary, we append the sha256sum of the binary
# in raw form to itself and print the checksum to the console
add_custom_command(TARGET pihole-FTL POST_BUILD COMMENT "Appending sha256sum to pihole-FTL"
        COMMAND echo -n "SHA256 checksum of pihole-FTL: " && sha256sum $<TARGET_FILE:pihole-FTL> | cut -d ' ' -f 1
        COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:pihole-FTL> $<TARGET_FILE_DIR:pihole-FTL>/pihole-FTL.tmp
        COMMAND echo -n "sha256sum" >> $<TARGET_FILE:pihole-FTL>.tmp
        COMMAND sha256sum $<TARGET_FILE:pihole-FTL>.tmp | cut -d ' ' -f 1 | xxd -r -p >> $<TARGET_FILE:pihole-FTL>.tmp
        COMMAND mv $<TARGET_FILE:pihole-FTL>.tmp $<TARGET_FILE:pihole-FTL>
        )

######### Installation target ############
# Install the binary ...
install(TARGETS pihole-FTL
        RUNTIME DESTINATION bin
        PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
# ... and verify the binary integrity
if(NOT CMAKE_CROSSCOMPILING)
    install(CODE [[execute_process(COMMAND $ENV{DESTDIR}${CMAKE_INSTALL_PREFIX}/bin/pihole-FTL verify)]])
endif()
