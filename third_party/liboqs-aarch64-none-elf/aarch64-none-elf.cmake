# aarch64-none-elf.cmake - CMake toolchain file for the freestanding AArch64
# (Microkit protection-domain) build of liboqs.
#
# The Ocasion Microkit port cross-compiles with an aarch64 GCC (the buildroot
# 13.3.0 compiler in this workspace, used as a bare-metal code generator):
# the PD link is -nostdlib + SDK microkit.ld + the single-file shim libc
# (port/microkit/mk_libc.c), so nothing from any hosted libc is ever linked.
# liboqs is built with the same contract: freestanding code generation, no
# OpenSSL, no pthreads, static archive output.
#
# Set CROSS_BIN (the toolchain bin/ directory) via the shell before
# configuring, or edit it here:
#   cmake -DCMAKE_TOOLCHAIN_FILE=this/file -DCROSS_BIN=/path/to/bin ...
set(CROSS_BIN "" CACHE PATH "bin/ dir of the aarch64 cross GCC")
if(NOT CROSS_BIN)
    message(FATAL_ERROR "Set -DCROSS_BIN=/path/to/cross/bin (dir containing aarch64-*-gcc)")
endif()
find_program(OC_C_COMPILER aarch64-none-elf-gcc aarch64-linux-gcc
             PATHS ${CROSS_BIN} NO_DEFAULT_PATH)
if(NOT OC_C_COMPILER)
    message(FATAL_ERROR "no aarch64 gcc found in ${CROSS_BIN}")
endif()

set(CMAKE_SYSTEM_NAME Generic)
set(CMAKE_SYSTEM_PROCESSOR aarch64)
set(CMAKE_C_COMPILER   ${OC_C_COMPILER})
set(CMAKE_ASM_COMPILER ${OC_C_COMPILER})
string(REGEX REPLACE "gcc(-real)?$" "ar"      OC_AR ${OC_C_COMPILER})
string(REGEX REPLACE "gcc(-real)?$" "ranlib"  OC_RANLIB ${OC_C_COMPILER})
string(REGEX REPLACE "gcc(-real)?$" "strip"   OC_STRIP ${OC_C_COMPILER})
find_program(OC_AR     aarch64-none-elf-ar aarch64-linux-ar     PATHS ${CROSS_BIN} NO_DEFAULT_PATH)
find_program(OC_RANLIB aarch64-none-elf-ranlib aarch64-linux-ranlib PATHS ${CROSS_BIN} NO_DEFAULT_PATH)
find_program(OC_STRIP  aarch64-none-elf-strip aarch64-linux-strip  PATHS ${CROSS_BIN} NO_DEFAULT_PATH)
set(CMAKE_AR     ${OC_AR})
set(CMAKE_RANLIB ${OC_RANLIB})
set(CMAKE_STRIP  ${OC_STRIP})

# All configure checks are compile-only (there is no hosted libc to link).
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

# Same flag family as the Ocasion PD build (port/microkit/Makefile):
# freestanding, no compiler-generated libc calls, no stack protector,
# AArch64 baseline with strict alignment. NDEBUG drops assert() so the
# archive never references __assert_fail; a __assert_fail shim is still
# provided by mk_libc.c as a belt-and-braces abort path.
set(CMAKE_C_FLAGS_INIT "-ffreestanding -fno-builtin -fno-stack-protector \
-fno-stack-clash-protection -mstrict-align -mno-outline-atomics -D__NO_CTYPE -DNDEBUG")
