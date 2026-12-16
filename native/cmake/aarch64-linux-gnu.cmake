# Cross build for the 64-bit ARM Linux target (AArch64) with the Debian and
# Ubuntu packages gcc-aarch64-linux-gnu, libc6-dev-arm64-cross and qemu-user.
# ctest starts each test program under QEMU user-mode emulation on the build
# host, so an x86-64 machine can run the checks that the native-arm64 CI job
# runs on ARM64 hardware. Emulation covers the compiler's AArch64 code and the
# AArch64 C library, but it is not ARM hardware.
#
#   cmake -S native -B native/build-aarch64 -DCMAKE_TOOLCHAIN_FILE=cmake/aarch64-linux-gnu.cmake
#
# The compiler is the GCC cross compiler unless -DCMAKE_C_COMPILER=clang names
# Clang, which then builds for the target below with the same C library.
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR aarch64)
if(NOT CMAKE_C_COMPILER)
  set(CMAKE_C_COMPILER aarch64-linux-gnu-gcc)
endif()
set(CMAKE_C_COMPILER_TARGET aarch64-linux-gnu)

set(KOR_AARCH64_SYSROOT /usr/aarch64-linux-gnu)
set(CMAKE_FIND_ROOT_PATH ${KOR_AARCH64_SYSROOT})
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

set(CMAKE_CROSSCOMPILING_EMULATOR qemu-aarch64 -L ${KOR_AARCH64_SYSROOT})
