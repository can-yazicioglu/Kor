# Cross build for the s390x Linux target, the big-endian 64-bit architecture of
# IBM Z, with the Debian and Ubuntu packages gcc-s390x-linux-gnu,
# libc6-dev-s390x-cross and qemu-user. ctest starts each test program under
# QEMU user-mode emulation on the build host. That covers the byte order, the
# unsigned plain char, the s390x C library and the compiler's s390x code, but
# it is not IBM Z hardware.
#
#   cmake -S native -B native/build-s390x -DCMAKE_TOOLCHAIN_FILE=cmake/s390x-linux-gnu.cmake
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR s390x)
set(CMAKE_C_COMPILER s390x-linux-gnu-gcc)

set(KOR_S390X_SYSROOT /usr/s390x-linux-gnu)
set(CMAKE_FIND_ROOT_PATH ${KOR_S390X_SYSROOT})
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

set(CMAKE_CROSSCOMPILING_EMULATOR qemu-s390x -L ${KOR_S390X_SYSROOT})
