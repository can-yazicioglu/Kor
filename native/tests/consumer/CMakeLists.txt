# Builds tests/example.c against the kor_score library the way another project would.
# tools/check_install.py runs it both ways:
#   cmake -S native/tests/consumer -B BUILD -DCMAKE_PREFIX_PATH=PREFIX [-DKOR_EXPECTED_VERSION=X.Y.Z]
#   cmake -S native/tests/consumer -B BUILD -DKOR_SOURCE_DIR=$PWD/native
cmake_minimum_required(VERSION 3.16)
project(kor_consumer LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
# As in a project with tests of its own, so that ctest would list any test that native/ adds.
enable_testing()

if(KOR_SOURCE_DIR)
  # The library's own sources, added to this build. A relative path starts from this folder.
  add_subdirectory(${KOR_SOURCE_DIR} kor_score)
else()
  # An installed copy, found under CMAKE_PREFIX_PATH.
  find_package(kor_score ${KOR_EXPECTED_VERSION} CONFIG REQUIRED)
endif()

add_executable(consumer_example ../example.c)
target_link_libraries(consumer_example PRIVATE kor::kor_score)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  # The public header must build without warnings in a strict consumer.
  target_compile_options(consumer_example PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror)
endif()
