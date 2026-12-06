cmake_minimum_required(VERSION 3.16)
project(kor_score LANGUAGES C)

option(KOR_WERROR "Treat compiler warnings as errors" OFF)
option(KOR_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(KOR_FUZZ "Build the libFuzzer harnesses (Clang only)" OFF)
option(KOR_BUILD_TESTS "Build the unit tests" ON)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  add_compile_options(-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wformat=2)
  # Python parity needs every multiply and add rounded separately.
  add_compile_options(-ffp-contract=off)
  if(KOR_WERROR)
    add_compile_options(-Werror)
  endif()
elseif(MSVC)
  add_compile_options(/W4 /fp:precise)
  if(KOR_WERROR)
    add_compile_options(/WX)
  endif()
endif()

if(KOR_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

if(KOR_FUZZ)
  if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "KOR_FUZZ needs Clang with libFuzzer")
  endif()
  add_compile_options(-fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

add_library(kor_score src/artifact.c src/json.c src/policy.c src/score.c src/sha256.c)
target_include_directories(kor_score PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
                                            $<INSTALL_INTERFACE:include>
                                     PRIVATE src)
if(NOT WIN32)
  target_link_libraries(kor_score PUBLIC m)
endif()

add_executable(kor-score src/cli.c)
target_include_directories(kor-score PRIVATE src)
target_link_libraries(kor-score PRIVATE kor_score)

include(GNUInstallDirs)
install(TARGETS kor_score kor-score
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES include/kor/score.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/kor)

set(KOR_MODEL ${CMAKE_CURRENT_SOURCE_DIR}/../models/demo_model.json)
set(KOR_POLICY ${CMAKE_CURRENT_SOURCE_DIR}/../models/reliability_policy.json)
set(KOR_GOLDEN ${CMAKE_CURRENT_SOURCE_DIR}/tests/golden_vectors.json)

if(KOR_BUILD_TESTS)
  enable_testing()
  add_executable(kor_tests tests/test_kor.c)
  target_include_directories(kor_tests PRIVATE src)
  target_link_libraries(kor_tests PRIVATE kor_score)
  # The policy path is also the default when kor_tests is run with only MODEL.json and GOLDEN.json.
  target_compile_definitions(kor_tests PRIVATE KOR_TEST_POLICY="${KOR_POLICY}")
  add_test(NAME unit COMMAND kor_tests ${KOR_MODEL} ${KOR_GOLDEN} ${KOR_POLICY})
  # The exit code (which a sanitizer report changes) and the output are checked separately,
  # because PASS_REGULAR_EXPRESSION makes ctest ignore the exit code.
  add_test(NAME cli_verify COMMAND kor-score --verify ${KOR_MODEL})
  add_test(NAME cli_verify_output COMMAND kor-score --verify ${KOR_MODEL})
  set_tests_properties(cli_verify_output PROPERTIES PASS_REGULAR_EXPRESSION "\"status\":\"valid\"")
  add_test(NAME cli_verify_policy COMMAND kor-score --verify --policy ${KOR_POLICY} ${KOR_MODEL})
  add_test(NAME cli_verify_policy_output COMMAND kor-score --verify --policy ${KOR_POLICY} ${KOR_MODEL})
  set_tests_properties(cli_verify_policy_output PROPERTIES PASS_REGULAR_EXPRESSION "\"policy_version\":\"")

  # The shared-model thread test needs POSIX threads.
  find_package(Threads)
  if(CMAKE_USE_PTHREADS_INIT)
    add_executable(kor_thread_tests tests/test_threads.c)
    target_link_libraries(kor_thread_tests PRIVATE kor_score Threads::Threads)
    add_test(NAME threads COMMAND kor_thread_tests ${KOR_MODEL} ${KOR_POLICY})
  endif()
endif()

if(KOR_FUZZ)
  foreach(harness fuzz_json fuzz_model fuzz_features fuzz_policy)
    add_executable(${harness} fuzz/${harness}.c)
    target_include_directories(${harness} PRIVATE src)
    target_link_libraries(${harness} PRIVATE kor_score)
    target_link_options(${harness} PRIVATE -fsanitize=fuzzer)
  endforeach()
  target_compile_definitions(fuzz_features PRIVATE KOR_FUZZ_MODEL="${KOR_MODEL}")
  target_compile_definitions(fuzz_policy PRIVATE KOR_FUZZ_MODEL="${KOR_MODEL}")
endif()
