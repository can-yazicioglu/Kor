cmake_minimum_required(VERSION 3.16)

# The version is kept in the public header, so C code, the shared library name and the package
# files cannot disagree. A change to the header runs CMake again, so a build picks up a new version.
file(STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/include/kor/score.h KOR_VERSION_LINES
     REGEX "^#define KOR_VERSION_(MAJOR|MINOR|PATCH) [0-9]+$")
foreach(part MAJOR MINOR PATCH)
  if(NOT KOR_VERSION_LINES MATCHES "KOR_VERSION_${part} ([0-9]+)")
    message(FATAL_ERROR "include/kor/score.h does not define KOR_VERSION_${part}")
  endif()
  set(KOR_VERSION_${part} ${CMAKE_MATCH_1})
endforeach()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/include/kor/score.h)

project(kor_score VERSION ${KOR_VERSION_MAJOR}.${KOR_VERSION_MINOR}.${KOR_VERSION_PATCH} LANGUAGES C)

option(BUILD_SHARED_LIBS "Build libkor_score as a shared library instead of a static one" OFF)
option(KOR_WERROR "Treat compiler warnings as errors" OFF)
option(KOR_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(KOR_FUZZ "Build the libFuzzer harnesses (Clang only)" OFF)
# Tests and install rules are on by default when native/ is the top-level project, and off when
# another project adds it with add_subdirectory().
if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
  set(KOR_TOP_LEVEL ON)
else()
  set(KOR_TOP_LEVEL OFF)
endif()
option(KOR_BUILD_TESTS "Build the unit, command line, example and thread tests" ${KOR_TOP_LEVEL})
option(KOR_INSTALL "Add install rules for the library, header, kor-score and package files" ${KOR_TOP_LEVEL})

if(BUILD_SHARED_LIBS AND WIN32)
  message(FATAL_ERROR "A shared libkor_score is not supported on Windows yet. Build the static library.")
endif()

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

include(GNUInstallDirs)

# One set of objects makes two libraries. kor_score is the installed library, static or shared,
# and exports only the functions that include/kor/score.h marks with KOR_API. kor_score_internal
# is a static library for kor-score, the unit tests and the fuzz harnesses, which also call the
# JSON and SHA-256 helpers in src/.
add_library(kor_score_objects OBJECT src/artifact.c src/json.c src/policy.c src/score.c src/sha256.c)
target_include_directories(kor_score_objects PRIVATE include src)
set_target_properties(kor_score_objects PROPERTIES C_VISIBILITY_PRESET hidden)
if(BUILD_SHARED_LIBS)
  set_target_properties(kor_score_objects PROPERTIES POSITION_INDEPENDENT_CODE ON)
endif()

add_library(kor_score $<TARGET_OBJECTS:kor_score_objects>)
add_library(kor::kor_score ALIAS kor_score)
target_include_directories(kor_score PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
                                            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
# While the major version is 0, a minor version may change the binary interface, so it is part
# of the shared library's name: libkor_score.so.0.1.
set_target_properties(kor_score PROPERTIES VERSION ${PROJECT_VERSION}
                                           SOVERSION ${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR})

add_library(kor_score_internal STATIC $<TARGET_OBJECTS:kor_score_objects>)
target_include_directories(kor_score_internal PUBLIC include)

if(NOT WIN32)
  # A static kor_score still passes libm on to the programs that link it.
  target_link_libraries(kor_score PRIVATE m)
  target_link_libraries(kor_score_internal PUBLIC m)
endif()

add_executable(kor-score src/cli.c)
target_include_directories(kor-score PRIVATE src)
target_link_libraries(kor-score PRIVATE kor_score_internal)

if(KOR_INSTALL)
  install(TARGETS kor_score EXPORT kor_scoreTargets
          ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
          LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
          RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  install(TARGETS kor-score RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  install(FILES include/kor/score.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/kor)

  # CMake package: find_package(kor_score) gives the imported target kor::kor_score. It finds the
  # library relative to its own location.
  set(KOR_CMAKE_DIR ${CMAKE_INSTALL_LIBDIR}/cmake/kor_score)
  include(CMakePackageConfigHelpers)
  configure_package_config_file(cmake/kor_scoreConfig.cmake.in ${CMAKE_CURRENT_BINARY_DIR}/kor_scoreConfig.cmake
                                INSTALL_DESTINATION ${KOR_CMAKE_DIR})
  write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/kor_scoreConfigVersion.cmake
                                   COMPATIBILITY SameMinorVersion)
  install(EXPORT kor_scoreTargets NAMESPACE kor:: DESTINATION ${KOR_CMAKE_DIR})
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/kor_scoreConfig.cmake ${CMAKE_CURRENT_BINARY_DIR}/kor_scoreConfigVersion.cmake
          DESTINATION ${KOR_CMAKE_DIR})

  # pkg-config file. Its prefix is filled in when it is installed, so it names the prefix that
  # cmake --install --prefix chose, and DESTDIR leaves the configured prefix in it. Plain paths
  # let pkg-config leave out system folders such as /usr/include.
  set(KOR_PC_PREFIX "@KOR_INSTALL_PREFIX@")
  foreach(dir LIBDIR INCLUDEDIR)
    if(IS_ABSOLUTE "${CMAKE_INSTALL_${dir}}")
      set(KOR_PC_${dir} "${CMAKE_INSTALL_${dir}}")
    else()
      set(KOR_PC_${dir} "\${prefix}/${CMAKE_INSTALL_${dir}}")
    endif()
  endforeach()
  configure_file(cmake/kor_score.pc.in ${CMAKE_CURRENT_BINARY_DIR}/kor_score.pc.in @ONLY)
  install(CODE "set(KOR_INSTALL_PREFIX \"\${CMAKE_INSTALL_PREFIX}\")
configure_file(\"${CMAKE_CURRENT_BINARY_DIR}/kor_score.pc.in\" \"${CMAKE_CURRENT_BINARY_DIR}/kor_score.pc\" @ONLY)")
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/kor_score.pc DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
endif()

set(KOR_MODEL ${CMAKE_CURRENT_SOURCE_DIR}/../models/demo_model.json)
set(KOR_POLICY ${CMAKE_CURRENT_SOURCE_DIR}/../models/reliability_policy.json)
set(KOR_GOLDEN ${CMAKE_CURRENT_SOURCE_DIR}/tests/golden_vectors.json)

if(KOR_BUILD_TESTS)
  enable_testing()
  add_executable(kor_tests tests/test_kor.c)
  target_include_directories(kor_tests PRIVATE src)
  target_link_libraries(kor_tests PRIVATE kor_score_internal)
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

  # The C API example of README.md, built from the public header and kor_score alone.
  add_executable(kor_example tests/example.c)
  target_link_libraries(kor_example PRIVATE kor_score)
  string(CONCAT KOR_EXAMPLE_LINE
         "{\"attempts_2m\": 12, \"attempts_1h\": 40, \"distinct_accounts_2m\": 9, \"failed_ratio_24h\": 1, "
         "\"hour_deviation\": 11.5, \"typical_weekday\": 0, \"geo_velocity_kmh\": 4800.5, "
         "\"network_familiarity\": \"unfamiliar\", \"asn_category\": \"vpn\", \"device_managed\": 0, \"device_new\": 1}")
  add_test(NAME example COMMAND kor_example ${KOR_MODEL} ${KOR_POLICY} "${KOR_EXAMPLE_LINE}")
  add_test(NAME example_output COMMAND kor_example ${KOR_MODEL} ${KOR_POLICY} "${KOR_EXAMPLE_LINE}")
  set_tests_properties(example_output PROPERTIES PASS_REGULAR_EXPRESSION
                       "^risk 54: Login attempts in 2 minutes: positive model contribution \\(\\+6\\.20\\)\ncalibrated 13: review\n$")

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
    target_link_libraries(${harness} PRIVATE kor_score_internal)
    target_link_options(${harness} PRIVATE -fsanitize=fuzzer)
  endforeach()
  target_compile_definitions(fuzz_features PRIVATE KOR_FUZZ_MODEL="${KOR_MODEL}")
  target_compile_definitions(fuzz_policy PRIVATE KOR_FUZZ_MODEL="${KOR_MODEL}")
endif()
