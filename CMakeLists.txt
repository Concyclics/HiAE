cmake_minimum_required(VERSION 3.10)
project(hiae VERSION 2.0.0 LANGUAGES C)

include(CMakePackageConfigHelpers)
include(GNUInstallDirs)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

option(BUILD_TESTS "Build the test programs" ON)
option(BUILD_APPS "Build HiAE-MAC and HiAE-File-AEAD" ON)
option(HIAE_NATIVE "Compile with -march=native (the library dispatches at runtime either way)" OFF)
set(HIAE_FORCE_IMPL "" CACHE STRING
    "Force a backend at compile time: vaes, aesni, aesni-sse, ssse3, arm-sha3, arm, neon-vperm, software (empty: runtime selection)")

if(MSVC)
  add_compile_options(/W3)
else()
  add_compile_options(-Wall -Wextra)
  set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -O3")
endif()

# Library ---------------------------------------------------------------------

set(HIAE_SOURCES
    src/hiae/HiAE.c
    src/hiae/HiAE_stream.c
    src/hiae/HiAE_vaes_avx512.c
    src/hiae/HiAE_aesni.c
    src/hiae/HiAE_aesni_sse.c
    src/hiae/HiAE_ssse3.c
    src/hiae/HiAE_arm_sha3.c
    src/hiae/HiAE_arm.c
    src/hiae/HiAE_neon_vperm.c
    src/hiae/HiAE_software.c
    src/hiae/kernels_x86_vaes.c
    src/hiae/kernels_x86_aesni.c
    src/hiae/kernels_arm.c)

# Standalone assembly kernels (System V / AAPCS64 ABI: ELF and Mach-O only).
# Files for other architectures assemble to empty objects.
option(HIAE_ASM "Build the assembly kernels in src/asm" ON)
if(HIAE_ASM AND NOT MSVC AND NOT WIN32)
  enable_language(ASM)
  file(GLOB HIAE_ASM_SOURCES CONFIGURE_DEPENDS
       ${PROJECT_SOURCE_DIR}/src/asm/x86_64/*.S ${PROJECT_SOURCE_DIR}/src/asm/aarch64/*.S)
  list(SORT HIAE_ASM_SOURCES)
  list(APPEND HIAE_SOURCES ${HIAE_ASM_SOURCES})
endif()

add_library(hiae ${HIAE_SOURCES})
if(NOT HIAE_ASM)
  target_compile_definitions(hiae PRIVATE HIAE_NO_ASM)
endif()
add_library(hiae::hiae ALIAS hiae)
target_include_directories(hiae PUBLIC $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
                                       $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
set_target_properties(hiae PROPERTIES PUBLIC_HEADER include/HiAE.h
                                      VERSION ${PROJECT_VERSION} SOVERSION 2)
if(BUILD_SHARED_LIBS AND WIN32)
  set_target_properties(hiae PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON)
endif()

if(HIAE_NATIVE AND NOT MSVC)
  target_compile_options(hiae PRIVATE -march=native)
endif()
if(HIAE_FORCE_IMPL STREQUAL "software")
  target_compile_definitions(hiae PRIVATE HIAE_FORCE_SOFTWARE)
elseif(HIAE_FORCE_IMPL STREQUAL "aesni")
  target_compile_definitions(hiae PRIVATE HIAE_FORCE_AESNI)
elseif(HIAE_FORCE_IMPL STREQUAL "vaes")
  target_compile_definitions(hiae PRIVATE HIAE_FORCE_VAES_AVX512)
elseif(HIAE_FORCE_IMPL STREQUAL "arm")
  target_compile_definitions(hiae PRIVATE HIAE_FORCE_ARM)
elseif(HIAE_FORCE_IMPL STREQUAL "arm-sha3")
  target_compile_definitions(hiae PRIVATE HIAE_FORCE_ARM_SHA3)
elseif(HIAE_FORCE_IMPL STREQUAL "aesni-sse")
  target_compile_definitions(hiae PRIVATE HIAE_FORCE_AESNI_SSE)
elseif(HIAE_FORCE_IMPL STREQUAL "ssse3")
  target_compile_definitions(hiae PRIVATE HIAE_FORCE_SSSE3)
elseif(HIAE_FORCE_IMPL STREQUAL "neon-vperm")
  target_compile_definitions(hiae PRIVATE HIAE_FORCE_NEON_VPERM)
elseif(NOT HIAE_FORCE_IMPL STREQUAL "")
  message(FATAL_ERROR "Unknown HIAE_FORCE_IMPL '${HIAE_FORCE_IMPL}'")
endif()

# WebAssembly: the software backend has a vector-permute AES with SIMD128.
if(EMSCRIPTEN OR CMAKE_SYSTEM_PROCESSOR MATCHES "^wasm")
  target_compile_options(hiae PRIVATE -msimd128)
endif()

# Install and find_package(hiae) support --------------------------------------

set(TARGETS_EXPORT_NAME "${PROJECT_NAME}-targets")
set(INSTALL_CONFIG_DIR "${CMAKE_INSTALL_DATADIR}/cmake/${PROJECT_NAME}")

install(TARGETS hiae
        EXPORT "${TARGETS_EXPORT_NAME}"
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
        LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
        ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
        PUBLIC_HEADER DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
install(EXPORT "${TARGETS_EXPORT_NAME}"
        FILE "${TARGETS_EXPORT_NAME}.cmake"
        NAMESPACE "${PROJECT_NAME}::"
        DESTINATION "${INSTALL_CONFIG_DIR}")
configure_package_config_file(cmake/${PROJECT_NAME}-config.cmake.in
                              "${PROJECT_BINARY_DIR}/${PROJECT_NAME}-config.cmake"
                              INSTALL_DESTINATION "${INSTALL_CONFIG_DIR}")
write_basic_package_version_file("${PROJECT_BINARY_DIR}/${PROJECT_NAME}-config-version.cmake"
                                 VERSION ${PROJECT_VERSION} COMPATIBILITY SameMajorVersion)
install(FILES "${PROJECT_BINARY_DIR}/${PROJECT_NAME}-config.cmake"
              "${PROJECT_BINARY_DIR}/${PROJECT_NAME}-config-version.cmake"
        DESTINATION "${INSTALL_CONFIG_DIR}")
export(EXPORT "${TARGETS_EXPORT_NAME}" FILE "${PROJECT_BINARY_DIR}/${TARGETS_EXPORT_NAME}.cmake"
       NAMESPACE "${PROJECT_NAME}::")

# Tests -----------------------------------------------------------------------

if(BUILD_TESTS)
  enable_testing()
  foreach(t test_vectors test_stream)
    add_executable(${t} test/${t}.c)
    target_link_libraries(${t} PRIVATE hiae::hiae)
  endforeach()
  add_executable(func_test test/function_test.c)
  target_link_libraries(func_test PRIVATE hiae::hiae)
  add_executable(perf_test test/performance_test.c)
  target_link_libraries(perf_test PRIVATE hiae::hiae)
  add_executable(hiae_bench test/kernel_bench.c)
  target_link_libraries(hiae_bench PRIVATE hiae::hiae)

  add_test(NAME rotl40_test_vectors COMMAND test_vectors)
  add_test(NAME streaming_api COMMAND test_stream)
  add_test(NAME functional COMMAND func_test)
  add_test(NAME performance COMMAND perf_test)
  set_tests_properties(performance PROPERTIES LABELS performance)

  find_package(Python3 COMPONENTS Interpreter QUIET)
  if(Python3_Interpreter_FOUND)
    add_test(NAME python_reference_vectors
             COMMAND ${CMAKE_COMMAND}
                     -DPYTHON=${Python3_EXECUTABLE}
                     -DSRC=${PROJECT_SOURCE_DIR}
                     -DOUT=${PROJECT_BINARY_DIR}/rotl40_ref.txt
                     -P ${PROJECT_SOURCE_DIR}/cmake/check-reference.cmake)
  endif()
endif()

# Applications ----------------------------------------------------------------

if(BUILD_APPS)
  find_package(Threads)
  foreach(app HiAE-MAC HiAE-File-AEAD)
    add_executable(${app} app/${app}.c app/hiae_app.c)
    target_include_directories(${app} PRIVATE ${PROJECT_SOURCE_DIR}/app)
    target_link_libraries(${app} PRIVATE hiae::hiae)
  endforeach()
  if(Threads_FOUND AND NOT WIN32)
    target_link_libraries(HiAE-File-AEAD PRIVATE Threads::Threads)
  endif()
endif()
