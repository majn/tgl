cmake_minimum_required(VERSION 3.20)
project(tgl VERSION 2.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

option(TGL_BUILD_TESTS "Build crypto tests" ON)

set(TGL_CRYPTO "AUTO" CACHE STRING "Crypto backend: AUTO, OPENSSL, CNG, GCRYPT, COMMONCRYPTO")
set_property(CACHE TGL_CRYPTO PROPERTY STRINGS AUTO OPENSSL CNG GCRYPT COMMONCRYPTO)

set(TOMMATH_DIR "" CACHE PATH "libtommath prefix containing tommath.h and lib/")

include(CheckIncludeFile)
check_include_file(execinfo.h HAVE_EXECINFO_H)

find_package(ZLIB REQUIRED)
set(HAVE_LIBZ ${ZLIB_FOUND})

set(TGL_RUNTIME_DIRS "${CMAKE_BINARY_DIR}")
if(WIN32)
  get_filename_component(_zlib_lib_dir "${ZLIB_LIBRARY}" DIRECTORY)
  find_file(TGL_ZLIB_DLL NAMES zlib1.dll zlib.dll
    HINTS "${_zlib_lib_dir}/../bin" "${_zlib_lib_dir}")
  if(TGL_ZLIB_DLL)
    get_filename_component(_zlib_dll_name "${TGL_ZLIB_DLL}" NAME)
    configure_file("${TGL_ZLIB_DLL}" "${CMAKE_BINARY_DIR}/${_zlib_dll_name}" COPYONLY)
  endif()
endif()

function(tgl_configure_target target)
  target_include_directories(${target} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_BINARY_DIR}")
  target_compile_definitions(${target} PRIVATE HAVE_CONFIG_H)
  if(MSVC)
    target_compile_options(${target} PRIVATE
      /utf-8 /W3 /UNDEBUG)
  else()
    target_compile_options(${target} PRIVATE
      -Wall -Wextra -Wno-deprecated-declarations -Wno-unused-parameter
      -fno-strict-aliasing -fno-omit-frame-pointer -fPIC -UNDEBUG)
  endif()
endfunction()

function(tgl_configure_crypto target visibility)
  if(TGL_CRYPTO_INCLUDE_DIRS)
    target_include_directories(${target} PRIVATE ${TGL_CRYPTO_INCLUDE_DIRS})
  endif()
  target_compile_definitions(${target} ${visibility} ${TGL_CRYPTO_DEFS})
endfunction()

function(tgl_find_tommath)
  set(_tommath_hints)
  set(_tommath_lib_hints)
  if(TOMMATH_DIR)
    list(APPEND _tommath_hints "${TOMMATH_DIR}/include")
    list(APPEND _tommath_lib_hints "${TOMMATH_DIR}/lib")
  endif()
  find_path(TOMMATH_INCLUDE_DIR tommath.h HINTS ${_tommath_hints})
  find_library(TOMMATH_LIB NAMES tommath HINTS ${_tommath_lib_hints})
endfunction()

# Crypto backend selection.
set(TGL_CRYPTO_FILES)
set(TGL_CRYPTO_LIBS)
set(TGL_CRYPTO_DEFS)
set(TGL_CRYPTO_INCLUDE_DIRS)
set(TGL_CRYPTO_RAND_ERR_FILES)
set(TGL_OPENSSL_APPLINK)

if(TGL_CRYPTO STREQUAL "AUTO")
  if(APPLE)
    set(_backend COMMONCRYPTO)
  elseif(MSVC)
    tgl_find_tommath()
    if(TOMMATH_INCLUDE_DIR AND TOMMATH_LIB)
      set(_backend CNG)
    else()
      set(_backend OPENSSL)
    endif()
  else()
    find_package(OpenSSL QUIET COMPONENTS Crypto)
    if(OpenSSL_FOUND)
      set(_backend OPENSSL)
    else()
      set(_backend GCRYPT)
    endif()
  endif()
else()
  set(_backend "${TGL_CRYPTO}")
endif()
message(STATUS "tgl crypto backend: ${_backend}")

if(_backend STREQUAL "OPENSSL")
  find_package(OpenSSL REQUIRED COMPONENTS Crypto)
  set(TGL_CRYPTO_DEFS TGL_USE_OPENSSL)
  set(TGL_CRYPTO_LIBS OpenSSL::Crypto)
  set(TGL_CRYPTO_FILES
    crypto/aes_openssl.c crypto/bn_openssl.c crypto/md5_openssl.c
    crypto/sha_openssl.c crypto/kdf_openssl.c crypto/rsa_pem_openssl.c)
  set(TGL_CRYPTO_RAND_ERR_FILES crypto/rand_openssl.c crypto/err_openssl.c)
  set(TGL_CRYPTO_INCLUDE_DIRS "${OPENSSL_INCLUDE_DIR}")
  if(WIN32)
    set(TGL_OPENSSL_APPLINK "${OPENSSL_INCLUDE_DIR}/openssl/applink.c")
    if(NOT EXISTS "${TGL_OPENSSL_APPLINK}")
      message(FATAL_ERROR "OpenSSL applink.c not found at ${TGL_OPENSSL_APPLINK}")
    endif()
    get_filename_component(_openssl_lib_dir "${OPENSSL_CRYPTO_LIBRARY}" DIRECTORY)
    list(APPEND TGL_RUNTIME_DIRS "${_openssl_lib_dir}" "${_openssl_lib_dir}/../bin")
  endif()
elseif(_backend STREQUAL "CNG")
  tgl_find_tommath()
  if(NOT TOMMATH_INCLUDE_DIR OR NOT TOMMATH_LIB)
    message(FATAL_ERROR "libtommath not found; set TOMMATH_DIR or use vcpkg")
  endif()
  set(TGL_CRYPTO_DEFS TGL_USE_CNG)
  set(TGL_CRYPTO_LIBS
    bcrypt ncrypt crypt32 ws2_32
    "${TOMMATH_LIB}")
  set(TGL_CRYPTO_FILES
    crypto/aes_cng.c crypto/bn_cng.c crypto/md5_cng.c crypto/sha_cng.c
    crypto/kdf_cng.c crypto/rsa_pem_cng.c)
  set(TGL_CRYPTO_RAND_ERR_FILES crypto/rand_cng.c crypto/err_cng.c)
  set(TGL_CRYPTO_INCLUDE_DIRS "${TOMMATH_INCLUDE_DIR}")
elseif(_backend STREQUAL "GCRYPT")
  find_path(GCRYPT_INCLUDE_DIR gcrypt.h REQUIRED)
  find_library(GCRYPT_LIBRARY gcrypt REQUIRED)
  set(TGL_CRYPTO_DEFS TGL_AVOID_OPENSSL)
  set(TGL_CRYPTO_LIBS "${GCRYPT_LIBRARY}")
  set(TGL_CRYPTO_INCLUDE_DIRS "${GCRYPT_INCLUDE_DIR}")
  set(TGL_CRYPTO_FILES
    crypto/aes_altern.c crypto/bn_altern.c crypto/md5_altern.c
    crypto/sha_altern.c crypto/kdf_altern.c crypto/rsa_pem_altern.c)
  set(TGL_CRYPTO_RAND_ERR_FILES crypto/rand_altern.c crypto/err_altern.c)
elseif(_backend STREQUAL "COMMONCRYPTO")
  set(TGL_CRYPTO_DEFS TGL_USE_COMMONCRYPTO)
  set(TGL_CRYPTO_FILES
    crypto/aes_commoncrypto.c crypto/bn_commoncrypto.c crypto/md5_commoncrypto.c
    crypto/sha_commoncrypto.c crypto/kdf_commoncrypto.c crypto/rsa_pem_commoncrypto.c)
  set(TGL_CRYPTO_RAND_ERR_FILES crypto/rand_commoncrypto.c crypto/err_commoncrypto.c)
else()
  message(FATAL_ERROR "Unknown TGL_CRYPTO value: ${_backend}")
endif()

configure_file(config.h.cmake "${CMAKE_BINARY_DIR}/config.h" @ONLY)

add_library(tgl_tools_support OBJECT tools.c)
tgl_configure_target(tgl_tools_support)
target_link_libraries(tgl_tools_support PRIVATE ZLIB::ZLIB)

add_library(tgl_crypto_support OBJECT ${TGL_CRYPTO_RAND_ERR_FILES})
tgl_configure_target(tgl_crypto_support)
tgl_configure_crypto(tgl_crypto_support PRIVATE)

# Schema tools.
add_executable(tl-parser
  tl-parser/tl-parser.c
  tl-parser/tlc.c
  $<TARGET_OBJECTS:tgl_tools_support>
  $<TARGET_OBJECTS:tgl_crypto_support>
 )
target_include_directories(tl-parser PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/tl-parser")
tgl_configure_target(tl-parser)
tgl_configure_crypto(tl-parser PRIVATE)
target_link_libraries(tl-parser PRIVATE ${TGL_CRYPTO_LIBS} ZLIB::ZLIB)

add_executable(generate generate.c $<TARGET_OBJECTS:tgl_tools_support> $<TARGET_OBJECTS:tgl_crypto_support>)
tgl_configure_target(generate)
tgl_configure_crypto(generate PRIVATE)
target_link_libraries(generate PRIVATE ${TGL_CRYPTO_LIBS} ZLIB::ZLIB)

# Generate schema and auto sources in the build tree.
set(AUTO_DIR "${CMAKE_BINARY_DIR}/auto")
file(MAKE_DIRECTORY "${AUTO_DIR}")

set(SCHEME_TL "${AUTO_DIR}/scheme.tl")
add_custom_command(
  OUTPUT "${SCHEME_TL}"
  COMMAND "${CMAKE_COMMAND}"
      -DSRC_DIR=${CMAKE_CURRENT_SOURCE_DIR}
      -DOUT=${SCHEME_TL}
      -DFILES=scheme.tl|encrypted_scheme.tl|binlog.tl|mtproto.tl|append.tl
      -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/concat.cmake"
  DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/scheme.tl"
    "${CMAKE_CURRENT_SOURCE_DIR}/encrypted_scheme.tl"
    "${CMAKE_CURRENT_SOURCE_DIR}/binlog.tl"
    "${CMAKE_CURRENT_SOURCE_DIR}/mtproto.tl"
    "${CMAKE_CURRENT_SOURCE_DIR}/append.tl"
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/concat.cmake"
  COMMENT "Concatenating TL schema"
  VERBATIM)

set(SCHEME_TLO "${AUTO_DIR}/scheme.tlo")
add_custom_command(
  OUTPUT "${SCHEME_TLO}"
  COMMAND "$<TARGET_FILE:tl-parser>" -e "${SCHEME_TLO}" "${SCHEME_TL}"
  DEPENDS tl-parser "${SCHEME_TL}"
  COMMENT "Compiling TL schema"
  VERBATIM)

set(SCHEME2_TL "${AUTO_DIR}/scheme2.tl")
add_custom_command(
  OUTPUT "${SCHEME2_TL}"
  COMMAND "${CMAKE_COMMAND}"
      -DTOOL=$<TARGET_FILE:tl-parser>
      -DINPUT=${SCHEME_TL} -DOUTPUT=${SCHEME2_TL}
      -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/run_tool.cmake"
  DEPENDS tl-parser "${SCHEME_TL}" "${CMAKE_CURRENT_SOURCE_DIR}/cmake/run_tool.cmake"
  COMMENT "Generating scheme2.tl"
  VERBATIM)

set(CONSTANTS_H "${AUTO_DIR}/constants.h")
add_custom_command(
  OUTPUT "${CONSTANTS_H}"
  COMMAND "${CMAKE_COMMAND}"
      -DIN=${SCHEME2_TL} -DOUT=${CONSTANTS_H}
      -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/gen_constants.cmake"
  DEPENDS "${SCHEME2_TL}" "${CMAKE_CURRENT_SOURCE_DIR}/cmake/gen_constants.cmake"
  COMMENT "Generating constants.h"
  VERBATIM)

set(TGL_AUTO_GENS
  skip-header fetch-header store-header autocomplete-header types-header
  fetch-ds-header free-ds-header store-ds-header print-ds-header
  skip types fetch-ds free-ds store-ds)
set(AUTO_HEADERS)
set(AUTO_SOURCES)
foreach(_gen IN LISTS TGL_AUTO_GENS)
  if(_gen MATCHES "-header$")
    string(REPLACE "-header" "" _base "${_gen}")
    list(APPEND AUTO_HEADERS "${AUTO_DIR}/auto-${_base}.h")
  else()
    list(APPEND AUTO_SOURCES "${AUTO_DIR}/auto-${_gen}.c")
  endif()
endforeach()
string(REPLACE ";" "|" TGL_AUTO_GENS_ARG "${TGL_AUTO_GENS}")
add_custom_command(
  OUTPUT ${AUTO_HEADERS} ${AUTO_SOURCES}
  COMMAND "${CMAKE_COMMAND}"
      -DTOOL=$<TARGET_FILE:generate> -DTLO=${SCHEME_TLO} -DOUT_DIR=${AUTO_DIR}
      -DGENS=${TGL_AUTO_GENS_ARG}
      -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/gen_auto.cmake"
  DEPENDS generate "${SCHEME_TLO}" "${CMAKE_CURRENT_SOURCE_DIR}/cmake/gen_auto.cmake"
  COMMENT "Generating auto schema sources"
  VERBATIM)
add_custom_target(tgl_generated DEPENDS
  ${AUTO_HEADERS} ${AUTO_SOURCES} "${CONSTANTS_H}")

set(TGL_CORE_SOURCES
  mtproto-common.c mtproto-client.c mtproto-key.c queries.c structures.c
  binlog.c tgl.c updates.c tg-mime-types.c mtproto-utils.c srp.c transport.c
  ${TGL_CRYPTO_FILES}
  ${AUTO_SOURCES})

add_library(tgl STATIC ${TGL_CORE_SOURCES} $<TARGET_OBJECTS:tgl_tools_support> $<TARGET_OBJECTS:tgl_crypto_support>)
add_dependencies(tgl tgl_generated)
tgl_configure_target(tgl)
tgl_configure_crypto(tgl PUBLIC)
target_link_libraries(tgl PUBLIC ${TGL_CRYPTO_LIBS} ZLIB::ZLIB)

if(TGL_BUILD_TESTS)
  enable_testing()
  add_executable(crypto-test tests/crypto_test.c ${TGL_OPENSSL_APPLINK})
  tgl_configure_target(crypto-test)
  tgl_configure_crypto(crypto-test PRIVATE)
  target_link_libraries(crypto-test PRIVATE tgl)
  add_test(NAME crypto-test COMMAND crypto-test)
  if(WIN32)
    set(_test_path ${TGL_RUNTIME_DIRS} "$ENV{PATH}")
    string(REPLACE ";" "\\;" _test_path_str "${_test_path}")
    set_tests_properties(crypto-test PROPERTIES
      ENVIRONMENT "PATH=${_test_path_str}")
  endif()
  add_custom_target(check
    COMMAND "${CMAKE_CTEST_COMMAND}" --output-on-failure
    DEPENDS crypto-test
    WORKING_DIRECTORY "${CMAKE_BINARY_DIR}")
endif()
