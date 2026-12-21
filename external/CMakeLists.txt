# ---------------------------------------------------------------------------
# Dependency resolution for tailpeer (see misc/PACKAGING_GUIDELINES.md).
#
# dojio and kiwaii are *external* dependencies (Step#1/Step#3 of the
# guidelines): their own repositories ship a Nix recipe that builds and installs
# them, and tailpeer only links against the installed library. They are located
# here through pkg-config first, then a CMake package config, then a plain
# header/library lookup: tailpeer never builds nor fetches them.
#
# doctest (unit tests) and nanobench (benchmarks) are *embedded* dependencies
# (Step#2): they are test/benchmark only, so they stay fetched with
# FetchContent. The Nix build hands their nixpkgs source trees through
# FETCHCONTENT_SOURCE_DIR_<NAME> so the sandboxed configure step stays offline.
# ---------------------------------------------------------------------------

find_package(Threads REQUIRED)
find_package(PkgConfig REQUIRED)

# Resolve an external dependency into the imported-style target
# tailpeer_ext::<name>, carrying the include directories and the libraries the
# dependency needs. Resolution order: pkg-config, then a CMake package config,
# then a plain header/library lookup.
function(tailpeer_find_external name)
  cmake_parse_arguments(
    _dep
    "HEADER_ONLY"
    "PKG_CONFIG;CMAKE_PACKAGE;HEADER"
    "CMAKE_TARGETS;LIBRARIES"
    ${ARGN}
  )

  add_library(tailpeer_ext_${name} INTERFACE)
  add_library(tailpeer_ext::${name} ALIAS tailpeer_ext_${name})

  # 1. pkg-config
  if(_dep_PKG_CONFIG)
    pkg_check_modules(TAILPEER_PC_${name} QUIET IMPORTED_TARGET GLOBAL ${_dep_PKG_CONFIG})
    if(TAILPEER_PC_${name}_FOUND)
      target_link_libraries(tailpeer_ext_${name} INTERFACE PkgConfig::TAILPEER_PC_${name})
      return()
    endif()
  endif()

  # 2. CMake package config
  if(_dep_CMAKE_PACKAGE)
    find_package(${_dep_CMAKE_PACKAGE} QUIET)
    set(_targets_found ON)
    foreach(_target IN LISTS _dep_CMAKE_TARGETS)
      if(NOT TARGET ${_target})
        set(_targets_found OFF)
      endif()
    endforeach()
    if(_dep_CMAKE_TARGETS AND _targets_found)
      target_link_libraries(tailpeer_ext_${name} INTERFACE ${_dep_CMAKE_TARGETS})
      return()
    endif()
  endif()

  # 3. headers and libraries
  find_path(TAILPEER_${name}_INCLUDE_DIR ${_dep_HEADER})
  if(NOT TAILPEER_${name}_INCLUDE_DIR)
    message(
      FATAL_ERROR
      "tailpeer: cannot locate the ${name} dependency (missing header ${_dep_HEADER})"
    )
  endif()
  target_include_directories(tailpeer_ext_${name} INTERFACE ${TAILPEER_${name}_INCLUDE_DIR})

  if(NOT _dep_HEADER_ONLY)
    foreach(_lib IN LISTS _dep_LIBRARIES)
      find_library(TAILPEER_${name}_${_lib}_LIBRARY ${_lib})
      if(NOT TAILPEER_${name}_${_lib}_LIBRARY)
        message(
          FATAL_ERROR
          "tailpeer: cannot locate the ${name} dependency (missing library ${_lib})"
        )
      endif()
      target_link_libraries(tailpeer_ext_${name} INTERFACE ${TAILPEER_${name}_${_lib}_LIBRARY})
    endforeach()
  endif()
endfunction()

# External dependencies, all built by their own repository's Nix recipe.
tailpeer_find_external(
  dojio
  PKG_CONFIG dojio
  CMAKE_PACKAGE dojio
  CMAKE_TARGETS dojio::dojio
  HEADER dojio/dojio.hpp
  LIBRARIES dojio
)
tailpeer_find_external(
  kiwaii
  PKG_CONFIG kiwaii
  CMAKE_PACKAGE kiwaii
  CMAKE_TARGETS kiwaii::kiwaii
  HEADER kiwaii/kiwaii.hpp
  LIBRARIES kiwaii
)
tailpeer_find_external(
  fmt
  PKG_CONFIG fmt
  CMAKE_PACKAGE fmt
  CMAKE_TARGETS fmt::fmt
  HEADER fmt/format.h
  LIBRARIES fmt
)
tailpeer_find_external(
  tl_expected
  HEADER_ONLY
  CMAKE_PACKAGE tl-expected
  CMAKE_TARGETS tl::expected
  HEADER tl/expected.hpp
)

# simdjson is a private dependency of kiwaii (JSON-RPC support), needed when
# linking the static libkiwaii.a.
tailpeer_find_external(
  simdjson
  PKG_CONFIG simdjson
  CMAKE_PACKAGE simdjson
  CMAKE_TARGETS simdjson::simdjson
  HEADER simdjson.h
  LIBRARIES simdjson
)

# Crypto / TLS. libsodium supplies X25519, NaCl crypto_box (XSalsa20-Poly1305)
# and ChaCha20-Poly1305. OpenSSL supplies BLAKE2s, HMAC, TLS and kiwaii's HTTPS
# client; zlib is needed by kiwaii's content codings. All are external
# dependencies resolved through pkg-config/CMake.
tailpeer_find_external(
  sodium
  PKG_CONFIG libsodium
  HEADER sodium.h
  LIBRARIES sodium
)
tailpeer_find_external(
  openssl
  PKG_CONFIG openssl
  CMAKE_PACKAGE OpenSSL
  CMAKE_TARGETS OpenSSL::SSL OpenSSL::Crypto
  HEADER openssl/ssl.h
  LIBRARIES ssl crypto
)
tailpeer_find_external(
  zlib
  PKG_CONFIG zlib
  CMAKE_PACKAGE ZLIB
  CMAKE_TARGETS ZLIB::ZLIB
  HEADER zlib.h
  LIBRARIES z
)

add_library(tailpeer_crypto INTERFACE)
target_link_libraries(tailpeer_crypto INTERFACE tailpeer_ext::sodium tailpeer_ext::openssl)

# kiwaii is a static library: its implementation-only dependencies (fmt, zlib,
# OpenSSL) are not part of its plain pkg-config `Libs` line, so link them
# explicitly here as well.
add_library(tailpeer_kiwaii INTERFACE)
target_link_libraries(
  tailpeer_kiwaii
  INTERFACE
    tailpeer_ext::kiwaii
    tailpeer_ext::dojio
    tailpeer_ext::fmt
    tailpeer_ext::zlib
    tailpeer_ext::openssl
    tailpeer_ext::simdjson
    Threads::Threads
)

# ---------------------------------------------------------------------------
# Embedded dependencies: doctest (tests) and nanobench (benchmarks).
# ---------------------------------------------------------------------------
include(FetchContent)

foreach(_dep DOCTEST NANOBENCH)
  if(NOT DEFINED FETCHCONTENT_SOURCE_DIR_${_dep} AND DEFINED ENV{FETCHCONTENT_SOURCE_DIR_${_dep}})
    set(FETCHCONTENT_SOURCE_DIR_${_dep}
        "$ENV{FETCHCONTENT_SOURCE_DIR_${_dep}}"
        CACHE PATH "${_dep} source tree")
  endif()
endforeach()

set(DOCTEST_NO_INSTALL ON CACHE BOOL "do not install doctest with tailpeer" FORCE)
FetchContent_Declare(
  doctest
  GIT_REPOSITORY https://github.com/doctest/doctest.git
  GIT_TAG v2.4.12
  GIT_SHALLOW TRUE
)

FetchContent_Declare(
  nanobench
  GIT_REPOSITORY https://github.com/martinus/nanobench.git
  GIT_TAG v4.3.11
  GIT_SHALLOW TRUE
)

FetchContent_MakeAvailable(doctest nanobench)
