include(FetchContent)

# ---------------------------------------------------------------------------
# Dojio (io_uring async engine).  A local checkout is preferred so the build
# works offline; otherwise FetchContent clones the upstream repository.
# ---------------------------------------------------------------------------
set(TAILPEER_DOJIO_SOURCE_DIR "" CACHE PATH "Path to a local dojio checkout")
if(NOT TAILPEER_DOJIO_SOURCE_DIR AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../base/dojio/CMakeLists.txt")
  set(TAILPEER_DOJIO_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../base/dojio")
endif()
if(NOT TAILPEER_DOJIO_SOURCE_DIR AND EXISTS "/home/devresse/workspace/dojio/CMakeLists.txt")
  set(TAILPEER_DOJIO_SOURCE_DIR "/home/devresse/workspace/dojio")
endif()

# Reuse the dependencies already downloaded by a dojio build when possible.
if(TAILPEER_DOJIO_SOURCE_DIR AND EXISTS "${TAILPEER_DOJIO_SOURCE_DIR}/build-agent/_deps")
  set(_tp_deps "${TAILPEER_DOJIO_SOURCE_DIR}/build-agent/_deps")
  foreach(_dep doctest nanobench tl_expected fmt)
    string(TOUPPER "${_dep}" _dep_upper)
    if(EXISTS "${_tp_deps}/${_dep}-src" AND NOT FETCHCONTENT_SOURCE_DIR_${_dep_upper})
      set(FETCHCONTENT_SOURCE_DIR_${_dep_upper} "${_tp_deps}/${_dep}-src" CACHE PATH "" FORCE)
    endif()
  endforeach()
endif()

if(TAILPEER_DOJIO_SOURCE_DIR AND EXISTS "${TAILPEER_DOJIO_SOURCE_DIR}/CMakeLists.txt")
  add_subdirectory("${TAILPEER_DOJIO_SOURCE_DIR}" "${CMAKE_BINARY_DIR}/dojio")
else()
  FetchContent_Declare(dojio
    GIT_REPOSITORY https://github.com/radiostreams/dojio.git
    GIT_TAG main
    GIT_SHALLOW TRUE)
  FetchContent_MakeAvailable(dojio)
endif()

# ---------------------------------------------------------------------------
# Crypto / TLS.  libsodium supplies X25519, NaCl crypto_box (XSalsa20-Poly1305)
# and ChaCha20-Poly1305. OpenSSL supplies BLAKE2s, HMAC and TLS.
# ---------------------------------------------------------------------------
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
  pkg_check_modules(TP_SODIUM QUIET IMPORTED_TARGET libsodium)
  pkg_check_modules(TP_OPENSSL QUIET IMPORTED_TARGET openssl)
endif()

add_library(tailpeer_crypto INTERFACE)
if(TP_SODIUM_FOUND)
  target_link_libraries(tailpeer_crypto INTERFACE PkgConfig::TP_SODIUM)
else()
  find_library(TP_SODIUM_LIBRARY NAMES sodium REQUIRED)
  find_path(TP_SODIUM_INCLUDE_DIR NAMES sodium.h REQUIRED)
  target_link_libraries(tailpeer_crypto INTERFACE "${TP_SODIUM_LIBRARY}")
  target_include_directories(tailpeer_crypto INTERFACE "${TP_SODIUM_INCLUDE_DIR}")
endif()

if(TP_OPENSSL_FOUND)
  target_link_libraries(tailpeer_crypto INTERFACE PkgConfig::TP_OPENSSL)
else()
  find_package(OpenSSL REQUIRED)
  target_link_libraries(tailpeer_crypto INTERFACE OpenSSL::Crypto OpenSSL::SSL)
endif()

# fmt is provided by dojio's external/CMakeLists.txt.  Keep the header-only mode
# so that libtailpeer.a remains self-contained.
if(TARGET fmt)
  target_compile_definitions(fmt INTERFACE FMT_HEADER_ONLY)
endif()
