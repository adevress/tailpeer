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
  foreach(_dep doctest nanobench tl_expected fmt cxxopts)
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
    GIT_TAG cbf4af2a45a36a8b5e6c9bef021bc1eaf8c171e6 # main, send_to/recv_from addons merged (PR #19)
    GIT_SHALLOW TRUE)
  FetchContent_MakeAvailable(dojio)
endif()

# ---------------------------------------------------------------------------
# kiwaii: asynchronous HTTP/1.1 client + DNS resolver used for the DERP map
# fetch and DERP over HTTPS.  Its own CMake project pulls a pinned dojio and
# would conflict with the checkout above, so only its sources are consumed
# here and the library is built against the same dojio target.
# ---------------------------------------------------------------------------
set(TAILPEER_KIWAII_SOURCE_DIR "" CACHE PATH "Path to a local kiwaii checkout")
if(NOT TAILPEER_KIWAII_SOURCE_DIR AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../kiwaii/include/kiwaii/kiwaii.hpp")
  set(TAILPEER_KIWAII_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../kiwaii")
endif()
if(NOT TAILPEER_KIWAII_SOURCE_DIR AND EXISTS "/home/devresse/workspace/kiwaii/include/kiwaii/kiwaii.hpp")
  set(TAILPEER_KIWAII_SOURCE_DIR "/home/devresse/workspace/kiwaii")
endif()

if(NOT TAILPEER_KIWAII_SOURCE_DIR)
  FetchContent_Declare(kiwaii
    GIT_REPOSITORY https://github.com/adevress/kiwaii.git
    GIT_TAG f7fb3f9aa36a648bb3d40506ff6c2230db19a3d2)
  FetchContent_GetProperties(kiwaii)
  if(NOT kiwaii_POPULATED)
    FetchContent_Populate(kiwaii)
  endif()
  set(TAILPEER_KIWAII_SOURCE_DIR "${kiwaii_SOURCE_DIR}" CACHE PATH "kiwaii sources" FORCE)
endif()

find_package(Threads REQUIRED)
find_package(ZLIB REQUIRED)
find_package(OpenSSL REQUIRED)

set(TAILPEER_KIWAII_SOURCES
  "src/kiwaii/http/headers.cpp"
  "src/kiwaii/http/message.cpp"
  "src/kiwaii/http/url.cpp"
  "src/kiwaii/http/parser.cpp"
  "src/kiwaii/http/compression.cpp"
  "src/kiwaii/http/multipart.cpp"
  "src/kiwaii/http/server.cpp"
  "src/kiwaii/http/client.cpp"
  "src/kiwaii/tls/tls.cpp"
  "src/kiwaii/dns/name.cpp"
  "src/kiwaii/dns/message.cpp"
  "src/kiwaii/dns/resolv_conf.cpp"
  "src/kiwaii/dns/resolver.cpp"
)

set(_kiwaii_abs_sources "")
foreach(_source IN LISTS TAILPEER_KIWAII_SOURCES)
  list(APPEND _kiwaii_abs_sources "${TAILPEER_KIWAII_SOURCE_DIR}/${_source}")
endforeach()

add_library(kiwaii STATIC ${_kiwaii_abs_sources})
target_include_directories(kiwaii PUBLIC "${TAILPEER_KIWAII_SOURCE_DIR}/include")
target_link_libraries(kiwaii
  PUBLIC dojio
  PRIVATE fmt::fmt Threads::Threads ZLIB::ZLIB OpenSSL::SSL OpenSSL::Crypto)
target_compile_options(kiwaii PRIVATE ${TAILPEER_COMMON_FLAGS})

# ---------------------------------------------------------------------------
# Crypto / TLS.  libsodium supplies X25519, NaCl crypto_box (XSalsa20-Poly1305)
# and ChaCha20-Poly1305. OpenSSL supplies BLAKE2s, HMAC, TLS and kiwaii's HTTPS
# client.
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
  target_link_libraries(tailpeer_crypto INTERFACE OpenSSL::Crypto OpenSSL::SSL)
endif()

# fmt is provided by dojio's external/CMakeLists.txt.  Keep the header-only mode
# so that libtailpeer.a remains self-contained.
if(TARGET fmt)
  target_compile_definitions(fmt INTERFACE FMT_HEADER_ONLY)
endif()
