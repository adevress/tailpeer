# ---------------------------------------------------------------------------
# libtailpeer: static library, tests, benchmarks and demos.
# ---------------------------------------------------------------------------

function(tailpeer_add_library target_name)
  set(options)
  set(oneValueArgs)
  set(multiValueArgs SOURCES HEADERS PUBLIC_LIBS PRIVATE_LIBS)
  cmake_parse_arguments(LIB "${options}" "${oneValueArgs}" "${multiValueArgs}" ${ARGN})

  add_library(${target_name} STATIC)
  target_sources(${target_name} PRIVATE ${LIB_SOURCES} ${LIB_HEADERS})
  target_include_directories(${target_name}
    PUBLIC
      $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
      $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}
  )
  target_link_libraries(${target_name}
    PUBLIC
      $<BUILD_INTERFACE:tailpeer_ext::tl_expected>
      tailpeer_ext::dojio
      ${LIB_PUBLIC_LIBS}
    PRIVATE
      tailpeer_kiwaii
      tailpeer_crypto
      ${LIB_PRIVATE_LIBS}
  )
  target_compile_options(${target_name} PRIVATE ${TAILPEER_COMMON_FLAGS})
  target_link_options(${target_name} PRIVATE ${TAILPEER_COMMON_LINK_FLAGS})
endfunction()

function(tailpeer_add_test target_name)
  set(options)
  set(oneValueArgs)
  set(multiValueArgs SOURCES LIBS DEFINITIONS)
  cmake_parse_arguments(TEST "${options}" "${oneValueArgs}" "${multiValueArgs}" ${ARGN})

  add_executable(${target_name})
  target_sources(${target_name} PRIVATE ${TEST_SOURCES})
  target_link_libraries(${target_name} PUBLIC doctest::doctest ${TEST_LIBS} ${TAILPEER_COMMON_LINK_FLAGS})
  target_include_directories(${target_name} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tailpeer)
  target_compile_options(${target_name} PRIVATE ${TAILPEER_COMMON_FLAGS})
  target_compile_definitions(${target_name} PRIVATE ${TEST_DEFINITIONS})
  add_test(NAME ${target_name}_exe COMMAND ${target_name})
endfunction()

function(tailpeer_add_bench target_name)
  set(options)
  set(oneValueArgs)
  set(multiValueArgs SOURCES LIBS)
  cmake_parse_arguments(BENCH "${options}" "${oneValueArgs}" "${multiValueArgs}" ${ARGN})

  add_executable(${target_name})
  target_sources(${target_name} PRIVATE ${BENCH_SOURCES})
  target_link_libraries(${target_name} PRIVATE nanobench::nanobench ${BENCH_LIBS} ${TAILPEER_COMMON_LINK_FLAGS})
  target_compile_options(${target_name} PRIVATE ${TAILPEER_COMMON_FLAGS})
endfunction()

function(tailpeer_add_demo target_name)
  set(options)
  set(oneValueArgs)
  set(multiValueArgs SOURCES LIBS)
  cmake_parse_arguments(DEMO "${options}" "${oneValueArgs}" "${multiValueArgs}" ${ARGN})

  add_executable(${target_name})
  target_sources(${target_name} PRIVATE ${DEMO_SOURCES})
  target_link_libraries(${target_name} PRIVATE ${DEMO_LIBS} ${TAILPEER_COMMON_LINK_FLAGS})
  target_compile_options(${target_name} PRIVATE ${TAILPEER_COMMON_FLAGS})
endfunction()

set(TAILPEER_SOURCES
  tailpeer/addr.cpp
  tailpeer/base64url.cpp
  tailpeer/blake2s.cpp
  tailpeer/cbor_codec.cpp
  tailpeer/crypto.cpp
  tailpeer/derp_frame.cpp
  tailpeer/derp_map.cpp
  tailpeer/derp_fetch.cpp
  tailpeer/diagnostics.cpp
  tailpeer/disco.cpp
  tailpeer/error.cpp
  tailpeer/filter.cpp
  tailpeer/host_resolve.cpp
  tailpeer/key.cpp
  tailpeer/key_set.cpp
  tailpeer/magicsock.cpp
  tailpeer/meow.cpp
  tailpeer/net_util.cpp
  tailpeer/peer_common.cpp
  tailpeer/region_select.cpp
  tailpeer/relay.cpp
  tailpeer/stun.cpp
  tailpeer/tls_ca.cpp
  tailpeer/tunnel.cpp
  tailpeer/stream.cpp
  tailpeer/version.cpp
  tailpeer/wireguard.cpp
  tailpeer/server.cpp
  tailpeer/client.cpp
  tailpeer/services/files.cpp
  tailpeer/services/send_recv.cpp
)

set(TAILPEER_HEADERS
  tailpeer/tunnel.hpp
  tailpeer/base64url.hpp
  tailpeer/blake2s.hpp
  tailpeer/cbor_codec.hpp
  tailpeer/crypto.hpp
  tailpeer/endian.hpp
  tailpeer/log.hpp
  tailpeer/tls_ca.hpp
)

tailpeer_add_library(tailpeer
  SOURCES ${TAILPEER_SOURCES}
  HEADERS ${TAILPEER_HEADERS}
)

target_include_directories(tailpeer PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/tailpeer
  ${CMAKE_BINARY_DIR}/generated
)

install(TARGETS tailpeer ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})

# ---------------------------------------------------------------------------
# Unit tests
# ---------------------------------------------------------------------------
if(TAILPEER_BUILD_TESTS)
  tailpeer_add_test(tailpeer_unit_tests
    SOURCES
      tests/entry_point_unit_test.cpp
      tests/test_core.cpp
      tests/test_wire.cpp
      tests/test_filter.cpp
      tests/test_tunnel.cpp
      tests/test_service_files.cpp
      tests/test_magicsock.cpp
      tests/test_hole_punching.cpp
      tests/test_derp_fetch.cpp
      tests/test_tls_ca.cpp
    LIBS tailpeer tailpeer_kiwaii
  )
endif()

# ---------------------------------------------------------------------------
# Benchmarks
# ---------------------------------------------------------------------------
if(TAILPEER_BUILD_BENCHES)
  tailpeer_add_bench(nanobench_addr_cbor
    SOURCES benches/nanobench_addr_cbor.cpp
    LIBS tailpeer
  )
endif()

# ---------------------------------------------------------------------------
# Demos and CLI
# ---------------------------------------------------------------------------
if(TAILPEER_BUILD_DEMOS)
  tailpeer_add_demo(demo_loopback_derp_tunnel
    SOURCES demos/demo_loopback_derp_tunnel.cpp
    LIBS tailpeer tailpeer_kiwaii
  )
  tailpeer_add_demo(tailpeer_cli
    SOURCES demos/tailpeer_cli.cpp
    LIBS tailpeer tailpeer_kiwaii
  )
  tailpeer_add_demo(listen_connect_server
    SOURCES demos/listen_connect_server.cpp
    LIBS tailpeer tailpeer_kiwaii
  )
  tailpeer_add_demo(listen_connect_client
    SOURCES demos/listen_connect_client.cpp
    LIBS tailpeer tailpeer_kiwaii
  )
  tailpeer_add_demo(tailpeer_local_services
    SOURCES tests/local_services_helper.cpp
    LIBS tailpeer tailpeer_kiwaii
  )
  target_include_directories(tailpeer_local_services PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  set_target_properties(tailpeer_cli PROPERTIES OUTPUT_NAME tailpeer)
endif()
