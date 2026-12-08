cmake_minimum_required(VERSION 3.22)

# tailpeer.pc.in is the single source of truth for the library version.
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/tailpeer.pc.in" TAILPEER_PC_VERSION_LINE
     REGEX "^Version:[ \t]*[0-9]+\\.[0-9]+\\.[0-9]+")
if(NOT TAILPEER_PC_VERSION_LINE)
  message(FATAL_ERROR "tailpeer.pc.in must declare a x.y.z Version field")
endif()
string(REGEX REPLACE "^Version:[ \t]*" "" TAILPEER_VERSION "${TAILPEER_PC_VERSION_LINE}")

project(tailpeer VERSION ${TAILPEER_VERSION} LANGUAGES C CXX)

string(REPLACE "." ";" TAILPEER_VERSION_COMPONENTS "${TAILPEER_VERSION}")
list(GET TAILPEER_VERSION_COMPONENTS 0 TAILPEER_VERSION_MAJOR)
list(GET TAILPEER_VERSION_COMPONENTS 1 TAILPEER_VERSION_MINOR)
list(GET TAILPEER_VERSION_COMPONENTS 2 TAILPEER_VERSION_PATCH)

include(CTest)
include(GNUInstallDirs)

option(TAILPEER_COVERAGE "Enable coverage instrumentation" OFF)
option(TAILPEER_SANITIZER_ADDRESS "Enable AddressSanitizer" OFF)
option(TAILPEER_SANITIZER_UNDEFINED "Enable UndefinedBehaviorSanitizer" OFF)
option(TAILPEER_SANITIZER_MEMORY "Enable MemorySanitizer" OFF)
option(TAILPEER_LTO "Enable link-time optimization" ON)
option(TAILPEER_BUILD_TESTS "Build tailpeer tests" ON)
option(TAILPEER_BUILD_BENCHES "Build tailpeer benchmarks" ON)
option(TAILPEER_BUILD_DEMOS "Build tailpeer demos and CLI" ON)

if(TAILPEER_SANITIZER_ADDRESS AND TAILPEER_SANITIZER_MEMORY)
  message(FATAL_ERROR "AddressSanitizer and MemorySanitizer are mutually exclusive")
endif()

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(TAILPEER_COMMON_FLAGS
    "-Wall"
    "-Wextra"
    "-Wpedantic"
    "-Werror=conversion"
    "-Wshadow"
    "-Wformat-security"
    "-fno-omit-frame-pointer"
    "-fwrapv")

if(TAILPEER_SANITIZER_ADDRESS)
  list(APPEND TAILPEER_COMMON_FLAGS "-fsanitize=address,undefined" "-fno-sanitize-recover=all")
  list(APPEND TAILPEER_COMMON_LINK_FLAGS "-fsanitize=address,undefined")
endif()
if(TAILPEER_SANITIZER_UNDEFINED)
  list(APPEND TAILPEER_COMMON_FLAGS "-fsanitize=undefined" "-fno-sanitize-recover=all")
  list(APPEND TAILPEER_COMMON_LINK_FLAGS "-fsanitize=undefined")
endif()
if(TAILPEER_SANITIZER_MEMORY)
  list(APPEND TAILPEER_COMMON_FLAGS "-fsanitize=memory" "-fno-sanitize-recover=all")
  list(APPEND TAILPEER_COMMON_LINK_FLAGS "-fsanitize=memory")
endif()

if(TAILPEER_LTO AND NOT TAILPEER_SANITIZER_ADDRESS AND NOT TAILPEER_SANITIZER_UNDEFINED
   AND NOT TAILPEER_SANITIZER_MEMORY)
  list(APPEND TAILPEER_COMMON_FLAGS "-flto")
  # -flto must also reach the link step: with GCC the linker plugin is only
  # loaded when the driver sees -flto, and the tests/demos/benches link
  # libtailpeer.a directly.
  list(APPEND TAILPEER_COMMON_LINK_FLAGS "-flto")

  # A static archive of LTO objects (libtailpeer.a) needs an LTO-aware ar/ranlib,
  # otherwise its symbol index is written without the LTO symbols and every
  # consumer fails to link with "undefined reference to tailpeer::...". GCC
  # ships gcc-ar/gcc-ranlib for exactly that purpose, but CMake defaults to the
  # bare binutils ar/ranlib. Pick the wrappers when GCC is the compiler so a
  # plain `cmake -S . -B build` build works without extra flags (the Nix recipe
  # already passes them explicitly).
  if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    find_program(TAILPEER_GCC_AR NAMES gcc-ar)
    find_program(TAILPEER_GCC_RANLIB NAMES gcc-ranlib)
    if(TAILPEER_GCC_AR AND TAILPEER_GCC_RANLIB)
      set(CMAKE_AR "${TAILPEER_GCC_AR}" CACHE FILEPATH "" FORCE)
      set(CMAKE_RANLIB "${TAILPEER_GCC_RANLIB}" CACHE FILEPATH "" FORCE)
      # the compiler info file re-sets CMAKE_AR/CMAKE_RANLIB as plain variables
      # after the cache is read, so shadow them here for rule generation too
      set(CMAKE_AR "${TAILPEER_GCC_AR}")
      set(CMAKE_RANLIB "${TAILPEER_GCC_RANLIB}")
    endif()
  endif()
endif()

if(TAILPEER_COVERAGE)
  list(APPEND TAILPEER_COMMON_FLAGS "--coverage")
  list(APPEND TAILPEER_COMMON_LINK_FLAGS "--coverage")
endif()

set(TAILPEER_GENERATED_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${TAILPEER_GENERATED_DIR}/tailpeer")
configure_file("${CMAKE_CURRENT_SOURCE_DIR}/src/tailpeer/version_config.hpp.in"
               "${TAILPEER_GENERATED_DIR}/tailpeer/version_config.hpp" @ONLY)

add_subdirectory(external)
add_subdirectory(src)

configure_file(tailpeer.pc.in "${CMAKE_CURRENT_BINARY_DIR}/tailpeer.pc" @ONLY)
install(TARGETS tailpeer ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/tailpeer.pc" DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig")
install(DIRECTORY include/ DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
install(FILES "${TAILPEER_GENERATED_DIR}/tailpeer/version_config.hpp"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/tailpeer")
