cmake_minimum_required(VERSION 3.20)
if(NOT CMAKE_CXX_COMPILER AND NOT DEFINED ENV{CXX} AND EXISTS /home/ray/Stable/bin/clang++)
  set(CMAKE_CXX_COMPILER /home/ray/Stable/bin/clang++)
endif()
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
# The C compiler is the clang beside clang++.
if(NOT CMAKE_C_COMPILER AND CMAKE_CXX_COMPILER MATCHES "clang\\+\\+$")
  string(REGEX REPLACE "\\+\\+$" "" CMAKE_C_COMPILER "${CMAKE_CXX_COMPILER}")
endif()
project(yauld C CXX ASM)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_EXTENSIONS ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_CXX_FLAGS_RELEASE "-O3")
set(CMAKE_C_FLAGS_RELEASE "-O3")
set(SANITIZE "" CACHE STRING "Sanitizers, for example address,undefined or thread")
option(COPY_TABLES "Test the paths of big-endian and 32-bit files with all files: use no table of a file in place")

# llvm/lib/Demangle, unmodified
file(GLOB DEMANGLE third_party/llvm/lib/Demangle/*.cpp)
set_source_files_properties(${DEMANGLE} PROPERTIES COMPILE_OPTIONS -w)
# llvm/lib/Support/BLAKE3, unmodified. The AVX2 path is chosen at run time.
set(BLAKE3 third_party/blake3)
add_library(blake3 STATIC ${BLAKE3}/blake3.c ${BLAKE3}/blake3_dispatch.c ${BLAKE3}/blake3_portable.c
  ${BLAKE3}/blake3_neon.c ${BLAKE3}/blake3_avx2_x86-64_unix.S)
target_include_directories(blake3 SYSTEM PUBLIC ${BLAKE3}/include third_party/llvm-stubs third_party/llvm/include)
target_compile_definitions(blake3 PRIVATE LLVM_LIBRARY_VISIBILITY= "LLVM_ATTRIBUTE_USED=__attribute__((__used__))"
  BLAKE3_NO_SSE2 BLAKE3_NO_SSE41 BLAKE3_NO_AVX512)
target_compile_options(blake3 PRIVATE -w)

file(GLOB SOURCES CONFIGURE_DEPENDS src/*.cpp src/Arch/*.cpp src/Support/*.cpp)
add_executable(yauld ${SOURCES} ${DEMANGLE})
# llvm/BinaryFormat/ELF.h has the ELF constants, not <elf.h>, which differs between systems.
target_include_directories(yauld SYSTEM PRIVATE third_party/llvm/include third_party/llvm-stubs third_party/xxhash)
find_package(ZLIB REQUIRED)
find_library(ZSTD_LIBRARY zstd REQUIRED)
find_path(ZSTD_INCLUDE_DIR zstd.h REQUIRED)
target_include_directories(yauld SYSTEM PRIVATE ${ZSTD_INCLUDE_DIR})
target_link_libraries(yauld PRIVATE blake3 ZLIB::ZLIB ${ZSTD_LIBRARY})
target_compile_options(yauld PRIVATE -fno-exceptions -fno-rtti -Wall -Wextra
  -Wno-unused-parameter -Wno-missing-field-initializers)
if(COPY_TABLES)
  target_compile_definitions(yauld PRIVATE COPY_TABLES)
endif()
if(SANITIZE)
  target_compile_options(yauld PRIVATE -O1 -g -fsanitize=${SANITIZE} -fno-sanitize-recover=all -fno-omit-frame-pointer)
  target_link_options(yauld PRIVATE -fsanitize=${SANITIZE})
else()
  # Without the C++ library, starting takes 0.3 ms less.
  target_link_options(yauld PRIVATE -no-pie -static-libstdc++ -static-libgcc -Wl,--as-needed)
  target_compile_options(yauld PRIVATE -fno-pie)
endif()
