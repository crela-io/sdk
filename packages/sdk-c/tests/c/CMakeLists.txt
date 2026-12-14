# C-Test gegen die statische Bibliothek. Vorher in packages/sdk-c: cargo build --release
#   cmake -S tests/c -B build/ctest && cmake --build build/ctest --config Release
#   ctest --test-dir build/ctest -C Release --output-on-failure
cmake_minimum_required(VERSION 3.16)
project(crela_license_c_tests C)

find_package(crela_license CONFIG REQUIRED PATHS "${CMAKE_CURRENT_SOURCE_DIR}/../../cmake" NO_DEFAULT_PATH)

add_executable(vectors_test vectors_test.c)
target_link_libraries(vectors_test PRIVATE crela_license::static)
if(MSVC)
  target_compile_options(vectors_test PRIVATE /W4 /WX /utf-8 /wd4996)
else()
  target_compile_options(vectors_test PRIVATE -Wall -Wextra -Werror -std=c99 -D_POSIX_C_SOURCE=200112L)
endif()

enable_testing()
set(_shared "${CMAKE_CURRENT_SOURCE_DIR}/../../../../shared")
add_test(NAME license_vectors
  COMMAND vectors_test "${_shared}/license.vectors.json" "${_shared}/age-signal.vectors.json" "${CMAKE_CURRENT_BINARY_DIR}")
