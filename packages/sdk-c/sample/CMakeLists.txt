cmake_minimum_required(VERSION 3.16)
project(crela_c_sample C)

# In your own project: point crela_license_DIR at the cmake/ folder of the release archive.
find_package(crela_license CONFIG REQUIRED PATHS "${CMAKE_CURRENT_SOURCE_DIR}/../cmake" NO_DEFAULT_PATH)

set(SAMPLE_MARKER "" CACHE STRING "Overrides the marker (self-test only)")
set(SAMPLE_TEST_PUBKEY "" CACHE STRING "Test public key hex instead of the crela.io key (self-test only)")

add_executable(crela_c_sample main.c)
target_link_libraries(crela_c_sample PRIVATE crela_license::static)
if(SAMPLE_MARKER)
  target_compile_definitions(crela_c_sample PRIVATE "CRELA_SAMPLE_MARKER=\"${SAMPLE_MARKER}\"")
endif()
if(SAMPLE_TEST_PUBKEY)
  target_compile_definitions(crela_c_sample PRIVATE "CRELA_SAMPLE_TEST_PUBKEY=\"${SAMPLE_TEST_PUBKEY}\"")
endif()
