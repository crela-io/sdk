# CMake-Paketdatei für crela-license-c: find_package(crela_license CONFIG) liefert
#   crela_license::static  statische Bibliothek samt Systembibliotheken
#   crela_license::shared  DLL / .so / .dylib
# Gesucht wird in <Wurzel>/lib (Release-Archiv) und <Wurzel>/target/release (cargo build --release);
# CRELA_LICENSE_LIB_DIR überschreibt beides.

get_filename_component(_crela_root "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
set(crela_license_VERSION 1.2.0)
set(_crela_include "${_crela_root}/include")
if(NOT CRELA_LICENSE_LIB_DIR)
  if(EXISTS "${_crela_root}/lib")
    set(CRELA_LICENSE_LIB_DIR "${_crela_root}/lib")
  else()
    set(CRELA_LICENSE_LIB_DIR "${_crela_root}/target/release")
  endif()
endif()

if(WIN32)
  set(_crela_static "${CRELA_LICENSE_LIB_DIR}/crela_license_c.lib")
  set(_crela_shared "${CRELA_LICENSE_LIB_DIR}/crela_license_c.dll")
  set(_crela_implib "${CRELA_LICENSE_LIB_DIR}/crela_license_c.dll.lib")
  # Was die Rust-Standardbibliothek und die Abhängigkeiten (Registry für die MachineGuid,
  # Known Folders für den Cache-Pfad) aus Windows brauchen.
  set(_crela_system_libs advapi32 shell32 ole32 kernel32 ntdll userenv ws2_32 dbghelp bcrypt)
elseif(APPLE)
  set(_crela_static "${CRELA_LICENSE_LIB_DIR}/libcrela_license_c.a")
  set(_crela_shared "${CRELA_LICENSE_LIB_DIR}/libcrela_license_c.dylib")
  set(_crela_system_libs "-framework CoreFoundation" iconv m)
else()
  set(_crela_static "${CRELA_LICENSE_LIB_DIR}/libcrela_license_c.a")
  set(_crela_shared "${CRELA_LICENSE_LIB_DIR}/libcrela_license_c.so")
  set(_crela_system_libs pthread dl m)
endif()

if(NOT TARGET crela_license::static AND EXISTS "${_crela_static}")
  add_library(crela_license::static STATIC IMPORTED)
  set_target_properties(crela_license::static PROPERTIES
    IMPORTED_LOCATION "${_crela_static}"
    INTERFACE_INCLUDE_DIRECTORIES "${_crela_include}"
    INTERFACE_LINK_LIBRARIES "${_crela_system_libs}")
endif()

if(NOT TARGET crela_license::shared AND EXISTS "${_crela_shared}")
  add_library(crela_license::shared SHARED IMPORTED)
  set_target_properties(crela_license::shared PROPERTIES
    IMPORTED_LOCATION "${_crela_shared}"
    INTERFACE_INCLUDE_DIRECTORIES "${_crela_include}"
    INTERFACE_COMPILE_DEFINITIONS CRELA_LICENSE_SHARED)
  if(WIN32)
    set_target_properties(crela_license::shared PROPERTIES IMPORTED_IMPLIB "${_crela_implib}")
  endif()
endif()

if(NOT TARGET crela_license::static AND NOT TARGET crela_license::shared)
  set(crela_license_FOUND FALSE)
  set(crela_license_NOT_FOUND_MESSAGE
    "no crela-license-c library in ${CRELA_LICENSE_LIB_DIR} (run cargo build --release or set CRELA_LICENSE_LIB_DIR)")
endif()
