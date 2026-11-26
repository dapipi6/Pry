cmake_minimum_required(VERSION 3.15)
project(pry C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

file(GLOB PRY_BRIDGE_SOURCES c-bridge/bridge.c)
add_library(pry_bridge STATIC ${PRY_BRIDGE_SOURCES})
target_include_directories(pry_bridge PUBLIC c-bridge)

if(EXISTS crates/target/release/libpry_ffi.a)
  set(PRY_FFI_LIB crates/target/release/libpry_ffi.a)
elseif(EXISTS crates/target/release/pry_ffi.lib)
  set(PRY_FFI_LIB crates/target/release/pry_ffi.lib)
endif()

if(PRY_FFI_LIB)
  set_target_properties(pry_bridge PROPERTIES LINK_LIBRARIES ${PRY_FFI_LIB})
  target_include_directories(pry_bridge PUBLIC c-bridge)
endif()
