cmake_minimum_required(VERSION 3.20)
project(static_detour LANGUAGES CXX)

set(GUM_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.deps/gum-17.2.17" CACHE PATH "Frida Gum 17.2.17 devkit")
set(LIEF_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.deps/lief-0.17.0" CACHE PATH "LIEF 0.17.0 C++ SDK")
if(NOT EXISTS "${GUM_ROOT}/frida-gum.h" OR NOT EXISTS "${GUM_ROOT}/libfrida-gum.a"
   OR NOT EXISTS "${LIEF_ROOT}/include/LIEF/ELF.hpp" OR NOT EXISTS "${LIEF_ROOT}/lib/libLIEF.a")
  message(FATAL_ERROR "Install the pinned SDKs as described in docs/build.md")
endif()

find_package(Threads REQUIRED)
add_executable(static-detour src/main.cpp src/elf.cpp src/hook.cpp src/instructions.cpp src/unwind.cpp)
target_compile_features(static-detour PRIVATE cxx_std_20)
target_include_directories(static-detour SYSTEM PRIVATE "${GUM_ROOT}" "${LIEF_ROOT}/include")
target_compile_options(static-detour PRIVATE -Wall -Wextra -Wconversion -Wshadow)
target_link_libraries(static-detour PRIVATE "${GUM_ROOT}/libfrida-gum.a"
  "${LIEF_ROOT}/lib/libLIEF.a" Threads::Threads ${CMAKE_DL_LIBS} rt resolv m)
install(TARGETS static-detour RUNTIME DESTINATION bin)
