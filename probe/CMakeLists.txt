cmake_minimum_required(VERSION 3.20)
project(stellaris_probe LANGUAGES CXX ASM_MASM)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Generate stub import library so MSVC link.exe emits all 17 pure PE export forwarders
# (including GetFileVersionInfoByHandle) without introducing any static import of version.dll.
set(SYS_VERSION_STUB_LIB "${CMAKE_CURRENT_BINARY_DIR}/sys_version_stub.lib")
add_custom_command(
    OUTPUT "${SYS_VERSION_STUB_LIB}"
    COMMAND lib /nologo /MACHINE:X64 /DEF:"${CMAKE_CURRENT_SOURCE_DIR}/src/sys_version_stub.def" /OUT:"${SYS_VERSION_STUB_LIB}"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/sys_version_stub.def"
    COMMENT "Generating sys_version_stub.lib for version.dll proxy forwarders"
)
add_custom_target(sys_version_stub DEPENDS "${SYS_VERSION_STUB_LIB}")

add_library(stellaris_probe SHARED
    src/trampoline.asm
    src/hook.cpp
    src/topology.cpp
    src/probe.cpp
    src/dllmain.cpp
    src/version_proxy.def
)
add_dependencies(stellaris_probe sys_version_stub)
target_compile_definitions(stellaris_probe PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(stellaris_probe PRIVATE /O2 /MT /W4 /GS-)
target_link_libraries(stellaris_probe PRIVATE "${SYS_VERSION_STUB_LIB}" kernel32 user32)

add_executable(test_hook
    test/test_hook.cpp
    src/trampoline.asm
    src/hook.cpp
    src/topology.cpp
    src/probe.cpp
)
target_compile_definitions(test_hook PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(test_hook PRIVATE /O2 /MT /W4)
target_link_libraries(test_hook PRIVATE kernel32 user32)
