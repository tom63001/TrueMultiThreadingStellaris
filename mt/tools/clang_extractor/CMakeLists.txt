cmake_minimum_required(VERSION 3.21)

# Match official LLVM 22.1.8 Windows x64 prebuilt static CRT (/MT) before project()
cmake_policy(SET CMP0091 NEW)
if(WIN32)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")
endif()

project(MtsClangExtractor LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Official LLVM 22.1.8 binary distributions export unused targets (such as
# LLVMWindowsManifest -> LibXml2::LibXml2) in LLVMExports.cmake. Probe optional
# compression/XML packages quietly first and synthesize empty INTERFACE stubs
# when absent on minimal CI or developer machines.
find_package(LibXml2 QUIET)
if(NOT TARGET LibXml2::LibXml2)
  add_library(LibXml2::LibXml2 INTERFACE IMPORTED)
endif()

find_package(ZLIB QUIET)
if(NOT TARGET ZLIB::ZLIB)
  add_library(ZLIB::ZLIB INTERFACE IMPORTED)
endif()

find_package(zstd QUIET)
if(NOT TARGET zstd::libzstd_static)
  add_library(zstd::libzstd_static INTERFACE IMPORTED)
endif()
if(NOT TARGET zstd::libzstd_shared)
  add_library(zstd::libzstd_shared INTERFACE IMPORTED)
endif()

find_package(LLVM REQUIRED CONFIG)
find_package(Clang REQUIRED CONFIG)

message(STATUS "Found LLVM ${LLVM_PACKAGE_VERSION} (${LLVM_DIR})")
message(STATUS "Found Clang (${Clang_DIR})")

# Official LLVM Windows release tarballs hardcode the release bot's Enterprise
# Visual Studio path to diaguids.lib on LLVMDebugInfoPDB. Rewrite any missing
# diaguids.lib link entry to the active Visual Studio installation (or omit it
# if DIA SDK is not installed, since mts_clang_extractor does not link PDB).
if(WIN32)
  set(_mts_diaguids_lib "")
  if(DEFINED ENV{VSINSTALLDIR} AND EXISTS "$ENV{VSINSTALLDIR}/DIA SDK/lib/amd64/diaguids.lib")
    file(TO_CMAKE_PATH "$ENV{VSINSTALLDIR}/DIA SDK/lib/amd64/diaguids.lib" _mts_diaguids_lib)
  endif()

  if(NOT _mts_diaguids_lib AND CMAKE_CXX_COMPILER)
    set(_mts_probe_dir "${CMAKE_CXX_COMPILER}")
    foreach(_mts_depth RANGE 1 9)
      get_filename_component(_mts_probe_dir "${_mts_probe_dir}" DIRECTORY)
      if(NOT _mts_probe_dir)
        break()
      endif()
      if(EXISTS "${_mts_probe_dir}/DIA SDK/lib/amd64/diaguids.lib")
        file(TO_CMAKE_PATH "${_mts_probe_dir}/DIA SDK/lib/amd64/diaguids.lib" _mts_diaguids_lib)
        break()
      endif()
    endforeach()
  endif()

  if(NOT _mts_diaguids_lib AND DEFINED ENV{ProgramFiles\(x86\)})
    set(_mts_vswhere "$ENV{ProgramFiles\(x86\)}/Microsoft Visual Studio/Installer/vswhere.exe")
    if(EXISTS "${_mts_vswhere}")
      execute_process(
        COMMAND "${_mts_vswhere}" -latest -products * -property installationPath
        OUTPUT_VARIABLE _mts_vs_root
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET
      )
      if(_mts_vs_root AND EXISTS "${_mts_vs_root}/DIA SDK/lib/amd64/diaguids.lib")
        file(TO_CMAKE_PATH "${_mts_vs_root}/DIA SDK/lib/amd64/diaguids.lib" _mts_diaguids_lib)
      endif()
    endif()
  endif()

  get_property(_mts_imported_targets DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" PROPERTY IMPORTED_TARGETS)
  if(TARGET LLVMDebugInfoPDB)
    list(APPEND _mts_imported_targets LLVMDebugInfoPDB)
  endif()
  list(REMOVE_DUPLICATES _mts_imported_targets)

  foreach(_mts_tgt IN LISTS _mts_imported_targets)
    get_target_property(_mts_iface_libs "${_mts_tgt}" INTERFACE_LINK_LIBRARIES)
    if(_mts_iface_libs)
      set(_mts_rewritten FALSE)
      set(_mts_new_libs "")
      foreach(_mts_item IN LISTS _mts_iface_libs)
        if(_mts_item MATCHES "[dD][iI][aA][gG][uU][iI][dD][sS]\\.[lL][iI][bB]$" AND NOT EXISTS "${_mts_item}")
          set(_mts_rewritten TRUE)
          if(_mts_diaguids_lib AND EXISTS "${_mts_diaguids_lib}")
            list(APPEND _mts_new_libs "${_mts_diaguids_lib}")
          endif()
        else()
          list(APPEND _mts_new_libs "${_mts_item}")
        endif()
      endforeach()
      if(_mts_rewritten)
        set_target_properties("${_mts_tgt}" PROPERTIES INTERFACE_LINK_LIBRARIES "${_mts_new_libs}")
      endif()
    endif()
  endforeach()
endif()

if(MSVC)
  # Strip CMake's default /EHsc and /GR flags so /EHs-c- and /GR- compile cleanly without D9025 warnings.
  foreach(_mts_flag_var
          CMAKE_CXX_FLAGS
          CMAKE_CXX_FLAGS_RELEASE
          CMAKE_CXX_FLAGS_RELWITHDEBINFO
          CMAKE_CXX_FLAGS_MINSIZEREL
          CMAKE_CXX_FLAGS_DEBUG)
    if(DEFINED ${_mts_flag_var})
      string(REGEX REPLACE "[/-]EH[a-zA-Z-]*" "" ${_mts_flag_var} "${${_mts_flag_var}}")
      string(REGEX REPLACE "[/-]GR[-]?" "" ${_mts_flag_var} "${${_mts_flag_var}}")
    endif()
  endforeach()
endif()

add_executable(mts_clang_extractor
  mts_clang_extractor.cpp
)

target_include_directories(mts_clang_extractor SYSTEM PRIVATE
  ${LLVM_INCLUDE_DIRS}
  ${CLANG_INCLUDE_DIRS}
)

target_compile_definitions(mts_clang_extractor PRIVATE
  __STDC_CONSTANT_MACROS
  __STDC_FORMAT_MACROS
  __STDC_LIMIT_MACROS
  _CRT_SECURE_NO_DEPRECATE
  _CRT_SECURE_NO_WARNINGS
  _CRT_NONSTDC_NO_DEPRECATE
  _CRT_NONSTDC_NO_WARNINGS
  _SCL_SECURE_NO_DEPRECATE
  _SCL_SECURE_NO_WARNINGS
)

if(MSVC)
  target_compile_definitions(mts_clang_extractor PRIVATE
    _HAS_EXCEPTIONS=0
    NOMINMAX
    WIN32_LEAN_AND_MEAN
  )
  target_compile_options(mts_clang_extractor PRIVATE
    /O2
    /GR-
    /EHs-c-
    /bigobj
    /utf-8
    /W3
    /wd4141
    /wd4146
    /wd4244
    /wd4267
    /wd4291
    /wd4624
    /wd4996
  )
else()
  target_compile_options(mts_clang_extractor PRIVATE
    -O2
    -fno-rtti
    -fno-exceptions
    -Wall
    -Wextra
    -Wno-unused-parameter
  )
endif()

target_link_libraries(mts_clang_extractor PRIVATE
  clangTooling
  clangAST
  clangASTMatchers
  clangAnalysis
  clangFrontend
  clangDriver
  clangBasic
  LLVMSupport
)

if(WIN32)
  target_link_libraries(mts_clang_extractor PRIVATE
    version
    ntdll
    ws2_32
    advapi32
    ole32
    shell32
    uuid
    psapi
  )
endif()

# Stage Clang's builtin resource headers next to mts_clang_extractor so
# standalone invocations resolve <immintrin.h>, <stddef.h>, etc. relative to the
# executable without embedding any build-machine paths.
set(_mts_clang_res_src "${LLVM_LIBRARY_DIR}/clang/${LLVM_VERSION_MAJOR}/include")
if(NOT EXISTS "${_mts_clang_res_src}" AND DEFINED LLVM_INSTALL_PREFIX)
  set(_mts_clang_res_src "${LLVM_INSTALL_PREFIX}/lib/clang/${LLVM_VERSION_MAJOR}/include")
endif()
if(EXISTS "${_mts_clang_res_src}")
  file(COPY "${_mts_clang_res_src}" DESTINATION "${CMAKE_CURRENT_BINARY_DIR}/clang-resource")
endif()

# Match the LLVM version of the bitcode in the pinned macOS SDK archives.
if(APPLE)
  get_filename_component(_mts_llvm_lib "${LLVM_DIR}/../.." ABSOLUTE)
  if(NOT EXISTS "${_mts_llvm_lib}/libLTO.dylib")
    message(FATAL_ERROR "Missing libLTO.dylib in ${_mts_llvm_lib}")
  endif()
  target_link_options(mts_clang_extractor PRIVATE
    "LINKER:-lto_library,${_mts_llvm_lib}/libLTO.dylib"
  )
endif()
