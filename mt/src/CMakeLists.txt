if(WIN32)
    add_library(mts_win_cxx_opts INTERFACE)
    target_include_directories(mts_win_cxx_opts INTERFACE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_SOURCE_DIR}/../sdk/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/../sdk/generated"
    )
    target_compile_options(mts_win_cxx_opts INTERFACE /W4)
    target_compile_definitions(mts_win_cxx_opts INTERFACE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
    )

    # ASM_MASM is enabled strictly for trampoline.asm
    set(MTS_TRAMPOLINE_ASM "${CMAKE_CURRENT_SOURCE_DIR}/trampoline.asm")
    set_source_files_properties("${MTS_TRAMPOLINE_ASM}" PROPERTIES LANGUAGE ASM_MASM)
    add_library(mts_obj_trampoline OBJECT "${MTS_TRAMPOLINE_ASM}")

    # Explicit custom command invoking lib.exe on sys_version_stub.def (/MACHINE:X64)
    if(CMAKE_AR AND EXISTS "${CMAKE_AR}")
        set(MTS_LIB_EXE "${CMAKE_AR}")
    else()
        find_program(MTS_LIB_EXE NAMES lib lib.exe REQUIRED)
    endif()

    set(MTS_SYS_VERSION_STUB_DEF "${CMAKE_CURRENT_SOURCE_DIR}/sys_version_stub.def")
    set(MTS_VERSION_PROXY_DEF    "${CMAKE_CURRENT_SOURCE_DIR}/version_proxy.def")
    set(MTS_SYS_VERSION_STUB_LIB "${CMAKE_CURRENT_BINARY_DIR}/sys_version_stub.lib")
    set(MTS_SYS_VERSION_STUB_EXP "${CMAKE_CURRENT_BINARY_DIR}/sys_version_stub.exp")

    add_custom_command(
        OUTPUT "${MTS_SYS_VERSION_STUB_LIB}" "${MTS_SYS_VERSION_STUB_EXP}"
        COMMAND "${MTS_LIB_EXE}" /nologo /MACHINE:X64
                "/DEF:${MTS_SYS_VERSION_STUB_DEF}"
                "/OUT:${MTS_SYS_VERSION_STUB_LIB}"
        DEPENDS "${MTS_SYS_VERSION_STUB_DEF}"
        COMMENT "Generating x64 forwarder stub import library sys_version_stub.lib"
        VERBATIM
    )
    add_custom_target(mts_sys_version_stub_gen DEPENDS "${MTS_SYS_VERSION_STUB_LIB}")

    add_library(mts_sys_version_stub STATIC IMPORTED GLOBAL)
    set_target_properties(mts_sys_version_stub PROPERTIES
        IMPORTED_LOCATION "${MTS_SYS_VERSION_STUB_LIB}"
    )
    add_dependencies(mts_sys_version_stub mts_sys_version_stub_gen)

    set(_mts_registered_win_srcs "")
    macro(mts_add_win_obj target_name rel_src)
        cmake_parse_arguments(_MOBJ "" "" "LINK;DEFS" ${ARGN})
        add_library(${target_name} OBJECT "${CMAKE_CURRENT_SOURCE_DIR}/${rel_src}")
        target_link_libraries(${target_name} PUBLIC mts_win_cxx_opts ${_MOBJ_LINK})
        if(_MOBJ_DEFS)
            target_compile_definitions(${target_name} PUBLIC ${_MOBJ_DEFS})
        endif()
        list(APPEND _mts_registered_win_srcs "${CMAKE_CURRENT_SOURCE_DIR}/${rel_src}")
        list(APPEND _mts_all_win_obj_targets "${target_name}")
    endmacro()

    set(_mts_all_win_obj_targets "")

    # Core infrastructure modules (6)
    mts_add_win_obj(mts_obj_config        "config.cpp")
    mts_add_win_obj(mts_obj_hook          "hook.cpp")
    mts_add_win_obj(mts_obj_mem_diag      "mem_diag.cpp")
    mts_add_win_obj(mts_obj_topology      "topology.cpp")
    mts_add_win_obj(mts_obj_target_detect "target_detect.cpp")
    mts_add_win_obj(mts_obj_probe         "probe.cpp")

    # Stellaris v4.6.2 "Corona Borealis" (9281) modules (28 translation units)
    mts_add_win_obj(mts_obj_opt_distmatrix        "opt_distmatrix.cpp")
    mts_add_win_obj(mts_obj_opt_allocator         "opt_allocator.cpp" LINK mts_mimalloc_headers)
    mts_add_win_obj(mts_obj_opt_scheduler         "opt_scheduler.cpp")
    mts_add_win_obj(mts_obj_opt_ai                "opt_ai.cpp")
    mts_add_win_obj(mts_obj_opt_daily             "opt_daily.cpp")
    mts_add_win_obj(mts_obj_opt_micro             "opt_micro.cpp")
    mts_add_win_obj(mts_obj_opt_s4_daily          "opt_s4_daily.cpp")
    mts_add_win_obj(mts_obj_opt_s4_micro          "opt_s4_micro.cpp")
    mts_add_win_obj(mts_obj_opt_s4_ai             "opt_s4_ai.cpp")
    mts_add_win_obj(mts_obj_opt_s5_daily          "opt_s5_daily.cpp")
    mts_add_win_obj(mts_obj_opt_s6_render         "opt_s6_render.cpp")
    mts_add_win_obj(mts_obj_opt_s7m_species_ethic "opt_s7m_species_ethic.cpp")
    mts_add_win_obj(mts_obj_opt_s7m_army          "opt_s7m_army.cpp")
    mts_add_win_obj(mts_obj_opt_s7m_colony        "opt_s7m_colony.cpp")
    mts_add_win_obj(mts_obj_opt_s7m_border        "opt_s7m_border.cpp")
    mts_add_win_obj(mts_obj_opt_s7_monthly        "opt_s7_monthly.cpp")
    mts_add_win_obj(mts_obj_opt_s7_interior       "opt_s7_interior.cpp")
    mts_add_win_obj(mts_obj_opt_s7_popmod         "opt_s7_popmod.cpp")
    mts_add_win_obj(mts_obj_opt_s8a_popmod_lazy   "opt_s8a_popmod_lazy.cpp")
    mts_add_win_obj(mts_obj_opt_s8b_fleet_serial  "opt_s8b_fleet_serial.cpp")
    mts_add_win_obj(mts_obj_opt_s8c_pop_daily     "opt_s8c_pop_daily.cpp")
    mts_add_win_obj(mts_obj_opt_s8d_storm_vis     "opt_s8d_storm_vis.cpp")
    mts_add_win_obj(mts_obj_opt_s8_daily          "opt_s8_daily.cpp")
    mts_add_win_obj(mts_obj_opt_s9a_phase4_fleet  "opt_s9a_phase4_fleet.cpp")
    mts_add_win_obj(mts_obj_opt_s9b_weapon_target "opt_s9b_weapon_target.cpp")
    mts_add_win_obj(mts_obj_opt_s9c_ship_dmgmath  "opt_s9c_ship_dmgmath.cpp")
    mts_add_win_obj(mts_obj_opt_s9d_sys3d_render  "opt_s9d_sys3d_render.cpp")
    mts_add_win_obj(mts_obj_opt_s9_combat         "opt_s9_combat.cpp")
    mts_add_win_obj(mts_obj_opt_e11_dynflag_shortstr "opt_e11_dynflag_shortstr.cpp")
    mts_add_win_obj(mts_obj_opt_mesh_dyn_cb       "opt_mesh_dyn_cb.cpp")
    mts_add_win_obj(mts_obj_opt_mesh_pipeline     "opt_mesh_pipeline.cpp")
    mts_add_win_obj(mts_obj_opt_mesh_instance     "opt_mesh_instance.cpp")
    mts_add_win_obj(mts_obj_opt_j6_b38030_ro_mod_lookup "opt_j6_b38030_ro_mod_lookup.cpp")
    mts_add_win_obj(mts_obj_opt_trail_vb          "opt_trail_vb.cpp")
    mts_add_win_obj(mts_obj_opt_particle_vb_stream "opt_particle_vb_stream.cpp")
    mts_add_win_obj(mts_obj_opt_particle_update   "opt_particle_update.cpp")

    # Render Pipeline V2 modules (7 translation units, v4.6.2 9281 single-player gated)
    mts_add_win_obj(mts_obj_rv2_gpu_scene          "render_v2/gpu_scene/rv2_gpu_scene.cpp")
    mts_add_win_obj(mts_obj_rv2_gpu_fx             "render_v2/gpu_fx/rv2_gpu_fx.cpp")
    mts_add_win_obj(mts_obj_rv2_midtick_scheduler  "render_v2/pipeline/rv2_midtick_scheduler.cpp")
    mts_add_win_obj(mts_obj_rv2_pipeline_ctrl      "render_v2/pipeline/rv2_pipeline_controller.cpp")
    mts_add_win_obj(mts_obj_rv2_scene_bridge       "render_v2/bridge/rv2_scene_bridge.cpp")
    mts_add_win_obj(mts_obj_rv2_fx_bridge          "render_v2/bridge/rv2_fx_bridge.cpp")
    mts_add_win_obj(mts_obj_rv2_pipeline_bridge    "render_v2/bridge/rv2_pipeline_bridge.cpp")

    # Stellaris v3.14.1592653 "Circinus" (b9c5) modules (10 translation units)
    mts_add_win_obj(mts_obj_v314_dispatch       "v314/v314_dispatch.cpp"       LINK mts_mimalloc_headers DEFS MTS_ENABLE_V314_MODULES)
    mts_add_win_obj(mts_obj_opt_v314_allocator  "v314/opt_v314_allocator.cpp"  LINK mts_mimalloc_headers DEFS MTS_ENABLE_V314_MODULES)
    mts_add_win_obj(mts_obj_opt_v314_fastmath   "v314/opt_v314_fastmath.cpp"   DEFS MTS_ENABLE_V314_MODULES)
    mts_add_win_obj(mts_obj_opt_v314_distmatrix "v314/opt_v314_distmatrix.cpp" DEFS MTS_ENABLE_V314_MODULES)
    mts_add_win_obj(mts_obj_opt_v314_scheduler  "v314/opt_v314_scheduler.cpp"  DEFS MTS_ENABLE_V314_MODULES)
    mts_add_win_obj(mts_obj_opt_v314_ai         "v314/opt_v314_ai.cpp"         DEFS MTS_ENABLE_V314_MODULES)
    mts_add_win_obj(mts_obj_opt_v314_daily      "v314/opt_v314_daily.cpp"      DEFS MTS_ENABLE_V314_MODULES)
    mts_add_win_obj(mts_obj_opt_v314_micro      "v314/opt_v314_micro.cpp"      DEFS MTS_ENABLE_V314_MODULES)
    mts_add_win_obj(mts_obj_opt_v314_pops_trade "v314/opt_v314_pops_trade.cpp" DEFS MTS_ENABLE_V314_MODULES)
    mts_add_win_obj(mts_obj_opt_v314_render     "v314/opt_v314_render.cpp"     DEFS MTS_ENABLE_V314_MODULES)
    mts_add_win_obj(mts_obj_opt_v314_e11_dynflag_shortstr "v314/opt_v314_e11_dynflag_shortstr.cpp" DEFS MTS_ENABLE_V314_MODULES)

    set(_mts_dllmain_cpp "${CMAKE_CURRENT_SOURCE_DIR}/dllmain.cpp")
    list(APPEND _mts_registered_win_srcs "${_mts_dllmain_cpp}")

    # Verify no .cpp file in mt/src, mt/src/v314, or mt/src/render_v2 was omitted from CMake
    file(GLOB _mts_disk_win_srcs CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/*.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/v314/*.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/render_v2/*/*.cpp"
    )
    foreach(_disk_src IN LISTS _mts_disk_win_srcs)
        if(NOT "${_disk_src}" IN_LIST _mts_registered_win_srcs)
            message(FATAL_ERROR
                "Unregistered Windows C++ source file '${_disk_src}' is missing from mt/src/CMakeLists.txt!"
            )
        endif()
    endforeach()

    # Universal Windows x64 proxy DLL (stellaris_mt.dll; installed as version.dll)
    add_library(stellaris_mt SHARED "${_mts_dllmain_cpp}")
    target_compile_definitions(stellaris_mt PRIVATE
        MTS_ENABLE_OPT_AI
        MTS_ENABLE_OPT_DAILY
        MTS_ENABLE_OPT_MICRO
        MTS_ENABLE_OPT_S4_DAILY
        MTS_ENABLE_OPT_S4_MICRO
        MTS_ENABLE_OPT_S4_AI
        MTS_ENABLE_OPT_S5_DAILY
        MTS_ENABLE_OPT_S6_RENDER
        MTS_ENABLE_OPT_S7_MONTHLY
        MTS_ENABLE_OPT_S7_INTERIOR
        MTS_ENABLE_OPT_S7_POPMOD
        MTS_ENABLE_OPT_S8_DAILY
        MTS_ENABLE_OPT_S9_COMBAT
        MTS_ENABLE_OPT_E11_DYNFLAG_SHORTSTR
        MTS_ENABLE_OPT_MESH_DYN_CB
        MTS_ENABLE_OPT_MESH_PIPELINE
        MTS_ENABLE_OPT_MESH_INSTANCE
        MTS_ENABLE_OPT_J6_B38030_RO_MOD_LOOKUP
        MTS_ENABLE_OPT_TRAIL_VB
        MTS_ENABLE_OPT_PARTICLE_VB_STREAM
        MTS_ENABLE_OPT_PARTICLE_UPDATE
        MTS_ENABLE_RENDER_V2
        MTS_ENABLE_V314_MODULES
    )
    target_link_libraries(stellaris_mt PRIVATE
        mts_win_cxx_opts
        mts_obj_trampoline
        ${_mts_all_win_obj_targets}
        mts_mimalloc
        mts_sys_version_stub
        kernel32
        user32
        advapi32
        bcrypt
    )
    target_link_options(stellaris_mt PRIVATE
        "/DEF:${MTS_VERSION_PROXY_DEF}"
        "/PDBALTPATH:%_PDB%"
    )
    set_property(TARGET stellaris_mt APPEND PROPERTY LINK_DEPENDS
        "${MTS_SYS_VERSION_STUB_LIB}"
        "${MTS_VERSION_PROXY_DEF}"
    )
    set_target_properties(stellaris_mt PROPERTIES
        OUTPUT_NAME "stellaris_mt"
        PREFIX ""
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
        ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib"
        PDB_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )

elseif(APPLE)
    set(MTS_MACOS_ENTRY_SRC "${CMAKE_CURRENT_SOURCE_DIR}/macos/mac_entry.cpp")
    set(MTS_MACOS_NON_ENTRY_SRCS
        "${CMAKE_CURRENT_SOURCE_DIR}/macos/mac_config.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/macos/mac_hook.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/macos/mac_topology.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/macos/opt_mac_ai.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/macos/opt_mac_daily_micro.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/macos/opt_mac_distmatrix.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/macos/opt_mac_popmod.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/macos/opt_mac_render.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/macos/opt_mac_scheduler.cpp"
    )

    set(_mts_expected_mac_srcs ${MTS_MACOS_NON_ENTRY_SRCS} "${MTS_MACOS_ENTRY_SRC}")
    foreach(_mac_src IN LISTS _mts_expected_mac_srcs)
        if(NOT EXISTS "${_mac_src}")
            message(FATAL_ERROR "Missing expected macOS source file: ${_mac_src}")
        endif()
    endforeach()

    file(GLOB _mts_disk_mac_srcs CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/macos/*.cpp")
    foreach(_disk_mac_src IN LISTS _mts_disk_mac_srcs)
        if(NOT "${_disk_mac_src}" IN_LIST _mts_expected_mac_srcs)
            message(FATAL_ERROR
                "Unregistered macOS C++ source file '${_disk_mac_src}' is missing from mt/src/CMakeLists.txt!"
            )
        endif()
    endforeach()

    # 1. Production dylib compiled with hidden symbol visibility (-fvisibility=hidden)
    add_library(stellaris_mt SHARED
        ${MTS_MACOS_NON_ENTRY_SRCS}
        "${MTS_MACOS_ENTRY_SRC}"
    )
    target_include_directories(stellaris_mt PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/macos"
        "${CMAKE_CURRENT_SOURCE_DIR}/../sdk/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/../sdk/generated"
    )
    target_compile_options(stellaris_mt PRIVATE
        ${MTS_MACOS_COMMON_COMPILE_OPTIONS}
        -fvisibility=hidden
    )
    target_link_options(stellaris_mt PRIVATE
        ${MTS_MACOS_COMMON_LINK_OPTIONS}
    )
    target_link_libraries(stellaris_mt PRIVATE
        ${MTS_MACOS_COMMON_LINK_LIBRARIES}
    )
    set_target_properties(stellaris_mt PROPERTIES
        OUTPUT_NAME "stellaris_mt"
        LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
        MACOSX_RPATH ON
        INSTALL_NAME_DIR "@rpath"
        BUILD_WITH_INSTALL_NAME ON
    )

    # 2. Separate test object library excluding mac_entry.cpp and compiled with default symbol visibility
    add_library(mts_mac_test_objs OBJECT ${MTS_MACOS_NON_ENTRY_SRCS})
    target_include_directories(mts_mac_test_objs PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/macos"
        "${CMAKE_CURRENT_SOURCE_DIR}/../sdk/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/../sdk/generated"
    )
    target_compile_options(mts_mac_test_objs PUBLIC ${MTS_MACOS_COMMON_COMPILE_OPTIONS})
endif()
