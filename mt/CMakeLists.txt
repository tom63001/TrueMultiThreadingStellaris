find_package(Python3 COMPONENTS Interpreter REQUIRED)

add_custom_target(validate_abi
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/validate_abi.py"
    WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}"
    COMMENT "Validating Clausewitz/Stellaris ABI JSON manifests"
    VERBATIM
)

add_custom_target(generate_sdk
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_sdk.py" --write
    WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}"
    COMMENT "Generating deterministic C++20 SDK layout headers"
    VERBATIM
)

add_custom_target(check_generated_sdk
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_sdk.py" --check
    WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}"
    COMMENT "Checking committed C++20 SDK headers match deterministic codegen"
    VERBATIM
)

if(WIN32)
    set(MTS_PHASE15_PLATFORM "win64")
elseif(APPLE)
    set(MTS_PHASE15_PLATFORM "macos-arm64")
endif()

set(MTS_CLANG_EXTRACTOR "" CACHE FILEPATH
    "Optional path to mts_clang_extractor binary for Phase 1.5 dual-track verifier reconciliation"
)
set(MTS_CLANG_RESOURCE_DIR "" CACHE PATH
    "Optional Clang builtin resource-dir override for Phase 1.5 dual-track verifier reconciliation"
)

if(MTS_CLANG_EXTRACTOR)
    set(_mts_phase15_extra_args)
    if(MTS_CLANG_RESOURCE_DIR)
        list(APPEND _mts_phase15_extra_args --resource-dir "${MTS_CLANG_RESOURCE_DIR}")
    endif()
    add_custom_target(reconcile_phase15_verifiers
        COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/reconcile_verifiers.py"
            --repo-root "${PROJECT_SOURCE_DIR}"
            --platform "${MTS_PHASE15_PLATFORM}"
            --compile-commands "${CMAKE_BINARY_DIR}/compile_commands.json"
            --clang-extractor "${MTS_CLANG_EXTRACTOR}"
            --out-dir "${CMAKE_BINARY_DIR}/phase15_reports"
            --enforce-mandatory
            ${_mts_phase15_extra_args}
        WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}"
        COMMENT "Running Phase 1.5 dual-track verifier reconciliation (${MTS_PHASE15_PLATFORM})"
        VERBATIM
    )
else()
    add_custom_target(reconcile_phase15_verifiers
        COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/bootstrap_llvm_sdk.py"
            --build-dir "${CMAKE_BINARY_DIR}/phase15_reports/clang_extractor_build"
        COMMAND "${Python3_EXECUTABLE}" -B -c
            "import pathlib,subprocess,sys; b=pathlib.Path(sys.argv[1]); hits=sorted(b.rglob('mts_clang_extractor'+sys.argv[2])); assert hits, f'mts_clang_extractor not found in {b}'; sys.exit(subprocess.call([sys.executable,'-B',sys.argv[3],'--repo-root',sys.argv[4],'--platform',sys.argv[5],'--compile-commands',sys.argv[6],'--clang-extractor',str(hits[0]),'--out-dir',sys.argv[7],'--enforce-mandatory']))"
            "${CMAKE_BINARY_DIR}/phase15_reports/clang_extractor_build"
            "${CMAKE_EXECUTABLE_SUFFIX}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/reconcile_verifiers.py"
            "${PROJECT_SOURCE_DIR}"
            "${MTS_PHASE15_PLATFORM}"
            "${CMAKE_BINARY_DIR}/compile_commands.json"
            "${CMAKE_BINARY_DIR}/phase15_reports"
        WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}"
        COMMENT "Bootstrapping pinned LLVM 22.1.8 & running Phase 1.5 dual-track verifier reconciliation (${MTS_PHASE15_PLATFORM})"
        VERBATIM
    )
endif()

add_subdirectory(src)

if(WIN32)
    add_subdirectory(tools)
endif()

add_subdirectory(test)

if(WIN32)
    # Install end-user bundle:
    #   version.dll      <- byte-for-byte copy of internal stellaris_mt.dll
    #   stellaris_mt.ini <- byte-for-byte copy of mt/dist/stellaris_mt.ini.example
    install(
        FILES "$<TARGET_FILE:stellaris_mt>"
        DESTINATION "."
        RENAME "version.dll"
    )
    install(
        FILES "${CMAKE_CURRENT_SOURCE_DIR}/dist/stellaris_mt.ini.example"
        DESTINATION "."
        RENAME "stellaris_mt.ini"
    )
elseif(APPLE)
    # Install macOS arm64 end-user stage files preserving exact Mach-O signature & @rpath install_name
    install(
        FILES "$<TARGET_FILE:stellaris_mt>"
        DESTINATION "."
        PERMISSIONS
            OWNER_READ OWNER_WRITE OWNER_EXECUTE
            GROUP_READ GROUP_EXECUTE
            WORLD_READ WORLD_EXECUTE
    )
    install(
        FILES "${CMAKE_CURRENT_SOURCE_DIR}/dist/stellaris_mt_macos.ini.example"
        DESTINATION "."
        RENAME "stellaris_mt.ini"
    )
endif()
