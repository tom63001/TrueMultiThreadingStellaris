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
