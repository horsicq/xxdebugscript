add_executable(xxdebugscript_api_hook_callback_tests test_api_hook_callbacks.c)
target_link_libraries(xxdebugscript_api_hook_callback_tests PRIVATE xxdebugscript::xxdebugscript)
target_compile_features(xxdebugscript_api_hook_callback_tests PRIVATE c_std_11)
add_test(NAME xxdebugscript_api_hook_callbacks COMMAND xxdebugscript_api_hook_callback_tests)
add_executable(xxdebugscript_dotnet_api_tests test_dotnet_api.c)
target_link_libraries(xxdebugscript_dotnet_api_tests PRIVATE xxdebugscript::xxdebugscript)
target_compile_features(xxdebugscript_dotnet_api_tests PRIVATE c_std_11)
add_test(NAME xxdebugscript_dotnet_api COMMAND xxdebugscript_dotnet_api_tests)
add_executable(xxdebugscript_resources_tests test_resources.c)
target_link_libraries(xxdebugscript_resources_tests PRIVATE xxdebugscript::xxdebugscript)
target_compile_features(xxdebugscript_resources_tests PRIVATE c_std_17)
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/resources-run")
add_test(NAME xxdebugscript_resources COMMAND xxdebugscript_resources_tests)
set_tests_properties(xxdebugscript_resources PROPERTIES
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/resources-run" TIMEOUT 30)
add_executable(xxdebugscript_debugger_memory_tests test_debugger_memory.c)
target_link_libraries(xxdebugscript_debugger_memory_tests PRIVATE xxdebugscript::xxdebugscript)
target_compile_features(xxdebugscript_debugger_memory_tests PRIVATE c_std_17)
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/debugger-memory-run")
add_test(NAME xxdebugscript_debugger_memory COMMAND xxdebugscript_debugger_memory_tests)
set_tests_properties(xxdebugscript_debugger_memory PROPERTIES
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/debugger-memory-run" TIMEOUT 30)
add_executable(xxdebugscript_write_then_exec_tests test_write_then_exec.c)
target_link_libraries(xxdebugscript_write_then_exec_tests PRIVATE xxdebugscript::xxdebugscript)
target_compile_features(xxdebugscript_write_then_exec_tests PRIVATE c_std_11)
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/write-then-exec-run")
add_test(NAME xxdebugscript_write_then_exec COMMAND xxdebugscript_write_then_exec_tests)
set_tests_properties(xxdebugscript_write_then_exec PROPERTIES
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/write-then-exec-run" TIMEOUT 30)
add_executable(xxdebugscript_dotnet_eh_span_tests test_dotnet_eh_span.c)
target_link_libraries(xxdebugscript_dotnet_eh_span_tests PRIVATE xxdebugscript::xxdebugscript xxfclib::xxfclib)
target_compile_features(xxdebugscript_dotnet_eh_span_tests PRIVATE c_std_11)
add_test(NAME xxdebugscript_dotnet_eh_span COMMAND xxdebugscript_dotnet_eh_span_tests)
add_executable(xxdebugscript_dotnet_metadata_helpers_tests test_dotnet_metadata_helpers.c)
target_link_libraries(xxdebugscript_dotnet_metadata_helpers_tests PRIVATE xxdebugscript::xxdebugscript xxfclib::xxfclib)
target_compile_features(xxdebugscript_dotnet_metadata_helpers_tests PRIVATE c_std_17)
add_test(NAME xxdebugscript_dotnet_metadata_helpers COMMAND xxdebugscript_dotnet_metadata_helpers_tests)
add_executable(xxdebugscript_dotnet_cil_tests test_dotnet_native_cil.c
    ../src/xxdebugscript_dotnet.c ../src/xxdebugscript_dotnet_cil.c ../src/xxdebugscript_resources.c)
target_link_libraries(xxdebugscript_dotnet_cil_tests PRIVATE xxfclib::xxfclib)
if(NOT WIN32)
    target_link_libraries(xxdebugscript_dotnet_cil_tests PRIVATE m)
endif()
target_compile_features(xxdebugscript_dotnet_cil_tests PRIVATE c_std_11)
add_test(NAME xxdebugscript_dotnet_cil COMMAND xxdebugscript_dotnet_cil_tests)
if(EXISTS "${XXDEBUGSCRIPT_XXFCLIB_SOURCE_DIR}/tests/test_dotnet_primitives.c")
    add_executable(xxdebugscript_dotnet_primitives_tests
        "${XXDEBUGSCRIPT_XXFCLIB_SOURCE_DIR}/tests/test_dotnet_primitives.c")
    target_link_libraries(xxdebugscript_dotnet_primitives_tests PRIVATE xxfclib::xxfclib)
    target_compile_features(xxdebugscript_dotnet_primitives_tests PRIVATE c_std_11)
    add_test(NAME xxdebugscript_dotnet_primitives COMMAND xxdebugscript_dotnet_primitives_tests)
endif()
add_executable(xxdebugscript_pe_exports_tests test_pe_exports.c ../src/xxdebugscript_pe_exports.c)
target_include_directories(xxdebugscript_pe_exports_tests PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../src" "${CMAKE_CURRENT_SOURCE_DIR}/../include")
target_compile_features(xxdebugscript_pe_exports_tests PRIVATE c_std_11)
add_test(NAME xxdebugscript_pe_exports COMMAND xxdebugscript_pe_exports_tests)
add_executable(xxdebugscript_pe_metadata_tests test_pe_metadata.c)
target_link_libraries(xxdebugscript_pe_metadata_tests PRIVATE xxdebugscript::xxdebugscript)
target_compile_features(xxdebugscript_pe_metadata_tests PRIVATE c_std_17)
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/pe-metadata-run")
add_test(NAME xxdebugscript_pe_metadata COMMAND xxdebugscript_pe_metadata_tests)
set_tests_properties(xxdebugscript_pe_metadata PROPERTIES
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/pe-metadata-run" TIMEOUT 30)

if((XXDEBUGSCRIPT_WITH_XXDEBUG OR XXDEBUGSCRIPT_WITH_XXEMUL) AND NOT IS_DIRECTORY "${XXDEBUGSCRIPT_FIXTURE_DIR}")
    message(FATAL_ERROR "Set XXDEBUGSCRIPT_FIXTURE_DIR to the xxdebug tests/fixtures/bin directory.")
endif()

if(XXDEBUGSCRIPT_WITH_XXDEBUG AND XXDEBUG_WITH_EMUL AND TARGET xxdebugscript_cli)
    find_package(Python3 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND AND XXDEBUGSCRIPT_WITH_XXEMUL AND
       EXISTS "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/owned_pe_child_fixture.py" AND
       EXISTS "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/owned_pe_dialog_fixture.py")
        add_executable(xxdebugscript_emul_segment_bases_tests test_emul_segment_bases.c)
        target_link_libraries(xxdebugscript_emul_segment_bases_tests PRIVATE xxdebug::xxdebug)
        add_test(NAME xxdebugscript_api_hooks_integration
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/test_api_hooks_integration.py"
                --cli $<TARGET_FILE:xxdebugscript_cli>
                --work "${CMAKE_CURRENT_BINARY_DIR}/api-hooks-integration"
                --fixture-dir "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests"
                --segment-test $<TARGET_FILE:xxdebugscript_emul_segment_bases_tests>)
        set_tests_properties(xxdebugscript_api_hooks_integration PROPERTIES TIMEOUT 180)
    endif()
    if(Python3_Interpreter_FOUND AND XXDEBUGSCRIPT_WITH_XXEMUL AND
       EXISTS "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/owned_pe_tls_fixture.py")
        add_test(NAME xxdebugscript_tls_callback_breakpoints
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/test_tls_callback_breakpoints.py"
                --cli $<TARGET_FILE:xxdebugscript_cli>
                --work "${CMAKE_CURRENT_BINARY_DIR}/tls-callback-breakpoints"
                --generator "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/owned_pe_tls_fixture.py")
        set_tests_properties(xxdebugscript_tls_callback_breakpoints PROPERTIES TIMEOUT 120)
    endif()
    if(Python3_Interpreter_FOUND AND TARGET xxdebugscript_cli AND
       EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_restore_section_table.py")
        add_test(NAME xxdebugscript_restore_section_table
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/test_restore_section_table.py"
                --cli $<TARGET_FILE:xxdebugscript_cli>
                --work "${CMAKE_CURRENT_BINARY_DIR}/restore-section-table")
        set_tests_properties(xxdebugscript_restore_section_table PROPERTIES TIMEOUT 120)
    endif()
    set(XXDEBUGSCRIPT_DOS_PACKER_MANIFEST "" CACHE FILEPATH
        "Optional external SHA-256 corpus manifest for DOS COM/MZ packer roundtrips")
    if(Python3_Interpreter_FOUND AND XXDEBUGSCRIPT_DOS_PACKER_MANIFEST)
        add_test(NAME xxdebugscript_dos_packers_roundtrip
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/dos_packers_roundtrip.py"
                --cli $<TARGET_FILE:xxdebugscript_cli>
                --manifest "${XXDEBUGSCRIPT_DOS_PACKER_MANIFEST}"
                --samples "${CMAKE_CURRENT_SOURCE_DIR}/.."
                --output "${CMAKE_CURRENT_BINARY_DIR}/dos-packers-roundtrip")
        set_tests_properties(xxdebugscript_dos_packers_roundtrip PROPERTIES TIMEOUT 1200)
    endif()
    set(XXDEBUGSCRIPT_WINDOWS_PACKER_FIXTURE_DIR "" CACHE PATH
        "Optional external Windows packer corpus for the 22-family roundtrip test")
    if(Python3_Interpreter_FOUND AND XXDEBUGSCRIPT_WINDOWS_PACKER_FIXTURE_DIR)
        add_test(NAME xxdebugscript_windows_packers_roundtrip
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/windows_packers_roundtrip.py"
                --cli $<TARGET_FILE:xxdebugscript_cli>
                --fixtures "${XXDEBUGSCRIPT_WINDOWS_PACKER_FIXTURE_DIR}"
                --output "${CMAKE_CURRENT_BINARY_DIR}/windows-packers-roundtrip")
        set_tests_properties(xxdebugscript_windows_packers_roundtrip PROPERTIES TIMEOUT 1200)
    endif()
    find_program(XXDEBUGSCRIPT_UPX_EXECUTABLE upx)
    find_program(XXDEBUGSCRIPT_DLL_UPX_EXECUTABLE upx
        DOC "Existing UPX 5.2.1+ for genuine PE32/PE32+ DLL roundtrips")
    if(Python3_Interpreter_FOUND AND XXDEBUGSCRIPT_WITH_XXEMUL AND
       XXDEBUGSCRIPT_DLL_UPX_EXECUTABLE AND
       EXISTS "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/owned_pe_tls_fixture.py")
        execute_process(COMMAND "${XXDEBUGSCRIPT_DLL_UPX_EXECUTABLE}" --version
            OUTPUT_VARIABLE _dll_upx_version_output ERROR_QUIET)
        string(REGEX MATCH "upx ([0-9]+\\.[0-9]+\\.[0-9]+)" _dll_upx_version_match "${_dll_upx_version_output}")
        set(_dll_upx_version "${CMAKE_MATCH_1}")
        if(_dll_upx_version_match AND _dll_upx_version VERSION_GREATER_EQUAL "5.2.1")
            add_test(NAME xxdebugscript_upx_dll_roundtrip
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/test_upx_dll_roundtrip.py"
                    --cli $<TARGET_FILE:xxdebugscript_cli>
                    --script "${CMAKE_CURRENT_SOURCE_DIR}/../debugscripts/PE/packer_UPX_win.ds"
                    --upx "${XXDEBUGSCRIPT_DLL_UPX_EXECUTABLE}"
                    --tls-fixture-source "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/owned_pe_tls_fixture.py"
                    --output "${CMAKE_CURRENT_BINARY_DIR}/upx-dll-roundtrip")
            set_tests_properties(xxdebugscript_upx_dll_roundtrip PROPERTIES TIMEOUT 360)
        else()
            message(STATUS "Windows DLL roundtrip needs UPX 5.2.1+: set XXDEBUGSCRIPT_DLL_UPX_EXECUTABLE")
        endif()
    endif()
    if(Python3_Interpreter_FOUND AND XXDEBUGSCRIPT_UPX_EXECUTABLE)
        add_executable(xxdebugscript_upx_debugger_tests test_upx_roundtrip.c)
        target_link_libraries(xxdebugscript_upx_debugger_tests PRIVATE xxdebug::xxdebug)
        target_compile_features(xxdebugscript_upx_debugger_tests PRIVATE c_std_11)
        set(_upx_adapters debugger)
        if(XXDEBUGSCRIPT_WITH_XXEMUL)
            list(APPEND _upx_adapters direct)
        endif()
        add_test(NAME xxdebugscript_upx_roundtrip
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/upx_roundtrip.py"
                --cli $<TARGET_FILE:xxdebugscript_cli>
                --debugger-helper $<TARGET_FILE:xxdebugscript_upx_debugger_tests>
                --sample "${CMAKE_CURRENT_SOURCE_DIR}/../debugscripts/PE/packer_UPX_win.ds"
                --fixtures "${XXDEBUGSCRIPT_FIXTURE_DIR}"
                --upx "${XXDEBUGSCRIPT_UPX_EXECUTABLE}"
                --output "${CMAKE_CURRENT_BINARY_DIR}/upx-roundtrip"
                --adapters ${_upx_adapters})
        set_tests_properties(xxdebugscript_upx_roundtrip PROPERTIES TIMEOUT 360)

        add_test(NAME xxdebugscript_upx_options
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/upx_options.py"
                --cli $<TARGET_FILE:xxdebugscript_cli>
                --debugger-helper $<TARGET_FILE:xxdebugscript_upx_debugger_tests>
                --sample "${CMAKE_CURRENT_SOURCE_DIR}/../debugscripts/PE/packer_UPX_win.ds"
                --fixtures "${XXDEBUGSCRIPT_FIXTURE_DIR}"
                --upx "${XXDEBUGSCRIPT_UPX_EXECUTABLE}"
                --output "${CMAKE_CURRENT_BINARY_DIR}/upx-options"
                --adapters ${_upx_adapters})
        set_tests_properties(xxdebugscript_upx_options PROPERTIES TIMEOUT 360)

        add_executable(xxdebugscript_upx_linux_debugger_tests test_upx_linux_roundtrip.c)
        target_link_libraries(xxdebugscript_upx_linux_debugger_tests PRIVATE xxdebug::xxdebug)
        target_compile_features(xxdebugscript_upx_linux_debugger_tests PRIVATE c_std_11)
        add_test(NAME xxdebugscript_upx_linux_roundtrip
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/upx_linux_roundtrip.py"
                --cli $<TARGET_FILE:xxdebugscript_cli>
                --debugger-helper $<TARGET_FILE:xxdebugscript_upx_linux_debugger_tests>
                --sample "${CMAKE_CURRENT_SOURCE_DIR}/../debugscripts/ELF/packer_UPX_linux.ds"
                --upx "${XXDEBUGSCRIPT_UPX_EXECUTABLE}"
                --output "${CMAKE_CURRENT_BINARY_DIR}/upx-linux-roundtrip"
                --adapters ${_upx_adapters})
        set_tests_properties(xxdebugscript_upx_linux_roundtrip PROPERTIES TIMEOUT 480)

        add_executable(xxdebugscript_upx_linux_arch_debugger_tests test_upx_linux_arch_roundtrip.c)
        target_link_libraries(xxdebugscript_upx_linux_arch_debugger_tests PRIVATE xxdebug::xxdebug)
        target_compile_features(xxdebugscript_upx_linux_arch_debugger_tests PRIVATE c_std_11)
        add_test(NAME xxdebugscript_upx_linux_arch_roundtrip
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/upx_linux_arch_roundtrip.py"
                --cli $<TARGET_FILE:xxdebugscript_cli>
                --debugger-helper $<TARGET_FILE:xxdebugscript_upx_linux_arch_debugger_tests>
                --sample "${CMAKE_CURRENT_SOURCE_DIR}/../debugscripts/ELF/packer_UPX_linux.ds"
                --upx "${XXDEBUGSCRIPT_UPX_EXECUTABLE}"
                --output "${CMAKE_CURRENT_BINARY_DIR}/upx-linux-arch-roundtrip"
                --adapters ${_upx_adapters})
        set_tests_properties(xxdebugscript_upx_linux_arch_roundtrip PROPERTIES TIMEOUT 900)

        add_executable(xxdebugscript_upx_dos_debugger_tests test_upx_dos_roundtrip.c)
        target_link_libraries(xxdebugscript_upx_dos_debugger_tests PRIVATE xxdebug::xxdebug)
        target_compile_features(xxdebugscript_upx_dos_debugger_tests PRIVATE c_std_11)
        add_test(NAME xxdebugscript_upx_dos_roundtrip
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/upx_dos_roundtrip.py"
                --cli $<TARGET_FILE:xxdebugscript_cli>
                --debugger-helper $<TARGET_FILE:xxdebugscript_upx_dos_debugger_tests>
                --com-sample "${CMAKE_CURRENT_SOURCE_DIR}/../debugscripts/COM/packer_UPX_com.ds"
                --mz-sample "${CMAKE_CURRENT_SOURCE_DIR}/../debugscripts/MSDOS/packer_UPX_msdos.ds"
                --upx "${XXDEBUGSCRIPT_UPX_EXECUTABLE}"
                --output "${CMAKE_CURRENT_BINARY_DIR}/upx-dos-roundtrip"
                --adapters ${_upx_adapters})
        set_tests_properties(xxdebugscript_upx_dos_roundtrip PROPERTIES TIMEOUT 600)
        if(EXISTS "${XXDEBUGSCRIPT_FIXTURE_DIR}/test_mz.exe" AND EXISTS "${XXDEBUGSCRIPT_FIXTURE_DIR}/test_mz_upx.exe")
            add_test(NAME xxdebugscript_upx_dos_validation
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/upx_dos_validation.py"
                    --source "${CMAKE_CURRENT_SOURCE_DIR}/.."
                    --cli $<TARGET_FILE:xxdebugscript_cli>
                    --helper $<TARGET_FILE:xxdebugscript_upx_dos_debugger_tests>
                    --legacy-fixtures "${XXDEBUGSCRIPT_FIXTURE_DIR}"
                    --upx "${XXDEBUGSCRIPT_UPX_EXECUTABLE}"
                    --output "${CMAKE_CURRENT_BINARY_DIR}/upx-dos-validation")
            set_tests_properties(xxdebugscript_upx_dos_validation PROPERTIES TIMEOUT 600)
        endif()

        find_program(XXDEBUGSCRIPT_ARM_UPX_EXECUTABLE upx
            DOC "UPX 5.2.1 or newer for Windows ARM32/ARM64 fixture tests")
        if(XXDEBUGSCRIPT_ARM_UPX_EXECUTABLE)
            execute_process(COMMAND "${XXDEBUGSCRIPT_ARM_UPX_EXECUTABLE}" --version
                OUTPUT_VARIABLE _arm_upx_version_output ERROR_QUIET)
            string(REGEX MATCH "upx ([0-9]+\\.[0-9]+\\.[0-9]+)" _arm_upx_version_match "${_arm_upx_version_output}")
            set(_arm_upx_version "${CMAKE_MATCH_1}")
            if(_arm_upx_version VERSION_GREATER_EQUAL "5.2.1")
                set(_arm_legacy_args)
                execute_process(COMMAND "${XXDEBUGSCRIPT_UPX_EXECUTABLE}" --version
                    OUTPUT_VARIABLE _legacy_upx_version_output ERROR_QUIET)
                string(REGEX MATCH "upx ([0-9]+\\.[0-9]+\\.[0-9]+)" _legacy_upx_version_match "${_legacy_upx_version_output}")
                if(_legacy_upx_version_match AND CMAKE_MATCH_1 VERSION_LESS "5.2.1")
                    list(APPEND _arm_legacy_args --old-upx "${XXDEBUGSCRIPT_UPX_EXECUTABLE}")
                endif()
                add_executable(xxdebugscript_upx_arm_debugger_tests test_upx_arm_roundtrip.c)
                target_link_libraries(xxdebugscript_upx_arm_debugger_tests PRIVATE xxdebug::xxdebug)
                target_compile_features(xxdebugscript_upx_arm_debugger_tests PRIVATE c_std_11)
                add_test(NAME xxdebugscript_upx_arm_roundtrip
                    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/upx_arm_roundtrip.py"
                        --cli $<TARGET_FILE:xxdebugscript_cli>
                        --debugger-helper $<TARGET_FILE:xxdebugscript_upx_arm_debugger_tests>
                        --sample "${CMAKE_CURRENT_SOURCE_DIR}/../debugscripts/PE/packer_UPX_win.ds"
                        --upx "${XXDEBUGSCRIPT_ARM_UPX_EXECUTABLE}"
                        ${_arm_legacy_args}
                        --output "${CMAKE_CURRENT_BINARY_DIR}/upx-arm-roundtrip"
                        --adapters ${_upx_adapters})
                set_tests_properties(xxdebugscript_upx_arm_roundtrip PROPERTIES TIMEOUT 480)
            else()
                message(STATUS "Windows ARM roundtrip needs UPX 5.2.1+: set XXDEBUGSCRIPT_ARM_UPX_EXECUTABLE")
            endif()
        endif()
    endif()
endif()

set(XXDEBUGSCRIPT_FREEBSD_UPX_EXECUTABLE "" CACHE FILEPATH
    "Working native FreeBSD UPX producer, such as UPX 3.94 (newer tested releases have a BSD packer linkage error)")
if(XXDEBUGSCRIPT_WITH_XXDEBUG AND XXDEBUG_WITH_EMUL AND TARGET xxdebugscript_cli)
    if(Python3_Interpreter_FOUND AND XXDEBUGSCRIPT_FREEBSD_UPX_EXECUTABLE)
        add_executable(xxdebugscript_upx_freebsd_debugger_tests test_upx_freebsd_roundtrip.c)
        target_link_libraries(xxdebugscript_upx_freebsd_debugger_tests PRIVATE xxdebug::xxdebug)
        target_compile_features(xxdebugscript_upx_freebsd_debugger_tests PRIVATE c_std_11)
        set(_freebsd_upx_adapters debugger)
        if(XXDEBUGSCRIPT_WITH_XXEMUL)
            list(APPEND _freebsd_upx_adapters direct)
        endif()
        add_test(NAME xxdebugscript_upx_freebsd_roundtrip
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/upx_freebsd_roundtrip.py"
                --cli $<TARGET_FILE:xxdebugscript_cli>
                --debugger-helper $<TARGET_FILE:xxdebugscript_upx_freebsd_debugger_tests>
                --sample "${CMAKE_CURRENT_SOURCE_DIR}/../debugscripts/ELF/packer_UPX_freebsd.ds"
                --upx "${XXDEBUGSCRIPT_FREEBSD_UPX_EXECUTABLE}"
                --output "${CMAKE_CURRENT_BINARY_DIR}/upx-freebsd-roundtrip"
                --adapters ${_freebsd_upx_adapters})
        set_tests_properties(xxdebugscript_upx_freebsd_roundtrip PROPERTIES TIMEOUT 600)
    else()
        message(STATUS "FreeBSD UPX roundtrip: set XXDEBUGSCRIPT_FREEBSD_UPX_EXECUTABLE to a working producer (UPX 3.94 validated)")
    endif()
endif()

add_executable(xxdebugscript_target_tests test_target.c)
target_link_libraries(xxdebugscript_target_tests PRIVATE xxdebugscript::xxdebugscript)
target_compile_features(xxdebugscript_target_tests PRIVATE c_std_11)
target_compile_definitions(xxdebugscript_target_tests PRIVATE
    XXDEBUGSCRIPT_WITH_XXDEBUG=$<BOOL:${XXDEBUGSCRIPT_WITH_XXDEBUG}>
    XXDEBUGSCRIPT_WITH_XXEMUL=$<BOOL:${XXDEBUGSCRIPT_WITH_XXEMUL}>)
add_test(NAME xxdebugscript_targets COMMAND xxdebugscript_target_tests "${XXDEBUGSCRIPT_FIXTURE_DIR}")
set_tests_properties(xxdebugscript_targets PROPERTIES TIMEOUT 30)

add_executable(xxdebugscript_options_tests test_options.c)
target_link_libraries(xxdebugscript_options_tests PRIVATE xxdebugscript::xxdebugscript)
target_compile_features(xxdebugscript_options_tests PRIVATE c_std_11)
add_test(NAME xxdebugscript_options COMMAND xxdebugscript_options_tests)
set_tests_properties(xxdebugscript_options PROPERTIES TIMEOUT 30)

add_executable(xxdebugscript_pe_rebuild_tests test_pe_rebuild.c)
target_link_libraries(xxdebugscript_pe_rebuild_tests PRIVATE xxdebugscript::xxdebugscript)
target_compile_features(xxdebugscript_pe_rebuild_tests PRIVATE c_std_11)
if(TARGET xxdebug::xxdebug AND TARGET xxemul::xxemul)
    target_link_libraries(xxdebugscript_pe_rebuild_tests PRIVATE xxdebug::xxdebug xxemul::xxemul)
    target_compile_definitions(xxdebugscript_pe_rebuild_tests PRIVATE PE_REBUILD_NATIVE_REPLAY=1)
endif()
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/pe-rebuild-run")
add_test(NAME xxdebugscript_pe_rebuild COMMAND xxdebugscript_pe_rebuild_tests)
add_executable(xxdebugscript_pe_explicit_imports_tests test_pe_explicit_imports.c)
target_link_libraries(xxdebugscript_pe_explicit_imports_tests PRIVATE xxdebugscript::xxdebugscript)
target_compile_features(xxdebugscript_pe_explicit_imports_tests PRIVATE c_std_11)
if(TARGET xxdebug::xxdebug AND TARGET xxemul::xxemul)
    target_link_libraries(xxdebugscript_pe_explicit_imports_tests PRIVATE xxdebug::xxdebug xxemul::xxemul)
    target_compile_definitions(xxdebugscript_pe_explicit_imports_tests PRIVATE PE_REBUILD_NATIVE_REPLAY=1)
endif()
add_test(NAME xxdebugscript_pe_explicit_imports COMMAND xxdebugscript_pe_explicit_imports_tests)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(xxdebugscript_pe_explicit_imports_tests PRIVATE -Wall -Wextra -Werror)
endif()
set_tests_properties(xxdebugscript_pe_explicit_imports PROPERTIES
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}" TIMEOUT 120)
set_tests_properties(xxdebugscript_pe_rebuild PROPERTIES
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/pe-rebuild-run" TIMEOUT 30)

# The emulator's test sources belong to its development checkout.
if(TARGET xxemul::xxemul AND EXISTS "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_arm_thumb_state.c")
    add_executable(xxdebugscript_arm_thumb_state_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_arm_thumb_state.c")
    target_link_libraries(xxdebugscript_arm_thumb_state_tests PRIVATE xxemul::xxemul)
    target_compile_features(xxdebugscript_arm_thumb_state_tests PRIVATE c_std_11)
    add_test(NAME xxdebugscript_arm_thumb_state COMMAND xxdebugscript_arm_thumb_state_tests)
    set_tests_properties(xxdebugscript_arm_thumb_state PROPERTIES TIMEOUT 30)
    add_executable(xxdebugscript_elf_n64_rebuild_tests test_elf_n64_rebuild.c)
    target_link_libraries(xxdebugscript_elf_n64_rebuild_tests PRIVATE xxdebugscript::xxdebugscript xxemul::xxemul)
    target_compile_features(xxdebugscript_elf_n64_rebuild_tests PRIVATE c_std_11)
    file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/elf-n64-rebuild-run")
    add_test(NAME xxdebugscript_elf_n64_rebuild COMMAND xxdebugscript_elf_n64_rebuild_tests)
    set_tests_properties(xxdebugscript_elf_n64_rebuild PROPERTIES
        WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/elf-n64-rebuild-run" TIMEOUT 30)
    add_executable(xxdebugscript_mips64_cpu_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_mips64.c")
    target_link_libraries(xxdebugscript_mips64_cpu_tests PRIVATE xxemul::xxemul)
    add_test(NAME xxdebugscript_mips64_cpu COMMAND xxdebugscript_mips64_cpu_tests)
    add_executable(xxdebugscript_upx_linux_so_tests test_upx_linux_so.c)
    target_link_libraries(xxdebugscript_upx_linux_so_tests PRIVATE xxemul::xxemul)
    target_compile_features(xxdebugscript_upx_linux_so_tests PRIVATE c_std_11)
    add_executable(xxdebugscript_elf_shared_rebuild_tests test_elf_shared_rebuild.c)
    target_link_libraries(xxdebugscript_elf_shared_rebuild_tests PRIVATE xxdebugscript::xxdebugscript xxemul::xxemul)
    target_compile_features(xxdebugscript_elf_shared_rebuild_tests PRIVATE c_std_11)
    file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/elf-shared-rebuild-run")
    add_test(NAME xxdebugscript_elf_shared_rebuild COMMAND xxdebugscript_elf_shared_rebuild_tests)
    set_tests_properties(xxdebugscript_elf_shared_rebuild PROPERTIES
        WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/elf-shared-rebuild-run" TIMEOUT 30)
    add_executable(xxdebugscript_elf_shared_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_elf_shared.c")
    target_link_libraries(xxdebugscript_elf_shared_tests PRIVATE xxemul::xxemul)
    add_test(NAME xxdebugscript_elf_shared COMMAND xxdebugscript_elf_shared_tests)
    set_tests_properties(xxdebugscript_elf_shared PROPERTIES TIMEOUT 30)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND Python3_Interpreter_FOUND AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64|i[3-6]86)$" AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        add_executable(xxdebugscript_elf_primary_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_elf_primary.c")
        target_link_libraries(xxdebugscript_elf_primary_tests PRIVATE xxemul::xxemul)
        target_compile_features(xxdebugscript_elf_primary_tests PRIVATE c_std_11)
        add_executable(xxdebugscript_linux_auxv_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_linux_auxv.c")
        target_link_libraries(xxdebugscript_linux_auxv_tests PRIVATE xxemul::xxemul)
        target_compile_features(xxdebugscript_linux_auxv_tests PRIVATE c_std_11)
        add_test(NAME xxdebugscript_elf_primary
            COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_elf_primary_tests.py"
                --test $<TARGET_FILE:xxdebugscript_elf_primary_tests>
                --auxv-test $<TARGET_FILE:xxdebugscript_linux_auxv_tests>
                --work "${CMAKE_CURRENT_BINARY_DIR}/elf-primary"
                --compiler "${CMAKE_C_COMPILER}")
        set_tests_properties(xxdebugscript_elf_primary PROPERTIES TIMEOUT 120)
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64|i[3-6]86)$" AND XXDEBUGSCRIPT_WITH_XXDEBUG AND XXDEBUG_WITH_EMUL AND TARGET xxdebugscript_cli AND Python3_Interpreter_FOUND)
        find_program(XXDEBUGSCRIPT_SO_UPX32_EXECUTABLE upx DOC "Trusted UPX 4.2.4 producer for owned Linux i386 shared libraries")
        find_program(XXDEBUGSCRIPT_SO_UPX64_EXECUTABLE upx DOC "Trusted UPX 4.2.4 producer for owned Linux AMD64 shared libraries")
        find_program(XXDEBUGSCRIPT_SO_C_COMPILER gcc DOC "GCC supporting -m32/-m64 -shared -nostdlib")
        set(_so_upx_versions_ok TRUE)
        foreach(_so_upx IN ITEMS "${XXDEBUGSCRIPT_SO_UPX32_EXECUTABLE}" "${XXDEBUGSCRIPT_SO_UPX64_EXECUTABLE}")
            if(EXISTS "${_so_upx}")
                execute_process(COMMAND "${_so_upx}" --version OUTPUT_VARIABLE _so_upx_version_output ERROR_QUIET)
                if(NOT _so_upx_version_output MATCHES "upx 4\\.2\\.4")
                    set(_so_upx_versions_ok FALSE)
                endif()
            else()
                set(_so_upx_versions_ok FALSE)
            endif()
        endforeach()
        if(_so_upx_versions_ok AND XXDEBUGSCRIPT_SO_C_COMPILER)
            add_test(NAME xxdebugscript_upx_linux_so_roundtrip
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/test_upx_linux_so_roundtrip.py"
                    --cli $<TARGET_FILE:xxdebugscript_cli>
                    --helper $<TARGET_FILE:xxdebugscript_upx_linux_so_tests>
                    --samples "${CMAKE_CURRENT_SOURCE_DIR}/.."
                    --upx32 "${XXDEBUGSCRIPT_SO_UPX32_EXECUTABLE}"
                    --upx64 "${XXDEBUGSCRIPT_SO_UPX64_EXECUTABLE}"
                    --compiler "${XXDEBUGSCRIPT_SO_C_COMPILER}"
                    --output "${CMAKE_CURRENT_BINARY_DIR}/upx-linux-so-roundtrip")
            set_tests_properties(xxdebugscript_upx_linux_so_roundtrip PROPERTIES TIMEOUT 900)
        else()
            message(STATUS "ELF .so roundtrip needs the tested UPX 4.2.4 producer and GCC: set XXDEBUGSCRIPT_SO_UPX32_EXECUTABLE/XXDEBUGSCRIPT_SO_UPX64_EXECUTABLE")
        endif()
    endif()
    set(XXDEBUGSCRIPT_SO_ARM_C_COMPILER "" CACHE FILEPATH "Existing ARM Linux GCC cross compiler for owned shared libraries")
    set(XXDEBUGSCRIPT_SO_ARM64_C_COMPILER "" CACHE FILEPATH "Existing AArch64 Linux GCC cross compiler for owned shared libraries")
    find_program(XXDEBUGSCRIPT_SO_ARM_UPX_EXECUTABLE upx DOC "Trusted UPX 4.2.4 for ARM/AArch64 Linux shared-library roundtrips")
    if(XXDEBUGSCRIPT_WITH_XXDEBUG AND XXDEBUG_WITH_EMUL AND TARGET xxdebugscript_cli AND Python3_Interpreter_FOUND AND
       EXISTS "${XXDEBUGSCRIPT_SO_ARM_C_COMPILER}" AND EXISTS "${XXDEBUGSCRIPT_SO_ARM64_C_COMPILER}" AND
       XXDEBUGSCRIPT_SO_ARM_UPX_EXECUTABLE)
        add_executable(xxdebugscript_elf_primary_arm_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_elf_primary_arm.c")
        target_link_libraries(xxdebugscript_elf_primary_arm_tests PRIVATE xxemul::xxemul)
        target_compile_features(xxdebugscript_elf_primary_arm_tests PRIVATE c_std_11)
        add_executable(xxdebugscript_linux_tmpfile_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_linux_tmpfile.c")
        target_link_libraries(xxdebugscript_linux_tmpfile_tests PRIVATE xxemul::xxemul)
        target_compile_features(xxdebugscript_linux_tmpfile_tests PRIVATE c_std_11)
        add_test(NAME xxdebugscript_elf_primary_arm
            COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_elf_primary_arm_tests.py"
                --test $<TARGET_FILE:xxdebugscript_elf_primary_arm_tests>
                --tmpfile-test $<TARGET_FILE:xxdebugscript_linux_tmpfile_tests>
                --work "${CMAKE_CURRENT_BINARY_DIR}/elf-primary-arm"
                --arm-compiler "${XXDEBUGSCRIPT_SO_ARM_C_COMPILER}"
                --arm64-compiler "${XXDEBUGSCRIPT_SO_ARM64_C_COMPILER}")
        set_tests_properties(xxdebugscript_elf_primary_arm PROPERTIES TIMEOUT 180)
        execute_process(COMMAND "${XXDEBUGSCRIPT_SO_ARM_UPX_EXECUTABLE}" --version OUTPUT_VARIABLE _so_arm_upx_version ERROR_QUIET)
        if(_so_arm_upx_version MATCHES "upx 4\\.2\\.4")
            add_test(NAME xxdebugscript_upx_linux_so_arm_roundtrip
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/test_upx_linux_so_roundtrip.py"
                    --cli $<TARGET_FILE:xxdebugscript_cli>
                    --helper $<TARGET_FILE:xxdebugscript_upx_linux_so_tests>
                    --samples "${CMAKE_CURRENT_SOURCE_DIR}/.."
                    --upx32 "${XXDEBUGSCRIPT_SO_ARM_UPX_EXECUTABLE}"
                    --upx64 "${XXDEBUGSCRIPT_SO_ARM_UPX_EXECUTABLE}"
                    --arm-compiler "${XXDEBUGSCRIPT_SO_ARM_C_COMPILER}"
                    --arm64-compiler "${XXDEBUGSCRIPT_SO_ARM64_C_COMPILER}"
                    --architectures arm thumb arm64
                    --output "${CMAKE_CURRENT_BINARY_DIR}/upx-linux-so-arm-roundtrip")
            set_tests_properties(xxdebugscript_upx_linux_so_arm_roundtrip PROPERTIES TIMEOUT 900)
        endif()
    endif()
    set(XXDEBUGSCRIPT_SO_MIPS_C_COMPILER "" CACHE FILEPATH "Existing MIPS Linux GCC cross compiler for big-endian shared libraries")
    set(XXDEBUGSCRIPT_SO_MIPSEL_C_COMPILER "" CACHE FILEPATH "Existing MIPS Linux GCC cross compiler for little-endian shared libraries")
    set(XXDEBUGSCRIPT_SO_MIPS_UPX_EXECUTABLE "" CACHE FILEPATH "Trusted UPX 3.96 producer for MIPS Linux shared-library roundtrips")
    if(XXDEBUGSCRIPT_WITH_XXDEBUG AND XXDEBUG_WITH_EMUL AND TARGET xxdebugscript_cli AND Python3_Interpreter_FOUND AND
       EXISTS "${XXDEBUGSCRIPT_SO_MIPS_C_COMPILER}" AND EXISTS "${XXDEBUGSCRIPT_SO_MIPSEL_C_COMPILER}" AND
       EXISTS "${XXDEBUGSCRIPT_SO_MIPS_UPX_EXECUTABLE}")
        add_executable(xxdebugscript_elf_primary_mips_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_elf_primary_mips.c")
        target_link_libraries(xxdebugscript_elf_primary_mips_tests PRIVATE xxemul::xxemul)
        target_compile_features(xxdebugscript_elf_primary_mips_tests PRIVATE c_std_11)
        add_executable(xxdebugscript_elf_shared_mips_imports_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_elf_shared_mips_imports.c")
        target_link_libraries(xxdebugscript_elf_shared_mips_imports_tests PRIVATE xxemul::xxemul)
        target_compile_features(xxdebugscript_elf_shared_mips_imports_tests PRIVATE c_std_11)
        add_test(NAME xxdebugscript_elf_primary_mips
            COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_elf_primary_mips_tests.py"
                --test $<TARGET_FILE:xxdebugscript_elf_primary_mips_tests>
                --imports-test $<TARGET_FILE:xxdebugscript_elf_shared_mips_imports_tests>
                --work "${CMAKE_CURRENT_BINARY_DIR}/elf-primary-mips"
                --compiler "${XXDEBUGSCRIPT_SO_MIPS_C_COMPILER}")
        set_tests_properties(xxdebugscript_elf_primary_mips PROPERTIES TIMEOUT 180)
        execute_process(COMMAND "${XXDEBUGSCRIPT_SO_MIPS_UPX_EXECUTABLE}" --version OUTPUT_VARIABLE _so_mips_upx_version ERROR_QUIET)
        if(_so_mips_upx_version MATCHES "upx 3[.]96")
            add_test(NAME xxdebugscript_upx_linux_so_mips_roundtrip
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/test_upx_linux_so_roundtrip.py"
                    --cli $<TARGET_FILE:xxdebugscript_cli>
                    --helper $<TARGET_FILE:xxdebugscript_upx_linux_so_tests>
                    --samples "${CMAKE_CURRENT_SOURCE_DIR}/.."
                    --upx32 "${XXDEBUGSCRIPT_SO_MIPS_UPX_EXECUTABLE}"
                    --upx64 "${XXDEBUGSCRIPT_SO_MIPS_UPX_EXECUTABLE}"
                    --mips-compiler "${XXDEBUGSCRIPT_SO_MIPS_C_COMPILER}"
                    --mipsel-compiler "${XXDEBUGSCRIPT_SO_MIPSEL_C_COMPILER}"
                    --architectures mipsel mips
                    --output "${CMAKE_CURRENT_BINARY_DIR}/upx-linux-so-mips-roundtrip")
            set_tests_properties(xxdebugscript_upx_linux_so_mips_roundtrip PROPERTIES TIMEOUT 900)
        else()
            message(STATUS "MIPS ELF .so roundtrip requires the tested UPX 3.96 producer")
        endif()
    endif()
    set(XXDEBUGSCRIPT_SO_MIPS64_C_COMPILER "${XXDEBUGSCRIPT_SO_MIPS_C_COMPILER}" CACHE FILEPATH "Existing MIPS Linux GCC supporting n64 LE/BE shared libraries")
    if(Python3_Interpreter_FOUND AND EXISTS "${XXDEBUGSCRIPT_SO_MIPS64_C_COMPILER}")
        add_executable(xxdebugscript_elf_primary_mips64_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_elf_primary_mips64.c")
        target_link_libraries(xxdebugscript_elf_primary_mips64_tests PRIVATE xxemul::xxemul)
        add_executable(xxdebugscript_linux_mips64_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_linux_mips64.c")
        target_include_directories(xxdebugscript_linux_mips64_tests PRIVATE "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/src")
        target_link_libraries(xxdebugscript_linux_mips64_tests PRIVATE xxemul::xxemul)
        add_test(NAME xxdebugscript_elf_primary_mips64
            COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_elf_primary_mips64_tests.py"
                --test $<TARGET_FILE:xxdebugscript_elf_primary_mips64_tests>
                --kernel-test $<TARGET_FILE:xxdebugscript_linux_mips64_tests>
                --work "${CMAKE_CURRENT_BINARY_DIR}/elf-primary-mips64"
                --compiler "${XXDEBUGSCRIPT_SO_MIPS64_C_COMPILER}")
        set_tests_properties(xxdebugscript_elf_primary_mips64 PROPERTIES TIMEOUT 180)
    endif()
    if(XXDEBUGSCRIPT_WITH_XXDEBUG AND XXDEBUG_WITH_EMUL AND TARGET xxdebugscript_cli)
        add_executable(xxdebugscript_mips64_debugger_tests test_mips64_debugger.c)
        target_link_libraries(xxdebugscript_mips64_debugger_tests PRIVATE xxdebug::xxdebug)
        target_compile_features(xxdebugscript_mips64_debugger_tests PRIVATE c_std_11)
        if(Python3_Interpreter_FOUND AND EXISTS "${XXDEBUGSCRIPT_SO_MIPS64_C_COMPILER}")
            add_test(NAME xxdebugscript_mips64_so_reconstruction
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/test_mips64_so_roundtrip.py"
                    --cli $<TARGET_FILE:xxdebugscript_cli>
                    --helper $<TARGET_FILE:xxdebugscript_upx_linux_so_tests>
                    --debugger-helper $<TARGET_FILE:xxdebugscript_mips64_debugger_tests>
                    --samples "${CMAKE_CURRENT_SOURCE_DIR}/.."
                    --compiler "${XXDEBUGSCRIPT_SO_MIPS64_C_COMPILER}"
                    --output "${CMAKE_CURRENT_BINARY_DIR}/mips64-so-reconstruction")
            set_tests_properties(xxdebugscript_mips64_so_reconstruction PROPERTIES TIMEOUT 300)
        endif()
    endif()
    add_executable(xxdebugscript_dos_cpu_faults_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_dos_cpu_faults.c")
    add_executable(xxdebugscript_x86_tsc_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_x86_tsc.c")
    add_executable(xxdebugscript_x86_descriptor_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_x86_descriptors.c")
    target_link_libraries(xxdebugscript_x86_descriptor_tests PRIVATE xxemul::xxemul xxfclib::xxfclib cdisasm::cdisasm)
    add_test(NAME xxdebugscript_x86_descriptors COMMAND xxdebugscript_x86_descriptor_tests)
    if(XXEMUL_ENABLE_DOTNET)
        add_executable(xxdebugscript_dotnet_pinvoke_metadata_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_dotnet_pinvoke_metadata.c")
        target_link_libraries(xxdebugscript_dotnet_pinvoke_metadata_tests PRIVATE xxemul::xxemul xxfclib::xxfclib)
        add_test(NAME xxdebugscript_dotnet_pinvoke_metadata COMMAND xxdebugscript_dotnet_pinvoke_metadata_tests)
        add_executable(xxdebugscript_dotnet_pinvoke_host_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_dotnet_pinvoke_host.c")
        target_link_libraries(xxdebugscript_dotnet_pinvoke_host_tests PRIVATE xxemul::xxemul)
        if(Python3_Interpreter_FOUND)
            if(NOT (WIN32 AND BUILD_SHARED_LIBS))
                add_executable(xxdebugscript_windows_native_bridge_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_native_bridge.c")
                target_include_directories(xxdebugscript_windows_native_bridge_tests PRIVATE "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/src")
                target_link_libraries(xxdebugscript_windows_native_bridge_tests PRIVATE xxemul::xxemul xxfclib::xxfclib cdisasm::cdisasm)
                add_test(NAME xxdebugscript_windows_native_bridge
                    COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_windows_native_bridge.py"
                        --exe $<TARGET_FILE:xxdebugscript_windows_native_bridge_tests>)
                set_tests_properties(xxdebugscript_windows_native_bridge PROPERTIES TIMEOUT 120)
            endif()
            add_test(NAME xxdebugscript_dotnet_pinvoke_host
                COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_dotnet_pinvoke_host_tests.py"
                    --unit $<TARGET_FILE:xxdebugscript_dotnet_pinvoke_host_tests>
                    --generator "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/owned_pe_pinvoke_fixture.py"
                    --work "${CMAKE_CURRENT_BINARY_DIR}/pinvoke-host")
            add_test(NAME xxdebugscript_pinvoke_bridge_integration
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/test_pinvoke_bridge_integration.py"
                    --cli $<TARGET_FILE:xxdebugscript_cli>
                    --native-generator "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/owned_pe_native_scalar_fixture.py"
                    --managed-generator "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/owned_pe_pinvoke_fixture.py"
                    --work "${CMAKE_CURRENT_BINARY_DIR}/pinvoke-integration")
            set_tests_properties(xxdebugscript_dotnet_pinvoke_host xxdebugscript_pinvoke_bridge_integration PROPERTIES TIMEOUT 180)
        endif()
        add_executable(xxdebugscript_dotnet_pointer_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_dotnet_pointer_tables.c")
        target_link_libraries(xxdebugscript_dotnet_pointer_tests PRIVATE xxemul::xxemul xxfclib::xxfclib)
        add_test(NAME xxdebugscript_dotnet_pointer_tables COMMAND xxdebugscript_dotnet_pointer_tests)
    endif()
    target_link_libraries(xxdebugscript_x86_tsc_tests PRIVATE xxemul::xxemul xxfclib::xxfclib cdisasm::cdisasm)
    add_test(NAME xxdebugscript_x86_tsc COMMAND xxdebugscript_x86_tsc_tests)
    target_link_libraries(xxdebugscript_dos_cpu_faults_tests PRIVATE xxemul::xxemul)
    add_test(NAME xxdebugscript_dos_cpu_faults COMMAND xxdebugscript_dos_cpu_faults_tests)
    set_tests_properties(xxdebugscript_dos_cpu_faults PROPERTIES TIMEOUT 30)
    add_executable(xxdebugscript_dos_exec_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_dos_exec.c")
    target_link_libraries(xxdebugscript_dos_exec_tests PRIVATE xxemul::xxemul xxfclib::xxfclib cdisasm::cdisasm)
    file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/dos-exec-run")
    add_test(NAME xxdebugscript_dos_exec COMMAND xxdebugscript_dos_exec_tests "${CMAKE_CURRENT_BINARY_DIR}/dos-exec-run")
    set_tests_properties(xxdebugscript_dos_exec PROPERTIES TIMEOUT 30
        WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/dos-exec-run")
    add_executable(xxdebugscript_dos_irq0_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_dos_irq0.c")
    target_link_libraries(xxdebugscript_dos_irq0_tests PRIVATE xxemul::xxemul)
    add_test(NAME xxdebugscript_dos_irq0 COMMAND xxdebugscript_dos_irq0_tests)
    set_tests_properties(xxdebugscript_dos_irq0 PROPERTIES TIMEOUT 30)
    add_executable(xxdebugscript_dpmi_installation_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_dpmi_installation.c")
    target_link_libraries(xxdebugscript_dpmi_installation_tests PRIVATE xxemul::xxemul)
    add_test(NAME xxdebugscript_dpmi_installation COMMAND xxdebugscript_dpmi_installation_tests)
    set_tests_properties(xxdebugscript_dpmi_installation PROPERTIES TIMEOUT 30)
    add_executable(xxdebugscript_dos_string_segments_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_dos_string_segments.c")
    target_link_libraries(xxdebugscript_dos_string_segments_tests PRIVATE xxemul::xxemul)
    add_test(NAME xxdebugscript_dos_string_segments COMMAND xxdebugscript_dos_string_segments_tests)
    set_tests_properties(xxdebugscript_dos_string_segments PROPERTIES TIMEOUT 30)
    add_executable(xxdebugscript_dos_mz_compat_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_dos_mz_compat.c")
    target_link_libraries(xxdebugscript_dos_mz_compat_tests PRIVATE xxemul::xxemul)
    add_test(NAME xxdebugscript_dos_mz_compat COMMAND xxdebugscript_dos_mz_compat_tests)
    set_tests_properties(xxdebugscript_dos_mz_compat PROPERTIES TIMEOUT 30)
    add_executable(xxdebugscript_dos_bios_clock_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_dos_bios_clock.c")
    target_link_libraries(xxdebugscript_dos_bios_clock_tests PRIVATE xxemul::xxemul)
    add_test(NAME xxdebugscript_dos_bios_clock COMMAND xxdebugscript_dos_bios_clock_tests)
    set_tests_properties(xxdebugscript_dos_bios_clock PROPERTIES TIMEOUT 30)
    add_executable(xxdebugscript_dos_file_services_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_dos_file_services.c")
    target_link_libraries(xxdebugscript_dos_file_services_tests PRIVATE xxemul::xxemul)
    file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/dos-file-services-run")
    add_test(NAME xxdebugscript_dos_file_services COMMAND xxdebugscript_dos_file_services_tests)
    set_tests_properties(xxdebugscript_dos_file_services PROPERTIES TIMEOUT 30
        WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/dos-file-services-run")
    add_executable(xxdebugscript_windows_modules_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_modules.c")
    foreach(component seh seh_arm restore_records process_structures process_structures_unit unwind64 unwind_arm context)
        if((component STREQUAL "seh" OR component STREQUAL "seh_arm" OR component STREQUAL "restore_records" OR component STREQUAL "process_structures") OR NOT (WIN32 AND BUILD_SHARED_LIBS))
            add_executable(xxdebugscript_windows_${component}_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_${component}.c")
            target_compile_features(xxdebugscript_windows_${component}_tests PRIVATE c_std_11)
            target_include_directories(xxdebugscript_windows_${component}_tests PRIVATE "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/src")
            target_link_libraries(xxdebugscript_windows_${component}_tests PRIVATE xxemul::xxemul cdisasm::cdisasm xxfclib::xxfclib)
            add_test(NAME xxdebugscript_windows_${component} COMMAND xxdebugscript_windows_${component}_tests)
            set_tests_properties(xxdebugscript_windows_${component} PROPERTIES TIMEOUT 120)
        endif()
    endforeach()
    target_link_libraries(xxdebugscript_windows_modules_tests PRIVATE xxemul::xxemul)
    target_compile_features(xxdebugscript_windows_modules_tests PRIVATE c_std_11)
    add_test(NAME xxdebugscript_windows_modules COMMAND xxdebugscript_windows_modules_tests)
    set_tests_properties(xxdebugscript_windows_modules PROPERTIES TIMEOUT 30)

    add_executable(xxdebugscript_windows_runtime_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_runtime_edges.c")
    target_link_libraries(xxdebugscript_windows_runtime_tests PRIVATE xxemul::xxemul)
    target_compile_features(xxdebugscript_windows_runtime_tests PRIVATE c_std_11)
    add_test(NAME xxdebugscript_windows_runtime COMMAND xxdebugscript_windows_runtime_tests)
    set_tests_properties(xxdebugscript_windows_runtime PROPERTIES TIMEOUT 30)
    add_executable(xxdebugscript_x87_integer_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_x87_integer.c")
    target_link_libraries(xxdebugscript_x87_integer_tests PRIVATE xxemul::xxemul)
    add_test(NAME xxdebugscript_x87_integer COMMAND xxdebugscript_x87_integer_tests)
    set_tests_properties(xxdebugscript_x87_integer PROPERTIES TIMEOUT 30)
    set(windows_components format heap crt_startup mapping memory_status locale startup_abi)
    if(UNIX)
        list(APPEND windows_components crt_extensions profile find legacy_file legacy_write)
    endif()
    foreach(component IN LISTS windows_components)
        add_executable(xxdebugscript_windows_${component}_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_${component}.c")
        target_link_libraries(xxdebugscript_windows_${component}_tests PRIVATE xxemul::xxemul)
        target_compile_features(xxdebugscript_windows_${component}_tests PRIVATE c_std_11)
        add_test(NAME xxdebugscript_windows_${component} COMMAND xxdebugscript_windows_${component}_tests)
        set_tests_properties(xxdebugscript_windows_${component} PROPERTIES TIMEOUT 30)
    endforeach()
    if(UNIX AND Python3_Interpreter_FOUND)
        foreach(component environment_cwd children resources move startup_info child_review dll dll_resources dll_edges resource_generations tls main_dll)
            add_executable(xxdebugscript_windows_${component}_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_${component}.c")
            target_link_libraries(xxdebugscript_windows_${component}_tests PRIVATE xxemul::xxemul)
            target_compile_features(xxdebugscript_windows_${component}_tests PRIVATE c_std_11)
            add_test(NAME xxdebugscript_windows_${component}
                COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_windows_guest_tests.py"
                    --test $<TARGET_FILE:xxdebugscript_windows_${component}_tests>
                    --work "${CMAKE_CURRENT_BINARY_DIR}/windows-${component}-tests" --mode ${component})
            set_tests_properties(xxdebugscript_windows_${component} PROPERTIES TIMEOUT 180)
        endforeach()
        add_executable(xxdebugscript_windows_registry_temp_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_registry_temp.c")
        target_link_libraries(xxdebugscript_windows_registry_temp_tests PRIVATE xxemul::xxemul)
        add_test(NAME xxdebugscript_windows_registry_temp
            COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_windows_registry_temp.py"
                --test $<TARGET_FILE:xxdebugscript_windows_registry_temp_tests>
                --work "${CMAKE_CURRENT_BINARY_DIR}/windows-registry-tests")
        set_tests_properties(xxdebugscript_windows_registry_temp PROPERTIES TIMEOUT 60)
        add_executable(xxdebugscript_windows_threads_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_threads.c")
        target_link_libraries(xxdebugscript_windows_threads_tests PRIVATE xxemul::xxemul)
        add_test(NAME xxdebugscript_windows_threads
            COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_windows_registry_temp.py"
                --test $<TARGET_FILE:xxdebugscript_windows_threads_tests>
                --work "${CMAKE_CURRENT_BINARY_DIR}/windows-thread-tests")
        set_tests_properties(xxdebugscript_windows_threads PROPERTIES TIMEOUT 60)
        add_executable(xxdebugscript_windows_dialog_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_dialog.c")
        target_link_libraries(xxdebugscript_windows_dialog_tests PRIVATE xxemul::xxemul)
        add_test(NAME xxdebugscript_windows_dialog
            COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_windows_registry_temp.py"
                --test $<TARGET_FILE:xxdebugscript_windows_dialog_tests>
                --work "${CMAKE_CURRENT_BINARY_DIR}/windows-dialog-tests" --dialogs)
        set_tests_properties(xxdebugscript_windows_dialog PROPERTIES TIMEOUT 60)
        add_executable(xxdebugscript_windows_find_window_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_find_window.c")
        target_link_libraries(xxdebugscript_windows_find_window_tests PRIVATE xxemul::xxemul)
        add_test(NAME xxdebugscript_windows_find_window
            COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_windows_registry_temp.py"
                --test $<TARGET_FILE:xxdebugscript_windows_find_window_tests>
                --work "${CMAKE_CURRENT_BINARY_DIR}/windows-find-window-tests" --dialogs)
        set_tests_properties(xxdebugscript_windows_find_window PROPERTIES TIMEOUT 60)
        add_executable(xxdebugscript_windows_toolhelp_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_toolhelp.c")
        target_link_libraries(xxdebugscript_windows_toolhelp_tests PRIVATE xxemul::xxemul)
        add_test(NAME xxdebugscript_windows_toolhelp
            COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_windows_registry_temp.py"
                --test $<TARGET_FILE:xxdebugscript_windows_toolhelp_tests>
                --work "${CMAKE_CURRENT_BINARY_DIR}/windows-toolhelp-tests" --processes)
        set_tests_properties(xxdebugscript_windows_toolhelp PROPERTIES TIMEOUT 60)
        add_executable(xxdebugscript_windows_pointer_checks_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_pointer_checks.c")
        target_link_libraries(xxdebugscript_windows_pointer_checks_tests PRIVATE xxemul::xxemul)
        add_test(NAME xxdebugscript_windows_pointer_checks
            COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_windows_registry_temp.py"
                --test $<TARGET_FILE:xxdebugscript_windows_pointer_checks_tests>
                --work "${CMAKE_CURRENT_BINARY_DIR}/windows-pointer-checks-tests")
        set_tests_properties(xxdebugscript_windows_pointer_checks PROPERTIES TIMEOUT 60)
        add_executable(xxdebugscript_windows_system_module_files_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_system_module_files.c")
        target_link_libraries(xxdebugscript_windows_system_module_files_tests PRIVATE xxemul::xxemul)
        add_test(NAME xxdebugscript_windows_system_module_files
            COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_windows_registry_temp.py"
                --test $<TARGET_FILE:xxdebugscript_windows_system_module_files_tests>
                --work "${CMAKE_CURRENT_BINARY_DIR}/windows-system-module-files-tests")
        set_tests_properties(xxdebugscript_windows_system_module_files PROPERTIES TIMEOUT 60)
        add_executable(xxdebugscript_windows_copied_module_thunks_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_copied_module_thunks.c")
        target_link_libraries(xxdebugscript_windows_copied_module_thunks_tests PRIVATE xxemul::xxemul)
        add_test(NAME xxdebugscript_windows_copied_module_thunks
            COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_windows_registry_temp.py"
                --test $<TARGET_FILE:xxdebugscript_windows_copied_module_thunks_tests>
                --work "${CMAKE_CURRENT_BINARY_DIR}/windows_copied_module_thunks")
        set_tests_properties(xxdebugscript_windows_copied_module_thunks PROPERTIES TIMEOUT 60)
        add_executable(xxdebugscript_windows_local_time_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_local_time.c")
        target_link_libraries(xxdebugscript_windows_local_time_tests PRIVATE xxemul::xxemul)
        add_test(NAME xxdebugscript_windows_local_time
            COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_windows_registry_temp.py"
                --test $<TARGET_FILE:xxdebugscript_windows_local_time_tests>
                --work "${CMAKE_CURRENT_BINARY_DIR}/windows-local-time-tests")
        set_tests_properties(xxdebugscript_windows_local_time PROPERTIES TIMEOUT 60)
        add_executable(xxdebugscript_windows_startup_context_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_startup_context.c")
        target_link_libraries(xxdebugscript_windows_startup_context_tests PRIVATE xxemul::xxemul)
        target_compile_features(xxdebugscript_windows_startup_context_tests PRIVATE c_std_11)
        add_test(NAME xxdebugscript_windows_startup_context
            COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_windows_registry_temp.py"
                --test $<TARGET_FILE:xxdebugscript_windows_startup_context_tests>
                --work "${CMAKE_CURRENT_BINARY_DIR}/windows-startup-context-tests")
        set_tests_properties(xxdebugscript_windows_startup_context PROPERTIES TIMEOUT 60)
        add_executable(xxdebugscript_windows_nt_process_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_nt_process.c")
        target_link_libraries(xxdebugscript_windows_nt_process_tests PRIVATE xxemul::xxemul)
        add_test(NAME xxdebugscript_windows_nt_process
            COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_windows_registry_temp.py"
                --test $<TARGET_FILE:xxdebugscript_windows_nt_process_tests>
                --work "${CMAKE_CURRENT_BINARY_DIR}/windows-nt-process-tests" --processes)
        set_tests_properties(xxdebugscript_windows_nt_process PROPERTIES TIMEOUT 60)
        add_executable(xxdebugscript_windows_gui_abi_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_gui_abi.c")
        target_link_libraries(xxdebugscript_windows_gui_abi_tests PRIVATE xxemul::xxemul)
        add_test(NAME xxdebugscript_windows_gui_abi
            COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_windows_registry_temp.py"
                --test $<TARGET_FILE:xxdebugscript_windows_gui_abi_tests>
                --work "${CMAKE_CURRENT_BINARY_DIR}/windows-gui-abi-tests")
        set_tests_properties(xxdebugscript_windows_gui_abi PROPERTIES TIMEOUT 60)
        add_executable(xxdebugscript_windows_file_commit_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_windows_file_commit.c")
        target_link_libraries(xxdebugscript_windows_file_commit_tests PRIVATE xxemul::xxemul)
        add_test(NAME xxdebugscript_windows_file_commit
            COMMAND "${Python3_EXECUTABLE}" -B "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/run_windows_registry_temp.py"
                --test $<TARGET_FILE:xxdebugscript_windows_file_commit_tests>
                --work "${CMAKE_CURRENT_BINARY_DIR}/windows-file-commit-tests")
        set_tests_properties(xxdebugscript_windows_file_commit PROPERTIES TIMEOUT 60
            ENVIRONMENT "TEST_FILE_ATTRIBUTES=1;TEST_HANDLE_COUNT=1")
    endif()

    add_executable(xxdebugscript_freebsd_abi_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_freebsd_abi.c")
    target_include_directories(xxdebugscript_freebsd_abi_tests PRIVATE "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/src")
    target_link_libraries(xxdebugscript_freebsd_abi_tests PRIVATE xxemul::xxemul cdisasm::cdisasm xxfclib::xxfclib)
    target_compile_features(xxdebugscript_freebsd_abi_tests PRIVATE c_std_11)
    add_test(NAME xxdebugscript_freebsd_abis COMMAND xxdebugscript_freebsd_abi_tests)
    set_tests_properties(xxdebugscript_freebsd_abis PROPERTIES TIMEOUT 30)

    add_executable(xxdebugscript_dos_load_base_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_dos_load_base.c")
    target_link_libraries(xxdebugscript_dos_load_base_tests PRIVATE xxemul::xxemul)
    target_compile_features(xxdebugscript_dos_load_base_tests PRIVATE c_std_11)
    add_test(NAME xxdebugscript_dos_load_base COMMAND xxdebugscript_dos_load_base_tests)
    set_tests_properties(xxdebugscript_dos_load_base PROPERTIES TIMEOUT 30)

    add_executable(xxdebugscript_mips_cpu_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_mips.c")
    target_link_libraries(xxdebugscript_mips_cpu_tests PRIVATE xxemul::xxemul)
    target_compile_features(xxdebugscript_mips_cpu_tests PRIVATE c_std_11)
    add_test(NAME xxdebugscript_mips_cpu COMMAND xxdebugscript_mips_cpu_tests)
    set_tests_properties(xxdebugscript_mips_cpu PROPERTIES TIMEOUT 30)
    add_executable(xxdebugscript_arm_memory_hook_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_arm_memory_hooks.c")
    target_link_libraries(xxdebugscript_arm_memory_hook_tests PRIVATE xxemul::xxemul)
    target_compile_features(xxdebugscript_arm_memory_hook_tests PRIVATE c_std_11)
    add_test(NAME xxdebugscript_arm_memory_hooks COMMAND xxdebugscript_arm_memory_hook_tests)
    set_tests_properties(xxdebugscript_arm_memory_hooks PROPERTIES TIMEOUT 30)
    add_executable(xxdebugscript_linux_abi_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_linux_abis.c")
    target_include_directories(xxdebugscript_linux_abi_tests PRIVATE "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/src")
    target_link_libraries(xxdebugscript_linux_abi_tests PRIVATE xxemul::xxemul cdisasm::cdisasm xxfclib::xxfclib)
    target_compile_features(xxdebugscript_linux_abi_tests PRIVATE c_std_11)
    add_test(NAME xxdebugscript_linux_abis COMMAND xxdebugscript_linux_abi_tests)
    set_tests_properties(xxdebugscript_linux_abis PROPERTIES TIMEOUT 30)
    if(EXISTS "${XXDEBUGSCRIPT_FIXTURE_DIR}/test_elf32_upx" AND EXISTS "${XXDEBUGSCRIPT_FIXTURE_DIR}/test_elf64_upx")
        add_executable(xxdebugscript_linux_process_tests "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/tests/test_upx_linux.c")
        target_include_directories(xxdebugscript_linux_process_tests PRIVATE "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/src")
        target_link_libraries(xxdebugscript_linux_process_tests PRIVATE xxemul::xxemul cdisasm::cdisasm xxfclib::xxfclib)
        add_test(NAME xxdebugscript_linux_process COMMAND xxdebugscript_linux_process_tests)
        set_tests_properties(xxdebugscript_linux_process PROPERTIES TIMEOUT 30)
    endif()
endif()

set(XXDEBUGSCRIPT_DIE_DATABASE_DIR "${XXDEBUGSCRIPT_XXFCLIB_SOURCE_DIR}/../Detect-It-Easy/db" CACHE PATH
    "Optional canonical DIE database for DOS entry-point detection regression")
if(TARGET xxfclib::xxfclib AND IS_DIRECTORY "${XXDEBUGSCRIPT_DIE_DATABASE_DIR}/MSDOS"
   AND EXISTS "${XXDEBUGSCRIPT_XXFCLIB_SOURCE_DIR}/tests/test_scan_pe_overlap.c"
   AND EXISTS "${XXDEBUGSCRIPT_XXFCLIB_SOURCE_DIR}/tests/test_die_msdos_ep.c")
    add_executable(xxdebugscript_scan_pe_overlap_tests "${XXDEBUGSCRIPT_XXFCLIB_SOURCE_DIR}/tests/test_scan_pe_overlap.c")
    target_link_libraries(xxdebugscript_scan_pe_overlap_tests PRIVATE xxfclib::xxfclib cdisasm::cdisasm)
    add_test(NAME xxdebugscript_scan_pe_overlap COMMAND xxdebugscript_scan_pe_overlap_tests)
    set_tests_properties(xxdebugscript_scan_pe_overlap PROPERTIES TIMEOUT 30)
    add_executable(xxdebugscript_die_msdos_ep_tests "${XXDEBUGSCRIPT_XXFCLIB_SOURCE_DIR}/tests/test_die_msdos_ep.c")
    target_link_libraries(xxdebugscript_die_msdos_ep_tests PRIVATE xxfclib::xxfclib cdisasm::cdisasm)
    add_test(NAME xxdebugscript_die_msdos_ep
        COMMAND xxdebugscript_die_msdos_ep_tests "${XXDEBUGSCRIPT_DIE_DATABASE_DIR}")
    set_tests_properties(xxdebugscript_die_msdos_ep PROPERTIES TIMEOUT 30)
endif()

if(TARGET xxdebugscript_cli AND XXDEBUGSCRIPT_WITH_XXEMUL AND XXDEBUGSCRIPT_WITH_XXDEBUG AND
   XXDEBUG_WITH_EMUL AND Python3_Interpreter_FOUND)
    add_test(NAME xxdebugscript_lzma_buffer
        COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/test_lzma_buffer.py"
            --cli $<TARGET_FILE:xxdebugscript_cli>
            --work "${CMAKE_CURRENT_BINARY_DIR}/lzma-buffer")
    set_tests_properties(xxdebugscript_lzma_buffer PROPERTIES TIMEOUT 90)
endif()
set(XXDEBUGSCRIPT_DOTNET_GITHUB_INPUTS "" CACHE FILEPATH "External pinned producer/source paths for the GitHub .NET profile matrix")
find_program(XXDEBUGSCRIPT_DOTNET_EXECUTABLE dotnet DOC "Existing .NET 10 SDK/runtime for owned Obfuscar tests")
set(XXDEBUGSCRIPT_OBFUSCAR_TOOL "" CACHE FILEPATH "Existing official Obfuscar 2.2.50 GlobalTools.dll for owned .NET fixtures")
if(TARGET xxdebugscript_cli AND XXDEBUGSCRIPT_WITH_XXEMUL AND XXDEBUGSCRIPT_WITH_XXDEBUG AND
   XXDEBUG_WITH_EMUL AND Python3_Interpreter_FOUND AND XXDEBUGSCRIPT_DOTNET_EXECUTABLE AND
   EXISTS "${XXDEBUGSCRIPT_OBFUSCAR_TOOL}")
    add_test(NAME xxdebugscript_obfuscar_roundtrip
        COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/test_obfuscar_roundtrip.py"
            --cli $<TARGET_FILE:xxdebugscript_cli>
            --samples "${CMAKE_CURRENT_SOURCE_DIR}/.."
            --obfuscar "${XXDEBUGSCRIPT_OBFUSCAR_TOOL}"
            --dotnet "${XXDEBUGSCRIPT_DOTNET_EXECUTABLE}"
            --output "${CMAKE_CURRENT_BINARY_DIR}/obfuscar-roundtrip")
    set_tests_properties(xxdebugscript_obfuscar_roundtrip PROPERTIES TIMEOUT 600)
endif()

if(TARGET xxdebugscript_cli AND XXDEBUGSCRIPT_WITH_XXEMUL AND XXDEBUGSCRIPT_WITH_XXDEBUG AND
   XXDEBUG_WITH_EMUL AND Python3_Interpreter_FOUND AND XXDEBUGSCRIPT_DOTNET_EXECUTABLE AND
   EXISTS "${XXDEBUGSCRIPT_DOTNET_GITHUB_INPUTS}")
    add_test(NAME xxdebugscript_dotnet_github_roundtrip
        COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/test_dotnet_github_roundtrip.py"
            --cli $<TARGET_FILE:xxdebugscript_cli>
            --samples "${CMAKE_CURRENT_SOURCE_DIR}/.."
            --inputs "${XXDEBUGSCRIPT_DOTNET_GITHUB_INPUTS}"
            --dotnet "${XXDEBUGSCRIPT_DOTNET_EXECUTABLE}"
            --output "${CMAKE_CURRENT_BINARY_DIR}/dotnet-github-roundtrip")
    set_tests_properties(xxdebugscript_dotnet_github_roundtrip PROPERTIES TIMEOUT 1200)
endif()

add_executable(xxdebugscript_binary_buffer_tests test_binary_buffer.c)
target_link_libraries(xxdebugscript_binary_buffer_tests PRIVATE xxdebugscript::xxdebugscript)
target_compile_features(xxdebugscript_binary_buffer_tests PRIVATE c_std_11)
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/binary-buffer-run")
add_test(NAME xxdebugscript_binary_buffer COMMAND xxdebugscript_binary_buffer_tests)
set_tests_properties(xxdebugscript_binary_buffer PROPERTIES
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/binary-buffer-run" TIMEOUT 30)

add_executable(xxdebugscript_elf_rebuild_tests test_elf_rebuild.c)
target_link_libraries(xxdebugscript_elf_rebuild_tests PRIVATE xxdebugscript::xxdebugscript)
target_compile_features(xxdebugscript_elf_rebuild_tests PRIVATE c_std_11)
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/elf-rebuild-run")
add_test(NAME xxdebugscript_elf_rebuild COMMAND xxdebugscript_elf_rebuild_tests)
set_tests_properties(xxdebugscript_elf_rebuild PROPERTIES
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/elf-rebuild-run" TIMEOUT 30)

add_executable(xxdebugscript_mz_rebuild_tests test_mz_rebuild.c)
target_link_libraries(xxdebugscript_mz_rebuild_tests PRIVATE xxdebugscript::xxdebugscript)
target_compile_features(xxdebugscript_mz_rebuild_tests PRIVATE c_std_11)
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/mz-rebuild-run")
add_test(NAME xxdebugscript_mz_rebuild COMMAND xxdebugscript_mz_rebuild_tests)
set_tests_properties(xxdebugscript_mz_rebuild PROPERTIES
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/mz-rebuild-run" TIMEOUT 30)

# The original suite additionally uses xxdebug's emulator as an independent
# verifier for rebuilt PE files and low-level signature/symbol assertions.
if(XXDEBUGSCRIPT_WITH_XXDEBUG AND XXDEBUG_WITH_EMUL)
    add_executable(xxdebugscript_tests test_script.c)
    target_link_libraries(xxdebugscript_tests PRIVATE xxdebugscript::xxdebugscript)
    target_compile_features(xxdebugscript_tests PRIVATE c_std_11)
    target_compile_definitions(xxdebugscript_tests PRIVATE
        XXDEBUGSCRIPT_WITH_XXEMUL=$<BOOL:${XXDEBUGSCRIPT_WITH_XXEMUL}>)
    file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/script-run")
    add_test(NAME xxdebugscript_tests COMMAND xxdebugscript_tests
        "${XXDEBUGSCRIPT_FIXTURE_DIR}" "${CMAKE_CURRENT_SOURCE_DIR}/../debugscripts")
    set_tests_properties(xxdebugscript_tests PROPERTIES
        WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/script-run" TIMEOUT 120)
    if(XXDEBUGSCRIPT_WITH_XXEMUL)
        file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/emul-script-run")
        add_test(NAME xxdebugscript_emul_tests COMMAND xxdebugscript_tests
            "${XXDEBUGSCRIPT_FIXTURE_DIR}" "${CMAKE_CURRENT_SOURCE_DIR}/../debugscripts" --direct-emul)
        set_tests_properties(xxdebugscript_emul_tests PROPERTIES
            WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/emul-script-run" TIMEOUT 120)
    endif()
endif()
