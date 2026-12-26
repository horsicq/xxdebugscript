cmake_minimum_required(VERSION 3.20)

project(xxdebugscript
    VERSION 0.1.0
    DESCRIPTION "JavaScript scripting for abstract debugger and emulator targets"
    LANGUAGES C)

include(GNUInstallDirs)
include(CTest)

set(_xxdebugscript_top_level OFF)
if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
    set(_xxdebugscript_top_level ON)
endif()

option(BUILD_SHARED_LIBS "Build xxdebugscript as a shared library" OFF)
option(XXDEBUGSCRIPT_BUILD_TOOLS "Build the xxdebug-script command-line tool" ${_xxdebugscript_top_level})
option(XXDEBUGSCRIPT_BUILD_TESTS "Build the xxdebugscript tests" ${_xxdebugscript_top_level})
option(XXDEBUGSCRIPT_BUILD_PRIVATE_TESTS "Enable tests over an external private corpus" OFF)
option(XXDEBUGSCRIPT_INSTALL "Generate xxdebugscript install rules" ${_xxdebugscript_top_level})
option(XXDEBUGSCRIPT_WITH_XXDEBUG "Build the xxdebug target adapter" ON)
option(XXDEBUGSCRIPT_WITH_XXEMUL "Build the direct xxemul target adapter" ON)

set(XXDEBUGSCRIPT_XXDEBUG_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xxdebug"
    CACHE PATH "Path to the xxdebug source tree")
set(XXDEBUGSCRIPT_XXFCLIB_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xxfclib"
    CACHE PATH "Path to the xxfclib source tree")
set(XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xxemul"
    CACHE PATH "Path to the xxemul source tree")
set(XXDEBUGSCRIPT_FIXTURE_DIR "${XXDEBUGSCRIPT_XXDEBUG_SOURCE_DIR}/tests/fixtures/bin"
    CACHE PATH "Path to the shared xxdebug test fixtures")

function(xxdebugscript_add_dependencies)
    # Keep dependency build options scoped to this directory's dependencies.
    set(BUILD_SHARED_LIBS OFF)
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
    set(BUILD_TESTING OFF)
    set(XXDEBUG_BUILD_TOOLS OFF)
    set(XXDEBUG_BUILD_TESTS OFF)
    set(XXEMUL_BUILD_TESTS OFF)
    set(XXEMUL_BUILD_CLI OFF)
    set(XXEMUL_BUILD_VIEWER OFF)
    set(XXFC_BUILD_TESTS OFF)
    set(XXFC_BUILD_SAMPLES OFF)
    if(NOT TARGET xxfclib::xxfclib)
        if(NOT EXISTS "${XXDEBUGSCRIPT_XXFCLIB_SOURCE_DIR}/CMakeLists.txt")
            message(FATAL_ERROR "Set XXDEBUGSCRIPT_XXFCLIB_SOURCE_DIR to the xxfclib checkout")
        endif()
        # Scripting uses the interpreter and debugger support, without the
        # optional generated format streams used by format-analysis tools.
        set(XXFC_ENABLE_STREAM_DATASTRUCTS OFF)
        set(XXFC_ENABLE_STREAM_IMPORT OFF)
        set(XXFC_ENABLE_STREAM_EXPORT OFF)
        set(XXFC_ENABLE_STREAM_RESOURCES OFF)
        set(XXFC_ENABLE_STREAM_METADATA OFF)
        set(XXFC_ENABLE_STREAM_SYMBOLS OFF)
    endif()
    if(XXDEBUGSCRIPT_WITH_XXDEBUG AND NOT TARGET xxdebug::xxdebug)
        if(NOT EXISTS "${XXDEBUGSCRIPT_XXDEBUG_SOURCE_DIR}/CMakeLists.txt")
            message(FATAL_ERROR "Set XXDEBUGSCRIPT_XXDEBUG_SOURCE_DIR to the xxdebug checkout")
        endif()
        # xxdebug owns the runtime dependency when it creates it. Set its
        # cache input too, so CMake 3.20's cache rules retain this override.
        set(XXDEBUG_XXFCLIB_SOURCE_DIR "${XXDEBUGSCRIPT_XXFCLIB_SOURCE_DIR}"
            CACHE PATH "Path to the xxfclib source tree" FORCE)
        set(XXDEBUG_XXEMUL_SOURCE_DIR "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}"
            CACHE PATH "Path to the xxemul source tree" FORCE)
        add_subdirectory("${XXDEBUGSCRIPT_XXDEBUG_SOURCE_DIR}"
            "${CMAKE_CURRENT_BINARY_DIR}/_deps/xxdebug" EXCLUDE_FROM_ALL)
    endif()
    if(XXDEBUGSCRIPT_WITH_XXEMUL AND NOT TARGET xxemul::xxemul)
        if(NOT EXISTS "${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}/CMakeLists.txt")
            message(FATAL_ERROR "Set XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR to the xxemul checkout")
        endif()
        set(XXEMUL_XXFCLIB_SOURCE_DIR "${XXDEBUGSCRIPT_XXFCLIB_SOURCE_DIR}"
            CACHE PATH "Path to the xxfclib source tree" FORCE)
        set(CDISASM_BUILD_EXAMPLES OFF)
        set(CDISASM_BUILD_FUZZERS OFF)
        set(CDISASM_BUILD_PACKAGE_TESTS OFF)
        set(CDISASM_VERIFY_GENERATED OFF)
        add_subdirectory("${XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR}"
            "${CMAKE_CURRENT_BINARY_DIR}/_deps/xxemul" EXCLUDE_FROM_ALL)
    endif()
    if(NOT TARGET xxfclib::xxfclib)
        add_subdirectory("${XXDEBUGSCRIPT_XXFCLIB_SOURCE_DIR}"
            "${CMAKE_CURRENT_BINARY_DIR}/_deps/xxfclib" EXCLUDE_FROM_ALL)
    endif()
endfunction()
xxdebugscript_add_dependencies()

add_library(xxdebugscript src/xxdebugscript.c src/xxdebugscript_dotnet.c src/xxdebugscript_dotnet.h
    src/xxdebugscript_die.c include/xxdebugscript/xxdebugscript_die.h
    src/xxdebugscript_pe_exports.c src/xxdebugscript_pe_exports.h
    src/xxdebugscript_resources.c src/xxdebugscript_resources.h
    src/xxdebugscript_dotnet_cil.c src/xxdebugscript_dotnet_cil.h
    include/xxdebugscript/xxdebugscript.h include/xxdebugscript/xxdebugscript_target.h)
add_library(xxdebugscript::xxdebugscript ALIAS xxdebugscript)
target_compile_features(xxdebugscript PUBLIC c_std_11)
set_target_properties(xxdebugscript PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED YES
    C_EXTENSIONS NO
    POSITION_INDEPENDENT_CODE ON
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR})
target_include_directories(xxdebugscript PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_link_libraries(xxdebugscript PRIVATE xxfclib::xxfclib)
if(XXDEBUGSCRIPT_WITH_XXDEBUG)
    target_sources(xxdebugscript PRIVATE src/xxdebugscript_xxdebug.c
        include/xxdebugscript/xxdebugscript_xxdebug.h)
    target_link_libraries(xxdebugscript PUBLIC xxdebug::xxdebug)
endif()
if(XXDEBUGSCRIPT_WITH_XXEMUL)
    target_sources(xxdebugscript PRIVATE src/xxdebugscript_xxemul.c
        include/xxdebugscript/xxdebugscript_xxemul.h)
    target_link_libraries(xxdebugscript PUBLIC xxemul::xxemul)
    # The adapter reads cdisasm's CPU numbers itself, and xxemul does not pass
    # on the include path of its private decoder.
    if(TARGET cdisasm::cdisasm)
        target_link_libraries(xxdebugscript PRIVATE cdisasm::cdisasm)
    endif()
    if(TARGET xxemul::cpm)
        target_compile_definitions(xxdebugscript PRIVATE XXDEBUGSCRIPT_HAVE_CPM=1)
        target_link_libraries(xxdebugscript PRIVATE xxemul::cpm)
    endif()
endif()
target_compile_definitions(xxdebugscript PRIVATE XXDEBUGSCRIPT_BUILDING_LIBRARY)
if(NOT BUILD_SHARED_LIBS)
    target_compile_definitions(xxdebugscript PUBLIC XXDEBUGSCRIPT_STATIC)
endif()
if(MSVC)
    target_compile_options(xxdebugscript PRIVATE /W4 /utf-8)
    target_compile_definitions(xxdebugscript PRIVATE _CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(xxdebugscript PRIVATE -Wall -Wextra -Wpedantic)
    if(NOT WIN32)
        target_compile_definitions(xxdebugscript PRIVATE _POSIX_C_SOURCE=200809L)
    endif()
endif()
if(NOT WIN32)
    target_link_libraries(xxdebugscript PRIVATE m)
endif()

if(XXDEBUGSCRIPT_BUILD_TOOLS)
    if(NOT XXDEBUGSCRIPT_WITH_XXDEBUG AND NOT XXDEBUGSCRIPT_WITH_XXEMUL)
        message(FATAL_ERROR "xxdebug-script needs at least one target adapter. Disable XXDEBUGSCRIPT_BUILD_TOOLS for a custom-target-only build.")
    endif()
    add_executable(xxdebugscript_cli tools/xxdebugscript_cli.c)
    set_target_properties(xxdebugscript_cli PROPERTIES OUTPUT_NAME xxdebug-script)
    target_link_libraries(xxdebugscript_cli PRIVATE xxdebugscript::xxdebugscript)
    target_compile_definitions(xxdebugscript_cli PRIVATE
        XXDEBUGSCRIPT_WITH_XXDEBUG=$<BOOL:${XXDEBUGSCRIPT_WITH_XXDEBUG}>
        XXDEBUGSCRIPT_WITH_XXEMUL=$<BOOL:${XXDEBUGSCRIPT_WITH_XXEMUL}>)
endif()

if(XXDEBUGSCRIPT_BUILD_TESTS AND BUILD_TESTING AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/CMakeLists.txt")
    add_subdirectory(tests)
endif()

if(XXDEBUGSCRIPT_BUILD_PRIVATE_TESTS AND BUILD_TESTING)
    add_subdirectory(private_tests)
endif()

if(XXDEBUGSCRIPT_INSTALL)
    install(TARGETS xxdebugscript
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
    install(DIRECTORY include/xxdebugscript DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
    if(XXDEBUGSCRIPT_BUILD_TOOLS)
        install(TARGETS xxdebugscript_cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    endif()
    install(FILES README.md DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/xxdebugscript)
    install(DIRECTORY debugscripts/
        DESTINATION ${CMAKE_INSTALL_DATADIR}/xxdebugscript/debugscripts
        FILES_MATCHING PATTERN "*.ds")
endif()
