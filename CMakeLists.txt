cmake_minimum_required(VERSION 3.12 FATAL_ERROR)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_CXX_STANDARD)
    set(CMAKE_CXX_STANDARD 20)
endif()

option(
    SECUREFS_USE_VCPKG
    "Whether to use vcpkg for the dependencies. When off, pkg-config is used instead."
    ON)
option(SECUREFS_ENABLE_UNIT_TEST
       "Whether to build dedicated test binary and test it" ON)
option(SECUREFS_ENABLE_INTEGRATION_TEST
       "Whether to run integration test over real FUSE mounts" ON)
option(SECUREFS_USE_FUSET
       "Use FUSE-T instead of MacFUSE (only makes sense on macOS)" OFF)
option(SECUREFS_LINK_PROFILER "Enable linking with gperftools profiler" OFF)
option(SECUREFS_ENABLE_MIMALLOC "Enable linking with mimalloc." OFF)
option(SECUREFS_ENABLE_JEMALLOC "Enable linking with jemalloc." OFF)
option(SECUREFS_ADDRESS_SANITIZE "Enable address sanitizer" OFF)
option(SECUREFS_WERROR "Treat compiler warnings as errors" OFF)
set(SECUREFS_UNICODE_BACKEND
    "AUTO"
    CACHE
        STRING
        "Unicode backend: AUTO (UNI_ALGO with vcpkg, ICU without), UNI_ALGO, or ICU"
)
set_property(CACHE SECUREFS_UNICODE_BACKEND PROPERTY STRINGS AUTO UNI_ALGO ICU)
if(POLICY CMP0092)
    cmake_policy(SET CMP0092 NEW)
endif()
project(securefs)
enable_testing()

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

if(SECUREFS_ADDRESS_SANITIZE)
    add_compile_options($<$<CONFIG:Debug>:-fsanitize=address>)
    add_link_options($<$<CONFIG:Debug>:-fsanitize=address>)
endif()

if(${SECUREFS_LINK_PROFILER})
    add_compile_options(-g)
endif()

set(CMAKE_FIND_FRAMEWORK NEVER)

if(APPLE)
    add_link_options(-Wl,-dead_strip)
    add_compile_options(-fvisibility=hidden -fvisibility-inlines-hidden)
endif()

# Generate is_fuse_t.h based on SECUREFS_USE_FUSET option
set(SECUREFS_GENERATED_DIR ${CMAKE_CURRENT_BINARY_DIR}/securefs_generated)
file(MAKE_DIRECTORY ${SECUREFS_GENERATED_DIR})

if(SECUREFS_USE_FUSET)
    set(SECUREFS_IS_FUSE_T_VALUE_FOR_HEADER "true")
else()
    set(SECUREFS_IS_FUSE_T_VALUE_FOR_HEADER "false")
endif()

configure_file("${CMAKE_SOURCE_DIR}/sources/is_fuse_t.h.in"
               "${SECUREFS_GENERATED_DIR}/is_fuse_t.h" @ONLY)

set(CMAKE_MODULE_PATH ${CMAKE_MODULE_PATH} "${CMAKE_SOURCE_DIR}/cmake-modules/")
include(GetGitRevisionDescription)
git_describe(GIT_VERSION --tags)
configure_file(${CMAKE_SOURCE_DIR}/sources/git-version.cpp.in
               ${SECUREFS_GENERATED_DIR}/git-version.cpp @ONLY)

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    add_compile_options(-Wthread-safety)
    if(MINGW)
        add_compile_options(-fansi-escape-codes -fcolor-diagnostics)
    elseif(MSVC) # This implies clang-cl
        # Disable -Winvalid-offsetof for clang-cl as it can be noisy when
        # compiling protobuf files.
        add_compile_options(-Wno-invalid-offsetof)
    endif()
endif()

include_directories(BEFORE sources)

file(GLOB SOURCES CONFIGURE_DEPENDS sources/*.cpp sources/*.h
     ${SECUREFS_GENERATED_DIR}/git-version.cpp)
file(GLOB TEST_SOURCES CONFIGURE_DEPENDS test/*.h test/*.cpp)
add_library(securefs-static STATIC ${SOURCES})

function(securefs_apply_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /wd4100)
        if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            target_compile_options(${target} PRIVATE -Wno-unused-parameter)
        endif()
        if(SECUREFS_WERROR)
            target_compile_options(${target} PRIVATE /WX)
        endif()
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra
                                                 -Wno-unused-parameter)
        if(SECUREFS_WERROR)
            target_compile_options(${target} PRIVATE -Werror)
        endif()
    endif()
endfunction()

securefs_apply_warnings(securefs-static)

# Add generated headers directory for is_fuse_t.h to securefs-static's include
# directories
target_include_directories(securefs-static
                           PUBLIC $<BUILD_INTERFACE:${SECUREFS_GENERATED_DIR}>)

if(WIN32)
    add_executable(securefs main.cpp securefs.manifest)
else()
    add_executable(securefs main.cpp)
endif()
target_link_libraries(securefs PRIVATE securefs-static)
securefs_apply_warnings(securefs)

find_package(Threads REQUIRED)
target_link_libraries(securefs-static PUBLIC Threads::Threads)
find_path(TCLAP_INCLUDE_DIRS "tclap/Arg.h")
if(NOT TCLAP_INCLUDE_DIRS)
    message(FATAL_ERROR "Could not find TCLAP headers (tclap/Arg.h)")
endif()
target_include_directories(securefs-static SYSTEM PUBLIC ${TCLAP_INCLUDE_DIRS})
# Requires Abseil >= 20250814 (with ABSL_OPTION_USE_STD_STRING_VIEW=1 so
# absl::string_view aliases std::string_view).
find_package(absl CONFIG REQUIRED)

string(TOUPPER "${SECUREFS_UNICODE_BACKEND}" SECUREFS_UNICODE_BACKEND_UPPER)
if(SECUREFS_UNICODE_BACKEND_UPPER STREQUAL "AUTO")
    if(SECUREFS_USE_VCPKG)
        set(SECUREFS_RESOLVED_UNICODE_BACKEND "UNI_ALGO")
    else()
        set(SECUREFS_RESOLVED_UNICODE_BACKEND "ICU")
    endif()
elseif(SECUREFS_UNICODE_BACKEND_UPPER STREQUAL "UNI_ALGO"
       OR SECUREFS_UNICODE_BACKEND_UPPER STREQUAL "ICU")
    set(SECUREFS_RESOLVED_UNICODE_BACKEND "${SECUREFS_UNICODE_BACKEND_UPPER}")
else()
    message(
        FATAL_ERROR
            "Invalid SECUREFS_UNICODE_BACKEND='${SECUREFS_UNICODE_BACKEND}'. "
            "Expected AUTO, UNI_ALGO, or ICU.")
endif()

if(SECUREFS_RESOLVED_UNICODE_BACKEND STREQUAL "UNI_ALGO")
    find_package(uni-algo CONFIG REQUIRED)
    target_link_libraries(securefs-static PRIVATE uni-algo::uni-algo)
    target_compile_definitions(securefs-static
                               PRIVATE SECUREFS_UNICODE_BACKEND_UNI_ALGO=1)
else()
    find_package(ICU REQUIRED COMPONENTS uc)
    target_link_libraries(securefs-static PRIVATE ICU::uc)
    target_compile_definitions(securefs-static
                               PRIVATE SECUREFS_UNICODE_BACKEND_ICU=1)
endif()

if(SECUREFS_USE_VCPKG)
    find_package(Protobuf CONFIG REQUIRED)
else()
    find_package(Protobuf CONFIG QUIET)
    if(NOT Protobuf_FOUND)
        find_package(Protobuf REQUIRED)
    endif()
endif()
if(NOT TARGET protobuf::protoc)
    message(FATAL_ERROR "Protobuf compiler target protobuf::protoc not found. "
                        "Please install protobuf-compiler.")
endif()

target_link_libraries(
    securefs-static
    PUBLIC absl::base
           absl::time
           absl::synchronization
           absl::inlined_vector
           absl::flat_hash_map
           absl::strings
           absl::str_format
           absl::span
           absl::failure_signal_handler)

# Keep generated proto headers in a dedicated subdirectory exposed strictly via
# SYSTEM (-isystem) so SECUREFS_GENERATED_DIR's non-SYSTEM -I does not shadow
# -isystem and cause -Werror failures on Debian's protoc 3.21 generated headers.
set(PROTO_BINARY_DIR "${SECUREFS_GENERATED_DIR}/proto")
file(MAKE_DIRECTORY "${PROTO_BINARY_DIR}")
if(COMMAND protobuf_generate)
    add_library(securefs-proto OBJECT protos/params.proto)
    target_link_libraries(securefs-proto PUBLIC protobuf::libprotobuf)
    target_include_directories(securefs-proto SYSTEM
                               PUBLIC "$<BUILD_INTERFACE:${PROTO_BINARY_DIR}>")
    protobuf_generate(TARGET securefs-proto IMPORT_DIRS "protos" PROTOC_OUT_DIR
                      "${PROTO_BINARY_DIR}")
else()
    set(SECUREFS_PROTO_SRCS "${PROTO_BINARY_DIR}/params.pb.cc")
    set(SECUREFS_PROTO_HDRS "${PROTO_BINARY_DIR}/params.pb.h")
    add_custom_command(
        OUTPUT "${SECUREFS_PROTO_SRCS}" "${SECUREFS_PROTO_HDRS}"
        COMMAND
            protobuf::protoc --cpp_out "${PROTO_BINARY_DIR}" -I
            "${CMAKE_SOURCE_DIR}/protos"
            "${CMAKE_SOURCE_DIR}/protos/params.proto"
        DEPENDS "${CMAKE_SOURCE_DIR}/protos/params.proto"
        COMMENT "Generating C++ protobuf sources for params.proto")
    add_library(securefs-proto OBJECT "${SECUREFS_PROTO_SRCS}"
                                      "${SECUREFS_PROTO_HDRS}")
    target_link_libraries(securefs-proto PUBLIC protobuf::libprotobuf)
    target_include_directories(securefs-proto SYSTEM
                               PUBLIC "$<BUILD_INTERFACE:${PROTO_BINARY_DIR}>")
endif()
target_link_libraries(securefs-static PUBLIC securefs-proto)
if(SECUREFS_USE_VCPKG)
    find_package(cryptopp CONFIG REQUIRED)
    target_link_libraries(securefs-static PUBLIC cryptopp::cryptopp)
    find_package(unofficial-argon2 CONFIG REQUIRED)
    target_link_libraries(securefs-static PUBLIC unofficial::argon2::libargon2)
    find_package(unofficial-sqlite3 CONFIG REQUIRED)
    target_link_libraries(securefs-static PUBLIC unofficial::sqlite3::sqlite3)
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(ARGON2 libargon2 REQUIRED)
    pkg_check_modules(SQLITE sqlite3 REQUIRED)
    pkg_check_modules(CRYPTOPP libcryptopp)
    if(NOT CRYPTOPP_FOUND)
        pkg_check_modules(CRYPTOPP libcrypto++ REQUIRED)
    endif()

    target_include_directories(
        securefs-static SYSTEM
        PUBLIC ${ARGON2_INCLUDE_DIRS} ${SQLITE_INCLUDE_DIRS}
               ${CRYPTOPP_INCLUDE_DIRS})
    target_link_libraries(
        securefs-static PUBLIC ${CRYPTOPP_LDFLAGS} ${ARGON2_LDFLAGS}
                               ${SQLITE_LDFLAGS})
    target_compile_options(
        securefs-static PUBLIC ${CRYPTOPP_CFLAGS} ${ARGON2_CFLAGS}
                               ${SQLITE_CFLAGS})

endif()

if(SECUREFS_ENABLE_MIMALLOC)
    find_package(mimalloc CONFIG REQUIRED)
    target_link_libraries(
        securefs-static
        PUBLIC $<IF:$<TARGET_EXISTS:mimalloc-static>,mimalloc-static,mimalloc>)
endif()

if(SECUREFS_ENABLE_JEMALLOC)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(JEMALLOC jemalloc REQUIRED)
    target_include_directories(securefs-static SYSTEM
                               PUBLIC ${JEMALLOC_INCLUDE_DIRS})
    target_link_libraries(securefs-static PUBLIC ${JEMALLOC_LDFLAGS})
endif()

if(UNIX)
    find_package(PkgConfig REQUIRED)

    # Do NOT pass a >= 3.0 version floor: FUSE-T's fuse3.pc reports 1.2.x while
    # implementing the libfuse3 API.
    pkg_check_modules(FUSE fuse3 REQUIRED)

    if(FUSE_VERSION VERSION_GREATER_EQUAL "3.12")
        set(SECUREFS_FUSE_USE_VERSION 312)
    else()
        set(SECUREFS_FUSE_USE_VERSION 35)
    endif()

    # Place FUSE 3 include dirs BEFORE other include paths (and pass only
    # FUSE_CFLAGS_OTHER to avoid duplicate -I flags) so macFUSE 5's
    # /usr/local/include/fuse3/fuse.h is found before its legacy FUSE 2
    # compatibility header /usr/local/include/fuse.h.
    target_include_directories(securefs-static BEFORE
                               PUBLIC ${FUSE_INCLUDE_DIRS})
    target_link_libraries(securefs-static PUBLIC ${FUSE_LDFLAGS})
    target_compile_options(securefs-static PUBLIC ${FUSE_CFLAGS_OTHER})
    target_compile_definitions(
        securefs-static PUBLIC -D_FILE_OFFSET_BITS=64
                               -DFUSE_USE_VERSION=${SECUREFS_FUSE_USE_VERSION})
    if(APPLE)
        # macFUSE 5's libfuse3 defaults FUSE_DARWIN_ENABLE_EXTENSIONS=1, which
        # swaps struct stat/statvfs/fuse_fill_dir_t for Darwin-specific types
        # (fuse_darwin_attr, statfs, fuse_darwin_fill_dir_t). Disable extensions
        # so securefs builds against the standard cross-platform libfuse3 API.
        target_compile_definitions(securefs-static
                                   PUBLIC -DFUSE_DARWIN_ENABLE_EXTENSIONS=0)
    endif()
else()
    # Windows remains on WinFsp's public FUSE 2.8 API (inc/fuse) because
    # WinFsp's struct fuse3_operations omits `getpath`, which Full-format
    # case-insensitive repositories require for canonical case resolution.
    target_compile_definitions(
        securefs-static PUBLIC -DNOMINMAX=1 -D_CRT_SECURE_NO_WARNINGS=1
                               -D__STDC__=1 -DSTRSAFE_NO_DEPRECATE=1)
    if(NOT WINFSP_PREFIX)
        message("WINFSP_PREFIX not set, fallback to default value")
        set(WINFSP_PREFIX "C:/Program Files (x86)/WinFsp")
    endif()
    if(${CMAKE_SIZEOF_VOID_P} EQUAL 8)
        set(ARCH x64)
    else()
        set(ARCH x86)
    endif()
    set(FUSE_INCLUDE_DIR ${WINFSP_PREFIX}/inc/fuse)
    target_include_directories(securefs-static SYSTEM AFTER
                               PUBLIC ${WINFSP_PREFIX}/inc ${FUSE_INCLUDE_DIR})
    target_link_libraries(securefs-static
                          PUBLIC ${WINFSP_PREFIX}/lib/winfsp-${ARCH}.lib)
    target_link_libraries(securefs-static PUBLIC delayimp.lib)
    if(MSVC)
        target_link_libraries(securefs-static
                              PUBLIC -DELAYLOAD:winfsp-${ARCH}.dll)
        target_compile_options(securefs-static PUBLIC /utf-8)
    else()
        target_link_libraries(securefs-static
                              PUBLIC -delayload=winfsp-${ARCH}.dll)
    endif()
endif()

if(SECUREFS_ENABLE_UNIT_TEST)
    add_executable(securefs_test ${TEST_SOURCES})
    securefs_apply_warnings(securefs_test)
    find_package(doctest CONFIG REQUIRED)
    target_link_libraries(securefs_test PRIVATE doctest::doctest
                                                securefs-static)
    add_test(
        NAME sec_test
        COMMAND
            ${CMAKE_COMMAND} -E env
            SECUREFS_TEST_REFERENCE=${PROJECT_SOURCE_DIR}/test/reference
            $<TARGET_FILE:securefs_test>)
    target_compile_definitions(securefs_test
                               PRIVATE DOCTEST_CONFIG_SUPER_FAST_ASSERTS=1)
endif()

find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND AND SECUREFS_ENABLE_INTEGRATION_TEST)
    add_test(
        NAME simple_test
        COMMAND ${CMAKE_COMMAND} -E env SECUREFS_BINARY=$<TARGET_FILE:securefs>
                ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/test/simple_test.py)
endif()

install(TARGETS securefs DESTINATION bin)

if(MINGW)
    target_link_libraries(securefs PRIVATE -municode)
endif()

if(SECUREFS_LINK_PROFILER)
    target_link_libraries(securefs PRIVATE -Wl,--no-as-needed -lprofiler)
endif()
