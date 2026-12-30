cmake_minimum_required(VERSION 3.18)
project(PolymorphicAV LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

find_package(Threads REQUIRED)

# ---- ClamAV integration -----------------------------------------------------
# USE_SYSTEM_CLAMAV=AUTO (default): link libclamav when pkg-config finds it;
# otherwise build in "scan disabled" mode so the polymorphic/watchdog
# components still compile and run anywhere.
#   AUTO / ON / OFF
set(USE_SYSTEM_CLAMAV AUTO CACHE STRING "Link against system ClamAV (AUTO, ON, OFF)")

set(WITH_CLAMAV OFF)
if(USE_SYSTEM_CLAMAV STREQUAL "AUTO" OR USE_SYSTEM_CLAMAV STREQUAL "ON")
    find_package(PkgConfig QUIET)
    if(PKG_CONFIG_FOUND)
        pkg_check_modules(CLAMAV QUIET libclamav)
    endif()
    if(CLAMAV_FOUND)
        set(WITH_CLAMAV ON)
    elseif(USE_SYSTEM_CLAMAV STREQUAL "ON")
        message(FATAL_ERROR
            "libclamav not found via pkg-config. Install ClamAV "
            "(e.g. 'brew install clamav') or configure with -DUSE_SYSTEM_CLAMAV=AUTO.")
    endif()
endif()

# ---- Executable --------------------------------------------------------------
add_executable(polymorphic_av
    src/main.cpp
    src/scanner.cpp
    src/mutator.cpp
    src/lineage.cpp
    src/secure.cpp
    src/process.cpp
    src/monitor.cpp
    src/sha256.cpp
    src/random_utils.cpp
    src/logger.cpp
)

target_link_libraries(polymorphic_av PRIVATE Threads::Threads)
if(WIN32)
    target_link_libraries(polymorphic_av PRIVATE bcrypt) # BCryptGenRandom
endif()

if(WITH_CLAMAV)
    target_include_directories(polymorphic_av PRIVATE ${CLAMAV_INCLUDE_DIRS})
    target_link_directories(polymorphic_av PRIVATE ${CLAMAV_LIBRARY_DIRS})
    target_link_libraries(polymorphic_av PRIVATE ${CLAMAV_LIBRARIES})
    target_compile_definitions(polymorphic_av PRIVATE POLYMORPH_AV_WITH_CLAMAV=1)

    # clamav.h pulls in OpenSSL headers; make sure they are on the include path.
    if(APPLE)
        find_package(OpenSSL QUIET)
        if(OpenSSL_FOUND)
            target_include_directories(polymorphic_av PRIVATE ${OPENSSL_INCLUDE_DIR})
        endif()
    endif()
endif()

install(TARGETS polymorphic_av RUNTIME DESTINATION bin)

# ---- Summary -----------------------------------------------------------------
message(STATUS "")
message(STATUS "PolymorphicAV build configuration:")
message(STATUS "  OS:            ${CMAKE_SYSTEM_NAME}")
message(STATUS "  ClamAV mode:   ${WITH_CLAMAV}")
message(STATUS "  Build type:    ${CMAKE_BUILD_TYPE}")
message(STATUS "")