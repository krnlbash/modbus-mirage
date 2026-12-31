cmake_minimum_required(VERSION 3.10)
project(modbus_mirage C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(MODBUS REQUIRED libmodbus)

add_executable(track_sim simulator/track_sim.cpp)
target_include_directories(track_sim PRIVATE ${MODBUS_INCLUDE_DIRS})
target_link_libraries(track_sim ${MODBUS_LIBRARIES})
target_compile_options(track_sim PRIVATE ${MODBUS_CFLAGS_OTHER} -Wall -Wextra)

add_executable(modbus_toolkit toolkit/modbus_toolkit.cpp)
target_include_directories(modbus_toolkit PRIVATE ${MODBUS_INCLUDE_DIRS})
target_link_libraries(modbus_toolkit ${MODBUS_LIBRARIES})
target_compile_options(modbus_toolkit PRIVATE ${MODBUS_CFLAGS_OTHER} -Wall -Wextra)

add_executable(modbus_gateway gateway/modbus_gateway.cpp)
target_compile_options(modbus_gateway PRIVATE -Wall -Wextra)

add_executable(modbus_gateway_l3 gateway/modbus_gateway_l3.cpp)
target_compile_options(modbus_gateway_l3 PRIVATE -Wall -Wextra)

# ---- Optional OPC-UA components (off by default) ----
# The core Modbus build is unaffected unless this is enabled explicitly:
#   cmake -S . -B build -DBUILD_OPCUA=ON
# open62541 is pulled in and built via FetchContent, so no system package is
# required (it does need python3 at build time for the nodeset generator).
option(BUILD_OPCUA "Build the OPC-UA target + toolkit (fetches open62541)" OFF)

if(BUILD_OPCUA)
    # Prefer an already-installed open62541; otherwise fetch and build it.
    # (CI installs it standalone first: open62541's own install rules clash
    # with project generation when it is nested via FetchContent on very new
    # CMake, so consuming it as an installed package is the robust path.)
    find_package(open62541 QUIET)
    if(NOT open62541_FOUND)
        include(FetchContent)
        set(UA_ENABLE_AMALGAMATION OFF CACHE BOOL "" FORCE)
        set(UA_BUILD_EXAMPLES      OFF CACHE BOOL "" FORCE)
        FetchContent_Declare(
            open62541
            GIT_REPOSITORY https://github.com/open62541/open62541.git
            GIT_TAG        v1.5.11
            GIT_SHALLOW    TRUE
        )
        FetchContent_MakeAvailable(open62541)
    endif()

    add_executable(opcua_track_sim opcua/opcua_track_sim.c)
    target_link_libraries(opcua_track_sim open62541::open62541)

    add_executable(opcua_toolkit opcua/opcua_toolkit.c)
    target_link_libraries(opcua_toolkit open62541::open62541)
endif()

add_executable(dnp3_crc_test dnp3/dnp3_crc_test.cpp)
target_compile_options(dnp3_crc_test PRIVATE -Wall -Wextra)

add_executable(dnp3_outstation dnp3/dnp3_outstation.cpp)
target_compile_options(dnp3_outstation PRIVATE -Wall -Wextra)

add_executable(dnp3_toolkit dnp3/dnp3_toolkit.cpp)
target_compile_options(dnp3_toolkit PRIVATE -Wall -Wextra)

add_executable(modbus_gateway_l4 gateway/modbus_gateway_l4.cpp)
target_compile_options(modbus_gateway_l4 PRIVATE -Wall -Wextra)

add_executable(crypto_test crypto/crypto_test.cpp)
target_compile_options(crypto_test PRIVATE -Wall -Wextra)
