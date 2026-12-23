cmake_minimum_required(VERSION 3.16)
project(netscope CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(pcapinfo cpp/pcapinfo.cpp)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(pcapinfo PRIVATE -Wall -Wextra)
endif()

enable_testing()
add_test(NAME pcapinfo_sample
         COMMAND pcapinfo ${CMAKE_CURRENT_SOURCE_DIR}/examples/example.pcap)
