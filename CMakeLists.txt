# SPDX-License-Identifier: 0BSD
cmake_minimum_required(VERSION 3.16)
project(ntcompat C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(NTCOMPAT_ENABLE_SANITIZERS "Build with AddressSanitizer and UBSan" OFF)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-Wall -Wextra -Werror)
    if(NTCOMPAT_ENABLE_SANITIZERS)
        add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
        add_link_options(-fsanitize=address,undefined)
    endif()
endif()

add_library(pe_parser src/loader/pe_parse.c)
target_include_directories(pe_parser PUBLIC include)

add_executable(pe-dump tools/pe-dump.c)
target_link_libraries(pe-dump PRIVATE pe_parser)

enable_testing()
add_executable(pe-parse-tests tests/unit/pe_parse_test.c)
target_link_libraries(pe-parse-tests PRIVATE pe_parser)
add_test(NAME pe-parse-tests COMMAND pe-parse-tests)
