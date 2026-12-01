# ©AngelaMos | 2026
# CMakeLists.txt

cmake_minimum_required(VERSION 3.25...4.2)

project(
    hashcracker
    VERSION 1.0.0
    DESCRIPTION "Multi-threaded hash cracking tool"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_library(project_warnings INTERFACE)
target_compile_options(project_warnings INTERFACE
    -Wall -Wextra -Wpedantic -Wshadow -Wconversion
    -Wnon-virtual-dtor -Wold-style-cast -Wcast-align
    -Woverloaded-virtual -Wsign-conversion
)

# Homebrew is not on CMake's default search path on every macOS installation.
if(APPLE)
    find_program(HOMEBREW_EXECUTABLE brew)
    if(HOMEBREW_EXECUTABLE)
        execute_process(COMMAND ${HOMEBREW_EXECUTABLE} --prefix
            OUTPUT_VARIABLE HOMEBREW_PREFIX OUTPUT_STRIP_TRAILING_WHITESPACE
            RESULT_VARIABLE HOMEBREW_STATUS)
        if(HOMEBREW_STATUS EQUAL 0)
            list(APPEND CMAKE_PREFIX_PATH "${HOMEBREW_PREFIX}")
        endif()
    endif()
endif()

find_package(OpenSSL REQUIRED)
find_package(Boost REQUIRED COMPONENTS program_options)

set(HASHCRACKER_SOURCES
    src/hash/HashDetector.cpp
    src/io/MappedFile.cpp
    src/io/HashFileLoader.cpp
    src/attack/DictionaryAttack.cpp
    src/attack/BruteForceAttack.cpp
    src/attack/MaskAttack.cpp
    src/attack/RuleAttack.cpp
    src/rules/RuleSet.cpp
    src/rules/RuleFile.cpp
    src/threading/ThreadPool.cpp
    src/display/Progress.cpp
)

add_library(hashcracker_lib STATIC ${HASHCRACKER_SOURCES})
target_include_directories(hashcracker_lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(hashcracker_lib
    PUBLIC OpenSSL::Crypto project_warnings
)
target_compile_features(hashcracker_lib PUBLIC cxx_std_23)

add_executable(hashcracker main.cpp)
target_link_libraries(hashcracker
    PRIVATE hashcracker_lib Boost::program_options project_warnings
)

include(CTest)
if(BUILD_TESTING)
find_package(GTest QUIET)
if(NOT GTest_FOUND)
include(FetchContent)
FetchContent_Declare(googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG v1.15.2
    GIT_SHALLOW TRUE
    SYSTEM
)
FetchContent_MakeAvailable(googletest)
endif()

set(HASHCRACKER_TESTS
    tests/test_hashers.cpp
    tests/test_hash_detector.cpp
    tests/test_dictionary_attack.cpp
    tests/test_bruteforce_attack.cpp
    tests/test_mask_attack.cpp
    tests/test_rules.cpp
    tests/test_rule_file.cpp
    tests/test_engine.cpp
    tests/test_batch.cpp
)

add_executable(hashcracker_tests ${HASHCRACKER_TESTS})
target_link_libraries(hashcracker_tests
    PRIVATE hashcracker_lib GTest::gtest_main
)
include(GoogleTest)
gtest_discover_tests(hashcracker_tests
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
)
foreach(type IN ITEMS sha3-256 sha3-512)
    foreach(mode IN ITEMS dictionary bruteforce rules)
        add_test(NAME cli_${type}_${mode}
            COMMAND ${CMAKE_COMMAND}
                -DBINARY=$<TARGET_FILE:hashcracker>
                -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
                -DTYPE=${type} -DMODE=${mode}
                -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_sha3_cli.cmake)
    endforeach()
endforeach()

foreach(case IN ITEMS json_controls output_open_error)
    add_test(NAME batch_cli_${case}
        COMMAND ${CMAKE_COMMAND}
            -DHASHCRACKER=$<TARGET_FILE:hashcracker>
            -DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/batch_cli_${case}
            -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
            -DCASE=${case}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_batch_cli.cmake
    )
endforeach()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_test(NAME batch_cli_output_write_error
        COMMAND ${CMAKE_COMMAND}
            -DHASHCRACKER=$<TARGET_FILE:hashcracker>
            -DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/batch_cli_output_write_error
            -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
            -DCASE=output_write_error
            -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_batch_cli.cmake
    )
endif()

foreach(type IN ITEMS sha3-256 sha3-512)
    add_test(NAME batch_cli_${type}_json_controls
        COMMAND ${CMAKE_COMMAND}
            -DHASHCRACKER=$<TARGET_FILE:hashcracker>
            -DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/batch_cli_${type}
            -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
            -DCASE=json_controls -DTYPE=${type}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_batch_cli.cmake)
endforeach()

foreach(case IN ITEMS success invalid empty missing directory chain brute)
    add_test(NAME rules_file_cli_${case}
        COMMAND ${CMAKE_COMMAND}
            -DHASHCRACKER=$<TARGET_FILE:hashcracker>
            -DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/rules_file_cli_${case}
            -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
            -DCASE=${case}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_rule_file_cli.cmake
    )
endforeach()

foreach(case IN ITEMS success literal batch exhausted invalid empty incomplete overflow
                      brute rules rules_file chain wordlist charset length comparison)
    add_test(NAME mask_cli_${case}
        COMMAND ${CMAKE_COMMAND}
            -DHASHCRACKER=$<TARGET_FILE:hashcracker>
            -DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/mask_cli_${case}
            -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR} -DCASE=${case}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_mask_cli.cmake)
endforeach()

find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND AND UNIX)
    add_test(NAME mask_cli_terminal
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_mask_terminal.py
            --binary $<TARGET_FILE:hashcracker>)
    set_tests_properties(mask_cli_terminal PROPERTIES TIMEOUT 40)
    add_test(NAME cli_hash_detection
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_detection_cli.py
            --binary $<TARGET_FILE:hashcracker> --source-dir ${CMAKE_CURRENT_SOURCE_DIR})
    set_tests_properties(cli_hash_detection PROPERTIES TIMEOUT 60)
endif()

endif() # BUILD_TESTING
