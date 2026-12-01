# Exercise the real CLI, including JSON parsing and process exit status.
file(MAKE_DIRECTORY "${TEST_DIR}")
if(NOT DEFINED TYPE)
    set(TYPE md5)
endif()
if(TYPE STREQUAL "sha3-256")
    set(hash "c0067d4af4e87f00dbac63b6156828237059172d1bbeac67427345d6a9fda484")
elseif(TYPE STREQUAL "sha3-512")
    set(hash "e9a75486736a550af4fea861e2378305c4a555a05094dee1dca2f68afea49cc3a50e8de6ea131ea521311f4d6fb054a146e8282f8e35ff2e6368c1a62e909716")
else()
    set(hash "5f4dcc3b5aa765d61d8327deb882cf99") # MD5("password")
endif()
set(targets "${TEST_DIR}/targets.txt")
set(report "${TEST_DIR}/report.json")
file(WRITE "${targets}" "${hash}\n")

if(CASE STREQUAL "json_controls")
    file(REMOVE "${report}")
    string(ASCII 1 8 12 31 controls)
    set(invalid_line "invalid${controls}line")
    file(APPEND "${targets}" "${invalid_line}\n")
elseif(CASE STREQUAL "output_open_error")
    # Opening a directory as an output file must fail on every supported OS.
    set(report "${TEST_DIR}")
elseif(CASE STREQUAL "output_write_error")
    # /dev/full opens successfully but rejects writes, including buffered flushes.
    set(report "/dev/full")
else()
    message(FATAL_ERROR "Unknown test case: ${CASE}")
endif()

execute_process(
    COMMAND "${HASHCRACKER}" --hash-file "${targets}" --type "${TYPE}"
        --wordlist "${SOURCE_DIR}/tests/data/small_wordlist.txt"
        --threads 2 --output "${report}"
    RESULT_VARIABLE status
    OUTPUT_VARIABLE stdout
    ERROR_VARIABLE stderr
    TIMEOUT 20
)

if(CASE STREQUAL "json_controls")
    if(NOT "${status}" STREQUAL "0")
        message(FATAL_ERROR "CLI failed (${status}): ${stderr}")
    endif()
    file(READ "${report}" json)
    # The JSON parser rejects raw control characters, and must round-trip them.
    string(JSON content GET "${json}" invalid_lines 0 content)
    string(JSON line GET "${json}" invalid_lines 0 line)
    string(JSON plaintext GET "${json}" cracked 0 plaintext)
    string(JSON cracked_count GET "${json}" cracked_count)
    string(JSON invalid_count GET "${json}" invalid_count)
    if(NOT "${content}" STREQUAL "${invalid_line}" OR NOT line EQUAL 2
        OR NOT "${plaintext}" STREQUAL "password" OR NOT cracked_count EQUAL 1
        OR NOT invalid_count EQUAL 1)
        message(FATAL_ERROR "JSON did not preserve the batch result: ${json}")
    endif()
else()
    if(NOT "${status}" STREQUAL "1" OR NOT stderr MATCHES "Failed to write JSON report")
        message(FATAL_ERROR "Expected an export error, got ${status}: ${stderr}")
    endif()
    if(NOT stdout MATCHES "CRACKED ${hash}:password")
        message(FATAL_ERROR "Expected successful cracking before export failure: ${stdout}")
    endif()
endif()
