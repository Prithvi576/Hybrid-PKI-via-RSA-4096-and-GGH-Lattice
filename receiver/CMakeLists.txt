cmake_minimum_required(VERSION 3.25)
project(Receiver_Application LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# -----------------------------------------------------------------------------
# Receiver Target Executable
# -----------------------------------------------------------------------------
add_executable(receiver_app
    src/receiver_app.cpp
)

target_include_directories(receiver_app PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/Person3
    ${CMAKE_SOURCE_DIR}/Person3/scada
    ${CMAKE_SOURCE_DIR}/Person1/crypto
    ${CMAKE_SOURCE_DIR}/Person2/src
    ${OPENSSL_INCLUDE_DIR}
)

target_link_libraries(receiver_app PRIVATE
    scada_security
    person2_pki
    hybrid_crypto
    OpenSSL::SSL
    OpenSSL::Crypto
    ws2_32
    gdi32
    user32
    shell32
    comctl32
)

copy_openssl_runtime(receiver_app)

# Copy Receiver UI assets to runtime output directory
add_custom_command(TARGET receiver_app POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
        "${CMAKE_CURRENT_SOURCE_DIR}/ui"
        "$<TARGET_FILE_DIR:receiver_app>/receiver_ui"
    VERBATIM
)

# Copy test certs to runtime output directory if available
if(EXISTS "${CMAKE_SOURCE_DIR}/pki_test_certs")
    add_custom_command(TARGET receiver_app POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${CMAKE_SOURCE_DIR}/pki_test_certs"
            "$<TARGET_FILE_DIR:receiver_app>/pki_test_certs"
        VERBATIM
    )
endif()

