add_library(sender_core STATIC
    machines/machine_manager.cpp
    messaging/message_store.cpp
    networking/sender_network.cpp
    storage/local_storage.cpp
    gui/http_bridge.cpp
)
target_include_directories(sender_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(sender_core PUBLIC hybrid_crypto OpenSSL::SSL ws2_32)
add_executable(sender_gui WIN32 gui/sender_gui.cpp)
target_link_libraries(sender_gui PRIVATE sender_core gdi32 user32 shell32 comctl32)
if(MINGW)
    target_compile_definitions(sender_gui PRIVATE UNICODE _UNICODE)
    target_link_options(sender_gui PRIVATE -municode)
endif()
copy_openssl_runtime(sender_gui)
add_custom_command(TARGET sender_gui POST_BUILD
    COMMAND "${CMAKE_COMMAND}" -E copy_directory "${CMAKE_CURRENT_SOURCE_DIR}/ui" "$<TARGET_FILE_DIR:sender_gui>/ui"
    VERBATIM)
if(BUILD_TESTING)
    add_executable(test_framing networking/test_framing.cpp)
    add_executable(test_http_bridge gui/test_http_bridge.cpp)
    foreach(test IN ITEMS test_framing test_http_bridge)
        target_link_libraries(${test} PRIVATE sender_core)
        copy_openssl_runtime(${test})
        add_test(NAME ${test} COMMAND ${test})
    endforeach()
endif()
