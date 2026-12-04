cmake_minimum_required(VERSION 3.25)
project(Person3_SCADA_Security LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# -----------------------------------------------------------------------------
# Person 3 SCADA Security Library
# -----------------------------------------------------------------------------
add_library(scada_security STATIC
    scada/RBAC.cpp
    scada/ReplayProtection.cpp
    scada/CommandValidator.cpp
    scada/SecurityLogger.cpp
    scada/AttackSimulator.cpp
    scada/command/command.cpp
    scada/command/command_parser.cpp
    scada/command/command_validator.cpp
    scada/device/plc_simulator.cpp
    scada/monitoring/logger.cpp
    scada/monitoring/security_monitor.cpp
    scada/network/receiver.cpp
    scada/rbac/access_control.cpp
    scada/rbac/role_manager.cpp
    scada/replay/nonce_manager.cpp
    scada/replay/replay_protection.cpp
    scada/attacks/invalid_certificate.cpp
    scada/attacks/modified_command.cpp
    scada/attacks/replay_attack.cpp
    scada/attacks/unauthorized_access.cpp
    scada/bridge/hybrid_pki_bridge.cpp
)

target_include_directories(scada_security PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/scada
    ${CMAKE_SOURCE_DIR}/Person1/crypto
    ${CMAKE_SOURCE_DIR}/Person2/src
    ${OPENSSL_INCLUDE_DIR}
)

target_link_libraries(scada_security PUBLIC
    OpenSSL::SSL
    OpenSSL::Crypto
    person2_pki
    hybrid_crypto
    ws2_32
)

# -----------------------------------------------------------------------------
# Person 3 Test Executables
# -----------------------------------------------------------------------------
if(BUILD_TESTING)
    add_executable(test_monitor_persistence tests/test_monitor_persistence.cpp)
    target_link_libraries(test_monitor_persistence PRIVATE scada_security)
    copy_openssl_runtime(test_monitor_persistence)
    add_test(NAME test_monitor_persistence COMMAND test_monitor_persistence)
    add_executable(test_plc_persistence tests/test_plc_persistence.cpp)
    target_link_libraries(test_plc_persistence PRIVATE scada_security)
    copy_openssl_runtime(test_plc_persistence)
    add_test(NAME test_plc_persistence COMMAND test_plc_persistence)
    add_executable(test_hybrid_pki_bridge tests/test_hybrid_pki_bridge.cpp)
    target_link_libraries(test_hybrid_pki_bridge PRIVATE scada_security)
    target_include_directories(test_hybrid_pki_bridge PRIVATE ${CMAKE_SOURCE_DIR}/Person1)
    target_compile_definitions(test_hybrid_pki_bridge PRIVATE PROJECT_ROOT="${CMAKE_SOURCE_DIR}")
    copy_openssl_runtime(test_hybrid_pki_bridge)
    add_test(NAME test_hybrid_pki_bridge COMMAND test_hybrid_pki_bridge)

    add_executable(test_security_hardening tests/test_security_hardening.cpp)
    target_link_libraries(test_security_hardening PRIVATE scada_security)
    copy_openssl_runtime(test_security_hardening)
    add_test(NAME test_security_hardening COMMAND test_security_hardening)

    # 1. RBAC Test
    add_executable(test_rbac tests/test_rbac.cpp)
    target_link_libraries(test_rbac PRIVATE scada_security)
    copy_openssl_runtime(test_rbac)
    add_test(NAME test_rbac COMMAND test_rbac)

    # 2. Replay Protection Test
    add_executable(test_replay tests/test_replay.cpp)
    target_link_libraries(test_replay PRIVATE scada_security)
    copy_openssl_runtime(test_replay)
    add_test(NAME test_replay COMMAND test_replay)

    # 3. Command Validation Test
    add_executable(test_command_validation tests/test_command_validation.cpp)
    target_link_libraries(test_command_validation PRIVATE scada_security)
    copy_openssl_runtime(test_command_validation)
    add_test(NAME test_command_validation COMMAND test_command_validation)

    # 4. Security Logging Test
    add_executable(test_logging tests/test_logging.cpp)
    target_link_libraries(test_logging PRIVATE scada_security)
    copy_openssl_runtime(test_logging)
    add_test(NAME test_logging COMMAND test_logging)

    # 5. SCADA Security Integration Test
    add_executable(test_scada_security tests/test_scada_security.cpp)
    target_link_libraries(test_scada_security PRIVATE scada_security)
    copy_openssl_runtime(test_scada_security)
    add_test(NAME test_scada_security COMMAND test_scada_security)

    # 6. Attack Simulation Test
    add_executable(test_attack_simulation tests/test_attack_simulation.cpp)
    target_link_libraries(test_attack_simulation PRIVATE scada_security)
    copy_openssl_runtime(test_attack_simulation)
    add_test(NAME test_attack_simulation COMMAND test_attack_simulation)
endif()

