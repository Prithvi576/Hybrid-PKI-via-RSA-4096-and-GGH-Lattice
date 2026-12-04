#include <iostream>
#include <string>
#include <cassert>
#include <vector>
#include <memory>
#include <chrono>
#include <filesystem>
#include <winsock2.h>
#include <ws2tcpip.h>

#include "scada/network/receiver.h"
#include "scada/bridge/hybrid_pki_bridge.h"
#include "scada/command/command.h"
#include "scada/rbac/access_control.h"
#include "scada/replay/replay_protection.h"
#include "scada/monitoring/security_monitor.h"
#include "scada/device/plc_simulator.h"
#include "crypto_api.hpp"
#include "sender_network.hpp"

#ifndef PROJECT_ROOT
#define PROJECT_ROOT "."
#endif

namespace fs = std::filesystem;

static int g_passed = 0;
static int g_failed = 0;

void report(const std::string& name, bool condition, const std::string& details = "") {
    if (condition) {
        std::cout << "  [PASS] " << name << '\n';
        g_passed++;
    } else {
        std::cout << "  [FAIL] " << name << '\n';
        if (!details.empty()) {
            std::cout << "         Reason: " << details << '\n';
        }
        g_failed++;
    }
}

// Helper to receive response frame from SCADA receiver
bool readResponseFrame(SOCKET sock, uint32_t& outStatusCode, std::string& outMessage) {
    auto recvExact = [&](unsigned char* buf, size_t n) -> bool {
        size_t received = 0;
        while (received < n) {
            int chunk = recv(sock, reinterpret_cast<char*>(buf + received), static_cast<int>(n - received), 0);
            if (chunk <= 0) return false;
            received += static_cast<size_t>(chunk);
        }
        return true;
    };

    unsigned char hdr[4];
    if (!recvExact(hdr, 4)) return false;
    uint32_t totalLen = (static_cast<uint32_t>(hdr[0]) << 24) |
                        (static_cast<uint32_t>(hdr[1]) << 16) |
                        (static_cast<uint32_t>(hdr[2]) << 8)  |
                         static_cast<uint32_t>(hdr[3]);

    if (totalLen < 8) return false;
    std::vector<unsigned char> payload(totalLen);
    if (!recvExact(payload.data(), totalLen)) return false;

    outStatusCode = (static_cast<uint32_t>(payload[0]) << 24) |
                    (static_cast<uint32_t>(payload[1]) << 16) |
                    (static_cast<uint32_t>(payload[2]) << 8)  |
                     static_cast<uint32_t>(payload[3]);

    uint32_t msgLen = (static_cast<uint32_t>(payload[4]) << 24) |
                      (static_cast<uint32_t>(payload[5]) << 16) |
                      (static_cast<uint32_t>(payload[6]) << 8)  |
                       static_cast<uint32_t>(payload[7]);

    if (8 + msgLen <= totalLen) {
        outMessage.assign(reinterpret_cast<const char*>(payload.data() + 8), msgLen);
    }
    return true;
}

int main() {
    std::cout << "====================================================================\n"
              << "       SCADA SENDER-RECEIVER TCP INTEGRATION TEST SUITE\n"
              << "====================================================================\n\n";

    const fs::path rootPath(PROJECT_ROOT);
    const std::string trustedCaPath = (rootPath / "pki_test_certs" / "test_ca.pem").string();
    const std::string unrevokedCertPath = (rootPath / "pki_test_certs" / "test_operator.pem").string();
    const std::string operatorKeyPath = (rootPath / "pki_test_certs" / "test_operator.key").string();
    const std::string revokedListPath = (rootPath / "pki_test_certs" / "revoked_serials.txt").string();

    auto rbac = std::make_shared<scada::AccessControl>();
    auto replay = std::make_shared<scada::ReplayProtection>(60);
    auto monitor = std::make_shared<scada::SecurityMonitor>();
    auto plc = std::make_shared<scada::PLCSimulator>("PLC_01");

    auto bridge = std::make_shared<scada::HybridPKIBridge>(
        rbac, replay, monitor, plc, trustedCaPath, revokedListPath
    );

    // Register Operator identity using certified RSA key and generated GGH key
    auto operatorRsaKey = hybrid_pki::loadRSAPrivateKey(operatorKeyPath);
    auto operatorGghKey = hybrid_pki::generateGGHKeyPair();

    scada::IdentityProfile opProfile;
    opProfile.userId = "Operator_A";
    opProfile.role = "operator";
    opProfile.certificatePath = unrevokedCertPath;
    opProfile.registeredGghKey = operatorGghKey;
    opProfile.allowedDevices = {"PLC_01"};
    bridge->registerIdentity(opProfile);

    // Start SCADA Receiver on dynamic port
    scada::ScadaReceiver receiver(bridge, "127.0.0.1", 0, "Operator_A");
    bool startOk = receiver.start();
    report("Start SCADA Network Receiver on localhost", startOk && receiver.isRunning());
    uint16_t receiverPort = receiver.getPort();
    std::cout << "  Receiver bound to port: " << receiverPort << "\n\n";

    std::uint64_t simulatedTime = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count()
    );

    // Helper to generate canonical wire frame
    auto makeSignedWireFrame = [&](const std::string& cmd, uint64_t seq) {
        scada::SCADACommandEnvelope env;
        env.userId = "Operator_A";
        env.role = "operator";
        env.command = cmd;
        env.timestamp = simulatedTime;
        env.timestampUtc = std::to_string(simulatedTime);
        env.sequence = seq;
        env.targetDevice = "PLC_01";
        env.certificatePath = unrevokedCertPath;

        std::string canonical = env.getCanonicalMessage();
        auto rsaSig = hybrid_pki::signRSA(canonical, operatorRsaKey);
        auto gghSig = hybrid_pki::signGGH(canonical, operatorGghKey);

        return sender::frameMessage(
            cmd,
            env.timestampUtc,
            seq,
            rsaSig,
            gghSig.lattice_point
        );
    };

    // -----------------------------------------------------------------------
    // Test 1: Complete end-to-end network transmission of legitimate command
    // -----------------------------------------------------------------------
    std::cout << "[Test 1: Legitimate command over TCP]\n";
    {
        sender::TcpClient client;
        auto connRes = client.connect("127.0.0.1", receiverPort, 3000);
        report("Client connected to receiver", connRes == sender::ConnectResult::Success);

        auto frame = makeSignedWireFrame("OPEN_VALVE", 201);
        auto sendRes = client.sendFrame(frame);
        report("Client sent framed message via TCP", sendRes == sender::SendResult::Success);

        // Read response
        uint32_t statusCode = 999;
        std::string respMsg;
        SOCKET rawSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in saddr{};
        saddr.sin_family = AF_INET;
        saddr.sin_port = htons(receiverPort);
        saddr.sin_addr.s_addr = inet_addr("127.0.0.1");
        ::connect(rawSock, reinterpret_cast<sockaddr*>(&saddr), sizeof(saddr));

        auto frame2 = makeSignedWireFrame("OPEN_VALVE", 202);
        // Prepend 4-byte BE length prefix
        uint32_t len = static_cast<uint32_t>(frame2.size());
        unsigned char hdr[4] = {
            static_cast<unsigned char>((len >> 24) & 0xFF),
            static_cast<unsigned char>((len >> 16) & 0xFF),
            static_cast<unsigned char>((len >> 8) & 0xFF),
            static_cast<unsigned char>(len & 0xFF)
        };
        send(rawSock, reinterpret_cast<char*>(hdr), 4, 0);
        send(rawSock, reinterpret_cast<char*>(frame2.data()), static_cast<int>(frame2.size()), 0);

        bool respOk = readResponseFrame(rawSock, statusCode, respMsg);
        closesocket(rawSock);

        report("Receiver processed frame and returned response", respOk);
        report("Receiver accepted legitimate command (status 0)", statusCode == 0, respMsg);
        report("Receipt includes command sequence and valve outcome",
               respMsg.find("\"sequence\":202") != std::string::npos &&
               respMsg.find("\"valve_open\":true") != std::string::npos &&
               respMsg.find("\"outcome\":\"executed\"") != std::string::npos, respMsg);
        report("PLC simulator executed OPEN_VALVE", plc->getState().valveOpen);

        client.disconnect();
    }

    // -----------------------------------------------------------------------
    // Test 2: Tampered command payload over TCP
    // -----------------------------------------------------------------------
    std::cout << "\n[Test 2: Tampered command payload over TCP]\n";
    {
        SOCKET rawSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in saddr{};
        saddr.sin_family = AF_INET;
        saddr.sin_port = htons(receiverPort);
        saddr.sin_addr.s_addr = inet_addr("127.0.0.1");
        ::connect(rawSock, reinterpret_cast<sockaddr*>(&saddr), sizeof(saddr));

        // Generate frame for OPEN_VALVE, but tamper wire bytes to CLOSE_VALVE
        scada::SCADACommandEnvelope env;
        env.userId = "Operator_A";
        env.role = "operator";
        env.command = "OPEN_VALVE";
        env.timestamp = simulatedTime;
        env.timestampUtc = std::to_string(simulatedTime);
        env.sequence = 203;
        env.targetDevice = "PLC_01";
        env.certificatePath = unrevokedCertPath;

        std::string canonical = env.getCanonicalMessage();
        auto rsaSig = hybrid_pki::signRSA(canonical, operatorRsaKey);
        auto gghSig = hybrid_pki::signGGH(canonical, operatorGghKey);

        // Put "CLOSE_VALVE" in frame with signature over "OPEN_VALVE"
        auto tamperedFrame = sender::frameMessage(
            "CLOSE_VALVE",
            env.timestampUtc,
            203,
            rsaSig,
            gghSig.lattice_point
        );

        uint32_t len = static_cast<uint32_t>(tamperedFrame.size());
        unsigned char hdr[4] = {
            static_cast<unsigned char>((len >> 24) & 0xFF),
            static_cast<unsigned char>((len >> 16) & 0xFF),
            static_cast<unsigned char>((len >> 8) & 0xFF),
            static_cast<unsigned char>(len & 0xFF)
        };
        send(rawSock, reinterpret_cast<char*>(hdr), 4, 0);
        send(rawSock, reinterpret_cast<char*>(tamperedFrame.data()), static_cast<int>(tamperedFrame.size()), 0);

        uint32_t statusCode = 0;
        std::string respMsg;
        bool respOk = readResponseFrame(rawSock, statusCode, respMsg);
        closesocket(rawSock);

        report("Receiver processed tampered frame", respOk);
        report("Receiver rejected tampered command (status != 0)", statusCode != 0, respMsg);
    }

    // -----------------------------------------------------------------------
    // Test 3: Replay attack over TCP
    // -----------------------------------------------------------------------
    std::cout << "\n[Test 3: Replay attack over TCP]\n";
    {
        SOCKET rawSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in saddr{};
        saddr.sin_family = AF_INET;
        saddr.sin_port = htons(receiverPort);
        saddr.sin_addr.s_addr = inet_addr("127.0.0.1");
        ::connect(rawSock, reinterpret_cast<sockaddr*>(&saddr), sizeof(saddr));

        // Replay sequence 202 (which was accepted in Test 1)
        auto frame = makeSignedWireFrame("OPEN_VALVE", 202);
        uint32_t len = static_cast<uint32_t>(frame.size());
        unsigned char hdr[4] = {
            static_cast<unsigned char>((len >> 24) & 0xFF),
            static_cast<unsigned char>((len >> 16) & 0xFF),
            static_cast<unsigned char>((len >> 8) & 0xFF),
            static_cast<unsigned char>(len & 0xFF)
        };
        send(rawSock, reinterpret_cast<char*>(hdr), 4, 0);
        send(rawSock, reinterpret_cast<char*>(frame.data()), static_cast<int>(frame.size()), 0);

        uint32_t statusCode = 0;
        std::string respMsg;
        bool respOk = readResponseFrame(rawSock, statusCode, respMsg);
        closesocket(rawSock);

        report("Receiver processed replayed frame", respOk);
        report("Receiver rejected replayed sequence (status != 0)", statusCode != 0, respMsg);
    }

    // -----------------------------------------------------------------------
    // Test 4: Oversized length field fails closed safely
    // -----------------------------------------------------------------------
    std::cout << "\n[Test 4: Oversized network frame safety]\n";
    {
        SOCKET rawSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in saddr{};
        saddr.sin_family = AF_INET;
        saddr.sin_port = htons(receiverPort);
        saddr.sin_addr.s_addr = inet_addr("127.0.0.1");
        ::connect(rawSock, reinterpret_cast<sockaddr*>(&saddr), sizeof(saddr));

        // Send length header claiming 10 MiB (> 1 MiB limit)
        unsigned char hdr[4] = {0x00, 0xA0, 0x00, 0x00};
        send(rawSock, reinterpret_cast<char*>(hdr), 4, 0);

        // Receiver must reject and close connection
        char buf[16];
        int r = recv(rawSock, buf, sizeof(buf), 0);
        report("Receiver closed connection on oversized frame", r <= 0);
        closesocket(rawSock);
    }

    // Stop receiver
    receiver.stop();
    report("SCADA Receiver stopped cleanly", !receiver.isRunning());

    auto stats = receiver.getStats();
    report("Receiver recorded commands accepted", stats.commandsAccepted >= 1);
    report("Receiver recorded commands rejected", stats.commandsRejected >= 2);

    // =======================================================================
    // Part B: Mutual TLS (mTLS) Transport Security Integration Tests
    // =======================================================================
    std::cout << "\n--------------------------------------------------------------------\n"
              << "       MUTUAL TLS (mTLS) TRANSPORT ENCRYPTION & AUTHENTICATION\n"
              << "--------------------------------------------------------------------\n\n";

    const std::string serverCertPath = (rootPath / "pki_test_certs" / "test_server.pem").string();
    const std::string serverKeyPath = (rootPath / "pki_test_certs" / "test_server.key").string();
    const std::string wrongCaCertPath = (rootPath / "pki_test_certs" / "test_wrong_ca.pem").string();
    const std::string wrongCaKeyPath = (rootPath / "pki_test_certs" / "wrong_ca.key").string();

    scada::ReceiverTlsConfig tlsConfig;
    tlsConfig.enabled = true;
    tlsConfig.serverCertPath = serverCertPath;
    tlsConfig.serverKeyPath = serverKeyPath;
    tlsConfig.caCertPath = trustedCaPath;
    tlsConfig.requireClientCert = true; // Mutual TLS authentication

    scada::ScadaReceiver tlsReceiver(bridge, "127.0.0.1", 0, "Operator_A", tlsConfig);
    bool tlsStartOk = tlsReceiver.start();
    report("Start SCADA Mutual-TLS Receiver on localhost", tlsStartOk && tlsReceiver.isRunning());
    uint16_t tlsPort = tlsReceiver.getPort();
    std::cout << "  mTLS Receiver bound to port: " << tlsPort << "\n\n";

    // -----------------------------------------------------------------------
    // Test 5: Legitimate Mutual TLS Handshake & Command Transmission
    // -----------------------------------------------------------------------
    std::cout << "[Test 5: Legitimate Mutual TLS (mTLS) Transmission]\n";
    {
        sender::TlsClientConfig clientTls;
        clientTls.enabled = true;
        clientTls.ca_file = trustedCaPath;
        clientTls.client_cert_file = unrevokedCertPath;
        clientTls.client_key_file = operatorKeyPath;
        clientTls.expected_server_name = "localhost";
        clientTls.verify_peer = true;

        sender::TcpClient tlsClient(clientTls);
        auto connRes = tlsClient.connect("127.0.0.1", tlsPort, 3000);
        report("Client established mTLS connection with Receiver", connRes == sender::ConnectResult::Success);
        report("mTLS transport active on client socket", tlsClient.isTlsActive());
        report("Negotiated TLS version and cipher are available",
               !tlsClient.getTlsVersion().empty() && !tlsClient.getTlsCipher().empty());

        auto frame = makeSignedWireFrame("CLOSE_VALVE", 210);
        auto sendRes = tlsClient.sendFrame(frame);
        report("Client sent framed command over mTLS stream", sendRes == sender::SendResult::Success);

        uint32_t statusCode = 999;
        std::string respMsg;
        bool respOk = tlsClient.readResponse(statusCode, respMsg, 3000);
        report("Receiver processed mTLS frame and returned response", respOk);
        report("Receiver accepted mTLS command (status 0)", statusCode == 0, respMsg);
        report("mTLS receipt includes CLOSED state and execution detail",
               respMsg.find("\"valve_open\":false") != std::string::npos &&
               respMsg.find("CLOSED") != std::string::npos, respMsg);
        report("PLC simulator executed CLOSE_VALVE over mTLS", !plc->getState().valveOpen);

        auto statusFrame = makeSignedWireFrame("STATUS", 302);
        report("STATUS request transmitted", tlsClient.sendFrame(statusFrame) == sender::SendResult::Success);
        respMsg.clear();
        bool statusRead = tlsClient.readResponse(statusCode, respMsg, 3000);
        report("STATUS returns current receiver state, without actuator execution",
               statusRead && statusCode == 0 && respMsg.find("\"outcome\":\"status\"") != std::string::npos &&
               respMsg.find("\"pressure_psi\":") != std::string::npos &&
               respMsg.find("\"data_source\":\"simulator\"") != std::string::npos, respMsg);

        const auto registeredFingerprint = bridge->findIdentity("Operator_A")->gghPublicKeyFingerprint;
        auto demoResult = bridge->executePredefinedTest("tamper_command");
        report("Attack lab rejects tampered command", !demoResult.accepted);
        report("Attack lab does not overwrite the live sender key binding",
               bridge->findIdentity("Operator_A")->gghPublicKeyFingerprint == registeredFingerprint);
        auto afterDemoFrame = makeSignedWireFrame("STATUS", 303);
        report("Real sender still works after an attack-lab scenario",
               tlsClient.sendFrame(afterDemoFrame) == sender::SendResult::Success &&
               tlsClient.readResponse(statusCode, respMsg, 3000) && statusCode == 0, respMsg);

        tlsClient.disconnect();
    }

    // -----------------------------------------------------------------------
    // Test 6: Untrusted Client Certificate Rejected by Receiver (mTLS Fail-Closed)
    // -----------------------------------------------------------------------
    std::cout << "\n[Test 6: Untrusted Client Certificate (Rogue CA) Handshake Failure]\n";
    {
        sender::TlsClientConfig rogueClientTls;
        rogueClientTls.enabled = true;
        rogueClientTls.ca_file = trustedCaPath;
        rogueClientTls.client_cert_file = wrongCaCertPath; // Untrusted cert signed by rogue CA
        rogueClientTls.client_key_file = wrongCaKeyPath;
        rogueClientTls.expected_server_name = "localhost";
        rogueClientTls.verify_peer = true;

        sender::TcpClient rogueClient(rogueClientTls);
        auto connRes = rogueClient.connect("127.0.0.1", tlsPort, 3000);
        bool clientRejected = (connRes != sender::ConnectResult::Success);
        if (!clientRejected) {
            // In TLS 1.3, server rejection alert is received upon frame transmission / read
            auto frame = makeSignedWireFrame("OPEN_VALVE", 215);
            auto sendRes = rogueClient.sendFrame(frame);
            uint32_t code = 0;
            std::string msg;
            bool readRes = rogueClient.readResponse(code, msg, 1000);
            if (sendRes != sender::SendResult::Success || !readRes) {
                clientRejected = true;
            }
        }
        report("Receiver rejected untrusted client certificate (handshake failed)", clientRejected);
        rogueClient.disconnect();
    }

    // -----------------------------------------------------------------------
    // Test 7: Untrusted Server Certificate Rejected by Client
    // -----------------------------------------------------------------------
    std::cout << "\n[Test 7: Client Rejects Untrusted Server Certificate]\n";
    {
        sender::TlsClientConfig distrustingClient;
        distrustingClient.enabled = true;
        distrustingClient.ca_file = wrongCaCertPath; // Client trusts only rogue CA; receiver presents test_ca cert
        distrustingClient.client_cert_file = unrevokedCertPath;
        distrustingClient.client_key_file = operatorKeyPath;
        distrustingClient.expected_server_name = "localhost";
        distrustingClient.verify_peer = true;

        sender::TcpClient client(distrustingClient);
        auto connRes = client.connect("127.0.0.1", tlsPort, 3000);
        report("Client rejected receiver with untrusted server certificate",
               connRes != sender::ConnectResult::Success);
        client.disconnect();
    }

    tlsReceiver.stop();
    report("SCADA mTLS Receiver stopped cleanly", !tlsReceiver.isRunning());

    auto tlsStats = tlsReceiver.getStats();
    report("mTLS Receiver recorded commands accepted", tlsStats.commandsAccepted >= 1);
    report("mTLS Receiver recorded TLS handshake failures", tlsStats.tlsHandshakeFailures >= 1);
    bool detailedHandshake = false;
    bool staleHandshakeContext = false;
    for (const auto& event : monitor->getRecentEvents()) {
        if (event.details.find("TLS Handshake Failure") == std::string::npos) continue;
        detailedHandshake = detailedHandshake ||
            (event.category == "TRANSPORT" && event.details.find("SSL error") != std::string::npos &&
             event.details.find("peer 127.0.0.1:") != std::string::npos);
        staleHandshakeContext = staleHandshakeContext || !event.command.empty() || !event.userId.empty();
    }
    report("TLS failures include transport diagnostics and actual peer address", detailedHandshake);
    report("TLS failures do not claim a previous command or authenticated user", !staleHandshakeContext);

    std::cout << "\n====================================================================\n"
              << "   NETWORK & mTLS INTEGRATION RESULTS: " << g_passed << " PASSED, " << g_failed << " FAILED\n"
              << "====================================================================\n\n";

    return g_failed == 0 ? 0 : 1;
}
