#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <vector>
#include <mutex>
#include <unordered_set>

#include "../bridge/hybrid_pki_bridge.h"
#include "../command/command.h"
#include "../command/command_parser.h"

namespace scada {

struct ReceiverStats {
    std::uint64_t connectionsAccepted{0};
    std::uint64_t framesReceived{0};
    std::uint64_t commandsAccepted{0};
    std::uint64_t commandsRejected{0};
    std::uint64_t framingErrors{0};
    std::uint64_t tlsHandshakeFailures{0};
};

struct ReceiverTlsConfig {
    bool enabled = false;
    std::string serverCertPath;    // e.g. "pki_test_certs/test_server.pem"
    std::string serverKeyPath;     // e.g. "pki_test_certs/test_server.key"
    std::string caCertPath;        // e.g. "pki_test_certs/test_ca.pem"
    bool requireClientCert = true; // mTLS: enforce valid client certificate signed by CA
};

class ScadaReceiver {
public:
    ScadaReceiver(
        std::shared_ptr<HybridPKIBridge> bridge,
        const std::string& bindAddress = "127.0.0.1",
        uint16_t port = 5020,
        const std::string& defaultIdentity = "Operator_A",
        const ReceiverTlsConfig& tlsConfig = {}
    );

    ~ScadaReceiver();

    ScadaReceiver(const ScadaReceiver&) = delete;
    ScadaReceiver& operator=(const ScadaReceiver&) = delete;

    void setTlsConfig(const ReceiverTlsConfig& config) { tlsConfig_ = config; }
    const ReceiverTlsConfig& getTlsConfig() const { return tlsConfig_; }

    bool start();
    void stop();

    bool isRunning() const { return running_.load(); }
    uint16_t getPort() const { return port_; }
    ReceiverStats getStats() const;
    std::vector<BridgeValidationResult> getRecentCommands() const;

    // Direct frame processing helper (for synchronous testing and receiver loop)
    BridgeValidationResult processFrame(
        const std::vector<unsigned char>& framePayload,
        std::uint64_t currentTime,
        const std::string& clientIdentity = ""
    );

private:
    static bool ensureWsa();
    static bool wsaInitialized_;

    void listenerLoop();
    void handleClient(SOCKET clientSock);

    bool readExact(SOCKET sock, unsigned char* buffer, size_t count);
    bool readFrame(SOCKET sock, std::vector<unsigned char>& outPayload, std::string& errorMsg);
    bool sendResponse(SOCKET sock, uint32_t statusCode, const std::string& message);

    bool readTlsExact(void* ssl, unsigned char* buffer, size_t count);
    bool readTlsFrame(void* ssl, std::vector<unsigned char>& outPayload, std::string& errorMsg);
    bool sendTlsResponse(void* ssl, uint32_t statusCode, const std::string& message);

    std::shared_ptr<HybridPKIBridge> bridge_;
    std::string bindAddress_;
    uint16_t port_;
    std::string defaultIdentity_;
    ReceiverTlsConfig tlsConfig_;

    SOCKET listenSock_{INVALID_SOCKET};
    void* sslCtx_{nullptr};
    std::atomic<bool> running_{false};
    std::unique_ptr<std::thread> listenerThread_;

    std::mutex clientsMutex_;
    std::unordered_set<SOCKET> clientSockets_;
    struct ClientWorker {
        std::thread thread;
        std::shared_ptr<std::atomic<bool>> done;
    };
    std::vector<ClientWorker> clientThreads_;
    mutable std::mutex statsMutex_;

    mutable ReceiverStats stats_;
    std::vector<BridgeValidationResult> commandHistory_;
};

} // namespace scada
