#ifndef SENDER_NETWORK_HPP
#define SENDER_NETWORK_HPP

#include <cstdint>
#include <string>
#include <vector>

namespace sender {

enum class ConnectResult {
    Success,
    Failed,
    Timeout,
    TlsHandshakeFailed,
    CertVerificationFailed
};

enum class SendResult {
    Success,
    Failed,
    Disconnected
};

struct TlsClientConfig {
    bool enabled = false;
    std::string ca_file;              // Path to Root CA cert (e.g. pki_test_certs/test_ca.pem)
    std::string client_cert_file;     // Path to Client cert (e.g. pki_test_certs/test_operator.pem)
    std::string client_key_file;      // Path to Client private key (e.g. pki_test_certs/test_operator.key)
    std::string expected_server_name; // Server hostname or SAN, e.g. "localhost"
    bool verify_peer = true;
};

class TcpClient {
public:
    TcpClient();
    explicit TcpClient(const TlsClientConfig& tls_config);
    ~TcpClient();

    TcpClient(const TcpClient&) = delete;
    TcpClient& operator=(const TcpClient&) = delete;

    void setTlsConfig(const TlsClientConfig& config) { tls_config_ = config; }
    const TlsClientConfig& getTlsConfig() const { return tls_config_; }

    ConnectResult connect(const std::string& hostname, uint16_t port,
                          int timeout_ms = 3000);
    SendResult sendFrame(const std::vector<unsigned char>& data);
    bool readResponse(uint32_t& outStatusCode, std::string& outMessage, int timeout_ms = 5000);
    void disconnect();
    bool connected() const { return socket_ != static_cast<uintptr_t>(-1); }
    bool isTlsActive() const { return ssl_ != nullptr; }
    std::string getPeerCertificateSubject() const;
    std::string getTlsVersion() const;
    std::string getTlsCipher() const;
    std::string getLastError() const { return last_error_; }

private:
    uintptr_t socket_;
    TlsClientConfig tls_config_;
    void* ssl_ctx_{nullptr};
    void* ssl_{nullptr};
    std::string last_error_;

    static bool wsa_initialized_;
    static void ensureWsa();
    void cleanupTls();
};

// Wire-protocol limits (enforced in frameMessage; documented in docs/tcp_protocol.md).
static constexpr uint32_t kFrameMaxCommandLen   = 4096;
static constexpr uint32_t kFrameMaxTimestampLen = 64;
static constexpr uint32_t kFrameMaxRsaLen       = 1024;
static constexpr uint32_t kFrameMaxGghDim       = 256;
static constexpr uint32_t kFrameMaxPayloadBytes = 1u << 20;  // 1 MiB

std::vector<unsigned char> frameMessage(const std::string& command,
                                         const std::string& timestamp_utc,
                                         uint64_t sequence,
                                         const std::vector<unsigned char>& rsa_sig,
                                         const std::vector<int64_t>& ggh_lattice_point);

}  // namespace sender

#endif  // SENDER_NETWORK_HPP
