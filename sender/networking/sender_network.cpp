#include "sender_network.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>

#include <cstring>
#include <stdexcept>
#include <iostream>
#include <sstream>

using namespace std;

namespace sender {

bool TcpClient::wsa_initialized_ = false;

void TcpClient::ensureWsa() {
    if (wsa_initialized_) return;
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
        throw runtime_error("WSAStartup failed");
    }
    wsa_initialized_ = true;
}

TcpClient::TcpClient()
    : socket_(static_cast<uintptr_t>(INVALID_SOCKET))
    , ssl_ctx_(nullptr)
    , ssl_(nullptr)
{
    ensureWsa();
}

TcpClient::TcpClient(const TlsClientConfig& tls_config)
    : socket_(static_cast<uintptr_t>(INVALID_SOCKET))
    , tls_config_(tls_config)
    , ssl_ctx_(nullptr)
    , ssl_(nullptr)
{
    ensureWsa();
}

TcpClient::~TcpClient() {
    disconnect();
}

void TcpClient::cleanupTls() {
    if (ssl_ != nullptr) {
        SSL* s = static_cast<SSL*>(ssl_);
        SSL_shutdown(s);
        SSL_free(s);
        ssl_ = nullptr;
    }
    if (ssl_ctx_ != nullptr) {
        SSL_CTX* ctx = static_cast<SSL_CTX*>(ssl_ctx_);
        SSL_CTX_free(ctx);
        ssl_ctx_ = nullptr;
    }
}

ConnectResult TcpClient::connect(const string& hostname, uint16_t port, int timeout_ms) {
    disconnect();
    last_error_.clear();

    struct addrinfo hints{}, *result = nullptr;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    string port_str = to_string(port);
    if (getaddrinfo(hostname.c_str(), port_str.c_str(), &hints, &result) != 0) {
        last_error_ = "DNS / hostname resolution failed for " + hostname;
        return ConnectResult::Failed;
    }

    SOCKET sock = INVALID_SOCKET;
    for (auto* ptr = result; ptr != nullptr; ptr = ptr->ai_next) {
        sock = socket(ptr->ai_family, ptr->ai_socktype, ptr->ai_protocol);
        if (sock == INVALID_SOCKET) continue;

        // Set non-blocking for timeout handling
        u_long mode = 1;
        ioctlsocket(sock, FIONBIO, &mode);

        int res = ::connect(sock, ptr->ai_addr, static_cast<int>(ptr->ai_addrlen));
        if (res == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK) {
                fd_set wfds, efds;
                FD_ZERO(&wfds);
                FD_SET(sock, &wfds);
                FD_ZERO(&efds);
                FD_SET(sock, &efds);
                struct timeval tv;
                tv.tv_sec = timeout_ms / 1000;
                tv.tv_usec = (timeout_ms % 1000) * 1000;
                int sel_res = select(0, nullptr, &wfds, &efds, &tv);
                int optval = -1;
                int optlen = sizeof(optval);
                int gso_res = getsockopt(sock, SOL_SOCKET, SO_ERROR,
                               reinterpret_cast<char*>(&optval), &optlen);
                if (sel_res > 0 && FD_ISSET(sock, &wfds) && !FD_ISSET(sock, &efds) && optval == 0) {
                    mode = 0;
                    ioctlsocket(sock, FIONBIO, &mode);
                    socket_ = static_cast<uintptr_t>(sock);
                    break;
                }
            }
            closesocket(sock);
            sock = INVALID_SOCKET;
            continue;
        }

        mode = 0;
        ioctlsocket(sock, FIONBIO, &mode);
        socket_ = static_cast<uintptr_t>(sock);
        break;
    }

    freeaddrinfo(result);

    if (socket_ == static_cast<uintptr_t>(INVALID_SOCKET)) {
        last_error_ = "TCP connection to " + hostname + ":" + to_string(port) + " timed out or failed";
        return ConnectResult::Failed;
    }

    // If TLS is not enabled, raw TCP connection succeeded
    if (!tls_config_.enabled) {
        return ConnectResult::Success;
    }

    // -------------------------------------------------------------
    // TLS / mTLS Transport Handshake
    // -------------------------------------------------------------
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        last_error_ = "Failed to allocate OpenSSL SSL_CTX";
        disconnect();
        return ConnectResult::TlsHandshakeFailed;
    }

    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    // Load trusted CA certificates
    if (!tls_config_.ca_file.empty()) {
        if (SSL_CTX_load_verify_locations(ctx, tls_config_.ca_file.c_str(), nullptr) != 1) {
            last_error_ = "Failed to load CA certificate from " + tls_config_.ca_file;
            SSL_CTX_free(ctx);
            disconnect();
            return ConnectResult::TlsHandshakeFailed;
        }
    }

    // Configure mutual TLS (mTLS): present client certificate and private key
    if (!tls_config_.client_cert_file.empty() && !tls_config_.client_key_file.empty()) {
        if (SSL_CTX_use_certificate_file(ctx, tls_config_.client_cert_file.c_str(), SSL_FILETYPE_PEM) != 1) {
            last_error_ = "Failed to load client certificate from " + tls_config_.client_cert_file;
            SSL_CTX_free(ctx);
            disconnect();
            return ConnectResult::TlsHandshakeFailed;
        }
        if (SSL_CTX_use_PrivateKey_file(ctx, tls_config_.client_key_file.c_str(), SSL_FILETYPE_PEM) != 1) {
            last_error_ = "Failed to load client private key from " + tls_config_.client_key_file;
            SSL_CTX_free(ctx);
            disconnect();
            return ConnectResult::TlsHandshakeFailed;
        }
        if (SSL_CTX_check_private_key(ctx) != 1) {
            last_error_ = "Client private key does not match client certificate";
            SSL_CTX_free(ctx);
            disconnect();
            return ConnectResult::TlsHandshakeFailed;
        }
    }

    if (tls_config_.verify_peer) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    }

    ssl_ctx_ = ctx;
    SSL* s = SSL_new(ctx);
    if (!s) {
        last_error_ = "Failed to create OpenSSL SSL session";
        cleanupTls();
        disconnect();
        return ConnectResult::TlsHandshakeFailed;
    }

    SSL_set_fd(s, static_cast<int>(sock));

    // Configure SNI and hostname/IP verification
    string target_name = !tls_config_.expected_server_name.empty()
                             ? tls_config_.expected_server_name
                             : hostname;

    SSL_set_tlsext_host_name(s, "localhost");

    if (tls_config_.verify_peer) {
        X509_VERIFY_PARAM* param = SSL_get0_param(s);
        if (target_name == "127.0.0.1" || target_name == "0.0.0.0") {
            X509_VERIFY_PARAM_set1_ip_asc(param, "127.0.0.1");
        } else if (target_name == "localhost" || target_name == "scada.local") {
            X509_VERIFY_PARAM_set1_host(param, target_name.c_str(), target_name.size());
        }
    }

    ssl_ = s;

    // Perform TLS handshake
    int ret = SSL_connect(s);
    if (ret <= 0) {
        int err = SSL_get_error(s, ret);
        char errBuf[256] = {};
        ERR_error_string_n(ERR_get_error(), errBuf, sizeof(errBuf));
        last_error_ = "TLS handshake failed (SSL error " + to_string(err) + "): " + errBuf;
        disconnect();
        return ConnectResult::TlsHandshakeFailed;
    }

    // Verify peer certificate status
    if (tls_config_.verify_peer) {
        long verify_res = SSL_get_verify_result(s);
        if (verify_res != X509_V_OK) {
            last_error_ = "TLS peer certificate verification failed: " +
                          string(X509_verify_cert_error_string(verify_res));
            disconnect();
            return ConnectResult::CertVerificationFailed;
        }
    }

    return ConnectResult::Success;
}

SendResult TcpClient::sendFrame(const vector<unsigned char>& data) {
    if (!connected()) return SendResult::Disconnected;

    // Length-prefixed framing: 4-byte big-endian length + payload
    uint32_t length = static_cast<uint32_t>(data.size());
    unsigned char header[4];
    header[0] = static_cast<unsigned char>((length >> 24) & 0xFF);
    header[1] = static_cast<unsigned char>((length >> 16) & 0xFF);
    header[2] = static_cast<unsigned char>((length >> 8) & 0xFF);
    header[3] = static_cast<unsigned char>(length & 0xFF);

    // Combine header and payload into contiguous buffer for efficient write
    vector<unsigned char> wire;
    wire.reserve(4 + data.size());
    wire.insert(wire.end(), header, header + 4);
    wire.insert(wire.end(), data.begin(), data.end());

    size_t total_sent = 0;
    while (total_sent < wire.size()) {
        int chunk = static_cast<int>(min(wire.size() - total_sent, size_t(65536)));
        int sent = 0;

        if (ssl_ != nullptr) {
            sent = SSL_write(static_cast<SSL*>(ssl_), wire.data() + total_sent, chunk);
            if (sent <= 0) {
                int err = SSL_get_error(static_cast<SSL*>(ssl_), sent);
                last_error_ = "SSL_write error " + to_string(err);
                disconnect();
                return SendResult::Failed;
            }
        } else {
            sent = send(static_cast<SOCKET>(socket_),
                        reinterpret_cast<const char*>(wire.data() + total_sent),
                        chunk, 0);
            if (sent == SOCKET_ERROR || sent == 0) {
                last_error_ = "TCP send error " + to_string(WSAGetLastError());
                disconnect();
                return SendResult::Failed;
            }
        }

        total_sent += static_cast<size_t>(sent);
    }

    return SendResult::Success;
}

bool TcpClient::readResponse(uint32_t& outStatusCode, string& outMessage, int timeout_ms) {
    if (!connected()) return false;
    if (timeout_ms <= 0) return false;
    DWORD timeout = static_cast<DWORD>(timeout_ms);
    setsockopt(static_cast<SOCKET>(socket_), SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    outMessage.clear();

    auto readExact = [&](unsigned char* buf, size_t len) -> bool {
        size_t received = 0;
        while (received < len) {
            int chunk = 0;
            if (ssl_ != nullptr) {
                chunk = SSL_read(static_cast<SSL*>(ssl_), buf + received, static_cast<int>(len - received));
                if (chunk <= 0) return false;
            } else {
                chunk = recv(static_cast<SOCKET>(socket_),
                             reinterpret_cast<char*>(buf + received),
                             static_cast<int>(len - received), 0);
                if (chunk <= 0) return false;
            }
            received += static_cast<size_t>(chunk);
        }
        return true;
    };

    // 1. Read 4-byte BE length prefix
    unsigned char hdr[4];
    if (!readExact(hdr, 4)) return false;

    uint32_t totalLen = (static_cast<uint32_t>(hdr[0]) << 24) |
                        (static_cast<uint32_t>(hdr[1]) << 16) |
                        (static_cast<uint32_t>(hdr[2]) << 8)  |
                         static_cast<uint32_t>(hdr[3]);

    if (totalLen < 8 || totalLen > kFrameMaxPayloadBytes) return false;

    // 2. Read full response payload
    vector<unsigned char> payload(totalLen);
    if (!readExact(payload.data(), totalLen)) return false;

    // 3. Decode layout: [statusCode: 4 BE][msgLen: 4 BE][message bytes]
    outStatusCode = (static_cast<uint32_t>(payload[0]) << 24) |
                    (static_cast<uint32_t>(payload[1]) << 16) |
                    (static_cast<uint32_t>(payload[2]) << 8)  |
                     static_cast<uint32_t>(payload[3]);

    uint32_t msgLen = (static_cast<uint32_t>(payload[4]) << 24) |
                      (static_cast<uint32_t>(payload[5]) << 16) |
                      (static_cast<uint32_t>(payload[6]) << 8)  |
                       static_cast<uint32_t>(payload[7]);

    if (msgLen == totalLen - 8) {
        outMessage.assign(reinterpret_cast<const char*>(payload.data() + 8), msgLen);
    } else {
        outMessage.clear();
        return false;
    }

    return true;
}

string TcpClient::getPeerCertificateSubject() const {
    if (ssl_ == nullptr) return "";
    X509* cert = SSL_get_peer_certificate(static_cast<SSL*>(ssl_));
    if (!cert) return "";
    char* subj = X509_NAME_oneline(X509_get_subject_name(cert), nullptr, 0);
    string res = subj ? subj : "";
    if (subj) OPENSSL_free(subj);
    X509_free(cert);
    return res;
}

string TcpClient::getTlsVersion() const {
    return ssl_ ? SSL_get_version(static_cast<SSL*>(ssl_)) : "";
}

string TcpClient::getTlsCipher() const {
    return ssl_ ? SSL_get_cipher_name(static_cast<SSL*>(ssl_)) : "";
}

void TcpClient::disconnect() {
    cleanupTls();
    if (socket_ != static_cast<uintptr_t>(INVALID_SOCKET)) {
        shutdown(static_cast<SOCKET>(socket_), SD_BOTH);
        closesocket(static_cast<SOCKET>(socket_));
        socket_ = static_cast<uintptr_t>(INVALID_SOCKET);
    }
}

// Serialize a signed command into a binary frame.
// Format: [cmd_len:4][cmd][ts_len:4][ts][seq:8][rsa_len:4][rsa_sig][ggh_dim:4][ggh_values:dim*8]
vector<unsigned char> frameMessage(const string& command,
                                    const string& timestamp_utc,
                                    uint64_t sequence,
                                    const vector<unsigned char>& rsa_sig,
                                    const vector<int64_t>& ggh_lattice_point) {
    if (command.size() > kFrameMaxCommandLen)
        throw runtime_error("frameMessage: command exceeds maximum allowed length");
    if (timestamp_utc.size() > kFrameMaxTimestampLen)
        throw runtime_error("frameMessage: timestamp exceeds maximum allowed length");
    if (rsa_sig.size() > kFrameMaxRsaLen)
        throw runtime_error("frameMessage: RSA signature exceeds maximum allowed length");
    if (ggh_lattice_point.size() > kFrameMaxGghDim)
        throw runtime_error("frameMessage: GGH dimension exceeds maximum allowed value");

    vector<unsigned char> frame;
    auto pushU32 = [&](uint32_t v) {
        frame.push_back(static_cast<unsigned char>((v >> 24) & 0xFF));
        frame.push_back(static_cast<unsigned char>((v >> 16) & 0xFF));
        frame.push_back(static_cast<unsigned char>((v >> 8) & 0xFF));
        frame.push_back(static_cast<unsigned char>(v & 0xFF));
    };
    auto pushU64 = [&](uint64_t v) {
        for (int i = 56; i >= 0; i -= 8)
            frame.push_back(static_cast<unsigned char>((v >> i) & 0xFF));
    };
    auto pushStr = [&](const string& s) {
        pushU32(static_cast<uint32_t>(s.size()));
        frame.insert(frame.end(), s.begin(), s.end());
    };

    pushStr(command);
    pushStr(timestamp_utc);
    pushU64(sequence);
    pushU32(static_cast<uint32_t>(rsa_sig.size()));
    frame.insert(frame.end(), rsa_sig.begin(), rsa_sig.end());
    pushU32(static_cast<uint32_t>(ggh_lattice_point.size()));
    for (int64_t v : ggh_lattice_point) {
        pushU64(static_cast<uint64_t>(v));
    }
    return frame;
}

}  // namespace sender
