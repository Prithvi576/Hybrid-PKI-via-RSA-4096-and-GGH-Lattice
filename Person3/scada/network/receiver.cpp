#include "receiver.h"
#include "../command/command_parser.h"

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>

#include <iostream>
#include <sstream>
#include <iomanip>
#include <cstring>
#include <chrono>

using namespace std;

namespace scada {

static constexpr uint32_t MAX_PAYLOAD_BYTES = 1048576; // 1 MiB ceiling

bool ScadaReceiver::wsaInitialized_ = false;

bool ScadaReceiver::ensureWsa() {
    if (wsaInitialized_) return true;
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        return false;
    }
    wsaInitialized_ = true;
    return true;
}

ScadaReceiver::ScadaReceiver(
    shared_ptr<HybridPKIBridge> bridge,
    const string& bindAddress,
    uint16_t port,
    const string& defaultIdentity,
    const ReceiverTlsConfig& tlsConfig
)
    : bridge_(std::move(bridge))
    , bindAddress_(bindAddress.empty() ? "0.0.0.0" : bindAddress)
    , port_(port)
    , defaultIdentity_(defaultIdentity)
    , tlsConfig_(tlsConfig)
    , listenSock_(INVALID_SOCKET)
    , sslCtx_(nullptr)
    , running_(false)
{
    ensureWsa();
}

ScadaReceiver::~ScadaReceiver() {
    stop();
}

bool ScadaReceiver::start() {
    if (running_.load()) return true;

    // -------------------------------------------------------------
    // Configure TLS / mTLS Server Context if enabled
    // -------------------------------------------------------------
    if (tlsConfig_.enabled) {
        if (tlsConfig_.serverCertPath.empty() || tlsConfig_.serverKeyPath.empty() ||
            (tlsConfig_.requireClientCert && tlsConfig_.caCertPath.empty())) {
            return false;
        }
        SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
        if (!ctx) return false;

        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

        // Load server certificate & private key
        if (!tlsConfig_.serverCertPath.empty()) {
            if (SSL_CTX_use_certificate_file(ctx, tlsConfig_.serverCertPath.c_str(), SSL_FILETYPE_PEM) != 1) {
                SSL_CTX_free(ctx);
                return false;
            }
        }

        if (!tlsConfig_.serverKeyPath.empty()) {
            if (SSL_CTX_use_PrivateKey_file(ctx, tlsConfig_.serverKeyPath.c_str(), SSL_FILETYPE_PEM) != 1) {
                SSL_CTX_free(ctx);
                return false;
            }
            if (SSL_CTX_check_private_key(ctx) != 1) {
                SSL_CTX_free(ctx);
                return false;
            }
        }

        // Configure client certificate verification (mTLS)
        if (!tlsConfig_.caCertPath.empty()) {
            if (SSL_CTX_load_verify_locations(ctx, tlsConfig_.caCertPath.c_str(), nullptr) != 1) {
                SSL_CTX_free(ctx);
                return false;
            }

            if (tlsConfig_.requireClientCert) {
                SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
                STACK_OF(X509_NAME)* caList = SSL_load_client_CA_file(tlsConfig_.caCertPath.c_str());
                if (caList) {
                    SSL_CTX_set_client_CA_list(ctx, caList);
                }
            } else {
                SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
            }
        }

        sslCtx_ = ctx;
    }

    // -------------------------------------------------------------
    // Bind and listen TCP socket
    // -------------------------------------------------------------
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        if (sslCtx_) {
            SSL_CTX_free(static_cast<SSL_CTX*>(sslCtx_));
            sslCtx_ = nullptr;
        }
        return false;
    }

    // Fast port reuse
    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port_);
    addr.sin_addr.s_addr = inet_addr(bindAddress_.c_str());

    if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        closesocket(s);
        if (sslCtx_) {
            SSL_CTX_free(static_cast<SSL_CTX*>(sslCtx_));
            sslCtx_ = nullptr;
        }
        return false;
    }

    if (listen(s, 16) != 0) {
        closesocket(s);
        if (sslCtx_) {
            SSL_CTX_free(static_cast<SSL_CTX*>(sslCtx_));
            sslCtx_ = nullptr;
        }
        return false;
    }

    // If port was 0, retrieve dynamic assigned port
    if (port_ == 0) {
        int addrlen = sizeof(addr);
        if (getsockname(s, reinterpret_cast<sockaddr*>(&addr), &addrlen) == 0) {
            port_ = ntohs(addr.sin_port);
        }
    }

    listenSock_ = s;
    running_.store(true);

    listenerThread_ = make_unique<thread>(&ScadaReceiver::listenerLoop, this);
    return true;
}

void ScadaReceiver::stop() {
    if (!running_.exchange(false)) return;

    if (listenSock_ != INVALID_SOCKET) {
        closesocket(listenSock_);
        listenSock_ = INVALID_SOCKET;
    }

    if (listenerThread_ && listenerThread_->joinable()) {
        listenerThread_->join();
        listenerThread_.reset();
    }

    {
        lock_guard<mutex> lock(clientsMutex_);
        for (SOCKET socket : clientSockets_) shutdown(socket, SD_BOTH);
    }
    for (auto& worker : clientThreads_) if (worker.thread.joinable()) worker.thread.join();
    clientThreads_.clear();

    if (sslCtx_ != nullptr) {
        SSL_CTX_free(static_cast<SSL_CTX*>(sslCtx_));
        sslCtx_ = nullptr;
    }
}

ReceiverStats ScadaReceiver::getStats() const {
    lock_guard<mutex> lock(statsMutex_);
    return stats_;
}

vector<BridgeValidationResult> ScadaReceiver::getRecentCommands() const {
    lock_guard<mutex> lock(statsMutex_);
    return commandHistory_;
}

void ScadaReceiver::listenerLoop() {
    while (running_.load()) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(listenSock_, &rfds);

        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 200000; // 200ms tick for clean shutdown check

        int sel = select(0, &rfds, nullptr, nullptr, &tv);
        if (sel <= 0) continue;

        sockaddr_in clientAddr{};
        int clientLen = sizeof(clientAddr);
        SOCKET clientSock = accept(listenSock_, reinterpret_cast<sockaddr*>(&clientAddr), &clientLen);
        if (clientSock == INVALID_SOCKET) continue;

        { lock_guard<mutex> statsLock(statsMutex_); ++stats_.connectionsAccepted; }

        // Bound unauthenticated work, and retain workers until clean shutdown.
        {
            lock_guard<mutex> lock(clientsMutex_);
            if (clientSockets_.size() >= 32) {
                closesocket(clientSock);
                continue;
            }
            clientSockets_.insert(clientSock);
        }
        DWORD timeout = 5000;
        setsockopt(clientSock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
        setsockopt(clientSock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
        for (auto it = clientThreads_.begin(); it != clientThreads_.end();) {
            if (it->done->load()) {
                it->thread.join();
                it = clientThreads_.erase(it);
            } else ++it;
        }
        auto done = make_shared<atomic<bool>>(false);
        thread worker([this, clientSock, done]() {
            handleClient(clientSock);
            lock_guard<mutex> lock(clientsMutex_);
            closesocket(clientSock);
            clientSockets_.erase(clientSock);
            done->store(true);
        });
        clientThreads_.push_back({std::move(worker), done});
    }
}

bool ScadaReceiver::readExact(SOCKET sock, unsigned char* buffer, size_t count) {
    size_t received = 0;
    while (received < count) {
        int r = recv(
            sock,
            reinterpret_cast<char*>(buffer + received),
            static_cast<int>(count - received),
            0
        );
        if (r <= 0) return false;
        received += static_cast<size_t>(r);
    }
    return true;
}

bool ScadaReceiver::readFrame(SOCKET sock, vector<unsigned char>& outPayload, string& error) {
    unsigned char header[4];
    if (!readExact(sock, header, 4)) {
        error = "Failed to read 4-byte frame header";
        return false;
    }

    uint32_t length = (static_cast<uint32_t>(header[0]) << 24) |
                      (static_cast<uint32_t>(header[1]) << 16) |
                      (static_cast<uint32_t>(header[2]) << 8)  |
                       static_cast<uint32_t>(header[3]);

    if (length == 0) {
        error = "Frame length is zero";
        return false;
    }

    if (length > MAX_PAYLOAD_BYTES) {
        error = "Frame length " + to_string(length) + " exceeds maximum ceiling of " +
                to_string(MAX_PAYLOAD_BYTES) + " bytes";
        return false;
    }

    outPayload.resize(length);
    if (!readExact(sock, outPayload.data(), length)) {
        error = "Truncated payload: expected " + to_string(length) + " bytes";
        return false;
    }

    return true;
}

bool ScadaReceiver::sendResponse(SOCKET sock, uint32_t statusCode, const string& message) {
    vector<unsigned char> resp;
    auto pushU32 = [&](uint32_t v) {
        resp.push_back(static_cast<unsigned char>((v >> 24) & 0xFF));
        resp.push_back(static_cast<unsigned char>((v >> 16) & 0xFF));
        resp.push_back(static_cast<unsigned char>((v >> 8) & 0xFF));
        resp.push_back(static_cast<unsigned char>(v & 0xFF));
    };

    pushU32(statusCode);
    pushU32(static_cast<uint32_t>(message.size()));
    resp.insert(resp.end(), message.begin(), message.end());

    vector<unsigned char> framedResp;
    uint32_t totalLen = static_cast<uint32_t>(resp.size());
    framedResp.push_back(static_cast<unsigned char>((totalLen >> 24) & 0xFF));
    framedResp.push_back(static_cast<unsigned char>((totalLen >> 16) & 0xFF));
    framedResp.push_back(static_cast<unsigned char>((totalLen >> 8) & 0xFF));
    framedResp.push_back(static_cast<unsigned char>(totalLen & 0xFF));
    framedResp.insert(framedResp.end(), resp.begin(), resp.end());

    size_t sent = 0;
    while (sent < framedResp.size()) {
        int r = send(
            sock,
            reinterpret_cast<const char*>(framedResp.data() + sent),
            static_cast<int>(framedResp.size() - sent),
            0
        );
        if (r <= 0) return false;
        sent += static_cast<size_t>(r);
    }
    return true;
}

bool ScadaReceiver::readTlsExact(void* sslPtr, unsigned char* buffer, size_t count) {
    SSL* s = static_cast<SSL*>(sslPtr);
    size_t received = 0;
    while (received < count) {
        int r = SSL_read(s, buffer + received, static_cast<int>(count - received));
        if (r <= 0) return false;
        received += static_cast<size_t>(r);
    }
    return true;
}

bool ScadaReceiver::readTlsFrame(void* sslPtr, vector<unsigned char>& outPayload, string& error) {
    unsigned char header[4];
    if (!readTlsExact(sslPtr, header, 4)) {
        error = "Failed to read 4-byte frame header over TLS";
        return false;
    }

    uint32_t length = (static_cast<uint32_t>(header[0]) << 24) |
                      (static_cast<uint32_t>(header[1]) << 16) |
                      (static_cast<uint32_t>(header[2]) << 8)  |
                       static_cast<uint32_t>(header[3]);

    if (length == 0) {
        error = "Frame length is zero";
        return false;
    }

    if (length > MAX_PAYLOAD_BYTES) {
        error = "Frame length " + to_string(length) + " exceeds maximum ceiling of " +
                to_string(MAX_PAYLOAD_BYTES) + " bytes";
        return false;
    }

    outPayload.resize(length);
    if (!readTlsExact(sslPtr, outPayload.data(), length)) {
        error = "Truncated payload: expected " + to_string(length) + " bytes over TLS";
        return false;
    }

    return true;
}

bool ScadaReceiver::sendTlsResponse(void* sslPtr, uint32_t statusCode, const string& message) {
    SSL* s = static_cast<SSL*>(sslPtr);
    vector<unsigned char> resp;
    auto pushU32 = [&](uint32_t v) {
        resp.push_back(static_cast<unsigned char>((v >> 24) & 0xFF));
        resp.push_back(static_cast<unsigned char>((v >> 16) & 0xFF));
        resp.push_back(static_cast<unsigned char>((v >> 8) & 0xFF));
        resp.push_back(static_cast<unsigned char>(v & 0xFF));
    };

    pushU32(statusCode);
    pushU32(static_cast<uint32_t>(message.size()));
    resp.insert(resp.end(), message.begin(), message.end());

    vector<unsigned char> framedResp;
    uint32_t totalLen = static_cast<uint32_t>(resp.size());
    framedResp.push_back(static_cast<unsigned char>((totalLen >> 24) & 0xFF));
    framedResp.push_back(static_cast<unsigned char>((totalLen >> 16) & 0xFF));
    framedResp.push_back(static_cast<unsigned char>((totalLen >> 8) & 0xFF));
    framedResp.push_back(static_cast<unsigned char>(totalLen & 0xFF));
    framedResp.insert(framedResp.end(), resp.begin(), resp.end());

    size_t sent = 0;
    while (sent < framedResp.size()) {
        int r = SSL_write(s, framedResp.data() + sent, static_cast<int>(framedResp.size() - sent));
        if (r <= 0) return false;
        sent += static_cast<size_t>(r);
    }
    return true;
}

void ScadaReceiver::handleClient(SOCKET clientSock) {
    // -------------------------------------------------------------
    // TLS / mTLS Client Connection Mode
    // -------------------------------------------------------------
    if (sslCtx_ != nullptr) {
        SSL* ssl = SSL_new(static_cast<SSL_CTX*>(sslCtx_));
        if (!ssl) {
            return;
        }

        SSL_set_fd(ssl, static_cast<int>(clientSock));

        // Complete server-side TLS handshake
        ERR_clear_error();
        int ret = SSL_accept(ssl);
        if (ret <= 0) {
            // Capture the failure before another OpenSSL call changes the
            // thread-local error queue. No command or identity exists yet.
            const int sslError = SSL_get_error(ssl, ret);
            const int socketError = WSAGetLastError();
            ostringstream details;
            details << "TLS handshake did not complete (SSL error " << sslError << ")";
            bool hasReason = false;
            for (int i = 0; i < 8; ++i) {
                const unsigned long code = ERR_get_error();
                if (!code) break;
                char reason[256]{};
                ERR_error_string_n(code, reason, sizeof(reason));
                details << "; " << reason;
                hasReason = true;
            }
            if (!hasReason) {
                if (sslError == SSL_ERROR_ZERO_RETURN ||
                    (sslError == SSL_ERROR_SYSCALL && ret == 0))
                    details << "; peer closed the connection before authentication completed";
                else if (sslError == SSL_ERROR_SYSCALL)
                    details << "; socket error " << socketError;
            }
            const long verification = SSL_get_verify_result(ssl);
            if (verification != X509_V_OK)
                details << "; certificate verification: " << X509_verify_cert_error_string(verification);
            sockaddr_in peer{};
            int peerLength = sizeof(peer);
            if (getpeername(clientSock, reinterpret_cast<sockaddr*>(&peer), &peerLength) == 0) {
                char address[INET_ADDRSTRLEN]{};
                if (inet_ntop(AF_INET, &peer.sin_addr, address, sizeof(address)))
                    details << "; peer " << address << ':' << ntohs(peer.sin_port);
            }
            { lock_guard<mutex> statsLock(statsMutex_); ++stats_.tlsHandshakeFailures; }
            { lock_guard<mutex> statsLock(statsMutex_); ++stats_.commandsRejected; }
            if (bridge_ && bridge_->getMonitor()) {
                bridge_->getMonitor()->recordSecurityAlert(
                    "TLS Handshake Failure",
                    details.str()
                );
            }
            SSL_shutdown(ssl);
            SSL_free(ssl);
            return;
        }

        // Bind the actual TLS certificate to registration, rather than trusting its CN.
        string clientIdentity;
        X509* peerCert = SSL_get1_peer_certificate(ssl);
        if (peerCert) {
            unsigned char digest[EVP_MAX_MD_SIZE]{};
            unsigned int size = 0;
            if (X509_digest(peerCert, EVP_sha256(), digest, &size) == 1 && bridge_) {
                ostringstream fingerprint;
                fingerprint << std::uppercase << hex << setfill('0');
                for (unsigned int i = 0; i < size; ++i) fingerprint << setw(2) << static_cast<int>(digest[i]);
                clientIdentity = bridge_->transportIdentity(fingerprint.str());
            }
            X509_free(peerCert);
        }
        if (tlsConfig_.requireClientCert && clientIdentity.empty()) {
            { lock_guard<mutex> statsLock(statsMutex_); ++stats_.commandsRejected; }
            SSL_shutdown(ssl);
            SSL_free(ssl);
            return;
        }

        while (running_.load()) {
            vector<unsigned char> payload;
            string frameErr;

            if (!readTlsFrame(ssl, payload, frameErr)) {
                break; // Client disconnected or frame error
            }

            { lock_guard<mutex> statsLock(statsMutex_); ++stats_.framesReceived; }

            auto nowSeconds = static_cast<uint64_t>(
                chrono::duration_cast<chrono::seconds>(
                    chrono::system_clock::now().time_since_epoch()
                ).count()
            );

            BridgeValidationResult valRes = processFrame(payload, nowSeconds, clientIdentity);

            uint32_t code = valRes.accepted ? 0 : 1;
            string responseMsg = formatCommandResponse(valRes);

            sendTlsResponse(ssl, code, responseMsg);
        }

        SSL_shutdown(ssl);
        SSL_free(ssl);
        return;
    }

    // -------------------------------------------------------------
    // Standard TCP Client Connection Mode (Plaintext fallback)
    // -------------------------------------------------------------
    while (running_.load()) {
        vector<unsigned char> payload;
        string frameErr;

        if (!readFrame(clientSock, payload, frameErr)) {
            break;
        }

        { lock_guard<mutex> statsLock(statsMutex_); ++stats_.framesReceived; }

        auto nowSeconds = static_cast<uint64_t>(
            chrono::duration_cast<chrono::seconds>(
                chrono::system_clock::now().time_since_epoch()
            ).count()
        );

        BridgeValidationResult valRes = processFrame(payload, nowSeconds, defaultIdentity_);

        uint32_t code = valRes.accepted ? 0 : 1;
        string responseMsg = formatCommandResponse(valRes);

        sendResponse(clientSock, code, responseMsg);
    }
}

BridgeValidationResult ScadaReceiver::processFrame(
    const vector<unsigned char>& payload,
    uint64_t currentTime,
    const string& clientIdentity
) {
    BridgeValidationResult res;

    if (payload.empty()) {
        res.failureStage = "FRAMING";
        res.failureReason = "Empty payload";
        { lock_guard<mutex> statsLock(statsMutex_); ++stats_.framingErrors; }
        return res;
    }

    SCADACommandEnvelope env;

    // Check if payload is JSON
    if (payload[0] == '{') {
        string jsonStr(reinterpret_cast<const char*>(payload.data()), payload.size());
        string err;
        if (!CommandParser::parseJson(jsonStr, env, err)) {
            res.failureStage = "JSON_PARSING";
            res.failureReason = "JSON parse error: " + err;
            { lock_guard<mutex> statsLock(statsMutex_); ++stats_.framingErrors; }
            return res;
        }
    } else {
        // Binary Wire Protocol (docs/tcp_protocol.md):
        // [cmd_len:4 BE][cmd][ts_len:4 BE][ts][seq:8 BE][rsa_len:4 BE][rsa_sig][ggh_dim:4 BE][ggh_dim * 8 BE]
        size_t offset = 0;
        auto remaining = [&]() { return payload.size() >= offset ? payload.size() - offset : 0; };

        auto readU32 = [&](uint32_t& v) -> bool {
            if (remaining() < 4) return false;
            v = (static_cast<uint32_t>(payload[offset]) << 24) |
                (static_cast<uint32_t>(payload[offset + 1]) << 16) |
                (static_cast<uint32_t>(payload[offset + 2]) << 8) |
                 static_cast<uint32_t>(payload[offset + 3]);
            offset += 4;
            return true;
        };

        auto readU64 = [&](uint64_t& v) -> bool {
            if (remaining() < 8) return false;
            v = 0;
            for (int i = 0; i < 8; ++i) {
                v = (v << 8) | static_cast<uint64_t>(payload[offset + i]);
            }
            offset += 8;
            return true;
        };

        uint32_t cmdLen = 0;
        if (!readU32(cmdLen) || cmdLen > 4096 || remaining() < cmdLen) {
            res.failureStage = "WIRE_DECODING";
            res.failureReason = "Malformed cmd_len or truncated command";
            { lock_guard<mutex> statsLock(statsMutex_); ++stats_.framingErrors; }
            return res;
        }
        env.command.assign(reinterpret_cast<const char*>(payload.data() + offset), cmdLen);
        offset += cmdLen;

        uint32_t tsLen = 0;
        if (!readU32(tsLen) || tsLen > 64 || remaining() < tsLen) {
            res.failureStage = "WIRE_DECODING";
            res.failureReason = "Malformed ts_len or truncated timestamp";
            { lock_guard<mutex> statsLock(statsMutex_); ++stats_.framingErrors; }
            return res;
        }
        env.timestampUtc.assign(reinterpret_cast<const char*>(payload.data() + offset), tsLen);
        offset += tsLen;

        if (!parseSignedTimestamp(env.timestampUtc, env.timestamp)) {
            res.failureStage = "WIRE_DECODING";
            res.failureReason = "Invalid signed timestamp";
            { lock_guard<mutex> statsLock(statsMutex_); ++stats_.framingErrors; }
            return res;
        }

        uint64_t seq = 0;
        if (!readU64(seq)) {
            res.failureStage = "WIRE_DECODING";
            res.failureReason = "Truncated sequence field";
            { lock_guard<mutex> statsLock(statsMutex_); ++stats_.framingErrors; }
            return res;
        }
        env.sequence = seq;

        uint32_t rsaLen = 0;
        if (!readU32(rsaLen) || rsaLen > 1024 || remaining() < rsaLen) {
            res.failureStage = "WIRE_DECODING";
            res.failureReason = "Malformed rsa_len or truncated RSA signature";
            { lock_guard<mutex> statsLock(statsMutex_); ++stats_.framingErrors; }
            return res;
        }
        env.rsaSignature.assign(payload.begin() + offset, payload.begin() + offset + rsaLen);
        offset += rsaLen;

        uint32_t gghDim = 0;
        if (!readU32(gghDim) || gghDim > 256 || remaining() < gghDim * 8) {
            res.failureStage = "WIRE_DECODING";
            res.failureReason = "Malformed ggh_dim or truncated GGH vector";
            { lock_guard<mutex> statsLock(statsMutex_); ++stats_.framingErrors; }
            return res;
        }

        env.gghSignature.lattice_point.resize(gghDim);
        for (uint32_t i = 0; i < gghDim; ++i) {
            uint64_t val = 0;
            readU64(val);
            env.gghSignature.lattice_point[i] = static_cast<int64_t>(val);
        }

        if (offset != payload.size()) {
            res.failureStage = "WIRE_DECODING";
            res.failureReason = "Trailing unparsed bytes in payload";
            { lock_guard<mutex> statsLock(statsMutex_); ++stats_.framingErrors; }
            return res;
        }
    }

    if (!clientIdentity.empty() && !env.userId.empty() && env.userId != clientIdentity) {
        res.failureStage = "IDENTITY_MAPPING";
        res.failureReason = "Command identity does not match authenticated transport identity";
        { lock_guard<mutex> statsLock(statsMutex_); ++stats_.commandsRejected; }
        return res;
    }

    // Set client identity binding if envelope has no claimed identity
    if (env.userId.empty()) {
        env.userId = clientIdentity.empty() ? defaultIdentity_ : clientIdentity;
    }

    if (bridge_) {
        res = bridge_->validateAndExecute(env, currentTime);
    } else {
        res.failureStage = "CONFIGURATION";
        res.failureReason = "No HybridPKIBridge configured";
    }

    {
        lock_guard<mutex> lock(statsMutex_);
        commandHistory_.insert(commandHistory_.begin(), res);
        if (commandHistory_.size() > 100) commandHistory_.pop_back();
    }

    if (res.accepted) {
        { lock_guard<mutex> statsLock(statsMutex_); ++stats_.commandsAccepted; }
    } else {
        { lock_guard<mutex> statsLock(statsMutex_); ++stats_.commandsRejected; }
    }

    return res;
}

} // namespace scada
