#include "http_bridge.hpp"
#include "../../common/local_http.hpp"

#include <windows.h>
#include <openssl/rand.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <algorithm>
#include <cctype>

#include <chrono>
#include <array>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>

using namespace std;

namespace sender {

namespace {

string escapeJson(const string& s) {
    string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

string extractJsonString(const string& json, const string& key) {
    string search = "\"" + key + "\"";
    auto pos = json.find(search);
    if (pos == string::npos) return "";
    pos = json.find(':', pos + search.size());
    if (pos == string::npos) return "";
    pos = json.find('"', pos);
    if (pos == string::npos) return "";
    ++pos;
    string result;
    while (pos < json.size() && json[pos] != '"') {
        if (json[pos] == '\\' && pos + 1 < json.size()) {
            ++pos;
            switch (json[pos]) {
                case '"':  result += '"'; break;
                case '\\': result += '\\'; break;
                case 'n':  result += '\n'; break;
                case 'r':  result += '\r'; break;
                case 't':  result += '\t'; break;
                default:   result += json[pos]; break;
            }
        } else {
            result += json[pos];
        }
        ++pos;
    }
    return result;
}

int extractJsonInt(const string& json, const string& key) {
    string search = "\"" + key + "\"";
    auto pos = json.find(search);
    if (pos == string::npos) return 0;
    pos = json.find(':', pos + search.size());
    if (pos == string::npos) return 0;
    ++pos;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) ++pos;
    string num;
    if (pos < json.size() && json[pos] == '-') num += json[pos++];
    while (pos < json.size() && json[pos] >= '0' && json[pos] <= '9') {
        num += json[pos++];
    }
    return num.empty() ? 0 : stoi(num);
}

string getQueryParam(const string& raw_path, const string& key) {
    auto qpos = raw_path.find('?');
    if (qpos == string::npos) return "";
    string query = raw_path.substr(qpos + 1);
    string search = key + "=";
    auto pos = query.find(search);
    if (pos == string::npos) return "";
    pos += search.size();
    auto end_pos = query.find('&', pos);
    return query.substr(pos, end_pos == string::npos ? string::npos : end_pos - pos);
}

string nowIso8601Utc() {
    SYSTEMTIME st;
    GetSystemTime(&st);
    ostringstream oss;
    oss << setfill('0')
        << setw(4) << st.wYear << '-'
        << setw(2) << st.wMonth << '-'
        << setw(2) << st.wDay << 'T'
        << setw(2) << st.wHour << ':'
        << setw(2) << st.wMinute << ':'
        << setw(2) << st.wSecond << 'Z';
    return oss.str();
}

string generateRandomMsgId() {
    unsigned char bytes[6];
    RAND_bytes(bytes, sizeof(bytes));
    ostringstream id;
    id << "msg_" << hex << setfill('0');
    for (auto b : bytes) id << setw(2) << static_cast<unsigned>(b);
    return id.str();
}

string readFileBinary(const string& filepath) {
    ifstream in(filepath, ios::binary);
    if (!in.is_open()) return "";
    ostringstream oss;
    oss << in.rdbuf();
    return oss.str();
}

string findCertFile(const string& filename) {
    char exePath[MAX_PATH]{};
    GetModuleFileNameA(nullptr, exePath, MAX_PATH);
    string exeDir(exePath);
    auto lastSep = exeDir.find_last_of("\\/");
    if (lastSep != string::npos) exeDir = exeDir.substr(0, lastSep);

    vector<string> candidates = {
        "pki_test_certs/" + filename,
        "pki_test_certs\\" + filename,
        exeDir + "\\pki_test_certs\\" + filename,
        exeDir + "\\..\\pki_test_certs\\" + filename,
        "../pki_test_certs/" + filename,
        "..\\pki_test_certs\\" + filename,
        "../../pki_test_certs/" + filename,
        "..\\..\\pki_test_certs\\" + filename,
        "Person2/pki_test_certs/" + filename,
        "Person2\\pki_test_certs\\" + filename,
        exeDir + "\\..\\Person2\\pki_test_certs\\" + filename
    };
    for (const auto& c : candidates) {
        DWORD attr = GetFileAttributesA(c.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            return c;
        }
    }
    return "";
}

hybrid_pki::GGHKeyPair getOrCreateOperatorGghKey(const string& keyPath) {
    if (!keyPath.empty()) {
        ifstream f(keyPath);
        if (f.is_open()) {
            string fmt;
            size_t dim = 0;
            long double max_dist = 0.0L;
            if (f >> fmt >> dim >> max_dist && fmt == "GGH_KEYPAIR_V1" && dim == 16) {
                auto priv = make_shared<hybrid_pki::GGHPrivateKey>();
                auto pub = make_shared<hybrid_pki::GGHPublicKey>();
                priv->dimension = dim;
                pub->dimension = dim;
                pub->maximum_distance_squared = max_dist;
                priv->short_basis.resize(dim * dim);
                pub->bad_basis.resize(dim * dim);
                for (size_t i = 0; i < dim * dim; ++i) f >> priv->short_basis[i];
                for (size_t i = 0; i < dim * dim; ++i) f >> pub->bad_basis[i];
                hybrid_pki::GGHKeyPair kp;
                kp.private_key = priv;
                kp.public_key = pub;
                array<unsigned char, EVP_MAX_MD_SIZE> digest{};
                unsigned int digest_length = 0;
                EVP_Digest(pub->bad_basis.data(), pub->bad_basis.size() * sizeof(int64_t), digest.data(), &digest_length, EVP_sha256(), nullptr);
                ostringstream fp;
                fp << hex << setfill('0');
                for (unsigned int i = 0; i < 10 && i < digest_length; ++i) fp << setw(2) << static_cast<unsigned int>(digest[i]);
                kp.public_fingerprint = fp.str();
                return kp;
            }
        }
    }

    auto kp = hybrid_pki::generateGGHKeyPair();
    string targetPath = keyPath.empty() ? "pki_test_certs/test_operator_ggh.key" : keyPath;
    ofstream out(targetPath, ios::trunc);
    if (out.is_open()) {
        out << "GGH_KEYPAIR_V1\n16\n"
            << setprecision(18) << kp.public_key->maximum_distance_squared << "\n";
        for (size_t i = 0; i < kp.private_key->short_basis.size(); ++i) {
            out << kp.private_key->short_basis[i] << " ";
        }
        out << "\n";
        for (size_t i = 0; i < kp.public_key->bad_basis.size(); ++i) {
            out << kp.public_key->bad_basis[i] << " ";
        }
        out << "\n";
    }
    return kp;
}

struct HostIpInfo {
    string primaryLanIp = "127.0.0.1";
    vector<string> allIps;
};

inline HostIpInfo detectHostIps() {
    HostIpInfo info;
    info.allIps.push_back("127.0.0.1");
    char hostName[256] = {};
    if (gethostname(hostName, sizeof(hostName)) == 0) {
        struct hostent* he = gethostbyname(hostName);
        if (he && he->h_addr_list) {
            for (int i = 0; he->h_addr_list[i] != nullptr; ++i) {
                struct in_addr inAddr;
                memcpy(&inAddr, he->h_addr_list[i], sizeof(struct in_addr));
                string ip = inet_ntoa(inAddr);
                if (ip == "127.0.0.1") continue;
                if (ip.rfind("192.168.56.", 0) == 0) continue; // Skip VirtualBox host-only
                if (ip.rfind("169.254.", 0) == 0) continue;    // Skip link-local
                info.allIps.push_back(ip);
                if (info.primaryLanIp == "127.0.0.1") {
                    info.primaryLanIp = ip;
                }
            }
        }
    }
    return info;
}

void ensureMachineKeys(sender::MachineKeys& k) {
    string opKey = findCertFile("test_operator.key");
    if (!opKey.empty()) {
        try {
            auto loadedKey = hybrid_pki::loadRSAPrivateKey(opKey);
            if (!k.rsa || k.rsa->public_fingerprint != loadedKey.public_fingerprint) {
                k.rsa = make_unique<hybrid_pki::RSAKeyPair>(move(loadedKey));
            }
        } catch (...) {
            if (!k.rsa) {
                try { k.rsa = make_unique<hybrid_pki::RSAKeyPair>(hybrid_pki::generateRSAKeyPair()); } catch (...) {}
            }
        }
    } else if (!k.rsa) {
        try { k.rsa = make_unique<hybrid_pki::RSAKeyPair>(hybrid_pki::generateRSAKeyPair()); } catch (...) {}
    }

    string gghKey = findCertFile("test_operator_ggh.key");
    if (!gghKey.empty()) {
        try {
            auto loadedGgh = getOrCreateOperatorGghKey(gghKey);
            if (!k.ggh || k.ggh->public_fingerprint != loadedGgh.public_fingerprint) {
                k.ggh = make_unique<hybrid_pki::GGHKeyPair>(move(loadedGgh));
            }
        } catch (...) {
            if (!k.ggh) {
                try { k.ggh = make_unique<hybrid_pki::GGHKeyPair>(hybrid_pki::generateGGHKeyPair()); } catch (...) {}
            }
        }
    } else if (!k.ggh) {
        try { k.ggh = make_unique<hybrid_pki::GGHKeyPair>(hybrid_pki::generateGGHKeyPair()); } catch (...) {}
    }
}

}  // namespace

HttpBridge::HttpBridge(LocalStorage& storage,
                       MachineManager& machines,
                       MessageStore& messages,
                       const string& assets_dir,
                       uint16_t port)
    : storage_(storage),
      machines_(machines),
      messages_(messages),
      assets_dir_(assets_dir),
      port_(port) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    if (machines_.machines().empty()) {
        string defId = machines_.addMachine("SCADA Receiver Station", "127.0.0.1", 5020);
        ensureMachineKeys(machines_.keysFor(defId));
    } else {
        for (const auto& m : machines_.machines()) {
            ensureMachineKeys(machines_.keysFor(m.id));
        }
    }
}

HttpBridge::~HttpBridge() {
    stop();
    WSACleanup();
}

string HttpBridge::rootUrl() const {
    return "http://127.0.0.1:" + to_string(port_) + "/";
}

bool HttpBridge::start() {
    if (running_) return true;

    listen_sock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_sock_ == INVALID_SOCKET) return false;

    // Ensure exclusive address use on Windows to prevent port collision
    int opt = 1;
    setsockopt(listen_sock_, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&opt), sizeof(opt));

    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = inet_addr("127.0.0.1");

    // Try starting on requested port; if 0 or fails, try nearby ports
    uint16_t try_port = port_ ? port_ : 18443;
    bool bound = false;
    for (int i = 0; i < 20; ++i) {
        sin.sin_port = htons(try_port + i);
        if (::bind(listen_sock_, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0) {
            port_ = try_port + i;
            bound = true;
            break;
        }
    }

    if (!bound) {
        closesocket(listen_sock_);
        listen_sock_ = INVALID_SOCKET;
        return false;
    }

    if (listen(listen_sock_, 16) != 0) {
        closesocket(listen_sock_);
        listen_sock_ = INVALID_SOCKET;
        return false;
    }

    running_ = true;
    thread_ = make_unique<thread>(&HttpBridge::listenLoop, this);
    return true;
}

void HttpBridge::stop() {
    if (!running_) return;
    running_ = false;
    if (listen_sock_ != INVALID_SOCKET) {
        closesocket(listen_sock_);
        listen_sock_ = INVALID_SOCKET;
    }
    if (thread_ && thread_->joinable()) {
        thread_->join();
        thread_.reset();
    }
}

void HttpBridge::listenLoop() {
    while (running_) {
        sockaddr_in client_addr{};
        int addr_len = sizeof(client_addr);
        SOCKET s = accept(listen_sock_, reinterpret_cast<sockaddr*>(&client_addr), &addr_len);
        if (s == INVALID_SOCKET) {
            if (!running_) break;
            continue;
        }

        // The local UI has one command stream. Serial handling also protects
        // message/key storage and lets stop() join all in-flight UI work.
        handleClient(s);
    }
}

void HttpBridge::handleClient(SOCKET client_sock) {
    string method, raw_path, body;
    string status_code = "200 OK", content_type = "application/json", response_body;
    if (local_http::readRequest(client_sock, port_, method, raw_path, body, status_code)) {
        status_code = "200 OK";
        try {
            handleRequest(method, raw_path, body, status_code, content_type, response_body);
        } catch (const exception&) {
            status_code = "400 Bad Request";
            response_body = R"({"error":"Invalid request"})";
        }
    } else {
        response_body = R"({"error":"Request rejected"})";
    }
    local_http::sendResponse(client_sock, status_code, content_type, response_body);
    closesocket(client_sock);
}

void HttpBridge::handleRequest(const string& method,
                              const string& raw_path,
                              const string& body,
                              string& status_code,
                              string& content_type,
                              string& response_body) {
    if (method == "OPTIONS") {
        status_code = "204 No Content";
        content_type = "text/plain";
        response_body = "";
        return;
    }

    string path = raw_path;
    auto qpos = path.find('?');
    if (qpos != string::npos) {
        path = path.substr(0, qpos);
    }

    // 1. API Endpoints
    if (path == "/api/status") {
        uint64_t seq = storage_.loadSequence();
        response_body = "{\"status\":\"ok\",\"app\":\"Hawk PKI SCADA Sender\",\"version\":\"1.0\",\"sequence\":" +
                        to_string(seq) + "}";
        return;
    }

    if (path == "/api/connection/status") {
        HostIpInfo ipInfo = detectHostIps();
        string localIp = ipInfo.primaryLanIp;
        ostringstream oss;
        oss << "{"
            << "\"connected\":" << (connection_status_ == "Connected" ? "true" : "false") << ","
            << "\"status\":\"" << escapeJson(connection_status_) << "\","
            << "\"receiver_ip\":\"" << escapeJson(receiver_ip_) << "\","
            << "\"receiver_port\":" << receiver_port_ << ","
            << "\"local_ip\":\"" << escapeJson(localIp) << "\","
            << "\"all_ips\":[";
        for (size_t i = 0; i < ipInfo.allIps.size(); ++i) {
            if (i > 0) oss << ",";
            oss << "\"" << escapeJson(ipInfo.allIps[i]) << "\"";
        }
        oss << "],"
            << "\"tls_enabled\":true,"
            << "\"peer_subject\":\"" << escapeJson(peer_cert_subject_) << "\","
            << "\"tls_protocol\":\"" << escapeJson(tls_version_) << "\","
            << "\"tls_cipher\":\"" << escapeJson(tls_cipher_) << "\","
            << "\"socket_mode\":\"On-demand TCP; a socket is opened for each command\","
            << "\"last_error\":\"" << escapeJson(connection_error_) << "\""
            << "}";
        response_body = oss.str();
        return;
    }

    if ((path == "/api/connection/configure" || path == "/api/connection/reconnect") && method == "POST") {
        string newIp = extractJsonString(body, "ip");
        string newPortStr = extractJsonString(body, "port");
        string machId = extractJsonString(body, "machine_id");
        if (!newIp.empty()) receiver_ip_ = newIp;
        if (!newPortStr.empty()) {
            try { receiver_port_ = static_cast<uint16_t>(stoi(newPortStr)); } catch (...) {}
        }
        if (!machId.empty()) {
            auto* m = machines_.findMachine(machId);
            if (m) {
                machines_.updateMachine(machId, m->display_name, receiver_ip_, receiver_port_);
            }
        }

        string caFile = findCertFile("test_ca.pem");
        string clientCert = findCertFile("test_operator.pem");
        string clientKey = findCertFile("test_operator.key");

        sender::TlsClientConfig tlsConfig;
        tlsConfig.enabled = !caFile.empty() && !clientCert.empty() && !clientKey.empty();
        tlsConfig.ca_file = caFile;
        tlsConfig.client_cert_file = clientCert;
        tlsConfig.client_key_file = clientKey;
        tlsConfig.expected_server_name = receiver_ip_;
        tlsConfig.verify_peer = true;

        sender::TcpClient testClient(tlsConfig);
        auto res = testClient.connect(receiver_ip_, receiver_port_, 2500);

        if (res == sender::ConnectResult::Success) {
            connection_status_ = "Connected";
            connection_error_.clear();
            peer_cert_subject_ = testClient.getPeerCertificateSubject();
            tls_version_ = testClient.getTlsVersion();
            tls_cipher_ = testClient.getTlsCipher();
            testClient.disconnect();
        } else {
            connection_status_ = "Disconnected";
            connection_error_ = testClient.getLastError();
            if (connection_error_.empty()) {
                connection_error_ = "Failed to connect to " + receiver_ip_ + ":" + to_string(receiver_port_);
            }
            peer_cert_subject_.clear();
            tls_version_.clear();
            tls_cipher_.clear();
        }

        ostringstream oss;
        oss << "{"
            << "\"success\":" << (connection_status_ == "Connected" ? "true" : "false") << ","
            << "\"status\":\"" << escapeJson(connection_status_) << "\","
            << "\"receiver_ip\":\"" << escapeJson(receiver_ip_) << "\","
            << "\"receiver_port\":" << receiver_port_ << ","
            << "\"peer_subject\":\"" << escapeJson(peer_cert_subject_) << "\","
            << "\"tls_protocol\":\"" << escapeJson(tls_version_) << "\","
            << "\"tls_cipher\":\"" << escapeJson(tls_cipher_) << "\","
            << "\"error\":\"" << escapeJson(connection_error_) << "\""
            << "}";
        response_body = oss.str();
        return;
    }

    if (path == "/api/machines") {
        if (method == "GET") {
            const auto& list = machines_.machines();
            ostringstream oss;
            oss << "[";
            for (size_t i = 0; i < list.size(); ++i) {
                const auto& m = list[i];
                if (i > 0) oss << ",";
                oss << "{\"id\":\"" << escapeJson(m.id) << "\","
                    << "\"name\":\"" << escapeJson(m.display_name) << "\","
                    << "\"display_name\":\"" << escapeJson(m.display_name) << "\","
                    << "\"host\":\"" << escapeJson(m.hostname) << "\","
                    << "\"hostname\":\"" << escapeJson(m.hostname) << "\","
                    << "\"port\":" << m.port << ","
                    << "\"created_utc\":\"" << escapeJson(m.created_utc) << "\","
                    << "\"last_activity_utc\":\"" << escapeJson(m.last_activity_utc) << "\"}";
            }
            oss << "]";
            response_body = oss.str();
            return;
        }

        if (method == "POST") {
            string action = extractJsonString(body, "action");
            if (action == "delete") {
                string id = extractJsonString(body, "id");
                machines_.removeMachine(id);
                response_body = "{\"success\":true}";
                return;
            }
            if (action == "update") {
                string id = extractJsonString(body, "id");
                string name = extractJsonString(body, "name");
                string host = extractJsonString(body, "host");
                int port = extractJsonInt(body, "port");
                if (host.empty()) host = "127.0.0.1";
                if (port <= 0) port = 5020;
                machines_.updateMachine(id, name, host, static_cast<uint16_t>(port));
                receiver_ip_ = host;
                receiver_port_ = static_cast<uint16_t>(port);
                ensureMachineKeys(machines_.keysFor(id));
                response_body = "{\"success\":true}";
                return;
            }
            // default is "add"
            string name = extractJsonString(body, "name");
            string host = extractJsonString(body, "host");
            int port = extractJsonInt(body, "port");
            if (name.empty()) name = "SCADA Station";
            if (host.empty()) host = "127.0.0.1";
            if (port <= 0) port = 5020;
            string id = machines_.addMachine(name, host, static_cast<uint16_t>(port));
            ensureMachineKeys(machines_.keysFor(id));
            receiver_ip_ = host;
            receiver_port_ = static_cast<uint16_t>(port);
            response_body = "{\"success\":true,\"id\":\"" + escapeJson(id) + "\"}";
            return;
        }
    }

    if (path == "/api/keys") {
        string machId = getQueryParam(raw_path, "machine_id");
        if (machId.empty()) {
            status_code = "400 Bad Request";
            response_body = "{\"error\":\"Missing machine_id\"}";
            return;
        }
        auto& k = machines_.keysFor(machId);
        ensureMachineKeys(k);
        bool rsaReady = (k.rsa != nullptr);
        bool gghReady = (k.ggh != nullptr);
        string rsaFp = rsaReady ? k.rsa->public_fingerprint : "";
        string gghFp = gghReady ? k.ggh->public_fingerprint : "";

        ostringstream oss;
        oss << "{\"rsa\":{\"ready\":" << (rsaReady ? "true" : "false")
            << ",\"fingerprint\":\"" << escapeJson(rsaFp)
            << "\",\"size_bytes\":" << (rsaReady ? 512 : 0) << "},"
            << "\"ggh\":{\"ready\":" << (gghReady ? "true" : "false")
            << ",\"fingerprint\":\"" << escapeJson(gghFp)
            << "\",\"dimension\":16,\"size_bytes\":" << (gghReady ? 128 : 0) << "}}";
        response_body = oss.str();
        return;
    }

    if (path == "/api/certificate") {
        string machId = getQueryParam(raw_path, "machine_id");
        if (machId.empty()) {
            status_code = "400 Bad Request";
            response_body = "{\"error\":\"Missing machine_id\"}";
            return;
        }
        const auto* m = machines_.findMachine(machId);
        string machName = m ? m->display_name : "SCADA Test Client";
        auto& k = machines_.keysFor(machId);
        string rsaFp = k.rsa ? k.rsa->public_fingerprint : "NOT_YET_GENERATED";
        string gghFp = k.ggh ? k.ggh->public_fingerprint : "NOT_YET_GENERATED";

        const auto certPath = findCertFile("test_operator.pem");
        unique_ptr<BIO, decltype(&BIO_free)> input(BIO_new_file(certPath.c_str(), "rb"), BIO_free);
        unique_ptr<X509, decltype(&X509_free)> cert(input ? PEM_read_bio_X509(input.get(), nullptr, nullptr, nullptr) : nullptr, X509_free);
        if (!cert) {
            status_code = "503 Service Unavailable";
            response_body = R"({"error":"Operator certificate is unavailable"})";
            return;
        }
        auto bioText = [](BIO* bio) {
            char* bytes = nullptr;
            long size = BIO_get_mem_data(bio, &bytes);
            return size > 0 ? string(bytes, static_cast<size_t>(size)) : string();
        };
        auto nameText = [&](const X509_NAME* name) {
            unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
            if (!bio) return string();
            X509_NAME_print_ex(bio.get(), name, 0, XN_FLAG_RFC2253);
            return bioText(bio.get());
        };
        auto timeText = [&](const ASN1_TIME* value) {
            unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
            if (!bio) return string();
            ASN1_TIME_print(bio.get(), value);
            return bioText(bio.get());
        };
        string issuer = nameText(X509_get_issuer_name(cert.get()));
        string subject = nameText(X509_get_subject_name(cert.get()));
        unique_ptr<BIGNUM, decltype(&BN_free)> serialBn(ASN1_INTEGER_to_BN(X509_get0_serialNumber(cert.get()), nullptr), BN_free);
        char* serialHex = serialBn ? BN_bn2hex(serialBn.get()) : nullptr;
        string serial = serialHex ? serialHex : "";
        OPENSSL_free(serialHex);
        string valid_from = timeText(X509_get0_notBefore(cert.get()));
        string valid_to = timeText(X509_get0_notAfter(cert.get()));
        unsigned char digest[EVP_MAX_MD_SIZE]{};
        unsigned int digestSize = 0;
        ostringstream fingerprint;
        if (X509_digest(cert.get(), EVP_sha256(), digest, &digestSize) == 1) {
            fingerprint << uppercase << hex << setfill('0');
            for (unsigned int i = 0; i < digestSize; ++i) { if (i) fingerprint << ':'; fingerprint << setw(2) << static_cast<unsigned>(digest[i]); }
        }
        string cert_fp = fingerprint.str();
        bool revoked = false;
        ifstream revocations(findCertFile("revoked_serials.txt"));
        const bool revocationsAvailable = revocations.is_open();
        string entry;
        while (revocations >> entry) {
            transform(entry.begin(), entry.end(), entry.begin(), [](unsigned char c) { return static_cast<char>(toupper(c)); });
            if (entry == serial) revoked = true;
        }
        unique_ptr<X509_STORE, decltype(&X509_STORE_free)> trust(X509_STORE_new(), X509_STORE_free);
        unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)> context(X509_STORE_CTX_new(), X509_STORE_CTX_free);
        bool verified = trust && context && X509_STORE_load_locations(trust.get(), findCertFile("test_ca.pem").c_str(), nullptr) == 1 &&
            X509_STORE_CTX_init(context.get(), trust.get(), cert.get(), nullptr) == 1;
        if (verified) {
            X509_STORE_CTX_set_purpose(context.get(), X509_PURPOSE_SSL_CLIENT);
            verified = X509_verify_cert(context.get()) == 1;
        }
        unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> certifiedKey(X509_get_pubkey(cert.get()), EVP_PKEY_free);
        const bool keyMatches = certifiedKey && k.rsa && k.rsa->has_public_key() &&
            EVP_PKEY_eq(certifiedKey.get(), static_cast<EVP_PKEY*>(k.rsa->public_handle.get())) == 1;
        const bool valid = verified && revocationsAvailable && !revoked && keyMatches;
        string status = valid ? "AUTHENTIC_VALID" : "VERIFICATION_FAILED";
        string status_desc = valid ? "X.509 chain and local RSA signing key verified. GGH binding is checked by the receiver on each command." :
            (revoked ? "Certificate is revoked" : !revocationsAvailable ? "Revocation data unavailable" : !keyMatches ? "Signing key does not match this certificate" : "Certificate chain validation failed");

        uint64_t seq = storage_.loadSequence();

        ostringstream oss;
        oss << "{"
            << "\"machine_id\":\"" << escapeJson(machId) << "\","
            << "\"subject\":\"" << escapeJson(subject) << "\","
            << "\"issuer\":\"" << escapeJson(issuer) << "\","
            << "\"serial\":\"" << escapeJson(serial) << "\","
            << "\"valid_from\":\"" << escapeJson(valid_from) << "\","
            << "\"valid_to\":\"" << escapeJson(valid_to) << "\","
            << "\"status\":\"" << escapeJson(status) << "\","
            << "\"status_desc\":\"" << escapeJson(status_desc) << "\","
            << "\"is_revoked\":" << (revoked ? "true" : "false") << ","
            << "\"rsa_fingerprint\":\"" << escapeJson(rsaFp) << "\","
            << "\"ggh_bound_fingerprint\":\"" << escapeJson(gghFp) << "\","
            << "\"cert_fingerprint\":\"" << escapeJson(cert_fp) << "\","
            << "\"last_sequence\":" << seq
            << "}";
        response_body = oss.str();
        return;
    }

    if (path == "/api/certificate/audit-log") {
        string machId = getQueryParam(raw_path, "machine_id");
        if (machId.empty()) {
            status_code = "400 Bad Request";
            response_body = "{\"error\":\"Missing machine_id\"}";
            return;
        }
        if (cert_audit_logs_[machId].empty()) {
            const auto* m = machines_.findMachine(machId);
            string machName = m ? m->display_name : "SCADA Test Client";
            CertificateAuditEntry initEntry;
            initEntry.id = "audit_init";
            initEntry.timestamp_utc = nowIso8601Utc();
            initEntry.event = "CERT_REGISTERED";
            initEntry.status = "AUTHENTIC_VALID";
            initEntry.details = "Local operator X.509 certificate loaded; current serial and fingerprint are shown in Certificate Identity. Selected receiver: " + machName + ".";
            cert_audit_logs_[machId].push_back(initEntry);
        }

        const auto& logs = cert_audit_logs_[machId];
        ostringstream oss;
        oss << "[";
        for (size_t i = 0; i < logs.size(); ++i) {
            const auto& e = logs[i];
            if (i > 0) oss << ",";
            oss << "{\"id\":\"" << escapeJson(e.id) << "\","
                << "\"timestamp_utc\":\"" << escapeJson(e.timestamp_utc) << "\","
                << "\"event\":\"" << escapeJson(e.event) << "\","
                << "\"status\":\"" << escapeJson(e.status) << "\","
                << "\"details\":\"" << escapeJson(e.details) << "\"}";
        }
        oss << "]";
        response_body = oss.str();
        return;
    }

    if (path == "/api/keys/generate" && method == "POST") {
        string machId = extractJsonString(body, "machine_id");
        string type = extractJsonString(body, "type");
        if (machId.empty()) {
            status_code = "400 Bad Request";
            response_body = "{\"error\":\"Missing machine_id\"}";
            return;
        }
        auto& k = machines_.keysFor(machId);
        if (type == "rsa") {
            try {
                string opKey = findCertFile("test_operator.key");
                if (!opKey.empty()) {
                    k.rsa = make_unique<hybrid_pki::RSAKeyPair>(hybrid_pki::loadRSAPrivateKey(opKey));
                } else {
                    k.rsa = make_unique<hybrid_pki::RSAKeyPair>(hybrid_pki::generateRSAKeyPair());
                }

                CertificateAuditEntry keyLog;
                keyLog.id = "audit_rsa_" + to_string(chrono::duration_cast<chrono::milliseconds>(chrono::system_clock::now().time_since_epoch()).count());
                keyLog.timestamp_utc = nowIso8601Utc();
                keyLog.event = "KEY_GENERATED";
                keyLog.status = "RSA_READY";
                keyLog.details = "RSA-4096 EVP key pair generated in process memory via OpenSSL. Fingerprint: " + k.rsa->public_fingerprint.substr(0, 32) + "...";
                cert_audit_logs_[machId].push_back(keyLog);

                response_body = "{\"success\":true,\"type\":\"rsa\",\"fingerprint\":\"" +
                                escapeJson(k.rsa->public_fingerprint) + "\",\"size_bytes\":512}";
            } catch (const exception& e) {
                status_code = "500 Internal Server Error";
                response_body = "{\"success\":false,\"error\":\"" + escapeJson(e.what()) + "\"}";
            }
            return;
        }
        if (type == "ggh") {
            try {
                // Prepare the provisioned identity instead of silently replacing
                // it with a key the receiver has never registered.
                k.ggh = make_unique<hybrid_pki::GGHKeyPair>(getOrCreateOperatorGghKey(findCertFile("test_operator_ggh.key")));

                CertificateAuditEntry keyLog;
                keyLog.id = "audit_ggh_" + to_string(chrono::duration_cast<chrono::milliseconds>(chrono::system_clock::now().time_since_epoch()).count());
                keyLog.timestamp_utc = nowIso8601Utc();
                keyLog.event = "KEY_GENERATED";
                keyLog.status = "GGH_READY";
                keyLog.details = "Registered GGH-16 identity key prepared. Dimension: 16. Fingerprint: " + k.ggh->public_fingerprint.substr(0, 32) + "...";
                cert_audit_logs_[machId].push_back(keyLog);

                response_body = "{\"success\":true,\"type\":\"ggh\",\"fingerprint\":\"" +
                                escapeJson(k.ggh->public_fingerprint) + "\",\"dimension\":16,\"size_bytes\":128}";
            } catch (const exception& e) {
                status_code = "500 Internal Server Error";
                response_body = "{\"success\":false,\"error\":\"" + escapeJson(e.what()) + "\"}";
            }
            return;
        }
        status_code = "400 Bad Request";
        response_body = "{\"error\":\"Invalid key type; expected rsa or ggh\"}";
        return;
    }

    if (path == "/api/messages") {
        string machId = getQueryParam(raw_path, "machine_id");
        if (machId.empty()) {
            status_code = "400 Bad Request";
            response_body = "{\"error\":\"Missing machine_id\"}";
            return;
        }
        const auto& msgs = messages_.messagesFor(machId);
        ostringstream oss;
        oss << "[";
        for (size_t i = 0; i < msgs.size(); ++i) {
            const auto& m = msgs[i];
            if (i > 0) oss << ",";
            string stStr = sendStatusName(m.status);
            oss << "{\"id\":\"" << escapeJson(m.id) << "\","
                << "\"machine_id\":\"" << escapeJson(m.machine_id) << "\","
                << "\"command\":\"" << escapeJson(m.command) << "\","
                << "\"timestamp_utc\":\"" << escapeJson(m.timestamp_utc) << "\","
                << "\"sequence\":" << m.sequence << ","
                << "\"rsa_fingerprint\":\"" << escapeJson(m.rsa_fingerprint) << "\","
                << "\"ggh_fingerprint\":\"" << escapeJson(m.ggh_fingerprint) << "\","
                << "\"rsa_signature_size\":" << m.rsa_signature_size << ","
                << "\"ggh_signature_size\":" << m.ggh_signature_size << ","
                << "\"status\":\"" << stStr << "\","
                << "\"receiver_response\":\"" << escapeJson(m.receiver_response) << "\"}";
        }
        oss << "]";
        response_body = oss.str();
        return;
    }

    if (path == "/api/send" && method == "POST") {
        string machId = extractJsonString(body, "machine_id");
        string cmd = extractJsonString(body, "command");

        if (cmd.empty()) {
            status_code = "400 Bad Request";
            response_body = "{\"success\":false,\"error\":\"Command text cannot be empty.\"}";
            return;
        }
        if (cmd.size() > 4096) {
            status_code = "400 Bad Request";
            response_body = "{\"success\":false,\"error\":\"Command exceeds maximum length of 4096 bytes.\"}";
            return;
        }

        if (machId.empty()) {
            const auto& all = machines_.machines();
            if (!all.empty()) machId = all[0].id;
        }
        const auto* m = machines_.findMachine(machId);
        if (!m) {
            machId = machines_.addMachine("SCADA Receiver Station", receiver_ip_, receiver_port_);
            m = machines_.findMachine(machId);
        }
        if (!m) {
            status_code = "404 Not Found";
            response_body = "{\"success\":false,\"error\":\"Target machine not found.\"}";
            return;
        }
        auto& k = machines_.keysFor(machId);
        ensureMachineKeys(k);
        if (!k.rsa || !k.ggh) {
            status_code = "400 Bad Request";
            response_body = "{\"success\":false,\"error\":\"Both RSA-4096 and GGH keys must be generated before signing.\"}";
            return;
        }

        try {
            uint64_t seq = storage_.loadSequence();
            string ts = nowIso8601Utc();
            hybrid_pki::CommandEnvelope envelope{cmd, ts, seq};

            // Real hybrid signing
            auto signResult = hybrid_pki::hybridSign(envelope, *k.rsa, *k.ggh);
            storage_.saveSequence(seq + 1);

            // TCP frame
            auto frame = sender::frameMessage(
                cmd,
                envelope.timestamp_utc,
                envelope.sequence,
                signResult.signed_command.rsa_signature,
                signResult.signed_command.ggh_signature.lattice_point);

            // A selected receiver owns its destination; another tab's connection
            // check must never silently redirect this command elsewhere.
            string targetHost = m->hostname;
            uint16_t targetPort = m->port;

            // TLS configuration for mutual authentication
            string caFile = findCertFile("test_ca.pem");
            string clientCert = findCertFile("test_operator.pem");
            string clientKey = findCertFile("test_operator.key");

            sender::TlsClientConfig tlsConfig;
            tlsConfig.enabled = !caFile.empty() && !clientCert.empty() && !clientKey.empty();
            tlsConfig.ca_file = caFile;
            tlsConfig.client_cert_file = clientCert;
            tlsConfig.client_key_file = clientKey;
            tlsConfig.expected_server_name = targetHost;
            tlsConfig.verify_peer = true;

            sender::TcpClient client(tlsConfig);
            sender::SendResult sendRes = sender::SendResult::Failed;
            auto connRes = client.connect(targetHost, targetPort, 3000);
            uint32_t respCode = 1;
            string respMessage = "";
            bool gotResp = false;

            if (connRes == sender::ConnectResult::Success) {
                connection_status_ = "Connected";
                connection_error_.clear();
                peer_cert_subject_ = client.getPeerCertificateSubject();
                tls_version_ = client.getTlsVersion();
                tls_cipher_ = client.getTlsCipher();
                sendRes = client.sendFrame(frame);
                if (sendRes == sender::SendResult::Success) {
                    gotResp = client.readResponse(respCode, respMessage, 4000);
                }
            } else {
                connection_status_ = "Disconnected";
                connection_error_ = client.getLastError();
                respMessage = connection_error_;
            }

            string stStr = "ConnectionFailed";
            if (sendRes == sender::SendResult::Success) {
                if (gotResp) {
                    stStr = (respCode == 0) ? "AcceptedByReceiver" : "RejectedByReceiver";
                } else {
                    stStr = "AwaitingReceipt";
                    respMessage = "No receiver receipt. Execution is unconfirmed; check STATUS before retrying.";
                }
            }

            // Save message record to persistent storage
            MessageRecord msg;
            msg.id = generateRandomMsgId();
            msg.machine_id = machId;
            msg.command = cmd;
            msg.timestamp_utc = envelope.timestamp_utc;
            msg.sequence = envelope.sequence;
            msg.rsa_fingerprint = k.rsa->public_fingerprint;
            msg.ggh_fingerprint = k.ggh->public_fingerprint;
            msg.rsa_signature_size = signResult.signed_command.rsa_signature.size();
            msg.ggh_signature_size = hybrid_pki::gghSignatureSize(signResult.signed_command.ggh_signature);
            msg.status = sendRes != sender::SendResult::Success ? SendStatus::ConnectionFailed :
                (!gotResp ? SendStatus::AwaitingReceipt :
                 (respCode == 0 ? SendStatus::AcceptedByReceiver : SendStatus::RejectedByReceiver));
            msg.receiver_response = respMessage;
            msg.is_outgoing = true;

            messages_.addMessage(msg);
            machines_.touchActivity(machId);

            // Genuine sender security & transmission audit entry
            CertificateAuditEntry certLog;
            certLog.id = "audit_msg_" + to_string(seq) + "_" + to_string(chrono::duration_cast<chrono::milliseconds>(chrono::system_clock::now().time_since_epoch()).count());
            certLog.timestamp_utc = ts;
            certLog.event = "COMMAND_TRANSMISSION";
            if (sendRes == sender::SendResult::Success && gotResp && respCode == 0) {
                certLog.status = "ACCEPTED_BY_RECEIVER";
            } else if (sendRes == sender::SendResult::Success && gotResp) {
                certLog.status = "REJECTED_BY_RECEIVER";
            } else if (sendRes == sender::SendResult::Success) {
                certLog.status = "DELIVERED_TCP";
            } else {
                certLog.status = "TCP_UNREACHABLE";
            }
            certLog.details = "Seq #" + to_string(seq) + " signed with RSA-4096 (PSS: " + to_string(msg.rsa_signature_size) +
                              "B) and GGH Lattice (" + to_string(msg.ggh_signature_size) + "B). Destination: " +
                              targetHost + ":" + to_string(targetPort) + " (TLS: " + (client.isTlsActive() ? "YES" : "NO") + "). Outcome: " +
                              (respMessage.empty() ? stStr : respMessage) + ".";

            cert_audit_logs_[machId].push_back(certLog);

            ostringstream oss;
            oss << "{\"success\":" << ((sendRes == sender::SendResult::Success && gotResp && respCode == 0) ? "true" : "false")
                << ",\"status\":\"" << stStr << "\","
                << "\"code\":" << respCode << ","
                << "\"receiver_response\":\"" << escapeJson(respMessage) << "\","
                << "\"tls_active\":" << (client.isTlsActive() ? "true" : "false") << ","
                << "\"peer_subject\":\"" << escapeJson(client.getPeerCertificateSubject()) << "\","
                << "\"target_host\":\"" << escapeJson(targetHost) << "\","
                << "\"target_port\":" << targetPort << ","
                << "\"sequence\":" << seq << ","
                << "\"rsa_signature_size\":" << msg.rsa_signature_size << ","
                << "\"ggh_signature_size\":" << msg.ggh_signature_size << "}";
            response_body = oss.str();
            return;
        } catch (const exception& e) {
            status_code = "500 Internal Server Error";
            response_body = "{\"success\":false,\"error\":\"" + escapeJson(e.what()) + "\"}";
            return;
        }
    }

    // 2. Static Files
    string filename = (path == "/" || path.empty()) ? "index.html" : path.substr(1);
    string fullpath = assets_dir_ + "\\" + filename;
    string file_bytes = readFileBinary(fullpath);

    // Fallback search locations if assets_dir_ was relative or different
    if (file_bytes.empty()) {
        file_bytes = readFileBinary("sender\\ui\\" + filename);
    }
    if (file_bytes.empty()) {
        file_bytes = readFileBinary("..\\sender\\ui\\" + filename);
    }

    if (file_bytes.empty()) {
        status_code = "404 Not Found";
        content_type = "text/plain";
        response_body = "File not found: " + filename;
        return;
    }

    if (filename.find(".html") != string::npos) content_type = "text/html; charset=utf-8";
    else if (filename.find(".css") != string::npos) content_type = "text/css; charset=utf-8";
    else if (filename.find(".js") != string::npos) content_type = "application/javascript; charset=utf-8";
    else if (filename.find(".svg") != string::npos) content_type = "image/svg+xml";
    else if (filename.find(".png") != string::npos) content_type = "image/png";
    else content_type = "application/octet-stream";

    response_body = std::move(file_bytes);
}

}  // namespace sender
