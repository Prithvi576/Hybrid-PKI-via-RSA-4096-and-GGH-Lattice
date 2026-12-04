#pragma once
#include <winsock2.h>
#include <algorithm>
#include <charconv>
#include <cctype>
#include <sstream>
#include <string>
#include <unordered_map>

// Shared by both loopback dashboards. No CORS access from unrelated websites.
namespace local_http {
inline std::string lower(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return text;
}
inline std::string trim(const std::string& text) {
    const auto first = text.find_first_not_of(" \t");
    return first == std::string::npos ? "" :
        text.substr(first, text.find_last_not_of(" \t") - first + 1);
}
inline bool readRequest(SOCKET socket, unsigned short port, std::string& method,
                        std::string& path, std::string& body, std::string& status) {
    constexpr size_t maxHeaders = 16384, maxBody = 65536;
    DWORD timeout = 5000;
    setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    status = "400 Bad Request";
    std::string request;
    char buffer[4096];
    size_t end = std::string::npos;
    while ((end = request.find("\r\n\r\n")) == std::string::npos) {
        if (request.size() >= maxHeaders) { status = "431 Request Header Fields Too Large"; return false; }
        const int n = recv(socket, buffer, sizeof(buffer), 0);
        if (n <= 0) return false;
        request.append(buffer, n);
    }
    if (end > maxHeaders) { status = "431 Request Header Fields Too Large"; return false; }
    std::istringstream headers(request.substr(0, end));
    std::string line, protocol, extra;
    if (!std::getline(headers, line)) return false;
    std::istringstream first(line);
    if (!(first >> method >> path >> protocol) || (first >> extra) ||
        protocol != "HTTP/1.1" || path.empty() || path.front() != '/') return false;
    if (method != "GET" && method != "POST" && method != "OPTIONS") {
        status = "405 Method Not Allowed";
        return false;
    }
    std::unordered_map<std::string, std::string> fields;
    while (std::getline(headers, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto colon = line.find(':');
        if (colon == std::string::npos || colon == 0) return false;
        auto name = lower(line.substr(0, colon));
        if (name.find_first_of(" \t") != std::string::npos ||
            !fields.emplace(name, trim(line.substr(colon + 1))).second) return false;
    }
    const auto host = fields.find("host");
    const std::string suffix = ":" + std::to_string(port);
    if (host == fields.end() || (host->second != "127.0.0.1" && host->second != "localhost" &&
        host->second != "127.0.0.1" + suffix && host->second != "localhost" + suffix)) {
        status = "403 Forbidden";
        return false;
    }
    const auto origin = fields.find("origin");
    if (origin != fields.end() && origin->second != "http://" + host->second) {
        status = "403 Forbidden";
        return false;
    }
    const auto fetchSite = fields.find("sec-fetch-site");
    if (fetchSite != fields.end() && fetchSite->second != "same-origin" && fetchSite->second != "none") {
        status = "403 Forbidden";
        return false;
    }
    if (fields.count("transfer-encoding")) return false;
    size_t length = 0;
    const auto contentLength = fields.find("content-length");
    if (contentLength != fields.end()) {
        const auto& text = contentLength->second;
        const auto parsed = std::from_chars(text.data(), text.data() + text.size(), length);
        if (text.empty() || parsed.ec != std::errc() || parsed.ptr != text.data() + text.size()) return false;
    }
    if (length > maxBody) { status = "413 Payload Too Large"; return false; }
    if (method == "POST") {
        const auto type = fields.find("content-type");
        if (type == fields.end() || lower(trim(type->second.substr(0, type->second.find(';')))) != "application/json") {
            status = "415 Unsupported Media Type";
            return false;
        }
    }
    body = request.substr(end + 4);
    if (body.size() > length) return false;
    while (body.size() < length) {
        const int n = recv(socket, buffer, static_cast<int>(std::min(sizeof(buffer), length - body.size())), 0);
        if (n <= 0) return false;
        body.append(buffer, n);
    }
    return true;
}
inline void sendResponse(SOCKET socket, const std::string& status,
                         const std::string& type, const std::string& body) {
    const std::string response = "HTTP/1.1 " + status + "\r\nContent-Type: " + type +
        "\r\nContent-Length: " + std::to_string(body.size()) +
        "\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff"
        "\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer"
        "\r\nConnection: close\r\n\r\n" + body;
    size_t sent = 0;
    while (sent < response.size()) {
        const int n = send(socket, response.data() + sent,
                           static_cast<int>(std::min(size_t(65536), response.size() - sent)), 0);
        if (n <= 0) break;
        sent += static_cast<size_t>(n);
    }
}
} // namespace local_http
