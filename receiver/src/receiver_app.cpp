#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>

#include <array>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "crypto_api.hpp"
#include "../../common/local_http.hpp"
#include "scada/bridge/hybrid_pki_bridge.h"
#include "scada/device/plc_simulator.h"
#include "scada/monitoring/security_monitor.h"
#include "scada/network/receiver.h"
#include "scada/rbac/access_control.h"
#include "scada/replay/replay_protection.h"

using namespace std;

namespace {

string escapeJson(const string &str) {
  string out;
  for (char c : str) {
    switch (c) {
    case '"':
      out += "\\\"";
      break;
    case '\\':
      out += "\\\\";
      break;
    case '\b':
      out += "\\b";
      break;
    case '\f':
      out += "\\f";
      break;
    case '\n':
      out += "\\n";
      break;
    case '\r':
      out += "\\r";
      break;
    case '\t':
      out += "\\t";
      break;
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

string extractJsonString(const string &json, const string &key) {
  string search = "\"" + key + "\"";
  auto pos = json.find(search);
  if (pos == string::npos)
    return "";
  pos = json.find(':', pos + search.size());
  if (pos == string::npos)
    return "";
  pos = json.find('"', pos);
  if (pos == string::npos)
    return "";
  ++pos;
  string result;
  while (pos < json.size() && json[pos] != '"') {
    if (json[pos] == '\\' && pos + 1 < json.size()) {
      ++pos;
      switch (json[pos]) {
      case '"':
        result += '"';
        break;
      case '\\':
        result += '\\';
        break;
      case 'n':
        result += '\n';
        break;
      case 'r':
        result += '\r';
        break;
      case 't':
        result += '\t';
        break;
      default:
        result += json[pos];
        break;
      }
    } else {
      result += json[pos];
    }
    ++pos;
  }
  return result;
}

string readFileBinary(const string &path) {
  ifstream in(path, ios::binary);
  if (!in.is_open())
    return "";
  ostringstream oss;
  oss << in.rdbuf();
  return oss.str();
}

string findCertFile(const string &filename) {
  char exePath[MAX_PATH]{};
  GetModuleFileNameA(nullptr, exePath, MAX_PATH);
  string exeDir(exePath);
  auto lastSep = exeDir.find_last_of("\\/");
  if (lastSep != string::npos)
    exeDir = exeDir.substr(0, lastSep);

  vector<string> candidates = {"pki_test_certs/" + filename,
                               "pki_test_certs\\" + filename,
                               exeDir + "\\pki_test_certs\\" + filename,
                               exeDir + "\\..\\pki_test_certs\\" + filename,
                               "../pki_test_certs/" + filename,
                               "..\\pki_test_certs\\" + filename,
                               "../../pki_test_certs/" + filename,
                               "..\\..\\pki_test_certs\\" + filename};
  for (const auto &c : candidates) {
    DWORD attr = GetFileAttributesA(c.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
      return c;
    }
  }
  return "";
}

hybrid_pki::GGHKeyPair getOrCreateOperatorGghKey(const string &keyPath) {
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
        for (size_t i = 0; i < dim * dim; ++i)
          f >> priv->short_basis[i];
        for (size_t i = 0; i < dim * dim; ++i)
          f >> pub->bad_basis[i];
        hybrid_pki::GGHKeyPair kp;
        kp.private_key = priv;
        kp.public_key = pub;
        array<unsigned char, EVP_MAX_MD_SIZE> digest{};
        unsigned int digest_length = 0;
        EVP_Digest(pub->bad_basis.data(),
                   pub->bad_basis.size() * sizeof(int64_t), digest.data(),
                   &digest_length, EVP_sha256(), nullptr);
        ostringstream fp;
        fp << hex << setfill('0');
        for (unsigned int i = 0; i < 10 && i < digest_length; ++i)
          fp << setw(2) << static_cast<unsigned int>(digest[i]);
        kp.public_fingerprint = fp.str();
        return kp;
      }
    }
  }

  auto kp = hybrid_pki::generateGGHKeyPair();
  string targetPath =
      keyPath.empty() ? "pki_test_certs/test_operator_ggh.key" : keyPath;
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

string findReceiverAssetsDir() {
  char path[MAX_PATH]{};
  GetModuleFileNameA(nullptr, path, MAX_PATH);
  string exe_dir(path);
  auto last_sep = exe_dir.find_last_of("\\/");
  if (last_sep != string::npos)
    exe_dir = exe_dir.substr(0, last_sep);

  vector<string> candidates = {exe_dir + "\\receiver_ui",
                               exe_dir + "\\ui",
                               exe_dir + "\\..\\receiver\\ui",
                               "receiver\\ui",
                               "..\\receiver\\ui",
                               ".\\ui"};

  for (const auto &c : candidates) {
    string test_file = c + "\\dashboard.html";
    DWORD attrib = GetFileAttributesA(test_file.c_str());
    if (attrib != INVALID_FILE_ATTRIBUTES &&
        !(attrib & FILE_ATTRIBUTE_DIRECTORY)) {
      return c;
    }
  }
  return exe_dir + "\\receiver_ui";
}

string findEdgePath() {
    for (const char* variable : {"ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"}) {
        char directory[32768]{};
        const DWORD length = GetEnvironmentVariableA(variable, directory, sizeof(directory));
        if (length == 0 || length >= sizeof(directory)) continue;
        const string candidate = string(directory) + "\\Microsoft\\Edge\\Application\\msedge.exe";
        if (GetFileAttributesA(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) return candidate;
    }
    return "";
}

string nowIso8601Utc() {
  auto now = chrono::system_clock::now();
  auto tt = chrono::system_clock::to_time_t(now);
  tm utc_tm{};
  gmtime_s(&utc_tm, &tt);
  char buf[32];
  strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &utc_tm);
  return string(buf);
}

string formatValidationBreakdownJson(
    const scada::BridgeValidationResult &res, const string &scenario,
    uint64_t seq, const string &ts, const scada::PLCState *plcState = nullptr) {
  ostringstream oss;
  oss << "{"
      << "\"success\":true,"
      << "\"scenario\":\"" << escapeJson(scenario) << "\","
      << "\"accepted\":" << (res.accepted ? "true" : "false") << ","
      << "\"failureStage\":\"" << escapeJson(res.failureStage) << "\","
      << "\"failureReason\":\"" << escapeJson(res.failureReason) << "\","
      << "\"command\":\""
      << escapeJson(res.executedCommand.empty() ? "OPEN_VALVE"
                                                : res.executedCommand)
      << "\","
      << "\"userId\":\""
      << escapeJson(res.userId.empty() ? "Operator_A" : res.userId) << "\","
      << "\"role\":\"" << escapeJson(res.role.empty() ? "operator" : res.role)
      << "\","
      << "\"targetDevice\":\""
      << escapeJson(res.targetDevice.empty() ? "PLC_01" : res.targetDevice)
      << "\","
      << "\"sequence\":" << seq << ","
      << "\"timestampUtc\":\"" << escapeJson(ts) << "\","
      << "\"stages\":{";

  bool s1_pass = (res.failureStage != "WIRE_DECODING" &&
                  res.failureStage != "JSON_PARSING" &&
                  res.failureStage != "ENVELOPE_VALIDATION");
  oss << "\"stage1\":{\"name\":\"Request Parsing & Bounds\",\"status\":\""
      << (s1_pass ? "Passed" : "Failed") << "\",\"details\":\""
      << (s1_pass ? "Envelope parsed within maximum length & frame bounds"
                  : escapeJson(res.failureReason))
      << "\"},";

  string s2_st = "Not Run";
  string s2_det = "Prerequisite stage failed";
  if (s1_pass) {
    if (res.failureStage == "CERTIFICATE_VALIDATION") {
      s2_st = "Failed";
      s2_det = res.failureReason;
    } else if (res.certificateValid) {
      s2_st = "Passed";
      s2_det = "X.509 chain validated against Root CA; digitalSignature key "
               "usage verified; not revoked";
    } else {
      s2_st = "Skipped";
      s2_det = "Certificate verification bypassed or unconfigured";
    }
  }
  oss << "\"stage2\":{\"name\":\"X.509 Chain & Revocation Check\",\"status\":\""
      << s2_st << "\",\"details\":\"" << escapeJson(s2_det) << "\"},";

  string s3_st = "Not Run";
  string s3_det = "Prerequisite stage failed";
  if (s2_st == "Passed") {
    if (res.failureStage == "IDENTITY_MAPPING" ||
        res.failureStage == "RSA_KEY_BINDING" ||
        res.failureStage == "GGH_KEY_BINDING") {
      s3_st = "Failed";
      s3_det = res.failureReason;
    } else if (res.identityVerified) {
      s3_st = "Passed";
      s3_det = "SHA-256 certificate fingerprint matches registered identity; "
               "certified RSA & registered GGH keys match";
    }
  }
  oss << "\"stage3\":{\"name\":\"Identity & Key Binding\",\"status\":\""
      << s3_st << "\",\"details\":\"" << escapeJson(s3_det) << "\"},";

  string s4_st = "Not Run";
  string s4_det = "Prerequisite stage failed";
  if (s3_st == "Passed") {
    if (res.failureStage == "RSA_VERIFICATION" ||
        res.failureStage == "CANONICALIZATION") {
      s4_st = "Failed";
      s4_det = res.failureReason;
    } else if (res.rsaSignatureValid) {
      s4_st = "Passed";
      s4_det = "RSA-4096 / RSA-PSS SHA-256 verified over canonical byte stream";
    }
  }
  oss << "\"stage4\":{\"name\":\"RSA-4096 Signature "
         "Verification\",\"status\":\""
      << s4_st << "\",\"details\":\"" << escapeJson(s4_det) << "\"},";

  string s5_st = "Not Run";
  string s5_det = "Prerequisite stage failed";
  if (s4_st == "Passed") {
    if (res.failureStage == "GGH_VERIFICATION") {
      s5_st = "Failed";
      s5_det = res.failureReason;
    } else if (res.gghSignatureValid) {
      s5_st = "Passed";
      s5_det = "GGH lattice distance verified within perturbation bound";
    }
  }
  oss << "\"stage5\":{\"name\":\"GGH Lattice Verification\",\"status\":\""
      << s5_st << "\",\"details\":\"" << escapeJson(s5_det) << "\"},";

  string s6_st = "Not Run";
  string s6_det = "Prerequisite stage failed";
  if (s5_st == "Passed") {
    if (res.failureStage == "REPLAY_PROTECTION") {
      s6_st = "Failed";
      s6_det = res.failureReason;
    } else if (res.replayCheckPassed) {
      s6_st = "Passed";
      s6_det =
          "Timestamp is fresh (<60s age); sequence number is unique and cached";
    }
  }
  oss << "\"stage6\":{\"name\":\"Freshness & Replay Check\",\"status\":\""
      << s6_st << "\",\"details\":\"" << escapeJson(s6_det) << "\"},";

  string s7_st = "Not Run";
  string s7_det = "Prerequisite stage failed";
  if (s6_st == "Passed") {
    if (res.failureStage == "RBAC_AUTHORIZATION" ||
        res.failureStage == "DEVICE_AUTHORIZATION") {
      s7_st = "Failed";
      s7_det = res.failureReason;
    } else if (res.rbacAuthorized) {
      s7_st = "Passed";
      s7_det = "Role '" + res.role + "' is authorized for command '" +
               res.executedCommand + "' on " + res.targetDevice;
    }
  }
  oss << "\"stage7\":{\"name\":\"Role-Based Access Control "
         "(RBAC)\",\"status\":\""
      << s7_st << "\",\"details\":\"" << escapeJson(s7_det) << "\"},";

  string s8_st = "Blocked";
  string s8_det = "Hardware execution blocked by security policy";
  if (res.accepted && res.plcExecuted) {
    s8_st = "Executed";
    s8_det = "Command executed on target device " + res.targetDevice +
             ". Actuator state updated.";
  }
  oss << "\"stage8\":{\"name\":\"PLC Actuator Execution\",\"status\":\""
      << s8_st << "\",\"details\":\"" << escapeJson(s8_det) << "\"}";

  oss << "},";

  oss << "\"plcState\":{";
  if (plcState) {
    oss << "\"valve_open\":" << (plcState->valveOpen ? "true" : "false") << ","
        << "\"pump_running\":" << (plcState->pumpRunning ? "true" : "false")
        << ","
        << "\"pressure_psi\":" << plcState->pressurePsi << ","
        << "\"tank_level\":" << plcState->tankLevel << ","
        << "\"commands_executed\":" << plcState->commandsExecuted;
  } else {
    oss << "\"valve_open\":false,\"pump_running\":false,\"pressure_psi\":14.7,"
           "\"tank_level\":50.0,\"commands_executed\":0";
  }
  oss << "}}";

  return oss.str();
}

// ---------------------------------------------------------------------------
// Dedicated Receiver Dashboard HTTP Server (Port 18444)
// ---------------------------------------------------------------------------
class ReceiverDashboardServer {
public:
  ReceiverDashboardServer(shared_ptr<scada::HybridPKIBridge> scadaBridge,
                          shared_ptr<scada::ScadaReceiver> scadaReceiver,
                          const string &assetsDir, uint16_t port = 18444)
      : scadaBridge_(scadaBridge), scadaReceiver_(scadaReceiver),
        assetsDir_(assetsDir), port_(port), listenSock_(INVALID_SOCKET),
        running_(false) {}

  ~ReceiverDashboardServer() { stop(); }

  bool start() {
    if (running_)
      return true;

    listenSock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listenSock_ == INVALID_SOCKET)
      return false;

    int opt = 1;
    setsockopt(listenSock_, SOL_SOCKET, SO_REUSEADDR,
               reinterpret_cast<const char *>(&opt), sizeof(opt));

    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = inet_addr("127.0.0.1");

    uint16_t tryPort = port_;
    bool bound = false;
    for (int i = 0; i < 10; ++i) {
      sin.sin_port = htons(tryPort + i);
      if (::bind(listenSock_, reinterpret_cast<sockaddr *>(&sin),
                 sizeof(sin)) == 0) {
        port_ = tryPort + i;
        bound = true;
        break;
      }
    }

    if (!bound) {
      closesocket(listenSock_);
      listenSock_ = INVALID_SOCKET;
      return false;
    }

    if (listen(listenSock_, 16) != 0) {
      closesocket(listenSock_);
      listenSock_ = INVALID_SOCKET;
      return false;
    }

    running_ = true;
    thread_ = make_unique<thread>(&ReceiverDashboardServer::listenLoop, this);
    return true;
  }

  void stop() {
    if (!running_.exchange(false))
      return;
    if (listenSock_ != INVALID_SOCKET) {
      closesocket(listenSock_);
      listenSock_ = INVALID_SOCKET;
    }
    if (thread_ && thread_->joinable()) {
      thread_->join();
      thread_.reset();
    }
  }

  string rootUrl() const {
    return "http://127.0.0.1:" + to_string(port_) + "/";
  }

private:
  void listenLoop() {
    while (running_) {
      sockaddr_in clientAddr{};
      int addrLen = sizeof(clientAddr);
      SOCKET s = accept(listenSock_, reinterpret_cast<sockaddr *>(&clientAddr),
                        &addrLen);
      if (s == INVALID_SOCKET) {
        if (!running_)
          break;
        continue;
      }

      // Bounded requests run on the owned server thread; no detached handler
      // may outlive this dashboard or race another dashboard mutation.
      handleClient(s);
    }
  }

  void handleClient(SOCKET s) {
    string method, rawPath, body;
    string statusCode = "200 OK", contentType = "application/json", responseBody;
    if (local_http::readRequest(s, port_, method, rawPath, body, statusCode)) {
      statusCode = "200 OK";
      try {
        handleRequest(method, rawPath, body, statusCode, contentType, responseBody);
      } catch (const exception&) {
        statusCode = "400 Bad Request";
        responseBody = R"({"error":"Invalid request"})";
      }
    } else {
      responseBody = R"({"error":"Request rejected"})";
    }
    local_http::sendResponse(s, statusCode, contentType, responseBody);
    closesocket(s);
  }

  void handleRequest(const string &method, const string &rawPath,
                     const string &body, string &statusCode,
                     string &contentType, string &responseBody) {
    if (method == "OPTIONS") {
      statusCode = "204 No Content";
      contentType = "text/plain";
      responseBody = "";
      return;
    }

    string path = rawPath;
    auto qpos = path.find('?');
    if (qpos != string::npos)
      path = path.substr(0, qpos);

    if (path == "/api/scada/commands") {
      auto history = scadaReceiver_ ? scadaReceiver_->getRecentCommands() : vector<scada::BridgeValidationResult>{};
      ostringstream out;
      out << "[";
      for (size_t i = 0; i < history.size(); ++i) {
        if (i) out << ",";
        out << scada::formatCommandResponse(history[i]);
      }
      out << "]";
      responseBody = out.str();
      return;
    }
    if (path == "/api/scada/status") {
      const auto stats = scadaReceiver_ ? scadaReceiver_->getStats() : scada::ReceiverStats{};
      const bool running = scadaReceiver_ && scadaReceiver_->isRunning();
      const bool available = scadaBridge_ && scadaBridge_->getPLC();
      const auto state = available ? scadaBridge_->getPLC()->getState() : scada::PLCState{};
      char hostname[256]{};
      gethostname(hostname, sizeof(hostname));
      vector<string> addresses{"127.0.0.1"};
      addrinfo hints{}, *resolved = nullptr;
      hints.ai_family = AF_INET;
      if (getaddrinfo(hostname, nullptr, &hints, &resolved) == 0) {
        for (auto* entry = resolved; entry; entry = entry->ai_next) {
          char address[INET_ADDRSTRLEN]{};
          auto* ipv4 = reinterpret_cast<sockaddr_in*>(entry->ai_addr);
          if (inet_ntop(AF_INET, &ipv4->sin_addr, address, sizeof(address)) &&
              std::find(addresses.begin(), addresses.end(), address) == addresses.end()) addresses.push_back(address);
        }
        freeaddrinfo(resolved);
      }
      auto security = scadaBridge_ && scadaBridge_->getMonitor() ? scadaBridge_->getMonitor()->getStatistics() : scada::SecurityStatistics{};
      static const auto started = chrono::steady_clock::now();
      auto uptime = chrono::duration_cast<chrono::seconds>(chrono::steady_clock::now() - started).count();
      ostringstream out;
      const string historyError = scadaBridge_ && scadaBridge_->getMonitor()
          ? scadaBridge_->getMonitor()->getPersistenceError() : "";
      out << "{\"data_source\":\"simulator\",\"audit_storage_error\":\"" << escapeJson(historyError)
          << "\",\"sampled_at\":\"" << nowIso8601Utc() << "\",";
      out << "\"receiver\":{\"running\":" << (running ? "true" : "false")
          << ",\"hostname\":\"" << escapeJson(hostname) << "\",\"bind_address\":\"0.0.0.0\",\"port\":" << (scadaReceiver_ ? scadaReceiver_->getPort() : 0)
          << ",\"tls_enabled\":" << (scadaReceiver_ && scadaReceiver_->getTlsConfig().enabled ? "true" : "false")
          << ",\"uptime_seconds\":" << uptime
          << ",\"connections\":" << stats.connectionsAccepted
          << ",\"frames_received\":" << stats.framesReceived
          << ",\"commands_accepted\":" << stats.commandsAccepted
          << ",\"commands_rejected\":" << stats.commandsRejected
          << ",\"framing_errors\":" << stats.framingErrors
          << ",\"tls_handshake_failures\":" << stats.tlsHandshakeFailures << "},\"plc\":";
      if (!available) out << "null";
      else out << "{\"device_id\":\"" << escapeJson(scadaBridge_->getPLC()->getDeviceId()) << "\","
          << "\"valve_open\":" << (state.valveOpen ? "true" : "false")
          << ",\"pump_running\":" << (state.pumpRunning ? "true" : "false")
          << ",\"plant_online\":" << (!state.systemShutdown ? "true" : "false")
          << ",\"alarm_active\":" << (state.alarmActive ? "true" : "false")
          << ",\"pressure_psi\":" << state.pressurePsi
          << ",\"commands_executed\":" << state.commandsExecuted << "}";
      out << ",\"all_ips\":[";
      for (size_t i = 0; i < addresses.size(); ++i) { if (i) out << ","; out << "\"" << escapeJson(addresses[i]) << "\""; }
      out << "],\"security_stats\":{\"total_received\":" << security.totalReceived
          << ",\"total_executed\":" << security.totalExecuted << ",\"total_rejected\":" << security.totalRejected
          << ",\"rsa_failures\":" << security.rsaFailures << ",\"ggh_failures\":" << security.gghFailures
          << ",\"cert_failures\":" << security.certFailures << ",\"replay_failures\":" << security.replayFailures
          << ",\"rbac_failures\":" << security.rbacFailures << "}}";
      responseBody = out.str();
      return;
    }

    if (path == "/api/scada/events") {
      if (!scadaBridge_ || !scadaBridge_->getMonitor()) {
        responseBody = "[]";
        return;
      }

      auto evs = scadaBridge_->getMonitor()->getRecentEvents(100);
      ostringstream oss;
      oss << "[";
      for (size_t i = 0; i < evs.size(); ++i) {
        const auto &ev = evs[i];
        if (i > 0)
          oss << ",";
        oss << "{"
            << "\"id\":\"" << escapeJson(ev.id) << "\","
            << "\"timestamp\":\"" << escapeJson(ev.timestamp) << "\","
            << "\"type\":\"" << escapeJson(ev.eventType) << "\","
            << "\"category\":\"" << escapeJson(ev.category) << "\","
            << "\"userId\":\"" << escapeJson(ev.userId) << "\","
            << "\"command\":\"" << escapeJson(ev.command) << "\","
            << "\"outcome\":\"" << escapeJson(ev.outcome) << "\","
            << "\"details\":\"" << escapeJson(ev.details) << "\","
            << "\"severity\":\"" << escapeJson(ev.severity) << "\""
            << "}";
      }
      oss << "]";
      responseBody = oss.str();
      return;
    }

    if ((path == "/api/scada/test_attack" || path == "/api/scada/test-attack") && method == "POST") {
      if (!scadaBridge_) {
        statusCode = "503 Service Unavailable";
        responseBody =
            "{\"success\":false,\"error\":\"SCADA Bridge not available.\"}";
        return;
      }

      string scenario = extractJsonString(body, "scenario");
      if (scenario.empty())
        scenario = "valid";

      auto res = scadaBridge_->executePredefinedTest(scenario);
      scada::PLCState plcSt{};
      if (scadaBridge_->getPLC())
        plcSt = scadaBridge_->getPLC()->getState();

      responseBody = formatValidationBreakdownJson(res, scenario, res.sequence,
                                                   nowIso8601Utc(), &plcSt);
      return;
    }

    if (path == "/api/scada/validate" && method == "POST") {
      if (!scadaBridge_) {
        statusCode = "503 Service Unavailable";
        responseBody =
            "{\"success\":false,\"error\":\"SCADA Bridge not available.\"}";
        return;
      }

      string cmd = extractJsonString(body, "command");
      if (cmd.empty()) cmd = extractJsonString(body, "commandType");
      string role = extractJsonString(body, "role");
      string device = extractJsonString(body, "targetDevice");
      if (cmd.empty())
        cmd = "OPEN_VALVE";

      string sender = extractJsonString(body, "senderId");
      string parameters = extractJsonString(body, "parameters");
      scada::BridgeValidationResult res;
      if ((!sender.empty() && sender != "Operator_A") || !parameters.empty()) {
        res.executedCommand = cmd;
        res.userId = sender;
        res.targetDevice = device;
        res.failureStage = !parameters.empty() ? "INPUT_VALIDATION" : "IDENTITY_MAPPING";
        res.failureReason = !parameters.empty() ? "Separate parameters are not covered by this demo's signed wire protocol" : "No registered certificate and signing keys for this sender";
      } else {
        res = scadaBridge_->executePredefinedTest("custom", cmd, role, device);
      }
      scada::PLCState plcSt{};
      if (scadaBridge_->getPLC())
        plcSt = scadaBridge_->getPLC()->getState();

      responseBody = formatValidationBreakdownJson(res, "custom", res.sequence,
                                                   nowIso8601Utc(), &plcSt);
      return;
    }

    if (path == "/api/scada/reset_plc" && method == "POST") {
      if (scadaBridge_) {
        try {
          if (scadaBridge_->getPLC())
            scadaBridge_->getPLC()->reset();
        } catch (const exception&) {
          statusCode = "503 Service Unavailable";
          responseBody = R"({"success":false,"error":"Cannot save simulator reset. Previous state retained."})";
          return;
        }
        try {
          if (scadaBridge_->getMonitor())
            scadaBridge_->getMonitor()->resetStatistics();
        } catch (const exception&) {
          statusCode = "503 Service Unavailable";
          responseBody = R"({"success":false,"error":"Simulator reset, but audit history reset could not be saved."})";
          return;
        }
      }
      responseBody = "{\"success\":true,\"message\":\"PLC state and security "
                     "statistics reset to baseline.\"}";
      return;
    }

    // Static files serving (dashboard.html, dashboard.css, dashboard.js)
    string filename = (path == "/" || path == "/index.html" || path.empty())
                          ? "dashboard.html"
                          : path.substr(1);
    string fullpath = assetsDir_ + "\\" + filename;
    string file_bytes = readFileBinary(fullpath);

    if (file_bytes.empty()) {
      file_bytes = readFileBinary("receiver\\ui\\" + filename);
    }
    if (file_bytes.empty()) {
      file_bytes = readFileBinary("..\\receiver\\ui\\" + filename);
    }

    if (file_bytes.empty()) {
      statusCode = "404 Not Found";
      contentType = "text/plain";
      responseBody = "File not found: " + filename;
      return;
    }

    if (filename.find(".html") != string::npos)
      contentType = "text/html; charset=utf-8";
    else if (filename.find(".css") != string::npos)
      contentType = "text/css; charset=utf-8";
    else if (filename.find(".js") != string::npos)
      contentType = "application/javascript; charset=utf-8";
    else if (filename.find(".svg") != string::npos)
      contentType = "image/svg+xml";
    else if (filename.find(".png") != string::npos)
      contentType = "image/png";
    else
      contentType = "application/octet-stream";

    responseBody = std::move(file_bytes);
  }

  shared_ptr<scada::HybridPKIBridge> scadaBridge_;
  shared_ptr<scada::ScadaReceiver> scadaReceiver_;
  string assetsDir_;
  uint16_t port_;
  SOCKET listenSock_;
  atomic<bool> running_;
  unique_ptr<thread> thread_;
};

int runReceiverApp() {
  WSADATA wsaData;
  WSAStartup(MAKEWORD(2, 2), &wsaData);

  string caPath = findCertFile("test_ca.pem");
  string revokedListPath = findCertFile("revoked_serials.txt");
  if (revokedListPath.empty())
    revokedListPath = "pki_test_certs/revoked_serials.txt";

  // 1. Initialize SCADA Subsystems (Person 2 PKI & Person 3 SCADA Security)
  auto rbac = make_shared<scada::AccessControl>();
  auto replay = make_shared<scada::ReplayProtection>(60);
  shared_ptr<scada::SecurityMonitor> monitor;
  shared_ptr<scada::PLCSimulator> plc;
  try {
    // Resolve against the executable, not the caller's working directory.
    wchar_t executablePath[32768]{};
    const DWORD length = GetModuleFileNameW(nullptr, executablePath, 32768);
    if (length == 0 || length >= 32768)
      throw runtime_error("Cannot locate receiver executable");
    const auto statePath = filesystem::path(executablePath).parent_path() /
                           "receiver_data" / "plc_state.dat";
    plc = make_shared<scada::PLCSimulator>("PLC_01", statePath);
    monitor = make_shared<scada::SecurityMonitor>(nullptr,
                statePath.parent_path() / "audit_state.dat");
  } catch (const exception& e) {
    const string error = string("Receiver could not load its saved state/history. ") +
                         "The saved file has been preserved.\n\n" + e.what();
    cerr << "[ERROR] " << error << "\n";
    MessageBoxA(nullptr, error.c_str(), "Receiver state error", MB_OK | MB_ICONERROR);
    WSACleanup();
    return 1;
  }

  auto scadaBridge = make_shared<scada::HybridPKIBridge>(
      rbac, replay, monitor, plc, caPath, revokedListPath);

  // 2. Register authorized Operator_A identity profile
  string opKeyPath = findCertFile("test_operator.key");
  string opCertPath = findCertFile("test_operator.pem");
  if (!opKeyPath.empty() && !opCertPath.empty()) {
    try {
      auto opRsaKey = hybrid_pki::loadRSAPrivateKey(opKeyPath);
      string gghPath = findCertFile("test_operator_ggh.key");
      auto opGghKey = getOrCreateOperatorGghKey(gghPath);

      scada::IdentityProfile opProfile;
      opProfile.userId = "Operator_A";
      opProfile.role = "operator";
      opProfile.certificatePath = opCertPath;
      opProfile.registeredGghKey = opGghKey;
      opProfile.allowedDevices = {"PLC_01", "PLC_STATION_ALPHA", "PLC_UNIT_01"};
      scadaBridge->registerIdentity(opProfile);
      cout << "[INFO] Registered authorized identity Operator_A with "
                   "X.509 certificate.\n";
    } catch (const exception &e) {
      cerr << "[WARNING] Failed to load Operator_A identity fixtures: "
                << e.what() << "\n";
    }
  }

  // 3. Configure TLS / mTLS for Network Receiver
  scada::ReceiverTlsConfig tlsConfig;
  string srvCert = findCertFile("test_server.pem");
  string srvKey = findCertFile("test_server.key");

  if (!srvCert.empty() && !srvKey.empty() && !caPath.empty()) {
    tlsConfig.enabled = true;
    tlsConfig.serverCertPath = srvCert;
    tlsConfig.serverKeyPath = srvKey;
    tlsConfig.caCertPath = caPath;
    tlsConfig.requireClientCert = true; // Mutual TLS
    cout << "[INFO] Mutual TLS (mTLS) transport encryption enabled on "
                 "port 5020.\n";
  } else {
    cerr << "[ERROR] Receiver requires a server certificate, private key and trusted CA. "
                 "Generate local demo fixtures with scripts/generate_test_certs.ps1, "
                 "then restart. Refusing plaintext fallback.\n";
    WSACleanup();
    return 1;
  }

  // 4. Start SCADA length-prefixed Receiver on 0.0.0.0:5020 (binds to all LAN
  // interfaces)
  auto scadaReceiver = make_shared<scada::ScadaReceiver>(
      scadaBridge, "0.0.0.0", 5020, "Operator_A", tlsConfig);

  if (!scadaReceiver->start()) {
    MessageBoxW(nullptr,
                L"Failed to bind SCADA TCP receiver to port 5020.\nEnsure no "
                L"other process is using port 5020.",
                L"SCADA Receiver Error", MB_OK | MB_ICONERROR);
    WSACleanup();
    return 1;
  }
  cout << "[INFO] SCADA Network Receiver listening on 0.0.0.0:5020\n";

  // 5. Start Receiver Dashboard HTTP Server on port 18444
  string assetsDir = findReceiverAssetsDir();
  ReceiverDashboardServer dashboardServer(scadaBridge, scadaReceiver, assetsDir,
                                          18444);
  if (!dashboardServer.start()) {
    MessageBoxW(nullptr,
                L"Failed to start Receiver Dashboard server on port 18444.",
                L"SCADA Receiver Error", MB_OK | MB_ICONERROR);
    scadaReceiver->stop();
    WSACleanup();
    return 1;
  }
  cout << "[INFO] SCADA Security Dashboard available at: "
            << dashboardServer.rootUrl() << "dashboard.html\n";

  // 6. Launch browser in App Mode
  if (GetEnvironmentVariableA("HAWK_SERVE_ONLY", nullptr, 0) > 0) {
    Sleep(INFINITE);
  }
  string edgePath = findEdgePath();
  string url = dashboardServer.rootUrl() + "dashboard.html";
  char path[MAX_PATH]{};
  GetModuleFileNameA(nullptr, path, MAX_PATH);
  string exe_dir(path);
  auto last_sep = exe_dir.find_last_of("\\/");
  if (last_sep != string::npos)
    exe_dir = exe_dir.substr(0, last_sep);
  string profileDir = exe_dir + "\\receiver_data\\web_profile";

  if (!edgePath.empty()) {
    string cmdline = "\"" + edgePath + "\" --app=\"" + url +
                     "\" --window-size=1366,860 --user-data-dir=\"" +
                     profileDir + "\"";
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    vector<char> cmdBuf(cmdline.begin(), cmdline.end());
    cmdBuf.push_back('\0');

    if (CreateProcessA(nullptr, cmdBuf.data(), nullptr, nullptr, FALSE, 0,
                       nullptr, nullptr, &si, &pi)) {
      WaitForSingleObject(pi.hProcess, INFINITE);
      CloseHandle(pi.hProcess);
      CloseHandle(pi.hThread);
    } else {
      ShellExecuteA(nullptr, "open", url.c_str(), nullptr, nullptr,
                    SW_SHOWNORMAL);
      // In console mode, pause until user presses Enter
      cout << "Press [Enter] to stop the SCADA receiver...\n";
      string line;
      std::getline(std::cin, line);
    }
  } else {
    ShellExecuteA(nullptr, "open", url.c_str(), nullptr, nullptr,
                  SW_SHOWNORMAL);
    cout << "Press [Enter] to stop the SCADA receiver...\n";
    string line;
    std::getline(std::cin, line);
  }

  dashboardServer.stop();
  scadaReceiver->stop();
  WSACleanup();
  return 0;
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
  return runReceiverApp();
}

int main(int, char *[]) { return runReceiverApp(); }
