#include "security_monitor.h"
#include <sstream>
#include <iomanip>
#include <chrono>
#include <fstream>
#include <locale>
#include <limits>
#include <set>
#include "../../../common/atomic_state_file.hpp"

using namespace std;

namespace scada {

SecurityMonitor::SecurityMonitor(shared_ptr<Logger> logger,
                                 const filesystem::path& stateFile)
    : logger_(logger ? logger : make_shared<Logger>()), stateFile_(stateFile) {
    loadState();
}

void SecurityMonitor::loadState() {
    if (stateFile_.empty() || !filesystem::exists(stateFile_)) return;
    if (!filesystem::is_regular_file(stateFile_) ||
        filesystem::file_size(stateFile_) > 1024 * 1024)
        throw runtime_error("Invalid receiver audit file: " + stateFile_.string());
    ifstream in(stateFile_, ios::binary);
    in.imbue(std::locale::classic());
    string magic;
    unsigned version = 0;
    size_t count = 0;
    auto& s = stats_;
    in >> magic >> version >> s.totalReceived >> s.totalExecuted >> s.totalRejected
       >> s.certFailures >> s.rbacFailures >> s.rsaFailures >> s.gghFailures
       >> s.replayFailures >> s.expiredTimestampFailures >> nextEventId_ >> count;
    if (!in || magic != "SCADA_AUDIT_STATE" || version != 1 || count > 100 ||
        nextEventId_ == 0 || nextEventId_ == numeric_limits<uint64_t>::max())
        throw runtime_error("Invalid or incompatible receiver audit: " + stateFile_.string());
    set<string> ids;
    for (size_t i = 0; i < count; ++i) {
        SecurityEventRecord ev;
        in >> quoted(ev.id) >> quoted(ev.timestamp) >> quoted(ev.eventType)
           >> quoted(ev.category) >> quoted(ev.userId) >> quoted(ev.command)
           >> quoted(ev.outcome) >> quoted(ev.details) >> quoted(ev.severity);
        if (!in || ev.id.empty() || !ids.insert(ev.id).second)
            throw runtime_error("Invalid audit event in: " + stateFile_.string());
        recentEvents_.push_back(std::move(ev));
    }
    in >> std::ws;
    if (!in.eof()) throw runtime_error("Invalid trailing receiver audit data");
}

void SecurityMonitor::persistLocked() {
    if (stateFile_.empty()) return;
    try {
        ostringstream out;
        out.imbue(std::locale::classic());
        const auto& s = stats_;
        out << "SCADA_AUDIT_STATE 1\n" << s.totalReceived << ' ' << s.totalExecuted << ' ' << s.totalRejected
            << ' ' << s.certFailures << ' ' << s.rbacFailures << ' ' << s.rsaFailures << ' ' << s.gghFailures
            << ' ' << s.replayFailures << ' ' << s.expiredTimestampFailures << '\n'
            << nextEventId_ << ' ' << recentEvents_.size() << '\n';
        for (const auto& ev : recentEvents_)
            out << quoted(ev.id) << ' ' << quoted(ev.timestamp) << ' ' << quoted(ev.eventType)
                << ' ' << quoted(ev.category) << ' ' << quoted(ev.userId) << ' ' << quoted(ev.command)
                << ' ' << quoted(ev.outcome) << ' ' << quoted(ev.details) << ' ' << quoted(ev.severity) << '\n';
        local_state::writeAtomic(stateFile_, out.str());
        persistenceError_.clear();
    } catch (const exception& e) {
        // Audit failure must not turn an already executed PLC command into a
        // misleading execution failure. Surface storage failure separately.
        if (persistenceError_.empty() && logger_)
            logger_->critical(string("Receiver history could not be saved: ") + e.what());
        persistenceError_ = e.what();
    }
}

string SecurityMonitor::getPersistenceError() const {
    lock_guard<mutex> lock(statsMutex_);
    return persistenceError_;
}

void SecurityMonitor::setLogger(shared_ptr<Logger> logger) {
    logger_ = logger;
}

string SecurityMonitor::currentTimestampString() const {
    auto now = chrono::system_clock::now();
    auto in_time_t = chrono::system_clock::to_time_t(now);
    std::tm buf{};
#if defined(_WIN32)
    gmtime_s(&buf, &in_time_t);
#else
    gmtime_r(&in_time_t, &buf);
#endif
    ostringstream ss;
    ss << put_time(&buf, "%Y-%m-%dT%H:%M:%SZ");
    return ss.str();
}

void SecurityMonitor::addEventRecord(const SecurityEventRecord& event) {
    lock_guard<mutex> lock(statsMutex_);
    SecurityEventRecord ev = event;
    if (ev.id.empty()) {
        ev.id = "evt_" + to_string(nextEventId_++);
    }
    if (ev.timestamp.empty()) {
        ev.timestamp = currentTimestampString();
    }
    recentEvents_.push_back(ev);
    if (recentEvents_.size() > 100) {
        recentEvents_.erase(recentEvents_.begin());
    }
    persistLocked();
}

vector<SecurityEventRecord> SecurityMonitor::getRecentEvents(size_t limit) const {
    lock_guard<mutex> lock(statsMutex_);
    if (recentEvents_.empty()) return {};

    size_t count = (limit > 0 && limit < recentEvents_.size()) ? limit : recentEvents_.size();
    vector<SecurityEventRecord> result;
    result.reserve(count);

    // Return in reverse chronological order (newest first)
    for (size_t i = 0; i < count; ++i) {
        result.push_back(recentEvents_[recentEvents_.size() - 1 - i]);
    }
    return result;
}

void SecurityMonitor::recordCommandReceived(const string& commandName, const string& userId) {
    {
        lock_guard<mutex> lock(statsMutex_);
        stats_.totalReceived++;
        lastCommand_ = commandName;
        lastUserId_ = userId;
        persistLocked();
    }
    if (logger_) {
        logger_->logEvent("Command received");
    }
}

void SecurityMonitor::recordCertificateCheck(bool passed, const string& details) {
    if (!passed) {
        lock_guard<mutex> lock(statsMutex_);
        stats_.certFailures++;
        persistLocked();
    }
    if (logger_) {
        if (passed) {
            logger_->logEvent("Certificate valid");
        } else {
            logger_->logEvent("Certificate verification: FAIL (" + details + ")");
        }
    }
}

void SecurityMonitor::recordIdentityCheck(bool passed, const string& identity) {
    if (logger_) {
        if (passed) {
            logger_->logEvent("Identity: " + identity);
        } else {
            logger_->logEvent("Identity verification: FAIL (" + identity + ")");
        }
    }
}

void SecurityMonitor::recordRsaVerification(bool passed) {
    if (!passed) {
        lock_guard<mutex> lock(statsMutex_);
        stats_.rsaFailures++;
        persistLocked();
    }
    if (logger_) {
        logger_->logEvent(string("RSA verification: ") + (passed ? "PASS" : "FAIL"));
    }
}

void SecurityMonitor::recordGghVerification(bool passed) {
    if (!passed) {
        lock_guard<mutex> lock(statsMutex_);
        stats_.gghFailures++;
        persistLocked();
    }
    if (logger_) {
        logger_->logEvent(string("GGH verification: ") + (passed ? "PASS" : "FAIL"));
    }
}

void SecurityMonitor::recordRbacCheck(bool passed, const string& details) {
    if (!passed) {
        lock_guard<mutex> lock(statsMutex_);
        stats_.rbacFailures++;
        persistLocked();
    }
    if (logger_) {
        if (passed) {
            logger_->logEvent("RBAC: PASS");
        } else {
            logger_->logEvent("RBAC: FAIL" + (details.empty() ? "" : " (" + details + ")"));
        }
    }
}

void SecurityMonitor::recordReplayCheck(bool passed, const string& details) {
    if (!passed) {
        lock_guard<mutex> lock(statsMutex_);
        stats_.replayFailures++;
        persistLocked();
    }
    if (logger_) {
        if (passed) {
            logger_->logEvent("Replay check: PASS");
        } else {
            logger_->logEvent("Replay check: FAIL" + (details.empty() ? "" : " (" + details + ")"));
        }
    }
}

void SecurityMonitor::recordCommandExecuted(const string& commandName) {
    string cmd = commandName;
    string uid;
    {
        lock_guard<mutex> lock(statsMutex_);
        stats_.totalExecuted++;
        if (cmd.empty()) cmd = lastCommand_;
        uid = lastUserId_;
    }
    if (logger_) {
        logger_->logEvent("Command executed");
    }

    SecurityEventRecord ev;
    ev.eventType = "COMMAND_EXECUTED";
    ev.category = "HARDWARE";
    ev.command = cmd.empty() ? "OPEN_VALVE" : cmd;
    ev.userId = uid.empty() ? "Operator_A" : uid;
    ev.outcome = "ACCEPTED";
    ev.details = "Validated through dual PKI and executed on PLC simulator.";
    ev.severity = "INFO";
    addEventRecord(ev);
}

void SecurityMonitor::recordSecurityAlert(const string& alertTitle, const string& details) {
    if (logger_) {
        logger_->logAlert("SECURITY ALERT" + (alertTitle.empty() ? "" : ": " + alertTitle));
        if (!details.empty()) {
            logger_->warning("Alert details: " + details);
        }
    }

    string cat = "GENERAL";
    const bool isHandshake = alertTitle == "TLS Handshake Failure";
    if (isHandshake) cat = "TRANSPORT";
    else if (alertTitle.find("Certificate") != string::npos) cat = "CERTIFICATE";
    else if (alertTitle.find("RSA") != string::npos) cat = "RSA_CRYPTO";
    else if (alertTitle.find("GGH") != string::npos) cat = "GGH_CRYPTO";
    else if (alertTitle.find("Replay") != string::npos || alertTitle.find("Expired") != string::npos) cat = "REPLAY";
    else if (alertTitle.find("Unauthorized") != string::npos || alertTitle.find("RBAC") != string::npos) cat = "RBAC";

    SecurityEventRecord ev;
    ev.eventType = "SECURITY_ALERT";
    ev.category = cat;
    if (!isHandshake) {
        lock_guard<mutex> lock(statsMutex_);
        ev.command = lastCommand_;
        ev.userId = lastUserId_;
    }
    ev.outcome = "REJECTED";
    ev.details = alertTitle + ": " + details;
    ev.severity = "ALERT";
    addEventRecord(ev);
}

void SecurityMonitor::recordCommandRejected(const string& reason) {
    string cmd;
    string uid;
    {
        lock_guard<mutex> lock(statsMutex_);
        stats_.totalRejected++;
        cmd = lastCommand_;
        uid = lastUserId_;
    }
    if (logger_) {
        logger_->logEvent("Command rejected");
        if (!reason.empty()) {
            logger_->warning("Rejection reason: " + reason);
        }
    }

    SecurityEventRecord ev;
    ev.eventType = "COMMAND_REJECTED";
    ev.category = "VALIDATION";
    ev.command = cmd;
    ev.userId = uid;
    ev.outcome = "REJECTED";
    ev.details = reason;
    ev.severity = "WARNING";
    addEventRecord(ev);
}

SecurityStatistics SecurityMonitor::getStatistics() const {
    lock_guard<mutex> lock(statsMutex_);
    return stats_;
}

void SecurityMonitor::resetStatistics() {
    lock_guard<mutex> lock(statsMutex_);
    const auto previousStats = stats_;
    const auto previousEvents = recentEvents_;
    stats_ = SecurityStatistics{};
    recentEvents_.clear();
    persistLocked();
    if (!persistenceError_.empty()) {
        stats_ = previousStats;
        recentEvents_ = previousEvents;
        throw runtime_error("Receiver history reset could not be saved");
    }
}

string SecurityMonitor::generateSummaryReport() const {
    lock_guard<mutex> lock(statsMutex_);
    ostringstream oss;
    oss << "=== SCADA Security Monitor Summary Report ===\n"
        << "Total Commands Received: " << stats_.totalReceived << "\n"
        << "Total Executed (Passed): " << stats_.totalExecuted << "\n"
        << "Total Rejected:          " << stats_.totalRejected << "\n"
        << "--- Rejection Breakdown ---\n"
        << "Certificate Failures:    " << stats_.certFailures << "\n"
        << "RBAC Violations:         " << stats_.rbacFailures << "\n"
        << "RSA Signature Failures:  " << stats_.rsaFailures << "\n"
        << "GGH Signature Failures:  " << stats_.gghFailures << "\n"
        << "Replay / Freshness:      " << stats_.replayFailures << "\n"
        << "=============================================";
    return oss.str();
}

} // namespace scada
