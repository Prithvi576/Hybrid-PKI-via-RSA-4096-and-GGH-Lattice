#pragma once

#include "logger.h"
#include <string>
#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>
#include <map>
#include <filesystem>

namespace scada {

struct SecurityStatistics {
    std::uint64_t totalReceived = 0;
    std::uint64_t totalExecuted = 0;
    std::uint64_t totalRejected = 0;

    std::uint64_t certFailures = 0;
    std::uint64_t rbacFailures = 0;
    std::uint64_t rsaFailures = 0;
    std::uint64_t gghFailures = 0;
    std::uint64_t replayFailures = 0;
    std::uint64_t expiredTimestampFailures = 0;
};

struct SecurityEventRecord {
    std::string id;
    std::string timestamp;
    std::string eventType;  // "SECURITY_ALERT", "COMMAND_EXECUTED", "COMMAND_REJECTED", "INFO"
    std::string category;   // "TRANSPORT", "CERTIFICATE", "RSA_CRYPTO", "GGH_CRYPTO", "REPLAY", "RBAC", "HARDWARE", "GENERAL"
    std::string userId;
    std::string command;
    std::string outcome;    // "ACCEPTED" or "REJECTED"
    std::string details;
    std::string severity;   // "INFO", "WARNING", "ALERT", "CRITICAL"
};

class SecurityMonitor {
public:
    explicit SecurityMonitor(std::shared_ptr<Logger> logger = nullptr,
                             const std::filesystem::path& stateFile = {});

    void setLogger(std::shared_ptr<Logger> logger);
    std::shared_ptr<Logger> getLogger() const { return logger_; }

    // Event hooks matching Section 4.5
    void recordCommandReceived(const std::string& commandName, const std::string& userId);
    void recordCertificateCheck(bool passed, const std::string& details = "");
    void recordIdentityCheck(bool passed, const std::string& identity);
    void recordRsaVerification(bool passed);
    void recordGghVerification(bool passed);
    void recordRbacCheck(bool passed, const std::string& details = "");
    void recordReplayCheck(bool passed, const std::string& details = "");
    void recordCommandExecuted(const std::string& commandName);
    void recordSecurityAlert(const std::string& alertTitle, const std::string& details);
    void recordCommandRejected(const std::string& reason);

    // Event History for Frontend / Audit
    void addEventRecord(const SecurityEventRecord& event);
    std::vector<SecurityEventRecord> getRecentEvents(size_t limit = 100) const;

    // Statistics
    SecurityStatistics getStatistics() const;
    void resetStatistics();
    std::string generateSummaryReport() const;
    std::string getPersistenceError() const;

private:
    std::shared_ptr<Logger> logger_;
    mutable std::mutex statsMutex_;
    SecurityStatistics stats_;

    std::string lastCommand_;
    std::string lastUserId_;
    std::vector<SecurityEventRecord> recentEvents_;
    std::uint64_t nextEventId_{1};
    std::filesystem::path stateFile_;
    std::string persistenceError_;
    void loadState();
    void persistLocked();

    std::string currentTimestampString() const;
};

} // namespace scada
