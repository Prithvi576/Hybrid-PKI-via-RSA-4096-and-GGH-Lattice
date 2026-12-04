#include "scada/monitoring/security_monitor.h"
#include <filesystem>
#include <fstream>
#include <chrono>
#include <iostream>
#include <stdexcept>

void check(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

int main() {
    const auto dir = std::filesystem::temp_directory_path() /
        ("scada-audit-test-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(dir);
    const auto path = dir / "audit.state";
    auto logger = std::make_shared<scada::Logger>("", false);
    try {
        {
            scada::SecurityMonitor monitor(logger, path);
            monitor.recordCommandReceived("OPEN_VALVE", "Operator_A");
            monitor.recordCommandExecuted("OPEN_VALVE");
            monitor.recordCommandReceived("STATUS", "Operator_A");
            monitor.recordCertificateCheck(false, "bad certificate");
            monitor.recordRsaVerification(false);
            monitor.recordGghVerification(false);
            monitor.recordReplayCheck(false);
            monitor.recordRbacCheck(false);
            monitor.recordCommandRejected("reason with \"quotes\"\nnewline");
            monitor.recordSecurityAlert("TLS Handshake Failure", "socket closed");
        }
        {
            scada::SecurityMonitor monitor(logger, path);
            const auto stats = monitor.getStatistics();
            check(stats.totalReceived == 2 && stats.totalExecuted == 1 && stats.totalRejected == 1,
                  "restart lost counters");
            check(stats.certFailures == 1 && stats.rsaFailures == 1 && stats.gghFailures == 1 &&
                  stats.replayFailures == 1 && stats.rbacFailures == 1, "restart lost rejection breakdown");
            const auto events = monitor.getRecentEvents();
            check(events.size() == 3 && events[0].category == "TRANSPORT" && events[0].command.empty(),
                  "restart lost or misattributed audit events");
            check(events[1].details == "reason with \"quotes\"\nnewline", "audit details changed");
            monitor.recordCommandReceived("STATUS", "Operator_A");
            monitor.recordCommandExecuted("STATUS");
            check(monitor.getRecentEvents()[0].id != events[0].id, "event IDs reused after restart");
            monitor.resetStatistics();
        }
        {
            scada::SecurityMonitor monitor(logger, path);
            check(monitor.getStatistics().totalReceived == 0 && monitor.getRecentEvents().empty(), "reset not saved");
            std::filesystem::create_directory(dir / "audit.state.tmp");
            monitor.recordSecurityAlert("TLS Handshake Failure", "failed write");
            check(!monitor.getPersistenceError().empty(), "audit write failure invisible");
            scada::SecurityMonitor restored(logger, path);
            check(restored.getRecentEvents().empty(), "failed write damaged committed file");
            std::filesystem::remove(dir / "audit.state.tmp");
            monitor.recordSecurityAlert("TLS Handshake Failure", "retry");
            check(monitor.getPersistenceError().empty(), "successful write did not clear failure");
        }
        std::ofstream(path, std::ios::trunc) << "broken";
        bool rejected = false;
        try { scada::SecurityMonitor corrupt(logger, path); } catch (const std::exception&) { rejected = true; }
        check(rejected, "corrupt audit silently reset");
        std::filesystem::remove_all(dir);
        std::cout << "Audit restart, counters, details, IDs, reset and write failure checks passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        std::filesystem::remove_all(dir);
        return 1;
    }
}
