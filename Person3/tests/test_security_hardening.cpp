#include "scada/network/receiver.h"
#include <iostream>
#include <memory>
#include <atomic>
#include <thread>

int main() {
    int failures = 0;
    auto check = [&](bool ok, const char* name) {
        std::cout << (ok ? "PASS: " : "FAIL: ") << name << '\n';
        if (!ok) ++failures;
    };
    {
        auto logger = std::make_shared<scada::Logger>("", false);
        scada::SecurityMonitor monitor(logger);
        monitor.recordCommandReceived("STATUS", "Operator_A");
        monitor.recordSecurityAlert("TLS Handshake Failure", "Connection closed during handshake");
        const auto events = monitor.getRecentEvents();
        check(events.size() == 1 && events.front().category == "TRANSPORT",
              "TLS handshake failures have a transport category");
        check(events.size() == 1 && events.front().command.empty() && events.front().userId.empty(),
              "unauthenticated handshake cannot inherit previous command or identity");
    }
    auto rbac = std::make_shared<scada::AccessControl>();
    auto bridge = std::make_shared<scada::HybridPKIBridge>(
        rbac, std::make_shared<scada::ReplayProtection>(60), nullptr,
        std::make_shared<scada::PLCSimulator>("PLC_01"));
    // Isolate authorization and freshness from certificate/signature verification.
    // Real signature and mTLS paths are covered by test_network_integration.
    bridge->setEnforceCertificate(false);
    bridge->setEnforceDualSignatures(false);
    scada::IdentityProfile profile;
    profile.userId = "limited_user";
    profile.role = "operator";
    profile.allowedDevices = {"PLC_01"};
    bridge->registerIdentity(profile);
    auto envelope = [](std::uint64_t seq, const std::string& command = "OPEN_VALVE") {
        scada::SCADACommandEnvelope env;
        env.userId = "limited_user";
        env.role = "operator";
        env.command = command;
        env.timestamp = 1000;
        env.timestampUtc = "1000";
        env.sequence = seq;
        return env;
    };
    check(bridge->validateAndExecute(envelope(1), 1000).accepted,
          "registered operator can execute normal command");
    auto forged = envelope(2, "SHUTDOWN_PLANT");
    forged.role = "admin";
    check(!bridge->validateAndExecute(forged, 1000).accepted,
          "operator cannot claim admin role");
    auto unknown = envelope(3);
    unknown.userId = "unregistered_user";
    check(!bridge->validateAndExecute(unknown, 1000).accepted,
          "unregistered user gets no default operator permission");
    auto stale = envelope(4);
    stale.timestampUtc = "900";
    check(!bridge->validateAndExecute(stale, 1000).accepted,
          "unsigned numeric timestamp cannot refresh signed stale timestamp");
    auto params = envelope(5);
    params.parameters = "valve_id=99";
    check(!bridge->validateAndExecute(params, 1000).accepted,
          "legacy signatures cannot authorize unsigned parameters");
    auto duplicate = envelope(20);
    scada::HybridPKIBridge incomplete(nullptr, nullptr, nullptr, nullptr);
    incomplete.setEnforceCertificate(false);
    incomplete.setEnforceDualSignatures(false);
    check(!incomplete.validateAndExecute(duplicate, 1000).accepted,
          "missing required security components fail closed");
    std::atomic<int> accepted{0};
    std::vector<std::thread> workers;
    for (int i = 0; i < 8; ++i) {
        workers.emplace_back([&] {
            if (bridge->validateAndExecute(duplicate, 1000).accepted) ++accepted;
        });
    }
    for (auto& worker : workers) worker.join();
    check(accepted == 1, "concurrent replay executes exactly once");
    std::uint64_t epoch = 0;
    check(scada::parseSignedTimestamp("2000-01-01T00:00:00Z", epoch) && epoch == 946684800,
          "ISO UTC timestamp converted to actual epoch");
    for (const auto* invalid : {"-1", "1000junk", "2026-02-30T00:00:00Z",
                                "18446744073709551616", "2026-01-01T00:00:00X"}) {
        check(!scada::parseSignedTimestamp(invalid, epoch), "malformed signed timestamp rejected");
    }
    scada::ScadaReceiver receiver(bridge);
    const std::string json = "{\"command\":\"OPEN_VALVE\",\"userId\":\"limited_user\","
        "\"timestamp\":1000,\"timestamp_utc\":\"1000\",\"sequence\":6}";
    auto mismatch = receiver.processFrame(
        std::vector<unsigned char>(json.begin(), json.end()), 1000, "other_peer");
    check(!mismatch.accepted, "transport identity must match claimed command identity");
    scada::ReceiverTlsConfig tls;
    tls.enabled = true;
    tls.requireClientCert = true;
    scada::ScadaReceiver misconfigured(bridge, "127.0.0.1", 0, "limited_user", tls);
    const bool started = misconfigured.start();
    check(!started, "mTLS refuses to start without credentials and trust store");
    if (started) misconfigured.stop();
    return failures == 0 ? 0 : 1;
}
