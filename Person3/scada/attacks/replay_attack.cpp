#include <iostream>
#include <string>
#include "../replay/replay_protection.h"
#include "../monitoring/logger.h"
#include "../device/plc_simulator.h"

using namespace std;

int main() {
    cout << "========================================================\n"
              << " SCADA ATTACK DEMONSTRATION: REPLAY ATTACK\n"
              << "========================================================\n\n";

    scada::Logger logger("scada_security.log", true);
    scada::ReplayProtection replayProtection(60); // 60s acceptable window
    scada::PLCSimulator plc("PLC_01");

    const string userId = "operator01";
    const string command = "OPEN_VALVE";
    const uint64_t timestamp = 1727438200;
    const uint64_t sequence = 105;
    const uint64_t currentTime1 = 1727438210; // 10 seconds later

    cout << "[Step 1] Initial legitimate transmission from " << userId << "...\n"
              << "   - Command:   " << command << "\n"
              << "   - Timestamp: " << timestamp << " (Age: 10s, max allowed: 60s)\n"
              << "   - Sequence:  " << sequence << "\n\n";

    logger.logEvent("Command received");
    logger.logEvent("Certificate valid");
    logger.logEvent("Identity: " + userId);
    logger.logEvent("RSA verification: PASS");
    logger.logEvent("GGH verification: PASS");
    logger.logEvent("RBAC: PASS");

    string failureReason;
    bool fresh1 = replayProtection.validateFreshness(userId, timestamp, sequence, currentTime1, failureReason);
    if (fresh1) {
        replayProtection.markProcessed(userId, sequence);
        logger.logEvent("Replay check: PASS");
        string plcLog;
        plc.executeCommand(command, "", plcLog);
        logger.logEvent("Command executed");
        cout << "   -> " << plcLog << "\n\n";
    } else {
        cerr << "ERROR: Initial command rejected unexpectedly: " << failureReason << "\n";
        return 1;
    }

    cout << "[Step 2] Attacker captures network packet and replays original identical command...\n";
    const uint64_t currentTime2 = 1727438220; // 20 seconds later

    logger.logEvent("Command received");
    logger.logEvent("Certificate valid");
    logger.logEvent("Identity: " + userId);
    logger.logEvent("RSA verification: PASS (Signatures are cryptographically valid!)");
    logger.logEvent("GGH verification: PASS (Signatures are cryptographically valid!)");
    logger.logEvent("RBAC: PASS");

    bool fresh2 = replayProtection.validateFreshness(userId, timestamp, sequence, currentTime2, failureReason);
    if (!fresh2) {
        logger.logEvent("Replay check: FAIL (" + failureReason + ")");
        logger.logAlert("SECURITY ALERT: Replay attack detected! Captured packet was resent");
        logger.logEvent("Command rejected");
        cout << "\nRESULT: Attack successfully DETECTED and BLOCKED by Replay Protection layer.\n";
        return 0;
    } else {
        logger.logEvent("Command executed");
        cerr << "\nERROR: Replayed command was executed on PLC!\n";
        return 1;
    }
}
