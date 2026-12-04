#include <iostream>
#include <string>
#include "../rbac/access_control.h"
#include "../monitoring/logger.h"
#include "../device/plc_simulator.h"

using namespace std;

int main() {
    cout << "========================================================\n"
              << " SCADA ATTACK DEMONSTRATION: UNAUTHORIZED ACCESS (RBAC)\n"
              << "========================================================\n\n";

    scada::Logger logger("scada_security.log", true);
    scada::AccessControl rbac;
    scada::PLCSimulator plc("PLC_01");

    // Scenario A: Operator attempts normal command
    cout << "[Scenario 1] Operator submits normal command: OPEN_VALVE\n";
    logger.logEvent("Command received");
    logger.logEvent("Certificate valid");
    logger.logEvent("Identity: Operator_A");
    auto res1 = rbac.checkAccess("operator", "OPEN_VALVE");
    logger.logEvent(string("RBAC: ") + (res1.allowed ? "PASS" : "FAIL"));
    if (res1.allowed) {
        string plcLog;
        plc.executeCommand("OPEN_VALVE", "", plcLog);
        logger.logEvent("Command executed");
        cout << "   -> " << plcLog << "\n\n";
    }

    // Scenario B: Operator attempts critical shutdown command
    cout << "[Scenario 2] Operator attempts unauthorized CRITICAL command: SHUTDOWN_PLANT\n";
    logger.logEvent("Command received");
    logger.logEvent("Certificate valid");
    logger.logEvent("Identity: Operator_A");
    auto res2 = rbac.checkAccess("operator", "SHUTDOWN_PLANT");
    logger.logEvent(string("RBAC: ") + (res2.allowed ? "PASS" : "FAIL (" + res2.reason + ")"));

    if (!res2.allowed) {
        logger.logAlert("SECURITY ALERT: RBAC privilege violation! Operator attempted unauthorized critical operation");
        logger.logEvent("Command rejected");
        cout << "\nRESULT: Attack successfully DETECTED and BLOCKED by RBAC authorization engine.\n\n";
    } else {
        cerr << "ERROR: Operator was permitted to execute SHUTDOWN_PLANT!\n";
        return 1;
    }

    // Scenario C: Engineer submits critical shutdown command
    cout << "[Scenario 3] Certified Engineer submits CRITICAL command: SHUTDOWN_PLANT\n";
    logger.logEvent("Command received");
    logger.logEvent("Certificate valid");
    logger.logEvent("Identity: Engineer_B");
    auto res3 = rbac.checkAccess("engineer", "SHUTDOWN_PLANT");
    logger.logEvent(string("RBAC: ") + (res3.allowed ? "PASS" : "FAIL"));
    if (res3.allowed) {
        string plcLog;
        plc.executeCommand("SHUTDOWN_PLANT", "", plcLog);
        logger.logEvent("Command executed");
        cout << "   -> " << plcLog << "\n";
    }

    return 0;
}
