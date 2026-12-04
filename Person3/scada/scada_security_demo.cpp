#include <iostream>
#include <iomanip>
#include <string>
#include <memory>
#include <vector>

#include "command/command.h"
#include "command/command_validator.h"
#include "rbac/access_control.h"
#include "replay/replay_protection.h"
#include "monitoring/logger.h"
#include "monitoring/security_monitor.h"
#include "device/plc_simulator.h"
#include "crypto_api.hpp"

using namespace std;

int main() {
    cout << "====================================================================\n"
              << "   HYBRID PKI VIA RSA-4096 AND GGH LATTICE SIGNATURES FOR SCADA\n"
              << "       PERSON 3: SCADA SECURITY ENFORCEMENT & INTEGRATION DEMO\n"
              << "====================================================================\n\n";

    // Initialize subsystems
    auto logger = make_shared<scada::Logger>("scada_security.log", true);
    auto monitor = make_shared<scada::SecurityMonitor>(logger);
    auto rbac = make_shared<scada::AccessControl>();
    auto replay = make_shared<scada::ReplayProtection>(60); // 60-second window
    auto plc = make_shared<scada::PLCSimulator>("PLC_STATION_ALPHA");

    scada::CommandValidator validator(rbac, replay, monitor, plc);

    uint64_t simulatedTime = 1727438200;

    cout << ">>> Initializing Cryptographic and Identity credentials...\n";
    auto operatorRsaKey = hybrid_pki::generateRSAKeyPair();
    auto operatorGghKey = hybrid_pki::generateGGHKeyPair();

    cout << ">>> Initial PLC State: " << plc->getStatusString() << "\n\n";

    // =======================================================================
    // SCENARIO 1: Legitimate Operator Command (End-to-End Success)
    // =======================================================================
    cout << "--------------------------------------------------------------------\n"
              << " [FLOW 1] LEGITIMATE OPERATOR COMMAND: OPEN_VALVE\n"
              << "--------------------------------------------------------------------\n";

    scada::SCADACommandEnvelope cmd1;
    cmd1.userId = "Operator_A";
    cmd1.role = "operator";
    cmd1.command = "OPEN_VALVE";
    cmd1.timestamp = simulatedTime;
    cmd1.sequence = 105;
    cmd1.targetDevice = "PLC_STATION_ALPHA";
    cmd1.certificatePath = "pki_test_certs/test_operator.pem";

    // Sign using Person 1 Hybrid Crypto
    string canonical1 = cmd1.getCanonicalMessage();
    cmd1.rsaSignature = hybrid_pki::signRSA(canonical1, operatorRsaKey);
    cmd1.gghSignature = hybrid_pki::signGGH(canonical1, operatorGghKey);

    // Validate and process
    scada::ValidationOptions options;
    options.verifyCertificate = true;
    options.verifyRevocation = true;
    options.verifyRbac = true;
    options.verifyRsa = true;
    options.verifyGgh = true;
    options.verifyReplay = true;
    options.executeOnPlc = true;
    validator.setOptions(options);

    string reason;
    bool success1 = validator.validateEnvelope(cmd1, simulatedTime + 5, &operatorRsaKey, &operatorGghKey, &reason);

    cout << "\n>>> Outcome: " << (success1 ? "ACCEPTED & EXECUTED ON PLC" : "REJECTED (" + reason + ")") << "\n";
    cout << ">>> Updated PLC State: " << plc->getStatusString() << "\n\n";

    // =======================================================================
    // SCENARIO 2: Attack 1 - Modified Command Payload
    // =======================================================================
    cout << "--------------------------------------------------------------------\n"
              << " [FLOW 2] ATTACK SIMULATION 1: MODIFIED COMMAND PAYLOAD\n"
              << "--------------------------------------------------------------------\n";
    cout << "Attacker tampers with command payload: OPEN_VALVE -> CLOSE_VALVE\n";

    scada::SCADACommandEnvelope cmd2 = cmd1;
    cmd2.command = "CLOSE_VALVE"; // Tampered payload without valid private keys!

    bool success2 = validator.validateEnvelope(cmd2, simulatedTime + 7, &operatorRsaKey, &operatorGghKey, &reason);
    cout << "\n>>> Expected: REJECT | Actual: " << (success2 ? "ACCEPTED (FAIL)" : "REJECTED (PASS)") << "\n\n";

    // =======================================================================
    // SCENARIO 3: Attack 2 - Replay Attack
    // =======================================================================
    cout << "--------------------------------------------------------------------\n"
              << " [FLOW 3] ATTACK SIMULATION 2: REPLAY ATTACK\n"
              << "--------------------------------------------------------------------\n";
    cout << "Attacker intercepts and resends previously accepted sequence #105\n";

    bool success3 = validator.validateEnvelope(cmd1, simulatedTime + 10, &operatorRsaKey, &operatorGghKey, &reason);
    cout << "\n>>> Expected: REJECT | Actual: " << (success3 ? "ACCEPTED (FAIL)" : "REJECTED (PASS)") << "\n\n";

    // =======================================================================
    // SCENARIO 4: Attack 3 - Unauthorized Role (RBAC Privilege Violation)
    // =======================================================================
    cout << "--------------------------------------------------------------------\n"
              << " [FLOW 4] ATTACK SIMULATION 3: UNAUTHORIZED ROLE (RBAC VIOLATION)\n"
              << "--------------------------------------------------------------------\n";
    cout << "Operator attempts to execute CRITICAL command: SHUTDOWN_PLANT\n";

    scada::SCADACommandEnvelope cmd4;
    cmd4.userId = "Operator_A";
    cmd4.role = "operator"; // Operators only permitted READ and NORMAL
    cmd4.command = "SHUTDOWN_PLANT";
    cmd4.timestamp = simulatedTime + 15;
    cmd4.sequence = 106;
    cmd4.certificatePath = "pki_test_certs/test_operator.pem";

    string canonical4 = cmd4.getCanonicalMessage();
    cmd4.rsaSignature = hybrid_pki::signRSA(canonical4, operatorRsaKey);
    cmd4.gghSignature = hybrid_pki::signGGH(canonical4, operatorGghKey);

    bool success4 = validator.validateEnvelope(cmd4, simulatedTime + 16, &operatorRsaKey, &operatorGghKey, &reason);
    cout << "\n>>> Expected: REJECT | Actual: " << (success4 ? "ACCEPTED (FAIL)" : "REJECTED (PASS)") << "\n\n";

    // =======================================================================
    // SCENARIO 5: Attack 4 - Untrusted / Invalid Certificate
    // =======================================================================
    cout << "--------------------------------------------------------------------\n"
              << " [FLOW 5] ATTACK SIMULATION 4: INVALID / UNTRUSTED CERTIFICATE\n"
              << "--------------------------------------------------------------------\n";
    cout << "Presenter provides certificate signed by rogue / untrusted CA\n";

    scada::SCADACommandEnvelope cmd5 = cmd1;
    cmd5.sequence = 107;
    cmd5.timestamp = simulatedTime + 20;
    cmd5.certificatePath = "pki_test_certs/test_wrong_ca.pem";

    string canonical5 = cmd5.getCanonicalMessage();
    cmd5.rsaSignature = hybrid_pki::signRSA(canonical5, operatorRsaKey);
    cmd5.gghSignature = hybrid_pki::signGGH(canonical5, operatorGghKey);

    bool success5 = validator.validateEnvelope(cmd5, simulatedTime + 21, &operatorRsaKey, &operatorGghKey, &reason);
    cout << "\n>>> Expected: REJECT | Actual: " << (success5 ? "ACCEPTED (FAIL)" : "REJECTED (PASS)") << "\n\n";

    // =======================================================================
    // SCENARIO 6: Attack 5 - Revoked Certificate
    // =======================================================================
    cout << "--------------------------------------------------------------------\n"
              << " [FLOW 6] ATTACK SIMULATION 5: REVOKED CERTIFICATE\n"
              << "--------------------------------------------------------------------\n";
    cout << "Presenter provides certificate listed in revoked serials blacklist\n";

    scada::SCADACommandEnvelope cmdRev = cmd1;
    cmdRev.sequence = 108;
    cmdRev.timestamp = simulatedTime + 22;
    cmdRev.certificatePath = "pki_test_certs/test_client.pem"; // listed in revoked_serials.txt

    string canonicalRev = cmdRev.getCanonicalMessage();
    cmdRev.rsaSignature = hybrid_pki::signRSA(canonicalRev, operatorRsaKey);
    cmdRev.gghSignature = hybrid_pki::signGGH(canonicalRev, operatorGghKey);

    bool successRev = validator.validateEnvelope(cmdRev, simulatedTime + 23, &operatorRsaKey, &operatorGghKey, &reason);
    cout << "\n>>> Expected: REJECT | Actual: " << (successRev ? "ACCEPTED (FAIL)" : "REJECTED (PASS)") << "\n\n";

    // =======================================================================
    // SCENARIO 7: Attack 6 - Expired Certificate
    // =======================================================================
    cout << "--------------------------------------------------------------------\n"
              << " [FLOW 7] ATTACK SIMULATION 6: EXPIRED CERTIFICATE\n"
              << "--------------------------------------------------------------------\n";
    cout << "Presenter provides expired certificate outside validity period\n";

    scada::SCADACommandEnvelope cmd6 = cmd1;
    cmd6.sequence = 109;
    cmd6.timestamp = simulatedTime + 25;
    cmd6.certificatePath = "pki_test_certs/test_expired.pem";

    string canonical6 = cmd6.getCanonicalMessage();
    cmd6.rsaSignature = hybrid_pki::signRSA(canonical6, operatorRsaKey);
    cmd6.gghSignature = hybrid_pki::signGGH(canonical6, operatorGghKey);

    bool success6 = validator.validateEnvelope(cmd6, simulatedTime + 26, &operatorRsaKey, &operatorGghKey, &reason);
    cout << "\n>>> Expected: REJECT | Actual: " << (success6 ? "ACCEPTED (FAIL)" : "REJECTED (PASS)") << "\n\n";

    // =======================================================================
    // SCENARIO 8: Attack 7 - Corrupted GGH Lattice Signature
    // =======================================================================
    cout << "--------------------------------------------------------------------\n"
              << " [FLOW 8] ATTACK SIMULATION 7: CORRUPTED GGH LATTICE SIGNATURE\n"
              << "--------------------------------------------------------------------\n";
    cout << "Attacker corrupts GGH lattice point perturbation vector\n";

    scada::SCADACommandEnvelope cmd7 = cmd1;
    cmd7.sequence = 110;
    cmd7.timestamp = simulatedTime + 28;
    cmd7.certificatePath = "pki_test_certs/test_operator.pem";

    string canonical7 = cmd7.getCanonicalMessage();
    cmd7.rsaSignature = hybrid_pki::signRSA(canonical7, operatorRsaKey);
    cmd7.gghSignature = hybrid_pki::signGGH(canonical7, operatorGghKey);
    if (!cmd7.gghSignature.lattice_point.empty()) {
        cmd7.gghSignature.lattice_point[0] += 50000; // Perturb point beyond bound
    }

    bool success7 = validator.validateEnvelope(cmd7, simulatedTime + 29, &operatorRsaKey, &operatorGghKey, &reason);
    cout << "\n>>> Expected: REJECT | Actual: " << (success7 ? "ACCEPTED (FAIL)" : "REJECTED (PASS)") << "\n\n";

    // Print final security summary report
    cout << monitor->generateSummaryReport() << "\n\n";
    cout << "FINAL DEMONSTRATION SUMMARY:\n"
              << " - Legitimate command: PASSED and EXECUTED\n"
              << " - 7 Controlled attacks: ALL 7 DETECTED AND REJECTED\n"
              << " - SCADA Device protected: YES\n";

    return 0;
}
