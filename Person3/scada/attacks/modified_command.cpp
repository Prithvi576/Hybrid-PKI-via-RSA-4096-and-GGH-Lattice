#include <iostream>
#include <string>
#include <vector>
#include "crypto_api.hpp"
#include "../monitoring/logger.h"
#include "../command/command.h"

using namespace std;

int main() {
    cout << "========================================================\n"
              << " SCADA ATTACK DEMONSTRATION: MODIFIED COMMAND ATTACK\n"
              << "========================================================\n\n";

    scada::Logger logger("scada_security.log", true);

    cout << "[Step 1] Generating RSA-4096 and GGH Lattice Keys for Operator...\n";
    auto rsaKey = hybrid_pki::generateRSAKeyPair();
    auto gghKey = hybrid_pki::generateGGHKeyPair();

    cout << "[Step 2] Legitimate Operator creates and signs command: OPEN_VALVE\n";
    hybrid_pki::CommandEnvelope legitimateEnvelope{
        "OPEN_VALVE",
        "2026-10-22T00:30:00Z",
        105
    };

    auto signResult = hybrid_pki::hybridSign(legitimateEnvelope, rsaKey, gghKey);
    cout << "   - Command:   " << legitimateEnvelope.command << "\n";
    cout << "   - Timestamp: " << legitimateEnvelope.timestamp_utc << "\n";
    cout << "   - Sequence:  " << legitimateEnvelope.sequence << "\n";
    cout << "   - RSA signature generated (" << signResult.signed_command.rsa_signature.size() << " bytes)\n";
    cout << "   - GGH signature generated (" << signResult.signed_command.ggh_signature.lattice_point.size() << " dims)\n\n";

    cout << "[Step 3] Verifying legitimate command...\n";
    auto validCheck = hybrid_pki::hybridVerify(signResult.signed_command, rsaKey, gghKey);
    cout << "   - Initial verification: " << (validCheck.overall_valid ? "VALID (PASS)" : "INVALID (FAIL)") << "\n\n";

    cout << "[Step 4] Attacker intercepts transmission and tampers payload: OPEN_VALVE -> CLOSE_VALVE\n";
    hybrid_pki::HybridSignedCommand tamperedCommand = signResult.signed_command;
    tamperedCommand.envelope.command = "CLOSE_VALVE";

    cout << "[Step 5] SCADA Security boundary inspects the received command...\n";
    logger.logEvent("Command received");

    auto tamperedCheck = hybrid_pki::hybridVerify(tamperedCommand, rsaKey, gghKey);
    logger.logEvent(string("RSA verification: ") + (tamperedCheck.rsa_valid ? "PASS" : "FAIL"));
    logger.logEvent(string("GGH verification: ") + (tamperedCheck.ggh_valid ? "PASS" : "FAIL"));

    if (!tamperedCheck.overall_valid) {
        logger.logAlert("SECURITY ALERT: Cryptographic signature mismatch! Payload tampering detected");
        logger.logEvent("Command rejected");
        cout << "\nRESULT: Attack successfully DETECTED and BLOCKED by hybrid cryptography.\n";
        return 0;
    } else {
        logger.logEvent("Command executed");
        cerr << "\nERROR: Tampered command was erroneously accepted!\n";
        return 1;
    }
}
