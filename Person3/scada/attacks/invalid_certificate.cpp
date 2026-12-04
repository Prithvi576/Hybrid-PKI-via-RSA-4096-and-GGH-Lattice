#include <iostream>
#include <string>
#include "person2_pki/CertificateValidator.h"
#include "../monitoring/logger.h"

using namespace std;

int main() {
    cout << "========================================================\n"
              << " SCADA ATTACK DEMONSTRATION: INVALID / EXPIRED CERTIFICATE\n"
              << "========================================================\n\n";

    scada::Logger logger("scada_security.log", true);
    CertificateValidator validator;

    // Test 1: Certificate from Untrusted CA
    cout << "[Test 1] Attacker presents certificate signed by Untrusted / Rogue CA...\n";
    logger.logEvent("Command received");

    string error1;
    bool valid1 = validator.validateX509Certificate(
        "pki_test_certs/test_client.pem",
        "pki_test_certs/test_wrong_ca.pem",
        error1
    );

    if (!valid1) {
        logger.logEvent("Certificate verification: FAIL (" + error1 + ")");
        logger.logAlert("SECURITY ALERT: Untrusted certificate presented! Issuer not chained to Root CA");
        logger.logEvent("Command rejected");
        cout << "   -> Untrusted certificate successfully DETECTED and REJECTED.\n\n";
    } else {
        cerr << "ERROR: Untrusted certificate was accepted!\n";
        return 1;
    }

    // Test 2: Expired Certificate
    cout << "[Test 2] Attacker presents expired certificate past validity window...\n";
    logger.logEvent("Command received");

    string error2;
    bool valid2 = validator.validateX509Certificate(
        "pki_test_certs/test_expired.pem",
        "pki_test_certs/test_ca.pem",
        error2
    );

    if (!valid2) {
        logger.logEvent("Certificate verification: FAIL (" + error2 + ")");
        logger.logAlert("SECURITY ALERT: Expired certificate presented!");
        logger.logEvent("Command rejected");
        cout << "   -> Expired certificate successfully DETECTED and REJECTED.\n\n";
    } else {
        cerr << "ERROR: Expired certificate was accepted!\n";
        return 1;
    }

    cout << "RESULT: Both invalid and expired certificates successfully DETECTED and BLOCKED.\n";
    return 0;
}
