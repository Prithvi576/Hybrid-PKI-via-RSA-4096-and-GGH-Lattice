#include <iostream>
#include <string>
#include <cassert>
#include <vector>
#include <memory>
#include <filesystem>

#include "scada/bridge/hybrid_pki_bridge.h"
#include "scada/command/command.h"
#include "scada/rbac/access_control.h"
#include "scada/replay/replay_protection.h"
#include "scada/monitoring/security_monitor.h"
#include "scada/device/plc_simulator.h"
#include "crypto/crypto_api.hpp"

#ifndef PROJECT_ROOT
#define PROJECT_ROOT "."
#endif

namespace fs = std::filesystem;

static int g_passed = 0;
static int g_failed = 0;

void report(const std::string& name, bool condition, const std::string& details = "") {
    if (condition) {
        std::cout << "  [PASS] " << name << '\n';
        g_passed++;
    } else {
        std::cout << "  [FAIL] " << name << '\n';
        if (!details.empty()) {
            std::cout << "         Reason: " << details << '\n';
        }
        g_failed++;
    }
}

int main() {
    std::cout << "====================================================================\n"
              << "       HYBRID PKI INTEGRATION BRIDGE & ATTACK TEST SUITE\n"
              << "====================================================================\n\n";

    const fs::path rootPath(PROJECT_ROOT);
    const std::string trustedCaPath = (rootPath / "pki_test_certs" / "test_ca.pem").string();
    const std::string unrevokedCertPath = (rootPath / "pki_test_certs" / "test_operator.pem").string();
    const std::string operatorKeyPath = (rootPath / "pki_test_certs" / "test_operator.key").string();
    const std::string revokedCertPath = (rootPath / "pki_test_certs" / "test_client.pem").string();
    const std::string expiredCertPath = (rootPath / "pki_test_certs" / "test_expired.pem").string();
    const std::string wrongCaCertPath = (rootPath / "pki_test_certs" / "test_wrong_ca.pem").string();
    const std::string noUsageCertPath = (rootPath / "pki_test_certs" / "test_no_usage.pem").string();
    const std::string revokedListPath = (rootPath / "pki_test_certs" / "revoked_serials.txt").string();

    auto rbac = std::make_shared<scada::AccessControl>();
    auto replay = std::make_shared<scada::ReplayProtection>(60);
    auto monitor = std::make_shared<scada::SecurityMonitor>();
    auto plc = std::make_shared<scada::PLCSimulator>("PLC_01");

    scada::HybridPKIBridge bridge(rbac, replay, monitor, plc, trustedCaPath, revokedListPath);

    // 1. Load legitimate operator RSA key and generate GGH key
    std::cout << "[Step 1] Initializing identity and cryptographic fixtures...\n";
    auto operatorRsaKey = hybrid_pki::loadRSAPrivateKey(operatorKeyPath);
    auto operatorGghKey = hybrid_pki::generateGGHKeyPair();

    scada::IdentityProfile opProfile;
    opProfile.userId = "Operator_A";
    opProfile.role = "operator";
    opProfile.certificatePath = unrevokedCertPath;
    opProfile.registeredGghKey = operatorGghKey;
    opProfile.allowedDevices = {"PLC_01", "PLC_STATION_ALPHA"};

    bool regOk = bridge.registerIdentity(opProfile);
    report("Register Operator_A identity with unrevoked certificate & GGH key", regOk);

    // Retrieve computed profile with fingerprints
    const auto* registered = bridge.findIdentity("Operator_A");
    if (!registered) return 1;

    std::uint64_t simulatedTime = 1727438200;

    // Helper to generate a valid signed envelope for Operator_A
    auto makeValidEnvelope = [&](uint64_t seq = 100, const std::string& cmd = "OPEN_VALVE") {
        scada::SCADACommandEnvelope env;
        env.userId = "Operator_A";
        env.role = "operator";
        env.command = cmd;
        env.timestamp = simulatedTime;
        env.timestampUtc = std::to_string(simulatedTime);
        env.sequence = seq;
        env.targetDevice = "PLC_01";
        env.certificatePath = unrevokedCertPath;

        std::string canonical = env.getCanonicalMessage();
        env.rsaSignature = hybrid_pki::signRSA(canonical, operatorRsaKey);
        env.gghSignature = hybrid_pki::signGGH(canonical, operatorGghKey);
        return env;
    };

    // -----------------------------------------------------------------------
    // Scenario 1: Legitimate command (End-to-End Success)
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 1: Legitimate command execution]\n";
    {
        auto env = makeValidEnvelope(101, "OPEN_VALVE");
        auto res = bridge.validateAndExecute(env, simulatedTime + 5, &operatorRsaKey, &operatorGghKey);
        report("Legitimate command accepted", res.accepted, res.failureReason);
        report("Certificate validated", res.certificateValid);
        report("Identity mapped & verified", res.identityVerified);
        report("Dual signatures validated", res.rsaSignatureValid && res.gghSignatureValid);
        report("Replay check passed", res.replayCheckPassed);
        report("RBAC authorized", res.rbacAuthorized);
        report("PLC simulator executed command", res.plcExecuted && plc->getState().valveOpen);
    }

    // -----------------------------------------------------------------------
    // Scenario 2: Command modified after signing
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 2: Tampered command payload]\n";
    {
        auto env = makeValidEnvelope(102, "OPEN_VALVE");
        env.command = "CLOSE_VALVE"; // Tampered payload
        auto res = bridge.validateAndExecute(env, simulatedTime + 5, &operatorRsaKey, &operatorGghKey);
        report("Tampered command rejected", !res.accepted);
        report("Failure identified at signature stage",
               res.failureStage == "RSA_VERIFICATION" || res.failureStage == "CANONICALIZATION");
    }

    // -----------------------------------------------------------------------
    // Scenario 3: Modified sequence number
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 3: Tampered sequence number]\n";
    {
        auto env = makeValidEnvelope(103, "OPEN_VALVE");
        env.sequence = 999; // Modified sequence number
        auto res = bridge.validateAndExecute(env, simulatedTime + 5, &operatorRsaKey, &operatorGghKey);
        report("Modified sequence rejected", !res.accepted);
        report("Detected as signature tampering", res.failureStage == "RSA_VERIFICATION");
    }

    // -----------------------------------------------------------------------
    // Scenario 4: Modified timestamp
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 4: Tampered timestamp]\n";
    {
        auto env = makeValidEnvelope(104, "OPEN_VALVE");
        env.timestampUtc = "2026-10-22T00:35:00Z"; // Modified timestamp
        auto res = bridge.validateAndExecute(env, simulatedTime + 5, &operatorRsaKey, &operatorGghKey);
        report("Modified timestamp rejected", !res.accepted);
        report("Detected as signature tampering", res.failureStage == "RSA_VERIFICATION");
    }

    // -----------------------------------------------------------------------
    // Scenario 5: Invalid RSA signature
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 5: Corrupted RSA signature]\n";
    {
        auto env = makeValidEnvelope(105, "OPEN_VALVE");
        if (!env.rsaSignature.empty()) env.rsaSignature[0] ^= 0xFF; // Corrupt signature byte
        auto res = bridge.validateAndExecute(env, simulatedTime + 5, &operatorRsaKey, &operatorGghKey);
        report("Corrupted RSA signature rejected", !res.accepted);
        report("RSA verification reported false", !res.rsaSignatureValid);
    }

    // -----------------------------------------------------------------------
    // Scenario 6: Invalid GGH signature
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 6: Corrupted GGH signature]\n";
    {
        auto env = makeValidEnvelope(106, "OPEN_VALVE");
        if (!env.gghSignature.lattice_point.empty()) {
            env.gghSignature.lattice_point[0] += 10000; // Perturb point beyond threshold
        }
        auto res = bridge.validateAndExecute(env, simulatedTime + 5, &operatorRsaKey, &operatorGghKey);
        report("Corrupted GGH signature rejected", !res.accepted);
        report("GGH verification reported false", !res.gghSignatureValid);
    }

    // -----------------------------------------------------------------------
    // Scenario 7: Missing RSA signature / key
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 7: Missing RSA verification key/signature]\n";
    {
        auto env = makeValidEnvelope(107, "OPEN_VALVE");
        env.rsaSignature.clear(); // Omit RSA signature
        auto res = bridge.validateAndExecute(env, simulatedTime + 5, &operatorRsaKey, &operatorGghKey);
        report("Missing RSA signature rejected", !res.accepted);
        report("Fails closed at RSA verification stage", res.failureStage == "RSA_VERIFICATION");
    }

    // -----------------------------------------------------------------------
    // Scenario 8: Missing GGH key
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 8: Missing GGH verification key]\n";
    {
        const std::string noGghCertPath = (rootPath / "pki_test_certs" / "test_operator_noggh.pem").string();
        const std::string noGghKeyPath = (rootPath / "pki_test_certs" / "test_operator_noggh.key").string();
        auto noGghRsaKey = hybrid_pki::loadRSAPrivateKey(noGghKeyPath);
        hybrid_pki::GGHKeyPair emptyGgh;

        scada::IdentityProfile unkeyedOp;
        unkeyedOp.userId = "Operator_NoGGH";
        unkeyedOp.role = "operator";
        unkeyedOp.certificatePath = noGghCertPath;
        unkeyedOp.registeredGghKey = emptyGgh;
        unkeyedOp.allowedDevices = {"PLC_01"};
        bridge.registerIdentity(unkeyedOp);

        auto env = makeValidEnvelope(108, "OPEN_VALVE");
        env.userId = "Operator_NoGGH";
        env.certificatePath = noGghCertPath;
        std::string can = env.getCanonicalMessage();
        env.rsaSignature = hybrid_pki::signRSA(can, noGghRsaKey);
        env.gghSignature = {}; // No GGH signature

        auto res = bridge.validateAndExecute(env, simulatedTime + 5, &noGghRsaKey, &emptyGgh);
        report("Missing GGH key rejected", !res.accepted);
        report("Fails closed at GGH verification stage", res.failureStage == "GGH_VERIFICATION");
    }

    // -----------------------------------------------------------------------
    // Scenario 9: Missing certificate
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 9: Missing certificate when required]\n";
    {
        scada::IdentityProfile noCertOp;
        noCertOp.userId = "Operator_NoCert";
        noCertOp.role = "operator";
        noCertOp.certificatePath = "";
        noCertOp.allowedDevices = {"PLC_01"};
        bridge.registerIdentity(noCertOp);

        auto env = makeValidEnvelope(109, "OPEN_VALVE");
        env.userId = "Operator_NoCert";
        env.certificatePath = "";

        auto res = bridge.validateAndExecute(env, simulatedTime + 5, &operatorRsaKey, &operatorGghKey);
        report("Missing certificate rejected", !res.accepted);
        report("Fails closed at CERTIFICATE_VALIDATION stage", res.failureStage == "CERTIFICATE_VALIDATION");
    }

    // -----------------------------------------------------------------------
    // Scenario 10: Untrusted CA certificate
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 10: Untrusted CA certificate]\n";
    {
        auto env = makeValidEnvelope(110, "OPEN_VALVE");
        env.certificatePath = wrongCaCertPath;
        auto res = bridge.validateAndExecute(env, simulatedTime + 5, &operatorRsaKey, &operatorGghKey);
        report("Untrusted CA certificate rejected", !res.accepted);
        report("Fails closed at CERTIFICATE_VALIDATION stage", res.failureStage == "CERTIFICATE_VALIDATION");
    }

    // -----------------------------------------------------------------------
    // Scenario 11: Expired certificate
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 11: Expired certificate]\n";
    {
        auto env = makeValidEnvelope(111, "OPEN_VALVE");
        env.certificatePath = expiredCertPath;
        auto res = bridge.validateAndExecute(env, simulatedTime + 5, &operatorRsaKey, &operatorGghKey);
        report("Expired certificate rejected", !res.accepted);
        report("Fails closed at CERTIFICATE_VALIDATION stage", res.failureStage == "CERTIFICATE_VALIDATION");
    }

    // -----------------------------------------------------------------------
    // Scenario 12: Revoked certificate
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 12: Revoked certificate]\n";
    {
        auto env = makeValidEnvelope(112, "OPEN_VALVE");
        env.certificatePath = revokedCertPath; // test_client.pem is listed in revoked_serials.txt
        auto res = bridge.validateAndExecute(env, simulatedTime + 5, &operatorRsaKey, &operatorGghKey);
        report("Revoked certificate rejected", !res.accepted);
        report("Fails closed at CERTIFICATE_VALIDATION stage", res.failureStage == "CERTIFICATE_VALIDATION");
    }

    // -----------------------------------------------------------------------
    // Scenario 13: Certificate without digital signature Key Usage
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 13: Certificate without digital-signature Key Usage]\n";
    {
        auto env = makeValidEnvelope(113, "OPEN_VALVE");
        env.certificatePath = noUsageCertPath;
        auto res = bridge.validateAndExecute(env, simulatedTime + 5, &operatorRsaKey, &operatorGghKey);
        report("Certificate without digital-signature Key Usage rejected", !res.accepted);
        report("Fails closed at CERTIFICATE_VALIDATION stage", res.failureStage == "CERTIFICATE_VALIDATION");
    }

    // -----------------------------------------------------------------------
    // Scenario 14: Certificate / user identity mismatch
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 14: Certificate identity mismatch]\n";
    {
        auto env = makeValidEnvelope(114, "OPEN_VALVE");
        env.userId = "Attacker_Bob"; // Claimed user does not match certificate subject
        std::string can = env.getCanonicalMessage();
        env.rsaSignature = hybrid_pki::signRSA(can, operatorRsaKey);
        env.gghSignature = hybrid_pki::signGGH(can, operatorGghKey);

        auto res = bridge.validateAndExecute(env, simulatedTime + 5, &operatorRsaKey, &operatorGghKey);
        report("Certificate identity mismatch rejected", !res.accepted);
        report("Fails at IDENTITY_MAPPING stage", res.failureStage == "IDENTITY_MAPPING");
    }

    // -----------------------------------------------------------------------
    // Scenario 15: GGH public-key substitution
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 15: GGH public-key substitution attack]\n";
    {
        auto env = makeValidEnvelope(115, "OPEN_VALVE");
        // Attacker generates rogue GGH key
        auto rogueGghKey = hybrid_pki::generateGGHKeyPair();
        std::string can = env.getCanonicalMessage();
        env.rsaSignature = hybrid_pki::signRSA(can, operatorRsaKey);
        env.gghSignature = hybrid_pki::signGGH(can, rogueGghKey); // Signed with rogue key

        // Pass rogue GGH key to verifier
        auto res = bridge.validateAndExecute(env, simulatedTime + 5, &operatorRsaKey, &rogueGghKey);
        report("GGH public-key substitution rejected", !res.accepted);
        report("Fails at GGH_KEY_BINDING stage", res.failureStage == "GGH_KEY_BINDING");
    }

    // -----------------------------------------------------------------------
    // Scenario 16: Replay attack (duplicate sequence number)
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 16: Replay attack (duplicate sequence)]\n";
    {
        auto env = makeValidEnvelope(101, "OPEN_VALVE"); // Sequence 101 was already accepted in Scenario 1
        auto res = bridge.validateAndExecute(env, simulatedTime + 10, &operatorRsaKey, &operatorGghKey);
        report("Replay of sequence 101 rejected", !res.accepted);
        report("Fails at REPLAY_PROTECTION stage", res.failureStage == "REPLAY_PROTECTION");
    }

    // -----------------------------------------------------------------------
    // Scenario 17: Expired / Stale command timestamp
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 17: Stale command timestamp]\n";
    {
        auto env = makeValidEnvelope(117, "OPEN_VALVE");
        env.timestamp = simulatedTime - 300; // 300 seconds old (> 60s window)
        env.timestampUtc = std::to_string(env.timestamp);
        std::string can = env.getCanonicalMessage();
        env.rsaSignature = hybrid_pki::signRSA(can, operatorRsaKey);
        env.gghSignature = hybrid_pki::signGGH(can, operatorGghKey);

        auto res = bridge.validateAndExecute(env, simulatedTime, &operatorRsaKey, &operatorGghKey);
        report("Stale command timestamp rejected", !res.accepted);
        report("Fails at REPLAY_PROTECTION stage", res.failureStage == "REPLAY_PROTECTION");
    }

    // -----------------------------------------------------------------------
    // Scenario 18: Unauthorized role (RBAC privilege violation)
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 18: RBAC privilege violation]\n";
    {
        auto env = makeValidEnvelope(118, "SHUTDOWN_PLANT"); // Operators cannot shutdown plant
        std::string can = env.getCanonicalMessage();
        env.rsaSignature = hybrid_pki::signRSA(can, operatorRsaKey);
        env.gghSignature = hybrid_pki::signGGH(can, operatorGghKey);

        auto res = bridge.validateAndExecute(env, simulatedTime + 5, &operatorRsaKey, &operatorGghKey);
        report("Unauthorized critical command rejected", !res.accepted);
        report("Fails at RBAC_AUTHORIZATION stage", res.failureStage == "RBAC_AUTHORIZATION");
    }

    // -----------------------------------------------------------------------
    // Scenario 19: Unauthorized target device
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 19: Unauthorized target device]\n";
    {
        auto env = makeValidEnvelope(119, "OPEN_VALVE");
        env.targetDevice = "PLC_RESTRICTED_NUCLEAR"; // Not in allowedDevices
        std::string can = env.getCanonicalMessage();
        env.rsaSignature = hybrid_pki::signRSA(can, operatorRsaKey);
        env.gghSignature = hybrid_pki::signGGH(can, operatorGghKey);

        auto res = bridge.validateAndExecute(env, simulatedTime + 5, &operatorRsaKey, &operatorGghKey);
        report("Unauthorized target device rejected", !res.accepted);
        report("Fails at DEVICE_AUTHORIZATION stage", res.failureStage == "DEVICE_AUTHORIZATION");
    }

    // -----------------------------------------------------------------------
    // Scenario 20: Missing revocation file fails closed
    // -----------------------------------------------------------------------
    std::cout << "\n[Scenario 20: Missing revocation data fails closed]\n";
    {
        scada::HybridPKIBridge bridgeMissingCrl(
            rbac, replay, monitor, plc, trustedCaPath, "non_existent_crl.txt"
        );
        bridgeMissingCrl.registerIdentity(opProfile);

        auto env = makeValidEnvelope(120, "OPEN_VALVE");
        auto res = bridgeMissingCrl.validateAndExecute(env, simulatedTime + 5, &operatorRsaKey, &operatorGghKey);
        report("Missing revocation list rejected", !res.accepted);
        report("Fails at CERTIFICATE_VALIDATION stage", res.failureStage == "CERTIFICATE_VALIDATION");
    }

    std::cout << "\n====================================================================\n"
              << "       BRIDGE TEST RESULTS: " << g_passed << " PASSED, " << g_failed << " FAILED\n"
              << "====================================================================\n\n";

    return g_failed == 0 ? 0 : 1;
}
