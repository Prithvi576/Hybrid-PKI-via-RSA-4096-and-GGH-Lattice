#include "command_validator.h"

using namespace std;

namespace scada {

CommandValidator::CommandValidator(
    shared_ptr<AccessControl> rbac,
    shared_ptr<ReplayProtection> replayProtection,
    shared_ptr<SecurityMonitor> monitor,
    shared_ptr<PLCSimulator> plc
)
    : rbac_(rbac),
      replayProtection_(replayProtection),
      monitor_(monitor),
      plc_(plc) {
}

CommandValidator::CommandValidator(
    AccessControl& rbac,
    ReplayProtection& replayProtection,
    SecurityMonitor* monitor,
    PLCSimulator* plc
)
    : rbac_(shared_ptr<AccessControl>(&rbac, [](AccessControl*){})),
      replayProtection_(shared_ptr<ReplayProtection>(&replayProtection, [](ReplayProtection*){})),
      monitor_(monitor ? shared_ptr<SecurityMonitor>(monitor, [](SecurityMonitor*){}) : nullptr),
      plc_(plc ? shared_ptr<PLCSimulator>(plc, [](PLCSimulator*){}) : nullptr) {
}

bool CommandValidator::validateEnvelope(
    const SCADACommandEnvelope& envelope,
    uint64_t currentTime,
    const hybrid_pki::RSAKeyPair* rsaKey,
    const hybrid_pki::GGHKeyPair* gghKey,
    string* outFailureReason
) {
    if (monitor_) {
        monitor_->recordCommandReceived(envelope.command, envelope.userId);
    }

    // ============================================================
    // Step 1: Certificate Check
    // ============================================================
    if (options_.verifyCertificate || !envelope.certificatePath.empty()) {
        if (envelope.certificatePath.empty()) {
            string reason = "Certificate validation FAIL: Missing certificate path";
            if (monitor_) {
                monitor_->recordCertificateCheck(false, "MISSING_CERTIFICATE");
                monitor_->recordSecurityAlert("Missing Certificate", reason);
                monitor_->recordCommandRejected(reason);
            }
            if (outFailureReason) *outFailureReason = reason;
            return false;
        }

        string certError;
        bool certValid = false;
        if (options_.verifyRevocation) {
            certValid = certValidator_.validateX509CertificateWithRevocation(
                envelope.certificatePath,
                options_.trustedCaPath,
                options_.revokedListPath,
                certError
            );
        } else {
            certValid = certValidator_.validateX509Certificate(
                envelope.certificatePath,
                options_.trustedCaPath,
                certError
            );
        }

        if (!certValid) {
            string reason = "Certificate validation FAIL: " + certError;
            if (monitor_) {
                monitor_->recordCertificateCheck(false, certError);
                monitor_->recordSecurityAlert("Invalid Certificate", reason);
                monitor_->recordCommandRejected(reason);
            }
            if (outFailureReason) *outFailureReason = reason;
            return false;
        }

        if (monitor_) {
            monitor_->recordCertificateCheck(true);
        }
    }

    // ============================================================
    // Step 2: Identity Check
    // ============================================================
    if (envelope.userId.empty()) {
        string reason = "Identity check FAIL: User ID is empty";
        if (monitor_) {
            monitor_->recordIdentityCheck(false, "EMPTY");
            monitor_->recordSecurityAlert("Missing Identity", reason);
            monitor_->recordCommandRejected(reason);
        }
        if (outFailureReason) *outFailureReason = reason;
        return false;
    }

    if (monitor_) {
        monitor_->recordIdentityCheck(true, envelope.userId);
    }

    // ============================================================
    // Step 3: RBAC Check
    // ============================================================
    if (options_.verifyRbac && rbac_) {
        AccessResult rbacResult = rbac_->checkAccess(envelope.role, envelope.command);
        if (!rbacResult.allowed) {
            string reason = "RBAC validation FAIL: " + rbacResult.reason;
            if (monitor_) {
                monitor_->recordRbacCheck(false, envelope.role + " -> " + envelope.command);
                monitor_->recordSecurityAlert("Unauthorized Access Attempt", reason);
                monitor_->recordCommandRejected(reason);
            }
            if (outFailureReason) *outFailureReason = reason;
            return false;
        }

        if (monitor_) {
            monitor_->recordRbacCheck(true);
        }
    }

    // ============================================================
    // Step 4: RSA Signature Check
    // ============================================================
    // ============================================================
// Step 4: RSA Signature Check
// ============================================================
if (options_.verifyRsa || !envelope.rsaSignature.empty()) {

    // Reject if RSA verification is required but the key is missing
    if (rsaKey == nullptr) {
        string reason =
            "RSA verification FAIL: Required public key is missing";

        if (monitor_) {
            monitor_->recordRsaVerification(false);
            monitor_->recordSecurityAlert(
                "RSA Verification Unavailable", reason);
            monitor_->recordCommandRejected(reason);
        }

        if (outFailureReason) {
            *outFailureReason = reason;
        }
        return false;
    }

    string canonicalMsg = envelope.getCanonicalMessage();

    bool rsaValid = hybrid_pki::verifyRSA(
        canonicalMsg, envelope.rsaSignature, *rsaKey);

    if (!rsaValid) {
        string reason =
            "RSA signature verification FAIL: Command payload or signature corrupted";

        if (monitor_) {
            monitor_->recordRsaVerification(false);
            monitor_->recordSecurityAlert(
                "RSA Signature Mismatch", reason);
            monitor_->recordCommandRejected(reason);
        }

        if (outFailureReason) {
            *outFailureReason = reason;
        }
        return false;
    }

    if (monitor_) {
        monitor_->recordRsaVerification(true);
    }
}

    // ============================================================
    // Step 5: GGH Signature Check
    // ============================================================
    // ============================================================
// Step 5: GGH Signature Check
// ============================================================
if (options_.verifyGgh ||
    !envelope.gghSignature.lattice_point.empty()) {

    // Reject if GGH verification is required but the key is missing
    if (gghKey == nullptr) {
        string reason =
            "GGH verification FAIL: Required public key is missing";

        if (monitor_) {
            monitor_->recordGghVerification(false);
            monitor_->recordSecurityAlert(
                "GGH Verification Unavailable", reason);
            monitor_->recordCommandRejected(reason);
        }

        if (outFailureReason) {
            *outFailureReason = reason;
        }
        return false;
    }

    string canonicalMsg = envelope.getCanonicalMessage();

    bool gghValid = hybrid_pki::verifyGGH(
        canonicalMsg, envelope.gghSignature, *gghKey);

    if (!gghValid) {
        string reason =
            "GGH lattice signature verification FAIL: Lattice point outside valid perturbation bound";

        if (monitor_) {
            monitor_->recordGghVerification(false);
            monitor_->recordSecurityAlert(
                "GGH Signature Mismatch", reason);
            monitor_->recordCommandRejected(reason);
        }

        if (outFailureReason) {
            *outFailureReason = reason;
        }
        return false;
    }

    if (monitor_) {
        monitor_->recordGghVerification(true);
    }
}

    // ============================================================
    // Step 6: Replay Protection Check
    // ============================================================
    if (options_.verifyReplay && replayProtection_) {
        string replayError;
        bool freshnessValid = replayProtection_->validateFreshness(
            envelope.userId,
            envelope.timestamp,
            envelope.sequence,
            currentTime,
            replayError
        );

        if (!freshnessValid) {
            string reason = "Replay check FAIL: " + replayError;
            if (monitor_) {
                monitor_->recordReplayCheck(false, replayError);
                monitor_->recordSecurityAlert("Replay or Expired Command Detected", reason);
                monitor_->recordCommandRejected(reason);
            }
            if (outFailureReason) *outFailureReason = reason;
            return false;
        }

        // Mark as processed
        replayProtection_->markProcessed(envelope.userId, envelope.sequence);

        if (monitor_) {
            monitor_->recordReplayCheck(true);
        }
    }

    // ============================================================
    // Step 7: SCADA Device (PLC / RTU) Execution
    // ============================================================
    if (options_.executeOnPlc && plc_) {
        string plcLog;
        bool plcSuccess = plc_->executeCommand(envelope.command, envelope.parameters, plcLog);
        if (!plcSuccess) {
            string reason = "PLC execution failed: " + plcLog;
            if (monitor_) {
                monitor_->recordCommandRejected(reason);
            }
            if (outFailureReason) *outFailureReason = reason;
            return false;
        }
    }

    if (monitor_) {
        monitor_->recordCommandExecuted(envelope.command);
    }

    return true;
}

} // namespace scada
