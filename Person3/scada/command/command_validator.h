#pragma once

#include "command.h"
#include "../rbac/access_control.h"
#include "../replay/replay_protection.h"
#include "../monitoring/security_monitor.h"
#include "../device/plc_simulator.h"
#include "person2_pki/CertificateValidator.h"
#include "crypto_api.hpp"

#include <string>
#include <memory>

namespace scada {

struct ValidationOptions {
    bool verifyCertificate = false;
    bool verifyRevocation = false;
    bool verifyRsa = false;
    bool verifyGgh = false;
    bool verifyRbac = true;
    bool verifyReplay = true;
    bool executeOnPlc = true;

    std::string trustedCaPath = "pki_test_certs/test_ca.pem";
    std::string revokedListPath = "pki_test_certs/revoked_serials.txt";
};

class CommandValidator {
public:
    CommandValidator(
        std::shared_ptr<AccessControl> rbac,
        std::shared_ptr<ReplayProtection> replayProtection,
        std::shared_ptr<SecurityMonitor> monitor = nullptr,
        std::shared_ptr<PLCSimulator> plc = nullptr
    );

    // Convenience constructor using raw references for backwards compatibility
    CommandValidator(
        AccessControl& rbac,
        ReplayProtection& replayProtection,
        SecurityMonitor* monitor = nullptr,
        PLCSimulator* plc = nullptr
    );

    // Full pipeline validation
    bool validateEnvelope(
        const SCADACommandEnvelope& envelope,
        std::uint64_t currentTime,
        const hybrid_pki::RSAKeyPair* rsaKey = nullptr,
        const hybrid_pki::GGHKeyPair* gghKey = nullptr,
        std::string* outFailureReason = nullptr
    );

    // Configure validation options
    void setOptions(const ValidationOptions& options) { options_ = options; }
    ValidationOptions& getOptions() { return options_; }
    const ValidationOptions& getOptions() const { return options_; }

    // Component accessors
    std::shared_ptr<AccessControl> getAccessControl() const { return rbac_; }
    std::shared_ptr<ReplayProtection> getReplayProtection() const { return replayProtection_; }
    std::shared_ptr<SecurityMonitor> getMonitor() const { return monitor_; }
    std::shared_ptr<PLCSimulator> getPLC() const { return plc_; }
    CertificateValidator& getCertificateValidator() { return certValidator_; }

private:
    std::shared_ptr<AccessControl> rbac_;
    std::shared_ptr<ReplayProtection> replayProtection_;
    std::shared_ptr<SecurityMonitor> monitor_;
    std::shared_ptr<PLCSimulator> plc_;
    CertificateValidator certValidator_;
    ValidationOptions options_;
};

} // namespace scada
