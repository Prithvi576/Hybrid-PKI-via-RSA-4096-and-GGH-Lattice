#pragma once

#include <string>
#include <vector>
#include <memory>
#include <unordered_map>
#include <cstdint>
#include <mutex>

#include "../command/command.h"
#include "../rbac/access_control.h"
#include "../replay/replay_protection.h"
#include "../monitoring/security_monitor.h"
#include "../device/plc_simulator.h"
#include "person2_pki/CertificateValidator.h"
#include "person2_pki/CertificateIdentityMapper.h"
#include "crypto_api.hpp"

namespace scada {

struct IdentityProfile {
    std::string userId;
    std::string role;                      // e.g. "operator", "engineer", "admin"
    std::string certificatePath;           // Path to X.509 PEM certificate
    std::string certificateFingerprint;    // SHA-256 hex string (uppercase, no colons)
    std::string certificateSerial;         // Hex serial number
    std::string rsaPublicKeyFingerprint;   // Fingerprint of certified RSA key
    hybrid_pki::RSAKeyPair certifiedRsaKey; // RSA public key extracted from certificate
    hybrid_pki::GGHKeyPair registeredGghKey; // Registered GGH key (public key used for verification)
    std::string gghPublicKeyFingerprint;   // Fingerprint of registered GGH key
    std::vector<std::string> allowedDevices; // Authorized target devices, e.g. {"PLC_01", "PLC_STATION_ALPHA"}
};

struct BridgeValidationResult {
    bool accepted = false;
    bool certificateValid = false;
    bool identityVerified = false;
    bool rsaKeyBindingVerified = false;
    bool gghKeyBindingVerified = false;
    bool rsaSignatureValid = false;
    bool gghSignatureValid = false;
    bool replayCheckPassed = false;
    bool rbacAuthorized = false;
    bool plcExecuted = false;

    std::string failureStage;
    std::string failureReason;
    std::string executedCommand;
    std::string targetDevice;
    std::string userId;
    std::string role;
    std::uint64_t sequence = 0;
    std::uint64_t observedAt = 0;
    std::string executionMessage;
    bool hasState = false;
    PLCState state;
};

std::string formatCommandResponse(const BridgeValidationResult& result);

class HybridPKIBridge {
public:
    HybridPKIBridge(
        std::shared_ptr<AccessControl> rbac = nullptr,
        std::shared_ptr<ReplayProtection> replay = nullptr,
        std::shared_ptr<SecurityMonitor> monitor = nullptr,
        std::shared_ptr<PLCSimulator> plc = nullptr,
        const std::string& trustedCaPath = "pki_test_certs/test_ca.pem",
        const std::string& revokedListPath = "pki_test_certs/revoked_serials.txt"
    );

    // Register a trusted identity profile
    bool registerIdentity(const IdentityProfile& profile);

    // Look up registered identity
    const IdentityProfile* findIdentity(const std::string& userId) const;
    const IdentityProfile* findIdentityByCertFingerprint(const std::string& fingerprint) const;
    std::string transportIdentity(const std::string& certificateFingerprint) const;

    // Load configuration and identity bindings from JSON configuration
    bool loadConfig(const std::string& systemConfigJsonPath, std::string& error);

    // Execute complete 15-step validation pipeline
    BridgeValidationResult validateAndExecute(
        const SCADACommandEnvelope& envelope,
        std::uint64_t currentTime,
        const hybrid_pki::RSAKeyPair* overrideRsaKey = nullptr,
        const hybrid_pki::GGHKeyPair* overrideGghKey = nullptr
    );

    // Utility helpers for certificate inspection
    static bool extractRsaPublicKeyFromCert(
        const std::string& certPath,
        hybrid_pki::RSAKeyPair& outKey,
        std::string& error
    );

    static bool extractCertificateSerial(
        const std::string& certPath,
        std::string& serialHex,
        std::string& error
    );

    static bool extractCertificateFingerprint(
        const std::string& certPath,
        std::string& fingerprintHex,
        std::string& error
    );

    // Accessors
    std::shared_ptr<AccessControl> getAccessControl() const { return rbac_; }
    std::shared_ptr<ReplayProtection> getReplayProtection() const { return replayProtection_; }
    std::shared_ptr<SecurityMonitor> getMonitor() const { return monitor_; }
    std::shared_ptr<PLCSimulator> getPLC() const { return plc_; }
    CertificateValidator& getCertificateValidator() { return certValidator_; }
    CertificateIdentityMapper& getIdentityMapper() { return identityMapper_; }
    std::vector<std::string> getRegisteredUserIds() const;

    // Executes a real predefined test or attack scenario
    BridgeValidationResult executePredefinedTest(
        const std::string& scenario,
        const std::string& customCommand = "",
        const std::string& customRole = "",
        const std::string& customDevice = ""
    );

    void setTrustedCaPath(const std::string& caPath) { trustedCaPath_ = caPath; }
    const std::string& getTrustedCaPath() const { return trustedCaPath_; }
    void setRevokedListPath(const std::string& revPath) { revokedListPath_ = revPath; }
    const std::string& getRevokedListPath() const { return revokedListPath_; }

    void setEnforceCertificate(bool enforce) { enforceCertificate_ = enforce; }
    void setEnforceDualSignatures(bool enforce) { enforceDualSignatures_ = enforce; }
    void setEnforceRbac(bool enforce) { enforceRbac_ = enforce; }
    void setEnforceReplay(bool enforce) { enforceReplay_ = enforce; }
    void setExecuteOnPlc(bool execute) { executeOnPlc_ = execute; }

private:
    // Keep freshness check, nonce recording and execution in one critical section.
    mutable std::recursive_mutex validationMutex_;
    std::shared_ptr<AccessControl> rbac_;
    std::shared_ptr<ReplayProtection> replayProtection_;
    std::shared_ptr<SecurityMonitor> monitor_;
    std::shared_ptr<PLCSimulator> plc_;
    CertificateValidator certValidator_;
    CertificateIdentityMapper identityMapper_;

    std::unordered_map<std::string, IdentityProfile> registry_;
    std::unordered_map<std::string, std::string> certFingerprintToUserId_;

    std::string trustedCaPath_;
    std::string revokedListPath_;

    bool enforceCertificate_ = true;
    bool enforceDualSignatures_ = true;
    bool enforceRbac_ = true;
    bool enforceReplay_ = true;
    bool executeOnPlc_ = true;
    std::uint64_t maxTimeWindowSeconds_ = 60;
    std::uint64_t futureToleranceSeconds_ = 0;
};

} // namespace scada
