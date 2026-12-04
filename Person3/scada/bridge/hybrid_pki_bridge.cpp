#include "hybrid_pki_bridge.h"
#include "../../../common/json_text.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/bn.h>

#include <algorithm>
#include <fstream>
#include <sstream>
#include <iostream>

using namespace std;

namespace scada {

string formatCommandResponse(const BridgeValidationResult& result) {
    const auto q = json_text::quote;
    const bool status = classifyCommand(result.executedCommand) == CommandCategory::READ;
    const string outcome = !result.accepted ? "rejected" :
        (status ? "status" : (result.plcExecuted ? "executed" : "validated"));
    ostringstream out;
    out << "{\"version\":1,\"sequence\":" << result.sequence
        << ",\"command\":" << q(result.executedCommand)
        << ",\"device_id\":" << q(result.targetDevice)
        << ",\"timestamp\":" << result.observedAt
        << ",\"outcome\":" << q(outcome)
        << ",\"accepted\":" << (result.accepted ? "true" : "false")
        << ",\"message\":" << q(result.accepted ? result.executionMessage : result.failureReason)
        << ",\"failure_stage\":" << q(result.failureStage)
        << ",\"data_source\":\"simulator\",\"state\":";
    if (result.accepted && result.hasState) {
        const auto& state = result.state;
        out << "{\"valve_open\":" << (state.valveOpen ? "true" : "false")
            << ",\"pump_running\":" << (state.pumpRunning ? "true" : "false")
            << ",\"plant_online\":" << (!state.systemShutdown ? "true" : "false")
            << ",\"alarm_active\":" << (state.alarmActive ? "true" : "false")
            << ",\"pressure_psi\":" << state.pressurePsi
            << ",\"tank_level\":" << state.tankLevel
            << ",\"commands_executed\":" << state.commandsExecuted << "}";
    } else out << "null";
    out << "}";
    return out.str();
}

namespace {

using BioPtr = unique_ptr<BIO, decltype(&BIO_free)>;
using X509Ptr = unique_ptr<X509, decltype(&X509_free)>;
using BnPtr = unique_ptr<BIGNUM, decltype(&BN_free)>;

string opensslErrorString() {
    char buf[256] = {};
    unsigned long err = ERR_get_error();
    if (err == 0) return "no OpenSSL error";
    ERR_error_string_n(err, buf, sizeof(buf));
    return string(buf);
}

bool loadRsaPrivateKeyFromFile(const string& keyPath, hybrid_pki::RSAKeyPair& outKey, string& error) {
    error.clear();
    BioPtr bio(BIO_new_file(keyPath.c_str(), "rb"), BIO_free);
    if (!bio) {
        error = "Cannot open key file: " + keyPath;
        return false;
    }
    EVP_PKEY* rawKey = PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr);
    if (!rawKey) {
        error = "Cannot read RSA private key: " + opensslErrorString();
        return false;
    }
    if (EVP_PKEY_base_id(rawKey) != EVP_PKEY_RSA) {
        EVP_PKEY_free(rawKey);
        error = "Key is not an RSA key";
        return false;
    }
    outKey.private_handle = shared_ptr<void>(rawKey, [](void* p) {
        if (p) EVP_PKEY_free(static_cast<EVP_PKEY*>(p));
    });
    if (EVP_PKEY_up_ref(rawKey) == 1) {
        outKey.public_handle = shared_ptr<void>(rawKey, [](void* p) {
            if (p) EVP_PKEY_free(static_cast<EVP_PKEY*>(p));
        });
    }

    unsigned char* der = nullptr;
    const int der_length = i2d_PUBKEY(rawKey, &der);
    if (der_length > 0 && der != nullptr) {
        unsigned char digest[EVP_MAX_MD_SIZE]{};
        unsigned int digest_length = 0;
        if (EVP_Digest(der, static_cast<size_t>(der_length), digest, &digest_length, EVP_sha256(), nullptr) == 1) {
            static const char hex[] = "0123456789abcdef";
            outKey.public_fingerprint.clear();
            for (unsigned int i = 0; i < 10 && i < digest_length; ++i) {
                outKey.public_fingerprint += hex[digest[i] >> 4];
                outKey.public_fingerprint += hex[digest[i] & 0x0f];
            }
        }
        OPENSSL_free(der);
    }
    return true;
}

} // namespace

HybridPKIBridge::HybridPKIBridge(
    shared_ptr<AccessControl> rbac,
    shared_ptr<ReplayProtection> replay,
    shared_ptr<SecurityMonitor> monitor,
    shared_ptr<PLCSimulator> plc,
    const string& trustedCaPath,
    const string& revokedListPath
)
    : rbac_(rbac),
      replayProtection_(replay),
      monitor_(monitor),
      plc_(plc),
      trustedCaPath_(trustedCaPath),
      revokedListPath_(revokedListPath)
{
    if (!trustedCaPath_.empty()) {
        certValidator_.setTrustedCA(trustedCaPath_);
    }
}

bool HybridPKIBridge::registerIdentity(const IdentityProfile& profile) {
    lock_guard<recursive_mutex> lock(validationMutex_);
    if (profile.userId.empty()) return false;

    IdentityProfile p = profile;

    // If certificate path is provided and fingerprints are not yet calculated, extract them
    if (!p.certificatePath.empty()) {
        string err;
        if (p.certificateFingerprint.empty()) {
            extractCertificateFingerprint(p.certificatePath, p.certificateFingerprint, err);
        }
        if (p.certificateSerial.empty()) {
            extractCertificateSerial(p.certificatePath, p.certificateSerial, err);
        }
        if (!p.certifiedRsaKey.has_public_key()) {
            extractRsaPublicKeyFromCert(p.certificatePath, p.certifiedRsaKey, err);
            p.rsaPublicKeyFingerprint = p.certifiedRsaKey.public_fingerprint;
        }
    }

    if (p.registeredGghKey.has_public_key() && p.gghPublicKeyFingerprint.empty()) {
        p.gghPublicKeyFingerprint = p.registeredGghKey.public_fingerprint;
    }

    if (!p.certificateFingerprint.empty()) {
        certFingerprintToUserId_[p.certificateFingerprint] = p.userId;
        identityMapper_.addMapping(p.certificateFingerprint, p.userId);
    }

    registry_[p.userId] = p;
    return true;
}

const IdentityProfile* HybridPKIBridge::findIdentity(const string& userId) const {
    auto it = registry_.find(userId);
    if (it != registry_.end()) {
        return &it->second;
    }
    return nullptr;
}

const IdentityProfile* HybridPKIBridge::findIdentityByCertFingerprint(const string& fingerprint) const {
    auto it = certFingerprintToUserId_.find(fingerprint);
    if (it != certFingerprintToUserId_.end()) {
        return findIdentity(it->second);
    }
    return nullptr;
}

string HybridPKIBridge::transportIdentity(const string& fingerprint) const {
    lock_guard<recursive_mutex> lock(validationMutex_);
    const auto* profile = findIdentityByCertFingerprint(fingerprint);
    return profile ? profile->userId : "";
}

bool HybridPKIBridge::extractCertificateFingerprint(
    const string& certPath,
    string& fingerprintHex,
    string& error)
{
    return CertificateIdentityMapper::certificateFingerprint(certPath, fingerprintHex, error);
}

bool HybridPKIBridge::extractCertificateSerial(
    const string& certPath,
    string& serialHex,
    string& error)
{
    serialHex.clear();
    error.clear();

    BioPtr bio(BIO_new_file(certPath.c_str(), "rb"), BIO_free);
    if (!bio) {
        error = "Cannot open certificate file: " + certPath;
        return false;
    }

    X509Ptr cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), X509_free);
    if (!cert) {
        error = "Cannot parse PEM X.509 certificate: " + certPath;
        return false;
    }

    const ASN1_INTEGER* serial = X509_get0_serialNumber(cert.get());
    if (!serial) {
        error = "Certificate has no serial number";
        return false;
    }

    BnPtr bn(ASN1_INTEGER_to_BN(serial, nullptr), BN_free);
    if (!bn) {
        error = "Failed to convert certificate serial to BIGNUM";
        return false;
    }

    char* hex = BN_bn2hex(bn.get());
    if (!hex) {
        error = "Failed to format serial number as hex string";
        return false;
    }

    serialHex = hex;
    OPENSSL_free(hex);

    // Normalize to uppercase
    std::transform(serialHex.begin(), serialHex.end(), serialHex.begin(), ::toupper);
    return true;
}

bool HybridPKIBridge::extractRsaPublicKeyFromCert(
    const string& certPath,
    hybrid_pki::RSAKeyPair& outKey,
    string& error)
{
    error.clear();

    BioPtr bio(BIO_new_file(certPath.c_str(), "rb"), BIO_free);
    if (!bio) {
        error = "Cannot open certificate file: " + certPath;
        return false;
    }

    X509Ptr cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), X509_free);
    if (!cert) {
        error = "Cannot parse PEM X.509 certificate: " + certPath;
        return false;
    }

    EVP_PKEY* rawKey = X509_get_pubkey(cert.get());
    if (!rawKey) {
        error = "Cannot extract public key from certificate: " + opensslErrorString();
        return false;
    }

    if (EVP_PKEY_base_id(rawKey) != EVP_PKEY_RSA) {
        EVP_PKEY_free(rawKey);
        error = "Certificate public key is not an RSA key";
        return false;
    }

    outKey.public_handle = shared_ptr<void>(rawKey, [](void* p) {
        if (p) EVP_PKEY_free(static_cast<EVP_PKEY*>(p));
    });
    outKey.private_handle.reset();

    unsigned char* der = nullptr;
    const int der_length = i2d_PUBKEY(rawKey, &der);
    if (der_length <= 0 || der == nullptr) {
        error = "Failed to encode RSA public key from certificate";
        return false;
    }

    unsigned char digest[EVP_MAX_MD_SIZE]{};
    unsigned int digest_length = 0;
    const int digest_ok = EVP_Digest(
        der, static_cast<size_t>(der_length), digest, &digest_length, EVP_sha256(), nullptr
    );
    OPENSSL_free(der);

    if (digest_ok != 1) {
        error = "Failed to digest RSA public key from certificate";
        return false;
    }

    static const char hex[] = "0123456789abcdef";
    outKey.public_fingerprint.clear();
    for (unsigned int i = 0; i < 10 && i < digest_length; ++i) {
        outKey.public_fingerprint += hex[digest[i] >> 4];
        outKey.public_fingerprint += hex[digest[i] & 0x0f];
    }

    return true;
}

BridgeValidationResult HybridPKIBridge::validateAndExecute(
    const SCADACommandEnvelope& envelope,
    uint64_t currentTime,
    const hybrid_pki::RSAKeyPair* overrideRsaKey,
    const hybrid_pki::GGHKeyPair* overrideGghKey
) {
    BridgeValidationResult res;
    lock_guard<recursive_mutex> lock(validationMutex_);
    res.executedCommand = envelope.command;
    res.targetDevice = envelope.targetDevice.empty() ? "PLC_01" : envelope.targetDevice;
    res.userId = envelope.userId;
    res.role = envelope.role;
    res.sequence = envelope.sequence;
    res.observedAt = currentTime;

    if ((enforceRbac_ && !rbac_) || (enforceReplay_ && !replayProtection_) ||
        (executeOnPlc_ && !plc_)) {
        res.failureStage = "CONFIGURATION";
        res.failureReason = "A required authorization, replay or PLC component is missing";
        if (monitor_) monitor_->recordCommandRejected(res.failureReason);
        return res;
    }

    if (monitor_) {
        monitor_->recordCommandReceived(envelope.command, envelope.userId);
    }

    // -------------------------------------------------------------
    // Step 1: Input & Size limits validation
    // -------------------------------------------------------------
    if (envelope.command.empty()) {
        res.failureStage = "INPUT_VALIDATION";
        res.failureReason = "Command string cannot be empty";
        if (monitor_) {
            monitor_->recordSecurityAlert("Malformed Input", res.failureReason);
            monitor_->recordCommandRejected(res.failureReason);
        }
        return res;
    }

    // The legacy wire signature covers command, timestamp and sequence only.
    // Do not execute arguments that are outside that authenticated payload.
    if (!envelope.parameters.empty()) {
        res.failureStage = "INPUT_VALIDATION";
        res.failureReason = "Unsigned parameters are not supported by the legacy wire protocol";
        if (monitor_) monitor_->recordCommandRejected(res.failureReason);
        return res;
    }

    if (envelope.command.size() > 128 || envelope.command.find_first_of("\r\n") != string::npos) {
        res.failureStage = "INPUT_VALIDATION";
        res.failureReason = "Command string exceeds maximum size or contains illegal control characters";
        if (monitor_) {
            monitor_->recordSecurityAlert("Malformed Input", res.failureReason);
            monitor_->recordCommandRejected(res.failureReason);
        }
        return res;
    }

    // -------------------------------------------------------------
    // Step 2 & 3: PKI Certificate Validation & Revocation Checking
    // -------------------------------------------------------------
    string certPath = envelope.certificatePath;
    const IdentityProfile* profile = nullptr;

    if (!envelope.userId.empty()) {
        profile = findIdentity(envelope.userId);
    }

    if (certPath.empty() && profile != nullptr && !profile->certificatePath.empty()) {
        certPath = profile->certificatePath;
    }

    if (enforceCertificate_ || !certPath.empty()) {
        if (certPath.empty()) {
            res.failureStage = "CERTIFICATE_VALIDATION";
            res.failureReason = "Missing certificate when certificate verification is required";
            if (monitor_) {
                monitor_->recordCertificateCheck(false, res.failureReason);
                monitor_->recordSecurityAlert("Missing Certificate", res.failureReason);
                monitor_->recordCommandRejected(res.failureReason);
            }
            return res;
        }

        string certErr;
        bool certOk = certValidator_.validateX509CertificateWithRevocation(
            certPath,
            trustedCaPath_,
            revokedListPath_,
            certErr
        );

        if (!certOk) {
            res.failureStage = "CERTIFICATE_VALIDATION";
            res.failureReason = "Certificate validation FAIL: " + certErr;
            if (monitor_) {
                monitor_->recordCertificateCheck(false, certErr);
                monitor_->recordSecurityAlert("Invalid Certificate", res.failureReason);
                monitor_->recordCommandRejected(res.failureReason);
            }
            return res;
        }

        res.certificateValid = true;
        if (monitor_) {
            monitor_->recordCertificateCheck(true);
        }

        // -------------------------------------------------------------
        // Step 4: Certificate-to-Identity Mapping
        // -------------------------------------------------------------
        string certFingerprint;
        string fpErr;
        if (!extractCertificateFingerprint(certPath, certFingerprint, fpErr)) {
            res.failureStage = "IDENTITY_MAPPING";
            res.failureReason = "Failed to calculate certificate fingerprint: " + fpErr;
            if (monitor_) {
                monitor_->recordIdentityCheck(false, "INVALID_FINGERPRINT");
                monitor_->recordCommandRejected(res.failureReason);
            }
            return res;
        }

        const IdentityProfile* certOwner = findIdentityByCertFingerprint(certFingerprint);
        if (!certOwner) {
            // Check if profile exists by userId and compare fingerprint
            if (profile != nullptr && !profile->certificateFingerprint.empty() &&
                profile->certificateFingerprint == certFingerprint) {
                certOwner = profile;
            }
        }

        if (certOwner == nullptr) {
            res.failureStage = "IDENTITY_MAPPING";
            res.failureReason = "Certificate identity mapping FAIL: Certificate fingerprint is not registered to any identity";
            if (monitor_) {
                monitor_->recordIdentityCheck(false, "UNREGISTERED_CERT");
                monitor_->recordSecurityAlert("Certificate Identity Mismatch", res.failureReason);
                monitor_->recordCommandRejected(res.failureReason);
            }
            return res;
        }

        // Enforce identity binding: if envelope claimed userId, it must match mapped identity!
        if (!envelope.userId.empty() && envelope.userId != certOwner->userId) {
            res.failureStage = "IDENTITY_MAPPING";
            res.failureReason = "Certificate identity mismatch: claimed userId '" + envelope.userId +
                                "' does not match certificate subject identity '" + certOwner->userId + "'";
            if (monitor_) {
                monitor_->recordIdentityCheck(false, envelope.userId + " != " + certOwner->userId);
                monitor_->recordSecurityAlert("Identity Spoofing Attempt", res.failureReason);
                monitor_->recordCommandRejected(res.failureReason);
            }
            return res;
        }

        profile = certOwner;
        res.userId = profile->userId;
        res.role = profile->role;
        res.identityVerified = true;

        if (monitor_) {
            monitor_->recordIdentityCheck(true, profile->userId);
        }
    } else {
        if (envelope.userId.empty()) {
            res.failureStage = "IDENTITY_CHECK";
            res.failureReason = "User identity cannot be empty";
            if (monitor_) {
                monitor_->recordIdentityCheck(false, "EMPTY");
                monitor_->recordCommandRejected(res.failureReason);
            }
            return res;
        }
        res.identityVerified = true;
        if (monitor_) monitor_->recordIdentityCheck(true, envelope.userId);
    }

    // -------------------------------------------------------------
    // Step 5: RSA Public Key Extraction & Binding
    // -------------------------------------------------------------
    hybrid_pki::RSAKeyPair activeRsaKey;
    if (overrideRsaKey != nullptr && overrideRsaKey->has_public_key()) {
        activeRsaKey = *overrideRsaKey;
    } else if (profile != nullptr && profile->certifiedRsaKey.has_public_key()) {
        activeRsaKey = profile->certifiedRsaKey;
    } else if (!certPath.empty()) {
        string err;
        if (!extractRsaPublicKeyFromCert(certPath, activeRsaKey, err)) {
            res.failureStage = "RSA_KEY_BINDING";
            res.failureReason = "Failed to extract certified RSA public key: " + err;
            if (monitor_) monitor_->recordCommandRejected(res.failureReason);
            return res;
        }
    }

    if (profile != nullptr && !profile->rsaPublicKeyFingerprint.empty()) {
        if (activeRsaKey.public_fingerprint != profile->rsaPublicKeyFingerprint) {
            res.failureStage = "RSA_KEY_BINDING";
            res.failureReason = "RSA key binding FAIL: presented RSA public key does not match certified identity key";
            if (monitor_) {
                monitor_->recordSecurityAlert("RSA Key Substitution", res.failureReason);
                monitor_->recordCommandRejected(res.failureReason);
            }
            return res;
        }
    }

    res.rsaKeyBindingVerified = activeRsaKey.has_public_key();

    // -------------------------------------------------------------
    // Step 6: GGH Public Key Binding (Prevent substitution attacks)
    // -------------------------------------------------------------
    hybrid_pki::GGHKeyPair activeGghKey;
    if (overrideGghKey != nullptr && overrideGghKey->has_public_key()) {
        // If an override is provided, verify it matches registered fingerprint if profile is present
        if (profile != nullptr && !profile->gghPublicKeyFingerprint.empty()) {
            if (overrideGghKey->public_fingerprint != profile->gghPublicKeyFingerprint) {
                res.failureStage = "GGH_KEY_BINDING";
                res.failureReason = "GGH key substitution FAIL: presented GGH key does not match registered identity key";
                if (monitor_) {
                    monitor_->recordSecurityAlert("GGH Key Substitution", res.failureReason);
                    monitor_->recordCommandRejected(res.failureReason);
                }
                return res;
            }
        }
        activeGghKey = *overrideGghKey;
    } else if (profile != nullptr && profile->registeredGghKey.has_public_key()) {
        activeGghKey = profile->registeredGghKey;
    }

    res.gghKeyBindingVerified = activeGghKey.has_public_key();

    // -------------------------------------------------------------
    // Step 7: Dual Cryptographic Verification (Fail Closed)
    // -------------------------------------------------------------
    string canonicalMsg;
    try {
        canonicalMsg = envelope.getCanonicalMessage();
    } catch (const exception& e) {
        res.failureStage = "CANONICALIZATION";
        res.failureReason = string("Canonicalization failed: ") + e.what();
        if (monitor_) monitor_->recordCommandRejected(res.failureReason);
        return res;
    }

    // Verify RSA Signature
    if (enforceDualSignatures_ || !envelope.rsaSignature.empty()) {
        if (!activeRsaKey.has_public_key()) {
            res.failureStage = "RSA_VERIFICATION";
            res.failureReason = "RSA verification FAIL: Required public key is missing";
            if (monitor_) {
                monitor_->recordRsaVerification(false);
                monitor_->recordSecurityAlert("RSA Key Missing", res.failureReason);
                monitor_->recordCommandRejected(res.failureReason);
            }
            return res;
        }

        if (envelope.rsaSignature.empty()) {
            res.failureStage = "RSA_VERIFICATION";
            res.failureReason = "RSA verification FAIL: RSA signature is missing";
            if (monitor_) {
                monitor_->recordRsaVerification(false);
                monitor_->recordCommandRejected(res.failureReason);
            }
            return res;
        }

        bool rsaOk = hybrid_pki::verifyRSA(canonicalMsg, envelope.rsaSignature, activeRsaKey);
        if (!rsaOk) {
            res.failureStage = "RSA_VERIFICATION";
            res.failureReason = "RSA signature verification FAIL: Payload altered or signature invalid";
            if (monitor_) {
                monitor_->recordRsaVerification(false);
                monitor_->recordSecurityAlert("RSA Signature Mismatch", res.failureReason);
                monitor_->recordCommandRejected(res.failureReason);
            }
            return res;
        }

        res.rsaSignatureValid = true;
        if (monitor_) monitor_->recordRsaVerification(true);
    }

    // Verify GGH Lattice Signature
    if (enforceDualSignatures_ || !envelope.gghSignature.lattice_point.empty()) {
        if (!activeGghKey.has_public_key()) {
            res.failureStage = "GGH_VERIFICATION";
            res.failureReason = "GGH verification FAIL: Required public key is missing";
            if (monitor_) {
                monitor_->recordGghVerification(false);
                monitor_->recordSecurityAlert("GGH Key Missing", res.failureReason);
                monitor_->recordCommandRejected(res.failureReason);
            }
            return res;
        }

        if (envelope.gghSignature.lattice_point.empty()) {
            res.failureStage = "GGH_VERIFICATION";
            res.failureReason = "GGH verification FAIL: GGH signature is missing";
            if (monitor_) {
                monitor_->recordGghVerification(false);
                monitor_->recordCommandRejected(res.failureReason);
            }
            return res;
        }

        bool gghOk = hybrid_pki::verifyGGH(
            canonicalMsg, envelope.gghSignature, activeGghKey);

        if (!gghOk) {
            res.failureStage = "GGH_VERIFICATION";
            res.failureReason = "GGH lattice signature verification FAIL: Lattice point invalid or perturbed beyond threshold";
            if (monitor_) {
                monitor_->recordGghVerification(false);
                monitor_->recordSecurityAlert("GGH Signature Mismatch", res.failureReason);
                monitor_->recordCommandRejected(res.failureReason);
            }
            return res;
        }

        res.gghSignatureValid = true;
        if (monitor_) monitor_->recordGghVerification(true);
    }

    // -------------------------------------------------------------
    // Step 8: Timestamp Freshness & Replay Protection
    // -------------------------------------------------------------
    if (enforceReplay_ && replayProtection_) {
        uint64_t signedEpoch = 0;
        const auto signedTime = envelope.toCryptoEnvelope().timestamp_utc;
        if (!parseSignedTimestamp(signedTime, signedEpoch) || signedEpoch != envelope.timestamp) {
            res.failureStage = "REPLAY_PROTECTION";
            res.failureReason = "Timestamp must match the timestamp covered by the signature";
            if (monitor_) monitor_->recordCommandRejected(res.failureReason);
            return res;
        }
        string replayErr;
        bool replayOk = replayProtection_->validateFreshness(
            envelope.userId.empty() ? res.userId : envelope.userId,
            envelope.timestamp,
            envelope.sequence,
            currentTime,
            replayErr
        );

        if (!replayOk) {
            res.failureStage = "REPLAY_PROTECTION";
            res.failureReason = "Replay check FAIL: " + replayErr;
            if (monitor_) {
                monitor_->recordReplayCheck(false, replayErr);
                monitor_->recordSecurityAlert("Replay or Expired Command", res.failureReason);
                monitor_->recordCommandRejected(res.failureReason);
            }
            return res;
        }

        // Mark processed
        replayProtection_->markProcessed(
            envelope.userId.empty() ? res.userId : envelope.userId,
            envelope.sequence
        );
        res.replayCheckPassed = true;
        if (monitor_) monitor_->recordReplayCheck(true);
    }

    // -------------------------------------------------------------
    // Step 9: Role-Based Access Control (RBAC)
    // -------------------------------------------------------------
    // Authorization comes from trusted registration/policy, never client input.
    string roleToCheck = profile ? profile->role :
        (rbac_ ? rbac_->getRoleManager()->getUserRole(res.userId) : "");
    res.role = roleToCheck;

    if (enforceRbac_ && rbac_) {
        AccessResult rbacRes = rbac_->checkAccess(roleToCheck, envelope.command);
        if (!rbacRes.allowed) {
            res.failureStage = "RBAC_AUTHORIZATION";
            res.failureReason = "RBAC validation FAIL: " + rbacRes.reason;
            if (monitor_) {
                monitor_->recordRbacCheck(false, roleToCheck + " -> " + envelope.command);
                monitor_->recordSecurityAlert("Unauthorized Access Attempt", res.failureReason);
                monitor_->recordCommandRejected(res.failureReason);
            }
            return res;
        }

        res.rbacAuthorized = true;
        if (monitor_) monitor_->recordRbacCheck(true);
    }

    // -------------------------------------------------------------
    // Step 10: Device Authorization Check
    // -------------------------------------------------------------
    if (profile != nullptr && !profile->allowedDevices.empty()) {
        string target = envelope.targetDevice.empty() ? "PLC_01" : envelope.targetDevice;
        auto it = std::find(profile->allowedDevices.begin(), profile->allowedDevices.end(), target);
        if (it == profile->allowedDevices.end()) {
            res.failureStage = "DEVICE_AUTHORIZATION";
            res.failureReason = "Target device '" + target + "' is not in allowed devices list for identity '" + profile->userId + "'";
            if (monitor_) {
                monitor_->recordSecurityAlert("Unauthorized Device Access", res.failureReason);
                monitor_->recordCommandRejected(res.failureReason);
            }
            return res;
        }
    }

    // -------------------------------------------------------------
    // Step 11: SCADA Device (PLC) Execution
    // -------------------------------------------------------------
    if (executeOnPlc_ && plc_) {
        if (res.targetDevice != plc_->getDeviceId()) {
            res.failureStage = "DEVICE_AUTHORIZATION";
            res.failureReason = "Target device does not match this receiver's PLC";
            if (monitor_) monitor_->recordCommandRejected(res.failureReason);
            return res;
        }
        string plcLog;
        bool plcOk = plc_->executeCommand(envelope.command, envelope.parameters, plcLog);
        if (!plcOk) {
            res.failureStage = "PLC_EXECUTION";
            res.failureReason = "PLC execution failed: " + plcLog;
            if (monitor_) monitor_->recordCommandRejected(res.failureReason);
            return res;
        }
        res.plcExecuted = true;
        res.executionMessage = plcLog;
        res.state = plc_->getState();
        res.hasState = true;
    }

    res.accepted = true;
    if (monitor_) {
        monitor_->recordCommandExecuted(envelope.command);
    }

    return res;
}

vector<string> HybridPKIBridge::getRegisteredUserIds() const {
    vector<string> users;
    users.reserve(registry_.size());
    for (const auto& kv : registry_) {
        users.push_back(kv.first);
    }
    return users;
}

BridgeValidationResult HybridPKIBridge::executePredefinedTest(
    const string& scenario,
    const string& customCommand,
    const string& customRole,
    const string& customDevice
) {
    lock_guard<recursive_mutex> lock(validationMutex_);
    static uint64_t seqCounter = 500;
    auto nowSeconds = static_cast<uint64_t>(
        chrono::duration_cast<chrono::seconds>(
            chrono::system_clock::now().time_since_epoch()
        ).count()
    );

    const string unrevokedCertPath = "pki_test_certs/test_operator.pem";
    const string operatorKeyPath = "pki_test_certs/test_operator.key";

    // Load or get Operator_A RSA and GGH keys
    static hybrid_pki::RSAKeyPair opRsaKey;
    static hybrid_pki::GGHKeyPair opGghKey;
    static bool keysLoaded = false;
    if (!keysLoaded) {
        try {
            string keyErr;
            if (!loadRsaPrivateKeyFromFile(operatorKeyPath, opRsaKey, keyErr)) {
                opRsaKey = hybrid_pki::generateRSAKeyPair();
            }
            opGghKey = hybrid_pki::generateGGHKeyPair();
            keysLoaded = true;

        } catch (...) {}
    }

    HybridPKIBridge testBridge(rbac_, make_shared<ReplayProtection>(60), monitor_, plc_, trustedCaPath_, revokedListPath_);
    IdentityProfile testProfile;
    testProfile.userId = "Operator_A";
    testProfile.role = "operator";
    testProfile.certificatePath = unrevokedCertPath;
    testProfile.registeredGghKey = opGghKey;
    testProfile.allowedDevices = {"PLC_01", "PLC_STATION_ALPHA", "PLC_UNIT_01"};
    testBridge.registerIdentity(testProfile);

    string cmd = customCommand.empty() ? "OPEN_VALVE" : customCommand;
    string role = customRole.empty() ? "operator" : customRole;
    string device = customDevice.empty() ? "PLC_01" : customDevice;
    uint64_t seq = ++seqCounter;

    SCADACommandEnvelope env;
    env.userId = "Operator_A";
    env.role = role;
    env.command = cmd;
    env.timestamp = nowSeconds;
    env.timestampUtc = to_string(nowSeconds);
    env.sequence = seq;
    env.targetDevice = device;
    env.certificatePath = unrevokedCertPath;

    if (scenario == "valid" || scenario == "custom") {
        string canonical = env.getCanonicalMessage();
        env.rsaSignature = hybrid_pki::signRSA(canonical, opRsaKey);
        env.gghSignature = hybrid_pki::signGGH(canonical, opGghKey);
        return testBridge.validateAndExecute(env, nowSeconds, &opRsaKey, &opGghKey);
    }
    else if (scenario == "tamper_command" || scenario == "tamper_payload") {
        env.command = "OPEN_VALVE";
        string canonical = env.getCanonicalMessage();
        env.rsaSignature = hybrid_pki::signRSA(canonical, opRsaKey);
        env.gghSignature = hybrid_pki::signGGH(canonical, opGghKey);
        env.command = "CLOSE_VALVE"; // Tampered after signing
        return testBridge.validateAndExecute(env, nowSeconds, &opRsaKey, &opGghKey);
    }
    else if (scenario == "replay") {
        // First execute a valid command with sequence seq
        string canonical = env.getCanonicalMessage();
        env.rsaSignature = hybrid_pki::signRSA(canonical, opRsaKey);
        env.gghSignature = hybrid_pki::signGGH(canonical, opGghKey);
        testBridge.validateAndExecute(env, nowSeconds, &opRsaKey, &opGghKey);

        // Now attempt replay with the same sequence number
        return testBridge.validateAndExecute(env, nowSeconds + 1, &opRsaKey, &opGghKey);
    }
    else if (scenario == "unauthorized_role" || scenario == "rbac_violation") {
        env.command = "SHUTDOWN_PLANT";
        string canonical = env.getCanonicalMessage();
        env.rsaSignature = hybrid_pki::signRSA(canonical, opRsaKey);
        env.gghSignature = hybrid_pki::signGGH(canonical, opGghKey);
        return testBridge.validateAndExecute(env, nowSeconds, &opRsaKey, &opGghKey);
    }
    else if (scenario == "untrusted_ca") {
        env.certificatePath = "pki_test_certs/test_wrong_ca.pem";
        string canonical = env.getCanonicalMessage();
        env.rsaSignature = hybrid_pki::signRSA(canonical, opRsaKey);
        env.gghSignature = hybrid_pki::signGGH(canonical, opGghKey);
        return testBridge.validateAndExecute(env, nowSeconds, &opRsaKey, &opGghKey);
    }
    else if (scenario == "revoked_cert") {
        env.certificatePath = "pki_test_certs/test_client.pem";
        string canonical = env.getCanonicalMessage();
        env.rsaSignature = hybrid_pki::signRSA(canonical, opRsaKey);
        env.gghSignature = hybrid_pki::signGGH(canonical, opGghKey);
        return testBridge.validateAndExecute(env, nowSeconds, &opRsaKey, &opGghKey);
    }
    else if (scenario == "expired_cert") {
        env.certificatePath = "pki_test_certs/test_expired.pem";
        string canonical = env.getCanonicalMessage();
        env.rsaSignature = hybrid_pki::signRSA(canonical, opRsaKey);
        env.gghSignature = hybrid_pki::signGGH(canonical, opGghKey);
        return testBridge.validateAndExecute(env, nowSeconds, &opRsaKey, &opGghKey);
    }
    else if (scenario == "invalid_rsa" || scenario == "corrupted_rsa") {
        string canonical = env.getCanonicalMessage();
        env.rsaSignature = hybrid_pki::signRSA(canonical, opRsaKey);
        env.gghSignature = hybrid_pki::signGGH(canonical, opGghKey);
        if (!env.rsaSignature.empty()) env.rsaSignature[0] ^= 0xFF;
        return testBridge.validateAndExecute(env, nowSeconds, &opRsaKey, &opGghKey);
    }
    else if (scenario == "invalid_ggh" || scenario == "corrupted_ggh") {
        string canonical = env.getCanonicalMessage();
        env.rsaSignature = hybrid_pki::signRSA(canonical, opRsaKey);
        env.gghSignature = hybrid_pki::signGGH(canonical, opGghKey);
        if (!env.gghSignature.lattice_point.empty()) {
            env.gghSignature.lattice_point[0] += 10000;
        }
        return testBridge.validateAndExecute(env, nowSeconds, &opRsaKey, &opGghKey);
    }
    else if (scenario == "missing_key" || scenario == "missing_ggh_key") {
        string canonical = env.getCanonicalMessage();
        env.rsaSignature = hybrid_pki::signRSA(canonical, opRsaKey);
        env.gghSignature = {}; // empty
        hybrid_pki::GGHKeyPair emptyGgh;
        return testBridge.validateAndExecute(env, nowSeconds, &opRsaKey, &emptyGgh);
    }

    // Default fallback
    string canonical = env.getCanonicalMessage();
    env.rsaSignature = hybrid_pki::signRSA(canonical, opRsaKey);
    env.gghSignature = hybrid_pki::signGGH(canonical, opGghKey);
    return testBridge.validateAndExecute(env, nowSeconds, &opRsaKey, &opGghKey);
}

} // namespace scada
