#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <memory>
#include "crypto_api.hpp"

namespace scada {

// Parse the timestamp covered by the wire signature, without a clock fallback.
bool parseSignedTimestamp(const std::string& text, std::uint64_t& epoch);

enum class CommandCategory {
    READ,
    NORMAL_COMMAND,
    CRITICAL_COMMAND,
    CONFIGURATION,
    UNKNOWN
};

struct SCADACommandEnvelope {
    std::string userId;
    std::string role;
    std::string command;
    std::uint64_t timestamp = 0;       // Epoch seconds
    std::string timestampUtc;          // ISO 8601 string, e.g. "2026-10-22T00:00:00Z"
    std::uint64_t sequence = 0;
    std::string targetDevice = "PLC_01";
    std::string parameters;            // Optional arguments e.g. "valve_id=1"

    // Cryptographic & PKI attributes
    std::string certificatePath;       // Path to X.509 PEM certificate
    std::string certificatePem;        // Raw PEM string if provided
    std::vector<unsigned char> rsaSignature;
    hybrid_pki::GGHSignature gghSignature;

    // Helper to generate a canonical message representation for signature signing/verification
    std::string getCanonicalMessage() const;
    hybrid_pki::CommandEnvelope toCryptoEnvelope() const;
    static SCADACommandEnvelope fromCryptoEnvelope(const hybrid_pki::CommandEnvelope& env);
};

// Helper classification of commands into SCADA categories
CommandCategory classifyCommand(const std::string& command);
std::string categoryToString(CommandCategory category);

} // namespace scada
