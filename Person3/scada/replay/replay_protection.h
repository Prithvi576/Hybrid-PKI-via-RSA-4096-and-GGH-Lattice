#pragma once

#include "nonce_manager.h"
#include <cstdint>
#include <string>
#include <memory>

namespace scada {

class ReplayProtection {
public:
    explicit ReplayProtection(std::uint64_t timeWindowSeconds = 60);

    bool isTimestampValid(
        std::uint64_t timestamp,
        std::uint64_t currentTime
    ) const;

    bool isSequenceFresh(
        const std::string& userId,
        std::uint64_t sequence
    ) const;

    void markProcessed(
        const std::string& userId,
        std::uint64_t sequence
    );

    // Comprehensive freshness check with explanation
    bool validateFreshness(
        const std::string& userId,
        std::uint64_t timestamp,
        std::uint64_t sequence,
        std::uint64_t currentTime,
        std::string& failureReason
    );

    std::uint64_t getTimeWindowSeconds() const { return timeWindowSeconds_; }
    void setTimeWindowSeconds(std::uint64_t window) { timeWindowSeconds_ = window; }
    void reset();

    NonceManager& getNonceManager() { return nonceManager_; }

private:
    std::uint64_t timeWindowSeconds_;
    NonceManager nonceManager_;
};

} // namespace scada
