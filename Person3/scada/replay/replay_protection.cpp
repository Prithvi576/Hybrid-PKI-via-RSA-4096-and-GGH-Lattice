#include "replay_protection.h"

using namespace std;

namespace scada {

ReplayProtection::ReplayProtection(uint64_t timeWindowSeconds)
    : timeWindowSeconds_(timeWindowSeconds) {
}

bool ReplayProtection::isTimestampValid(uint64_t timestamp, uint64_t currentTime) const {
    // Future timestamp check
    if (timestamp > currentTime) {
        return false;
    }

    // Expiration check
    if (currentTime - timestamp > timeWindowSeconds_) {
        return false;
    }

    return true;
}

bool ReplayProtection::isSequenceFresh(const string& userId, uint64_t sequence) const {
    return nonceManager_.isFresh(userId, sequence);
}

void ReplayProtection::markProcessed(const string& userId, uint64_t sequence) {
    nonceManager_.record(userId, sequence);
}

bool ReplayProtection::validateFreshness(
    const string& userId,
    uint64_t timestamp,
    uint64_t sequence,
    uint64_t currentTime,
    string& failureReason
) {
    if (timestamp > currentTime) {
        failureReason = "Timestamp is in the future (" + to_string(timestamp) +
                        " > current " + to_string(currentTime) + ")";
        return false;
    }

    if (currentTime - timestamp > timeWindowSeconds_) {
        failureReason = "Timestamp expired: command age is " +
                        to_string(currentTime - timestamp) +
                        "s, maximum allowed is " + to_string(timeWindowSeconds_) + "s";
        return false;
    }

    if (!nonceManager_.isFresh(userId, sequence)) {
        failureReason = "Replay detected: sequence number " + to_string(sequence) +
                        " has already been processed for user '" + userId + "'";
        return false;
    }

    return true;
}

void ReplayProtection::reset() {
    nonceManager_.reset();
}

} // namespace scada
