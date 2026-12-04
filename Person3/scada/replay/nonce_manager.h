#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <mutex>

namespace scada {

class NonceManager {
public:
    NonceManager() = default;

    // Checks if a sequence number or nonce is fresh (not seen before for this user/channel)
    bool isFresh(const std::string& userId, std::uint64_t sequence) const;

    // Checks if an arbitrary nonce string is fresh
    bool isNonceFresh(const std::string& nonce) const;

    // Marks a sequence number as processed
    void record(const std::string& userId, std::uint64_t sequence);

    // Marks an arbitrary nonce string as processed
    void recordNonce(const std::string& nonce);

    // Resets/clears tracking state
    void reset();

    // Returns total count of processed commands tracked
    std::size_t getProcessedCount() const;

private:
    mutable std::mutex mutex_;
    std::unordered_set<std::string> seenNonces_;
    std::unordered_map<std::string, std::uint64_t> highestSequencePerUser_;

    std::string makeKey(const std::string& userId, std::uint64_t sequence) const;
};

} // namespace scada
