#include "nonce_manager.h"

using namespace std;

namespace scada {

string NonceManager::makeKey(const string& userId, uint64_t sequence) const {
    return userId + ":" + to_string(sequence);
}

bool NonceManager::isFresh(const string& userId, uint64_t sequence) const {
    lock_guard<mutex> lock(mutex_);
    string key = makeKey(userId, sequence);
    return seenNonces_.find(key) == seenNonces_.end();
}

bool NonceManager::isNonceFresh(const string& nonce) const {
    lock_guard<mutex> lock(mutex_);
    return seenNonces_.find(nonce) == seenNonces_.end();
}

void NonceManager::record(const string& userId, uint64_t sequence) {
    lock_guard<mutex> lock(mutex_);
    string key = makeKey(userId, sequence);
    seenNonces_.insert(key);

    auto it = highestSequencePerUser_.find(userId);
    if (it == highestSequencePerUser_.end() || sequence > it->second) {
        highestSequencePerUser_[userId] = sequence;
    }
}

void NonceManager::recordNonce(const string& nonce) {
    lock_guard<mutex> lock(mutex_);
    seenNonces_.insert(nonce);
}

void NonceManager::reset() {
    lock_guard<mutex> lock(mutex_);
    seenNonces_.clear();
    highestSequencePerUser_.clear();
}

size_t NonceManager::getProcessedCount() const {
    lock_guard<mutex> lock(mutex_);
    return seenNonces_.size();
}

} // namespace scada
