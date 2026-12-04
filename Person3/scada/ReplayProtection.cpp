#include "ReplayProtection.h"

using namespace std;

ReplayProtection::ReplayProtection(
    uint64_t timeWindowSeconds)
    : timeWindowSeconds(timeWindowSeconds)
{
}


bool ReplayProtection::isTimestampValid(
    uint64_t timestamp,
    uint64_t currentTime) const
{
    // Future timestamp
    if (timestamp > currentTime)
        return false;

    // Command is too old
    if (currentTime - timestamp > timeWindowSeconds)
        return false;

    return true;
}


string ReplayProtection::makeSequenceKey(
    const string& userId,
    uint64_t sequence) const
{
    return userId + ":" + to_string(sequence);
}


bool ReplayProtection::isSequenceFresh(
    const string& userId,
    uint64_t sequence) const
{
    string key =
        makeSequenceKey(userId, sequence);

    return processedCommands.find(key)
           == processedCommands.end();
}


void ReplayProtection::markProcessed(
    const string& userId,
    uint64_t sequence)
{
    string key =
        makeSequenceKey(userId, sequence);

    processedCommands.insert(key);
}