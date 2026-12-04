#include "command.h"
#include <algorithm>
#include <charconv>
#include <ctime>
#include <iomanip>
#include <sstream>

using namespace std;

namespace scada {

bool parseSignedTimestamp(const string& text, uint64_t& epoch) {
    if (text.empty()) return false;
    uint64_t numeric = 0;
    auto parsed = std::from_chars(text.data(), text.data() + text.size(), numeric);
    if (parsed.ec == std::errc() && parsed.ptr == text.data() + text.size()) {
        epoch = numeric;
        return true;
    }
    if (text.size() != 20) return false;
    std::tm tm{};
    istringstream input(text);
    input >> std::get_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    if (input.fail()) return false;
#ifdef _WIN32
    auto seconds = _mkgmtime64(&tm);
#else
    auto seconds = timegm(&tm);
#endif
    if (seconds < 0) return false;
    // The conversion normalizes dates; reject e.g. February 30 and leap seconds.
    ostringstream normalized;
    normalized << put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    if (normalized.str() != text) return false;
    epoch = static_cast<uint64_t>(seconds);
    return true;
}

string SCADACommandEnvelope::getCanonicalMessage() const {
    return hybrid_pki::canonicalize(toCryptoEnvelope());
}

hybrid_pki::CommandEnvelope SCADACommandEnvelope::toCryptoEnvelope() const {
    hybrid_pki::CommandEnvelope env;
    env.command = command;
    env.timestamp_utc = timestampUtc.empty() ? to_string(timestamp) : timestampUtc;
    env.sequence = sequence;
    return env;
}

SCADACommandEnvelope SCADACommandEnvelope::fromCryptoEnvelope(const hybrid_pki::CommandEnvelope& env) {
    SCADACommandEnvelope scadaEnv;
    scadaEnv.command = env.command;
    scadaEnv.timestampUtc = env.timestamp_utc;
    scadaEnv.sequence = env.sequence;
    return scadaEnv;
}

CommandCategory classifyCommand(const string& command) {
    string cmd = command;
    std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::toupper);

    if (cmd == "STATUS" || cmd == "READ_STATUS" || cmd == "READ_SENSORS" ||
        cmd == "READ_TELEMETRY" || cmd == "GET_STATE" || cmd == "READ") {
        return CommandCategory::READ;
    }

    if (cmd == "OPEN_VALVE" || cmd == "CLOSE_VALVE" ||
        cmd == "START_PUMP" || cmd == "STOP_PUMP" ||
        cmd == "SET_SPEED" || cmd == "SET_LEVEL" || cmd == "NORMAL") {
        return CommandCategory::NORMAL_COMMAND;
    }

    if (cmd == "SHUTDOWN_PLANT" || cmd == "EMERGENCY_STOP" ||
        cmd == "DRAIN_SYSTEM" || cmd == "OVERRIDE_INTERLOCKS" || cmd == "CRITICAL") {
        return CommandCategory::CRITICAL_COMMAND;
    }

    if (cmd == "CONFIGURE_SYSTEM" || cmd == "UPDATE_FIRMWARE" ||
        cmd == "SET_PARAMETERS" || cmd == "UPDATE_POLICY" || cmd == "SET_IP" || cmd == "CONFIG") {
        return CommandCategory::CONFIGURATION;
    }

    return CommandCategory::UNKNOWN;
}

string categoryToString(CommandCategory category) {
    switch (category) {
        case CommandCategory::READ:
            return "READ";
        case CommandCategory::NORMAL_COMMAND:
            return "NORMAL_COMMAND";
        case CommandCategory::CRITICAL_COMMAND:
            return "CRITICAL_COMMAND";
        case CommandCategory::CONFIGURATION:
            return "CONFIGURATION";
        default:
            return "UNKNOWN";
    }
}

} // namespace scada
