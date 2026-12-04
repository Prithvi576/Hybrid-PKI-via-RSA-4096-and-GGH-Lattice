#pragma once

#include "command.h"
#include <string>

namespace scada {

class CommandParser {
public:
    // Parses a JSON string representation into a SCADACommandEnvelope
    static bool parseJson(const std::string& jsonString, SCADACommandEnvelope& outEnvelope, std::string& errorMsg);

    // Serializes a SCADACommandEnvelope to a JSON formatted string
    static std::string toJson(const SCADACommandEnvelope& envelope);

    // Parses a simple key=value or delimited string format
    static bool parseDelimited(const std::string& raw, SCADACommandEnvelope& outEnvelope);
};

} // namespace scada
