#include "command_parser.h"
#include <sstream>
#include <iomanip>
#include <cctype>

using namespace std;

namespace scada {

namespace {

// Simple robust string extractors for JSON without external dependencies
string extractString(const string& json, const string& key) {
    string pattern = "\"" + key + "\"";
    size_t pos = json.find(pattern);
    if (pos == string::npos) return "";

    pos += pattern.length();
    while (pos < json.length() && (json[pos] == ' ' || json[pos] == ':' || json[pos] == '\t')) {
        pos++;
    }
    if (pos >= json.length() || json[pos] != '\"') return "";
    pos++; // skip opening quote

    size_t endPos = pos;
    while (endPos < json.length() && json[endPos] != '\"') {
        if (json[endPos] == '\\' && endPos + 1 < json.length()) {
            endPos += 2;
        } else {
            endPos++;
        }
    }
    return json.substr(pos, endPos - pos);
}

uint64_t extractUInt64(const string& json, const string& key, uint64_t defaultValue = 0) {
    string pattern = "\"" + key + "\"";
    size_t pos = json.find(pattern);
    if (pos == string::npos) return defaultValue;

    pos += pattern.length();
    while (pos < json.length() && (json[pos] == ' ' || json[pos] == ':' || json[pos] == '\t')) {
        pos++;
    }
    if (pos >= json.length()) return defaultValue;

    // Could be quoted or unquoted number
    bool isQuoted = (json[pos] == '\"');
    if (isQuoted) pos++;

    string numStr;
    while (pos < json.length() && (std::isdigit(static_cast<unsigned char>(json[pos])))) {
        numStr += json[pos++];
    }
    if (numStr.empty()) return defaultValue;
    try {
        return std::stoull(numStr);
    } catch (...) {
        return defaultValue;
    }
}

string bytesToHex(const vector<unsigned char>& bytes) {
    ostringstream oss;
    for (unsigned char b : bytes) {
        oss << hex << setw(2) << setfill('0') << static_cast<int>(b);
    }
    return oss.str();
}

vector<unsigned char> hexToBytes(const string& hex) {
    vector<unsigned char> bytes;
    for (size_t i = 0; i + 1 < hex.length(); i += 2) {
        string byteString = hex.substr(i, 2);
        try {
            unsigned char byte = static_cast<unsigned char>(std::stoul(byteString, nullptr, 16));
            bytes.push_back(byte);
        } catch (...) {
            break;
        }
    }
    return bytes;
}

} // namespace

bool CommandParser::parseJson(const string& jsonString, SCADACommandEnvelope& outEnvelope, string& errorMsg) {
    if (jsonString.empty()) {
        errorMsg = "Empty JSON payload";
        return false;
    }

    string cmd = extractString(jsonString, "command");
    if (cmd.empty()) {
        errorMsg = "Missing 'command' field in JSON";
        return false;
    }

    outEnvelope.command = cmd;
    outEnvelope.userId = extractString(jsonString, "userId");
    if (outEnvelope.userId.empty()) {
        outEnvelope.userId = extractString(jsonString, "user_id");
    }

    outEnvelope.role = extractString(jsonString, "role");
    outEnvelope.targetDevice = extractString(jsonString, "targetDevice");
    if (outEnvelope.targetDevice.empty()) {
        outEnvelope.targetDevice = extractString(jsonString, "target_device");
    }
    if (outEnvelope.targetDevice.empty()) {
        outEnvelope.targetDevice = "PLC_01";
    }

    outEnvelope.timestampUtc = extractString(jsonString, "timestamp_utc");
    outEnvelope.timestamp = extractUInt64(jsonString, "timestamp");
    outEnvelope.sequence = extractUInt64(jsonString, "sequence");

    outEnvelope.certificatePath = extractString(jsonString, "certificate");
    if (outEnvelope.certificatePath.empty()) {
        outEnvelope.certificatePath = extractString(jsonString, "certificate_path");
    }

    string rsaHex = extractString(jsonString, "rsa_signature");
    if (!rsaHex.empty()) {
        outEnvelope.rsaSignature = hexToBytes(rsaHex);
    }

    // Parameters
    outEnvelope.parameters = extractString(jsonString, "parameters");

    return true;
}

string CommandParser::toJson(const SCADACommandEnvelope& envelope) {
    ostringstream oss;
    oss << "{\n"
        << "  \"command\": \"" << envelope.command << "\",\n"
        << "  \"userId\": \"" << envelope.userId << "\",\n"
        << "  \"role\": \"" << envelope.role << "\",\n"
        << "  \"timestamp\": " << envelope.timestamp << ",\n"
        << "  \"timestamp_utc\": \"" << envelope.timestampUtc << "\",\n"
        << "  \"sequence\": " << envelope.sequence << ",\n"
        << "  \"targetDevice\": \"" << envelope.targetDevice << "\",\n"
        << "  \"certificate\": \"" << envelope.certificatePath << "\",\n"
        << "  \"rsa_signature\": \"" << bytesToHex(envelope.rsaSignature) << "\",\n"
        << "  \"ggh_signature_dim\": " << envelope.gghSignature.lattice_point.size() << "\n"
        << "}";
    return oss.str();
}

bool CommandParser::parseDelimited(const string& raw, SCADACommandEnvelope& outEnvelope) {
    // Delimited: command|timestamp|sequence
    istringstream iss(raw);
    string part;
    if (std::getline(iss, part, '|')) {
        outEnvelope.command = part;
    } else {
        return false;
    }
    if (std::getline(iss, part, '|')) {
        try {
            outEnvelope.timestamp = std::stoull(part);
            outEnvelope.timestampUtc = part;
        } catch (...) {
            outEnvelope.timestampUtc = part;
        }
    }
    if (std::getline(iss, part, '|')) {
        try {
            outEnvelope.sequence = std::stoull(part);
        } catch (...) {
            outEnvelope.sequence = 0;
        }
    }
    return true;
}

} // namespace scada
