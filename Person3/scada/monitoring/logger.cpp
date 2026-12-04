#include "logger.h"
#include <fstream>
#include <iostream>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>

using namespace std;

namespace scada {

Logger::Logger(const string& logFilePath, bool logToConsole)
    : logFilePath_(logFilePath), logToConsole_(logToConsole) {
}

Logger::~Logger() = default;

string Logger::getTimestampString() const {
    auto now = chrono::system_clock::now();
    std::time_t timeNow = chrono::system_clock::to_time_t(now);
    std::tm tmStruct{};
#if defined(_WIN32)
    localtime_s(&tmStruct, &timeNow);
#else
    localtime_r(&timeNow, &tmStruct);
#endif
    ostringstream oss;
    oss << setfill('0')
        << setw(2) << tmStruct.tm_hour << ":"
        << setw(2) << tmStruct.tm_min << ":"
        << setw(2) << tmStruct.tm_sec;
    return oss.str();
}

void Logger::writeEntry(const string& levelStr, const string& message, bool isRawEvent) {
    lock_guard<mutex> lock(mutex_);
    string timestamp = getTimestampString();
    string formatted;

    if (isRawEvent) {
        formatted = "[" + timestamp + "] " + message;
    } else {
        formatted = "[" + timestamp + "] [" + levelStr + "] " + message;
    }

    if (logToConsole_) {
        cout << formatted << endl;
    }

    if (!logFilePath_.empty()) {
        ofstream file(logFilePath_, ios::app);
        if (file.is_open()) {
            file << formatted << "\n";
        }
    }
}

void Logger::info(const string& message) {
    writeEntry("INFO", message);
}

void Logger::warning(const string& message) {
    writeEntry("WARNING", message);
}

void Logger::alert(const string& message) {
    writeEntry("ALERT", message);
}

void Logger::critical(const string& message) {
    writeEntry("CRITICAL", message);
}

void Logger::logEvent(const string& message) {
    writeEntry("", message, true);
}

void Logger::logAlert(const string& message) {
    writeEntry("", message, true);
}

void Logger::setLogFilePath(const string& path) {
    lock_guard<mutex> lock(mutex_);
    logFilePath_ = path;
}

void Logger::setConsoleOutput(bool enabled) {
    lock_guard<mutex> lock(mutex_);
    logToConsole_ = enabled;
}

} // namespace scada
