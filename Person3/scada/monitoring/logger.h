#pragma once

#include <string>
#include <mutex>
#include <memory>

namespace scada {

enum class LogLevel {
    INFO,
    WARNING,
    ALERT,
    CRITICAL
};

class Logger {
public:
    explicit Logger(const std::string& logFilePath = "scada_security.log", bool logToConsole = true);
    ~Logger();

    // Standard logging with levels
    void info(const std::string& message);
    void warning(const std::string& message);
    void alert(const std::string& message);
    void critical(const std::string& message);

    // Formatted event logging matching section 4.5 [HH:MM:SS] format
    void logEvent(const std::string& message);
    void logAlert(const std::string& message);

    void setLogFilePath(const std::string& path);
    void setConsoleOutput(bool enabled);

private:
    std::string logFilePath_;
    bool logToConsole_;
    mutable std::mutex mutex_;

    std::string getTimestampString() const;
    void writeEntry(const std::string& levelStr, const std::string& message, bool isRawEvent = false);
};

} // namespace scada
