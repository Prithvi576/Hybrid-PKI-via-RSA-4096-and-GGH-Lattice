#pragma once

#include <string>
#include <map>
#include <cstdint>
#include <mutex>
#include <filesystem>

namespace scada {

struct PLCState {
    bool valveOpen = false;
    bool pumpRunning = false;
    bool systemShutdown = false;
    bool alarmActive = false;
    double tankLevel = 50.0;       // Percentage (0 - 100%)
    double pressurePsi = 14.7;     // Atmospheric
    std::map<std::string, std::string> configuration;
    std::uint64_t commandsExecuted = 0;
};

class PLCSimulator {
public:
    // Empty path keeps isolated test simulators in memory. The receiver supplies
    // a stable local path so committed state survives process restarts.
    explicit PLCSimulator(const std::string& deviceId = "PLC_01",
                          const std::filesystem::path& stateFile = {});

    // Executes an authorized SCADA command
    bool executeCommand(
        const std::string& command,
        const std::string& parameters,
        std::string& resultMessage
    );

    // Queries current PLC telemetry / status
    PLCState getState() const;
    std::string getStatusString() const;
    std::string getDeviceId() const { return deviceId_; }

    void reset();

private:
    std::string deviceId_;
    std::filesystem::path stateFile_;
    void saveState(const PLCState& state) const;
    mutable std::mutex mutex_;
    PLCState state_;
};

} // namespace scada
