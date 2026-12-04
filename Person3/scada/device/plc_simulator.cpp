#include "plc_simulator.h"
#include <sstream>
#include <algorithm>
#include <fstream>
#include <iomanip>
#include <limits>
#include <cmath>
#include <stdexcept>
#include <locale>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "../../../common/atomic_state_file.hpp"

using namespace std;

namespace scada {

namespace {
PLCState defaultState() {
    PLCState state;
    state.configuration = {{"MODE", "AUTOMATIC"}, {"CYCLE_TIME_MS", "100"},
                           {"MAX_PRESSURE_PSI", "150"}};
    return state;
}
}

PLCSimulator::PLCSimulator(const string& deviceId,
                         const filesystem::path& stateFile)
    : deviceId_(deviceId), stateFile_(stateFile), state_(defaultState()) {
    if (stateFile_.empty() || !filesystem::exists(stateFile_)) return;
    if (!filesystem::is_regular_file(stateFile_) ||
        filesystem::file_size(stateFile_) > 1024 * 1024)
        throw runtime_error("Invalid PLC state file: " + stateFile_.string());
    ifstream in(stateFile_, ios::binary);
    in.imbue(std::locale::classic());
    string magic, savedDevice;
    unsigned version = 0;
    size_t entries = 0;
    PLCState saved;
    in >> magic >> version >> quoted(savedDevice)
       >> saved.valveOpen >> saved.pumpRunning >> saved.systemShutdown >> saved.alarmActive
       >> saved.tankLevel >> saved.pressurePsi >> saved.commandsExecuted >> entries;
    if (!in || magic != "SCADA_PLC_STATE" || version != 1 || savedDevice != deviceId_ ||
        entries > 128 || !std::isfinite(saved.tankLevel) || saved.tankLevel < 0 ||
        saved.tankLevel > 100 || !std::isfinite(saved.pressurePsi) || saved.pressurePsi < 0)
        throw runtime_error("Invalid or incompatible PLC state: " + stateFile_.string());
    for (size_t i = 0; i < entries; ++i) {
        string key, value;
        in >> quoted(key) >> quoted(value);
        if (!in || key.empty() || !saved.configuration.emplace(key, value).second)
            throw runtime_error("Invalid PLC configuration in: " + stateFile_.string());
    }
    in >> std::ws;
    if (!in.eof() || !saved.configuration.count("MODE") ||
        !saved.configuration.count("CYCLE_TIME_MS") || !saved.configuration.count("MAX_PRESSURE_PSI"))
        throw runtime_error("Incomplete PLC state: " + stateFile_.string());
    state_ = std::move(saved);
}

void PLCSimulator::saveState(const PLCState& state) const {
    if (stateFile_.empty()) return;
    ostringstream out;
    out.imbue(std::locale::classic());
    out << "SCADA_PLC_STATE 1\n" << quoted(deviceId_) << '\n'
        << state.valveOpen << ' ' << state.pumpRunning << ' ' << state.systemShutdown << ' ' << state.alarmActive << '\n'
        << setprecision(numeric_limits<double>::max_digits10)
        << state.tankLevel << ' ' << state.pressurePsi << ' ' << state.commandsExecuted << '\n'
        << state.configuration.size() << '\n';
    for (const auto& entry : state.configuration)
        out << quoted(entry.first) << ' ' << quoted(entry.second) << '\n';
    const auto data = out.str();
    local_state::writeAtomic(stateFile_, data);
}

bool PLCSimulator::executeCommand(
    const string& command,
    const string& parameters,
    string& resultMessage
) {
    lock_guard<mutex> lock(mutex_);

    string cmd = command;
    std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::toupper);

    if (cmd == "STATUS" || cmd == "READ_STATUS" || cmd == "READ_SENSORS" || cmd == "READ_TELEMETRY") {
        resultMessage = "PLC Telemetry: Valve=" + string(state_.valveOpen ? "OPEN" : "CLOSED") +
                        ", Pump=" + string(state_.pumpRunning ? "RUNNING" : "STOPPED") +
                        ", Pressure=" + to_string(state_.pressurePsi) + " PSI" +
                        ", Alarms=" + string(state_.alarmActive ? "ACTIVE" : "NONE");
        return true;
    }

    PLCState next = state_;
    if (cmd == "OPEN_VALVE") {
        next.valveOpen = true;
        next.pressurePsi = 45.0;
        next.commandsExecuted++;
        resultMessage = "PLC: Valve #1 set to OPEN. Pressure adjusted to 45.0 PSI.";
    }

    else if (cmd == "CLOSE_VALVE") {
        next.valveOpen = false;
        next.pressurePsi = 14.7;
        next.commandsExecuted++;
        resultMessage = "PLC: Valve #1 set to CLOSED. Pressure stabilized at 14.7 PSI.";
    }

    else if (cmd == "START_PUMP") {
        next.pumpRunning = true;
        next.commandsExecuted++;
        resultMessage = "PLC: Main Feed Pump started. Status = RUNNING.";
    }

    else if (cmd == "STOP_PUMP") {
        next.pumpRunning = false;
        next.commandsExecuted++;
        resultMessage = "PLC: Main Feed Pump stopped. Status = STOPPED.";
    }

    else if (cmd == "SHUTDOWN_PLANT" || cmd == "EMERGENCY_STOP") {
        next.systemShutdown = true;
        next.pumpRunning = false;
        next.valveOpen = false;
        next.alarmActive = true;
        next.commandsExecuted++;
        resultMessage = "PLC: EMERGENCY SHUTDOWN EXECUTED. All valves isolated, pumps tripped, alarm active.";
    }

    else if (cmd == "RESET_ALARM") {
        next.alarmActive = false;
        next.systemShutdown = false;
        next.commandsExecuted++;
        resultMessage = "PLC: Alarms cleared. System interlocks reset to ready state.";
    }

    else if (cmd == "CONFIGURE_SYSTEM") {
        if (!parameters.empty()) {
            next.configuration["LAST_UPDATE_PARAMS"] = parameters;
        }
        next.configuration["CONFIG_VERSION"] = "v2.1";
        next.commandsExecuted++;
        resultMessage = "PLC: System configuration updated successfully. Config Version: v2.1.";
    }

    else {
        resultMessage = "PLC: Unrecognized command '" + command + "' received.";
        return false;
    }
    try {
        saveState(next);
    } catch (const exception& e) {
        resultMessage = string("PLC: State save failed: ") + e.what();
        return false;
    }
    state_ = std::move(next);
    return true;
}

PLCState PLCSimulator::getState() const {
    lock_guard<mutex> lock(mutex_);
    return state_;
}

string PLCSimulator::getStatusString() const {
    lock_guard<mutex> lock(mutex_);
    ostringstream oss;
    oss << "[" << deviceId_ << " Status] "
        << "Valve: " << (state_.valveOpen ? "OPEN" : "CLOSED") << " | "
        << "Pump: " << (state_.pumpRunning ? "RUNNING" : "STOPPED") << " | "
        << "Plant State: " << (state_.systemShutdown ? "SHUTDOWN" : "ONLINE") << " | "
        << "Alarms: " << (state_.alarmActive ? "ACTIVE" : "CLEAR") << " | "
        << "Pressure: " << state_.pressurePsi << " PSI | "
        << "Total Executed: " << state_.commandsExecuted;
    return oss.str();
}

void PLCSimulator::reset() {
    lock_guard<mutex> lock(mutex_);
    auto next = defaultState();
    saveState(next);
    state_ = std::move(next);
}

} // namespace scada
