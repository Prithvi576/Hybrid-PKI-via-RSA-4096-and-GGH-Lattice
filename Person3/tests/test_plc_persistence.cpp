#include "scada/device/plc_simulator.h"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <chrono>

void check(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}

int main() {
    const auto dir = std::filesystem::temp_directory_path() /
        ("scada-state-test-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(dir);
    try {
        const auto file = dir / "plc.state";
        std::string message;
        {
            scada::PLCSimulator plc("PLC_01", file);
            check(plc.executeCommand("OPEN_VALVE", "", message), "open failed");
            check(plc.executeCommand("START_PUMP", "", message), "pump failed");
            check(plc.executeCommand("CONFIGURE_SYSTEM", "setting=\"quoted\"\nnext", message), "configure failed");
        }
        {
            scada::PLCSimulator plc("PLC_01", file);
            auto state = plc.getState();
            check(state.valveOpen && state.pumpRunning && state.pressurePsi == 45.0, "restart lost actuator state");
            check(state.commandsExecuted == 3, "restart lost command count");
            check(state.configuration.at("LAST_UPDATE_PARAMS") == "setting=\"quoted\"\nnext", "restart lost configuration");
            check(plc.executeCommand("STATUS", "", message) && plc.getState().commandsExecuted == 3, "status changed state");
            check(plc.executeCommand("EMERGENCY_STOP", "", message), "shutdown failed");
        }
        {
            scada::PLCSimulator plc("PLC_01", file);
            const auto state = plc.getState();
            check(state.systemShutdown && state.alarmActive && !state.valveOpen && !state.pumpRunning,
                  "restart lost shutdown/alarm state");
            check(state.commandsExecuted == 4, "shutdown count lost");
            plc.reset();
        }
        {
            scada::PLCSimulator plc("PLC_01", file);
            auto state = plc.getState();
            check(!state.valveOpen && !state.pumpRunning && state.pressurePsi == 14.7 && state.commandsExecuted == 0, "reset not persisted");
            check(state.configuration.at("CYCLE_TIME_MS") == "100", "reset lost defaults");
        }
        bool rejected = false;
        try { scada::PLCSimulator wrongDevice("PLC_02", file); } catch (const std::exception&) { rejected = true; }
        check(rejected, "wrong device state accepted");
        std::ofstream(file, std::ios::trunc) << "broken state";
        rejected = false;
        try { scada::PLCSimulator corrupt("PLC_01", file); } catch (const std::exception&) { rejected = true; }
        check(rejected, "corrupt state silently reset");
        {
            const auto blocked = dir / "blocked";
            scada::PLCSimulator plc("PLC_01", blocked / "state");
            std::ofstream(blocked) << "not a directory";
            check(!plc.executeCommand("OPEN_VALVE", "", message), "failed persistence reported success");
            check(!plc.getState().valveOpen && plc.getState().commandsExecuted == 0, "failed persistence changed memory");
        }
        {
            const auto durable = dir / "durable.state";
            scada::PLCSimulator plc("PLC_01", durable);
            check(plc.executeCommand("OPEN_VALVE", "", message), "initial save failed");
            // Block replacement while retaining the previous committed file.
            std::filesystem::create_directory(dir / "durable.state.tmp");
            check(!plc.executeCommand("CLOSE_VALVE", "", message), "failed replacement reported success");
            scada::PLCSimulator restored("PLC_01", durable);
            check(restored.getState().valveOpen && plc.getState().valveOpen, "failed replacement lost previous commit");
            bool resetFailed = false;
            try { plc.reset(); } catch (const std::exception&) { resetFailed = true; }
            check(resetFailed && plc.getState().valveOpen, "failed reset changed state");
        }
        std::filesystem::remove_all(dir);
        std::cout << "PLC restart, reset, corruption, ownership and write failure checks passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        std::filesystem::remove_all(dir);
        return 1;
    }
}
