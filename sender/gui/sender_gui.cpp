#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>

#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include "http_bridge.hpp"
#include "../machines/machine_manager.hpp"
#include "../messaging/message_store.hpp"
#include "../storage/local_storage.hpp"

using namespace std;

namespace {

string getStoragePath() {
    char path[MAX_PATH]{};
    GetModuleFileNameA(nullptr, path, MAX_PATH);
    string exe_dir(path);
    auto last_sep = exe_dir.find_last_of("\\/");
    if (last_sep != string::npos) exe_dir = exe_dir.substr(0, last_sep);
    return exe_dir + "\\sender_data";
}

string findAssetsDir() {
    char path[MAX_PATH]{};
    GetModuleFileNameA(nullptr, path, MAX_PATH);
    string exe_dir(path);
    auto last_sep = exe_dir.find_last_of("\\/");
    if (last_sep != string::npos) exe_dir = exe_dir.substr(0, last_sep);

    vector<string> candidates = {
        exe_dir + "\\..\\sender\\ui",
        "sender\\ui",
        exe_dir + "\\ui",
        ".\\ui",
        exe_dir + "\\..\\..\\sender\\ui"
    };

    for (const auto& c : candidates) {
        string test_file = c + "\\index.html";
        DWORD attrib = GetFileAttributesA(test_file.c_str());
        if (attrib != INVALID_FILE_ATTRIBUTES && !(attrib & FILE_ATTRIBUTE_DIRECTORY)) {
            return c;
        }
    }
    return exe_dir + "\\ui";
}

string findEdgePath() {
    for (const char* variable : {"ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"}) {
        char directory[32768]{};
        const DWORD length = GetEnvironmentVariableA(variable, directory, sizeof(directory));
        if (length == 0 || length >= sizeof(directory)) continue;
        const string candidate = string(directory) + "\\Microsoft\\Edge\\Application\\msedge.exe";
        if (GetFileAttributesA(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) return candidate;
    }
    return "";
}

int runApp() {
    string storagePath = getStoragePath();
    sender::LocalStorage storage(storagePath);
    sender::MachineManager machines(storage);
    sender::MessageStore messages(storage);

    // Populate initial machines if list is empty
    if (machines.machines().empty()) {
        machines.addMachine("Local receiver", "127.0.0.1", 5020);
    }

    string assetsDir = findAssetsDir();
    sender::HttpBridge bridge(storage, machines, messages, assetsDir, 18443);
    if (!bridge.start()) {
        MessageBoxW(nullptr, L"Could not start sender on port 18443.", L"Sender", MB_OK | MB_ICONERROR);
        return 1;
    }

    string edgePath = findEdgePath();
    // Automated local smoke tests can keep the same backend alive without
    // depending on an Edge app-window process. Normal app launch is unchanged.
    if (GetEnvironmentVariableA("HAWK_SERVE_ONLY", nullptr, 0) > 0) {
        Sleep(INFINITE);
    }
    string url = bridge.rootUrl();
    string profileDir = storagePath + "\\web_profile";

    if (!edgePath.empty()) {
        // Launch Microsoft Edge in dedicated App Window Mode
        string cmdline = "\"" + edgePath + "\" --app=\"" + url + "\" --window-size=1280,840 --user-data-dir=\"" + profileDir + "\"";

        STARTUPINFOA si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};

        vector<char> cmdBuf(cmdline.begin(), cmdline.end());
        cmdBuf.push_back('\0');

        if (CreateProcessA(nullptr, cmdBuf.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, INFINITE);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        } else {
            ShellExecuteA(nullptr, "open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        }
    } else {
        ShellExecuteA(nullptr, "open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }

    bridge.stop();
    return 0;
}

}  // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    return runApp();
}

int main(int, char*[]) {
    return runApp();
}
