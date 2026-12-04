#pragma once
#include <filesystem>
#include <stdexcept>
#include <string>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace local_state {
inline void writeAtomic(const std::filesystem::path& path, const std::string& data) {
    if (data.size() > 1024 * 1024) throw std::runtime_error("State exceeds storage limit");
    if (!path.parent_path().empty()) std::filesystem::create_directories(path.parent_path());
    auto temp = path;
    temp += L".tmp";
    HANDLE file = CreateFileW(temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) throw std::runtime_error("Cannot write state file: " + path.string());
    DWORD written = 0;
    const bool flushed = WriteFile(file, data.data(), static_cast<DWORD>(data.size()), &written, nullptr)
        && written == data.size() && FlushFileBuffers(file);
    const bool closed = CloseHandle(file) != 0;
    if (!flushed || !closed || !MoveFileExW(temp.c_str(), path.c_str(),
                                           MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(temp.c_str());
        throw std::runtime_error("Cannot commit state file: " + path.string());
    }
}
}
