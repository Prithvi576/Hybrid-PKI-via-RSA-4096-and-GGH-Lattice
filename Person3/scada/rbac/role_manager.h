#pragma once

#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include "../command/command.h"

namespace scada {

class RoleManager {
public:
    RoleManager();

    // User-to-role assignment
    void assignRole(const std::string& userId, const std::string& role);
    std::string getUserRole(const std::string& userId) const;
    bool hasRole(const std::string& userId, const std::string& role) const;

    // Role permissions configuration
    void addRole(const std::string& role);
    void allowCategory(const std::string& role, CommandCategory category);
    bool isCategoryAllowed(const std::string& role, CommandCategory category) const;

    // Explicit command permission configuration
    void allowCommand(const std::string& role, const std::string& command);
    bool isCommandExplicitlyAllowed(const std::string& role, const std::string& command) const;

    // Available roles
    std::vector<std::string> getAllRoles() const;

private:
    std::unordered_map<std::string, std::string> userRoles;
    std::unordered_map<std::string, std::unordered_set<int>> roleCategories;
    std::unordered_map<std::string, std::unordered_set<std::string>> explicitCommands;

    void initializeDefaultRoles();
};

} // namespace scada
