#include "role_manager.h"
#include <algorithm>

using namespace std;

namespace scada {

namespace {
string toLower(string str) {
    std::transform(str.begin(), str.end(), str.begin(), ::tolower);
    return str;
}
}

RoleManager::RoleManager() {
    initializeDefaultRoles();
}

void RoleManager::initializeDefaultRoles() {
    // 1. Viewer role
    addRole("viewer");
    allowCategory("viewer", CommandCategory::READ);
    allowCommand("viewer", "STATUS");
    allowCommand("viewer", "READ_STATUS");
    allowCommand("viewer", "READ_SENSORS");
    allowCommand("viewer", "READ_TELEMETRY");

    // 2. Operator role
    addRole("operator");
    allowCategory("operator", CommandCategory::READ);
    allowCategory("operator", CommandCategory::NORMAL_COMMAND);
    allowCommand("operator", "STATUS");
    allowCommand("operator", "READ_STATUS");
    allowCommand("operator", "OPEN_VALVE");
    allowCommand("operator", "CLOSE_VALVE");
    allowCommand("operator", "START_PUMP");
    allowCommand("operator", "STOP_PUMP");

    // 3. Engineer role
    addRole("engineer");
    allowCategory("engineer", CommandCategory::READ);
    allowCategory("engineer", CommandCategory::NORMAL_COMMAND);
    allowCategory("engineer", CommandCategory::CRITICAL_COMMAND);
    allowCategory("engineer", CommandCategory::CONFIGURATION);
    allowCommand("engineer", "STATUS");
    allowCommand("engineer", "READ_STATUS");
    allowCommand("engineer", "OPEN_VALVE");
    allowCommand("engineer", "CLOSE_VALVE");
    allowCommand("engineer", "START_PUMP");
    allowCommand("engineer", "STOP_PUMP");
    allowCommand("engineer", "SHUTDOWN_PLANT");
    allowCommand("engineer", "EMERGENCY_STOP");
    allowCommand("engineer", "RESET_ALARM");
    allowCommand("engineer", "CONFIGURE_SYSTEM");

    // 4. Admin role
    addRole("admin");
    allowCategory("admin", CommandCategory::READ);
    allowCategory("admin", CommandCategory::NORMAL_COMMAND);
    allowCategory("admin", CommandCategory::CRITICAL_COMMAND);
    allowCategory("admin", CommandCategory::CONFIGURATION);
    allowCommand("admin", "*");

    // Default user assignments
    assignRole("operator01", "operator");
    assignRole("Operator_A", "operator");
    assignRole("engineer01", "engineer");
    assignRole("Engineer_B", "engineer");
    assignRole("admin01", "admin");
    assignRole("Admin_C", "admin");
}

void RoleManager::assignRole(const string& userId, const string& role) {
    userRoles[userId] = toLower(role);
}

string RoleManager::getUserRole(const string& userId) const {
    auto it = userRoles.find(userId);
    if (it != userRoles.end()) {
        return it->second;
    }
    return "";
}

bool RoleManager::hasRole(const string& userId, const string& role) const {
    string userRole = getUserRole(userId);
    return !userRole.empty() && userRole == toLower(role);
}

void RoleManager::addRole(const string& role) {
    string r = toLower(role);
    if (roleCategories.find(r) == roleCategories.end()) {
        roleCategories[r] = std::unordered_set<int>{};
        explicitCommands[r] = std::unordered_set<string>{};
    }
}

void RoleManager::allowCategory(const string& role, CommandCategory category) {
    string r = toLower(role);
    addRole(r);
    roleCategories[r].insert(static_cast<int>(category));
}

bool RoleManager::isCategoryAllowed(const string& role, CommandCategory category) const {
    string r = toLower(role);
    auto it = roleCategories.find(r);
    if (it == roleCategories.end()) {
        return false;
    }
    return it->second.find(static_cast<int>(category)) != it->second.end();
}

void RoleManager::allowCommand(const string& role, const string& command) {
    string r = toLower(role);
    addRole(r);
    explicitCommands[r].insert(command);
}

bool RoleManager::isCommandExplicitlyAllowed(const string& role, const string& command) const {
    string r = toLower(role);
    auto it = explicitCommands.find(r);
    if (it == explicitCommands.end()) {
        return false;
    }
    if (it->second.find("*") != it->second.end()) {
        return true;
    }
    return it->second.find(command) != it->second.end();
}

vector<string> RoleManager::getAllRoles() const {
    vector<string> roles;
    for (const auto& pair : roleCategories) {
        roles.push_back(pair.first);
    }
    return roles;
}

} // namespace scada
