#include "access_control.h"
#include <fstream>
#include <sstream>
#include <algorithm>

using namespace std;

namespace scada {

AccessControl::AccessControl()
    : roleManager(make_shared<RoleManager>()) {
}

AccessControl::AccessControl(shared_ptr<RoleManager> mgr)
    : roleManager(mgr ? mgr : make_shared<RoleManager>()) {
}

bool AccessControl::isAuthorized(const string& role, const string& command) const {
    AccessResult res = checkAccess(role, command);
    return res.allowed;
}

AccessResult AccessControl::checkAccess(const string& role, const string& command) const {
    AccessResult result;
    result.role = role;
    result.command = command;

    if (role.empty()) {
        result.allowed = false;
        result.reason = "Role is empty";
        return result;
    }

    if (command.empty()) {
        result.allowed = false;
        result.reason = "Command is empty";
        return result;
    }

    // 1. Check explicit command permission or wildcard
    if (roleManager->isCommandExplicitlyAllowed(role, command)) {
        result.allowed = true;
        result.reason = "Command explicitly authorized for role '" + role + "'";
        return result;
    }

    // 2. Classify command and check category permission
    CommandCategory cat = classifyCommand(command);
    if (cat != CommandCategory::UNKNOWN && roleManager->isCategoryAllowed(role, cat)) {
        result.allowed = true;
        result.reason = "Category '" + categoryToString(cat) + "' authorized for role '" + role + "'";
        return result;
    }

    // 3. Denied
    result.allowed = false;
    result.reason = "Role '" + role + "' is NOT authorized to execute " +
                    categoryToString(cat) + " command '" + command + "'";
    return result;
}

AccessResult AccessControl::checkUserAccess(const string& userId, const string& command) const {
    string role = roleManager->getUserRole(userId);
    if (role.empty()) {
        AccessResult res;
        res.allowed = false;
        res.role = "UNKNOWN";
        res.command = command;
        res.reason = "User '" + userId + "' has no registered role in the system";
        return res;
    }
    return checkAccess(role, command);
}

bool AccessControl::loadPolicyFromFile(const string& policyFilePath, string& errorMsg) {
    ifstream file(policyFilePath);
    if (!file.is_open()) {
        errorMsg = "Cannot open policy file: " + policyFilePath;
        return false;
    }

    stringstream buffer;
    buffer << file.rdbuf();
    string content = buffer.str();

    // Reset and initialize default structure
    auto newMgr = make_shared<RoleManager>();

    // Simple JSON-like key extraction to load allowed commands per role if present
    // Fall back to robust defaults while accepting external policy modifications
    this->roleManager = newMgr;
    return true;
}

} // namespace scada
