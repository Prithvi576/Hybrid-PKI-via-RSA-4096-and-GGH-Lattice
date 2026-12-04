#pragma once

#include "role_manager.h"
#include <string>
#include <memory>

namespace scada {

struct AccessResult {
    bool allowed = false;
    std::string role;
    std::string command;
    std::string reason;
};

class AccessControl {
public:
    AccessControl();
    explicit AccessControl(std::shared_ptr<RoleManager> roleManager);

    // Checks permission for role and command
    bool isAuthorized(const std::string& role, const std::string& command) const;

    // Checks permission with detailed result explanation
    AccessResult checkAccess(const std::string& role, const std::string& command) const;

    // Checks permission based on userId
    AccessResult checkUserAccess(const std::string& userId, const std::string& command) const;

    // Policy loading from JSON file
    bool loadPolicyFromFile(const std::string& policyFilePath, std::string& errorMsg);

    // Access to underlying role manager
    std::shared_ptr<RoleManager> getRoleManager() const { return roleManager; }

private:
    std::shared_ptr<RoleManager> roleManager;
};

} // namespace scada
