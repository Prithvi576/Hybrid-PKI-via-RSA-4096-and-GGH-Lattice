#include "RBAC.h"

using namespace std;

RBAC::RBAC() {

    // Viewer permissions
    addPermission("viewer", "STATUS");
    addPermission("viewer", "READ_STATUS");

    // Operator permissions
    addPermission("operator", "STATUS");
    addPermission("operator", "READ_STATUS");
    addPermission("operator", "OPEN_VALVE");
    addPermission("operator", "CLOSE_VALVE");
    addPermission("operator", "START_PUMP");
    addPermission("operator", "STOP_PUMP");

    // Engineer permissions
    addPermission("engineer", "STATUS");
    addPermission("engineer", "READ_STATUS");
    addPermission("engineer", "START_PUMP");
    addPermission("engineer", "STOP_PUMP");
    addPermission("engineer", "RESET_ALARM");
    addPermission("engineer", "CONFIGURE_SYSTEM");

    // Admin has access to everything.
    addPermission("admin", "*");
}

bool RBAC::isAuthorized(const string& role,
                        const string& command) const {

    auto roleIt = permissions.find(role);

    if (roleIt == permissions.end()) {
        return false;
    }

    const auto& rolePermissions = roleIt->second;

    if (rolePermissions.count("*")) {
        return true;
    }

    return rolePermissions.count(command) > 0;
}

void RBAC::addPermission(const string& role,
                         const string& command) {

    permissions[role].insert(command);
}
