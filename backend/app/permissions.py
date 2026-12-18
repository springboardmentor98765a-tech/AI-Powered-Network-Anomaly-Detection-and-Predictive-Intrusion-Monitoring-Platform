# Which actions each role is allowed to perform.
# This is the "permission matrix" shown on the Role and Permission page.

ROLE_PERMISSIONS = {
    "administrator": [
        "Manage users (create, update, activate/deactivate)",
        "Assign roles",
        "Create and manage teams",
        "View audit logs",
        "Start and stop network monitoring",
        "View packet collection, traffic, protocol and visualization pages",
        "Manage platform settings",
    ],
    "security_analyst": [
        "Start and stop network monitoring (packet collection)",
        "View traffic monitoring, protocol analysis and traffic visualization",
        "Inspect captured packet metadata and export it",
        "Review unusual-traffic indicators",
        "View own profile and teams",
    ],
    "team_lead": [
        "View network monitoring pages (read-only)",
        "View team activity and team dashboards",
        "Oversee assigned analysts",
        "Add or remove members in teams",
        "Assign and review incidents",
        "View audit logs",
    ],
}