def employee_code(user):
    """Display identifier; authorization always uses the database user ID."""
    prefixes = {"ADMINISTRATOR": "AD", "ENTERPRISE": "EP", "SOC_TEAM": "SO", "SECURITY_ANALYST": "AN"}
    return f"{prefixes[user.role.value]}{user.id:06d}"
