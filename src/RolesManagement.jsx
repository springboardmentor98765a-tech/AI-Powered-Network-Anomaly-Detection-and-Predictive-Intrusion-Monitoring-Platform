
import { useEffect, useState } from "react";
import "./RolesManagement.css";

const API_BASE = "http://127.0.0.1:8000";

function getRoleName(role) {
  if (typeof role === "string") {
    return role;
  }

  return role?.name || role?.role || role?.role_name || "Unassigned";
}

function getUserRole(user) {
  if (typeof user.role === "string") {
    return user.role;
  }

  if (user.role && typeof user.role === "object") {
    return getRoleName(user.role);
  }

  return user.role_name || "Unassigned";
}

function getRoleDescription(roleName) {
  const name = roleName.toLowerCase();

  if (name.includes("administrator")) {
    return "System administration and user management";
  }

  if (name.includes("analyst")) {
    return "Network monitoring and security analysis";
  }

  if (name.includes("viewer")) {
    return "Read-only access to security information";
  }

  return "Assigned system access role";
}

function RolesManagement({ token }) {
  const [roles, setRoles] = useState([]);
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    async function loadData() {
      try {
        setLoading(true);
        setError("");

        const headers = {
          Authorization: `Bearer ${token}`,
        };

        const [rolesResponse, usersResponse] = await Promise.all([
          fetch(`${API_BASE}/api/admin/roles`, { headers }),
          fetch(`${API_BASE}/api/admin/users`, { headers }),
        ]);

        if (!rolesResponse.ok || !usersResponse.ok) {
          throw new Error(
            "Unable to load roles or users. Check your administrator access."
          );
        }

        const rolesData = await rolesResponse.json();
        const usersData = await usersResponse.json();

        setRoles(
          Array.isArray(rolesData)
            ? rolesData
            : rolesData.roles || []
        );

        setUsers(
          Array.isArray(usersData)
            ? usersData
            : usersData.users || []
        );
      } catch (err) {
        setError(err.message || "Failed to load role information.");
      } finally {
        setLoading(false);
      }
    }

    if (token) {
      loadData();
    } else {
      setError("Authentication required. Please log in again.");
      setLoading(false);
    }
  }, [token]);

  if (loading) {
    return (
      <div className="ns-roles-state">
        <div className="ns-roles-loader" />
        <p>Loading role information...</p>
      </div>
    );
  }

  if (error) {
    return (
      <div className="ns-roles-state ns-roles-error">
        <h3>Unable to load Roles Management</h3>
        <p>{error}</p>
      </div>
    );
  }

  return (
    <div className="ns-roles-page">
      <div className="ns-roles-header">
        <div>
          <p className="ns-roles-eyebrow">ACCESS CONTROL</p>
          <h2>Roles Management</h2>
          <p>
            Manage system roles and review user role assignments.
          </p>
        </div>

        <div className="ns-roles-status">
          <span className="ns-roles-status-dot" />
          Access Control
        </div>
      </div>

      <div className="ns-roles-summary">
        <div className="ns-roles-summary-card">
          <span>Total Roles</span>
          <strong>{roles.length}</strong>
          <small>Available system roles</small>
        </div>

        <div className="ns-roles-summary-card">
          <span>Total Users</span>
          <strong>{users.length}</strong>
          <small>Registered accounts</small>
        </div>

        <div className="ns-roles-summary-card">
          <span>Assigned Users</span>
          <strong>
            {
              users.filter(
                (user) => getUserRole(user) !== "Unassigned"
              ).length
            }
          </strong>
          <small>Users with a role</small>
        </div>
      </div>

      <section className="ns-roles-section">
        <div className="ns-roles-section-header">
          <div>
            <h3>Available Roles</h3>
            <p>System access levels</p>
          </div>

          <span className="ns-roles-count">
            {roles.length} roles
          </span>
        </div>

        <div className="ns-roles-grid">
          {roles.map((role, index) => {
            const roleName = getRoleName(role);

            const assignedUsers = users.filter(
              (user) =>
                getUserRole(user).toLowerCase() ===
                roleName.toLowerCase()
            ).length;

            return (
              <div
                className="ns-role-card"
                key={role.id || roleName || index}
              >
                <div className="ns-role-card-top">
                  <div className="ns-role-icon">
                    {roleName.toLowerCase().includes("admin")
                      ? "A"
                      : roleName.toLowerCase().includes("analyst")
                      ? "S"
                      : "V"}
                  </div>

                  <span className="ns-role-badge">
                    Active
                  </span>
                </div>

                <h4>{roleName}</h4>

                <p className="ns-role-description">
                  {getRoleDescription(roleName)}
                </p>

                <div className="ns-role-card-footer">
                  <span>Assigned users</span>
                  <strong>{assignedUsers}</strong>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      <section className="ns-roles-section">
        <div className="ns-roles-section-header">
          <div>
            <h3>User Role Assignments</h3>
            <p>Users and their assigned access levels</p>
          </div>

          <span className="ns-roles-count">
            {users.length} users
          </span>
        </div>

        <div className="ns-roles-table-wrapper">
          <table className="ns-roles-table">
            <thead>
              <tr>
                <th>User</th>
                <th>Role</th>
                <th>Account ID</th>
                <th>Status</th>
              </tr>
            </thead>

            <tbody>
              {users.map((user) => {
                const roleName = getUserRole(user);

                return (
                  <tr key={user.id}>
                    <td>
                      <div className="ns-role-user">
                        <div className="ns-role-avatar">
                          {(user.email || "U")
                            .charAt(0)
                            .toUpperCase()}
                        </div>

                        <span>{user.email || "Unknown user"}</span>
                      </div>
                    </td>

                    <td>
                      <span className="ns-role-assignment">
                        {roleName}
                      </span>
                    </td>

                    <td>#{user.id}</td>

                    <td>
                      <span className="ns-role-user-status">
                        Active
                      </span>
                    </td>
                  </tr>
                );
              })}

              {users.length === 0 && (
                <tr>
                  <td colSpan="4" className="ns-roles-empty">
                    No users found.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

export default RolesManagement;
