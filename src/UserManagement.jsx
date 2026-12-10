import { useEffect, useState } from "react";

const API_BASE = "http://127.0.0.1:8000";

const FALLBACK_ROLES = [
  {
    id: 1,
    role_name: "Administrator",
    description: "User management, role administration, and privileged system access",
  },
  {
    id: 2,
    role_name: "Team Lead",
    description: "Leads SOC analysts, reviews anomaly classifications, and manages incidents",
  },
  {
    id: 3,
    role_name: "Security Analyst",
    description: "Network monitoring and security analysis",
  },
  {
    id: 4,
    role_name: "Viewer",
    description: "Read-only access to permitted dashboard data",
  },
];

export default function UserManagement({ token, currentUser }) {
  const [users, setUsers] = useState([]);
  const [roles, setRoles] = useState([]);
  const [teams, setTeams] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [selectedRoles, setSelectedRoles] = useState({});
  const [newTeamName, setNewTeamName] = useState("");
  const [newTeamDescription, setNewTeamDescription] = useState("");
  const [selectedMemberByTeam, setSelectedMemberByTeam] = useState({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [updatingUserId, setUpdatingUserId] = useState(null);
  const [teamBusy, setTeamBusy] = useState(false);
  const [activeTab, setActiveTab] = useState("users");

  async function loadManagementData() {
    setLoading(true);
    setError("");
    setMessage("");

    try {
      const headers = {
        Authorization: `Bearer ${token}`,
      };

      const [usersResponse, rolesResponse, teamsResponse, auditResponse] =
        await Promise.all([
          fetch(`${API_BASE}/api/users`, { headers }),
          fetch(`${API_BASE}/api/roles`, { headers }),
          fetch(`${API_BASE}/api/teams`, { headers }),
          fetch(`${API_BASE}/api/audit-logs?limit=100`, { headers }),
        ]);

      const usersData = await usersResponse.json();
      if (!usersResponse.ok) {
        throw new Error(usersData.detail || "Unable to load users.");
      }

      const normalizedUsers = Array.isArray(usersData)
        ? usersData
        : usersData.users || [];
      setUsers(normalizedUsers);

      const initialRoles = {};
      normalizedUsers.forEach((user) => {
        initialRoles[user.id] = user.role;
      });
      setSelectedRoles(initialRoles);

      if (rolesResponse.ok) {
        const rolesData = await rolesResponse.json();
        const list = Array.isArray(rolesData) ? rolesData : rolesData.roles || [];
        setRoles(list.length > 0 ? list : FALLBACK_ROLES);
      } else {
        setRoles(FALLBACK_ROLES);
      }

      if (teamsResponse.ok) {
        const teamsData = await teamsResponse.json();
        setTeams(Array.isArray(teamsData) ? teamsData : []);
      }

      if (auditResponse.ok) {
        const auditData = await auditResponse.json();
        const logsList = Array.isArray(auditData)
          ? auditData
          : auditData.logs || [];
        setAuditLogs(logsList);
      }
    } catch (err) {
      setError(err.message || "User management request failed.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (token) {
      loadManagementData();
    } else {
      setError("Authentication token is missing.");
      setLoading(false);
    }
  }, [token]);

  function handleRoleChange(userId, role) {
    setSelectedRoles((previous) => ({
      ...previous,
      [userId]: role,
    }));

    setMessage("");
    setError("");
  }

  async function updateRole(user) {
    const newRole = selectedRoles[user.id];

    if (!newRole || newRole === user.role) {
      setMessage("No role changes to save.");
      return;
    }

    if (user.id === currentUser?.id) {
      setError("You cannot change your own role.");
      return;
    }

    setUpdatingUserId(user.id);
    setError("");
    setMessage("");

    try {
      const response = await fetch(`${API_BASE}/api/users/${user.id}`, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          role: newRole,
        }),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Unable to update user role.");
      }

      const updatedUser = data.user || data;
      setMessage(
        `Role updated for ${updatedUser.email}: ${updatedUser.role}`
      );

      await loadManagementData();
    } catch (err) {
      setError(err.message || "Role update failed.");
    } finally {
      setUpdatingUserId(null);
    }
  }

  async function handleCreateTeam(event) {
    event.preventDefault();
    if (!newTeamName.trim()) return;

    setTeamBusy(true);
    setError("");
    setMessage("");

    try {
      const response = await fetch(`${API_BASE}/api/teams`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          team_name: newTeamName.trim(),
          description: newTeamDescription.trim(),
        }),
      });

      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail || "Unable to create team.");
      }

      setNewTeamName("");
      setNewTeamDescription("");
      setMessage(`Team created: ${data.team_name}`);
      await loadManagementData();
    } catch (err) {
      setError(err.message || "Team creation failed.");
    } finally {
      setTeamBusy(false);
    }
  }

  async function handleAssignMember(teamId) {
    const userId = Number(selectedMemberByTeam[teamId]);
    if (!userId) {
      setError("Select a user before assigning to a team.");
      return;
    }

    setTeamBusy(true);
    setError("");
    setMessage("");

    try {
      const response = await fetch(`${API_BASE}/api/teams/${teamId}/members`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ user_id: userId }),
      });

      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail || "Unable to assign member.");
      }

      setMessage(`Assigned ${data.user?.email || "user"} to team.`);
      await loadManagementData();
    } catch (err) {
      setError(err.message || "Member assignment failed.");
    } finally {
      setTeamBusy(false);
    }
  }

  async function handleRemoveMember(teamId, userId) {
    setTeamBusy(true);
    setError("");
    setMessage("");

    try {
      const response = await fetch(
        `${API_BASE}/api/teams/${teamId}/members/${userId}`,
        {
          method: "DELETE",
          headers: {
            Authorization: `Bearer ${token}`,
          },
        }
      );

      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail || "Unable to remove member.");
      }

      setMessage("Removed member from team.");
      await loadManagementData();
    } catch (err) {
      setError(err.message || "Member removal failed.");
    } finally {
      setTeamBusy(false);
    }
  }

  return (
    <div>
      <header className="ns-header">
        <div>
          <h1>User Management</h1>
          <p>
            Manage registered accounts, roles, teams, and audit logs
          </p>
        </div>

        <div className="ns-header-right">
          <span className="ns-live-badge">
            <span className="ns-live-dot"></span>
            ADMINISTRATION
          </span>

          <button
            className="ns-refresh-button"
            onClick={loadManagementData}
            disabled={loading}
          >
            {loading ? "Loading..." : "↻ Refresh"}
          </button>
        </div>
      </header>

      <section className="ns-welcome">
        <div>
          <h2>Access Control Center</h2>
          <p>
            Review registered users, assign role permissions, organize SOC
            teams, and inspect security audit events across NetShield AI.
          </p>
        </div>

        <div className="ns-welcome-icon">♙</div>
      </section>

      <section className="ns-metrics">
        <div className="ns-card">
          <div className="ns-card-top">
            <span>Total Users</span>
            <span className="ns-card-icon">♙</span>
          </div>
          <h2>{users.length}</h2>
          <p>Registered accounts</p>
        </div>

        <div className="ns-card">
          <div className="ns-card-top">
            <span>Available Roles</span>
            <span className="ns-card-icon">◇</span>
          </div>
          <h2>{roles.length}</h2>
          <p>Configured access levels</p>
        </div>

        <div className="ns-card">
          <div className="ns-card-top">
            <span>SOC Teams</span>
            <span className="ns-card-icon">🛡</span>
          </div>
          <h2>{teams.length}</h2>
          <p>Active operational teams</p>
        </div>

        <div className="ns-card">
          <div className="ns-card-top">
            <span>Audit Events</span>
            <span className="ns-card-icon">⌁</span>
          </div>
          <h2>{auditLogs.length}</h2>
          <p>Recorded security actions</p>
        </div>
      </section>

      <div className="ns-tab-bar">
        <button
          type="button"
          className={activeTab === "users" ? "ns-tab ns-tab-active" : "ns-tab"}
          onClick={() => setActiveTab("users")}
        >
          Users
        </button>

        <button
          type="button"
          className={activeTab === "roles" ? "ns-tab ns-tab-active" : "ns-tab"}
          onClick={() => setActiveTab("roles")}
        >
          Roles
        </button>

        <button
          type="button"
          className={activeTab === "teams" ? "ns-tab ns-tab-active" : "ns-tab"}
          onClick={() => setActiveTab("teams")}
        >
          Teams
        </button>

        <button
          type="button"
          className={activeTab === "audit" ? "ns-tab ns-tab-active" : "ns-tab"}
          onClick={() => setActiveTab("audit")}
        >
          Audit Logs
        </button>
      </div>

      {error && <div className="ns-error-message">{error}</div>}
      {message && <div className="ns-user-message">{message}</div>}

      {activeTab === "users" && (
        <section className="ns-panel">
          <div className="ns-panel-header">
            <div>
              <h2>Registered Users</h2>
              <p>Review accounts and update their assigned roles</p>
            </div>

            <span className="ns-status-badge ns-status-connected">
              {loading ? "Loading" : `${users.length} Users`}
            </span>
          </div>

          {loading ? (
            <p className="ns-empty-message">Loading registered users...</p>
          ) : users.length === 0 ? (
            <p className="ns-empty-message">No registered users were found.</p>
          ) : (
            <div className="ns-table-wrapper">
              <table className="ns-table">
                <thead>
                  <tr>
                    <th>User ID</th>
                    <th>Email Address</th>
                    <th>Current Role</th>
                    <th>Assign Role</th>
                    <th>Action</th>
                  </tr>
                </thead>

                <tbody>
                  {users.map((user) => {
                    const isCurrentUser = user.id === currentUser?.id;
                    const hasChanged = selectedRoles[user.id] !== user.role;

                    return (
                      <tr key={user.id}>
                        <td>{user.id}</td>
                        <td>{user.email}</td>

                        <td>
                          <span
                            className={
                              user.role === "Administrator"
                                ? "ns-status-badge ns-status-connected"
                                : "ns-status-badge ns-status-waiting"
                            }
                          >
                            {user.role}
                          </span>
                        </td>

                        <td>
                          <select
                            value={selectedRoles[user.id] || user.role}
                            onChange={(event) =>
                              handleRoleChange(user.id, event.target.value)
                            }
                            disabled={isCurrentUser}
                            aria-label={`Assign role for ${user.email}`}
                            className="ns-user-role-select"
                          >
                            {roles.map((roleObj) => {
                              const roleName =
                                typeof roleObj === "string"
                                  ? roleObj
                                  : roleObj.role_name;
                              return (
                                <option key={roleName} value={roleName}>
                                  {roleName}
                                </option>
                              );
                            })}
                          </select>
                        </td>

                        <td>
                          <button
                            className="ns-refresh-button"
                            disabled={
                              isCurrentUser ||
                              !hasChanged ||
                              updatingUserId === user.id
                            }
                            onClick={() => updateRole(user)}
                          >
                            {updatingUserId === user.id
                              ? "Saving..."
                              : isCurrentUser
                              ? "Your Account"
                              : "Save"}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {activeTab === "roles" && (
        <section className="ns-panel">
          <div className="ns-panel-header">
            <div>
              <h2>Role Permissions</h2>
              <p>Current access levels configured in NetShield AI</p>
            </div>
          </div>

          <div className="ns-table-wrapper">
            <table className="ns-table">
              <thead>
                <tr>
                  <th>Role</th>
                  <th>Access Description</th>
                </tr>
              </thead>

              <tbody>
                {(roles.length > 0 ? roles : FALLBACK_ROLES).map((roleObj) => {
                  const roleName =
                    typeof roleObj === "string" ? roleObj : roleObj.role_name;
                  const desc =
                    typeof roleObj === "string"
                      ? "Configured NetShield AI role"
                      : roleObj.description;
                  return (
                    <tr key={roleName}>
                      <td>{roleName}</td>
                      <td>{desc}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {activeTab === "teams" && (
        <section className="ns-panel">
          <div className="ns-panel-header">
            <div>
              <h2>SOC Teams & Membership</h2>
              <p>Create teams and assign registered users</p>
            </div>

            <span className="ns-status-badge ns-status-connected">
              {teams.length} Teams
            </span>
          </div>

          <form
            onSubmit={handleCreateTeam}
            style={{
              display: "flex",
              gap: "12px",
              flexWrap: "wrap",
              marginBottom: "18px",
            }}
          >
            <input
              type="text"
              placeholder="Team name (e.g., Tier-1 SOC)"
              value={newTeamName}
              onChange={(e) => setNewTeamName(e.target.value)}
              className="ns-user-role-select"
              required
            />
            <input
              type="text"
              placeholder="Team description"
              value={newTeamDescription}
              onChange={(e) => setNewTeamDescription(e.target.value)}
              className="ns-user-role-select"
            />
            <button
              type="submit"
              className="ns-refresh-button"
              disabled={teamBusy}
            >
              {teamBusy ? "Saving..." : "+ Create Team"}
            </button>
          </form>

          {teams.length === 0 ? (
            <p className="ns-empty-message">No teams created yet.</p>
          ) : (
            <div className="ns-table-wrapper">
              <table className="ns-table">
                <thead>
                  <tr>
                    <th>Team</th>
                    <th>Description</th>
                    <th>Members</th>
                    <th>Assign Member</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {teams.map((team) => (
                    <tr key={team.id}>
                      <td>{team.team_name}</td>
                      <td>{team.description || "-"}</td>
                      <td>
                        {(team.members || []).length === 0 ? (
                          <span>None</span>
                        ) : (
                          (team.members || []).map((m) => (
                            <span
                              key={m.id}
                              style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: "6px",
                                marginRight: "8px",
                                marginBottom: "4px",
                              }}
                            >
                              {m.email} ({m.role})
                              <button
                                type="button"
                                onClick={() => handleRemoveMember(team.id, m.id)}
                                disabled={teamBusy}
                                title="Remove member"
                              >
                                ×
                              </button>
                            </span>
                          ))
                        )}
                      </td>
                      <td>
                        <select
                          value={selectedMemberByTeam[team.id] || ""}
                          onChange={(e) =>
                            setSelectedMemberByTeam((prev) => ({
                              ...prev,
                              [team.id]: e.target.value,
                            }))
                          }
                          className="ns-user-role-select"
                        >
                          <option value="">Select user...</option>
                          {users.map((u) => (
                            <option key={u.id} value={u.id}>
                              {u.email} ({u.role})
                            </option>
                          ))}
                        </select>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="ns-refresh-button"
                          onClick={() => handleAssignMember(team.id)}
                          disabled={teamBusy}
                        >
                          Assign
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {activeTab === "audit" && (
        <section className="ns-panel">
          <div className="ns-panel-header">
            <div>
              <h2>Audit Logs</h2>
              <p>Authentication, role assignment, and team events</p>
            </div>

            <span className="ns-status-badge ns-status-connected">
              {auditLogs.length} Events
            </span>
          </div>

          {auditLogs.length === 0 ? (
            <p className="ns-empty-message">No audit log entries found.</p>
          ) : (
            <div className="ns-table-wrapper">
              <table className="ns-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Target</th>
                    <th>Status</th>
                    <th>Details</th>
                    <th>Timestamp</th>
                  </tr>
                </thead>
                <tbody>
                  {auditLogs.map((log) => (
                    <tr key={log.id}>
                      <td>{log.id}</td>
                      <td>{log.actor_user_id ?? "System"}</td>
                      <td>{log.action}</td>
                      <td>
                        {log.target_type || "-"}:{log.target_id || "-"}
                      </td>
                      <td>{log.status}</td>
                      <td>{log.details || "-"}</td>
                      <td>{log.timestamp || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      <footer className="ns-footer">
        <span>NetShield AI</span>
        <span>User and Role Administration</span>
      </footer>
    </div>
  );
}