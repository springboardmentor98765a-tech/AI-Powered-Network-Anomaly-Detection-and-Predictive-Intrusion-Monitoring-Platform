import React, { useEffect, useState } from "react";
import "./TeamManagement.css";

const API_URL =
  import.meta.env.VITE_API_URL ||
  "http://localhost:8000";

const emptyForm = {
  name: "",
  description: "",
  organization_name: ""
};

export default function TeamManagement({ user }) {

  const isAdmin = user?.role === "ADMINISTRATOR";

  const [teams, setTeams] = useState([]);
  const [summary, setSummary] = useState({});
  const [organizations, setOrganizations] = useState([]);

  const [selectedTeam, setSelectedTeam] = useState(null);
  const [availableUsers, setAvailableUsers] = useState([]);
  const [selectedUser, setSelectedUser] = useState("");

  const [form, setForm] = useState(emptyForm);
  const [showForm, setShowForm] = useState(false);
  const [editingTeam, setEditingTeam] = useState(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const api = async (path, method = "GET", body) => {

    const response = await fetch(`${API_URL}${path}`, {
      method,
      credentials: "include",
      headers: {
        "Content-Type": "application/json"
      },
      ...(body !== undefined
        ? { body: JSON.stringify(body) }
        : {})
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(
        typeof data.detail === "string"
          ? data.detail
          : JSON.stringify(data.detail || "Request failed.")
      );
    }

    return data;
  };

  const loadTeams = async () => {

    const [teamData, summaryData] = await Promise.all([
      api("/teams"),
      api("/teams/summary")
    ]);

    setTeams(teamData.records);
    setSummary(summaryData);

    if (isAdmin) {
      setOrganizations(
        await api("/teams/organizations")
      );
    }
  };

  const loadTeamDetails = async (teamId) => {

    const data = await api(`/teams/${teamId}`);

    setSelectedTeam(data);
    setSelectedUser("");

    if (isAdmin) {

      const users = await api(
        `/teams/${teamId}/available-users`
      );

      setAvailableUsers(users);

    } else {

      setAvailableUsers([]);

    }
  };

  const execute = async (operation) => {

    setLoading(true);
    setError("");
    setMessage("");

    try {

      await operation();

    } catch (err) {

      setError(err.message);

    } finally {

      setLoading(false);

    }
  };

  useEffect(() => {

    execute(loadTeams);

  }, [user?.id, user?.role]);

  const openCreateForm = () => {

    setEditingTeam(null);
    setForm(emptyForm);
    setShowForm(true);
    setError("");
    setMessage("");
  };

  const openEditForm = (team) => {

    setEditingTeam(team);

    setForm({
      name: team.name,
      description: team.description || "",
      organization_name: team.organization_name
    });

    setShowForm(true);
    setError("");
    setMessage("");
  };

  const saveTeam = async (event) => {

    event.preventDefault();

    await execute(async () => {

      let savedTeam;

      if (editingTeam) {

        savedTeam = await api(
          `/teams/${editingTeam.id}`,
          "PATCH",
          {
            name: form.name,
            description: form.description
          }
        );

      } else {

        savedTeam = await api(
          "/teams",
          "POST",
          form
        );
      }

      setShowForm(false);
      setEditingTeam(null);
      setForm(emptyForm);

      await loadTeams();
      await loadTeamDetails(savedTeam.id);

      setMessage("Team saved successfully.");
    });
  };

  const assignMember = async () => {

    if (!selectedUser || !selectedTeam) return;

    await execute(async () => {

      await api(
        `/teams/${selectedTeam.id}/members`,
        "POST",
        {
          user_id: Number(selectedUser)
        }
      );

      await loadTeams();
      await loadTeamDetails(selectedTeam.id);

      setMessage("Team member assigned successfully.");
    });
  };

  const removeMember = async (member) => {

    if (!window.confirm(
      `Remove ${member.full_name} from this team?`
    )) return;

    await execute(async () => {

      await api(
        `/teams/${selectedTeam.id}/members/${member.user_id}`,
        "DELETE"
      );

      await loadTeams();
      await loadTeamDetails(selectedTeam.id);

      setMessage("Team member removed successfully.");
    });
  };

  const assignLeader = async (userId) => {

    await execute(async () => {

      await api(
        `/teams/${selectedTeam.id}/leader`,
        "PATCH",
        {
          user_id: userId
        }
      );

      await loadTeams();
      await loadTeamDetails(selectedTeam.id);

      setMessage("Team leader updated successfully.");
    });
  };

  const changeTeamStatus = async (team) => {

    const action = team.is_active
      ? "Deactivate"
      : "Activate";

    if (!window.confirm(
      `${action} ${team.name}?`
    )) return;

    await execute(async () => {

      await api(
        `/teams/${team.id}/status`,
        "PATCH",
        {
          is_active: !team.is_active
        }
      );

      await loadTeams();

      if (selectedTeam?.id === team.id) {

        await loadTeamDetails(team.id);

      }

      setMessage("Team status updated successfully.");
    });
  };

  return (

    <section className="tm-container">

      <div className="tm-header">

        <div>

          <h2>Team Management</h2>

          <p>
            Manage security operations teams,
            members and team leadership.
          </p>

        </div>

        {isAdmin && (

          <button
            disabled={loading}
            onClick={openCreateForm}
          >
            + Create Team
          </button>

        )}

      </div>

      {!isAdmin && (

        <div className="tm-info">
          Read-only access · Teams are displayed
          according to your role and organization.
        </div>

      )}

      {error && (
        <div className="tm-error">{error}</div>
      )}

      {message && (
        <div className="tm-success">{message}</div>
      )}

      {loading && (
        <div className="tm-info">Processing request...</div>
      )}

      <div className="tm-cards">

        <div className="tm-card">
          <span>Total Teams</span>
          <strong>{summary.total_teams ?? 0}</strong>
        </div>

        <div className="tm-card">
          <span>Active Teams</span>
          <strong>{summary.active_teams ?? 0}</strong>
        </div>

        <div className="tm-card">
          <span>Inactive Teams</span>
          <strong>{summary.inactive_teams ?? 0}</strong>
        </div>

        <div className="tm-card">
          <span>Active Memberships</span>
          <strong>
            {summary.total_active_memberships ?? 0}
          </strong>
        </div>

      </div>

      {showForm && isAdmin && (

        <form
          className="tm-panel"
          onSubmit={saveTeam}
        >

          <h3>
            {editingTeam ? "Edit Team" : "Create Team"}
          </h3>

          <div className="tm-form-grid">

            <label>

              Team Name

              <input
                required
                minLength={2}
                maxLength={150}
                value={form.name}
                disabled={loading}
                onChange={(e) =>
                  setForm({
                    ...form,
                    name: e.target.value
                  })
                }
                placeholder="Enter team name"
              />

            </label>

            <label>

              Organization

              <select
                required
                disabled={!!editingTeam || loading}
                value={form.organization_name}
                onChange={(e) =>
                  setForm({
                    ...form,
                    organization_name: e.target.value
                  })
                }
              >

                <option value="">
                  Select organization
                </option>

                {organizations.map((organization) => (

                  <option
                    key={organization}
                    value={organization}
                  >
                    {organization}
                  </option>

                ))}

              </select>

            </label>

          </div>

          <label>

            Description

            <textarea
              rows={3}
              maxLength={2000}
              value={form.description}
              disabled={loading}
              onChange={(e) =>
                setForm({
                  ...form,
                  description: e.target.value
                })
              }
              placeholder="Enter team description"
            />

          </label>

          <div className="tm-actions">

            <button
              type="submit"
              disabled={loading}
            >
              Save Team
            </button>

            <button
              type="button"
              className="tm-secondary"
              disabled={loading}
              onClick={() => setShowForm(false)}
            >
              Cancel
            </button>

          </div>

        </form>

      )}

      <div className="tm-panel">

        <h3>Security Teams</h3>

        <div className="tm-table-wrapper">

          <table className="tm-table">

            <thead>

              <tr>
                <th>Team ID</th>
                <th>Team Name</th>
                <th>Organization</th>
                <th>Team Leader</th>
                <th>Members</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>

            </thead>

            <tbody>

              {teams.map((team) => (

                <tr key={team.id}>

                  <td>{team.id}</td>

                  <td>{team.name}</td>

                  <td>{team.organization_name}</td>

                  <td>
                    {team.leader_name || "Not assigned"}
                  </td>

                  <td>{team.member_count}</td>

                  <td>

                    <span className={
                      team.is_active
                        ? "tm-badge active"
                        : "tm-badge inactive"
                    }>

                      {team.is_active
                        ? "ACTIVE"
                        : "INACTIVE"}

                    </span>

                  </td>

                  <td>

                    <div className="tm-actions">

                      <button
                        disabled={loading}
                        onClick={() =>
                          execute(() =>
                            loadTeamDetails(team.id)
                          )
                        }
                      >
                        View
                      </button>

                      {isAdmin && (

                        <>

                          <button
                            className="tm-secondary"
                            disabled={loading}
                            onClick={() =>
                              openEditForm(team)
                            }
                          >
                            Edit
                          </button>

                          <button
                            className={
                              team.is_active
                                ? "tm-danger"
                                : "tm-secondary"
                            }
                            disabled={loading}
                            onClick={() =>
                              changeTeamStatus(team)
                            }
                          >

                            {team.is_active
                              ? "Deactivate"
                              : "Activate"}

                          </button>

                        </>

                      )}

                    </div>

                  </td>

                </tr>

              ))}

              {teams.length === 0 && (

                <tr>
                  <td colSpan={7}>
                    No accessible teams found.
                  </td>
                </tr>

              )}

            </tbody>

          </table>

        </div>

      </div>

      {selectedTeam && (

        <div className="tm-panel">

          <div className="tm-header">

            <div>

              <h3>{selectedTeam.name}</h3>

              <p>
                {selectedTeam.description ||
                  "No description provided."}
              </p>

              <p>
                Organization: {selectedTeam.organization_name}
              </p>

              <p>
                Team Leader: {
                  selectedTeam.leader_name ||
                  "Not assigned"
                }
              </p>

            </div>

            <button
              className="tm-secondary"
              disabled={loading}
              onClick={() => setSelectedTeam(null)}
            >
              Close
            </button>

          </div>

          {isAdmin && selectedTeam.is_active && (

            <div className="tm-member-controls">

              <select
                value={selectedUser}
                disabled={loading}
                onChange={(e) =>
                  setSelectedUser(e.target.value)
                }
              >

                <option value="">
                  Select eligible member
                </option>

                {availableUsers.map((account) => (

                  <option
                    key={account.id}
                    value={account.id}
                  >
                    {account.full_name} — {account.role}
                  </option>

                ))}

              </select>

              <button
                disabled={!selectedUser || loading}
                onClick={assignMember}
              >
                + Assign Member
              </button>

              {selectedTeam.leader_id && (

                <button
                  className="tm-secondary"
                  disabled={loading}
                  onClick={() => assignLeader(null)}
                >
                  Clear Team Leader
                </button>

              )}

            </div>

          )}

          <h3>Team Members</h3>

          <div className="tm-table-wrapper">

            <table className="tm-table">

              <thead>

                <tr>
                  <th>User ID</th>
                  <th>Full Name</th>
                  <th>Email</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Leadership</th>
                  {isAdmin && <th>Actions</th>}
                </tr>

              </thead>

              <tbody>

                {selectedTeam.members.map((member) => (

                  <tr key={member.user_id}>

                    <td>{member.user_id}</td>

                    <td>{member.full_name}</td>

                    <td>{member.email}</td>

                    <td>
                      {member.role.replaceAll("_", " ")}
                    </td>

                    <td>

                      <span className={
                        member.is_active
                          ? "tm-badge active"
                          : "tm-badge inactive"
                      }>

                        {member.is_active
                          ? "ACTIVE"
                          : "INACTIVE"}

                      </span>

                    </td>

                    <td>

                      {selectedTeam.leader_id ===
                        member.user_id
                        ? "Team Leader"
                        : "Member"}

                    </td>

                    {isAdmin && (

                      <td>

                        <div className="tm-actions">

                          {member.is_active &&
                            selectedTeam.is_active &&
                            selectedTeam.leader_id !==
                              member.user_id && (

                              <button
                                disabled={loading}
                                onClick={() =>
                                  assignLeader(member.user_id)
                                }
                              >
                                Make Leader
                              </button>

                          )}

                          <button
                            className="tm-danger"
                            disabled={loading}
                            onClick={() =>
                              removeMember(member)
                            }
                          >
                            Remove
                          </button>

                        </div>

                      </td>

                    )}

                  </tr>

                ))}

                {selectedTeam.members.length === 0 && (

                  <tr>

                    <td colSpan={isAdmin ? 7 : 6}>
                      No team members assigned.
                    </td>

                  </tr>

                )}

              </tbody>

            </table>

          </div>

        </div>

      )}

    </section>

  );
}