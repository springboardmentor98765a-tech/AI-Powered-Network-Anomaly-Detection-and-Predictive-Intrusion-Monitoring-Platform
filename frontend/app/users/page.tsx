"use client";

import React, { useEffect, useState } from "react";
import { Shield, Users as UsersIcon, FileText, Layers } from "lucide-react";
import AppShell from "@/components/AppShell";
import API from "@/services/api";
import type { AuditLogItem, RoleInfo, TeamInfo, User } from "@/types";

export default function UsersManagementPage() {
  const [tab, setTab] = useState<"users" | "teams" | "roles" | "audit">("users");
  const [users, setUsers] = useState<User[]>([]);
  const [teams, setTeams] = useState<TeamInfo[]>([]);
  const [roles, setRoles] = useState<RoleInfo[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [searchQuery, setSearchQuery] = useState("");

  const [newUser, setNewUser] = useState({
    full_name: "",
    username: "",
    email: "",
    password: "",
    role: "Security Analyst",
  });
  const [newTeam, setNewTeam] = useState({ team_name: "", description: "" });
  const [selectedMemberMap, setSelectedMemberMap] = useState<Record<number, string>>({});

  const loadAll = async () => {
    setError("");
    try {
      const [uRes, tRes, rRes, aRes] = await Promise.allSettled([
        API.get<User[]>("/api/users/"),
        API.get<TeamInfo[]>("/api/teams/"),
        API.get<RoleInfo[]>("/api/roles/"),
        API.get<AuditLogItem[]>("/api/audit/"),
      ]);
      if (uRes.status === "fulfilled") setUsers(uRes.value.data);
      if (tRes.status === "fulfilled") setTeams(tRes.value.data);
      if (rRes.status === "fulfilled") setRoles(rRes.value.data);
      if (aRes.status === "fulfilled") setAuditLogs(aRes.value.data);
      if (
        uRes.status === "rejected" &&
        tRes.status === "rejected" &&
        rRes.status === "rejected"
      ) {
        setError("Administrator or Team Lead permissions required for full User Management.");
      }
    } catch {
      setError("Unable to load user management data.");
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setMessage("");
    try {
      await API.post("/api/users/", {
        full_name: newUser.full_name,
        username: newUser.username,
        email: newUser.email,
        password: newUser.password,
        roles: [newUser.role],
      });
      setMessage("User created successfully.");
      setNewUser({
        full_name: "",
        username: "",
        email: "",
        password: "",
        role: "Security Analyst",
      });
      loadAll();
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Unable to create user."
      );
    }
  };

  const handleToggleStatus = async (u: User) => {
    setError("");
    setMessage("");
    try {
      await API.patch(`/api/users/${u.id}/status`, { is_active: !u.is_active });
      setMessage(`Updated ${u.username} status.`);
      loadAll();
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Unable to update status."
      );
    }
  };

  const handleCreateTeam = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setMessage("");
    try {
      await API.post("/api/teams/", newTeam);
      setMessage("Team created successfully.");
      setNewTeam({ team_name: "", description: "" });
      loadAll();
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Unable to create team."
      );
    }
  };

  const handleAssignMember = async (teamId: number) => {
    const uid = selectedMemberMap[teamId];
    if (!uid) return;
    setError("");
    setMessage("");
    try {
      await API.post(`/api/teams/${teamId}/members`, { user_id: Number(uid) });
      setMessage("Assigned member to team.");
      loadAll();
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Unable to assign member."
      );
    }
  };

  const filteredUsers = users.filter((u) => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      u.username.toLowerCase().includes(q) ||
      u.full_name.toLowerCase().includes(q) ||
      u.email.toLowerCase().includes(q)
    );
  });

  return (
    <AppShell searchQuery={searchQuery} onSearchChange={setSearchQuery}>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-2xl font-bold text-white">
              User, Role & Audit Management
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Module 1: RBAC governance, SOC team administration, and security audit trail
            </p>
          </div>
          <div className="flex items-center gap-2 text-xs">
            {[
              { id: "users", label: "Users", icon: UsersIcon },
              { id: "teams", label: "Teams", icon: Layers },
              { id: "roles", label: "Roles", icon: Shield },
              { id: "audit", label: "Audit Logs", icon: FileText },
            ].map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.id}
                  onClick={() =>
                    setTab(item.id as "users" | "teams" | "roles" | "audit")
                  }
                  className={`flex items-center gap-1.5 px-3 py-2 rounded-lg border font-medium ${
                    tab === item.id
                      ? "bg-cyan-500/20 text-cyan-300 border-cyan-500/40"
                      : "bg-slate-900 text-slate-400 border-slate-800 hover:text-white"
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  {item.label}
                </button>
              );
            })}
          </div>
        </div>

        {message && (
          <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300">
            {message}
          </div>
        )}
        {error && (
          <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
            {error}
          </div>
        )}

        {tab === "users" && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <div className="soc-card rounded-xl p-5">
              <h3 className="text-sm font-semibold text-white mb-3">
                Create Platform User
              </h3>
              <form onSubmit={handleCreateUser} className="space-y-3 text-xs">
                <input
                  placeholder="Full Name"
                  value={newUser.full_name}
                  onChange={(e) =>
                    setNewUser({ ...newUser, full_name: e.target.value })
                  }
                  required
                  className="w-full bg-slate-900 border border-slate-800 rounded px-3 py-2 text-slate-100"
                />
                <input
                  placeholder="Username"
                  value={newUser.username}
                  onChange={(e) =>
                    setNewUser({ ...newUser, username: e.target.value })
                  }
                  required
                  className="w-full bg-slate-900 border border-slate-800 rounded px-3 py-2 text-slate-100"
                />
                <input
                  type="email"
                  placeholder="Email"
                  value={newUser.email}
                  onChange={(e) =>
                    setNewUser({ ...newUser, email: e.target.value })
                  }
                  required
                  className="w-full bg-slate-900 border border-slate-800 rounded px-3 py-2 text-slate-100"
                />
                <input
                  type="password"
                  placeholder="Password (min 12 chars)"
                  value={newUser.password}
                  onChange={(e) =>
                    setNewUser({ ...newUser, password: e.target.value })
                  }
                  required
                  minLength={12}
                  className="w-full bg-slate-900 border border-slate-800 rounded px-3 py-2 text-slate-100"
                />
                <select
                  value={newUser.role}
                  onChange={(e) =>
                    setNewUser({ ...newUser, role: e.target.value })
                  }
                  className="w-full bg-slate-900 border border-slate-800 rounded px-3 py-2 text-slate-100"
                >
                  <option value="Security Analyst">Security Analyst</option>
                  <option value="Administrator">Administrator</option>
                  <option value="Team Lead">Team Lead</option>
                  <option value="VIEWER">VIEWER</option>
                </select>
                <button
                  type="submit"
                  className="w-full py-2 rounded bg-gradient-to-r from-cyan-500 to-blue-600 text-white font-semibold"
                >
                  Create User
                </button>
              </form>
            </div>

            <div className="soc-card rounded-xl p-5 lg:col-span-2 overflow-x-auto">
              <h3 className="text-sm font-semibold text-white mb-3">
                Registered Accounts ({filteredUsers.length})
              </h3>
              <table className="w-full text-left text-xs">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2 pr-3">Name</th>
                    <th className="py-2 pr-3">Username</th>
                    <th className="py-2 pr-3">Email</th>
                    <th className="py-2 pr-3">Roles</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {filteredUsers.map((u) => (
                    <tr key={u.id}>
                      <td className="py-2.5 pr-3 text-white font-medium">
                        {u.full_name}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-cyan-300">
                        {u.username}
                      </td>
                      <td className="py-2.5 pr-3 text-slate-400">{u.email}</td>
                      <td className="py-2.5 pr-3">{u.roles.join(", ")}</td>
                      <td className="py-2.5 pr-3">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                            u.is_active
                              ? "bg-emerald-500/15 text-emerald-300"
                              : "bg-rose-500/15 text-rose-300"
                          }`}
                        >
                          {u.is_active ? "Active" : "Inactive"}
                        </span>
                      </td>
                      <td className="py-2.5">
                        <button
                          onClick={() => handleToggleStatus(u)}
                          className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200"
                        >
                          {u.is_active ? "Deactivate" : "Activate"}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === "teams" && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <div className="soc-card rounded-xl p-5">
              <h3 className="text-sm font-semibold text-white mb-3">
                Create Security Team
              </h3>
              <form onSubmit={handleCreateTeam} className="space-y-3 text-xs">
                <input
                  placeholder="Team Name"
                  value={newTeam.team_name}
                  onChange={(e) =>
                    setNewTeam({ ...newTeam, team_name: e.target.value })
                  }
                  required
                  className="w-full bg-slate-900 border border-slate-800 rounded px-3 py-2 text-slate-100"
                />
                <textarea
                  placeholder="Description"
                  value={newTeam.description}
                  onChange={(e) =>
                    setNewTeam({ ...newTeam, description: e.target.value })
                  }
                  rows={3}
                  className="w-full bg-slate-900 border border-slate-800 rounded px-3 py-2 text-slate-100"
                />
                <button
                  type="submit"
                  className="w-full py-2 rounded bg-gradient-to-r from-cyan-500 to-blue-600 text-white font-semibold"
                >
                  Create Team
                </button>
              </form>
            </div>
            <div className="soc-card rounded-xl p-5 lg:col-span-2 space-y-3">
              <h3 className="text-sm font-semibold text-white">
                SOC Teams ({teams.length})
              </h3>
              {teams.map((t) => (
                <div
                  key={t.id}
                  className="p-3.5 rounded-lg bg-slate-900/80 border border-slate-800 text-xs space-y-2"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-white text-sm">
                      {t.team_name}
                    </span>
                    <span className="text-slate-400">
                      {t.members.length} member(s)
                    </span>
                  </div>
                  <p className="text-slate-400">{t.description || "No description"}</p>
                  <div className="flex flex-wrap gap-1.5">
                    {t.members.map((m) => (
                      <span
                        key={m.id}
                        className="px-2 py-0.5 rounded bg-slate-800 text-cyan-300"
                      >
                        {m.full_name} ({m.username})
                      </span>
                    ))}
                  </div>
                  <div className="flex items-center gap-2 pt-1">
                    <select
                      value={selectedMemberMap[t.id] || ""}
                      onChange={(e) =>
                        setSelectedMemberMap({
                          ...selectedMemberMap,
                          [t.id]: e.target.value,
                        })
                      }
                      className="bg-slate-950 border border-slate-800 rounded px-2.5 py-1 text-slate-200"
                    >
                      <option value="">Assign analyst or team lead...</option>
                      {users.map((u) => (
                        <option key={u.id} value={u.id}>
                          {u.full_name} ({u.roles.join(", ")})
                        </option>
                      ))}
                    </select>
                    <button
                      onClick={() => handleAssignMember(t.id)}
                      className="px-3 py-1 rounded bg-cyan-600 text-white font-semibold"
                    >
                      Assign
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {tab === "roles" && (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {roles.map((r) => (
              <div key={r.id} className="soc-card rounded-xl p-5 text-xs space-y-2">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-bold text-white">{r.role_name}</h3>
                  <span className="text-cyan-400">{r.users.length} users</span>
                </div>
                <p className="text-slate-400">{r.description}</p>
                <div className="pt-2 space-y-1">
                  {r.users.map((u) => (
                    <div
                      key={u.id}
                      className="px-2 py-1 rounded bg-slate-900/80 text-slate-300"
                    >
                      {u.full_name} ({u.username})
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}

        {tab === "audit" && (
          <div className="soc-card rounded-xl p-5 overflow-x-auto">
            <h3 className="text-sm font-semibold text-white mb-3">
              Security Audit Logs
            </h3>
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-3">ID</th>
                  <th className="py-2 pr-3">Action</th>
                  <th className="py-2 pr-3">Target</th>
                  <th className="py-2 pr-3">Actor ID</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {auditLogs.map((log) => (
                  <tr key={log.id}>
                    <td className="py-2 pr-3 text-slate-400">#{log.id}</td>
                    <td className="py-2 pr-3 font-semibold text-white">
                      {log.action}
                    </td>
                    <td className="py-2 pr-3 text-slate-300">
                      {log.target_type || "--"} {log.target_id ? `#${log.target_id}` : ""}
                    </td>
                    <td className="py-2 pr-3">{log.actor_user_id ?? "--"}</td>
                    <td className="py-2 pr-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                          log.status === "SUCCESS"
                            ? "bg-emerald-500/15 text-emerald-300"
                            : "bg-rose-500/15 text-rose-300"
                        }`}
                      >
                        {log.status}
                      </span>
                    </td>
                    <td className="py-2 text-slate-400">
                      {log.timestamp
                        ? new Date(log.timestamp).toLocaleString()
                        : "--"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </AppShell>
  );
}
