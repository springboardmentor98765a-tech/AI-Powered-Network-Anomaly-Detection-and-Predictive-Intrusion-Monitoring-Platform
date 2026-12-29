import React, { useEffect, useState } from "react";

import {
  Users,
  UserCheck,
  UserX,
  Shield,
  Search,
  RefreshCw,
  ChevronLeft,
  ChevronRight
} from "lucide-react";

import "./UserManagement.css";

const API_BASE = (import.meta.env.VITE_API_URL || "http://localhost:8000");

const ROLE_LABELS = {
  SECURITY_ANALYST: "Security Analyst",
  SOC_TEAM: "SOC Team",
  ENTERPRISE: "Enterprise",
  ADMINISTRATOR: "Administrator"
};

export default function UserManagement({ user }) {

  const [summary, setSummary] = useState(null);
  const [records, setRecords] = useState([]);

  const [search, setSearch] = useState("");
  const [role, setRole] = useState("");
  const [status, setStatus] = useState("");

  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [totalRecords, setTotalRecords] = useState(0);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [busy, setBusy] = useState(false);

  const pageSize = 10;

  // ==========================================
  // API REQUEST HANDLER
  // ==========================================

  async function apiRequest(path, options = {}) {

    const response = await fetch(
      `${API_BASE}${path}`,
      {
        ...options,
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...options.headers
        }
      }
    );

    const data = await response.json();

    if (!response.ok) {
      throw new Error(
        typeof data.detail === "string"
          ? data.detail
          : "Request failed."
      );
    }

    return data;
  }

  // ==========================================
  // LOAD USER MANAGEMENT DATA
  // ==========================================

  async function loadUsers() {

    setLoading(true);
    setError("");

    try {

      const params = new URLSearchParams({
        page: String(page),
        page_size: String(pageSize)
      });

      if (search.trim()) {
        params.set("search", search.trim());
      }

      if (role) {
        params.set("role", role);
      }

      if (status !== "") {
        params.set("is_active", status);
      }

      const [summaryData, userData] = await Promise.all([
        apiRequest("/admin/users/summary"),
        apiRequest(`/admin/users?${params.toString()}`)
      ]);

      setSummary(summaryData);
      setRecords(userData.records || []);
      setTotalPages(Math.max(1, userData.total_pages || 1));
      setTotalRecords(userData.total_records || 0);

    } catch (err) {

      setError(err.message);

    } finally {

      setLoading(false);
    }
  }

  useEffect(() => {

    const timer = setTimeout(() => {
      loadUsers();
    }, 300);

    return () => clearTimeout(timer);

  }, [page, search, role, status]);

  // ==========================================
  // CHANGE USER ROLE
  // ==========================================

  async function changeRole(target, newRole) {

    if (newRole === target.role) {
      return;
    }

    const confirmed = window.confirm(
      `Change ${target.full_name}'s role to ${ROLE_LABELS[newRole]}?`
    );

    if (!confirmed) {
      return;
    }

    setBusy(true);
    setError("");
    setSuccess("");

    try {

      await apiRequest(
        `/admin/users/${target.id}/role`,
        {
          method: "PATCH",
          body: JSON.stringify({
            role: newRole
          })
        }
      );

      setSuccess("User role updated successfully.");

      await loadUsers();

    } catch (err) {

      setError(err.message);

    } finally {

      setBusy(false);
    }
  }

  // ==========================================
  // ACTIVATE / DEACTIVATE USER
  // ==========================================

  async function changeStatus(target) {

    const newStatus = !target.is_active;

    const action = newStatus
      ? "activate"
      : "deactivate";

    const confirmed = window.confirm(
      `Are you sure you want to ${action} ${target.full_name}?`
    );

    if (!confirmed) {
      return;
    }

    setBusy(true);
    setError("");
    setSuccess("");

    try {

      await apiRequest(
        `/admin/users/${target.id}/status`,
        {
          method: "PATCH",
          body: JSON.stringify({
            is_active: newStatus
          })
        }
      );

      setSuccess(
        newStatus
          ? "User activated successfully."
          : "User deactivated successfully."
      );

      await loadUsers();

    } catch (err) {

      setError(err.message);

    } finally {

      setBusy(false);
    }
  }

  // ==========================================
  // RESET FILTERS
  // ==========================================

  function resetFilters() {

    setSearch("");
    setRole("");
    setStatus("");
    setPage(1);
  }

  function formatDate(value) {

    if (!value) {
      return "—";
    }

    return new Date(value).toLocaleString();
  }

  // ==========================================
  // ACCESS CONTROL
  // ==========================================

  if (user?.role !== "ADMINISTRATOR") {

    return (
      <div className="um-error">
        Administrator access is required.
      </div>
    );
  }

  // ==========================================
  // USER INTERFACE
  // ==========================================

  return (

    <div className="um-container">

      <div className="um-header">

        <div>

          <h1>User Management</h1>

          <p>
            Manage approved accounts, user roles
            and operational access across NetShield AI.
          </p>

        </div>

        <button
          className="um-button"
          onClick={loadUsers}
          disabled={loading || busy}
        >
          <RefreshCw size={16} />
          Refresh
        </button>

      </div>

      <div className="um-banner">

        <Shield size={22} />

        <div>

          <strong>Administrator Access</strong>

          <p>
            Manage approved users. Administrator accounts
            are protected from modification.
          </p>

        </div>

      </div>

      {error && (
        <div className="um-error">
          {error}
        </div>
      )}

      {success && (
        <div className="um-success">
          {success}
        </div>
      )}

      {/* STATISTICS */}

      <div className="um-stats">

        <div className="um-card">

          <div className="um-icon blue">
            <Users size={22} />
          </div>

          <span>Total Users</span>

          <h2>
            {summary?.total_users ?? "—"}
          </h2>

        </div>

        <div className="um-card">

          <div className="um-icon green">
            <UserCheck size={22} />
          </div>

          <span>Active Users</span>

          <h2>
            {summary?.active_users ?? "—"}
          </h2>

        </div>

        <div className="um-card">

          <div className="um-icon red">
            <UserX size={22} />
          </div>

          <span>Inactive Users</span>

          <h2>
            {summary?.inactive_users ?? "—"}
          </h2>

        </div>

        <div className="um-card">

          <div className="um-icon purple">
            <Shield size={22} />
          </div>

          <span>Administrator Accounts</span>

          <h2>
            {
              summary?.role_distribution?.find(
                item => item.role === "ADMINISTRATOR"
              )?.count ?? "—"
            }
          </h2>

        </div>

      </div>

      {/* ROLE DISTRIBUTION */}

      <div className="um-panel">

        <h3>Role Distribution</h3>

        <div className="um-role-grid">

          {Object.entries(ROLE_LABELS).map(
            ([value, label]) => (

              <div
                className="um-role-card"
                key={value}
              >

                <span>{label}</span>

                <strong>
                  {
                    summary?.role_distribution?.find(
                      item => item.role === value
                    )?.count ?? "—"
                  }
                </strong>

              </div>

            )
          )}

        </div>

      </div>

      {/* USER DIRECTORY */}

      <div className="um-panel">

        <h3>Approved Users</h3>

        <p className="um-muted">
          {totalRecords} matching user(s)
        </p>

        {/* FILTERS */}

        <div className="um-filters">

          <div className="um-search">

            <Search size={17} />

            <input
              placeholder="Search name, email or organization..."
              value={search}
              onChange={e => {
                setSearch(e.target.value);
                setPage(1);
              }}
            />

          </div>

          <select
            value={role}
            onChange={e => {
              setRole(e.target.value);
              setPage(1);
            }}
          >

            <option value="">All Roles</option>

            {Object.entries(ROLE_LABELS).map(
              ([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              )
            )}

          </select>

          <select
            value={status}
            onChange={e => {
              setStatus(e.target.value);
              setPage(1);
            }}
          >

            <option value="">All Statuses</option>
            <option value="true">Active</option>
            <option value="false">Inactive</option>

          </select>

          <button
            className="um-button"
            onClick={resetFilters}
          >
            Reset Filters
          </button>

        </div>

        {/* TABLE */}

        <div className="um-table-wrapper">

          <table className="um-table">

            <thead>

              <tr>
                <th>User</th>
                <th>Organization</th>
                <th>Role</th>
                <th>Registered At</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>

            </thead>

            <tbody>

              {loading ? (

                <tr>
                  <td colSpan={6} className="um-empty">
                    Loading users...
                  </td>
                </tr>

              ) : records.length === 0 ? (

                <tr>
                  <td colSpan={6} className="um-empty">
                    No matching users found.
                  </td>
                </tr>

              ) : (

                records.map(target => {

                  const protectedAccount =
                    target.role === "ADMINISTRATOR" ||
                    target.id === user?.id;

                  return (

                    <tr key={target.id}>

                      <td>

                        <strong>
                          {target.full_name}
                        </strong>

                        <small>
                          {target.email}
                        </small>

                        <small>
                          ID: {target.id}
                        </small>

                      </td>

                      <td>
                        {target.organization_name || "—"}
                      </td>

                      <td>

                        {protectedAccount ? (

                          <span>
                            {ROLE_LABELS[target.role]}
                          </span>

                        ) : (

                          <select
                            value={target.role}
                            disabled={busy}
                            onChange={e =>
                              changeRole(target, e.target.value)
                            }
                          >

                            <option value="SECURITY_ANALYST">
                              Security Analyst
                            </option>

                            <option value="SOC_TEAM">
                              SOC Team
                            </option>

                            <option value="ENTERPRISE">
                              Enterprise
                            </option>

                          </select>

                        )}

                      </td>

                      <td>
                        {formatDate(target.created_at)}
                      </td>

                      <td>

                        <span
                          className={
                            target.is_active
                              ? "um-badge active"
                              : "um-badge inactive"
                          }
                        >

                          {
                            target.is_active
                              ? "ACTIVE"
                              : "INACTIVE"
                          }

                        </span>

                      </td>

                      <td>

                        {protectedAccount ? (

                          <span className="um-protected">
                            <Shield size={14} />
                            Protected
                          </span>

                        ) : (

                          <button
                            disabled={busy}
                            className={
                              target.is_active
                                ? "um-deactivate"
                                : "um-activate"
                            }
                            onClick={() => changeStatus(target)}
                          >

                            {
                              target.is_active
                                ? "Deactivate"
                                : "Activate"
                            }

                          </button>

                        )}

                      </td>

                    </tr>

                  );
                })

              )}

            </tbody>

          </table>

        </div>

        {/* PAGINATION */}

        <div className="um-pagination">

          <span>
            Page {page} of {totalPages}
          </span>

          <div>

            <button
              className="um-button"
              disabled={page <= 1 || loading}
              onClick={() => setPage(p => p - 1)}
            >
              <ChevronLeft size={16} />
              Previous
            </button>

            <button
              className="um-button"
              disabled={page >= totalPages || loading}
              onClick={() => setPage(p => p + 1)}
            >
              Next
              <ChevronRight size={16} />
            </button>

          </div>

        </div>

      </div>

    </div>

  );
}