import React, { useEffect, useState, useCallback } from "react";
import {
  Users,
  Clock,
  CheckCircle,
  XCircle,
  Search,
  RefreshCw,
  ShieldCheck,
  ChevronLeft,
  ChevronRight
} from "lucide-react";

import "./AccountApprovals.css";

const API_URL =
  import.meta.env.VITE_API_URL || "http://localhost:8000";

const ROLE_LABELS = {
  SECURITY_ANALYST: "Security Analyst",
  SOC_TEAM: "SOC Team",
  ENTERPRISE: "Enterprise",
  ADMINISTRATOR: "Administrator"
};

async function apiRequest(path, options = {}) {
  const response = await fetch(`${API_URL}${path}`, {
    ...options,
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...options.headers
    }
  });

  const data = await response.json();

  if (!response.ok) {
    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : "Unable to complete the request."
    );
  }

  return data;
}

function formatDate(value) {
  if (!value) return "—";
  return new Date(value).toLocaleString();
}

export default function AccountApprovals({ user }) {

  const canReview = user?.role === "ADMINISTRATOR";
  const [summary, setSummary] = useState(null);
  const [accounts, setAccounts] = useState([]);

  const [status, setStatus] = useState("PENDING");
  const [role, setRole] = useState("");
  const [search, setSearch] = useState("");

  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [totalRecords, setTotalRecords] = useState(0);

  const [loading, setLoading] = useState(true);
  const [processing, setProcessing] = useState(false);

  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const [selectedAccount, setSelectedAccount] =
    useState(null);

  const [decision, setDecision] = useState("");
  const [rejectionReason, setRejectionReason] =
    useState("");

  const pageSize = 10;

  const loadData = useCallback(async (signal) => {
    setLoading(true);
    setError("");

    try {
      const params = new URLSearchParams({
        page: String(page),
        page_size: String(pageSize)
      });

      if (status) params.set("status", status);
      if (role) params.set("role", role);
      if (search.trim()) {
        params.set("search", search.trim());
      }

      const [summaryData, accountData] =
        await Promise.all([
          apiRequest("/admin/accounts/summary", { signal }),
          apiRequest(`/admin/accounts?${params}`, { signal })
        ]);

      if (signal?.aborted) return;

      setSummary(summaryData);
      setAccounts(accountData.records || []);
      setTotalRecords(accountData.total_records || 0);

      const pages = Math.max(
        accountData.total_pages || 0,
        1
      );

      setTotalPages(pages);

      if (page > pages) {
        setPage(pages);
      }
    } catch (err) {
      if (err.name !== "AbortError") {
        setError(err.message);
        setAccounts([]);
      }
    } finally {
      if (!signal?.aborted) {
        setLoading(false);
      }
    }
  }, [status, role, search, page]);

  useEffect(() => {
    const controller = new AbortController();

    const timer = setTimeout(() => {
      loadData(controller.signal);
    }, 300);

    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [loadData]);

  function openDecision(account, action) {
    setSelectedAccount(account);
    setDecision(action);
    setRejectionReason("");
    setError("");
    setSuccess("");
  }

  function closeDecision() {
    if (processing) return;

    setSelectedAccount(null);
    setDecision("");
    setRejectionReason("");
  }

  async function submitDecision() {
    if (!canReview) return;
    if (!selectedAccount || processing) return;

    if (
      decision === "REJECT" &&
      !rejectionReason.trim()
    ) {
      setError("Please enter a rejection reason.");
      return;
    }

    setProcessing(true);
    setError("");
    setSuccess("");

    try {
      await apiRequest(
        `/admin/accounts/${selectedAccount.id}/approval`,
        {
          method: "PATCH",
          body: JSON.stringify({
            action: decision,
            rejection_reason:
              decision === "REJECT"
                ? rejectionReason.trim()
                : null
          })
        }
      );

      setSuccess(
        decision === "APPROVE"
          ? `${selectedAccount.full_name} has been approved.`
          : `${selectedAccount.full_name} has been rejected.`
      );

      setSelectedAccount(null);
      setDecision("");
      setRejectionReason("");

      await loadData();
    } catch (err) {
      setError(err.message);
    } finally {
      setProcessing(false);
    }
  }

  function resetFilters() {
    setStatus("");
    setRole("");
    setSearch("");
    setPage(1);
  }

  const cards = [
    {
      title: "Total Accounts",
      value: summary?.total_accounts,
      icon: Users,
      color: "blue"
    },
    {
      title: "Pending Approvals",
      value: summary?.pending_accounts,
      icon: Clock,
      color: "amber"
    },
    {
      title: "Approved Accounts",
      value: summary?.approved_accounts,
      icon: CheckCircle,
      color: "green"
    },
    {
      title: "Rejected Accounts",
      value: summary?.rejected_accounts,
      icon: XCircle,
      color: "red"
    }
  ];

  return (
    <div className="aa-page">

      {/* PAGE HEADER */}

      <div className="aa-header">
        <div>
          <h1>Account Approvals</h1>
          <p>
            Review registrations and manage account access
            across NetShield AI.
          </p>
        </div>

        <button
          className="aa-button aa-secondary"
          onClick={() => loadData()}
          disabled={loading || processing}
        >
          <RefreshCw size={16} />
          Refresh
        </button>
      </div>

      {/* ADMINISTRATOR INFORMATION */}

      <div className="aa-banner">
        <ShieldCheck size={22} />

        <div>
          <strong>
            {canReview
                ? "Administrator Access"
                : "Enterprise — Read-Only Access"}
          </strong>
          <p>
              {canReview
                ? "Only authorized administrators can approve or reject registered accounts."
                : "You can view account requests and their approval status. Approval and rejection are restricted to administrators."}
          </p>
        </div>
      </div>

      {/* SUMMARY CARDS */}

      <div className="aa-card-grid">
        {cards.map((card) => {
          const Icon = card.icon;

          return (
            <div className="aa-card" key={card.title}>
              <div className={`aa-icon ${card.color}`}>
                <Icon size={23} />
              </div>

              <p>{card.title}</p>
              <h2>{card.value ?? "—"}</h2>
            </div>
          );
        })}
      </div>

      {/* MESSAGES */}

      {error && (
        <div className="aa-message aa-error" role="alert">
          {error}
        </div>
      )}

      {success && (
        <div className="aa-message aa-success" role="status">
          {success}
        </div>
      )}

      {/* ACCOUNT TABLE */}

      <section className="aa-panel">

        <div className="aa-panel-header">
          <div>
            <h2>Registered Accounts</h2>
            <p>
              {totalRecords} matching account(s)
            </p>
          </div>
        </div>

        {/* FILTERS */}

        <div className="aa-filters">

          <div className="aa-search">
            <Search size={18} />

            <input
              type="text"
              placeholder="Search name or email..."
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
            />
          </div>

          <select
            aria-label="Approval status"
            value={status}
            onChange={(e) => {
              setStatus(e.target.value);
              setPage(1);
            }}
          >
            <option value="">All Statuses</option>
            <option value="PENDING">Pending</option>
            <option value="APPROVED">Approved</option>
            <option value="REJECTED">Rejected</option>
          </select>

          <select
            aria-label="Account role"
            value={role}
            onChange={(e) => {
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

          <button
            className="aa-button aa-secondary"
            onClick={resetFilters}
          >
            Reset Filters
          </button>
        </div>

        {/* TABLE CONTENT */}

        <div className="aa-table-wrapper">
          <table className="aa-table">

            <thead>
              <tr>
                <th>User</th>
                <th>Role</th>
                <th>Organization</th>
                <th>Registered At</th>
                <th>Status</th>
                <th>Review Details</th>
                <th>Actions</th>
              </tr>
            </thead>

            <tbody>

              {loading ? (
                <tr>
                  <td colSpan={7} className="aa-empty">
                    Loading account records...
                  </td>
                </tr>
              ) : accounts.length === 0 ? (
                <tr>
                  <td colSpan={7} className="aa-empty">
                    No matching accounts found.
                  </td>
                </tr>
              ) : (
                accounts.map((account) => (
                  <tr key={account.id}>

                    <td>
                      <strong>{account.full_name}</strong>

                      <div className="aa-muted">
                        {account.email}
                      </div>

                      <div className="aa-muted">
                        ID: {account.id}
                      </div>
                    </td>

                    <td>
                      {ROLE_LABELS[account.role] ||
                        account.role}
                    </td>

                    <td>
                      {account.organization_name || "—"}
                    </td>

                    <td>
                      {formatDate(account.created_at)}
                    </td>

                    <td>
                      <span
                        className={
                          `aa-badge ${
                            account.approval_status.toLowerCase()
                          }`
                        }
                      >
                        {account.approval_status}
                      </span>
                    </td>

                    <td>
                      {account.reviewed_at ? (
                        <>
                          <div>
                            {formatDate(account.reviewed_at)}
                          </div>

                          <div className="aa-muted">
                            Reviewer ID: {account.reviewed_by}
                          </div>

                          {account.rejection_reason && (
                            <div className="aa-reason">
                              {account.rejection_reason}
                            </div>
                          )}
                        </>
                      ) : (
                        <span className="aa-muted">
                          Not reviewed
                        </span>
                      )}
                    </td>

                    <td>
                      {canReview &&
                        account.approval_status === "PENDING" &&
                        account.role !== "ADMINISTRATOR" ? (
                        <div className="aa-actions">

                          <button
                            className="aa-button aa-approve"
                            disabled={processing}
                            onClick={() =>
                              openDecision(account, "APPROVE")
                            }
                          >
                            <CheckCircle size={15} />
                            Approve
                          </button>

                          <button
                            className="aa-button aa-reject"
                            disabled={processing}
                            onClick={() =>
                              openDecision(account, "REJECT")
                            }
                          >
                            <XCircle size={15} />
                            Reject
                          </button>

                        </div>
                      ) : (
                        <span className="aa-muted">
                          No actions
                        </span>
                      )}
                    </td>

                  </tr>
                ))
              )}

            </tbody>
          </table>
        </div>

        {/* PAGINATION */}

        <div className="aa-pagination">

          <span>
            Page {page} of {totalPages}
          </span>

          <div className="aa-actions">

            <button
              className="aa-button aa-secondary"
              disabled={page <= 1 || loading}
              onClick={() => setPage((p) => p - 1)}
            >
              <ChevronLeft size={16} />
              Previous
            </button>

            <button
              className="aa-button aa-secondary"
              disabled={page >= totalPages || loading}
              onClick={() => setPage((p) => p + 1)}
            >
              Next
              <ChevronRight size={16} />
            </button>

          </div>
        </div>

      </section>

      {/* CONFIRMATION DIALOG */}

      {selectedAccount && (
        <div className="aa-modal-overlay">

          <div
            className="aa-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="aa-dialog-title"
          >

            <h2 id="aa-dialog-title">
              {decision === "APPROVE"
                ? "Approve Account"
                : "Reject Account"}
            </h2>

            <p>
              You are about to{" "}
              {decision.toLowerCase()} the account of:
            </p>

            <div className="aa-selected-user">
              <strong>
                {selectedAccount.full_name}
              </strong>

              <p>{selectedAccount.email}</p>

              <p>
                {ROLE_LABELS[selectedAccount.role]}
              </p>
            </div>

            {decision === "REJECT" ? (
              <>
                <label htmlFor="aa-reason">
                  Rejection Reason *
                </label>

                <textarea
                  id="aa-reason"
                  placeholder="Enter the reason for rejection..."
                  value={rejectionReason}
                  maxLength={500}
                  disabled={processing}
                  onChange={(e) =>
                    setRejectionReason(e.target.value)
                  }
                />

                <small>
                  {rejectionReason.length}/500 characters
                </small>
              </>
            ) : (
              <p className="aa-approval-note">
                Approving this account will activate it
                and allow login with valid credentials.
              </p>
            )}

            {error && (
              <div className="aa-message aa-error">
                {error}
              </div>
            )}

            <div className="aa-modal-actions">

              <button
                className="aa-button aa-secondary"
                disabled={processing}
                onClick={closeDecision}
              >
                Cancel
              </button>

              <button
                className={
                  `aa-button ${
                    decision === "APPROVE"
                      ? "aa-approve"
                      : "aa-reject"
                  }`
                }
                disabled={processing}
                onClick={submitDecision}
              >
                {processing
                  ? "Processing..."
                  : decision === "APPROVE"
                  ? "Confirm Approval"
                  : "Confirm Rejection"}
              </button>

            </div>

          </div>
        </div>
      )}

    </div>
  );
}