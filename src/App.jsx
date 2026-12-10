import { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import Dashboard from "./Dashboard";

const API_BASE =
  (typeof import.meta !== "undefined" &&
    import.meta.env &&
    import.meta.env.VITE_API_BASE) ||
  "http://127.0.0.1:8000";

const AUTH_STYLES = `
  .ns-auth-shell {
    position: relative;
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 28px 18px;
    background: #eff1f0;
    color: #111827;
    font-family: "DM Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  }

  .ns-auth-card {
    position: relative;
    width: 100%;
    max-width: 420px;
    padding: 28px 26px 24px;
    background: #ffffff;
    border: 1px solid #e4e7e6;
    border-radius: 8px;
    box-shadow: 0 6px 20px rgba(17, 24, 39, 0.05);
    transition: border-color 0.15s ease;
  }

  .ns-auth-card:hover {
    border-color: #cbd2cf;
  }

  .ns-auth-header {
    display: flex;
    align-items: center;
    gap: 12px;
    padding-bottom: 16px;
    border-bottom: 1px solid #e4e7e6;
  }

  .ns-auth-logo {
    width: 40px;
    height: 40px;
    flex: 0 0 40px;
    display: grid;
    place-items: center;
    border-radius: 8px;
    background: #eaf6ee;
    border: 1px solid #b7e4c7;
    color: #15803d;
  }

  .ns-auth-kicker {
    display: block;
    color: #6b7280;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.8px;
    text-transform: uppercase;
  }

  .ns-auth-header h1 {
    margin: 2px 0 0;
    color: #111827;
    font-size: 19px;
    font-weight: 700;
    letter-spacing: -0.25px;
  }

  .ns-auth-mode-switch {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 6px;
    margin: 18px 0;
    padding: 4px;
    background: #f7f8f7;
    border: 1px solid #e4e7e6;
    border-radius: 8px;
  }

  .ns-auth-mode-btn {
    padding: 8px 12px;
    border: 1px solid transparent;
    border-radius: 6px;
    background: transparent;
    color: #4b5563;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    transition: background-color 0.15s ease, color 0.15s ease, border-color 0.15s ease;
  }

  .ns-auth-mode-btn:hover:not(:disabled) {
    color: #111827;
    background: #ffffff;
  }

  .ns-auth-mode-btn.active {
    color: #15803d;
    background: #eaf6ee;
    border-color: #b7e4c7;
    font-weight: 700;
  }

  .ns-auth-title h2 {
    margin: 0 0 16px;
    color: #111827;
    font-size: 17px;
    font-weight: 700;
  }

  .ns-auth-form {
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .ns-auth-field {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .ns-auth-field label {
    color: #374151;
    font-size: 12.5px;
    font-weight: 600;
  }

  .ns-auth-input-wrap {
    position: relative;
    display: flex;
    align-items: center;
  }

  .ns-auth-input-wrap input {
    width: 100%;
    min-height: 42px;
    padding: 9px 62px 9px 12px;
    border: 1px solid #d1d5db;
    border-radius: 8px;
    background: #ffffff;
    color: #111827;
    font-size: 13.5px;
    font-variant-numeric: tabular-nums;
    outline: none;
    box-sizing: border-box;
    transition: border-color 0.15s ease;
  }

  .ns-auth-input-wrap input.email-only {
    padding-right: 12px;
  }

  .ns-auth-input-wrap input:focus {
    border-color: #15803d;
  }

  .ns-auth-toggle {
    position: absolute;
    right: 8px;
    padding: 4px 8px;
    border: 1px solid #d1d5db;
    border-radius: 6px;
    background: #f7f8f7;
    color: #374151;
    font-size: 11.5px;
    font-weight: 600;
    cursor: pointer;
    transition: border-color 0.15s ease, color 0.15s ease;
  }

  .ns-auth-toggle:hover:not(:disabled) {
    color: #15803d;
    border-color: #15803d;
  }

  .ns-auth-submit {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    width: 100%;
    min-height: 42px;
    margin-top: 4px;
    padding: 9px 16px;
    border: 1px solid #15803d;
    border-radius: 8px;
    background: #15803d;
    color: #ffffff;
    font-size: 13.5px;
    font-weight: 700;
    cursor: pointer;
    transition: background-color 0.15s ease, border-color 0.15s ease;
  }

  .ns-auth-submit:hover:not(:disabled) {
    background: #166534;
    border-color: #166534;
  }

  .ns-auth-submit:disabled {
    opacity: 0.65;
    cursor: not-allowed;
  }

  .ns-auth-status {
    margin: 14px 0 0;
    padding: 10px 12px;
    border-radius: 8px;
    font-size: 12px;
    font-weight: 500;
  }

  .ns-auth-status.ok {
    background: #eaf6ee;
    border: 1px solid #b7e4c7;
    color: #15803d;
  }

  .ns-auth-status.err {
    background: #fee2e2;
    border: 1px solid #fca5a5;
    color: #b91c1c;
  }
`;

export default function App() {
  const [mode, setMode] = useState("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [status, setStatus] = useState("");
  const [statusType, setStatusType] = useState("");
  const [loading, setLoading] = useState(false);
  const [checkingSession, setCheckingSession] = useState(true);
  const [token, setToken] = useState(() => localStorage.getItem("access_token") || "");
  const [user, setUser] = useState(null);

  useEffect(() => {
    let active = true;
    async function verifyStoredSession() {
      const savedToken = localStorage.getItem("access_token");
      if (!savedToken) {
        if (active) setCheckingSession(false);
        return;
      }
      try {
        const res = await fetch(`${API_BASE}/api/me`, {
          headers: { Authorization: `Bearer ${savedToken}` },
        });
        if (!res.ok) throw new Error("Session expired");
        const data = await res.json();
        if (active) {
          setToken(savedToken);
          setUser(data);
        }
      } catch {
        localStorage.removeItem("access_token");
        if (active) {
          setToken("");
          setUser(null);
        }
      } finally {
        if (active) setCheckingSession(false);
      }
    }
    verifyStoredSession();
    return () => {
      active = false;
    };
  }, []);

  async function refreshUserProfile() {
    if (!token) return;
    const res = await fetch(`${API_BASE}/api/me`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (res.ok) {
      const data = await res.json();
      setUser(data);
    }
  }

  function handleLogout() {
    localStorage.removeItem("access_token");
    setToken("");
    setUser(null);
    setPassword("");
    setStatus("Signed out.");
    setStatusType("ok");
  }

  function switchMode(nextMode) {
    setMode(nextMode);
    setStatus("");
    setStatusType("");
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setLoading(true);
    setStatus("");
    setStatusType("");

    const endpoint = mode === "login" ? "/api/login" : "/api/register";

    try {
      const res = await fetch(`${API_BASE}${endpoint}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || data.message || `Request failed (${res.status})`);
      }

      if (mode === "login") {
        const accessToken = data.access_token || data.token;
        if (!accessToken) {
          throw new Error("Login succeeded but no access token was returned");
        }
        localStorage.setItem("access_token", accessToken);
        setToken(accessToken);

        let profile = data.user || null;
        if (!profile) {
          const meRes = await fetch(`${API_BASE}/api/me`, {
            headers: { Authorization: `Bearer ${accessToken}` },
          });
          if (meRes.ok) profile = await meRes.json();
        }
        setUser(profile || { email });
        setStatus("Signed in.");
        setStatusType("ok");
      } else {
        setMode("login");
        setPassword("");
        setStatus("Account created. Sign in to continue.");
        setStatusType("ok");
      }
    } catch (err) {
      setStatus(err.message || "Authentication failed");
      setStatusType("err");
    } finally {
      setLoading(false);
    }
  }

  if (checkingSession) {
    return (
      <div className="ns-auth-shell">
        <style>{AUTH_STYLES}</style>
        <div className="ns-auth-card">
          <div className="ns-auth-header">
            <div className="ns-auth-logo">
              <ShieldCheck size={20} strokeWidth={2.2} />
            </div>
            <div>
              <span className="ns-auth-kicker">Network Security</span>
              <h1>NetShield</h1>
            </div>
          </div>
          <p className="ns-auth-status ok">Restoring session...</p>
        </div>
      </div>
    );
  }

  if (token && user) {
    return (
      <Dashboard
        token={token}
        user={user}
        apiBase={API_BASE}
        onLogout={handleLogout}
        onRefreshProfile={refreshUserProfile}
      />
    );
  }

  return (
    <div className="ns-auth-shell">
      <style>{AUTH_STYLES}</style>
      <div className="ns-auth-card">
        <div className="ns-auth-header">
          <div className="ns-auth-logo">
            <ShieldCheck size={20} strokeWidth={2.2} />
          </div>
          <div>
            <span className="ns-auth-kicker">Network Security</span>
            <h1>NetShield</h1>
          </div>
        </div>

        <div className="ns-auth-mode-switch" role="tablist" aria-label="Authentication mode">
          <button
            type="button"
            role="tab"
            aria-selected={mode === "login"}
            className={`ns-auth-mode-btn ${mode === "login" ? "active" : ""}`}
            onClick={() => switchMode("login")}
            disabled={loading}
          >
            Sign In
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === "register"}
            className={`ns-auth-mode-btn ${mode === "register" ? "active" : ""}`}
            onClick={() => switchMode("register")}
            disabled={loading}
          >
            Register
          </button>
        </div>

        <div className="ns-auth-title">
          <h2>{mode === "login" ? "Analyst Sign In" : "Create Analyst Account"}</h2>
        </div>

        <form className="ns-auth-form" onSubmit={handleSubmit}>
          <div className="ns-auth-field">
            <label htmlFor="ns-email">Email</label>
            <div className="ns-auth-input-wrap">
              <input
                id="ns-email"
                className="email-only"
                type="email"
                autoComplete="email"
                placeholder="analyst@netshield.local"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                disabled={loading}
              />
            </div>
          </div>

          <div className="ns-auth-field">
            <label htmlFor="ns-password">Password</label>
            <div className="ns-auth-input-wrap">
              <input
                id="ns-password"
                type={showPassword ? "text" : "password"}
                autoComplete={mode === "login" ? "current-password" : "new-password"}
                placeholder="Enter password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                disabled={loading}
              />
              <button
                type="button"
                className="ns-auth-toggle"
                onClick={() => setShowPassword((prev) => !prev)}
                disabled={loading}
              >
                {showPassword ? "Hide" : "Show"}
              </button>
            </div>
          </div>

          <button type="submit" className="ns-auth-submit" disabled={loading}>
            {loading
              ? mode === "login"
                ? "Signing In..."
                : "Creating Account..."
              : mode === "login"
              ? "Sign In"
              : "Create Account"}
          </button>
        </form>

        {status && (
          <p className={`ns-auth-status ${statusType === "err" ? "err" : "ok"}`} role="status">
            {status}
          </p>
        )}
      </div>
    </div>
  );
}