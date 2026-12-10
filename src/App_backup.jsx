
import { useState, useEffect } from "react";
import "./App.css";

const API_BASE = "http://127.0.0.1:8000";

export default function App() {
  const [mode, setMode] = useState("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [status, setStatus] = useState(null);
  const [loading, setLoading] = useState(false);
  const [token, setToken] = useState(
    localStorage.getItem("access_token")
  );
  const [user, setUser] = useState(null);

  async function loadProfile(accessToken) {
    const res = await fetch(`${API_BASE}/api/me`, {
      headers: {
        Authorization: `Bearer ${accessToken}`,
      },
    });

    const data = await res.json();

    if (!res.ok) {
      throw new Error(data.detail || "Could not load profile");
    }

    setUser(data);
  }

  useEffect(() => {
    if (token) {
      loadProfile(token).catch(() => {
        localStorage.removeItem("access_token");
        setToken(null);
        setUser(null);
      });
    }
  }, []);

  async function handleSubmit(e) {
    e.preventDefault();
    setLoading(true);
    setStatus(null);

    const endpoint =
      mode === "login" ? "/api/login" : "/api/register";

    try {
      const res = await fetch(`${API_BASE}${endpoint}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ email, password }),
      });

      const data = await res.json();

      if (!res.ok) {
        setStatus({
          ok: false,
          text:
            typeof data.detail === "string"
              ? data.detail
              : "Request failed",
        });
        return;
      }

      if (mode === "login") {
        const accessToken = data.access_token;

        localStorage.setItem("access_token", accessToken);
        setToken(accessToken);

        await loadProfile(accessToken);

        setStatus({
          ok: true,
          text: "Login successful!",
        });
      } else {
        setStatus({
          ok: true,
          text: `${data.message}. Please log in.`,
        });

        setMode("login");
      }
    } catch (error) {
      setStatus({
        ok: false,
        text: error.message || "Cannot reach backend.",
      });
    } finally {
      setLoading(false);
    }
  }

  function handleLogout() {
    localStorage.removeItem("access_token");
    setToken(null);
    setUser(null);
    setPassword("");
    setStatus({
      ok: true,
      text: "Logged out successfully.",
    });
  }

  async function handleProfile() {
    try {
      await loadProfile(token);
      setStatus({
        ok: true,
        text: "Profile loaded successfully.",
      });
    } catch (error) {
      handleLogout();
      setStatus({
        ok: false,
        text: "Session expired. Please log in again.",
      });
    }
  }

  if (token && user) {
    return (
      <div className="app-shell">
        <aside className="sidebar">
          <div className="brand">
            <div className="brand-icon">N</div>
            <div>
              <h2>NetShield AI</h2>
              <span>Security Platform</span>
            </div>
          </div>

          <div className="nav-label">MAIN MENU</div>

          <div className="nav-item active">
            <span>▦</span> Dashboard
          </div>

          <div className="nav-item">
            <span>◉</span> Threat Monitoring
          </div>

          <div className="nav-item">
            <span>⌁</span> Security Analytics
          </div>

          <div className="nav-item">
            <span>▣</span> Reports
          </div>

          <div className="sidebar-bottom">
            <div className="user-mini">
              <div className="avatar">SA</div>
              <div className="user-mini-info">
                <strong>{user.email}</strong>
                <span>{user.role}</span>
              </div>
            </div>

            <button className="logout-button" onClick={handleLogout}>
              Logout
            </button>
          </div>
        </aside>

        <main className="main-content">
          <header className="topbar">
            <div>
              <h1>Security Dashboard</h1>
              <p>Monitor your security environment</p>
            </div>

            <div className="topbar-right">
              <span className="system-status">
                <span className="status-dot"></span>
                System Online
              </span>
              <div className="avatar">SA</div>
            </div>
          </header>

          <section className="welcome-section">
            <div>
              <h2>Welcome back, Security Analyst</h2>
              <p>
                Your NetShield AI security workspace is ready.
              </p>
            </div>

            <button className="refresh-button" onClick={handleProfile}>
              ↻ Refresh Profile
            </button>
          </section>

          <section className="stats-grid">
            <div className="stat-card">
              <div className="stat-heading">
                <span>Total Users</span>
                <span className="stat-icon blue">♙</span>
              </div>
              <h2>01</h2>
              <p>Registered account</p>
            </div>

            <div className="stat-card">
              <div className="stat-heading">
                <span>Security Status</span>
                <span className="stat-icon green">✓</span>
              </div>
              <h2 className="green-text">Active</h2>
              <p>Authentication operational</p>
            </div>

            <div className="stat-card">
              <div className="stat-heading">
                <span>Access Level</span>
                <span className="stat-icon purple">◇</span>
              </div>
              <h2>Analyst</h2>
              <p>Role-based access enabled</p>
            </div>

            <div className="stat-card">
              <div className="stat-heading">
                <span>API Connection</span>
                <span className="stat-icon cyan">⌁</span>
              </div>
              <h2 className="green-text">Connected</h2>
              <p>FastAPI backend</p>
            </div>
          </section>

          <section className="content-grid">
            <div className="panel">
              <div className="panel-header">
                <div>
                  <h3>Account Information</h3>
                  <p>Your authenticated profile</p>
                </div>
                <span className="badge">Verified</span>
              </div>

              <div className="profile-row">
                <span>Email Address</span>
                <strong>{user.email}</strong>
              </div>

              <div className="profile-row">
                <span>User ID</span>
                <strong>#{user.id}</strong>
              </div>

              <div className="profile-row">
                <span>Assigned Role</span>
                <strong>{user.role}</strong>
              </div>

              <div className="profile-row">
                <span>Authentication</span>
                <strong className="green-text">JWT Enabled</strong>
              </div>
            </div>

            <div className="panel">
              <div className="panel-header">
                <div>
                  <h3>Security Services</h3>
                  <p>Current platform modules</p>
                </div>
              </div>

              <div className="service-row">
                <span className="service-indicator"></span>
                <div>
                  <strong>Authentication API</strong>
                  <p>Login and registration</p>
                </div>
                <span className="service-status">Active</span>
              </div>

              <div className="service-row">
                <span className="service-indicator"></span>
                <div>
                  <strong>Access Control</strong>
                  <p>Role-based permissions</p>
                </div>
                <span className="service-status">Active</span>
              </div>

              <div className="service-row">
                <span className="service-indicator"></span>
                <div>
                  <strong>User Profile</strong>
                  <p>Protected profile endpoint</p>
                </div>
                <span className="service-status">Active</span>
              </div>
            </div>
          </section>

          {status && (
            <div className={`status-message ${status.ok ? "success" : "error"}`}>
              {status.text}
            </div>
          )}

          <footer className="footer">
            NetShield AI © 2026 · Security Operations Platform
          </footer>
        </main>
      </div>
    );
  }

  return (
    <div className="login-page">
      <div className="login-card">
        <div className="login-brand">
          <div className="brand-icon">N</div>
          <h1>NetShield AI</h1>
          <p>Intelligent Security Platform</p>
        </div>

        <div className="auth-tabs">
          <button
            className={mode === "login" ? "selected" : ""}
            onClick={() => {
              setMode("login");
              setStatus(null);
            }}
          >
            Sign In
          </button>

          <button
            className={mode === "register" ? "selected" : ""}
            onClick={() => {
              setMode("register");
              setStatus(null);
            }}
          >
            Register
          </button>
        </div>

        <h2>
          {mode === "login" ? "Welcome back" : "Create account"}
        </h2>
        <p className="login-subtitle">
          {mode === "login"
            ? "Sign in to access your security dashboard."
            : "Create your NetShield AI account."}
        </p>

        <form onSubmit={handleSubmit} className="login-form">
          <label>Email address</label>
          <input
            type="email"
            placeholder="Enter your email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
          />

          <label>Password</label>
          <input
            type="password"
            placeholder="Enter your password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />

          <button type="submit" disabled={loading} className="submit-button">
            {loading
              ? "Please wait..."
              : mode === "login"
                ? "Sign In"
                : "Create Account"}
          </button>
        </form>

        {status && (
          <div className={`status-message ${status.ok ? "success" : "error"}`}>
            {status.text}
          </div>
        )}

        <div className="login-footer">
          Protected by NetShield AI authentication
        </div>
      </div>
    </div>
  );
}
