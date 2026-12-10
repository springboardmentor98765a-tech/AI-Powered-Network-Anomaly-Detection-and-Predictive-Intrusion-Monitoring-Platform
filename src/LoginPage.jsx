import { useState } from "react";
import "./LoginPage.css";

const API_BASE = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

async function readJson(response) {
  try {
    return await response.json();
  } catch {
    return {};
  }
}

function extractAuthError(data, fallback) {
  const detail = data?.detail;

  if (Array.isArray(detail)) {
    return detail
      .map((item) => item?.msg || JSON.stringify(item))
      .join(", ") || fallback;
  }

  if (typeof detail === "string" && detail) {
    return detail;
  }

  if (typeof data?.message === "string" && data.message) {
    return data.message;
  }

  return fallback;
}

export default function LoginPage({ onLoginSuccess }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [rememberSession, setRememberSession] = useState(true);
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
  const [touched, setTouched] = useState({ email: false, password: false });

  const trimmedEmail = email.trim();
  const emailValid = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail);
  const passwordValid = password.length >= 4;

  const emailError =
    touched.email && !trimmedEmail
      ? "Work or analyst email is required."
      : touched.email && !emailValid
      ? "Enter a valid email address."
      : "";

  const passwordError =
    touched.password && !password
      ? "Password is required."
      : touched.password && !passwordValid
      ? "Password must be at least 4 characters."
      : "";

  async function handleSubmit(event) {
    event.preventDefault();
    setTouched({ email: true, password: true });
    setErrorMessage("");

    if (!trimmedEmail || !emailValid || !password) {
      setErrorMessage("Please enter a valid email address and password.");
      return;
    }

    try {
      setSubmitting(true);

      const response = await fetch(`${API_BASE}/api/auth/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          email: trimmedEmail,
          password,
        }),
      });

      const data = await readJson(response);

      if (!response.ok) {
        throw new Error(
          extractAuthError(data, "Invalid credentials or unable to sign in.")
        );
      }

      const token =
        data?.access_token || data?.token || data?.data?.access_token || "";
      const user = data?.user || data?.data?.user || {
        email: trimmedEmail,
        role: data?.role || "Security Analyst",
      };

      if (!token) {
        throw new Error("Authentication succeeded, but no access token was returned.");
      }

      if (rememberSession) {
        localStorage.setItem("access_token", token);
      } else {
        sessionStorage.setItem("access_token", token);
      }

      if (typeof onLoginSuccess === "function") {
        onLoginSuccess({ token, user, raw: data });
      }
    } catch (error) {
      setErrorMessage(error?.message || "Sign-in request failed.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="ns-login-shell">
      <div className="ns-login-backdrop-orb ns-orb-left" aria-hidden="true" />
      <div className="ns-login-backdrop-orb ns-orb-right" aria-hidden="true" />

      <div className="ns-login-card" role="region" aria-label="NetShield AI Sign In">
        <div className="ns-login-header">
          <div className="ns-login-brand">
            <div className="ns-login-brand-icon" aria-hidden="true">
              🛡️
            </div>
            <div>
              <span className="ns-login-kicker">SECURITY OPERATIONS CENTER</span>
              <h1>NetShield AI</h1>
            </div>
          </div>

          <span className="ns-login-status-pill">
            <span className="ns-login-status-dot" />
            SOC READY
          </span>
        </div>

        <div className="ns-login-intro">
          <h2>Sign in to your workspace</h2>
          <p>
            Access real-time TShark packet capture, anomaly telemetry, and
            intrusion intelligence.
          </p>
        </div>

        {errorMessage ? (
          <div className="ns-login-alert" role="alert">
            <span aria-hidden="true">⚠️</span>
            <span>{errorMessage}</span>
          </div>
        ) : null}

        <form className="ns-login-form" onSubmit={handleSubmit} noValidate>
          <div className={`ns-login-field ${emailError ? "has-error" : ""}`}>
            <label htmlFor="ns-login-email">Analyst Email</label>
            <div className="ns-login-input-wrap">
              <input
                id="ns-login-email"
                type="email"
                autoComplete="email"
                placeholder="analyst@netshield.ai"
                value={email}
                disabled={submitting}
                onChange={(e) => {
                  setEmail(e.target.value);
                  if (errorMessage) setErrorMessage("");
                }}
                onBlur={() => setTouched((prev) => ({ ...prev, email: true }))}
              />
            </div>
            {emailError ? (
              <span className="ns-login-field-error">{emailError}</span>
            ) : null}
          </div>

          <div className={`ns-login-field ${passwordError ? "has-error" : ""}`}>
            <div className="ns-login-label-row">
              <label htmlFor="ns-login-password">Password</label>
            </div>
            <div className="ns-login-input-wrap">
              <input
                id="ns-login-password"
                type={showPassword ? "text" : "password"}
                autoComplete="current-password"
                placeholder="Enter your password"
                value={password}
                disabled={submitting}
                onChange={(e) => {
                  setPassword(e.target.value);
                  if (errorMessage) setErrorMessage("");
                }}
                onBlur={() =>
                  setTouched((prev) => ({ ...prev, password: true }))
                }
              />
              <button
                type="button"
                className="ns-login-toggle-btn"
                onClick={() => setShowPassword((prev) => !prev)}
                disabled={submitting}
                aria-label={showPassword ? "Hide password" : "Show password"}
              >
                {showPassword ? "Hide" : "Show"}
              </button>
            </div>
            {passwordError ? (
              <span className="ns-login-field-error">{passwordError}</span>
            ) : null}
          </div>

          <div className="ns-login-options">
            <label className="ns-login-checkbox">
              <input
                type="checkbox"
                checked={rememberSession}
                disabled={submitting}
                onChange={(e) => setRememberSession(e.target.checked)}
              />
              <span>Keep session active on this device</span>
            </label>
          </div>

          <button
            type="submit"
            className="ns-login-submit-btn"
            disabled={submitting}
          >
            {submitting ? (
              <>
                <span className="ns-login-spinner" aria-hidden="true" />
                Authenticating...
              </>
            ) : (
              "Sign In to Dashboard"
            )}
          </button>
        </form>

        <div className="ns-login-footer">
          <span>Protected Network Telemetry Portal</span>
          <span>TLS • JWT Session</span>
        </div>
      </div>
    </div>
  );
}