
import { useState } from "react";
import api from "../api/api";

export default function AdminNotificationCenter() {
  const [title, setTitle] = useState("");
  const [message, setMessage] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");

  const sendTestNotification = async () => {
    setLoading(true);
    setResult(null);
    setError("");

    try {
      const response = await api.post("/alerts/notifications/test");

      setResult({
        message: response.data.message,
        count: response.data.notifications_sent,
      });
    } catch (err) {
      setError(
        err.response?.data?.detail ||
        "Could not send test notification."
      );
    } finally {
      setLoading(false);
    }
  };

  const sendCustomNotification = async (e) => {
    e.preventDefault();

    if (!title.trim() || !message.trim()) {
      setError("Please enter both a title and a message.");
      return;
    }

    setLoading(true);
    setResult(null);
    setError("");

    try {
      const response = await api.post(
        "/alerts/notifications/broadcast",
        {
          title: title.trim(),
          message: message.trim(),
        }
      );

      setResult({
        message: response.data.message,
        count: response.data.notifications_sent,
      });

      setTitle("");
      setMessage("");
    } catch (err) {
      setError(
        err.response?.data?.detail ||
        "Could not send notification."
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={styles.container}>
      <div style={styles.heading}>
        <h1 style={styles.title}>Admin Notification Center</h1>
        <p style={styles.subtitle}>
          Send security announcements and test notifications
          to all active NetShield AI users.
        </p>
      </div>

      {result && (
        <div style={styles.success}>
          <strong>Notification sent successfully!</strong>
          <p>{result.message}</p>
          <p>
            Notifications delivered: <strong>{result.count}</strong>
          </p>
        </div>
      )}

      {error && (
        <div style={styles.error}>
          {error}
        </div>
      )}

      <div style={styles.card}>
        <h2 style={styles.cardTitle}>Test Notification</h2>

        <p style={styles.description}>
          Send a test popup to all active users to verify
          that the notification system is working.
        </p>

        <button
          style={{
            ...styles.testButton,
            opacity: loading ? 0.6 : 1,
          }}
          onClick={sendTestNotification}
          disabled={loading}
        >
          {loading ? "Sending..." : "Send Test Notification"}
        </button>
      </div>

      <div style={styles.card}>
        <h2 style={styles.cardTitle}>Send Custom Notification</h2>

        <p style={styles.description}>
          Write an announcement or security message for all
          active users.
        </p>

        <form onSubmit={sendCustomNotification}>
          <label style={styles.label}>Notification Title</label>

          <input
            style={styles.input}
            type="text"
            placeholder="Example: Important Security Update"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            maxLength={200}
            required
          />

          <label style={styles.label}>Notification Message</label>

          <textarea
            style={styles.textarea}
            placeholder="Enter the message you want to send..."
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            maxLength={5000}
            rows={5}
            required
          />

          <div style={styles.recipient}>
            <span>Recipients</span>
            <strong>All Active Users</strong>
          </div>

          <button
            type="submit"
            style={{
              ...styles.sendButton,
              opacity: loading ? 0.6 : 1,
            }}
            disabled={loading}
          >
            {loading ? "Sending..." : "Send Notification"}
          </button>
        </form>
      </div>
    </div>
  );
}

const styles = {
  container: {
    maxWidth: 900,
    margin: "0 auto",
    color: "#FFFFFF",
  },

  heading: {
    marginBottom: 25,
  },

  title: {
    fontSize: 26,
    margin: "0 0 8px",
  },

  subtitle: {
    color: "#AFC4E5",
    fontSize: 14,
  },

  card: {
    background: "#0A1B39",
    border: "1px solid #24437F",
    borderRadius: 10,
    padding: 24,
    marginBottom: 22,
  },

  cardTitle: {
    fontSize: 19,
    marginTop: 0,
  },

  description: {
    color: "#AFC4E5",
    fontSize: 14,
    lineHeight: 1.6,
    marginBottom: 20,
  },

  label: {
    display: "block",
    margin: "18px 0 8px",
    fontSize: 14,
    fontWeight: 600,
  },

  input: {
    width: "100%",
    boxSizing: "border-box",
    padding: 12,
    borderRadius: 6,
    border: "1px solid #24437F",
    background: "#07152F",
    color: "#FFFFFF",
    outline: "none",
  },

  textarea: {
    width: "100%",
    boxSizing: "border-box",
    padding: 12,
    borderRadius: 6,
    border: "1px solid #24437F",
    background: "#07152F",
    color: "#FFFFFF",
    outline: "none",
    resize: "vertical",
    fontFamily: "inherit",
  },

  recipient: {
    display: "flex",
    justifyContent: "space-between",
    gap: 10,
    margin: "18px 0",
    padding: 12,
    borderRadius: 6,
    background: "#102D59",
    color: "#AFC4E5",
    fontSize: 13,
  },

  testButton: {
    background: "#1677E8",
    border: "none",
    borderRadius: 6,
    padding: "12px 18px",
    color: "#FFFFFF",
    fontWeight: 600,
    cursor: "pointer",
  },

  sendButton: {
    background: "#16A36A",
    border: "none",
    borderRadius: 6,
    padding: "12px 20px",
    color: "#FFFFFF",
    fontWeight: 600,
    cursor: "pointer",
  },

  success: {
    background: "#123D32",
    border: "1px solid #16A36A",
    borderRadius: 8,
    padding: 15,
    marginBottom: 20,
    color: "#A7F3D0",
  },

  error: {
    background: "#451B25",
    border: "1px solid #EF4444",
    borderRadius: 8,
    padding: 15,
    marginBottom: 20,
    color: "#FCA5A5",
  },
};
