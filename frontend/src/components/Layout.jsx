
import { useState, useEffect, useRef } from "react";
import {
  NavLink,
  Outlet,
  useNavigate,
  useLocation,
} from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import api from "../api/api";

const MENU = [
  { label: "Dashboard", path: "/dashboard", roles: null },
  { label: "My Profile", path: "/profile", roles: null },
  { label: "User Management", roles: ["administrator", "team_lead", "security_analyst"], children: [
    { label: "User Management", path: "/users", roles: ["administrator"] },
    { label: "Team Management", path: "/teams", roles: ["administrator", "team_lead", "security_analyst"] },
    { label: "Roles & Permissions", path: "/roles", roles: ["administrator"] },
    { label: "Audit Logging", path: "/audit-logs", roles: ["administrator", "team_lead"] },
  ]},
  { label: "Network Monitoring", roles: null, children: [
    { label: "Packet Collection", path: "/network-monitoring/packet-collection" },
    { label: "Traffic Monitoring", path: "/network-monitoring/traffic-monitoring" },
    { label: "Protocol Analysis", path: "/network-monitoring/protocol-analysis" },
    { label: "Traffic Visualization", path: "/network-monitoring/traffic-visualization" },
  ]},
  { label: "Anomaly Detection", roles: null, children: [
    { label: "Network Behavior Analysis", path: "/anomaly-detection/network-behavior" },
    { label: "Suspicious Activity Detection", path: "/anomaly-detection/suspicious-activity" },
    { label: "Pattern Recognition", path: "/anomaly-detection/pattern-recognition" },
    { label: "Anomaly Classification", path: "/anomaly-detection/classification" },
  ]},
  { label: "Intrusion Prediction", roles: null, children: [
    { label: "Threat Prediction", path: "/intrusion-prediction/threat-prediction" },
    { label: "Attack Probability Analysis", path: "/intrusion-prediction/attack-probability" },
    { label: "Risk Scoring", path: "/intrusion-prediction/risk-scoring" },
    { label: "Intrusion Forecasting", path: "/intrusion-prediction/forecasting" },
  ]},
  { label: "AI Detection", roles: null, children: [
    { label: "AI Detection Centre", path: "/ai-detection" },
  ]},
  { label: "Alert Management", roles: ["administrator", "security_analyst", "team_lead"], children: [
    { label: "Security Alerts", path: "/alert-management/security-alerts" },
    { label: "Incident Management", path: "/alert-management/incidents" },
    { label: "SLA Dashboard", path: "/alert-management/sla" },
    { label: "Security Reports", path: "/alert-management/reports" },
  ]},
];

export default function Layout() {
  const { user, roles, hasRole, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [expanded, setExpanded] = useState(() => Object.fromEntries(
    MENU.filter((item) => item.children).map((item) => [
      item.label,
      item.children.some((child) => location.pathname === child.path || location.pathname.startsWith(child.path + "/")) ||
        (item.label === "Network Monitoring" && location.pathname.startsWith("/network-monitoring")) ||
        (item.label === "Anomaly Detection" && location.pathname.startsWith("/anomaly-detection")) ||
        (item.label === "Intrusion Prediction" && location.pathname.startsWith("/intrusion-prediction")) ||
                (item.label === "AI Detection" && location.pathname.startsWith("/ai-detection")) ||
        (item.label === "Alert Management" && location.pathname.startsWith("/alert-management"))
    ])
  ));

  // Notification states
  const [notifications, setNotifications] = useState([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [showNotifications, setShowNotifications] = useState(false);
  const [popupNotification, setPopupNotification] = useState(null);

  // Tracks notifications already seen by the current session.
  const knownNotificationIds = useRef(new Set());
  const initialFetchDone = useRef(false);

  useEffect(() => {
    const activeGroup = MENU.find((item) => item.children?.some((child) =>
      location.pathname === child.path || location.pathname.startsWith(child.path + "/")
    ));
    if (activeGroup) setExpanded((prev) => ({ ...prev, [activeGroup.label]: true }));
  }, [location.pathname]);

  // ==========================================
  // FETCH NOTIFICATIONS EVERY 10 SECONDS
  // ==========================================

  useEffect(() => {
    if (!user?.id) return;

    let isMounted = true;

    knownNotificationIds.current = new Set();
    initialFetchDone.current = false;
    setNotifications([]);
    setUnreadCount(0);
    setPopupNotification(null);

    const fetchNotifications = async () => {
      try {
        const response = await api.get("/alerts/notifications");

        if (!isMounted) return;

        const notificationList = response.data.notifications || [];
        const unread = response.data.unread_count || 0;

        if (!initialFetchDone.current) {
          // Do not show old notifications as new pop-ups on login.
          notificationList.forEach((item) => {
            knownNotificationIds.current.add(item.id);
          });

          initialFetchDone.current = true;
        } else {
          // Detect notifications received since the previous fetch.
          const newNotifications = notificationList.filter(
            (item) => !knownNotificationIds.current.has(item.id)
          );

          notificationList.forEach((item) => {
            knownNotificationIds.current.add(item.id);
          });

          if (newNotifications.length > 0) {
            setPopupNotification(newNotifications[0]);
          }
        }

        setNotifications(notificationList);
        setUnreadCount(unread);
      } catch (error) {
        console.error("Could not fetch notifications:", error);
      }
    };

    fetchNotifications();

    const interval = setInterval(fetchNotifications, 10000);

    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, [user?.id]);

  // ==========================================
  // AUTO CLOSE POP-UP AFTER 7 SECONDS
  // ==========================================

  useEffect(() => {
    if (!popupNotification) return;

    const timer = setTimeout(() => {
      setPopupNotification(null);
    }, 7000);

    return () => clearTimeout(timer);
  }, [popupNotification]);

  // ==========================================
  // MARK ONE NOTIFICATION AS READ
  // ==========================================

  const markAsRead = async (notificationId) => {
    try {
      await api.patch(
        `/alerts/notifications/${notificationId}/read`
      );

      setNotifications((prev) =>
        prev.map((item) =>
          item.id === notificationId
            ? { ...item, is_read: true }
            : item
        )
      );

      setUnreadCount((prev) => Math.max(0, prev - 1));
    } catch (error) {
      console.error("Could not mark notification as read:", error);
    }
  };

  // ==========================================
  // MARK ALL NOTIFICATIONS AS READ
  // ==========================================

  const markAllAsRead = async () => {
    try {
      await api.patch("/alerts/notifications/read-all");

      setNotifications((prev) =>
        prev.map((item) => ({ ...item, is_read: true }))
      );

      setUnreadCount(0);
    } catch (error) {
      console.error("Could not mark all notifications as read:", error);
    }
  };

  // ==========================================
  // OPEN NOTIFICATION
  // ==========================================

  const openNotification = async (notification) => {
    if (!notification.is_read) {
      await markAsRead(notification.id);
    }

    setShowNotifications(false);
    setPopupNotification(null);

    if (notification.alert_id) {
      navigate("/alert-management/security-alerts");
    }
  };

  const toggleMenu = (label) => {
    setExpanded((prev) => ({
      ...prev,
      [label]: !prev[label],
    }));
  };

  const handleLogout = async () => {
    await logout();
    navigate("/login");
  };

  const visibleMenu = MENU.filter(
    (item) => !item.roles || hasRole(...item.roles)
  );

  return (
    <div className="ns-layout" style={styles.wrapper}>
      {/* SIDEBAR */}

      <aside className="ns-sidebar" style={styles.sidebar}>
        <h3 style={styles.brand}>
          Net<span style={{ color: "#3B9BFF" }}>Shield</span>
        </h3>

        <nav style={styles.nav}>
          {visibleMenu.map((item) => {
            const isExpanded = expanded[item.label];

            if (item.children) {
              const isParentActive = item.children.some(
                (child) => location.pathname === child.path || location.pathname.startsWith(child.path + "/")
              ) || (item.label === "Network Monitoring" && location.pathname.startsWith("/network-monitoring")) ||
                (item.label === "Anomaly Detection" && location.pathname.startsWith("/anomaly-detection")) ||
                (item.label === "Intrusion Prediction" && location.pathname.startsWith("/intrusion-prediction")) ||
                (item.label === "AI Detection" && location.pathname.startsWith("/ai-detection")) ||
                (item.label === "Alert Management" && location.pathname.startsWith("/alert-management"));

              return (
                <div key={item.label}>
                  <button
                    onClick={() => toggleMenu(item.label)}
                    style={{
                      ...styles.parentLink,
                      background: isParentActive ? "#102D59" : "transparent",
                      color: isParentActive ? "#FFFFFF" : "#AFC4E5",
                    }}
                  >
                    <span>{item.label}</span>
                    <span style={styles.arrow}>
                      {isExpanded ? "▼" : "▶"}
                    </span>
                  </button>

                  {isExpanded && (
                    <div style={styles.subMenu}>
                      {item.children.filter((child) => !child.roles || hasRole(...child.roles)).map((child, index) => (
                        <NavLink
                          key={`${child.path}-${index}`}
                          to={child.path}
                          style={({ isActive }) => ({
                            ...styles.subLink,
                            background: isActive ? "#1677E8" : "transparent",
                            color: isActive ? "#FFFFFF" : "#AFC4E5",
                          })}
                        >
                          <span style={styles.subDot}>•</span>
                          {child.label}
                        </NavLink>
                      ))}
                    </div>
                  )}
                </div>
              );
            }

            return (
              <NavLink
                key={item.path}
                to={item.path}
                style={({ isActive }) => ({
                  ...styles.link,
                  background: isActive ? "#1677E8" : "transparent",
                  color: isActive ? "#FFFFFF" : "#AFC4E5",
                })}
              >
                {item.label}
              </NavLink>
            );
          })}
        </nav>

        <div style={styles.footer}>
          <div style={styles.userName}>
            {user?.name || "User"}
          </div>

          <div style={styles.userRole}>
            {(roles || [])
              .map((r) => r.replace("_", " "))
              .join(", ")}
          </div>

          <button style={styles.logout} onClick={handleLogout}>
            Logout
          </button>
        </div>
      </aside>

      {/* MAIN CONTENT */}

      <main className="ns-main" style={styles.main}>
        <header style={styles.topbar}>
          <div style={styles.topbarWelcome}>
            Welcome, {user?.name || "User"}
          </div>

          {/* NOTIFICATION BELL */}

          <div style={styles.notificationContainer}>
            <button
              style={styles.bellButton}
              onClick={() => setShowNotifications((prev) => !prev)}
              title="Notifications"
              aria-label="Open notifications"
            >
              <span style={{ fontSize: 23 }}>🔔</span>

              {unreadCount > 0 && (
                <span style={styles.badge}>
                  {unreadCount > 99 ? "99+" : unreadCount}
                </span>
              )}
            </button>

            {/* NOTIFICATION PANEL */}

            {showNotifications && (
              <div style={styles.notificationPanel}>
                <div style={styles.panelHeader}>
                  <strong>Notifications</strong>

                  <button
                    style={styles.closePanel}
                    onClick={() => setShowNotifications(false)}
                  >
                    ✕
                  </button>
                </div>

                <div style={styles.panelActions}>
                  <span style={styles.unreadText}>
                    {unreadCount} unread
                  </span>

                  {unreadCount > 0 && (
                    <button
                      style={styles.markAllButton}
                      onClick={markAllAsRead}
                    >
                      Mark all as read
                    </button>
                  )}
                </div>

                <div style={styles.notificationList}>
                  {notifications.length === 0 ? (
                    <div style={styles.emptyNotifications}>
                      No notifications yet.
                    </div>
                  ) : (
                    notifications.map((item) => (
                      <button
                        key={item.id}
                        style={{
                          ...styles.notificationItem,
                          background: item.is_read
                            ? "#0D2045"
                            : "#142F58",
                        }}
                        onClick={() => openNotification(item)}
                      >
                        <div style={styles.notificationItemHeader}>
                          <strong>{item.title}</strong>

                          {!item.is_read && (
                            <span style={styles.unreadDot} />
                          )}
                        </div>

                        <p style={styles.notificationMessage}>
                          {item.message}
                        </p>

                        <span style={styles.notificationDate}>
                          {item.created_at
                            ? new Date(item.created_at).toLocaleString()
                            : ""}
                        </span>
                      </button>
                    ))
                  )}
                </div>
              </div>
            )}
          </div>
        </header>

        <Outlet />
      </main>

      {/* NEW NOTIFICATION POP-UP */}

      {popupNotification && (
        <div style={styles.toast}>
          <div style={styles.toastHeader}>
            <div style={styles.toastTitle}>
              <span style={{ fontSize: 20 }}>🚨</span>
              New Security Alert
            </div>

            <button
              style={styles.toastClose}
              onClick={() => setPopupNotification(null)}
            >
              ✕
            </button>
          </div>

          <strong style={styles.toastAlertTitle}>
            {popupNotification.title}
          </strong>

          <p style={styles.toastMessage}>
            {popupNotification.message}
          </p>

          <button
            style={styles.toastAction}
            onClick={() => openNotification(popupNotification)}
          >
            View Alert
          </button>
        </div>
      )}
    </div>
  );
}

const styles = {
  wrapper: {
    display: "flex",
    minHeight: "100vh",
    background: "#07152F",
  },

  sidebar: {
    width: 260,
    minWidth: 260,
    height: "100vh",
    position: "sticky",
    top: 0,
    overflow: "hidden",
    background: "#050F26",
    borderRight: "1px solid #1B3566",
    padding: 20,
    display: "flex",
    flexDirection: "column",
  },

  brand: {
    margin: "0 0 24px 0",
    fontSize: 22,
    fontWeight: 700,
    color: "#FFFFFF",
  },

  nav: {
    display: "flex",
    flexDirection: "column",
    gap: 6,
    flex: 1,
    overflowY: "auto",
    paddingRight: 4,
  },

  link: {
    display: "block",
    padding: "10px 12px",
    borderRadius: 6,
    textDecoration: "none",
    fontSize: 15,
  },

  parentLink: {
    width: "100%",
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    padding: "11px 12px",
    border: "none",
    borderRadius: 6,
    fontSize: 15,
    textAlign: "left",
    cursor: "pointer",
    transition: "background 160ms ease, color 160ms ease",
  },

  arrow: {
    fontSize: 11,
    color: "#3B9BFF",
  },

  subMenu: {
    display: "flex",
    flexDirection: "column",
    marginLeft: 12,
    marginTop: 4,
    marginBottom: 6,
    paddingLeft: 10,
    borderLeft: "1px solid #24437F",
    gap: 3,
  },

  subLink: {
    display: "flex",
    alignItems: "center",
    gap: 8,
    padding: "9px 10px",
    borderRadius: 5,
    textDecoration: "none",
    fontSize: 13,
    transition: "background 160ms ease, color 160ms ease",
  },

  subDot: {
    color: "#3B9BFF",
    fontSize: 17,
  },

  footer: {
    borderTop: "1px solid #1B3566",
    paddingTop: 16,
  },

  userName: {
    fontWeight: 600,
    color: "#FFFFFF",
  },

  userRole: {
    fontSize: 13,
    color: "#AFC4E5",
    marginBottom: 12,
    textTransform: "capitalize",
  },

  logout: {
    width: "100%",
    padding: 10,
    border: "1px solid #24437F",
    borderRadius: 6,
    background: "#0D2045",
    color: "#FFFFFF",
    cursor: "pointer",
  },

  main: {
    flex: 1,
    padding: 30,
    background: "#07152F",
    minWidth: 0,
  },

  topbar: {
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    marginBottom: 25,
    paddingBottom: 15,
    borderBottom: "1px solid #1B3566",
    position: "relative",
    zIndex: 10,
  },

  topbarWelcome: {
    color: "#FFFFFF",
    fontSize: 18,
    fontWeight: 600,
  },

  notificationContainer: {
    position: "relative",
  },

  bellButton: {
    position: "relative",
    background: "#0D2045",
    border: "1px solid #24437F",
    borderRadius: 8,
    width: 46,
    height: 42,
    cursor: "pointer",
  },

  badge: {
    position: "absolute",
    top: -8,
    right: -8,
    minWidth: 19,
    height: 19,
    padding: "0 4px",
    borderRadius: 20,
    background: "#EF4444",
    color: "#FFFFFF",
    fontSize: 11,
    fontWeight: 700,
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
  },

  notificationPanel: {
    position: "absolute",
    top: 52,
    right: 0,
    width: 360,
    maxWidth: "calc(100vw - 30px)",
    background: "#0A1B39",
    border: "1px solid #24437F",
    borderRadius: 10,
    boxShadow: "0 10px 35px rgba(0,0,0,0.5)",
    overflow: "hidden",
    zIndex: 1000,
  },

  panelHeader: {
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    padding: 15,
    color: "#FFFFFF",
    borderBottom: "1px solid #24437F",
  },

  closePanel: {
    background: "transparent",
    color: "#AFC4E5",
    border: "none",
    cursor: "pointer",
    fontSize: 17,
  },

  panelActions: {
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    padding: "10px 15px",
  },

  unreadText: {
    color: "#AFC4E5",
    fontSize: 12,
  },

  markAllButton: {
    background: "transparent",
    border: "none",
    color: "#3B9BFF",
    cursor: "pointer",
    fontSize: 12,
  },

  notificationList: {
    maxHeight: 380,
    overflowY: "auto",
  },

  emptyNotifications: {
    padding: 25,
    textAlign: "center",
    color: "#AFC4E5",
    fontSize: 14,
  },

  notificationItem: {
    width: "100%",
    display: "block",
    textAlign: "left",
    padding: 14,
    border: "none",
    borderTop: "1px solid #24437F",
    cursor: "pointer",
    color: "#FFFFFF",
  },

  notificationItemHeader: {
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    gap: 8,
    fontSize: 13,
  },

  unreadDot: {
    width: 8,
    height: 8,
    minWidth: 8,
    borderRadius: "50%",
    background: "#3B9BFF",
  },

  notificationMessage: {
    color: "#AFC4E5",
    fontSize: 12,
    lineHeight: 1.5,
    margin: "8px 0",
  },

  notificationDate: {
    color: "#7F9ABB",
    fontSize: 10,
  },

  toast: {
    position: "fixed",
    top: 22,
    right: 22,
    width: 340,
    maxWidth: "calc(100vw - 44px)",
    background: "#0D2045",
    border: "1px solid #EF4444",
    borderLeft: "5px solid #EF4444",
    borderRadius: 10,
    padding: 16,
    color: "#FFFFFF",
    boxShadow: "0 10px 35px rgba(0,0,0,0.5)",
    zIndex: 2000,
  },

  toastHeader: {
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    marginBottom: 12,
  },

  toastTitle: {
    display: "flex",
    alignItems: "center",
    gap: 8,
    fontWeight: 700,
    color: "#FCA5A5",
    fontSize: 14,
  },

  toastClose: {
    background: "transparent",
    border: "none",
    color: "#AFC4E5",
    fontSize: 17,
    cursor: "pointer",
  },

  toastAlertTitle: {
    fontSize: 14,
    color: "#FFFFFF",
  },

  toastMessage: {
    fontSize: 12,
    lineHeight: 1.6,
    color: "#AFC4E5",
    margin: "8px 0 14px",
  },

  toastAction: {
    background: "#1677E8",
    border: "none",
    borderRadius: 5,
    padding: "9px 14px",
    color: "#FFFFFF",
    cursor: "pointer",
    fontWeight: 600,
  },
};
