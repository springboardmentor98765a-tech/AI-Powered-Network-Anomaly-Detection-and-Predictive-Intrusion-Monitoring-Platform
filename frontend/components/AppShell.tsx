"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Bell,
  Brain,
  Cpu,
  LayoutDashboard,
  Lock,
  LogOut,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  Users,
  Wifi,
} from "lucide-react";
import API from "@/services/api";
import { useAuth } from "@/hooks/useAuth";
import { useMonitoringSocket } from "@/hooks/useMonitoringSocket";
import type { SecurityAlertItem, SensorSnapshot } from "@/types";

interface AppShellProps {
  children: React.ReactNode;
  searchQuery?: string;
  onSearchChange?: (q: string) => void;
  onLiveEvent?: () => void;
}

const SIDEBAR_NAV = [
  { name: "Overview", href: "/dashboard", icon: LayoutDashboard },
  { name: "Network Monitoring", href: "/monitoring", icon: Activity },
  { name: "Anomaly Detection", href: "/anomalies", icon: ShieldAlert },
  { name: "Intrusion Prediction", href: "/predictions", icon: Brain },
  { name: "Security Alerts", href: "/alerts", icon: AlertTriangle },
  { name: "Incident Management", href: "/incidents", icon: Lock },
  { name: "AI Models", href: "/models", icon: Cpu },
  { name: "Analytics & Reports", href: "/analytics", icon: BarChart3 },
  { name: "User Management", href: "/users", icon: Users },
  { name: "Settings", href: "/settings", icon: Settings },
];

export default function AppShell({
  children,
  searchQuery = "",
  onSearchChange,
  onLiveEvent,
}: AppShellProps) {
  const { user, loading, logout } = useAuth();
  const pathname = usePathname();
  const router = useRouter();

  const [sensor, setSensor] = useState<SensorSnapshot | null>(null);
  const [alerts, setAlerts] = useState<SecurityAlertItem[]>([]);
  const [bellOpen, setBellOpen] = useState(false);
  const [criticalBanner, setCriticalBanner] = useState<string | null>(null);

  const fetchHeaderTelemetry = async () => {
    try {
      const [statusRes, alertRes] = await Promise.all([
        API.get<SensorSnapshot>("/api/network/status"),
        API.get<{ total: number; items: SecurityAlertItem[] }>("/api/alerts", {
          params: { limit: 6 },
        }),
      ]);
      setSensor(statusRes.data);
      setAlerts(alertRes.data.items || []);
    } catch {
      // Silently ignore during unauthenticated transitions
    }
  };

  useMonitoringSocket((msg) => {
    if (msg.type === "critical_alert" && msg.data) {
      const cat = String(msg.data.attack_category || "Threat");
      const src = String(msg.data.source_ip || "");
      const sev = String(msg.data.severity || "CRITICAL");
      setCriticalBanner(`${sev} ALERT: ${cat} detected from ${src}`);
      setTimeout(() => setCriticalBanner(null), 8000);
    }
    if (
      msg.type === "traffic_update" ||
      msg.type === "sensor_status" ||
      msg.type === "anomaly_detected" ||
      msg.type === "critical_alert"
    ) {
      fetchHeaderTelemetry();
      onLiveEvent?.();
    }
  });

  useEffect(() => {
    if (!loading && !user) {
      router.replace("/login");
    } else if (user) {
      fetchHeaderTelemetry();
    }
  }, [loading, user]);

  if (loading) {
    return (
      <div className="min-h-screen bg-[#050a14] flex items-center justify-center text-slate-300">
        <div className="flex items-center gap-3 text-sm">
          <Shield className="w-5 h-5 text-cyan-400 animate-pulse" />
          <span>Verifying NetShield AI session...</span>
        </div>
      </div>
    );
  }

  if (!user) {
    return null;
  }

  const handleLogout = async () => {
    await logout();
    router.push("/login");
  };

  const sensorStatus = sensor?.status || "Disconnected";
  const statusColor =
    sensorStatus === "Capturing"
      ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
      : sensorStatus === "Connected" || sensorStatus === "Processing"
      ? "bg-cyan-500/15 text-cyan-300 border-cyan-500/30"
      : "bg-slate-800/80 text-slate-400 border-slate-700";

  const activeAlertCount = alerts.filter((a) => a.status === "NEW").length;

  return (
    <div className="min-h-screen bg-[#050a14] text-slate-100 flex">
      {/* Sidebar */}
      <aside className="w-64 shrink-0 border-r border-slate-800/80 bg-[#070d1a] flex flex-col justify-between">
        <div>
          <div className="px-5 py-5 border-b border-slate-800/80 flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
              <Shield className="w-5 h-5 text-white" />
            </div>
            <div>
              <h1 className="text-sm font-bold tracking-wider text-white">
                NETSHIELD AI
              </h1>
              <p className="text-[11px] text-cyan-400/90">
                SOC Threat Platform
              </p>
            </div>
          </div>

          <div className="px-3 py-4">
            <p className="px-3 mb-2 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
              Security Operations
            </p>
            <nav className="space-y-1">
              {SIDEBAR_NAV.map((item) => {
                const Icon = item.icon;
                const active = pathname === item.href;
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    className={`flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition ${
                      active
                        ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                        : "text-slate-400 hover:text-slate-100 hover:bg-slate-800/50"
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.name}</span>
                  </Link>
                );
              })}
            </nav>
          </div>
        </div>

        <div className="p-3 border-t border-slate-800/80">
          <button
            onClick={handleLogout}
            className="w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium text-rose-300 hover:bg-rose-500/10 transition"
          >
            <LogOut className="w-4 h-4" />
            <span>Logout</span>
          </button>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Topbar */}
        <header className="h-16 border-b border-slate-800/80 bg-[#070d1a]/90 backdrop-blur px-6 flex items-center justify-between gap-4 sticky top-0 z-20">
          <div className="relative w-full max-w-md">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => onSearchChange?.(e.target.value)}
              placeholder="Search IPs, attack categories, protocols..."
              className="w-full bg-slate-900/90 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-sm text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500/60"
            />
          </div>

          <div className="flex items-center gap-3">
            {/* Sensor Status Indicator */}
            <div
              className={`hidden sm:flex items-center gap-2 px-3 py-1.5 rounded-full border text-xs font-medium ${statusColor}`}
            >
              <Wifi className="w-3.5 h-3.5" />
              <span>Sensor: {sensorStatus}</span>
              {sensor?.running && (
                <span className="px-1.5 py-0.5 rounded bg-slate-950/60 text-[10px] uppercase tracking-wider">
                  {sensor.mode === "DEMO" ? "Demo Replay" : "Live TShark"}
                </span>
              )}
            </div>

            {/* Notification Bell */}
            <div className="relative">
              <button
                onClick={() => setBellOpen((prev) => !prev)}
                className="relative p-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 hover:text-white hover:border-slate-700"
                aria-label="Security Alert Notifications"
              >
                <Bell className="w-4 h-4" />
                {activeAlertCount > 0 && (
                  <span className="absolute -top-1 -right-1 w-4 h-4 rounded-full bg-rose-500 text-[10px] font-bold text-white flex items-center justify-center">
                    {activeAlertCount}
                  </span>
                )}
              </button>

              {bellOpen && (
                <div className="absolute right-0 mt-2 w-80 rounded-xl bg-[#0b1324] border border-slate-800 shadow-2xl p-3 z-30">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-xs font-semibold text-slate-200">
                      Recent Security Alerts
                    </span>
                    <Link
                      href="/alerts"
                      onClick={() => setBellOpen(false)}
                      className="text-[11px] text-cyan-400 hover:underline"
                    >
                      View all
                    </Link>
                  </div>
                  {alerts.length === 0 ? (
                    <p className="text-xs text-slate-400 py-3">
                      No security alerts triggered yet.
                    </p>
                  ) : (
                    <div className="space-y-2 max-h-64 overflow-y-auto">
                      {alerts.map((a) => (
                        <div
                          key={a.id}
                          className="p-2 rounded-lg bg-slate-900/90 border border-slate-800 text-xs"
                        >
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-slate-100">
                              {a.attack_category}
                            </span>
                            <span
                              className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                                a.severity === "CRITICAL"
                                  ? "bg-rose-500/20 text-rose-300"
                                  : a.severity === "HIGH"
                                  ? "bg-orange-500/20 text-orange-300"
                                  : "bg-amber-500/20 text-amber-300"
                              }`}
                            >
                              {a.severity}
                            </span>
                          </div>
                          <p className="text-slate-400 mt-0.5">
                            {a.source_ip} → {a.dest_ip}:{a.dst_port} ({a.protocol})
                          </p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Profile Badge */}
            <div className="flex items-center gap-2.5 pl-3 border-l border-slate-800">
              <div className="w-8 h-8 rounded-full bg-gradient-to-br from-blue-600 to-purple-600 flex items-center justify-center text-xs font-bold text-white">
                {user.full_name?.slice(0, 2).toUpperCase() || "US"}
              </div>
              <div className="hidden md:block text-left">
                <p className="text-xs font-semibold text-slate-100 leading-tight">
                  {user.full_name}
                </p>
                <p className="text-[11px] text-cyan-400 leading-tight">
                  {user.roles?.[0] || "Analyst"}
                </p>
              </div>
            </div>
          </div>
        </header>

        {criticalBanner && (
          <div className="mx-6 mt-4 p-3 rounded-lg bg-rose-500/15 border border-rose-500/40 text-xs text-rose-200 flex items-center justify-between">
            <span className="font-semibold">{criticalBanner}</span>
            <Link href="/alerts" className="underline text-rose-300 font-semibold">
              Open Alerts
            </Link>
          </div>
        )}

        {/* Page Body */}
        <main className="flex-1 p-6 max-w-[1600px] w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
}
