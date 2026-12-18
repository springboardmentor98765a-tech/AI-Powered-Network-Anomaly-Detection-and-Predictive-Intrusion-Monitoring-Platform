import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { useAuth } from "../../context/AuthContext";
import {
  getInterfaces,
  getMonitoringHealth,
  getMonitoringSessions,
  getMonitoringStatus,
  getSessionFlows,
  getSessionIndicators,
  getSessionProtocols,
  getSessionSummary,
  getSessionTimeline,
  startMonitoring,
  stopMonitoring,
} from "../../api/monitoring";
import { getErrorCode, getErrorMessage } from "./format";

const MonitoringContext = createContext(null);
export const useMonitoring = () => useContext(MonitoringContext);

const POLL_MS = 2000;
const EMPTY_DATA = { summary: null, protocols: null, timeline: null, indicators: null, flows: null };
const asList = (data, key) => (Array.isArray(data) ? data : data?.[key] ?? []);

export function MonitoringProvider({ children }) {
  const { hasRole } = useAuth();
  const canControl = hasRole("administrator", "security_analyst");

  const [interfaces, setInterfaces] = useState([]);
  const [selectedInterface, setSelectedInterface] = useState("");
  const [status, setStatus] = useState(null);
  const [health, setHealth] = useState(null);
  const [sessions, setSessions] = useState([]);
  const [selectedSession, setSelectedSession] = useState("");
  const [minutes, setMinutes] = useState("15");
  const [data, setData] = useState(EMPTY_DATA);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null); // { message, code, source: "action" | "poll" }
  const [updatedAt, setUpdatedAt] = useState(null);
  const [refreshKey, setRefreshKey] = useState(0);

  // The backend reports state: "running" | "stopped" | "starting" | "stopping" | "error"
  const running = status?.state === "running";

  // ---------- network interfaces ----------
  const loadInterfaces = useCallback(async () => {
    try {
      const res = await getInterfaces(true);
      const list = asList(res.data, "interfaces");
      setInterfaces(list);
      setSelectedInterface((current) => {
        if (current && list.some((i) => i.id === current)) return current;
        const first = list.find((i) => i.is_up !== false) ?? list[0];
        return first ? first.id : "";
      });
    } catch (err) {
      setError({ message: getErrorMessage(err), code: getErrorCode(err), source: "action" });
    }
  }, []);

  useEffect(() => {
    loadInterfaces();
  }, [loadInterfaces]);

  // Switching session clears the old numbers, so two sessions are never mixed on screen
  useEffect(() => {
    setData(EMPTY_DATA);
  }, [selectedSession]);

  // ---------- polling ----------
  useEffect(() => {
    let cancelled = false;
    let inFlight = false;
    let tick = 0;

    const applySessions = (list) => {
      setSessions(list);
      setSelectedSession((current) => {
        if (current && list.some((s) => String(s.id) === String(current))) return current;
        const pick = list.find((s) => s.status === "running") ?? list[0];
        return pick ? String(pick.id) : "";
      });
    };

    const run = async () => {
      if (inFlight) return; // never start a second round while the first is still running
      inFlight = true;
      const full = tick % 3 === 0; // every 6 seconds
      const slow = tick % 5 === 0; // every 10 seconds
      tick += 1;

      try {
        const range = Number(minutes) || undefined;
        const put = (key) => (res) => {
          if (!cancelled) setData((d) => ({ ...d, [key]: res.data }));
        };

        const jobs = [
          getMonitoringStatus().then((res) => !cancelled && setStatus(res.data)),
          getMonitoringSessions(30).then((res) => !cancelled && applySessions(asList(res.data, "sessions"))),
        ];
        if (selectedSession) {
          jobs.push(getSessionSummary(selectedSession, range).then(put("summary")));
          if (full) {
            jobs.push(getSessionProtocols(selectedSession, range).then(put("protocols")));
            jobs.push(getSessionTimeline(selectedSession, range).then(put("timeline")));
            jobs.push(getSessionFlows(selectedSession, range).then(put("flows")));
          }
          if (slow) jobs.push(getSessionIndicators(selectedSession, range).then(put("indicators")));
        }
        if (slow) jobs.push(getMonitoringHealth().then((res) => !cancelled && setHealth(res.data)));

        const results = await Promise.allSettled(jobs);
        if (cancelled) return;

        const failed = results.find((r) => r.status === "rejected");
        if (failed) {
          // A poll problem never replaces a message about a button the user pressed
          setError((cur) =>
            cur?.source === "action"
              ? cur
              : { message: getErrorMessage(failed.reason), code: getErrorCode(failed.reason), source: "poll" }
          );
        } else {
          setError((cur) => (cur?.source === "poll" ? null : cur));
          setUpdatedAt(new Date());
        }
        setLoading(false);
      } finally {
        inFlight = false;
      }
    };

    run();
    const timer = running ? setInterval(run, POLL_MS) : null;
    return () => {
      cancelled = true;
      if (timer) clearInterval(timer);
    };
  }, [running, selectedSession, minutes, refreshKey]);

  // ---------- start and stop ----------
  const start = async () => {
    if (!selectedInterface) {
      setError({ message: "Select a network interface first.", source: "action" });
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await startMonitoring(selectedInterface);
      setStatus(res.data);
      if (res.data.session_id) setSelectedSession(String(res.data.session_id));
    } catch (err) {
      setError({ message: getErrorMessage(err), code: getErrorCode(err), source: "action" });
    } finally {
      setBusy(false);
    }
  };

  const stop = async () => {
    setBusy(true);
    setError(null);
    try {
      await stopMonitoring();
      const res = await getMonitoringStatus();
      setStatus(res.data);
      setRefreshKey((k) => k + 1);
    } catch (err) {
      setError({ message: getErrorMessage(err), code: getErrorCode(err), source: "action" });
    } finally {
      setBusy(false);
    }
  };

  const value = {
    canControl,
    interfaces,
    selectedInterface,
    setSelectedInterface,
    reloadInterfaces: loadInterfaces,
    status,
    running,
    health,
    sessions,
    selectedSession,
    setSelectedSession,
    minutes,
    setMinutes,
    ...data,
    loading,
    busy,
    error,
    dismissError: () => setError(null),
    updatedAt,
    start,
    stop,
    refresh: () => setRefreshKey((k) => k + 1),
  };

  return <MonitoringContext.Provider value={value}>{children}</MonitoringContext.Provider>;
}