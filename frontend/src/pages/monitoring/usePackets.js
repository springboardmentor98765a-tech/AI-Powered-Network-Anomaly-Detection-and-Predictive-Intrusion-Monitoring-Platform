import { useEffect, useState } from "react";
import { getSessionPackets } from "../../api/monitoring";
import { getErrorMessage } from "./format";

// Turns the filter boxes into request parameters, leaving out empty boxes
export function buildPacketParams(filters, minutes) {
  const params = {};
  if (minutes) params.minutes = Number(minutes);
  Object.entries(filters).forEach(([key, value]) => {
    const text = String(value ?? "").trim();
    if (text) params[key] = key === "port" ? Number(text) : text;
  });
  return params;
}

// Waits until the user stops typing, so one request is sent instead of one per keystroke
export function useDebounced(value, delay = 500) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(timer);
  }, [value, delay]);
  return debounced;
}

// Loads one page of packets. When "live" is true it refreshes every 2 seconds.
export default function usePackets({ sessionId, minutes, filters, page, pageSize, live }) {
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const filtersKey = JSON.stringify(filters);

  useEffect(() => {
    if (!sessionId) {
      setResult(null);
      return undefined;
    }
    let cancelled = false;
    let inFlight = false;

    const load = async (first) => {
      if (inFlight) return;
      inFlight = true;
      if (first) setLoading(true);
      try {
        const params = {
          ...buildPacketParams(filters, minutes),
          limit: pageSize,
          offset: (page - 1) * pageSize,
        };
        const res = await getSessionPackets(sessionId, params);
        if (!cancelled) {
          setResult(res.data);
          setError("");
        }
      } catch (err) {
        if (!cancelled) setError(getErrorMessage(err));
      } finally {
        inFlight = false;
        if (!cancelled && first) setLoading(false);
      }
    };

    load(true);
    const timer = live ? setInterval(() => load(false), 2000) : null;
    return () => {
      cancelled = true;
      if (timer) clearInterval(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionId, minutes, filtersKey, page, pageSize, live]);

  return { result, loading, error };
}