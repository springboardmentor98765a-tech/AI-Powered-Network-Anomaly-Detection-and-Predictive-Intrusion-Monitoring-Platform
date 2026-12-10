"use client";

// NetShield AI — Polls an API every few seconds so pages stay live.
//
// usePolling(loader, intervalMs, enabled, key)
//   loader     async function that returns the data
//   intervalMs how often to refresh
//   enabled    false pauses automatic refresh (manual refresh still works)
//   key        any string; when it changes (for example new filters) the data
//              is reloaded immediately instead of waiting for the next tick

import { useCallback, useEffect, useRef, useState } from "react";

export function usePolling(loader, intervalMs = 5000, enabled = true, key = "") {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const loaderRef = useRef(loader);
  loaderRef.current = loader;

  // Each request gets a number; only the newest answer is shown. This stops an
  // older, slower response from overwriting results for newer filters.
  const requestId = useRef(0);

  const refresh = useCallback(async () => {
    const id = ++requestId.current;
    setLoading(true);
    try {
      const result = await loaderRef.current();
      if (id !== requestId.current) return;
      setData(result);
      setError("");
    } catch (err) {
      if (id !== requestId.current) return;
      setError(err.message || "Unable to load data.");
    } finally {
      if (id === requestId.current) setLoading(false);
    }
  }, []);

  // Load now, and again whenever the key (filters) changes.
  useEffect(() => {
    refresh();
  }, [refresh, key]);

  // Keep refreshing on a timer while enabled.
  useEffect(() => {
    if (!enabled) return undefined;
    const id = setInterval(refresh, intervalMs);
    return () => clearInterval(id);
  }, [refresh, intervalMs, enabled]);

  return { data, error, loading, refresh };
}
