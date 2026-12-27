"use client";

import { useEffect, useRef, useState } from "react";
import { WS_BASE_URL } from "@/services/api";

export interface WSMessage {
  type: string;
  data?: Record<string, unknown>;
}

export function useMonitoringSocket(onMessage?: (msg: WSMessage) => void) {
  const [connected, setConnected] = useState(false);
  const callbackRef = useRef(onMessage);
  callbackRef.current = onMessage;

  useEffect(() => {
    let ws: WebSocket | null = null;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let pingInterval: ReturnType<typeof setInterval> | null = null;
    let cancelled = false;

    const connect = () => {
      if (cancelled) return;
      try {
        ws = new WebSocket(`${WS_BASE_URL}/ws/monitoring`);
        ws.onopen = () => {
          setConnected(true);
          pingInterval = setInterval(() => {
            if (ws && ws.readyState === WebSocket.OPEN) {
              ws.send("ping");
            }
          }, 20000);
        };
        ws.onmessage = (evt) => {
          try {
            const parsed = JSON.parse(evt.data) as WSMessage;
            if (parsed.type !== "pong") {
              callbackRef.current?.(parsed);
            }
          } catch {
            // Ignore malformed socket frames
          }
        };
        ws.onclose = () => {
          setConnected(false);
          if (pingInterval) clearInterval(pingInterval);
          if (!cancelled) {
            timer = setTimeout(connect, 4000);
          }
        };
        ws.onerror = () => {
          ws?.close();
        };
      } catch {
        setConnected(false);
      }
    };

    connect();

    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
      if (pingInterval) clearInterval(pingInterval);
      ws?.close();
    };
  }, []);

  return { connected };
}
