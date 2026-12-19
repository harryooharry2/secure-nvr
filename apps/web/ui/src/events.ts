import { useCallback, useEffect, useRef, useState } from "react";

export type Dashboard = "security" | "nvr" | "camera" | "lab" | "manager";

export interface EventsState<T> {
  data: T | null;
  connected: boolean;
  /** Error reported by the gateway for the latest snapshot (backend unavailable etc.). */
  error: string | null;
}

/** Events the gateway pushes between the 1 s snapshots. */
export type PushedEvent = "stream" | "log" | "log-cleared" | "source" | "system";
export type PushHandlers = Partial<Record<PushedEvent, (data: unknown) => void>>;

/** Versioned camera stream state change (CAMERA_STREAM_* / CAMERA_DISCONNECTED / CAMERA_SOURCE_CHANGED). */
export interface StreamEvent {
  type: string;
  cameraId: string;
  cameraName?: string;
  streamId: string | null;
  state: string;
  stateVersion: number;
  timestamp: number;
  lastFrameSequence: number | null;
  transmission?: string;
  presence?: string;
  reason?: string | null;
  playback?: { playing: boolean; ended: boolean; positionSec: number; sourceRevision: number | null } | null;
}

/**
 * A gateway error snapshot is `{error: {code, message}}`. Backend statuses may carry their own
 * `error` string (e.g. a Manager's "ACCESS_REVOKED"); those are normal snapshots.
 */
function gatewayError(payload: unknown): { code: string; message: string } | null {
  if (typeof payload !== "object" || payload === null) return null;
  const error = (payload as { error?: unknown }).error;
  if (typeof error !== "object" || error === null || !("code" in error)) return null;
  const { code, message } = error as { code: unknown; message?: unknown };
  return { code: String(code), message: String(message ?? "") };
}

/**
 * Subscribes to the gateway's 1 s state stream for one dashboard, plus the events it pushes in between.
 * `onLogout` fires when the session ends server-side or the stream is refused.
 */
export function useEvents<T>(dashboard: Dashboard, onLogout: () => void, cameraId?: string,
  handlers?: PushHandlers): EventsState<T> {
  const [state, setState] = useState<EventsState<T>>({ data: null, connected: false, error: null });
  const handlersRef = useRef(handlers);
  handlersRef.current = handlers;

  useEffect(() => {
    const query = new URLSearchParams({ dashboard });
    if (cameraId) {
      query.set("cameraId", cameraId);
    }
    const source = new EventSource(`/v1/ui/events?${query}`);
    source.addEventListener("state", (event) => {
      const payload = JSON.parse((event as MessageEvent<string>).data) as T;
      const failure = gatewayError(payload);
      if (failure) {
        setState((prev) => ({ data: prev.data, connected: true, error: `${failure.code}: ${failure.message}` }));
      } else {
        setState({ data: payload, connected: true, error: null });
      }
    });
    for (const name of ["stream", "log", "log-cleared", "source", "system"] as PushedEvent[]) {
      source.addEventListener(name, (event) => {
        handlersRef.current?.[name]?.(JSON.parse((event as MessageEvent<string>).data));
      });
    }
    source.addEventListener("logout", () => {
      source.close();
      onLogout();
    });
    source.onerror = () => {
      setState((prev) => ({ ...prev, connected: false }));
      if (source.readyState === EventSource.CLOSED) {
        onLogout();
      }
    };
    return () => source.close();
  }, [dashboard, cameraId, onLogout]);

  return state;
}

/** Latest stream state per camera; an older stateVersion never overwrites a newer one. */
export function useStreamStates() {
  const [states, setStates] = useState<Record<string, StreamEvent>>({});
  const apply = useCallback((data: unknown) => {
    const event = data as StreamEvent;
    setStates((prev) => {
      const current = prev[event.cameraId];
      if (current && current.stateVersion > event.stateVersion) return prev;
      return { ...prev, [event.cameraId]: event };
    });
  }, []);
  return { states, apply };
}
