import { FormEvent, ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { describeError } from "./api";
import { FeedStats, LiveFeed } from "./live";

// ------------------------------------------------------------------ formatting

export function short(id: string | null | undefined, length = 8): string {
  return id ? id.replace(/-/g, "").slice(0, length) : "-";
}

export function ago(epochMs: number | null | undefined, nowMs = Date.now()): string {
  if (!epochMs) return "-";
  const delta = Math.max(0, nowMs - epochMs);
  if (delta < 1000) return `${Math.round(delta)} ms 전`;
  if (delta < 60_000) return `${(delta / 1000).toFixed(1)} s 전`;
  return `${Math.round(delta / 60_000)} 분 전`;
}

export function bps(value: number | null | undefined): string {
  if (!value) return "0 bps";
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(2)} Mbps`;
  return `${Math.round(value / 1000)} kbps`;
}

export function ms(value: number | null | undefined): string {
  return value === null || value === undefined ? "-" : `${value.toFixed(value < 10 ? 2 : 0)} ms`;
}

export function dateTime(iso: string | null | undefined): string {
  if (!iso) return "-";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString("ko-KR", { hour12: false });
}

const GOOD = new Set(["OK", "ACTIVE", "APPROVED", "STREAMING", "READY", "CONNECTED", "ASSIGNED", "ACKED",
  "SUCCEEDED", "DONE", "VALID", "playing", "PLAYING", "RUNNING", "OPENED", "EXISTING", "RELOADED", "PRESENT"]);
const BAD = new Set(["FAIL", "DENIED", "REVOKED", "ERROR", "SOURCE_ERROR", "FAILED", "EXPIRED", "UNAVAILABLE",
  "DISCONNECTED", "OFFLINE", "PARTIAL", "unauthorized", "unsupported", "error", "INVALID", "DECOMMISSIONED",
  "GONE", "CLOSED"]);

export function Badge({ value, label }: { value: string | null | undefined; label?: string }) {
  const text = value ?? "-";
  const tone = GOOD.has(text) ? "good" : BAD.has(text) ? "bad" : text === "-" ? "none" : "warn";
  return <span className={`badge ${tone}`}>{label ?? text}</span>;
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="field">
      <span className="field-label">{label}</span>
      <span className="field-value">{children}</span>
    </div>
  );
}

// ------------------------------------------------------------------ layout (FR-00)

/** Input/settings on the left, preview on the right, controls and status at the bottom. */
export function Workspace({ left, right, bottom }: { left: ReactNode; right: ReactNode; bottom: ReactNode }) {
  return (
    <div className="workspace">
      <section className="ws-left">{left}</section>
      <section className="ws-right">{right}</section>
      <section className="ws-bottom">{bottom}</section>
    </div>
  );
}

export function Panel({ title, actions, children, className }: {
  title: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={`panel ${className ?? ""}`}>
      <div className="panel-head">
        <h3>{title}</h3>
        {actions && <div className="panel-actions">{actions}</div>}
      </div>
      {children}
    </div>
  );
}

// ------------------------------------------------------------------ actions

/** Tracks one in-flight request per button and keeps the last error or success message for display. */
export function useAction() {
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<{ kind: "ok" | "error"; text: string } | null>(null);

  const run = useCallback(async (key: string, action: () => Promise<unknown>, success?: string) => {
    setBusy(key);
    setMessage(null);
    try {
      await action();
      if (success) setMessage({ kind: "ok", text: success });
      return true;
    } catch (error) {
      setMessage({ kind: "error", text: describeError(error) });
      return false;
    } finally {
      setBusy(null);
    }
  }, []);

  const view = message ? <p className={message.kind === "ok" ? "notice" : "error"}>{message.text}</p> : null;
  return { busy, run, message: view, setMessage };
}

// ------------------------------------------------------------------ confirmation dialog

interface DialogRequest {
  title: string;
  body: ReactNode;
  confirm: string;
  danger?: boolean;
  reason?: boolean;
  resolve: (result: { reason: string } | null) => void;
}

/** Promise-based modal so destructive actions always get an explicit confirmation (optionally with a reason). */
export function useDialog() {
  const [request, setRequest] = useState<DialogRequest | null>(null);

  const ask = useCallback((options: Omit<DialogRequest, "resolve">) =>
    new Promise<{ reason: string } | null>((resolve) => setRequest({ ...options, resolve })), []);

  const element = request ? (
    <Dialog request={request} onDone={(result) => {
      request.resolve(result);
      setRequest(null);
    }} />
  ) : null;
  return { ask, element };
}

function Dialog({ request, onDone }: { request: DialogRequest; onDone: (result: { reason: string } | null) => void }) {
  const [reason, setReason] = useState("");
  function submit(event: FormEvent) {
    event.preventDefault();
    onDone({ reason: reason.trim() });
  }
  return (
    <div className="dialog-backdrop" role="presentation">
      <form className="dialog" role="dialog" aria-modal="true" aria-label={request.title} onSubmit={submit}>
        <h3>{request.title}</h3>
        <div className="dialog-body">{request.body}</div>
        {request.reason && (
          <label>
            사유
            <input value={reason} maxLength={300} onChange={(e) => setReason(e.target.value)} autoFocus />
          </label>
        )}
        <div className="row end">
          <button type="button" className="ghost" onClick={() => onDone(null)}>취소</button>
          <button type="submit" className={request.danger ? "danger" : ""}>{request.confirm}</button>
        </div>
      </form>
    </div>
  );
}

// ------------------------------------------------------------------ live video tile

const FEED_LABEL: Record<FeedStats["state"], string> = {
  connecting: "연결 중",
  waiting: "검증된 영상 대기",
  playing: "재생 중",
  unauthorized: "권한 없음",
  unsupported: "코덱 미지원",
  error: "오류",
};

/** Camera-side states in which no new frame is sent: the tile keeps the last verified frame and says why. */
const HELD_STREAM: Record<string, string> = {
  PAUSED: "PAUSED — Camera 일시 정지 (마지막 프레임)",
  STOPPED: "STOPPED — Camera 송신 중지",
  ENDED: "ENDED — 영상 끝",
  DISCONNECTED: "DISCONNECTED — Camera 연결 끊김",
  ERROR: "ERROR — Camera 입력 오류",
};

/** Presented / received frames; the few frames still buffered ahead of the playhead count as not yet shown. */
function displayRate(stats: FeedStats | null): string {
  if (!stats || stats.framesReceived === 0) return "-";
  return `${(Math.min(1, stats.frames / stats.framesReceived) * 100).toFixed(1)}%`;
}

export function LiveTile({ cameraId, view, title, blocked, streamState, localPause, zoomed, onZoom, children }: {
  cameraId: string;
  view: "nvr" | "manager";
  title: string;
  /** When set, the video is hidden behind this reason (e.g. failed verification, key not received). */
  blocked?: string | null;
  /** Camera effective state from the pushed CAMERA_* events. */
  streamState?: string | null;
  /** Offer a pause that freezes this view only (the Camera keeps sending to everyone else). */
  localPause?: boolean;
  zoomed: boolean;
  onZoom: () => void;
  children?: (stats: FeedStats | null) => ReactNode;
}) {
  const videoRef = useRef<HTMLVideoElement>(null);
  const feedRef = useRef<LiveFeed | null>(null);
  const [stats, setStats] = useState<FeedStats | null>(null);
  const [held, setHeld] = useState(false);

  useEffect(() => {
    const video = videoRef.current;
    if (!video) return;
    const scheme = window.location.protocol === "https:" ? "wss" : "ws";
    const url = `${scheme}://${window.location.host}/v1/ui/live/${encodeURIComponent(cameraId)}?view=${view}`;
    const feed = new LiveFeed(video, url, setStats);
    feedRef.current = feed;
    feed.start();
    setHeld(false);
    return () => {
      feedRef.current = null;
      feed.stop();
    };
  }, [cameraId, view]);

  function toggleHold() {
    const feed = feedRef.current;
    if (!feed) return;
    feed.hold(!feed.isHeld);
    setHeld(feed.isHeld);
  }

  const state = stats?.state ?? "connecting";
  const remoteHeld = streamState ? HELD_STREAM[streamState] : undefined;
  return (
    <div className={`tile ${blocked ? "is-blocked" : ""}`} data-camera={cameraId} data-feed-state={state}
      data-stream-state={streamState ?? ""} data-local-paused={held}
      data-frames-presented={stats?.frames ?? 0} data-frames-received={stats?.framesReceived ?? 0}>
      <div className="tile-head">
        <strong>{title}</strong>
        <Badge value={state} label={FEED_LABEL[state]} />
        {streamState && streamState !== "PLAYING" && <Badge value={streamState} />}
        <span className="spacer" />
        {localPause && (
          <button type="button" className="ghost small local-pause" disabled={Boolean(blocked)} onClick={toggleHold}>
            {held ? "이 화면 재개" : "이 화면 일시 정지"}
          </button>
        )}
        <button type="button" className="ghost small" onClick={onZoom}>{zoomed ? "축소" : "확대"}</button>
      </div>
      <div className="tile-video">
        <video ref={videoRef} muted playsInline autoPlay />
        {blocked && <div className="tile-overlay block">{blocked}</div>}
        {!blocked && held && <div className="tile-overlay state">일시 정지 — 이 화면만 (Camera는 계속 송신)</div>}
        {!blocked && !held && remoteHeld && <div className="tile-overlay state">{remoteHeld}</div>}
        {!blocked && !held && !remoteHeld && state !== "playing" && (
          <div className="tile-overlay">{stats?.error ?? FEED_LABEL[state]}</div>
        )}
      </div>
      <div className="tile-foot">
        <span>화면 지연 {ms(stats?.latencyMs)}</span>
        <span>프레임 {stats?.frames ?? 0}</span>
        <span>표시율 {displayRate(stats)}</span>
        {children?.(stats)}
      </div>
    </div>
  );
}

export function GridChooser({ value, onChange }: { value: number; onChange: (size: number) => void }) {
  return (
    <div className="segmented" role="group" aria-label="화면 분할">
      {[1, 4, 9].map((size) => (
        <button key={size} type="button" className={value === size ? "active" : ""} onClick={() => onChange(size)}>
          {size}분할
        </button>
      ))}
    </div>
  );
}

/** Re-renders once a second so relative times ("3.2 s 전") stay current between SSE snapshots. */
export function useNow(intervalMs = 1000): number {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(timer);
  }, [intervalMs]);
  return now;
}
