import { ChangeEvent, SyntheticEvent, useCallback, useEffect, useRef, useState } from "react";
import { ApiError, describeError, getJson, upload } from "../api";
import {
  CaptureError, CaptureSender, PlayerCommand, SenderStats, captureUnsupportedReason, requestTabShare,
} from "../capture";
import { Badge, Field, Panel, Workspace, ago, bps, short, useAction, useDialog, useNow } from "../components";
import { StreamEvent, useEvents, useStreamStates } from "../events";
import { useHeaderStatus, useInstance } from "../instance";
import { PlayerMessage, YT_ENDED, YT_PAUSED, YT_PLAYING, playerChannelName } from "../player";
import { navigate, useLocation } from "../router";
import { LoginGate, SessionContext } from "../session";

interface Asset {
  assetId: string;
  fileName: string;
  sizeBytes?: number;
  durationSec: number | null;
  width: number | null;
  height: number | null;
  codec: string | null;
}

interface Source {
  revision: number;
  type: "MP4" | "YOUTUBE" | null;
  assetId: string | null;
  loop: boolean | null;
  videoId: string | null;
  asset: Asset | null;
  state: string;
}

interface Playback {
  playing: boolean;
  ended: boolean;
  positionSec: number;
  durationSec?: number | null;
  loop?: boolean;
  sourceRevision: number | null;
}

interface AgentStatus {
  cameraId?: string;
  registration?: { status: string; reason?: string | null; fingerprint?: string | null; expiresAt?: string | null };
  enrollError?: string | null;
  sendState?: string;
  connection: string;
  inputType?: string | null;
  sourceRevision?: number | null;
  fps?: number;
  bitrateBps?: number;
  lastAckMs?: number | null;
  keyId?: string | null;
  streamId?: string | null;
  error?: string | null;
  sent?: number;
  acked?: number;
  loops?: number;
  state?: string;
  stateVersion?: number;
  transmission?: string;
  presence?: string;
  playback?: Playback;
  lastFrameSequence?: number;
}

interface CameraSummary {
  id: string;
  index: number;
  name: string | null;
  instanceStatus: string;
  source: Source;
  agent: AgentStatus;
}

interface CaptureSession {
  captureId: string;
  captureHandle: string;
  playerPath: string;
  sourceRevision: number;
}

/** What the dashboards show: newest of the 1 s snapshot and the pushed CAMERA_* event (by stateVersion). */
interface LiveState {
  state: string;
  stateVersion: number;
  transmission: string;
  presence: string;
  playback: Playback | null;
  lastFrameSequence: number | null;
  streamId: string | null;
  timestamp: number;
}

const ENROLLABLE = new Set(["UNREGISTERED", "DENIED", "FAILED", "EXPIRED", "WITHDRAWN", "DECOMMISSIONED"]);
const SEEK_DEBOUNCE_MS = 250;
/** A remote state change older than our own last report is an echo of it, not a command. */
const ECHO_WINDOW_MS = 800;
const PRESENCE_RETRY_MS = 2000;

const STATE_TEXT: Record<string, string> = {
  IDLE: "송신 안 함",
  READY: "송신 준비 (NVR 연결·키 교환 중)",
  PLAYING: "재생·송신 중",
  PAUSED: "일시 정지 — 프레임 송신 멈춤",
  STOPPED: "중지됨 — 다시 시작해야 송신",
  ENDED: "영상 끝 — 송신 멈춤",
  DISCONNECTED: "연결 끊김 — 송신 멈춤",
  ERROR: "오류",
};

function liveState(agent: AgentStatus, event: StreamEvent | undefined): LiveState {
  const snapshot: LiveState = {
    state: agent.state ?? (agent.connection === "UNAVAILABLE" ? "DISCONNECTED" : "IDLE"),
    stateVersion: agent.stateVersion ?? 0,
    transmission: agent.transmission ?? "DISABLED",
    presence: agent.presence ?? "-",
    playback: agent.playback ?? null,
    lastFrameSequence: agent.lastFrameSequence ?? null,
    streamId: agent.streamId ?? null,
    timestamp: 0,
  };
  if (!event || event.stateVersion < snapshot.stateVersion) return snapshot;
  return {
    state: event.state,
    stateVersion: event.stateVersion,
    transmission: event.transmission ?? snapshot.transmission,
    presence: event.presence ?? snapshot.presence,
    playback: event.playback ?? snapshot.playback,
    lastFrameSequence: event.lastFrameSequence,
    streamId: event.streamId,
    timestamp: event.timestamp,
  };
}

/** Separates input problems from "waiting for NVR / keys" so the operator knows which side to fix. */
function sendSummary(agent: AgentStatus, live: LiveState): { value: string; text: string } {
  if (agent.connection === "UNAVAILABLE") return { value: "UNAVAILABLE", text: "Camera 에이전트 응답 없음" };
  const error = agent.error ?? "";
  if (live.state === "ERROR") {
    if (agent.sendState === "SOURCE_ERROR") return { value: "SOURCE_ERROR", text: `입력 오류 — ${error || "영상을 읽을 수 없습니다"}` };
    return { value: "ERROR", text: error === "NOT_ENROLLED" ? "Camera 등록이 필요합니다" : `오류 — ${error}` };
  }
  if (live.state === "READY" || agent.sendState === "STARTING") {
    if (error === "NOT_AUTHORIZED") return { value: "WAIT", text: "키 대기 — Security에서 NVR 배정 승인 필요" };
    if (error.startsWith("NVR_UNREACHABLE")) return { value: "WAIT", text: "키 대기 — NVR 연결 재시도 중" };
    if (error) return { value: "WAIT", text: `키 대기 — ${error}` };
    return { value: "WAIT", text: agent.connection === "CONNECTED" ? "수집 키 교환 완료, 첫 ACK 대기" : "NVR 연결·수집 키 교환 중" };
  }
  if (live.state === "PLAYING") return { value: "STREAMING", text: "재생·송신 중 (NVR ACK 수신)" };
  return { value: live.state, text: STATE_TEXT[live.state] ?? live.state };
}

export function CameraPage() {
  return (
    <LoginGate slot="camera" title="Camera" accountHint="camop">
      {(ctx) => <CameraConsole ctx={ctx} />}
    </LoginGate>
  );
}

function CameraConsole({ ctx }: { ctx: SessionContext }) {
  const instance = useInstance();
  const streams = useStreamStates();
  // A Camera NN dashboard receives {camera}; the combined console receives {cameras}.
  const { data, connected, error } = useEvents<{ cameras?: CameraSummary[]; camera?: CameraSummary }>("camera",
    ctx.expired, undefined, { stream: streams.apply });
  const { search } = useLocation();
  const single = instance.kind === "camera";
  const selectedId = single ? instance.instanceId : new URLSearchParams(search).get("id");

  if (!data) {
    return <div className="panel muted">{error ?? "Camera 목록 수신 대기…"}</div>;
  }
  const cameras = [...(data.cameras ?? (data.camera ? [data.camera] : []))].sort((a, b) => a.index - b.index);
  const camera = cameras.find((c) => c.id === selectedId) ?? (single ? undefined : cameras[0]);

  return (
    <>
      {single ? (
        <div className="row">
          <span className="spacer" />
          <Badge value={connected ? "CONNECTED" : "DISCONNECTED"} label={connected ? "실시간" : "재연결 중"} />
        </div>
      ) : (
        <div className="tabs" role="tablist" aria-label="Camera 선택">
          {cameras.map((c) => (
            <button key={c.id} type="button" role="tab" aria-selected={c.id === camera?.id}
              className={c.id === camera?.id ? "active" : ""} onClick={() => navigate(`/camera?id=${c.id}`)}>
              {c.name ?? `Camera ${c.index}`} <span className="muted">{short(c.id)}</span>{" "}
              <Badge value={c.agent.registration?.status ?? c.agent.connection} />
            </button>
          ))}
          <span className="spacer" />
          <Badge value={connected ? "CONNECTED" : "DISCONNECTED"} label={connected ? "실시간" : "재연결 중"} />
        </div>
      )}
      {error && <p className="error">상태 갱신 오류: {error}</p>}
      {camera
        ? <CameraControl key={camera.id} camera={camera} event={streams.states[camera.id]} ctx={ctx} single={single} />
        : <p className="muted">{single ? "이 Camera 인스턴스가 실행 중이 아닙니다." : "Camera가 없습니다."}</p>}
    </>
  );
}

/** Demo mode: tells the gateway this Camera dashboard is open; a closed dashboard stops its transmission. */
function usePresence(cameraId: string, enabled: boolean, onExpired: () => void) {
  useEffect(() => {
    if (!enabled) return undefined;
    let socket: WebSocket | null = null;
    let timer: number | undefined;
    let closed = false;
    const connect = () => {
      const scheme = window.location.protocol === "https:" ? "wss" : "ws";
      socket = new WebSocket(`${scheme}://${window.location.host}/v1/ui/cameras/${cameraId}/presence`);
      socket.onclose = (event) => {
        if (closed) return;
        if (event.code === 4401) {
          onExpired();
          return;
        }
        timer = window.setTimeout(connect, PRESENCE_RETRY_MS);
      };
    };
    connect();
    return () => {
      closed = true;
      window.clearTimeout(timer);
      socket?.close(1000);
    };
  }, [cameraId, enabled, onExpired]);
}

function CameraControl({ camera, event, ctx, single }: {
  camera: CameraSummary;
  event: StreamEvent | undefined;
  ctx: SessionContext;
  single: boolean;
}) {
  const { source, agent } = camera;
  const now = useNow();
  const action = useAction();
  const dialog = useDialog();
  const [mode, setMode] = useState<"MP4" | "YOUTUBE">(source.type ?? "MP4");
  const [asset, setAsset] = useState<Asset | null>(source.asset);
  const [loop, setLoop] = useState<boolean>(source.loop ?? true);
  const [progress, setProgress] = useState<number | null>(null);
  const [youtubeUrl, setYoutubeUrl] = useState("");
  const [capture, setCapture] = useState<CaptureSession | null>(null);
  const [playerBlocked, setPlayerBlocked] = useState(false);
  const [shared, setShared] = useState<MediaStream | null>(null);
  const [senderStats, setSenderStats] = useState<SenderStats | null>(null);
  const [sending, setSending] = useState(false);
  const [playerState, setPlayerState] = useState<string | null>(null);
  const [captureError, setCaptureError] = useState<string | null>(null);
  const [playbackError, setPlaybackError] = useState<string | null>(null);
  const [appliedRevision, setAppliedRevision] = useState(0);
  const senderRef = useRef<CaptureSender | null>(null);
  const channelRef = useRef<BroadcastChannel | null>(null);
  const previewRef = useRef<HTMLVideoElement>(null);
  const mp4Ref = useRef<HTMLVideoElement>(null);
  const seekTimer = useRef<number | undefined>(undefined);
  const lastReportAt = useRef(0);
  const mountedAt = useRef(Date.now());
  const syncedRevision = useRef<number | null>(null);
  const suppressSeek = useRef(false);
  // play()/pause() this page issues to follow the agent: their media events are not operator input.
  const ownCommand = useRef<"play" | "pause" | null>(null);
  // Newest revision known from the 1 s state stream or from our own PUT reply (the stream may still lag).
  const revisionRef = useRef(source.revision);
  revisionRef.current = Math.max(revisionRef.current, source.revision);

  const instance = useInstance();
  usePresence(camera.id, single && instance.demo.mode, ctx.expired);

  const live = liveState(agent, event);
  const registration = agent.registration?.status ?? "UNREGISTERED";
  const transmitting = live.transmission === "ENABLED";
  const summary = sendSummary(agent, live);
  // Start stays disabled until the live state shows the revision just applied (no start on a stale input).
  const sourceSynced = source.revision >= appliedRevision;
  const youtubeReady = sourceSynced && source.type === "YOUTUBE" && source.videoId !== null;
  const mp4Ready = sourceSynced && source.type === "MP4" && source.asset !== null;
  const selectedAsset = asset ?? source.asset;
  // Only the applied MP4 is linked to the agent; another uploaded file is just a local preview.
  const linked = mode === "MP4" && source.type === "MP4" && selectedAsset !== null
    && selectedAsset.assetId === source.assetId;

  useHeaderStatus([
    { label: "등록", value: registration },
    { label: "스트림", value: live.state === "PLAYING" ? "STREAMING" : live.state, text: live.state },
    { label: "전송", value: transmitting ? "OK" : "-", text: transmitting ? "ENABLED" : "DISABLED" },
  ]);

  useEffect(() => {
    if (previewRef.current) previewRef.current.srcObject = shared;
  }, [shared]);

  // The applied input can change from elsewhere (another operator, Start Demo): follow it.
  useEffect(() => {
    if (source.type) setMode(source.type);
    if (source.asset) setAsset(source.asset);
    if (source.loop !== null) setLoop(source.loop);
  }, [source.revision]);

  useEffect(() => () => {
    senderRef.current?.stop();
    window.clearTimeout(seekTimer.current);
  }, []);

  // ---------------------------------------------------------------- MP4 player ↔ agent

  const report = useCallback(async (kind: "play" | "pause" | "seek" | "ended", positionSec?: number) => {
    lastReportAt.current = Date.now();
    try {
      await ctx.call("POST", `/v1/cameras/${camera.id}/playback`,
        { action: kind, positionSec, sourceRevision: revisionRef.current });
      setPlaybackError(null);
    } catch (error) {
      setPlaybackError(`재생 상태 전달 실패: ${describeError(error)}`);
    }
  }, [ctx, camera.id]);

  /** Events from a player that is being removed (unmount, input switch) are not operator actions. */
  function playerEvent(event: SyntheticEvent<HTMLVideoElement>): HTMLVideoElement | null {
    const video = event.currentTarget;
    return linked && video.isConnected ? video : null;
  }

  function command(video: HTMLVideoElement, kind: "play" | "pause"): Promise<void> {
    if (kind === "pause") {
      if (!video.paused) {
        ownCommand.current = "pause";
        video.pause();
      }
      return Promise.resolve();
    }
    if (!video.paused) return Promise.resolve();
    ownCommand.current = "play";
    return video.play().catch((error: unknown) => {
      ownCommand.current = null;
      throw error;
    });
  }

  function ownEvent(kind: "play" | "pause"): boolean {
    if (ownCommand.current !== kind) return false;
    ownCommand.current = null;
    return true;
  }

  /** Moves this player to where the agent is now (fresh status, not the 1 s snapshot) and plays it if asked. */
  async function follow(video: HTMLVideoElement, play: boolean) {
    let playback: Playback | undefined;
    try {
      playback = (await getJson<CameraSummary>(`/v1/cameras/${camera.id}`)).agent.playback;
    } catch {
      return;
    }
    if (!playback || playback.sourceRevision !== revisionRef.current || !video.isConnected) return;
    if (Math.abs(video.currentTime - playback.positionSec) > 0.25) {
      suppressSeek.current = true;
      video.currentTime = playback.positionSec;
    }
    if (play && playback.playing && !playback.ended) {
      await command(video, "play").catch(() => setPlaybackError("자동 재생이 차단되었습니다 — 재생 버튼을 누르세요"));
    }
  }

  function onPlay(event: SyntheticEvent<HTMLVideoElement>) {
    const video = playerEvent(event);
    if (ownEvent("play") || !video) return;
    void report("play", video.currentTime);
  }

  function onPause(event: SyntheticEvent<HTMLVideoElement>) {
    const video = playerEvent(event);
    if (ownEvent("pause") || !video) return;
    // A non-looping video that reaches its end fires pause, then ended: report the end only.
    if (!video.ended) void report("pause", video.currentTime);
  }

  function onSeeked(event: SyntheticEvent<HTMLVideoElement>) {
    const video = playerEvent(event);
    if (!video) return;
    if (suppressSeek.current) {
      suppressSeek.current = false;
      return;
    }
    window.clearTimeout(seekTimer.current);
    seekTimer.current = window.setTimeout(() => {
      if (video.isConnected) void report("seek", video.currentTime);
    }, SEEK_DEBOUNCE_MS);
  }

  function onEnded(event: SyntheticEvent<HTMLVideoElement>) {
    const video = playerEvent(event);
    if (video) void report("ended", video.currentTime);
  }

  function onPlayerError(event: SyntheticEvent<HTMLVideoElement>) {
    const code = event.currentTarget.error?.code;
    setPlaybackError(`미리보기 재생 오류${code ? ` (MediaError ${code})` : ""}`);
  }

  /** On load: start where the agent is, and play only if the agent is sending and playing. */
  function onLoadedMetadata(event: SyntheticEvent<HTMLVideoElement>) {
    const video = event.currentTarget;
    if (!linked || syncedRevision.current === source.revision) return;
    syncedRevision.current = source.revision;
    void follow(video, transmitting);
  }

  // A pause/resume from another dashboard (NVR, another window of this camera) moves this player too.
  useEffect(() => {
    const video = mp4Ref.current;
    if (!video || !linked || live.timestamp <= mountedAt.current || syncedRevision.current !== source.revision) return;
    if (Math.abs(live.timestamp - lastReportAt.current) < ECHO_WINDOW_MS) return;
    if (live.state === "PAUSED" && !video.paused) {
      void command(video, "pause").then(() => follow(video, false));
    }
    if (live.state === "PLAYING" && video.paused && !video.ended) void follow(video, true);
  }, [live.stateVersion, live.state, live.timestamp, linked, source.revision]);

  // ---------------------------------------------------------------- YouTube player tab ↔ capture

  useEffect(() => {
    if (source.type !== "YOUTUBE") return undefined;
    const channel = new BroadcastChannel(playerChannelName(camera.id));
    channel.onmessage = (message: MessageEvent<PlayerMessage>) => {
      const data = message.data;
      const sender = senderRef.current;
      if (data.type === "error") {
        setPlayerState("ERROR");
        sender?.pause();
      } else if (data.type === "state") {
        setPlayerState(data.state === YT_PLAYING ? "PLAYING" : data.state === YT_PAUSED ? "PAUSED"
          : data.state === YT_ENDED ? "ENDED" : "BUFFERING");
        if (data.state === YT_PAUSED) sender?.pause();
        else if (data.state === YT_ENDED) sender?.end();
        else if (data.state === YT_PLAYING) sender?.resume();
      }
    };
    channelRef.current = channel;
    return () => {
      channel.close();
      channelRef.current = null;
    };
  }, [camera.id, source.type]);

  const playerCommand = useCallback((command: PlayerCommand) => {
    channelRef.current?.postMessage({ type: "command", command } satisfies PlayerMessage);
  }, []);

  // ---------------------------------------------------------------- actions

  async function enroll() {
    await action.run("enroll", () => ctx.call("POST", `/v1/cameras/${camera.id}/enroll`, {}),
      "등록을 요청했습니다. Security 대시보드에서 승인하세요.");
  }

  async function onFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    setProgress(0);
    await action.run("upload", async () => {
      try {
        const result = await upload<Asset>(`/v1/cameras/${camera.id}/assets`, file, ctx.session.csrfToken ?? "",
          setProgress);
        setAsset(result);
      } catch (error) {
        if (error instanceof ApiError && error.status === 401) ctx.expired();
        throw error;
      } finally {
        setProgress(null);
      }
    }, "업로드와 MP4 검사를 마쳤습니다. ‘입력 적용’으로 선택하세요.");
  }

  /** PUT source; while transmission is enabled the server refuses (409 STREAMING), so confirm and stop first. */
  async function applySource(body: Record<string, unknown>, success: string) {
    const put = async () => {
      const result = await ctx.call<{ sourceRevision: number }>("PUT", `/v1/cameras/${camera.id}/source`,
        { revision: revisionRef.current, ...body });
      revisionRef.current = Math.max(revisionRef.current, result.sourceRevision);
      setAppliedRevision(result.sourceRevision);
    };
    const ok = await action.run("source", async () => {
      try {
        await put();
      } catch (error) {
        if (!(error instanceof ApiError && error.code === "STREAMING")) throw error;
        const answer = await dialog.ask({
          title: "입력 변경",
          body: <p>송신 중에는 입력을 바꿀 수 없습니다. 송신을 중지하고 입력을 변경할까요? 이전 입력의 프레임은 폐기됩니다.</p>,
          confirm: "중지 후 변경",
          danger: true,
        });
        if (!answer) throw new Error("입력 변경을 취소했습니다");
        await stopSending();
        await put();
      }
    }, success);
    if (ok) setCapture(null);
  }

  async function stopSending() {
    const sender = senderRef.current;
    senderRef.current = null;
    sender?.stop();
    setPlayerState(null);
    await ctx.call("POST", `/v1/cameras/${camera.id}/stop`, { sourceRevision: revisionRef.current });
  }

  async function startMp4() {
    const ok = await action.run("start", () => ctx.call("POST", `/v1/cameras/${camera.id}/start`,
      { sourceRevision: revisionRef.current }), "송신을 시작했습니다.");
    const video = mp4Ref.current;
    if (ok && video && linked && video.paused) {
      if (video.ended) video.currentTime = 0;
      await video.play().catch(() => setPlaybackError("자동 재생이 차단되었습니다 — 재생 버튼을 누르세요"));
    }
  }

  /** Pause/resume from this dashboard: the MP4 player itself, or the YouTube player tab. */
  async function setPlaying(playing: boolean) {
    const video = mp4Ref.current;
    if (source.type === "MP4" && video && linked) {
      if (playing) await video.play().catch(() => setPlaybackError("재생할 수 없습니다"));
      else video.pause();
      return;
    }
    await action.run(playing ? "resume" : "pause", () => ctx.call("POST", `/v1/cameras/${camera.id}/playback`,
      { action: playing ? "play" : "pause", sourceRevision: revisionRef.current }));
  }

  async function openPlayer() {
    setPlayerBlocked(false);
    setCaptureError(null);
    await action.run("player", async () => {
      const session = await ctx.call<Omit<CaptureSession, "sourceRevision">>("POST",
        `/v1/cameras/${camera.id}/capture-sessions`, { type: "YOUTUBE", sourceRevision: revisionRef.current });
      setCapture({ ...session, sourceRevision: revisionRef.current });
      const opened = window.open(session.playerPath, `securenvr-player-${camera.id}`);
      if (!opened) setPlayerBlocked(true);
    });
  }

  function share() {
    if (!capture) return;
    setCaptureError(null);
    // getDisplayMedia runs inside this click handler (user activation is required).
    requestTabShare(capture.captureHandle).then((stream) => {
      stream.getVideoTracks()[0].addEventListener("ended", () => {
        if (!senderRef.current) {
          setShared(null);
          setCaptureError("SHARE_ENDED: 공유가 종료되었습니다");
        }
      });
      setShared(stream);
    }).catch((error: unknown) => {
      setCaptureError(error instanceof CaptureError ? `${error.code}: ${error.message}` : describeError(error));
    });
  }

  async function startCapture() {
    if (!capture || !shared) return;
    const stream = shared;
    const ok = await action.run("start", () => ctx.call("POST", `/v1/cameras/${camera.id}/start`,
      { sourceRevision: capture.sourceRevision, captureId: capture.captureId }), "탭 캡처 송신을 시작했습니다.");
    if (!ok) return;
    const sender = new CaptureSender(stream, camera.id, capture.captureId, capture.captureHandle, setSenderStats,
      (reason) => {
        const stoppedByOperator = senderRef.current !== sender;
        senderRef.current = null;
        setSending(false);
        setShared(null);
        setCapture(null);
        if (!stoppedByOperator) {
          setCaptureError(`${reason.code}: ${reason.message}`);
          void ctx.call("POST", `/v1/cameras/${camera.id}/stop`, { sourceRevision: revisionRef.current })
            .catch(() => undefined);
        }
      }, playerCommand);
    senderRef.current = sender;
    setSending(true);
    sender.start();
    // Align with the player tab right away (it may already be paused).
    channelRef.current?.postMessage({ type: "query" } satisfies PlayerMessage);
  }

  function cancelShare() {
    shared?.getTracks().forEach((track) => track.stop());
    setShared(null);
  }

  const captureReason = captureUnsupportedReason();
  const held = live.state === "PAUSED" || live.state === "ENDED";
  const canStart = registration === "ACTIVE" && !transmitting && action.busy === null;

  const left = (
    <>
      <Panel title={`${camera.name ?? `Camera ${camera.index}`} 등록`}>
        <div className="fields">
          <Field label="Camera ID"><code>{camera.id}</code></Field>
          <Field label="등록 상태"><Badge value={registration} /></Field>
          {agent.registration?.reason && <Field label="사유">{agent.registration.reason}</Field>}
          {agent.enrollError && <Field label="등록 오류"><span className="error">{agent.enrollError}</span></Field>}
          <Field label="인증서 지문"><code>{short(agent.registration?.fingerprint, 16)}</code></Field>
        </div>
        {ENROLLABLE.has(registration) && (
          <button type="button" disabled={action.busy !== null} onClick={() => void enroll()}>등록 요청</button>
        )}
      </Panel>
      <Panel title="입력 선택">
        <div className="segmented" role="radiogroup" aria-label="입력 유형">
          {(["MP4", "YOUTUBE"] as const).map((kind) => (
            <button key={kind} type="button" role="radio" aria-checked={mode === kind}
              className={mode === kind ? "active" : ""} onClick={() => setMode(kind)}>
              {kind === "MP4" ? "MP4 파일" : "YouTube"}
            </button>
          ))}
        </div>
        <p className="muted">현재 적용된 입력: <strong>{source.type ?? "없음"}</strong> (리비전 {source.revision})</p>

        {mode === "MP4" && (
          <div className="stack">
            <label className="file">
              MP4 업로드 (최대 1 GiB)
              <input type="file" accept="video/mp4,.mp4" disabled={action.busy !== null} onChange={(e) => void onFile(e)} />
            </label>
            {progress !== null && <progress max={1} value={progress} />}
            {selectedAsset && (
              <div className="fields">
                <Field label="파일">{selectedAsset.fileName}</Field>
                <Field label="해상도·코덱">{selectedAsset.width}×{selectedAsset.height} · {selectedAsset.codec}</Field>
                <Field label="길이">{selectedAsset.durationSec ? `${selectedAsset.durationSec.toFixed(1)} s` : "-"}</Field>
              </div>
            )}
            <label className="check">
              <input type="checkbox" checked={loop} onChange={(e) => setLoop(e.target.checked)} /> 반복 재생
            </label>
            <button type="button" disabled={!selectedAsset || action.busy !== null}
              onClick={() => void applySource({ type: "MP4", assetId: selectedAsset!.assetId, loop },
                "MP4 입력을 적용했습니다.")}>
              입력 적용
            </button>
          </div>
        )}

        {mode === "YOUTUBE" && (
          <div className="stack">
            <label>
              YouTube 주소
              <input placeholder="https://www.youtube.com/watch?v=…" value={youtubeUrl}
                onChange={(e) => setYoutubeUrl(e.target.value)} />
            </label>
            <button type="button" disabled={!youtubeUrl.trim() || action.busy !== null}
              onClick={() => void applySource({ type: "YOUTUBE", youtubeUrl: youtubeUrl.trim() },
                "YouTube 입력을 적용했습니다. 재생 탭을 여세요.")}>
              입력 적용
            </button>
            {source.type === "YOUTUBE" && <p className="muted">영상 ID <code>{source.videoId}</code></p>}
            <p className="muted">
              재생 탭에 보이는 광고·자막·컨트롤도 함께 캡처될 수 있으며 음성은 전송하지 않습니다.
              주소 입력만으로 공유 권한이 생기지 않으며, 캡처·재전송 권한이 있는 영상만 사용하세요.
            </p>
            {captureReason && <p className="error">CAPTURE_UNSUPPORTED: {captureReason}</p>}
          </div>
        )}
      </Panel>
    </>
  );

  const right = (
    <Panel title={linked ? "원본 재생 (송신과 연동)" : "원본 미리보기"}
      actions={<Badge value={live.state === "PLAYING" ? "STREAMING" : live.state} label={live.state} />}>
      {mode === "MP4" && selectedAsset && (
        <video key={selectedAsset.assetId} ref={mp4Ref} className="preview source-player" controls muted playsInline
          loop={linked ? Boolean(source.loop) : true} autoPlay={!linked} data-linked={linked}
          src={`/v1/cameras/${camera.id}/assets/${selectedAsset.assetId}/preview`}
          onPlay={onPlay} onPause={onPause} onSeeked={onSeeked} onEnded={onEnded} onError={onPlayerError}
          onLoadedMetadata={onLoadedMetadata} />
      )}
      {mode === "MP4" && selectedAsset && !linked && (
        <p className="muted">적용되지 않은 파일의 미리보기입니다 — ‘입력 적용’ 후 재생·일시 정지가 송신과 연동됩니다.</p>
      )}
      {mode === "MP4" && linked && (
        <p className="muted">재생하면 송신, 일시 정지하면 즉시 송신을 멈춥니다. 탐색하면 그 위치부터 새 스트림으로 보냅니다.</p>
      )}
      {mode === "MP4" && !selectedAsset && <p className="muted">MP4 파일을 업로드하면 원본을 미리 볼 수 있습니다.</p>}
      {mode === "YOUTUBE" && (
        <>
          <video ref={previewRef} className={`preview ${shared ? "" : "hidden"}`} muted autoPlay playsInline />
          {!shared && (
            <ol className="steps">
              <li>YouTube 주소를 적용합니다.</li>
              <li>‘재생 탭 열기’로 전용 재생 탭을 열고 영상을 재생합니다.</li>
              <li>‘탭 공유 시작’에서 그 재생 탭을 선택합니다 (화면·창 선택은 거부됩니다).</li>
              <li>여기 표시되는 실제 캡처 화면을 확인한 뒤 ‘확인 후 송신 시작’을 누릅니다.</li>
              <li>재생 탭에서 일시 정지하면 송신이 멈추고, 다시 재생하면 새 스트림으로 이어집니다.</li>
            </ol>
          )}
          {playerState && <p className="muted">재생 탭 상태: <Badge value={playerState} /></p>}
          {senderStats && (
            <p className="muted sender-stats" data-sent-bytes={senderStats.sentBytes} data-chunks={senderStats.chunks}
              data-max-gap-ms={Math.round(senderStats.maxGapMs)}>
              전송 {Math.round(senderStats.sentBytes / 1024)} KiB · 청크 {senderStats.chunks} ·
              실제 간격 {senderStats.lastGapMs?.toFixed(0) ?? "-"} ms (최대 {senderStats.maxGapMs.toFixed(0)} ms)
            </p>
          )}
        </>
      )}
      {playbackError && <p className="error">{playbackError}</p>}
    </Panel>
  );

  const bottom = (
    <>
      {dialog.element}
      {action.message}
      {captureError && <p className="error">{captureError}</p>}
      <Panel title="송신 제어" actions={<Badge value={summary.value} label={summary.text} />}>
        <div className="row">
          {source.type === "MP4" && (
            <button type="button" disabled={!mp4Ready || !canStart} onClick={() => void startMp4()}>
              송신 시작
            </button>
          )}
          {source.type === "YOUTUBE" && (
            <>
              <button type="button" disabled={!youtubeReady || !canStart} onClick={() => void openPlayer()}>
                재생 탭 열기
              </button>
              <button type="button" disabled={!capture || shared !== null || captureReason !== null}
                onClick={share}>
                탭 공유 시작
              </button>
              <button type="button" disabled={!shared || sending || action.busy !== null}
                onClick={() => void startCapture()}>
                확인 후 송신 시작
              </button>
              {shared && !sending && (
                <button type="button" className="ghost" onClick={cancelShare}>공유 취소</button>
              )}
            </>
          )}
          <button type="button" className="ghost" disabled={!transmitting || held || action.busy !== null}
            onClick={() => void setPlaying(false)}>
            일시 정지
          </button>
          <button type="button" className="ghost" disabled={!transmitting || !held || action.busy !== null}
            onClick={() => void setPlaying(true)}>
            재개
          </button>
          <button type="button" className="danger" disabled={!transmitting && !sending}
            onClick={() => void action.run("stop", stopSending, "송신을 중지했습니다.")}>
            송신 중지
          </button>
        </div>
        {playerBlocked && capture && (
          <p className="notice">
            팝업이 차단되었습니다. <a href={capture.playerPath} target={`securenvr-player-${camera.id}`}>재생 탭 열기</a>
          </p>
        )}
      </Panel>
      <Panel title="상태">
        <div className="fields columns" data-stream-state={live.state} data-state-version={live.stateVersion}
          data-transmission={live.transmission}>
          <Field label="스트림 상태"><Badge value={live.state === "PLAYING" ? "STREAMING" : live.state} label={live.state} /></Field>
          <Field label="전송">{live.transmission}</Field>
          <Field label="재생">{live.playback ? `${live.playback.playing ? "재생" : "정지"} @ ${live.playback.positionSec.toFixed(1)} s` : "-"}</Field>
          <Field label="대시보드">{live.presence}</Field>
          <Field label="상태 버전"><code>{live.stateVersion}</code></Field>
          <Field label="마지막 프레임 번호">{live.lastFrameSequence ?? "-"}</Field>
          <Field label="연결"><Badge value={agent.connection} /></Field>
          <Field label="송신 단계"><Badge value={agent.sendState ?? "-"} /></Field>
          <Field label="입력 유형">{(transmitting ? agent.inputType : source.type) ?? "-"}</Field>
          <Field label="FPS">{agent.fps?.toFixed(1) ?? "-"}</Field>
          <Field label="비트레이트">{bps(agent.bitrateBps)}</Field>
          <Field label="마지막 ACK">{ago(agent.lastAckMs, now)}</Field>
          <Field label="수집 키 ID"><code>{agent.keyId ?? "-"}</code></Field>
          <Field label="스트림 ID"><code>{live.streamId ?? "-"}</code></Field>
          <Field label="전송 / ACK">{agent.sent ?? 0} / {agent.acked ?? 0}</Field>
          <Field label="반복 횟수">{agent.loops ?? 0}</Field>
          <Field label="입력 상태"><Badge value={source.state} /></Field>
          <Field label="오류">{agent.error ? <span className="error">{agent.error}</span> : "-"}</Field>
        </div>
      </Panel>
    </>
  );

  return <Workspace left={left} right={right} bottom={bottom} />;
}
