import { useEffect, useState } from "react";
import { Badge, Field, Panel, bps, short, useAction, useDialog } from "../components";
import { StreamEvent } from "../events";
import { SessionContext } from "../session";

// ------------------------------------------------------------------ types (GET /v1/system/overview)

interface DashboardRow {
  key: string;
  kind: string;
  index: number;
  instanceId: string | null;
  name: string;
  port: number;
  url: string;
  listener: string;
  sessions: number;
}

interface CameraRow extends DashboardRow {
  instanceStatus: string | null;
  agent: string;
  registration: string | null;
  source: { type: string | null; revision: number | null; fileName: string | null; videoId: string | null };
  connection: string | null;
  state: string;
  stateVersion: number;
  transmission: string;
  presence: string | null;
  fps: number;
  bitrateBps: number;
  sent: number;
  lastFrameSequence: number;
  error: string | null;
  encryption: string;
  nvr: { online: boolean; fps: number; bitrateBps: number; received: number; tagFailures: number; rejects: number };
  tesla: string;
  connectedManagers: number;
}

interface ManagerRow extends DashboardRow {
  instanceStatus: string | null;
  agent: string;
  registration: string | null;
  access: string | null;
  connection: string | null;
  wantConnected: boolean | null;
  error: string | null;
  securityContext: string;
  keyGeneration: number | null;
  subscribedCameras: number;
  activeStreams: number;
  fps: number;
  bitrateBps: number;
  decryption: string;
  tesla: string;
  failures: number;
  dropped: number;
}

interface Monitor {
  ts: number;
  security: { status: string };
  nvr: { status: string; registration: string | null; listening: boolean | null;
    chain: { interval: number | null; deltaMs: number; d: number } | null; keyGeneration: number | null };
  dashboards: DashboardRow[];
  cameras: CameraRow[];
  managers: ManagerRow[];
  totals: {
    cameras: number; camerasConnected: number; camerasStreaming: number; camerasPaused: number;
    managers: number; managersConnected: number; activeStreams: number;
    ingestBitrateBps: number; deliveredBitrateBps: number; dashboards: number; dashboardsAuthenticated: number;
  };
}

interface DemoStep {
  name: string;
  status: string;
  detail: string | null;
}

interface DemoRun {
  runId: string;
  kind: string;
  actor: string;
  status: string;
  steps: DemoStep[];
  startedMs: number;
  finishedMs: number | null;
}

export interface LogEntry {
  id: number;
  ts: number;
  level: "info" | "warn" | "error";
  type: string;
  source: string | null;
  message: string;
}

export interface SystemOverview {
  monitor: Monitor;
  settings: {
    demoMode: boolean; autofill: boolean; autoLogin: boolean; autoApprove: boolean;
    limits: Record<"camera" | "manager", { min: number; max: number }>;
    defaults: { cameraCount: number; managerCount: number };
    host: string; windowLayout: string; layouts: string[]; videoLoop: boolean; disconnectGraceSec: number;
  };
  topology: { revision: number; activeJobId: string | null; cameraCount: number; managerCount: number; removing: number };
  demo: DemoRun | null;
  launcher: { available: boolean; running?: boolean; reason?: string; error?: string | null };
  videos: { key: string; fileName: string; available: boolean }[];
  events?: LogEntry[];
}

interface LaunchResult {
  result: string;
  error?: string | null;
  service?: string | null;
}

const LAYOUT_LABEL: Record<string, string> = { auto: "자동 격자", "2x2": "2×2", "3x2": "3×2", "3x3": "3×3" };
const ACTIVE_STATES = new Set(["PLAYING", "PAUSED", "ENDED", "READY", "DISCONNECTED"]);

/** Newest of the monitor row and the pushed CAMERA_* event. */
function cameraState(row: CameraRow, event: StreamEvent | undefined): { state: string; version: number; seq: number } {
  if (event && event.stateVersion > row.stateVersion) {
    return { state: event.state, version: event.stateVersion, seq: event.lastFrameSequence ?? row.lastFrameSequence };
  }
  return { state: row.state, version: row.stateVersion, seq: row.lastFrameSequence };
}

function time(ts: number): string {
  const date = new Date(ts);
  return `${date.toLocaleTimeString("ko-KR", { hour12: false })}.${String(date.getMilliseconds()).padStart(3, "0")}`;
}

// ------------------------------------------------------------------ control center

export function ControlCenter({ ctx, system, log, streams }: {
  ctx: SessionContext;
  system: SystemOverview | null;
  log: LogEntry[];
  streams: Record<string, StreamEvent>;
}) {
  const action = useAction();
  const dialog = useDialog();
  const [cameraCount, setCameraCount] = useState<number | null>(null);
  const [managerCount, setManagerCount] = useState<number | null>(null);
  const [launched, setLaunched] = useState<Record<string, LaunchResult> | null>(null);
  const [levels, setLevels] = useState<Set<string>>(new Set(["info", "warn", "error"]));

  const topology = system?.topology;
  // The steppers follow the running configuration until the operator edits them.
  useEffect(() => {
    if (!topology || topology.activeJobId) return;
    setCameraCount(topology.cameraCount);
    setManagerCount(topology.managerCount);
  }, [topology?.revision, topology?.activeJobId]);

  if (!system || cameraCount === null || managerCount === null) {
    return <div className="panel muted">시스템 상태 수신 대기…</div>;
  }
  const { monitor, settings, demo, launcher } = system;
  const totals = monitor.totals;
  const limits = settings.limits;
  const busy = action.busy !== null;
  const demoBusy = demo?.status === "RUNNING";
  const jobRunning = system.topology.activeJobId !== null;
  const dirty = cameraCount !== system.topology.cameraCount || managerCount !== system.topology.managerCount;
  const targets = [...monitor.dashboards.filter((d) => d.kind !== "nvr"), ...monitor.cameras, ...monitor.managers];

  const bound = (kind: "camera" | "manager", value: number) =>
    Math.min(limits[kind].max, Math.max(limits[kind].min, Math.round(value) || limits[kind].min));

  async function applyCounts() {
    await action.run("apply", async () => {
      const result = await ctx.call<{ changed: boolean; jobId: string | null }>("PUT", "/v1/system/config",
        { cameraCount, managerCount });
      if (!result.changed) throw new Error("변경 사항이 없습니다");
    }, `구성 적용 시작: Camera ${cameraCount}, Manager ${managerCount}`);
  }

  async function setLayout(layout: string) {
    await action.run("layout", () => ctx.call("PUT", "/v1/system/config", { windowLayout: layout }),
      `창 배치: ${LAYOUT_LABEL[layout] ?? layout}`);
  }

  /** Launcher (demo) opens or focuses the windows; otherwise this browser opens them as popups. */
  async function openDashboards(keys: string[] | null) {
    if (launcher.available) {
      await action.run(`open-${keys?.join(",") ?? "all"}`, async () => {
        const result = await ctx.call<{ windows: Record<string, LaunchResult> }>("POST", "/v1/system/launch",
          keys ? { dashboards: keys } : {});
        setLaunched(result.windows);
      });
      return;
    }
    const chosen = keys ? targets.filter((d) => keys.includes(d.key)) : targets;
    // Windows must be opened inside the click (user activation); their addresses are filled in afterwards.
    const opened = chosen.map((d) => ({ dashboard: d, window: window.open("about:blank", `securenvr-${d.key}`) }));
    const blocked = opened.filter((o) => o.window === null).map((o) => o.dashboard.name);
    await action.run("popup", async () => {
      let urls: Record<string, { url: string }> = {};
      if (settings.demoMode && settings.autoLogin) {
        urls = (await ctx.call<{ windows: Record<string, { url: string }> }>("POST", "/v1/system/tickets",
          { dashboards: chosen.map((d) => d.key) })).windows;
      }
      for (const { dashboard, window: target } of opened) {
        if (target) target.location.href = urls[dashboard.key]?.url ?? dashboard.url;
      }
      if (blocked.length > 0) {
        throw new Error(`팝업 차단: ${blocked.join(", ")} — 브라우저 주소창의 팝업 허용 후 다시 누르세요`);
      }
    });
  }

  async function demoOperation(kind: "start" | "stop" | "reset") {
    if (kind === "reset") {
      const answer = await dialog.ask({
        title: "데모 초기화",
        body: <p>송신을 멈추고 실행 상태·카운터·버퍼를 지우며 데모 세션을 무효화합니다. 영구 계정·데이터·키는 지우지 않습니다.</p>,
        confirm: "초기화",
        danger: true,
      });
      if (!answer) return;
    }
    const body = kind === "start" ? { cameraCount, managerCount, openWindows: launcher.available } : {};
    await action.run(`demo-${kind}`, () => ctx.call("POST", `/v1/system/demo/${kind}`, body),
      { start: "데모 시작", stop: "데모 중지", reset: "데모 초기화" }[kind] + " 요청을 보냈습니다.");
  }

  async function cameraAction(row: CameraRow, kind: string) {
    await action.run(`cam-${row.instanceId}-${kind}`, () =>
      ctx.call("POST", `/v1/system/cameras/${row.instanceId}/${kind}`, {}), `${row.name}: ${kind}`);
  }

  async function managerAction(row: ManagerRow, kind: string) {
    await action.run(`mgr-${row.instanceId}-${kind}`, () =>
      ctx.call("POST", `/v1/system/managers/${row.instanceId}/${kind}`, {}), `${row.name}: ${kind}`);
  }

  const stepper = (kind: "camera" | "manager", value: number, set: (v: number) => void, label: string) => (
    <div className="stepper" role="group" aria-label={label}>
      <span className="field-label">{label}</span>
      <button type="button" className="ghost small" aria-label={`${label} 감소`} disabled={value <= limits[kind].min}
        onClick={() => set(bound(kind, value - 1))}>−</button>
      <input type="number" aria-label={label} min={limits[kind].min} max={limits[kind].max} value={value}
        onChange={(e) => set(bound(kind, Number(e.target.value)))} />
      <button type="button" className="ghost small" aria-label={`${label} 증가`} disabled={value >= limits[kind].max}
        onClick={() => set(bound(kind, value + 1))}>+</button>
      <span className="muted">{limits[kind].min}–{limits[kind].max}</span>
    </div>
  );

  const shownLog = log.filter((e) => levels.has(e.level)).slice(-200).reverse();

  return (
    <div className="control-center">
      {dialog.element}
      <div className="cc-grid">
        <Panel title="시스템 구성" className="cc-config">
          <div className="row wrap">
            {stepper("camera", cameraCount, setCameraCount, "Camera 수")}
            {stepper("manager", managerCount, setManagerCount, "Manager 수")}
          </div>
          <div className="row">
            <button type="button" disabled={busy || jobRunning || demoBusy || !dirty} onClick={() => void applyCounts()}>
              구성 적용
            </button>
            {jobRunning && <Badge value="RUNNING" label={`적용 중 ${short(system.topology.activeJobId)}`} />}
            {system.topology.removing > 0 && <span className="muted">제거 중 {system.topology.removing}</span>}
          </div>
          <div className="fields columns">
            <Field label="Demo Mode"><Badge value={settings.demoMode ? "OK" : "-"} label={settings.demoMode ? "ON" : "OFF"} /></Field>
            <Field label="자동 로그인">{settings.autoLogin ? "일회용 티켓" : "끔"}{settings.autofill ? " · 자동 입력" : ""}</Field>
            <Field label="창 배치">
              <select aria-label="창 배치" value={settings.windowLayout} disabled={busy}
                onChange={(e) => void setLayout(e.target.value)}>
                {settings.layouts.map((l) => <option key={l} value={l}>{LAYOUT_LABEL[l] ?? l}</option>)}
              </select>
            </Field>
            <Field label="기본 영상">
              {system.videos.length === 0 ? "-" : system.videos.map((v) => (
                <span key={v.key} className={v.available ? "" : "error"}>{v.fileName}{v.available ? "" : " (없음)"} </span>
              ))}
            </Field>
          </div>
        </Panel>

        <Panel title="데모 제어" className="cc-demo" actions={demo && <Badge value={demo.status} label={`${demo.kind} ${demo.status}`} />}>
          <div className="row wrap">
            <button type="button" disabled={!settings.demoMode || busy || demoBusy || jobRunning}
              onClick={() => void demoOperation("start")}>데모 시작</button>
            <button type="button" className="ghost" disabled={!settings.demoMode || busy || demoBusy}
              onClick={() => void demoOperation("stop")}>데모 중지</button>
            <button type="button" className="danger" disabled={!settings.demoMode || busy || demoBusy}
              onClick={() => void demoOperation("reset")}>데모 초기화</button>
            <span className="spacer" />
            <button type="button" disabled={busy} onClick={() => void openDashboards(null)}>모든 대시보드 열기</button>
            <button type="button" className="ghost" disabled={!launcher.available || busy}
              onClick={() => void action.run("arrange", () => ctx.call("POST", "/v1/system/arrange",
                { layout: settings.windowLayout }), "창을 배치했습니다.")}>창 배치</button>
          </div>
          {!settings.demoMode && <p className="muted">DEMO_MODE=false — 데모 제어와 자동 로그인이 비활성화되었습니다.</p>}
          <p className="muted">
            창 관리자: {launcher.available
              ? <Badge value={launcher.running ? "RUNNING" : "READY"} label={launcher.running ? "실행 중" : "대기"} />
              : <>브라우저 팝업 사용 ({launcher.reason ?? "launcher 없음"})</>}
            {launcher.error && <span className="error"> {launcher.error}</span>}
          </p>
          {demo && (
            <ol className="demo-steps">
              {demo.steps.map((step, i) => (
                <li key={`${step.name}-${i}`}>
                  <Badge value={step.status} /> {step.name}
                  {step.detail && <span className={step.status === "FAILED" ? "error" : "muted"}> — {step.detail}</span>}
                </li>
              ))}
            </ol>
          )}
          {launched && (
            <ul className="items launch-results">
              {Object.entries(launched).map(([key, r]) => (
                <li key={key}>
                  <code>{key}</code> <Badge value={r.result} />
                  {r.service && r.service !== "UP" && <span className="error"> 서비스 {r.service}</span>}
                  {r.error && <span className="error"> {r.error}</span>}
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      {action.message}

      <div className="cards overview" aria-label="시스템 개요">
        <OverviewCard title="Security Server" value={monitor.security.status} />
        <OverviewCard title="NVR" value={monitor.nvr.status} detail={`등록 ${monitor.nvr.registration ?? "-"}`} />
        <OverviewCard title="Camera" value={`${totals.camerasStreaming} / ${totals.cameras}`}
          detail={`송신 · 일시 정지 ${totals.camerasPaused} · 연결 ${totals.camerasConnected}`} />
        <OverviewCard title="Manager" value={`${totals.managersConnected} / ${totals.managers}`}
          detail={`연결 · 검증 중 스트림 ${totals.activeStreams}`} />
        <OverviewCard title="수신 / 배포" value={bps(totals.ingestBitrateBps)} detail={`배포 ${bps(totals.deliveredBitrateBps)}`} />
        <OverviewCard title="대시보드" value={`${totals.dashboardsAuthenticated} / ${totals.dashboards}`} detail="로그인됨" />
        <OverviewCard title="TESLA" value={monitor.nvr.chain ? `구간 ${monitor.nvr.chain.interval ?? "-"}` : "-"}
          detail={monitor.nvr.chain ? `Δ ${monitor.nvr.chain.deltaMs} ms · d ${monitor.nvr.chain.d}` : "체인 없음"} />
      </div>

      <Panel title={`Camera (${monitor.cameras.length})`}>
        <div className="table-wrap">
          <table className="camera-table">
            <thead>
              <tr>
                <th>Camera</th><th>대시보드</th><th>등록</th><th>입력</th><th>상태</th><th>전송</th><th>FPS</th>
                <th>비트레이트</th><th>NVR 수신</th><th>태그 실패</th><th>암호화</th><th>TESLA</th><th>Manager</th>
                <th>프레임 #</th><th>상태 버전</th><th />
              </tr>
            </thead>
            <tbody>
              {monitor.cameras.map((row) => {
                const live = cameraState(row, row.instanceId ? streams[row.instanceId] : undefined);
                const playing = live.state === "PLAYING";
                const held = live.state === "PAUSED" || live.state === "ENDED";
                return (
                  <tr key={row.key} data-camera={row.instanceId ?? ""} data-stream-state={live.state}>
                    <td><strong>{row.name}</strong> <code className="muted">{short(row.instanceId)}</code></td>
                    <td><DashboardLink row={row} /></td>
                    <td><Badge value={row.registration ?? "-"} /></td>
                    <td>{row.source.type ?? "-"} {row.source.fileName && <span className="muted">{row.source.fileName}</span>}
                      {row.source.videoId && <code>{row.source.videoId}</code>}</td>
                    <td><Badge value={playing ? "STREAMING" : live.state} label={live.state} /></td>
                    <td>{row.transmission}</td>
                    <td>{row.fps.toFixed(1)}</td>
                    <td>{bps(row.bitrateBps)}</td>
                    <td>{row.nvr.online ? `${row.nvr.received}` : "-"}</td>
                    <td className={row.nvr.tagFailures ? "error" : ""}>{row.nvr.tagFailures}</td>
                    <td>{row.encryption}</td>
                    <td><Badge value={row.tesla === "OK" ? "OK" : row.tesla} /></td>
                    <td>{row.connectedManagers}</td>
                    <td>{live.seq}</td>
                    <td><code>{live.version || "-"}</code></td>
                    <td className="actions">
                      <button type="button" className="ghost small" disabled={busy} onClick={() => void openDashboards([row.key])}>열기</button>
                      <button type="button" className="small" disabled={busy || row.transmission === "ENABLED" || !row.source.type}
                        onClick={() => void cameraAction(row, "start")}>시작</button>
                      <button type="button" className="ghost small" disabled={busy || !playing}
                        onClick={() => void cameraAction(row, "pause")}>일시 정지</button>
                      <button type="button" className="ghost small" disabled={busy || !held}
                        onClick={() => void cameraAction(row, "resume")}>재개</button>
                      <button type="button" className="danger small" disabled={busy || !ACTIVE_STATES.has(live.state)}
                        onClick={() => void cameraAction(row, "stop")}>중지</button>
                      <button type="button" className="ghost small" disabled={busy}
                        onClick={() => void cameraAction(row, "reconnect")}>재연결</button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel title={`Manager (${monitor.managers.length})`}>
        <div className="table-wrap">
          <table className="manager-table">
            <thead>
              <tr>
                <th>Manager</th><th>대시보드</th><th>등록</th><th>권한</th><th>NVR 연결</th><th>보안 컨텍스트</th>
                <th>키 세대</th><th>구독</th><th>검증 스트림</th><th>FPS</th><th>비트레이트</th><th>복호</th>
                <th>TESLA</th><th>검증 실패</th><th>폐기</th><th />
              </tr>
            </thead>
            <tbody>
              {monitor.managers.map((row) => (
                <tr key={row.key} data-manager={row.instanceId ?? ""}>
                  <td><strong>{row.name}</strong> <code className="muted">{short(row.instanceId)}</code></td>
                  <td><DashboardLink row={row} /></td>
                  <td><Badge value={row.registration ?? "-"} /></td>
                  <td><Badge value={row.access ?? "-"} /></td>
                  <td><Badge value={row.connection ?? "-"} /></td>
                  <td><Badge value={row.securityContext === "ESTABLISHED" ? "OK" : row.securityContext} label={row.securityContext} /></td>
                  <td>{row.keyGeneration ?? "-"}</td>
                  <td>{row.subscribedCameras}</td>
                  <td>{row.activeStreams}</td>
                  <td>{row.fps.toFixed(1)}</td>
                  <td>{bps(row.bitrateBps)}</td>
                  <td><Badge value={row.decryption === "OK" ? "OK" : row.decryption} /></td>
                  <td><Badge value={row.tesla === "OK" ? "OK" : row.tesla} /></td>
                  <td className={row.failures ? "error" : ""}>{row.failures}</td>
                  <td title="검증 전 의도적으로 버린 조각 (채널 리셋·키 세대 교체·대기열 한도)">{row.dropped}</td>
                  <td className="actions">
                    <button type="button" className="ghost small" disabled={busy} onClick={() => void openDashboards([row.key])}>열기</button>
                    <button type="button" className="small" disabled={busy || row.wantConnected === true}
                      onClick={() => void managerAction(row, "connect")}>연결</button>
                    <button type="button" className="ghost small" disabled={busy || row.wantConnected !== true}
                      onClick={() => void managerAction(row, "disconnect")}>해제</button>
                    <button type="button" className="ghost small" disabled={busy}
                      onClick={() => void managerAction(row, "reconnect")}>재연결</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel title="이벤트 로그" actions={
        <div className="segmented" role="group" aria-label="로그 수준">
          {(["info", "warn", "error"] as const).map((level) => (
            <button key={level} type="button" className={levels.has(level) ? "active" : ""} onClick={() => setLevels((prev) => {
              const next = new Set(prev);
              if (next.has(level)) next.delete(level);
              else next.add(level);
              return next;
            })}>{level}</button>
          ))}
        </div>
      }>
        <ol className="event-log" aria-live="polite">
          {shownLog.map((entry) => (
            <li key={entry.id} className={`level-${entry.level}`} data-event-type={entry.type}>
              <span className="muted">{time(entry.ts)}</span> <Badge value={entry.level === "info" ? "-" : entry.level === "warn" ? "WAIT" : "ERROR"}
                label={entry.type} /> {entry.message}
            </li>
          ))}
          {shownLog.length === 0 && <li className="muted">이벤트가 없습니다.</li>}
        </ol>
      </Panel>
    </div>
  );
}

/** Port link plus listener state: signed in, listening (signed out), stopped or failed (reason on hover). */
function DashboardLink({ row }: { row: DashboardRow }) {
  const failed = row.listener.startsWith("FAILED");
  const badge = failed ? <Badge value="FAILED" />
    : row.listener !== "LISTENING" ? <Badge value={row.listener} />
      : <Badge value={row.sessions ? "OK" : "-"} label={row.sessions ? "로그인" : "대기"} />;
  return (
    <span title={failed ? row.listener : row.url}>
      <a href={row.url} target={`securenvr-${row.key}`} rel="noreferrer">:{row.port}</a> {badge}
    </span>
  );
}

function OverviewCard({ title, value, detail }: { title: string; value: string; detail?: string }) {
  return (
    <div className="card stat">
      <span className="muted">{title}</span>
      <strong><Badge value={value} /></strong>
      {detail && <span className="muted">{detail}</span>}
    </div>
  );
}
