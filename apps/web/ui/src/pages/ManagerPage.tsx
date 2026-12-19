import { useEffect, useRef, useState } from "react";
import { describeError, getJson } from "../api";
import {
  Badge, Field, GridChooser, LiveTile, Panel, Workspace, ago, bps, dateTime, ms, short, useAction, useDialog, useNow,
} from "../components";
import { useEvents, useStreamStates } from "../events";
import { useHeaderStatus } from "../instance";
import { LoginGate, SessionContext } from "../session";

// ------------------------------------------------------------------ lab (topology) types

interface Instance {
  id: string;
  index: number;
  status: string;
  viewerUsername?: string;
}

interface Topology {
  revision: number;
  cameras: Instance[];
  managers: Instance[];
  removing: (Instance & { kind: string })[];
  limits: { min: number; max: number };
  activeJobId: string | null;
}

interface JobItem {
  targetId: string;
  kind: string;
  action: string;
  status: string;
  error: string | null;
}

interface Job {
  jobId: string;
  kind: string;
  status: string;
  revision: number;
  createdAt: string;
  finishedAt: string | null;
  parentJobId: string | null;
  items: JobItem[];
  credentials: { managerId: string; username: string; password: string }[];
}

interface Plan {
  current: { cameraCount: number; managerCount: number };
  target: { cameraCount: number; managerCount: number };
  addCameras: { id: string; index: number }[];
  addManagers: { id: string; index: number }[];
  removeCameras: string[];
  removeManagers: string[];
}

// ------------------------------------------------------------------ viewer types

interface Percentiles {
  p50: number | null;
  p95: number | null;
}

interface ManagerChannel {
  cameraId: string;
  pending: number;
  chain: string;
  hmac: string;
  aead: string;
  latencyMs: Percentiles;
  authLatencyMs: Percentiles;
  lastOkMs: number | null;
  delivered: number;
  fps: number;
  bitrateBps: number;
  failures: Record<string, number>;
  viewers: number;
}

interface ManagerStatus {
  managerId: string;
  registration: { status: string; reason?: string | null; fingerprint?: string | null };
  enrollError: string | null;
  access: { status: string; requestId: string | null; nvrId: string; reason: string | null; authVersion: number | null;
    error: string | null };
  wantConnected: boolean;
  connection: string;
  error: string | null;
  boot: { g: number | null; e: string | null; checkpoint: number | null; keyReceived: boolean; anchorVerified: boolean;
    version: number | null; boots: number; resyncs: number; qFloor: number | null } | null;
  verifier: { pending: number; pendingBytes: number; stats: Record<string, number> } | null;
  channels: ManagerChannel[];
}

const ENROLLABLE = new Set(["UNREGISTERED", "DENIED", "FAILED", "EXPIRED", "WITHDRAWN", "DECOMMISSIONED"]);
const REQUESTABLE = new Set(["NONE", "DENIED", "REVOKED"]);
const ACCESS_TEXT: Record<string, string> = {
  NONE: "요청 없음",
  PENDING: "승인 대기 — Security 대시보드에서 승인 필요",
  APPROVED: "승인됨",
  DENIED: "거절됨",
  REVOKED: "회수됨",
};

export function ManagerPage() {
  return (
    <>
      <section className="lab">
        <h2>실험 환경</h2>
        <LoginGate slot="lab" title="실험 환경 (lab_operator)" accountHint="lab">
          {(ctx) => <LabConsole ctx={ctx} />}
        </LoginGate>
      </section>
      <section className="viewer">
        <h2>시청</h2>
        <LoginGate slot="viewer" title="NVR Manager 시청" accountHint="viewer-xxxxxxxx">
          {(ctx) => <ViewerConsole ctx={ctx} />}
        </LoginGate>
      </section>
    </>
  );
}

/** Manager N dashboard (own port): only this Manager's viewer console. */
export function ManagerViewerPage() {
  return (
    <LoginGate slot="viewer" title="NVR Manager 시청" accountHint="manager_01">
      {(ctx) => <ViewerConsole ctx={ctx} />}
    </LoginGate>
  );
}

// ------------------------------------------------------------------ lab console

function LabConsole({ ctx }: { ctx: SessionContext }) {
  const { data, error } = useEvents<{ topology: Topology; jobs: Job[] }>("lab", ctx.expired);
  const action = useAction();
  const dialog = useDialog();
  const [cameraCount, setCameraCount] = useState<number | null>(null);
  const [managerCount, setManagerCount] = useState<number | null>(null);
  const [removeIds, setRemoveIds] = useState<Set<string>>(new Set());
  const [plan, setPlan] = useState<Plan | null>(null);
  const [watchJob, setWatchJob] = useState<string | null>(null);
  const [revealed, setRevealed] = useState<Job["credentials"]>([]);
  const revealedJobs = useRef(new Set<string>());

  const topology = data?.topology;
  const jobs = data?.jobs;
  const { setMessage } = action;

  useEffect(() => {
    if (topology && cameraCount === null) setCameraCount(topology.cameras.length);
    if (topology && managerCount === null) setManagerCount(topology.managers.length);
  }, [topology, cameraCount, managerCount]);

  // Credentials of new viewer accounts are handed out exactly once, after the job finishes.
  useEffect(() => {
    const job = jobs?.find((j) => j.jobId === watchJob);
    if (!job || job.status === "RUNNING" || revealedJobs.current.has(job.jobId)) return;
    revealedJobs.current.add(job.jobId);
    getJson<Job>(`/v1/lab/jobs/${job.jobId}`)
      .then((full) => setRevealed((prev) => [...prev, ...full.credentials]))
      .catch((err) => setMessage({ kind: "error", text: describeError(err) }));
  }, [jobs, watchJob, setMessage]);

  if (!topology || !jobs || cameraCount === null || managerCount === null) {
    return <div className="panel muted">{error ?? "실험 환경 상태 수신 대기…"}</div>;
  }
  const { min, max } = topology.limits;
  const needCameras = Math.max(0, topology.cameras.length - cameraCount);
  const needManagers = Math.max(0, topology.managers.length - managerCount);
  const selectedCameras = topology.cameras.filter((c) => removeIds.has(c.id)).length;
  const selectedManagers = topology.managers.filter((m) => removeIds.has(m.id)).length;
  const selectionValid = selectedCameras === needCameras && selectedManagers === needManagers;

  function toggle(id: string) {
    setPlan(null);
    setRemoveIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function setCount(kind: "camera" | "manager", value: number) {
    setPlan(null);
    const bounded = Math.min(max, Math.max(min, value));
    if (kind === "camera") setCameraCount(bounded);
    else setManagerCount(bounded);
    const keep = kind === "camera" ? topology!.managers : topology!.cameras;
    setRemoveIds((prev) => new Set([...prev].filter((id) => keep.some((i) => i.id === id))));
  }

  const body = () => ({ cameraCount, managerCount, removeIds: [...removeIds], revision: topology!.revision });

  async function preview() {
    await action.run("plan", async () => {
      const result = await ctx.call<{ plan: Plan }>("PUT", "/v1/lab/topology", { ...body(), dryRun: true });
      setPlan(result.plan);
    });
  }

  async function apply() {
    if (!plan) return;
    const removals = [...plan.removeCameras, ...plan.removeManagers];
    if (removals.length > 0) {
      const answer = await dialog.ask({
        title: "인스턴스 제거 확인",
        body: <>
          <p>다음 인스턴스를 중지하고 등록·권한을 회수합니다.</p>
          <ul>{removals.map((id) => <li key={id}><code>{id}</code></li>)}</ul>
        </>,
        confirm: "제거 포함 적용",
        danger: true,
      });
      if (!answer) return;
    }
    await action.run("apply", async () => {
      const result = await ctx.call<{ jobId: string }>("PUT", "/v1/lab/topology", body());
      setWatchJob(result.jobId);
      setPlan(null);
      setRemoveIds(new Set());
    }, "적용 작업을 시작했습니다.");
  }

  async function retry(job: Job) {
    await action.run(`retry-${job.jobId}`, async () => {
      const result = await ctx.call<{ jobId: string }>("POST", `/v1/lab/jobs/${job.jobId}/retry`, {});
      setWatchJob(result.jobId);
    }, "실패 항목 재시도를 시작했습니다.");
  }

  const instanceList = (title: string, items: Instance[], need: number) => (
    <div className="stack">
      <strong>{title}</strong>
      {need > 0 && <p className="notice">제거할 ID {need}개를 선택하세요.</p>}
      <ul className="instances">
        {items.map((item) => (
          <li key={item.id}>
            {need > 0 && (
              <input type="checkbox" aria-label={`${item.id} 제거`} checked={removeIds.has(item.id)}
                onChange={() => toggle(item.id)} />
            )}
            <span>#{item.index}</span> <code>{item.id}</code> <Badge value={item.status} />
            {item.viewerUsername && <span className="muted"> 계정 <code>{item.viewerUsername}</code></span>}
          </li>
        ))}
      </ul>
    </div>
  );

  return (
    <div className="lab-grid">
      {dialog.element}
      <Panel title={`구성 (리비전 ${topology.revision})`}>
        <div className="row">
          <label>
            Camera 수
            <input type="number" min={min} max={max} value={cameraCount}
              onChange={(e) => setCount("camera", Number(e.target.value))} />
          </label>
          <label>
            Manager 수
            <input type="number" min={min} max={max} value={managerCount}
              onChange={(e) => setCount("manager", Number(e.target.value))} />
          </label>
          <button type="button" disabled={!selectionValid || action.busy !== null || topology.activeJobId !== null}
            onClick={() => void preview()}>
            변경 미리보기
          </button>
          <button type="button" disabled={!plan || action.busy !== null || topology.activeJobId !== null}
            onClick={() => void apply()}>
            적용
          </button>
        </div>
        {topology.activeJobId && <p className="notice">작업 진행 중: <code>{short(topology.activeJobId)}</code></p>}
        {plan && (
          <div className="plan">
            <p>
              Camera {plan.current.cameraCount} → <strong>{plan.target.cameraCount}</strong>,
              Manager {plan.current.managerCount} → <strong>{plan.target.managerCount}</strong>
            </p>
            <ul>
              {plan.addCameras.map((a) => <li key={a.id}>+ Camera #{a.index} <code>{a.id}</code></li>)}
              {plan.addManagers.map((a) => <li key={a.id}>+ Manager #{a.index} <code>{a.id}</code> (새 계정 생성)</li>)}
              {plan.removeCameras.map((id) => <li key={id} className="error">− Camera <code>{id}</code></li>)}
              {plan.removeManagers.map((id) => <li key={id} className="error">− Manager <code>{id}</code></li>)}
            </ul>
            {plan.addCameras.length + plan.addManagers.length + plan.removeCameras.length + plan.removeManagers.length === 0
              && <p className="muted">변경 사항이 없습니다.</p>}
          </div>
        )}
        {action.message}
        {revealed.length > 0 && (
          <div className="credentials">
            <strong>새 Manager 시청 계정 (이 화면에서 한 번만 표시)</strong>
            <ul>
              {revealed.map((c) => (
                <li key={c.username}><code>{c.username}</code> / <code>{c.password}</code>
                  <span className="muted"> Manager {short(c.managerId)}</span></li>
              ))}
            </ul>
            <button type="button" className="ghost small" onClick={() => setRevealed([])}>표시 지우기</button>
          </div>
        )}
      </Panel>
      <Panel title="인스턴스">
        <div className="split">
          {instanceList("Camera", topology.cameras, needCameras)}
          {instanceList("Manager", topology.managers, needManagers)}
        </div>
        {topology.removing.length > 0 && (
          <p className="muted">제거 중: {topology.removing.map((r) => `${r.kind} ${short(r.id)}`).join(", ")}</p>
        )}
      </Panel>
      <Panel title="작업 이력">
        <table>
          <thead><tr><th>작업</th><th>상태</th><th>시작</th><th>항목별 결과</th><th /></tr></thead>
          <tbody>
            {jobs.map((job) => (
              <tr key={job.jobId}>
                <td><code>{short(job.jobId)}</code>{job.parentJobId && <span className="muted"> (재시도)</span>}</td>
                <td><Badge value={job.status} /></td>
                <td>{dateTime(job.createdAt)}</td>
                <td>
                  <ul className="items">
                    {job.items.map((item) => (
                      <li key={`${item.targetId}-${item.action}`}>
                        {item.action === "ADD" ? "+" : "−"} {item.kind} <code>{short(item.targetId)}</code>{" "}
                        <Badge value={item.status} />
                        {item.error && <span className="error"> {item.error}</span>}
                      </li>
                    ))}
                  </ul>
                </td>
                <td>
                  {(job.status === "PARTIAL" || job.status === "FAILED") && (
                    <button type="button" className="small" disabled={action.busy !== null || topology.activeJobId !== null}
                      onClick={() => void retry(job)}>
                      실패 항목 재시도
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>
    </div>
  );
}

// ------------------------------------------------------------------ viewer console

/** A tile is blocked whenever this Manager cannot show TESLA-verified video for the channel. */
function blockReason(status: ManagerStatus, channel: ManagerChannel): string | null {
  if (status.access.status !== "APPROVED") return "시청 권한 없음";
  if (status.connection !== "READY") return status.connection === "PAUSED" ? "NVR 배포 일시 중지" : "키 대기 (BOOT 미완료)";
  if (channel.chain === "FAIL") return "차단 — 키 체인 검증 실패";
  if (channel.hmac === "FAIL") return "차단 — HMAC 검증 실패";
  if (channel.aead === "FAIL") return "차단 — AEAD 복호 실패";
  return null;
}

function ViewerConsole({ ctx }: { ctx: SessionContext }) {
  const streams = useStreamStates();
  const { data, connected, error } = useEvents<ManagerStatus>("manager", ctx.expired, undefined,
    { stream: streams.apply });
  const [grid, setGrid] = useState(4);
  const [zoomed, setZoomed] = useState<string | null>(null);
  const action = useAction();
  const now = useNow();

  useHeaderStatus(data ? [
    { label: "권한", value: data.access.status === "APPROVED" ? "OK" : data.access.status, text: data.access.status },
    { label: "NVR", value: data.connection },
  ] : []);

  const cameraName = (cameraId: string) => streams.states[cameraId]?.cameraName ?? short(cameraId);

  if (!data) {
    return <div className="panel muted">{error ?? "Manager 상태 수신 대기…"}</div>;
  }
  const status = data;
  const registration = status.registration.status;
  const channels = [...status.channels].sort((a, b) => cameraName(a.cameraId).localeCompare(cameraName(b.cameraId)));
  const shown = zoomed ? channels.filter((c) => c.cameraId === zoomed) : channels.slice(0, grid);
  const boot = status.boot;

  const left = (
    <>
      <Panel title="Manager 등록">
        <div className="fields">
          <Field label="Manager ID"><code>{status.managerId}</code></Field>
          <Field label="등록 상태"><Badge value={registration} /></Field>
          {status.registration.reason && <Field label="사유">{status.registration.reason}</Field>}
          {status.enrollError && <Field label="등록 오류"><span className="error">{status.enrollError}</span></Field>}
        </div>
        {ENROLLABLE.has(registration) && (
          <button type="button" disabled={action.busy !== null}
            onClick={() => void action.run("enroll", () => ctx.call("POST", "/v1/viewer/enroll", {}),
              "등록을 요청했습니다. Security 대시보드에서 승인하세요.")}>
            등록 요청
          </button>
        )}
      </Panel>
      <Panel title="시청 권한">
        <div className="fields">
          <Field label="대상 NVR"><code>{short(status.access.nvrId)}</code></Field>
          <Field label="권한 상태"><Badge value={status.access.status} label={ACCESS_TEXT[status.access.status]} /></Field>
          {status.access.reason && <Field label="사유">{status.access.reason}</Field>}
          {status.access.error && <Field label="조회 오류"><span className="error">{status.access.error}</span></Field>}
          <Field label="권한 버전">{status.access.authVersion ?? "-"}</Field>
        </div>
        {registration === "ACTIVE" && REQUESTABLE.has(status.access.status) && (
          <button type="button" disabled={action.busy !== null}
            onClick={() => void action.run("access", () => ctx.call("POST", "/v1/access-requests",
              { nvrId: status.access.nvrId }), "시청 권한을 요청했습니다.")}>
            시청 권한 요청
          </button>
        )}
      </Panel>
      <Panel title="NVR 연결">
        <div className="fields">
          <Field label="연결 상태"><Badge value={status.connection} /></Field>
          {status.error && <Field label="오류"><span className="error">{status.error}</span></Field>}
          <Field label="시청 키 수신">{boot?.keyReceived ? <Badge value="OK" label={`세대 ${boot.g}`} /> : <Badge value="-" label="미수신" />}</Field>
          <Field label="체크포인트 동기화">
            {boot?.anchorVerified ? <Badge value="OK" label={`구간 ${boot.checkpoint}`} /> : <Badge value="-" label="미검증" />}
          </Field>
          <Field label="체인"><code>{short(boot?.e)}</code></Field>
          <Field label="BOOT · 재동기화">{boot ? `${boot.boots} · ${boot.resyncs}` : "-"}</Field>
          <Field label="공개 대기">{status.verifier ? `${status.verifier.pending}개 · ${Math.round(status.verifier.pendingBytes / 1024)} KiB` : "-"}</Field>
        </div>
        <div className="row">
          {!status.wantConnected ? (
            <button type="button" disabled={action.busy !== null || status.access.status !== "APPROVED"}
              onClick={() => void action.run("connect", () => ctx.call("POST", "/v1/viewer/connect", {}))}>
              NVR 연결
            </button>
          ) : (
            <button type="button" className="ghost" disabled={action.busy !== null}
              onClick={() => void action.run("disconnect", () => ctx.call("POST", "/v1/viewer/disconnect", {}))}>
              연결 해제
            </button>
          )}
        </div>
      </Panel>
    </>
  );

  const right = (
    <Panel title="인증된 영상 (TESLA + AES-256-GCM)" actions={
      <>
        <GridChooser value={grid} onChange={(size) => { setGrid(size); setZoomed(null); }} />
        <Badge value={connected ? "CONNECTED" : "DISCONNECTED"} label={connected ? "실시간" : "재연결 중"} />
      </>
    }>
      <div className={`grid grid-${zoomed ? 1 : grid}`}>
        {shown.map((channel, index) => (
          <LiveTile key={channel.cameraId} cameraId={channel.cameraId} view="manager"
            title={`CH${index + 1} · ${cameraName(channel.cameraId)}`}
            blocked={blockReason(status, channel)}
            streamState={streams.states[channel.cameraId]?.state}
            localPause
            zoomed={zoomed === channel.cameraId}
            onZoom={() => setZoomed(zoomed === channel.cameraId ? null : channel.cameraId)}>
            {() => (
              <>
                <span>공개 대기 {channel.pending}</span>
                <span>체인 <Badge value={channel.chain} /></span>
                <span>HMAC <Badge value={channel.hmac} /></span>
                <span>AEAD <Badge value={channel.aead} /></span>
              </>
            )}
          </LiveTile>
        ))}
      </div>
      {status.channels.length === 0 && (
        <p className="muted">{status.connection === "READY" ? "배정된 채널이 없습니다." : "NVR 연결 후 채널 목록을 받습니다."}</p>
      )}
    </Panel>
  );

  const bottom = (
    <>
      {action.message}
      {error && <p className="error">상태 갱신 오류: {error}</p>}
      <Panel title="채널별 검증 결과">
        <table>
          <thead>
            <tr>
              <th>Camera</th><th>공개 대기</th><th>키 체인</th><th>HMAC</th><th>AEAD</th><th>화면 지연 p50/p95</th>
              <th>인증 지연 p50/p95</th><th>마지막 성공</th><th>전달</th><th>FPS</th><th>비트레이트</th><th>실패·폐기</th>
            </tr>
          </thead>
          <tbody>
            {channels.map((c) => (
              <tr key={c.cameraId}>
                <td>{cameraName(c.cameraId)} <Badge value={streams.states[c.cameraId]?.state ?? "-"} /></td>
                <td>{c.pending}</td>
                <td><Badge value={c.chain} /></td>
                <td><Badge value={c.hmac} /></td>
                <td><Badge value={c.aead} /></td>
                <td>{ms(c.latencyMs.p50)} / {ms(c.latencyMs.p95)}</td>
                <td>{ms(c.authLatencyMs.p50)} / {ms(c.authLatencyMs.p95)}</td>
                <td>{ago(c.lastOkMs, now)}</td>
                <td>{c.delivered}</td>
                <td>{c.fps.toFixed(1)}</td>
                <td>{bps(c.bitrateBps)}</td>
                <td className="muted">
                  {Object.entries(c.failures).filter(([, v]) => v > 0).map(([k, v]) => `${k} ${v}`).join(", ") || "0"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>
    </>
  );

  return <Workspace left={left} right={right} bottom={bottom} />;
}
