import { useState } from "react";
import {
  Badge, Field, GridChooser, LiveTile, Panel, Workspace, ago, bps, ms, short, useAction, useDialog, useNow,
} from "../components";
import { EventsState, StreamEvent, useEvents, useStreamStates } from "../events";
import { useHeaderStatus } from "../instance";
import { LoginGate, SessionContext } from "../session";
import { ControlCenter, LogEntry, SystemOverview } from "./ControlCenter";

interface Percentiles {
  p50: number | null;
  p95: number | null;
  p99?: number | null;
  count?: number;
}

interface NvrChannel {
  cameraId: string;
  streamId: string | null;
  keyId: string | null;
  connected: boolean;
  online: boolean;
  inputType: string | null;
  sendState: string | null;
  lastRxMs: number | null;
  fps: number;
  bitrateBps: number;
  received: number;
  dropped: number;
  tagFailures: number;
  rejects: number;
  codec: string | null;
  viewers: number;
  assigned: boolean;
  displayLatencyMs: Percentiles | null;
}

interface NvrStatus {
  nvrId: string;
  registration: { status: string; reason?: string | null; fingerprint?: string | null; expiresAt?: string | null };
  enrollError: string | null;
  listening: boolean;
  lease: { valid: boolean; expiresInMs: number | null; syncError: string | null };
  grantVersion: number;
  serverTimeMs: number;
  channels: NvrChannel[];
  viewKeyGeneration?: number | null;
  chain?: {
    generation: string | null;
    interval: number | null;
    remaining: number | null;
    lastDisclosed: number | null;
    deltaMs: number;
    d: number;
    L: number;
    endsInMs: number | null;
    next: string | null;
  } | null;
  managers?: { connected: number; ready: number; active: number; sessions?: unknown[] };
  publishing?: { paused: boolean; sealed: number; resealed: number; rekeys: number; rekeyMs: Percentiles | null;
    disclosureLateMs: Percentiles | null };
}

const ENROLLABLE = new Set(["UNREGISTERED", "DENIED", "FAILED", "EXPIRED", "WITHDRAWN", "DECOMMISSIONED"]);
const LOG_KEEP = 300;

export function NvrPage() {
  return (
    <LoginGate slot="nvr" title="NVR Server" accountHint="nvrop">
      {(ctx) => <NvrDashboard ctx={ctx} />}
    </LoginGate>
  );
}

/** v1.1 NVR dashboard: system control center on top, the NVR server itself below. */
function NvrDashboard({ ctx }: { ctx: SessionContext }) {
  const streams = useStreamStates();
  const [system, setSystem] = useState<SystemOverview | null>(null);
  const [log, setLog] = useState<LogEntry[]>([]);
  const events = useEvents<NvrStatus>("nvr", ctx.expired, undefined, {
    stream: streams.apply,
    system: (data) => {
      const overview = data as SystemOverview;
      setSystem(overview);
      if (overview.events) setLog(overview.events.slice(-LOG_KEEP));
    },
    log: (data) => {
      const entry = (data as { entry: LogEntry }).entry;
      setLog((prev) => (prev.some((e) => e.id === entry.id) ? prev : [...prev, entry].slice(-LOG_KEEP)));
    },
    "log-cleared": () => setLog([]),
  });

  useHeaderStatus(system ? [
    { label: "Security", value: system.monitor.security.status === "UP" ? "OK" : "DOWN", text: system.monitor.security.status },
    { label: "NVR", value: system.monitor.nvr.registration ?? "-" },
    { label: "Demo", value: system.demo?.status ?? "-", text: system.demo ? `${system.demo.kind} ${system.demo.status}` : "대기" },
  ] : []);

  return (
    <>
      <ControlCenter ctx={ctx} system={system} log={log} streams={streams.states} />
      <h2 className="section-title">NVR 서버</h2>
      <NvrConsole ctx={ctx} events={events} streams={streams.states} />
    </>
  );
}

function NvrConsole({ ctx, events, streams }: {
  ctx: SessionContext;
  events: EventsState<NvrStatus>;
  streams: Record<string, StreamEvent>;
}) {
  const { data, connected, error } = events;
  const [grid, setGrid] = useState(4);
  const [zoomed, setZoomed] = useState<string | null>(null);
  const action = useAction();
  const dialog = useDialog();
  const now = useNow();

  if (!data) {
    return <div className="panel muted">{error ?? "NVR 상태 수신 대기…"}</div>;
  }
  const status = data;
  const registered = status.registration.status === "ACTIVE";
  const label = (cameraId: string) => streams[cameraId]?.cameraName ?? short(cameraId);
  const channels = status.channels.filter((c) => c.assigned || c.connected)
    .sort((a, b) => label(a.cameraId).localeCompare(label(b.cameraId)));
  const shown = zoomed ? channels.filter((c) => c.cameraId === zoomed) : channels.slice(0, grid);
  const chain = status.chain;

  async function rekey() {
    const answer = await dialog.ask({
      title: "시청 키 교체",
      body: <p>모든 Manager에 새 K_view와 새 TESLA 체인을 배포합니다. 진행 중인 시청은 새 키 수신 후 이어집니다.</p>,
      confirm: "키 교체",
    });
    if (answer) {
      await action.run("rekey", () => ctx.call("POST", "/v1/nvr/rekey", {}), "키 교체를 시작했습니다.");
    }
  }

  const left = (
    <>
      <Panel title="서버 등록">
        <div className="fields">
          <Field label="NVR ID"><code>{status.nvrId}</code></Field>
          <Field label="등록 상태"><Badge value={status.registration.status} /></Field>
          {status.registration.reason && <Field label="사유">{status.registration.reason}</Field>}
          {status.enrollError && <Field label="등록 오류"><span className="error">{status.enrollError}</span></Field>}
          <Field label="인증서 지문"><code>{short(status.registration.fingerprint, 16)}</code></Field>
          <Field label="Camera 수신">{status.listening ? <Badge value="READY" label="수신 중" /> : <Badge value="-" label="대기" />}</Field>
        </div>
        {ENROLLABLE.has(status.registration.status) && (
          <button type="button" disabled={action.busy !== null}
            onClick={() => void action.run("enroll", () => ctx.call("POST", "/v1/nvr/enroll", {}),
              "등록을 요청했습니다. Security 대시보드에서 승인하세요.")}>
            등록 요청
          </button>
        )}
      </Panel>
      <Panel title="권한 동기화">
        <div className="fields">
          <Field label="Security 임대">
            <Badge value={status.lease.valid ? "VALID" : "EXPIRED"} />
            {status.lease.expiresInMs !== null && <> {(status.lease.expiresInMs / 1000).toFixed(1)} s 남음</>}
          </Field>
          {status.lease.syncError && <Field label="동기화 오류"><span className="error">{status.lease.syncError}</span></Field>}
          <Field label="권한 버전">{status.grantVersion}</Field>
          <Field label="Manager">
            {status.managers ? `${status.managers.connected} 연결 · ${status.managers.ready} 준비 · ${status.managers.active} 권한` : "-"}
          </Field>
          <Field label="배포 상태">
            {status.publishing?.paused ? <Badge value="PAUSED" label="일시 중지 (임대 만료)" /> : <Badge value="OK" label="배포 중" />}
          </Field>
        </div>
      </Panel>
      <Panel title="TESLA 체인">
        <div className="fields">
          <Field label="시청 키 세대">{status.viewKeyGeneration ?? "-"}</Field>
          <Field label="체인 세대"><code>{short(chain?.generation)}</code></Field>
          <Field label="현재 구간">{chain?.interval ?? "-"}</Field>
          <Field label="남은 구간">{chain?.remaining ?? "-"}</Field>
          <Field label="마지막 공개">{chain?.lastDisclosed ?? "-"}</Field>
          <Field label="Δ · d · L">{chain ? `${chain.deltaMs} ms · ${chain.d} · ${chain.L}` : "-"}</Field>
          <Field label="체인 만료">{chain?.endsInMs != null ? `${(chain.endsInMs / 1000).toFixed(0)} s 후` : "-"}</Field>
          <Field label="다음 체인">{chain?.next ? <code>{short(chain.next)}</code> : "미준비"}</Field>
          <Field label="공개 지연 p95">{ms(status.publishing?.disclosureLateMs?.p95)}</Field>
          <Field label="키 교체">{status.publishing ? `${status.publishing.rekeys} 회 · p95 ${ms(status.publishing.rekeyMs?.p95)}` : "-"}</Field>
        </div>
      </Panel>
    </>
  );

  const right = (
    <Panel title="검증된 영상 (AES-256-GCM)" actions={
      <>
        <GridChooser value={grid} onChange={(size) => { setGrid(size); setZoomed(null); }} />
        <Badge value={connected ? "CONNECTED" : "DISCONNECTED"} label={connected ? "실시간" : "재연결 중"} />
      </>
    }>
      {!registered && <p className="muted">NVR 등록 후 Camera 영상을 수신합니다.</p>}
      <div className={`grid grid-${zoomed ? 1 : grid}`}>
        {shown.map((channel, index) => (
          <LiveTile key={channel.cameraId} cameraId={channel.cameraId} view="nvr"
            title={`CH${index + 1} · ${label(channel.cameraId)}`}
            blocked={channel.assigned ? null : "배정되지 않은 Camera"}
            streamState={streams[channel.cameraId]?.state}
            zoomed={zoomed === channel.cameraId}
            onZoom={() => setZoomed(zoomed === channel.cameraId ? null : channel.cameraId)}>
            {() => (
              <>
                <span>마지막 수신 {ago(channel.lastRxMs, now)}</span>
                <span>손실 {channel.dropped}</span>
                <span className={channel.tagFailures ? "error" : ""}>태그 실패 {channel.tagFailures}</span>
              </>
            )}
          </LiveTile>
        ))}
      </div>
      {channels.length === 0 && <p className="muted">연결된 Camera가 없습니다.</p>}
    </Panel>
  );

  const bottom = (
    <>
      {action.message}
      {error && <p className="error">상태 갱신 오류: {error}</p>}
      <Panel title="채널 상태" actions={
        <button type="button" disabled={action.busy !== null || !registered} onClick={() => void rekey()}>키 교체</button>
      }>
        <table>
          <thead>
            <tr>
              <th>Camera</th><th>연결</th><th>입력</th><th>코덱</th><th>FPS</th><th>비트레이트</th><th>마지막 수신</th>
              <th>수신</th><th>손실</th><th>태그 실패</th><th>거부</th><th>키 ID</th><th>화면 지연 p50/p95</th><th>시청</th><th />
            </tr>
          </thead>
          <tbody>
            {status.channels.map((c) => (
              <tr key={c.cameraId}>
                <td>{streams[c.cameraId]?.cameraName ?? <code>{short(c.cameraId)}</code>}
                  {!c.assigned && <span className="muted"> (미배정)</span>}</td>
                <td><Badge value={c.online ? "CONNECTED" : c.connected ? "WAIT" : "OFFLINE"} /></td>
                <td>{c.inputType ?? "-"}</td>
                <td>{c.codec ?? "-"}</td>
                <td>{c.fps.toFixed(1)}</td>
                <td>{bps(c.bitrateBps)}</td>
                <td>{ago(c.lastRxMs, now)}</td>
                <td>{c.received}</td>
                <td>{c.dropped}</td>
                <td className={c.tagFailures ? "error" : ""}>{c.tagFailures}</td>
                <td>{c.rejects}</td>
                <td><code>{c.keyId ?? "-"}</code></td>
                <td>{ms(c.displayLatencyMs?.p50)} / {ms(c.displayLatencyMs?.p95)}</td>
                <td>{c.viewers}</td>
                <td>
                  <button type="button" className="ghost small" disabled={action.busy !== null}
                    onClick={() => void action.run(`rc-${c.cameraId}`, () =>
                      ctx.call("POST", `/v1/nvr/channels/${c.cameraId}/reconnect`, {}), "채널 재연결을 요청했습니다.")}>
                    재연결
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>
    </>
  );

  return (
    <>
      {dialog.element}
      <Workspace left={left} right={right} bottom={bottom} />
    </>
  );
}
