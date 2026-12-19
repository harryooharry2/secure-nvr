import { FormEvent, useState } from "react";
import { describeError, getJson } from "../api";
import { Badge, Field, Panel, Workspace, ago, bps, dateTime, short, useAction, useDialog } from "../components";
import { useEvents } from "../events";
import { LoginGate, SessionContext } from "../session";

interface Registration {
  request_id: string;
  principal_id: string;
  role: string;
  status: string;
  nvr_id: string | null;
  reason: string | null;
  decided_by: string | null;
  decided_at: string | null;
  created_at: string;
}

interface AccessRequest {
  request_id: string;
  manager_id: string;
  nvr_id: string;
  status: string;
  version: number;
  reason: string | null;
  decided_by: string | null;
  decided_at: string | null;
  created_at: string;
}

interface Grant {
  grant_id: string;
  manager_id: string;
  nvr_id: string;
  status: string;
  version: number;
  auth_version: number;
  revoke_reason: string | null;
  revoke_completed_at: string | null;
  updated_at: string;
}

interface Certificate {
  serial: string;
  principal_id: string;
  role: string;
  fingerprint: string;
  not_before: string;
  expires_at: string;
  status: string;
  revoked_at: string | null;
  revoke_reason: string | null;
}

interface Principal {
  id: string;
  role: string;
  status: string;
  renewal_requested: number;
  created_at: string;
  updated_at: string;
}

interface OutboxEvent {
  event_id: string;
  version: number;
  kind: string;
  created_at: string;
  attempts: number;
  next_attempt_ms: number | null;
  last_error: string | null;
  ack_at: string | null;
  ack_status: string | null;
  applied_at: string | null;
}

interface CameraState {
  camera_id: string;
  connection: string;
  input_type: string | null;
  fps: number | null;
  bitrate_bps: number | null;
  last_rx_ms: number | null;
  errors: number | null;
  reported_at_ms: number;
}

interface Overview {
  nvrId: string;
  caFingerprint: string;
  principals: Principal[];
  certificates: Certificate[];
  registrations: Registration[];
  assignments: { camera_id: string; nvr_id: string; assigned_by: string; assigned_at: string }[];
  accessRequests: AccessRequest[];
  grants: Grant[];
  outbox: OutboxEvent[];
  nvrVersion: number;
  cameraStates: CameraState[];
  nvrLease: { last_sync_ms: number; lease_expires_ms: number } | null;
  serverTimeMs: number;
}

interface AuditEntry {
  id: number;
  ts_utc: string;
  actor: string;
  target: string | null;
  action: string;
  result: string;
  reason_code: string | null;
  request_id: string | null;
  key_id: string | null;
}

const ROLE_LABEL: Record<string, string> = { nvr: "NVR", camera: "Camera", manager: "Manager", security: "Security" };

export function SecurityPage() {
  return (
    <LoginGate slot="security" title="NVR Security Server" accountHint="secadmin">
      {(ctx) => <SecurityConsole ctx={ctx} />}
    </LoginGate>
  );
}

function SecurityConsole({ ctx }: { ctx: SessionContext }) {
  const { data, connected, error } = useEvents<Overview>("security", ctx.expired);
  const action = useAction();
  const dialog = useDialog();

  if (!data) {
    return <div className="panel muted">{error ?? "상태 수신 대기…"}</div>;
  }
  const now = data.serverTimeMs;
  const pendingRegistrations = data.registrations.filter((r) => r.status === "PENDING_REVIEW");
  const pendingAccess = data.accessRequests.filter((r) => r.status === "PENDING");

  async function decideRegistration(row: Registration, decision: "APPROVE" | "DENY") {
    const answer = await dialog.ask({
      title: `${ROLE_LABEL[row.role] ?? row.role} 등록 ${decision === "APPROVE" ? "승인" : "거절"}`,
      body: <>
        <p>주체 <code>{row.principal_id}</code></p>
        {decision === "APPROVE" && row.role === "camera" && <p>배정 NVR: <code>{data!.nvrId}</code></p>}
      </>,
      confirm: decision === "APPROVE" ? "승인" : "거절",
      danger: decision === "DENY",
      reason: true,
    });
    if (!answer) return;
    const body: Record<string, unknown> = { decision, reason: answer.reason || undefined };
    if (decision === "APPROVE" && row.role === "camera") body.nvrId = data!.nvrId;
    await action.run(`reg-${row.request_id}`, () =>
      ctx.call("POST", `/v1/security/registrations/${row.request_id}/decision`, body),
    decision === "APPROVE" ? "등록을 승인했습니다." : "등록을 거절했습니다.");
  }

  async function decideAccess(row: AccessRequest, decision: "APPROVE" | "DENY") {
    const answer = await dialog.ask({
      title: `Manager 시청 권한 ${decision === "APPROVE" ? "승인" : "거절"}`,
      body: <>
        <p>Manager <code>{row.manager_id}</code></p>
        <p>대상 NVR <code>{row.nvr_id}</code></p>
      </>,
      confirm: decision === "APPROVE" ? "승인" : "거절",
      danger: decision === "DENY",
      reason: true,
    });
    if (!answer) return;
    await action.run(`acc-${row.request_id}`, () =>
      ctx.call("POST", `/v1/access-requests/${row.request_id}/decision`,
        { decision, reason: answer.reason || undefined, version: row.version, nvrId: row.nvr_id }),
    decision === "APPROVE" ? "시청 권한을 승인했습니다." : "시청 권한 요청을 거절했습니다.");
  }

  async function revokeGrant(grant: Grant) {
    const answer = await dialog.ask({
      title: "시청 권한 회수",
      body: <p>Manager <code>{grant.manager_id}</code>의 권한을 회수하면 NVR이 즉시 시청 키를 교체합니다.</p>,
      confirm: "회수",
      danger: true,
      reason: true,
    });
    if (!answer) return;
    await action.run(`grant-${grant.grant_id}`, () =>
      ctx.call("POST", `/v1/grants/${grant.grant_id}/revoke`,
        { reason: answer.reason || undefined, version: grant.version }), "회수를 시작했습니다 (REVOKING).");
  }

  async function revokeCertificate(cert: Certificate) {
    const answer = await dialog.ask({
      title: "인증서 폐기",
      body: <p>{ROLE_LABEL[cert.role] ?? cert.role} <code>{cert.principal_id}</code> · 일련번호 <code>{short(cert.serial, 16)}</code></p>,
      confirm: "폐기",
      danger: true,
      reason: true,
    });
    if (!answer) return;
    await action.run(`cert-${cert.serial}`, () =>
      ctx.call("POST", `/v1/security/certificates/${cert.serial}/revoke`, { reason: answer.reason || undefined }),
    "인증서를 폐기했습니다.");
  }

  async function renewCertificate(cert: Certificate) {
    await action.run(`renew-${cert.serial}`, () =>
      ctx.call("POST", `/v1/security/certificates/${cert.serial}/renew`, {}), "갱신을 요청했습니다.");
  }

  const left = (
    <>
      <Panel title={`등록 검토 (${pendingRegistrations.length})`}>
        {pendingRegistrations.length === 0 && <p className="muted">대기 중인 등록 요청이 없습니다.</p>}
        {pendingRegistrations.map((row) => (
          <div key={row.request_id} className="review">
            <div>
              <Badge value={ROLE_LABEL[row.role] ?? row.role} />
              <code>{row.principal_id}</code>
              <div className="muted">요청 {dateTime(row.created_at)}</div>
            </div>
            <div className="row">
              <button type="button" disabled={action.busy !== null}
                onClick={() => void decideRegistration(row, "APPROVE")}>승인</button>
              <button type="button" className="danger" disabled={action.busy !== null}
                onClick={() => void decideRegistration(row, "DENY")}>거절</button>
            </div>
          </div>
        ))}
      </Panel>
      <Panel title={`Manager 시청 요청 (${pendingAccess.length})`}>
        {pendingAccess.length === 0 && <p className="muted">대기 중인 시청 권한 요청이 없습니다.</p>}
        {pendingAccess.map((row) => (
          <div key={row.request_id} className="review">
            <div>
              <Badge value="Manager" />
              <code>{row.manager_id}</code>
              <div className="muted">대상 NVR <code>{short(row.nvr_id)}</code> · 요청 {dateTime(row.created_at)}</div>
            </div>
            <div className="row">
              <button type="button" disabled={action.busy !== null}
                onClick={() => void decideAccess(row, "APPROVE")}>승인</button>
              <button type="button" className="danger" disabled={action.busy !== null}
                onClick={() => void decideAccess(row, "DENY")}>거절</button>
            </div>
          </div>
        ))}
      </Panel>
      <Panel title="시청 권한">
        <table>
          <thead><tr><th>Manager</th><th>상태</th><th>권한 버전</th><th>갱신</th><th /></tr></thead>
          <tbody>
            {data.grants.map((grant) => (
              <tr key={grant.grant_id}>
                <td><code>{short(grant.manager_id)}</code></td>
                <td>
                  <Badge value={grant.status} />
                  {grant.revoke_reason && <div className="muted">{grant.revoke_reason}</div>}
                </td>
                <td>{grant.auth_version}</td>
                <td>{dateTime(grant.revoke_completed_at ?? grant.updated_at)}</td>
                <td>
                  {grant.status === "ACTIVE" && (
                    <button type="button" className="danger small" disabled={action.busy !== null}
                      onClick={() => void revokeGrant(grant)}>회수</button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {data.grants.length === 0 && <p className="muted">발급된 권한이 없습니다.</p>}
      </Panel>
    </>
  );

  const right = (
    <>
      <Panel title="등록부" actions={<Badge value={connected ? "CONNECTED" : "DISCONNECTED"} label={connected ? "실시간" : "재연결 중"} />}>
        <div className="fields">
          <Field label="NVR ID"><code>{data.nvrId}</code></Field>
          <Field label="CA 지문"><code className="wrap">{data.caFingerprint}</code></Field>
          <Field label="알림 버전">{data.nvrVersion}</Field>
          <Field label="NVR 임대">
            {data.nvrLease
              ? <>{data.nvrLease.lease_expires_ms > now ? <Badge value="VALID" /> : <Badge value="EXPIRED" />}
                {" "}마지막 동기화 {ago(data.nvrLease.last_sync_ms, now)}</>
              : <Badge value="-" label="동기화 없음" />}
          </Field>
        </div>
        <table>
          <thead><tr><th>역할</th><th>ID</th><th>상태</th><th>갱신 요청</th><th>등록</th></tr></thead>
          <tbody>
            {data.principals.map((p) => (
              <tr key={p.id}>
                <td>{ROLE_LABEL[p.role] ?? p.role}</td>
                <td><code>{short(p.id)}</code></td>
                <td><Badge value={p.status} /></td>
                <td>{p.renewal_requested ? "요청됨" : "-"}</td>
                <td>{dateTime(p.created_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>
      <Panel title="인증서">
        <table>
          <thead><tr><th>역할</th><th>주체</th><th>지문 (SHA-256)</th><th>만료</th><th>상태</th><th /></tr></thead>
          <tbody>
            {data.certificates.map((cert) => (
              <tr key={cert.serial}>
                <td>{ROLE_LABEL[cert.role] ?? cert.role}</td>
                <td><code>{short(cert.principal_id)}</code></td>
                <td><code title={cert.fingerprint}>{short(cert.fingerprint, 16)}</code></td>
                <td>{dateTime(cert.expires_at)}</td>
                <td>
                  <Badge value={cert.status} />
                  {cert.revoke_reason && <div className="muted">{cert.revoke_reason}</div>}
                </td>
                <td className="row">
                  {cert.status === "ACTIVE" && cert.role !== "security" && (
                    <>
                      <button type="button" className="ghost small" disabled={action.busy !== null}
                        onClick={() => void renewCertificate(cert)}>갱신</button>
                      <button type="button" className="danger small" disabled={action.busy !== null}
                        onClick={() => void revokeCertificate(cert)}>폐기</button>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>
    </>
  );

  const bottom = (
    <>
      {action.message}
      {error && <p className="error">상태 갱신 오류: {error}</p>}
      <div className="split">
        <Panel title="Camera 상태 (NVR 보고)">
          <table>
            <thead><tr><th>Camera</th><th>배정</th><th>연결</th><th>입력</th><th>FPS</th><th>비트레이트</th><th>마지막 수신</th><th>오류</th></tr></thead>
            <tbody>
              {data.cameraStates.map((c) => (
                <tr key={c.camera_id}>
                  <td><code>{short(c.camera_id)}</code></td>
                  <td>{data.assignments.some((a) => a.camera_id === c.camera_id) ? "NVR" : "-"}</td>
                  <td><Badge value={c.connection} /></td>
                  <td>{c.input_type ?? "-"}</td>
                  <td>{c.fps?.toFixed(1) ?? "-"}</td>
                  <td>{bps(c.bitrate_bps)}</td>
                  <td>{ago(c.last_rx_ms, now)}</td>
                  <td>{c.errors ?? 0}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {data.cameraStates.length === 0 && <p className="muted">보고된 Camera가 없습니다.</p>}
        </Panel>
        <Panel title="NVR 알림 (버전 · ACK · 재시도)">
          <table>
            <thead><tr><th>버전</th><th>종류</th><th>시도</th><th>ACK</th><th>적용</th><th>오류</th></tr></thead>
            <tbody>
              {data.outbox.slice(0, 15).map((e) => (
                <tr key={e.event_id}>
                  <td>{e.version}</td>
                  <td>{e.kind}</td>
                  <td>{e.attempts}</td>
                  <td>{e.ack_status ? <Badge value={e.ack_status} /> : <Badge value="-" label="대기" />}</td>
                  <td>{dateTime(e.applied_at)}</td>
                  <td className="muted">{e.last_error ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      </div>
      <Panel title="승인 이력">
        <table>
          <thead><tr><th>종류</th><th>대상</th><th>상태</th><th>결정자</th><th>결정 시각</th><th>사유</th></tr></thead>
          <tbody>
            {[...data.registrations.filter((r) => r.status !== "PENDING_REVIEW").map((r) => ({
              key: r.request_id, kind: `${ROLE_LABEL[r.role] ?? r.role} 등록`, target: r.principal_id,
              status: r.status, by: r.decided_by, at: r.decided_at, reason: r.reason,
            })), ...data.accessRequests.filter((r) => r.status !== "PENDING").map((r) => ({
              key: r.request_id, kind: "시청 권한", target: r.manager_id,
              status: r.status, by: r.decided_by, at: r.decided_at, reason: r.reason,
            }))].sort((a, b) => (b.at ?? "").localeCompare(a.at ?? "")).slice(0, 30).map((row) => (
              <tr key={row.key}>
                <td>{row.kind}</td>
                <td><code>{short(row.target)}</code></td>
                <td><Badge value={row.status} /></td>
                <td>{row.by ?? "-"}</td>
                <td>{dateTime(row.at)}</td>
                <td className="muted">{row.reason ?? ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>
      <AuditSearch />
    </>
  );

  return (
    <>
      {dialog.element}
      <Workspace left={left} right={right} bottom={bottom} />
    </>
  );
}

function AuditSearch() {
  const [q, setQ] = useState("");
  const [actionName, setActionName] = useState("");
  const [rows, setRows] = useState<AuditEntry[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function search(event?: FormEvent) {
    event?.preventDefault();
    const query = new URLSearchParams({ limit: "100" });
    if (q.trim()) query.set("q", q.trim());
    if (actionName.trim()) query.set("action", actionName.trim());
    try {
      setRows(await getJson<AuditEntry[]>(`/v1/security/audit?${query}`));
      setError(null);
    } catch (err) {
      setError(describeError(err));
    }
  }

  return (
    <Panel title="감사 기록 검색">
      <form className="row" onSubmit={search}>
        <input placeholder="행위자·대상·요청 ID·키 ID" value={q} onChange={(e) => setQ(e.target.value)} />
        <input placeholder="동작 (예: GRANT_REVOKE)" value={actionName} onChange={(e) => setActionName(e.target.value)} />
        <button type="submit">검색</button>
      </form>
      {error && <p className="error">{error}</p>}
      {rows && (
        <table>
          <thead><tr><th>시각</th><th>행위자</th><th>동작</th><th>결과</th><th>대상</th><th>사유</th><th>키 ID</th></tr></thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.id}>
                <td>{dateTime(row.ts_utc)}</td>
                <td>{row.actor}</td>
                <td>{row.action}</td>
                <td><Badge value={row.result} /></td>
                <td><code>{short(row.target)}</code></td>
                <td className="muted">{row.reason_code ?? ""}</td>
                <td><code>{row.key_id ? short(row.key_id, 16) : ""}</code></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {rows?.length === 0 && <p className="muted">결과가 없습니다.</p>}
    </Panel>
  );
}
