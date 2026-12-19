import { FormEvent, ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { ApiError, describeError, getJson, send } from "./api";
import { useInstance } from "./instance";

export type Slot = "lab" | "security" | "nvr" | "camera" | "viewer";

export interface SessionInfo {
  authenticated: boolean;
  username?: string;
  roles?: string[];
  csrfToken?: string;
  managerId?: string | null;
  dashboard?: string | null;
  scope?: string | null;
}

export interface SessionContext {
  slot: Slot;
  session: SessionInfo;
  /** Runs a state-changing request with this slot's CSRF token; a 401 drops back to the login form. */
  call: <T>(method: "POST" | "PUT", path: string, body?: unknown) => Promise<T>;
  expired: () => void;
}

const TICKET_PREFIX = "#login-ticket=";
/** Set when the user signed out by hand: autofill then fills the form but never submits it. */
const MANUAL_LOGOUT_KEY = "securenvr-manual-logout";

/** Takes a launcher ticket out of the URL fragment (and out of the history) before anything else sees it. */
function takeTicket(): string | null {
  const hash = window.location.hash;
  if (!hash.startsWith(TICKET_PREFIX)) return null;
  window.history.replaceState(null, "", window.location.pathname + window.location.search);
  const ticket = hash.slice(TICKET_PREFIX.length);
  return /^[A-Za-z0-9_-]{20,100}$/.test(ticket) ? ticket : null;
}

export function useSession(slot: Slot) {
  const instance = useInstance();
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [ticketError, setTicketError] = useState<string | null>(null);

  const redeem = useCallback(async (ticket: string) => {
    try {
      setSession(await send<SessionInfo>("POST", "/v1/auth/ticket", { slot, ticket }, undefined));
      setTicketError(null);
      window.sessionStorage.removeItem(MANUAL_LOGOUT_KEY);
      return true;
    } catch (error) {
      setTicketError(`자동 로그인 실패 (${describeError(error)}) — 직접 로그인하세요`);
      return false;
    }
  }, [slot]);

  // A ticket redemption in flight decides the session; a parallel session check must not overwrite it.
  const redemption = useRef<Promise<boolean> | null>(null);

  const refresh = useCallback(async () => {
    const ticket = instance.demo.autoLogin ? takeTicket() : null;
    if (ticket) redemption.current = redeem(ticket);
    if (redemption.current && await redemption.current) return;
    try {
      setSession(await getJson<SessionInfo>(`/v1/auth/session?slot=${slot}`));
      setLoadError(null);
    } catch (error) {
      setLoadError(describeError(error));
    }
  }, [slot, instance.demo.autoLogin, redeem]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // The launcher re-signs an open window by navigating it to a new ticket fragment.
  useEffect(() => {
    if (!instance.demo.autoLogin) return undefined;
    const onHash = () => {
      const ticket = takeTicket();
      if (ticket) redemption.current = redeem(ticket);
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, [instance.demo.autoLogin, redeem]);

  const login = useCallback(async (username: string, password: string) => {
    setSession(await send<SessionInfo>("POST", "/v1/auth/login", { slot, username, password }, undefined));
    window.sessionStorage.removeItem(MANUAL_LOGOUT_KEY);
  }, [slot]);

  const logout = useCallback(async () => {
    window.sessionStorage.setItem(MANUAL_LOGOUT_KEY, "1");
    try {
      await send("POST", "/v1/auth/logout", { slot }, session?.csrfToken);
    } finally {
      setSession({ authenticated: false });
    }
  }, [slot, session?.csrfToken]);

  const expired = useCallback(() => setSession({ authenticated: false }), []);

  const call = useCallback(async <T,>(method: "POST" | "PUT", path: string, body: unknown = {}) => {
    try {
      return await send<T>(method, path, body, session?.csrfToken);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        expired();
      }
      throw error;
    }
  }, [session?.csrfToken, expired]);

  return { session, loadError, ticketError, login, logout, call, expired };
}

interface LoginGateProps {
  slot: Slot;
  title: string;
  accountHint: string;
  children: (ctx: SessionContext) => ReactNode;
}

/** Shows a login form for the slot until a session exists, then renders the dashboard with a session bar. */
export function LoginGate({ slot, title, accountHint, children }: LoginGateProps) {
  const { session, loadError, ticketError, login, logout, call, expired } = useSession(slot);

  if (session === null) {
    return <div className="panel muted">{loadError ? `세션 확인 실패: ${loadError}` : "세션 확인 중…"}</div>;
  }
  if (!session.authenticated) {
    return <LoginForm title={title} accountHint={accountHint} notice={ticketError} onLogin={login} />;
  }
  return (
    <>
      <div className="session-bar" data-session-user={session.username}>
        <span>{title}</span>
        <span className="spacer" />
        <span className="muted">로그인: <strong>{session.username}</strong> ({(session.roles ?? []).join(", ")})</span>
        <button type="button" className="ghost" onClick={() => void logout()}>로그아웃</button>
      </div>
      {children({ slot, session, call, expired })}
    </>
  );
}

function LoginForm({ title, accountHint, notice, onLogin }: {
  title: string;
  accountHint: string;
  notice: string | null;
  onLogin: (username: string, password: string) => Promise<void>;
}) {
  const instance = useInstance();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const autofilled = useRef(false);

  const submitWith = useCallback(async (user: string, secret: string) => {
    setBusy(true);
    setError(null);
    try {
      await onLogin(user, secret);
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
      setPassword("");
    }
  }, [onLogin]);

  // DEMO_AUTOFILL: this dashboard's own demo account; submitted through the normal password login.
  useEffect(() => {
    if (!instance.demo.autofill || instance.kind === "console" || autofilled.current) return;
    autofilled.current = true;
    fetch("/v1/demo/autofill", { headers: { "X-NVR-Autofill": "1" }, credentials: "same-origin", cache: "no-store" })
      .then(async (response) => {
        if (!response.ok) return;
        const filled = await response.json() as { username: string; password: string };
        setUsername(filled.username);
        setPassword(filled.password);
        if (!window.sessionStorage.getItem(MANUAL_LOGOUT_KEY)) {
          await submitWith(filled.username, filled.password);
        }
      })
      .catch(() => undefined);
  }, [instance.demo.autofill, instance.kind, submitWith]);

  function submit(event: FormEvent) {
    event.preventDefault();
    void submitWith(username, password);
  }

  const hint = instance.demo.mode && instance.kind !== "console" ? demoAccount(instance.kind, instance.index) : null;
  return (
    <form className="panel login" onSubmit={submit}>
      <h3>{title} 로그인</h3>
      {notice && <p className="notice">{notice}</p>}
      <p className="muted">
        {hint
          ? <>데모 계정 <code>{hint}</code> (비밀번호는 <code>var/secrets/demo-credentials.json</code>)</>
          : <>계정 예: <code>{accountHint}</code> (비밀번호는 <code>var/secrets/credentials.txt</code>)</>}
      </p>
      <label>
        사용자
        <input name="username" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)}
          required />
      </label>
      <label>
        비밀번호
        <input name="password" type="password" autoComplete="current-password" value={password}
          onChange={(e) => setPassword(e.target.value)} required />
      </label>
      <button type="submit" disabled={busy}>{busy ? "확인 중…" : "로그인"}</button>
      {error && <p className="error">{error}</p>}
    </form>
  );
}

function demoAccount(kind: string, index: number): string {
  if (kind === "security") return "security_admin";
  if (kind === "nvr") return "nvr_admin";
  return `${kind}_${String(index).padStart(2, "0")}`;
}
