import { useEffect, useState } from "react";
import { describeError, getJson } from "./api";
import { Badge } from "./components";
import { InstanceInfo, InstanceProvider, useStatusState } from "./instance";
import { Link, useLocation } from "./router";
import { CameraPage } from "./pages/CameraPage";
import { Home } from "./pages/Home";
import { ManagerPage, ManagerViewerPage } from "./pages/ManagerPage";
import { NvrPage } from "./pages/NvrPage";
import { PlayerPage } from "./pages/PlayerPage";
import { SecurityPage } from "./pages/SecurityPage";

const NAV = [
  { path: "/security", label: "Security Server" },
  { path: "/nvr", label: "NVR Server" },
  { path: "/camera", label: "Camera" },
  { path: "/manager", label: "NVR Manager" },
];

export function App() {
  const [instance, setInstance] = useState<InstanceInfo | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getJson<InstanceInfo>("/v1/instance").then(setInstance).catch((err) => setError(describeError(err)));
  }, []);

  if (!instance) {
    return <main><p className={error ? "error" : "muted"}>{error ? `대시보드 확인 실패: ${error}` : "대시보드 확인 중…"}</p></main>;
  }
  return <Shell instance={instance} />;
}

function Shell({ instance }: { instance: InstanceInfo }) {
  const { path } = useLocation();
  const [status, setStatus] = useStatusState();
  const combined = instance.kind === "console";

  useEffect(() => {
    document.title = combined ? "Secure NVR" : `${instance.name} — Secure NVR`;
  }, [combined, instance.name]);

  const player = /^\/player\/([0-9a-fA-F-]{36})$/.exec(path);
  if (player && (combined || instance.kind === "camera")) {
    return (
      <InstanceProvider instance={instance} setStatus={setStatus}>
        <PlayerPage cameraId={player[1].toLowerCase()} />
      </InstanceProvider>
    );
  }

  return (
    <InstanceProvider instance={instance} setStatus={setStatus}>
      <div className="app" data-dashboard={instance.key}>
        <header className="topbar">
          {combined ? <Link to="/" className="brand">Secure NVR</Link> : <span className="brand">Secure NVR</span>}
          {combined ? (
            <nav>
              {NAV.map((item) => (
                <Link key={item.path} to={item.path} className={path === item.path ? "active" : ""}>{item.label}</Link>
              ))}
            </nav>
          ) : (
            <div className="identity" aria-label="대시보드">
              <strong className="identity-name">{instance.name}</strong>
              {instance.instanceId && <code title={instance.instanceId}>{instance.instanceId.slice(0, 8)}</code>}
            </div>
          )}
          {instance.demo.mode && <Badge value="DEMO" label="DEMO MODE" />}
          <div className="header-status">
            {status.map((item) => (
              <span key={item.label} className="header-item">
                <span className="muted">{item.label}</span> <Badge value={item.value} label={item.text} />
              </span>
            ))}
          </div>
          <span className="spacer" />
          <span className="muted origin">{window.location.host}</span>
        </header>
        <main>{combined ? consolePage(path) : instancePage(instance)}</main>
      </div>
    </InstanceProvider>
  );
}

function consolePage(path: string) {
  switch (path) {
    case "/security":
      return <SecurityPage />;
    case "/nvr":
      return <NvrPage />;
    case "/camera":
      return <CameraPage />;
    case "/manager":
      return <ManagerPage />;
    default:
      return <Home />;
  }
}

function instancePage(instance: InstanceInfo) {
  switch (instance.kind) {
    case "security":
      return <SecurityPage />;
    case "nvr":
      return <NvrPage />;
    case "camera":
      return <CameraPage />;
    default:
      return <ManagerViewerPage />;
  }
}
