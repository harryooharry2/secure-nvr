import { useEffect, useState } from "react";
import { getJson } from "../api";
import { Link } from "../router";

interface UiConfig {
  nvrId: string;
  deltaMs: number;
  d: number;
  L: number;
  origins: string[];
}

const DASHBOARDS = [
  { path: "/security", title: "NVR Security Server", role: "security_approver", account: "secadmin",
    text: "NVR·Camera 등록 승인, Manager 시청 권한 승인·회수, 인증서 갱신·폐기, 감사 기록" },
  { path: "/nvr", title: "NVR Server", role: "nvr_operator", account: "nvrop",
    text: "서버 등록, AES-GCM 검증 영상 1/4/9 분할, 채널 재연결, 키 교체, TESLA 체인 상태" },
  { path: "/camera", title: "Camera", role: "camera_operator", account: "camop",
    text: "카메라 등록, MP4/YouTube 입력 선택, 원본 미리보기, 송신 시작·중지, FPS·비트레이트·ACK" },
  { path: "/manager", title: "NVR Manager", role: "lab_operator / viewer", account: "lab · viewer-…",
    text: "실험 환경(Camera·Manager 수) 조정, TESLA 인증 영상 시청, 공개 대기·HMAC·AEAD 결과" },
];

export function Home() {
  const [config, setConfig] = useState<UiConfig | null>(null);
  useEffect(() => {
    getJson<UiConfig>("/v1/ui/config").then(setConfig).catch(() => setConfig(null));
  }, []);

  const otherOrigin = config?.origins.find((origin) => origin !== window.location.origin);
  return (
    <div className="home">
      <h2>Secure NVR 실험 환경</h2>
      <div className="cards">
        {DASHBOARDS.map((d) => (
          <Link key={d.path} to={d.path} className="card">
            <h3>{d.title}</h3>
            <p>{d.text}</p>
            <p className="muted">역할 <code>{d.role}</code> · 계정 예 <code>{d.account}</code></p>
          </Link>
        ))}
      </div>
      {config && (
        <div className="panel">
          <h3>보호 매개변수</h3>
          <p>
            NVR <code>{config.nvrId}</code> · TESLA 구간 Δ = <strong>{config.deltaMs} ms</strong> · 공개 지연
            d = <strong>{config.d}</strong> 구간 · 체인 길이 L = <strong>{config.L}</strong>
          </p>
          <p className="muted">
            Manager를 동시에 여러 개 시청하려면 Manager마다 다른 출처나 브라우저 프로필을 사용하세요
            (세션 쿠키는 출처별로 분리됩니다){otherOrigin && <> — 예: <code>{otherOrigin}/manager</code></>}.
          </p>
        </div>
      )}
    </div>
  );
}
