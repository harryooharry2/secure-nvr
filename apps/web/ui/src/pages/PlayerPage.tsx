import { useEffect, useRef, useState } from "react";
import { describeError, getJson } from "../api";
import { PlayerMessage, playerChannelName } from "../player";

/**
 * Dedicated YouTube tab (FR-02): only the official IFrame Player, no dashboard or account data,
 * so the captured surface contains nothing but the selected video. The Capture Handle exposes a
 * per-camera, per-session identifier to this origin only.
 */

interface PlayerInfo {
  cameraId: string;
  videoId: string;
}

interface YouTubePlayerEvent {
  data: number;
}

interface YouTubeNamespace {
  Player: new (element: HTMLElement, options: {
    videoId: string;
    width: string;
    height: string;
    playerVars: Record<string, number | string>;
    events: { onReady?: () => void; onError?: (event: YouTubePlayerEvent) => void;
      onStateChange?: (event: YouTubePlayerEvent) => void };
  }) => YouTubePlayer;
}

interface YouTubePlayer {
  destroy(): void;
  pauseVideo(): void;
  playVideo(): void;
  getPlayerState(): number;
}

declare global {
  interface Window {
    YT?: YouTubeNamespace;
    onYouTubeIframeAPIReady?: () => void;
  }
  interface MediaDevices {
    setCaptureHandleConfig?: (config: { handle: string; exposeOrigin: boolean; permittedOrigins: string[] }) => void;
  }
}

const YT_ERRORS: Record<number, string> = {
  2: "잘못된 영상 ID",
  5: "HTML5 플레이어 오류",
  100: "영상을 찾을 수 없거나 비공개입니다",
  101: "소유자가 임베드 재생을 허용하지 않습니다",
  150: "소유자가 임베드 재생을 허용하지 않습니다",
};
const YT_STATES: Record<number, string> = { [-1]: "시작 전", 0: "종료", 1: "재생 중", 2: "일시 정지", 3: "버퍼링", 5: "준비됨" };

function loadYouTubeApi(): Promise<YouTubeNamespace> {
  return new Promise((resolve, reject) => {
    if (window.YT?.Player) {
      resolve(window.YT);
      return;
    }
    window.onYouTubeIframeAPIReady = () => (window.YT ? resolve(window.YT) : reject(new Error("YouTube API 없음")));
    const script = document.createElement("script");
    script.src = "https://www.youtube.com/iframe_api";
    script.onerror = () => reject(new Error("YouTube IFrame API를 불러오지 못했습니다 (네트워크 확인)"));
    document.head.appendChild(script);
  });
}

export function PlayerPage({ cameraId }: { cameraId: string }) {
  const handle = new URLSearchParams(window.location.search).get("h") ?? "";
  const hostRef = useRef<HTMLDivElement>(null);
  const [state, setState] = useState("준비 중");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let player: YouTubePlayer | null = null;
    let ready = false;
    let cancelled = false;
    document.title = "YouTube 재생 탭";
    // Same-origin channel to this camera's dashboard: player state out, pause/play requests in.
    const channel = new BroadcastChannel(playerChannelName(cameraId));
    const post = (message: PlayerMessage) => channel.postMessage(message);
    channel.onmessage = (event: MessageEvent<PlayerMessage>) => {
      const message = event.data;
      if (!ready || !player) return;
      if (message.type === "query") post({ type: "state", state: player.getPlayerState() });
      else if (message.type === "command" && message.command === "pause") player.pauseVideo();
      else if (message.type === "command" && message.command === "play") player.playVideo();
    };

    async function setup() {
      if (!handle) throw new Error("재생 핸들이 없습니다. Camera 화면에서 ‘재생 탭 열기’를 사용하세요");
      const info = await getJson<PlayerInfo>(`/v1/player/${encodeURIComponent(handle)}`);
      if (info.cameraId !== cameraId) throw new Error("이 카메라의 재생 핸들이 아닙니다");
      if (!navigator.mediaDevices?.setCaptureHandleConfig) {
        throw new Error("CAPTURE_UNSUPPORTED: Capture Handle API를 지원하지 않는 브라우저입니다");
      }
      navigator.mediaDevices.setCaptureHandleConfig({
        handle, exposeOrigin: true, permittedOrigins: [window.location.origin],
      });
      const YT = await loadYouTubeApi();
      if (cancelled || !hostRef.current) return;
      // The API replaces its target element with an iframe, so give it a node React does not own.
      const target = document.createElement("div");
      hostRef.current.replaceChildren(target);
      player = new YT.Player(target, {
        videoId: info.videoId,
        width: "100%",
        height: "100%",
        playerVars: { playsinline: 1, rel: 0, autoplay: 0 },
        events: {
          onReady: () => {
            ready = true;
            setState("준비됨 — 재생을 시작하세요");
          },
          onError: (event) => {
            setError(`재생 불가: ${YT_ERRORS[event.data] ?? `오류 ${event.data}`}`);
            post({ type: "error" });
          },
          onStateChange: (event) => {
            setState(YT_STATES[event.data] ?? String(event.data));
            post({ type: "state", state: event.data });
          },
        },
      });
    }

    setup().catch((err) => setError(describeError(err)));
    const host = hostRef.current;
    return () => {
      cancelled = true;
      channel.close();
      player?.destroy();
      host?.replaceChildren();
    };
  }, [cameraId, handle]);

  return (
    <div className="player-page">
      <div className="player-frame" ref={hostRef} />
      <p className={error ? "error" : "muted"}>{error ?? state}</p>
    </div>
  );
}
