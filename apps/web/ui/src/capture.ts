/**
 * FR-02 YouTube tab capture: getDisplayMedia (tab only) → Capture Handle check → MediaRecorder
 * (video/webm;codecs=vp8, 100 ms) → WSS `/v1/ui/cameras/{id}/capture` → Camera agent FFmpeg stdin.
 * The handle only identifies the player tab; it says nothing about the authenticity of the content.
 */

export const WEBM_MIME = "video/webm;codecs=vp8";
const TIMESLICE_MS = 100;
const MAX_BUFFERED_BYTES = 16 * 1024 * 1024;

export type CaptureErrorCode = "INVALID_URL" | "SHARE_DENIED" | "WRONG_TAB" | "CAPTURE_UNSUPPORTED" | "SHARE_ENDED";

export class CaptureError extends Error {
  constructor(readonly code: CaptureErrorCode, message: string) {
    super(message);
  }
}

interface CaptureHandle {
  handle: string;
  origin: string;
}

type HandleTrack = MediaStreamTrack & { getCaptureHandle?: () => CaptureHandle | null };

/** Returns why tab capture cannot work in this browser, or null when it is supported. */
export function captureUnsupportedReason(): string | null {
  if (!window.isSecureContext) return "HTTPS 연결이 필요합니다";
  if (!navigator.mediaDevices?.getDisplayMedia) return "getDisplayMedia를 지원하지 않는 브라우저입니다";
  if (typeof window.MediaRecorder === "undefined" || !MediaRecorder.isTypeSupported(WEBM_MIME)) {
    return `MediaRecorder가 ${WEBM_MIME}를 지원하지 않습니다`;
  }
  if (typeof (MediaStreamTrack.prototype as HandleTrack).getCaptureHandle !== "function") {
    return "Capture Handle API를 지원하지 않습니다 (Chromium 102+ 필요)";
  }
  return null;
}

function stopStream(stream: MediaStream) {
  stream.getTracks().forEach((track) => track.stop());
}

/** Throws unless the track captures a browser tab that exposes `expectedHandle` to this origin. */
export function verifyCaptureTarget(track: MediaStreamTrack, expectedHandle: string): void {
  const settings = track.getSettings() as MediaTrackSettings & { displaySurface?: string };
  if (settings.displaySurface !== "browser") {
    throw new CaptureError("WRONG_TAB", "화면 전체나 창이 아닌 재생 탭을 선택하세요");
  }
  const getHandle = (track as HandleTrack).getCaptureHandle;
  if (typeof getHandle !== "function") {
    throw new CaptureError("CAPTURE_UNSUPPORTED", "Capture Handle API를 지원하지 않습니다");
  }
  const handle = getHandle.call(track);
  if (!handle) {
    throw new CaptureError("WRONG_TAB",
      "이 카메라의 재생 탭이 아닙니다 (시크릿 창에서는 탭 식별자가 전달되지 않으므로 일반 창에서 여세요)");
  }
  if (handle.origin !== window.location.origin || handle.handle !== expectedHandle) {
    throw new CaptureError("WRONG_TAB", "이 카메라의 재생 탭이 아닙니다");
  }
}

/** Must be called synchronously from the click handler so the browser sees the user gesture. */
export async function requestTabShare(expectedHandle: string): Promise<MediaStream> {
  const unsupported = captureUnsupportedReason();
  if (unsupported) throw new CaptureError("CAPTURE_UNSUPPORTED", unsupported);
  let stream: MediaStream;
  try {
    stream = await navigator.mediaDevices.getDisplayMedia({
      video: { displaySurface: "browser", frameRate: 30 },
      audio: false,
      preferCurrentTab: false,
      selfBrowserSurface: "exclude",
      surfaceSwitching: "exclude",
    } as DisplayMediaStreamOptions);
  } catch (error) {
    const name = (error as DOMException).name;
    if (name === "NotSupportedError" || name === "TypeError") {
      throw new CaptureError("CAPTURE_UNSUPPORTED", "화면 공유를 지원하지 않습니다");
    }
    throw new CaptureError("SHARE_DENIED",
      "공유가 취소되었거나 거부되었습니다. macOS 시스템 설정 > 개인정보 보호 및 보안 > 화면 기록에서 브라우저를 허용했는지 확인하세요");
  }
  const track = stream.getVideoTracks()[0];
  if (!track) {
    stopStream(stream);
    throw new CaptureError("SHARE_DENIED", "영상 트랙이 없습니다");
  }
  try {
    verifyCaptureTarget(track, expectedHandle);
  } catch (error) {
    stopStream(stream);
    throw error;
  }
  return stream;
}

export interface SenderStats {
  sentBytes: number;
  chunks: number;
  /** Real gap between consecutive MediaRecorder chunks (timeslice is a request, not a guarantee). */
  lastGapMs: number | null;
  maxGapMs: number;
}

export type PlayerCommand = "pause" | "play";

/**
 * Streams one approved capture to the Camera agent; any end condition stops tracks, recorder and socket.
 * Player pause/end stops the recorder and tells the agent (text message), so no frame is sent while the
 * player is not playing; resume starts a new recorder, i.e. a new complete WebM stream.
 */
export class CaptureSender {
  private socket: WebSocket | null = null;
  private recorder: MediaRecorder | null = null;
  private lastChunkAt: number | null = null;
  private ended = false;
  private paused = false;
  private stats: SenderStats = { sentBytes: 0, chunks: 0, lastGapMs: null, maxGapMs: 0 };

  constructor(
    private readonly stream: MediaStream,
    private readonly cameraId: string,
    private readonly captureId: string,
    private readonly expectedHandle: string,
    private readonly onStats: (stats: SenderStats) => void,
    private readonly onEnded: (error: CaptureError) => void,
    /** Pause/play requested by the agent (e.g. from the NVR dashboard) for the player tab. */
    private readonly onControl: (command: PlayerCommand) => void = () => undefined,
  ) {}

  start(): void {
    const track = this.stream.getVideoTracks()[0];
    track.addEventListener("ended", () => this.finish(new CaptureError("SHARE_ENDED", "공유가 종료되었습니다")));
    track.addEventListener("capturehandlechange", () => {
      try {
        verifyCaptureTarget(track, this.expectedHandle);
      } catch {
        this.finish(new CaptureError("WRONG_TAB", "공유 대상 탭의 식별자가 바뀌었거나 사라졌습니다"));
      }
    });

    const scheme = window.location.protocol === "https:" ? "wss" : "ws";
    const socket = new WebSocket(`${scheme}://${window.location.host}/v1/ui/cameras/${this.cameraId}/capture`);
    socket.binaryType = "arraybuffer";
    socket.onopen = () => {
      socket.send(JSON.stringify({ captureId: this.captureId }));
      if (!this.paused) this.startRecorder();
    };
    socket.onmessage = (event) => {
      if (typeof event.data !== "string") return;
      try {
        const message = JSON.parse(event.data) as { type?: string; action?: string };
        if (message.type === "control" && (message.action === "pause" || message.action === "play")) {
          this.onControl(message.action);
        }
      } catch {
        // not a control message
      }
    };
    socket.onclose = (event) => {
      const reason = event.code === 4403 ? "캡처 세션이 거부되었습니다" : "전송 연결이 끊겼습니다";
      this.finish(new CaptureError("SHARE_ENDED", reason));
    };
    this.socket = socket;
  }

  stop(): void {
    this.finish(new CaptureError("SHARE_ENDED", "운영자가 송신을 중지했습니다"));
  }

  get isPaused(): boolean {
    return this.paused;
  }

  /** Player paused: stop producing chunks now and let the agent close the current stream. */
  pause(): void {
    this.hold("pause");
  }

  /** Player reached the end of the video. */
  end(): void {
    this.hold("ended");
  }

  /** Player playing again: announce first, then a fresh recorder (new WebM header). */
  resume(): void {
    if (this.ended || !this.paused || !this.sendText({ type: "resume" })) return;
    this.paused = false;
    this.startRecorder();
  }

  private hold(kind: "pause" | "ended"): void {
    if (this.ended) return;
    if (!this.paused) {
      this.paused = true;
      this.stopRecorder();
    }
    this.sendText({ type: kind });
  }

  private sendText(message: { type: string }): boolean {
    const socket = this.socket;
    if (!socket || socket.readyState !== WebSocket.OPEN) return false;
    socket.send(JSON.stringify(message));
    return true;
  }

  private stopRecorder(): void {
    const recorder = this.recorder;
    this.recorder = null;
    this.lastChunkAt = null;
    if (recorder && recorder.state !== "inactive") {
      recorder.ondataavailable = null;
      recorder.stop();
    }
  }

  private startRecorder(): void {
    const recorder = new MediaRecorder(this.stream, { mimeType: WEBM_MIME, videoBitsPerSecond: 6_000_000 });
    recorder.ondataavailable = (event) => {
      const socket = this.socket;
      if (this.ended || this.paused || !socket || socket.readyState !== WebSocket.OPEN || event.data.size === 0) return;
      if (socket.bufferedAmount > MAX_BUFFERED_BYTES) {
        this.finish(new CaptureError("SHARE_ENDED", "전송이 입력 속도를 따라가지 못해 중단했습니다"));
        return;
      }
      // Blobs are queued in order by the WebSocket; the agent treats them as one continuous WebM input.
      socket.send(event.data);
      const now = performance.now();
      if (this.lastChunkAt !== null) {
        const gap = now - this.lastChunkAt;
        this.stats.lastGapMs = gap;
        this.stats.maxGapMs = Math.max(this.stats.maxGapMs, gap);
      }
      this.lastChunkAt = now;
      this.stats.sentBytes += event.data.size;
      this.stats.chunks += 1;
      this.onStats({ ...this.stats });
    };
    recorder.onerror = () => this.finish(new CaptureError("SHARE_ENDED", "MediaRecorder 오류"));
    recorder.start(TIMESLICE_MS);
    this.recorder = recorder;
  }

  private finish(error: CaptureError): void {
    if (this.ended) return;
    this.ended = true;
    this.stopRecorder();
    stopStream(this.stream);
    if (this.socket && this.socket.readyState <= WebSocket.OPEN) this.socket.close(1000);
    this.onEnded(error);
  }
}
