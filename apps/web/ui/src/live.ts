/**
 * Plays the gateway live stream (`/v1/ui/live/{cameraId}?view=nvr|manager`) through Media Source Extensions.
 * Only segments the NVR (AES-GCM) or the Manager (TESLA + AES-GCM) already verified reach this socket.
 * Frame format: uint32be(headerLength) ‖ JSON header ‖ fMP4 segment.
 */

export interface LiveHeader {
  kind: "init" | "media";
  streamId: string;
  seq: number;
  captureMs: number;
  ptsUs: number;
  durationUs: number;
  verifiedMs: number;
  codec?: string;
  frames?: number;
  authMs?: number;
  sendAuthMs?: number;
}

export type FeedState = "connecting" | "waiting" | "playing" | "unauthorized" | "unsupported" | "error";

export interface FeedStats {
  state: FeedState;
  streamId: string | null;
  /** Frames presented on screen (requestVideoFrameCallback). */
  frames: number;
  /** Frames contained in the verified media fragments received. */
  framesReceived: number;
  lastFrameAt: number | null;
  latencyMs: number | null;
  authMs: number | null;
  error: string | null;
}

interface TimelineEntry {
  /** Presentation time on the video element (stream pts + that stream's timestampOffset). */
  ptsUs: number;
  durationUs: number;
  captureMs: number;
}

interface QueuedSegment {
  kind: "init" | "media";
  streamId: string;
  data: Uint8Array;
  ptsUs: number;
  durationUs: number;
  captureMs: number;
}

const RECONNECT_MS = 2000;
const RESTART_MS = 200;
const REPORT_MS = 1000;
const MAX_SAMPLES_PER_REPORT = 64;
const MAX_QUEUE = 120;
const MAX_TIMELINE = 600;
const LIVE_EDGE_LAG_S = 1.0;
const LIVE_EDGE_TARGET_S = 0.3;
/** Buffered-ahead lag (measured right after an append) above which playback speeds up slightly, until it is back below the lower bound. */
const CATCH_UP_ABOVE_S = 0.7;
const CATCH_UP_BELOW_S = 0.45;
const CATCH_UP_RATE = 1.15;
const KEEP_BEHIND_S = 10;
const STALE_MS = 3000;
/** Less than one frame at 15 fps: within this of a range end, the range's last frame is already on screen. */
const GAP_EPSILON_S = 0.05;

const decoder = new TextDecoder();

export function decodeFrame(buffer: ArrayBuffer): { header: LiveHeader; payload: Uint8Array } {
  const view = new DataView(buffer);
  const headerLength = view.getUint32(0);
  const header = JSON.parse(decoder.decode(new Uint8Array(buffer, 4, headerLength))) as LiveHeader;
  return { header, payload: new Uint8Array(buffer, 4 + headerLength) };
}

export class LiveFeed {
  private socket: WebSocket | null = null;
  private mediaSource: MediaSource | null = null;
  private sourceBuffer: SourceBuffer | null = null;
  private objectUrl: string | null = null;
  private queue: QueuedSegment[] = [];
  private timeline: TimelineEntry[] = [];
  private appendStreamId: string | null = null;
  private offsetUs = 0;
  private baseCaptureMs: number | null = null;
  private appendedEndUs = 0;
  private readonly onWaiting = () => this.skipGap();
  private samples: number[] = [];
  private streamId: string | null = null;
  private codec: string | null = null;
  private stopped = false;
  private restarting = false;
  /** Viewer-side pause: verified fragments keep arriving but are not shown; the last frame stays on screen. */
  private held = false;
  private reconnectTimer: number | null = null;
  private reportTimer: number | null = null;
  private frameCallback: number | null = null;
  private presentedBase = 0;
  private stats: FeedStats = {
    state: "connecting", streamId: null, frames: 0, framesReceived: 0, lastFrameAt: null, latencyMs: null,
    authMs: null, error: null,
  };

  constructor(
    private readonly video: HTMLVideoElement,
    private readonly url: string,
    private readonly onStats: (stats: FeedStats) => void,
  ) {}

  start(): void {
    this.stopped = false;
    this.connect();
    this.reportTimer = window.setInterval(() => this.report(), REPORT_MS);
    this.video.addEventListener("waiting", this.onWaiting);
    this.watchFrames();
  }

  stop(): void {
    this.stopped = true;
    if (this.reconnectTimer !== null) window.clearTimeout(this.reconnectTimer);
    if (this.reportTimer !== null) window.clearInterval(this.reportTimer);
    this.video.removeEventListener("waiting", this.onWaiting);
    if (this.frameCallback !== null && "cancelVideoFrameCallback" in this.video) {
      this.video.cancelVideoFrameCallback(this.frameCallback);
    }
    this.socket?.close();
    this.socket = null;
    this.teardownMedia();
    this.video.removeAttribute("src");
    this.video.load();
  }

  get isHeld(): boolean {
    return this.held;
  }

  /** Pauses or resumes this view only; resuming jumps to the live edge (no burst of stale frames). */
  hold(on: boolean): void {
    if (this.held === on) return;
    this.held = on;
    if (on) {
      this.video.pause();
    } else {
      this.followLiveEdge();
    }
  }

  private connect(): void {
    this.update({ state: "connecting" });
    const socket = new WebSocket(this.url);
    socket.binaryType = "arraybuffer";
    socket.onmessage = (event) => {
      if (event.data instanceof ArrayBuffer) {
        this.onFrame(event.data);
      }
    };
    socket.onclose = (event) => {
      if (this.socket !== socket || this.stopped) return;
      this.socket = null;
      this.teardownMedia();
      const delay = this.restarting ? RESTART_MS : RECONNECT_MS;
      this.restarting = false;
      if (event.code === 4403) {
        this.update({ state: "unauthorized", error: "권한 없음 또는 채널 없음" });
      } else if (this.stats.state !== "waiting") {
        this.update({ state: "connecting" });
      }
      this.reconnectTimer = window.setTimeout(() => this.connect(), delay);
    };
    this.socket = socket;
  }

  /** Init segments are only sent on subscribe or on a new stream, so recovery means re-subscribing. */
  private restart(error: string): void {
    this.teardownMedia();
    this.update({ state: "waiting", error });
    if (this.socket && !this.restarting) {
      this.restarting = true;
      this.socket.close();
    }
  }

  private onFrame(buffer: ArrayBuffer): void {
    let frame;
    try {
      frame = decodeFrame(buffer);
    } catch {
      this.update({ error: "프레임 해석 실패" });
      return;
    }
    const { header, payload } = frame;
    const segment: QueuedSegment = {
      kind: header.kind, streamId: header.streamId, data: payload, ptsUs: header.ptsUs,
      durationUs: header.durationUs, captureMs: header.captureMs,
    };
    if (header.kind === "init") {
      if (header.codec !== this.codec || this.mediaSource === null) {
        this.resetMedia(header.streamId, header.codec ?? "");
      } else if (header.streamId !== this.streamId) {
        // Same codec (e.g. the next MP4 loop pass): keep the player; the new init is appended in order.
        this.streamId = header.streamId;
        this.update({ streamId: header.streamId });
      }
      this.enqueue(segment);
      return;
    }
    if (header.streamId !== this.streamId || this.mediaSource === null || this.held) {
      return;
    }
    this.stats.framesReceived += header.frames ?? 0;
    if (header.authMs !== undefined) this.stats.authMs = header.authMs;
    this.enqueue(segment);
  }

  private enqueue(segment: QueuedSegment): void {
    this.queue.push(segment);
    if (this.queue.length > MAX_QUEUE) {
      this.restart("디코더 지연으로 재구독");
      return;
    }
    this.pump();
  }

  private resetMedia(streamId: string, codec: string): void {
    this.teardownMedia();
    const mime = `video/mp4; codecs="${codec}"`;
    if (!codec || !window.MediaSource || !MediaSource.isTypeSupported(mime)) {
      this.update({ state: "unsupported", error: `지원하지 않는 코덱: ${codec || "-"}` });
      return;
    }
    const mediaSource = new MediaSource();
    this.mediaSource = mediaSource;
    this.streamId = streamId;
    this.codec = codec;
    this.objectUrl = URL.createObjectURL(mediaSource);
    this.video.src = this.objectUrl;
    mediaSource.addEventListener("sourceopen", () => {
      if (this.mediaSource !== mediaSource) return;
      const sourceBuffer = mediaSource.addSourceBuffer(mime);
      sourceBuffer.mode = "segments";
      sourceBuffer.addEventListener("updateend", () => {
        this.followLiveEdge();
        this.pump();
      });
      this.sourceBuffer = sourceBuffer;
      this.pump();
    }, { once: true });
    this.update({ state: "waiting", streamId, error: null });
  }

  private teardownMedia(): void {
    this.sourceBuffer = null;
    if (this.mediaSource && this.mediaSource.readyState === "open") {
      try {
        this.mediaSource.endOfStream();
      } catch {
        // already closing
      }
    }
    this.mediaSource = null;
    if (this.objectUrl) URL.revokeObjectURL(this.objectUrl);
    this.objectUrl = null;
    this.presentedBase = 0;
    this.queue = [];
    this.timeline = [];
    this.appendStreamId = null;
    this.offsetUs = 0;
    this.baseCaptureMs = null;
    this.appendedEndUs = 0;
    this.streamId = null;
    this.codec = null;
    this.video.playbackRate = 1;
  }

  private pump(): void {
    const sourceBuffer = this.sourceBuffer;
    if (!sourceBuffer || sourceBuffer.updating || this.queue.length === 0) return;
    const buffered = sourceBuffer.buffered;
    if (buffered.length > 0 && this.video.currentTime - buffered.start(0) > KEEP_BEHIND_S * 2) {
      sourceBuffer.remove(buffered.start(0), this.video.currentTime - KEEP_BEHIND_S);
      return;
    }
    const segment = this.queue.shift()!;
    try {
      if (segment.kind === "media") this.place(sourceBuffer, segment);
      sourceBuffer.appendBuffer(segment.data);
    } catch (error) {
      this.restart(`MSE 오류: ${(error as Error).name}`);
    }
  }

  /**
   * Each stream starts at pts ≈ 0, so the first media segment of a stream sets the timestampOffset that puts it at
   * its capture time (relative to the first stream) and never before what is already buffered. Playback therefore
   * keeps a constant delay across stream changes instead of re-creating the player.
   */
  private place(sourceBuffer: SourceBuffer, segment: QueuedSegment): void {
    if (segment.streamId !== this.appendStreamId) {
      if (this.baseCaptureMs === null) this.baseCaptureMs = segment.captureMs - segment.ptsUs / 1000;
      const startUs = Math.max((segment.captureMs - this.baseCaptureMs) * 1000, this.appendedEndUs);
      this.offsetUs = startUs - segment.ptsUs;
      sourceBuffer.timestampOffset = this.offsetUs / 1_000_000;
      this.appendStreamId = segment.streamId;
    }
    const startUs = segment.ptsUs + this.offsetUs;
    this.timeline.push({ ptsUs: startUs, durationUs: segment.durationUs, captureMs: segment.captureMs });
    if (this.timeline.length > MAX_TIMELINE) this.timeline.splice(0, this.timeline.length - MAX_TIMELINE);
    this.appendedEndUs = Math.max(this.appendedEndUs, startUs + segment.durationUs);
  }

  private followLiveEdge(): void {
    if (this.held) return;
    const buffered = this.sourceBuffer?.buffered;
    if (!buffered || buffered.length === 0) return;
    const end = buffered.end(buffered.length - 1);
    const lag = end - this.video.currentTime;
    if (lag > LIVE_EDGE_LAG_S) {
      this.video.currentTime = Math.max(buffered.start(buffered.length - 1), end - LIVE_EDGE_TARGET_S);
      this.video.playbackRate = 1;
    } else {
      this.skipGap();
      // A delivery hiccup leaves the playhead further behind; drift back instead of keeping the extra delay.
      if (lag > CATCH_UP_ABOVE_S) this.video.playbackRate = CATCH_UP_RATE;
      else if (lag < CATCH_UP_BELOW_S) this.video.playbackRate = 1;
    }
    if (this.video.paused) {
      this.video.play().catch(() => undefined);
    }
  }

  /** Between two streams there is a short real-time gap; once the playhead reaches it, jump to the next range. */
  private skipGap(): void {
    const buffered = this.sourceBuffer?.buffered;
    if (!buffered) return;
    const time = this.video.currentTime;
    for (let i = 0; i < buffered.length; i += 1) {
      // Reached only at the end of the previous range (or before the first one).
      if (time < buffered.start(i)) {
        this.video.currentTime = buffered.start(i);
        return;
      }
      if (time < buffered.end(i) - GAP_EPSILON_S) return;
    }
  }

  private watchFrames(): void {
    if (!("requestVideoFrameCallback" in this.video)) return;
    const onVideoFrame = (_now: number, metadata: VideoFrameCallbackMetadata) => {
      if (this.stopped) return;
      this.recordFrame(metadata.mediaTime, metadata.presentedFrames);
      this.frameCallback = this.video.requestVideoFrameCallback(onVideoFrame);
    };
    this.frameCallback = this.video.requestVideoFrameCallback(onVideoFrame);
  }

  /**
   * Display latency = wall clock at presentation − camera capture time of that frame.
   * The callback runs at most once per rendered page frame, so the compositor's presentedFrames counter (reset
   * with each new media player) is what counts the frames actually shown.
   */
  private recordFrame(mediaTime: number, presentedFrames: number): void {
    const shown = presentedFrames >= this.presentedBase ? presentedFrames - this.presentedBase : presentedFrames;
    this.presentedBase = presentedFrames;
    this.stats.frames += Math.max(1, shown);
    const ptsUs = mediaTime * 1_000_000;
    for (let i = this.timeline.length - 1; i >= 0; i -= 1) {
      const entry = this.timeline[i];
      if (entry.ptsUs <= ptsUs + 1000 && ptsUs < entry.ptsUs + entry.durationUs) {
        const latency = Date.now() - (entry.captureMs + (ptsUs - entry.ptsUs) / 1000);
        if (latency >= 0 && latency < 60_000) {
          this.samples.push(latency);
          this.stats.latencyMs = latency;
          this.video.dispatchEvent(new CustomEvent("framelatency", { detail: latency }));
        }
        break;
      }
    }
    this.stats.lastFrameAt = Date.now();
    if (this.stats.state !== "playing") this.update({ state: "playing", error: null });
  }

  private report(): void {
    const socket = this.socket;
    if (socket && socket.readyState === WebSocket.OPEN && this.samples.length > 0) {
      const samples = this.samples.splice(0, MAX_SAMPLES_PER_REPORT).map((v) => Math.round(v * 10) / 10);
      socket.send(JSON.stringify({ type: "display", samples }));
    }
    this.samples = [];
    if (this.stats.state === "playing" && this.stats.lastFrameAt !== null
        && Date.now() - this.stats.lastFrameAt > STALE_MS) {
      this.stats.state = "waiting";
    }
    this.onStats({ ...this.stats });
  }

  private update(patch: Partial<FeedStats>): void {
    this.stats = { ...this.stats, ...patch };
    this.onStats({ ...this.stats });
  }
}
