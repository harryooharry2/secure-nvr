/** Messages between a camera's YouTube player tab and its Camera dashboard (same-origin BroadcastChannel). */
export type PlayerMessage =
  | { type: "state"; state: number }
  | { type: "error" }
  | { type: "query" }
  | { type: "command"; command: "pause" | "play" };

/** YouTube IFrame API player states. */
export const YT_ENDED = 0;
export const YT_PLAYING = 1;
export const YT_PAUSED = 2;

export function playerChannelName(cameraId: string): string {
  return `securenvr-player-${cameraId}`;
}
