import type { MonitorEvent } from "./types.ts";

/** A global resume position. The local seq restarts for each session. */
export class StreamCursor {
  private id = 0;
  private firstHello?: number;
  private catchingUp = false;

  url() {
    if (this.firstHello === undefined) return "/api/stream";
    // No id yet means we lost the connection before the very first live frame.
    this.catchingUp = !this.id;
    return `/api/stream?after_seq=${this.id}`;
  }

  hello(time: number) {
    this.firstHello ??= time;
  }

  accept(event: MonitorEvent, lastEventId: string) {
    const id = event.stream_seq ?? Number(lastEventId);
    if (id && id <= this.id) return false;
    if (id) this.id = id;
    // Avoid switching to historical prompts during a replay from zero.
    if (this.catchingUp && this.firstHello !== undefined && event.t < this.firstHello) return false;
    this.catchingUp = false;
    return true;
  }
}

export interface MonitorState {
  id: string | null;
  events: MonitorEvent[];
  follow: boolean;
  // A fixed sequence survives a late history response inserting earlier events.
  cursor: number | null;
  collapsedThrough: number;
}

/** A turn ends at its Stop; later notifications (a subagent report) do not restart it. */
export function turnEnded(events: MonitorEvent[]) {
  let ended = false;
  for (const event of events) {
    if (event.hook === "UserPromptSubmit") ended = false;
    else if (event.hook === "Stop") ended = true;
  }
  return ended;
}

export function initialMonitor(id: string | null = null): MonitorState {
  return { id, events: [], follow: !id, cursor: null, collapsedThrough: -1 };
}

export type Action =
  | { type: "initial"; id: string }
  | { type: "open"; id: string; seq?: number }
  | { type: "snapshot"; id: string; events: MonitorEvent[] }
  | { type: "event"; event: MonitorEvent }
  | { type: "follow"; enabled: boolean }
  | { type: "seek"; seq: number }
  | { type: "collapse"; through: number };

export function monitorReducer(state: MonitorState, action: Action): MonitorState {
  switch (action.type) {
    case "initial":
      return state.id || !state.follow ? state : { ...state, id: action.id };
    case "open": {
      const events = action.id === state.id ? state.events : [];
      return {
        ...initialMonitor(action.id), events,
        cursor: action.seq ?? (turnEnded(events) ? events[0].seq : null),
      };
    }
    case "snapshot": {
      if (state.id !== action.id) return state;
      const merged = new Map(action.events.map(event => [event.seq, event]));
      for (const event of state.events) merged.set(event.seq, event);
      const events = [...merged.values()].sort((a, b) => a.seq - b.seq);
      const start = !state.follow && turnEnded(events);
      return { ...state, events, cursor: state.cursor ?? (start ? events[0].seq : null) };
    }
    case "event": {
      const event = action.event;
      if (event.session !== state.id) {
        if (!state.follow || (state.id && event.hook !== "UserPromptSubmit")) return state;
        return { ...initialMonitor(), id: event.session, events: [event] };
      }
      const last = state.events.at(-1);
      if (last && event.seq <= last.seq) {
        if (state.events.some(item => item.seq === event.seq)) return state;
        return monitorReducer(state, { type: "snapshot", id: event.session, events: [event] });
      }
      return { ...state, events: [...state.events, event],
        cursor: state.follow ? null : state.cursor ?? last?.seq ?? null };
    }
    case "follow":
      return { ...state, follow: action.enabled,
        cursor: action.enabled ? null : state.cursor ?? state.events.at(-1)?.seq ?? null };
    case "seek":
      return { ...state, follow: false, cursor: action.seq };
    case "collapse":
      return { ...state, collapsedThrough: action.through };
  }
}

export function blockSummary(state: MonitorState) {
  // Use the whole session, never just the replay prefix or the last event.
  const blocks = state.events.filter(event => event.decision === "deny");
  const last = blocks.at(-1);
  return { count: blocks.length, last, collapsed: !!last && last.seq <= state.collapsedThrough };
}
