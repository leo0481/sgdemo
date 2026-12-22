const paths = {
  shield: "M12 2C9 4 6 5 3.5 5.5v6C3.5 16 7 20 12 22c5-2 8.5-6 8.5-10.5v-6C18 5 15 4 12 2Z M8 12l2.8 2.8L16.5 9",
  grid: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  pulse: "M2 12h5l3-8 4 16 3-8h5",
  drill: "M9 3h6M10 3v6L4 19q-1 2 1.5 2h13q2.5 0 1.5-2L14 9V3M7 14h10",
  lock: "M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3",
  checks: "M4 4h16v16H4zM8 12l3 3 5-6",
  risk: "M12 2 3.5 5.5v6Q4 19 12 22q8-3 8.5-10.5v-6ZM12 8v4.5M12 16v.25",
  bot: "M12 3v4M5 7h14a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V9a2 2 0 0 1 2-2ZM8 12v2m8-2v2M1 12v3m22-3v3",
  refresh: "M20 11a8 8 0 1 0-2 6M20 5v6h-6",
  arrow: "M4 12h16m-6-6 6 6-6 6",
  right: "M9 5l7 7-7 7",
  history: "M3 11a9 9 0 1 1 2 7M3 5v6h6M12 7v5l3 2",
  copy: "M9 9h12v12H9zM15 6V3H3v12h3",
  check: "M4 12l5 5L20 6",
  folder: "M3 5h7l2 3h9v12H3z",
  graph: "M3 9h6v6H3zM15 3h6v6h-6zM15 15h6v6h-6zM9 12h3V6h3m-3 6v6h3",
  list: "M4 5h1m4 0h11M4 12h1m4 0h11M4 19h1m4 0h11",
  download: "M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5",
  fit: "M3 9V3h6m6 0h6v6M3 15v6h6m6 0h6v-6",
  locate: "M12 2v4m0 12v4M2 12h4m12 0h4M12 5a7 7 0 1 1-.001 0M12 11v2",
};

export function Icon({ name, size = 18 }: { name: keyof typeof paths; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="1.85" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={paths[name]} />
    </svg>
  );
}

export function AssistantIcon({ id }: { id: string }) {
  return (
    <span className={`assistant-icon ${id}`} aria-hidden="true">
      <svg width="28" height="28" viewBox="0 0 32 32" fill="currentColor">
        {id === "claude" && Array.from({ length: 13 }, (_, i) =>
          <path key={i} d="M14 16 14.7 2 17 1 18 16Z" transform={`rotate(${i * 360 / 13} 16 16)`} />)}
        {id === "codex" && <path d="M4 9Q4 5 8 5H24Q28 5 28 9V23Q28 27 24 27H8Q4 27 4 23ZM10 12l4 4-4 4m7 0h5"
          fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />}
        {id === "codebuddy" && <path d="M2 11 10 3h14l-7 7H9L2 17Zm28 10-8 8H8l7-7h8l7-7ZM11 16l5-5 5 5-5 5Z" />}
        {id === "zcode" && <path d="M6 5h23L12 21H5L17 10H3zm20 22H3L20 11h7L15 22h14Z" />}
        {id === "cursor" && <><path d="M16 2 29 9 16 16 3 9Z"/><path d="M3 10 15 17V30L3 23Z" opacity=".55"/><path d="M29 10V23L17 30V17Z" opacity=".8"/></>}
        {id === "gemini" && <><defs><linearGradient id="gemini" x2="1" y2="1"><stop stopColor="#ee6862"/><stop offset=".48" stopColor="#8b59ed"/><stop offset=".8" stopColor="#308dfa"/></linearGradient></defs><path fill="url(#gemini)" d="M16 0Q17 15 32 16Q17 17 16 32Q15 17 0 16Q15 15 16 0"/></>}
      </svg>
    </span>
  );
}
