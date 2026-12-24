import { Fragment, useEffect, useRef, useState, type ReactNode } from "react";
import { ChevronDown, ChevronRight } from "lucide-react";

/* ---------------------------------------------------------------- formatting helpers */
export function fmtWhen(ts?: string | null) {
  if (!ts) return "—";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? String(ts) : d.toLocaleString();
}
export function fmtClock(ts?: string | null) {
  if (!ts) return "—";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? String(ts) : d.toLocaleTimeString();
}
export function fmtDur(ms?: number | null) {
  if (ms == null) return "—";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(1)} s`;
  const m = Math.floor(ms / 60000);
  const s = Math.round((ms % 60000) / 1000);
  if (m >= 60) return `${Math.floor(m / 60)}h ${m % 60}m`;
  return `${m}m ${s}s`;
}
export function durationMs(a?: string | null, b?: string | null) {
  if (!a || !b) return null;
  const d = new Date(b).getTime() - new Date(a).getTime();
  return Number.isNaN(d) || d < 0 ? null : d;
}
export function fmtNum(n?: number | null) {
  if (n == null) return "0";
  return Number(n).toLocaleString();
}
export function fmtUsd(v?: number | null) {
  if (v == null || !Number.isFinite(Number(v))) return "—";
  const n = Number(v);
  if (n === 0) return "$0.00";
  const abs = Math.abs(n);
  if (abs < 0.0001) return `${n < 0 ? "-" : ""}<$0.0001`;
  if (abs < 0.01) return `$${n.toFixed(6).replace(/0+$/, "").replace(/\.$/, "")}`;
  if (abs < 1) return `$${n.toFixed(4)}`;
  return `$${n.toFixed(2)}`;
}

/* ---------------------------------------------------------------- collapsible panels */
const COLLAPSE_PREFIX = "rt-collapse:";

function readCollapsed(key: string, fallback: boolean): boolean {
  try {
    if (typeof window === "undefined") return fallback;
    const raw = window.localStorage.getItem(COLLAPSE_PREFIX + key);
    if (raw === "1") return true;
    if (raw === "0") return false;
  } catch {
    /* localStorage unavailable */
  }
  return fallback;
}

export function useCollapsed(
  key: string,
  defaultCollapsed = false,
): [boolean, (next?: boolean) => void] {
  const [collapsed, setCollapsed] = useState<boolean>(() => readCollapsed(key, defaultCollapsed));
  const keyRef = useRef(key);
  const skipWriteRef = useRef(false);

  useEffect(() => {
    if (keyRef.current === key) return;
    keyRef.current = key;
    skipWriteRef.current = true;
    setCollapsed(readCollapsed(key, defaultCollapsed));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  useEffect(() => {
    if (skipWriteRef.current) {
      skipWriteRef.current = false;
      return;
    }
    if (keyRef.current !== key) return;
    try {
      if (typeof window !== "undefined") {
        window.localStorage.setItem(COLLAPSE_PREFIX + key, collapsed ? "1" : "0");
      }
    } catch {
      /* localStorage unavailable */
    }
  }, [key, collapsed]);

  return [collapsed, (next?: boolean) => setCollapsed((prev) => (typeof next === "boolean" ? next : !prev))];
}

export function CollapsiblePanel({
  collapseKey,
  title,
  icon,
  subtitle,
  description,
  right,
  defaultCollapsed = false,
  panelClass = "ppx-panel",
  headClass = "ppx-section-head",
  bodyClass = "",
  children,
}: {
  collapseKey: string;
  title: ReactNode;
  icon?: ReactNode;
  subtitle?: ReactNode;
  description?: ReactNode;
  right?: ReactNode;
  defaultCollapsed?: boolean;
  panelClass?: string;
  headClass?: string;
  bodyClass?: string;
  children: ReactNode;
}) {
  const [collapsed, setCollapsed] = useCollapsed(collapseKey, defaultCollapsed);
  return (
    <section
      className={`${panelClass} rt-collapsible-panel${collapsed ? " rt-collapsed" : ""}`}
      data-collapsed={collapsed ? "true" : "false"}
    >
      <div className={`${headClass} rt-collapsible-head`}>
        <div className="rt-collapsible-title-row">
          <button
            type="button"
            className="rt-collapse-toggle"
            aria-expanded={!collapsed}
            onClick={() => setCollapsed(!collapsed)}
            title={collapsed ? "Expand section" : "Collapse section"}
          >
            {collapsed ? (
              <ChevronRight size={14} aria-hidden="true" />
            ) : (
              <ChevronDown size={14} aria-hidden="true" />
            )}
            {icon}
            <span className="rt-collapse-title">{title}</span>
            {subtitle ? <span className="rt-panel-subtitle">{subtitle}</span> : null}
          </button>
          {right ? <div className="rt-panel-actions">{right}</div> : null}
        </div>
        {description ? <p className="rt-panel-description">{description}</p> : null}
      </div>
      {!collapsed ? <div className={`rt-collapsible-body ${bodyClass}`}>{children}</div> : null}
    </section>
  );
}
export function shortText(v: unknown, n = 140) {
  let t: string;
  if (typeof v === "string") t = v;
  else {
    try {
      t = JSON.stringify(v ?? "");
    } catch {
      t = String(v ?? "");
    }
  }
  t = t.replace(/\s+/g, " ").trim();
  return t.length > n ? t.slice(0, n - 1) + "…" : t;
}
export function normRunStatus(status?: string | null) {
  const s = String(status || "");
  if (s === "finished") return "completed";
  return s || "queued";
}
export function statusLabel(status?: string | null) {
  const s = String(status || "unknown").toLowerCase();
  return s.replace(/_/g, " ");
}

/* ---------------------------------------------------------------- minimal safe markdown */
function inline(text: string, keyPrefix: string): ReactNode[] {
  const out: ReactNode[] = [];
  // bold, inline code, and http(s)/mailto links (auto-linked as text when raw)
  const re = /(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\((?:https?:\/\/|mailto:)[^)\s]+\))/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let i = 0;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(<Fragment key={`${keyPrefix}-t${i++}`}>{text.slice(last, m.index)}</Fragment>);
    const tok = m[0];
    if (tok.startsWith("**")) {
      out.push(<strong key={`${keyPrefix}-b${i++}`}>{tok.slice(2, -2)}</strong>);
    } else if (tok.startsWith("`")) {
      out.push(<code key={`${keyPrefix}-c${i++}`}>{tok.slice(1, -1)}</code>);
    } else {
      const mm = /^\[([^\]]+)\]\(([^)\s]+)\)$/.exec(tok);
      if (mm) {
        out.push(
          <a key={`${keyPrefix}-a${i++}`} href={mm[2]} target="_blank" rel="noreferrer" className="ppx-link">
            {mm[1]}
          </a>,
        );
      } else {
        out.push(<Fragment key={`${keyPrefix}-x${i++}`}>{tok}</Fragment>);
      }
    }
    last = m.index + tok.length;
  }
  if (last < text.length) out.push(<Fragment key={`${keyPrefix}-t${i++}`}>{text.slice(last)}</Fragment>);
  return out;
}

function splitTableRow(line: string): string[] {
  let raw = line.trim();
  if (raw.startsWith("|")) raw = raw.slice(1);
  if (raw.endsWith("|") && !raw.endsWith("\\|")) raw = raw.slice(0, -1);
  const cells: string[] = [];
  let cur = "";
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === "\\" && raw[i + 1] === "|") {
      cur += "|";
      i++;
      continue;
    }
    if (ch === "|") {
      cells.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  cells.push(cur.trim());
  return cells;
}

function isTableSeparator(line: string): boolean {
  const cells = splitTableRow(line);
  return cells.length > 0 && cells.every((c) => /^:?-{3,}:?$/.test(c.replace(/\s+/g, "")));
}

export function MarkdownBody({ text }: { text: string }) {
  const lines = String(text || "").replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let list: string[] = [];
  let para: string[] = [];
  const codeState: { active: boolean; lines: string[] } = { active: false, lines: [] };

  const flushList = (key: string) => {
    if (!list.length) return;
    blocks.push(
      <ul key={key} className="ppx-md-list">
        {list.map((li, idx) => (
          <li key={idx}>{inline(li, `${key}-${idx}`)}</li>
        ))}
      </ul>,
    );
    list = [];
  };
  const flushPara = (key: string) => {
    if (!para.length) return;
    blocks.push(
      <p key={key} className="ppx-md-p">
        {inline(para.join(" "), key)}
      </p>,
    );
    para = [];
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const raw = lines[idx];
    const line = raw.trim();
    if (line.startsWith("```")) {
      flushPara(`p${idx}`);
      flushList(`l${idx}`);
      if (!codeState.active) {
        codeState.active = true;
        codeState.lines = [];
      } else {
        const finished = codeState.lines.join("\n");
        blocks.push(
          <pre key={`code${idx}`} className="ppx-code">
            {finished}
          </pre>,
        );
        codeState.active = false;
        codeState.lines = [];
      }
      continue;
    }
    if (codeState.active) {
      codeState.lines.push(raw);
      continue;
    }
    // markdown table: current line starts with "|" and next line is a separator row
    if (line.startsWith("|") && idx + 1 < lines.length && isTableSeparator(lines[idx + 1])) {
      flushPara(`p${idx}`);
      flushList(`l${idx}`);
      const headers = splitTableRow(line);
      const rows: string[][] = [];
      let j = idx + 2;
      while (j < lines.length && lines[j].trim().startsWith("|")) {
        rows.push(splitTableRow(lines[j]));
        j++;
      }
      blocks.push(
        <div key={`tbl${idx}`} className="ppx-md-table-wrap">
          <table className="ppx-md-table">
            <thead>
              <tr>
                {headers.map((h, hi) => (
                  <th key={hi}>{inline(h, `th${idx}-${hi}`)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row, ri) => (
                <tr key={ri}>
                  {row.map((cell, ci) => (
                    <td key={ci}>{inline(cell, `td${idx}-${ri}-${ci}`)}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      idx = j - 1;
      continue;
    }
    const h = /^(#{1,6})\s+(.*)$/.exec(line);
    if (h) {
      flushPara(`p${idx}`);
      flushList(`l${idx}`);
      blocks.push(
        <h4 key={`h${idx}`} className="ppx-md-h">
          {inline(h[2], `h${idx}`)}
        </h4>,
      );
      continue;
    }
    const li = /^[-*•]\s+(.*)$/.exec(line);
    if (li) {
      flushPara(`p${idx}`);
      list.push(li[1]);
      continue;
    }
    const oli = /^(\d+)\.\s+(.*)$/.exec(line);
    if (oli) {
      flushPara(`p${idx}`);
      flushList(`l${idx}`);
      blocks.push(
        <div key={`ol${idx}`} className="ppx-md-p ppx-md-ordered">
          <span className="ppx-md-num">{oli[1]}.</span>
          <span>{inline(oli[2], `ol${idx}`)}</span>
        </div>,
      );
      continue;
    }
    if (!line) {
      flushPara(`p${idx}`);
      flushList(`l${idx}`);
      continue;
    }
    flushList(`l${idx}`);
    para.push(line);
  }
  flushPara("pend");
  flushList("lend");
  if (codeState.active) {
    const unfinished = codeState.lines.join("\n");
    blocks.push(
      <pre key="codeend" className="ppx-code">
        {unfinished}
      </pre>,
    );
  }
  return <div className="ppx-md">{blocks}</div>;
}

/* ---------------------------------------------------------------- small visual helpers */
export function JsonBlock({ value, maxHeight = 320 }: { value: unknown; maxHeight?: number }) {
  let text: string;
  try {
    text = JSON.stringify(value, null, 2);
  } catch {
    text = String(value);
  }
  if (text === undefined) text = "null";
  if (text.length > 60000) text = text.slice(0, 60000) + "\n…[truncated for display]";
  return (
    <pre className="ppx-json" style={{ maxHeight }}>
      {text}
    </pre>
  );
}

const STATUS_CLASS: Record<string, string> = {
  open: "ppx-st-open",
  confirmed: "ppx-st-work",
  fixed: "ppx-st-ok",
  accepted: "ppx-st-mit",
  false_positive: "ppx-st-muted",
  verified: "ppx-st-ok",
  exploring: "ppx-st-work",
  candidate: "ppx-st-warn",
  rejected: "ppx-st-bad",
  parked: "ppx-st-muted",
  mitigated: "ppx-st-mit",
  completed: "ppx-st-ok",
  finished: "ppx-st-ok",
  running: "ppx-st-work",
  queued: "ppx-st-muted",
  stopped: "ppx-st-warn",
  stopped_max_steps: "ppx-st-warn",
  failed: "ppx-st-bad",
  spawned: "ppx-st-work",
  deferred: "ppx-st-muted",
};
export function StatusPill({ status, label }: { status?: string | null; label?: string }) {
  const s = String(status || "unknown").toLowerCase();
  return (
    <span className={`ppx-pill ${STATUS_CLASS[s] || "ppx-st-muted"}`}>
      {label || statusLabel(s)}
    </span>
  );
}
export function SevPill({ severity }: { severity?: string | null }) {
  const s = String(severity || "unknown").toLowerCase();
  return (
    <span className={`ppx-pill ppx-sev-${["critical", "high", "medium", "low"].includes(s) ? s : "unknown"}`}>
      {s}
    </span>
  );
}
