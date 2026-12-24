import { useEffect, useMemo, useState, type CSSProperties } from "react";
import { useQuery } from "@tanstack/react-query";
import { Activity, ChevronRight, Filter, RefreshCw, Search, X } from "lucide-react";
import { rt } from "../redteam";
import { CollapsiblePanel, fmtWhen, JsonBlock, shortText, StatusPill } from "./shared";

const EVENT_TYPES = [
  "run.started",
  "run.resumed",
  "run.completed",
  "run.stopped",
  "run.failed",
  "target.started",
  "context.loaded",
  "target.completed",
  "agent.spawned",
  "agent.spawn.rejected",
  "agent.started",
  "agent.step",
  "agent.completed",
  "agent.stopped",
  "agent.failed",
  "agent.message",
  "agent.control",
  "agent.control.blocked",
  "agent.closed",
  "agent.close.blocked",
  "agent.close.required",
  "agent.resumed",
  "llm.ready",
  "llm.failed",
  "mcp.tool",
  "mcp.failed",
  "sandbox.started",
  "sandbox.exec",
  "sandbox.failed",
  "probe.completed",
  "probe.failed",
  "finding.recorded",
  "finding.status",
  "lead.created",
  "lead.updated",
  "lead.candidate",
  "lead.verified",
  "lead.rejected",
  "lead.parked",
  "lead.reopened",
  "lead.action.rejected",
  "graph.updated",
  "graph.knowledge",
  "graph.link",
  "skill.call",
  "report.generated",
  "coverage.updated",
  "coverage.acknowledged",
  "coverage.completed",
  "coverage.incomplete",
  "coverage.review",
  "coverage.retry",
  "finding.report.started",
  "finding.report.completed",
  "finding.report.failed",
];

function eventColor(type: string): string {
  if (type.startsWith("probe.")) return "var(--evt-tool)";
  if (type.startsWith("mcp.") || type.startsWith("sandbox.")) return "var(--evt-tool)";
  if (type.startsWith("target.") || type.startsWith("agent.") || type.startsWith("llm.")) return "var(--evt-agent)";
  if (type === "run.started" || type === "run.resumed" || type === "run.completed" || type === "run.stopped") return "var(--evt-run)";
  if (type === "run.failed") return "var(--evt-run-failed)";
  if (type === "coverage.incomplete") return "var(--evt-warn)";
  if (type.startsWith("coverage.")) return "var(--evt-agent)";
  if (type.startsWith("finding.")) return "var(--evt-finding)";
  if (type.startsWith("lead.")) {
    if (type === "lead.verified") return "var(--evt-finding)";
    if (type === "lead.action.rejected") return "var(--evt-warn)";
    return "var(--evt-graph)";
  }
  if (type.startsWith("graph.") || type.startsWith("context.")) return "var(--evt-graph)";
  if (type.startsWith("report")) return "var(--evt-report)";
  return "var(--evt-default)";
}

function eventBadgeStyle(type: string): CSSProperties {
  const color = eventColor(type);
  return {
    color,
    borderColor: `color-mix(in srgb, ${color} 38%, transparent)`,
    background: `color-mix(in srgb, ${color} 10%, transparent)`,
  };
}

function findingStatusOf(payload: any): { from?: string | null; to?: string | null; status?: string | null } | null {
  if (!payload || typeof payload !== "object") return null;
  if (payload.toStatus || payload.fromStatus) return { from: payload.fromStatus, to: payload.toStatus };
  if (payload.status) return { status: payload.status };
  return null;
}

export function ActivityLog({ targetId }: { targetId?: string | null } = {}) {
  const [runId, setRunId] = useState("all");
  const [targetSel, setTargetSel] = useState<string>(targetId ?? "all");
  const [type, setType] = useState("all");
  const [q, setQ] = useState("");
  const [failedOnly, setFailedOnly] = useState(false);
  const [selected, setSelected] = useState<any | null>(null);
  const [limit, setLimit] = useState(150);

  useEffect(() => {
    setTargetSel(targetId ?? "all");
  }, [targetId]);

  useEffect(() => {
    setRunId("all");
    setSelected(null);
  }, [targetSel]);

  const effectiveTarget = targetSel !== "all" ? targetSel : null;

  const targetsQ = useQuery({
    queryKey: ["rt-targets"],
    queryFn: () => rt<any>("/api/targets"),
    refetchInterval: 30000,
  });
  const runsQ = useQuery({
    queryKey: ["rt-activity-runs", effectiveTarget],
    queryFn: () =>
      rt<any>(`/api/runs?limit=50${effectiveTarget ? `&targetId=${encodeURIComponent(effectiveTarget)}` : ""}`),
    refetchInterval: 10000,
  });

  const params = useMemo(() => {
    const sp = new URLSearchParams();
    sp.set("limit", String(limit));
    sp.set("order", "desc");
    if (effectiveTarget) sp.set("targetId", effectiveTarget);
    if (runId !== "all") sp.set("runId", runId);
    if (type !== "all") sp.set("type", type);
    if (q.trim()) sp.set("q", q.trim());
    if (failedOnly) sp.set("failedOnly", "true");
    return sp.toString();
  }, [effectiveTarget, runId, type, q, failedOnly, limit]);

  const eventsQ = useQuery({
    queryKey: ["rt-events", params],
    queryFn: () => rt<any>(`/api/events?${params}`),
    refetchInterval: 5000,
  });

  const events: any[] = eventsQ.data?.events || [];
  const runs: any[] = runsQ.data?.runs || [];
  const targets: any[] = targetsQ.data?.targets || [];

  const targetOptions = useMemo(() => {
    const seen = new Map<string, string>();
    for (const t of targets) {
      const id = String(t.id);
      seen.set(id, t.url || t.host || t.kind || "");
    }
    for (const r of runs) {
      for (const tid of r.targetIds || []) {
        const id = String(tid);
        if (!seen.has(id)) seen.set(id, "run history");
      }
    }
    return Array.from(seen.entries()).map(([id, hint]) => ({ id, hint }));
  }, [targets, runs]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setSelected(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const selPayload = selected?.payload || {};
  const selFinding = selected ? findingStatusOf(selPayload) : null;

  return (
    <div className="ppx-activity">
      <CollapsiblePanel
        collapseKey="activity:log"
        panelClass="ppx-panel"
        icon={<Activity size={15} />}
        title={effectiveTarget ? `Activity log · ${effectiveTarget}` : "Activity log"}
        subtitle={
          <>Every real action recorded by the harness{effectiveTarget ? ` for ${effectiveTarget}` : ""} · click a row to see the exact output / payload</>
        }
      >
        <div className="ppx-filters">
          <label className="ppx-filter">
            <span><Filter size={11} /> Run</span>
            <select className="pp-select" value={runId} onChange={(e) => setRunId(e.target.value)}>
              <option value="all">All runs</option>
              {runs.map((r) => (
                <option key={r.id} value={r.id}>{r.id} · {r.status}</option>
              ))}
            </select>
          </label>
          <label className="ppx-filter">
            <span>Target</span>
            <select className="pp-select" value={targetSel} onChange={(e) => setTargetSel(e.target.value)}>
              <option value="all">All targets</option>
              {targetOptions.map((t) => (
                <option key={t.id} value={t.id}>{t.id}</option>
              ))}
            </select>
          </label>
          <label className="ppx-filter">
            <span>Event type</span>
            <select className="pp-select" value={type} onChange={(e) => setType(e.target.value)}>
              <option value="all">All events</option>
              {EVENT_TYPES.map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
          </label>
          <label className="ppx-filter ppx-filter-grow">
            <span><Search size={11} /> Search</span>
            <input
              className="pp-input"
              placeholder="Search event text, target, payload…"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </label>
          <label className="ppx-check">
            <input type="checkbox" checked={failedOnly} onChange={(e) => setFailedOnly(e.target.checked)} /> Failures only
          </label>
          <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => void eventsQ.refetch()}>
            <RefreshCw size={12} /> Refresh
          </button>
        </div>
        {eventsQ.error && <div className="ppx-error">{String((eventsQ.error as Error)?.message || eventsQ.error)}</div>}
        <div className="ppx-event-list">
          {events.map((e) => (
            <button
              key={e.id}
              type="button"
              className={`ppx-event-row${e.failed ? " failed" : ""}`}
              onClick={() => setSelected(e)}
              title={e.message || e.type}
            >
              <span className="ppx-event-time">{fmtWhen(e.createdAt)}</span>
              <span className="ppx-event-run">{shortText(e.runId || "system", 26)}</span>
              <span className="ppx-event-agent">
                {e.payload?.agentName || e.payload?.name || e.targetId || "—"}
              </span>
              <span className="ppx-event-type" style={eventBadgeStyle(e.type)}>
                {e.type}
              </span>
              <span className="ppx-event-summary">{e.message || shortText(e.payload || {}, 150)}</span>
              <ChevronRight size={13} className="ppx-event-chev" />
            </button>
          ))}
        </div>
        {!events.length && !eventsQ.isLoading && <div className="ppx-muted">No events match these filters.</div>}
        {events.length >= limit && (
          <div style={{ textAlign: "center", marginTop: 8 }}>
            <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => setLimit((n) => n + 150)}>
              Load older events
            </button>
          </div>
        )}
        <div className="ppx-muted ppx-small">
          Showing {events.length} event(s){eventsQ.isFetching ? " · updating…" : ""} · auto-refreshes every 5s
        </div>
      </CollapsiblePanel>

      {selected && (
        <div className="ppx-drawer-backdrop" onClick={() => setSelected(null)} role="presentation">
          <aside className="ppx-drawer" onClick={(e) => e.stopPropagation()} aria-label="Event details">
            <div className="ppx-drawer-head">
              <div>
                <span className="ppx-kicker">Event · exactly as recorded</span>
                <h3>{selected.type}</h3>
                <div className="ppx-muted">
                  {fmtWhen(selected.createdAt)} · {selected.runId || "system"} ·{" "}
                  {selected.payload?.agentName || selected.targetId || "system"}
                </div>
              </div>
              <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => setSelected(null)} aria-label="Close">
                <X size={14} />
              </button>
            </div>
            <div className="ppx-drawer-section">
              <div className="ppx-drawer-label">Recorded message</div>
              <p className="ppx-detail-desc">{selected.message || "—"}</p>
            </div>
            {selFinding && (selFinding.to || selFinding.from) && (
              <div className="ppx-drawer-section">
                <div className="ppx-drawer-label">Finding triage transition</div>
                <div className="ppx-row" style={{ gap: "0.4rem", alignItems: "center", flexWrap: "wrap" }}>
                  {selFinding.from ? <StatusPill status={selFinding.from} /> : <span className="ppx-muted">—</span>}
                  <span className="ppx-muted">→</span>
                  <StatusPill status={selFinding.to} />
                  <span className="ppx-muted ppx-small">
                    {selPayload.targetId ? `${selPayload.targetId} · ` : ""}
                    <span className="ppx-mono">{selPayload.findingId || ""}</span>
                  </span>
                </div>
                {selPayload.note && <p className="ppx-detail-desc">{selPayload.note}</p>}
              </div>
            )}
            {selFinding && !selFinding.to && !selFinding.from && selFinding.status && (
              <div className="ppx-drawer-section">
                <div className="ppx-drawer-label">Finding status</div>
                <div className="ppx-row" style={{ gap: "0.4rem", alignItems: "center", flexWrap: "wrap" }}>
                  <StatusPill status={selFinding.status} />
                  {selPayload.severity ? <span className="ppx-pill ppx-sev-unknown">{selPayload.severity}</span> : null}
                  <span className="ppx-muted ppx-small">
                    {selPayload.targetId ? `${selPayload.targetId} · ` : ""}
                    <span className="ppx-mono">{selPayload.findingId || ""}</span>
                  </span>
                </div>
                {selPayload.title && <p className="ppx-detail-desc">{selPayload.title}</p>}
              </div>
            )}
            <div className="ppx-drawer-section">
              <div className="ppx-drawer-label">Exact event payload</div>
              <JsonBlock value={selected.payload} maxHeight={520} />
            </div>
          </aside>
        </div>
      )}
    </div>
  );
}
