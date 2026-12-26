import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft,
  Bot,
  ChevronRight,
  Download,
  FileText,
  GitBranch,
  RefreshCw,
  RotateCcw,
  Terminal,
  X,
} from "lucide-react";
import { REDTEAM_BASE, rt, rtPost } from "../redteam";
import {
  CollapsiblePanel,
  fmtDur,
  fmtNum,
  fmtUsd,
  fmtWhen,
  JsonBlock,
  MarkdownBody,
  normRunStatus,
  shortText,
  SevPill,
  StatusPill,
} from "./shared";

/* ------------------------------------------------------------------ helpers */
function actionCategory(category: string): { label: string; color: string } {
  const c = String(category || "").toLowerCase();
  if (c === "llm") return { label: "agent llm", color: "var(--cat-team)" };
  if (c === "orchestration") return { label: "spawn", color: "var(--cat-team)" };
  if (c === "mcp") return { label: "mcp", color: "var(--cat-team)" };
  if (c === "recon") return { label: "recon", color: "var(--cat-probe)" };
  if (c === "sandbox") return { label: "sandbox", color: "var(--cat-probe)" };
  if (c === "analysis") return { label: "finding", color: "var(--cat-finding)" };
  if (c === "lead") return { label: "lead", color: "var(--cat-knowledge)" };
  if (c === "message") return { label: "message", color: "var(--cat-team)" };
  if (c === "skill") return { label: "skill", color: "var(--cat-knowledge)" };
  if (c === "graph") return { label: "graph", color: "var(--cat-knowledge)" };
  return { label: c || "tool", color: "var(--cat-tool)" };
}

function actionArg(tool: string, args: any): string {
  if (!args || typeof args !== "object") return "";
  switch (tool) {
    case "mcp.call": {
      const a = args.arguments && typeof args.arguments === "object" ? shortText(args.arguments, 100) : "";
      return `${args.tool || "?"}${a && a !== "{}" ? ` · ${a}` : ""}`;
    }
    case "sandbox.exec":
      return `$ ${shortText(args.command || "", 120)}`;
    case "agent.step": {
      const spawn = Array.isArray(args.spawn) ? args.spawn.length : 0;
      const mcp = Array.isArray(args.mcp) ? args.mcp.length : 0;
      const sandbox = Array.isArray(args.sandbox) ? args.sandbox.length : 0;
      const findingCount = Array.isArray(args.findings) ? args.findings.length : 0;
      const leads = Array.isArray(args.leads) ? args.leads.length : 0;
      const skills = Array.isArray(args.skills) ? args.skills.length : 0;
      const knowledge = (Array.isArray(args.knowledge) ? args.knowledge.length : 0) +
        (Array.isArray(args.links) ? args.links.length : 0);
      return `step ${args.step ?? "?"} · spawn ${spawn} · mcp ${mcp} · sandbox ${sandbox} · ${findingCount} finding(s)${
        leads ? ` · ${leads} lead action(s)` : ""}${skills ? ` · ${skills} skill` : ""}${knowledge ? ` · ${knowledge} graph` : ""}${
        args.done ? " · done" : ""
      }${args.model ? ` · ${args.model}` : ""}`;
    }
    case "agent.spawn":
      return `${args.parentName || "agent"} → ${args.name || args.spec?.name || "child"} (${
        args.role || args.spec?.role || "role"
      }) · depth ${args.depth ?? args.spec?.depth ?? "?"}${
        args.purposeKey || args.spec?.purposeKey ? ` · ${args.purposeKey || args.spec?.purposeKey}` : ""
      }`;
    case "agent.control":
      return `${args.action || "control"} → ${args.targetAgentName || args.target || "?"}${
        args.message ? ` · ${shortText(args.message, 80)}` : ""}${
        args.note ? ` · ${shortText(args.note, 60)}` : ""
      }`;
    case "agent.close.required":
      return `done deferred · ${Array.isArray(args.unclosedAgentIds) ? args.unclosedAgentIds.length : 0} subagent(s) not verified closed`;
    case "agent.message":
      return `${args.fromAgentName || args.agentName || "agent"} → ${args.to || "main"} · ${
        shortText(args.message || "", 100)
      }`;
    case "llm.ready":
      return [args.provider, args.model].filter(Boolean).join(" · ");
    case "finding.record":
      return `${args.category || "finding"} · ${shortText(args.fingerprint || "", 90)}`;
    case "lead.action":
      return `${args.action || "?"} · ${shortText(args.title || args.hypothesis || args.leadId || "", 100)}${
        args.leadId && args.action !== "create" ? ` · ${args.leadId}` : ""
      }`;
    case "skill.call":
      return `${args.action || "?"} · ${shortText(args.input || "", 110)}`;
    case "graph.knowledge":
      return `${args.graph || "knowledge"} · ${args.kind || "entity"} · ${shortText(args.name || "", 100)}`;
    case "graph.link":
      return `${args.graph || "knowledge"} · ${shortText(args.from || "", 50)} -[${args.relation || "related_to"}]-> ${shortText(args.to || "", 50)}`;
    default: {
      const s = shortText(args, 150);
      return s === "{}" ? "" : s;
    }
  }
}

function actionResultText(a: any): string {
  const r = a.result || {};
  if (a.tool === "mcp.call") {
    if (r.isError) return "error";
    const res = r.result;
    if (res && typeof res === "object") {
      if (res.best && typeof res.best === "object") return `best: ${res.best.id || res.best.name || "?"}`;
      if (res.error) return `error: ${shortText(res.error, 50)}`;
      if (res.installed !== undefined) return `${res.name || res.tool || "tool"} · installed=${res.installed}`;
      if (res.count !== undefined) return `${res.count} tool(s)`;
      return shortText(res, 60);
    }
    return shortText(r.textPreview || res || "ok", 60);
  }
  if (a.tool === "sandbox.exec") {
    const out = shortText(String(r.stdout || r.stderr || "").trim(), 32);
    return `exit ${r.exitCode ?? "?"} · ${fmtDur(r.durationMs)}${r.timedOut ? " · timed out" : ""}${out ? ` · ${out}` : ""}`;
  }
  if (a.tool === "agent.step") {
    return `step ${r.step ?? "?"} · ${r.spawnCount ?? 0} spawn · ${r.mcpCount ?? 0} mcp · ${
      r.sandboxCount ?? 0
    } sandbox · ${r.findingCount ?? 0} finding(s) · done=${r.done ?? "?"} · ${fmtDur(r.durationMs)}`;
  }
  if (a.tool === "agent.spawn") {
    if (!a.ok) return shortText(a.error || r.error || "rejected", 80);
    return `spawned ${r.agentId || "?"} · depth ${r.depth ?? "?"}${
      r.purposeKey ? ` · ${shortText(r.purposeKey, 40)}` : ""
    }`;
  }
  if (a.tool === "agent.control") {
    const action = a.arguments?.action || r.action || "control";
    if (!a.ok) return `${action} rejected · ${shortText(a.error || r.error || "", 70)}`;
    if (action === "status") {
      const count = Array.isArray(r.agents) ? r.agents.length : r.agent ? 1 : 0;
      const first = r.agent || (Array.isArray(r.agents) ? r.agents[0] : null);
      return `${count} subagent(s)${first ? ` · ${first.name}: ${first.status} · closed=${first.closed ? "yes" : "NO"}` : ""}`;
    }
    if (action === "close") {
      return `${r.alreadyClosed ? "already closed" : "verified closed"} · ${
        r.agent?.name || a.arguments?.targetAgentName || a.arguments?.target || "subagent"
      }`;
    }
    if (action === "resume") {
      const ag = r.agent || {};
      return `resumed SAME agent ${ag.name || a.arguments?.target || "?"} · status ${ag.status || r.status || "?"} · round ${
        Number(ag.resumeCount || 0) + 1
      }`;
    }
    return shortText(r, 70);
  }
  if (a.tool === "agent.close.required") {
    return `done deferred · ${r.unclosedCount ?? 0} unclosed subagent(s)`;
  }
  if (a.tool === "llm.ready") {
    return `${r.provider || "llm"} · ${r.model || ""}`.trim();
  }
  if (a.tool === "finding.record") {
    return `${r.severity || "finding"} · ${r.findingId || ""}${r.isNew ? " · new" : " · re-observed"}`;
  }
  if (a.tool === "lead.action") {
    if (r.error) return `rejected · ${shortText(r.error, 70)}`;
    if ((r.action || a.arguments?.action) === "verify") {
      return `verified ${r.leadId || ""} → ${r.findingId || ""}${r.isNew === false ? " · re-observed" : ""}`;
    }
    return `${r.action || a.arguments?.action || "?"} · ${r.status || "?"} · ${r.leadId || ""}`;
  }
  if (a.tool === "agent.message") {
    const delivered = Array.isArray(r.deliveredTo) ? r.deliveredTo.join(", ") : "";
    return `delivered to ${delivered || a.arguments?.to || "main"}`;
  }
  if (a.tool === "skill.call") {
    if (r.error) return `error: ${shortText(r.error, 60)}`;
    if (Array.isArray(r.results)) return `${r.total ?? r.results.length} skill(s) found`;
    if (r.content) return `loaded ${r.name || r.id || "skill"}`;
    return shortText(r, 70);
  }
  if (a.tool === "graph.knowledge") {
    return `${r.graph || "knowledge"} · ${r.kind || "entity"} · ${shortText(r.name || "", 50)}`;
  }
  if (a.tool === "graph.link") {
    return `${r.graph || "knowledge"} · ${r.relation || "related_to"}`;
  }
  return a.outputText ? shortText(a.outputText, 70) : "ok";
}

function isTerminal(status: string) {
  return status === "completed" || status === "stopped" || status === "failed";
}

function closureBadge(a: any): { label: string; title: string; cls: string } {
  const closed = !!(a.closureVerified || a.closed);
  const note = a.closureNote ? ` · ${a.closureNote}` : "";
  if (!a.parentId) {
    return closed
      ? { label: "root closed", title: `Root orchestrator closed${note}`, cls: "ok" }
      : { label: "root active", title: "Root orchestrator lifecycle", cls: "root" };
  }
  if (closed) {
    return {
      label: "closed verified",
      title: `Verified and closed by ${a.closedBy || "root"}${a.closedAt ? ` at ${a.closedAt}` : ""}${note}`,
      cls: "ok",
    };
  }
  if (!a.purposeKey) {
    return {
      label: "legacy run",
      title: "Recorded before root-controlled closure verification existed; no verified closure state was stored.",
      cls: "legacy",
    };
  }
  return {
    label: "closure pending",
    title:
      "Completion is not closure: the main root agent must verify this subagent finished and close it before root done completes." +
      note,
    cls: "pending",
  };
}

function ActionRows({ rows, onOpen }: { rows: any[]; onOpen: (id: number) => void }) {
  return (
    <div className="ppx-tools">
      {rows.map((a: any) => {
        const cat = actionCategory(a.category);
        return (
          <button
            key={a.id}
            type="button"
            className="ppx-tool-row clickable"
            onClick={() => onOpen(Number(a.id))}
            title="Open exact input and output"
          >
            <span
              className="ppx-tool-cat"
              style={{
                background: `color-mix(in srgb, ${cat.color} 14%, transparent)`,
                color: cat.color,
                borderColor: `color-mix(in srgb, ${cat.color} 38%, transparent)`,
              }}
            >
              {cat.label}
            </span>
            <span className="ppx-tool-name">{a.tool}</span>
            <span className="ppx-tool-arg">{actionArg(a.tool, a.arguments) || shortText(a.label || "", 80)}</span>
            <span className="ppx-tool-result">
              {!a.ok ? (
                <span className="ppx-tool-fail">
                  ✗{" "}
                  {shortText(
                    a.result?.errorCode ? `${a.result.errorCode}: ${a.error || ""}` : a.error || "failed",
                    70,
                  )}
                </span>
              ) : (
                <span className="ppx-tool-ok">✓ {shortText(actionResultText(a), 70)}</span>
              )}
            </span>
            <span className="ppx-tool-dur">{fmtDur(a.durationMs)}</span>
            <ChevronRight size={13} className="ppx-tool-chev" />
          </button>
        );
      })}
    </div>
  );
}

/* ------------------------------------------------------------------ action detail drawer */
export function ActionDrawer({
  runId,
  actionId,
  onClose,
}: {
  runId: string;
  actionId: number;
  onClose: () => void;
}) {
  const q = useQuery({
    queryKey: ["rt-action", runId, actionId],
    queryFn: () => rt<any>(`/api/runs/${encodeURIComponent(runId)}/actions/${actionId}`),
  });
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  const a = q.data?.action;
  const cat = a ? actionCategory(a.category) : null;
  const statusText = a ? (a.ok ? "succeeded" : "failed") : "";
  const statusColor = a ? (a.ok ? "var(--color-ok)" : "var(--color-bad)") : undefined;
  return (
    <div className="ppx-drawer-backdrop" onClick={onClose} role="presentation">
      <aside className="ppx-drawer" onClick={(e) => e.stopPropagation()} aria-label="Action details">
        <div className="ppx-drawer-head">
          <div>
            <span className="ppx-kicker">Exact action &amp; output</span>
            <h3>{a ? a.label || a.tool : "Loading…"}</h3>
            {a && (
              <div className="ppx-muted">
                {a.agentId && (
                  <>
                    <span className="ppx-mono">{a.agentId}</span> ·{" "}
                  </>
                )}
                <span className="ppx-mono">{a.tool}</span> · {a.targetId} · {fmtWhen(a.createdAt)} ·{" "}
                {fmtDur(a.durationMs)} · <span style={{ color: statusColor }}>{statusText}</span>
              </div>
            )}
          </div>
          <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={onClose} aria-label="Close">
            <X size={14} />
          </button>
        </div>
        {q.error && <div className="ppx-error">{String((q.error as Error)?.message || q.error)}</div>}
        {a && (
          <>
            <div className="ppx-drawer-section">
              <div className="ppx-drawer-label" style={{ color: cat?.color }}>
                Exact input (arguments)
              </div>
              <JsonBlock value={a.arguments} maxHeight={260} />
            </div>
            <div className="ppx-drawer-section">
              <div className="ppx-drawer-label">Exact output</div>
              {a.outputText ? <pre className="ppx-json">{a.outputText}</pre> : null}
              {a.error && <div className="ppx-error">{String(a.error)}</div>}
              <JsonBlock value={a.result} maxHeight={420} />
            </div>
          </>
        )}
      </aside>
    </div>
  );
}

/* ------------------------------------------------------------------ run detail */
function RunDetail({
  runId,
  onBack,
  notify,
}: {
  runId: string;
  onBack: () => void;
  notify: (m: string, bad?: boolean) => void;
}) {
  const qc = useQueryClient();
  const [selTarget, setSelTarget] = useState<string | null>(null);
  const [selAgent, setSelAgent] = useState<string | null>(null);
  const [actionId, setActionId] = useState<number | null>(null);
  const [stopping, setStopping] = useState(false);
  const [resuming, setResuming] = useState(false);

  const traceQ = useQuery({
    queryKey: ["rt-trace", runId],
    queryFn: () => rt<any>(`/api/runs/${encodeURIComponent(runId)}/trace`),
    refetchInterval: (query: any) => {
      const st = (query?.state?.data as any)?.run?.status;
      return st === "running" || st === "queued" ? 2000 : 8000;
    },
  });

  const trace = traceQ.data;
  const run = trace?.run;
  const st = normRunStatus(run?.status);
  const terminal = isTerminal(st);

  const reportQ = useQuery({
    queryKey: ["rt-report", runId],
    queryFn: () => rt<any>(`/api/runs/${encodeURIComponent(runId)}/report?format=json`),
    enabled: !!runId && terminal,
    retry: false,
    refetchInterval: terminal ? 15000 : false,
  });

  const runTargets: any[] = trace?.run?.targets || [];
  const targetIds = useMemo(() => runTargets.map((t: any) => String(t.targetId)), [runTargets]);
  const targetKey = targetIds.join("|");

  useEffect(() => {
    setSelTarget(null);
    setSelAgent(null);
    setActionId(null);
  }, [runId]);

  useEffect(() => {
    if (!targetIds.length) {
      if (selTarget) setSelTarget(null);
      return;
    }
    if (!selTarget || !targetIds.includes(selTarget)) setSelTarget(targetIds[0]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [targetKey, selTarget]);

  const agents: any[] = trace?.agents || [];
  const actions: any[] = trace?.actions || [];
  const findings: any[] = trace?.findings || [];
  const leads: any[] = trace?.leads || [];
  const observations: any[] = trace?.observations || [];
  const leadsShown = selTarget ? leads.filter((l: any) => String(l.targetId) === selTarget) : leads;
  const observationsShown = selTarget
    ? observations.filter((o: any) => String(o.targetId) === selTarget)
    : observations;
  const leadStatusCounts = leadsShown.reduce((acc: Record<string, number>, l: any) => {
    const k = String(l.status || "open");
    acc[k] = (acc[k] || 0) + 1;
    return acc;
  }, {});

  const agentById = useMemo(() => new Map<string, any>(agents.map((a: any) => [String(a.id), a])), [agents]);
  const mcpCount = actions.filter((a: any) => a.tool === "mcp.call").length;
  const sandboxCount = actions.filter((a: any) => a.tool === "sandbox.exec").length;
  const agentsFor = useMemo(
    () => (selTarget ? agents.filter((a: any) => String(a.targetId) === selTarget) : agents),
    [agents, selTarget],
  );
  const activeAgent = selAgent && agentsFor.some((a: any) => String(a.id) === selAgent) ? selAgent : null;
  const agentsShown = useMemo(
    () => (activeAgent ? agentsFor.filter((a: any) => String(a.id) === activeAgent) : agentsFor),
    [agentsFor, activeAgent],
  );
  const actionsForAgent = (agentId: string) => actions
    .filter((a: any) => String(a.agentId || "") === agentId)
    .sort((a: any, b: any) => Number(a.id) - Number(b.id));
  const agentProgress = (agentId: string) => {
    const own = actionsForAgent(agentId);
    const steps = own
      .filter((a: any) => a.tool === "agent.step")
      .map((a: any) => {
        const ar = a.arguments || {};
        const r = a.result || {};
        return {
          id: a.id, step: ar.step ?? r.step, finalize: !!ar.finalize,
          thought: String(ar.thought || ""), summary: String(ar.summary || r.summary || ""),
          done: !!(ar.done ?? r.done), ok: !!a.ok,
          spawnCount: Number(r.spawnCount ?? 0), mcpCount: Number(r.mcpCount ?? 0),
          sandboxCount: Number(r.sandboxCount ?? 0), findingCount: Number(r.findingCount ?? 0),
          leadCount: Number(r.leadCount ?? 0),
        };
      });
    const last = steps[steps.length - 1] || null;
    const meaningful = own.filter((a: any) => [
      "sandbox.exec", "mcp.call", "skill.call", "lead.action", "finding.record", "agent.message",
    ].includes(String(a.tool || "")));
    const lastTool = meaningful[meaningful.length - 1]
      || own.filter((a: any) => a.tool !== "agent.step").slice(-1)[0] || null;
    return { steps, last, lastTool };
  };
  const toolsData: any = trace?.tools || {};
  const toolsSummary: any = toolsData.summary || {};
  const toolsInventory: any = toolsData.inventory || {};
  const preflightActions = actions.filter(
    (a: any) => !a.agentId && (!selTarget || String(a.targetId) === selTarget),
  );
  const selectedActions = activeAgent
    ? actions.filter((a: any) => String(a.agentId || "") === activeAgent)
    : actions.filter(
        (a: any) =>
          (!selTarget || String(a.targetId) === selTarget) &&
          (!a.agentId || agentsShown.some((ag: any) => String(ag.id) === String(a.agentId))),
      );

  const report = reportQ.data;
  const reportAvailable = !!report?.available && !!report?.report;
  const reportBase = `${REDTEAM_BASE}/api/runs/${encodeURIComponent(runId)}/report`;
  const priorContextCount = runTargets.reduce(
    (n: number, t: any) => n + Number(t.summary?.priorRunCount ?? 0),
    0,
  );
  const priorContextIds = runTargets.flatMap((t: any) =>
    Array.isArray(t.summary?.priorRunIds) ? t.summary.priorRunIds : [],
  );
  const runLlmUsage = run?.llmUsage || null;
  const runLlmSourceLabel =
    runLlmUsage?.costSource === "vendor_api" ? "vendor API"
      : runLlmUsage?.costSource === "estimated" ? "estimated"
        : runLlmUsage?.costSource === "mixed" ? "vendor API + estimated"
          : runLlmUsage?.costSource === "local" ? "local"
            : runLlmUsage?.costSource === "tokens_only" ? "tokens only"
              : "";

  async function stopRun() {
    if (run?.stopRequested) return;
    setStopping(true);
    try {
      const res: any = await rtPost<any>(`/api/runs/${encodeURIComponent(runId)}/stop`, {});
      notify(res?.message || "Stop requested.");
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["rt-trace", runId] }),
        qc.invalidateQueries({ queryKey: ["rt-runs"] }),
        qc.invalidateQueries({ queryKey: ["rt-status"] }),
      ]);
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setStopping(false);
    }
  }

  async function resumeRun() {
    setResuming(true);
    try {
      const res: any = await rtPost<any>(`/api/runs/${encodeURIComponent(runId)}/resume`, {});
      notify("Run resumed — continuing the same run.");
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["rt-trace", runId] }),
        qc.invalidateQueries({ queryKey: ["rt-report", runId] }),
        qc.invalidateQueries({ queryKey: ["rt-runs"] }),
        qc.invalidateQueries({ queryKey: ["rt-status"] }),
      ]);
      void res;
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setResuming(false);
    }
  }

  const hasIncompleteTargets = runTargets.some((t: any) => normRunStatus(t.status) !== "completed");
  const canResume = terminal && (st === "failed" || st === "stopped" || hasIncompleteTargets);

  return (
    <div className="ppx-run-detail">
      <div className="ppx-row-between">
        <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={onBack}>
          <ArrowLeft size={13} /> All runs
        </button>
        <button
          type="button"
          className="pp-btn pp-btn-ghost pp-btn-sm"
          onClick={() => {
            void qc.invalidateQueries({ queryKey: ["rt-trace", runId] });
            void qc.invalidateQueries({ queryKey: ["rt-report", runId] });
          }}
        >
          <RefreshCw size={12} /> Refresh
        </button>
      </div>

      {traceQ.error && (
        <div className="ppx-panel ppx-error">{String((traceQ.error as Error)?.message || traceQ.error)}</div>
      )}

      {run && (
        <div className="ppx-panel ppx-run-head">
          <div className="ppx-run-head-main">
            <div className="ppx-row" style={{ gap: "0.5rem", flexWrap: "wrap", alignItems: "center" }}>
              <span className="ppx-run-id">{run.id}</span>
              <StatusPill status={st} />
              {run.program && (
                <span className="ppx-pill" title="Targets in this run share program knowledge and sequential continuation">
                  program {run.program}
                </span>
              )}
              <span className="ppx-muted">
                {fmtWhen(run.startedAt || run.createdAt)} →{" "}
                {run.finishedAt ? fmtWhen(run.finishedAt) : st === "running" || st === "queued" ? "in progress" : "—"} ·{" "}
                {fmtDur(run.durationMs)}
              </span>
            </div>
            <p className="ppx-run-goal">{run.goal || "Full-spectrum red-team run"}</p>
            <div className="ppx-run-stats">
              <span>
                <b>{runTargets.length}</b> target(s)
              </span>
              <span>
                <b>{fmtNum(agents.length)}</b> agent(s) · <b>{fmtNum(agents.filter((a: any) => a.parentId).length)}</b> spawned
              </span>
              <span>
                <b>{fmtNum(findings.length)}</b> finding(s) in this run
              </span>
              <span>
                <b>{fmtNum(run.newFindings ?? 0)}</b> new
              </span>
              <span>
                <b>{fmtNum(run.requests ?? 0)}</b> tool call(s)
              </span>
              {Number(run.attempt ?? 1) > 1 && (
                <span title={`Run resumed ${fmtNum(run.resumeCount ?? 0)} time(s)`}>
                  <b>{fmtNum(run.attempt)}</b> attempt
                </span>
              )}
              {runLlmUsage && Number(runLlmUsage.calls || 0) > 0 && (
                <>
                  <span
                    title={`LLM tokens: ${fmtNum(runLlmUsage.promptTokens)} in · ${fmtNum(runLlmUsage.completionTokens)} out · ${fmtNum(runLlmUsage.totalTokens)} total across ${fmtNum(runLlmUsage.calls)} call(s)${runLlmSourceLabel ? ` · ${runLlmSourceLabel}` : ""}`}
                  >
                    <b>{fmtUsd(runLlmUsage.costUsd)}</b> LLM cost
                    {runLlmSourceLabel ? ` (${runLlmSourceLabel})` : ""}
                  </span>
                  <span>
                    <b>{fmtNum(runLlmUsage.totalTokens)}</b> LLM tokens
                  </span>
                </>
              )}
              {priorContextCount > 0 && (
                <span title={`Previous run context loaded: ${priorContextIds.join(", ") || "earlier runs"}`}>
                  <b>{fmtNum(priorContextCount)}</b> prior run context
                </span>
              )}
            </div>
            {run.error && <div className="ppx-error">{run.error}</div>}
            {Array.isArray(run.summary?.coverageWarnings) && run.summary.coverageWarnings.length > 0 && (
              <div className="ppx-warning">
                Partial coverage:{" "}
                {run.summary.coverageWarnings
                  .map((w: any) => String(w?.warning || "").trim())
                  .filter(Boolean)
                  .join(" · ")}
              </div>
            )}
          </div>
          <div
            className="ppx-run-cost"
            title="Agent tool executions — MCP tool-enforcer calls plus Docker sandbox commands"
          >
            <span className="ppx-kicker">Tool calls</span>
            <b className="ppx-run-cost-amount">{fmtNum(run.requests ?? 0)}</b>
            <span className="ppx-run-cost-sub">
              {mcpCount} MCP · {sandboxCount} sandbox ·{" "}
              {run.summary?.sandboxBackend ? `sandbox: ${run.summary.sandboxBackend} · ` : ""}
              {run.summary?.llm?.model ? `${run.summary.llm.provider} · ${run.summary.llm.model}` : "live LLM"}
            </span>
          </div>
          <div className="ppx-run-head-actions">
            {(st === "running" || st === "queued") && (
              <button
                type="button"
                className="pp-btn pp-btn-ghost pp-btn-sm"
                disabled={stopping || Boolean(run.stopRequested)}
                onClick={() => void stopRun()}
                title={run.stopRequested
                  ? "Stop requested — cancelling the current call"
                  : "Stop the active run — cancels the in-flight LLM/tool call"}
              >
                <X size={12} /> {(stopping || run.stopRequested) ? "Stopping…" : "Stop run"}
              </button>
            )}
            {canResume && (
              <button
                type="button"
                className="pp-btn pp-btn-sm"
                disabled={resuming}
                onClick={() => void resumeRun()}
                title="Continue this same run from its failed or stopped targets, keeping all prior trace data"
              >
                <RotateCcw size={12} /> {resuming ? "Resuming…" : "Resume run"}
              </button>
            )}
            {terminal && reportAvailable && (
              <>
                <a className="pp-btn pp-btn-ghost pp-btn-sm" href={`${reportBase}?format=html&download=1`}>
                  <Download size={12} /> Export HTML
                </a>
                <a className="pp-btn pp-btn-ghost pp-btn-sm" href={`${reportBase}?format=md&download=1`}>
                  <Download size={12} /> Export Markdown
                </a>
              </>
            )}
          </div>
        </div>
      )}

      {run && (
        <CollapsiblePanel
          collapseKey={`run:${runId}:report:v2`}
          panelClass="ppx-panel ppx-report-panel"
          icon={<FileText size={15} />}
          title="Report"
          subtitle="Agent-authored narrative + factual trace · human-readable, no raw logs"
          defaultCollapsed
        >
          {!terminal ? (
            <div className="ppx-muted">
              {st === "running" || st === "queued"
                ? "The report is generated automatically from the LLM narrative and the recorded trace when the run finishes."
                : "No report is available for this run."}
            </div>
          ) : reportQ.isLoading ? (
            <div className="ppx-muted">Loading report…</div>
          ) : reportAvailable ? (
            <div className="ppx-report">
              <div className="ppx-report-title">{report.report.title}</div>
              <div className="ppx-report-meta">
                Generated by{" "}
                {report.report.source === "llm-engine"
                  ? "the live LLM engine"
                  : report.report.source || "the engine"}{" "}
                · {fmtWhen(report.report.generatedAt)}
                {report.report.meta?.agentCount != null
                  ? ` · ${report.report.meta.agentCount} agent(s) · ${report.report.meta.spawnedAgentCount ?? 0} spawned`
                  : ""}
                {report.report.meta?.mcpCalls != null
                  ? ` · ${report.report.meta.mcpCalls} MCP · ${report.report.meta.sandboxCommands ?? 0} sandbox`
                  : ""}
                {report.report.meta?.llm?.model ? ` · ${report.report.meta.llm.provider} · ${report.report.meta.llm.model}` : ""}
                {report.report.meta?.llm?.usage?.totalTokens != null
                  ? ` · ${fmtNum(report.report.meta.llm.usage.totalTokens)} tokens`
                  : ""}
                {report.report.meta?.llm?.cost?.costUsd != null
                  ? ` · ${fmtUsd(report.report.meta.llm.cost.costUsd)} (${report.report.meta.llm.cost.costSource || "reported"})`
                  : ""}
              </div>
              {report.report.meta?.reportError && (
                <div className="ppx-error">
                  LLM report narrative unavailable: {String(report.report.meta.reportError)}
                </div>
              )}
              <div className="rt-report-links">
                <a className="ppx-link" href={`${reportBase}?format=md`} target="_blank" rel="noreferrer">
                  Open Markdown
                </a>
                <a className="ppx-link" href={`${reportBase}?format=html`} target="_blank" rel="noreferrer">
                  Open HTML
                </a>
                <span className="ppx-muted ppx-small">·</span>
                <a className="pp-btn pp-btn-ghost pp-btn-sm" href={`${reportBase}?format=md&download=1`}>
                  <Download size={12} /> MD
                </a>
                <a className="pp-btn pp-btn-ghost pp-btn-sm" href={`${reportBase}?format=html&download=1`}>
                  <Download size={12} /> HTML
                </a>
              </div>
              {(report.report.sections || []).map((s: any, i: number) => (
                <section key={s.id || i} className="ppx-report-section">
                  <h4>{s.title}</h4>
                  <MarkdownBody text={s.body || ""} />
                </section>
              ))}
            </div>
          ) : (
            <div className="ppx-muted">
              No report is stored for this run
              {reportQ.error ? ` (${String((reportQ.error as Error)?.message || reportQ.error)})` : ""}.
            </div>
          )}
        </CollapsiblePanel>
      )}

      {trace && (
        <CollapsiblePanel
          collapseKey={`run:${runId}:findings`}
          panelClass="ppx-panel"
          icon={<FileText size={15} />}
          title="Findings in this run"
          subtitle={
            <>
              {findings.length} recorded · {findings.filter((f: any) => f.isNew).length} new
            </>
          }
        >
          {!findings.length ? (
            <div className="ppx-muted">No findings were recorded by this run.</div>
          ) : (
            <div className="pp-table-wrap pm2-scroll" style={{ maxHeight: 420 }}>
              <table className="pm2-table">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>Target</th>
                    <th>Status</th>
                    <th>Run</th>
                  </tr>
                </thead>
                <tbody>
                  {findings.map((f: any) => (
                    <tr key={f.id}>
                      <td>
                        <SevPill severity={f.severity} />
                      </td>
                      <td>
                        <b>{shortText(f.title || "", 110)}</b>
                        <div className="pm2-muted pm2-mono">{f.id}</div>
                      </td>
                      <td className="pm2-mono">{f.targetId}</td>
                      <td>
                        <StatusPill status={f.status} />
                      </td>
                      <td>
                        {f.isNew ? (
                          <span className="ppx-pill ppx-st-ok">new</span>
                        ) : (
                          <span className="ppx-pill ppx-st-muted">seen before</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CollapsiblePanel>
      )}

      {trace && (
        <CollapsiblePanel
          collapseKey={`run:${runId}:agent-activity`}
          panelClass="ppx-panel"
          icon={<Bot size={15} />}
          title="Agent activity — what each agent is trying to do"
          subtitle={
            <>
              {agentsFor.length} agent(s) · live objective, latest thought, last tool and reasoning timeline
              {selTarget ? ` · ${selTarget}` : ""}
            </>
          }
        >
          {!agentsFor.length ? (
            <div className="ppx-muted">No agents recorded for this run yet.</div>
          ) : (
            <div className="ppx-results-list">
              {agentsFor.map((a: any) => {
                const parent = a.parentId ? agentById.get(String(a.parentId)) : null;
                const prog = agentProgress(String(a.id));
                const last = prog.last;
                const focus = last ? (last.thought || last.summary) : "";
                const active = a.status === "running" || a.status === "queued";
                const recent = [...prog.steps].reverse().slice(0, 10);
                const lt = prog.lastTool;
                return (
                  <div className="ppx-result-card" key={a.id}>
                    <div className="ppx-result-head">
                      <b className="ppx-agent-role">
                        <Bot size={13} /> {a.name}
                        <span className="ppx-muted"> · {a.role}</span>
                      </b>
                      <StatusPill status={a.status} />
                      <span className="ppx-muted ppx-small">
                        {parent ? `by ${parent.name}` : "root orchestrator"} · {fmtNum(a.steps)} step(s) ·{" "}
                        {fmtNum(a.requests)} tool(s) · {fmtDur(a.durationMs)}
                        {last?.step != null ? ` · latest step ${last.step}${last.finalize ? " (finalize)" : ""}` : ""}
                      </span>
                    </div>
                    <div className="ppx-result-block">
                      <div className="ppx-drawer-label">Objective</div>
                      <div className="ppx-result-output">{a.objective || "—"}</div>
                    </div>
                    <div className="ppx-result-block">
                      <div className="ppx-drawer-label">
                        {active ? "Currently working on / latest thought" : "Latest thought / outcome"}
                      </div>
                      <div className="ppx-result-output" style={{ whiteSpace: "pre-wrap" }}>
                        {focus || (active
                          ? "Waiting for the next LLM step…"
                          : "No step thought recorded for this agent.")}
                      </div>
                    </div>
                    {last?.summary && last.thought && last.summary !== last.thought && (
                      <div className="ppx-result-block">
                        <div className="ppx-drawer-label">Latest step summary</div>
                        <div className="ppx-result-output">{last.summary}</div>
                      </div>
                    )}
                    {lt && (
                      <div className="ppx-result-block">
                        <div className="ppx-drawer-label">Last tool action</div>
                        <div className="ppx-result-output">
                          <span className="ppx-mono">{lt.tool}</span> · {actionArg(String(lt.tool || ""), lt.arguments || {})}
                          {" → "}
                          <span className={lt.ok ? "ppx-tool-ok" : "ppx-tool-fail"}>
                            {lt.ok ? "ok" : "failed"} · {actionResultText(lt)}
                          </span>
                        </div>
                      </div>
                    )}
                    {a.error && <div className="ppx-error">{String(a.error)}</div>}
                    {recent.length > 0 && (
                      <details>
                        <summary className="ppx-small ppx-muted" style={{ cursor: "pointer" }}>
                          Recent thoughts / step timeline ({prog.steps.length} step(s); showing latest {recent.length})
                        </summary>
                        <div style={{ marginTop: 6 }}>
                          {recent.map((st: any) => (
                            <div className="ppx-result-delegation" key={st.id}>
                              <div className="ppx-result-head" style={{ marginBottom: 2 }}>
                                <b>Step {st.step ?? "?"}{st.finalize ? " · finalize" : ""}</b>
                                <span className="ppx-muted ppx-small">
                                  spawn {st.spawnCount} · mcp {st.mcpCount} · sandbox {st.sandboxCount} · findings {st.findingCount} · leads {st.leadCount}
                                  {st.done ? " · done" : ""}
                                </span>
                              </div>
                              {st.thought && <div className="ppx-result-output">{st.thought}</div>}
                              {st.summary && (
                                <div className="ppx-small ppx-muted" style={{ marginTop: 3 }}>
                                  Summary: {st.summary}
                                </div>
                              )}
                            </div>
                          ))}
                        </div>
                      </details>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </CollapsiblePanel>
      )}

      {trace && (
        <CollapsiblePanel
          collapseKey={`run:${runId}:tools`}
          panelClass="ppx-panel"
          icon={<Terminal size={15} />}
          title="Tools installed & used"
          subtitle={
            <>
              {fmtNum(toolsSummary.distinctToolsUsed ?? 0)} tool(s) used ·{" "}
              {fmtNum(toolsSummary.availableToolCount ?? 0)} available ·{" "}
              {fmtNum(toolsSummary.installedCommands ?? 0)} install command(s) ·{" "}
              {fmtNum(toolsSummary.mcpCalls ?? 0)} MCP call(s)
            </>
          }
        >
          <div className="pp-subhead">Sandbox inventory discovered for this run</div>
          {!Array.isArray(toolsInventory.targets) || !toolsInventory.targets.length ? (
            <div className="ppx-muted">No sandbox inventory was recorded for this run (older run or sandbox never started).</div>
          ) : (
            (toolsInventory.targets || []).map((inv: any) => (
              <div key={inv.targetId || "target"} className="ppx-result-block">
                <div className="ppx-result-head" style={{ marginBottom: 4 }}>
                  <b className="ppx-mono">{inv.targetId || "—"}</b>
                  <span className="ppx-muted ppx-small">
                    {inv.availableTools?.length ?? 0} tool(s) · {inv.wordlists?.length ?? 0} wordlist(s) · nuclei templates:{" "}
                    {inv.nucleiTemplates ? "yes" : "no"}
                  </span>
                </div>
                {(inv.availableTools || []).length > 0 ? (
                  <div className="ppx-row" style={{ gap: "0.3rem", flexWrap: "wrap" }}>
                    {(inv.availableTools || []).map((t: string) => (
                      <span key={t} className="ppx-pill ppx-st-muted ppx-mono">{t}</span>
                    ))}
                  </div>
                ) : (
                  <div className="ppx-muted ppx-small">No tools reported by the inventory probe.</div>
                )}
                {(inv.wordlists || []).length > 0 && (
                  <div className="ppx-muted ppx-small" style={{ marginTop: 4 }}>
                    Wordlists: <span className="ppx-mono">{inv.wordlists.join(", ")}</span>
                  </div>
                )}
                {inv.probeNote && <div className="ppx-muted ppx-small">Probe note: {inv.probeNote}</div>}
              </div>
            ))
          )}

          <div className="pp-subhead" style={{ marginTop: 12 }}>
            Tools actually used in sandbox commands
          </div>
          {(toolsData.usedTools || []).length === 0 ? (
            <div className="ppx-muted">No known security/recon tools were executed in sandbox commands.</div>
          ) : (
            <div className="pp-table-wrap pm2-scroll" style={{ maxHeight: 360 }}>
              <table className="pm2-table">
                <thead>
                  <tr>
                    <th>Tool</th>
                    <th>Commands</th>
                    <th>Agents</th>
                    <th>Example command / outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {(toolsData.usedTools || []).map((t: any) => {
                    const sample = (t.samples || [])[0];
                    return (
                      <tr key={t.tool}>
                        <td className="pm2-mono"><b>{t.tool}</b></td>
                        <td>{fmtNum(t.count)}</td>
                        <td className="ppx-small">{(t.agents || []).join(", ") || "—"}</td>
                        <td>
                          {sample ? (
                            <>
                              <div className="pm2-mono ppx-small" style={{ whiteSpace: "pre-wrap" }}>
                                {shortText(sample.command || "", 220)}
                              </div>
                              <div className="pm2-muted ppx-small">
                                {sample.agentName || "—"}
                                {sample.step != null ? ` · step ${sample.step}` : ""} ·{" "}
                                {sample.ok ? "ok" : "failed"}
                                {sample.exitCode != null ? ` · exit ${sample.exitCode}` : ""}
                                {sample.actionId != null && (
                                  <>
                                    {" · "}
                                    <button
                                      type="button"
                                      className="ppx-link"
                                      style={{ background: "none", border: 0, padding: 0, cursor: "pointer" }}
                                      onClick={() => setActionId(Number(sample.actionId))}
                                    >
                                      open action
                                    </button>
                                  </>
                                )}
                              </div>
                            </>
                          ) : "—"}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          {(toolsData.checkedTools || []).length > 0 && (
            <div className="ppx-muted ppx-small" style={{ marginTop: 6 }}>
              Availability checks only (not executed as scans):{" "}
              {(toolsData.checkedTools || []).map((t: any) => t.tool).join(", ")}
            </div>
          )}

          {(toolsData.mcpTools || []).length > 0 && (
            <>
              <div className="pp-subhead" style={{ marginTop: 12 }}>MCP tools called</div>
              <div className="pp-table-wrap pm2-scroll" style={{ maxHeight: 300 }}>
                <table className="pm2-table">
                  <thead>
                    <tr>
                      <th>Server / tool</th>
                      <th>Calls</th>
                      <th>Agents</th>
                      <th>Last result preview</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(toolsData.mcpTools || []).map((m: any) => {
                      const sample = (m.samples || [])[(m.samples || []).length - 1];
                      return (
                        <tr key={`${m.server}:${m.tool}`}>
                          <td className="pm2-mono">
                            <b>{m.tool}</b>
                            <div className="pm2-muted ppx-small">{m.server}</div>
                          </td>
                          <td>{fmtNum(m.count)} ({fmtNum(m.okCount)} ok)</td>
                          <td className="ppx-small">{(m.agents || []).join(", ") || "—"}</td>
                          <td className="ppx-small" style={{ whiteSpace: "pre-wrap" }}>
                            {shortText(sample?.resultPreview || sample?.arguments || "—", 200)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {(toolsData.skills || []).length > 0 && (
            <>
              <div className="pp-subhead" style={{ marginTop: 12 }}>Skills searched / loaded</div>
              <div className="ppx-row" style={{ gap: "0.35rem", flexWrap: "wrap" }}>
                {(toolsData.skills || []).map((sk: any) => (
                  <span key={`${sk.action}:${sk.id}:${sk.input}`} className="ppx-pill ppx-st-muted">
                    {sk.action} · <span className="ppx-mono">{sk.id || sk.input || "—"}</span>
                    {sk.count > 1 ? ` ×${sk.count}` : ""}
                    {sk.agents?.length ? ` · ${sk.agents.join(", ")}` : ""}
                  </span>
                ))}
              </div>
            </>
          )}

          <div className="pp-subhead" style={{ marginTop: 12 }}>Installed during this run</div>
          {(toolsData.installedDuringRun || []).length === 0 ? (
            <div className="ppx-muted ppx-small">
              No package-install commands were recorded in sandbox commands. Tools installed ad-hoc inside a
              sandbox container are removed with that container when the target finishes.
            </div>
          ) : (
            <div className="pp-table-wrap pm2-scroll" style={{ maxHeight: 260 }}>
              <table className="pm2-table">
                <thead>
                  <tr>
                    <th>Agent / step</th>
                    <th>Packages</th>
                    <th>Command</th>
                    <th>Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {(toolsData.installedDuringRun || []).map((ins: any) => (
                    <tr key={ins.actionId ?? `${ins.agentName}-${ins.step}-${ins.command}`}>
                      <td>
                        {ins.agentName || "—"}
                        <div className="pm2-muted ppx-small">step {ins.step ?? "—"} · {fmtWhen(ins.createdAt)}</div>
                      </td>
                      <td className="pm2-mono ppx-small">{(ins.packages || []).join(", ") || "—"}</td>
                      <td className="pm2-mono ppx-small" style={{ whiteSpace: "pre-wrap" }}>
                        {shortText(ins.command || "", 220)}
                      </td>
                      <td>
                        <span className={`ppx-pill ${ins.ok ? "ppx-st-ok" : "ppx-st-bad"}`}>
                          {ins.ok ? "ok" : `failed${ins.exitCode != null ? ` ${ins.exitCode}` : ""}`}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CollapsiblePanel>
      )}

      {trace && (
        <CollapsiblePanel
          collapseKey={`run:${runId}:leads`}
          panelClass="ppx-panel"
          icon={<GitBranch size={15} />}
          title="Leads & observations"
          subtitle={
            <>
              {leadsShown.length} lead(s) · {observationsShown.length} neutral observation(s)
              {selTarget ? ` · ${selTarget}` : ""}
            </>
          }
        >
          <div className="ppx-muted ppx-small" style={{ marginBottom: 8 }}>
            Dynamic agent-authored hypotheses and neutral measurement cards from real MCP/sandbox tool
            outputs. Candidates are promoted only after independent verification; remaining coverage gaps
            trigger another autonomous attack wave of the root team until proven covered.
          </div>
          {Object.keys(leadStatusCounts).length > 0 && (
            <div className="ppx-row" style={{ gap: "0.4rem", flexWrap: "wrap", marginBottom: 10 }}>
              {Object.entries(leadStatusCounts).map(([st, n]) => (
                <span key={st} className="ppx-row" style={{ gap: "0.3rem", alignItems: "center" }}>
                  <StatusPill status={st} />
                  <span className="ppx-muted ppx-small">{n}</span>
                </span>
              ))}
            </div>
          )}
          <div className="pp-subhead">Dynamic leads board</div>
          {!leadsShown.length ? (
            <div className="ppx-muted">No leads were recorded{selTarget ? ` for ${selTarget}` : ""} in this run.</div>
          ) : (
            <div className="pp-table-wrap pm2-scroll" style={{ maxHeight: 420 }}>
              <table className="pm2-table">
                <thead>
                  <tr>
                    <th>Status</th>
                    <th>Lead / hypothesis</th>
                    <th>Evidence / next step</th>
                    <th>Agent / verifier</th>
                    <th>Target</th>
                    <th>Updated</th>
                  </tr>
                </thead>
                <tbody>
                  {leadsShown.map((l: any) => (
                    <tr key={l.id}>
                      <td>
                        <StatusPill status={l.status} />
                        <div className="pm2-muted pm2-mono">{l.id}</div>
                      </td>
                      <td>
                        <b>{shortText(l.title || "Untitled lead", 120)}</b>
                        {l.hypothesis && (
                          <div className="pm2-muted" style={{ whiteSpace: "pre-wrap" }}>
                            {shortText(l.hypothesis, 260)}
                          </div>
                        )}
                        {l.confidence && <div className="pm2-muted pm2-mono">confidence {l.confidence}</div>}
                      </td>
                      <td>
                        <div style={{ whiteSpace: "pre-wrap" }}>{shortText(l.evidence || "—", 280)}</div>
                        {l.nextStep && (
                          <div className="pm2-muted">next: {shortText(l.nextStep, 180)}</div>
                        )}
                        {l.findingId && <div className="pm2-mono">finding {l.findingId}</div>}
                      </td>
                      <td>
                        <div>{l.agentName || "—"}</div>
                        {l.verifiedBy && (
                          <div className="pm2-muted">verified by {shortText(l.verifiedBy, 100)}</div>
                        )}
                      </td>
                      <td className="pm2-mono">{l.targetId || "—"}</td>
                      <td className="pm2-muted">{fmtWhen(l.updatedAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="pp-subhead" style={{ marginTop: 14 }}>
            Recent neutral observations
          </div>
          {!observationsShown.length ? (
            <div className="ppx-muted">No neutral observations were recorded{selTarget ? ` for ${selTarget}` : ""} in this run.</div>
          ) : (
            <div className="pp-table-wrap pm2-scroll" style={{ maxHeight: 360 }}>
              <table className="pm2-table">
                <thead>
                  <tr>
                    <th>Tool</th>
                    <th>Outcome</th>
                    <th>Summary / input</th>
                    <th>Output preview</th>
                    <th>Agent / step</th>
                    <th>Target</th>
                  </tr>
                </thead>
                <tbody>
                  {observationsShown.slice(0, 120).map((o: any) => (
                    <tr key={o.id}>
                      <td className="pm2-mono">{o.tool || "—"}</td>
                      <td>
                        <span className={`ppx-pill ${o.ok ? "ppx-st-ok" : "ppx-st-bad"}`}>
                          {o.ok ? "ok" : `error${o.exitCode != null ? ` ${o.exitCode}` : ""}`}
                        </span>
                        <div className="pm2-muted pm2-mono">{o.outputHash ? String(o.outputHash).slice(0, 12) : ""}</div>
                      </td>
                      <td>
                        <div>{shortText(o.summary || "—", 180)}</div>
                        {o.inputPreview && (
                          <div className="pm2-muted pm2-mono">{shortText(o.inputPreview, 160)}</div>
                        )}
                      </td>
                      <td className="pm2-mono" style={{ whiteSpace: "pre-wrap" }}>
                        {shortText(o.outputPreview || "—", 220)}
                      </td>
                      <td>
                        <span className="pm2-mono">{shortText(o.agentId || "—", 18)}</span>
                        <div className="pm2-muted">step {o.step ?? "—"}</div>
                      </td>
                      <td className="pm2-mono">{o.targetId || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {observationsShown.length > 120 && (
            <div className="ppx-muted ppx-small" style={{ marginTop: 6 }}>
              Showing the 120 most recent of {observationsShown.length} observation(s).
            </div>
          )}
        </CollapsiblePanel>
      )}

      {trace && (
        <div className="ppx-run-body">
          <CollapsiblePanel
            collapseKey={`run:${runId}:team`}
            panelClass="ppx-panel ppx-team-panel"
            icon={<Bot size={15} />}
            title="Targets & agents"
            subtitle="Click a target or agent to filter the action timeline"
          >
            {runTargets.length > 1 && (
              <div className="rt-run-target-pick" role="group" aria-label="Run targets">
                {runTargets.map((t: any) => (
                  <button
                    key={t.targetId}
                    type="button"
                    className={`pm2-chipbtn${selTarget === t.targetId ? " active" : ""}`}
                    aria-pressed={selTarget === t.targetId}
                    onClick={() => {
                      setSelTarget(String(t.targetId));
                      setSelAgent(null);
                      setActionId(null);
                    }}
                  >
                    {t.targetId}
                  </button>
                ))}
              </div>
            )}
            <div className="ppx-team">
              {runTargets.map((t: any) => {
                const tst = normRunStatus(t.status);
                const sum = t.summary || {};
                return (
                  <button
                    key={t.targetId}
                    type="button"
                    className={`ppx-agent-card${selTarget === t.targetId ? " active" : ""}`}
                    onClick={() => {
                      setSelTarget(String(t.targetId));
                      setSelAgent(null);
                      setActionId(null);
                    }}
                  >
                    <div className="ppx-agent-top">
                      <span className="ppx-agent-role">
                        <Bot size={13} /> {t.targetId}
                      </span>
                      <StatusPill status={tst} />
                    </div>
                    <div className="ppx-agent-meta">
                      {sum.runNumber ? <span>run #{sum.runNumber}</span> : null}
                      <span>{fmtNum(sum.agentCount ?? 0)} agent(s)</span>
                      <span>{fmtNum(t.requests ?? 0)} tools</span>
                      <span>{fmtNum(t.findings ?? 0)} findings</span>
                      <span>{fmtNum(t.newFindings ?? 0)} new</span>
                      <span>{fmtDur(t.durationMs)}</span>
                      {Number(sum.priorRunCount ?? 0) > 0 && (
                        <span title={`Context from: ${(sum.priorRunIds || []).join(", ")}`}>
                          {fmtNum(sum.priorRunCount)} prior run(s) in context
                        </span>
                      )}
                    </div>
                    <div className="ppx-agent-parent">{t.url || t.host || sum.url || sum.host || "—"}</div>
                    {t.program && (
                      <div className="ppx-muted ppx-small">Program: {t.program}</div>
                    )}
                    {sum.coverageAcknowledgement && Number(sum.coverageAcknowledgement.total || 0) > 0 && (
                      <div className="ppx-muted ppx-small">
                        Coverage gaps acknowledged (NOT marked covered):{" "}
                        {fmtNum(sum.coverageAcknowledgement.total)} ·{" "}
                        {Object.entries(sum.coverageAcknowledgement.byCategory || {})
                          .map(([k, v]) => `${k} ${v}`)
                          .join(", ")}
                      </div>
                    )}
                    {sum.error && <div className="ppx-error">{String(sum.error)}</div>}
                    {t.configured === false && (
                      <div className="ppx-agent-parent">removed from configuration after this run</div>
                    )}
                  </button>
                );
              })}
              {!runTargets.length && <div className="ppx-muted">No targets recorded for this run.</div>}
            </div>
            <div className="pp-subhead">
              Agents{selTarget ? ` · ${selTarget}` : ""} · {agentsFor.length} created ·{" "}
              {agentsFor.filter((a: any) => a.parentId).length} spawned
            </div>
            <div className="ppx-team">
              {agentsFor.map((a: any) => {
                const parent = a.parentId ? agentById.get(String(a.parentId)) : null;
                const selected = activeAgent === String(a.id);
                return (
                  <button
                    key={a.id}
                    type="button"
                    className={`ppx-agent-card${selected ? " active" : ""}`}
                    style={{ marginLeft: Math.min(Number(a.depth) || 0, 4) * 12 }}
                    onClick={() => {
                      setSelAgent(selected ? null : String(a.id));
                      setActionId(null);
                    }}
                    title="Click to filter the action timeline to this agent"
                  >
                    <div className="ppx-agent-top">
                      <span className="ppx-agent-role">
                        <GitBranch size={13} /> {a.name}
                        <span className="ppx-muted"> · {a.role}</span>
                      </span>
                      <StatusPill status={a.status} />
                      {(() => {
                        const cb = closureBadge(a);
                        return (
                          <span className={`ppx-closure-badge ${cb.cls}`} title={cb.title}>
                            {cb.label}
                          </span>
                        );
                      })()}
                    </div>
                    <div className="ppx-agent-meta">
                      <span>{Number(a.depth) === 0 ? "root" : `depth ${a.depth}`}</span>
                      {a.purposeKey && <span title={a.purposeKey}>purpose {shortText(a.purposeKey, 34)}</span>}
                      <span>{fmtNum(a.steps)} step(s)</span>
                      <span>{fmtNum(a.requests)} tool(s)</span>
                      <span>{fmtNum(a.findings)} findings</span>
                      <span>{fmtNum(a.children)} child(ren)</span>
                      <span>{fmtDur(a.durationMs)}</span>
                      {a.llmUsage && Number(a.llmUsage.calls || 0) > 0 && (
                        <span
                          className="ppx-agent-cost"
                          title={`${fmtNum(a.llmUsage.totalTokens)} LLM tokens · ${fmtUsd(a.llmUsage.costUsd)} (${a.llmUsage.costSource})`}
                        >
                          {fmtNum(a.llmUsage.totalTokens)} tok · {fmtUsd(a.llmUsage.costUsd)}
                        </span>
                      )}
                    </div>
                    <div className="ppx-agent-parent">
                      {parent ? `parent: ${parent.name} (${parent.role})` : "spawned by engine as root orchestrator"} ·{" "}
                      {a.id}
                    </div>
                    <div className="ppx-small">Objective: {shortText(a.objective || "", 200)}</div>
                    {(() => {
                      const prog = agentProgress(String(a.id));
                      const focus = prog.last?.thought || prog.last?.summary || "";
                      return focus ? (
                        <div className="ppx-small">
                          <b>Latest focus:</b> {shortText(focus, 240)}
                        </div>
                      ) : null;
                    })()}
                    {a.summary && (
                      <div className="ppx-small">
                        <b>Result:</b> {shortText(a.summary, 240)}
                      </div>
                    )}
                    {a.error && <div className="ppx-error">{String(a.error)}</div>}
                  </button>
                );
              })}
              {!agentsFor.length && <div className="ppx-muted">No agents created for this target yet.</div>}
            </div>
          </CollapsiblePanel>

          <CollapsiblePanel
            collapseKey={`run:${runId}:timeline`}
            panelClass="ppx-panel ppx-timeline-panel"
            icon={<Terminal size={15} />}
            title={selTarget ? `${selTarget} — agents & actions` : "Agents & actions"}
            subtitle={
              <>
                {agentsShown.length} agent(s) · {selectedActions.length} action(s) · click an action for exact input/output
              </>
            }
          >
            {(st === "running" || st === "queued") && (
              <div className="ppx-live-note">
                The live agents are working… spawns, agent steps and tool calls appear as they complete.
              </div>
            )}
            <div className="ppx-timeline">
              {!activeAgent && preflightActions.length > 0 && (
                <div className="ppx-step">
                  <div className="ppx-step-rail">
                    <span className="ppx-step-dot" />
                  </div>
                  <div className="ppx-step-body">
                    <div className="ppx-step-head">
                      <span className="ppx-step-no">Engine preflight</span>
                      <span className="ppx-muted">LLM readiness</span>
                    </div>
                    <ActionRows rows={preflightActions} onOpen={(id) => setActionId(id)} />
                  </div>
                </div>
              )}
              {agentsShown.map((a: any, idx: number) => {
                const parent = a.parentId ? agentById.get(String(a.parentId)) : null;
                const agentActions = actionsForAgent(String(a.id));
                return (
                  <div className="ppx-step" key={a.id}>
                    <div className="ppx-step-rail">
                      <span className="ppx-step-dot" />
                    </div>
                    <div className="ppx-step-body">
                      <div className="ppx-step-head">
                        <span className="ppx-step-no">
                          Agent {a.spawnOrder ?? idx + 1} · {a.name}{" "}
                          <span className="ppx-muted">({a.role})</span>
                        </span>
                        <StatusPill status={a.status} />
                        {(() => {
                          const cb = closureBadge(a);
                          return (
                            <span className={`ppx-closure-badge ${cb.cls}`} title={cb.title}>
                              {cb.label}
                            </span>
                          );
                        })()}
                        <span className="ppx-muted">
                          {parent ? `spawned by ${parent.name}` : "root orchestrator"}
                        </span>
                        <span className="ppx-muted">{fmtWhen(a.startedAt || a.createdAt)}</span>
                        <span className="ppx-muted">{fmtDur(a.durationMs)}</span>
                      </div>
                      <div className="ppx-muted ppx-small">Objective: {shortText(a.objective || "", 220)}</div>
                      {a.summary && (
                        <div className="ppx-step-text">
                          <b>Result:</b> {shortText(a.summary, 420)}
                        </div>
                      )}
                      {a.error && <div className="ppx-error">{String(a.error)}</div>}
                      {agentActions.length > 0 ? (
                        <ActionRows rows={agentActions} onOpen={(id) => setActionId(id)} />
                      ) : (
                        <div className="ppx-muted ppx-small">No actions recorded for this agent yet.</div>
                      )}
                    </div>
                  </div>
                );
              })}
              {!agentsShown.length && !preflightActions.length && (
                <div className="ppx-muted">No agents recorded yet.</div>
              )}
            </div>
          </CollapsiblePanel>

          <CollapsiblePanel
            collapseKey={`run:${runId}:results`}
            panelClass="ppx-panel ppx-result-panel"
            icon={<FileText size={15} />}
            title="Agent results & delegations"
            subtitle="Full task results, delegated child outputs and recorded findings for every agent"
            defaultCollapsed
          >
            <div className="ppx-results-list">
              {agentsShown.map((a: any) => {
                const parent = a.parentId ? agentById.get(String(a.parentId)) : null;
                const delegations: any[] = Array.isArray(a.delegations)
                  ? a.delegations
                  : agentsFor
                      .filter((x: any) => String(x.parentId || "") === String(a.id))
                      .map((x: any) => ({
                        id: x.id, name: x.name, role: x.role, objective: x.objective,
                        status: x.status, summary: x.summary, error: x.error,
                        steps: x.steps, requests: x.requests, findings: x.findings,
                      }));
                const agentActions = actionsForAgent(String(a.id));
                const agentMessages = actions.filter((act: any) => {
                  if (act.tool !== "agent.message") return false;
                  const ma = act.arguments || {};
                  const delivered = Array.isArray(act.result?.deliveredTo) ? act.result.deliveredTo : [];
                  return (
                    String(ma.fromAgentId || ma.agentId || "") === String(a.id) ||
                    String(ma.to || "").toLowerCase() === String(a.name || "").toLowerCase() ||
                    delivered.includes(a.name)
                  );
                });
                const recorded: any[] = Array.isArray(a.recordedFindings)
                  ? a.recordedFindings
                  : (() => {
                      const seen = new Set<string>();
                      const out: any[] = [];
                      for (const act of actionsForAgent(String(a.id))) {
                        if (act.tool !== "finding.record" || !act.ok) continue;
                        const fid = String(act.result?.findingId || "");
                        if (!fid || seen.has(fid)) continue;
                        const f = findings.find((x: any) => String(x.id) === fid);
                        if (f) {
                          seen.add(fid);
                          out.push(f);
                        }
                      }
                      return out;
                    })();
                return (
                  <div className="ppx-result-card" key={a.id}>
                    <div className="ppx-result-head">
                      <b className="ppx-agent-role">
                        <GitBranch size={13} /> {a.name}
                        <span className="ppx-muted"> · {a.role}</span>
                      </b>
                      <StatusPill status={a.status} />
                      {(() => {
                        const cb = closureBadge(a);
                        return (
                          <span className={`ppx-closure-badge ${cb.cls}`} title={cb.title}>
                            {cb.label}
                          </span>
                        );
                      })()}
                      <span className="ppx-muted ppx-small">
                        {parent ? `spawned by ${parent.name}` : "root orchestrator"} · depth {a.depth} ·{" "}
                        {fmtNum(a.steps)} step(s) · {fmtNum(a.requests)} tool(s) · {fmtDur(a.durationMs)}
                      </span>
                    </div>
                    {a.purposeKey && (
                      <div className="ppx-muted ppx-small">
                        Purpose key: <span className="ppx-mono">{a.purposeKey}</span>
                        {a.closureVerified
                          ? ` · verified closed by ${a.closedBy || "root"}${a.closedAt ? ` at ${fmtWhen(a.closedAt)}` : ""}`
                          : a.parentId
                            ? " · closure not yet verified by root"
                            : ""}
                        {a.closureNote ? ` · ${a.closureNote}` : ""}
                      </div>
                    )}
                    <div className="ppx-result-block">
                      <div className="ppx-drawer-label">Task objective</div>
                      <div className="ppx-result-output">{a.objective || "—"}</div>
                    </div>
                    <div className="ppx-result-block">
                      <div className="ppx-drawer-label">Result output</div>
                      <div className="ppx-result-output">
                        {a.summary || (a.status === "running" || a.status === "queued"
                          ? "Agent is still working — result will appear when it finishes."
                          : "No result summary recorded.")}
                      </div>
                    </div>
                    {a.error && (
                      <div className="ppx-result-block">
                        <div className="ppx-drawer-label">Error</div>
                        <div className="ppx-error">{String(a.error)}</div>
                      </div>
                    )}
                    {agentMessages.length > 0 && (
                      <div className="ppx-result-block">
                        <div className="ppx-drawer-label">Conversation ({agentMessages.length})</div>
                        {agentMessages.map((m: any) => {
                          const ma = m.arguments || {};
                          const mr = m.result || {};
                          const delivered = Array.isArray(mr.deliveredTo) ? mr.deliveredTo.join(", ") : "";
                          return (
                            <div className="ppx-result-delegation" key={m.id}>
                              <div className="ppx-result-head" style={{ marginBottom: 2 }}>
                                <b>
                                  {ma.fromAgentName || ma.agentName || "agent"} → {ma.to || "main"}
                                </b>
                                <span className="ppx-muted ppx-small">
                                  {delivered ? `delivered: ${delivered}` : ""}
                                  {mr.viaMain ? ` · via main${mr.viaMainName ? ` (${mr.viaMainName})` : ""}` : ""}
                                  {ma.expectReply ? " · expects reply" : ""}
                                  {ma.inReplyTo ? ` · replies to ${ma.inReplyTo}` : ""}
                                  {ma.step != null ? ` · step ${ma.step}` : ""}
                                </span>
                              </div>
                              <div className="ppx-result-output">{ma.message || ""}</div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                    {delegations.length > 0 && (
                      <div className="ppx-result-block">
                        <div className="ppx-drawer-label">Delegations ({delegations.length})</div>
                        {delegations.map((d: any) => (
                          <div className="ppx-result-delegation" key={d.id}>
                            <div className="ppx-result-head" style={{ marginBottom: 2 }}>
                              <b>{d.name}</b>
                              <span className="ppx-muted"> · {d.role}</span>
                              <StatusPill status={d.status} />
                              <span className="ppx-muted ppx-small">
                                {fmtNum(d.steps)} step(s) · {fmtNum(d.requests)} tool(s)
                              </span>
                            </div>
                            <div className="ppx-small ppx-muted">Objective: {d.objective || "—"}</div>
                            <div className="ppx-result-output">
                              {d.summary || d.error || (d.status === "queued" ? "Queued — not started yet." : "No result yet.")}
                            </div>
                            {d.error && d.summary && <div className="ppx-error">{String(d.error)}</div>}
                          </div>
                        ))}
                      </div>
                    )}
                    {recorded.length > 0 && (
                      <div className="ppx-result-block">
                        <div className="ppx-drawer-label">Recorded findings ({recorded.length})</div>
                        {recorded.map((f: any) => (
                          <div className="ppx-result-finding" key={f.id}>
                            <div className="ppx-result-head" style={{ marginBottom: 2 }}>
                              <SevPill severity={f.severity} />
                              <b>{f.title}</b>
                              <span className="ppx-muted ppx-small">
                                {f.id} · {f.category || "finding"} · {f.status || "open"}
                              </span>
                            </div>
                            <div className="ppx-small">{f.description || ""}</div>
                            <div className="ppx-muted ppx-small">
                              Location: <span className="ppx-mono">{f.location || "—"}</span>
                            </div>
                            {f.evidence && (
                              <div className="ppx-muted ppx-small">
                                Evidence: <span className="ppx-mono">{shortText(f.evidence, 260)}</span>
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
              {!agentsShown.length && <div className="ppx-muted">No agents recorded yet.</div>}
            </div>
          </CollapsiblePanel>
        </div>
      )}

      {actionId != null && (
        <ActionDrawer runId={runId} actionId={actionId} onClose={() => setActionId(null)} />
      )}
      {traceQ.isLoading && !trace && <div className="ppx-panel ppx-muted">Loading run…</div>}
      {!traceQ.isLoading && !trace && !traceQ.error && (
        <div className="ppx-panel ppx-muted">Run not found.</div>
      )}
      {run && (st === "running" || st === "queued") && (
        <div className="ppx-muted ppx-small">
          Live — refreshing every few seconds while the run is in progress.
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ runs list */
export function RunsPage({
  runId,
  setRunId,
  notify,
  targetId,
}: {
  runId: string | null;
  setRunId: (id: string | null) => void;
  notify: (m: string, bad?: boolean) => void;
  targetId?: string | null;
}) {
  const runsQ = useQuery({
    queryKey: ["rt-runs", targetId ?? null],
    queryFn: () =>
      rt<any>(`/api/runs?limit=50${targetId ? `&targetId=${encodeURIComponent(targetId)}` : ""}`),
    refetchInterval: 6000,
    enabled: !runId,
  });
  if (runId) return <RunDetail runId={runId} onBack={() => setRunId(null)} notify={notify} />;
  const items: any[] = runsQ.data?.runs || [];
  return (
    <div className="ppx-runs">
      <CollapsiblePanel
        collapseKey="runs:list"
        panelClass="ppx-panel"
        icon={<FileText size={15} />}
        title={targetId ? `Runs · ${targetId}` : "Runs"}
        subtitle={`${items.length} recorded`}
        right={
          <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => void runsQ.refetch()}>
            <RefreshCw size={12} /> Refresh
          </button>
        }
      >
        {runsQ.error && <div className="ppx-error">{String((runsQ.error as Error)?.message || runsQ.error)}</div>}
        {!items.length && !runsQ.isLoading && (
          <div className="ppx-muted">
            No runs recorded{targetId ? ` for ${targetId}` : ""} yet. Start a full-spectrum red-team run from Overview.
          </div>
        )}
        <div className="ppx-run-list">
          {items.map((r) => {
            const st = normRunStatus(r.status);
            const targetCount = r.targetCount ?? (r.targetIds || []).length;
            const newCount = r.newCount ?? r.newFindings ?? 0;
            return (
              <button key={r.id} type="button" className="ppx-run-row" onClick={() => setRunId(r.id)}>
                <div className="ppx-run-row-main">
                  <div className="ppx-row" style={{ gap: "0.5rem", alignItems: "center", flexWrap: "wrap" }}>
                    <span className="ppx-run-id">{r.id}</span>
                    <StatusPill status={st} />
                    {r.reportAvailable ? (
                      <span className="ppx-pill ppx-st-ok">report</span>
                    ) : (
                      <span className="ppx-pill ppx-st-muted">no report</span>
                    )}
                  </div>
                  <div className="ppx-run-row-goal">{shortText(r.goal || "Full-spectrum red-team run", 190)}</div>
                  <div className="ppx-run-row-meta">
                    <span>{fmtWhen(r.startedAt)}</span>
                    <span>{fmtDur(r.durationMs)}</span>
                    <span>
                      {targetCount} target{targetCount === 1 ? "" : "s"}
                    </span>
                    <span>{fmtNum(r.agentCount ?? 0)} agent(s)</span>
                    <span>{fmtNum(r.requests)} tool calls</span>
                    <span>{fmtNum(newCount)} new</span>
                  </div>
                </div>
                <div className="ppx-run-row-outcomes">
                  <span>
                    <b>{fmtNum(r.findings)}</b> findings
                  </span>
                  <span>
                    <b>{fmtNum(newCount)}</b> new
                  </span>
                  {Number(r.newCritical) > 0 ? (
                    <span className="ppx-bad">
                      <b>{fmtNum(r.newCritical)}</b> new critical
                    </span>
                  ) : null}
                  <span>
                    <b>{fmtNum(r.requests)}</b> tool calls
                  </span>
                  <span>
                    <b>{fmtNum(r.agentCount ?? 0)}</b> agents
                  </span>
                  <ChevronRight size={16} />
                </div>
              </button>
            );
          })}
        </div>
      </CollapsiblePanel>
    </div>
  );
}
