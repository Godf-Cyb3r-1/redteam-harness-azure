import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  Brain,
  CheckCircle2,
  ChevronRight,
  Cpu,
  Download,
  FileText,
  MessageCircleQuestion,
  Moon,
  Network,
  Play,
  RefreshCw,
  Save,
  Search,
  Server,
  Settings as SettingsIcon,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Sun,
  X,
} from "lucide-react";
import { REDTEAM_BASE, rt, rtPatch, rtPost } from "./redteam";
import { useTheme } from "./theme";
import { ScopeGraph } from "./redteam/ScopeGraph";
import { RunsPage } from "./redteam/Runs";
import { ResearchPage } from "./redteam/Research";
import { AskPage } from "./redteam/RunAsk";
import { ActivityLog } from "./redteam/ActivityLog";
import { RedTeamSettings } from "./redteam/RedTeamSettings";
import {
  CollapsiblePanel,
  fmtDur,
  fmtNum,
  fmtUsd,
  fmtWhen,
  JsonBlock,
  normRunStatus,
  SevPill,
  shortText,
  StatusPill,
} from "./redteam/shared";

/* ------------------------------------------------------------------ types */
type RTFinding = {
  id: string;
  targetId: string;
  fingerprint?: string;
  title?: string;
  severity: string;
  category?: string;
  status: string;
  statusNote?: string;
  confidence?: string;
  description?: string;
  location?: string;
  evidence?: unknown;
  remediation?: string;
  references?: string[];
  firstSeen?: string;
  lastSeen?: string;
  lastRunId?: string | null;
  seenCount?: number;
  statusHistory?: any[];
};

const SEV_ORDER = ["critical", "high", "medium", "low", "unknown"];
const FINDING_FILTERS: { id: string; label: string }[] = [
  { id: "all", label: "All" },
  { id: "open", label: "Open" },
  { id: "confirmed", label: "Confirmed" },
  { id: "fixed", label: "Fixed" },
  { id: "accepted", label: "Accepted" },
  { id: "false_positive", label: "False positive" },
];
const FINDING_STATUSES: { id: string; label: string }[] = [
  { id: "open", label: "Open" },
  { id: "confirmed", label: "Confirmed" },
  { id: "fixed", label: "Fixed" },
  { id: "accepted", label: "Accepted (risk accepted)" },
  { id: "false_positive", label: "False positive" },
];
const STATUS_LABEL: Record<string, string> = {
  open: "Open",
  confirmed: "Confirmed",
  fixed: "Fixed",
  accepted: "Accepted",
  false_positive: "False positive",
};

function sevClass(s: string) {
  const sev = ["critical", "high", "medium", "low"].includes(s) ? s : "unknown";
  return `pm2-sev pm2-sev-${sev}`;
}
function stClass(s: string) {
  return `pm2-status pm2-st-${String(s || "unknown").toLowerCase().replace(/[^a-z_]/g, "")}`;
}
function sevRank(s: string) {
  const i = SEV_ORDER.indexOf(String(s || "").toLowerCase());
  return i === -1 ? SEV_ORDER.length : i;
}

type View = "overview" | "runs" | "research" | "ask" | "graph" | "activity" | "settings";

/* ============================================================== component */
export function RedTeam() {
  const qc = useQueryClient();
  const [theme, setTheme] = useTheme();
  const [view, setView] = useState<View>("overview");
  const [targetId, setTargetId] = useState<string | null>(null);
  const [goal, setGoal] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [toast, setToast] = useState<{ msg: string; bad?: boolean } | null>(null);
  const toastTimer = useRef<number | null>(null);
  const [runSel, setRunSel] = useState<string | null>(null);
  const [drawerId, setDrawerId] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [fStatus, setFStatus] = useState("all");
  const [fSeverity, setFSeverity] = useState("all");
  const [triageStatus, setTriageStatus] = useState("open");
  const [triageNote, setTriageNote] = useState("");
  const [captureScreenshot, setCaptureScreenshot] = useState(true);
  const [shotPreview, setShotPreview] = useState<{
    url: string;
    label: string;
    caption?: string;
  } | null>(null);

  function notify(msg: string, bad = false) {
    setToast({ msg, bad });
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 5500);
  }

  const targetQuery = targetId ? `&targetId=${encodeURIComponent(targetId)}` : "";
  const statusQ = useQuery({
    queryKey: ["rt-status"],
    queryFn: () => rt<any>("/api/status"),
    refetchInterval: 5000,
  });
  const targetsQ = useQuery({
    queryKey: ["rt-targets"],
    queryFn: () => rt<any>("/api/targets"),
    refetchInterval: 30000,
  });
  const graphTargetsQ = useQuery({
    queryKey: ["rt-graph-targets"],
    queryFn: () => rt<any>("/api/graph/targets"),
    refetchInterval: 10000,
  });
  const findingsQ = useQuery({
    queryKey: ["rt-findings", targetId],
    queryFn: () => rt<any>(`/api/findings?limit=1000${targetQuery}`),
    refetchInterval: 6000,
  });
  const runsQ = useQuery({
    queryKey: ["rt-runs", targetId],
    queryFn: () => rt<any>(`/api/runs?limit=50${targetQuery}`),
    refetchInterval: 6000,
  });
  const llmUsageQ = useQuery({
    queryKey: ["rt-llm-usage"],
    queryFn: () => rt<any>("/api/llm/usage"),
    refetchInterval: 15000,
  });
  const detailQ = useQuery({
    queryKey: ["rt-detail", drawerId],
    queryFn: () => rt<any>(`/api/findings/${encodeURIComponent(String(drawerId))}`),
    enabled: !!drawerId,
  });
  const findingReportQ = useQuery({
    queryKey: ["rt-finding-report", drawerId],
    queryFn: async () => {
      try {
        return await rt<any>(`/api/findings/${encodeURIComponent(String(drawerId))}/report?format=json`);
      } catch (e: any) {
        if (e?.status === 404) return null;
        throw e;
      }
    },
    enabled: !!drawerId,
    retry: false,
    refetchInterval: 4000,
  });

  const status = statusQ.data;
  const findings: RTFinding[] = useMemo(() => findingsQ.data?.findings ?? [], [findingsQ.data]);
  const runs: any[] = useMemo(() => runsQ.data?.runs ?? [], [runsQ.data]);
  const targets: any[] = useMemo(() => targetsQ.data?.targets ?? [], [targetsQ.data]);
  const programs: any[] = useMemo(
    () => statusQ.data?.config?.programs ?? [],
    [statusQ.data],
  );
  const activeRun: any = status?.activeRun ?? null;
  const detail: RTFinding | undefined = detailQ.data?.finding;
  const findingReport: any = findingReportQ.data;
  const findingReportAvailable = !!findingReport?.available && !!findingReport?.report;
  const findingReportBase = drawerId
    ? `${REDTEAM_BASE}/api/findings/${encodeURIComponent(String(drawerId))}/report`
    : "";

  useEffect(() => {
    if (targetId && targets.length && !targets.some((t) => String(t.id) === targetId)) setTargetId(null);
  }, [targets, targetId]);

  useEffect(() => {
    setRunSel(null);
    setDrawerId(null);
    setShotPreview(null);
  }, [targetId]);

  useEffect(() => {
    if (!drawerId) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (shotPreview) setShotPreview(null);
      else setDrawerId(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [drawerId, shotPreview]);

  useEffect(() => {
    if (!detail) return;
    setTriageStatus(detail.status || "open");
    setTriageNote(detail.statusNote || "");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [detail?.id, detail?.status, detail?.statusNote]);

  function refreshAll() {
    void qc.invalidateQueries({ predicate: (q) => String(q.queryKey[0] || "").startsWith("rt-") });
  }

  const llmOk = !!status?.config?.llm?.configured;
  const llmLabel = status?.config?.llm?.model || "configured";
  const llmPair = [status?.config?.llm?.provider, status?.config?.llm?.model].filter(Boolean).join(" · ");

  async function startRun() {
    if (!llmOk) {
      notify("Configure a working LLM in Settings before starting a run.", true);
      setView("settings");
      return;
    }
    const text = goal.trim();
    if (!targets.length && !text) {
      notify("Type one or more targets (or add a target in Settings) before starting.", true);
      return;
    }
    setBusy("run");
    try {
      const body: any = {};
      if (text) body.text = text;
      if (targetId) body.targetIds = [targetId];
      const res = await rtPost<any>("/api/runs", body);
      const rid = res?.run?.id;
      if (rid) setRunSel(String(rid));
      setGoal("");
      const added = Array.isArray(res?.addedTargets) ? res.addedTargets : [];
      const used = Array.isArray(res?.run?.targetIds) ? res.run.targetIds : [];
      const addedText = added.length
        ? ` Added ${added.length} new target(s): ${added.slice(0, 4).map((t: any) => t.id).join(", ")}${added.length > 4 ? "…" : ""}.`
        : "";
      const targetText = used.length ? ` for ${used.length} target(s)` : "";
      notify(rid ? `Run ${rid} started${targetText}.${addedText}` : `Run started.${addedText}`);
      refreshAll();
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setBusy(null);
    }
  }

  async function startProgramRun(programId: string) {
    if (!llmOk) {
      notify("Configure a working LLM in Settings before starting a run.", true);
      setView("settings");
      return;
    }
    setBusy(`program-${programId}`);
    try {
      const body: any = { programId };
      if (goal.trim()) body.goal = goal.trim();
      const res = await rtPost<any>("/api/runs", body);
      const rid = res?.run?.id;
      if (rid) setRunSel(String(rid));
      setGoal("");
      notify(rid ? `Program ${programId} run ${rid} started across its targets.` : `Program ${programId} run started.`);
      refreshAll();
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setBusy(null);
    }
  }

  async function stopRun() {
    if (!activeRun || activeRun.stopRequested) return;
    setBusy("stop");
    try {
      const res = await rtPost<any>(`/api/runs/${encodeURIComponent(activeRun.id)}/stop`, {});
      notify(res?.message || `Stop requested for ${activeRun.id} — stopping at the next safe step.`);
      refreshAll();
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setBusy(null);
    }
  }

  async function saveTriage() {
    if (!detail) return;
    const id = detail.id;
    setBusy("triage");
    try {
      const res = await rtPatch<any>(`/api/findings/${encodeURIComponent(id)}`, {
        status: triageStatus,
        note: triageNote,
      });
      if (res?.changed) {
        notify(`Finding ${id} triaged → ${triageStatus}.`);
      } else {
        notify("No triage changes to save.");
      }
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["rt-findings"] }),
        qc.invalidateQueries({ queryKey: ["rt-detail", id] }),
        qc.invalidateQueries({ queryKey: ["rt-status"] }),
        qc.invalidateQueries({ queryKey: ["rt-graph-targets"] }),
        qc.invalidateQueries({ queryKey: ["rt-events"] }),
        qc.invalidateQueries({ queryKey: ["rt-runs"] }),
      ]);
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setBusy(null);
    }
  }

  async function generateFindingReport() {
    if (!detail) return;
    const id = detail.id;
    setBusy("report");
    try {
      const res = await rtPost<any>(`/api/findings/${encodeURIComponent(id)}/report`, {
        captureScreenshot,
      });
      const shotCount = Array.isArray(res?.screenshots) ? res.screenshots.length : 0;
      notify(
        `Vulnerability report generated for ${id} · screenshots: ${res?.screenshotStatus || "none"} (${shotCount}).`,
      );
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["rt-finding-report", id] }),
        qc.invalidateQueries({ queryKey: ["rt-events"] }),
        qc.invalidateQueries({ queryKey: ["rt-llm-usage"] }),
        qc.invalidateQueries({ queryKey: ["rt-status"] }),
      ]);
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setBusy(null);
    }
  }

  /* ------------------------------------------------------------ derived data */
  const openFindings = useMemo(() => findings.filter((f) => f.status === "open"), [findings]);
  const triagedFindings = useMemo(() => findings.filter((f) => f.status !== "open"), [findings]);
  const criticalOpen = openFindings.filter((f) => f.severity === "critical").length;
  const highOpen = openFindings.filter((f) => f.severity === "high").length;
  const mediumOpen = openFindings.filter((f) => f.severity === "medium").length;
  const lowOpen = openFindings.filter((f) => f.severity === "low").length;
  const confirmedCount = findings.filter((f) => f.status === "confirmed").length;
  const fixedCount = findings.filter((f) => f.status === "fixed").length;
  const acceptedCount = findings.filter((f) => f.status === "accepted").length;
  const falsePositiveCount = findings.filter((f) => f.status === "false_positive").length;

  const statusCounts = useMemo(() => {
    const m: Record<string, number> = { all: findings.length };
    for (const f of findings) m[f.status] = (m[f.status] || 0) + 1;
    return m;
  }, [findings]);

  const filteredFindings = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings
      .filter((f) => {
        if (fStatus !== "all" && f.status !== fStatus) return false;
        if (fSeverity !== "all" && f.severity !== fSeverity) return false;
        if (!q) return true;
        const hay = `${f.id || ""} ${f.title || ""} ${f.category || ""} ${f.location || ""} ${f.targetId || ""}`.toLowerCase();
        return hay.includes(q);
      })
      .sort((a, b) => {
        const so = sevRank(a.severity) - sevRank(b.severity);
        if (so !== 0) return so;
        return String(b.lastSeen || "").localeCompare(String(a.lastSeen || ""));
      });
  }, [findings, fStatus, fSeverity, search]);

  const selTarget = useMemo(() => targets.find((t) => String(t.id) === targetId) || null, [targets, targetId]);
  const targetActiveRun = runs.find((r) => ["running", "queued"].includes(normRunStatus(r.status)));

  const graphTargets: any[] = graphTargetsQ.data?.targets || [];
  const selGraph = useMemo(
    () => (targetId ? graphTargets.find((g: any) => String(g.id) === targetId) : null),
    [graphTargets, targetId],
  );
  const graphStats = targetId
    ? { nodes: selGraph?.boardNodeCount ?? selGraph?.nodeCount ?? 0, edges: selGraph?.boardEdgeCount ?? selGraph?.edgeCount ?? 0 }
    : {
        nodes: graphTargets.length
          ? graphTargets.reduce((n: number, g: any) => n + Number(g.boardNodeCount ?? g.nodeCount ?? 0), 0)
          : (graphTargetsQ.data?.stats?.nodes ?? status?.stats?.nodes ?? 0),
        edges: graphTargets.length
          ? graphTargets.reduce((n: number, g: any) => n + Number(g.boardEdgeCount ?? g.edgeCount ?? 0), 0)
          : (graphTargetsQ.data?.stats?.edges ?? status?.stats?.edges ?? 0),
      };
  const runsRequests = runs.reduce((n, r) => n + Number(r.requests ?? 0), 0);
  const requestsSent = targetId ? runsRequests : (status?.stats?.requests ?? runsRequests);
  const statsError = statusQ.error || findingsQ.error;

  const llmTotals = llmUsageQ.data?.totals || {};
  const llmVendor = llmUsageQ.data?.vendor || null;
  const llmWindows = llmVendor?.windows || {};
  const llmCalls = Number(llmTotals.calls || 0);
  const llmSourceLabel =
    llmTotals.costSource === "vendor_api" ? "vendor API"
      : llmTotals.costSource === "estimated" ? "estimated"
        : llmTotals.costSource === "mixed" ? "vendor API + estimated"
          : llmTotals.costSource === "local" ? "local"
            : llmTotals.costSource === "tokens_only" ? "tokens only"
              : "";
  const vendorRemainingParts = ["rolling", "weekly", "monthly"]
    .map((k) => {
      const w = llmWindows[k];
      if (!w) return null;
      return `${k === "rolling" ? "5h" : k} ${Math.round(Number(w.remainingPercent))}% left`;
    })
    .filter(Boolean) as string[];
  const vendorModelPricing = llmVendor?.modelInfo?.pricing || {};
  const llmTooltip = [
    `Recorded calls: ${fmtNum(llmCalls)}`,
    `Tokens — input ${fmtNum(llmTotals.promptTokens)} · output ${fmtNum(llmTotals.completionTokens)} · total ${fmtNum(llmTotals.totalTokens)}`,
    llmCalls
      ? `Recorded cost: ${fmtUsd(llmTotals.costUsd)} (${llmSourceLabel || "unknown source"})`
      : "No LLM usage recorded yet.",
    Number(llmTotals.vendorCostUsd || 0) > 0 ? `Vendor API-reported cost: ${fmtUsd(llmTotals.vendorCostUsd)}` : "",
    Number(llmTotals.estimatedCostUsd || 0) > 0 ? `Estimated list cost: ${fmtUsd(llmTotals.estimatedCostUsd)}` : "",
    Number(llmTotals.allowanceUsd || 0) > 0 ? `Vendor allowance consumed (API): ${fmtUsd(llmTotals.allowanceUsd)}` : "",
    llmVendor?.supported && llmVendor?.ok
      ? `Vendor quota API (${llmVendor.provider}): ${Object.values(llmWindows)
          .map((w: any) => `${w.label || w.key} ${w.remainingPercent}% left (${w.status}, resets ${fmtWhen(w.resetsAt)})`)
          .join(" · ")}`
      : llmVendor?.supported && llmVendor?.error
        ? `Vendor quota API error: ${llmVendor.error}`
        : llmVendor?.reason || "",
    vendorModelPricing.inputPerMillion != null
      ? `Vendor list rate for ${llmVendor.modelInfo?.id || llmVendor.model}: $${vendorModelPricing.inputPerMillion} in / $${vendorModelPricing.outputPerMillion} out per 1M`
      : "",
  ]
    .filter(Boolean)
    .join("\n");

  return (
    <div className="patch-management">
      {/* ------------------------------------------------------------ header */}
      <div className="dash-head">
        <div>
          <h1>RedTeam Harness</h1>
          <p className="muted-note">
            {status?.service?.phaseName || "Agentic Red Team"} ·{" "}
            {status?.config?.authorization?.label || "Unrestricted authorized testing"}
            {targetId ? ` · ${targetId}` : " · all targets"}
            {findings.length
              ? ` · ${findings.length} findings · ${openFindings.length} open`
              : targetId
                ? " · no findings recorded yet"
                : " · no findings yet"}
          </p>
          <div className="pm-mode-row rt-head-chips">
            <span
              className="pm-chip pm-chip-ok"
              title="Every target added is treated as authorized under an always-signed Statement of Work (auto-applied) — runs are never rejected for authorization or scope reasons."
            >
              <ShieldCheck size={12} aria-hidden="true" /> Signed SoW
            </span>
            {targets.length > 0 && (
              <span className="pm-chip pm-chip-ok" title={`${targets.length} configured target${targets.length === 1 ? "" : "s"}.`}>
                <Server size={12} aria-hidden="true" /> {targets.length} target{targets.length === 1 ? "" : "s"}
              </span>
            )}
            <span
              className={`pm-chip rt-llm-chip ${llmOk ? "pm-chip-ok" : "pm-chip-muted"}`}
              title={
                llmOk
                  ? `LLM ready (${llmPair || llmLabel}) — the live orchestrator spawns agents that choose security tools through the cybersecurity-tool-enforcer MCP and run them in their own Docker sandbox shells; findings and report narrative are LLM-written.`
                  : "LLM not configured — add a working LLM in Settings; runs fail clearly until a reachable LLM is configured."
              }
            >
              <Sparkles size={12} aria-hidden="true" />
              <span className="pm-chip-label">{llmOk ? llmLabel : "LLM · not set"}</span>
            </span>
            {activeRun && (
              <span className="pm-chip pm-chip-info">
                <Activity size={12} aria-hidden="true" /> {activeRun.stopRequested ? "Stopping" : "Running"} · <span className="mono">{activeRun.id}</span>
              </span>
            )}
          </div>
        </div>
        <div className="head-actions pm-actions">
          {activeRun && (
            <button
              type="button"
              className="btn-ghost"
              onClick={() => void stopRun()}
              disabled={busy !== null || Boolean(activeRun.stopRequested)}
              title={activeRun.stopRequested
                ? "Stop requested — cancelling the current call"
                : "Stop the active run — cancels the in-flight LLM/tool call"}
            >
              <X size={14} aria-hidden="true" /> {activeRun.stopRequested ? "Stopping…" : "Stop run"}
            </button>
          )}
          <button type="button" className="btn-ghost" onClick={refreshAll} disabled={busy !== null} title="Refresh live data">
            <RefreshCw size={14} aria-hidden="true" /> Refresh
          </button>
          <button
            type="button"
            className="btn-primary"
            onClick={() => void startRun()}
            disabled={busy !== null || !!activeRun || (!targets.length && !goal.trim()) || !llmOk}
            title={
              !llmOk
                ? "Configure a working LLM in Settings first"
                : !targets.length && !goal.trim()
                  ? "Type targets or a mission, or add a target in Settings first"
                  : "Start a full-spectrum red-team run"
            }
          >
            <Play size={14} aria-hidden="true" /> {activeRun ? "Running…" : "Start run"}
          </button>
          <div className="pm-theme-toggle" role="group" aria-label="Color theme">
            <button
              type="button"
              className={`pm-theme-btn${theme === "dark" ? " active" : ""}`}
              aria-pressed={theme === "dark"}
              onClick={() => setTheme("dark")}
              title="Switch to dark theme"
            >
              <Moon size={13} aria-hidden="true" /> <span>Dark</span>
            </button>
            <button
              type="button"
              className={`pm-theme-btn${theme === "light" ? " active" : ""}`}
              aria-pressed={theme === "light"}
              onClick={() => setTheme("light")}
              title="Switch to light theme"
            >
              <Sun size={13} aria-hidden="true" /> <span>Light</span>
            </button>
          </div>
        </div>
      </div>

      {/* --------------------------------------------------- target header (top) */}
      <div className="ppx-target-bar">
        <div className="ppx-target-picker">
          <button
            type="button"
            className={`ppx-target-pill${!targetId ? " active" : ""}`}
            onClick={() => setTargetId(null)}
          >
            <b>All targets</b>
            <span>
              overall · {targets.length} target{targets.length === 1 ? "" : "s"}
            </span>
          </button>
          {targets.map((t) => (
            <button
              key={t.id}
              type="button"
              className={`ppx-target-pill${String(t.id) === targetId ? " active" : ""}`}
              onClick={() => setTargetId(String(t.id))}
            >
              <b>{t.id}</b>
              <span>
                {t.kind}
                {t.program ? ` · ${t.program}` : ""}
                {t.host ? ` · ${t.host}` : ""}
              </span>
            </button>
          ))}
          {!targets.length && <span className="ppx-muted">No targets configured yet — add one in Settings.</span>}
        </div>
        {selTarget ? (
          <div className="ppx-target-detail">
            <div className="ppx-muted" style={{ fontSize: "0.8rem" }}>
              {selTarget.description || "Selected target"} · <span className="ppx-mono">{String(selTarget.id)}</span>
              {selTarget.url ? (
                <>
                  {" "}
                  · <span className="ppx-mono">{selTarget.url}</span>
                </>
              ) : null}
            </div>
            <div className="ppx-target-detail-metrics">
              <span><b>{openFindings.length}</b> open findings</span>
              {criticalOpen > 0 && <span className="ppx-bad"><b>{criticalOpen}</b> critical open</span>}
              <span><b>{triagedFindings.length}</b> triaged</span>
              <span><b>{findings.length}</b> total findings</span>
            </div>
          </div>
        ) : (
          <div className="ppx-target-detail">
            <div className="ppx-muted" style={{ fontSize: "0.8rem" }}>
              Overall · all configured targets ({targets.length}) — live orchestrator spawning Docker-sandboxed agents that pick tools via the cybersecurity-tool-enforcer MCP
            </div>
            <div className="ppx-target-detail-metrics">
              <span><b>{openFindings.length}</b> open findings</span>
              {criticalOpen > 0 && <span className="ppx-bad"><b>{criticalOpen}</b> critical open</span>}
              <span><b>{triagedFindings.length}</b> triaged</span>
              <span><b>{findings.length}</b> total findings</span>
            </div>
          </div>
        )}
      </div>

      {/* -------------------------------------------------------------- tabs */}
      <nav className="pm-view-tabs" aria-label="RedTeam Harness views">
        <button
          type="button"
          className={`pm-view-tab${view === "overview" ? " active" : ""}`}
          aria-pressed={view === "overview"}
          onClick={() => setView("overview")}
        >
          <ShieldCheck size={14} aria-hidden="true" /> Overview
        </button>
        <button
          type="button"
          className={`pm-view-tab${view === "runs" ? " active" : ""}`}
          aria-pressed={view === "runs"}
          onClick={() => setView("runs")}
        >
          <FileText size={14} aria-hidden="true" /> Runs
        </button>
        <button
          type="button"
          className={`pm-view-tab${view === "research" ? " active" : ""}`}
          aria-pressed={view === "research"}
          onClick={() => setView("research")}
        >
          <Brain size={14} aria-hidden="true" /> Research
        </button>
        <button
          type="button"
          className={`pm-view-tab${view === "ask" ? " active" : ""}`}
          aria-pressed={view === "ask"}
          onClick={() => setView("ask")}
        >
          <MessageCircleQuestion size={14} aria-hidden="true" /> Ask Agent
        </button>
        <button
          type="button"
          className={`pm-view-tab${view === "graph" ? " active" : ""}`}
          aria-pressed={view === "graph"}
          onClick={() => setView("graph")}
        >
          <Network size={14} aria-hidden="true" /> Attack Graph
        </button>
        <button
          type="button"
          className={`pm-view-tab${view === "activity" ? " active" : ""}`}
          aria-pressed={view === "activity"}
          onClick={() => setView("activity")}
        >
          <Activity size={14} aria-hidden="true" /> Activity Log
        </button>
        <button
          type="button"
          className={`pm-view-tab${view === "settings" ? " active" : ""}`}
          aria-pressed={view === "settings"}
          onClick={() => setView("settings")}
        >
          <SettingsIcon size={14} aria-hidden="true" /> Settings
        </button>
      </nav>

      {toast && (
        <div role="status" className={`pm-toast ${toast.bad ? "pm-toast-bad" : ""}`}>
          {toast.bad ? <AlertTriangle size={14} aria-hidden="true" /> : <CheckCircle2 size={14} aria-hidden="true" />}
          <span>{toast.msg}</span>
          <button type="button" onClick={() => setToast(null)} aria-label="Dismiss notification">
            <X size={13} aria-hidden="true" />
          </button>
        </div>
      )}

      {view === "graph" && <ScopeGraph targetId={targetId} onTargetChange={setTargetId} />}
      {view === "runs" && <RunsPage runId={runSel} setRunId={setRunSel} notify={notify} targetId={targetId} />}
      {view === "research" && <ResearchPage runId={runSel} setRunId={setRunSel} targetId={targetId} />}
      {view === "ask" && (
        <AskPage
          initialRunId={runSel}
          targetId={targetId}
          notify={notify}
          onOpenRun={(id) => {
            setRunSel(id);
            setView("runs");
          }}
        />
      )}
      {view === "activity" && <ActivityLog targetId={targetId} />}
      {view === "settings" && <RedTeamSettings notify={notify} />}

      {view === "overview" && (
        <div className="pp-page">
          {statsError && (
            <div className="pm2-panel" role="alert">
              <div className="pp-error">
                Could not reach the RedTeam Harness backend at {REDTEAM_BASE}:{" "}
                {String((statsError as Error)?.message || statsError)}
              </div>
              <div>
                <button type="button" className="pp-btn pp-btn-sm" onClick={refreshAll}>
                  <RefreshCw size={12} /> Retry
                </button>
              </div>
            </div>
          )}

          {/* KPIs */}
          <div className="pm2-kpis">
            <div className="pm2-kpi">
              <div className="pm2-kpi-top">
                <span>Open findings</span>
                <ShieldAlert size={14} aria-hidden="true" />
              </div>
              <div className="pm2-kpi-val">{fmtNum(openFindings.length)}</div>
              <div className="pm2-kpi-sub">
                {criticalOpen} critical · {highOpen} high · {mediumOpen} medium · {lowOpen} low · {findings.length} total
              </div>
            </div>
            <div className="pm2-kpi">
              <div className="pm2-kpi-top">
                <span>Triaged findings</span>
                <CheckCircle2 size={14} aria-hidden="true" />
              </div>
              <div className="pm2-kpi-val">{fmtNum(triagedFindings.length)}</div>
              <div className="pm2-kpi-sub">
                {confirmedCount} confirmed · {fixedCount} fixed · {acceptedCount} accepted · {falsePositiveCount} false positive
              </div>
            </div>
            <div className="pm2-kpi">
              <div className="pm2-kpi-top">
                <span>Recon runs</span>
                <Activity size={14} aria-hidden="true" />
              </div>
              <div className="pm2-kpi-val">{fmtNum(runs.length)}</div>
              <div className="pm2-kpi-sub">
                {targetActiveRun
                  ? "run in progress"
                  : runs[0]
                    ? `last: ${normRunStatus(runs[0].status)} · ${fmtNum(status?.stats?.agents ?? 0)} agent(s) spawned`
                    : "no runs recorded for this target yet"}
              </div>
            </div>
            <div className="pm2-kpi pm2-kpi-cost">
              <div className="pm2-kpi-top">
                <span>Tool calls</span>
                <Cpu size={14} aria-hidden="true" />
              </div>
              <div className="pm2-kpi-val ppx-kpi-amount">{fmtNum(requestsSent)}</div>
              <div className="pm2-kpi-sub">
                {activeRun
                  ? `${fmtNum(activeRun.requests ?? 0)} by the active run`
                  : "MCP + Docker sandbox executions recorded"}
              </div>
            </div>
            <div className="pm2-kpi" title={llmTooltip}>
              <div className="pm2-kpi-top">
                <span>LLM cost · USD vendor rates</span>
                <Sparkles size={14} aria-hidden="true" />
              </div>
              <div className="pm2-kpi-val ppx-kpi-amount">{llmCalls ? fmtUsd(llmTotals.costUsd) : "—"}</div>
              <div className="pm2-kpi-sub">
                {llmCalls ? (
                  <>
                    {fmtNum(llmTotals.totalTokens)} tokens · {fmtNum(llmCalls)} call(s)
                    {llmSourceLabel ? ` · ${llmSourceLabel}` : ""}
                    {llmVendor?.ok && vendorRemainingParts.length > 0 ? (
                      <>
                        <br />
                        <span className="ppx-ok">API remaining: {vendorRemainingParts.join(" · ")}</span>
                      </>
                    ) : null}
                  </>
                ) : (
                  "No LLM usage recorded yet."
                )}
              </div>
            </div>
            <div className="pm2-kpi">
              <div className="pm2-kpi-top">
                <span>Attack graph</span>
                <Network size={14} aria-hidden="true" />
              </div>
              <div className="pm2-kpi-val">{fmtNum(graphStats.nodes)}</div>
              <div className="pm2-kpi-sub">
                {fmtNum(graphStats.edges)} edges · {targetId ? `${targetId} boards` : "multi-board knowledge graphs"}
              </div>
            </div>
          </div>

          {/* setup banner */}
          {targets.length === 0 && runs.length === 0 && !activeRun && (
            <section className="pm2-banner">
              <h2>
                <Sparkles size={16} aria-hidden="true" /> Set up full-spectrum red team
              </h2>
              <p className="pm2-muted" style={{ margin: 0 }}>
                Add a web or API target, confirm a working LLM in Settings, then start a run. You can also type
                multiple targets and/or a natural-language mission (for example “find subdomains of every
                google.com and do the testing”) directly in the Start a run box below — any targets found are
                added automatically. A live LLM orchestrator
                spawns child agents (which can spawn their own agents). The harness ships no built-in recon or scanner
                tools: each agent chooses the best tool through the cybersecurity-tool-enforcer MCP and executes it in
                its own Docker sandbox shell. Agents record evidence-backed findings and the LLM writes the report
                narrative. Every target is treated as authorised under the always-signed SoW; the engine records the
                agent tree, MCP calls, sandbox commands and exact actions, builds the attack-surface graph and exports
                the report.
              </p>
              <div className="pp-row">
                <button type="button" className="pp-btn" onClick={() => setView("settings")}>
                  <SettingsIcon size={14} aria-hidden="true" /> Open Settings
                </button>
              </div>
            </section>
          )}

          {/* run launcher — live multi-agent runtime */}
          <CollapsiblePanel
            collapseKey="overview:start-run"
            panelClass="pm2-panel"
            headClass="pm2-panel-head"
            icon={<Play size={15} aria-hidden="true" />}
            title="Start a run"
            right={
              <span className="pm2-muted">
                {status?.service?.phaseName || "Agentic Red Team"} · full-spectrum{llmPair ? ` · ${llmPair}` : ""}
              </span>
            }
          >
            <textarea
              className="pm2-goal"
              rows={5}
              value={goal}
              onChange={(e) => setGoal(e.target.value)}
              placeholder={
                "Enter multiple targets and/or a mission, e.g.\n" +
                "find subdomains of every google.com and do the testing\n\n" +
                "or paste targets:\n" +
                "https://app.example.com\n" +
                "api.example.com\n" +
                "*.example.org\n" +
                "10.0.0.0/24\n" +
                "Check for auth and business-logic flaws."
              }
              aria-label="Targets and mission input"
            />
            <div className="ppx-muted ppx-small">
              URLs, bare domains, wildcards (<span className="ppx-mono">*.example.com</span>), IPs, CIDRs and IP
              ranges found anywhere in this box are auto-detected, added as targets if new, and used for this run.
              If none are found, the selected/all configured targets are used. The full text becomes the mission goal.
            </div>
            {targetId ? (
              <div className="ppx-live-note">
                Selected target: <b>{targetId}</b> — used when no explicit targets are written above. Explicit target
                values in the text are added/used for this run instead.
              </div>
            ) : (
              <div className="ppx-muted ppx-small">
                {targets.length
                  ? `Explicit targets in the text override the configured set; otherwise all ${targets.length} configured target${targets.length === 1 ? "" : "s"} are included.`
                  : "No targets configured yet — type one or more targets above and start the run."}
              </div>
            )}
            {programs.length > 0 && (
              <div className="ppx-live-note">
                <b>Programs</b>{" "}
                {programs.map((p: any) => (
                  <button
                    key={p.id}
                    type="button"
                    className="pp-btn pp-btn-ghost pp-btn-sm"
                    style={{ marginLeft: 6 }}
                    disabled={busy !== null || !!activeRun || !llmOk}
                    onClick={() => void startProgramRun(String(p.id))}
                    title={`Run all ${p.targetCount} target(s) in program ${p.id} sequentially with shared program knowledge`}
                  >
                    {busy === `program-${p.id}` ? "Starting…" : `Run ${p.id} (${p.targetCount})`}
                  </button>
                ))}
              </div>
            )}
            <div className="pp-row" style={{ justifyContent: "flex-end" }}>
              <div className="pp-row">
                {!llmOk && (
                  <span className="pp-error">Configure a working LLM in Settings first — every run is driven by the live LLM.</span>
                )}
                {!targets.length && !goal.trim() && (
                  <span className="pp-error">Type one or more targets (e.g. google.com or https://app.example.com), or add targets in Settings.</span>
                )}
                <button
                  type="button"
                  className="pp-btn"
                  onClick={() => void startRun()}
                  disabled={busy !== null || !!activeRun || (!targets.length && !goal.trim()) || !llmOk}
                >
                  <Play size={14} aria-hidden="true" />{" "}
                  {busy === "run" ? "Starting…" : activeRun ? "Running…" : "Start run"}
                </button>
              </div>
            </div>
          </CollapsiblePanel>

          {/* recent runs */}
          <CollapsiblePanel
            collapseKey="overview:recent-runs"
            panelClass="pm2-panel"
            headClass="pm2-panel-head"
            icon={<FileText size={15} aria-hidden="true" />}
            title="Recent runs"
            subtitle={
              <>
                ({runs.length}
                {targetId ? ` · ${targetId}` : ""})
              </>
            }
            right={
              <button
                type="button"
                className="pp-btn pp-btn-ghost pp-btn-sm"
                onClick={() => {
                  setRunSel(null);
                  setView("runs");
                }}
              >
                All runs <ChevronRight size={12} />
              </button>
            }
          >
            {!runs.length ? (
              <div className="pm2-empty">
                No runs recorded{targetId ? ` for ${targetId}` : ""} yet. Start a red-team run to see the spawned
                agents, their tool actions and reports here.
              </div>
            ) : (
              <div className="ppx-run-list">
                {runs.slice(0, 5).map((r) => {
                  const st = normRunStatus(r.status);
                  const newCount = r.newCount ?? r.newFindings ?? 0;
                  const targetCount = r.targetCount ?? (r.targetIds || []).length;
                  return (
                    <button
                      key={r.id}
                      type="button"
                      className="ppx-run-row"
                      onClick={() => {
                        setRunSel(r.id);
                        setView("runs");
                      }}
                    >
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
                        <div className="ppx-run-row-goal">
                          {shortText(r.goal || "Full-spectrum red-team run", 170)}
                        </div>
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
                        <span className="ppx-ok">
                          <b>{fmtNum(newCount)}</b> new
                        </span>
                        <span>
                          <b>{fmtNum(r.requests)}</b> tool calls
                        </span>
                        <ChevronRight size={16} />
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </CollapsiblePanel>

          {/* findings */}
          <CollapsiblePanel
            collapseKey="overview:findings"
            panelClass="pm2-panel"
            headClass="pm2-panel-head"
            icon={<ShieldAlert size={15} aria-hidden="true" />}
            title="Findings"
            subtitle={
              <>
                ({filteredFindings.length} shown{targetId ? ` · target ${targetId}` : ""})
              </>
            }
            right={
              <div className="pp-row">
                <span className="pm2-search">
                  <Search size={14} aria-hidden="true" />
                  <input
                    className="pp-input"
                    placeholder="Search ID, title, category, location…"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    aria-label="Search findings"
                  />
                </span>
                <select
                  className="pp-select"
                  style={{ width: "auto" }}
                  value={fSeverity}
                  onChange={(e) => setFSeverity(e.target.value)}
                  aria-label="Severity filter"
                >
                  <option value="all">All severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="unknown">Unknown</option>
                </select>
              </div>
            }
          >
            <div className="pm2-filters">
              {FINDING_FILTERS.map((f) => (
                <button
                  key={f.id}
                  type="button"
                  className={`pm2-chipbtn${fStatus === f.id ? " active" : ""}`}
                  aria-pressed={fStatus === f.id}
                  onClick={() => setFStatus(f.id)}
                >
                  {f.label} <span className="n">{statusCounts[f.id] ?? 0}</span>
                </button>
              ))}
            </div>
            {!findings.length ? (
              <div className="pm2-empty">
                No findings recorded{targetId ? ` for target ${targetId}` : ""} yet. Start a red-team run —
                findings come from the live LLM agents reviewing observed responses and can be triaged here.
              </div>
            ) : !filteredFindings.length ? (
              <div className="pm2-empty">No findings match these filters.</div>
            ) : (
              <div className="pp-table-wrap pm2-scroll" style={{ maxHeight: 460 }}>
                <table className="pm2-table">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Finding</th>
                      <th>Target</th>
                      <th>Location</th>
                      <th>Status</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredFindings.map((f) => (
                      <tr key={f.id}>
                        <td>
                          <span className={sevClass(f.severity)}>{f.severity}</span>
                        </td>
                        <td>
                          <b>{shortText(f.title || "", 110)}</b>
                          <div className="pm2-muted">
                            <span className="pm2-mono">{f.id}</span>
                            {f.category ? ` · ${f.category}` : ""}
                          </div>
                        </td>
                        <td className="pm2-mono">{f.targetId}</td>
                        <td>
                          <span className="pm2-mono" title={f.location || ""}>
                            {shortText(f.location || "—", 64)}
                          </span>
                        </td>
                        <td>
                          <span className={stClass(f.status)}>{STATUS_LABEL[f.status] || f.status}</span>
                        </td>
                        <td>
                          <button
                            type="button"
                            className="pp-btn pp-btn-ghost pp-btn-sm"
                            onClick={() => setDrawerId(f.id)}
                          >
                            Inspect <ChevronRight size={12} aria-hidden="true" />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CollapsiblePanel>
        </div>
      )}

      {/* finding dossier drawer */}
      {drawerId && (
        <div className="ppx-drawer-backdrop" onClick={() => setDrawerId(null)} role="presentation">
          <aside className="ppx-drawer" onClick={(e) => e.stopPropagation()} aria-label="Finding details">
            <div className="ppx-drawer-head">
              <div>
                <span className="ppx-kicker">Finding dossier · {drawerId}</span>
                <h3>{detail ? shortText(detail.title || detail.id, 110) : "Loading…"}</h3>
                {detail && (
                  <div className="ppx-row" style={{ gap: "0.4rem", marginTop: 6, flexWrap: "wrap" }}>
                    <SevPill severity={detail.severity} />
                    <StatusPill status={detail.status} />
                    <span className="ppx-muted">
                      {detail.targetId}
                      {detail.category ? ` · ${detail.category}` : ""}
                      {detail.confidence ? ` · confidence ${detail.confidence}` : ""}
                    </span>
                  </div>
                )}
              </div>
              <button
                type="button"
                className="pp-btn pp-btn-ghost pp-btn-sm"
                onClick={() => setDrawerId(null)}
                aria-label="Close"
              >
                <X size={14} />
              </button>
            </div>
            {detailQ.error && (
              <div className="ppx-error">{String((detailQ.error as Error)?.message || detailQ.error)}</div>
            )}
            {!detail && detailQ.isLoading && <div className="ppx-muted">Loading finding…</div>}
            {detail && (
              <>
                {detail.description && (
                  <div className="ppx-drawer-section">
                    <div className="ppx-drawer-label">Description</div>
                    <p className="ppx-detail-desc">{detail.description}</p>
                  </div>
                )}
                {detail.location && (
                  <div className="ppx-muted ppx-small">
                    Location: <span className="ppx-mono">{detail.location}</span>
                  </div>
                )}

                <div className="ppx-drawer-section">
                  <div className="ppx-drawer-label">Triage</div>
                  <div className="rt-triage-form">
                    <div className="rt-triage-row">
                      <label className="pp-field">
                        <span>Status</span>
                        <select
                          className="pp-select"
                          value={triageStatus}
                          onChange={(e) => setTriageStatus(e.target.value)}
                        >
                          {FINDING_STATUSES.map((s) => (
                            <option key={s.id} value={s.id}>
                              {s.label}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label className="pp-field" style={{ flex: 2 }}>
                        <span>Operator note (optional)</span>
                        <input
                          className="pp-input"
                          maxLength={2000}
                          value={triageNote}
                          onChange={(e) => setTriageNote(e.target.value)}
                          placeholder="Why this status? Evidence, ticket, retest notes…"
                        />
                      </label>
                    </div>
                    <div className="rt-triage-actions">
                      <button
                        type="button"
                        className="pp-btn pp-btn-sm"
                        disabled={busy === "triage"}
                        onClick={() => void saveTriage()}
                      >
                        <Save size={13} aria-hidden="true" /> {busy === "triage" ? "Saving…" : "Save triage"}
                      </button>
                      <span className="ppx-muted ppx-small">
                        {triageStatus === detail.status &&
                        triageNote.trim() === String(detail.statusNote || "").trim()
                          ? "No unsaved changes"
                          : "Unsaved changes · re-runs keep the operator status"}
                      </span>
                    </div>
                  </div>
                </div>

                <div className="ppx-drawer-section">
                  <div className="ppx-drawer-label">Vulnerability report</div>
                  <div className="rt-report-box">
                    <div className="rt-report-controls">
                      <button
                        type="button"
                        className="pp-btn pp-btn-sm"
                        disabled={busy === "report"}
                        onClick={() => void generateFindingReport()}
                      >
                        <FileText size={13} aria-hidden="true" />{" "}
                        {busy === "report"
                          ? "Generating…"
                          : findingReportAvailable
                            ? "Regenerate report"
                            : "Generate report"}
                      </button>
                      <label
                        className="ppx-check"
                        title="Capture a fresh full-page screenshot via ProofFrame using an ephemeral headless Chromium session."
                      >
                        <input
                          type="checkbox"
                          checked={captureScreenshot}
                          disabled={busy === "report"}
                          onChange={(e) => setCaptureScreenshot(e.target.checked)}
                        />
                        Capture fresh screenshot
                      </label>
                    </div>
                    {findingReportQ.isLoading ? (
                      <div className="ppx-muted ppx-small">Loading report…</div>
                    ) : findingReportAvailable ? (
                      <>
                        <div className="rt-report-meta">
                          Generated {fmtWhen(findingReport.generatedAt)} · target {findingReport.targetId}
                          {findingReport.llm?.model
                            ? ` · ${findingReport.llm.provider} · ${findingReport.llm.model}`
                            : ""}
                          {findingReport.llm?.attempt
                            ? ` · attempt ${findingReport.llm.attempt}/${findingReport.llm.maxAttempts || 3}`
                            : ""}
                          {findingReport.llm?.compactFallback ? " · compact fallback" : ""}
                          {` · screenshots: ${findingReport.screenshotStatus || "none"} (${(findingReport.screenshots || []).length})`}
                        </div>
                        {findingReport.meta?.captureReason &&
                          (findingReport.screenshotStatus === "unavailable" ||
                            findingReport.screenshotStatus === "failed") && (
                            <div className="ppx-muted ppx-small">
                              Screenshot capture {findingReport.screenshotStatus}:{" "}
                              {findingReport.meta.captureReason}
                            </div>
                          )}
                        <div className="rt-report-title">{findingReport.report.title}</div>
                        <div className="rt-report-cvss">
                          <SevPill severity={findingReport.report.severity || "unknown"} />
                          <span>
                            CVSS 3.1{" "}
                            {typeof findingReport.report.cvssScore === "number"
                              ? findingReport.report.cvssScore.toFixed(1)
                              : "—"}
                          </span>
                          {findingReport.report.cvssVector && (
                            <code className="rt-report-vector">{findingReport.report.cvssVector}</code>
                          )}
                        </div>
                        <div className="rt-report-field">
                          <div className="ppx-drawer-label">Summary</div>
                          <p className="rt-report-text">{findingReport.report.summary || "—"}</p>
                        </div>
                        <div className="rt-report-field">
                          <div className="ppx-drawer-label">Affected asset</div>
                          <p className="rt-report-text">{findingReport.report.affectedAsset || "—"}</p>
                        </div>
                        <div className="rt-report-field">
                          <div className="ppx-drawer-label">Affected location</div>
                          <p className="rt-report-text">{findingReport.report.affectedLocation || "—"}</p>
                        </div>
                        <div className="rt-report-field">
                          <div className="ppx-drawer-label">Description</div>
                          <p className="rt-report-text">{findingReport.report.description || "—"}</p>
                        </div>
                        <div className="rt-report-field">
                          <div className="ppx-drawer-label">Impact</div>
                          <p className="rt-report-text">{findingReport.report.impact || "—"}</p>
                        </div>
                        <div className="rt-report-field">
                          <div className="ppx-drawer-label">Proof of concept</div>
                          <p className="rt-report-text">{findingReport.report.proofOfConcept || "—"}</p>
                        </div>
                        {(findingReport.report.stepsToReproduce || []).length > 0 && (
                          <div className="rt-report-field">
                            <div className="ppx-drawer-label">Steps to reproduce</div>
                            <ol className="rt-report-list">
                              {findingReport.report.stepsToReproduce.map((step: string, i: number) => (
                                <li key={i}>{step}</li>
                              ))}
                            </ol>
                          </div>
                        )}
                        {findingReport.report.evidenceNotes && (
                          <div className="rt-report-field">
                            <div className="ppx-drawer-label">Evidence notes</div>
                            <p className="rt-report-text">{findingReport.report.evidenceNotes}</p>
                          </div>
                        )}
                        <div className="rt-report-field">
                          <div className="ppx-drawer-label">Remediation</div>
                          <p className="rt-report-text">{findingReport.report.remediation || "—"}</p>
                        </div>
                        {(findingReport.report.references || []).length > 0 && (
                          <div className="rt-report-field">
                            <div className="ppx-drawer-label">References</div>
                            <div className="rt-report-refs">
                              {findingReport.report.references.map((ref: string, i: number) =>
                                /^https?:\/\//i.test(ref) ? (
                                  <a
                                    key={i}
                                    className="ppx-link"
                                    href={ref}
                                    target="_blank"
                                    rel="noreferrer"
                                  >
                                    {ref}
                                  </a>
                                ) : (
                                  <span key={i}>{ref}</span>
                                ),
                              )}
                            </div>
                          </div>
                        )}
                        <div className="rt-report-field">
                          <div className="ppx-drawer-label">Limitations</div>
                          {(findingReport.report.limitations || []).length > 0 ? (
                            <ul className="rt-report-list">
                              {findingReport.report.limitations.map((note: string, i: number) => (
                                <li key={i}>{note}</li>
                              ))}
                            </ul>
                          ) : (
                            <div className="ppx-muted ppx-small">None recorded.</div>
                          )}
                        </div>
                        <div className="rt-report-field">
                          <div className="ppx-drawer-label">Screenshots</div>
                          {(findingReport.screenshots || []).length ? (
                            <div className="rt-report-shots">
                              {(findingReport.screenshots || []).map((shot: any) => {
                                const shotUrl = `${findingReportBase}/screenshots/${encodeURIComponent(String(shot.id))}`;
                                const isImpact =
                                  shot.role === "impact_evidence" || !!shot.sensitiveData;
                                return (
                                  <figure key={shot.id} className="rt-shot">
                                    <button
                                      type="button"
                                      className="rt-shot-imgbtn"
                                      title="Click to view full-size screenshot"
                                      onClick={() =>
                                        setShotPreview({
                                          url: shotUrl,
                                          label: shot.label || "Report screenshot",
                                          caption: shot.caption || "",
                                        })
                                      }
                                    >
                                      <img
                                        src={shotUrl}
                                        alt={shot.label || "Report screenshot"}
                                        loading="lazy"
                                      />
                                    </button>
                                    <figcaption>
                                      <div className="rt-shot-head">
                                        <span>{shot.label || shot.kind || "Screenshot"}</span>
                                        <span
                                          className={`rt-shot-badge${isImpact ? " impact" : shot.external ? " ext" : ""}`}
                                        >
                                          {isImpact
                                            ? "Actual data disclosed · rendered evidence"
                                            : shot.external
                                              ? "External · origin unverified"
                                              : "Provenance verified"}
                                        </span>
                                      </div>
                                      {shot.caption && <span>{shot.caption}</span>}
                                      <span className="ppx-muted ppx-small">
                                        {shot.kind}
                                        {shot.method ? ` · ${shot.method}` : ""} · {shot.width}×
                                        {shot.height} · sha256{" "}
                                        {String(shot.sha256 || "").slice(0, 16)}… · click image to
                                        enlarge
                                      </span>
                                    </figcaption>
                                  </figure>
                                );
                              })}
                            </div>
                          ) : (
                            <div className="ppx-muted ppx-small">No verified screenshots attached.</div>
                          )}
                        </div>
                        <div className="rt-report-links">
                          <a
                            className="ppx-link"
                            href={`${findingReportBase}?format=html`}
                            target="_blank"
                            rel="noreferrer"
                          >
                            Open HTML
                          </a>
                          <a
                            className="ppx-link"
                            href={`${findingReportBase}?format=md`}
                            target="_blank"
                            rel="noreferrer"
                          >
                            Open Markdown
                          </a>
                        </div>
                        <div className="rt-report-links">
                          <a
                            className="pp-btn pp-btn-ghost pp-btn-sm"
                            href={`${findingReportBase}?format=html&download=1`}
                          >
                            <Download size={12} /> HTML
                          </a>
                          <a
                            className="pp-btn pp-btn-ghost pp-btn-sm"
                            href={`${findingReportBase}?format=md&download=1`}
                          >
                            <Download size={12} /> MD
                          </a>
                          <a
                            className="pp-btn pp-btn-ghost pp-btn-sm"
                            href={`${findingReportBase}?format=pdf`}
                            target="_blank"
                            rel="noreferrer"
                          >
                            <FileText size={12} /> PDF
                          </a>
                          <a
                            className="pp-btn pp-btn-ghost pp-btn-sm"
                            href={`${findingReportBase}?format=pdf&download=1`}
                          >
                            <Download size={12} /> PDF download
                          </a>
                        </div>
                      </>
                    ) : (
                      <div className="ppx-muted ppx-small">
                        No vulnerability report stored yet. Reports are drafted automatically in
                        parallel as soon as a finding is recorded; this panel refreshes
                        automatically. Manual draft also uses the recorded evidence and can render
                        an actual disclosed-data screenshot.
                      </div>
                    )}
                    {findingReportQ.error && (
                      <div className="ppx-error">
                        {String((findingReportQ.error as Error)?.message || findingReportQ.error)}
                      </div>
                    )}
                  </div>
                </div>

                <div className="ppx-drawer-section">
                  <div className="ppx-drawer-label">Status history</div>
                  {!(detail.statusHistory || []).length && (
                    <div className="ppx-muted">No recorded status transitions yet.</div>
                  )}
                  {(detail.statusHistory || []).map((h: any) => (
                    <div key={h.id} className="ppx-history-item">
                      <div className="ppx-row" style={{ gap: "0.4rem", alignItems: "center", flexWrap: "wrap" }}>
                        {h.fromStatus ? <StatusPill status={h.fromStatus} /> : <span className="ppx-muted">—</span>}
                        <span className="ppx-muted">→</span>
                        <StatusPill status={h.toStatus} />
                        <span className="ppx-muted ppx-small">
                          {fmtWhen(h.createdAt)} · {h.actor || "system"}
                          {h.runId ? ` · ${h.runId}` : ""}
                        </span>
                      </div>
                      {h.note && <p className="ppx-detail-desc">{h.note}</p>}
                    </div>
                  ))}
                </div>

                {detail.remediation && (
                  <div className="ppx-drawer-section">
                    <div className="ppx-drawer-label">Remediation guidance</div>
                    <p className="ppx-detail-desc">{detail.remediation}</p>
                  </div>
                )}

                {detail.evidence != null && (
                  <div className="ppx-drawer-section">
                    <div className="ppx-drawer-label">Evidence</div>
                    {typeof detail.evidence === "string" ? (
                      <pre className="ppx-json">{detail.evidence}</pre>
                    ) : (
                      <JsonBlock value={detail.evidence} maxHeight={280} />
                    )}
                  </div>
                )}

                {detail.references && detail.references.length > 0 && (
                  <div className="ppx-drawer-section">
                    <div className="ppx-drawer-label">References</div>
                    {detail.references.map((r: string) => (
                      <div key={r} className="ppx-small">
                        <a href={r} target="_blank" rel="noreferrer" className="ppx-link">
                          {r}
                        </a>
                      </div>
                    ))}
                  </div>
                )}

                <div className="ppx-muted ppx-small">
                  First seen {fmtWhen(detail.firstSeen)} · last seen {fmtWhen(detail.lastSeen)} · seen{" "}
                  {fmtNum(detail.seenCount ?? 1)}×{detail.lastRunId ? ` · last run ${detail.lastRunId}` : ""}
                  {detail.fingerprint ? ` · fingerprint ${detail.fingerprint}` : ""}
                </div>
              </>
            )}
          </aside>
        </div>
      )}

      {shotPreview && (
        <div
          className="rt-shot-lightbox"
          onClick={() => setShotPreview(null)}
          role="presentation"
        >
          <div
            className="rt-shot-lightbox-body"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-modal="true"
            aria-label="Screenshot preview"
          >
            <div className="rt-shot-lightbox-head">
              <div>
                <b>{shotPreview.label}</b>
                {shotPreview.caption && (
                  <div className="ppx-muted ppx-small">{shotPreview.caption}</div>
                )}
              </div>
              <div className="ppx-row" style={{ gap: "0.35rem", flexWrap: "wrap" }}>
                <a
                  className="pp-btn pp-btn-ghost pp-btn-sm"
                  href={shotPreview.url}
                  target="_blank"
                  rel="noreferrer"
                >
                  Open image
                </a>
                <button
                  type="button"
                  className="pp-btn pp-btn-ghost pp-btn-sm"
                  aria-label="Close image preview"
                  onClick={() => setShotPreview(null)}
                >
                  <X size={14} />
                </button>
              </div>
            </div>
            <img
              className="rt-shot-lightbox-img"
              src={shotPreview.url}
              alt={shotPreview.label}
            />
          </div>
        </div>
      )}

      {view === "overview" && (
        <div className="ppx-muted ppx-small" style={{ marginTop: 4 }}>
          <Cpu size={11} style={{ verticalAlign: -1 }} /> {fmtNum(findings.length)} finding(s) and{" "}
          {fmtNum(graphStats.nodes)} graph node(s) across {targets.length} target{targets.length === 1 ? "" : "s"} ·
          live multi-agent LLM engine (root orchestrator, spawned agents, cybersecurity-tool-enforcer MCP calls,
          per-agent Docker sandbox commands and report narrative) · run traces, agent trees, exact actions and
          exportable reports live in the Runs and Activity Log tabs.
        </div>
      )}
    </div>
  );
}
