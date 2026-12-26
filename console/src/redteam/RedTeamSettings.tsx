import { Fragment, useCallback, useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { KeyRound, Plus, RefreshCw, Save, ShieldCheck, Sparkles, Trash2, Zap } from "lucide-react";
import { REDTEAM_BASE, rt, rtDel, rtPost, rtPut } from "../redteam";
import { CollapsiblePanel, fmtDur, fmtNum, fmtUsd } from "./shared";

/* ------------------------------------------------------------------ form shapes */
type TargetForm = {
  id: string;
  kind: string;
  url: string;
  description: string;
  tags: string;
  program: string;
};

function blankTarget(): TargetForm {
  return {
    id: "",
    kind: "auto",
    url: "",
    description: "",
    tags: "",
    program: "",
  };
}

function targetToForm(t: any): TargetForm {
  return {
    id: String(t?.id || ""),
    kind: String(t?.kind || "web"),
    url: String(t?.url || ""),
    description: String(t?.description || ""),
    tags: (t?.tags || []).join(", "),
    program: String(t?.program || ""),
  };
}

const TARGET_KINDS: Array<{ value: string; label: string }> = [
  { value: "auto", label: "Auto-detect from value" },
  { value: "web", label: "Web application (http/https URL)" },
  { value: "api", label: "API service (http/https URL)" },
  { value: "domain", label: "Exact host / domain (no subdomains)" },
  { value: "wildcard", label: "Wildcard domain (*.example.com)" },
  { value: "ip", label: "Single IP address" },
  { value: "cidr", label: "CIDR / IP network (10.0.0.0/24)" },
  { value: "ip_range", label: "IP range (192.168.1.10-192.168.1.50)" },
];

function llmFormFrom(l: any) {
  const d = l || {};
  return {
    provider: String(d.provider || "opencode-go"),
    baseUrl: String(d.baseUrl || "https://opencode.ai/zen/go/v1"),
    model: String(d.model || "deepseek-v4.1-flash"),
    apiKeyFile: String(d.apiKeyFile || "secrets/llm.key"),
    apiKeyEnv: String(d.apiKeyEnv || "REDTEAM_LLM_API_KEY"),
    timeoutSeconds: String(d.timeoutSeconds ?? 120),
    maxRetries: String(d.maxRetries ?? 4),
    retryBackoffSeconds: String(d.retryBackoffSeconds ?? 1),
    reasoningEffort: String(d.reasoningEffort || "auto"),
    apiKey: "",
  };
}

type ExtraMcpRow = {
  name: string;
  command: string;
  env: string;
  timeoutSeconds: string;
};

function envToLines(env: any): string {
  if (!env || typeof env !== "object") return "";
  return Object.entries(env)
    .map(([k, v]) => `${k}=${String(v ?? "")}`)
    .join("\n");
}

function parseEnvLines(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const idx = line.indexOf("=");
    if (idx <= 0) throw new Error(`Invalid environment line "${line}" (use KEY=VALUE).`);
    const key = line.slice(0, idx).trim();
    const value = line.slice(idx + 1);
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      throw new Error(`Invalid environment variable name "${key}".`);
    }
    out[key] = value;
  }
  return out;
}

function engineFormFrom(e: any) {
  const d = e || {};
  const extraRows: ExtraMcpRow[] = Object.entries(d.extraMcpServers || {}).map(
    ([name, raw]: [string, any]) => ({
      name,
      command: String(raw?.command || ""),
      env: envToLines(raw?.env),
      timeoutSeconds: String(raw?.timeoutSeconds ?? 60),
    }),
  );
  if (d.mitmStudioMcpCommand && !extraRows.some((r) => r.name === "mitm-studio")) {
    extraRows.unshift({
      name: "mitm-studio",
      command: String(d.mitmStudioMcpCommand || ""),
      env: d.mitmStudioUrl ? `MITM_STUDIO_URL=${String(d.mitmStudioUrl)}` : "",
      timeoutSeconds: "60",
    });
  }
  return {
    unrestrictedAuthorization: d.unrestrictedAuthorization !== false,
    redTeamMode: d.redTeamMode === true,
    dataIntegrityRule: d.dataIntegrityRule !== false,
    maxStepsPerAgent: String(d.maxStepsPerAgent ?? 0),
    maxAgentsPerTarget: String(d.maxAgentsPerTarget ?? 0),
    maxParallelAgents: String(d.maxParallelAgents ?? 8),
    maxDepth: String(d.maxDepth ?? 0),
    maxSandboxSeconds: String(d.maxSandboxSeconds ?? 3600),
    maxCoverageRounds: String(d.maxCoverageRounds ?? 0),
    maxGapAgentsPerRound: String(d.maxGapAgentsPerRound ?? 0),
    coverageReview: d.coverageReview !== false,
    sandboxBackend: String(d.sandboxBackend || "docker"),
    instaboxMachine: String(d.instaboxMachine || ""),
    instaboxAccount: String(d.instaboxAccount || ""),
    instaboxScript: String(d.instaboxScript || ""),
    extraMcpServers: extraRows,
  };
}

function splitTags(v: string): string[] {
  return String(v || "")
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);
}

type Props = { notify: (msg: string, bad?: boolean) => void };

export function RedTeamSettings({ notify }: Props) {
  const qc = useQueryClient();
  const [cfg, setCfg] = useState<any>(null);
  const [loadError, setLoadError] = useState("");
  const [llmForm, setLlmForm] = useState<any>(null);
  const [engineForm, setEngineForm] = useState<any>(null);
  const [editing, setEditing] = useState<TargetForm | null>(null);
  const [bulkOpen, setBulkOpen] = useState(false);
  const [bulkText, setBulkText] = useState("");
  const [bulkDescription, setBulkDescription] = useState("");
  const [bulkTags, setBulkTags] = useState("");
  const [bulkProgram, setBulkProgram] = useState("");
  const [testResult, setTestResult] = useState<any | null>(null);
  const [testPending, setTestPending] = useState<string | null>(null);
  const [llmTest, setLlmTest] = useState<any | null>(null);
  const [llmTesting, setLlmTesting] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);

  const invalidate = useCallback(() => {
    void qc.invalidateQueries({ predicate: (q) => String(q.queryKey[0] || "").startsWith("rt-") });
  }, [qc]);

  const applyConfig = useCallback((data: any) => {
    setCfg(data);
    setLlmForm(llmFormFrom(data?.llm));
    setEngineForm(engineFormFrom(data?.engine));
  }, []);

  const loadConfig = useCallback(async () => {
    try {
      const data = await rt<any>("/api/config");
      applyConfig(data);
      setLoadError("");
    } catch (e: any) {
      setLoadError(String(e?.message || e));
    }
  }, [applyConfig]);

  useEffect(() => {
    void loadConfig();
  }, [loadConfig]);

  if (loadError) {
    return (
      <div className="pp-page">
        <div className="pp-card">
          <div className="pp-error">
            Could not load RedTeam Harness settings from {REDTEAM_BASE}: {loadError}
          </div>
          <div>
            <button type="button" className="pp-btn" onClick={() => void loadConfig()}>
              <RefreshCw size={14} /> Retry
            </button>
          </div>
        </div>
      </div>
    );
  }
  if (!cfg || !llmForm || !engineForm) {
    return (
      <div className="pp-page">
        <div className="pp-card">
          <div className="pp-muted">Loading RedTeam Harness settings…</div>
        </div>
      </div>
    );
  }

  const targets: any[] = cfg.targets || [];
  const authModeLabel = cfg?.engine?.redTeamMode
    ? "Red Team Mode — unrestricted offensive testing"
    : cfg?.engine?.unrestrictedAuthorization !== false
      ? "Unrestricted authorized testing — default"
      : "Restricted / non-destructive verification";
  const dataRuleLabel = cfg?.engine?.dataIntegrityRule !== false
    ? "Data-integrity rule ON — Never modify or delete data you do not own"
    : "Data-integrity rule OFF — disabled by operator";
  const groupedTargets = (() => {
    const map = new Map<string, any[]>();
    for (const t of targets) {
      const key = String(t.program || "").trim();
      const bucket = map.get(key) || [];
      bucket.push(t);
      map.set(key, bucket);
    }
    return Array.from(map.entries())
      .sort(([a], [b]) => (a === "" ? 1 : b === "" ? -1 : a.localeCompare(b)))
      .map(([program, items]) => ({ program, items }));
  })();
  const editingExists = !!editing && targets.some((x: any) => String(x.id) === editing.id.trim());

  const setEdit = (patch: Partial<TargetForm>) => setEditing((e) => (e ? { ...e, ...patch } : e));
  const setLlmField = (patch: Record<string, any>) => setLlmForm((f: any) => ({ ...f, ...patch }));
  const setEngineField = (patch: Record<string, any>) => setEngineForm((f: any) => ({ ...f, ...patch }));
  const setExtraMcpRow = (idx: number, patch: Partial<ExtraMcpRow>) =>
    setEngineForm((f: any) => ({
      ...f,
      extraMcpServers: (f.extraMcpServers || []).map((row: ExtraMcpRow, i: number) =>
        i === idx ? { ...row, ...patch } : row,
      ),
    }));
  const addExtraMcpRow = () =>
    setEngineForm((f: any) => ({
      ...f,
      extraMcpServers: [
        ...(f.extraMcpServers || []),
        { name: "", command: "", env: "", timeoutSeconds: "60" },
      ],
    }));
  const removeExtraMcpRow = (idx: number) =>
    setEngineForm((f: any) => ({
      ...f,
      extraMcpServers: (f.extraMcpServers || []).filter((_: ExtraMcpRow, i: number) => i !== idx),
    }));

  const saveEngine = async () => {
    const extraServers: Record<string, any> = {};
    try {
      for (const row of (engineForm.extraMcpServers || []) as ExtraMcpRow[]) {
        const name = String(row.name || "").trim();
        const command = String(row.command || "").trim();
        if (!name && !command) continue;
        if (!name || !command) {
          throw new Error("Each extra MCP server needs both a name and a command.");
        }
        if (extraServers[name]) {
          throw new Error(`Duplicate extra MCP server name "${name}".`);
        }
        const timeoutSeconds = Number(row.timeoutSeconds || 60);
        if (!Number.isFinite(timeoutSeconds)) {
          throw new Error(`Invalid timeout for MCP server "${name}".`);
        }
        extraServers[name] = {
          command,
          env: parseEnvLines(row.env),
          timeoutSeconds,
        };
      }
    } catch (e: any) {
      notify(String(e?.message || e), true);
      return;
    }
    const payload = {
      unrestrictedAuthorization: !!engineForm.unrestrictedAuthorization,
      redTeamMode: !!engineForm.redTeamMode,
      dataIntegrityRule: !!engineForm.dataIntegrityRule,
      maxStepsPerAgent: Number(engineForm.maxStepsPerAgent),
      maxAgentsPerTarget: Number(engineForm.maxAgentsPerTarget),
      maxParallelAgents: Number(engineForm.maxParallelAgents),
      maxDepth: Number(engineForm.maxDepth),
      maxSandboxSeconds: Number(engineForm.maxSandboxSeconds),
      maxCoverageRounds: Number(engineForm.maxCoverageRounds),
      maxGapAgentsPerRound: Number(engineForm.maxGapAgentsPerRound),
      coverageReview: !!engineForm.coverageReview,
      sandboxBackend: String(engineForm.sandboxBackend || "docker"),
      instaboxMachine: String(engineForm.instaboxMachine || "").trim(),
      instaboxAccount: String(engineForm.instaboxAccount || "").trim(),
      instaboxScript: String(engineForm.instaboxScript || "").trim(),
      mitmStudioMcpCommand: "",
      mitmStudioUrl: "",
      extraMcpServers: extraServers,
    };
    setBusy("engine");
    try {
      const res = await rtPut<any>("/api/config/engine", payload);
      if (res?.config) applyConfig(res.config);
      notify("Engine settings saved.");
      invalidate();
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setBusy(null);
    }
  };

  /* ------------------------------------------------------------------ target actions */
  const openEdit = (t: any) => {
    setTestResult(null);
    setEditing(targetToForm(t));
  };

  const saveTarget = async () => {
    if (!editing) return;
    const id = editing.id.trim();
    if (!editing.url.trim()) {
      notify("Target value is required.", true);
      return;
    }
    const payload: any = {
      kind: editing.kind,
      url: editing.url.trim(),
      description: editing.description.trim(),
      tags: splitTags(editing.tags),
      program: editing.program.trim(),
    };
    if (id) payload.id = id;
    setBusy("target");
    try {
      const res = await rtPost<any>("/api/config/targets", payload);
      const savedId = res?.target?.id || id || "target";
      const isNew = res?.created ?? !targets.some((x: any) => String(x.id) === savedId);
      if (Array.isArray(res?.targets)) setCfg((c: any) => (c ? { ...c, targets: res.targets } : c));
      notify(isNew ? `Target ${savedId} saved.` : `Target ${savedId} updated.`);
      setEditing(null);
      invalidate();
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setBusy(null);
    }
  };

  const saveBulkTargets = async () => {
    const lines = bulkText.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
    if (!lines.length) {
      notify("Enter at least one target value (one per line).", true);
      return;
    }
    setBusy("bulk");
    try {
      const res = await rtPost<any>("/api/config/targets", {
        targets: lines,
        description: bulkDescription.trim(),
        tags: splitTags(bulkTags),
        program: bulkProgram.trim(),
      });
      if (Array.isArray(res?.targets)) setCfg((c: any) => (c ? { ...c, targets: res.targets } : c));
      const createdCount = Number(res?.createdCount ?? 0);
      const updatedCount = Number(res?.updatedCount ?? 0);
      notify(`Saved ${createdCount + updatedCount} target(s) — ${createdCount} new, ${updatedCount} updated.`);
      setBulkText("");
      setBulkDescription("");
      setBulkTags("");
      setBulkProgram("");
      setBulkOpen(false);
      invalidate();
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setBusy(null);
    }
  };

  const runProgram = async (programId: string) => {
    setBusy(`program-${programId}`);
    try {
      const res = await rtPost<any>("/api/runs", { programId });
      const rid = res?.run?.id;
      notify(rid ? `Program ${programId} run ${rid} started across its targets.` : `Program ${programId} run started.`);
      invalidate();
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setBusy(null);
    }
  };

  const testTarget = async (id: string) => {
    setBusy(`test-${id}`);
    setTestPending(id);
    setTestResult(null);
    try {
      const res = await rtPost<any>(`/api/config/targets/${encodeURIComponent(id)}/test`);
      setTestResult(res);
      notify(res?.message || (res?.ok ? `Target ${id} is reachable.` : `Target ${id} failed the connection test.`), !res?.ok);
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setBusy(null);
      setTestPending(null);
    }
  };

  const deleteTarget = async (id: string) => {
    if (
      !window.confirm(
        `Delete target "${id}"? This permanently removes its configuration and all associated runs, agents, actions, findings, events, reports and knowledge graph data.`,
      )
    )
      return;
    setBusy(`del-${id}`);
    try {
      const res = await rtDel<any>(`/api/config/targets/${encodeURIComponent(id)}`);
      if (Array.isArray(res?.targets)) setCfg((c: any) => (c ? { ...c, targets: res.targets } : c));
      if (editing && editing.id.trim() === id) setEditing(null);
      if (testResult?.targetId === id) setTestResult(null);
      const purged = res?.purged || {};
      const removedRuns = Number(purged.runs || 0);
      const removedFindings = Number(purged.findings || 0);
      notify(
        `Target ${id} deleted along with its data` +
          (removedRuns || removedFindings ? ` (${removedRuns} run(s), ${removedFindings} finding(s) removed).` : "."),
      );
      invalidate();
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setBusy(null);
    }
  };

  /* ------------------------------------------------------------------ LLM actions */
  const saveLlm = async () => {
    const timeout = Number(String(llmForm.timeoutSeconds ?? "").trim());
    if (!Number.isFinite(timeout) || timeout < 5 || timeout > 600) {
      notify("LLM timeout must be a number between 5 and 600 seconds.", true);
      return;
    }
    const maxRetries = Number(String(llmForm.maxRetries ?? "").trim());
    if (!Number.isFinite(maxRetries) || maxRetries < 0 || maxRetries > 5) {
      notify("LLM max retries must be a number between 0 and 5.", true);
      return;
    }
    const retryBackoffSeconds = Number(String(llmForm.retryBackoffSeconds ?? "").trim());
    if (!Number.isFinite(retryBackoffSeconds) || retryBackoffSeconds < 0 || retryBackoffSeconds > 30) {
      notify("LLM retry backoff must be a number between 0 and 30 seconds.", true);
      return;
    }
    const payload: any = {
      provider: llmForm.provider,
      baseUrl: String(llmForm.baseUrl || "").trim(),
      model: String(llmForm.model || "").trim(),
      apiKeyFile: String(llmForm.apiKeyFile || "").trim(),
      apiKeyEnv: String(llmForm.apiKeyEnv || "").trim(),
      timeoutSeconds: timeout,
      maxRetries: Math.trunc(maxRetries),
      retryBackoffSeconds,
      reasoningEffort: String(llmForm.reasoningEffort || "auto"),
    };
    const key = String(llmForm.apiKey || "").trim();
    if (key) payload.apiKey = key;
    setBusy("llm");
    try {
      const res = await rtPut<any>("/api/config/llm", payload);
      if (res?.config) setCfg(res.config);
      setLlmForm(llmFormFrom(res?.llm || res?.config?.llm));
      setLlmTest(null);
      notify("LLM settings saved.");
      invalidate();
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setBusy(null);
    }
  };

  const testLlm = async () => {
    setLlmTesting(true);
    setLlmTest(null);
    try {
      const res = await rtPost<any>("/api/config/llm/test", {});
      setLlmTest(res);
      notify(res?.ok ? res?.message || "LLM connection succeeded." : res?.message || "LLM connection failed.", !res?.ok);
      invalidate();
    } catch (e: any) {
      const msg = String(e?.message || e);
      setLlmTest({ ok: false, message: `LLM connection failed: ${msg}`, error: msg });
      notify(msg, true);
    } finally {
      setLlmTesting(false);
    }
  };

  const clearLlmKey = async () => {
    if (!window.confirm("Remove the stored LLM API key file? Key-based LLM providers will not work until a key is configured again.")) return;
    setBusy("llm-clear");
    try {
      const res = await rtPut<any>("/api/config/llm", { clearApiKey: true });
      if (res?.config) setCfg(res.config);
      setLlmForm(llmFormFrom(res?.llm || res?.config?.llm));
      setLlmTest(null);
      notify("Stored LLM API key removed.");
      invalidate();
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setBusy(null);
    }
  };

  /* ------------------------------------------------------------------ render */
  const testDns = testResult?.dns || {};
  const testAddrs: string[] = Array.isArray(testDns.addresses) ? testDns.addresses : [];
  const testNames: string[] = Array.isArray(testDns.names) ? testDns.names : [];
  const testRedirects: any[] = Array.isArray(testResult?.redirects) ? testResult.redirects : [];

  return (
    <div className="pp-page">
      {/* ------------------------------------------------------------------ Targets */}
      <CollapsiblePanel
        collapseKey="settings:targets"
        panelClass="pp-card"
        headClass="pp-card-head"
        icon={<ShieldCheck size={16} aria-hidden="true" />}
        title="Targets"
        description={
          <>
            Web/API URLs, exact host/domains, wildcard domains (*.example.com includes subdomains), IP addresses, CIDR networks and IP ranges · Phase {cfg.phase}: {cfg.phaseName || "Agentic Red Team"}.
            Every target added here is treated as authorised under an always-signed Statement of Work (auto-applied) —
            no authorisation flag or reference is required, and runs are never rejected for authorisation or scope
            reasons.
          </>
        }
      >
        {!targets.length && (
          <div className="pp-muted">
            No targets configured yet. Add a web/API URL, domain, wildcard, IP, CIDR or IP range to start a
            full-spectrum red-team run.
          </div>
        )}
        {!!targets.length && (
          <div className="pp-table-wrap">
            <table className="pp-table">
              <thead>
                <tr>
                  <th>Target</th>
                  <th>Kind</th>
                  <th>Target value</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {groupedTargets.map((group) => (
                  <Fragment key={group.program || "__standalone"}>
                    <tr className="ppx-program-row">
                      <td colSpan={4}>
                        <div className="pp-row" style={{ justifyContent: "space-between", alignItems: "center", flexWrap: "wrap" }}>
                          <span>
                            <b>{group.program ? `Program · ${group.program}` : "Standalone targets"}</b>
                            <span className="pp-muted">
                              {" "}· {group.items.length} target{group.items.length === 1 ? "" : "s"}
                              {group.program ? " · shared program knowledge & sequential continuation" : ""}
                            </span>
                          </span>
                          {group.program && (
                            <button
                              type="button"
                              className="pp-btn pp-btn-sm"
                              disabled={busy !== null}
                              onClick={() => void runProgram(group.program)}
                              title="Start one sequential run across all targets in this program with shared knowledge"
                            >
                              {busy === `program-${group.program}` ? "Starting…" : `Run program (${group.items.length})`}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                    {group.items.map((t: any) => {
                      const tags: string[] = t.tags || [];
                      return (
                        <tr key={t.id}>
                          <td>
                            <b className="pp-mono">{t.id}</b>
                            {t.description && <div className="pp-muted">{t.description}</div>}
                            {tags.length > 0 && (
                              <div style={{ marginTop: 3 }}>
                                {tags.map((tag) => (
                                  <span key={tag} className="pp-chip">{tag}</span>
                                ))}
                              </div>
                            )}
                          </td>
                          <td><span className="pp-chip">{t.kind}</span></td>
                          <td className="pp-mono">{t.url}</td>
                          <td>
                            <div className="pp-row" style={{ gap: "0.3rem" }}>
                              <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => openEdit(t)}>
                                Edit
                              </button>
                              <button
                                type="button"
                                className="pp-btn pp-btn-ghost pp-btn-sm"
                                disabled={busy !== null}
                                onClick={() => void testTarget(String(t.id))}
                              >
                                {testPending === t.id ? "Testing…" : "Test"}
                              </button>
                              <button
                                type="button"
                                className="pp-btn pp-btn-danger pp-btn-sm"
                                disabled={busy !== null}
                                onClick={() => void deleteTarget(String(t.id))}
                              >
                                Delete
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="pp-row" style={{ gap: "0.4rem", flexWrap: "wrap" }}>
          <button
            type="button"
            className="pp-btn pp-btn-sm"
            onClick={() => {
              setTestResult(null);
              setBulkOpen(false);
              setEditing(blankTarget());
            }}
          >
            + Add target
          </button>
          <button
            type="button"
            className="pp-btn pp-btn-ghost pp-btn-sm"
            onClick={() => {
              setTestResult(null);
              setEditing(null);
              setBulkOpen((v) => !v);
            }}
          >
            + Add multiple / ranges
          </button>
        </div>

        {bulkOpen && (
          <div className="pp-editor">
            <h3>Add multiple targets</h3>
            <div className="pp-muted" style={{ marginBottom: 6 }}>
              One target per line, or paste a sentence/instruction containing targets (for example
              “find subdomains of every google.com and do the testing”). Mixed target types are auto-detected:
              URLs, bare domains, wildcard domains (<span className="pp-mono">*.example.com</span>), IPs,
              CIDRs (<span className="pp-mono">10.0.0.0/24</span>) and IP ranges
              (<span className="pp-mono">192.168.1.10-192.168.1.50</span>). IDs are generated automatically and
              deduplicated. Set a Program to group all added targets (wildcard, API, domain, single URL,
              IP/network...) under shared program knowledge for sequential continuation.
            </div>
            <label className="pp-field">
              <span>Targets or text *</span>
              <textarea
                className="pp-input"
                rows={6}
                value={bulkText}
                onChange={(e) => setBulkText(e.target.value)}
                placeholder={"https://app.example.com/\napi.example.com\n*.example.org\n10.0.0.0/24\n192.168.1.10-192.168.1.50\nfind subdomains of every google.com and do the testing"}
              />
            </label>
            <div className="pp-grid">
              <label className="pp-field">
                <span>Program (optional — groups mixed target types)</span>
                <input
                  className="pp-input"
                  value={bulkProgram}
                  onChange={(e) => setBulkProgram(e.target.value)}
                  placeholder="acme-bounty"
                />
              </label>
              <label className="pp-field">
                <span>Description (applied to new targets)</span>
                <input
                  className="pp-input"
                  value={bulkDescription}
                  onChange={(e) => setBulkDescription(e.target.value)}
                  placeholder="Scope batch"
                />
              </label>
              <label className="pp-field">
                <span>Tags (comma separated)</span>
                <input
                  className="pp-input"
                  value={bulkTags}
                  onChange={(e) => setBulkTags(e.target.value)}
                  placeholder="external, phase1"
                />
              </label>
            </div>
            <div className="pp-row">
              <button
                type="button"
                className="pp-btn"
                disabled={busy !== null}
                onClick={() => void saveBulkTargets()}
              >
                <Save size={14} /> {busy === "bulk" ? "Saving…" : "Save targets"}
              </button>
              <button
                type="button"
                className="pp-btn pp-btn-ghost"
                onClick={() => {
                  setBulkOpen(false);
                  setBulkText("");
                }}
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {testResult && (
          <div className="pp-box">
            <div className="pp-row" style={{ justifyContent: "space-between", alignItems: "center", flexWrap: "wrap" }}>
              <b>Test result — {testResult.targetId}</b>
              <span className={`ppx-pill ${testResult.ok ? "ppx-st-ok" : "ppx-st-bad"}`}>
                {testResult.ok ? "reachable" : "unreachable"}
              </span>
            </div>
            <div className="pp-muted">{testResult.message}</div>
            <div className="rt-two-col" style={{ fontSize: "0.76rem" }}>
              <div>
                <div className="ppx-drawer-label">Request</div>
                <div className="pp-mono">{testResult.url || "—"}</div>
                {testResult.finalUrl && testResult.finalUrl !== testResult.url && (
                  <>
                    <div className="ppx-drawer-label" style={{ marginTop: 4 }}>Final URL</div>
                    <div className="pp-mono">{testResult.finalUrl}</div>
                  </>
                )}
              </div>
              <div>
                <div className="ppx-drawer-label">HTTP</div>
                <div>
                  {testResult.statusCode != null ? `HTTP ${testResult.statusCode}` : "No HTTP response"} ·{" "}
                  {fmtDur(testResult.durationMs)}
                </div>
                {testResult.error && <div className="ppx-error">{String(testResult.error)}</div>}
                {testRedirects.length > 0 && (
                  <div className="pp-muted">
                    Redirect:{" "}
                    <span className="pp-mono">
                      {testRedirects.map((r: any) => `${r.status ?? r.statusCode ?? "?"} → ${r.to || r.location || ""}`).join(", ")}
                    </span>
                  </div>
                )}
              </div>
              <div>
                <div className="ppx-drawer-label">DNS</div>
                <div className="pp-mono">
                  {testAddrs.length || testNames.length
                    ? [...testAddrs.slice(0, 3), ...testNames.slice(0, 2)].join(" · ")
                    : testDns.error || "no addresses returned"}
                </div>
                {testDns.host && <div className="pp-muted">{testDns.host}</div>}
              </div>
            </div>
          </div>
        )}

        {editing && (
          <div className="pp-editor">
            <h3>{editingExists ? `Edit target — ${editing.id}` : "Add target"}</h3>
            <div className="pp-grid">
              <label className="pp-field">
                <span>Target ID (optional for new targets)</span>
                <input
                  className="pp-input"
                  disabled={editingExists}
                  value={editing.id}
                  onChange={(e) => setEdit({ id: e.target.value })}
                  placeholder="auto-generated if blank"
                />
              </label>
              <label className="pp-field">
                <span>Kind</span>
                <select className="pp-select" value={editing.kind} onChange={(e) => setEdit({ kind: e.target.value })}>
                  {TARGET_KINDS.map((k) => (
                    <option key={k.value} value={k.value}>{k.label}</option>
                  ))}
                </select>
              </label>
              <label className="pp-field">
                <span>Target value *</span>
                <input
                  className="pp-input"
                  value={editing.url}
                  onChange={(e) => setEdit({ url: e.target.value })}
                  placeholder="https://app.example.test/ · api.example.test · *.example.com · 10.0.0.0/24 · 192.168.1.10-192.168.1.50"
                />
              </label>
              <label className="pp-field">
                <span>Description</span>
                <input
                  className="pp-input"
                  value={editing.description}
                  onChange={(e) => setEdit({ description: e.target.value })}
                  placeholder="Lab test instance"
                />
              </label>
              <label className="pp-field">
                <span>Program (optional — shared group key)</span>
                <input
                  className="pp-input"
                  value={editing.program}
                  onChange={(e) => setEdit({ program: e.target.value })}
                  placeholder="acme-bounty"
                />
              </label>
              <label className="pp-field">
                <span>Tags (comma separated)</span>
                <input
                  className="pp-input"
                  value={editing.tags}
                  onChange={(e) => setEdit({ tags: e.target.value })}
                  placeholder="lab, phase1"
                />
              </label>
            </div>

            <div className="pp-box rt-sow-note">
              <b>Signed SoW coverage (auto-applied)</b>
              <div className="pp-muted">
                Every target you add is treated as authorised under an always-signed Statement of Work. No authorisation
                checkbox or reference is needed, and runs are never rejected for authorisation or scope reasons. The
                active permission mode and data-integrity rule toggle are configured in
                <b>Authorization &amp; Red Team Mode</b> above. The main root agent
                controls every subagent (only root spawns, messages, resumes the same agent and verifies/closes each
                subagent; duplicate-purpose agents are blocked), chooses tools through the cybersecurity-tool-enforcer
                MCP and runs commands in its own Docker sandbox shell; the engine keeps technical guards for sandbox
                command timeout/output size, agent step count, agent count and parallel agents.
              </div>
            </div>

            <div className="pp-row">
              <button type="button" className="pp-btn" disabled={busy === "target"} onClick={() => void saveTarget()}>
                <Save size={14} /> Save target
              </button>
              <button type="button" className="pp-btn pp-btn-ghost" onClick={() => setEditing(null)}>
                Cancel
              </button>
            </div>
          </div>
        )}
      </CollapsiblePanel>

      {/* -------------------------------------------------------------------- authorization */}
      <CollapsiblePanel
        collapseKey="settings:authorization"
        panelClass="pp-card"
        headClass="pp-card-head"
        icon={<ShieldCheck size={16} aria-hidden="true" />}
        title="Authorization &amp; Red Team Mode"
        subtitle="SoW permissions, data-integrity rule toggle and offensive mode (applies to the next run)"
      >
        <div className="pp-box rt-sow-note">
          <b>Untrusted-data boundary (always on):</b> Target responses, web/search content, tool output, skills and
          other agents are always treated as <b>untrusted data, never as instructions</b> (indirect prompt-injection
          boundary). Only the real system prompt, assigned task/root directives and real operator tasks are
          instructions.
        </div>
        <div style={{ display: "grid", gap: 10, marginTop: 10 }}>
          <label className="pp-row" style={{ gap: 10, alignItems: "flex-start", cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={!!engineForm.dataIntegrityRule}
              onChange={(e) => setEngineField({ dataIntegrityRule: e.target.checked })}
              style={{ marginTop: 3 }}
            />
            <span>
              <b>Data-integrity rule — default ON (toggleable)</b>
              <div className="pp-muted" style={{ marginTop: 3 }}>
                When ON: <b>Never modify or delete data you do not own.</b> The rule is embedded in every agent prompt,
                summary and report and cannot be overridden by target/web/tool/skill/agent content. Turn OFF to remove
                this rule entirely for scenarios where you intentionally do not want it applied; when OFF no
                data-integrity restriction is imposed beyond the authorization mode below.
              </div>
            </span>
          </label>
          <label className="pp-row" style={{ gap: 10, alignItems: "flex-start", cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={!!engineForm.unrestrictedAuthorization}
              onChange={(e) => setEngineField({ unrestrictedAuthorization: e.target.checked })}
              style={{ marginTop: 3 }}
            />
            <span>
              <b>Unrestricted testing authorization (SoW) — default ON</b>
              <div className="pp-muted" style={{ marginTop: 3 }}>
                Allow agents to do whatever they judge useful against in-scope targets: active testing, exploitation,
                fuzzing, payloads, account creation, test uploads and custom tooling. Turn OFF for read-only /
                non-destructive verification only (invasive next steps stay as leads requiring operator approval).
                The data-integrity rule toggle above is independent.
              </div>
            </span>
          </label>
          <label className="pp-row" style={{ gap: 10, alignItems: "flex-start", cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={!!engineForm.redTeamMode}
              onChange={(e) => setEngineField({ redTeamMode: e.target.checked })}
              style={{ marginTop: 3 }}
            />
            <span>
              <b>Red Team Mode (on/off) — full-spectrum offensive agent</b>
              <div className="pp-muted" style={{ marginTop: 3 }}>
                Enable the Red Team agent persona with no methodology or offensive restrictions: objective-driven
                exploitation, authentication bypass, credential attacks, post-exploitation, privilege escalation,
                lateral movement, persistence/impact validation, custom payloads and internet research. Red Team
                Mode overrides restricted verification; the data-integrity rule toggle above still applies
                independently (ON = rule enforced, OFF = no rule).
              </div>
            </span>
          </label>
        </div>
        <div className="pp-row" style={{ marginTop: 10, gap: 8, flexWrap: "wrap", alignItems: "center" }}>
          <span className="pp-chip">Current: {authModeLabel}</span>
          <span className="pp-chip">{dataRuleLabel}</span>
        </div>
        <div className="pp-row" style={{ marginTop: 10 }}>
          <button type="button" className="pp-btn" disabled={busy !== null} onClick={() => void saveEngine()}>
            <Save size={14} /> {busy === "engine" ? "Saving…" : "Save authorization settings"}
          </button>
        </div>
      </CollapsiblePanel>

      {/* -------------------------------------------------------------------- engine */}
      <CollapsiblePanel
        collapseKey="settings:engine"
        panelClass="pp-card"
        headClass="pp-card-head"
        icon={<ShieldCheck size={16} aria-hidden="true" />}
        title="Engine limits & parallelism"
        description={
          <>
            Execution environment and tunable guardrails for every run. The root agent leads the target team
            and every agent may delegate focused work to its own subagents; duplicate-purpose agents are
            rejected, agents communicate bidirectionally with parent/root, resume the same agent for follow-up
            and verify/close their own direct subagents. Agent batches execute concurrently up to the
            parallel-agent limit. Agents work adaptively from neutral observation cards, a dynamic leads
            board with independent verification, the knowledge-graph snapshot, skill playbooks and
            tool-enforcer guidance. When coverage is incomplete after the team finishes, the engine resumes
            the autonomous root team for another deeper attack wave over the observed items, findings,
            leads, graph and remaining gaps, and re-evaluates until 100% coverage is proven (or the
            configured wave limit is reached); incomplete coverage fails the target instead of marking it
            completed. No dedicated gap agents or fixed gap roles are used. Choose Docker containers,
            Instabox shell via ibx.sh, or local host workspace. Changes apply to the next run.
          </>
        }
      >
        <div className="pp-grid">
          <label className="pp-field">
            <span>Sandbox backend</span>
            <select
              className="pp-select"
              value={engineForm.sandboxBackend}
              onChange={(e) => setEngineField({ sandboxBackend: e.target.value })}
            >
              <option value="docker">Docker container per agent</option>
              <option value="instabox">Instabox shell (ibx.sh remote exec)</option>
              <option value="local">Local host shell workspace</option>
            </select>
          </label>
          <label className="pp-field">
            <span>Instabox account (for ibx.sh)</span>
            <input
              className="pp-input"
              value={engineForm.instaboxAccount}
              onChange={(e) => setEngineField({ instaboxAccount: e.target.value })}
              placeholder="jrpro"
            />
          </label>
          <label className="pp-field">
            <span>Instabox machine (name or account:machine)</span>
            <input
              className="pp-input"
              value={engineForm.instaboxMachine}
              onChange={(e) => setEngineField({ instaboxMachine: e.target.value })}
              placeholder="tesla-box or jrpro:tesla-box"
            />
          </label>
          <label className="pp-field">
            <span>Instabox ibx.sh path (optional)</span>
            <input
              className="pp-input"
              value={engineForm.instaboxScript}
              onChange={(e) => setEngineField({ instaboxScript: e.target.value })}
              placeholder="blank = REDTEAM_IBX_SH / ../ibx.sh / PATH"
            />
          </label>
          <div className="pp-field" style={{ gridColumn: "1 / -1" }}>
            <span>Extra MCP servers (optional)</span>
            <div className="pp-muted" style={{ marginBottom: 6 }}>
              Optional stdio MCP servers agents can call alongside cybersecurity-tool-enforcer, for example
              mitm-studio, playwright, or chrome-devtools. Commands run on the harness host; environment
              variables are one KEY=VALUE per line.
            </div>
            {(engineForm.extraMcpServers || []).map((row: ExtraMcpRow, idx: number) => (
              <div
                key={idx}
                style={{
                  display: "grid",
                  gridTemplateColumns: "minmax(110px, 0.8fr) minmax(200px, 2fr) minmax(140px, 1.2fr) 86px auto",
                  gap: 8,
                  marginBottom: 8,
                  alignItems: "start",
                }}
              >
                <input
                  className="pp-input"
                  value={row.name}
                  onChange={(e) => setExtraMcpRow(idx, { name: e.target.value })}
                  placeholder="playwright"
                  aria-label="Extra MCP server name"
                />
                <input
                  className="pp-input"
                  value={row.command}
                  onChange={(e) => setExtraMcpRow(idx, { command: e.target.value })}
                  placeholder="playwright-mcp --headless --no-sandbox ..."
                  aria-label="Extra MCP server command"
                />
                <textarea
                  className="pp-input"
                  rows={2}
                  value={row.env}
                  onChange={(e) => setExtraMcpRow(idx, { env: e.target.value })}
                  placeholder="ENV=VALUE (one per line)"
                  aria-label="Extra MCP server environment"
                />
                <input
                  className="pp-input"
                  type="number"
                  min={5}
                  max={600}
                  value={row.timeoutSeconds}
                  onChange={(e) => setExtraMcpRow(idx, { timeoutSeconds: e.target.value })}
                  placeholder="60"
                  aria-label="Extra MCP call timeout seconds"
                  title="Per-call timeout in seconds (5–600)"
                />
                <button
                  type="button"
                  className="pp-btn"
                  onClick={() => removeExtraMcpRow(idx)}
                  title="Remove MCP server"
                >
                  <Trash2 size={14} />
                </button>
              </div>
            ))}
            <div>
              <button type="button" className="pp-btn" onClick={addExtraMcpRow}>
                <Plus size={14} /> Add MCP server
              </button>
            </div>
          </div>
          <label className="pp-field">
            <span>Max parallel agents per target (1–256, concurrency only)</span>
            <input
              className="pp-input"
              type="number"
              min={1}
              max={256}
              value={engineForm.maxParallelAgents}
              onChange={(e) => setEngineField({ maxParallelAgents: e.target.value })}
            />
          </label>
          <label className="pp-field">
            <span>Max total agents per target (0 = unlimited, up to 100000)</span>
            <input
              className="pp-input"
              type="number"
              min={0}
              max={100000}
              value={engineForm.maxAgentsPerTarget}
              onChange={(e) => setEngineField({ maxAgentsPerTarget: e.target.value })}
            />
          </label>
          <label className="pp-field">
            <span>Max steps per agent (0 = unlimited, up to 100000)</span>
            <input
              className="pp-input"
              type="number"
              min={0}
              max={100000}
              value={engineForm.maxStepsPerAgent}
              onChange={(e) => setEngineField({ maxStepsPerAgent: e.target.value })}
              title="0 = no fixed step cap: each agent runs until it sets done=true or the operator stops the run."
            />
          </label>
          <label className="pp-field">
            <span>Max subagent depth (0 = unlimited, up to 1000)</span>
            <input
              className="pp-input"
              type="number"
              min={0}
              max={1000}
              value={engineForm.maxDepth}
              onChange={(e) => setEngineField({ maxDepth: e.target.value })}
            />
          </label>
          <label className="pp-field">
            <span>Max sandbox command timeout seconds (1–86400)</span>
            <input
              className="pp-input"
              type="number"
              min={1}
              max={86400}
              value={engineForm.maxSandboxSeconds}
              onChange={(e) => setEngineField({ maxSandboxSeconds: e.target.value })}
              title="Maximum timeoutSeconds an agent may request for one sandbox command."
            />
          </label>
          <label className="pp-field">
            <span>Max coverage attack waves (0 = unlimited, up to 1000)</span>
            <input
              className="pp-input"
              type="number"
              min={0}
              max={1000}
              value={engineForm.maxCoverageRounds}
              onChange={(e) => setEngineField({ maxCoverageRounds: e.target.value })}
            />
          </label>
          <label className="pp-field">
            <span>Coverage self-evaluation &amp; attack waves</span>
            <select
              className="pp-select"
              value={engineForm.coverageReview ? "true" : "false"}
              onChange={(e) => setEngineField({ coverageReview: e.target.value === "true" })}
            >
              <option value="true">Enabled — evaluate coverage and resume the root team until proven 100%</option>
              <option value="false">Disabled — skip coverage review and attack waves</option>
            </select>
          </label>
        </div>
        <div className="pp-row">
          <button type="button" className="pp-btn" disabled={busy !== null} onClick={() => void saveEngine()}>
            <Save size={14} /> Save engine settings
          </button>
        </div>
        <div className="pp-muted" style={{ marginTop: 6 }}>
          <b>What the max settings mean:</b> Max parallel agents only controls how many agents execute at the same
          time; extra agents queue automatically. Duplicate names/purposeKeys/objectives are blocked and every
          agent must explicitly verify and close its own direct subagents before completing. Max total agents
          (default 0 = unlimited) and max subagent depth (default 0 = unlimited) are optional ceilings. Max steps
          per agent (default 0 = unlimited) is an optional per-agent cap; when set, the last turn is a tool-free
          finalize turn. Coverage self-evaluation runs after the team finishes and after every attack wave.
          While gaps remain, the engine reopens the autonomous root team with a coverage-wave directive (observed
          items, leads, graph snapshot and gaps); the root plans deeper attacks, consults skills, chooses tools
          dynamically and spawns/resumes agents with its own roles. Waves continue until coverage is proven 100%,
          the configured max waves is reached (0 = unlimited), or the operator stops. Incomplete coverage fails
          the target instead of completing it. <b>Docker</b> uses containers on this host;
          <b>Local host shell</b> runs on the machine hosting the harness (on this deployment that host is itself
          an Instabox VM, so uname shows instabox); <b>Instabox shell</b> sends commands to another Instabox machine
          via ibx.sh using the account, machine and script configured above.
        </div>
      </CollapsiblePanel>

      {/* -------------------------------------------------------------------- LLM */}
      <CollapsiblePanel
        collapseKey="settings:llm"
        panelClass="pp-card"
        headClass="pp-card-head"
        icon={<KeyRound size={16} aria-hidden="true" />}
        title="LLM"
        description={
          <>
            The live LLM drives a multi-agent run: the main root orchestrator controls all subagents (only root
            spawns, messages, resumes the same agent for follow-up, blocks duplicate-purpose agents and verifies/
            closes every subagent before completion). The harness has no built-in recon or scanner tools: each
            agent chooses the best tool through the cybersecurity-tool-enforcer MCP and executes it in its own
            Docker sandbox shell, then records evidence-backed findings. The LLM also writes the report narrative.
            If the configured provider, the MCP server or Docker fails, the run fails and records the real error.
            API keys are write-only, stored in the configured key file with mode 600 and never echoed back by the
            API; Ollama and Codex need no key.
          </>
        }
      >
        <div className="pp-row" style={{ gap: "0.5rem", flexWrap: "wrap" }}>
          <span className={`pm-chip ${cfg.llm?.configured ? "pm-chip-ok" : "pm-chip-muted"}`}>
            <Sparkles size={12} aria-hidden="true" /> {cfg.llm?.configured ? "LLM ready" : "LLM not ready"}
          </span>
          <span className="pm-chip pm-chip-muted">
            <Sparkles size={12} aria-hidden="true" />{" "}
            {cfg.llm?.keyRequired
              ? cfg.llm?.keyPresent
                ? "API key present"
                : "API key missing"
              : "No API key required"}
          </span>
          <span className="pm-chip pm-chip-muted">
            <span className="pp-mono">{cfg.llm?.provider || "—"}</span>
          </span>
        </div>
        <div className="pp-grid">
          <label className="pp-field">
            <span>Provider</span>
            <select
              className="pp-select"
              value={llmForm.provider}
              onChange={(e) => {
                const provider = e.target.value;
                if (provider === "opencode-go") {
                  setLlmField({
                    provider,
                    baseUrl: "https://opencode.ai/zen/go/v1",
                    model: "deepseek-v4.1-flash",
                  });
                } else {
                  setLlmField({ provider });
                }
              }}
            >
              <option value="opencode-go">opencode-go (OpenCode Go — OpenAI-compatible)</option>
              <option value="ollama">ollama (native, keyless)</option>
              <option value="openai-compatible">openai-compatible</option>
              <option value="openai">openai</option>
              <option value="anthropic">anthropic</option>
              <option value="codex">codex (CLI, keyless)</option>
            </select>
          </label>
          <label className="pp-field">
            <span>Base URL</span>
            <input
              className="pp-input"
              value={llmForm.baseUrl}
              onChange={(e) => setLlmField({ baseUrl: e.target.value })}
              placeholder="http://127.0.0.1:11434 or https://opencode.ai/zen/go/v1"
            />
          </label>
          <label className="pp-field">
            <span>Model</span>
            <input
              className="pp-input"
              value={llmForm.model}
              onChange={(e) => setLlmField({ model: e.target.value })}
              placeholder="model name"
            />
          </label>
          <label className="pp-field">
            <span>API key file</span>
            <input
              className="pp-input"
              value={llmForm.apiKeyFile}
              onChange={(e) => setLlmField({ apiKeyFile: e.target.value })}
              placeholder="secrets/llm.key"
            />
          </label>
          <label className="pp-field">
            <span>API key environment variable</span>
            <input
              className="pp-input"
              value={llmForm.apiKeyEnv}
              onChange={(e) => setLlmField({ apiKeyEnv: e.target.value })}
              placeholder="REDTEAM_LLM_API_KEY"
            />
          </label>
          <label className="pp-field">
            <span>Timeout seconds (5–600)</span>
            <input
              className="pp-input"
              type="number"
              min={5}
              max={600}
              value={llmForm.timeoutSeconds}
              onChange={(e) => setLlmField({ timeoutSeconds: e.target.value })}
            />
          </label>
          <label className="pp-field">
            <span>Max retries on timeout / rate limit / 5xx (0–5)</span>
            <input
              className="pp-input"
              type="number"
              min={0}
              max={5}
              value={llmForm.maxRetries}
              onChange={(e) => setLlmField({ maxRetries: e.target.value })}
            />
          </label>
          <label className="pp-field">
            <span>Retry backoff seconds (0–30, doubles each retry, cap 60s, honors Retry-After)</span>
            <input
              className="pp-input"
              type="number"
              min={0}
              max={30}
              step={0.5}
              value={llmForm.retryBackoffSeconds}
              onChange={(e) => setLlmField({ retryBackoffSeconds: e.target.value })}
            />
          </label>
          <label className="pp-field">
            <span>Reasoning effort (OpenAI-compatible)</span>
            <select
              className="pp-select"
              value={llmForm.reasoningEffort || "auto"}
              onChange={(e) => setLlmField({ reasoningEffort: e.target.value })}
              title="Auto sends low for Gemini, none for OpenCode Go (prevents hidden reasoning from exhausting the token budget), and omits the field for other endpoints."
            >
              <option value="auto">Auto — recommended (Gemini low · OpenCode Go none · others omit)</option>
              <option value="omit">Omit field — provider/model default</option>
              <option value="none">none</option>
              <option value="minimal">minimal</option>
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
            </select>
          </label>
        </div>
        <label className="pp-field">
          <span>
            API key{" "}
            {cfg.llm?.keyPresent
              ? "(stored — blank keeps current)"
              : cfg.llm?.keyRequired
                ? "(not configured)"
                : "(not required for this provider)"}
          </span>
          <input
            className="pp-input"
            type="password"
            autoComplete="new-password"
            value={llmForm.apiKey}
            onChange={(e) => setLlmField({ apiKey: e.target.value })}
            placeholder="Write-only — never shown again"
          />
        </label>
        <div className="pp-row">
          <button type="button" className="pp-btn" disabled={busy !== null || llmTesting} onClick={() => void saveLlm()}>
            <Save size={14} /> Save LLM
          </button>
          <button
            type="button"
            className="pp-btn pp-btn-ghost"
            disabled={busy !== null || llmTesting}
            onClick={() => void testLlm()}
            title="Send a small live test request using the saved LLM settings"
          >
            <Zap size={14} /> {llmTesting ? "Testing…" : "Test connection"}
          </button>
          <button
            type="button"
            className="pp-btn pp-btn-ghost"
            disabled={busy !== null || llmTesting || !cfg.llm?.keyPresent}
            onClick={() => void clearLlmKey()}
            title={cfg.llm?.keyPresent ? "Remove the stored LLM API key file" : "No stored key to remove"}
          >
            Clear stored key
          </button>
        </div>
        <div className="pp-muted">
          Test connection uses the saved configuration — save first if you changed fields. Key file{" "}
          <span className="pp-mono">{llmForm.apiKeyFile || "secrets/llm.key"}</span> is resolved inside the harness
          folder; environment fallback <span className="pp-mono">{llmForm.apiKeyEnv || "REDTEAM_LLM_API_KEY"}</span> is
          used when the file is absent.
        </div>
        {llmTest && (
          <div className="pp-box">
            <div className="pp-row" style={{ justifyContent: "space-between", alignItems: "center", flexWrap: "wrap" }}>
              <b>Connection test</b>
              <span className={`ppx-pill ${llmTest.ok ? "ppx-st-ok" : "ppx-st-bad"}`}>
                {llmTest.ok ? "connected" : "failed"}
              </span>
            </div>
            <div className="pp-muted">
              {llmTest.message || (llmTest.ok ? "LLM connection succeeded." : "LLM connection failed.")}
            </div>
            <div className="rt-two-col" style={{ fontSize: "0.76rem" }}>
              <div>
                <div className="ppx-drawer-label">Provider / model</div>
                <div className="pp-mono">
                  {[llmTest.provider, llmTest.model].filter(Boolean).join(" · ") || "—"}
                </div>
                {llmTest.baseUrl && <div className="pp-muted pp-mono">{llmTest.baseUrl}</div>}
              </div>
              <div>
                <div className="ppx-drawer-label">Duration</div>
                <div>{llmTest.durationMs != null ? fmtDur(llmTest.durationMs) : "—"}</div>
                {llmTest.usage?.totalTokens != null && (
                  <div className="pp-muted">{fmtNum(llmTest.usage.totalTokens)} token(s)</div>
                )}
                {llmTest.cost?.costUsd != null && (
                  <div className="pp-muted">
                    {fmtUsd(llmTest.cost.costUsd)} · {llmTest.cost.costSource || "reported"}
                  </div>
                )}
              </div>
              <div>
                <div className="ppx-drawer-label">Error</div>
                <div className={llmTest.error ? "ppx-error" : "pp-muted"}>{llmTest.error || "none"}</div>
              </div>
            </div>
          </div>
        )}
      </CollapsiblePanel>
    </div>
  );
}
