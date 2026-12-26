import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Brain, FlaskConical, Lightbulb, ListChecks, RefreshCw } from "lucide-react";
import { rt } from "../redteam";
import { fmtNum, fmtWhen } from "./shared";

type ResearchProps = {
  runId: string | null;
  setRunId: (id: string | null) => void;
  targetId: string | null;
};

const cardStyle: React.CSSProperties = {
  border: "1px solid var(--border, rgba(148,163,184,.25))",
  borderRadius: 10,
  padding: "10px 12px",
  background: "var(--panel, rgba(15,23,42,.35))",
  minWidth: 120,
};

const sectionStyle: React.CSSProperties = { marginTop: 14 };
const tableWrap: React.CSSProperties = { overflowX: "auto" };
const preStyle: React.CSSProperties = {
  whiteSpace: "pre-wrap",
  wordBreak: "break-word",
  margin: 0,
  fontSize: "0.82rem",
  lineHeight: 1.45,
};

function statusClass(status?: string) {
  const s = String(status || "").toLowerCase();
  if (s === "supported" || s === "completed" || s === "in_progress") return "ppx-pill ppx-st-ok";
  if (s === "refuted" || s === "parked" || s === "merged" || s === "cancelled" || s === "gap") return "ppx-pill ppx-st-muted";
  if (s === "testing" || s === "planned" || s === "running") return "ppx-pill ppx-st-warn";
  return "ppx-pill ppx-st-muted";
}

function safeText(value: any, max = 500) {
  const s = String(value ?? "").trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

function Kpi({ label, value, tone }: { label: string; value: any; tone?: string }) {
  return (
    <div style={cardStyle}>
      <div className="ppx-muted ppx-small">{label}</div>
      <div style={{ fontSize: "1.35rem", fontWeight: 700, color: tone }}>{fmtNum(Number(value || 0))}</div>
    </div>
  );
}

export function ResearchPage({ runId, setRunId, targetId }: ResearchProps) {
  const [localRun, setLocalRun] = useState<string>("");
  const runsQuery = useQuery({
    queryKey: ["research-runs"],
    queryFn: () => rt<any>("/api/runs?limit=50"),
    refetchInterval: 8000,
  });
  const runs: any[] = Array.isArray(runsQuery.data?.runs) ? runsQuery.data.runs : [];
  const effectiveRunId = useMemo(() => {
    if (runId && runs.some((r) => r.id === runId)) return runId;
    if (localRun && runs.some((r) => r.id === localRun)) return localRun;
    const active = runsQuery.data?.activeRun?.id;
    if (active) return String(active);
    return runs.length ? String(runs[0].id) : "";
  }, [runId, localRun, runs, runsQuery.data]);

  const query = useQuery({
    queryKey: ["research-cognitive", effectiveRunId, targetId],
    queryFn: () => {
      const qs = new URLSearchParams();
      if (targetId) qs.set("targetId", targetId);
      const suffix = qs.toString() ? `?${qs.toString()}` : "";
      return rt<any>(`/api/runs/${encodeURIComponent(effectiveRunId)}/cognitive${suffix}`);
    },
    enabled: Boolean(effectiveRunId),
    refetchInterval: 5000,
  });

  const data = query.data || {};
  const summary = data.summary || {};
  const observations: any[] = data.observations || [];
  const hypotheses: any[] = data.hypotheses || [];
  const experiments: any[] = data.experiments || [];
  const planReviews: any[] = data.planReviews || [];
  const techniques = data.techniques || {};
  const techniqueTests: any[] = data.techniqueTests || [];
  const byTechnique = techniques.byTechnique || {};

  const pickRun = (id: string) => {
    setLocalRun(id);
    setRunId(id || null);
  };

  return (
    <div className="pp-page">
      <section className="ppx-panel">
        <div className="ppx-section-head" style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
          <Brain size={16} aria-hidden="true" />
          <strong>Research — Cognitive Core</strong>
          <select
            className="pp-input"
            value={effectiveRunId}
            onChange={(e) => pickRun(e.target.value)}
            aria-label="Select run"
            style={{ minWidth: 260 }}
          >
            {!runs.length && <option value="">No runs yet</option>}
            {runs.map((r) => (
              <option key={r.id} value={r.id}>
                {r.id} · {r.status} · {targetId ? targetId : (r.targetIds || []).join(", ")}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="pp-btn pp-btn-ghost pp-btn-sm"
            onClick={() => {
              runsQuery.refetch();
              query.refetch();
            }}
            disabled={query.isFetching}
          >
            <RefreshCw size={13} aria-hidden="true" /> Refresh
          </button>
          <span className="ppx-muted ppx-small">
            {targetId ? `Filtered to target ${targetId} · ` : "All targets · "}
            observations → competing hypotheses → predicted experiments → verdicts → plan reviews
          </span>
        </div>

        {!effectiveRunId && (
          <div className="ppx-muted" style={{ padding: 12 }}>
            No runs available yet. Start a run from Overview — observations, hypotheses, experiments, plan
            reviews and payload-technique tests will appear here live.
          </div>
        )}
        {query.isError && (
          <div className="ppx-error" style={{ padding: 12 }}>
            Could not load cognitive state: {String((query.error as any)?.message || query.error)}
          </div>
        )}

        {effectiveRunId && (
          <div style={{ padding: 12, display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))", gap: 8 }}>
            <Kpi label="Observations" value={summary.observations} />
            <Kpi label="Hypotheses" value={summary.hypotheses} />
            <Kpi label="Open / testing" value={summary.openHypotheses} tone="var(--warn, #d97706)" />
            <Kpi label="Supported" value={summary.supportedHypotheses} tone="var(--ok, #16a34a)" />
            <Kpi label="Refuted" value={summary.refutedHypotheses} />
            <Kpi label="Experiments" value={summary.experiments} />
            <Kpi label="Pending experiments" value={summary.plannedExperiments} tone="var(--warn, #d97706)" />
            <Kpi label="Plan reviews" value={summary.planReviews} />
            <Kpi label="Payload tests" value={techniques.total ?? summary.techniqueTests} />
          </div>
        )}
      </section>

      {effectiveRunId && (
        <>
          <section className="ppx-panel" style={sectionStyle}>
            <div className="ppx-section-head">
              <Lightbulb size={15} aria-hidden="true" /> <strong>Hypothesis portfolio</strong>
              <span className="ppx-muted ppx-small"> · {hypotheses.length} hypotheses (competing explanations + status)</span>
            </div>
            {!hypotheses.length ? (
              <div className="ppx-muted" style={{ padding: 12 }}>
                No hypotheses yet. Agents create competing hypotheses from recorded observations; the engine
                updates status/confidence automatically when experiment verdicts arrive.
              </div>
            ) : (
              <div className="pp-table-wrap pm2-scroll" style={tableWrap}>
                <table className="pm2-table">
                  <thead>
                    <tr>
                      <th>ID</th><th>Status</th><th>Hypothesis / explanation</th><th>Impact</th>
                      <th>Conf / unc</th><th>Discriminating test · kill criteria</th><th>Evidence</th>
                    </tr>
                  </thead>
                  <tbody>
                    {hypotheses.map((h) => (
                      <tr key={h.id}>
                        <td className="pm2-mono ppx-small">{h.id}<div className="ppx-muted ppx-small">{h.observationId || "—"}</div></td>
                        <td><span className={statusClass(h.status)}>{h.status}</span><div className="ppx-muted ppx-small">{h.agentName || "—"}</div></td>
                        <td style={{ maxWidth: 360 }}>
                          <div><strong>{h.title}</strong></div>
                          <div className="ppx-muted ppx-small" style={preStyle}>{safeText(h.explanation, 500)}</div>
                        </td>
                        <td style={{ maxWidth: 220 }}><div style={preStyle}>{safeText(h.impact, 360) || "—"}</div></td>
                        <td className="ppx-small">{h.confidence || "—"}<div className="ppx-muted">unc: {h.uncertainty || "—"}</div></td>
                        <td style={{ maxWidth: 320 }}>
                          <div style={preStyle}>{safeText(h.testPlan, 420) || "—"}</div>
                          {h.killCriteria ? <div className="ppx-muted ppx-small" style={preStyle}>kill: {safeText(h.killCriteria, 240)}</div> : null}
                        </td>
                        <td style={{ maxWidth: 280 }}><div style={preStyle}>{safeText(h.evidence, 360) || "—"}</div></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="ppx-panel" style={sectionStyle}>
            <div className="ppx-section-head">
              <FlaskConical size={15} aria-hidden="true" /> <strong>Experiments</strong>
              <span className="ppx-muted ppx-small"> · predicted outcomes before testing, verdict after</span>
            </div>
            {!experiments.length ? (
              <div className="ppx-muted" style={{ padding: 12 }}>
                No experiments yet. Experiments record expectedIfTrue / expectedIfFalse before a test and the
                observed result + verdict (supports / refutes / inconclusive) afterwards.
              </div>
            ) : (
              <div className="pp-table-wrap pm2-scroll" style={tableWrap}>
                <table className="pm2-table">
                  <thead>
                    <tr>
                      <th>ID</th><th>Hypothesis</th><th>Test</th><th>Predictions</th><th>Status / verdict</th><th>Observed result</th>
                    </tr>
                  </thead>
                  <tbody>
                    {experiments.map((e) => (
                      <tr key={e.id}>
                        <td className="pm2-mono ppx-small">{e.id}<div className="ppx-muted ppx-small">{e.technique || "—"}</div></td>
                        <td className="pm2-mono ppx-small">{e.hypothesisId || "—"}</td>
                        <td style={{ maxWidth: 320 }}>
                          <div><strong>{e.title || "—"}</strong></div>
                          <div className="ppx-muted ppx-small" style={preStyle}>{safeText(e.test, 420)}</div>
                          {e.endpoint ? <div className="ppx-mono ppx-small">{e.endpoint}</div> : null}
                          {Array.isArray(e.parameters) && e.parameters.length ? (
                            <div className="ppx-muted ppx-small">params: {e.parameters.join(", ")}</div>
                          ) : null}
                        </td>
                        <td style={{ maxWidth: 280 }} className="ppx-small">
                          <div><b>true:</b> {safeText(e.expectedIfTrue, 200) || "—"}</div>
                          <div><b>false:</b> {safeText(e.expectedIfFalse, 200) || "—"}</div>
                        </td>
                        <td>
                          <span className={statusClass(e.verdict || e.status)}>{e.verdict || e.status}</span>
                          <div className="ppx-muted ppx-small">{e.status}</div>
                        </td>
                        <td style={{ maxWidth: 300 }}><div style={preStyle}>{safeText(e.result || e.observed, 420) || "—"}</div></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="ppx-panel" style={sectionStyle}>
            <div className="ppx-section-head">
              <ListChecks size={15} aria-hidden="true" /> <strong>Observations</strong>
              <span className="ppx-muted ppx-small"> · baseline vs observed deltas (facts, not conclusions)</span>
            </div>
            {!observations.length ? (
              <div className="ppx-muted" style={{ padding: 12 }}>
                No observations recorded yet. Agents record baseline/observed deltas (status, body, header,
                timing, auth-boundary, state, error, logic) as the raw material for hypotheses.
              </div>
            ) : (
              <div className="pp-table-wrap pm2-scroll" style={tableWrap}>
                <table className="pm2-table">
                  <thead>
                    <tr><th>ID</th><th>Surface</th><th>Observation</th><th>Baseline → observed</th><th>Delta / surprise</th><th>Agent / time</th></tr>
                  </thead>
                  <tbody>
                    {observations.map((o) => (
                      <tr key={o.id}>
                        <td className="pm2-mono ppx-small">{o.id}</td>
                        <td style={{ maxWidth: 220 }}><span className="ppx-mono ppx-small">{safeText(o.surface, 180) || "—"}</span></td>
                        <td style={{ maxWidth: 320 }}>
                          <div><strong>{o.summary}</strong></div>
                          {o.detail ? <div className="ppx-muted ppx-small" style={preStyle}>{safeText(o.detail, 360)}</div> : null}
                        </td>
                        <td style={{ maxWidth: 300 }} className="ppx-small">
                          {o.baseline ? <div><b>base:</b> {safeText(o.baseline, 180)}</div> : null}
                          {o.observed ? <div><b>obs:</b> {safeText(o.observed, 220)}</div> : null}
                        </td>
                        <td><span className={statusClass(o.surprise === "high" ? "in_progress" : "")}>{o.deltaType || "delta"}</span>
                          <div className="ppx-muted ppx-small">surprise: {o.surprise || "—"}</div></td>
                        <td className="ppx-small">{o.agentName || "—"}<div className="ppx-muted">{fmtWhen(o.createdAt)}</div></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="ppx-panel" style={sectionStyle}>
            <div className="ppx-section-head">
              <strong>Plan reviews</strong>
              <span className="ppx-muted ppx-small"> · portfolio decisions + ranked next tests</span>
            </div>
            {!planReviews.length ? (
              <div className="ppx-muted" style={{ padding: 12 }}>
                No plan reviews yet. Agents return a planReview on step 1 and every planEverySteps steps
                (default 5) with decisions (deepen/verify/park/kill/merge) and ranked next tests.
              </div>
            ) : (
              <div style={{ padding: 12, display: "grid", gap: 8 }}>
                {planReviews.map((p) => (
                  <div key={p.id} style={cardStyle}>
                    <div className="ppx-small ppx-muted">
                      #{p.id} · step {p.step ?? "?"} · {p.agentName || "agent"} · {fmtWhen(p.createdAt)}
                    </div>
                    <div style={{ marginTop: 4 }}>{p.summary}</div>
                    {Array.isArray(p.decisions) && p.decisions.length > 0 && (
                      <div className="ppx-small" style={{ marginTop: 6 }}>
                        decisions: {p.decisions.map((d: any) => `${d.hypothesisId}:${d.decision}`).join(" · ")}
                      </div>
                    )}
                    {Array.isArray(p.nextTests) && p.nextTests.length > 0 && (
                      <ol className="ppx-small" style={{ margin: "6px 0 0 18px" }}>
                        {p.nextTests.map((t: any, i: number) => <li key={i}>{String(t)}</li>)}
                      </ol>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="ppx-panel" style={sectionStyle}>
            <div className="ppx-section-head">
              <strong>Payload / technique ledger</strong>
              <span className="ppx-muted ppx-small"> · payload classes detected in sandbox commands + completed experiments</span>
            </div>
            <div style={{ padding: 12 }}>
              {Object.keys(byTechnique).length === 0 ? (
                <div className="ppx-muted">
                  No payload-class tests recorded yet. The ledger auto-detects classes (sql-tautology,
                  sql-union, sql-time, sql-stacked, sqlmap, nosql-operator, command-injection, ssti, xss,
                  path-traversal, ssrf-metadata, proxy-header, jwt-alg-none, race-parallel) and records
                  agent-declared experiment techniques.
                </div>
              ) : (
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
                  {Object.entries(byTechnique).map(([tech, info]: [string, any]) => (
                    <span key={tech} className="ppx-pill ppx-st-ok" title={`endpoint=${info.withEndpoint} param=${info.withParameter} experiments=${info.fromExperiments}`}>
                      {tech} · {info.count}
                    </span>
                  ))}
                </div>
              )}
              {techniqueTests.length > 0 && (
                <div className="pp-table-wrap pm2-scroll" style={tableWrap}>
                  <table className="pm2-table">
                    <thead>
                      <tr><th>Technique</th><th>Endpoint</th><th>Parameter</th><th>Payload</th><th>Outcome</th><th>Source</th></tr>
                    </thead>
                    <tbody>
                      {techniqueTests.slice(0, 80).map((t) => (
                        <tr key={t.id}>
                          <td><span className="ppx-pill ppx-st-ok">{t.technique}</span></td>
                          <td className="ppx-mono ppx-small" style={{ maxWidth: 220 }}>{safeText(t.endpoint, 160) || "—"}</td>
                          <td className="ppx-small" style={{ maxWidth: 160 }}>{safeText(t.parameter, 120) || "—"}</td>
                          <td className="ppx-small" style={{ maxWidth: 280 }}>{safeText(t.payload, 220) || "—"}</td>
                          <td className="ppx-small">{safeText(t.outcome, 120) || "—"}</td>
                          <td className="ppx-small ppx-muted">{t.source}<div>{fmtWhen(t.createdAt)}</div></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
