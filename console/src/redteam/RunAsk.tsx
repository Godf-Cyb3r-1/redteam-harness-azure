import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bot,
  ClipboardList,
  LoaderCircle,
  MessageCircleQuestion,
  RefreshCw,
  Send,
  User,
} from "lucide-react";
import { rt, rtPost } from "../redteam";
import { CollapsiblePanel, fmtWhen, MarkdownBody, normRunStatus, shortText, StatusPill } from "./shared";

type AskRecord = {
  id: number;
  runId: string;
  targetId?: string | null;
  agentId?: string | null;
  question: string;
  answer: string;
  citations: string[];
  suggestedFollowUps: string[];
  provider?: string;
  model?: string;
  durationMs?: number;
  ok: boolean;
  error?: string | null;
  createdAt: string;
};

type TaskRecord = {
  id: number;
  runId: string;
  targetId?: string | null;
  agentId?: string | null;
  agentName?: string;
  task: string;
  status: string;
  result?: string;
  error?: string | null;
  createdAt: string;
  deliveredAt?: string | null;
  completedAt?: string | null;
};

const QUICK_PROMPTS = [
  "What is the current progress?",
  "What are the most important findings so far?",
  "What has been tried, and what failed or returned nothing useful?",
  "What should be checked next?",
  "Summarize this run for a handoff.",
];

const TASK_PROMPTS = [
  "Reverify the recorded findings with fresh evidence, update their severity/CVSS and record the results.",
  "Check the remaining coverage gaps and run focused probes to close them.",
  "Inspect the highest-risk finding, confirm impact with a concrete PoC and record the evidence.",
];

export function RunAskPanel({
  runId,
  agents,
  running,
  runStatus,
  selectedTargetId,
  selectedAgentId,
  notify,
}: {
  runId: string;
  agents: any[];
  running: boolean;
  runStatus?: string;
  selectedTargetId?: string | null;
  selectedAgentId?: string | null;
  notify?: (msg: string, bad?: boolean) => void;
}) {
  const qc = useQueryClient();
  const [question, setQuestion] = useState("");
  const [mode, setMode] = useState<"ask" | "task">("ask");
  const [focusAgentId, setFocusAgentId] = useState(selectedAgentId || "");
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  const questionsQ = useQuery({
    queryKey: ["rt-questions", runId],
    queryFn: () => rt<any>(`/api/runs/${encodeURIComponent(runId)}/questions`),
    refetchInterval: running ? 5000 : 30000,
  });
  const tasksQ = useQuery({
    queryKey: ["rt-tasks", runId],
    queryFn: () => rt<any>(`/api/runs/${encodeURIComponent(runId)}/tasks`),
    refetchInterval: running ? 3000 : 12000,
  });
  const questions: AskRecord[] = questionsQ.data?.questions || [];
  const tasks: TaskRecord[] = tasksQ.data?.tasks || [];
  const thread = useMemo(() => {
    const items = [
      ...questions.map((q) => ({ kind: "q" as const, createdAt: q.createdAt, q })),
      ...tasks.map((t) => ({ kind: "t" as const, createdAt: t.createdAt, t })),
    ];
    return items.sort((a, b) => String(a.createdAt || "").localeCompare(String(b.createdAt || "")));
  }, [questions, tasks]);
  const agentOptions = useMemo(
    () => agents.filter((a: any) => !selectedTargetId || String(a.targetId) === String(selectedTargetId)),
    [agents, selectedTargetId],
  );
  const agentNameById = useMemo(
    () => new Map<string, string>(agents.map((a: any) => [String(a.id), String(a.name || a.id)])),
    [agents],
  );

  useEffect(() => {
    setFocusAgentId(selectedAgentId || "");
  }, [selectedAgentId, runId]);

  useEffect(() => {
    if (focusAgentId && !agentOptions.some((a: any) => String(a.id) === focusAgentId)) {
      setFocusAgentId("");
    }
  }, [agentOptions, focusAgentId]);

  useEffect(() => {
    setError(null);
    setQuestion("");
    setMode("ask");
  }, [runId]);

  useEffect(() => {
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [thread.length, asking, mode]);

  const canAutoResume = !running && (runStatus === "failed" || runStatus === "stopped");

  async function assignTask(override?: string) {
    const text = String(override ?? question).trim();
    if (!text || asking) return;
    setAsking(true);
    setError(null);
    try {
      const body: Record<string, any> = { task: text, autoResume: canAutoResume };
      if (selectedTargetId) body.targetId = selectedTargetId;
      if (focusAgentId) body.agentId = focusAgentId;
      const res = await rtPost<any>(`/api/runs/${encodeURIComponent(runId)}/tasks`, body);
      if (res?.message) notify?.(res.message);
      setQuestion("");
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["rt-tasks", runId] }),
        qc.invalidateQueries({ queryKey: ["rt-questions", runId] }),
        qc.invalidateQueries({ queryKey: ["rt-trace", runId] }),
        qc.invalidateQueries({ queryKey: ["rt-report", runId] }),
        qc.invalidateQueries({ queryKey: ["rt-runs"] }),
        qc.invalidateQueries({ queryKey: ["rt-status"] }),
      ]);
    } catch (e: any) {
      const msg = String(e?.message || e);
      setError(msg);
      notify?.(msg, true);
    } finally {
      setAsking(false);
    }
  }

  async function ask(override?: string) {
    const text = String(override ?? question).trim();
    if (!text || asking) return;
    setAsking(true);
    setError(null);
    try {
      const body: Record<string, string> = { question: text };
      if (selectedTargetId) body.targetId = selectedTargetId;
      if (focusAgentId) body.agentId = focusAgentId;
      await rtPost<any>(`/api/runs/${encodeURIComponent(runId)}/ask`, body);
      setQuestion("");
      await qc.invalidateQueries({ queryKey: ["rt-questions", runId] });
    } catch (e: any) {
      const msg = String(e?.message || e);
      setError(msg);
      notify?.(msg, true);
    } finally {
      setAsking(false);
    }
  }

  return (
    <CollapsiblePanel
      collapseKey={`run:${runId}:ask`}
      panelClass="ppx-panel rt-ask-panel"
      icon={<MessageCircleQuestion size={15} />}
      title="Ask / task the agent"
      subtitle="· grounded in this run's outputs · ask questions or assign live tasks"
      right={
        <div className="rt-ask-toolbar">
          <label className="rt-ask-focus">
            <span>Focus</span>
            <select
              className="pp-select"
              value={focusAgentId}
              onChange={(e) => setFocusAgentId(e.target.value)}
              aria-label="Focus the answer on a specific agent"
            >
              <option value="">Entire run{selectedTargetId ? ` · ${selectedTargetId}` : ""}</option>
              {agentOptions.map((a: any) => (
                <option key={a.id} value={a.id}>
                  {a.name}
                  {a.role ? ` · ${a.role}` : ""}
                  {a.status ? ` · ${a.status}` : ""}
                </option>
              ))}
            </select>
          </label>
          <button
            type="button"
            className="pp-btn pp-btn-ghost pp-btn-sm"
            onClick={() => {
              void questionsQ.refetch();
              void tasksQ.refetch();
            }}
            title="Refresh the saved Q&A and task history"
          >
            <RefreshCw size={12} /> Refresh
          </button>
        </div>
      }
    >
      <div className="rt-ask-mode">
        <button
          type="button"
          className={`pp-btn pp-btn-sm${mode === "ask" ? "" : " pp-btn-ghost"}`}
          onClick={() => setMode("ask")}
        >
          <MessageCircleQuestion size={12} /> Ask
        </button>
        <button
          type="button"
          className={`pp-btn pp-btn-sm${mode === "task" ? "" : " pp-btn-ghost"}`}
          onClick={() => setMode("task")}
        >
          <ClipboardList size={12} /> Assign task
        </button>
        <span className="ppx-muted ppx-small">
          {mode === "task"
            ? "Give the focused agent a task to execute in this run (delivered on its next active turn)."
            : "Ask about recorded facts — progress, findings, failures, coverage or next steps."}
        </span>
      </div>

      <div className="ppx-muted ppx-small">
        {mode === "task"
          ? (running
              ? "This run is live — the task is queued to the focused agent (or root) and appears in its next turn; results show up in the run trace and Ask Agent."
              : (canAutoResume
                  ? "This run is not active — assigning a task will resume the same run in place and deliver the task to the agent."
                  : "This run is completed — start or resume a run to assign new tasks."))
          : (running
              ? "This run is live — answers use the latest recorded snapshot of agents, actions, findings and coverage."
              : "Ask about findings, execution, failed attempts, coverage gaps, next steps or the report.")}{" "}
        {mode === "ask" ? "Every answer cites recorded evidence only." : ""}
      </div>

      <div className="rt-ask-prompts">
        {(mode === "task" ? TASK_PROMPTS : QUICK_PROMPTS).map((p) => (
          <button
            key={p}
            type="button"
            className="pm2-chipbtn"
            disabled={asking}
            onClick={() => void (mode === "task" ? assignTask(p) : ask(p))}
          >
            {p}
          </button>
        ))}
      </div>

      <div className="rt-ask-thread" ref={scrollRef}>
        {(questionsQ.error || tasksQ.error) && (
          <div className="ppx-error">
            {String(((questionsQ.error || tasksQ.error) as Error)?.message || questionsQ.error || tasksQ.error)}
          </div>
        )}
        {(questionsQ.isLoading || tasksQ.isLoading) && !thread.length && (
          <div className="ppx-muted">Loading conversation…</div>
        )}
        {!thread.length && !questionsQ.isLoading && !tasksQ.isLoading && !questionsQ.error && !tasksQ.error && (
          <div className="ppx-muted rt-ask-empty">
            <Bot size={16} /> No questions or tasks yet. Ask about progress, findings, failed attempts,
            coverage gaps or next steps — or switch to Assign task to give the agent work.
          </div>
        )}
        {thread.map((item) => {
          if (item.kind === "t") {
            const t = item.t;
            const statusLabel = t.status || "queued";
            const note =
              statusLabel === "delivered"
                ? `Delivered to ${t.agentName || "the active agent"} — executing in the run.`
                : statusLabel === "queued"
                  ? "Queued — will be delivered when an agent is active (or when the run resumes)."
                  : statusLabel === "failed"
                    ? (t.error || "Task failed.")
                    : statusLabel === "cancelled"
                      ? "Task cancelled."
                      : (t.result || statusLabel);
            return (
              <div className="rt-ask-turn" key={`task-${t.id}`}>
                <div className="rt-ask-msg rt-ask-msg-user">
                  <div className="rt-ask-bubble">
                    <div className="rt-ask-q">{t.task}</div>
                    <div className="rt-ask-meta">
                      Task #{t.id} · {fmtWhen(t.createdAt)}
                      {t.targetId ? ` · target ${t.targetId}` : ""}
                      {t.agentId ? ` · focus ${t.agentName || agentNameById.get(String(t.agentId)) || t.agentId}` : " · entire run"}
                    </div>
                  </div>
                  <div className="rt-ask-avatar" aria-hidden="true">
                    <User size={13} />
                  </div>
                </div>
                <div className="rt-ask-msg rt-ask-msg-agent">
                  <div className="rt-ask-avatar" aria-hidden="true">
                    <Bot size={13} />
                  </div>
                  <div className="rt-ask-bubble">
                    <div className="rt-ask-task">
                      <span className={`rt-ask-task-status rt-task-${statusLabel}`}>{statusLabel}</span>
                      <span>{note}</span>
                    </div>
                    {t.result && statusLabel !== "failed" && (
                      <div className="rt-ask-meta">{t.result}</div>
                    )}
                    {t.error && <div className="ppx-error">{t.error}</div>}
                    <div className="rt-ask-meta">
                      Track execution in the run trace / Activity Log; ask a follow-up question here for results.
                    </div>
                  </div>
                </div>
              </div>
            );
          }
          const q = item.q;
          return (
            <div className="rt-ask-turn" key={`q-${q.id}`}>
              <div className="rt-ask-msg rt-ask-msg-user">
                <div className="rt-ask-bubble">
                  <div className="rt-ask-q">{q.question}</div>
                  <div className="rt-ask-meta">
                    {fmtWhen(q.createdAt)}
                    {q.targetId ? ` · target ${q.targetId}` : ""}
                    {q.agentId ? ` · focus ${agentNameById.get(String(q.agentId)) || q.agentId}` : ""}
                  </div>
                </div>
                <div className="rt-ask-avatar" aria-hidden="true">
                  <User size={13} />
                </div>
              </div>
              <div className="rt-ask-msg rt-ask-msg-agent">
                <div className="rt-ask-avatar" aria-hidden="true">
                  <Bot size={13} />
                </div>
                <div className="rt-ask-bubble">
                  {q.ok ? (
                    <>
                      <MarkdownBody text={q.answer || ""} />
                      {q.citations?.length > 0 && (
                        <div className="rt-ask-citations">
                          <span className="ppx-drawer-label">Evidence</span>
                          <div className="rt-ask-citation-list">
                            {q.citations.map((c, i) => (
                              <span className="rt-ask-citation" key={i} title={c}>
                                {shortText(c, 120)}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}
                      {q.suggestedFollowUps?.length > 0 && (
                        <div className="rt-ask-followups">
                          <span className="ppx-drawer-label">Suggested follow-ups</span>
                          <div className="rt-ask-followup-list">
                            {q.suggestedFollowUps.map((s, i) => (
                              <button
                                key={i}
                                type="button"
                                className="pm2-chipbtn"
                                disabled={asking}
                                onClick={() => void ask(s)}
                              >
                                {s}
                              </button>
                            ))}
                          </div>
                        </div>
                      )}
                      <div className="rt-ask-meta">
                        {q.provider && q.model ? `${q.provider} · ${q.model}` : "agent"}
                        {q.durationMs ? ` · ${(q.durationMs / 1000).toFixed(1)}s` : ""}
                      </div>
                    </>
                  ) : (
                    <div className="ppx-error">{q.error || "Answer failed."}</div>
                  )}
                </div>
              </div>
            </div>
          );
        })}
        {asking && (
          <div className="rt-ask-turn">
            <div className="rt-ask-msg rt-ask-msg-user">
              <div className="rt-ask-bubble">
                <div className="rt-ask-q">{question.trim() || (mode === "task" ? "Assigning task…" : "Thinking…")}</div>
              </div>
              <div className="rt-ask-avatar" aria-hidden="true">
                <User size={13} />
              </div>
            </div>
            <div className="rt-ask-msg rt-ask-msg-agent">
              <div className="rt-ask-avatar" aria-hidden="true">
                <LoaderCircle size={13} className="rt-spin" />
              </div>
              <div className="rt-ask-bubble ppx-muted">
                {mode === "task"
                  ? "Delivering the task to the run agent…"
                  : "Reading the recorded run trace, findings and outputs…"}
              </div>
            </div>
          </div>
        )}
      </div>

      {error && <div className="ppx-error">{error}</div>}

      <form
        className="rt-ask-form"
        onSubmit={(e) => {
          e.preventDefault();
          void (mode === "task" ? assignTask() : ask());
        }}
      >
        <textarea
          className="pp-textarea rt-ask-input"
          rows={2}
          maxLength={4000}
          value={question}
          disabled={asking}
          onChange={(e) => setQuestion(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
              e.preventDefault();
              void (mode === "task" ? assignTask() : ask());
            }
          }}
          placeholder={
            mode === "task"
              ? (focusAgentId
                  ? `Give ${agentNameById.get(focusAgentId) || "this agent"} a task to execute in this run…`
                  : "Give the run agent a task to execute in between steps… (Enter to send, Shift+Enter for a new line)")
              : (focusAgentId
                  ? `Ask about ${agentNameById.get(focusAgentId) || "this agent"} and its work in this run…`
                  : "Ask about progress, findings, execution, coverage gaps, next steps… (Enter to send, Shift+Enter for a new line)")
          }
          aria-label={mode === "task" ? "Assign a task to the agent" : "Ask the agent about this run"}
        />
        <button type="submit" className="pp-btn" disabled={asking || !question.trim()}>
          {mode === "task" ? <ClipboardList size={13} /> : <Send size={13} />}{" "}
          {asking ? (mode === "task" ? "Sending…" : "Thinking…") : (mode === "task" ? "Assign task" : "Ask")}
        </button>
      </form>
      <div className="ppx-muted ppx-small">
        {mode === "task"
          ? "Assigned tasks are delivered to the agent's next active turn and appear as operator.task actions/events in the run trace."
          : "Answers use this run's agents, findings, sandbox and MCP outputs, coverage reviews, operator tasks, stored report and previous runs on the same target."}
      </div>
    </CollapsiblePanel>
  );
}

export function AskPage({
  initialRunId,
  targetId,
  notify,
  onOpenRun,
}: {
  initialRunId?: string | null;
  targetId?: string | null;
  notify?: (msg: string, bad?: boolean) => void;
  onOpenRun?: (runId: string) => void;
}) {
  const runsQ = useQuery({
    queryKey: ["rt-ask-runs", targetId ?? null],
    queryFn: () =>
      rt<any>(`/api/runs?limit=50${targetId ? `&targetId=${encodeURIComponent(targetId)}` : ""}`),
    refetchInterval: 6000,
  });
  const runs: any[] = runsQ.data?.runs || [];
  const defaultId = useMemo(() => {
    const active = runs.find((r: any) => ["running", "queued"].includes(normRunStatus(r.status)));
    return String(active?.id || runs[0]?.id || "");
  }, [runs]);
  const [picked, setPicked] = useState<string>(initialRunId ? String(initialRunId) : "");

  useEffect(() => {
    if (initialRunId) setPicked(String(initialRunId));
  }, [initialRunId]);

  useEffect(() => {
    if (picked && runs.length && !runs.some((r: any) => String(r.id) === picked)) setPicked(defaultId);
    if (!picked && defaultId) setPicked(defaultId);
  }, [runs, picked, defaultId]);

  const runId = picked || defaultId;
  const traceQ = useQuery({
    queryKey: ["rt-ask-page-trace", runId],
    queryFn: () => rt<any>(`/api/runs/${encodeURIComponent(runId)}/trace`),
    enabled: !!runId,
    refetchInterval: 5000,
  });
  const run = traceQ.data?.run;
  const st = normRunStatus(run?.status);
  const agents: any[] = traceQ.data?.agents || [];
  const running = st === "running" || st === "queued";

  return (
    <div className="ppx-runs">
      <CollapsiblePanel
        collapseKey="ask:run-picker"
        panelClass="ppx-panel"
        icon={<MessageCircleQuestion size={15} />}
        title="Ask the agent"
        subtitle="Pick a live or finished run — answers come from its recorded outputs"
      >
        {runsQ.error && <div className="ppx-error">{String((runsQ.error as Error)?.message || runsQ.error)}</div>}
        {!runs.length && !runsQ.isLoading ? (
          <div className="ppx-muted">
            No runs recorded{targetId ? ` for ${targetId}` : ""} yet. Start a run from Overview first.
          </div>
        ) : (
          <div className="rt-ask-pick">
            <label className="pp-field" style={{ flex: 1 }}>
              <span>Run</span>
              <select
                className="pp-select"
                value={runId}
                onChange={(e) => setPicked(e.target.value)}
                aria-label="Select run to ask about"
              >
                {runs.map((r: any) => (
                  <option key={r.id} value={r.id}>
                    {r.id} · {normRunStatus(r.status)} · {shortText(r.goal || "Agentic recon run", 90)}
                  </option>
                ))}
              </select>
            </label>
            {run && (
              <div className="rt-ask-run-summary">
                <StatusPill status={st} />
                <span className="ppx-muted ppx-small">
                  {running ? "live" : fmtWhen(run.finishedAt || run.startedAt)} · {shortText(run.goal || "", 120)}
                </span>
                {onOpenRun && (
                  <button
                    type="button"
                    className="pp-btn pp-btn-ghost pp-btn-sm"
                    onClick={() => onOpenRun(String(runId))}
                  >
                    Open run detail
                  </button>
                )}
              </div>
            )}
          </div>
        )}
      </CollapsiblePanel>
      {runId && (
        <RunAskPanel
          runId={runId}
          agents={agents}
          running={running}
          runStatus={st}
          selectedTargetId={targetId || null}
          selectedAgentId={null}
          notify={notify}
        />
      )}
    </div>
  );
}
