import { useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import type { AssistantAnswer, AssistantCitation } from "../api";
import type { AuthState } from "../auth";
import { hasAnyRole, WRITE_ROLES } from "../components";
import { useAskAssistant, useAssistantStatus } from "../hooks";

const CITATION = /\[(alert|event):([^\]\s]{1,128})\]/g;

const EXAMPLES = [
  "Which IPs triggered the most critical alerts this week, and are they still active?",
  "Summarise what happened with this alert and whether it looks like a real attack.",
  "Has user19 done anything unusual in the last 24 hours?"
];

export function AssistantPage({ auth }: { auth: AuthState }) {
  const [params] = useSearchParams();
  const alertId = params.get("alert") ?? undefined;
  const status = useAssistantStatus();
  const ask = useAskAssistant();
  const [question, setQuestion] = useState(alertId ? `What happened in alert ${alertId}, and is it a real attack?` : "");
  const canAsk = hasAnyRole(auth.roles, WRITE_ROLES);

  if (status.isLoading) return <div className="empty-state" aria-busy="true">Checking the assistant…</div>;
  if (status.data && !status.data.enabled) {
    return (
      <section className="panel">
        <h2>AI assistant is off</h2>
        <p className="muted">
          An administrator can turn it on by setting <code>ANTHROPIC_API_KEY</code> in the deployment's <code>.env</code>. When on, questions and
          the alerts and events the assistant looks up are sent to Anthropic's API, and every question is written to the audit log.
        </p>
      </section>
    );
  }
  const submit = () => {
    if (question.trim()) ask.mutate({ question: question.trim(), alertId });
  };
  return (
    <div className="page-stack">
      <section className="panel">
        <div className="panel-heading">
          <h2>Ask about your data</h2>
          {status.data ? <span className="muted small-print">{status.data.model} · {status.data.perUserPerHour} questions per hour</span> : null}
        </div>
        <p className="muted">
          The assistant looks up alerts and events with read-only tools and cites them. Citations it didn't actually retrieve are marked
          unverified. Questions and the records it reads are sent to Anthropic's API and every question is audited.
        </p>
        {alertId ? (
          <p>
            About alert{" "}
            <Link className="inline-link mono" to={`/alerts?alert=${encodeURIComponent(alertId)}`}>
              {alertId}
            </Link>
          </p>
        ) : null}
        <form
          className="assistant-form"
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <label className="sr-only" htmlFor="assistant-question">
            Question
          </label>
          <textarea
            id="assistant-question"
            rows={3}
            maxLength={2000}
            value={question}
            disabled={!canAsk}
            placeholder={canAsk ? "e.g. Is 203.0.113.50 attacking us?" : "Asking needs an analyst role."}
            onChange={(e) => setQuestion(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) submit();
            }}
          />
          <div className="toolbar-row">
            <button type="submit" className="primary-action" disabled={!canAsk || ask.isPending || !question.trim()}>
              {ask.isPending ? "Investigating…" : "Ask"}
            </button>
            {!alertId
              ? EXAMPLES.map((q) => (
                  <button key={q} type="button" className="secondary-action small" disabled={!canAsk} onClick={() => setQuestion(q)}>
                    {q.length > 48 ? `${q.slice(0, 46)}…` : q}
                  </button>
                ))
              : null}
          </div>
        </form>
      </section>
      {ask.isError ? <div className="empty-state error">{ask.error.message}</div> : null}
      {ask.data ? <AnswerPanel answer={ask.data} /> : null}
    </div>
  );
}

function AnswerPanel({ answer }: { answer: AssistantAnswer }) {
  const unverified = answer.citations.filter((c) => !c.verified).length;
  return (
    <section className="panel" aria-label="Answer">
      <div className="panel-heading">
        <h2>{answer.outcome === "REFUSED" ? "No answer" : answer.outcome === "INCOMPLETE" ? "Partial answer" : "Answer"}</h2>
        <span className="muted small-print">
          {answer.citations.length} citations{unverified ? `, ${unverified} unverified` : ""} · {answer.toolCalls.length} lookups ·{" "}
          {answer.recordsSent} records sent · {answer.usage.inputTokens + answer.usage.outputTokens} tokens
        </span>
      </div>
      {unverified ? (
        <div className="empty-state error" role="alert">
          {unverified} citation{unverified > 1 ? "s" : ""} did not come from the assistant's lookups. Treat {unverified > 1 ? "them" : "it"} as
          unsupported.
        </div>
      ) : null}
      <div className="assistant-answer">{renderAnswer(answer.answer, answer.citations)}</div>
      <details className="assistant-trace">
        <summary>What the assistant looked up</summary>
        <ol>
          {answer.toolCalls.map((c, i) => (
            <li key={i}>
              <code>{c.name}</code> <span className="mono small-print">{JSON.stringify(c.input)}</span> →{" "}
              {c.error ? <span className="error-text">{c.error}</span> : `${c.rows} rows`}
            </li>
          ))}
        </ol>
        <p className="small-print muted">
          {answer.model} · {answer.modelCalls} model calls · request {answer.requestId}
        </p>
      </details>
    </section>
  );
}

/** Plain text with bullets and citations as React elements; the model's text is never parsed as HTML. */
function renderAnswer(text: string, citations: AssistantCitation[]): ReactNode {
  const verified = new Map(citations.map((c) => [`${c.kind}:${c.id}`, c.verified]));
  const blocks: ReactNode[] = [];
  let bullets: ReactNode[] = [];
  const flush = () => {
    if (bullets.length) blocks.push(<ul key={`ul${blocks.length}`}>{bullets}</ul>);
    bullets = [];
  };
  text.split("\n").forEach((line, i) => {
    const bullet = /^\s*[-*•]\s+/.exec(line);
    if (bullet) {
      bullets.push(<li key={i}>{inline(line.slice(bullet[0].length), verified)}</li>);
      return;
    }
    flush();
    if (line.trim()) blocks.push(<p key={i}>{inline(line.replace(/^#+\s*/, ""), verified)}</p>);
  });
  flush();
  return blocks;
}

function inline(line: string, verified: Map<string, boolean>): ReactNode[] {
  const out: ReactNode[] = [];
  let last = 0;
  for (const m of line.matchAll(CITATION)) {
    const [whole, kind, id] = m;
    out.push(...bold(line.slice(last, m.index), out.length));
    const ok = verified.get(`${kind}:${id}`) ?? false;
    const label = `${kind} ${id.length > 12 ? id.slice(0, 8) + "…" : id}`;
    out.push(
      ok && kind === "alert" ? (
        <Link key={out.length} className="citation" to={`/alerts?alert=${encodeURIComponent(id)}`} title={id}>
          {label}
        </Link>
      ) : (
        <span key={out.length} className={`citation ${ok ? "" : "unverified"}`} title={ok ? id : `${id}: not returned by any lookup`}>
          {ok ? label : `${label} (unverified)`}
        </span>
      )
    );
    last = (m.index ?? 0) + whole.length;
  }
  out.push(...bold(line.slice(last), out.length));
  return out;
}

function bold(text: string, base: number): ReactNode[] {
  return text.split(/\*\*(.+?)\*\*/g).map((part, i) => (i % 2 ? <strong key={`${base}-${i}`}>{part}</strong> : part));
}
