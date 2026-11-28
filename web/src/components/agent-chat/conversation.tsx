import { useState, type ReactNode } from "react";
import { Alert } from "@/components/arc/alert/alert";
import { ApiError, api } from "@/api/client";
import { useStreamEvent } from "@/api/live";
import type { ChangeRequest, ConversationDetail } from "@/api/types";
import { useQuery, type Query } from "@/api/useQuery";
import { ChangeRequestCard } from "@/components/change-requests";
import { QueryView, errorMessage } from "@/components/panel";
import pageStyles from "@/pages/pages.module.css";
import { AgentComposer } from "./agent-composer";
import { AgentChatFrame, AgentThread } from "./agent-thread";
import local from "./agent-chat.module.css";

const toError = (e: unknown) => errorMessage(e instanceof Error ? e : new Error(String(e)));

function omit<T>(record: Record<string, T>, key: string): Record<string, T> {
  if (!(key in record)) return record;
  const next = { ...record };
  delete next[key];
  return next;
}

export interface LiveConversation {
  id: string;
  detail: Query<ConversationDetail>;
  /** Text still streaming, by run id. */
  streams: Record<string, string>;
}

/** One conversation kept current from the shared event stream: new steps, streamed text and approvals. */
export function useConversation(id: string): LiveConversation {
  const detail = useQuery(() => api.conversation(id), [id]);
  const [streams, setStreams] = useState<Record<string, string>>({});

  useStreamEvent("agent", event => {
    if (event.conversation_id !== id) return;
    const known = detail.data?.runs.some(r => r.id === event.run_id);
    if (!known || event.status !== "running") {
      detail.reload(); // new run, or final state with finished_at / error / report
      if (event.status !== "running") setStreams(s => omit(s, event.run_id));
      return;
    }
    if (!event.step) return;
    const step = event.step;
    detail.setData(prev => prev && {
      ...prev,
      runs: prev.runs.map(r => r.id !== event.run_id || r.steps.some(s => s.seq === step.seq)
        ? r
        : { ...r, steps: [...r.steps, step], steps_count: r.steps.length + 1 }),
    });
    // the streamed text is now persisted as a message
    if (step.kind === "message") setStreams(s => omit(s, event.run_id));
  });

  useStreamEvent("approval", () => {
    if (detail.data?.requests?.length || detail.data?.runs.some(r => r.status === "running")) detail.reload();
  });

  useStreamEvent("agent_delta", event => {
    if (event.conversation_id !== id) return;
    setStreams(s => ({ ...s, [event.run_id]: (s[event.run_id] ?? "") + event.text }));
  });

  return { id, detail, streams };
}

/** A whole conversation: the thread, its change requests, and the composer docked underneath. */
export function ConversationChat({ live, now, height, lead, placeholder, hint, requestsTitle = "变更申请", onSent, onRequestChanged }: {
  /** From useConversation, so the caller can read the same data for its own header. */
  live: LiveConversation;
  now: number;
  /** CSS height of the chat, e.g. "min(70vh, 780px)". */
  height: string;
  /** Shown above the first message, e.g. what the conversation is about. */
  lead?: (data: ConversationDetail) => ReactNode;
  placeholder?: (data: ConversationDetail) => string | undefined;
  hint?: string;
  requestsTitle?: string;
  onSent?: () => void;
  onRequestChanged?: (next: ChangeRequest) => void;
}) {
  const { id, detail, streams } = live;
  const [error, setError] = useState<string | null>(null);
  const running = detail.data?.runs.find(r => r.status === "running") ?? null;

  const send = async (text: string) => {
    setError(null);
    try {
      await api.sendMessage(id, text);
      detail.reload();
      onSent?.();
    } catch (e) {
      setError(e instanceof ApiError && e.status === 409 ? "Agent 正在处理上一条消息，或同时进行的对话已达上限，请稍后再试" : toError(e));
      throw e;
    }
  };

  const cancel = async () => {
    if (!running) return;
    try {
      await api.cancelRun(running.id);
    } catch (e) {
      setError(toError(e));
    }
  };

  const stepCount = detail.data?.runs.reduce((n, r) => n + r.steps.length, 0) ?? 0;
  const streamLength = Object.values(streams).reduce((n, t) => n + t.length, 0);

  return (
    <QueryView query={detail} skeletonLines={8} errorTitle="会话加载失败">
      {data => (
        <AgentChatFrame
          height={height}
          followKey={`${stepCount}:${streamLength}:${data.requests?.length ?? 0}`}
          footer={
            <>
              {error && <Alert tone="danger" title="发送失败" onDismiss={() => setError(null)}>{error}</Alert>}
              <AgentComposer busy={running !== null} onSend={send} onStop={cancel} placeholder={placeholder?.(data)} hint={hint} />
            </>
          }
        >
          {lead && <div className={local.lead}>{lead(data)}</div>}
          <AgentThread
            runs={data.runs}
            streams={streams}
            now={now}
            empty={<p className={local.empty}>{data.queued ? "排队中，前面的对话完成后自动开始。" : "还没有消息。"}</p>}
          />
          {data.requests && data.requests.length > 0 && (
            <section className={local.belowThread} aria-label={requestsTitle}>
              <h3 className={pageStyles.subheading}>{requestsTitle}</h3>
              <ul className={pageStyles.list}>
                {data.requests.map(r => (
                  <li key={r.id}>
                    <ChangeRequestCard request={r} showLink={false} onChanged={next => { detail.reload(); onRequestChanged?.(next); }} />
                  </li>
                ))}
              </ul>
            </section>
          )}
        </AgentChatFrame>
      )}
    </QueryView>
  );
}
