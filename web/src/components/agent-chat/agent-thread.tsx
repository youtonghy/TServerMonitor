import { useEffect, useRef, type CSSProperties, type ReactNode } from "react";
import { Bot, CircleAlert, Square } from "lucide-react";
import { Badge } from "@/components/arc/badge/badge";
import chat from "@/components/arc-pro/ai-chat/chat.module.css";
import type { ChatModel } from "@/components/arc-pro/ai-chat/chat-data";
import type { MarkProps } from "@/components/arc-pro/ai-chat/ai-chat-marks";
import { Markdown } from "@/components/arc-pro/ai-chat/chat-markdown";
import { CopyAction, ReplyHead, Tools, cx, useReduced } from "@/components/arc-pro/ai-chat/chat-parts";
import type { AgentRunDetail } from "@/api/types";
import { formatDateTime, formatElapsed } from "@/lib/format";
import { lookup, runStatusLabel, runStatusTone, taskKindLabel, triggerLabel } from "@/lib/labels";
import { Link } from "@/lib/router";
import { runParts } from "./adapt";
import local from "./agent-chat.module.css";

function AgentMark({ title: _title, ...props }: MarkProps) {
  return <Bot size={16} strokeWidth={1.75} {...(props as object)} />;
}

const noop = () => {};

/**
 * Gives the ai-chat parts the variables and box model their styles expect, without the block's
 * full-screen frame. Use it around any ai-chat part rendered outside AgentChatFrame.
 */
export function ChatSurface({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cx(chat.root, local.surface, className)}>{children}</div>;
}

/** One settled answer as the chat renders it. Wrap it in ChatSurface when used outside a thread. */
export function AgentAnswer({ source }: { source: string }) {
  return <Markdown source={source} />;
}

/** A fixed-height chat: the thread scrolls and follows new text, the footer (composer) stays docked. */
export function AgentChatFrame({ height, followKey, children, footer }: {
  height: string;
  /** Changes whenever the thread grows; the view follows it while the reader is at the bottom. */
  followKey: string | number;
  children: ReactNode;
  footer?: ReactNode;
}) {
  const scroller = useRef<HTMLDivElement>(null);
  const pinned = useRef(true);
  useEffect(() => {
    const node = scroller.current;
    if (node && pinned.current) node.scrollTop = node.scrollHeight;
  }, [followKey]);
  return (
    <div className={cx(chat.root, local.framed)} style={{ "--chat-height": height } as CSSProperties}>
      <div className={chat.body}>
        <div
          ref={scroller}
          className={chat.scroller}
          onScroll={event => {
            const node = event.currentTarget;
            pinned.current = node.scrollHeight - node.scrollTop - node.clientHeight < 80;
          }}
        >
          <div className={chat.content}>{children}</div>
        </div>
      </div>
      {footer && <div className={chat.composerDock}>{footer}</div>}
    </div>
  );
}

/** The runs of one conversation as chat turns. `streams` holds text still streaming, by run id. */
export function AgentThread({ runs, streams, now, empty, thinkingLabel }: {
  runs: AgentRunDetail[];
  streams: Record<string, string>;
  now: number;
  empty?: ReactNode;
  /** Shown beside the run header of scheduled runs while nothing has streamed yet. */
  thinkingLabel?: string;
}) {
  const reduced = useReduced();
  return (
    <div className={chat.thread} aria-live="polite">
      {runs.length === 0 && empty}
      {runs.map((run, index) => (
        <RunTurn key={run.id} run={run} stream={streams[run.id]} now={now} last={index === runs.length - 1} reduced={reduced} thinkingLabel={thinkingLabel} />
      ))}
    </div>
  );
}

function RunTurn({ run, stream, now, last, reduced, thinkingLabel }: {
  run: AgentRunDetail; stream: string | undefined; now: number; last: boolean; reduced: boolean; thinkingLabel?: string;
}) {
  const parts = runParts(run);
  const running = run.status === "running";
  const chatRun = run.kind === "chat";
  const model: ChatModel = { id: run.model ?? "rules", name: run.model ?? "规则引擎", mark: AgentMark };
  const users = parts.filter(p => p.type === "user");
  const reply = parts.filter(p => p.type !== "user");
  const lastPart = reply.at(-1);
  // thinking: the run is live and nothing is on its way to the screen
  const thinking = running && !stream && !(lastPart?.type === "tools" && lastPart.tools.some(t => t.status === "running"));
  const answer = reply.filter(p => p.type === "text").at(-1);

  return (
    <article className={chat.turn} data-last={last || undefined} aria-label={chatRun ? "对话轮次" : "自动任务运行"}>
      <div className={chat.turnBody}>
        {!chatRun && (
          <div className={local.runMeta}>
            <span className={local.runMetaInfo}>
              <Badge size="sm">{lookup(taskKindLabel, run.kind)}</Badge>
              <Badge size="sm" tone={runStatusTone[run.status]} dot>{runStatusLabel[run.status]}</Badge>
              <span>
                {lookup(triggerLabel, run.trigger.split(":")[0])}触发 · {formatDateTime(run.started_at)} · 耗时 {formatElapsed(run.started_at, run.finished_at, now)}
              </span>
            </span>
            {run.report_id && <Link to={`/reports/${run.report_id}`}>查看报告 #{run.report_id}</Link>}
          </div>
        )}
        {users.map(p => (
          <div key={p.key} className={chat.userRow}>
            <div className={chat.bubble}><p className={chat.bubbleText}>{p.text}</p></div>
          </div>
        ))}
        <div className={chat.reply} aria-busy={running || undefined} data-pending={running || undefined}>
          <ReplyHead model={model} reasoning="" thinking={thinking} reduced={reduced} />
          {thinking && thinkingLabel && !chatRun && <p className={local.note}>{thinkingLabel}</p>}
          {reply.map(p => p.type === "tools"
            ? <Tools key={p.key} tools={p.tools} reduced={reduced} />
            : p.type === "error"
              ? <div key={p.key} className={cx(chat.error, chat.fadeIn)} role="alert">
                  <CircleAlert className={chat.errorIcon} size={16} strokeWidth={1.75} aria-hidden="true" />
                  <p className={chat.errorText}><span className={chat.errorTitle}>运行出错。</span> {p.text}</p>
                </div>
              : p.type === "text" ? <Markdown key={p.key} source={p.text} /> : null)}
          {running && stream && <Markdown source={stream} />}
          {run.status === "cancelled" && (
            <p className={cx(chat.statusLine, chat.fadeIn)}><Square size={11} strokeWidth={0} fill="currentColor" aria-hidden="true" />已停止</p>
          )}
          {run.status === "fallback" && run.error && <p className={local.note}>已改用规则引擎：{run.error}</p>}
          {run.status === "failed" && run.error && !reply.some(p => p.type === "error") && (
            <div className={chat.error} role="alert">
              <CircleAlert className={chat.errorIcon} size={16} strokeWidth={1.75} aria-hidden="true" />
              <p className={chat.errorText}><span className={chat.errorTitle}>运行失败。</span> {run.error}</p>
            </div>
          )}
          {!running && answer && (
            <div className={chat.actions}>
              <div className={cx(chat.actionGroup, chat.hoverable)}>
                <CopyAction text={answer.text} label="复制" reduced={reduced} onCopied={noop} />
              </div>
            </div>
          )}
        </div>
      </div>
    </article>
  );
}
