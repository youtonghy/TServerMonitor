// In-site Agent helpers: structured config/site drafting box and live site assistant chat.
import { useState, type KeyboardEvent, type ReactNode } from "react";
import { Sparkles } from "lucide-react";
import { Alert } from "@/components/arc/alert/alert";
import { Button } from "@/components/arc/button/button";
import { Select } from "@/components/arc/select/select";
import { Textarea } from "@/components/arc/textarea/textarea";
import { ApiError, api } from "@/api/client";
import { useStreamEvent } from "@/api/live";
import type { NginxSite, SiteSpec } from "@/api/types";
import { useQuery } from "@/api/useQuery";
import { AgentComposer } from "@/components/agent-chat/agent-composer";
import { ConversationChat, useConversation } from "@/components/agent-chat/conversation";
import { errorMessage, useNow } from "@/components/panel";
import { formatRelative } from "@/lib/format";
import { Link } from "@/lib/router";
import pageStyles from "@/pages/pages.module.css";
import siteStyles from "./nginx-site.module.css";

const toError = (e: unknown) => {
  if (e instanceof ApiError && e.status === 409) return "Agent 正在处理其他消息或排队已满，请稍后再试";
  return errorMessage(e instanceof Error ? e : new Error(String(e)));
};

export interface DraftSuggestion {
  label: string;
  prompt: string;
}

interface DraftBoxProps {
  mode: "site" | "file";
  siteName?: string;
  spec?: SiteSpec;
  path?: string;
  content?: string;
  disabled?: boolean;
  title?: string;
  description?: string;
  placeholder?: string;
  suggestions?: DraftSuggestion[];
  onApplySite?: (spec: SiteSpec) => void;
  onApplyFile?: (content: string) => void;
  canUndo?: boolean;
  onUndo?: () => void;
}

export function NginxDraftBox({
  mode,
  siteName,
  spec,
  path,
  content,
  disabled,
  title = "让代理撰写配置",
  description = "描述你的目标，代理会读取本机状态和现有配置，自动生成并填入下方；保存前仍可预览和修改。",
  placeholder,
  suggestions = [],
  onApplySite,
  onApplyFile,
  canUndo,
  onUndo,
}: DraftBoxProps) {
  const [instruction, setInstruction] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<{ summary: string; warning: string | null; conversationId: string } | null>(null);

  const runDraft = async () => {
    const text = instruction.trim();
    if (!text || busy || disabled) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.draftNginx({
        mode,
        instruction: text,
        site_name: siteName,
        spec,
        path,
        content,
      });
      if (res.mode === "site") onApplySite?.(res.spec);
      else onApplyFile?.(res.content);
      setOutcome({ summary: res.summary, warning: res.warning, conversationId: res.conversation_id });
    } catch (e) {
      setError(toError(e));
    } finally {
      setBusy(false);
    }
  };

  const onKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      void runDraft();
    }
  };

  return (
    <div className={siteStyles.draftBox}>
      <div className={siteStyles.draftHead}>
        <span className={siteStyles.draftTitle}>
          <Sparkles size={15} strokeWidth={1.75} aria-hidden="true" />
          <span>{title}</span>
        </span>
        <span className={`${pageStyles.muted} ${pageStyles.small}`}>Ctrl/⌘ + Enter 触发</span>
      </div>
      <p className={pageStyles.textSecondary}>{description}</p>
      {suggestions.length > 0 && (
        <div className={siteStyles.draftChips}>
          {suggestions.map(s => (
            <button
              key={s.label}
              type="button"
              className={siteStyles.chip}
              disabled={busy || disabled}
              onClick={() => setInstruction(s.prompt)}
            >
              {s.label}
            </button>
          ))}
        </div>
      )}
      <Textarea
        label="需求说明"
        value={instruction}
        onChange={e => setInstruction(e.target.value)}
        onKeyDown={onKeyDown}
        rows={2}
        maxLength={4000}
        disabled={busy || disabled}
        placeholder={placeholder ?? (mode === "site"
          ? "例如：将 api.example.com 反代到本机 4000 端口，开启 WebSocket 和自动 HTTPS，并屏蔽 /.env 扫描"
          : "例如：添加安全响应头，禁止访问 /.env 和 /.git，并优化静态资源缓存")}
      />
      <div className={siteStyles.draftActions}>
        {canUndo && onUndo && (
          <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={onUndo}>撤销代理撰写</Button>
        )}
        <Button type="button" size="sm" variant="secondary" loading={busy} disabled={disabled || !instruction.trim()} onClick={runDraft}>
          由代理撰写
        </Button>
      </div>
      {error && <Alert tone="danger" title="撰写失败" onDismiss={() => setError(null)}>{error}</Alert>}
      {outcome && (
        <Alert tone={outcome.warning ? "warning" : "info"} title="代理已撰写内容" onDismiss={() => setOutcome(null)}>
          <div className={pageStyles.stack}>
            {outcome.summary && <p className={pageStyles.text}>{outcome.summary}</p>}
            {outcome.warning && <p className={pageStyles.textSecondary}>{outcome.warning}</p>}
            <span className={siteStyles.draftOutcomeLinks}>
              <Link to={`/agent/${outcome.conversationId}`}>查看代理执行过程</Link>
              {canUndo && onUndo && (
                <Button type="button" size="sm" variant="ghost" onClick={onUndo}>撤销此次撰写</Button>
              )}
            </span>
          </div>
        </Alert>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- site assistant chat (its own drawer)

interface SiteAgentPanelProps {
  site: NginxSite;
  onApplied?: () => void;
  /** Extra buttons at the end of the toolbar, e.g. a link back to the site settings. */
  actions?: ReactNode;
}

export function SiteAgentPanel({ site, onApplied, actions }: SiteAgentPanelProps) {
  const now = useNow(5_000);
  const threads = useQuery(() => api.nginxSiteConversations(site.name), [site.name]);
  const [pickedId, setPickedId] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const conversations = threads.data?.conversations ?? [];
  const activeId = pickedId === "new"
    ? null
    : pickedId && conversations.some(c => c.id === pickedId)
      ? pickedId
      : conversations.at(-1)?.id ?? null;

  useStreamEvent("agent", e => {
    const known = conversations.some(c => c.id === e.conversation_id);
    if (known && (e.status !== "running" || e.step?.kind === "message")) threads.reload();
  });

  useStreamEvent("approval", () => {
    threads.reload();
  });

  /** Resolves to whether the conversation started; the error is shown above the thread. */
  const startConversation = async (message: string): Promise<boolean> => {
    const text = message.trim();
    if (!text || sending) return false;
    setSending(true);
    setError(null);
    try {
      const { id } = await api.createConversation({
        title: `${site.name}：${text.slice(0, 28)}`,
        context: { nginx_site: site.name, file: site.file, managed: Boolean(site.managed) },
        message: text,
      });
      setPickedId(id);
      threads.reload();
      return true;
    } catch (e) {
      setError(toError(e));
      return false;
    } finally {
      setSending(false);
    }
  };

  return (
    <div className={siteStyles.chatWrap}>
      <div className={siteStyles.chatTopBar}>
        <div className={siteStyles.chatQuick}>
          <Button
            type="button"
            size="sm"
            variant="secondary"
            loading={sending}
            onClick={() => void startConversation("请全面检查这个站点的配置、证书状态、最近访问统计与错误日志，指出潜在问题并给出优化建议。")}
          >
            诊断此站点
          </Button>
          <Button
            type="button"
            size="sm"
            variant="secondary"
            loading={sending}
            onClick={() => void startConversation("请审查这个站点的安全与性能配置，撰写更优方案并通过变更申请提交，方便我核对 diff 后批准。")}
          >
            让代理优化配置
          </Button>
        </div>
        <div className={pageStyles.row}>
          {conversations.length > 1 && (
            <div className={siteStyles.threadPicker}>
              <Select
                label="历史对话"
                value={activeId ?? "__new"}
                onValueChange={v => setPickedId(v === "__new" ? "new" : v)}
                options={[
                  ...conversations.slice().reverse().map(c => ({
                    value: c.id,
                    label: `${c.title} · ${formatRelative(c.updated_at, now)}`,
                  })),
                  { value: "__new", label: "新对话" },
                ]}
              />
            </div>
          )}
          {activeId && (
            <>
              <Button type="button" size="sm" variant="ghost" onClick={() => setPickedId("new")}>新对话</Button>
              <Link className={`${pageStyles.small}`} to={`/agent/${activeId}`}>完整对话</Link>
            </>
          )}
          {actions}
        </div>
      </div>

      {error && <Alert tone="danger" title="发送失败" onDismiss={() => setError(null)}>{error}</Alert>}

      {activeId ? (
        <SiteConversationThread
          key={activeId}
          id={activeId}
          now={now}
          onReloadThreads={threads.reload}
          onApplied={onApplied}
        />
      ) : (
        <div className={pageStyles.stack}>
          <Alert tone="info" title={`围绕站点 ${site.name} 提问`}>
            代理会自动读取该站点的配置、证书与访问统计。你可以直接询问故障排查、日志异常，或让代理撰写配置变更并提交审批。
          </Alert>
          <AgentComposer
            busy={sending}
            label="向代理提问"
            placeholder={`例如：为什么 ${site.name} 最近 5xx 偏高？或帮我加一个限流和 /api/ 反代规则`}
            hint="Enter 发送，Shift + Enter 换行。代理只读查询并通过变更申请提交改动，批准后才会写入服务器。"
            onSend={async text => { if (!(await startConversation(text))) throw new Error("not sent"); }}
          />
        </div>
      )}
    </div>
  );
}

function SiteConversationThread({ id, now, onReloadThreads, onApplied }: {
  id: string;
  now: number;
  onReloadThreads: () => void;
  onApplied?: () => void;
}) {
  const live = useConversation(id);
  return (
    <ConversationChat
      live={live}
      now={now}
      height="clamp(360px, calc(100dvh - 210px), 900px)"
      requestsTitle="变更申请（可直接预览并审批）"
      placeholder={() => "继续追问或要求修改配置，例如：把限流改成每秒 30 次"}
      hint="Enter 发送，Shift + Enter 换行"
      onSent={onReloadThreads}
      onRequestChanged={next => {
        onReloadThreads();
        if (next.status === "executed") onApplied?.();
      }}
    />
  );
}
