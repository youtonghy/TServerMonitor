import { useEffect, useState } from "react";
import { PanelLeftClose, PanelLeftOpen } from "lucide-react";
import { Accordion } from "@/components/arc/accordion/accordion";
import { Alert } from "@/components/arc/alert/alert";
import { Badge } from "@/components/arc/badge/badge";
import { Button } from "@/components/arc/button/button";
import { Pagination } from "@/components/arc/pagination/pagination";
import SegmentedControl from "@/components/arc/segmented-control/segmented-control";
import { api } from "@/api/client";
import { useStreamEvent } from "@/api/live";
import type { Conversation, ConversationContext, ReportSection } from "@/api/types";
import { useQuery } from "@/api/useQuery";
import { AgentComposer } from "@/components/agent-chat/agent-composer";
import { ConversationChat, useConversation } from "@/components/agent-chat/conversation";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { PageHeader, Panel, Section, errorMessage, useNow } from "@/components/panel";
import { formatDateTime, formatRelative } from "@/lib/format";
import { lookup, runStatusLabel, runStatusTone, taskKindLabel } from "@/lib/labels";
import { Link, navigate, useRoute } from "@/lib/router";
import styles from "./pages.module.css";
import local from "./agent.module.css";

type Filter = "" | "chat" | "task";
const FILTERS: { value: string; label: string }[] = [
  { value: "", label: "全部" },
  { value: "chat", label: "对话" },
  { value: "task", label: "自动任务" },
];

const PAGE_SIZE = 12;
const CHAT_HEIGHT = "clamp(420px, calc(100dvh - 350px), 860px)";
const COMPOSER_HINT = "Enter 发送，Shift + Enter 换行。Agent 不会直接修改服务器；需要改动时会提交变更申请，由你批准后才执行。";

const toError = (e: unknown) => errorMessage(e instanceof Error ? e : new Error(String(e)));

export default function AgentPage() {
  const route = useRoute();
  const now = useNow(5_000);
  const [filter, setFilter] = useState<Filter>("");
  const [listOpen, setListOpen] = useState(true);
  const list = useQuery(() => api.conversations(filter, 100), [filter]);

  // old links pointed at runs; every run now lives in conversation "c_<run id>"
  const segment = route.segments[1] ?? null;
  useEffect(() => {
    if (segment?.startsWith("run_")) navigate(`/agent/c_${segment}`, { replace: true });
  }, [segment]);

  useStreamEvent("agent", event => {
    if (!event.conversation_id) return;
    const known = list.data?.some(c => c.id === event.conversation_id);
    if (!known || event.step?.kind === "user") {
      list.reload();
      return;
    }
    list.setData(prev => prev?.map(c => c.id === event.conversation_id ? { ...c, last_status: event.status, updated_at: Date.now() } : c));
  });

  const selected = segment && !segment.startsWith("run_") ? segment : null;

  return (
    <>
      <PageHeader title="Agent 控制台" description="所有 Agent 会话：自动任务的分析过程，以及你和 Agent 的对话">
        <Button variant="ghost" aria-pressed={!listOpen} onClick={() => setListOpen(open => !open)}>
          {listOpen ? <PanelLeftClose size={16} strokeWidth={1.75} aria-hidden="true" /> : <PanelLeftOpen size={16} strokeWidth={1.75} aria-hidden="true" />}
          {listOpen ? "收起列表" : "展开列表"}
        </Button>
        <SegmentedControl label="会话类型" options={FILTERS} value={filter} onValueChange={v => setFilter(v as Filter)} />
        <Button onClick={() => navigate("/agent/new")}>新对话</Button>
      </PageHeader>
      <div className={listOpen ? styles.masterDetail : undefined}>
        {listOpen && (
          <Section
            title="会话"
            query={list}
            skeletonLines={8}
            isEmpty={data => data.length === 0}
            empty={{ title: "还没有会话", description: "点击“新对话”向 Agent 提问，或等待定时巡检运行。" }}
          >
            {data => <ConversationList key={filter} items={data} selected={selected} now={now} />}
          </Section>
        )}
        {selected === "new" || !selected
          ? <NewConversationPanel onCreated={id => { list.reload(); navigate(`/agent/${id}`); }} />
          : <ConversationView key={selected} id={selected} now={now} onDeleted={() => { list.reload(); navigate("/agent"); }} />}
      </div>
    </>
  );
}

// ---------------------------------------------------------------- list

const DAY = 86_400_000;

/** Newest first, split by how recently each conversation moved. Empty groups are dropped. */
function groupByAge(items: Conversation[], now: number): { title: string; items: Conversation[] }[] {
  const midnight = new Date(now).setHours(0, 0, 0, 0);
  const groups = [
    { title: "今天", items: [] as Conversation[] },
    { title: "近 7 天", items: [] as Conversation[] },
    { title: "更早", items: [] as Conversation[] },
  ];
  for (const c of items) groups[c.updated_at >= midnight ? 0 : c.updated_at >= midnight - 6 * DAY ? 1 : 2].items.push(c);
  return groups.filter(g => g.items.length > 0);
}

function ConversationList({ items, selected, now }: { items: Conversation[]; selected: string | null; now: number }) {
  const groups = groupByAge(items, now);
  const current = groups.findIndex(g => g.items.some(c => c.id === selected));
  return (
    <div className={local.list}>
      <Accordion
        defaultOpen={Math.max(current, 0)}
        items={groups.map(g => ({
          title: `${g.title} · ${g.items.length}`,
          content: <ConversationGroup items={g.items} selected={selected} now={now} label={g.title} />,
        }))}
      />
    </div>
  );
}

function ConversationGroup({ items, selected, now, label }: { items: Conversation[]; selected: string | null; now: number; label: string }) {
  const pageCount = Math.ceil(items.length / PAGE_SIZE);
  const selectedIndex = items.findIndex(c => c.id === selected);
  const [page, setPage] = useState(selectedIndex >= 0 ? Math.floor(selectedIndex / PAGE_SIZE) + 1 : 1);
  const shown = Math.min(page, pageCount);
  return (
    <div className={local.group}>
      <ul className={styles.pickList}>
        {items.slice((shown - 1) * PAGE_SIZE, shown * PAGE_SIZE).map(c => (
          <li key={c.id}>
            <Link to={`/agent/${c.id}`} className={styles.pick} aria-current={c.id === selected ? "page" : undefined}>
              <span className={styles.between}>
                <span className={styles.pickTitle}>{c.title}</span>
                {c.last_status && <Badge size="sm" tone={runStatusTone[c.last_status]} dot>{runStatusLabel[c.last_status]}</Badge>}
              </span>
              <span className={`${styles.muted} ${styles.small}`}>
                {lookup(taskKindLabel, c.kind)} · {formatRelative(c.updated_at, now)}{c.kind === "chat" ? ` · ${c.runs} 轮` : ""}
              </span>
            </Link>
          </li>
        ))}
      </ul>
      {pageCount > 1 && <div className={local.pager}><Pagination page={shown} pageCount={pageCount} onPageChange={setPage} label={`${label}的会话分页`} /></div>}
    </div>
  );
}

// ---------------------------------------------------------------- conversation

function NewConversationPanel({ onCreated }: { onCreated: (id: string) => void }) {
  const [error, setError] = useState<string | null>(null);
  return (
    <Panel title="新对话" description="可以询问系统状态、日志、告警原因或优化建议。Agent 会按需调用工具读取数据。">
      <div className={styles.stack}>
        {error && <Alert tone="danger" title="无法开始对话" onDismiss={() => setError(null)}>{error}</Alert>}
        <AgentComposer
          busy={false}
          hint={COMPOSER_HINT}
          onSend={async text => {
            try {
              const { id } = await api.createConversation({ message: text });
              onCreated(id);
            } catch (e) {
              setError(toError(e));
              throw e;
            }
          }}
        />
      </div>
    </Panel>
  );
}

function ConversationView({ id, now, onDeleted }: { id: string; now: number; onDeleted: () => void }) {
  const live = useConversation(id);
  const summary = live.detail.data;
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const remove = async () => {
    try {
      await api.deleteConversation(id);
      onDeleted();
    } catch (e) {
      setError(toError(e));
    }
  };

  return (
    <Panel
      title={summary?.title ?? "会话"}
      description={summary ? `${lookup(taskKindLabel, summary.kind)} · 创建于 ${formatDateTime(summary.created_at)}` : undefined}
      actions={summary?.kind === "chat" ? <Button size="sm" variant="ghost" onClick={() => setConfirming(true)}>删除</Button> : undefined}
      flush
    >
      {error && <div className={local.error}><Alert tone="danger" title="删除失败" onDismiss={() => setError(null)}>{error}</Alert></div>}
      <ConversationChat
        live={live}
        now={now}
        height={CHAT_HEIGHT}
        hint={COMPOSER_HINT}
        lead={data => data.context ? <ContextNote context={data.context} /> : null}
        placeholder={data => data.kind === "chat" ? undefined : "针对这次自动分析继续追问，例如：第一条建议具体怎么改？"}
      />
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title="删除这个对话？"
        description="对话及其全部消息会被删除，无法恢复。"
        danger
        confirmLabel="删除"
        onConfirm={remove}
      />
    </Panel>
  );
}

const SECTION: Record<ReportSection, string> = { root_causes: "根因", recommendations: "建议", security_risks: "安全风险", anomalies: "异常" };

function ContextNote({ context }: { context: ConversationContext }) {
  if ("report_id" in context) {
    const item = context.item ? ` 的第 ${context.item.index + 1} 条${SECTION[context.item.section]}` : "";
    return <p>本对话围绕 <Link to={`/reports/${context.report_id}`}>报告 #{context.report_id}</Link>{item}</p>;
  }
  if ("alert_id" in context) return <p>本对话围绕告警 #{context.alert_id}</p>;
  if ("run_id" in context) return <p>本对话围绕运行 {context.run_id}</p>;
  if ("nginx_site" in context) {
    return (
      <p>
        本对话围绕 nginx 站点 <Link to={`/nginx?site=${encodeURIComponent(context.nginx_site)}&tab=agent`}>{context.nginx_site}</Link>
        {context.file ? <>（<code className={styles.code}>{context.file}</code>）</> : null}
      </p>
    );
  }
  return <p>本对话附带了一份上下文资料</p>;
}
