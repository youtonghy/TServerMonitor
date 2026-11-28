// Maps the daemon's runs and steps onto the shapes the Arc ai-chat parts render.
import type { ChatTool } from "@/components/arc-pro/ai-chat/chat-data";
import type { AgentRunDetail, AgentStep } from "@/api/types";

/** One piece of a run, in the order it happened. Consecutive tool calls share one row of chips. */
export type RunPart =
  | { type: "user"; key: string; text: string }
  | { type: "text"; key: string; text: string }
  | { type: "error"; key: string; text: string }
  | { type: "tools"; key: string; tools: ChatTool[] };

const OUTPUT_LIMIT = 6000;

function pretty(value: unknown): string {
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value, null, 2) ?? "";
  } catch {
    return String(value);
  }
}

function clip(text: string): string {
  return text.length > OUTPUT_LIMIT ? `${text.slice(0, OUTPUT_LIMIT)}\n…（已截断，共 ${text.length} 字符）` : text;
}

const failed = (output: unknown) => Boolean(output && typeof output === "object" && "error" in output);

/** A tool call with its result. Steps carry no call id, so a result closes the latest open call of the same tool. */
interface Pair { call: AgentStep; result: AgentStep | null }

function toTool(runId: string, { call, result }: Pair): ChatTool {
  const name = call.tool ?? "工具";
  const hasInput = call.input !== null && call.input !== undefined;
  return {
    id: `${runId}-${call.seq}`,
    name,
    activeName: `正在调用 ${name}`,
    status: !result ? "running" : failed(result.output) ? "error" : "done",
    summary: result && failed(result.output) ? "失败" : undefined,
    icon: "code",
    input: hasInput ? [clip(pretty(call.input))] : undefined,
    output: result ? clip(pretty(result.output)) : undefined,
  };
}

export function runParts(run: AgentRunDetail): RunPart[] {
  type Draft = Exclude<RunPart, { type: "tools" }> | { type: "tools"; key: string; pairs: Pair[] };
  const drafts: Draft[] = [];
  const pairs: Pair[] = [];

  const addPair = (pair: Pair) => {
    const last = drafts.at(-1);
    if (last?.type === "tools") last.pairs.push(pair);
    else drafts.push({ type: "tools", key: `tools-${pair.call.seq}`, pairs: [pair] });
    pairs.push(pair);
  };

  for (const step of [...run.steps].sort((a, b) => a.seq - b.seq)) {
    const key = `step-${step.seq}`;
    const text = step.text ?? "";
    if (step.kind === "tool_call") {
      addPair({ call: step, result: null });
    } else if (step.kind === "tool_result") {
      const open = pairs.findLast(p => p.result === null && p.call.tool === step.tool);
      if (open) open.result = step;
      else addPair({ call: { ...step, kind: "tool_call", input: null }, result: step });
    } else if (step.kind === "user") {
      drafts.push({ type: "user", key, text });
    } else if (step.kind === "error") {
      drafts.push({ type: "error", key, text });
    } else {
      drafts.push({ type: "text", key, text });
    }
  }

  // tools are built last: a result can close a call after later steps were read
  return drafts.map(d => d.type === "tools" ? { type: "tools", key: d.key, tools: d.pairs.map(pair => toTool(run.id, pair)) } : d);
}
