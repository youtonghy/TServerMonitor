import { useLayoutEffect, useRef, useState, type FormEvent, type KeyboardEvent } from "react";
import { ArrowUp, Square } from "lucide-react";
import chat from "@/components/arc-pro/ai-chat/chat.module.css";
import { IconSwap, useReduced } from "@/components/arc-pro/ai-chat/chat-parts";
import local from "./agent-chat.module.css";

const LINE = 24, PADDING = 12, MAX_LINES = 7;

/**
 * The ai-chat composer without attachments, which the daemon does not accept: same surface, autosizing
 * field and send button that turns into Stop. Enter sends, Shift+Enter adds a line, Escape stops.
 * `onSend` rejects to keep the draft (the caller shows the error).
 */
export function AgentComposer({ busy, disabled, onSend, onStop, placeholder = "向 Agent 提问，例如：最近一小时有什么异常？", hint, label = "消息", maxLength = 8000 }: {
  busy: boolean;
  disabled?: boolean;
  onSend: (text: string) => Promise<void>;
  onStop?: () => void;
  placeholder?: string;
  hint?: string;
  label?: string;
  maxLength?: number;
}) {
  const reduced = useReduced();
  const [text, setText] = useState("");
  const [sending, setSending] = useState(false);
  const [height, setHeight] = useState(LINE + PADDING);
  const mirror = useRef<HTMLDivElement>(null);

  // a hidden twin measures the text so the field glides to its height
  useLayoutEffect(() => {
    const node = mirror.current;
    if (node) setHeight(Math.min(node.offsetHeight, LINE * MAX_LINES + PADDING));
  }, [text]);

  const stoppable = busy && Boolean(onStop);
  const canSend = !busy && !sending && !disabled && Boolean(text.trim());

  const submit = async (event?: FormEvent) => {
    event?.preventDefault();
    if (stoppable) { onStop?.(); return; }
    if (!canSend) return;
    setSending(true);
    try {
      await onSend(text.trim());
      setText("");
    } catch {
      // the caller shows the error and the draft stays
    } finally {
      setSending(false);
    }
  };

  const onKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault();
      if (!busy) void submit();
    }
    if (event.key === "Escape" && stoppable) { event.preventDefault(); onStop?.(); }
  };

  return (
    <div>
      <form className={chat.composer} onSubmit={submit}>
        <div className={chat.composerRow}>
          <div className={chat.field} style={{ height, marginLeft: 8 }}>
            <div ref={mirror} className={chat.mirror} aria-hidden="true">{text + "​"}</div>
            <textarea
              className={chat.input}
              value={text}
              rows={1}
              maxLength={maxLength}
              placeholder={placeholder}
              aria-label={label}
              disabled={disabled}
              onChange={event => setText(event.target.value)}
              onKeyDown={onKeyDown}
            />
          </div>
          <button type="submit" className={chat.send} data-busy={stoppable || undefined} aria-label={stoppable ? "停止" : "发送"} disabled={!stoppable && !canSend}>
            <IconSwap swapKey={stoppable ? "stop" : "send"} reduced={reduced}>
              {stoppable ? <Square size={13} strokeWidth={0} fill="currentColor" /> : <ArrowUp size={18} strokeWidth={2} />}
            </IconSwap>
          </button>
        </div>
      </form>
      {hint && <p className={local.hint}>{hint}</p>}
    </div>
  );
}
