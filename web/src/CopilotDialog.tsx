import { useEffect, useMemo, useRef, useState } from "react";
import { getPage, type EventRow, type Filters } from "./api";
import { addNote } from "./caseFile";
import { MAX_EVENTS, buildPrompt } from "./handoff";

interface Props {
  caseId: string;
  caseTitle: string;
  repo: string;
  filters: Filters;
  total: number;
  onClose: () => void;
}

/** Prepares a prompt to paste into Copilot, and keeps its answer as an unverified note. */
export default function CopilotDialog({ caseId, caseTitle, repo, filters, total, onClose }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const prompt = useRef<HTMLTextAreaElement>(null);
  const [question, setQuestion] = useState("Analyze these events. Separate observations from hypotheses, cite event IDs, and suggest useful next checks.");
  const [count, setCount] = useState(Math.min(100, total));
  const [events, setEvents] = useState<EventRow[] | null>(null);
  const [answer, setAnswer] = useState("");
  const [status, setStatus] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => { dialog.current?.showModal(); }, []);
  useEffect(() => {
    const controller = new AbortController();
    getPage(caseId, repo, { ...filters, columns: [], with_fields: true }, 0, MAX_EVENTS, controller.signal)
      .then(setEvents)
      .catch((reason: Error) => { if (!controller.signal.aborted) setStatus(reason.message); });
    return () => controller.abort();
  }, [caseId, repo, filters]);

  const chosen = useMemo(() => events?.slice(0, count) ?? [], [events, count]);
  const built = useMemo(() => buildPrompt(caseTitle, question, filters, total, chosen), [caseTitle, question, filters, total, chosen]);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(built.prompt);
      setStatus("Prompt copied. Paste it into Copilot only if your policy permits.");
    } catch {
      prompt.current?.select();
      setStatus("The clipboard is unavailable. The prompt is selected, so press Ctrl+C to copy it.");
    }
  };
  const save = async () => {
    setSaving(true);
    try {
      await addNote(caseId, `Copilot response (unverified)\nScope: ${built.included} event(s) from the log view; ${total} matched the filters.\n\n${answer.trim()}`);
      setAnswer("");
      setStatus("Saved to Notes, labeled as unverified.");
    } catch (reason) {
      setStatus((reason as Error).message);
    }
    setSaving(false);
  };

  const control = "w-full rounded-md border border-line bg-raised px-2 py-1.5";
  const button = "rounded-md border border-line bg-raised px-3 py-1.5 hover:border-accent disabled:opacity-40";
  return (
    <dialog ref={dialog} onClose={onClose} aria-labelledby="copilot-title" className="m-auto max-h-[92vh] w-[min(760px,96vw)] overflow-y-auto rounded-lg border border-line bg-panel p-5 text-ink backdrop:bg-black/50">
      <div className="flex items-center">
        <h2 id="copilot-title" className="flex-1 text-[15px] font-semibold">Prepare a prompt for Copilot</h2>
        <button type="button" onClick={() => dialog.current?.close()} className={button}>Close</button>
      </div>
      <p className="mt-1 text-muted">LogLens does not send anything. Copying the prompt and pasting it into Copilot shares these events with that service.</p>
      <label className="mt-4 block">Question
        <textarea rows={2} value={question} onChange={event => setQuestion(event.target.value)} className={control} />
      </label>
      <label className="mt-3 flex items-center gap-2">Events to include, from the top of the list (up to {Math.min(MAX_EVENTS, total)})
        <input
          type="number" min={1} max={Math.min(MAX_EVENTS, total)} value={count}
          onChange={event => setCount(Math.max(1, Math.min(MAX_EVENTS, total, event.target.valueAsNumber || 1)))}
          className="w-20 rounded-md border border-line bg-raised px-2 py-1"
        />
      </label>
      <label className="mt-3 block">Prompt
        <textarea ref={prompt} readOnly rows={10} value={events ? built.prompt : "Loading…"} className={`${control} font-mono text-xs`} />
      </label>
      {events && (
        <p className="text-muted">
          Includes {built.included.toLocaleString()} of {total.toLocaleString()} matching events.
          {built.included < chosen.length && " The rest did not fit in one prompt."}
        </p>
      )}
      <button type="button" disabled={!events} onClick={() => void copy()} className={`${button} mt-2`}>Copy prompt</button>
      <label className="mt-4 block">Copilot's answer
        <textarea rows={4} value={answer} onChange={event => setAnswer(event.target.value)} placeholder="Review the answer, then paste it here to keep it in this case's notes." className={control} />
      </label>
      <button type="button" disabled={saving || !answer.trim()} onClick={() => void save()} className={`${button} mt-2`}>Save to Notes</button>
      <p role="status" className="mt-2">{status}</p>
    </dialog>
  );
}
