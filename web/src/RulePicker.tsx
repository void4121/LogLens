import { useEffect, useState } from "react";
import { NO_FILTERS, OPERATORS, getValues, type Facet, type FieldName, type Filters, type Rule } from "./api";
import { allFields, fieldNamed, labelOf } from "./fields";
import Popover from "./Popover";

const MAX_RULES = 25;
const EMPTY = { field: "", operator: "not_contains", text: "" } as const;

export function describeRule({ field, operator, values }: Rule) {
  const shown = values.length > 2 ? `${values.length} values` : values.map(value => `“${value}”`).join(" or ");
  return `${labelOf(field)} ${OPERATORS[operator]} ${shown}`;
}

interface Draft {
  field: string;
  operator: Rule["operator"];
  text: string;
}

interface Props {
  caseId: string;
  repo: string;
  filters: Filters;
  fields: FieldName[];
  onOpen: () => void;
  onChange: (part: Partial<Filters>) => void;
}

/** Rules that keep or hide events by the value of one field, or of any field. */
export default function RulePicker({ onOpen, ...props }: Props) {
  const { rules } = props.filters;
  return <Popover label={`Rules${rules.length ? ` (${rules.length})` : ""}`} onOpen={onOpen}><Editor {...props} /></Popover>;
}

function Editor({ caseId, repo, filters, fields, onChange }: Omit<Props, "onOpen">) {
  const { rules } = filters;
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const [editing, setEditing] = useState<number | null>(null);
  const [several, setSeveral] = useState(false);
  const [known, setKnown] = useState<Facet["values"]>([]);
  const control = "w-full rounded-md border border-line bg-raised px-2 py-1.5";
  const { field, operator, text } = draft;

  // Suggests values from the logs. The analyst can still type anything.
  useEffect(() => {
    if (!field || several) { setKnown([]); return; }
    const controller = new AbortController();
    const timer = setTimeout(() => {
      getValues(caseId, repo, NO_FILTERS, field, { limit: 30, find: text }, controller.signal).then(found => setKnown(found.values)).catch(() => setKnown([]));
    }, 200);
    return () => { clearTimeout(timer); controller.abort(); };
  }, [caseId, repo, field, text, several]);

  const values = (several ? text.split("\n") : [text]).map(value => value.trim()).filter(Boolean);
  const full = editing === null && rules.length >= MAX_RULES;
  const stop = () => { setEditing(null); setDraft({ ...EMPTY, field, operator }); };
  const submit = () => {
    if (!values.length || full) return;
    const rule = { field, operator, values };
    onChange({ rules: editing === null ? [...rules, rule] : rules.map((old, index) => (index === editing ? rule : old)) });
    stop();
  };
  const edit = (rule: Rule, index: number) => {
    setEditing(index);
    setSeveral(rule.values.length > 1);
    setDraft({ field: rule.field, operator: rule.operator, text: rule.values.join("\n") });
  };
  const small = "text-accent hover:underline";

  return (
    <>
      <form className="space-y-2" onSubmit={event => { event.preventDefault(); submit(); }}>
        <input list="rule-fields" aria-label="Field" value={labelOf(field)} onFocus={event => event.target.select()} onChange={event => setDraft({ ...draft, field: fieldNamed(event.target.value) })} className={control} />
        <datalist id="rule-fields">
          {["", ...allFields(fields)].map(name => <option key={name} value={labelOf(name)}>{fields.find(known => known.name === name)?.example}</option>)}
        </datalist>
        <select aria-label="Condition" value={operator} onChange={event => setDraft({ ...draft, operator: event.target.value as Rule["operator"] })} className={control}>
          {Object.entries(OPERATORS).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
        </select>
        {several
          ? <textarea autoFocus rows={6} aria-label="Values" placeholder="One value on each line" value={text} onChange={event => setDraft({ ...draft, text: event.target.value })} className={control} />
          : <input autoFocus list="rule-values" aria-label="Value" placeholder="Value" value={text} onChange={event => setDraft({ ...draft, text: event.target.value })} className={control} />}
        <datalist id="rule-values">
          {known.map(({ value, count }) => <option key={value} value={value}>{`${count.toLocaleString()} event${count === 1 ? "" : "s"}`}</option>)}
        </datalist>
        <label className="flex items-center gap-2"><input type="checkbox" checked={several} onChange={event => setSeveral(event.target.checked)} className="accent-accent" />Enter several values, one on each line</label>
        <div className="flex gap-2">
          <button type="submit" disabled={!values.length || full} className="rounded-md border border-line bg-raised px-3 py-1.5 hover:border-accent disabled:opacity-40">{editing === null ? "Add rule" : "Save rule"}</button>
          {editing !== null && <button type="button" onClick={stop} className="px-2 text-muted hover:text-ink">Cancel</button>}
        </div>
        <p className="text-xs text-muted">With “contains”, * stands for any text. Upper and lower case are the same. An event without the field counts as empty.</p>
      </form>
      {rules.length > 0 && (
        <ul className="mt-3 space-y-1 border-t border-line pt-2">
          {rules.map((rule, index) => (
            <li key={index} className="flex gap-2">
              <span className="min-w-0 flex-1 wrap-anywhere">{describeRule(rule)}</span>
              <button type="button" onClick={() => edit(rule, index)} className={small}>Edit</button>
              <button type="button" onClick={() => { onChange({ rules: rules.filter((_, other) => other !== index) }); stop(); }} className={small}>Remove</button>
            </li>
          ))}
        </ul>
      )}
      {rules.length > 1 && (
        <label className="mt-3 flex items-center gap-2">
          Keep events that match
          <select value={filters.match_any ? "any" : "all"} onChange={event => onChange({ match_any: event.target.value === "any" })} className="rounded-md border border-line bg-raised px-2 py-1">
            <option value="all">all rules</option>
            <option value="any">any rule</option>
          </select>
        </label>
      )}
    </>
  );
}
