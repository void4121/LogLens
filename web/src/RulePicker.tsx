import { useState } from "react";
import { OPERATORS, type Filters, type Rule } from "./api";
import Popover from "./Popover";

export const COLUMN_FIELDS: Record<string, string> = {
  "": "Any field", "@type": "Log type", "@event": "Event", "@actor": "Actor", "@ip": "IP address",
  "@summary": "Detail", "@source": "Source", "@file": "File",
};
const MAX_RULES = 25;

export const describeRule = (rule: Rule) =>
  `${COLUMN_FIELDS[rule.field] ?? rule.field} ${OPERATORS[rule.operator]} “${rule.value}”`;

interface Props {
  filters: Filters;
  fieldNames: string[];
  onOpen: () => void;
  onChange: (part: Partial<Filters>) => void;
}

/** Rules that keep or hide events by the value of one field, or of any field. */
export default function RulePicker({ filters, fieldNames, onOpen, onChange }: Props) {
  const [draft, setDraft] = useState<Rule>({ field: "", operator: "not_contains", value: "" });
  const control = "w-full rounded-md border border-line bg-raised px-2 py-1.5";
  const { rules } = filters;
  const typed = COLUMN_FIELDS[draft.field] ?? draft.field;
  const setField = (name: string) => {
    const column = Object.entries(COLUMN_FIELDS).find(([, label]) => label === name)?.[0];
    setDraft({ ...draft, field: column ?? name });
  };

  return (
    <Popover label={`Rules${rules.length ? ` (${rules.length})` : ""}`} onOpen={onOpen}>
      <form
        className="space-y-2"
        onSubmit={event => {
          event.preventDefault();
          if (!draft.value.trim() || rules.length >= MAX_RULES) return;
          onChange({ rules: [...rules, { ...draft, value: draft.value.trim() }] });
          setDraft({ ...draft, value: "" });
        }}
      >
        <input list="rule-fields" aria-label="Field" value={typed} onFocus={event => event.target.select()} onChange={event => setField(event.target.value)} className={control} />
        <datalist id="rule-fields">
          {[...Object.values(COLUMN_FIELDS), ...fieldNames].map(name => <option key={name} value={name} />)}
        </datalist>
        <select aria-label="Condition" value={draft.operator} onChange={event => setDraft({ ...draft, operator: event.target.value as Rule["operator"] })} className={control}>
          {Object.entries(OPERATORS).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
        </select>
        <input autoFocus aria-label="Value" placeholder="Value" value={draft.value} onChange={event => setDraft({ ...draft, value: event.target.value })} className={control} />
        <button type="submit" disabled={!draft.value.trim() || rules.length >= MAX_RULES} className="rounded-md border border-line bg-raised px-3 py-1.5 hover:border-accent disabled:opacity-40">Add rule</button>
        <p className="text-xs text-muted">With “contains”, * stands for any text. Upper and lower case are the same.</p>
      </form>
      {rules.length > 1 && (
        <label className="mt-3 flex items-center gap-2">
          Keep events that match
          <select value={filters.match_any ? "any" : "all"} onChange={event => onChange({ match_any: event.target.value === "any" })} className="rounded-md border border-line bg-raised px-2 py-1">
            <option value="all">all rules</option>
            <option value="any">any rule</option>
          </select>
        </label>
      )}
    </Popover>
  );
}
