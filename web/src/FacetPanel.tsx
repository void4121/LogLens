import { useEffect, useState } from "react";
import { FACETS, getValues, type EventSummary, type Facet, type FacetName, type Filters } from "./api";

const LABELS: Record<FacetName, string> = {
  types: "Log type", sources: "Source", events: "Event", actors: "Actor", ips: "IP address",
};
/** Fields picked by the analyst list more values, because the search box is their only other help. */
const FIELD_VALUES = 50;

interface Props {
  caseId: string;
  repo: string;
  facets: EventSummary["facets"] | undefined;
  filters: Filters;
  /** Imported fields that can get a list of their own. */
  fieldNames: string[];
  onToggle: (name: FacetName, value: string) => void;
  onToggleField: (field: string, value: string) => void;
  onRemoveField: (field: string) => void;
}

/** The most common values of each main column, and of any field the analyst adds. */
export default function FacetPanel({ caseId, repo, facets, filters, fieldNames, onToggle, onToggleField, onRemoveField }: Props) {
  const [added, setAdded] = useState<string[]>([]);
  return (
    <aside aria-label="Filters" className="w-60 shrink-0 overflow-y-auto border-r border-line bg-panel px-3 py-3">
      {FACETS.map(name => facets?.[name].values.length
        ? <ValueList key={name} label={LABELS[name]} facet={facets[name]} chosen={filters[name]} onToggle={value => onToggle(name, value)} />
        : null)}
      {added.map(field => (
        <FieldValues
          key={field} caseId={caseId} repo={repo} field={field} filters={filters}
          onToggle={value => onToggleField(field, value)}
          onRemove={() => { setAdded(added.filter(name => name !== field)); onRemoveField(field); }}
        />
      ))}
      <select
        aria-label="Add a filter list" value=""
        onChange={event => setAdded([...added, event.target.value])}
        className="w-full rounded-md border border-line bg-raised px-2 py-1.5 text-muted"
      >
        <option value="">Filter by another field…</option>
        {fieldNames.filter(name => !added.includes(name)).map(name => <option key={name}>{name}</option>)}
      </select>
    </aside>
  );
}

interface FieldProps {
  caseId: string;
  repo: string;
  field: string;
  filters: Filters;
  onToggle: (value: string) => void;
  onRemove: () => void;
}

function FieldValues({ caseId, repo, field, filters, onToggle, onRemove }: FieldProps) {
  const [facet, setFacet] = useState<Facet | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    getValues(caseId, repo, filters, field, FIELD_VALUES, controller.signal)
      .then(found => { setFacet(found); setError(""); })
      .catch((reason: Error) => { if (!controller.signal.aborted) setError(reason.message); });
    return () => controller.abort();
  }, [caseId, repo, field, filters]);
  const chosen = filters.lists.find(list => list.field === field)?.values ?? [];
  return (
    <>
      <ValueList label={field} facet={facet} chosen={chosen} onToggle={onToggle} onRemove={onRemove} />
      {error && <p role="alert" className="mb-4 text-danger">{error}</p>}
    </>
  );
}

interface ListProps {
  label: string;
  facet: Facet | null;
  chosen: string[];
  onToggle: (value: string) => void;
  onRemove?: () => void;
}

/** Ticking several values in one list matches any of them. */
function ValueList({ label, facet, chosen, onToggle, onRemove }: ListProps) {
  const more = facet ? facet.distinct - facet.values.length : 0;
  return (
    <fieldset className="mb-4 min-w-0">
      <legend className="mb-1 flex w-full items-center font-semibold">
        <span className="min-w-0 flex-1 wrap-anywhere">{label}</span>
        {onRemove && <button type="button" onClick={onRemove} aria-label={`Remove the ${label} list`} className="px-1.5 text-muted hover:text-ink">×</button>}
      </legend>
      {facet?.values.map(({ value, count }) => (
        <label key={value} title={value} className="flex cursor-pointer items-center gap-2 rounded px-1 py-0.5 hover:bg-raised">
          <input type="checkbox" checked={chosen.includes(value)} onChange={() => onToggle(value)} className="accent-accent" />
          <span className="min-w-0 flex-1 truncate">{value}</span>
          <span className="tabular-nums text-muted">{count.toLocaleString()}</span>
        </label>
      ))}
      {facet && !facet.values.length && <p className="px-1 text-xs text-muted">No values in these events.</p>}
      {more > 0 && <p className="px-1 text-xs text-muted">{more.toLocaleString()} more. Search to narrow them.</p>}
    </fieldset>
  );
}
