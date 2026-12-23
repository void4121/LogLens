import { FACETS, type EventSummary, type FacetName, type Filters } from "./api";

const LABELS: Record<FacetName, string> = {
  types: "Log type", sources: "Source", events: "Event", actors: "Actor", ips: "IP address",
};

interface Props {
  facets: EventSummary["facets"] | undefined;
  filters: Filters;
  onToggle: (name: FacetName, value: string) => void;
}

/** The most common values of each main column. Ticking several in one group matches any of them. */
export default function FacetPanel({ facets, filters, onToggle }: Props) {
  return (
    <aside aria-label="Filters" className="w-60 shrink-0 overflow-y-auto border-r border-line bg-panel px-3 py-3">
      {FACETS.map(name => {
        const facet = facets?.[name];
        if (!facet?.values.length) return null;
        const more = facet.distinct - facet.values.length;
        return (
          <fieldset key={name} className="mb-4">
            <legend className="mb-1 font-semibold">{LABELS[name]}</legend>
            {facet.values.map(({ value, count }) => (
              <label key={value} title={value} className="flex cursor-pointer items-center gap-2 rounded px-1 py-0.5 hover:bg-raised">
                <input type="checkbox" checked={filters[name].includes(value)} onChange={() => onToggle(name, value)} className="accent-accent" />
                <span className="min-w-0 flex-1 truncate">{value}</span>
                <span className="tabular-nums text-muted">{count.toLocaleString()}</span>
              </label>
            ))}
            {more > 0 && <p className="px-1 text-xs text-muted">{more.toLocaleString()} more. Search to narrow them.</p>}
          </fieldset>
        );
      })}
    </aside>
  );
}
