import { useVirtualizer } from "@tanstack/react-virtual";
import { useEffect, useRef, useState } from "react";
import { getPage, type EventRow, type Filters } from "./api";
import { formatTime, zone } from "./time";

const PAGE = 200;
const ROW_HEIGHT = 30;
// Browsers cannot scroll a taller page than this many rows. Narrow the search to reach the rest.
const MAX_ROWS = 500_000;
const COLUMNS = "grid grid-cols-[190px_120px_minmax(140px,1.2fr)_minmax(140px,1fr)_150px_minmax(160px,1.6fr)] gap-x-3 px-4";

interface Props {
  caseId: string;
  repo: string;
  filters: Filters;
  total: number;
  selectedId: number | null;
  onSelect: (row: EventRow) => void;
  onError: (message: string) => void;
}

/** A table that only loads and draws the rows on screen, so its size does not depend on the log's. */
export default function EventTable({ caseId, repo, filters, total, selectedId, onSelect, onError }: Props) {
  const scroller = useRef<HTMLDivElement>(null);
  const [pages, setPages] = useState<{ filters: Filters; rows: Map<number, EventRow[]> }>({ filters, rows: new Map() });
  const rows = pages.filters === filters ? pages.rows : null;
  const count = Math.min(total, MAX_ROWS);
  const virtual = useVirtualizer({ count, getScrollElement: () => scroller.current, estimateSize: () => ROW_HEIGHT, overscan: 12 });
  const items = virtual.getVirtualItems();
  const firstPage = Math.floor((items[0]?.index ?? 0) / PAGE);
  const lastPage = Math.floor((items[items.length - 1]?.index ?? 0) / PAGE);

  useEffect(() => { scroller.current?.scrollTo({ top: 0 }); }, [filters]);

  useEffect(() => {
    const controller = new AbortController();
    // A short wait skips the pages that only flash by during a fast scroll.
    const timer = setTimeout(() => {
      for (let page = firstPage; page <= lastPage; page++) {
        if (rows?.has(page)) continue;
        getPage(caseId, repo, filters, page * PAGE, PAGE, controller.signal)
          .then(loaded => setPages(current => ({
            filters,
            rows: new Map(current.filters === filters ? current.rows : []).set(page, loaded),
          })))
          .catch((reason: Error) => { if (!controller.signal.aborted) onError(reason.message); });
      }
    }, rows ? 80 : 0);
    return () => { clearTimeout(timer); controller.abort(); };
    // `rows` is left out: a page arriving must not cancel the others still on their way.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [caseId, repo, filters, firstPage, lastPage, onError]);

  if (!total) return <p className="p-10 text-center text-muted">No events match. Clear a filter, or import logs from the case.</p>;

  const open = (index: number) => {
    const row = rows?.get(Math.floor(index / PAGE))?.[index % PAGE];
    if (row) onSelect(row);
    return row;
  };
  const move = (step: number) => {
    if (!rows || selectedId === null) return;
    for (const [page, loaded] of rows) {
      const at = loaded.findIndex(row => row.id === selectedId);
      if (at < 0) continue;
      const index = page * PAGE + at + step;
      if (index >= 0 && index < count && open(index)) virtual.scrollToIndex(index);
      return;
    }
  };

  return (
    <div
      ref={scroller} role="grid" aria-label="Events" aria-rowcount={total + 1} tabIndex={0}
      className="min-h-0 flex-1 overflow-auto bg-panel"
      onKeyDown={event => {
        const step = event.key === "ArrowDown" ? 1 : event.key === "ArrowUp" ? -1 : 0;
        if (step) { event.preventDefault(); move(step); }
      }}
    >
      <div className="min-w-[980px]">
        <div role="row" className={`${COLUMNS} sticky top-0 z-10 border-b border-line bg-raised py-1.5 font-semibold`}>
          {[`Time (${zone})`, "Type", "Event", "Actor", "IP address", "Detail"].map(name => <span key={name} role="columnheader">{name}</span>)}
        </div>
        <div className="relative" style={{ height: virtual.getTotalSize() }}>
          {items.map(item => {
            const row = rows?.get(Math.floor(item.index / PAGE))?.[item.index % PAGE];
            return (
              <div
                key={item.key} role="row" aria-rowindex={item.index + 2} aria-selected={row !== undefined && row.id === selectedId}
                onClick={() => open(item.index)}
                className="absolute inset-x-0 cursor-pointer border-b border-line/50 hover:bg-raised aria-selected:bg-accent/15"
                style={{ height: ROW_HEIGHT, transform: `translateY(${item.start}px)` }}
              >
                <div className={`${COLUMNS} h-full items-center`}>
                  {row
                    ? [formatTime(row.ts), row.log_type, row.event, row.actor, row.ip, row.summary].map((value, column) => (
                        <span key={column} role="gridcell" title={value} className={`truncate ${column === 0 ? "tabular-nums text-muted" : ""}`}>{value}</span>
                      ))
                    : <span role="gridcell" className="text-muted">Loading…</span>}
                </div>
              </div>
            );
          })}
        </div>
      </div>
      {total > MAX_ROWS && <p className="p-4 text-center text-muted">The first {MAX_ROWS.toLocaleString()} events are listed. Search or zoom in to see the rest.</p>}
    </div>
  );
}
