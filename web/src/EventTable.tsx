import { useVirtualizer } from "@tanstack/react-virtual";
import { useEffect, useRef, useState } from "react";
import { getPage, type EventRow, type RowQuery } from "./api";
import { MAIN_COLUMNS, TIME, columnLabel, importedField } from "./columnSets";
import { typeColor } from "./fields";
import { formatTime, unknownZoneNote, zone } from "./time";

const PAGE = 200;
const ROW_HEIGHT = 30;
// Browsers cannot scroll a taller page than this many rows. Narrow the search to reach the rest.
const MAX_ROWS = 500_000;
const TIME_WIDTH = "240px";
const FIELD_WIDTH = "180px";
/** Wide enough that no column shrinks below what its name needs. */
const MIN_WIDTH = 170;
const COLUMNS = "grid gap-x-3 px-4";

interface Props {
  caseId: string;
  repo: string;
  query: RowQuery;
  /** The columns after the time, in order. */
  columns: string[];
  onColumns: (columns: string[]) => void;
  pins: Map<number, string>;
  total: number;
  selectedId: number | null;
  /** The position of the chosen event, kept in view. */
  selectedIndex: number | null;
  onSelect: (row: EventRow, index: number) => void;
  onMove: (step: number) => void;
  onError: (message: string) => void;
}

/** A table that only loads and draws the rows on screen, so its size does not depend on the log's. */
export default function EventTable({ caseId, repo, query, columns, onColumns, pins, total, selectedId, selectedIndex, onSelect, onMove, onError }: Props) {
  const scroller = useRef<HTMLDivElement>(null);
  const [pages, setPages] = useState<{ query: RowQuery; rows: Map<number, EventRow[]> }>({ query, rows: new Map() });
  const rows = pages.query === query ? pages.rows : null;
  const count = Math.min(total, MAX_ROWS);
  const virtual = useVirtualizer({ count, getScrollElement: () => scroller.current, estimateSize: () => ROW_HEIGHT, overscan: 12 });
  const items = virtual.getVirtualItems();
  const firstPage = Math.floor((items[0]?.index ?? 0) / PAGE);
  const lastPage = Math.floor((items[items.length - 1]?.index ?? 0) / PAGE);

  useEffect(() => { scroller.current?.scrollTo({ top: 0 }); }, [query]);
  useEffect(() => { if (selectedIndex !== null && selectedIndex < count) virtual.scrollToIndex(selectedIndex); }, [selectedIndex, count, virtual]);
  const [dragged, setDragged] = useState<string | null>(null);
  const [jump, setJump] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    // A short wait skips the pages that only flash by during a fast scroll.
    const timer = setTimeout(() => {
      for (let page = firstPage; page <= lastPage; page++) {
        if (rows?.has(page)) continue;
        getPage(caseId, repo, query, page * PAGE, PAGE, controller.signal)
          .then(loaded => setPages(current => ({
            query,
            rows: new Map(current.query === query ? current.rows : []).set(page, loaded),
          })))
          .catch((reason: Error) => { if (!controller.signal.aborted) onError(reason.message); });
      }
    }, rows ? 80 : 0);
    return () => { clearTimeout(timer); controller.abort(); };
    // `rows` is left out: a page arriving must not cancel the others still on their way.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [caseId, repo, query, firstPage, lastPage, onError]);

  const template = { gridTemplateColumns: [TIME_WIDTH, ...columns.map(column => MAIN_COLUMNS[column]?.width ?? FIELD_WIDTH)].join(" ") };
  const valueOf = (row: EventRow, column: string) => {
    const field = importedField(column);
    return field === null ? MAIN_COLUMNS[column]!.value(row) : row.extra[query.columns.indexOf(field)] ?? "";
  };
  const dropOn = (target: string) => {
    if (dragged === null || dragged === target) return;
    const rest = columns.filter(column => column !== dragged);
    // Dropping on a column further right puts it after that column, and otherwise before it.
    const after = columns.indexOf(dragged) < columns.indexOf(target) ? 1 : 0;
    const at = rest.indexOf(target) + after;
    onColumns([...rest.slice(0, at), dragged, ...rest.slice(at)]);
    setDragged(null);
  };

  if (!total) return <p className="p-10 text-center text-muted">No events match. Clear a filter, or use Import to add logs.</p>;

  const open = (index: number) => {
    const row = rows?.get(Math.floor(index / PAGE))?.[index % PAGE];
    if (row) onSelect(row, index);
  };
  const first = Math.round((scroller.current?.scrollTop ?? 0) / ROW_HEIGHT);
  const last = Math.min(count, first + Math.floor(((scroller.current?.clientHeight ?? 0) - ROW_HEIGHT) / ROW_HEIGHT));

  return (
    <>
    <div
      ref={scroller} role="grid" aria-label="Events" aria-rowcount={total + 1} tabIndex={0}
      className="min-h-0 flex-1 overflow-auto bg-panel"
      onKeyDown={event => {
        const step = event.key === "ArrowDown" ? 1 : event.key === "ArrowUp" ? -1 : 0;
        if (step) { event.preventDefault(); onMove(step); }
      }}
    >
      <div style={{ minWidth: 240 + columns.length * MIN_WIDTH }}>
        <div role="row" className={`${COLUMNS} sticky top-0 z-10 border-b border-line bg-raised py-1.5 font-semibold`} style={template}>
          <span role="columnheader" className="truncate">Time ({zone()})</span>
          {columns.map(column => (
            <span
              key={column} role="columnheader" title={`${columnLabel(column)}. Drag to reorder.`} draggable
              onDragStart={event => { event.dataTransfer.setData("text/plain", column); setDragged(column); }} onDragEnd={() => setDragged(null)}
              onDragOver={event => event.preventDefault()} onDrop={event => { event.preventDefault(); dropOn(column); }}
              className={`cursor-grab truncate ${dragged === column ? "opacity-40" : ""}`}
            >{columnLabel(column)}</span>
          ))}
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
                <div className={`${COLUMNS} h-full items-center`} style={template}>
                  {row
                    ? [TIME, ...columns].map(column => {
                        const value = column === TIME ? formatTime(row.ts) : valueOf(row, column);
                        const note = column === TIME ? unknownZoneNote(row) : null;
                        return (
                          <span key={column} role="gridcell" title={note ? `${value}. ${note}` : value} className={`truncate ${column === TIME ? "tabular-nums text-muted" : ""}`}>
                            {column === "type" && <span className="mr-1.5 inline-block size-2.5 rounded-sm" style={{ background: typeColor(value) }} />}
                            {value}
                            {note && <span role="img" aria-label="Time zone not known" className="ml-1 font-semibold text-ink">?</span>}
                            {column === TIME && pins.has(row.id) && <span title="On the case timeline" className="ml-1.5 rounded bg-accent/20 px-1 text-[11px] text-ink">pinned</span>}
                          </span>
                        );
                      })
                    : <span role="gridcell" className="text-muted">Loading…</span>}
                </div>
              </div>
            );
          })}
        </div>
      </div>
      {total > MAX_ROWS && <p className="p-4 text-center text-muted">The first {MAX_ROWS.toLocaleString()} events are listed. Search or zoom in to see the rest.</p>}
    </div>
    <footer className="flex items-center gap-4 border-t border-line bg-panel px-4 py-1.5 text-muted">
      <span className="tabular-nums">Showing {(first + 1).toLocaleString()} to {last.toLocaleString()} of {total.toLocaleString()}</span>
      <form
        className="ml-auto flex items-center gap-2"
        onSubmit={event => { event.preventDefault(); const row = Number(jump); if (row >= 1) virtual.scrollToIndex(Math.min(count, row) - 1, { align: "start" }); }}
      >
        <label className="flex items-center gap-2">Go to event number
          <input type="number" min={1} max={count} value={jump} onChange={event => setJump(event.target.value)} className="w-24 rounded-md border border-line bg-raised px-2 py-0.5 text-ink" />
        </label>
        <button type="submit" className="rounded-md border border-line bg-raised px-2 py-0.5 text-ink hover:border-accent">Go</button>
      </form>
    </footer>
    </>
  );
}
