import { useState, type ReactNode } from "react";
import { readSaved, save } from "./saved";

interface Props {
  label: string;
  /** Which side of the page the panel is on. Its handle sits on the opposite edge. */
  side: "left" | "right";
  defaultWidth: number;
  children: ReactNode;
}

const MIN = 200;
const STEP = 16;

/** A panel that can be made wider or narrower. Its width is remembered. */
export default function SidePanel({ label, side, defaultWidth, children }: Props) {
  const key = `ll-next-width-${side}`;
  const [width, setWidth] = useState(() => {
    const saved = readSaved(key);
    return typeof saved === "number" ? saved : defaultWidth;
  });
  const [drag, setDrag] = useState<{ x: number; width: number } | null>(null);
  const grow = side === "left" ? 1 : -1;
  const limit = (wanted: number) => Math.round(Math.max(MIN, Math.min(wanted, innerWidth * 0.6)));
  const handle = (
    <div
      role="separator" aria-orientation="vertical" aria-label={`Resize ${label.toLowerCase()}`} aria-valuenow={width} tabIndex={0}
      className="w-1.5 shrink-0 cursor-col-resize touch-none bg-line/60 hover:bg-accent focus-visible:bg-accent"
      onPointerDown={event => { event.currentTarget.setPointerCapture(event.pointerId); setDrag({ x: event.clientX, width }); }}
      onPointerMove={event => { if (drag) setWidth(limit(drag.width + grow * (event.clientX - drag.x))); }}
      onPointerUp={() => { setDrag(null); save(key, width); }}
      onPointerCancel={() => setDrag(null)}
      onKeyDown={event => {
        const step = event.key === "ArrowRight" ? STEP : event.key === "ArrowLeft" ? -STEP : 0;
        if (!step) return;
        event.preventDefault();
        event.stopPropagation();
        const next = limit(width + grow * step);
        setWidth(next);
        save(key, next);
      }}
    />
  );
  return (
    <>
      {side === "right" && handle}
      <aside aria-label={label} style={{ width }} className="max-w-[60vw] shrink-0 overflow-y-auto bg-panel p-3">{children}</aside>
      {side === "left" && handle}
    </>
  );
}
