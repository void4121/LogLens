import { useRef, useState } from "react";
import type { EventSummary } from "./api";
import { typeColor } from "./fields";
import { formatTime, zone } from "./time";

interface Props {
  bars: EventSummary["bars"];
  width: number;
  onSelect: (from: number, to: number) => void;
}

const HEIGHT = 72;

/** Events over time. Click a bar or drag across several to zoom in. */
export default function TimeChart({ bars, width, onSelect }: Props) {
  const box = useRef<SVGSVGElement>(null);
  const [drag, setDrag] = useState<[number, number] | null>(null);
  const [hover, setHover] = useState<number | null>(null);
  const start = bars[0]!.t;
  const slots = Math.round((bars[bars.length - 1]!.t - start) / width) + 1;
  const total = (bar: Props["bars"][number]) => Object.values(bar.counts).reduce((sum, count) => sum + count, 0);
  const tallest = Math.max(...bars.map(total));
  const bySlot = new Map(bars.map(bar => [Math.round((bar.t - start) / width), bar]));
  const describe = (slot: number) => {
    const counts = Object.entries(bySlot.get(slot)?.counts ?? {}).sort(([, left], [, right]) => right - left);
    const time = formatTime(start + slot * width).slice(0, 19);
    return `${time}: ${counts.map(([type, count]) => `${type} ${count.toLocaleString()}`).join(", ") || "no events"}`;
  };

  const slotAt = (clientX: number) => {
    const area = box.current!.getBoundingClientRect();
    return Math.min(slots - 1, Math.max(0, Math.floor(((clientX - area.left) / area.width) * slots)));
  };
  const finish = () => {
    if (drag) {
      const [first, last] = [Math.min(...drag), Math.max(...drag)];
      onSelect(start + first * width, start + (last + 1) * width - 1);
    }
    setDrag(null);
  };
  const shown = drag ?? (hover === null ? null : [hover, hover] as [number, number]);

  return (
    <figure className="border-b border-line px-4 pb-1 pt-3">
      <svg
        ref={box} viewBox={`0 0 ${slots} ${HEIGHT}`} preserveAspectRatio="none" role="img"
        aria-label={`Events over time, from ${formatTime(start)} to ${formatTime(start + slots * width)} ${zone()}`}
        className="block w-full cursor-crosshair touch-none select-none" style={{ height: HEIGHT }}
        onPointerDown={event => { event.currentTarget.setPointerCapture(event.pointerId); const slot = slotAt(event.clientX); setDrag([slot, slot]); }}
        onPointerMove={event => { const slot = slotAt(event.clientX); setHover(slot); if (drag) setDrag([drag[0], slot]); }}
        onPointerLeave={() => setHover(null)} onPointerUp={finish} onPointerCancel={() => setDrag(null)}
      >
        {shown && <rect x={Math.min(...shown)} width={Math.abs(shown[1] - shown[0]) + 1} height={HEIGHT} className="fill-raised" />}
        {bars.map(bar => {
          const scale = Math.max(2 / total(bar), (HEIGHT - 4) / tallest);
          let top = HEIGHT;
          return Object.entries(bar.counts).map(([type, count]) => {
            top -= count * scale;
            return <rect key={`${bar.t}:${type}`} x={Math.round((bar.t - start) / width) + 0.1} width={0.8} y={top} height={count * scale} fill={typeColor(type)} />;
          });
        })}
      </svg>
      <figcaption className="flex justify-between py-1 text-xs tabular-nums text-muted">
        <span>{formatTime(start).slice(0, 19)}</span>
        <span>{hover === null ? "Drag across the chart to zoom in" : describe(hover)}</span>
        <span>{formatTime(start + slots * width).slice(0, 19)}</span>
      </figcaption>
    </figure>
  );
}
