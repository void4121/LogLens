import { useEffect, useRef, useState, type ReactNode } from "react";

interface Props {
  label: string;
  onOpen?: () => void;
  children: ReactNode;
}

/** A button that opens a small panel. Escape or a click elsewhere closes it. */
export default function Popover({ label, onOpen, children }: Props) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const close = (event: Event) => {
      if (event instanceof KeyboardEvent ? event.key === "Escape" : !box.current?.contains(event.target as Node)) setOpen(false);
    };
    addEventListener("pointerdown", close);
    addEventListener("keydown", close);
    return () => { removeEventListener("pointerdown", close); removeEventListener("keydown", close); };
  }, [open]);

  return (
    <div ref={box} className="relative">
      <button
        type="button" aria-expanded={open}
        onClick={() => { if (!open) onOpen?.(); setOpen(!open); }}
        className="rounded-md border border-line bg-raised px-3 py-1.5 hover:border-accent"
      >
        {label}
      </button>
      {open && (
        <div className="absolute right-0 z-20 mt-1 flex max-h-[60vh] w-80 flex-col overflow-y-auto rounded-md border border-line bg-panel p-3 shadow-xl">
          {children}
        </div>
      )}
    </div>
  );
}
