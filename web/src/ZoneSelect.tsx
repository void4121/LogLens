/** This computer's time zone, such as `America/New_York`. */
const here = Intl.DateTimeFormat().resolvedOptions().timeZone;
const ZONES = Intl.supportedValuesOf("timeZone").filter(name => name !== "UTC" && name !== here);

interface Props {
  label: string;
  /** What the empty choice says. */
  empty: string;
  value: string;
  disabled?: boolean;
  onChange: (zone: string) => void;
  className: string;
}

/** Picks a time zone, with this computer's zone and UTC first. */
export default function ZoneSelect({ label, empty, value, disabled, onChange, className }: Props) {
  return (
    <select aria-label={label} value={value} disabled={disabled} onChange={event => onChange(event.target.value)} className={className}>
      <option value="">{empty}</option>
      {here !== "UTC" && <option value={here}>{here} (this computer)</option>}
      <option value="UTC">UTC</option>
      {ZONES.map(zone => <option key={zone}>{zone}</option>)}
    </select>
  );
}
