import { Select } from "@base-ui/react/select";

export interface PickerOption {
  value: string;
  label: string;
  /** Shown muted at the end of the row, e.g. a count. */
  meta?: string;
}

function Chevron() {
  return (
    <svg className="pick-chev" width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
      <path d="M2 3.5 5 6.5 8 3.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}

function Tick() {
  return (
    <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
      <path
        d="M2 5.2 4.2 7.4 8 2.8"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function Popup({ options, multiple }: { options: PickerOption[]; multiple: boolean }) {
  return (
    <Select.Portal>
      {/* alignItemWithTrigger off: it injects an inline <style>, which the CSP (style-src 'self') blocks. */}
      <Select.Positioner className="pick-pos" sideOffset={4} align="start" alignItemWithTrigger={false}>
        <Select.Popup className="pick-pop">
          <Select.List className="pick-list">
            {options.length === 0 && <div className="pick-empty">Nothing to choose from yet</div>}
            {options.map((o) => (
              <Select.Item key={o.value} value={o.value} className="pick-item" data-multi={multiple || undefined}>
                <span className="pick-mark" aria-hidden="true">
                  <Select.ItemIndicator>
                    <Tick />
                  </Select.ItemIndicator>
                </span>
                <Select.ItemText className="pick-text">{o.label}</Select.ItemText>
                {o.meta && <span className="pick-meta">{o.meta}</span>}
              </Select.Item>
            ))}
          </Select.List>
        </Select.Popup>
      </Select.Positioner>
    </Select.Portal>
  );
}

/** Single choice, styled like the rest of the filter bar (replaces a native <select>). */
export function SelectField({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: string;
  options: PickerOption[];
  onChange: (v: string) => void;
}) {
  return (
    <Select.Root
      items={options}
      value={value}
      onValueChange={(v) => {
        if (typeof v === "string") onChange(v);
      }}
    >
      <Select.Trigger className="pick" aria-label={label}>
        <Select.Value className="pick-value" />
        <Chevron />
      </Select.Trigger>
      <Popup options={options} multiple={false} />
    </Select.Root>
  );
}

/** Several choices with checkboxes; an empty selection means "any". */
export function MultiPicker({
  label,
  values,
  options,
  onChange,
  anyLabel,
  noun,
}: {
  label: string;
  values: string[];
  options: PickerOption[];
  onChange: (v: string[]) => void;
  /** Trigger text when nothing is picked, e.g. "Any source". */
  anyLabel: string;
  /** Plural for the trigger when several are picked, e.g. "sources". */
  noun: string;
}) {
  const labelOf = (v: string) => options.find((o) => o.value === v)?.label ?? v;
  return (
    <Select.Root
      multiple
      items={options}
      value={values}
      onValueChange={(v) => {
        // List order, not click order: the URL (and the API cache key) stays the same for the same pick.
        const on = new Set<string>(Array.isArray(v) ? v : []);
        onChange(options.map((o) => o.value).filter((x) => on.has(x)));
      }}
    >
      <Select.Trigger className="pick" aria-label={label}>
        <Select.Value className="pick-value">
          {(picked: string[]) =>
            picked.length === 0 ? anyLabel : picked.length === 1 ? labelOf(picked[0]) : `${picked.length} ${noun}`
          }
        </Select.Value>
        <Chevron />
      </Select.Trigger>
      <Popup options={options} multiple />
    </Select.Root>
  );
}
