import { useEffect, useRef, useState } from "react";
import type { KeyboardEvent } from "react";
import { useNavigate } from "react-router-dom";
import { useVolume } from "../lib/queries";
import { DEFAULT_RANGE, RANGE_LABEL, type RangeKey } from "../lib/range";
import type { VolumeBucket, VolumeOut } from "../lib/types";

export const SEV_ORDER = ["crit", "high", "med", "low"] as const;
export type Sev = (typeof SEV_ORDER)[number];
/** Stack order, top to bottom: not-yet-scored CVEs sit above Critical. */
export const STACK = ["unscored", ...SEV_ORDER] as const;
export type StackKey = (typeof STACK)[number];

const W = 1000;
const H = 110;
const PAD = 18;
const TOP = 4;
const VIEW_H = H - PAD + 2;
/** Labels to show when the plot width is not known yet (first render, jsdom). */
const X_TICKS = 6;
/** Room one x label needs, and the widest a bar may get, in CSS px. */
const TICK_PX = 64;
const BAR_MAX_PX = 28;
const NUMBER = new Intl.NumberFormat("en-US");
const LABEL: Record<StackKey, string> = {
  unscored: "Not scored yet",
  crit: "Critical",
  high: "High",
  med: "Medium",
  low: "Low",
};
const DAY = new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
const HOUR = new Intl.DateTimeFormat("en-US", {
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  hour12: false,
  timeZone: "UTC",
});
const CLOCK = new Intl.DateTimeFormat("en-US", { hour: "2-digit", minute: "2-digit", hour12: false, timeZone: "UTC" });

export interface VolumeBar {
  x: number;
  width: number;
  /** The bar's whole band slot: the hover and click target, wider than a capped bar. */
  slotX: number;
  slotWidth: number;
  segs: { key: StackKey; y: number; height: number }[];
}

const count = (v: number | undefined) => (v !== undefined && Number.isFinite(v) ? Math.max(0, v) : 0);
const bucketTotal = (b: VolumeBucket) => STACK.reduce((s, k) => s + count(b[k]), 0);

/**
 * 0 plus up to 3 evenly spaced "nice" (1/2/2.5/5 × 10^n) gridline values; the last is the y-axis top.
 * 2.5 only from 10 up (25, 250…), so small counts never get fractional ticks; it lets a 668 peak
 * top out at 750 instead of 1,000.
 */
export function niceTicks(max: number): number[] {
  if (!(max > 0)) return [0];
  const raw = max / 3;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const steps = mag >= 10 ? [1, 2, 2.5, 5, 10] : [1, 2, 5, 10];
  const step = steps.map((m) => m * mag).find((s) => s >= raw) ?? 10 * mag;
  const ticks = [0];
  while (ticks[ticks.length - 1] < max) ticks.push(ticks[ticks.length - 1] + step);
  return ticks;
}

/**
 * Pure stacked-bar geometry. Band scale over [0, w] (inner and outer padding equal), linear y from
 * the top nice tick (see niceTicks) up to `TOP` and down to `h - pad`. Segs come back in STACK
 * order (unscored on top). A bar wider than `maxWidth` is narrowed and centred in its band, so a
 * week of days does not draw as slabs. All-zero input gives zero heights. Never emits NaN.
 */
export function volumeBars(
  buckets: VolumeBucket[],
  w: number,
  h: number,
  pad: number,
  maxWidth = Infinity,
): VolumeBar[] {
  const n = buckets.length;
  if (n === 0) return [];
  const padding = n < 15 ? 0.55 : 0.2;
  const step = w / (n + padding);
  const band = step * (1 - padding);
  const width = Math.min(band, maxWidth);
  const start = (w - step * (n - padding)) / 2;
  const top = niceTicks(Math.max(...buckets.map(bucketTotal))).at(-1) ?? 0;
  const base = h - pad;
  const scale = top > 0 ? Math.max(0, base - TOP) / top : 0;
  return buckets.map((b, i) => {
    let y = base;
    const segs: VolumeBar["segs"] = [];
    for (const key of [...STACK].reverse()) {
      const height = count(b[key]) * scale;
      y -= height;
      segs.push({ key, y, height });
    }
    const x = start + step * i;
    return {
      x: x + (band - width) / 2,
      width,
      slotX: x - (step - band) / 2,
      slotWidth: step,
      segs: segs.reverse(),
    };
  });
}

/**
 * Indices of at most `max` buckets to label on the x-axis: every k-th bucket counting back from the
 * latest, so the gaps are all equal and today is always labelled (rounding to "evenly spread" left
 * uneven gaps, and could drop one day out of a week).
 */
export function xTickIndices(n: number, max = X_TICKS): number[] {
  if (n <= 0) return [];
  const every = Math.max(1, Math.ceil((n - 1) / Math.max(1, max - 1)));
  const out: number[] = [];
  for (let i = n - 1; i >= 0; i -= every) out.unshift(i);
  return out;
}

const r2 = (v: number) => Math.round(v * 100) / 100;
const pct = (v: number, of: number) => `${r2((v / of) * 100)}%`;

/** Threats page link for the CVEs published on a bucket's UTC day (hour buckets drill to their day). */
export function drillHref(start: string): string | null {
  const day = start.slice(0, 10);
  return /^\d{4}-\d{2}-\d{2}$/.test(day) ? `/threats?published=${day}` : null;
}

interface ViewProps {
  data?: VolumeOut;
  loading?: boolean;
  error?: unknown;
  range?: RangeKey;
}

export function VolumeView({ data, loading, error, range = DEFAULT_RANGE }: ViewProps) {
  const navigate = useNavigate();
  const [active, setActive] = useState<number | null>(null);
  const [focusIdx, setFocusIdx] = useState(-1);
  // Plot width in CSS px: caps the bar width and decides how many x labels fit. 0 until measured.
  const areaRef = useRef<HTMLDivElement>(null);
  const [plotPx, setPlotPx] = useState(0);
  useEffect(() => {
    const el = areaRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([e]) => setPlotPx(Math.round(e.contentRect.width)));
    ro.observe(el);
    return () => ro.disconnect();
  }, [data]);
  if (error || (!loading && !data)) {
    return (
      <section className="vol vol-state" role="status">
        <span className="vol-msg">CVE volume is unavailable right now.</span>
      </section>
    );
  }
  if (loading || !data) {
    return (
      <section className="vol" role="status" aria-busy="true" aria-label="Loading CVE volume">
        <span className="sr-only">Loading CVE volume</span>
        <div className="vol-skeleton" />
      </section>
    );
  }
  const unit = data.unit === "hour" ? "hour" : "day";
  const { buckets } = data;
  const bars = volumeBars(buckets, W, H, PAD, plotPx > 0 ? (BAR_MAX_PX * W) / plotPx : Infinity);
  // A label centred under a bar near either end would spill past the plot: pin it to that edge instead.
  const edgeOf = (cx: number) => {
    const px = plotPx > 0 ? (cx / W) * plotPx : cx;
    const room = plotPx > 0 ? plotPx : W;
    return px < TICK_PX / 2 ? "start" : room - px < TICK_PX / 2 ? "end" : undefined;
  };
  const xTicks = xTickIndices(buckets.length, plotPx > 0 ? Math.max(2, Math.floor(plotPx / TICK_PX)) : X_TICKS);
  const ticks = niceTicks(Math.max(0, ...buckets.map(bucketTotal)));
  const yTop = ticks[ticks.length - 1];
  const yOf = (v: number) => H - PAD - (yTop > 0 ? (v / yTop) * (H - PAD - TOP) : 0);
  const fmt = (start: string) => {
    const d = new Date(start);
    if (Number.isNaN(d.getTime())) return start;
    return (unit === "hour" ? HOUR : DAY).format(d);
  };
  const tickFmt = (start: string) => {
    const d = new Date(start);
    if (Number.isNaN(d.getTime())) return start;
    return (unit === "hour" ? CLOCK : DAY).format(d);
  };
  const describe = (b: VolumeBucket) =>
    `${fmt(b.start)}: ${NUMBER.format(bucketTotal(b))} CVEs. ${STACK.map((k) => `${LABEL[k]} ${NUMBER.format(count(b[k]))}`).join(", ")}`;
  const roving = focusIdx >= 0 && focusIdx < buckets.length ? focusIdx : buckets.length - 1;

  const open = (i: number) => {
    const href = drillHref(buckets[i].start);
    if (href) navigate(href);
  };
  const focusBar = (svg: SVGSVGElement | null, i: number) => {
    setFocusIdx(i);
    setActive(i);
    svg?.querySelectorAll<SVGGElement>(".vol-bar")[i]?.focus();
  };
  const onKey = (e: KeyboardEvent<SVGGElement>, i: number) => {
    const svg = e.currentTarget.ownerSVGElement;
    const last = buckets.length - 1;
    const to = { ArrowLeft: i - 1, ArrowRight: i + 1, Home: 0, End: last }[e.key];
    if (to !== undefined) {
      e.preventDefault();
      focusBar(svg, Math.max(0, Math.min(last, to)));
    } else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      open(i);
    }
  };

  const shown = active !== null ? buckets[active] : undefined;
  const shownBar = active !== null ? bars[active] : undefined;
  const grand = data.total + data.unscored;
  return (
    <section className="vol" aria-labelledby="vol-title">
      <div className="vol-head">
        <h2 id="vol-title">New CVEs per {unit}</h2>
        <span className="vol-total">
          <b>{NUMBER.format(grand)}</b> in the last {RANGE_LABEL[range]}
        </span>
        <span className="vol-leg">
          {STACK.map((s) => (
            <span key={s}>
              <i className={`vol-sw vol-${s}`} aria-hidden="true" />
              {LABEL[s]}
            </span>
          ))}
        </span>
      </div>
      <div className="vol-plot">
        {/* As wide as its longest label: absolutely placed spans do not size the column. */}
        <div
          className="vol-y"
          aria-hidden="true"
          style={{ minWidth: `${Math.max(...ticks.map((t) => NUMBER.format(t).length))}ch` }}
        >
          {ticks.map((t) => (
            <span key={t} style={{ top: pct(yOf(t), VIEW_H) }}>
              {NUMBER.format(t)}
            </span>
          ))}
        </div>
        <div className="vol-area" ref={areaRef} onMouseLeave={() => setActive(null)}>
          <svg
            viewBox={`0 0 ${W} ${VIEW_H}`}
            preserveAspectRatio="none"
            role="group"
            aria-label={`New CVEs per ${unit}, stacked by severity. Select a bar to list its CVEs.`}
          >
            {ticks.map((t) => (
              <line key={t} className="vol-grid" x1={0} x2={W} y1={r2(yOf(t))} y2={r2(yOf(t))} />
            ))}
            {bars.map((b, i) => (
              <g
                key={buckets[i].start}
                className="vol-bar"
                role="button"
                tabIndex={i === roving ? 0 : -1}
                aria-label={describe(buckets[i])}
                data-active={active === i || undefined}
                onMouseEnter={() => setActive(i)}
                onFocus={() => {
                  setFocusIdx(i);
                  setActive(i);
                }}
                onBlur={() => setActive(null)}
                onClick={() => open(i)}
                onKeyDown={(e) => onKey(e, i)}
              >
                {/* full-height hit area so short bars are easy to hover and click */}
                <rect className="vol-hit" x={r2(b.slotX)} y={0} width={r2(b.slotWidth)} height={H - PAD} />
                {b.segs.map((s) =>
                  s.height > 0 ? (
                    <rect
                      key={s.key}
                      className={`vol-${s.key}`}
                      x={r2(b.x)}
                      y={r2(s.y)}
                      width={r2(b.width)}
                      height={r2(s.height)}
                    />
                  ) : null,
                )}
              </g>
            ))}
          </svg>
          {shown && shownBar && (
            <div
              className="vol-tip"
              aria-hidden="true"
              data-side={shownBar.x + shownBar.width / 2 > W / 2 ? "left" : "right"}
              style={{ left: pct(shownBar.x + shownBar.width / 2, W) }}
            >
              <strong>{fmt(shown.start)}</strong>
              <dl>
                {STACK.map((k) => (
                  <div key={k}>
                    <dt>
                      <i className={`vol-sw vol-${k}`} />
                      {LABEL[k]}
                    </dt>
                    <dd>{NUMBER.format(count(shown[k]))}</dd>
                  </div>
                ))}
                <div className="vol-tip-total">
                  <dt>Total</dt>
                  <dd>{NUMBER.format(bucketTotal(shown))}</dd>
                </div>
              </dl>
              <span className="vol-tip-hint">Click to list these CVEs</span>
            </div>
          )}
          <div className="vol-axis" aria-hidden="true">
            {xTicks.map((i) => (
              <span
                key={i}
                data-edge={edgeOf(bars[i].x + bars[i].width / 2)}
                style={{ left: pct(bars[i].x + bars[i].width / 2, W) }}
              >
                {tickFmt(buckets[i].start)}
              </span>
            ))}
          </div>
        </div>
      </div>
      <div className="sr-only">
        <table>
          <caption>New CVEs per {unit} by severity</caption>
          <thead>
            <tr>
              <th scope="col">Start</th>
              <th scope="col">Critical</th>
              <th scope="col">High</th>
              <th scope="col">Medium</th>
              <th scope="col">Low</th>
              <th scope="col">Not scored yet</th>
            </tr>
          </thead>
          <tbody>
            {buckets.map((b) => (
              <tr key={b.start}>
                <th scope="row">{fmt(b.start)}</th>
                <td>{b.crit}</td>
                <td>{b.high}</td>
                <td>{b.med}</td>
                <td>{b.low}</td>
                <td>{count(b.unscored)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function Volume({ range = DEFAULT_RANGE }: { range?: RangeKey }) {
  const q = useVolume(range);
  return (
    <VolumeView
      data={q.data}
      loading={q.isPending && !q.isError}
      error={q.isError ? q.error : undefined}
      range={range}
    />
  );
}
