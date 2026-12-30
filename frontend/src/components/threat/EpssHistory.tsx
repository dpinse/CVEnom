import { useState, type KeyboardEvent, type PointerEvent } from "react";
import type { EpssPoint } from "../../lib/types";
import { niceTicks } from "../Volume";

const W = 1000;
const H = 150;
const TOP = 6;
const BASE = H - 6;
const DAY_MS = 864e5;
const FULL = new Intl.DateTimeFormat("en-US", { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });
const MONTH = new Intl.DateTimeFormat("en-US", { year: "numeric", month: "short", timeZone: "UTC" });

const pct = (score: number) => `${(score * 100).toFixed(1)}%`;
const at = (v: number, of: number) => `${Math.round((v / of) * 1e4) / 100}%`;

interface Props {
  points: EpssPoint[];
  modelChanges: string[];
  /** The latest score: the line runs on to today with it. */
  current: number | null;
  now: number;
}

/** The EPSS score as a stepped line. Nothing to draw until the score has moved at least once. */
export function EpssHistory({ points, modelChanges, current, now }: Props) {
  const [active, setActive] = useState<number | null>(null);
  const rows = points
    .map((p) => ({ t: Date.parse(p.day), score: p.score }))
    .filter((p) => Number.isFinite(p.t) && Number.isFinite(p.score));
  if (rows.length < 2) return null;

  const start = rows[0].t;
  const last = rows[rows.length - 1];
  const end = Math.max(now, last.t + DAY_MS);
  const latest = current ?? last.score;
  const ticks = niceTicks(Math.max(latest, ...rows.map((r) => r.score)) * 100);
  const top = ticks[ticks.length - 1] || 1;
  const x = (t: number) => ((t - start) / (end - start)) * W;
  const y = (score: number) => BASE - ((score * 100) / top) * (BASE - TOP);
  const f = (v: number) => v.toFixed(1);

  const line =
    `M0 ${f(y(rows[0].score))}` +
    rows
      .slice(1)
      .map((r) => `H${f(x(r.t))}V${f(y(r.score))}`)
      .join("") +
    `V${f(y(latest))}H${W}`;
  const peak = rows.reduce((a, b) => (b.score > a.score ? b : a));
  const changes = modelChanges.map((d) => Date.parse(d)).filter((t) => t > start && t < end);

  const point = (e: PointerEvent<HTMLDivElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    const t = start + ((e.clientX - box.left) / box.width) * (end - start);
    setActive(Math.max(0, rows.filter((r) => r.t <= t).length - 1));
  };
  const key = (e: KeyboardEvent) => {
    const from = active ?? rows.length - 1;
    const to = { ArrowLeft: from - 1, ArrowRight: from + 1, Home: 0, End: rows.length - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    setActive(Math.max(0, Math.min(rows.length - 1, to)));
  };
  const shown = active === null ? undefined : rows[active];

  return (
    <section className="blk" aria-labelledby="t-epss">
      <h2 id="t-epss">EPSS over time</h2>
      <p className="muted small">
        {pct(latest)} now. Highest since {FULL.format(start)}: {pct(Math.max(peak.score, latest))}
        {peak.score >= latest ? ` on ${FULL.format(peak.t)}` : ""}.
      </p>
      <div className="vol-plot epss">
        <div
          className="vol-y"
          aria-hidden="true"
          style={{ minWidth: `${Math.max(...ticks.map((t) => `${t}`.length)) + 1}ch` }}
        >
          {ticks.map((t) => (
            <span key={t} style={{ top: at(y(t / 100), H) }}>
              {Number(t.toFixed(2))}%
            </span>
          ))}
        </div>
        <div
          className="vol-area"
          role="slider"
          aria-label="EPSS score changes"
          aria-valuemin={0}
          aria-valuemax={rows.length - 1}
          aria-valuenow={active ?? rows.length - 1}
          aria-valuetext={`${pct((shown ?? last).score)} from ${FULL.format((shown ?? last).t)}`}
          tabIndex={0}
          onPointerMove={point}
          onPointerDown={point}
          onPointerLeave={() => setActive(null)}
          onBlur={() => setActive(null)}
          onKeyDown={key}
        >
          <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" aria-hidden="true">
            {ticks.map((t) => (
              <line key={t} className="vol-grid" x1={0} x2={W} y1={y(t / 100)} y2={y(t / 100)} />
            ))}
            {changes.map((t) => (
              <line key={t} className="epss-model" x1={x(t)} x2={x(t)} y1={TOP} y2={BASE} />
            ))}
            {shown ? <line className="epss-cross" x1={x(shown.t)} x2={x(shown.t)} y1={TOP} y2={BASE} /> : null}
            <path className="epss-line" d={line} />
          </svg>
          {shown ? (
            <div
              className="vol-tip"
              aria-hidden="true"
              data-side={x(shown.t) > W / 2 ? "left" : "right"}
              style={{ left: at(x(shown.t), W) }}
            >
              <strong>{pct(shown.score)}</strong>
              from {FULL.format(shown.t)}
            </div>
          ) : null}
          <div className="vol-axis" aria-hidden="true">
            <span data-edge="start" style={{ left: 0 }}>
              {MONTH.format(start)}
            </span>
            <span style={{ left: "50%" }}>{MONTH.format((start + end) / 2)}</span>
            <span data-edge="end" style={{ left: "100%" }}>
              Today
            </span>
          </div>
        </div>
      </div>
      {changes.length > 0 ? (
        <p className="muted small">
          Dashed line: FIRST changed its scoring model around {changes.map((t) => FULL.format(t)).join(", ")}, which
          moves many scores at once.
        </p>
      ) : null}
      <p className="muted small">Chance of an exploitation attempt in the next 30 days, from FIRST.</p>
      {/* A wrapper, as in Volume: a table itself ignores the 1px clip and shows its caption. */}
      <div className="sr-only">
        <table>
          <caption>EPSS score changes</caption>
          <thead>
            <tr>
              <th scope="col">From</th>
              <th scope="col">Score</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.t}>
                <th scope="row">{FULL.format(r.t)}</th>
                <td>{pct(r.score)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
